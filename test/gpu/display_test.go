// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package display_test tests containers that request the NVIDIA display driver
// capability.
package display_test

import (
	"context"
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/docker/docker/api/types/container"
	"gvisor.dev/gvisor/pkg/sentry/devices/nvproxy/nvconf"
	"gvisor.dev/gvisor/pkg/test/dockerutil"
)

// expectGVisor is whether the runtime under test is gVisor, which selects the
// probe results the test requires.
var expectGVisor = flag.Bool("expect-gvisor", false, "require the probe results of a gVisor runtime that allows display")

// displayDevInfoProbe defines helpers for the driver-sized
// DRM_IOCTL_NVIDIA_GET_DEV_INFO command.
const displayDevInfoProbe = `
import ctypes, errno, os, struct, sys

libc = ctypes.CDLL(None, use_errno=True)
libc.ioctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_void_p]

def ioctl(fd, cmd, arg):
    if libc.ioctl(fd, cmd, arg) < 0:
        return errno.errorcode[ctypes.get_errno()]
    return "OK"

def iowr(nr, size):
    return (3 << 30) | (size << 16) | (ord("d") << 8) | nr

def u32(buf, offset):
    return struct.unpack_from("I", buf.raw, offset)[0]

def probe_dev_info(fd, size):
    params = ctypes.create_string_buffer(36)
    result = ioctl(fd, iowr(0x43, size), params)
    print("get_dev_info", result)
    if result != "OK":
        return
    print("gpu_id", u32(params, 0))
    print("mig_device", u32(params, 4) if size == 36 else 0)
    primary_offset = 8 if size == 36 else 4
    print("primary_index", u32(params, primary_offset))
    alloc_offset = primary_offset + 4
    print("supports_alloc", u32(params, alloc_offset) if size >= 32 else 0)
    generic_offset = alloc_offset if size < 32 else alloc_offset + 4
    print("generic_page_kind", u32(params, generic_offset))
    print("page_kind_generation", u32(params, generic_offset + 4))
    print("sector_layout", u32(params, generic_offset + 8))
    print("supports_sync_fd", u32(params, generic_offset + 12) if size >= 28 else 0)
    print("supports_semsurf", u32(params, generic_offset + 16) if size >= 28 else 0)
`

// displayDevInfoProbeInvocation invokes the real-device probe only for callers
// that provide the node path and driver-specific argument size.
const displayDevInfoProbeInvocation = `
fd = os.open(sys.argv[1], os.O_RDWR)
probe_dev_info(fd, int(sys.argv[2]))
os.close(fd)
`

// displayProbeHelperDefinitions contains reusable probe definitions without
// top-level device operations.
const displayProbeHelperDefinitions = displayDevInfoProbe + `
import ctypes, errno, os, platform, select, signal, struct, sys, time

libc = ctypes.CDLL(None, use_errno=True)
libc.ioctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_void_p]
libc.read.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_size_t]
libc.read.restype = ctypes.c_ssize_t
libc.pread.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_longlong]
libc.pread.restype = ctypes.c_ssize_t

signal.signal(signal.SIGUSR1, lambda signum, frame: None)
signal.siginterrupt(signal.SIGUSR1, True)

def ioctl(fd, cmd, arg):
    if libc.ioctl(fd, cmd, arg) < 0:
        return errno.errorcode[ctypes.get_errno()]
    return "OK"

def iowr(nr, size):
    return (3 << 30) | (size << 16) | (ord("d") << 8) | nr

PTRACE_TRACEME = 0
PTRACE_DETACH = 17
PTRACE_SYSCALL = 24
PTRACE_SETOPTIONS = 0x4200
PTRACE_GETREGSET = 0x4204
PTRACE_O_TRACESYSGOOD = 1

libc.ptrace.argtypes = [ctypes.c_ulong, ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p]
libc.ptrace.restype = ctypes.c_long

class Registers(ctypes.Structure):
    _fields_ = [("values", ctypes.c_ulonglong * 34)]

class Iovec(ctypes.Structure):
    _fields_ = [("base", ctypes.c_void_p), ("length", ctypes.c_size_t)]

def check_ptrace(result):
    if result == -1:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))

def waitpid_until(child, options, deadline, waitpid=os.waitpid):
    while True:
        waited, status = waitpid(child, options | os.WNOHANG)
        if waited == child:
            return child, status
        if time.monotonic() >= deadline:
            raise OSError(errno.ETIMEDOUT, os.strerror(errno.ETIMEDOUT))
        time.sleep(0.001)

def reap_child(child, deadline, waitpid=os.waitpid):
    while True:
        _, status = waitpid_until(child, 0, deadline, waitpid)
        if os.WIFEXITED(status) or os.WIFSIGNALED(status):
            return

def syscall_number_at_entry(child):
    regs = Registers()
    iov = Iovec(ctypes.cast(ctypes.byref(regs), ctypes.c_void_p), ctypes.sizeof(regs))
    check_ptrace(libc.ptrace(PTRACE_GETREGSET, child, ctypes.c_void_p(1), ctypes.byref(iov)))
    return regs.values[8 if platform.machine() == "aarch64" else 15]

def interrupt_result(fd, op):
    deadline = time.monotonic() + 5
    result_read, result_write = os.pipe()
    child = os.fork()
    if child == 0:
        try:
            os.close(result_read)
            check_ptrace(libc.ptrace(PTRACE_TRACEME, 0, None, None))
            os.kill(os.getpid(), signal.SIGSTOP)
            buf = ctypes.create_string_buffer(1)
            ctypes.set_errno(0)
            if op == "read":
                ret = libc.read(fd, buf, 1)
            else:
                ret = libc.pread(fd, buf, 1, 0)
            os.write(result_write, struct.pack("qi", ret, ctypes.get_errno()))
        finally:
            os._exit(0)
    os.close(result_write)
    reaped = False
    stage = "INITIAL_STOP"
    try:
        _, status = waitpid_until(child, 0, deadline)
        if not os.WIFSTOPPED(status):
            reaped = True
            return "NO_INITIAL_STOP"
        check_ptrace(libc.ptrace(PTRACE_SETOPTIONS, child, None, ctypes.c_void_p(PTRACE_O_TRACESYSGOOD)))
        check_ptrace(libc.ptrace(PTRACE_SYSCALL, child, None, None))
        if op == "read":
            expected = 63 if platform.machine() == "aarch64" else 0
        else:
            expected = 67 if platform.machine() == "aarch64" else 17
        stage = "SYSCALL_ENTRY"
        for _ in range(32):
            _, status = waitpid_until(child, 0, deadline)
            if not os.WIFSTOPPED(status):
                reaped = True
                return "NO_SYSCALL_STOP"
            if os.WSTOPSIG(status) != signal.SIGTRAP | 0x80:
                check_ptrace(libc.ptrace(PTRACE_SYSCALL, child, None, None))
                continue
            actual = syscall_number_at_entry(child)
            if actual == expected:
                break
            check_ptrace(libc.ptrace(PTRACE_SYSCALL, child, None, None))
        else:
            return "SYSCALL_NOT_REACHED"
        check_ptrace(libc.ptrace(PTRACE_DETACH, child, None, None))
        stage = "BLOCKED"
        blocked_deadline = min(deadline, time.monotonic() + 2)
        while True:
            waited, status = os.waitpid(child, os.WNOHANG)
            if waited == child:
                reaped = True
                data = os.read(result_read, struct.calcsize("qi"))
                ret, err = struct.unpack("qi", data)
                return "EARLY_%s" % errno.errorcode.get(err, ret)
            with open("/proc/%d/stat" % child) as stat_file:
                state = stat_file.read().rsplit(") ", 1)[1].split()[0]
            if state == "S":
                break
            if time.monotonic() >= blocked_deadline:
                return "NOT_BLOCKED_%s" % state
        os.kill(child, signal.SIGUSR1)
        stage = "RESULT"
        ready, _, _ = select.select([result_read], [], [], max(0, deadline - time.monotonic()))
        if not ready:
            return "TIMEOUT"
        data = os.read(result_read, struct.calcsize("qi"))
        ret, err = struct.unpack("qi", data)
        waitpid_until(child, 0, deadline)
        reaped = True
        if ret >= 0:
            return "RET_%d" % ret
        return errno.errorcode.get(err, str(err))
    except OSError as e:
        return "PROBE_%s_ERROR_%d" % (stage, e.errno)
    finally:
        os.close(result_read)
        if not reaped:
            try:
                os.kill(child, signal.SIGKILL)
            except ProcessLookupError:
                pass
            try:
                reap_child(child, time.monotonic() + 1)
            except (ChildProcessError, TimeoutError):
                pass

`

// displayProbe opens the render node in argv[1] and /dev/nvidia-modeset, and
// prints one "key value" line per result.
const displayProbe = displayProbeHelperDefinitions + displayDevInfoProbeInvocation + `
class DRMVersion(ctypes.Structure):
    _fields_ = [("major", ctypes.c_int), ("minor", ctypes.c_int),
                ("patchlevel", ctypes.c_int),
                ("name_len", ctypes.c_size_t), ("name", ctypes.c_void_p),
                ("date_len", ctypes.c_size_t), ("date", ctypes.c_void_p),
                ("desc_len", ctypes.c_size_t), ("desc", ctypes.c_void_p)]

def probe_render_node(path, extended, dev_info_size):
    try:
        fd = os.open(path, os.O_RDWR)
    except OSError as e:
        print("render_open", errno.errorcode[e.errno])
        return
    print("render_open OK")
    probe_dev_info(fd, dev_info_size)

    name = ctypes.create_string_buffer(64)
    version = DRMVersion(name_len=len(name), name=ctypes.addressof(name))
    print("version", ioctl(fd, iowr(0x00, ctypes.sizeof(DRMVersion)), ctypes.byref(version)))
    print("version_name", name.value.decode())
    if extended:
        print("read_interrupted", interrupt_result(fd, "read"))
        print("pread_interrupted", interrupt_result(fd, "pread"))
    os.close(fd)

def probe_modeset():
    try:
        fd = os.open("/dev/nvidia-modeset", os.O_RDWR)
    except OSError as e:
        print("modeset_open", errno.errorcode[e.errno])
        return
    print("modeset_open OK")
    os.close(fd)

probe_render_node(sys.argv[1], True, int(sys.argv[2]))
probe_modeset()
`

// TestReapChildConsumesStopThenSignaled checks that cleanup consumes a pending
// ptrace stop before reaping the child's terminal signal.
func TestReapChildConsumesStopThenSignaled(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Fatalf("display probe requires python3: %v", err)
	}
	probe := displayProbeHelperDefinitions + `
child = 123
events = [(child, (signal.SIGSTOP << 8) | 0x7f), (child, signal.SIGKILL)]
calls = []
def fake_waitpid(pid, options):
    assert pid == child
    assert options == os.WNOHANG
    calls.append(pid)
    return events[len(calls) - 1]
reap_child(child, time.monotonic() + 1, fake_waitpid)
assert len(calls) == 2, "consumed %d wait events, want 2" % len(calls)
print("REAP_SEQUENCE_PASSED")
`
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, python, "-c", probe).CombinedOutput()
	if err != nil {
		t.Fatalf("stopped-then-signaled cleanup probe failed: %v\n%s", err, output)
	}
	if !strings.Contains(string(output), "REAP_SEQUENCE_PASSED") {
		t.Fatalf("cleanup probe did not reach its completion marker:\n%s", output)
	}
	t.Logf("cleanup probe output: %s", strings.TrimSpace(string(output)))
}

// nvidiaRenderNode returns the path of the render node of an NVIDIA GPU on the
// host, or "" if there is none.
func nvidiaRenderNode(t *testing.T) string {
	t.Helper()
	nodes, err := filepath.Glob("/sys/class/drm/renderD*")
	if err != nil {
		t.Fatalf("failed to list render nodes: %v", err)
	}
	for _, node := range nodes {
		vendor, err := os.ReadFile(filepath.Join(node, "device", "vendor"))
		if err != nil {
			continue
		}
		if strings.TrimSpace(string(vendor)) == "0x10de" {
			return filepath.Join("/dev/dri", filepath.Base(node))
		}
	}
	return ""
}

// nvidiaDevInfoSize returns the size of drm_nvidia_get_dev_info_params for the
// host driver version.
func nvidiaDevInfoSize(t *testing.T) int {
	t.Helper()
	versionString, err := nvconf.HostDriverVersion()
	if err != nil {
		t.Fatalf("failed to read host driver version: %v", err)
	}
	version, err := nvconf.DriverVersionFrom(versionString)
	if err != nil {
		t.Fatalf("failed to parse host driver version %q: %v", versionString, err)
	}
	switch major := version.Major(); {
	case major >= 575:
		return 36
	case major >= 550:
		return 32
	case major >= 545:
		return 28
	default:
		return 20
	}
}

// displayProbeValues parses "key value" probe output.
func displayProbeValues(out string) map[string]string {
	values := make(map[string]string)
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if key, value, ok := strings.Cut(line, " "); ok {
			values[key] = value
		}
	}
	return values
}

// otherRenderNodePath returns a render node path other than hostPath.
func otherRenderNodePath(hostPath string) string {
	if hostPath == "/dev/dri/renderD128" {
		return "/dev/dri/renderD129"
	}
	return "/dev/dri/renderD128"
}

// displayAllowed returns true if the runtime's flags allow the display driver
// capability.
func displayAllowed() (bool, error) {
	conf, err := dockerutil.RuntimeConfig()
	if err != nil {
		return false, err
	}
	caps, _, err := nvconf.DriverCapsFromString(conf.NVProxyAllowedDriverCapabilities)
	if err != nil {
		return false, err
	}
	return caps&nvconf.CapDisplay != 0, nil
}

// TestDisplayDevices checks that a container requesting the display capability
// starts, and probes the NVIDIA render node and /dev/nvidia-modeset in it, with
// runc and with gVisor. The render node has a different path in the container,
// so the test does not depend on the host path. The test maps both host devices
// into the container explicitly, since libnvidia-container never provides a
// render node, and requires both devices to open. The probe also checks that
// read and pread block until interrupted under both runc and runsc.
// --expect-gvisor selects the gVisor results, and then the test also fails
// unless the runtime allows
// the display capability.
func TestDisplayDevices(t *testing.T) {
	ctx := context.Background()
	renderNode := nvidiaRenderNode(t)
	if renderNode == "" {
		t.Fatal("no NVIDIA render node on the host, load nvidia-drm")
	}
	if _, err := os.Stat("/dev/nvidia-modeset"); err != nil {
		t.Fatalf("no /dev/nvidia-modeset on the host, run nvidia-modprobe -m: %v", err)
	}
	isGVisor := *expectGVisor
	if isGVisor {
		allowed, err := displayAllowed()
		if err != nil {
			t.Fatalf("failed to read the runtime's arguments: %v", err)
		}
		if !allowed {
			t.Fatal("the runtime does not allow the display capability, install it with --nvproxy-allowed-driver-capabilities=all,display")
		}
	}

	c := dockerutil.MakeContainer(ctx, t)
	defer c.CleanUp(ctx)
	opts, err := dockerutil.GPURunOpts(dockerutil.SniffGPUOpts{
		Capabilities:         "compute,utility,graphics,display",
		DisableSnifferReason: "the sniffer does not know nvidia-drm ioctls",
	})
	if err != nil {
		t.Fatalf("failed to get GPU run options: %v", err)
	}
	opts.Image = "basic/python"
	opts.Entrypoint = []string{"python3"}
	opts.CapAdd = append(opts.CapAdd, "SYS_PTRACE")
	containerRenderNode := otherRenderNodePath(renderNode)
	for _, dev := range []container.DeviceMapping{
		{PathOnHost: renderNode, PathInContainer: containerRenderNode},
		{PathOnHost: "/dev/nvidia-modeset", PathInContainer: "/dev/nvidia-modeset"},
	} {
		dev.CgroupPermissions = "rwm"
		opts.Devices = append(opts.Devices, dev)
	}
	devInfoSize := nvidiaDevInfoSize(t)
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Fatalf("display probe requires python3: %v", err)
	}
	nativeOut, err := exec.Command(python, "-c", displayDevInfoProbe+displayDevInfoProbeInvocation, renderNode, strconv.Itoa(devInfoSize)).CombinedOutput()
	if err != nil {
		t.Fatalf("native GET_DEV_INFO probe failed: %v\n%s", err, nativeOut)
	}
	native := displayProbeValues(string(nativeOut))
	if native["get_dev_info"] != "OK" {
		t.Fatalf("native GET_DEV_INFO = %q, want OK", native["get_dev_info"])
	}
	out, err := c.Run(ctx, opts, "-c", displayProbe, containerRenderNode, strconv.Itoa(devInfoSize))
	if err != nil {
		t.Fatalf("failed to run the probe: %v, output:\n%s", err, out)
	}
	t.Logf("probe output:\n%s", out)
	got := displayProbeValues(out)
	for _, tc := range []struct {
		name string
		// want holds the probe results with runc, and with gVisor if
		// gVisorWant is nil.
		want map[string]string
		// gVisorWant holds the probe results with gVisor, or nil if they are
		// the same as want.
		gVisorWant map[string]string
	}{
		{
			name: "render_node",
			want: map[string]string{
				"render_open":       "OK",
				"get_dev_info":      "OK",
				"version":           "OK",
				"version_name":      "nvidia-drm",
				"read_interrupted":  "EINTR",
				"pread_interrupted": "EINTR",
			},
			gVisorWant: map[string]string{
				"render_open":          "OK",
				"get_dev_info":         "OK",
				"version":              "OK",
				"version_name":         "nvidia-drm",
				"read_interrupted":     "EINTR",
				"pread_interrupted":    "EINTR",
				"supports_alloc":       "0",
				"generic_page_kind":    "0",
				"page_kind_generation": "0",
				"sector_layout":        "0",
				"supports_sync_fd":     "0",
				"supports_semsurf":     "0",
			},
		},
		{
			name: "nvidia_modeset",
			want: map[string]string{
				"modeset_open": "OK",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want := tc.want
			if isGVisor && tc.gVisorWant != nil {
				want = tc.gVisorWant
			}
			for key, value := range want {
				if got[key] != value {
					t.Errorf("%s = %q, want %q", key, got[key], value)
				}
			}
		})
	}
	for _, key := range []string{"gpu_id", "mig_device", "primary_index"} {
		if got[key] != native[key] {
			t.Errorf("%s = %q, want native value %q", key, got[key], native[key])
		}
	}
}
