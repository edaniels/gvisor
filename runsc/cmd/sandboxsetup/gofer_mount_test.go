// Copyright 2024 The gVisor Authors.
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

package sandboxsetup

import (
	"context"
	"errors"
	"fmt"
	"math/bits"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/runsc/config"
	"gvisor.dev/gvisor/runsc/specutils"
)

const (
	privilegedHelperTimeout             = 15 * time.Second
	privilegedHelperCancellationTimeout = 2 * time.Second
	privilegedHelperWaitDelay           = 2 * time.Second
)

// newPrivilegedHelperCommand returns a command with the operational helper
// deadline.
func newPrivilegedHelperCommand(sysProcAttr *syscall.SysProcAttr, name string, args ...string) (*exec.Cmd, context.Context, context.CancelFunc) {
	return newPrivilegedHelperCommandWithTimeout(privilegedHelperTimeout, sysProcAttr, name, args...)
}

// newPrivilegedHelperCommandWithTimeout returns a command whose process group
// is killed when its context expires and whose wait is bounded after cancellation.
func newPrivilegedHelperCommandWithTimeout(timeout time.Duration, sysProcAttr *syscall.SysProcAttr, name string, args ...string) (*exec.Cmd, context.Context, context.CancelFunc) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	cmd := exec.CommandContext(ctx, name, args...)
	if sysProcAttr == nil {
		sysProcAttr = &syscall.SysProcAttr{}
	}
	sysProcAttr.Setpgid = true
	cmd.SysProcAttr = sysProcAttr
	cmd.Cancel = func() error {
		return unix.Kill(-cmd.Process.Pid, unix.SIGKILL)
	}
	cmd.WaitDelay = privilegedHelperWaitDelay
	return cmd, ctx, cancel
}

// finishPrivilegedHelperCommand verifies that the command's process group is
// gone and returns a useful deadline error after the command has been reaped.
func finishPrivilegedHelperCommand(t *testing.T, cmd *exec.Cmd, ctx context.Context, description string, timeout time.Duration, waitErr error) error {
	t.Helper()
	if cmd.Process != nil {
		reapDeadline := time.Now().Add(privilegedHelperWaitDelay)
		for {
			err := unix.Kill(-cmd.Process.Pid, 0)
			if errors.Is(err, unix.ESRCH) {
				break
			}
			if time.Now().After(reapDeadline) {
				t.Errorf("%s process group %d remains after wait: %v", description, cmd.Process.Pid, err)
				break
			}
			time.Sleep(time.Millisecond)
		}
		if err := unix.Kill(cmd.Process.Pid, 0); !errors.Is(err, unix.ESRCH) {
			t.Errorf("%s process %d remains after wait: %v", description, cmd.Process.Pid, err)
		}
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		t.Logf("PRIVILEGED_HELPER_REAPED description=%q", description)
		return fmt.Errorf("%s exceeded %s: %w (wait error: %v)", description, timeout, context.DeadlineExceeded, waitErr)
	}
	return waitErr
}

func TestShouldExposeNvidiaDevice(t *testing.T) {
	tests := []struct {
		name string
		path string
		want bool
	}{
		{name: "nvidiactl", path: "/dev/nvidiactl", want: true},
		{name: "nvidia-uvm", path: "/dev/nvidia-uvm", want: true},
		{name: "nvidia0", path: "/dev/nvidia0", want: true},
		{name: "nvidia1", path: "/dev/nvidia1", want: true},
		{name: "nvidia42", path: "/dev/nvidia42", want: true},
		{name: "nvidia-uvm-tools", path: "/dev/nvidia-uvm-tools", want: true},
		{name: "nvidia capability device", path: "/dev/nvidia-caps/nvidia-cap1", want: false},
		{name: "nvidia IMEX channel", path: "/dev/nvidia-caps-imex-channels/channel1", want: false},
		{name: "nvidia-modeset", path: "/dev/nvidia-modeset", want: false},
		{name: "render node", path: "/dev/dri/renderD128", want: false},
		{name: "not nvidia", path: "/dev/sda", want: false},
		{name: "nvidia prefix but not device", path: "/dev/nvidia-cap1", want: false},
		{name: "empty", path: "", want: false},
	}
	for _, tst := range tests {
		t.Run(tst.name, func(t *testing.T) {
			got := ShouldExposeNvidiaDevice(tst.path)
			if got != tst.want {
				t.Errorf("ShouldExposeNvidiaDevice(%q) = %v, want %v", tst.path, got, tst.want)
			}
		})
	}
}

// TestDevGoferNeedsOrdinaryDirectFS checks donation decisions using an isolated
// verified NVIDIA render node rather than host hardware.
func TestDevGoferNeedsOrdinaryDirectFS(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("mount test requires root")
	}
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
		runtime.UnlockOSThread()
		t.Skipf("cannot create a mount namespace: %v", err)
	}
	if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
		t.Skipf("cannot make the mount namespace private: %v", err)
	}
	hostDev := t.TempDir()
	makeCharDeviceAt(t, filepath.Join(hostDev, "dri/renderD128"), 226, 128)
	mountFakeDevDirectory(t, hostDev)
	devChar := writeSysfsDevChar(t, "226:128", "renderD128", "nvidia")
	sysfs := filepath.Dir(filepath.Dir(devChar))
	if err := unix.Mount(sysfs, "/sys", "", unix.MS_BIND, ""); err != nil {
		t.Skipf("cannot bind the fake sysfs directory: %v", err)
	}
	t.Cleanup(func() {
		if err := unix.Unmount("/sys", unix.MNT_DETACH); err != nil {
			t.Errorf("unmounting the fake sysfs directory failed: %v", err)
		}
	})
	if !IsHostNvidiaRenderNode(226, 128) {
		t.Fatal("fake render node is not verified as an NVIDIA render node")
	}
	render := specs.LinuxDevice{Path: "/dev/dri/renderD128", Type: "c", Major: 226, Minor: 128}
	fifo := specs.LinuxDevice{Path: "/dev/nvidia1", Type: "p"}
	proxy := specs.LinuxDevice{Path: "/dev/nvidia1", Type: "c", Major: 195, Minor: 1}
	imex := specs.LinuxDevice{Path: "/dev/nvidia-caps-imex-channels/channel0", Type: "c", Major: 195, Minor: 2}
	accelerator := specs.LinuxDevice{Path: "/dev/accel0", Type: "c", Major: 10, Minor: 0}
	drmVFIO := specs.LinuxDevice{Path: "/dev/vfio/drm", Type: "c", Major: 226, Minor: 1}
	drmRDMA := specs.LinuxDevice{Path: "/dev/infiniband/uverbs-drm", Type: "c", Major: 226, Minor: 2}
	for _, tc := range []struct {
		name      string
		devices   []specs.LinuxDevice
		tpuProxy  bool
		rdmaProxy bool
		want      bool
	}{
		{name: "render and FIFO", devices: []specs.LinuxDevice{render, fifo}},
		{name: "FIFO only", devices: []specs.LinuxDevice{fifo}, want: true},
		{name: "render and proxy character", devices: []specs.LinuxDevice{render, proxy}, want: true},
		{name: "proxy character", devices: []specs.LinuxDevice{proxy}, want: true},
		{name: "IMEX channel", devices: []specs.LinuxDevice{imex}, want: true},
		{name: "render and IMEX channel", devices: []specs.LinuxDevice{render, imex}},
		{name: "TPU accelerator", devices: []specs.LinuxDevice{accelerator}, tpuProxy: true, want: true},
		{name: "render and DRM proxies", devices: []specs.LinuxDevice{render, drmVFIO, drmRDMA}, tpuProxy: true, rdmaProxy: true},
	} {
		spec := &specs.Spec{
			Process: &specs.Process{Env: []string{"NVIDIA_DRIVER_CAPABILITIES=all"}},
			Linux:   &specs.Linux{Devices: tc.devices},
		}
		conf := &config.Config{NVProxy: true, NVProxyAllowedDriverCapabilities: "display", TPUProxy: tc.tpuProxy, RDMAProxy: tc.rdmaProxy}
		got, err := DevGoferNeedsOrdinaryDirectFS(spec, conf)
		if err != nil {
			t.Fatalf("DevGoferNeedsOrdinaryDirectFS() failed: %v", err)
		}
		if got != tc.want {
			t.Errorf("DevGoferNeedsOrdinaryDirectFS() = %t, want %t", got, tc.want)
		}
		t.Logf("DIRECTFS CLASSIFIER name=%q ordinary=%t", tc.name, got)
	}
}

// TestDevGoferNeedsOrdinaryDirectFSRenderOnly checks that a verified render-only
// private root does not gain ordinary-directory access.
func TestDevGoferNeedsOrdinaryDirectFSRenderOnly(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("mount test requires root")
	}
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
		runtime.UnlockOSThread()
		t.Skipf("cannot create a mount namespace: %v", err)
	}
	if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
		t.Skipf("cannot make the mount namespace private: %v", err)
	}
	hostDev := t.TempDir()
	makeCharDeviceAt(t, filepath.Join(hostDev, "dri/renderD128"), 226, 128)
	mountFakeDevDirectory(t, hostDev)
	devChar := writeSysfsDevChar(t, "226:128", "renderD128", "nvidia")
	sysfs := filepath.Dir(filepath.Dir(devChar))
	if err := unix.Mount(sysfs, "/sys", "", unix.MS_BIND, ""); err != nil {
		t.Skipf("cannot bind the fake sysfs directory: %v", err)
	}
	t.Cleanup(func() {
		if err := unix.Unmount("/sys", unix.MNT_DETACH); err != nil {
			t.Errorf("unmounting the fake sysfs directory failed: %v", err)
		}
	})
	if !IsHostNvidiaRenderNode(226, 128) {
		t.Fatal("fake render node is not verified as an NVIDIA render node")
	}
	render := specs.LinuxDevice{Path: "/dev/dri/renderD128", Type: "c", Major: 226, Minor: 128}
	fifo := specs.LinuxDevice{Path: "/dev/nvidia1", Type: "p"}
	proxy := specs.LinuxDevice{Path: "/dev/nvidia1", Type: "c", Major: 195, Minor: 1}
	imex := specs.LinuxDevice{Path: "/dev/nvidia-caps-imex-channels/channel0", Type: "c", Major: 195, Minor: 2}
	for _, tc := range []struct {
		name    string
		devices []specs.LinuxDevice
		want    bool
	}{
		{name: "render and FIFO", devices: []specs.LinuxDevice{render, fifo}},
		{name: "render and IMEX channel", devices: []specs.LinuxDevice{render, imex}},
		{name: "render and proxy character", devices: []specs.LinuxDevice{render, proxy}, want: true},
	} {
		spec := &specs.Spec{
			Process: &specs.Process{Env: []string{"NVIDIA_DRIVER_CAPABILITIES=all"}},
			Linux:   &specs.Linux{Devices: tc.devices},
		}
		conf := &config.Config{NVProxy: true, NVProxyAllowedDriverCapabilities: "display"}
		got, err := DevGoferNeedsOrdinaryDirectFS(spec, conf)
		if err != nil {
			t.Fatalf("DevGoferNeedsOrdinaryDirectFS() failed: %v", err)
		}
		if got != tc.want {
			t.Errorf("DevGoferNeedsOrdinaryDirectFS() = %t, want %t", got, tc.want)
		}
		t.Logf("RENDER ONLY DIRECTFS name=%q ordinary=%t", tc.name, got)
	}
	spec := &specs.Spec{
		Process: &specs.Process{Env: []string{"NVIDIA_DRIVER_CAPABILITIES=display"}},
		Hooks:   &specs.Hooks{CreateContainer: []specs.Hook{{Path: "/bin/true", Args: []string{"true"}}}},
		Linux:   &specs.Linux{Devices: []specs.LinuxDevice{render}},
	}
	conf := &config.Config{NVProxy: true, NVProxyAllowedDriverCapabilities: "display"}
	before, err := DevGoferNeedsOrdinaryDirectFS(spec, conf)
	if err != nil {
		t.Fatalf("DevGoferNeedsOrdinaryDirectFS() before removal failed: %v", err)
	}
	if before {
		t.Error("render-only pre-hook DirectFS = true, want false")
	}
	spec.Linux.Devices = nil
	after, err := DevGoferNeedsOrdinaryDirectFS(spec, conf)
	if err != nil {
		t.Fatalf("DevGoferNeedsOrdinaryDirectFS() after removal failed: %v", err)
	}
	if !after {
		t.Error("post-removal classifier = false, want true to verify the pre-hook distinction")
	}
	t.Logf("DIRECTFS PREHOOK TRANSPORT before=%t after=%t", before, after)
}

// TestNvidiaRenderNodePathsFollowTheSpecDeviceNumber checks that the gofer
// binds the host render node that has a spec device's number, at the path
// where nvproxy opens it, whatever the device's path in the container, and
// only for DRM character devices with a render node's minor number that the
// host check accepts. The host check also accepts primary and out-of-range
// numbers, so only the device's number keeps those from being bound.
func TestNvidiaRenderNodePathsFollowTheSpecDeviceNumber(t *testing.T) {
	renderNode := func(path string, minor int64) specs.LinuxDevice {
		return specs.LinuxDevice{Path: path, Type: "c", Major: 226, Minor: minor}
	}
	nvidiaHostMinors := []int64{1, 128, 129, 130, 192, 200, 255, 256, 300, 1<<20 - 1, 1 << 20}
	for _, c := range []struct {
		name string
		devs []specs.LinuxDevice
		want []string
	}{
		{
			name: "same path in the container",
			devs: []specs.LinuxDevice{renderNode("/dev/dri/renderD128", 128)},
			want: []string{"/dev/dri/renderD128"},
		},
		{
			name: "host renderD129 at renderD128 in the container",
			devs: []specs.LinuxDevice{renderNode("/dev/dri/renderD128", 129)},
			want: []string{"/dev/dri/renderD129"},
		},
		{
			name: "host render nodes swapped in the container",
			devs: []specs.LinuxDevice{
				renderNode("/dev/dri/renderD128", 129),
				renderNode("/dev/dri/renderD129", 128),
			},
			want: []string{"/dev/dri/renderD129", "/dev/dri/renderD128"},
		},
		{
			name: "render node outside /dev/dri in the container",
			devs: []specs.LinuxDevice{renderNode("/dev/gpu-render", 130)},
			want: []string{"/dev/dri/renderD130"},
		},
		{
			name: "render node with the first extended minor",
			devs: []specs.LinuxDevice{renderNode("/dev/dri/renderD128", 192)},
			want: []string{"/dev/dri/renderD192"},
		},
		{
			name: "render node at the 8-bit boundary",
			devs: []specs.LinuxDevice{renderNode("/dev/dri/renderD255", 255)},
			want: []string{"/dev/dri/renderD255"},
		},
		{
			name: "one host render node at two container paths",
			devs: []specs.LinuxDevice{
				renderNode("/dev/dri/renderD128", 128),
				renderNode("/dev/dri/renderD200", 128),
			},
			want: []string{"/dev/dri/renderD128"},
		},
		{
			name: "render node the host check refuses",
			devs: []specs.LinuxDevice{renderNode("/dev/dri/renderD131", 131)},
		},
		{
			name: "primary node number at a render node path",
			devs: []specs.LinuxDevice{renderNode("/dev/dri/renderD128", 1)},
		},
		{
			name: "render node above the 8-bit minor range",
			devs: []specs.LinuxDevice{renderNode("/dev/dri/renderD256", 256)},
		},
		{
			name: "another minor above the 8-bit range",
			devs: []specs.LinuxDevice{renderNode("/dev/dri/renderD300", 300)},
		},
		{
			name: "largest 20-bit render minor",
			devs: []specs.LinuxDevice{renderNode("/dev/gpu-render", 1<<20-1)},
		},
		{
			name: "minor number beyond the 20-bit range",
			devs: []specs.LinuxDevice{renderNode("/dev/dri/renderD128", 1<<20)},
		},
		{
			name: "unbuffered character device",
			devs: []specs.LinuxDevice{{Path: "/dev/dri/renderD128", Type: "u", Major: 226, Minor: 128}},
			want: []string{"/dev/dri/renderD128"},
		},
		{
			name: "block device with a DRM number",
			devs: []specs.LinuxDevice{{Path: "/dev/dri/renderD128", Type: "b", Major: 226, Minor: 128}},
		},
		{
			name: "not a DRM device",
			devs: []specs.LinuxDevice{{Path: "/dev/dri/renderD128", Type: "c", Major: 195, Minor: 128}},
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			isNvidiaRenderNode := func(major, minor int64) bool {
				return major == 226 && slices.Contains(nvidiaHostMinors, minor)
			}
			got := nvidiaRenderNodePaths(c.devs, isNvidiaRenderNode)
			t.Logf("SETUP DRM MINOR name=%q accepted=%t paths=%v", c.name, len(got) != 0, got)
			if !reflect.DeepEqual(got, c.want) {
				t.Errorf("nvidiaRenderNodePaths(%+v) = %q, want %q", c.devs, got, c.want)
			}
		})
	}
}

// TestNvidiaRenderNodePathsMixedDrivers checks that a mixed GPU spec binds
// only the NVIDIA render node.
func TestNvidiaRenderNodePathsMixedDrivers(t *testing.T) {
	devs := []specs.LinuxDevice{
		{Path: "/dev/dri/renderD128", Type: "c", Major: 226, Minor: 128},
		{Path: "/dev/dri/renderD129", Type: "c", Major: 226, Minor: 129},
		{Path: "/dev/dri/renderD130", Type: "c", Major: 226, Minor: 130},
	}
	isNvidia := func(major, minor int64) bool {
		return major == 226 && minor == 128
	}
	want := []string{"/dev/dri/renderD128"}
	if got := nvidiaRenderNodePaths(devs, isNvidia); !slices.Equal(got, want) {
		t.Errorf("nvidiaRenderNodePaths(mixed NVIDIA, AMD and Intel) = %v, want %v", got, want)
	}
}

// TestNvidiaRenderNodePathsToBindNeedDisplay checks that the gofer binds the
// host render nodes of the spec's DRM devices only when nvproxy is enabled
// with the display capability, and fails if the allowed driver capabilities
// do not parse. The host check accepts every render node.
func TestNvidiaRenderNodePathsToBindNeedDisplay(t *testing.T) {
	for _, c := range []struct {
		name      string
		nvproxy   bool
		caps      string
		requested string
		want      []string
		wantErr   bool
	}{
		{name: "display", nvproxy: true, caps: "graphics,display", want: []string{"/dev/dri/renderD128"}},
		{name: "all and display", nvproxy: true, caps: "all,display", want: []string{"/dev/dri/renderD128"}},
		{name: "without display", nvproxy: true, caps: "all"},
		{name: "display allowed but compute requested", nvproxy: true, caps: "compute,display", requested: "compute"},
		{name: "without nvproxy", nvproxy: false, caps: "graphics,display"},
		{name: "capabilities that do not parse", nvproxy: true, caps: "display,bogus", wantErr: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			conf := &config.Config{NVProxy: c.nvproxy, NVProxyAllowedDriverCapabilities: c.caps}
			requested := c.requested
			if requested == "" {
				requested = "all"
			}
			spec := &specs.Spec{Process: &specs.Process{Env: []string{"NVIDIA_DRIVER_CAPABILITIES=" + requested}}, Linux: &specs.Linux{Devices: []specs.LinuxDevice{
				{Path: "/dev/dri/renderD128", Type: "c", Major: 226, Minor: 128},
			}}}
			got, err := nvidiaRenderNodePathsToBind(spec, conf, func(major, minor int64) bool { return true })
			if gotErr := err != nil; gotErr != c.wantErr {
				t.Fatalf("nvidiaRenderNodePathsToBind() = %v, want error %t", err, c.wantErr)
			}
			if !reflect.DeepEqual(got, c.want) {
				t.Errorf("nvidiaRenderNodePathsToBind() = %q, want %q", got, c.want)
			}
		})
	}
}

// TestNvidiaRenderNodePathsToBindSkipsUnusedDisplay checks that an RDMA-only
// request does not parse or validate unused NVIDIA display capabilities.
func TestNvidiaRenderNodePathsToBindSkipsUnusedDisplay(t *testing.T) {
	conf := &config.Config{NVProxy: true, NVProxyAllowedDriverCapabilities: "compute,utility"}
	spec := &specs.Spec{
		Process: &specs.Process{Env: []string{"NVIDIA_DRIVER_CAPABILITIES=display"}},
		Linux: &specs.Linux{Devices: []specs.LinuxDevice{{
			Path: "/dev/infiniband/uverbs0", Type: "c", Major: 231, Minor: 0,
		}}},
	}
	called := false
	got, err := nvidiaRenderNodePathsToBind(spec, conf, func(int64, int64) bool {
		called = true
		return true
	})
	if err != nil {
		t.Fatalf("nvidiaRenderNodePathsToBind() failed: %v", err)
	}
	if called {
		t.Error("render-node verifier was called for an RDMA-only request")
	}
	if len(got) != 0 {
		t.Errorf("nvidiaRenderNodePathsToBind() = %q, want no paths", got)
	}
}

// TestSetupDevRDMAUsesCanonicalHost checks that no-render RDMA uses the
// canonical host device rather than the inode backing an OCI directory bind.
func TestSetupDevRDMAUsesCanonicalHost(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("mount test requires root")
	}
	runtime.LockOSThread()
	subtestTID := unix.Gettid()
	originalNamespaceFD := -1
	if subtestTID == unix.Getpid() {
		fd, err := unix.Open("/proc/thread-self/ns/mnt", unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Fatalf("opening the main thread mount namespace failed: %v", err)
		}
		originalNamespaceFD = fd
	}
	if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
		if originalNamespaceFD >= 0 {
			_ = unix.Close(originalNamespaceFD)
		}
		runtime.UnlockOSThread()
		t.Skipf("cannot create a mount namespace: %v", err)
	}
	if originalNamespaceFD >= 0 {
		t.Cleanup(func() {
			if err := unix.Setns(originalNamespaceFD, unix.CLONE_NEWNS); err != nil {
				t.Errorf("restoring the main thread mount namespace failed: %v", err)
			}
			if err := unix.Close(originalNamespaceFD); err != nil {
				t.Errorf("closing the main thread mount namespace FD failed: %v", err)
			}
		})
	}
	if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
		t.Skipf("cannot make the mount namespace private: %v", err)
	}
	root := t.TempDir()
	bindDir := t.TempDir()
	bindPath := filepath.Join(bindDir, "uverbs0")
	makeCharDeviceAt(t, bindPath, 1, 3)
	if err := os.Chown(bindPath, 1000, 1000); err != nil {
		t.Fatalf("changing bind ownership failed: %v", err)
	}
	if err := os.Chmod(bindPath, 0600); err != nil {
		t.Fatalf("changing bind mode failed: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(root, "dev/infiniband"), 0755); err != nil {
		t.Fatalf("creating RDMA bind destination failed: %v", err)
	}
	if err := unix.Mount(bindDir, filepath.Join(root, "dev/infiniband"), "", unix.MS_BIND, ""); err != nil {
		t.Fatalf("binding the RDMA directory failed: %v", err)
	}
	t.Cleanup(func() {
		unmountLayers(t, filepath.Join(root, "dev/infiniband/uverbs0"))
		unmountLayers(t, filepath.Join(root, "dev/infiniband"))
	})
	hostDev := t.TempDir()
	hostPath := filepath.Join(hostDev, "infiniband/uverbs0")
	makeCharDeviceAt(t, hostPath, 1, 3)
	if err := os.Chmod(hostPath, 0666); err != nil {
		t.Fatalf("changing canonical host mode failed: %v", err)
	}
	mountFakeDevDirectory(t, hostDev)
	spec := &specs.Spec{
		Mounts: []specs.Mount{{Type: "bind", Source: bindDir, Destination: "/dev/infiniband", Options: []string{"bind"}}},
		Linux: &specs.Linux{Devices: []specs.LinuxDevice{{
			Path: "/dev/infiniband/uverbs0", Type: "c", Major: 1, Minor: 3,
		}}},
	}
	conf := &config.Config{RDMAProxy: true}
	if err := SetupDev(spec, conf, root, "/proc"); err != nil {
		t.Fatalf("SetupDev() failed: %v", err)
	}
	var bindStat, hostStat, gotStat unix.Stat_t
	if err := unix.Stat(bindPath, &bindStat); err != nil {
		t.Fatalf("stat bind inode failed: %v", err)
	}
	if err := unix.Stat(hostPath, &hostStat); err != nil {
		t.Fatalf("stat canonical host inode failed: %v", err)
	}
	if bindStat.Ino == hostStat.Ino {
		t.Fatal("bind and canonical host inodes unexpectedly match")
	}
	if bindStat.Rdev != hostStat.Rdev || bindStat.Mode&unix.S_IFMT != hostStat.Mode&unix.S_IFMT {
		t.Fatal("bind and canonical host device type or number differ")
	}
	if err := unix.Lstat(filepath.Join(root, "dev/infiniband/uverbs0"), &gotStat); err != nil {
		t.Fatalf("stat prepared RDMA device failed: %v", err)
	}
	if gotStat.Ino != hostStat.Ino || gotStat.Uid != hostStat.Uid || gotStat.Gid != hostStat.Gid || gotStat.Mode&07777 != hostStat.Mode&07777 {
		t.Errorf("prepared RDMA device = inode %d uid %d gid %d mode %#o, want canonical inode %d uid %d gid %d mode %#o", gotStat.Ino, gotStat.Uid, gotStat.Gid, gotStat.Mode&07777, hostStat.Ino, hostStat.Uid, hostStat.Gid, hostStat.Mode&07777)
	}
	fd, err := unix.Open(filepath.Join(root, "dev/infiniband/uverbs0"), unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("opening canonical RDMA device failed: %v", err)
	}
	if err := unix.Close(fd); err != nil {
		t.Fatalf("closing canonical RDMA device failed: %v", err)
	}
	t.Logf("RDMA CANONICAL HOST inode=%d uid=%d gid=%d mode=%#o", gotStat.Ino, gotStat.Uid, gotStat.Gid, gotStat.Mode&07777)
}

// TestSetupDevSkipsUnusedDisplay checks that setup without a render root does
// not parse or validate unused NVIDIA display capabilities.
func TestSetupDevSkipsUnusedDisplay(t *testing.T) {
	conf := &config.Config{NVProxy: true, NVProxyAllowedDriverCapabilities: "compute,utility"}
	spec := &specs.Spec{
		Process: &specs.Process{Env: []string{"NVIDIA_DRIVER_CAPABILITIES=display"}},
		Linux:   &specs.Linux{},
	}
	if err := SetupDev(spec, conf, t.TempDir(), "/proc"); err != nil {
		t.Fatalf("SetupDev() without a render root failed: %v", err)
	}
	t.Log("SETUP DEV UNUSED DISPLAY nil")
}

// TestNvidiaRenderNodePathsToBindSkipsNonNvidiaDisplay checks that ownership
// precedes NVIDIA capability validation for a non-NVIDIA render entry.
func TestNvidiaRenderNodePathsToBindSkipsNonNvidiaDisplay(t *testing.T) {
	conf := &config.Config{NVProxy: true, NVProxyAllowedDriverCapabilities: "compute,utility"}
	spec := &specs.Spec{
		Process: &specs.Process{Env: []string{"NVIDIA_DRIVER_CAPABILITIES=display"}},
		Linux: &specs.Linux{Devices: []specs.LinuxDevice{{
			Path: "/dev/dri/renderD128", Type: "c", Major: 226, Minor: 128,
		}}},
	}
	called := false
	got, err := nvidiaRenderNodePathsToBind(spec, conf, func(int64, int64) bool {
		called = true
		return false
	})
	if err != nil {
		t.Fatalf("nvidiaRenderNodePathsToBind() failed for a non-NVIDIA entry: %v", err)
	}
	if !called {
		t.Error("NVIDIA ownership classifier was not consulted")
	}
	if len(got) != 0 {
		t.Errorf("nvidiaRenderNodePathsToBind() = %q, want no paths", got)
	}
}

// TestSetupDevRenderNodeSkipsLegacyAlias checks that a verified render node
// whose guest path matches an NVIDIA frontend device uses only its canonical
// host render node. The legacy path must not be required or mounted.
func TestSetupDevRenderNodeSkipsLegacyAlias(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("mount test requires root")
	}
	for _, c := range []struct {
		name            string
		frontendPresent bool
		skipBeforeSetup bool
	}{
		{name: "legacy path missing"},
		{name: "unrelated frontend present", frontendPresent: true},
		{name: "skip before device setup", skipBeforeSetup: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			runtime.LockOSThread()
			if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
				runtime.UnlockOSThread()
				t.Skipf("cannot create a mount namespace: %v", err)
			}
			// Exiting with the thread locked lets the runtime retire it instead
			// of returning this mount namespace to the scheduler.
			if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
				t.Skipf("cannot make the mount namespace private: %v", err)
			}
			root := t.TempDir()
			hostDev := t.TempDir()
			if err := os.Mkdir(filepath.Join(hostDev, "dri"), 0755); err != nil {
				t.Fatalf("Mkdir(host dri) failed: %v", err)
			}
			if err := unix.Mknod(filepath.Join(hostDev, "dri", "renderD128"), unix.S_IFCHR|0600, int(unix.Mkdev(226, 128))); err != nil {
				if errors.Is(err, unix.EPERM) {
					t.Skip("creating device nodes requires host root")
				}
				t.Fatalf("Mknod(renderD128) failed: %v", err)
			}
			if c.frontendPresent {
				if err := unix.Mknod(filepath.Join(hostDev, "nvidia1"), unix.S_IFCHR|0600, int(unix.Mkdev(195, 1))); err != nil {
					if errors.Is(err, unix.EPERM) {
						t.Skip("creating device nodes requires host root")
					}
					t.Fatalf("Mknod(nvidia1) failed: %v", err)
				}
			}
			devChar := writeSysfsDevChar(t, "226:128", "renderD128", "nvidia")
			t.Cleanup(func() {
				unix.Unmount(filepath.Join(root, "dev", "dri"), unix.MNT_DETACH)
				unix.Unmount(filepath.Join(root, "dev", "nvidia1"), unix.MNT_DETACH)
				unix.Unmount("/dev", unix.MNT_DETACH)
				unix.Unmount("/sys", unix.MNT_DETACH)
			})
			sysfs := filepath.Dir(filepath.Dir(devChar))
			if err := unix.Mount(sysfs, "/sys", "", unix.MS_BIND, ""); err != nil {
				t.Skipf("cannot bind the fake sysfs directory: %v", err)
			}
			if err := unix.Mount(hostDev, "/dev", "", unix.MS_BIND, ""); err != nil {
				t.Skipf("cannot bind the fake host dev directory: %v", err)
			}
			if c.skipBeforeSetup {
				t.Skip("checking cleanup before device setup")
			}
			conf := &config.Config{NVProxy: true, NVProxyAllowedDriverCapabilities: "display"}
			spec := &specs.Spec{Process: &specs.Process{Env: []string{"NVIDIA_DRIVER_CAPABILITIES=all"}}, Linux: &specs.Linux{Devices: []specs.LinuxDevice{
				{Path: "/dev/nvidia1", Type: "c", Major: 226, Minor: 128},
			}}}
			if err := SetupDev(spec, conf, root, "/proc"); err != nil {
				t.Fatalf("SetupDev() with a render node at an NVIDIA alias failed: %v", err)
			}
			canonical := filepath.Join(root, "dev", "dri", "renderD128")
			t.Cleanup(func() {
				if err := unix.Unmount(canonical, unix.MNT_DETACH); err != nil {
					t.Errorf("unmounting canonical render node failed: %v", err)
				}
			})
			var st unix.Stat_t
			if err := unix.Stat(canonical, &st); err != nil {
				t.Fatalf("stat(%q) failed: %v", canonical, err)
			}
			if st.Mode&unix.S_IFMT != unix.S_IFCHR || unix.Major(st.Rdev) != 226 || unix.Minor(st.Rdev) != 128 {
				t.Errorf("canonical node is mode %#o device %d:%d, want character device 226:128", st.Mode, unix.Major(st.Rdev), unix.Minor(st.Rdev))
			}
			if _, err := os.Lstat(filepath.Join(root, "dev", "nvidia1")); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("Lstat(legacy alias) err = %v, want %v", err, os.ErrNotExist)
			}
		})
	}
}

// TestSetupDevGoferRootIncludesNvidiaHookDevices checks that the private dev
// root retains the hook-provided devices used for GPU discovery without
// including unrelated files from the container's dev directory.
func TestSetupDevGoferRootIncludesNvidiaHookDevices(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("mount test requires root")
	}
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
		runtime.UnlockOSThread()
		t.Skipf("cannot create a mount namespace: %v", err)
	}
	if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
		t.Skipf("cannot make the mount namespace private: %v", err)
	}
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "dev"), 0755); err != nil {
		t.Fatalf("Mkdir(dev) failed: %v", err)
	}
	if err := unix.Mknod(filepath.Join(root, "dev", "nvidia1"), unix.S_IFCHR|0600, int(unix.Mkdev(195, 1))); err != nil {
		if errors.Is(err, unix.EPERM) {
			t.Skip("creating device nodes requires host root")
		}
		t.Fatalf("Mknod(nvidia1) failed: %v", err)
	}
	makeCharDeviceAt(t, filepath.Join(root, "dev/nvidia-caps/nvidia-cap1"), 195, 3)
	makeCharDeviceAt(t, filepath.Join(root, "dev/nvidia-caps-imex-channels/channel0"), 195, 4)
	makeCharDeviceAt(t, filepath.Join(root, "dev/nvidia2"), 195, 2)
	for _, path := range []string{
		filepath.Join(root, "dev/nvidia1"),
		filepath.Join(root, "dev/nvidia-caps/nvidia-cap1"),
		filepath.Join(root, "dev/nvidia-caps-imex-channels/channel0"),
	} {
		if err := unix.Mount(path, path, "", unix.MS_BIND, ""); err != nil {
			t.Skipf("cannot bind the selected hook device %q: %v", path, err)
		}
		t.Cleanup(func() {
			if err := unix.Unmount(path, unix.MNT_DETACH); err != nil {
				t.Errorf("unmounting selected hook device %q failed: %v", path, err)
			}
		})
	}
	if err := os.WriteFile(filepath.Join(root, "dev", "unrelated"), nil, 0644); err != nil {
		t.Fatalf("WriteFile(unrelated) failed: %v", err)
	}
	spec := &specs.Spec{
		Process: &specs.Process{Env: []string{"NVIDIA_VISIBLE_DEVICES=all", "NVIDIA_DRIVER_CAPABILITIES=all"}},
		Hooks: &specs.Hooks{CreateContainer: []specs.Hook{
			{Path: "/usr/bin/nvidia-cdi-hook"},
		}},
		Linux: &specs.Linux{},
	}
	conf := &config.Config{NVProxy: true, NVProxyAllowedDriverCapabilities: "all,fabric-imex-mgmt", TestOnlyAllowRunAsCurrentUserWithoutChroot: true}
	devRoot := DevGoferRoot{RootPath: t.TempDir(), FD: -1}
	if err := mountNvidiaHookDevices(spec, conf, root, devRoot.RootPath, "/proc"); err != nil {
		t.Fatalf("mountNvidiaHookDevices() failed: %v", err)
	}
	fd, err := unix.Open(filepath.Join(devRoot.RootPath, "dev"), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("opening private dev directory failed: %v", err)
	}
	devRoot.FD = fd
	t.Cleanup(func() {
		for _, path := range []string{"dev/nvidia1", "dev/nvidia-caps/nvidia-cap1", "dev/nvidia-caps-imex-channels/channel0"} {
			unmountLayers(t, filepath.Join(devRoot.RootPath, path))
		}
		if err := unix.Close(devRoot.FD); err != nil {
			t.Errorf("closing private dev directory failed: %v", err)
		}
	})
	checkDevGoferDevice(t, devRoot.FD, "nvidia1", 195, 1)
	checkDevGoferDevice(t, devRoot.FD, "nvidia-caps/nvidia-cap1", 195, 3)
	checkDevGoferDevice(t, devRoot.FD, "nvidia-caps-imex-channels/channel0", 195, 4)
	if _, err := os.Lstat(filepath.Join(devRoot.RootPath, "dev", "unrelated")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("Lstat(unrelated) err = %v, want %v", err, os.ErrNotExist)
	}
	if _, err := os.Lstat(filepath.Join(devRoot.RootPath, "dev", "nvidia2")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("Lstat(unselected nvidia2) err = %v, want %v", err, os.ErrNotExist)
	}
}

// TestMountNvidiaHookDevicesPinsCheckedDevice checks that replacing the
// preparation directory cannot make the mount check and pinned source select
// different inodes.
func TestMountNvidiaHookDevicesPinsCheckedDevice(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("mount test requires root")
	}
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
		runtime.UnlockOSThread()
		t.Skipf("cannot create a mount namespace: %v", err)
	}
	if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
		t.Skipf("cannot make the mount namespace private: %v", err)
	}
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "dev"), 0755); err != nil {
		t.Fatalf("Mkdir(dev) failed: %v", err)
	}
	makeCharDeviceAt(t, filepath.Join(root, "dev/nvidia0"), 1, 3)
	makeCharDeviceAt(t, filepath.Join(root, "dev/nvidia1"), 1, 5)
	mountedPath := filepath.Join(root, "dev/nvidia0")
	if err := unix.Mount(mountedPath, mountedPath, "", unix.MS_BIND, ""); err != nil {
		t.Skipf("cannot bind the selected device: %v", err)
	}
	t.Cleanup(func() {
		unmountLayers(t, mountedPath)
	})
	conf := &config.Config{TestOnlyAllowRunAsCurrentUserWithoutChroot: true}
	hostDev := t.TempDir()
	makeCharDeviceAt(t, filepath.Join(hostDev, "dri/renderD128"), 226, 128)
	mountFakeDevDirectory(t, hostDev)
	devRoot, err := setupDevGoferRoot(conf, "/proc", t.TempDir(), []string{"/dev/dri/renderD128"})
	if err != nil {
		t.Fatalf("setupDevGoferRoot() failed: %v", err)
	}
	t.Cleanup(func() {
		if err := cleanupDevGoferRoot(&devRoot); err != nil {
			t.Errorf("cleaning up the dev gofer root failed: %v", err)
		}
	})
	shouldExpose := func(path string) bool {
		if path != "/dev/nvidia1" {
			return false
		}
		if err := os.Rename(filepath.Join(root, "dev"), filepath.Join(root, "olddev")); err != nil {
			t.Fatalf("renaming the device directory failed: %v", err)
		}
		if err := os.Mkdir(filepath.Join(root, "dev"), 0755); err != nil {
			t.Fatalf("recreating the device directory failed: %v", err)
		}
		if err := os.Symlink("../olddev/nvidia0", filepath.Join(root, "dev/nvidia1")); err != nil {
			t.Fatalf("linking the replacement device failed: %v", err)
		}
		mountedPath = filepath.Join(root, "olddev/nvidia0")
		return true
	}
	spec := &specs.Spec{Linux: &specs.Linux{}}
	if err := mountNvidiaHookDevicesFromDir(spec, root, devRoot.RootPath, "/proc", "", shouldExpose); err != nil {
		t.Fatalf("mountNvidiaHookDevicesFromDir() failed: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(devRoot.RootPath, "dev/nvidia1")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("Lstat(private nvidia1) err = %v, want %v", err, os.ErrNotExist)
	}
}

// TestSetupDevGoferRootTmpfsBounds checks the byte and inode limits of the
// private dev gofer filesystem, including rejection at the inode boundary.
func TestSetupDevGoferRootTmpfsBounds(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("mount test requires root")
	}
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
		runtime.UnlockOSThread()
		t.Skipf("cannot create a mount namespace: %v", err)
	}
	if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
		t.Skipf("cannot make the mount namespace private: %v", err)
	}
	conf := &config.Config{TestOnlyAllowRunAsCurrentUserWithoutChroot: true}
	hostDev := t.TempDir()
	makeCharDeviceAt(t, filepath.Join(hostDev, "dri/renderD128"), 226, 128)
	mountFakeDevDirectory(t, hostDev)
	devRoot, err := setupDevGoferRoot(conf, "/proc", t.TempDir(), []string{"/dev/dri/renderD128"})
	if err != nil {
		t.Fatalf("setupDevGoferRoot() failed: %v", err)
	}
	t.Cleanup(func() {
		if err := cleanupDevGoferRoot(&devRoot); err != nil {
			t.Errorf("cleaning up the dev gofer root failed: %v", err)
		}
	})
	var statfs unix.Statfs_t
	if err := unix.Statfs(devRoot.RootPath, &statfs); err != nil {
		t.Fatalf("Statfs(dev gofer root) failed: %v", err)
	}
	if got := statfs.Blocks * uint64(statfs.Bsize); got != 16<<20 {
		t.Errorf("dev gofer tmpfs size = %d, want %d", got, 16<<20)
	}
	if statfs.Files != 4096 {
		t.Fatalf("dev gofer tmpfs inode limit = %d, want %d", statfs.Files, 4096)
	}
	channelDir := filepath.Join(devRoot.RootPath, "dev/nvidia-caps-imex-channels")
	if err := os.MkdirAll(channelDir, 0755); err != nil {
		t.Fatalf("MkdirAll(IMEX channels) failed: %v", err)
	}
	if err := os.WriteFile(filepath.Join(devRoot.RootPath, "dev/nvidiactl"), nil, 0644); err != nil {
		t.Fatalf("WriteFile(nvidiactl) failed: %v", err)
	}
	if err := unix.Statfs(devRoot.RootPath, &statfs); err != nil {
		t.Fatalf("Statfs(dev gofer root) failed: %v", err)
	}
	if statfs.Ffree < 2048 {
		t.Fatalf("dev gofer tmpfs free inodes = %d, want room for 2048 IMEX channels", statfs.Ffree)
	}
	for i := 0; i < int(statfs.Ffree); i++ {
		if err := os.WriteFile(filepath.Join(channelDir, fmt.Sprintf("channel%d", i)), nil, 0644); err != nil {
			t.Fatalf("WriteFile(channel%d) failed before the inode boundary: %v", i, err)
		}
	}
	if err := unix.Statfs(devRoot.RootPath, &statfs); err != nil {
		t.Fatalf("Statfs(dev gofer root) failed: %v", err)
	}
	if statfs.Ffree != 0 {
		t.Fatalf("dev gofer tmpfs free inodes = %d after filling the boundary, want 0", statfs.Ffree)
	}
	if err := os.WriteFile(filepath.Join(channelDir, "channel-overflow"), nil, 0644); !errors.Is(err, unix.ENOSPC) {
		t.Fatalf("WriteFile(channel-overflow) = %v, want ENOSPC", err)
	}
}

// TestSetupRootFSNoCreateHookPopulatesDevGofer checks that spec-selected
// devices use canonical host backing without private render mounts.
func TestSetupRootFSNoCreateHookPopulatesDevGofer(t *testing.T) {
	for _, c := range []struct {
		name      string
		path      string
		configure func(*config.Config)
	}{
		{name: "NVIDIA", path: "/dev/nvidia1", configure: func(conf *config.Config) { conf.NVProxy = true }},
		{name: "TPU", path: "/dev/vfio/0", configure: func(conf *config.Config) { conf.TPUProxy = true }},
		{name: "RDMA", path: "/dev/infiniband/uverbs0", configure: func(conf *config.Config) { conf.RDMAProxy = true }},
	} {
		t.Run(c.name, func(t *testing.T) {
			if os.Geteuid() != 0 {
				t.Skip("mount test requires root")
			}
			runtime.LockOSThread()
			if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
				runtime.UnlockOSThread()
				t.Skipf("cannot create a mount namespace: %v", err)
			}
			if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
				t.Skipf("cannot make the mount namespace private: %v", err)
			}
			root := t.TempDir()
			hostDev := t.TempDir()
			hostPath := filepath.Join(hostDev, strings.TrimPrefix(c.path, "/dev/"))
			makeCharDeviceAt(t, hostPath, 1, 3)
			mountFakeDevDirectory(t, hostDev)
			bindDir := t.TempDir()
			bindPath := filepath.Join(bindDir, filepath.Base(c.path))
			makeCharDeviceAt(t, bindPath, 1, 3)
			spec := &specs.Spec{
				Root:    &specs.Root{Path: root},
				Process: &specs.Process{Env: []string{"NVIDIA_DRIVER_CAPABILITIES=all"}},
				Mounts: []specs.Mount{{
					Type: "bind", Source: bindDir, Destination: filepath.Dir(c.path), Options: []string{"bind"},
				}},
				Linux: &specs.Linux{Devices: []specs.LinuxDevice{
					{Path: c.path, Type: "c", Major: 1, Minor: 3},
				}},
			}
			conf := &config.Config{TestOnlyAllowRunAsCurrentUserWithoutChroot: true}
			c.configure(conf)
			rootfsConf := specutils.GoferMountConf{Lower: specutils.Lisafs, Upper: specutils.NoOverlay}
			devRoot := DevGoferRoot{FD: -1}
			bundleDir := t.TempDir()
			t.Cleanup(func() {
				if err := cleanupDevGoferRoot(&devRoot); err != nil {
					t.Errorf("cleaning up the dev gofer root failed: %v", err)
				}
			})
			t.Cleanup(func() {
				unmountLayers(t, filepath.Join(root, c.path))
				unmountLayers(t, filepath.Join(root, filepath.Dir(c.path)))
				unmountPreparedRoot(t, root)
			})
			if err := SetupRootFS(spec, conf, []specutils.GoferMountConf{rootfsConf, rootfsConf}, 0, &devRoot, nil, nil, nil, "test", bundleDir); err != nil {
				t.Fatalf("SetupRootFS() without a CreateContainer hook failed: %v", err)
			}
			if devRoot.FD != -1 || devRoot.RootPath != "" || devRoot.maskedRootPath != "" {
				t.Errorf("dev gofer root = %+v, want no private render backing", devRoot)
			}
			if entries, err := filepath.Glob(filepath.Join(bundleDir, "dev-gofer-*")); err != nil || len(entries) != 0 {
				t.Errorf("private dev-gofer mounts = %v, %v, want none", entries, err)
			}
			fd, err := unix.Open(filepath.Join(root, c.path), unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
			if err != nil {
				t.Fatalf("opening the ordinary prepared device failed: %v", err)
			}
			n, err := unix.Read(fd, make([]byte, 1))
			if closeErr := unix.Close(fd); closeErr != nil {
				t.Fatalf("closing the ordinary prepared device failed: %v", closeErr)
			}
			if err != nil || n != 0 {
				t.Errorf("Read(ordinary null device) = %d, %v, want 0, nil", n, err)
			}
			var bindStat, hostStat, ordinaryStat unix.Stat_t
			if err := unix.Stat(bindPath, &bindStat); err != nil {
				t.Fatalf("stat directory-bound device failed: %v", err)
			}
			if err := unix.Stat(hostPath, &hostStat); err != nil {
				t.Fatalf("stat canonical host device failed: %v", err)
			}
			if err := unix.Stat(filepath.Join(root, c.path), &ordinaryStat); err != nil {
				t.Fatalf("stat ordinary prepared device failed: %v", err)
			}
			if ordinaryStat.Dev != hostStat.Dev || ordinaryStat.Ino != hostStat.Ino {
				t.Errorf("ordinary device backing = dev %d inode %d, want canonical host dev %d inode %d", ordinaryStat.Dev, ordinaryStat.Ino, hostStat.Dev, hostStat.Ino)
			}
			if ordinaryStat.Dev == bindStat.Dev && ordinaryStat.Ino == bindStat.Ino {
				t.Error("ordinary device retained directory-bound backing without render selection")
			}
			if _, err := os.Lstat(filepath.Join(root, "dev/dri/renderD128")); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("render node is authorized, Lstat err = %v, want ENOENT", err)
			}
		})
	}
}

// TestPopulateDevGoferDevicesMountInfoScaling checks mountinfo reuse when mount
// IDs are available and correct mounts through the mountinfo and fdinfo fallback.
func TestPopulateDevGoferDevicesMountInfoScaling(t *testing.T) {
	for _, tc := range []struct {
		name         string
		clearMountID bool
	}{
		{name: "mount IDs"},
		{name: "mountinfo fdinfo fallback", clearMountID: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testPopulateDevGoferDevicesMountInfoScaling(t, tc.clearMountID)
		})
	}
}

func testPopulateDevGoferDevicesMountInfoScaling(t *testing.T, clearMountID bool) {
	if os.Geteuid() != 0 {
		t.Skip("mount test requires root")
	}
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
		runtime.UnlockOSThread()
		t.Skipf("cannot create a mount namespace: %v", err)
	}
	if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
		t.Skipf("cannot make the mount namespace private: %v", err)
	}
	oldStatx := statx
	statx = func(dirFD int, path string, flags int, mask int, st *unix.Statx_t) error {
		if err := oldStatx(dirFD, path, flags, mask, st); err != nil {
			return err
		}
		if clearMountID {
			st.Mask &^= unix.STATX_MNT_ID
		}
		return nil
	}
	t.Cleanup(func() { statx = oldStatx })
	const deviceCount = 32
	devices := make([]PreparedDevice, 0, deviceCount)
	specDevices := make([]specs.LinuxDevice, 0, deviceCount)
	for i := range deviceCount {
		path := fmt.Sprintf("/dev/nvidia%d", i)
		devices = append(devices, PreparedDevice{Path: path, Major: 1, Minor: 3})
		specDevices = append(specDevices, specs.LinuxDevice{Path: path, Type: "c", Major: 1, Minor: 3})
	}
	makeRoots := func() (string, string) {
		root := t.TempDir()
		privateRoot := t.TempDir()
		for _, dev := range devices {
			preparedPath := filepath.Join(root, dev.Path)
			makeCharDeviceAt(t, preparedPath, 1, 3)
			if err := unix.Mount(preparedPath, preparedPath, "", unix.MS_BIND, ""); err != nil {
				t.Skipf("cannot bind %q: %v", dev.Path, err)
			}
			t.Cleanup(func() {
				unmountLayers(t, preparedPath)
				unmountLayers(t, filepath.Join(privateRoot, dev.Path))
			})
		}
		return root, privateRoot
	}
	referenceRoot, referencePrivate := makeRoots()
	cachedRoot, cachedPrivate := makeRoots()
	var probeStat unix.Statx_t
	mountIDAvailable := false
	if err := statx(unix.AT_FDCWD, filepath.Join(referenceRoot, devices[0].Path), 0, unix.STATX_MNT_ID, &probeStat); err != nil {
		if !errors.Is(err, unix.EINVAL) {
			t.Fatalf("probing statx mount IDs failed: %v", err)
		}
	} else {
		mountIDAvailable = probeStat.Mask&unix.STATX_MNT_ID != 0
	}
	if clearMountID && mountIDAvailable {
		t.Fatal("clearing STATX_MNT_ID left the mount-ID probe available")
	}
	t.Logf("statx mount IDs available: %t", mountIDAvailable)
	oldReadMountInfo := readMountInfo
	reads := 0
	readMountInfo = func(procPath string) ([]byte, error) {
		reads++
		return oldReadMountInfo(procPath)
	}
	t.Cleanup(func() { readMountInfo = oldReadMountInfo })
	for _, dev := range devices {
		if err := mountPreparedDevice(dev.Path, referenceRoot, referencePrivate, "/proc", dev.Major, dev.Minor); err != nil {
			t.Fatalf("reference mountPreparedDevice(%q) failed: %v", dev.Path, err)
		}
	}
	referenceReads := reads
	reads = 0
	spec := &specs.Spec{
		Process: &specs.Process{Env: []string{"NVIDIA_DRIVER_CAPABILITIES=all"}},
		Linux:   &specs.Linux{Devices: specDevices},
	}
	renderNodePaths := []string{"/dev/dri/renderD128"}
	if err := populateDevGoferDevices(spec, &config.Config{NVProxy: true}, cachedRoot, cachedPrivate, "/proc", renderNodePaths); err != nil {
		t.Fatalf("populateDevGoferDevices() failed: %v", err)
	}
	cachedReads := reads
	wantCachedReads := 1
	if !mountIDAvailable {
		wantCachedReads = 2 * deviceCount
	}
	if referenceReads != 2*deviceCount {
		t.Errorf("reference used %d mountinfo reads, want %d", referenceReads, 2*deviceCount)
	}
	if cachedReads != wantCachedReads {
		t.Errorf("batched setup used %d mountinfo reads, want %d", cachedReads, wantCachedReads)
	}
	t.Logf("mountinfo reads: reference=%d batched=%d", referenceReads, cachedReads)
	for _, dev := range devices {
		for _, root := range []string{referencePrivate, cachedPrivate} {
			fd, err := unix.Open(filepath.Join(root, "dev"), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
			if err != nil {
				t.Fatalf("opening private dev directory failed: %v", err)
			}
			checkDevGoferDevice(t, fd, strings.TrimPrefix(dev.Path, "/dev/"), 1, 3)
			if err := unix.Close(fd); err != nil {
				t.Fatalf("closing private dev directory failed: %v", err)
			}
			checkDevGoferMountCount(t, DevGoferRoot{RootPath: root}, dev.Path, 1)
		}
	}

	reads = 0
	if err := setupPathSelectedDevices(spec, &config.Config{NVProxy: true}, cachedRoot, "/proc", renderNodePaths); err != nil {
		t.Fatalf("setupPathSelectedDevices() failed: %v", err)
	}
	preparationReads := reads
	reads = 0
	discovered, err := scanPreparedDevices(spec, &config.Config{NVProxy: true}, cachedRoot, "/proc", renderNodePaths)
	if err != nil {
		t.Fatalf("discoverPreparedDevices() failed: %v", err)
	}
	discoveryReads := reads
	if len(discovered) != deviceCount {
		t.Errorf("discovered %d devices, want %d", len(discovered), deviceCount)
	}
	reads = 0
	hookPrivate := t.TempDir()
	if err := mountNvidiaHookDevicesFromDir(&specs.Spec{Linux: &specs.Linux{}}, cachedRoot, hookPrivate, "/proc", "", func(string) bool { return true }); err != nil {
		t.Fatalf("mountNvidiaHookDevicesFromDir() failed: %v", err)
	}
	hookPopulationReads := reads
	wantHookPopulationReads := 1
	if !mountIDAvailable {
		wantHookPopulationReads = 2*deviceCount + 1
	}
	if preparationReads != 1 {
		t.Errorf("preparation used %d mountinfo reads, want 1", preparationReads)
	}
	if discoveryReads != 1 {
		t.Errorf("discovery used %d mountinfo reads, want 1", discoveryReads)
	}
	if hookPopulationReads != wantHookPopulationReads {
		t.Errorf("hook-only population used %d mountinfo reads, want %d", hookPopulationReads, wantHookPopulationReads)
	}
	t.Logf("mountinfo reads: preparation=%d discovery=%d hookPopulation=%d", preparationReads, discoveryReads, hookPopulationReads)
	hookFD, err := unix.Open(filepath.Join(hookPrivate, "dev"), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("opening hook-only private dev directory failed: %v", err)
	}
	defer unix.Close(hookFD)
	for _, dev := range devices {
		checkDevGoferDevice(t, hookFD, strings.TrimPrefix(dev.Path, "/dev/"), 1, 3)
		t.Cleanup(func() { unmountLayers(t, filepath.Join(hookPrivate, dev.Path)) })
	}
}

// TestSetupRootFSNoCreateHookSkipsFIFOProxyPath checks that a valid FIFO at a
// proxy path does not create private render backing.
func TestSetupRootFSNoCreateHookSkipsFIFOProxyPath(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("mount test requires root")
	}
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
		runtime.UnlockOSThread()
		t.Skipf("cannot create a mount namespace: %v", err)
	}
	if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
		t.Skipf("cannot make the mount namespace private: %v", err)
	}
	root := t.TempDir()
	hostDev := t.TempDir()
	if err := unix.Mkfifo(filepath.Join(hostDev, "nvidiactl"), 0644); err != nil {
		t.Fatalf("Mkfifo(nvidiactl) failed: %v", err)
	}
	mountFakeDevDirectory(t, hostDev)
	spec := &specs.Spec{
		Root:    &specs.Root{Path: root},
		Process: &specs.Process{Env: []string{"NVIDIA_DRIVER_CAPABILITIES=all"}},
		Linux: &specs.Linux{Devices: []specs.LinuxDevice{{
			Path: "/dev/nvidiactl", Type: "p", Major: 0, Minor: 0,
		}}},
	}
	conf := &config.Config{NVProxy: true, TestOnlyAllowRunAsCurrentUserWithoutChroot: true}
	rootfsConf := specutils.GoferMountConf{Lower: specutils.Lisafs, Upper: specutils.NoOverlay}
	devRoot := DevGoferRoot{FD: -1}
	t.Cleanup(func() {
		if err := cleanupDevGoferRoot(&devRoot); err != nil {
			t.Errorf("cleaning up the dev gofer root failed: %v", err)
		}
	})
	t.Cleanup(func() { unmountPreparedRoot(t, root) })
	if err := SetupRootFS(spec, conf, []specutils.GoferMountConf{rootfsConf}, 0, &devRoot, nil, nil, nil, "test", t.TempDir()); err != nil {
		t.Fatalf("SetupRootFS() with a FIFO failed: %v", err)
	}
	if devRoot.FD != -1 || devRoot.RootPath != "" || devRoot.maskedRootPath != "" {
		t.Errorf("dev gofer root = %+v, want no private render backing", devRoot)
	}
}

// TestMakePreparedDeviceMountIndependentUsesPinnedMount checks that NODEV
// changes affect the validated character mount, not a swapped directory mount.
func TestMakePreparedDeviceMountIndependentUsesPinnedMount(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("mount test requires root")
	}
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
		runtime.UnlockOSThread()
		t.Skipf("cannot create a mount namespace: %v", err)
	}
	if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
		t.Skipf("cannot make the mount namespace private: %v", err)
	}
	root := t.TempDir()
	path := filepath.Join(root, "dev/nvidia1")
	makeCharDeviceAt(t, path, 1, 3)
	if err := unix.Mount(path, path, "", unix.MS_BIND, ""); err != nil {
		t.Skipf("cannot bind the character device: %v", err)
	}
	otherParent := filepath.Join(root, "other")
	other := filepath.Join(otherParent, "nvidia1")
	if err := os.MkdirAll(other, 0755); err != nil {
		t.Fatalf("MkdirAll(other/nvidia1) failed: %v", err)
	}
	if err := unix.Mount(otherParent, otherParent, "", unix.MS_BIND, ""); err != nil {
		t.Skipf("cannot bind the parent directory: %v", err)
	}
	if err := unix.Mount(other, other, "", unix.MS_BIND, ""); err != nil {
		t.Skipf("cannot bind the replacement directory: %v", err)
	}
	if err := unix.Mount("", other, "", unix.MS_REMOUNT|unix.MS_BIND|unix.MS_NODEV|unix.MS_RELATIME, ""); err != nil {
		t.Fatalf("cannot remount the replacement directory NODEV: %v", err)
	}
	t.Cleanup(func() {
		unmountLayers(t, filepath.Join(root, "dev"))
		unmountLayers(t, path)
		unmountLayers(t, otherParent)
	})
	var before unix.Statfs_t
	if err := unix.Statfs(other, &before); err != nil {
		t.Fatalf("Statfs(%q) failed: %v", other, err)
	}
	if before.Flags&unix.ST_NODEV == 0 {
		t.Fatal("directory bind is not NODEV")
	}
	srcFD, err := openBeneath(root, "/dev/nvidia1", unix.O_PATH|unix.O_CLOEXEC)
	if err != nil {
		t.Fatalf("opening prepared device failed: %v", err)
	}
	defer unix.Close(srcFD)
	swapped := false
	oldStatfs := statfs
	statfs = func(path string, st *unix.Statfs_t) error {
		if swapped {
			return oldStatfs(path, st)
		}
		swapped = true
		if err := unix.Mount(otherParent, filepath.Join(root, "dev"), "", unix.MS_MOVE, ""); err != nil {
			return err
		}
		return oldStatfs(path, st)
	}
	t.Cleanup(func() { statfs = oldStatfs })
	if err := makePreparedDeviceMountIndependent(srcFD, "/dev/nvidia1", root, "/proc"); err != nil {
		t.Fatalf("makePreparedDeviceMountIndependent() failed: %v", err)
	}
	if !swapped {
		t.Fatal("parent mount swap did not run")
	}
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil {
		t.Fatalf("Statfs(%q) failed: %v", path, err)
	}
	if st.Flags&unix.ST_NODEV == 0 {
		t.Error("replacement directory mount lost NODEV")
	}
}

// TestMountPinnedCharDeviceFDClearsDestinationNodev checks that a private
// clone clears destination NODEV without relaxing the source mount.
func TestMountPinnedCharDeviceFDClearsDestinationNodev(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("mount test requires root")
	}
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
		runtime.UnlockOSThread()
		t.Skipf("cannot create a mount namespace: %v", err)
	}
	if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
		t.Skipf("cannot make the mount namespace private: %v", err)
	}
	source := filepath.Join(t.TempDir(), "null")
	if err := os.WriteFile(source, nil, 0644); err != nil {
		t.Fatalf("WriteFile(source) failed: %v", err)
	}
	if err := unix.Mount("/dev/null", source, "", unix.MS_BIND, ""); err != nil {
		t.Skipf("cannot bind /dev/null: %v", err)
	}
	destination := filepath.Join(t.TempDir(), "null")
	t.Cleanup(func() {
		unmountLayers(t, source)
		unmountLayers(t, destination)
	})
	if err := unix.Mount("", source, "", unix.MS_REMOUNT|unix.MS_BIND|unix.MS_NODEV|unix.MS_RELATIME, ""); err != nil {
		if errors.Is(err, unix.EPERM) {
			t.Skipf("cannot remount source NODEV: %v", err)
		}
		t.Fatalf("cannot remount source NODEV: %v", err)
	}
	srcFD, err := unix.Open(source, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("opening source failed: %v", err)
	}
	if err := mountPinnedCharDeviceFD(srcFD, destination, "/proc"); err != nil {
		t.Fatalf("mountPinnedCharDeviceFD() failed: %v", err)
	}
	var sourceStats unix.Statfs_t
	if err := unix.Statfs(source, &sourceStats); err != nil {
		t.Fatalf("Statfs(source) failed: %v", err)
	}
	if sourceStats.Flags&unix.ST_NODEV == 0 {
		t.Error("source mount lost NODEV")
	}
	var destinationStats unix.Statfs_t
	if err := unix.Statfs(destination, &destinationStats); err != nil {
		t.Fatalf("Statfs(destination) failed: %v", err)
	}
	if destinationStats.Flags&unix.ST_NODEV != 0 {
		t.Error("destination mount retains NODEV")
	}
	fd, err := unix.Open(destination, unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("opening destination /dev/null failed: %v", err)
	}
	if err := unix.Close(fd); err != nil {
		t.Fatalf("closing destination /dev/null failed: %v", err)
	}
}

// TestMountPinnedCharDeviceFDRejectsParentSymlinkSwap checks that destination
// reopen cannot clear NODEV on an unrelated mount after a parent symlink swap.
func TestMountPinnedCharDeviceFDRejectsParentSymlinkSwap(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("mount test requires root")
	}
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
		runtime.UnlockOSThread()
		t.Skipf("cannot create a mount namespace: %v", err)
	}
	if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
		t.Skipf("cannot make the mount namespace private: %v", err)
	}
	root := t.TempDir()
	source := filepath.Join(t.TempDir(), "null")
	makeCharDeviceAt(t, source, 1, 3)
	otherRoot := t.TempDir()
	other := filepath.Join(otherRoot, "x")
	if err := os.MkdirAll(other, 0755); err != nil {
		t.Fatalf("creating the unrelated mount directory failed: %v", err)
	}
	if err := unix.Mount(other, other, "", unix.MS_BIND, ""); err != nil {
		t.Skipf("binding the unrelated directory failed: %v", err)
	}
	if err := unix.Mount("", other, "", unix.MS_REMOUNT|unix.MS_BIND|unix.MS_NODEV|unix.MS_RELATIME, ""); err != nil {
		t.Fatalf("remounting the unrelated directory NODEV failed: %v", err)
	}
	t.Cleanup(func() {
		unmountLayers(t, filepath.Join(root, "p-old", "x"))
		unmountLayers(t, other)
	})
	oldOpenMountDestination := openMountDestination
	swapped := false
	openMountDestination = func(dst string) (int, error) {
		if swapped {
			return oldOpenMountDestination(dst)
		}
		swapped = true
		if err := os.Rename(filepath.Join(root, "p"), filepath.Join(root, "p-old")); err != nil {
			return -1, err
		}
		if err := os.Symlink(otherRoot, filepath.Join(root, "p")); err != nil {
			return -1, err
		}
		return oldOpenMountDestination(dst)
	}
	t.Cleanup(func() { openMountDestination = oldOpenMountDestination })
	srcFD, err := unix.Open(source, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("opening source failed: %v", err)
	}
	err = mountPinnedCharDeviceFD(srcFD, filepath.Join(root, "p", "x"), "/proc")
	if err == nil {
		t.Error("mountPinnedCharDeviceFD() succeeded after the parent symlink swap")
	}
	if !swapped {
		t.Fatal("parent symlink swap did not run")
	}
	var st unix.Statfs_t
	if err := unix.Statfs(other, &st); err != nil {
		t.Fatalf("Statfs(%q) failed: %v", other, err)
	}
	if st.Flags&unix.ST_NODEV == 0 {
		t.Error("unrelated directory mount lost NODEV")
	}
	t.Logf("PARENT SYMLINK RACE err=%v otherNodev=%t", err, st.Flags&unix.ST_NODEV != 0)
}

// TestMountHostDeviceRejectsDestinationRename checks that a destination rename
// cannot clear NODEV on a replacement directory mount.
func TestMountHostDeviceRejectsDestinationRename(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("mount test requires root")
	}
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
		runtime.UnlockOSThread()
		t.Skipf("cannot create a mount namespace: %v", err)
	}
	if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
		t.Skipf("cannot make the mount namespace private: %v", err)
	}
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "dev"), 0755); err != nil {
		t.Fatalf("MkdirAll(dev) failed: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "dev/null"), nil, 0644); err != nil {
		t.Fatalf("WriteFile(dev/null) failed: %v", err)
	}
	peer := filepath.Join(root, "peer")
	peerMount := filepath.Join(peer, "null")
	if err := os.MkdirAll(peerMount, 0755); err != nil {
		t.Fatalf("MkdirAll(peer/null) failed: %v", err)
	}
	if err := unix.Mount(peerMount, peerMount, "", unix.MS_BIND, ""); err != nil {
		t.Skipf("binding the peer directory failed: %v", err)
	}
	t.Cleanup(func() {
		unmountLayers(t, filepath.Join(root, "saved/null"))
		unmountLayers(t, filepath.Join(root, "dev/null"))
		unmountLayers(t, filepath.Join(root, "peer/null"))
		unmountLayers(t, peerMount)
		unmountLayers(t, peer)
	})
	if err := unix.Mount("", peerMount, "", unix.MS_REMOUNT|unix.MS_BIND|unix.MS_NODEV|unix.MS_RELATIME, ""); err != nil {
		if errors.Is(err, unix.EPERM) {
			t.Skipf("remounting the peer directory NODEV is not permitted: %v", err)
		}
		t.Fatalf("remounting the peer directory NODEV failed: %v", err)
	}
	oldStatfs := statfs
	swapped := false
	statfs = func(path string, st *unix.Statfs_t) error {
		if swapped {
			return oldStatfs(path, st)
		}
		swapped = true
		if err := os.Rename(filepath.Join(root, "dev"), filepath.Join(root, "saved")); err != nil {
			return err
		}
		if err := os.Rename(peer, filepath.Join(root, "dev")); err != nil {
			return err
		}
		return oldStatfs(path, st)
	}
	t.Cleanup(func() { statfs = oldStatfs })
	err := mountHostDevice("/dev/null", root, "/proc")
	if err == nil {
		t.Error("mountHostDevice() succeeded after the destination directory rename")
	}
	if !swapped {
		t.Fatal("destination directory rename did not run")
	}
	var peerStats unix.Statfs_t
	if err := unix.Statfs(filepath.Join(root, "dev/null"), &peerStats); err != nil {
		t.Fatalf("Statfs(replacement directory) failed: %v", err)
	}
	peerNodev := peerStats.Flags&unix.ST_NODEV != 0
	if !peerNodev {
		t.Error("replacement directory mount lost NODEV")
	}
	t.Logf("HOST DEVICE DESTINATION RACE err=%v peerNodev=%t swapped=%t", err, peerNodev, swapped)
}

// TestSetupRootFSPreservesDeviceMountIndependence checks that a spec device
// remains openable after a read-only root remount applies nodev.
func TestSetupRootFSPreservesDeviceMountIndependence(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("mount test requires root")
	}
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
		runtime.UnlockOSThread()
		t.Skipf("cannot create a mount namespace: %v", err)
	}
	if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
		t.Skipf("cannot make the mount namespace private: %v", err)
	}
	root := t.TempDir()
	makeCharDeviceAt(t, filepath.Join(root, "dev/nvidiactl"), 1, 3)
	hostDev := t.TempDir()
	makeCharDeviceAt(t, filepath.Join(hostDev, "nvidiactl"), 1, 3)
	mountFakeDevDirectory(t, hostDev)
	spec := &specs.Spec{
		Root:    &specs.Root{Path: root, Readonly: true},
		Process: &specs.Process{Env: []string{"NVIDIA_DRIVER_CAPABILITIES=all"}},
		Linux: &specs.Linux{Devices: []specs.LinuxDevice{
			{Path: "/dev/nvidiactl", Type: "c", Major: 1, Minor: 3},
		}},
	}
	conf := &config.Config{NVProxy: true, TestOnlyAllowRunAsCurrentUserWithoutChroot: true}
	rootfsConf := specutils.GoferMountConf{Lower: specutils.Lisafs, Upper: specutils.NoOverlay}
	devRoot := DevGoferRoot{FD: -1}
	t.Cleanup(func() {
		if err := cleanupDevGoferRoot(&devRoot); err != nil {
			t.Errorf("cleaning up the dev gofer root failed: %v", err)
		}
	})
	t.Cleanup(func() {
		unmountLayers(t, filepath.Join(root, "dev/nvidiactl"))
		unmountPreparedRoot(t, root)
	})
	bundleDir := t.TempDir()
	if err := SetupRootFS(spec, conf, []specutils.GoferMountConf{rootfsConf}, 0, &devRoot, nil, nil, nil, "test", bundleDir); err != nil {
		t.Fatalf("SetupRootFS() failed: %v", err)
	}
	if devRoot.FD != -1 || devRoot.RootPath != "" || devRoot.maskedRootPath != "" {
		t.Errorf("dev gofer root = %+v, want no private render backing", devRoot)
	}
	entries, err := filepath.Glob(filepath.Join(bundleDir, "dev-gofer-*"))
	if err != nil || len(entries) != 0 {
		t.Fatalf("private dev-gofer mounts = %v, %v, want none", entries, err)
	}
	fd, err := unix.Open(filepath.Join(root, "dev/nvidiactl"), unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("opening ordinary nvidiactl after the read-only root remount failed: %v", err)
	}
	if err := unix.Close(fd); err != nil {
		t.Fatalf("closing nvidiactl failed: %v", err)
	}
}

const lockedNodevBlockEnvironment = "GOFER_LOCKED_NODEV_BLOCK"

// runLockedNodevChild runs the locked-nodev fixture in a bounded namespace and
// returns its output and wait error.
func runLockedNodevChild(t *testing.T, hostDev, root string, extraEnv ...string) ([]byte, error) {
	t.Helper()
	cmd, ctx, cancel := newPrivilegedHelperCommand(&syscall.SysProcAttr{
		Cloneflags: unix.CLONE_NEWUSER | unix.CLONE_NEWNS,
		UidMappings: []syscall.SysProcIDMap{
			{ContainerID: 0, HostID: os.Getuid(), Size: 1},
		},
		GidMappings: []syscall.SysProcIDMap{
			{ContainerID: 0, HostID: os.Getgid(), Size: 1},
		},
		GidMappingsEnableSetgroups: false,
		Credential:                 &syscall.Credential{Uid: 0, Gid: 0},
	}, "/proc/self/exe", "-test.run=^TestSetupRootFSUsesHostDeviceOverLockedNodevImage$", "-test.v")
	defer cancel()
	cmd.Env = append(os.Environ(), "GOFER_LOCKED_NODEV_TEST=1", "GOFER_LOCKED_NODEV_HOST_DEV="+hostDev, "GOFER_LOCKED_NODEV_ROOT="+root)
	cmd.Env = append(cmd.Env, extraEnv...)
	cmd.Stdin = strings.NewReader("")
	output, err := cmd.CombinedOutput()
	return output, finishPrivilegedHelperCommand(t, cmd, ctx, "locked nodev child", privilegedHelperTimeout, err)
}

// TestSetupRootFSUsesHostDeviceOverLockedNodevImage checks that the selected
// host device remains usable over a matching image device on a locked nodev mount.
func TestSetupRootFSUsesHostDeviceOverLockedNodevImage(t *testing.T) {
	if os.Getenv(lockedNodevBlockEnvironment) == "1" {
		fmt.Println("PRIVILEGED_HELPER_BLOCKED")
		os.Stdout.Sync()
		for {
			time.Sleep(time.Hour)
		}
	}
	if os.Geteuid() != 0 {
		t.Skip("mount test requires root")
	}
	runtime.LockOSThread()
	hostDev := os.Getenv("GOFER_LOCKED_NODEV_HOST_DEV")
	if hostDev == "" {
		hostDev = t.TempDir()
		makeCharDeviceAt(t, filepath.Join(hostDev, "nvidiactl"), 1, 3)
	}
	root := os.Getenv("GOFER_LOCKED_NODEV_ROOT")
	if root == "" {
		root = t.TempDir()
		if err := unix.Mount("runsc-test-root", root, "tmpfs", unix.MS_NODEV|unix.MS_NOSUID|unix.MS_NOEXEC, ""); err != nil {
			t.Skipf("cannot mount a nodev root: %v", err)
		}
		makeCharDeviceAt(t, filepath.Join(root, "dev/nvidiactl"), 1, 3)
		t.Cleanup(func() {
			unmountPreparedRoot(t, root)
		})
	}
	const completionMarker = "GOFER_LOCKED_NODEV_TEST_PASSED"
	if os.Getenv("GOFER_LOCKED_NODEV_TEST") == "" {
		output, err := runLockedNodevChild(t, hostDev, root)
		t.Logf("locked nodev child output:\n%s", output)
		if err != nil {
			t.Fatalf("locked nodev child failed: %v", err)
		}
		if !strings.Contains(string(output), completionMarker) {
			t.Fatalf("locked nodev child did not reach its final assertion")
		}
		return
	}
	if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
		t.Skipf("cannot make the mount namespace private: %v", err)
	}
	mountFakeDevDirectory(t, hostDev)
	spec := &specs.Spec{
		Root:    &specs.Root{Path: root},
		Process: &specs.Process{Env: []string{"NVIDIA_DRIVER_CAPABILITIES=all"}},
		Linux: &specs.Linux{Devices: []specs.LinuxDevice{
			{Path: "/dev/nvidiactl", Type: "c", Major: 1, Minor: 3},
		}},
	}
	conf := &config.Config{NVProxy: true, TestOnlyAllowRunAsCurrentUserWithoutChroot: true}
	rootfsConf := specutils.GoferMountConf{Lower: specutils.Lisafs, Upper: specutils.NoOverlay}
	devRoot := DevGoferRoot{FD: -1}
	bundleDir := t.TempDir()
	t.Cleanup(func() {
		if err := cleanupDevGoferRoot(&devRoot); err != nil {
			t.Errorf("cleaning up the dev gofer root failed: %v", err)
		}
	})
	t.Cleanup(func() {
		unmountLayers(t, filepath.Join(root, "dev/nvidiactl"))
		unmountPreparedRoot(t, root)
	})
	if err := SetupRootFS(spec, conf, []specutils.GoferMountConf{rootfsConf}, 0, &devRoot, nil, nil, nil, "test", bundleDir); err != nil {
		t.Fatalf("SetupRootFS() over a locked nodev image failed: %v", err)
	}
	if devRoot.FD != -1 || devRoot.RootPath != "" || devRoot.maskedRootPath != "" {
		t.Errorf("dev gofer root = %+v, want no private render backing", devRoot)
	}
	fd, err := unix.Open(filepath.Join(root, "dev/nvidiactl"), unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("opening the selected ordinary host nvidiactl failed: %v", err)
	}
	if err := unix.Close(fd); err != nil {
		t.Fatalf("closing the selected host nvidiactl failed: %v", err)
	}
	fmt.Println(completionMarker)
}

// TestSetupPathSelectedDevicesDirectoryBind checks backing from configured
// directory binds, individual file binds and image-only nodes without a
// canonical host path.
func TestSetupPathSelectedDevicesDirectoryBind(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("mount test requires root")
	}
	runnerNamespace, err := os.Readlink("/proc/thread-self/ns/mnt")
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			t.Skipf("reading the runner mount namespace is not permitted: %v", err)
		}
		t.Fatalf("reading the runner mount namespace failed: %v", err)
	}
	for _, tc := range []struct {
		name              string
		withRender        bool
		forceEINVAL       bool
		individual        bool
		imageOnly         bool
		mountType         string
		mountOption       string
		deviceCount       int
		aliasAfterBatch   bool
		aliasInFirstBatch bool
		parentSymlink     bool
		fabricDisplayOnly bool
		fabricRequested   bool
	}{
		{name: "no render paths"},
		{name: "no render paths fallback", forceEINVAL: true},
		{name: "selected render", withRender: true},
		{name: "selected render fallback", withRender: true, forceEINVAL: true},
		{name: "selected render parent symlink", withRender: true, parentSymlink: true},
		{name: "selected render parent symlink fallback", withRender: true, forceEINVAL: true, parentSymlink: true},
		{name: "fabric allowed but not requested", withRender: true, fabricDisplayOnly: true},
		{name: "fabric requested", withRender: true, fabricRequested: true},
		{name: "selected render dummy bind", withRender: true, mountType: "none", mountOption: "bind"},
		{name: "selected render dummy bind fallback", withRender: true, forceEINVAL: true, mountType: "none", mountOption: "bind"},
		{name: "selected render dummy rbind", withRender: true, mountType: "none", mountOption: "rbind"},
		{name: "selected render dummy rbind fallback", withRender: true, forceEINVAL: true, mountType: "none", mountOption: "rbind"},
		{name: "two directory devices", withRender: true, deviceCount: 2},
		{name: "four directory devices", withRender: true, deviceCount: 4},
		{name: "alias after first batch", withRender: true, aliasAfterBatch: true},
		{name: "alias after first batch fallback", withRender: true, forceEINVAL: true, aliasAfterBatch: true},
		{name: "alias in first batch", withRender: true, deviceCount: 2, aliasInFirstBatch: true},
		{name: "individual file bind", withRender: true, individual: true},
		{name: "image only", withRender: true, imageOnly: true},
		{name: "image only fallback", withRender: true, forceEINVAL: true, imageOnly: true},
	} {
		subtestTID := 0
		t.Run(tc.name, func(t *testing.T) {
			runtime.LockOSThread()
			subtestTID = unix.Gettid()
			originalNamespaceFD := -1
			if subtestTID == unix.Getpid() {
				fd, err := unix.Open("/proc/thread-self/ns/mnt", unix.O_RDONLY|unix.O_CLOEXEC, 0)
				if err != nil {
					t.Fatalf("opening the main thread mount namespace failed: %v", err)
				}
				originalNamespaceFD = fd
			}
			if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
				if originalNamespaceFD >= 0 {
					_ = unix.Close(originalNamespaceFD)
				}
				runtime.UnlockOSThread()
				t.Skipf("cannot create a mount namespace: %v", err)
			}
			// Exiting with the thread locked lets the runtime retire it instead of
			// returning this mount namespace to the scheduler.
			if originalNamespaceFD >= 0 {
				// The runtime parks the main thread instead of retiring it. Restore
				// its original namespace after all mount cleanup has finished.
				t.Cleanup(func() {
					if err := unix.Setns(originalNamespaceFD, unix.CLONE_NEWNS); err != nil {
						t.Errorf("restoring the main thread mount namespace failed: %v", err)
					}
					if err := unix.Close(originalNamespaceFD); err != nil {
						t.Errorf("closing the main thread mount namespace FD failed: %v", err)
					}
				})
			}
			isolatedNamespace, namespaceErr := os.Readlink("/proc/thread-self/ns/mnt")
			if namespaceErr != nil {
				t.Fatalf("reading the subtest mount namespace failed: %v", namespaceErr)
			}
			if isolatedNamespace == runnerNamespace {
				t.Fatalf("subtest retained runner mount namespace %q", runnerNamespace)
			}
			t.Logf("NAMESPACE ISOLATION subtest=%q runner=%q isolated=%q", tc.name, runnerNamespace, isolatedNamespace)
			if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
				t.Skipf("cannot make the mount namespace private: %v", err)
			}
			if tc.forceEINVAL {
				oldStatx := statx
				statx = func(int, string, int, int, *unix.Statx_t) error {
					return unix.EINVAL
				}
				t.Cleanup(func() { statx = oldStatx })
			}
			root := t.TempDir()
			hostDev := t.TempDir()
			mountFakeDevDirectory(t, hostDev)
			channelDirectory := "/dev/nvidia-caps-imex-channels"
			deviceCount := tc.deviceCount
			if tc.aliasAfterBatch {
				deviceCount = directoryBoundDeviceBatchSize + 1
			} else if deviceCount == 0 {
				deviceCount = 1
			}
			channelPaths := make([]string, 0, deviceCount)
			specDevices := make([]specs.LinuxDevice, 0, deviceCount)
			sourceDir := t.TempDir()
			for i := 0; i < deviceCount; i++ {
				channelPath := fmt.Sprintf("%s/channel%d", channelDirectory, i)
				source := filepath.Join(sourceDir, fmt.Sprintf("channel%d", i))
				if (tc.aliasAfterBatch && i == directoryBoundDeviceBatchSize) || (tc.aliasInFirstBatch && i == 1) {
					if err := os.Symlink("channel0", source); err != nil {
						t.Fatalf("creating the channel alias failed: %v", err)
					}
				} else {
					makeCharDeviceAt(t, source, 1, 3)
				}
				if tc.imageOnly {
					makeCharDeviceAt(t, filepath.Join(root, channelPath), 1, 3)
				}
				channelPaths = append(channelPaths, channelPath)
				specDevices = append(specDevices, specs.LinuxDevice{Path: channelPath, Type: "c", Major: 1, Minor: 3})
			}
			channelPath := channelPaths[0]
			source := filepath.Join(sourceDir, "channel0")
			capabilityPath := "/dev/nvidia-caps/nvidia-cap1"
			if tc.fabricDisplayOnly || tc.fabricRequested {
				makeCharDeviceAt(t, filepath.Join(root, capabilityPath), 195, 1)
				makeCharDeviceAt(t, filepath.Join(hostDev, "nvidia-caps/nvidia-cap1"), 195, 1)
				specDevices = append(specDevices, specs.LinuxDevice{Path: capabilityPath, Type: "c", Major: 195, Minor: 1})
			}
			spec := &specs.Spec{Linux: &specs.Linux{Devices: specDevices}}
			if tc.fabricDisplayOnly {
				spec.Process = &specs.Process{Env: []string{"NVIDIA_DRIVER_CAPABILITIES=display"}}
			} else if tc.fabricRequested {
				spec.Process = &specs.Process{Env: []string{"NVIDIA_DRIVER_CAPABILITIES=display,fabric-imex-mgmt"}}
			}
			bindDestination := channelDirectory
			if tc.parentSymlink {
				bindDestination = "/dev/channels"
			}
			if !tc.imageOnly {
				destination := channelPath
				mountSource := source
				if !tc.individual {
					destination = bindDestination
					mountSource = filepath.Dir(source)
				}
				mountType := tc.mountType
				if mountType == "" {
					mountType = "bind"
				}
				mountOption := tc.mountOption
				if mountOption == "" {
					mountOption = "bind"
				}
				spec.Mounts = []specs.Mount{{Destination: destination, Source: mountSource, Type: mountType, Options: []string{mountOption}}}
				if !tc.individual {
					if err := os.MkdirAll(filepath.Join(root, destination), 0755); err != nil {
						t.Fatalf("creating the channel bind directory failed: %v", err)
					}
					if err := unix.Mount(mountSource, filepath.Join(root, destination), "", unix.MS_BIND, ""); err != nil {
						t.Fatalf("binding the channel directory failed: %v", err)
					}
				} else {
					if err := os.MkdirAll(filepath.Dir(filepath.Join(root, channelPath)), 0755); err != nil {
						t.Fatalf("creating the channel file parent failed: %v", err)
					}
					if err := os.WriteFile(filepath.Join(root, channelPath), nil, 0644); err != nil {
						t.Fatalf("creating the channel file mountpoint failed: %v", err)
					}
					if err := unix.Mount(mountSource, filepath.Join(root, channelPath), "", unix.MS_BIND, ""); err != nil {
						t.Fatalf("binding the channel file failed: %v", err)
					}
				}
				if tc.parentSymlink {
					if err := os.Symlink("channels", filepath.Join(root, channelDirectory)); err != nil {
						t.Fatalf("creating the channel parent symlink failed: %v", err)
					}
				}
			}
			t.Cleanup(func() {
				for _, path := range channelPaths {
					unmountLayers(t, filepath.Join(root, path))
				}
				if !tc.individual && !tc.imageOnly {
					unmountLayers(t, filepath.Join(root, bindDestination))
				}
				if tc.fabricDisplayOnly || tc.fabricRequested {
					unmountLayers(t, filepath.Join(root, capabilityPath))
				}
				unmountPreparedRoot(t, root)
			})
			conf := &config.Config{NVProxy: true, TestOnlyAllowRunAsCurrentUserWithoutChroot: true}
			if tc.fabricDisplayOnly || tc.fabricRequested {
				conf.NVProxyAllowedDriverCapabilities = "display,fabric-imex-mgmt"
			}
			var renderNodePaths []string
			if tc.withRender {
				renderNodePaths = []string{"/dev/dri/renderD128"}
			}
			preparationReads := 0
			preparationBytes := 0
			if deviceCount > 1 {
				oldReadMountInfo := readMountInfo
				readMountInfo = func(procPath string) ([]byte, error) {
					data, err := oldReadMountInfo(procPath)
					preparationReads++
					preparationBytes += len(data)
					return data, err
				}
				t.Cleanup(func() { readMountInfo = oldReadMountInfo })
			}
			err := setupPathSelectedDevices(spec, conf, root, "/proc", renderNodePaths)
			if tc.imageOnly {
				if err == nil {
					t.Fatal("setupPathSelectedDevices() accepted an image-only IMEX node without backing")
				}
				return
			}
			if err != nil {
				t.Fatalf("setupPathSelectedDevices() failed: %v", err)
			}
			if tc.fabricDisplayOnly || tc.fabricRequested {
				mounted, err := preparedMountPointExists("/proc", filepath.Join(root, capabilityPath))
				if err != nil {
					t.Fatalf("checking capability device mount failed: %v", err)
				}
				if mounted != tc.fabricRequested {
					t.Errorf("capability device mounted = %t, want %t", mounted, tc.fabricRequested)
				}
				t.Logf("FABRIC IMEX REQUEST requested=%t mounted=%t", tc.fabricRequested, mounted)
			}
			if deviceCount > 1 {
				wantPreparationReads := 1
				// Mount records are retained across directory-bound batches.
				if preparationReads != wantPreparationReads {
					t.Errorf("directory-bound preparation used %d mountinfo reads for %d devices, want %d", preparationReads, deviceCount, wantPreparationReads)
				}
				if preparationBytes == 0 {
					t.Error("directory-bound preparation read zero mountinfo bytes")
				}
				t.Logf("DIRECTORY BIND PREPARATION devices=%d reads=%d bytes=%d", deviceCount, preparationReads, preparationBytes)
			}
			if !tc.withRender {
				mounted, err := preparedMountPointExists("/proc", filepath.Join(root, channelPath))
				if err != nil {
					t.Fatalf("checking IMEX mount without a render root failed: %v", err)
				}
				if mounted {
					t.Error("IMEX path has an independent mount without a render root")
				}
				return
			}
			fd, err := unix.Open(filepath.Join(root, "dev"), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
			if err != nil {
				t.Fatalf("opening prepared dev directory failed: %v", err)
			}
			for i, path := range channelPaths {
				if (tc.aliasAfterBatch && i == directoryBoundDeviceBatchSize) || (tc.aliasInFirstBatch && i == 1) {
					target, err := os.Readlink(filepath.Join(root, path))
					if err != nil {
						t.Fatalf("reading the channel alias failed: %v", err)
					}
					if target != "channel0" {
						t.Errorf("channel alias target = %q, want channel0", target)
					}
					continue
				}
				checkDevGoferDevice(t, fd, strings.TrimPrefix(path, "/dev/"), 1, 3)
			}
			if tc.fabricRequested {
				checkDevGoferDevice(t, fd, "nvidia-caps/nvidia-cap1", 195, 1)
			}
			if err := unix.Close(fd); err != nil {
				t.Fatalf("closing prepared dev directory failed: %v", err)
			}
			for i, path := range channelPaths {
				if (tc.aliasAfterBatch && i == directoryBoundDeviceBatchSize) || (tc.aliasInFirstBatch && i == 1) {
					continue
				}
				if tc.parentSymlink {
					path = filepath.Join(bindDestination, filepath.Base(path))
				}
				checkDevGoferMountCount(t, DevGoferRoot{RootPath: root}, path, 1)
			}
			if tc.parentSymlink {
				t.Logf("PARENT SYMLINK BACKING destination=%q devices=%d", bindDestination, deviceCount)
			}
			if tc.aliasInFirstBatch {
				if err := unix.Unmount(filepath.Join(root, channelPath), unix.MNT_DETACH); err != nil {
					t.Fatalf("unmounting the shared channel destination failed: %v", err)
				}
				discovered, err := scanPreparedDevices(spec, conf, root, "/proc", renderNodePaths)
				if err != nil {
					t.Fatalf("scanPreparedDevices() after one unmount failed: %v", err)
				}
				if len(discovered) != 0 {
					t.Errorf("one unmount left discovered devices %+v, want both aliases omitted", discovered)
				}
				t.Logf("FIRST BATCH ALIAS discovered=%d", len(discovered))
			}
		})
		if subtestTID == 0 {
			t.Fatalf("subtest %q did not record its TID", tc.name)
		}
		checkSubtestThreadRetirement(t, tc.name, subtestTID, runnerNamespace)
	}
}

// checkSubtestThreadRetirement requires a subtest thread to exit or retain
// only the runner mount namespace.
func checkSubtestThreadRetirement(t *testing.T, name string, tid int, runnerNamespace string) {
	t.Helper()
	path := fmt.Sprintf("/proc/self/task/%d/ns/mnt", tid)
	deadline := time.Now().Add(5 * time.Second)
	for {
		namespace, err := os.Readlink(path)
		if errors.Is(err, os.ErrNotExist) {
			t.Logf("THREAD RETIREMENT subtest=%q tid=%d outcome=retired", name, tid)
			return
		}
		if err != nil {
			if errors.Is(err, os.ErrPermission) {
				t.Skipf("reading subtest thread %d mount namespace is not permitted: %v", tid, err)
			}
			t.Fatalf("reading subtest thread %d mount namespace failed: %v", tid, err)
		}
		if namespace == runnerNamespace {
			t.Logf("THREAD RETIREMENT subtest=%q tid=%d outcome=original-namespace namespace=%q", name, tid, namespace)
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("subtest thread %d retained isolated mount namespace %q after cleanup", tid, namespace)
		}
		time.Sleep(time.Millisecond)
	}
}

const (
	directoryBindFDLimitEnvironment       = "GOFER_DIRECTORY_BIND_FD_LIMIT_TEST"
	directoryBindFDLimitSourceEnvironment = "GOFER_DIRECTORY_BIND_FD_LIMIT_SOURCE"
	directoryBindFDLimitBlockEnvironment  = "GOFER_DIRECTORY_BIND_FD_LIMIT_BLOCK"
)

// runDirectoryBindFDLimitChild runs the FD-limit fixture in a bounded namespace
// and returns its output and wait error.
func runDirectoryBindFDLimitChild(t *testing.T, sourceDir string, extraEnv ...string) ([]byte, error) {
	t.Helper()
	cmd, ctx, cancel := newPrivilegedHelperCommand(&syscall.SysProcAttr{
		Cloneflags: unix.CLONE_NEWUSER | unix.CLONE_NEWNS,
		UidMappings: []syscall.SysProcIDMap{
			{ContainerID: 0, HostID: os.Getuid(), Size: 1},
		},
		GidMappings: []syscall.SysProcIDMap{
			{ContainerID: 0, HostID: os.Getgid(), Size: 1},
		},
		GidMappingsEnableSetgroups: false,
		Credential:                 &syscall.Credential{Uid: 0, Gid: 0},
	}, "/proc/self/exe", "-test.run=^TestSetupPathSelectedDevicesDirectoryBindFDLimit$", "-test.v")
	defer cancel()
	cmd.Env = append(os.Environ(), directoryBindFDLimitEnvironment+"=1", directoryBindFDLimitSourceEnvironment+"="+sourceDir)
	cmd.Env = append(cmd.Env, extraEnv...)
	cmd.Stdin = strings.NewReader("")
	output, err := cmd.CombinedOutput()
	return output, finishPrivilegedHelperCommand(t, cmd, ctx, "directory-bind FD-limit child", privilegedHelperTimeout, err)
}

// TestSetupPathSelectedDevicesDirectoryBindFDLimit checks 65 directory-bound
// devices with a soft 128-FD limit in an isolated subprocess.
func TestSetupPathSelectedDevicesDirectoryBindFDLimit(t *testing.T) {
	if os.Getenv(directoryBindFDLimitBlockEnvironment) == "1" {
		fmt.Println("PRIVILEGED_HELPER_BLOCKED")
		os.Stdout.Sync()
		for {
			time.Sleep(time.Hour)
		}
	}
	if os.Geteuid() != 0 {
		t.Skip("mount test requires root")
	}
	const completionMarker = "GOFER_DIRECTORY_BIND_FD_LIMIT_TEST_PASSED"
	const deviceCount = 65
	sourceDir := os.Getenv(directoryBindFDLimitSourceEnvironment)
	if sourceDir == "" {
		sourceDir = t.TempDir()
		for i := 0; i < deviceCount; i++ {
			makeCharDeviceAt(t, filepath.Join(sourceDir, fmt.Sprintf("channel%d", i)), 1, 3)
		}
	}
	if os.Getenv(directoryBindFDLimitEnvironment) == "" {
		output, err := runDirectoryBindFDLimitChild(t, sourceDir)
		t.Logf("directory-bind FD-limit child output:\n%s", output)
		if err != nil {
			t.Fatalf("directory-bind FD-limit child failed: %v", err)
		}
		if !strings.Contains(string(output), completionMarker) {
			t.Fatalf("directory-bind FD-limit child did not reach its final assertion")
		}
		return
	}
	if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
		t.Skipf("cannot make the mount namespace private: %v", err)
	}
	root := t.TempDir()
	hostDev := t.TempDir()
	mountFakeDevDirectory(t, hostDev)
	const channelDirectory = "/dev/nvidia-caps-imex-channels"
	specDevices := make([]specs.LinuxDevice, 0, deviceCount)
	for i := 0; i < deviceCount; i++ {
		path := fmt.Sprintf("%s/channel%d", channelDirectory, i)
		specDevices = append(specDevices, specs.LinuxDevice{Path: path, Type: "c", Major: 1, Minor: 3})
	}
	if err := os.MkdirAll(filepath.Join(root, channelDirectory), 0755); err != nil {
		t.Fatalf("creating the channel bind directory failed: %v", err)
	}
	if err := unix.Mount(sourceDir, filepath.Join(root, channelDirectory), "", unix.MS_BIND, ""); err != nil {
		t.Fatalf("binding the channel directory failed: %v", err)
	}
	t.Cleanup(func() {
		for _, device := range specDevices {
			unmountLayers(t, filepath.Join(root, device.Path))
		}
		unmountLayers(t, filepath.Join(root, channelDirectory))
		unmountPreparedRoot(t, root)
	})
	spec := &specs.Spec{
		Mounts: []specs.Mount{{Destination: channelDirectory, Source: sourceDir, Type: "bind", Options: []string{"bind"}}},
		Linux:  &specs.Linux{Devices: specDevices},
	}
	conf := &config.Config{NVProxy: true, TestOnlyAllowRunAsCurrentUserWithoutChroot: true}

	var originalLimit unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &originalLimit); err != nil {
		t.Fatalf("getting RLIMIT_NOFILE failed: %v", err)
	}
	if originalLimit.Max < 128 {
		t.Skipf("hard RLIMIT_NOFILE is %d, want at least 128", originalLimit.Max)
	}
	limited := originalLimit
	limited.Cur = 128
	if err := unix.Setrlimit(unix.RLIMIT_NOFILE, &limited); err != nil {
		t.Fatalf("setting soft RLIMIT_NOFILE to 128 failed: %v", err)
	}
	oldReadMountInfo := readMountInfo
	preparationReads := 0
	preparationBytes := 0
	var preparationRecords []int
	var preparationLeaves []int
	readMountInfo = func(procPath string) ([]byte, error) {
		data, err := oldReadMountInfo(procPath)
		preparationReads++
		preparationBytes += len(data)
		records := 0
		leaves := 0
		leafPrefix := filepath.Join(root, channelDirectory) + "/channel"
		for _, line := range strings.Split(string(data), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 5 {
				continue
			}
			records++
			if strings.HasPrefix(fields[4], leafPrefix) {
				leaves++
			}
		}
		preparationRecords = append(preparationRecords, records)
		preparationLeaves = append(preparationLeaves, leaves)
		return data, err
	}
	t.Cleanup(func() { readMountInfo = oldReadMountInfo })
	countFDs := func() (int, error) {
		entries, err := os.ReadDir("/proc/self/fd")
		if err != nil {
			return 0, err
		}
		return len(entries), nil
	}
	baselineFDs, err := countFDs()
	if err != nil {
		t.Fatalf("counting baseline FDs failed: %v", err)
	}
	type fdSample struct {
		peak int
		err  error
	}
	stopSampling := make(chan struct{})
	samples := make(chan fdSample, 1)
	go func() {
		peak := 0
		for {
			select {
			case <-stopSampling:
				samples <- fdSample{peak: peak}
				return
			default:
			}
			count, err := countFDs()
			if err != nil {
				if errors.Is(err, unix.EMFILE) {
					peak = 128
					continue
				}
				samples <- fdSample{peak: peak, err: err}
				return
			}
			if count > peak {
				peak = count
			}
			time.Sleep(100 * time.Microsecond)
		}
	}()
	setupErr := setupPathSelectedDevices(spec, conf, root, "/proc", []string{"/dev/dri/renderD128"})
	close(stopSampling)
	sample := <-samples
	readMountInfo = oldReadMountInfo
	if err := unix.Setrlimit(unix.RLIMIT_NOFILE, &originalLimit); err != nil {
		t.Fatalf("restoring RLIMIT_NOFILE failed: %v", err)
	}
	t.Logf("FD LIMIT PREPARATION devices=%d rlimit=128 baselineFD=%d sampledPeakFD=%d reads=%d bytes=%d records=%v leaves=%v err=%v", deviceCount, baselineFDs, sample.peak, preparationReads, preparationBytes, preparationRecords, preparationLeaves, setupErr)
	if setupErr != nil {
		t.Fatalf("setupPathSelectedDevices() with 65 devices failed: %v", setupErr)
	}
	if sample.err != nil {
		t.Fatalf("sampling FD usage failed: %v", sample.err)
	}
	if sample.peak == 0 || sample.peak >= 128 {
		t.Errorf("sampled peak FD count = %d, want between 1 and 127", sample.peak)
	}
	wantPreparationReads := 1
	if preparationReads != wantPreparationReads {
		t.Errorf("directory-bound preparation used %d mountinfo reads, want %d", preparationReads, wantPreparationReads)
	}
	if wantLeaves := []int{0}; !slices.Equal(preparationLeaves, wantLeaves) {
		t.Errorf("directory-bound preparation leaf mounts = %v, want %v", preparationLeaves, wantLeaves)
	}
	if preparationBytes == 0 {
		t.Error("directory-bound preparation read zero mountinfo bytes")
	}
	fd, err := unix.Open(filepath.Join(root, "dev"), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("opening prepared dev directory failed: %v", err)
	}
	for _, device := range specDevices {
		checkDevGoferDevice(t, fd, strings.TrimPrefix(device.Path, "/dev/"), 1, 3)
	}
	if err := unix.Close(fd); err != nil {
		t.Fatalf("closing prepared dev directory failed: %v", err)
	}
	for _, device := range specDevices {
		checkDevGoferMountCount(t, DevGoferRoot{RootPath: root}, device.Path, 1)
	}
	fmt.Println(completionMarker)
}

// TestSetupPathSelectedDevicesSkipsDRMOtherProxies checks that DRM character
// devices do not select TPU or RDMA mounts, with or without render backing.
func TestSetupPathSelectedDevicesSkipsDRMOtherProxies(t *testing.T) {
	for _, withRender := range []bool{false, true} {
		t.Run(fmt.Sprintf("render_backing_%t", withRender), func(t *testing.T) {
			if os.Geteuid() != 0 {
				t.Skip("mount test requires root")
			}
			runtime.LockOSThread()
			if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
				runtime.UnlockOSThread()
				t.Skipf("cannot create a mount namespace: %v", err)
			}
			if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
				t.Skipf("cannot make the mount namespace private: %v", err)
			}
			devices := []struct {
				path      string
				major     uint32
				minor     uint32
				wantMount bool
			}{
				{path: "/dev/vfio/valid", major: 10, minor: 3, wantMount: true},
				{path: "/dev/vfio/drm", major: 226, minor: 129},
				{path: "/dev/accel/drm", major: 226, minor: 130},
				{path: "/dev/infiniband/uverbs-valid", major: 231, minor: 0, wantMount: true},
				{path: "/dev/infiniband/uverbs-drm", major: 226, minor: 131},
			}
			hostDev := t.TempDir()
			for _, device := range devices {
				makeCharDeviceAt(t, filepath.Join(hostDev, strings.TrimPrefix(device.path, "/dev/")), device.major, device.minor)
			}
			makeCharDeviceAt(t, filepath.Join(hostDev, "dri/renderD128"), 226, 128)
			mountFakeDevDirectory(t, hostDev)
			root := t.TempDir()
			specDevices := make([]specs.LinuxDevice, 0, len(devices)+1)
			for _, device := range devices {
				specDevices = append(specDevices, specs.LinuxDevice{Path: device.path, Type: "c", Major: int64(device.major), Minor: int64(device.minor)})
			}
			var renderNodePaths []string
			if withRender {
				renderNodePaths = []string{"/dev/dri/renderD128"}
				specDevices = append(specDevices, specs.LinuxDevice{Path: renderNodePaths[0], Type: "c", Major: 226, Minor: 128})
			}
			spec := &specs.Spec{
				Process: &specs.Process{Env: []string{"NVIDIA_DRIVER_CAPABILITIES=all"}},
				Linux:   &specs.Linux{Devices: specDevices},
			}
			conf := &config.Config{NVProxy: true, NVProxyAllowedDriverCapabilities: "display", TPUProxy: true, RDMAProxy: true}
			for _, device := range devices {
				t.Cleanup(func() { unmountLayers(t, filepath.Join(root, device.path)) })
			}
			if withRender {
				t.Cleanup(func() { unmountLayers(t, filepath.Join(root, renderNodePaths[0])) })
			}
			if err := setupPathSelectedDevices(spec, conf, root, "/proc", renderNodePaths); err != nil {
				t.Fatalf("setupPathSelectedDevices() failed: %v", err)
			}
			checkRoots := []string{root}
			if withRender {
				populatedRoot := t.TempDir()
				if err := populateDevGoferDevices(spec, conf, root, populatedRoot, "/proc", renderNodePaths); err != nil {
					t.Fatalf("populateDevGoferDevices() failed: %v", err)
				}
				checkRoots = append(checkRoots, populatedRoot)
				for _, device := range devices {
					t.Cleanup(func() { unmountLayers(t, filepath.Join(populatedRoot, device.path)) })
				}
				t.Cleanup(func() { unmountLayers(t, filepath.Join(populatedRoot, renderNodePaths[0])) })
			}
			for _, checkRoot := range checkRoots {
				for _, device := range devices {
					var st unix.Stat_t
					err := unix.Stat(filepath.Join(checkRoot, device.path), &st)
					if !device.wantMount {
						if !errors.Is(err, unix.ENOENT) {
							t.Errorf("DRM device %q is mounted in %q, stat err = %v, want ENOENT", device.path, checkRoot, err)
						}
						continue
					}
					if err != nil {
						t.Fatalf("stat(valid proxy %q in %q) failed: %v", device.path, checkRoot, err)
					}
					if st.Mode&unix.S_IFMT != unix.S_IFCHR || uint32(unix.Major(st.Rdev)) != device.major || uint32(unix.Minor(st.Rdev)) != device.minor {
						t.Errorf("valid proxy %q in %q is mode %#o device %d:%d, want character device %d:%d", device.path, checkRoot, st.Mode, unix.Major(st.Rdev), unix.Minor(st.Rdev), device.major, device.minor)
					}
				}
			}
			if withRender {
				for _, checkRoot := range checkRoots {
					if _, err := os.Lstat(filepath.Join(checkRoot, renderNodePaths[0])); !errors.Is(err, os.ErrNotExist) {
						t.Errorf("selected render node %q is mounted by the non-render selector in %q, err = %v, want ENOENT", renderNodePaths[0], checkRoot, err)
					}
				}
			}
		})
	}
}

// TestScanPreparedDevicesSkipsUnmountedProxyBacking checks that an unmounted
// non-render proxy is omitted even when directory backing is accepted.
func TestScanPreparedDevicesSkipsUnmountedProxyBacking(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("device node test requires root")
	}
	root := t.TempDir()
	makeCharDeviceAt(t, filepath.Join(root, "dev/vfio/0"), 1, 3)
	oldRemoved := preparedDeviceRemovedForReport
	preparedDeviceRemovedForReport = func(*specs.Spec, string, string, string) (bool, error) {
		return false, nil
	}
	t.Cleanup(func() { preparedDeviceRemovedForReport = oldRemoved })
	spec := &specs.Spec{Linux: &specs.Linux{Devices: []specs.LinuxDevice{{
		Path: "/dev/vfio/0", Type: "c", Major: 1, Minor: 3,
	}}}}
	conf := &config.Config{TPUProxy: true}
	prepared, removed, err := scanPreparedDevicesWithSnapshot(spec, conf, root, "/proc", nil, &mountInfoSnapshot{}, nil)
	if err != nil {
		t.Fatalf("scanPreparedDevicesWithSnapshot() failed: %v", err)
	}
	if len(prepared) != 0 {
		t.Errorf("prepared devices = %+v, want none for unmounted proxy backing", prepared)
	}
	if len(removed) != 0 {
		t.Errorf("removed render paths = %+v, want none for non-render proxy", removed)
	}
	if !t.Failed() {
		t.Log("UNMOUNTED_PROXY_SCAN_SKIPPED")
	}
}

// TestSetupRootFSCreateHookDirectoryBoundProxyRemoval checks that unmounting a
// directory-bound proxy device does not rebind or reject its revealed backing.
func TestSetupRootFSCreateHookDirectoryBoundProxyRemoval(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("mount test requires root")
	}
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
		runtime.UnlockOSThread()
		t.Skipf("cannot create a mount namespace: %v", err)
	}
	if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
		t.Skipf("cannot make the mount namespace private: %v", err)
	}
	root := t.TempDir()
	hostDev := t.TempDir()
	makeCharDeviceAt(t, filepath.Join(hostDev, "vfio/0"), 1, 3)
	makeCharDeviceAt(t, filepath.Join(hostDev, "dri/renderD128"), 226, 128)
	mountFakeDevDirectory(t, hostDev)
	devChar := writeSysfsDevChar(t, "226:128", "renderD128", "nvidia")
	sysfs := filepath.Dir(filepath.Dir(devChar))
	if err := unix.Mount(sysfs, "/sys", "", unix.MS_BIND, ""); err != nil {
		t.Skipf("cannot bind the fake sysfs directory: %v", err)
	}
	t.Cleanup(func() {
		if err := unix.Unmount("/sys", unix.MNT_DETACH); err != nil {
			t.Errorf("unmounting the fake sysfs directory failed: %v", err)
		}
	})
	hookPath := filepath.Join(t.TempDir(), "remove-directory-bound-proxy.sh")
	hook := `#!/bin/sh
set -eu
test -c "$TEST_ROOT/dev/vfio/0"
umount "$TEST_ROOT/dev/vfio/0"
`
	if err := os.WriteFile(hookPath, []byte(hook), 0755); err != nil {
		t.Fatalf("WriteFile(proxy removal hook) failed: %v", err)
	}
	timeout := 10
	spec := &specs.Spec{
		Root:    &specs.Root{Path: root},
		Process: &specs.Process{Env: []string{"NVIDIA_DRIVER_CAPABILITIES=all"}},
		Mounts: []specs.Mount{{
			Type: "bind", Source: hostDev, Destination: "/dev/vfio", Options: []string{"bind"},
		}},
		Hooks: &specs.Hooks{CreateContainer: []specs.Hook{{
			Path:    hookPath,
			Args:    []string{hookPath},
			Env:     []string{"TEST_ROOT=" + root, "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"},
			Timeout: &timeout,
		}}},
		Linux: &specs.Linux{Devices: []specs.LinuxDevice{
			{Path: "/dev/vfio/0", Type: "c", Major: 1, Minor: 3},
			{Path: "/dev/dri/renderD128", Type: "c", Major: 226, Minor: 128},
		}},
	}
	conf := &config.Config{NVProxy: true, NVProxyAllowedDriverCapabilities: "display", TPUProxy: true, TestOnlyAllowRunAsCurrentUserWithoutChroot: true}
	rootfsConf := specutils.GoferMountConf{Lower: specutils.Lisafs, Upper: specutils.NoOverlay}
	devRoot := DevGoferRoot{FD: -1}
	t.Cleanup(func() {
		if err := cleanupDevGoferRoot(&devRoot); err != nil {
			t.Errorf("cleaning up the dev gofer root failed: %v", err)
		}
		unmountLayers(t, filepath.Join(root, "dev/vfio/0"))
		unmountLayers(t, filepath.Join(root, "dev/dri/renderD128"))
		unmountPreparedRoot(t, root)
	})
	syncCalled := false
	var gotPrepared []PreparedDevice
	syncPrepared := func(report PreparedDeviceReport) error {
		syncCalled = true
		gotPrepared = append(gotPrepared, report.Devices...)
		return nil
	}
	if err := SetupRootFS(spec, conf, []specutils.GoferMountConf{rootfsConf, rootfsConf}, 0, &devRoot, nil, nil, syncPrepared, "test", t.TempDir()); err != nil {
		t.Fatalf("SetupRootFS() with directory-bound proxy removal failed: %v", err)
	}
	if !syncCalled {
		t.Fatal("prepared device synchronization was not called")
	}
	if len(gotPrepared) != 0 {
		t.Errorf("prepared devices = %+v, want none after proxy unmount", gotPrepared)
	}
	preparedPath := filepath.Join(root, "dev/vfio/0")
	if _, err := os.Lstat(preparedPath); err != nil {
		t.Errorf("Lstat(revealed proxy backing) failed: %v", err)
	}
	mounted, err := preparedMountPointExists("/proc", preparedPath)
	if err != nil {
		t.Fatalf("checking revealed proxy backing failed: %v", err)
	}
	if mounted {
		t.Error("revealed proxy backing is still mounted")
	}
	t.Log("DIRECTORY_BOUND_PROXY_REMOVAL_PASS")
}

// TestSetupRootFSCreateHookDevicesReconcileDevGofer checks that CreateContainer
// hooks see proxy devices and that verified render backing retains their
// replacements and omits their removals.
func TestSetupRootFSCreateHookDevicesReconcileDevGofer(t *testing.T) {
	for _, c := range []struct {
		name             string
		hook             string
		removed          bool
		unmounted        bool
		noOCIMount       bool
		imageMinor       int64
		hostMinor        int64
		specMinor        int64
		reportedMinor    int64
		preferEmulated   bool
		discoveryError   bool
		syncFailure      bool
		swapAfterSync    bool
		unmountAfterSync bool
		unmountAfterPin  bool
		wantError        string
	}{
		{
			name:          "unchanged",
			hook:          "#!/bin/sh\nset -eu\n",
			reportedMinor: 3,
		},
		{
			name: "same minor replacement",
			hook: `#!/bin/sh
set -eu
test "$(stat -c '%t:%T' "$TEST_ROOT/dev/nvidia1")" = 1:5
umount "$TEST_ROOT/dev/nvidia1"
mount --bind /dev/nvidia2 "$TEST_ROOT/dev/nvidia1"
`,
			hostMinor: 5,
			specMinor: 5,
		},
		{
			name: "replacement",
			hook: `#!/bin/sh
set -eu
test "$(stat -c '%t:%T' "$TEST_ROOT/dev/nvidia1")" = 1:3
dd if="$TEST_ROOT/dev/nvidia1" of=/dev/null bs=1 count=1 status=none
umount "$TEST_ROOT/dev/nvidia1"
mount --bind /dev/nvidia2 "$TEST_ROOT/dev/nvidia1"
`,
		},
		{
			name: "deleted source",
			hook: `#!/bin/sh
set -eu
test "$(stat -c '%t:%T' "$TEST_ROOT/dev/nvidia1")" = 1:3
dd if="$TEST_ROOT/dev/nvidia1" of=/dev/null bs=1 count=1 status=none
umount "$TEST_ROOT/dev/nvidia1"
rm "$TEST_ROOT/dev/nvidia1"
`,
			removed: true,
		},
		{
			name: "unmounted source",
			hook: `#!/bin/sh
set -eu
test "$(stat -c '%t:%T' "$TEST_ROOT/dev/nvidia1")" = 1:3
dd if="$TEST_ROOT/dev/nvidia1" of=/dev/null bs=1 count=1 status=none
umount "$TEST_ROOT/dev/nvidia1"
`,
			removed:   true,
			unmounted: true,
		},
		{
			name: "unmounted image device",
			hook: `#!/bin/sh
set -eu
umount "$TEST_ROOT/dev/nvidia1"
`,
			removed:    true,
			unmounted:  true,
			noOCIMount: true,
			imageMinor: 3,
			hostMinor:  5,
			specMinor:  5,
		},
		{
			name: "matching image replacement",
			hook: `#!/bin/sh
set -eu
test "$(stat -c '%t:%T' "$TEST_ROOT/dev/nvidia1")" = 1:3
dd if="$TEST_ROOT/dev/nvidia1" of=/dev/null bs=1 count=1 status=none
umount "$TEST_ROOT/dev/nvidia1"
mount --bind /dev/nvidia2 "$TEST_ROOT/dev/nvidia1"
`,
			noOCIMount:     true,
			imageMinor:     3,
			hostMinor:      3,
			specMinor:      3,
			preferEmulated: true,
		},
		{
			name: "changed major",
			hook: `#!/bin/sh
set -eu
umount "$TEST_ROOT/dev/nvidia1"
mount --bind /dev/nvidia3 "$TEST_ROOT/dev/nvidia1"
`,
			discoveryError: true,
			wantError:      "has major 2, want 1",
		},
		{
			name: "non-character replacement",
			hook: `#!/bin/sh
set -eu
umount "$TEST_ROOT/dev/nvidia1"
mount --bind /dev/regular "$TEST_ROOT/dev/nvidia1"
`,
			discoveryError: true,
			wantError:      "want character device",
		},
		{
			name: "synchronization failure",
			hook: `#!/bin/sh
set -eu
umount "$TEST_ROOT/dev/nvidia1"
mount --bind /dev/nvidia2 "$TEST_ROOT/dev/nvidia1"
`,
			syncFailure: true,
			wantError:   "injected synchronization failure",
		},
		{
			name: "source changes before pinning",
			hook: `#!/bin/sh
set -eu
umount "$TEST_ROOT/dev/nvidia1"
mount --bind /dev/nvidia2 "$TEST_ROOT/dev/nvidia1"
`,
			swapAfterSync: true,
			wantError:     "no longer mounted",
		},
		{
			name:             "same number unmounted image device",
			hook:             "#!/bin/sh\nset -eu\n",
			noOCIMount:       true,
			imageMinor:       3,
			hostMinor:        3,
			specMinor:        3,
			reportedMinor:    3,
			unmountAfterSync: true,
			wantError:        "no longer mounted",
		},
		{
			name:            "unmount after pin",
			hook:            "#!/bin/sh\nset -eu\n",
			noOCIMount:      true,
			imageMinor:      3,
			hostMinor:       3,
			specMinor:       3,
			reportedMinor:   3,
			unmountAfterPin: true,
			wantError:       "no longer mounted",
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			if os.Geteuid() != 0 {
				t.Skip("mount test requires root")
			}
			runtime.LockOSThread()
			if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
				runtime.UnlockOSThread()
				t.Skipf("cannot create a mount namespace: %v", err)
			}
			if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
				t.Skipf("cannot make the mount namespace private: %v", err)
			}
			root := t.TempDir()
			hostDev := t.TempDir()
			imageMinor := int64(3)
			if c.imageMinor != 0 {
				imageMinor = c.imageMinor
			}
			hostMinor := int64(3)
			if c.hostMinor != 0 {
				hostMinor = c.hostMinor
			}
			specMinor := int64(3)
			if c.specMinor != 0 {
				specMinor = c.specMinor
			}
			if c.noOCIMount {
				makeCharDeviceAt(t, filepath.Join(root, "dev/nvidia1"), 1, uint32(imageMinor))
			}
			makeCharDeviceAt(t, filepath.Join(hostDev, "nvidia1"), 1, uint32(hostMinor))
			makeCharDeviceAt(t, filepath.Join(hostDev, "nvidia2"), 1, 5)
			if c.name == "changed major" {
				makeCharDeviceAt(t, filepath.Join(hostDev, "nvidia3"), 2, 5)
			}
			if c.name == "non-character replacement" {
				if err := os.WriteFile(filepath.Join(hostDev, "regular"), nil, 0644); err != nil {
					t.Fatalf("WriteFile(regular) failed: %v", err)
				}
			}
			if c.swapAfterSync {
				makeCharDeviceAt(t, filepath.Join(hostDev, "nvidia4"), 1, 6)
			}
			makeCharDeviceAt(t, filepath.Join(hostDev, "dri/renderD128"), 226, 128)
			mountFakeDevDirectory(t, hostDev)
			devChar := writeSysfsDevChar(t, "226:128", "renderD128", "nvidia")
			sysfs := filepath.Dir(filepath.Dir(devChar))
			if err := unix.Mount(sysfs, "/sys", "", unix.MS_BIND, ""); err != nil {
				t.Skipf("cannot bind the fake sysfs directory: %v", err)
			}
			t.Cleanup(func() {
				if err := unix.Unmount("/sys", unix.MNT_DETACH); err != nil {
					t.Errorf("unmounting the fake sysfs directory failed: %v", err)
				}
			})
			reportedMinor := int64(5)
			if c.reportedMinor != 0 {
				reportedMinor = c.reportedMinor
			}

			hookPath := filepath.Join(t.TempDir(), "reconcile-device.sh")
			if err := os.WriteFile(hookPath, []byte(c.hook), 0755); err != nil {
				t.Fatalf("WriteFile(hook) failed: %v", err)
			}
			timeout := 10
			mounts := []specs.Mount{}
			if !c.noOCIMount {
				mounts = append(mounts, specs.Mount{
					Type: "bind", Source: filepath.Join(hostDev, "nvidia1"), Destination: "/dev/nvidia1", Options: []string{"bind"},
				})
			}
			spec := &specs.Spec{
				Root:    &specs.Root{Path: root, Readonly: true},
				Mounts:  mounts,
				Process: &specs.Process{Env: []string{"NVIDIA_VISIBLE_DEVICES=all", "NVIDIA_DRIVER_CAPABILITIES=all"}},
				Hooks: &specs.Hooks{CreateContainer: []specs.Hook{{
					Path:    hookPath,
					Args:    []string{hookPath},
					Env:     []string{fmt.Sprintf("TEST_ROOT=%s", root), "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"},
					Timeout: &timeout,
				}}},
				Linux: &specs.Linux{Devices: []specs.LinuxDevice{
					{Path: "/dev/nvidia1", Type: "c", Major: 1, Minor: specMinor},
					{Path: "/dev/dri/renderD128", Type: "c", Major: 226, Minor: 128},
				}},
			}
			conf := &config.Config{NVProxy: true, NVProxyDocker: true, NVProxyAllowedDriverCapabilities: "display", TestOnlyAllowRunAsCurrentUserWithoutChroot: true}
			if c.preferEmulated {
				conf.CharacterDevicePolicy = config.CharDevPreferEmulated
			}
			rootfsConf := specutils.GoferMountConf{Lower: specutils.Lisafs, Upper: specutils.NoOverlay}
			devRoot := DevGoferRoot{FD: -1}
			t.Cleanup(func() {
				if err := cleanupDevGoferRoot(&devRoot); err != nil {
					t.Errorf("cleaning up the dev gofer root failed: %v", err)
				}
			})
			t.Cleanup(func() {
				unmountLayers(t, filepath.Join(root, "dev/nvidia1"))
				unmountLayers(t, filepath.Join(root, "dev/dri/renderD128"))
				unmountPreparedRoot(t, root)
			})
			syncCalled := false
			var gotPrepared []PreparedDevice
			syncPrepared := func(report PreparedDeviceReport) error {
				syncCalled = true
				gotPrepared = append(gotPrepared, report.Devices...)
				if c.syncFailure {
					return errors.New("injected synchronization failure")
				}
				return nil
			}
			if c.swapAfterSync || c.unmountAfterSync {
				reads := 0
				oldReadMountInfo := readMountInfo
				readMountInfo = func(procPath string) ([]byte, error) {
					reads++
					if reads == 5 {
						preparedPath := filepath.Join(root, "dev/nvidia1")
						if err := unix.Unmount(preparedPath, unix.MNT_DETACH); err != nil {
							return nil, fmt.Errorf("unmounting reported device: %w", err)
						}
						if c.swapAfterSync {
							if err := unix.Mount(filepath.Join(hostDev, "nvidia4"), preparedPath, "", unix.MS_BIND, ""); err != nil {
								return nil, fmt.Errorf("replacing reported device: %w", err)
							}
						}
					}
					return oldReadMountInfo(procPath)
				}
				t.Cleanup(func() { readMountInfo = oldReadMountInfo })
			}
			if c.unmountAfterPin {
				unmounted := false
				oldStatx := statx
				statx = func(dirFD int, path string, flags int, mask int, st *unix.Statx_t) error {
					if !unmounted && strings.HasPrefix(path, "/proc/self/fd/") {
						unmounted = true
						if err := unix.Unmount(filepath.Join(root, "dev/nvidia1"), unix.MNT_DETACH); err != nil {
							return err
						}
					}
					return oldStatx(dirFD, path, flags, mask, st)
				}
				t.Cleanup(func() { statx = oldStatx })
			}
			err := SetupRootFS(spec, conf, []specutils.GoferMountConf{rootfsConf, rootfsConf}, 0, &devRoot, nil, nil, syncPrepared, "test", t.TempDir())
			if c.discoveryError || c.syncFailure || c.swapAfterSync || c.unmountAfterSync || c.unmountAfterPin {
				if err == nil {
					t.Fatal("SetupRootFS() succeeded, want error")
				}
				if c.wantError != "" && !strings.Contains(err.Error(), c.wantError) {
					t.Errorf("SetupRootFS() error = %v, want substring %q", err, c.wantError)
				}
				wantSync := !c.discoveryError && !c.swapAfterSync && !c.unmountAfterSync && !c.unmountAfterPin
				if syncCalled != wantSync {
					t.Errorf("synchronization called = %t, want %t", syncCalled, wantSync)
				}
				if c.unmountAfterPin {
					if devRoot.FD < 0 {
						t.Error("render setup has no private backing")
					} else if fd, openErr := unix.Openat(devRoot.FD, "nvidia1", unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0); openErr == nil {
						_ = unix.Close(fd)
						t.Error("unmounted device retained private proxy backing")
					} else if !errors.Is(openErr, unix.ENOENT) {
						t.Errorf("opening rejected private proxy backing failed: %v", openErr)
					}
				}
				return
			}
			if err != nil {
				t.Fatalf("SetupRootFS() with a CreateContainer hook failed: %v", err)
			}
			if !syncCalled {
				t.Fatal("prepared device synchronization was not called")
			}
			wantCount := 1
			if c.removed {
				wantCount = 0
			}
			if len(gotPrepared) != wantCount {
				t.Fatalf("reported %d prepared devices (%+v), want %d", len(gotPrepared), gotPrepared, wantCount)
			}
			if !c.removed {
				want := PreparedDevice{Path: "/dev/nvidia1", Major: 1, Minor: reportedMinor}
				if gotPrepared[0] != want {
					t.Errorf("reported prepared device = %+v, want %+v", gotPrepared[0], want)
				}
				preparedFD, err := unix.Open(filepath.Join(root, "dev"), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
				if err != nil {
					t.Fatalf("opening prepared dev directory failed: %v", err)
				}
				checkDevGoferDevice(t, preparedFD, "nvidia1", 1, uint32(reportedMinor))
				deviceFD, err := unix.Openat(preparedFD, "nvidia1", unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
				if err != nil {
					t.Fatalf("opening prepared device after the read-only root remount failed: %v", err)
				}
				if err := unix.Close(deviceFD); err != nil {
					t.Fatalf("closing prepared device failed: %v", err)
				}
				if err := unix.Close(preparedFD); err != nil {
					t.Fatalf("closing prepared dev directory failed: %v", err)
				}
				return
			}
			preparedPath := filepath.Join(root, "dev/nvidia1")
			if c.unmounted {
				if _, err := os.Lstat(preparedPath); err != nil {
					t.Errorf("Lstat(unmounted prepared path) failed: %v", err)
				}
				mounted, err := preparedMountPointExists("/proc", preparedPath)
				if err != nil {
					t.Fatalf("checking unmounted prepared path failed: %v", err)
				}
				if mounted {
					t.Error("unmounted prepared path is still mounted")
				}
				return
			}
			if _, err := os.Lstat(preparedPath); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("deleted spec device is still present in the prepared root, Lstat err = %v, want ENOENT", err)
			}
		})
	}
}

// TestSetupRootFSCreateHookReconcilesRenderNode checks that hooks see a
// verified render node, replacements rebind its private backing, and deletion
// or unmounting revokes it.
func TestSetupRootFSCreateHookReconcilesRenderNode(t *testing.T) {
	for _, c := range []struct {
		name                        string
		paths                       []string
		hook                        string
		removed                     bool
		imageNode                   bool
		directoryBind               bool
		noOCIMount                  bool
		captureSync                 bool
		checkReplacementFDOwnership bool
		independentOCI              bool
		additionalMinor             int64
		removeAdditional            bool
		cyclicReplacements          int
		retainedPeer                bool
		ordinaryMinor               uint32
		privateMinor                uint32
		wantPrepared                int
		wantPreparedSet             bool
		wantRemoved                 []string
		unverifiedReplacement       bool
		checkOrdinaryAfterRemoval   bool
		ordinarySource              string
		wantError                   string
	}{
		{name: "unchanged"},
		{name: "no bind canonical", noOCIMount: true},
		{name: "no bind alias", paths: []string{"/dev/gpu-render"}, noOCIMount: true},
		{
			name:          "no bind alias replacement rebinds verified backing",
			paths:         []string{"/dev/gpu-render"},
			noOCIMount:    true,
			ordinaryMinor: 129,
			hook: `umount "$TEST_ROOT/dev/gpu-render"
mount --bind /dev/dri/renderD129 "$TEST_ROOT/dev/gpu-render"
`,
		},
		{
			name:       "no bind deleted alias",
			paths:      []string{"/dev/gpu-render"},
			noOCIMount: true,
			hook: `umount "$TEST_ROOT/dev/gpu-render"
rm "$TEST_ROOT/dev/gpu-render"
`,
			removed:     true,
			wantRemoved: []string{"/dev/gpu-render"},
		},
		{name: "OCI file bind independence", independentOCI: true},
		{name: "OCI directory bind independence", directoryBind: true, independentOCI: true},
		{
			name:                        "directory-bound replacement rebinds verified backing",
			directoryBind:               true,
			captureSync:                 true,
			checkReplacementFDOwnership: true,
			ordinaryMinor:               129,
			hook: `umount "$TEST_ROOT/dev/dri"
mount --bind /dev/alternate "$TEST_ROOT/dev/dri"
`,
			wantRemoved: []string{},
		},
		{
			name:          "replacement rebinds verified backing",
			ordinaryMinor: 129,
			hook: `umount "$TEST_ROOT/dev/dri/renderD128"
mount --bind /dev/dri/renderD129 "$TEST_ROOT/dev/dri/renderD128"
`,
		},
		{
			name: "deleted source",
			hook: `umount "$TEST_ROOT/dev/dri/renderD128"
rm "$TEST_ROOT/dev/dri/renderD128"
`,
			removed:     true,
			captureSync: true,
			wantRemoved: []string{"/dev/dri/renderD128"},
		},
		{
			name:        "unmounted source",
			hook:        `umount "$TEST_ROOT/dev/dri/renderD128"`,
			removed:     true,
			captureSync: true,
			wantRemoved: []string{"/dev/dri/renderD128"},
		},
		{
			name:        "unmounted source reveals image node",
			hook:        `umount "$TEST_ROOT/dev/dri/renderD128"`,
			removed:     true,
			imageNode:   true,
			captureSync: true,
			wantRemoved: []string{"/dev/dri/renderD128"},
		},
		{
			name:  "deleted alias",
			paths: []string{"/dev/gpu-render"},
			hook: `umount "$TEST_ROOT/dev/gpu-render"
rm "$TEST_ROOT/dev/gpu-render"
`,
			removed:     true,
			captureSync: true,
			wantRemoved: []string{"/dev/gpu-render"},
		},
		{
			name:  "one removed alias and one survivor",
			paths: []string{"/dev/gpu-render", "/dev/dri/renderD128"},
			hook: `umount "$TEST_ROOT/dev/gpu-render"
rm "$TEST_ROOT/dev/gpu-render"
`,
		},
		{
			name:  "one removed alias and directory-bound survivor",
			paths: []string{"/dev/gpu-render", "/dev/dri/renderD128"},
			hook: `umount "$TEST_ROOT/dev/gpu-render"
rm "$TEST_ROOT/dev/gpu-render"
`,
			directoryBind: true,
			captureSync:   true,
			wantRemoved:   []string{"/dev/gpu-render"},
		},
		{
			name:  "both aliases removed",
			paths: []string{"/dev/gpu-render", "/dev/dri/renderD128"},
			hook: `umount "$TEST_ROOT/dev/gpu-render"
rm "$TEST_ROOT/dev/gpu-render"
umount "$TEST_ROOT/dev/dri/renderD128"
`,
			removed:     true,
			captureSync: true,
			wantRemoved: []string{"/dev/gpu-render", "/dev/dri/renderD128"},
		},
		{
			name:  "duplicate aliases removed",
			paths: []string{"/dev/dri/renderD128", "/dev/dri/renderD128"},
			hook: `umount "$TEST_ROOT/dev/dri/renderD128"
rm "$TEST_ROOT/dev/dri/renderD128"
`,
			noOCIMount:  true,
			removed:     true,
			wantRemoved: []string{"/dev/dri/renderD128"},
		},
		{
			name:  "unchanged alias retains original backing",
			paths: []string{"/dev/gpu-render", "/dev/dri/renderD128"},
			hook: `mount --bind /dev/dri/renderD129 "$TEST_ROOT/dev/gpu-render"
`,
			noOCIMount:    true,
			ordinaryMinor: 129,
			privateMinor:  128,
		},
		{
			name:  "replacement with retained peer mount",
			paths: []string{"/dev/gpu-render", "/dev/dri/renderD128"},
			hook: `mount --bind /dev/dri/renderD129 "$TEST_ROOT/dev/gpu-render"
mount --move "$PREEXISTING_RENDER" "$TEST_ROOT/dev/dri/renderD128"
`,
			noOCIMount:      true,
			retainedPeer:    true,
			ordinaryMinor:   129,
			privateMinor:    128,
			wantPrepared:    2,
			wantPreparedSet: true,
		},
		{
			name:  "same replacement across aliases",
			paths: []string{"/dev/gpu-render", "/dev/dri/renderD128"},
			hook: `mount --bind /dev/dri/renderD129 "$TEST_ROOT/dev/gpu-render"
mount --bind /dev/dri/renderD129 "$TEST_ROOT/dev/dri/renderD128"
`,
			noOCIMount:      true,
			ordinaryMinor:   129,
			wantPrepared:    2,
			wantPreparedSet: true,
		},
		{
			name: "replacement into selected destination",
			hook: `mount --bind /dev/dri/renderD129 "$TEST_ROOT/dev/dri/renderD128"
`,
			noOCIMount:      true,
			additionalMinor: 129,
			ordinaryMinor:   129,
		},
		{
			name: "replacement into removed selected destination",
			hook: `mount --bind /dev/dri/renderD129 "$TEST_ROOT/dev/dri/renderD128"
`,
			noOCIMount:       true,
			additionalMinor:  129,
			removeAdditional: true,
			ordinaryMinor:    129,
			wantRemoved:      []string{"/dev/dri/renderD129"},
		},
		{
			name: "replacement into unverified selected destination",
			hook: `mount --bind /dev/dri/renderD129 "$TEST_ROOT/dev/dri/renderD128"
mount --bind /dev/dri/card0 "$TEST_ROOT/dev/dri/renderD129"
`,
			noOCIMount:      true,
			additionalMinor: 129,
			ordinaryMinor:   129,
			wantRemoved:     []string{"/dev/dri/renderD129"},
		},
		{
			name: "cyclic replacements",
			hook: `mount --bind /dev/dri/renderD129 "$TEST_ROOT/dev/dri/renderD128"
mount --bind /dev/dri/renderD128 "$TEST_ROOT/dev/dri/renderD129"
`,
			noOCIMount:         true,
			additionalMinor:    129,
			cyclicReplacements: 1,
			ordinaryMinor:      129,
			wantPrepared:       2,
			wantPreparedSet:    true,
		},
		{
			name: "cyclic replacements reversed spec",
			hook: `mount --bind /dev/dri/renderD129 "$TEST_ROOT/dev/dri/renderD128"
mount --bind /dev/dri/renderD128 "$TEST_ROOT/dev/dri/renderD129"
`,
			noOCIMount:         true,
			additionalMinor:    129,
			cyclicReplacements: 2,
			ordinaryMinor:      129,
			wantPrepared:       2,
			wantPreparedSet:    true,
		},
		{
			name:  "conflicting alias replacements",
			paths: []string{"/dev/gpu-render", "/dev/dri/renderD128"},
			hook: `mount --bind /dev/dri/renderD129 "$TEST_ROOT/dev/gpu-render"
mount --bind /dev/dri/renderD130 "$TEST_ROOT/dev/dri/renderD128"
`,
			noOCIMount: true,
			wantError:  "conflicting render replacements",
		},
		{
			name: "primary replacement revokes private backing",
			hook: `umount "$TEST_ROOT/dev/dri/renderD128"
mount --bind /dev/dri/card0 "$TEST_ROOT/dev/dri/renderD128"
`,
			noOCIMount:                true,
			removed:                   true,
			unverifiedReplacement:     true,
			checkOrdinaryAfterRemoval: true,
			ordinarySource:            "/dev/dri/card0",
			wantRemoved:               []string{"/dev/dri/renderD128"},
		},
		{
			name: "unverified render replacement revokes private backing",
			hook: `umount "$TEST_ROOT/dev/dri/renderD128"
mount --bind /dev/dri/renderD129 "$TEST_ROOT/dev/dri/renderD128"
`,
			noOCIMount:                true,
			ordinaryMinor:             129,
			removed:                   true,
			unverifiedReplacement:     true,
			checkOrdinaryAfterRemoval: true,
			wantRemoved:               []string{"/dev/dri/renderD128"},
		},
		{
			name: "same minor wrong major replacement revokes private backing",
			hook: `umount "$TEST_ROOT/dev/dri/renderD128"
mount --bind /dev/dri/wrongMajor128 "$TEST_ROOT/dev/dri/renderD128"
`,
			noOCIMount:            true,
			removed:               true,
			unverifiedReplacement: true,
			wantRemoved:           []string{"/dev/dri/renderD128"},
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			if os.Geteuid() != 0 {
				t.Skip("mount test requires root")
			}
			runtime.LockOSThread()
			if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
				runtime.UnlockOSThread()
				t.Skipf("cannot create a mount namespace: %v", err)
			}
			if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
				t.Skipf("cannot make the mount namespace private: %v", err)
			}
			root := t.TempDir()
			hostDev := t.TempDir()
			makeCharDeviceAt(t, filepath.Join(hostDev, "dri/renderD128"), 226, 128)
			makeCharDeviceAt(t, filepath.Join(hostDev, "dri/renderD129"), 226, 129)
			makeCharDeviceAt(t, filepath.Join(hostDev, "dri/renderD130"), 226, 130)
			makeCharDeviceAt(t, filepath.Join(hostDev, "dri/card0"), 226, 0)
			makeCharDeviceAt(t, filepath.Join(hostDev, "dri/wrongMajor128"), 195, 128)
			if c.directoryBind && c.ordinaryMinor != 0 && c.ordinaryMinor != 128 {
				makeCharDeviceAt(t, filepath.Join(hostDev, "alternate/renderD128"), 226, c.ordinaryMinor)
			}
			ociDev := t.TempDir()
			if c.independentOCI {
				makeCharDeviceAt(t, filepath.Join(ociDev, "dri/renderD128"), 226, 128)
			}
			mountFakeDevDirectory(t, hostDev)
			if err := unix.Mount("", "/dev", "", unix.MS_REMOUNT|unix.MS_BIND|unix.MS_NODEV, ""); err != nil {
				t.Fatalf("making the fake host dev directory nodev failed: %v", err)
			}
			devChar := writeSysfsDevChar(t, "226:128", "renderD128", "nvidia")
			sysfs := filepath.Dir(filepath.Dir(devChar))
			if !c.unverifiedReplacement {
				addSysfsDevChar(t, sysfs, "226:129", "renderD129", "nvidia")
			}
			addSysfsDevChar(t, sysfs, "226:130", "renderD130", "nvidia")
			if err := unix.Mount(sysfs, "/sys", "", unix.MS_BIND, ""); err != nil {
				t.Skipf("cannot bind the fake sysfs directory: %v", err)
			}
			t.Cleanup(func() {
				if err := unix.Unmount("/sys", unix.MNT_DETACH); err != nil {
					t.Errorf("unmounting the fake sysfs directory failed: %v", err)
				}
			})

			hookPath := filepath.Join(t.TempDir(), "reconcile-render-node.sh")
			checkPath := "/dev/dri/renderD128"
			if len(c.paths) != 0 {
				checkPath = c.paths[0]
			}
			missingDeviceCheck := ""
			if c.noOCIMount {
				kind := "CANONICAL"
				if checkPath != "/dev/dri/renderD128" {
					kind = "ALIAS"
				}
				missingDeviceCheck = fmt.Sprintf(`if ! test -e "$TEST_ROOT%s"; then
printf 'NO-BIND %s HOOK ENOENT\n' >&2
exit 1
fi
`, checkPath, kind)
			}
			hook := `#!/bin/sh
set -eu
` + missingDeviceCheck + `test -c "$TEST_ROOT` + checkPath + `"
test "$(stat -c '%t:%T' "$TEST_ROOT` + checkPath + `")" = e2:80
` + c.hook
			if c.removeAdditional {
				hook += fmt.Sprintf("umount \"$TEST_ROOT/dev/dri/renderD%d\"\nrm \"$TEST_ROOT/dev/dri/renderD%d\"\n", c.additionalMinor, c.additionalMinor)
			}
			hook += "\n"
			if err := os.WriteFile(hookPath, []byte(hook), 0755); err != nil {
				t.Fatalf("WriteFile(hook) failed: %v", err)
			}
			timeout := 10
			paths := c.paths
			if paths == nil {
				paths = []string{"/dev/dri/renderD128"}
			}
			preexistingPath := ""
			if c.retainedPeer {
				preexistingPath = filepath.Join(t.TempDir(), "pre-existing-render")
			}
			if c.imageNode {
				for _, path := range paths {
					makeCharDeviceAt(t, filepath.Join(root, path), 226, 128)
				}
			}
			var devices []specs.LinuxDevice
			var mounts []specs.Mount
			for _, path := range paths {
				devices = append(devices, specs.LinuxDevice{Path: path, Type: "c", Major: 226, Minor: 128})
				if c.noOCIMount {
					continue
				}
				sourceDev := hostDev
				if c.independentOCI {
					sourceDev = ociDev
				}
				if c.directoryBind && path == "/dev/dri/renderD128" {
					mounts = append(mounts, specs.Mount{Type: "bind", Source: filepath.Join(sourceDev, "dri"), Destination: "/dev/dri", Options: []string{"bind"}})
					continue
				}
				mounts = append(mounts, specs.Mount{Type: "bind", Source: filepath.Join(sourceDev, "dri/renderD128"), Destination: path, Options: []string{"bind"}})
			}
			if c.additionalMinor != 0 {
				additionalDevice := specs.LinuxDevice{Path: fmt.Sprintf("/dev/dri/renderD%d", c.additionalMinor), Type: "c", Major: 226, Minor: c.additionalMinor}
				if c.cyclicReplacements == 2 {
					devices = append([]specs.LinuxDevice{additionalDevice}, devices...)
				} else {
					devices = append(devices, additionalDevice)
				}
			}
			spec := &specs.Spec{
				Root:    &specs.Root{Path: root},
				Process: &specs.Process{Env: []string{"NVIDIA_DRIVER_CAPABILITIES=all"}},
				Mounts:  mounts,
				Hooks: &specs.Hooks{CreateContainer: []specs.Hook{{
					Path:    hookPath,
					Args:    []string{hookPath},
					Env:     []string{fmt.Sprintf("TEST_ROOT=%s", root), "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"},
					Timeout: &timeout,
				}}},
				Linux: &specs.Linux{Devices: devices},
			}
			if c.retainedPeer {
				spec.Hooks.CreateContainer[0].Env = append(spec.Hooks.CreateContainer[0].Env, "PREEXISTING_RENDER="+preexistingPath)
			}
			conf := &config.Config{NVProxy: true, NVProxyAllowedDriverCapabilities: "display", TestOnlyAllowRunAsCurrentUserWithoutChroot: true}
			rootfsConf := specutils.GoferMountConf{Lower: specutils.Lisafs, Upper: specutils.NoOverlay}
			devRoot := DevGoferRoot{FD: -1}
			t.Cleanup(func() {
				if err := cleanupDevGoferRoot(&devRoot); err != nil {
					t.Errorf("cleaning up the dev gofer root failed: %v", err)
				}
			})
			t.Cleanup(func() {
				unmountLayers(t, filepath.Join(root, "dev/dri/renderD128"))
				for _, path := range paths {
					unmountLayers(t, filepath.Join(root, path))
				}
				unmountPreparedRoot(t, root)
			})
			if c.retainedPeer {
				if err := os.WriteFile(preexistingPath, nil, 0600); err != nil {
					t.Fatalf("WriteFile(pre-existing render) failed: %v", err)
				}
				if err := unix.Mount(filepath.Join(hostDev, "dri/renderD129"), preexistingPath, "", unix.MS_BIND, ""); err != nil {
					t.Fatalf("mounting pre-existing render failed: %v", err)
				}
				t.Cleanup(func() { unmountLayers(t, preexistingPath) })
			}
			mountConfs := make([]specutils.GoferMountConf, len(mounts)+1)
			for i := range mountConfs {
				mountConfs[i] = rootfsConf
			}
			var gotPrepared []PreparedDevice
			var gotRemoved []string
			var syncPrepared func(PreparedDeviceReport) error
			if c.noOCIMount || c.captureSync {
				syncPrepared = func(report PreparedDeviceReport) error {
					gotPrepared = append(gotPrepared, report.Devices...)
					gotRemoved = append(gotRemoved, report.RemovedRenderPaths...)
					return nil
				}
			}
			checkOrdinaryRenderSource := func(minor uint32, sourcePath string) {
				t.Helper()
				ordinaryPath := filepath.Join(root, checkPath)
				var sourceStat, ordinaryStat unix.Stat_t
				if err := unix.Stat(sourcePath, &sourceStat); err != nil {
					t.Fatalf("stat(source render node) failed: %v", err)
				}
				if err := unix.Stat(ordinaryPath, &ordinaryStat); err != nil {
					t.Fatalf("stat(ordinary render node) failed: %v", err)
				}
				if ordinaryStat.Mode&unix.S_IFMT != unix.S_IFCHR || unix.Major(ordinaryStat.Rdev) != 226 || unix.Minor(ordinaryStat.Rdev) != minor {
					t.Errorf("ordinary render node is mode %#o device %d:%d, want character device 226:%d", ordinaryStat.Mode, unix.Major(ordinaryStat.Rdev), unix.Minor(ordinaryStat.Rdev), minor)
				}
				if ordinaryStat.Dev != sourceStat.Dev || ordinaryStat.Ino != sourceStat.Ino {
					t.Errorf("ordinary render backing = dev %d inode %d, want source dev %d inode %d", ordinaryStat.Dev, ordinaryStat.Ino, sourceStat.Dev, sourceStat.Ino)
				}
			}
			checkOrdinaryRenderDevice := func(minor uint32, sourceDev string) {
				t.Helper()
				checkOrdinaryRenderSource(minor, filepath.Join(sourceDev, fmt.Sprintf("dri/renderD%d", minor)))
			}
			checkOrdinaryRenderMount := func() {
				t.Helper()
				mounted, err := preparedMountPointExists("/proc", filepath.Join(root, checkPath))
				if err != nil {
					t.Fatalf("checking the ordinary render mount failed: %v", err)
				}
				if !mounted {
					t.Error("ordinary render path has no device mount")
				}
			}
			if c.independentOCI {
				var hostStat, ociStat unix.Stat_t
				if err := unix.Stat(filepath.Join(hostDev, "dri/renderD128"), &hostStat); err != nil {
					t.Fatalf("stat(host render node) failed: %v", err)
				}
				if err := unix.Stat(filepath.Join(ociDev, "dri/renderD128"), &ociStat); err != nil {
					t.Fatalf("stat(OCI render node) failed: %v", err)
				}
				if hostStat.Dev == ociStat.Dev && hostStat.Ino == ociStat.Ino {
					t.Fatal("OCI and canonical host render nodes unexpectedly share an inode")
				}
			}
			replacementSentinelFD := -1
			var replacementSentinelPaddingFDs []int
			var replacementSentinelStat unix.Stat_t
			if c.checkReplacementFDOwnership {
				replacementSentinelPath := filepath.Join(t.TempDir(), "replacement-sentinel")
				if err := os.WriteFile(replacementSentinelPath, []byte("sentinel"), 0600); err != nil {
					t.Fatalf("WriteFile(replacement sentinel) failed: %v", err)
				}
				if err := unix.Stat(replacementSentinelPath, &replacementSentinelStat); err != nil {
					t.Fatalf("Stat(replacement sentinel) failed: %v", err)
				}
				originalMountPinnedRenderNodeReplacementFD := mountPinnedRenderNodeReplacementFD
				mountPinnedRenderNodeReplacementFD = func(fd int, dst, procPath string) error {
					if err := originalMountPinnedRenderNodeReplacementFD(fd, dst, procPath); err != nil {
						return err
					}
					for {
						sentinelFD, err := unix.Open(replacementSentinelPath, unix.O_RDONLY|unix.O_CLOEXEC, 0)
						if err != nil {
							return fmt.Errorf("opening replacement sentinel: %w", err)
						}
						if sentinelFD == fd {
							replacementSentinelFD = sentinelFD
							return nil
						}
						replacementSentinelPaddingFDs = append(replacementSentinelPaddingFDs, sentinelFD)
					}
				}
				t.Cleanup(func() {
					mountPinnedRenderNodeReplacementFD = originalMountPinnedRenderNodeReplacementFD
					for _, fd := range replacementSentinelPaddingFDs {
						_ = unix.Close(fd)
					}
					if replacementSentinelFD >= 0 {
						_ = unix.Close(replacementSentinelFD)
					}
				})
			}
			setupErr := SetupRootFS(spec, conf, mountConfs, 0, &devRoot, nil, nil, syncPrepared, "test", t.TempDir())
			if c.wantError != "" {
				if setupErr == nil || !strings.Contains(setupErr.Error(), c.wantError) {
					t.Fatalf("SetupRootFS() error = %v, want substring %q", setupErr, c.wantError)
				}
				if len(gotPrepared) != 0 {
					t.Errorf("post-hook prepared devices = %+v, want no report after rejected replacements", gotPrepared)
				}
				return
			}
			if setupErr != nil {
				t.Fatalf("SetupRootFS() with a render-node hook failed: %v", setupErr)
			}
			if c.checkReplacementFDOwnership {
				if replacementSentinelFD < 0 {
					t.Fatal("directory replacement did not reopen the source descriptor as a sentinel")
				}
				var currentSentinelStat unix.Stat_t
				if err := unix.Fstat(replacementSentinelFD, &currentSentinelStat); err != nil {
					t.Errorf("Fstat(replacement sentinel FD %d) failed: %v, want an open sentinel", replacementSentinelFD, err)
				} else if currentSentinelStat.Dev != replacementSentinelStat.Dev || currentSentinelStat.Ino != replacementSentinelStat.Ino {
					t.Errorf("replacement sentinel FD %d has device %d inode %d, want device %d inode %d", replacementSentinelFD, currentSentinelStat.Dev, currentSentinelStat.Ino, replacementSentinelStat.Dev, replacementSentinelStat.Ino)
				}
			}
			if c.noOCIMount {
				wantPrepared := 0
				if c.ordinaryMinor != 0 && c.ordinaryMinor != 128 && !c.unverifiedReplacement {
					wantPrepared = 1
				}
				if c.wantPreparedSet {
					wantPrepared = c.wantPrepared
				}
				if len(gotPrepared) != wantPrepared {
					t.Errorf("post-hook prepared devices = %+v, want %d replacements", gotPrepared, wantPrepared)
				}
			}
			if c.wantRemoved != nil && !slices.Equal(gotRemoved, c.wantRemoved) {
				t.Errorf("post-hook removed render paths = %+v, want %+v", gotRemoved, c.wantRemoved)
			}
			if !c.removed {
				if c.noOCIMount && c.hook == "" {
					unmountLayers(t, filepath.Join(root, checkPath))
					if _, err := os.Lstat(filepath.Join(root, checkPath)); !errors.Is(err, os.ErrNotExist) {
						t.Errorf("direct-image staging alias = %v, want ENOENT after detaching gofer mounts", err)
					}
					t.Logf("NO-BIND DIRECT-IMAGE STAGING CLEANUP PASS path=%q", checkPath)
				} else if c.noOCIMount {
					minor := c.ordinaryMinor
					if minor == 0 {
						minor = 128
					}
					checkOrdinaryRenderDevice(minor, hostDev)
					checkOrdinaryRenderMount()
					kind := "CANONICAL"
					if checkPath != "/dev/dri/renderD128" {
						kind = "ALIAS"
					}
					t.Logf("NO-BIND %s HOOK PASS mode=char rdev=226:%d", kind, minor)
				}
				if c.independentOCI {
					checkOrdinaryRenderDevice(128, ociDev)
					if !c.directoryBind {
						checkOrdinaryRenderMount()
					}
					kind := "FILE"
					if c.directoryBind {
						kind = "DIRECTORY"
					}
					t.Logf("OCI %s BIND INDEPENDENCE preserved=true", kind)
				}
				privateMinor := c.privateMinor
				if privateMinor == 0 {
					privateMinor = c.ordinaryMinor
				}
				if privateMinor == 0 {
					privateMinor = 128
				}
				hasReplacement := c.ordinaryMinor != 0 && c.ordinaryMinor != 128 && !c.unverifiedReplacement
				if hasReplacement {
					replacementPath := fmt.Sprintf("dri/renderD%d", c.ordinaryMinor)
					checkDevGoferDevice(t, devRoot.FD, replacementPath, 226, c.ordinaryMinor)
					checkDevGoferMountCount(t, devRoot, "dev/"+replacementPath, 1)
				}
				if c.cyclicReplacements != 0 {
					checkDevGoferDevice(t, devRoot.FD, "dri/renderD128", 226, 128)
					checkDevGoferMountCount(t, devRoot, "dev/dri/renderD128", 1)
					checkDevGoferDevice(t, devRoot.FD, "dri/renderD129", 226, 129)
					checkDevGoferMountCount(t, devRoot, "dev/dri/renderD129", 1)
				} else if hasReplacement && privateMinor == c.ordinaryMinor {
					fd, err := unix.Openat(devRoot.FD, "dri/renderD128", unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
					if err == nil {
						_ = unix.Close(fd)
						t.Error("replaced original canonical render node is still present")
					} else if !errors.Is(err, unix.ENOENT) {
						t.Fatalf("opening replaced original canonical node failed: %v", err)
					}
					checkDevGoferMountCount(t, devRoot, "dev/dri/renderD128", 0)
				} else {
					checkDevGoferDevice(t, devRoot.FD, "dri/renderD128", 226, privateMinor)
					checkDevGoferMountCount(t, devRoot, "dev/dri/renderD128", 1)
				}
				if c.directoryBind {
					t.Log("DIRECTORY BOUND ALIAS SURVIVES")
				}
				return
			}
			fd, err := unix.Openat(devRoot.FD, "dri/renderD128", unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
			if err == nil {
				unix.Close(fd)
				t.Errorf("removed render node is still present in the dev gofer")
			} else if !errors.Is(err, unix.ENOENT) {
				t.Fatalf("opening the removed render node failed with %v, want ENOENT", err)
			}
			if c.checkOrdinaryAfterRemoval {
				minor := c.ordinaryMinor
				sourcePath := c.ordinarySource
				if sourcePath == "" {
					sourcePath = filepath.Join(hostDev, fmt.Sprintf("dri/renderD%d", minor))
				}
				checkOrdinaryRenderSource(minor, sourcePath)
				checkOrdinaryRenderMount()
			}
			if c.imageNode {
				t.Logf("IMAGE NODE REVOCATION path=%q err=%v", "dri/renderD128", err)
			}
			if c.noOCIMount {
				t.Log("NO-BIND ALIAS RECONCILED removed=true")
			}
		})
	}
}

// checkRenderHookStorageCount checks the number of retained hook-view storage directories.
func checkRenderHookStorageCount(t *testing.T, bundleDir string, want int) {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(bundleDir, "render-hook-view-*"))
	if err != nil {
		t.Fatalf("Glob(render-hook-view) failed: %v", err)
	}
	if len(paths) != want {
		t.Errorf("runtime hook storage count = %d, want %d: %v", len(paths), want, paths)
	}
}

// checkNoRenderHookStorage checks that no hook-view storage remains in bundleDir.
func checkNoRenderHookStorage(t *testing.T, bundleDir string) {
	t.Helper()
	checkRenderHookStorageCount(t, bundleDir, 0)
}

// TestCleanupRenderHookStorageRemovesOnlyOwnedStorage checks bundle cleanup
// without removing unrelated files.
func TestCleanupRenderHookStorageRemovesOnlyOwnedStorage(t *testing.T) {
	bundleDir := t.TempDir()
	const sandboxID = "cleanup-sandbox"
	const containerID = "cleanup-test"
	storage := renderHookRootStoragePath(bundleDir, sandboxID, containerID)
	if err := os.Mkdir(storage, 0700); err != nil {
		t.Fatalf("Mkdir(render hook storage) failed: %v", err)
	}
	if err := os.Mkdir(filepath.Join(storage, "work"), 0700); err != nil {
		t.Fatalf("Mkdir(owned storage work) failed: %v", err)
	}
	if err := os.WriteFile(filepath.Join(storage, "work", "upper-data"), []byte("owned"), 0600); err != nil {
		t.Fatalf("WriteFile(owned storage) failed: %v", err)
	}
	if err := os.WriteFile(filepath.Join(storage, "render-hook.lock"), nil, 0600); err != nil {
		t.Fatalf("WriteFile(owned storage lock) failed: %v", err)
	}
	otherStorage := renderHookRootStoragePath(bundleDir, "other-sandbox", containerID)
	if err := os.Mkdir(otherStorage, 0700); err != nil {
		t.Fatalf("Mkdir(other storage) failed: %v", err)
	}
	unrelatedPath := filepath.Join(otherStorage, "unrelated")
	unrelatedContents := []byte("preserve")
	if err := os.WriteFile(unrelatedPath, unrelatedContents, 0600); err != nil {
		t.Fatalf("WriteFile(unrelated) failed: %v", err)
	}
	if err := CleanupRenderHookStorage(bundleDir, sandboxID, containerID); err != nil {
		t.Fatalf("CleanupRenderHookStorage() failed: %v", err)
	}
	if _, err := os.Lstat(storage); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("owned storage err = %v, want ENOENT", err)
	}
	contents, err := os.ReadFile(unrelatedPath)
	if err != nil {
		t.Fatalf("ReadFile(unrelated) failed: %v", err)
	}
	if string(contents) != string(unrelatedContents) {
		t.Errorf("unrelated contents = %q, want %q", contents, unrelatedContents)
	}
}

// TestCleanupRenderHookStoragePreservesLockedStorage checks that cleanup cannot
// remove a live owner's storage and succeeds after the owner releases it.
func TestCleanupRenderHookStoragePreservesLockedStorage(t *testing.T) {
	rootDir := t.TempDir()
	storage := renderHookRootStoragePath(rootDir, "sandbox", "container")
	if err := os.MkdirAll(filepath.Join(storage, "upper"), 0700); err != nil {
		t.Fatalf("MkdirAll(live storage) failed: %v", err)
	}
	sentinelPath := filepath.Join(storage, "upper", "live")
	if err := os.WriteFile(sentinelPath, []byte("live"), 0600); err != nil {
		t.Fatalf("WriteFile(live storage sentinel) failed: %v", err)
	}
	lockFile, err := os.OpenFile(filepath.Join(storage, "render-hook.lock"), os.O_RDWR|os.O_CREATE|unix.O_CLOEXEC, 0600)
	if err != nil {
		t.Fatalf("OpenFile(storage lock) failed: %v", err)
	}
	defer lockFile.Close()
	if err := unix.Flock(int(lockFile.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatalf("locking live storage failed: %v", err)
	}
	if err := CleanupRenderHookStorage(rootDir, "sandbox", "container"); !errors.Is(err, unix.EWOULDBLOCK) {
		t.Fatalf("CleanupRenderHookStorage() error = %v, want EWOULDBLOCK", err)
	}
	contents, err := os.ReadFile(sentinelPath)
	if err != nil || string(contents) != "live" {
		t.Errorf("live storage contents = %q, %v, want preserved", contents, err)
	}
	if err := lockFile.Close(); err != nil {
		t.Fatalf("closing storage lock failed: %v", err)
	}
	if err := CleanupRenderHookStorage(rootDir, "sandbox", "container"); err != nil {
		t.Fatalf("CleanupRenderHookStorage() after unlock failed: %v", err)
	}
	if _, err := os.Lstat(storage); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("storage after unlock err = %v, want ENOENT", err)
	}
}

// TestRenderHookStorageRemovalPreservesMarkerAfterPartialFailure checks cleanup
// and gofer unwind retries after an undeletable child blocks upper removal.
func TestRenderHookStorageRemovalPreservesMarkerAfterPartialFailure(t *testing.T) {
	for _, cleanupMode := range []string{"destroy", "gofer-unwind"} {
		t.Run(cleanupMode, func(t *testing.T) {
			if os.Geteuid() != 0 {
				t.Skip("mount test requires root")
			}
			runtime.LockOSThread()
			if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
				runtime.UnlockOSThread()
				t.Skipf("cannot create a mount namespace: %v", err)
			}
			if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
				t.Skipf("cannot make the mount namespace private: %v", err)
			}
			rootDir := t.TempDir()
			storage := renderHookRootStoragePath(rootDir, "sandbox", "container")
			blockedChild := filepath.Join(storage, "upper", "blocked")
			if err := os.MkdirAll(blockedChild, 0700); err != nil {
				t.Fatalf("MkdirAll(blocked upper child) failed: %v", err)
			}
			if err := os.Mkdir(filepath.Join(storage, "work"), 0700); err != nil {
				t.Fatalf("Mkdir(storage work) failed: %v", err)
			}
			if err := os.WriteFile(filepath.Join(storage, "render-hook.lock"), nil, 0600); err != nil {
				t.Fatalf("WriteFile(storage marker) failed: %v", err)
			}
			blockingSource := t.TempDir()
			if err := unix.Mount(blockingSource, blockedChild, "", unix.MS_BIND, ""); err != nil {
				t.Skipf("cannot bind the undeletable upper child: %v", err)
			}
			t.Cleanup(func() {
				_ = unix.Unmount(blockedChild, unix.MNT_DETACH)
			})
			removeStorage := func() error {
				return CleanupRenderHookStorage(rootDir, "sandbox", "container")
			}
			if cleanupMode == "gofer-unwind" {
				removeStorage = func() error {
					return unmountRenderHookView(renderHookView{storage: storage})
				}
			}
			if err := removeStorage(); err == nil {
				t.Fatal("storage removal succeeded with a mounted upper child, want failure")
			}
			if _, err := os.Lstat(filepath.Join(storage, "render-hook.lock")); err != nil {
				t.Fatalf("ownership marker after partial removal = %v, want preserved", err)
			}
			if err := unix.Unmount(blockedChild, unix.MNT_DETACH); err != nil {
				t.Fatalf("unmounting the blocking upper child failed: %v", err)
			}
			if err := removeStorage(); err != nil {
				t.Fatalf("storage removal retry failed: %v", err)
			}
			if _, err := os.Lstat(storage); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("storage after successful retry = %v, want ENOENT", err)
			}
		})
	}
}

// TestMountPlannedRenderHookViewStatxFailureCleansView checks that directory
// identity failure after mounting still detaches the view and removes storage.
func TestMountPlannedRenderHookViewStatxFailureCleansView(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("mount test requires root")
	}
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
		runtime.UnlockOSThread()
		t.Skipf("cannot create a mount namespace: %v", err)
	}
	if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
		t.Skipf("cannot make the mount namespace private: %v", err)
	}
	root := t.TempDir()
	source := t.TempDir()
	mountPoint := filepath.Join(root, "dev")
	if err := os.Mkdir(mountPoint, 0755); err != nil {
		t.Fatalf("Mkdir(view destination) failed: %v", err)
	}
	storage := filepath.Join(t.TempDir(), "storage")
	var storageLock *os.File
	mountView := func(view renderHookView, _, _, _ string) (renderHookView, error) {
		if err := os.Mkdir(storage, 0700); err != nil {
			return view, err
		}
		lockFile, err := lockRenderHookStorage(storage, false)
		if err != nil {
			return view, err
		}
		storageLock = lockFile
		if err := unix.Mount(source, mountPoint, "", unix.MS_BIND, ""); err != nil {
			_ = lockFile.Close()
			_ = os.RemoveAll(storage)
			return view, err
		}
		view.mountPoint = mountPoint
		view.devMountPoint = mountPoint
		view.storage = storage
		view.storageLock = lockFile
		return view, nil
	}
	views := renderHookViews{stagingDirectories: make(map[string]unix.Statx_t)}
	t.Cleanup(func() {
		_ = views.Cleanup()
		unmountLayers(t, mountPoint)
		if storageLock != nil {
			_ = storageLock.Close()
		}
		_ = os.RemoveAll(storage)
	})
	oldStatx := statx
	statx = func(dirFD int, path string, flags int, mask int, st *unix.Statx_t) error {
		if path == mountPoint {
			return unix.EIO
		}
		return oldStatx(dirFD, path, flags, mask, st)
	}
	t.Cleanup(func() { statx = oldStatx })
	err := mountPlannedRenderHookView(renderHookView{destination: "/dev", mountView: mountView}, root, "/proc", t.TempDir(), &views)
	if !errors.Is(err, unix.EIO) {
		t.Fatalf("mountPlannedRenderHookView() error = %v, want EIO", err)
	}
	statx = oldStatx
	mounted, err := preparedMountPointExists("/proc", mountPoint)
	if err != nil {
		t.Fatalf("checking view mount after statx failure failed: %v", err)
	}
	if mounted {
		t.Error("statx-failed view is still mounted")
	}
	if _, err := os.Lstat(storage); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("statx-failed view storage err = %v, want ENOENT", err)
	}
	if !t.Failed() {
		t.Log("STATX_FAILURE_VIEW_CLEANUP_PASS")
	}
}

// TestMountRenderHookOverlayViewUsesPrivateStorage checks read-only bundles and
// storage release through explicit cleanup and mount-namespace teardown.
func TestMountRenderHookOverlayViewUsesPrivateStorage(t *testing.T) {
	for _, cleanupMode := range []string{"view-cleanup", "namespace-teardown"} {
		t.Run(cleanupMode, func(t *testing.T) {
			if os.Geteuid() != 0 {
				t.Skip("mount test requires root")
			}
			runtime.LockOSThread()
			if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
				runtime.UnlockOSThread()
				t.Skipf("cannot create a mount namespace: %v", err)
			}
			if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
				t.Skipf("cannot make the mount namespace private: %v", err)
			}
			root := t.TempDir()
			if err := os.MkdirAll(filepath.Join(root, "dev/nested"), 0755); err != nil {
				t.Fatalf("MkdirAll(view and nested destinations) failed: %v", err)
			}
			nestedSource := t.TempDir()
			if err := unix.Mount(nestedSource, filepath.Join(root, "dev/nested"), "", unix.MS_BIND, ""); err != nil {
				t.Skipf("cannot bind the nested view mount: %v", err)
			}
			privateRoot := t.TempDir()
			if err := unix.Mount("render-hook-private", privateRoot, "tmpfs", 0, "mode=0700"); err != nil {
				t.Skipf("cannot mount private gofer storage: %v", err)
			}
			procPath := filepath.Join(privateRoot, "proc")
			if err := os.Mkdir(procPath, 0755); err != nil {
				t.Fatalf("Mkdir(private proc path) failed: %v", err)
			}
			if err := unix.Mount("/proc", procPath, "", unix.MS_BIND|unix.MS_RDONLY, ""); err != nil {
				t.Skipf("cannot bind private procfs: %v", err)
			}
			bundleDir := t.TempDir()
			if err := unix.Mount(bundleDir, bundleDir, "", unix.MS_BIND, ""); err != nil {
				t.Skipf("cannot self-bind the bundle: %v", err)
			}
			if err := unix.Mount("", bundleDir, "", unix.MS_BIND|unix.MS_REMOUNT|unix.MS_RDONLY, ""); err != nil {
				t.Skipf("cannot make the bundle read-only: %v", err)
			}
			t.Cleanup(func() {
				unmountLayers(t, filepath.Join(root, "dev/nested"))
				unmountLayers(t, filepath.Join(root, "dev"))
				unmountLayers(t, procPath)
				unmountLayers(t, privateRoot)
				unmountLayers(t, bundleDir)
			})
			mounted, err := mountRenderHookOverlayView(renderHookView{destination: "/dev"}, root, procPath, bundleDir)
			if err != nil {
				t.Fatalf("mountRenderHookOverlayView() with a read-only bundle failed: %v", err)
			}
			if !pathWithinMount(mounted.storage, privateRoot) {
				t.Errorf("view storage = %q, want beneath private root %q", mounted.storage, privateRoot)
			}
			for _, dir := range []string{"upper", "work"} {
				if info, err := os.Stat(filepath.Join(mounted.storage, dir)); err != nil || !info.IsDir() {
					t.Errorf("private %s directory = %v, %v, want present", dir, info, err)
				}
			}
			entries, err := os.ReadDir(bundleDir)
			if err != nil || len(entries) != 0 {
				t.Errorf("read-only bundle entries = %v, %v, want empty", entries, err)
			}
			switch cleanupMode {
			case "view-cleanup":
				if err := unmountRenderHookView(mounted); err != nil {
					t.Fatalf("unmountRenderHookView() failed: %v", err)
				}
				if _, err := os.Lstat(mounted.storage); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("private view storage after cleanup = %v, want ENOENT", err)
				}
			case "namespace-teardown":
				if err := unix.Unmount(mounted.mountPoint, unix.MNT_DETACH); err != nil {
					t.Fatalf("detaching the view failed: %v", err)
				}
				if err := mounted.storageLock.Close(); err != nil {
					t.Fatalf("closing the private storage lock failed: %v", err)
				}
			}
			if err := unix.Unmount(procPath, unix.MNT_DETACH); err != nil {
				t.Fatalf("detaching private procfs failed: %v", err)
			}
			if err := unix.Unmount(privateRoot, unix.MNT_DETACH); err != nil {
				t.Fatalf("detaching private storage failed: %v", err)
			}
			entries, err = os.ReadDir(privateRoot)
			if err != nil || len(entries) != 0 {
				t.Errorf("private storage root after teardown = %v, %v, want empty", entries, err)
			}
			entries, err = os.ReadDir(bundleDir)
			if err != nil || len(entries) != 0 {
				t.Errorf("bundle after teardown = %v, %v, want empty", entries, err)
			}
		})
	}
}

// TestMountRenderHookOverlayViewPreservesExistingStorage checks that a storage
// collision does not remove the existing directory.
func TestMountRenderHookOverlayViewPreservesExistingStorage(t *testing.T) {
	root := t.TempDir()
	storage := filepath.Join(t.TempDir(), "existing-storage")
	if err := os.Mkdir(storage, 0700); err != nil {
		t.Fatalf("Mkdir(existing storage) failed: %v", err)
	}
	sentinelPath := filepath.Join(storage, "sentinel")
	sentinelContents := []byte("preserve")
	if err := os.WriteFile(sentinelPath, sentinelContents, 0600); err != nil {
		t.Fatalf("WriteFile(existing sentinel) failed: %v", err)
	}
	view := renderHookView{destination: "/", storage: storage}
	if _, err := mountRenderHookOverlayView(view, root, "/proc", t.TempDir()); !errors.Is(err, os.ErrExist) {
		t.Fatalf("mountRenderHookOverlayView() error = %v, want EEXIST", err)
	}
	contents, err := os.ReadFile(sentinelPath)
	if err != nil {
		t.Fatalf("ReadFile(existing sentinel) failed: %v", err)
	}
	if string(contents) != string(sentinelContents) {
		t.Errorf("existing sentinel contents = %q, want %q", contents, sentinelContents)
	}
}

// TestMountRenderHookOverlayViewRecoversStaleStorage checks lock-free recovery
// and preservation of a live upper during a competing mount attempt.
func TestMountRenderHookOverlayViewRecoversStaleStorage(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("mount test requires root")
	}
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
		runtime.UnlockOSThread()
		t.Skipf("cannot create a mount namespace: %v", err)
	}
	if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
		t.Skipf("cannot make the mount namespace private: %v", err)
	}
	root := t.TempDir()
	storage := filepath.Join(t.TempDir(), "stale-storage")
	for _, dir := range []string{filepath.Join(storage, "upper"), filepath.Join(storage, "work")} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatalf("MkdirAll(stale storage) failed: %v", err)
		}
	}
	stalePath := filepath.Join(storage, "upper", "stale")
	if err := os.WriteFile(stalePath, []byte("stale"), 0600); err != nil {
		t.Fatalf("WriteFile(stale upper file) failed: %v", err)
	}
	if err := os.WriteFile(filepath.Join(storage, "render-hook.lock"), nil, 0600); err != nil {
		t.Fatalf("WriteFile(stale storage lock) failed: %v", err)
	}
	mounted, err := mountRenderHookOverlayView(renderHookView{destination: "/", storage: storage}, root, "/proc", t.TempDir())
	if err != nil {
		t.Fatalf("mountRenderHookOverlayView() with stale storage failed: %v", err)
	}
	t.Cleanup(func() {
		if err := unmountRenderHookView(mounted); err != nil {
			t.Errorf("unmounting recovered view failed: %v", err)
		}
	})
	if _, err := os.Lstat(stalePath); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("stale upper file err = %v, want ENOENT", err)
	}
	livePath := filepath.Join(storage, "upper", "live")
	if err := os.WriteFile(livePath, []byte("live"), 0600); err != nil {
		t.Fatalf("WriteFile(live upper file) failed: %v", err)
	}
	if _, err := mountRenderHookOverlayView(renderHookView{destination: "/", storage: storage}, root, "/proc", t.TempDir()); !errors.Is(err, unix.EWOULDBLOCK) {
		t.Fatalf("competing mountRenderHookOverlayView() error = %v, want EWOULDBLOCK", err)
	}
	contents, err := os.ReadFile(livePath)
	if err != nil || string(contents) != "live" {
		t.Errorf("live upper contents = %q, %v, want preserved", contents, err)
	}
}

// TestPlanRootRenderHookViewDefersOCIMountChoices checks that early root
// planning does not reject an id-mapped mount before its contents are visible.
func TestPlanRootRenderHookViewDefersOCIMountChoices(t *testing.T) {
	source := t.TempDir()
	spec := &specs.Spec{
		Linux: &specs.Linux{Devices: []specs.LinuxDevice{{Path: "/dev/dri/renderD128", Type: "c", Major: 226, Minor: 128}}},
		Mounts: []specs.Mount{{
			Type: "bind", Source: source, Destination: "/dev/dri", Options: []string{"bind"},
			UIDMappings: []specs.LinuxIDMapping{{ContainerID: 0, HostID: 1000, Size: 1}},
			GIDMappings: []specs.LinuxIDMapping{{ContainerID: 0, HostID: 1000, Size: 1}},
		}},
	}
	view, err := planRootRenderHookView(spec, t.TempDir(), "/proc", filepath.Join(t.TempDir(), "storage"), []string{"/dev/dri/renderD128"})
	if err != nil {
		t.Fatalf("planRootRenderHookView() failed: %v", err)
	}
	if view != nil {
		t.Errorf("root view = %+v, want OCI mount choice deferred", view)
	}
}

// TestRenderHookViewsCleanupAttemptsEveryView checks that one storage error
// does not prevent cleanup of the remaining mounted and root views.
func TestRenderHookViewsCleanupAttemptsEveryView(t *testing.T) {
	secondStorage := t.TempDir()
	rootStorage := t.TempDir()
	views := renderHookViews{
		mounted: []renderHookView{
			{mountPoint: "", storage: secondStorage, mountView: mountRenderHookOverlayView},
			{mountPoint: "", storage: "invalid\x00storage", mountView: mountRenderHookOverlayView},
		},
		root: &renderHookView{mountPoint: "", storage: rootStorage, mountView: mountRenderHookOverlayRootWithDev},
	}
	if err := views.Cleanup(); err == nil {
		t.Fatal("Cleanup() succeeded with invalid storage, want error")
	}
	if _, err := os.Stat(secondStorage); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("second view storage err = %v, want ENOENT", err)
	}
	if _, err := os.Stat(rootStorage); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("root view storage err = %v, want ENOENT", err)
	}
}

// TestUnmountRenderHookStagingHandlesRevealedMounts checks cleanup of a nested
// bind hidden by an overmount and preserves the nested bind source.
func TestUnmountRenderHookStagingHandlesRevealedMounts(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("mount test requires root")
	}
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
		runtime.UnlockOSThread()
		t.Skipf("cannot create a mount namespace: %v", err)
	}
	if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
		t.Skipf("cannot make the mount namespace private: %v", err)
	}
	root := t.TempDir()
	devPath := filepath.Join(root, "dev")
	nestedPath := filepath.Join(devPath, "nested")
	if err := os.MkdirAll(nestedPath, 0755); err != nil {
		t.Fatalf("MkdirAll(nested) failed: %v", err)
	}
	nestedSource := t.TempDir()
	sentinelPath := filepath.Join(nestedSource, "sentinel")
	sentinelContents := []byte("preserve")
	if err := os.WriteFile(sentinelPath, sentinelContents, 0600); err != nil {
		t.Fatalf("WriteFile(nested sentinel) failed: %v", err)
	}
	if err := unix.Mount(nestedSource, nestedPath, "", unix.MS_BIND, ""); err != nil {
		t.Skipf("cannot bind the nested source: %v", err)
	}
	stagingMountIDs := make(map[int]renderStagingMount)
	nestedMountID, nestedStaged := recordRenderStagingMount(t, nestedPath)
	stagingMountIDs[nestedMountID] = nestedStaged
	overmountSource := t.TempDir()
	if err := unix.Mount(overmountSource, devPath, "", unix.MS_BIND, ""); err != nil {
		_ = unix.Unmount(nestedPath, unix.MNT_DETACH)
		t.Skipf("cannot overmount dev: %v", err)
	}
	devMountID, devStaged := recordRenderStagingMount(t, devPath)
	stagingMountIDs[devMountID] = devStaged
	t.Cleanup(func() {
		unmountLayers(t, nestedPath)
		unmountLayers(t, devPath)
	})
	if err := unmountRenderHookStaging(stagingMountIDs, "/proc"); err != nil {
		t.Fatalf("unmountRenderHookStaging() failed: %v", err)
	}
	removeErr := pruneRenderHookStagingPaths(devPath, nil, nil, "/proc")
	contents, err := os.ReadFile(sentinelPath)
	if err != nil {
		t.Fatalf("ReadFile(nested sentinel) failed: %v", err)
	}
	if string(contents) != string(sentinelContents) {
		t.Errorf("nested sentinel contents = %q, want %q", contents, sentinelContents)
	}
	if removeErr != nil {
		t.Errorf("pruneRenderHookStagingPaths() failed: %v", removeErr)
	}
	snapshot := &mountInfoSnapshot{}
	if _, err := snapshot.read("/proc"); err != nil {
		t.Fatalf("reading final mounts failed: %v", err)
	}
	for _, record := range snapshot.records {
		if pathWithinMount(record.mountPoint, devPath) {
			t.Errorf("mount remains after cleanup: %+v", record)
		}
	}
}

// TestUnmountRenderHookStagingPreservesCoveringReplacement checks that cleanup
// does not detach a hook replacement mounted over a recorded staging mount.
func TestUnmountRenderHookStagingPreservesCoveringReplacement(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("mount test requires root")
	}
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
		runtime.UnlockOSThread()
		t.Skipf("cannot create a mount namespace: %v", err)
	}
	if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
		t.Skipf("cannot make the mount namespace private: %v", err)
	}
	root := t.TempDir()
	stagedPath := filepath.Join(root, "dev", "staged")
	if err := os.MkdirAll(stagedPath, 0755); err != nil {
		t.Fatalf("MkdirAll(staged) failed: %v", err)
	}
	stagingSource := t.TempDir()
	if err := os.WriteFile(filepath.Join(stagingSource, "staging-sentinel"), []byte("staging\n"), 0600); err != nil {
		t.Fatalf("WriteFile(staging sentinel) failed: %v", err)
	}
	if err := unix.Mount(stagingSource, stagedPath, "", unix.MS_BIND, ""); err != nil {
		t.Skipf("cannot bind the staging source: %v", err)
	}
	t.Cleanup(func() { unmountLayers(t, stagedPath) })
	stagingMountID, staged := recordRenderStagingMount(t, stagedPath)
	replacementSource := t.TempDir()
	replacementSentinel := filepath.Join(replacementSource, "replacement-sentinel")
	if err := os.WriteFile(replacementSentinel, []byte("replacement\n"), 0600); err != nil {
		t.Fatalf("WriteFile(replacement sentinel) failed: %v", err)
	}
	if err := unix.Mount(replacementSource, stagedPath, "", unix.MS_BIND, ""); err != nil {
		t.Skipf("cannot bind the replacement source: %v", err)
	}
	stagingMountIDs := map[int]renderStagingMount{stagingMountID: staged}
	if err := unmountRenderHookStaging(stagingMountIDs, "/proc"); err != nil {
		t.Fatalf("unmountRenderHookStaging() failed: %v", err)
	}
	if _, ok := stagingMountIDs[stagingMountID]; !ok {
		t.Error("covered staging mount was detached")
	}
	if err := pruneRenderHookStagingPaths(filepath.Join(root, "dev"), nil, nil, "/proc"); err != nil {
		t.Fatalf("pruneRenderHookStagingPaths() failed: %v", err)
	}
	contents, err := os.ReadFile(filepath.Join(stagedPath, "replacement-sentinel"))
	if err != nil || string(contents) != "replacement\n" {
		t.Errorf("replacement sentinel = %q, %v, want preserved contents", contents, err)
	}
	fd, err := openMountDestination(stagedPath)
	if err != nil {
		t.Fatalf("opening replacement mount failed: %v", err)
	}
	visibleMountID, err := mountIDForFD("/proc", fd)
	if closeErr := unix.Close(fd); err == nil {
		err = closeErr
	}
	if err != nil {
		t.Fatalf("checking replacement mount ID failed: %v", err)
	}
	if visibleMountID == stagingMountID {
		t.Errorf("visible mount ID = %d, want replacement rather than staging mount", visibleMountID)
	}
	if _, err := os.Stat(filepath.Join(stagedPath, "staging-sentinel")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("covered staging sentinel err = %v, want ENOENT", err)
	}
}

// checkRenderBindApplicationMutations checks post-setup writable-bind behavior
// through the prepared root and the original source.
func checkRenderBindApplicationMutations(t *testing.T, root, source string) {
	t.Helper()
	var statfs unix.Statfs_t
	if err := unix.Statfs(root, &statfs); err != nil {
		t.Fatalf("Statfs(application bind) failed: %v", err)
	}
	t.Logf("application bind %q filesystem type %#x", root, statfs.Type)
	if statfs.Type == unix.OVERLAYFS_SUPER_MAGIC {
		t.Error("application bind is still served by the hook overlay")
	}
	rootInfo, err := os.Stat(root)
	if err != nil {
		t.Fatalf("Stat(application bind) failed: %v", err)
	}
	sourceInfo, err := os.Stat(source)
	if err != nil {
		t.Fatalf("Stat(application bind source) failed: %v", err)
	}
	rootStat := rootInfo.Sys().(*syscall.Stat_t)
	sourceStat := sourceInfo.Sys().(*syscall.Stat_t)
	t.Logf("application bind identity dev=%d ino=%d source dev=%d ino=%d", rootStat.Dev, rootStat.Ino, sourceStat.Dev, sourceStat.Ino)
	mountInfo, err := os.ReadFile("/proc/thread-self/mountinfo")
	if err != nil {
		t.Fatalf("ReadFile(mountinfo) failed: %v", err)
	}
	for _, line := range strings.Split(string(mountInfo), "\n") {
		if strings.Contains(line, root) {
			t.Logf("application bind mountinfo %s", line)
		}
	}
	if !os.SameFile(rootInfo, sourceInfo) {
		t.Errorf("application bind %q and source %q have different directory identities", root, source)
	}
	created := filepath.Join(root, "application-created")
	sourceCreated := filepath.Join(source, "application-created")
	if err := os.WriteFile(created, []byte("created\n"), 0600); err != nil {
		t.Fatalf("WriteFile(application-created) failed: %v", err)
	}
	if contents, err := os.ReadFile(sourceCreated); err != nil || string(contents) != "created\n" {
		t.Fatalf("source after create = %q, %v, want created contents", contents, err)
	}
	if err := os.WriteFile(created, []byte("modified\n"), 0600); err != nil {
		t.Fatalf("WriteFile(application-created modification) failed: %v", err)
	}
	if contents, err := os.ReadFile(sourceCreated); err != nil || string(contents) != "modified\n" {
		t.Fatalf("source after write = %q, %v, want modified contents", contents, err)
	}
	if err := os.Chmod(created, 0400); err != nil {
		t.Fatalf("Chmod(application-created) failed: %v", err)
	}
	if st, err := os.Stat(sourceCreated); err != nil || st.Mode().Perm() != 0400 {
		t.Fatalf("source mode after chmod = %v, %v, want 0400", st.Mode(), err)
	}
	renamed := filepath.Join(root, "application-renamed")
	sourceRenamed := filepath.Join(source, "application-renamed")
	if err := os.Rename(created, renamed); err != nil {
		t.Fatalf("Rename(application-created) failed: %v", err)
	}
	if _, err := os.Lstat(sourceCreated); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("source old name after rename has err %v, want ENOENT", err)
	}
	if contents, err := os.ReadFile(sourceRenamed); err != nil || string(contents) != "modified\n" {
		t.Errorf("source renamed contents = %q, %v, want modified", contents, err)
	}
	if err := os.Remove(renamed); err != nil {
		t.Fatalf("Remove(application-renamed) failed: %v", err)
	}
	if _, err := os.Lstat(sourceRenamed); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("source after unlink has err %v, want ENOENT", err)
	}
}

// TestSetupRootFSCreateHookSkipsDRMOtherProxies checks full hook reconciliation
// with a verified render node and an OCI-mounted DRM device at a TPU pathname.
func TestSetupRootFSCreateHookSkipsDRMOtherProxies(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("mount test requires root")
	}
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
		runtime.UnlockOSThread()
		t.Skipf("cannot create a mount namespace: %v", err)
	}
	if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
		t.Skipf("cannot make the mount namespace private: %v", err)
	}
	root := t.TempDir()
	hostDev := t.TempDir()
	makeCharDeviceAt(t, filepath.Join(hostDev, "dri/renderD128"), 226, 128)
	makeCharDeviceAt(t, filepath.Join(hostDev, "vfio/drm"), 226, 129)
	mountFakeDevDirectory(t, hostDev)
	devChar := writeSysfsDevChar(t, "226:128", "renderD128", "nvidia")
	sysfs := filepath.Dir(filepath.Dir(devChar))
	if err := unix.Mount(sysfs, "/sys", "", unix.MS_BIND, ""); err != nil {
		t.Skipf("cannot bind the fake sysfs directory: %v", err)
	}
	t.Cleanup(func() {
		if err := unix.Unmount("/sys", unix.MNT_DETACH); err != nil {
			t.Errorf("unmounting the fake sysfs directory failed: %v", err)
		}
	})
	timeout := 10
	spec := &specs.Spec{
		Root:    &specs.Root{Path: root, Readonly: true},
		Process: &specs.Process{Env: []string{"NVIDIA_DRIVER_CAPABILITIES=display"}},
		Mounts: []specs.Mount{{
			Type: "bind", Source: filepath.Join(hostDev, "vfio/drm"), Destination: "/dev/vfio/drm", Options: []string{"bind"},
		}},
		Hooks: &specs.Hooks{CreateContainer: []specs.Hook{{
			Path: "/bin/true", Args: []string{"true"}, Timeout: &timeout,
		}}},
		Linux: &specs.Linux{Devices: []specs.LinuxDevice{
			{Path: "/dev/dri/renderD128", Type: "c", Major: 226, Minor: 128},
			{Path: "/dev/vfio/drm", Type: "c", Major: 226, Minor: 129},
		}},
	}
	conf := &config.Config{
		NVProxy: true, NVProxyAllowedDriverCapabilities: "display", TPUProxy: true,
		TestOnlyAllowRunAsCurrentUserWithoutChroot: true,
	}
	rootfsConf := specutils.GoferMountConf{Lower: specutils.Lisafs, Upper: specutils.NoOverlay}
	devRoot := DevGoferRoot{FD: -1}
	t.Cleanup(func() {
		if err := cleanupDevGoferRoot(&devRoot); err != nil {
			t.Errorf("cleaning up the dev gofer root failed: %v", err)
		}
	})
	t.Cleanup(func() {
		unmountLayers(t, filepath.Join(root, "dev/vfio/drm"))
		unmountLayers(t, filepath.Join(root, "dev/dri/renderD128"))
		unmountPreparedRoot(t, root)
	})
	var report PreparedDeviceReport
	syncPrepared := func(got PreparedDeviceReport) error {
		report = got
		return nil
	}
	if err := SetupRootFS(spec, conf, []specutils.GoferMountConf{rootfsConf, rootfsConf}, 0, &devRoot, nil, nil, syncPrepared, "test", t.TempDir()); err != nil {
		t.Fatalf("SetupRootFS() with a DRM TPU alias failed: %v", err)
	}
	for _, dev := range report.Devices {
		if dev.Path == "/dev/vfio/drm" {
			t.Errorf("hook reconciliation reported DRM TPU alias %+v, want it excluded", dev)
		}
	}
	checkDevGoferDevice(t, devRoot.FD, "dri/renderD128", 226, 128)
	fd, err := unix.Openat(devRoot.FD, "vfio/drm", unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err == nil {
		_ = unix.Close(fd)
		t.Error("hook reconciliation mounted the DRM TPU alias in the private root")
	} else if !errors.Is(err, unix.ENOENT) {
		t.Errorf("checking private DRM TPU alias failed: %v, want ENOENT", err)
	}
}

// TestSetupRootFSCreateHookWritableRenderViews checks missing render aliases on
// read-only images, OCI tmpfs and explicit directory binds without source
// writes. Existing aliases and no-render setup retain their original views.
func TestSetupRootFSCreateHookWritableRenderViews(t *testing.T) {
	measuredMountInfoReads := make(map[int]int)
	for _, tc := range []struct {
		name                      string
		view                      string
		remove                    bool
		replace                   bool
		write                     bool
		noRender                  bool
		unverified                bool
		failHook                  bool
		specWritable              bool
		annotatedRoot             bool
		removeOCIMount            bool
		replaceOCIMount           bool
		nestedOCIMount            bool
		readOnlyIDMappedAncestor  bool
		preserveDevWrite          bool
		outsideDevAlias           bool
		preserveMountedDev        bool
		preserveUnmountedWrite    bool
		chmodRender               bool
		chmodDevDirectory         bool
		mountSetattrENOSYS        bool
		limitedReadOnlyTmpfs      bool
		recreateDev               bool
		noBirthTime               bool
		aliasCount                int
		secondWritableBind        bool
		symlinkedDirectoryBind    bool
		nestedFinalSymlinkBind    bool
		chainedImageSymlinkBind   bool
		coveredLowerImage         bool
		coveredRecordParent       bool
		coveredBindReplay         bool
		coveredBindReplayReadOnly bool
		outsideMountDestination   bool
		symlinkedRenderBind       bool
		nestedAliasDirectory      bool
		nestedAliasDirectoryHook  string
		parentSymlinkedDev        bool
		measureMountInfoReads     bool
	}{
		{name: "read-only image with OCI tmpfs", view: "image-tmpfs"},
		{name: "OCI tmpfs preserves symlinked bind resolution", view: "image-tmpfs", symlinkedDirectoryBind: true},
		{name: "OCI tmpfs preserves parent-symlinked bind resolution", view: "image-tmpfs", symlinkedDirectoryBind: true, parentSymlinkedDev: true},
		{name: "OCI tmpfs preserves final-symlinked subdirectory bind", view: "image-tmpfs", symlinkedDirectoryBind: true, nestedFinalSymlinkBind: true},
		{name: "OCI tmpfs preserves chained image symlinks", view: "image-tmpfs", symlinkedDirectoryBind: true, chainedImageSymlinkBind: true},
		{name: "OCI tmpfs preserves destination outside dev", view: "image-tmpfs", outsideMountDestination: true},
		{name: "display-disabled destination outside dev control", view: "image-tmpfs", outsideMountDestination: true, noRender: true},
		{name: "display-disabled symlinked bind resolution control", view: "image-tmpfs", symlinkedDirectoryBind: true, noRender: true},
		{name: "read-only image with OCI tmpfs and nested bind", view: "image-tmpfs", nestedOCIMount: true},
		{name: "read-only image with OCI tmpfs and hook write", view: "image-tmpfs", write: true},
		{name: "read-only OCI tmpfs with limits and mount-setattr fallback", view: "image-tmpfs", mountSetattrENOSYS: true, limitedReadOnlyTmpfs: true},
		{name: "read-only image with OCI tmpfs and revocation", view: "image-tmpfs", remove: true},
		{name: "read-only image with root path alias", view: "image-overlay", outsideDevAlias: true},
		{name: "read-only image without OCI mount", view: "image-overlay"},
		{name: "writable image without OCI mount", view: "image-writable"},
		{name: "read-only image without OCI mount and revocation", view: "image-overlay", remove: true},
		{name: "read-only image without dev", view: "image-no-dev"},
		{name: "read-only image with dangling dev symlink", view: "image-no-dev-symlink"},
		{name: "read-only image without dev preserves hook writes", view: "image-no-dev", preserveDevWrite: true},
		{name: "read-only image without dev and root path alias", view: "image-no-dev", outsideDevAlias: true},
		{name: "read-only image without dev and mounted dev preservation", view: "image-no-dev", preserveMountedDev: true},
		{name: "read-only image without dev and unmounted write preservation", view: "image-no-dev", preserveUnmountedWrite: true},
		{name: "read-only image without dev and permission change", view: "image-no-dev", chmodRender: true},
		{name: "read-only image without dev and directory permission change", view: "image-no-dev", chmodDevDirectory: true},
		{name: "read-only image without dev and recreated dev preservation", view: "image-no-dev", recreateDev: true},
		{name: "read-only image without dev and no birth time", view: "image-no-dev", noBirthTime: true},
		{name: "read-only host without dev and writable spec", view: "image-no-dev", specWritable: true},
		{name: "read-only host without dev and mount-setattr fallback", view: "image-no-dev", specWritable: true, mountSetattrENOSYS: true},
		{name: "read-only host without dev and replacement", view: "image-no-dev-oci", specWritable: true, replace: true},
		{name: "annotated root without dev", view: "image-no-dev", annotatedRoot: true},
		{name: "read-only image without dev with OCI dev bind", view: "image-no-dev-oci"},
		{name: "read-only image without dev with OCI dev removal", view: "image-no-dev-oci", removeOCIMount: true},
		{name: "read-only image without dev with OCI dev replacement", view: "image-no-dev-oci", replaceOCIMount: true},
		{name: "explicit directory bind", view: "bind"},
		{name: "covered lower-image symlink preservation", view: "bind", coveredLowerImage: true},
		{name: "display-disabled covered lower-image control", view: "bind", coveredLowerImage: true, noRender: true},
		{name: "covered recorded symlink parent stays confined", view: "bind", coveredRecordParent: true},
		{name: "covered recorded parent writable bind stays unchanged", view: "bind", coveredBindReplay: true},
		{name: "covered recorded parent read-only bind stays unchanged", view: "bind", coveredBindReplay: true, coveredBindReplayReadOnly: true},
		{name: "display-disabled covered writable bind control", view: "bind", coveredBindReplay: true, noRender: true},
		{name: "display-disabled covered recorded parent control", view: "bind", coveredRecordParent: true, noRender: true},
		{name: "nested symlinked render bind", view: "bind", symlinkedRenderBind: true},
		{name: "nested symlinked render alias parent cleanup", view: "bind", symlinkedRenderBind: true, nestedAliasDirectory: true},
		{name: "nested alias parent preserves hook write", view: "bind", symlinkedRenderBind: true, nestedAliasDirectory: true, nestedAliasDirectoryHook: "write"},
		{name: "nested alias parent preserves metadata", view: "bind", symlinkedRenderBind: true, nestedAliasDirectory: true, nestedAliasDirectoryHook: "chmod"},
		{name: "display-disabled nested symlinked bind control", view: "bind", symlinkedRenderBind: true, noRender: true},
		{name: "display-disabled nested alias parent control", view: "bind", symlinkedRenderBind: true, nestedAliasDirectory: true, noRender: true},
		{name: "two writable binds with the same verified device", view: "bind", secondWritableBind: true, aliasCount: 2},
		{name: "mountinfo reads with one verified device on one writable bind", view: "bind", aliasCount: 1, measureMountInfoReads: true},
		{name: "mountinfo reads with eight verified devices on one writable bind", view: "bind", aliasCount: 8, measureMountInfoReads: true},
		{name: "explicit directory bind with hook write", view: "bind", write: true},
		{name: "explicit directory bind with nested mount", view: "bind", nestedOCIMount: true},
		{name: "explicit directory bind with revocation", view: "bind", remove: true},
		{name: "nested longest-prefix bind", view: "nested"},
		{name: "nested writable destination below read-only idmapped ancestor", view: "nested", readOnlyIDMappedAncestor: true},
		{name: "explicit bind hook failure", view: "bind", failHook: true},
		{name: "existing bind alias", view: "existing"},
		{name: "existing bind alias with revocation", view: "existing", remove: true},
		{name: "existing bind alias with replacement", view: "existing", replace: true},
		{name: "existing bind alias with hook write", view: "existing", write: true},
		{name: "unverified render candidate", view: "image-tmpfs", unverified: true},
		{name: "no-render control", view: "image-tmpfs", noRender: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			missingDevView := tc.view == "image-no-dev" || tc.view == "image-no-dev-symlink" || tc.view == "image-no-dev-oci"
			rootOverlayView := missingDevView || (tc.view == "image-overlay" && tc.outsideDevAlias)
			imageView := tc.view == "image-tmpfs" || tc.view == "image-overlay" || tc.view == "image-writable" || missingDevView
			readOnlyImage := imageView && tc.view != "image-writable"
			if os.Geteuid() != 0 {
				t.Skip("mount test requires root")
			}
			runtime.LockOSThread()
			if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
				runtime.UnlockOSThread()
				t.Skipf("cannot create a mount namespace: %v", err)
			}
			if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
				t.Skipf("cannot make the mount namespace private: %v", err)
			}
			root := t.TempDir()
			var symlinkSource string
			nestedOCIDestination := "/dev/nested-oci"
			if !imageView {
				nestedOCIDestination = "/dev/dri/nested-oci"
			}
			if !missingDevView {
				if tc.parentSymlinkedDev {
					if err := os.MkdirAll(filepath.Join(root, "devices"), 0755); err != nil {
						t.Fatalf("MkdirAll(devices) failed: %v", err)
					}
					if err := os.Symlink("devices", filepath.Join(root, "dev")); err != nil {
						t.Fatalf("Symlink(dev) failed: %v", err)
					}
				} else if err := os.MkdirAll(filepath.Join(root, "dev"), 0755); err != nil {
					t.Fatalf("MkdirAll(dev) failed: %v", err)
				}
				if tc.coveredLowerImage {
					if err := os.Symlink("legacy", filepath.Join(root, "dev/bus")); err != nil {
						t.Fatalf("Symlink(bus) failed: %v", err)
					}
					if err := os.MkdirAll(filepath.Join(root, "dev/legacy"), 0755); err != nil {
						t.Fatalf("MkdirAll(legacy) failed: %v", err)
					}
					if err := os.Symlink("target", filepath.Join(root, "dev/legacy/input")); err != nil {
						t.Fatalf("Symlink(legacy input) failed: %v", err)
					}
				}
				if tc.outsideMountDestination {
					if err := os.MkdirAll(filepath.Join(root, "outside/share"), 0755); err != nil {
						t.Fatalf("MkdirAll(outside mount destination) failed: %v", err)
					}
					if err := os.Symlink("../outside/share", filepath.Join(root, "dev/export")); err != nil {
						t.Fatalf("Symlink(outside mount destination) failed: %v", err)
					}
				}
				if tc.nestedOCIMount {
					if err := os.MkdirAll(filepath.Join(root, nestedOCIDestination), 0755); err != nil {
						t.Fatalf("MkdirAll(nested OCI destination) failed: %v", err)
					}
				}
			}
			if tc.symlinkedDirectoryBind {
				if err := os.MkdirAll(filepath.Join(root, "dev/input"), 0755); err != nil {
					t.Fatalf("MkdirAll(image input) failed: %v", err)
				}
				if tc.nestedFinalSymlinkBind {
					if err := os.MkdirAll(filepath.Join(root, "dev/input/subdir"), 0755); err != nil {
						t.Fatalf("MkdirAll(image bind subdirectory) failed: %v", err)
					}
				}
				if err := os.Symlink("input", filepath.Join(root, "dev/input-link")); err != nil {
					t.Fatalf("Symlink(image input-link) failed: %v", err)
				}
				if tc.chainedImageSymlinkBind {
					if err := os.Symlink("input-link", filepath.Join(root, "dev/input-chain")); err != nil {
						t.Fatalf("Symlink(image input-chain) failed: %v", err)
					}
				}
				symlinkSource = t.TempDir()
				if err := os.WriteFile(filepath.Join(symlinkSource, "sentinel"), []byte("input-bind\n"), 0600); err != nil {
					t.Fatalf("WriteFile(input bind sentinel) failed: %v", err)
				}
			}
			if rootOverlayView {
				if err := os.MkdirAll(filepath.Join(root, "outside-oci"), 0755); err != nil {
					t.Fatalf("MkdirAll(outside-oci) failed: %v", err)
				}
				if tc.view == "image-no-dev-symlink" {
					if err := os.Symlink("devices", filepath.Join(root, "dev")); err != nil {
						t.Fatalf("Symlink(dev) failed: %v", err)
					}
				}
			}
			t.Cleanup(func() { unmountPreparedRoot(t, root) })
			if imageView {
				if err := unix.Mount(root, root, "", unix.MS_BIND|unix.MS_REC, ""); err != nil {
					t.Fatalf("self-binding image failed: %v", err)
				}
				if readOnlyImage {
					flags := uintptr(unix.MS_BIND | unix.MS_REMOUNT | unix.MS_RDONLY)
					if err := unix.Mount("", root, "", flags, ""); err != nil {
						t.Fatalf("remounting image read-only failed: %v", err)
					}
				}
				if tc.specWritable {
					attr := unix.MountAttr{Attr_set: unix.MOUNT_ATTR_NOEXEC | unix.MOUNT_ATTR_NODIRATIME}
					if err := unix.MountSetattr(unix.AT_FDCWD, root, 0, &attr); err != nil {
						if errors.Is(err, unix.EPERM) {
							t.Skipf("cannot set original root restrictions in this mount namespace: %v", err)
						}
						t.Fatalf("setting original root restrictions failed: %v", err)
					}
					var st unix.Statfs_t
					if err := unix.Statfs(root, &st); err != nil {
						t.Fatalf("Statfs(original root) failed: %v", err)
					}
					if st.Flags&unix.ST_NOEXEC == 0 || st.Flags&unix.ST_NODIRATIME == 0 {
						t.Fatalf("original root flags = %#x, want noexec and nodiratime", st.Flags)
					}
				}
			}
			hostDev := t.TempDir()
			if !tc.unverified {
				makeCharDeviceAt(t, filepath.Join(hostDev, "dri/renderD128"), 226, 128)
			}
			if tc.replace {
				makeCharDeviceAt(t, filepath.Join(hostDev, "dri/renderD129"), 226, 129)
			}
			mountFakeDevDirectory(t, hostDev)
			devChar := writeSysfsDevChar(t, "226:128", "renderD128", "nvidia")
			sysfs := filepath.Dir(filepath.Dir(devChar))
			if tc.replace {
				addSysfsDevChar(t, sysfs, "226:129", "renderD129", "nvidia")
			}
			if err := unix.Mount(sysfs, "/sys", "", unix.MS_BIND, ""); err != nil {
				t.Skipf("cannot bind the fake sysfs directory: %v", err)
			}
			t.Cleanup(func() {
				if err := unix.Unmount("/sys", unix.MNT_DETACH); err != nil {
					t.Errorf("unmounting the fake sysfs directory failed: %v", err)
				}
			})

			renderPath := "/dev/dri/renderD128"
			if tc.outsideDevAlias {
				renderPath = "/gpu-render"
			}
			viewDestination := "/dev"
			var mounts []specs.Mount
			var mountOpener MountOpener
			var sourceAlias string
			var nestedSource string
			var sentinelChecks strings.Builder
			bindSource := t.TempDir()
			var coveredRecordOutside string
			var coveredReplaySource string
			var coveredReplayMountSource string
			var secondBindSource string
			if !imageView {
				if err := os.MkdirAll(filepath.Join(root, "dev/dri"), 0755); err != nil {
					t.Fatalf("MkdirAll(dev/dri) failed: %v", err)
				}
				if err := os.WriteFile(filepath.Join(bindSource, "sentinel"), []byte("bind-sentinel\n"), 0600); err != nil {
					t.Fatalf("WriteFile(bind sentinel) failed: %v", err)
				}
				outerMount := specs.Mount{Type: "bind", Source: bindSource, Destination: "/dev/dri", Options: []string{"bind"}}
				if tc.readOnlyIDMappedAncestor {
					idMappings := []specs.LinuxIDMapping{{ContainerID: 0, HostID: 0, Size: 1}}
					outerMount.Options = []string{"rbind", "idmap", "ro"}
					outerMount.UIDMappings = idMappings
					outerMount.GIDMappings = idMappings
					mountOpener = openIDMappedMountForTest
				}
				if tc.coveredLowerImage {
					outerMount.Destination = "/dev"
					outerMount.Options = []string{"rbind", "ro"}
					sentinelChecks.WriteString("test ! -L \"$TEST_ROOT/dev/legacy/input\"\n")
					if err := os.MkdirAll(filepath.Join(bindSource, "branch/bus/input"), 0755); err != nil {
						t.Fatalf("MkdirAll(covered bind input) failed: %v", err)
					}
					nestedSource = t.TempDir()
					if err := os.WriteFile(filepath.Join(nestedSource, "nested-sentinel"), []byte("nested-sentinel\n"), 0600); err != nil {
						t.Fatalf("WriteFile(covered nested sentinel) failed: %v", err)
					}
					mounts = append(mounts, outerMount, specs.Mount{Type: "bind", Source: nestedSource, Destination: "/dev/bus/input", Options: []string{"bind"}})
					viewDestination = "/dev"
					sourceAlias = filepath.Join(bindSource, "legacy/input")
					sentinelChecks.WriteString("test -f \"$TEST_ROOT/dev/sentinel\"\ntest \"$(cat \"$TEST_ROOT/dev/sentinel\")\" = bind-sentinel\n")
					sentinelChecks.WriteString("test -f \"$TEST_ROOT/dev/bus/input/nested-sentinel\"\ntest \"$(cat \"$TEST_ROOT/dev/bus/input/nested-sentinel\")\" = nested-sentinel\n")
				} else if tc.coveredRecordParent {
					outerMount.Destination = "/dev"
					outerMount.Options = []string{"rbind", "ro"}
					if err := os.MkdirAll(filepath.Join(bindSource, "first/second"), 0755); err != nil {
						t.Fatalf("MkdirAll(recorded symlink parent) failed: %v", err)
					}
					if err := os.Symlink("record-target", filepath.Join(bindSource, "first/second/link")); err != nil {
						t.Fatalf("Symlink(recorded link) failed: %v", err)
					}
					recordSource := t.TempDir()
					coveredRecordOutside = t.TempDir()
					laterSource := t.TempDir()
					if err := os.Symlink(coveredRecordOutside, filepath.Join(laterSource, "second")); err != nil {
						t.Fatalf("Symlink(replacement parent) failed: %v", err)
					}
					mounts = append(mounts,
						outerMount,
						specs.Mount{Type: "bind", Source: recordSource, Destination: "/dev/first/second/link", Options: []string{"bind"}},
						specs.Mount{Type: "bind", Source: laterSource, Destination: "/dev/first", Options: []string{"bind"}})
					viewDestination = "/dev"
					sourceAlias = filepath.Join(bindSource, "renderD128")
				} else if tc.coveredBindReplay {
					outerMount.Destination = "/dev"
					outerMount.Options = []string{"rbind", "ro"}
					if err := os.MkdirAll(filepath.Join(bindSource, "branch"), 0755); err != nil {
						t.Fatalf("MkdirAll(covered replay parent) failed: %v", err)
					}
					if err := os.MkdirAll(filepath.Join(bindSource, "target"), 0755); err != nil {
						t.Fatalf("MkdirAll(covered replay target) failed: %v", err)
					}
					if err := os.Symlink("../target", filepath.Join(bindSource, "branch/link")); err != nil {
						t.Fatalf("Symlink(covered replay link) failed: %v", err)
					}
					coveredReplayMountSource = t.TempDir()
					if err := os.WriteFile(filepath.Join(coveredReplayMountSource, "sentinel"), []byte("covered-replay\n"), 0600); err != nil {
						t.Fatalf("WriteFile(covered replay mount sentinel) failed: %v", err)
					}
					coveredReplaySource = t.TempDir()
					laterOptions := []string{"bind"}
					if tc.coveredBindReplayReadOnly {
						laterOptions = append(laterOptions, "ro")
					}
					mounts = append(mounts,
						outerMount,
						specs.Mount{Type: "bind", Source: coveredReplayMountSource, Destination: "/dev/branch/link", Options: []string{"bind"}},
						specs.Mount{Type: "bind", Source: coveredReplaySource, Destination: "/dev/branch", Options: laterOptions})
					viewDestination = "/dev"
					sourceAlias = filepath.Join(bindSource, "renderD128")
					sentinelChecks.WriteString("test \"$(cat \"$TEST_ROOT/dev/target/sentinel\")\" = covered-replay\n")
				} else if tc.symlinkedRenderBind {
					outerMount.Destination = "/dev"
					if err := os.Symlink("gpu-share", filepath.Join(bindSource, "dri")); err != nil {
						t.Fatalf("Symlink(dri) failed: %v", err)
					}
					nestedSource = t.TempDir()
					if err := os.WriteFile(filepath.Join(nestedSource, "nested-sentinel"), []byte("nested-sentinel\n"), 0600); err != nil {
						t.Fatalf("WriteFile(nested sentinel) failed: %v", err)
					}
					mounts = append(mounts, outerMount, specs.Mount{Type: "bind", Source: nestedSource, Destination: "/dev/gpu-share", Options: []string{"bind"}})
					viewDestination = "/dev"
					sourceAlias = filepath.Join(nestedSource, "renderD128")
					if tc.nestedAliasDirectory {
						renderPath = "/dev/dri/by-gpu/renderD128"
						sourceAlias = filepath.Join(nestedSource, "by-gpu/renderD128")
					}
					sentinelChecks.WriteString("test -f \"$TEST_ROOT/dev/sentinel\"\ntest \"$(cat \"$TEST_ROOT/dev/sentinel\")\" = bind-sentinel\n")
					sentinelChecks.WriteString("test -f \"$TEST_ROOT/dev/gpu-share/nested-sentinel\"\ntest \"$(cat \"$TEST_ROOT/dev/gpu-share/nested-sentinel\")\" = nested-sentinel\n")
				} else {
					mounts = append(mounts, outerMount)
					viewDestination = "/dev/dri"
					sourceAlias = filepath.Join(bindSource, "renderD128")
					sentinelChecks.WriteString("test -f \"$TEST_ROOT/dev/dri/sentinel\"\ntest \"$(cat \"$TEST_ROOT/dev/dri/sentinel\")\" = bind-sentinel\n")
				}
			}
			if tc.secondWritableBind {
				secondBindSource = t.TempDir()
				if err := os.MkdirAll(filepath.Join(root, "dev/aux"), 0755); err != nil {
					t.Fatalf("MkdirAll(second writable bind destination) failed: %v", err)
				}
				mounts = append(mounts, specs.Mount{Type: "bind", Source: secondBindSource, Destination: "/dev/aux", Options: []string{"bind"}})
			}
			if tc.nestedFinalSymlinkBind {
				if err := os.MkdirAll(filepath.Join(symlinkSource, "subdir"), 0755); err != nil {
					t.Fatalf("MkdirAll(final symlink bind subdirectory) failed: %v", err)
				}
			}
			if tc.symlinkedDirectoryBind {
				destination := "/dev/input-link"
				if tc.chainedImageSymlinkBind {
					destination = "/dev/input-chain"
				}
				if tc.nestedFinalSymlinkBind {
					destination += "/subdir"
				}
				mounts = append(mounts, specs.Mount{Type: "bind", Source: symlinkSource, Destination: destination, Options: []string{"bind"}})
			}
			if tc.outsideMountDestination {
				symlinkSource = t.TempDir()
				if err := os.WriteFile(filepath.Join(symlinkSource, "sentinel"), []byte("outside-destination\n"), 0600); err != nil {
					t.Fatalf("WriteFile(outside destination sentinel) failed: %v", err)
				}
				mounts = append(mounts, specs.Mount{Type: "bind", Source: symlinkSource, Destination: "/dev/export", Options: []string{"bind"}})
			}
			if tc.view == "nested" {
				nestedSource = t.TempDir()
				if err := os.WriteFile(filepath.Join(nestedSource, "nested-sentinel"), []byte("nested-sentinel\n"), 0600); err != nil {
					t.Fatalf("WriteFile(nested sentinel) failed: %v", err)
				}
				if err := os.MkdirAll(filepath.Join(root, "dev/dri/nested"), 0755); err != nil {
					t.Fatalf("MkdirAll(nested) failed: %v", err)
				}
				mounts = append(mounts, specs.Mount{Type: "bind", Source: nestedSource, Destination: "/dev/dri/nested", Options: []string{"bind"}})
				renderPath = "/dev/dri/nested/renderD128"
				viewDestination = "/dev/dri/nested"
				sourceAlias = filepath.Join(nestedSource, "renderD128")
				sentinelChecks.WriteString("test -f \"$TEST_ROOT/dev/dri/nested/nested-sentinel\"\ntest \"$(cat \"$TEST_ROOT/dev/dri/nested/nested-sentinel\")\" = nested-sentinel\n")
			}
			if tc.view == "existing" {
				makeCharDeviceAt(t, sourceAlias, 226, 128)
			}
			if tc.view == "image-tmpfs" {
				options := []string{"rw"}
				if tc.limitedReadOnlyTmpfs {
					options = []string{"ro", "size=1M", "nr_inodes=64", "mode=0700"}
				}
				mounts = append(mounts, specs.Mount{Type: "tmpfs", Source: "tmpfs", Destination: "/dev", Options: options})
			}
			if tc.nestedOCIMount {
				nestedSource = t.TempDir()
				if err := os.WriteFile(filepath.Join(nestedSource, "sentinel"), []byte("nested-oci-mount\n"), 0600); err != nil {
					t.Fatalf("WriteFile(nested OCI sentinel) failed: %v", err)
				}
				mounts = append(mounts, specs.Mount{Type: "bind", Source: nestedSource, Destination: nestedOCIDestination, Options: []string{"bind"}})
				sentinelChecks.WriteString(fmt.Sprintf("test \"$(cat \"$TEST_ROOT%s/sentinel\")\" = nested-oci-mount\n", nestedOCIDestination))
				t.Cleanup(func() { unmountLayers(t, filepath.Join(root, nestedOCIDestination)) })
			}

			var outsideSentinel, outsideOCISource, devOCISource, ociReplacementSource string
			if rootOverlayView {
				outsideSentinel = filepath.Join(t.TempDir(), "outside-sentinel")
				if err := os.WriteFile(outsideSentinel, []byte("outside-sentinel\n"), 0600); err != nil {
					t.Fatalf("WriteFile(outside-sentinel) failed: %v", err)
				}
				outsideOCISource = t.TempDir()
				if err := os.WriteFile(filepath.Join(outsideOCISource, "sentinel"), []byte("outside-oci\n"), 0600); err != nil {
					t.Fatalf("WriteFile(outside OCI sentinel) failed: %v", err)
				}
				mounts = append(mounts, specs.Mount{Type: "bind", Source: outsideOCISource, Destination: "/outside-oci", Options: []string{"bind"}})
				sentinelChecks.WriteString("test \"$(cat \"$TEST_ROOT/outside-oci/sentinel\")\" = outside-oci\n")
			}
			if tc.view == "image-no-dev-oci" {
				devOCISource = t.TempDir()
				if err := os.WriteFile(filepath.Join(devOCISource, "sentinel"), []byte("dev-oci\n"), 0600); err != nil {
					t.Fatalf("WriteFile(dev OCI sentinel) failed: %v", err)
				}
				mounts = append(mounts, specs.Mount{Type: "bind", Source: devOCISource, Destination: "/dev/dri", Options: []string{"bind"}})
				renderPath = "/dev/gpu-render"
				sentinelChecks.WriteString("test \"$(cat \"$TEST_ROOT/dev/dri/sentinel\")\" = dev-oci\n")
			}
			if tc.replaceOCIMount {
				ociReplacementSource = t.TempDir()
				if err := os.WriteFile(filepath.Join(ociReplacementSource, "replacement-sentinel"), []byte("replacement-oci\n"), 0600); err != nil {
					t.Fatalf("WriteFile(OCI replacement sentinel) failed: %v", err)
				}
			}
			renderPaths := []string{renderPath}
			if tc.secondWritableBind {
				renderPaths = append(renderPaths, "/dev/aux/renderD128")
			}
			for i := len(renderPaths); i < tc.aliasCount; i++ {
				renderPaths = append(renderPaths, fmt.Sprintf("/dev/dri/renderAlias%d", i))
			}
			hook := "#!/bin/sh\nset -eu\n"
			if !tc.noRender && !tc.unverified {
				for _, path := range renderPaths {
					hook += fmt.Sprintf("test -c \"$TEST_ROOT%s\"\ntest \"$(stat -c '%%t:%%T' \"$TEST_ROOT%s\")\" = e2:80\n", path, path)
				}
				hook += sentinelChecks.String()
				if tc.remove {
					if tc.view == "existing" {
						hook += fmt.Sprintf("rm \"$TEST_ROOT%s\"\n", renderPath)
					} else {
						hook += fmt.Sprintf("umount \"$TEST_ROOT%s\"\nrm \"$TEST_ROOT%s\"\n", renderPath, renderPath)
					}
				}
				if tc.replace {
					hook += fmt.Sprintf("mount --bind /dev/dri/renderD129 \"$TEST_ROOT%s\"\n", renderPath)
				}
				if tc.write {
					hook += "printf 'existing-hook-write\\n' > \"$TEST_ROOT/dev/dri/hook-write\"\n"
					if tc.view == "bind" {
						hook += "printf 'modified-bind-sentinel\\n' > \"$TEST_ROOT/dev/dri/sentinel\"\n"
					}
				}
				if tc.removeOCIMount {
					hook += "umount \"$TEST_ROOT/dev/dri\"\n"
				}
				if tc.replaceOCIMount {
					hook += "mount --bind \"$OCI_REPLACEMENT\" \"$TEST_ROOT/dev/dri\"\n"
				}
				if tc.preserveDevWrite {
					hook += "printf 'dev-hook-config\\n' > \"$TEST_ROOT/dev/hook-config\"\n"
					hook += "printf 'dev-dri-hook-config\\n' > \"$TEST_ROOT/dev/dri/hook-config\"\n"
					hook += "mkdir \"$TEST_ROOT/dev/configuration\"\n"
				}
				if tc.preserveMountedDev {
					hook += "mkdir -p \"$TEST_ROOT/dev/new-mount/dri\"\n"
					hook += "mount --bind \"$TEST_ROOT/dev/new-mount\" \"$TEST_ROOT/dev\"\n"
				}
				if tc.preserveUnmountedWrite {
					hook += fmt.Sprintf("umount \"$TEST_ROOT%s\"\nprintf 'hook configuration\\n' > \"$TEST_ROOT%s\"\n", renderPath, renderPath)
				}
				if tc.chmodRender {
					hook += fmt.Sprintf("umount \"$TEST_ROOT%s\"\nchmod 0666 \"$TEST_ROOT%s\"\n", renderPath, renderPath)
				}
				if tc.chmodDevDirectory {
					hook += fmt.Sprintf("umount \"$TEST_ROOT%s\"\nchmod 0700 \"$TEST_ROOT/dev/dri\"\n", renderPath)
				}
				if tc.nestedAliasDirectoryHook == "write" {
					hook += "printf 'nested-parent-hook-write\\n' > \"$TEST_ROOT/dev/dri/by-gpu/hook-write\"\n"
				}
				if tc.nestedAliasDirectoryHook == "chmod" {
					hook += "chmod 0700 \"$TEST_ROOT/dev/dri/by-gpu\"\n"
				}
				if tc.recreateDev {
					hook += fmt.Sprintf("umount \"$TEST_ROOT%s\"\nrm \"$TEST_ROOT%s\"\nrmdir \"$TEST_ROOT/dev/dri\"\nrmdir \"$TEST_ROOT/dev\"\nmkdir \"$TEST_ROOT/dev\"\n", renderPath, renderPath)
				}
			}
			if rootOverlayView {
				hook += "printf 'outside-hook-data\\n' > \"$TEST_ROOT/outside-hook-file\"\n"
				hook += "mkdir -p \"$TEST_ROOT/outside-mount\"\n"
				hook += "touch \"$TEST_ROOT/outside-mount/sentinel\"\n"
				hook += "mount --bind \"$OUTSIDE_SENTINEL\" \"$TEST_ROOT/outside-mount/sentinel\"\n"
			}
			if tc.failHook {
				hook += "exit 23\n"
			}
			hook += "printf 'RENDER_HOOK_VIEW_COMPLETE\\n'\n"
			hookPath := filepath.Join(t.TempDir(), "render-hook-view.sh")
			if err := os.WriteFile(hookPath, []byte(hook), 0755); err != nil {
				t.Fatalf("WriteFile(hook) failed: %v", err)
			}
			timeout := 10
			var devices []specs.LinuxDevice
			if !tc.noRender {
				for _, path := range renderPaths {
					devices = append(devices, specs.LinuxDevice{Path: path, Type: "c", Major: 226, Minor: 128})
				}
			}
			hookEnv := []string{"TEST_ROOT=" + root, "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}
			if outsideSentinel != "" {
				hookEnv = append(hookEnv, "OUTSIDE_SENTINEL="+outsideSentinel)
			}
			if ociReplacementSource != "" {
				hookEnv = append(hookEnv, "OCI_REPLACEMENT="+ociReplacementSource)
			}
			spec := &specs.Spec{
				Root:    &specs.Root{Path: root, Readonly: readOnlyImage && !tc.specWritable},
				Process: &specs.Process{Env: []string{"NVIDIA_DRIVER_CAPABILITIES=all"}},
				Mounts:  mounts,
				Hooks: &specs.Hooks{CreateContainer: []specs.Hook{{
					Path: hookPath, Args: []string{hookPath}, Env: hookEnv, Timeout: &timeout,
				}}},
				Linux: &specs.Linux{Devices: devices},
			}
			if tc.annotatedRoot {
				spec.Annotations = map[string]string{specutils.ContainerdSandboxIDAnnotation: "other"}
			}
			conf := &config.Config{RootDir: t.TempDir(), NVProxy: true, NVProxyAllowedDriverCapabilities: "display", TestOnlyAllowRunAsCurrentUserWithoutChroot: true}
			rootfsConf := specutils.GoferMountConf{Lower: specutils.Lisafs, Upper: specutils.NoOverlay}
			mountConfs := make([]specutils.GoferMountConf, len(mounts)+1)
			for i := range mountConfs {
				mountConfs[i] = rootfsConf
			}
			devRoot := DevGoferRoot{FD: -1}
			t.Cleanup(func() {
				for _, path := range renderPaths {
					unmountLayers(t, filepath.Join(root, path))
				}
				if tc.secondWritableBind {
					unmountLayers(t, filepath.Join(root, "dev/aux"))
				}
				if tc.coveredLowerImage {
					unmountLayers(t, filepath.Join(root, "dev/bus/input"))
				}
				if tc.symlinkedDirectoryBind {
					if tc.nestedFinalSymlinkBind {
						unmountLayers(t, filepath.Join(root, "dev/input/subdir"))
					}
					unmountLayers(t, filepath.Join(root, "dev/input"))
					unmountLayers(t, filepath.Join(root, "dev/input-link"))
				}
				if tc.coveredBindReplay {
					unmountLayers(t, filepath.Join(root, "dev/branch"))
					unmountLayers(t, filepath.Join(root, "dev/target"))
				}
				if tc.outsideMountDestination {
					unmountLayers(t, filepath.Join(root, "outside/share"))
					unmountLayers(t, filepath.Join(root, "dev/export"))
				}
				unmountLayers(t, filepath.Join(root, viewDestination))
				unmountLayers(t, filepath.Join(root, "outside-oci"))
				if err := cleanupDevGoferRoot(&devRoot); err != nil {
					t.Errorf("cleaning up the dev gofer root failed: %v", err)
				}
			})
			syncCalls := 0
			syncPrepared := func(report PreparedDeviceReport) error {
				renderBacked, prepared := report.RenderBacked, report.Devices
				syncCalls++
				wantRenderBacked := !tc.noRender && !tc.unverified
				if renderBacked != wantRenderBacked {
					t.Errorf("report renderBacked = %t, want %t", renderBacked, wantRenderBacked)
				}
				if tc.replace {
					if len(prepared) != 1 || prepared[0].Path != renderPath || prepared[0].Major != 226 || prepared[0].Minor != 129 {
						t.Errorf("prepared devices = %+v, want one 226:129 replacement at %q", prepared, renderPath)
					}
				} else if len(prepared) != 0 {
					t.Errorf("prepared devices = %+v, want none", prepared)
				}
				var wantRemoved []string
				if tc.remove || tc.preserveMountedDev || tc.preserveUnmountedWrite || tc.chmodRender || tc.chmodDevDirectory || tc.recreateDev {
					wantRemoved = append(wantRemoved, renderPath)
				}
				if !slices.Equal(report.RemovedRenderPaths, wantRemoved) {
					t.Errorf("removed render paths = %+v, want %+v", report.RemovedRenderPaths, wantRemoved)
				}
				return nil
			}
			if tc.mountSetattrENOSYS {
				oldMountSetattr := renderHookMountSetattr
				renderHookMountSetattr = func(int, string, uint, *unix.MountAttr) error { return unix.ENOSYS }
				t.Cleanup(func() { renderHookMountSetattr = oldMountSetattr })
			}
			if tc.noBirthTime {
				oldStatx := statx
				statx = func(dirFD int, path string, flags int, mask int, st *unix.Statx_t) error {
					err := oldStatx(dirFD, path, flags, mask, st)
					st.Mask &^= unix.STATX_BTIME
					return err
				}
				t.Cleanup(func() { statx = oldStatx })
			}
			bundleDir := t.TempDir()
			mountInfoReads := 0
			oldReadMountInfo := readMountInfo
			if tc.measureMountInfoReads {
				readMountInfo = func(procPath string) ([]byte, error) {
					mountInfoReads++
					return oldReadMountInfo(procPath)
				}
				t.Cleanup(func() { readMountInfo = oldReadMountInfo })
			}
			err := SetupRootFS(spec, conf, mountConfs, 0, &devRoot, mountOpener, nil, syncPrepared, "test", bundleDir)
			if tc.measureMountInfoReads {
				readMountInfo = oldReadMountInfo
				measuredMountInfoReads[tc.aliasCount] = mountInfoReads
				t.Logf("RENDER_HOOK_MOUNTINFO_READS aliases=%d reads=%d", tc.aliasCount, mountInfoReads)
				if tc.aliasCount == 8 {
					oneDeviceReads := measuredMountInfoReads[1]
					if oneDeviceReads == 0 {
						t.Fatal("missing one-device mountinfo control")
					}
					if additionalReads := mountInfoReads - oneDeviceReads; additionalReads != 0 {
						t.Errorf("eight aliases added %d mountinfo reads over one alias, want none (one=%d eight=%d)", additionalReads, oneDeviceReads, mountInfoReads)
					}
				}
			}
			if tc.failHook {
				if err == nil {
					t.Fatal("SetupRootFS() succeeded with a failing hook")
				}
				checkNoRenderHookStorage(t, bundleDir)
				return
			}
			if err != nil {
				t.Fatalf("SetupRootFS() with writable render hook view failed: %v", err)
			}
			if tc.coveredBindReplay {
				replayedPath := filepath.Join(coveredReplaySource, "link")
				if target, err := os.Readlink(replayedPath); err == nil {
					t.Errorf("render replay wrote into the later bind source %q -> %q", replayedPath, target)
				} else if !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("checking later bind source failed: %v", err)
				}
				mountedInfo, err := os.Stat(filepath.Join(root, "dev/target/sentinel"))
				if err != nil {
					t.Errorf("Stat(covered replay installed destination) failed: %v", err)
				} else if sourceInfo, err := os.Stat(filepath.Join(coveredReplayMountSource, "sentinel")); err != nil || !os.SameFile(mountedInfo, sourceInfo) {
					t.Errorf("covered replay destination does not retain its bind source: source=%v %v", sourceInfo, err)
				}
			}
			if tc.outsideMountDestination {
				if _, err := ResolveMounts(conf, spec.Mounts, root, mountConfs); err != nil {
					t.Errorf("ResolveMounts() with an outside destination after render staging failed: %v", err)
				}
				if target, err := os.Readlink(filepath.Join(root, "dev/export")); err != nil || target != "../outside/share" {
					t.Errorf("Readlink(outside destination) = %q, %v, want ../outside/share", target, err)
				}
				mountedInfo, err := os.Stat(filepath.Join(root, "outside/share/sentinel"))
				if err != nil {
					t.Errorf("Stat(outside installed destination) failed: %v", err)
				} else if sourceInfo, err := os.Stat(filepath.Join(symlinkSource, "sentinel")); err != nil || !os.SameFile(mountedInfo, sourceInfo) {
					t.Errorf("outside destination does not retain its bind source: source=%v %v", sourceInfo, err)
				}
			}
			if tc.coveredRecordParent {
				escapedPath := filepath.Join(coveredRecordOutside, "link")
				if target, err := os.Readlink(escapedPath); err == nil {
					t.Errorf("render staging created an escaping symlink %q -> %q", escapedPath, target)
				} else if !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("checking escaping symlink failed: %v", err)
				}
			}
			if tc.symlinkedDirectoryBind {
				if _, err := ResolveMounts(conf, spec.Mounts, root, mountConfs); err != nil {
					t.Errorf("ResolveMounts() after render staging failed: %v", err)
				}
				if target, err := os.Readlink(filepath.Join(root, "dev/input-link")); err != nil || target != "input" {
					t.Errorf("Readlink(input-link) = %q, %v, want input", target, err)
				}
				if tc.chainedImageSymlinkBind {
					if target, err := os.Readlink(filepath.Join(root, "dev/input-chain")); err != nil || target != "input-link" {
						t.Errorf("Readlink(input-chain) = %q, %v, want input-link", target, err)
					}
				}
				destinationPath := filepath.Join(root, "dev/input/sentinel")
				if tc.nestedFinalSymlinkBind {
					destinationPath = filepath.Join(root, "dev/input/subdir/sentinel")
				}
				destinationInfo, err := os.Stat(destinationPath)
				if err != nil {
					t.Errorf("Stat(established input destination) failed: %v", err)
				} else if sourceInfo, err := os.Stat(filepath.Join(symlinkSource, "sentinel")); err != nil || !os.SameFile(destinationInfo, sourceInfo) {
					t.Errorf("established input destination does not retain its bind source: source=%v %v", sourceInfo, err)
				}
			}
			if tc.parentSymlinkedDev {
				if target, err := os.Readlink(filepath.Join(root, "dev")); err != nil || target != "devices" {
					t.Errorf("Readlink(parent dev) = %q, %v, want devices", target, err)
				}
			}
			if tc.readOnlyIDMappedAncestor {
				for _, path := range []string{"dev/dri", "dev/dri/nested"} {
					var st unix.Statfs_t
					if err := unix.Statfs(filepath.Join(root, path), &st); err != nil {
						t.Fatalf("Statfs(%s) failed: %v", path, err)
					}
					if st.Flags&unix.ST_RDONLY == 0 {
						t.Errorf("%s became writable after render hook teardown", path)
					}
				}
			}
			if tc.view == "image-tmpfs" && !tc.limitedReadOnlyTmpfs && !tc.noRender && !tc.unverified {
				info, err := os.Stat(filepath.Join(root, "dev"))
				if err != nil {
					t.Fatalf("Stat(default OCI tmpfs) failed: %v", err)
				}
				if info.Mode().Perm() != 0777 || info.Mode()&os.ModeSticky == 0 {
					t.Errorf("default OCI tmpfs mode = %#o, want sticky 0777", info.Mode())
				}
			}
			if tc.nestedOCIMount {
				contents, err := os.ReadFile(filepath.Join(root, nestedOCIDestination, "sentinel"))
				if err != nil || string(contents) != "nested-oci-mount\n" {
					t.Errorf("restored nested OCI sentinel = %q, %v, want original contents", contents, err)
				}
				rootInfo, err := os.Stat(filepath.Join(root, nestedOCIDestination))
				if err != nil {
					t.Fatalf("Stat(restored nested OCI destination) failed: %v", err)
				}
				sourceInfo, err := os.Stat(nestedSource)
				if err != nil {
					t.Fatalf("Stat(nested OCI source) failed: %v", err)
				}
				if !os.SameFile(rootInfo, sourceInfo) {
					t.Error("restored nested OCI destination does not have the original bind identity")
				}
			}
			if tc.limitedReadOnlyTmpfs {
				info, err := os.Stat(filepath.Join(root, "dev"))
				if err != nil {
					t.Fatalf("Stat(explicit-mode OCI tmpfs) failed: %v", err)
				}
				if info.Mode().Perm() != 0700 {
					t.Errorf("explicit OCI tmpfs mode = %#o, want 0700", info.Mode().Perm())
				}
				var st unix.Statfs_t
				if err := unix.Statfs(filepath.Join(root, "dev"), &st); err != nil {
					t.Fatalf("Statfs(retained read-only tmpfs) failed: %v", err)
				}
				if st.Flags&unix.ST_RDONLY == 0 {
					t.Error("retained OCI tmpfs is writable, want read-only")
				}
				if st.Blocks != 256 || st.Files != 64 {
					t.Errorf("retained tmpfs limits blocks=%d files=%d, want 256 blocks and 64 inodes", st.Blocks, st.Files)
				}
				if err := os.WriteFile(filepath.Join(root, "dev", "post-setup-write"), []byte("must fail"), 0600); !errors.Is(err, unix.EROFS) {
					t.Errorf("write to retained read-only tmpfs returned %v, want EROFS", err)
				}
			}
			if tc.write && (tc.view == "bind" || tc.view == "image-tmpfs") {
				hookWritePath := filepath.Join(root, "dev/dri/hook-write")
				if tc.view == "bind" {
					hookWritePath = filepath.Join(bindSource, "hook-write")
				}
				contents, err := os.ReadFile(hookWritePath)
				if err != nil || string(contents) != "existing-hook-write\n" {
					t.Errorf("hook write = %q, %v, want preserved contents", contents, err)
				}
				if tc.view == "bind" {
					contents, err := os.ReadFile(filepath.Join(bindSource, "sentinel"))
					if err != nil || string(contents) != "modified-bind-sentinel\n" {
						t.Errorf("modified bind sentinel = %q, %v, want hook modification", contents, err)
					}
				}
			}
			if rootOverlayView {
				checkRenderHookStorageCount(t, conf.RootDir, 1)
			} else {
				checkNoRenderHookStorage(t, bundleDir)
			}
			if tc.annotatedRoot {
				actualStorage := renderHookRootStoragePath(conf.RootDir, "test", "test")
				if _, err := os.Stat(actualStorage); err != nil {
					t.Errorf("actual root storage = %v, want present", err)
				}
				annotatedStorage := renderHookRootStoragePath(conf.RootDir, "other", "test")
				if _, err := os.Stat(annotatedStorage); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("annotated root storage err = %v, want ENOENT", err)
				}
			}
			wantSyncCalls := 1
			if tc.noRender {
				wantSyncCalls = 0
			}
			if syncCalls != wantSyncCalls {
				t.Errorf("prepared synchronization calls = %d, want %d", syncCalls, wantSyncCalls)
			}
			if tc.noRender || tc.unverified {
				if devRoot.FD != -1 {
					t.Error("setup without verified render backing created a private render root")
				}
				if !tc.symlinkedDirectoryBind && !tc.symlinkedRenderBind && !tc.coveredLowerImage && !tc.coveredRecordParent && !tc.coveredBindReplay && !tc.outsideMountDestination {
					entries, err := os.ReadDir(filepath.Join(root, "dev"))
					if err != nil {
						t.Fatalf("ReadDir(no-render image dev) failed: %v", err)
					}
					if len(entries) != 0 {
						t.Errorf("no-render image /dev entries = %v, want empty", entries)
					}
				}
				if tc.symlinkedRenderBind || tc.coveredLowerImage {
					if _, err := os.Lstat(sourceAlias); !errors.Is(err, os.ErrNotExist) {
						t.Errorf("display-disabled nested bind alias = %v, want ENOENT", err)
					}
				}
				if tc.nestedAliasDirectory {
					if _, err := os.Lstat(filepath.Dir(sourceAlias)); !errors.Is(err, os.ErrNotExist) {
						t.Errorf("display-disabled nested alias parent = %v, want ENOENT", err)
					}
				}
				return
			}
			fd, err := unix.Openat(devRoot.FD, "dri/renderD128", unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
			originalBackingRemoved := tc.remove || tc.replace || tc.preserveMountedDev || tc.preserveUnmountedWrite || tc.chmodRender || tc.chmodDevDirectory || tc.recreateDev
			if originalBackingRemoved {
				if err == nil {
					unix.Close(fd)
					t.Error("removed render alias retained its private canonical backing")
				} else if !errors.Is(err, unix.ENOENT) {
					t.Fatalf("opening revoked canonical backing failed with %v, want ENOENT", err)
				}
			}
			if tc.replace {
				checkDevGoferDevice(t, devRoot.FD, "dri/renderD129", 226, 129)
				checkDevGoferMountCount(t, devRoot, "dev/dri/renderD129", 1)
				checkDevGoferMountCount(t, devRoot, "dev/dri/renderD128", 0)
			}
			if !originalBackingRemoved {
				if err != nil {
					t.Fatalf("opening private canonical backing failed: %v", err)
				}
				_ = unix.Close(fd)
			}
			if tc.view == "bind" || tc.view == "nested" {
				targets := []struct {
					name   string
					root   string
					source string
				}{{name: "outer", root: filepath.Join(root, "dev/dri"), source: bindSource}}
				if tc.coveredLowerImage {
					targets = []struct {
						name   string
						root   string
						source string
					}{{name: "covered", root: filepath.Join(root, "dev/bus/input"), source: nestedSource}}
				} else if tc.symlinkedRenderBind {
					targets = []struct {
						name   string
						root   string
						source string
					}{{name: "nested", root: filepath.Join(root, "dev/gpu-share"), source: nestedSource}}
				}
				if tc.view == "nested" {
					targets = append(targets, struct {
						name   string
						root   string
						source string
					}{name: "nested", root: filepath.Join(root, "dev/dri/nested"), source: nestedSource})
				}
				if tc.readOnlyIDMappedAncestor || tc.nestedAliasDirectory || tc.coveredRecordParent || tc.coveredBindReplay {
					targets = nil
				}
				for _, target := range targets {
					t.Logf("checking application mutations on %s bind", target.name)
					checkRenderBindApplicationMutations(t, target.root, target.source)
				}
			}
			if tc.replace {
				var st unix.Stat_t
				if err := unix.Stat(filepath.Join(root, renderPath), &st); err != nil {
					t.Fatalf("Stat(replaced prepared alias) failed: %v", err)
				}
				if st.Mode&unix.S_IFMT != unix.S_IFCHR || unix.Major(st.Rdev) != 226 || unix.Minor(st.Rdev) != 129 {
					t.Errorf("prepared replacement = mode %#o device %d:%d, want character device 226:129", st.Mode, unix.Major(st.Rdev), unix.Minor(st.Rdev))
				}
				var mountStats unix.Statfs_t
				if err := unix.Statfs(filepath.Join(root, renderPath), &mountStats); err != nil {
					t.Fatalf("Statfs(prepared replacement) failed: %v", err)
				}
				if mountStats.Flags&unix.ST_NODEV != 0 {
					t.Error("prepared replacement retained nodev after finalization")
				}
			}
			if tc.view == "existing" {
				var st unix.Statfs_t
				if err := unix.Statfs(filepath.Join(root, viewDestination), &st); err != nil {
					t.Fatalf("Statfs(existing bind) failed: %v", err)
				}
				if st.Type == unix.OVERLAYFS_SUPER_MAGIC {
					t.Error("existing bind alias gained an unnecessary overlay")
				}
				if tc.remove {
					if _, err := os.Lstat(sourceAlias); !errors.Is(err, os.ErrNotExist) {
						t.Errorf("removed existing source alias err = %v, want ENOENT", err)
					}
				}
				if tc.write {
					contents, err := os.ReadFile(filepath.Join(bindSource, "hook-write"))
					if err != nil || string(contents) != "existing-hook-write\n" {
						t.Errorf("existing bind hook write = %q, %v, want preserved contents", contents, err)
					}
				}
			} else if !tc.preserveMountedDev {
				for _, path := range renderPaths {
					unmountLayers(t, filepath.Join(root, path))
				}
				unmountLayers(t, filepath.Join(root, viewDestination))
				if tc.secondWritableBind {
					unmountLayers(t, filepath.Join(root, "dev/aux"))
				}
			}
			if rootOverlayView {
				ociSentinel := filepath.Join(root, "outside-oci/sentinel")
				contents, err := os.ReadFile(ociSentinel)
				if err != nil || string(contents) != "outside-oci\n" {
					t.Errorf("outside OCI sentinel = %q, %v, want preserved contents", contents, err)
				}
				ociMounted, err := preparedMountPointExists("/proc", filepath.Join(root, "outside-oci"))
				if err != nil {
					t.Fatalf("checking outside OCI mount failed: %v", err)
				}
				if !ociMounted {
					t.Error("outside OCI sentinel is not mounted after setup")
				}
				ociMountInfo, err := os.Stat(ociSentinel)
				if err != nil {
					t.Fatalf("Stat(outside OCI sentinel) failed: %v", err)
				}
				ociSourceInfo, err := os.Stat(filepath.Join(outsideOCISource, "sentinel"))
				if err != nil {
					t.Fatalf("Stat(outside OCI source) failed: %v", err)
				}
				if !os.SameFile(ociMountInfo, ociSourceInfo) {
					t.Error("outside OCI mount identity differs from its source")
				}
				contents, err = os.ReadFile(filepath.Join(root, "outside-hook-file"))
				if err != nil || string(contents) != "outside-hook-data\n" {
					t.Errorf("outside hook file = %q, %v, want preserved contents", contents, err)
				}
				mountedSentinel := filepath.Join(root, "outside-mount/sentinel")
				contents, err = os.ReadFile(mountedSentinel)
				if err != nil || string(contents) != "outside-sentinel\n" {
					t.Errorf("outside mounted sentinel = %q, %v, want preserved contents", contents, err)
				}
				mounted, err := preparedMountPointExists("/proc", mountedSentinel)
				if err != nil {
					t.Fatalf("checking outside sentinel mount failed: %v", err)
				}
				if !mounted {
					t.Error("outside sentinel is not mounted after setup")
				}
				mountInfo, err := os.Stat(mountedSentinel)
				if err != nil {
					t.Fatalf("Stat(outside sentinel) failed: %v", err)
				}
				sourceInfo, err := os.Stat(outsideSentinel)
				if err != nil {
					t.Fatalf("Stat(outside sentinel source) failed: %v", err)
				}
				if !os.SameFile(mountInfo, sourceInfo) {
					t.Error("outside sentinel mount identity differs from its source")
				}
				if tc.recreateDev || tc.noBirthTime {
					info, err := os.Lstat(filepath.Join(root, "dev"))
					if err != nil || !info.IsDir() {
						t.Errorf("preserved dev directory = %v, %v, want directory", info, err)
					}
				}
				if tc.preserveMountedDev {
					entries, err := os.ReadDir(filepath.Join(root, "dev/dri"))
					if err != nil || len(entries) != 0 {
						t.Errorf("mounted dev entries = %v, %v, want a preserved empty directory", entries, err)
					}
					mounted, err := preparedMountPointExists("/proc", filepath.Join(root, "dev"))
					if err != nil {
						t.Fatalf("checking mounted dev failed: %v", err)
					}
					if !mounted {
						t.Error("hook-created dev mount is not mounted after finalization")
					}
				}
				if tc.preserveUnmountedWrite {
					contents, err := os.ReadFile(filepath.Join(root, renderPath))
					if err != nil || string(contents) != "hook configuration\n" {
						t.Errorf("unmounted placeholder write = %q, %v, want preserved contents", contents, err)
					}
				}
				if tc.chmodRender {
					info, err := os.Lstat(filepath.Join(root, renderPath))
					if err != nil {
						t.Fatalf("Lstat(chmodded render placeholder) failed: %v", err)
					}
					if info.Mode().Perm() != 0666 {
						t.Errorf("chmodded render placeholder mode = %#o, want 0666", info.Mode().Perm())
					}
					t.Logf("PRESERVED_PLACEHOLDER_CHMOD mode=%#o", info.Mode().Perm())
				}
				if tc.chmodDevDirectory {
					info, err := os.Lstat(filepath.Join(root, "dev/dri"))
					if err != nil {
						t.Fatalf("Lstat(chmodded staging directory) failed: %v", err)
					}
					if info.Mode().Perm() != 0700 {
						t.Errorf("chmodded staging directory mode = %#o, want 0700", info.Mode().Perm())
					}
					t.Logf("PRESERVED_DIRECTORY_CHMOD mode=%#o", info.Mode().Perm())
				}
				if tc.preserveDevWrite {
					for path, want := range map[string]string{
						filepath.Join(root, "dev/hook-config"):     "dev-hook-config\n",
						filepath.Join(root, "dev/dri/hook-config"): "dev-dri-hook-config\n",
					} {
						contents, err := os.ReadFile(path)
						if err != nil || string(contents) != want {
							t.Errorf("unmounted hook file %q = %q, %v, want %q", path, contents, err, want)
						}
					}
					entries, err := os.ReadDir(filepath.Join(root, "dev/configuration"))
					if err != nil || len(entries) != 0 {
						t.Errorf("empty hook directory entries = %v, %v, want a preserved empty directory", entries, err)
					}
				} else if tc.view == "image-no-dev-oci" {
					switch {
					case tc.removeOCIMount:
						entries, err := os.ReadDir(filepath.Join(root, "dev/dri"))
						if err != nil || len(entries) != 0 {
							t.Errorf("removed OCI dev directory entries = %v, %v, want an empty preserved directory", entries, err)
						}
						mounted, err := preparedMountPointExists("/proc", filepath.Join(root, "dev/dri"))
						if err != nil {
							t.Fatalf("checking removed OCI dev mount failed: %v", err)
						}
						if mounted {
							t.Error("removed OCI dev directory is still mounted")
						}
					case tc.replaceOCIMount:
						replacementPath := filepath.Join(root, "dev/dri/replacement-sentinel")
						contents, err = os.ReadFile(replacementPath)
						if err != nil || string(contents) != "replacement-oci\n" {
							t.Errorf("replacement OCI sentinel = %q, %v, want preserved contents", contents, err)
						}
						mounted, err := preparedMountPointExists("/proc", filepath.Join(root, "dev/dri"))
						if err != nil {
							t.Fatalf("checking replacement OCI mount failed: %v", err)
						}
						if !mounted {
							t.Error("replacement OCI mount is not mounted after setup")
						}
						replacementInfo, err := os.Stat(replacementPath)
						if err != nil {
							t.Fatalf("Stat(replacement OCI sentinel) failed: %v", err)
						}
						replacementSourceInfo, err := os.Stat(filepath.Join(ociReplacementSource, "replacement-sentinel"))
						if err != nil {
							t.Fatalf("Stat(replacement OCI source) failed: %v", err)
						}
						if !os.SameFile(replacementInfo, replacementSourceInfo) {
							t.Error("replacement OCI mount identity differs from its source")
						}
					default:
						devSentinel := filepath.Join(root, "dev/dri/sentinel")
						contents, err = os.ReadFile(devSentinel)
						if err != nil || string(contents) != "dev-oci\n" {
							t.Errorf("dev OCI sentinel = %q, %v, want preserved contents", contents, err)
						}
						devMounted, err := preparedMountPointExists("/proc", filepath.Join(root, "dev/dri"))
						if err != nil {
							t.Fatalf("checking dev OCI mount failed: %v", err)
						}
						if !devMounted {
							t.Error("ordinary OCI dev bind is not mounted after setup")
						}
						devMountInfo, err := os.Stat(devSentinel)
						if err != nil {
							t.Fatalf("Stat(dev OCI sentinel) failed: %v", err)
						}
						devSourceInfo, err := os.Stat(filepath.Join(devOCISource, "sentinel"))
						if err != nil {
							t.Fatalf("Stat(dev OCI source) failed: %v", err)
						}
						if !os.SameFile(devMountInfo, devSourceInfo) {
							t.Error("dev OCI mount identity differs from its source")
						}
					}
					if tc.replace {
						var mountStats unix.Statfs_t
						if err := unix.Statfs(filepath.Join(root, "dev/dri"), &mountStats); err != nil {
							t.Fatalf("Statfs(dev OCI mount) failed: %v", err)
						}
						if mountStats.Flags&unix.ST_NODEV == 0 {
							t.Error("dev OCI mount lost nodev after finalization")
						}
					}
				} else if tc.view == "image-no-dev-symlink" {
					if target, err := os.Readlink(filepath.Join(root, "dev")); err != nil || target != "devices" {
						t.Errorf("underlying image /dev target = %q, %v, want devices", target, err)
					}
					if _, err := os.Lstat(filepath.Join(root, "devices")); !errors.Is(err, os.ErrNotExist) {
						t.Errorf("dangling /dev target err = %v, want ENOENT", err)
					}
				} else if tc.view == "image-overlay" {
					entries, err := os.ReadDir(filepath.Join(root, "dev"))
					if err != nil {
						t.Fatalf("ReadDir(original image dev) failed: %v", err)
					}
					if len(entries) != 0 {
						t.Errorf("original image /dev entries = %v, want empty", entries)
					}
				} else if missingDevView && !tc.preserveMountedDev && !tc.preserveUnmountedWrite && !tc.chmodRender && !tc.chmodDevDirectory && !tc.recreateDev && !tc.noBirthTime {
					if _, err := os.Lstat(filepath.Join(root, "dev")); !errors.Is(err, os.ErrNotExist) {
						t.Errorf("underlying image /dev err = %v, want ENOENT", err)
					}
				}
				if tc.outsideDevAlias {
					if _, err := os.Lstat(filepath.Join(root, "gpu-render")); !errors.Is(err, os.ErrNotExist) {
						t.Errorf("root-path render placeholder err = %v, want ENOENT", err)
					}
				}
				if tc.specWritable {
					var st unix.Statfs_t
					if err := unix.Statfs(root, &st); err != nil {
						t.Fatalf("Statfs(writable spec root) failed: %v", err)
					}
					if st.Flags&unix.ST_RDONLY == 0 {
						t.Error("host read-only restriction was not preserved with a writable spec")
					}
					if st.Flags&unix.ST_NODEV == 0 {
						t.Error("character-device mount restriction was not preserved")
					}
					if st.Flags&unix.ST_NOEXEC == 0 {
						t.Error("noexec mount restriction was not preserved")
					}
					if st.Flags&unix.ST_NODIRATIME == 0 {
						t.Error("nodiratime mount restriction was not preserved")
					}
				}
				if err := cleanupDevGoferRoot(&devRoot); err != nil {
					t.Errorf("cleaning up retained root view failed: %v", err)
				}
				checkNoRenderHookStorage(t, conf.RootDir)
			} else if imageView {
				entries, err := os.ReadDir(filepath.Join(root, "dev"))
				if err != nil {
					t.Fatalf("ReadDir(detached image dev) failed: %v", err)
				}
				if tc.symlinkedDirectoryBind {
					if tc.chainedImageSymlinkBind {
						if len(entries) != 3 || entries[0].Name() != "input" || !entries[0].IsDir() || entries[1].Name() != "input-chain" || entries[1].Type()&os.ModeSymlink == 0 || entries[2].Name() != "input-link" || entries[2].Type()&os.ModeSymlink == 0 {
							t.Errorf("underlying image /dev entries = %v, want input and both original symlink links", entries)
						}
					} else if len(entries) != 2 || entries[0].Name() != "input" || !entries[0].IsDir() || entries[1].Name() != "input-link" || entries[1].Type()&os.ModeSymlink == 0 {
						t.Errorf("underlying image /dev entries = %v, want the original input directory and input-link symlink", entries)
					}
				} else if tc.outsideMountDestination {
					if len(entries) != 1 || entries[0].Name() != "export" || entries[0].Type()&os.ModeSymlink == 0 {
						t.Errorf("underlying image /dev entries = %v, want only the outside-destination export symlink", entries)
					}
				} else if tc.nestedOCIMount {
					if len(entries) != 1 || entries[0].Name() != "nested-oci" || !entries[0].IsDir() {
						t.Errorf("underlying image /dev entries = %v, want only the nested OCI mountpoint", entries)
					}
				} else if len(entries) != 0 {
					t.Errorf("underlying image /dev entries = %v, want empty", entries)
				}
			} else if tc.view != "existing" {
				if st, err := os.Lstat(sourceAlias); err == nil {
					t.Errorf("underlying bind alias exists with mode %#o and size %d, want ENOENT", st.Mode(), st.Size())
				} else if !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("Lstat(underlying bind alias) failed: %v", err)
				}
				if tc.nestedAliasDirectory {
					parentPath := filepath.Dir(sourceAlias)
					switch tc.nestedAliasDirectoryHook {
					case "":
						if info, err := os.Lstat(parentPath); !errors.Is(err, os.ErrNotExist) {
							t.Errorf("underlying nested alias parent = %v, %v, want ENOENT", info, err)
						}
					case "write":
						contents, err := os.ReadFile(filepath.Join(parentPath, "hook-write"))
						if err != nil || string(contents) != "nested-parent-hook-write\n" {
							t.Errorf("nested parent hook write = %q, %v, want preserved contents", contents, err)
						}
					case "chmod":
						info, err := os.Lstat(parentPath)
						if err != nil || info.Mode().Perm() != 0700 {
							t.Errorf("nested alias parent mode = %v, %v, want 0700", info, err)
						}
					}
				}
				if tc.secondWritableBind {
					if st, err := os.Lstat(filepath.Join(secondBindSource, "renderD128")); err == nil {
						t.Errorf("second underlying bind alias exists with mode %#o and size %d, want ENOENT", st.Mode(), st.Size())
					} else if !errors.Is(err, os.ErrNotExist) {
						t.Fatalf("Lstat(second underlying bind alias) failed: %v", err)
					}
				}
			}
			if !imageView {
				sentinelPath := filepath.Join(bindSource, "sentinel")
				st, err := os.Lstat(sentinelPath)
				if err != nil {
					t.Fatalf("Lstat(bind sentinel) failed: %v", err)
				}
				if !st.Mode().IsRegular() || st.Mode().Perm() != 0600 {
					t.Errorf("bind sentinel mode = %#o, want regular 0600", st.Mode())
				}
				contents, err := os.ReadFile(sentinelPath)
				if err != nil {
					t.Fatalf("ReadFile(bind sentinel) failed: %v", err)
				}
				wantSentinel := "bind-sentinel\n"
				if tc.write && tc.view == "bind" {
					wantSentinel = "modified-bind-sentinel\n"
				}
				if string(contents) != wantSentinel {
					t.Errorf("bind sentinel = %q, want %q", contents, wantSentinel)
				}
				if tc.view == "nested" {
					nestedSentinel := filepath.Join(nestedSource, "nested-sentinel")
					st, err := os.Lstat(nestedSentinel)
					if err != nil {
						t.Fatalf("Lstat(nested sentinel) failed: %v", err)
					}
					if !st.Mode().IsRegular() || st.Mode().Perm() != 0600 {
						t.Errorf("nested sentinel mode = %#o, want regular 0600", st.Mode())
					}
					contents, err := os.ReadFile(nestedSentinel)
					if err != nil {
						t.Fatalf("ReadFile(nested sentinel) failed: %v", err)
					}
					if string(contents) != "nested-sentinel\n" {
						t.Errorf("nested sentinel = %q, want preserved contents", contents)
					}
				}
			}
			checkNoRenderHookStorage(t, bundleDir)
		})
	}
}

// TestRestoreRenderHookMountSymlinksStaysConfined checks that a later OCI
// mount cannot redirect a recorded link replay outside the container root.
func TestRestoreRenderHookMountSymlinksStaysConfined(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("mount test requires root")
	}
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
		runtime.UnlockOSThread()
		t.Skipf("cannot create a mount namespace: %v", err)
	}
	if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
		t.Skipf("cannot make the mount namespace private: %v", err)
	}
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "dev/first/second/record-target"), 0755); err != nil {
		t.Fatalf("MkdirAll(recorded mount destination) failed: %v", err)
	}
	link := filepath.Join(root, "dev/first/second/link")
	if err := os.Symlink("record-target", link); err != nil {
		t.Fatalf("Symlink(recorded link) failed: %v", err)
	}
	mountSymlinks := make(map[string]renderHookMountSymlink)
	if err := recordRenderHookMountSymlinks(root, "/dev/first/second/link", mountSymlinks); err != nil {
		t.Fatalf("recordRenderHookMountSymlinks() failed: %v", err)
	}
	recordSource := t.TempDir()
	if err := unix.Mount(recordSource, link, "bind", unix.MS_BIND, ""); err != nil {
		t.Fatalf("mounting recorded destination failed: %v", err)
	}
	outside := t.TempDir()
	laterSource := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(laterSource, "second")); err != nil {
		t.Fatalf("Symlink(replacement parent) failed: %v", err)
	}
	if err := specutils.SafeSetupAndMount(laterSource, filepath.Join(root, "dev/first"), "bind", unix.MS_BIND, "/proc"); err != nil {
		t.Fatalf("mounting replacement parent failed: %v", err)
	}
	t.Cleanup(func() {
		unmountLayers(t, filepath.Join(root, "dev/first"))
		unmountLayers(t, filepath.Join(root, "dev/first/second/record-target"))
	})
	views := &renderHookViews{mountSymlinks: mountSymlinks, procPath: "/proc"}
	if err := restoreRenderHookMountSymlinks(renderHookView{mountPoint: root}, views); err != nil {
		t.Fatalf("restoreRenderHookMountSymlinks() failed: %v", err)
	}
	escapedPath := filepath.Join(outside, "link")
	if target, err := os.Readlink(escapedPath); err == nil {
		t.Errorf("render replay created an escaping symlink %q -> %q", escapedPath, target)
	} else if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("checking escaping symlink failed: %v", err)
	}
}

// TestSetupRootFSNoCreateHookKeepsMissingRenderNodesPrivate checks that rootfs
// setup without hooks leaves selected render paths to the Sentry and retains
// their verified backing only in the private dev gofer root.
func TestSetupRootFSNoCreateHookKeepsMissingRenderNodesPrivate(t *testing.T) {
	for _, c := range []struct {
		name     string
		path     string
		readOnly bool
	}{
		{name: "writable canonical", path: "/dev/dri/renderD128"},
		{name: "writable alias", path: "/dev/gpu-render"},
		{name: "read-only canonical", path: "/dev/dri/renderD128", readOnly: true},
		{name: "read-only alias", path: "/dev/gpu-render", readOnly: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			if os.Geteuid() != 0 {
				t.Skip("mount test requires root")
			}
			runtime.LockOSThread()
			if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
				runtime.UnlockOSThread()
				t.Skipf("cannot create a mount namespace: %v", err)
			}
			if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
				t.Skipf("cannot make the mount namespace private: %v", err)
			}
			root := t.TempDir()
			if c.readOnly {
				if err := os.MkdirAll(filepath.Join(root, "dev"), 0755); err != nil {
					t.Fatalf("MkdirAll(dev) failed: %v", err)
				}
				if err := unix.Mount(root, root, "", unix.MS_BIND|unix.MS_REC, ""); err != nil {
					t.Skipf("cannot self-bind the read-only root: %v", err)
				}
				t.Cleanup(func() { unmountPreparedRoot(t, root) })
				if err := unix.Mount("", root, "", unix.MS_BIND|unix.MS_REMOUNT|unix.MS_RDONLY, ""); err != nil {
					t.Fatalf("remounting the root read-only failed: %v", err)
				}
			}
			hostDev := t.TempDir()
			makeCharDeviceAt(t, filepath.Join(hostDev, "dri/renderD128"), 226, 128)
			mountFakeDevDirectory(t, hostDev)
			devChar := writeSysfsDevChar(t, "226:128", "renderD128", "nvidia")
			sysfs := filepath.Dir(filepath.Dir(devChar))
			if err := unix.Mount(sysfs, "/sys", "", unix.MS_BIND, ""); err != nil {
				t.Skipf("cannot bind the fake sysfs directory: %v", err)
			}
			t.Cleanup(func() {
				unmountLayers(t, filepath.Join(root, c.path))
				unmountPreparedRoot(t, root)
				if err := unix.Unmount("/sys", unix.MNT_DETACH); err != nil {
					t.Errorf("unmounting the fake sysfs directory failed: %v", err)
				}
			})
			spec := &specs.Spec{
				Root:    &specs.Root{Path: root, Readonly: c.readOnly},
				Process: &specs.Process{Env: []string{"NVIDIA_DRIVER_CAPABILITIES=all"}},
				Linux: &specs.Linux{Devices: []specs.LinuxDevice{{
					Path: c.path, Type: "c", Major: 226, Minor: 128,
				}}},
			}
			conf := &config.Config{NVProxy: true, NVProxyAllowedDriverCapabilities: "display", TestOnlyAllowRunAsCurrentUserWithoutChroot: true}
			rootfsConf := specutils.GoferMountConf{Lower: specutils.Lisafs, Upper: specutils.NoOverlay}
			devRoot := DevGoferRoot{FD: -1}
			t.Cleanup(func() {
				if err := cleanupDevGoferRoot(&devRoot); err != nil {
					t.Errorf("cleaning up the dev gofer root failed: %v", err)
				}
			})
			if err := SetupRootFS(spec, conf, []specutils.GoferMountConf{rootfsConf}, 0, &devRoot, nil, nil, nil, "test", t.TempDir()); err != nil {
				t.Fatalf("SetupRootFS() without a CreateContainer hook failed: %v", err)
			}
			ordinaryPath := filepath.Join(root, c.path)
			if _, err := os.Lstat(ordinaryPath); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("Lstat(ordinary render path) err = %v, want ENOENT", err)
			}
			checkDevGoferDevice(t, devRoot.FD, "dri/renderD128", 226, 128)
			checkDevGoferMountCount(t, devRoot, "dev/dri/renderD128", 1)
			t.Logf("NO-HOOK PRIVATE path=%q readOnly=%t ordinary=ENOENT canonical=226:128", c.path, c.readOnly)
		})
	}
}

// TestRenderNodePresenceKernelOrderSymlink checks that an existing alias is
// recorded and its later deletion revokes private canonical backing.
func TestRenderNodePresenceKernelOrderSymlink(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "dev"), 0755); err != nil {
		t.Fatalf("MkdirAll(dev) failed: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(root, "devices/nested"), 0755); err != nil {
		t.Fatalf("MkdirAll(devices/nested) failed: %v", err)
	}
	if err := os.Symlink("/devices/nested", filepath.Join(root, "dev/step")); err != nil {
		t.Fatalf("Symlink(dev/step) failed: %v", err)
	}
	if err := os.Symlink("step/../renderD128", filepath.Join(root, "dev/gpu")); err != nil {
		t.Fatalf("Symlink(dev/gpu) failed: %v", err)
	}
	preparedPath := filepath.Join(root, "devices/renderD128")
	makeCharDeviceAt(t, preparedPath, 226, 128)
	if err := unix.Mount(preparedPath, preparedPath, "", unix.MS_BIND, ""); err != nil {
		t.Skipf("cannot bind prepared render backing: %v", err)
	}
	t.Cleanup(func() { unmountLayers(t, preparedPath) })
	fd, err := openBeneath(root, "/dev/gpu", unix.O_PATH|unix.O_CLOEXEC)
	if err != nil {
		t.Fatalf("openBeneath(/dev/gpu) failed: %v", err)
	}
	var openedStat unix.Stat_t
	if err := unix.Fstat(fd, &openedStat); err != nil {
		_ = unix.Close(fd)
		t.Fatalf("Fstat(openBeneath(/dev/gpu)) failed: %v", err)
	}
	if err := unix.Close(fd); err != nil {
		t.Fatalf("closing confined render FD failed: %v", err)
	}
	if openedStat.Mode&unix.S_IFMT != unix.S_IFCHR || unix.Major(openedStat.Rdev) != 226 || unix.Minor(openedStat.Rdev) != 128 {
		t.Fatalf("confined lookup = mode %#o device %d:%d, want 226:128", openedStat.Mode, unix.Major(openedStat.Rdev), unix.Minor(openedStat.Rdev))
	}
	removed, err := preparedDeviceRemovedBeneath(&specs.Spec{}, root, "/proc", "/dev/gpu")
	if err != nil {
		t.Fatalf("preparedDeviceRemovedBeneath() failed: %v", err)
	}
	if removed {
		t.Error("preparedDeviceRemovedBeneath() = true for the existing kernel-order alias")
	}
	spec := &specs.Spec{Linux: &specs.Linux{Devices: []specs.LinuxDevice{{
		Path: "/dev/gpu", Type: "c", Major: 226, Minor: 128,
	}}}}
	renderNodePaths := []string{"/dev/dri/renderD128"}
	presence, err := renderNodePresence(spec, root, "/proc", renderNodePaths)
	if err != nil {
		t.Fatalf("renderNodePresence() failed: %v", err)
	}
	if !presence["/dev/gpu"] {
		t.Error("renderNodePresence() missed the kernel-order alias")
	}
	privateRoot := t.TempDir()
	privatePath := filepath.Join(privateRoot, "dev/dri/renderD128")
	makeCharDeviceAt(t, privatePath, 226, 128)
	if err := unix.Mount(privatePath, privatePath, "", unix.MS_BIND, ""); err != nil {
		t.Skipf("cannot bind private render backing: %v", err)
	}
	t.Cleanup(func() { unmountLayers(t, privatePath) })
	if err := os.Remove(filepath.Join(root, "dev/gpu")); err != nil {
		t.Fatalf("removing /dev/gpu failed: %v", err)
	}
	if err := reconcileRenderNodeDevices(spec, root, privateRoot, "/proc", renderNodePaths, presence, nil); err != nil {
		t.Fatalf("reconcileRenderNodeDevices() failed: %v", err)
	}
	if _, err := os.Lstat(privatePath); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("private render backing remains after alias deletion, Lstat err = %v, want ENOENT", err)
	}
}

// TestSetupRootFSRootSymlinkUsesPathSelectedDevice checks that a root symlink
// works through full rootfs setup with a path-selected proxy device.
func TestSetupRootFSRootSymlinkUsesPathSelectedDevice(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("mount test requires root")
	}
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
		runtime.UnlockOSThread()
		t.Skipf("cannot create a mount namespace: %v", err)
	}
	if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
		t.Skipf("cannot make the mount namespace private: %v", err)
	}
	root := t.TempDir()
	rootLink := filepath.Join(filepath.Dir(root), "root-link")
	if err := os.Symlink(root, rootLink); err != nil {
		t.Fatalf("Symlink(root) failed: %v", err)
	}
	hostDev := t.TempDir()
	makeCharDeviceAt(t, filepath.Join(hostDev, "nvidiactl"), 1, 3)
	mountFakeDevDirectory(t, hostDev)
	spec := &specs.Spec{
		Root:    &specs.Root{Path: rootLink},
		Process: &specs.Process{Env: []string{"NVIDIA_DRIVER_CAPABILITIES=all"}},
		Hooks:   &specs.Hooks{CreateContainer: []specs.Hook{{Path: "/bin/true"}}},
		Linux: &specs.Linux{Devices: []specs.LinuxDevice{{
			Path: "/dev/nvidiactl", Type: "c", Major: 1, Minor: 3,
		}}},
	}
	conf := &config.Config{NVProxy: true, TestOnlyAllowRunAsCurrentUserWithoutChroot: true}
	rootfsConf := specutils.GoferMountConf{Lower: specutils.Lisafs, Upper: specutils.NoOverlay}
	devRoot := DevGoferRoot{FD: -1}
	t.Cleanup(func() {
		if err := cleanupDevGoferRoot(&devRoot); err != nil {
			t.Errorf("cleaning up dev gofer root failed: %v", err)
		}
		unmountLayers(t, filepath.Join(rootLink, "dev/nvidiactl"))
		unmountPreparedRoot(t, rootLink)
	})
	if err := SetupRootFS(spec, conf, []specutils.GoferMountConf{rootfsConf}, 0, &devRoot, nil, nil, nil, "test", t.TempDir()); err != nil {
		t.Fatalf("SetupRootFS() with a root symlink failed: %v", err)
	}
	if devRoot.FD != -1 {
		t.Error("path-selected proxy device created private render backing")
	}
	fd, err := unix.Open(filepath.Join(rootLink, "dev/nvidiactl"), unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("opening the proxy device through the root symlink failed: %v", err)
	}
	n, err := unix.Read(fd, make([]byte, 1))
	if closeErr := unix.Close(fd); closeErr != nil {
		t.Fatalf("closing the proxy device failed: %v", closeErr)
	}
	if err != nil || n != 0 {
		t.Errorf("Read(proxy null device) = %d, %v, want 0, nil", n, err)
	}
}

// TestOpenBeneath checks that symlinks and parent components are resolved as
// though the pinned root were the filesystem root.
func TestOpenBeneath(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "devices"), 0755); err != nil {
		t.Fatalf("Mkdir(devices) failed: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "devices/device"), []byte("ok"), 0644); err != nil {
		t.Fatalf("WriteFile(device) failed: %v", err)
	}
	rootLink := filepath.Join(filepath.Dir(root), "root-link")
	if err := os.Symlink(filepath.Base(root), rootLink); err != nil {
		t.Fatalf("Symlink(root) failed: %v", err)
	}
	rootLinkFD, err := openBeneath(rootLink, "/devices/device", unix.O_RDONLY|unix.O_CLOEXEC)
	if err != nil {
		t.Fatalf("openBeneath(root symlink) failed: %v", err)
	}
	data := make([]byte, 2)
	if _, err := unix.Read(rootLinkFD, data); err != nil {
		unix.Close(rootLinkFD)
		t.Fatalf("reading through a root symlink failed: %v", err)
	}
	if err := unix.Close(rootLinkFD); err != nil {
		t.Fatalf("closing the root-symlink FD failed: %v", err)
	}
	if string(data) != "ok" {
		t.Errorf("Read(root symlink) = %q, want ok", data)
	}
	if _, err := openBeneath(filepath.Join(root, "devices/device"), "/", unix.O_PATH|unix.O_CLOEXEC); !errors.Is(err, unix.ENOTDIR) {
		t.Errorf("openBeneath(non-directory root) err = %v, want ENOTDIR", err)
	}
	if err := os.Symlink("devices", filepath.Join(root, "dev")); err != nil {
		t.Fatalf("Symlink(dev) failed: %v", err)
	}
	fd, err := openBeneath(root, "/dev/device", unix.O_RDONLY|unix.O_CLOEXEC)
	if err != nil {
		t.Fatalf("openBeneath(valid symlink) failed: %v", err)
	}
	data = make([]byte, 2)
	if _, err := unix.Read(fd, data); err != nil {
		unix.Close(fd)
		t.Fatalf("reading through a valid symlink failed: %v", err)
	}
	if err := unix.Close(fd); err != nil {
		t.Fatalf("closing a valid symlink FD failed: %v", err)
	}
	if string(data) != "ok" {
		t.Errorf("Read(valid symlink) = %q, want ok", data)
	}
	if err := os.Remove(filepath.Join(root, "dev")); err != nil {
		t.Fatalf("Remove(dev) failed: %v", err)
	}
	outside := filepath.Join(filepath.Dir(root), "outside")
	if err := os.Mkdir(outside, 0755); err != nil {
		t.Fatalf("Mkdir(outside) failed: %v", err)
	}
	if err := os.Symlink("../outside", filepath.Join(root, "dev")); err != nil {
		t.Fatalf("Symlink(escaping dev) failed: %v", err)
	}
	if _, err := openBeneath(root, "/dev", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC); !errors.Is(err, unix.ENOENT) {
		t.Errorf("openBeneath(parent symlink) err = %v, want ENOENT for a target clamped beneath root", err)
	}
	if err := os.Remove(filepath.Join(root, "dev")); err != nil {
		t.Fatalf("Remove(escaping dev) failed: %v", err)
	}
	if err := os.Symlink("/", filepath.Join(root, "dev")); err != nil {
		t.Fatalf("Symlink(absolute dev) failed: %v", err)
	}
	fd, err = openBeneath(root, "/dev", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC)
	if err != nil {
		t.Fatalf("openBeneath(absolute symlink) failed: %v", err)
	}
	defer unix.Close(fd)
	rootFD, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("opening root failed: %v", err)
	}
	defer unix.Close(rootFD)
	var rootStat, resolvedStat unix.Stat_t
	if err := unix.Fstat(rootFD, &rootStat); err != nil {
		t.Fatalf("Fstat(root) failed: %v", err)
	}
	if err := unix.Fstat(fd, &resolvedStat); err != nil {
		t.Fatalf("Fstat(absolute symlink) failed: %v", err)
	}
	if rootStat.Dev != resolvedStat.Dev || rootStat.Ino != resolvedStat.Ino {
		t.Errorf("absolute symlink resolved to %d:%d, want root %d:%d", resolvedStat.Dev, resolvedStat.Ino, rootStat.Dev, rootStat.Ino)
	}
}

// TestDiscoverPreparedDevicesDirectorySwap checks that a parent directory
// replacement cannot substitute a different minor between provenance and stat
// without requiring STATX_ATTR_MOUNT_ROOT.
func TestDiscoverPreparedDevicesDirectorySwap(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("mount test requires root")
	}
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
		runtime.UnlockOSThread()
		t.Skipf("cannot create a mount namespace: %v", err)
	}
	if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
		t.Skipf("cannot make the mount namespace private: %v", err)
	}
	root := t.TempDir()
	target := filepath.Join(root, "dev/nvidia1")
	makeCharDeviceAt(t, target, 1, 3)
	if err := unix.Mount(target, target, "", unix.MS_BIND, ""); err != nil {
		t.Skipf("cannot bind the prepared device: %v", err)
	}
	replacement := filepath.Join(root, "replacement/nvidia1")
	makeCharDeviceAt(t, replacement, 1, 5)
	t.Cleanup(func() {
		unmountLayers(t, filepath.Join(root, "original/nvidia1"))
		unmountLayers(t, target)
	})

	swapped := false
	oldStatx := statx
	statx = func(dirFD int, path string, flags int, mask int, st *unix.Statx_t) error {
		if err := oldStatx(dirFD, path, flags, mask, st); err != nil {
			return err
		}
		st.Attributes &^= unix.STATX_ATTR_MOUNT_ROOT
		if swapped || (path != target && path != filepath.Base(target)) {
			return nil
		}
		swapped = true
		if err := os.Rename(filepath.Join(root, "dev"), filepath.Join(root, "original")); err != nil {
			return fmt.Errorf("hiding original directory: %w", err)
		}
		if err := os.Rename(filepath.Join(root, "replacement"), filepath.Join(root, "dev")); err != nil {
			return fmt.Errorf("installing replacement directory: %w", err)
		}
		return nil
	}
	t.Cleanup(func() { statx = oldStatx })
	spec := &specs.Spec{Linux: &specs.Linux{Devices: []specs.LinuxDevice{{
		Path: "/dev/nvidia1", Type: "c", Major: 1, Minor: 3,
	}}}}
	got, err := scanPreparedDevices(spec, &config.Config{NVProxy: true}, root, "/proc", nil)
	if err != nil {
		t.Fatalf("discoverPreparedDevices() failed: %v", err)
	}
	if !swapped {
		t.Fatal("directory swap did not run")
	}
	want := []PreparedDevice{{Path: "/dev/nvidia1", Major: 1, Minor: 3}}
	if !slices.Equal(got, want) {
		t.Errorf("discoverPreparedDevices() = %+v, want %+v", got, want)
	}
}

// TestDiscoverPreparedDevicesStatxEINVAL checks that mountinfo fallback retains
// mounted device metadata when statx is unsupported.
func TestDiscoverPreparedDevicesStatxEINVAL(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("mount test requires root")
	}
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
		runtime.UnlockOSThread()
		t.Skipf("cannot create a mount namespace: %v", err)
	}
	if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
		t.Skipf("cannot make the mount namespace private: %v", err)
	}
	root := t.TempDir()
	target := filepath.Join(root, "dev/nvidia1")
	makeCharDeviceAt(t, target, 195, 9)
	if err := unix.Mount(target, target, "", unix.MS_BIND, ""); err != nil {
		t.Skipf("cannot bind the prepared device: %v", err)
	}
	t.Cleanup(func() { unmountLayers(t, target) })
	oldStatx := statx
	statx = func(int, string, int, int, *unix.Statx_t) error {
		return unix.EINVAL
	}
	t.Cleanup(func() { statx = oldStatx })
	spec := &specs.Spec{Linux: &specs.Linux{Devices: []specs.LinuxDevice{{
		Path: "/dev/nvidia1", Type: "c", Major: 195, Minor: 0,
	}}}}
	got, err := scanPreparedDevices(spec, &config.Config{NVProxy: true}, root, "/proc", nil)
	if err != nil {
		t.Fatalf("discoverPreparedDevices() failed: %v", err)
	}
	want := []PreparedDevice{{Path: "/dev/nvidia1", Major: 195, Minor: 9}}
	if !slices.Equal(got, want) {
		t.Errorf("discoverPreparedDevices() = %+v, want mounted device %+v", got, want)
	}
}

// TestDiscoverPreparedDevicesRejectsMountIDSymlinkReplacement checks that a
// replacement symlink to its containing mount cannot validate stale metadata.
func TestDiscoverPreparedDevicesRejectsMountIDSymlinkReplacement(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("mount test requires root")
	}
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
		runtime.UnlockOSThread()
		t.Skipf("cannot create a mount namespace: %v", err)
	}
	if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
		t.Skipf("cannot make the mount namespace private: %v", err)
	}
	root := t.TempDir()
	target := filepath.Join(root, "dev/nvidia1")
	makeCharDeviceAt(t, target, 1, 3)
	if err := unix.Mount(filepath.Join(root, "dev"), filepath.Join(root, "dev"), "", unix.MS_BIND, ""); err != nil {
		t.Skipf("cannot bind the containing directory: %v", err)
	}
	t.Cleanup(func() { unmountLayers(t, filepath.Join(root, "dev")) })
	replaced := false
	oldStatx := statx
	statx = func(dirFD int, path string, flags int, mask int, st *unix.Statx_t) error {
		if replaced || path != filepath.Base(target) {
			return oldStatx(dirFD, path, flags, mask, st)
		}
		if err := oldStatx(dirFD, path, flags, mask, st); err != nil {
			return err
		}
		replaced = true
		st.Attributes = 0
		if err := os.Remove(target); err != nil {
			return err
		}
		return os.Symlink(filepath.Join(root, "dev"), target)
	}
	t.Cleanup(func() { statx = oldStatx })
	spec := &specs.Spec{Linux: &specs.Linux{Devices: []specs.LinuxDevice{{
		Path: "/dev/nvidia1", Type: "c", Major: 1, Minor: 3,
	}}}}
	authorized, err := scanPreparedDevices(spec, &config.Config{NVProxy: true}, root, "/proc", nil)
	if !replaced {
		t.Fatal("mount-ID symlink replacement did not run")
	}
	if err == nil {
		t.Error("discoverPreparedDevices() succeeded after mount-ID symlink replacement, want failure")
	} else {
		t.Logf("discoverPreparedDevices() rejected mount-ID symlink replacement: %v", err)
	}
	if len(authorized) != 0 {
		t.Errorf("failed discovery authorized devices %+v", authorized)
	}
}

// TestPreparedDeviceNoMountIDRejectsParentSwap checks that another mount on
// the same filesystem cannot prove an unmounted pinned inode's provenance.
func TestPreparedDeviceNoMountIDRejectsParentSwap(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("mount test requires root")
	}
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
		runtime.UnlockOSThread()
		t.Skipf("cannot create a mount namespace: %v", err)
	}
	if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
		t.Skipf("cannot make the mount namespace private: %v", err)
	}
	root := t.TempDir()
	imagePath := filepath.Join(root, "dev/nvidia1")
	mountedPath := filepath.Join(root, "mounted/nvidia1")
	makeCharDeviceAt(t, imagePath, 1, 3)
	makeCharDeviceAt(t, mountedPath, 1, 5)
	if err := unix.Mount(mountedPath, mountedPath, "", unix.MS_BIND, ""); err != nil {
		t.Skipf("cannot bind the other character device: %v", err)
	}
	privateRoot := t.TempDir()
	t.Cleanup(func() {
		unmountLayers(t, imagePath)
		unmountLayers(t, filepath.Join(root, "dev"))
		unmountLayers(t, mountedPath)
		unmountLayers(t, filepath.Join(privateRoot, "dev/nvidia1"))
	})
	oldStatx := statx
	statx = func(dirFD int, path string, flags int, mask int, st *unix.Statx_t) error {
		if err := oldStatx(dirFD, path, flags, mask, st); err != nil {
			return err
		}
		st.Mask = 0
		st.Attributes = 0
		return nil
	}
	t.Cleanup(func() { statx = oldStatx })
	oldReadMountInfo := readMountInfo
	swapped := false
	readMountInfo = func(procPath string) ([]byte, error) {
		if swapped {
			return oldReadMountInfo(procPath)
		}
		swapped = true
		if err := unix.Mount(filepath.Join(root, "mounted"), filepath.Join(root, "dev"), "", unix.MS_BIND, ""); err != nil {
			return nil, err
		}
		if err := unix.Mount(mountedPath, imagePath, "", unix.MS_BIND, ""); err != nil {
			return nil, err
		}
		data, readErr := oldReadMountInfo(procPath)
		for _, line := range strings.Split(string(data), "\n") {
			if strings.Contains(line, root) {
				t.Logf("mountinfo during parent swap: %s", line)
			}
		}
		if err := unix.Unmount(imagePath, unix.MNT_DETACH); err != nil {
			return nil, err
		}
		if err := unix.Unmount(filepath.Join(root, "dev"), unix.MNT_DETACH); err != nil {
			return nil, err
		}
		return data, readErr
	}
	t.Cleanup(func() { readMountInfo = oldReadMountInfo })
	spec := &specs.Spec{Linux: &specs.Linux{Devices: []specs.LinuxDevice{{
		Path: "/dev/nvidia1", Type: "c", Major: 1, Minor: 0,
	}}}}
	authorized, err := scanPreparedDevices(spec, &config.Config{NVProxy: true}, root, "/proc", nil)
	if !swapped {
		t.Fatal("parent swap mountinfo barrier did not run")
	}
	if len(authorized) != 0 {
		t.Errorf("discovery authorized image-only devices %+v", authorized)
	}
	if err != nil {
		t.Logf("discovery rejected the parent swap: %v", err)
	}
	swapped = false
	err = mountPreparedDevice("/dev/nvidia1", root, privateRoot, "/proc", 1, 3)
	if err == nil {
		t.Error("mountPreparedDevice() accepted the unmounted image inode")
	} else {
		t.Logf("final binding rejected the parent swap: %v", err)
	}
	if _, statErr := os.Lstat(filepath.Join(privateRoot, "dev/nvidia1")); !errors.Is(statErr, os.ErrNotExist) {
		t.Errorf("private image backing exists, Lstat err = %v, want ENOENT", statErr)
	}
}

// TestDiscoverPreparedDevicesRejectsRestoredLeaf checks that restoring a leaf
// after a symlink substitution cannot validate the image-only device.
func TestDiscoverPreparedDevicesRejectsRestoredLeaf(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("mount test requires root")
	}
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
		runtime.UnlockOSThread()
		t.Skipf("cannot create a mount namespace: %v", err)
	}
	if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
		t.Skipf("cannot make the mount namespace private: %v", err)
	}
	root := t.TempDir()
	target := filepath.Join(root, "dev/nvidia1")
	aside := filepath.Join(root, "dev/original")
	makeCharDeviceAt(t, target, 1, 3)
	if err := unix.Mount(filepath.Join(root, "dev"), filepath.Join(root, "dev"), "", unix.MS_BIND, ""); err != nil {
		t.Skipf("cannot bind the containing directory: %v", err)
	}
	replaced := false
	restored := false
	t.Cleanup(func() {
		if replaced && !restored {
			if err := os.Remove(target); err != nil {
				t.Errorf("removing substituted leaf failed: %v", err)
			}
			if err := os.Rename(aside, target); err != nil {
				t.Errorf("restoring original leaf failed: %v", err)
			}
		}
		unmountLayers(t, filepath.Join(root, "dev"))
	})
	oldStatx := statx
	statx = func(dirFD int, path string, flags int, mask int, st *unix.Statx_t) error {
		if !replaced && path == filepath.Base(target) && flags&unix.AT_SYMLINK_NOFOLLOW != 0 {
			if err := oldStatx(dirFD, path, flags, mask, st); err != nil {
				return err
			}
			if err := os.Rename(target, aside); err != nil {
				return err
			}
			if err := os.Symlink(".", target); err != nil {
				return err
			}
			replaced = true
			return nil
		}
		if replaced && !restored && ((path == filepath.Base(target) && flags&unix.AT_SYMLINK_NOFOLLOW != 0) || flags&unix.AT_EMPTY_PATH != 0) {
			if err := os.Remove(target); err != nil {
				return err
			}
			if err := os.Rename(aside, target); err != nil {
				return err
			}
			restored = true
		}
		return oldStatx(dirFD, path, flags, mask, st)
	}
	t.Cleanup(func() { statx = oldStatx })
	spec := &specs.Spec{Linux: &specs.Linux{Devices: []specs.LinuxDevice{{
		Path: "/dev/nvidia1", Type: "c", Major: 1, Minor: 3,
	}}}}
	authorized, err := scanPreparedDevices(spec, &config.Config{NVProxy: true}, root, "/proc", nil)
	if !replaced || !restored {
		t.Fatalf("rename-aside/symlink/restore probe ran with replaced=%t restored=%t", replaced, restored)
	}
	if len(authorized) != 0 {
		t.Errorf("discovery authorized image-only devices %+v", authorized)
	}
	if err != nil {
		t.Logf("discovery rejected the restored leaf: %v", err)
	}
}

// TestDiscoverPreparedDevicesRejectsDirectorySwapIdentity checks that a later
// mount-table snapshot cannot attribute a mount to an unmounted image minor.
func TestDiscoverPreparedDevicesRejectsDirectorySwapIdentity(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("mount test requires root")
	}
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
		runtime.UnlockOSThread()
		t.Skipf("cannot create a mount namespace: %v", err)
	}
	if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
		t.Skipf("cannot make the mount namespace private: %v", err)
	}
	root := t.TempDir()
	target := filepath.Join(root, "dev/nvidia1")
	makeCharDeviceAt(t, target, 1, 3)
	replacement := filepath.Join(root, "replacement/nvidia1")
	makeCharDeviceAt(t, replacement, 1, 5)
	if err := unix.Mount(replacement, replacement, "", unix.MS_BIND, ""); err != nil {
		t.Skipf("cannot bind the replacement device: %v", err)
	}
	t.Cleanup(func() {
		unmountLayers(t, target)
		unmountLayers(t, replacement)
	})
	swapped := false
	oldStatx := statx
	statx = func(dirFD int, path string, flags int, mask int, st *unix.Statx_t) error {
		if swapped || path != filepath.Base(target) {
			return oldStatx(dirFD, path, flags, mask, st)
		}
		if err := oldStatx(dirFD, path, flags, mask, st); err != nil {
			return err
		}
		swapped = true
		st.Mask = 0
		st.Attributes = 0
		return unix.Mount(replacement, target, "", unix.MS_BIND, "")
	}
	t.Cleanup(func() { statx = oldStatx })
	spec := &specs.Spec{Linux: &specs.Linux{Devices: []specs.LinuxDevice{{
		Path: "/dev/nvidia1", Type: "c", Major: 1, Minor: 3,
	}}}}
	authorized, err := scanPreparedDevices(spec, &config.Config{NVProxy: true}, root, "/proc", nil)
	if !swapped {
		t.Fatal("directory swap did not run")
	}
	if err == nil {
		t.Error("discoverPreparedDevices() succeeded after identity replacement, want failure")
	} else {
		t.Logf("discoverPreparedDevices() rejected identity replacement: %v", err)
	}
	if len(authorized) != 0 {
		t.Errorf("failed discovery authorized devices %+v", authorized)
	}
}

// TestDiscoverPreparedDevicesRejectsFinalReplacementOutside checks that a
// final-component replacement cannot authorize an outside device when mount
// IDs are unavailable.
func TestDiscoverPreparedDevicesRejectsFinalReplacementOutside(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("mount test requires root")
	}
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
		runtime.UnlockOSThread()
		t.Skipf("cannot create a mount namespace: %v", err)
	}
	if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
		t.Skipf("cannot make the mount namespace private: %v", err)
	}
	root := t.TempDir()
	target := filepath.Join(root, "dev/nvidia1")
	makeCharDeviceAt(t, target, 1, 3)
	outside := t.TempDir()
	outsideTarget := filepath.Join(outside, "nvidia1")
	makeCharDeviceAt(t, outsideTarget, 1, 5)
	if err := unix.Mount(outsideTarget, outsideTarget, "", unix.MS_BIND, ""); err != nil {
		t.Skipf("cannot bind the outside device: %v", err)
	}
	t.Cleanup(func() {
		unmountLayers(t, target)
		unmountLayers(t, outsideTarget)
	})
	replaced := false
	oldStatx := statx
	statx = func(dirFD int, path string, flags int, mask int, st *unix.Statx_t) error {
		if replaced || path != filepath.Base(target) {
			return oldStatx(dirFD, path, flags, mask, st)
		}
		if err := oldStatx(dirFD, path, flags, mask, st); err != nil {
			return err
		}
		replaced = true
		st.Mask = 0
		st.Attributes = 0
		if err := os.Remove(target); err != nil {
			return err
		}
		return os.Symlink(outsideTarget, target)
	}
	t.Cleanup(func() { statx = oldStatx })
	spec := &specs.Spec{Linux: &specs.Linux{Devices: []specs.LinuxDevice{{
		Path: "/dev/nvidia1", Type: "c", Major: 1, Minor: 3,
	}}}}
	authorized, err := scanPreparedDevices(spec, &config.Config{NVProxy: true}, root, "/proc", nil)
	if !replaced {
		t.Fatal("outside replacement did not run")
	}
	if err == nil {
		t.Error("discoverPreparedDevices() succeeded after outside replacement, want failure")
	} else {
		t.Logf("discoverPreparedDevices() rejected outside replacement: %v", err)
	}
	for _, dev := range authorized {
		if dev.Major == 1 && dev.Minor == 5 {
			t.Errorf("failed discovery authorized outside device %+v", dev)
		}
	}
}

// TestStatPreparedDeviceParentSymlinkWithoutMountID checks that mountinfo
// fallback accepts a valid parent symlink while preserving metadata.
func TestStatPreparedDeviceParentSymlinkWithoutMountID(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("mount test requires root")
	}
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
		runtime.UnlockOSThread()
		t.Skipf("cannot create a mount namespace: %v", err)
	}
	if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
		t.Skipf("cannot make the mount namespace private: %v", err)
	}
	root := t.TempDir()
	target := filepath.Join(root, "devices/nvidia1")
	makeCharDeviceAt(t, target, 1, 5)
	if err := unix.Mount(target, target, "", unix.MS_BIND, ""); err != nil {
		t.Skipf("cannot bind the prepared device: %v", err)
	}
	t.Cleanup(func() { unmountLayers(t, target) })
	if err := os.Symlink("devices", filepath.Join(root, "dev")); err != nil {
		t.Fatalf("Symlink(dev) failed: %v", err)
	}
	oldStatx := statx
	statx = func(dirFD int, path string, flags int, mask int, st *unix.Statx_t) error {
		if err := oldStatx(dirFD, path, flags, mask, st); err != nil {
			return err
		}
		st.Mask = 0
		st.Attributes = 0
		return nil
	}
	t.Cleanup(func() { statx = oldStatx })
	metadata, err := statPreparedDevice(root, "/proc", "/dev/nvidia1")
	if err != nil {
		t.Fatalf("statPreparedDevice() failed: %v", err)
	}
	if !metadata.mounted || metadata.mode&unix.S_IFMT != unix.S_IFCHR || metadata.major != 1 || metadata.minor != 5 {
		t.Errorf("statPreparedDevice() = %+v, want mounted character device 1:5", metadata)
	}
}

// TestDiscoverPreparedDevicesAbsoluteSymlinkStatxEINVAL checks that mountinfo
// fallback resolves an absolute target beneath the prepared root.
func TestDiscoverPreparedDevicesAbsoluteSymlinkStatxEINVAL(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("mount test requires root")
	}
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
		runtime.UnlockOSThread()
		t.Skipf("cannot create a mount namespace: %v", err)
	}
	if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
		t.Skipf("cannot make the mount namespace private: %v", err)
	}
	hostDev := t.TempDir()
	mountFakeDevDirectory(t, hostDev)
	const targetName = "gvisor-statx-einval-probe"
	hostTarget := filepath.Join("/dev", targetName)
	makeCharDeviceAt(t, hostTarget, 195, 7)
	if err := unix.Mount(hostTarget, hostTarget, "", unix.MS_BIND, ""); err != nil {
		t.Skipf("cannot bind the host device: %v", err)
	}
	t.Cleanup(func() { unmountLayers(t, hostTarget) })
	root := t.TempDir()
	preparedTarget := filepath.Join(root, "dev", targetName)
	makeCharDeviceAt(t, preparedTarget, 195, 9)
	if err := unix.Mount(preparedTarget, preparedTarget, "", unix.MS_BIND, ""); err != nil {
		t.Skipf("cannot bind the prepared device: %v", err)
	}
	t.Cleanup(func() { unmountLayers(t, preparedTarget) })
	if err := os.Symlink(filepath.Join("/dev", targetName), filepath.Join(root, "dev/nvidia1")); err != nil {
		t.Fatalf("Symlink(nvidia1) failed: %v", err)
	}
	oldStatx := statx
	statx = func(int, string, int, int, *unix.Statx_t) error {
		return unix.EINVAL
	}
	t.Cleanup(func() { statx = oldStatx })
	metadata, err := statPreparedDevice(root, "/proc", "/dev/nvidia1")
	if err != nil {
		t.Fatalf("statPreparedDevice() failed: %v", err)
	}
	if !metadata.mounted || metadata.mode&unix.S_IFMT != unix.S_IFCHR || metadata.major != 195 || metadata.minor != 9 {
		t.Errorf("statPreparedDevice() = %+v, want prepared character device 195:9", metadata)
	}
	spec := &specs.Spec{Linux: &specs.Linux{Devices: []specs.LinuxDevice{{
		Path: "/dev/nvidia1", Type: "c", Major: 195, Minor: 0,
	}}}}
	got, err := scanPreparedDevices(spec, &config.Config{NVProxy: true}, root, "/proc", nil)
	if err != nil {
		t.Fatalf("discoverPreparedDevices() failed: %v", err)
	}
	want := []PreparedDevice{{Path: "/dev/nvidia1", Major: 195, Minor: 9}}
	if !slices.Equal(got, want) {
		t.Errorf("discoverPreparedDevices() = %+v, want %+v", got, want)
	}
}

// TestDiscoverPreparedDevicesRelativeFinalSymlink checks that a relative final
// target resolves against the actual parent reached through parent symlinks.
func TestDiscoverPreparedDevicesRelativeFinalSymlink(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("mount test requires root")
	}
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
		runtime.UnlockOSThread()
		t.Skipf("cannot create a mount namespace: %v", err)
	}
	if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
		t.Skipf("cannot make the mount namespace private: %v", err)
	}
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "tree/leaf"), 0755); err != nil {
		t.Fatalf("MkdirAll(tree/leaf) failed: %v", err)
	}
	if err := os.Symlink("tree/leaf", filepath.Join(root, "dev")); err != nil {
		t.Fatalf("Symlink(dev) failed: %v", err)
	}
	if err := os.Symlink("../actual", filepath.Join(root, "tree/leaf/nvidia1")); err != nil {
		t.Fatalf("Symlink(nvidia1) failed: %v", err)
	}
	actual := filepath.Join(root, "tree/actual")
	makeCharDeviceAt(t, actual, 195, 9)
	if err := unix.Mount(actual, actual, "", unix.MS_BIND, ""); err != nil {
		t.Skipf("cannot bind the prepared device: %v", err)
	}
	t.Cleanup(func() { unmountLayers(t, actual) })
	metadata, err := statPreparedDevice(root, "/proc", "/dev/nvidia1")
	if err != nil {
		t.Fatalf("statPreparedDevice() failed: %v", err)
	}
	if !metadata.mounted || metadata.mode&unix.S_IFMT != unix.S_IFCHR || metadata.major != 195 || metadata.minor != 9 {
		t.Errorf("statPreparedDevice() = %+v, want mounted character device 195:9", metadata)
	}
	spec := &specs.Spec{Linux: &specs.Linux{Devices: []specs.LinuxDevice{{
		Path: "/dev/nvidia1", Type: "c", Major: 195, Minor: 0,
	}}}}
	got, err := scanPreparedDevices(spec, &config.Config{NVProxy: true}, root, "/proc", nil)
	if err != nil {
		t.Fatalf("discoverPreparedDevices() failed: %v", err)
	}
	want := []PreparedDevice{{Path: "/dev/nvidia1", Major: 195, Minor: 9}}
	if !slices.Equal(got, want) {
		t.Errorf("discoverPreparedDevices() = %+v, want %+v", got, want)
	}

	orderedRoot := t.TempDir()
	if err := os.MkdirAll(filepath.Join(orderedRoot, "dev"), 0755); err != nil {
		t.Fatalf("MkdirAll(dev) failed: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(orderedRoot, "tree/leaf"), 0755); err != nil {
		t.Fatalf("MkdirAll(tree/leaf) failed: %v", err)
	}
	if err := os.Symlink("../tree/leaf", filepath.Join(orderedRoot, "dev/jump")); err != nil {
		t.Fatalf("Symlink(dev/jump) failed: %v", err)
	}
	if err := os.Symlink("jump/../actual", filepath.Join(orderedRoot, "dev/nvidia1")); err != nil {
		t.Fatalf("Symlink(dev/nvidia1) failed: %v", err)
	}
	decoy := filepath.Join(orderedRoot, "dev/actual")
	makeCharDeviceAt(t, decoy, 195, 7)
	orderedActual := filepath.Join(orderedRoot, "tree/actual")
	makeCharDeviceAt(t, orderedActual, 195, 9)
	for _, path := range []string{decoy, orderedActual} {
		if err := unix.Mount(path, path, "", unix.MS_BIND, ""); err != nil {
			t.Skipf("cannot bind %q: %v", path, err)
		}
	}
	t.Cleanup(func() {
		unmountLayers(t, decoy)
		unmountLayers(t, orderedActual)
	})
	fd, err := openBeneath(orderedRoot, "/dev/nvidia1", unix.O_PATH|unix.O_CLOEXEC)
	if err != nil {
		t.Fatalf("openBeneath() failed: %v", err)
	}
	var openedStat unix.Stat_t
	if err := unix.Fstat(fd, &openedStat); err != nil {
		_ = unix.Close(fd)
		t.Fatalf("Fstat(openBeneath()) failed: %v", err)
	}
	if err := unix.Close(fd); err != nil {
		t.Fatalf("closing openBeneath FD failed: %v", err)
	}
	metadata, err = statPreparedDevice(orderedRoot, "/proc", "/dev/nvidia1")
	if err != nil {
		t.Fatalf("statPreparedDevice() with kernel-order dot-dot failed: %v", err)
	}
	if !metadata.mounted || metadata.major != int64(unix.Major(openedStat.Rdev)) || metadata.minor != int64(unix.Minor(openedStat.Rdev)) {
		t.Errorf("statPreparedDevice() = %+v, Fstat(openBeneath()) = %d:%d", metadata, unix.Major(openedStat.Rdev), unix.Minor(openedStat.Rdev))
	}
	got, err = scanPreparedDevices(spec, &config.Config{NVProxy: true}, orderedRoot, "/proc", nil)
	if err != nil {
		t.Fatalf("discoverPreparedDevices() with kernel-order dot-dot failed: %v", err)
	}
	if !slices.Equal(got, want) {
		t.Errorf("discoverPreparedDevices() = %+v, want %+v", got, want)
	}
}

// TestMakePreparedDeviceMountIndependentKernelOrder checks that validation and
// independent mounting use the same kernel-resolved destination.
func TestMakePreparedDeviceMountIndependentKernelOrder(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("mount test requires root")
	}
	runtime.LockOSThread()
	subtestTID := unix.Gettid()
	originalNamespaceFD := -1
	if subtestTID == unix.Getpid() {
		fd, err := unix.Open("/proc/thread-self/ns/mnt", unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Fatalf("opening the main thread mount namespace failed: %v", err)
		}
		originalNamespaceFD = fd
	}
	if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
		if originalNamespaceFD >= 0 {
			_ = unix.Close(originalNamespaceFD)
		}
		runtime.UnlockOSThread()
		t.Skipf("cannot create a mount namespace: %v", err)
	}
	if originalNamespaceFD >= 0 {
		t.Cleanup(func() {
			if err := unix.Setns(originalNamespaceFD, unix.CLONE_NEWNS); err != nil {
				t.Errorf("restoring the main thread mount namespace failed: %v", err)
			}
			if err := unix.Close(originalNamespaceFD); err != nil {
				t.Errorf("closing the main thread mount namespace FD failed: %v", err)
			}
		})
	}
	if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
		t.Skipf("cannot make the mount namespace private: %v", err)
	}
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "dev"), 0755); err != nil {
		t.Fatalf("MkdirAll(dev) failed: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(root, "tree/leaf"), 0755); err != nil {
		t.Fatalf("MkdirAll(tree/leaf) failed: %v", err)
	}
	if err := os.Symlink("../tree/leaf", filepath.Join(root, "dev/jump")); err != nil {
		t.Fatalf("Symlink(dev/jump) failed: %v", err)
	}
	if err := os.Symlink("jump/../actual", filepath.Join(root, "dev/nvidia1")); err != nil {
		t.Fatalf("Symlink(dev/nvidia1) failed: %v", err)
	}
	decoy := filepath.Join(root, "dev/actual")
	makeCharDeviceAt(t, decoy, 195, 7)
	validated := filepath.Join(root, "tree/actual")
	makeCharDeviceAt(t, validated, 195, 9)
	t.Cleanup(func() {
		unmountLayers(t, decoy)
		unmountLayers(t, validated)
	})
	srcFD, err := openBeneath(root, "/dev/nvidia1", unix.O_PATH|unix.O_CLOEXEC)
	if err != nil {
		t.Fatalf("openBeneath() failed: %v", err)
	}
	if err := makePreparedDeviceMountIndependent(srcFD, "/dev/nvidia1", root, "/proc"); err != nil {
		t.Fatalf("makePreparedDeviceMountIndependent() failed: %v", err)
	}
	if err := unix.Close(srcFD); err != nil {
		t.Fatalf("closing prepared source FD failed: %v", err)
	}
	mounted, err := preparedMountPointExists("/proc", validated)
	if err != nil {
		t.Fatalf("checking validated device mount failed: %v", err)
	}
	if !mounted {
		t.Error("validated device did not receive its independent mount")
	}
	decoyMounted, err := preparedMountPointExists("/proc", decoy)
	if err != nil {
		t.Fatalf("checking decoy mount failed: %v", err)
	}
	if decoyMounted {
		t.Error("independent mount covered another OCI entry")
	}
	treeFD, err := unix.Open(filepath.Join(root, "tree"), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("opening validated device parent failed: %v", err)
	}
	checkDevGoferDevice(t, treeFD, "actual", 195, 9)
	if err := unix.Close(treeFD); err != nil {
		t.Fatalf("closing validated device parent failed: %v", err)
	}
	t.Logf("KERNEL ORDER INDEPENDENT MOUNT validated=%q decoyMounted=%t", validated, decoyMounted)
}

// TestFailedSubcontainerDoesNotRetainOutsidePermission checks that discovery
// cannot authorize an outside device before confined mounting rejects its path.
func TestFailedSubcontainerDoesNotRetainOutsidePermission(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("mount test requires root")
	}
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
		runtime.UnlockOSThread()
		t.Skipf("cannot create a mount namespace: %v", err)
	}
	if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
		t.Skipf("cannot make the mount namespace private: %v", err)
	}
	hostDev := t.TempDir()
	makeCharDeviceAt(t, filepath.Join(hostDev, "dri/renderD128"), 226, 128)
	mountFakeDevDirectory(t, hostDev)
	devChar := writeSysfsDevChar(t, "226:128", "renderD128", "nvidia")
	sysfs := filepath.Dir(filepath.Dir(devChar))
	if err := unix.Mount(sysfs, "/sys", "", unix.MS_BIND, ""); err != nil {
		t.Skipf("cannot bind the fake sysfs directory: %v", err)
	}
	t.Cleanup(func() {
		if err := unix.Unmount("/sys", unix.MNT_DETACH); err != nil {
			t.Errorf("unmounting the fake sysfs directory failed: %v", err)
		}
	})
	root := t.TempDir()
	outside := t.TempDir()
	bundle := t.TempDir()
	selected := filepath.Join(root, "dev/nvidia1")
	makeCharDeviceAt(t, selected, 195, 0)
	if err := unix.Mount(selected, selected, "", unix.MS_BIND, ""); err != nil {
		t.Skipf("self-binding selected device failed: %v", err)
	}
	outsideDevice := filepath.Join(outside, "nvidia1")
	makeCharDeviceAt(t, outsideDevice, 195, 1)
	if err := unix.Mount(outsideDevice, outsideDevice, "", unix.MS_BIND, ""); err != nil {
		t.Skipf("self-binding outside device failed: %v", err)
	}
	devRoot := DevGoferRoot{FD: -1}
	t.Cleanup(func() {
		if err := cleanupDevGoferRoot(&devRoot); err != nil {
			t.Errorf("cleaning up dev gofer root failed: %v", err)
		}
		unmountLayers(t, root)
		unmountLayers(t, selected)
		unmountLayers(t, filepath.Join(root, "dev/dri/renderD128"))
		unmountLayers(t, filepath.Join(root, "original/nvidia1"))
		unmountLayers(t, outsideDevice)
	})

	hookDone := filepath.Join(bundle, "hook-done")
	spec := &specs.Spec{
		Root:    &specs.Root{Path: root},
		Process: &specs.Process{Env: []string{"NVIDIA_DRIVER_CAPABILITIES=all"}},
		Hooks: &specs.Hooks{CreateContainer: []specs.Hook{{
			Path: "/bin/sh",
			Args: []string{"sh", "-c", `: > "$1"`, "sh", hookDone},
		}}},
		Linux: &specs.Linux{Devices: []specs.LinuxDevice{
			{Path: "/dev/nvidia1", Type: "c", Major: 195, Minor: 0},
			{Path: "/dev/dri/renderD128", Type: "c", Major: 226, Minor: 128},
		}},
	}
	swapped := false
	oldStatx := statx
	statx = func(dirFD int, path string, flags int, mask int, st *unix.Statx_t) error {
		if swapped || (path != selected && path != filepath.Base(selected)) {
			return oldStatx(dirFD, path, flags, mask, st)
		}
		if _, err := os.Stat(hookDone); err != nil {
			return oldStatx(dirFD, path, flags, mask, st)
		}
		swapped = true
		if err := os.Rename(filepath.Join(root, "dev"), filepath.Join(root, "original")); err != nil {
			return fmt.Errorf("hiding original directory: %w", err)
		}
		if err := os.Symlink(outside, filepath.Join(root, "dev")); err != nil {
			return fmt.Errorf("linking outside directory: %w", err)
		}
		return oldStatx(dirFD, path, flags, mask, st)
	}
	t.Cleanup(func() { statx = oldStatx })
	conf := &config.Config{NVProxy: true, NVProxyAllowedDriverCapabilities: "display", TestOnlyAllowRunAsCurrentUserWithoutChroot: true}
	rootfsConf := specutils.GoferMountConf{Lower: specutils.Lisafs, Upper: specutils.NoOverlay}
	var authorized []PreparedDevice
	syncPrepared := func(report PreparedDeviceReport) error {
		authorized = append(authorized, report.Devices...)
		return nil
	}
	err := SetupRootFS(spec, conf, []specutils.GoferMountConf{rootfsConf}, 0, &devRoot, nil, nil, syncPrepared, "test", bundle)
	if !swapped {
		t.Fatal("outside directory swap did not run")
	}
	if err == nil {
		t.Error("SetupRootFS() succeeded with an escaping prepared path, want confined lookup failure")
	} else {
		t.Logf("confined lookup rejected the outside device: %v", err)
	}
	for _, dev := range authorized {
		if dev.Major == 195 && dev.Minor == 1 {
			t.Errorf("failed setup authorized outside device %+v", dev)
		}
	}
}

// TestPreparedMountPointExistsResolvesRootSymlink checks statx and mountinfo
// against the kernel's resolved mountpoint when the prepared root path is a symlink.
func TestPreparedMountPointExistsResolvesRootSymlink(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("mount test requires root")
	}
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
		runtime.UnlockOSThread()
		t.Skipf("cannot create a mount namespace: %v", err)
	}
	if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
		t.Skipf("cannot make the mount namespace private: %v", err)
	}
	root := t.TempDir()
	rootLink := filepath.Join(t.TempDir(), "root-link")
	if err := os.Symlink(root, rootLink); err != nil {
		t.Fatalf("Symlink(root) failed: %v", err)
	}
	path := filepath.Join(rootLink, "dev/nvidia1")
	makeCharDeviceAt(t, path, 195, 1)
	if err := unix.Mount(path, path, "", unix.MS_BIND, ""); err != nil {
		t.Skipf("cannot bind the prepared device: %v", err)
	}
	t.Cleanup(func() {
		unmountLayers(t, filepath.Join(root, "dev/nvidia1"))
	})
	for _, check := range []struct {
		name   string
		exists func(string, string) (bool, error)
	}{
		{name: "statx", exists: preparedMountPointExists},
		{name: "mountinfo", exists: mountInfoMountPointExists},
	} {
		mounted, err := check.exists("/proc", path)
		if err != nil {
			t.Fatalf("%s mountpoint check failed: %v", check.name, err)
		}
		if !mounted {
			t.Errorf("%s mountpoint check = false through a root symlink, want true", check.name)
		}
	}
}

// TestMountInfoMountPointExistsWithoutFileHandles checks mountpoint detection
// on a filesystem that cannot provide file handles.
func TestMountInfoMountPointExistsWithoutFileHandles(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("mount test requires root")
	}
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
		runtime.UnlockOSThread()
		t.Skipf("cannot create a mount namespace: %v", err)
	}
	if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
		t.Skipf("cannot make the mount namespace private: %v", err)
	}
	ramfsRoot := filepath.Join(t.TempDir(), "ramfs")
	if err := os.Mkdir(ramfsRoot, 0755); err != nil {
		t.Fatalf("Mkdir(ramfs) failed: %v", err)
	}
	if err := unix.Mount("ramfs", ramfsRoot, "ramfs", 0, ""); err != nil {
		t.Skipf("cannot mount ramfs: %v", err)
	}
	t.Cleanup(func() {
		if err := unix.Unmount(ramfsRoot, unix.MNT_DETACH); err != nil {
			t.Errorf("unmounting ramfs failed: %v", err)
		}
	})
	path := filepath.Join(ramfsRoot, "dev/nvidia1")
	makeCharDeviceAt(t, path, 1, 3)
	if err := unix.Mount(path, path, "", unix.MS_BIND, ""); err != nil {
		t.Skipf("cannot bind the prepared device: %v", err)
	}
	t.Cleanup(func() {
		unmountLayers(t, path)
	})
	mounted, err := mountInfoMountPointExists("/proc", path)
	if err != nil {
		t.Fatalf("mountInfoMountPointExists() failed: %v", err)
	}
	if !mounted {
		t.Error("mountInfoMountPointExists() = false on ramfs, want true")
	}
}

// TestMountPointExistsWithoutStatxMountID checks the mountinfo fallback on a
// kernel that does not return a mount ID through statx.
func TestMountPointExistsWithoutStatxMountID(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("mount test requires root")
	}
	for _, mode := range []string{"error", "missing result"} {
		t.Run(mode, func(t *testing.T) {
			runtime.LockOSThread()
			if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
				runtime.UnlockOSThread()
				t.Skipf("cannot create a mount namespace: %v", err)
			}
			if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
				t.Skipf("cannot make the mount namespace private: %v", err)
			}
			oldStatx := statx
			if mode == "error" {
				statx = func(int, string, int, int, *unix.Statx_t) error {
					return unix.EINVAL
				}
			} else {
				statx = func(int, string, int, int, *unix.Statx_t) error {
					return nil
				}
			}
			t.Cleanup(func() { statx = oldStatx })
			ramfsRoot := filepath.Join(t.TempDir(), "ramfs")
			if err := os.Mkdir(ramfsRoot, 0755); err != nil {
				t.Fatalf("Mkdir(ramfs) failed: %v", err)
			}
			if err := unix.Mount("ramfs", ramfsRoot, "ramfs", 0, ""); err != nil {
				t.Skipf("cannot mount ramfs: %v", err)
			}
			t.Cleanup(func() {
				if err := unix.Unmount(ramfsRoot, unix.MNT_DETACH); err != nil {
					t.Errorf("unmounting ramfs failed: %v", err)
				}
			})
			path := filepath.Join(ramfsRoot, "dev/nvidia1")
			makeCharDeviceAt(t, path, 1, 3)
			if err := unix.Mount(path, path, "", unix.MS_BIND, ""); err != nil {
				t.Skipf("cannot bind the prepared device: %v", err)
			}
			t.Cleanup(func() {
				unmountLayers(t, path)
			})
			for _, check := range []struct {
				name   string
				exists func(string, string) (bool, error)
			}{
				{name: "statx", exists: preparedMountPointExists},
				{name: "mountinfo", exists: mountInfoMountPointExists},
			} {
				mounted, err := check.exists("/proc", path)
				if err != nil {
					t.Fatalf("%s mountpoint check failed: %v", check.name, err)
				}
				if !mounted {
					t.Errorf("%s mountpoint check = false without statx mount IDs, want true", check.name)
				}
			}
		})
	}
}

// TestVisibleMountInfoAcceptsVisibleReplacement checks that an ancestor
// overmount hides only the older device, not its visible replacement.
func TestVisibleMountInfoAcceptsVisibleReplacement(t *testing.T) {
	procDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(procDir, "thread-self"), 0755); err != nil {
		t.Fatalf("MkdirAll(thread-self) failed: %v", err)
	}
	const mountInfo = `10 0 0:42 / / rw - tmpfs none rw
20 10 0:42 /old /prepared/dev/nvidia1 rw - tmpfs none rw
30 10 0:42 /new /prepared/dev rw - tmpfs none rw
40 30 0:42 /node /prepared/dev/nvidia1 rw - tmpfs none rw
`
	if err := os.WriteFile(filepath.Join(procDir, "thread-self", "mountinfo"), []byte(mountInfo), 0644); err != nil {
		t.Fatalf("WriteFile(mountinfo) failed: %v", err)
	}
	mountPoint, mountID, err := visibleMountInfo(procDir, "/prepared/dev/nvidia1", "0:42")
	if err != nil {
		t.Fatalf("visibleMountInfo() failed: %v", err)
	}
	if mountPoint != "/prepared/dev/nvidia1" || mountID != 40 {
		t.Errorf("visibleMountInfo() = %q, %d, want visible mount ID 40", mountPoint, mountID)
	}
}

// visibleMountInfoFromRecords resolves path using a synthetic mountinfo table.
func visibleMountInfoFromRecords(t *testing.T, mountInfo, path string) (string, int, error) {
	t.Helper()
	procDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(procDir, "thread-self"), 0755); err != nil {
		t.Fatalf("MkdirAll(thread-self) failed: %v", err)
	}
	if err := os.WriteFile(filepath.Join(procDir, "thread-self", "mountinfo"), []byte(mountInfo), 0644); err != nil {
		t.Fatalf("WriteFile(mountinfo) failed: %v", err)
	}
	return visibleMountInfo(procDir, path, "0:42")
}

// TestVisibleMountInfoRejectsAncestorPathOvermount checks that a later mount on
// the candidate's parent directory hides the candidate device mount.
func TestVisibleMountInfoRejectsAncestorPathOvermount(t *testing.T) {
	const mountInfo = `10 0 0:42 / / rw - tmpfs none rw
20 10 0:42 / /prepared rw - tmpfs none rw
30 20 0:42 /node /prepared/dev/nvidia1 rw - tmpfs none rw
40 20 0:42 /cover /prepared/dev rw - tmpfs none rw
`
	mountPoint, mountID, err := visibleMountInfoFromRecords(t, mountInfo, "/prepared/dev/nvidia1")
	if err != nil {
		t.Fatalf("visibleMountInfo() failed: %v", err)
	}
	if mountPoint != "" || mountID != -1 {
		t.Errorf("visibleMountInfo() = %q, %d, want no visible mount", mountPoint, mountID)
	}
}

// TestVisibleMountInfoRejectsAmbiguousStack checks that two visible mounts at
// one pathname fail closed without using mountinfo order.
func TestVisibleMountInfoRejectsAmbiguousStack(t *testing.T) {
	const mountInfo = `10 0 0:42 / / rw - tmpfs none rw
20 10 0:42 / /prepared rw - tmpfs none rw
30 20 0:42 /first /prepared/dev/nvidia1 rw - tmpfs none rw
40 20 0:42 /second /prepared/dev/nvidia1 rw - tmpfs none rw
`
	_, _, err := visibleMountInfoFromRecords(t, mountInfo, "/prepared/dev/nvidia1")
	if err == nil || !strings.Contains(err.Error(), "ambiguous mount stack") {
		t.Errorf("visibleMountInfo() error = %v, want ambiguous mount stack", err)
	}
}

// TestVisibleMountInfoAcceptsFiveRecordReplacement checks that a replacement
// device mount below a parent-directory mount is the only visible mount.
func TestVisibleMountInfoAcceptsFiveRecordReplacement(t *testing.T) {
	const mountInfo = `10 0 0:42 / / rw - tmpfs none rw
20 10 0:42 / /prepared rw - tmpfs none rw
30 20 0:42 /old /prepared/dev/nvidia1 rw - tmpfs none rw
40 20 0:42 /cover /prepared/dev rw - tmpfs none rw
50 40 0:42 /new /prepared/dev/nvidia1 rw - tmpfs none rw
`
	mountPoint, mountID, err := visibleMountInfoFromRecords(t, mountInfo, "/prepared/dev/nvidia1")
	if err != nil {
		t.Fatalf("visibleMountInfo() failed: %v", err)
	}
	if mountPoint != "/prepared/dev/nvidia1" || mountID != 50 {
		t.Errorf("visibleMountInfo() = %q, %d, want only visible mount ID 50", mountPoint, mountID)
	}
	t.Logf("FIVE RECORD RESULT mountPoint=%q mountID=%d err=%v", mountPoint, mountID, err)
}

// TestVisibleMountInfoAcceptsHiddenIntermediateReplacement checks that a
// hidden directory mount does not veto the visible replacement below a newer
// ancestor mount, independent of mountinfo order.
func TestVisibleMountInfoAcceptsHiddenIntermediateReplacement(t *testing.T) {
	const mountInfo = `10 0 0:42 / / rw - tmpfs none rw
20 10 0:42 /old /prepared/dev/vfio rw - tmpfs none rw
30 10 0:42 /new /prepared/dev rw - tmpfs none rw
40 30 0:42 /node /prepared/dev/vfio/1 rw - tmpfs none rw
`
	const reversedMountInfo = `40 30 0:42 /node /prepared/dev/vfio/1 rw - tmpfs none rw
30 10 0:42 /new /prepared/dev rw - tmpfs none rw
20 10 0:42 /old /prepared/dev/vfio rw - tmpfs none rw
10 0 0:42 / / rw - tmpfs none rw
`
	for _, tc := range []struct {
		name      string
		mountInfo string
	}{
		{name: "forward", mountInfo: mountInfo},
		{name: "reversed", mountInfo: reversedMountInfo},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mountPoint, mountID, err := visibleMountInfoFromRecords(t, tc.mountInfo, "/prepared/dev/vfio/1")
			if err != nil {
				t.Fatalf("visibleMountInfo() failed: %v", err)
			}
			if mountPoint != "/prepared/dev/vfio/1" || mountID != 40 {
				t.Errorf("visibleMountInfo() = %q, %d, want visible mount ID 40", mountPoint, mountID)
			}
			t.Logf("HIDDEN INTERMEDIATE RESULT order=%s mountPoint=%q mountID=%d err=%v", tc.name, mountPoint, mountID, err)
		})
	}
}

// TestVisibleMountInfoPreservesMountinfoWhitespace checks that only ASCII
// spaces separate fields and encoded path whitespace retains its ABI meaning.
func TestVisibleMountInfoPreservesMountinfoWhitespace(t *testing.T) {
	for _, tc := range []struct {
		name       string
		rootField  string
		mountPoint string
		query      string
	}{
		{name: "NBSP mountpoint", rootField: "/", mountPoint: "/prepared\u00a0root/dev/nvidia1", query: "/prepared\u00a0root/dev/nvidia1"},
		{name: "NBSP root field", rootField: "/prepared\u00a0root", mountPoint: "/prepared/dev/nvidia1", query: "/prepared/dev/nvidia1"},
		{name: "escaped space", rootField: "/", mountPoint: `/prepared\040root/dev/nvidia1`, query: "/prepared root/dev/nvidia1"},
		{name: "escaped tab", rootField: "/", mountPoint: `/prepared\011root/dev/nvidia1`, query: "/prepared\troot/dev/nvidia1"},
		{name: "escaped newline", rootField: "/", mountPoint: `/prepared\012root/dev/nvidia1`, query: "/prepared\nroot/dev/nvidia1"},
		{name: "escaped backslash", rootField: "/", mountPoint: `/prepared\134root/dev/nvidia1`, query: "/prepared\\root/dev/nvidia1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mountInfo := fmt.Sprintf("10 0 0:42 / %s rw - tmpfs none rw\n20 10 0:42 %s %s rw - tmpfs none rw\n", tc.rootField, tc.rootField, tc.mountPoint)
			mountPoint, mountID, err := visibleMountInfoFromRecords(t, mountInfo, tc.query)
			if err != nil {
				t.Fatalf("visibleMountInfo() failed: %v", err)
			}
			if mountPoint != tc.query || mountID != 20 {
				t.Errorf("visibleMountInfo() = %q, %d, want %q, 20", mountPoint, mountID, tc.query)
			}
			t.Logf("MOUNTINFO WHITESPACE RESULT name=%q mountPoint=%q mountID=%d err=%v", tc.name, mountPoint, mountID, err)
		})
	}
}

// measureVisibleMountInfoAllocation returns lazy long-chain map allocations
// after constructing a cached table with one root and n sibling mounts.
func measureVisibleMountInfoAllocation(t *testing.T, n int) int {
	t.Helper()
	records := make([]mountInfoRecord, 0, n+1)
	byID := make(map[int]mountInfoRecord, n+1)
	paths := make([]string, 0, n)
	root := mountInfoRecord{id: 1, parentID: 0, mountPoint: "/", deviceNumber: "0:42"}
	records = append(records, root)
	byID[root.id] = root
	for i := range n {
		path := fmt.Sprintf("/dev/nvidia%d", i)
		record := mountInfoRecord{id: i + 2, parentID: root.id, mountPoint: path, deviceNumber: "0:42"}
		records = append(records, record)
		byID[record.id] = record
		paths = append(paths, path)
	}
	snapshot := &mountInfoSnapshot{byID: byID, records: records, valid: true}
	coveringRecords := 0
	for i, path := range paths {
		coveringRecords = len(snapshot.coveringMountPointIDs(path))
		if coveringRecords != 2 {
			t.Errorf("coveringMountPointIDs(%q) returned %d records, want root and candidate only", path, coveringRecords)
		}
		mountPoint, mountID, err := visibleMountInfoWithSnapshot("/proc", path, "0:42", snapshot)
		if err != nil {
			t.Fatalf("visibleMountInfoWithSnapshot(%q) failed: %v", path, err)
		}
		if mountPoint != path || mountID != i+2 {
			t.Errorf("visibleMountInfoWithSnapshot(%q) = %q, %d, want %q, %d", path, mountPoint, mountID, path, i+2)
		}
	}
	t.Logf("FINAL N=%d covering records per query=%d", n, coveringRecords)
	return snapshot.longChainAllocs
}

// TestVisibleMountInfoAllocationBaseline32 records the allocation baseline for
// 32 sibling mounts without weakening the scaling assertions.
func TestVisibleMountInfoAllocationBaseline32(t *testing.T) {
	allocated := measureVisibleMountInfoAllocation(t, 32)
	t.Logf("BASELINE N=32 long-chain allocations=%d", allocated)
}

// TestVisibleMountInfoAllocationScaling checks exact visibility and bounded
// allocation growth across 32, 1024 and 4096 sibling mounts.
func TestVisibleMountInfoAllocationScaling(t *testing.T) {
	for _, n := range []int{32, 1024, 4096} {
		t.Run(fmt.Sprintf("N=%d", n), func(t *testing.T) {
			allocated := measureVisibleMountInfoAllocation(t, n)
			t.Logf("FINAL N=%d long-chain allocations=%d", n, allocated)
			if allocated != 0 {
				t.Errorf("N=%d allocated %d long-chain maps, want none for sibling parent chains", n, allocated)
			}
		})
	}
}

// TestPreparedMountPointExistsRejectsHiddenMount checks synthetic records for
// a hidden device and its parent with a lower reused parent ID. No allocation
// order or numeric ID ordering is used by the fixture.
func TestPreparedMountPointExistsRejectsHiddenMount(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("character device creation requires root")
	}
	root := t.TempDir()
	path := filepath.Join(root, "dev/nvidia1")
	makeCharDeviceAt(t, path, 1, 3)
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil {
		t.Fatalf("stat(%q) failed: %v", path, err)
	}
	deviceNumber := fmt.Sprintf("%d:%d", unix.Major(st.Dev), unix.Minor(st.Dev))
	oldStatx := statx
	statx = func(int, string, int, int, *unix.Statx_t) error {
		return unix.EINVAL
	}
	t.Cleanup(func() { statx = oldStatx })
	procDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(procDir, "thread-self"), 0755); err != nil {
		t.Fatalf("MkdirAll(thread-self) failed: %v", err)
	}
	mountInfo := fmt.Sprintf("10 0 %s / / rw - ext4 /dev/root rw\n11 10 %s / %s rw - ext4 /dev/root rw\n12 10 %s / %s rw - ext4 /dev/root rw\n", deviceNumber, deviceNumber, filepath.Join(root, "dev"), deviceNumber, path)
	if err := os.WriteFile(filepath.Join(procDir, "thread-self", "mountinfo"), []byte(mountInfo), 0644); err != nil {
		t.Fatalf("WriteFile(mountinfo) failed: %v", err)
	}
	mounted, err := preparedMountPointExists(procDir, path)
	if err != nil {
		t.Fatalf("preparedMountPointExists() failed: %v", err)
	}
	if mounted {
		t.Error("preparedMountPointExists() = true for a hidden mount with a lower parent ID, want false")
	}
}

// TestPreparedMountPointExistsRejectsMovedHiddenMount checks that moving an
// older directory mount over a later device self-bind hides the device mount.
func TestPreparedMountPointExistsRejectsMovedHiddenMount(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("mount test requires root")
	}
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
		runtime.UnlockOSThread()
		t.Skipf("cannot create a mount namespace: %v", err)
	}
	if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
		t.Skipf("cannot make the mount namespace private: %v", err)
	}
	root := t.TempDir()
	oldDir := filepath.Join(root, "old")
	makeCharDeviceAt(t, filepath.Join(oldDir, "nvidia1"), 1, 3)
	if err := unix.Mount(oldDir, oldDir, "", unix.MS_BIND, ""); err != nil {
		t.Skipf("cannot attach the older image directory: %v", err)
	}
	path := filepath.Join(root, "dev/nvidia1")
	makeCharDeviceAt(t, path, 1, 3)
	if err := unix.Mount(path, path, "", unix.MS_BIND, ""); err != nil {
		t.Skipf("cannot self-bind the later device: %v", err)
	}
	t.Cleanup(func() {
		unmountLayers(t, path)
	})
	if err := unix.Mount(oldDir, filepath.Join(root, "dev"), "", unix.MS_MOVE, ""); err != nil {
		t.Skipf("cannot move the older image directory: %v", err)
	}
	t.Cleanup(func() {
		if err := unix.Unmount(filepath.Join(root, "dev"), unix.MNT_DETACH); err != nil {
			t.Errorf("unmounting the moved image directory failed: %v", err)
		}
	})

	oldIndex, deviceIndex := -1, -1
	data, err := os.ReadFile("/proc/thread-self/mountinfo")
	if err != nil {
		t.Fatalf("reading mountinfo: %v", err)
	}
	for i, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		switch fields[4] {
		case filepath.Join(root, "dev"):
			oldIndex = i
		case path:
			deviceIndex = i
		}
	}
	if oldIndex < 0 || deviceIndex < 0 || oldIndex >= deviceIndex {
		t.Fatalf("older mount index %d does not precede hidden device index %d", oldIndex, deviceIndex)
	}
	oldStatx := statx
	statx = func(int, string, int, int, *unix.Statx_t) error {
		return unix.EINVAL
	}
	t.Cleanup(func() { statx = oldStatx })
	mounted, err := preparedMountPointExists("/proc", path)
	if err != nil {
		t.Fatalf("preparedMountPointExists() failed: %v", err)
	}
	if mounted {
		t.Error("preparedMountPointExists() = true for a device hidden by an older moved mount, want false")
	}
}

// TestPreparedFDMountPointExistsRejectsParentOvermount checks that a pinned
// device mount is rejected after its parent is overmounted on both statx paths.
func TestPreparedFDMountPointExistsRejectsParentOvermount(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("mount test requires root")
	}
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
		runtime.UnlockOSThread()
		t.Skipf("cannot create a mount namespace: %v", err)
	}
	if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
		t.Skipf("cannot make the mount namespace private: %v", err)
	}
	root := t.TempDir()
	target := filepath.Join(root, "dev/nvidia1")
	makeCharDeviceAt(t, target, 1, 3)
	if err := unix.Mount(target, target, "", unix.MS_BIND, ""); err != nil {
		t.Skipf("cannot self-bind the prepared device: %v", err)
	}
	t.Cleanup(func() { unmountLayers(t, target) })
	fd, err := unix.Open(target, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("opening prepared device failed: %v", err)
	}
	defer unix.Close(fd)
	var st unix.Statx_t
	fastPath := false
	if err := statx(fd, "", unix.AT_EMPTY_PATH, unix.STATX_MNT_ID, &st); err != nil {
		if !errors.Is(err, unix.EINVAL) {
			t.Fatalf("statx(prepared device) failed: %v", err)
		}
	} else {
		fastPath = st.Mask&unix.STATX_MNT_ID != 0
	}
	mounted, err := preparedFDMountPointExists("/proc", fd, nil)
	if err != nil {
		t.Fatalf("checking visible prepared device failed: %v", err)
	}
	if !mounted {
		t.Error("preparedFDMountPointExists() = false for a visible device, want true")
	}
	cover := t.TempDir()
	if err := os.WriteFile(filepath.Join(cover, filepath.Base(target)), nil, 0644); err != nil {
		t.Fatalf("creating the covered path failed: %v", err)
	}
	if err := unix.Mount(cover, filepath.Dir(target), "", unix.MS_BIND, ""); err != nil {
		t.Fatalf("overmounting the prepared device parent failed: %v", err)
	}
	t.Cleanup(func() { unmountLayers(t, filepath.Dir(target)) })
	if fastPath {
		mounted, err = preparedFDMountPointExists("/proc", fd, nil)
		if err != nil {
			t.Errorf("checking hidden device on the statx fast path failed: %v", err)
		} else if mounted {
			t.Error("statx fast path accepted a device hidden by a parent overmount")
		}
		t.Log("parent overmount rejected on the statx fast path")
	} else {
		t.Log("statx mount IDs are unavailable on this host")
	}
	oldStatx := statx
	statx = func(int, string, int, int, *unix.Statx_t) error {
		return unix.EINVAL
	}
	t.Cleanup(func() { statx = oldStatx })
	mounted, err = preparedFDMountPointExists("/proc", fd, nil)
	if err != nil {
		t.Errorf("checking hidden device on the forced-EINVAL fallback failed: %v", err)
	} else if mounted {
		t.Error("forced-EINVAL fallback accepted a device hidden by a parent overmount")
	}
	t.Log("parent overmount rejected on the forced-EINVAL fallback")
}

// makeCharDeviceAt creates a character device and its parent directory.
func makeCharDeviceAt(t *testing.T, path string, major, minor uint32) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatalf("MkdirAll(%q) failed: %v", filepath.Dir(path), err)
	}
	if err := unix.Mknod(path, unix.S_IFCHR|0600, int(unix.Mkdev(major, minor))); err != nil {
		if errors.Is(err, unix.EPERM) {
			t.Skip("creating device nodes requires host root")
		}
		t.Fatalf("Mknod(%q) failed: %v", path, err)
	}
}

// mountFakeDevDirectory binds dir over the host dev directory.
func mountFakeDevDirectory(t *testing.T, dir string) {
	t.Helper()
	if err := unix.Mount(dir, "/dev", "", unix.MS_BIND, ""); err != nil {
		t.Skipf("cannot bind the fake host dev directory: %v", err)
	}
	t.Cleanup(func() {
		if err := unix.Unmount("/dev", unix.MNT_DETACH); err != nil {
			t.Errorf("unmounting the fake host dev directory failed: %v", err)
		}
	})
}

// recordRenderStagingMount captures a mount ID and its visible inode identity.
func recordRenderStagingMount(t *testing.T, path string) (int, renderStagingMount) {
	t.Helper()
	fd, err := openMountDestination(path)
	if err != nil {
		t.Fatalf("opening staging mount failed: %v", err)
	}
	mountID, err := mountIDForFD("/proc", fd)
	var st unix.Stat_t
	if statErr := unix.Fstat(fd, &st); err == nil {
		err = statErr
	}
	if closeErr := unix.Close(fd); err == nil {
		err = closeErr
	}
	if err != nil {
		t.Fatalf("checking staging mount failed: %v", err)
	}
	return mountID, renderStagingMount{mountPoint: filepath.Clean(path), stat: st}
}

// unmountLayers detaches all mount layers at path.
func unmountLayers(t *testing.T, path string) {
	t.Helper()
	for i := 0; i < 8; i++ {
		err := unix.Unmount(path, unix.MNT_DETACH)
		if errors.Is(err, unix.EINVAL) || os.IsNotExist(err) {
			return
		}
		if err != nil {
			t.Errorf("unmounting %q layer %d failed: %v", path, i, err)
			return
		}
	}
	t.Errorf("%q is still mounted after 8 unmounts", path)
}

// unmountPreparedRoot detaches all mount layers used to prepare root.
func unmountPreparedRoot(t *testing.T, root string) {
	t.Helper()
	unmountLayers(t, root)
}

// checkDevGoferDevice requires path in the dev gofer to be a character device
// with the given device number.
func checkDevGoferDevice(t *testing.T, rootFD int, path string, major, minor uint32) {
	t.Helper()
	fd, err := unix.Openat(rootFD, path, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("opening %q through the dev root FD failed: %v", path, err)
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		t.Fatalf("fstat(%q) failed: %v", path, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFCHR || unix.Major(st.Rdev) != major || unix.Minor(st.Rdev) != minor {
		t.Errorf("%q is mode %#o device %d:%d, want character device %d:%d", path, st.Mode, unix.Major(st.Rdev), unix.Minor(st.Rdev), major, minor)
	}
	var statfs unix.Statfs_t
	if err := unix.Statfs(fmt.Sprintf("/proc/self/fd/%d/%s", rootFD, path), &statfs); err != nil {
		t.Fatalf("Statfs(%q) failed: %v", path, err)
	}
	if statfs.Flags&unix.ST_NODEV != 0 {
		t.Errorf("%q is mounted nodev", path)
	}
}

// checkDevGoferMountCount checks that path has the expected number of mounts
// in the current thread's mount namespace.
func checkDevGoferMountCount(t *testing.T, devRoot DevGoferRoot, path string, want int) {
	t.Helper()
	rootPath := devRoot.RootPath
	if rootPath == "" {
		rootPath = devRoot.maskedRootPath
	}
	if rootPath == "" {
		return
	}
	data, err := os.ReadFile("/proc/thread-self/mountinfo")
	if err != nil {
		t.Fatalf("reading thread-self mountinfo failed: %v", err)
	}
	fullPath := filepath.Join(rootPath, path)
	count := 0
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 5 && fields[4] == fullPath {
			count++
		}
	}
	if count != want {
		t.Errorf("%q has %d mounts, want %d", fullPath, count, want)
	}
}

// TestSetupRootFSCreateHookReplacesHookOnlyNvidiaDevices checks that the
// ordinary prepared root uses the hook-prepared version of a GPU that the
// NVIDIA hook injected without a spec device entry, with /dev a symlink.
func TestSetupRootFSCreateHookReplacesHookOnlyNvidiaDevices(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("mount test requires root")
	}
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
		runtime.UnlockOSThread()
		t.Skipf("cannot create a mount namespace: %v", err)
	}
	if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
		t.Skipf("cannot make the mount namespace private: %v", err)
	}
	root := t.TempDir()
	hostDev := t.TempDir()
	makeCharDeviceAt(t, filepath.Join(hostDev, "nvidia2"), 195, 2)
	mountFakeDevDirectory(t, hostDev)
	makeCharDeviceAt(t, filepath.Join(root, "devices/nvidia1"), 195, 1)
	if err := os.Symlink("devices", filepath.Join(root, "dev")); err != nil {
		t.Fatalf("Symlink(dev) failed: %v", err)
	}

	hookPath := filepath.Join(t.TempDir(), "replace-hook-only-device.sh")
	hook := `#!/bin/sh
set -eu
test "$(stat -c '%t:%T' "$TEST_ROOT/dev/nvidia1")" = c3:1
mount --bind /dev/nvidia2 "$TEST_ROOT/dev/nvidia1"
`
	if err := os.WriteFile(hookPath, []byte(hook), 0755); err != nil {
		t.Fatalf("WriteFile(hook) failed: %v", err)
	}
	timeout := 10
	spec := &specs.Spec{
		Root:    &specs.Root{Path: root},
		Process: &specs.Process{Env: []string{"NVIDIA_VISIBLE_DEVICES=all", "NVIDIA_DRIVER_CAPABILITIES=all"}},
		Hooks: &specs.Hooks{CreateContainer: []specs.Hook{{
			Path:    hookPath,
			Args:    []string{hookPath},
			Env:     []string{fmt.Sprintf("TEST_ROOT=%s", root), "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"},
			Timeout: &timeout,
		}}},
		Linux: &specs.Linux{},
	}
	conf := &config.Config{NVProxy: true, NVProxyDocker: true, TestOnlyAllowRunAsCurrentUserWithoutChroot: true}
	rootfsConf := specutils.GoferMountConf{Lower: specutils.Lisafs, Upper: specutils.NoOverlay}
	devRoot := DevGoferRoot{FD: -1}
	t.Cleanup(func() {
		if err := cleanupDevGoferRoot(&devRoot); err != nil {
			t.Errorf("cleaning up the dev gofer root failed: %v", err)
		}
	})
	if err := SetupRootFS(spec, conf, []specutils.GoferMountConf{rootfsConf}, 0, &devRoot, nil, nil, nil, "test", t.TempDir()); err != nil {
		t.Fatalf("SetupRootFS() with a CreateContainer hook failed: %v", err)
	}
	t.Cleanup(func() {
		unmountLayers(t, filepath.Join(root, "dev/nvidia1"))
		unmountPreparedRoot(t, root)
	})
	preparedFD, err := openBeneath(root, "/dev", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC)
	if err != nil {
		t.Fatalf("opening prepared dev directory failed: %v", err)
	}
	checkDevGoferDevice(t, preparedFD, "nvidia1", 195, 2)
	if err := unix.Close(preparedFD); err != nil {
		t.Fatalf("closing prepared dev directory failed: %v", err)
	}
}

// TestSetupRootFSCreateHookPreservesNvidiaBackingDevices checks that a selected
// private render root preserves hook-prepared NVIDIA capability and IMEX channel
// backing devices with their exact replacement device numbers.
func TestSetupRootFSCreateHookPreservesNvidiaBackingDevices(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("mount test requires root")
	}
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
		runtime.UnlockOSThread()
		t.Skipf("cannot create a mount namespace: %v", err)
	}
	if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
		t.Skipf("cannot make the mount namespace private: %v", err)
	}
	root := t.TempDir()
	hostDev := t.TempDir()
	capPath := "/dev/nvidia-caps/nvidia-cap1"
	channelPath := "/dev/nvidia-caps-imex-channels/channel2"
	makeCharDeviceAt(t, filepath.Join(hostDev, "alternate-cap"), 195, 1)
	makeCharDeviceAt(t, filepath.Join(hostDev, "nvidia-caps/nvidia-cap2"), 195, 2)
	makeCharDeviceAt(t, filepath.Join(hostDev, "nvidia-caps-imex-channels/channel2"), 195, 3)
	makeCharDeviceAt(t, filepath.Join(hostDev, "nvidia-caps-imex-channels/channel3"), 195, 4)
	makeCharDeviceAt(t, filepath.Join(hostDev, "dri/renderD128"), 226, 128)
	mountFakeDevDirectory(t, hostDev)
	devChar := writeSysfsDevChar(t, "226:128", "renderD128", "nvidia")
	sysfs := filepath.Dir(filepath.Dir(devChar))
	if err := unix.Mount(sysfs, "/sys", "", unix.MS_BIND, ""); err != nil {
		t.Skipf("cannot bind the fake sysfs directory: %v", err)
	}
	t.Cleanup(func() {
		if err := unix.Unmount("/sys", unix.MNT_DETACH); err != nil {
			t.Errorf("unmounting the fake sysfs directory failed: %v", err)
		}
	})
	for _, path := range []string{capPath, channelPath} {
		if err := os.MkdirAll(filepath.Join(root, filepath.Dir(path)), 0755); err != nil {
			t.Fatalf("MkdirAll(%q) failed: %v", filepath.Dir(path), err)
		}
	}

	hookPath := filepath.Join(t.TempDir(), "replace-backing-devices.sh")
	hook := `#!/bin/sh
set -eu
test "$(stat -c '%t:%T' "$TEST_ROOT/dev/nvidia-caps/nvidia-cap1")" = c3:1
test "$(stat -c '%t:%T' "$TEST_ROOT/dev/nvidia-caps-imex-channels/channel2")" = c3:3
umount "$TEST_ROOT/dev/nvidia-caps/nvidia-cap1"
umount "$TEST_ROOT/dev/nvidia-caps-imex-channels/channel2"
mount --bind /dev/nvidia-caps/nvidia-cap2 "$TEST_ROOT/dev/nvidia-caps/nvidia-cap1"
mount --bind /dev/nvidia-caps-imex-channels/channel3 "$TEST_ROOT/dev/nvidia-caps-imex-channels/channel2"
`
	if err := os.WriteFile(hookPath, []byte(hook), 0755); err != nil {
		t.Fatalf("WriteFile(hook) failed: %v", err)
	}
	timeout := 10
	spec := &specs.Spec{
		Root:    &specs.Root{Path: root},
		Process: &specs.Process{Env: []string{"NVIDIA_DRIVER_CAPABILITIES=all"}},
		Mounts: []specs.Mount{
			{Destination: capPath, Source: filepath.Join(hostDev, "alternate-cap"), Type: "bind", Options: []string{"bind"}},
			{Destination: channelPath, Source: filepath.Join(hostDev, "nvidia-caps-imex-channels/channel2"), Type: "bind", Options: []string{"bind"}},
			{Destination: "/dev/dri/renderD128", Source: filepath.Join(hostDev, "dri/renderD128"), Type: "bind", Options: []string{"bind"}},
		},
		Hooks: &specs.Hooks{CreateContainer: []specs.Hook{{
			Path:    hookPath,
			Args:    []string{hookPath},
			Env:     []string{fmt.Sprintf("TEST_ROOT=%s", root), "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"},
			Timeout: &timeout,
		}}},
		Linux: &specs.Linux{Devices: []specs.LinuxDevice{
			{Path: capPath, Type: "c", Major: 195, Minor: 1},
			{Path: channelPath, Type: "c", Major: 195, Minor: 3},
			{Path: "/dev/dri/renderD128", Type: "c", Major: 226, Minor: 128},
		}},
	}
	conf := &config.Config{NVProxy: true, NVProxyAllowedDriverCapabilities: "all,display,fabric-imex-mgmt", TestOnlyAllowRunAsCurrentUserWithoutChroot: true}
	rootfsConf := specutils.GoferMountConf{Lower: specutils.Lisafs, Upper: specutils.NoOverlay}
	devRoot := DevGoferRoot{FD: -1}
	t.Cleanup(func() {
		if err := cleanupDevGoferRoot(&devRoot); err != nil {
			t.Errorf("cleaning up the dev gofer root failed: %v", err)
		}
	})
	if err := SetupRootFS(spec, conf, []specutils.GoferMountConf{rootfsConf, rootfsConf, rootfsConf, rootfsConf}, 0, &devRoot, nil, nil, nil, "test", t.TempDir()); err != nil {
		t.Fatalf("SetupRootFS() with a CreateContainer hook failed: %v", err)
	}
	t.Cleanup(func() {
		for _, path := range []string{capPath, channelPath, "/dev/dri/renderD128"} {
			unmountLayers(t, filepath.Join(root, path))
		}
		unmountPreparedRoot(t, root)
	})
	checkDevGoferDevice(t, devRoot.FD, "nvidia-caps/nvidia-cap1", 195, 2)
	checkDevGoferDevice(t, devRoot.FD, "nvidia-caps-imex-channels/channel2", 195, 4)
}

// TestSetupDevGoferRootPreservesDriContents checks that private canonical
// backing preserves the ordinary OCI directory, aliases and nested mounts.
// Writable binds retain create, rename and unlink persistence to their source.
func TestSetupDevGoferRootPreservesDriContents(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("mount test requires root")
	}
	for _, c := range []struct {
		name            string
		readOnly        bool
		canonicalExists bool
	}{
		{name: "writable bind", canonicalExists: false},
		{name: "read-only bind", readOnly: true, canonicalExists: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			runtime.LockOSThread()
			if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
				runtime.UnlockOSThread()
				t.Skipf("cannot create a mount namespace: %v", err)
			}
			// Exiting with the thread locked lets the runtime retire it instead
			// of returning this mount namespace to the scheduler.
			if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
				t.Skipf("cannot make the mount namespace private: %v", err)
			}
			root := t.TempDir()
			sourceDir := t.TempDir()
			if err := os.WriteFile(filepath.Join(sourceDir, "card0"), []byte("card0"), 0644); err != nil {
				t.Fatalf("WriteFile(card0) failed: %v", err)
			}
			if err := os.Symlink("card0", filepath.Join(sourceDir, "alias")); err != nil {
				t.Fatalf("Symlink(alias) failed: %v", err)
			}
			if err := os.WriteFile(filepath.Join(sourceDir, "nested"), nil, 0644); err != nil {
				t.Fatalf("WriteFile(nested) failed: %v", err)
			}
			if err := unix.Mount("/dev/null", filepath.Join(sourceDir, "nested"), "", unix.MS_BIND, ""); err != nil {
				t.Skipf("cannot bind the nested device: %v", err)
			}
			t.Cleanup(func() {
				unix.Unmount(filepath.Join(sourceDir, "nested"), unix.MNT_DETACH)
			})
			if c.canonicalExists {
				if err := os.WriteFile(filepath.Join(sourceDir, "renderD128"), []byte("original"), 0644); err != nil {
					t.Fatalf("WriteFile(renderD128) failed: %v", err)
				}
			}
			dst := filepath.Join(root, "dev", "dri")
			if err := os.MkdirAll(dst, 0755); err != nil {
				t.Fatalf("MkdirAll(%q) failed: %v", dst, err)
			}
			if err := unix.Mount(sourceDir, dst, "", unix.MS_BIND|unix.MS_REC, ""); err != nil {
				t.Skipf("cannot bind the OCI directory: %v", err)
			}
			if c.readOnly {
				if err := unix.Mount("", dst, "", unix.MS_SHARED, ""); err != nil {
					t.Fatalf("making the OCI directory shared failed: %v", err)
				}
				if err := unix.Mount("", dst, "", unix.MS_BIND|unix.MS_REMOUNT|unix.MS_RDONLY, ""); err != nil {
					t.Fatalf("remounting the OCI directory read-only failed: %v", err)
				}
			}
			t.Cleanup(func() {
				unix.Unmount(dst, unix.MNT_DETACH)
				unix.Unmount(dst, unix.MNT_DETACH)
				unix.Unmount("/dev", unix.MNT_DETACH)
				unix.Unmount("/sys", unix.MNT_DETACH)
			})
			hostDev := t.TempDir()
			if err := os.Mkdir(filepath.Join(hostDev, "dri"), 0755); err != nil {
				t.Fatalf("Mkdir(host dri) failed: %v", err)
			}
			if err := unix.Mknod(filepath.Join(hostDev, "dri", "renderD128"), unix.S_IFCHR|0600, int(unix.Mkdev(226, 128))); err != nil {
				if errors.Is(err, unix.EPERM) {
					t.Skip("creating device nodes requires host root")
				}
				t.Fatalf("Mknod(renderD128) failed: %v", err)
			}
			devChar := writeSysfsDevChar(t, "226:128", "renderD128", "nvidia")
			sysfs := filepath.Dir(filepath.Dir(devChar))
			if err := unix.Mount(sysfs, "/sys", "", unix.MS_BIND, ""); err != nil {
				t.Skipf("cannot bind the fake sysfs directory: %v", err)
			}
			if err := unix.Mount(hostDev, "/dev", "", unix.MS_BIND, ""); err != nil {
				t.Skipf("cannot bind the fake host dev directory: %v", err)
			}
			conf := &config.Config{NVProxy: true, NVProxyAllowedDriverCapabilities: "display", TestOnlyAllowRunAsCurrentUserWithoutChroot: true}
			spec := &specs.Spec{
				Root:    &specs.Root{Path: root, Readonly: true},
				Process: &specs.Process{Env: []string{"NVIDIA_DRIVER_CAPABILITIES=all"}},
				Mounts:  []specs.Mount{{Type: "bind", Source: sourceDir, Destination: "/dev/dri"}},
				Linux: &specs.Linux{Devices: []specs.LinuxDevice{
					{Path: "/dev/dri/renderD128", Type: "c", Major: 226, Minor: 128},
				}},
			}
			renderNodePaths, err := nvidiaRenderNodePathsToBind(spec, conf, IsHostNvidiaRenderNode)
			if err != nil {
				t.Fatalf("nvidiaRenderNodePathsToBind() failed: %v", err)
			}
			devRoot, err := setupDevGoferRoot(conf, "/proc", t.TempDir(), renderNodePaths)
			if err != nil {
				t.Fatalf("setupDevGoferRoot() failed: %v", err)
			}
			t.Cleanup(func() {
				if err := cleanupDevGoferRoot(&devRoot); err != nil {
					t.Errorf("cleaning up the dev gofer root failed: %v", err)
				}
			})
			var st unix.Stat_t
			canonical := filepath.Join(devRoot.RootPath, "dev", "dri", "renderD128")
			if err := unix.Stat(canonical, &st); err != nil {
				t.Fatalf("stat(canonical node) failed: %v", err)
			}
			if st.Mode&unix.S_IFMT != unix.S_IFCHR || unix.Major(st.Rdev) != 226 || unix.Minor(st.Rdev) != 128 {
				t.Errorf("canonical node is mode %#o device %d:%d, want character device 226:128", st.Mode, unix.Major(st.Rdev), unix.Minor(st.Rdev))
			}
			if target, err := os.Readlink(filepath.Join(dst, "alias")); err != nil || target != "card0" {
				t.Errorf("Readlink(alias) = %q, %v, want card0", target, err)
			}
			if err := unix.Stat(filepath.Join(dst, "nested"), &st); err != nil {
				t.Fatalf("stat(nested mount) failed: %v", err)
			}
			if st.Mode&unix.S_IFMT != unix.S_IFCHR || unix.Major(st.Rdev) != 1 || unix.Minor(st.Rdev) != 3 {
				t.Errorf("nested mount is mode %#o device %d:%d, want character device 1:3", st.Mode, unix.Major(st.Rdev), unix.Minor(st.Rdev))
			}
			if c.readOnly {
				data, err := os.ReadFile("/proc/thread-self/mountinfo")
				if err != nil {
					t.Fatalf("reading thread-self mountinfo failed: %v", err)
				}
				var fields []string
				for _, line := range strings.Split(string(data), "\n") {
					candidate := strings.Fields(line)
					if len(candidate) >= 7 && candidate[4] == dst {
						fields = candidate
					}
				}
				if fields == nil {
					t.Fatalf("mount %q is absent from thread-self mountinfo", dst)
				}
				options := strings.Split(fields[5], ",")
				if !slices.Contains(options, "ro") {
					t.Errorf("OCI directory lost read-only policy: %v", fields)
				}
				shared := false
				for _, field := range fields[6:] {
					if field == "-" {
						break
					}
					if strings.HasPrefix(field, "shared:") {
						shared = true
					}
				}
				if !shared {
					t.Errorf("OCI directory lost shared propagation: %v", fields)
				}
				if data, err := os.ReadFile(filepath.Join(sourceDir, "renderD128")); err != nil || string(data) != "original" {
					t.Errorf("ReadFile(original canonical placeholder) = %q, %v, want original", data, err)
				}
				return
			}
			if _, err := os.Lstat(filepath.Join(sourceDir, "renderD128")); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("Lstat(canonical in bind source) err = %v, want %v", err, os.ErrNotExist)
			}
			renamed := filepath.Join(dst, "renamed")
			if err := os.Rename(filepath.Join(dst, "card0"), renamed); err != nil {
				t.Fatalf("renaming existing file failed: %v", err)
			}
			if data, err := os.ReadFile(filepath.Join(sourceDir, "renamed")); err != nil || string(data) != "card0" {
				t.Errorf("ReadFile(bind source renamed) = %q, %v, want card0", data, err)
			}
			created := filepath.Join(dst, "created")
			if err := os.WriteFile(created, []byte("created"), 0644); err != nil {
				t.Fatalf("creating a new file failed: %v", err)
			}
			if data, err := os.ReadFile(filepath.Join(sourceDir, "created")); err != nil || string(data) != "created" {
				t.Errorf("ReadFile(bind source created) = %q, %v, want created", data, err)
			}
			if err := os.Remove(renamed); err != nil {
				t.Fatalf("unlinking renamed file failed: %v", err)
			}
			if _, err := os.Stat(filepath.Join(sourceDir, "renamed")); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("Stat(bind source renamed) err = %v, want %v", err, os.ErrNotExist)
			}
		})
	}
}

// TestSetupRootFSWritableBindMissingCanonical checks that the dev gofer uses
// private canonical backing without changing a writable OCI /dev/dri bind.
func TestSetupRootFSWritableBindMissingCanonical(t *testing.T) {
	testSetupRootFSMissingCanonical(t, []string{"rw", "rbind"}, nil, nil, false, false, false)
}

// TestSetupRootFSRroMissingCanonical checks that recursive read-only policy on
// the ordinary OCI bind does not apply to the private canonical device mount.
func TestSetupRootFSRroMissingCanonical(t *testing.T) {
	testSetupRootFSMissingCanonical(t, []string{"rro", "rbind"}, nil, nil, false, false, false)
}

// TestSetupRootFSRroProbeSkipsENOSYS checks that mount_setattr absence skips
// recursive read-only cases without suppressing plain read-only coverage.
func TestSetupRootFSRroProbeSkipsENOSYS(t *testing.T) {
	oldMountSetattr := mountSetattr
	mountSetattr = func(int, string, uint, *unix.MountAttr) error { return unix.ENOSYS }
	t.Cleanup(func() { mountSetattr = oldMountSetattr })
	t.Run("recursive read-only", func(t *testing.T) {
		testSetupRootFSMissingCanonical(t, []string{"rro", "rbind"}, nil, nil, false, false, false)
	})
	t.Run("plain read-only", func(t *testing.T) {
		testSetupRootFSMissingCanonical(t, []string{"ro", "rbind"}, nil, nil, false, false, false)
	})
}

// TestSetupRootFSPlainRoMissingCanonical checks plain read-only OCI binds on
// writable and already-read-only sources without changing either source.
func TestSetupRootFSPlainRoMissingCanonical(t *testing.T) {
	for _, sourceReadOnly := range []bool{false, true} {
		name := "writable source"
		if sourceReadOnly {
			name = "already-read-only source"
		}
		t.Run(name, func(t *testing.T) {
			testSetupRootFSMissingCanonical(t, []string{"ro", "rbind"}, nil, nil, sourceReadOnly, false, false)
		})
	}
}

// TestSetupRootFSIDMappedRbindMissingCanonical checks recursive idmapped flags
// on inherited OCI mounts and independent attributes on the private canonical
// device, with and without read-only policy on the OCI directory.
func TestSetupRootFSIDMappedRbindMissingCanonical(t *testing.T) {
	mappings := []specs.LinuxIDMapping{{ContainerID: 0, HostID: 0, Size: 1}}
	for _, c := range []struct {
		name     string
		readOnly bool
	}{
		{name: "rw"},
		{name: "ro", readOnly: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			options := []string{"rbind", "idmap"}
			if c.readOnly {
				options = append(options, "ro")
			} else {
				options = append(options, "rw")
			}
			testSetupRootFSMissingCanonical(t, options, mappings, openIDMappedMountForTest, false, false, false)
		})
	}
}

// TestSetupRootFSHookMissingCanonical checks that a CreateContainer hook
// preserves canonical backing and an ordinary FIFO at the canonical path,
// including through writable and read-only ID-mapped OCI mounts.
func TestSetupRootFSHookMissingCanonical(t *testing.T) {
	idMappings := []specs.LinuxIDMapping{{ContainerID: 0, HostID: 0, Size: 1}}
	shiftedIDMappings := []specs.LinuxIDMapping{{ContainerID: 0, HostID: 1000, Size: 1}}
	for _, c := range []struct {
		name             string
		options          []string
		mappings         []specs.LinuxIDMapping
		mountOpener      MountOpener
		sourceReadOnly   bool
		missingCanonical bool
	}{
		{name: "recursive read-only", options: []string{"rro", "rbind"}},
		{name: "read-only writable source", options: []string{"ro", "rbind"}},
		{name: "read-only source", options: []string{"ro", "rbind"}, sourceReadOnly: true},
		{name: "writable idmapped", options: []string{"rbind", "idmap", "rw"}, mappings: idMappings, mountOpener: openIDMappedMountForTest},
		{name: "read-only idmapped", options: []string{"rbind", "idmap", "ro"}, mappings: shiftedIDMappings, mountOpener: openIDMappedMountForTest},
		{name: "read-only idmapped missing canonical", options: []string{"rbind", "idmap", "ro"}, mappings: shiftedIDMappings, mountOpener: openIDMappedMountForTest, missingCanonical: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			testSetupRootFSMissingCanonical(t, c.options, c.mappings, c.mountOpener, c.sourceReadOnly, true, c.missingCanonical)
		})
	}
}

const (
	productionPivotChildEnvironment   = "RENDER_TEST_PRODUCTION_PIVOT_CHILD"
	productionPivotBaseEnvironment    = "RENDER_TEST_PRODUCTION_PIVOT_BASE"
	productionPivotDisplayEnvironment = "RENDER_TEST_PRODUCTION_PIVOT_DISPLAY"
	productionPivotBlockEnvironment   = "RENDER_TEST_BLOCK_HELPER"
	productionPivotOuterEnvironment   = "RENDER_TEST_PRODUCTION_PIVOT_OUTER"
)

// runProductionPivotRootRenderScratchChild runs the production pivot-root
// fixture with the operational deadline and returns its output and wait error.
func runProductionPivotRootRenderScratchChild(t *testing.T, base, displayValue string, extraEnv ...string) ([]byte, error) {
	return runProductionPivotRootRenderScratchChildWithTimeout(t, base, displayValue, privilegedHelperTimeout, extraEnv...)
}

// runProductionPivotRootRenderScratchChildWithTimeout runs the production
// pivot-root fixture with timeout and returns its output and wait error.
func runProductionPivotRootRenderScratchChildWithTimeout(t *testing.T, base, displayValue string, timeout time.Duration, extraEnv ...string) ([]byte, error) {
	t.Helper()
	cmd, ctx, cancel := newPrivilegedHelperCommandWithTimeout(timeout, &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNS, Pdeathsig: syscall.SIGKILL}, "/proc/self/exe", "-test.run=^TestSetupRootFSProductionPivotRootRenderScratch$", "-test.v")
	defer cancel()
	cmd.Env = append(os.Environ(), productionPivotChildEnvironment+"=1", productionPivotBaseEnvironment+"="+base, productionPivotDisplayEnvironment+"="+displayValue)
	cmd.Env = append(cmd.Env, extraEnv...)
	output, err := cmd.CombinedOutput()
	return output, finishPrivilegedHelperCommand(t, cmd, ctx, "production pivot-root child", timeout, err)
}

// TestSetupRootFSProductionPivotRootRenderScratch checks render staging with
// the production pivot-root mount topology and a read-only OCI render bind.
func TestSetupRootFSProductionPivotRootRenderScratch(t *testing.T) {
	if os.Getenv(productionPivotBlockEnvironment) == "1" {
		fmt.Println("PRIVILEGED_HELPER_BLOCKED")
		os.Stdout.Sync()
		for {
			time.Sleep(time.Hour)
		}
	}
	if os.Getenv(productionPivotChildEnvironment) == "1" {
		base := os.Getenv(productionPivotBaseEnvironment)
		display := os.Getenv(productionPivotDisplayEnvironment) == "1"
		root := filepath.Join(base, "root")
		bindSource := filepath.Join(base, "bind")
		hostDev := filepath.Join(base, "host-dev")
		sysfs := filepath.Join(base, "sysfs")
		bundleDir := filepath.Join(base, "bundle")
		rootDir := filepath.Join(base, "root-dir")
		for _, path := range []string{filepath.Join(root, "dev/dri"), bindSource, bundleDir, rootDir} {
			if err := os.MkdirAll(path, 0755); err != nil {
				t.Fatalf("MkdirAll(%q) failed: %v", path, err)
			}
		}
		if display {
			if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
				t.Fatalf("making the child mount tree recursively slave failed: %v", err)
			}
			makeCharDeviceAt(t, filepath.Join(hostDev, "dri/renderD128"), 226, 128)
			addSysfsDevChar(t, sysfs, "226:128", "renderD128", "nvidia")
			if err := unix.Mount(hostDev, "/dev", "", unix.MS_BIND, ""); err != nil {
				t.Fatalf("binding fake host dev failed: %v", err)
			}
			if err := unix.Mount(sysfs, "/sys", "", unix.MS_BIND, ""); err != nil {
				t.Fatalf("binding fake sysfs failed: %v", err)
			}
		}
		hookPath := filepath.Join(base, "create-hook.sh")
		if err := os.WriteFile(hookPath, []byte("#!/bin/sh\nexit 0\n"), 0755); err != nil {
			t.Fatalf("WriteFile(create hook) failed: %v", err)
		}
		spec := &specs.Spec{
			Root:    &specs.Root{Path: root},
			Process: &specs.Process{Env: []string{"NVIDIA_DRIVER_CAPABILITIES=all"}},
			Mounts: []specs.Mount{{
				Type: "bind", Source: bindSource, Destination: "/dev/dri", Options: []string{"rbind", "ro"},
			}},
			Hooks: &specs.Hooks{CreateContainer: []specs.Hook{{Path: hookPath, Args: []string{hookPath}}}},
			Linux: &specs.Linux{},
		}
		if display {
			spec.Linux.Devices = []specs.LinuxDevice{{Path: "/dev/dri/renderD128", Type: "c", Major: 226, Minor: 128}}
		}
		conf := &config.Config{RootDir: rootDir, NVProxy: true, NVProxyAllowedDriverCapabilities: "display"}
		rootfsConf := specutils.GoferMountConf{Lower: specutils.Lisafs, Upper: specutils.NoOverlay}
		devRoot := DevGoferRoot{FD: -1}
		syncPrepared := func(PreparedDeviceReport) error { return nil }
		if err := SetupRootFS(spec, conf, []specutils.GoferMountConf{rootfsConf, rootfsConf}, 0, &devRoot, nil, nil, syncPrepared, "production-pivot", bundleDir); err != nil {
			t.Fatalf("SetupRootFS() with production pivot-root and display=%t failed: %v", display, err)
		}
		mountInfo, err := os.ReadFile("/proc/self/mountinfo")
		if err != nil {
			t.Fatalf("ReadFile(mountinfo) failed: %v", err)
		}
		scratchMounts := 0
		for _, line := range strings.Split(string(mountInfo), "\n") {
			if strings.Contains(line, "render-hook-scratch") {
				scratchMounts++
			}
		}
		wantScratchMounts := 0
		if display {
			wantScratchMounts = 1
		}
		if scratchMounts != wantScratchMounts {
			t.Fatalf("render scratch mounts with display=%t = %d, want %d", display, scratchMounts, wantScratchMounts)
		}
		fmt.Printf("PRODUCTION_PIVOT_ROOT_RENDER_SCRATCH_PASS display=%t\n", display)
		os.Exit(0)
	}
	if os.Geteuid() != 0 {
		t.Skip("production pivot-root test requires root")
	}
	for _, display := range []bool{false, true} {
		t.Run(fmt.Sprintf("display=%t", display), func(t *testing.T) {
			base := t.TempDir()
			displayValue := "0"
			if display {
				displayValue = "1"
			}
			output, err := runProductionPivotRootRenderScratchChild(t, base, displayValue)
			t.Logf("production pivot-root child output:\n%s", output)
			if display && strings.Contains(string(output), "creating device nodes requires host root") && strings.Contains(string(output), "--- SKIP:") {
				t.Skipf("production pivot-root render fixture cannot create its character device: %v", err)
			}
			if err != nil {
				t.Fatalf("production pivot-root child with display=%t failed: %v", display, err)
			}
			want := fmt.Sprintf("PRODUCTION_PIVOT_ROOT_RENDER_SCRATCH_PASS display=%t", display)
			if !strings.Contains(string(output), want) {
				t.Errorf("production pivot-root output lacks %q", want)
			}
		})
	}
}

// TestSetupRootFSProductionPivotRootRenderScratchMountIsolation checks that
// the inner fixture cannot replace mounts in its shared outer namespace.
func TestSetupRootFSProductionPivotRootRenderScratchMountIsolation(t *testing.T) {
	if os.Getenv(productionPivotOuterEnvironment) == "1" {
		if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
			t.Fatalf("making the outer mount namespace private failed: %v", err)
		}
		outerDev := t.TempDir()
		outerSysfs := t.TempDir()
		makeCharDeviceAt(t, filepath.Join(outerDev, "null"), 1, 3)
		for _, path := range []string{filepath.Join(outerDev, "outer-sentinel"), filepath.Join(outerSysfs, "outer-sentinel")} {
			if err := os.WriteFile(path, []byte("outer\n"), 0600); err != nil {
				t.Fatalf("WriteFile(outer sentinel) failed: %v", err)
			}
		}
		for _, mount := range []struct {
			source      string
			destination string
		}{{source: outerDev, destination: "/dev"}, {source: outerSysfs, destination: "/sys"}} {
			if err := unix.Mount(mount.source, mount.destination, "", unix.MS_BIND, ""); err != nil {
				t.Fatalf("binding outer %s failed: %v", mount.destination, err)
			}
			if err := unix.Mount("", mount.destination, "", unix.MS_SHARED, ""); err != nil {
				t.Fatalf("making outer %s shared failed: %v", mount.destination, err)
			}
		}
		output, err := runProductionPivotRootRenderScratchChild(t, t.TempDir(), "1")
		t.Logf("inner production pivot-root output:\n%s", output)
		if err != nil {
			t.Fatalf("inner production pivot-root child failed: %v", err)
		}
		for _, mount := range []struct {
			source      string
			destination string
		}{{source: outerDev, destination: "/dev"}, {source: outerSysfs, destination: "/sys"}} {
			sourceInfo, err := os.Stat(mount.source)
			if err != nil {
				t.Fatalf("Stat(outer %s source) failed: %v", mount.destination, err)
			}
			destinationInfo, err := os.Stat(mount.destination)
			if err != nil {
				t.Fatalf("Stat(outer %s) failed: %v", mount.destination, err)
			}
			if !os.SameFile(sourceInfo, destinationInfo) {
				t.Errorf("outer %s points at the inner fixture after child exit", mount.destination)
			}
		}
		if !t.Failed() {
			fmt.Println("PRODUCTION_PIVOT_OUTER_MOUNTS_PRESERVED")
		}
		return
	}
	if os.Geteuid() != 0 {
		t.Skip("mount namespace isolation test requires root")
	}
	cmd, ctx, cancel := newPrivilegedHelperCommand(&syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNS, Pdeathsig: syscall.SIGKILL}, "/proc/self/exe", "-test.run=^TestSetupRootFSProductionPivotRootRenderScratchMountIsolation$", "-test.v")
	defer cancel()
	cmd.Env = append(os.Environ(), productionPivotOuterEnvironment+"=1")
	output, err := cmd.CombinedOutput()
	err = finishPrivilegedHelperCommand(t, cmd, ctx, "production pivot-root outer namespace", privilegedHelperTimeout, err)
	t.Logf("production pivot-root outer namespace output:\n%s", output)
	if strings.Contains(string(output), "creating device nodes requires host root") && strings.Contains(string(output), "--- SKIP:") {
		t.Skipf("outer production pivot-root render fixture cannot create its character device: %v", err)
	}
	if err != nil {
		t.Fatalf("production pivot-root outer namespace failed: %v", err)
	}
	if !strings.Contains(string(output), "PRODUCTION_PIVOT_OUTER_MOUNTS_PRESERVED") {
		t.Errorf("outer namespace output lacks its mount-preservation marker")
	}
}

const (
	capableShiftedChildEnvironment = "RENDER_TEST_CAPABLE_SHIFTED_CHILD"
	capableShiftedBlockEnvironment = "RENDER_TEST_CAPABLE_SHIFTED_BLOCK"
)

// runCapableShiftedParent runs the shifted fixture in a bounded user namespace
// and returns its output and wait error.
func runCapableShiftedParent(t *testing.T, extraEnv ...string) ([]byte, error) {
	t.Helper()
	mappings := []syscall.SysProcIDMap{{ContainerID: 0, HostID: 100000, Size: 65536}}
	cmd, ctx, cancel := newPrivilegedHelperCommand(&syscall.SysProcAttr{
		Cloneflags:                 syscall.CLONE_NEWUSER,
		UidMappings:                mappings,
		GidMappings:                mappings,
		GidMappingsEnableSetgroups: false,
		Credential:                 &syscall.Credential{Uid: 0, Gid: 0},
		Pdeathsig:                  syscall.SIGKILL,
	}, "/proc/self/exe", "-test.run=^TestSetupRootFSHookMissingCanonicalCapableShiftedParent$", "-test.v")
	defer cancel()
	cmd.Env = append(os.Environ(), capableShiftedChildEnvironment+"=1")
	cmd.Env = append(cmd.Env, extraEnv...)
	output, err := cmd.CombinedOutput()
	return output, finishPrivilegedHelperCommand(t, cmd, ctx, "capable shifted parent", privilegedHelperTimeout, err)
}

// TestSetupRootFSHookMissingCanonicalCapableShiftedParent checks the shifted
// fixtures from a parent namespace that can supply local ID 1000.
func TestSetupRootFSHookMissingCanonicalCapableShiftedParent(t *testing.T) {
	if os.Getenv(capableShiftedBlockEnvironment) == "1" {
		fmt.Println("PRIVILEGED_HELPER_BLOCKED")
		os.Stdout.Sync()
		for {
			time.Sleep(time.Hour)
		}
	}
	if os.Getenv(capableShiftedChildEnvironment) == "1" {
		for _, mapPath := range []string{"/proc/self/uid_map", "/proc/self/gid_map"} {
			data, err := os.ReadFile(mapPath)
			if err != nil {
				t.Fatalf("ReadFile(%s) failed: %v", mapPath, err)
			}
			t.Logf("capable shifted parent %s:\n%s", mapPath, data)
		}
		TestSetupRootFSHookMissingCanonical(t)
		return
	}
	if os.Geteuid() != 0 {
		t.Skip("creating the capable shifted parent namespace requires root")
	}
	output, err := runCapableShiftedParent(t)
	t.Logf("capable shifted parent output:\n%s", output)
	if err != nil && strings.Contains(err.Error(), "fork/exec /proc/self/exe: operation not permitted") && !strings.Contains(string(output), "capable shifted parent /proc/self/uid_map") {
		t.Skipf("cannot create the capable shifted parent namespace: %v", err)
	}
	if err != nil {
		t.Fatalf("capable shifted parent test failed: %v", err)
	}
	for _, unexpected := range []string{
		"parent /proc/self/uid_map does not provide ID 1000",
		"parent /proc/self/gid_map does not provide ID 1000",
		"parent namespace cannot create the shifted ID-mapping helper",
	} {
		if strings.Contains(string(output), unexpected) {
			t.Errorf("capable shifted parent was rejected with %q", unexpected)
		}
	}
	for _, required := range []string{
		"/read-only_idmapped",
		"/read-only_idmapped_missing_canonical",
	} {
		if !strings.Contains(string(output), required) {
			t.Errorf("capable shifted parent output does not include %q", required)
		}
	}
}

// TestPrivilegedHelperDeadlines checks that a privileged helper cancels and
// reaps its direct child when the child stops making progress.
func TestPrivilegedHelperDeadlines(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("privileged helper deadline test requires root")
	}
	start := time.Now()
	output, err := runProductionPivotRootRenderScratchChildWithTimeout(t, t.TempDir(), "0", privilegedHelperCancellationTimeout, productionPivotBlockEnvironment+"=1")
	if err != nil && !errors.Is(err, context.DeadlineExceeded) && strings.Contains(err.Error(), "fork/exec /proc/self/exe: operation not permitted") {
		t.Skipf("cannot create the privileged helper namespace: %v", err)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("privileged helper error = %v, want context deadline exceeded\n%s", err, output)
	}
	if !strings.Contains(err.Error(), privilegedHelperCancellationTimeout.String()) {
		t.Errorf("privileged helper deadline error = %q, want the configured %s timeout", err, privilegedHelperCancellationTimeout)
	}
	if !strings.Contains(string(output), "PRIVILEGED_HELPER_BLOCKED") {
		t.Errorf("privileged helper did not reach its injected block:\n%s", output)
	}
	if elapsed := time.Since(start); elapsed >= privilegedHelperTimeout {
		t.Errorf("privileged helper cancellation took %s, want less than the operational %s timeout", elapsed, privilegedHelperTimeout)
	} else {
		t.Logf("PRIVILEGED_HELPER_SHORT_CANCEL elapsed=%s", elapsed)
	}
}

// testSetupRootFSMissingCanonical checks canonical creation through full
// rootfs setup while preserving the OCI directory and its nested mount.
func testSetupRootFSMissingCanonical(t *testing.T, options []string, mappings []specs.LinuxIDMapping, mountOpener MountOpener, sourceReadOnly, withHook, missingCanonical bool) {
	if os.Geteuid() != 0 {
		t.Skip("mount test requires root")
	}
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
		runtime.UnlockOSThread()
		t.Skipf("cannot create a mount namespace: %v", err)
	}
	// Exiting with the thread locked lets the runtime retire it instead of
	// returning this mount namespace to the scheduler.
	if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
		t.Skipf("cannot make the mount namespace private: %v", err)
	}
	root := t.TempDir()
	sourceDir := t.TempDir()
	if slices.Contains(options, "rro") {
		probe, err := openRecursiveReadOnlyMountForTest(sourceDir)
		if err != nil {
			if errors.Is(err, errRecursiveReadOnlyMountSetattr) && (errors.Is(err, unix.EINVAL) || errors.Is(err, unix.EPERM) || errors.Is(err, unix.ENOSYS)) {
				t.Skipf("scratch filesystem does not support recursive read-only mount_setattr: %v", err)
			}
			t.Fatalf("probing recursive read-only mount_setattr support on the scratch filesystem failed: %v", err)
		}
		if err := probe.Close(); err != nil {
			t.Fatalf("closing recursive read-only mount probe failed: %v", err)
		}
	}
	shiftedIDMapping := len(mappings) != 0 && mappings[0].ContainerID != mappings[0].HostID
	if len(mappings) != 0 {
		probeMount := specs.Mount{Source: sourceDir, Options: options, UIDMappings: mappings, GIDMappings: mappings}
		probe, err := openIDMappedMountForTest(&probeMount, specutils.OptionsToFlags(options)|unix.MS_BIND)
		if err != nil {
			if shiftedIDMapping && errors.Is(err, errIDMappingHelperStart) && errors.Is(err, unix.EPERM) {
				t.Skipf("parent namespace cannot create the shifted ID-mapping helper: %v", err)
			}
			if errors.Is(err, errIDMappedMountSetattr) && (errors.Is(err, unix.EINVAL) || errors.Is(err, unix.EPERM) || errors.Is(err, unix.ENOSYS)) {
				t.Skipf("scratch filesystem does not support ID-mapped mount_setattr: %v", err)
			}
			t.Fatalf("probing ID-mapped mount_setattr support on the scratch filesystem failed: %v", err)
		}
		if err := probe.Close(); err != nil {
			t.Fatalf("closing ID-mapped mount probe failed: %v", err)
		}
	}
	if err := os.WriteFile(filepath.Join(sourceDir, "card0"), []byte("card0"), 0644); err != nil {
		t.Fatalf("WriteFile(card0) failed: %v", err)
	}
	if withHook && !missingCanonical {
		if err := unix.Mkfifo(filepath.Join(sourceDir, "renderD128"), 0644); err != nil {
			t.Fatalf("Mkfifo(renderD128) failed: %v", err)
		}
	}
	if err := os.Symlink("card0", filepath.Join(sourceDir, "alias")); err != nil {
		t.Fatalf("Symlink(alias) failed: %v", err)
	}
	if err := os.WriteFile(filepath.Join(sourceDir, "nested"), nil, 0644); err != nil {
		t.Fatalf("WriteFile(nested) failed: %v", err)
	}
	if err := unix.Mount("/dev/null", filepath.Join(sourceDir, "nested"), "", unix.MS_BIND, ""); err != nil {
		t.Skipf("cannot bind the nested device: %v", err)
	}
	t.Cleanup(func() {
		unix.Unmount(filepath.Join(sourceDir, "nested"), unix.MNT_DETACH)
	})
	if sourceReadOnly {
		if err := unix.Mount(sourceDir, sourceDir, "", unix.MS_BIND|unix.MS_REC, ""); err != nil {
			t.Skipf("cannot self-bind the OCI source: %v", err)
		}
		if err := unix.Mount("", sourceDir, "", unix.MS_BIND|unix.MS_REMOUNT|unix.MS_RDONLY, ""); err != nil {
			t.Fatalf("remounting the OCI source read-only failed: %v", err)
		}
		t.Cleanup(func() {
			unix.Unmount(sourceDir, unix.MNT_DETACH)
		})
	}
	t.Cleanup(func() {
		unmountLayers(t, filepath.Join(root, "dev", "dri", "nested"))
		unmountLayers(t, filepath.Join(root, "dev", "dri"))
		unmountLayers(t, root)
		unix.Unmount("/dev", unix.MNT_DETACH)
		unix.Unmount("/sys", unix.MNT_DETACH)
	})
	hostDev := t.TempDir()
	if err := os.Mkdir(filepath.Join(hostDev, "dri"), 0755); err != nil {
		t.Fatalf("Mkdir(host dri) failed: %v", err)
	}
	if err := unix.Mknod(filepath.Join(hostDev, "dri", "renderD128"), unix.S_IFCHR|0600, int(unix.Mkdev(226, 128))); err != nil {
		if errors.Is(err, unix.EPERM) {
			t.Skip("creating device nodes requires host root")
		}
		t.Fatalf("Mknod(renderD128) failed: %v", err)
	}
	devChar := writeSysfsDevChar(t, "226:128", "renderD128", "nvidia")
	sysfs := filepath.Dir(filepath.Dir(devChar))
	if err := unix.Mount(sysfs, "/sys", "", unix.MS_BIND, ""); err != nil {
		t.Skipf("cannot bind the fake sysfs directory: %v", err)
	}
	if err := unix.Mount(hostDev, "/dev", "", unix.MS_BIND, ""); err != nil {
		t.Skipf("cannot bind the fake host dev directory: %v", err)
	}
	conf := &config.Config{NVProxy: true, NVProxyAllowedDriverCapabilities: "display", TestOnlyAllowRunAsCurrentUserWithoutChroot: true}
	mount := specs.Mount{
		Type:        "bind",
		Source:      sourceDir,
		Destination: "/dev/dri",
		Options:     options,
		UIDMappings: mappings,
		GIDMappings: mappings,
	}
	expectedUID := uint32(0)
	expectedGID := uint32(0)
	if len(mappings) != 0 {
		expectedUID = mappings[0].ContainerID
		expectedGID = mappings[0].ContainerID
	}
	if shiftedIDMapping {
		// Measure ownership through the same mapping without a staging view.
		idmappedSource, err := mountOpener(&mount, specutils.OptionsToFlags(options)|unix.MS_BIND)
		if err != nil {
			t.Fatalf("opening direct idmapped ownership control failed: %v", err)
		}
		controlPath := fmt.Sprintf("/proc/self/fd/%d/card0", idmappedSource.Fd())
		var controlStat unix.Stat_t
		if err := unix.Stat(controlPath, &controlStat); err != nil {
			idmappedSource.Close()
			t.Fatalf("Stat(direct idmapped card0) failed: %v", err)
		}
		expectedUID = controlStat.Uid
		expectedGID = controlStat.Gid
		if err := idmappedSource.Close(); err != nil {
			t.Fatalf("closing direct idmapped ownership control failed: %v", err)
		}
	}
	canonicalCharacter := withHook && specutils.IsIDMappedMount(mount)
	renderDevicePath := "/dev/gpu-render"
	if canonicalCharacter {
		renderDevicePath = "/dev/dri/renderD128"
	}
	spec := &specs.Spec{
		Root:    &specs.Root{Path: root},
		Process: &specs.Process{Env: []string{"NVIDIA_DRIVER_CAPABILITIES=all"}},
		Mounts:  []specs.Mount{mount},
		Linux: &specs.Linux{Devices: []specs.LinuxDevice{
			{Path: renderDevicePath, Type: "c", Major: 226, Minor: 128},
		}},
	}
	var reported []PreparedDevice
	var syncPrepared func(PreparedDeviceReport) error
	if withHook {
		if !canonicalCharacter {
			spec.Linux.Devices = append(spec.Linux.Devices, specs.LinuxDevice{Path: "/dev/dri/renderD128", Type: "p"})
		}
		hook := specs.Hook{Path: "/bin/true", Args: []string{"true"}}
		if shiftedIDMapping {
			hook.Path = filepath.Join(t.TempDir(), "check-idmapped-render-view.sh")
			hook.Args = []string{hook.Path}
			hook.Env = []string{"TEST_ROOT=" + root, fmt.Sprintf("WANT_OWNERSHIP=%d:%d", expectedUID, expectedGID), "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}
			script := "#!/bin/sh\nset -eu\ntest \"$(stat -c '%u:%g' \"$TEST_ROOT/dev/dri/card0\")\" = \"$WANT_OWNERSHIP\"\n"
			if err := os.WriteFile(hook.Path, []byte(script), 0755); err != nil {
				t.Fatalf("WriteFile(idmapped render hook) failed: %v", err)
			}
		}
		spec.Hooks = &specs.Hooks{CreateContainer: []specs.Hook{hook}}
		syncPrepared = func(report PreparedDeviceReport) error {
			reported = append(reported, report.Devices...)
			return nil
		}
	}
	rootfsConf := specutils.GoferMountConf{Lower: specutils.Lisafs, Upper: specutils.NoOverlay}
	mountConfs := []specutils.GoferMountConf{rootfsConf, rootfsConf}
	devRoot := DevGoferRoot{FD: -1}
	t.Cleanup(func() {
		if err := cleanupDevGoferRoot(&devRoot); err != nil {
			t.Errorf("cleaning up the dev gofer root failed: %v", err)
		}
	})
	if err := SetupRootFS(spec, conf, mountConfs, 0, &devRoot, mountOpener, nil, syncPrepared, "test", t.TempDir()); err != nil {
		t.Fatalf("SetupRootFS() with options %v failed: %v", options, err)
	}
	if withHook && len(reported) != 0 {
		t.Errorf("prepared-device report = %+v, want no FIFO-derived proxy rule", reported)
	}
	var st unix.Stat_t
	canonical := filepath.Join(devRoot.maskedRootPath, "dev", "dri", "renderD128")
	canonicalFD, err := unix.Openat(devRoot.FD, "dri/renderD128", unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("opening the canonical node through the dev root FD failed: %v", err)
	}
	if err := unix.Fstat(canonicalFD, &st); err != nil {
		unix.Close(canonicalFD)
		t.Fatalf("fstat(canonical node) failed: %v", err)
	}
	if err := unix.Close(canonicalFD); err != nil {
		t.Fatalf("closing the canonical node FD failed: %v", err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFCHR || unix.Major(st.Rdev) != 226 || unix.Minor(st.Rdev) != 128 {
		t.Errorf("canonical node is mode %#o device %d:%d, want character device 226:128", st.Mode, unix.Major(st.Rdev), unix.Minor(st.Rdev))
	}
	if withHook && !missingCanonical {
		for _, path := range []string{filepath.Join(sourceDir, "renderD128"), filepath.Join(root, "dev", "dri", "renderD128")} {
			var fifoStat unix.Stat_t
			if err := unix.Stat(path, &fifoStat); err != nil {
				t.Fatalf("stat(ordinary FIFO %q) failed: %v", path, err)
			}
			if fifoStat.Mode&unix.S_IFMT != unix.S_IFIFO {
				t.Errorf("ordinary OCI path %q has mode %#o, want FIFO", path, fifoStat.Mode)
			}
		}
	} else {
		if _, err := os.Lstat(filepath.Join(sourceDir, "renderD128")); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("Lstat(canonical in bind source) err = %v, want %v", err, os.ErrNotExist)
		}
		if _, err := os.Lstat(filepath.Join(root, "dev", "dri", "renderD128")); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("Lstat(canonical in ordinary OCI mount) err = %v, want %v", err, os.ErrNotExist)
		}
	}
	if data, err := os.ReadFile(filepath.Join(root, "dev", "dri", "card0")); err != nil || string(data) != "card0" {
		t.Errorf("ReadFile(card0) = %q, %v, want card0", data, err)
	}
	if len(mappings) != 0 {
		var ownership unix.Stat_t
		if err := unix.Stat(filepath.Join(root, "dev", "dri", "card0"), &ownership); err != nil {
			t.Fatalf("Stat(idmapped card0) failed: %v", err)
		}
		if ownership.Uid != expectedUID || ownership.Gid != expectedGID {
			t.Errorf("idmapped card0 ownership = %d:%d, want %d:%d", ownership.Uid, ownership.Gid, expectedUID, expectedGID)
		}
	}
	if target, err := os.Readlink(filepath.Join(root, "dev", "dri", "alias")); err != nil || target != "card0" {
		t.Errorf("Readlink(alias) = %q, %v, want card0", target, err)
	}
	nested := filepath.Join(root, "dev", "dri", "nested")
	if err := unix.Stat(nested, &st); err != nil {
		t.Fatalf("stat(nested mount) failed: %v", err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFCHR || unix.Major(st.Rdev) != 1 || unix.Minor(st.Rdev) != 3 {
		t.Errorf("nested mount is mode %#o device %d:%d, want character device 1:3", st.Mode, unix.Major(st.Rdev), unix.Minor(st.Rdev))
	}
	mountOptions := func(path string) []string {
		t.Helper()
		data, err := os.ReadFile("/proc/thread-self/mountinfo")
		if err != nil {
			t.Fatalf("reading thread-self mountinfo failed: %v", err)
		}
		var fields []string
		for _, line := range strings.Split(string(data), "\n") {
			candidate := strings.Fields(line)
			if len(candidate) >= 7 && candidate[4] == path {
				fields = candidate
			}
		}
		if fields == nil {
			t.Fatalf("mount %q is absent from thread-self mountinfo", path)
		}
		return strings.Split(fields[5], ",")
	}
	dri := filepath.Join(root, "dev", "dri")
	wantParentAccess := "rw"
	if slices.Contains(options, "ro") || slices.Contains(options, "rro") {
		wantParentAccess = "ro"
	}
	if got := mountOptions(dri); !slices.Contains(got, wantParentAccess) {
		t.Errorf("OCI directory options = %v, want %s", got, wantParentAccess)
	}
	if got := mountOptions(canonical); !slices.Contains(got, "rw") {
		t.Errorf("private canonical device mount is not writable: %v", got)
	}
	if got := mountOptions(canonical); slices.Contains(got, "nodev") {
		t.Errorf("canonical device mount is nodev: %v", got)
	}
	if specutils.IsIDMappedMount(mount) {
		if got := mountOptions(dri); !slices.Contains(got, "nodev") {
			t.Errorf("idmapped OCI directory is not nodev: %v", got)
		}
		if got := mountOptions(nested); !slices.Contains(got, "nodev") {
			t.Errorf("inherited nested mount did not receive recursive nodev: %v", got)
		}
	}
	if len(mappings) == 0 && slices.Contains(options, "rw") {
		created := filepath.Join(dri, "created")
		if err := os.WriteFile(created, []byte("created"), 0644); err != nil {
			t.Fatalf("creating a file in the writable OCI bind failed: %v", err)
		}
		if data, err := os.ReadFile(filepath.Join(sourceDir, "created")); err != nil || string(data) != "created" {
			t.Errorf("ReadFile(created in bind source) = %q, %v, want created", data, err)
		}
	}
	devFD := devRoot.FD
	devRootPath := devRoot.RootPath
	if devRootPath == "" {
		devRootPath = devRoot.maskedRootPath
	}
	if err := cleanupDevGoferRoot(&devRoot); err != nil {
		t.Errorf("cleaning up the dev gofer root failed: %v", err)
	}
	if err := unix.Fstat(devFD, &st); !errors.Is(err, unix.EBADF) {
		t.Errorf("fstat(dev root FD) after cleanup err = %v, want %v", err, unix.EBADF)
	}
	if _, err := os.Stat(devRootPath); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("Stat(dev root mountpoint) after cleanup err = %v, want %v", err, os.ErrNotExist)
	}
}

var mountSetattr = unix.MountSetattr

var errRecursiveReadOnlyMountSetattr = errors.New("recursive read-only mount_setattr")

// openRecursiveReadOnlyMountForTest returns a detached recursive read-only copy
// of the mount source.
func openRecursiveReadOnlyMountForTest(source string) (*os.File, error) {
	fd, err := unix.OpenTree(unix.AT_FDCWD, source, unix.OPEN_TREE_CLONE|unix.OPEN_TREE_CLOEXEC|unix.AT_RECURSIVE)
	if err != nil {
		return nil, fmt.Errorf("open_tree(%q): %w", source, err)
	}
	attr := &unix.MountAttr{Attr_set: unix.MOUNT_ATTR_RDONLY}
	if err := mountSetattr(fd, "", unix.AT_EMPTY_PATH|unix.AT_RECURSIVE, attr); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("%w on %q: %w", errRecursiveReadOnlyMountSetattr, source, err)
	}
	return os.NewFile(uintptr(fd), source), nil
}

// errIDMappedMountSetattr identifies the mount_setattr stage of the ID-mapping
// helper so the support probe does not mistake an earlier failure for an
// unsupported filesystem.
var errIDMappedMountSetattr = errors.New("ID-mapped mount_setattr")

// errIDMappingHelperStart identifies an ID-mapping failure before any mount
// operation begins.
var errIDMappingHelperStart = errors.New("ID-mapping helper start")

// startIDMappingHelperForTest starts a user namespace helper without performing
// any mount operation.
func startIDMappingHelperForTest(m *specs.Mount) (*os.Process, *os.File, error) {
	var uidMappings []syscall.SysProcIDMap
	for _, mapping := range m.UIDMappings {
		uidMappings = append(uidMappings, syscall.SysProcIDMap{ContainerID: int(mapping.ContainerID), HostID: int(mapping.HostID), Size: int(mapping.Size)})
	}
	var gidMappings []syscall.SysProcIDMap
	for _, mapping := range m.GIDMappings {
		gidMappings = append(gidMappings, syscall.SysProcIDMap{ContainerID: int(mapping.ContainerID), HostID: int(mapping.HostID), Size: int(mapping.Size)})
	}
	proc, err := os.StartProcess("/proc/self/exe", []string{"sandboxsetup_test[getUsernsFD]"}, &os.ProcAttr{Sys: &syscall.SysProcAttr{
		Cloneflags:  unix.CLONE_NEWUSER,
		UidMappings: uidMappings,
		GidMappings: gidMappings,
		Ptrace:      true,
		Pdeathsig:   syscall.SIGKILL,
	}})
	if err != nil {
		return nil, nil, errors.Join(errIDMappingHelperStart, err)
	}
	pidfdUsed := false
	proc.WithHandle(func(pidfd uintptr) {
		pidfdUsed = true
	})
	if !pidfdUsed {
		proc.Kill()
		proc.Wait()
		return nil, nil, errors.New("user namespace helper has no pidfd")
	}
	usernsFD, err := os.Open(fmt.Sprintf("/proc/%d/ns/user", proc.Pid))
	if err != nil {
		proc.Kill()
		proc.Wait()
		return nil, nil, fmt.Errorf("opening user namespace: %w", err)
	}
	if err := proc.Signal(syscall.Signal(0)); err != nil {
		usernsFD.Close()
		proc.Kill()
		proc.Wait()
		return nil, nil, fmt.Errorf("checking user namespace helper: %w", err)
	}
	return proc, usernsFD, nil
}

// stopIDMappingHelperForTest releases the helper namespace and process.
func stopIDMappingHelperForTest(proc *os.Process, usernsFD *os.File) {
	usernsFD.Close()
	proc.Kill()
	proc.Wait()
}

// openIDMappedMountForTest returns a detached idmapped copy of the mount source.
func openIDMappedMountForTest(m *specs.Mount, flags uint32) (*os.File, error) {
	proc, usernsFD, err := startIDMappingHelperForTest(m)
	if err != nil {
		return nil, err
	}
	defer stopIDMappingHelperForTest(proc, usernsFD)
	openTreeFlags := uint(unix.OPEN_TREE_CLONE | unix.OPEN_TREE_CLOEXEC)
	if flags&unix.MS_REC != 0 {
		openTreeFlags |= unix.AT_RECURSIVE
	}
	fd, err := unix.OpenTree(unix.AT_FDCWD, m.Source, openTreeFlags)
	if err != nil {
		return nil, fmt.Errorf("open_tree(%q): %w", m.Source, err)
	}
	setattrFlags := uint(unix.AT_EMPTY_PATH)
	if slices.Contains(m.Options, "ridmap") {
		setattrFlags |= unix.AT_RECURSIVE
	}
	attr := &unix.MountAttr{Attr_set: unix.MOUNT_ATTR_IDMAP, Userns_fd: uint64(usernsFD.Fd())}
	if err := mountSetattr(fd, "", setattrFlags, attr); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("%w on %q: %w", errIDMappedMountSetattr, m.Source, err)
	}
	return os.NewFile(uintptr(fd), m.Source), nil
}

// TestHostRenderNodeIsNvidia checks that the host check accepts a device
// number only when the host's render node file for it has that number and
// sysfs links the number to a render node bound to the nvidia driver. The test
// cannot create device files, so a symbolic link to /dev/null, character
// device 1 3, or to /dev/zero, character device 1 5, stands for the render
// node file dri/renderD3 of character device 1 3.
func TestHostRenderNodeIsNvidia(t *testing.T) {
	for _, c := range []struct {
		name string
		// devFile is the file that dri/renderD3 links to, or none if empty.
		devFile string
		// sysfsNumber is the device number that sysfs links to renderD3.
		sysfsNumber string
		driver      string
		want        bool
	}{
		{name: "nvidia render node", devFile: "/dev/null", sysfsNumber: "1:3", driver: "nvidia", want: true},
		{name: "render node of another driver", devFile: "/dev/null", sysfsNumber: "1:3", driver: "amdgpu", want: false},
		{name: "render node file with another number", devFile: "/dev/zero", sysfsNumber: "1:3", driver: "nvidia", want: false},
		{name: "no render node file", sysfsNumber: "1:3", driver: "nvidia", want: false},
		{name: "number missing from sysfs", devFile: "/dev/null", sysfsNumber: "1:4", driver: "nvidia", want: false},
	} {
		t.Run(c.name, func(t *testing.T) {
			devDir := t.TempDir()
			if err := os.Mkdir(filepath.Join(devDir, "dri"), 0755); err != nil {
				t.Fatalf("os.Mkdir failed: %v", err)
			}
			if c.devFile != "" {
				if err := os.Symlink(c.devFile, filepath.Join(devDir, "dri", "renderD3")); err != nil {
					t.Fatalf("os.Symlink failed: %v", err)
				}
			}
			devChar := writeSysfsDevChar(t, c.sysfsNumber, "renderD3", c.driver)
			if got := hostRenderNodeIsNvidia(devDir, devChar, 1, 3); got != c.want {
				t.Errorf("hostRenderNodeIsNvidia(1, 3) = %t, want %t", got, c.want)
			}
		})
	}
}

// TestHostDeviceHasNumber checks that a host path matches a device number only
// when it is the character device with that number. /dev/null is character
// device 1 3, and a regular file or a directory has device number 0 0.
func TestHostDeviceHasNumber(t *testing.T) {
	dir := t.TempDir()
	regularFile := filepath.Join(dir, "regular")
	if err := os.WriteFile(regularFile, nil, 0644); err != nil {
		t.Fatalf("os.WriteFile(%q) failed: %v", regularFile, err)
	}
	for _, c := range []struct {
		name         string
		path         string
		major, minor int64
		want         bool
	}{
		{name: "same number", path: "/dev/null", major: 1, minor: 3, want: true},
		{name: "other minor", path: "/dev/null", major: 1, minor: 5, want: false},
		{name: "other major", path: "/dev/null", major: 226, minor: 3, want: false},
		{name: "regular file", path: regularFile, major: 1, minor: 3, want: false},
		{name: "regular file numbered 0 0", path: regularFile, major: 0, minor: 0, want: false},
		{name: "directory numbered 0 0", path: dir, major: 0, minor: 0, want: false},
		{name: "missing path", path: "/dev/dri/renderD1048576", major: 1, minor: 3, want: false},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := hostDeviceHasNumber(c.path, c.major, c.minor); got != c.want {
				t.Errorf("hostDeviceHasNumber(%q, %d, %d) = %v, want %v", c.path, c.major, c.minor, got, c.want)
			}
		})
	}
}

// writeSysfsDevChar creates a sysfs tree in a temporary directory in which
// the dev/char link for the character device devNum leads to a device named
// nodeName whose parent device is bound to driver, or to no driver if driver
// is empty, and returns the path of the tree's dev/char directory.
func writeSysfsDevChar(t *testing.T, devNum, nodeName, driver string) string {
	t.Helper()
	sysfs := t.TempDir()
	addSysfsDevChar(t, sysfs, devNum, nodeName, driver)
	return filepath.Join(sysfs, "dev", "char")
}

// addSysfsDevChar adds one character-device link to an existing sysfs tree.
func addSysfsDevChar(t *testing.T, sysfs, devNum, nodeName, driver string) {
	t.Helper()
	gpu := filepath.Join(sysfs, "devices", "pci0000:00", "0000:00:1e.0")
	node := filepath.Join(gpu, "drm", nodeName)
	if err := os.MkdirAll(node, 0755); err != nil {
		t.Fatalf("os.MkdirAll(%q) failed: %v", node, err)
	}
	if err := os.Symlink("../../../0000:00:1e.0", filepath.Join(node, "device")); err != nil {
		t.Fatalf("os.Symlink failed: %v", err)
	}
	if driver != "" {
		if err := os.Symlink(filepath.Join("../../../bus/pci/drivers", driver), filepath.Join(gpu, "driver")); err != nil && !errors.Is(err, os.ErrExist) {
			t.Fatalf("os.Symlink failed: %v", err)
		}
	}
	devChar := filepath.Join(sysfs, "dev", "char")
	if err := os.MkdirAll(devChar, 0755); err != nil {
		t.Fatalf("os.MkdirAll(%q) failed: %v", devChar, err)
	}
	if err := os.Symlink(filepath.Join("../../devices/pci0000:00/0000:00:1e.0/drm", nodeName), filepath.Join(devChar, devNum)); err != nil {
		t.Fatalf("os.Symlink failed: %v", err)
	}
}

// TestSysfsDeviceIsNvidiaRenderNode checks that sysfs identifies a device
// number as an nvidia render node only when it links the number to a render
// node with that minor number whose device is bound to the nvidia driver,
// including for the minor numbers from 192 up that render nodes share with
// primary nodes.
func TestSysfsDeviceIsNvidiaRenderNode(t *testing.T) {
	for _, c := range []struct {
		name     string
		minor    int64
		nodeName string
		driver   string
		// linkedMinor is the minor number that the tree links, or minor if
		// it is 0.
		linkedMinor int64
		want        bool
	}{
		{name: "render node", minor: 128, nodeName: "renderD128", driver: "nvidia", want: true},
		{name: "render node with an extended minor", minor: 200, nodeName: "renderD200", driver: "nvidia", want: true},
		{name: "primary node with an extended minor", minor: 200, nodeName: "card200", driver: "nvidia", want: false},
		{name: "primary node", minor: 1, nodeName: "card1", driver: "nvidia", want: false},
		{name: "render node named for another minor", minor: 200, nodeName: "renderD201", driver: "nvidia", want: false},
		{name: "amdgpu", minor: 128, nodeName: "renderD128", driver: "amdgpu", want: false},
		{name: "i915", minor: 128, nodeName: "renderD128", driver: "i915", want: false},
		{name: "xe", minor: 128, nodeName: "renderD128", driver: "xe", want: false},
		{name: "driver name with nvidia prefix", minor: 128, nodeName: "renderD128", driver: "nvidia-foo", want: false},
		{name: "unbound device", minor: 128, nodeName: "renderD128", want: false},
		{name: "device number missing from sysfs", minor: 129, nodeName: "renderD128", driver: "nvidia", linkedMinor: 128, want: false},
	} {
		t.Run(c.name, func(t *testing.T) {
			linkedMinor := c.linkedMinor
			if linkedMinor == 0 {
				linkedMinor = c.minor
			}
			devChar := writeSysfsDevChar(t, fmt.Sprintf("226:%d", linkedMinor), c.nodeName, c.driver)
			if got := sysfsDeviceIsNvidiaRenderNode(devChar, 226, c.minor); got != c.want {
				t.Errorf("sysfsDeviceIsNvidiaRenderNode(226, %d) with %s bound to %q = %v, want %v", c.minor, c.nodeName, c.driver, got, c.want)
			}
		})
	}
}

func TestShouldExposeVFIODevice(t *testing.T) {
	tests := []struct {
		name string
		path string
		want bool
	}{
		{name: "vfio dir", path: "/dev/vfio/vfio", want: true},
		{name: "vfio group", path: "/dev/vfio/0", want: true},
		{name: "vfio dir itself", path: "/dev/vfio", want: true},
		{name: "not vfio", path: "/dev/sda", want: false},
		{name: "empty", path: "", want: false},
	}
	for _, tst := range tests {
		t.Run(tst.name, func(t *testing.T) {
			got := ShouldExposeVFIODevice(tst.path)
			if got != tst.want {
				t.Errorf("ShouldExposeVFIODevice(%q) = %v, want %v", tst.path, got, tst.want)
			}
		})
	}
}

func TestShouldExposeTpuDevice(t *testing.T) {
	tests := []struct {
		name string
		path string
		want bool
	}{
		// VFIO devices are always detected as TPU devices regardless of sysfs.
		{name: "vfio device", path: "/dev/vfio/0", want: true},
		{name: "vfio vfio", path: "/dev/vfio/vfio", want: true},
		{name: "not tpu", path: "/dev/sda", want: false},
		{name: "empty", path: "", want: false},
	}
	for _, tst := range tests {
		t.Run(tst.name, func(t *testing.T) {
			got := ShouldExposeTpuDevice(tst.path)
			if got != tst.want {
				t.Errorf("ShouldExposeTpuDevice(%q) = %v, want %v", tst.path, got, tst.want)
			}
		})
	}
}

func TestSafeSetupAndMoveMountDanglingSymlink(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatalf("filepath.EvalSymlinks(t.TempDir()) failed: %v", err)
	}
	src := filepath.Join(dir, "src")
	if err := os.WriteFile(src, nil, 0644); err != nil {
		t.Fatalf("os.WriteFile(%q) failed: %v", src, err)
	}
	srcFD, err := unix.OpenTree(unix.AT_FDCWD, src, unix.OPEN_TREE_CLONE|unix.OPEN_TREE_CLOEXEC)
	if err != nil {
		if errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EPERM) {
			t.Skipf("open_tree unavailable: %v", err)
		}
		t.Fatalf("unix.OpenTree(%q) failed: %v", src, err)
	}
	defer unix.Close(srcFD)

	missing := filepath.Join(dir, "missing")
	dst := filepath.Join(dir, "dst-dangling")
	if err := os.Symlink(missing, dst); err != nil {
		t.Fatalf("os.Symlink() failed: %v", err)
	}
	if err := safeSetupAndMoveMount(srcFD, src, dst, ""); err == nil {
		t.Errorf("safeSetupAndMoveMount(%q -> %q) unexpectedly succeeded", dst, missing)
	} else if errors.Is(err, unix.ENOSYS) || errors.Is(err, os.ErrPermission) {
		t.Fatalf("safeSetupAndMoveMount(%q -> %q) failed unexpectedly: %v", dst, missing, err)
	}
	if _, err := os.Lstat(missing); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("os.Lstat(%q) err = %v, want %v", missing, err, os.ErrNotExist)
	}
}

// TestResolveMountsSymlinkedRoot checks destination paths relative to the
// canonical root without performing mounts.
func TestResolveMountsSymlinkedRoot(t *testing.T) {
	parent := t.TempDir()
	realRoot := filepath.Join(parent, "real")
	if err := os.MkdirAll(filepath.Join(realRoot, "bind"), 0755); err != nil {
		t.Fatalf("creating real root bind directory failed: %v", err)
	}
	rootLink := filepath.Join(parent, "link")
	if err := os.Symlink(realRoot, rootLink); err != nil {
		t.Fatalf("creating root symlink failed: %v", err)
	}
	mounts := []specs.Mount{{Type: "bind", Source: "/source", Destination: "/bind"}}
	rootfsConf := specutils.GoferMountConf{Lower: specutils.Lisafs, Upper: specutils.NoOverlay}
	conf := &config.Config{TestOnlyAllowRunAsCurrentUserWithoutChroot: true}
	resolved, err := ResolveMounts(conf, mounts, rootLink, []specutils.GoferMountConf{rootfsConf, rootfsConf})
	if err != nil {
		t.Fatalf("ResolveMounts() with a symlinked root failed: %v", err)
	}
	if len(resolved) != 1 {
		t.Fatalf("ResolveMounts() returned %d mounts, want 1", len(resolved))
	}
	if got := resolved[0].Spec.Destination; got != "/bind" {
		t.Errorf("ResolveMounts() destination = %q, want /bind", got)
	}
}

// TestSetupMountsResolvesRootOncePerPhase checks that stable roots are
// canonicalized once for SetupMounts and once for ResolveMounts.
func TestSetupMountsResolvesRootOncePerPhase(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("mount test requires root")
	}
	runtime.LockOSThread()
	subtestTID := unix.Gettid()
	originalNamespaceFD := -1
	if subtestTID == unix.Getpid() {
		fd, err := unix.Open("/proc/thread-self/ns/mnt", unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Fatalf("opening the main thread mount namespace failed: %v", err)
		}
		originalNamespaceFD = fd
	}
	if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
		if originalNamespaceFD >= 0 {
			_ = unix.Close(originalNamespaceFD)
		}
		runtime.UnlockOSThread()
		t.Skipf("cannot create a mount namespace: %v", err)
	}
	if originalNamespaceFD >= 0 {
		t.Cleanup(func() {
			if err := unix.Setns(originalNamespaceFD, unix.CLONE_NEWNS); err != nil {
				t.Errorf("restoring the main thread mount namespace failed: %v", err)
			}
			if err := unix.Close(originalNamespaceFD); err != nil {
				t.Errorf("closing the main thread mount namespace FD failed: %v", err)
			}
		})
	}
	if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
		t.Skipf("cannot make the mount namespace private: %v", err)
	}
	parent := t.TempDir()
	realRoot := filepath.Join(parent, "real")
	if err := os.MkdirAll(realRoot, 0755); err != nil {
		t.Fatalf("creating real root failed: %v", err)
	}
	rootLink := filepath.Join(parent, "link")
	if err := os.Symlink(realRoot, rootLink); err != nil {
		t.Fatalf("creating root symlink failed: %v", err)
	}
	sourceA := t.TempDir()
	sourceB := t.TempDir()
	mounts := []specs.Mount{
		{Type: "bind", Source: sourceA, Destination: "/a", Options: []string{"bind"}},
		{Type: "bind", Source: sourceB, Destination: "/b", Options: []string{"bind"}},
	}
	conf := &config.Config{TestOnlyAllowRunAsCurrentUserWithoutChroot: true}
	rootfsConf := specutils.GoferMountConf{Lower: specutils.Lisafs, Upper: specutils.NoOverlay}
	mountConfs := []specutils.GoferMountConf{rootfsConf, rootfsConf, rootfsConf}
	oldEvalSymlinks := evalSymlinks
	calls := 0
	evalSymlinks = func(path string) (string, error) {
		calls++
		return oldEvalSymlinks(path)
	}
	t.Cleanup(func() { evalSymlinks = oldEvalSymlinks })
	if err := SetupMounts(conf, mounts, rootLink, "/proc", mountConfs, nil); err != nil {
		t.Fatalf("SetupMounts() failed: %v", err)
	}
	t.Cleanup(func() {
		unmountLayers(t, filepath.Join(realRoot, "a"))
		unmountLayers(t, filepath.Join(realRoot, "b"))
	})
	resolved, err := ResolveMounts(conf, mounts, rootLink, mountConfs)
	if err != nil {
		t.Fatalf("ResolveMounts() failed: %v", err)
	}
	if len(resolved) != 2 || resolved[0].Spec.Destination != "/a" || resolved[1].Spec.Destination != "/b" {
		t.Errorf("ResolveMounts() = %+v, want destinations /a and /b", resolved)
	}
	if calls != 2 {
		t.Errorf("root evaluations = %d, want one per mount phase, total 2", calls)
	}
	t.Logf("ROOT RESOLUTION COUNTS setup=1 resolve=1 total=%d", calls)
}

func TestResolveMountsNonDir(t *testing.T) {
	root := t.TempDir()
	dirDst := filepath.Join(root, "dir")
	if err := os.Mkdir(dirDst, 0755); err != nil {
		t.Fatalf("os.Mkdir(%q) failed: %v", dirDst, err)
	}
	fileDst := filepath.Join(root, "file")
	if err := os.WriteFile(fileDst, nil, 0644); err != nil {
		t.Fatalf("os.WriteFile(%q) failed: %v", fileDst, err)
	}
	erofsDst := filepath.Join(root, "erofs")
	if err := os.WriteFile(erofsDst, nil, 0644); err != nil {
		t.Fatalf("os.WriteFile(%q) failed: %v", erofsDst, err)
	}
	fifoDst := filepath.Join(root, "fifo")
	if err := unix.Mkfifo(fifoDst, 0644); err != nil {
		t.Fatalf("unix.Mkfifo(%q) failed: %v", fifoDst, err)
	}
	if err := os.Symlink("/file", filepath.Join(root, "file-link")); err != nil {
		t.Fatalf("os.Symlink failed: %v", err)
	}
	if err := os.Symlink("/dir", filepath.Join(root, "dir-link")); err != nil {
		t.Fatalf("os.Symlink failed: %v", err)
	}

	mounts := []specs.Mount{
		{Type: "bind", Source: "/src/dir", Destination: "/dir"},
		{Type: "bind", Source: "/src/file", Destination: "/file"},
		{Type: "tmpfs", Destination: "/tmp"},
		{Type: "bind", Source: "/src/erofs", Destination: "/erofs"},
		{Type: "bind", Source: "/src/file", Destination: "/file-link"},
		{Type: "bind", Source: "/src/dir", Destination: "/dir-link"},
		{Type: "bind", Source: "/src/fifo", Destination: "/fifo"},
	}
	mountConfs := []specutils.GoferMountConf{
		{Lower: specutils.Lisafs, Upper: specutils.NoOverlay}, // rootfs
		{Lower: specutils.Lisafs, Upper: specutils.NoOverlay},
		{Lower: specutils.Lisafs, Upper: specutils.NoOverlay},
		{Lower: specutils.Erofs, Upper: specutils.NoOverlay},
		{Lower: specutils.Lisafs, Upper: specutils.MemoryOverlay},
		{Lower: specutils.Lisafs, Upper: specutils.NoOverlay},
		{Lower: specutils.Lisafs, Upper: specutils.NoOverlay},
	}

	// /erofs is a file too, but the gofer does not serve it.
	wantNonDir := []bool{false, true, false, false, true, false, true}
	wantDst := []string{"/dir", "/file", "/tmp", "/erofs", "/file", "/dir", "/fifo"}
	for _, withoutChroot := range []bool{false, true} {
		conf := &config.Config{TestOnlyAllowRunAsCurrentUserWithoutChroot: withoutChroot}
		resolved, err := ResolveMounts(conf, mounts, root, mountConfs)
		if err != nil {
			t.Fatalf("ResolveMounts(withoutChroot=%t) failed: %v", withoutChroot, err)
		}
		if len(resolved) != len(mounts) {
			t.Fatalf("ResolveMounts(withoutChroot=%t) returned %d mounts, want %d", withoutChroot, len(resolved), len(mounts))
		}
		for i, m := range resolved {
			if m.NonDir != wantNonDir[i] {
				t.Errorf("ResolveMounts(withoutChroot=%t): mount %d at %q has NonDir = %t, want %t", withoutChroot, i, mounts[i].Destination, m.NonDir, wantNonDir[i])
			}
			if m.Spec.Destination != wantDst[i] {
				t.Errorf("ResolveMounts(withoutChroot=%t): mount %d at %q has destination %q, want %q", withoutChroot, i, mounts[i].Destination, m.Spec.Destination, wantDst[i])
			}
		}
	}
}

func TestWriteReadMounts(t *testing.T) {
	var fds [2]int
	if err := unix.Pipe(fds[:]); err != nil {
		t.Fatalf("unix.Pipe() failed: %v", err)
	}
	r := os.NewFile(uintptr(fds[0]), "mounts read")
	defer r.Close()

	want := []specutils.ResolvedMount{
		{Spec: specs.Mount{Type: "bind", Source: "/src", Destination: "/dst", Options: []string{"ro"}}},
		{Spec: specs.Mount{Type: "tmpfs", Destination: "/tmp"}},
		{Spec: specs.Mount{Type: "bind", Source: "/file", Destination: "/file"}, NonDir: true},
	}
	errCh := make(chan error, 1)
	go func() {
		errCh <- WriteMounts(fds[1], want)
	}()

	got, err := specutils.ReadMounts(r)
	if err != nil {
		t.Fatalf("ReadMounts() failed: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("WriteMounts() failed: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("ReadMounts() = %+v, want %+v", got, want)
	}
}

func TestLockedMountFlags(t *testing.T) {
	const atimeMask = unix.MS_NOATIME | unix.MS_RELATIME | unix.MS_STRICTATIME
	for _, tc := range []struct {
		name        string
		flags       uint32
		statfsFlags int64
		want        uint32
		wantAttr    uint64
	}{
		{
			name:     "strictatime mount kept",
			want:     unix.MS_STRICTATIME,
			wantAttr: unix.MOUNT_ATTR_STRICTATIME,
		},
		{
			name:        "relatime mount kept",
			statfsFlags: unix.ST_RELATIME,
			want:        unix.MS_RELATIME,
			wantAttr:    unix.MOUNT_ATTR_RELATIME,
		},
		{
			name:        "noatime mount kept",
			statfsFlags: unix.ST_NOATIME,
			want:        unix.MS_NOATIME,
			wantAttr:    unix.MOUNT_ATTR_NOATIME,
		},
		{
			name:        "nodiratime without atime flag keeps noatime",
			flags:       unix.MS_BIND | unix.MS_REC | unix.MS_NOSUID | unix.MS_NODIRATIME,
			statfsFlags: unix.ST_NOATIME,
			want:        unix.MS_NOATIME,
			wantAttr:    unix.MOUNT_ATTR_NOSUID | unix.MOUNT_ATTR_NOATIME | unix.MOUNT_ATTR_NODIRATIME,
		},
		{
			name:        "strictatime replaces relatime",
			flags:       unix.MS_STRICTATIME,
			statfsFlags: unix.ST_RELATIME,
			want:        0,
			wantAttr:    unix.MOUNT_ATTR_STRICTATIME,
		},
		{
			name:        "strictatime replaces noatime",
			flags:       unix.MS_STRICTATIME,
			statfsFlags: unix.ST_NOATIME,
			want:        0,
			wantAttr:    unix.MOUNT_ATTR_STRICTATIME,
		},
		{
			name:        "relatime replaces noatime",
			flags:       unix.MS_RELATIME,
			statfsFlags: unix.ST_NOATIME,
			want:        0,
			wantAttr:    unix.MOUNT_ATTR_RELATIME,
		},
		{
			name:        "noatime replaces relatime",
			flags:       unix.MS_NOATIME,
			statfsFlags: unix.ST_RELATIME,
			want:        0,
			wantAttr:    unix.MOUNT_ATTR_NOATIME,
		},
		{
			name:        "other flags kept with explicit atime",
			flags:       unix.MS_STRICTATIME,
			statfsFlags: unix.ST_RDONLY | unix.ST_NOEXEC | unix.ST_NODEV | unix.ST_NODIRATIME | unix.ST_RELATIME,
			want:        unix.MS_RDONLY | unix.MS_NOEXEC | unix.MS_NODEV | unix.MS_NODIRATIME,
			wantAttr:    unix.MOUNT_ATTR_RDONLY | unix.MOUNT_ATTR_NOEXEC | unix.MOUNT_ATTR_NODEV | unix.MOUNT_ATTR_NODIRATIME | unix.MOUNT_ATTR_STRICTATIME,
		},
		{
			name:        "ST_NOSUID not kept",
			statfsFlags: unix.ST_NOSUID,
			want:        unix.MS_STRICTATIME,
			wantAttr:    unix.MOUNT_ATTR_STRICTATIME,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := lockedMountFlags(tc.flags, tc.statfsFlags)
			if got != tc.want {
				t.Errorf("lockedMountFlags(%#x, %#x) = %#x, want %#x", tc.flags, tc.statfsFlags, got, tc.want)
			}
			if n := bits.OnesCount32((tc.flags | got) & atimeMask); n != 1 {
				t.Errorf("flags %#x | locked %#x has %d atime flags, want 1", tc.flags, got, n)
			}
			attrSet, attrClr := msFlagsToMountAttr(tc.flags | got)
			if attrSet != tc.wantAttr {
				t.Errorf("msFlagsToMountAttr(%#x) attrSet = %#x, want %#x", tc.flags|got, attrSet, tc.wantAttr)
			}
			if attrClr != unix.MOUNT_ATTR__ATIME {
				t.Errorf("msFlagsToMountAttr(%#x) attrClr = %#x, want %#x", tc.flags|got, attrClr, unix.MOUNT_ATTR__ATIME)
			}
		})
	}
}
