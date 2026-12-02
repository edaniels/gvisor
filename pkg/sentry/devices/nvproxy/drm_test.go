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

package nvproxy

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/devutil"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/lisafs"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/sentry/devices/nvproxy/nvconf"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/unet"
	"gvisor.dev/gvisor/pkg/usermem"
	"gvisor.dev/gvisor/runsc/config"
	fsgofer "gvisor.dev/gvisor/runsc/gofer/fs"
)

// drmFakeHost is a host nvidia-drm render node that tests put in place of the
// host's with useDRMFakeHost.
type drmFakeHost struct {
	strs       [len(drmVersionStrings)]string
	versionErr error
	devInfo    []byte
	args       [][]byte
	cmds       []uint32
	hostFDs    []int32
}

// ioctl is drmHostIoctl for h. It writes VERSION strings through
// /proc/self/mem, as the host writes to the buffers at their addresses.
func (h *drmFakeHost) ioctl(hostFD int32, cmd uint32, buf []byte) (uintptr, error) {
	h.args = append(h.args, slices.Clone(buf))
	h.cmds = append(h.cmds, cmd)
	h.hostFDs = append(h.hostFDs, hostFD)
	if uint32(len(buf)) != linux.IOC_SIZE(cmd) {
		return 0, unix.EFAULT
	}
	switch {
	case cmd == drmIoctlModeGetResources:
		return 0, unix.EACCES
	case cmd == drmIoctlVersion:
		if h.versionErr != nil {
			return 0, h.versionErr
		}
		mem, err := os.OpenFile("/proc/self/mem", os.O_RDWR, 0)
		if err != nil {
			return 0, err
		}
		defer mem.Close()
		for i, v := range []uint32{1, 2, 3} {
			hostarch.ByteOrder.PutUint32(buf[4*i:], v)
		}
		for i, s := range drmVersionStrings {
			copyLen := min(uint64(len(h.strs[i])), hostarch.ByteOrder.Uint64(buf[s.lenOff:]))
			ptr := hostarch.ByteOrder.Uint64(buf[s.ptrOff:])
			if copyLen != 0 && ptr != 0 {
				if _, err := mem.WriteAt([]byte(h.strs[i][:copyLen]), int64(ptr)); err != nil {
					return 0, unix.EFAULT
				}
			}
			hostarch.ByteOrder.PutUint64(buf[s.lenOff:], uint64(len(h.strs[i])))
		}
		return 0, nil
	case linux.IOC_NR(cmd) == drmNvGetDevInfoNr:
		copy(buf, h.devInfo)
		return 0, nil
	}
	return 0, unix.ENOTTY
}

const drmTestMinor = 128

// useDRMFakeHost makes host stand in for every host render node until the test
// ends and creates a host render node file for nvproxy to open.
func useDRMFakeHost(t *testing.T, host *drmFakeHost) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "dri"), 0755); err != nil {
		t.Fatalf("Mkdir failed: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "dri", fmt.Sprintf("renderD%d", drmTestMinor)), nil, 0644); err != nil {
		t.Fatalf("WriteFile failed: %v", err)
	}
	prevIoctl, prevDir, prevFstat := drmHostIoctl, drmHostDevDir, drmHostFstat
	drmHostIoctl, drmHostDevDir = host.ioctl, dir
	drmHostFstat = func(fd int, stat *unix.Stat_t) error {
		stat.Mode = unix.S_IFCHR | 0600
		stat.Rdev = unix.Mkdev(linux.DRM_MAJOR, drmTestMinor)
		return nil
	}
	t.Cleanup(func() {
		drmHostIoctl, drmHostDevDir, drmHostFstat = prevIoctl, prevDir, prevFstat
	})
	return dir
}

// startDRMTestGofer serves root over a new lisafs connection and returns the
// client socket and a cleanup function.
func startDRMTestGofer(t *testing.T, root string) (int, func()) {
	t.Helper()
	return startDRMTestGoferWithHostFIFO(t, root, config.HostFifoNone)
}

// startDRMTestGoferWithHostFIFO serves root with hostFifo as its FIFO policy.
func startDRMTestGoferWithHostFIFO(t *testing.T, root string, hostFifo config.HostFifo) (int, func()) {
	t.Helper()
	if err := fsgofer.OpenProcSelfFD("/proc/self/fd"); err != nil {
		t.Fatalf("OpenProcSelfFD() failed: %v", err)
	}
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("Socketpair() failed: %v", err)
	}
	socket, err := unet.NewSocket(fds[1])
	if err != nil {
		unix.Close(fds[0])
		unix.Close(fds[1])
		t.Fatalf("NewSocket() failed: %v", err)
	}
	server := lisafs.NewServer()
	connImpl := fsgofer.NewConnectionImpl(&fsgofer.Config{HostFifo: hostFifo})
	conn, err := server.CreateConnection(socket, root, fsgofer.ConnectionOpts(false), connImpl)
	if err != nil {
		socket.Close()
		server.Destroy()
		unix.Close(fds[0])
		t.Fatalf("CreateConnection() failed: %v", err)
	}
	server.StartConnection(conn)
	return fds[0], func() {
		socket.Close()
		server.Wait()
		server.Destroy()
	}
}

// countDRMOpenFDsToPath returns the number of this process's FDs that point to
// path. The test gofer server runs in this process.
func countDRMOpenFDsToPath(t *testing.T, path string) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatalf("ReadDir(/proc/self/fd) failed: %v", err)
	}
	count := 0
	for _, entry := range entries {
		target, err := os.Readlink(filepath.Join("/proc/self/fd", entry.Name()))
		if err == nil && target == path {
			count++
		}
	}
	return count
}

func drmNvidiaHost() *drmFakeHost {
	return &drmFakeHost{strs: [3]string{"nvidia-drm", "20160202", "NVIDIA DRM driver"}}
}

func newDRMTestNvproxy(t *testing.T, version nvconf.DriverVersion) *nvproxy {
	t.Helper()
	Init()
	entry, ok := abis[version]
	if !ok {
		t.Fatalf("driver %v has no ABI", version)
	}
	return &nvproxy{abi: entry.cons(), capsEnabled: nvconf.CapGraphics | nvconf.CapDisplay}
}

// setDRMRenderClientForTest authorizes devClient for minor in a test device.
func setDRMRenderClientForTest(nvp *nvproxy, minor uint32, devClient *devutil.GoferClient) {
	nvp.fdsMu.Lock()
	defer nvp.fdsMu.Unlock()
	nvp.renderClients = map[uint32]map[*devutil.GoferClient]struct{}{
		minor: {devClient: {}},
	}
}

func openDRMRenderNodeFile(t *testing.T, ctx context.Context, nvp *nvproxy, minor, flags uint32) (*vfs.FileDescription, error) {
	t.Helper()
	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("VFS init failed: %v", err)
	}
	vd := vfsObj.NewAnonVirtualDentry("drm_test")
	defer vd.DecRef(ctx)
	dev := &drmRenderDevice{nvp: nvp, minor: minor}
	if devClient := devutil.GoferClientFromContext(ctx); devClient != nil {
		setDRMRenderClientForTest(nvp, minor, devClient)
	}
	return dev.Open(ctx, vd.Mount(), vd.Dentry(), vfs.OpenOptions{Flags: flags})
}

func openDRMRenderNode(t *testing.T, ctx context.Context, nvp *nvproxy, minor uint32) (*drmRenderFD, error) {
	t.Helper()
	file, err := openDRMRenderNodeFile(t, ctx, nvp, minor, linux.O_RDWR)
	if err != nil {
		return nil, err
	}
	t.Cleanup(func() { file.DecRef(ctx) })
	return file.Impl().(*drmRenderFD), nil
}

func drmTestIoctl(ctx context.Context, fd *drmRenderFD, mem []byte, cmd uint32, addr uintptr) error {
	args := arch.SyscallArguments{{}, {Value: uintptr(cmd)}, {Value: addr}}
	_, err := fd.Ioctl(ctx, &usermem.BytesIO{Bytes: mem}, 0, args)
	return err
}

func drmIOC(dir, nr, size uint32) uint32 {
	return dir<<linux.IOC_DIRSHIFT | uint32('d')<<linux.IOC_TYPESHIFT | nr<<linux.IOC_NRSHIFT | size<<linux.IOC_SIZESHIFT
}

func TestDRMIoctlNumbers(t *testing.T) {
	rw := uint32(linux.IOC_READ | linux.IOC_WRITE)
	for _, c := range []struct {
		name string
		got  uint32
		want uint32
	}{
		{"DRM_IOCTL_VERSION", drmIoctlVersion, drmIOC(rw, 0x00, 64)},
		{"DRM_IOCTL_MODE_GETRESOURCES", drmIoctlModeGetResources, drmIOC(rw, 0xa0, 64)},
		{"DRM_IOCTL_GET_CAP", drmIoctlGetCap, drmIOC(rw, 0x0c, 16)},
		{"DRM_IOCTL_NVIDIA_GET_DEV_INFO", (&drmABI{devInfoSize: 36}).getDevInfoCmd(), drmIOC(rw, 0x43, 36)},
	} {
		if c.got != c.want {
			t.Errorf("%s = %#x, want %#x", c.name, c.got, c.want)
		}
	}
}

func TestDRMOpensOnlyNvidiaDRM(t *testing.T) {
	for _, c := range []struct {
		name       string
		driver     string
		flags      uint32
		versionErr error
		want       error
	}{
		{name: "nvidia-drm", driver: "nvidia-drm"},
		{name: "amdgpu", driver: "amdgpu", want: linuxerr.ENXIO},
		{name: "i915", driver: "i915", want: linuxerr.ENXIO},
		{name: "xe", driver: "xe", want: linuxerr.ENXIO},
		{name: "longer name with the same prefix", driver: "nvidia-drm-x", want: linuxerr.ENXIO},
		{name: "DRM_IOCTL_VERSION fails", driver: "nvidia-drm", versionErr: unix.ENOTTY, want: linuxerr.ENXIO},
		{name: "nvidia-drm with O_DIRECT", driver: "nvidia-drm", flags: linux.O_RDWR | linux.O_DIRECT, want: linuxerr.EINVAL},
		{name: "other driver with O_DIRECT", driver: "amdgpu", flags: linux.O_RDWR | linux.O_DIRECT, want: linuxerr.ENXIO},
	} {
		t.Run(c.name, func(t *testing.T) {
			host := drmNvidiaHost()
			host.strs[0] = c.driver
			host.versionErr = c.versionErr
			useDRMFakeHost(t, host)
			ctx := contexttest.Context(t)
			nvp := newDRMTestNvproxy(t, nvconf.NewDriverVersion(570, 195, 3))
			flags := c.flags
			if flags == 0 {
				flags = linux.O_RDWR
			}
			file, err := openDRMRenderNodeFile(t, ctx, nvp, drmTestMinor, flags)
			if file != nil {
				file.DecRef(ctx)
			}
			if err != c.want {
				t.Fatalf("Open() of driver %q = %v, want %v", c.driver, err, c.want)
			}
			wantHostIoctls := 1
			if c.driver == drmNvidiaDriverName && c.versionErr == nil {
				wantHostIoctls = 2
			}
			if len(host.hostFDs) != wantHostIoctls {
				t.Fatalf("host got %d ioctls, want %d", len(host.hostFDs), wantHostIoctls)
			}
			hostFD := host.hostFDs[0]
			if _, err := unix.FcntlInt(uintptr(hostFD), unix.F_GETFD, 0); err != unix.EBADF {
				t.Errorf("host FD %d remains open, F_GETFD = %v, want EBADF", hostFD, err)
			}
		})
	}
}

// TestDRMRejectedGoferOpenClosesHostFDs checks that a post-open rejection
// closes the donated FD and its gofer copy.
func TestDRMRejectedGoferOpenClosesHostFDs(t *testing.T) {
	host := drmNvidiaHost()
	root := useDRMFakeHost(t, host)
	ctx := contexttest.Context(t)
	serverFD, stopGofer := startDRMTestGofer(t, root)
	devClient, err := devutil.NewGoferClient(ctx, "drm-rejected-open-test", serverFD)
	if err != nil {
		stopGofer()
		t.Fatalf("NewGoferClient() failed: %v", err)
	}
	defer func() {
		devClient.Close()
		stopGofer()
	}()
	ctx = context.WithValue(ctx, devutil.CtxDevGoferClient, devClient)
	nvp := newDRMTestNvproxy(t, nvconf.NewDriverVersion(570, 195, 3))
	nvp.useDevGofer = true
	renderPath := filepath.Join(root, "dri", "renderD128")
	if got := countDRMOpenFDsToPath(t, renderPath); got != 0 {
		t.Fatalf("%d render FDs are open before Open(), want 0", got)
	}
	file, err := openDRMRenderNodeFile(t, ctx, nvp, drmTestMinor, linux.O_RDWR|linux.O_DIRECT)
	if file != nil {
		file.DecRef(ctx)
		t.Fatal("Open(O_DIRECT) returned a file, want EINVAL")
	}
	if err != linuxerr.EINVAL {
		t.Fatalf("Open(O_DIRECT) = %v, want EINVAL", err)
	}
	if len(host.hostFDs) != 2 {
		t.Fatalf("host got %d ioctls, want 2", len(host.hostFDs))
	}
	if got := countDRMOpenFDsToPath(t, renderPath); got != 0 {
		t.Errorf("%d render FDs remain after rejected Open(), want 0", got)
	}
}

// TestAnyDRMRenderDevicesOpen checks live render-FD accounting through open
// and close without relying on a container spec.
func TestAnyDRMRenderDevicesOpen(t *testing.T) {
	Init()
	host := drmNvidiaHost()
	useDRMFakeHost(t, host)
	ctx := contexttest.Context(t)
	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("VFS init failed: %v", err)
	}
	if _, err := Register(vfsObj, &Options{
		DriverVersion: nvconf.NewDriverVersion(570, 195, 3),
		DriverCaps:    nvconf.CapGraphics | nvconf.CapDisplay,
		HostSettings:  &nvconf.HostSettings{},
	}); err != nil {
		t.Fatalf("Register() failed: %v", err)
	}
	if AnyDRMRenderDevicesOpen(vfsObj) {
		t.Fatal("AnyDRMRenderDevicesOpen() = true before open, want false")
	}
	vd := vfsObj.NewAnonVirtualDentry("drm_live_fd_test")
	defer vd.DecRef(ctx)
	nvp := nvproxyFromVFS(vfsObj)
	dev := &drmRenderDevice{nvp: nvp, minor: drmTestMinor}
	file, err := dev.Open(ctx, vd.Mount(), vd.Dentry(), vfs.OpenOptions{Flags: linux.O_RDWR})
	if err != nil {
		t.Fatalf("Open() failed: %v", err)
	}
	if !AnyDRMRenderDevicesOpen(vfsObj) {
		t.Fatal("AnyDRMRenderDevicesOpen() = false after open, want true")
	}
	file.DecRef(ctx)
	if AnyDRMRenderDevicesOpen(vfsObj) {
		t.Fatal("AnyDRMRenderDevicesOpen() = true after close, want false")
	}
}

// TestDRMGoferDriverChangeRejected checks that every dev-gofer open validates
// the driver bound to its new host file description.
func TestDRMGoferDriverChangeRejected(t *testing.T) {
	host := drmNvidiaHost()
	root := useDRMFakeHost(t, host)
	ctx := contexttest.Context(t)
	serverFD, stopGofer := startDRMTestGofer(t, root)
	devClient, err := devutil.NewGoferClient(ctx, "drm-driver-check-cache-test", serverFD)
	if err != nil {
		stopGofer()
		t.Fatalf("NewGoferClient() failed: %v", err)
	}
	defer func() {
		devClient.Close()
		stopGofer()
	}()
	ctx = context.WithValue(ctx, devutil.CtxDevGoferClient, devClient)
	nvp := newDRMTestNvproxy(t, nvconf.NewDriverVersion(570, 195, 3))
	nvp.useDevGofer = true
	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("VFS init failed: %v", err)
	}
	vd := vfsObj.NewAnonVirtualDentry("drm_driver_check_cache_test")
	defer vd.DecRef(ctx)
	dev := &drmRenderDevice{nvp: nvp, minor: drmTestMinor}
	setDRMRenderClientForTest(nvp, drmTestMinor, devClient)
	file, err := dev.Open(ctx, vd.Mount(), vd.Dentry(), vfs.OpenOptions{Flags: linux.O_RDWR})
	if err != nil {
		t.Fatalf("first Open() failed: %v", err)
	}
	file.DecRef(ctx)
	host.strs[0] = "amdgpu"
	file, err = dev.Open(ctx, vd.Mount(), vd.Dentry(), vfs.OpenOptions{Flags: linux.O_RDWR})
	if file != nil {
		file.DecRef(ctx)
		t.Fatal("second Open() after backing driver change succeeded, want ENXIO")
	}
	if !linuxerr.Equals(linuxerr.ENXIO, err) {
		t.Fatalf("second Open() after backing driver change = %v, want ENXIO", err)
	}
	if len(host.hostFDs) != 3 {
		t.Errorf("host got %d validation ioctls, want 3", len(host.hostFDs))
	}
}

func TestDRMRenderNodeHostOpenFlags(t *testing.T) {
	const otherFlags = unix.O_APPEND | unix.O_DSYNC
	for _, c := range []struct {
		name  string
		flags uint32
	}{
		{name: "O_RDONLY", flags: linux.O_RDONLY},
		{name: "O_WRONLY", flags: linux.O_WRONLY},
		{name: "O_RDWR", flags: linux.O_RDWR},
		{name: "O_RDWR with other flags", flags: linux.O_RDWR | linux.O_APPEND | linux.O_NONBLOCK | linux.O_DSYNC},
	} {
		t.Run(c.name, func(t *testing.T) {
			useDRMFakeHost(t, drmNvidiaHost())
			ctx := contexttest.Context(t)
			file, err := openDRMRenderNodeFile(t, ctx, newDRMTestNvproxy(t, nvconf.NewDriverVersion(570, 195, 3)), drmTestMinor, c.flags)
			if err != nil {
				t.Fatalf("Open failed: %v", err)
			}
			defer file.DecRef(ctx)
			hostFD := file.Impl().(*drmRenderFD).hostFD
			hostFlags, err := unix.FcntlInt(uintptr(hostFD), unix.F_GETFL, 0)
			if err != nil {
				t.Fatalf("F_GETFL failed: %v", err)
			}
			if got, want := hostFlags&unix.O_ACCMODE, int(c.flags&unix.O_ACCMODE); got != want {
				t.Errorf("host access mode = %#o, want %#o", got, want)
			}
			if hostFlags&unix.O_NONBLOCK == 0 {
				t.Error("host file is not nonblocking")
			}
			if got := hostFlags & otherFlags; got != 0 {
				t.Errorf("host file has flags %#o of the application's open", got)
			}
			fdFlags, err := unix.FcntlInt(uintptr(hostFD), unix.F_GETFD, 0)
			if err != nil {
				t.Fatalf("F_GETFD failed: %v", err)
			}
			if fdFlags&unix.FD_CLOEXEC == 0 {
				t.Errorf("host FD is not close-on-exec")
			}
		})
	}
}

func TestDRMRenderNodeSetStatusFlags(t *testing.T) {
	useDRMFakeHost(t, drmNvidiaHost())
	ctx := contexttest.Context(t)
	file, err := openDRMRenderNodeFile(t, ctx, newDRMTestNvproxy(t, nvconf.NewDriverVersion(570, 195, 3)), drmTestMinor, linux.O_RDWR)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer file.DecRef(ctx)
	creds := auth.CredentialsFromContext(ctx)
	const acceptedFlags = linux.O_APPEND | linux.O_NONBLOCK
	if err := file.SetStatusFlags(ctx, creds, acceptedFlags); err != nil {
		t.Fatalf("SetStatusFlags(%#o) failed: %v", acceptedFlags, err)
	}
	if got := file.StatusFlags() & acceptedFlags; got != acceptedFlags {
		t.Errorf("status flags = %#o, want accepted flags %#o", got, acceptedFlags)
	}
	if err := file.SetStatusFlags(ctx, creds, linux.O_DIRECT); err != linuxerr.EINVAL {
		t.Errorf("SetStatusFlags(O_DIRECT) = %v, want EINVAL", err)
	}
	if got := file.StatusFlags() & (acceptedFlags | linux.O_DIRECT); got != acceptedFlags {
		t.Errorf("status flags after O_DIRECT = %#o, want unchanged accepted flags %#o", got, acceptedFlags)
	}
}

func TestDRMRenderNodeOpenExclusive(t *testing.T) {
	host := drmNvidiaHost()
	useDRMFakeHost(t, host)
	ctx := contexttest.Context(t)
	nvp := newDRMTestNvproxy(t, nvconf.NewDriverVersion(570, 195, 3))
	file, err := openDRMRenderNodeFile(t, ctx, nvp, drmTestMinor, linux.O_RDWR|linux.O_EXCL)
	if file != nil {
		defer file.DecRef(ctx)
	}
	if err != linuxerr.EBUSY {
		t.Errorf("Open(O_EXCL) = %v, want EBUSY", err)
	}
	if len(host.args) != 0 {
		t.Errorf("host got %d ioctls, want none", len(host.args))
	}
}

type drmReadResult struct {
	n   int64
	err error
}

func TestDRMRenderNodeReadReturnsWouldBlock(t *testing.T) {
	reads := []struct {
		name string
		read func(*vfs.FileDescription, context.Context, usermem.IOSequence) (int64, error)
	}{
		{name: "Read", read: func(file *vfs.FileDescription, ctx context.Context, dst usermem.IOSequence) (int64, error) {
			return file.Read(ctx, dst, vfs.ReadOptions{})
		}},
		{name: "PRead", read: func(file *vfs.FileDescription, ctx context.Context, dst usermem.IOSequence) (int64, error) {
			return file.PRead(ctx, dst, 0, vfs.ReadOptions{})
		}},
	}
	opens := []struct {
		name  string
		flags uint32
	}{
		{name: "default_flags", flags: linux.O_RDWR},
		{name: "nonblocking", flags: linux.O_RDWR | linux.O_NONBLOCK},
	}
	for _, open := range opens {
		for _, read := range reads {
			t.Run(open.name+"/"+read.name, func(t *testing.T) {
				useDRMFakeHost(t, drmNvidiaHost())
				ctx := contexttest.Context(t)
				file, err := openDRMRenderNodeFile(t, ctx, newDRMTestNvproxy(t, nvconf.NewDriverVersion(570, 195, 3)), drmTestMinor, open.flags)
				if err != nil {
					t.Fatalf("Open failed: %v", err)
				}
				defer file.DecRef(ctx)
				readCtx := context.Background()
				results := make(chan drmReadResult, 1)
				go func() {
					n, err := read.read(file, readCtx, usermem.BytesIOSequence(make([]byte, 1)))
					results <- drmReadResult{n: n, err: err}
				}()
				select {
				case got := <-results:
					if got.n != 0 || got.err != linuxerr.ErrWouldBlock {
						t.Errorf("%s with flags %#o = n %d error %v, want 0, EAGAIN", read.name, open.flags, got.n, got.err)
					}
				case <-time.After(2 * time.Second):
					readCtx.Interrupt()
					select {
					case got := <-results:
						t.Fatalf("%s with flags %#o blocked until interruption, then returned n %d error %v, want immediate EAGAIN", read.name, open.flags, got.n, got.err)
					case <-time.After(2 * time.Second):
						t.Fatalf("%s with flags %#o did not return after interruption", read.name, open.flags)
					}
				}
			})
		}
	}
}

func TestDRMRenderNodeHostOpenDoesNotFollowSymlinks(t *testing.T) {
	host := drmNvidiaHost()
	useDRMFakeHost(t, host)
	path := filepath.Join(drmHostDevDir, "dri", fmt.Sprintf("renderD%d", drmTestMinor))
	target := filepath.Join(drmHostDevDir, "target")
	if err := os.WriteFile(target, nil, 0644); err != nil {
		t.Fatalf("WriteFile failed: %v", err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatalf("Remove failed: %v", err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatalf("Symlink failed: %v", err)
	}
	nvp := newDRMTestNvproxy(t, nvconf.NewDriverVersion(570, 195, 3))
	ctx := contexttest.Context(t)
	file, err := openDRMRenderNodeFile(t, ctx, nvp, drmTestMinor, linux.O_RDWR|linux.O_DIRECT)
	if file != nil {
		file.DecRef(ctx)
	}
	if err != unix.ELOOP {
		t.Errorf("Open(O_DIRECT) of a symbolic link = %v, want ELOOP", err)
	}
	if len(host.args) != 0 {
		t.Errorf("host got %d ioctls, want none", len(host.args))
	}
}

func TestDRMABIsInheritDevInfoLayout(t *testing.T) {
	Init()
	for version, entry := range abis {
		drm := entry.cons().drm
		if !slices.Contains(drmDevInfoSizes, drm.devInfoSize) {
			t.Errorf("driver %v has GET_DEV_INFO size %d, want one of %v", version, drm.devInfoSize, drmDevInfoSizes)
		}
		if drm.devInfoModesetOnly == 0 || drm.devInfoModesetOnly >= drm.devInfoSize {
			t.Errorf("driver %v has modeset-only offset %d for size %d", version, drm.devInfoModesetOnly, drm.devInfoSize)
		}
		if !slices.Contains(drmHostIoctls(), uintptr(drm.getDevInfoCmd())) {
			t.Errorf("driver %v GET_DEV_INFO command %#x is missing from seccomp filters", version, drm.getDevInfoCmd())
		}
	}
	for _, c := range []struct {
		version             nvconf.DriverVersion
		size, modesetOffset uint32
	}{
		{nvconf.NewDriverVersion(535, 288, 1), 20, 8},
		{nvconf.NewDriverVersion(545, 23, 6), 28, 8},
		{nvconf.NewDriverVersion(550, 90, 7), 32, 8},
		{nvconf.NewDriverVersion(575, 51, 2), 36, 12},
		{nvconf.NewDriverVersion(620, 70, 6), 36, 12},
	} {
		entry, ok := abis[c.version]
		if !ok {
			t.Errorf("driver %v has no ABI", c.version)
			continue
		}
		drm := entry.cons().drm
		if drm.devInfoSize != c.size || drm.devInfoModesetOnly != c.modesetOffset {
			t.Errorf("driver %v layout = size %d offset %d, want size %d offset %d", c.version, drm.devInfoSize, drm.devInfoModesetOnly, c.size, c.modesetOffset)
		}
	}
}

func TestDRMHostIoctlsAreOnlyQueries(t *testing.T) {
	rw := uint32(linux.IOC_READ | linux.IOC_WRITE)
	want := []uintptr{
		uintptr(drmIOC(rw, 0x00, 64)),
		uintptr(drmIOC(rw, 0xa0, 64)),
		uintptr(drmIOC(rw, 0x43, 20)),
		uintptr(drmIOC(rw, 0x43, 28)),
		uintptr(drmIOC(rw, 0x43, 32)),
		uintptr(drmIOC(rw, 0x43, 36)),
	}
	if got := drmHostIoctls(); !slices.Equal(got, want) {
		t.Errorf("drmHostIoctls() = %#x, want %#x", got, want)
	}
}

func TestDRMRefusesUnsupportedIoctlsWithoutHostCalls(t *testing.T) {
	host := drmNvidiaHost()
	useDRMFakeHost(t, host)
	ctx := contexttest.Context(t)
	fd, err := openDRMRenderNode(t, ctx, newDRMTestNvproxy(t, nvconf.NewDriverVersion(570, 195, 3)), drmTestMinor)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	host.cmds = nil
	rw := uint32(linux.IOC_READ | linux.IOC_WRITE)
	for _, c := range []struct {
		name string
		cmd  uint32
		want error
	}{
		{name: "SET_CLIENT_CAP", cmd: drmIoctlSetClientCap, want: linuxerr.EACCES},
		{name: "AUTH_MAGIC", cmd: drmIoctlAuthMagic, want: linuxerr.EACCES},
		{name: "GEM_CLOSE", cmd: drmIOC(linux.IOC_WRITE, 0x09, 8), want: linuxerr.EINVAL},
		{name: "PRIME_HANDLE_TO_FD", cmd: drmIOC(rw, 0x2d, 12), want: linuxerr.EINVAL},
		{name: "PRIME_FD_TO_HANDLE", cmd: drmIOC(rw, 0x2e, 12), want: linuxerr.EINVAL},
		{name: "SYNCOBJ_CREATE", cmd: drmIOC(rw, 0xbf, 8), want: linuxerr.EINVAL},
		{name: "MODE_GETRESOURCES", cmd: drmIOC(rw, 0xa0, 16), want: linuxerr.EINVAL},
		{name: "NVIDIA_GEM_ALLOC_NVKMS_MEMORY", cmd: drmIOC(rw, 0x4b, 40), want: linuxerr.EINVAL},
		{name: "NVIDIA_GET_DRM_FILE_UNIQUE_ID", cmd: drmIOC(rw, 0x58, 8), want: linuxerr.EINVAL},
		{name: "VERSION with a different argument size", cmd: drmIOC(rw, 0x00, 32), want: linuxerr.EINVAL},
		{name: "GET_CAP with a different argument size", cmd: drmIOC(rw, 0x0c, 32), want: linuxerr.EINVAL},
		{name: "GET_DEV_INFO with the largest encoded argument size", cmd: drmIOC(rw, 0x43, 0x3fff), want: linuxerr.EINVAL},
		{name: "unknown DRM ioctl", cmd: drmIOC(rw, 0xef, 8), want: linuxerr.EINVAL},
		{name: "non-DRM ioctl", cmd: 0x5401, want: linuxerr.ENOTTY},
	} {
		t.Run(c.name, func(t *testing.T) {
			mem := slices.Repeat([]byte{0xff}, 64)
			if err := drmTestIoctl(ctx, fd, mem, c.cmd, 0); err != c.want {
				t.Errorf("Ioctl(%#x) = %v, want %v", c.cmd, err, c.want)
			}
			if len(host.cmds) != 0 {
				t.Errorf("Ioctl(%#x) reached the host with commands %#x", c.cmd, host.cmds)
			}
		})
	}
}

// drmNoAccessIO fails every guest read or write.
type drmNoAccessIO struct {
	usermem.IO
	copyInCalls  int
	copyOutCalls int
}

func (io *drmNoAccessIO) CopyIn(ctx context.Context, addr hostarch.Addr, dst []byte, opts usermem.IOOpts) (int, error) {
	io.copyInCalls++
	return 0, unix.EFAULT
}

func (io *drmNoAccessIO) CopyOut(ctx context.Context, addr hostarch.Addr, src []byte, opts usermem.IOOpts) (int, error) {
	io.copyOutCalls++
	return 0, unix.EFAULT
}

const drmSetMasterCmd = 0x0000641e

func TestDRMSetMasterRefusedWithoutGuestAccess(t *testing.T) {
	host := drmNvidiaHost()
	useDRMFakeHost(t, host)
	ctx := contexttest.Context(t)
	fd, err := openDRMRenderNode(t, ctx, newDRMTestNvproxy(t, nvconf.NewDriverVersion(570, 195, 3)), drmTestMinor)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	host.cmds = nil
	for _, c := range []struct {
		name string
		cmd  uint32
	}{
		{name: "ordinary", cmd: drmSetMasterCmd},
		{name: "largest size and no direction", cmd: drmIOC(linux.IOC_NONE, linux.IOC_NR(drmSetMasterCmd), 0x3fff)},
	} {
		t.Run(c.name, func(t *testing.T) {
			guest := &drmNoAccessIO{}
			var ioctlErr error
			allocs := testing.AllocsPerRun(100, func() {
				args := arch.SyscallArguments{{}, {Value: uintptr(c.cmd)}}
				_, ioctlErr = fd.Ioctl(ctx, guest, 0, args)
			})
			if ioctlErr != linuxerr.EACCES {
				t.Errorf("Ioctl(%#x) = %v, want EACCES", c.cmd, ioctlErr)
			}
			if allocs != 0 {
				t.Errorf("Ioctl(%#x) allocated %v objects, want zero", c.cmd, allocs)
			}
			if guest.copyInCalls != 0 || guest.copyOutCalls != 0 {
				t.Errorf("Ioctl(%#x) made %d guest reads and %d guest writes, want zero", c.cmd, guest.copyInCalls, guest.copyOutCalls)
			}
			if len(host.cmds) != 0 {
				t.Errorf("Ioctl(%#x) reached the host with commands %#x", c.cmd, host.cmds)
			}
		})
	}
}

func TestDRMGetCap(t *testing.T) {
	for _, c := range []struct {
		name       string
		capability uint64
		wantValue  uint64
		wantErr    error
	}{
		{name: "DRM_CAP_TIMESTAMP_MONOTONIC", capability: 0x6, wantValue: 1},
		{name: "DRM_CAP_PRIME", capability: 0x5},
		{name: "DRM_CAP_SYNCOBJ", capability: 0x13},
		{name: "DRM_CAP_SYNCOBJ_TIMELINE", capability: 0x14},
		{name: "DRM_CAP_DUMB_BUFFER", capability: 0x1, wantErr: linuxerr.EOPNOTSUPP},
		{name: "unknown capability", capability: 0x99, wantErr: linuxerr.EOPNOTSUPP},
	} {
		t.Run(c.name, func(t *testing.T) {
			arg := make([]byte, 16)
			hostarch.ByteOrder.PutUint64(arg, c.capability)
			if err := drmGetCap(arg); err != c.wantErr {
				t.Errorf("drmGetCap() = %v, want %v", err, c.wantErr)
			}
			if got := hostarch.ByteOrder.Uint64(arg[8:]); got != c.wantValue {
				t.Errorf("drmGetCap() value = %d, want %d", got, c.wantValue)
			}
		})
	}
}

func TestDRMDevInfoKeepsOnlyIdentityFields(t *testing.T) {
	for _, c := range []struct {
		version     nvconf.DriverVersion
		size        int
		identityEnd int
	}{
		{nvconf.NewDriverVersion(535, 288, 1), 20, 8},
		{nvconf.NewDriverVersion(575, 51, 2), 36, 12},
	} {
		t.Run(c.version.String(), func(t *testing.T) {
			host := drmNvidiaHost()
			host.devInfo = memBytes(c.size, c.size)
			useDRMFakeHost(t, host)
			ctx := contexttest.Context(t)
			fd, err := openDRMRenderNode(t, ctx, newDRMTestNvproxy(t, c.version), drmTestMinor)
			if err != nil {
				t.Fatalf("Open failed: %v", err)
			}
			host.cmds = nil
			mem := slices.Repeat([]byte{0xff}, 64)
			rw := uint32(linux.IOC_READ | linux.IOC_WRITE)
			if err := drmTestIoctl(ctx, fd, mem, drmIOC(rw, 0x43, uint32(c.size)), 0); err != nil {
				t.Fatalf("GET_DEV_INFO failed: %v", err)
			}
			if len(host.cmds) != 1 || host.cmds[0] != drmIOC(rw, 0x43, uint32(c.size)) {
				t.Errorf("host commands = %#x, want only GET_DEV_INFO size %d", host.cmds, c.size)
			}
			if !slices.Equal(mem[:c.identityEnd], memBytes(c.identityEnd, c.identityEnd)) {
				t.Errorf("identity fields = %v, want host values", mem[:c.identityEnd])
			}
			if !slices.Equal(mem[c.identityEnd:c.size], make([]byte, c.size-c.identityEnd)) {
				t.Errorf("modeset fields = %v, want zeros", mem[c.identityEnd:c.size])
			}
		})
	}
}

func drmVersionArg(ptrs, lens [len(drmVersionStrings)]uint64) []byte {
	arg := make([]byte, drmVersionSize)
	for i, s := range drmVersionStrings {
		hostarch.ByteOrder.PutUint64(arg[s.ptrOff:], ptrs[i])
		hostarch.ByteOrder.PutUint64(arg[s.lenOff:], lens[i])
	}
	return arg
}

func TestDRMVersionReturnsHostIdentity(t *testing.T) {
	host := drmNvidiaHost()
	useDRMFakeHost(t, host)
	ctx := contexttest.Context(t)
	fd, err := openDRMRenderNode(t, ctx, newDRMTestNvproxy(t, nvconf.NewDriverVersion(570, 195, 3)), drmTestMinor)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	host.args, host.cmds = nil, nil
	mem := slices.Repeat([]byte{0xaa}, 0x200)
	copy(mem, drmVersionArg([3]uint64{0x100, 0x180, 0}, [3]uint64{1 << 20, 4, 0}))
	if err := drmTestIoctl(ctx, fd, mem, drmIoctlVersion, 0); err != nil {
		t.Fatalf("VERSION failed: %v", err)
	}
	want := slices.Repeat([]byte{0xaa}, 0x200)
	copy(want, drmVersionArg([3]uint64{0x100, 0x180, 0}, [3]uint64{10, 8, 17}))
	for i, v := range []uint32{1, 2, 3} {
		hostarch.ByteOrder.PutUint32(want[4*i:], v)
	}
	copy(want[0x100:], "nvidia-drm")
	copy(want[0x180:], "2016")
	if !slices.Equal(mem, want) {
		t.Errorf("VERSION left\n%x\nwant\n%x", mem, want)
	}
	if len(host.args) != 1 {
		t.Fatalf("host got %d ioctls, want 1", len(host.args))
	}
	s := drmVersionStrings[0]
	if got := hostarch.ByteOrder.Uint64(host.args[0][s.lenOff:]); got != drmVersionStringMaxBytes {
		t.Errorf("host name buffer length = %d, want %d", got, drmVersionStringMaxBytes)
	}
}

func TestDRMRenderFileCannotBeMapped(t *testing.T) {
	var fd drmRenderFD
	if err := fd.ConfigureMMap(context.Background(), &memmap.MMapOpts{Length: uint64(hostarch.PageSize)}); err != linuxerr.EINVAL {
		t.Errorf("ConfigureMMap() = %v, want EINVAL", err)
	}
}

// TestRegisterDRMRenderNode checks the device numbers that nvproxy registers.
func TestRegisterDRMRenderNode(t *testing.T) {
	Init()
	for _, c := range []struct {
		name         string
		caps         nvconf.DriverCaps
		major, minor uint32
		want         bool
	}{
		{name: "render node", caps: nvconf.CapGraphics | nvconf.CapDisplay, major: 226, minor: 128, want: true},
		{name: "first extended minor", caps: nvconf.CapGraphics | nvconf.CapDisplay, major: 226, minor: 192, want: true},
		{name: "8-bit boundary", caps: nvconf.CapGraphics | nvconf.CapDisplay, major: 226, minor: 255, want: true},
		{name: "minor above 8-bit range", caps: nvconf.CapGraphics | nvconf.CapDisplay, major: 226, minor: 256},
		{name: "largest 20-bit minor", caps: nvconf.CapGraphics | nvconf.CapDisplay, major: 226, minor: 1<<20 - 1},
		{name: "primary node", caps: nvconf.CapGraphics | nvconf.CapDisplay, major: 226, minor: 1},
		{name: "minor too large", caps: nvconf.CapGraphics | nvconf.CapDisplay, major: 226, minor: 1 << 20},
		{name: "other major", caps: nvconf.CapGraphics | nvconf.CapDisplay, major: 195, minor: 128},
		{name: "without display", caps: nvconf.CapGraphics, major: 226, minor: 128},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx := contexttest.Context(t)
			vfsObj := &vfs.VirtualFilesystem{}
			if err := vfsObj.Init(ctx); err != nil {
				t.Fatalf("VFS init failed: %v", err)
			}
			if _, err := Register(vfsObj, &Options{
				DriverVersion: nvconf.NewDriverVersion(570, 195, 3),
				DriverCaps:    c.caps,
				HostSettings:  &nvconf.HostSettings{},
			}); err != nil {
				t.Fatalf("Register failed: %v", err)
			}
			for range 2 {
				if err := RegisterDRMRenderNode(vfsObj, c.major, c.minor, nil); err != nil {
					t.Fatalf("RegisterDRMRenderNode failed: %v", err)
				}
			}
			_, got := vfsObj.GetRegisteredDevice(vfs.CharDevice, c.major, c.minor).(*drmRenderDevice)
			t.Logf("NVPROXY DRM MINOR name=%q minor=%d registered=%t", c.name, c.minor, got)
			if got != c.want {
				t.Errorf("render node registered = %t, want %t", got, c.want)
			}
		})
	}
}

// TestDRMRenderNodeClientsConcurrent checks that client registration and
// removal remain serialized across independent dev-gofer clients.
func TestDRMRenderNodeClientsConcurrent(t *testing.T) {
	ctx := contexttest.Context(t)
	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("VFS init failed: %v", err)
	}
	Init()
	if _, err := Register(vfsObj, &Options{
		DriverVersion: nvconf.NewDriverVersion(570, 195, 3),
		DriverCaps:    nvconf.CapGraphics | nvconf.CapDisplay,
		HostSettings:  &nvconf.HostSettings{},
	}); err != nil {
		t.Fatalf("Register failed: %v", err)
	}
	var writers sync.WaitGroup
	for range 4 {
		client := &devutil.GoferClient{}
		writers.Add(1)
		go func() {
			defer writers.Done()
			for range 32 {
				if err := RegisterDRMRenderNode(vfsObj, linux.DRM_MAJOR, drmTestMinor, client); err != nil {
					t.Errorf("RegisterDRMRenderNode failed: %v", err)
					return
				}
				if !IsDRMRenderNodeClientAuthorized(vfsObj, linux.DRM_MAJOR, drmTestMinor, client) {
					t.Error("registered client is unauthorized")
					return
				}
				UnregisterDRMRenderNodeClient(vfsObj, client)
				if IsDRMRenderNodeClientAuthorized(vfsObj, linux.DRM_MAJOR, drmTestMinor, client) {
					t.Error("unregistered client remains authorized")
					return
				}
			}
		}()
	}
	writers.Wait()
	if AnyDRMRenderNodeClientsAuthorized(vfsObj) {
		t.Error("unregistered clients remain authorized")
	}
}

func memBytes(n, size int) []byte {
	b := make([]byte, size)
	for i := range n {
		b[i] = byte(i + 1)
	}
	return b
}
