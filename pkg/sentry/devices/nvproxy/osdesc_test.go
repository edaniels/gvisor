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
	"bytes"
	"fmt"
	"runtime"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/abi/nvgpu"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/fdnotifier"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/marshal"
	"gvisor.dev/gvisor/pkg/safemem"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/devices/nvproxy/nvconf"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/testutil"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/limits"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/mm"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/usermem"
	"gvisor.dev/gvisor/pkg/waiter"
)

const (
	// osDescAddr is the application address of osDescApp's descriptor, and
	// osDescPages its length in pages.
	osDescAddr  = hostarch.Addr(0x10000000)
	osDescPages = 3
	// osDescScratch is the application address of the osDescScratchPages
	// pages osDescApp passes ioctl parameters in.
	osDescScratch      = hostarch.Addr(0x20000000)
	osDescScratchPages = 8
	// osDescRange and osDescNextRange are the bases of two adjacent UVM
	// external ranges of osDescRangeLength bytes.
	osDescRange       = 0x7f0000000000
	osDescRangeLength = 1 << 21
	osDescNextRange   = osDescRange + osDescRangeLength
	// osDescExportFD is the application FD of osDescApp's export file.
	osDescExportFD = 5
)

var (
	// osDescLength is the length of osDescApp's descriptor in bytes.
	osDescLength = osDescPages * uint64(hostarch.PageSize)
	// osDescCtrlParams is the application address of a control's
	// parameters.
	osDescCtrlParams = osDescScratch + hostarch.Addr(4*hostarch.PageSize)
)

// osDescApp is an application whose client 0xc1 (device 0x10) registered OS
// descriptor 0xa0 over osDescPages pages at osDescAddr. It also has client
// 0xc2 (device 0x20), a control file to export to, a UVM file and a UVM tools
// file. Its ioctls reach a fake driver (osDescDriver).
type osDescApp struct {
	t       *testing.T
	version nvconf.DriverVersion
	task    *kernel.Task
	// ctx is task's context for use off its task goroutine.
	ctx     context.Context
	ctl     *frontendFD
	ctlFD   int32
	exp     *frontendFD
	uvm     *uvmFD
	uvmFD   int32
	tools   *uvmToolsFD
	toolsFD int32
	// pins are the pages that backed the descriptor's range when the
	// descriptor was registered.
	pins []mm.PinnedRange
	// uvmPins are pinned pages of the UVM file.
	uvmPins []mm.PinnedRange
	// failStatus, if not NV_OK, is the status the driver returns for the
	// next ioctl. failErrno, if not 0, is the error the next ioctl fails
	// with.
	failStatus uint32
	failErrno  unix.Errno
	// readOnlyParams is true if the next ioctl's parameters are on a
	// read-only page, so that copying them out fails.
	readOnlyParams bool
}

// newOSDescApp returns an osDescApp of a new task of k, whose nvproxy has the
// driver ABI of version.
func newOSDescApp(t *testing.T, k *kernel.Kernel, version nvconf.DriverVersion) *osDescApp {
	t.Helper()
	ctx := k.SupervisorContext()
	creds := auth.CredentialsFromContext(ctx)
	mntns, err := k.VFS().NewMountNamespace(ctx, creds, "", "tmpfs", &vfs.MountOptions{}, nil)
	if err != nil {
		t.Fatalf("NewMountNamespace: %v", err)
	}
	root := mntns.Root(ctx)
	defer root.DecRef(ctx)
	tg := k.NewThreadGroup(k.RootPIDNamespace(), kernel.NewSignalHandlers(), linux.SIGCHLD, k.GlobalInit().Limits())
	task, err := testutil.CreateTask(ctx, "osdesc", tg, mntns, root, root)
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	taskCtx := task.AsyncContext()
	if _, err := task.MemoryManager().SetMmapLayout(arch.New(arch.Host), limits.NewLimitSet()); err != nil {
		t.Fatalf("SetMmapLayout: %v", err)
	}
	for _, m := range []struct {
		addr  hostarch.Addr
		pages uint64
	}{{osDescAddr, osDescPages}, {osDescScratch, osDescScratchPages}} {
		if _, err := task.MemoryManager().MMap(taskCtx, memmap.MMapOpts{
			Length:   m.pages * uint64(hostarch.PageSize),
			Addr:     m.addr,
			Fixed:    true,
			Unmap:    true,
			Private:  true,
			Perms:    hostarch.ReadWrite,
			MaxPerms: hostarch.AnyAccess,
		}); err != nil {
			t.Fatalf("MMap(%#x): %v", m.addr, err)
		}
	}
	// Fault in the pages here, since handlers that copy parameters through
	// the task use it as their context, which only its task goroutine may.
	if _, err := task.MemoryManager().CopyOut(taskCtx, osDescAddr, bytes.Repeat([]byte{0x11}, int(osDescLength)), usermem.IOOpts{}); err != nil {
		t.Fatalf("CopyOut: %v", err)
	}
	if _, err := task.MemoryManager().CopyOut(taskCtx, osDescScratch, make([]byte, osDescScratchPages*int(hostarch.PageSize)), usermem.IOOpts{}); err != nil {
		t.Fatalf("CopyOut: %v", err)
	}

	nvp := &nvproxy{
		abi:         abis[version].cons(),
		version:     version,
		capsEnabled: nvconf.ValidCapabilities,
		frontendFDs: make(map[*frontendFD]struct{}),
		clients:     make(map[nvgpu.Handle]*rootClient),
	}
	a := &osDescApp{t: t, version: version, task: task, ctx: taskCtx, ctlFD: -1, uvmFD: -1, toolsFD: -1}
	t.Cleanup(func() {
		// Release the application's files, and with them the pins.
		for _, fd := range []int32{a.ctlFD, osDescExportFD, a.uvmFD, a.toolsFD} {
			if file := task.FDTable().Remove(taskCtx, fd); file != nil {
				file.DecRef(taskCtx)
			}
		}
		mm.Unpin(a.uvmPins)
	})
	a.ctl = osDescFrontendFile(t, taskCtx, nvp, osDescHostFDs)
	a.ctlFD = osDescInstall(t, task, taskCtx, 0, &a.ctl.vfsfd)
	a.exp = osDescFrontendFile(t, taskCtx, nvp, osDescHostFDs+1)
	if fd := osDescInstall(t, task, taskCtx, osDescExportFD, &a.exp.vfsfd); fd != osDescExportFD {
		t.Fatalf("export file installed as %d, want %d", fd, osDescExportFD)
	}
	a.uvm = &uvmFD{dev: &uvmDevice{nvp: nvp}, hostFD: osDescHostFile(t, osDescHostFDs+2)}
	osDescInitFile(t, taskCtx, &a.uvm.vfsfd, a.uvm, a.uvm.hostFD, &a.uvm.queue)
	a.uvm.memmapFile.SetFD(int(a.uvm.hostFD))
	a.uvm.memmapFile.RequireAddrEqualsFileOffset()
	a.uvmFD = osDescInstall(t, task, taskCtx, 0, &a.uvm.vfsfd)
	a.tools = &uvmToolsFD{dev: &uvmToolsDevice{nvp: nvp}, hostFD: osDescHostFile(t, osDescHostFDs+3)}
	osDescInitFile(t, taskCtx, &a.tools.vfsfd, a.tools, a.tools.hostFD, &a.tools.queue)
	a.toolsFD = osDescInstall(t, task, taskCtx, 0, &a.tools.vfsfd)
	return a
}

// osDescInstall installs file in task's FD table at the lowest FD from minFD
// on, transferring the caller's reference, and returns the FD.
func osDescInstall(t *testing.T, task *kernel.Task, ctx context.Context, minFD int32, file *vfs.FileDescription) int32 {
	t.Helper()
	fd, err := task.FDTable().NewFD(ctx, minFD, file, kernel.FDFlags{})
	if err != nil {
		t.Fatalf("NewFD: %v", err)
	}
	file.DecRef(ctx)
	return fd
}

// osDescFrontendFile returns a control file of nvp whose host file is an
// eventfd at hostFD.
func osDescFrontendFile(t *testing.T, ctx context.Context, nvp *nvproxy, hostFD int32) *frontendFD {
	t.Helper()
	fd := &frontendFD{dev: &frontendDevice{nvp: nvp, minor: nvgpu.NV_MINOR_DEVICE_NUMBER_CONTROL_DEVICE}, hostFD: osDescHostFile(t, hostFD)}
	osDescInitFile(t, ctx, &fd.vfsfd, fd, fd.hostFD, &fd.internalQueue)
	fd.memmapFile.SetFD(int(fd.hostFD))
	return fd
}

// osDescHostFile opens an eventfd at host FD hostFD, which must be closed,
// and returns hostFD. The file that is given the eventfd closes it.
func osDescHostFile(t *testing.T, hostFD int32) int32 {
	t.Helper()
	if _, err := unix.FcntlInt(uintptr(hostFD), unix.F_GETFD, 0); err != unix.EBADF {
		t.Fatalf("host FD %d is open (F_GETFD: %v)", hostFD, err)
	}
	fd, err := unix.Eventfd(0, unix.EFD_CLOEXEC|unix.EFD_NONBLOCK)
	if err != nil {
		t.Fatalf("eventfd: %v", err)
	}
	defer unix.Close(fd)
	if err := unix.Dup3(fd, int(hostFD), unix.O_CLOEXEC); err != nil {
		t.Fatalf("dup3: %v", err)
	}
	return hostFD
}

// osDescInitFile initializes vfsfd, with implementation impl and host file
// hostFD that notifies q, as a device file's Open does.
func osDescInitFile(t *testing.T, ctx context.Context, vfsfd *vfs.FileDescription, impl vfs.FileDescriptionImpl, hostFD int32, q *waiter.Queue) {
	t.Helper()
	if err := fdnotifier.AddFD(hostFD, q); err != nil {
		t.Fatalf("fdnotifier.AddFD: %v", err)
	}
	vd := kernel.KernelFromContext(ctx).VFS().NewAnonVirtualDentry("nvproxy-test")
	defer vd.DecRef(ctx)
	if err := vfsfd.Init(impl, linux.O_RDWR, auth.CredentialsFromContext(ctx), vd.Mount(), vd.Dentry(), &vfs.FileDescriptionOptions{UseDentryMetadata: true}); err != nil {
		t.Fatalf("FileDescription.Init: %v", err)
	}
}

// osDescHostFDs is the first of the osDescHostFDCount host FDs whose ioctls
// the fake driver answers. An osDescApp's control, export, UVM and UVM tools
// files use them, in that order.
const (
	osDescHostFDs     = 1000
	osDescHostFDCount = 4
)

// osDescDriverThread is a thread whose ioctls on the host FDs from
// osDescHostFDs on fail with errno, or, if errno is 0, return 0 with their
// parameters unchanged.
type osDescDriverThread struct {
	once  sync.Once
	err   error
	calls chan func()
}

// osDescDriver is the fake driver, by the error its ioctls fail with.
var osDescDriver = map[unix.Errno]*osDescDriverThread{0: {}, unix.EIO: {}}

// run runs fn on d's thread, or returns an error if the thread could not be
// set up.
func (d *osDescDriverThread) run(errno unix.Errno, fn func()) error {
	d.once.Do(func() {
		d.calls = make(chan func())
		ready := make(chan error)
		go func() {
			// The thread keeps the filter, and the platform's tracees of
			// the thread die with it, so the goroutine keeps the thread and
			// never exits.
			runtime.LockOSThread()
			err := osDescInstallFakeDriver(errno)
			ready <- err
			if err != nil {
				return
			}
			for call := range d.calls {
				call()
			}
		}()
		d.err = <-ready
	})
	if d.err != nil {
		return d.err
	}
	done := make(chan struct{})
	d.calls <- func() {
		defer close(done)
		fn()
	}
	<-done
	return nil
}

// osDescInstallFakeDriver installs a filter on the calling thread that fails
// its ioctls on the host FDs from osDescHostFDs on with errno.
func osDescInstallFakeDriver(errno unix.Errno) error {
	// seccomp_data.nr is at offset 0 and the low half of args[0] at 16.
	filter := []unix.SockFilter{
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 0},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: unix.SYS_IOCTL, Jt: 0, Jf: 4},
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 16},
		{Code: unix.BPF_JMP | unix.BPF_JGE | unix.BPF_K, K: osDescHostFDs, Jt: 0, Jf: 2},
		{Code: unix.BPF_JMP | unix.BPF_JGE | unix.BPF_K, K: osDescHostFDs + osDescHostFDCount, Jt: 1, Jf: 0},
		{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ERRNO | uint32(errno)},
		{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ALLOW},
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("PR_SET_NO_NEW_PRIVS: %w", err)
	}
	prog := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	// Without SECCOMP_FILTER_FLAG_TSYNC, only this thread gets the filter.
	if _, _, errno := unix.RawSyscall(unix.SYS_SECCOMP, linux.SECCOMP_SET_MODE_FILTER, 0, uintptr(unsafe.Pointer(&prog))); errno != 0 {
		return fmt.Errorf("seccomp: %w", errno)
	}
	runtime.KeepAlive(filter)
	return nil
}

// osDescStep is one request of an osDescApp.
type osDescStep func(a *osDescApp)

// osDescFailsWithStatus returns step with its ioctl failing with an error
// status.
func osDescFailsWithStatus(step osDescStep) osDescStep {
	return func(a *osDescApp) {
		a.failStatus = nvgpu.NV_ERR_INVALID_ARGUMENT
		step(a)
		a.failStatus = nvgpu.NV_OK
	}
}

// osDescFailsWithErrno returns step with its ioctl failing with an error.
func osDescFailsWithErrno(step osDescStep) osDescStep {
	return func(a *osDescApp) {
		a.failErrno = unix.EIO
		step(a)
		a.failErrno = 0
	}
}

// osDescCopyOutFails returns step with its ioctl's parameters on a read-only
// page, so that the driver's ioctl succeeds but copying its parameters out
// fails.
func osDescCopyOutFails(step osDescStep) osDescStep {
	return func(a *osDescApp) {
		a.readOnlyParams = true
		step(a)
		a.readOnlyParams = false
	}
}

// frontend issues frontend ioctl nr with parameters p to a's control file.
func (a *osDescApp) frontend(nr uint32, p marshal.Marshallable) {
	a.t.Helper()
	a.ioctl(&a.ctl.vfsfd, frontendIoctlCmd(nr, uint32(p.SizeBytes())), p)
}

// control issues control cmd of client with parameters p to a's control
// file.
func (a *osDescApp) control(client, cmd uint32, p marshal.Marshallable) {
	a.t.Helper()
	a.copyOut(p, osDescCtrlParams)
	a.frontend(nvgpu.NV_ESC_RM_CONTROL, &nvgpu.NVOS54_PARAMETERS{HClient: nvgpu.Handle{Val: client}, HObject: nvgpu.Handle{Val: client}, Cmd: cmd, Params: nvgpu.P64(osDescCtrlParams), ParamsSize: uint32(p.SizeBytes())})
}

// ioctl issues ioctl cmd with parameters p to file, and fails a's test unless
// the ioctl fails as a.failStatus and a.failErrno say.
func (a *osDescApp) ioctl(file *vfs.FileDescription, cmd uintptr, p marshal.Marshallable) {
	a.t.Helper()
	s, hasStatus := p.(nvgpu.HasStatus)
	if a.failStatus != nvgpu.NV_OK {
		if !hasStatus {
			a.t.Fatalf("ioctl %#x has no status to fail with", cmd)
		}
		// The fake driver leaves the status as it is.
		s.SetStatus(a.failStatus)
	}
	err := a.ioctlAnyStatus(file, cmd, p)
	if a.readOnlyParams {
		if !linuxerr.Equals(linuxerr.EFAULT, err) {
			a.t.Fatalf("ioctl %#x: got error %v, want EFAULT", cmd, err)
		}
		return
	}
	if a.failErrno != 0 {
		if err != a.failErrno {
			a.t.Fatalf("ioctl %#x: got error %v, want %v", cmd, err, a.failErrno)
		}
		return
	}
	if err != nil {
		a.t.Fatalf("ioctl %#x: %v", cmd, err)
	}
	if hasStatus && s.GetStatus() != a.failStatus {
		a.t.Fatalf("ioctl %#x: status %#x, want %#x", cmd, s.GetStatus(), a.failStatus)
	}
}

// ioctlAnyStatus issues ioctl cmd with parameters p to file and returns its
// error. It leaves the ioctl's parameters in p.
func (a *osDescApp) ioctlAnyStatus(file *vfs.FileDescription, cmd uintptr, p marshal.Marshallable) error {
	a.t.Helper()
	a.copyOut(p, osDescScratch)
	if a.readOnlyParams {
		a.protectParams(hostarch.Read)
		defer a.protectParams(hostarch.ReadWrite)
	}
	var err error
	if derr := osDescDriver[a.failErrno].run(a.failErrno, func() {
		_, err = file.Ioctl(a.ctx, a.task.MemoryManager(), unix.SYS_IOCTL, arch.SyscallArguments{{}, {Value: cmd}, {Value: uintptr(osDescScratch)}})
	}); derr != nil {
		a.t.Skipf("fake driver: %v", derr)
	}
	b := make([]byte, p.SizeBytes())
	if _, err := a.task.MemoryManager().CopyIn(a.ctx, osDescScratch, b, usermem.IOOpts{}); err != nil {
		a.t.Fatalf("CopyIn: %v", err)
	}
	p.UnmarshalBytes(b)
	return err
}

// protectParams sets the permissions of the page that ioctls' parameters are
// passed in.
func (a *osDescApp) protectParams(perms hostarch.AccessType) {
	a.t.Helper()
	if err := a.task.MemoryManager().MProtect(osDescScratch, uint64(hostarch.PageSize), perms, false); err != nil {
		a.t.Fatalf("MProtect: %v", err)
	}
}

// copyOut copies p out to a's address addr.
func (a *osDescApp) copyOut(p marshal.Marshallable, addr hostarch.Addr) {
	a.t.Helper()
	b := make([]byte, p.SizeBytes())
	p.MarshalBytes(b)
	if _, err := a.task.MemoryManager().CopyOut(a.ctx, addr, b, usermem.IOOpts{}); err != nil {
		a.t.Fatalf("CopyOut: %v", err)
	}
}

// alloc allocates client's object h of class under parent.
func (a *osDescApp) alloc(client, parent, h uint32, class nvgpu.ClassID) {
	a.t.Helper()
	a.frontend(nvgpu.NV_ESC_RM_ALLOC, &nvgpu.NVOS64_PARAMETERS{HRoot: nvgpu.Handle{Val: client}, HObjectParent: nvgpu.Handle{Val: parent}, HObjectNew: nvgpu.Handle{Val: h}, HClass: class})
}

// register allocates a's clients and devices and registers a's descriptor.
func (a *osDescApp) register() {
	a.t.Helper()
	for _, c := range []struct{ client, device uint32 }{{0xc1, 0x10}, {0xc2, 0x20}} {
		a.alloc(c.client, c.client, c.client, nvgpu.NV01_ROOT_CLIENT)
		a.alloc(c.client, c.client, c.device, nvgpu.NV01_DEVICE_0)
	}
	a.frontend(nvgpu.NV_ESC_RM_ALLOC_MEMORY, &nvgpu.IoctlNVOS02ParametersWithFD{
		Params: nvgpu.NVOS02_PARAMETERS{
			HRoot:         nvgpu.Handle{Val: 0xc1},
			HObjectParent: nvgpu.Handle{Val: 0x10},
			HObjectNew:    nvgpu.Handle{Val: 0xa0},
			HClass:        nvgpu.NV01_MEMORY_SYSTEM_OS_DESCRIPTOR,
			PMemory:       nvgpu.P64(osDescAddr),
			Limit:         osDescLength - 1,
		},
		FD: -1,
	})
	ar, _ := osDescAddr.ToRange(osDescLength)
	prs, err := a.task.MemoryManager().Pin(a.ctx, ar, hostarch.Read, false)
	if err != nil {
		a.t.Fatalf("Pin: %v", err)
	}
	a.pins = prs
	mm.Unpin(prs)
}

// forkedWriteReachesPins forks a's address space, writes every page of the
// descriptor's range in the parent, and reports whether the write reached
// the pages that backed the range when the descriptor was registered.
func (a *osDescApp) forkedWriteReachesPins() bool {
	a.t.Helper()
	parent := a.task.MemoryManager()
	child, err := parent.Fork(a.ctx)
	if err != nil {
		a.t.Fatalf("Fork: %v", err)
	}
	defer child.DecUsers(a.ctx)
	want := bytes.Repeat([]byte{0x5a}, int(osDescLength))
	if _, err := parent.CopyOut(a.ctx, osDescAddr, want, usermem.IOOpts{}); err != nil {
		a.t.Fatalf("CopyOut: %v", err)
	}
	var got []byte
	for _, pr := range a.pins {
		ims, err := pr.File.MapInternal(pr.FileRange(), hostarch.Read)
		if err != nil {
			a.t.Fatalf("MapInternal: %v", err)
		}
		b := make([]byte, pr.Source.Length())
		if _, err := safemem.CopySeq(safemem.BlockSeqOf(safemem.BlockFromSafeSlice(b)), ims); err != nil {
			a.t.Fatalf("CopySeq: %v", err)
		}
		got = append(got, b...)
	}
	return bytes.Equal(got, want)
}

// osDescDup duplicates client's object src as its object h under parent.
func osDescDup(client, parent, h, src uint32) osDescStep {
	return func(a *osDescApp) {
		a.frontend(nvgpu.NV_ESC_RM_DUP_OBJECT, &nvgpu.NVOS55_PARAMETERS{HClient: nvgpu.Handle{Val: client}, HParent: nvgpu.Handle{Val: parent}, HObject: nvgpu.Handle{Val: h}, HClientSrc: nvgpu.Handle{Val: client}, HObjectSrc: nvgpu.Handle{Val: src}})
	}
}

// osDescFree frees client's object h under parent.
func osDescFree(client, parent, h uint32) osDescStep {
	return func(a *osDescApp) {
		a.frontend(nvgpu.NV_ESC_RM_FREE, &nvgpu.NVOS00_PARAMETERS{HRoot: nvgpu.Handle{Val: client}, HObjectParent: nvgpu.Handle{Val: parent}, HObjectOld: nvgpu.Handle{Val: h}})
	}
}

// osDescRMObject returns an NV0000_CTRL_OS_UNIX_EXPORT_OBJECT of type
// NV0000_CTRL_OS_UNIX_EXPORT_OBJECT_TYPE_RM naming object h under device and
// parent.
func osDescRMObject(device, parent, h uint32) nvgpu.NV0000_CTRL_OS_UNIX_EXPORT_OBJECT {
	o := nvgpu.NV0000_CTRL_OS_UNIX_EXPORT_OBJECT{Type: 1}
	hostarch.ByteOrder.PutUint32(o.Data[0:], device)
	hostarch.ByteOrder.PutUint32(o.Data[4:], parent)
	hostarch.ByteOrder.PutUint32(o.Data[8:], h)
	return o
}

// osDescExport exports client 0xc1's object h to the export file.
func osDescExport(h uint32) osDescStep {
	return func(a *osDescApp) {
		a.control(0xc1, nvgpu.NV0000_CTRL_CMD_OS_UNIX_EXPORT_OBJECT_TO_FD, &nvgpu.NV0000_CTRL_OS_UNIX_EXPORT_OBJECT_TO_FD_PARAMS{Object: osDescRMObject(0x10, 0x10, h), FD: osDescExportFD})
	}
}

// osDescImport imports the export file's object as client 0xc2's h under
// device 0x20.
func osDescImport(h uint32) osDescStep {
	return func(a *osDescApp) {
		a.control(0xc2, nvgpu.NV0000_CTRL_CMD_OS_UNIX_IMPORT_OBJECT_FROM_FD, &nvgpu.NV0000_CTRL_OS_UNIX_IMPORT_OBJECT_FROM_FD_PARAMS{FD: osDescExportFD, Object: osDescRMObject(0x20, 0x20, h)})
	}
}

// osDescExportSlots exports client 0xc1's objects hs, 0 for none, to the
// export file's slots from index on.
func osDescExportSlots(index uint16, hs ...uint32) osDescStep {
	return func(a *osDescApp) {
		p := nvgpu.NV0000_CTRL_OS_UNIX_EXPORT_OBJECTS_TO_FD_PARAMS{FD: osDescExportFD, HDevice: nvgpu.Handle{Val: 0x10}, MaxObjects: 4, Index: index, NumObjects: uint16(len(hs))}
		for i, h := range hs {
			p.Objects[i] = nvgpu.Handle{Val: h}
		}
		a.control(0xc1, nvgpu.NV0000_CTRL_CMD_OS_UNIX_EXPORT_OBJECTS_TO_FD, &p)
	}
}

// osDescImportSlots imports the export file's slots from index on as client
// 0xc2's objects hs under device 0x20.
func osDescImportSlots(index uint16, hs ...uint32) osDescStep {
	return func(a *osDescApp) {
		p := nvgpu.NV0000_CTRL_OS_UNIX_IMPORT_OBJECTS_FROM_FD_PARAMS{FD: osDescExportFD, HParent: nvgpu.Handle{Val: 0x20}, Index: index, NumObjects: uint16(len(hs))}
		for i, h := range hs {
			p.Objects[i] = nvgpu.Handle{Val: h}
		}
		a.control(0xc2, nvgpu.NV0000_CTRL_CMD_OS_UNIX_IMPORT_OBJECTS_FROM_FD, &p)
	}
}

// osDescClose closes the application's FD fd.
func osDescClose(fd int32, a *osDescApp) {
	file := a.task.FDTable().Remove(a.ctx, fd)
	if file == nil {
		a.t.Fatalf("no file %d to close", fd)
	}
	file.DecRef(a.ctx)
}

// osDescRegisterExport registers the export file on the control file with
// NV_ESC_REGISTER_FD.
func osDescRegisterExport(a *osDescApp) {
	a.frontend(nvgpu.NV_ESC_REGISTER_FD, &nvgpu.IoctlRegisterFD{CtlFD: osDescExportFD})
}

// osDescCloseCtl closes the application's control file.
func osDescCloseCtl(a *osDescApp) {
	osDescClose(a.ctlFD, a)
}

// osDescCloseExport closes the application's export file.
func osDescCloseExport(a *osDescApp) {
	osDescClose(osDescExportFD, a)
}

// osDescCloseUVM closes the application's UVM file.
func osDescCloseUVM(a *osDescApp) {
	osDescClose(a.uvmFD, a)
}

// osDescCloseTools closes the application's UVM tools file.
func osDescCloseTools(a *osDescApp) {
	osDescClose(a.toolsFD, a)
}

// osDescTrack creates an event tracker of the UVM file's VA space on the UVM
// tools file, with its control buffer in the last scratch page.
func osDescTrack(a *osDescApp) {
	if _, ok := a.ctl.dev.nvp.abi.uvmIoctl[nvgpu.UVM_TOOLS_INIT_EVENT_TRACKER]; !ok {
		a.t.Skipf("driver %v has no UVM_TOOLS_INIT_EVENT_TRACKER", a.version)
	}
	control := osDescScratch + hostarch.Addr((osDescScratchPages-1)*hostarch.PageSize)
	a.ioctl(&a.tools.vfsfd, nvgpu.UVM_TOOLS_INIT_EVENT_TRACKER, &nvgpu.UVM_TOOLS_INIT_EVENT_TRACKER_PARAMS{ControlBuffer: uint64(control), UvmFD: uint32(a.uvmFD)})
}

// osDescUVMRange creates the UVM external range at base.
func osDescUVMRange(base uint64) osDescStep {
	return func(a *osDescApp) {
		a.ioctl(&a.uvm.vfsfd, nvgpu.UVM_CREATE_EXTERNAL_RANGE, &nvgpu.UVM_CREATE_EXTERNAL_RANGE_PARAMS{Base: base, Length: osDescRangeLength})
	}
}

// osDescUVMMap maps client 0xc1's memory at base on GPU 0 through the UVM
// file.
func osDescUVMMap(memory uint32, base uint64) osDescStep {
	return osDescUVMMapOn(memory, base, 0)
}

// osDescUVMMapOn maps client 0xc1's memory at base on gpus through the UVM
// file.
func osDescUVMMapOn(memory uint32, base uint64, gpus ...uint8) osDescStep {
	return func(a *osDescApp) {
		a.ioctl(&a.uvm.vfsfd, nvgpu.UVM_MAP_EXTERNAL_ALLOCATION, osDescUVMMapParams(a, 0xc1, memory, base, osDescLength, gpus))
	}
}

// osDescUVMMapPage maps a page of client 0xc1's memory at base on GPU 0
// through the UVM file.
func osDescUVMMapPage(memory uint32, base uint64) osDescStep {
	return func(a *osDescApp) {
		a.ioctl(&a.uvm.vfsfd, nvgpu.UVM_MAP_EXTERNAL_ALLOCATION, osDescUVMMapParams(a, 0xc1, memory, base, uint64(hostarch.PageSize), []uint8{0}))
	}
}

// osDescUVMMapParams returns the parameters of a's UVM_MAP_EXTERNAL_ALLOCATION
// of length bytes of client's memory at base on gpus.
func osDescUVMMapParams(a *osDescApp, client, memory uint32, base, length uint64, gpus []uint8) interface {
	marshal.Marshallable
	nvgpu.HasStatus
} {
	if a.version.IsGreaterThan(nvconf.NewDriverVersion(550, 54, 13)) {
		p := &nvgpu.UVM_MAP_EXTERNAL_ALLOCATION_PARAMS_V550{Base: base, Length: length, GPUAttributesCount: uint64(len(gpus)), RMCtrlFD: -1, HClient: client, HMemory: memory}
		for i, gpu := range gpus {
			p.PerGPUAttributes[i].GPUUUID = osDescGPU(gpu)
		}
		return p
	}
	p := &nvgpu.UVM_MAP_EXTERNAL_ALLOCATION_PARAMS{Base: base, Length: length, GPUAttributesCount: uint64(len(gpus)), RMCtrlFD: -1, HClient: client, HMemory: memory}
	for i, gpu := range gpus {
		p.PerGPUAttributes[i].GPUUUID = osDescGPU(gpu)
	}
	return p
}

// osDescGPU returns the UUID of GPU gpu.
func osDescGPU(gpu uint8) nvgpu.NvUUID {
	return nvgpu.NvUUID{gpu}
}

// osDescUVMUnmap unmaps the length bytes at base on GPU gpu through the UVM
// file.
func osDescUVMUnmap(base, length uint64, gpu uint8) osDescStep {
	return func(a *osDescApp) {
		a.ioctl(&a.uvm.vfsfd, nvgpu.UVM_UNMAP_EXTERNAL, &nvgpu.UVM_UNMAP_EXTERNAL_PARAMS{Base: base, Length: length, GPUUUID: osDescGPU(gpu)})
	}
}

// osDescUVMMapSparse maps the length bytes at base on GPU gpu sparsely
// through the UVM file.
func osDescUVMMapSparse(base, length uint64, gpu uint8) osDescStep {
	return func(a *osDescApp) {
		a.ioctl(&a.uvm.vfsfd, nvgpu.UVM_MAP_EXTERNAL_SPARSE, &nvgpu.UVM_MAP_EXTERNAL_SPARSE_PARAMS{Base: base, Length: length, GPUUUID: osDescGPU(gpu)})
	}
}

// osDescUVMUnregisterGPU unregisters GPU gpu from the UVM file's VA space.
func osDescUVMUnregisterGPU(gpu uint8) osDescStep {
	return func(a *osDescApp) {
		a.ioctl(&a.uvm.vfsfd, nvgpu.UVM_UNREGISTER_GPU, &nvgpu.UVM_UNREGISTER_GPU_PARAMS{GPUUUID: osDescGPU(gpu)})
	}
}

// osDescUVMUnregisterGPUVASpace unregisters GPU gpu's VA space from the UVM
// file's VA space.
func osDescUVMUnregisterGPUVASpace(gpu uint8) osDescStep {
	return func(a *osDescApp) {
		a.ioctl(&a.uvm.vfsfd, nvgpu.UVM_UNREGISTER_GPU_VASPACE, &nvgpu.UVM_UNREGISTER_GPU_VASPACE_PARAMS{GPUUUID: osDescGPU(gpu)})
	}
}

// osDescUVMPage is the address and file offset of the page of the UVM file
// that osDescPinUVMPage pins.
const osDescUVMPage = hostarch.Addr(0x30000000)

// osDescPinUVMPage pins a page of the UVM file as mm.MemoryManager.Pin does
// for a mapping of it, by taking a reference on the page through the file's
// memmap.File, which outlives the mapping.
func osDescPinUVMPage(a *osDescApp) {
	ar, _ := osDescUVMPage.ToRange(uint64(hostarch.PageSize))
	pr := mm.PinnedRange{Source: ar, File: &a.uvm.memmapFile, Offset: uint64(osDescUVMPage)}
	pr.File.IncRef(pr.FileRange(), 0)
	a.uvmPins = append(a.uvmPins, pr)
}

// osDescUnpinUVMPages unpins the pages of the UVM file that osDescPinUVMPage
// pinned.
func osDescUnpinUVMPages(a *osDescApp) {
	mm.Unpin(a.uvmPins)
	a.uvmPins = nil
}

// osDescUVMFree frees the UVM range at base.
func osDescUVMFree(base uint64) osDescStep {
	return func(a *osDescApp) {
		var p marshal.Marshallable
		if a.version.IsGreaterThan(nvconf.NewDriverVersion(590, 44, 0)) {
			p = &nvgpu.UVM_FREE_PARAMS_V590{Base: base}
		} else {
			p = &nvgpu.UVM_FREE_PARAMS{Base: base, Length: osDescRangeLength}
		}
		a.ioctl(&a.uvm.vfsfd, nvgpu.UVM_FREE, p)
	}
}

func TestAnOSDescriptorsPagesStayPinnedUntilItsLastCopyIsFreed(t *testing.T) {
	// The driver keeps an OS descriptor's pages pinned until the descriptor
	// and every copy of its memory are freed: duplicates, imports, the copy
	// an export slot keeps until the slot is exported to again or the export
	// file is closed, and the copy UVM keeps for each external mapping until
	// no part of the mapping remains mapped on its GPU. A fork leaves pinned
	// pages with the parent and gives the child a copy, so while the pages are
	// pinned, a write the parent makes after a fork reaches the pages the GPU
	// accesses. Once they are unpinned, the write goes to a copy.
	freeDesc := osDescFree(0xc1, 0x10, 0xa0)
	dup := osDescDup(0xc1, 0x10, 0xb1, 0xa0)
	export := osDescExport(0xa0)
	importDesc := osDescImport(0xb2)
	createRange := osDescUVMRange(osDescRange)
	mapBase := uint64(osDescRange + osDescRangeLength/2)
	mapDesc := osDescUVMMap(0xa0, mapBase)
	// mapOther maps device 0x10's memory over mapDesc's mapping.
	mapOther := osDescUVMMap(0x10, mapBase)
	unmapDesc := osDescUVMUnmap(mapBase, osDescLength, 0)
	page := uint64(hostarch.PageSize)
	// unmapFirst, unmapMiddle and unmapLast unmap the first, middle and last
	// page of mapDesc's mapping on GPU 0.
	unmapFirst := osDescUVMUnmap(mapBase, page, 0)
	unmapMiddle := osDescUVMUnmap(mapBase+page, page, 0)
	unmapLast := osDescUVMUnmap(mapBase+2*page, page, 0)
	freeRange := osDescUVMFree(osDescRange)
	for _, tc := range []struct {
		name   string
		steps  []osDescStep
		pinned bool
	}{
		{"the descriptor", nil, true},
		{"the descriptor freed", []osDescStep{freeDesc}, false},
		{"a duplicate, the descriptor freed", []osDescStep{dup, freeDesc}, true},
		{"a duplicate of a duplicate, the descriptor and the first duplicate freed", []osDescStep{dup, osDescDup(0xc1, 0x10, 0xb3, 0xb1), freeDesc, osDescFree(0xc1, 0x10, 0xb1)}, true},
		{"a duplicate, then the descriptor and the duplicate freed", []osDescStep{dup, freeDesc, osDescFree(0xc1, 0x10, 0xb1)}, false},
		{"a duplicate, then the device of both freed", []osDescStep{dup, osDescFree(0xc1, 0xc1, 0x10)}, false},
		{"a duplicate failing with a status, the descriptor freed", []osDescStep{osDescFailsWithStatus(dup), freeDesc}, false},
		{"a duplicate failing with an error, the descriptor freed", []osDescStep{osDescFailsWithErrno(dup), freeDesc}, false},
		{"an export, the descriptor freed", []osDescStep{export, freeDesc}, true},
		{"an export, then the descriptor freed and the export file closed", []osDescStep{export, freeDesc, osDescCloseExport}, false},
		{"an export, then the export file registered on the control file, the descriptor freed and the export file closed", []osDescStep{export, osDescRegisterExport, freeDesc, osDescCloseExport}, true},
		{"an export, then the export file registered on the control file, the descriptor freed and both files closed", []osDescStep{export, osDescRegisterExport, freeDesc, osDescCloseExport, osDescCloseCtl}, false},
		{"an export, then registering the export file failing with an error, the descriptor freed and the export file closed", []osDescStep{export, osDescFailsWithErrno(osDescRegisterExport), freeDesc, osDescCloseExport}, false},
		{"an export failing with a status, the descriptor freed", []osDescStep{osDescFailsWithStatus(export), freeDesc}, false},
		{"an export failing with an error, the descriptor freed", []osDescStep{osDescFailsWithErrno(export), freeDesc}, false},
		{"an import, then the descriptor freed and the export file closed", []osDescStep{export, importDesc, freeDesc, osDescCloseExport}, true},
		{"an import, then the descriptor and the import freed and the export file closed", []osDescStep{export, importDesc, freeDesc, osDescFree(0xc2, 0x20, 0xb2), osDescCloseExport}, false},
		{"an import, then the descriptor freed, the export file closed and the import's device freed", []osDescStep{export, importDesc, freeDesc, osDescCloseExport, osDescFree(0xc2, 0xc2, 0x20)}, false},
		{"an import failing with a status, then the descriptor freed and the export file closed", []osDescStep{export, osDescFailsWithStatus(importDesc), freeDesc, osDescCloseExport}, false},
		{"an import failing with an error, then the descriptor freed and the export file closed", []osDescStep{export, osDescFailsWithErrno(importDesc), freeDesc, osDescCloseExport}, false},
		{"a duplicate of an import, then all but the duplicate freed and closed", []osDescStep{export, importDesc, osDescDup(0xc2, 0x20, 0xb3, 0xb2), freeDesc, osDescFree(0xc2, 0x20, 0xb2), osDescCloseExport}, true},
		{"an export to slot 2, then slot 2 exported to with no object and the descriptor freed", []osDescStep{osDescExportSlots(2, 0xa0), osDescExportSlots(2, 0), freeDesc}, false},
		{"an export to slot 2, then slot 1 exported to with no object and the descriptor freed", []osDescStep{osDescExportSlots(2, 0xa0), osDescExportSlots(1, 0), freeDesc}, true},
		{"an import of slots 1 and 2, then the descriptor freed and the export file closed", []osDescStep{osDescExportSlots(2, 0xa0), osDescImportSlots(1, 0xb4, 0xb5), freeDesc, osDescCloseExport}, true},
		{"an import of slots 1 and 2, then the descriptor and the import of slot 2 freed and the export file closed", []osDescStep{osDescExportSlots(2, 0xa0), osDescImportSlots(1, 0xb4, 0xb5), freeDesc, osDescFree(0xc2, 0x20, 0xb5), osDescCloseExport}, false},
		{"an import of slots 1 and 2, then the descriptor freed, the export file closed and the imports' device freed", []osDescStep{osDescExportSlots(2, 0xa0), osDescImportSlots(1, 0xb4, 0xb5), freeDesc, osDescCloseExport, osDescFree(0xc2, 0xc2, 0x20)}, false},
		{"a UVM mapping, the descriptor freed", []osDescStep{createRange, mapDesc, freeDesc}, true},
		{"a UVM mapping, then the descriptor and the mapping's range freed", []osDescStep{createRange, mapDesc, freeDesc, freeRange}, false},
		{"a UVM mapping at its range's base, then the descriptor and the range freed", []osDescStep{createRange, osDescUVMMap(0xa0, osDescRange), freeDesc, freeRange}, false},
		{"a UVM mapping at the next range's base, then the descriptor and the range before it freed", []osDescStep{createRange, osDescUVMRange(osDescNextRange), osDescUVMMap(0xa0, osDescNextRange), freeDesc, freeRange}, true},
		{"a UVM mapping, then the descriptor freed and freeing the mapping's range failing with a status", []osDescStep{createRange, mapDesc, freeDesc, osDescFailsWithStatus(freeRange)}, true},
		{"a UVM mapping, then the descriptor freed and freeing the mapping's range failing with an error", []osDescStep{createRange, mapDesc, freeDesc, osDescFailsWithErrno(freeRange)}, true},
		{"a UVM mapping failing with a status, the descriptor freed", []osDescStep{createRange, osDescFailsWithStatus(mapDesc), freeDesc}, false},
		{"a UVM mapping failing with an error, the descriptor freed", []osDescStep{createRange, osDescFailsWithErrno(mapDesc), freeDesc}, false},
		{"a UVM mapping where creating a range failed with a status, then the descriptor freed and a range freed there", []osDescStep{osDescFailsWithStatus(createRange), mapDesc, freeDesc, freeRange}, true},
		{"a UVM mapping where creating a range failed with an error, then the descriptor freed and a range freed there", []osDescStep{osDescFailsWithErrno(createRange), mapDesc, freeDesc, freeRange}, true},
		{"a UVM mapping, then the descriptor freed and the UVM file closed", []osDescStep{createRange, mapDesc, freeDesc, osDescCloseUVM}, false},
		{"a UVM mapping, then the descriptor freed and the UVM file closed while an event tracker tracks it", []osDescStep{osDescTrack, createRange, mapDesc, freeDesc, osDescCloseUVM}, true},
		{"a UVM mapping, then the descriptor freed and the UVM file and its event tracker's file closed", []osDescStep{osDescTrack, createRange, mapDesc, freeDesc, osDescCloseUVM, osDescCloseTools}, false},
		{"an export whose parameters cannot be copied out, the descriptor freed", []osDescStep{osDescCopyOutFails(export), freeDesc}, true},
		{"an import whose parameters cannot be copied out, then the descriptor freed and the export file closed", []osDescStep{export, osDescCopyOutFails(importDesc), freeDesc, osDescCloseExport}, true},
		{"a UVM mapping whose parameters cannot be copied out, the descriptor freed", []osDescStep{createRange, osDescCopyOutFails(mapDesc), freeDesc}, true},
		{"a UVM mapping in a range whose creation's parameters cannot be copied out, then the descriptor and the range freed", []osDescStep{osDescCopyOutFails(createRange), mapDesc, freeDesc, freeRange}, false},
		{"an export of a device and the descriptor to slots 1 and 2, then slot 2 exported to with no object and the descriptor freed", []osDescStep{osDescExportSlots(1, 0x10, 0xa0), osDescExportSlots(2, 0), freeDesc}, false},
		{"an export of a device and the descriptor to slots 1 and 2, then slot 1 exported to with no object and the descriptor freed", []osDescStep{osDescExportSlots(1, 0x10, 0xa0), osDescExportSlots(1, 0), freeDesc}, true},
		{"a UVM mapping, then the descriptor freed and the UVM file closed while a page of it stays pinned", []osDescStep{createRange, mapDesc, freeDesc, osDescPinUVMPage, osDescCloseUVM}, true},
		{"a UVM mapping, then the descriptor freed, the UVM file closed while a page of it stays pinned and the page unpinned", []osDescStep{createRange, mapDesc, freeDesc, osDescPinUVMPage, osDescCloseUVM, osDescUnpinUVMPages}, false},
		{"a UVM mapping replaced by a mapping of other memory, the descriptor freed", []osDescStep{createRange, mapDesc, mapOther, freeDesc}, false},
		{"a UVM mapping, other memory mapped there on another GPU, the descriptor freed", []osDescStep{createRange, mapDesc, osDescUVMMapOn(0x10, mapBase, 1), freeDesc}, true},
		{"a UVM mapping, then replacing it failing with a status and the descriptor freed", []osDescStep{createRange, mapDesc, osDescFailsWithStatus(mapOther), freeDesc}, true},
		{"a UVM mapping, then replacing it failing with an error and the descriptor freed", []osDescStep{createRange, mapDesc, osDescFailsWithErrno(mapOther), freeDesc}, true},
		{"a UVM mapping mapped again, then the descriptor freed and the mapping unmapped", []osDescStep{createRange, mapDesc, mapDesc, freeDesc, unmapDesc}, false},
		{"a UVM mapping unmapped, the descriptor freed", []osDescStep{createRange, mapDesc, unmapDesc, freeDesc}, false},
		{"a UVM mapping unmapped on another GPU, the descriptor freed", []osDescStep{createRange, mapDesc, osDescUVMUnmap(mapBase, osDescLength, 1), freeDesc}, true},
		{"a UVM mapping, then unmapping it failing with a status and the descriptor freed", []osDescStep{createRange, mapDesc, osDescFailsWithStatus(unmapDesc), freeDesc}, true},
		{"a UVM mapping, then unmapping it failing with an error and the descriptor freed", []osDescStep{createRange, mapDesc, osDescFailsWithErrno(unmapDesc), freeDesc}, true},
		{"a UVM mapping with its first page unmapped, the descriptor freed", []osDescStep{createRange, mapDesc, osDescUVMUnmap(mapBase, page, 0), freeDesc}, true},
		{"a UVM mapping with its last page unmapped, the descriptor freed", []osDescStep{createRange, mapDesc, osDescUVMUnmap(mapBase+osDescLength-page, page, 0), freeDesc}, true},
		{"a UVM mapping with its pages unmapped one at a time, the descriptor freed", []osDescStep{createRange, mapDesc, unmapFirst, unmapMiddle, unmapLast, freeDesc}, false},
		{"a UVM mapping with its middle page unmapped, the descriptor freed", []osDescStep{createRange, mapDesc, unmapMiddle, freeDesc}, true},
		{"a UVM mapping with its middle page unmapped twice, then the page before it unmapped and the descriptor freed", []osDescStep{createRange, mapDesc, unmapMiddle, unmapMiddle, unmapFirst, freeDesc}, true},
		{"a UVM mapping with its middle page unmapped, then the page before it unmapped and the descriptor freed", []osDescStep{createRange, mapDesc, unmapMiddle, unmapFirst, freeDesc}, true},
		{"a UVM mapping with its middle page unmapped, then the page after it unmapped and the descriptor freed", []osDescStep{createRange, mapDesc, unmapMiddle, unmapLast, freeDesc}, true},
		{"a UVM mapping with its middle page unmapped, then the pages before and after it unmapped and the descriptor freed", []osDescStep{createRange, mapDesc, unmapMiddle, unmapFirst, unmapLast, freeDesc}, false},
		{"a UVM mapping with its middle page unmapped, then the pages next to the mapping unmapped and the descriptor freed", []osDescStep{createRange, mapDesc, unmapMiddle, osDescUVMUnmap(mapBase-page, page, 0), osDescUVMUnmap(mapBase+osDescLength, page, 0), freeDesc}, true},
		{"a UVM mapping with its middle page unmapped, then the whole mapping unmapped and the descriptor freed", []osDescStep{createRange, mapDesc, unmapMiddle, unmapDesc, freeDesc}, false},
		{"a UVM mapping with its middle page unmapped, then the descriptor and the mapping's range freed", []osDescStep{createRange, mapDesc, unmapMiddle, freeDesc, freeRange}, false},
		{"a UVM mapping with its middle page unmapped, then the descriptor freed and the UVM file closed", []osDescStep{createRange, mapDesc, unmapMiddle, freeDesc, osDescCloseUVM}, false},
		{"a UVM mapping with its middle page unmapped, then its GPU unregistered and the descriptor freed", []osDescStep{createRange, mapDesc, unmapMiddle, osDescUVMUnregisterGPU(0), freeDesc}, false},
		{"a UVM mapping with other memory mapped over its middle page, then the page before it unmapped and the descriptor freed", []osDescStep{createRange, mapDesc, osDescUVMMapPage(0x10, mapBase+page), unmapFirst, freeDesc}, true},
		{"a UVM mapping with other memory mapped over its middle page, then the pages before and after it unmapped and the descriptor freed", []osDescStep{createRange, mapDesc, osDescUVMMapPage(0x10, mapBase+page), unmapFirst, unmapLast, freeDesc}, false},
		{"a UVM mapping on two GPUs with its middle page unmapped on one, then the pages before and after it unmapped there and the descriptor freed", []osDescStep{createRange, osDescUVMMapOn(0xa0, mapBase, 0, 1), unmapMiddle, unmapFirst, unmapLast, freeDesc}, true},
		{"two UVM mappings, then one unmapped and the descriptor freed", []osDescStep{createRange, mapDesc, osDescUVMMap(0xa0, osDescRange), unmapDesc, freeDesc}, true},
		{"two UVM mappings, then both unmapped and the descriptor freed", []osDescStep{createRange, mapDesc, osDescUVMMap(0xa0, osDescRange), unmapDesc, osDescUVMUnmap(osDescRange, osDescLength, 0), freeDesc}, false},
		{"a UVM mapping with the pages next to it unmapped, the descriptor freed", []osDescStep{createRange, mapDesc, osDescUVMUnmap(mapBase-page, page, 0), osDescUVMUnmap(mapBase+osDescLength, page, 0), freeDesc}, true},
		{"a UVM mapping replaced by a sparse mapping, the descriptor freed", []osDescStep{createRange, mapDesc, osDescUVMMapSparse(mapBase, osDescLength, 0), freeDesc}, false},
		{"a UVM mapping, a sparse mapping on another GPU, the descriptor freed", []osDescStep{createRange, mapDesc, osDescUVMMapSparse(mapBase, osDescLength, 1), freeDesc}, true},
		{"a UVM mapping whose GPU was unregistered, the descriptor freed", []osDescStep{createRange, mapDesc, osDescUVMUnregisterGPU(0), freeDesc}, false},
		{"a UVM mapping, another GPU unregistered, the descriptor freed", []osDescStep{createRange, mapDesc, osDescUVMUnregisterGPU(1), freeDesc}, true},
		{"a UVM mapping whose GPU's VA space was unregistered, the descriptor freed", []osDescStep{createRange, mapDesc, osDescUVMUnregisterGPUVASpace(0), freeDesc}, false},
		{"a UVM mapping, another GPU's VA space unregistered, the descriptor freed", []osDescStep{createRange, mapDesc, osDescUVMUnregisterGPUVASpace(1), freeDesc}, true},
		{"a UVM mapping on two GPUs unmapped on one, the descriptor freed", []osDescStep{createRange, osDescUVMMapOn(0xa0, mapBase, 0, 1), unmapDesc, freeDesc}, true},
		{"a UVM mapping on two GPUs unmapped on both, the descriptor freed", []osDescStep{createRange, osDescUVMMapOn(0xa0, mapBase, 0, 1), unmapDesc, osDescUVMUnmap(mapBase, osDescLength, 1), freeDesc}, false},
	} {
		for _, version := range osDescVersions() {
			t.Run(fmt.Sprintf("%s/%s", version, tc.name), func(t *testing.T) {
				a := newOSDescApp(t, osDescBoot(t), version)
				a.register()
				for _, step := range tc.steps {
					step(a)
				}
				if pinned := a.forkedWriteReachesPins(); pinned != tc.pinned {
					t.Errorf("the parent's write after a fork reached the pages the descriptor pinned = %v, want %v", pinned, tc.pinned)
				}
			})
		}
	}
}

func TestAClientAllocatedThroughAFileIsFreedWithTheControlFileRegisteredOnIt(t *testing.T) {
	// The driver makes the control file registered on a file the owner of
	// the clients allocated through the file, and frees them when the
	// control file is closed. A client's OS descriptor keeps its pages pinned
	// until then.
	for _, tc := range []struct {
		name string
		// registerFirst is true if the export file is registered on the
		// control file before the clients are allocated through the control
		// file.
		registerFirst bool
		steps         []osDescStep
		pinned        bool
	}{
		{"registered before the clients were allocated, the control file closed", true, []osDescStep{osDescCloseCtl}, true},
		{"registered before the clients were allocated, the control file and the export file closed", true, []osDescStep{osDescCloseCtl, osDescCloseExport}, false},
		{"registered after the clients were allocated, the control file closed", false, []osDescStep{osDescRegisterExport, osDescCloseCtl}, false},
	} {
		for _, version := range osDescVersions() {
			t.Run(fmt.Sprintf("%s/%s", version, tc.name), func(t *testing.T) {
				a := newOSDescApp(t, osDescBoot(t), version)
				if tc.registerFirst {
					osDescRegisterExport(a)
				}
				a.register()
				for _, step := range tc.steps {
					step(a)
				}
				if pinned := a.forkedWriteReachesPins(); pinned != tc.pinned {
					t.Errorf("the parent's write after a fork reached the pages the descriptor pinned = %v, want %v", pinned, tc.pinned)
				}
			})
		}
	}
}

func TestFreeingAClientRemovesItFromTheControlFileThatOwnsIt(t *testing.T) {
	for _, version := range osDescVersions() {
		t.Run(version.String(), func(t *testing.T) {
			a := newOSDescApp(t, osDescBoot(t), version)
			osDescRegisterExport(a)
			a.register()
			client := a.ctl.dev.nvp.clients[nvgpu.Handle{Val: 0xc1}]
			if _, ok := a.exp.clients[client]; !ok {
				t.Fatalf("client 0xc1 is not owned by the export file")
			}
			osDescFree(0xc1, 0xc1, 0xc1)(a)
			if _, ok := a.exp.clients[client]; ok {
				t.Errorf("the export file still owns client 0xc1 after it was freed")
			}
		})
	}
}

func TestCopyingAnotherDriverClientsObjectIsRefused(t *testing.T) {
	// The driver looks clients up among all of its clients, so a client that
	// is not nvproxy's could name an OS descriptor whose pin nvproxy does not
	// track. TestExportingToADMABufIsRefusedForMemoryNvproxyCannotKeepPinned
	// covers dma-buf exports.
	for _, tc := range []struct {
		name string
		// copyObject copies client 0xdead's object 0xa0 and returns the
		// ioctl's status.
		copyObject func(a *osDescApp) uint32
	}{
		{"a UVM mapping", func(a *osDescApp) uint32 {
			osDescUVMRange(osDescRange)(a)
			p := osDescUVMMapParams(a, 0xdead, 0xa0, osDescRange, osDescLength, []uint8{0})
			if err := a.ioctlAnyStatus(&a.uvm.vfsfd, nvgpu.UVM_MAP_EXTERNAL_ALLOCATION, p); err != nil {
				a.t.Fatalf("UVM_MAP_EXTERNAL_ALLOCATION: %v", err)
			}
			return p.GetStatus()
		}},
		{"an export to a file", func(a *osDescApp) uint32 {
			p := &nvgpu.NV0000_CTRL_OS_UNIX_EXPORT_OBJECT_TO_FD_PARAMS{Object: osDescRMObject(0x10, 0x10, 0xa0), FD: osDescExportFD}
			a.copyOut(p, osDescCtrlParams)
			ioctlParams := &nvgpu.NVOS54_PARAMETERS{HClient: nvgpu.Handle{Val: 0xdead}, HObject: nvgpu.Handle{Val: 0xdead}, Cmd: nvgpu.NV0000_CTRL_CMD_OS_UNIX_EXPORT_OBJECT_TO_FD, Params: nvgpu.P64(osDescCtrlParams), ParamsSize: uint32(p.SizeBytes())}
			if err := a.ioctlAnyStatus(&a.ctl.vfsfd, frontendIoctlCmd(nvgpu.NV_ESC_RM_CONTROL, uint32(ioctlParams.SizeBytes())), ioctlParams); err != nil {
				a.t.Fatalf("NV_ESC_RM_CONTROL: %v", err)
			}
			return ioctlParams.Status
		}},
	} {
		for _, version := range osDescVersions() {
			t.Run(fmt.Sprintf("%s/%s", version, tc.name), func(t *testing.T) {
				a := newOSDescApp(t, osDescBoot(t), version)
				a.register()
				if got, want := tc.copyObject(a), uint32(nvgpu.NV_ERR_INVALID_CLIENT); got != want {
					t.Errorf("status = %#x, want %#x", got, want)
				}
			})
		}
	}
}

func TestCheckpointingIsRefusedForStateRestoreCannotRecreate(t *testing.T) {
	// The driver's copies of an OS descriptor's memory in export slots and
	// UVM external mappings are not restored, so nvproxy could not hold the
	// pin after restore. Restore allocates a client through the file it was
	// allocated through, which has no registered control file then, so the
	// driver would not give the client to the control file that owned it.
	for _, tc := range []struct {
		name string
		// registerFirst is true if the export file is registered on the
		// control file before the clients are allocated through the control
		// file.
		registerFirst bool
		steps         []osDescStep
		refused       bool
	}{
		{"an export slot keeps the freed descriptor's pages pinned", false, []osDescStep{osDescExport(0xa0), osDescFree(0xc1, 0x10, 0xa0)}, true},
		{"a UVM mapping keeps the freed descriptor's pages pinned", false, []osDescStep{osDescUVMRange(osDescRange), osDescUVMMap(0xa0, osDescRange), osDescFree(0xc1, 0x10, 0xa0)}, true},
		{"the descriptor freed", false, []osDescStep{osDescFree(0xc1, 0x10, 0xa0)}, false},
		{"the descriptor freed after an export, and the export file closed", false, []osDescStep{osDescExport(0xa0), osDescFree(0xc1, 0x10, 0xa0), osDescCloseExport}, false},
		{"clients owned by the export file registered on the control file they were allocated through", true, []osDescStep{osDescFree(0xc1, 0x10, 0xa0)}, true},
		{"clients allocated through the control file before the export file was registered on it", false, []osDescStep{osDescRegisterExport, osDescFree(0xc1, 0x10, 0xa0)}, false},
	} {
		for _, version := range osDescVersions() {
			t.Run(fmt.Sprintf("%s/%s", version, tc.name), func(t *testing.T) {
				a := newOSDescApp(t, osDescBoot(t), version)
				if tc.registerFirst {
					osDescRegisterExport(a)
				}
				a.register()
				for _, step := range tc.steps {
					step(a)
				}
				refused := func() (refused bool) {
					defer func() {
						refused = recover() != nil
					}()
					a.ctl.dev.nvp.beforeSave()
					return false
				}()
				if refused != tc.refused {
					t.Errorf("checkpoint refused = %v, want %v", refused, tc.refused)
				}
			})
		}
	}
}

func TestExportingToADMABufIsRefusedForMemoryNvproxyCannotKeepPinned(t *testing.T) {
	// The driver keeps a copy of a dma-buf's objects until the dma-buf is
	// released, which nvproxy cannot see, so it cannot keep an exported OS
	// descriptor's pages pinned for as long as the driver uses them.
	for _, tc := range []struct {
		name    string
		objects []uint32
		// toExisting is true if the objects are added to an existing
		// dma-buf.
		toExisting bool
		// client is the objects' client.
		client uint32
		status uint32
	}{
		{"the descriptor", []uint32{0xa0}, false, 0xc1, nvgpu.NV_ERR_NOT_SUPPORTED},
		{"a duplicate of the descriptor", []uint32{0xb1}, false, 0xc1, nvgpu.NV_ERR_NOT_SUPPORTED},
		{"a device and the descriptor", []uint32{0x10, 0xa0}, false, 0xc1, nvgpu.NV_ERR_NOT_SUPPORTED},
		{"a device", []uint32{0x10}, false, 0xc1, nvgpu.NV_OK},
		{"the descriptor added to an existing dma-buf", []uint32{0xa0}, true, 0xc1, nvgpu.NV_ERR_NOT_SUPPORTED},
		{"a device added to an existing dma-buf", []uint32{0x10}, true, 0xc1, nvgpu.NV_OK},
		// The driver looks clients up among all of its clients, so a client
		// that is not nvproxy's could name an OS descriptor that nvproxy
		// does not know of.
		{"an object of another driver client", []uint32{0x10}, false, 0xdead, nvgpu.NV_ERR_INVALID_CLIENT},
		{"an object of another driver client added to an existing dma-buf", []uint32{0x10}, true, 0xdead, nvgpu.NV_ERR_INVALID_CLIENT},
	} {
		for _, version := range osDescVersions() {
			t.Run(fmt.Sprintf("%s/%s", version, tc.name), func(t *testing.T) {
				a := newOSDescApp(t, osDescBoot(t), version)
				a.register()
				osDescDup(0xc1, 0x10, 0xb1, 0xa0)(a)
				fd := int32(-1)
				if tc.toExisting {
					fd = osDescDMABuf(t, a)
				}
				var handles [nvgpu.NV_DMABUF_EXPORT_MAX_HANDLES]nvgpu.Handle
				for i, h := range tc.objects {
					handles[i] = nvgpu.Handle{Val: h}
				}
				n := uint32(len(tc.objects))
				var p interface {
					marshal.Marshallable
					nvgpu.HasStatus
				}
				switch {
				case version.IsGreaterThan(nvconf.NewDriverVersion(580, 65, 5)):
					p = &nvgpu.IoctlExportToDMABufFD_V580{FD: fd, HClient: nvgpu.Handle{Val: tc.client}, TotalObjects: n, NumObjects: n, Handles: handles}
				case version.IsGreaterThan(nvconf.NewDriverVersion(570, 86, 14)):
					p = &nvgpu.IoctlExportToDMABufFD_V570{FD: fd, HClient: nvgpu.Handle{Val: tc.client}, TotalObjects: n, NumObjects: n, Handles: handles}
				default:
					p = &nvgpu.IoctlExportToDMABufFD{FD: fd, HClient: nvgpu.Handle{Val: tc.client}, TotalObjects: n, NumObjects: n, Handles: handles}
				}
				if err := a.ioctlAnyStatus(&a.ctl.vfsfd, frontendIoctlCmd(nvgpu.NV_ESC_EXPORT_TO_DMABUF_FD, uint32(p.SizeBytes())), p); err != nil {
					t.Fatalf("NV_ESC_EXPORT_TO_DMABUF_FD: %v", err)
				}
				if got := p.GetStatus(); got != tc.status {
					t.Errorf("NV_ESC_EXPORT_TO_DMABUF_FD status = %#x, want %#x", got, tc.status)
				}
			})
		}
	}
}

// osDescDMABuf installs a dma-buf file, which wraps an eventfd, in a's FD
// table and returns its FD.
func osDescDMABuf(t *testing.T, a *osDescApp) int32 {
	t.Helper()
	hostFD, err := unix.Eventfd(0, unix.EFD_CLOEXEC)
	if err != nil {
		t.Fatalf("eventfd: %v", err)
	}
	w := &dmaBufFDWrapper{hostFD: int32(hostFD)}
	vd := kernel.KernelFromContext(a.ctx).VFS().NewAnonVirtualDentry("nvproxy-test")
	defer vd.DecRef(a.ctx)
	if err := w.vfsfd.Init(w, linux.O_RDWR, auth.CredentialsFromContext(a.ctx), vd.Mount(), vd.Dentry(), &vfs.FileDescriptionOptions{UseDentryMetadata: true}); err != nil {
		unix.Close(hostFD)
		t.Fatalf("FileDescription.Init: %v", err)
	}
	fd := osDescInstall(t, a.task, a.ctx, 0, &w.vfsfd)
	t.Cleanup(func() {
		if file := a.task.FDTable().Remove(a.ctx, fd); file != nil {
			file.DecRef(a.ctx)
		}
	})
	return fd
}

// osDescVersions returns the driver versions whose ABIs the tests use, which
// between them have every layout of the parameters the tests pass.
func osDescVersions() []nvconf.DriverVersion {
	Init()
	newest := LatestDriver()
	for version := range abis {
		if version.IsGreaterThan(newest) {
			newest = version
		}
	}
	return []nvconf.DriverVersion{nvconf.NewDriverVersion(535, 104, 05), nvconf.NewDriverVersion(570, 86, 15), newest}
}

// osDescBoot returns a new kernel.
func osDescBoot(t *testing.T) *kernel.Kernel {
	t.Helper()
	k, err := testutil.Boot()
	if err != nil {
		t.Fatalf("Boot: %v", err)
	}
	return k
}
