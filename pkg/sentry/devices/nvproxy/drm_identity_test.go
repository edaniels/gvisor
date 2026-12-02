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
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/bpf"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/devutil"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/seccomp"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/sentry/devices/nvproxy/nvconf"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/runsc/config"
)

// TestDRMOpenRejectsSubstitutedDeviceNumber checks that the canonical path
// cannot select a host render node with a different device number.
func TestDRMOpenRejectsSubstitutedDeviceNumber(t *testing.T) {
	root := t.TempDir()
	dri := filepath.Join(root, "dri")
	if err := os.Mkdir(dri, 0755); err != nil {
		t.Fatalf("Mkdir(dri) failed: %v", err)
	}
	hostRenderD129 := filepath.Join(dri, "renderD129")
	if err := os.WriteFile(hostRenderD129, nil, 0600); err != nil {
		t.Fatalf("WriteFile(renderD129) failed: %v", err)
	}
	if err := os.Link(hostRenderD129, filepath.Join(dri, "renderD128")); err != nil {
		t.Fatalf("Link(renderD129, renderD128) failed: %v", err)
	}

	host := drmNvidiaHost()
	previousIoctl, previousDir, previousFstat := drmHostIoctl, drmHostDevDir, drmHostFstat
	drmHostIoctl, drmHostDevDir = host.ioctl, root
	drmHostFstat = func(fd int, stat *unix.Stat_t) error {
		stat.Mode = unix.S_IFCHR | 0600
		stat.Rdev = unix.Mkdev(linux.DRM_MAJOR, 129)
		return nil
	}
	t.Cleanup(func() {
		drmHostIoctl, drmHostDevDir, drmHostFstat = previousIoctl, previousDir, previousFstat
	})
	ctx := contexttest.Context(t)
	nvp := newDRMTestNvproxy(t, nvconf.NewDriverVersion(570, 195, 3))
	file, err := openDRMRenderNodeFile(t, ctx, nvp, drmTestMinor, linux.O_RDWR)
	if file != nil {
		file.DecRef(ctx)
		t.Fatal("Open() reached host renderD129 through renderD128, want ENXIO")
	}
	if !linuxerr.Equals(linuxerr.ENXIO, err) {
		t.Fatalf("Open() of substituted renderD129 = %v, want ENXIO", err)
	}
	if len(host.hostFDs) != 0 {
		t.Errorf("substituted host device got %d driver ioctls, want none", len(host.hostFDs))
	}
}

// TestDRMOpenRejectsExtendedPrimaryAlias checks that a primary node cannot
// impersonate a render node in the extended minor range.
func TestDRMOpenRejectsExtendedPrimaryAlias(t *testing.T) {
	root := t.TempDir()
	dri := filepath.Join(root, "dri")
	if err := os.Mkdir(dri, 0755); err != nil {
		t.Fatalf("Mkdir(dri) failed: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dri, "renderD200"), nil, 0600); err != nil {
		t.Fatalf("WriteFile(renderD200) failed: %v", err)
	}
	host := drmNvidiaHost()
	subtypeCalls := 0
	previousIoctl, previousDir, previousFstat := drmHostIoctl, drmHostDevDir, drmHostFstat
	drmHostIoctl = func(hostFD int32, cmd uint32, buf []byte) (uintptr, error) {
		if cmd == drmIoctlModeGetResources {
			subtypeCalls++
			return 0, nil
		}
		return host.ioctl(hostFD, cmd, buf)
	}
	drmHostDevDir = root
	drmHostFstat = func(fd int, stat *unix.Stat_t) error {
		stat.Mode = unix.S_IFCHR | 0600
		stat.Rdev = unix.Mkdev(linux.DRM_MAJOR, 200)
		return nil
	}
	t.Cleanup(func() {
		drmHostIoctl, drmHostDevDir, drmHostFstat = previousIoctl, previousDir, previousFstat
	})
	ctx := contexttest.Context(t)
	nvp := newDRMTestNvproxy(t, nvconf.NewDriverVersion(570, 195, 3))
	file, err := openDRMRenderNodeFile(t, ctx, nvp, 200, linux.O_RDWR)
	if file != nil {
		file.DecRef(ctx)
		t.Fatal("Open() registered extended primary card200 as renderD200, want ENXIO")
	}
	if !linuxerr.Equals(linuxerr.ENXIO, err) {
		t.Fatalf("Open() of extended primary alias = %v, want ENXIO", err)
	}
	if subtypeCalls != 1 {
		t.Errorf("MODE_GETRESOURCES calls = %d, want 1", subtypeCalls)
	}
}

const drmFIFOChildEnv = "GVISOR_DRM_FIFO_CHILD"

// TestDRMGoferOpenRejectsFIFOWithoutBlocking checks replacement of a verified
// backing entry with a FIFO before a guest open without O_NONBLOCK.
func TestDRMGoferOpenRejectsFIFOWithoutBlocking(t *testing.T) {
	if os.Getenv(drmFIFOChildEnv) != "" {
		host := drmNvidiaHost()
		root := useDRMFakeHost(t, host)
		ctx := contexttest.Context(t)
		serverFD, stopGofer := startDRMTestGoferWithHostFIFO(t, root, config.HostFifoOpen)
		devClient, err := devutil.NewGoferClient(ctx, "display", serverFD)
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
		vd := vfsObj.NewAnonVirtualDentry("drm_fifo_test")
		defer vd.DecRef(ctx)
		dev := &drmRenderDevice{nvp: nvp, minor: drmTestMinor}
		setDRMRenderClientForTest(nvp, drmTestMinor, devClient)
		file, err := dev.Open(ctx, vd.Mount(), vd.Dentry(), vfs.OpenOptions{Flags: linux.O_RDONLY})
		if err != nil {
			t.Fatalf("verified Open() failed: %v", err)
		}
		file.DecRef(ctx)
		renderPath := filepath.Join(root, "dri", "renderD128")
		if err := os.Remove(renderPath); err != nil {
			t.Fatalf("removing verified entry failed: %v", err)
		}
		if err := unix.Mkfifo(renderPath, 0600); err != nil {
			t.Fatalf("Mkfifo(renderD128) failed: %v", err)
		}
		previousFstat := drmHostFstat
		drmHostFstat = unix.Fstat
		t.Cleanup(func() {
			drmHostFstat = previousFstat
		})
		hostCalls := len(host.hostFDs)
		file, err = dev.Open(ctx, vd.Mount(), vd.Dentry(), vfs.OpenOptions{Flags: linux.O_RDONLY})
		if file != nil {
			file.DecRef(ctx)
			t.Fatal("Open() succeeded with a substituted FIFO, want ENXIO")
		}
		if !linuxerr.Equals(linuxerr.ENXIO, err) {
			t.Fatalf("Open() with substituted FIFO = %v, want ENXIO", err)
		}
		if got := len(host.hostFDs); got != hostCalls {
			t.Errorf("substituted FIFO caused %d host ioctls, want none", got-hostCalls)
		}
		fmt.Println("GVISOR_DRM_FIFO_TEST_PASSED")
		return
	}

	var output bytes.Buffer
	cmd := exec.Command("/proc/self/exe", "-test.run=^TestDRMGoferOpenRejectsFIFOWithoutBlocking$", "-test.v")
	cmd.Env = append(os.Environ(), drmFIFOChildEnv+"=1")
	cmd.Stdout = &output
	cmd.Stderr = &output
	if err := cmd.Start(); err != nil {
		t.Fatalf("starting DRM FIFO child failed: %v", err)
	}
	waitDone := make(chan error, 1)
	go func() {
		waitDone <- cmd.Wait()
	}()
	timer := time.NewTimer(10 * time.Second)
	defer timer.Stop()
	select {
	case err := <-waitDone:
		if err != nil {
			t.Fatalf("DRM FIFO child failed: %v\n%s", err, output.String())
		}
	case <-timer.C:
		if err := cmd.Process.Kill(); err != nil {
			t.Errorf("killing blocked DRM FIFO child failed: %v", err)
		}
		<-waitDone
		t.Fatalf("DRM FIFO open blocked for 10 seconds\n%s", output.String())
	}
	if !strings.Contains(output.String(), "GVISOR_DRM_FIFO_TEST_PASSED") {
		t.Fatalf("DRM FIFO child did not reach its final assertion\n%s", output.String())
	}
}

// TestDRMRenderOpenUsesClientIdentity checks shared registration and
// per-instance display authorization through ordinary dev gofers.
func TestDRMRenderOpenUsesClientIdentity(t *testing.T) {
	for _, registrationOrder := range [][]string{{"display", "display-two"}, {"display-two", "display"}} {
		t.Run(strings.Join(registrationOrder, " then "), func(t *testing.T) {
			host := drmNvidiaHost()
			root := useDRMFakeHost(t, host)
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
				UseDevGofer:   true,
			}); err != nil {
				t.Fatalf("nvproxy.Register failed: %v", err)
			}
			contexts := make(map[string]context.Context)
			clients := make(map[string]*devutil.GoferClient)
			for _, containerName := range []string{"display", "display-two", "graphics"} {
				serverFD, stopGofer := startDRMTestGofer(t, root)
				devClient, err := devutil.NewGoferClient(ctx, "restarted", serverFD)
				if err != nil {
					stopGofer()
					t.Fatalf("NewGoferClient(%q) failed: %v", containerName, err)
				}
				t.Cleanup(func() {
					devClient.Close()
					stopGofer()
				})
				clients[containerName] = devClient
				contexts[containerName] = context.WithValue(ctx, devutil.CtxDevGoferClient, devClient)
			}
			for _, containerName := range registrationOrder {
				if err := RegisterDRMRenderNode(vfsObj, linux.DRM_MAJOR, drmTestMinor, clients[containerName]); err != nil {
					t.Fatalf("RegisterDRMRenderNode(%q) failed: %v", containerName, err)
				}
			}
			registered := vfsObj.GetRegisteredDevice(vfs.CharDevice, linux.DRM_MAJOR, drmTestMinor)
			dev, ok := registered.(*drmRenderDevice)
			if !ok {
				t.Fatalf("registered device = %T, want drmRenderDevice", registered)
			}
			vd := vfsObj.NewAnonVirtualDentry("drm_container_auth_test")
			defer vd.DecRef(ctx)
			hostCallsBeforeGraphics := len(host.hostFDs)
			file, err := dev.Open(contexts["graphics"], vd.Mount(), vd.Dentry(), vfs.OpenOptions{Flags: linux.O_RDWR})
			if file != nil {
				file.DecRef(ctx)
				t.Error("graphics-only sibling opened the display-registered render node")
			}
			if !linuxerr.Equals(linuxerr.ENXIO, err) {
				t.Errorf("graphics-only sibling open = %v, want ENXIO", err)
			}
			if got := len(host.hostFDs); got != hostCallsBeforeGraphics {
				t.Errorf("graphics-only sibling caused %d host ioctls, want none", got-hostCallsBeforeGraphics)
			}
			for _, containerName := range registrationOrder {
				file, err := dev.Open(contexts[containerName], vd.Mount(), vd.Dentry(), vfs.OpenOptions{Flags: linux.O_RDWR})
				if err != nil {
					t.Errorf("display container %q open failed: %v", containerName, err)
					continue
				}
				file.DecRef(ctx)
			}
		})
	}
}

// TestDRMRenderOpenUsesCIDContext checks production context resolution for
// overlapping container names and both removal orders.
func TestDRMRenderOpenUsesCIDContext(t *testing.T) {
	for _, removeCID := range []string{"cid-a", "cid-b"} {
		t.Run("remove "+removeCID, func(t *testing.T) {
			host := drmNvidiaHost()
			root := useDRMFakeHost(t, host)
			ctx := contexttest.Context(t)
			k := &kernel.Kernel{}
			k.RestoreContainerMapping(map[string]string{"initial-a": "cid-a", "initial-b": "cid-b"})
			defer func() {
				k.RemoveDevGofer("cid-a")
				k.RemoveDevGofer("cid-b")
			}()
			clients := make(map[string]*devutil.GoferClient)
			contexts := make(map[string]context.Context)
			for _, cid := range []string{"cid-a", "cid-b"} {
				k.RegisterContainerName(cid, "restarted")
				serverFD, stopGofer := startDRMTestGofer(t, root)
				if err := k.AddDevGofer(cid, "restarted", serverFD); err != nil {
					stopGofer()
					t.Fatalf("AddDevGofer(%q) failed: %v", cid, err)
				}
				t.Cleanup(stopGofer)
				clients[cid] = k.GetDevGoferClientByCID(cid)
				if cid == "cid-a" {
					contexts[cid] = (&kernel.CreateProcessArgs{ContainerID: cid}).NewContext(k)
				}
			}
			contexts["cid-b"] = (&kernel.CreateProcessArgs{ContainerID: "cid-b"}).NewContext(k)
			vfsObj := &vfs.VirtualFilesystem{}
			if err := vfsObj.Init(ctx); err != nil {
				t.Fatalf("VFS init failed: %v", err)
			}
			Init()
			if _, err := Register(vfsObj, &Options{
				DriverVersion: nvconf.NewDriverVersion(570, 195, 3),
				DriverCaps:    nvconf.CapGraphics | nvconf.CapDisplay,
				HostSettings:  &nvconf.HostSettings{},
				UseDevGofer:   true,
			}); err != nil {
				t.Fatalf("nvproxy.Register failed: %v", err)
			}
			if err := RegisterDRMRenderNode(vfsObj, linux.DRM_MAJOR, drmTestMinor, clients["cid-b"]); err != nil {
				t.Fatalf("RegisterDRMRenderNode(cid-b) failed: %v", err)
			}
			registered := vfsObj.GetRegisteredDevice(vfs.CharDevice, linux.DRM_MAJOR, drmTestMinor)
			dev, ok := registered.(*drmRenderDevice)
			if !ok {
				t.Fatalf("registered device = %T, want drmRenderDevice", registered)
			}
			vd := vfsObj.NewAnonVirtualDentry("drm_cid_context_test")
			defer vd.DecRef(ctx)
			if clients["cid-a"] == nil || clients["cid-b"] == nil {
				t.Fatal("kernel returned a nil client after AddDevGofer")
			}
			if got := k.GetDevGoferClient("restarted"); got == nil {
				t.Fatal("kernel returned a nil client for restarted")
			}
			if got := contexts["cid-a"].Value(devutil.CtxDevGoferClient); got != clients["cid-a"] {
				t.Errorf("CreateProcessArgs context for cid-a = %p, want %p", got, clients["cid-a"])
			}
			if got := contexts["cid-b"].Value(devutil.CtxDevGoferClient); got != clients["cid-b"] {
				t.Errorf("CreateProcessArgs context for cid-b = %p, want %p", got, clients["cid-b"])
			}
			if got := devutil.GoferClientFromContext(contexts["cid-a"]); got != clients["cid-a"] {
				t.Errorf("cid-a resolves client %p, want its own %p", got, clients["cid-a"])
			}
			if got := devutil.GoferClientFromContext(contexts["cid-b"]); got != clients["cid-b"] {
				t.Errorf("cid-b resolves client %p, want its own %p", got, clients["cid-b"])
			}
			hostCalls := len(host.hostFDs)
			file, err := dev.Open(contexts["cid-a"], vd.Mount(), vd.Dentry(), vfs.OpenOptions{Flags: linux.O_RDWR})
			if file != nil {
				file.DecRef(ctx)
				t.Error("unauthorized cid-a opened through the other CID's client")
			}
			if !linuxerr.Equals(linuxerr.ENXIO, err) {
				t.Errorf("unauthorized cid-a open = %v, want ENXIO", err)
			}
			if got := len(host.hostFDs); got != hostCalls {
				t.Errorf("unauthorized cid-a caused %d host ioctls, want none", got-hostCalls)
			}
			file, err = dev.Open(contexts["cid-b"], vd.Mount(), vd.Dentry(), vfs.OpenOptions{Flags: linux.O_RDWR})
			if err != nil {
				t.Fatalf("authorized cid-b open failed: %v", err)
			}
			file.DecRef(ctx)
			UnregisterDRMRenderNodeClient(vfsObj, clients[removeCID])
			k.RemoveDevGofer(removeCID)
			if got := k.GetDevGoferClientByCID(removeCID); got != nil {
				t.Errorf("removed CID resolves client %p, want nil", got)
			}
			if got := devutil.GoferClientFromContext(contexts[removeCID]); got != nil {
				t.Errorf("removed CID context resolves client %p, want nil", got)
			}
			remainingCID := "cid-a"
			if removeCID == "cid-a" {
				remainingCID = "cid-b"
			}
			if got := k.GetDevGoferClient("restarted"); got != clients[remainingCID] {
				t.Errorf("name lookup after removing %s = %p, want remaining client %p", removeCID, got, clients[remainingCID])
			}
			if remainingCID == "cid-a" {
				if err := RegisterDRMRenderNode(vfsObj, linux.DRM_MAJOR, drmTestMinor, clients["cid-a"]); err != nil {
					t.Fatalf("RegisterDRMRenderNode(cid-a) failed: %v", err)
				}
			}
			file, err = dev.Open(contexts[remainingCID], vd.Mount(), vd.Dentry(), vfs.OpenOptions{Flags: linux.O_RDWR})
			if err != nil {
				t.Fatalf("remaining authorized %s open failed: %v", remainingCID, err)
			}
			file.DecRef(ctx)
		})
	}
}

// TestDRMRenderOpenRejectsClosedPredecessorReplacement checks that closing and
// unregistering a predecessor cannot authorize a same-name replacement.
func TestDRMRenderOpenRejectsClosedPredecessorReplacement(t *testing.T) {
	host := drmNvidiaHost()
	root := useDRMFakeHost(t, host)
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
		UseDevGofer:   true,
	}); err != nil {
		t.Fatalf("nvproxy.Register failed: %v", err)
	}
	newClient := func(containerName string) (context.Context, *devutil.GoferClient, func()) {
		serverFD, stopGofer := startDRMTestGofer(t, root)
		devClient, err := devutil.NewGoferClient(ctx, containerName, serverFD)
		if err != nil {
			stopGofer()
			t.Fatalf("NewGoferClient(%q) failed: %v", containerName, err)
		}
		return context.WithValue(ctx, devutil.CtxDevGoferClient, devClient), devClient, func() {
			devClient.Close()
			stopGofer()
		}
	}
	_, predecessor, stopPredecessor := newClient("restarted")
	defer stopPredecessor()
	otherCtx, other, stopOther := newClient("other")
	defer stopOther()
	if err := RegisterDRMRenderNode(vfsObj, linux.DRM_MAJOR, drmTestMinor, predecessor); err != nil {
		t.Fatalf("RegisterDRMRenderNode(predecessor) failed: %v", err)
	}
	if err := RegisterDRMRenderNode(vfsObj, linux.DRM_MAJOR, drmTestMinor, other); err != nil {
		t.Fatalf("RegisterDRMRenderNode(other) failed: %v", err)
	}
	UnregisterDRMRenderNodeClient(vfsObj, predecessor)
	predecessor.Close()
	replacementCtx, _, stopReplacement := newClient("restarted")
	defer stopReplacement()
	registered := vfsObj.GetRegisteredDevice(vfs.CharDevice, linux.DRM_MAJOR, drmTestMinor)
	dev, ok := registered.(*drmRenderDevice)
	if !ok {
		t.Fatalf("registered device = %T, want drmRenderDevice", registered)
	}
	vd := vfsObj.NewAnonVirtualDentry("drm_closed_predecessor_test")
	defer vd.DecRef(ctx)
	hostCalls := len(host.hostFDs)
	file, err := dev.Open(replacementCtx, vd.Mount(), vd.Dentry(), vfs.OpenOptions{Flags: linux.O_RDWR})
	if file != nil {
		file.DecRef(ctx)
		t.Error("same-name replacement inherited a closed predecessor's authorization")
	}
	if !linuxerr.Equals(linuxerr.ENXIO, err) {
		t.Errorf("same-name replacement open = %v, want ENXIO", err)
	}
	if got := len(host.hostFDs); got != hostCalls {
		t.Errorf("same-name replacement caused %d host ioctls, want none", got-hostCalls)
	}
	file, err = dev.Open(otherCtx, vd.Mount(), vd.Dentry(), vfs.OpenOptions{Flags: linux.O_RDWR})
	if err != nil {
		t.Fatalf("other authorized client open failed: %v", err)
	}
	file.DecRef(ctx)
}

// TestDRMValidationFilterCapabilities checks validation ioctls against the
// compiled production filter for the capabilities requested by the container.
func TestDRMValidationFilterCapabilities(t *testing.T) {
	for _, c := range []struct {
		name string
		caps nvconf.DriverCaps
		cmd  uint32
		want linux.BPFAction
	}{
		{name: "compute utility VERSION", caps: nvconf.DefaultDriverCaps, cmd: drmIoctlVersion, want: linux.SECCOMP_RET_KILL_PROCESS},
		{name: "display VERSION", caps: nvconf.CapDisplay, cmd: drmIoctlVersion, want: linux.SECCOMP_RET_ALLOW},
		{name: "display subtype", caps: nvconf.CapDisplay, cmd: drmIoctlModeGetResources, want: linux.SECCOMP_RET_ALLOW},
	} {
		t.Run(c.name, func(t *testing.T) {
			program := seccomp.Program{
				RuleSets: []seccomp.RuleSet{{
					Rules:  Filters(c.caps),
					Action: seccomp.Allow,
				}},
				Options: seccomp.ProgramOptions{
					DefaultAction: seccomp.KillProcess,
					BadArchAction: seccomp.KillProcess,
				},
			}
			instructions, _, err := program.Build()
			if err != nil {
				t.Fatalf("building production filter failed: %v", err)
			}
			compiled, err := bpf.Compile(instructions, true)
			if err != nil {
				t.Fatalf("compiling production filter failed: %v", err)
			}
			data := linux.SeccompData{
				Nr:   unix.SYS_IOCTL,
				Arch: seccomp.LINUX_AUDIT_ARCH,
				Args: [6]uint64{0, uint64(c.cmd)},
			}
			buf := make([]byte, (&linux.SeccompData{}).SizeBytes())
			got, err := bpf.Exec[bpf.NativeEndian](compiled, seccomp.DataAsBPFInput(&data, buf))
			if err != nil {
				t.Fatalf("executing production filter failed: %v", err)
			}
			if got != uint32(c.want) {
				t.Errorf("filter result for command %#x = %#x, want %#x", c.cmd, got, uint32(c.want))
			}
		})
	}
}

const drmProductionFilterResultEnv = "GVISOR_DRM_PRODUCTION_FILTER_RESULT"

const drmProductionFilterProbe = `#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stdio.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

static char buf[64];

int main(int argc, char **argv) {
    int result_fd = open(argv[1], O_RDWR);
    char *result = mmap(NULL, 64, PROT_READ | PROT_WRITE, MAP_SHARED, result_fd, 0);
    int fd = open("/dev/null", O_RDONLY);
    if (result == MAP_FAILED || fd < 0) {
        return 90;
    }
    struct sock_filter instructions[] = {
%s
    };
    struct sock_fprog program = {sizeof(instructions) / sizeof(instructions[0]), instructions};
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)) {
        return 91;
    }
    if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &program)) {
        return 92;
    }
    errno = 0;
    ioctl(fd, 0xc0406400, buf);
    snprintf(result, 64, "%%d", errno);
    return 0;
}
`

// TestDRMProductionFilterVersionSyscall executes VERSION under the production
// filter and checks both the denied SIGSYS and permitted ENOTTY outcomes.
func TestDRMProductionFilterVersionSyscall(t *testing.T) {
	for _, c := range []struct {
		name       string
		caps       nvconf.DriverCaps
		wantSIGSYS bool
	}{
		{name: "denied VERSION", caps: nvconf.DefaultDriverCaps, wantSIGSYS: true},
		{name: "permitted VERSION", caps: nvconf.CapDisplay},
	} {
		t.Run(c.name, func(t *testing.T) {
			program := &seccomp.Program{
				RuleSets: []seccomp.RuleSet{{
					Rules:  Filters(c.caps),
					Action: seccomp.Allow,
				}},
				Options: seccomp.ProgramOptions{
					DefaultAction: seccomp.KillProcess,
					BadArchAction: seccomp.KillProcess,
				},
			}
			instructions, _, err := program.Build()
			if err != nil {
				t.Fatalf("building production filter failed: %v", err)
			}
			var initializers strings.Builder
			for _, instruction := range instructions {
				fmt.Fprintf(&initializers, "{%#x, %#x, %#x, %#x},\n", instruction.OpCode, instruction.JumpIfTrue, instruction.JumpIfFalse, instruction.K)
			}
			sourcePath := filepath.Join(t.TempDir(), "probe.c")
			if err := os.WriteFile(sourcePath, []byte(fmt.Sprintf(drmProductionFilterProbe, initializers.String())), 0600); err != nil {
				t.Fatalf("writing production probe failed: %v", err)
			}
			compiler, err := exec.LookPath("clang")
			if err != nil {
				compiler, err = exec.LookPath("cc")
				if err != nil {
					t.Fatalf("finding C compiler failed: %v", err)
				}
			}
			helperPath := filepath.Join(t.TempDir(), "probe")
			if output, err := exec.Command(compiler, "-O0", "-o", helperPath, sourcePath).CombinedOutput(); err != nil {
				t.Fatalf("compiling production probe failed: %v\n%s", err, output)
			}
			resultPath := filepath.Join(t.TempDir(), "result")
			if err := os.WriteFile(resultPath, make([]byte, 64), 0600); err != nil {
				t.Fatalf("creating result mapping failed: %v", err)
			}
			cmd := exec.Command(helperPath, resultPath)
			output, err := cmd.CombinedOutput()
			resultBytes, readErr := os.ReadFile(resultPath)
			if readErr != nil {
				t.Fatalf("reading result mapping failed: %v", readErr)
			}
			result := strings.TrimRight(string(resultBytes), "\x00")
			t.Logf("PRODUCTION FILTER caps=%v err=%v result=%q output:\n%s", c.caps, err, result, output)
			if c.wantSIGSYS {
				if err == nil || !strings.Contains(err.Error(), "signal: bad system call") {
					t.Fatalf("VERSION error = %v, want SIGSYS before ENOTTY", err)
				}
				if result != "" {
					t.Errorf("denied VERSION recorded result %q, want no result", result)
				}
				return
			}
			if result != "25" {
				t.Errorf("permitted VERSION errno = %q, want 25 for ENOTTY", result)
			}
		})
	}
}
