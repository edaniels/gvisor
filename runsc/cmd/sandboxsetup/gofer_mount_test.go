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

// TestDevGoferNeedsOrdinaryDirectFS checks that FIFO and render-only entries
// never donate ordinary /dev, while actual proxy character devices still do.
func TestDevGoferNeedsOrdinaryDirectFS(t *testing.T) {
	render := specs.LinuxDevice{Path: "/dev/dri/renderD128", Type: "c", Major: 226, Minor: 128}
	fifo := specs.LinuxDevice{Path: "/dev/nvidia1", Type: "p"}
	proxy := specs.LinuxDevice{Path: "/dev/nvidia1", Type: "c", Major: 195, Minor: 1}
	imex := specs.LinuxDevice{Path: "/dev/nvidia-caps-imex-channels/channel0", Type: "c", Major: 195, Minor: 2}
	accelerator := specs.LinuxDevice{Path: "/dev/accel0", Type: "c", Major: 10, Minor: 0}
	for _, tc := range []struct {
		name     string
		devices  []specs.LinuxDevice
		tpuProxy bool
		want     bool
	}{
		{name: "render and FIFO", devices: []specs.LinuxDevice{render, fifo}},
		{name: "FIFO only", devices: []specs.LinuxDevice{fifo}},
		{name: "render and proxy character", devices: []specs.LinuxDevice{render, proxy}, want: true},
		{name: "proxy character", devices: []specs.LinuxDevice{proxy}, want: true},
		{name: "IMEX channel", devices: []specs.LinuxDevice{imex}},
		{name: "render and IMEX channel", devices: []specs.LinuxDevice{render, imex}},
		{name: "TPU accelerator", devices: []specs.LinuxDevice{accelerator}, tpuProxy: true, want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec := &specs.Spec{
				Process: &specs.Process{Env: []string{"NVIDIA_DRIVER_CAPABILITIES=all"}},
				Linux:   &specs.Linux{Devices: tc.devices},
			}
			conf := &config.Config{NVProxy: true, NVProxyAllowedDriverCapabilities: "display", TPUProxy: tc.tpuProxy}
			got, err := DevGoferNeedsOrdinaryDirectFS(spec, conf)
			if err != nil {
				t.Fatalf("DevGoferNeedsOrdinaryDirectFS() failed: %v", err)
			}
			if got != tc.want {
				t.Errorf("DevGoferNeedsOrdinaryDirectFS() = %t, want %t", got, tc.want)
			}
		})
	}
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
	nvidiaHostMinors := []int64{1, 128, 129, 130, 200, 256, 300, 1<<20 - 1, 1 << 20}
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
			name: "render node with an extended minor",
			devs: []specs.LinuxDevice{renderNode("/dev/dri/renderD128", 200)},
			want: []string{"/dev/dri/renderD200"},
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
			want: []string{"/dev/dri/renderD256"},
		},
		{
			name: "another extended render minor",
			devs: []specs.LinuxDevice{renderNode("/dev/dri/renderD300", 300)},
			want: []string{"/dev/dri/renderD300"},
		},
		{
			name: "largest 20-bit render minor",
			devs: []specs.LinuxDevice{renderNode("/dev/gpu-render", 1<<20-1)},
			want: []string{"/dev/dri/renderD1048575"},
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
			if got := nvidiaRenderNodePaths(c.devs, isNvidiaRenderNode); !reflect.DeepEqual(got, c.want) {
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
// private dev gofer filesystem and that 4094 IMEX channels fit.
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
	if statfs.Files != 4096+1<<20 {
		t.Errorf("dev gofer tmpfs inode limit = %d, want %d", statfs.Files, 4096+1<<20)
	}
	channelDir := filepath.Join(devRoot.RootPath, "dev/nvidia-caps-imex-channels")
	if err := os.MkdirAll(channelDir, 0755); err != nil {
		t.Fatalf("MkdirAll(IMEX channels) failed: %v", err)
	}
	for i := 0; i < 4094; i++ {
		if err := os.WriteFile(filepath.Join(channelDir, fmt.Sprintf("channel%d", i)), nil, 0644); err != nil {
			t.Fatalf("WriteFile(channel%d) failed: %v", i, err)
		}
	}
	if err := os.WriteFile(filepath.Join(devRoot.RootPath, "dev/nvidiactl"), nil, 0644); err != nil {
		t.Fatalf("WriteFile(nvidiactl) failed: %v", err)
	}
}

// TestSetupRootFSNoCreateHookPopulatesDevGofer checks that spec-selected
// devices retain the ordinary prepared dev path without private render mounts.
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
			makeCharDeviceAt(t, filepath.Join(hostDev, strings.TrimPrefix(c.path, "/dev/")), 1, 3)
			mountFakeDevDirectory(t, hostDev)
			spec := &specs.Spec{
				Root:    &specs.Root{Path: root},
				Process: &specs.Process{Env: []string{"NVIDIA_DRIVER_CAPABILITIES=all"}},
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
				unmountPreparedRoot(t, root)
			})
			if err := SetupRootFS(spec, conf, []specutils.GoferMountConf{rootfsConf}, 0, &devRoot, nil, nil, nil, "test", bundleDir); err != nil {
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
	if err := populateDevGoferDevices(spec, &config.Config{NVProxy: true}, cachedRoot, cachedPrivate, "/proc", nil); err != nil {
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
	if err := setupPathSelectedDevices(spec, &config.Config{NVProxy: true}, cachedRoot, "/proc", nil); err != nil {
		t.Fatalf("setupPathSelectedDevices() failed: %v", err)
	}
	preparationReads := reads
	reads = 0
	discovered, err := discoverPreparedDevices(spec, &config.Config{NVProxy: true}, cachedRoot, "/proc", nil)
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
	if err := unix.Mount("", source, "", unix.MS_REMOUNT|unix.MS_BIND|unix.MS_NODEV|unix.MS_RELATIME, ""); err != nil {
		t.Fatalf("cannot remount source NODEV: %v", err)
	}
	destination := filepath.Join(t.TempDir(), "null")
	t.Cleanup(func() {
		unmountLayers(t, source)
		unmountLayers(t, destination)
	})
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

// TestSetupRootFSUsesHostDeviceOverLockedNodevImage checks that the selected
// host device remains usable over a matching image device on a locked nodev mount.
func TestSetupRootFSUsesHostDeviceOverLockedNodevImage(t *testing.T) {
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
		cmd := exec.Command("/proc/self/exe", "-test.run=^TestSetupRootFSUsesHostDeviceOverLockedNodevImage$", "-test.v")
		cmd.Env = append(os.Environ(), "GOFER_LOCKED_NODEV_TEST=1", "GOFER_LOCKED_NODEV_HOST_DEV="+hostDev, "GOFER_LOCKED_NODEV_ROOT="+root)
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Cloneflags: unix.CLONE_NEWUSER | unix.CLONE_NEWNS,
			UidMappings: []syscall.SysProcIDMap{
				{ContainerID: 0, HostID: os.Getuid(), Size: 1},
			},
			GidMappings: []syscall.SysProcIDMap{
				{ContainerID: 0, HostID: os.Getgid(), Size: 1},
			},
			GidMappingsEnableSetgroups: false,
			Credential:                 &syscall.Credential{Uid: 0, Gid: 0},
		}
		cmd.Stdin = strings.NewReader("")
		output, err := cmd.CombinedOutput()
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
				if tc.aliasAfterBatch && i == directoryBoundDeviceBatchSize {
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
				if tc.aliasAfterBatch {
					wantPreparationReads = 2
				}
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
				if tc.aliasAfterBatch && i == directoryBoundDeviceBatchSize {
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
				if tc.aliasAfterBatch && i == directoryBoundDeviceBatchSize {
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

// TestSetupPathSelectedDevicesDirectoryBindFDLimit checks 160 directory-bound
// devices with a soft 128-FD limit in an isolated subprocess.
func TestSetupPathSelectedDevicesDirectoryBindFDLimit(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("mount test requires root")
	}
	const environmentMarker = "GOFER_DIRECTORY_BIND_FD_LIMIT_TEST"
	const sourceEnvironmentMarker = "GOFER_DIRECTORY_BIND_FD_LIMIT_SOURCE"
	const completionMarker = "GOFER_DIRECTORY_BIND_FD_LIMIT_TEST_PASSED"
	const deviceCount = 160
	sourceDir := os.Getenv(sourceEnvironmentMarker)
	if sourceDir == "" {
		sourceDir = t.TempDir()
		for i := 0; i < deviceCount; i++ {
			makeCharDeviceAt(t, filepath.Join(sourceDir, fmt.Sprintf("channel%d", i)), 1, 3)
		}
	}
	if os.Getenv(environmentMarker) == "" {
		cmd := exec.Command("/proc/self/exe", "-test.run=^TestSetupPathSelectedDevicesDirectoryBindFDLimit$", "-test.v")
		cmd.Env = append(os.Environ(), environmentMarker+"=1", sourceEnvironmentMarker+"="+sourceDir)
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Cloneflags: unix.CLONE_NEWUSER | unix.CLONE_NEWNS,
			UidMappings: []syscall.SysProcIDMap{
				{ContainerID: 0, HostID: os.Getuid(), Size: 1},
			},
			GidMappings: []syscall.SysProcIDMap{
				{ContainerID: 0, HostID: os.Getgid(), Size: 1},
			},
			GidMappingsEnableSetgroups: false,
			Credential:                 &syscall.Credential{Uid: 0, Gid: 0},
		}
		cmd.Stdin = strings.NewReader("")
		output, err := cmd.CombinedOutput()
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
	readMountInfo = func(procPath string) ([]byte, error) {
		data, err := oldReadMountInfo(procPath)
		preparationReads++
		preparationBytes += len(data)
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
	t.Logf("FD LIMIT PREPARATION devices=%d rlimit=128 baselineFD=%d sampledPeakFD=%d reads=%d bytes=%d err=%v", deviceCount, baselineFDs, sample.peak, preparationReads, preparationBytes, setupErr)
	if setupErr != nil {
		t.Fatalf("setupPathSelectedDevices() with 160 devices failed: %v", setupErr)
	}
	if sample.err != nil {
		t.Fatalf("sampling FD usage failed: %v", sample.err)
	}
	if sample.peak == 0 || sample.peak >= 128 {
		t.Errorf("sampled peak FD count = %d, want between 1 and 127", sample.peak)
	}
	wantPreparationReads := (deviceCount + directoryBoundDeviceBatchSize - 1) / directoryBoundDeviceBatchSize
	if preparationReads != wantPreparationReads {
		t.Errorf("directory-bound preparation used %d mountinfo reads, want %d", preparationReads, wantPreparationReads)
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

// TestSetupRootFSCreateHookDevicesReconcileDevGofer checks that CreateContainer
// hooks see proxy devices and that the prepared root retains their replacements
// and omits their removals.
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
			mountFakeDevDirectory(t, hostDev)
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
				}},
			}
			conf := &config.Config{NVProxy: true, NVProxyDocker: true, TestOnlyAllowRunAsCurrentUserWithoutChroot: true}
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
				unmountPreparedRoot(t, root)
			})
			syncCalled := false
			var gotPrepared []PreparedDevice
			syncPrepared := func(prepared []PreparedDevice) error {
				syncCalled = true
				gotPrepared = append(gotPrepared, prepared...)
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
					if reads == 3 {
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
					if devRoot.FD != -1 {
						t.Error("unmounted device retained private render backing")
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
// verified render node, replacements do not change its private backing, and
// deletion or unmounting revokes it.
func TestSetupRootFSCreateHookReconcilesRenderNode(t *testing.T) {
	for _, c := range []struct {
		name          string
		paths         []string
		hook          string
		removed       bool
		imageNode     bool
		directoryBind bool
	}{
		{name: "unchanged"},
		{
			name: "replacement retains verified backing",
			hook: `umount "$TEST_ROOT/dev/dri/renderD128"
mount --bind /dev/dri/renderD129 "$TEST_ROOT/dev/dri/renderD128"
`,
		},
		{
			name: "deleted source",
			hook: `umount "$TEST_ROOT/dev/dri/renderD128"
rm "$TEST_ROOT/dev/dri/renderD128"
`,
			removed: true,
		},
		{
			name:    "unmounted source",
			hook:    `umount "$TEST_ROOT/dev/dri/renderD128"`,
			removed: true,
		},
		{
			name:      "unmounted source reveals image node",
			hook:      `umount "$TEST_ROOT/dev/dri/renderD128"`,
			removed:   true,
			imageNode: true,
		},
		{
			name:  "deleted alias",
			paths: []string{"/dev/gpu-render"},
			hook: `umount "$TEST_ROOT/dev/gpu-render"
rm "$TEST_ROOT/dev/gpu-render"
`,
			removed: true,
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
		},
		{
			name:  "both aliases removed",
			paths: []string{"/dev/gpu-render", "/dev/dri/renderD128"},
			hook: `umount "$TEST_ROOT/dev/gpu-render"
rm "$TEST_ROOT/dev/gpu-render"
umount "$TEST_ROOT/dev/dri/renderD128"
`,
			removed: true,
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
			mountFakeDevDirectory(t, hostDev)
			if err := unix.Mount("", "/dev", "", unix.MS_REMOUNT|unix.MS_BIND|unix.MS_NODEV, ""); err != nil {
				t.Fatalf("making the fake host dev directory nodev failed: %v", err)
			}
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

			hookPath := filepath.Join(t.TempDir(), "reconcile-render-node.sh")
			checkPath := "/dev/dri/renderD128"
			if len(c.paths) != 0 {
				checkPath = c.paths[0]
			}
			hook := `#!/bin/sh
set -eu
test "$(stat -c '%t:%T' "$TEST_ROOT` + checkPath + `")" = e2:80
` + c.hook + "\n"
			if err := os.WriteFile(hookPath, []byte(hook), 0755); err != nil {
				t.Fatalf("WriteFile(hook) failed: %v", err)
			}
			timeout := 10
			paths := c.paths
			if paths == nil {
				paths = []string{"/dev/dri/renderD128"}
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
				if c.directoryBind && path == "/dev/dri/renderD128" {
					mounts = append(mounts, specs.Mount{Type: "bind", Source: filepath.Join(hostDev, "dri"), Destination: "/dev/dri", Options: []string{"bind"}})
					continue
				}
				mounts = append(mounts, specs.Mount{Type: "bind", Source: filepath.Join(hostDev, "dri/renderD128"), Destination: path, Options: []string{"bind"}})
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
			mountConfs := make([]specutils.GoferMountConf, len(mounts)+1)
			for i := range mountConfs {
				mountConfs[i] = rootfsConf
			}
			if err := SetupRootFS(spec, conf, mountConfs, 0, &devRoot, nil, nil, nil, "test", t.TempDir()); err != nil {
				t.Fatalf("SetupRootFS() with a render-node hook failed: %v", err)
			}
			if !c.removed {
				checkDevGoferDevice(t, devRoot.FD, "dri/renderD128", 226, 128)
				checkDevGoferMountCount(t, devRoot, "dev/dri/renderD128", 1)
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
			if c.imageNode {
				t.Logf("IMAGE NODE REVOCATION path=%q err=%v", "dri/renderD128", err)
			}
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
	if err := reconcileRenderNodeDevices(spec, root, privateRoot, "/proc", renderNodePaths, presence); err != nil {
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
	got, err := discoverPreparedDevices(spec, &config.Config{NVProxy: true}, root, "/proc", nil)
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
	got, err := discoverPreparedDevices(spec, &config.Config{NVProxy: true}, root, "/proc", nil)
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
	authorized, err := discoverPreparedDevices(spec, &config.Config{NVProxy: true}, root, "/proc", nil)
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
	authorized, err := discoverPreparedDevices(spec, &config.Config{NVProxy: true}, root, "/proc", nil)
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
	authorized, err := discoverPreparedDevices(spec, &config.Config{NVProxy: true}, root, "/proc", nil)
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
	authorized, err := discoverPreparedDevices(spec, &config.Config{NVProxy: true}, root, "/proc", nil)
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
	authorized, err := discoverPreparedDevices(spec, &config.Config{NVProxy: true}, root, "/proc", nil)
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
	got, err := discoverPreparedDevices(spec, &config.Config{NVProxy: true}, root, "/proc", nil)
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
	got, err := discoverPreparedDevices(spec, &config.Config{NVProxy: true}, root, "/proc", nil)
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
	got, err = discoverPreparedDevices(spec, &config.Config{NVProxy: true}, orderedRoot, "/proc", nil)
	if err != nil {
		t.Fatalf("discoverPreparedDevices() with kernel-order dot-dot failed: %v", err)
	}
	if !slices.Equal(got, want) {
		t.Errorf("discoverPreparedDevices() = %+v, want %+v", got, want)
	}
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
		Linux: &specs.Linux{Devices: []specs.LinuxDevice{{
			Path: "/dev/nvidia1", Type: "c", Major: 195, Minor: 0,
		}}},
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
	conf := &config.Config{NVProxy: true, TestOnlyAllowRunAsCurrentUserWithoutChroot: true}
	rootfsConf := specutils.GoferMountConf{Lower: specutils.Lisafs, Upper: specutils.NoOverlay}
	var authorized []PreparedDevice
	syncPrepared := func(prepared []PreparedDevice) error {
		authorized = append(authorized, prepared...)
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
	testSetupRootFSMissingCanonical(t, []string{"rw", "rbind"}, nil, nil, false, false)
}

// TestSetupRootFSRroMissingCanonical checks that recursive read-only policy on
// the ordinary OCI bind does not apply to the private canonical device mount.
func TestSetupRootFSRroMissingCanonical(t *testing.T) {
	testSetupRootFSMissingCanonical(t, []string{"rro", "rbind"}, nil, nil, false, false)
}

// TestSetupRootFSRroProbeSkipsENOSYS checks that mount_setattr absence skips
// recursive read-only cases without suppressing plain read-only coverage.
func TestSetupRootFSRroProbeSkipsENOSYS(t *testing.T) {
	oldMountSetattr := mountSetattr
	mountSetattr = func(int, string, uint, *unix.MountAttr) error { return unix.ENOSYS }
	t.Cleanup(func() { mountSetattr = oldMountSetattr })
	t.Run("recursive read-only", func(t *testing.T) {
		testSetupRootFSMissingCanonical(t, []string{"rro", "rbind"}, nil, nil, false, false)
	})
	t.Run("plain read-only", func(t *testing.T) {
		testSetupRootFSMissingCanonical(t, []string{"ro", "rbind"}, nil, nil, false, false)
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
			testSetupRootFSMissingCanonical(t, []string{"ro", "rbind"}, nil, nil, sourceReadOnly, false)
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
			testSetupRootFSMissingCanonical(t, options, mappings, openIDMappedMountForTest, false, false)
		})
	}
}

// TestSetupRootFSHookMissingCanonical checks that a no-op CreateContainer hook
// preserves canonical backing and an ordinary FIFO at the canonical path.
func TestSetupRootFSHookMissingCanonical(t *testing.T) {
	for _, c := range []struct {
		name           string
		options        []string
		sourceReadOnly bool
	}{
		{name: "recursive read-only", options: []string{"rro", "rbind"}},
		{name: "read-only writable source", options: []string{"ro", "rbind"}},
		{name: "read-only source", options: []string{"ro", "rbind"}, sourceReadOnly: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			testSetupRootFSMissingCanonical(t, c.options, nil, nil, c.sourceReadOnly, true)
		})
	}
}

// testSetupRootFSMissingCanonical checks canonical creation through full
// rootfs setup while preserving the OCI directory and its nested mount.
func testSetupRootFSMissingCanonical(t *testing.T, options []string, mappings []specs.LinuxIDMapping, mountOpener MountOpener, sourceReadOnly, withHook bool) {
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
	if len(mappings) != 0 {
		probeMount := specs.Mount{Source: sourceDir, Options: options, UIDMappings: mappings, GIDMappings: mappings}
		probe, err := openIDMappedMountForTest(&probeMount, specutils.OptionsToFlags(options)|unix.MS_BIND)
		if err != nil {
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
	if withHook {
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
	spec := &specs.Spec{
		Root:    &specs.Root{Path: root},
		Process: &specs.Process{Env: []string{"NVIDIA_DRIVER_CAPABILITIES=all"}},
		Mounts:  []specs.Mount{mount},
		Linux: &specs.Linux{Devices: []specs.LinuxDevice{
			{Path: "/dev/gpu-render", Type: "c", Major: 226, Minor: 128},
		}},
	}
	var reported []PreparedDevice
	var syncPrepared func([]PreparedDevice) error
	if withHook {
		spec.Linux.Devices = append(spec.Linux.Devices, specs.LinuxDevice{Path: "/dev/dri/renderD128", Type: "p"})
		spec.Hooks = &specs.Hooks{CreateContainer: []specs.Hook{{Path: "/bin/true", Args: []string{"true"}}}}
		syncPrepared = func(prepared []PreparedDevice) error {
			reported = append(reported, prepared...)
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
	if withHook {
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

// openIDMappedMountForTest returns a detached idmapped copy of the mount source.
func openIDMappedMountForTest(m *specs.Mount, flags uint32) (*os.File, error) {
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
		return nil, fmt.Errorf("starting user namespace helper: %w", err)
	}
	defer func() {
		proc.Kill()
		proc.Wait()
	}()
	pidfdUsed := false
	proc.WithHandle(func(pidfd uintptr) {
		pidfdUsed = true
	})
	if !pidfdUsed {
		return nil, errors.New("user namespace helper has no pidfd")
	}
	usernsFD, err := os.Open(fmt.Sprintf("/proc/%d/ns/user", proc.Pid))
	if err != nil {
		return nil, fmt.Errorf("opening user namespace: %w", err)
	}
	defer usernsFD.Close()
	if err := proc.Signal(syscall.Signal(0)); err != nil {
		return nil, fmt.Errorf("checking user namespace helper: %w", err)
	}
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
	gpu := filepath.Join(sysfs, "devices", "pci0000:00", "0000:00:1e.0")
	node := filepath.Join(gpu, "drm", nodeName)
	if err := os.MkdirAll(node, 0755); err != nil {
		t.Fatalf("os.MkdirAll(%q) failed: %v", node, err)
	}
	if err := os.Symlink("../../../0000:00:1e.0", filepath.Join(node, "device")); err != nil {
		t.Fatalf("os.Symlink failed: %v", err)
	}
	if driver != "" {
		if err := os.Symlink(filepath.Join("../../../bus/pci/drivers", driver), filepath.Join(gpu, "driver")); err != nil {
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
	return devChar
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
