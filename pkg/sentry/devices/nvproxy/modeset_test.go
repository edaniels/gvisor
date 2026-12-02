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
	"strings"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/abi/nvgpu"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/sentry/devices/nvproxy/nvconf"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
	"gvisor.dev/gvisor/pkg/waiter"
)

// TestModesetIoctlErrors checks that /dev/nvidia-modeset ioctls fail as
// nvkms_ioctl() fails them when NVKMS refuses every request. A 16-byte buffer
// at address 0 holds the ioctl argument.
func TestModesetIoctlErrors(t *testing.T) {
	const paramsSize = 16 // sizeof(struct NvKmsIoctlParams)
	for _, c := range []struct {
		name string
		cmd  uint32
		addr uintptr
		want error
	}{
		{name: "NVKMS_IOCTL_CMD", cmd: linux.IOWR('m', 0, paramsSize), want: linuxerr.EPERM},
		{name: "NVKMS_IOCTL_CMD with an unreadable argument", cmd: linux.IOWR('m', 0, paramsSize), addr: 4096, want: linuxerr.EFAULT},
		{name: "NVKMS_IOCTL_CMD with a partly readable argument", cmd: linux.IOWR('m', 0, paramsSize), addr: 8, want: linuxerr.EFAULT},
		{name: "number and size of NVKMS_IOCTL_CMD with another type", cmd: linux.IOWR('d', 0, paramsSize), want: linuxerr.EPERM},
		{name: "NVKMS_IOCTL_CMD number with another size", cmd: linux.IOWR('m', 0, 8), want: linuxerr.ENOTTY},
		{name: "another number", cmd: linux.IOWR('m', 1, paramsSize), want: linuxerr.ENOTTY},
		{name: "no argument", cmd: linux.IO('m', 0), want: linuxerr.ENOTTY},
	} {
		t.Run(c.name, func(t *testing.T) {
			var fd modesetFD
			uio := &usermem.BytesIO{Bytes: make([]byte, paramsSize)}
			args := arch.SyscallArguments{{}, {Value: uintptr(c.cmd)}, {Value: c.addr}}
			if _, err := fd.Ioctl(context.Background(), uio, 0, args); err != c.want {
				t.Errorf("Ioctl(%#x, %#x) = %v, want %v", c.cmd, c.addr, err, c.want)
			}
		})
	}
}

// TestModesetFailureSurface checks the errors from reads, writes, seeks and
// mmap configuration.
func TestModesetFailureSurface(t *testing.T) {
	ctx := context.Background()
	var fd modesetFD
	if _, err := fd.Read(ctx, usermem.IOSequence{}, vfs.ReadOptions{}); err != linuxerr.EINVAL {
		t.Errorf("Read() error = %v, want %v", err, linuxerr.EINVAL)
	}
	if _, err := fd.Write(ctx, usermem.IOSequence{}, vfs.WriteOptions{}); err != linuxerr.EINVAL {
		t.Errorf("Write() error = %v, want %v", err, linuxerr.EINVAL)
	}
	if _, err := fd.Seek(ctx, 0, linux.SEEK_SET); err != linuxerr.ESPIPE {
		t.Errorf("Seek() error = %v, want %v", err, linuxerr.ESPIPE)
	}
	if err := fd.ConfigureMMap(ctx, nil); err != linuxerr.EPERM {
		t.Errorf("ConfigureMMap() error = %v, want %v", err, linuxerr.EPERM)
	}
}

// TestModesetPoll checks that a new modeset file has no pending events and can
// be registered with epoll.
func TestModesetPoll(t *testing.T) {
	var fd modesetFD
	if got := fd.Readiness(^waiter.EventMask(0)); got != 0 {
		t.Errorf("Readiness() = %v, want no events", got)
	}
	if !fd.Epollable() {
		t.Error("Epollable() = false, want true")
	}
}

// TestModesetRegisteredWithDisplay checks that Register registers
// /dev/nvidia-modeset's device number only with the display capability.
func TestModesetRegisteredWithDisplay(t *testing.T) {
	Init()
	for _, c := range []struct {
		name string
		caps nvconf.DriverCaps
		want bool
	}{
		{name: "graphics", caps: nvconf.CapGraphics, want: false},
		{name: "graphics_and_display", caps: nvconf.CapGraphics | nvconf.CapDisplay, want: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx := contexttest.Context(t)
			vfsObj := &vfs.VirtualFilesystem{}
			if err := vfsObj.Init(ctx); err != nil {
				t.Fatalf("VFS init failed: %v", err)
			}
			if _, err := Register(vfsObj, &Options{
				DriverVersion:          nvconf.NewDriverVersion(620, 70, 6),
				DriverCaps:             c.caps,
				HostSettings:           &nvconf.HostSettings{},
				AllowUnsupportedDriver: true,
			}); err != nil {
				t.Fatalf("Register failed: %v", err)
			}
			if got := vfsObj.IsDeviceRegistered(vfs.CharDevice, nvgpu.NV_MAJOR_DEVICE_NUMBER, nvgpu.NV_MINOR_DEVICE_NUMBER_MODESET_DEVICE); got != c.want {
				t.Errorf("IsDeviceRegistered(195, 254) = %t, want %t", got, c.want)
			}
		})
	}
}

// TestModesetProcDevicesEntry checks that /proc/devices names
// /dev/nvidia-modeset's device number as the host does for each driver
// version. Drivers 545.23.06 and later register it as "nvidia-modeset", in
// nvidia.ko and from 550.40.07 in nvidia-modeset.ko. Before 545.23.06,
// nvidia-frontend owns the whole major, whose entry nvproxy names "nvidia".
func TestModesetProcDevicesEntry(t *testing.T) {
	Init()
	for _, c := range []struct {
		version nvconf.DriverVersion
		want    bool
	}{
		{version: nvconf.NewDriverVersion(535, 104, 5), want: false},
		{version: nvconf.NewDriverVersion(535, 309, 1), want: false},
		{version: nvconf.NewDriverVersion(545, 23, 6), want: true},
		{version: nvconf.NewDriverVersion(550, 40, 7), want: true},
		{version: nvconf.NewDriverVersion(570, 195, 3), want: true},
		{version: nvconf.NewDriverVersion(620, 70, 6), want: true},
	} {
		t.Run(c.version.String(), func(t *testing.T) {
			ctx := contexttest.Context(t)
			vfsObj := &vfs.VirtualFilesystem{}
			if err := vfsObj.Init(ctx); err != nil {
				t.Fatalf("VFS init failed: %v", err)
			}
			if _, err := Register(vfsObj, &Options{
				DriverVersion:          c.version,
				DriverCaps:             nvconf.CapGraphics | nvconf.CapDisplay,
				HostSettings:           &nvconf.HostSettings{},
				AllowUnsupportedDriver: true,
			}); err != nil {
				t.Fatalf("Register failed: %v", err)
			}
			var buf bytes.Buffer
			if err := vfsObj.GenerateProcDevices(&buf); err != nil {
				t.Fatalf("GenerateProcDevices failed: %v", err)
			}
			if got := strings.Contains(buf.String(), "195 nvidia-modeset\n"); got != c.want {
				t.Errorf("/proc/devices has 195 nvidia-modeset = %t, want %t, /proc/devices:\n%s", got, c.want, buf.String())
			}
		})
	}
}
