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
	"unsafe"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/nvgpu"
)

// rmIoctl invokes the RM ioctl nr with the size bytes of parameters at p on
// host file hostFD.
func rmIoctl(hostFD int32, nr, size uint32, p unsafe.Pointer) error {
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(hostFD), frontendIoctlCmd(nr, size), uintptr(p)); errno != 0 {
		return errno
	}
	return nil
}

// timerGetTime invokes NV2080_CTRL_CMD_TIMER_GET_TIME on subdevice sub of
// client through host file hostFD, with the parameters in p, and returns the
// GPU time and RM's status.
func timerGetTime(hostFD int32, client, sub nvgpu.Handle, p *gpuTimeParams) (uint64, uint32, error) {
	// RM writes the time into p.getTime.
	p.getTime = nvgpu.NV2080_CTRL_TIMER_GET_TIME_PARAMS{}
	p.control = nvgpu.NVOS54_PARAMETERS{
		HClient:    client,
		HObject:    sub,
		Cmd:        nvgpu.NV2080_CTRL_CMD_TIMER_GET_TIME,
		Params:     p64FromPtr(unsafe.Pointer(&p.getTime)),
		ParamsSize: uint32(p.getTime.SizeBytes()),
	}
	if err := rmIoctl(hostFD, nvgpu.NV_ESC_RM_CONTROL, nvgpu.SizeofNVOS54Parameters, unsafe.Pointer(&p.control)); err != nil {
		return 0, 0, err
	}
	return p.getTime.TimeNsec, p.control.Status, nil
}

// timerGetTimeOnNewClient reads the GPU time of the device with instance
// deviceInstance with NV2080_CTRL_CMD_TIMER_GET_TIME, through a root client,
// device and subdevice that it allocates on host file hostFD and frees
// again, with the parameters in p. It returns the time and the status of the
// first RM call that fails, or NV_OK.
func timerGetTimeOnNewClient(hostFD int32, deviceInstance uint32, p *gpuTimeParams) (uint64, uint32, error) {
	alloc := func(client, parent, h nvgpu.Handle, class nvgpu.ClassID, params unsafe.Pointer, size int) (nvgpu.Handle, uint32, error) {
		p.alloc = nvgpu.NVOS64_PARAMETERS{
			HRoot:         client,
			HObjectParent: parent,
			HObjectNew:    h,
			HClass:        class,
			PAllocParms:   p64FromPtr(params),
			ParamsSize:    uint32(size),
		}
		err := rmIoctl(hostFD, nvgpu.NV_ESC_RM_ALLOC, nvgpu.SizeofNVOS64Parameters, unsafe.Pointer(&p.alloc))
		return p.alloc.HObjectNew, p.alloc.Status, err
	}
	// RM picks the root client's handle.
	client, status, err := alloc(nvgpu.Handle{}, nvgpu.Handle{}, nvgpu.Handle{}, nvgpu.NV01_ROOT, nil, 0)
	if err != nil || status != nvgpu.NV_OK {
		return 0, status, err
	}
	defer func() {
		// Freeing the root client frees its device and subdevice.
		p.free = nvgpu.NVOS00_PARAMETERS{HRoot: client, HObjectParent: client, HObjectOld: client}
		rmIoctl(hostFD, nvgpu.NV_ESC_RM_FREE, nvgpu.SizeofNVOS00Parameters, unsafe.Pointer(&p.free))
	}()
	device, sub := nvgpu.Handle{Val: 1}, nvgpu.Handle{Val: 2}
	p.device = nvgpu.NV0080_ALLOC_PARAMETERS{DeviceID: deviceInstance}
	if _, status, err := alloc(client, client, device, nvgpu.NV01_DEVICE_0, unsafe.Pointer(&p.device), p.device.SizeBytes()); err != nil || status != nvgpu.NV_OK {
		return 0, status, err
	}
	p.subdevice = nvgpu.NV2080_ALLOC_PARAMETERS{}
	if _, status, err := alloc(client, device, sub, nvgpu.NV20_SUBDEVICE_0, unsafe.Pointer(&p.subdevice), p.subdevice.SizeBytes()); err != nil || status != nvgpu.NV_OK {
		return 0, status, err
	}
	return timerGetTime(hostFD, client, sub, p)
}
