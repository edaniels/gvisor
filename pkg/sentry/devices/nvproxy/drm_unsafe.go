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
	"runtime"
	"slices"
	"unsafe"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/hostarch"
)

// drmIoctlInvoke issues cmd on the host render node with buf as its argument.
func drmIoctlInvoke(hostFD int32, cmd uint32, buf []byte) (uintptr, error) {
	var arg unsafe.Pointer
	if len(buf) != 0 {
		arg = unsafe.Pointer(&buf[0])
	}
	n, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(hostFD), uintptr(cmd), uintptr(arg))
	if errno != 0 {
		return n, errno
	}
	return n, nil
}

// drmVersionInvoke issues DRM_IOCTL_VERSION on hostFD with buf, a struct
// drm_version, as drmVersionUseSentryBuffers prepares it. It puts the
// application's pointers back in buf before it returns, and puts the
// application's lengths back too if the host call fails.
func drmVersionInvoke(hostFD int32, buf []byte, strs *[len(drmVersionStrings)][]byte) (uintptr, error) {
	appFields := drmVersionUseSentryBuffers(buf, strs)
	n, err := drmHostIoctl(hostFD, drmIoctlVersion, buf)
	runtime.KeepAlive(strs)
	if err != nil {
		copy(buf, appFields)
		return n, err
	}
	for _, s := range drmVersionStrings {
		copy(buf[s.ptrOff:s.ptrOff+8], appFields[s.ptrOff:])
	}
	return n, nil
}

// drmVersionUseSentryBuffers replaces each string pointer in buf, a struct
// drm_version, with the matching sentry buffer in strs and sets its length to
// that buffer's length, or replaces it with a null pointer for a nil buffer.
// It returns a copy of buf as it was.
func drmVersionUseSentryBuffers(buf []byte, strs *[len(drmVersionStrings)][]byte) []byte {
	appFields := slices.Clone(buf)
	for i, s := range drmVersionStrings {
		var sentryPtr uint64
		if len(strs[i]) != 0 {
			sentryPtr = uint64(uintptr(unsafe.Pointer(&strs[i][0])))
			hostarch.ByteOrder.PutUint64(buf[s.lenOff:], uint64(len(strs[i])))
		}
		hostarch.ByteOrder.PutUint64(buf[s.ptrOff:], sentryPtr)
	}
	return appFields
}
