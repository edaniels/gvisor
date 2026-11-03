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

//go:build amd64
// +build amd64

package kernel

import (
	"gvisor.dev/gvisor/pkg/hostarch"
)

// handleFetchFaultAsRead handles an instruction fetch fault at addr as a read,
// as Linux's access_error() does for a page that is not present if its vma
// permits some access. A vma on amd64 permits a read if it permits any access.
// It returns nil if the read succeeds, which leaves the page present, so that
// Linux's retried fetch faults again on a present page. Otherwise it returns
// the read's error, which is the fetch's EFAULT if no vma covers addr and the
// fetch's EPERM if the vma permits no access.
func (t *Task) handleFetchFaultAsRead(addr hostarch.Addr, _ error) error {
	return t.MemoryManager().HandleUserFault(t, addr, hostarch.Read, hostarch.Addr(t.Arch().Stack()))
}
