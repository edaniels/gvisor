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

//go:build arm64
// +build arm64

package kernel

import (
	"gvisor.dev/gvisor/pkg/hostarch"
)

// handleFetchFaultAsRead returns fetchErr, the error of an instruction fetch
// fault at addr, since Linux on arm64 raises SIGSEGV for an instruction fetch
// from a vma that does not permit execution without handling it as a read.
func (t *Task) handleFetchFaultAsRead(_ hostarch.Addr, fetchErr error) error {
	return fetchErr
}
