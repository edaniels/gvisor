// Copyright 2018 The gVisor Authors.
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

package linux

import (
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
)

const (
	onlyPriority = 0
)

// isSchedulerValid returns whether Linux knows the given policy, as
// valid_policy() in kernel/sched/sched.h does on a kernel built without
// CONFIG_SCHED_CLASS_EXT.
func isSchedulerValid(policy uint) bool {
	switch policy {
	case linux.SCHED_NORMAL, linux.SCHED_FIFO, linux.SCHED_RR, linux.SCHED_BATCH, linux.SCHED_IDLE, linux.SCHED_DEADLINE:
		return true
	}
	return false
}

// isRealtimeScheduler returns whether policy is SCHED_FIFO or SCHED_RR.
func isRealtimeScheduler(policy uint) bool {
	return policy == linux.SCHED_FIFO || policy == linux.SCHED_RR
}

// Bounds on the SCHED_DEADLINE period in microseconds, the defaults of the
// kernel.sched_deadline_period_min_us and kernel.sched_deadline_period_max_us
// sysctls.
const (
	deadlinePeriodMinUsec = 100
	deadlinePeriodMaxUsec = 1 << 22
)

// areDeadlineParamsValid returns whether attr holds valid SCHED_DEADLINE
// parameters, as __checkparam_dl() in kernel/sched/deadline.c does.
func areDeadlineParamsValid(attr *linux.SchedAttr) bool {
	if attr.SchedFlags&linux.SCHED_FLAG_SUGOV != 0 {
		return true
	}
	if attr.SchedDeadline == 0 || attr.SchedRuntime < 1<<10 {
		return false
	}
	if attr.SchedDeadline&(1<<63) != 0 || attr.SchedPeriod&(1<<63) != 0 {
		return false
	}
	period := attr.SchedPeriod
	if period == 0 {
		period = attr.SchedDeadline
	}
	if period < attr.SchedDeadline || attr.SchedDeadline < attr.SchedRuntime {
		return false
	}
	return period >= deadlinePeriodMinUsec*1000 && period <= deadlinePeriodMaxUsec*1000
}

// schedAttrArgumentError returns EINVAL if Linux rejects attr with the given
// policy before it checks permission in __sched_setscheduler() in
// kernel/sched/syscalls.c, and nil otherwise.
func schedAttrArgumentError(policy uint, attr *linux.SchedAttr) error {
	if !isSchedulerValid(policy) ||
		attr.SchedFlags&^(linux.SCHED_FLAG_ALL|linux.SCHED_FLAG_SUGOV) != 0 ||
		attr.SchedPriority > linux.MAX_RT_PRIO-1 {
		return linuxerr.EINVAL
	}
	if policy == linux.SCHED_DEADLINE && !areDeadlineParamsValid(attr) {
		return linuxerr.EINVAL
	}
	if isRealtimeScheduler(policy) != (attr.SchedPriority != 0) {
		return linuxerr.EINVAL
	}
	return nil
}

// isSchedOwner returns whether a caller with creds owns a thread with
// targetCreds for scheduling, as check_same_owner() in kernel/sched/syscalls.c
// does. The caller owns the thread when its effective UID is the thread's real
// or effective UID.
func isSchedOwner(creds *auth.Credentials, targetCreds *auth.Credentials) bool {
	return creds.EffectiveKUID == targetCreds.RealKUID || creds.EffectiveKUID == targetCreds.EffectiveKUID
}

// schedPermissionError returns EPERM if t may not give task the given policy,
// and nil otherwise.
//
// It returns EPERM for SCHED_FIFO, SCHED_RR and SCHED_DEADLINE, which gVisor
// does not implement, as Linux does to a caller without CAP_SYS_NICE when the
// thread's RLIMIT_RTPRIO is 0. It returns EPERM for a thread that t does not
// own unless t has CAP_SYS_NICE in the root user namespace, as
// user_check_sched_setscheduler() in kernel/sched/syscalls.c does with
// capable(). It does not check RLIMIT_NICE.
func schedPermissionError(t *kernel.Task, task *kernel.Task, policy uint) error {
	if isRealtimeScheduler(policy) || policy == linux.SCHED_DEADLINE {
		return linuxerr.EPERM
	}
	if !isSchedOwner(t.Credentials(), task.Credentials()) && !t.HasRootCapability(linux.CAP_SYS_NICE) {
		return linuxerr.EPERM
	}
	return nil
}

// schedAttrUnimplementedError returns EINVAL if attr holds a flag or a
// SCHED_DEADLINE or utilization field, which gVisor does not implement, and
// nil otherwise.
func schedAttrUnimplementedError(attr *linux.SchedAttr) error {
	if attr.SchedFlags != 0 ||
		attr.SchedRuntime != 0 || attr.SchedDeadline != 0 || attr.SchedPeriod != 0 ||
		attr.SchedUtilMin != 0 || attr.SchedUtilMax != 0 {
		return linuxerr.EINVAL
	}
	return nil
}

// schedAttrError returns the error for a request from t to give task the
// given policy and the rest of attr, or nil if gVisor can apply them. It
// ignores attr.SchedPolicy.
//
// It returns EINVAL for an argument that Linux rejects before it checks
// permission, then the error from schedPermissionError, then the error from
// schedAttrUnimplementedError. A request on a thread that the caller may not
// change thus fails with EPERM whatever gVisor implements, as on Linux.
func schedAttrError(t *kernel.Task, task *kernel.Task, policy uint, attr *linux.SchedAttr) error {
	if err := schedAttrArgumentError(policy, attr); err != nil {
		return err
	}
	if err := schedPermissionError(t, task, policy); err != nil {
		return err
	}
	return schedAttrUnimplementedError(attr)
}

// SchedParam replicates struct sched_param in sched.h.
//
// +marshal
type SchedParam struct {
	schedPriority int32
}

// SchedGetparam implements linux syscall sched_getparam(2).
func SchedGetparam(t *kernel.Task, sysno uintptr, args arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
	pid := args[0].Int()
	param := args[1].Pointer()
	if param == 0 {
		return 0, nil, linuxerr.EINVAL
	}
	if pid < 0 {
		return 0, nil, linuxerr.EINVAL
	}
	if pid != 0 && t.PIDNamespace().TaskWithID(kernel.ThreadID(pid)) == nil {
		return 0, nil, linuxerr.ESRCH
	}
	r := SchedParam{schedPriority: onlyPriority}
	if _, err := r.CopyOut(t, param); err != nil {
		return 0, nil, err
	}

	return 0, nil, nil
}

// SchedGetscheduler implements linux syscall sched_getscheduler(2).
func SchedGetscheduler(t *kernel.Task, sysno uintptr, args arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
	pid := kernel.ThreadID(args[0].Int())

	if pid < 0 {
		return 0, nil, linuxerr.EINVAL
	}

	var task *kernel.Task
	if pid == 0 {
		task = t
	} else {
		task = t.PIDNamespace().TaskWithID(pid)
		if task == nil {
			return 0, nil, linuxerr.ESRCH
		}
	}

	scheduler := uintptr(task.GetScheduler())

	return scheduler, nil, nil
}

// SchedSetscheduler implements linux syscall sched_setscheduler(2).
func SchedSetscheduler(t *kernel.Task, sysno uintptr, args arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
	pid := kernel.ThreadID(args[0].Int())
	uPolicy := args[1].Int()
	param := args[2].Pointer()

	if pid < 0 || uPolicy < 0 || param == 0 {
		return 0, nil, linuxerr.EINVAL
	}

	var r SchedParam
	if _, err := r.CopyIn(t, param); err != nil {
		return 0, nil, err
	}

	task := t
	if pid != 0 {
		task = t.PIDNamespace().TaskWithID(pid)
		if task == nil {
			return 0, nil, linuxerr.ESRCH
		}
	}

	policy := uint(uPolicy) &^ linux.SCHED_RESET_ON_FORK
	attr := linux.SchedAttr{SchedPriority: uint32(r.schedPriority)}
	if uint(uPolicy)&linux.SCHED_RESET_ON_FORK != 0 {
		attr.SchedFlags = linux.SCHED_FLAG_RESET_ON_FORK
	}
	if err := schedAttrError(t, task, policy, &attr); err != nil {
		return 0, nil, err
	}

	task.SetScheduler(policy)

	return 0, nil, nil
}

// schedPriorityRange returns the lowest and highest priority of policy, or
// EINVAL for a policy that Linux does not know. It answers 0 for SCHED_EXT,
// as Linux 6.12 and later do even when built without CONFIG_SCHED_CLASS_EXT.
func schedPriorityRange(policy int32) (lowest uintptr, highest uintptr, err error) {
	switch policy {
	case linux.SCHED_FIFO, linux.SCHED_RR:
		return 1, linux.MAX_RT_PRIO - 1, nil
	case linux.SCHED_NORMAL, linux.SCHED_BATCH, linux.SCHED_IDLE, linux.SCHED_DEADLINE, linux.SCHED_EXT:
		return onlyPriority, onlyPriority, nil
	}
	return 0, 0, linuxerr.EINVAL
}

// SchedGetPriorityMax implements linux syscall sched_get_priority_max(2).
func SchedGetPriorityMax(t *kernel.Task, sysno uintptr, args arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
	_, highest, err := schedPriorityRange(args[0].Int())
	return highest, nil, err
}

// SchedGetPriorityMin implements linux syscall sched_get_priority_min(2).
func SchedGetPriorityMin(t *kernel.Task, sysno uintptr, args arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
	lowest, _, err := schedPriorityRange(args[0].Int())
	return lowest, nil, err
}
