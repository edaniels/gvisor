// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package container

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/test/testutil"
	"gvisor.dev/gvisor/runsc/boot/sentryapi"
	"gvisor.dev/gvisor/runsc/cgroup"
	"gvisor.dev/gvisor/runsc/config"
	"gvisor.dev/gvisor/runsc/specutils"
)

type renderScopeCgroupRecorder struct {
	cgroup.Cgroup
	calls [][]cgroup.DeviceRule
}

func (r *renderScopeCgroupRecorder) AllowDevices(rules []cgroup.DeviceRule) error {
	r.calls = append(r.calls, slices.Clone(rules))
	return nil
}

func (r *renderScopeCgroupRecorder) NumCPU() (int, error) {
	return 1, nil
}

func (r *renderScopeCgroupRecorder) CPUQuota() (int64, error) {
	return -1, nil
}

func (r *renderScopeCgroupRecorder) CPUPeriod() (int64, error) {
	return 100000, nil
}

func renderScopeMakeCharDevice(t *testing.T, path string, major, minor uint32) {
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

func renderScopeMountDirectory(t *testing.T, source, target string) {
	t.Helper()
	if err := unix.Mount(source, target, "", unix.MS_BIND, ""); err != nil {
		t.Skipf("cannot bind %q over %q: %v", source, target, err)
	}
	t.Cleanup(func() {
		if err := unix.Unmount(target, unix.MNT_DETACH); err != nil {
			t.Errorf("unmounting %q failed: %v", target, err)
		}
	})
}

func renderScopePrepareHost(t *testing.T, proxyPath string, renderBacked bool) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("createGoferProcess mount test requires root")
	}
	if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
		t.Skipf("cannot make the mount namespace private: %v", err)
	}
	hostDev := t.TempDir()
	if err := unix.Mount("runsc-render-scope", hostDev, "tmpfs", 0, "mode=0755"); err != nil {
		t.Fatalf("mounting synthetic device tmpfs failed: %v", err)
	}
	t.Cleanup(func() {
		if err := unix.Unmount(hostDev, unix.MNT_DETACH); err != nil {
			t.Errorf("unmounting synthetic device tmpfs failed: %v", err)
		}
	})
	renderScopeMakeCharDevice(t, filepath.Join(hostDev, "null"), 1, 3)
	renderScopeMakeCharDevice(t, filepath.Join(hostDev, "zero"), 1, 5)
	renderScopeMakeCharDevice(t, filepath.Join(hostDev, strings.TrimPrefix(proxyPath, "/dev/")), 1, 3)
	if renderBacked {
		renderScopeMakeCharDevice(t, filepath.Join(hostDev, "dri/renderD128"), 226, 128)
	}
	renderScopeMountDirectory(t, hostDev, "/dev")
	if !renderBacked {
		return
	}
	sysfs := t.TempDir()
	gpu := filepath.Join(sysfs, "devices", "pci0000:00", "0000:00:1e.0")
	node := filepath.Join(gpu, "drm", "renderD128")
	if err := os.MkdirAll(node, 0755); err != nil {
		t.Fatalf("MkdirAll(%q) failed: %v", node, err)
	}
	if err := os.Symlink("../../../0000:00:1e.0", filepath.Join(node, "device")); err != nil {
		t.Fatalf("Symlink(render device) failed: %v", err)
	}
	if err := os.Symlink("../../../bus/pci/drivers/nvidia", filepath.Join(gpu, "driver")); err != nil {
		t.Fatalf("Symlink(nvidia driver) failed: %v", err)
	}
	devChar := filepath.Join(sysfs, "dev", "char")
	if err := os.MkdirAll(devChar, 0755); err != nil {
		t.Fatalf("MkdirAll(%q) failed: %v", devChar, err)
	}
	if err := os.Symlink("../../devices/pci0000:00/0000:00:1e.0/drm/renderD128", filepath.Join(devChar, "226:128")); err != nil {
		t.Fatalf("Symlink(render device number) failed: %v", err)
	}
	renderScopeMountDirectory(t, sysfs, "/sys")
}

func renderScopeHookSpec(t *testing.T, proxyPath string, renderBacked bool) (*specs.Spec, string) {
	t.Helper()
	root := t.TempDir()
	hookPath := filepath.Join(t.TempDir(), "replace-device.sh")
	hookResult := filepath.Join(t.TempDir(), "hook-result")
	hook := fmt.Sprintf(`#!/bin/sh
exec >"$HOOK_LOG" 2>&1
set -eux
umount "$TEST_ROOT%s"
mount --bind /dev/zero "$TEST_ROOT%s"
stat -c '%%t:%%T' "$TEST_ROOT%s"
`, proxyPath, proxyPath, proxyPath)
	if err := os.WriteFile(hookPath, []byte(hook), 0755); err != nil {
		t.Fatalf("WriteFile(hook) failed: %v", err)
	}
	timeout := 10
	devices := []specs.LinuxDevice{{Path: proxyPath, Type: "c", Major: 1, Minor: 3}}
	if renderBacked {
		devices = append(devices, specs.LinuxDevice{Path: "/dev/dri/renderD128", Type: "c", Major: 226, Minor: 128})
	}
	return &specs.Spec{
		Root:    &specs.Root{Path: root},
		Process: &specs.Process{Args: []string{"/bin/true"}, Cwd: "/", Env: []string{"NVIDIA_DRIVER_CAPABILITIES=all"}},
		Hooks: &specs.Hooks{CreateContainer: []specs.Hook{{
			Path:    hookPath,
			Args:    []string{hookPath},
			Env:     []string{"TEST_ROOT=" + root, "HOOK_LOG=" + hookResult, "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"},
			Timeout: &timeout,
		}}},
		Linux: &specs.Linux{Devices: devices},
	}, hookResult
}

func renderScopeRunCreateGoferProcess(t *testing.T, proxyPath string, renderBacked bool) {
	t.Helper()
	renderScopePrepareHost(t, proxyPath, renderBacked)
	spec, hookResult := renderScopeHookSpec(t, proxyPath, renderBacked)
	conf := testutil.TestConfig(t)
	conf.Debug = true
	conf.Strace = false
	conf.LogPackets = false
	conf.DirectFS = false
	conf.RootDir = t.TempDir()
	logName := strings.NewReplacer("/", "_").Replace(t.Name())
	conf.LogFilename = filepath.Join(t.TempDir(), logName+".log")
	conf.DebugLog = filepath.Join(t.TempDir(), logName+".%TIMESTAMP%.%COMMAND%.txt")
	conf.GoferNetworkNamespace = config.GoferNetworkNamespaceHost
	conf.NVProxyAllowedDriverCapabilities = "graphics,display"
	switch {
	case strings.HasPrefix(proxyPath, "/dev/nvidia"):
		conf.NVProxy = true
	case strings.HasPrefix(proxyPath, "/dev/vfio"):
		conf.TPUProxy = true
	case strings.HasPrefix(proxyPath, "/dev/infiniband"):
		conf.RDMAProxy = true
	default:
		t.Fatalf("unknown proxy path %q", proxyPath)
	}
	recorder := &renderScopeCgroupRecorder{}
	if err := allowDevices(conf, recorder, spec); err != nil {
		t.Fatalf("allowDevices() failed: %v", err)
	}
	mountHints, err := sentryapi.NewPodMountHints(spec)
	if err != nil {
		t.Fatalf("NewPodMountHints() failed: %v", err)
	}
	specFile, err := specutils.CopySpec(spec)
	if err != nil {
		t.Fatalf("CopySpec() failed: %v", err)
	}
	defer specFile.Close()
	container := &Container{ID: "render-scope-probe", Spec: spec, BundleDir: t.TempDir()}
	var ioFiles, filestores []*os.File
	var devIOFile, mountsFile *os.File
	t.Cleanup(func() {
		for _, file := range slices.Concat(ioFiles, filestores) {
			_ = file.Close()
		}
		if devIOFile != nil {
			_ = devIOFile.Close()
		}
		if mountsFile != nil {
			_ = mountsFile.Close()
		}
		if pid := container.GoferPid.Load(); pid != 0 {
			killErr := specutils.KillProcess(pid, container.GoferPidIdentity)
			var status unix.WaitStatus
			_, waitErr := unix.Wait4(pid, &status, 0, nil)
			t.Logf("gofer cleanup pid=%d kill=%v wait=%v status=%#v", pid, killErr, waitErr, status)
		}
	})
	ioFiles, filestores, devIOFile, mountsFile, err = container.createGoferProcess(conf, specFile, mountHints, true, nil, recorder, nil)
	if err != nil {
		if output, readErr := os.ReadFile(hookResult); readErr == nil {
			t.Logf("hook output:\n%s", output)
		}
		if output, readErr := os.ReadFile(conf.LogFilename); readErr == nil {
			t.Logf("gofer log:\n%s", output)
		}
		t.Fatalf("createGoferProcess() failed: %v", err)
	}
	var output []byte
	deadline := time.Now().Add(10 * time.Second)
	for {
		output, err = os.ReadFile(hookResult)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("reading hook result failed: %v", err)
		}
		fields := strings.Fields(string(output))
		if len(fields) != 0 && fields[len(fields)-1] == "1:5" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("hook result is %q, want final device 1:5", output)
		}
		time.Sleep(10 * time.Millisecond)
	}
	wantCalls := 1
	if renderBacked {
		wantCalls = 2
	}
	if len(recorder.calls) != wantCalls {
		t.Fatalf("cgroup AllowDevices calls = %d, want %d, rules = %v", len(recorder.calls), wantCalls, recorder.calls)
	}
	canonicalRule := cgroup.DeviceRule{Type: "c", Major: 1, Minor: 3, Access: "rw"}
	zeroRule := cgroup.DeviceRule{Type: "c", Major: 1, Minor: 5, Access: "rw"}
	if !slices.Contains(recorder.calls[0], canonicalRule) || slices.Contains(recorder.calls[0], zeroRule) {
		t.Errorf("initial rules = %v, want canonical 1:3 without replacement 1:5", recorder.calls[0])
	}
	if renderBacked && !slices.Equal(recorder.calls[1], []cgroup.DeviceRule{zeroRule}) {
		t.Errorf("render prepared rules = %v, want exact replacement rule %v", recorder.calls[1], zeroRule)
	}
	var postRules []cgroup.DeviceRule
	if renderBacked {
		postRules = recorder.calls[1]
	}
	t.Logf("RENDER_SCOPE_PROBE proxy=%s render=%t calls=%d final=1:5 initial=%v post=%v", proxyPath, renderBacked, len(recorder.calls), recorder.calls[0], postRules)
}

// renderScopeRunSubcontainerLastRenderRemoval starts a render-only subcontainer
// beneath a root sandbox whose seccomp filters permit only read-only host access.
func renderScopeRunSubcontainerLastRenderRemoval(t *testing.T) {
	renderScopePrepareHost(t, "/dev/nvidiactl", true)
	conf := testutil.TestConfig(t)
	if rootDir := os.Getenv(renderScopeHelperRootDirEnv); rootDir != "" {
		conf.RootDir = rootDir
	} else {
		setupTestRootDir(t, conf)
	}
	conf.DirectFS = true
	conf.Strace = false
	conf.LogPackets = false
	conf.GoferNetworkNamespace = config.GoferNetworkNamespaceHost
	conf.NVProxy = false
	conf.NVProxyDriverVersion = "latest"
	conf.NVProxyAllowedDriverCapabilities = "graphics,display"
	if err := conf.Overlay2.Set("root:self"); err != nil {
		t.Fatalf("setting root overlay failed: %v", err)
	}
	appSym, err := testutil.FindFile("test/cmd/test_app/test_app")
	if err != nil {
		t.Fatalf("FindFile(test_app) failed: %v", err)
	}
	app, err := filepath.EvalSymlinks(appSym)
	if err != nil {
		t.Fatalf("resolving test_app symlink failed: %v", err)
	}
	rootfs := t.TempDir()
	subRootfs := t.TempDir()
	for _, dir := range []string{rootfs, subRootfs} {
		privateApp := filepath.Join(dir, filepath.Base(app))
		if err := os.Link(app, privateApp); errors.Is(err, unix.EXDEV) {
			if err := copyFile(app, privateApp); err != nil {
				t.Fatalf("copying test_app into %q after EXDEV failed: %v", dir, err)
			}
		} else if err != nil {
			t.Fatalf("linking test_app into %q failed: %v", dir, err)
		}
	}
	rootID := os.Getenv(renderScopeHelperRootIDEnv)
	if rootID == "" {
		rootID = testutil.RandomContainerID()
	}
	subID := os.Getenv(renderScopeHelperSubIDEnv)
	if subID == "" {
		subID = testutil.RandomContainerID()
	}
	rootSpec := testutil.NewSpecWithArgs("/"+filepath.Base(app), "task-tree", "--depth=0")
	rootSpec.Root.Path = rootfs
	rootSpec.Root.Readonly = false
	rootSpec.Mounts = nil
	subSpec := noRootContainerSubSpec(rootID, "/"+filepath.Base(app), "help")
	subSpec.Annotations[specutils.AnnotationNVProxy] = "true"
	subSpec.Root.Path = subRootfs
	subSpec.Root.Readonly = false
	subSpec.Mounts = nil
	subSpec.Process.Env = append(subSpec.Process.Env, "NVIDIA_DRIVER_CAPABILITIES=all")
	hookPath := filepath.Join(t.TempDir(), "remove-last-render.sh")
	hook := `#!/bin/sh
set -eu
test -c "$TEST_ROOT/dev/dri/renderD128"
umount "$TEST_ROOT/dev/dri/renderD128"
rm "$TEST_ROOT/dev/dri/renderD128"
`
	if err := os.WriteFile(hookPath, []byte(hook), 0755); err != nil {
		t.Fatalf("WriteFile(remove-last-render hook) failed: %v", err)
	}
	timeout := 10
	poststopCount := filepath.Join(t.TempDir(), "poststop-count")
	poststopHook := filepath.Join(t.TempDir(), "poststop.sh")
	if err := os.WriteFile(poststopHook, []byte("#!/bin/sh\nprintf 'called\\n' >> \"$POSTSTOP_COUNT\"\n"), 0755); err != nil {
		t.Fatalf("WriteFile(poststop hook) failed: %v", err)
	}
	subSpec.Hooks = &specs.Hooks{
		CreateContainer: []specs.Hook{{
			Path:    hookPath,
			Args:    []string{hookPath},
			Env:     []string{"TEST_ROOT=" + subSpec.Root.Path, "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"},
			Timeout: &timeout,
		}},
		Poststop: []specs.Hook{{
			Path: poststopHook,
			Args: []string{poststopHook},
			Env:  []string{"POSTSTOP_COUNT=" + poststopCount},
		}},
	}
	subSpec.Linux = &specs.Linux{Devices: []specs.LinuxDevice{{
		Path: "/dev/dri/renderD128", Type: "c", Major: 226, Minor: 128,
	}}}
	containers, cleanup, err := startContainersWithArgs(conf, []*specs.Spec{rootSpec, subSpec}, []string{rootID, subID}, nil)
	if err != nil {
		t.Fatalf("starting last-render-removal subcontainer failed: %v", err)
	}
	t.Cleanup(cleanup)
	if len(containers[1].Spec.Linux.Devices) != 0 {
		t.Errorf("post-hook subcontainer devices = %+v, want none", containers[1].Spec.Linux.Devices)
	}
	if err := containers[1].Sandbox.DestroyContainer(subID); err != nil {
		t.Fatalf("destroying the subcontainer through the live sandbox failed: %v", err)
	}
	running, err := containers[0].Sandbox.IsRunning()
	if err != nil || !running {
		t.Fatalf("root sandbox running = %t, %v, want running before the CLI retry", running, err)
	}
	deleteArgs := append(conf.ToFlags(), "delete", "--force", subID)
	output, err := exec.Command(specutils.ExePath, deleteArgs...).CombinedOutput()
	if err != nil {
		t.Fatalf("runsc delete retry from reloaded state failed: %v\noutput:\n%s", err, output)
	}
	if _, err := Load(conf.RootDir, FullID{ContainerID: subID}, LoadOpts{}); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("loading the deleted subcontainer state = %v, want ENOENT", err)
	}
	contents, err := os.ReadFile(poststopCount)
	if err != nil || string(contents) != "called\n" {
		t.Errorf("Poststop count = %q, %v, want exactly one invocation", contents, err)
	}
	running, err = containers[0].Sandbox.IsRunning()
	if err != nil || !running {
		t.Fatalf("root sandbox running after retry = %t, %v, want still running", running, err)
	}
	t.Log("RENDER_SCOPE_SUBCONTAINER_DESTROY_RETRY_PASS")
	t.Log("RENDER_SCOPE_SUBCONTAINER_LAST_RENDER_REMOVAL_PASS")
}

const (
	renderScopeHelperProxyEnv        = "GVISOR_RENDER_SCOPE_HELPER_PROXY"
	renderScopeHelperRenderEnv       = "GVISOR_RENDER_SCOPE_HELPER_RENDER"
	renderScopeHelperBarrierEnv      = "GVISOR_RENDER_SCOPE_HELPER_BARRIER_FD"
	renderScopeHelperSubcontainerEnv = "GVISOR_RENDER_SCOPE_HELPER_SUBCONTAINER_REMOVAL"
	renderScopeHelperRootDirEnv      = "GVISOR_RENDER_SCOPE_HELPER_ROOT_DIR"
	renderScopeHelperRootIDEnv       = "GVISOR_RENDER_SCOPE_HELPER_ROOT_ID"
	renderScopeHelperSubIDEnv        = "GVISOR_RENDER_SCOPE_HELPER_SUB_ID"
	renderScopeHelperMarker          = "RENDER_SCOPE_NAMESPACE_HELPER_COMPLETE"
	renderScopeHelperSkipMarker      = "RENDER_SCOPE_NAMESPACE_HELPER_SKIPPED"
	renderScopeHelperTimeout         = 60 * time.Second
)

// renderScopeMountInfoDelta returns mount records added or removed between snapshots.
func renderScopeMountInfoDelta(before, after string) string {
	beforeSet := make(map[string]bool)
	afterSet := make(map[string]bool)
	for _, line := range strings.Split(before, "\n") {
		beforeSet[line] = true
	}
	for _, line := range strings.Split(after, "\n") {
		afterSet[line] = true
	}
	var changes []string
	for line := range afterSet {
		if !beforeSet[line] && line != "" {
			changes = append(changes, "+ "+line)
		}
	}
	for line := range beforeSet {
		if !afterSet[line] && line != "" {
			changes = append(changes, "- "+line)
		}
	}
	slices.Sort(changes)
	return strings.Join(changes, "\n")
}

// renderScopeMountNamespaceIdentity returns the device and inode of this
// process's mount namespace.
func renderScopeMountNamespaceIdentity() ([2]uint64, error) {
	var st unix.Stat_t
	if err := unix.Stat("/proc/self/ns/mnt", &st); err != nil {
		return [2]uint64{}, err
	}
	return [2]uint64{uint64(st.Dev), st.Ino}, nil
}

// TestRenderScopeNamespaceHelper runs one scope case only in its dedicated
// mount-namespace child.
func TestRenderScopeNamespaceHelper(t *testing.T) {
	proxyPath := os.Getenv(renderScopeHelperProxyEnv)
	if proxyPath == "" {
		return
	}
	defer func() {
		if t.Skipped() && !t.Failed() {
			fmt.Printf("%s proxy=%s render=%t\n", renderScopeHelperSkipMarker, proxyPath, os.Getenv(renderScopeHelperRenderEnv) == "1")
		}
	}()
	barrierFD, err := strconv.Atoi(os.Getenv(renderScopeHelperBarrierEnv))
	if err != nil {
		t.Fatalf("parsing barrier FD failed: %v", err)
	}
	barrier := os.NewFile(uintptr(barrierFD), "render scope namespace barrier")
	defer barrier.Close()
	identity, err := renderScopeMountNamespaceIdentity()
	if err != nil {
		t.Fatalf("reading child mount namespace identity failed: %v", err)
	}
	if err := binary.Write(barrier, binary.LittleEndian, identity); err != nil {
		t.Fatalf("reporting child mount namespace identity failed: %v", err)
	}
	var release [1]byte
	if _, err := io.ReadFull(barrier, release[:]); err != nil {
		t.Fatalf("waiting for mount namespace release failed: %v", err)
	}
	if os.Getenv(renderScopeHelperSubcontainerEnv) == "1" {
		renderScopeRunSubcontainerLastRenderRemoval(t)
	} else {
		renderScopeRunCreateGoferProcess(t, proxyPath, os.Getenv(renderScopeHelperRenderEnv) == "1")
	}
	if t.Failed() || t.Skipped() {
		return
	}
	fmt.Printf("%s proxy=%s render=%t\n", renderScopeHelperMarker, proxyPath, os.Getenv(renderScopeHelperRenderEnv) == "1")
}

// renderScopeRunInMountNamespace runs one case in a child whose mount namespace
// must differ from the parent's before the child can perform any mount.
func renderScopeRunInMountNamespace(t *testing.T, proxyPath string, renderBacked, subcontainerRemoval bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), renderScopeHelperTimeout)
	defer cancel()
	mountInfoBefore, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		t.Fatalf("reading parent mountinfo failed: %v", err)
	}
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("Socketpair(namespace barrier) failed: %v", err)
	}
	parentBarrier := os.NewFile(uintptr(fds[0]), "parent namespace barrier")
	defer parentBarrier.Close()
	childBarrier := os.NewFile(uintptr(fds[1]), "child namespace barrier")
	defer childBarrier.Close()
	renderValue := "0"
	if renderBacked {
		renderValue = "1"
	}
	cmd := exec.CommandContext(ctx, "/proc/self/exe", "-test.run=^TestRenderScopeNamespaceHelper$", "-test.v")
	cmd.WaitDelay = 5 * time.Second
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		switch key {
		case "TEST_SHARD", "TEST_TOTAL_SHARDS", "TEST_SHARD_STATUS_FILE", "TESTBRIDGE_TEST_ONLY":
			continue
		}
		cmd.Env = append(cmd.Env, entry)
	}
	cmd.Env = append(cmd.Env,
		"TESTBRIDGE_TEST_ONLY=^TestRenderScopeNamespaceHelper$",
		renderScopeHelperProxyEnv+"="+proxyPath,
		renderScopeHelperRenderEnv+"="+renderValue,
		renderScopeHelperBarrierEnv+"=3",
	)
	if subcontainerRemoval {
		rootDir, cleanupRoot, err := testutil.SetupRootDir()
		if err != nil {
			t.Fatalf("setting up helper container state failed: %v", err)
		}
		rootID := testutil.RandomContainerID()
		subID := testutil.RandomContainerID()
		cmd.Env = append(cmd.Env,
			renderScopeHelperSubcontainerEnv+"=1",
			renderScopeHelperRootDirEnv+"="+rootDir,
			renderScopeHelperRootIDEnv+"="+rootID,
			renderScopeHelperSubIDEnv+"="+subID,
		)
		// The parent owns container cleanup so a killed helper cannot leak sandboxes.
		defer func() {
			for _, id := range []string{subID, rootID} {
				container, err := Load(rootDir, FullID{ContainerID: id}, LoadOpts{})
				if err != nil {
					if !errors.Is(err, os.ErrNotExist) {
						t.Errorf("loading helper container %q for cleanup failed: %v", id, err)
					}
					continue
				}
				if err := container.Destroy(); err != nil {
					t.Errorf("destroying helper container %q failed: %v", id, err)
				}
			}
			cleanupRoot()
		}()
	}
	cmd.ExtraFiles = []*os.File{childBarrier}
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNS}
	var output bytes.Buffer
	cmd.Stdout = &output
	cmd.Stderr = &output
	stage := "starting helper"
	if err := cmd.Start(); err != nil {
		if errors.Is(err, unix.EPERM) || errors.Is(err, unix.ENOSYS) {
			t.Skipf("mount namespace creation is unavailable: %v", err)
		}
		t.Fatalf("starting mount-namespace helper failed: %v", err)
	}
	stage = "namespace identity barrier"
	barrierWatchDone := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = parentBarrier.Close()
		case <-barrierWatchDone:
		}
	}()
	defer close(barrierWatchDone)
	if err := childBarrier.Close(); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("closing parent copy of child barrier failed: %v", err)
	}
	childIdentityBytes := make([]byte, 16)
	if _, err := io.ReadFull(parentBarrier, childIdentityBytes); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("stage %q: %v\nchild output:\n%s", stage, err, output.Bytes())
	}
	var childIdentity [2]uint64
	if err := binary.Read(bytes.NewReader(childIdentityBytes), binary.LittleEndian, &childIdentity); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("stage %q: %v", stage, err)
	}
	parentIdentity, err := renderScopeMountNamespaceIdentity()
	if err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("reading parent mount namespace identity failed: %v", err)
	}
	if childIdentity == parentIdentity {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("child mount namespace identity %v equals parent identity %v before mount operations", childIdentity, parentIdentity)
	}
	stage = "releasing helper"
	if _, err := parentBarrier.Write([]byte{1}); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("stage %q: %v\nchild output:\n%s", stage, err, output.Bytes())
	}
	stage = "waiting for helper completion"
	waitErr := cmd.Wait()
	t.Logf("mount-namespace child output:\n%s", output.Bytes())
	mountInfoAfter, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		t.Fatalf("reading parent mountinfo after helper failed: %v", err)
	}
	if !bytes.Equal(mountInfoBefore, mountInfoAfter) {
		t.Errorf("parent mountinfo changed across mount-namespace helper:\n%s", renderScopeMountInfoDelta(string(mountInfoBefore), string(mountInfoAfter)))
	}
	if ctx.Err() != nil {
		t.Fatalf("stage %q: %v\nchild output:\n%s", stage, ctx.Err(), output.Bytes())
	}
	if waitErr != nil {
		t.Fatalf("mount-namespace helper failed: %v\nchild output:\n%s", waitErr, output.Bytes())
	}
	if strings.Contains(output.String(), renderScopeHelperSkipMarker) {
		t.Skip("render scope helper reported a setup skip")
	}
	if !strings.Contains(output.String(), renderScopeHelperMarker) {
		t.Fatalf("mount-namespace helper did not reach its final completion marker\nchild output:\n%s", output.Bytes())
	}
}

func TestRenderScopeNoRenderCreateGoferProcess(t *testing.T) {
	for _, proxyPath := range []string{"/dev/nvidiactl", "/dev/vfio/0", "/dev/infiniband/uverbs0"} {
		t.Run(strings.TrimPrefix(proxyPath, "/dev/"), func(t *testing.T) {
			renderScopeRunInMountNamespace(t, proxyPath, false, false)
		})
	}
}

func TestRenderScopeRenderCreateGoferProcess(t *testing.T) {
	renderScopeRunInMountNamespace(t, "/dev/nvidiactl", true, false)
}

// TestRenderScopeSubcontainerLastRenderRemoval checks that last-render removal
// preserves the subcontainer gofer's original private-RPC transport selection.
func TestRenderScopeSubcontainerLastRenderRemoval(t *testing.T) {
	renderScopeRunInMountNamespace(t, "/dev/nvidiactl", true, true)
}
