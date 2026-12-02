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

package boot

import (
	"bytes"
	stdctx "context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/abi/nvgpu"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/devutil"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/fspath"
	"gvisor.dev/gvisor/pkg/lisafs"
	"gvisor.dev/gvisor/pkg/sentry/devices/nvproxy"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/tmpfs"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/state"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/unet"
	"gvisor.dev/gvisor/runsc/cmd/sandboxsetup"
	"gvisor.dev/gvisor/runsc/config"
	fsgofer "gvisor.dev/gvisor/runsc/gofer/fs"
	goferfilter "gvisor.dev/gvisor/runsc/gofer/fs/filter"
	"gvisor.dev/gvisor/runsc/specutils"
)

const (
	renderIdentityNamespaceEnv = "GVISOR_RENDER_IDENTITY_NAMESPACE"
	renderIdentityPassedMarker = "GVISOR_RENDER_IDENTITY_TEST_PASSED"
	renderIdentitySkipMarker   = "GVISOR_RENDER_IDENTITY_TEST_SKIPPED"
	renderFIFOChildEnv         = "GVISOR_RENDER_FIFO_CHILD"
	renderFIFOPassedMarker     = "GVISOR_RENDER_FIFO_TEST_PASSED"
	mixedGPUChildEnv           = "GVISOR_MIXED_GPU_GOFER_CHILD"
	mixedGPUFDEnv              = "GVISOR_MIXED_GPU_GOFER_FD"
	mixedGPURootEnv            = "GVISOR_MIXED_GPU_TEST_ROOT"
	mixedGPUSetupMarker        = "GVISOR_MIXED_GPU_ORDINARY_GOFER_SELECTED"
	mixedGPUPassedMarker       = "GVISOR_MIXED_GPU_TEST_PASSED"
	mixedGPUSkipMarker         = "GVISOR_MIXED_GPU_TEST_SKIPPED"
)

// mixedGPUChildSkipped reports a clean setup skip or the parent-kill race
// after its marker. Ordinary failures and context deadlines suppress the skip.
func mixedGPUChildSkipped(output string, waitErr error, contextErr error) bool {
	if contextErr != nil || !strings.Contains(output, mixedGPUSkipMarker) {
		return false
	}
	if waitErr == nil {
		return true
	}
	var exitErr *exec.ExitError
	if !errors.As(waitErr, &exitErr) {
		return false
	}
	status, ok := exitErr.Sys().(syscall.WaitStatus)
	return ok && status.Signaled() && status.Signal() == syscall.SIGKILL
}

// TestMixedGPUChildSkipped checks skip classification across child exit races.
func TestMixedGPUChildSkipped(t *testing.T) {
	for _, tc := range []struct {
		name       string
		output     string
		command    string
		contextErr error
		want       bool
	}{
		{name: "clean skip", output: mixedGPUSkipMarker, want: true},
		{name: "killed after marker", output: mixedGPUSkipMarker, command: "kill -KILL $$", want: true},
		{name: "killed without marker", output: "child exited", command: "kill -KILL $$"},
		{name: "deadline with marker", output: mixedGPUSkipMarker, contextErr: stdctx.DeadlineExceeded},
		{name: "failure without marker", output: "--- FAIL: TestMixedGPU", command: "exit 1"},
		{name: "failure with marker", output: mixedGPUSkipMarker, command: "exit 1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var waitErr error
			if tc.command != "" {
				waitErr = exec.Command("sh", "-c", tc.command).Run()
				if waitErr == nil {
					t.Fatalf("exit command %q succeeded, want a representative failure", tc.command)
				}
			}
			if got := mixedGPUChildSkipped(tc.output, waitErr, tc.contextErr); got != tc.want {
				t.Errorf("mixedGPUChildSkipped() = %t, want %t", got, tc.want)
			}
		})
	}
}

// TestOrdinaryDevGoferRenderNodeIdentity checks unverified entries through
// rootfs preparation, device creation and checkpoint rejection.
func TestOrdinaryDevGoferRenderNodeIdentity(t *testing.T) {
	if os.Getenv(renderIdentityNamespaceEnv) == "" {
		childCtx, cancel := stdctx.WithTimeout(stdctx.Background(), 60*time.Second)
		defer cancel()
		cmd := exec.CommandContext(childCtx, "/proc/self/exe", "-test.run=^TestOrdinaryDevGoferRenderNodeIdentity$", "-test.v")
		cmd.WaitDelay = 5 * time.Second
		cmd.Env = append(os.Environ(), renderIdentityNamespaceEnv+"=1")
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
		t.Logf("render identity child output:\n%s", output)
		if childCtx.Err() != nil {
			t.Fatalf("render identity child wait: %v\nchild output:\n%s", childCtx.Err(), output)
		}
		if errors.Is(err, unix.EPERM) || errors.Is(err, unix.ENOSYS) {
			t.Skipf("render identity namespace creation is unavailable: %v", err)
		}
		if err != nil {
			t.Fatalf("render identity child failed: %v\nchild output:\n%s", err, output)
		}
		if strings.Contains(string(output), renderIdentitySkipMarker) {
			t.Skip("render identity child reported a setup skip")
		}
		if !strings.Contains(string(output), renderIdentityPassedMarker) {
			t.Fatalf("render identity child did not reach its final assertion\nchild output:\n%s", output)
		}
		return
	}
	defer func() {
		if t.Skipped() && !t.Failed() {
			fmt.Println(renderIdentitySkipMarker)
		}
	}()
	if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
		t.Skipf("cannot make the mount namespace private: %v", err)
	}
	cases := []struct {
		name       string
		sourceName string
	}{
		{name: "ordinary regular file", sourceName: "renderD128"},
		{name: "renderD129 bound at renderD128", sourceName: "renderD129"},
	}
	completedCases := 0
	skippedCases := 0
	for _, c := range cases {
		caseSkipped := false
		t.Run(c.name, func(t *testing.T) {
			defer func() {
				caseSkipped = t.Skipped() && !t.Failed()
			}()
			if testOrdinaryDevGoferRenderNode(t, c.sourceName) {
				completedCases++
			}
		})
		if caseSkipped {
			skippedCases++
		}
	}
	if t.Failed() {
		return
	}
	if skippedCases != 0 {
		t.Skipf("%d render identity cases skipped during setup", skippedCases)
	}
	if completedCases != len(cases) {
		t.Fatalf("completed %d identity cases, want %d", completedCases, len(cases))
	}
	fmt.Println(renderIdentityPassedMarker)
}

// testOrdinaryDevGoferRenderNode runs with host renderD128 absent and sourceName
// bound at the prepared canonical renderD128 path.
func testOrdinaryDevGoferRenderNode(t *testing.T, sourceName string) bool {
	t.Helper()
	hostDev := t.TempDir()
	hostSource := filepath.Join(hostDev, "dri", sourceName)
	if err := os.MkdirAll(filepath.Dir(hostSource), 0755); err != nil {
		t.Fatalf("MkdirAll(host dri) failed: %v", err)
	}
	if err := os.WriteFile(hostSource, nil, 0600); err != nil {
		t.Fatalf("WriteFile(host source) failed: %v", err)
	}
	if err := unix.Mount(hostDev, "/dev", "", unix.MS_BIND, ""); err != nil {
		t.Skipf("cannot bind the fake host dev directory: %v", err)
	}
	t.Cleanup(func() {
		if err := unix.Unmount("/dev", unix.MNT_DETACH); err != nil {
			t.Errorf("unmounting the fake host dev directory failed: %v", err)
		}
	})

	preparedRoot := t.TempDir()
	canonicalPath := filepath.Join(preparedRoot, "dev/dri/renderD128")
	t.Cleanup(func() {
		unmountRenderIdentityLayers(t, canonicalPath)
		unmountRenderIdentityLayers(t, preparedRoot)
	})
	spec := &specs.Spec{
		Root:    &specs.Root{Path: preparedRoot},
		Process: &specs.Process{Env: []string{"NVIDIA_DRIVER_CAPABILITIES=all"}},
		Mounts: []specs.Mount{{
			Type:        "bind",
			Source:      hostSource,
			Destination: "/dev/dri/renderD128",
			Options:     []string{"bind"},
		}},
		Linux: &specs.Linux{Devices: []specs.LinuxDevice{{
			Path: "/dev/gpu", Type: "c", Major: linux.DRM_MAJOR, Minor: 128,
		}}},
	}
	conf := testConfig()
	conf.DirectFS = false
	conf.NVProxy = true
	conf.NVProxyAllowedDriverCapabilities = "graphics,display"
	conf.TestOnlyAllowRunAsCurrentUserWithoutChroot = true
	rootfsConf := specutils.GoferMountConf{Lower: specutils.Lisafs, Upper: specutils.NoOverlay}
	devRoot := sandboxsetup.DevGoferRoot{FD: -1}
	if err := sandboxsetup.SetupRootFS(spec, conf, []specutils.GoferMountConf{rootfsConf, rootfsConf}, 0, &devRoot, nil, nil, nil, "test", t.TempDir()); err != nil {
		t.Fatalf("SetupRootFS() failed: %v", err)
	}
	if devRoot.FD != -1 || devRoot.RootPath != "" {
		t.Fatalf("dev gofer root = %+v, want the ordinary prepared dev directory", devRoot)
	}

	loaderConf := testConfig()
	loaderConf.NVProxyAllowedDriverCapabilities = "graphics,display"
	l, loaderCleanup, err := createLoader(loaderConf, testSpec())
	if err != nil {
		t.Fatalf("failed to create loader: %v", err)
	}
	l.root.conf.NVProxy = true
	t.Cleanup(l.Destroy)
	t.Cleanup(loaderCleanup)
	devGoferFD := startRenderIdentityDevGofer(t, filepath.Join(preparedRoot, "dev"), conf)
	if err := l.k.AddDevGofer(l.root.cid, l.root.containerName, devGoferFD); err != nil {
		unix.Close(devGoferFD)
		t.Fatalf("failed to add dev gofer: %v", err)
	}
	devClient := l.k.GetDevGoferClient(l.root.containerName)
	ctx := context.WithValue(l.k.SupervisorContext(), devutil.CtxDevGoferClient, devClient)
	names, err := devClient.DirentNamesAt(ctx, "dri")
	if err != nil || len(names) != 1 || names[0] != "renderD128" {
		t.Fatalf("ordinary dev-gofer DirentNamesAt() = %v, %v, want renderD128", names, err)
	}
	devInfo := registerNvproxy(t, l.k.VFS(), displayCaps)
	creds := auth.NewRootCredentials(l.root.procArgs.Credentials.UserNamespace)
	mntns, err := l.k.VFS().NewMountNamespace(ctx, creds, "", tmpfs.Name, &vfs.MountOptions{}, nil)
	if err != nil {
		t.Fatalf("NewMountNamespace failed: %v", err)
	}
	t.Cleanup(func() { mntns.DecRef(ctx) })
	vfsRoot := mntns.Root(ctx)
	t.Cleanup(func() { vfsRoot.DecRef(ctx) })
	info := &containerInfo{containerName: l.root.containerName, conf: conf, spec: spec, nvproxyDevInfo: devInfo}
	if err := createDeviceFiles(ctx, creds, info, l, vfsRoot); err != nil {
		t.Fatalf("createDeviceFiles() failed: %v", err)
	}
	if nvproxy.IsDRMRenderNodeRegistered(l.k.VFS(), linux.DRM_MAJOR, 128) {
		t.Error("createDeviceFiles() registered an unverified ordinary dev-gofer entry")
		return false
	}
	l.mu.Lock()
	l.containerSpecs[l.root.containerName] = spec
	l.mu.Unlock()
	previousValidator := validateNvproxyRenderNodeFD
	checkpointValidationCalls := 0
	validateNvproxyRenderNodeFD = func(hostFD int32, major, minor uint32) bool {
		checkpointValidationCalls++
		return false
	}
	t.Cleanup(func() {
		validateNvproxyRenderNodeFD = previousValidator
	})
	if err := l.setNvproxyDeviceRemapMetadata(&state.SaveOpts{}); err != nil {
		t.Errorf("checkpoint rejected an unverified ordinary dev-gofer entry: %v", err)
		return false
	}
	if checkpointValidationCalls != 0 {
		t.Errorf("checkpoint validation calls = %d, want 0 for ordinary backing", checkpointValidationCalls)
		return false
	}
	return true
}

// TestMixedGPUDevGoferDirectFSHostFSNone checks that a mixed NVIDIA and
// non-NVIDIA configuration without verified render backing does no render
// directory RPC under the production HostFSNone filter.
func TestMixedGPUDevGoferDirectFSHostFSNone(t *testing.T) {
	if os.Getenv(mixedGPUChildEnv) == "1" {
		runMixedGPUGoferChild(t)
		return
	}

	loaderConf := testConfig()
	loaderConf.DirectFS = true
	loaderConf.NVProxyAllowedDriverCapabilities = "graphics,display"
	l, loaderCleanup, err := createLoader(loaderConf, testSpec())
	if err != nil {
		t.Fatalf("failed to create loader: %v", err)
	}
	t.Cleanup(l.Destroy)
	t.Cleanup(loaderCleanup)
	l.root.conf.NVProxy = true
	devInfo := registerNvproxy(t, l.k.VFS(), displayCaps)
	creds := auth.NewRootCredentials(l.root.procArgs.Credentials.UserNamespace)
	ctx := l.k.SupervisorContext()
	mntns, err := l.k.VFS().NewMountNamespace(ctx, creds, "", tmpfs.Name, &vfs.MountOptions{}, nil)
	if err != nil {
		t.Fatalf("NewMountNamespace failed: %v", err)
	}
	t.Cleanup(func() { mntns.DecRef(ctx) })
	vfsRoot := mntns.Root(ctx)
	t.Cleanup(func() { vfsRoot.DecRef(ctx) })

	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Fatalf("Socketpair() failed: %v", err)
	}
	serverFile := os.NewFile(uintptr(fds[0]), "mixed GPU gofer server")
	root := t.TempDir()
	childCtx, cancel := stdctx.WithTimeout(stdctx.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(childCtx, "/proc/self/exe", "-test.run=^TestMixedGPUDevGoferDirectFSHostFSNone$", "-test.v")
	cmd.WaitDelay = 5 * time.Second
	cmd.ExtraFiles = []*os.File{serverFile}
	cmd.Env = append(os.Environ(), mixedGPUChildEnv+"=1", mixedGPUFDEnv+"=3", mixedGPURootEnv+"="+root)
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
	var output bytes.Buffer
	cmd.Stdout = &output
	cmd.Stderr = &output
	if err := cmd.Start(); err != nil {
		serverFile.Close()
		unix.Close(fds[1])
		if errors.Is(err, unix.EPERM) || errors.Is(err, unix.ENOSYS) {
			t.Skipf("mixed GPU helper namespace creation is unavailable: %v", err)
		}
		t.Fatalf("starting mixed GPU gofer child failed: %v", err)
	}
	if err := serverFile.Close(); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		unix.Close(fds[1])
		t.Fatalf("closing parent server FD failed: %v", err)
	}
	if err := l.k.AddDevGofer(l.root.cid, l.root.containerName, fds[1]); err != nil {
		_ = cmd.Process.Kill()
		waitErr := cmd.Wait()
		t.Logf("mixed GPU gofer child output:\n%s", output.String())
		if childCtx.Err() != nil {
			t.Fatalf("mixed GPU gofer child wait: %v\nchild output:\n%s", childCtx.Err(), output.String())
		}
		if mixedGPUChildSkipped(output.String(), waitErr, childCtx.Err()) {
			t.Skip("mixed GPU gofer child reported a setup skip")
		}
		t.Fatalf("AddDevGofer() failed: %v\nchild output:\n%s", err, output.String())
	}
	devClient := l.k.GetDevGoferClientByCID(l.root.cid)
	if devClient == nil {
		l.k.RemoveDevGofer(l.root.cid)
		_ = cmd.Wait()
		t.Fatal("mixed GPU dev-gofer client not found")
	}
	if devClient.HasVerifiedRenderRoot() {
		l.k.RemoveDevGofer(l.root.cid)
		_ = cmd.Wait()
		t.Fatal("ordinary mixed GPU client unexpectedly has verified render backing")
	}
	ctx = context.WithValue(ctx, devutil.CtxDevGoferClient, devClient)
	spec := mixedGPUTestSpec(filepath.Join(root, "root"))
	conf := mixedGPUTestConfig()
	l.mu.Lock()
	l.containerSpecs[l.root.containerName] = spec
	l.containerConfigs[l.root.containerName] = conf
	l.mu.Unlock()
	info := &containerInfo{containerName: l.root.containerName, conf: conf, spec: spec, nvproxyDevInfo: devInfo}
	createErr := createDeviceFiles(ctx, creds, info, l, vfsRoot)
	var minors map[uint32]struct{}
	var discoveryErr, checkpointErr error
	if createErr == nil {
		minors, discoveryErr = nvproxyRenderNodeMinorsFromGofer(ctx, devClient)
		checkpointErr = l.setNvproxyDeviceRemapMetadata(&state.SaveOpts{})
	}
	l.k.RemoveDevGofer(l.root.cid)
	waitErr := cmd.Wait()
	t.Logf("mixed GPU gofer child wait result: %v", waitErr)
	t.Logf("mixed GPU gofer child output:\n%s", output.String())
	if childCtx.Err() != nil {
		t.Fatalf("mixed GPU gofer child wait: %v\nchild output:\n%s", childCtx.Err(), output.String())
	}
	if waitErr != nil {
		t.Fatalf("mixed GPU gofer child failed: %v\nchild output:\n%s", waitErr, output.String())
	}
	if mixedGPUChildSkipped(output.String(), waitErr, childCtx.Err()) {
		t.Skip("mixed GPU gofer child reported a setup skip")
	}
	if createErr != nil {
		t.Fatalf("createDeviceFiles() with ordinary mixed GPU backing failed: %v", createErr)
	}
	if discoveryErr != nil || len(minors) != 0 {
		t.Errorf("nvproxyRenderNodeMinorsFromGofer() = %v, %v, want no minors", minors, discoveryErr)
	}
	if checkpointErr != nil {
		t.Errorf("checkpoint discovery with ordinary mixed GPU backing failed: %v", checkpointErr)
	}
	if nvproxy.IsDRMRenderNodeRegistered(l.k.VFS(), linux.DRM_MAJOR, 128) {
		t.Error("mixed GPU setup registered a non-NVIDIA render node")
	}
	if !strings.Contains(output.String(), mixedGPUSetupMarker) {
		t.Fatal("mixed GPU gofer child did not verify ordinary backing selection")
	}
	if !strings.Contains(output.String(), mixedGPUPassedMarker) {
		t.Fatal("mixed GPU gofer child did not exit cleanly")
	}
}

func mixedGPUTestSpec(root string) *specs.Spec {
	return &specs.Spec{
		Root:    &specs.Root{Path: root, Readonly: true},
		Process: &specs.Process{Env: []string{"NVIDIA_DRIVER_CAPABILITIES=display"}},
		Mounts: []specs.Mount{{
			Type:        "bind",
			Source:      "/dev/nvidiactl",
			Destination: "/dev/nvidiactl",
			Options:     []string{"bind"},
		}},
		Linux: &specs.Linux{Devices: []specs.LinuxDevice{
			{Path: "/dev/nvidiactl", Type: "c", Major: 1, Minor: 3},
			{Path: "/dev/dri/renderD128", Type: "c", Major: linux.DRM_MAJOR, Minor: 128},
		}},
	}
}

func mixedGPUTestConfig() *config.Config {
	conf := testConfig()
	conf.DirectFS = true
	conf.NVProxy = true
	conf.NVProxyAllowedDriverCapabilities = "graphics,display"
	conf.TestOnlyAllowRunAsCurrentUserWithoutChroot = true
	return conf
}

func runMixedGPUGoferChild(t *testing.T) {
	defer func() {
		if t.Skipped() && !t.Failed() {
			fmt.Println(mixedGPUSkipMarker)
		}
	}()
	if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
		t.Skipf("cannot make the mount namespace private: %v", err)
	}
	root := os.Getenv(mixedGPURootEnv)
	hostDev := filepath.Join(root, "host-dev")
	if err := os.MkdirAll(filepath.Join(hostDev, "dri"), 0755); err != nil {
		t.Fatalf("MkdirAll(host dev) failed: %v", err)
	}
	if err := os.WriteFile(filepath.Join(hostDev, "nvidiactl"), nil, 0600); err != nil {
		t.Fatalf("WriteFile(nvidiactl mountpoint) failed: %v", err)
	}
	if err := unix.Mount("/dev/null", filepath.Join(hostDev, "nvidiactl"), "", unix.MS_BIND, ""); err != nil {
		t.Skipf("cannot bind the ordinary proxy device: %v", err)
	}
	if err := os.WriteFile(filepath.Join(hostDev, "dri", "renderD128"), nil, 0600); err != nil {
		t.Fatalf("WriteFile(non-NVIDIA render entry) failed: %v", err)
	}
	if err := unix.Mount(hostDev, "/dev", "", unix.MS_BIND|unix.MS_REC, ""); err != nil {
		t.Skipf("cannot bind the fake host dev directory: %v", err)
	}
	preparedRoot := filepath.Join(root, "root")
	if err := os.MkdirAll(filepath.Join(preparedRoot, "dev", "dri"), 0755); err != nil {
		t.Fatalf("MkdirAll(prepared dri) failed: %v", err)
	}
	if err := os.WriteFile(filepath.Join(preparedRoot, "dev", "dri", "renderD128"), nil, 0600); err != nil {
		t.Fatalf("WriteFile(ordinary render entry) failed: %v", err)
	}
	spec := mixedGPUTestSpec(preparedRoot)
	conf := mixedGPUTestConfig()
	ordinaryDirectFS, err := sandboxsetup.DevGoferNeedsOrdinaryDirectFS(spec, conf)
	if err != nil || !ordinaryDirectFS {
		t.Fatalf("DevGoferNeedsOrdinaryDirectFS() = %t, %v, want true", ordinaryDirectFS, err)
	}
	rootfsConf := specutils.GoferMountConf{Lower: specutils.Lisafs, Upper: specutils.NoOverlay}
	devRoot := sandboxsetup.DevGoferRoot{FD: -1}
	if err := sandboxsetup.SetupRootFS(spec, conf, []specutils.GoferMountConf{rootfsConf, rootfsConf}, 0, &devRoot, nil, nil, nil, "mixed-gpu-test", filepath.Join(root, "bundle")); err != nil {
		t.Fatalf("SetupRootFS() failed: %v", err)
	}
	if devRoot.FD != -1 || devRoot.RootPath != "" {
		t.Fatalf("dev gofer root = %+v, want no private render backing", devRoot)
	}
	fmt.Println(mixedGPUSetupMarker)

	serverFD, err := strconv.Atoi(os.Getenv(mixedGPUFDEnv))
	if err != nil {
		t.Fatalf("parsing dev gofer server FD failed: %v", err)
	}
	socket, err := unet.NewSocket(serverFD)
	if err != nil {
		t.Fatalf("NewSocket() failed: %v", err)
	}
	if fsgofer.ProcSelfFD() < 0 {
		if err := fsgofer.OpenProcSelfFD("/proc/self/fd"); err != nil {
			t.Fatalf("OpenProcSelfFD() failed: %v", err)
		}
	}
	server := lisafs.NewServer()
	connImpl := fsgofer.NewConnectionImpl(&fsgofer.Config{
		CharDevicePolicy:   config.CharDevPassthrough,
		DonateMountPointFD: true,
	})
	conn, err := server.CreateConnection(socket, filepath.Join(preparedRoot, "dev"), fsgofer.ConnectionOpts(false), connImpl)
	if err != nil {
		socket.Close()
		server.Destroy()
		t.Fatalf("CreateConnection() failed: %v", err)
	}
	if err := goferfilter.Install(goferfilter.Options{
		HostFS:         goferfilter.HostFSNone,
		ProcSelfFD:     uint32(fsgofer.ProcSelfFD()),
		VendorSyscalls: goferfilter.HostVendorSyscalls(),
	}); err != nil {
		socket.Close()
		server.Destroy()
		t.Fatalf("filter.Install() failed: %v", err)
	}
	server.StartConnection(conn)
	server.Wait()
	server.Destroy()
	if t.Failed() || t.Skipped() {
		return
	}
	fmt.Println(mixedGPUPassedMarker)
}

// TestCreateDeviceFilesUsesRequestedCapabilities checks that verified private
// backing supplies render nodes only to containers requesting display.
func TestCreateDeviceFilesUsesRequestedCapabilities(t *testing.T) {
	for _, c := range []struct {
		name             string
		requested        string
		wantRegistered   bool
		wantGoferLookups int
	}{
		{name: "requested graphics", requested: "graphics"},
		{name: "default compute and utility"},
		{name: "requested display", requested: "display", wantRegistered: true, wantGoferLookups: 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx, creds, l, vfsObj, root, devInfo := newNvproxyVFS(t, displayCaps, "renderD128")
			previousValidator := validateNvproxyRenderNodeFD
			goferLookups := 0
			validateNvproxyRenderNodeFD = func(hostFD int32, major, minor uint32) bool {
				goferLookups++
				return true
			}
			t.Cleanup(func() {
				validateNvproxyRenderNodeFD = previousValidator
			})
			spec := testSpec()
			spec.Process.Env = []string{"NVIDIA_DRIVER_CAPABILITIES=" + c.requested}
			spec.Linux = &specs.Linux{Devices: []specs.LinuxDevice{
				{Path: "/dev/nvidiactl", Type: "c", Major: nvgpu.NV_MAJOR_DEVICE_NUMBER, Minor: nvgpu.NV_MINOR_DEVICE_NUMBER_CONTROL_DEVICE},
				{Path: "/dev/gpu", Type: "c", Major: linux.DRM_MAJOR, Minor: 128},
			}}
			conf := testConfig()
			conf.NVProxy = true
			conf.NVProxyAllowedDriverCapabilities = "graphics,display"
			info := &containerInfo{conf: conf, spec: spec, nvproxyDevInfo: devInfo}
			if err := createDeviceFiles(ctx, creds, info, l, root); err != nil {
				t.Fatalf("createDeviceFiles() failed: %v", err)
			}
			if got := nvproxy.IsDRMRenderNodeRegistered(vfsObj, linux.DRM_MAJOR, 128); got != c.wantRegistered {
				t.Errorf("render node registered = %t, want %t", got, c.wantRegistered)
			}
			if goferLookups != c.wantGoferLookups {
				t.Errorf("render node gofer lookups = %d, want %d", goferLookups, c.wantGoferLookups)
			}
			if c.wantRegistered {
				return
			}
			file, err := vfsObj.OpenAt(ctx, creds, &vfs.PathOperation{
				Root: root, Start: root, Path: fspath.Parse("/dev/gpu"),
			}, &vfs.OpenOptions{Flags: linux.O_RDONLY})
			if file != nil {
				file.DecRef(ctx)
				t.Error("opening a render device without requested display succeeded")
			}
			if err == nil {
				t.Error("opening a render device without requested display returned no error")
			}
		})
	}
}

// TestRenderNodeDiscoveryRejectsFIFOWithoutBlocking checks a FIFO named dri
// through verified private backing with host FIFO opens allowed.
func TestRenderNodeDiscoveryRejectsFIFOWithoutBlocking(t *testing.T) {
	if os.Getenv(renderFIFOChildEnv) != "" {
		root := t.TempDir()
		if err := unix.Mkfifo(filepath.Join(root, "dri"), 0600); err != nil {
			t.Fatalf("Mkfifo(dri) failed: %v", err)
		}
		conf := testConfig()
		conf.HostFifo = config.HostFifoOpen
		serverFD, devGoferCleanup, err := startVerifiedRenderDevGofer(root, conf)
		if err != nil {
			t.Fatalf("startVerifiedRenderDevGofer() failed: %v", err)
		}
		t.Cleanup(devGoferCleanup)
		ctx := context.Background()
		devClient, err := devutil.NewGoferClient(ctx, "render-fifo-test", serverFD)
		if err != nil {
			t.Fatalf("NewGoferClient() failed: %v", err)
		}
		t.Cleanup(devClient.Close)
		minors, err := nvproxyRenderNodeMinorsFromGofer(ctx, devClient)
		if !linuxerr.Equals(linuxerr.ENOTDIR, errors.Unwrap(err)) {
			t.Fatalf("nvproxyRenderNodeMinorsFromGofer() = %v, want ENOTDIR", err)
		}
		if len(minors) != 0 {
			t.Fatalf("FIFO discovery returned minors %v, want none", minors)
		}
		fmt.Println(renderFIFOPassedMarker)
		return
	}

	var output bytes.Buffer
	cmd := exec.Command("/proc/self/exe", "-test.run=^TestRenderNodeDiscoveryRejectsFIFOWithoutBlocking$", "-test.v")
	cmd.Env = append(os.Environ(), renderFIFOChildEnv+"=1")
	cmd.Stdout = &output
	cmd.Stderr = &output
	if err := cmd.Start(); err != nil {
		t.Fatalf("starting FIFO child failed: %v", err)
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
			t.Fatalf("FIFO child failed: %v\n%s", err, output.String())
		}
	case <-timer.C:
		if err := cmd.Process.Kill(); err != nil {
			t.Errorf("killing blocked FIFO child failed: %v", err)
		}
		<-waitDone
		t.Fatalf("FIFO render discovery blocked for 10 seconds\n%s", output.String())
	}
	if !strings.Contains(output.String(), renderFIFOPassedMarker) {
		t.Fatalf("FIFO child did not reach its final assertion\n%s", output.String())
	}
}

// startVerifiedRenderDevGofer serves root as the private backing selected for
// verified render nodes. The returned cleanup releases the connection and root.
func startVerifiedRenderDevGofer(root string, conf *config.Config) (int, func(), error) {
	rootFD, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return 0, nil, err
	}
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		unix.Close(rootFD)
		return 0, nil, err
	}
	sandboxEnd, goferEnd := fds[0], fds[1]
	socket, err := unet.NewSocket(goferEnd)
	if err != nil {
		unix.Close(sandboxEnd)
		unix.Close(goferEnd)
		unix.Close(rootFD)
		return 0, nil, err
	}
	if fsgofer.ProcSelfFD() < 0 {
		if err := fsgofer.OpenProcSelfFD("/proc/self/fd"); err != nil {
			socket.Close()
			unix.Close(sandboxEnd)
			unix.Close(rootFD)
			return 0, nil, err
		}
	}
	server := lisafs.NewServer()
	connImpl := fsgofer.NewConnectionImplWithRootFD(&fsgofer.Config{
		HostUDS:            conf.GetHostUDS(),
		HostFifo:           conf.HostFifo,
		CharDevicePolicy:   config.CharDevPassthrough,
		DonateMountPointFD: conf.DirectFS,
	}, rootFD)
	conn, err := server.CreateConnection(socket, root, fsgofer.ConnectionOpts(true), connImpl)
	if err != nil {
		socket.Close()
		server.Destroy()
		unix.Close(sandboxEnd)
		unix.Close(rootFD)
		return 0, nil, err
	}
	server.StartConnection(conn)
	cleanup := func() {
		_ = socket.Close()
		server.Wait()
		server.Destroy()
		_ = unix.Close(rootFD)
	}
	return sandboxEnd, cleanup, nil
}

// startRenderIdentityDevGofer serves root with the character-device policy of
// the real dev gofer.
func startRenderIdentityDevGofer(t *testing.T, root string, conf *config.Config) int {
	t.Helper()
	if err := fsgofer.OpenProcSelfFD("/proc/self/fd"); err != nil {
		t.Fatalf("OpenProcSelfFD() failed: %v", err)
	}
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("Socketpair() failed: %v", err)
	}
	socket, err := unet.NewSocket(fds[1])
	if err != nil {
		unix.Close(fds[0])
		unix.Close(fds[1])
		t.Fatalf("NewSocket() failed: %v", err)
	}
	server := lisafs.NewServer()
	connImpl := fsgofer.NewConnectionImpl(&fsgofer.Config{
		HostFifo:         conf.HostFifo,
		CharDevicePolicy: config.CharDevPassthrough,
	})
	conn, err := server.CreateConnection(socket, root, fsgofer.ConnectionOpts(true), connImpl)
	if err != nil {
		socket.Close()
		server.Destroy()
		unix.Close(fds[0])
		t.Fatalf("CreateConnection() failed: %v", err)
	}
	server.StartConnection(conn)
	t.Cleanup(func() {
		socket.Close()
		server.Wait()
		server.Destroy()
	})
	return fds[0]
}

// unmountRenderIdentityLayers detaches every mount layer at path.
func unmountRenderIdentityLayers(t *testing.T, path string) {
	t.Helper()
	for range 8 {
		err := unix.Unmount(path, unix.MNT_DETACH)
		if errors.Is(err, unix.EINVAL) || os.IsNotExist(err) {
			return
		}
		if err != nil {
			t.Errorf("unmounting %q failed: %v", path, err)
			return
		}
	}
	t.Errorf("%q is still mounted after 8 unmounts", path)
}
