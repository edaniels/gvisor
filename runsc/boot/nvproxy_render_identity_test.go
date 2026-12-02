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
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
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
	"gvisor.dev/gvisor/runsc/specutils"
)

const (
	renderIdentityNamespaceEnv = "GVISOR_RENDER_IDENTITY_NAMESPACE"
	renderIdentityPassedMarker = "GVISOR_RENDER_IDENTITY_TEST_PASSED"
	renderFIFOChildEnv         = "GVISOR_RENDER_FIFO_CHILD"
	renderFIFOPassedMarker     = "GVISOR_RENDER_FIFO_TEST_PASSED"
)

// TestOrdinaryDevGoferRenderNodeIdentity checks unverified entries through
// rootfs preparation, device creation and checkpoint rejection.
func TestOrdinaryDevGoferRenderNodeIdentity(t *testing.T) {
	if os.Getenv(renderIdentityNamespaceEnv) == "" {
		cmd := exec.Command("/proc/self/exe", "-test.run=^TestOrdinaryDevGoferRenderNodeIdentity$", "-test.v")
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
		if err != nil {
			t.Fatalf("render identity child failed: %v", err)
		}
		if !strings.Contains(string(output), renderIdentityPassedMarker) {
			t.Fatal("render identity child did not reach its final assertion")
		}
		return
	}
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
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if testOrdinaryDevGoferRenderNode(t, c.sourceName) {
				completedCases++
			}
		})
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
	ctx := context.WithValue(l.k.SupervisorContext(), devutil.CtxDevGoferClient, l.k.GetDevGoferClient(l.root.containerName))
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
	if err := createDeviceFiles(ctx, creds, info, l.k.VFS(), vfsRoot); err != nil {
		t.Fatalf("createDeviceFiles() failed: %v", err)
	}
	if nvproxy.IsDRMRenderNodeRegistered(l.k.VFS(), linux.DRM_MAJOR, 128) {
		t.Error("createDeviceFiles() registered an unverified ordinary dev-gofer entry")
		return false
	}
	l.containerSpecs[l.root.containerName] = spec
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
	if checkpointValidationCalls != 1 {
		t.Errorf("checkpoint validation calls = %d, want 1", checkpointValidationCalls)
		return false
	}
	return true
}

// TestCreateDeviceFilesUsesRequestedCapabilities checks that an ordinary dev
// gofer supplies render nodes only to containers requesting display.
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
			ctx, creds, vfsObj, root, devInfo := newNvproxyVFS(t, displayCaps, "renderD128")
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
			if err := createDeviceFiles(ctx, creds, info, vfsObj, root); err != nil {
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
// through a stock dev gofer with host FIFO opens allowed.
func TestRenderNodeDiscoveryRejectsFIFOWithoutBlocking(t *testing.T) {
	if os.Getenv(renderFIFOChildEnv) != "" {
		root := t.TempDir()
		if err := unix.Mkfifo(filepath.Join(root, "dri"), 0600); err != nil {
			t.Fatalf("Mkfifo(dri) failed: %v", err)
		}
		conf := testConfig()
		conf.HostFifo = config.HostFifoOpen
		serverFD := startRenderIdentityDevGofer(t, root, conf)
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
