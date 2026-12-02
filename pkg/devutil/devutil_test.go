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

package devutil

import (
	stdctx "context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/lisafs"
	"gvisor.dev/gvisor/pkg/unet"
	"gvisor.dev/gvisor/runsc/config"
	fsgofer "gvisor.dev/gvisor/runsc/gofer/fs"
)

// TestDirectFSOpenUsesInertIdentityLookup checks that DirectFS validates the
// RPC identity without a live-walk descriptor or channel initialization.
func TestDirectFSOpenUsesInertIdentityLookup(t *testing.T) {
	root := t.TempDir()
	contents := []byte("device")
	if err := os.WriteFile(filepath.Join(root, "device"), contents, 0600); err != nil {
		t.Fatalf("WriteFile(device) failed: %v", err)
	}
	if fsgofer.ProcSelfFD() < 0 {
		if err := fsgofer.OpenProcSelfFD("/proc/self/fd"); err != nil {
			t.Fatalf("OpenProcSelfFD() failed: %v", err)
		}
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
	var walkCalls, walkStatCalls atomicbitops.Int32
	handlers := make([]lisafs.RPCHandler, int(lisafs.ConnectWithGroups)+1)
	handlers[lisafs.Error] = lisafs.ErrorHandler
	handlers[lisafs.Mount] = lisafs.MountHandler
	handlers[lisafs.Close] = lisafs.CloseHandler
	handlers[lisafs.Walk] = func(c *lisafs.Connection, comm lisafs.Communicator, payloadLen uint32) (uint32, error) {
		walkCalls.Add(1)
		return lisafs.WalkHandler(c, comm, payloadLen)
	}
	handlers[lisafs.WalkStat] = func(c *lisafs.Connection, comm lisafs.Communicator, payloadLen uint32) (uint32, error) {
		walkStatCalls.Add(1)
		return lisafs.WalkStatHandler(c, comm, payloadLen)
	}
	server.SetHandlers(handlers)
	connImpl := fsgofer.NewConnectionImpl(&fsgofer.Config{DonateMountPointFD: true})
	conn, err := server.CreateConnection(socket, root, fsgofer.ConnectionOpts(false), connImpl)
	if err != nil {
		socket.Close()
		server.Destroy()
		unix.Close(fds[0])
		t.Fatalf("CreateConnection() failed: %v", err)
	}
	server.StartConnection(conn)
	ctx := context.Background()
	devClient, err := NewGoferClient(ctx, "inert-identity-test", fds[0])
	if err != nil {
		server.Destroy()
		t.Fatalf("NewGoferClient() failed: %v", err)
	}
	devClient.direntFD = -1
	defer func() {
		devClient.Close()
		server.Wait()
		server.Destroy()
	}()
	fd, err := devClient.OpenAt(ctx, "device", unix.O_RDWR)
	if err != nil {
		t.Fatalf("OpenAt() failed: %v", err)
	}
	data := make([]byte, len(contents))
	n, err := unix.Read(fd, data)
	if err != nil {
		unix.Close(fd)
		t.Fatalf("Read() failed: %v", err)
	}
	if err := unix.Close(fd); err != nil {
		t.Fatalf("Close() failed: %v", err)
	}
	if n != len(contents) || string(data[:n]) != string(contents) {
		t.Fatalf("Read() = %q, want %q", data[:n], contents)
	}
	gotWalkCalls := walkCalls.Load()
	gotWalkStatCalls := walkStatCalls.Load()
	t.Logf("DirectFS identity lookup Walk=%d WalkStat=%d", gotWalkCalls, gotWalkStatCalls)
	if gotWalkCalls != 0 || gotWalkStatCalls != 1 {
		t.Fatalf("identity lookup Walk=%d WalkStat=%d, want 0/1", gotWalkCalls, gotWalkStatCalls)
	}
}

// TestDirectFSOpenWithDonatedRootNeedsNoRPC checks that a verified donated
// root opens ordinary devices without using the RPC client.
func TestDirectFSOpenWithDonatedRootNeedsNoRPC(t *testing.T) {
	root := t.TempDir()
	contents := []byte("device")
	if err := os.WriteFile(filepath.Join(root, "device"), contents, 0600); err != nil {
		t.Fatalf("WriteFile(device) failed: %v", err)
	}
	rootFD, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Fatalf("Open(root) failed: %v", err)
	}
	defer unix.Close(rootFD)
	devClient := &GoferClient{hostFD: rootFD, direntFD: rootFD}
	tests := []struct {
		name string
		open func(context.Context, string, uint32) (int, error)
	}{
		{name: "OpenAt", open: devClient.OpenAt},
		{name: "OpenAtWithDeferredClose", open: devClient.OpenAtWithDeferredClose},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fd, err := test.open(context.Background(), "device", unix.O_RDWR)
			if err != nil {
				t.Fatalf("open with donated root failed: %v", err)
			}
			data := make([]byte, len(contents))
			n, err := unix.Read(fd, data)
			if err != nil {
				unix.Close(fd)
				t.Fatalf("Read() failed: %v", err)
			}
			if err := unix.Close(fd); err != nil {
				t.Fatalf("Close() failed: %v", err)
			}
			if n != len(contents) || string(data[:n]) != string(contents) {
				t.Fatalf("Read() = %q, want %q", data[:n], contents)
			}
		})
	}
}

// TestRPCOpenNonblockOnlyRenderNodes checks RPC open flags before donation.
func TestRPCOpenNonblockOnlyRenderNodes(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "dri"), 0755); err != nil {
		t.Fatalf("Mkdir(dri) failed: %v", err)
	}
	for _, relpath := range []string{"device", "dri/renderD128"} {
		if err := unix.Mkfifo(filepath.Join(root, relpath), 0600); err != nil {
			t.Fatalf("Mkfifo(%s) failed: %v", relpath, err)
		}
	}
	if fsgofer.ProcSelfFD() < 0 {
		if err := fsgofer.OpenProcSelfFD("/proc/self/fd"); err != nil {
			t.Fatalf("OpenProcSelfFD() failed: %v", err)
		}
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
	var gotOpenFlags []uint32
	handlers := make([]lisafs.RPCHandler, int(lisafs.ConnectWithGroups)+1)
	handlers[lisafs.Error] = lisafs.ErrorHandler
	handlers[lisafs.Mount] = lisafs.MountHandler
	handlers[lisafs.Channel] = lisafs.ChannelHandler
	handlers[lisafs.FStat] = lisafs.FStatHandler
	handlers[lisafs.Walk] = lisafs.WalkHandler
	handlers[lisafs.WalkStat] = lisafs.WalkStatHandler
	handlers[lisafs.Close] = lisafs.CloseHandler
	handlers[lisafs.OpenAt] = func(c *lisafs.Connection, comm lisafs.Communicator, payloadLen uint32) (uint32, error) {
		var req lisafs.OpenAtReq
		if _, ok := req.CheckedUnmarshal(comm.PayloadBuf(payloadLen)); !ok {
			return 0, unix.EIO
		}
		gotOpenFlags = append(gotOpenFlags, req.Flags)
		return lisafs.OpenAtHandler(c, comm, payloadLen)
	}
	server.SetHandlers(handlers)
	connImpl := fsgofer.NewConnectionImpl(&fsgofer.Config{
		HostFifo:           config.HostFifoOpen,
		DonateMountPointFD: false,
	})
	conn, err := server.CreateConnection(socket, root, fsgofer.ConnectionOpts(false), connImpl)
	if err != nil {
		socket.Close()
		server.Destroy()
		unix.Close(fds[0])
		t.Fatalf("CreateConnection() failed: %v", err)
	}
	server.StartConnection(conn)
	ctx := context.Background()
	devClient, err := NewGoferClient(ctx, "rpc-open-flags-test", fds[0])
	if err != nil {
		server.Destroy()
		t.Fatalf("NewGoferClient() failed: %v", err)
	}
	defer func() {
		devClient.Close()
		server.Wait()
		server.Destroy()
	}()
	tests := []struct {
		relpath      string
		deferred     bool
		wantNonblock uint32
	}{
		{relpath: "device", wantNonblock: 0},
		{relpath: "device", deferred: true, wantNonblock: 0},
		{relpath: "dri/renderD128", wantNonblock: unix.O_NONBLOCK},
		{relpath: "dri/renderD128", deferred: true, wantNonblock: unix.O_NONBLOCK},
	}
	for _, test := range tests {
		t.Run(fmt.Sprintf("%s/deferred=%t", test.relpath, test.deferred), func(t *testing.T) {
			before := len(gotOpenFlags)
			var fd int
			var err error
			if test.deferred {
				fd, err = devClient.OpenAtWithDeferredClose(ctx, test.relpath, unix.O_RDWR|unix.O_NONBLOCK)
			} else {
				fd, err = devClient.OpenAt(ctx, test.relpath, unix.O_RDWR|unix.O_NONBLOCK)
			}
			if err != nil {
				t.Fatalf("RPC open failed: %v", err)
			}
			if len(gotOpenFlags) != before+1 {
				t.Fatalf("OpenAt RPC count = %d, want %d", len(gotOpenFlags), before+1)
			}
			gotNonblock := gotOpenFlags[before] & unix.O_NONBLOCK
			if gotNonblock != test.wantNonblock {
				t.Fatalf("RPC O_NONBLOCK = %#o, want %#o", gotNonblock, test.wantNonblock)
			}
			if err := unix.Close(fd); err != nil {
				t.Fatalf("Close() failed: %v", err)
			}
			if test.deferred {
				if err := devClient.FlushCloses(ctx); err != nil {
					t.Fatalf("FlushCloses() failed: %v", err)
				}
			}
		})
	}
}

const unpreparedDirectFSChildEnv = "GVISOR_UNPREPARED_DIRECTFS_CHILD"

// TestUnpreparedDirectFSUsesAccessMode checks both fallback open methods with
// nonblocking guest flags and verifies host flags and descriptor cleanup.
func TestUnpreparedDirectFSUsesAccessMode(t *testing.T) {
	if os.Getenv(unpreparedDirectFSChildEnv) == "1" {
		runUnpreparedDirectFSAccessModeTest(t)
		return
	}
	childCtx, cancel := stdctx.WithTimeout(stdctx.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(childCtx, "/proc/self/exe", "-test.run=^TestUnpreparedDirectFSUsesAccessMode$", "-test.v")
	cmd.WaitDelay = 5 * time.Second
	cmd.Env = append(os.Environ(), unpreparedDirectFSChildEnv+"=1")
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
	output, err := cmd.CombinedOutput()
	t.Logf("unprepared DirectFS child output:\n%s", output)
	if errors.Is(err, unix.EPERM) || errors.Is(err, unix.ENOSYS) {
		t.Skipf("unprepared DirectFS namespace creation is unavailable: %v", err)
	}
	if childCtx.Err() != nil {
		t.Fatalf("unprepared DirectFS child wait: %v\nchild output:\n%s", childCtx.Err(), output)
	}
	if err != nil {
		t.Fatalf("unprepared DirectFS child failed: %v\nchild output:\n%s", err, output)
	}
	if strings.Contains(string(output), "UNPREPARED_DIRECTFS_TEST_SKIPPED") {
		t.Skip("unprepared DirectFS child reported a setup skip")
	}
	if !strings.Contains(string(output), "UNPREPARED_DIRECTFS_TEST_PASSED") {
		t.Fatalf("unprepared DirectFS child did not reach its final assertion\nchild output:\n%s", output)
	}
}

func runUnpreparedDirectFSAccessModeTest(t *testing.T) {
	defer func() {
		if t.Skipped() && !t.Failed() {
			println("UNPREPARED_DIRECTFS_TEST_SKIPPED")
		}
	}()
	for _, deferred := range []bool{false, true} {
		t.Run(map[bool]string{false: "OpenAt", true: "OpenAtWithDeferredClose"}[deferred], func(t *testing.T) {
			root := t.TempDir()
			actualDir := filepath.Join(root, "actual")
			if err := os.Mkdir(actualDir, 0755); err != nil {
				t.Fatalf("Mkdir(actual) failed: %v", err)
			}
			charPath := filepath.Join(actualDir, "nvidiactl")
			if err := os.WriteFile(charPath, nil, 0600); err != nil {
				t.Fatalf("WriteFile(nvidiactl) failed: %v", err)
			}
			if err := unix.Mount("/dev/null", charPath, "", unix.MS_BIND, ""); err != nil {
				t.Fatalf("binding character device failed: %v", err)
			}
			t.Cleanup(func() {
				if err := unix.Unmount(charPath, unix.MNT_DETACH); err != nil {
					t.Errorf("unmounting character device failed: %v", err)
				}
			})
			if err := os.Symlink(actualDir, filepath.Join(root, "link")); err != nil {
				t.Fatalf("Symlink(link) failed: %v", err)
			}
			serverFD, stopGofer := startDevutilTestGofer(t, root, t.TempDir())
			ctx := context.Background()
			devClient, err := NewGoferClient(ctx, "unprepared-flags-test", serverFD)
			if err != nil {
				stopGofer()
				t.Fatalf("NewGoferClient() failed: %v", err)
			}
			defer func() {
				devClient.Close()
				stopGofer()
			}()
			if devClient.hostFD < 0 {
				t.Fatal("NewGoferClient() did not donate the ordinary root")
			}
			if devClient.direntFD >= 0 {
				t.Fatal("NewGoferClient() confused the private and ordinary roots")
			}
			if !devClient.HasVerifiedRenderRoot() {
				t.Fatal("NewGoferClient() did not connect to a verified private root")
			}
			before, err := countDevutilFDs(charPath)
			if err != nil {
				t.Fatalf("counting initial FDs failed: %v", err)
			}
			var fd int
			if deferred {
				fd, err = devClient.OpenAtWithDeferredClose(ctx, "link/nvidiactl", unix.O_RDWR|unix.O_NONBLOCK)
			} else {
				fd, err = devClient.OpenAt(ctx, "link/nvidiactl", unix.O_RDWR|unix.O_NONBLOCK)
			}
			if err != nil {
				t.Fatalf("fallback open failed: %v", err)
			}
			hostFlags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
			if err != nil {
				unix.Close(fd)
				t.Fatalf("F_GETFL failed: %v", err)
			}
			t.Logf("UNPREPARED deferred=%t host O_NONBLOCK=%#o", deferred, hostFlags&unix.O_NONBLOCK)
			if err := unix.Close(fd); err != nil {
				t.Fatalf("closing fallback FD failed: %v", err)
			}
			if deferred {
				if err := devClient.FlushCloses(ctx); err != nil {
					t.Fatalf("FlushCloses() failed: %v", err)
				}
			}
			after, err := countDevutilFDs(charPath)
			if err != nil {
				t.Fatalf("counting final FDs failed: %v", err)
			}
			if hostFlags&unix.O_NONBLOCK != 0 {
				t.Errorf("host O_NONBLOCK = %#o, want 0", hostFlags&unix.O_NONBLOCK)
			}
			if after != before {
				t.Errorf("open character FDs = %d after close, want %d", after, before)
			}
		})
	}
	if t.Failed() || t.Skipped() {
		return
	}
	println("UNPREPARED_DIRECTFS_TEST_PASSED")
}

// startDevutilTestGofer serves privateRoot while donating ordinaryRoot.
func startDevutilTestGofer(t *testing.T, ordinaryRoot, privateRoot string) (int, func()) {
	t.Helper()
	privateRootFD, err := unix.Open(privateRoot, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("Open(private root) failed: %v", err)
	}
	if fsgofer.ProcSelfFD() < 0 {
		if err := fsgofer.OpenProcSelfFD("/proc/self/fd"); err != nil {
			unix.Close(privateRootFD)
			t.Fatalf("OpenProcSelfFD() failed: %v", err)
		}
	}
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		unix.Close(privateRootFD)
		t.Fatalf("Socketpair() failed: %v", err)
	}
	socket, err := unet.NewSocket(fds[1])
	if err != nil {
		unix.Close(fds[0])
		unix.Close(fds[1])
		unix.Close(privateRootFD)
		t.Fatalf("NewSocket() failed: %v", err)
	}
	server := lisafs.NewServer()
	connImpl := fsgofer.NewConnectionImplWithRootFD(&fsgofer.Config{DonateMountPointFD: true}, privateRootFD)
	conn, err := server.CreateConnection(socket, ordinaryRoot, fsgofer.ConnectionOpts(false), connImpl)
	if err != nil {
		socket.Close()
		server.Destroy()
		unix.Close(fds[0])
		unix.Close(privateRootFD)
		t.Fatalf("CreateConnection() failed: %v", err)
	}
	server.StartConnection(conn)
	return fds[0], func() {
		_ = socket.Close()
		server.Wait()
		server.Destroy()
		_ = unix.Close(privateRootFD)
	}
}

// countDevutilFDs returns the number of this process's descriptors for path.
func countDevutilFDs(path string) (int, error) {
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return 0, err
	}
	count := 0
	for _, entry := range entries {
		target, err := os.Readlink(filepath.Join("/proc/self/fd", entry.Name()))
		if err == nil && target == path {
			count++
		}
	}
	return count, nil
}

// TestDirentNamesAtDotReturnsRoot checks dot aliases of the dev root.
func TestDirentNamesAtDotReturnsRoot(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "root-entry"), nil, 0600); err != nil {
		t.Fatalf("WriteFile(root-entry) failed: %v", err)
	}
	if err := os.Mkdir(filepath.Join(root, "dri"), 0755); err != nil {
		t.Fatalf("Mkdir(dri) failed: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "dri", "nested-entry"), nil, 0600); err != nil {
		t.Fatalf("WriteFile(nested-entry) failed: %v", err)
	}
	if fsgofer.ProcSelfFD() < 0 {
		if err := fsgofer.OpenProcSelfFD("/proc/self/fd"); err != nil {
			t.Fatalf("OpenProcSelfFD() failed: %v", err)
		}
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
	connImpl := fsgofer.NewConnectionImpl(&fsgofer.Config{CharDevicePolicy: config.CharDevPassthrough})
	conn, err := server.CreateConnection(socket, root, fsgofer.ConnectionOpts(false), connImpl)
	if err != nil {
		socket.Close()
		server.Destroy()
		unix.Close(fds[0])
		t.Fatalf("CreateConnection() failed: %v", err)
	}
	server.StartConnection(conn)
	ctx := context.Background()
	devClient, err := NewGoferClient(ctx, "dot-dirent-test", fds[0])
	if err != nil {
		server.Destroy()
		t.Fatalf("NewGoferClient() failed: %v", err)
	}
	defer func() {
		devClient.Close()
		server.Wait()
		server.Destroy()
	}()
	for _, tc := range []struct {
		relpath string
		want    []string
	}{
		{relpath: "dri", want: []string{"nested-entry"}},
		{relpath: ".", want: []string{"root-entry", "dri"}},
		{relpath: "./", want: []string{"root-entry", "dri"}},
	} {
		t.Run(fmt.Sprintf("path_%q", tc.relpath), func(t *testing.T) {
			defer func() {
				if recovered := recover(); recovered != nil {
					t.Fatalf("DirentNamesAt(%q) panicked: %v", tc.relpath, recovered)
				}
			}()
			names, err := devClient.DirentNamesAt(ctx, tc.relpath)
			if err != nil {
				t.Fatalf("DirentNamesAt(%q) failed: %v", tc.relpath, err)
			}
			for _, want := range tc.want {
				if !slices.Contains(names, want) {
					t.Errorf("DirentNamesAt(%q) = %v, want entry %q", tc.relpath, names, want)
				}
			}
		})
	}
}
