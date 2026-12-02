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
	"bytes"
	stdcontext "context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/lisafs"
	"gvisor.dev/gvisor/pkg/unet"
	fsgofer "gvisor.dev/gvisor/runsc/gofer/fs"
)

// TestDirectFSOpenMatchingIdentityAvoidsWalkAndClose checks that DirectFS
// validates a matching RPC identity without a live-walk descriptor or close.
func TestDirectFSOpenMatchingIdentityAvoidsWalkAndClose(t *testing.T) {
	for _, deferred := range []bool{false, true} {
		name := "OpenAt"
		if deferred {
			name = "OpenAtWithDeferredClose"
		}
		t.Run(name, func(t *testing.T) {
			devClient, walkCalls, walkStatCalls, closeCalls := newDirectFSTestClient(t, true)
			ctx := context.Background()
			var fd int
			var err error
			if deferred {
				fd, err = devClient.OpenAtWithDeferredClose(ctx, "nvidiactl", unix.O_RDWR)
			} else {
				fd, err = devClient.OpenAt(ctx, "nvidiactl", unix.O_RDWR)
			}
			if err != nil {
				t.Fatalf("open failed: %v", err)
			}
			if got := readDirectFSTestFD(t, fd); got != "ordinary" {
				t.Errorf("Read() = %q, want ordinary", got)
			}
			if deferred {
				if err := devClient.FlushCloses(ctx); err != nil {
					t.Fatalf("FlushCloses() failed: %v", err)
				}
			}
			gotWalkCalls := walkCalls.Load()
			gotWalkStatCalls := walkStatCalls.Load()
			gotCloseCalls := closeCalls.Load()
			t.Logf("DirectFS identity lookup Walk=%d WalkStat=%d Close=%d", gotWalkCalls, gotWalkStatCalls, gotCloseCalls)
			if gotWalkCalls != 0 || gotWalkStatCalls != 1 || gotCloseCalls != 0 {
				t.Fatalf("identity lookup Walk=%d WalkStat=%d Close=%d, want 0/1/0", gotWalkCalls, gotWalkStatCalls, gotCloseCalls)
			}
		})
	}
}

// TestDirectFSOpenMismatchUsesPrivateRoot checks that an identity mismatch
// retains the authoritative private gofer open.
func TestDirectFSOpenMismatchUsesPrivateRoot(t *testing.T) {
	devClient, walkCalls, walkStatCalls, _ := newDirectFSTestClient(t, false)
	fd, err := devClient.OpenAt(context.Background(), "nvidiactl", unix.O_RDWR)
	if err != nil {
		t.Fatalf("OpenAt() failed: %v", err)
	}
	if got := readDirectFSTestFD(t, fd); got != "private" {
		t.Errorf("Read() = %q, want private", got)
	}
	if got := walkStatCalls.Load(); got != 1 {
		t.Errorf("WalkStat calls = %d, want 1", got)
	}
	if got := walkCalls.Load(); got != 1 {
		t.Errorf("Walk calls = %d, want 1", got)
	}
}

// BenchmarkDirectFSOpenMatchingIdentity measures an ordinary proxy open with
// verified private RPC backing and a distinct ordinary DirectFS donation.
func BenchmarkDirectFSOpenMatchingIdentity(b *testing.B) {
	devClient, _, _, _ := newDirectFSTestClient(b, true)
	ctx := context.Background()
	if err := devClient.startChannels(ctx); err != nil {
		b.Fatalf("startChannels() failed: %v", err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		fd, err := devClient.OpenAt(ctx, "nvidiactl", unix.O_RDWR)
		if err != nil {
			b.Fatalf("OpenAt() failed: %v", err)
		}
		if err := unix.Close(fd); err != nil {
			b.Fatalf("Close() failed: %v", err)
		}
	}
}

// BenchmarkDirectFSOpenUnpreparedFallback measures a public open that needs the
// ordinary-root fallback because the private root has no matching path.
func BenchmarkDirectFSOpenUnpreparedFallback(b *testing.B) {
	ordinaryRoot := b.TempDir()
	if err := os.WriteFile(filepath.Join(ordinaryRoot, "nvidiactl"), []byte("ordinary"), 0600); err != nil {
		b.Fatalf("WriteFile(ordinary nvidiactl) failed: %v", err)
	}
	devClient, _, _, _ := newDirectFSTestClientWithRoots(b, ordinaryRoot, b.TempDir())
	ctx := context.Background()
	if err := devClient.startChannels(ctx); err != nil {
		b.Fatalf("startChannels() failed: %v", err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		fd, err := devClient.OpenAt(ctx, "nvidiactl", unix.O_RDWR)
		if err != nil {
			b.Fatalf("OpenAt() failed: %v", err)
		}
		if err := unix.Close(fd); err != nil {
			b.Fatalf("Close() failed: %v", err)
		}
	}
}

// newDirectFSTestClient serves a private root and donates a distinct ordinary
// root. Matching files are hard links while mismatching files are independent.
func newDirectFSTestClient(tb testing.TB, matching bool) (*GoferClient, *atomicbitops.Int32, *atomicbitops.Int32, *atomicbitops.Int32) {
	tb.Helper()
	ordinaryRoot := tb.TempDir()
	privateRoot := tb.TempDir()
	ordinaryPath := filepath.Join(ordinaryRoot, "nvidiactl")
	if err := os.WriteFile(ordinaryPath, []byte("ordinary"), 0600); err != nil {
		tb.Fatalf("WriteFile(ordinary nvidiactl) failed: %v", err)
	}
	privatePath := filepath.Join(privateRoot, "nvidiactl")
	if matching {
		if err := os.Link(ordinaryPath, privatePath); err != nil {
			tb.Fatalf("Link(private nvidiactl) failed: %v", err)
		}
	} else if err := os.WriteFile(privatePath, []byte("private"), 0600); err != nil {
		tb.Fatalf("WriteFile(private nvidiactl) failed: %v", err)
	}
	return newDirectFSTestClientWithRoots(tb, ordinaryRoot, privateRoot)
}

// newDirectFSTestClientWithRoots serves privateRoot and donates ordinaryRoot.
func newDirectFSTestClientWithRoots(tb testing.TB, ordinaryRoot, privateRoot string) (*GoferClient, *atomicbitops.Int32, *atomicbitops.Int32, *atomicbitops.Int32) {
	tb.Helper()
	privateRootFD, err := unix.Open(privateRoot, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		tb.Fatalf("Open(private root) failed: %v", err)
	}
	if fsgofer.ProcSelfFD() < 0 {
		if err := fsgofer.OpenProcSelfFD("/proc/self/fd"); err != nil {
			unix.Close(privateRootFD)
			tb.Fatalf("OpenProcSelfFD() failed: %v", err)
		}
	}
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		unix.Close(privateRootFD)
		tb.Fatalf("Socketpair() failed: %v", err)
	}
	socket, err := unet.NewSocket(fds[1])
	if err != nil {
		unix.Close(fds[0])
		unix.Close(fds[1])
		unix.Close(privateRootFD)
		tb.Fatalf("NewSocket() failed: %v", err)
	}
	server := lisafs.NewServer()
	var walkCalls, walkStatCalls, closeCalls atomicbitops.Int32
	handlers := make([]lisafs.RPCHandler, int(lisafs.ConnectWithGroups)+1)
	handlers[lisafs.Error] = lisafs.ErrorHandler
	handlers[lisafs.Mount] = lisafs.MountHandler
	handlers[lisafs.Channel] = lisafs.ChannelHandler
	handlers[lisafs.Close] = func(c *lisafs.Connection, comm lisafs.Communicator, payloadLen uint32) (uint32, error) {
		closeCalls.Add(1)
		return lisafs.CloseHandler(c, comm, payloadLen)
	}
	handlers[lisafs.Walk] = func(c *lisafs.Connection, comm lisafs.Communicator, payloadLen uint32) (uint32, error) {
		walkCalls.Add(1)
		return lisafs.WalkHandler(c, comm, payloadLen)
	}
	handlers[lisafs.WalkStat] = func(c *lisafs.Connection, comm lisafs.Communicator, payloadLen uint32) (uint32, error) {
		walkStatCalls.Add(1)
		return lisafs.WalkStatHandler(c, comm, payloadLen)
	}
	handlers[lisafs.OpenAt] = lisafs.OpenAtHandler
	server.SetHandlers(handlers)
	connImpl := fsgofer.NewConnectionImplWithRootFD(&fsgofer.Config{DonateMountPointFD: true}, privateRootFD)
	conn, err := server.CreateConnection(socket, ordinaryRoot, fsgofer.ConnectionOpts(false), connImpl)
	if err != nil {
		socket.Close()
		server.Destroy()
		unix.Close(fds[0])
		unix.Close(privateRootFD)
		tb.Fatalf("CreateConnection() failed: %v", err)
	}
	server.StartConnection(conn)
	ctx := context.Background()
	devClient, err := NewGoferClient(ctx, "directfs-identity-test", fds[0])
	if err != nil {
		server.Destroy()
		unix.Close(privateRootFD)
		tb.Fatalf("NewGoferClient() failed: %v", err)
	}
	tb.Cleanup(func() {
		devClient.Close()
		server.Wait()
		server.Destroy()
		if err := unix.Close(privateRootFD); err != nil {
			tb.Errorf("Close(private root) failed: %v", err)
		}
	})
	if devClient.hostFD < 0 {
		tb.Fatal("NewGoferClient() did not donate the ordinary root")
	}
	if devClient.direntFD >= 0 {
		tb.Fatal("NewGoferClient() confused the private and ordinary roots")
	}
	return devClient, &walkCalls, &walkStatCalls, &closeCalls
}

// readDirectFSTestFD returns the contents of fd and closes it.
func readDirectFSTestFD(tb testing.TB, fd int) string {
	tb.Helper()
	data := make([]byte, len("ordinary"))
	n, err := unix.Read(fd, data)
	if err != nil {
		unix.Close(fd)
		tb.Fatalf("Read() failed: %v", err)
	}
	if err := unix.Close(fd); err != nil {
		tb.Fatalf("Close() failed: %v", err)
	}
	return string(data[:n])
}

// directFSOpenMethodName returns the public method under test.
func directFSOpenMethodName(deferred bool) string {
	if deferred {
		return "OpenAtWithDeferredClose"
	}
	return "OpenAt"
}

// openDirectFSForTest calls the selected public open method.
func openDirectFSForTest(ctx context.Context, devClient *GoferClient, deferred bool, relpath string, flags uint32) (int, error) {
	if deferred {
		return devClient.OpenAtWithDeferredClose(ctx, relpath, flags)
	}
	return devClient.OpenAt(ctx, relpath, flags)
}

// flushDirectFSForTest flushes closes for the deferred public method.
func flushDirectFSForTest(ctx context.Context, devClient *GoferClient, deferred bool) error {
	if !deferred {
		return nil
	}
	return devClient.FlushCloses(ctx)
}

// TestDirectFSOpenUnpreparedRegularFile checks that the fallback still opens an
// ordinary non-character file through both public methods.
func TestDirectFSOpenUnpreparedRegularFile(t *testing.T) {
	for _, deferred := range []bool{false, true} {
		t.Run(directFSOpenMethodName(deferred), func(t *testing.T) {
			ordinaryRoot := t.TempDir()
			if err := os.WriteFile(filepath.Join(ordinaryRoot, "nvidiactl"), []byte("ordinary"), 0600); err != nil {
				t.Fatalf("WriteFile(ordinary nvidiactl) failed: %v", err)
			}
			devClient, _, _, _ := newDirectFSTestClientWithRoots(t, ordinaryRoot, t.TempDir())
			ctx := context.Background()
			fd, err := openDirectFSForTest(ctx, devClient, deferred, "nvidiactl", unix.O_RDONLY)
			if err != nil {
				t.Fatalf("open failed: %v", err)
			}
			if got := readDirectFSTestFD(t, fd); got != "ordinary" {
				t.Errorf("Read() = %q, want ordinary", got)
			}
			if err := flushDirectFSForTest(ctx, devClient, deferred); err != nil {
				t.Fatalf("FlushCloses() failed: %v", err)
			}
		})
	}
}

// TestDirectFSRenderNodePathNormalization checks that equivalent render path
// spellings cannot bypass the private RPC requirement through either method.
func TestDirectFSRenderNodePathNormalization(t *testing.T) {
	ordinaryRoot := t.TempDir()
	if err := os.Mkdir(filepath.Join(ordinaryRoot, "dri"), 0755); err != nil {
		t.Fatalf("Mkdir(dri) failed: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ordinaryRoot, "dri/renderD128"), nil, 0600); err != nil {
		t.Fatalf("WriteFile(renderD128) failed: %v", err)
	}
	devClient, _, _, _ := newDirectFSTestClientWithRoots(t, ordinaryRoot, t.TempDir())
	ctx := context.Background()
	for _, deferred := range []bool{false, true} {
		for _, relpath := range []string{"dri/renderD128", "dri//renderD128", "dri/./renderD128"} {
			t.Run(directFSOpenMethodName(deferred)+"/"+relpath, func(t *testing.T) {
				fd, err := openDirectFSForTest(ctx, devClient, deferred, relpath, unix.O_RDONLY)
				if err == nil {
					defer unix.Close(fd)
				}
				if !linuxerr.Equals(linuxerr.ENOENT, err) {
					t.Errorf("open(%q) returned fd %d and error %v, want ENOENT from the empty private root", relpath, fd, err)
				}
				if err := flushDirectFSForTest(ctx, devClient, deferred); err != nil {
					t.Errorf("FlushCloses() failed: %v", err)
				}
			})
		}
	}
	var stdinStat unix.Stat_t
	if err := unix.Fstat(0, &stdinStat); err != nil {
		t.Fatalf("an expected open error closed descriptor 0: %v", err)
	}
}

const (
	directFSHelperTimeout       = 15 * time.Second
	directFSHelperWaitDelay     = 2 * time.Second
	directFSParentSwapHelperEnv = "DIRECTFS_PARENT_SWAP_HELPER"
	directFSParentSwapRootEnv   = "DIRECTFS_PARENT_SWAP_ROOT"
	directFSBlockHelperEnv      = "DIRECTFS_BLOCK_HELPER"
)

// newDirectFSHelperCommand returns a command whose process group is killed when
// its context expires and whose wait is bounded after cancellation.
func newDirectFSHelperCommand(name string, args ...string) (*exec.Cmd, stdcontext.Context, stdcontext.CancelFunc) {
	ctx, cancel := stdcontext.WithTimeout(stdcontext.Background(), directFSHelperTimeout)
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		return unix.Kill(-cmd.Process.Pid, unix.SIGKILL)
	}
	cmd.WaitDelay = directFSHelperWaitDelay
	return cmd, ctx, cancel
}

// finishDirectFSHelperCommand verifies that the command's process group is gone
// and returns a useful deadline error after the command has been reaped.
func finishDirectFSHelperCommand(t *testing.T, cmd *exec.Cmd, ctx stdcontext.Context, waitErr error) error {
	t.Helper()
	if cmd.Process != nil {
		reapDeadline := time.Now().Add(directFSHelperWaitDelay)
		for {
			err := unix.Kill(-cmd.Process.Pid, 0)
			if errors.Is(err, unix.ESRCH) {
				break
			}
			if time.Now().After(reapDeadline) {
				t.Errorf("DirectFS helper process group %d remains after wait: %v", cmd.Process.Pid, err)
				break
			}
			time.Sleep(time.Millisecond)
		}
		if err := unix.Kill(cmd.Process.Pid, 0); !errors.Is(err, unix.ESRCH) {
			t.Errorf("DirectFS helper process %d remains after wait: %v", cmd.Process.Pid, err)
		}
	}
	if errors.Is(ctx.Err(), stdcontext.DeadlineExceeded) {
		t.Log("DIRECTFS_HELPER_REAPED")
		return fmt.Errorf("DirectFS helper exceeded %s: %w (wait error: %v)", directFSHelperTimeout, stdcontext.DeadlineExceeded, waitErr)
	}
	return waitErr
}

// TestDirectFSRejectsParentSwapBetweenCheckAndOpen forces a parent symlink swap
// between the fallback path check and its public open.
func TestDirectFSRejectsParentSwapBetweenCheckAndOpen(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("mount and ptrace test requires root")
	}
	for _, deferred := range []bool{false, true} {
		t.Run(directFSOpenMethodName(deferred), func(t *testing.T) {
			output, err := runDirectFSParentSwapChild(t, t.TempDir(), deferred)
			if err != nil {
				t.Fatalf("traced public open failed: %v\n%s", err, output)
			}
			t.Logf("traced public open output:\n%s", output)
			method := directFSOpenMethodName(deferred)
			if !strings.Contains(output, "VALID_MOUNTED_OPEN method="+method) {
				t.Errorf("valid mounted control did not open through %s", method)
			}
			if !strings.Contains(output, "RACE_RESULT method="+method+" err=ENOENT") {
				t.Errorf("raced public open did not return ENOENT through %s", method)
			}
			if !strings.Contains(output, "fd_leaked=false") {
				t.Errorf("raced public open leaked an FD through %s", method)
			}
			if !strings.Contains(output, "flush_err=<nil>") {
				t.Errorf("deferred close flush failed through %s", method)
			}
		})
	}
}

// TestDirectFSParentSwapHelperProcess runs the public open in a traced child.
func TestDirectFSParentSwapHelperProcess(t *testing.T) {
	if os.Getenv(directFSParentSwapHelperEnv) == "" {
		t.Skip("helper process only")
	}
	if os.Getenv(directFSBlockHelperEnv) == "1" {
		fmt.Println("PRIVILEGED_HELPER_BLOCKED")
		os.Stdout.Sync()
		for {
			time.Sleep(time.Hour)
		}
	}
	deferred := os.Getenv(directFSParentSwapHelperEnv) == "OpenAtWithDeferredClose"
	if err := runDirectFSParentSwapHelper(t, os.Getenv(directFSParentSwapRootEnv), deferred); err != nil {
		t.Fatalf("DIRECTFS_HELPER_ERROR %v", err)
	}
}

// runDirectFSParentSwapChild runs the public open with a deterministic openat
// hook that swaps the parent after the path check.
func runDirectFSParentSwapChild(t *testing.T, root string, deferred bool) (string, error) {
	t.Helper()
	method := directFSOpenMethodName(deferred)
	cmd, ctx, cancel := newDirectFSHelperCommand("unshare", "-m", os.Args[0], "-test.run=^TestDirectFSParentSwapHelperProcess$", "-test.v")
	defer cancel()
	cmd.Env = append(os.Environ(), directFSParentSwapHelperEnv+"="+method, directFSParentSwapRootEnv+"="+root)
	var output bytes.Buffer
	cmd.Stdout = &output
	cmd.Stderr = &output
	if err := finishDirectFSHelperCommand(t, cmd, ctx, cmd.Run()); err != nil {
		return output.String(), err
	}
	return "DETERMINISTIC_SWAP method=" + method + "\n" + output.String(), nil
}

// TestDirectFSHelperDeadline checks that the traced child is killed and reaped
// when it stops making progress.
func TestDirectFSHelperDeadline(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("DirectFS helper deadline test requires root")
	}
	t.Setenv(directFSBlockHelperEnv, "1")
	output, err := runDirectFSParentSwapChild(t, t.TempDir(), false)
	if !errors.Is(err, stdcontext.DeadlineExceeded) {
		t.Fatalf("DirectFS helper error = %v, want context deadline exceeded\n%s", err, output)
	}
	if !strings.Contains(err.Error(), "context deadline exceeded") {
		t.Errorf("DirectFS helper deadline error = %q, want an explicit deadline", err)
	}
	if !strings.Contains(output, "PRIVILEGED_HELPER_BLOCKED") {
		t.Errorf("DirectFS helper did not reach its injected block:\n%s", output)
	}
}

// runDirectFSParentSwapHelper verifies a mounted control before the traced open
// and reports the opened object and deferred-close cleanup.
func runDirectFSParentSwapHelper(t *testing.T, root string, deferred bool) error {
	t.Helper()
	_, link, err := prepareDirectFSRaceFixture(t, root)
	if err != nil {
		return err
	}
	devClient, _, _, _ := newDirectFSTestClientWithRoots(t, root, t.TempDir())
	ctx := context.Background()
	method := directFSOpenMethodName(deferred)
	validFD, err := openDirectFSForTest(ctx, devClient, deferred, "link/nvidiactl", unix.O_RDONLY)
	if err != nil {
		return fmt.Errorf("opening valid mounted control: %w", err)
	}
	var valid unix.Statx_t
	if err := unix.Statx(validFD, "", unix.AT_EMPTY_PATH, unix.STATX_BASIC_STATS|unix.STATX_MNT_ID, &valid); err != nil {
		unix.Close(validFD)
		return fmt.Errorf("statting valid mounted control: %w", err)
	}
	if valid.Mode&unix.S_IFMT != unix.S_IFCHR || valid.Rdev_major != 1 || valid.Rdev_minor != 3 || valid.Attributes&unix.STATX_ATTR_MOUNT_ROOT == 0 {
		unix.Close(validFD)
		return fmt.Errorf("valid mounted control has mode %#o rdev %d:%d attributes %#x", valid.Mode, valid.Rdev_major, valid.Rdev_minor, valid.Attributes)
	}
	if err := unix.Close(validFD); err != nil {
		return fmt.Errorf("closing valid mounted control: %w", err)
	}
	if err := flushDirectFSForTest(ctx, devClient, deferred); err != nil {
		return fmt.Errorf("flushing valid control close: %w", err)
	}
	fmt.Printf("VALID_MOUNTED_OPEN method=%s rdev=%d:%d attributes=%#x\n", method, valid.Rdev_major, valid.Rdev_minor, valid.Attributes)
	before, err := countDirectFSFDs()
	if err != nil {
		return err
	}
	oldOpenat := unpreparedDirectFSOpenat
	unpreparedDirectFSOpenat = func(hostFD int, relpath string, flags int, mode uint32) (int, error) {
		next := filepath.Join(root, "next")
		if err := os.Symlink("image", next); err != nil {
			return -1, fmt.Errorf("creating image symlink: %w", err)
		}
		if err := os.Rename(next, link); err != nil {
			return -1, fmt.Errorf("swapping parent symlink: %w", err)
		}
		return oldOpenat(hostFD, relpath, flags, mode)
	}
	fd, openErr := openDirectFSForTest(ctx, devClient, deferred, "link/nvidiactl", unix.O_RDONLY)
	unpreparedDirectFSOpenat = oldOpenat
	var opened unix.Statx_t
	if openErr == nil {
		if err := unix.Statx(fd, "", unix.AT_EMPTY_PATH, unix.STATX_BASIC_STATS|unix.STATX_MNT_ID, &opened); err != nil {
			unix.Close(fd)
			return fmt.Errorf("statting raced open result: %w", err)
		}
		if err := unix.Close(fd); err != nil {
			return fmt.Errorf("closing raced open result: %w", err)
		}
	}
	flushErr := flushDirectFSForTest(ctx, devClient, deferred)
	after, err := countDirectFSFDs()
	if err != nil {
		return err
	}
	errName := "nil"
	if linuxerr.Equals(linuxerr.ENOENT, openErr) {
		errName = "ENOENT"
	} else if openErr != nil {
		errName = openErr.Error()
	}
	fmt.Printf("RACE_RESULT method=%s err=%s opened_mode=%#o rdev=%d:%d attributes=%#x fd_before=%d fd_after=%d fd_leaked=%t flush_err=%v\n",
		method, errName, opened.Mode, opened.Rdev_major, opened.Rdev_minor, opened.Attributes, before, after, before != after, flushErr)
	return nil
}

// countDirectFSFDs returns the process's current descriptor count.
func countDirectFSFDs() (int, error) {
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return 0, fmt.Errorf("reading process descriptors: %w", err)
	}
	return len(entries), nil
}

// prepareDirectFSRaceFixture creates a mounted character device and a distinct
// unmounted image character device beneath a replaceable parent symlink.
func prepareDirectFSRaceFixture(t *testing.T, root string) (int, string, error) {
	t.Helper()
	if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
		return -1, "", fmt.Errorf("making mount namespace private: %w", err)
	}
	for _, name := range []string{"mounted", "image"} {
		if err := os.Mkdir(filepath.Join(root, name), 0755); err != nil {
			return -1, "", fmt.Errorf("creating %s directory: %w", name, err)
		}
	}
	mountedPath := filepath.Join(root, "mounted", "nvidiactl")
	if err := os.WriteFile(mountedPath, nil, 0600); err != nil {
		return -1, "", fmt.Errorf("creating mounted control: %w", err)
	}
	if err := unix.Mount("/dev/null", mountedPath, "", unix.MS_BIND, ""); err != nil {
		return -1, "", fmt.Errorf("binding mounted control: %w", err)
	}
	t.Cleanup(func() {
		if err := unix.Unmount(mountedPath, unix.MNT_DETACH); err != nil {
			t.Errorf("unmounting mounted control failed: %v", err)
		}
	})
	imagePath := filepath.Join(root, "image", "nvidiactl")
	if err := unix.Mknod(imagePath, unix.S_IFCHR|0600, int(unix.Mkdev(1, 5))); err != nil {
		return -1, "", fmt.Errorf("creating image character device: %w", err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink("mounted", link); err != nil {
		return -1, "", fmt.Errorf("creating parent symlink: %w", err)
	}
	hostFD, err := unix.Open(root, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, "", fmt.Errorf("opening race root: %w", err)
	}
	t.Cleanup(func() { _ = unix.Close(hostFD) })
	return hostFD, link, nil
}
