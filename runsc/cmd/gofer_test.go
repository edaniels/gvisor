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

package cmd

import (
	stdctx "context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/devutil"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/lisafs"
	"gvisor.dev/gvisor/pkg/unet"
	"gvisor.dev/gvisor/runsc/cmd/sandboxsetup"
	"gvisor.dev/gvisor/runsc/config"
	fsgofer "gvisor.dev/gvisor/runsc/gofer/fs"
	"gvisor.dev/gvisor/runsc/gofer/fs/extension"
	"gvisor.dev/gvisor/runsc/gofer/fs/filter"
	"gvisor.dev/gvisor/runsc/specutils"
)

func tmpDir() string {
	if dir, ok := os.LookupEnv("TEST_TMPDIR"); ok {
		return dir
	}
	return "/tmp"
}

type dir struct {
	rel  string
	link string
}

func construct(root string, dirs []dir) error {
	for _, d := range dirs {
		p := path.Join(root, d.rel)
		if d.link == "" {
			if err := os.MkdirAll(p, 0755); err != nil {
				return fmt.Errorf("error creating dir: %v", err)
			}
		} else {
			if err := os.MkdirAll(path.Dir(p), 0755); err != nil {
				return fmt.Errorf("error creating dir: %v", err)
			}
			if err := os.Symlink(d.link, p); err != nil {
				return fmt.Errorf("error creating symlink: %v", err)
			}
		}
	}
	return nil
}

func TestResolveSymlinks(t *testing.T) {
	root, err := os.MkdirTemp(tmpDir(), "root")
	if err != nil {
		t.Fatal("os.MkdirTemp() failed:", err)
	}
	dirs := []dir{
		{"dir1/dir11/dir111/dir1111", ""}, // Just a boring dir
		{"dir1/lnk12", "dir11"},           // Link to sibling
		{"dir1/lnk13", "./dir11"},         // Link to sibling through self
		{"dir1/lnk14", "../dir1/dir11"},   // Link to sibling through parent
		{"dir1/dir15/lnk151", ".."},       // Link to parent
		{"dir1/lnk16", "dir11/dir111"},    // Link to child
		{"dir1/lnk17", "."},               // Link to self
		{"dir1/lnk18", "lnk13"},           // Link to link
		{"lnk2", "dir1/lnk13"},            // Link to link to link
		{"dir3/dir21/lnk211", "../.."},    // Link to root relative
		{"dir3/lnk22", "/"},               // Link to root absolute
		{"dir3/lnk23", "/dir1"},           // Link to dir absolute
		{"dir3/lnk24", "/dir1/lnk12"},     // Link to link absolute
		{"lnk5", "../../.."},              // Link outside root
	}
	if err := construct(root, dirs); err != nil {
		t.Fatal("construct failed:", err)
	}

	tests := []struct {
		name        string
		rel         string
		want        string
		compareHost bool
	}{
		{name: "root", rel: "/", want: "/", compareHost: true},
		{name: "basic dir", rel: "/dir1/dir11/dir111", want: "/dir1/dir11/dir111", compareHost: true},
		{name: "dot 1", rel: "/dir1/dir11/./dir111", want: "/dir1/dir11/dir111", compareHost: true},
		{name: "dot 2", rel: "/dir1/././dir11/./././././dir111/.", want: "/dir1/dir11/dir111", compareHost: true},
		{name: "dotdot 1", rel: "/dir1/dir11/../dir15", want: "/dir1/dir15", compareHost: true},
		{name: "dotdot 2", rel: "/dir1/dir11/dir1111/../..", want: "/dir1", compareHost: true},

		{name: "link sibling", rel: "/dir1/lnk12", want: "/dir1/dir11", compareHost: true},
		{name: "link sibling + dir", rel: "/dir1/lnk12/dir111", want: "/dir1/dir11/dir111", compareHost: true},
		{name: "link sibling through self", rel: "/dir1/lnk13", want: "/dir1/dir11", compareHost: true},
		{name: "link sibling through parent", rel: "/dir1/lnk14", want: "/dir1/dir11", compareHost: true},

		{name: "link parent", rel: "/dir1/dir15/lnk151", want: "/dir1", compareHost: true},
		{name: "link parent + dir", rel: "/dir1/dir15/lnk151/dir11", want: "/dir1/dir11", compareHost: true},
		{name: "link child", rel: "/dir1/lnk16", want: "/dir1/dir11/dir111", compareHost: true},
		{name: "link child + dir", rel: "/dir1/lnk16/dir1111", want: "/dir1/dir11/dir111/dir1111", compareHost: true},
		{name: "link self", rel: "/dir1/lnk17", want: "/dir1", compareHost: true},
		{name: "link self + dir", rel: "/dir1/lnk17/dir11", want: "/dir1/dir11", compareHost: true},

		{name: "link^2", rel: "/dir1/lnk18", want: "/dir1/dir11", compareHost: true},
		{name: "link^2 + dir", rel: "/dir1/lnk18/dir111", want: "/dir1/dir11/dir111", compareHost: true},
		{name: "link^3", rel: "/lnk2", want: "/dir1/dir11", compareHost: true},
		{name: "link^3 + dir", rel: "/lnk2/dir111", want: "/dir1/dir11/dir111", compareHost: true},

		{name: "link abs", rel: "/dir3/lnk23", want: "/dir1"},
		{name: "link abs + dir", rel: "/dir3/lnk23/dir11", want: "/dir1/dir11"},
		{name: "link^2 abs", rel: "/dir3/lnk24", want: "/dir1/dir11"},
		{name: "link^2 abs + dir", rel: "/dir3/lnk24/dir111", want: "/dir1/dir11/dir111"},

		{name: "root link rel", rel: "/dir3/dir21/lnk211", want: "/", compareHost: true},
		{name: "root link abs", rel: "/dir3/lnk22", want: "/"},
		{name: "root contain link", rel: "/lnk5/dir1", want: "/dir1"},
		{name: "root contain dotdot", rel: "/dir1/dir11/../../../../../../../..", want: "/"},

		{name: "crazy", rel: "/dir3/dir21/lnk211/dir3/lnk22/dir1/dir11/../../lnk5/dir3/../dir3/lnk24/dir111/dir1111/..", want: "/dir1/dir11/dir111"},
	}
	for _, tst := range tests {
		t.Run(tst.name, func(t *testing.T) {
			got, err := sandboxsetup.ResolveSymlinks(root, tst.rel)
			if err != nil {
				t.Errorf("ResolveSymlinks(root, %q) failed: %v", tst.rel, err)
			}
			want := path.Join(root, tst.want)
			if got != want {
				t.Errorf("ResolveSymlinks(root, %q) got: %q, want: %q", tst.rel, got, want)
			}
			if tst.compareHost {
				// Check that host got to the same end result.
				host, err := filepath.EvalSymlinks(path.Join(root, tst.rel))
				if err != nil {
					t.Errorf("path.EvalSymlinks(root, %q) failed: %v", tst.rel, err)
				}
				if host != got {
					t.Errorf("ResolveSymlinks(root, %q) got: %q, want: %q", tst.rel, host, got)
				}
			}
		})
	}
}

func TestResolveSymlinksLoop(t *testing.T) {
	root, err := os.MkdirTemp(tmpDir(), "root")
	if err != nil {
		t.Fatal("os.MkdirTemp() failed:", err)
	}
	dirs := []dir{
		{"loop1", "loop2"},
		{"loop2", "loop1"},
	}
	if err := construct(root, dirs); err != nil {
		t.Fatal("construct failed:", err)
	}
	if _, err := sandboxsetup.ResolveSymlinks(root, "loop1"); err == nil {
		t.Errorf("ResolveSymlinks() should have failed")
	}
}

func TestHostFSAccess(t *testing.T) {
	for _, tc := range []struct {
		name          string
		cfgs          []connectionConfig
		hasExtensions bool
		want          filter.HostFSAccess
	}{
		{
			name: "no connection",
			want: filter.HostFSNone,
		},
		{
			name:          "no connection with extensions",
			hasExtensions: true,
			want:          filter.HostFSNone,
		},
		{
			name: "read-only connections",
			cfgs: []connectionConfig{
				{mountPath: "/dir", readonly: true},
				{mountPath: "/file", readonly: true, nonDir: true},
			},
			want: filter.HostFSReadOnly,
		},
		{
			name:          "read-only connections with extensions",
			cfgs:          []connectionConfig{{mountPath: "/dir", readonly: true}},
			hasExtensions: true,
			want:          filter.HostFSReadWrite,
		},
		{
			name: "single writable non-dir",
			cfgs: []connectionConfig{{mountPath: "/file", nonDir: true}},
			want: filter.HostFSReadWriteExistingFiles,
		},
		{
			name: "read-only directory then writable non-dir",
			cfgs: []connectionConfig{
				{mountPath: "/dir", readonly: true},
				{mountPath: "/file", nonDir: true},
			},
			want: filter.HostFSReadWriteExistingFiles,
		},
		{
			name: "writable non-dir then read-only directory",
			cfgs: []connectionConfig{
				{mountPath: "/file", nonDir: true},
				{mountPath: "/dir", readonly: true},
			},
			want: filter.HostFSReadWriteExistingFiles,
		},
		{
			name:          "writable non-dir with extensions",
			cfgs:          []connectionConfig{{mountPath: "/file", nonDir: true}},
			hasExtensions: true,
			want:          filter.HostFSReadWrite,
		},
		{
			name: "dev gofer",
			cfgs: []connectionConfig{{mountPath: "/dev", nonDir: true, devGofer: true}},
			want: filter.HostFSReadWrite,
		},
		{
			name: "non-dev-gofer mount at /dev",
			cfgs: []connectionConfig{{mountPath: "/dev", nonDir: true}},
			want: filter.HostFSReadWriteExistingFiles,
		},
		{
			name: "writable directory",
			cfgs: []connectionConfig{
				{mountPath: "/file", nonDir: true},
				{mountPath: "/dir"},
			},
			want: filter.HostFSReadWrite,
		},
		{
			name: "writable directory before non-dir",
			cfgs: []connectionConfig{
				{mountPath: "/dir"},
				{mountPath: "/file", nonDir: true},
			},
			want: filter.HostFSReadWrite,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := hostFSAccess(tc.cfgs, tc.hasExtensions); got != tc.want {
				t.Errorf("hostFSAccess() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestGoferFilterAccess(t *testing.T) {
	for _, tc := range []struct {
		name           string
		directFS       bool
		allowUDSCreate bool
		hasExtensions  bool
		cfgs           []connectionConfig
		wantHostFS     filter.HostFSAccess
		wantUDSCreate  bool
	}{
		{
			name:           "lisafs readonly narrows UDSCreate",
			allowUDSCreate: true,
			cfgs:           []connectionConfig{{mountPath: "/dir", readonly: true}},
			wantHostFS:     filter.HostFSReadOnly,
			wantUDSCreate:  false,
		},
		{
			name:           "lisafs writable file narrows UDSCreate",
			allowUDSCreate: true,
			cfgs:           []connectionConfig{{mountPath: "/file", nonDir: true}},
			wantHostFS:     filter.HostFSReadWriteExistingFiles,
			wantUDSCreate:  false,
		},
		{
			name:           "lisafs writable dir keeps UDSCreate",
			allowUDSCreate: true,
			cfgs:           []connectionConfig{{mountPath: "/dir"}},
			wantHostFS:     filter.HostFSReadWrite,
			wantUDSCreate:  true,
		},
		{
			name:           "lisafs writable dir without UDSCreate",
			allowUDSCreate: false,
			cfgs:           []connectionConfig{{mountPath: "/dir"}},
			wantHostFS:     filter.HostFSReadWrite,
			wantUDSCreate:  false,
		},
		{
			name:           "directfs no suppression writable dir without UDSCreate",
			directFS:       true,
			allowUDSCreate: false,
			cfgs:           []connectionConfig{{mountPath: "/dir"}},
			wantHostFS:     filter.HostFSNone,
			wantUDSCreate:  false,
		},
		{
			name:           "directfs private dev gofer is read-only",
			directFS:       true,
			allowUDSCreate: false,
			cfgs:           []connectionConfig{{mountPath: "/dev", devGofer: true, suppressDirectFS: true}},
			wantHostFS:     filter.HostFSReadOnly,
			wantUDSCreate:  false,
		},
		{
			name:           "directfs no suppression writable dir keeps UDSCreate",
			directFS:       true,
			allowUDSCreate: true,
			cfgs:           []connectionConfig{{mountPath: "/dir"}},
			wantHostFS:     filter.HostFSNone,
			wantUDSCreate:  true,
		},
		{
			name:           "directfs no suppression readonly narrows UDSCreate",
			directFS:       true,
			allowUDSCreate: true,
			cfgs:           []connectionConfig{{mountPath: "/dir", readonly: true}},
			wantHostFS:     filter.HostFSNone,
			wantUDSCreate:  false,
		},
		{
			name:           "directfs no suppression writable file narrows UDSCreate",
			directFS:       true,
			allowUDSCreate: true,
			cfgs:           []connectionConfig{{mountPath: "/file", nonDir: true}},
			wantHostFS:     filter.HostFSNone,
			wantUDSCreate:  false,
		},
		{
			name:           "directfs partial suppression ro mount with unsuppressed writable dir",
			directFS:       true,
			allowUDSCreate: true,
			cfgs: []connectionConfig{
				{mountPath: "/dir"},
				{mountPath: "/ro", readonly: true, suppressDirectFS: true},
			},
			wantHostFS:    filter.HostFSReadOnly,
			wantUDSCreate: true,
		},
		{
			name:           "directfs partial suppression writable file with unsuppressed writable dir",
			directFS:       true,
			allowUDSCreate: true,
			cfgs: []connectionConfig{
				{mountPath: "/dir"},
				{mountPath: "/file", nonDir: true, suppressDirectFS: true},
			},
			wantHostFS:    filter.HostFSReadWriteExistingFiles,
			wantUDSCreate: true,
		},
		{
			name:           "directfs partial suppression writable file with unsuppressed ro dir",
			directFS:       true,
			allowUDSCreate: true,
			cfgs: []connectionConfig{
				{mountPath: "/ro", readonly: true},
				{mountPath: "/file", nonDir: true, suppressDirectFS: true},
			},
			wantHostFS:    filter.HostFSReadWriteExistingFiles,
			wantUDSCreate: false,
		},
		{
			name:           "directfs partial suppression with extensions",
			directFS:       true,
			allowUDSCreate: true,
			hasExtensions:  true,
			cfgs: []connectionConfig{
				{mountPath: "/ro1", readonly: true},
				{mountPath: "/ro2", readonly: true, suppressDirectFS: true},
			},
			wantHostFS:    filter.HostFSReadWrite,
			wantUDSCreate: true,
		},
		{
			name:           "no connections narrows UDSCreate",
			allowUDSCreate: true,
			hasExtensions:  true,
			wantHostFS:     filter.HostFSNone,
			wantUDSCreate:  false,
		},
		{
			name:           "directfs suppressed writable dir",
			directFS:       true,
			allowUDSCreate: true,
			cfgs:           []connectionConfig{{mountPath: "/dir", suppressDirectFS: true}},
			wantHostFS:     filter.HostFSReadWrite,
			wantUDSCreate:  true,
		},
		{
			name:           "directfs no suppression with extensions",
			directFS:       true,
			allowUDSCreate: true,
			hasExtensions:  true,
			cfgs:           []connectionConfig{{mountPath: "/ro", readonly: true}},
			wantHostFS:     filter.HostFSNone,
			wantUDSCreate:  true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gotHostFS, gotUDSCreate := goferFilterAccess(tc.directFS, tc.allowUDSCreate, tc.hasExtensions, tc.cfgs)
			if gotHostFS != tc.wantHostFS || gotUDSCreate != tc.wantUDSCreate {
				t.Errorf("goferFilterAccess() = (%v, %t), want (%v, %t)", gotHostFS, gotUDSCreate, tc.wantHostFS, tc.wantUDSCreate)
			}
		})
	}
}

func TestRejectDirOrSymlinkRoot(t *testing.T) {
	for _, tc := range []struct {
		name              string
		cfg               connectionConfig
		directFS          bool
		hostFS            filter.HostFSAccess
		udsCreateNarrowed bool
		want              bool
	}{
		{
			name:              "readonly connection never rejects",
			cfg:               connectionConfig{readonly: true},
			hostFS:            filter.HostFSReadOnly,
			udsCreateNarrowed: true,
			want:              false,
		},
		{
			name:              "devGofer never rejects",
			cfg:               connectionConfig{devGofer: true},
			hostFS:            filter.HostFSReadWriteExistingFiles,
			udsCreateNarrowed: true,
			want:              false,
		},
		{
			name:   "lisafs narrowed hostFS rejects",
			cfg:    connectionConfig{},
			hostFS: filter.HostFSReadWriteExistingFiles,
			want:   true,
		},
		{
			name:   "lisafs full hostFS does not reject",
			cfg:    connectionConfig{},
			hostFS: filter.HostFSReadWrite,
			want:   false,
		},
		{
			name:     "directfs unsuppressed without UDSCreate narrowing does not reject",
			cfg:      connectionConfig{},
			directFS: true,
			hostFS:   filter.HostFSNone,
			want:     false,
		},
		{
			name:     "directfs unsuppressed with partial suppression readonly does not reject",
			cfg:      connectionConfig{},
			directFS: true,
			hostFS:   filter.HostFSReadOnly,
			want:     false,
		},
		{
			name:     "directfs suppressed with narrowed hostFS rejects",
			cfg:      connectionConfig{suppressDirectFS: true},
			directFS: true,
			hostFS:   filter.HostFSReadWriteExistingFiles,
			want:     true,
		},
		{
			name:              "directfs unsuppressed with UDSCreate narrowed rejects",
			cfg:               connectionConfig{},
			directFS:          true,
			hostFS:            filter.HostFSNone,
			udsCreateNarrowed: true,
			want:              true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := rejectDirOrSymlinkRoot(tc.cfg, tc.directFS, tc.hostFS, tc.udsCreateNarrowed); got != tc.want {
				t.Errorf("rejectDirOrSymlinkRoot() = %t, want %t", got, tc.want)
			}
		})
	}
}

// TestFinishChrootSyncWithoutDeviceSync checks that setup without prepared
// device synchronization closes the socket without writing to a finished peer.
func TestFinishChrootSyncWithoutDeviceSync(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("Socketpair() failed: %v", err)
	}
	peer := os.NewFile(uintptr(fds[1]), "chroot sync peer")
	if err := peer.Close(); err != nil {
		t.Fatalf("closing chroot sync peer failed: %v", err)
	}
	g := &goferSyncFDs{chrootFile: os.NewFile(uintptr(fds[0]), "chroot sync gofer")}
	if err := g.finishChrootSync(); err != nil {
		t.Fatalf("finishing synchronization without device sync failed: %v", err)
	}
}

const fdCheckHookEnv = "RUNSC_CMD_TEST_FD_CHECK"

// directFDFlags returns descriptor flags without reopening the descriptor.
func directFDFlags(fd int) (uintptr, unix.Errno) {
	flags, _, errno := unix.RawSyscall(unix.SYS_FCNTL, uintptr(fd), unix.F_GETFD, 0)
	return flags, errno
}

// init runs the descriptor-checking hook before the test flag parser.
func init() {
	if os.Getenv(fdCheckHookEnv) == "" {
		return
	}
	if len(os.Args) != 4 {
		os.Exit(2)
	}
	markerPath := os.Args[1]
	targetFD, err := strconv.Atoi(os.Args[2])
	if err != nil {
		os.Exit(2)
	}
	controlFD, err := strconv.Atoi(os.Args[3])
	if err != nil {
		os.Exit(2)
	}
	_, targetErrno := directFDFlags(targetFD)
	if targetErrno == 0 {
		_, _ = unix.Write(targetFD, []byte("[{\"path\":\"/dev/nvidia1\",\"major\":195,\"minor\":9}]\n"))
		os.Exit(42)
	}
	_, controlErrno := directFDFlags(controlFD)
	if targetErrno != unix.EBADF || controlErrno != 0 {
		os.Exit(3)
	}
	if err := os.WriteFile(markerPath, []byte("EBADF\n"), 0644); err != nil {
		os.Exit(4)
	}
	os.Exit(0)
}

// TestCreateContainerHookCannotInheritChrootSync checks that a hook cannot
// inject prepared-device messages through the retained synchronization socket.
func TestCreateContainerHookCannotInheritChrootSync(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("Socketpair() failed: %v", err)
	}
	peer := os.NewFile(uintptr(fds[1]), "chroot sync peer")
	defer peer.Close()
	if _, _, errno := unix.RawSyscall(unix.SYS_FCNTL, uintptr(fds[0]), unix.F_SETFD, 0); errno != 0 {
		t.Fatalf("clearing close-on-exec on donated descriptor failed: %v", errno)
	}
	g := &goferSyncFDs{chrootFD: fds[0]}
	syncResult := make(chan error, 1)
	go func() {
		syncResult <- g.syncChroot(false)
	}()
	if _, err := peer.Write([]byte{0}); err != nil {
		t.Fatalf("writing initial release failed: %v", err)
	}
	select {
	case err := <-syncResult:
		if err != nil {
			t.Fatalf("initial synchronization failed: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("initial synchronization did not finish")
	}
	control, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("Socketpair(control) failed: %v", err)
	}
	defer unix.Close(control[0])
	defer unix.Close(control[1])
	if _, _, errno := unix.RawSyscall(unix.SYS_FCNTL, uintptr(control[0]), unix.F_SETFD, 0); errno != 0 {
		t.Fatalf("clearing close-on-exec on control descriptor failed: %v", errno)
	}
	if _, errno := directFDFlags(control[0]); errno != 0 {
		t.Fatalf("inherited-open control failed F_GETFD: %v", errno)
	}
	closedControl, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("Socketpair(closed control) failed: %v", err)
	}
	if err := unix.Close(closedControl[0]); err != nil {
		t.Fatalf("closing control descriptor failed: %v", err)
	}
	defer unix.Close(closedControl[1])
	if _, errno := directFDFlags(closedControl[0]); errno != unix.EBADF {
		t.Fatalf("deliberately closed control F_GETFD = %v, want EBADF", errno)
	}
	markerPath := filepath.Join(t.TempDir(), "hook-ebadf")
	hooks := &specs.Hooks{CreateContainer: []specs.Hook{{
		Path: "/proc/self/exe",
		Args: []string{"fd-check", markerPath, strconv.Itoa(fds[0]), strconv.Itoa(control[0])},
		Env:  []string{fdCheckHookEnv + "=1"},
	}}}
	hookErr := specutils.ExecuteHooks(hooks.CreateContainer, specs.State{Version: specs.Version})
	if err := g.finishChrootSync(); err != nil {
		t.Fatalf("finishing synchronization failed: %v", err)
	}
	var forged []sandboxsetup.PreparedDevice
	decodeErr := json.NewDecoder(peer).Decode(&forged)
	marker, markerErr := os.ReadFile(markerPath)
	t.Logf("hook error: %v, decode error: %v, marker: %q", hookErr, decodeErr, marker)
	if hookErr != nil {
		t.Errorf("hook could not confirm EBADF: %v", hookErr)
	}
	if markerErr != nil {
		t.Errorf("reading hook EBADF marker failed: %v", markerErr)
	} else if string(marker) != "EBADF\n" {
		t.Errorf("hook marker = %q, want EBADF completion", marker)
	}
	if decodeErr == nil {
		t.Errorf("hook injected prepared devices %+v", forged)
	}
}

// TestPreparedDeviceSync checks that the gofer sends one final prepared list
// and closes the synchronization socket without an acknowledgment.
func TestPreparedDeviceSync(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("Socketpair() failed: %v", err)
	}
	peer := os.NewFile(uintptr(fds[1]), "prepared device sync peer")
	defer peer.Close()
	g := &goferSyncFDs{chrootFile: os.NewFile(uintptr(fds[0]), "prepared device sync gofer")}
	want := []sandboxsetup.PreparedDevice{{Path: "/dev/nvidia1", Major: 195, Minor: 9}}
	wantRemoved := []string{"/dev/dri/renderD128"}
	syncResult := make(chan error, 1)
	go func() {
		syncResult <- g.syncPreparedDevices(sandboxsetup.PreparedDeviceReport{RenderBacked: true, Devices: want, RemovedRenderPaths: wantRemoved})
	}()
	var got sandboxsetup.PreparedDeviceReport
	if err := json.NewDecoder(peer).Decode(&got); err != nil {
		t.Fatalf("decoding prepared devices failed: %v", err)
	}
	if !got.RenderBacked || !slices.Equal(got.Devices, want) || !slices.Equal(got.RemovedRenderPaths, wantRemoved) {
		t.Errorf("prepared device report = %+v, want render-backed devices %+v and removals %+v", got, want, wantRemoved)
	}
	select {
	case err := <-syncResult:
		if err != nil {
			t.Fatalf("synchronization failed: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("final prepared list was not sent")
	}
	if err := g.finishChrootSync(); err != nil {
		t.Fatalf("finishing synchronization failed: %v", err)
	}
	buf := make([]byte, 1)
	readResult := make(chan error, 1)
	go func() {
		_, err := peer.Read(buf)
		readResult <- err
	}()
	select {
	case err := <-readResult:
		if err == nil {
			t.Fatal("synchronization socket remained open after the final list")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("synchronization socket remained open after the final list")
	}
}

// TestPreparedDeviceSyncWithoutRenderBacking checks the empty selection report.
func TestPreparedDeviceSyncWithoutRenderBacking(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("Socketpair() failed: %v", err)
	}
	peer := os.NewFile(uintptr(fds[1]), "empty prepared device sync peer")
	defer peer.Close()
	g := &goferSyncFDs{chrootFile: os.NewFile(uintptr(fds[0]), "empty prepared device sync gofer")}
	if err := g.syncPreparedDevices(sandboxsetup.PreparedDeviceReport{}); err != nil {
		t.Fatalf("synchronization without render backing failed: %v", err)
	}
	var got sandboxsetup.PreparedDeviceReport
	if err := json.NewDecoder(peer).Decode(&got); err != nil {
		t.Fatalf("decoding empty prepared device report failed: %v", err)
	}
	if got.RenderBacked || len(got.Devices) != 0 {
		t.Errorf("empty prepared device report = %+v, want false with no devices", got)
	}
	if err := g.finishChrootSync(); err != nil {
		t.Fatalf("finishing synchronization failed: %v", err)
	}
}

func TestGoferHasIOFDs(t *testing.T) {
	for _, tc := range []struct {
		name    string
		ioFDs   []int
		devIoFD int
		want    bool
	}{
		{name: "none", devIoFD: -1, want: false},
		{name: "ordinary mount", ioFDs: []int{10}, devIoFD: -1, want: true},
		{name: "device only", devIoFD: 20, want: true},
		{name: "both", ioFDs: []int{10}, devIoFD: 20, want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := &Gofer{ioFDs: tc.ioFDs, devIoFD: tc.devIoFD}
			if got := g.hasIOFDs(); got != tc.want {
				t.Errorf("hasIOFDs() = %t, want %t", got, tc.want)
			}
		})
	}
}

func TestConnectionConfigs(t *testing.T) {
	type wantCfg struct {
		ioFD             int
		mountPath        string
		readonly         bool
		nonDir           bool
		suppressDirectFS bool
		devGofer         bool
	}
	bindSpec := func() *specs.Spec {
		return &specs.Spec{
			Mounts: []specs.Mount{
				{
					Source:      "foo",
					Type:        "bind",
					Destination: "/mnt",
				},
			},
		}
	}
	for _, tc := range []struct {
		name           string
		spec           *specs.Spec
		mountConfs     []specutils.GoferMountConf
		ioFDs          []int
		devIoFD        int
		privateDevRoot bool
		want           []wantCfg
	}{
		{
			name: "no suppression",
			spec: bindSpec(),
			mountConfs: []specutils.GoferMountConf{
				{Lower: specutils.Lisafs, Upper: specutils.NoOverlay},
				{Lower: specutils.Lisafs, Upper: specutils.NoOverlay},
			},
			ioFDs:   []int{10, 11},
			devIoFD: -1,
			want: []wantCfg{
				{ioFD: 10, mountPath: "/"},
				{ioFD: 11, mountPath: "/mnt"},
			},
		},
		{
			name: "suppressed lisafs mount and nonDir",
			spec: bindSpec(),
			mountConfs: []specutils.GoferMountConf{
				{Lower: specutils.Lisafs, Upper: specutils.NoOverlay, NonDir: true},
				{Lower: specutils.Lisafs, Upper: specutils.NoOverlay, NonDir: true, SuppressDirectFS: true},
			},
			ioFDs:   []int{10, 11},
			devIoFD: -1,
			want: []wantCfg{
				// Rootfs is always treated as a directory (nonDir: false).
				{ioFD: 10, mountPath: "/"},
				{ioFD: 11, mountPath: "/mnt", nonDir: true, suppressDirectFS: true},
			},
		},
		{
			name: "suppressed erofs mount skipped",
			spec: bindSpec(),
			mountConfs: []specutils.GoferMountConf{
				{Lower: specutils.Lisafs, Upper: specutils.NoOverlay},
				{Lower: specutils.Erofs, Upper: specutils.NoOverlay, SuppressDirectFS: true},
			},
			ioFDs:   []int{10},
			devIoFD: -1,
			want: []wantCfg{
				{ioFD: 10, mountPath: "/"},
			},
		},
		{
			name: "suppressed bind rootfs",
			spec: &specs.Spec{},
			mountConfs: []specutils.GoferMountConf{
				{Lower: specutils.Lisafs, Upper: specutils.NoOverlay, SuppressDirectFS: true},
			},
			ioFDs:   []int{10},
			devIoFD: -1,
			want: []wantCfg{
				{ioFD: 10, mountPath: "/", suppressDirectFS: true},
			},
		},
		{
			name: "suppressed erofs rootfs skipped",
			spec: &specs.Spec{},
			mountConfs: []specutils.GoferMountConf{
				{Lower: specutils.Erofs, Upper: specutils.NoOverlay, SuppressDirectFS: true},
			},
			devIoFD: -1,
		},
		{
			name: "device gofer with no ordinary io FDs",
			spec: &specs.Spec{},
			mountConfs: []specutils.GoferMountConf{
				{Lower: specutils.Erofs, Upper: specutils.NoOverlay, SuppressDirectFS: true},
			},
			devIoFD:        20,
			privateDevRoot: true,
			want: []wantCfg{
				{ioFD: 20, mountPath: "/dev", suppressDirectFS: true, devGofer: true},
			},
		},
		{
			name: "readonly overlays non-lisafs and devGofer",
			spec: &specs.Spec{
				Root: &specs.Root{Readonly: true},
				Mounts: []specs.Mount{
					{Type: "proc", Destination: "/proc"},
					{Type: "bind", Source: "/ro", Destination: "/ro", Options: []string{"ro"}},
					{Type: "bind", Source: "/rro", Destination: "/rro", Options: []string{"rro"}},
					{Type: "bind", Source: "/ovl", Destination: "/ovl"},
					{Type: "bind", Source: "/tmpfs-ovl", Destination: "/tmpfs-ovl"},
					{Type: "bind", Source: "/rw", Destination: "/rw"},
				},
			},
			mountConfs: []specutils.GoferMountConf{
				{Lower: specutils.Lisafs, Upper: specutils.NoOverlay},
				{Lower: specutils.Lisafs, Upper: specutils.NoOverlay},
				{Lower: specutils.Lisafs, Upper: specutils.NoOverlay},
				{Lower: specutils.Lisafs, Upper: specutils.MemoryOverlay},
				{Lower: specutils.NoneLower, Upper: specutils.MemoryOverlay},
				{Lower: specutils.Lisafs, Upper: specutils.NoOverlay, NonDir: true},
			},
			ioFDs:   []int{10, 11, 12, 13, 14},
			devIoFD: 20,
			want: []wantCfg{
				{ioFD: 10, mountPath: "/", readonly: true},
				{ioFD: 11, mountPath: "/ro", readonly: true},
				{ioFD: 12, mountPath: "/rro", readonly: true},
				{ioFD: 13, mountPath: "/ovl", readonly: true},
				{ioFD: 14, mountPath: "/rw", readonly: false, nonDir: true},
				{ioFD: 20, mountPath: "/dev", devGofer: true},
			},
		},
		{
			name: "private dev gofer suppresses directfs",
			spec: &specs.Spec{},
			mountConfs: []specutils.GoferMountConf{
				{Lower: specutils.Lisafs, Upper: specutils.NoOverlay},
			},
			ioFDs:          []int{10},
			devIoFD:        20,
			privateDevRoot: true,
			want: []wantCfg{
				{ioFD: 10, mountPath: "/"},
				{ioFD: 20, mountPath: "/dev", suppressDirectFS: true, devGofer: true},
			},
		},
		{
			name: "overlaid rootfs is readonly",
			spec: &specs.Spec{Root: &specs.Root{Readonly: false}},
			mountConfs: []specutils.GoferMountConf{
				{Lower: specutils.Lisafs, Upper: specutils.SelfOverlay},
			},
			ioFDs:   []int{10},
			devIoFD: -1,
			want: []wantCfg{
				{ioFD: 10, mountPath: "/", readonly: true},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := &Gofer{
				ioFDs:      tc.ioFDs,
				devIoFD:    tc.devIoFD,
				devRootFD:  -1,
				mountConfs: tc.mountConfs,
			}
			if tc.privateDevRoot {
				g.devRootFD = 0
			}
			got := g.connectionConfigs(tc.spec, "/root")
			if len(got) != len(tc.want) {
				t.Fatalf("connectionConfigs() returned %d entries (%+v), want %d (%+v)", len(got), got, len(tc.want), tc.want)
			}
			for i, w := range tc.want {
				g := got[i]
				if g.ioFD != w.ioFD || g.mountPath != w.mountPath || g.readonly != w.readonly || g.nonDir != w.nonDir || g.suppressDirectFS != w.suppressDirectFS || g.devGofer != w.devGofer {
					t.Errorf("connectionConfigs()[%d] = %+v, want %+v", i, g, w)
				}
			}
		})
	}
}

// TestServeDevGoferRootFD checks that the dev gofer serves its pinned private
// root when the configured mount path does not exist and the original root FD
// is closed, with and without directfs.
func TestServeDevGoferRootFD(t *testing.T) {
	for _, c := range []struct {
		name     string
		directFS bool
	}{
		{name: "lisafs"},
		{name: "directfs", directFS: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			testServeDevGoferRootFD(t, c.directFS)
		})
	}
}

func testServeDevGoferRootFD(t *testing.T, directFS bool) {
	privateRoot := t.TempDir()
	const contents = "private canonical device"
	if err := os.WriteFile(filepath.Join(privateRoot, "canonical"), []byte(contents), 0644); err != nil {
		t.Fatalf("os.WriteFile(canonical) failed: %v", err)
	}
	rootFD, err := unix.Open(privateRoot, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("unix.Open(private root) failed: %v", err)
	}
	defer func() {
		if rootFD >= 0 {
			unix.Close(rootFD)
		}
	}()

	if fsgofer.ProcSelfFD() < 0 {
		if err := fsgofer.OpenProcSelfFD("/proc/self/fd"); err != nil {
			t.Fatalf("OpenProcSelfFD() failed: %v", err)
		}
	}
	serverSock, clientSock, err := unet.SocketPair(false)
	if err != nil {
		t.Fatalf("unet.SocketPair() failed: %v", err)
	}
	serverFD, err := serverSock.Release()
	if err != nil {
		clientSock.Close()
		serverSock.Close()
		t.Fatalf("serverSock.Release() failed: %v", err)
	}
	clientFD, err := clientSock.Release()
	if err != nil {
		unix.Close(serverFD)
		clientSock.Close()
		t.Fatalf("clientSock.Release() failed: %v", err)
	}
	g := &Gofer{devRootFD: rootFD}
	cfgs := []connectionConfig{{ioFD: serverFD, mountPath: "/missing", devGofer: true}}
	done := make(chan int, 1)
	go func() {
		done <- int(g.serve(&specs.Spec{}, &config.Config{DirectFS: directFS}, cfgs, filter.HostFSReadWrite, false, 0, 0, 0, 0, nil, false))
	}()
	waitForServe := func() int {
		t.Helper()
		select {
		case status := <-done:
			return status
		case <-time.After(10 * time.Second):
			t.Fatal("dev gofer did not stop after its client closed")
			return 0
		}
	}
	ctx := context.Background()
	devClient, err := devutil.NewGoferClient(ctx, "root-fd-test", clientFD)
	if err != nil {
		waitForServe()
		t.Fatalf("devutil.NewGoferClient() with a root FD failed: %v", err)
	}
	if err := unix.Close(rootFD); err != nil {
		devClient.Close()
		waitForServe()
		t.Fatalf("closing the original root FD failed: %v", err)
	}
	rootFD = -1
	for i := 0; i < 2; i++ {
		hostFD, err := devClient.OpenAt(ctx, "canonical", unix.O_RDONLY)
		if err != nil {
			devClient.Close()
			waitForServe()
			t.Fatalf("OpenAt(canonical) through the pinned root failed: %v", err)
		}
		buf := make([]byte, len(contents))
		n, readErr := unix.Read(hostFD, buf)
		if err := unix.Close(hostFD); err != nil {
			t.Errorf("closing the canonical host FD failed: %v", err)
		}
		if readErr != nil {
			devClient.Close()
			waitForServe()
			t.Fatalf("reading the canonical file failed: %v", readErr)
		}
		if got := string(buf[:n]); got != contents {
			t.Errorf("canonical contents = %q, want %q", got, contents)
		}
	}
	devClient.Close()
	if status := waitForServe(); status != 0 {
		t.Fatalf("Gofer.serve() returned status %d, want 0", status)
	}
}

// checkDevGoferFileContents checks that path has the expected contents when
// read through the dev gofer client.
func checkDevGoferFileContents(t *testing.T, client *devutil.GoferClient, path, want string) {
	t.Helper()
	ctx := context.Background()
	fd, err := client.OpenAt(ctx, path, unix.O_RDONLY)
	if err != nil {
		t.Fatalf("OpenAt(%q) failed: %v", path, err)
	}
	data := make([]byte, len(want))
	n, err := unix.Read(fd, data)
	if closeErr := unix.Close(fd); closeErr != nil {
		t.Fatalf("closing %q failed: %v", path, closeErr)
	}
	if err != nil {
		t.Fatalf("reading %q failed: %v", path, err)
	}
	if got := string(data[:n]); got != want {
		t.Errorf("contents of %q = %q, want %q", path, got, want)
	}
}

// TestPrivateDevGoferNamespaceIndependent checks that deleting ordinary /dev
// does not mark the private dev gofer root deleted.
func TestPrivateDevGoferNamespaceIndependent(t *testing.T) {
	if fsgofer.ProcSelfFD() < 0 {
		if err := fsgofer.OpenProcSelfFD("/proc/self/fd"); err != nil {
			t.Fatalf("OpenProcSelfFD() failed: %v", err)
		}
	}
	ordinaryRoot := t.TempDir()
	if err := unix.Mount("tmpfs", ordinaryRoot, "tmpfs", 0, ""); err != nil {
		t.Skipf("mounting the ordinary root tmpfs failed: %v", err)
	}
	t.Cleanup(func() {
		if err := unix.Unmount(ordinaryRoot, unix.MNT_DETACH); err != nil {
			t.Errorf("unmounting the ordinary root failed: %v", err)
		}
	})
	if err := os.Mkdir(filepath.Join(ordinaryRoot, "dev"), 0755); err != nil {
		t.Fatalf("Mkdir(ordinary dev) failed: %v", err)
	}
	if err := unix.Mknod(filepath.Join(ordinaryRoot, "dev", "nvidiactl"), unix.S_IFCHR|0600, int(unix.Mkdev(1, 3))); err != nil {
		if err == unix.EPERM {
			t.Skip("creating device nodes requires host root")
		}
		t.Fatalf("Mknod(ordinary nvidiactl) failed: %v", err)
	}
	privateRoot := t.TempDir()
	if err := os.Mkdir(filepath.Join(privateRoot, "dri"), 0755); err != nil {
		t.Fatalf("Mkdir(private dri) failed: %v", err)
	}
	if err := os.WriteFile(filepath.Join(privateRoot, "dri", "renderD128"), []byte("render"), 0644); err != nil {
		t.Fatalf("WriteFile(renderD128) failed: %v", err)
	}
	if err := os.WriteFile(filepath.Join(privateRoot, "canonical"), []byte("private"), 0644); err != nil {
		t.Fatalf("WriteFile(canonical) failed: %v", err)
	}
	rootFD, err := unix.Open(privateRoot, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("opening the private root failed: %v", err)
	}
	defer func() {
		if rootFD >= 0 {
			unix.Close(rootFD)
		}
	}()
	newSocketPair := func() (int, int) {
		t.Helper()
		serverSock, clientSock, err := unet.SocketPair(false)
		if err != nil {
			t.Fatalf("unet.SocketPair() failed: %v", err)
		}
		serverFD, err := serverSock.Release()
		if err != nil {
			clientSock.Close()
			serverSock.Close()
			t.Fatalf("serverSock.Release() failed: %v", err)
		}
		clientFD, err := clientSock.Release()
		if err != nil {
			unix.Close(serverFD)
			clientSock.Close()
			t.Fatalf("clientSock.Release() failed: %v", err)
		}
		return serverFD, clientFD
	}
	ordinaryServerFD, ordinaryClientFD := newSocketPair()
	privateServerFD, privateClientFD := newSocketPair()
	g := &Gofer{devRootFD: rootFD, ordinaryDirectFS: true}
	cfgs := []connectionConfig{
		{ioFD: ordinaryServerFD, mountPath: ordinaryRoot},
		{ioFD: privateServerFD, mountPath: filepath.Join(ordinaryRoot, "dev"), devGofer: true, suppressDirectFS: true},
	}
	done := make(chan int, 1)
	go func() {
		done <- int(g.serve(&specs.Spec{Linux: &specs.Linux{Devices: []specs.LinuxDevice{{Path: "/dev/nvidiactl", Type: "c", Major: 1, Minor: 3}}}}, &config.Config{DirectFS: true, NVProxy: true}, cfgs, filter.HostFSReadOnly, false, 0, 0, 0, 0, nil, false))
	}()
	waitForServe := func() int {
		t.Helper()
		select {
		case status := <-done:
			return status
		case <-time.After(10 * time.Second):
			t.Fatal("gofer servers did not stop after their clients closed")
			return 0
		}
	}
	ctx := context.Background()
	ordinaryClient, ordinaryInode, ordinaryHostFD, err := lisafs.NewClient(sandboxsetup.NewSocket(ordinaryClientFD))
	if ordinaryHostFD >= 0 {
		unix.Close(ordinaryHostFD)
	}
	if err != nil {
		t.Fatalf("NewClient(ordinary root) failed: %v", err)
	}
	devClient, err := devutil.NewGoferClient(ctx, "private-namespace-test", privateClientFD)
	if err != nil {
		ordinaryClient.Close()
		waitForServe()
		t.Fatalf("NewGoferClient(private root) failed: %v", err)
	}
	for _, deferred := range []bool{false, true} {
		var fd int
		var err error
		if deferred {
			fd, err = devClient.OpenAtWithDeferredClose(ctx, "nvidiactl", unix.O_RDONLY)
		} else {
			fd, err = devClient.OpenAt(ctx, "nvidiactl", unix.O_RDONLY)
		}
		major, minor := int64(-1), int64(-1)
		if err == nil {
			var st unix.Stat_t
			if statErr := unix.Fstat(fd, &st); statErr == nil {
				major = int64(unix.Major(st.Rdev))
				minor = int64(unix.Minor(st.Rdev))
			}
			_ = unix.Close(fd)
			if deferred {
				_ = devClient.FlushCloses(ctx)
			}
		}
		t.Logf("PRIVATE IMAGE ENOENT deferred=%t rdev=%d:%d err=%v", deferred, major, minor, err)
		if !linuxerr.Equals(linuxerr.ENOENT, err) {
			t.Errorf("OpenAt(unmounted image character device) deferred=%t returned rdev=%d:%d, err=%v, want ENOENT", deferred, major, minor, err)
		}
	}
	if err := os.Remove(filepath.Join(ordinaryRoot, "dev", "nvidiactl")); err != nil {
		t.Fatalf("removing the image character device failed: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ordinaryRoot, "dev", "nvidiactl"), []byte("ordinary"), 0644); err != nil {
		t.Fatalf("WriteFile(ordinary nvidiactl) failed: %v", err)
	}
	checkDevGoferFileContents(t, devClient, "nvidiactl", "ordinary")
	checkDevGoferFileContents(t, devClient, "dri/renderD128", "render")
	if err := unix.Close(rootFD); err != nil {
		ordinaryClient.Close()
		devClient.Close()
		waitForServe()
		t.Fatalf("closing the original private root FD failed: %v", err)
	}
	rootFD = -1
	ordinaryRootFD := ordinaryClient.NewFD(ordinaryInode.ControlFD)
	ordinaryDevInode, err := ordinaryRootFD.Walk(ctx, "dev")
	if err != nil {
		ordinaryClient.Close()
		devClient.Close()
		waitForServe()
		t.Fatalf("Walk(ordinary dev) failed: %v", err)
	}
	ordinaryDevFD := ordinaryClient.NewFD(ordinaryDevInode.ControlFD)
	if err := ordinaryDevFD.UnlinkAt(ctx, "nvidiactl", 0); err != nil {
		ordinaryClient.Close()
		devClient.Close()
		waitForServe()
		t.Fatalf("UnlinkAt(ordinary nvidiactl) failed: %v", err)
	}
	if err := ordinaryRootFD.UnlinkAt(ctx, "dev", unix.AT_REMOVEDIR); err != nil {
		ordinaryClient.Close()
		devClient.Close()
		waitForServe()
		t.Fatalf("UnlinkAt(ordinary dev) failed: %v", err)
	}
	names, err := devClient.DirentNames(ctx)
	if err != nil {
		ordinaryClient.Close()
		devClient.Close()
		waitForServe()
		t.Fatalf("DirentNames(private dev) after ordinary removal failed: %v", err)
	}
	ordinaryClient.Close()
	devClient.Close()
	if status := waitForServe(); status != 0 {
		t.Fatalf("Gofer.serve() returned status %d, want 0", status)
	}
	if !slices.Contains(names, "canonical") {
		t.Errorf("private dev names = %v, want canonical", names)
	}
}

const (
	devDirentChildEnv = "GOFER_DEV_DIRENT_CHILD"
	devDirentFDEnv    = "GOFER_DEV_DIRENT_FD"
	devDirentRootEnv  = "GOFER_DEV_DIRENT_ROOT"
)

// TestDevGoferDirentNamesDirectFSHostFSNone checks that a donated directory FD
// enumerates without starting channels under the production HostFSNone filter.
func TestDevGoferDirentNamesDirectFSHostFSNone(t *testing.T) {
	if os.Getenv(devDirentChildEnv) == "1" {
		runDevGoferDirentNamesChild(t)
		return
	}
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Fatalf("Socketpair() failed: %v", err)
	}
	serverFile := os.NewFile(uintptr(fds[0]), "dev gofer server")
	ctx, cancel := stdctx.WithTimeout(stdctx.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/proc/self/exe", "-test.run=^TestDevGoferDirentNamesDirectFSHostFSNone$", "-test.v")
	cmd.ExtraFiles = []*os.File{serverFile}
	cmd.Env = append(os.Environ(), devDirentChildEnv+"=1", devDirentFDEnv+"=3", devDirentRootEnv+"="+t.TempDir())
	var output strings.Builder
	cmd.Stdout = &output
	cmd.Stderr = &output
	if err := cmd.Start(); err != nil {
		serverFile.Close()
		unix.Close(fds[1])
		t.Fatalf("starting filtered dev gofer child failed: %v", err)
	}
	if err := serverFile.Close(); err != nil {
		t.Errorf("closing parent server FD failed: %v", err)
	}
	devClient, err := devutil.NewGoferClient(context.Background(), "direct-dirent-test", fds[1])
	if err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("NewGoferClient() failed: %v", err)
	}
	type direntResult struct {
		names []string
		err   error
	}
	resultCh := make(chan direntResult, 1)
	go func() {
		names, err := devClient.DirentNames(context.Background())
		resultCh <- direntResult{names: names, err: err}
	}()
	var result direntResult
	select {
	case result = <-resultCh:
	case <-ctx.Done():
		_ = cmd.Process.Kill()
		devClient.Close()
		_ = cmd.Wait()
		t.Fatalf("DirentNames() did not finish: %v", ctx.Err())
	}
	devClient.Close()
	waitErr := cmd.Wait()
	t.Logf("filtered child output:\n%s", output.String())
	if result.err != nil {
		t.Fatalf("DirentNames() through the donated directory FD failed: %v", result.err)
	}
	if len(result.names) != 0 {
		t.Errorf("DirentNames() = %v, want an empty directory", result.names)
	}
	t.Logf("DirentNames() returned %d entries through the donated directory FD", len(result.names))
	if waitErr != nil {
		t.Fatalf("filtered dev gofer child failed: %v", waitErr)
	}
}

func runDevGoferDirentNamesChild(t *testing.T) {
	serverFD, err := strconv.Atoi(os.Getenv(devDirentFDEnv))
	if err != nil {
		t.Fatalf("parsing dev gofer server FD failed: %v", err)
	}
	root := os.Getenv(devDirentRootEnv)
	cfgs := []connectionConfig{{ioFD: serverFD, mountPath: root, devGofer: true}}
	hostFS, _ := goferFilterAccess(true, false, false, cfgs)
	if hostFS != filter.HostFSNone {
		t.Fatalf("goferFilterAccess() = %v, want HostFSNone", hostFS)
	}
	if fsgofer.ProcSelfFD() < 0 {
		if err := fsgofer.OpenProcSelfFD("/proc/self/fd"); err != nil {
			t.Fatalf("OpenProcSelfFD() failed: %v", err)
		}
	}
	if err := filter.Install(filter.Options{
		HostFS:         hostFS,
		ProcSelfFD:     uint32(fsgofer.ProcSelfFD()),
		VendorSyscalls: filter.HostVendorSyscalls(),
	}); err != nil {
		t.Fatalf("filter.Install() failed: %v", err)
	}
	g := &Gofer{devRootFD: -1}
	if status := g.serve(&specs.Spec{}, &config.Config{DirectFS: true}, cfgs, hostFS, false, 0, 0, 0, 0, nil, false); status != 0 {
		t.Fatalf("Gofer.serve() returned status %d", status)
	}
}

// countOpenFDsToPathByType returns the number of this process's open FDs that
// point to path, and how many of those are not O_PATH references.
func countOpenFDsToPathByType(path string) (int, int, error) {
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return 0, 0, err
	}
	total, nonPath := 0, 0
	for _, entry := range entries {
		target, err := os.Readlink(filepath.Join("/proc/self/fd", entry.Name()))
		if err != nil || target != path {
			continue
		}
		total++
		data, err := os.ReadFile(filepath.Join("/proc/self/fdinfo", entry.Name()))
		if err != nil {
			return 0, 0, err
		}
		for _, line := range strings.Split(string(data), "\n") {
			if !strings.HasPrefix(line, "flags:\t") {
				continue
			}
			flags, err := strconv.ParseUint(strings.TrimSpace(strings.TrimPrefix(line, "flags:\t")), 8, 64)
			if err != nil {
				return 0, 0, err
			}
			if flags&unix.O_PATH == 0 {
				nonPath++
			}
		}
	}
	return total, nonPath, nil
}

// countOpenFDsToPath returns the number of this process's open FDs that point
// to path. The gofer server runs in this process in these tests.
func countOpenFDsToPath(path string) (int, error) {
	total, _, err := countOpenFDsToPathByType(path)
	return total, err
}

// channelCountingHandlers returns handlers that count Channel RPCs while
// retaining the complete protocol used by device clients.
func channelCountingHandlers(count *atomicbitops.Int32) []lisafs.RPCHandler {
	handlers := make([]lisafs.RPCHandler, int(lisafs.ConnectWithGroups)+1)
	handlers[lisafs.Error] = lisafs.ErrorHandler
	handlers[lisafs.Mount] = lisafs.MountHandler
	handlers[lisafs.Channel] = func(c *lisafs.Connection, comm lisafs.Communicator, payloadLen uint32) (uint32, error) {
		count.Add(1)
		return lisafs.ChannelHandler(c, comm, payloadLen)
	}
	handlers[lisafs.FStat] = lisafs.FStatHandler
	handlers[lisafs.SetStat] = lisafs.SetStatHandler
	handlers[lisafs.Walk] = lisafs.WalkHandler
	handlers[lisafs.WalkStat] = lisafs.WalkStatHandler
	handlers[lisafs.OpenAt] = lisafs.OpenAtHandler
	handlers[lisafs.OpenCreateAt] = lisafs.OpenCreateAtHandler
	handlers[lisafs.Close] = lisafs.CloseHandler
	handlers[lisafs.FSync] = lisafs.FSyncHandler
	handlers[lisafs.PWrite] = lisafs.PWriteHandler
	handlers[lisafs.PRead] = lisafs.PReadHandler
	handlers[lisafs.MkdirAt] = lisafs.MkdirAtHandler
	handlers[lisafs.MknodAt] = lisafs.MknodAtHandler
	handlers[lisafs.SymlinkAt] = lisafs.SymlinkAtHandler
	handlers[lisafs.LinkAt] = lisafs.LinkAtHandler
	handlers[lisafs.FStatFS] = lisafs.FStatFSHandler
	handlers[lisafs.FAllocate] = lisafs.FAllocateHandler
	handlers[lisafs.ReadLinkAt] = lisafs.ReadLinkAtHandler
	handlers[lisafs.Flush] = lisafs.FlushHandler
	handlers[lisafs.UnlinkAt] = lisafs.UnlinkAtHandler
	handlers[lisafs.RenameAt] = lisafs.RenameAtHandler
	handlers[lisafs.Getdents64] = lisafs.Getdents64Handler
	handlers[lisafs.FGetXattr] = lisafs.FGetXattrHandler
	handlers[lisafs.FSetXattr] = lisafs.FSetXattrHandler
	handlers[lisafs.FListXattr] = lisafs.FListXattrHandler
	handlers[lisafs.FRemoveXattr] = lisafs.FRemoveXattrHandler
	handlers[lisafs.Connect] = lisafs.ConnectHandler
	handlers[lisafs.BindAt] = lisafs.BindAtHandler
	handlers[lisafs.Listen] = lisafs.ListenHandler
	handlers[lisafs.Accept] = lisafs.AcceptHandler
	handlers[lisafs.ConnectWithCreds] = lisafs.ConnectWithCredsHandler
	handlers[lisafs.RenameAt2] = lisafs.RenameAt2Handler
	handlers[lisafs.ConnectWithGroups] = lisafs.ConnectWithGroupsHandler
	return handlers
}

type sleepAccountingContext struct {
	context.Context
	started  chan struct{}
	starts   atomicbitops.Int32
	finishes atomicbitops.Int32
}

func (c *sleepAccountingContext) UninterruptibleSleepStart() {
	c.starts.Add(1)
	select {
	case c.started <- struct{}{}:
	default:
	}
}

func (c *sleepAccountingContext) UninterruptibleSleepFinish() {
	c.finishes.Add(1)
}

// TestDevGoferLazyChannels checks that DirectFS-only device opens create no
// channels and that the first render RPC creates them on demand.
func TestDevGoferLazyChannels(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "nvidiactl"), []byte("ordinary"), 0644); err != nil {
		t.Fatalf("WriteFile(nvidiactl) failed: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(root, "dri"), 0755); err != nil {
		t.Fatalf("MkdirAll(dri) failed: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "dri", "renderD128"), []byte("render"), 0644); err != nil {
		t.Fatalf("WriteFile(renderD128) failed: %v", err)
	}
	rootFD, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("opening private root failed: %v", err)
	}
	defer unix.Close(rootFD)
	if fsgofer.ProcSelfFD() < 0 {
		if err := fsgofer.OpenProcSelfFD("/proc/self/fd"); err != nil {
			t.Fatalf("OpenProcSelfFD() failed: %v", err)
		}
	}
	serverSock, clientSock, err := unet.SocketPair(false)
	if err != nil {
		t.Fatalf("SocketPair() failed: %v", err)
	}
	server := lisafs.NewServer()
	var channelRequests atomicbitops.Int32
	handlers := channelCountingHandlers(&channelRequests)
	channelHandler := handlers[lisafs.Channel]
	channelStarted := make(chan struct{}, 1)
	releaseChannel := make(chan struct{})
	released := false
	handlers[lisafs.Channel] = func(c *lisafs.Connection, comm lisafs.Communicator, payloadLen uint32) (uint32, error) {
		select {
		case channelStarted <- struct{}{}:
		default:
		}
		<-releaseChannel
		return channelHandler(c, comm, payloadLen)
	}
	server.SetHandlers(handlers)
	impl := fsgofer.NewConnectionImplWithRootFD(&fsgofer.Config{DonateMountPointFD: true, CharDevicePolicy: config.CharDevPassthrough}, rootFD)
	conn, err := server.CreateConnection(serverSock, root, fsgofer.ConnectionOpts(false), impl)
	if err != nil {
		clientSock.Close()
		server.Destroy()
		t.Fatalf("CreateConnection() failed: %v", err)
	}
	server.StartConnection(conn)
	clientFD, err := clientSock.Release()
	if err != nil {
		clientSock.Close()
		server.Destroy()
		t.Fatalf("clientSock.Release() failed: %v", err)
	}
	client, err := devutil.NewGoferClient(context.Background(), "lazy-channel-test", clientFD)
	if err != nil {
		server.Destroy()
		t.Fatalf("NewGoferClient() failed: %v", err)
	}
	defer func() {
		if !released {
			close(releaseChannel)
			released = true
		}
		client.Close()
		server.Wait()
		server.Destroy()
	}()
	checkDevGoferFileContents(t, client, "nvidiactl", "ordinary")
	if got := channelRequests.Load(); got != 0 {
		t.Errorf("DirectFS open created %d Channel requests, want 0", got)
	}
	contexts := []*sleepAccountingContext{
		{Context: context.Background(), started: make(chan struct{}, 1)},
		{Context: context.Background(), started: make(chan struct{}, 1)},
	}
	results := []chan error{make(chan error, 1), make(chan error, 1)}
	renderResult := func(ctx context.Context) error {
		fd, err := client.OpenAt(ctx, "dri/renderD128", unix.O_RDONLY)
		if err != nil {
			return err
		}
		data := make([]byte, len("render"))
		n, readErr := unix.Read(fd, data)
		if closeErr := unix.Close(fd); closeErr != nil {
			return closeErr
		}
		if readErr != nil {
			return readErr
		}
		if string(data[:n]) != "render" {
			return fmt.Errorf("render contents = %q, want render", data[:n])
		}
		return nil
	}
	for i := range 2 {
		go func() { results[i] <- renderResult(contexts[i]) }()
	}
	select {
	case <-channelStarted:
	case <-time.After(10 * time.Second):
		t.Fatal("first Channel request did not arrive")
	}
	accountingFailed := false
	for i := range 2 {
		select {
		case <-contexts[i].started:
		case <-time.After(10 * time.Second):
			t.Errorf("render caller %d did not enter uninterruptible sleep while blocked", i)
			accountingFailed = true
		}
	}
	close(releaseChannel)
	released = true
	if accountingFailed {
		for i := range results {
			select {
			case <-results[i]:
			case <-time.After(10 * time.Second):
				t.Errorf("render caller %d did not finish after Channel release", i)
			}
		}
		return
	}
	for i := range 2 {
		select {
		case err := <-results[i]:
			if err != nil {
				t.Errorf("concurrent render open %d failed: %v", i, err)
			}
		case <-time.After(10 * time.Second):
			t.Errorf("render caller %d did not return after Channel release", i)
		}
		starts := contexts[i].starts.Load()
		finishes := contexts[i].finishes.Load()
		if starts == 0 || starts != finishes {
			t.Errorf("render caller %d sleep accounting starts=%d finishes=%d, want balanced nonzero counts", i, starts, finishes)
		}
	}
	if got := channelRequests.Load(); got == 0 {
		t.Error("render RPC created no Channel requests")
	}
}

// TestDevGoferLazyChannelRetry checks that a transient channel initialization
// failure leaves every RPC usable on the main socket without retrying allocation.
func TestDevGoferLazyChannelRetry(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "nvidiactl"), []byte("ordinary"), 0644); err != nil {
		t.Fatalf("WriteFile(nvidiactl) failed: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(root, "dri"), 0755); err != nil {
		t.Fatalf("MkdirAll(dri) failed: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "dri", "renderD128"), []byte("render"), 0644); err != nil {
		t.Fatalf("WriteFile(renderD128) failed: %v", err)
	}
	rootFD, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("opening private root failed: %v", err)
	}
	defer unix.Close(rootFD)
	if fsgofer.ProcSelfFD() < 0 {
		if err := fsgofer.OpenProcSelfFD("/proc/self/fd"); err != nil {
			t.Fatalf("OpenProcSelfFD() failed: %v", err)
		}
	}
	serverSock, clientSock, err := unet.SocketPair(false)
	if err != nil {
		t.Fatalf("SocketPair() failed: %v", err)
	}
	server := lisafs.NewServer()
	var channelRequests atomicbitops.Int32
	failChannels := atomicbitops.FromInt32(1)
	handlers := channelCountingHandlers(&channelRequests)
	channelHandler := handlers[lisafs.Channel]
	handlers[lisafs.Channel] = func(c *lisafs.Connection, comm lisafs.Communicator, payloadLen uint32) (uint32, error) {
		if failChannels.Load() != 0 {
			_, _ = channelHandler(c, comm, payloadLen)
			return 0, unix.ENOMEM
		}
		return channelHandler(c, comm, payloadLen)
	}
	server.SetHandlers(handlers)
	impl := fsgofer.NewConnectionImplWithRootFD(&fsgofer.Config{DonateMountPointFD: false, CharDevicePolicy: config.CharDevPassthrough}, rootFD)
	conn, err := server.CreateConnection(serverSock, root, fsgofer.ConnectionOpts(false), impl)
	if err != nil {
		clientSock.Close()
		server.Destroy()
		t.Fatalf("CreateConnection() failed: %v", err)
	}
	server.StartConnection(conn)
	clientFD, err := clientSock.Release()
	if err != nil {
		clientSock.Close()
		server.Destroy()
		t.Fatalf("clientSock.Release() failed: %v", err)
	}
	client, err := devutil.NewGoferClient(context.Background(), "lazy-channel-retry-test", clientFD)
	if err != nil {
		server.Destroy()
		t.Fatalf("NewGoferClient() failed: %v", err)
	}
	defer func() {
		client.Close()
		server.Wait()
		server.Destroy()
	}()
	checkDevGoferFileContents(t, client, "nvidiactl", "ordinary")
	firstRequests := channelRequests.Load()
	if firstRequests == 0 {
		t.Fatal("ordinary DirectFS-disabled OpenAt created no Channel requests")
	}
	checkDevGoferFileContents(t, client, "dri/renderD128", "render")
	if got := channelRequests.Load(); got != firstRequests {
		t.Errorf("render fallback created %d additional Channel requests, want 0", got-firstRequests)
	}
	checkDevGoferFileContents(t, client, "dri/renderD128", "render")
	if got := channelRequests.Load(); got != firstRequests {
		t.Errorf("cached fallback created %d additional Channel requests, want 0", got-firstRequests)
	}
	t.Logf("LAZY CHANNEL FALLBACK first=%d recovered=%d final=%d", firstRequests, firstRequests, channelRequests.Load())
}

// TestNewGoferClientChannelFailureClosesDonatedFD checks that a rejected Channel
// request uses the main socket and that closing the client releases the server root.
func TestNewGoferClientChannelFailureClosesDonatedFD(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "dri"), 0755); err != nil {
		t.Fatalf("MkdirAll(dri) failed: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "dri", "renderD128"), []byte("render"), 0644); err != nil {
		t.Fatalf("WriteFile(renderD128) failed: %v", err)
	}
	serverSock, clientSock, err := unet.SocketPair(false)
	if err != nil {
		t.Fatalf("unet.SocketPair() failed: %v", err)
	}
	impl := fsgofer.NewConnectionImpl(&fsgofer.Config{DonateMountPointFD: true})
	server := lisafs.NewServer()
	defer server.Destroy()
	var channelRequests atomicbitops.Int32
	handlers := channelCountingHandlers(&channelRequests)
	handlers[lisafs.Channel] = func(c *lisafs.Connection, comm lisafs.Communicator, payloadLen uint32) (uint32, error) {
		channelRequests.Add(1)
		return 0, unix.ENOMEM
	}
	server.SetHandlers(handlers)
	conn, err := server.CreateConnection(serverSock, root, fsgofer.ConnectionOpts(false), impl)
	if err != nil {
		clientSock.Close()
		t.Fatalf("CreateConnection() failed: %v", err)
	}
	server.StartConnection(conn)
	clientFD, err := clientSock.Release()
	if err != nil {
		clientSock.Close()
		t.Fatalf("clientSock.Release() failed: %v", err)
	}
	client, err := devutil.NewGoferClient(context.Background(), "channel-failure-test", clientFD)
	if err != nil {
		t.Fatalf("NewGoferClient() failed before the first RPC: %v", err)
	}
	checkDevGoferFileContents(t, client, "dri/renderD128", "render")
	if got := channelRequests.Load(); got == 0 {
		t.Fatal("main-socket fallback created no rejected Channel request")
	}
	t.Logf("CHANNEL REJECTION FALLBACK requests=%d contents=%q", channelRequests.Load(), "render")
	client.Close()
	waited := make(chan struct{})
	go func() {
		server.Wait()
		close(waited)
	}()
	select {
	case <-waited:
	case <-time.After(10 * time.Second):
		t.Fatal("gofer server did not stop after channel initialization failed")
	}
	got, err := countOpenFDsToPath(root)
	if err != nil {
		t.Fatalf("counting open root FDs failed: %v", err)
	}
	if got != 0 {
		t.Errorf("%d host FDs point to the mount root, want 0", got)
	}
}

type withoutOpenAtImpl struct {
	lisafs.ConnectionImpl
}

func (i withoutOpenAtImpl) SupportedMessages() []lisafs.MID {
	return slices.DeleteFunc(i.ConnectionImpl.SupportedMessages(), func(mid lisafs.MID) bool {
		return mid == lisafs.OpenAt
	})
}

// TestDirentNamesOpenAtErrorPreservesStdin checks that an unsupported OpenAt
// does not close descriptor 0 when no descriptor was donated.
func TestDirentNamesOpenAtErrorPreservesStdin(t *testing.T) {
	stdinCopy, err := unix.Dup(0)
	if err != nil {
		t.Fatalf("duplicating stdin failed: %v", err)
	}
	defer func() {
		_ = unix.Dup2(stdinCopy, 0)
		_ = unix.Close(stdinCopy)
	}()
	root := t.TempDir()
	serverSock, clientSock, err := unet.SocketPair(false)
	if err != nil {
		t.Fatalf("unet.SocketPair() failed: %v", err)
	}
	impl := withoutOpenAtImpl{fsgofer.NewConnectionImpl(&fsgofer.Config{})}
	server := lisafs.NewServer()
	defer server.Destroy()
	conn, err := server.CreateConnection(serverSock, root, lisafs.ConnectionOpts{}, impl)
	if err != nil {
		clientSock.Close()
		t.Fatalf("CreateConnection() failed: %v", err)
	}
	server.StartConnection(conn)
	clientFD, err := clientSock.Release()
	if err != nil {
		clientSock.Close()
		t.Fatalf("clientSock.Release() failed: %v", err)
	}
	client, err := devutil.NewGoferClient(context.Background(), "open-at-error-test", clientFD)
	if err != nil {
		t.Fatalf("NewGoferClient() failed: %v", err)
	}
	defer client.Close()
	if _, err := client.DirentNames(context.Background()); err == nil {
		t.Fatal("DirentNames() succeeded without OpenAt support")
	}
	if _, _, errno := unix.RawSyscall(unix.SYS_FCNTL, 0, unix.F_GETFD, 0); errno != 0 {
		t.Errorf("fcntl(0, F_GETFD) after OpenAt error = %v, want valid descriptor", errno)
	}
}

// TestDevGoferRenderOpenClosesHostFDs checks that render RPCs close their
// control and open FDs, return host errors unwrapped and donate no ordinary FD
// for a render-only spec with a proxy-path FIFO.
func TestDevGoferRenderOpenClosesHostFDs(t *testing.T) {
	if fsgofer.ProcSelfFD() < 0 {
		if err := fsgofer.OpenProcSelfFD("/proc/self/fd"); err != nil {
			t.Fatalf("OpenProcSelfFD() failed: %v", err)
		}
	}
	privateRoot := t.TempDir()
	if err := os.MkdirAll(filepath.Join(privateRoot, "dri", "renderDdir"), 0755); err != nil {
		t.Fatalf("Mkdir(renderDdir) failed: %v", err)
	}
	renderPath := filepath.Join(privateRoot, "dri", "renderD128")
	if err := os.WriteFile(renderPath, []byte("render"), 0644); err != nil {
		t.Fatalf("WriteFile(renderD128) failed: %v", err)
	}
	renderPath129 := filepath.Join(privateRoot, "dri", "renderD129")
	if err := os.WriteFile(renderPath129, []byte("second"), 0644); err != nil {
		t.Fatalf("WriteFile(renderD129) failed: %v", err)
	}
	rootFD, err := unix.Open(privateRoot, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("opening the private root failed: %v", err)
	}
	defer unix.Close(rootFD)
	serverSock, clientSock, err := unet.SocketPair(false)
	if err != nil {
		t.Fatalf("unet.SocketPair() failed: %v", err)
	}
	serverFD, err := serverSock.Release()
	if err != nil {
		clientSock.Close()
		serverSock.Close()
		t.Fatalf("serverSock.Release() failed: %v", err)
	}
	clientFD, err := clientSock.Release()
	if err != nil {
		unix.Close(serverFD)
		clientSock.Close()
		t.Fatalf("clientSock.Release() failed: %v", err)
	}
	g := &Gofer{devRootFD: rootFD}
	cfgs := []connectionConfig{{ioFD: serverFD, mountPath: "/dev", devGofer: true}}
	spec := &specs.Spec{Linux: &specs.Linux{Devices: []specs.LinuxDevice{
		{Path: "/dev/dri/renderD128", Type: "c", Major: 226, Minor: 128},
		{Path: "/dev/nvidia1", Type: "p"},
	}}}
	conf := &config.Config{DirectFS: true, NVProxy: true, NVProxyAllowedDriverCapabilities: "display"}
	done := make(chan int, 1)
	go func() {
		done <- int(g.serve(spec, conf, cfgs, filter.HostFSReadOnly, false, 0, 0, 0, 0, nil, false))
	}()
	ctx := context.Background()
	devClient, err := devutil.NewGoferClient(ctx, "render-close-test", clientFD)
	if err != nil {
		t.Fatalf("NewGoferClient() failed: %v", err)
	}
	defer func() {
		devClient.Close()
		select {
		case status := <-done:
			if status != 0 {
				t.Errorf("Gofer.serve() returned status %d, want 0", status)
			}
		case <-time.After(10 * time.Second):
			t.Error("gofer server did not stop after its client closed")
		}
	}()
	checkOpenFDs := func(want int) {
		t.Helper()
		total, nonPath, err := countOpenFDsToPathByType(renderPath)
		if err != nil {
			t.Fatalf("counting open render FDs failed: %v", err)
		}
		if total != want || nonPath != 0 {
			t.Errorf("host render FDs total %d, non-O_PATH %d, want total %d and no driver opens", total, nonPath, want)
		}
	}
	checkOpenFDs(0)
	checkDevGoferFileContents(t, devClient, "dri/renderD128", "render")
	checkOpenFDs(0)
	checkDevGoferFileContents(t, devClient, "dri/renderD128", "render")
	checkOpenFDs(0)
	checkDevGoferFileContents(t, devClient, "dri/renderD129", "second")
	total129, nonPath129, err := countOpenFDsToPathByType(renderPath129)
	if err != nil {
		t.Fatalf("counting second render FDs failed: %v", err)
	}
	if total129 != 0 || nonPath129 != 0 {
		t.Errorf("second render FDs total %d, non-O_PATH %d, want none", total129, nonPath129)
	}
	fd, err := devClient.OpenAtWithDeferredClose(ctx, "dri/renderD128", unix.O_RDONLY)
	if err != nil {
		t.Fatalf("OpenAtWithDeferredClose() failed: %v", err)
	}
	if err := unix.Close(fd); err != nil {
		t.Fatalf("closing deferred render FD failed: %v", err)
	}
	if err := devClient.FlushCloses(ctx); err != nil {
		t.Fatalf("FlushCloses() failed: %v", err)
	}
	checkOpenFDs(0)

	if _, err := devClient.OpenAt(ctx, "dri/renderDdir", unix.O_RDWR); err != unix.EISDIR {
		t.Errorf("OpenAt(renderDdir) error = %v, want raw EISDIR", err)
	}
	fd, err = devClient.OpenAt(ctx, "null", unix.O_RDONLY)
	if err == nil {
		unix.Close(fd)
		t.Error("render-only dev gofer opened ordinary /dev/null, want ENOENT")
	} else if !linuxerr.Equals(linuxerr.ENOENT, err) {
		t.Errorf("OpenAt(null) error = %v, want ENOENT", err)
	}
	checkOpenFDs(0)
}

// unmountGoferLifecycleLayers detaches all mount layers at path.
func unmountGoferLifecycleLayers(t *testing.T, path string) {
	t.Helper()
	if path == "" {
		return
	}
	for range 8 {
		err := unix.Unmount(path, unix.MNT_DETACH)
		if err == unix.EINVAL || os.IsNotExist(err) {
			return
		}
		if err != nil {
			t.Errorf("unmounting %q failed: %v", path, err)
			return
		}
	}
}

// writeGoferLifecycleNvidiaSysfs creates a minimal NVIDIA render-node sysfs tree.
func writeGoferLifecycleNvidiaSysfs(t *testing.T) string {
	t.Helper()
	sysfs := t.TempDir()
	gpu := filepath.Join(sysfs, "devices", "pci0000:00", "0000:00:1e.0")
	node := filepath.Join(gpu, "drm", "renderD128")
	if err := os.MkdirAll(node, 0755); err != nil {
		t.Fatalf("MkdirAll(render node) failed: %v", err)
	}
	if err := os.Symlink("../../../0000:00:1e.0", filepath.Join(node, "device")); err != nil {
		t.Fatalf("Symlink(render device) failed: %v", err)
	}
	if err := os.Symlink("../../../bus/pci/drivers/nvidia", filepath.Join(gpu, "driver")); err != nil {
		t.Fatalf("Symlink(nvidia driver) failed: %v", err)
	}
	devChar := filepath.Join(sysfs, "dev", "char")
	if err := os.MkdirAll(devChar, 0755); err != nil {
		t.Fatalf("MkdirAll(dev/char) failed: %v", err)
	}
	if err := os.Symlink("../../devices/pci0000:00/0000:00:1e.0/drm/renderD128", filepath.Join(devChar, "226:128")); err != nil {
		t.Fatalf("Symlink(dev/char/226:128) failed: %v", err)
	}
	return sysfs
}

// TestDevGoferRetainedDeviceDirectFS checks that DirectFS and deferred opens
// use the original device retained by hook reconciliation after directory renames.
func TestDevGoferRetainedDeviceDirectFS(t *testing.T) {
	if fsgofer.ProcSelfFD() < 0 {
		if err := fsgofer.OpenProcSelfFD("/proc/self/fd"); err != nil {
			t.Fatalf("OpenProcSelfFD() failed: %v", err)
		}
	}
	for _, directFS := range []bool{false, true} {
		t.Run(fmt.Sprintf("directfs_%t", directFS), func(t *testing.T) {
			if os.Geteuid() != 0 {
				t.Skip("mount test requires root")
			}
			runtime.LockOSThread()
			if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
				runtime.UnlockOSThread()
				t.Skipf("cannot create a mount namespace: %v", err)
			}
			if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
				t.Skipf("cannot make the mount namespace private: %v", err)
			}
			hostDev := t.TempDir()
			if err := unix.Mount("tmpfs", hostDev, "tmpfs", 0, ""); err != nil {
				t.Skipf("mounting fake host dev tmpfs failed: %v", err)
			}
			t.Cleanup(func() { unmountGoferLifecycleLayers(t, hostDev) })
			for _, device := range []struct {
				path  string
				major uint32
				minor uint32
			}{
				{path: "null", major: 1, minor: 3},
				{path: "zero", major: 1, minor: 5},
				{path: "dri/renderD128", major: 226, minor: 128},
			} {
				path := filepath.Join(hostDev, device.path)
				if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
					t.Fatalf("MkdirAll(host device) failed: %v", err)
				}
				if err := unix.Mknod(path, unix.S_IFCHR|0666, int(unix.Mkdev(device.major, device.minor))); err != nil {
					if err == unix.EPERM {
						t.Skip("creating device nodes requires host root")
					}
					t.Fatalf("Mknod(%q) failed: %v", path, err)
				}
			}
			if err := unix.Mount(hostDev, "/dev", "", unix.MS_BIND, ""); err != nil {
				t.Skipf("binding fake /dev failed: %v", err)
			}
			t.Cleanup(func() { unmountGoferLifecycleLayers(t, "/dev") })
			sysfs := writeGoferLifecycleNvidiaSysfs(t)
			if err := unix.Mount(sysfs, "/sys", "", unix.MS_BIND, ""); err != nil {
				t.Skipf("binding fake /sys failed: %v", err)
			}
			t.Cleanup(func() { unmountGoferLifecycleLayers(t, "/sys") })

			root := t.TempDir()
			a := filepath.Join(root, "shared/a")
			b := filepath.Join(root, "shared/b")
			for _, dir := range []string{a, b} {
				if err := os.MkdirAll(dir, 0755); err != nil {
					t.Fatalf("MkdirAll(shared device) failed: %v", err)
				}
			}
			for _, mount := range []struct {
				source string
				target string
			}{
				{source: "/dev/null", target: filepath.Join(a, "uverbs0")},
				{source: "/dev/zero", target: filepath.Join(b, "uverbs0")},
			} {
				if err := os.WriteFile(mount.target, nil, 0644); err != nil {
					t.Fatalf("WriteFile(RDMA mountpoint) failed: %v", err)
				}
				if err := unix.Mount(mount.source, mount.target, "", unix.MS_BIND, ""); err != nil {
					t.Fatalf("binding %q failed: %v", mount.source, err)
				}
				fd, err := unix.Open(mount.target, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
				if err != nil {
					t.Fatalf("opening RDMA mount failed: %v", err)
				}
				attr := unix.MountAttr{Attr_set: unix.MOUNT_ATTR_NODEV}
				err = unix.MountSetattr(fd, "", unix.AT_EMPTY_PATH, &attr)
				if closeErr := unix.Close(fd); err == nil {
					err = closeErr
				}
				if err != nil {
					t.Fatalf("setting RDMA mount NODEV failed: %v", err)
				}
			}
			if err := os.MkdirAll(filepath.Join(root, "dev"), 0755); err != nil {
				t.Fatalf("MkdirAll(root/dev) failed: %v", err)
			}
			if err := os.Symlink("../shared/a", filepath.Join(root, "dev/infiniband")); err != nil {
				t.Fatalf("Symlink(dev/infiniband) failed: %v", err)
			}
			hookPath := filepath.Join(t.TempDir(), "rename-rdma-backing.sh")
			hook := `#!/bin/sh
set -eu
mv "$TEST_ROOT/shared/a" "$TEST_ROOT/shared/saved"
mv "$TEST_ROOT/shared/b" "$TEST_ROOT/shared/a"
`
			if err := os.WriteFile(hookPath, []byte(hook), 0755); err != nil {
				t.Fatalf("WriteFile(hook) failed: %v", err)
			}
			timeout := 10
			spec := &specs.Spec{
				Root:    &specs.Root{Path: root},
				Process: &specs.Process{Env: []string{"NVIDIA_DRIVER_CAPABILITIES=display"}},
				Hooks: &specs.Hooks{CreateContainer: []specs.Hook{{
					Path:    hookPath,
					Args:    []string{hookPath},
					Env:     []string{"TEST_ROOT=" + root, "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"},
					Timeout: &timeout,
				}}},
				Linux: &specs.Linux{Devices: []specs.LinuxDevice{
					{Path: "/dev/dri/renderD128", Type: "c", Major: 226, Minor: 128},
					{Path: "/dev/infiniband/uverbs0", Type: "c", Major: 1, Minor: 3},
				}},
			}
			conf := &config.Config{
				DirectFS:                         directFS,
				NVProxy:                          true,
				NVProxyAllowedDriverCapabilities: "display",
				RDMAProxy:                        true,
				TestOnlyAllowRunAsCurrentUserWithoutChroot: true,
			}
			rootfsConf := specutils.GoferMountConf{Lower: specutils.Lisafs, Upper: specutils.NoOverlay}
			devRoot := sandboxsetup.DevGoferRoot{FD: -1}
			bundleDir := t.TempDir()
			t.Cleanup(func() {
				if devRoot.FD >= 0 {
					if err := unix.Close(devRoot.FD); err != nil {
						t.Errorf("closing private dev root failed: %v", err)
					}
				}
				for range 2 {
					unmountGoferLifecycleLayers(t, root)
					for _, path := range []string{filepath.Join(a, "uverbs0"), filepath.Join(b, "uverbs0"), filepath.Join(root, "shared/saved/uverbs0")} {
						unmountGoferLifecycleLayers(t, path)
					}
				}
				entries, err := filepath.Glob(filepath.Join(bundleDir, "dev-gofer-*"))
				if err != nil {
					t.Errorf("Glob(dev-gofer-*) failed: %v", err)
				}
				for _, entry := range entries {
					unmountGoferLifecycleLayers(t, entry)
					unmountGoferLifecycleLayers(t, entry)
				}
			})
			var reported []sandboxsetup.PreparedDevice
			syncPrepared := func(report sandboxsetup.PreparedDeviceReport) error {
				reported = append(reported, report.Devices...)
				return nil
			}
			if err := sandboxsetup.SetupRootFS(spec, conf, []specutils.GoferMountConf{rootfsConf}, 0, &devRoot, nil, nil, syncPrepared, "test", bundleDir); err != nil {
				t.Fatalf("SetupRootFS() failed: %v", err)
			}
			reportedOutcome := "none"
			if len(reported) == 1 {
				reportedOutcome = fmt.Sprintf("%d:%d", reported[0].Major, reported[0].Minor)
			}
			t.Logf("DIRECTFS RECONCILED directfs=%t reported=%s", directFS, reportedOutcome)
			if len(reported) != 1 || reported[0] != (sandboxsetup.PreparedDevice{Path: "/dev/infiniband/uverbs0", Major: 1, Minor: 3}) {
				t.Fatalf("reconciled devices = %+v, want retained RDMA 1:3", reported)
			}

			serverSock, clientSock, err := unet.SocketPair(false)
			if err != nil {
				t.Fatalf("SocketPair() failed: %v", err)
			}
			serverFD, err := serverSock.Release()
			if err != nil {
				clientSock.Close()
				serverSock.Close()
				t.Fatalf("serverSock.Release() failed: %v", err)
			}
			clientFD, err := clientSock.Release()
			if err != nil {
				unix.Close(serverFD)
				clientSock.Close()
				t.Fatalf("clientSock.Release() failed: %v", err)
			}
			g := &Gofer{devRootFD: devRoot.FD, ordinaryDirectFS: true}
			cfgs := []connectionConfig{{ioFD: serverFD, mountPath: filepath.Join(root, "dev"), devGofer: true}}
			done := make(chan int, 1)
			go func() {
				done <- int(g.serve(spec, conf, cfgs, filter.HostFSReadOnly, false, 0, 0, 0, 0, nil, false))
			}()
			ctx := context.Background()
			devClient, err := devutil.NewGoferClient(ctx, "retained-directfs-test", clientFD)
			if err != nil {
				t.Fatalf("NewGoferClient() failed: %v", err)
			}
			defer func() {
				devClient.Close()
				select {
				case status := <-done:
					if status != 0 {
						t.Errorf("Gofer.serve() returned status %d, want 0", status)
					}
				case <-time.After(10 * time.Second):
					t.Error("gofer server did not stop after its client closed")
				}
			}()
			openDevice := func(deferred bool) (string, error) {
				var fd int
				var err error
				if deferred {
					fd, err = devClient.OpenAtWithDeferredClose(ctx, "infiniband/uverbs0", unix.O_RDONLY)
				} else {
					fd, err = devClient.OpenAt(ctx, "infiniband/uverbs0", unix.O_RDONLY)
				}
				if err != nil {
					return "", err
				}
				var st unix.Stat_t
				if err := unix.Fstat(fd, &st); err != nil {
					_ = unix.Close(fd)
					return "", err
				}
				if err := unix.Close(fd); err != nil {
					return "", err
				}
				if deferred {
					if err := devClient.FlushCloses(ctx); err != nil {
						return "", err
					}
				}
				return fmt.Sprintf("%d:%d", unix.Major(st.Rdev), unix.Minor(st.Rdev)), nil
			}
			openOutcome, openErr := openDevice(false)
			deferredOutcome, deferredErr := openDevice(true)
			peerStats := unix.Statfs_t{}
			if err := unix.Statfs(filepath.Join(a, "uverbs0"), &peerStats); err != nil {
				t.Fatalf("Statfs(peer RDMA device) failed: %v", err)
			}
			peerNodev := peerStats.Flags&unix.ST_NODEV != 0
			if openErr != nil {
				openOutcome = "error=" + openErr.Error()
			}
			if deferredErr != nil {
				deferredOutcome = "error=" + deferredErr.Error()
			}
			if openErr != nil || openOutcome != "1:3" {
				t.Errorf("OpenAt() = %s, %v, want retained 1:3", openOutcome, openErr)
			}
			if deferredErr != nil || deferredOutcome != "1:3" {
				t.Errorf("OpenAtWithDeferredClose() = %s, %v, want retained 1:3", deferredOutcome, deferredErr)
			}
			if !peerNodev {
				t.Error("peer RDMA mount lost NODEV")
			}
			t.Logf("DIRECTFS RETAINED directfs=%t open=%s deferred=%s peerNodev=%t", directFS, openOutcome, deferredOutcome, peerNodev)
		})
	}
}

// chrootWorkerResult carries the original-context marker and LISAFS donation.
type chrootWorkerResult struct {
	markerErr error
	clientErr error
	donated   int
}

// parseGoferTransport parses re-exec arguments into a Gofer.
func parseGoferTransport(args []string) (*Gofer, error) {
	parsed := flag.NewFlagSet("gofer", flag.ContinueOnError)
	result := &Gofer{}
	result.SetFlags(parsed)
	if err := parsed.Parse(args); err != nil {
		return nil, err
	}
	return result, nil
}

// goferForTransportTest uses the production re-exec override construction and
// flag parsing to carry ordinaryDirectFS without assigning it in the test.
func goferForTransportTest(t *testing.T, rootFD int, ordinary bool) *Gofer {
	t.Helper()
	g := &Gofer{devRootFD: rootFD}
	overrides := goferReexecOverrides(g, ordinary, extension.GoferPrepareResult{})
	flags := flag.NewFlagSet("gofer", flag.ContinueOnError)
	g.SetFlags(flags)
	oldArgs := os.Args
	os.Args = []string{"runsc", "gofer"}
	args := sandboxsetup.PrepareArgs(g.Name(), flags, overrides)
	os.Args = oldArgs
	result, err := parseGoferTransport(args[2:])
	if err != nil {
		t.Fatalf("parsing re-exec overrides failed: %v", err)
	}
	if result.ordinaryDirectFS != ordinary {
		t.Fatalf("transport decision = %t, want %t", result.ordinaryDirectFS, ordinary)
	}
	t.Logf("TRANSPORT OVERRIDE ordinary=%t parsed=%t", ordinary, result.ordinaryDirectFS)
	return result
}

// TestGoferChrootPreservesRenderOnlyDonation checks confinement and the
// production decision transport using an original-context worker.
func TestGoferChrootPreservesRenderOnlyDonation(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("mount test requires root")
	}
	startOriginalWorker := true
	serverSock, clientSock, err := unet.SocketPair(false)
	if err != nil {
		t.Fatalf("SocketPair() failed: %v", err)
	}
	workerReady := make(chan error, 1)
	workerStart := make(chan struct{})
	workerResult := make(chan chrootWorkerResult, 1)
	var confinedRoot string
	var confinedRootFD int
	startWorker := func() {
		go func() {
			runtime.LockOSThread()
			if err := unix.Unshare(unix.CLONE_FS); err != nil {
				workerReady <- err
				workerResult <- chrootWorkerResult{markerErr: fmt.Errorf("unsharing worker filesystem context: %w", err), donated: -2}
				return
			}
			workerReady <- nil
			<-workerStart
			if !startOriginalWorker {
				if err := unix.Fchdir(confinedRootFD); err != nil {
					workerResult <- chrootWorkerResult{markerErr: err, donated: -2}
					return
				}
				if err := unix.Chroot("."); err != nil {
					workerResult <- chrootWorkerResult{markerErr: err, donated: -2}
					return
				}
			}
			_, markerErr := os.Stat("/marker")
			if markerErr == nil {
				workerResult <- chrootWorkerResult{markerErr: nil, donated: -2}
				return
			}
			client, _, donated, err := lisafs.NewClient(clientSock)
			if donated >= 0 {
				_ = unix.Close(donated)
			}
			if err != nil {
				workerResult <- chrootWorkerResult{markerErr: markerErr, clientErr: err, donated: donated}
				return
			}
			client.Close()
			workerResult <- chrootWorkerResult{markerErr: markerErr, donated: donated}
		}()
	}
	if startOriginalWorker {
		startWorker()
		if err := <-workerReady; err != nil {
			t.Fatalf("unsharing worker filesystem context failed: %v", err)
		}
	}
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
		runtime.UnlockOSThread()
		t.Skipf("cannot create a mount namespace: %v", err)
	}
	if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
		t.Skipf("cannot make the mount namespace private: %v", err)
	}
	oldRootFD, err := unix.Open("/", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("opening the original root failed: %v", err)
	}
	defer func() {
		if err := unix.Fchdir(oldRootFD); err != nil {
			t.Errorf("restoring the original working directory failed: %v", err)
		} else if err := unix.Chroot("."); err != nil {
			t.Errorf("restoring the original root failed: %v", err)
		}
		_ = unix.Close(oldRootFD)
	}()
	hostDev := t.TempDir()
	if err := os.MkdirAll(filepath.Join(hostDev, "dri"), 0755); err != nil {
		t.Fatalf("MkdirAll(host dri) failed: %v", err)
	}
	if err := unix.Mknod(filepath.Join(hostDev, "dri/renderD128"), unix.S_IFCHR|0600, int(unix.Mkdev(226, 128))); err != nil {
		if err == unix.EPERM {
			t.Skip("creating device nodes requires host root")
		}
		t.Fatalf("Mknod(renderD128) failed: %v", err)
	}
	if err := unix.Mount(hostDev, "/dev", "", unix.MS_BIND, ""); err != nil {
		t.Skipf("binding fake /dev failed: %v", err)
	}
	sysfs := writeGoferLifecycleNvidiaSysfs(t)
	if err := unix.Mount(sysfs, "/sys", "", unix.MS_BIND, ""); err != nil {
		t.Skipf("binding fake /sys failed: %v", err)
	}
	spec := &specs.Spec{
		Root:    &specs.Root{Path: "/"},
		Process: &specs.Process{Env: []string{"NVIDIA_DRIVER_CAPABILITIES=all"}},
		Linux: &specs.Linux{Devices: []specs.LinuxDevice{
			{Path: "/dev/dri/renderD128", Type: "c", Major: 226, Minor: 128},
			{Path: "/dev/nvidia1", Type: "p"},
		}},
	}
	conf := &config.Config{DirectFS: true, NVProxy: true, NVProxyAllowedDriverCapabilities: "display"}
	ordinary, err := sandboxsetup.DevGoferNeedsOrdinaryDirectFS(spec, conf)
	if err != nil {
		t.Fatalf("DevGoferNeedsOrdinaryDirectFS() before chroot failed: %v", err)
	}
	if ordinary {
		t.Fatal("verified render-only setup selected ordinary DirectFS before chroot")
	}
	if err := unix.Unmount("/sys", unix.MNT_DETACH); err != nil {
		t.Fatalf("unmounting fake /sys failed: %v", err)
	}
	if err := unix.Unmount("/dev", unix.MNT_DETACH); err != nil {
		t.Fatalf("unmounting fake /dev failed: %v", err)
	}
	privateRoot := t.TempDir()
	if err := os.MkdirAll(filepath.Join(privateRoot, "dri"), 0755); err != nil {
		t.Fatalf("MkdirAll(private dri) failed: %v", err)
	}
	if err := os.WriteFile(filepath.Join(privateRoot, "dri/renderD128"), []byte("render"), 0644); err != nil {
		t.Fatalf("WriteFile(private renderD128) failed: %v", err)
	}
	rootFD, err := unix.Open(privateRoot, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("opening private root failed: %v", err)
	}
	defer unix.Close(rootFD)
	confinedRoot = t.TempDir()
	if err := os.Mkdir(filepath.Join(confinedRoot, "dev"), 0755); err != nil {
		t.Fatalf("Mkdir(confined dev) failed: %v", err)
	}
	if err := os.WriteFile(filepath.Join(confinedRoot, "marker"), nil, 0644); err != nil {
		t.Fatalf("WriteFile(marker) failed: %v", err)
	}
	confinedRootFD, err = unix.Open(confinedRoot, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("opening confined root failed: %v", err)
	}
	defer unix.Close(confinedRootFD)
	serverFD, err := serverSock.Release()
	if err != nil {
		clientSock.Close()
		serverSock.Close()
		t.Fatalf("serverSock.Release() failed: %v", err)
	}
	g := goferForTransportTest(t, rootFD, ordinary)
	cfgs := []connectionConfig{{ioFD: serverFD, mountPath: "/dev", devGofer: true}}
	if err := unix.Chroot(confinedRoot); err != nil {
		t.Fatalf("Chroot(confined root) failed: %v", err)
	}
	if err := unix.Chdir("/"); err != nil {
		t.Fatalf("Chdir(/) failed: %v", err)
	}
	if _, err := os.Stat("/marker"); err != nil {
		t.Fatalf("confined caller cannot see /marker: %v", err)
	}
	if !startOriginalWorker {
		startWorker()
		if err := <-workerReady; err != nil {
			t.Fatalf("unsharing worker filesystem context failed: %v", err)
		}
	}
	serveDone := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		if err := unix.Unshare(unix.CLONE_FS); err != nil {
			_ = unix.Close(serverFD)
			serveDone <- fmt.Errorf("server cannot unshare filesystem context: %v", err)
			return
		}
		if err := unix.Fchdir(confinedRootFD); err != nil {
			_ = unix.Close(serverFD)
			serveDone <- fmt.Errorf("server cannot enter the confined root: %v", err)
			return
		}
		if err := unix.Chroot("."); err != nil {
			_ = unix.Close(serverFD)
			serveDone <- fmt.Errorf("server cannot confine its root: %v", err)
			return
		}
		if _, err := os.Stat("/marker"); err != nil {
			_ = unix.Close(serverFD)
			serveDone <- fmt.Errorf("confined server cannot see /marker: %v", err)
			return
		}
		if status := g.serve(spec, conf, cfgs, filter.HostFSReadOnly, false, 0, 0, 0, 0, nil, false); status != 0 {
			serveDone <- fmt.Errorf("Gofer.serve() returned status %d, want 0", status)
			return
		}
		serveDone <- nil
	}()
	close(workerStart)
	var result chrootWorkerResult
	select {
	case result = <-workerResult:
	case <-time.After(10 * time.Second):
		_ = clientSock.Close()
		t.Fatal("original-context worker did not finish")
	}
	t.Logf("ORIGINAL CONTEXT MARKER err=%v donated=%d", result.markerErr, result.donated)
	if result.markerErr == nil {
		_ = clientSock.Close()
		t.Error("original-context worker saw the confined marker, want ENOENT")
	} else {
		if !errors.Is(result.markerErr, unix.ENOENT) {
			t.Errorf("original-context worker marker error = %v, want ENOENT", result.markerErr)
		}
		if result.clientErr != nil {
			t.Errorf("original-context LISAFS client failed: %v", result.clientErr)
		}
		if result.donated >= 0 {
			t.Errorf("render-only chroot donated ordinary directory FD %d, want -1", result.donated)
		}
	}
	select {
	case err := <-serveDone:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("gofer server did not stop after its client closed")
	}
}

// TestPrepareRenderHookStorageLockForReexec checks that the ownership lock
// remains open across the gofer's capability-dropping re-exec.
func TestPrepareRenderHookStorageLockForReexec(t *testing.T) {
	lock, err := os.OpenFile(filepath.Join(t.TempDir(), "render-hook.lock"), os.O_RDWR|os.O_CREATE|unix.O_CLOEXEC, 0600)
	if err != nil {
		t.Fatalf("OpenFile(storage lock) failed: %v", err)
	}
	defer lock.Close()
	if err := prepareRenderHookStorageLockForReexec(lock); err != nil {
		t.Fatalf("prepareRenderHookStorageLockForReexec() failed: %v", err)
	}
	flags, _, errno := unix.RawSyscall(unix.SYS_FCNTL, lock.Fd(), unix.F_GETFD, 0)
	if errno != 0 {
		t.Fatalf("getting storage lock flags failed: %v", errno)
	}
	if flags&unix.FD_CLOEXEC != 0 {
		t.Error("storage lock still has CLOEXEC after re-exec preparation")
	}
}

// TestGoferReexecOrdinaryDirectFSMutation checks that removing the production
// donation override selects false, corrupting it is detected, and restoring it
// selects true.
func TestGoferReexecOrdinaryDirectFSMutation(t *testing.T) {
	for _, kind := range []string{"remove", "corrupt"} {
		g := &Gofer{}
		overrides := goferReexecOverrides(g, true, extension.GoferPrepareResult{})
		if kind == "remove" {
			delete(overrides, "dev-gofer-ordinary-directfs")
		} else {
			overrides["dev-gofer-ordinary-directfs"] = "not-bool"
		}
		flags := flag.NewFlagSet("gofer", flag.ContinueOnError)
		g.SetFlags(flags)
		oldArgs := os.Args
		os.Args = []string{"runsc", "gofer"}
		args := sandboxsetup.PrepareArgs(g.Name(), flags, overrides)
		os.Args = oldArgs
		result, err := parseGoferTransport(args[2:])
		if kind == "remove" {
			if err != nil {
				t.Fatalf("parsing after removing override failed: %v", err)
			}
			if result.ordinaryDirectFS {
				t.Error("removed override produced ordinary=true, want false")
			}
			t.Logf("TRANSPORT DEFAULT kind=remove parsed=%t", result.ordinaryDirectFS)
			continue
		}
		if err == nil {
			t.Fatal("corrupt override parsed without an error")
		}
		t.Logf("TRANSPORT MUTATION kind=corrupt err=%v", err)
	}
	restored := goferForTransportTest(t, -1, true)
	if !restored.ordinaryDirectFS {
		t.Fatal("restored override produced ordinary=false")
	}
	t.Log("TRANSPORT RESTORE ordinary=true")
}
