// Copyright 2021 The gVisor Authors.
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

package lisafs_test

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/lisafs"
	"gvisor.dev/gvisor/pkg/lisafs/testsuite"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/unet"
	"gvisor.dev/gvisor/runsc/config"
	"gvisor.dev/gvisor/runsc/gofer/fs"
)

// Note that these are not supposed to be extensive or robust tests. These unit
// tests provide a sanity check that all RPCs at least work in obvious ways.

func init() {
	log.SetLevel(log.Debug)
	if err := fs.OpenProcSelfFD("/proc/self/fd"); err != nil {
		panic(err)
	}
}

// tester implements testsuite.Tester.
type tester struct {
	inodeNumbers config.InodeNumbers
}

// NewConnImpl implements testsuite.Tester.NewServer.
func (tr tester) NewConnImpl(t *testing.T) lisafs.ConnectionImpl {
	return fs.NewConnectionImpl(&fs.Config{InodeNumbers: tr.inodeNumbers})
}

// LinkSupported implements testsuite.Tester.LinkSupported.
func (tester) LinkSupported() bool {
	return true
}

// SetUserGroupIDSupported implements testsuite.Tester.SetUserGroupIDSupported.
func (tester) SetUserGroupIDSupported() bool {
	return true
}

// BindSupported implements testsuite.Tester.BindSupported.
func (tester) BindSupported() bool {
	// In some test environments, the mount path is really large and bind(2)
	// fails with EINVAL if the path length >= 108.
	return false
}

func TestFSGofer(t *testing.T) {
	for _, mode := range []config.InodeNumbers{config.InodeNumbersPassthrough, config.InodeNumbersVirtual} {
		t.Run(mode.String(), func(t *testing.T) {
			testsuite.RunAllLocalFSTests(t, tester{inodeNumbers: mode})
		})
	}
}

// TestDevGoferRootFDMessages checks that a private dev-gofer connection
// advertises only the operations needed to enumerate, open and read devices.
func TestDevGoferRootFDMessages(t *testing.T) {
	impl := fs.NewConnectionImplWithRootFD(&fs.Config{}, 0)
	got := impl.SupportedMessages()
	for _, tc := range []struct {
		name string
		mid  lisafs.MID
		want bool
	}{
		{name: "open", mid: lisafs.OpenAt, want: true},
		{name: "walk", mid: lisafs.Walk, want: true},
		{name: "getdents", mid: lisafs.Getdents64, want: true},
		{name: "open create", mid: lisafs.OpenCreateAt},
		{name: "set stat", mid: lisafs.SetStat},
		{name: "write", mid: lisafs.PWrite},
		{name: "mkdir", mid: lisafs.MkdirAt},
		{name: "allocate", mid: lisafs.FAllocate},
		{name: "connect", mid: lisafs.Connect},
		{name: "bind", mid: lisafs.BindAt},
		{name: "set xattr", mid: lisafs.FSetXattr},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := slices.Contains(got, tc.mid); got != tc.want {
				t.Errorf("SupportedMessages contains %v = %t, want %t", tc.mid, got, tc.want)
			}
		})
	}
}

// TestRootFDDoesNotDonateHostFD checks that a private root connection uses
// RPCs even when path-backed connections enable DirectFS donation.
func TestRootFDDoesNotDonateHostFD(t *testing.T) {
	rootFD, err := unix.Open(t.TempDir(), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("opening private root failed: %v", err)
	}
	defer unix.Close(rootFD)
	serverSock, clientSock, err := unet.SocketPair(false)
	if err != nil {
		t.Fatalf("unet.SocketPair() failed: %v", err)
	}
	server := lisafs.NewServer()
	impl := fs.NewConnectionImplWithRootFD(&fs.Config{DonateMountPointFD: true}, rootFD)
	conn, err := server.CreateConnection(serverSock, "/missing", fs.ConnectionOpts(false), impl)
	if err != nil {
		clientSock.Close()
		serverSock.Close()
		t.Fatalf("CreateConnection() failed: %v", err)
	}
	server.StartConnection(conn)
	client, devInode, hostFD, err := lisafs.NewClient(clientSock)
	if err != nil {
		t.Fatalf("NewClient() failed: %v", err)
	}
	rootClientFD := client.NewFD(devInode.ControlFD)
	openFDID, openHostFD, openErr := rootClientFD.OpenAt(context.Background(), unix.O_RDONLY)
	if openHostFD >= 0 {
		unix.Close(openHostFD)
	}
	if openErr == nil {
		client.CloseFD(context.Background(), openFDID, false /* flush */)
	}
	client.Close()
	server.Wait()
	server.Destroy()
	if hostFD >= 0 {
		unix.Close(hostFD)
		t.Errorf("NewClient() donated hostFD=%d for a private root, want -1", hostFD)
	}
	if openErr != nil {
		t.Fatalf("OpenAt(private root) failed: %v", openErr)
	}
	if openHostFD >= 0 {
		t.Errorf("OpenAt(private root) donated hostFD=%d, want -1", openHostFD)
	}
}

func TestMountRejectDirOrSymlinkRoot(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, []byte("hello"), 0644); err != nil {
		t.Fatalf("os.WriteFile(%q) failed: %v", file, err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(file, link); err != nil {
		t.Fatalf("os.Symlink(%q, %q) failed: %v", file, link, err)
	}
	dangling := filepath.Join(dir, "dangling")
	if err := os.Symlink(filepath.Join(dir, "missing"), dangling); err != nil {
		t.Fatalf("os.Symlink(missing, %q) failed: %v", dangling, err)
	}
	fifo := filepath.Join(dir, "fifo")
	if err := unix.Mkfifo(fifo, 0644); err != nil {
		t.Fatalf("unix.Mkfifo(%q) failed: %v", fifo, err)
	}

	for _, tc := range []struct {
		name    string
		path    string
		reject  bool
		donate  bool
		wantErr error
	}{
		{name: "reject dir", path: dir, reject: true, donate: true, wantErr: unix.EPERM},
		{name: "reject symlink", path: link, reject: true, donate: true, wantErr: unix.EPERM},
		{name: "reject dangling symlink", path: dangling, reject: true, donate: true, wantErr: unix.EPERM},
		{name: "allow regular file", path: file, reject: true, donate: true},
		{name: "allow fifo", path: fifo, reject: true},
		{name: "dir when not rejecting", path: dir, reject: false},
		{name: "symlink when not rejecting", path: link, reject: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			serverSock, clientSock, err := unet.SocketPair(false)
			if err != nil {
				t.Fatalf("unet.SocketPair() failed: %v", err)
			}
			server := lisafs.NewServer()
			impl := fs.NewConnectionImpl(&fs.Config{
				DonateMountPointFD:     tc.donate,
				RejectDirOrSymlinkRoot: tc.reject,
			})
			conn, err := server.CreateConnection(serverSock, tc.path, fs.ConnectionOpts(false), impl)
			if err != nil {
				clientSock.Close()
				serverSock.Close()
				t.Fatalf("CreateConnection() failed: %v", err)
			}
			server.StartConnection(conn)

			client, _, hostFD, err := lisafs.NewClient(clientSock)
			if hostFD >= 0 {
				_ = unix.Close(hostFD)
			}
			if client != nil {
				client.Close()
			}
			server.Wait()
			server.Destroy()

			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("NewClient(%q) err = %v, want %v", tc.path, err, tc.wantErr)
				}
				if hostFD >= 0 {
					t.Errorf("NewClient(%q) donated hostFD=%d on error, want -1", tc.path, hostFD)
				}
				return
			}
			if err != nil {
				t.Fatalf("NewClient(%q) failed: %v", tc.path, err)
			}
			if tc.donate && hostFD < 0 {
				t.Errorf("NewClient(%q) hostFD=%d with DonateMountPointFD=true, want >= 0", tc.path, hostFD)
			}
		})
	}
}
