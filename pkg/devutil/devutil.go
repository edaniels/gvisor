// Copyright 2023 The gVisor Authors.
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

// Package devutil provides device specific utilities.
package devutil

import (
	"fmt"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/fspath"
	"gvisor.dev/gvisor/pkg/fsutil"
	"gvisor.dev/gvisor/pkg/lisafs"
	"gvisor.dev/gvisor/pkg/unet"
)

// GoferClient is the lisafs client for the /dev gofer connection.
type GoferClient struct {
	clientFD lisafs.ClientFD
	hostFD   int
	direntFD int
	contName string

	channelsMu sync.Mutex

	// +checklocks:channelsMu
	channelsStarted bool
}

// NewGoferClient establishes the LISAFS connection to the dev gofer server.
// It takes ownership of fd. contName is the owning container name.
func NewGoferClient(ctx context.Context, contName string, fd int) (*GoferClient, error) {
	ctx.UninterruptibleSleepStart()
	defer ctx.UninterruptibleSleepFinish()

	sock, err := unet.NewSocket(fd)
	if err != nil {
		ctx.Warningf("failed to create socket for dev gofer client: %v", err)
		return nil, err
	}
	client, devInode, devHostFD, err := lisafs.NewClient(sock)
	if err != nil {
		ctx.Warningf("failed to create dev gofer client: %v", err)
		return nil, err
	}
	direntFD := -1
	if devHostFD >= 0 {
		var st unix.Stat_t
		if err := unix.Fstat(devHostFD, &st); err == nil && st.Ino == devInode.Stat.Ino && uint32(unix.Major(st.Dev)) == devInode.Stat.DevMajor && uint32(unix.Minor(st.Dev)) == devInode.Stat.DevMinor {
			direntFD = devHostFD
		}
	}
	return &GoferClient{
		clientFD: client.NewFD(devInode.ControlFD),
		hostFD:   devHostFD,
		direntFD: direntFD,
		contName: contName,
	}, nil
}

// Close closes the LISAFS connection.
func (g *GoferClient) Close() {
	// Close the connection to the server. This implicitly closes all FDs.
	g.clientFD.Client().Close()
	if g.hostFD >= 0 {
		_ = unix.Close(g.hostFD)
	}
}

// ContainerName returns the name of the container that owns this gofer.
func (g *GoferClient) ContainerName() string {
	return g.contName
}

// startChannels initializes channels on the first RPC rather than for clients
// that only open devices through a donated host FD. Every caller sleeps while
// initialization or another caller's wait blocks. Failed initialization can be
// retried by a later caller while successful initialization is cached.
func (g *GoferClient) startChannels(ctx context.Context) error {
	ctx.UninterruptibleSleepStart()
	defer ctx.UninterruptibleSleepFinish()
	g.channelsMu.Lock()
	defer g.channelsMu.Unlock()
	if g.channelsStarted {
		return nil
	}
	if err := g.clientFD.Client().StartChannels(); err != nil {
		return err
	}
	g.channelsStarted = true
	return nil
}

// DirentNames returns names of all the dirents for /dev on the gofer.
func (g *GoferClient) DirentNames(ctx context.Context) ([]string, error) {
	if g.direntFD >= 0 {
		return fsutil.DirentNames(g.direntFD)
	}
	if err := g.startChannels(ctx); err != nil {
		return nil, fmt.Errorf("starting dev gofer channels: %w", err)
	}
	return readDirentNames(ctx, g.clientFD)
}

// DirentNamesAt returns names of all the dirents for /dev/{relpath} on the
// gofer. It returns EINVAL for an absolute path or a path containing "..",
// ENOENT if relpath cannot be walked, and ENOTDIR if the final inode is not a
// directory.
func (g *GoferClient) DirentNamesAt(ctx context.Context, relpath string) ([]string, error) {
	if relpath == "" {
		return g.DirentNames(ctx)
	}
	parsedPath := fspath.Parse(relpath)
	if parsedPath.Absolute {
		return nil, linuxerr.EINVAL
	}
	pathComponents := make([]string, 0, 1)
	for pit := parsedPath.Begin; pit.Ok(); pit = pit.Next() {
		if pit.String() == ".." {
			return nil, linuxerr.EINVAL
		}
		pathComponents = append(pathComponents, pit.String())
	}
	if err := g.startChannels(ctx); err != nil {
		return nil, fmt.Errorf("starting dev gofer channels: %w", err)
	}
	status, inodes, err := g.clientFD.WalkMultiple(ctx, pathComponents)
	if err != nil {
		return nil, fmt.Errorf("failed to walk %q from dev gofer FD: %w", relpath, err)
	}
	client := g.clientFD.Client()
	for i := range len(inodes) - 1 {
		tmpFD := client.NewFD(inodes[i].ControlFD)
		tmpFD.Close(ctx, false /* flush */)
	}
	if status != lisafs.WalkSuccess {
		if len(inodes) != 0 {
			lastFD := client.NewFD(inodes[len(inodes)-1].ControlFD)
			lastFD.Close(ctx, true /* flush */)
		}
		return nil, linuxerr.ENOENT
	}
	lastInode := inodes[len(inodes)-1]
	childFD := client.NewFD(lastInode.ControlFD)
	defer client.CloseFD(ctx, childFD.ID(), false /* flush */)
	if lastInode.Stat.Mode&unix.S_IFMT != unix.S_IFDIR {
		return nil, linuxerr.ENOTDIR
	}
	return readDirentNames(ctx, childFD)
}

// readDirentNames returns the names of all dirents in clientFD.
func readDirentNames(ctx context.Context, clientFD lisafs.ClientFD) ([]string, error) {
	client := clientFD.Client()
	openFDID, donatedFD, err := clientFD.OpenAt(ctx, unix.O_RDONLY)
	if err != nil {
		return nil, fmt.Errorf("failed to open dev from gofer: %v", err)
	}
	if donatedFD >= 0 {
		_ = unix.Close(donatedFD)
	}
	defer client.CloseFD(ctx, openFDID, true /* flush */)
	openFD := client.NewFD(openFDID)
	const count = int32(64 * 1024)
	var names []string
	for {
		dirents, err := openFD.Getdents64(ctx, count)
		if err != nil {
			return nil, fmt.Errorf("Getdents64 RPC failed: %v", err)
		}
		if len(dirents) == 0 {
			break
		}
		for i := range dirents {
			names = append(names, string(dirents[i].Name))
		}
	}
	return names, nil
}

// controlFDForPath returns an inert control FD for relpath.
func (g *GoferClient) controlFDForPath(ctx context.Context, relpath string) (lisafs.ClientFD, error) {
	if err := g.startChannels(ctx); err != nil {
		return lisafs.ClientFD{}, fmt.Errorf("starting dev gofer channels: %w", err)
	}
	pathComponents := make([]string, 0, 1)
	for pit := fspath.Parse(relpath).Begin; pit.Ok(); pit = pit.Next() {
		pathComponents = append(pathComponents, pit.String())
	}
	status, inodes, err := g.clientFD.WalkMultiple(ctx, pathComponents)
	if err != nil {
		return lisafs.ClientFD{}, err
	}
	client := g.clientFD.Client()
	numInodes := len(inodes)
	for i := range numInodes - 1 {
		tmpFD := client.NewFD(inodes[i].ControlFD)
		tmpFD.Close(ctx, false /* flush */)
	}
	if status != lisafs.WalkSuccess {
		if numInodes != 0 {
			lastFD := client.NewFD(inodes[numInodes-1].ControlFD)
			lastFD.Close(ctx, true /* flush */)
		}
		return lisafs.ClientFD{}, linuxerr.ENOENT
	}
	childFD := client.NewFD(inodes[numInodes-1].ControlFD)
	return childFD, nil
}

// OpenAt opens the device file at /dev/{relpath} on the gofer.
func (g *GoferClient) OpenAt(ctx context.Context, relpath string, flags uint32) (int, error) {
	flags &= unix.O_ACCMODE | unix.O_NONBLOCK
	if g.hostFD >= 0 && !strings.HasPrefix(relpath, "dri/renderD") {
		return unix.Openat(g.hostFD, relpath, int(flags|unix.O_NOFOLLOW), 0)
	}
	childFD, err := g.controlFDForPath(ctx, relpath)
	if err != nil {
		return 0, err
	}
	client := g.clientFD.Client()
	childOpenFD, childHostFD, err := childFD.OpenAt(ctx, flags)
	if err != nil {
		client.CloseFD(ctx, childFD.ID(), true /* flush */)
		return 0, err
	}
	client.CloseFD(ctx, childFD.ID(), false /* flush */)
	client.CloseFD(ctx, childOpenFD, true /* flush */)
	return childHostFD, nil
}

// OpenAtWithDeferredClose opens the device file at /dev/{relpath} on the
// gofer and queues its server-side close for a later batch flush.
func (g *GoferClient) OpenAtWithDeferredClose(ctx context.Context, relpath string, flags uint32) (int, error) {
	flags &= unix.O_ACCMODE | unix.O_NONBLOCK
	if g.hostFD >= 0 && !strings.HasPrefix(relpath, "dri/renderD") {
		return unix.Openat(g.hostFD, relpath, int(flags|unix.O_NOFOLLOW), 0)
	}
	childFD, err := g.controlFDForPath(ctx, relpath)
	if err != nil {
		return 0, err
	}
	client := g.clientFD.Client()
	childOpenFD, childHostFD, err := childFD.OpenAt(ctx, flags)
	if err != nil {
		client.CloseFD(ctx, childFD.ID(), true /* flush */)
		return 0, err
	}
	client.CloseFD(ctx, childFD.ID(), false /* flush */)
	client.CloseFD(ctx, childOpenFD, false /* flush */)
	return childHostFD, nil
}

// FlushCloses closes server-side FDs queued by OpenAtWithDeferredClose.
func (g *GoferClient) FlushCloses(ctx context.Context) error {
	return g.clientFD.Client().FlushCloses(ctx)
}

// GoferClientProvider provides a GoferClient for a given container.
type GoferClientProvider interface {
	GetDevGoferClient(contName string) *GoferClient
}
