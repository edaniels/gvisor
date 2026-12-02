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
	"path"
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
// initialization or another caller's wait blocks. Initialization is best-effort
// because the main socket carries every RPC when channels are unavailable.
func (g *GoferClient) startChannels(ctx context.Context) error {
	ctx.UninterruptibleSleepStart()
	defer ctx.UninterruptibleSleepFinish()
	g.channelsMu.Lock()
	defer g.channelsMu.Unlock()
	if g.channelsStarted {
		return nil
	}
	// Channel setup is best-effort. The main socket handles every RPC when
	// initialization fails, so no retry or extra channel allocation is needed.
	_ = g.clientFD.Client().StartChannels()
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
	client := g.clientFD.Client()
	openFDID, donatedFD, err := g.clientFD.OpenAt(ctx, unix.O_RDONLY)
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

// controlFDForPath returns an inert control FD and the RPC identity for relpath.
func (g *GoferClient) controlFDForPath(ctx context.Context, relpath string) (lisafs.ClientFD, lisafs.Statx, error) {
	if err := g.startChannels(ctx); err != nil {
		return lisafs.ClientFD{}, lisafs.Statx{}, fmt.Errorf("starting dev gofer channels: %w", err)
	}
	pathComponents := make([]string, 0, 1)
	for pit := fspath.Parse(relpath).Begin; pit.Ok(); pit = pit.Next() {
		pathComponents = append(pathComponents, pit.String())
	}
	status, inodes, err := g.clientFD.WalkMultiple(ctx, pathComponents)
	if err != nil {
		return lisafs.ClientFD{}, lisafs.Statx{}, err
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
		return lisafs.ClientFD{}, lisafs.Statx{}, linuxerr.ENOENT
	}
	lastInode := inodes[numInodes-1]
	childFD := client.NewFD(lastInode.ControlFD)
	return childFD, lastInode.Stat, nil
}

// statPathForDirectFS returns the RPC identity for relpath without retaining a
// live device instance. Partial walks return ENOENT.
func (g *GoferClient) statPathForDirectFS(ctx context.Context, relpath string) (lisafs.Statx, error) {
	pathComponents := make([]string, 0, 1)
	for pit := fspath.Parse(relpath).Begin; pit.Ok(); pit = pit.Next() {
		pathComponents = append(pathComponents, pit.String())
	}
	stats, err := g.clientFD.WalkStat(ctx, pathComponents)
	if err != nil {
		return lisafs.Statx{}, err
	}
	if len(stats) != len(pathComponents) {
		return lisafs.Statx{}, linuxerr.ENOENT
	}
	return stats[len(stats)-1], nil
}

// deviceIdentityMatchesRPC reports whether st is the same object as rpcStat.
func deviceIdentityMatchesRPC(st *unix.Stat_t, rpcStat *lisafs.Statx) bool {
	return st.Ino == rpcStat.Ino &&
		st.Mode&0xffff == uint32(rpcStat.Mode) &&
		uint32(unix.Major(st.Dev)) == rpcStat.DevMajor &&
		uint32(unix.Minor(st.Dev)) == rpcStat.DevMinor &&
		uint32(unix.Major(st.Rdev)) == rpcStat.RdevMajor &&
		uint32(unix.Minor(st.Rdev)) == rpcStat.RdevMinor
}

// openDirectFSIfCompatible opens relpath through hostFD and returns the FD only
// when its identity matches the RPC path before and after the open.
func openDirectFSIfCompatible(hostFD int, relpath string, flags uint32, rpcStat lisafs.Statx) (int, bool) {
	var pathStat unix.Stat_t
	if err := unix.Fstatat(hostFD, relpath, &pathStat, unix.AT_SYMLINK_NOFOLLOW); err != nil || !deviceIdentityMatchesRPC(&pathStat, &rpcStat) {
		return -1, false
	}
	fd, err := unix.Openat(hostFD, relpath, int(flags|unix.O_NOFOLLOW), 0)
	if err != nil {
		return -1, false
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return -1, false
	}
	if !deviceIdentityMatchesRPC(&st, &rpcStat) {
		_ = unix.Close(fd)
		return -1, false
	}
	return fd, true
}

var unpreparedDirectFSOpenat = unix.Openat

// openUnpreparedDirectFS opens a path absent from the private tree only when
// the opened FD retains the pre-open object identity and mount-root provenance.
func openUnpreparedDirectFS(hostFD int, relpath string, flags uint32) (int, error) {
	var st unix.Statx_t
	if err := unix.Statx(hostFD, relpath, unix.AT_SYMLINK_NOFOLLOW|unix.AT_NO_AUTOMOUNT, unix.STATX_BASIC_STATS|unix.STATX_MNT_ID, &st); err != nil {
		return 0, err
	}
	if st.Mode&unix.S_IFMT == unix.S_IFCHR && st.Attributes&unix.STATX_ATTR_MOUNT_ROOT == 0 {
		return 0, linuxerr.ENOENT
	}
	fd, err := unpreparedDirectFSOpenat(hostFD, relpath, int(flags|unix.O_NOFOLLOW), 0)
	if err != nil {
		return 0, err
	}
	var opened unix.Statx_t
	if err := unix.Statx(fd, "", unix.AT_EMPTY_PATH, unix.STATX_BASIC_STATS|unix.STATX_MNT_ID, &opened); err != nil {
		_ = unix.Close(fd)
		return 0, err
	}
	if opened.Mode != st.Mode ||
		opened.Ino != st.Ino ||
		opened.Dev_major != st.Dev_major || opened.Dev_minor != st.Dev_minor ||
		opened.Rdev_major != st.Rdev_major || opened.Rdev_minor != st.Rdev_minor ||
		opened.Attributes&unix.STATX_ATTR_MOUNT_ROOT != st.Attributes&unix.STATX_ATTR_MOUNT_ROOT {
		_ = unix.Close(fd)
		return 0, linuxerr.ENOENT
	}
	return fd, nil
}

// isDRMRenderNodePath reports whether relpath names a render node after
// lexical normalization.
func isDRMRenderNodePath(relpath string) bool {
	return strings.HasPrefix(path.Clean(relpath), "dri/renderD")
}

// OpenAt opens the device file at /dev/{relpath} on the gofer.
func (g *GoferClient) OpenAt(ctx context.Context, relpath string, flags uint32) (int, error) {
	flags &= unix.O_ACCMODE
	directFS := g.hostFD >= 0 && !isDRMRenderNodePath(relpath)
	if directFS && g.direntFD >= 0 {
		return unix.Openat(g.hostFD, relpath, int(flags|unix.O_NOFOLLOW), 0)
	}
	if directFS {
		rpcStat, err := g.statPathForDirectFS(ctx, relpath)
		if err != nil {
			if linuxerr.Equals(linuxerr.ENOENT, err) {
				return openUnpreparedDirectFS(g.hostFD, relpath, flags)
			}
			return 0, err
		}
		if hostFD, ok := openDirectFSIfCompatible(g.hostFD, relpath, flags, rpcStat); ok {
			return hostFD, nil
		}
	}
	childFD, _, err := g.controlFDForPath(ctx, relpath)
	if err != nil {
		if directFS && linuxerr.Equals(linuxerr.ENOENT, err) {
			return openUnpreparedDirectFS(g.hostFD, relpath, flags)
		}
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
	flags &= unix.O_ACCMODE
	directFS := g.hostFD >= 0 && !isDRMRenderNodePath(relpath)
	if directFS && g.direntFD >= 0 {
		return unix.Openat(g.hostFD, relpath, int(flags|unix.O_NOFOLLOW), 0)
	}
	if directFS {
		rpcStat, err := g.statPathForDirectFS(ctx, relpath)
		if err != nil {
			if linuxerr.Equals(linuxerr.ENOENT, err) {
				return openUnpreparedDirectFS(g.hostFD, relpath, flags)
			}
			return 0, err
		}
		if hostFD, ok := openDirectFSIfCompatible(g.hostFD, relpath, flags, rpcStat); ok {
			return hostFD, nil
		}
	}
	childFD, _, err := g.controlFDForPath(ctx, relpath)
	if err != nil {
		if directFS && linuxerr.Equals(linuxerr.ENOENT, err) {
			return openUnpreparedDirectFS(g.hostFD, relpath, flags)
		}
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
