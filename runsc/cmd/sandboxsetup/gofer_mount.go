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

package sandboxsetup

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"

	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/sentry/devices/nvproxy/nvconf"
	"gvisor.dev/gvisor/pkg/unet"
	"gvisor.dev/gvisor/runsc/cmd/util"
	"gvisor.dev/gvisor/runsc/config"
	"gvisor.dev/gvisor/runsc/specutils"
)

// ProcFDBindMount is the path where /proc/self/fd is bind-mounted inside the
// gofer's mount tree. Redhat distros don't allow bind-mounts in /proc/self
// directories due to SELinux rules.
const ProcFDBindMount = "/proc/fs"

// vfioPathDir is the directory containing VFIO device nodes.
const vfioPathDir = "/dev/vfio"

// MountOpener is used in two cases:
//
// (1) when the gofer process cannot access a mount source directly (e.g.
// due to permission restrictions in a user namespace). In this case, the
// returned file is just the opened mount source.
//
// (2) when the mount is id-mapped, which the gofer process cannot configure
// on its own. In this case, the returned file is an open_tree() detached mount
// point which has had the requested id mapping configured using mount_setattr().
//
// The caller is responsible for closing the returned file.
//
// If nil, the current process opens mount sources itself.
type MountOpener func(m *specs.Mount, flags uint32) (*os.File, error)

// DevGoferRoot identifies the private device filesystem and the mount that
// backs it. FD refers to its dev directory and does not change when OCI mounts
// are installed in the container root.
type DevGoferRoot struct {
	FD             int
	RootPath       string
	maskedRootPath string
	renderHookView *renderHookView
}

// RenderHookStorageLock returns the ownership lock for the retained root view.
func (d *DevGoferRoot) RenderHookStorageLock() *os.File {
	if d.renderHookView == nil {
		return nil
	}
	return d.renderHookView.storageLock
}

// PreparedDevice identifies the actual character device number of a
// path-selected device after CreateContainer hooks run.
type PreparedDevice struct {
	Path  string `json:"path"`
	Major int64  `json:"major"`
	Minor int64  `json:"minor"`
}

// PreparedDeviceReport is the gofer's final render-backing selection, prepared
// path-selected devices, and revoked original render paths.
type PreparedDeviceReport struct {
	RenderBacked       bool             `json:"renderBacked"`
	Devices            []PreparedDevice `json:"devices"`
	RemovedRenderPaths []string         `json:"removedRenderPaths,omitempty"`
}

// ShouldSynchronizePreparedDevices reports whether runsc and the gofer must
// exchange a prepared-device report. It uses only the spec and devGofer, never
// host device state.
func ShouldSynchronizePreparedDevices(spec *specs.Spec, conf *config.Config, devGofer bool) (bool, error) {
	if !devGofer || spec.Linux == nil || spec.Process == nil || spec.Hooks == nil || len(spec.Hooks.CreateContainer) == 0 || !specutils.NVProxyEnabled(spec, conf) {
		return false, nil
	}
	if !slices.ContainsFunc(spec.Linux.Devices, specutils.IsDRMRenderNodeDevice) {
		return false, nil
	}
	caps, err := specutils.NVProxyDriverCapsFromEnv(spec, conf)
	if err != nil {
		return false, err
	}
	return caps&nvconf.CapDisplay != 0, nil
}

// preparedDeviceSelection records one device mount and its fixed object identity.
type preparedDeviceSelection struct {
	device       PreparedDevice
	identity     unix.Stat_t
	mountID      int
	resolvedRoot string
}

// createHookDeviceProvenance records the selections made before CreateContainer
// hooks and the selections retained after inspecting hook replacements.
type createHookDeviceProvenance struct {
	resolvedRoot        string
	preHookMounts       *mountInfoSnapshot
	selections          map[string]*preparedDeviceSelection
	retained            map[string]bool
	preparedRenderNodes map[string]bool
	removedRenderPaths  []string
}

// NewSocket creates a unet.Socket from a file descriptor.
// It fatally exits if the socket cannot be created.
func NewSocket(ioFD int) *unet.Socket {
	socket, err := unet.NewSocket(ioFD)
	if err != nil {
		util.Fatalf("creating server on FD %d: %v", ioFD, err)
	}
	return socket
}

// WriteMounts serializes the given mounts as JSON and writes them to the
// given file descriptor.
func WriteMounts(mountsFD int, mounts []specutils.ResolvedMount) error {
	bytes, err := json.Marshal(mounts)
	if err != nil {
		return err
	}

	f := os.NewFile(uintptr(mountsFD), "mounts file")
	defer f.Close()

	for written := 0; written < len(bytes); {
		w, err := f.Write(bytes[written:])
		if err != nil {
			return err
		}
		written += w
	}
	return nil
}

// SetupRootFS prepares the filesystem the gofer will serve to the sandbox.
// There are some gVisor-specific quirks:
//   - The gofer runs with minimal capabilities (see runsc/cmd/gofer.go).
//     However, gofer startup requires more capabilities (for example,
//     pivot_root(2) requires CAP_SYS_ADMIN).
//   - As a result, the gofer sets up the container rootfs, does pivot_root(2),
//     and then re-executes itself while dropping extra capabilities.
//   - To re-execute itself, it requires access to `/proc/self/exe` after
//     pivot_root(2).
//
// For this reason, we can't just pivot_root(2) into the container rootfs path
// (i.e. spec.Root.Path), as it would mean bind-mounting host /proc inside
// spec.Root.Path, which might be a read-only filesystem.
//
// Furthermore, createContainer hooks from the OCI spec need to run before the
// pivot_root(2) and expect the container rootfs to be prepared at
// spec.Root.Path with all the bind-mounts in place.
//
// To satisfy all of these requirements, this is the approach we take:
//  1. Create a staging tmpfs at /proc/fs and bind-mount host /proc at
//     /proc/fs/proc.
//  2. Bind the lisafs root at /proc/fs/root, or at spec.Root.Path if the
//     NVIDIA toolkit or createContainer hooks need it there. Wait for runsc
//     to configure the toolkit if requested and finish opening filestores.
//  3. With createContainer hooks, install the OCI mounts at spec.Root.Path,
//     run the hooks, then copy the tree to /proc/fs/root. Otherwise, copy any
//     GPU-prepared root to /proc/fs/root before installing the OCI mounts there.
//  4. We remount the tmpfs at /proc/fs as read-only, then pivot_root(2) into
//     it. Now host procfs is accessible via /proc/ and container rootfs is
//     accessible via /root.
//  5. We re-exec the gofer binary and drop extra capabilities.
//  6. We unmount the /proc bind mount.
//  7. We chroot(2) into /root (note that the gofer runs with CAP_SYS_CHROOT).
//
// This function does steps 1-4.
//
// mountConfs must be indexed such that mountConfs[0] is the root filesystem
// configuration and subsequent entries correspond to spec mounts with
// mount configs. devRoot must not be nil. Its FD is -1 when no dev gofer is
// requested.
func SetupRootFS(spec *specs.Spec, conf *config.Config, mountConfs []specutils.GoferMountConf, devIoFD int, devRoot *DevGoferRoot, mountOpener MountOpener, syncChroot func(gpuHook bool) error, syncPreparedDevices func(PreparedDeviceReport) error, containerID string, bundleDir string) (retErr error) {
	devRoot.FD = -1
	devRoot.RootPath = ""
	devRoot.maskedRootPath = ""
	devRoot.renderHookView = nil
	hookViews := renderHookViews{
		stagingMountIDs:    make(map[int]renderStagingMount),
		stagingPaths:       make(map[string]os.FileInfo),
		stagingDirectories: make(map[string]unix.Statx_t),
	}
	setupSucceeded := false
	defer func() {
		if !setupSucceeded {
			if err := hookViews.Cleanup(); err != nil {
				retErr = errors.Join(retErr, fmt.Errorf("cleaning up render hook views: %w", err))
			}
		}
	}()
	rootfsConf := mountConfs[0]
	hasCreateContainerHooks := spec.Hooks != nil && len(spec.Hooks.CreateContainer) > 0
	runCreateHooks := rootfsConf.ShouldUseLisafs() && hasCreateContainerHooks
	synchronizePrepared, err := ShouldSynchronizePreparedDevices(spec, conf, devIoFD >= 0 && runCreateHooks)
	if err != nil {
		return fmt.Errorf("checking prepared-device synchronization: %w", err)
	}
	gpuHook := rootfsConf.ShouldUseLisafs() && specutils.GPUFunctionalityRequestedViaHook(spec, conf)
	needsSpecRoot := runCreateHooks || gpuHook
	goferRootFs := spec.Root.Path
	if needsSpecRoot {
		root, err := filepath.EvalSymlinks(spec.Root.Path)
		if err != nil {
			return fmt.Errorf("resolving rootfs for hooks: %w", err)
		}
		// Hook preparation requires a self-bind mount, which cannot safely
		// overmount the process root. Check aliases before changing any mounts.
		if root == "/" {
			return fmt.Errorf("hooks are not supported with rootfs %q resolving to /", spec.Root.Path)
		}
		goferRootFs = root
	}

	// Convert all shared mounts into slaves to be sure that nothing will be
	// propagated outside of our namespace.
	procPath := "/proc"
	if err := specutils.SafeMount("", "/", "", unix.MS_SLAVE|unix.MS_REC, "", procPath); err != nil {
		util.Fatalf("error converting mounts: %v", err)
	}

	if !conf.TestOnlyAllowRunAsCurrentUserWithoutChroot {
		// runsc can't be re-executed without /proc, so we create a tmpfs mount,
		// mount ./proc and ./root there, then move this mount to the root and after
		// setCapsAndCallSelf, runsc will chroot into /root.
		//
		// We need a directory to construct a new root and we know that
		// runsc can't start without /proc, so we can use it for this.
		flags := uintptr(unix.MS_NOSUID | unix.MS_NODEV | unix.MS_NOEXEC)
		if err := specutils.SafeMount("runsc-root", "/proc/fs", "tmpfs", flags, "", procPath); err != nil {
			util.Fatalf("error mounting tmpfs: %v", err)
		}
		if err := unix.Mount("", "/proc/fs", "", unix.MS_UNBINDABLE, ""); err != nil {
			util.Fatalf("error setting MS_UNBINDABLE")
		}
		// Prepare tree structure for pivot_root(2).
		if err := os.Mkdir("/proc/fs/proc", 0755); err != nil {
			util.Fatalf("error creating /proc/fs/proc: %v", err)
		}
		if err := os.Mkdir("/proc/fs/root", 0755); err != nil {
			util.Fatalf("error creating /proc/fs/root: %v", err)
		}
		if err := os.Mkdir("/proc/fs/etc", 0755); err != nil {
			util.Fatalf("error creating /proc/fs/etc: %v", err)
		}
		// This cannot use SafeMount because there's no available procfs. But we
		// know that /proc/fs is an empty tmpfs mount, so this is safe.
		if err := unix.Mount("/proc", "/proc/fs/proc", "", flags|unix.MS_RDONLY|unix.MS_BIND|unix.MS_REC, ""); err != nil {
			util.Fatalf("error mounting /proc/fs/proc: %v", err)
		}
		// self/fd is bind-mounted, so that the FD returned by
		// OpenProcSelfFD() does not allow escapes with walking ".." .
		if err := unix.Mount("/proc/fs/proc/self/fd", "/proc/fs/"+ProcFDBindMount,
			"", unix.MS_RDONLY|unix.MS_BIND|flags, ""); err != nil {
			util.Fatalf("error mounting proc/self/fd: %v", err)
		}
		if err := CopyFile("/proc/fs/etc/localtime", "/etc/localtime"); err != nil {
			log.Warningf("Failed to copy /etc/localtime: %v. UTC timezone will be used.", err)
		}
		goferRootFs = "/proc/fs/root"
		procPath = "/proc/fs/proc"
	} else if rootfsConf.ShouldUseLisafs() && !gpuHook && syncChroot != nil {
		// Without staging, the root is bound over itself. Let runsc open
		// writable filestores on the original mount so the new bind can
		// later be remounted read-only.
		if err := syncChroot(false); err != nil {
			return err
		}
		syncChroot = nil
	}

	// Prefer the named staging path. If spec.Root.Path is "/", a self-bind
	// would cover the process root. Absolute lookups would still start at
	// the original root mount beneath it.
	root := goferRootFs
	if needsSpecRoot {
		root = spec.Root.Path
	}
	if rootfsConf.ShouldUseLisafs() {
		// The host-controlled rootfs path may contain symlinks.
		if err := unix.Mount(spec.Root.Path, root, "", unix.MS_BIND|unix.MS_REC, ""); err != nil {
			return fmt.Errorf("binding rootfs %q at %q: %w", spec.Root.Path, root, err)
		}
		if err := setGoferTreeAttrs(unix.AT_FDCWD, root, conf.CharacterDevicePolicy, false); err != nil {
			return fmt.Errorf("setting rootfs mount attributes: %w", err)
		}
	}
	if syncChroot != nil {
		if err := syncChroot(gpuHook); err != nil {
			return err
		}
	}

	var renderNodePaths []string
	var preparedRenderNodes map[string]bool
	var preparedDevices []PreparedDevice
	var hookProvenance *createHookDeviceProvenance
	var plannedHookViews []renderHookView
	var rootStoragePath string
	setupOCIMounts := func(root string) error {
		resolvedRoot, err := evalSymlinks(root)
		if err != nil {
			return fmt.Errorf("resolving render hook container root: %w", err)
		}
		hookViews.containerRoot = resolvedRoot
		hookViews.procPath = procPath
		if rootfsConf.ShouldUseLisafs() {
			flags := uint32(unix.MS_SLAVE | unix.MS_REC)
			if spec.Linux != nil && spec.Linux.RootfsPropagation != "" {
				flags = specutils.PropOptionsToFlags([]string{spec.Linux.RootfsPropagation})
			}
			if err := unix.Mount("", root, "", uintptr(flags), ""); err != nil {
				return fmt.Errorf("setting rootfs propagation on %q: %w", root, err)
			}
		}
		if devIoFD >= 0 {
			var err error
			renderNodePaths, err = nvidiaRenderNodePathsToBind(spec, conf, IsHostNvidiaRenderNode)
			if err != nil {
				return err
			}
		}
		if devIoFD >= 0 && len(renderNodePaths) != 0 {
			privateRoot, err := setupDevGoferRoot(conf, procPath, bundleDir, renderNodePaths)
			if err != nil {
				return err
			}
			*devRoot = privateRoot
		}
		if devIoFD >= 0 && len(renderNodePaths) != 0 && runCreateHooks {
			if procPath == "/proc/fs/proc" {
				// Overlay upper and work directories use a separate bindable mount
				// beneath the confined staging root.
				if err := os.Mkdir("/proc/fs/render-hook-scratch", 0700); err != nil {
					return fmt.Errorf("creating render hook scratch mountpoint: %w", err)
				}
				flags := uintptr(unix.MS_NOSUID | unix.MS_NODEV | unix.MS_NOEXEC)
				if err := specutils.SafeMount("runsc-render-hook-scratch", "/proc/fs/render-hook-scratch", "tmpfs", flags, "mode=0700", procPath); err != nil {
					return fmt.Errorf("mounting render hook scratch tmpfs: %w", err)
				}
			}
			hookViews.mountSymlinks = make(map[string]renderHookMountSymlink)
			sandboxID := containerID
			if !specutils.IsRootContainer(spec) {
				if id, ok := specutils.SandboxID(spec); ok {
					sandboxID = id
				}
			}
			rootStoragePath = renderHookRootStoragePath(conf.RootDir, sandboxID, containerID)
			hookViews.characterDevicePolicy = conf.CharacterDevicePolicy
			rootView, err := planRootRenderHookView(spec, root, procPath, rootStoragePath, renderNodePaths)
			if err != nil {
				return err
			}
			if rootView != nil {
				if err := mountPlannedRenderHookView(*rootView, root, procPath, bundleDir, &hookViews); err != nil {
					return err
				}
			}
		}
		if err := setupMounts(conf, spec.Mounts, root, procPath, mountConfs, mountOpener, hookViews.mountSymlinks); err != nil {
			_ = cleanupDevGoferRoot(devRoot)
			return fmt.Errorf("setting up mounts: %w", err)
		}
		if devIoFD >= 0 && len(renderNodePaths) != 0 && runCreateHooks {
			var err error
			plannedHookViews, err = planRenderHookViews(spec, root, procPath, rootStoragePath, renderNodePaths, mountConfs)
			if err != nil {
				return err
			}
			for _, view := range plannedHookViews {
				if view.destination != "/" {
					if err := mountPlannedRenderHookView(view, root, procPath, bundleDir, &hookViews); err != nil {
						return err
					}
				}
			}
			if err := setupRenderNodeDevices(spec, root, devRoot.RootPath, procPath, renderNodePaths, hookViews.stagingMountIDs, hookViews.stagingPaths, hookViews.stagingDirectories); err != nil {
				return err
			}
		}
		if devIoFD >= 0 && (!runCreateHooks || len(renderNodePaths) == 0) {
			if err := setupPathSelectedDevices(spec, conf, root, procPath, renderNodePaths); err != nil {
				return err
			}
		}
		if devIoFD >= 0 && len(renderNodePaths) != 0 && !runCreateHooks {
			if err := mountNvidiaHookDevices(spec, conf, root, devRoot.RootPath, procPath); err != nil {
				return err
			}
			if err := populateDevGoferDevices(spec, conf, root, devRoot.RootPath, procPath, renderNodePaths); err != nil {
				return err
			}
		}
		return nil
	}
	if runCreateHooks {
		if err := setupOCIMounts(root); err != nil {
			return err
		}
		if devIoFD >= 0 && len(renderNodePaths) != 0 {
			if err := setupPathSelectedDevices(spec, conf, root, procPath, renderNodePaths); err != nil {
				return err
			}
			var err error
			hookProvenance, err = pinCreateHookDevices(spec, conf, root, procPath, renderNodePaths)
			if err != nil {
				return err
			}
			preparedRenderNodes, err = renderNodePresence(spec, root, procPath, renderNodePaths)
			if err != nil {
				return err
			}
			hookProvenance.preparedRenderNodes = preparedRenderNodes
			// Record directory identity immediately before hooks so pruning can
			// preserve metadata changes made by hooks.
			if err := captureRenderHookDirectories(hookViews.stagingDirectories); err != nil {
				return fmt.Errorf("capturing pre-hook render directories: %w", err)
			}
		}
		state := specs.State{
			Version: specs.Version,
			ID:      containerID,
			Status:  specs.StateCreating,
			// The sandbox pid is not easily available at this point. We'll set
			// it to -1 for now. A future improvement could plumb this value
			// through to the gofer if it becomes necessary.
			Pid:         -1,
			Bundle:      bundleDir,
			Annotations: spec.Annotations,
		}
		if err := specutils.ExecuteHooks(spec.Hooks.CreateContainer, state); err != nil {
			return fmt.Errorf("executing createContainer hooks: %w", err)
		}
		var err error
		if devIoFD >= 0 && len(renderNodePaths) != 0 {
			preparedDevices, err = discoverPreparedDevices(spec, conf, root, procPath, renderNodePaths, hookProvenance)
			if err != nil {
				return err
			}
			if err := mountNvidiaHookDevices(spec, conf, root, devRoot.RootPath, procPath); err != nil {
				return err
			}
			if err := rebindCreateHookDevices(spec, conf, root, devRoot.RootPath, procPath, renderNodePaths, preparedRenderNodes, preparedDevices, hookProvenance); err != nil {
				return err
			}
		}
		if err := hookViews.Finalize(devRoot, procPath); err != nil {
			return fmt.Errorf("finalizing render hook views: %w", err)
		}
	}
	if needsSpecRoot {
		if err := specutils.SafeMount(root, goferRootFs, "", unix.MS_BIND|unix.MS_REC, "", procPath); err != nil {
			return fmt.Errorf("binding prepared rootfs to gofer root: %w", err)
		}
	}
	if !runCreateHooks {
		// A recursive bind omits unbindable children. Install OCI mounts on
		// the final root whenever hooks do not need to see those mounts.
		if err := setupOCIMounts(goferRootFs); err != nil {
			return err
		}
	}

	if rootfsConf.ShouldUseLisafs() {
		// Check if root needs to be remounted as readonly.
		if spec.Root.Readonly || rootfsConf.ShouldUseOverlayfs() || (devRoot.renderHookView != nil && devRoot.renderHookView.statfsFlags&unix.ST_RDONLY != 0) {
			// If root is a mount point but not read-only, we can change mount options
			// to make it read-only for extra safety.
			// unix.MS_NOSUID and unix.MS_NODEV are included here not only
			// for safety reasons but also because they can be locked and
			// any attempts to unset them will fail.  See
			// mount_namespaces(7) for more details.
			log.Infof("Remounting root as readonly: %q", goferRootFs)
			mountFlags := uint32(unix.MS_BIND | unix.MS_REMOUNT | unix.MS_RDONLY | unix.MS_NOSUID | unix.MS_NODEV)
			if devRoot.renderHookView != nil {
				mountFlags |= lockedMountFlags(mountFlags, devRoot.renderHookView.statfsFlags)
			}
			if err := specutils.SafeMount(goferRootFs, goferRootFs, "bind", uintptr(mountFlags), "", procPath); err != nil {
				return fmt.Errorf("remounting root as read-only with source: %q, target: %q, flags: %#x, err: %v", goferRootFs, goferRootFs, mountFlags, err)
			}
		}
	} else if hasCreateContainerHooks {
		log.Warningf("CreateContainer hooks are not executed since container rootfs is not on lisafs")
	}

	if err := concealDevGoferRoot(devRoot, procPath); err != nil {
		return err
	}
	if !conf.TestOnlyAllowRunAsCurrentUserWithoutChroot {
		if err := unix.Mount("", "/proc/fs", "", unix.MS_REMOUNT|unix.MS_BIND|unix.MS_RDONLY|unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, ""); err != nil {
			util.Fatalf("cannot remount /proc/fs as read-only: %v", err)
		}
		if err := PivotRoot("/proc/fs"); err != nil {
			util.Fatalf("failed to change the root file system: %v", err)
		}
		if err := os.Chdir("/"); err != nil {
			util.Fatalf("failed to change working directory")
		}
	}
	if synchronizePrepared && syncPreparedDevices != nil {
		report := PreparedDeviceReport{RenderBacked: len(renderNodePaths) != 0, Devices: preparedDevices}
		if hookProvenance != nil {
			report.RemovedRenderPaths = hookProvenance.removedRenderPaths
		}
		if err := syncPreparedDevices(report); err != nil {
			return fmt.Errorf("synchronizing prepared devices: %w", err)
		}
	}
	setupSucceeded = true
	return nil
}

// lockedMountFlags returns the `MS_*` flags to keep from an existing mount with
// statfs `ST_*` flags `statfsFlags`, when the `MS_*` flags in `flags` are
// applied to it with `MS_BIND|MS_REMOUNT` or `mount_setattr`.
func lockedMountFlags(flags uint32, statfsFlags int64) uint32 {
	var lockedFlags uint32
	for _, f := range []struct {
		st int64
		ms uint32
	}{
		// MS_NOSUID are always set.
		{unix.ST_RDONLY, unix.MS_RDONLY},
		{unix.ST_NOEXEC, unix.MS_NOEXEC},
		{unix.ST_NODEV, unix.MS_NODEV},
		{unix.ST_NODIRATIME, unix.MS_NODIRATIME},
	} {
		if statfsFlags&f.st == f.st {
			lockedFlags |= f.ms
		}
	}
	if flags&(unix.MS_NOATIME|unix.MS_RELATIME|unix.MS_STRICTATIME) == 0 {
		switch {
		case statfsFlags&unix.ST_NOATIME == unix.ST_NOATIME:
			lockedFlags |= unix.MS_NOATIME
		case statfsFlags&unix.ST_RELATIME == unix.ST_RELATIME:
			lockedFlags |= unix.MS_RELATIME
		default:
			lockedFlags |= unix.MS_STRICTATIME
		}
	}
	return lockedFlags
}

func msFlagsToMountAttr(flags uint32) (attrSet uint64, attrClr uint64) {
	if flags&unix.MS_RDONLY != 0 {
		attrSet |= unix.MOUNT_ATTR_RDONLY
	}
	if flags&unix.MS_NOSUID != 0 {
		attrSet |= unix.MOUNT_ATTR_NOSUID
	}
	if flags&unix.MS_NODEV != 0 {
		attrSet |= unix.MOUNT_ATTR_NODEV
	}
	if flags&unix.MS_NOEXEC != 0 {
		attrSet |= unix.MOUNT_ATTR_NOEXEC
	}
	if flags&unix.MS_NODIRATIME != 0 {
		attrSet |= unix.MOUNT_ATTR_NODIRATIME
	}

	if flags&unix.MS_NOATIME != 0 {
		attrSet |= unix.MOUNT_ATTR_NOATIME
		attrClr |= unix.MOUNT_ATTR__ATIME
	} else if flags&unix.MS_RELATIME != 0 {
		attrSet |= unix.MOUNT_ATTR_RELATIME
		attrClr |= unix.MOUNT_ATTR__ATIME
	} else if flags&unix.MS_STRICTATIME != 0 {
		attrSet |= unix.MOUNT_ATTR_STRICTATIME
		attrClr |= unix.MOUNT_ATTR__ATIME
	}

	return attrSet, attrClr
}

// setGoferTreeAttrs applies host restrictions to the inherited mount tree
// before later OCI mounts and device proxy mounts are attached beneath it.
func setGoferTreeAttrs(dirFD int, target string, policy config.CharacterDevicePolicy, recursiveReadOnly bool) error {
	attr := unix.MountAttr{Attr_set: unix.MOUNT_ATTR_NOSUID}
	if !policy.AllowsPassthrough() {
		attr.Attr_set |= unix.MOUNT_ATTR_NODEV
	}
	if recursiveReadOnly {
		attr.Attr_set |= unix.MOUNT_ATTR_RDONLY
	}
	err := unix.MountSetattr(dirFD, target, unix.AT_EMPTY_PATH|unix.AT_RECURSIVE, &attr)
	if err == unix.ENOSYS && !recursiveReadOnly {
		// Keep the existing mount policy on kernels without mount_setattr.
		return nil
	}
	return err
}

var renderHookMountSetattr = unix.MountSetattr

// setRenderHookRootAttrs applies the original mount flags and configured
// policy only to the retained root mount, leaving prepared device mounts alone.
func setRenderHookRootAttrs(mountPoint string, policy config.CharacterDevicePolicy, statfsFlags int64) error {
	attrSet, attrClr := msFlagsToMountAttr(lockedMountFlags(0, statfsFlags))
	attr := unix.MountAttr{Attr_set: attrSet | unix.MOUNT_ATTR_NOSUID, Attr_clr: attrClr}
	if !policy.AllowsPassthrough() {
		attr.Attr_set |= unix.MOUNT_ATTR_NODEV
	}
	if err := renderHookMountSetattr(unix.AT_FDCWD, mountPoint, unix.AT_EMPTY_PATH, &attr); err != nil {
		if err != unix.ENOSYS {
			return err
		}
		flags := lockedMountFlags(0, statfsFlags) | unix.MS_NOSUID
		if !policy.AllowsPassthrough() {
			flags |= unix.MS_NODEV
		}
		return unix.Mount("", mountPoint, "", uintptr(flags|unix.MS_BIND|unix.MS_REMOUNT), "")
	}
	return nil
}

func safeSetupAndMoveMount(srcFileFD int, src, dst, procPath string) error {
	fi, err := os.Stat(src)
	if err != nil {
		return fmt.Errorf("stat(%q) failed: %v", src, err)
	}
	if fi.IsDir() {
		if err := os.MkdirAll(dst, 0777); err != nil {
			return fmt.Errorf("mkdir(%q) failed: %v", dst, err)
		}
	} else {
		parent := filepath.Dir(dst)
		if err := os.MkdirAll(parent, 0777); err != nil {
			return fmt.Errorf("mkdir(%q) failed: %v", parent, err)
		}
		if err := specutils.CreateMountPointFile(dst); err != nil {
			return err
		}
	}

	fd, _, err := specutils.OpenMountTarget(dst, procPath)
	if err != nil {
		return err
	}
	defer unix.Close(fd)

	if err := unix.MoveMount(srcFileFD, "", fd, "", unix.MOVE_MOUNT_F_EMPTY_PATH|unix.MOVE_MOUNT_T_EMPTY_PATH); err != nil {
		return fmt.Errorf("MoveMount(%d, %q) failed: %w", srcFileFD, dst, err)
	}
	return nil
}

// SetupMounts bind-mounts all mounts specified in the spec in their correct
// location inside root. It resolves relative paths and symlinks, and creates
// directories as needed.
//
// mountConfs is indexed such that mountConfs[0] is the root filesystem
// configuration, and mount iteration starts at index 1.
// mountOpener is called when the gofer process cannot directly access a mount
// source. It may be nil if all mounts are directly accessible.
func SetupMounts(conf *config.Config, mounts []specs.Mount, root, procPath string, mountConfs []specutils.GoferMountConf, mountOpener MountOpener) error {
	return setupMounts(conf, mounts, root, procPath, mountConfs, mountOpener, nil)
}

// setupMounts installs OCI mounts and records visible destination symlinks for
// render staging when mountSymlinks is non-nil.
func setupMounts(conf *config.Config, mounts []specs.Mount, root, procPath string, mountConfs []specutils.GoferMountConf, mountOpener MountOpener, mountSymlinks map[string]renderHookMountSymlink) (retErr error) {
	resolvedRoot, err := evalSymlinks(root)
	if err != nil {
		return err
	}
	root = resolvedRoot
	mountIdx := 1 // First index is for rootfs.
	for _, m := range mounts {
		if !specutils.HasMountConfig(m) {
			continue
		}
		mountConf := mountConfs[mountIdx]
		mountIdx++
		if !mountConf.ShouldUseLisafs() {
			continue
		}
		if mountSymlinks != nil {
			if err := recordRenderHookMountSymlinks(root, m.Destination, mountSymlinks); err != nil {
				return err
			}
		}

		dst, _, err := resolveSymlinksResolvedRoot(root, m.Destination)
		if err != nil {
			return fmt.Errorf("resolving symlinks to %q: %v", m.Destination, err)
		}

		flags := specutils.OptionsToFlags(m.Options) | unix.MS_BIND
		if mountConf.ShouldUseOverlayfs() {
			// Force mount read-only if writes are not going to be sent to it.
			flags |= unix.MS_RDONLY
		}

		isIDMapped := specutils.IsIDMappedMount(m)
		log.Infof("Mounting src: %q, dst: %q, flags: %#x, idMapped: %t", m.Source, dst, flags, isIDMapped)
		src := m.Source
		var srcFile *os.File
		if isIDMapped || unix.Access(src, unix.R_OK) != nil {
			switch {
			case mountOpener != nil:
				// The current process cannot open the source, or it
				// is id-mapped, so need to open it through `mountOpener`.
				srcFile, err = mountOpener(&m, flags)
			case isIDMapped:
				return fmt.Errorf("cannot set up id-mapped mount source %q: no mount opener provided", src)
			default:
				// Open the source directly.
				srcFile, err = os.OpenFile(src, unix.O_PATH|unix.O_CLOEXEC, 0)
			}
			if err != nil {
				return fmt.Errorf("opening %s: %w", m.Source, err)
			}
			src = fmt.Sprintf("%s/self/fd/%d", procPath, srcFile.Fd())
		}

		if isIDMapped {
			err = safeSetupAndMoveMount(int(srcFile.Fd()), src, dst, procPath)
		} else {
			err = specutils.SafeSetupAndMount(src, dst, m.Type, flags, procPath)
		}
		if srcFile != nil {
			srcFile.Close()
		}
		if err != nil {
			return fmt.Errorf("mounting %+v: %v", m, err)
		}

		dstFD, path, err := specutils.OpenMountTarget(dst, procPath)
		if err != nil {
			return err
		}
		defer unix.Close(dstFD)
		recursiveReadOnly := slices.Contains(m.Options, "rro")
		if !isIDMapped && (recursiveReadOnly || flags&unix.MS_REC != 0) {
			if err := setGoferTreeAttrs(dstFD, "", conf.CharacterDevicePolicy, recursiveReadOnly); err != nil {
				return fmt.Errorf("setting mount attributes on %q: %w", dst, err)
			}
		}
		applyFlags := func(flags uint32) error {
			// The gofer process doesn't execute anything natively.
			flags |= unix.MS_NOSUID
			if !conf.CharacterDevicePolicy.AllowsPassthrough() {
				flags |= unix.MS_NODEV
			}

			statfs := unix.Statfs_t{}
			if err := unix.Fstatfs(dstFD, &statfs); err != nil {
				return fmt.Errorf("stat dst %q: %w", dst, err)
			}
			lockedFlags := lockedMountFlags(flags, statfs.Flags)

			if isIDMapped {
				attrSet, attrClr := msFlagsToMountAttr(flags | lockedFlags)
				setattrFlags := uint(unix.AT_EMPTY_PATH)
				if flags&unix.MS_REC != 0 || recursiveReadOnly {
					setattrFlags |= unix.AT_RECURSIVE
				}
				attr := &unix.MountAttr{
					Attr_set: attrSet,
					Attr_clr: attrClr,
				}
				if err := unix.MountSetattr(dstFD, "", setattrFlags, attr); err != nil {
					return fmt.Errorf("mount_setattr dst: %q, flags: %#x: %w", dst, flags, err)
				}
			} else {
				// The previous SafeSetupAndMount creates a new bind-mount, but
				// it doesn't change mount flags. A separate MS_BIND|MS_REMOUNT
				// has to be done to apply the mount options.
				if err := unix.Mount("", path, "", uintptr(flags|lockedFlags|unix.MS_REMOUNT), ""); err != nil {
					return fmt.Errorf("mount dst: %q, flags: %#x: %w", dst, flags, err)
				}
			}
			return nil
		}
		if recursiveReadOnly {
			// Apply rro to the imported tree before attaching later OCI mounts.
			if err := applyFlags(flags | unix.MS_RDONLY); err != nil {
				return err
			}
		} else {
			// Defer plain ro so later mounts can create their destinations.
			defer func() {
				if err := applyFlags(flags); err != nil {
					retErr = err
				}
			}()
		}

		// Set propagation options that cannot be set together with other options.
		if flags := specutils.PropOptionsToFlags(m.Options); flags != 0 {
			if err := unix.Mount("", path, "", uintptr(flags), ""); err != nil {
				return fmt.Errorf("mount dst: %q, flags: %#x, err: %v", dst, flags, err)
			}
		}
	}
	return nil
}

// ShouldExposeNvidiaDevice returns true if path refers to an Nvidia device
// which should be exposed to the container.
//
// Precondition: nvproxy is enabled.
func ShouldExposeNvidiaDevice(path string) bool {
	if !strings.HasPrefix(path, "/dev/nvidia") {
		return false
	}
	if path == "/dev/nvidiactl" || path == "/dev/nvidia-uvm" || path == "/dev/nvidia-uvm-tools" {
		return true
	}
	nvidiaDevPathReg := regexp.MustCompile(`^/dev/nvidia(\d+)$`)
	return nvidiaDevPathReg.MatchString(path)
}

// isNvidiaCapabilityDevice returns true for capability backing devices used
// only with the fabric-imex-mgmt driver capability.
func isNvidiaCapabilityDevice(path string) bool {
	nvidiaCapPathReg := regexp.MustCompile(`^/dev/nvidia-caps/nvidia-cap(\d+)$`)
	return nvidiaCapPathReg.MatchString(path)
}

// isNvidiaIMEXChannelDevice returns true for IMEX channel backing devices,
// which nvproxy registers independently of fabric-imex-mgmt.
func isNvidiaIMEXChannelDevice(path string) bool {
	nvidiaIMEXChannelPathReg := regexp.MustCompile(`^/dev/nvidia-caps-imex-channels/channel(\d+)$`)
	return nvidiaIMEXChannelPathReg.MatchString(path)
}

// sysfsDevCharDir is the sysfs directory that links each character device
// number to its device.
const sysfsDevCharDir = "/sys/dev/char"

// drmRenderNodePath returns the path of the render node numbered minor in
// devDir, as the kernel names it in /dev on the host and as nvproxy opens it
// from the dev gofer.
func drmRenderNodePath(devDir string, minor int64) string {
	return filepath.Join(devDir, "dri", fmt.Sprintf("renderD%d", minor))
}

// nvidiaRenderNodePathsToBind returns the paths in /dev of the host render
// nodes that the dev gofer binds for spec and conf, those that
// nvidiaRenderNodePaths returns for isNvidiaRenderNode. It returns none unless
// nvproxy is enabled with the display capability requested by the container,
// and an error if the requested driver capabilities do not parse.
func nvidiaRenderNodePathsToBind(spec *specs.Spec, conf *config.Config, isNvidiaRenderNode func(major, minor int64) bool) ([]string, error) {
	if spec.Linux == nil || spec.Process == nil || !specutils.NVProxyEnabled(spec, conf) {
		return nil, nil
	}
	if !slices.ContainsFunc(spec.Linux.Devices, func(dev specs.LinuxDevice) bool {
		return specutils.IsDRMRenderNodeDevice(dev) && isNvidiaRenderNode(dev.Major, dev.Minor)
	}) {
		return nil, nil
	}
	caps, err := specutils.NVProxyDriverCapsFromEnv(spec, conf)
	if err != nil {
		return nil, err
	}
	if caps&nvconf.CapDisplay == 0 {
		return nil, nil
	}
	return nvidiaRenderNodePaths(spec.Linux.Devices, isNvidiaRenderNode), nil
}

// nvidiaRenderNodePaths returns the paths in /dev of the render nodes among
// devs, the devices in the container spec, that are DRM character devices
// with a render node's minor number and for whose number isNvidiaRenderNode
// returns true, each once. A render node's path is drmRenderNodePath of its
// device number in the spec, whatever its path in the container, since a
// runtime can give a host device another name in the container.
func nvidiaRenderNodePaths(devs []specs.LinuxDevice, isNvidiaRenderNode func(major, minor int64) bool) []string {
	var paths []string
	for _, dev := range devs {
		if !specutils.IsDRMRenderNodeDevice(dev) {
			continue
		}
		path := drmRenderNodePath("/dev", dev.Minor)
		if slices.Contains(paths, path) {
			continue
		}
		if !isNvidiaRenderNode(dev.Major, dev.Minor) {
			log.Warningf("Not exposing %q, whose device %d:%d is not an nvidia-drm render node on the host", dev.Path, dev.Major, dev.Minor)
			continue
		}
		paths = append(paths, path)
	}
	return paths
}

// hostDeviceHasNumber returns true if path on the host is the character device
// major and minor.
func hostDeviceHasNumber(path string, major, minor int64) bool {
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFCHR {
		return false
	}
	return int64(unix.Major(st.Rdev)) == major && int64(unix.Minor(st.Rdev)) == minor
}

// sysfsDeviceIsNvidiaRenderNode returns true if sysfsDevChar links the
// character device major and minor to a DRM render node, which the kernel
// names renderD followed by its minor number, whose device is bound to the
// nvidia driver. nvidia-drm render nodes are children of the GPU's PCI
// device, which the nvidia driver binds. Render nodes have minor numbers from
// 128 to 191. From Linux 6.12, once those are taken, they also get minor
// numbers from 192 up that they share with primary nodes, so only the name
// tells them apart.
func sysfsDeviceIsNvidiaRenderNode(sysfsDevChar string, major, minor int64) bool {
	link := filepath.Join(sysfsDevChar, fmt.Sprintf("%d:%d", major, minor))
	node, err := os.Readlink(link)
	if err != nil || filepath.Base(node) != fmt.Sprintf("renderD%d", minor) {
		return false
	}
	driver, err := os.Readlink(filepath.Join(link, "device", "driver"))
	if err != nil {
		return false
	}
	return filepath.Base(driver) == "nvidia"
}

// hostRenderNodeIsNvidia returns true if the render node file in devDir for
// the character device major and minor has that number, and sysfsDevChar
// links the number to a render node bound to the nvidia driver.
func hostRenderNodeIsNvidia(devDir, sysfsDevChar string, major, minor int64) bool {
	return hostDeviceHasNumber(drmRenderNodePath(devDir, minor), major, minor) && sysfsDeviceIsNvidiaRenderNode(sysfsDevChar, major, minor)
}

// IsHostNvidiaRenderNode returns true if the host's /dev holds the render node
// of the character device major and minor and the device is bound to the
// nvidia driver.
func IsHostNvidiaRenderNode(major, minor int64) bool {
	return hostRenderNodeIsNvidia("/dev", sysfsDevCharDir, major, minor)
}

// ShouldExposeVFIODevice returns true if path refers to a VFIO device
// which should be exposed to the container.
func ShouldExposeVFIODevice(path string) bool {
	return strings.HasPrefix(path, vfioPathDir)
}

// shouldExposeAcceleratorDevice returns true for accelerator device paths.
func shouldExposeAcceleratorDevice(path string) bool {
	return strings.HasPrefix(path, "/dev/accel")
}

// shouldExposeTpuDeviceForClassification returns true for paths that can select
// the ordinary TPU dev gofer without reading host sysfs.
func shouldExposeTpuDeviceForClassification(path string) bool {
	return ShouldExposeVFIODevice(path) || shouldExposeAcceleratorDevice(path)
}

// ShouldExposeTpuDevice returns true if path refers to a TPU device which
// should be exposed to the container.
//
// Precondition: tpuproxy is enabled.
func ShouldExposeTpuDevice(path string) bool {
	if ShouldExposeVFIODevice(path) {
		return true
	}
	// Only accelerator devices need the more expensive hardware check.
	if !shouldExposeAcceleratorDevice(path) {
		return false
	}
	valid, _ := util.IsTPUDeviceValid(path)
	return valid
}

// ShouldExposeRDMADevice returns true if path refers to an RDMA uverbs device.
//
// Precondition: rdmaproxy is enabled.
func ShouldExposeRDMADevice(path string) bool {
	return strings.HasPrefix(path, "/dev/infiniband/uverbs")
}

// ShouldExposeDevice returns true if an enabled device proxy uses a device
// selected by its path in the container spec. Number-selected render nodes use
// separate mounts.
func ShouldExposeDevice(path string, nvproxy, tpuproxy, rdmaproxy bool) bool {
	return (nvproxy && ShouldExposeNvidiaDevice(path)) ||
		(tpuproxy && ShouldExposeTpuDevice(path)) ||
		(rdmaproxy && ShouldExposeRDMADevice(path))
}

// ShouldExposeDeviceWithRenderRoot also preserves NVIDIA capability and IMEX
// channel backing devices inside a selected private render root.
func ShouldExposeDeviceWithRenderRoot(path string, nvproxy, tpuproxy, rdmaproxy, fabricIMEXManagement bool) bool {
	return ShouldExposeDevice(path, nvproxy, tpuproxy, rdmaproxy) ||
		(nvproxy && (isNvidiaIMEXChannelDevice(path) || (fabricIMEXManagement && isNvidiaCapabilityDevice(path))))
}

// shouldExposeDeviceForRenderRoot selects the exposure policy for the root
// selected by renderNodePaths.
func shouldExposeDeviceForRenderRoot(path string, renderNodePaths []string, nvproxy, tpuproxy, rdmaproxy, fabricIMEXManagement bool) bool {
	if len(renderNodePaths) == 0 {
		return ShouldExposeDevice(path, nvproxy, tpuproxy, rdmaproxy)
	}
	return ShouldExposeDeviceWithRenderRoot(path, nvproxy, tpuproxy, rdmaproxy, fabricIMEXManagement)
}

// fabricIMEXManagementEnabled returns true if nvproxy may use capability
// backing devices for spec and conf.
func fabricIMEXManagementEnabled(spec *specs.Spec, conf *config.Config, privateRenderRoot bool) (bool, error) {
	if !privateRenderRoot || spec.Process == nil || !specutils.NVProxyEnabled(spec, conf) {
		return false, nil
	}
	caps, err := specutils.NVProxyDriverCapsFromEnv(spec, conf)
	if err != nil {
		return false, err
	}
	return caps&nvconf.CapFabricIMEXManagement != 0, nil
}

// SetupDev mounts devices from the OCI spec into the gofer's /dev directory.
func SetupDev(spec *specs.Spec, conf *config.Config, root, procPath string) error {
	renderNodePaths, err := nvidiaRenderNodePathsToBind(spec, conf, IsHostNvidiaRenderNode)
	if err != nil {
		return err
	}
	if len(renderNodePaths) == 0 {
		return setupCanonicalHostDevices(spec, conf, root, procPath)
	}
	return setupDevWithRenderNodePaths(spec, conf, root, procPath, renderNodePaths)
}

// setupCanonicalHostDevices mounts path-selected proxy devices from their
// canonical host paths.
func setupCanonicalHostDevices(spec *specs.Spec, conf *config.Config, root, procPath string) error {
	if err := os.MkdirAll(filepath.Join(root, "dev"), 0777); err != nil {
		return fmt.Errorf("creating dev directory: %v", err)
	}
	if spec.Linux == nil {
		return nil
	}
	nvproxyEnabled := specutils.NVProxyEnabled(spec, conf)
	tpuproxyEnabled := specutils.TPUProxyEnabled(spec, conf)
	rdmaproxyEnabled := specutils.RDMAEnabled(spec, conf)
	for _, dev := range spec.Linux.Devices {
		if specutils.IsDRMCharDevice(dev) {
			continue
		}
		if !ShouldExposeDevice(dev.Path, nvproxyEnabled, tpuproxyEnabled, rdmaproxyEnabled) {
			continue
		}
		// The rootfs may contain symlinks at dev.Path. Resolve them within root
		// so the mount point is never created outside the rootfs.
		dst, err := ResolveSymlinks(root, dev.Path)
		if err != nil {
			return fmt.Errorf("resolving symlinks to %q: %v", dev.Path, err)
		}
		log.Infof("Mounting device %q as bind mount at %q", dev.Path, dst)
		if err := specutils.SafeSetupAndMount(dev.Path, dst, "bind", unix.MS_BIND, procPath); err != nil {
			return fmt.Errorf("mounting %q: %v", dev.Path, err)
		}
	}
	return nil
}

// devGoferRootInodeLimit bounds the private dev tmpfs while accommodating
// 2048 IMEX channels and ordinary devices and directories.
const devGoferRootInodeLimit = 4096

// setupDevGoferRoot creates a private tmpfs with canonical render nodes and
// returns an open FD for its dev directory.
func setupDevGoferRoot(conf *config.Config, procPath, bundleDir string, renderNodePaths []string) (devRoot DevGoferRoot, retErr error) {
	devRoot.FD = -1
	if len(renderNodePaths) == 0 {
		return devRoot, nil
	}
	var rootPath string
	var err error
	if conf.TestOnlyAllowRunAsCurrentUserWithoutChroot {
		rootPath, err = os.MkdirTemp(bundleDir, "dev-gofer-")
	} else {
		rootPath = "/proc/fs/dev-gofer"
		err = os.Mkdir(rootPath, 0755)
	}
	if err != nil {
		return devRoot, fmt.Errorf("creating dev gofer root: %w", err)
	}
	flags := uintptr(unix.MS_NOSUID | unix.MS_NOEXEC)
	if err := specutils.SafeMount("runsc-dev-gofer", rootPath, "tmpfs", flags, fmt.Sprintf("mode=0755,size=16M,nr_inodes=%d", devGoferRootInodeLimit), procPath); err != nil {
		_ = os.Remove(rootPath)
		return devRoot, fmt.Errorf("mounting dev gofer tmpfs: %w", err)
	}
	devRoot.RootPath = rootPath
	defer func() {
		if retErr != nil {
			_ = cleanupDevGoferRoot(&devRoot)
		}
	}()
	if err := os.MkdirAll(filepath.Join(rootPath, "dev"), 0755); err != nil {
		return devRoot, fmt.Errorf("creating dev gofer dev directory: %w", err)
	}
	for _, path := range renderNodePaths {
		if err := mountHostDevice(path, rootPath, procPath); err != nil {
			return devRoot, err
		}
	}
	devPath := filepath.Join(rootPath, "dev")
	fd, err := unix.Open(devPath, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return devRoot, fmt.Errorf("opening dev gofer root %q: %w", devPath, err)
	}
	devRoot.FD = fd
	return devRoot, nil
}

// mountNvidiaHookDevices binds the character devices present in the final
// hook-prepared root into the private dev gofer root. Their names are the
// device names that nvproxy uses for hook-based GPU discovery.
func mountNvidiaHookDevices(spec *specs.Spec, conf *config.Config, root, privateRoot, procPath string) error {
	if !specutils.GPUFunctionalityRequestedViaHook(spec, conf) {
		return nil
	}
	fabricIMEXManagement, err := fabricIMEXManagementEnabled(spec, conf, true)
	if err != nil {
		return err
	}
	shouldExpose := func(path string) bool {
		return ShouldExposeDeviceWithRenderRoot(path, true, false, false, fabricIMEXManagement)
	}
	for _, dir := range []string{"", "nvidia-caps", "nvidia-caps-imex-channels"} {
		if err := mountNvidiaHookDevicesFromDir(spec, root, privateRoot, procPath, dir, shouldExpose); err != nil {
			return err
		}
	}
	return nil
}

// mountNvidiaHookDevicesFromDir binds devices from one hook-prepared NVIDIA
// device directory whose paths pass shouldExpose. It checks and reopens each
// candidate with mount identity rather than retaining candidate FDs.
func mountNvidiaHookDevicesFromDir(spec *specs.Spec, root, privateRoot, procPath, relativeDir string, shouldExpose func(string) bool) error {
	devPath := filepath.Join("/dev", relativeDir)
	dirFD, err := openBeneath(root, devPath, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("opening NVIDIA hook device directory: %w", err)
	}
	dir := os.NewFile(uintptr(dirFD), devPath)
	defer dir.Close()
	entries, err := dir.ReadDir(-1)
	if err != nil {
		return fmt.Errorf("reading NVIDIA hook devices: %w", err)
	}
	specDevicePaths := make(map[string]struct{})
	if spec.Linux != nil {
		specDevicePaths = make(map[string]struct{}, len(spec.Linux.Devices))
		for _, dev := range spec.Linux.Devices {
			specDevicePaths[dev.Path] = struct{}{}
		}
	}
	snapshot := &mountInfoSnapshot{}
	devices := make([]PreparedDevice, 0)
	for _, entry := range entries {
		path := filepath.Join(devPath, entry.Name())
		if !shouldExpose(path) {
			continue
		}
		if _, ok := specDevicePaths[path]; ok {
			continue
		}
		fd, err := unix.Openat(dirFD, entry.Name(), unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return fmt.Errorf("opening NVIDIA hook device %q: %w", path, err)
		}
		mounted, err := preparedFDMountPointExists(procPath, fd, snapshot)
		if err != nil {
			_ = unix.Close(fd)
			return err
		}
		if !mounted {
			_ = unix.Close(fd)
			continue
		}
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil {
			_ = unix.Close(fd)
			return fmt.Errorf("stat NVIDIA hook device %q: %w", path, err)
		}
		if err := unix.Close(fd); err != nil {
			return fmt.Errorf("closing NVIDIA hook device %q: %w", path, err)
		}
		devices = append(devices, PreparedDevice{Path: path, Major: int64(unix.Major(st.Rdev)), Minor: int64(unix.Minor(st.Rdev))})
	}
	return mountPreparedDevices(devices, root, privateRoot, procPath, snapshot)
}

var statx = unix.Statx
var statfs = unix.Statfs
var preparedDeviceRemovedForReport = preparedDeviceRemovedBeneath
var readMountInfo = func(procPath string) ([]byte, error) {
	return os.ReadFile(filepath.Join(procPath, "thread-self", "mountinfo"))
}

// mountInfoSnapshot holds one parsed mount table for a bounded setup phase.
type mountInfoSnapshot struct {
	byID            map[int]mountInfoRecord
	byMountPoint    map[string][]int
	records         []mountInfoRecord
	valid           bool
	longChainAllocs int
}

// read returns the current snapshot or reads and parses mountinfo once.
func (s *mountInfoSnapshot) read(procPath string) (*mountInfoSnapshot, error) {
	if s != nil && s.valid {
		return s, nil
	}
	data, err := readMountInfo(procPath)
	if err != nil {
		return nil, fmt.Errorf("reading mountinfo: %w", err)
	}
	parsed := &mountInfoSnapshot{byID: make(map[int]mountInfoRecord), valid: true}
	unescapeMountPoint := strings.NewReplacer("\\040", " ", "\\011", "\t", "\\012", "\n", "\\134", "\\").Replace
	for _, line := range strings.Split(string(data), "\n") {
		// Mountinfo uses ASCII spaces between fields. Other whitespace is path data.
		fields := strings.FieldsFunc(line, func(r rune) bool { return r == ' ' })
		if len(fields) < 5 {
			continue
		}
		mountID, err := strconv.Atoi(fields[0])
		if err != nil {
			return nil, fmt.Errorf("parsing mountinfo mount ID: %w", err)
		}
		parentID, err := strconv.Atoi(fields[1])
		if err != nil {
			return nil, fmt.Errorf("parsing mountinfo parent ID: %w", err)
		}
		record := mountInfoRecord{
			id:           mountID,
			parentID:     parentID,
			mountPoint:   unescapeMountPoint(fields[4]),
			deviceNumber: fields[2],
		}
		parsed.byID[mountID] = record
		parsed.records = append(parsed.records, record)
	}
	if s != nil {
		*s = *parsed
		return s, nil
	}
	return parsed, nil
}

// invalidate discards the snapshot before a mount membership change.
func (s *mountInfoSnapshot) invalidate() {
	if s != nil {
		*s = mountInfoSnapshot{}
	}
}

// addMount appends one validated mount without reparsing the current table.
func (s *mountInfoSnapshot) addMount(record mountInfoRecord) error {
	if s == nil || !s.valid {
		return nil
	}
	if _, ok := s.byID[record.id]; ok {
		return fmt.Errorf("mount ID %d is already present", record.id)
	}
	s.byID[record.id] = record
	s.records = append(s.records, record)
	if s.byMountPoint == nil {
		s.byMountPoint = make(map[string][]int)
	}
	s.byMountPoint[record.mountPoint] = append(s.byMountPoint[record.mountPoint], len(s.records)-1)
	return nil
}

// mountPointIndex returns exact mountpoint keys with their record indexes.
func (s *mountInfoSnapshot) mountPointIndex() map[string][]int {
	if s.byMountPoint == nil {
		s.byMountPoint = make(map[string][]int, len(s.records))
		for i, record := range s.records {
			s.byMountPoint[record.mountPoint] = append(s.byMountPoint[record.mountPoint], i)
		}
	}
	return s.byMountPoint
}

// coveringMountPointIDs returns records at the root, path and its ancestor paths.
func (s *mountInfoSnapshot) coveringMountPointIDs(path string) []int {
	index := s.mountPointIndex()
	ids := append([]int(nil), index["/"]...)
	for current := path; current != "/"; current = filepath.Dir(current) {
		ids = append(ids, index[current]...)
	}
	return ids
}

// preparedMountPointExists reports whether path is a mountpoint in the
// prepared root. Hook-provided devices are mounts, not image-only nodes.
func preparedMountPointExists(procPath, path string) (bool, error) {
	var st unix.Statx_t
	if err := statx(unix.AT_FDCWD, path, 0, unix.STATX_MNT_ID, &st); err != nil {
		if !errors.Is(err, unix.EINVAL) {
			return false, err
		}
		return mountInfoMountPointExists(procPath, path)
	}
	if st.Mask&unix.STATX_MNT_ID != 0 {
		return statxMountPointExists(procPath, path, &st, nil)
	}
	return mountInfoMountPointExists(procPath, path)
}

// mountIDForFD returns the mount ID recorded for fd by procfs.
func mountIDForFD(procPath string, fd int) (int, error) {
	data, err := os.ReadFile(fmt.Sprintf("%s/self/fdinfo/%d", procPath, fd))
	if err != nil {
		return -1, err
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == "mnt_id:" {
			return strconv.Atoi(fields[1])
		}
	}
	return -1, fmt.Errorf("mount ID for FD %d is unavailable", fd)
}

// preparedFDMountPointExists reports whether fd belongs to a currently visible
// mount while using only that pinned object's metadata.
func preparedFDMountPointExists(procPath string, fd int, snapshot *mountInfoSnapshot) (bool, error) {
	pinnedPath := fmt.Sprintf("%s/self/fd/%d", procPath, fd)
	var st unix.Statx_t
	if err := statx(fd, "", unix.AT_EMPTY_PATH, unix.STATX_MNT_ID, &st); err == nil {
		if st.Mask&unix.STATX_MNT_ID != 0 {
			return statxMountPointExists(procPath, pinnedPath, &st, snapshot)
		}
	} else if !errors.Is(err, unix.EINVAL) {
		return false, err
	}
	_, mounted, err := statVisibleMountFD(procPath, fd, snapshot)
	return mounted, err
}

// mountInfoMountPointExists reports whether path is a mountpoint using the
// mount table. It supports kernels without STATX_ATTR_MOUNT_ROOT.
func mountInfoMountPointExists(procPath, path string) (bool, error) {
	_, mounted, err := statVisibleMount(procPath, path)
	return mounted, err
}

// statVisibleMount returns metadata and mount provenance from one path
// resolution so a directory replacement cannot change the device number.
func statVisibleMount(procPath, path string) (unix.Stat_t, bool, error) {
	resolvedPath, err := filepath.EvalSymlinks(path)
	if err != nil {
		return unix.Stat_t{}, false, err
	}
	var st unix.Stat_t
	if err := unix.Stat(resolvedPath, &st); err != nil {
		return unix.Stat_t{}, false, err
	}
	deviceNumber := fmt.Sprintf("%d:%d", unix.Major(st.Dev), unix.Minor(st.Dev))
	visibleMountPoint, _, err := visibleMountInfo(procPath, resolvedPath, deviceNumber)
	if err != nil {
		return unix.Stat_t{}, false, err
	}
	return st, visibleMountPoint == resolvedPath, nil
}

// resolveMountPath resolves proc FD links without calling stat on a path that
// may be hidden by a later mount.
func resolveMountPath(procPath, path string) (string, error) {
	fdPrefix := filepath.Join(procPath, "self", "fd") + "/"
	if strings.HasPrefix(path, fdPrefix) {
		return os.Readlink(path)
	}
	return filepath.EvalSymlinks(path)
}

// statVisibleMountFD returns metadata and current mount provenance from fd.
func statVisibleMountFD(procPath string, fd int, snapshot *mountInfoSnapshot) (unix.Stat_t, bool, error) {
	pinnedPath := fmt.Sprintf("%s/self/fd/%d", procPath, fd)
	resolvedPath, err := resolveMountPath(procPath, pinnedPath)
	if err != nil {
		return unix.Stat_t{}, false, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return unix.Stat_t{}, false, err
	}
	mountID, err := mountIDForFD(procPath, fd)
	if err != nil {
		return unix.Stat_t{}, false, err
	}
	deviceNumber := fmt.Sprintf("%d:%d", unix.Major(st.Dev), unix.Minor(st.Dev))
	visibleMountPoint, visibleMountID, err := visibleMountInfoWithSnapshot(procPath, resolvedPath, deviceNumber, snapshot)
	if err != nil {
		return unix.Stat_t{}, false, err
	}
	return st, visibleMountPoint == resolvedPath && visibleMountID == mountID, nil
}

// statxMountPointExists checks visible mount provenance against metadata
// already returned by statx without reading device metadata again.
func statxMountPointExists(procPath, path string, st *unix.Statx_t, snapshot *mountInfoSnapshot) (bool, error) {
	resolvedPath, err := resolveMountPath(procPath, path)
	if err != nil {
		return false, err
	}
	deviceNumber := fmt.Sprintf("%d:%d", st.Dev_major, st.Dev_minor)
	visibleMountPoint, visibleMountID, err := visibleMountInfoWithSnapshot(procPath, resolvedPath, deviceNumber, snapshot)
	if err != nil {
		return false, err
	}
	return visibleMountPoint == resolvedPath && visibleMountID == int(st.Mnt_id), nil
}

// mountInfoRecord describes one mount in the current namespace.
type mountInfoRecord struct {
	id           int
	parentID     int
	mountPoint   string
	deviceNumber string
}

// visibleMountInfo returns a mount root at resolvedPath only when parent IDs
// prove that it is visible. Ambiguous mount stacks fail closed without using
// numeric IDs or mountinfo order as stacking order.
func visibleMountInfo(procPath, resolvedPath, deviceNumber string) (string, int, error) {
	return visibleMountInfoWithSnapshot(procPath, resolvedPath, deviceNumber, nil)
}

// visibleMountInfoWithSnapshot uses snapshot when it is non-nil.
func visibleMountInfoWithSnapshot(procPath, resolvedPath, deviceNumber string, snapshot *mountInfoSnapshot) (string, int, error) {
	table, err := snapshot.read(procPath)
	if err != nil {
		return "", -1, err
	}
	byID := table.byID
	visible := -1
	coveringIDs := table.coveringMountPointIDs(resolvedPath)
	candidateIDs := table.mountPointIndex()[resolvedPath]
	for _, i := range candidateIDs {
		candidate := table.records[i]
		ancestry := make(map[int]bool)
		for current := candidate.parentID; ; {
			if ancestry[current] {
				break
			}
			record, ok := byID[current]
			if !ok {
				break
			}
			ancestry[current] = true
			current = record.parentID
		}
		coveredOrAmbiguous := false
		for _, j := range coveringIDs {
			other := table.records[j]
			if i == j {
				continue
			}
			if mountIsAncestor(table, candidate.id, other.id) {
				coveredOrAmbiguous = true
				break
			}
			covered := false
			for ancestorID := range ancestry {
				if mountIsAncestor(table, other.id, ancestorID) {
					covered = true
					break
				}
				ancestor := byID[ancestorID]
				if other.mountPoint == resolvedPath && ancestor.mountPoint != "/" && other.mountPoint != ancestor.mountPoint && strings.HasPrefix(other.mountPoint, ancestor.mountPoint+"/") {
					covered = true
					break
				}
				// A mount below a replacement ancestor on another branch is hidden
				// even when it does not occupy the exact queried path.
				if other.mountPoint != resolvedPath && ancestor.mountPoint != "/" && other.mountPoint != ancestor.mountPoint && strings.HasPrefix(other.mountPoint, ancestor.mountPoint+"/") && !mountIsAncestor(table, ancestorID, other.id) {
					covered = true
					break
				}
			}
			if !covered {
				coveredOrAmbiguous = true
				break
			}
		}
		if coveredOrAmbiguous {
			continue
		}
		if visible >= 0 {
			return "", -1, fmt.Errorf("ambiguous mount stack at %q", resolvedPath)
		}
		visible = i
	}
	if visible < 0 {
		return "", -1, nil
	}
	record := table.records[visible]
	if record.deviceNumber != deviceNumber {
		return "", -1, fmt.Errorf("visible mount at %q has device %s, want %s", record.mountPoint, record.deviceNumber, deviceNumber)
	}
	return record.mountPoint, record.id, nil
}

// mountIsAncestor reports whether ancestorID is in descendantID's parent chain.
func mountIsAncestor(table *mountInfoSnapshot, ancestorID, descendantID int) bool {
	byID := table.byID
	var shortChain [8]int
	shortLen := 0
	var longChain map[int]bool
	for current := descendantID; ; {
		if current == ancestorID {
			return true
		}
		for _, id := range shortChain[:shortLen] {
			if id == current {
				return false
			}
		}
		if shortLen < len(shortChain) {
			shortChain[shortLen] = current
			shortLen++
		} else {
			if longChain == nil {
				longChain = make(map[int]bool)
				table.longChainAllocs++
			}
			if longChain[current] {
				return false
			}
			longChain[current] = true
		}
		record, ok := byID[current]
		if !ok {
			return false
		}
		current = record.parentID
	}
}

// preparedDeviceMetadata describes a candidate using one metadata snapshot.
type preparedDeviceMetadata struct {
	mode    uint16
	major   int64
	minor   int64
	mounted bool
}

// dirnamePreservingDotDot returns the parent of path without cleaning dot-dot
// components that must be resolved after intermediate symlinks.
func dirnamePreservingDotDot(path string) string {
	index := strings.LastIndex(path, "/")
	if index < 0 {
		return "."
	}
	if index == 0 {
		return "/"
	}
	return path[:index]
}

// statPreparedDevice returns candidate metadata and mount provenance without
// opening the device. Parent directories are confined with RESOLVE_IN_ROOT
// and final components use no-follow statx so no device open is needed.
func statPreparedDevice(root, procPath, path string) (preparedDeviceMetadata, error) {
	return statPreparedDeviceWithSnapshot(root, procPath, path, nil)
}

// statPreparedDeviceWithSnapshot uses snapshot when it is non-nil.
func statPreparedDeviceWithSnapshot(root, procPath, path string, snapshot *mountInfoSnapshot) (preparedDeviceMetadata, error) {
	resolvedRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return preparedDeviceMetadata{}, err
	}
	currentPath := path
	for range 255 {
		parentFD, err := openBeneath(root, dirnamePreservingDotDot(currentPath), unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC)
		if err != nil {
			return preparedDeviceMetadata{}, err
		}
		base := filepath.Base(currentPath)
		var st unix.Statx_t
		err = statx(parentFD, base, unix.AT_SYMLINK_NOFOLLOW, unix.STATX_MNT_ID, &st)
		if err == nil && st.Mode&unix.S_IFMT == unix.S_IFLNK {
			buf := make([]byte, 4096)
			n, readlinkErr := unix.Readlinkat(parentFD, base, buf)
			if readlinkErr != nil {
				_ = unix.Close(parentFD)
				return preparedDeviceMetadata{}, readlinkErr
			}
			if n == len(buf) {
				_ = unix.Close(parentFD)
				return preparedDeviceMetadata{}, fmt.Errorf("symlink target for %q exceeds %d bytes", currentPath, len(buf))
			}
			target := string(buf[:n])
			if filepath.IsAbs(target) {
				currentPath = target
				_ = unix.Close(parentFD)
				continue
			}
			parentPath, err := filepath.EvalSymlinks(fmt.Sprintf("%s/self/fd/%d", procPath, parentFD))
			if err != nil {
				_ = unix.Close(parentFD)
				return preparedDeviceMetadata{}, err
			}
			relativeParent, err := filepath.Rel(resolvedRoot, parentPath)
			if err != nil {
				_ = unix.Close(parentFD)
				return preparedDeviceMetadata{}, err
			}
			if relativeParent == ".." || strings.HasPrefix(relativeParent, "../") {
				_ = unix.Close(parentFD)
				return preparedDeviceMetadata{}, fmt.Errorf("resolved parent %q is outside root %q", parentPath, resolvedRoot)
			}
			currentPath = "/" + relativeParent + "/" + target
			_ = unix.Close(parentFD)
			continue
		}
		if err != nil {
			if errors.Is(err, unix.EINVAL) {
				preparedFD, openErr := openBeneath(root, currentPath, unix.O_PATH|unix.O_CLOEXEC)
				if openErr != nil {
					_ = unix.Close(parentFD)
					return preparedDeviceMetadata{}, openErr
				}
				stat, mounted, statErr := statVisibleMountFD(procPath, preparedFD, snapshot)
				_ = unix.Close(preparedFD)
				_ = unix.Close(parentFD)
				return preparedDeviceMetadata{
					mode:    uint16(stat.Mode),
					major:   int64(unix.Major(stat.Rdev)),
					minor:   int64(unix.Minor(stat.Rdev)),
					mounted: mounted,
				}, statErr
			}
			_ = unix.Close(parentFD)
			return preparedDeviceMetadata{}, err
		}
		metadata := preparedDeviceMetadata{
			mode:  st.Mode,
			major: int64(st.Rdev_major),
			minor: int64(st.Rdev_minor),
		}
		leafFD, err := unix.Openat(parentFD, base, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			_ = unix.Close(parentFD)
			return preparedDeviceMetadata{}, err
		}
		pinnedPath := fmt.Sprintf("%s/self/fd/%d", procPath, leafFD)
		if err := verifyPreparedDeviceIdentity(leafFD, base, &st); err != nil {
			_ = unix.Close(leafFD)
			_ = unix.Close(parentFD)
			return preparedDeviceMetadata{}, err
		}
		if st.Mask&unix.STATX_MNT_ID != 0 {
			mounted, mountErr := statxMountPointExists(procPath, pinnedPath, &st, snapshot)
			_ = unix.Close(leafFD)
			_ = unix.Close(parentFD)
			metadata.mounted = mounted
			return metadata, mountErr
		}
		resolvedPath, err := filepath.EvalSymlinks(pinnedPath)
		if err != nil {
			_ = unix.Close(leafFD)
			_ = unix.Close(parentFD)
			return preparedDeviceMetadata{}, err
		}
		deviceNumber := fmt.Sprintf("%d:%d", st.Dev_major, st.Dev_minor)
		pinnedMountID, err := mountIDForFD(procPath, leafFD)
		if err != nil {
			_ = unix.Close(leafFD)
			_ = unix.Close(parentFD)
			return preparedDeviceMetadata{}, err
		}
		visibleMountPoint, visibleMountID, mountErr := visibleMountInfoWithSnapshot(procPath, resolvedPath, deviceNumber, snapshot)
		_ = unix.Close(leafFD)
		_ = unix.Close(parentFD)
		metadata.mounted = visibleMountPoint == resolvedPath && visibleMountID == pinnedMountID
		return metadata, mountErr
	}
	return preparedDeviceMetadata{}, fmt.Errorf("too many symlinks while resolving %q", path)
}

// verifyPreparedDeviceIdentity requires the pinned object to retain the inode,
// mode, filesystem and device number captured by the original no-follow statx.
func verifyPreparedDeviceIdentity(fd int, base string, st *unix.Statx_t) error {
	var current unix.Statx_t
	if err := statx(fd, "", unix.AT_EMPTY_PATH, unix.STATX_MNT_ID, &current); err != nil {
		return err
	}
	if !samePreparedDeviceIdentity(&current, st) {
		return fmt.Errorf("prepared device %q changed during mountinfo resolution", base)
	}
	return nil
}

var openMountDestination = func(dst string) (int, error) {
	return unix.Openat2(unix.AT_FDCWD, dst, &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_NOFOLLOW | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS,
	})
}

// verifyPinnedCharDeviceMount checks that fd identifies the character device
// mounted from source and that its mount IDs are consistent.
func verifyPinnedCharDeviceMount(fd int, procPath string, source *unix.Stat_t) error {
	var destination unix.Stat_t
	if err := unix.Fstat(fd, &destination); err != nil {
		return err
	}
	if destination.Mode&unix.S_IFMT != unix.S_IFCHR || destination.Ino != source.Ino || destination.Dev != source.Dev || destination.Rdev != source.Rdev {
		return fmt.Errorf("mounted character device identity changed")
	}
	mountID, err := mountIDForFD(procPath, fd)
	if err != nil {
		return err
	}
	var st unix.Statx_t
	if err := statx(fd, "", unix.AT_EMPTY_PATH, unix.STATX_MNT_ID, &st); err != nil {
		if !errors.Is(err, unix.EINVAL) {
			return err
		}
		return nil
	}
	if st.Mask&unix.STATX_MNT_ID != 0 {
		if int(st.Mnt_id) != mountID {
			return fmt.Errorf("character device mount ID changed")
		}
		if st.Attributes&unix.STATX_ATTR_MOUNT_ROOT == 0 {
			return fmt.Errorf("character device is not a mount root")
		}
	}
	return nil
}

// mountPinnedCharDeviceFD binds the character device at fd to dst and closes
// fd after the mount.
func mountPinnedCharDeviceFD(fd int, dst, procPath string) error {
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return fmt.Errorf("stat character device for %q: %w", dst, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFCHR {
		return fmt.Errorf("character device for %q has mode %#o", dst, st.Mode)
	}
	pinnedSrc := fmt.Sprintf("%s/self/fd/%d", procPath, fd)
	if err := specutils.SafeSetupAndMount(pinnedSrc, dst, "bind", unix.MS_BIND, procPath); err != nil {
		return fmt.Errorf("mounting character device for %q: %w", dst, err)
	}
	var mountStats unix.Statfs_t
	if err := statfs(dst, &mountStats); err != nil {
		return fmt.Errorf("stat character device mount for %q: %w", dst, err)
	}
	dstFD, err := openMountDestination(dst)
	if err != nil {
		return fmt.Errorf("opening character device mount for %q: %w", dst, err)
	}
	if err := verifyPinnedCharDeviceMount(dstFD, procPath, &st); err != nil {
		_ = unix.Close(dstFD)
		return fmt.Errorf("validating character device mount for %q: %w", dst, err)
	}
	pinnedPath := fmt.Sprintf("%s/self/fd/%d", procPath, dstFD)
	var pinnedStats unix.Statfs_t
	if err := statfs(pinnedPath, &pinnedStats); err != nil {
		_ = unix.Close(dstFD)
		return fmt.Errorf("stat pinned character device mount for %q: %w", dst, err)
	}
	if pinnedStats.Flags != mountStats.Flags {
		_ = unix.Close(dstFD)
		return fmt.Errorf("character device mount flags changed for %q", dst)
	}
	if err := clearPinnedDeviceMountNodevWithStats(dstFD, procPath, pinnedStats); err != nil {
		_ = unix.Close(dstFD)
		return fmt.Errorf("clearing nodev on character device for %q: %w", dst, err)
	}
	if err := unix.Close(dstFD); err != nil {
		return fmt.Errorf("closing character device mount for %q: %w", dst, err)
	}
	return nil
}

// clearPinnedDeviceMountNodev clears inherited nodev through an O_PATH FD for
// a device mount while preserving its other mount flags.
func clearPinnedDeviceMountNodev(fd int, procPath string) error {
	pinnedPath := fmt.Sprintf("%s/self/fd/%d", procPath, fd)
	var mountStats unix.Statfs_t
	if err := statfs(pinnedPath, &mountStats); err != nil {
		return err
	}
	return clearPinnedDeviceMountNodevWithStats(fd, procPath, mountStats)
}

// clearPinnedDeviceMountNodevWithStats remounts a pinned device using validated
// mount flags.
func clearPinnedDeviceMountNodevWithStats(fd int, procPath string, mountStats unix.Statfs_t) error {
	if mountStats.Flags&unix.ST_NODEV == 0 {
		return nil
	}
	flags := lockedMountFlags(0, mountStats.Flags) &^ unix.MS_NODEV
	if mountStats.Flags&unix.ST_NOSUID != 0 {
		flags |= unix.MS_NOSUID
	}
	flags |= unix.MS_REMOUNT | unix.MS_BIND
	pinnedPath := fmt.Sprintf("%s/self/fd/%d", procPath, fd)
	return unix.Mount("", pinnedPath, "bind", uintptr(flags), "")
}

// concealDevGoferRoot covers the private tmpfs with an empty read-only mount.
// Its original mount and child device mounts remain usable through devRoot.FD.
func concealDevGoferRoot(devRoot *DevGoferRoot, procPath string) error {
	if devRoot.RootPath == "" {
		return nil
	}
	flags := uintptr(unix.MS_RDONLY | unix.MS_NOSUID | unix.MS_NODEV | unix.MS_NOEXEC)
	if err := specutils.SafeMount("runsc-dev-gofer-mask", devRoot.RootPath, "tmpfs", flags, "mode=000,size=4k,nr_inodes=1", procPath); err != nil {
		return fmt.Errorf("concealing dev gofer root: %w", err)
	}
	devRoot.maskedRootPath = devRoot.RootPath
	devRoot.RootPath = ""
	return nil
}

// cleanupDevGoferRoot releases the FD, retained hook root view and private
// tmpfs. It is safe to call more than once.
func cleanupDevGoferRoot(devRoot *DevGoferRoot) error {
	var retErr error
	if devRoot.renderHookView != nil {
		if err := unmountRenderHookView(*devRoot.renderHookView); err != nil {
			retErr = err
		}
		devRoot.renderHookView = nil
	}
	rootPath := devRoot.RootPath
	if devRoot.maskedRootPath != "" {
		rootPath = devRoot.maskedRootPath
		if err := unix.Unmount(rootPath, unix.MNT_DETACH); err != nil {
			retErr = fmt.Errorf("unmounting dev gofer mask: %w", err)
		} else if err := unix.Unmount(rootPath, unix.MNT_DETACH); err != nil {
			retErr = fmt.Errorf("unmounting concealed dev gofer root: %w", err)
		}
		devRoot.maskedRootPath = ""
	} else if rootPath != "" {
		if err := unix.Unmount(rootPath, unix.MNT_DETACH); err != nil {
			retErr = fmt.Errorf("unmounting dev gofer root: %w", err)
		}
	}
	if rootPath != "" {
		if err := os.Remove(rootPath); err != nil && retErr == nil {
			retErr = fmt.Errorf("removing dev gofer root mountpoint: %w", err)
		}
		devRoot.RootPath = ""
	}
	if devRoot.FD >= 0 {
		if err := unix.Close(devRoot.FD); err != nil && retErr == nil {
			retErr = fmt.Errorf("closing dev gofer root FD: %w", err)
		}
		devRoot.FD = -1
	}
	return retErr
}

// setupDevWithRenderNodePaths mounts devices from the OCI spec using the
// canonical render-node paths already selected for the spec.
func setupDevWithRenderNodePaths(spec *specs.Spec, conf *config.Config, root, procPath string, renderNodePaths []string) error {
	if err := setupPathSelectedDevices(spec, conf, root, procPath, renderNodePaths); err != nil {
		return err
	}
	for _, path := range renderNodePaths {
		if err := mountHostDevice(path, root, procPath); err != nil {
			return err
		}
	}
	return nil
}

// renderHookView identifies writable storage for missing render aliases in
// the CreateContainer hook's view and the mounted view's storage identity.
type renderHookView struct {
	destination   string
	source        string
	mountView     func(renderHookView, string, string, string) (renderHookView, error)
	mountPoint    string
	devMountPoint string
	storage       string
	storageLock   *os.File
	statfsFlags   int64
	retain        bool
	tmpfsOptions  string
}

// renderStagingMount identifies one staged mount by its destination and inode.
type renderStagingMount struct {
	mountPoint string
	stat       unix.Stat_t
}

// renderHookMountSymlink records one image link whose spelling must remain
// visible while a staging view is active.
type renderHookMountSymlink struct {
	target string
}

// renderHookViews tracks mounted hook views in mount order and the root view
// retained for non-render hook effects.
type renderHookViews struct {
	mounted               []renderHookView
	root                  *renderHookView
	containerRoot         string
	procPath              string
	stagingMountIDs       map[int]renderStagingMount
	stagingPaths          map[string]os.FileInfo
	stagingDirectories    map[string]unix.Statx_t
	mountSymlinks         map[string]renderHookMountSymlink
	characterDevicePolicy config.CharacterDevicePolicy
}

// stagingOwner returns the longest view containing path, or the container root
// for entries staged directly in the image.
func (v *renderHookViews) stagingOwner(path string) (string, error) {
	if !pathWithinMount(path, v.containerRoot) {
		return "", fmt.Errorf("render staging path %q is outside container root %q", path, v.containerRoot)
	}
	owner := v.containerRoot
	for _, view := range v.mounted {
		if view.mountPoint != "" && pathWithinMount(path, view.mountPoint) && len(view.mountPoint) > len(owner) {
			owner = view.mountPoint
		}
	}
	if v.root != nil && v.root.mountPoint != "" && pathWithinMount(path, v.root.mountPoint) && len(v.root.mountPoint) > len(owner) {
		owner = v.root.mountPoint
	}
	return owner, nil
}

// stagingForView returns the entries owned by rootPath.
func (v *renderHookViews) stagingForView(rootPath string) (map[string]os.FileInfo, map[string]unix.Statx_t, error) {
	paths := make(map[string]os.FileInfo)
	for path, info := range v.stagingPaths {
		owner, err := v.stagingOwner(path)
		if err != nil {
			return nil, nil, err
		}
		if owner == rootPath {
			paths[path] = info
		}
	}
	directories := make(map[string]unix.Statx_t)
	for path, identity := range v.stagingDirectories {
		owner, err := v.stagingOwner(path)
		if err != nil {
			return nil, nil, err
		}
		if owner == rootPath {
			directories[path] = identity
		}
	}
	return paths, directories, nil
}

// pruneRenderHookViewStaging prunes only entries owned by rootPath.
func (v *renderHookViews) pruneRenderHookViewStaging(rootPath, procPath string) error {
	paths, directories, err := v.stagingForView(rootPath)
	if err != nil {
		return err
	}
	return pruneRenderHookStagingPaths(rootPath, paths, directories, procPath)
}

// Finalize unmounts hook-only staging and prunes render placeholders from
// writable mounts while preserving other hook writes. Retained tmpfs and root
// views restore their original mount attributes.
func (v *renderHookViews) Finalize(devRoot *DevGoferRoot, procPath string) error {
	for i := len(v.mounted) - 1; i >= 0; i-- {
		view := v.mounted[i]
		if view.destination == "/" {
			rootView := view
			v.root = &rootView
			devRoot.renderHookView = v.root
			continue
		}
		if view.mountView == nil || view.retain {
			continue
		}
		if err := unmountRenderHookView(view); err != nil {
			return err
		}
	}
	if len(v.mounted) == 0 && v.root == nil && len(v.stagingMountIDs) == 0 && len(v.stagingPaths) == 0 && len(v.stagingDirectories) == 0 {
		return nil
	}
	if err := unmountRenderHookStaging(v.stagingMountIDs, procPath); err != nil {
		return err
	}
	for i := len(v.mounted) - 1; i >= 0; i-- {
		view := v.mounted[i]
		if view.destination == "/" {
			continue
		}
		if view.mountView != nil && !view.retain || view.mountPoint == "" {
			continue
		}
		if err := v.pruneRenderHookViewStaging(view.mountPoint, procPath); err != nil {
			return fmt.Errorf("pruning render hook staging paths: %w", err)
		}
		if view.retain {
			if err := setRenderHookRootAttrs(view.mountPoint, v.characterDevicePolicy, view.statfsFlags); err != nil {
				return fmt.Errorf("setting retained hook mount attributes: %w", err)
			}
		}
	}
	if v.root != nil {
		if err := v.pruneRenderHookViewStaging(v.root.mountPoint, procPath); err != nil {
			return fmt.Errorf("pruning render hook staging paths: %w", err)
		}
		if err := setRenderHookRootAttrs(v.root.mountPoint, v.characterDevicePolicy, v.root.statfsFlags); err != nil {
			return fmt.Errorf("setting retained root mount attributes: %w", err)
		}
	} else if len(v.stagingPaths) != 0 || len(v.stagingDirectories) != 0 {
		if err := v.pruneRenderHookViewStaging(v.containerRoot, procPath); err != nil {
			return fmt.Errorf("pruning image render hook staging paths: %w", err)
		}
	}
	v.mounted = nil
	return nil
}

// Cleanup attempts to unmount every remaining view and remove all runtime-owned
// storage, returning the joined cleanup errors.
func (v *renderHookViews) Cleanup() error {
	var retErr error
	for i := len(v.mounted) - 1; i >= 0; i-- {
		if v.mounted[i].mountView == nil {
			continue
		}
		if err := unmountRenderHookView(v.mounted[i]); err != nil {
			retErr = errors.Join(retErr, err)
		}
	}
	if len(v.mounted) == 0 && v.root == nil && len(v.stagingMountIDs) == 0 && len(v.stagingPaths) == 0 && len(v.stagingDirectories) == 0 {
		return retErr
	}
	if err := unmountRenderHookStaging(v.stagingMountIDs, v.procPath); err != nil {
		retErr = errors.Join(retErr, err)
	}
	for i := len(v.mounted) - 1; i >= 0; i-- {
		if v.mounted[i].mountView != nil || v.mounted[i].mountPoint == "" {
			continue
		}
		if err := v.pruneRenderHookViewStaging(v.mounted[i].mountPoint, v.procPath); err != nil {
			retErr = errors.Join(retErr, fmt.Errorf("pruning render hook staging paths: %w", err))
		}
	}
	if v.root == nil && (len(v.stagingPaths) != 0 || len(v.stagingDirectories) != 0) {
		if err := v.pruneRenderHookViewStaging(v.containerRoot, v.procPath); err != nil {
			retErr = errors.Join(retErr, fmt.Errorf("pruning image render hook staging paths: %w", err))
		}
	}
	v.mounted = nil
	if v.root != nil {
		if err := unmountRenderHookView(*v.root); err != nil {
			retErr = errors.Join(retErr, err)
		}
		v.root = nil
	}
	return retErr
}

// unmountRenderHookStaging detaches every visible identity-checked leaf from
// one snapshot before rescanning newly uncovered mounts. Covered mounts stay
// beneath their replacements.
func unmountRenderHookStaging(stagingMountIDs map[int]renderStagingMount, procPath string) error {
	for len(stagingMountIDs) != 0 {
		snapshot := &mountInfoSnapshot{}
		if _, err := snapshot.read(procPath); err != nil {
			return fmt.Errorf("reading render-staging mounts: %w", err)
		}
		var records []mountInfoRecord
		for _, record := range snapshot.records {
			staged, ok := stagingMountIDs[record.id]
			if ok && filepath.Clean(record.mountPoint) == staged.mountPoint {
				records = append(records, record)
			}
		}
		if len(records) == 0 {
			return nil
		}
		slices.SortFunc(records, func(a, b mountInfoRecord) int {
			if len(a.mountPoint) > len(b.mountPoint) {
				return -1
			}
			if len(a.mountPoint) < len(b.mountPoint) {
				return 1
			}
			if a.id > b.id {
				return -1
			}
			if a.id < b.id {
				return 1
			}
			return 0
		})
		detached := false
		for _, record := range records {
			fd, err := openMountDestination(record.mountPoint)
			if os.IsNotExist(err) {
				continue
			}
			if err != nil {
				return fmt.Errorf("opening render-staging mount %q: %w", record.mountPoint, err)
			}
			visibleMountID, err := mountIDForFD(procPath, fd)
			var currentStat unix.Stat_t
			if statErr := unix.Fstat(fd, &currentStat); err == nil {
				err = statErr
			}
			if closeErr := unix.Close(fd); err == nil {
				err = closeErr
			}
			if err != nil {
				return fmt.Errorf("checking render-staging mount %q: %w", record.mountPoint, err)
			}
			staged := stagingMountIDs[record.id]
			if visibleMountID != record.id || currentStat.Dev != staged.stat.Dev || currentStat.Ino != staged.stat.Ino || currentStat.Rdev != staged.stat.Rdev || currentStat.Mode&unix.S_IFMT != staged.stat.Mode&unix.S_IFMT {
				continue
			}
			err = unix.Unmount(record.mountPoint, unix.MNT_DETACH)
			if err == nil {
				detached = true
				delete(stagingMountIDs, record.id)
				continue
			}
			if !errors.Is(err, unix.EINVAL) && !os.IsNotExist(err) {
				return fmt.Errorf("unmounting render-staging mount %q: %w", record.mountPoint, err)
			}
		}
		if !detached {
			return nil
		}
	}
	return nil
}

// pathCoveredByMount reports whether path is beneath a surviving mount other
// than the retained root mount.
func pathCoveredByMount(path, rootPath string, mountPoints map[string]bool) bool {
	for mountPoint := range mountPoints {
		if mountPoint != rootPath && pathWithinMount(mountPoint, rootPath) && pathWithinMount(path, mountPoint) {
			return true
		}
	}
	return false
}

// unchangedFileInfo reports whether current is the same inode as original and
// has not been modified since original was captured.
func unchangedFileInfo(current, original os.FileInfo) bool {
	if original == nil {
		return false
	}
	currentStat, currentOK := current.Sys().(*syscall.Stat_t)
	originalStat, originalOK := original.Sys().(*syscall.Stat_t)
	return currentOK && originalOK && os.SameFile(current, original) && currentStat.Ctim == originalStat.Ctim
}

// pruneRenderHookStagingPaths removes recorded render placeholders and empty
// staging-created directories while preserving other files and mount subtrees.
// Directory metadata is compared before placeholder removal changes its ctime.
func pruneRenderHookStagingPaths(rootPath string, stagingPaths map[string]os.FileInfo, stagingDirectories map[string]unix.Statx_t, procPath string) error {
	return pruneRenderHookStagingPathsWithSnapshot(rootPath, stagingPaths, stagingDirectories, procPath, &mountInfoSnapshot{})
}

// pruneRenderHookStagingPathsWithSnapshot prunes through the mount that
// actually received each placeholder and reuses one mount table snapshot.
func pruneRenderHookStagingPathsWithSnapshot(rootPath string, stagingPaths map[string]os.FileInfo, stagingDirectories map[string]unix.Statx_t, procPath string, snapshot *mountInfoSnapshot) error {
	if len(stagingPaths) == 0 && len(stagingDirectories) == 0 {
		return nil
	}
	unchangedDirectories := make(map[string]bool, len(stagingDirectories))
	for path, original := range stagingDirectories {
		path = filepath.Clean(path)
		if !pathWithinMount(path, rootPath) {
			return fmt.Errorf("staging directory %q is outside root %q", path, rootPath)
		}
		current, err := renderHookDirectoryIdentity(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		unchangedDirectories[path] = current.Mode&unix.S_IFMT == unix.S_IFDIR &&
			original.Mask&unix.STATX_BTIME != 0 && current.Mask&unix.STATX_BTIME != 0 &&
			current.Dev_major == original.Dev_major && current.Dev_minor == original.Dev_minor &&
			current.Ino == original.Ino && current.Btime == original.Btime && current.Ctime == original.Ctime
	}
	return pruneRenderHookStagingPathsWithIdentities(rootPath, stagingPaths, stagingDirectories, unchangedDirectories, procPath, snapshot)
}

// pruneRenderHookStagingPathsWithIdentities prunes leaves and directories by
// receiving mount using directory identities captured before any leaf removal.
func pruneRenderHookStagingPathsWithIdentities(rootPath string, stagingPaths map[string]os.FileInfo, stagingDirectories map[string]unix.Statx_t, unchangedDirectories map[string]bool, procPath string, snapshot *mountInfoSnapshot) error {
	if _, err := snapshot.read(procPath); err != nil {
		return fmt.Errorf("reading mounts for staging-path pruning: %w", err)
	}
	mountPoints := make(map[string]bool)
	for _, record := range snapshot.records {
		mountPoints[filepath.Clean(record.mountPoint)] = true
	}
	orderedPaths := make([]string, 0, len(stagingPaths))
	for path := range stagingPaths {
		orderedPaths = append(orderedPaths, filepath.Clean(path))
	}
	slices.SortFunc(orderedPaths, func(a, b string) int {
		if len(a) != len(b) {
			return len(b) - len(a)
		}
		return strings.Compare(a, b)
	})
	for _, path := range orderedPaths {
		if !pathWithinMount(path, rootPath) {
			return fmt.Errorf("render placeholder %q is outside root %q", path, rootPath)
		}
		if pathCoveredByMount(path, rootPath, mountPoints) {
			mountPoint, err := renderHookStagingMountPoint(procPath, path, snapshot)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				return err
			}
			if mountPoint != rootPath {
				if err := pruneRenderHookStagingPathsWithIdentities(mountPoint, map[string]os.FileInfo{path: stagingPaths[path]}, nil, unchangedDirectories, procPath, snapshot); err != nil {
					return err
				}
			}
			continue
		}
		info, err := os.Lstat(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		if info.IsDir() || !unchangedFileInfo(info, stagingPaths[path]) {
			continue
		}
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	orderedDirectories := make([]string, 0, len(stagingDirectories))
	for path := range stagingDirectories {
		orderedDirectories = append(orderedDirectories, filepath.Clean(path))
	}
	slices.SortFunc(orderedDirectories, func(a, b string) int {
		if len(a) != len(b) {
			return len(b) - len(a)
		}
		return strings.Compare(a, b)
	})
	for _, path := range orderedDirectories {
		if !pathWithinMount(path, rootPath) {
			return fmt.Errorf("staging directory %q is outside root %q", path, rootPath)
		}
		if pathCoveredByMount(path, rootPath, mountPoints) {
			mountPoint, err := renderHookStagingMountPoint(procPath, path, snapshot)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				return err
			}
			if mountPoint != rootPath {
				if err := pruneRenderHookStagingPathsWithIdentities(mountPoint, nil, map[string]unix.Statx_t{path: stagingDirectories[path]}, unchangedDirectories, procPath, snapshot); err != nil {
					return err
				}
			}
			continue
		}
		info, err := os.Lstat(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		if !info.IsDir() {
			continue
		}
		if !unchangedDirectories[path] {
			continue
		}
		original := stagingDirectories[path]
		current, err := renderHookDirectoryIdentity(path)
		if err != nil {
			return err
		}
		if current.Mask&unix.STATX_BTIME == 0 {
			continue
		}
		if current.Dev_major != original.Dev_major || current.Dev_minor != original.Dev_minor || current.Ino != original.Ino || current.Btime != original.Btime {
			continue
		}
		entries, err := os.ReadDir(path)
		if err != nil {
			return err
		}
		if len(entries) != 0 {
			continue
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, unix.ENOTEMPTY) && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

// removeRenderHookStorage removes overlay directories before the ownership
// marker. The caller holds the storage lock.
func removeRenderHookStorage(storage string) error {
	for _, dir := range []string{"upper", "work"} {
		if err := os.RemoveAll(filepath.Join(storage, dir)); err != nil {
			return fmt.Errorf("removing render hook %s directory: %w", dir, err)
		}
	}
	entries, err := os.ReadDir(storage)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.Name() != "render-hook.lock" {
			return fmt.Errorf("render hook storage %q contains unexpected entry %q: %w", storage, entry.Name(), os.ErrExist)
		}
	}
	if err := os.Remove(filepath.Join(storage, "render-hook.lock")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("removing render hook ownership marker: %w", err)
	}
	if err := os.Remove(storage); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("removing empty render hook storage: %w", err)
	}
	return nil
}

// unmountRenderHookView detaches one view and removes its storage.
func unmountRenderHookView(view renderHookView) error {
	var retErr error
	if err := unix.Unmount(view.mountPoint, unix.MNT_DETACH); err != nil && !errors.Is(err, unix.EINVAL) && !os.IsNotExist(err) {
		retErr = fmt.Errorf("unmounting render hook view %q: %w", view.mountPoint, err)
	}
	if view.storage != "" {
		if err := removeRenderHookStorage(view.storage); err != nil && retErr == nil {
			retErr = fmt.Errorf("removing render hook storage %q: %w", view.storage, err)
		}
	}
	if view.storageLock != nil {
		if err := view.storageLock.Close(); err != nil && retErr == nil {
			retErr = fmt.Errorf("closing render hook storage lock: %w", err)
		}
	}
	return retErr
}

// renderHookRootStoragePath returns the runtime-owned storage path for the
// container's retained root view.
func renderHookRootStoragePath(rootDir, sandboxID, containerID string) string {
	identityHash := sha256.Sum256([]byte(sandboxID + "\x00" + containerID))
	return filepath.Join(rootDir, fmt.Sprintf("render-hook-view-root-%x", identityHash))
}

// CleanupRenderHookStorage removes the container's retained root-view storage
// from the runtime state directory after the owning gofer has stopped.
func CleanupRenderHookStorage(rootDir, sandboxID, containerID string) error {
	if rootDir == "" {
		return nil
	}
	path := renderHookRootStoragePath(rootDir, sandboxID, containerID)
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	lockFile, err := lockRenderHookStorage(path, true)
	if err != nil {
		return fmt.Errorf("locking render hook storage %q for cleanup: %w", path, err)
	}
	defer lockFile.Close()
	if err := removeRenderHookStorage(path); err != nil {
		return fmt.Errorf("removing render hook storage %q: %w", path, err)
	}
	return nil
}

// pathWithinMount reports whether path is destination or one of its children.
func pathWithinMount(path, destination string) bool {
	path = filepath.Clean(path)
	destination = filepath.Clean(destination)
	return path == destination || strings.HasPrefix(path, strings.TrimSuffix(destination, "/")+"/")
}

// planRootRenderHookView returns a root overlay when OCI installation or render
// staging needs a writable root on a read-only image. Mount choices and their
// id mappings are evaluated after installation instead.
func planRootRenderHookView(spec *specs.Spec, root, procPath, rootStoragePath string, renderNodePaths []string) (*renderHookView, error) {
	if spec.Linux == nil {
		return nil, nil
	}
	for _, dev := range spec.Linux.Devices {
		canonicalPath := drmRenderNodePath("/dev", dev.Minor)
		if (dev.Type != "c" && dev.Type != "u") || !specutils.IsDRMRenderNodeDevice(dev) || !slices.Contains(renderNodePaths, canonicalPath) {
			continue
		}
		removed, err := preparedDeviceRemovedBeneath(spec, root, procPath, dev.Path)
		if err != nil {
			return nil, fmt.Errorf("checking root render hook view for %q: %w", dev.Path, err)
		}
		if !removed {
			continue
		}
		hasOCIMount := false
		for _, mount := range spec.Mounts {
			if pathWithinMount(dev.Path, mount.Destination) && pathWithinMount(mount.Destination, "/dev") {
				hasOCIMount = true
				break
			}
		}
		if hasOCIMount {
			continue
		}
		devPath, err := ResolveSymlinks(root, "/dev")
		if err != nil {
			return nil, fmt.Errorf("resolving image dev for root render hook view: %w", err)
		}
		var st unix.Statfs_t
		if err := unix.Statfs(devPath, &st); err != nil {
			if !errors.Is(err, unix.ENOENT) {
				return nil, fmt.Errorf("statting image dev for root render hook view: %w", err)
			}
		} else if pathWithinMount(dev.Path, "/dev") {
			continue
		}
		if err := unix.Statfs(root, &st); err != nil {
			return nil, fmt.Errorf("statting image root for root render hook view: %w", err)
		}
		if st.Flags&unix.ST_RDONLY != 0 {
			return &renderHookView{destination: "/", storage: rootStoragePath, statfsFlags: st.Flags, mountView: mountRenderHookOverlayRootWithDev}, nil
		}
	}
	return nil, nil
}

// planRenderHookViews returns writable views only beneath read-only mounts that
// need missing verified render aliases. Writable OCI mounts use render
// placeholders that are pruned after hooks, preserving unrelated hook writes.
func planRenderHookViews(spec *specs.Spec, root, procPath, rootStoragePath string, renderNodePaths []string, mountConfs []specutils.GoferMountConf) ([]renderHookView, error) {
	if spec.Linux == nil {
		return nil, nil
	}
	views := make(map[string]renderHookView)
	for _, dev := range spec.Linux.Devices {
		canonicalPath := drmRenderNodePath("/dev", dev.Minor)
		if (dev.Type != "c" && dev.Type != "u") || !specutils.IsDRMRenderNodeDevice(dev) || !slices.Contains(renderNodePaths, canonicalPath) {
			continue
		}
		removed, err := preparedDeviceRemovedBeneath(spec, root, procPath, dev.Path)
		if err != nil {
			return nil, fmt.Errorf("checking render hook view for %q: %w", dev.Path, err)
		}
		if !removed {
			continue
		}
		view := renderHookView{}
		bestDestination := ""
		mountIdx := 1
		for _, mount := range spec.Mounts {
			hasMountConf := specutils.HasMountConfig(mount)
			mountConfIdx := mountIdx
			if hasMountConf {
				mountIdx++
			}
			if !pathWithinMount(dev.Path, mount.Destination) || !pathWithinMount(mount.Destination, "/dev") || len(filepath.Clean(mount.Destination)) < len(bestDestination) {
				continue
			}
			candidate := renderHookView{destination: filepath.Clean(mount.Destination)}
			switch {
			case mount.Type == "tmpfs":
				candidate.mountView = mountRenderHookTmpfsView
				candidate.retain = true
				candidate.tmpfsOptions = renderHookTmpfsOptions(mount.Options)
			case hasMountConf && mountConfs[mountConfIdx].ShouldUseLisafs():
				bindMount := mount
				specutils.MaybeConvertToBindMount(&bindMount)
				if bindMount.Type != "bind" {
					continue
				}
				var st unix.Stat_t
				if err := unix.Stat(bindMount.Source, &st); err != nil {
					return nil, fmt.Errorf("statting render hook bind source %q: %w", bindMount.Source, err)
				}
				if st.Mode&unix.S_IFMT != unix.S_IFDIR {
					continue
				}
				destinationPath, err := ResolveSymlinks(root, mount.Destination)
				if err != nil {
					return nil, fmt.Errorf("resolving render hook bind destination %q: %w", mount.Destination, err)
				}
				var statfs unix.Statfs_t
				if err := unix.Statfs(destinationPath, &statfs); err != nil {
					return nil, fmt.Errorf("statting render hook bind destination %q: %w", destinationPath, err)
				}
				if !specutils.IsReadonlyMount(mount.Options) && statfs.Flags&unix.ST_RDONLY == 0 {
					view = candidate
					bestDestination = candidate.destination
					continue
				}
				if !specutils.IsIDMappedMount(mount) {
					candidate.source = bindMount.Source
				}
				candidate.mountView = mountRenderHookOverlayView
			default:
				continue
			}
			view = candidate
			bestDestination = candidate.destination
		}
		if view.destination == "" {
			devPath, err := ResolveSymlinks(root, "/dev")
			if err != nil {
				return nil, fmt.Errorf("resolving image dev for render hook view: %w", err)
			}
			devMissing := false
			var st unix.Statfs_t
			if err := unix.Statfs(devPath, &st); err != nil {
				if !errors.Is(err, unix.ENOENT) {
					return nil, fmt.Errorf("statting image dev for render hook view: %w", err)
				}
				devMissing = true
				if err := unix.Statfs(root, &st); err != nil {
					return nil, fmt.Errorf("statting image root for render hook view: %w", err)
				}
			}
			if st.Flags&unix.ST_RDONLY == 0 {
				continue
			}
			if devMissing {
				view.destination = "/"
				view.storage = rootStoragePath
				view.statfsFlags = st.Flags
				view.mountView = mountRenderHookOverlayRootWithDev
			} else {
				view.destination = "/dev"
				view.mountView = mountRenderHookOverlayView
			}
		}
		views[view.destination] = view
	}
	ordered := make([]renderHookView, 0, len(views))
	for _, view := range views {
		ordered = append(ordered, view)
	}
	slices.SortFunc(ordered, func(a, b renderHookView) int {
		if len(a.destination) < len(b.destination) {
			return -1
		}
		if len(a.destination) > len(b.destination) {
			return 1
		}
		return strings.Compare(a.destination, b.destination)
	})
	return ordered, nil
}

// recordRenderHookMountSymlinks records the complete symlink chain in one OCI
// destination.
func recordRenderHookMountSymlinks(root, destination string, mountSymlinks map[string]renderHookMountSymlink) error {
	links := make(map[string]string)
	if _, _, err := resolveSymlinksResolvedRootWithLinks(root, destination, links); err != nil {
		return fmt.Errorf("resolving render hook mount destination %q: %w", destination, err)
	}
	for path, target := range links {
		mountSymlinks[path] = renderHookMountSymlink{target: target}
	}
	return nil
}

// restoreRenderHookMountSymlinks restores original symlinks whose parent is on
// the staged view's own mount. Carried mounts are never replay targets. An
// installed mount destination may be outside the staged view.
func restoreRenderHookMountSymlinks(mounted renderHookView, mountedViews *renderHookViews) error {
	if len(mountedViews.mountSymlinks) == 0 {
		return nil
	}
	viewFD, err := openMountDestination(mounted.mountPoint)
	if err != nil {
		return fmt.Errorf("opening staged mount view %q: %w", mounted.mountPoint, err)
	}
	viewMountID, err := mountIDForFD(mountedViews.procPath, viewFD)
	if closeErr := unix.Close(viewFD); err == nil {
		err = closeErr
	}
	if err != nil {
		return fmt.Errorf("checking staged mount view %q: %w", mounted.mountPoint, err)
	}
	for path, record := range mountedViews.mountSymlinks {
		if !pathWithinMount(path, mounted.mountPoint) {
			continue
		}
		relativeParent, err := filepath.Rel(mounted.mountPoint, filepath.Dir(path))
		if err != nil {
			return fmt.Errorf("making staged mount symlink parent %q relative to %q: %w", filepath.Dir(path), mounted.mountPoint, err)
		}
		parentFD, err := openBeneath(mounted.mountPoint, relativeParent, unix.O_PATH|unix.O_CLOEXEC)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("opening staged mount symlink parent %q: %w", filepath.Dir(path), err)
		}
		parentMountID, err := mountIDForFD(mountedViews.procPath, parentFD)
		if err != nil {
			unix.Close(parentFD)
			return fmt.Errorf("checking staged mount symlink parent %q: %w", filepath.Dir(path), err)
		}
		if parentMountID != viewMountID {
			if closeErr := unix.Close(parentFD); closeErr != nil {
				return closeErr
			}
			continue
		}
		var current unix.Stat_t
		err = unix.Fstatat(parentFD, filepath.Base(path), &current, unix.AT_SYMLINK_NOFOLLOW)
		if err == nil {
			if closeErr := unix.Close(parentFD); closeErr != nil {
				return closeErr
			}
			continue
		}
		if !errors.Is(err, unix.ENOENT) {
			unix.Close(parentFD)
			return fmt.Errorf("checking staged mount symlink %q: %w", path, err)
		}
		if err := unix.Symlinkat(record.target, parentFD, filepath.Base(path)); err != nil {
			unix.Close(parentFD)
			return fmt.Errorf("restoring staged mount symlink %q: %w", path, err)
		}
		if closeErr := unix.Close(parentFD); closeErr != nil {
			return closeErr
		}
	}
	return nil
}

// mountPlannedRenderHookView mounts one planned view and records its storage.
// A nil mountView identifies an already writable mount that needs no staging.
func mountPlannedRenderHookView(view renderHookView, root, procPath, bundleDir string, mountedViews *renderHookViews) error {
	if view.mountView == nil {
		dst, err := ResolveSymlinks(root, view.destination)
		if err != nil {
			return fmt.Errorf("resolving writable view destination: %w", err)
		}
		view.mountPoint = dst
		var st unix.Statfs_t
		if err := unix.Statfs(dst, &st); err != nil {
			return fmt.Errorf("statting writable view destination: %w", err)
		}
		view.statfsFlags = st.Flags
		mountedViews.mounted = append(mountedViews.mounted, view)
		return nil
	}
	mounted, err := view.mountView(view, root, procPath, bundleDir)
	if err != nil {
		return fmt.Errorf("preparing render hook view %q: %w", view.destination, err)
	}
	if err := restoreRenderHookMountSymlinks(mounted, mountedViews); err != nil {
		return errors.Join(err, unmountRenderHookView(mounted))
	}
	if mounted.devMountPoint != "" && mountedViews.stagingDirectories != nil {
		identity, err := renderHookDirectoryIdentity(mounted.devMountPoint)
		if err != nil {
			return errors.Join(fmt.Errorf("capturing render hook dev directory: %w", err), unmountRenderHookView(mounted))
		}
		mountedViews.stagingDirectories[mounted.devMountPoint] = identity
	}
	mountedViews.mounted = append(mountedViews.mounted, mounted)
	return nil
}

// renderHookNestedMount describes one visible nested mount to carry into a
// temporary hook view.
type renderHookNestedMount struct {
	mountPoint   string
	stagingPoint string
	directory    bool
}

// renderHookNestedMounts tracks recursive copies before they are moved into a
// temporary hook view.
type renderHookNestedMounts struct {
	stagingRoot string
	mounted     []renderHookNestedMount
}

// Cleanup detaches copies that were not moved and removes their empty staging
// directories. It does not touch the original mount subtree.
func (v *renderHookNestedMounts) Cleanup() {
	for i := len(v.mounted) - 1; i >= 0; i-- {
		if v.mounted[i].stagingPoint != "" {
			_ = unix.Unmount(v.mounted[i].stagingPoint, unix.MNT_DETACH)
		}
	}
	if v.stagingRoot != "" {
		_ = os.RemoveAll(v.stagingRoot)
	}
}

// MoveIntoView moves every copied mount subtree into the new view and removes
// the empty staging directories.
func (v *renderHookNestedMounts) MoveIntoView(procPath string) error {
	for i := range v.mounted {
		if err := createRenderHookMountPoint(v.mounted[i].mountPoint, v.mounted[i].directory); err != nil {
			return fmt.Errorf("creating nested hook mountpoint %q: %w", v.mounted[i].mountPoint, err)
		}
		if err := specutils.SafeMount(v.mounted[i].stagingPoint, v.mounted[i].mountPoint, "", unix.MS_MOVE, "", procPath); err != nil {
			return fmt.Errorf("moving nested hook mount %q into the staging view: %w", v.mounted[i].mountPoint, err)
		}
	}
	if v.stagingRoot != "" {
		if err := os.RemoveAll(v.stagingRoot); err != nil {
			return fmt.Errorf("removing nested mount staging directory: %w", err)
		}
		v.stagingRoot = ""
	}
	return nil
}

// visibleNestedRenderHookMounts returns the outermost visible mounts beneath
// destination. Recursive copies of these mounts include all their descendants.
func visibleNestedRenderHookMounts(destination, procPath string) ([]renderHookNestedMount, error) {
	snapshot := &mountInfoSnapshot{}
	if _, err := snapshot.read(procPath); err != nil {
		return nil, err
	}
	paths := make(map[string]struct{})
	for _, record := range snapshot.records {
		if record.mountPoint != destination && pathWithinMount(record.mountPoint, destination) {
			paths[record.mountPoint] = struct{}{}
		}
	}
	orderedPaths := make([]string, 0, len(paths))
	for path := range paths {
		orderedPaths = append(orderedPaths, path)
	}
	slices.SortFunc(orderedPaths, func(a, b string) int {
		if len(a) != len(b) {
			return len(a) - len(b)
		}
		return strings.Compare(a, b)
	})
	var nested []renderHookNestedMount
	for _, path := range orderedPaths {
		var st unix.Stat_t
		err := unix.Stat(path, &st)
		if errors.Is(err, unix.ENOENT) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("statting nested hook mount %q: %w", path, err)
		}
		deviceNumber := fmt.Sprintf("%d:%d", unix.Major(st.Dev), unix.Minor(st.Dev))
		visiblePoint, visibleID, err := visibleMountInfoWithSnapshot(procPath, path, deviceNumber, snapshot)
		if err != nil {
			return nil, fmt.Errorf("checking nested hook mount %q: %w", path, err)
		}
		if visiblePoint != path {
			continue
		}
		covered := false
		for _, parent := range nested {
			if pathWithinMount(path, parent.mountPoint) {
				covered = true
				break
			}
		}
		if covered {
			continue
		}
		record := snapshot.byID[visibleID]
		nested = append(nested, renderHookNestedMount{mountPoint: record.mountPoint, directory: st.Mode&unix.S_IFMT == unix.S_IFDIR})
	}
	return nested, nil
}

// createRenderHookMountPoint creates a directory or regular-file mountpoint.
func createRenderHookMountPoint(path string, directory bool) error {
	if directory {
		return os.MkdirAll(path, 0777)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0777); err != nil {
		return err
	}
	return specutils.CreateMountPointFile(path)
}

// prepareRenderHookNestedMounts recursively copies the outermost visible mount
// subtrees beneath destination into runtime-owned staging directories.
func prepareRenderHookNestedMounts(destination, procPath, bundleDir string) (ret *renderHookNestedMounts, retErr error) {
	nested, err := visibleNestedRenderHookMounts(destination, procPath)
	if err != nil {
		return nil, fmt.Errorf("discovering nested hook mounts: %w", err)
	}
	ret = &renderHookNestedMounts{mounted: nested}
	defer func() {
		if retErr != nil {
			ret.Cleanup()
		}
	}()
	if len(nested) == 0 {
		return ret, nil
	}
	ret.stagingRoot, err = os.MkdirTemp(bundleDir, "render-hook-nested-")
	if err != nil {
		return ret, fmt.Errorf("creating nested mount staging directory: %w", err)
	}
	for i := range nested {
		relative, err := filepath.Rel(destination, nested[i].mountPoint)
		if err != nil || relative == "." || relative == ".." || strings.HasPrefix(relative, "../") {
			return ret, fmt.Errorf("nested hook mount %q escapes %q", nested[i].mountPoint, destination)
		}
		ret.mounted[i].stagingPoint = filepath.Join(ret.stagingRoot, relative)
		if err := createRenderHookMountPoint(ret.mounted[i].stagingPoint, nested[i].directory); err != nil {
			return ret, fmt.Errorf("creating nested mount staging point %q: %w", ret.mounted[i].stagingPoint, err)
		}
		if err := specutils.SafeMount(nested[i].mountPoint, ret.mounted[i].stagingPoint, "", unix.MS_BIND|unix.MS_REC, "", procPath); err != nil {
			return ret, fmt.Errorf("copying nested hook mount %q: %w", nested[i].mountPoint, err)
		}
	}
	return ret, nil
}

// renderHookTmpfsOptions returns the tmpfs resource and identity options to
// preserve in a retained hook view.
func renderHookTmpfsOptions(options []string) string {
	var retained []string
	for _, option := range options {
		name, _, _ := strings.Cut(option, "=")
		switch name {
		case "size", "nr_blocks", "nr_inodes", "inode32", "inode64", "mode", "uid", "gid", "mpol", "huge", "noswap", "swap":
			retained = append(retained, option)
		}
	}
	if len(retained) == 0 {
		return "mode=01777"
	}
	return strings.Join(retained, ",")
}

// renderHookStorageRoot returns temporary storage in the gofer's private mount
// namespace when procPath is anchored there. The bundle remains the fallback
// for tests that do not create the production staging root.
func renderHookStorageRoot(procPath, bundleDir string) string {
	if filepath.Clean(procPath) == "/proc/fs/proc" {
		return "/proc/fs/render-hook-scratch"
	}
	if procPath != "/proc" && filepath.Base(procPath) == "proc" {
		return filepath.Dir(procPath)
	}
	return bundleDir
}

// mountRenderHookTmpfsView mounts a writable tmpfs and carries visible nested
// mount subtrees into it without creating destinations in the underlying
// filesystem. Unmounting the view reveals the untouched original mounts.
func mountRenderHookTmpfsView(view renderHookView, root, procPath, bundleDir string) (retView renderHookView, retErr error) {
	retView = view
	dst, err := ResolveSymlinks(root, view.destination)
	if err != nil {
		return retView, fmt.Errorf("resolving view destination: %w", err)
	}
	retView.mountPoint = dst
	nested := &renderHookNestedMounts{}
	preparedNested, err := prepareRenderHookNestedMounts(dst, procPath, renderHookStorageRoot(procPath, bundleDir))
	if err != nil {
		return retView, err
	}
	nested = preparedNested
	tmpfsMounted := false
	defer func() {
		if retErr != nil {
			if tmpfsMounted {
				_ = unix.Unmount(dst, unix.MNT_DETACH)
			}
			nested.Cleanup()
		}
	}()
	var originalStat unix.Statfs_t
	if err := unix.Statfs(dst, &originalStat); err != nil {
		return retView, fmt.Errorf("statting original hook mount: %w", err)
	}
	retView.statfsFlags = originalStat.Flags
	tmpfsOptions := retView.tmpfsOptions
	if tmpfsOptions == "" {
		tmpfsOptions = "mode=01777"
	}
	if err := specutils.SafeMount("runsc-render-hook", dst, "tmpfs", unix.MS_NOSUID, tmpfsOptions, procPath); err != nil {
		return retView, fmt.Errorf("mounting empty tmpfs: %w", err)
	}
	tmpfsMounted = true
	if err := nested.MoveIntoView(procPath); err != nil {
		return retView, err
	}
	var st unix.Statfs_t
	if err := unix.Statfs(dst, &st); err != nil {
		return retView, err
	}
	if st.Type != unix.TMPFS_MAGIC {
		return retView, fmt.Errorf("hook view filesystem type %#x is not tmpfs", st.Type)
	}
	return retView, nil
}

// lockRenderHookStorage takes the ownership lock for storage. Existing storage
// is recoverable only when it contains no unexpected files and its lock is free.
func lockRenderHookStorage(storage string, existing bool) (*os.File, error) {
	if existing {
		entries, err := os.ReadDir(storage)
		if err != nil {
			return nil, err
		}
		hasLock := false
		for _, entry := range entries {
			switch entry.Name() {
			case "upper", "work":
			case "render-hook.lock":
				hasLock = true
			default:
				return nil, fmt.Errorf("render hook storage %q contains unexpected entry %q: %w", storage, entry.Name(), os.ErrExist)
			}
		}
		if len(entries) != 0 && !hasLock {
			return nil, fmt.Errorf("render hook storage %q has no ownership lock: %w", storage, os.ErrExist)
		}
	}
	lockPath := filepath.Join(storage, "render-hook.lock")
	lockFile, err := os.OpenFile(lockPath, os.O_RDWR|os.O_CREATE|unix.O_CLOEXEC, 0600)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(lockFile.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = lockFile.Close()
		return nil, fmt.Errorf("locking render hook storage %q: %w", storage, err)
	}
	return lockFile, nil
}

// mountRenderHookOverlayView mounts a copy-up overlay without creating a
// destination in its underlying filesystem.
func mountRenderHookOverlayView(view renderHookView, root, procPath, bundleDir string) (retView renderHookView, retErr error) {
	retView = view
	dst, err := ResolveSymlinks(root, view.destination)
	if err != nil {
		return retView, fmt.Errorf("resolving view destination: %w", err)
	}
	retView.mountPoint = dst
	mounted := false
	storageCreated := false
	nested := &renderHookNestedMounts{}
	defer func() {
		if retErr != nil {
			if mounted {
				_ = unix.Unmount(retView.mountPoint, unix.MNT_DETACH)
			}
			nested.Cleanup()
			if storageCreated {
				_ = removeRenderHookStorage(retView.storage)
			}
			if retView.storageLock != nil {
				_ = retView.storageLock.Close()
			}
		}
	}()
	storageExisting := false
	if retView.storage == "" {
		retView.storage, err = os.MkdirTemp(renderHookStorageRoot(procPath, bundleDir), "render-hook-view-")
	} else if err = os.Mkdir(retView.storage, 0700); errors.Is(err, os.ErrExist) {
		storageExisting = true
	}
	if err != nil && !storageExisting {
		return retView, fmt.Errorf("creating runtime view storage: %w", err)
	}
	storageCreated = !storageExisting
	retView.storageLock, err = lockRenderHookStorage(retView.storage, storageExisting)
	if err != nil {
		return retView, fmt.Errorf("preparing render hook storage: %w", err)
	}
	upper := filepath.Join(retView.storage, "upper")
	work := filepath.Join(retView.storage, "work")
	if storageExisting {
		for _, dir := range []string{upper, work} {
			if err := os.RemoveAll(dir); err != nil {
				return retView, fmt.Errorf("clearing stale runtime view directory: %w", err)
			}
		}
	}
	for _, dir := range []string{upper, work} {
		if err := os.Mkdir(dir, 0700); err != nil {
			return retView, fmt.Errorf("creating runtime view directory: %w", err)
		}
	}
	lower := dst
	if view.source != "" {
		lower = view.source
	}
	for _, path := range []string{lower, upper, work} {
		if strings.ContainsAny(path, ",:") {
			return retView, fmt.Errorf("overlay path %q contains an unsupported separator", path)
		}
	}
	data := fmt.Sprintf("lowerdir=%s,upperdir=%s,workdir=%s", lower, upper, work)
	if dst != "/" {
		preparedNested, err := prepareRenderHookNestedMounts(dst, procPath, renderHookStorageRoot(procPath, bundleDir))
		if err != nil {
			return retView, err
		}
		nested = preparedNested
	}
	if err := specutils.SafeMount("overlay", dst, "overlay", unix.MS_NOSUID, data, procPath); err != nil {
		return retView, fmt.Errorf("mounting copy-up overlay: %w", err)
	}
	mounted = true
	if err := nested.MoveIntoView(procPath); err != nil {
		return retView, err
	}
	var st unix.Statfs_t
	if err := unix.Statfs(dst, &st); err != nil {
		return retView, err
	}
	if st.Type != unix.OVERLAYFS_SUPER_MAGIC {
		return retView, fmt.Errorf("hook view filesystem type %#x is not overlayfs", st.Type)
	}
	return retView, nil
}

// mountRenderHookOverlayRootWithDev mounts a copy-up root overlay and creates
// dev in its upper when the read-only image has no dev directory.
func mountRenderHookOverlayRootWithDev(view renderHookView, root, procPath, bundleDir string) (renderHookView, error) {
	mounted, err := mountRenderHookOverlayView(view, root, procPath, bundleDir)
	if err != nil {
		return mounted, err
	}
	devPath, err := ResolveSymlinks(mounted.mountPoint, "/dev")
	if err != nil {
		_ = unmountRenderHookView(mounted)
		return mounted, fmt.Errorf("resolving dev in the runtime overlay: %w", err)
	}
	if err := os.Mkdir(devPath, 0755); err == nil {
		mounted.devMountPoint = devPath
	} else if !os.IsExist(err) {
		_ = unmountRenderHookView(mounted)
		return mounted, fmt.Errorf("creating dev in the runtime overlay: %w", err)
	}
	return mounted, nil
}

// recordMissingRenderHookDirectories records path and its missing ancestors
// before a render mount creates them.
func recordMissingRenderHookDirectories(path string, stagingDirectories map[string]unix.Statx_t) error {
	for current := filepath.Clean(path); ; current = filepath.Dir(current) {
		if _, err := os.Lstat(current); err == nil {
			return nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		stagingDirectories[current] = unix.Statx_t{}
		if parent := filepath.Dir(current); parent == current {
			return nil
		}
	}
}

// renderHookDirectoryIdentity returns the device, inode, and birth time used to
// distinguish a staging directory from a hook-created replacement.
func renderHookDirectoryIdentity(path string) (unix.Statx_t, error) {
	var st unix.Statx_t
	if err := statx(unix.AT_FDCWD, path, unix.AT_SYMLINK_NOFOLLOW, unix.STATX_BASIC_STATS|unix.STATX_BTIME, &st); err != nil {
		return st, err
	}
	return st, nil
}

// captureRenderHookDirectories records the identity of newly created staging
// directories before hooks can replace or modify them.
func captureRenderHookDirectories(stagingDirectories map[string]unix.Statx_t) error {
	for path := range stagingDirectories {
		current, err := renderHookDirectoryIdentity(path)
		if err != nil {
			return err
		}
		stagingDirectories[path] = current
	}
	return nil
}

// renderHookStagingMountPoint returns the visible mount that received path.
func renderHookStagingMountPoint(procPath, path string, snapshot *mountInfoSnapshot) (string, error) {
	fd, err := openMountDestination(path)
	if err != nil {
		return "", err
	}
	mountID, err := mountIDForFD(procPath, fd)
	if closeErr := unix.Close(fd); err == nil {
		err = closeErr
	}
	if err != nil {
		return "", err
	}
	if _, err := snapshot.read(procPath); err != nil {
		return "", err
	}
	record, ok := snapshot.byID[mountID]
	if !ok {
		return "", fmt.Errorf("mount ID %d for %q is absent from mountinfo", mountID, path)
	}
	mountPoint := filepath.Clean(record.mountPoint)
	if !pathWithinMount(path, mountPoint) {
		return "", fmt.Errorf("render staging path %q is outside receiving mount %q", path, mountPoint)
	}
	return mountPoint, nil
}

// setupRenderNodeDevices mounts verified canonical render nodes at selected
// paths that have no prepared character-device backing.
func setupRenderNodeDevices(spec *specs.Spec, root, privateRoot, procPath string, renderNodePaths []string, stagingMountIDs map[int]renderStagingMount, stagingPaths map[string]os.FileInfo, stagingDirectories map[string]unix.Statx_t) error {
	if spec.Linux == nil {
		return nil
	}
	if stagingMountIDs == nil {
		stagingMountIDs = make(map[int]renderStagingMount)
	}
	for _, dev := range spec.Linux.Devices {
		canonicalPath := drmRenderNodePath("/dev", dev.Minor)
		if (dev.Type != "c" && dev.Type != "u") || !specutils.IsDRMRenderNodeDevice(dev) || !slices.Contains(renderNodePaths, canonicalPath) {
			continue
		}
		removed, err := preparedDeviceRemovedBeneath(spec, root, procPath, dev.Path)
		if err != nil {
			return fmt.Errorf("checking prepared render node %q: %w", dev.Path, err)
		}
		if !removed {
			continue
		}
		source := filepath.Join(privateRoot, canonicalPath)
		dst, err := ResolveSymlinks(root, dev.Path)
		if err != nil {
			return fmt.Errorf("resolving staged render node %q: %w", dev.Path, err)
		}
		var placeholder os.FileInfo
		if stagingPaths != nil {
			if _, err := os.Lstat(dst); errors.Is(err, os.ErrNotExist) {
				if stagingDirectories != nil {
					if err := recordMissingRenderHookDirectories(filepath.Dir(dst), stagingDirectories); err != nil {
						return fmt.Errorf("recording staged render parent %q: %w", filepath.Dir(dst), err)
					}
				}
				if err := os.MkdirAll(filepath.Dir(dst), 0777); err != nil {
					return fmt.Errorf("creating staged render parent %q: %w", filepath.Dir(dst), err)
				}
				if err := specutils.CreateMountPointFile(dst); err != nil {
					return fmt.Errorf("creating staged render placeholder %q: %w", dst, err)
				}
				placeholder, err = os.Lstat(dst)
				if err != nil {
					return fmt.Errorf("checking staged render placeholder %q: %w", dst, err)
				}
			} else if err != nil {
				return fmt.Errorf("checking staged render destination %q: %w", dst, err)
			}
		}
		if err := mountDeviceAt(source, dev.Path, root, procPath); err != nil {
			return fmt.Errorf("mounting selected render node %q from %q: %w", dev.Path, canonicalPath, err)
		}
		if placeholder != nil {
			stagingPaths[dst] = placeholder
		}
		fd, err := openBeneath(root, dev.Path, unix.O_PATH|unix.O_CLOEXEC)
		if err != nil {
			return fmt.Errorf("opening staged render node %q: %w", dev.Path, err)
		}
		mountID, err := mountIDForFD(procPath, fd)
		if err != nil {
			_ = unix.Close(fd)
			return fmt.Errorf("recording staged render node %q: %w", dev.Path, err)
		}
		var stagingStat unix.Stat_t
		if err := unix.Fstat(fd, &stagingStat); err != nil {
			_ = unix.Close(fd)
			return fmt.Errorf("statting staged render node %q: %w", dev.Path, err)
		}
		if err := unix.Close(fd); err != nil {
			return fmt.Errorf("closing staged render node %q: %w", dev.Path, err)
		}
		stagingMountIDs[mountID] = renderStagingMount{mountPoint: filepath.Clean(dst), stat: stagingStat}
	}
	if stagingDirectories != nil {
		if err := captureRenderHookDirectories(stagingDirectories); err != nil {
			return fmt.Errorf("capturing staged render parents: %w", err)
		}
	}
	return nil
}

// DevGoferNeedsOrdinaryDirectFS reports whether the dev gofer donates an
// ordinary /dev FD. No-render connections always donate. Verified render-only
// connections use private RPC without donation.
func DevGoferNeedsOrdinaryDirectFS(spec *specs.Spec, conf *config.Config) (bool, error) {
	if specutils.GPUFunctionalityRequestedViaHook(spec, conf) {
		return true, nil
	}
	if spec.Linux == nil {
		return false, nil
	}
	renderNodePaths, err := nvidiaRenderNodePathsToBind(spec, conf, IsHostNvidiaRenderNode)
	if err != nil {
		return false, err
	}
	if len(renderNodePaths) == 0 {
		return true, nil
	}
	nvproxyEnabled := specutils.NVProxyEnabled(spec, conf)
	tpuproxyEnabled := specutils.TPUProxyEnabled(spec, conf)
	rdmaproxyEnabled := specutils.RDMAEnabled(spec, conf)
	for _, dev := range spec.Linux.Devices {
		if (dev.Type != "c" && dev.Type != "u") || specutils.IsDRMCharDevice(dev) {
			continue
		}
		if (nvproxyEnabled && ShouldExposeNvidiaDevice(dev.Path)) ||
			(tpuproxyEnabled && shouldExposeTpuDeviceForClassification(dev.Path)) ||
			(rdmaproxyEnabled && ShouldExposeRDMADevice(dev.Path)) {
			return true, nil
		}
	}
	return false, nil
}

// configuredDirectoryBindAncestor returns the longest specific resolved OCI
// bind destination that is an ancestor of resolvedPath. Root and /dev alone are not backing.
func configuredDirectoryBindAncestor(spec *specs.Spec, root, resolvedPath string) (string, bool, error) {
	resolvedRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", false, err
	}
	ancestor := ""
	for _, mount := range spec.Mounts {
		specutils.MaybeConvertToBindMount(&mount)
		if mount.Type != "bind" {
			continue
		}
		destination := filepath.Clean(mount.Destination)
		if destination == "/" || destination == "/dev" || destination == resolvedPath {
			continue
		}
		resolvedDestination, err := ResolveSymlinks(root, destination)
		if err != nil {
			return "", false, err
		}
		if resolvedDestination == resolvedRoot || resolvedDestination == filepath.Join(resolvedRoot, "dev") || resolvedDestination == resolvedPath {
			continue
		}
		if strings.HasPrefix(resolvedPath, resolvedDestination+"/") && len(resolvedDestination) > len(ancestor) {
			ancestor = resolvedDestination
		}
	}
	return ancestor, ancestor != "", nil
}

// directoryBoundDeviceBatchSize bounds pinned device FDs and refreshes
// provenance once per full batch.
const directoryBoundDeviceBatchSize = 32

// directoryBoundDevice retains a validated pinned device for its independent mount.
type directoryBoundDevice struct {
	path       string
	preparedFD int
}

// validateDirectoryBoundDevice reports whether a visible configured directory
// bind owns the pinned device FD in snapshot.
func validateDirectoryBoundDevice(spec *specs.Spec, path, root, procPath string, preparedFD int, st unix.Stat_t, snapshot *mountInfoSnapshot) (bool, error) {
	pinnedPath := fmt.Sprintf("%s/self/fd/%d", procPath, preparedFD)
	resolvedPath, err := resolveMountPath(procPath, pinnedPath)
	if err != nil {
		return false, err
	}
	resolvedAncestor, ok, err := configuredDirectoryBindAncestor(spec, root, resolvedPath)
	if err != nil {
		return false, err
	}
	if !ok {
		return false, nil
	}
	mountID, err := mountIDForFD(procPath, preparedFD)
	if err != nil {
		return false, err
	}
	deviceNumber := fmt.Sprintf("%d:%d", unix.Major(st.Dev), unix.Minor(st.Dev))
	visibleMountPoint, visibleMountID, err := visibleMountInfoWithSnapshot(procPath, resolvedAncestor, deviceNumber, snapshot)
	if err != nil {
		return false, err
	}
	if visibleMountPoint != resolvedAncestor || visibleMountID != mountID {
		return false, nil
	}
	return true, nil
}

// mountDirectoryBoundDevice mounts a validated device and returns its new mount
// record without reading mountinfo changed by earlier independent device mounts.
func mountDirectoryBoundDevice(device directoryBoundDevice, root, procPath string) (mountInfoRecord, error) {
	pinnedSrc := fmt.Sprintf("%s/self/fd/%d", procPath, device.preparedFD)
	dst, err := resolveMountPath(procPath, pinnedSrc)
	if err != nil {
		return mountInfoRecord{}, fmt.Errorf("resolving prepared device mount %q: %w", device.path, err)
	}
	parentFD, err := openMountDestination(filepath.Dir(dst))
	if err != nil {
		return mountInfoRecord{}, fmt.Errorf("opening prepared device parent %q: %w", device.path, err)
	}
	parentID, err := mountIDForFD(procPath, parentFD)
	if closeErr := unix.Close(parentFD); err == nil {
		err = closeErr
	}
	if err != nil {
		return mountInfoRecord{}, fmt.Errorf("checking prepared device parent mount %q: %w", device.path, err)
	}
	independentFD, err := unix.Dup(device.preparedFD)
	if err != nil {
		return mountInfoRecord{}, fmt.Errorf("duplicating prepared device %q: %w", device.path, err)
	}
	if err := mountPinnedCharDeviceFD(independentFD, dst, procPath); err != nil {
		return mountInfoRecord{}, fmt.Errorf("making prepared device mount %q independent: %w", device.path, err)
	}
	dstFD, err := openMountDestination(dst)
	if err != nil {
		return mountInfoRecord{}, fmt.Errorf("opening independent device mount %q: %w", device.path, err)
	}
	mountID, err := mountIDForFD(procPath, dstFD)
	if err != nil {
		_ = unix.Close(dstFD)
		return mountInfoRecord{}, fmt.Errorf("checking independent device mount ID %q: %w", device.path, err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(dstFD, &st); err != nil {
		_ = unix.Close(dstFD)
		return mountInfoRecord{}, fmt.Errorf("stat independent device mount %q: %w", device.path, err)
	}
	if err := unix.Close(dstFD); err != nil {
		return mountInfoRecord{}, fmt.Errorf("closing independent device mount %q: %w", device.path, err)
	}
	return mountInfoRecord{
		id:           mountID,
		parentID:     parentID,
		mountPoint:   dst,
		deviceNumber: fmt.Sprintf("%d:%d", unix.Major(st.Dev), unix.Minor(st.Dev)),
	}, nil
}

// setupPathSelectedDevices mounts canonical host proxy devices without render
// backing and handles prepared proxy devices with verified render backing.
func setupPathSelectedDevices(spec *specs.Spec, conf *config.Config, root, procPath string, renderNodePaths []string) error {
	if len(renderNodePaths) == 0 {
		return setupCanonicalHostDevices(spec, conf, root, procPath)
	}
	if err := os.MkdirAll(filepath.Join(root, "dev"), 0777); err != nil {
		return fmt.Errorf("creating dev directory: %v", err)
	}
	if spec.Linux == nil {
		return nil
	}
	nvproxyEnabled := specutils.NVProxyEnabled(spec, conf)
	tpuproxyEnabled := specutils.TPUProxyEnabled(spec, conf)
	rdmaproxyEnabled := specutils.RDMAEnabled(spec, conf)
	fabricIMEXManagement, err := fabricIMEXManagementEnabled(spec, conf, len(renderNodePaths) != 0)
	if err != nil {
		return err
	}
	snapshot := &mountInfoSnapshot{}
	directoryBoundDevices := make([]directoryBoundDevice, 0, directoryBoundDeviceBatchSize)
	flushDirectoryBoundDevices := func() error {
		for _, device := range directoryBoundDevices {
			record, err := mountDirectoryBoundDevice(device, root, procPath)
			if err != nil {
				return fmt.Errorf("making prepared device %q usable: %w", device.path, err)
			}
			if err := snapshot.addMount(record); err != nil {
				return fmt.Errorf("recording prepared device mount %q: %w", device.path, err)
			}
		}
		for _, device := range directoryBoundDevices {
			_ = unix.Close(device.preparedFD)
		}
		directoryBoundDevices = directoryBoundDevices[:0]
		return nil
	}
	defer func() {
		for _, device := range directoryBoundDevices {
			_ = unix.Close(device.preparedFD)
		}
	}()
	directoryBoundDestinationSeen := make(map[string]bool)
	pathsToMount := make([]string, 0)
	mountPathSeen := make(map[string]bool)
	queueMount := func(path string) {
		if !mountPathSeen[path] {
			mountPathSeen[path] = true
			pathsToMount = append(pathsToMount, path)
		}
	}
	for _, dev := range spec.Linux.Devices {
		if dev.Type != "c" && dev.Type != "u" {
			continue
		}
		if len(renderNodePaths) != 0 && specutils.IsDRMRenderNodeDevice(dev) && slices.Contains(renderNodePaths, drmRenderNodePath("/dev", dev.Minor)) {
			continue
		}
		if specutils.IsDRMCharDevice(dev) {
			continue
		}
		if !shouldExposeDeviceForRenderRoot(dev.Path, renderNodePaths, nvproxyEnabled, tpuproxyEnabled, rdmaproxyEnabled, fabricIMEXManagement) {
			continue
		}
		preparedFD, openErr := openBeneath(root, dev.Path, unix.O_PATH|unix.O_CLOEXEC)
		if openErr == nil {
			var st unix.Stat_t
			if err := unix.Fstat(preparedFD, &st); err != nil {
				unix.Close(preparedFD)
				return fmt.Errorf("stat prepared device %q: %w", dev.Path, err)
			}
			if st.Mode&unix.S_IFMT == unix.S_IFCHR && int64(unix.Major(st.Rdev)) == dev.Major && int64(unix.Minor(st.Rdev)) == dev.Minor {
				mounted, err := preparedFDMountPointExists(procPath, preparedFD, snapshot)
				if err != nil {
					unix.Close(preparedFD)
					return fmt.Errorf("checking prepared device mount %q: %w", dev.Path, err)
				}
				retainPreparedFD := false
				if mounted {
					err = clearPinnedDeviceMountNodev(preparedFD, procPath)
				} else {
					var directoryBound bool
					directoryBound, err = validateDirectoryBoundDevice(spec, dev.Path, root, procPath, preparedFD, st, snapshot)
					if err == nil {
						if !directoryBound {
							queueMount(dev.Path)
						} else {
							var resolvedDestination string
							resolvedDestination, err = resolveMountPath(procPath, fmt.Sprintf("%s/self/fd/%d", procPath, preparedFD))
							if err == nil && !directoryBoundDestinationSeen[resolvedDestination] {
								directoryBoundDestinationSeen[resolvedDestination] = true
								directoryBoundDevices = append(directoryBoundDevices, directoryBoundDevice{path: dev.Path, preparedFD: preparedFD})
								retainPreparedFD = true
							}
						}
					}
				}
				if !retainPreparedFD {
					unix.Close(preparedFD)
				}
				if err != nil {
					return fmt.Errorf("making prepared device %q usable: %w", dev.Path, err)
				}
				if len(directoryBoundDevices) == directoryBoundDeviceBatchSize {
					if err := flushDirectoryBoundDevices(); err != nil {
						return err
					}
				}
				continue
			}
			unix.Close(preparedFD)
		} else if !errors.Is(openErr, unix.ENOENT) {
			return fmt.Errorf("opening prepared device %q: %w", dev.Path, openErr)
		}
		queueMount(dev.Path)
	}
	if err := flushDirectoryBoundDevices(); err != nil {
		return err
	}
	snapshot.invalidate()
	for _, path := range pathsToMount {
		if err := mountHostDevice(path, root, procPath); err != nil {
			return err
		}
	}
	return nil
}

// populateDevGoferDevices binds path-selected proxy devices from the prepared
// root into the private dev gofer root. Canonical render nodes already have
// their verified host mounts.
func populateDevGoferDevices(spec *specs.Spec, conf *config.Config, root, privateRoot, procPath string, renderNodePaths []string) error {
	if spec.Linux == nil {
		return nil
	}
	nvproxyEnabled := specutils.NVProxyEnabled(spec, conf)
	tpuproxyEnabled := specutils.TPUProxyEnabled(spec, conf)
	rdmaproxyEnabled := specutils.RDMAEnabled(spec, conf)
	fabricIMEXManagement, err := fabricIMEXManagementEnabled(spec, conf, len(renderNodePaths) != 0)
	if err != nil {
		return err
	}
	preparedDevices := make([]PreparedDevice, 0, len(spec.Linux.Devices))
	for _, dev := range spec.Linux.Devices {
		if dev.Type != "c" && dev.Type != "u" {
			continue
		}
		if len(renderNodePaths) != 0 && specutils.IsDRMRenderNodeDevice(dev) && slices.Contains(renderNodePaths, drmRenderNodePath("/dev", dev.Minor)) {
			continue
		}
		if specutils.IsDRMCharDevice(dev) {
			continue
		}
		if !shouldExposeDeviceForRenderRoot(dev.Path, renderNodePaths, nvproxyEnabled, tpuproxyEnabled, rdmaproxyEnabled, fabricIMEXManagement) {
			continue
		}
		preparedDevices = append(preparedDevices, PreparedDevice{Path: dev.Path, Major: dev.Major, Minor: dev.Minor})
	}
	return mountPreparedDevices(preparedDevices, root, privateRoot, procPath, nil)
}

// openRetainedCreateHookDevice locates an original selection by mount ID and
// verifies its fixed object identity even if a directory rename moved it.
func openRetainedCreateHookDevice(selection *preparedDeviceSelection, root, procPath string) (int, error) {
	snapshot := &mountInfoSnapshot{}
	table, err := snapshot.read(procPath)
	if err != nil {
		return -1, err
	}
	record, ok := table.byID[selection.mountID]
	if !ok {
		return -1, fmt.Errorf("retained prepared device %q has no mount with ID %d", selection.device.Path, selection.mountID)
	}
	relativePath, err := filepath.Rel(selection.resolvedRoot, record.mountPoint)
	if err != nil || relativePath == ".." || strings.HasPrefix(relativePath, "../") {
		return -1, fmt.Errorf("retained prepared device %q is outside root %q", selection.device.Path, selection.resolvedRoot)
	}
	fd, err := openBeneath(root, filepath.Join("/", relativePath), unix.O_PATH|unix.O_CLOEXEC)
	if err != nil {
		return -1, fmt.Errorf("opening retained prepared device %q: %w", selection.device.Path, err)
	}
	if err := checkPreparedDeviceFD(fd, selection.device, procPath, snapshot); err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	pinnedPath := fmt.Sprintf("%s/self/fd/%d", procPath, fd)
	resolvedPath, err := resolveMountPath(procPath, pinnedPath)
	if err != nil {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("resolving retained prepared device %q: %w", selection.device.Path, err)
	}
	mountID, err := mountIDForFD(procPath, fd)
	if err != nil {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("checking retained prepared device mount ID %q: %w", selection.device.Path, err)
	}
	if resolvedPath != record.mountPoint || mountID != selection.mountID {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("retained prepared device %q changed mount provenance", selection.device.Path)
	}
	var identity unix.Stat_t
	if err := unix.Fstat(fd, &identity); err != nil {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("stat retained prepared device %q: %w", selection.device.Path, err)
	}
	if identity.Ino != selection.identity.Ino || identity.Dev != selection.identity.Dev || identity.Rdev != selection.identity.Rdev || identity.Mode != selection.identity.Mode {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("retained prepared device %q changed object identity", selection.device.Path)
	}
	return fd, nil
}

// checkPreparedDeviceFD requires fd to remain a visible mount for device.
func checkPreparedDeviceFD(fd int, device PreparedDevice, procPath string, snapshot *mountInfoSnapshot) error {
	mounted, err := preparedFDMountPointExists(procPath, fd, snapshot)
	if err != nil {
		return fmt.Errorf("checking prepared device mount %q: %w", device.Path, err)
	}
	if !mounted {
		return fmt.Errorf("prepared device %q is no longer mounted", device.Path)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return fmt.Errorf("stat prepared device %q: %w", device.Path, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFCHR || int64(unix.Major(st.Rdev)) != device.Major || int64(unix.Minor(st.Rdev)) != device.Minor {
		return fmt.Errorf("prepared device %q changed to %d:%d with mode %#o", device.Path, unix.Major(st.Rdev), unix.Minor(st.Rdev), st.Mode)
	}
	return nil
}

// pinRenderHookDevice records a render alias and its confined mount provenance.
// Directory-backed aliases need no dedicated device mount.
func pinRenderHookDevice(spec *specs.Spec, device PreparedDevice, root, resolvedRoot, procPath string, snapshot *mountInfoSnapshot) (*preparedDeviceSelection, error) {
	fd, err := openBeneath(root, device.Path, unix.O_PATH|unix.O_CLOEXEC)
	if err != nil {
		return nil, fmt.Errorf("opening prepared render device %q: %w", device.Path, err)
	}
	mounted, err := preparedFDMountPointExists(procPath, fd, snapshot)
	if err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("checking prepared render device mount %q: %w", device.Path, err)
	}
	var identity unix.Stat_t
	if err := unix.Fstat(fd, &identity); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("stat prepared render device %q: %w", device.Path, err)
	}
	if identity.Mode&unix.S_IFMT != unix.S_IFCHR || int64(unix.Major(identity.Rdev)) != device.Major || int64(unix.Minor(identity.Rdev)) != device.Minor {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("prepared render device %q changed to %d:%d with mode %#o", device.Path, unix.Major(identity.Rdev), unix.Minor(identity.Rdev), identity.Mode)
	}
	if !mounted {
		directoryBound, err := validateDirectoryBoundDevice(spec, device.Path, root, procPath, fd, identity, snapshot)
		if err != nil {
			_ = unix.Close(fd)
			return nil, err
		}
		if !directoryBound {
			_ = unix.Close(fd)
			return nil, fmt.Errorf("prepared render device %q is neither mounted nor directory-backed", device.Path)
		}
	}
	pinnedPath := fmt.Sprintf("%s/self/fd/%d", procPath, fd)
	resolvedPath, err := resolveMountPath(procPath, pinnedPath)
	if err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("resolving prepared render device %q: %w", device.Path, err)
	}
	relativePath, err := filepath.Rel(resolvedRoot, resolvedPath)
	if err != nil || relativePath == ".." || strings.HasPrefix(relativePath, "../") {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("resolved prepared render device %q is outside root %q", resolvedPath, resolvedRoot)
	}
	mountID, err := mountIDForFD(procPath, fd)
	if err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("checking prepared render device mount ID %q: %w", device.Path, err)
	}
	if err := unix.Close(fd); err != nil {
		return nil, fmt.Errorf("closing prepared render device %q: %w", device.Path, err)
	}
	return &preparedDeviceSelection{
		device:       device,
		identity:     identity,
		mountID:      mountID,
		resolvedRoot: resolvedRoot,
	}, nil
}

// pinPreparedDevice records a mounted device and its confined mount provenance.
func pinPreparedDevice(device PreparedDevice, root, resolvedRoot, procPath string, snapshot *mountInfoSnapshot) (*preparedDeviceSelection, error) {
	fd, err := openBeneath(root, device.Path, unix.O_PATH|unix.O_CLOEXEC)
	if err != nil {
		return nil, fmt.Errorf("opening prepared device %q: %w", device.Path, err)
	}
	if err := checkPreparedDeviceFD(fd, device, procPath, snapshot); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	pinnedPath := fmt.Sprintf("%s/self/fd/%d", procPath, fd)
	resolvedPath, err := resolveMountPath(procPath, pinnedPath)
	if err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("resolving prepared device %q: %w", device.Path, err)
	}
	relativePath, err := filepath.Rel(resolvedRoot, resolvedPath)
	if err != nil || relativePath == ".." || strings.HasPrefix(relativePath, "../") {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("resolved prepared device %q is outside root %q", resolvedPath, resolvedRoot)
	}
	mountID, err := mountIDForFD(procPath, fd)
	if err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("checking prepared device mount ID %q: %w", device.Path, err)
	}
	var identity unix.Stat_t
	if err := unix.Fstat(fd, &identity); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("stat prepared device %q: %w", device.Path, err)
	}
	if err := unix.Close(fd); err != nil {
		return nil, fmt.Errorf("closing prepared device %q: %w", device.Path, err)
	}
	return &preparedDeviceSelection{
		device:       device,
		identity:     identity,
		mountID:      mountID,
		resolvedRoot: resolvedRoot,
	}, nil
}

// pinCreateHookDevices records the exact devices selected before hooks run.
func pinCreateHookDevices(spec *specs.Spec, conf *config.Config, root, procPath string, renderNodePaths []string) (*createHookDeviceProvenance, error) {
	provenance := &createHookDeviceProvenance{
		selections: make(map[string]*preparedDeviceSelection),
		retained:   make(map[string]bool),
	}
	if spec.Linux == nil {
		return provenance, nil
	}
	resolvedRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return nil, err
	}
	provenance.resolvedRoot = resolvedRoot
	nvproxyEnabled := specutils.NVProxyEnabled(spec, conf)
	tpuproxyEnabled := specutils.TPUProxyEnabled(spec, conf)
	rdmaproxyEnabled := specutils.RDMAEnabled(spec, conf)
	fabricIMEXManagement, err := fabricIMEXManagementEnabled(spec, conf, len(renderNodePaths) != 0)
	if err != nil {
		return nil, err
	}
	snapshot := &mountInfoSnapshot{}
	for _, dev := range spec.Linux.Devices {
		if dev.Type != "c" && dev.Type != "u" {
			continue
		}
		selectedRenderNode := len(renderNodePaths) != 0 && specutils.IsDRMRenderNodeDevice(dev) && slices.Contains(renderNodePaths, drmRenderNodePath("/dev", dev.Minor))
		if !selectedRenderNode && specutils.IsDRMCharDevice(dev) {
			continue
		}
		if !selectedRenderNode && !shouldExposeDeviceForRenderRoot(dev.Path, renderNodePaths, nvproxyEnabled, tpuproxyEnabled, rdmaproxyEnabled, fabricIMEXManagement) {
			continue
		}
		device := PreparedDevice{Path: dev.Path, Major: dev.Major, Minor: dev.Minor}
		var selection *preparedDeviceSelection
		if selectedRenderNode {
			selection, err = pinRenderHookDevice(spec, device, root, resolvedRoot, procPath, snapshot)
		} else {
			selection, err = pinPreparedDevice(device, root, resolvedRoot, procPath, snapshot)
		}
		if err != nil {
			return nil, err
		}
		provenance.selections[device.Path] = selection
	}
	provenance.preHookMounts = snapshot
	return provenance, nil
}

// discoverPreparedDevices authorizes hook replacements when their mount IDs are
// new or match the original selection. A pre-existing peer mount retains the
// original pinned selection instead of acquiring new access.
func discoverPreparedDevices(spec *specs.Spec, conf *config.Config, root, procPath string, renderNodePaths []string, provenance *createHookDeviceProvenance) ([]PreparedDevice, error) {
	if provenance == nil {
		return nil, fmt.Errorf("discovering prepared devices without CreateContainer provenance")
	}
	snapshot := &mountInfoSnapshot{}
	devices, removedRenderPaths, err := scanPreparedDevicesWithSnapshot(spec, conf, root, procPath, renderNodePaths, snapshot, provenance.preparedRenderNodes)
	if err != nil {
		return nil, err
	}
	provenance.removedRenderPaths = removedRenderPaths
	provenance.retained = make(map[string]bool)
	if len(devices) != 0 && provenance.preHookMounts == nil {
		return nil, fmt.Errorf("discovering prepared devices without pre-hook mount provenance")
	}
	for i, candidate := range devices {
		original, ok := provenance.selections[candidate.Path]
		if !ok {
			return nil, fmt.Errorf("prepared device %q has no pre-hook selection", candidate.Path)
		}
		if candidate.Minor == original.device.Minor {
			continue
		}
		originalRenderNode := specutils.IsDRMRenderNodeDevice(specs.LinuxDevice{Type: "c", Major: original.device.Major, Minor: original.device.Minor}) && slices.Contains(renderNodePaths, drmRenderNodePath("/dev", original.device.Minor))
		var replacement *preparedDeviceSelection
		if originalRenderNode {
			replacement, err = pinRenderHookDevice(spec, candidate, root, provenance.resolvedRoot, procPath, snapshot)
		} else {
			replacement, err = pinPreparedDevice(candidate, root, provenance.resolvedRoot, procPath, snapshot)
		}
		if err != nil {
			return nil, err
		}
		// A new mount is trusted hook evidence. Reusing the original mount ID is
		// also valid, but an ID belonging to another pre-hook mount is not.
		_, existedBeforeHook := provenance.preHookMounts.byID[replacement.mountID]
		trustedReplacement := replacement.mountID == original.mountID || !existedBeforeHook
		if trustedReplacement {
			continue
		}
		devices[i] = original.device
		provenance.retained[candidate.Path] = true
	}
	return devices, nil
}

// scanPreparedDevices returns the actual device numbers of prepared devices
// that remain mounted after CreateContainer hooks run. It uses stat rather than
// opening devices and does not authorize replacement device numbers.
func scanPreparedDevices(spec *specs.Spec, conf *config.Config, root, procPath string, renderNodePaths []string) ([]PreparedDevice, error) {
	devices, _, err := scanPreparedDevicesWithSnapshot(spec, conf, root, procPath, renderNodePaths, &mountInfoSnapshot{}, nil)
	return devices, err
}

// scanPreparedDevicesWithSnapshot reuses snapshot across all scanned devices
// and records originally prepared render paths that no longer have backing.
func scanPreparedDevicesWithSnapshot(spec *specs.Spec, conf *config.Config, root, procPath string, renderNodePaths []string, snapshot *mountInfoSnapshot, preparedRenderNodes map[string]bool) ([]PreparedDevice, []string, error) {
	preparedDevices := make([]PreparedDevice, 0)
	removedRenderPaths := make([]string, 0)
	removedRenderPathSet := make(map[string]bool)
	recordRemovedRenderPath := func(dev specs.LinuxDevice, selectedRenderNode bool) {
		if !selectedRenderNode || !preparedRenderNodes[dev.Path] || removedRenderPathSet[dev.Path] {
			return
		}
		removedRenderPathSet[dev.Path] = true
		removedRenderPaths = append(removedRenderPaths, dev.Path)
	}
	if spec.Linux == nil {
		return preparedDevices, removedRenderPaths, nil
	}
	nvproxyEnabled := specutils.NVProxyEnabled(spec, conf)
	tpuproxyEnabled := specutils.TPUProxyEnabled(spec, conf)
	rdmaproxyEnabled := specutils.RDMAEnabled(spec, conf)
	fabricIMEXManagement, err := fabricIMEXManagementEnabled(spec, conf, len(renderNodePaths) != 0)
	if err != nil {
		return nil, nil, err
	}
	for _, dev := range spec.Linux.Devices {
		if dev.Type != "c" && dev.Type != "u" {
			continue
		}
		selectedRenderNode := len(renderNodePaths) != 0 && specutils.IsDRMRenderNodeDevice(dev) && slices.Contains(renderNodePaths, drmRenderNodePath("/dev", dev.Minor))
		if !selectedRenderNode && specutils.IsDRMCharDevice(dev) {
			continue
		}
		if !selectedRenderNode && !shouldExposeDeviceForRenderRoot(dev.Path, renderNodePaths, nvproxyEnabled, tpuproxyEnabled, rdmaproxyEnabled, fabricIMEXManagement) {
			continue
		}
		metadata, err := statPreparedDeviceWithSnapshot(root, procPath, dev.Path, snapshot)
		if errors.Is(err, unix.ENOENT) {
			recordRemovedRenderPath(dev, selectedRenderNode)
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		if !metadata.mounted {
			removed, err := preparedDeviceRemovedForReport(spec, root, procPath, dev.Path)
			if err != nil {
				return nil, nil, err
			}
			if removed {
				recordRemovedRenderPath(dev, selectedRenderNode)
				continue
			}
			if !selectedRenderNode {
				continue
			}
		}
		if selectedRenderNode && metadata.mode&unix.S_IFMT == unix.S_IFCHR && metadata.major == dev.Major && metadata.minor == dev.Minor {
			continue
		}
		if selectedRenderNode && !IsHostNvidiaRenderNode(metadata.major, metadata.minor) {
			recordRemovedRenderPath(dev, true)
			continue
		}
		if metadata.mode&unix.S_IFMT != unix.S_IFCHR {
			return nil, nil, fmt.Errorf("prepared device %q has mode %#o, want character device", dev.Path, metadata.mode)
		}
		if metadata.major != dev.Major {
			return nil, nil, fmt.Errorf("prepared device %q has major %d, want %d", dev.Path, metadata.major, dev.Major)
		}
		preparedDevices = append(preparedDevices, PreparedDevice{
			Path:  dev.Path,
			Major: metadata.major,
			Minor: metadata.minor,
		})
	}
	return preparedDevices, removedRenderPaths, nil
}

// mountRetainedCreateHookDevice binds an original pinned selection into the
// private dev gofer root without resolving the final hook-selected alias.
func mountRetainedCreateHookDevice(selection *preparedDeviceSelection, root, privateRoot, procPath string) error {
	fd, err := openRetainedCreateHookDevice(selection, root, procPath)
	if err != nil {
		return err
	}
	dst, err := ResolveSymlinks(privateRoot, selection.device.Path)
	if err != nil {
		_ = unix.Close(fd)
		return fmt.Errorf("resolving retained private device %q: %w", selection.device.Path, err)
	}
	if err := mountPinnedCharDeviceFD(fd, dst, procPath); err != nil {
		return fmt.Errorf("mounting retained prepared device %q: %w", selection.device.Path, err)
	}
	return nil
}

// renderNodeReplacement identifies a hook-selected source and its canonical
// private destination.
type renderNodeReplacement struct {
	device         PreparedDevice
	canonicalPath  string
	retainOriginal bool
}

// planRenderNodeReplacements groups verified replacements by original
// canonical device number. An unchanged alias retains the original backing,
// and distinct replacements for one canonical device are rejected.
func planRenderNodeReplacements(spec *specs.Spec, root, procPath string, renderNodePaths []string, preparedDevices []PreparedDevice, retainedRenderNodes map[string]bool) (map[string]renderNodeReplacement, error) {
	preparedByPath := make(map[string]PreparedDevice, len(preparedDevices))
	for _, prepared := range preparedDevices {
		preparedByPath[prepared.Path] = prepared
	}
	originalByPath := make(map[string]specs.LinuxDevice)
	candidates := make(map[string][]renderNodeReplacement)
	for _, dev := range spec.Linux.Devices {
		canonicalPath := drmRenderNodePath("/dev", dev.Minor)
		if (dev.Type != "c" && dev.Type != "u") || !specutils.IsDRMRenderNodeDevice(dev) || !slices.Contains(renderNodePaths, canonicalPath) {
			continue
		}
		originalByPath[dev.Path] = dev
		prepared, ok := preparedByPath[dev.Path]
		if ok && prepared.Minor != dev.Minor {
			candidates[canonicalPath] = append(candidates[canonicalPath], renderNodeReplacement{device: prepared, canonicalPath: canonicalPath})
		}
	}
	unchangedCanonical := make(map[string]bool)
	for _, dev := range spec.Linux.Devices {
		canonicalPath := drmRenderNodePath("/dev", dev.Minor)
		if _, ok := originalByPath[dev.Path]; !ok || len(candidates[canonicalPath]) == 0 {
			continue
		}
		if retainedRenderNodes[dev.Path] {
			unchangedCanonical[canonicalPath] = true
			continue
		}
		if prepared, ok := preparedByPath[dev.Path]; ok && prepared.Minor != dev.Minor {
			continue
		}
		removed, err := preparedDeviceRemovedBeneath(spec, root, procPath, dev.Path)
		if err != nil {
			return nil, fmt.Errorf("checking unchanged render alias %q: %w", dev.Path, err)
		}
		if removed {
			continue
		}
		metadata, err := statPreparedDeviceWithSnapshot(root, procPath, dev.Path, &mountInfoSnapshot{})
		if err != nil {
			return nil, fmt.Errorf("checking unchanged render identity %q: %w", dev.Path, err)
		}
		if metadata.mode&unix.S_IFMT == unix.S_IFCHR && metadata.major == dev.Major && metadata.minor == dev.Minor {
			unchangedCanonical[canonicalPath] = true
		}
	}
	replacements := make(map[string]renderNodeReplacement)
	for canonicalPath, candidates := range candidates {
		slices.SortFunc(candidates, func(a, b renderNodeReplacement) int {
			return strings.Compare(a.device.Path, b.device.Path)
		})
		selected := candidates[0]
		for _, candidate := range candidates[1:] {
			if candidate.device.Major != selected.device.Major || candidate.device.Minor != selected.device.Minor {
				return nil, fmt.Errorf("conflicting render replacements for %q: %q is %d:%d, %q is %d:%d", canonicalPath, selected.device.Path, selected.device.Major, selected.device.Minor, candidate.device.Path, candidate.device.Major, candidate.device.Minor)
			}
		}
		selected.retainOriginal = unchangedCanonical[canonicalPath]
		replacements[canonicalPath] = selected
	}
	return replacements, nil
}

// rebindCreateHookDevices rebinds prepared devices from the hook-prepared root
// into the private dev gofer root.
func rebindCreateHookDevices(spec *specs.Spec, conf *config.Config, root, privateRoot, procPath string, renderNodePaths []string, preparedRenderNodes map[string]bool, preparedDevices []PreparedDevice, provenance *createHookDeviceProvenance) error {
	if spec.Linux == nil {
		return nil
	}
	nvproxyEnabled := specutils.NVProxyEnabled(spec, conf)
	tpuproxyEnabled := specutils.TPUProxyEnabled(spec, conf)
	rdmaproxyEnabled := specutils.RDMAEnabled(spec, conf)
	fabricIMEXManagement, err := fabricIMEXManagementEnabled(spec, conf, len(renderNodePaths) != 0)
	if err != nil {
		return err
	}
	var retainedRenderNodes map[string]bool
	if provenance != nil {
		retainedRenderNodes = provenance.retained
	}
	renderReplacements, err := planRenderNodeReplacements(spec, root, procPath, renderNodePaths, preparedDevices, retainedRenderNodes)
	if err != nil {
		return err
	}
	preparedByPath := make(map[string]PreparedDevice, len(preparedDevices))
	for _, dev := range preparedDevices {
		preparedByPath[dev.Path] = dev
	}
	devicesToMount := make([]PreparedDevice, 0, len(preparedByPath))
	retainedDevices := make([]PreparedDevice, 0)
	for _, dev := range spec.Linux.Devices {
		if dev.Type == "p" {
			if shouldExposeDeviceForRenderRoot(dev.Path, renderNodePaths, nvproxyEnabled, tpuproxyEnabled, rdmaproxyEnabled, fabricIMEXManagement) {
				if err := removePreparedDevice(dev.Path, privateRoot); err != nil {
					return err
				}
			}
			continue
		}
		if dev.Type != "c" && dev.Type != "u" {
			continue
		}
		selectedRenderNode := len(renderNodePaths) != 0 && specutils.IsDRMRenderNodeDevice(dev) && slices.Contains(renderNodePaths, drmRenderNodePath("/dev", dev.Minor))
		if selectedRenderNode {
			continue
		}
		if specutils.IsDRMCharDevice(dev) {
			continue
		}
		if !shouldExposeDeviceForRenderRoot(dev.Path, renderNodePaths, nvproxyEnabled, tpuproxyEnabled, rdmaproxyEnabled, fabricIMEXManagement) {
			continue
		}
		prepared, ok := preparedByPath[dev.Path]
		if !ok {
			if err := removePreparedDevice(dev.Path, privateRoot); err != nil {
				return err
			}
			continue
		}
		if provenance != nil && provenance.retained[prepared.Path] {
			retainedDevices = append(retainedDevices, prepared)
			continue
		}
		devicesToMount = append(devicesToMount, prepared)
	}
	if err := mountPreparedDevices(devicesToMount, root, privateRoot, procPath, nil); err != nil {
		return err
	}
	for _, dev := range retainedDevices {
		selection, ok := provenance.selections[dev.Path]
		if !ok || selection.device != dev {
			return fmt.Errorf("retained prepared device %q has mismatched provenance", dev.Path)
		}
		if err := mountRetainedCreateHookDevice(selection, root, privateRoot, procPath); err != nil {
			return err
		}
	}
	for _, dev := range renderReplacements {
		replacementPath := drmRenderNodePath("/dev", dev.device.Minor)
		dst, err := ResolveSymlinks(privateRoot, replacementPath)
		if err != nil {
			return fmt.Errorf("resolving private render replacement %q: %w", replacementPath, err)
		}
		if err := unmountPrivateDevice(dst); err != nil {
			return fmt.Errorf("clearing private render replacement %q: %w", dst, err)
		}
		if !dev.retainOriginal {
			originalDst, err := ResolveSymlinks(privateRoot, dev.canonicalPath)
			if err != nil {
				return fmt.Errorf("resolving original private render node %q: %w", dev.canonicalPath, err)
			}
			if err := unmountPrivateDevice(originalDst); err != nil {
				return fmt.Errorf("removing original private render node %q: %w", originalDst, err)
			}
		}
	}
	installedReplacements := make(map[string]bool)
	for _, dev := range renderReplacements {
		replacementPath := drmRenderNodePath("/dev", dev.device.Minor)
		if installedReplacements[replacementPath] {
			continue
		}
		if err := mountPreparedRenderNodeReplacement(spec, dev, root, privateRoot, procPath); err != nil {
			return err
		}
		installedReplacements[replacementPath] = true
	}
	return reconcileRenderNodeDevices(spec, root, privateRoot, procPath, renderNodePaths, preparedRenderNodes, installedReplacements)
}

// makePreparedDeviceMountIndependent gives a prepared device its own usable
// mount without adding another mount layer before CreateContainer hooks run.
func makePreparedDeviceMountIndependent(srcFD int, path, root, procPath string) error {
	pinnedSrc := fmt.Sprintf("%s/self/fd/%d", procPath, srcFD)
	dst, err := resolveMountPath(procPath, pinnedSrc)
	if err != nil {
		return fmt.Errorf("resolving prepared device mount %q: %w", path, err)
	}
	mounted, err := preparedFDMountPointExists(procPath, srcFD, nil)
	if err != nil {
		return err
	}
	if mounted {
		if err := clearPinnedDeviceMountNodev(srcFD, procPath); err != nil {
			return fmt.Errorf("clearing nodev on prepared device %q: %w", path, err)
		}
		return nil
	}
	independentFD, err := unix.Dup(srcFD)
	if err != nil {
		return fmt.Errorf("duplicating prepared device %q: %w", path, err)
	}
	if err := mountPinnedCharDeviceFD(independentFD, dst, procPath); err != nil {
		return fmt.Errorf("making prepared device mount %q independent: %w", path, err)
	}
	return nil
}

var errStatxMountIDUnavailable = errors.New("statx mount ID unavailable")

// preparedDeviceMountPlan identifies one mounted object without retaining its FD.
type preparedDeviceMountPlan struct {
	device   PreparedDevice
	metadata unix.Statx_t
}

// mountPreparedDevices validates all selected devices against one mountinfo
// snapshot, then reopens and verifies each object before binding it.
func mountPreparedDevices(devices []PreparedDevice, root, privateRoot, procPath string, snapshot *mountInfoSnapshot) error {
	if snapshot == nil {
		snapshot = &mountInfoSnapshot{}
	}
	plans := make([]preparedDeviceMountPlan, 0, len(devices))
	for _, dev := range devices {
		plan, err := planPreparedDeviceMount(dev, root, procPath, snapshot)
		if errors.Is(err, unix.EINVAL) || errors.Is(err, errStatxMountIDUnavailable) {
			return mountPreparedDevicesUncached(devices, root, privateRoot, procPath)
		}
		if err != nil {
			return err
		}
		plans = append(plans, plan)
	}
	for _, plan := range plans {
		if err := mountPreparedDevicePlan(plan, root, privateRoot, procPath, snapshot); err != nil {
			return err
		}
	}
	return nil
}

// mountPreparedDevicesUncached supports kernels without statx mount IDs.
func mountPreparedDevicesUncached(devices []PreparedDevice, root, privateRoot, procPath string) error {
	for _, dev := range devices {
		if err := mountPreparedDevice(dev.Path, root, privateRoot, procPath, dev.Major, dev.Minor); err != nil {
			return err
		}
	}
	return nil
}

// planPreparedDeviceMount captures one mounted object's identity using snapshot.
func planPreparedDeviceMount(dev PreparedDevice, root, procPath string, snapshot *mountInfoSnapshot) (preparedDeviceMountPlan, error) {
	srcFD, err := openBeneath(root, dev.Path, unix.O_PATH|unix.O_CLOEXEC)
	if err != nil {
		return preparedDeviceMountPlan{}, fmt.Errorf("opening prepared device %q: %w", dev.Path, err)
	}
	defer unix.Close(srcFD)
	pinnedPath := fmt.Sprintf("%s/self/fd/%d", procPath, srcFD)
	var st unix.Statx_t
	if err := statx(unix.AT_FDCWD, pinnedPath, 0, unix.STATX_MNT_ID, &st); err != nil {
		return preparedDeviceMountPlan{}, err
	}
	if st.Mask&unix.STATX_MNT_ID == 0 {
		return preparedDeviceMountPlan{}, errStatxMountIDUnavailable
	}
	mounted, err := statxMountPointExists(procPath, pinnedPath, &st, snapshot)
	if err != nil {
		return preparedDeviceMountPlan{}, fmt.Errorf("checking prepared device mount %q: %w", dev.Path, err)
	}
	if !mounted {
		return preparedDeviceMountPlan{}, fmt.Errorf("prepared device %q is no longer mounted", dev.Path)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFCHR || int64(st.Rdev_major) != dev.Major || int64(st.Rdev_minor) != dev.Minor {
		return preparedDeviceMountPlan{}, fmt.Errorf("prepared device %q changed from %d:%d to %d:%d with mode %#o", dev.Path, dev.Major, dev.Minor, st.Rdev_major, st.Rdev_minor, st.Mode)
	}
	return preparedDeviceMountPlan{device: dev, metadata: st}, nil
}

// openPreparedDevicePlan reopens a planned object and requires it to retain
// its mount ID and identity without consulting stale mountinfo.
func openPreparedDevicePlan(plan preparedDeviceMountPlan, root, procPath string) (int, error) {
	dev := plan.device
	srcFD, err := openBeneath(root, dev.Path, unix.O_PATH|unix.O_CLOEXEC)
	if err != nil {
		return -1, fmt.Errorf("opening prepared device %q: %w", dev.Path, err)
	}
	pinnedPath := fmt.Sprintf("%s/self/fd/%d", procPath, srcFD)
	var current unix.Statx_t
	if err := statx(unix.AT_FDCWD, pinnedPath, 0, unix.STATX_MNT_ID, &current); err != nil {
		_ = unix.Close(srcFD)
		return -1, fmt.Errorf("stat prepared device %q: %w", dev.Path, err)
	}
	if current.Mask&unix.STATX_MNT_ID == 0 || current.Mnt_id != plan.metadata.Mnt_id {
		_ = unix.Close(srcFD)
		return -1, fmt.Errorf("prepared device %q is no longer mounted", dev.Path)
	}
	if !samePreparedDeviceIdentity(&current, &plan.metadata) {
		_ = unix.Close(srcFD)
		return -1, fmt.Errorf("prepared device %q changed from %d:%d to %d:%d with mode %#o", dev.Path, dev.Major, dev.Minor, current.Rdev_major, current.Rdev_minor, current.Mode)
	}
	return srcFD, nil
}

// mountPreparedDevicePlan binds a reopened object that retains its planned
// mount ID and identity.
func mountPreparedDevicePlan(plan preparedDeviceMountPlan, root, privateRoot, procPath string, snapshot *mountInfoSnapshot) error {
	dev := plan.device
	srcFD, err := openPreparedDevicePlan(plan, root, procPath)
	if err != nil {
		return err
	}
	dst, err := ResolveSymlinks(privateRoot, dev.Path)
	if err != nil {
		_ = unix.Close(srcFD)
		return fmt.Errorf("resolving private device %q: %w", dev.Path, err)
	}
	snapshot.invalidate()
	if err := mountPinnedCharDeviceFD(srcFD, dst, procPath); err != nil {
		return fmt.Errorf("mounting prepared device %q: %w", dev.Path, err)
	}
	return nil
}

// samePreparedDeviceIdentity compares object metadata that must not change.
func samePreparedDeviceIdentity(a, b *unix.Statx_t) bool {
	return a.Ino == b.Ino && a.Mode == b.Mode && a.Dev_major == b.Dev_major && a.Dev_minor == b.Dev_minor && a.Rdev_major == b.Rdev_major && a.Rdev_minor == b.Rdev_minor
}

var mountPinnedRenderNodeReplacementFD = mountPinnedCharDeviceFD

// mountPreparedRenderNodeReplacement mounts a verified replacement at its
// actual canonical path after all obsolete original and replacement backing has
// been removed. Directory-backed replacements use the same configured bind
// validation as the original render selection.
func mountPreparedRenderNodeReplacement(spec *specs.Spec, replacement renderNodeReplacement, root, privateRoot, procPath string) error {
	replacementPath := drmRenderNodePath("/dev", replacement.device.Minor)
	replacementDst, err := ResolveSymlinks(privateRoot, replacementPath)
	if err != nil {
		return fmt.Errorf("resolving private render replacement %q: %w", replacementPath, err)
	}
	if _, err := os.Lstat(replacementDst); err == nil {
		return fmt.Errorf("private render replacement %q already has backing", replacementPath)
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("checking private render replacement %q: %w", replacementPath, err)
	}
	if err := os.MkdirAll(filepath.Dir(replacementDst), 0755); err != nil {
		return fmt.Errorf("creating private render replacement parent %q: %w", filepath.Dir(replacementDst), err)
	}
	if err := specutils.CreateMountPointFile(replacementDst); err != nil {
		return fmt.Errorf("creating private render replacement %q: %w", replacementDst, err)
	}
	srcFD, err := openBeneath(root, replacement.device.Path, unix.O_PATH|unix.O_CLOEXEC)
	if err != nil {
		return fmt.Errorf("opening render replacement %q: %w", replacement.device.Path, err)
	}
	mounted, err := preparedFDMountPointExists(procPath, srcFD, nil)
	if err != nil {
		_ = unix.Close(srcFD)
		return fmt.Errorf("checking render replacement mount %q: %w", replacement.device.Path, err)
	}
	if mounted {
		_ = unix.Close(srcFD)
		if err := mountPreparedDeviceAt(replacement.device.Path, replacementPath, root, privateRoot, procPath, replacement.device.Major, replacement.device.Minor); err != nil {
			return fmt.Errorf("mounting render replacement %q at %q: %w", replacement.device.Path, replacementPath, err)
		}
		return nil
	}
	var st unix.Stat_t
	if err := unix.Fstat(srcFD, &st); err != nil {
		_ = unix.Close(srcFD)
		return fmt.Errorf("stat render replacement %q: %w", replacement.device.Path, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFCHR || int64(unix.Major(st.Rdev)) != replacement.device.Major || int64(unix.Minor(st.Rdev)) != replacement.device.Minor {
		_ = unix.Close(srcFD)
		return fmt.Errorf("render replacement %q changed to %d:%d with mode %#o", replacement.device.Path, unix.Major(st.Rdev), unix.Minor(st.Rdev), st.Mode)
	}
	directoryBound, err := validateDirectoryBoundDevice(spec, replacement.device.Path, root, procPath, srcFD, st, nil)
	if err != nil {
		_ = unix.Close(srcFD)
		return err
	}
	if !directoryBound {
		_ = unix.Close(srcFD)
		return fmt.Errorf("render replacement %q is neither mounted nor directory-backed", replacement.device.Path)
	}
	if err := mountPinnedRenderNodeReplacementFD(srcFD, replacementDst, procPath); err != nil {
		return fmt.Errorf("mounting directory-backed render replacement %q at %q: %w", replacement.device.Path, replacementPath, err)
	}
	return nil
}

// mountPreparedDevice binds a character device from the prepared root into the
// private dev gofer root without following either path outside its respective
// root. The pinned source must still have the number reported to runsc.
func mountPreparedDevice(path, root, privateRoot, procPath string, major, minor int64) error {
	return mountPreparedDeviceAt(path, path, root, privateRoot, procPath, major, minor)
}

// mountPreparedDeviceAt binds sourcePath from the prepared root at
// destinationPath in the private dev gofer root, preserving the reported device
// number and confining both paths to their respective roots.
func mountPreparedDeviceAt(sourcePath, destinationPath, root, privateRoot, procPath string, major, minor int64) error {
	srcFD, err := openBeneath(root, sourcePath, unix.O_PATH|unix.O_CLOEXEC)
	if err != nil {
		return fmt.Errorf("opening prepared device %q: %w", sourcePath, err)
	}
	mounted, err := preparedFDMountPointExists(procPath, srcFD, nil)
	if err != nil {
		_ = unix.Close(srcFD)
		return fmt.Errorf("checking prepared device mount %q: %w", sourcePath, err)
	}
	if !mounted {
		_ = unix.Close(srcFD)
		return fmt.Errorf("prepared device %q is no longer mounted", sourcePath)
	}
	var st unix.Stat_t
	if err := unix.Fstat(srcFD, &st); err != nil {
		unix.Close(srcFD)
		return fmt.Errorf("stat prepared device %q: %w", sourcePath, err)
	}
	actualMajor := int64(unix.Major(st.Rdev))
	actualMinor := int64(unix.Minor(st.Rdev))
	if st.Mode&unix.S_IFMT != unix.S_IFCHR || actualMajor != major || actualMinor != minor {
		unix.Close(srcFD)
		return fmt.Errorf("prepared device %q changed from %d:%d to %d:%d with mode %#o", sourcePath, major, minor, actualMajor, actualMinor, st.Mode)
	}
	if err := makePreparedDeviceMountIndependent(srcFD, sourcePath, root, procPath); err != nil {
		unix.Close(srcFD)
		return err
	}
	dst, err := ResolveSymlinks(privateRoot, destinationPath)
	if err != nil {
		unix.Close(srcFD)
		return fmt.Errorf("resolving private device %q: %w", destinationPath, err)
	}
	if err := mountPinnedCharDeviceFD(srcFD, dst, procPath); err != nil {
		return fmt.Errorf("mounting prepared device %q: %w", sourcePath, err)
	}
	return nil
}

// removePreparedDevice removes a path-selected private mount when the hook
// removed the prepared device or its mount.
func removePreparedDevice(path, privateRoot string) error {
	dst, err := ResolveSymlinks(privateRoot, path)
	if err != nil {
		return err
	}
	if err := unmountPrivateDevice(dst); err != nil {
		return fmt.Errorf("removing prepared device %q: %w", path, err)
	}
	return nil
}

// renderNodePresence records which spec paths have a character device before
// CreateContainer hooks run.
func renderNodePresence(spec *specs.Spec, root, procPath string, renderNodePaths []string) (map[string]bool, error) {
	presence := make(map[string]bool)
	if spec.Linux == nil {
		return presence, nil
	}
	snapshot := &mountInfoSnapshot{}
	for _, dev := range spec.Linux.Devices {
		if !specutils.IsDRMRenderNodeDevice(dev) || !slices.Contains(renderNodePaths, drmRenderNodePath("/dev", dev.Minor)) {
			continue
		}
		removed, err := preparedDeviceRemovedBeneathWithSnapshot(spec, root, procPath, dev.Path, snapshot)
		if err != nil {
			return nil, fmt.Errorf("checking prepared render node %q: %w", dev.Path, err)
		}
		presence[dev.Path] = !removed
	}
	return presence, nil
}

// reconcileRenderNodeDevices removes each verified canonical render-node
// mount when a prepared alias is removed and no original or mounted verified
// NVIDIA render alias for the canonical device remains in the prepared root.
// Paths installed for another original device's replacement are preserved.
func reconcileRenderNodeDevices(spec *specs.Spec, root, privateRoot, procPath string, renderNodePaths []string, preparedRenderNodes map[string]bool, replacementCanonicalPaths map[string]bool) error {
	snapshot := &mountInfoSnapshot{}
	for _, canonicalPath := range renderNodePaths {
		if replacementCanonicalPaths[canonicalPath] {
			continue
		}
		hadPreparedDevice := false
		removed := true
		for _, dev := range spec.Linux.Devices {
			if !specutils.IsDRMRenderNodeDevice(dev) || drmRenderNodePath("/dev", dev.Minor) != canonicalPath {
				continue
			}
			hadPreparedDevice = hadPreparedDevice || preparedRenderNodes[dev.Path]
			devRemoved, err := preparedDeviceRemovedBeneath(spec, root, procPath, dev.Path)
			if err != nil {
				return fmt.Errorf("checking prepared render node %q: %w", dev.Path, err)
			}
			if !devRemoved {
				metadata, err := statPreparedDeviceWithSnapshot(root, procPath, dev.Path, snapshot)
				if err != nil {
					return fmt.Errorf("checking replacement render identity %q: %w", dev.Path, err)
				}
				if metadata.mode&unix.S_IFMT == unix.S_IFCHR && metadata.major == dev.Major && metadata.minor == dev.Minor {
					removed = false
					break
				}
				if !metadata.mounted || !IsHostNvidiaRenderNode(metadata.major, metadata.minor) {
					continue
				}
				removed = false
				break
			}
		}
		if !hadPreparedDevice || !removed {
			continue
		}
		dst, err := ResolveSymlinks(privateRoot, canonicalPath)
		if err != nil {
			return fmt.Errorf("resolving private render node %q: %w", canonicalPath, err)
		}
		if err := unmountPrivateDevice(dst); err != nil {
			return fmt.Errorf("removing prepared render node %q: %w", canonicalPath, err)
		}
	}
	return nil
}

// openBeneath opens path relative to a pinned root FD. Symlinks are followed
// only when their entire resolution remains beneath that root.
func openBeneath(root, path string, flags uint64) (int, error) {
	rootFD, err := unix.Open(root, unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	defer unix.Close(rootFD)
	var st unix.Stat_t
	if err := unix.Fstat(rootFD, &st); err != nil {
		return -1, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return -1, unix.ENOTDIR
	}
	relativePath := strings.TrimPrefix(path, "/")
	if relativePath == "" {
		relativePath = "."
	}
	return unix.Openat2(rootFD, relativePath, &unix.OpenHow{
		Flags:   flags,
		Resolve: unix.RESOLVE_IN_ROOT,
	})
}

// preparedDeviceRemovedBeneath returns true if path no longer has a mounted
// character device or configured directory backing beneath root.
func preparedDeviceRemovedBeneath(spec *specs.Spec, root, procPath, path string) (bool, error) {
	return preparedDeviceRemovedBeneathWithSnapshot(spec, root, procPath, path, nil)
}

// preparedDeviceRemovedBeneathWithSnapshot checks backing with snapshot. It
// uses O_PATH so render aliases need no replacement device permissions.
// Resolution errors fail closed.
func preparedDeviceRemovedBeneathWithSnapshot(spec *specs.Spec, root, procPath, path string, snapshot *mountInfoSnapshot) (bool, error) {
	fd, err := openBeneath(root, path, unix.O_PATH|unix.O_CLOEXEC)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return true, nil
		}
		return false, err
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return false, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFCHR {
		return true, nil
	}
	mounted, err := preparedFDMountPointExists(procPath, fd, snapshot)
	if err != nil {
		return false, err
	}
	if mounted {
		return false, nil
	}
	directoryBound, err := validateDirectoryBoundDevice(spec, path, root, procPath, fd, st, snapshot)
	if err != nil {
		return false, err
	}
	return !directoryBound, nil
}

// preparedDeviceRemovedAt returns true if name no longer has a character
// device to bind from dirFD.
func preparedDeviceRemovedAt(dirFD int, name string) (bool, error) {
	var st unix.Stat_t
	if err := unix.Fstatat(dirFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if os.IsNotExist(err) {
			return true, nil
		}
		return false, err
	}
	return st.Mode&unix.S_IFMT != unix.S_IFCHR, nil
}

// unmountPrivateDevice removes a device mount and its mountpoint from the
// private dev gofer root. It is safe when the device was never mounted.
func unmountPrivateDevice(path string) error {
	if err := unix.Unmount(path, unix.MNT_DETACH); err != nil && err != unix.EINVAL && !os.IsNotExist(err) {
		return err
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// mountHostDevice binds the host device at path to the same path under root.
func mountHostDevice(path, root, procPath string) error {
	return mountDeviceAt(path, path, root, procPath)
}

// mountDeviceAt binds the device at source to path under root.
func mountDeviceAt(source, path, root, procPath string) error {
	// Resolve symlinks at path within root, so that a symlink in the rootfs
	// never places the mount point outside the rootfs.
	dst, err := ResolveSymlinks(root, path)
	if err != nil {
		return fmt.Errorf("resolving symlinks to %q: %v", path, err)
	}
	log.Infof("Mounting device %q as bind mount at %q", source, dst)
	srcFD, err := unix.Open(source, unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("opening host device %q: %w", source, err)
	}
	if err := mountPinnedCharDeviceFD(srcFD, dst, procPath); err != nil {
		return fmt.Errorf("mounting %q: %w", source, err)
	}
	return nil
}

// ResolveMounts resolves relative paths and symlinks in mount point
// destinations. It also adjusts mount options based on the underlying
// filesystem type, and reports whether the target of each mount that the
// gofer serves is not a directory.
//
// Note: mount points must already be in place for resolution to work.
// Otherwise, it may follow symlinks to locations that would be overwritten
// with another mount point and return the wrong location. In short, make sure
// SetupMounts() has been called before.
func ResolveMounts(conf *config.Config, mounts []specs.Mount, root string, mountConfs []specutils.GoferMountConf) ([]specutils.ResolvedMount, error) {
	resolvedRoot, err := evalSymlinks(root)
	if err != nil {
		return nil, fmt.Errorf("resolving root filesystem %q: %w", root, err)
	}
	root = resolvedRoot
	mountIdx := 1 // First index is for rootfs.
	resolved := make([]specutils.ResolvedMount, 0, len(mounts))
	for _, m := range mounts {
		if !specutils.HasMountConfig(m) {
			resolved = append(resolved, specutils.ResolvedMount{Spec: m})
			continue
		}
		mountConf := mountConfs[mountIdx]
		mountIdx++
		if !mountConf.ShouldUseLisafs() {
			resolved = append(resolved, specutils.ResolvedMount{Spec: m})
			continue
		}
		dst, fi, err := resolveSymlinksResolvedRoot(root, m.Destination)
		if err != nil {
			return nil, fmt.Errorf("resolving symlinks to %q: %v", m.Destination, err)
		}
		relDst, err := filepath.Rel(root, dst)
		if err != nil {
			panic(fmt.Sprintf("%q could not be made relative to %q: %v", dst, root, err))
		}

		opts, err := AdjustMountOptions(conf, filepath.Join(root, relDst), m.Options)
		if err != nil {
			return nil, err
		}

		cpy := m
		cpy.Destination = filepath.Join("/", relDst)
		cpy.Options = opts
		resolved = append(resolved, specutils.ResolvedMount{
			Spec:   cpy,
			NonDir: fi != nil && !fi.IsDir(),
		})
	}
	return resolved, nil
}
