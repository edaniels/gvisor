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
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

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
}

// PreparedDevice identifies the actual character device number of a
// path-selected device after CreateContainer hooks run.
type PreparedDevice struct {
	Path  string `json:"path"`
	Major int64  `json:"major"`
	Minor int64  `json:"minor"`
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
func SetupRootFS(spec *specs.Spec, conf *config.Config, mountConfs []specutils.GoferMountConf, devIoFD int, devRoot *DevGoferRoot, mountOpener MountOpener, syncChroot func(gpuHook bool) error, syncPreparedDevices func([]PreparedDevice) error, containerID string, bundleDir string) error {
	devRoot.FD = -1
	devRoot.RootPath = ""
	devRoot.maskedRootPath = ""
	rootfsConf := mountConfs[0]
	hasCreateContainerHooks := spec.Hooks != nil && len(spec.Hooks.CreateContainer) > 0
	runCreateHooks := rootfsConf.ShouldUseLisafs() && hasCreateContainerHooks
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
	setupOCIMounts := func(root string) error {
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
		if err := SetupMounts(conf, spec.Mounts, root, procPath, mountConfs, mountOpener); err != nil {
			_ = cleanupDevGoferRoot(devRoot)
			return fmt.Errorf("setting up mounts: %w", err)
		}
		if devIoFD >= 0 && !runCreateHooks {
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
		if devIoFD >= 0 {
			if err := setupPathSelectedDevices(spec, conf, root, procPath, renderNodePaths); err != nil {
				return err
			}
			var err error
			preparedRenderNodes, err = renderNodePresence(spec, root, procPath, renderNodePaths)
			if err != nil {
				return err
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
		if devIoFD >= 0 {
			preparedDevices, err = discoverPreparedDevices(spec, conf, root, procPath, renderNodePaths)
			if err != nil {
				return err
			}
		}
		if devIoFD >= 0 && len(renderNodePaths) != 0 {
			if err := mountNvidiaHookDevices(spec, conf, root, devRoot.RootPath, procPath); err != nil {
				return err
			}
			if err := rebindCreateHookDevices(spec, conf, root, devRoot.RootPath, procPath, renderNodePaths, preparedRenderNodes, preparedDevices); err != nil {
				return err
			}
		} else if devIoFD >= 0 {
			if err := validatePreparedDevices(preparedDevices, root, procPath); err != nil {
				return err
			}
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
		if spec.Root.Readonly || rootfsConf.ShouldUseOverlayfs() {
			// If root is a mount point but not read-only, we can change mount options
			// to make it read-only for extra safety.
			// unix.MS_NOSUID and unix.MS_NODEV are included here not only
			// for safety reasons but also because they can be locked and
			// any attempts to unset them will fail.  See
			// mount_namespaces(7) for more details.
			log.Infof("Remounting root as readonly: %q", goferRootFs)
			flags := uintptr(unix.MS_BIND | unix.MS_REMOUNT | unix.MS_RDONLY | unix.MS_NOSUID | unix.MS_NODEV)
			if err := specutils.SafeMount(goferRootFs, goferRootFs, "bind", flags, "", procPath); err != nil {
				return fmt.Errorf("remounting root as read-only with source: %q, target: %q, flags: %#x, err: %v", goferRootFs, goferRootFs, flags, err)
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
	if runCreateHooks && devIoFD >= 0 && syncPreparedDevices != nil {
		if err := syncPreparedDevices(preparedDevices); err != nil {
			return fmt.Errorf("synchronizing prepared devices: %w", err)
		}
	}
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
func SetupMounts(conf *config.Config, mounts []specs.Mount, root, procPath string, mountConfs []specutils.GoferMountConf, mountOpener MountOpener) (retErr error) {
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

		dst, err := ResolveSymlinks(root, m.Destination)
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
	return setupDevWithRenderNodePaths(spec, conf, root, procPath, renderNodePaths)
}

// devGoferRootInodeLimit bounds the private dev tmpfs while accommodating the
// driver's maximum 20-bit IMEX channel count and 4096 other inodes.
const devGoferRootInodeLimit = 4096 + 1<<20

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
	dstFD, err := openMountDestination(dst)
	if err != nil {
		return fmt.Errorf("opening character device mount for %q: %w", dst, err)
	}
	if err := verifyPinnedCharDeviceMount(dstFD, procPath, &st); err != nil {
		_ = unix.Close(dstFD)
		return fmt.Errorf("validating character device mount for %q: %w", dst, err)
	}
	if err := clearPinnedDeviceMountNodev(dstFD, procPath); err != nil {
		_ = unix.Close(dstFD)
		return fmt.Errorf("clearing nodev on character device for %q: %w", dst, err)
	}
	if err := unix.Close(dstFD); err != nil {
		return fmt.Errorf("closing character device mount for %q: %w", dst, err)
	}
	return nil
}

// clearDeviceMountNodev clears inherited nodev on a private device mount
// while preserving its other mount flags.
func clearDeviceMountNodev(path, procPath string) error {
	var mountStats unix.Statfs_t
	if err := statfs(path, &mountStats); err != nil {
		return err
	}
	if mountStats.Flags&unix.ST_NODEV == 0 {
		return nil
	}
	flags := lockedMountFlags(0, mountStats.Flags) &^ unix.MS_NODEV
	if mountStats.Flags&unix.ST_NOSUID != 0 {
		flags |= unix.MS_NOSUID
	}
	flags |= unix.MS_REMOUNT | unix.MS_BIND
	return specutils.SafeMount("", path, "bind", uintptr(flags), "", procPath)
}

// clearPinnedDeviceMountNodev clears inherited nodev through an O_PATH FD for
// a device mount while preserving its other mount flags.
func clearPinnedDeviceMountNodev(fd int, procPath string) error {
	pinnedPath := fmt.Sprintf("%s/self/fd/%d", procPath, fd)
	var mountStats unix.Statfs_t
	if err := statfs(pinnedPath, &mountStats); err != nil {
		return err
	}
	if mountStats.Flags&unix.ST_NODEV == 0 {
		return nil
	}
	flags := lockedMountFlags(0, mountStats.Flags) &^ unix.MS_NODEV
	if mountStats.Flags&unix.ST_NOSUID != 0 {
		flags |= unix.MS_NOSUID
	}
	flags |= unix.MS_REMOUNT | unix.MS_BIND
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

// cleanupDevGoferRoot releases the FD and removes the private tmpfs and its
// mountpoint. It is safe to call more than once.
func cleanupDevGoferRoot(devRoot *DevGoferRoot) error {
	var retErr error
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

// DevGoferNeedsOrdinaryDirectFS reports whether existing proxy devices need
// the ordinary /dev FD. Render-only connections use private RPC without donation.
func DevGoferNeedsOrdinaryDirectFS(spec *specs.Spec, conf *config.Config) (bool, error) {
	if specutils.GPUFunctionalityRequestedViaHook(spec, conf) {
		return true, nil
	}
	if spec.Linux == nil {
		return false, nil
	}
	nvproxyEnabled := specutils.NVProxyEnabled(spec, conf)
	tpuproxyEnabled := specutils.TPUProxyEnabled(spec, conf)
	rdmaproxyEnabled := specutils.RDMAEnabled(spec, conf)
	for _, dev := range spec.Linux.Devices {
		if (dev.Type != "c" && dev.Type != "u") || specutils.IsDRMRenderNodeDevice(dev) {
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

// mountDirectoryBoundDevice mounts a validated device without reading mountinfo
// changed by earlier independent device mounts.
func mountDirectoryBoundDevice(device directoryBoundDevice, root, procPath string) error {
	dst, err := ResolveSymlinks(root, device.path)
	if err != nil {
		return fmt.Errorf("resolving prepared device mount %q: %w", device.path, err)
	}
	independentFD, err := unix.Dup(device.preparedFD)
	if err != nil {
		return fmt.Errorf("duplicating prepared device %q: %w", device.path, err)
	}
	if err := mountPinnedCharDeviceFD(independentFD, dst, procPath); err != nil {
		return fmt.Errorf("making prepared device mount %q independent: %w", device.path, err)
	}
	return nil
}

// setupPathSelectedDevices mounts the proxy devices selected by their paths
// in the OCI spec. Verified render nodes use separate canonical mounts.
func setupPathSelectedDevices(spec *specs.Spec, conf *config.Config, root, procPath string, renderNodePaths []string) error {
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
			if err := mountDirectoryBoundDevice(device, root, procPath); err != nil {
				return fmt.Errorf("making prepared device %q usable: %w", device.path, err)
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
	directoryBoundPathSeen := make(map[string]bool)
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
						} else if !directoryBoundPathSeen[dev.Path] {
							directoryBoundPathSeen[dev.Path] = true
							directoryBoundDevices = append(directoryBoundDevices, directoryBoundDevice{path: dev.Path, preparedFD: preparedFD})
							retainPreparedFD = true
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
					snapshot.invalidate()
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
		if !shouldExposeDeviceForRenderRoot(dev.Path, renderNodePaths, nvproxyEnabled, tpuproxyEnabled, rdmaproxyEnabled, fabricIMEXManagement) {
			continue
		}
		preparedDevices = append(preparedDevices, PreparedDevice{Path: dev.Path, Major: dev.Major, Minor: dev.Minor})
	}
	return mountPreparedDevices(preparedDevices, root, privateRoot, procPath, nil)
}

// discoverPreparedDevices returns the actual device numbers of path-selected
// devices that remain mounted after CreateContainer hooks run. It uses stat
// rather than opening devices so exact permissions can be installed afterward.
func discoverPreparedDevices(spec *specs.Spec, conf *config.Config, root, procPath string, renderNodePaths []string) ([]PreparedDevice, error) {
	preparedDevices := make([]PreparedDevice, 0)
	snapshot := &mountInfoSnapshot{}
	if spec.Linux == nil {
		return preparedDevices, nil
	}
	nvproxyEnabled := specutils.NVProxyEnabled(spec, conf)
	tpuproxyEnabled := specutils.TPUProxyEnabled(spec, conf)
	rdmaproxyEnabled := specutils.RDMAEnabled(spec, conf)
	fabricIMEXManagement, err := fabricIMEXManagementEnabled(spec, conf, len(renderNodePaths) != 0)
	if err != nil {
		return nil, err
	}
	for _, dev := range spec.Linux.Devices {
		if dev.Type != "c" && dev.Type != "u" {
			continue
		}
		if len(renderNodePaths) != 0 && specutils.IsDRMRenderNodeDevice(dev) && slices.Contains(renderNodePaths, drmRenderNodePath("/dev", dev.Minor)) {
			continue
		}
		if !shouldExposeDeviceForRenderRoot(dev.Path, renderNodePaths, nvproxyEnabled, tpuproxyEnabled, rdmaproxyEnabled, fabricIMEXManagement) {
			continue
		}
		metadata, err := statPreparedDeviceWithSnapshot(root, procPath, dev.Path, snapshot)
		if errors.Is(err, unix.ENOENT) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if !metadata.mounted {
			continue
		}
		if metadata.mode&unix.S_IFMT != unix.S_IFCHR {
			return nil, fmt.Errorf("prepared device %q has mode %#o, want character device", dev.Path, metadata.mode)
		}
		if metadata.major != dev.Major {
			return nil, fmt.Errorf("prepared device %q has major %d, want %d", dev.Path, metadata.major, dev.Major)
		}
		preparedDevices = append(preparedDevices, PreparedDevice{
			Path:  dev.Path,
			Major: metadata.major,
			Minor: metadata.minor,
		})
	}
	return preparedDevices, nil
}

// validatePreparedDevices checks that reported devices remain mounted at their
// confined paths with their reported device numbers, then clears nodev on
// their mounts.
func validatePreparedDevices(devices []PreparedDevice, root, procPath string) error {
	snapshot := &mountInfoSnapshot{}
	plans := make([]preparedDeviceMountPlan, 0, len(devices))
	for _, dev := range devices {
		plan, err := planPreparedDeviceMount(dev, root, procPath, snapshot)
		if errors.Is(err, unix.EINVAL) || errors.Is(err, errStatxMountIDUnavailable) {
			return validatePreparedDevicesUncached(devices, root, procPath)
		}
		if err != nil {
			return err
		}
		plans = append(plans, plan)
	}
	for _, plan := range plans {
		fd, err := openPreparedDevicePlan(plan, root, procPath)
		if err != nil {
			return err
		}
		if err := clearPinnedDeviceMountNodev(fd, procPath); err != nil {
			_ = unix.Close(fd)
			return fmt.Errorf("clearing nodev on prepared device %q: %w", plan.device.Path, err)
		}
		if err := unix.Close(fd); err != nil {
			return fmt.Errorf("closing prepared device %q: %w", plan.device.Path, err)
		}
	}
	return nil
}

// validatePreparedDevicesUncached supports kernels without statx mount IDs.
func validatePreparedDevicesUncached(devices []PreparedDevice, root, procPath string) error {
	snapshot := &mountInfoSnapshot{}
	for _, dev := range devices {
		if err := validatePreparedDeviceUncached(dev, root, procPath, snapshot); err != nil {
			return err
		}
	}
	return nil
}

// validatePreparedDeviceUncached checks one prepared device and clears nodev
// without adding a mount.
func validatePreparedDeviceUncached(dev PreparedDevice, root, procPath string, snapshot *mountInfoSnapshot) error {
	fd, err := openBeneath(root, dev.Path, unix.O_PATH|unix.O_CLOEXEC)
	if err != nil {
		return fmt.Errorf("opening prepared device %q: %w", dev.Path, err)
	}
	defer unix.Close(fd)
	mounted, err := preparedFDMountPointExists(procPath, fd, snapshot)
	if err != nil {
		return fmt.Errorf("checking prepared device mount %q: %w", dev.Path, err)
	}
	if !mounted {
		return fmt.Errorf("prepared device %q is no longer mounted", dev.Path)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return fmt.Errorf("stat prepared device %q: %w", dev.Path, err)
	}
	actualMajor := int64(unix.Major(st.Rdev))
	actualMinor := int64(unix.Minor(st.Rdev))
	if st.Mode&unix.S_IFMT != unix.S_IFCHR || actualMajor != dev.Major || actualMinor != dev.Minor {
		return fmt.Errorf("prepared device %q changed from %d:%d to %d:%d with mode %#o", dev.Path, dev.Major, dev.Minor, actualMajor, actualMinor, st.Mode)
	}
	if err := clearPinnedDeviceMountNodev(fd, procPath); err != nil {
		return fmt.Errorf("clearing nodev on prepared device %q: %w", dev.Path, err)
	}
	return nil
}

// rebindCreateHookDevices rebinds path-selected proxy devices from the
// hook-prepared root into the private dev gofer root. Canonical render nodes
// retain their verified host mounts unless the hook removes them.
func rebindCreateHookDevices(spec *specs.Spec, conf *config.Config, root, privateRoot, procPath string, renderNodePaths []string, preparedRenderNodes map[string]bool, preparedDevices []PreparedDevice) error {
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
	preparedByPath := make(map[string]PreparedDevice, len(preparedDevices))
	for _, dev := range preparedDevices {
		preparedByPath[dev.Path] = dev
	}
	devicesToMount := make([]PreparedDevice, 0, len(preparedByPath))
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
		if len(renderNodePaths) != 0 && specutils.IsDRMRenderNodeDevice(dev) && slices.Contains(renderNodePaths, drmRenderNodePath("/dev", dev.Minor)) {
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
		devicesToMount = append(devicesToMount, prepared)
	}
	if err := mountPreparedDevices(devicesToMount, root, privateRoot, procPath, nil); err != nil {
		return err
	}
	return reconcileRenderNodeDevices(spec, root, privateRoot, procPath, renderNodePaths, preparedRenderNodes)
}

// makePreparedDeviceMountIndependent gives a prepared device its own usable
// mount without adding another mount layer before CreateContainer hooks run.
func makePreparedDeviceMountIndependent(srcFD int, path, root, procPath string) error {
	dst, err := ResolveSymlinks(root, path)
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

// mountPreparedDevice binds a character device from the prepared root into the
// private dev gofer root without following either path outside its respective
// root. The pinned source must still have the number reported to runsc.
func mountPreparedDevice(path, root, privateRoot, procPath string, major, minor int64) error {
	srcFD, err := openBeneath(root, path, unix.O_PATH|unix.O_CLOEXEC)
	if err != nil {
		return fmt.Errorf("opening prepared device %q: %w", path, err)
	}
	mounted, err := preparedFDMountPointExists(procPath, srcFD, nil)
	if err != nil {
		_ = unix.Close(srcFD)
		return fmt.Errorf("checking prepared device mount %q: %w", path, err)
	}
	if !mounted {
		_ = unix.Close(srcFD)
		return fmt.Errorf("prepared device %q is no longer mounted", path)
	}
	var st unix.Stat_t
	if err := unix.Fstat(srcFD, &st); err != nil {
		unix.Close(srcFD)
		return fmt.Errorf("stat prepared device %q: %w", path, err)
	}
	actualMajor := int64(unix.Major(st.Rdev))
	actualMinor := int64(unix.Minor(st.Rdev))
	if st.Mode&unix.S_IFMT != unix.S_IFCHR || actualMajor != major || actualMinor != minor {
		unix.Close(srcFD)
		return fmt.Errorf("prepared device %q changed from %d:%d to %d:%d with mode %#o", path, major, minor, actualMajor, actualMinor, st.Mode)
	}
	if err := makePreparedDeviceMountIndependent(srcFD, path, root, procPath); err != nil {
		unix.Close(srcFD)
		return err
	}
	dst, err := ResolveSymlinks(privateRoot, path)
	if err != nil {
		unix.Close(srcFD)
		return fmt.Errorf("resolving private device %q: %w", path, err)
	}
	if err := mountPinnedCharDeviceFD(srcFD, dst, procPath); err != nil {
		return fmt.Errorf("mounting prepared device %q: %w", path, err)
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
	for _, dev := range spec.Linux.Devices {
		if !specutils.IsDRMRenderNodeDevice(dev) || !slices.Contains(renderNodePaths, drmRenderNodePath("/dev", dev.Minor)) {
			continue
		}
		removed, err := preparedDeviceRemovedBeneath(spec, root, procPath, dev.Path)
		if err != nil {
			return nil, fmt.Errorf("checking prepared render node %q: %w", dev.Path, err)
		}
		presence[dev.Path] = !removed
	}
	return presence, nil
}

// reconcileRenderNodeDevices removes each verified canonical render-node
// mount when a prepared alias is removed and no character-device alias for
// the canonical device remains in the hook-prepared root.
func reconcileRenderNodeDevices(spec *specs.Spec, root, privateRoot, procPath string, renderNodePaths []string, preparedRenderNodes map[string]bool) error {
	for _, canonicalPath := range renderNodePaths {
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
	return unix.Openat2(rootFD, strings.TrimPrefix(path, "/"), &unix.OpenHow{
		Flags:   flags,
		Resolve: unix.RESOLVE_IN_ROOT,
	})
}

// preparedDeviceRemovedBeneath returns true if path no longer has a mounted
// character device or configured directory backing beneath root. It uses
// O_PATH so render aliases need no replacement device permissions. Resolution
// errors fail closed.
func preparedDeviceRemovedBeneath(spec *specs.Spec, root, procPath, path string) (bool, error) {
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
	mounted, err := preparedFDMountPointExists(procPath, fd, nil)
	if err != nil {
		return false, err
	}
	if mounted {
		return false, nil
	}
	directoryBound, err := validateDirectoryBoundDevice(spec, path, root, procPath, fd, st, nil)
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
	// Resolve symlinks at path within root, so that a symlink in the rootfs
	// never places the mount point outside the rootfs.
	dst, err := ResolveSymlinks(root, path)
	if err != nil {
		return fmt.Errorf("resolving symlinks to %q: %v", path, err)
	}
	log.Infof("Mounting device %q as bind mount at %q", path, dst)
	if err := specutils.SafeSetupAndMount(path, dst, "bind", unix.MS_BIND, procPath); err != nil {
		return fmt.Errorf("mounting %q: %v", path, err)
	}
	if err := clearDeviceMountNodev(dst, procPath); err != nil {
		return fmt.Errorf("clearing nodev on %q: %w", dst, err)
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
	resolvedRoot, err := filepath.EvalSymlinks(root)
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
		dst, fi, err := resolveSymlinks(root, m.Destination)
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
