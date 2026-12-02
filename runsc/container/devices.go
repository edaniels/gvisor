// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package container

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/nvgpu"
	"gvisor.dev/gvisor/pkg/sentry/devices/nvproxy/nvconf"
	"gvisor.dev/gvisor/pkg/sentry/platform/platformdesc"
	"gvisor.dev/gvisor/runsc/cgroup"
	"gvisor.dev/gvisor/runsc/cmd/sandboxsetup"
	"gvisor.dev/gvisor/runsc/config"
	"gvisor.dev/gvisor/runsc/specutils"
)

// sandboxDeviceRules returns the device cgroup rules for the host devices that
// runsc, the sentry and the gofer open on behalf of a container with the given
// spec.
func sandboxDeviceRules(conf *config.Config, spec *specs.Spec) ([]cgroup.DeviceRule, error) {
	return sandboxDeviceRulesWithRenderNodeCheck(conf, spec, sandboxsetup.IsHostNvidiaRenderNode)
}

func sandboxDeviceRulesWithRenderNodeCheck(conf *config.Config, spec *specs.Spec, isNvidiaRenderNode func(major, minor int64) bool) ([]cgroup.DeviceRule, error) {
	if err := specutils.ValidateSpecDeviceTypes(spec); err != nil {
		return nil, err
	}
	rules := []cgroup.DeviceRule{
		// runsc runs in the sandbox cgroup while it spawns the sandbox processes
		// when it cannot clone them directly into the cgroup, and opens
		// /dev/null and pseudo-terminals for them.
		{Type: "c", Major: 1, Minor: 3, Access: "rw"},
		{Type: "c", Major: 5, Minor: 2, Access: "rw"},
		{Type: "c", Major: 136, Minor: cgroup.DeviceAny, Access: "rw"},
		// The gofer creates overlayfs whiteouts in overlay upper layers.
		{Type: "c", Major: 0, Minor: 0, Access: "m"},
	}
	renderNodes, err := nvproxyRenderNodesEnabled(conf, spec, isNvidiaRenderNode)
	if err != nil {
		return nil, err
	}
	filter, err := newSpecDeviceFilter(conf, spec, renderNodes)
	if err != nil {
		return nil, err
	}
	// A device that does not exist is left to whatever opens it later, which
	// reports the error.
	add := func(path, access string) error {
		r, err := deviceRuleForPath(path, access)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		rules = append(rules, r)
		return nil
	}
	// The sentry holds /dev/cpu_dma_latency open to cap host CPU idle states.
	if err := add("/dev/cpu_dma_latency", "w"); err != nil {
		return nil, err
	}
	// runsc opens the platform's device and donates it to the sentry.
	p, err := platformdesc.Lookup(conf.Platform)
	if err != nil {
		return nil, err
	}
	if p.Device != "" {
		path := conf.PlatformDeviceFor(conf.Platform)
		if path == "" {
			path = p.Device
		}
		if err := add(path, "rw"); err != nil {
			return nil, err
		}
	}
	// With display, the gofer opens the host render node that has the number
	// of a DRM device in the spec, whatever the device's path in the container.
	if spec.Linux != nil {
		for _, dev := range spec.Linux.Devices {
			if dev.Type == "p" {
				continue
			}
			renderNode := renderNodes && specutils.IsDRMRenderNodeDevice(dev) && isNvidiaRenderNode(dev.Major, dev.Minor)
			if renderNode {
				rules = append(rules, cgroup.DeviceRule{Type: "c", Major: dev.Major, Minor: dev.Minor, Access: "rw"})
				if !filter.hooks && !filter.passthrough {
					continue
				}
			}
			if !filter.needsHostAccess(&dev) {
				continue
			}
			// With verified render backing, a prepared proxy device can come
			// from another host path and its spec number selects the cgroup rule.
			pathSelectedProxy := filter.pathSelectedProxy(&dev)
			if !renderNodes || !pathSelectedProxy {
				if err := add(dev.Path, "rw"); err != nil {
					// A spec entry whose host path is not a device has no host
					// device to allow.
					if errors.Is(err, errNotDevice) {
						continue
					}
					return nil, err
				}
				continue
			}
			if dev.Major < 0 || dev.Minor < 0 {
				return nil, fmt.Errorf("proxy device %q has negative device number %d:%d", dev.Path, dev.Major, dev.Minor)
			}
			deviceType := dev.Type
			if deviceType == "u" {
				deviceType = "c"
			}
			rules = append(rules, cgroup.DeviceRule{Type: deviceType, Major: dev.Major, Minor: dev.Minor, Access: "rw"})
		}
	}
	if specutils.GPUFunctionalityRequestedViaHook(spec, conf) {
		// nvidia-container-cli, which may run in the sandbox cgroup, creates
		// the device files for the GPUs visible to the container inside its
		// rootfs, where the image can spoof them. Allow the NVIDIA drivers'
		// devices by major number instead.
		majors, err := nvidiaCharMajors()
		if err != nil {
			return nil, err
		}
		for _, major := range majors {
			rules = append(rules, cgroup.DeviceRule{Type: "c", Major: major, Minor: cgroup.DeviceAny, Access: "rwm"})
		}
	}
	return rules, nil
}

// specDeviceFilter selects the spec devices that a sandbox process may open
// on the host.
type specDeviceFilter struct {
	// hooks is true if the spec has CreateContainer hooks. The gofer runs
	// them as host programs, which may open any device that the spec lists.
	hooks bool

	// passthrough is true if the character device policy allows device files
	// on gofer mounts to be opened on the host. Otherwise, the sentry
	// implements a character device or fails to open it. The sentry
	// implements no block devices under any policy.
	passthrough bool

	// nvproxy, tpuproxy and rdmaproxy are true if the device proxy is
	// enabled.
	nvproxy, tpuproxy, rdmaproxy bool

	// fabricIMEXManagement is true if capability backing devices are requested.
	fabricIMEXManagement bool

	// privateRenderRoot is true if a verified render node selects a private root.
	privateRenderRoot bool
}

func newSpecDeviceFilter(conf *config.Config, spec *specs.Spec, privateRenderRoot bool) (specDeviceFilter, error) {
	filter := specDeviceFilter{
		hooks:             spec.Hooks != nil && len(spec.Hooks.CreateContainer) > 0,
		passthrough:       conf.CharacterDevicePolicy.AllowsPassthrough(),
		nvproxy:           specutils.NVProxyEnabled(spec, conf),
		tpuproxy:          specutils.TPUProxyEnabled(spec, conf),
		rdmaproxy:         specutils.RDMAEnabled(spec, conf),
		privateRenderRoot: privateRenderRoot,
	}
	if privateRenderRoot && filter.nvproxy && spec.Process != nil {
		caps, err := specutils.NVProxyDriverCapsFromEnv(spec, conf)
		if err != nil {
			return filter, err
		}
		filter.fabricIMEXManagement = caps&nvconf.CapFabricIMEXManagement != 0
	}
	return filter, nil
}

// pathSelectedProxy returns true for character devices used by an enabled proxy.
func (f *specDeviceFilter) pathSelectedProxy(dev *specs.LinuxDevice) bool {
	if dev.Type != "c" && dev.Type != "u" {
		return false
	}
	if specutils.IsDRMCharDevice(*dev) {
		return false
	}
	if f.privateRenderRoot {
		return sandboxsetup.ShouldExposeDeviceWithRenderRoot(dev.Path, f.nvproxy, f.tpuproxy, f.rdmaproxy, f.fabricIMEXManagement)
	}
	return sandboxsetup.ShouldExposeDevice(dev.Path, f.nvproxy, f.tpuproxy, f.rdmaproxy)
}

// needsHostAccess returns true if a sandbox process may open the host device
// of the spec entry dev.
func (f *specDeviceFilter) needsHostAccess(dev *specs.LinuxDevice) bool {
	if f.hooks {
		return true
	}
	if (dev.Type == "c" || dev.Type == "u") && f.passthrough {
		return true
	}
	// Device proxies use the devices that the gofer mounts for the dev gofer.
	return f.pathSelectedProxy(dev)
}

// errNotDevice is wrapped by errors for paths that are not devices.
var errNotDevice = errors.New("not a device")

// nvproxyRenderNodesEnabled returns true if nvproxy proxies the render nodes
// in spec, which it does with the display driver capability.
func nvproxyRenderNodesEnabled(conf *config.Config, spec *specs.Spec, isNvidiaRenderNode func(major, minor int64) bool) (bool, error) {
	if spec.Linux == nil || spec.Process == nil || !specutils.NVProxyEnabled(spec, conf) {
		return false, nil
	}
	if !slices.ContainsFunc(spec.Linux.Devices, func(dev specs.LinuxDevice) bool {
		return specutils.IsDRMRenderNodeDevice(dev) && isNvidiaRenderNode(dev.Major, dev.Minor)
	}) {
		return false, nil
	}
	caps, err := specutils.NVProxyDriverCapsFromEnv(spec, conf)
	if err != nil {
		return false, err
	}
	return caps&nvconf.CapDisplay != 0, nil
}

// nvproxyRenderNodesRequested returns true if nvproxy proxies a verified
// NVIDIA render node in spec. It returns false if the requested driver
// capabilities do not parse, which nvproxy registration in the sentry reports.
func nvproxyRenderNodesRequested(conf *config.Config, spec *specs.Spec, isNvidiaRenderNode func(major, minor int64) bool) bool {
	if spec.Linux == nil {
		return false
	}
	enabled, err := nvproxyRenderNodesEnabled(conf, spec, isNvidiaRenderNode)
	return err == nil && enabled && slices.ContainsFunc(spec.Linux.Devices, func(dev specs.LinuxDevice) bool {
		return specutils.IsDRMRenderNodeDevice(dev) && isNvidiaRenderNode(dev.Major, dev.Minor)
	})
}

// deviceRuleForPath returns an error that wraps errNotDevice for a path that
// is not a device.
func deviceRuleForPath(path, access string) (cgroup.DeviceRule, error) {
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil {
		return cgroup.DeviceRule{}, fmt.Errorf("stat(%q): %w", path, err)
	}
	r := cgroup.DeviceRule{
		Major:  int64(unix.Major(st.Rdev)),
		Minor:  int64(unix.Minor(st.Rdev)),
		Access: access,
	}
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFCHR:
		r.Type = "c"
	case unix.S_IFBLK:
		r.Type = "b"
	default:
		return r, fmt.Errorf("%q: %w", path, errNotDevice)
	}
	return r, nil
}

// nvidiaCharMajors returns the character device major numbers of the NVIDIA
// drivers whose devices nvproxy exposes.
func nvidiaCharMajors() ([]int64, error) {
	f, err := os.Open("/proc/devices")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	// The frontend driver's major number is fixed; the other drivers' are
	// allocated dynamically.
	majors, err := parseDeviceMajors(f, []string{"nvidia-uvm", "nvidia-caps", "nvidia-caps-imex-channels"})
	if err != nil {
		return nil, err
	}
	return append([]int64{nvgpu.NV_MAJOR_DEVICE_NUMBER}, majors...), nil
}

// parseDeviceMajors returns the major numbers of the named devices listed in
// /proc/devices.
func parseDeviceMajors(r io.Reader, names []string) ([]int64, error) {
	var majors []int64
	s := bufio.NewScanner(r)
	for s.Scan() {
		fields := strings.Fields(s.Text())
		if len(fields) != 2 || !slices.Contains(names, fields[1]) {
			continue
		}
		major, err := strconv.ParseInt(fields[0], 10, 64)
		if err != nil {
			return nil, fmt.Errorf("parsing /proc/devices line %q: %w", s.Text(), err)
		}
		majors = append(majors, major)
	}
	return majors, s.Err()
}

// preparedDeviceRules validates a render-backed report and returns exact rules
// for surviving prepared replacements. A report without render backing must
// contain no devices and produces no rules.
func preparedDeviceRules(conf *config.Config, spec *specs.Spec, renderBacked bool, devices []sandboxsetup.PreparedDevice) ([]cgroup.DeviceRule, error) {
	return preparedDeviceRulesWithRenderNodeCheck(conf, spec, renderBacked, devices, sandboxsetup.IsHostNvidiaRenderNode)
}

func preparedDeviceRulesWithRenderNodeCheck(conf *config.Config, spec *specs.Spec, renderBacked bool, devices []sandboxsetup.PreparedDevice, isNvidiaRenderNode func(major, minor int64) bool) ([]cgroup.DeviceRule, error) {
	if err := specutils.ValidateSpecDeviceTypes(spec); err != nil {
		return nil, err
	}
	if !renderBacked {
		if len(devices) != 0 {
			return nil, fmt.Errorf("gofer reported prepared devices without render backing")
		}
		return nil, nil
	}
	rules := make([]cgroup.DeviceRule, 0, len(devices))
	if spec.Linux == nil {
		if len(devices) != 0 {
			return nil, fmt.Errorf("gofer reported prepared devices without spec devices")
		}
		return rules, nil
	}
	filter, err := newSpecDeviceFilter(conf, spec, true)
	if err != nil {
		return nil, err
	}
	renderNodesEnabled, err := nvproxyRenderNodesEnabled(conf, spec, isNvidiaRenderNode)
	if err != nil {
		return nil, err
	}
	expected := make(map[string]specs.LinuxDevice)
	for _, dev := range spec.Linux.Devices {
		if dev.Type == "p" {
			continue
		}
		selectedRenderNode := renderNodesEnabled && specutils.IsDRMRenderNodeDevice(dev) && isNvidiaRenderNode(dev.Major, dev.Minor)
		if selectedRenderNode || filter.pathSelectedProxy(&dev) {
			expected[dev.Path] = dev
		}
	}
	seen := make(map[string]sandboxsetup.PreparedDevice, len(devices))
	renderReplacementByOriginal := make(map[[2]int64]sandboxsetup.PreparedDevice)
	for _, prepared := range devices {
		dev, ok := expected[prepared.Path]
		if !ok {
			return nil, fmt.Errorf("gofer reported unsolicited prepared device %q", prepared.Path)
		}
		if previous, ok := seen[prepared.Path]; ok && previous != prepared {
			return nil, fmt.Errorf("gofer reported conflicting prepared devices for %q", prepared.Path)
		}
		seen[prepared.Path] = prepared
		if prepared.Major != dev.Major {
			return nil, fmt.Errorf("gofer reported prepared device %q with major %d, want %d", prepared.Path, prepared.Major, dev.Major)
		}
		if prepared.Major < 0 {
			return nil, fmt.Errorf("gofer reported prepared device %q with invalid major %d", prepared.Path, prepared.Major)
		}
		if prepared.Minor < 0 {
			return nil, fmt.Errorf("gofer reported prepared device %q with invalid minor %d", prepared.Path, prepared.Minor)
		}
		if specutils.IsDRMRenderNodeDevice(dev) {
			if !isNvidiaRenderNode(prepared.Major, prepared.Minor) {
				return nil, fmt.Errorf("gofer reported unverified NVIDIA render device %q with device %d:%d", prepared.Path, prepared.Major, prepared.Minor)
			}
			if prepared.Minor != dev.Minor {
				originalNumber := [2]int64{dev.Major, dev.Minor}
				if previous, ok := renderReplacementByOriginal[originalNumber]; ok && (previous.Major != prepared.Major || previous.Minor != prepared.Minor) {
					return nil, fmt.Errorf("gofer reported conflicting render replacements for %d:%d: %d:%d and %d:%d", dev.Major, dev.Minor, previous.Major, previous.Minor, prepared.Major, prepared.Minor)
				}
				renderReplacementByOriginal[originalNumber] = prepared
			}
		}
		rule := cgroup.DeviceRule{Type: "c", Major: prepared.Major, Minor: prepared.Minor, Access: "rw"}
		if !slices.Contains(rules, rule) {
			rules = append(rules, rule)
		}
	}
	return rules, nil
}

// validateRemovedRenderPaths checks that each removal names an eligible
// original render alias and is unique and disjoint from prepared devices.
func validateRemovedRenderPaths(conf *config.Config, spec *specs.Spec, renderBacked bool, devices []sandboxsetup.PreparedDevice, removedRenderPaths []string, isNvidiaRenderNode func(major, minor int64) bool) error {
	if !renderBacked {
		if len(removedRenderPaths) != 0 {
			return fmt.Errorf("gofer reported removed render paths without render backing")
		}
		return nil
	}
	if len(removedRenderPaths) == 0 {
		return nil
	}
	if spec.Linux == nil {
		return fmt.Errorf("gofer reported removed render paths without spec devices")
	}
	renderNodesEnabled, err := nvproxyRenderNodesEnabled(conf, spec, isNvidiaRenderNode)
	if err != nil {
		return err
	}
	preparedByPath := make(map[string]bool, len(devices))
	for _, prepared := range devices {
		preparedByPath[prepared.Path] = true
	}
	seen := make(map[string]bool, len(removedRenderPaths))
	for _, path := range removedRenderPaths {
		if seen[path] {
			return fmt.Errorf("gofer reported duplicate removed render path %q", path)
		}
		seen[path] = true
		if preparedByPath[path] {
			return fmt.Errorf("gofer reported render path %q as both prepared and removed", path)
		}
		found := false
		for _, dev := range spec.Linux.Devices {
			if dev.Path != path {
				continue
			}
			if (dev.Type != "c" && dev.Type != "u") || !specutils.IsDRMRenderNodeDevice(dev) || !renderNodesEnabled || !isNvidiaRenderNode(dev.Major, dev.Minor) {
				return fmt.Errorf("gofer reported unsolicited removed render path %q", path)
			}
			found = true
		}
		if !found {
			return fmt.Errorf("gofer reported unsolicited removed render path %q", path)
		}
	}
	return nil
}

// synchronizePreparedDevices validates the final prepared-device report,
// installs its exact rules and applies verified render replacements before
// handing the connection to the Sentry.
func synchronizePreparedDevices(conf *config.Config, cg cgroup.Cgroup, spec *specs.Spec, chrootSync io.ReadWriter) error {
	return synchronizePreparedDevicesWithRenderNodeCheck(conf, cg, spec, chrootSync, sandboxsetup.IsHostNvidiaRenderNode)
}

func synchronizePreparedDevicesWithRenderNodeCheck(conf *config.Config, cg cgroup.Cgroup, spec *specs.Spec, chrootSync io.ReadWriter, isNvidiaRenderNode func(major, minor int64) bool) error {
	var report sandboxsetup.PreparedDeviceReport
	if err := json.NewDecoder(chrootSync).Decode(&report); err != nil {
		return fmt.Errorf("reading prepared devices: %w", err)
	}
	rules, err := preparedDeviceRulesWithRenderNodeCheck(conf, spec, report.RenderBacked, report.Devices, isNvidiaRenderNode)
	if err != nil {
		return err
	}
	if err := validateRemovedRenderPaths(conf, spec, report.RenderBacked, report.Devices, report.RemovedRenderPaths, isNvidiaRenderNode); err != nil {
		return err
	}
	if !report.RenderBacked {
		return nil
	}
	if err := allowDeviceRules(conf, cg, rules); err != nil {
		return err
	}
	applyPreparedRenderChanges(spec, report)
	return nil
}

// applyPreparedRenderChanges updates verified replacements and removes revoked
// render paths after validation and cgroup installation succeed.
func applyPreparedRenderChanges(spec *specs.Spec, report sandboxsetup.PreparedDeviceReport) {
	if spec.Linux == nil {
		return
	}
	preparedByPath := make(map[string]sandboxsetup.PreparedDevice, len(report.Devices))
	for _, prepared := range report.Devices {
		preparedByPath[prepared.Path] = prepared
	}
	for i, dev := range spec.Linux.Devices {
		prepared, ok := preparedByPath[dev.Path]
		if ok && specutils.IsDRMRenderNodeDevice(dev) && prepared.Minor != dev.Minor {
			spec.Linux.Devices[i].Minor = prepared.Minor
		}
	}
	if len(report.RemovedRenderPaths) == 0 {
		return
	}
	removed := make(map[string]bool, len(report.RemovedRenderPaths))
	for _, path := range report.RemovedRenderPaths {
		removed[path] = true
	}
	devices := spec.Linux.Devices[:0]
	for _, dev := range spec.Linux.Devices {
		if !removed[dev.Path] {
			devices = append(devices, dev)
		}
	}
	spec.Linux.Devices = devices
}

// renderDeviceMinors returns the original render device numbers by spec path.
func renderDeviceMinors(spec *specs.Spec) map[string]int64 {
	if spec.Linux == nil {
		return nil
	}
	var minors map[string]int64
	for _, dev := range spec.Linux.Devices {
		if specutils.IsDRMRenderNodeDevice(dev) {
			if minors == nil {
				minors = make(map[string]int64)
			}
			minors[dev.Path] = dev.Minor
		}
	}
	return minors
}

// specFileAfterGofer returns originalFile unless a render replacement or
// removal changed the spec, in which case it returns a sealed final copy.
func specFileAfterGofer(spec *specs.Spec, originalMinors map[string]int64, originalFile *os.File) (*os.File, error) {
	if originalMinors == nil {
		return originalFile, nil
	}
	remainingOriginalPaths := 0
	if spec.Linux != nil {
		for _, dev := range spec.Linux.Devices {
			originalMinor, ok := originalMinors[dev.Path]
			if !ok {
				continue
			}
			if originalMinor != dev.Minor {
				return specutils.CopySpec(spec)
			}
			remainingOriginalPaths++
		}
	}
	if remainingOriginalPaths != len(originalMinors) {
		return specutils.CopySpec(spec)
	}
	return originalFile, nil
}

// allowDeviceRules adds rules through the existing additive cgroup interface.
func allowDeviceRules(conf *config.Config, cg cgroup.Cgroup, rules []cgroup.DeviceRule) error {
	if cg == nil {
		return nil
	}
	if err := cg.AllowDevices(rules); err != nil {
		return handleCgroupInstallErr(conf, "device cgroup", err)
	}
	return nil
}

// allowDevices extends the sandbox cgroup cg with the host devices that the
// sandbox opens on behalf of a container with the given spec.
func allowDevices(conf *config.Config, cg cgroup.Cgroup, spec *specs.Spec) error {
	if cg == nil {
		return nil
	}
	rules, err := sandboxDeviceRules(conf, spec)
	if err != nil {
		return err
	}
	return allowDeviceRules(conf, cg, rules)
}
