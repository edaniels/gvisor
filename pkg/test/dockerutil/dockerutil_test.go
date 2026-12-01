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

package dockerutil

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

const (
	runscVersion = "runsc version release-20261130.0\nspec: 1.1.0-rc.1\n"
	runcVersion  = "runc version 1.1.12\ncommit: v1.1.12-0-g51d5e94\nspec: 1.0.2-dev\n"
)

// writeScript writes an executable shell script with the given body to dir and
// returns its path.
func writeScript(t *testing.T, dir, name, body string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body), 0755); err != nil {
		t.Fatalf("failed to write %s: %v", path, err)
	}
	return path
}

// TestIsGVisorRuntimeWithoutProbe checks that a runtime named runsc, or whose
// binary reports a runsc version, is gVisor without a probe container.
func TestIsGVisorRuntimeWithoutProbe(t *testing.T) {
	dir := t.TempDir()
	runtimes := map[string]any{
		"buildkite_runtime": map[string]any{
			"path": writeScript(t, dir, "runsc", "printf '"+runscVersion+"'\n"),
		},
		"wrapped": map[string]any{
			"path": writeScript(t, dir, "wrapper", "echo 'wrapper: starting runsc'\nprintf '"+runscVersion+"'\n"),
		},
	}
	daemonConfig, err := json.Marshal(map[string]any{"runtimes": runtimes})
	if err != nil {
		t.Fatalf("failed to marshal the Docker configuration: %v", err)
	}
	configPath := filepath.Join(dir, "daemon.json")
	if err := os.WriteFile(configPath, daemonConfig, 0644); err != nil {
		t.Fatalf("failed to write %s: %v", configPath, err)
	}
	oldRuntime, oldConfig := *runtime, *config
	t.Cleanup(func() {
		*runtime, *config = oldRuntime, oldConfig
	})
	*config = configPath

	for _, tc := range []struct {
		runtime string
		want    bool
	}{
		{runtime: "runc", want: false},
		{runtime: "runsc-d", want: true},
		{runtime: "buildkite_runtime", want: true},
		{runtime: "wrapped", want: true},
	} {
		t.Run(tc.runtime, func(t *testing.T) {
			*runtime = tc.runtime
			got, err := IsGVisorRuntime(t.Context())
			if err != nil {
				t.Fatalf("IsGVisorRuntime() failed: %v", err)
			}
			if got != tc.want {
				t.Errorf("IsGVisorRuntime() = %t, want %t", got, tc.want)
			}
		})
	}
}

// TestIsRunscBinary checks that only a binary that prints a runsc version line
// counts as runsc, and that a binary that never finishes is given up on once
// the context is done.
func TestIsRunscBinary(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct {
		name string
		// body is the script's body, or "" for a path with no file.
		body string
		// timeout bounds the call if it is not zero.
		timeout time.Duration
		want    bool
	}{
		{
			name: "runsc",
			body: "printf '" + runscVersion + "'\n",
			want: true,
		},
		{
			name: "runc",
			body: "printf '" + runcVersion + "'\n",
		},
		{
			name: "banner_then_runsc",
			body: "echo 'nvidia-container-runtime wrapper'\nprintf '" + runscVersion + "'\n",
			want: true,
		},
		{
			name: "runc_with_banner_naming_runsc",
			body: "echo 'wrapper: runsc not found'\nprintf '" + runcVersion + "'\n",
		},
		{
			name: "missing",
		},
		{
			name: "failing_runsc",
			body: "printf '" + runscVersion + "'\nexit 1\n",
		},
		{
			// The background child keeps the output open after the script is
			// killed.
			name:    "hanging",
			body:    "sleep 20 &\nsleep 20\n",
			timeout: time.Second,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(dir, tc.name)
			if tc.body != "" {
				path = writeScript(t, dir, tc.name, tc.body)
			}
			ctx := t.Context()
			if tc.timeout != 0 {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, tc.timeout)
				defer cancel()
			}
			start := time.Now()
			if got := isRunscBinary(ctx, path); got != tc.want {
				t.Errorf("isRunscBinary(%q) = %t, want %t", path, got, tc.want)
			}
			if elapsed := time.Since(start); tc.timeout != 0 && elapsed > tc.timeout+5*time.Second {
				t.Errorf("isRunscBinary(%q) took %v, want it bounded by the %v context", path, elapsed, tc.timeout)
			}
		})
	}
}

// TestStartsWithGVisorBootLine checks that only a kernel log whose first line
// is gVisor's boot line counts as gVisor's.
func TestStartsWithGVisorBootLine(t *testing.T) {
	for _, tc := range []struct {
		name      string
		kernelLog string
		want      bool
	}{
		{
			name:      "gvisor",
			kernelLog: "[    0.000000] Starting gVisor...\n[    0.123456] Waiting for children...\n",
			want:      true,
		},
		{
			name:      "gvisor_busybox",
			kernelLog: "[   0.000000] Starting gVisor...\n[   0.497542] Forking spaghetti code...\n",
			want:      true,
		},
		{
			name:      "host",
			kernelLog: "[    0.000000] Linux version 6.8.0-1015-aws\n[    1.234567] Run /init as init process\n",
		},
		{
			name:      "host_with_written_boot_text",
			kernelLog: "[    0.000000] Linux version 6.8.0-1015-aws\n[ 4321.000001] rv17257: Starting gVisor...\n",
		},
		{
			name:      "boot_line_after_first_line",
			kernelLog: "[    0.000000] Linux version 6.8.0-1015-aws\n[    0.000000] Starting gVisor...\n",
		},
		{
			name:      "host_wrapped_to_written_boot_text",
			kernelLog: "[ 4321.000001] Starting gVisor...\n",
		},
		{
			name: "empty",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := startsWithGVisorBootLine(tc.kernelLog); got != tc.want {
				t.Errorf("startsWithGVisorBootLine(%q) = %t, want %t", tc.kernelLog, got, tc.want)
			}
		})
	}
}
