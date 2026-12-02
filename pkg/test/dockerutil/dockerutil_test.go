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
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// TestRuntimeConfig checks that RuntimeConfig parses the arguments that the
// Docker configuration gives the current runtime with runsc's flags, and
// fails for arguments that runsc rejects.
func TestRuntimeConfig(t *testing.T) {
	dir := t.TempDir()
	runtimes := map[string]any{
		"display_runtime": map[string]any{
			"path":        "/usr/local/bin/runsc",
			"runtimeArgs": []string{"--nvproxy=true", "--nvproxy-allowed-driver-capabilities=all,display"},
		},
		"no_args": map[string]any{
			"path": "/usr/bin/runc",
		},
		"unknown_flag": map[string]any{
			"path":        "/usr/local/bin/runsc",
			"runtimeArgs": []string{"--no-such-flag"},
		},
		"display_without_graphics": map[string]any{
			"path":        "/usr/local/bin/runsc",
			"runtimeArgs": []string{"--nvproxy-allowed-driver-capabilities=compute,display"},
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
		// wantCaps is the parsed --nvproxy-allowed-driver-capabilities, or ""
		// if RuntimeConfig must fail.
		wantCaps string
	}{
		{runtime: "display_runtime", wantCaps: "all,display"},
		{runtime: "no_args", wantCaps: "utility,compute"},
		{runtime: "unknown_flag"},
		{runtime: "display_without_graphics"},
		{runtime: "undeclared"},
	} {
		t.Run(tc.runtime, func(t *testing.T) {
			*runtime = tc.runtime
			conf, err := RuntimeConfig()
			if tc.wantCaps == "" {
				if err == nil {
					t.Fatalf("RuntimeConfig() = %+v, want an error", conf)
				}
				return
			}
			if err != nil {
				t.Fatalf("RuntimeConfig() failed: %v", err)
			}
			if conf.NVProxyAllowedDriverCapabilities != tc.wantCaps {
				t.Errorf("NVProxyAllowedDriverCapabilities = %q, want %q", conf.NVProxyAllowedDriverCapabilities, tc.wantCaps)
			}
		})
	}
}
