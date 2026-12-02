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

package container

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"gvisor.dev/gvisor/runsc/boot/sentryapi"
	"gvisor.dev/gvisor/runsc/specutils"
)

func TestDestroySelfFilestore(t *testing.T) {
	for _, mount := range []string{"rootfs", "bind"} {
		for _, state := range []string{"present", "missing_file", "nonempty_directory"} {
			t.Run(mount+"/"+state, func(t *testing.T) {
				mountDir := t.TempDir()
				c := &Container{
					ID:         "container",
					Spec:       &specs.Spec{Root: &specs.Root{Path: mountDir}},
					Status:     Stopped,
					Saver:      StateFile{RootDir: t.TempDir(), ID: FullID{SandboxID: "sandbox", ContainerID: "container"}},
					allowWrite: true,
					GoferMountConfs: specutils.GoferMountConfFlags{
						{Lower: specutils.Lisafs, Upper: specutils.SelfOverlay},
					},
				}
				if mount == "bind" {
					c.Spec.Root.Path = t.TempDir()
					c.Spec.Mounts = []specs.Mount{{Type: "bind", Source: mountDir, Destination: "/mnt"}}
					c.GoferMountConfs[0].Upper = specutils.NoOverlay
					c.GoferMountConfs = append(c.GoferMountConfs, specutils.GoferMountConf{Lower: specutils.Lisafs, Upper: specutils.SelfOverlay})
				}
				filestore := sentryapi.SelfFilestorePath(mountDir, c.sandboxID())
				switch state {
				case "present":
					if err := os.WriteFile(filestore, nil, 0600); err != nil {
						t.Fatal(err)
					}
				case "nonempty_directory":
					// A nonempty directory makes removal fail even when run as root.
					if err := os.Mkdir(filestore, 0755); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(filepath.Join(filestore, "child"), nil, 0600); err != nil {
						t.Fatal(err)
					}
				}

				err := c.Destroy()
				if state == "nonempty_directory" {
					if err == nil || !strings.Contains(err.Error(), "failed to delete filestore file") {
						t.Fatalf("Destroy() = %v, want filestore removal error", err)
					}
				} else {
					if err != nil {
						t.Fatalf("Destroy() failed: %v", err)
					}
					if _, err := os.Stat(filestore); !os.IsNotExist(err) {
						t.Errorf("Stat(%q) = %v, want not exist", filestore, err)
					}
				}
			})
		}
	}
}

// TestDestroyRenderHookStorageRetry checks that a stop failure retains state
// and storage for a successful cleanup retry.
func TestDestroyRenderHookStorageRetry(t *testing.T) {
	for _, tc := range []struct {
		name              string
		withRenderStorage bool
	}{
		{name: "with_render_storage", withRenderStorage: true},
		{name: "without_render_storage"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rootDir := t.TempDir()
			poststopCount := filepath.Join(t.TempDir(), "poststop-count")
			poststopHook := filepath.Join(t.TempDir(), "poststop.sh")
			if err := os.WriteFile(poststopHook, []byte("#!/bin/sh\nprintf 'called\\n' >> \"$POSTSTOP_COUNT\"\n"), 0755); err != nil {
				t.Fatalf("WriteFile(poststop hook) failed: %v", err)
			}
			c := &Container{
				ID: "container",
				Spec: &specs.Spec{
					Root: &specs.Root{Path: t.TempDir()},
					Hooks: &specs.Hooks{Poststop: []specs.Hook{{
						Path: poststopHook,
						Args: []string{poststopHook},
						Env:  []string{"POSTSTOP_COUNT=" + poststopCount},
					}}},
				},
				Status:     Stopped,
				Saver:      StateFile{RootDir: rootDir, ID: FullID{SandboxID: "sandbox", ContainerID: "container"}},
				allowWrite: true,
			}
			identityHash := sha256.Sum256([]byte("sandbox\x00container"))
			storage := filepath.Join(rootDir, fmt.Sprintf("render-hook-view-root-%x", identityHash))
			if tc.withRenderStorage {
				if err := os.Mkdir(storage, 0700); err != nil {
					t.Fatalf("Mkdir(render hook storage) failed: %v", err)
				}
			}
			statePath := buildPath(rootDir, c.Saver.ID, stateFileExtension)
			if err := os.WriteFile(statePath, []byte("{}"), 0600); err != nil {
				t.Fatalf("WriteFile(container state) failed: %v", err)
			}
			c.GoferPid.Store(-1)
			if err := c.Destroy(); err == nil {
				t.Fatal("Destroy() succeeded with an invalid gofer PID, want stop error")
			}
			if _, err := os.Stat(statePath); err != nil {
				t.Errorf("container state after stop failure = %v, want preserved", err)
			}
			if tc.withRenderStorage {
				if _, err := os.Stat(storage); err != nil {
					t.Errorf("retained storage after stop failure = %v, want preserved", err)
				}
			}
			if _, err := os.Stat(poststopCount); !os.IsNotExist(err) {
				t.Errorf("poststop after failed destroy = %v, want no invocation", err)
			}
			c.GoferPid.Store(0)
			if err := c.Destroy(); err != nil {
				t.Fatalf("Destroy() retry failed: %v", err)
			}
			if tc.withRenderStorage {
				if _, err := os.Lstat(storage); !os.IsNotExist(err) {
					t.Errorf("retained storage after retry = %v, want ENOENT", err)
				}
			}
			if _, err := os.Lstat(statePath); !os.IsNotExist(err) {
				t.Errorf("container state after retry = %v, want ENOENT", err)
			}
			contents, err := os.ReadFile(poststopCount)
			if err != nil {
				t.Fatalf("ReadFile(poststop count) failed: %v", err)
			}
			if string(contents) != "called\n" {
				t.Errorf("poststop invocations = %q, want exactly one", contents)
			}
		})
	}
}

// TestDestroyPartialMetadataDeletionRetry checks that temporary-state cleanup
// failure leaves a loadable container for a successful poststop retry.
func TestDestroyPartialMetadataDeletionRetry(t *testing.T) {
	rootDir := t.TempDir()
	poststopCount := filepath.Join(t.TempDir(), "poststop-count")
	poststopHook := filepath.Join(t.TempDir(), "poststop.sh")
	if err := os.WriteFile(poststopHook, []byte("#!/bin/sh\nprintf 'called\\n' >> \"$POSTSTOP_COUNT\"\n"), 0755); err != nil {
		t.Fatalf("WriteFile(poststop hook) failed: %v", err)
	}
	c := &Container{
		ID: "container",
		Spec: &specs.Spec{
			Root: &specs.Root{Path: t.TempDir()},
			Hooks: &specs.Hooks{Poststop: []specs.Hook{{
				Path: poststopHook,
				Args: []string{poststopHook},
				Env:  []string{"POSTSTOP_COUNT=" + poststopCount},
			}}},
		},
		Status:     Stopped,
		Saver:      StateFile{RootDir: rootDir, ID: FullID{SandboxID: "sandbox", ContainerID: "container"}},
		allowWrite: true,
	}
	statePath := buildPath(rootDir, c.Saver.ID, stateFileExtension)
	if err := os.WriteFile(statePath, []byte("{}"), 0600); err != nil {
		t.Fatalf("WriteFile(container state) failed: %v", err)
	}
	temporaryStatePath := c.Saver.tmpStatePath()
	if err := os.MkdirAll(temporaryStatePath, 0700); err != nil {
		t.Fatalf("MkdirAll(temporary state) failed: %v", err)
	}
	if err := os.WriteFile(filepath.Join(temporaryStatePath, "child"), nil, 0600); err != nil {
		t.Fatalf("WriteFile(temporary state child) failed: %v", err)
	}
	if err := c.Destroy(); err == nil {
		t.Fatal("Destroy() succeeded with a nonempty temporary-state path, want error")
	}
	if _, err := os.Stat(statePath); err != nil {
		t.Errorf("container state after partial deletion failure = %v, want preserved for retry", err)
	}
	if _, err := os.Stat(poststopCount); !os.IsNotExist(err) {
		t.Errorf("poststop after partial deletion failure = %v, want no invocation", err)
	}
	if err := os.RemoveAll(temporaryStatePath); err != nil {
		t.Fatalf("RemoveAll(temporary state) failed: %v", err)
	}
	if err := c.Destroy(); err != nil {
		t.Fatalf("Destroy() retry failed: %v", err)
	}
	if _, err := os.Lstat(statePath); !os.IsNotExist(err) {
		t.Errorf("container state after retry = %v, want ENOENT", err)
	}
	contents, err := os.ReadFile(poststopCount)
	if err != nil {
		t.Fatalf("ReadFile(poststop count) failed: %v", err)
	}
	if string(contents) != "called\n" {
		t.Errorf("poststop invocations = %q, want exactly one", contents)
	}
}

// TestDestroyRenderHookStorage checks that container destruction removes the
// retained root-view storage from the runtime state directory.
func TestDestroyRenderHookStorage(t *testing.T) {
	rootDir := t.TempDir()
	c := &Container{
		ID:         "container",
		Spec:       &specs.Spec{Root: &specs.Root{Path: t.TempDir()}},
		Status:     Stopped,
		Saver:      StateFile{RootDir: rootDir, ID: FullID{SandboxID: "sandbox", ContainerID: "container"}},
		allowWrite: true,
	}
	identityHash := sha256.Sum256([]byte("sandbox\x00container"))
	storage := filepath.Join(rootDir, fmt.Sprintf("render-hook-view-root-%x", identityHash))
	if err := os.Mkdir(storage, 0700); err != nil {
		t.Fatalf("Mkdir(render hook storage) failed: %v", err)
	}
	if err := os.Mkdir(filepath.Join(storage, "upper"), 0700); err != nil {
		t.Fatalf("Mkdir(render hook upper) failed: %v", err)
	}
	if err := os.WriteFile(filepath.Join(storage, "upper", "upper-data"), []byte("owned"), 0600); err != nil {
		t.Fatalf("WriteFile(owned storage) failed: %v", err)
	}
	if err := os.WriteFile(filepath.Join(storage, "render-hook.lock"), nil, 0600); err != nil {
		t.Fatalf("WriteFile(render hook lock) failed: %v", err)
	}
	if err := c.Destroy(); err != nil {
		t.Fatalf("Destroy() failed: %v", err)
	}
	if _, err := os.Lstat(storage); !os.IsNotExist(err) {
		t.Errorf("retained storage err = %v, want ENOENT", err)
	}
}
