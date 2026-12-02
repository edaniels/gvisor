#!/bin/bash

# Copyright 2026 The gVisor Authors.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

set -euo pipefail

hook="${TEST_SRCDIR}/_main/.buildkite/hooks/pre-command"
check_paths="${TEST_SRCDIR}/_main/tools/builkite-check-paths.sh"
eval "$(sed -n '/^  gpu_paths=(/,/^  )/p' "$hook")"
if [[ "${#gpu_paths[@]}" -eq 0 ]]; then
  echo "gpu_paths is empty" >&2
  exit 1
fi

display_paths=(
  pkg/abi/linux/dev.go
  pkg/devutil
  pkg/lisafs/handlers.go
  pkg/sentry/fsimpl/dev
  pkg/sentry/fsimpl/gofer
  pkg/sentry/fsimpl/tmpfs
  pkg/sentry/vfs
  pkg/sentry/kernel/kernel.go
  pkg/sentry/kernel/task_context.go
  runsc/boot/BUILD
  runsc/boot/controller.go
  runsc/boot/filter/config/config_precompiled.go
  runsc/boot/loader.go
  runsc/boot/nvproxy.go
  runsc/boot/nvproxy_render_identity_test.go
  runsc/boot/nvproxy_test.go
  runsc/boot/restore.go
  runsc/boot/sentryapi/controller.go
  runsc/boot/tpuproxy.go
  runsc/boot/vfs.go
  runsc/cmd/gofer.go
  runsc/cmd/sandboxsetup/BUILD
  runsc/cmd/sandboxsetup/fs.go
  runsc/cmd/sandboxsetup/gofer_mount.go
  runsc/cmd/sandboxsetup/gofer_mount_test.go
  runsc/cmd/sentry/sentrycmd/boot.go
  runsc/config/config.go
  runsc/container/BUILD
  runsc/container/container.go
  runsc/container/devices.go
  runsc/container/devices_test.go
  runsc/container/state_file.go
  runsc/gofer/fs/BUILD
  runsc/gofer/fs/lisafs.go
  runsc/sandbox/sandbox.go
  runsc/specutils/specutils.go
  runsc/specutils/specutils_test.go
  tools/gpu/drivers/install_driver.go
)

repo="$(mktemp -d)"
trap 'rm -rf "$repo"' EXIT
git -C "$repo" init -q
git -C "$repo" config user.email gpu-paths-test@example.com
git -C "$repo" config user.name gpu-paths-test
for path in "${gpu_paths[@]}" "${display_paths[@]}" README.md; do
  if [[ "$path" == tools/gpu || "$path" == pkg/lisafs ]]; then
    mkdir -p "$repo/$path"
    if [[ "$path" == pkg/lisafs ]]; then
      echo base > "$repo/$path/handlers.go"
    fi
    continue
  fi
  mkdir -p "$(dirname "$repo/$path")"
  echo base > "$repo/$path"
done
git -C "$repo" add .
git -C "$repo" commit -qm base
base="$(git -C "$repo" rev-parse HEAD)"

for path in "${display_paths[@]}"; do
  git -C "$repo" reset --hard -q "$base"
  echo display >> "$repo/$path"
  git -C "$repo" add "$path"
  git -C "$repo" commit -qm "display $path"
  set +e
  output="$(cd "$repo" && BUILDKITE_BRANCH=master "$check_paths" "${gpu_paths[@]}" 2>&1)"
  status=$?
  set -e
  if [[ "$status" -eq 0 ]]; then
    echo "a change confined to $path would set SKIP_GPU_TESTS=1" >&2
    echo "$output" >&2
    exit 1
  fi
done

# An unrelated change still selects the skip, which validates the negative case.
git -C "$repo" reset --hard -q "$base"
echo unrelated >> "$repo/README.md"
git -C "$repo" add README.md
git -C "$repo" commit -qm unrelated
if ! (cd "$repo" && BUILDKITE_BRANCH=master "$check_paths" "${gpu_paths[@]}"); then
  echo "an unrelated change would run GPU tests" >&2
  exit 1
fi

echo "all ${#display_paths[@]} display paths prevent SKIP_GPU_TESTS=1"
