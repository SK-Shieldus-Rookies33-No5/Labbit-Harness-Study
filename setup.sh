#!/usr/bin/env bash
set -euo pipefail

repo_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$repo_dir"

uv sync

sqlmap_dir="$repo_dir/.local-tools/sqlmap"
if [[ ! -f "$sqlmap_dir/sqlmap.py" ]]; then
  mkdir -p "$repo_dir/.local-tools"
  git clone --depth 1 https://github.com/sqlmapproject/sqlmap.git "$sqlmap_dir"
fi
