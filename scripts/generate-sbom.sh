#!/usr/bin/env bash
set -euo pipefail

output=${1:-target/aether-sbom.json}
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
if [[ "$output" != /* ]]; then output="$root/$output"; fi
mkdir -p "$(dirname "$output")"
(cd "$root" && cargo metadata --format-version 1 --locked) > "$output"
echo "wrote $output"
