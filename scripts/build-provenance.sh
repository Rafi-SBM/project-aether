#!/usr/bin/env bash
set -euo pipefail

output=${1:-target/aether-provenance.json}
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
if [[ "$output" != /* ]]; then output="$root/$output"; fi
mkdir -p "$(dirname "$output")"
package=$(cd "$root" && cargo metadata --no-deps --format-version 1 --locked)
version=$(printf '%s' "$package" | sed -n 's/.*"name":"aether","version":"\([^"]*\)".*/\1/p')
if [[ -z "$version" ]]; then
  echo "unable to determine package version from cargo metadata" >&2
  exit 1
fi
rustc_version=$(rustc --version)
target=$(rustc -vV | sed -n 's/^host: //p')
if [[ -z "$target" ]]; then
  echo "unable to determine Rust host target" >&2
  exit 1
fi
timestamp=$(date -u +%Y-%m-%dT%H:%M:%SZ)
printf '{"package":"aether","version":"%s","rustc":"%s","target":"%s","generated_at":"%s"}\n' \
  "$version" "$rustc_version" "$target" "$timestamp" > "$output"
echo "wrote $output"
