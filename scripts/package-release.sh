#!/usr/bin/env bash
set -euo pipefail

output=${1:-target/aether-release.tar.gz}
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
if [[ "$output" != /* ]]; then
  output="$root/$output"
fi
mkdir -p "$(dirname "$output")"

(cd "$root" && cargo build --release --locked)
"$root/scripts/generate-sbom.sh" "$root/target/aether-sbom.json"
"$root/scripts/build-provenance.sh" "$root/target/aether-provenance.json"

stage=$(mktemp -d "${TMPDIR:-/tmp}/aether-release.XXXXXX")
cleanup() { rm -rf "$stage"; }
trap cleanup EXIT

mkdir -p "$stage/aether/bin" "$stage/aether/schemas" "$stage/aether/docs" "$stage/aether/metadata"
cp "$root/target/release/aether" "$stage/aether/bin/"
cp "$root/target/release/aeth" "$stage/aether/bin/"
cp "$root/target/release/aeth-worker" "$stage/aether/bin/"
cp "$root/schemas/workflow.schema.json" "$stage/aether/schemas/"
cp "$root/README.md" "$stage/aether/"
cp "$root/docs/THREAT_MODEL.md" "$stage/aether/docs/"
cp "$root/docs/PLATFORM_BLOCKERS.md" "$stage/aether/docs/"
cp "$root/target/aether-sbom.json" "$stage/aether/metadata/"
cp "$root/target/aether-provenance.json" "$stage/aether/metadata/"

(
  cd "$stage"
  files=$(find aether -type f -print | sort)
  if command -v shasum >/dev/null 2>&1; then
    printf '%s\n' "$files" | while IFS= read -r file; do shasum -a 256 "$file"; done > aether/SHA256SUMS
  else
    printf '%s\n' "$files" | while IFS= read -r file; do sha256sum "$file"; done > aether/SHA256SUMS
  fi
  tar -czf "$output" aether
)

echo "wrote $output"
