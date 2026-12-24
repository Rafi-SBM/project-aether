#!/usr/bin/env bash
set -euo pipefail

archive=${1:?usage: verify-release.sh <aether-release.tar.gz>}
[[ -f "$archive" ]] || { echo "archive not found: $archive" >&2; exit 1; }

root=$(mktemp -d "${TMPDIR:-/tmp}/aether-verify.XXXXXX")
cleanup() { rm -rf "$root"; }
trap cleanup EXIT
tar -xzf "$archive" -C "$root"
bundle="$root/aether"
[[ -x "$bundle/bin/aether" ]] || { echo "missing aether binary" >&2; exit 1; }
[[ -x "$bundle/bin/aeth" ]] || { echo "missing aeth compatibility binary" >&2; exit 1; }
[[ -x "$bundle/bin/aeth-worker" ]] || { echo "missing worker binary" >&2; exit 1; }
[[ -s "$bundle/metadata/aether-sbom.json" ]] || { echo "missing SBOM" >&2; exit 1; }
[[ -s "$bundle/metadata/aether-provenance.json" ]] || { echo "missing provenance" >&2; exit 1; }

(
  cd "$root"
  if command -v shasum >/dev/null 2>&1; then
    shasum -a 256 -c aether/SHA256SUMS
  else
    sha256sum -c aether/SHA256SUMS
  fi
)
echo "verified $archive"
