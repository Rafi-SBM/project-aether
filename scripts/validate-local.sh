#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

echo "== formatting =="
cargo fmt --all -- --check

echo "== clippy =="
cargo clippy --all-targets --all-features -- -D warnings

echo "== release tests =="
cargo test --release

echo "== security scanners =="
set +e
scripts/security-check.sh
security_rc=$?
set -e
if [[ "$security_rc" -ne 0 && "$security_rc" -ne 2 ]]; then
  echo "security check failed with unexpected exit code $security_rc" >&2
  exit "$security_rc"
fi
if [[ "$security_rc" -eq 2 ]]; then
  echo "security scanners unavailable; cargo-audit/cargo-deny remain required" >&2
fi

echo "== release package =="
scripts/package-release.sh
scripts/verify-release.sh target/aether-release.tar.gz

if [[ "$security_rc" -eq 2 ]]; then
  exit 2
fi
echo "local validation passed"
