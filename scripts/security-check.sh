#!/usr/bin/env bash
set -euo pipefail

failed=0
if command -v cargo-audit >/dev/null 2>&1; then
  if ! cargo audit; then
    echo "cargo-audit reported findings or failed" >&2
    failed=1
  fi
else
  echo "cargo-audit is not installed; install with: cargo install cargo-audit" >&2
  failed=1
fi

if command -v cargo-deny >/dev/null 2>&1; then
  if ! cargo deny check advisories licenses bans sources; then
    echo "cargo-deny reported findings or failed" >&2
    failed=1
  fi
else
  echo "cargo-deny is not installed; install with: cargo install cargo-deny" >&2
  failed=1
fi

if [[ "$failed" -ne 0 ]]; then
  exit 2
fi
