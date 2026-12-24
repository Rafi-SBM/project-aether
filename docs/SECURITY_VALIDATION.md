# Security validation

Run `scripts/security-check.sh` from the repository root. It executes both
`cargo audit` and `cargo deny` when installed, reports each result, and exits
with status 2 when a tool is unavailable or reports a failure, so a missing or
failed scanner cannot be mistaken for a clean audit.

The current development environment does not provide either scanner
(`cargo-audit` and `cargo-deny` were both unavailable on 2026-07-29). The
reproducible script records this as an explicit validation blocker; formatting,
Clippy, release tests, integration tests, and release builds remain runnable
locally.
