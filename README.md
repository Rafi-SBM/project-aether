# Project Aether Foundation

This repository is a **compilable foundation design** for the local-first Aether terminal orchestration runtime.

It currently implements:

- Rust CLI structure (`aeth`)
- Typed capability registry
- TOML/JSON workflow loading and validation
- Policy decisions (`allow`, `ask`, `deny`)
- Risk-aware planning
- SQLite task journal with WAL
- Supervisor execution loop
- Hash-chained, fsync'd transaction journals with SQLite lifecycle state
- Verified filesystem copy, move, quarantine, restore, rollback, task undo, and redo
- Safe tar archive creation and extraction with traversal/link rejection and
  bounded entry/expanded-size limits
- Transactional directory creation
- Read-only directory scanning, file search, metadata, SHA-256 hashing,
  single/batch verification, and bounded directory comparison
- Transactional batch copy, move, delete/quarantine, restore, and directory
  creation operations
- Exact duplicate detection using SHA-256
- Explicit subprocess execution without a shell through an authenticated worker
- Process listing through Unix/macOS `ps` and Windows `tasklist`
- Bounded local DNS resolution through `network.resolve_dns`, subject to policy
  and strict offline denial
- Bounded TCP reachability checks through `network.check_connectivity`, with
  explicit policy grants and timeout limits
- JSON and JSONL output, task explain/audit/checkpoint inspection
- Read-only transaction journal integrity verification via `aeth verify-journal`
- `aeth model status` reports whether optional local inference is configured and
  confirms the deterministic schema-only planner remains available

Run `scripts/validate-local.sh` for the complete local formatting, clippy,
release-test, security, packaging, and archive-verification gate. It exits 2
when the optional cargo-audit/cargo-deny scanners are unavailable.
- `aeth capability show <id>` inspects a registered capability contract without
  executing it
- `aeth policy validate [FILE]` validates a policy read-only and reports bounded
  rule counts
- `aeth task list --limit N` and `aeth history --limit N` provide bounded task
  history inspection for large local stores; omitting the option preserves the
  original complete-history behavior
- Plans expose deterministic dependency-safe execution batches (up to eight
  ready steps) for scheduler inspection
- `aeth doctor --strict` is a fail-closed CI/deployment readiness gate
- `aeth replay <task-id> --dry-run` (and the task-scoped equivalent) explicitly
  exposes replay as a read-only operation
- Retry/backoff validation, cooperative cancellation, strict offline mode, and
  trusted executable roots
- Bounded JSONL/CSV/JSON/TOML/YAML/text and SQLite data capabilities, including
  transactional writers (including bounded UTF-8 text writes) and deterministic
  record operations
- Transactional bounded CSV combination with header-consistency validation
- Deterministic bounded JSON-array to CSV conversion with transactional undo
- Bounded `document.extract_text` for supported UTF-8 document formats, with
  explicit fail-closed handling for unsupported formats
- HTML/HTM is supported as bounded UTF-8 document input; binary office/PDF
  conversion remains an external-adapter requirement
- XML is also supported as bounded UTF-8 document input
- SVG is supported as bounded UTF-8 XML document input (without rendering)
- Bounded explicit-file document text search with stable line results
- Document metadata inspection for supported UTF-8 formats without content
  disclosure
- FFmpeg/ffprobe media probing, bounded resize/conversion, and batch conversion
  with per-item results and durable undo for newly created outputs
- Shell-free Git inspection, repository search, command discovery, and worker-
  backed development verification commands
- Bounded framed worker transport, environment allowlists, deadlines, and an
  expiring one-time secret broker
- Initial plugin manifest and sandbox interfaces with fail-closed Level C behavior

Shell completion scripts are generated with `aeth completion bash`, `zsh`,
`fish`, or `powershell` and emitted to stdout for sourcing by the target shell.
Global `--quiet`, `--verbose`, and `--no-color` flags support script-safe,
diagnostic, and accessibility-oriented CLI use.
Task history is available via `aeth history`; `aeth workflow validate FILE`
validates a workflow without executing it, and `aeth config --json` reports the
resolved local storage paths.
Read-only system inspection is available through `aeth inspect processes`,
`aeth inspect ports`, and `aeth inspect resources --pid PID`.
The active policy can be inspected with `aeth policy show --json`.
Plugin manifests can be checked without loading them using
`aeth plugin validate manifest.toml` (or `.json`).

It deliberately does **not pretend** to implement production-grade kernel sandboxing, PTY handling, local model inference, WASM execution, privilege brokering, atomic multi-resource transactions, or full cross-platform validation. Those are specified in `docs/TECHNICAL_IMPLEMENTATION.md` with acceptance gates.

## Build

Install the current stable Rust toolchain, then run:

```bash
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test
cargo build --release

# Parameterize workflow arguments safely
aeth run workflow.json --input directory='"/tmp/inbox"' --yes

# Create a self-contained release bundle with checksums
scripts/package-release.sh
# Verify a bundle before installation
scripts/verify-release.sh target/aether-release.tar.gz
```

## Try it

```bash
cargo run -- doctor --json
cargo run -- capability list --json
cargo run -- --jsonl capability list
cargo run -- plan examples/find-duplicates.toml --json
cargo run -- plan examples/scan-and-run.json --schema-only --json
cargo run -- run examples/find-duplicates.toml --json
```

The installed executable is `aeth`; `aether` remains available as a
backward-compatible alias.

A mutating or process-spawning workflow may require `--yes` depending on policy.

## Security status

This repository now has a tested worker process boundary, authenticated local
stdio framing, transaction recovery metadata, environment allowlisting, the
canonical path broker, and fail-closed policy checks. It is still not a
production-grade untrusted-code sandbox: native Level A/B Linux/macOS/Windows
sandbox helpers, OS keychain secret delivery, PTY handling, signed WASM
extensions, managed jobs, and cross-platform acceptance/fault-injection suites
remain open.
Do not run untrusted code until those controls are implemented and independently
reviewed.
