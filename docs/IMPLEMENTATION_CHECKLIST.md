# Production implementation checklist

This file is the repository-local delivery checklist. Items are only checked
after they have implementation, meaningful tests, and documented validation.

## P0 — security and durability

- [x] Versioned workflow validation with deterministic graph compilation.
- [x] Supervisor-side scoped path resolution with traversal and symlink-escape tests.
- [x] Fsync'd, hash-chained transaction journal and startup detection of incomplete journals.
- [x] Persist transaction transitions and audited events in SQLite with migrations.
- [x] Implement verified filesystem copy/move/quarantine/restore and durable undo.
- [ ] Implement authenticated supervisor/worker IPC and move execution out of the supervisor.
- [ ] Enforce per-platform sandbox/resource guarantees; fail closed for untrusted code.
- [ ] Add secret broker, output redaction, and environment allowlists.

The current worker boundary has versioned bounded frames, per-launch nonce
authentication, deadlines, output redaction, and environment allowlists. A
platform IPC endpoint, OS keychain delivery, and native Level A/B sandbox
backends remain required before these P0 items can be checked off.

The Level-C portable backend now also rejects requested memory or process
limits it cannot enforce, instead of silently ignoring them; native resource
limit backends remain required for stronger guarantees.

Plugin manifests now use a closed schema and deterministic validation for
identity, capability identifiers, absolute preopened paths, and host-only
network declarations. Signature verification and the capability-scoped WASM
runtime remain open.
Manifest validation also bounds identity strings, capabilities, permissions,
preopened paths, and network-host declarations before any future loader can
consume them.

## P1 — MVP runtime

- [ ] Implement graph scheduler: concurrency bounds, retries, cancellation, checkpoint/resume, and compensation.
- [x] Implement core filesystem, system/process, data, media, and development capability packs.
- [ ] Implement document and container capability packs.
- [ ] Add strict offline enforcement, executable discovery/trust, and managed jobs.
- [x] Implement audit export, task explain/undo/redo, stable JSON/JSONL CLI, and deterministic `ask`/`do` grammar.

Retries, cooperative cancellation, checkpoints, audit export, explain/undo/
redo, stable JSON/JSONL output, and the deterministic read-only grammar are
implemented and tested. Bounded parallelism, automatic checkpoint resume,
compensation edges, and managed jobs remain open.

The workflow graph now exposes a deterministic, bounded-ready-batch planner
(`execution_batches`) with dependency-safe ordering and validation. Runtime
mutation execution remains serialized until transaction merge and compensation
semantics can safely support concurrent side effects.

Workflow arguments now support bounded `${inputs.<name>}` substitution. Whole
value placeholders preserve JSON types, embedded placeholders require strings,
and missing or malformed inputs fail before planning. `aeth plan` and `aeth run`
accept repeatable `--input NAME=JSON` values.
Schema-only planning applies the same substitutions after schema validation, so
offline normalization and execution planning cannot diverge.
Input expansion is bounded to 64 entries and 1 MiB of serialized JSON, with
128-byte input names, and rejects oversized requests before planning.
Input names and placeholder references are restricted to ASCII
alphanumeric/underscore identifiers for deterministic, unambiguous expansion.
Validated workflows are also capped at 16 MiB serialized size before planning,
preventing oversized arguments from entering durable task and audit storage.
Retry policies are bounded to 100 attempts and a one-hour backoff, preventing
pathological retry loops and unbounded scheduler delays.

`aeth task show <task-id>` now fails with an explicit unknown-task error instead
of returning a successful `null` response.
The same explicit error behavior now applies to unknown-task checkpoints and
audit inspection commands.
Audit export is also available as `aeth task export-audit <task-id>` in
addition to the top-level command and legacy `task audit` form.

Capability registries are validated before planning: every descriptor must
have a nonzero version and a stable dotted alphanumeric/underscore identifier.
`aeth doctor` performs the same registry validation and reports failures in its
warnings, making descriptor drift visible before task planning.
Duplicate capability IDs now fail closed during registration instead of silently
overwriting an earlier descriptor; `try_register` exposes the fallible path for
future plugin loaders.

Audit export is implemented as `aeth task audit` and the compatible export
aliases; explain/redo, JSONL output, and deterministic grammar support are
implemented and tested.

Shell completion is available through `aeth completion bash|zsh|fish|powershell`
using clap's generated command schema; generation is stdout-only and does not
read or mutate user configuration.

Global CLI output controls now include `--quiet` (suppresses command payloads),
`--verbose` (enables debug diagnostics), and `--no-color` (disables ANSI
diagnostic styling), supporting script-safe and accessibility-oriented use.

The required `history`, `workflow`, and `config` command families are now
available: `history` aliases task listing, `workflow validate` performs
schema/workflow validation without execution, and `config` reports resolved
local paths in human, JSON, or JSONL form.

The `inspect` command family now routes read-only `processes`, `ports`, and
`resources --pid PID` requests through normal workflow planning, policy, audit,
and task-history paths.

`aeth policy show` now exposes the resolved policy read-only in all supported
output modes, preserving the policy as the sole authorization source.

Policy loading and workflow planning reject oversized permission/path lists and
entries deterministically before authorization or path-broker evaluation.

`aeth plugin validate FILE` now validates JSON or TOML plugin manifests using
the closed manifest schema without loading, installing, or executing plugin
code.

`aeth verify-journal` now performs a read-only hash-chain verification of all
transaction journals, including committed and rolled-back journals, and fails
closed if any journal is corrupt.

`aeth model status` exposes the local planner boundary explicitly: inference
is disabled unless configured, while deterministic schema-only workflow
validation remains available offline.

`aeth capability show <id>` provides read-only descriptor inspection and
returns an explicit error for unknown capability identifiers.

`aeth policy validate [FILE]` validates policy TOML without creating or
 modifying the target file and reports the resulting bounded rule counts.

The document pack now includes bounded UTF-8 HTML/HTM extraction, search, and
metadata handling; binary office/PDF adapters remain platform/dependency
blockers rather than being represented by placeholders.

Task history commands now support an optional validated 1–10,000 record limit,
avoiding unbounded result materialization for bounded/scripted inspections
while preserving complete-history behavior when omitted.

Workflow validation now caps graphs at 10,000 steps in addition to the existing
serialized-size bound, preventing tiny-step audit and scheduling floods.
It also bounds workflow names/descriptions and step identifiers/capability IDs
before graph compilation.
Per-step dependency lists and condition expressions are bounded as well.
Individual dependency labels are bounded to the same 256-byte step-ID limit.
Workflow loading checks file size before reading or parsing, so oversized input
files are rejected before allocation.
Policy loading applies the same pre-read protection with a 1 MiB policy-file
bound.
Plugin manifest validation also rejects non-regular or over-1 MiB files before
parsing.
Policy composition deduplicates merged denied paths deterministically without
weakening the effective deny set.
Duplicate dependency declarations are rejected before topological compilation
so indegree accounting cannot be skewed by repeated edges.
Plans now expose deterministic dependency-safe execution batches capped at
eight ready steps; mutation execution remains serialized until transaction
merge semantics support safe parallel side effects.

Replay commands now accept and require the documented `--dry-run` safety flag;
replay remains planning-only and cannot execute side effects.

`aeth doctor --strict` now returns non-zero whenever diagnostics contain any
warning, allowing automation to reject known platform or configuration gaps.

The executable `scripts/validate-local.sh` provides one reproducible local gate
for formatting, clippy, release tests, security checks, packaging, and archive
verification; its exit code 2 explicitly records unavailable scanner tools.

For compatibility with the published CLI contract, `aeth explain <task-id>`,
`aeth export-audit <task-id>`, `aeth replay <task-id>`, and `aeth undo
<task-id>` are available as top-level commands. Replay is explicitly dry-run:
it rebuilds policy and executable provenance without side effects.

The CLI now supports global `--jsonl`; arrays emit one compact JSON object per
line while scalar/object responses remain one line. Existing `--json` and
human-readable output are unchanged.

Deterministic `aeth ask` and `aeth do` commands now expose a shell-free grammar
for read-oriented commands (`list processes`, `list ports`, `inspect resources`,
`hash`, `find`, and JSONL/CSV reads). `ask` only returns a structured intent or
clarification; `do` routes accepted workflows through normal policy and task
execution paths. Arbitrary `run` requests remain clarification-only.

Filesystem capabilities now include transactional
`filesystem.create_directory`, with journaled directory removal on rollback and
durable task undo coverage. Document and container packs remain open.
`filesystem.copy_batch` now supports 1–100 verified file copies with duplicate
destination rejection and durable per-output undo through the existing
transaction path.
`filesystem.move_batch` provides the corresponding bounded verified move path,
with rollback restoring every source when the task is undone.
`filesystem.delete_batch` now quarantines 1–100 files through the same durable
undo path, restoring all files on task undo or rollback.
`filesystem.restore_batch` restores 1–100 quarantine entries with destination
collision checks and transactional undo coverage.
`filesystem.create_directory_batch` creates 1–100 empty directories with
duplicate-target validation and durable undo for every created directory.
All batch target collision checks use lexical path normalization, preventing
dot-segment aliases from bypassing duplicate detection before mutation.

`filesystem.verify` now provides a read-only, schema-validated SHA-256
verification step with structured success output and tamper-failure coverage.
`filesystem.verify_batch` extends this to 1–100 files with deterministic
per-item success/failure results; a mismatch does not hide results for other
items.
`filesystem.compare_directories` now compares up to 10,000 relative files by
SHA-256 and reports stable changed/added/removed paths without mutation.
Recursive scans and duplicate detection enforce the same 10,000-file bound,
failing closed before unbounded path accumulation.
`filesystem.find` now enforces the bound on matching results as well.

The first media capability is now implemented: `media.probe` uses an explicit,
versioned ffprobe argument adapter in the authenticated worker, returns parsed
format/stream JSON, bounds output, and verifies a generated WAV fixture in
integration tests. Transcoding, ImageMagick/ExifTool adapters, and batch
progress remain open.
Probe metadata is additionally capped below the 1 MiB worker frame limit so
large container metadata fails closed instead of producing an unframed response.
Planning resolves `ffprobe` before creating a task and applies executable trust
roots, so missing or untrusted adapters fail before execution.

`media.convert` now provides a bounded FFmpeg format adapter for common audio,
video, and image formats. It refuses overwrites, requires high-risk approval,
runs in the authenticated worker, and verifies that the produced file is
non-empty and readable by ffprobe. Newly created outputs register durable
`RemoveFile` undo actions; partial outputs are removed on worker failure.
Overwriting existing outputs remains rejected.
Optional paired width/height arguments now provide bounded resize support
(1–16,384 pixels per dimension).
The generated FFmpeg command also includes `-n`, so a destination created after
planning is refused by the worker rather than overwritten.
If recording the durable undo action fails after conversion, the supervisor
removes the newly generated output before returning the journal error.

`media.convert_batch` now supports 1–100 conversion jobs with per-item success
or error results, cancellation checks between items, worker verification, and
durable undo for every successful output when the task is undone or rolled back.
Batch previews also reject duplicate output paths after lexical dot-segment
normalization, preventing two items from targeting the same destination.

Filesystem v1 archive support is now implemented through tar creation and
transactional extraction. Extraction rejects absolute paths,
parent traversal, symlinks, hard links, overwrites, and unsupported entry
types; integration tests cover round trips and tampered traversal headers.
Extraction also bounds archives to 10,000 entries and 1 GiB of uncompressed
content to prevent archive-bomb resource exhaustion. Archive creation
preflights the same entry and source-byte limits before writing.
Integration coverage uses a sparse >1 GiB source and verifies no archive is
created when the preflight rejects it.

Data v1 now includes bounded streaming `data.read_jsonl` and transactional
`data.write_jsonl` capabilities. Blank lines are ignored, malformed records
and oversized records fail closed, and writes are staged, synced, and undoable.

The document pack now includes `document.extract_text` for bounded UTF-8 TXT,
Markdown, reStructuredText, CSV, JSON, TOML, YAML, and log files. Unsupported
formats such as PDF fail closed before reading; PDF parsing, office conversion,
metadata extraction, and OCR remain external-tool/platform work.

`document.search_text` searches up to 100 explicitly listed UTF-8 documents,
caps each document at 16 MiB and results at 1,000 matches, and returns stable
path/line/text records without recursive or unbounded indexing.

`document.metadata` reports bounded UTF-8 document media type, byte size, line
count, and modification time without returning document content. Unsupported
formats and oversized/non-regular targets fail closed.

JSONL reads now use a chunk-bounded line reader, rejecting oversized
unterminated records before unbounded allocation; a regression test covers this
fault-injection case.
JSONL readers and writers also cap total records at 100,000, preventing bounded
line sizes from combining into an unbounded collected result; an integration
test covers the reader rejection path.

The supervisor now enforces a 1 MiB serialized step-output envelope before
audit/checkpoint persistence. Oversized direct-capability results fail closed
and roll back, matching the authenticated worker frame bound; integration
coverage verifies the checkpoint is not committed.
CSV and SQLite bounded readers validate their 1–100,000 row limits during
planning as well as execution, preventing invalid resource requests from
creating tasks.

The data pack also includes bounded read-only `data.sqlite_read`: it opens the
database with SQLite read-only flags, accepts only `SELECT`/`WITH` statements,
limits result rows, converts SQLite values to structured JSON, and rejects
mutation SQL before opening a writable connection.

CSV support now includes RFC-compliant `data.read_csv` and transactional
`data.write_csv`, preserving quoted fields, embedded newlines, headers, and
structured row values with bounded reads and rollback-safe writes.

`data.combine_csv` now combines 1–100 CSV inputs transactionally, requires
identical headers, caps the combined result at 100,000 rows, stages and syncs
the output, and registers durable undo. Header mismatches fail before output
creation.

`data.json_to_csv` converts a bounded JSON array of objects to CSV with
deterministically sorted union headers, a 100,000-record limit, staged/synced
transactional output, and durable undo.

Deterministic in-memory record operations are available as
`data.transform_records`: explicit field equality filtering, stable typed
sorting, and deduplication by field are bounded and avoid arbitrary expression
execution.

`data.validate_records` now validates bounded record sets against explicit
primitive JSON field types and returns deterministic record/field error
locations without executing user-provided expressions.

`data.compare_records` now reports bounded added, removed, and common record
sets using canonical JSON ordering, with deterministic comparison coverage.

`filesystem.rename` is now a distinct transactional capability sharing the
verified move/undo implementation, with integration coverage for rollback.

`filesystem.delete` is now a reversible quarantine-backed removal capability;
quarantine metadata is transactionally removed on restore and recreated on rollback.
it returns through the same transaction undo path instead of unlinking data
irreversibly.

The read-only `filesystem.hash` capability now returns deterministic SHA-256
output with integration coverage.

The read-only `filesystem.metadata` capability now reports file/directory/
symlink shape, byte size, and modification time in structured output.

Native process inspection is no longer a stub on Unix or Windows: the platform
adapter uses `ps` on Unix and `tasklist /FO CSV` on Windows, with parser tests
for each target. Unknown targets retain an explicit unsupported error.

The platform adapter is now exposed as the policy-controlled `process.list`
capability, returning structured process records through normal transactions,
audit, and JSON output.

The Development pack now includes read-only `development.git_status`, using a
shell-free Git invocation and returning structured branch and porcelain
working-tree changes with temporary-repository integration coverage.

It also includes bounded literal `development.search`, which skips `.git`,
ignores binary/oversized files, and returns stable path/line/column matches
without evaluating regular expressions or code.

Command discovery is available as `development.which`; it resolves PATH entries
to canonical executable candidates without invoking them, with explicit input
validation and integration coverage.

`development.test` now runs an explicitly named verification executable through
the authenticated worker, with bounded arguments/timeouts, executable trust
checks, shell-free invocation, and structured stdout/stderr/exit-code output.
Worker results also include bounded structured compiler/test diagnostics when
lines match common `path:line:column: error|warning:` forms.
Nonzero `development.test` exits preserve those diagnostics and exit status in
the structured step output instead of collapsing them into an opaque worker
failure.

Each executable workflow step now emits a durable `step_started` audit event
before dispatch, including capability and timeout metadata; integration
coverage checks the start and verification events as a progress pair.
Execution failures now also emit `step_failed` with the active step, error, and
cancellation state before rollback and task status persistence.
Each retry attempt also emits `step_attempt_started` with its ordinal and
maximum retry budget.
Integration coverage now exercises a real failing idempotent worker command,
verifying two attempts, a `step_retry` event, rollback, and persisted failure.
Rollback paths emit `rollback_started` and `rollback_completed` with success
status, and audit-write failures on these events cannot suppress rollback.
If audit persistence itself fails on this path, the supervisor logs the error
and still performs rollback; audit durability cannot suppress resource safety.

Worker-backed command previews now include an explicit `working_directory` as a
filesystem target, so allowed/denied path policies constrain both executable
context and the child process current directory.

The data pack now also supports bounded structured `data.read_json` and
`data.read_toml` readers, returning typed JSON values without executing or
mutating source files.

`data.sqlite_write` now executes up to 100 bounded statements inside a native
SQLite transaction, rejects `ATTACH`/`PRAGMA`/extension-loading/`VACUUM`
escapes, previews as high risk, and reports its intentionally irreversible
database boundary. It also reports SQLite `changes()` totals for affected-row
observability. Fault-injection coverage verifies that a late statement failure
rolls back earlier schema/data changes in the same transaction.
Forbidden control keywords are checked lexically across the complete statement
batch, while quoted identifiers/literals and comments are ignored, preventing
comment and leading-statement bypasses of the mutation boundary.

Transactional `data.write_json` and `data.write_toml` writers now stage and
sync output before rename, reject overwrites, and register rollback undo
actions; round-trip integration coverage is included.

The required YAML format is covered by bounded `data.read_yaml`, which parses
through a real YAML parser and converts values to structured JSON without
executing tags or mutating source files.

Plain text is covered by bounded UTF-8 `data.read_text`; invalid UTF-8 and
documents over 16 MiB fail closed.

Transactional UTF-8 `data.write_text` now shares the staged writer path,
rejects non-string or over-16 MiB values, and has round-trip/undo coverage.

YAML output is now supported by transactional `data.write_yaml`, sharing the
staged/synced/undoable writer path and verified by a YAML reader round trip.

Process/System v1 now also exposes `process.ports` (native `lsof`/`netstat`
parsing) and `process.resources` (native CPU, memory, and resident-size
inspection), with structured platform records and parser/integration coverage.

Network diagnostics now include bounded `network.resolve_dns`, which uses the
local resolver, caps host size and returned addresses, and requires an explicit
`network.resolve` policy grant. Offline mode denies it through the existing
network-permission gate. Resolution runs on a blocking worker with a five-second
deadline so a stalled system resolver cannot block the runtime.

`network.check_connectivity` now provides bounded TCP reachability checks with
explicit host/port validation, a 10-second maximum timeout, measured latency,
and an explicit `network.connect` policy grant. It reports unreachable endpoints
as structured results rather than treating expected connection refusal as a
runtime crash.

The read-only `filesystem.find` capability now supports deterministic recursive
matching by name substring and inclusive size bounds, with sorted results and
integration coverage.

`schemas/workflow.schema.json` now declares the implemented retry fields
`max_attempts` and `retry_backoff_ms`; a regression test ensures the published
schema does not drift from the Rust workflow model.

Persisted task plans are now available through `aeth task explain <task-id>`;
the command returns the original structured workflow and policy explanation
without re-evaluating or reconstructing it.

Global `--offline` now denies capabilities requesting `network` or
`network.*` permissions during planning and rejects `process.run` until a
network-isolated sandbox backend is available. Executable canonicalization is
also implemented; managed jobs remain open.

When `Policy.trusted_paths` is configured, `process.run` planning now resolves
the executable canonically and rejects anything outside those roots. Signed
binary provenance and first-discovery trust UX remain open.

The path broker is now integrated with planning through optional
`Policy.allowed_paths`. When configured, every capability preview target must
resolve beneath a canonical allowed root; omitted policies remain backward
compatible and do not impose a new scope.

Policies now also support canonicalized `denied_paths`. Deny roots are checked
before allowed roots, project denies accumulate with global denies, and explicit
denial is covered by path-broker and policy tests.
Allowed-path composition now treats omitted global/project scopes as
unrestricted rather than as an empty intersection, preserving backward
compatibility while allowing either policy layer to introduce a scope.

Process executable names are intentionally excluded from filesystem target
resolution; they are canonicalized and checked against `trusted_paths` by the
process-specific trust path instead. This prevents an allowed filesystem root
from accidentally becoming an executable search policy.

`process.run` now reads child stdout and stderr concurrently through a
512 KiB-per-stream bounded reader, failing closed before unbounded output can
enter worker frames. A repeatable fault-injection unit test covers the bound.
Process argument validation also rejects program paths over 4 KiB, individual
arguments over 1 MiB, and aggregate-size arithmetic overflow before spawning.

Integration coverage now verifies that an out-of-scope filesystem preview is
rejected before a task is created or executed.

Audit redaction now also scrubs sensitive assignment patterns embedded in
ordinary strings (for example `token=...`, `password:...`, and
`api_key=...`), in addition to secret-named fields and broker-known values.
Worker process stdout/stderr now passes through the same redaction boundary
before being returned as task output, with regression coverage for assignment
patterns.

Critical-risk previews now fail closed when no interactive approval channel is
available; `--yes` cannot bypass this invariant. High-risk approvals continue
through the existing explicit approval path.

Committed tasks can now be re-run with `aeth task redo <task-id> --yes`. Redo
deserializes the persisted workflow and routes it through planning, policy,
transaction, verification, and audit paths; it does not replay opaque side
effects. Automatic resume after interruption remains a separate requirement.

Failed and cancelled tasks now also support `aeth task retry <task-id> --yes`.
Retry is explicitly a full workflow replay through the normal safety paths; it
does not claim to resume from checkpoints or skip prior side effects.

Task undo now persists an explicit `undone` status in SQLite instead of leaving
the task falsely marked committed; redo accepts committed or undone tasks and
creates a fresh execution record.

## P2 — extensions and release hardening

- [ ] Implement signed, capability-scoped WASM extension host.
- [x] Implement optional local planner with schema-only output validation.
- [ ] Add scheduling, accessible TUI, and signed release provenance.
- [ ] Add integration, fault-injection, security regression, and cross-platform acceptance suites.

`.github/workflows/ci.yml` now defines Linux/macOS/Windows formatting,
Clippy, test, and release-build jobs plus a locked dependency advisory,
license, ban, and source check using `cargo-audit` and `cargo-deny`.
The Ubuntu CI leg also runs `scripts/generate-sbom.sh` and
`scripts/build-provenance.sh` to emit reproducible dependency metadata and
build provenance artifacts; signing and package-manager distribution remain
open release requirements.
`scripts/package-release.sh` now creates a tarball containing the release
binaries, workflow schema, threat/platform documentation, and a SHA-256
manifest, plus generated SBOM and build-provenance metadata.
`scripts/verify-release.sh` independently extracts and verifies that manifest
and requires both metadata artifacts before installation; platform-native
installers and signing remain open.
Cargo now builds both `aeth` (the published CLI name) and `aether` (the
backward-compatible package name); release bundles include and verify both.
The `aeth` compatibility entry point is a separate Cargo target, keeping
normal builds warning-free while retaining both executable names.
Release packaging resolves all paths from the repository root, so it is safe
to invoke from another working directory.

Workflow deserialization now enforces the published schema's closed object
boundary (`deny_unknown_fields`) for workflow and step objects. The
`SchemaOnlyPlanner` validates serialized workflow JSON through that model and
rejects prose or malformed capability schemas; model inference remains
optional and separate.
It is exposed as `aeth plan --schema-only <workflow.json>` for reproducible
offline normalization and validation.

## Latest local validation

On 2026-07-29, the local Rust toolchain was installed and the following gate
passed after the current filesystem transaction implementation:

```text
cargo fmt
cargo clippy --all-targets --all-features -- -D warnings
cargo test
cargo build --release
```

The checked-in `examples/scan-and-run.json` workflow was also executed against
the debug binary: its `process.run` step completed through the separate
`aeth-worker` executable and returned the expected `git --version` output.
Worker process output is bounded to 8 MiB and the worker lookup supports both
normal binaries and Cargo test binaries.

On 2026-07-29, the release-profile suite also passed (`cargo test --release`),
and the optimized binary completed the end-to-end workflow plus JSONL
capability listing.

Worker launches now bind each execution envelope to a per-launch nonce passed
only through the spawned worker environment; missing or mismatched nonces are
rejected before capability dispatch. This authenticates the current local
stdio session, but does not replace a platform IPC endpoint or kernel sandbox.

The scheduler now has validated idempotent retry limits, retry backoff, audit
events, and cooperative cancellation (including rollback and durable
`cancelled` task status). Bounded parallelism, checkpoint/resume, compensation,
and foreach expansion remain open. A restricted deterministic condition language
(`true`, `false`, and output-field equality against JSON literals) is now
validated and evaluated without arbitrary expression execution. Output-field
conditions must declare the referenced step as a dependency, preventing
undeclared ordering and nondeterministic output visibility.

Workflow steps now also carry bounded `timeout_seconds` values (1 second to 24
hours), enforced around every capability attempt and covered by a real process
timeout/rollback integration test.

Worker-backed `process.run` execution now observes the cancellation token while
waiting for its response and kills the child promptly; an integration test
verifies mid-process cancellation rather than only pre-step cancellation.

Per-step verified outputs are now durably recorded in SQLite as checkpoints and
are inspectable with `aeth task checkpoints <task-id>`. Checkpoints are
observability and recovery metadata today; automatic replay/resume remains open
until transaction replay and compensation semantics are implemented.

Pending incomplete transaction journals are now directly inspectable with
`aeth task recoveries` (including JSON/JSONL output). The command reports
records only; it does not guess at resource-specific recovery actions.

Platform sandbox, Windows/Linux/macOS integration, fault injection, and end to
end acceptance coverage remain open checklist work; a successful macOS build
does not prove those cross-platform requirements.

Local transaction fault-injection coverage now includes malformed JSON and
tampered-but-parseable hash-chain journals; both are reported as recovery
required/invalid without replay.

The portable backend now reports Level C honestly through `aeth doctor` (with
explicit network-isolation and untrusted-code fields) and refuses requests
that would require guarantees it cannot provide: network-isolated profiles are
rejected at spawn, and `untrusted-code` envelopes require an advertised Level
A/B backend. Native Linux, macOS, and Windows sandbox helpers remain required
for production untrusted-code execution.

Worker child environments now use `env_clear`, retain only supervisor-provided
`PATH`, and accept only locale/terminal variables from the authenticated
envelope. Loader injection and token-like variables are rejected. A dedicated
secret broker and handle-based secret delivery are still required.

An in-process expiring, one-time `SecretBroker` is now available for trusted
capability integration. It rejects empty values, removes handles on consume,
and never serializes secret bytes. OS keychain integration and wiring every
secret-consuming capability through the broker remain open.

Hash-chain-verified audit events are now exportable with
`aeth task audit <task-id>` (including stable JSON output), and the integration
suite verifies that committed filesystem work emits step verification events.

Worker deadlines are now enforced at both envelope validation and child-process
execution: the effective timeout is the lower of the capability timeout and the
authenticated envelope deadline. Expired envelopes fail before dispatch.

`process.run` now validates its own timeout argument (1 second through 24
hours) during both preview and execution, so direct capability requests cannot
bypass workflow-level timeout bounds.

Process argument vectors are bounded at 1,024 entries and 8 MiB aggregate
payload in both supervisor validation and the worker boundary, preventing
argument-based process-spawn memory/command-line exhaustion.

The framed worker transport now reads the length prefix before allocating and
rejects oversized/trailing data; supervisor response reads are similarly
bounded. This closes the prior read-to-EOF allocation risk.

Process execution now resolves bare program names to canonical files in the
supervisor before dispatch, and the worker rejects non-absolute executable
paths. This prevents worker-side PATH hijacking; signed/explicit trust policy
for discovered binaries remains open.

SQLite initialization now records schema version 1 in `PRAGMA user_version` and
fails closed when opening a database from a newer binary-incompatible schema.
Future schema changes must add explicit migrations rather than relying on
`CREATE TABLE IF NOT EXISTS` alone.
