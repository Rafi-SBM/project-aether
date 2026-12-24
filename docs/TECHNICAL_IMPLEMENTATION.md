# Aether Technical Implementation Specification

## 1. Delivery strategy

Build Aether as a secure execution kernel with capability packs around it. Do not start with natural-language models or a rich TUI. The security and transaction boundaries must work first.

### Mandatory implementation order

1. Schemas and invariants
2. Local storage and journal
3. Policy and risk engine
4. Capability registry
5. Supervisor/worker process split
6. Filesystem path broker
7. Transaction engine
8. Sandboxes and resource limits
9. Process and PTY runtime
10. Core capability packs
11. Workflow graph scheduler
12. Audit and replay
13. Application discovery
14. WASM extensions
15. Developer intelligence
16. Optional local models
17. TUI and scheduling

## 2. Workspace decomposition

The single-crate foundation should be split into a Cargo workspace once interfaces stabilize:

- `aether-types`: shared schemas and protocol types
- `aether-cli`: argument parsing and output formatting
- `aether-core`: orchestration interfaces
- `aether-supervisor`: durable task control plane
- `aether-worker`: isolated execution process
- `aether-policy`: permissions, scopes and approval records
- `aether-risk`: deterministic risk calculation
- `aether-transactions`: journals, staging, rollback and compensation
- `aether-storage`: SQLite migrations and append-only records
- `aether-platform`: OS-neutral interfaces
- `aether-platform-linux`: namespaces, cgroups, seccomp and mounts
- `aether-platform-windows`: Job Objects, restricted tokens and AppContainer
- `aether-platform-macos`: sandboxed helpers and platform limits
- `aether-pty`: interactive process sessions
- `aether-secrets`: credential handles and redaction
- `aether-workflow`: graph compiler and scheduler
- `aether-plugin`: WASM component host
- `aether-index`: lexical, metadata and structural indexing
- `aether-dev`: Tree-sitter, LSP and transformation rules
- capability crates for files, system, data, media, documents and containers

## 3. Supervisor/worker protocol

The supervisor must be the only process allowed to mutate durable task state. Workers receive a signed or authenticated execution envelope containing:

- task ID and step ID
- capability ID and version
- validated typed arguments
- exact permission grant
- preopened filesystem handles or broker tokens
- environment allowlist
- secret handles, never secret values in persisted messages
- resource profile
- deadline
- transaction ID

The protocol must be length-prefixed and versioned. Reject unknown fields in privileged messages. Use Unix domain sockets with peer credential validation on Unix and ACL-restricted Named Pipes on Windows.

## 4. Filesystem broker

Do not pass unrestricted path strings to untrusted workers. The supervisor must:

1. Canonicalize the nearest existing ancestor.
2. Reject traversal and path escape.
3. Resolve symlinks/junctions according to policy.
4. Check mount/device boundaries.
5. Open handles with safe flags where the platform permits.
6. Pass scoped handles, descriptors or broker tokens to the worker.
7. Revalidate identity before commit.

Every mutation must carry an expected identity: path, file ID/inode where available, size, modification time and content hash when practical.

## 5. Transaction engine

A universal transaction cannot rely on one mechanism. Implement resource-specific participants behind a common state machine:

`Created -> Prepared -> Executing -> Verifying -> Committing -> Committed`

Failure paths:

`Executing/Verifying/Committing -> RollingBack -> RolledBack | RecoveryRequired`

Filesystem participant:

- create staged outputs on the same volume when atomic rename is needed
- fsync file, then parent directory where required
- use atomic replace
- quarantine deletes
- retain before/after hashes

Database participant:

- use the database's native transaction
- retain migration/checkpoint metadata

Process/service participant:

- use compensation, not fake rollback

External irreversible participant:

- exact approval immediately before action
- record that undo is unavailable

The SQLite journal must contain state transitions before side effects. Add monotonic sequence numbers and event checksums.

## 6. Policy engine

A permission decision is a function of:

- principal/user
- capability ID and version
- permission
- resource scope
- task mode
- risk level
- operation count and byte limits
- network destination
- executable identity
- workflow signature
- approval grants

Global policy can only be strengthened by project policy, never weakened. Implement a policy explanation tree so every allow, ask or deny can be explained.

## 7. Risk engine

Use deterministic rules, not model judgment. Score at least:

- reversibility
- privilege level
- credential access
- external side effects
- network access
- target sensitivity
- number of resources
- bytes affected
- destructive operation type
- verification strength

Critical risk must always require an interactive approval unless the operation is hard-disabled entirely.

## 8. Sandboxing

### Linux Level A

- dedicated user namespace when available
- PID, mount, IPC and network namespaces
- cgroup v2 memory, CPU, PIDs and I/O controls
- `no_new_privs`
- seccomp allowlist generated per capability class
- dropped ambient/effective capabilities
- read-only root and explicit bind mounts
- no network namespace interfaces unless granted

### Windows Level A/B

- Job Object for limits and process-tree termination
- restricted primary token
- low integrity where appropriate
- AppContainer for capabilities that can operate within it
- explicit ACLs and capability SIDs
- constrained inherited handles

### macOS Level B

- signed sandboxed worker helper
- generated sandbox profile or App Sandbox entitlement strategy appropriate to distribution
- scoped file access
- rlimits and process-tree handling
- documented gaps where equivalent Linux controls do not exist

Provide a runtime sandbox report and refuse `untrusted-code` profiles when only Level C is available.

## 9. PTY and managed jobs

Implement a cross-platform PTY abstraction:

- Unix: `openpty`/portable-pty style implementation
- Windows: ConPTY
- resize propagation
- signal translation
- attach/detach
- bounded ring buffer for output
- ANSI parser for structured display
- secret prompt mode and no-echo handling

Managed jobs require durable metadata but not necessarily durable process survival. Clearly distinguish process reattachment support from task history.

## 10. Workflow scheduler

The initial foundation executes in declaration order. Production must compile to a graph and support:

- topological scheduling
- bounded parallelism
- conditions
- foreach expansion
- retries with backoff
- idempotency keys
- approval nodes
- cancellation tokens
- resumability
- compensation edges
- output expression evaluation

Use a safe expression language; never evaluate arbitrary shell or host-language code.

## 11. Core capability implementation sequence

### Filesystem v1

Scan, metadata, hash, duplicate report, copy, move, rename, create directory, archive, extract, quarantine and restore.

Security gates: path broker, race tests, archive traversal tests and same-volume atomicity handling.

### Process/system v1

Process listing, port ownership, resource inspection and explicit program execution. Shell execution stays a separately disabled capability.

### Data v1

Streaming CSV/JSONL operations and SQLite read/write with native transactions.

### Media v1

Version-aware FFmpeg/ImageMagick adapters with explicit argument builders and output verification.

### Development v1

Git inspection/checkpoints, command discovery, test execution, structured diagnostics, lexical repository search, then Tree-sitter indexing.

## 12. Developer engine

Use a directed property multigraph. Store source ranges as byte offsets plus line/column display metadata. Tree-sitter supplies syntax structure; LSP supplies semantic information. Never assume either is perfectly complete.

Transformation rules require:

- language and parser version
- diagnostic or query match
- semantic preconditions
- expected source hash
- non-overlapping edits
- reparse
- formatter
- compiler/test verification
- confidence classification

Do not perform generic regex-driven self-repair.

## 13. Search architecture

Start with a correct scalar inverted index and BM25. Add memory mapping and SIMD only after benchmarks. Index updates must be generation-based so readers never observe a partial index. Use content hashes to avoid unnecessary reindexing.

## 14. WASM plugin host

Use the WebAssembly Component Model and capability-specific WIT interfaces. A plugin receives no ambient filesystem, clock, random, environment or network access. Provide resources through explicit handles. Enforce fuel, epoch interruption and memory limits. Verify package signature and hash before loading.

## 15. Local model boundary

Local models are input translators and summarizers only. The model process receives a generated capability catalog with redacted context and produces a versioned task-plan schema. The deterministic validator rejects unknown capabilities, invalid arguments, denied paths and impossible dependencies.

No model output is executable text unless the user explicitly invokes a high-risk shell capability.

## 16. Audit and provenance

Audit events must be append-only and include chained hashes. Exported reports redact secret values and optionally paths. Record executable hashes and adapter versions so a task can be reproduced or explained later.

## 17. Build and CI requirements

Required CI matrix:

- stable Rust on Windows, Linux and macOS
- formatting and clippy with warnings denied
- unit and integration tests
- schema compatibility tests
- database migration tests
- dependency license and vulnerability review
- fuzzing for parsers, workflows, IPC and archive handling
- fault-injection tests
- end-to-end sandbox escape regression tests

Release builds should use reproducible settings, signed artifacts, SBOM generation and provenance attestations.

## 18. Milestones

### M0: Architecture lock

Schemas, threat model, permission taxonomy, transaction states and platform guarantees.

### M1: Safe local core

CLI, SQLite journal, registry, policy, supervisor/worker IPC, read-only filesystem capabilities and audit.

### M2: Reversible filesystem runtime

Path broker, staging, atomic replace, quarantine, undo and crash recovery.

### M3: Process runtime

Sandbox profiles, explicit process execution, output limits, cancellation and PTY.

### M4: Workflow engine

Graph scheduling, retries, approvals, resume and compensation.

### M5: General capability packs

Data, media, documents, system and containers.

### M6: Developer pack

Git, diagnostics, Tree-sitter, LSP and rule-based transformations.

### M7: Extension and intelligence

WASM plugins, local search enrichment and optional local model planner.

### M8: Product hardening

TUI, scheduling, signed distribution, security audit and public technical preview.

## 19. Definition of done

A subsystem is not complete merely because it works on a happy path. It requires:

- documented invariants
- typed public interfaces
- platform tests
- security tests
- crash/recovery tests
- structured audit output
- clear failure behavior
- migration/version policy
- operational documentation
