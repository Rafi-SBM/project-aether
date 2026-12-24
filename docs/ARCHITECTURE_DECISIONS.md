# Architecture decisions

## ADR-001: supervisor-owned integrity records

Transaction journals and audit events are append-only records authored by the
supervisor, never workers. Each stream has monotonically increasing sequence
numbers and SHA-256 chaining. The transaction journal is synchronised to disk
before a state transition is considered durable; audit records live in SQLite
WAL storage and are verified when read.

This separates durable control-plane state from worker execution and gives the
supervisor a deterministic way to identify interrupted or corrupted work after
restart. A corrupt journal is never replayed automatically: it is reported as
`recovery_required` for an explicit resource-specific recovery action.

## ADR-002: fail-closed path scopes

Filesystem access is granted through supervisor-resolved scopes. The broker
rejects parent traversal, resolves the nearest existing ancestor to expose
symlink escapes, and denies requests outside a canonical allowed root. Workers
will receive only brokered handles/tokens once authenticated IPC is introduced;
path strings are not a long-term authority boundary.

## ADR-003: project policy can only restrict

Effective policy is the most restrictive composition of global and project
policy. Missing rules are deny, and a project cannot turn a global deny or
approval requirement into an allow. Plans include rule-level explanations so a
policy decision is inspectable before execution.

## ADR-004: separate filesystem scopes from executable trust

`Policy.allowed_paths` scopes filesystem preview targets through the canonical
path broker. `Policy.trusted_paths` is a separate executable trust-root list
used only for `process.run`. Bare executable names are resolved by the
supervisor and then checked against trusted roots; they are never interpreted
as filesystem paths. This prevents granting a data directory from implicitly
authorizing executable discovery, while preserving backward compatibility when
either list is omitted.

## ADR-005: offline mode requires network isolation, not intent

Offline mode denies explicit network permissions and all process execution on
the portable Level-C backend. A child process may open sockets without asking
Aether for a `network.*` permission, so allowing it would make offline mode an
intent-only promise. Process execution can be enabled for offline workflows
only after a platform sandbox supplies an enforceable network boundary.

## ADR-006: lexical SQLite mutation guard before native transaction

SQLite remains the parser and transaction authority, but the write capability
lexically rejects control keywords such as `ATTACH`, `PRAGMA`, `VACUUM`, and
`load_extension` before opening a writable connection. The scanner ignores
quoted text and comments, preventing statement-prefix bypasses while avoiding
an unsafe attempt to implement a SQL parser in the capability layer.

## ADR-007: media inspection stays read-only and worker-owned

`media.probe` is deliberately limited to metadata inspection in the first media
slice. The supervisor validates the input and resolves/trust-checks `ffprobe`,
then the authenticated worker executes a fixed argument vector and returns
bounded parsed JSON. Conversion refuses overwrites, verifies output through
ffprobe, and registers a durable removal undo action for newly created files;
staging across volumes and richer batch scheduling remain open.

Batch conversion uses the same per-item worker and transaction path rather than
one opaque multi-file subprocess. This gives each item an independently
auditable result and lets successful outputs be undone if the surrounding task
rolls back, while still reporting partial failures deterministically.

## ADR-008: preserve development failures as data

`development.test` treats a nonzero child exit as a verification result rather
than discarding it at the worker boundary. The structured exit code, redacted
output, and bounded compiler-style diagnostics are checkpointed and audited;
the surrounding workflow can decide whether that result is acceptable without
losing the evidence needed to explain a failed test run.

## ADR-009: bind worker executables to the planned digest

For every worker-backed step, planning resolves the executable and records its
SHA-256 digest in the immutable plan. Immediately before dispatch, the
supervisor resolves the executable again and requires the digest to match. A
replacement or in-place modification between approval and execution therefore
fails closed; signed provenance and OS-level trust roots remain separate policy
requirements.

## ADR-010: one output envelope across capability boundaries

Worker frames are capped at 1 MiB, so direct capabilities must not bypass that
resource boundary by returning larger values to audit or checkpoint storage.
The supervisor rejects serialized step outputs over 1 MiB before persistence
and rolls the transaction back. Capabilities also keep tighter format-specific
bounds where needed.

## ADR-011: registry identity is immutable within a process

Capability IDs are stable dispatch identities. A second registration for an
existing ID is rejected rather than silently replacing the descriptor, because
replacement could alter authorization or execution semantics after startup.
Future plugin loaders use the fallible `try_register` API and must resolve
version and signature policy before registration.
