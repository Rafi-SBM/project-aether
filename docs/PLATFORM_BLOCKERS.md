# Platform-dependent blockers

The local foundation is intentionally fail-closed where the current host
cannot provide the production guarantees required by the PRD.

| Requirement | Current evidence | Reproducible validation | Needed to close |
| --- | --- | --- | --- |
| Authenticated platform IPC | Worker uses bounded versioned local stdio framing with a per-launch nonce; no Unix-domain-socket/Windows named-pipe transport exists | `rg -n "AETH_WORKER_NONCE|MAX_FRAME_BYTES" src/worker.rs src/supervisor.rs` | Unix peer credentials and Windows ACL-restricted named pipes |
| Native sandbox/resource limits | `aeth doctor` reports Level C; portable backend rejects unsupported limits | `cargo test --release sandbox::tests::level_c_rejects_unsupported_resource_limits` | Linux namespaces/cgroups/seccomp, Windows Job Objects/tokens, macOS sandbox helper |
| OS keychain secret delivery | In-process one-time broker exists; worker rejects handles without a broker session | `cargo test --release secret_broker` | Per-OS keychain integration and authenticated broker IPC |
| PTY and managed jobs | Worker execution is bounded non-interactive capture; no PTY or durable process attachment API exists | `rg -n "PTY|managed|ConPTY|openpty" src docs/TECHNICAL_IMPLEMENTATION.md` | portable-pty/ConPTY implementations, attach/detach protocol, durable job records |
| Dependency scanners | CI installs `cargo-audit` and `cargo-deny`; local host currently lacks both | `scripts/security-check.sh` (status 2 when unavailable) | Install scanners or run the CI security job |
| Container capability validation | Docker CLI is installed, but `docker ps` cannot connect to the configured Colima socket because no daemon is running | `docker ps` | Start a local Docker/Podman daemon before implementing and exercising container lifecycle capabilities |

These are not treated as complete locally. The portable backend refuses
requests that would require guarantees it cannot enforce, and the CI matrix
is the authoritative cross-platform validation path once run in a hosted
environment.
