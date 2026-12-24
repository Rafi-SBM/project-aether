# Aether Threat Model

## Protected assets

- user files and source code
- credentials and environment secrets
- transaction and audit integrity
- local network boundaries
- executable trust
- system availability

## Untrusted inputs

- natural-language requests
- local model output
- workflow files
- plugin packages
- filenames and file contents
- archives
- subprocess output
- compiler diagnostics
- discovered executables

## Primary threats

- path traversal and symlink races
- shell and argument injection
- plugin or worker escape
- privilege escalation
- credential exfiltration
- network-policy bypass
- malicious executable discovery
- partial commit and journal corruption
- denial of service through output, CPU, memory, disk or process exhaustion
- misleading model plans

## Trust boundaries

1. User to CLI
2. CLI/supervisor to worker
3. Worker to OS and applications
4. Supervisor to storage
5. Plugin host to WASM component
6. Local planner to deterministic validator

The model, plugin and worker are never trusted to grant themselves access.
