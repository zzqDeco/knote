# AGENTS.md

## Project Shape

`knote` is a Go-first enterprise/team permissioned knowledge foundation delivered as a single Go binary (`CGO_ENABLED=0`), evolving toward an online MCP-first service (`knote serve`) with a local CLI control plane (`build`/`eval`/`release`) and optional TUI workbench. Do not add Node, pnpm, React, or Ink unless the project direction changes explicitly.

## Architecture

- `cmd/knote` is the composition root: parses CLI flags, wires concrete storage/authz/knowledge/Eino implementations, and manages permissioned revision/telemetry lifecycle.
- `internal/tui` owns Bubble Tea views and keyboard interaction only (must not import `internal/knowledge` or `internal/repository`).
- `internal/runtime` owns Eino-only session/thread lifecycle, slash routing, side-effect confirmation state, authorization binding, and session replay filtering (must not import `internal/tui`, `internal/knowledge/kag`, or `internal/repository/local`).
- `internal/runtime/eino` and `internal/eino/tools` bridge Eino ADK `ChatModelAgent` and shallow `InvokableTool` adapters.
- `internal/knowledge/versioned` owns versioned build/query/explain/eval/diff/commit/release/checkout orchestration and catalog projection builds.
- `internal/knowledge/authorized` owns the fail-closed permissioned query gateway, bounded per-hop Claim traversal, verified bundle loading, cache, citations, and revocation handling.
- `internal/authz` owns the OpenFGA 1.1 ReBAC model, local/OpenFGA clients, Claim tuple reconciliation, and epoch-based revocation lifecycle.
- `internal/catalog` owns deterministic source snapshots, reconciliation planning, graph bindings, and crash-safe cross-platform projection storage.
- `internal/repository` (`local`, `remote`) owns workspace, config, session, eval, atomic artifact bundle, and Git version persistence.
- `internal/protocol` contains stable event, artifact, graph-query, and security contract types.
- `internal/telemetry` owns the content-free closed-schema operational telemetry contract and JSONL sink.
- `internal/knowledge/kag` and `adapters/kag` form the sole Python NDJSON stdio boundary for KAG/OpenSPG and sandboxed permissioned primitive providers.

## Rules

- **Trunk-Based Branch Management**: `main` is the only ongoing development branch (no `dev` branch or GitFlow). Develop in focused `feat/*`, `fix/*`, `refactor/*`, or `docs/*` branches targeting `main`. Cut releases by pushing a new `release/vMAJOR.MINOR.PATCH` branch from the exact verified `main` commit. Published `release/v*` branches and `v*` tags are permanent immutable archives — never delete, force-push, or append commits to them; fixes always merge to `main` first and cut a new version.
- Keep the CLI/service usable as a single Go binary and preserve package boundaries enforced by `tests/boundary/boundary_test.go`.
- Keep KAG internals behind the adapter; public knote artifacts and security contracts must stay stable and fail closed.
- Keep generated artifacts deterministic and sorted so Git diffs stay readable.
- Side-effecting commands such as `/build`, `/commit`, `/release`, and `/checkout` must flow through explicit runtime actions and confirmation state.
