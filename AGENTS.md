# AGENTS.md

## Project Shape

`knote` is a Go-first enterprise/team permissioned knowledge foundation delivered as a single Go binary (`CGO_ENABLED=0`), evolving toward an online MCP-first service (`knote serve`) with a local CLI control plane (`build`/`eval`/`release`) and optional TUI workbench. Do not add Node, pnpm, React, or Ink unless the project direction changes explicitly.

## Architecture

- `cmd/knote` is the composition root: dispatches CLI control-plane and online gateway subcommands (`serve`, `build`, `retrieve`, `reconcile`, `revoke`, `status`, `tui`) while keeping root flag compatibility (`--workspace`, `--resume`, `--version`), and wires storage/authz/hybrid/Eino dependencies.
- `internal/gateway` owns the online Streamable HTTP & stdio MCP (`2025-03-26`) gateway, HS256 & OIDC/JWKS (`RS256`/`ES256`) / static stdio authenticators, per-principal rate limiting, concurrency gating, content-free admin audit emission, server-side scope/epoch manager, `/healthz`, `/mcp`, and `/v1/admin/{refresh,revoke}` endpoints (must not import `internal/tui`, `internal/runtime`, `internal/eino`, `internal/knowledge/kag`, or `internal/repository/local`).
- `internal/knowledge/primitive` owns the neutral retrieval, expansion, generation, and citation contract types, sentinel errors, and `primitive.Backend` interface shared across `authorized`, `hybrid`, `gateway`, and `kag` (must not import `kag`, `hybrid`, `authorized`, `versioned`, `authz`, `gateway`, `runtime`, `tui`, or `repository`).
- `internal/knowledge/hybrid` owns the pure-Go pointer-cached inverted-index scoped BM25 + FIFO-bounded pre-filtered Vector RRF + native Claim traversal `primitive.Backend` with zero Python on the query hot path (must not import `internal/tui`, `internal/runtime`, `internal/knowledge/kag`, or `internal/repository/local`).
- `internal/tui` owns Bubble Tea views and keyboard interaction only (must not import `internal/knowledge` or `internal/repository`).
- `internal/runtime` owns Eino-only session/thread lifecycle, slash routing, side-effect confirmation state, authorization binding, and session replay filtering (must not import `internal/tui`, `internal/knowledge/kag`, or `internal/repository/local`).
- `internal/runtime/eino` and `internal/eino/tools` bridge Eino ADK `ChatModelAgent` and shallow `InvokableTool` adapters.
- `internal/knowledge/versioned` owns versioned build/query/explain/eval/diff/commit/release/checkout orchestration and catalog projection builds, including first-class `ModeNative` pure-Go builds alongside optional `ModeReal`/`ModeFake` KAG builds.
- `internal/knowledge/authorized` (and `authorized/fixture`) owns the fail-closed permissioned query and Evidence-First (`RetrieveEvidence`) gateway, bounded parallel `BatchCheck` & per-hop Claim traversal, pointer-keyed bundle cache, epoch-rotated & TTL-bounded query cache, citations, and revocation handling over `primitive.Backend` (must not import `internal/knowledge/kag`).
- `internal/authz` owns the OpenFGA 1.1 ReBAC model, local/OpenFGA clients, full structural Catalog tuple projection (`ProjectCatalogStructuralTuples`), stateful delta tuple reconciliation (`StructuralReconcileState`), Claim tuple reconciliation, and epoch-based revocation lifecycle.
- `internal/catalog` owns deterministic source snapshots, reconciliation planning, graph bindings, and crash-safe cross-platform projection storage.
- `internal/repository` (`local`) owns workspace, config, session, eval, lightweight artifact pointer reads, bundle GC (`PruneOldArtifactBundles`), atomic artifact bundle, and Git version persistence.
- `internal/protocol` contains stable event, artifact, graph-query, and security contract types.
- `internal/telemetry` owns the content-free closed-schema operational telemetry contract and JSONL sink.
- `internal/knowledge/kag` and `adapters/kag` form the sole optional Python NDJSON stdio boundary for heavy OpenSPG/KAG extraction and sandboxed permissioned primitive providers.

## Rules

- **Trunk-Based Branch Management**: `main` is the only ongoing development branch (no `dev` branch or GitFlow). Develop in focused `feat/*`, `fix/*`, `refactor/*`, or `docs/*` branches targeting `main`. Cut releases by pushing a new `release/vMAJOR.MINOR.PATCH` branch from the exact verified `main` commit. Published `release/v*` branches and `v*` tags are permanent immutable archives — never delete, force-push, or append commits to them; fixes always merge to `main` first and cut a new version.
- Keep the CLI/service usable as a single Go binary and preserve package boundaries enforced by `tests/boundary/boundary_test.go`.
- Keep KAG internals behind the adapter; public knote artifacts and security contracts must stay stable and fail closed.
- Keep generated artifacts deterministic and sorted so Git diffs stay readable.
- Side-effecting commands such as `/build`, `/commit`, `/release`, and `/checkout` must flow through explicit runtime actions and confirmation state.
