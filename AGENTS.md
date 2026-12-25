# AGENTS.md

## Project Shape

`knote` is a 100% pure-Go enterprise/team permissioned knowledge foundation delivered as a single static Go binary (`CGO_ENABLED=0`) with only three direct external dependencies (`github.com/openfga/go-sdk`, `gopkg.in/yaml.v3`, and `golang.org/x/sys`), serving as an online MCP-first service (`knote serve`) with a local CLI control plane (`build`/`reconcile`/`retrieve`/`revoke`/`status`/`version`). Do not add Python, Node, pnpm, React, Ink, TUI frameworks, or embedded agent-runtime frameworks unless the project direction changes explicitly.

## Architecture

- `cmd/knote` is the composition root: dispatches CLI control-plane and online gateway subcommands (`serve`, `build`, `retrieve`, `reconcile`, `revoke`, `status`, `version`) while keeping `--version` / `--help` root compatibility, and wires storage/authz/hybrid/gateway dependencies.
- `internal/gateway` owns the online Streamable HTTP & stdio MCP (`2025-03-26`) gateway, HS256 & OIDC/JWKS (`RS256`/`ES256`) / static stdio authenticators, per-principal & Redis distributed rate limiting, concurrency gating, content-free admin audit emission, zero-dependency Prometheus `/metrics` exposition, server-side & multi-replica HA (`FileStateCoordinator` / pure-Go RESP2 `RedisStateCoordinator`) scope/epoch manager, `/healthz`, `/metrics`, `/mcp`, and `/v1/admin/{refresh,revoke}` endpoints (must not import `internal/repository/local`).
- `internal/knowledge/primitive` owns the neutral Evidence-First retrieval, expansion, and traversal-path contract types, sentinel errors, and `primitive.Backend` interface (`Discover`/`Retrieve`/`Expand`) shared across `authorized`, `hybrid`, and `gateway` (must not import `hybrid`, `authorized`, `versioned`, `authz`, `gateway`, or `repository`).
- `internal/knowledge/hybrid` owns the pure-Go pointer-cached inverted-index scoped BM25 + FIFO-bounded pre-filtered Vector RRF + native Claim traversal `primitive.Backend` (must not import `internal/repository/local`).
- `internal/knowledge/versioned` owns pure-Go `ModeNative` immutable bundle builds (`Build`), projecting in-memory catalog graphs and publishing directly via `StageArtifacts` + locked `PublishArtifacts` CAS.
- `internal/knowledge/authorized` (and `authorized/fixture`) owns the fail-closed Evidence-First (`RetrieveEvidence`), citation (`OpenCitation`), and derived-artifact (`ReadDerivedArtifact`) authorization gateway, bounded parallel `BatchCheck` & per-hop Claim traversal, pointer-keyed bundle cache, and epoch-rotated & TTL-bounded `QueryCache` over `primitive.Backend`.
- `internal/authz` owns the OpenFGA 1.1 ReBAC model, local/OpenFGA clients, single-track structural Catalog tuple projection (`ProjectCatalogStructuralTuples`), stateful delta tuple reconciliation (`PlanStructuralTupleDelta` + `StructuralReconcileState`), atomic `AuthorizationRevision` publishing, and `EpochRevocationLifecycle`.
- `internal/catalog` owns pure in-memory deterministic source snapshots, graph bindings, and projection structures (must not import `os`, `syscall`, `golang.org/x/sys`, or `internal/repository`).
- `internal/repository` (`local`) owns workspace config, lightweight artifact pointer reads, atomic immutable artifact bundle staging/publication CAS, bundle GC (`PruneOldArtifactBundles`), and Git dirtiness inspection.
- `internal/protocol` contains stable artifact, graph-query, and security contract types.
- `internal/telemetry` owns the content-free closed-schema operational telemetry contract and JSONL sink.

## Rules

- **Trunk-Based Branch Management**: `main` is the only ongoing development branch (no `dev` branch or GitFlow). Develop in focused `feat/*`, `fix/*`, `refactor/*`, or `docs/*` branches targeting `main`. Cut releases by pushing a new `release/vMAJOR.MINOR.PATCH` branch from the exact verified `main` commit. Published `release/v*` branches and `v*` tags are permanent immutable archives — never delete, force-push, or append commits to them; fixes always merge to `main` first and cut a new version.
- Keep the CLI/service usable as a single pure-Go binary (`CGO_ENABLED=0`) and preserve package boundaries enforced by `tests/boundary/boundary_test.go` (including keeping `internal/agent`, `internal/knowledge/kag`, `adapters/`, `internal/tui`, `internal/runtime`, `internal/eino`, `tests/eino_tools`, `internal/catalog/projection_store.go`, `internal/authz/reconciliation.go`, `internal/protocol/protected_content.go`, and `internal/protocol/protected_query.go` removed, and keeping `internal/catalog` pure in-memory).
- Keep public knote artifacts and security contracts stable and fail closed.
- Keep generated artifacts deterministic and sorted so Git diffs stay readable.
