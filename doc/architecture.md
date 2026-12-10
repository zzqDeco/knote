# Architecture

`knote` is an online MCP-first permissioned knowledge foundation and local CLI control plane delivered as a single static Go binary (`CGO_ENABLED=0`):

1. `cmd/knote` dispatches CLI subcommands (`serve`, `build`, `retrieve`, `reconcile`, `revoke`, `status`, `tui`) while keeping legacy root flag compatibility, and wires storage, authorization, retrieval, and optional Eino runtime dependencies.
2. `internal/gateway` owns the online Streamable HTTP & stdio MCP (`2025-03-26`) server, per-request HS256 Bearer JWT and static stdio authenticators, strict-schema tool decoding, server-side `ScopeManager` (atomic revisions + epoch revocation/refresh), and `/healthz` + `/v1/admin/*` endpoints.
3. `internal/knowledge/authorized` owns the fail-closed pre-ranking authorization pipeline, paginated discovery past 100 resources, bounded per-hop Claim traversal, Evidence-First `RetrieveEvidence` API, manifest-fingerprint verified bundle caching, epoch-rotated `QueryCache`, citation re-verification, and derived-artifact access checks.
4. `internal/knowledge/hybrid` implements `kag.PrimitiveBackend` directly in Go over verified bundle files (ASCII/CJK-aware scoped BM25 with zero unauthorized corpus leakage, optional pre-filtered Vector RRF fusion, and native Go Claim traversal) so the default query hot path requires zero Python subprocesses.
5. `internal/authz` owns OpenFGA 1.1 ReBAC checks and batch checks, full structural Catalog tuple projection (`ProjectCatalogStructuralTuples`), Claim tuple reconciliation, transactional per-batch tuple writes, atomic revision publishing, and epoch revocation lifecycle gates.
6. `internal/catalog` owns deterministic source snapshots, reconciliation planning, graph bindings, and crash-safe cross-platform projection storage.
7. `internal/knowledge/versioned` owns versioned build/query/explain/eval/diff/commit/release/checkout orchestration and deterministic immutable bundle builds.
8. `internal/repository` defines workspace/session/version contracts; `internal/repository/local` implements them over atomic filesystem bundles and the Git CLI (`internal/repository/remote` remains an unimplemented skeleton).
9. `internal/tui`, `internal/runtime`, `internal/runtime/eino`, and `internal/eino/tools` implement the optional interactive Bubble Tea workbench and Eino ADK agent bridge.
10. `internal/knowledge/kag` and `adapters/kag` isolate the optional OpenSPG/KAG Python NDJSON subprocess bridge behind `knote`-owned artifact and security contracts.

## Dependency Flow

```mermaid
flowchart LR
  MCPClient["MCP Clients (HTTP / stdio)"] --> Gateway["internal/gateway"]
  CLI["CLI Subcommands (cmd/knote)"] --> Versioned["internal/knowledge/versioned"]
  CLI --> Authz["internal/authz"]
  CLI --> Gateway
  TUI["internal/tui (optional)"] --> Runtime["internal/runtime"]
  Runtime --> EinoRunner["internal/runtime/eino"]
  Runtime --> EinoTools["internal/eino/tools"]
  Runtime --> RepoIf["internal/repository interfaces"]
  EinoRunner --> EinoTools
  EinoTools --> Versioned
  EinoTools -. "permissioned" .-> Authorized["internal/knowledge/authorized"]
  Gateway --> Authorized
  Gateway --> Authz
  Authorized --> Authz
  Authorized --> Catalog["internal/catalog"]
  Authorized --> Hybrid["internal/knowledge/hybrid (default)"]
  Authorized -. "optional KAG plugin" .-> Kag["internal/knowledge/kag"]
  Versioned --> Catalog
  Versioned --> RepoIf
  Catalog --> RepoIf
  Versioned -. "optional KAG build" .-> Kag
  Kag --> Adapter["adapters/kag/knote_kag_adapter.py"]
  RepoIf -. "implemented by" .-> Local["internal/repository/local"]
  Local --> Artifacts["artifacts/bundles/ & .knote/"]
  Local --> Git["Git CLI"]
```

Package import invariants across `internal/tui`, `internal/runtime`, `internal/runtime/eino`, `internal/knowledge/versioned`, `internal/knowledge/hybrid`, and `internal/gateway` are continuously enforced by `tests/boundary/boundary_test.go`.

## Gateway And Identity Boundary

In online mode (`knote serve`), caller identity (`PrincipalClaims`) is extracted exclusively at the trusted transport boundary (HS256 Bearer JWT for Streamable HTTP, or configured OS/process identity for `--mcp-stdio`). `internal/gateway.ScopeManager` combines the authenticated caller claims with the server-side `BundleEvidenceLoader.CurrentAuthorizationScope` and active `AuthorizationRevision` to construct `protocol.AuthorizationContext` per request.

All MCP tool payloads (`knote_retrieve_evidence`, `knote_open_citation`, `knote_read_derived_artifact`, `knote_scope_status`) are decoded with `DisallowUnknownFields`, failing closed with `-32602` on unknown/smuggled fields and collapsing downstream authorization, existence, cache-epoch, or scope-drift failures to anti-oracle messages (`protected content is unavailable` / `citation is unavailable`).

## Knowledge Retrieval And KAG

`internal/knowledge/versioned` builds immutable, content-addressed artifact bundles (`documents.jsonl`, `chunks.jsonl`, `entities.jsonl`, `relations.jsonl`, `claims.jsonl`, `graph_bindings.jsonl`, `claim_bindings.jsonl`, `summaries.jsonl`, `projection.json`, `manifest.json`, `schema.yaml`, `build_report.md`) selected atomically via `artifacts/current.json`. Pure-Go `knote build` builds cold workspaces cleanly with zero Python or external LLM dependencies.

On the query hot path, `internal/knowledge/authorized.Service` executes:

1. **Paginated Discovery**: Calls `Discover` using monotonic `AfterResourceID` cursors up to 10,000 resources (breaking the legacy 100-resource ceiling) while detecting cross-page projection drift.
2. **Pre-Ranking Authorization**: Batch-checks discovered boundaries via `internal/authz` before ranking; failed OpenFGA checks fail closed and record `OutcomeFailed` in closed-schema telemetry rather than being misclassified as policy denials.
3. **Scoped Hybrid or Optional KAG Retrieval**: Calls `Retrieve` with only the pre-authorized `AllowedResources`. Default `hybrid.Engine` computes BM25 IDF/avgdl strictly over those allowed resources and runs optional pre-filtered vector RRF fusion in Go.
4. **Bounded Per-Hop Traversal**: Expands `claim_bindings.jsonl` up to configured depth/frontier budgets, checking every frontier and participating source/entity/claim boundary live against OpenFGA.
5. **Exact Load & Final Live Check**: Loads digest-verified content from the manifest-keyed `BundleEvidenceLoader` cache, performs the final higher-consistency check, and verifies cache epoch continuity before returning `EvidenceResult` (Evidence-First) or passing evidence to optional `Generate`.

When `--backend kag` is enabled, `internal/knowledge/kag` manages one-request Python subprocesses (`adapters/kag/knote_kag_adapter.py`) with isolated runner/guardian cleanup.

## Authorization, Structural Reconciliation, And Epoch Revocation

`internal/authz` binds the OpenFGA 1.1 schema (`organization`, `knowledge_base`, `document`, `entity`, `claim`) cleanly separated into two sync planes:

- **Structural Tuples** (`ProjectCatalogStructuralTuples` / `PlanStructuralTupleDelta`): Automatically derived from published Catalog projections (`organization`, `parent`, `source_document`, `subject`, `object`) and synced deterministically via `knote reconcile` with per-batch OpenFGA write timeouts.
- **Subject ACL Tuples** (`member`, `viewer`, `editor`, `restricted`): Managed independently by IdP/administrators so catalog rebuilds never overwrite human grants or restrictions.

`QueryCache` tracks per-resource invalidations within a monotonic `Epoch` generation (`maxInvalidations = 10_000`) and rotates epochs (`RotateEpoch`) when hitting the tombstone cap, refreshing scopes (`/v1/admin/refresh`), or revoking resources (`/v1/admin/revoke`), eliminating global 10k-revocation lockouts while failing closed all in-flight operations started in prior epochs.

## Local Repository, TUI, And Release Governance

`internal/repository/local` persists sessions (`0700`/`0600` on POSIX), config, evals, and atomic artifact bundles, using `git status --porcelain=v1 -z` for runtime-path-aware dirtiness detection. Optional Eino/TUI mode keeps `KNOTE_KAG_FAKE=1` purely in memory without mutating `.knote/config.yaml`, protects interactive mutations via runtime confirmation gates, and rejects unpermissioned `/eval`.

Repository branching follows Trunk-Based Development targeting `main`, with releases cut exclusively by pushing a new immutable `release/vMAJOR.MINOR.PATCH` branch from verified `main` (see `CONTRIBUTING.md`).
