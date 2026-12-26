# Architecture

`knote` is an online MCP-first permissioned knowledge foundation and local CLI control plane delivered as a single static Go binary (`CGO_ENABLED=0`):

1. `cmd/knote` dispatches CLI subcommands (`serve`, `build`, `retrieve`, `reconcile`, `acl`, `revoke`, `status`, `version`) while keeping `--version` / `--help` root compatibility, and wires storage, authorization, retrieval, and gateway dependencies.
2. `internal/gateway` owns the online Streamable HTTP & stdio MCP (`2025-03-26`) server, per-request HS256 Bearer JWT, OIDC/JWKS (`RS256` / `ES256`) and static stdio authenticators, bounded per-principal & Redis distributed rate limiting (`PrincipalRateLimiter` / `DistributedRateLimiter`), HTTP concurrency gating, strict-schema tool decoding, server-side & multi-replica HA `ScopeManager` (`FileStateCoordinator` / pure-Go stdlib RESP2 `RedisStateCoordinator`, atomic revisions + epoch revocation/refresh with `source_paths` prefix resolution), content-free admin audit emission (`AdminAuditEvent`), zero-dependency Prometheus `/metrics` exposition (`Metrics` + `TelemetrySink()`), and `/healthz` + `/metrics` + `/v1/admin/*` endpoints.
3. `internal/knowledge/primitive` defines the neutral Evidence-First retrieval, expansion, and traversal-path contract (`primitive.Backend` with `Discover`/`Retrieve`/`Expand`, error sentinels, and request/result/path types) shared across `authorized`, `hybrid`, and `gateway`.
4. `internal/knowledge/authorized` owns the fail-closed pre-ranking authorization pipeline, paginated discovery up to 10,000 resources, parallel OpenFGA `BatchCheck`, bounded per-hop Claim traversal across `depends_on`/`derived_from`/`part_of`/`related_to`/`supports`, Evidence-First `RetrieveEvidence` API (with anti-oracle post-discovery `path_prefix` scoping, `top_k` capping, and human-readable `EvidenceMetadata`), pointer-keyed O(1) manifest-verified bundle caching + source-path revocation expansion (`ResolveRevocationTargets`), epoch-rotated & TTL-bounded `QueryCache`, citation re-verification (`OpenCitation`), and derived-artifact access checks (`ReadDerivedArtifact`).
5. `internal/knowledge/hybrid` implements `primitive.Backend` directly in Go over verified bundle files (ASCII/CJK-aware pre-indexed inverted BM25 with zero unauthorized corpus leakage, pure-Go OpenAI-compatible HTTP embedder & verified bundle `embeddings.jsonl` preloading with FIFO-bounded optional pre-filtered Vector RRF fusion, O(1) pointer-keyed snapshot caching, and native Go Claim traversal).
6. `internal/authz` owns OpenFGA 1.1 ReBAC checks and batch checks (including an acyclic 8-level `folder`..`folder_d8` DAG that preserves OpenFGA `ReverseExpand` `StreamedListObjects`), single-track structural Catalog tuple projection (`ProjectCatalogStructuralTuples`), stateful delta tuple reconciliation (`PlanStructuralTupleDelta` + `StructuralReconcileState`), declarative workspace ACL compilation & delta sync (`CompileACLPolicyTuples` + `PlanACLTupleDelta` + `ACLReconcileState` over `.knote/acl.yaml`), transactional per-batch tuple writes, atomic `AuthorizationRevision` publishing, and `EpochRevocationLifecycle`.
7. `internal/catalog` owns pure in-memory deterministic source snapshots, graph bindings, and projection structures (no filesystem WAL or repository dependency).
8. `internal/knowledge/versioned` owns pure-Go `ModeNative` immutable bundle builds (`Build`), including structure-aware Markdown parsing (YAML frontmatter, heading paths, code-fence protection, exact byte/line spans, full-chunk `Statement` indexing, and cross-document Markdown/WikiLink `Claim` & `Relation` extraction), projecting in-memory catalog graphs and publishing directly via `StageArtifacts` + locked `PublishArtifacts` CAS.
9. `internal/repository` defines workspace and immutable bundle contracts (including `SelectedArtifactPointerReader`); `internal/repository/local` implements them over atomic filesystem bundles, bundle GC (`PruneOldArtifactBundles`), and Git status dirtiness checks.

## Dependency Flow

```mermaid
flowchart LR
  MCPClient["MCP Clients (HTTP / stdio)"] --> Gateway["internal/gateway"]
  CLI["CLI Subcommands (cmd/knote)"] --> Versioned["internal/knowledge/versioned"]
  CLI --> Authz["internal/authz"]
  CLI --> Gateway
  CLI --> Hybrid
  CLI --> Authorized["internal/knowledge/authorized"]
  Gateway --> Authorized
  Gateway --> Authz
  Gateway --> Primitive["internal/knowledge/primitive"]
  Authorized --> Authz
  Authorized --> Catalog["internal/catalog"]
  Authorized --> Primitive
  Hybrid["internal/knowledge/hybrid"] --> Primitive
  Versioned --> Catalog
  Versioned --> RepoIf["internal/repository interfaces"]
  RepoIf -. "implemented by" .-> Local["internal/repository/local"]
  Local --> Artifacts["artifacts/bundles/ & .knote/"]
  Local --> Git["Git CLI"]
```

Package import invariants across `internal/catalog`, `internal/knowledge/primitive`, `internal/knowledge/versioned`, `internal/knowledge/hybrid`, `internal/knowledge/authorized`, `internal/knowledge/authorized/fixture`, and `internal/gateway` (plus permanent removal of legacy `internal/agent`, `internal/knowledge/kag`, `adapters/`, `internal/tui`, `internal/runtime`, `internal/eino`, `tests/eino_tools`, `internal/catalog/projection_store.go`, `internal/authz/reconciliation.go`, `internal/protocol/protected_content.go`, and `internal/protocol/protected_query.go`) are continuously enforced by `tests/boundary/boundary_test.go`.

## Gateway And Identity Boundary

In online mode (`knote serve`), caller identity (`PrincipalClaims`) is extracted exclusively at the trusted transport boundary (HS256 or OIDC/JWKS `RS256`/`ES256` Bearer JWT for Streamable HTTP, or configured OS/process identity for `--mcp-stdio`). HTTP requests are also guarded by optional `Origin` allowlisting, bounded concurrency admission (`--max-concurrent`, `503`), and LRU-bounded per-principal (or Redis-backed distributed when `KNOTE_CLUSTER_REDIS_URL` is configured) rate limiting (`--rate-limit-rpm`, `429` + `Retry-After`, failing closed with `503` if Redis is unreachable). `internal/gateway.ScopeManager` combines the authenticated caller claims with the server-side `BundleEvidenceLoader.CurrentAuthorizationScope` and active `AuthorizationRevision` (optionally synchronized across replicas via `FileStateCoordinator` / `RedisStateCoordinator`, see `doc/adr/0008-multi-replica-state-coordination.md`) to construct `protocol.AuthorizationContext` per request, while optional `KNOTE_ADMIN_AUDIT_PATH` logs content-free `/v1/admin/{refresh,revoke}` actions.

All MCP tool payloads (`knote_retrieve_evidence`, `knote_open_citation`, `knote_read_derived_artifact`, `knote_scope_status`) are decoded with `DisallowUnknownFields`, failing closed with `-32602` on unknown/smuggled fields and collapsing downstream authorization, existence, cache-epoch, or scope-drift failures to anti-oracle messages (`protected content is unavailable` / `citation is unavailable`).

## Knowledge Retrieval And Bundle Builds

`internal/knowledge/versioned` builds immutable, content-addressed artifact bundles (`documents.jsonl`, `chunks.jsonl`, `entities.jsonl`, `relations.jsonl`, `claims.jsonl`, `graph_bindings.jsonl`, `claim_bindings.jsonl`, `summaries.jsonl`, `projection.json`, `manifest.json`, `schema.yaml`, `build_report.md`, plus optional `embeddings.jsonl` when `KNOTE_EMBEDDING_ENDPOINT` is configured) directly from pure in-memory `catalog.Projection` state and publishes them atomically via `StageArtifacts` + locked `PublishArtifacts` CAS on `artifacts/current.json`, with `knote build --retain-bundles` (default `5`) pruning stale bundles under publication lock. Pure-Go `knote build` runs via `versioned.ModeNative`, builds cold workspaces cleanly with zero Python or external LLM dependencies by default, and incrementally reuses unchanged content-digest vectors across rebuilds when offline embedding generation is enabled.

On the query hot path, `internal/knowledge/authorized.Service` executes:

1. **Pointer-Keyed Cache & Bounded Evidence Reuse**: `BundleEvidenceLoader` and `hybrid.Engine` validate the lightweight `artifacts/current.json` pointer (`SelectedArtifactPointerReader`) before reusing verified in-memory indexes with fail-closed dual-pointer drift checks. Authorized `RetrieveEvidence` results can also be reused up to a `15s` TTL in `QueryCache` with live `HIGHER_CONSISTENCY` boundary revalidation and immediate epoch/resource revocation invalidation.
2. **Paginated Discovery & Pre-Ranking Authorization Pushdown**: Calls `Discover` using monotonic `AfterResourceID` cursors up to 10,000 resources (`MaxGraphTotalResources`). When the `Authorizer` implements `authz.ObjectLister` and unique OpenFGA objects of a pushdown-eligible type (`document`, `entity`, `claim`) exceed `MaxBatchChecks` (`50`), discovery pushes pre-ranking authorization to OpenFGA `StreamedListObjects` in a single streaming RPC per type (falling back safely to parallel `BatchCheck` only on `Truncated` or HTTP `404`/`501` `ErrUnsupported`, and failing closed immediately with `OutcomeFailed` on any transport, auth, model-mismatch, or malformed-stream error). All traversal hops and the final evidence gate still execute live `HIGHER_CONSISTENCY` `BatchCheck` checks.
3. **Scoped Pure-Go Hybrid Retrieval**: Calls `Retrieve` with only the pre-authorized `AllowedResources`. `hybrid.Engine` evaluates pre-built inverted-index BM25 postings strictly over those allowed resources and, when an embedding endpoint is configured (`KNOTE_EMBEDDING_ENDPOINT` / `KNOTE_EMBEDDING_MODEL`), loads verified precomputed unit vectors directly from the bundle's `embeddings.jsonl` (requiring only one query embedding RPC, failing closed on model mismatch, and falling back to its FIFO-bounded `10,000`-entry cache only for missing digests) to fuse BM25 + Cosine RRF strictly inside `AllowedResources`.
4. **Bounded Per-Hop Traversal**: Expands `claim_bindings.jsonl` up to configured depth/frontier budgets, checking every frontier and participating source/entity/claim boundary live against OpenFGA.
5. **Exact Load & Final Live Check**: Loads digest-verified content from `BundleEvidenceLoader`, resolves seed-narrowed `supporting_evidence` chunks, performs the final higher-consistency check, and verifies cache epoch continuity before returning the digest-verified `EvidenceResult` (Evidence-First).

## Authorization, Structural Reconciliation, And Epoch Revocation

`internal/authz` binds the OpenFGA 1.1 schema (`organization`, `knowledge_base`, acyclic 8-level `folder`..`folder_d8` DAG, `document`, `entity`, `claim`) cleanly separated into two sync planes:

- **Structural Tuples** (`ProjectCatalogStructuralTuples` / `PlanStructuralTupleDelta`): Automatically derived from published Catalog projections (`organization`, `parent` across `knowledge_base -> folder -> folder_d2 -> ... -> folder_d8 -> document`, `source_document`, `subject`, `object`) and synced deterministically via `knote reconcile` with per-batch OpenFGA write timeouts and atomic local delta state (`<workspace>/.knote/openfga_structural_state.json`) so removed resources trigger real tuple deletions (`--full` overrides saved state). Top-level files under `sources/` keep `knowledge_base` as their direct parent; stratifying folder depths (`MaxFolderDepth = 8`) keeps OpenFGA `TypeSystem.HasCycle == false` so `StreamedListObjects` stays on the `ReverseExpand` fast path.
- **Subject ACL Tuples** (`member`, `viewer`, `editor`, `restricted`): Managed independently either by external IdP automation or declaratively in Git via `<workspace>/.knote/acl.yaml` and `knote acl` (`CompileACLPolicyTuples` / `PlanACLTupleDelta` with atomic delta state at `.knote/openfga_acl_state.json`), strictly rejecting structural relations and unknown folders/documents so catalog rebuilds never overwrite human grants and ACL syncs never touch structural edges.

`QueryCache` tracks per-resource invalidations within a monotonic `Epoch` generation (`maxInvalidations = 10_000`) and rotates epochs (`RotateEpoch`) when hitting the tombstone cap, refreshing scopes (`/v1/admin/refresh`), or revoking resources by explicit `resource_ids` or workspace `source_paths` / folder prefixes (`/v1/admin/revoke`, `knote revoke --source ...`), eliminating global 10k-revocation lockouts while failing closed all in-flight operations started in prior epochs.

## Local Repository And Release Governance

`internal/repository/local` persists workspace config and atomic immutable artifact bundles (`0700`/`0600` on POSIX where applicable), using `git status --porcelain=v1 -z` for runtime-path-aware dirtiness detection. Offline CLI testing (`knote retrieve --fake` or `KNOTE_FAKE=1`) runs purely in memory via `fixture.NewFakeBackend()` without mutating workspace files.

Repository branching follows Trunk-Based Development targeting `main`, with releases cut exclusively by pushing a new immutable `release/vMAJOR.MINOR.PATCH` branch from verified `main` (see `CONTRIBUTING.md`).
