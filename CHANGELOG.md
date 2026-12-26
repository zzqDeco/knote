# Changelog

This project follows semantic versioning. GitHub Releases remains the source of
truth for published tags and binary assets.

## [0.9.0] - 2026-12-27

### Added

- **Managed Transactional Control Plane & Content-Addressed ObjectStore (`internal/controlstore`, `internal/objectstore`)**:
  Added a pure-Go transactional DB control plane (`controlstore.Store`) with zero-dependency `EmbeddedStore`/`MemoryStore` (`--data-dir`) and production `pgx/v5` `PostgresStore` (`--db-url`), deterministic single-document graph/link/tuple-delta planning, dynamic forward/reverse `document_links` cross-document `Claim` resolution, authoritative ACL grant ledger with delete/move direct-ACL lifecycle safety, monotonic `catalog_revision`/`authz_epoch` changelog & revocation log, and OpenFGA outbox synchronization (#153).
  Added a content-addressed immutable blob data plane (`objectstore.Store`, `PutBytes`, `SliceVerifiedBlob`) with SHA-256 tamper-verified `LocalStore` and zero-SDK pure-Go AWS SigV4 `S3Store` supporting AWS S3, Aliyun OSS, MinIO, and Cloudflare R2 (#151).
- **Pure In-Memory Markdown Parser, Incremental MVCC Hybrid Engine & Tamper-Verified Catalog Loader (`internal/markdown`, `internal/knowledge/hybrid`, `internal/knowledge/authorized`)**:
  Extracted pure in-memory structure-aware Markdown parsing (`internal/markdown`, zero I/O/network imports) (#153), added Copy-on-Write incremental MVCC `hybrid.CatalogEngine` driven by `controlstore.LoadCatalogDelta` (#153), and added tamper-verified `authorized.CatalogEvidenceLoader` with per-batch `ContentDigest` `GetBlob` deduplication, `ListRevocationsSince`, `ActiveResourceIDs`, and `ResolveRevocationTargets` (#153, #155, #158).
- **Hierarchical Delegated OpenFGA 1.1 ReBAC & Online Permission Governance (`internal/authz`, `internal/knowledge/authorized`, `internal/gateway`)**:
  Extended `internal/authz/model/authorization.fga` with hierarchical delegated `admin`/`manager`/`can_manage` governance across `organization`, `group`, `knowledge_base`, acyclic 8-level `folder`..`folder_d8`, and `document` (`fga model test`: 13/13 scenarios, 104/104 assertions, `HasCycle == false`) (#152).
  Added online `PermissionManager` (`GetPermissions`, `UpdatePermissions`) with live `can_manage` enforcement, anti-oracle checks before `ErrLastOrganizationAdmin` (`409`) anti-lockout, MCP `knote_{get,update}_permissions`, and HTTP `GET|POST /v1/permissions` (#156).
- **Account-Aligned Online Document CRUD, Zero-Refresh Multi-Replica HA & Cross-Platform Remote Thin CLI (`internal/knowledge/authorized`, `internal/gateway`, `cmd/knote`)**:
  Added online `DocumentManager` (`ListDocuments`, `ReadDocument`, `PutDocument`, `DeleteDocument`, `MoveDocument`) with anti-oracle `can_view`/`can_edit`, optimistic concurrency (`If-Match` / `CreateOnly`), heading/line slicing, optional write-time chunk embeddings, and `--read-only` enforcement; auto-syncing `ScopeManager` (`AutoSyncScope` / `SyncNow`) with delete-then-recreate cache regrant; MCP `knote_{list,read,put,delete,move}_document`; HTTP `/v1/documents*`; online `knote serve` flags (`--data-dir`, `--db-url`, `--object-store`, `--tenant`, `--kb`, `--org`, `--bootstrap-admin`, `--read-only`); and cross-platform remote thin CLI (`knote doc`, `knote perm`, `knote sync`, plus remote `--endpoint`/`--token` on `knote retrieve` and `knote status`) (#155, #156).

### Fixed

- **Linear `O(d)` ReBAC Inheritance, Traversal `StreamedListObjects` Pushdown & HA Cluster Epoch Coupling (`internal/authz`, `internal/knowledge/authorized`, `internal/gateway`, `cmd/knote`)**:
  Decoupled `can_manage`, `scoped_editor`, and `scoped_viewer` into three non-interacting linear `O(d)` parent chains in `authorization.fga` and `LocalAuthorizer`, eliminating cubic `O(d^3)` OpenFGA dispatches while keeping identical Boolean truth tables and `HasCycle == false` (#158).
  Added opt-in `TraversalListObjectsThreshold` pushdown (enabled in `knote serve`) using parallel OpenFGA `StreamedListObjects` across traversal hops, live post-load `tr-final` gates, and `QueryCache` revalidation with fail-closed `BatchCheck` fallback on `Truncated`/`ErrUnsupported`, aligned production traversal hop bounds (`100`) with `RetrieveLimit` (`12`), and decoupled `StateCoordinator` `ClusterEpoch` from `controlstore` `ACLWatermark` when `AutoSyncScope` is enabled so multi-replica PostgreSQL + coordinator deployments propagate `/v1/admin/revoke` without epoch-regression lockouts (#158).
  Verified live on Aliyun ECS (`linux/amd64`, 2 vCPU / 1.7 GiB RAM, `PostgreSQL 17.12` + AWS SigV4-verified `S3Store` + live `OpenFGA v1.15.1` + 3 replicas incl. `--read-only` + `FileStateCoordinator`, static binary `13.05 MiB`): single-node `--data-dir` + `--mcp-stdio` + restart persistence `0.62s` (`11` tools); 120-doc `knote sync` `4.98s` (`24.1 docs/s`, repeat no-op `82.6 ms`, `861/861` SigV4 verified, `0` failures); 30 cross-replica `HIGHER_CONSISTENCY` queries `p50 = 153.69 ms` / `p95 = 234.39 ms` (`min = 98.4 ms`, 33x faster than pre-fix `p50 = 5,052 ms`); cross-replica write visibility `217.4 ms` / folder restriction revocation `405.8 ms`; replica RSS `23.1–27.7 MiB` (`openfga` `87.7 MiB`).

### Changed

- **Unix Server & Cross-Platform Thin CLI Platform Scope (`cmd/knote`, `.github/workflows/ci.yml`)**:
  Scoped `knote serve` to Linux/macOS (`!windows`) with a Windows stub (`serve_windows.go`), removed the `golang.org/x/sys` direct dependency (retaining strictly 3 direct Go dependencies: `github.com/openfga/go-sdk`, `github.com/jackc/pgx/v5`, and `gopkg.in/yaml.v3`), and cross-compiled Windows `amd64`/`arm64` remote CLI binaries in CI (#154).

### Removed

- **Legacy Offline Static Bundle Pipeline (`internal/knowledge/versioned`, `internal/repository`, `internal/catalog`, `internal/knowledge/authorized`, `internal/knowledge/hybrid`, `internal/authz`, `cmd/knote`, `tests/fixtures`)**:
  Removed all offline static bundle compilation packages, `BundleEvidenceLoader`, derived bundle loader, static `hybrid.Engine`, offline `authz` structural projection / YAML ACL sync / reconcile state, `knote build`/`reconcile`/`acl`, and `tests/fixtures`, permanently locking removals in `tests/boundary/boundary_test.go` (#157).

## [0.8.0] - 2026-12-26

### Added

- **Structure-Aware Markdown Compiler, Cross-Doc Claim Graph, Citation Metadata & Query Scoping (`internal/protocol`, `internal/knowledge/versioned`, `internal/knowledge/authorized`, `internal/gateway`, `cmd/knote`)**:
  Added pure-Go Markdown parsing (`internal/knowledge/versioned/markdown.go`) supporting YAML frontmatter (`title`, `depends_on`, `derived_from`, `supports`, `related_to`), heading hierarchy breadcrumbs (`H1 > H2 > H3`), fenced code-block protection, exact byte `span` & 1-indexed `line_span` on `protocol.Chunk`, full-chunk `Statement` entity indexing (removing 180-rune truncation), and deterministic Markdown link / `[[WikiLink]]` / frontmatter cross-document `Claim` & `Relation` graph extraction across `depends_on`, `derived_from`, `part_of`, `related_to`, and `supports` (#147).
  Added value-comparable `EvidenceMetadata` (`source_path`, `title`, `heading_path`, `span`, `line_span`) on authorized `EvidenceItem`s and fail-closed `top_k` / segment-boundary `path_prefix` scoping (enforced post-discovery for anti-oracle parity and isolated in `QueryCache` keys) across `authorized.Service`, MCP `knote_retrieve_evidence` (`-32602` on invalid parameters), and `knote retrieve --top-k / --path-prefix` (#147).
- **Acyclic 8-Level Folder ReBAC DAG, Declarative `knote acl` & Source-Path Revocation (`internal/authz`, `internal/knowledge/authorized`, `internal/gateway`, `cmd/knote`)**:
  Extended the OpenFGA 1.1 schema (`internal/authz/model/authorization.fga`) with a strictly acyclic 8-level stratified folder DAG (`knowledge_base -> folder -> folder_d2 -> ... -> folder_d8 -> document`, `MaxFolderDepth = 8`) so `TypeSystem.HasCycle` stays `false` and OpenFGA `StreamedListObjects` remains on the `O(authorized)` `ReverseExpand` fast path without hitting default `listObjects-deadline` truncation, with transparent `CanonicalFolderObject` mapping, `LocalAuthorizer` evaluation/`ListObjects`, and nested structural projection in `ProjectCatalogStructuralTuples` while keeping flat top-level `sources/` compatibility (#148, #149).
  Added declarative workspace ACL compilation and stateful delta sync (`knote acl` over `.knote/acl.yaml` + `.knote/openfga_acl_state.json`, strictly forbidding structural relations and validating folder/document existence against the published Catalog projection), plus workspace source-path & folder-prefix revocation (`BundleEvidenceLoader.ResolveRevocationTargets`, `POST /v1/admin/revoke` `source_paths`, and `knote revoke --source`) (#148).

### Changed

- **Direct In-Memory Catalog Projection & Atomic Bundle CAS (`internal/catalog`, `internal/knowledge/versioned`, `internal/repository/local`)**:
  Replaced filesystem `ProjectionStore` WAL/journals (`.knote/projections`) and flat `v1` artifact exports with pure in-memory Catalog graph projection and direct `StageArtifacts` + locked `PublishArtifacts` CAS, cutting Aliyun ECS 600-doc cold/incremental builds from `15.6s`/`122.5s` (`v0.7.0`) to `1.0s`/`3.0s` (15.4x–40.4x faster) and shrinking workspace disk usage by 89.9% (`181.1 MB` → `18.3 MB`, `0` projection journals) while reducing static `linux/amd64` binary size to `13.32 MiB` (#145).

### Removed

- **Unused Legacy Reconciliation, Projection WAL & TUI/Inner-LLM Surfaces (`internal/authz`, `internal/catalog`, `internal/protocol`, `internal/knowledge`, `internal/repository`)**:
  Removed the unused `TupleReconciler` / Claim-only reconciliation track (`internal/authz/reconciliation.go`), `ProjectionStore` filesystem journal layer (`internal/catalog/projection_store.go`), flat `v1` artifact exports, and legacy TUI replay / inner-LLM generation contracts (`internal/protocol/protected_content.go`, `internal/protocol/protected_query.go`), trimming over `12,700` net lines across `#144`–`#149` while preserving strictly 3 direct external dependencies in `go.mod` (#144, #145, #146).

## [0.7.0] - 2026-12-25

### Added

- **Multi-Replica HA State Coordination & Distributed Rate Limiting (`internal/gateway`, `cmd/knote/serve.go`)**:
  Added pluggable, content-free `StateCoordinator` and `DistributedRateLimiter`
  contracts (`ClusterState` v1 with monotonic `cluster_epoch`, canonical
  `retired_resources`, and bounded 64-epoch `recent_revocations`, documented in
  `doc/adr/0008-multi-replica-state-coordination.md`) with two zero-new-dependency
  implementations: `FileStateCoordinator` (`KNOTE_CLUSTER_STATE_PATH`) using
  cross-platform OS file locks and atomic temp-sync-replace writes, and a
  pure-Go stdlib RESP2 `RedisStateCoordinator` (`KNOTE_CLUSTER_REDIS_URL`,
  supporting `redis://` / `rediss://`, `AUTH`, `SELECT`, optimistic
  `WATCH`/`MULTI`/`EXEC` CAS, and SHA-256-keyed `INCR`/`PEXPIRE` distributed
  rate limiting) (#142).
- **Zero-Dependency Prometheus `/metrics` & Distroless Docker Packaging (`internal/gateway`, `cmd/knote`, `Dockerfile`, `docker-compose.yml`)**:
  Added closed-cardinality, content-free Prometheus `0.0.4` exposition at
  `GET /metrics` (`--enable-metrics`, optional `KNOTE_METRICS_TOKEN`, and
  `(*Metrics).TelemetrySink()` bridge for authorized pipeline stages & OpenFGA
  `BatchCheck` counts), plus multi-stage distroless `Dockerfile`,
  `.dockerignore`, and sidecar `docker-compose.yml` (#141).

### Changed

- **Batched Projection Receipts, Incremental Chunk Reuse & Journal GC (`internal/catalog`, `internal/knowledge/versioned`, `internal/repository/local`)**:
  Added `(*catalog.ProjectionStore).ExecuteBatch` persisting all operation
  receipts in a single atomic `results/batch_receipts.json` file (cutting
  600-doc Aliyun ECS builds from `140.8s`/`223.8s` to `16.3s`/`16.8s` while
  keeping `Execute` backward-compatible and fail-closed), added deterministic
  `ContentDigest` document chunk reuse across rebuilds, and extended
  `PruneOldArtifactBundles` to prune obsolete `.knote/projections/by-base/`
  journals under publication lock (cutting 120-doc 4-build workspace footprint
  from `164.0 MB` to `90.7 MB`) (#140).

### Removed

- **Legacy Dead Session & TUI Event Contracts (`internal/protocol`, `internal/repository`)**:
  Removed unused `internal/repository/local/session.go`,
  `internal/protocol/session_authorization*.go`, `Sessions`,
  `PermissionedSessions`, `RebindablePermissionedSessions`, `SessionSummary`,
  and legacy `Event*`/`SessionInfo`/`Task*`/`Permission*`/`Confirm*` contracts
  (`-1,614` lines) while preserving `ProtectedContentBinding` and
  `.knote/config.yaml` (#139).

## [0.6.0] - 2026-12-24

### Added

- **OpenFGA `StreamedListObjects` Pre-Ranking Pushdown (`internal/authz`, `internal/knowledge/authorized`)**:
  Added `authz.ObjectLister` (`OpenFGAAuthorizer.ListObjects` and
  `LocalAuthorizer.ListObjects`) and wired discovery pushdown when unique
  OpenFGA objects for a pushdown-eligible type (`document`, `entity`, `claim`)
  exceed `MaxBatchChecks` (`50`), reducing discovery checks to a single
  streaming RPC per type with fail-closed fallback to parallel `BatchCheck` only
  on `Truncated` or `ErrUnsupported` (`404`/`501`) (#137).
- **Offline `embeddings.jsonl` Persistence & Hybrid Vector RRF (`internal/protocol`, `internal/repository`, `internal/knowledge/hybrid`, `internal/knowledge/versioned`, `cmd/knote`)**:
  Added content-addressed `embeddings.jsonl` bundle persistence with incremental
  `ContentDigest` reuse across rebuilds, pure-Go stdlib `OpenAICompatibleEmbedder`,
  and `BundleVectorScorer` wired into `knote build` (`--no-embed`),
  `knote serve`, and `knote retrieve` (`KNOTE_EMBEDDING_ENDPOINT`,
  `KNOTE_EMBEDDING_MODEL`, `KNOTE_EMBEDDING_API_KEY`, `KNOTE_EMBEDDING_TIMEOUT`,
  `KNOTE_EMBEDDING_BATCH_SIZE`) (#138).

### Fixed

- **Recoverable `TupleReconciler` Post-Write Publish Failures (`internal/authz`, `internal/telemetry`)**:
  Added `CompensatingRevocationLifecycle`, `FileReconciliationRecoveryStore`,
  and `OutcomeCompensated` / `OutcomePendingRecovery` so post-write `Commit` or
  `Publish` failures either cleanly compensate OpenFGA and pre-transition
  visibility or persist an atomic recovery record that blocks divergent plans
  fail-closed (`ErrReconciliationPending`) and converges on retry (#135).

### Changed

- **Neutral Retrieval Contract (`internal/knowledge/primitive`, `internal/knowledge/versioned`)**:
  Extracted neutral `primitive.Backend` and contract types out of legacy KAG
  code and standardized pure-Go `ModeNative` builds (#133).
- **Documentation & Licensing (`README.md`, `README_CN.md`, `LICENSE`)**:
  Overhauled bilingual documentation for the online MCP-first gateway, adopted
  `FSL-1.1-MIT`, and consolidated repository docs (#131, #132).

### Removed

- **KAG / Python Adapter Runtime & Legacy TUI / Eino Runtime**:
  Removed `internal/knowledge/kag`, `adapters/`, `internal/tui`,
  `internal/runtime`, `internal/eino`, and `tests/eino_tools` (documented in
  `doc/adr/0007-remove-tui-and-eino-runtime.md`), trimming `go.mod` to 3 direct
  external dependencies (`github.com/openfga/go-sdk`, `gopkg.in/yaml.v3`,
  `golang.org/x/sys`) and cutting the static `linux/amd64` binary by 64.3% to
  `13.13 MiB` (#134, #136).

## [0.5.0] - 2026-12-12

### Added

- **OIDC / JWKS Gateway Authentication (`internal/gateway`)**: Added pure-Go
  stdlib `JWKSJWTAuthenticator` (`KNOTE_MCP_JWKS_URL`, mutually exclusive with
  `KNOTE_MCP_JWT_SECRET`), supporting `RS256` and RFC 7515 `r||s` `ES256`
  signatures, coalesced JWKS refresh on unknown `kid` with refresh cooldown,
  HTTPS enforcement for non-loopback hosts, and `iss`/`aud`/`exp`/`nbf` checks.
- **Gateway Abuse Protection & Admin Audit (`internal/gateway`, `cmd/knote/serve.go`)**:
  Added bounded LRU per-principal token-bucket rate limiting (`PrincipalRateLimiter`,
  `--rate-limit-rpm`, default `300`, returning HTTP `429` with `Retry-After`),
  bounded HTTP request concurrency (`--max-concurrent`, default `64`, returning
  HTTP `503`), and content-free structured JSONL audit logging for `/v1/admin/*`
  (`AdminAuditEvent`, `KNOTE_ADMIN_AUDIT_PATH`).
- **Stateful Structural OpenFGA Delta Deletes (`internal/authz`, `cmd/knote`)**:
  Added cross-platform atomic `authz.StructuralReconcileState` persistence
  (default `<workspace>/.knote/openfga_structural_state.json`) so `knote reconcile`
  computes and applies real OpenFGA tuple deletions across builds (`writes_count`,
  `deletes_count`, `--full`, `--state-file`).
- **Artifact Bundle Retention / GC (`internal/repository/local`, `cmd/knote`)**:
  Added publication-lock-serialized `(*local.Store).PruneOldArtifactBundles`
  wired into `knote build --retain-bundles` (default `5`), pruning stale bundles
  while always preserving the actively selected bundle.

### Changed

- **O(1) Pointer-Keyed Bundle & Hybrid Caches (`internal/repository`, `internal/knowledge/authorized`, `internal/knowledge/hybrid`)**:
  Added `repository.SelectedArtifactPointerReader` (`ReadCurrentArtifactPointer`)
  so warm reads in `BundleEvidenceLoader` and `hybrid.Engine` validate only the
  lightweight `artifacts/current.json` pointer before reusing in-memory verified
  indexes with fail-closed dual-pointer drift checks.
- **Scoped BM25 Inverted Index (`internal/knowledge/hybrid`)**: Pre-built
  per-bundle inverted-index postings once per selected bundle so
  `scoreScopedBM25` scores only documents matching query terms without scanning
  unrelated corpus documents while preserving zero unauthorized IDF leakage.
- **Traversal & Check Scale Ceilings (`internal/protocol`, `cmd/knote`, `adapters/kag`, `internal/knowledge/authorized`)**:
  Raised `MaxGraphTotalResources` to `10_000` and `MaxGraphBatchChecks` to `512`
  across Go (`protocol/graph_query.go`, `productionTraversalConfig()`) and Python
  (`adapters/kag/knote_kag_adapter.py`), and enabled bounded parallel OpenFGA
  `BatchCheck` (`TraversalConfig.BatchCheckConcurrency = 4`).
- **TTL-Bounded `RetrieveEvidence` Caching (`internal/knowledge/authorized`)**:
  Extended `QueryCache` to cache authorized `RetrieveEvidence` results for `15s`
  while keeping live `HIGHER_CONSISTENCY` boundary revalidation and immediate
  epoch/resource revocation invalidation.
- **Bounded Vector Scorer (`internal/knowledge/hybrid`)**: Replaced unbounded
  cache growth in `EmbeddingVectorScorer` with a FIFO-bounded `10,000`-entry cap
  and added `Precompute` for offline/startup document vector warm-up.

## [0.4.1] - 2026-12-11

### Fixed

- **Authorized Supporting Chunk Delivery in Evidence-First & Citations**: Added
  `supporting_evidence` to `protocol.EvidencePackage` (`ValidateFor` +
  `NewProtectedContentBinding`), resolved authorized backing `ResourceChunk`
  items (narrowed to the traversal seed Statement's matched chunks for
  multi-chunk documents) inside `internal/knowledge/authorized`, preserved
  them across `QueryCache` revalidation and `knote_open_citation`, and wired
  `internal/gateway` and `knote retrieve` so body-only queries on `# H1`
  Markdown documents return full matching chunk excerpts alongside the
  terminal Document Entity title without relaxing zero-trust boundaries.

## [0.4.0] - 2026-12-10

### Added

- **Online MCP-First Gateway (`internal/gateway`, `knote serve`)**: Streamable
  HTTP (`POST /mcp`, MCP `2025-03-26`), `--mcp-stdio` local transport, pure-Go
  HS256 Bearer JWT & static stdio authenticators, `GET /healthz`, and admin
  `POST /v1/admin/refresh` and `POST /v1/admin/revoke` endpoints.
- **Evidence-First External Contract**: Exposed `knote_retrieve_evidence`,
  `knote_open_citation`, `knote_read_derived_artifact`, and `knote_scope_status`
  over MCP, backed by `(*authorized.Service).RetrieveEvidence` with zero inner
  LLM calls on the retrieval hot path and strict `DisallowUnknownFields`
  parameter decoding.
- **Pure-Go Local Hybrid Retrieval Engine (`internal/knowledge/hybrid`)**:
  Implemented `kag.PrimitiveBackend` directly in Go using ASCII/CJK-aware
  scoped BM25 (statistics computed strictly inside pre-authorized resources),
  optional pre-filtered Vector RRF fusion, and native Go `claim_bindings.jsonl`
  traversal, eliminating Python subprocesses on the default query path.
- **Local CLI Control Plane (`cmd/knote`)**: Added `knote serve`, `knote build`
  (zero-Python cold-workspace build by default), `knote retrieve`,
  `knote reconcile`, `knote revoke`, `knote status`, `knote tui`, and
  `knote version` subcommands while preserving legacy root flags.
- **Full Structural OpenFGA Projection (`internal/authz`)**: Added
  `ProjectCatalogStructuralTuples` and `PlanStructuralTupleDelta` covering
  `knowledge_base`, `document`, `entity`, and `claim` structural edges without
  touching human/IdP ACL grants.
- **Scale & Resilience Upgrades**: Paginated `discover` past the 100-resource
  ceiling (`after_resource_id` cursor up to 10,000 resources), manifest-keyed
  verified bundle caching (`BundleEvidenceLoader`), and Epoch generation
  rotation (`QueryCache.RotateEpoch`) replacing the 10,000-tombstone permanent
  kill-switch.
- **Trunk-Based Release Governance**: Standardized single ongoing `main`
  branch (`CONTRIBUTING.md`, `ci.yml`) and immutable `release/vMAJOR.MINOR.PATCH`
  archive release pipeline (`release.yml`).

### Changed

- Default permissioned retrieval backend in `knote serve` / `knote retrieve` is
  pure-Go `hybrid` (`KNOTE_PERMISSIONED_BACKEND=hybrid`); OpenSPG/KAG
  (`--backend kag`) remains available as an optional plugin.
- `OpenFGAAuthorizer.ApplyTupleChanges` now applies `Timeout` per transactional
  write batch under the parent context deadline rather than sharing a single
  timeout across all batches.

### Fixed

- Decoupled runtime `KNOTE_KAG_FAKE=1` override from persisting `kag.fake: true`
  into `.knote/config.yaml`.
- Switched `gitClient.Dirty` to `git status --porcelain=v1 -z`, fixing leading
  space truncation and rename detection.
- Updated `kag.Client` Python discovery to prefer `KNOTE_PYTHON` ->
  `exec.LookPath("python3")` -> `/usr/bin/python3`.
- Fixed Bubble Tea composer key forwarding, confirmation modal scrolling/`ctrl+c`,
  dynamic capability-aware Eino System Prompts, and OpenFGA traversal outage
  telemetry classification (`OutcomeFailed` vs `OutcomeDenied`).
- Guarded POSIX file-mode test assertions in `internal/repository/local` for
  Windows compatibility.

### Security

- Gateway request `AuthorizationContext` is constructed solely server-side from
  verified JWT/stdio identity claims and the active bundle scope; tool JSON
  cannot override tenant, knowledge base, principal, or watermarks.
- Anti-oracle error collapsing (`protected content is unavailable` /
  `citation is unavailable`), constant-time JWT HMAC & admin Bearer verification,
  exact `Origin` allowlisting, and atomic scope/epoch invalidation across
  concurrent multi-user requests.

### Known limitations

- HTTP gateway authentication currently uses symmetric HS256 JWT (`KNOTE_MCP_JWT_SECRET`);
  asymmetric OIDC/JWKS verification and durable external `RevisionStore` backends
  (Postgres/Redis) are planned next.
- Permissioned multi-persona `/eval` and remote GitOps `internal/repository/remote`
  remain deferred to a subsequent release.

## [0.3.1] - 2026-07-16

### Fixed

- Refreshed the real permissioned authorization scope after a successful
  `/build` or `/checkout`, so later queries use the newly selected projection
  without requiring a process restart.

### Security

- Scope-changing side effects now publish a new authorization revision epoch
  and invalidate reads that began against the previous projection.
- A scope-refresh failure discards success events and fails closed without
  exposing the underlying authorization error.

## [0.3.0] - 2026-07-16

### Added

- Opt-in real permissioned CLI composition with strict startup validation for
  the selected artifact bundle, OpenFGA identity, and operator provider.
- Catalog Claim tuple reconciliation, revision tracking, and revocation-safe
  authorization lifecycle handling.
- Protected tool, assistant, session, diff, and derived-artifact surfaces.
- Content-free operational telemetry with a closed schema and sink-failure
  isolation.
- Deterministic built-binary PTY acceptance for allow, deny, empty result,
  resume, revocation, telemetry, provider, and authorization-backend cases.

### Changed

- Real permissioned requests fail closed without falling back to legacy KAG
  query or explain paths.
- Release verification now runs the same built binary used for version-stamping
  checks through the permissioned acceptance suite.
- English and Chinese operator documentation now describe the same opt-in
  runtime and no-disclosure troubleshooting boundary.

### Security

- Evidence is loaded only from the verified selected bundle and is authorized
  before ranking, traversal, generation, citation, cache reuse, and replay.
- Claim traversal validates every participating resource and tuple against the
  current authorization revision.
- Telemetry excludes content, identifiers, paths, prompts, error text,
  endpoints, and secrets.

### Known limitations

- Permissioned mode is opt-in rather than default-on.
- `/eval` remains unavailable because the legacy explain dependency is outside
  the authorized evidence boundary.
- The credential-free release gates supplement, but do not replace, operator
  validation against disposable OpenFGA/OpenSPG and local Eino environments.

## [0.2.1] - 2026-07-15

- Included KAG adapters in Windows release archives.
- Hardened verified-tag release publication and asset checks.

[0.4.0]: https://github.com/zzqDeco/knote/compare/v0.3.1...v0.4.0
[0.3.1]: https://github.com/zzqDeco/knote/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/zzqDeco/knote/compare/v0.2.1...v0.3.0
[0.2.1]: https://github.com/zzqDeco/knote/releases/tag/v0.2.1
