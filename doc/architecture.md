# Architecture

`knote` is a self-contained, online MCP-first permissioned knowledge foundation delivered as a single static Go binary (`CGO_ENABLED=0`) with a DB Control Plane + Content-Addressed ObjectStore Data Plane architecture:

1. `cmd/knote` dispatches the online server (`serve` on Linux/macOS with multi-KB `kb_manager.go` and optional scheduled Blob GC; Windows stub in `serve_windows.go`) and cross-platform remote thin CLI (`doc`, `kb`, `perm`, `sync`, `retrieve`, `status`, `revoke`, `gc`, `version`) while keeping `--version` / `--help` root compatibility, and wires storage, authorization, hybrid retrieval, and gateway dependencies.
2. `internal/gateway` owns the online Streamable HTTP & stdio MCP (`2025-03-26`) server, multi-KB `KBResolver` routing (`?kb=`, `X-Knote-KB`, tool arg `kb`), HS256 Bearer JWT / OIDC JWKS (`RS256`, `ES256`) / static stdio authenticators, bounded per-principal & Redis distributed rate limiting, HTTP concurrency gating, strict-schema tool decoding, auto-syncing (`AutoSyncScope` / `SyncNow`) & multi-replica HA (`FileStateCoordinator` / pure-Go RESP2 `RedisStateCoordinator`) `ScopeManager`, content-free admin audit logs, zero-dependency Prometheus `/metrics` exposition (including outbox backlog & Blob GC counters), and `/healthz`, `/metrics`, `/mcp`, `/v1/kbs`, `/v1/documents*`, `/v1/permissions`, and `/v1/admin/{refresh,revoke,reconcile,gc,kbs}` endpoints.
3. `internal/knowledge/primitive` defines the neutral Evidence-First retrieval, expansion, and traversal-path contract (`primitive.Backend` with `Discover`/`Retrieve`/`Expand`).
4. `internal/knowledge/authorized` owns the fail-closed Evidence-First retrieval pipeline (`RetrieveEvidence`, `OpenCitation`), online account-permissioned document navigation/CRUD/patching (`DocumentManager` with `PatchDocument` and incremental chunk embedding reuse), online delegated ReBAC permission governance (`PermissionManager`), grace-window orphan `BlobGarbageCollector`, tamper-verified `CatalogEvidenceLoader` (with `ListRevocationsSince`, `ActiveResourceIDs`, and `ResolveRevocationTargets`), and epoch-rotated & TTL-bounded `QueryCache`.
5. `internal/knowledge/hybrid` owns the pure-Go incremental MVCC `CatalogEngine` (Copy-on-Write updates keyed by `catalog_revision` over `controlstore.LoadCatalogDelta`), scoped inverted-index BM25, FIFO-bounded pre-filtered Vector RRF fusion, native Claim traversal, and zero-SDK `OpenAICompatibleEmbedder`.
6. `internal/authz` owns the OpenFGA 1.1 ReBAC model (embedded DSL + compiled JSON, acyclic 8-level `folder`..`folder_d8` DAG preserving `ReverseExpand` `StreamedListObjects`, plus hierarchical delegated `admin`/`manager`/`can_manage` across `organization`, `group`, `knowledge_base`, `folder`..`folder_d8`, and `document`), zero-step `BootstrapOpenFGA`, `Authorizer` / `ObjectLister` / `TupleWriter` / `TupleReader` clients, atomic `AuthorizationRevision` publishing, and `EpochRevocationLifecycle`.
7. `internal/controlstore` owns the transactional relational DB control plane (`Store` interface with pure-Go `pgx/v5` `PostgresStore` using `O(touched_neighbors)` indexed write planning and built-in `EmbeddedStore`/`MemoryStore`), deterministic single-document parsing & graph/link/tuple-delta planning, dynamic cross-document WikiLink resolution, authoritative ACL grant ledger (`ErrLastAdmin` anti-lockout, direct ACL migration on `MoveDocument`, purge on `DeleteDocument`/`retire`), `AuthoritativeTuples`/`ReconcileOpenFGA` self-healing, `ReferencedBlobs`, monotonic `catalog_revision` / `authz_epoch` changelog & revocation log, and OpenFGA outbox synchronization.
8. `internal/objectstore` owns the immutable SHA-256 content-addressed blob data plane (`Store`, `PutBytes`, `SliceVerifiedBlob`, `WalkBlobs`) with symlink-safe POSIX `LocalStore` and zero-SDK pure-Go AWS SigV4 `S3Store` (AWS S3, Aliyun OSS, MinIO, Cloudflare R2).
9. `internal/markdown` owns the pure in-memory structure-aware Markdown parser & section patcher (YAML frontmatter, ATX headings, code-fence protection, exact byte/line spans, inline & WikiLink resolution, `LinkMatchKey`, `ReplaceHeadingSection`).

## Dependency Flow

```mermaid
flowchart LR
  Clients["MCP Clients & Remote CLI (knote doc/perm/sync/retrieve)"] --> Gateway["internal/gateway"]
  Gateway --> Authorized["internal/knowledge/authorized"]
  Gateway --> Authz["internal/authz"]
  Authorized --> ControlStore["internal/controlstore"]
  Authorized --> ObjectStore["internal/objectstore"]
  Authorized --> Authz
  Authorized --> Primitive["internal/knowledge/primitive"]
  Hybrid["internal/knowledge/hybrid"] --> ControlStore
  Hybrid --> Primitive
  ControlStore --> Markdown["internal/markdown"]
  ControlStore --> Authz
  ControlStore --> Protocol["internal/protocol"]
  ObjectStore --> Protocol
  Authz --> OpenFGA["OpenFGA 1.1"]
  ControlStore --> DB["PostgreSQL 16+ / Embedded JSON"]
  ObjectStore --> Blobs["S3 / OSS / MinIO / Local CAS"]
```

All legacy offline static bundle packages (`internal/knowledge/versioned`, `internal/repository`, `internal/catalog`, `BundleEvidenceLoader`, static `hybrid.Engine`, and offline YAML ACL sync) have been removed and are permanently guarded by `tests/boundary/boundary_test.go`.

## Key Invariants

- **Trusted Transport Identity Only**: `PrincipalClaims` come exclusively from verified `Authorization: Bearer` JWTs (HS256 or OIDC/JWKS `RS256`/`ES256`) or `--mcp-stdio` process environment variables; tool payloads use strict `DisallowUnknownFields` decoding.
- **Anti-Oracle Authorization Order**: Document reads/deletes check OpenFGA `can_view`/`can_edit` *before* touching storage or evaluating `If-Match` / `CreateOnly` / destination existence (`404` on read deny, `403` on write deny — never leaking existence via `409`). Permission mutations check `can_manage` *before* evaluating `ErrLastOrganizationAdmin`.
- **Single Source of Truth + Outbox Convergence**: Every document/folder/ACL mutation commits atomically to `controlstore` alongside a deterministic OpenFGA outbox delta; `DocumentManager`/`PermissionManager` drain synchronously, and `knote serve` runs a background `2s` retry loop for crash recovery.
- **Automatic Multi-Replica Convergence**: `ScopeManager.SyncNow` (`AutoSyncScope: true`) updates `ProjectionVersion` in place when only new documents are added (preserving `QueryCache`), and pulls `ListRevocationsSince` + rotates `QueryCache` epochs immediately whenever `ACLWatermark` advances (doc update/delete/move, ACL grant/revoke, or revocation). Delete-then-recreate at the same path cleanly regrants inside `EpochRevocationLifecycle` at a higher epoch while purging old direct document grants.
- **Acyclic Delegated ReBAC**: Strictly stratified type order (`user <- group <- organization <- knowledge_base <- folder..folder_d8 <- document <- entity <- claim`) keeps OpenFGA `TypeSystem.HasCycle == false` so `StreamedListObjects` stays on the `ReverseExpand` fast path.
