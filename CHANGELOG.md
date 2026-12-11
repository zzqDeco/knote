# Changelog

This project follows semantic versioning. GitHub Releases remains the source of
truth for published tags and binary assets.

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
