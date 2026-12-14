# ADR 0005: Online MCP-First Runtime and Pure-Go Hybrid Retrieval

- Status: Accepted (`v0.4.0`–`v0.5.0`)
- Date: 2026-12-12

## Context

`knote` began as a local Bubble Tea TUI workspace paired with an external OpenSPG/KAG Python adapter. While ADRs 0001–0004 established zero-trust authorization boundaries (opaque solver interception, fail-closed OpenFGA 1.1 checks, and deterministic catalog projections), production enterprise/team adoption exposed structural friction in the initial shape:

1. Deploying an interactive TUI with Python subprocesses on every query is poorly suited to centralized team/agent serving.
2. External AI hosts (Claude Code, Cursor, Codex, and enterprise agent runtimes) integrate over standardized **MCP** rather than wrapping an interactive terminal UI or delegating answer synthesis to an inner LLM.
3. Relying solely on an external Python worker made baseline offline builds, container packaging, and predictable sub-50ms hot query latency brittle.
4. Keeping speculative placeholder packages (`internal/repository/remote`, legacy `plan/` docs, dual `doc/` and `docs/` trees) drifted out of sync with the primary runtime.

## Decisions

1. **Online MCP-First Primary Runtime (`internal/gateway`, `knote serve`)**:
   - Streamable HTTP (`POST /mcp`, MCP `2025-03-26`) and `--mcp-stdio` are the primary external product protocol, returning structured Evidence-First packages (`knote_retrieve_evidence`, `knote_open_citation`, `knote_read_derived_artifact`, `knote_scope_status`) with zero inner LLM calls on the hot path.
   - HTTP callers authenticate exclusively at the transport boundary via symmetric `HS256` JWT or asymmetric OIDC/JWKS (`RS256` / RFC 7515 `ES256`), protected by origin allowlisting, concurrency gating (`503`), and LRU-bounded per-principal rate limiting (`429`).
   - `knote tui` remains available as an optional local maintenance workbench without defining the server contract.
2. **Pure-Go Hybrid Retrieval Default (`internal/knowledge/hybrid`)**:
   - Default cold builds (`knote build`) and permissioned queries (`knote serve` / `knote retrieve`) run completely inside the static `CGO_ENABLED=0` Go binary using pointer-cached bundles, pre-indexed scoped BM25 (zero unauthorized IDF leakage), FIFO-bounded Vector RRF hooks, parallel OpenFGA `BatchCheck`, and native Go `claim_bindings.jsonl` traversal.
   - `adapters/kag` remains strictly an optional extraction/graph plugin (`--backend kag`).
3. **Two-Plane OpenFGA 1.1 Structural Reconciliation (`internal/authz`)**:
   - `knote reconcile` projects structural graph tuples (`organization`, `parent`, `source_document`, `subject`, `object`) with atomic local delta state (`.knote/openfga_structural_state.json`) to apply real structural deletions without ever touching IdP/human ACL grants (`member`, `viewer`, `editor`, `restricted`).
4. **Trunk-Based Release Governance & Code Hygiene**:
   - Retire long-lived `dev` promotion branches in favor of a single `main` branch and immutable `release/vMAJOR.MINOR.PATCH` release branches/tags.
   - Remove the unimplemented `internal/repository/remote` skeleton (`ErrRemoteNotImplemented`), obsolete pre-v0.4 `plan/` documents, and consolidate all documentation under `doc/`.

## Consequences

- Operators run a single Go binary plus OpenFGA, with predictable latency and strict zero-trust authorization boundaries.
- Next-stage core interfaces (`internal/knowledge/primitive` and `versioned.ModeNative`) decouple the Go runtime cleanly from KAG adapter internals while keeping `--backend kag` functional.
