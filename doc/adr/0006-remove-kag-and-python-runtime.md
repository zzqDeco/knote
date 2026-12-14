# ADR 0006: Remove OpenSPG/KAG and Python Runtime

- Status: Accepted
- Date: 2026-12-14
- Supersedes: OpenSPG/KAG adapter sections of ADR 0001–0004 (retaining their security, fail-closed, anti-oracle, and catalog projection invariants)
- Related: [ADR 0005](0005-online-mcp-first-and-pure-go-hybrid.md)

## Context

Following ADR 0005, `knote` operates as an online MCP-first permissioned knowledge foundation (`knote serve`) paired with a local CLI control plane (`build`, `reconcile`, `retrieve`, `revoke`, `status`), backed by deterministic Catalog bundle materialization (`versioned.ModeNative`) and pure-Go pre-filtered hybrid retrieval (`internal/knowledge/hybrid`).

Retaining `internal/knowledge/kag`, `adapters/kag/knote_kag_adapter.py`, Python smoke harnesses, and OpenSPG/KAG build-config digestion imposed significant ongoing maintenance cost (~13,000 lines across Go and Python, dual-language contract parity tests, Python CI/release tooling, and multi-file release archives) while contributing no graph records back into `knote`'s deterministic artifact bundles or OpenFGA permission projections.

## Decision

1. **Remove OpenSPG/KAG and Python Runtime Completely**:
   - Delete `internal/knowledge/kag/`, `adapters/`, `doc/kag/`, KAG smoke scripts (`scripts/smoke_real_kag.sh`, `scripts/smoke_permissioned_graph_real.sh`, `scripts/smoke_fake_mvp.sh`, `scripts/smoke_eino_local_proxy.sh`, `scripts/lib/`), and Python smoke/fixture files (`tests/smoke/`, `tests/fixtures/permissioned-graph-real/`, `tests/fixtures/permissioned-binary/`).
   - Remove `KAGConfig`, `KNOTE_KAG_*`, `--backend kag`, `versioned.ModeReal`, and `versioned.ModeFake`; standardize `internal/knowledge/versioned` on pure-Go `ModeNative` and `repository.Config.Knowledge.Namespace`.
   - Ship true single-binary release archives (`knote` / `knote.exe` only) with zero Python dependencies in CI (`.github/workflows/ci.yml`) and release workflows (`.github/workflows/release.yml`).

2. **Preserve Neutral Retrieval Contract & Pure-Go Testability**:
   - Retain `internal/knowledge/primitive` (`primitive.Backend`) as the clean Go contract boundary so future pure-Go backends (such as external vector stores or optional pure-Go LLM offline extractors) can plug in without reintroducing Python subprocesses.
   - Provide `fixture.NewFakeBackend()` in pure Go (`internal/knowledge/authorized/fixture`) for deterministic offline tests and `knote retrieve --fake` / `KNOTE_FAKE=1`.
   - Replace the Python built-binary smoke driver with a pure-Go end-to-end built-binary acceptance suite (`tests/acceptance/binary_acceptance_test.go`) covering `build`, `status`, `reconcile`, `retrieve`, online HTTP MCP (`serve` + `revoke` + `--refresh`), and stdio MCP (`serve --mcp-stdio`) against an in-process OpenFGA 1.1 server.
   - Enforce permanent removal via `TestKAGAndAdaptersRemoved` in `tests/boundary/boundary_test.go`.

## Consequences

- `knote` becomes a 100% pure-Go repository (`0` Python files) with faster CI, simpler operations, and authentic single-binary distribution (`CGO_ENABLED=0`).
- Existing OpenFGA 1.1 ReBAC guarantees, fail-closed pre-ranking discovery/authorization, anti-oracle behavior, digest-verified citations, derived-artifact security, and epoch-rotated revocation remain intact and enforced in Go.
