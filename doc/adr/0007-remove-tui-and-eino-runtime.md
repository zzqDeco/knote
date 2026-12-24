# ADR 0007: Remove Legacy Bubble Tea TUI and Eino Runtime

- Status: Accepted
- Date: 2026-12-24
- Related: [ADR 0005](0005-online-mcp-first-and-pure-go-hybrid.md), [ADR 0006](0006-remove-kag-and-python-runtime.md)

## Context

Following ADR 0005 and ADR 0006, `knote` is an online MCP-first (`2025-03-26`) permissioned knowledge foundation (`knote serve`) paired with a headless CLI control plane (`build`, `reconcile`, `retrieve`, `revoke`, `status`, `version`). External MCP hosts (Claude Code, Cursor, Codex, and custom enterprise agent orchestrators) own the interactive UX and LLM reasoning loop while calling `knote` strictly for Evidence-First pre-authorized retrieval, citation re-verification, and derived-artifact access checks.

Retaining the legacy interactive terminal workbench (`internal/tui`) and embedded agent runtime (`internal/runtime`, `internal/runtime/eino`, `internal/eino/tools`, `tests/eino_tools`, and `cmd/knote` Eino/revision glue) imposed significant maintenance and supply-chain cost:
- Over 11,000 lines of Go code unrelated to the online MCP gateway or CLI control plane.
- Five of the seven direct Go module dependencies (`charmbracelet/bubbletea`, `charmbracelet/bubbles`, `charmbracelet/lipgloss`, `cloudwego/eino`, `cloudwego/eino-ext/components/model/openai`) and ~50 transitive dependencies (including reflection/JSON/OpenAI/terminal/OpenTelemetry stacks) pulled into every static binary.
- Duplicate permissioned revision/wiring logic in `cmd/knote/permissioned_revision.go` alongside the production `internal/gateway.ScopeManager`.

## Decision

1. **Remove Legacy TUI and Eino Runtime Completely**:
   - Delete `internal/tui/`, `internal/runtime/` (including `internal/runtime/eino/`), `internal/eino/` (including `internal/eino/tools/`), `tests/eino_tools/`, and TUI/Eino-only wiring in `cmd/knote/` (`eino.go`, `eino_side_effect.go`, `permissioned_revision.go`, and their tests).
   - Remove the `knote tui` subcommand and legacy default TUI launch; running `knote` with no arguments prints CLI usage cleanly, while `knote --version` and `knote version` remain fully compatible with release automation.
   - Keep shared permissioned environment, traversal config, fixture principal, and content-free JSONL telemetry helpers in `cmd/knote/permissioned.go` and `cmd/knote/permissioned_telemetry.go` for `knote serve` and `knote retrieve`.

2. **Lock Ultra-Lean Dependency Footprint**:
   - Run `go mod tidy` so `go.mod` retains only three direct dependencies (`github.com/openfga/go-sdk`, `gopkg.in/yaml.v3`, and `golang.org/x/sys` for Windows atomic file locking/replace) and 10 indirect modules (down from 61 total modules).
   - Enforce permanent removal of `internal/tui`, `internal/runtime`, `internal/eino`, `tests/eino_tools`, and Bubble Tea / Eino module requirements in `tests/boundary/boundary_test.go` (`TestTUIAndEinoRemoved`).

## Consequences

- `knote` ships a smaller, faster-compiling, lower-CVE-surface static binary (`CGO_ENABLED=0`) with only three direct external Go dependencies (`openfga/go-sdk`, `yaml.v3`, `golang.org/x/sys`).
- All online MCP gateway, OpenFGA 1.1 ReBAC pre-ranking authorization, pure-Go hybrid retrieval, Claim traversal, Evidence-First citation verification, stateful structural reconciliation, reconciliation failure recovery, and CLI control-plane capabilities remain intact and unaffected.
