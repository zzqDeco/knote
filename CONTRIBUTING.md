# Contributing to knote

Before changing behavior or security contracts, read:
- [`AGENTS.md`](AGENTS.md) — non-negotiable engineering, architecture, and branching invariants
- [`doc/architecture.md`](doc/architecture.md) — layered runtime, authorization, and storage architecture
- [`doc/adr/`](doc/adr/) — Permissioned retrieval, authorization, projection, and architecture ADRs

---

## 1. Architecture & Package Boundaries

`knote` is a 100% pure-Go enterprise/team permissioned knowledge foundation delivered as a single static Go binary (`CGO_ENABLED=0`) with zero Python runtime dependencies.

- Preserve the package import boundaries enforced by `tests/boundary/boundary_test.go`.
- Keep all permissioned paths fail-closed: authorization contexts come exclusively from trusted transport/runtime boundaries, never from LLM tool arguments or untrusted payloads.
- Keep generated artifacts deterministic and sorted so Git diffs remain readable and content digests stay reproducible.

---

## 2. Branching, Pull Requests & Immutable Releases

`knote` uses **Trunk-Based Development** with immutable release archive branches (no `dev` branch, no GitFlow promotion chain):

1. **Single Ongoing Branch (`main`)**: `main` is the only long-lived development branch. Do not maintain `dev`, staging, or preview branches.
2. **Short-Lived Feature/Fix Branches**: Develop in focused `feat/*`, `fix/*`, `refactor/*`, or `docs/*` branches and open pull requests directly targeting `main`. Ensure all CI checks and review feedback pass before squash-merging to `main`.
3. **Immutable Release Archives (`release/vMAJOR.MINOR.PATCH`)**: Cut a release by pushing a new `release/vMAJOR.MINOR.PATCH` branch from the exact verified `main` commit:
   ```bash
   git push origin main:refs/heads/release/vX.Y.Z
   ```
   Pushing `release/vX.Y.Z` triggers `.github/workflows/release.yml`, which verifies that the branch is newly created, matches current `main`, passes the full reusable CI workflow and version-stamped built-binary acceptance gate, creates the permanent `vX.Y.Z` tag, and publishes the GitHub Release.
4. **Never Rewrite Releases**: Published `release/v*` branches and `v*` tags are permanent archives. Never delete, force-push, or append commits to them. Every hotfix merges to `main` first and cuts a brand-new semantic version (`release/vX.Y.(Z+1)`).

---

## 3. Local Verification Matrix

Run these gates before merging to `main`:

```bash
go test ./...
GOTOOLCHAIN=go1.25.12 go run github.com/openfga/cli/cmd/fga@v0.7.17 model test --tests internal/authz/model/authorization.fga.yaml
CGO_ENABLED=0 go build -o /tmp/knote-check ./cmd/knote
scripts/smoke_permissioned_binary.sh --bin /tmp/knote-check --timeout 180
```
