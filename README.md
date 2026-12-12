# knote

`knote` is an enterprise/team permissioned knowledge foundation delivered as a single static Go binary (`CGO_ENABLED=0`). Its primary runtime is an online **MCP-first** service (`knote serve` over Streamable HTTP `2025-03-26` or `--mcp-stdio`), paired with a pure-Go hybrid retrieval engine, a headless local CLI control plane (`build`, `retrieve`, `reconcile`, `revoke`, `status`), an optional OpenSPG/KAG plugin, and an optional Bubble Tea TUI workbench (`knote tui`).

## Version Status

The latest published releases and checksums are listed on [GitHub Releases](https://github.com/zzqDeco/knote/releases). Starting with `v0.4.0` and hardened in `v0.5.0`:

- **Online MCP-First Gateway (`internal/gateway`, `knote serve`)**: Hosts immutable knowledge bundles centrally, authenticates callers per request via HS256 Bearer JWT, OIDC/JWKS (`RS256` / `ES256`), or static OS credentials (`--mcp-stdio`), enforces per-principal rate limiting and HTTP concurrency limits, enforces server-side OpenFGA authorization before and after retrieval, and exposes **Evidence-First** tools (`knote_retrieve_evidence`, `knote_open_citation`, `knote_read_derived_artifact`, `knote_scope_status`) plus live audited `/v1/admin/refresh` and `/v1/admin/revoke` control endpoints.
- **Pure-Go Hybrid Retrieval Default (`internal/knowledge/hybrid`)**: Executes pointer-cached paginated discovery (up to `10,000` resources), pre-indexed zero-leakage scoped BM25 ranking, bounded optional pre-filtered Vector RRF scoring, parallel OpenFGA `BatchCheck`, TTL-bounded `RetrieveEvidence` revalidation caching, and native Go `claim_bindings.jsonl` traversal completely in-process with zero Python subprocesses on the query hot path.
- **Full Structural ReBAC Reconciliation (`internal/authz`)**: Projects deterministic structural OpenFGA tuples (`knowledge_base`, `document`, `entity`, `claim`) via `knote reconcile` with atomic local reconciliation state tracking real structural writes and deletions without touching human or IdP ACL grants (`viewer`, `editor`, `restricted`, `member`).
- **Trunk-Based Release Governance**: Uses `main` as the sole ongoing development branch and cuts immutable `release/vMAJOR.MINOR.PATCH` archive branches; see [CONTRIBUTING.md](CONTRIBUTING.md) and [CHANGELOG.md](CHANGELOG.md).

Core packages:

- `cmd/knote`: single binary composition root and CLI control plane (`serve`, `build`, `retrieve`, `reconcile`, `revoke`, `status`, `tui`)
- `internal/gateway`: Streamable HTTP & stdio MCP (`2025-03-26`) server, HS256 & OIDC/JWKS (`RS256`/`ES256`) auth, per-principal rate limiter, concurrency gate, scope/epoch manager, admin audit log, and admin handlers
- `internal/knowledge/hybrid`: pure-Go pointer-cached inverted-index scoped BM25 + bounded optional pre-filtered vector RRF + native Go Claim traversal
- `internal/knowledge/authorized`: fail-closed discovery, parallel pre-ranking/per-hop authorization, TTL-bounded `RetrieveEvidence` revalidation cache, pointer-keyed bundle cache, epoch-rotated query cache, and citation/derived-artifact gates
- `internal/knowledge/versioned`: versioned build/query/explain/eval/diff/commit/release/checkout orchestration and catalog projection builds
- `internal/authz`: OpenFGA 1.1 ReBAC model, local/OpenFGA clients, full structural & Claim tuple projection/reconciliation with atomic delta state, and epoch revocation lifecycle
- `internal/catalog`: deterministic source snapshots, reconciliation planning, graph bindings, and crash-safe projection storage
- `internal/repository/local`: workspace config, sessions, atomic artifact bundles, bundle GC (`PruneOldArtifactBundles`), lightweight `current.json` pointer reads, and Git version control
- `internal/protocol` & `internal/telemetry`: stable security/graph contracts and content-free closed-schema JSONL telemetry
- `internal/tui`, `internal/runtime`, `internal/runtime/eino`, `internal/eino/tools`: optional interactive Bubble Tea workbench and Eino ADK runner
- `internal/knowledge/kag` & `adapters/kag`: optional Python NDJSON bridge for OpenSPG/KAG

## Quick Start (Online MCP-First)

Build the static single binary:

```bash
CGO_ENABLED=0 go build -o bin/knote ./cmd/knote
```

### 1. Build a Knowledge Bundle Offline (Zero Python / Zero LLM)

Place Markdown or `.txt` files under `<workspace>/sources/`, then build and inspect status:

```bash
./bin/knote build --workspace ./my-kb --json
# Retain a custom number of recent bundles (default 5; 0 disables GC)
./bin/knote build --workspace ./my-kb --retain-bundles 5 --json
./bin/knote status --workspace ./my-kb --json
```

### 2. Project & Reconcile Structural OpenFGA Tuples

Preview structural tuples (`knowledge_base`, `document`, `entity`, `claim`) derived from the published bundle, or apply them directly to an OpenFGA store (`knote reconcile` persists local reconciliation state at `<workspace>/.knote/openfga_structural_state.json` by default so removed documents produce real OpenFGA tuple deletions on subsequent runs):

```bash
./bin/knote reconcile --workspace ./my-kb --org acme --dry-run --json
```

When writing to a live OpenFGA server:

```bash
export KNOTE_OPENFGA_ENDPOINT="http://127.0.0.1:8080"
export KNOTE_OPENFGA_STORE_ID="<store-ulid>"
export KNOTE_OPENFGA_MODEL_ID="<model-ulid>"
export KNOTE_OPENFGA_API_TOKEN="<openfga-token>"
./bin/knote reconcile --workspace ./my-kb --org acme --json
# Or force a full bootstrap write ignoring local state:
./bin/knote reconcile --workspace ./my-kb --org acme --full --json
```

### 3. Start the Online Streamable HTTP MCP Gateway

```bash
export KNOTE_OPENFGA_ENDPOINT="http://127.0.0.1:8080"
export KNOTE_OPENFGA_STORE_ID="<store-ulid>"
export KNOTE_OPENFGA_MODEL_ID="<model-ulid>"
export KNOTE_OPENFGA_API_TOKEN="<openfga-token>"
# Configure either symmetric HS256 JWT or OIDC JWKS (mutually exclusive):
export KNOTE_MCP_JWT_SECRET="<at-least-32-byte-hmac-secret>"
# export KNOTE_MCP_JWKS_URL="https://idp.example.com/.well-known/jwks.json"
export KNOTE_ADMIN_TOKEN="<operator-admin-bearer-token>"
# Optional:
# export KNOTE_MCP_JWT_ISSUER="https://auth.example.internal"
# export KNOTE_MCP_JWT_AUDIENCE="knote-mcp"
# export KNOTE_ADMIN_AUDIT_PATH="/var/log/knote/admin-audit.jsonl"

./bin/knote serve --workspace ./my-kb --listen 127.0.0.1:8090 \
  --rate-limit-rpm 300 --max-concurrent 64
```

Endpoints exposed by `knote serve`:

- `GET /healthz`: content-free health and bundle sync check
- `POST /mcp`: Streamable HTTP MCP (`2025-03-26`) protected by HS256 or OIDC/JWKS (`RS256`/`ES256`) Bearer JWT, per-principal rate limiting (`429` + `Retry-After`), concurrency gating (`503`), and optional `--allowed-origins`
- `POST /v1/admin/revoke`: cache-epoch invalidation or global retirement (`./bin/knote revoke --endpoint http://127.0.0.1:8090 --resource res_...`)
- `POST /v1/admin/refresh`: hot reload selected bundle scope without restart (`./bin/knote revoke --endpoint http://127.0.0.1:8090 --refresh`)

Example MCP client configuration (Claude Code / Cursor / Codex):

- **Streamable HTTP** (remote/team server):

```json
{
  "mcpServers": {
    "knote": {
      "type": "http",
      "url": "http://127.0.0.1:8090/mcp",
      "headers": {
        "Authorization": "Bearer <HS256-JWT-FOR-PRINCIPAL>"
      }
    }
  }
}
```

- **Local Stdio** (per-developer host):

```json
{
  "mcpServers": {
    "knote": {
      "command": "/path/to/knote",
      "args": ["serve", "--workspace", "/path/to/my-kb", "--mcp-stdio"],
      "env": {
        "KNOTE_OPENFGA_ENDPOINT": "http://127.0.0.1:8080",
        "KNOTE_OPENFGA_STORE_ID": "<store-ulid>",
        "KNOTE_OPENFGA_MODEL_ID": "<model-ulid>",
        "KNOTE_OPENFGA_API_TOKEN": "<openfga-token>",
        "KNOTE_PERMISSIONED_PRINCIPAL": "alice",
        "KNOTE_PERMISSIONED_IDENTITY_WATERMARK": "idp_wm_v1"
      }
    }
  }
}
```

### 4. Headless CLI Evidence Retrieval & Revocation

Retrieve verified evidence directly in CI or scripts without inner LLM synthesis:

```bash
# Fake permissioned fixture smoke (no OpenFGA required)
KNOTE_KAG_FAKE=1 KNOTE_PERMISSIONED_PRINCIPAL=alice \
  ./bin/knote retrieve --workspace ./my-kb --query "local-first" --json

# Real permissioned hybrid query against OpenFGA
./bin/knote retrieve --workspace ./my-kb --query "architecture" --include-paths --json

# Revoke or refresh on a running server
./bin/knote revoke --endpoint http://127.0.0.1:8090 --resource res_0123... --json
./bin/knote revoke --endpoint http://127.0.0.1:8090 --refresh --json
```

## Optional Interactive TUI Workbench

Legacy root invocations (`--workspace`, `--resume`, `--version`, `--help`) and `knote tui` preserve full compatibility for local terminal workflows powered by Bubble Tea and Eino ADK:

```bash
KNOTE_KAG_FAKE=1 \
KNOTE_EINO_PROVIDER=openai-compatible \
KNOTE_EINO_MODEL=<model> \
KNOTE_EINO_API_KEY=<api-key> \
KNOTE_EINO_BASE_URL=<openai-compatible-base-url> \
./bin/knote --workspace tests/fixtures/basic-kb
```

Inside the TUI:

```text
> /build
> 当前知识库的核心结论是什么？
> /versions
> /diff
> /commit
```

Side-effecting commands (`/build`, `/commit`, `/release`, `/checkout`) require explicit inline confirmation (`Enter`/`y` to approve, `n`/`Esc` to cancel). `/eval` remains unavailable in permissioned mode until evaluation runs purely through the authorized evidence boundary.

## Optional OpenSPG / KAG Backend

The Python adapter (`adapters/kag/knote_kag_adapter.py`) supports OpenSPG/KAG `0.8.0` as an optional backend (`--backend kag` or `KNOTE_PERMISSIONED_BACKEND=kag`):

```bash
KNOTE_KAG_FAKE=1 go test ./...
scripts/smoke_fake_mvp.sh
```

For real OpenSPG execution, start OpenSPG locally at `http://127.0.0.1:8887`, set `KNOTE_PYTHON=/path/to/python`, and run `scripts/smoke_real_kag.sh` against a disposable OpenSPG stack. For real permissioned OpenFGA + OpenSPG integration, see `docs/permissioned-kag-operations.md` and `docs/permissioned-kag-real-smoke.md`:

```bash
KNOTE_PERMISSIONED_GRAPH_REAL_SMOKE=1 \
KNOTE_PYTHON=/path/to/openspg-kag-0.8-python \
scripts/smoke_permissioned_graph_real.sh
```

CI runs the credential-free deterministic half via `python3 tests/smoke/permissioned_graph_real_smoke.py --self-test`.

## Sessions And Telemetry

Sessions are stored as JSONL event logs under `.knote/sessions/` (`0700` dir, `0600` files on POSIX). Permissioned TUI sessions pair events with `.authorization.json` metadata envelopes and fail closed if tenant, knowledge base, principal, model, or identity/ACL watermarks drift on `/resume`.

`KNOTE_PERMISSIONED_TELEMETRY_PATH` configures an optional content-free JSONL sink following a closed operational schema (event classifications, aggregate counts, booleans, durations, rates, and budget outcomes — zero content, identifiers, paths, prompts, errors, or secrets). Sink errors never affect authorization.

## Acceptance & Verification Gates

Default local verification matrix (matching CI):

```bash
KNOTE_KAG_FAKE=1 go test -count=1 ./...
python3 -m unittest discover -s adapters/kag -p '*test*.py'
GOTOOLCHAIN=go1.25.12 go run github.com/openfga/cli/cmd/fga@v0.7.17 model test --tests internal/authz/model/authorization.fga.yaml
python3 tests/smoke/permissioned_graph_real_smoke.py --self-test
CGO_ENABLED=0 go build -o bin/knote ./cmd/knote
scripts/smoke_permissioned_binary.sh --bin bin/knote --timeout 180
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for the Trunk-Based PR workflow targeting `main` and immutable `release/vMAJOR.MINOR.PATCH` cutting procedure.
