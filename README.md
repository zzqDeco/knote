# knote

**An enterprise/team permissioned knowledge foundation — a single static Go binary (`CGO_ENABLED=0`) delivering an online MCP-first (`2025-03-26`) Evidence-First gateway backed by OpenFGA 1.1 ReBAC.**

English | [简体中文](README_CN.md)

[![CI](https://img.shields.io/github/actions/workflow/status/zzqDeco/knote/ci.yml?branch=main&label=CI&logo=githubactions&logoColor=white)](https://github.com/zzqDeco/knote/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/zzqDeco/knote?include_prereleases&label=Release&color=0f766e)](https://github.com/zzqDeco/knote/releases)
[![Go 1.24.4](https://img.shields.io/badge/Go-1.24.4-00ADD8?logo=go&logoColor=white)](go.mod)
[![MCP 2025-03-26](https://img.shields.io/badge/MCP-2025--03--26-4F46E5)](#mcp-protocol--http-api)
[![OpenFGA 1.1](https://img.shields.io/badge/OpenFGA-ReBAC_1.1-0ea5e9)](internal/authz/model/authorization.fga)
[![License: FSL-1.1-MIT](https://img.shields.io/badge/License-FSL--1.1--MIT-1e293b)](LICENSE)

[Why knote](#why-knote) · [Highlights](#highlights) · [Architecture](#system-architecture) · [Quick Start](#quick-start) · [MCP Protocol](#mcp-protocol--http-api) · [Configuration](#configuration-reference) · [Benchmarks & Boundaries](#benchmarks--current-boundaries) · [Documentation](#documentation-map) · [License](#license)

---

## Why knote

Most AI knowledge tools check permissions *after* vector/BM25 retrieval or trust caller-supplied user parameters, leaking cross-tenant IDF statistics, exposing document existence through ranking errors, serving stale cached answers after access is revoked, and hiding source lineage inside opaque LLM summaries.

`knote` reverses the pipeline and enforces hard security invariants at the knowledge boundary:

- **Pre-Ranking ReBAC & Anti-Oracle Isolation**: Every query discovers resources up to 10,000 objects, authorizes them against OpenFGA *before* scoring, computes scoped BM25 IDF/postings strictly inside that principal's allowed set, validates every Claim traversal hop live, and collapses denied or missing lookups into identical anti-oracle errors (`protected content is unavailable` / `citation is unavailable`).
- **Evidence-First Retrieval & Live Citations**: `knote serve` executes zero inner LLM calls on the query hot path. Tools return structured, digest-verified `evidence_package.items`, seed-narrowed backing chunks (`supporting_evidence`), and verifiable `citation.handle` tokens that re-check OpenFGA live on `knote_open_citation`.
- **Trusted Transport Identity Only**: `PrincipalClaims` come exclusively from verified `Authorization: Bearer` JWTs (HS256 or OIDC/JWKS `RS256`/`ES256`) or OS process env (`--mcp-stdio`). Tool JSON uses strict `DisallowUnknownFields` decoding and rejects client-supplied principal, tenant, or watermark fields with `-32602`.
- **Pure-Go Runtime & Fail-Closed Revocation**: `knote build`, `knote reconcile`, `knote retrieve`, and `knote serve` run as one self-contained Go binary with zero Python required. Revocations (`/v1/admin/revoke`) rotate `QueryCache` epochs immediately while live `HIGHER_CONSISTENCY` boundary checks prevent stale reads.

---

## Highlights

| Pillar | Capabilities (`v0.5.0`) |
| :--- | :--- |
| **Online MCP Gateway** | Streamable HTTP (`POST /mcp`, MCP `2025-03-26`) & `--mcp-stdio`, HS256 JWT or OIDC/JWKS (`RS256` & RFC 7515 `ES256` with coalesced key rotation), exact `Origin` allowlisting, bounded LRU per-principal rate limiting (`429` + `Retry-After`), HTTP concurrency gating (`503`), and audited `/v1/admin/{refresh,revoke}` |
| **Pure-Go Hybrid Engine** | Pointer-keyed `O(1)` bundle validation (`ReadCurrentArtifactPointer`), pre-built ASCII/CJK scoped BM25 inverted-index postings, FIFO-bounded optional Vector RRF (`10,000` cap), bounded parallel OpenFGA `BatchCheck`, `15s` TTL `RetrieveEvidence` live-revalidation cache, and native Go `claim_bindings.jsonl` traversal |
| **Structural ReBAC Sync** | Two-plane [OpenFGA 1.1 schema](internal/authz/model/authorization.fga) (`organization`, `knowledge_base`, `document`, `entity`, `claim`); `knote reconcile` persists atomic delta state (`.knote/openfga_structural_state.json`) to apply real structural writes & deletions without ever touching human/IdP ACLs (`member`, `viewer`, `editor`, `restricted`) |
| **Lifecycle & CLI Control** | Immutable content-addressed bundles under `artifacts/current.json` with lock-serialized bundle GC (`--retain-bundles`), hot bundle reload via `/v1/admin/refresh`, headless `knote retrieve`, closed-schema content-free JSONL telemetry & admin audit logs, plus optional TUI (`knote tui`) and OpenSPG/KAG plugin (`--backend kag`) |

---

## System Architecture

```mermaid
flowchart TB
  Clients["MCP Clients (Claude Code / Cursor / Codex · HTTP or --mcp-stdio)"]

  subgraph Gateway["knote serve · Online MCP-First Gateway (internal/gateway)"]
    Auth["Transport Auth (HS256 JWT · OIDC/JWKS RS256/ES256 · Static Stdio)"]
    Guards["Origin Allowlist · Concurrency Semaphore (503) · Principal Rate Limit (429)"]
    Scope["ScopeManager (Dual-Pointer Sync · Monotonic Epoch · /v1/admin/* + Audit JSONL)"]
  end

  subgraph Pipeline["Authorized Retrieval Pipeline (internal/knowledge/authorized)"]
    Discover["Paginated Discovery (<= 10,000 resources)"]
    PreAuth["Parallel OpenFGA BatchCheck (size 512 · concurrency 4)"]
    Engine["Pure-Go Scoped Engine (Pointer Cache · Inverted BM25 · Claim Traversal · 15s Live-Revalidated Cache)"]
    Evidence["Seed-Narrowed Supporting Chunks · Citation Verification · Anti-Oracle Errors"]
  end

  subgraph State["Control Plane & Stores"]
    FGAClient["OpenFGA 1.1 Server (Structural Edges + IdP Subject ACLs)"]
    Bundles["Immutable Bundles (artifacts/current.json · PruneOldArtifactBundles)"]
    ReconcileCLI["knote build & knote reconcile (Atomic Delta State)"]
  end

  Clients -->|"Bearer JWT + JSON-RPC 2.0"| Auth
  Auth --> Guards --> Scope --> Discover --> PreAuth --> Engine --> Evidence
  PreAuth <-->|"HIGHER_CONSISTENCY Checks"| FGAClient
  Engine -->|"Digest-Verified Reads"| Bundles
  ReconcileCLI -->|"Cold Build + GC"| Bundles
  ReconcileCLI -->|"Delta Writes & Deletes"| FGAClient
```

Deep architectural details, package boundary rules, and data contracts live in [`doc/architecture.md`](doc/architecture.md) and [`AGENTS.md`](AGENTS.md).

---

## Quick Start

Run an end-to-end permissioned MCP gateway locally in five minutes with zero Python or external LLM keys.

### 1. Install `knote`

**Option A — Prebuilt binary (recommended)**

Download your platform archive (`linux`/`darwin`/`windows`, `amd64`/`arm64`) and `checksums.txt` from [GitHub Releases](https://github.com/zzqDeco/knote/releases):

```bash
VERSION=v0.5.0
OS=$(uname -s | tr '[:upper:]' '[:lower:]')
ARCH=$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')
TAR="knote_${VERSION}_${OS}_${ARCH}.tar.gz"

curl -fsSLO "https://github.com/zzqDeco/knote/releases/download/${VERSION}/${TAR}"
curl -fsSLO "https://github.com/zzqDeco/knote/releases/download/${VERSION}/checksums.txt"
grep "${TAR}" checksums.txt | (sha256sum -c - 2>/dev/null || shasum -a 256 -c -)
tar -xzf "${TAR}"
mv "knote_${VERSION}_${OS}_${ARCH}/knote" ./knote
```

**Option B — Build from source** (`Go 1.24.4+`)

```bash
CGO_ENABLED=0 go build -o bin/knote ./cmd/knote
```

### 2. Build an Offline Knowledge Bundle

Place Markdown or `.txt` files under `<workspace>/sources/`, build the deterministic bundle, and check workspace status:

```bash
mkdir -p ./my-kb/sources
cat <<'EOF' > ./my-kb/sources/handbook.md
# Engineering Handbook

Zero-trust MCP retrieval authorizes every document and claim before ranking.
EOF

./bin/knote build --workspace ./my-kb --retain-bundles 5 --json
./bin/knote status --workspace ./my-kb --json
```

### 3. Start OpenFGA, Import the Model, Reconcile Structure & Grant ACLs

Start a disposable OpenFGA `v1.15.1` instance with preshared token auth:

```bash
docker run -d --name knote-openfga -p 127.0.0.1:8080:8080 \
  openfga/openfga:v1.15.1 run \
  --datastore-engine memory \
  --authn-method preshared \
  --authn-preshared-keys dev-openfga-token
```

Create an OpenFGA store and load [`internal/authz/model/authorization.fga`](internal/authz/model/authorization.fga) using the OpenFGA CLI (requires `jq` to extract the generated store/model IDs, or copy them from command output):

```bash
export KNOTE_OPENFGA_ENDPOINT="http://127.0.0.1:8080"
export KNOTE_OPENFGA_API_TOKEN="dev-openfga-token"

STORE_OUT=$(GOTOOLCHAIN=go1.25.12 go run github.com/openfga/cli/cmd/fga@v0.7.17 \
  store create --api-url "$KNOTE_OPENFGA_ENDPOINT" --api-token "$KNOTE_OPENFGA_API_TOKEN" \
  --name knote --model internal/authz/model/authorization.fga)

export KNOTE_OPENFGA_STORE_ID=$(printf '%s' "$STORE_OUT" | jq -r '.store.id')
export KNOTE_OPENFGA_MODEL_ID=$(printf '%s' "$STORE_OUT" | jq -r '.model.id // .authorization_model_id')
```

Preview or apply structural tuples (`organization`, `knowledge_base`, `document`, `entity`, `claim`) to OpenFGA:

```bash
# Dry-run inspection (no OpenFGA server required)
./bin/knote reconcile --workspace ./my-kb --org acme --dry-run --json

# Live stateful sync (persists .knote/openfga_structural_state.json for future delta deletes)
./bin/knote reconcile --workspace ./my-kb --org acme --json
```

Now grant a user (`alice`) membership and read access. **`knote reconcile` manages structural edges only** and never touches human/IdP grants (`member`, `viewer`, `editor`, `restricted`) — without at least one subject ACL tuple, queries fail closed and return `protected content is unavailable`:

```bash
GOTOOLCHAIN=go1.25.12 go run github.com/openfga/cli/cmd/fga@v0.7.17 tuple write \
  --api-url "$KNOTE_OPENFGA_ENDPOINT" --api-token "$KNOTE_OPENFGA_API_TOKEN" \
  --store-id "$KNOTE_OPENFGA_STORE_ID" --model-id "$KNOTE_OPENFGA_MODEL_ID" \
  user:alice member organization:acme

GOTOOLCHAIN=go1.25.12 go run github.com/openfga/cli/cmd/fga@v0.7.17 tuple write \
  --api-url "$KNOTE_OPENFGA_ENDPOINT" --api-token "$KNOTE_OPENFGA_API_TOKEN" \
  --store-id "$KNOTE_OPENFGA_STORE_ID" --model-id "$KNOTE_OPENFGA_MODEL_ID" \
  user:alice viewer knowledge_base:KnoteKB
```

### 4. Start the Online MCP Gateway (`knote serve`)

Configure either symmetric HS256 JWT verification (`KNOTE_MCP_JWT_SECRET`) or OIDC/JWKS (`KNOTE_MCP_JWKS_URL`):

```bash
export KNOTE_MCP_JWT_SECRET="replace-with-at-least-32-byte-random-secret"
# Or use asymmetric OIDC/JWKS (mutually exclusive with KNOTE_MCP_JWT_SECRET):
# export KNOTE_MCP_JWKS_URL="https://idp.example.com/.well-known/jwks.json"

export KNOTE_ADMIN_TOKEN="replace-with-operator-admin-token"
export KNOTE_MCP_JWT_ISSUER="https://auth.example.internal"   # optional
export KNOTE_MCP_JWT_AUDIENCE="knote-mcp"                   # optional
# export KNOTE_ADMIN_AUDIT_PATH="/tmp/knote-admin-audit.jsonl" # optional absolute path

./bin/knote serve --workspace ./my-kb --listen 127.0.0.1:8090 \
  --rate-limit-rpm 300 --max-concurrent 64
```

### 5. Mint a Dev JWT & Connect an MCP Client

For local testing in HS256 mode, generate a valid Bearer token for `alice` using Python stdlib (`sub`, `identity_watermark`, and `exp` are required claims):

```bash
ALICE_JWT=$(python3 - <<'PY'
import base64, hashlib, hmac, json, os, time
b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
hdr = b64(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
pl = b64(json.dumps({
    k: v for k, v in {
        "sub": "alice",
        "identity_watermark": "wm_alice_v1",
        "iss": os.environ.get("KNOTE_MCP_JWT_ISSUER"),
        "aud": os.environ.get("KNOTE_MCP_JWT_AUDIENCE"),
        "exp": int(time.time()) + 3600,
    }.items() if v is not None
}, separators=(",", ":")).encode())
sig = b64(hmac.new(os.environ["KNOTE_MCP_JWT_SECRET"].encode(), f"{hdr}.{pl}".encode(), hashlib.sha256).digest())
print(f"{hdr}.{pl}.{sig}")
PY
)

curl -fsS http://127.0.0.1:8090/healthz
curl -fsS -X POST http://127.0.0.1:8090/mcp \
  -H "Authorization: Bearer ${ALICE_JWT}" \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"knote_retrieve_evidence","arguments":{"query":"zero-trust","include_paths":true}}}'
```

Configure MCP hosts (Claude Code / Cursor / Codex):

<details>
<summary>MCP Client JSON Examples (Streamable HTTP &amp; Local <code>--mcp-stdio</code>)</summary>

**Streamable HTTP** (remote/shared gateway):

```json
{
  "mcpServers": {
    "knote": {
      "type": "http",
      "url": "http://127.0.0.1:8090/mcp",
      "headers": {
        "Authorization": "Bearer <JWT-FOR-PRINCIPAL>"
      }
    }
  }
}
```

**Local Stdio** (per-developer workstation):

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
        "KNOTE_PERMISSIONED_IDENTITY_WATERMARK": "wm_alice_v1"
      }
    }
  }
}
```

</details>

### 6. Live Revocation, Hot Reload & Headless CLI

```bash
# Headless authorized retrieval (CLI script / CI)
KNOTE_PERMISSIONED_PRINCIPAL=alice KNOTE_PERMISSIONED_IDENTITY_WATERMARK=wm_alice_v1 \
  ./bin/knote retrieve --workspace ./my-kb --query "zero-trust" --include-paths --json

# Immediate cache-epoch revocation (add --retire to globally retire a resource)
./bin/knote revoke --endpoint http://127.0.0.1:8090 --resource res_0123... --json

# Hot reload after rebuilding & reconciling a new bundle (zero downtime)
./bin/knote revoke --endpoint http://127.0.0.1:8090 --refresh --json
```

---

## MCP Protocol & HTTP API

`knote serve` implements MCP JSON-RPC 2.0 revision **`2025-03-26`** (`initialize`, `notifications/initialized`, `ping`, `tools/list`, `tools/call`) with `1 MiB` bounded request bodies.

### HTTP Endpoints

| Method & Path | Authentication | Purpose & Status Semantics |
| :--- | :--- | :--- |
| `GET /healthz` | None (content-free) | Returns `200` (`status`, `backend`, `projection_ready`) or `503` if selected bundle scope is out of sync |
| `POST /mcp` | Bearer JWT (`HS256` or `JWKS`) | Streamable HTTP MCP endpoint; enforces `--allowed-origins` (`403`), concurrency cap (`503`), per-principal rate limit (`429` + `Retry-After`), auth (`401`), method check (`405`), and strict JSON decoding (`-32602` on unknown/smuggled fields) |
| `POST /v1/admin/revoke` | `KNOTE_ADMIN_TOKEN` Bearer | Rotates cache epoch / invalidates `{resource_ids, retire}` and optionally emits content-free audit JSONL |
| `POST /v1/admin/refresh` | `KNOTE_ADMIN_TOKEN` Bearer | Atomically reloads selected bundle projection & rotates epoch without restarting the server |

### MCP Tools Contract (`additionalProperties: false`)

| Tool | Input Schema | Behavior |
| :--- | :--- | :--- |
| `knote_retrieve_evidence` | `query` (string, minLength `1`, **required**), `include_paths` (boolean, optional) | Runs pre-ranked OpenFGA discovery + scoped retrieval + live Claim traversal; returns `mode: "evidence_only"`, `evidence_package.items`, seed-narrowed `supporting_evidence` chunks, and optional entity-claim `paths` |
| `knote_open_citation` | `evidence_package` (object, **required**), `citation_handle` (string, minLength `1`, **required**) | Verifies digest/watermark binding and re-checks OpenFGA live before returning full item or chunk excerpt; returns `"citation is unavailable"` on denial |
| `knote_read_derived_artifact` | `resource` (object `ResourceHandle`, **required**) | Verifies derived bundle summary provenance and live support boundary permissions |
| `knote_scope_status` | `{}` (empty object) | Returns content-free scope metadata (`store_id`, `authorization_model_id`, `projection_version`, `revision_epoch`, `cache_epoch`, `scope_in_sync`) |

<details>
<summary>Example <code>knote_retrieve_evidence</code> Structured Response</summary>

```json
{
  "mode": "evidence_only",
  "projection_version": "prj_...",
  "visibility_fingerprint": "...",
  "evidence_package": {
    "items": [
      {
        "resource": { "type": "entity", "resource_id": "res_..." },
        "content": "Engineering Handbook",
        "supports": [
          {
            "claim_id": "clm_...",
            "evidence_resources": [{ "type": "chunk", "resource_id": "res_chunk_..." }]
          }
        ],
        "citation": { "handle": "cit_..." }
      }
    ],
    "supporting_evidence": [
      {
        "resource": { "type": "chunk", "resource_id": "res_chunk_..." },
        "content": "Zero-trust MCP retrieval authorizes every document and claim before ranking.",
        "citation": { "handle": "cit_chunk_..." }
      }
    ]
  }
}
```

</details>

### JWT Claims Specification (HTTP Gateway)

| Claim | Required | Rules & Behavior |
| :--- | :--- | :--- |
| `sub` | Yes | Raw OpenFGA user ID **without** `user:` prefix (alphanumeric/token validation enforced) |
| `identity_watermark` | Yes | Non-empty opaque revision token (`<= 128` chars) bound into query cache keys |
| `exp` | Yes | Numeric Unix expiration timestamp (checked with `30s` default clock skew) |
| `nbf`, `iss`, `aud` | Optional | Enforced if `nbf` is present, `--jwt-issuer` / `KNOTE_MCP_JWT_ISSUER` is set, or `--jwt-audience` / `KNOTE_MCP_JWT_AUDIENCE` is set (`aud` accepts string or string array) |
| `sid`, `agent_id`, `task_id` | Optional | Token identifiers (`sid` falls back to `Mcp-Session-Id` header or token SHA-256 prefix) |
| `consistency` | Optional | `"higher_consistency"` (default) or `"minimize_latency"` |

Supported algorithms: **`HS256`** (`KNOTE_MCP_JWT_SECRET`, min 16 bytes, recommend >= 32 bytes) or OIDC/JWKS **`RS256` & RFC 7515 raw 64-byte `r\|\|s` `ES256`** (`KNOTE_MCP_JWKS_URL`, HTTPS required for non-loopback hosts, 5m cache TTL, 10s force-refresh cooldown).

---

## Configuration Reference

### Gateway & Authentication Environment Variables

| Variable | Applies To | Description |
| :--- | :--- | :--- |
| `KNOTE_MCP_JWT_SECRET` | `serve` (HTTP) | Symmetric HS256 signing secret (mutually exclusive with `KNOTE_MCP_JWKS_URL`) |
| `KNOTE_MCP_JWKS_URL` | `serve` (HTTP) | OIDC JWKS endpoint URL (`RS256` / `ES256`; `http://` restricted to loopback) |
| `KNOTE_MCP_JWT_ISSUER` / `KNOTE_MCP_JWT_AUDIENCE` | `serve` (HTTP) | Expected `iss` / `aud` JWT claims |
| `KNOTE_ADMIN_TOKEN` | `serve`, `revoke` | Operator Bearer token enabling `/v1/admin/{refresh,revoke}` |
| `KNOTE_ADMIN_AUDIT_PATH` | `serve` (HTTP) | Optional **absolute** path for content-free admin action audit JSONL |
| `KNOTE_PERMISSIONED_PRINCIPAL` | `serve --mcp-stdio`, `retrieve` | Trusted caller principal ID (without `user:`) for stdio/CLI runs |
| `KNOTE_PERMISSIONED_IDENTITY_WATERMARK` | `serve --mcp-stdio`, `retrieve` | Trusted identity watermark for stdio/CLI runs |

### OpenFGA, Retrieval & Telemetry Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `KNOTE_OPENFGA_ENDPOINT` | Required | OpenFGA HTTP URL (plaintext HTTP restricted to loopback) |
| `KNOTE_OPENFGA_STORE_ID` | Required | OpenFGA Store ULID |
| `KNOTE_OPENFGA_MODEL_ID` | Required | OpenFGA Authorization Model ULID |
| `KNOTE_OPENFGA_API_TOKEN` | Required | OpenFGA Bearer API token |
| `KNOTE_OPENFGA_TIMEOUT` | `3s` | Positive Go duration applied per transactional check/write call |
| `KNOTE_OPENFGA_CONSISTENCY` | `higher_consistency` | `higher_consistency` or `minimize_latency` |
| `KNOTE_PERMISSIONED_BACKEND` | `hybrid` | `hybrid` (pure Go) or `kag` (optional Python OpenSPG adapter) |
| `KNOTE_PERMISSIONED_TELEMETRY_PATH` | Unset | Optional **absolute** path for closed-schema content-free telemetry JSONL |

### CLI Subcommands

| Command | Key Flags | Purpose |
| :--- | :--- | :--- |
| `knote serve` | `--workspace`, `--listen` (`127.0.0.1:8090`), `--mcp-stdio`, `--backend`, `--allowed-origins`, `--jwt-issuer`, `--jwt-audience`, `--rate-limit-rpm` (`300`), `--max-concurrent` (`64`) | Start Streamable HTTP or stdio MCP gateway |
| `knote build` | `--workspace`, `--backend` (`hybrid`\|`kag`), `--retain-bundles` (`5`), `--json` | Build immutable bundle from `sources/` and prune old bundles |
| `knote reconcile` | `--workspace`, `--org` (req), `--dry-run`, `--full`, `--state-file`, `--json` | Project & incrementally sync structural tuples (writes + deletes) to OpenFGA |
| `knote retrieve` | `--workspace`, `--query` (req), `--backend`, `--include-paths`, `--json` | Run headless Evidence-First retrieval from CLI |
| `knote revoke` | `--endpoint`, `--resource` (comma list), `--retire`, `--refresh`, `--json` | Invalidate cache epochs, retire resources, or hot-reload bundle on `knote serve` |
| `knote status` | `--workspace`, `--json` | Inspect active bundle readiness, scope, and Git working tree state |
| `knote tui` / `knote [flags]` | `--workspace`, `--resume`, `--version` | Optional Bubble Tea interactive workbench (`knote` root flags kept compatible) |

---

## Benchmarks & Current Boundaries

Measured on an isolated **Aliyun ECS (2 vCPU / 2 GiB RAM, Debian 13.6)** co-located with live **OpenFGA `v1.15.1`** (`HIGHER_CONSISTENCY`, memory datastore) using published release binaries:

| Corpus Scale | Release | Build | Reconcile | Cold Query | Warm Uncached P50 / P95 | 15s Cached P50 / P95 | RSS (`knote` / OpenFGA) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **120 docs** (606 resources · 1,213 tuples) | `v0.4.1` | 2056.4 ms | 274.4 ms | 1512.5 ms | 1025.3 / 1164.7 ms | — | 39.5 / 67.8 MB |
| **120 docs** (606 resources · 1,213 tuples) | **`v0.5.0`** | **1801.6 ms** | **222.7 ms** | **714.6 ms** | **616.0 / 713.6 ms** | **24.1 / 28.1 ms** | 44.8 / 76.5 MB |
| **600 docs** (3,006 resources · 6,013 tuples) | **`v0.5.0`** | 16986.6 ms | 2049.0 ms | 4919.1 ms | 4078.8 / 5532.6 ms | **39.5 / 73.4 ms** | 76.7 / 58.4 MB |

*Same 120-doc A/B corpus also measured 30 concurrent multi-user requests (`alice`/`bob`/`charlie`, 6 workers) at `68.6 ms` P50 / `168.6 ms` P95.*

> [!NOTE]
> **Current Production Boundaries (Roadmap toward `v0.6.0`)**
> - **Single-process gateway state**: `ScopeManager` epochs, cache invalidations, and `PrincipalRateLimiter` buckets reside in memory per `knote serve` instance; multi-replica clusters require an external coordinator (Redis / PostgreSQL) for synchronized `/v1/admin/revoke` propagation.
> - **Online BM25 default**: `knote serve` runs pre-indexed scoped BM25 + Claim graph traversal out of the box; `EmbeddingVectorScorer` (FIFO-bounded at 10,000 entries) is ready in `internal/knowledge/hybrid`, while offline build-time embedding persistence and `serve` wiring remain on the roadmap.
> - **Discovery scale (~10,000 resources per KB)**: Cold/uncached queries enumerate candidates and run parallel OpenFGA `BatchCheck` (512/batch × 4 workers), making cold latency linear with total resources (`~4.1s` at ~3k resources on 2C2G); Document-level OpenFGA `ListObjects` pushdown and incremental `knote build` are planned next.
> - **Deferred surfaces**: Remote GitOps repository sync and permissioned `/eval` remain unimplemented.

---

## Optional Modes & Developer Verification

<details>
<summary>Optional Interactive TUI Workbench (<code>knote tui</code> / Eino ADK)</summary>

```bash
KNOTE_KAG_FAKE=1 \
KNOTE_EINO_PROVIDER=openai-compatible \
KNOTE_EINO_MODEL=<model> \
KNOTE_EINO_API_KEY=<api-key> \
KNOTE_EINO_BASE_URL=<openai-compatible-base-url> \
./bin/knote tui --workspace tests/fixtures/basic-kb
```

Inside the TUI (`/build`, `/versions`, `/diff`, `/commit`, `/release`, `/checkout`), side-effecting commands require inline confirmation (`Enter`/`y` to approve, `n`/`Esc` to cancel). Permissioned TUI sessions persist encrypted-at-rest ACL watermarks under `.knote/sessions/` (`0700`/`0600` POSIX) and fail closed on scope drift on `/resume`. `/eval` stays disabled in permissioned mode.

</details>

<details>
<summary>Optional OpenSPG / KAG Python Backend (<code>--backend kag</code>)</summary>

The Python adapter ([`adapters/kag/knote_kag_adapter.py`](adapters/kag/knote_kag_adapter.py)) optionally connects to OpenSPG/KAG `0.8.0`:

```bash
# Deterministic fake smoke (no OpenSPG required)
KNOTE_KAG_FAKE=1 go test ./...
scripts/smoke_fake_mvp.sh

# Real OpenSPG + OpenFGA integration smoke (see doc/kag/permissioned-kag-real-smoke.md)
KNOTE_PERMISSIONED_GRAPH_REAL_SMOKE=1 \
KNOTE_PYTHON=/path/to/openspg-kag-0.8-python \
scripts/smoke_permissioned_graph_real.sh
```

</details>

<details>
<summary>CI Verification Matrix &amp; Release Governance</summary>

```bash
KNOTE_KAG_FAKE=1 go test -count=1 ./...
python3 -m unittest discover -s adapters/kag -p '*test*.py'
GOTOOLCHAIN=go1.25.12 go run github.com/openfga/cli/cmd/fga@v0.7.17 model test --tests internal/authz/model/authorization.fga.yaml
python3 tests/smoke/permissioned_graph_real_smoke.py --self-test
CGO_ENABLED=0 go build -o bin/knote ./cmd/knote
scripts/smoke_permissioned_binary.sh --bin bin/knote --timeout 180
```

`knote` uses Trunk-Based Development on `main` and cuts immutable `release/vMAJOR.MINOR.PATCH` branches/tags via GitHub Actions. See [`CONTRIBUTING.md`](CONTRIBUTING.md).

</details>

---

## Documentation Map

- [`doc/architecture.md`](doc/architecture.md) · [`doc/adr/`](doc/adr/) — Detailed pipeline internals, package topology, architecture decision records, and security invariants
- [`internal/authz/model/authorization.fga`](internal/authz/model/authorization.fga) — OpenFGA 1.1 ReBAC model definition
- [`CHANGELOG.md`](CHANGELOG.md) — Release history (`v0.1.x` – `v0.5.0`)
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — Trunk-Based workflow, release cutting, and CI rules
- [`AGENTS.md`](AGENTS.md) — Engineering invariants and package import boundaries (`tests/boundary/boundary_test.go`)
- [`doc/kag/permissioned-kag-operations.md`](doc/kag/permissioned-kag-operations.md) · [`doc/kag/permissioned-kag-acceptance.md`](doc/kag/permissioned-kag-acceptance.md) · [`doc/kag/permissioned-kag-real-smoke.md`](doc/kag/permissioned-kag-real-smoke.md) — Operator runbook and KAG real-smoke guides

---

## License

`knote` is licensed under the **[Functional Source License, Version 1.1, MIT Future License (`FSL-1.1-MIT`)](LICENSE)** — permitting internal use, non-commercial education and research, professional services for licensees, and non-competing redistribution today, and automatically converting each release to the permissive **MIT License** on the second anniversary of its publication.

Copyright (c) 2026 Ziqian Zhao.
