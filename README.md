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

| Pillar | Capabilities (`v0.8.0`) |
| :--- | :--- |
| **Online MCP Gateway** | Streamable HTTP (`POST /mcp`, MCP `2025-03-26`) & `--mcp-stdio`, HS256 JWT or OIDC/JWKS (`RS256` & RFC 7515 `ES256` with coalesced key rotation), exact `Origin` allowlisting, bounded LRU per-principal rate limiting (`429` + `Retry-After`), HTTP concurrency gating (`503`), content-free Prometheus `GET /metrics` (`KNOTE_METRICS_TOKEN`), audited `/v1/admin/{refresh,revoke}`, and minimal distroless `Dockerfile` / `docker-compose.yml` |
| **Pure-Go Hybrid Engine** | Structure-aware Markdown compiler (YAML frontmatter, heading hierarchy, code-fence protection, exact byte/line spans, full-chunk `Statement` indexing, cross-doc Markdown/WikiLink `Claim` & `Relation` graph), pointer-keyed `O(1)` bundle validation (`ReadCurrentArtifactPointer`), OpenFGA `StreamedListObjects` pre-ranking discovery pushdown (`> 50` objects/type), pre-built ASCII/CJK scoped BM25 inverted-index postings, optional offline `embeddings.jsonl` persistence (incremental digest reuse) + `knote serve` pre-filtered Vector RRF fusion, `15s` TTL `RetrieveEvidence` live-revalidation cache, human-readable `EvidenceMetadata` citations, anti-oracle `top_k` / `path_prefix` scoping, and native Go multi-predicate `claim_bindings.jsonl` traversal (`depends_on`, `derived_from`, `part_of`, `related_to`, `supports`) |
| **Folder ReBAC & Declarative ACL** | Two-plane [OpenFGA 1.1 schema](internal/authz/model/authorization.fga) (`organization`, `knowledge_base`, acyclic 8-level `folder`..`folder_d8` DAG preserving OpenFGA `ReverseExpand` `StreamedListObjects`, `document`, `entity`, `claim`); `knote reconcile` syncs structural edges (`organization`, `parent`, `source_document`, `subject`, `object`) via `.knote/openfga_structural_state.json`, while `knote acl` compiles and delta-syncs declarative `.knote/acl.yaml` grants (`member`, `viewer`, `editor`, `restricted`) via `.knote/openfga_acl_state.json` without ever touching structural edges |
| **Lifecycle & CLI Control** | Immutable content-addressed bundles under `artifacts/current.json` with lock-serialized bundle GC (`--retain-bundles`), hot bundle reload via `/v1/admin/refresh`, resource & folder/source-path revocation (`knote revoke --source ...`), headless `knote retrieve`, closed-schema content-free JSONL telemetry & admin audit logs, and an ultra-lean binary with only three direct Go dependencies (`openfga/go-sdk`, `yaml.v3`, `golang.org/x/sys`) |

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
    PreAuth["StreamedListObjects Pushdown (>50/type) + Parallel BatchCheck"]
    Engine["Pure-Go Scoped Engine (Pointer Cache · Inverted BM25 · Offline Embeddings RRF · Claim Traversal · 15s Cache)"]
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
VERSION=v0.8.0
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

**Option C — Docker / Docker Compose** (`gcr.io/distroless/static-debian12:nonroot`)

```bash
docker build -t knote:local .
# After building ./workspace and setting KNOTE_OPENFGA_STORE_ID / KNOTE_OPENFGA_MODEL_ID / KNOTE_MCP_JWT_SECRET:
docker compose up -d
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

Now grant a user (`alice`) membership and read access. **`knote reconcile` manages structural edges only** (`organization`, `knowledge_base`, `folder`, `document`, `entity`, `claim`) and never touches human/IdP grants (`member`, `viewer`, `editor`, `restricted`) — manage grants either via declarative `.knote/acl.yaml` (`knote acl`) or directly via OpenFGA CLI/IdP:

```bash
cat <<'EOF' > ./my-kb/.knote/acl.yaml
version: 1
organization: acme
members:
  - user:alice
knowledge_base:
  viewers:
    - user:alice
EOF

# Sync declarative ACL grants (persists .knote/openfga_acl_state.json for future delta deletes)
./bin/knote acl --workspace ./my-kb --json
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
# Headless authorized retrieval (CLI script / CI, with optional --top-k and --path-prefix)
KNOTE_PERMISSIONED_PRINCIPAL=alice KNOTE_PERMISSIONED_IDENTITY_WATERMARK=wm_alice_v1 \
  ./bin/knote retrieve --workspace ./my-kb --query "zero-trust" --top-k 5 --path-prefix handbook.md --include-paths --json

# Immediate cache-epoch revocation by resource ID or workspace source/folder path (add --retire to globally retire)
./bin/knote revoke --endpoint http://127.0.0.1:8090 --source sources/handbook.md --json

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
| `GET /metrics` | Optional `KNOTE_METRICS_TOKEN` Bearer | Content-free, bounded-cardinality Prometheus `0.0.4` metrics (HTTP/MCP/tool/admin latency & counters, scope epochs, OpenFGA BatchCheck counts); disable with `--enable-metrics=false` |
| `POST /mcp` | Bearer JWT (`HS256` or `JWKS`) | Streamable HTTP MCP endpoint; enforces `--allowed-origins` (`403`), concurrency cap (`503`), per-principal rate limit (`429` + `Retry-After`), auth (`401`), method check (`405`), and strict JSON decoding (`-32602` on unknown/smuggled fields) |
| `POST /v1/admin/revoke` | `KNOTE_ADMIN_TOKEN` Bearer | Rotates cache epoch / invalidates `{resource_ids, source_paths, retire}` (expanding folder/file `source_paths` to all dependent resources) and optionally emits content-free audit JSONL |
| `POST /v1/admin/refresh` | `KNOTE_ADMIN_TOKEN` Bearer | Atomically reloads selected bundle projection & rotates epoch without restarting the server |

### MCP Tools Contract (`additionalProperties: false`)

| Tool | Input Schema | Behavior |
| :--- | :--- | :--- |
| `knote_retrieve_evidence` | `query` (string, minLength `1`, **required**), `include_paths` (boolean, optional), `top_k` (integer `1..100`, optional), `path_prefix` (string workspace-relative path/folder, optional) | Runs pre-ranked OpenFGA discovery + anti-oracle `path_prefix` scoping + scoped retrieval + live Claim traversal; returns `mode: "evidence_only"`, `evidence_package.items` with `metadata` (`source_path`, `title`, `heading_path`, `span`, `line_span`), seed-narrowed `supporting_evidence` chunks, and optional entity-claim `paths` |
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
| `KNOTE_METRICS_TOKEN` | `serve` (HTTP) | Optional Bearer token guarding `GET /metrics` scrapes (no surrounding whitespace) |
| `KNOTE_CLUSTER_STATE_PATH` | `serve` (HTTP) | Optional **absolute** shared file path enabling multi-replica HA epoch/revocation/refresh coordination (`FileStateCoordinator`, mutually exclusive with `KNOTE_CLUSTER_REDIS_URL`) |
| `KNOTE_CLUSTER_REDIS_URL` | `serve` (HTTP) | Optional `redis://` or `rediss://` URL enabling pure-Go RESP2 multi-replica HA coordination & SHA-256-keyed distributed rate limiting (mutually exclusive with `KNOTE_CLUSTER_STATE_PATH`) |
| `KNOTE_CLUSTER_KEY_PREFIX` / `KNOTE_CLUSTER_SYNC_INTERVAL` | `serve` (HTTP) | Optional Redis key prefix (default `knote:ha`) and coordinator sync interval (default `50ms`) |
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
| `KNOTE_PERMISSIONED_TELEMETRY_PATH` | Unset | Optional **absolute** path for closed-schema content-free telemetry JSONL |
| `KNOTE_EMBEDDING_ENDPOINT` | Unset | Optional OpenAI-compatible `/v1/embeddings` URL (non-loopback requires HTTPS) enabling offline `embeddings.jsonl` build & online Vector RRF |
| `KNOTE_EMBEDDING_MODEL` | Required if endpoint set | Embedding model identifier pinned across `build` (`embeddings.jsonl`) and `serve` / `retrieve` |
| `KNOTE_EMBEDDING_API_KEY` | Unset | Optional Bearer API key for `KNOTE_EMBEDDING_ENDPOINT` |
| `KNOTE_EMBEDDING_TIMEOUT` / `KNOTE_EMBEDDING_BATCH_SIZE` | `15s` / `64` | Per-batch HTTP timeout and batch size (`1..256`) for embedding requests |

### CLI Subcommands

| Command | Key Flags | Purpose |
| :--- | :--- | :--- |
| `knote serve` | `--workspace`, `--listen` (`127.0.0.1:8090`), `--mcp-stdio`, `--allowed-origins`, `--jwt-issuer`, `--jwt-audience`, `--rate-limit-rpm` (`300`), `--max-concurrent` (`64`), `--enable-metrics` (`true`) | Start Streamable HTTP or stdio MCP gateway |
| `knote build` | `--workspace`, `--retain-bundles` (`5`), `--no-embed`, `--json` | Build immutable bundle natively from `sources/` (plus optional `embeddings.jsonl` with digest reuse) and prune old bundles |
| `knote reconcile` | `--workspace`, `--org` (req), `--dry-run`, `--full`, `--state-file`, `--json` | Project & incrementally sync structural tuples (including acyclic 8-level `folder`..`folder_d8` hierarchy) to OpenFGA |
| `knote acl` | `--workspace`, `--file` (`.knote/acl.yaml`), `--dry-run`, `--full`, `--state-file`, `--json` | Compile & incrementally sync declarative human/IdP ACL grants (`member`/`viewer`/`editor`/`restricted`) to OpenFGA |
| `knote retrieve` | `--workspace`, `--query` (req), `--top-k`, `--path-prefix`, `--fake`, `--include-paths`, `--json` | Run headless Evidence-First retrieval from CLI |
| `knote revoke` | `--endpoint`, `--resource` (comma list), `--source` (comma path/folder list), `--retire`, `--refresh`, `--json` | Invalidate cache epochs, retire resources by ID or source path/folder prefix, or hot-reload bundle on `knote serve` |
| `knote status` | `--workspace`, `--json` | Inspect active bundle readiness, scope, and Git working tree state |
| `knote version` / `knote --version` | — | Print embedded version, commit, and build timestamp metadata |

---

## Benchmarks & Current Boundaries

Measured on an isolated **Aliyun ECS (2 vCPU / 2 GiB RAM, Debian 13.6)** co-located with live **OpenFGA `v1.15.1`** (`HIGHER_CONSISTENCY`, memory datastore) comparing `v0.5.0` vs `v0.6.0` static `linux/amd64` binaries (`36.76 MiB` → **`13.13 MiB`**, `-64.3%`):

| Corpus Scale | Release | Cold Query | Full Uncached P50 / P95 (RPCs) | Sparse ACL Uncached P50 / P95 (RPCs) | 15s Cached P50 / P95 | RSS (`knote` / OpenFGA) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| **120 docs** (606 resources · 1,213 tuples · sparse 5/120) | `v0.5.0` | 1335.1 ms | 720.6 / 825.0 ms (10) | 623.2 / 793.1 ms (9) | — | 41.1 / 74.5 MB |
| **120 docs** (606 resources · 1,213 tuples · sparse 5/120) | **`v0.6.0`** | **963.0 ms** | **331.5 / 514.0 ms (6)** | **87.0 / 99.2 ms (5 · 7.2x)** | — | **28.9 / 74.8 MB** |
| **600 docs** (3,006 resources · 6,013 tuples · sparse 10/600) | `v0.5.0` | 7158.2 ms | 3897.8 / 4611.7 ms (30) | 3821.7 / 4346.3 ms (29) | 39.4 / 52.6 ms | 72.8 / 56.6 MB |
| **600 docs** (3,006 resources · 6,013 tuples · sparse 10/600) | **`v0.6.0`** | **2626.1 ms** | **741.9 / 860.9 ms (6 · 5.3x)** | **263.1 / 363.7 ms (5 · 14.5x)** | **44.4 / 64.0 ms** | **63.7 / 55.5 MB** |

*On the same 120-doc A/B corpus, 30 concurrent multi-user requests (`alice`/`bob`/`charlie`, 6 workers) improved from `1074.9 / 4214.7 ms` (`v0.5.0`) to **`646.5 / 1534.7 ms`** (`v0.6.0`). End-to-end semantic hybrid retrieval on live OpenFGA verified incremental digest reuse (`reused=5, computed=2` on a 1-doc edit), zero-lexical-overlap vector hits (`query_embed_calls=1`, `77.0 ms`), and strict cross-principal isolation.*

*In `v0.7.0` vs **`v0.8.0`** (`13.41 MiB` → **`13.32 MiB`**) on the same Aliyun ECS host (`tmpfs` `/tmp` + real OpenFGA `v1.15.1`): direct in-memory Catalog projection & bundle CAS cut 120-doc multi-chunk cold/incremental builds from `4.11s`/`4.16s` to **`0.95s`/`1.56s`** (`90.71 MB` → **`10.03 MB`**, `-88.9%`, `0` projection journals) and 600-doc cold/incremental builds from `15.61s`/`122.48s` to **`1.01s`/`3.03s`** (**15.4x–40.4x faster**, `181.12 MB` → **`18.33 MB`**, `-89.9%`); the acyclic 8-level `folder`..`folder_d8` DAG kept 600-doc OpenFGA `ReverseExpand` queries fast (`821.2 ms` full / `298.9 ms` sparse / `39.5 ms` cached, `63.6 MB` RSS) with zero truncation, and live E2E verified nested folder ReBAC, cross-doc `Claim` traversal with >180-rune `Statement` & `EvidenceMetadata`, `knote acl` writes/no-op/real OpenFGA delta deletes, anti-oracle `top_k`/`path_prefix` scoping, and 2-replica HA `knote revoke --source sources/eng --retire` (`159.9 ms` cross-replica propagation).*

> [!NOTE]
> **Current Production Boundaries**
> - **Multi-replica HA coordination**: Single-node deployments remain zero-config; multi-replica clusters can synchronize `/v1/admin/revoke` (by `resource_ids` or `source_paths`), global `--retire`, and `/v1/admin/refresh` fail-closed via either a shared volume (`KNOTE_CLUSTER_STATE_PATH`) or pure-Go stdlib RESP2 Redis (`KNOTE_CLUSTER_REDIS_URL`, which also enforces distributed per-principal RPM limits). Replicas must share or sync published immutable bundles before refreshing; lagging replicas fail closed until caught up.
> - **Discovery scale (~10,000 resources per KB) & folder depth (`<= 8`)**: Discovery pushes `> 50`-object OpenFGA types down to a single `StreamedListObjects` RPC (falling back safely to parallel `BatchCheck` only on `Truncated` or `404`/`501`), while the stratified 8-level `folder`..`folder_d8` DAG keeps `TypeSystem.HasCycle == false` so OpenFGA stays on `ReverseExpand`. Local builds project purely in memory, reuse unchanged document chunks & embedding digests incrementally, and publish atomically via `StageArtifacts` + `PublishArtifacts` CAS with `--retain-bundles` GC.
> - **Deferred surfaces**: Remote GitOps repository sync and permissioned `/eval` remain unimplemented.

---

## Developer Verification

<details>
<summary>CI Verification Matrix &amp; Release Governance</summary>

```bash
go test -count=1 ./...
GOTOOLCHAIN=go1.25.12 go run github.com/openfga/cli/cmd/fga@v0.7.17 model test --tests internal/authz/model/authorization.fga.yaml
CGO_ENABLED=0 go build -o bin/knote ./cmd/knote
scripts/smoke_permissioned_binary.sh --bin bin/knote --timeout 180
```

`knote` uses Trunk-Based Development on `main` and cuts immutable `release/vMAJOR.MINOR.PATCH` branches/tags via GitHub Actions. See [`CONTRIBUTING.md`](CONTRIBUTING.md).

</details>

---

## Documentation Map

- [`doc/architecture.md`](doc/architecture.md) · [`doc/adr/`](doc/adr/) — Detailed pipeline internals, package topology, architecture decision records, and security invariants
- [`internal/authz/model/authorization.fga`](internal/authz/model/authorization.fga) — OpenFGA 1.1 ReBAC model definition
- [`CHANGELOG.md`](CHANGELOG.md) — Release history (`v0.1.x` – `v0.8.0`)
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — Trunk-Based workflow, release cutting, and CI rules
- [`AGENTS.md`](AGENTS.md) — Engineering invariants and package import boundaries (`tests/boundary/boundary_test.go`)

---

## License

`knote` is licensed under the **[Functional Source License, Version 1.1, MIT Future License (`FSL-1.1-MIT`)](LICENSE)** — permitting internal use, non-commercial education and research, professional services for licensees, and non-competing redistribution today, and automatically converting each release to the permissive **MIT License** on the second anniversary of its publication.

Copyright (c) 2026 Ziqian Zhao.
