# knote

**A self-contained, enterprise/team permissioned knowledge foundation — a single static Go binary (`CGO_ENABLED=0`) delivering an online MCP-first (`2025-03-26`) Evidence-First gateway with PostgreSQL + ObjectStore storage and OpenFGA 1.1 delegated ReBAC.**

English | [简体中文](README_CN.md)

[![CI](https://img.shields.io/github/actions/workflow/status/zzqDeco/knote/ci.yml?branch=main&label=CI&logo=githubactions&logoColor=white)](https://github.com/zzqDeco/knote/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/zzqDeco/knote?include_prereleases&label=Release&color=0f766e)](https://github.com/zzqDeco/knote/releases)
[![Go 1.24.4](https://img.shields.io/badge/Go-1.24.4-00ADD8?logo=go&logoColor=white)](go.mod)
[![MCP 2025-03-26](https://img.shields.io/badge/MCP-2025--03--26-4F46E5)](#mcp-tools--http-api)
[![OpenFGA 1.1](https://img.shields.io/badge/OpenFGA-ReBAC_1.1-0ea5e9)](internal/authz/model/authorization.fga)
[![License: FSL-1.1-MIT](https://img.shields.io/badge/License-FSL--1.1--MIT-1e293b)](LICENSE)

---

## Why knote

Most AI knowledge tools check permissions *after* vector/BM25 retrieval or trust caller-supplied user IDs, leaking cross-tenant IDF statistics, exposing document existence through `409`/ranking errors, serving stale cached content after revocation, and requiring fragile external build scripts.

`knote` manages its own transactional storage, graph links, permissions, and retrieval inside one pure-Go binary:

- **DB Control Plane + Content-Addressed ObjectStore**: Backed by **PostgreSQL** (`pgx/v5`) or zero-setup **EmbeddedStore** (`--data-dir`) for metadata/links/ACL ledger/outbox, plus SHA-256 tamper-verified **LocalStore** or zero-SDK pure-Go AWS SigV4 **S3Store** (AWS S3, Aliyun OSS, MinIO, R2) for immutable document blobs.
- **Account-Aligned Online CRUD & Delegated ReBAC**: Users and Agents operate with the exact same OpenFGA 1.1 permissions (`can_view`, `can_edit`, `can_manage`) across `organization`, `group`, `knowledge_base`, acyclic 8-level `folder`..`folder_d8`, and `document`, with optional `--read-only` gateway mounts and `ErrLastOrganizationAdmin` anti-lockout.
- **Pre-Ranking Authorization & Anti-Oracle Isolation**: Every query authorizes candidates against OpenFGA *before* scoring, computes scoped BM25 IDF/postings strictly inside that principal's allowed set, validates every Claim traversal hop live, and enforces anti-oracle checks (`404` on read deny, `403` on write deny, identical error strings for denied and missing resources).
- **Zero-Refresh Multi-Replica Consistency**: Adding a new document updates `ProjectionVersion` in place without flushing `QueryCache`; updates, deletes, moves, and ACL changes advance `authz_epoch`, record revocations, and auto-sync every replica via `ScopeManager.SyncNow`.
- **Platform Scope**: `knote serve` runs on **Linux & macOS**; the remote thin CLI (`knote doc`, `knote perm`, `knote sync`, `knote retrieve`, `knote status`, `knote revoke`) cross-compiles cleanly for **Linux, macOS, and Windows** (`amd64` / `arm64`) with only **3 direct Go dependencies** (`openfga/go-sdk`, `jackc/pgx/v5`, `gopkg.in/yaml.v3`).

---

## System Architecture

```mermaid
flowchart TB
  Clients["MCP Clients & Remote CLI (doc / perm / sync / retrieve · Linux/macOS/Windows)"]

  subgraph Gateway["knote serve · Online MCP & REST Gateway (Linux/macOS)"]
    Auth["Transport Auth (HS256 JWT · OIDC/JWKS RS256/ES256 · --mcp-stdio)"]
    API["/mcp · /v1/documents* · /v1/permissions · /v1/admin/* · /healthz · /metrics"]
    Scope["Auto-Syncing ScopeManager (ProjectionVersion / AuthzEpoch · Multi-Replica HA)"]
  end

  subgraph Core["Authorized Services (internal/knowledge/*)"]
    DocMgr["DocumentManager (list/read/put/delete/move · If-Match ETag · --read-only)"]
    PermMgr["PermissionManager (org/group/kb/folder/doc · anti-lockout)"]
    Retriever["Evidence-First Retriever (StreamedListObjects + MVCC BM25 + Vector RRF + Claim Graph)"]
  end

  subgraph State["Managed Storage & ReBAC"]
    DB["controlstore (PostgreSQL 16+ / Embedded JSON + Outbox + Changelog)"]
    Obj["objectstore (S3/OSS/MinIO SigV4 / Local SHA-256 CAS)"]
    FGA["OpenFGA 1.1 (Acyclic 8-Level Folder DAG + Delegated Manager)"]
  end

  Clients --> Auth --> API --> Scope
  Scope --> DocMgr & PermMgr & Retriever
  DocMgr & PermMgr & Retriever <--> FGA
  DocMgr & PermMgr & Retriever <--> DB
  DocMgr & Retriever <--> Obj
```

See [`doc/architecture.md`](doc/architecture.md) and [`AGENTS.md`](AGENTS.md) for package boundaries and invariants.

---

## Quick Start (5 Minutes)

### 1. Build or Download `knote`

```bash
CGO_ENABLED=0 go build -o bin/knote ./cmd/knote
```

### 2. Start OpenFGA (Auto-Bootstrapped)

```bash
docker run -d --name knote-openfga -p 127.0.0.1:8080:8080 \
  openfga/openfga:v1.15.1 run \
  --datastore-engine memory \
  --authn-method preshared \
  --authn-preshared-keys dev-openfga-token
```

Or launch the full local stack in one command with `docker compose up -d` — `knote serve` automatically creates/reuses the OpenFGA store, uploads the embedded OpenFGA 1.1 model, and replays authoritative tuples from `controlstore` if OpenFGA starts empty. (Set `KNOTE_OPENFGA_STORE_ID` and `KNOTE_OPENFGA_MODEL_ID` explicitly to pin IDs in production.)

### 3. Start `knote serve` with Managed Storage

**Single-node local storage (`--data-dir`)**:

```bash
export KNOTE_OPENFGA_ENDPOINT=http://127.0.0.1:8080
export KNOTE_OPENFGA_API_TOKEN=dev-openfga-token
export KNOTE_MCP_JWT_SECRET="replace-with-32-byte-random-secret"

./bin/knote serve \
  --data-dir ./knote-data \
  --tenant acme \
  --kb EngKB \
  --org acme \
  --bootstrap-admin alice \
  --listen 127.0.0.1:8090
```

**Production HA storage (PostgreSQL + S3/OSS/MinIO)**:

```bash
./bin/knote serve \
  --db-url "postgres://knote:secret@db.internal:5432/knote?sslmode=verify-full" \
  --object-store "s3://knote-blobs/prod?endpoint=https://oss-cn-hangzhou.aliyuncs.com&region=cn-hangzhou" \
  --tenant acme --kb EngKB --org acme --bootstrap-admin alice \
  --listen 0.0.0.0:8090
```

### 4. Manage Permissions, Sync Docs & Query via Thin CLI

```bash
export KNOTE_ENDPOINT=http://127.0.0.1:8090
export KNOTE_TOKEN="<signed-jwt-for-alice>"

# Create a group, add bob, grant folder access, and restrict hr/
./bin/knote perm grant --type group --target eng --relation member --subject user:bob
./bin/knote perm grant --type organization --relation member --subject group:eng#member
./bin/knote perm grant --type folder --target eng --relation editor --subject group:eng#member
./bin/knote perm restrict --type folder --target hr

# Issue revocable managed Personal / Agent Access Tokens (PAT) & emit ready-to-paste MCP config
./bin/knote token create --principal alice --name fx-agent --read-only --kb EngKB --ttl 30d
./bin/knote token list --principal alice
./bin/knote mcp-config --client fx --endpoint http://127.0.0.1:8090 --token "knote_pat_..." --kb EngKB

# Sync a local Markdown folder (digest-verified incremental upload) and pull remote changes back locally
./bin/knote sync ./docs --prefix eng --json
./bin/knote pull ./docs-mirror --prefix eng --json

# CRUD individual documents
./bin/knote doc list --prefix eng
./bin/knote doc get eng/architecture.md --heading "Overview"
./bin/knote doc put eng/notes.md --file ./notes.md
./bin/knote doc patch eng/notes.md --heading "Overview" --content "Updated overview section."
./bin/knote doc history eng/notes.md
./bin/knote doc restore eng/notes.md --revision 2
./bin/knote doc mv eng/notes.md eng/archive/notes.md
./bin/knote doc rm eng/archive/notes.md

# Multi-KB management & routing (optional --kb / X-Knote-KB / ?kb=)
./bin/knote kb list
./bin/knote kb create sales  # requires KNOTE_ADMIN_TOKEN
./bin/knote doc list --kb sales

# Retrieve pre-authorized Evidence-First context with cross-doc Claim traversal
./bin/knote retrieve --query "settlement ledger invariants" --include-paths --json
./bin/knote status --json
```

---

## MCP Tools & HTTP API

### MCP Tools (`POST /mcp` · Protocol `2025-03-26` · `--mcp-stdio`)

| Tool | Purpose | Hidden / Blocked in `--read-only` |
| :--- | :--- | :---: |
| `knote_list_kbs` | List knowledge bases visible to the calling principal (when multi-KB resolver is enabled) | No |
| `knote_retrieve_evidence` | Pre-authorized, digest-verified Evidence-First retrieval (`query`, `top_k`, `path_prefix`, `include_paths`, optional `kb`) | No |
| `knote_open_citation` | Re-verify and open a cited item under live OpenFGA permissions | No |
| `knote_scope_status` | Content-free scope and epoch metadata | No |
| `knote_list_documents` | List authorized folders and documents (`path_prefix`) | No |
| `knote_read_document` | Read a verified Markdown document (full, `revision`, `heading`, or `start_line`/`end_line`) | No |
| `knote_list_revisions` | List retained historical revisions (up to 50) newest-first | No |
| `knote_put_document` | Create or update a document (`if_match`, `create_only`) | Yes |
| `knote_patch_document` | Incrementally patch a heading section (`heading` + `content`) or exact text snippets (`edits`) with `if_match` & chunk vector reuse | Yes |
| `knote_restore_document` | Restore an active document to a retained historical revision as a new forward revision (`if_match`) | Yes |
| `knote_delete_document` | Delete a document (`if_match`) and purge its direct ACL grants & revisions | Yes |
| `knote_move_document` | Atomically move/rename a document (requires `can_edit` on both source & dest; migrates direct ACL grants & history) | Yes |
| `knote_get_permissions` | Inspect direct ACL grants (`organization`, `group`, `knowledge_base`, `folder`, `document`) | No |
| `knote_update_permissions` | Atomically grant/revoke direct ACL grants (`can_manage` + anti-lockout) | Yes |

### HTTP Endpoints

| Endpoint | Method(s) | Auth | Notes |
| :--- | :--- | :--- | :--- |
| `/mcp` | `POST` | Bearer JWT | Streamable HTTP MCP JSON-RPC 2.0 |
| `/v1/kbs` | `GET` | Bearer JWT | List knowledge bases visible to the calling principal |
| `/v1/documents` | `GET` | Bearer JWT | List authorized folders/documents (`?prefix=&kb=`) |
| `/v1/documents/<path>` | `GET` / `PUT` / `PATCH` / `DELETE` | Bearer JWT | Read (`?revision=&heading=&start_line=&end_line=`), write (`If-Match`/`If-None-Match`), incremental patch (`heading` or `edits`), delete (`If-Match`) |
| `/v1/documents:revisions` | `GET` | Bearer JWT | List retained document revisions newest-first (`?path=&limit=`) |
| `/v1/documents:restore` | `POST` | Bearer JWT | Restore a retained historical revision as a new forward revision (`path`, `revision`, `if_match`) |
| `/v1/documents:move` | `POST` | Bearer JWT | Atomic move/rename (`from_path`, `to_path`, `if_match`) |
| `/v1/permissions` | `GET` / `POST` | Bearer PAT / JWT | Inspect/update direct ReBAC grants (`403` anti-oracle, `409` last org admin) |
| `/v1/tokens` | `GET` / `POST` | Bearer PAT / JWT or `KNOTE_ADMIN_TOKEN` | List or mint revocable SHA-256 managed PATs (`read_only`, `allowed_kbs`, `ttl_seconds`) |
| `/v1/tokens/<id>` | `DELETE` | Bearer PAT / JWT or `KNOTE_ADMIN_TOKEN` | Immediately revoke a managed PAT (self-service own tokens or admin any token) |
| `/v1/admin/kbs` | `POST` | `KNOTE_ADMIN_TOKEN` | Dynamically create & mount a new knowledge base (`kb_id`, optional `organization_id`) |
| `/v1/admin/refresh` | `POST` | `KNOTE_ADMIN_TOKEN` | Force scope refresh & cache epoch rotation (audited) |
| `/v1/admin/revoke` | `POST` | `KNOTE_ADMIN_TOKEN` | Revoke/retire by `resource_ids` or `source_paths` (audited) |
| `/v1/admin/reconcile` | `POST` | `KNOTE_ADMIN_TOKEN` | Replay authoritative controlstore tuples into OpenFGA (`{"prune": bool}`, audited) |
| `/v1/admin/gc` | `POST` | `KNOTE_ADMIN_TOKEN` | Grace-window orphan blob GC (`{"dry_run": bool, "min_age_seconds": N}`, audited) |
| `/healthz` | `GET` | Public | Liveness & scope sync status |
| `/metrics` | `GET` | Optional `KNOTE_METRICS_TOKEN` | Closed-cardinality Prometheus exposition (`0.0.4`) |

---

## Configuration Reference

| Flag / Env Var | Default | Description |
| :--- | :--- | :--- |
| `--data-dir` / `KNOTE_DATA_DIR` | — | Local directory holding embedded `control.json` and `objects/` CAS |
| `--db-url` / `KNOTE_DB_URL` | — | Control plane DSN (`postgres://...`, `file://...`, `memory://`) |
| `--object-store` / `KNOTE_OBJECT_STORE` | — | Blob data plane DSN (`s3://bucket/prefix?endpoint=...&region=...`, `file://...`, path) |
| `--tenant` / `KNOTE_TENANT_ID` | `local` | Tenant identifier |
| `--kb` / `KNOTE_KB_ID` | `KnoteKB` | Default knowledge base identifier |
| `--kbs` / `KNOTE_KBS` | — | Comma-separated additional KB IDs to mount on startup (`kb` or `kb@org`) |
| `--org` / `KNOTE_ORG_ID` | `default` | OpenFGA organization identifier |
| `--bootstrap-admin` / `KNOTE_BOOTSTRAP_ADMIN` | — | Idempotently grants initial `organization#admin` + `member` |
| `--read-only` / `KNOTE_READ_ONLY` | `false` | Hides and rejects all document & permission mutations |
| `--gc-interval` / `KNOTE_GC_INTERVAL` | `0` (off) | Optional periodic background orphan blob GC interval (e.g. `1h`) |
| `--gc-min-age` / `KNOTE_GC_MIN_AGE` | `1h` | Minimum orphan blob age before scheduled GC deletes it |
| `KNOTE_OPENFGA_ENDPOINT` / `API_TOKEN` | Required | OpenFGA 1.1 endpoint & token (`STORE_ID`/`MODEL_ID` optional — auto-bootstrapped via `--openfga-store-name` when omitted) |
| `KNOTE_MCP_JWT_SECRET`, `KNOTE_MCP_JWKS_URL`, or `KNOTE_ADMIN_TOKEN` | At least one (HTTP) | HS256 JWT secret, OIDC/JWKS URL (`RS256`/`ES256`), and/or Admin token for Managed PAT bootstrap (`knote_pat_...`) |
| `KNOTE_EMBEDDING_ENDPOINT` / `KNOTE_EMBEDDING_MODEL` | — | Optional OpenAI-compatible embeddings for write-time chunk vectors & query-time Vector RRF (optional `KNOTE_EMBEDDING_MIN_SCORE` cosine floor) |
| `KNOTE_RECALL_PLUGIN` / `KNOTE_RECALL_PLUGIN_URL` | — | Optional pluggable recall driver (`pkg/recall` or HTTP Webhook `stateless`/`indexed`, `fallback`/`fuse` over built-in BM25F — see [`doc/recall-plugins.md`](doc/recall-plugins.md)) |
| `KNOTE_CLUSTER_STATE_PATH` / `KNOTE_CLUSTER_REDIS_URL` | — | Optional multi-replica HA state coordinator & Redis distributed rate limiter |
| `KNOTE_ENDPOINT` / `KNOTE_TOKEN` | — | Remote server URL and PAT/JWT used by CLI (`doc`, `perm`, `token`, `mcp-config`, `sync`, `pull`, `retrieve`, `status`) |

---

See [`deploy/docker-compose.prod.yml`](deploy/docker-compose.prod.yml) for a production HA topology (PostgreSQL 17 + OpenFGA-on-PG + Redis + MinIO/S3 + GHCR multi-arch `knote` image).

## License

Licensed under **FSL-1.1-MIT** — see [`LICENSE`](LICENSE).
