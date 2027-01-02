# knote

**A self-hosted, permissioned knowledge foundation delivered as a single static Go binary (`CGO_ENABLED=0`), providing an online Model Context Protocol (`2025-03-26`) and REST gateway backed by a transactional relational control plane, content-addressed object storage, and OpenFGA 1.1 delegated relationship-based access control (ReBAC).**

English | [简体中文](README_CN.md)

[![CI](https://img.shields.io/github/actions/workflow/status/zzqDeco/knote/ci.yml?branch=main&label=CI&logo=githubactions&logoColor=white)](https://github.com/zzqDeco/knote/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/zzqDeco/knote?include_prereleases&label=Release&color=0f766e)](https://github.com/zzqDeco/knote/releases)
[![Go 1.24.4](https://img.shields.io/badge/Go-1.24.4-00ADD8?logo=go&logoColor=white)](go.mod)
[![MCP 2025-03-26](https://img.shields.io/badge/MCP-2025--03--26-4F46E5)](#mcp-tools-and-http-api)
[![OpenFGA 1.1](https://img.shields.io/badge/OpenFGA-ReBAC_1.1-0ea5e9)](internal/authz/model/authorization.fga)
[![License: FSL-1.1-MIT](https://img.shields.io/badge/License-FSL--1.1--MIT-1e293b)](LICENSE)

---

## Overview

Conventional retrieval-augmented systems commonly enforce authorization as a post-retrieval filter or rely on caller-supplied principal identifiers. That pattern introduces well-known security and operational defects: cross-tenant inverse document frequency (IDF) leakage, existence-oracle side channels exposed through conflict responses or ranking anomalies, stale cached results following permission revocation, and brittle external indexing pipelines.

`knote` consolidates transactional storage management, structural Markdown indexing, fine-grained authorization, and evidence-first retrieval within a single static Go executable:

- **Dual-Plane Storage Architecture**: Separates a transactional relational control plane—implemented on **PostgreSQL 16+** (`pgx/v5`) or a local file-backed **EmbeddedStore** (`--data-dir`) for document metadata, revision history (up to 50 retained revisions per document), cross-document graph links, an authoritative ACL ledger, and a transactional OpenFGA outbox—from an immutable, SHA-256 content-addressed object data plane supporting **LocalStore** and a zero-SDK AWS Signature Version 4 **S3Store** compatible with AWS S3, Alibaba Cloud OSS, MinIO, and Cloudflare R2.
- **Unified Principal Permissions and Delegated ReBAC**: Enforces identical OpenFGA 1.1 permissions (`can_view`, `can_edit`, and `can_manage`) for human operators and AI agents across `organization`, `group`, `knowledge_base`, an acyclic eight-level directory hierarchy (`folder` through `folder_d8`, preserving OpenFGA `ReverseExpand`), and `document`, with instance-level `--read-only` protection and `ErrLastOrganizationAdmin` anti-lockout enforcement.
- **Managed Access Tokens and Scoped Credentials**: Supports revocable Personal and Agent Access Tokens (`knote_pat_...`, persisted strictly as SHA-256 hashes with immediate invalidation) alongside HS256 Bearer JWT and OIDC/JWKS (`RS256` and `ES256`) authentication. Individual access tokens can be restricted to `read_only` operations and scoped to an explicit subset of knowledge bases (`allowed_kbs`).
- **Pre-Ranking Authorization and Anti-Oracle Isolation**: Resolves the calling principal's authorized document set against OpenFGA *prior* to lexical or vector scoring, evaluates all claim-graph traversal hops under live batched authorization checks, and enforces authorization-before-storage semantics (`404 Not Found` on unauthorized reads and `403 Forbidden` on unauthorized mutations, preventing existence disclosure via `409 Conflict`).
- **Four-Stage Lexical Kernel and Pluggable Recall Perimeter**: Includes an in-process MVCC search kernel featuring bilingual query understanding and CamelCase sub-tokenization (Stage 0), pre-authorized document-level `Doc-IDF` BM25F+ with anchor soft-AND and out-of-domain gating (Stage 1), Top-48 exact-phrase and proximity window rescoring (Stage 2), and multi-chunk corroboration with per-document crowding decay (Stage 3). External scoring engines or vector stores can be integrated via the standard-library-only `pkg/recall` Go SDK or the `knote.recall.v1` HTTP webhook protocol (`stateless` and `indexed` modes) under strict fail-closed candidate verification and automatic fallback to the built-in kernel.
- **Multi-Replica Convergence and Minimal Dependency Footprint**: Maintains epoch-keyed query caching with automatic multi-replica convergence via `ScopeManager.SyncNow` and optional file-based or pure-Go Redis RESP2 state coordination. The server (`knote serve`) targets **Linux and macOS**, while the remote thin CLI (`doc`, `kb`, `perm`, `token`, `mcp-config`, `sync`, `pull`, `retrieve`, `status`, `revoke`, `gc`) cross-compiles cleanly for **Linux, macOS, and Windows** (`amd64` and `arm64`) with only **three direct external Go dependencies** (`openfga/go-sdk`, `jackc/pgx/v5`, and `gopkg.in/yaml.v3`).

---

## System Architecture

```mermaid
flowchart TB
  Clients["MCP Clients and Remote CLI (doc, kb, perm, token, mcp-config, sync, pull, retrieve)"]

  subgraph Gateway["knote serve - Online MCP and REST Gateway (Linux and macOS)"]
    Auth["Transport Authentication (Managed PAT, HS256 JWT, OIDC/JWKS, --mcp-stdio)"]
    API["HTTP Surface (/mcp, /v1/kbs, /v1/tokens, /v1/documents, /v1/permissions, /v1/admin, /healthz, /metrics)"]
    Scope["ScopeManager (ProjectionVersion, AuthzEpoch, Multi-Replica HA Coordination)"]
  end

  subgraph Core["Authorized Application Layer (internal/knowledge)"]
    DocMgr["DocumentManager (CRUD, Patch, Revisions, Move, If-Match ETag, Read-Only Guard)"]
    PermMgr["PermissionManager (Delegated ReBAC Governance and Anti-Lockout)"]
    Retriever["Evidence-First Retriever (Pre-Ranking AuthZ, 4-Stage BM25F+, Vector RRF, pkg/recall, Claim Graph)"]
  end

  subgraph State["Managed Storage and Authorization Plane"]
    DB["Control Plane (PostgreSQL 16+ or Embedded JSON, Revisions, Token Ledger, ACL Ledger, Outbox)"]
    Obj["Object Data Plane (S3, OSS, MinIO, R2 via SigV4 or Local SHA-256 CAS)"]
    FGA["OpenFGA 1.1 (Acyclic Eight-Level Folder DAG and Delegated ReBAC)"]
  end

  Clients --> Auth --> API --> Scope
  Scope --> DocMgr & PermMgr & Retriever
  DocMgr & PermMgr & Retriever <--> FGA
  DocMgr & PermMgr & Retriever <--> DB
  DocMgr & Retriever <--> Obj
```

Refer to [`doc/architecture.md`](doc/architecture.md) and [`AGENTS.md`](AGENTS.md) for package import boundaries and formal security invariants.

---

## Getting Started

### 1. Build from Source

```bash
CGO_ENABLED=0 go build -o bin/knote ./cmd/knote
```

Prebuilt release archives for Linux, macOS, and Windows are published on the [GitHub Releases](https://github.com/zzqDeco/knote/releases) page.

### 2. Initialize OpenFGA

```bash
docker run -d --name knote-openfga -p 127.0.0.1:8080:8080 \
  openfga/openfga:v1.15.1 run \
  --datastore-engine memory \
  --authn-method preshared \
  --authn-preshared-keys dev-openfga-token
```

Alternatively, execute `docker compose up -d` to launch a complete local stack. On startup, `knote serve` idempotently creates or reuses the configured OpenFGA store, uploads the embedded OpenFGA 1.1 authorization model, and reconciles authoritative tuples from `controlstore` whenever the store is empty. For production deployments, `KNOTE_OPENFGA_STORE_ID` and `KNOTE_OPENFGA_MODEL_ID` may be specified explicitly to pin store and model versions.

### 3. Start the Gateway Service

**Single-node local deployment (`--data-dir`)**:

```bash
export KNOTE_OPENFGA_ENDPOINT=http://127.0.0.1:8080
export KNOTE_OPENFGA_API_TOKEN=dev-openfga-token
export KNOTE_MCP_JWT_SECRET="replace-with-32-byte-random-secret"
export KNOTE_ADMIN_TOKEN="replace-with-admin-secret"

./bin/knote serve \
  --data-dir ./knote-data \
  --tenant acme \
  --kb EngKB \
  --org acme \
  --bootstrap-admin alice \
  --listen 127.0.0.1:8090
```

**High-availability production deployment (PostgreSQL and S3-compatible object storage)**:

```bash
./bin/knote serve \
  --db-url "postgres://knote:secret@db.internal:5432/knote?sslmode=verify-full" \
  --object-store "s3://knote-blobs/prod?endpoint=https://oss-cn-hangzhou.aliyuncs.com&region=cn-hangzhou" \
  --tenant acme --kb EngKB --org acme --bootstrap-admin alice \
  --listen 0.0.0.0:8090
```

### 4. Provision Access, Synchronize Documents, and Query

```bash
export KNOTE_ENDPOINT=http://127.0.0.1:8090

# Issue a revocable access token for the bootstrapped administrator via KNOTE_ADMIN_TOKEN
./bin/knote token create --principal alice --name alice-workstation --ttl 30d
export KNOTE_TOKEN="<issued-knote-pat-or-jwt>"

# Provision a group, assign folder permissions, and restrict sensitive directories
./bin/knote perm grant --type group --target eng --relation member --subject user:bob
./bin/knote perm grant --type organization --relation member --subject group:eng#member
./bin/knote perm grant --type folder --target eng --relation editor --subject group:eng#member
./bin/knote perm restrict --type folder --target hr

# Issue a read-only, knowledge-base-scoped token for an AI agent and generate its MCP configuration
./bin/knote token create --principal alice --name agent-ro --read-only --kb EngKB --ttl 30d
./bin/knote token list --principal alice
./bin/knote mcp-config --client generic --endpoint http://127.0.0.1:8090 --token "knote_pat_..." --kb EngKB

# Incrementally synchronize a local directory to the server and mirror remote changes back locally
./bin/knote sync ./docs --prefix eng --json
./bin/knote pull ./docs-mirror --prefix eng --json

# Manage individual documents and revision history
./bin/knote doc list --prefix eng
./bin/knote doc get eng/architecture.md --heading "Overview"
./bin/knote doc put eng/notes.md --file ./notes.md
./bin/knote doc patch eng/notes.md --heading "Overview" --content "Updated overview section."
./bin/knote doc history eng/notes.md
./bin/knote doc restore eng/notes.md --revision 2
./bin/knote doc mv eng/notes.md eng/archive/notes.md
./bin/knote doc rm eng/archive/notes.md

# Manage multiple knowledge bases (routed via --kb, X-Knote-KB, or ?kb=)
./bin/knote kb list
./bin/knote kb create sales  # Requires KNOTE_ADMIN_TOKEN
./bin/knote doc list --kb sales

# Execute pre-authorized Evidence-First retrieval with cross-document claim traversal
./bin/knote retrieve --query "settlement ledger invariants" --include-paths --json
./bin/knote status --json
```

---

## MCP Tools and HTTP API

### MCP Tools (`POST /mcp` · Protocol `2025-03-26` · `--mcp-stdio`)

When the server is launched with `--read-only` or the caller authenticates with a `read_only` access token, all mutating tools are omitted from `tools/list` and rejected on `tools/call`.

| Tool | Description | Disabled in Read-Only Mode |
| :--- | :--- | :---: |
| `knote_list_kbs` | Lists knowledge bases visible to the calling principal (exposed when multi-KB routing is enabled). | No |
| `knote_retrieve_evidence` | Performs pre-authorized, digest-verified Evidence-First retrieval (`query`, `top_k`, `path_prefix`, `include_paths`, optional `kb`). | No |
| `knote_open_citation` | Re-authorizes and opens a cited evidence excerpt under live OpenFGA permissions. | No |
| `knote_scope_status` | Returns content-free scope, projection version, and authorization epoch metadata. | No |
| `knote_list_documents` | Lists authorized folders and documents under an optional `path_prefix`. | No |
| `knote_read_document` | Reads a SHA-256-verified Markdown document (full text, specific `revision`, `heading`, or `start_line`/`end_line` slice). | No |
| `knote_list_revisions` | Lists up to 50 retained historical revisions of a document in reverse chronological order. | No |
| `knote_put_document` | Creates or replaces a document with optional optimistic concurrency (`if_match`, `create_only`). | Yes |
| `knote_patch_document` | Incrementally updates a heading section (`heading` and `content`) or applies exact text replacements (`edits`) with `if_match` and chunk embedding reuse. | Yes |
| `knote_restore_document` | Restores an active document to a retained historical revision as a new forward revision (`if_match`). | Yes |
| `knote_delete_document` | Deletes a document (`if_match`) and purges its direct ACL grants and retained revisions. | Yes |
| `knote_move_document` | Atomically moves or renames a document (requires `can_edit` on both source and destination; migrates direct ACL grants and revision history). | Yes |
| `knote_get_permissions` | Inspects direct ACL grants on an `organization`, `group`, `knowledge_base`, `folder`, or `document`. | No |
| `knote_update_permissions` | Atomically grants or revokes direct ACL entries (`can_manage` enforcement and last-organization-admin anti-lockout). | Yes |

### HTTP Endpoints

| Endpoint | Method(s) | Authentication | Description |
| :--- | :--- | :--- | :--- |
| `/mcp` | `POST` | Bearer PAT or JWT | Streamable HTTP MCP JSON-RPC 2.0 endpoint. |
| `/v1/kbs` | `GET` | Bearer PAT or JWT | Lists knowledge bases visible to the calling principal (filtered by `allowed_kbs` when scoped). |
| `/v1/documents` | `GET` | Bearer PAT or JWT | Lists authorized folders and documents (`?prefix=&kb=`). |
| `/v1/documents/<path>` | `GET` / `PUT` / `PATCH` / `DELETE` | Bearer PAT or JWT | Reads (`?revision=&heading=&start_line=&end_line=`), replaces (`If-Match`, `If-None-Match`), patches (`heading` or `edits`), or deletes (`If-Match`) a document. |
| `/v1/documents:revisions` | `GET` | Bearer PAT or JWT | Lists retained document revisions in reverse chronological order (`?path=&limit=`). |
| `/v1/documents:restore` | `POST` | Bearer PAT or JWT | Restores a retained historical revision as a new forward revision (`path`, `revision`, `if_match`). |
| `/v1/documents:move` | `POST` | Bearer PAT or JWT | Atomically moves or renames a document (`from_path`, `to_path`, `if_match`). |
| `/v1/permissions` | `GET` / `POST` | Bearer PAT or JWT | Inspects or updates direct ReBAC grants (`403 Forbidden` on unauthorized access; `409 Conflict` on last-admin removal). |
| `/v1/tokens` | `GET` / `POST` | Bearer PAT, JWT, or `KNOTE_ADMIN_TOKEN` | Lists or issues revocable SHA-256-hashed access tokens (`read_only`, `allowed_kbs`, `ttl_seconds`). |
| `/v1/tokens/<id>` | `DELETE` | Bearer PAT, JWT, or `KNOTE_ADMIN_TOKEN` | Immediately revokes a managed access token (principals may revoke only their own tokens; administrators may revoke any token). |
| `/v1/admin/kbs` | `POST` | `KNOTE_ADMIN_TOKEN` | Dynamically provisions and mounts a new knowledge base (`kb_id`, optional `organization_id`). |
| `/v1/admin/refresh` | `POST` | `KNOTE_ADMIN_TOKEN` | Forces scope synchronization and cache epoch rotation (audited). |
| `/v1/admin/revoke` | `POST` | `KNOTE_ADMIN_TOKEN` | Revokes or globally retires targets by `resource_ids` or `source_paths` (audited). |
| `/v1/admin/reconcile` | `POST` | `KNOTE_ADMIN_TOKEN` | Reconciles authoritative `controlstore` tuples into OpenFGA (`{"prune": bool}`, audited). |
| `/v1/admin/gc` | `POST` | `KNOTE_ADMIN_TOKEN` | Executes grace-window orphan blob garbage collection (`{"dry_run": bool, "min_age_seconds": N}`, audited). |
| `/healthz` | `GET` | Public | Liveness and scope synchronization status endpoint. |
| `/metrics` | `GET` | Optional `KNOTE_METRICS_TOKEN` | Closed-cardinality Prometheus exposition format (`0.0.4`) endpoint. |

---

## Configuration Reference

| Flag / Environment Variable | Default | Description |
| :--- | :--- | :--- |
| `--data-dir` / `KNOTE_DATA_DIR` | — | Local directory storing the embedded `control.json` control plane and `objects/` content-addressed store. |
| `--db-url` / `KNOTE_DB_URL` | — | Relational control-plane DSN (`postgres://...`, `file://...`, or `memory://`). |
| `--object-store` / `KNOTE_OBJECT_STORE` | — | Object data-plane DSN (`s3://bucket/prefix?endpoint=...&region=...`, `file://...`, or local path). |
| `--tenant` / `KNOTE_TENANT_ID` | `local` | Tenant identifier. |
| `--kb` / `KNOTE_KB_ID` | `KnoteKB` | Default knowledge base identifier. |
| `--kbs` / `KNOTE_KBS` | — | Comma-separated additional knowledge bases to mount on startup (`kb` or `kb@org`). |
| `--org` / `KNOTE_ORG_ID` | `default` | OpenFGA organization identifier. |
| `--bootstrap-admin` / `KNOTE_BOOTSTRAP_ADMIN` | — | Principal granted initial `organization#admin` and `member` relations idempotently on startup. |
| `--read-only` / `KNOTE_READ_ONLY` | `false` | Disables all document, permission, and token write operations across MCP and REST surfaces. |
| `--gc-interval` / `KNOTE_GC_INTERVAL` | `0` (disabled) | Interval for scheduled background orphan blob garbage collection (for example, `1h`). |
| `--gc-min-age` / `KNOTE_GC_MIN_AGE` | `1h` | Minimum grace period before unreferenced blobs become eligible for deletion. |
| `KNOTE_OPENFGA_ENDPOINT` / `KNOTE_OPENFGA_API_TOKEN` | Required | OpenFGA 1.1 endpoint and pre-shared API token (`KNOTE_OPENFGA_STORE_ID` and `KNOTE_OPENFGA_MODEL_ID` are optional and auto-bootstrapped via `--openfga-store-name` when omitted). |
| `KNOTE_MCP_JWT_SECRET`, `KNOTE_MCP_JWKS_URL`, or `KNOTE_ADMIN_TOKEN` | At least one (HTTP) | Configures HS256 JWT verification, OIDC/JWKS (`RS256`/`ES256`) verification, and/or administrative Managed PAT (`knote_pat_...`) provisioning. |
| `KNOTE_EMBEDDING_ENDPOINT` / `KNOTE_EMBEDDING_MODEL` | — | Optional OpenAI-compatible embeddings endpoint for write-time chunk vectorization and query-time Vector RRF (with optional `KNOTE_EMBEDDING_MIN_SCORE` cosine threshold). |
| `KNOTE_RECALL_PLUGIN` / `KNOTE_RECALL_PLUGIN_URL` | — | Optional pluggable recall integration via `pkg/recall` or the `knote.recall.v1` HTTP webhook protocol (`stateless` or `indexed` mode; `fallback` or `fuse` policy over built-in BM25F+; see [`doc/recall-plugins.md`](doc/recall-plugins.md)). |
| `KNOTE_CLUSTER_STATE_PATH` / `KNOTE_CLUSTER_REDIS_URL` | — | Optional multi-replica state coordination backend (file or Redis RESP2) and distributed rate limiter. |
| `KNOTE_ENDPOINT` / `KNOTE_TOKEN` | — | Remote gateway URL and bearer credential (PAT or JWT) used by the thin CLI (`doc`, `kb`, `perm`, `token`, `mcp-config`, `sync`, `pull`, `retrieve`, `status`). |

---

## Deployment

A reference high-availability topology (PostgreSQL 17, OpenFGA backed by PostgreSQL, Redis, S3-compatible object storage, and the multi-architecture `ghcr.io/zzqdeco/knote` container image) is provided in [`deploy/docker-compose.prod.yml`](deploy/docker-compose.prod.yml).

## License

`knote` is distributed under the **FSL-1.1-MIT** license. See [`LICENSE`](LICENSE) for full terms.
