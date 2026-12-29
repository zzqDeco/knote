# knote

**自托管的企业/团队级安全知识底座 —— 单一静态 Go 二进制（`CGO_ENABLED=0`），以在线 MCP（`2025-03-26`）为首要协议，采用 PostgreSQL 控制面 + 抽象 ObjectStore 数据面，并基于 OpenFGA 1.1 实现分级委托 ReBAC。**

[English](README.md) | 简体中文

[![CI](https://img.shields.io/github/actions/workflow/status/zzqDeco/knote/ci.yml?branch=main&label=CI&logo=githubactions&logoColor=white)](https://github.com/zzqDeco/knote/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/zzqDeco/knote?include_prereleases&label=Release&color=0f766e)](https://github.com/zzqDeco/knote/releases)
[![Go 1.24.4](https://img.shields.io/badge/Go-1.24.4-00ADD8?logo=go&logoColor=white)](go.mod)
[![MCP 2025-03-26](https://img.shields.io/badge/MCP-2025--03--26-4F46E5)](#mcp-工具与-http-接口)
[![OpenFGA 1.1](https://img.shields.io/badge/OpenFGA-ReBAC_1.1-0ea5e9)](internal/authz/model/authorization.fga)
[![License: FSL-1.1-MIT](https://img.shields.io/badge/License-FSL--1.1--MIT-1e293b)](LICENSE)

---

## 为什么选择 knote

传统 AI 知识库通常在向量/BM25 检索*之后*再过滤权限，或者依赖繁琐的外部离线编译脚本，容易出现跨租户 IDF 泄漏、通过 `409` / 报错差异探测受限文档存在、权限撤销后命中陈旧缓存等问题。

`knote` 在单一纯 Go 二进制内自管事务存储、知识图谱链接、分级权限与安全检索：

- **DB 控制面 + 内容寻址 ObjectStore 数据面**：控制面支持生产级 **PostgreSQL**（纯 Go `pgx/v5`）与开箱即用 **EmbeddedStore**（`--data-dir`）；不可变文档 Blob 支持防篡改 SHA-256 **LocalStore** 与零 SDK 纯 Go AWS SigV4 **S3Store**（兼容 AWS S3、阿里云 OSS、MinIO、R2）。
- **账号权限一致的在线 CRUD 与分级委托 ReBAC**：Agent 与人类账号共享同一套 OpenFGA 1.1 权限（`can_view` / `can_edit` / `can_manage`），覆盖 `organization`、`group`、`knowledge_base`、无环 8 层 `folder`..`folder_d8` 与 `document`，支持 `--read-only` 只读挂载与 `ErrLastOrganizationAdmin` 防最后一个组织管理员自锁。
- **排序前授权与严格防探测**：查询在打分前向 OpenFGA 鉴权，BM25 IDF 仅在当前主体允许的子集内计算；文档读/删/改/移先鉴权再判断存在性或 `If-Match`（读拒绝返回 `404`，写拒绝返回 `403`，禁止通过 `409` 探测路径存在）。
- **免手动刷新的多副本自动同步**：新增文档仅前推 `ProjectionVersion` 而不清空 `QueryCache`；更新、删除、移动及 ACL 变更自动推进 `authz_epoch`、记录撤销事件并由各副本 `ScopeManager.SyncNow` 自动收敛。
- **平台与依赖极简**：服务端 `knote serve` 支持 **Linux & macOS**；远程薄 CLI（`doc` / `perm` / `sync` / `retrieve` / `status` / `revoke`）支持 **Linux、macOS 与 Windows**（`amd64` / `arm64`）交叉编译，仅保留 **3 个直接 Go 依赖**（`openfga/go-sdk`、`jackc/pgx/v5`、`gopkg.in/yaml.v3`）。

---

## 系统架构

```mermaid
flowchart TB
  Clients["MCP 客户端与远程薄 CLI (doc / perm / sync / retrieve · Linux/macOS/Windows)"]

  subgraph Gateway["knote serve · 在线 MCP 与 REST 网关 (Linux/macOS)"]
    Auth["传输层鉴权 (HS256 JWT · OIDC/JWKS RS256/ES256 · --mcp-stdio)"]
    API["/mcp · /v1/documents* · /v1/permissions · /v1/admin/* · /healthz · /metrics"]
    Scope["自动同步 ScopeManager (ProjectionVersion / AuthzEpoch · 多副本 HA)"]
  end

  subgraph Core["受权服务层 (internal/knowledge/*)"]
    DocMgr["DocumentManager (list/read/put/delete/move · If-Match ETag · --read-only)"]
    PermMgr["PermissionManager (org/group/kb/folder/doc · 防自锁)"]
    Retriever["Evidence-First 检索引擎 (StreamedListObjects + MVCC BM25 + Vector RRF + Claim 图谱)"]
  end

  subgraph State["托管存储与 ReBAC"]
    DB["controlstore (PostgreSQL 16+ / Embedded JSON + Outbox + Changelog)"]
    Obj["objectstore (S3/OSS/MinIO SigV4 / Local SHA-256 CAS)"]
    FGA["OpenFGA 1.1 (无环 8 层目录 DAG + 分级委托 Manager)"]
  end

  Clients --> Auth --> API --> Scope
  Scope --> DocMgr & PermMgr & Retriever
  DocMgr & PermMgr & Retriever <--> FGA
  DocMgr & PermMgr & Retriever <--> DB
  DocMgr & Retriever <--> Obj
```

详见 [`doc/architecture.md`](doc/architecture.md) 与 [`AGENTS.md`](AGENTS.md)。

---

## 快速开始（5 分钟）

### 1. 编译 `knote`

```bash
CGO_ENABLED=0 go build -o bin/knote ./cmd/knote
```

### 2. 启动 OpenFGA（零手工自动初始化）

```bash
docker run -d --name knote-openfga -p 127.0.0.1:8080:8080 \
  openfga/openfga:v1.15.1 run \
  --datastore-engine memory \
  --authn-method preshared \
  --authn-preshared-keys dev-openfga-token
```

或者直接执行 `docker compose up -d` 一键拉起全套本地服务：`knote serve` 会自动幂等创建/复用 OpenFGA Store、上传内嵌的 OpenFGA 1.1 模型，并在检测到 OpenFGA 为空（例如内存模式重启）时从 `controlstore` 自动重放全部权威 Tuples。（生产环境仍可显式设置 `KNOTE_OPENFGA_STORE_ID` 与 `KNOTE_OPENFGA_MODEL_ID` 固定版本。）

### 3. 启动 `knote serve`

**单机开发模式（`--data-dir`）**：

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

**生产 HA 模式（PostgreSQL + S3/OSS/MinIO）**：

```bash
./bin/knote serve \
  --db-url "postgres://knote:secret@db.internal:5432/knote?sslmode=verify-full" \
  --object-store "s3://knote-blobs/prod?endpoint=https://oss-cn-hangzhou.aliyuncs.com&region=cn-hangzhou" \
  --tenant acme --kb EngKB --org acme --bootstrap-admin alice \
  --listen 0.0.0.0:8090
```

### 4. 通过薄 CLI 管理权限、同步文档并检索

```bash
export KNOTE_ENDPOINT=http://127.0.0.1:8090
export KNOTE_TOKEN="<signed-jwt-for-alice>"

# 建组、授权目录并限制 hr/ 目录
./bin/knote perm grant --type group --target eng --relation member --subject user:bob
./bin/knote perm grant --type organization --relation member --subject group:eng#member
./bin/knote perm grant --type folder --target eng --relation editor --subject group:eng#member
./bin/knote perm restrict --type folder --target hr

# 签发可单点吊销的个人 / Agent 访问令牌（PAT）并一键生成 MCP 客户端配置
./bin/knote token create --principal alice --name fx-agent --read-only --kb EngKB --ttl 30d
./bin/knote token list --principal alice
./bin/knote mcp-config --client fx --endpoint http://127.0.0.1:8090 --token "knote_pat_..." --kb EngKB

# 增量推送本地 Markdown 目录，或按摘要增量反向拉取远端文档到本地
./bin/knote sync ./docs --prefix eng --json
./bin/knote pull ./docs-mirror --prefix eng --json

# 单文档增删改查与移动
./bin/knote doc list --prefix eng
./bin/knote doc get eng/architecture.md --heading "Overview"
./bin/knote doc put eng/notes.md --file ./notes.md
./bin/knote doc patch eng/notes.md --heading "Overview" --content "更新后的章节内容。"
./bin/knote doc history eng/notes.md
./bin/knote doc restore eng/notes.md --revision 2
./bin/knote doc mv eng/notes.md eng/archive/notes.md
./bin/knote doc rm eng/archive/notes.md

# 多知识库管理与路由（可选 --kb / X-Knote-KB / ?kb=）
./bin/knote kb list
./bin/knote kb create sales  # 需设置 KNOTE_ADMIN_TOKEN
./bin/knote doc list --kb sales

# 带跨文档 Claim 图谱遍历的受权检索
./bin/knote retrieve --query "settlement ledger invariants" --include-paths --json
./bin/knote status --json
```

---

## MCP 工具与 HTTP 接口

### MCP 工具（`POST /mcp` · 协议 `2025-03-26` · `--mcp-stdio`）

| 工具 | 说明 | `--read-only` 隐藏/拦截 |
| :--- | :--- | :---: |
| `knote_list_kbs` | 列出当前主体可见的知识库（多 KB 模式启用时暴露） | 否 |
| `knote_retrieve_evidence` | 排序前鉴权、摘要验证的 Evidence-First 检索（`query`, `top_k`, `path_prefix`, `include_paths`, 可选 `kb`） | 否 |
| `knote_open_citation` | 实时二次鉴权并打开引用条目 | 否 |
| `knote_scope_status` | 返回无内容的作用域与 Epoch 状态 | 否 |
| `knote_list_documents` | 列出当前主体可见的目录与文档（`path_prefix`） | 否 |
| `knote_read_document` | 读取已校验文档（全文、`revision`、`heading` 或 `start_line`/`end_line`） | 否 |
| `knote_list_revisions` | 按最新优先列出文档保留的历史版本（最多 50 版） | 否 |
| `knote_put_document` | 创建或更新文档（支持 `if_match`、`create_only`） | 是 |
| `knote_patch_document` | 局部增量编辑（按 `heading` 章节替换或 `edits` 精确片段替换，支持 `if_match` 与未变块向量复用） | 是 |
| `knote_restore_document` | 将文档回滚至指定历史版本并生成新的前向版本（`if_match`） | 是 |
| `knote_delete_document` | 删除文档（`if_match`）并自动清理其直接 ACL 与历史版本 | 是 |
| `knote_move_document` | 原子移动/重命名（要求源与目标均有 `can_edit`，自动迁移直接 ACL 与历史版本） | 是 |
| `knote_get_permissions` | 查看 `organization`/`group`/`knowledge_base`/`folder`/`document` 直接授权 | 否 |
| `knote_update_permissions` | 原子授予/撤销直接授权（`can_manage` + 防自锁） | 是 |

### HTTP 接口

| 路径 | 方法 | 鉴权 | 说明 |
| :--- | :--- | :--- | :--- |
| `/mcp` | `POST` | Bearer JWT | Streamable HTTP MCP JSON-RPC 2.0 |
| `/v1/kbs` | `GET` | Bearer JWT | 列出当前主体可见的知识库 |
| `/v1/documents` | `GET` | Bearer JWT | 列出可见目录与文档（`?prefix=&kb=`） |
| `/v1/documents/<path>` | `GET` / `PUT` / `PATCH` / `DELETE` | Bearer JWT | 读取历史或切片（`?revision=&heading=&start_line=&end_line=`）、全量写入、局部增量编辑、删除 |
| `/v1/documents:revisions` | `GET` | Bearer JWT | 按最新优先列出文档保留的历史版本（`?path=&limit=`） |
| `/v1/documents:restore` | `POST` | Bearer JWT | 回滚至指定历史版本并生成新版本（`path`, `revision`, `if_match`） |
| `/v1/documents:move` | `POST` | Bearer JWT | 原子移动/重命名 |
| `/v1/permissions` | `GET` / `POST` | Bearer PAT / JWT | 查询/变更直接 ReBAC 授权（`403` 防探测、`409` 最后一个组织管理员防自锁） |
| `/v1/tokens` | `GET` / `POST` | Bearer PAT / JWT 或 `KNOTE_ADMIN_TOKEN` | 列出或签发托管 PAT 令牌（SHA-256 哈希落盘，支持 `read_only`、`allowed_kbs`、`ttl_seconds`） |
| `/v1/tokens/<id>` | `DELETE` | Bearer PAT / JWT 或 `KNOTE_ADMIN_TOKEN` | 秒级单点吊销托管 PAT（普通账号仅可吊销自有令牌，管理员可吊销任意令牌） |
| `/v1/admin/kbs` | `POST` | `KNOTE_ADMIN_TOKEN` | 动态创建并挂载新知识库（`kb_id`, 可选 `organization_id`） |
| `/v1/admin/refresh` | `POST` | `KNOTE_ADMIN_TOKEN` | 强制刷新作用域与缓存 Epoch（带审计） |
| `/v1/admin/revoke` | `POST` | `KNOTE_ADMIN_TOKEN` | 按 `resource_ids` 或 `source_paths` 吊销/退休（带审计） |
| `/v1/admin/reconcile` | `POST` | `KNOTE_ADMIN_TOKEN` | 从 `controlstore` 全量对账重放权威 Tuples 到 OpenFGA（`{"prune": bool}`） |
| `/v1/admin/gc` | `POST` | `KNOTE_ADMIN_TOKEN` | 带安全宽限期的孤儿 Blob 回收（`{"dry_run": bool, "min_age_seconds": N}`） |
| `/healthz` | `GET` | 公开 | 存活与作用域同步健康检查 |
| `/metrics` | `GET` | 可选 `KNOTE_METRICS_TOKEN` | 封闭基数 Prometheus 指标（`0.0.4`） |

---

## 配置参考

| 参数 / 环境变量 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `--data-dir` / `KNOTE_DATA_DIR` | — | 本地单机托管目录（内置 `control.json` 与 `objects/`） |
| `--db-url` / `KNOTE_DB_URL` | — | 控制面 DSN（`postgres://...`、`file://...`、`memory://`） |
| `--object-store` / `KNOTE_OBJECT_STORE` | — | Blob 数据面 DSN（`s3://bucket/prefix?endpoint=...&region=...`、`file://...`、路径） |
| `--tenant` / `KNOTE_TENANT_ID` | `local` | 租户标识 |
| `--kb` / `KNOTE_KB_ID` | `KnoteKB` | 默认知识库标识 |
| `--kbs` / `KNOTE_KBS` | — | 启动时额外挂载的知识库列表（逗号分隔，`kb` 或 `kb@org`） |
| `--org` / `KNOTE_ORG_ID` | `default` | OpenFGA 组织标识 |
| `--bootstrap-admin` / `KNOTE_BOOTSTRAP_ADMIN` | — | 幂等初始化 `organization#admin` + `member` |
| `--read-only` / `KNOTE_READ_ONLY` | `false` | 隐藏并拒绝全部文档与权限写操作 |
| `--gc-interval` / `KNOTE_GC_INTERVAL` | `0`（关闭） | 可选周期性后台孤儿 Blob GC 间隔（如 `1h`） |
| `--gc-min-age` / `KNOTE_GC_MIN_AGE` | `1h` | 定时 GC 回收前的孤儿 Blob 最小存活时间 |
| `KNOTE_OPENFGA_ENDPOINT` / `API_TOKEN` | 必填 | OpenFGA 1.1 地址与密钥（`STORE_ID`/`MODEL_ID` 可选，留空时按 `--openfga-store-name` 自动初始化） |
| `KNOTE_MCP_JWT_SECRET`、`KNOTE_MCP_JWKS_URL` 或 `KNOTE_ADMIN_TOKEN` | HTTP 至少其一 | HS256 密钥、OIDC/JWKS 地址（`RS256`/`ES256`）和/或用于托管 PAT（`knote_pat_...`）初始化的管理员密钥 |
| `KNOTE_EMBEDDING_ENDPOINT` / `KNOTE_EMBEDDING_MODEL` | — | 可选 OpenAI 兼容向量接口（写入时预计算 chunk 向量、查询时仅 Embed 问题，可选 `KNOTE_EMBEDDING_MIN_SCORE` 余弦下限） |
| `KNOTE_RECALL_PLUGIN` / `KNOTE_RECALL_PLUGIN_URL` | — | 可选可插拔召回插件（Go SDK `pkg/recall` 或 HTTP Webhook，支持 `stateless`/`indexed` 双模式及内置 BM25F `fallback`/`fuse` 兜底，详见 [`doc/recall-plugins.md`](doc/recall-plugins.md)） |
| `KNOTE_CLUSTER_STATE_PATH` / `KNOTE_CLUSTER_REDIS_URL` | — | 可选多副本 HA 状态协调器与 Redis 分布式限流 |
| `KNOTE_ENDPOINT` / `KNOTE_TOKEN` | — | CLI 远程服务地址与 PAT/JWT（`doc`、`perm`、`token`、`mcp-config`、`sync`、`pull`、`retrieve`、`status`） |

---

生产 HA 参考编排（PostgreSQL 17 + OpenFGA-on-PG + Redis + MinIO/S3 + GHCR 多架构 `knote` 镜像）见 [`deploy/docker-compose.prod.yml`](deploy/docker-compose.prod.yml)。

## 许可证

采用 **FSL-1.1-MIT** 许可证 —— 详见 [`LICENSE`](LICENSE)。
