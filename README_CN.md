# knote

**面向企业/团队的权限感知知识底座 —— 单一静态 Go 二进制（`CGO_ENABLED=0`），以在线 MCP（`2025-03-26`）为首要协议，提供基于 OpenFGA 1.1 ReBAC 的 Evidence-First 安全检索服务。**

[English](README.md) | 简体中文

[![CI](https://img.shields.io/github/actions/workflow/status/zzqDeco/knote/ci.yml?branch=main&label=CI&logo=githubactions&logoColor=white)](https://github.com/zzqDeco/knote/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/zzqDeco/knote?include_prereleases&label=Release&color=0f766e)](https://github.com/zzqDeco/knote/releases)
[![Go 1.24.4](https://img.shields.io/badge/Go-1.24.4-00ADD8?logo=go&logoColor=white)](go.mod)
[![MCP 2025-03-26](https://img.shields.io/badge/MCP-2025--03--26-4F46E5)](#mcp-协议与-http-接口)
[![OpenFGA 1.1](https://img.shields.io/badge/OpenFGA-ReBAC_1.1-0ea5e9)](internal/authz/model/authorization.fga)
[![License: FSL-1.1-MIT](https://img.shields.io/badge/License-FSL--1.1--MIT-1e293b)](LICENSE)

[为什么选择 knote](#为什么选择-knote) · [核心能力](#核心能力) · [系统架构](#系统架构) · [快速开始](#快速开始) · [MCP 协议](#mcp-协议与-http-接口) · [配置参考](#配置参考) · [性能与边界](#性能基准与当前边界) · [文档索引](#文档索引) · [许可证](#许可证)

---

## 为什么选择 knote

传统 AI 知识库或 MCP 插件通常在向量/BM25 检索*之后*再过滤权限，甚至信任工具入参里的用户名：这会导致跨租户 IDF 统计泄漏、从排序/报错差异推断受限文档存在（探测攻击）、权限收回后仍命中陈旧缓存，以及内部 LLM 摘要掩盖原文出处。

`knote` 把授权边界前置并固化到检索与引用协议中：

- **排序前 ReBAC 授权与防探测隔离**：每次检索最多枚举 10,000 个资源，在打分前向 OpenFGA 批量鉴权；BM25 IDF 与倒排统计仅在当前主体被授权的资源子集内计算；Claim 图谱每一跳均做实时鉴权；无权限与资源不存在统一收敛为反探测错误（`protected content is unavailable` / `citation is unavailable`）。
- **Evidence-First 与实时 Citation 核验**：`knote serve` 热点查询路径零内部 LLM 调用，直接输出摘要签名校验过的 `evidence_package.items`、精准收窄的原始片段 `supporting_evidence` 以及可在 `knote_open_citation` 实时二次鉴权的 `citation.handle`。
- **仅采信传输层可信身份**：`PrincipalClaims` 只从已验签 `Authorization: Bearer` JWT（HS256 或 OIDC/JWKS `RS256`/`ES256`）或宿主进程环境变量（`--mcp-stdio`）构造；工具入参启用 `DisallowUnknownFields` 严格解码，任何客户端走私 `principal_id` / 租户 / 水印字段一律直接 `-32602` 拒绝。
- **纯 Go 零 Python 主链路与即时撤销**：`knote build`、`knote reconcile`、`knote retrieve` 与 `knote serve` 全程单二进制原生运行。执行 `/v1/admin/revoke` 时立即轮转 `QueryCache` Epoch 并阻断旧 Epoch 在途请求，配合 `HIGHER_CONSISTENCY` 实查确保已撤销内容毫秒级不可见。

---

## 核心能力

| 维度 | 能力说明（`v0.8.0`） |
| :--- | :--- |
| **在线 MCP 网关** | Streamable HTTP（`POST /mcp`, MCP `2025-03-26`）与 `--mcp-stdio`；支持对称 HS256 JWT 及非对称 OIDC/JWKS（`RS256` 与 RFC 7515 `ES256`，支持并发合并自动密钥轮转）；严格 `Origin` 白名单；LRU 有界每主体限流（`429` + `Retry-After`）；并发信号量保护（`503`）；零外部依赖无内容 Prometheus `GET /metrics`（支持 `KNOTE_METRICS_TOKEN`）；带审计日志的 `/v1/admin/{refresh,revoke}` 及精简 distroless `Dockerfile` / `docker-compose.yml` |
| **纯 Go 混合检索** | 结构感知 Markdown 编译（YAML frontmatter、标题面包屑、代码块保护、精确字节/行号跨度、全量 chunk `Statement` 索引、跨文档 Markdown/WikiLink `Claim` 与 `Relation` 构图）；`O(1)` 轻量指针校验缓存（`ReadCurrentArtifactPointer`）；OpenFGA `StreamedListObjects` 排序前发现下推（单类型 > 50 对象走单次流式下推）；预构建中英文分词作用域倒排 BM25；可选离线 `embeddings.jsonl` 持久化（按内容摘要增量复用）+ `knote serve` 真实预过滤 Vector RRF 融合；`15s` TTL `RetrieveEvidence` 实时二次鉴权缓存；可读引用元数据 `EvidenceMetadata`、防探测 `top_k` / `path_prefix` 作用域检索及多谓词 `claim_bindings.jsonl` 遍历（`depends_on`、`derived_from`、`part_of`、`related_to`、`supports`） |
| **目录 ReBAC 与声明式 ACL** | 双平面 [OpenFGA 1.1 模型](internal/authz/model/authorization.fga)（`organization`、`knowledge_base`、无环 8 层 `folder`..`folder_d8` DAG 以保持 OpenFGA `ReverseExpand` 快路径、`document`、`entity`、`claim`）；`knote reconcile` 通过 `.knote/openfga_structural_state.json` 增量同步结构边（`organization`、`parent`、`source_document`、`subject`、`object`），`knote acl` 通过 `.knote/openfga_acl_state.json` 编译并增量同步声明式 `.knote/acl.yaml` 授权（`member`、`viewer`、`editor`、`restricted`），两平面互不越界 |
| **包生命周期与控制面** | 内容寻址不可变知识包（`artifacts/current.json` 原子切换 + 加锁 GC `--retain-bundles`）；`/v1/admin/refresh` 零停机热重载；按资源 ID 或目录/源路径前缀吊销（`knote revoke --source ...`）；Headless CLI `knote retrieve`；闭式无内容 JSONL 遥测与管理员审计日志；仅保留三个直接 Go 依赖（`openfga/go-sdk`、`yaml.v3`、`golang.org/x/sys`）的超精简单二进制 |

---

## 系统架构

```mermaid
flowchart TB
  Clients["MCP 客户端 (Claude Code / Cursor / Codex · HTTP 或 --mcp-stdio)"]

  subgraph Gateway["knote serve · 在线 MCP 网关 (internal/gateway)"]
    Auth["传输层鉴权 (HS256 JWT · OIDC/JWKS RS256/ES256 · Stdio 进程凭据)"]
    Guards["Origin 白名单 · 并发控制 (503) · 每主体令牌桶限流 (429)"]
    Scope["ScopeManager (双指针防漂移 · 单调 Epoch · /v1/admin/* + 审计 JSONL)"]
  end

  subgraph Pipeline["受权检索管线 (internal/knowledge/authorized)"]
    Discover["分页资源发现 (上限 10,000 资源)"]
    PreAuth["StreamedListObjects 下推 (>50/类型) + 并发 BatchCheck"]
    Engine["纯 Go 作用域引擎 (指针缓存 · 倒排 BM25 · 离线 Embeddings RRF · Claim 遍历 · 15s 缓存)"]
    Evidence["Seed 精确收窄片段 · Citation 实时复核 · 反探测错误收敛"]
  end

  subgraph State["控制面与状态存储"]
    FGAClient["OpenFGA 1.1 服务 (结构边 + IdP 主体 ACL)"]
    Bundles["不可变知识包 (artifacts/current.json · PruneOldArtifactBundles)"]
    ReconcileCLI["knote build 与 knote reconcile (原子增量状态)"]
  end

  Clients -->|"Bearer JWT + JSON-RPC 2.0"| Auth
  Auth --> Guards --> Scope --> Discover --> PreAuth --> Engine --> Evidence
  PreAuth <-->|"HIGHER_CONSISTENCY 实时校验"| FGAClient
  Engine -->|"摘要校验读取"| Bundles
  ReconcileCLI -->|"离线构建与包 GC"| Bundles
  ReconcileCLI -->|"增量写边与真实删边"| FGAClient
```

更多模块拓扑、包边界约束与内部设计细节请参阅 [`doc/architecture.md`](doc/architecture.md) 与 [`AGENTS.md`](AGENTS.md)。

---

## 快速开始

5 分钟内本地拉起一套零 Python、零外部大模型密钥的端到端受权 MCP 服务。

### 1. 安装 `knote`

**方式一：下载预编译产物（推荐）**

从 [GitHub Releases](https://github.com/zzqDeco/knote/releases) 下载对应平台压缩包（`linux`/`darwin`/`windows`，`amd64`/`arm64`）和 `checksums.txt`：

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

**方式二：从源码编译**（需要 `Go 1.24.4+`）

```bash
CGO_ENABLED=0 go build -o bin/knote ./cmd/knote
```

**方式三：Docker / Docker Compose 部署**（`gcr.io/distroless/static-debian12:nonroot`）

```bash
docker build -t knote:local .
# 构建 ./workspace 并设置 KNOTE_OPENFGA_STORE_ID / KNOTE_OPENFGA_MODEL_ID / KNOTE_MCP_JWT_SECRET 后启动：
docker compose up -d
```

### 2. 离线构建知识包

将 Markdown 或 `.txt` 文档放入 `<workspace>/sources/`，生成确定性知识包并查看状态：

```bash
mkdir -p ./my-kb/sources
cat <<'EOF' > ./my-kb/sources/handbook.md
# Engineering Handbook

Zero-trust MCP retrieval authorizes every document and claim before ranking.
EOF

./bin/knote build --workspace ./my-kb --retain-bundles 5 --json
./bin/knote status --workspace ./my-kb --json
```

### 3. 启动 OpenFGA、导入权限模型、对账结构边并授予首条 ACL

拉起一个带预共享令牌鉴权的本地 OpenFGA `v1.15.1` 实例：

```bash
docker run -d --name knote-openfga -p 127.0.0.1:8080:8080 \
  openfga/openfga:v1.15.1 run \
  --datastore-engine memory \
  --authn-method preshared \
  --authn-preshared-keys dev-openfga-token
```

创建 Store 并导入 [`internal/authz/model/authorization.fga`](internal/authz/model/authorization.fga)（用 `jq` 提取输出的 Store ID 和 Model ID，也可从输出手动复制）：

```bash
export KNOTE_OPENFGA_ENDPOINT="http://127.0.0.1:8080"
export KNOTE_OPENFGA_API_TOKEN="dev-openfga-token"

STORE_OUT=$(GOTOOLCHAIN=go1.25.12 go run github.com/openfga/cli/cmd/fga@v0.7.17 \
  store create --api-url "$KNOTE_OPENFGA_ENDPOINT" --api-token "$KNOTE_OPENFGA_API_TOKEN" \
  --name knote --model internal/authz/model/authorization.fga)

export KNOTE_OPENFGA_STORE_ID=$(printf '%s' "$STORE_OUT" | jq -r '.store.id')
export KNOTE_OPENFGA_MODEL_ID=$(printf '%s' "$STORE_OUT" | jq -r '.model.id // .authorization_model_id')
```

预览并写入结构关系元组（`organization`、`knowledge_base`、`document`、`entity`、`claim`）：

```bash
# 仅预览（无需连接 OpenFGA）
./bin/knote reconcile --workspace ./my-kb --org acme --dry-run --json

# 写入 OpenFGA（默认持久化 .knote/openfga_structural_state.json，后续删文档会自动清理旧边）
./bin/knote reconcile --workspace ./my-kb --org acme --json
```

为用户 `alice` 授予组织成员资格和知识库可读权限。**注意：`knote reconcile` 只同步结构关系**（`organization`、`knowledge_base`、`folder`、`document`、`entity`、`claim`），主体授权（`member`、`viewer`、`editor`、`restricted`）可通过声明式 `.knote/acl.yaml`（`knote acl`）或直接由 IdP / OpenFGA CLI 同步：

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

# 增量同步声明式 ACL（自动持久化 .knote/openfga_acl_state.json，后续删权限自动向 OpenFGA 删边）
./bin/knote acl --workspace ./my-kb --json
```

### 4. 启动在线 MCP 网关（`knote serve`）

选择对称 HS256 JWT（`KNOTE_MCP_JWT_SECRET`）或 OIDC/JWKS（`KNOTE_MCP_JWKS_URL`）鉴权方式启动服务：

```bash
export KNOTE_MCP_JWT_SECRET="replace-with-at-least-32-byte-random-secret"
# 或启用非对称 OIDC/JWKS（与 KNOTE_MCP_JWT_SECRET 互斥）：
# export KNOTE_MCP_JWKS_URL="https://idp.example.com/.well-known/jwks.json"

export KNOTE_ADMIN_TOKEN="replace-with-operator-admin-token"
export KNOTE_MCP_JWT_ISSUER="https://auth.example.internal"   # 可选
export KNOTE_MCP_JWT_AUDIENCE="knote-mcp"                   # 可选
# export KNOTE_ADMIN_AUDIT_PATH="/tmp/knote-admin-audit.jsonl" # 可选绝对路径

./bin/knote serve --workspace ./my-kb --listen 127.0.0.1:8090 \
  --rate-limit-rpm 300 --max-concurrent 64
```

### 5. 签发测试 JWT 并接入 MCP 客户端

本地开发可直接使用 Python 3 标准库为 `alice` 签发一张合规 HS256 JWT（`sub`、`identity_watermark`、`exp` 为必填声明）并立即验证：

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

MCP 宿主配置示例（Claude Code / Cursor / Codex）：

<details>
<summary>MCP 客户端配置（Streamable HTTP 与本地 <code>--mcp-stdio</code>）</summary>

**Streamable HTTP**（团队共享远程服务）：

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

**本地 Stdio**（开发者单机托管）：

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

### 6. 在线撤销、零停机热重载与 Headless CLI

```bash
# CLI 无头受权检索（支持 --top-k 与 --path-prefix 作用域过滤）
KNOTE_PERMISSIONED_PRINCIPAL=alice KNOTE_PERMISSIONED_IDENTITY_WATERMARK=wm_alice_v1 \
  ./bin/knote retrieve --workspace ./my-kb --query "zero-trust" --top-k 5 --path-prefix handbook.md --include-paths --json

# 按资源 ID 或源文件/目录前缀立即撤销缓存（加 --retire 可全局退役）
./bin/knote revoke --endpoint http://127.0.0.1:8090 --source sources/handbook.md --json

# 重新 build & reconcile 后热切换当前服务知识包（无需重启）
./bin/knote revoke --endpoint http://127.0.0.1:8090 --refresh --json
```

---

## MCP 协议与 HTTP 接口

`knote serve` 实现 MCP JSON-RPC 2.0 **`2025-03-26`** 规范（`initialize`、`notifications/initialized`、`ping`、`tools/list`、`tools/call`），单请求体上限 `1 MiB`。

### HTTP 端点

| 方法与路径 | 认证方式 | 职责与状态码语义 |
| :--- | :--- | :--- |
| `GET /healthz` | 无（无内容响应） | 返回 `200`（`status`、`backend`、`projection_ready`）；若当前知识包与工作区指针不一致则返回 `503` |
| `GET /metrics` | 可选 `KNOTE_METRICS_TOKEN` Bearer | 闭式无内容 Prometheus `0.0.4` 指标（HTTP/MCP/工具/管理耗时与计数、Scope Epoch 与 OpenFGA BatchCheck 统计）；可通过 `--enable-metrics=false` 关闭 |
| `POST /mcp` | Bearer JWT（`HS256` 或 `JWKS`） | Streamable HTTP MCP 端点；校验 `--allowed-origins`（`403`）、并发上限（`503`）、每主体限流（`429` + `Retry-After`）、鉴权（`401`）、方法限制（`405`）与严格 JSON 参数校验（未知/走私字段直接 `-32602`） |
| `POST /v1/admin/revoke` | `KNOTE_ADMIN_TOKEN` Bearer | 轮转缓存 Epoch 并使 `{resource_ids, source_paths, retire}` 失效（目录/文件路径前缀自动展开至全部关联资源），可选写入无内容审计 JSONL |
| `POST /v1/admin/refresh` | `KNOTE_ADMIN_TOKEN` Bearer | 原子切换最新发布的知识包作用域并轮转 Epoch，无需重启进程 |

### MCP 工具契约（`additionalProperties: false`）

| 工具名 | 入参 Schema | 行为说明 |
| :--- | :--- | :--- |
| `knote_retrieve_evidence` | `query`（string, minLength `1`, **必填**），`include_paths`（boolean, 可选），`top_k`（integer `1..100`, 可选），`path_prefix`（string 相对文件/目录前缀, 可选） | 前置 OpenFGA 授权 + 防探测 `path_prefix` 过滤 + 作用域检索 + 实时 Claim 遍历；返回 `mode: "evidence_only"`、带 `metadata`（`source_path`、`title`、`heading_path`、`span`、`line_span`）的 `evidence_package.items`、精准匹配 chunk 片段 `supporting_evidence` 及可选实体-断言路径 `paths` |
| `knote_open_citation` | `evidence_package`（object, **必填**），`citation_handle`（string, minLength `1`, **必填**） | 校验摘要与水印绑定，并在 OpenFGA 实时复核权限后返回对应原文或 chunk 片段；失败统一返回 `"citation is unavailable"` |
| `knote_read_derived_artifact` | `resource`（object `ResourceHandle`, **必填**） | 校验派生摘要包血缘并实时检查全部支撑源权限边界 |
| `knote_scope_status` | `{}`（空对象） | 返回当前知识包版本、OpenFGA Store/Model、Revision Epoch、Cache Epoch 与同步状态（无业务内容） |

<details>
<summary><code>knote_retrieve_evidence</code> 返回结构示例</summary>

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

### JWT Claims 规范（HTTP 网关）

| Claim | 是否必填 | 约束与行为 |
| :--- | :--- | :--- |
| `sub` | 必填 | OpenFGA 原始用户 ID，**不要带 `user:` 前缀** |
| `identity_watermark` | 必填 | 非空不透明身份版本标记（`<= 128` 字符），参与缓存隔离键构造 |
| `exp` | 必填 | Unix 秒级过期时间戳（默认允许 `30s` 时钟偏移） |
| `nbf`, `iss`, `aud` | 可选 | 若存在 `nbf` 或服务端配置了 `--jwt-issuer` / `--jwt-audience` 则强制校验（`aud` 兼容 string 与 string[]） |
| `sid`, `agent_id`, `task_id` | 可选 | 会话与 Agent 追踪标记（未传 `sid` 时回退至 `Mcp-Session-Id` 请求头或 Token SHA-256 前缀） |
| `consistency` | 可选 | `"higher_consistency"`（默认）或 `"minimize_latency"` |

支持签名算法：**`HS256`**（`KNOTE_MCP_JWT_SECRET`，至少 16 字节，建议 32+ 字节）或 OIDC/JWKS **`RS256` 与 RFC 7515 64 字节 `r\|\|s` `ES256`**（`KNOTE_MCP_JWKS_URL`，非回环地址强制 HTTPS，默认 5 分钟缓存 TTL 与 10 秒强制刷新冷却期）。

---

## 配置参考

### 网关与身份认证环境变量

| 变量名 | 适用命令 | 说明 |
| :--- | :--- | :--- |
| `KNOTE_MCP_JWT_SECRET` | `serve`（HTTP） | 对称 HS256 验签密钥（与 `KNOTE_MCP_JWKS_URL` 互斥） |
| `KNOTE_MCP_JWKS_URL` | `serve`（HTTP） | OIDC JWKS 公钥端点 URL（支持 `RS256` / `ES256`；非回环强制 HTTPS） |
| `KNOTE_MCP_JWT_ISSUER` / `KNOTE_MCP_JWT_AUDIENCE` | `serve`（HTTP） | 期望匹配的 `iss` / `aud` 声明 |
| `KNOTE_ADMIN_TOKEN` | `serve`, `revoke` | `/v1/admin/{refresh,revoke}` 管理员 Bearer Token |
| `KNOTE_ADMIN_AUDIT_PATH` | `serve`（HTTP） | 可选管理员操作无内容审计 JSONL **绝对路径** |
| `KNOTE_METRICS_TOKEN` | `serve`（HTTP） | 可选 `GET /metrics` 抓取鉴权 Bearer Token（不含首尾空白） |
| `KNOTE_CLUSTER_STATE_PATH` | `serve`（HTTP） | 可选共享卷**绝对路径**，启用多副本 HA Epoch/撤销/刷新协同（`FileStateCoordinator`，与 `KNOTE_CLUSTER_REDIS_URL` 互斥） |
| `KNOTE_CLUSTER_REDIS_URL` | `serve`（HTTP） | 可选 `redis://` 或 `rediss://` 地址，启用纯 Go RESP2 多副本 HA 协同与基于 SHA-256 主体键的分布式限流（与 `KNOTE_CLUSTER_STATE_PATH` 互斥） |
| `KNOTE_CLUSTER_KEY_PREFIX` / `KNOTE_CLUSTER_SYNC_INTERVAL` | `serve`（HTTP） | 可选 Redis 键前缀（默认 `knote:ha`）与集群状态同步间隔（默认 `50ms`） |
| `KNOTE_PERMISSIONED_PRINCIPAL` | `serve --mcp-stdio`, `retrieve` | Stdio / CLI 模式下受信任的主体 ID（不含 `user:`） |
| `KNOTE_PERMISSIONED_IDENTITY_WATERMARK` | `serve --mcp-stdio`, `retrieve` | Stdio / CLI 模式下的身份水印 |

### OpenFGA、检索引擎与遥测环境变量

| 变量名 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `KNOTE_OPENFGA_ENDPOINT` | 必填 | OpenFGA HTTP 地址（非回环地址强制 HTTPS） |
| `KNOTE_OPENFGA_STORE_ID` | 必填 | OpenFGA Store ULID |
| `KNOTE_OPENFGA_MODEL_ID` | 必填 | OpenFGA Authorization Model ULID |
| `KNOTE_OPENFGA_API_TOKEN` | 必填 | OpenFGA Bearer API Token |
| `KNOTE_OPENFGA_TIMEOUT` | `3s` | 单批 OpenFGA Check/Write 超时时间 |
| `KNOTE_OPENFGA_CONSISTENCY` | `higher_consistency` | `higher_consistency` 或 `minimize_latency` |
| `KNOTE_PERMISSIONED_TELEMETRY_PATH` | 未设置 | 可选闭式无内容 JSONL 遥测输出**绝对路径** |
| `KNOTE_EMBEDDING_ENDPOINT` | 未设置 | 可选 OpenAI 兼容 `/v1/embeddings` 端点（非回环强制 HTTPS），启用离线 `embeddings.jsonl` 构建与线上 Vector RRF 混检 |
| `KNOTE_EMBEDDING_MODEL` | 配置端点时必填 | 在 `build`（`embeddings.jsonl`）与 `serve` / `retrieve` 间强校验一致的 Embedding 模型标识 |
| `KNOTE_EMBEDDING_API_KEY` | 未设置 | 可选 `KNOTE_EMBEDDING_ENDPOINT` Bearer 鉴权密钥 |
| `KNOTE_EMBEDDING_TIMEOUT` / `KNOTE_EMBEDDING_BATCH_SIZE` | `15s` / `64` | 向量请求单批超时时间与批量大小（`1..256`） |

### CLI 子命令速查

| 子命令 | 核心参数 | 用途 |
| :--- | :--- | :--- |
| `knote serve` | `--workspace`, `--listen`（`127.0.0.1:8090`）, `--mcp-stdio`, `--allowed-origins`, `--jwt-issuer`, `--jwt-audience`, `--rate-limit-rpm`（`300`）, `--max-concurrent`（`64`）, `--enable-metrics`（`true`） | 启动在线 Streamable HTTP 或 Stdio MCP 网关 |
| `knote build` | `--workspace`, `--retain-bundles`（`5`）, `--no-embed`, `--json` | 原生纯 Go 从 `sources/` 构建不可变知识包（可选增量生成 `embeddings.jsonl`）并执行旧版本 GC |
| `knote reconcile` | `--workspace`, `--org`（必填）, `--dry-run`, `--full`, `--state-file`, `--json` | 投影结构关系元组（含无环 8 层 `folder`..`folder_d8` 目录层级）并增量写入/删除至 OpenFGA |
| `knote acl` | `--workspace`, `--file`（`.knote/acl.yaml`）, `--dry-run`, `--full`, `--state-file`, `--json` | 编译并增量同步声明式人工/IdP 授权（`member`/`viewer`/`editor`/`restricted`）至 OpenFGA |
| `knote retrieve` | `--workspace`, `--query`（必填）, `--top-k`, `--path-prefix`, `--fake`, `--include-paths`, `--json` | CLI 无头执行 Evidence-First 检索 |
| `knote revoke` | `--endpoint`, `--resource`（逗号分隔）, `--source`（逗号分隔路径/目录前缀）, `--retire`, `--refresh`, `--json` | 按资源 ID 或源文件/目录前缀触发缓存 Epoch 失效、全局退役或线上热重载 |
| `knote status` | `--workspace`, `--json` | 查看当前知识包就绪状态、作用域与 Git 状态 |
| `knote version` / `knote --version` | — | 打印内嵌版本、提交 SHA 与构建时间元数据 |

---

## 性能基准与当前边界

在**阿里云 ECS（2 vCPU / 2 GiB RAM，Debian 13.6）** 同机部署真实 **OpenFGA `v1.15.1`**（`HIGHER_CONSISTENCY`，memory 存储）环境下，`v0.5.0` 与 `v0.6.0` 静态 `linux/amd64` 二进制同机 A/B 实测（单二进制体积由 `36.76 MiB` 降至 **`13.13 MiB`**，`-64.3%`）：

| 语料规模 | 版本 | 冷查询 | 全量授权无缓存 P50 / P95（RPC 数） | 稀疏权限无缓存 P50 / P95（RPC 数） | 15s 缓存 P50 / P95 | 内存 RSS（`knote` / OpenFGA） |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| **120 篇文档**（606 资源 · 1,213 元组 · 稀疏 5/120） | `v0.5.0` | 1335.1 ms | 720.6 / 825.0 ms (10) | 623.2 / 793.1 ms (9) | — | 41.1 / 74.5 MB |
| **120 篇文档**（606 资源 · 1,213 元组 · 稀疏 5/120） | **`v0.6.0`** | **963.0 ms** | **331.5 / 514.0 ms (6)** | **87.0 / 99.2 ms (5 · 7.2x)** | — | **28.9 / 74.8 MB** |
| **600 篇文档**（3,006 资源 · 6,013 元组 · 稀疏 10/600） | `v0.5.0` | 7158.2 ms | 3897.8 / 4611.7 ms (30) | 3821.7 / 4346.3 ms (29) | 39.4 / 52.6 ms | 72.8 / 56.6 MB |
| **600 篇文档**（3,006 资源 · 6,013 元组 · 稀疏 10/600） | **`v0.6.0`** | **2626.1 ms** | **741.9 / 860.9 ms (6 · 5.3x)** | **263.1 / 363.7 ms (5 · 14.5x)** | **44.4 / 64.0 ms** | **63.7 / 55.5 MB** |

*120 篇文档同语料下 30 次多用户并发查询（`alice`/`bob`/`charlie`，6 并发）从 `1074.9 / 4214.7 ms`（`v0.5.0`）提升至 **`646.5 / 1534.7 ms`**（`v0.6.0`）；端到端向量混检在真实 OpenFGA 上验证了改 1 篇文档增量复用（`reused=5, computed=2`）、零词汇重叠语义命中（`query_embed_calls=1`，`77.0 ms`）与跨主体严格隔离。*

*同台阿里云 ECS（`tmpfs` `/tmp` + 真实 OpenFGA `v1.15.1`）`v0.7.0` vs **`v0.8.0`**（`13.41 MiB` → **`13.32 MiB`**）实测：移除 `ProjectionStore` 磁盘日志并改为纯内存投影 + 原子 CAS 发布后，120 篇多 chunk 冷/增量构建由 `4.11s`/`4.16s` 降至 **`0.95s`/`1.56s`**（工作区体积 `90.71 MB` → **`10.03 MB`**，`-88.9%`，`0` 个 journal），600 篇冷/增量构建由 `15.61s`/`122.48s` 降至 **`1.01s`/`3.03s`**（提速 **15.4x–40.4x**，工作区 `181.12 MB` → **`18.33 MB`**，`-89.9%`）；无环 8 层 `folder`..`folder_d8` DAG 保持 600 篇 OpenFGA `ReverseExpand` 快路径查询（全量 `821.2 ms` / 稀疏 `298.9 ms` / 缓存 `39.5 ms`，RSS `63.6 MB`，零截断），并全链路验证了嵌套目录 ReBAC、跨文档 `Claim` 多跳与 >180 rune `Statement` / `EvidenceMetadata`、`knote acl` 写入/幂等/真实 OpenFGA 删边、防探测 `top_k`/`path_prefix` 及双副本 HA `knote revoke --source sources/eng --retire`（跨副本生效 **`159.9 ms`**）。*

> [!NOTE]
> **当前能力边界**
> - **多副本高可用协同**：单实例部署保持零配置开箱即用；多副本集群可通过共享卷（`KNOTE_CLUSTER_STATE_PATH`）或零外部依赖纯 Go RESP2 Redis（`KNOTE_CLUSTER_REDIS_URL`，同时启用分布式每主体限流）Fail-Closed 同步 `/v1/admin/revoke`（支持 `resource_ids` 与 `source_paths`）、全局 `--retire` 与 `/v1/admin/refresh`。各副本需共享或同步最新不可变知识包，落后副本在追平前自动 Fail-Closed。
> - **发现上限（单库 10,000 资源）与目录深度（`<= 8`）**：单类型对象数 > 50 时下推至 OpenFGA `StreamedListObjects` 单次流式查询（仅在 `Truncated` 或 `404`/`501` 时安全回退并发 `BatchCheck`），无环 8 层 `folder`..`folder_d8` DAG 保持 `TypeSystem.HasCycle == false` 以确保持续命中 `ReverseExpand`。本地构建采用纯内存投影、按内容摘要增量复用未变更文档切分与向量，并通过 `StageArtifacts` + `PublishArtifacts` CAS 与 `--retain-bundles` 原子发布与 GC。
> - **暂未开放的能力**：远程 GitOps 持久化与受权模式 `/eval` 仍处于待实现状态。

---

## 开发者验证

<details>
<summary>本地 CI 验收矩阵与发布规范</summary>

```bash
go test -count=1 ./...
GOTOOLCHAIN=go1.25.12 go run github.com/openfga/cli/cmd/fga@v0.7.17 model test --tests internal/authz/model/authorization.fga.yaml
CGO_ENABLED=0 go build -o bin/knote ./cmd/knote
scripts/smoke_permissioned_binary.sh --bin bin/knote --timeout 180
```

项目采用单一 `main` 主干开发模式（Trunk-Based），通过 GitHub Actions 从已验证的 `main` 提交切出不可变 `release/vMAJOR.MINOR.PATCH` 归档分支完成发布。详见 [`CONTRIBUTING.md`](CONTRIBUTING.md)。

</details>

---

## 文档索引

- [`doc/architecture.md`](doc/architecture.md) · [`doc/adr/`](doc/adr/) — 详细检索流水线、模块拓扑、架构决策记录与安全不变量
- [`internal/authz/model/authorization.fga`](internal/authz/model/authorization.fga) — OpenFGA 1.1 ReBAC 权限模型定义
- [`CHANGELOG.md`](CHANGELOG.md) — 版本变更记录（`v0.1.x` – `v0.8.0`）
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — 主干分支开发、PR 门禁与发版流程
- [`AGENTS.md`](AGENTS.md) — 工程约束与包依赖边界（由 `tests/boundary/boundary_test.go` 强制校验）

---

## 许可证

`knote` 采用 **[Functional Source License, Version 1.1, MIT Future License (`FSL-1.1-MIT`)](LICENSE)** 协议：当前允许内部使用、非商业教育与科研、面向被许可方的专业服务及非竞争性再分发；每个版本自发布满两周年起自动转换为宽松的 **MIT License**。

Copyright (c) 2026 Ziqian Zhao.
