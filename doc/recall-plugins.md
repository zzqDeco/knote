# Recall Plugins (`knote.recall.v1`)

`knote` separates **authorization & evidence verification** (owned exclusively by `knote` + OpenFGA + SHA-256 ObjectStore) from **candidate scoring & recall** (pluggable via `pkg/recall` or an HTTP Webhook plugin, backed by an upgraded built-in pure-Go **BM25F** engine).

Because `knote` ships as a `CGO_ENABLED=0` static binary, users can extend recall in two ways without compromising static portability:

1. **HTTP Webhook Recall Plugin (any language, zero recompilation)** — run a sidecar or remote HTTP service implementing `knote.recall.v1` and connect official `knote` binaries / Docker images via `KNOTE_RECALL_PLUGIN_URL`.
2. **In-Process Go Plugin SDK (`github.com/zzqDeco/knote/pkg/recall`)** — pure-stdlib Go package (zero `internal/*` imports) with `recall.Register(name, factory)` for custom Go builds.

---

## Security Boundary & Built-in Fallback

Every recall plugin operates strictly **inside** `knote`'s fail-closed authorization perimeter:

- **Pre-Ranking Authorization**: OpenFGA `StreamedListObjects` / `BatchCheck` and `path_prefix` filtering always execute inside `knote` *before* calling a plugin. Unauthorized documents never appear in `RecallRequest.Candidates`.
- **Fail-Closed Output Validation**: Every `ScoredCandidate` returned by a plugin is verified against the pre-authorized candidate map. Any unknown `resource_id`, unauthorized `resource_id`, or mismatched `content_digest` is dropped; scores `> 1.0` are normalized deterministically into `(0, 1]`.
- **Built-in BM25F Safety Net**:
  - `KNOTE_RECALL_PLUGIN_POLICY=fallback` (default): plugin scores are primary while healthy; if the plugin times out, returns non-2xx, or returns invalid JSON/NaN, `knote` automatically falls back to built-in pure-Go **BM25F** (field-weighted `Title` + filename slug + `HeadingPath` + body, CJK conversational particle filtering, CamelCase sub-tokenization, and multi-chunk corroboration) instead of failing the user's request.
  - `KNOTE_RECALL_PLUGIN_POLICY=fuse`: fuses built-in BM25F ranks and plugin ranks using Reciprocal Rank Fusion (`k = 60`), automatically degrading to built-in BM25F if the plugin errors or times out.
  - Caller context cancellations (`context.Canceled`) are never masked as fallback.

---

## Data Modes

| Mode | `KNOTE_RECALL_PLUGIN_MODE` | Best For | What `knote` Sends |
| :--- | :--- | :--- | :--- |
| **Stateless Candidate Scoring / Reranking** | `stateless` (default) | Cross-encoder rerankers, lightweight semantic scorers, domain rules (zero storage on plugin side) | `POST /recall` with up to `KNOTE_RECALL_PLUGIN_CANDIDATES` (default `64`) pre-authorized candidates **including `text`, `title`, `heading_path`, and `lexical_score`** (or all authorized items when total `<= poolSize`). |
| **Incremental Index Sync + Scoped Recall** | `indexed` | Large KBs, cross-lingual / zero-lexical-overlap vector DBs (Qdrant, Milvus, ES, custom RAG) | `POST /index` on catalog revision changes (initial `full_reset: true` snapshot, then incremental `upserted_docs` / `removed_doc_ids` deltas) and `POST /recall` with **ID/metadata-only** pre-authorized candidates (`text` omitted). |

---

## Option 1: HTTP Webhook Protocol (`knote.recall.v1`)

### Endpoints

Set `KNOTE_RECALL_PLUGIN_URL` to either:
- A base URL (e.g. `http://127.0.0.1:9091` or `http://recall-sidecar:9091`) -> `knote` calls `POST <base>/recall` and (in `indexed` mode) `POST <base>/index`.
- An explicit `/recall` URL (e.g. `https://recall.example.com/v1/recall`) -> `knote` calls that URL for recall and derives `/v1/index` (or uses `KNOTE_RECALL_PLUGIN_INDEX_URL`).

Optional `Authorization: Bearer <KNOTE_RECALL_PLUGIN_TOKEN>` is attached when configured. Redirects are disabled. Non-loopback endpoints require `https://` unless `KNOTE_RECALL_PLUGIN_ALLOW_HTTP=true` (useful for Docker Compose / VPC internal networks).

### `POST /recall`

**Request (`application/json`)**:

```json
{
  "version": "knote.recall.v1",
  "mode": "stateless",
  "tenant_id": "acme",
  "knowledge_base_id": "KnoteKB",
  "catalog_revision": 42,
  "query": "cold start recommendation without historical interactions",
  "path_prefix": "blog",
  "limit": 12,
  "candidates": [
    {
      "resource_id": "ent_01...",
      "doc_id": "doc_01...",
      "resource_type": "entity",
      "source_key": "blog/cold-start.md",
      "title": "推荐系统冷启动方法综述",
      "heading_path": "内容特征召回",
      "content_digest": "sha256:...",
      "text": "当新用户缺少历史交互数据时...",
      "lexical_score": 0.42
    }
  ]
}
```

*(In `indexed` mode, `text`, `title`, and `heading_path` are omitted from `candidates` because your plugin already synced them via `POST /index`.)*

**Response (`200 OK`, `application/json`)**:

```json
{
  "version": "knote.recall.v1",
  "candidates": [
    {
      "resource_id": "ent_01...",
      "score": 0.94,
      "content_digest": "sha256:..."
    }
  ]
}
```

- Return `"candidates": []` when the query is out-of-domain / has no relevant matches.
- `content_digest` is optional; if supplied, `knote` verifies it matches the active MVCC snapshot digest.

### `POST /index` (`mode=indexed` only)

**Request (`application/json`)**:

```json
{
  "version": "knote.recall.v1",
  "tenant_id": "acme",
  "knowledge_base_id": "KnoteKB",
  "previous_revision": 41,
  "catalog_revision": 42,
  "full_reset": false,
  "upserted_docs": [
    {
      "doc_id": "doc_01...",
      "doc_entity_id": "ent_doc_01...",
      "source_key": "blog/cold-start.md",
      "title": "推荐系统冷启动方法综述",
      "content_digest": "sha256:...",
      "chunks": [
        {
          "ordinal": 0,
          "chunk_id": "chk_01...",
          "statement_entity_id": "ent_stmt_01...",
          "heading_path": "内容特征召回",
          "content_digest": "sha256:...",
          "text": "当新用户缺少历史交互数据时..."
        }
      ]
    }
  ],
  "removed_doc_ids": ["doc_old_99..."]
}
```

Return `200 OK` or `204 No Content`. If `POST /index` fails temporarily, `knote` falls back to built-in BM25F without advancing its sync watermark and retries the exact delta on the next query.

### Minimal HTTP Webhook Example (Go)

```go
package main

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/zzqDeco/knote/pkg/recall"
)

func main() {
	http.HandleFunc("/recall", func(w http.ResponseWriter, r *http.Request) {
		var req recall.RecallRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		var scored []recall.ScoredCandidate
		for _, c := range req.Candidates {
			score := c.LexicalScore
			if strings.Contains(strings.ToLower(c.Title), strings.ToLower(req.Query)) {
				score += 0.5
			}
			if score > 0 {
				scored = append(scored, recall.ScoredCandidate{
					ResourceID:    c.ResourceID,
					Score:         score,
					ContentDigest: c.ContentDigest,
				})
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(recall.RecallResponse{
			Version:    recall.ContractVersion,
			Candidates: scored,
		})
	})
	_ = http.ListenAndServe("127.0.0.1:9091", nil)
}
```

---

## Option 2: In-Process Go Plugin (`pkg/recall`)

Import `github.com/zzqDeco/knote/pkg/recall` and register a driver in `init()`:

```go
package myrecall

import (
	"context"

	"github.com/zzqDeco/knote/pkg/recall"
)

func init() {
	recall.Register("my-reranker", func(cfg map[string]string) (recall.Plugin, error) {
		return &MyReranker{endpoint: cfg["endpoint"]}, nil
	})
}

type MyReranker struct{ endpoint string }

func (m *MyReranker) Name() string          { return "my-reranker" }
func (m *MyReranker) Mode() recall.DataMode { return recall.ModeStateless }
func (m *MyReranker) Recall(ctx context.Context, req recall.RecallRequest) (recall.RecallResponse, error) {
	// Score req.Candidates and return recall.RecallResponse.
	return recall.RecallResponse{Version: recall.ContractVersion}, nil
}
```

Custom parameters prefixed with `KNOTE_RECALL_PLUGIN_OPT_<KEY>=<VAL>` are forwarded lowercased (`cfg["<key>"]`) into your registered factory.

---

## Configuration & Observability

| Env Var | Default | Description |
| :--- | :--- | :--- |
| `KNOTE_RECALL_PLUGIN` | `""` (or `"http"` when URL is set) | Registered driver name (`"http"`, `"builtin"`/`"bm25f"`, or a custom `recall.Register` name) |
| `KNOTE_RECALL_PLUGIN_URL` | — | Base URL or `/recall` URL for the built-in `"http"` webhook plugin |
| `KNOTE_RECALL_PLUGIN_INDEX_URL` | Derived `/index` | Explicit index delta endpoint for `mode=indexed` |
| `KNOTE_RECALL_PLUGIN_MODE` | `stateless` | `stateless` or `indexed` |
| `KNOTE_RECALL_PLUGIN_POLICY` | `fallback` | `fallback` (plugin primary + BM25F safety net) or `fuse` (RRF with BM25F + fallback) |
| `KNOTE_RECALL_PLUGIN_TOKEN` | — | Optional Bearer token sent to the HTTP plugin |
| `KNOTE_RECALL_PLUGIN_TIMEOUT` | `3s` | Per-call timeout (positive Go duration) |
| `KNOTE_RECALL_PLUGIN_CANDIDATES` | `64` | Candidate pool size sent to `stateless` plugins (`1..1000`) |
| `KNOTE_RECALL_PLUGIN_ALLOW_HTTP` | `false` | Allow plaintext `http://` to non-loopback internal hosts (e.g. Docker Compose sidecars) |
| `KNOTE_RECALL_PLUGIN_OPT_*` | — | Forwarded as lowercased keys in `cfg` to custom `recall.Register` factories |
| `KNOTE_EMBEDDING_MIN_SCORE` | `0` | Optional cosine similarity floor `[0, 1)` for built-in `OpenAICompatibleEmbedder` Vector RRF |

### Prometheus Metrics (`/metrics`)

- `knote_recall_plugin_calls_total{mode="stateless|indexed",outcome="ok|fallback|sync_ok|sync_error"}`
- `knote_recall_plugin_duration_seconds{mode="stateless|indexed"}`

On fallback or index sync errors, `knote` emits a content-free structured JSON warning to `stderr` (`event="recall_plugin_fallback"`, `kb_id`, `plugin`, `mode`, `outcome`, `reason`, `duration_ms`) without logging queries or document text.
