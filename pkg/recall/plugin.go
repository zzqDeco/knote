package recall

import (
	"context"
	"fmt"
	"strings"
)

// ContractVersion identifies the knote recall plugin wire and SDK contract version.
const ContractVersion = "knote.recall.v1"

// DataMode declares how a recall plugin consumes pre-authorized candidate data.
type DataMode string

const (
	// ModeStateless receives pre-authorized candidate metadata together with
	// candidate text so plugins need zero local index storage.
	ModeStateless DataMode = "stateless"

	// ModeIndexed receives incremental document deltas via Indexer.SyncDelta and
	// receives ID/metadata-only pre-authorized candidates at query time.
	ModeIndexed DataMode = "indexed"
)

// Validate checks that m is a supported recall plugin data mode.
func (m DataMode) Validate() error {
	switch m {
	case ModeStateless, ModeIndexed:
		return nil
	default:
		return fmt.Errorf("unsupported recall plugin mode %q (want %q or %q)", m, ModeStateless, ModeIndexed)
	}
}

// CombinePolicy controls how plugin scores combine with knote's built-in pure-Go
// BM25F (+ optional vector) baseline.
type CombinePolicy string

const (
	// PolicyFallback uses plugin scores as primary while healthy and falls back
	// to built-in BM25F automatically on plugin error or timeout.
	PolicyFallback CombinePolicy = "fallback"

	// PolicyFuseRRF fuses built-in BM25F rankings with plugin rankings via
	// Reciprocal Rank Fusion (k = 60), degrading to built-in scores on plugin error.
	PolicyFuseRRF CombinePolicy = "fuse"
)

// Validate checks that p is a supported score combination policy.
func (p CombinePolicy) Validate() error {
	switch p {
	case PolicyFallback, PolicyFuseRRF:
		return nil
	default:
		return fmt.Errorf("unsupported recall combine policy %q (want %q or %q)", p, PolicyFallback, PolicyFuseRRF)
	}
}

// CandidateInput represents one pre-authorized resource eligible for scoring.
// Unauthorized resources are never included by knote.
type CandidateInput struct {
	ResourceID    string  `json:"resource_id"`
	DocID         string  `json:"doc_id,omitempty"`
	ResourceType  string  `json:"resource_type"`
	SourceKey     string  `json:"source_key,omitempty"`
	Title         string  `json:"title,omitempty"`
	HeadingPath   string  `json:"heading_path,omitempty"`
	ContentDigest string  `json:"content_digest,omitempty"`
	Text          string  `json:"text,omitempty"`
	LexicalScore  float64 `json:"lexical_score,omitempty"`
}

// RecallRequest is the pre-authorized recall request sent to a Plugin.
type RecallRequest struct {
	Version         string           `json:"version"`
	Mode            DataMode         `json:"mode"`
	TenantID        string           `json:"tenant_id"`
	KnowledgeBaseID string           `json:"knowledge_base_id"`
	CatalogRevision int64            `json:"catalog_revision"`
	Query           string           `json:"query"`
	PathPrefix      string           `json:"path_prefix,omitempty"`
	Limit           int              `json:"limit"`
	Candidates      []CandidateInput `json:"candidates"`
}

// ScoredCandidate carries one relevance score produced by a recall plugin.
// Every ResourceID must come from RecallRequest.Candidates; knote drops any
// unknown, unauthorized, or digest-mismatched resource fail-closed.
type ScoredCandidate struct {
	ResourceID    string  `json:"resource_id"`
	Score         float64 `json:"score"`
	ContentDigest string  `json:"content_digest,omitempty"`
}

// RecallResponse is the scored candidate list returned by a Plugin.
type RecallResponse struct {
	Version    string            `json:"version,omitempty"`
	Candidates []ScoredCandidate `json:"candidates"`
}

// IndexedChunk describes one chunk of a document pushed during ModeIndexed sync.
type IndexedChunk struct {
	Ordinal           int    `json:"ordinal"`
	ChunkID           string `json:"chunk_id"`
	StatementEntityID string `json:"statement_entity_id"`
	HeadingPath       string `json:"heading_path,omitempty"`
	ContentDigest     string `json:"content_digest"`
	Text              string `json:"text"`
}

// IndexedDocument describes one active document pushed during ModeIndexed sync.
type IndexedDocument struct {
	DocID         string            `json:"doc_id"`
	DocEntityID   string            `json:"doc_entity_id"`
	SourceKey     string            `json:"source_key"`
	Title         string            `json:"title"`
	ContentDigest string            `json:"content_digest"`
	Frontmatter   map[string]string `json:"frontmatter,omitempty"`
	Chunks        []IndexedChunk    `json:"chunks"`
}

// IndexDelta carries either a full catalog snapshot (FullReset=true) or an
// incremental revision delta for ModeIndexed plugins.
type IndexDelta struct {
	Version          string            `json:"version"`
	TenantID         string            `json:"tenant_id"`
	KnowledgeBaseID  string            `json:"knowledge_base_id"`
	PreviousRevision int64             `json:"previous_revision"`
	CatalogRevision  int64             `json:"catalog_revision"`
	FullReset        bool              `json:"full_reset"`
	UpsertedDocs     []IndexedDocument `json:"upserted_docs,omitempty"`
	RemovedDocIDs    []string          `json:"removed_doc_ids,omitempty"`
}

// Plugin is the minimal interface every custom Go or remote recall plugin implements.
type Plugin interface {
	// Name returns a stable identifier (e.g. "http", "my-reranker") used in
	// startup logs, metrics, and QueryCache retriever_version isolation.
	Name() string
	// Mode declares whether the plugin expects stateless candidate texts
	// (ModeStateless) or maintains its own synchronized index (ModeIndexed).
	Mode() DataMode
	// Recall scores pre-authorized resources for a query. Returned scores must
	// be finite; positive scores are retained and normalized into (0, 1].
	Recall(ctx context.Context, req RecallRequest) (RecallResponse, error)
}

// Indexer is an optional interface implemented by ModeIndexed plugins to receive
// idempotent full catalog snapshots and incremental document deltas.
type Indexer interface {
	SyncDelta(ctx context.Context, delta IndexDelta) error
}

// Closer is an optional lifecycle hook invoked when knote shuts down.
type Closer interface {
	Close() error
}

// ValidatePluginName ensures a plugin name is non-empty and free of whitespace.
func ValidatePluginName(name string) error {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" || trimmed != name {
		return fmt.Errorf("recall plugin name must be non-empty without surrounding whitespace")
	}
	return nil
}
