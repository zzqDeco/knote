package versioned

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/zzqDeco/knote/internal/protocol"
	"github.com/zzqDeco/knote/internal/repository"
)

type Mode string

const (
	ModeNative Mode = "native"
)

type Service interface {
	Build(ctx context.Context) (BuildResult, error)
	Mode() Mode
}

// BuildEmbedder computes dense embeddings for canonical resource texts during
// offline bundle materialization.
type BuildEmbedder interface {
	Model() string
	Embed(ctx context.Context, texts []string) ([][]float64, error)
}

type Options struct {
	Workspace string
	Repo      repository.ProjectionWorkspace
	Mode      Mode
	Embedder  BuildEmbedder
}

type BuildResult struct {
	Manifest       protocol.ArtifactManifest       `json:"manifest"`
	BundleManifest protocol.ArtifactBundleManifest `json:"bundle_manifest"`
	Report         string                          `json:"report"`
	BuildData      map[string]any                  `json:"build_data,omitempty"`
	AdapterError   string                          `json:"adapter_error,omitempty"`
}

type service struct {
	workspace string
	repo      repository.ProjectionWorkspace
	mode      Mode
	embedder  BuildEmbedder
}

func New(opts Options) Service {
	mode := opts.Mode
	if mode == "" {
		mode = ModeNative
	}
	return service{
		workspace: opts.Workspace,
		repo:      opts.Repo,
		mode:      mode,
		embedder:  opts.Embedder,
	}
}

func (s service) Mode() Mode {
	return s.mode
}

func (s service) Build(ctx context.Context) (BuildResult, error) {
	var out BuildResult
	artifacts, projection, err := s.prepareArtifactProjection(ctx)
	if err != nil {
		return out, err
	}
	out.Manifest = artifacts.Manifest
	out.BundleManifest = artifacts.BundleManifest
	out.Report = artifacts.BuildReport
	out.BuildData, err = s.executeProjectionBuild(ctx, artifacts, projection)
	if err != nil {
		return out, err
	}
	return out, nil
}

func renderBuildReport(m protocol.ArtifactManifest) string {
	return fmt.Sprintf(`# Build Report

- documents: %d
- chunks: %d
- entities: %d
- relations: %d
- claims: %d
- summaries: %d
`, m.DocumentCount, m.ChunkCount, m.EntityCount, m.RelationCount, m.ClaimCount, m.SummaryCount)
}

type chunk struct {
	span        [2]int
	lineSpan    [2]int
	headingPath string
	text        string
}

func splitChunks(text string, limit int) []chunk {
	text = strings.TrimSpace(text)
	if text == "" {
		return nil
	}
	var chunks []chunk
	start := 0
	for start < len(text) {
		end := start + limit
		if end >= len(text) {
			end = len(text)
		} else {
			for end > start && !utf8.RuneStart(text[end]) {
				end--
			}
			if end == start {
				_, size := utf8.DecodeRuneInString(text[start:])
				end = start + size
			}
		}
		chunks = append(chunks, chunk{span: [2]int{start, end}, text: text[start:end]})
		start = end
	}
	return chunks
}

func fullHash(value []byte) string {
	sum := sha256.Sum256(value)
	return hex.EncodeToString(sum[:])
}

func canonicalNamespace(value string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(value) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "KnoteKB"
	}
	return b.String()
}

func titleFromContent(text string) string {
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(strings.TrimPrefix(line, "#"))
		if line != "" {
			return line
		}
	}
	return "Untitled"
}

func compactClaim(text string) string {
	text = strings.Join(strings.Fields(text), " ")
	runes := []rune(text)
	if len(runes) > 180 {
		return string(runes[:180]) + "..."
	}
	return text
}

func chunkIDs(chunks []protocol.Chunk) []string {
	ids := make([]string, 0, len(chunks))
	for _, chunk := range chunks {
		ids = append(ids, chunk.ChunkID)
	}
	sort.Strings(ids)
	return ids
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

const defaultSchemaYAML = `version: 2
artifacts:
  documents: documents.jsonl
  chunks: chunks.jsonl
  entities: entities.jsonl
  relations: relations.jsonl
  claims: claims.jsonl
  graph_bindings: graph_bindings.jsonl
  claim_bindings: claim_bindings.jsonl
  summaries: summaries.jsonl
graph_binding_contract:
  version: 2
  graph_object_type: KnoteResource
  claim_edge_type: KnoteClaimEdge
`
