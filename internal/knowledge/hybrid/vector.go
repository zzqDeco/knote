package hybrid

import (
	"context"
	"fmt"
	"math"
	"sort"
	"sync"

	"github.com/zzqDeco/knote/internal/protocol"
)

const rrfK = 60.0

// Embedder produces dense vector embeddings for queries and authorized resource
// texts. Implementations must remain stateless with respect to authorization.
type Embedder interface {
	Embed(ctx context.Context, texts []string) ([][]float64, error)
}

// VectorScorer computes similarity scores strictly within the pre-authorized
// allowed resource set and scoped text map.
type VectorScorer interface {
	Score(
		ctx context.Context,
		query string,
		allowed []protocol.ResourceHandle,
		textByID map[protocol.ResourceID]string,
	) (map[protocol.ResourceID]float64, error)
}

// EmbeddingVectorScorer wraps an Embedder and caches unit-normalized resource
// vectors by exact content digest. It only embeds and scores pre-authorized
// resources passed to Score.
type EmbeddingVectorScorer struct {
	embedder Embedder
	mu       sync.RWMutex
	vectors  map[protocol.ContentDigest][]float64
}

func NewEmbeddingVectorScorer(embedder Embedder) (*EmbeddingVectorScorer, error) {
	if embedder == nil {
		return nil, fmt.Errorf("embedding vector scorer requires an embedder")
	}
	return &EmbeddingVectorScorer{
		embedder: embedder,
		vectors:  make(map[protocol.ContentDigest][]float64),
	}, nil
}

func (s *EmbeddingVectorScorer) Score(
	ctx context.Context,
	query string,
	allowed []protocol.ResourceHandle,
	textByID map[protocol.ResourceID]string,
) (map[protocol.ResourceID]float64, error) {
	if s == nil || s.embedder == nil {
		return nil, fmt.Errorf("embedding vector scorer is not initialized")
	}
	if ctx == nil {
		return nil, fmt.Errorf("vector scoring requires a context")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(allowed) == 0 {
		return nil, nil
	}

	type pendingDoc struct {
		digest protocol.ContentDigest
		text   string
	}
	missing := make([]pendingDoc, 0)
	missingSeen := make(map[protocol.ContentDigest]struct{})
	docDigests := make(map[protocol.ResourceID]protocol.ContentDigest, len(allowed))

	s.mu.RLock()
	for _, handle := range allowed {
		text := textByID[handle.ResourceID]
		if text == "" {
			continue
		}
		digest := protocol.NewContentDigest(text)
		docDigests[handle.ResourceID] = digest
		if _, cached := s.vectors[digest]; !cached {
			if _, queued := missingSeen[digest]; !queued {
				missingSeen[digest] = struct{}{}
				missing = append(missing, pendingDoc{digest: digest, text: text})
			}
		}
	}
	s.mu.RUnlock()

	texts := make([]string, 0, 1+len(missing))
	texts = append(texts, query)
	for _, doc := range missing {
		texts = append(texts, doc.text)
	}
	embeddings, err := s.embedder.Embed(ctx, texts)
	if err != nil {
		return nil, err
	}
	if len(embeddings) != len(texts) {
		return nil, fmt.Errorf("embedder returned %d vectors for %d inputs", len(embeddings), len(texts))
	}
	queryVec, ok := normalizeVector(embeddings[0])
	if !ok {
		return nil, fmt.Errorf("query embedding must be non-zero and finite")
	}

	if len(missing) > 0 {
		s.mu.Lock()
		for idx, doc := range missing {
			unit, ok := normalizeVector(embeddings[idx+1])
			if !ok {
				s.mu.Unlock()
				return nil, fmt.Errorf("resource embedding must be non-zero and finite")
			}
			s.vectors[doc.digest] = unit
		}
		s.mu.Unlock()
	}

	scores := make(map[protocol.ResourceID]float64, len(docDigests))
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, handle := range allowed {
		digest, ok := docDigests[handle.ResourceID]
		if !ok {
			continue
		}
		vec, ok := s.vectors[digest]
		if !ok || len(vec) != len(queryVec) {
			continue
		}
		sim := dotProduct(queryVec, vec)
		if sim > 0 {
			if sim > 1 {
				sim = 1
			}
			scores[handle.ResourceID] = sim
		}
	}
	return scores, nil
}

// FuseRRF combines positive lexical BM25 and dense vector scores over allowedIDs
// using Reciprocal Rank Fusion (k = 60), normalized strictly into (0, 1].
func FuseRRF(
	bm25Scores map[protocol.ResourceID]float64,
	vectorScores map[protocol.ResourceID]float64,
	allowedIDs []protocol.ResourceID,
) map[protocol.ResourceID]float64 {
	bm25Ranks := rankPositiveScores(bm25Scores, allowedIDs)
	vectorRanks := rankPositiveScores(vectorScores, allowedIDs)
	activeRankers := 0
	if len(bm25Ranks) > 0 {
		activeRankers++
	}
	if len(vectorRanks) > 0 {
		activeRankers++
	}
	if activeRankers == 0 {
		return nil
	}
	maxPossible := float64(activeRankers) / (rrfK + 1.0)
	fused := make(map[protocol.ResourceID]float64, len(allowedIDs))
	for _, id := range allowedIDs {
		var rrf float64
		if rank, ok := bm25Ranks[id]; ok {
			rrf += 1.0 / (rrfK + float64(rank))
		}
		if rank, ok := vectorRanks[id]; ok {
			rrf += 1.0 / (rrfK + float64(rank))
		}
		if rrf > 0 {
			norm := rrf / maxPossible
			if norm > 1 {
				norm = 1
			}
			fused[id] = norm
		}
	}
	return fused
}

func rankPositiveScores(scores map[protocol.ResourceID]float64, allowedIDs []protocol.ResourceID) map[protocol.ResourceID]int {
	if len(scores) == 0 || len(allowedIDs) == 0 {
		return nil
	}
	type scored struct {
		id    protocol.ResourceID
		score float64
	}
	items := make([]scored, 0, len(allowedIDs))
	for _, id := range allowedIDs {
		if score := scores[id]; score > 0 && !math.IsNaN(score) && !math.IsInf(score, 0) {
			items = append(items, scored{id: id, score: score})
		}
	}
	if len(items) == 0 {
		return nil
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].score != items[j].score {
			return items[i].score > items[j].score
		}
		return items[i].id < items[j].id
	})
	ranks := make(map[protocol.ResourceID]int, len(items))
	for index, item := range items {
		ranks[item.id] = index + 1
	}
	return ranks
}

func normalizeVector(vec []float64) ([]float64, bool) {
	if len(vec) == 0 {
		return nil, false
	}
	var sumSq float64
	for _, v := range vec {
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return nil, false
		}
		sumSq += v * v
	}
	if sumSq <= 0 {
		return nil, false
	}
	norm := math.Sqrt(sumSq)
	unit := make([]float64, len(vec))
	for i, v := range vec {
		unit[i] = v / norm
	}
	return unit, true
}

func dotProduct(a, b []float64) float64 {
	var sum float64
	for i := range a {
		sum += a[i] * b[i]
	}
	return sum
}
