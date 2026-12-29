package hybrid

import (
	"context"
	"fmt"
	"math"
	"sort"
	"sync"

	"github.com/zzqDeco/knote/internal/protocol"
)

const (
	rrfK                    = 60.0
	defaultMaxCachedVectors = 10_000
)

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

// BundleVectorScorer extends VectorScorer to consume verified precomputed
// bundle vectors keyed by ContentDigest so warm queries avoid re-embedding
// documents and only embed the caller query.
type BundleVectorScorer interface {
	VectorScorer
	ScoreWithPrecomputed(
		ctx context.Context,
		query string,
		allowed []protocol.ResourceHandle,
		textByID map[protocol.ResourceID]string,
		bundleModel string,
		precomputed map[protocol.ContentDigest][]float64,
	) (map[protocol.ResourceID]float64, error)
}

// EmbeddingVectorScorer wraps an Embedder and caches unit-normalized resource
// vectors by exact content digest with bounded FIFO eviction. It only embeds
// and scores pre-authorized resources passed to Score.
type EmbeddingVectorScorer struct {
	embedder      Embedder
	model         string
	maxEntries    int
	mu            sync.RWMutex
	minSimilarity float64
	vectors       map[protocol.ContentDigest][]float64
	order         []protocol.ContentDigest
	orderHead     int
}

type namedModelEmbedder interface {
	Model() string
}

// NewEmbeddingVectorScorer constructs an EmbeddingVectorScorer with defaultMaxCachedVectors capacity.
func NewEmbeddingVectorScorer(embedder Embedder) (*EmbeddingVectorScorer, error) {
	return NewEmbeddingVectorScorerWithCapacity(embedder, defaultMaxCachedVectors)
}

// NewEmbeddingVectorScorerWithCapacity constructs an EmbeddingVectorScorer bounded to maxEntries cached digests.
func NewEmbeddingVectorScorerWithCapacity(embedder Embedder, maxEntries int) (*EmbeddingVectorScorer, error) {
	model := ""
	if named, ok := embedder.(namedModelEmbedder); ok {
		model = named.Model()
	}
	return NewEmbeddingVectorScorerWithModel(embedder, model, maxEntries)
}

// NewEmbeddingVectorScorerWithModel constructs an EmbeddingVectorScorer pinned
// to an expected embedding model identifier when matching precomputed bundles.
func NewEmbeddingVectorScorerWithModel(embedder Embedder, model string, maxEntries int) (*EmbeddingVectorScorer, error) {
	if embedder == nil {
		return nil, fmt.Errorf("embedding vector scorer requires an embedder")
	}
	if maxEntries < 1 {
		return nil, fmt.Errorf("embedding vector scorer capacity must be at least 1")
	}
	if model != "" {
		if err := protocol.ValidateEmbeddingModel(model); err != nil {
			return nil, err
		}
	}
	return &EmbeddingVectorScorer{
		embedder:   embedder,
		model:      model,
		maxEntries: maxEntries,
		vectors:    make(map[protocol.ContentDigest][]float64),
	}, nil
}

// SetMinSimilarity configures an optional cosine similarity floor in [0, 1).
// Scores strictly below minSim are dropped so unrelated dense vector noise does
// not pollute Reciprocal Rank Fusion on out-of-domain queries.
func (s *EmbeddingVectorScorer) SetMinSimilarity(minSim float64) error {
	if s == nil {
		return fmt.Errorf("embedding vector scorer is not initialized")
	}
	if math.IsNaN(minSim) || math.IsInf(minSim, 0) || minSim < 0 || minSim >= 1 {
		return fmt.Errorf("embedding minimum cosine similarity must be in [0, 1)")
	}
	s.mu.Lock()
	s.minSimilarity = minSim
	s.mu.Unlock()
	return nil
}

// Precompute populates cached unit vectors for unique non-empty texts not yet cached.
func (s *EmbeddingVectorScorer) Precompute(ctx context.Context, texts []string) error {
	if s == nil || s.embedder == nil || s.maxEntries < 1 {
		return fmt.Errorf("embedding vector scorer is not initialized")
	}
	if ctx == nil {
		return fmt.Errorf("vector precomputation requires a context")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(texts) == 0 {
		return nil
	}

	type pendingDoc struct {
		digest protocol.ContentDigest
		text   string
	}
	missing := make([]pendingDoc, 0)
	missingSeen := make(map[protocol.ContentDigest]struct{})

	s.mu.RLock()
	for _, text := range texts {
		if text == "" {
			continue
		}
		digest := protocol.NewContentDigest(text)
		if _, cached := s.vectors[digest]; cached {
			continue
		}
		if _, queued := missingSeen[digest]; queued {
			continue
		}
		missingSeen[digest] = struct{}{}
		missing = append(missing, pendingDoc{digest: digest, text: text})
	}
	s.mu.RUnlock()

	if len(missing) == 0 {
		return nil
	}

	batch := make([]string, len(missing))
	for i, doc := range missing {
		batch[i] = doc.text
	}
	embeddings, err := s.embedder.Embed(ctx, batch)
	if err != nil {
		return err
	}
	if len(embeddings) != len(batch) {
		return fmt.Errorf("embedder returned %d vectors for %d inputs", len(embeddings), len(batch))
	}

	units := make([][]float64, len(missing))
	for i := range missing {
		unit, ok := normalizeVector(embeddings[i])
		if !ok {
			return fmt.Errorf("resource embedding must be non-zero and finite")
		}
		units[i] = unit
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	for i, doc := range missing {
		s.putVectorLocked(doc.digest, units[i])
	}
	return nil
}

func (s *EmbeddingVectorScorer) Score(
	ctx context.Context,
	query string,
	allowed []protocol.ResourceHandle,
	textByID map[protocol.ResourceID]string,
) (map[protocol.ResourceID]float64, error) {
	return s.ScoreWithPrecomputed(ctx, query, allowed, textByID, "", nil)
}

// ScoreWithPrecomputed scores pre-authorized resources using verified
// precomputed bundle unit vectors first (avoiding document re-embedding), then
// falls back to the bounded FIFO vector cache and Embedder for missing digests.
// It fails closed if both bundleModel and scorer model are set and differ.
func (s *EmbeddingVectorScorer) ScoreWithPrecomputed(
	ctx context.Context,
	query string,
	allowed []protocol.ResourceHandle,
	textByID map[protocol.ResourceID]string,
	bundleModel string,
	precomputed map[protocol.ContentDigest][]float64,
) (map[protocol.ResourceID]float64, error) {
	if s == nil || s.embedder == nil || s.maxEntries < 1 {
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
	if bundleModel != "" && s.model != "" && bundleModel != s.model {
		return nil, fmt.Errorf("bundle embedding model %q does not match configured embedding model %q", bundleModel, s.model)
	}

	type pendingDoc struct {
		digest protocol.ContentDigest
		text   string
	}
	missing := make([]pendingDoc, 0)
	missingSeen := make(map[protocol.ContentDigest]struct{})
	docDigests := make(map[protocol.ResourceID]protocol.ContentDigest, len(allowed))
	docVecs := make(map[protocol.ContentDigest][]float64, len(allowed))

	s.mu.RLock()
	for _, handle := range allowed {
		text := textByID[handle.ResourceID]
		if text == "" {
			continue
		}
		var digest protocol.ContentDigest
		if handle.ContentDigest != "" && handle.Type != protocol.ResourceDocument {
			digest = handle.ContentDigest
		} else {
			digest = protocol.NewContentDigest(text)
		}
		docDigests[handle.ResourceID] = digest
		if vec, ok := precomputed[digest]; ok {
			docVecs[digest] = vec
			continue
		}
		if vec, cached := s.vectors[digest]; cached {
			docVecs[digest] = vec
			continue
		}
		if _, queued := missingSeen[digest]; !queued {
			missingSeen[digest] = struct{}{}
			missing = append(missing, pendingDoc{digest: digest, text: text})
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
		for idx, doc := range missing {
			unit, ok := normalizeVector(embeddings[idx+1])
			if !ok {
				return nil, fmt.Errorf("resource embedding must be non-zero and finite")
			}
			docVecs[doc.digest] = unit
		}
		s.mu.Lock()
		for _, doc := range missing {
			s.putVectorLocked(doc.digest, docVecs[doc.digest])
		}
		s.mu.Unlock()
	}

	s.mu.RLock()
	minSim := s.minSimilarity
	s.mu.RUnlock()

	scores := make(map[protocol.ResourceID]float64, len(docDigests))
	for _, handle := range allowed {
		digest, ok := docDigests[handle.ResourceID]
		if !ok {
			continue
		}
		vec, ok := docVecs[digest]
		if !ok || len(vec) != len(queryVec) {
			continue
		}
		sim := dotProduct(queryVec, vec)
		if sim > 0 && sim >= minSim {
			if sim > 1 {
				sim = 1
			}
			scores[handle.ResourceID] = sim
		}
	}
	return scores, nil
}

func (s *EmbeddingVectorScorer) putVectorLocked(digest protocol.ContentDigest, unit []float64) {
	if _, exists := s.vectors[digest]; exists {
		s.vectors[digest] = unit
		return
	}
	for len(s.vectors) >= s.maxEntries && s.orderHead < len(s.order) {
		oldest := s.order[s.orderHead]
		s.order[s.orderHead] = ""
		s.orderHead++
		delete(s.vectors, oldest)
	}
	if s.orderHead > 0 && s.orderHead*2 >= len(s.order) {
		remaining := copy(s.order, s.order[s.orderHead:])
		for i := remaining; i < len(s.order); i++ {
			s.order[i] = ""
		}
		s.order = s.order[:remaining]
		s.orderHead = 0
	}
	s.vectors[digest] = unit
	s.order = append(s.order, digest)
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
