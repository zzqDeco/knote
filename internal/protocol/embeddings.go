package protocol

import (
	"fmt"
	"math"
	"sort"
	"strings"
)

// EmbeddingsArtifactPath is the optional immutable bundle file storing
// precomputed unit-normalized dense vectors keyed by ContentDigest.
const EmbeddingsArtifactPath = "embeddings.jsonl"

const (
	maxEmbeddingDimensions   = 8192
	embeddingNormTolerance   = 1e-3
	embeddingMinNormSquared  = 1e-12
)

// EmbeddingRecord binds one unit-normalized dense vector to an exact resource
// ContentDigest and embedding model identifier inside an immutable bundle.
type EmbeddingRecord struct {
	ContentDigest ContentDigest `json:"content_digest"`
	Model         string        `json:"model"`
	Dimensions    int           `json:"dimensions"`
	Vector        []float64     `json:"vector"`
}

func (r EmbeddingRecord) Validate() error {
	if err := r.ContentDigest.Validate(); err != nil {
		return fmt.Errorf("embedding content_digest: %w", err)
	}
	if err := validateToken("embedding model", r.Model); err != nil {
		return err
	}
	if r.Dimensions <= 0 || r.Dimensions > maxEmbeddingDimensions {
		return fmt.Errorf("embedding dimensions must be between 1 and %d", maxEmbeddingDimensions)
	}
	if len(r.Vector) != r.Dimensions {
		return fmt.Errorf("embedding vector length %d does not match dimensions %d", len(r.Vector), r.Dimensions)
	}
	var sumSq float64
	for i, v := range r.Vector {
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return fmt.Errorf("embedding vector element %d must be finite", i)
		}
		sumSq += v * v
	}
	if sumSq <= embeddingMinNormSquared {
		return fmt.Errorf("embedding vector must have non-zero norm")
	}
	norm := math.Sqrt(sumSq)
	if math.Abs(norm-1.0) > embeddingNormTolerance {
		return fmt.Errorf("embedding vector must be unit-normalized (norm=%.6f)", norm)
	}
	return nil
}

// SortEmbeddingRecords canonically sorts records by ContentDigest ascending.
func SortEmbeddingRecords(records []EmbeddingRecord) {
	sort.Slice(records, func(i, j int) bool {
		return records[i].ContentDigest < records[j].ContentDigest
	})
}

// ValidateEmbeddingRecords verifies that a bundle's embedding records are
// valid, strictly sorted with unique ContentDigests, and share one consistent
// model and vector dimensionality.
func ValidateEmbeddingRecords(records []EmbeddingRecord) error {
	if len(records) == 0 {
		return nil
	}
	model := records[0].Model
	dims := records[0].Dimensions
	for i, record := range records {
		if err := record.Validate(); err != nil {
			return fmt.Errorf("embedding record %d: %w", i, err)
		}
		if record.Model != model {
			return fmt.Errorf("embedding record %d model %q does not match bundle model %q", i, record.Model, model)
		}
		if record.Dimensions != dims {
			return fmt.Errorf("embedding record %d dimensions %d do not match bundle dimensions %d", i, record.Dimensions, dims)
		}
		if i > 0 && records[i-1].ContentDigest >= record.ContentDigest {
			return fmt.Errorf("embedding records must be unique and sorted by content_digest")
		}
	}
	return nil
}

// NormalizeEmbeddingVector returns a unit-length copy of raw or an error if
// raw is empty, non-finite, exceeds maxEmbeddingDimensions, or has zero norm.
func NormalizeEmbeddingVector(raw []float64) ([]float64, error) {
	if len(raw) == 0 || len(raw) > maxEmbeddingDimensions {
		return nil, fmt.Errorf("embedding vector length %d must be between 1 and %d", len(raw), maxEmbeddingDimensions)
	}
	var sumSq float64
	for i, v := range raw {
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return nil, fmt.Errorf("embedding vector element %d must be finite", i)
		}
		sumSq += v * v
	}
	if sumSq <= embeddingMinNormSquared {
		return nil, fmt.Errorf("embedding vector must have non-zero norm")
	}
	norm := math.Sqrt(sumSq)
	unit := make([]float64, len(raw))
	for i, v := range raw {
		unit[i] = v / norm
	}
	return unit, nil
}

// ValidateEmbeddingModel validates an embedding model identifier token.
func ValidateEmbeddingModel(model string) error {
	if strings.TrimSpace(model) != model {
		return fmt.Errorf("embedding model must not contain leading or trailing whitespace")
	}
	return validateToken("embedding model", model)
}
