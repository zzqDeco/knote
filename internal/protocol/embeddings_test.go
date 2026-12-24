package protocol

import (
	"math"
	"testing"
)

func TestEmbeddingRecordsValidationAndNormalization(t *testing.T) {
	unit, err := NormalizeEmbeddingVector([]float64{3, 4})
	if err != nil {
		t.Fatalf("NormalizeEmbeddingVector: %v", err)
	}
	if math.Abs(unit[0]-0.6) > 1e-9 || math.Abs(unit[1]-0.8) > 1e-9 {
		t.Fatalf("unexpected unit vector: %v", unit)
	}

	d1 := NewContentDigest("alpha text")
	d2 := NewContentDigest("beta text")
	records := []EmbeddingRecord{
		{ContentDigest: d2, Model: "text-embedding-3-small", Dimensions: 2, Vector: unit},
		{ContentDigest: d1, Model: "text-embedding-3-small", Dimensions: 2, Vector: unit},
	}
	SortEmbeddingRecords(records)
	if err := ValidateEmbeddingRecords(records); err != nil {
		t.Fatalf("ValidateEmbeddingRecords valid: %v", err)
	}

	// Duplicate digest rejected.
	if err := ValidateEmbeddingRecords([]EmbeddingRecord{records[0], records[0]}); err == nil {
		t.Fatal("expected duplicate content_digest to fail validation")
	}

	// Mismatched model rejected.
	mismatch := []EmbeddingRecord{
		records[0],
		{ContentDigest: records[1].ContentDigest, Model: "other-model", Dimensions: 2, Vector: unit},
	}
	if err := ValidateEmbeddingRecords(mismatch); err == nil {
		t.Fatal("expected mismatched bundle embedding model to fail validation")
	}

	// Unnormalized and NaN vectors rejected.
	if err := (EmbeddingRecord{ContentDigest: d1, Model: "m", Dimensions: 2, Vector: []float64{3, 4}}).Validate(); err == nil {
		t.Fatal("expected non-unit vector to fail validation")
	}
	if _, err := NormalizeEmbeddingVector([]float64{0, 0}); err == nil {
		t.Fatal("expected zero vector to fail normalization")
	}
	if _, err := NormalizeEmbeddingVector([]float64{math.NaN(), 1}); err == nil {
		t.Fatal("expected NaN vector to fail normalization")
	}
}
