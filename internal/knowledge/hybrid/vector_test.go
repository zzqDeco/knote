package hybrid_test

import (
	"context"
	"strings"
	"sync"
	"testing"

	"github.com/zzqDeco/knote/internal/knowledge/hybrid"
	"github.com/zzqDeco/knote/internal/protocol"
)

type threadSafeEmbedder struct {
	mu      sync.Mutex
	batches [][]string
}

func (e *threadSafeEmbedder) Embed(_ context.Context, texts []string) ([][]float64, error) {
	e.mu.Lock()
	e.batches = append(e.batches, append([]string(nil), texts...))
	e.mu.Unlock()

	out := make([][]float64, len(texts))
	for i, text := range texts {
		lower := strings.ToLower(text)
		v := []float64{0.2, 0.2, 0.2}
		if strings.Contains(lower, "alpha") {
			v[0] += 1.0
		}
		if strings.Contains(lower, "beta") {
			v[1] += 1.0
		}
		if strings.Contains(lower, "gamma") {
			v[2] += 1.0
		}
		out[i] = v
	}
	return out, nil
}

func (e *threadSafeEmbedder) batchList() [][]string {
	e.mu.Lock()
	defer e.mu.Unlock()
	copied := make([][]string, len(e.batches))
	for i, b := range e.batches {
		copied[i] = append([]string(nil), b...)
	}
	return copied
}

func testHandle(id string) protocol.ResourceHandle {
	return protocol.ResourceHandle{
		ResourceID:              protocol.ResourceID(id),
		AuthorizationResourceID: protocol.ResourceID(id),
	}
}

func TestEmbeddingVectorScorerBoundedCapacityAndEviction(t *testing.T) {
	embedder := &threadSafeEmbedder{}
	if _, err := hybrid.NewEmbeddingVectorScorerWithCapacity(nil, 2); err == nil {
		t.Fatal("expected nil embedder to fail")
	}
	if _, err := hybrid.NewEmbeddingVectorScorerWithCapacity(embedder, 0); err == nil {
		t.Fatal("expected zero capacity to fail")
	}
	if _, err := hybrid.NewEmbeddingVectorScorerWithCapacity(embedder, -3); err == nil {
		t.Fatal("expected negative capacity to fail")
	}

	scorer, err := hybrid.NewEmbeddingVectorScorerWithCapacity(embedder, 2)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	hA := testHandle("res_a")
	hB := testHandle("res_b")
	hC := testHandle("res_c")
	hD := testHandle("res_d")
	texts := map[protocol.ResourceID]string{
		hA.ResourceID: "alpha document zero",
		hB.ResourceID: "beta document one",
		hC.ResourceID: "gamma document two",
		hD.ResourceID: "alpha gamma document three",
	}

	// Populate A and B (cache reaches capacity 2).
	if _, err := scorer.Score(ctx, "alpha", []protocol.ResourceHandle{hA, hB}, texts); err != nil {
		t.Fatal(err)
	}
	// Cache hit for A and B -> embeds only query.
	if _, err := scorer.Score(ctx, "alpha", []protocol.ResourceHandle{hA, hB}, texts); err != nil {
		t.Fatal(err)
	}
	// Insert C -> evicts oldest (A), keeps B.
	if _, err := scorer.Score(ctx, "gamma", []protocol.ResourceHandle{hC}, texts); err != nil {
		t.Fatal(err)
	}
	// B is still cached -> embeds only query.
	if _, err := scorer.Score(ctx, "beta", []protocol.ResourceHandle{hB}, texts); err != nil {
		t.Fatal(err)
	}
	// A was evicted -> must re-embed A alongside query.
	if _, err := scorer.Score(ctx, "alpha", []protocol.ResourceHandle{hA}, texts); err != nil {
		t.Fatal(err)
	}

	batches := embedder.batchList()
	wantLengths := []int{3, 1, 2, 1, 2}
	if len(batches) != len(wantLengths) {
		t.Fatalf("batch count=%d, want %d (batches=%v)", len(batches), len(wantLengths), batches)
	}
	for i, want := range wantLengths {
		if len(batches[i]) != want {
			t.Fatalf("batch[%d] len=%d (%v), want %d", i, len(batches[i]), batches[i], want)
		}
	}

	// Batch larger than cache capacity (4 docs into cap=2) still scores all 4 allowed docs.
	scores, err := scorer.Score(ctx, "alpha", []protocol.ResourceHandle{hA, hB, hC, hD}, texts)
	if err != nil {
		t.Fatal(err)
	}
	if len(scores) != 4 {
		t.Fatalf("expected all 4 allowed docs scored despite cap=2, got %+v", scores)
	}
}

func TestEmbeddingVectorScorerPrecomputeAndAuthorizationScope(t *testing.T) {
	embedder := &threadSafeEmbedder{}
	scorer, err := hybrid.NewEmbeddingVectorScorer(embedder)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// Empty / duplicate texts are skipped; empty input makes 0 Embed calls.
	if err := scorer.Precompute(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if err := scorer.Precompute(ctx, []string{"", ""}); err != nil {
		t.Fatal(err)
	}
	if len(embedder.batchList()) != 0 {
		t.Fatalf("expected 0 Embed calls for empty inputs, got %v", embedder.batchList())
	}

	if err := scorer.Precompute(ctx, []string{"", "alpha doc", "alpha doc", "beta denied doc"}); err != nil {
		t.Fatal(err)
	}
	// Re-precomputing same texts must not call Embed again.
	if err := scorer.Precompute(ctx, []string{"alpha doc", "beta denied doc"}); err != nil {
		t.Fatal(err)
	}

	batches := embedder.batchList()
	if len(batches) != 1 || len(batches[0]) != 2 {
		t.Fatalf("expected 1 Precompute batch of 2 unique texts, got %v", batches)
	}

	// Score with only authorized hA -> embeds only query and never scores precomputed denied doc hB.
	hA := testHandle("res_allowed")
	hB := testHandle("res_denied")
	scores, err := scorer.Score(ctx, "alpha", []protocol.ResourceHandle{hA}, map[protocol.ResourceID]string{
		hA.ResourceID: "alpha doc",
		hB.ResourceID: "beta denied doc",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := scores[hB.ResourceID]; ok {
		t.Fatalf("Score leaked unauthorized precomputed resource: %+v", scores)
	}
	if scores[hA.ResourceID] <= 0 {
		t.Fatalf("expected positive score for authorized precomputed resource, got %+v", scores)
	}

	batches = embedder.batchList()
	if len(batches) != 2 || len(batches[1]) != 1 || batches[1][0] != "alpha" {
		t.Fatalf("expected Score to embed only query after Precompute, got %v", batches)
	}
}

func TestEmbeddingVectorScorerConcurrentRace(t *testing.T) {
	embedder := &threadSafeEmbedder{}
	scorer, err := hybrid.NewEmbeddingVectorScorerWithCapacity(embedder, 4)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	handles := []protocol.ResourceHandle{
		testHandle("r1"), testHandle("r2"), testHandle("r3"),
		testHandle("r4"), testHandle("r5"), testHandle("r6"),
	}
	texts := map[protocol.ResourceID]string{
		"r1": "alpha one",
		"r2": "beta two",
		"r3": "gamma three",
		"r4": "alpha beta four",
		"r5": "beta gamma five",
		"r6": "alpha gamma six",
	}

	var wg sync.WaitGroup
	for g := range 6 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range 20 {
				if (g+i)%3 == 0 {
					if err := scorer.Precompute(ctx, []string{texts["r1"], texts["r5"]}); err != nil {
						t.Errorf("Precompute error: %v", err)
						return
					}
				}
				if _, err := scorer.Score(ctx, "alpha", handles, texts); err != nil {
					t.Errorf("Score error: %v", err)
					return
				}
			}
		}(g)
	}
	wg.Wait()
}
