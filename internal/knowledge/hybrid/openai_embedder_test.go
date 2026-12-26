package hybrid_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zzqDeco/knote/internal/controlstore"
	"github.com/zzqDeco/knote/internal/knowledge/hybrid"
	"github.com/zzqDeco/knote/internal/knowledge/primitive"
	"github.com/zzqDeco/knote/internal/protocol"
)

func TestOpenAICompatibleEmbedderConfigValidation(t *testing.T) {
	if _, err := hybrid.NewOpenAICompatibleEmbedder(hybrid.OpenAICompatibleEmbedderConfig{
		Endpoint: "http://api.example.com/v1/embeddings",
		Model:    "text-embedding-3-small",
	}); err == nil {
		t.Fatal("expected non-loopback HTTP endpoint to be rejected")
	}
	if _, err := hybrid.NewOpenAICompatibleEmbedder(hybrid.OpenAICompatibleEmbedderConfig{
		Endpoint: "https://user:pass@api.example.com/v1/embeddings",
		Model:    "text-embedding-3-small",
	}); err == nil {
		t.Fatal("expected endpoint with credentials to be rejected")
	}
	if _, err := hybrid.NewOpenAICompatibleEmbedder(hybrid.OpenAICompatibleEmbedderConfig{
		Endpoint: "http://127.0.0.1:11434/v1/embeddings",
		Model:    "",
	}); err == nil {
		t.Fatal("expected empty model to be rejected")
	}
	if _, err := hybrid.NewOpenAICompatibleEmbedder(hybrid.OpenAICompatibleEmbedderConfig{
		Endpoint:  "http://127.0.0.1:11434/v1/embeddings",
		Model:     "nomic-embed-text",
		BatchSize: 999,
	}); err == nil {
		t.Fatal("expected oversized batch_size to be rejected")
	}
}

func TestOpenAICompatibleEmbedderBatchingOrderingAndSecurity(t *testing.T) {
	const secretKey = "sk-embed-secret-canary-999"
	var (
		mu       sync.Mutex
		requests [][]string
		gotAuth  string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Model string   `json:"model"`
			Input []string `json:"input"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		gotAuth = r.Header.Get("Authorization")
		requests = append(requests, append([]string(nil), body.Input...))
		mu.Unlock()

		// Return items in reverse order to verify index reassembly.
		data := make([]map[string]any, 0, len(body.Input))
		for i := len(body.Input) - 1; i >= 0; i-- {
			vec := []float64{1, 0}
			if strings.Contains(body.Input[i], "beta") {
				vec = []float64{0, 1}
			}
			data = append(data, map[string]any{
				"index":     i,
				"embedding": vec,
			})
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"data": data})
	}))
	defer srv.Close()

	client, err := hybrid.NewOpenAICompatibleEmbedder(hybrid.OpenAICompatibleEmbedderConfig{
		Endpoint:  srv.URL,
		Model:     "test-embed-v1",
		APIKey:    secretKey,
		Timeout:   2 * time.Second,
		BatchSize: 2,
	})
	if err != nil {
		t.Fatalf("NewOpenAICompatibleEmbedder: %v", err)
	}
	vecs, err := client.Embed(context.Background(), []string{"alpha-1", "beta-2", "alpha-3"})
	if err != nil {
		t.Fatalf("Embed: %v", err)
	}
	if len(vecs) != 3 || vecs[0][0] != 1 || vecs[1][1] != 1 || vecs[2][0] != 1 {
		t.Fatalf("unexpected reordered vectors: %+v", vecs)
	}
	if gotAuth != "Bearer "+secretKey {
		t.Fatalf("unexpected Authorization header: %q", gotAuth)
	}
	if len(requests) != 2 || len(requests[0]) != 2 || len(requests[1]) != 1 {
		t.Fatalf("expected 2 batches (2 + 1), got %+v", requests)
	}

	// HTTP 500 error must not leak API key.
	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("internal upstream failure"))
	}))
	defer failSrv.Close()
	failClient, err := hybrid.NewOpenAICompatibleEmbedder(hybrid.OpenAICompatibleEmbedderConfig{
		Endpoint: failSrv.URL, Model: "test-embed-v1", APIKey: secretKey, Timeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = failClient.Embed(context.Background(), []string{"hello"})
	if err == nil || strings.Contains(err.Error(), secretKey) {
		t.Fatalf("expected sanitized HTTP 500 error, got %v", err)
	}

	// Redirects must be refused so Authorization headers never leak.
	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, srv.URL, http.StatusFound)
	}))
	defer redirSrv.Close()
	redirClient, err := hybrid.NewOpenAICompatibleEmbedder(hybrid.OpenAICompatibleEmbedderConfig{
		Endpoint: redirSrv.URL, Model: "test-embed-v1", APIKey: secretKey, Timeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := redirClient.Embed(context.Background(), []string{"hello"}); err == nil {
		t.Fatal("expected HTTP redirect to be refused")
	}
}

func TestCatalogEnginePrecomputedChunkVectorsSkipReembeddingAndCheckModel(t *testing.T) {
	ctx := context.Background()
	scope := controlstore.Scope{
		TenantID:        "tenant-emb",
		KnowledgeBaseID: "KnoteKB",
		OrganizationID:  "acme",
	}
	store := controlstore.NewMemoryStore()
	wm, err := store.EnsureKnowledgeBase(ctx, scope)
	if err != nil {
		t.Fatal(err)
	}

	alphaBody := "# Alpha Specification\n\nAlpha deterministic vector payload.\n"
	betaBody := "# Beta Handbook\n\nBeta unrelated notes.\n"
	alphaDigest := protocol.NewContentDigest(strings.TrimSpace(alphaBody))
	betaDigest := protocol.NewContentDigest(strings.TrimSpace(betaBody))

	if _, err := store.UpsertDocument(ctx, controlstore.UpsertDocumentRequest{
		Scope:          scope,
		Path:           "alpha.md",
		RawMarkdown:    alphaBody,
		EmbeddingModel: "bundle-embed-v1",
		ChunkVectors: map[protocol.ContentDigest][]float64{
			alphaDigest: {1, 0},
		},
		UpdatedBy: "alice",
	}); err != nil {
		t.Fatal(err)
	}
	// Persist exact chunk digests as well so CatalogEngine finds them directly.
	alphaRec, err := store.GetDocumentByPath(ctx, scope.TenantID, scope.KnowledgeBaseID, "alpha.md")
	if err != nil {
		t.Fatal(err)
	}
	alphaVecs := make(map[protocol.ContentDigest][]float64, len(alphaRec.Chunks)+1)
	alphaVecs[protocol.NewContentDigest(alphaRec.Title)] = []float64{1, 0}
	for _, ch := range alphaRec.Chunks {
		alphaVecs[ch.ChunkDigest] = []float64{1, 0}
	}
	if _, err := store.UpsertDocument(ctx, controlstore.UpsertDocumentRequest{
		Scope:          scope,
		Path:           "alpha.md",
		RawMarkdown:    alphaBody,
		EmbeddingModel: "bundle-embed-v1",
		ChunkVectors:   alphaVecs,
		UpdatedBy:      "alice",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.UpsertDocument(ctx, controlstore.UpsertDocumentRequest{
		Scope:          scope,
		Path:           "beta.md",
		RawMarkdown:    betaBody,
		EmbeddingModel: "bundle-embed-v1",
		ChunkVectors: map[protocol.ContentDigest][]float64{
			betaDigest: {0, 1},
		},
		UpdatedBy: "alice",
	}); err != nil {
		t.Fatal(err)
	}
	betaRec, err := store.GetDocumentByPath(ctx, scope.TenantID, scope.KnowledgeBaseID, "beta.md")
	if err != nil {
		t.Fatal(err)
	}
	betaVecs := make(map[protocol.ContentDigest][]float64, len(betaRec.Chunks)+1)
	betaVecs[protocol.NewContentDigest(betaRec.Title)] = []float64{0, 1}
	for _, ch := range betaRec.Chunks {
		betaVecs[ch.ChunkDigest] = []float64{0, 1}
	}
	lastRes, err := store.UpsertDocument(ctx, controlstore.UpsertDocumentRequest{
		Scope:          scope,
		Path:           "beta.md",
		RawMarkdown:    betaBody,
		EmbeddingModel: "bundle-embed-v1",
		ChunkVectors:   betaVecs,
		UpdatedBy:      "alice",
	})
	if err != nil {
		t.Fatal(err)
	}
	wm = lastRes.Watermark

	const semanticQuery = "zxq_pure_semantic_query_no_lexical_tokens"
	var embedCalls [][]string
	embedder := &namedTestEmbedder{
		model: "bundle-embed-v1",
		fn: func(_ context.Context, inputs []string) ([][]float64, error) {
			embedCalls = append(embedCalls, append([]string(nil), inputs...))
			out := make([][]float64, len(inputs))
			for i, text := range inputs {
				if strings.Contains(strings.ToLower(text), "alpha") || text == semanticQuery {
					out[i] = []float64{1, 0}
				} else {
					out[i] = []float64{0, 1}
				}
			}
			return out, nil
		},
	}

	scorer, err := hybrid.NewEmbeddingVectorScorer(embedder)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := hybrid.NewCatalogEngine(hybrid.CatalogOptions{
		Store:           store,
		TenantID:        scope.TenantID,
		KnowledgeBaseID: scope.KnowledgeBaseID,
		VectorScorer:    scorer,
	})
	if err != nil {
		t.Fatal(err)
	}

	authCtx := protocol.AuthorizationContext{
		Version:              protocol.SecurityContractVersion,
		TenantID:             scope.TenantID,
		KnowledgeBaseID:      scope.KnowledgeBaseID,
		PrincipalID:          "alice",
		SessionID:            "sess-emb-test",
		RequestID:            "req-emb-test-1",
		AuthorizationModelID: "01GAHCE4YVKPQEKZQHT2R89MQV",
		IdentityWatermark:    "wm_alice",
		ACLWatermark:         wm.ACLWatermark(),
		Consistency:          protocol.ConsistencyHigherConsistency,
	}
	discovered, err := engine.Discover(ctx, primitive.DiscoverRequest{
		Authorization: authCtx,
		ResourceTypes: []protocol.ResourceType{protocol.ResourceEntity},
		Limit:         100,
	})
	if err != nil || len(discovered.Resources) == 0 {
		t.Fatalf("Discover = (%+v, %v)", discovered, err)
	}
	res, err := engine.Retrieve(ctx, primitive.RetrieveRequest{
		Authorization:    authCtx,
		Query:            semanticQuery,
		AllowedResources: discovered.Resources,
		Limit:            10,
	})
	if err != nil {
		t.Fatalf("Retrieve with precomputed chunk vectors failed: %v", err)
	}
	if len(res.Candidates) == 0 {
		t.Fatal("expected precomputed vector match for zero-lexical-overlap semantic query")
	}
	// Crucial: embedder must have been called with ONLY 1 text (the query), ZERO document re-embedding!
	if len(embedCalls) != 1 || len(embedCalls[0]) != 1 || embedCalls[0][0] != semanticQuery {
		t.Fatalf("expected single query-only embed call, got %+v", embedCalls)
	}

	// Mismatched embedder model must fail closed!
	wrongScorer, err := hybrid.NewEmbeddingVectorScorer(&namedTestEmbedder{
		model: "different-model-v2",
		fn: func(_ context.Context, inputs []string) ([][]float64, error) {
			return [][]float64{{1, 0}}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	wrongEngine, err := hybrid.NewCatalogEngine(hybrid.CatalogOptions{
		Store:           store,
		TenantID:        scope.TenantID,
		KnowledgeBaseID: scope.KnowledgeBaseID,
		VectorScorer:    wrongScorer,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wrongEngine.Retrieve(ctx, primitive.RetrieveRequest{
		Authorization:    authCtx,
		Query:            "model mismatch",
		AllowedResources: discovered.Resources,
		Limit:            10,
	}); err == nil {
		t.Fatal("expected embedding model mismatch between stored vectors and scorer to fail closed")
	}
}

type namedTestEmbedder struct {
	model string
	fn    func(context.Context, []string) ([][]float64, error)
}

func (e *namedTestEmbedder) Model() string { return e.model }
func (e *namedTestEmbedder) Embed(ctx context.Context, texts []string) ([][]float64, error) {
	return e.fn(ctx, texts)
}
