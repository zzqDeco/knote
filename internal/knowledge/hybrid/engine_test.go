package hybrid_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/zzqDeco/knote/internal/authz"
	"github.com/zzqDeco/knote/internal/catalog"
	"github.com/zzqDeco/knote/internal/knowledge/authorized"
	"github.com/zzqDeco/knote/internal/knowledge/hybrid"
	"github.com/zzqDeco/knote/internal/knowledge/kag"
	"github.com/zzqDeco/knote/internal/knowledge/versioned"
	"github.com/zzqDeco/knote/internal/protocol"
	"github.com/zzqDeco/knote/internal/repository"
	"github.com/zzqDeco/knote/internal/repository/local"
)

func TestHybridEngineEndToEndWithAuthorizedServiceAndTraversalZeroPython(t *testing.T) {
	ctx := context.Background()
	workspace := t.TempDir()
	mustWriteSource(t, workspace, "security-policy.md", "# Zero Trust Security Policy\n\nAll enterprise knowledge queries enforce OpenFGA pre-ranking authorization and 零信任隔离策略.\n")
	mustWriteSource(t, workspace, "secret-roadmap.md", "# Confidential Acquisition Roadmap\n\nSECRET CANARY PROJECT ALPHA involves OpenFGA pre-ranking acquisition.\n")

	store := local.New(workspace)
	versionedSvc := versioned.New(versioned.Options{
		Workspace: workspace, Repo: store, Backend: noopBuildBackend{}, Mode: versioned.ModeFake,
	})
	buildRes, err := versionedSvc.Build(ctx)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	scope, err := versioned.ResolveMaterializationAuthorizationScope(workspace, repository.Config{})
	if err != nil {
		t.Fatal(err)
	}

	authorizer, authModelID := newLocalAuthorizerFromBuild(t, ctx, store, map[string]bool{
		"sources/security-policy.md": true,
		"sources/secret-roadmap.md":  false,
	})
	loader, err := authorized.NewBundleEvidenceLoader(store)
	if err != nil {
		t.Fatal(err)
	}
	synthCalls := 0
	engine, err := hybrid.New(hybrid.Options{
		Reader: store,
		Synthesizer: func(_ context.Context, req kag.GenerateRequest) (string, error) {
			synthCalls++
			return "synthesized: " + req.Evidence[0].Content, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	svc, err := authorized.New(authorized.Options{
		KAG:              engine,
		Authorizer:       authorizer,
		Loader:           loader,
		RetrieverVersion: "hybrid-v1",
		PromptVersion:    "prompt-v1",
		RetrieveLimit:    20,
		EvidenceLimit:    8,
		Traversal: authorized.TraversalConfig{
			Enabled:          true,
			PredicateSources: []protocol.ClaimPredicateSourceKey{protocol.ClaimPredicatePartOf},
			ResourceKinds:    []protocol.GraphResourceKind{protocol.GraphResourceClaim, protocol.GraphResourceEntity},
			Direction:        protocol.TraversalOutbound,
			Limits: protocol.TraversalLimits{
				MaxDepth: 2, MaxFrontierWidth: 32, MaxCandidatesPerHop: 32,
				MaxTotalResources: 256, MaxBatchChecks: 50, MaxWallClockMillis: 5_000,
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	auth := protocol.AuthorizationContext{
		Version:              protocol.SecurityContractVersion,
		TenantID:             scope.TenantID,
		KnowledgeBaseID:      scope.KnowledgeBaseID,
		PrincipalID:          "alice",
		SessionID:            "sess_hybrid_1",
		RequestID:            "req_hybrid_1",
		AuthorizationModelID: authModelID,
		IdentityWatermark:    "id_v1",
		ACLWatermark:         buildRes.BundleManifest.AuthorizationVersion,
		Consistency:          protocol.ConsistencyHigherConsistency,
	}

	// Evidence-First path: Chinese + English hybrid query must traverse part_of and NEVER invoke Synthesizer.
	evidenceRes, err := svc.RetrieveEvidence(ctx, protocol.QueryRequest{
		Question:      "零信任隔离 OpenFGA pre-ranking",
		Authorization: auth,
	})
	if err != nil {
		t.Fatalf("RetrieveEvidence failed: %v", err)
	}
	if synthCalls != 0 {
		t.Fatalf("RetrieveEvidence invoked Synthesizer %d times, want 0", synthCalls)
	}
	if len(evidenceRes.Evidence.Items) == 0 {
		t.Fatal("expected authorized evidence items")
	}
	for _, item := range evidenceRes.Evidence.Items {
		if strings.Contains(item.Content, "SECRET CANARY") {
			t.Fatalf("denied content leaked into RetrieveEvidence: %+v", item)
		}
	}
	if len(evidenceRes.Paths) == 0 || len(evidenceRes.Paths[0].ClaimBindings) == 0 {
		t.Fatalf("expected Claim traversal path via pure-Go Expand, got %+v", evidenceRes.Paths)
	}

	// Full Query path invokes Synthesizer cleanly when requested.
	auth.RequestID = "req_hybrid_2"
	queryRes, err := svc.Query(ctx, protocol.QueryRequest{
		Question:      "OpenFGA pre-ranking policy",
		Authorization: auth,
	})
	if err != nil {
		t.Fatalf("Query failed: %v", err)
	}
	if synthCalls != 1 || !strings.HasPrefix(queryRes.Generation.Answer, "synthesized:") {
		t.Fatalf("unexpected Query result: synthCalls=%d answer=%q", synthCalls, queryRes.Generation.Answer)
	}
	if strings.Contains(queryRes.Generation.Answer, "SECRET CANARY") {
		t.Fatalf("denied content leaked into generated answer: %q", queryRes.Generation.Answer)
	}
}

func TestHybridRetrieveBM25HasZeroUnauthorizedIDFLeakage(t *testing.T) {
	ctx := context.Background()

	// Build two workspaces: one with only the authorized document, and another
	// polluted with 15 unauthorized documents repeating the rare query term.
	allowedOnly := buildWorkspaceFromSources(t, ctx, map[string]string{
		"sources/alpha.md": "# Alpha Protocol\n\nquasar telemetry protocol specification\n",
	})
	withUnauthorized := map[string]string{
		"sources/alpha.md": "# Alpha Protocol\n\nquasar telemetry protocol specification\n",
	}
	for i := 0; i < 15; i++ {
		withUnauthorized[fmt.Sprintf("sources/denied-%03d.md", i)] = "# Secret\n\nquasar quasar quasar forbidden telemetry\n"
	}
	polluted := buildWorkspaceFromSources(t, ctx, withUnauthorized)

	scoreForSingleAllowed := func(workspace string) float64 {
		store := local.New(workspace)
		engine, err := hybrid.New(hybrid.Options{Reader: store})
		if err != nil {
			t.Fatal(err)
		}
		scope, err := versioned.ResolveMaterializationAuthorizationScope(workspace, repository.Config{})
		if err != nil {
			t.Fatal(err)
		}
		bundle, err := store.ReadCurrentArtifactBundle(ctx)
		if err != nil {
			t.Fatal(err)
		}
		auth := protocol.AuthorizationContext{
			Version: protocol.SecurityContractVersion, TenantID: scope.TenantID, KnowledgeBaseID: scope.KnowledgeBaseID,
			PrincipalID: "alice", SessionID: "sess_idf", RequestID: "req_idf",
			AuthorizationModelID: "01ARZ3NDEKTSV4RRFFQ69G5FAV", IdentityWatermark: "id_v1",
			ACLWatermark: bundle.Manifest.AuthorizationVersion, Consistency: protocol.ConsistencyHigherConsistency,
		}
		discovered, err := engine.Discover(ctx, kag.DiscoverRequest{
			Authorization: auth, ResourceTypes: []protocol.ResourceType{protocol.ResourceChunk}, Limit: 100,
		})
		if err != nil {
			t.Fatal(err)
		}
		alphaID, err := protocol.NewStableResourceID(scope.TenantID, scope.KnowledgeBaseID, protocol.ResourceChunk, "sources/alpha.md#chunk:0")
		if err != nil {
			t.Fatal(err)
		}
		var alphaHandle protocol.ResourceHandle
		for _, handle := range discovered.Resources {
			if handle.ResourceID == alphaID {
				alphaHandle = handle
			}
		}
		if alphaHandle.ResourceID == "" {
			t.Fatal("missing alpha chunk handle")
		}
		retrieved, err := engine.Retrieve(ctx, kag.RetrieveRequest{
			Authorization: auth, Query: "quasar", AllowedResources: []protocol.ResourceHandle{alphaHandle}, Limit: 10,
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(retrieved.Candidates) != 1 {
			t.Fatalf("candidates = %+v, want 1", retrieved.Candidates)
		}
		return retrieved.Candidates[0].Score
	}

	cleanScore := scoreForSingleAllowed(allowedOnly)
	pollutedScore := scoreForSingleAllowed(polluted)
	if math.Float64bits(cleanScore) != math.Float64bits(pollutedScore) || cleanScore <= 0 {
		t.Fatalf("BM25 score leaked unauthorized corpus statistics: clean=%v (%x) polluted=%v (%x)",
			cleanScore, math.Float64bits(cleanScore), pollutedScore, math.Float64bits(pollutedScore))
	}
}

func TestHybridRetrievePreFilteredVectorScorerAndRRFFusion(t *testing.T) {
	ctx := context.Background()
	workspace := buildWorkspaceFromSources(t, ctx, map[string]string{
		"sources/allowed-a.md": "# Doc A\n\nneural graph retrieval guide\n",
		"sources/allowed-b.md": "# Doc B\n\nstorage engine architecture\n",
		"sources/denied.md":    "# Secret\n\nFORBIDDEN SECRET VECTOR CANARY\n",
	})
	store := local.New(workspace)
	bundle, err := store.ReadCurrentArtifactBundle(ctx)
	if err != nil {
		t.Fatal(err)
	}
	scope, err := versioned.ResolveMaterializationAuthorizationScope(workspace, repository.Config{})
	if err != nil {
		t.Fatal(err)
	}

	embedder := &spyEmbedder{}
	scorer, err := hybrid.NewEmbeddingVectorScorer(embedder)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := hybrid.New(hybrid.Options{Reader: store, VectorScorer: scorer})
	if err != nil {
		t.Fatal(err)
	}
	auth := protocol.AuthorizationContext{
		Version: protocol.SecurityContractVersion, TenantID: scope.TenantID, KnowledgeBaseID: scope.KnowledgeBaseID,
		PrincipalID: "alice", SessionID: "sess_vec", RequestID: "req_vec",
		AuthorizationModelID: "01ARZ3NDEKTSV4RRFFQ69G5FAV", IdentityWatermark: "id_v1",
		ACLWatermark: bundle.Manifest.AuthorizationVersion, Consistency: protocol.ConsistencyHigherConsistency,
	}

	idA, _ := protocol.NewStableResourceID(scope.TenantID, scope.KnowledgeBaseID, protocol.ResourceChunk, "sources/allowed-a.md#chunk:0")
	idB, _ := protocol.NewStableResourceID(scope.TenantID, scope.KnowledgeBaseID, protocol.ResourceChunk, "sources/allowed-b.md#chunk:0")
	discovered, err := engine.Discover(ctx, kag.DiscoverRequest{
		Authorization: auth, ResourceTypes: []protocol.ResourceType{protocol.ResourceChunk}, Limit: 100,
	})
	if err != nil {
		t.Fatal(err)
	}
	allowed := make([]protocol.ResourceHandle, 0, 2)
	for _, h := range discovered.Resources {
		if h.ResourceID == idA || h.ResourceID == idB {
			allowed = append(allowed, h)
		}
	}

	res, err := engine.Retrieve(ctx, kag.RetrieveRequest{
		Authorization: auth, Query: "neural storage", AllowedResources: allowed, Limit: 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Candidates) != 2 {
		t.Fatalf("candidates = %+v, want 2", res.Candidates)
	}
	for _, seenText := range embedder.seenTexts {
		if strings.Contains(seenText, "FORBIDDEN SECRET VECTOR CANARY") {
			t.Fatalf("unauthorized text passed to vector embedder: %q", seenText)
		}
	}
	// Second Retrieve should reuse cached document vectors and only embed the query.
	callsBefore := len(embedder.batches)
	if _, err := engine.Retrieve(ctx, kag.RetrieveRequest{
		Authorization: auth, Query: "neural storage", AllowedResources: allowed, Limit: 10,
	}); err != nil {
		t.Fatal(err)
	}
	if len(embedder.batches) != callsBefore+1 || len(embedder.batches[len(embedder.batches)-1]) != 1 {
		t.Fatalf("expected second Retrieve to embed only query, batches=%v", embedder.batches)
	}

	fused := hybrid.FuseRRF(
		map[protocol.ResourceID]float64{idA: 0.9, idB: 0.4},
		map[protocol.ResourceID]float64{idB: 0.95, idA: 0.2},
		[]protocol.ResourceID{idA, idB},
	)
	if fused[idA] <= 0 || fused[idA] > 1 || fused[idB] <= 0 || fused[idB] > 1 {
		t.Fatalf("RRF scores out of (0,1]: %+v", fused)
	}
}

func TestHybridEnginePaginatesPast100ResourcesAndRefreshesOnRebuild(t *testing.T) {
	ctx := context.Background()
	sources := make(map[string]string, 30)
	for i := 0; i < 30; i++ {
		sources[fmt.Sprintf("sources/doc-%03d.md", i)] = fmt.Sprintf("# Document %03d\n\ncontent %03d\n", i, i)
	}
	workspace := buildWorkspaceFromSources(t, ctx, sources)
	store := local.New(workspace)
	engine, err := hybrid.New(hybrid.Options{Reader: store})
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := store.ReadCurrentArtifactBundle(ctx)
	if err != nil {
		t.Fatal(err)
	}
	scope, err := versioned.ResolveMaterializationAuthorizationScope(workspace, repository.Config{})
	if err != nil {
		t.Fatal(err)
	}
	auth := protocol.AuthorizationContext{
		Version: protocol.SecurityContractVersion, TenantID: scope.TenantID, KnowledgeBaseID: scope.KnowledgeBaseID,
		PrincipalID: "alice", SessionID: "sess_page", RequestID: "req_page",
		AuthorizationModelID: "01ARZ3NDEKTSV4RRFFQ69G5FAV", IdentityWatermark: "id_v1",
		ACLWatermark: bundle.Manifest.AuthorizationVersion, Consistency: protocol.ConsistencyHigherConsistency,
	}

	allTypes := []protocol.ResourceType{
		protocol.ResourceChunk,
		protocol.ResourceClaim,
		protocol.ResourceDerivedArtifact,
		protocol.ResourceDocument,
		protocol.ResourceEntity,
	}
	var all []protocol.ResourceHandle
	var cursor protocol.ResourceID
	pages := 0
	for {
		page, err := engine.Discover(ctx, kag.DiscoverRequest{
			Authorization: auth, ResourceTypes: allTypes,
			Limit: 100, AfterResourceID: cursor,
		})
		if err != nil {
			t.Fatalf("Discover page %d: %v", pages, err)
		}
		pages++
		all = append(all, page.Resources...)
		if page.Complete {
			break
		}
		cursor = page.Resources[len(page.Resources)-1].ResourceID
	}
	if pages != 2 || len(all) != 151 {
		t.Fatalf("pages=%d len=%d, want pages=2 len=151", pages, len(all))
	}

	// Rebuild with a new source and ensure hybrid snapshot refreshes automatically.
	mustWriteSource(t, workspace, "doc-fresh.md", "# Fresh\n\nbrandnewtoken\n")
	svc := versioned.New(versioned.Options{
		Workspace: workspace, Repo: store, Backend: noopBuildBackend{}, Mode: versioned.ModeFake,
	})
	if _, err := svc.Build(ctx); err != nil {
		t.Fatal(err)
	}
	refreshedBundle, err := store.ReadCurrentArtifactBundle(ctx)
	if err != nil {
		t.Fatal(err)
	}
	auth.ACLWatermark = refreshedBundle.Manifest.AuthorizationVersion
	page1, err := engine.Discover(ctx, kag.DiscoverRequest{
		Authorization: auth, ResourceTypes: allTypes, Limit: 100,
	})
	if err != nil {
		t.Fatal(err)
	}
	if page1.Resources[0].Versions.Projection != refreshedBundle.Manifest.ProjectionVersion {
		t.Fatalf("hybrid snapshot did not refresh after rebuild: got %q want %q",
			page1.Resources[0].Versions.Projection, refreshedBundle.Manifest.ProjectionVersion)
	}
}

func TestHybridEngineFailClosedContracts(t *testing.T) {
	ctx := context.Background()
	workspace := buildWorkspaceFromSources(t, ctx, map[string]string{
		"sources/a.md": "# A\n\nhello world\n",
	})
	store := local.New(workspace)
	bundle, err := store.ReadCurrentArtifactBundle(ctx)
	if err != nil {
		t.Fatal(err)
	}
	scope, err := versioned.ResolveMaterializationAuthorizationScope(workspace, repository.Config{})
	if err != nil {
		t.Fatal(err)
	}
	auth := protocol.AuthorizationContext{
		Version: protocol.SecurityContractVersion, TenantID: scope.TenantID, KnowledgeBaseID: scope.KnowledgeBaseID,
		PrincipalID: "alice", SessionID: "sess_fail", RequestID: "req_fail",
		AuthorizationModelID: "01ARZ3NDEKTSV4RRFFQ69G5FAV", IdentityWatermark: "id_v1",
		ACLWatermark: bundle.Manifest.AuthorizationVersion, Consistency: protocol.ConsistencyHigherConsistency,
	}

	engine, err := hybrid.New(hybrid.Options{Reader: store})
	if err != nil {
		t.Fatal(err)
	}
	loader, err := authorized.NewBundleEvidenceLoader(store)
	if err != nil {
		t.Fatal(err)
	}
	discovered, err := engine.Discover(ctx, kag.DiscoverRequest{
		Authorization: auth, ResourceTypes: []protocol.ResourceType{protocol.ResourceChunk}, Limit: 100,
	})
	if err != nil {
		t.Fatal(err)
	}
	items, err := loader.Load(ctx, discovered.Resources)
	if err != nil {
		t.Fatal(err)
	}

	// Nil Synthesizer -> ErrUnsupportedPrimitive.
	if _, err := engine.Generate(ctx, kag.GenerateRequest{
		Authorization: auth,
		Question:      "q",
		Evidence: []kag.AuthorizedEvidence{{
			Resource: items[0].Resource, Content: items[0].Content, CitationHandle: items[0].Citation.Handle,
		}},
	}); !errors.Is(err, kag.ErrUnsupportedPrimitive) {
		t.Fatalf("Generate without synthesizer = %v, want ErrUnsupportedPrimitive", err)
	}

	// Stale handle in Retrieve -> ErrInvalidGraphBinding.
	stale := discovered.Resources[0]
	stale.ContentDigest = protocol.NewContentDigest("tampered")
	if _, err := engine.Retrieve(ctx, kag.RetrieveRequest{
		Authorization: auth, Query: "hello", AllowedResources: []protocol.ResourceHandle{stale}, Limit: 5,
	}); !errors.Is(err, kag.ErrInvalidGraphBinding) {
		t.Fatalf("stale Retrieve handle error = %v, want ErrInvalidGraphBinding", err)
	}
}

func buildWorkspaceFromSources(t *testing.T, ctx context.Context, files map[string]string) string {
	t.Helper()
	workspace := t.TempDir()
	for rel, body := range files {
		full := filepath.Join(workspace, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	store := local.New(workspace)
	svc := versioned.New(versioned.Options{
		Workspace: workspace, Repo: store, Backend: noopBuildBackend{}, Mode: versioned.ModeFake,
	})
	if _, err := svc.Build(ctx); err != nil {
		t.Fatalf("build workspace: %v", err)
	}
	return workspace
}

func mustWriteSource(t *testing.T, workspace, name, content string) {
	t.Helper()
	path := filepath.Join(workspace, "sources", name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func newLocalAuthorizerFromBuild(
	t *testing.T,
	ctx context.Context,
	store local.Store,
	docAccess map[string]bool,
) (*authz.LocalAuthorizer, string) {
	t.Helper()
	snapshot, err := store.ReadCurrentArtifactBundle(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var projection catalog.Projection
	if err := json.Unmarshal(snapshot.Files["projection.json"], &projection); err != nil {
		t.Fatal(err)
	}
	var tuples []authz.Tuple
	orgID := "organization:org-local"
	kbID := "knowledge_base:" + projection.Scope.KnowledgeBaseID
	tuples = append(tuples,
		authz.Tuple{User: "user:alice", Relation: "member", Object: orgID},
		authz.Tuple{User: orgID, Relation: "organization", Object: kbID},
	)

	docPathByID := make(map[protocol.ResourceID]string)
	for _, meta := range projection.Resources {
		if meta.Type == protocol.ResourceDocument {
			docPathByID[meta.ResourceID] = meta.SourceKey
		}
	}
	claimProjection, err := authz.ProjectCatalogClaimTuples(projection)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range claimProjection.Bindings {
		tuples = append(tuples, item.Tuple)
	}
	for _, meta := range projection.Resources {
		switch meta.Type {
		case protocol.ResourceDocument:
			docObj := meta.AuthorizationObject
			tuples = append(tuples,
				authz.Tuple{User: orgID, Relation: "organization", Object: docObj},
				authz.Tuple{User: kbID, Relation: "parent", Object: docObj},
			)
			if docAccess[meta.SourceKey] {
				tuples = append(tuples, authz.Tuple{User: "user:alice", Relation: "viewer", Object: docObj})
			}
		case protocol.ResourceEntity:
			// Locate parent document via source_key prefix "<docPath>#entity:..."
			docPath, _, _ := strings.Cut(meta.SourceKey, "#")
			var parentDocObj string
			for docID, path := range docPathByID {
				if path == docPath {
					parentDocObj = "document:" + string(docID)
					break
				}
			}
			tuples = append(tuples,
				authz.Tuple{User: orgID, Relation: "organization", Object: meta.AuthorizationObject},
				authz.Tuple{User: parentDocObj, Relation: "source_document", Object: meta.AuthorizationObject},
			)
		case protocol.ResourceClaim:
			tuples = append(tuples, authz.Tuple{User: orgID, Relation: "organization", Object: meta.AuthorizationObject})
		}
	}
	modelID := "01ARZ3NDEKTSV4RRFFQ69G5FAV"
	authorizer, err := authz.NewLocalAuthorizer(modelID, tuples)
	if err != nil {
		t.Fatalf("NewLocal: %v", err)
	}
	// Ensure reflect import is exercised cleanly if needed.
	_ = reflect.TypeOf(tuples)
	return authorizer, modelID
}

type spyEmbedder struct {
	batches   [][]string
	seenTexts []string
}

func (s *spyEmbedder) Embed(_ context.Context, texts []string) ([][]float64, error) {
	s.batches = append(s.batches, append([]string(nil), texts...))
	s.seenTexts = append(s.seenTexts, texts...)
	vectors := make([][]float64, len(texts))
	for i, text := range texts {
		lower := strings.ToLower(text)
		v := []float64{0.1, 0.1, 0.1}
		if strings.Contains(lower, "neural") {
			v[0] += 1.0
		}
		if strings.Contains(lower, "storage") {
			v[1] += 1.0
		}
		if strings.Contains(lower, "graph") {
			v[2] += 1.0
		}
		vectors[i] = v
	}
	return vectors, nil
}

type noopBuildBackend struct{}

func (noopBuildBackend) Build(context.Context) (kag.Response, error) {
	return kag.Response{Data: map[string]any{"mode": "fake"}}, nil
}
func (noopBuildBackend) Query(context.Context, string) (kag.Response, error) {
	return kag.Response{Data: map[string]any{"answer": "fake", "mode": "fake"}}, nil
}
func (noopBuildBackend) Explain(context.Context, string) (kag.Response, error) {
	return kag.Response{Data: map[string]any{"answer": "fake", "mode": "fake"}}, nil
}
func (b noopBuildBackend) BuildInNamespace(ctx context.Context, _, _ string) (kag.Response, error) {
	return b.Build(ctx)
}
func (b noopBuildBackend) BuildInNamespaceWithCorpus(ctx context.Context, _, _ string, _ []kag.CorpusRecord) (kag.Response, error) {
	return b.Build(ctx)
}
func (b noopBuildBackend) QueryInNamespace(ctx context.Context, _ string, query string) (kag.Response, error) {
	return b.Query(ctx, query)
}
func (b noopBuildBackend) ExplainInNamespace(ctx context.Context, _ string, query string) (kag.Response, error) {
	return b.Explain(ctx, query)
}

func setupHybridAuthorizedTestService(
	t *testing.T,
	files map[string]string,
	docAccess map[string]bool,
	withCache bool,
) (*authorized.Service, *authz.LocalAuthorizer, protocol.AuthorizationContext, protocol.ArtifactManifest, *int) {
	t.Helper()
	ctx := context.Background()
	workspace := t.TempDir()
	for name, content := range files {
		mustWriteSource(t, workspace, name, content)
	}
	store := local.New(workspace)
	versionedSvc := versioned.New(versioned.Options{
		Workspace: workspace, Repo: store, Backend: noopBuildBackend{}, Mode: versioned.ModeFake,
	})
	buildRes, err := versionedSvc.Build(ctx)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	scope, err := versioned.ResolveMaterializationAuthorizationScope(workspace, repository.Config{})
	if err != nil {
		t.Fatal(err)
	}
	authorizer, authModelID := newLocalAuthorizerFromBuild(t, ctx, store, docAccess)
	loader, err := authorized.NewBundleEvidenceLoader(store)
	if err != nil {
		t.Fatal(err)
	}
	var cache *authorized.QueryCache
	if withCache {
		cache, err = authorized.NewQueryCache(8)
		if err != nil {
			t.Fatal(err)
		}
	}
	synthCalls := 0
	engine, err := hybrid.New(hybrid.Options{
		Reader: store,
		Synthesizer: func(_ context.Context, req kag.GenerateRequest) (string, error) {
			synthCalls++
			return "synthesized: " + req.Evidence[0].Content, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	svc, err := authorized.New(authorized.Options{
		KAG:              engine,
		Authorizer:       authorizer,
		Loader:           loader,
		Cache:            cache,
		RetrieverVersion: "hybrid-v1",
		PromptVersion:    "prompt-v1",
		RetrieveLimit:    20,
		EvidenceLimit:    8,
		Traversal: authorized.TraversalConfig{
			Enabled:          true,
			PredicateSources: []protocol.ClaimPredicateSourceKey{protocol.ClaimPredicatePartOf},
			ResourceKinds:    []protocol.GraphResourceKind{protocol.GraphResourceClaim, protocol.GraphResourceEntity},
			Direction:        protocol.TraversalOutbound,
			Limits: protocol.TraversalLimits{
				MaxDepth: 3, MaxFrontierWidth: 32, MaxCandidatesPerHop: 32,
				MaxTotalResources: 256, MaxBatchChecks: 50, MaxWallClockMillis: 5_000,
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	auth := protocol.AuthorizationContext{
		Version:              protocol.SecurityContractVersion,
		TenantID:             scope.TenantID,
		KnowledgeBaseID:      scope.KnowledgeBaseID,
		PrincipalID:          "alice",
		SessionID:            "sess_hybrid_supporting",
		RequestID:            "req_hybrid_supporting_1",
		AuthorizationModelID: authModelID,
		IdentityWatermark:    "id_v1",
		ACLWatermark:         buildRes.BundleManifest.AuthorizationVersion,
		Consistency:          protocol.ConsistencyHigherConsistency,
	}
	return svc, authorizer, auth, buildRes.Manifest, &synthCalls
}

func TestHybridBodyOnlyQueryReturnsSupportingChunkAndCitationReauthorization(t *testing.T) {
	svc, authorizer, auth, _, synthCalls := setupHybridAuthorizedTestService(
		t,
		map[string]string{
			"doc-077.md": "# Knowledge Document 077\n\nSCALE_NEEDLE_TARGET_9421 defines zero-Python Evidence-First enforcement.\n",
		},
		map[string]bool{"sources/doc-077.md": true},
		true,
	)
	ctx := context.Background()

	evRes, err := svc.RetrieveEvidence(ctx, protocol.QueryRequest{
		Question:      "SCALE_NEEDLE_TARGET_9421",
		Authorization: auth,
	})
	if err != nil {
		t.Fatalf("RetrieveEvidence failed: %v", err)
	}
	if len(evRes.Evidence.Items) != 1 || evRes.Evidence.Items[0].Content != "Knowledge Document 077" {
		t.Fatalf("unexpected primary items: %+v", evRes.Evidence.Items)
	}
	if len(evRes.Paths) != len(evRes.Evidence.Items) {
		t.Fatalf("paths=%d items=%d, want equal length", len(evRes.Paths), len(evRes.Evidence.Items))
	}
	if len(evRes.Evidence.SupportingEvidence) != 1 {
		t.Fatalf("supporting_evidence len=%d, want 1", len(evRes.Evidence.SupportingEvidence))
	}
	chunkItem := evRes.Evidence.SupportingEvidence[0]
	if !strings.Contains(chunkItem.Content, "SCALE_NEEDLE_TARGET_9421") {
		t.Fatalf("supporting chunk omitted needle content: %+v", chunkItem)
	}

	opened, err := svc.OpenCitation(ctx, auth, evRes.Evidence, chunkItem.Citation.Handle)
	if err != nil {
		t.Fatalf("OpenCitation on supporting chunk failed: %v", err)
	}
	if !strings.Contains(opened.Content, "SCALE_NEEDLE_TARGET_9421") {
		t.Fatalf("opened supporting citation content = %q", opened.Content)
	}

	auth.RequestID = "req_hybrid_supporting_query_1"
	q1, err := svc.Query(ctx, protocol.QueryRequest{Question: "SCALE_NEEDLE_TARGET_9421", Authorization: auth})
	if err != nil {
		t.Fatalf("cold Query failed: %v", err)
	}
	auth.RequestID = "req_hybrid_supporting_query_2"
	q2, err := svc.Query(ctx, protocol.QueryRequest{Question: "SCALE_NEEDLE_TARGET_9421", Authorization: auth})
	if err != nil {
		t.Fatalf("warm cached Query failed: %v", err)
	}
	if *synthCalls != 1 || len(q1.Evidence.SupportingEvidence) != 1 || len(q2.Evidence.SupportingEvidence) != 1 {
		t.Fatalf("unexpected query cache supporting state: synth=%d q1=%d q2=%d",
			*synthCalls, len(q1.Evidence.SupportingEvidence), len(q2.Evidence.SupportingEvidence))
	}
	if !strings.Contains(q2.Evidence.SupportingEvidence[0].Content, "SCALE_NEEDLE_TARGET_9421") {
		t.Fatalf("cached Query lost supporting chunk text: %+v", q2.Evidence.SupportingEvidence[0])
	}

	docObj := evRes.Evidence.Items[0].Supports[0].Resource.AuthorizationID
	if err := authorizer.RemoveTuple(authz.Tuple{
		User: "user:alice", Relation: "viewer", Object: docObj,
	}); err != nil {
		t.Fatalf("RemoveTuple: %v", err)
	}
	if _, err := svc.OpenCitation(ctx, auth, evRes.Evidence, chunkItem.Citation.Handle); !errors.Is(err, authorized.ErrCitationUnavailable) {
		t.Fatalf("expected ErrCitationUnavailable after doc revocation, got %v", err)
	}
}

func TestHybridMultiChunkDocumentNarrowsSupportingChunkToMatchedSeed(t *testing.T) {
	multiChunkDoc := "# System Operations Manual\n\n" +
		"CHUNK_ONE_MARKER_1111 " + strings.Repeat("alpha baseline segment zero ", 38) + "\n" +
		"CHUNK_TWO_MARKER_2222 " + strings.Repeat("bravo baseline segment one ", 38) + "\n" +
		"NEEDLE_CHUNK_THREE_8821 tail operational procedure.\n"
	svc, _, auth, manifest, _ := setupHybridAuthorizedTestService(
		t,
		map[string]string{"manual.md": multiChunkDoc},
		map[string]bool{"sources/manual.md": true},
		false,
	)
	if manifest.ChunkCount < 3 {
		t.Fatalf("ChunkCount=%d, want >= 3", manifest.ChunkCount)
	}

	evRes, err := svc.RetrieveEvidence(context.Background(), protocol.QueryRequest{
		Question:      "NEEDLE_CHUNK_THREE_8821",
		Authorization: auth,
	})
	if err != nil {
		t.Fatalf("RetrieveEvidence failed: %v", err)
	}
	if len(evRes.Evidence.Items) != 1 || evRes.Evidence.Items[0].Content != "System Operations Manual" {
		t.Fatalf("unexpected primary items: %+v", evRes.Evidence.Items)
	}
	if len(evRes.Evidence.SupportingEvidence) != 1 {
		t.Fatalf("expected seed narrowing to 1 supporting chunk, got %d (%+v)",
			len(evRes.Evidence.SupportingEvidence), evRes.Evidence.SupportingEvidence)
	}
	got := evRes.Evidence.SupportingEvidence[0].Content
	if !strings.Contains(got, "NEEDLE_CHUNK_THREE_8821") ||
		strings.Contains(got, "CHUNK_ONE_MARKER_1111") ||
		strings.Contains(got, "CHUNK_TWO_MARKER_2222") {
		t.Fatalf("supporting chunk did not narrow exclusively to matched chunk 3: %q", got)
	}
}
