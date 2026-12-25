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
	"sync"
	"testing"
	"unicode"

	"github.com/zzqDeco/knote/internal/authz"
	"github.com/zzqDeco/knote/internal/catalog"
	"github.com/zzqDeco/knote/internal/knowledge/authorized"
	"github.com/zzqDeco/knote/internal/knowledge/hybrid"
	"github.com/zzqDeco/knote/internal/knowledge/primitive"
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
		Workspace: workspace, Repo: store, Mode: versioned.ModeNative,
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
	engine, err := hybrid.New(hybrid.Options{
		Reader: store,
	})
	if err != nil {
		t.Fatal(err)
	}
	svc, err := authorized.New(authorized.Options{
		Backend:          engine,
		Authorizer:       authorizer,
		Loader:           loader,
		RetrieverVersion: "hybrid-v1",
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

	// Evidence-First path: Chinese + English hybrid query must traverse part_of cleanly.
	evidenceRes, err := svc.RetrieveEvidence(ctx, protocol.QueryRequest{
		Question:      "零信任隔离 OpenFGA pre-ranking",
		Authorization: auth,
	})
	if err != nil {
		t.Fatalf("RetrieveEvidence failed: %v", err)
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
		discovered, err := engine.Discover(ctx, primitive.DiscoverRequest{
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
		retrieved, err := engine.Retrieve(ctx, primitive.RetrieveRequest{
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
	discovered, err := engine.Discover(ctx, primitive.DiscoverRequest{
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

	res, err := engine.Retrieve(ctx, primitive.RetrieveRequest{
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
	if _, err := engine.Retrieve(ctx, primitive.RetrieveRequest{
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
		page, err := engine.Discover(ctx, primitive.DiscoverRequest{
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
		Workspace: workspace, Repo: store, Mode: versioned.ModeNative,
	})
	if _, err := svc.Build(ctx); err != nil {
		t.Fatal(err)
	}
	refreshedBundle, err := store.ReadCurrentArtifactBundle(ctx)
	if err != nil {
		t.Fatal(err)
	}
	auth.ACLWatermark = refreshedBundle.Manifest.AuthorizationVersion
	page1, err := engine.Discover(ctx, primitive.DiscoverRequest{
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
	discovered, err := engine.Discover(ctx, primitive.DiscoverRequest{
		Authorization: auth, ResourceTypes: []protocol.ResourceType{protocol.ResourceChunk}, Limit: 100,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Stale handle in Retrieve -> ErrInvalidGraphBinding.
	stale := discovered.Resources[0]
	stale.ContentDigest = protocol.NewContentDigest("tampered")
	if _, err := engine.Retrieve(ctx, primitive.RetrieveRequest{
		Authorization: auth, Query: "hello", AllowedResources: []protocol.ResourceHandle{stale}, Limit: 5,
	}); !errors.Is(err, primitive.ErrInvalidGraphBinding) {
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
		Workspace: workspace, Repo: store, Mode: versioned.ModeNative,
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
	structural, err := authz.ProjectCatalogStructuralTuples(projection, "org-local")
	if err != nil {
		t.Fatal(err)
	}
	tuples := make([]authz.Tuple, 0, len(structural.Tuples)+len(docAccess)+1)
	tuples = append(tuples, authz.Tuple{User: "user:alice", Relation: authz.RelationMember, Object: structural.OrganizationObject})
	tuples = append(tuples, structural.Tuples...)
	for _, meta := range projection.Resources {
		if meta.Type == protocol.ResourceDocument && docAccess[meta.SourceKey] {
			tuples = append(tuples, authz.Tuple{User: "user:alice", Relation: authz.RelationViewer, Object: meta.AuthorizationObject})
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

func setupHybridAuthorizedTestService(
	t *testing.T,
	files map[string]string,
	docAccess map[string]bool,
	withCache bool,
) (*authorized.Service, *authz.LocalAuthorizer, protocol.AuthorizationContext, protocol.ArtifactManifest) {
	t.Helper()
	ctx := context.Background()
	workspace := t.TempDir()
	for name, content := range files {
		mustWriteSource(t, workspace, name, content)
	}
	store := local.New(workspace)
	versionedSvc := versioned.New(versioned.Options{
		Workspace: workspace, Repo: store, Mode: versioned.ModeNative,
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
	engine, err := hybrid.New(hybrid.Options{Reader: store})
	if err != nil {
		t.Fatal(err)
	}
	svc, err := authorized.New(authorized.Options{
		Backend:          engine,
		Authorizer:       authorizer,
		Loader:           loader,
		Cache:            cache,
		RetrieverVersion: "hybrid-v1",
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
	return svc, authorizer, auth, buildRes.Manifest
}

func TestHybridBodyOnlyQueryReturnsSupportingChunkAndCitationReauthorization(t *testing.T) {
	svc, authorizer, auth, _ := setupHybridAuthorizedTestService(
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

	auth.RequestID = "req_hybrid_supporting_warm_2"
	warmRes, err := svc.RetrieveEvidence(ctx, protocol.QueryRequest{
		Question:      "SCALE_NEEDLE_TARGET_9421",
		Authorization: auth,
	})
	if err != nil {
		t.Fatalf("warm cached RetrieveEvidence failed: %v", err)
	}
	if len(warmRes.Evidence.SupportingEvidence) != 1 || !strings.Contains(warmRes.Evidence.SupportingEvidence[0].Content, "SCALE_NEEDLE_TARGET_9421") {
		t.Fatalf("cached RetrieveEvidence lost supporting chunk text: %+v", warmRes.Evidence.SupportingEvidence)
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
	svc, _, auth, manifest := setupHybridAuthorizedTestService(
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

func TestHybridEnginePointerCacheHitsAndInvalidation(t *testing.T) {
	ctx := context.Background()
	workspace := buildWorkspaceFromSources(t, ctx, map[string]string{
		"sources/alpha.md": "# Alpha\n\npointer cache alpha signal\n",
	})
	store := local.New(workspace)
	v1Pointer, err := store.ReadCurrentArtifactPointer(ctx)
	if err != nil {
		t.Fatal(err)
	}
	v1Bundle, err := store.ReadCurrentArtifactBundle(ctx)
	if err != nil {
		t.Fatal(err)
	}
	scope, err := versioned.ResolveMaterializationAuthorizationScope(workspace, repository.Config{})
	if err != nil {
		t.Fatal(err)
	}

	mustWriteSource(t, workspace, "alpha.md", "# Alpha V2\n\npointer cache beta updated signal\n")
	svc := versioned.New(versioned.Options{
		Workspace: workspace, Repo: store, Mode: versioned.ModeNative,
	})
	if _, err := svc.Build(ctx); err != nil {
		t.Fatal(err)
	}
	v2Pointer, err := store.ReadCurrentArtifactPointer(ctx)
	if err != nil {
		t.Fatal(err)
	}
	v2Bundle, err := store.ReadCurrentArtifactBundle(ctx)
	if err != nil {
		t.Fatal(err)
	}

	spy := &hybridPointerSpyReader{
		pointer:  v1Pointer,
		snapshot: v1Bundle,
	}
	engine, err := hybrid.New(hybrid.Options{Reader: spy})
	if err != nil {
		t.Fatal(err)
	}

	auth := protocol.AuthorizationContext{
		Version: protocol.SecurityContractVersion, TenantID: scope.TenantID, KnowledgeBaseID: scope.KnowledgeBaseID,
		PrincipalID: "alice", SessionID: "sess_ptr", RequestID: "req_ptr_1",
		AuthorizationModelID: "01ARZ3NDEKTSV4RRFFQ69G5FAV", IdentityWatermark: "id_v1",
		ACLWatermark: v1Bundle.Manifest.AuthorizationVersion, Consistency: protocol.ConsistencyHigherConsistency,
	}

	// Cold Discover: reads pointer twice (before + verify) and bundle once, zero metadata reads.
	discovered1, err := engine.Discover(ctx, primitive.DiscoverRequest{
		Authorization: auth, ResourceTypes: []protocol.ResourceType{protocol.ResourceChunk}, Limit: 100,
	})
	if err != nil {
		t.Fatal(err)
	}
	if spy.pointerReads != 2 || spy.metadataReads != 0 || spy.bundleReads != 1 {
		t.Fatalf("after cold Discover: pointer=%d metadata=%d bundle=%d", spy.pointerReads, spy.metadataReads, spy.bundleReads)
	}

	// Warm Discover + Retrieve: reads pointer only, zero metadata/bundle reads.
	if _, err := engine.Discover(ctx, primitive.DiscoverRequest{
		Authorization: auth, ResourceTypes: []protocol.ResourceType{protocol.ResourceChunk}, Limit: 100,
	}); err != nil {
		t.Fatal(err)
	}
	retrieved1, err := engine.Retrieve(ctx, primitive.RetrieveRequest{
		Authorization: auth, Query: "alpha signal", AllowedResources: discovered1.Resources, Limit: 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(retrieved1.Candidates) != 1 {
		t.Fatalf("v1 candidates = %+v, want 1", retrieved1.Candidates)
	}
	if spy.pointerReads != 4 || spy.metadataReads != 0 || spy.bundleReads != 1 {
		t.Fatalf("after warm Discover+Retrieve: pointer=%d metadata=%d bundle=%d", spy.pointerReads, spy.metadataReads, spy.bundleReads)
	}

	// Pointer swap invalidates cache cleanly and serves v2.
	spy.setState(v2Pointer, v2Bundle)
	auth.ACLWatermark = v2Bundle.Manifest.AuthorizationVersion
	discovered2, err := engine.Discover(ctx, primitive.DiscoverRequest{
		Authorization: auth, ResourceTypes: []protocol.ResourceType{protocol.ResourceChunk}, Limit: 100,
	})
	if err != nil {
		t.Fatal(err)
	}
	if discovered2.Resources[0].Versions.Projection != v2Pointer.ProjectionVersion {
		t.Fatalf("post-swap projection = %q, want %q", discovered2.Resources[0].Versions.Projection, v2Pointer.ProjectionVersion)
	}
	if spy.pointerReads != 6 || spy.metadataReads != 0 || spy.bundleReads != 2 {
		t.Fatalf("after post-swap Discover: pointer=%d metadata=%d bundle=%d", spy.pointerReads, spy.metadataReads, spy.bundleReads)
	}
	retrieved2, err := engine.Retrieve(ctx, primitive.RetrieveRequest{
		Authorization: auth, Query: "beta updated", AllowedResources: discovered2.Resources, Limit: 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(retrieved2.Candidates) != 1 {
		t.Fatalf("v2 candidates = %+v, want 1", retrieved2.Candidates)
	}
	if spy.pointerReads != 7 || spy.metadataReads != 0 || spy.bundleReads != 2 {
		t.Fatalf("after warm v2 Retrieve: pointer=%d metadata=%d bundle=%d", spy.pointerReads, spy.metadataReads, spy.bundleReads)
	}
}

func TestHybridEnginePointerFailClosedOnDriftAndMismatch(t *testing.T) {
	ctx := context.Background()
	workspace := buildWorkspaceFromSources(t, ctx, map[string]string{
		"sources/a.md": "# A\n\nfirst\n",
	})
	store := local.New(workspace)
	v1Pointer, err := store.ReadCurrentArtifactPointer(ctx)
	if err != nil {
		t.Fatal(err)
	}
	v1Bundle, err := store.ReadCurrentArtifactBundle(ctx)
	if err != nil {
		t.Fatal(err)
	}
	scope, err := versioned.ResolveMaterializationAuthorizationScope(workspace, repository.Config{})
	if err != nil {
		t.Fatal(err)
	}

	mustWriteSource(t, workspace, "a.md", "# A\n\nsecond\n")
	svc := versioned.New(versioned.Options{
		Workspace: workspace, Repo: store, Mode: versioned.ModeNative,
	})
	if _, err := svc.Build(ctx); err != nil {
		t.Fatal(err)
	}
	v2Pointer, err := store.ReadCurrentArtifactPointer(ctx)
	if err != nil {
		t.Fatal(err)
	}

	auth := protocol.AuthorizationContext{
		Version: protocol.SecurityContractVersion, TenantID: scope.TenantID, KnowledgeBaseID: scope.KnowledgeBaseID,
		PrincipalID: "alice", SessionID: "sess_drift", RequestID: "req_drift",
		AuthorizationModelID: "01ARZ3NDEKTSV4RRFFQ69G5FAV", IdentityWatermark: "id_v1",
		ACLWatermark: v1Bundle.Manifest.AuthorizationVersion, Consistency: protocol.ConsistencyHigherConsistency,
	}
	discoverReq := primitive.DiscoverRequest{
		Authorization: auth, ResourceTypes: []protocol.ResourceType{protocol.ResourceChunk}, Limit: 100,
	}

	// Invalid pointer -> ErrInvalidGraphBinding.
	invalidEngine, err := hybrid.New(hybrid.Options{
		Reader: &hybridPointerSpyReader{pointer: protocol.ArtifactCurrentPointer{}, snapshot: v1Bundle},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := invalidEngine.Discover(ctx, discoverReq); !errors.Is(err, primitive.ErrInvalidGraphBinding) {
		t.Fatalf("invalid pointer Discover err = %v, want ErrInvalidGraphBinding", err)
	}

	// Pointer vs bundle projection mismatch -> ErrInvalidGraphBinding.
	mismatchEngine, err := hybrid.New(hybrid.Options{
		Reader: &hybridPointerSpyReader{pointer: v2Pointer, snapshot: v1Bundle},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mismatchEngine.Discover(ctx, discoverReq); !errors.Is(err, primitive.ErrInvalidGraphBinding) {
		t.Fatalf("mismatch Discover err = %v, want ErrInvalidGraphBinding", err)
	}

	// Pointer drift during bundle read -> ErrInvalidGraphBinding.
	driftEngine, err := hybrid.New(hybrid.Options{
		Reader: &hybridPointerSpyReader{
			pointer:  v1Pointer,
			snapshot: v1Bundle,
			onBundle: func(r *hybridPointerSpyReader) {
				r.pointer = v2Pointer
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := driftEngine.Discover(ctx, discoverReq); !errors.Is(err, primitive.ErrInvalidGraphBinding) {
		t.Fatalf("drifted pointer Discover err = %v, want ErrInvalidGraphBinding", err)
	}
}

func TestHybridInvertedIndexBM25EquivalenceAndIDFIsolation(t *testing.T) {
	ctx := context.Background()
	allowedSources := map[string]string{
		"sources/doc-a.md": "# Zero Trust\n\nzero trust policy gateway architecture zero trust\n",
		"sources/doc-b.md": "# Retrieval Engine\n\ninverted index bm25 retrieval 零信任隔离策略\n",
		"sources/doc-c.md": "# Storage Layer\n\nimmutable bundle cache storage gateway\n",
	}
	pollutedSources := make(map[string]string, len(allowedSources)+20)
	for path, body := range allowedSources {
		pollutedSources[path] = body
	}
	for i := 0; i < 20; i++ {
		pollutedSources[fmt.Sprintf("sources/denied-%02d.md", i)] = "# Secret\n\ngateway gateway inverted 零信任隔离策略 confidential\n"
	}

	cleanWS := buildWorkspaceFromSources(t, ctx, allowedSources)
	pollutedWS := buildWorkspaceFromSources(t, ctx, pollutedSources)

	setupEngine := func(workspace string) (*hybrid.Engine, protocol.AuthorizationContext, map[string]protocol.ResourceHandle, map[protocol.ResourceID]string) {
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
			PrincipalID: "alice", SessionID: "sess_bm25", RequestID: "req_bm25",
			AuthorizationModelID: "01ARZ3NDEKTSV4RRFFQ69G5FAV", IdentityWatermark: "id_v1",
			ACLWatermark: bundle.Manifest.AuthorizationVersion, Consistency: protocol.ConsistencyHigherConsistency,
		}
		discovered, err := engine.Discover(ctx, primitive.DiscoverRequest{
			Authorization: auth, ResourceTypes: []protocol.ResourceType{protocol.ResourceChunk}, Limit: 100,
		})
		if err != nil {
			t.Fatal(err)
		}
		byID := make(map[protocol.ResourceID]protocol.ResourceHandle, len(discovered.Resources))
		for _, h := range discovered.Resources {
			byID[h.ResourceID] = h
		}
		allowedBySource := make(map[string]protocol.ResourceHandle, len(allowedSources))
		for src := range allowedSources {
			id, err := protocol.NewStableResourceID(scope.TenantID, scope.KnowledgeBaseID, protocol.ResourceChunk, src+"#chunk:0")
			if err != nil {
				t.Fatal(err)
			}
			handle, ok := byID[id]
			if !ok {
				t.Fatalf("missing chunk handle for %s", src)
			}
			allowedBySource[src] = handle
		}
		texts := make(map[protocol.ResourceID]string)
		for _, line := range strings.Split(strings.TrimSpace(string(bundle.Files["chunks.jsonl"])), "\n") {
			if line == "" {
				continue
			}
			var chunk protocol.Chunk
			if err := json.Unmarshal([]byte(line), &chunk); err != nil {
				t.Fatal(err)
			}
			texts[protocol.ResourceID(chunk.ChunkID)] = chunk.Text
		}
		return engine, auth, allowedBySource, texts
	}

	cleanEngine, cleanAuth, cleanHandles, cleanTexts := setupEngine(cleanWS)
	pollutedEngine, pollutedAuth, pollutedHandles, _ := setupEngine(pollutedWS)

	orderedHandles := func(m map[string]protocol.ResourceHandle, keys ...string) []protocol.ResourceHandle {
		handles := make([]protocol.ResourceHandle, 0, len(keys))
		for _, k := range keys {
			handles = append(handles, m[k])
		}
		for i := 0; i < len(handles); i++ {
			for j := i + 1; j < len(handles); j++ {
				if handles[j].ResourceID < handles[i].ResourceID {
					handles[i], handles[j] = handles[j], handles[i]
				}
			}
		}
		return handles
	}

	subsets := [][]string{
		{"sources/doc-a.md"},
		{"sources/doc-a.md", "sources/doc-c.md"},
		{"sources/doc-a.md", "sources/doc-b.md", "sources/doc-c.md"},
	}
	queries := []string{
		"gateway",
		"zero trust gateway",
		"零信任隔离策略 inverted",
		"nonexistent_term_xyz",
	}

	for _, subset := range subsets {
		cleanAllowed := orderedHandles(cleanHandles, subset...)
		pollutedAllowed := orderedHandles(pollutedHandles, subset...)
		for _, query := range queries {
			cleanRes, err := cleanEngine.Retrieve(ctx, primitive.RetrieveRequest{
				Authorization: cleanAuth, Query: query, AllowedResources: cleanAllowed, Limit: 20,
			})
			if err != nil {
				t.Fatalf("clean Retrieve(%q): %v", query, err)
			}
			pollutedRes, err := pollutedEngine.Retrieve(ctx, primitive.RetrieveRequest{
				Authorization: pollutedAuth, Query: query, AllowedResources: pollutedAllowed, Limit: 20,
			})
			if err != nil {
				t.Fatalf("polluted Retrieve(%q): %v", query, err)
			}

			refScores := referenceLinearScopedBM25(query, cleanAllowed, cleanTexts)
			if len(cleanRes.Candidates) != len(refScores) {
				t.Fatalf("subset=%v query=%q candidates=%d want=%d", subset, query, len(cleanRes.Candidates), len(refScores))
			}
			if len(pollutedRes.Candidates) != len(cleanRes.Candidates) {
				t.Fatalf("subset=%v query=%q polluted candidates=%d clean=%d", subset, query, len(pollutedRes.Candidates), len(cleanRes.Candidates))
			}
			for i, cand := range cleanRes.Candidates {
				wantScore := refScores[cand.Resource.ResourceID]
				if math.Float64bits(cand.Score) != math.Float64bits(wantScore) {
					t.Fatalf("subset=%v query=%q id=%s score=%v (%x) != ref=%v (%x)",
						subset, query, cand.Resource.ResourceID,
						cand.Score, math.Float64bits(cand.Score), wantScore, math.Float64bits(wantScore))
				}
				pCand := pollutedRes.Candidates[i]
				if pCand.Resource.ResourceID != cand.Resource.ResourceID ||
					math.Float64bits(pCand.Score) != math.Float64bits(cand.Score) {
					t.Fatalf("unauthorized IDF leakage for subset=%v query=%q: clean=%+v polluted=%+v",
						subset, query, cand, pCand)
				}
			}
		}
	}
}

func referenceLinearScopedBM25(
	query string,
	allowed []protocol.ResourceHandle,
	texts map[protocol.ResourceID]string,
) map[protocol.ResourceID]float64 {
	tokenize := func(text string) []string {
		if strings.TrimSpace(text) == "" {
			return nil
		}
		var tokens []string
		var latin []rune
		var prevHan rune
		hasHan := false
		flushLatin := func() {
			if len(latin) > 0 {
				tokens = append(tokens, string(latin))
				latin = latin[:0]
			}
		}
		resetHan := func() {
			prevHan = 0
			hasHan = false
		}
		for _, r := range text {
			switch {
			case unicode.Is(unicode.Han, r):
				flushLatin()
				tokens = append(tokens, string(r))
				if hasHan {
					tokens = append(tokens, string([]rune{prevHan, r}))
				}
				prevHan = r
				hasHan = true
			case unicode.IsLetter(r) || unicode.IsDigit(r):
				resetHan()
				latin = append(latin, unicode.ToLower(r))
			default:
				flushLatin()
				resetHan()
			}
		}
		flushLatin()
		return tokens
	}

	rawQ := tokenize(query)
	seenQ := make(map[string]struct{}, len(rawQ))
	qTerms := make([]string, 0, len(rawQ))
	for _, tok := range rawQ {
		if _, ok := seenQ[tok]; !ok {
			seenQ[tok] = struct{}{}
			qTerms = append(qTerms, tok)
		}
	}
	if len(qTerms) == 0 || len(allowed) == 0 {
		return nil
	}

	type docInfo struct {
		tf     map[string]int
		length int
	}
	docs := make(map[protocol.ResourceID]docInfo, len(allowed))
	totalLen := 0
	for _, h := range allowed {
		toks := tokenize(texts[h.ResourceID])
		tf := make(map[string]int, len(toks))
		for _, tok := range toks {
			tf[tok]++
		}
		docs[h.ResourceID] = docInfo{tf: tf, length: len(toks)}
		totalLen += len(toks)
	}
	if totalLen == 0 {
		return nil
	}
	docCount := len(allowed)
	avgdl := float64(totalLen) / float64(docCount)

	df := make(map[string]int, len(qTerms))
	for _, h := range allowed {
		d := docs[h.ResourceID]
		if d.length == 0 {
			continue
		}
		for _, term := range qTerms {
			if d.tf[term] > 0 {
				df[term]++
			}
		}
	}
	idf := make(map[string]float64, len(qTerms))
	for _, term := range qTerms {
		if freq := df[term]; freq > 0 {
			idf[term] = math.Log(1.0 + (float64(docCount)-float64(freq)+0.5)/(float64(freq)+0.5))
		}
	}
	if len(idf) == 0 {
		return nil
	}

	const k1, b = 1.2, 0.75
	scores := make(map[protocol.ResourceID]float64, len(allowed))
	for _, h := range allowed {
		d := docs[h.ResourceID]
		if d.length == 0 {
			continue
		}
		lengthNorm := k1 * (1.0 - b + b*(float64(d.length)/avgdl))
		var raw float64
		for _, term := range qTerms {
			tf := d.tf[term]
			termIDF := idf[term]
			if tf == 0 || termIDF == 0 {
				continue
			}
			tfFloat := float64(tf)
			raw += termIDF * (tfFloat * (k1 + 1.0)) / (tfFloat + lengthNorm)
		}
		if raw > 0 {
			scores[h.ResourceID] = raw / (raw + 1.0)
		}
	}
	return scores
}

type hybridPointerSpyReader struct {
	mu            sync.Mutex
	pointer       protocol.ArtifactCurrentPointer
	snapshot      repository.SelectedArtifactBundle
	pointerReads  int
	metadataReads int
	bundleReads   int
	onBundle      func(*hybridPointerSpyReader)
}

func (r *hybridPointerSpyReader) setState(pointer protocol.ArtifactCurrentPointer, snapshot repository.SelectedArtifactBundle) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pointer = pointer
	r.snapshot = snapshot
}

func (r *hybridPointerSpyReader) ReadCurrentArtifactPointer(context.Context) (protocol.ArtifactCurrentPointer, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pointerReads++
	return r.pointer, nil
}

func (r *hybridPointerSpyReader) ReadCurrentArtifactMetadata(context.Context) (repository.SelectedArtifactMetadata, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.metadataReads++
	return repository.SelectedArtifactMetadata{
		Manifest:       r.snapshot.Manifest,
		ProjectionJSON: append([]byte(nil), r.snapshot.Files["projection.json"]...),
	}.Clone(), nil
}

func (r *hybridPointerSpyReader) ReadCurrentArtifactBundle(context.Context) (repository.SelectedArtifactBundle, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.bundleReads++
	if r.onBundle != nil {
		r.onBundle(r)
	}
	return r.snapshot.Clone(), nil
}

func TestHybridCrossDocGraphMetadataAndQueryScoping(t *testing.T) {
	ctx := context.Background()
	longTailToken := "DEEP_RUNE_TOKEN_PAST_180_X9Z2"
	secretCanary := "SECRET_GAMMA_CANARY_DO_NOT_LEAK"

	workspace := buildWorkspaceFromSources(t, ctx, map[string]string{
		"sources/eng/alpha.md": strings.Join([]string{
			"---",
			"title: Alpha Architecture",
			"depends_on:",
			"  - ./beta.md",
			"related_to:",
			"  - ../secret/gamma.md",
			"---",
			"# Alpha Overview",
			"",
			"## Execution Path",
			"",
			strings.Repeat("alpha pipeline coordination details ", 7) + longTailToken + " referencing [Beta](./beta.md) and [[gamma]].",
		}, "\n") + "\n",
		"sources/eng/beta.md": strings.Join([]string{
			"---",
			"title: Beta Storage Spec",
			"---",
			"# Beta Spec",
			"",
			"Beta storage guarantees immutable bundle commits.",
		}, "\n") + "\n",
		"sources/secret/gamma.md": "# Gamma Secret\n\n" + secretCanary + " restricted playbook.\n",
		"sources/eng2/other.md":   "# Eng2 Notes\n\nalpha pipeline coordination details in sibling folder.\n",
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
	authorizer, authModelID := newLocalAuthorizerFromBuild(t, ctx, store, map[string]bool{
		"sources/eng/alpha.md":    true,
		"sources/eng/beta.md":     true,
		"sources/eng2/other.md":   true,
		"sources/secret/gamma.md": false,
	})
	loader, err := authorized.NewBundleEvidenceLoader(store)
	if err != nil {
		t.Fatal(err)
	}
	cache, err := authorized.NewQueryCache(64)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := hybrid.New(hybrid.Options{Reader: store})
	if err != nil {
		t.Fatal(err)
	}
	svc, err := authorized.New(authorized.Options{
		Backend:          engine,
		Authorizer:       authorizer,
		Loader:           loader,
		Cache:            cache,
		RetrieverVersion: "hybrid-v1",
		RetrieveLimit:    20,
		EvidenceLimit:    8,
		Traversal: authorized.TraversalConfig{
			Enabled: true,
			PredicateSources: []protocol.ClaimPredicateSourceKey{
				protocol.ClaimPredicateDependsOn,
				protocol.ClaimPredicateDerivedFrom,
				protocol.ClaimPredicatePartOf,
				protocol.ClaimPredicateRelatedTo,
				protocol.ClaimPredicateSupports,
			},
			ResourceKinds: []protocol.GraphResourceKind{protocol.GraphResourceClaim, protocol.GraphResourceEntity},
			Direction:     protocol.TraversalOutbound,
			Limits: protocol.TraversalLimits{
				MaxDepth: 2, MaxFrontierWidth: 32, MaxCandidatesPerHop: 32,
				MaxTotalResources: 256, MaxBatchChecks: 50, MaxWallClockMillis: 5_000,
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	makeAuth := func(reqID string) protocol.AuthorizationContext {
		return protocol.AuthorizationContext{
			Version:              protocol.SecurityContractVersion,
			TenantID:             scope.TenantID,
			KnowledgeBaseID:      scope.KnowledgeBaseID,
			PrincipalID:          "alice",
			SessionID:            "sess_cross_doc",
			RequestID:            reqID,
			AuthorizationModelID: authModelID,
			IdentityWatermark:    "id_v1",
			ACLWatermark:         bundle.Manifest.AuthorizationVersion,
			Consistency:          protocol.ConsistencyHigherConsistency,
		}
	}

	// 1. Keyword past rune 180 in alpha.md traverses depends_on/related_to to return
	//    BOTH Alpha and authorized Beta with full EvidenceMetadata, while pruning unauthorized Gamma.
	res, err := svc.RetrieveEvidence(ctx, protocol.QueryRequest{
		Question:      longTailToken,
		Authorization: makeAuth("req_cross_1"),
	})
	if err != nil {
		t.Fatalf("RetrieveEvidence cross-doc query failed: %v", err)
	}
	var sawAlpha, sawBeta, sawSupportChunkMeta bool
	for _, item := range res.Evidence.Items {
		if strings.Contains(item.Content, secretCanary) || item.Metadata.SourcePath == "sources/secret/gamma.md" {
			t.Fatalf("unauthorized gamma leaked into evidence items: %+v", item)
		}
		if item.Metadata.SourcePath == "sources/eng/alpha.md" {
			sawAlpha = true
			if item.Metadata.Title != "Alpha Architecture" {
				t.Fatalf("alpha metadata title = %q, want %q", item.Metadata.Title, "Alpha Architecture")
			}
		}
		if item.Metadata.SourcePath == "sources/eng/beta.md" {
			sawBeta = true
			if item.Metadata.Title != "Beta Storage Spec" {
				t.Fatalf("beta metadata title = %q, want %q", item.Metadata.Title, "Beta Storage Spec")
			}
		}
	}
	for _, sup := range res.Evidence.SupportingEvidence {
		if sup.Metadata.SourcePath == "sources/eng/alpha.md" &&
			sup.Metadata.HeadingPath == "Alpha Overview > Execution Path" &&
			sup.Metadata.LineSpan[0] >= 8 && sup.Metadata.LineSpan[1] >= sup.Metadata.LineSpan[0] {
			sawSupportChunkMeta = true
		}
	}
	if !sawAlpha || !sawBeta {
		t.Fatalf("expected cross-doc traversal to return both Alpha and Beta; sawAlpha=%v sawBeta=%v items=%+v",
			sawAlpha, sawBeta, res.Evidence.Items)
	}
	if !sawSupportChunkMeta {
		t.Fatalf("expected supporting chunk metadata with heading_path and line_span; supporting=%+v", res.Evidence.SupportingEvidence)
	}
	wantDependsOnKey, err := protocol.NewClaimPredicateKey(string(protocol.ClaimPredicateDependsOn))
	if err != nil {
		t.Fatal(err)
	}
	var sawDependsOnPath bool
	for _, p := range res.Paths {
		for _, cb := range p.ClaimBindings {
			if cb.PredicateKey == wantDependsOnKey {
				sawDependsOnPath = true
			}
		}
	}
	if !sawDependsOnPath {
		t.Fatalf("expected depends_on claim binding in traversal paths, got %+v", res.Paths)
	}

	// 2. TopK narrows result size and separates cache keys.
	resTop1, err := svc.RetrieveEvidence(ctx, protocol.QueryRequest{
		Question:      longTailToken,
		Authorization: makeAuth("req_cross_top1"),
		TopK:          1,
	})
	if err != nil {
		t.Fatalf("RetrieveEvidence top_k=1 failed: %v", err)
	}
	if len(resTop1.Evidence.Items) != 1 {
		t.Fatalf("top_k=1 returned %d items, want 1", len(resTop1.Evidence.Items))
	}

	// 3. PathPrefix "eng" matches sources/eng/* and excludes sibling sources/eng2/other.md.
	resEng, err := svc.RetrieveEvidence(ctx, protocol.QueryRequest{
		Question:      "alpha pipeline coordination details",
		Authorization: makeAuth("req_prefix_eng"),
		PathPrefix:    "eng",
	})
	if err != nil {
		t.Fatalf("RetrieveEvidence path_prefix=eng failed: %v", err)
	}
	if len(resEng.Evidence.Items) == 0 {
		t.Fatal("expected evidence under path_prefix=eng")
	}
	for _, item := range resEng.Evidence.Items {
		if !protocol.MatchesQueryPathPrefix(item.Metadata.SourcePath, "sources/eng") {
			t.Fatalf("item outside path_prefix=eng leaked: %+v", item.Metadata)
		}
	}

	// 4. PathPrefix matching only unauthorized documents fails closed identically
	//    to a non-existent prefix (anti-oracle indistinguishability).
	_, errSecret := svc.RetrieveEvidence(ctx, protocol.QueryRequest{
		Question:      "restricted playbook",
		Authorization: makeAuth("req_prefix_secret"),
		PathPrefix:    "secret",
	})
	_, errMissing := svc.RetrieveEvidence(ctx, protocol.QueryRequest{
		Question:      "restricted playbook",
		Authorization: makeAuth("req_prefix_missing"),
		PathPrefix:    "nonexistent-dir",
	})
	if errSecret == nil || errMissing == nil || errSecret.Error() != errMissing.Error() {
		t.Fatalf("anti-oracle mismatch: secret=%v missing=%v", errSecret, errMissing)
	}
}
