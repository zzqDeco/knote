package hybrid

import (
	"context"
	"math"
	"testing"

	"github.com/zzqDeco/knote/internal/controlstore"
	"github.com/zzqDeco/knote/internal/knowledge/primitive"
	"github.com/zzqDeco/knote/internal/protocol"
)

func TestCatalogEngineIncrementalDeltaScopedBM25AndExpand(t *testing.T) {
	ctx := context.Background()
	cs := controlstore.NewMemoryStore()
	scope := controlstore.Scope{TenantID: "tenant-inc", KnowledgeBaseID: "KnoteKB", OrganizationID: "acme"}
	if _, err := cs.EnsureKnowledgeBase(ctx, scope); err != nil {
		t.Fatal(err)
	}

	engine, err := NewCatalogEngine(CatalogOptions{
		Store:           cs,
		TenantID:        scope.TenantID,
		KnowledgeBaseID: scope.KnowledgeBaseID,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Upload initial payment-rfc.md referencing [[ledger]] before ledger exists.
	rfcBody := "# Payment RFC\n\nSettlement pipeline coordinates [[ledger]] entries.\n"
	resRFC, err := cs.UpsertDocument(ctx, controlstore.UpsertDocumentRequest{
		Scope:         scope,
		Path:          "eng/payment-rfc.md",
		RawMarkdown:   rfcBody,
		ContentDigest: protocol.NewContentDigest(rfcBody),
		UpdatedBy:     "alice",
	})
	if err != nil {
		t.Fatal(err)
	}

	makeAuth := func(wm controlstore.Watermark) protocol.AuthorizationContext {
		return protocol.AuthorizationContext{
			Version:              protocol.SecurityContractVersion,
			TenantID:             scope.TenantID,
			KnowledgeBaseID:      scope.KnowledgeBaseID,
			PrincipalID:          "alice",
			SessionID:            "sess-1",
			RequestID:            "req-1",
			AuthorizationModelID: "01GAHCE4YVKPQEKZQHT2R89MQV",
			IdentityWatermark:    "id-1",
			ACLWatermark:         wm.ACLWatermark(),
			Consistency:          protocol.ConsistencyHigherConsistency,
		}
	}

	// Initial Discover loads rev_2.
	disc1, err := engine.Discover(ctx, primitive.DiscoverRequest{
		Authorization: makeAuth(resRFC.Watermark),
		ResourceTypes: []protocol.ResourceType{protocol.ResourceEntity},
		Limit:         primitive.MaxPrimitiveItems,
	})
	if err != nil {
		t.Fatalf("Discover rev1: %v", err)
	}
	if engine.CurrentRevision() != resRFC.Watermark.CatalogRevision {
		t.Fatalf("CurrentRevision = %d, want %d", engine.CurrentRevision(), resRFC.Watermark.CatalogRevision)
	}
	if len(disc1.Resources) != 2 { // 1 doc entity + 1 statement entity
		t.Fatalf("expected 2 entities, got %d", len(disc1.Resources))
	}

	// Measure baseline BM25 score on payment-rfc alone.
	retBefore, err := engine.Retrieve(ctx, primitive.RetrieveRequest{
		Authorization:    makeAuth(resRFC.Watermark),
		Query:            "settlement pipeline",
		AllowedResources: disc1.Resources,
		Limit:            10,
	})
	if err != nil || len(retBefore.Candidates) == 0 {
		t.Fatalf("Retrieve before: (%+v, %v)", retBefore, err)
	}
	scoreBefore := retBefore.Candidates[0].Score

	// Incrementally add eng/ledger.md and hr/secret.md (containing "settlement"!) ->
	// CatalogEngine must update via LoadCatalogDelta and preserve exact scoped BM25 score
	// when hr/secret.md is NOT in AllowedResources (zero IDF leakage!).
	ledgerBody := "# Ledger\n\nDouble-entry debit credit ledger.\n"
	if _, err := cs.UpsertDocument(ctx, controlstore.UpsertDocumentRequest{
		Scope:       scope,
		Path:        "eng/ledger.md",
		RawMarkdown: ledgerBody,
		UpdatedBy:   "alice",
	}); err != nil {
		t.Fatal(err)
	}
	secretBody := "# HR Secret\n\nConfidential settlement bonus plan.\n"
	resSecret, err := cs.UpsertDocument(ctx, controlstore.UpsertDocumentRequest{
		Scope:       scope,
		Path:        "hr/secret.md",
		RawMarkdown: secretBody,
		UpdatedBy:   "carol",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Discover all entities at the new revision.
	disc2, err := engine.Discover(ctx, primitive.DiscoverRequest{
		Authorization: makeAuth(resSecret.Watermark),
		ResourceTypes: []protocol.ResourceType{protocol.ResourceEntity},
		Limit:         primitive.MaxPrimitiveItems,
	})
	if err != nil {
		t.Fatalf("Discover rev2: %v", err)
	}
	if engine.CurrentRevision() != resSecret.Watermark.CatalogRevision {
		t.Fatalf("CurrentRevision = %d, want %d", engine.CurrentRevision(), resSecret.Watermark.CatalogRevision)
	}
	if len(disc2.Resources) != 6 { // 3 docs * 2 entities
		t.Fatalf("expected 6 entities after delta, got %d", len(disc2.Resources))
	}

	// Filter AllowedResources to ONLY the 2 payment-rfc entities (restamped at new revision)
	// and verify BM25 score is bit-identical despite hr/secret.md containing "settlement"!
	rfcOnly := make([]protocol.ResourceHandle, 0, 2)
	rfcIDSet := map[protocol.ResourceID]struct{}{}
	for _, h := range disc1.Resources {
		rfcIDSet[h.ResourceID] = struct{}{}
	}
	for _, h := range disc2.Resources {
		if _, ok := rfcIDSet[h.ResourceID]; ok {
			rfcOnly = append(rfcOnly, h)
		}
	}
	retAfter, err := engine.Retrieve(ctx, primitive.RetrieveRequest{
		Authorization:    makeAuth(resSecret.Watermark),
		Query:            "settlement pipeline",
		AllowedResources: rfcOnly,
		Limit:            10,
	})
	if err != nil || len(retAfter.Candidates) == 0 {
		t.Fatalf("Retrieve after: (%+v, %v)", retAfter, err)
	}
	if math.Abs(retAfter.Candidates[0].Score-scoreBefore) > 1e-12 {
		t.Fatalf("BM25 IDF leaked across unauthorized doc: before=%v after=%v", scoreBefore, retAfter.Candidates[0].Score)
	}

	// Expand from payment-rfc statement entity must traverse the newly auto-resolved related_to claim!
	op, err := protocol.CompileGraphQuery(protocol.GraphQuery{
		Version:           protocol.GraphQueryContractVersion,
		Operation:         protocol.GraphOperationTraverseClaims,
		ProjectionVersion: resSecret.Watermark.ProjectionVersion(),
		IdentityVersion:   protocol.GraphBindingContractVersion,
		StartResourceIDs:  []protocol.ResourceID{retAfter.Candidates[0].Resource.ResourceID},
		PredicateSources:  []protocol.ClaimPredicateSourceKey{protocol.ClaimPredicateRelatedTo},
		ResourceKinds:     []protocol.GraphResourceKind{protocol.GraphResourceClaim, protocol.GraphResourceEntity},
		Direction:         protocol.TraversalOutbound,
		Limits: protocol.TraversalLimits{
			MaxDepth: 2, MaxFrontierWidth: 16, MaxCandidatesPerHop: 16,
			MaxTotalResources: 64, MaxBatchChecks: 32, MaxWallClockMillis: 5_000,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	exp, err := engine.Expand(ctx, primitive.ExpandRequest{
		Authorization: makeAuth(resSecret.Watermark),
		Operation:     op,
		Phase:         primitive.ExpandPhaseEntityToClaim,
		Frontier:      retAfter.Candidates[:1],
		Limit:         primitive.MaxPrimitiveItems,
	})
	if err != nil {
		t.Fatalf("Expand EntityToClaim: %v", err)
	}
	if len(exp.Candidates) != 1 || exp.Candidates[0].Resource.Type != protocol.ResourceClaim {
		t.Fatalf("expected 1 auto-resolved cross-doc claim, got %+v", exp.Candidates)
	}

	// Delete eng/ledger.md -> incremental removal drops ledger entities AND broken cross-doc claim!
	resDel, err := cs.DeleteDocument(ctx, scope, "eng/ledger.md", "", "alice")
	if err != nil {
		t.Fatal(err)
	}
	disc3, err := engine.Discover(ctx, primitive.DiscoverRequest{
		Authorization: makeAuth(resDel.Watermark),
		ResourceTypes: []protocol.ResourceType{protocol.ResourceEntity},
		Limit:         primitive.MaxPrimitiveItems,
	})
	if err != nil {
		t.Fatalf("Discover after delete: %v", err)
	}
	if len(disc3.Resources) != 4 { // 2 remaining docs * 2 entities
		t.Fatalf("expected 4 entities after delete, got %d", len(disc3.Resources))
	}
}
