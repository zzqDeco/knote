package hybrid

import (
	"context"
	"fmt"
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

func TestCatalogEngineExpandTransitionScoresAndLimitBounding(t *testing.T) {
	ctx := context.Background()
	cs := controlstore.NewMemoryStore()
	scope := controlstore.Scope{TenantID: "tenant-exp", KnowledgeBaseID: "KnoteKB", OrganizationID: "acme"}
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

	upsert := func(path, body string) controlstore.MutationResult {
		t.Helper()
		res, err := cs.UpsertDocument(ctx, controlstore.UpsertDocumentRequest{
			Scope:         scope,
			Path:          path,
			RawMarkdown:   body,
			ContentDigest: protocol.NewContentDigest(body),
			UpdatedBy:     "alice",
		})
		if err != nil {
			t.Fatalf("upsert %s: %v", path, err)
		}
		return res
	}

	upsert("eng/b.md", "# Target B\n\nTarget B baseline specification.\n")
	resA := upsert("eng/a.md", "# Doc A\n\nALPHA_SEED_TOKEN links to [[b]].\n")
	resC := upsert("eng/c.md", "# Doc C\n\nGAMMA_SEED_TOKEN also references [[b]].\n")

	auth := protocol.AuthorizationContext{
		Version:              protocol.SecurityContractVersion,
		TenantID:             scope.TenantID,
		KnowledgeBaseID:      scope.KnowledgeBaseID,
		PrincipalID:          "alice",
		SessionID:            "sess-exp",
		RequestID:            "req-exp-1",
		AuthorizationModelID: "01GAHCE4YVKPQEKZQHT2R89MQV",
		IdentityWatermark:    "id-exp",
		ACLWatermark:         resC.Watermark.ACLWatermark(),
		Consistency:          protocol.ConsistencyHigherConsistency,
	}

	disc, err := engine.Discover(ctx, primitive.DiscoverRequest{
		Authorization: auth,
		ResourceTypes: []protocol.ResourceType{protocol.ResourceEntity},
		Limit:         primitive.MaxPrimitiveItems,
	})
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	handleByID := make(map[protocol.ResourceID]protocol.ResourceHandle, len(disc.Resources))
	for _, h := range disc.Resources {
		handleByID[h.ResourceID] = h
	}
	stmtA := handleByID[resA.Document.Chunks[0].StatementEntityID]
	stmtC := handleByID[resC.Document.Chunks[0].StatementEntityID]

	op, err := protocol.CompileGraphQuery(protocol.GraphQuery{
		Version:           protocol.GraphQueryContractVersion,
		Operation:         protocol.GraphOperationTraverseClaims,
		ProjectionVersion: stmtA.Versions.Projection,
		IdentityVersion:   protocol.GraphBindingContractVersion,
		StartResourceIDs:  []protocol.ResourceID{stmtA.ResourceID, stmtC.ResourceID},
		PredicateSources: []protocol.ClaimPredicateSourceKey{
			protocol.ClaimPredicatePartOf,
			protocol.ClaimPredicateRelatedTo,
		},
		ResourceKinds: []protocol.GraphResourceKind{
			protocol.GraphResourceClaim,
			protocol.GraphResourceEntity,
		},
		Direction: protocol.TraversalOutbound,
		Limits: protocol.TraversalLimits{
			MaxDepth: 2, MaxFrontierWidth: 16, MaxCandidatesPerHop: 16,
			MaxTotalResources: 64, MaxBatchChecks: 32, MaxWallClockMillis: 5_000,
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Expand EntityToClaim on stmtA with seed score 0.60:
	//    part_of claim MUST get transition weight 1.0, cross-doc related_to claim MUST get 0.85 (NOT 0.60).
	expClaims, err := engine.Expand(ctx, primitive.ExpandRequest{
		Authorization: auth,
		Operation:     op,
		Phase:         primitive.ExpandPhaseEntityToClaim,
		Frontier:      []primitive.CandidateHandle{{Resource: stmtA, Score: 0.60}},
		Limit:         primitive.MaxPrimitiveItems,
	})
	if err != nil {
		t.Fatalf("Expand EntityToClaim: %v", err)
	}
	if len(expClaims.Candidates) != 2 {
		t.Fatalf("expected 2 claim candidates (part_of + related_to), got %d: %+v", len(expClaims.Candidates), expClaims.Candidates)
	}
	partOfClaimID := resA.Document.Chunks[0].PartOfClaimID
	crossClaimID := resA.Document.CrossClaims[0].ClaimID
	scoreByClaim := make(map[protocol.ResourceID]float64, len(expClaims.Candidates))
	for _, c := range expClaims.Candidates {
		scoreByClaim[c.Resource.ResourceID] = c.Score
	}
	if math.Abs(scoreByClaim[partOfClaimID]-partOfTransitionScore) > 1e-9 {
		t.Fatalf("part_of claim transition score = %v, want %v", scoreByClaim[partOfClaimID], partOfTransitionScore)
	}
	if math.Abs(scoreByClaim[crossClaimID]-crossDocClaimTransitionScore) > 1e-9 {
		t.Fatalf("cross-doc claim transition score = %v, want %v", scoreByClaim[crossClaimID], crossDocClaimTransitionScore)
	}

	// 2. Expand ClaimToObject returns lossless transition weight 1.0 for every target object.
	expObjs, err := engine.Expand(ctx, primitive.ExpandRequest{
		Authorization: auth,
		Operation:     op,
		Phase:         primitive.ExpandPhaseClaimToObject,
		Frontier:      expClaims.Candidates,
		Limit:         primitive.MaxPrimitiveItems,
	})
	if err != nil {
		t.Fatalf("Expand ClaimToObject: %v", err)
	}
	if len(expObjs.Candidates) != 2 {
		t.Fatalf("expected 2 object candidates (Doc A + Target B), got %d", len(expObjs.Candidates))
	}
	for _, c := range expObjs.Candidates {
		if math.Abs(c.Score-1.0) > 1e-9 {
			t.Fatalf("ClaimToObject transition score for %s = %v, want 1.0", c.Resource.ResourceID, c.Score)
		}
	}

	// 3. Bounding: when matching claims exceed primitive.MaxPrimitiveItems (100),
	//    Expand bounds cleanly without error and prioritizes part_of claims and
	//    highest frontier score first.
	const extraDocs = 55
	extraRes := make([]controlstore.MutationResult, extraDocs)
	for i := 0; i < extraDocs; i++ {
		extraRes[i] = upsert(
			fmt.Sprintf("eng/extra-%02d.md", i+1),
			fmt.Sprintf("# Extra Doc %02d\n\nEXTRA_SEED_%02d links to [[b]].\n", i+1, i+1),
		)
	}
	authBounded := auth
	authBounded.ACLWatermark = extraRes[extraDocs-1].Watermark.ACLWatermark()
	discBounded, err := engine.Discover(ctx, primitive.DiscoverRequest{
		Authorization: authBounded,
		ResourceTypes: []protocol.ResourceType{protocol.ResourceEntity},
		Limit:         primitive.MaxPrimitiveItems,
	})
	if err != nil {
		t.Fatalf("Discover bounded: %v", err)
	}
	allDisc := append([]protocol.ResourceHandle(nil), discBounded.Resources...)
	for !discBounded.Complete {
		discBounded, err = engine.Discover(ctx, primitive.DiscoverRequest{
			Authorization:   authBounded,
			ResourceTypes:   []protocol.ResourceType{protocol.ResourceEntity},
			Limit:           primitive.MaxPrimitiveItems,
			AfterResourceID: discBounded.Resources[len(discBounded.Resources)-1].ResourceID,
		})
		if err != nil {
			t.Fatalf("Discover bounded next page: %v", err)
		}
		allDisc = append(allDisc, discBounded.Resources...)
	}
	boundedByID := make(map[protocol.ResourceID]protocol.ResourceHandle, len(allDisc))
	for _, h := range allDisc {
		boundedByID[h.ResourceID] = h
	}
	frontier55 := make([]primitive.CandidateHandle, 0, extraDocs)
	startIDs := make([]protocol.ResourceID, 0, extraDocs)
	for i := extraDocs - 1; i >= 0; i-- {
		stmtID := extraRes[i].Document.Chunks[0].StatementEntityID
		startIDs = append(startIDs, stmtID)
		frontier55 = append(frontier55, primitive.CandidateHandle{
			Resource: boundedByID[stmtID],
			Score:    0.40 + float64(i)*0.01, // extra-55 highest (0.94) -> extra-01 lowest (0.40)
		})
	}
	opBounded, err := protocol.CompileGraphQuery(protocol.GraphQuery{
		Version:           protocol.GraphQueryContractVersion,
		Operation:         protocol.GraphOperationTraverseClaims,
		ProjectionVersion: frontier55[0].Resource.Versions.Projection,
		IdentityVersion:   protocol.GraphBindingContractVersion,
		StartResourceIDs:  startIDs,
		PredicateSources: []protocol.ClaimPredicateSourceKey{
			protocol.ClaimPredicatePartOf,
			protocol.ClaimPredicateRelatedTo,
		},
		ResourceKinds: []protocol.GraphResourceKind{
			protocol.GraphResourceClaim,
			protocol.GraphResourceEntity,
		},
		Direction: protocol.TraversalOutbound,
		Limits: protocol.TraversalLimits{
			MaxDepth: 2, MaxFrontierWidth: 100, MaxCandidatesPerHop: 100,
			MaxTotalResources: 512, MaxBatchChecks: 128, MaxWallClockMillis: 5_000,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	expBounded, err := engine.Expand(ctx, primitive.ExpandRequest{
		Authorization: authBounded,
		Operation:     opBounded,
		Phase:         primitive.ExpandPhaseEntityToClaim,
		Frontier:      frontier55,
		Limit:         primitive.MaxPrimitiveItems,
	})
	if err != nil {
		t.Fatalf("Expand bounded at MaxPrimitiveItems (110 matching claims) failed: %v", err)
	}
	if len(expBounded.Candidates) != primitive.MaxPrimitiveItems {
		t.Fatalf("bounded Expand returned %d candidates, want %d", len(expBounded.Candidates), primitive.MaxPrimitiveItems)
	}
	gotBounded := make(map[protocol.ResourceID]bool, len(expBounded.Candidates))
	for _, c := range expBounded.Candidates {
		gotBounded[c.Resource.ResourceID] = true
	}
	for i := 0; i < extraDocs; i++ {
		if !gotBounded[extraRes[i].Document.Chunks[0].PartOfClaimID] {
			t.Fatalf("bounded Expand dropped part_of claim for extra-%02d", i+1)
		}
	}
	// Highest-scoring extra-55's cross-doc claim must be kept; lowest-scoring extra-01's dropped.
	if !gotBounded[extraRes[extraDocs-1].Document.CrossClaims[0].ClaimID] {
		t.Fatalf("bounded Expand dropped top-ranked cross-doc claim for extra-%02d", extraDocs)
	}
	if gotBounded[extraRes[0].Document.CrossClaims[0].ClaimID] {
		t.Fatalf("bounded Expand unexpectedly kept lowest-ranked cross-doc claim for extra-01")
	}
}
