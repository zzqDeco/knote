package primitive_test

import (
	"fmt"
	"testing"

	"github.com/zzqDeco/knote/internal/knowledge/primitive"
	"github.com/zzqDeco/knote/internal/protocol"
)

const (
	testProjection    = "prj_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	testEntityID      = protocol.ResourceID("res_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	testClaimID       = protocol.ResourceID("res_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
	testObjectID      = protocol.ResourceID("res_cccccccccccccccccccccccccccccccc")
	testForeignTenant = "other_tenant"
)

func testAuthContext() protocol.AuthorizationContext {
	return protocol.AuthorizationContext{
		Version:              protocol.SecurityContractVersion,
		TenantID:             "acme",
		KnowledgeBaseID:      "KnoteKB",
		PrincipalID:          "alice",
		SessionID:            "sess_1",
		RequestID:            "req_1",
		AuthorizationModelID: "01GAHCE4YVKPQEKZQHT2R89MQV",
		IdentityWatermark:    "wm_1",
		ACLWatermark:         "acl_1",
		Consistency:          protocol.ConsistencyHigherConsistency,
	}
}

func testHandle(id protocol.ResourceID, kind protocol.ResourceType, digest protocol.ContentDigest) protocol.ResourceHandle {
	return protocol.ResourceHandle{
		ResourceID:              id,
		Type:                    kind,
		TenantID:                "acme",
		KnowledgeBaseID:         "KnoteKB",
		AuthorizationID:         fmt.Sprintf("%s:%s", kind, id),
		AuthorizationResourceID: id,
		ContentDigest:           digest,
		Versions: protocol.ResourceVersions{
			Source:      "source_1",
			Content:     "content_1",
			ACL:         "acl_1",
			Index:       "index_1",
			Graph:       "graph_1",
			Projection:  testProjection,
		},
		ServingState: protocol.ServingActive,
	}
}

func TestErrorClassifiers(t *testing.T) {
	if !primitive.IsUnsupportedPrimitive(fmt.Errorf("wrap: %w", primitive.ErrUnsupportedPrimitive)) {
		t.Fatal("expected IsUnsupportedPrimitive to match wrapped sentinel")
	}
	if !primitive.IsInvalidGraphBinding(primitive.ErrInvalidGraphBinding) {
		t.Fatal("expected IsInvalidGraphBinding to match sentinel")
	}
	if !primitive.IsPrimitiveUnavailable(primitive.ErrPrimitiveUnavailable) {
		t.Fatal("expected IsPrimitiveUnavailable to match sentinel")
	}
	if !primitive.IsInvalidPrimitiveResponse(primitive.ErrInvalidPrimitiveResponse) {
		t.Fatal("expected IsInvalidPrimitiveResponse to match sentinel")
	}
	if primitive.IsUnsupportedPrimitive(primitive.ErrPrimitiveUnavailable) {
		t.Fatal("unexpected cross-sentinel match")
	}
}

func TestDiscoverValidation(t *testing.T) {
	auth := testAuthContext()
	req := primitive.DiscoverRequest{
		Authorization: auth,
		ResourceTypes: []protocol.ResourceType{protocol.ResourceDocument, protocol.ResourceEntity},
		Limit:         primitive.MaxPrimitiveItems,
	}
	if err := req.Validate(); err != nil {
		t.Fatalf("valid discover request rejected: %v", err)
	}

	foreign := testHandle(testEntityID, protocol.ResourceEntity, protocol.NewContentDigest("body"))
	foreign.TenantID = testForeignTenant
	res := primitive.DiscoverResult{
		Mode:      "hybrid",
		Resources: []protocol.ResourceHandle{foreign},
		Complete:  true,
	}
	if err := res.ValidateFor(req); err == nil {
		t.Fatal("expected cross-tenant discover resource to fail validation")
	}
}

func TestRetrieveResultEnforcesExactAllowedScope(t *testing.T) {
	auth := testAuthContext()
	allowed := testHandle(testEntityID, protocol.ResourceEntity, protocol.NewContentDigest("allowed"))
	outside := testHandle(testObjectID, protocol.ResourceEntity, protocol.NewContentDigest("outside"))

	req := primitive.RetrieveRequest{
		Authorization:    auth,
		Query:            "architecture",
		AllowedResources: []protocol.ResourceHandle{allowed},
		Limit:            10,
	}
	okRes := primitive.RetrieveResult{
		Mode:       "hybrid",
		Candidates: []primitive.CandidateHandle{{Resource: allowed, Score: 0.9}},
	}
	if err := okRes.ValidateFor(req); err != nil {
		t.Fatalf("expected valid retrieve result, got %v", err)
	}

	badRes := primitive.RetrieveResult{
		Mode:       "hybrid",
		Candidates: []primitive.CandidateHandle{{Resource: outside, Score: 0.9}},
	}
	if err := badRes.ValidateFor(req); err == nil {
		t.Fatal("expected out-of-scope candidate to be rejected")
	}
}

func TestExpandAndGeneratePathValidation(t *testing.T) {
	auth := testAuthContext()
	entityH := testHandle(testEntityID, protocol.ResourceEntity, protocol.NewContentDigest("entity"))
	claimH := testHandle(testClaimID, protocol.ResourceClaim, protocol.NewContentDigest("claim"))
	objBody := "terminal object content"
	objH := testHandle(testObjectID, protocol.ResourceEntity, protocol.NewContentDigest(objBody))

	op, err := protocol.CompileGraphQuery(protocol.GraphQuery{
		Version:           protocol.GraphQueryContractVersion,
		Operation:         protocol.GraphOperationTraverseClaims,
		ProjectionVersion: testProjection,
		IdentityVersion:   protocol.GraphBindingContractVersion,
		StartResourceIDs:  []protocol.ResourceID{testEntityID},
		PredicateSources:  []protocol.ClaimPredicateSourceKey{protocol.ClaimPredicateLocatedIn},
		ResourceKinds:     []protocol.GraphResourceKind{protocol.GraphResourceEntity},
		Direction:         protocol.TraversalOutbound,
		Limits: protocol.TraversalLimits{
			MaxDepth:            2,
			MaxFrontierWidth:    primitive.MaxPrimitiveItems,
			MaxCandidatesPerHop: primitive.MaxPrimitiveItems,
			MaxTotalResources:   128,
			MaxBatchChecks:      16,
			MaxWallClockMillis:  5_000,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	predKey := op.Parameters.PredicateKeys[0]
	expandReq := primitive.ExpandRequest{
		Authorization: auth,
		Operation:     op,
		Phase:         primitive.ExpandPhaseEntityToClaim,
		Frontier:      []primitive.CandidateHandle{{Resource: entityH, Score: 0.9}},
		Limit:         primitive.MaxPrimitiveItems,
	}
	expandRes := primitive.ExpandResult{
		Mode:       "hybrid",
		Candidates: []primitive.CandidateHandle{{Resource: claimH, Score: 0.8}},
		Expansions: []primitive.ExpansionHandle{{
			FromResourceID:  testEntityID,
			ToResourceID:    testClaimID,
			ClaimResourceID: testClaimID,
			PredicateKey:    predKey,
			Hop:             1,
		}},
	}
	if err := expandRes.ValidateFor(expandReq); err != nil {
		t.Fatalf("expected valid expand result, got %v", err)
	}

	genReq := primitive.GenerateRequest{
		Authorization: auth,
		Question:      "What connects entity to object?",
		Evidence: []primitive.AuthorizedEvidence{{
			Resource:       objH,
			Content:        objBody,
			CitationHandle: "cit_1",
		}},
		Paths: []primitive.GeneratePath{{
			Resources: []protocol.ResourceHandle{entityH, claimH, objH},
			ClaimBindings: []primitive.GeneratePathClaimBinding{{
				ParentResourceID: testEntityID,
				ClaimResourceID:  testClaimID,
				ObjectResourceID: testObjectID,
				PredicateKey:     predKey,
			}},
		}},
	}
	cloned := genReq.Clone()
	cloned.Paths[0].Resources[0].ResourceID = testObjectID
	if err := genReq.Validate(); err != nil {
		t.Fatalf("expected valid generate request after clone mutation, got %v", err)
	}
	genRes := primitive.GenerateResult{
		Mode:                "hybrid",
		Answer:              "Verified answer.",
		Citations:           []primitive.CitationHandle{{Handle: "cit_1", ResourceID: testObjectID}},
		EvidenceResourceIDs: []protocol.ResourceID{testObjectID},
		Trace:               primitive.GenerationTrace{ResourceIDs: []protocol.ResourceID{testObjectID}, Count: 1},
	}
	if err := genRes.ValidateFor(genReq); err != nil {
		t.Fatalf("expected valid generate result, got %v", err)
	}
}
