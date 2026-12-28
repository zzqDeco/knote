package authorized_test

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/zzqDeco/knote/internal/authz"
	"github.com/zzqDeco/knote/internal/controlstore"
	"github.com/zzqDeco/knote/internal/knowledge/authorized"
	"github.com/zzqDeco/knote/internal/knowledge/hybrid"
	"github.com/zzqDeco/knote/internal/knowledge/primitive"
	"github.com/zzqDeco/knote/internal/objectstore"
	"github.com/zzqDeco/knote/internal/protocol"
)

func TestRetrieveEvidenceScalesBeyondTenThousandEntities(t *testing.T) {
	ctx := context.Background()
	const (
		storeID     = "01GAHCE4YVKPQEKZQHT2R89MQS"
		modelID     = "01GAHCE4YVKPQEKZQHT2R89MQV"
		numDocs     = 54  // 200 sections each -> 201 entities/doc = 10,854 entities (> 10,000 Discover/Retrieve ceiling!)
		numSections = 200
	)
	scope := controlstore.Scope{TenantID: "tenant-scale", KnowledgeBaseID: "ScaleKB", OrganizationID: "acme"}

	objects, err := objectstore.NewLocalStore(objectstore.LocalConfig{RootDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	control := controlstore.NewMemoryStore()
	defer control.Close()
	fga, err := authz.NewLocalAuthorizer(modelID, nil)
	if err != nil {
		t.Fatal(err)
	}

	drain := func() {
		t.Helper()
		for {
			n, err := controlstore.DrainFGAOutbox(ctx, control, storeID, modelID, fga, 512)
			if err != nil {
				t.Fatalf("DrainFGAOutbox: %v", err)
			}
			if n == 0 {
				break
			}
		}
	}

	if _, err := control.EnsureKnowledgeBase(ctx, scope); err != nil {
		t.Fatal(err)
	}
	execFolder, _, _, err := control.EnsureFolder(ctx, scope, "exec")
	if err != nil {
		t.Fatal(err)
	}
	orgObj := authz.TypeOrganization + ":" + scope.OrganizationID
	kbObj := authz.TypeKnowledgeBase + ":" + scope.KnowledgeBaseID
	if _, _, err := control.ApplyACLMutation(ctx, controlstore.ACLMutationRequest{
		Scope: scope,
		Actor: "bootstrap",
		Writes: []controlstore.ACLGrant{
			{ObjectRef: orgObj, Relation: authz.RelationAdmin, SubjectRef: "user:alice"},
			{ObjectRef: orgObj, Relation: authz.RelationMember, SubjectRef: "user:alice"},
			{ObjectRef: orgObj, Relation: authz.RelationMember, SubjectRef: "user:bob"},
			{ObjectRef: kbObj, Relation: authz.RelationViewer, SubjectRef: "user:alice"},
			{ObjectRef: kbObj, Relation: authz.RelationViewer, SubjectRef: "user:bob"},
			{ObjectRef: execFolder.AuthzObject, Relation: authz.RelationRestricted, SubjectRef: "user:*"},
			{ObjectRef: execFolder.AuthzObject, Relation: authz.RelationViewer, SubjectRef: "user:alice"},
		},
		PreventEmptyOrgAdmin: true,
	}); err != nil {
		t.Fatal(err)
	}
	drain()

	// Seed 54 multi-section documents (27 in eng/, 27 in restricted exec/) -> 10,854 entities!
	for i := 1; i <= numDocs; i++ {
		folder := "eng"
		extra := "shared operational architecture note"
		if i > numDocs/2 {
			folder = "exec"
			extra = "confidential executive board strategy"
		}
		if i == numDocs/2 {
			extra = "ENGALPHA7741 distributed consensus protocol"
		}
		if i == numDocs {
			extra = "EXEOMEGA9982 acquisition term sheet"
		}
		var sb strings.Builder
		fmt.Fprintf(&sb, "# Doc %04d\n\n## Section 001\n\nOverview %04d %s.\n", i, i, extra)
		for s := 2; s <= numSections; s++ {
			fmt.Fprintf(&sb, "\n## Section %03d\n\nSection %03d body for document %04d.\n", s, s, i)
		}
		body := sb.String()
		info, err := objectstore.PutBytes(ctx, objects, objectstore.NamespaceBlobs, []byte(body))
		if err != nil {
			t.Fatalf("PutBytes(%d): %v", i, err)
		}
		if _, err := control.UpsertDocument(ctx, controlstore.UpsertDocumentRequest{
			Scope:         scope,
			Path:          fmt.Sprintf("%s/doc-%04d.md", folder, i),
			RawMarkdown:   body,
			ContentDigest: info.Digest,
			UpdatedBy:     "alice",
		}); err != nil {
			t.Fatalf("UpsertDocument(%d): %v", i, err)
		}
		if i%20 == 0 {
			drain()
		}
	}
	drain()

	engine, err := hybrid.NewCatalogEngine(hybrid.CatalogOptions{
		Store:           control,
		TenantID:        scope.TenantID,
		KnowledgeBaseID: scope.KnowledgeBaseID,
	})
	if err != nil {
		t.Fatal(err)
	}
	loader, err := authorized.NewCatalogEvidenceLoader(authorized.CatalogEvidenceLoaderOptions{
		Control:         control,
		Objects:         objects,
		TenantID:        scope.TenantID,
		KnowledgeBaseID: scope.KnowledgeBaseID,
	})
	if err != nil {
		t.Fatal(err)
	}
	cache, err := authorized.NewQueryCache(64)
	if err != nil {
		t.Fatal(err)
	}
	svc, err := authorized.New(authorized.Options{
		Backend:                       engine,
		Authorizer:                    fga,
		Loader:                        loader,
		Cache:                         cache,
		RetrieverVersion:              "scale-pushdown-v1",
		RetrieveLimit:                 12,
		EvidenceLimit:                 8,
		TraversalListObjectsThreshold: authz.MaxBatchChecks,
		Traversal: authorized.TraversalConfig{
			Enabled:               true,
			BatchCheckConcurrency: 4,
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
				MaxDepth:            3,
				MaxFrontierWidth:    primitive.MaxPrimitiveItems,
				MaxCandidatesPerHop: primitive.MaxPrimitiveItems,
				MaxTotalResources:   10_000, // Production limit; pushdown must succeed even though KB has 13,000 entities!
				MaxBatchChecks:      512,
				MaxWallClockMillis:  15_000,
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	sc, err := loader.CurrentAuthorizationScope(ctx)
	if err != nil {
		t.Fatal(err)
	}
	authFor := func(principal, reqID string) protocol.AuthorizationContext {
		return protocol.AuthorizationContext{
			Version:              protocol.SecurityContractVersion,
			TenantID:             sc.TenantID,
			KnowledgeBaseID:      sc.KnowledgeBaseID,
			PrincipalID:          principal,
			SessionID:            "sess-" + principal,
			RequestID:            reqID,
			AuthorizationModelID: modelID,
			IdentityWatermark:    "wm-" + principal,
			ACLWatermark:         sc.ACLWatermark,
			Consistency:          protocol.ConsistencyHigherConsistency,
		}
	}

	// Verify entity count actually exceeds 10,000!
	entityCount, err := engine.ActiveResourceCountForTypes(ctx, authFor("alice", "req-cnt"), []protocol.ResourceType{protocol.ResourceEntity})
	if err != nil {
		t.Fatalf("ActiveResourceCountForTypes: %v", err)
	}
	if entityCount <= 10_000 {
		t.Fatalf("expected > 10,000 entities in scale test, got %d", entityCount)
	}

	// 1. Alice (can view all 10,854 entities) finds doc #0054 inside restricted exec/.
	resAlice, err := svc.RetrieveEvidence(ctx, protocol.QueryRequest{
		Authorization: authFor("alice", "req-alice-exec"),
		Question:      "EXEOMEGA9982",
	})
	if err != nil {
		t.Fatalf("alice RetrieveEvidence across %d entities failed: %v", entityCount, err)
	}
	foundAlice := false
	for _, item := range append(append([]protocol.EvidenceItem(nil), resAlice.Evidence.Items...), resAlice.Evidence.SupportingEvidence...) {
		if item.Metadata.SourcePath == "sources/exec/doc-0054.md" && strings.Contains(item.Content, "EXEOMEGA9982") {
			foundAlice = true
			break
		}
	}
	if !foundAlice {
		t.Fatalf("alice did not retrieve EXEOMEGA9982 from exec/doc-0054.md")
	}

	// 2. Bob (can view eng/ = 5,427 entities, denied exec/ = 5,427 entities) retrieves eng/doc-0027.md cleanly.
	resBobEng, err := svc.RetrieveEvidence(ctx, protocol.QueryRequest{
		Authorization: authFor("bob", "req-bob-eng"),
		Question:      "ENGALPHA7741",
	})
	if err != nil {
		t.Fatalf("bob RetrieveEvidence(eng) failed: %v", err)
	}
	foundBob := false
	for _, item := range append(append([]protocol.EvidenceItem(nil), resBobEng.Evidence.Items...), resBobEng.Evidence.SupportingEvidence...) {
		if strings.HasPrefix(item.Metadata.SourcePath, "sources/exec/") {
			t.Fatalf("bob leaked restricted exec/ evidence: %+v", item)
		}
		if item.Metadata.SourcePath == "sources/eng/doc-0027.md" && strings.Contains(item.Content, "ENGALPHA7741") {
			foundBob = true
		}
	}
	if !foundBob {
		t.Fatalf("bob did not retrieve ENGALPHA7741 from eng/doc-0027.md")
	}

	// 3. Bob querying restricted exec/ canary fails closed identically to nonexistent token.
	_, errBobDenied := svc.RetrieveEvidence(ctx, protocol.QueryRequest{
		Authorization: authFor("bob", "req-bob-denied"),
		Question:      "EXEOMEGA9982",
	})
	_, errBobMissing := svc.RetrieveEvidence(ctx, protocol.QueryRequest{
		Authorization: authFor("bob", "req-bob-missing"),
		Question:      "ZZZNOTFOUND5519",
	})
	if errBobDenied == nil || errBobMissing == nil || errBobDenied.Error() != errBobMissing.Error() {
		t.Fatalf("anti-oracle mismatch on scale pushdown: denied=%v missing=%v", errBobDenied, errBobMissing)
	}
}

func TestPreAuthorizedRetrieverScoreParity(t *testing.T) {
	ctx := context.Background()
	const (
		storeID = "01GAHCE4YVKPQEKZQHT2R89MQS"
		modelID = "01GAHCE4YVKPQEKZQHT2R89MQV"
	)
	scope := controlstore.Scope{TenantID: "tenant-parity", KnowledgeBaseID: "ParityKB", OrganizationID: "acme"}

	objects, err := objectstore.NewLocalStore(objectstore.LocalConfig{RootDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	control := controlstore.NewMemoryStore()
	defer control.Close()
	fga, err := authz.NewLocalAuthorizer(modelID, nil)
	if err != nil {
		t.Fatal(err)
	}
	drain := func() {
		t.Helper()
		for {
			n, err := controlstore.DrainFGAOutbox(ctx, control, storeID, modelID, fga, 256)
			if err != nil {
				t.Fatalf("DrainFGAOutbox: %v", err)
			}
			if n == 0 {
				break
			}
		}
	}

	if _, err := control.EnsureKnowledgeBase(ctx, scope); err != nil {
		t.Fatal(err)
	}
	secretFolder, _, _, err := control.EnsureFolder(ctx, scope, "secret")
	if err != nil {
		t.Fatal(err)
	}
	orgObj := authz.TypeOrganization + ":" + scope.OrganizationID
	kbObj := authz.TypeKnowledgeBase + ":" + scope.KnowledgeBaseID
	if _, _, err := control.ApplyACLMutation(ctx, controlstore.ACLMutationRequest{
		Scope: scope,
		Actor: "bootstrap",
		Writes: []controlstore.ACLGrant{
			{ObjectRef: orgObj, Relation: authz.RelationAdmin, SubjectRef: "user:alice"},
			{ObjectRef: orgObj, Relation: authz.RelationMember, SubjectRef: "user:alice"},
			{ObjectRef: orgObj, Relation: authz.RelationMember, SubjectRef: "user:bob"},
			{ObjectRef: kbObj, Relation: authz.RelationViewer, SubjectRef: "user:alice"},
			{ObjectRef: kbObj, Relation: authz.RelationViewer, SubjectRef: "user:bob"},
			{ObjectRef: secretFolder.AuthzObject, Relation: authz.RelationRestricted, SubjectRef: "user:*"},
			{ObjectRef: secretFolder.AuthzObject, Relation: authz.RelationViewer, SubjectRef: "user:alice"},
		},
		PreventEmptyOrgAdmin: true,
	}); err != nil {
		t.Fatal(err)
	}
	drain()

	// Seed 80 docs (> 160 entities > threshold 50), mixing public eng/ and restricted secret/.
	for i := 1; i <= 80; i++ {
		dir := "eng"
		if i%4 == 0 {
			dir = "secret"
		}
		extra := "database migration checklist"
		if i%7 == 0 {
			extra = "database migration failover quorum protocol"
		}
		body := fmt.Sprintf("# Parity Doc %02d\n\n%s entry %02d.\n", i, extra, i)
		info, err := objectstore.PutBytes(ctx, objects, objectstore.NamespaceBlobs, []byte(body))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := control.UpsertDocument(ctx, controlstore.UpsertDocumentRequest{
			Scope:         scope,
			Path:          fmt.Sprintf("%s/p-%02d.md", dir, i),
			RawMarkdown:   body,
			ContentDigest: info.Digest,
			UpdatedBy:     "alice",
		}); err != nil {
			t.Fatal(err)
		}
	}
	drain()

	engine, err := hybrid.NewCatalogEngine(hybrid.CatalogOptions{
		Store: control, TenantID: scope.TenantID, KnowledgeBaseID: scope.KnowledgeBaseID,
	})
	if err != nil {
		t.Fatal(err)
	}
	loader, err := authorized.NewCatalogEvidenceLoader(authorized.CatalogEvidenceLoaderOptions{
		Control: control, Objects: objects, TenantID: scope.TenantID, KnowledgeBaseID: scope.KnowledgeBaseID,
	})
	if err != nil {
		t.Fatal(err)
	}
	travCfg := authorized.TraversalConfig{
		Enabled:               true,
		BatchCheckConcurrency: 4,
		PredicateSources:      []protocol.ClaimPredicateSourceKey{protocol.ClaimPredicatePartOf, protocol.ClaimPredicateRelatedTo},
		ResourceKinds:         []protocol.GraphResourceKind{protocol.GraphResourceClaim, protocol.GraphResourceEntity},
		Direction:             protocol.TraversalOutbound,
		Limits: protocol.TraversalLimits{
			MaxDepth: 3, MaxFrontierWidth: 100, MaxCandidatesPerHop: 100,
			MaxTotalResources: 10_000, MaxBatchChecks: 512, MaxWallClockMillis: 15_000,
		},
	}

	svcPushdown, err := authorized.New(authorized.Options{
		Backend: engine, Authorizer: fga, Loader: loader, RetrieverVersion: "parity-v1",
		RetrieveLimit: 12, EvidenceLimit: 8, TraversalListObjectsThreshold: authz.MaxBatchChecks, Traversal: travCfg,
	})
	if err != nil {
		t.Fatal(err)
	}
	svcLegacy, err := authorized.New(authorized.Options{
		Backend: engine, Authorizer: fga, Loader: loader, RetrieverVersion: "parity-v1",
		RetrieveLimit: 12, EvidenceLimit: 8, DisableListObjectsPushdown: true, Traversal: travCfg,
	})
	if err != nil {
		t.Fatal(err)
	}

	sc, err := loader.CurrentAuthorizationScope(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, principal := range []string{"alice", "bob"} {
		for _, prefix := range []string{"", "eng"} {
			req := protocol.QueryRequest{
				Authorization: protocol.AuthorizationContext{
					Version: protocol.SecurityContractVersion, TenantID: sc.TenantID, KnowledgeBaseID: sc.KnowledgeBaseID,
					PrincipalID: principal, SessionID: "s", RequestID: "r-" + principal + "-" + prefix,
					AuthorizationModelID: modelID, IdentityWatermark: "wm", ACLWatermark: sc.ACLWatermark,
					Consistency: protocol.ConsistencyHigherConsistency,
				},
				Question:   "database migration failover quorum",
				PathPrefix: prefix,
			}
			resPD, err := svcPushdown.RetrieveEvidence(ctx, req)
			if err != nil {
				t.Fatalf("pushdown(%s, %q): %v", principal, prefix, err)
			}
			resLeg, err := svcLegacy.RetrieveEvidence(ctx, req)
			if err != nil {
				t.Fatalf("legacy(%s, %q): %v", principal, prefix, err)
			}
			if len(resPD.Evidence.Items) != len(resLeg.Evidence.Items) {
				t.Fatalf("items len mismatch (%s, %q): pushdown=%d legacy=%d", principal, prefix, len(resPD.Evidence.Items), len(resLeg.Evidence.Items))
			}
			for i := range resPD.Evidence.Items {
				if resPD.Evidence.Items[i].Resource != resLeg.Evidence.Items[i].Resource {
					t.Fatalf("item[%d] mismatch (%s, %q): pushdown=%s legacy=%s",
						i, principal, prefix, resPD.Evidence.Items[i].Resource.ResourceID, resLeg.Evidence.Items[i].Resource.ResourceID)
				}
			}
			if len(resPD.Evidence.SupportingEvidence) != len(resLeg.Evidence.SupportingEvidence) {
				t.Fatalf("supporting len mismatch (%s, %q): pushdown=%d legacy=%d",
					principal, prefix, len(resPD.Evidence.SupportingEvidence), len(resLeg.Evidence.SupportingEvidence))
			}
		}
	}
}
