package authz

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"sort"
	"testing"

	"github.com/zzqDeco/knote/internal/catalog"
	"github.com/zzqDeco/knote/internal/protocol"
)

func TestProjectCatalogStructuralTuplesCoversAllHierarchyAndEvaluatesLocalReBAC(t *testing.T) {
	projection := testStructuralProjectionWithDerivedAndChunkEntities(t, "projection-v2")

	first, err := ProjectCatalogStructuralTuples(projection, "acme")
	if err != nil {
		t.Fatalf("ProjectCatalogStructuralTuples: %v", err)
	}
	second, err := ProjectCatalogStructuralTuples(projection, "acme")
	if err != nil {
		t.Fatalf("ProjectCatalogStructuralTuples second run: %v", err)
	}
	firstJSON, err := json.Marshal(first)
	if err != nil {
		t.Fatal(err)
	}
	secondJSON, err := json.Marshal(second)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(firstJSON, secondJSON) {
		t.Fatalf("non-deterministic structural projection:\n%s\n%s", firstJSON, secondJSON)
	}
	if err := first.Validate(); err != nil {
		t.Fatalf("Validate structural projection: %v", err)
	}

	wantPresent := map[Tuple]struct{}{
		{User: "organization:acme", Relation: RelationOrganization, Object: "knowledge_base:kb-authz"}: {},
		{User: "organization:acme", Relation: RelationOrganization, Object: "document:source"}:         {},
		{User: "knowledge_base:kb-authz", Relation: RelationParent, Object: "document:source"}:         {},
		{User: "organization:acme", Relation: RelationOrganization, Object: "entity:alpha-subject"}:    {},
		{User: "document:source", Relation: RelationSourceDocument, Object: "entity:alpha-subject"}:    {},
		{User: "organization:acme", Relation: RelationOrganization, Object: "entity:alpha-object"}:     {},
		{User: "document:source", Relation: RelationSourceDocument, Object: "entity:alpha-object"}:     {},
		{User: "organization:acme", Relation: RelationOrganization, Object: "claim:alpha"}:             {},
		{User: "document:source", Relation: RelationSourceDocument, Object: "claim:alpha"}:             {},
		{User: "entity:alpha-subject", Relation: RelationSubject, Object: "claim:alpha"}:               {},
		{User: "entity:alpha-object", Relation: RelationObject, Object: "claim:alpha"}:                 {},
	}
	for _, tuple := range first.Tuples {
		if tuple.Relation == RelationViewer || tuple.Relation == RelationEditor || tuple.Relation == RelationRestricted || tuple.Relation == RelationMember {
			t.Fatalf("structural projection emitted human/IdP ACL tuple: %+v", tuple)
		}
		delete(wantPresent, tuple)
	}
	if len(wantPresent) != 0 {
		t.Fatalf("missing structural tuples: %#v", wantPresent)
	}

	// Combine projected structural tuples with separate human/IdP ACL grants and
	// evaluate through LocalAuthorizer end-to-end.
	allTuples := append([]Tuple{}, first.Tuples...)
	allTuples = append(allTuples,
		Tuple{User: "user:alice", Relation: RelationMember, Object: "organization:acme"},
		Tuple{User: "user:alice", Relation: RelationViewer, Object: "knowledge_base:kb-authz"},
	)
	authorizer, err := NewLocalAuthorizer(openFGATestModelID, allTuples)
	if err != nil {
		t.Fatalf("NewLocalAuthorizer: %v", err)
	}
	ctx := context.Background()
	for _, obj := range []string{"document:source", "entity:alpha-subject", "entity:alpha-object", "claim:alpha"} {
		dec, err := authorizer.Check(ctx, CheckRequest{
			User: "user:alice", Relation: RelationCanView, Object: obj,
			AuthorizationModelID: openFGATestModelID, Consistency: ConsistencyHigherConsistency,
		})
		if err != nil || !dec.Allowed {
			t.Fatalf("alice Check(%s) = allowed:%v err:%v, want allow", obj, dec.Allowed, err)
		}
	}

	// Restricting document:source blocks inherited view across document, chunk-backed entity, and claim.
	if err := authorizer.AddTuple(Tuple{User: "user:*", Relation: RelationRestricted, Object: "document:source"}); err != nil {
		t.Fatal(err)
	}
	for _, obj := range []string{"document:source", "entity:alpha-subject", "claim:alpha"} {
		dec, err := authorizer.Check(ctx, CheckRequest{
			User: "user:alice", Relation: RelationCanView, Object: obj,
			AuthorizationModelID: openFGATestModelID, Consistency: ConsistencyHigherConsistency,
		})
		if err != nil || dec.Allowed {
			t.Fatalf("restricted Check(%s) = allowed:%v err:%v, want deny", obj, dec.Allowed, err)
		}
	}
}

func TestPlanStructuralTupleDeltaBootstrapDiffAndIdempotency(t *testing.T) {
	v1 := testStructuralProjectionWithDerivedAndChunkEntities(t, "projection-v1")
	p1, err := ProjectCatalogStructuralTuples(v1, "acme")
	if err != nil {
		t.Fatal(err)
	}

	// Bootstrap from zero-value current.
	bootstrapReq, err := PlanStructuralTupleDelta(openFGATestStoreID, openFGATestModelID, StructuralTupleProjection{}, p1)
	if err != nil {
		t.Fatalf("bootstrap delta: %v", err)
	}
	if len(bootstrapReq.Writes) != len(p1.Tuples) || len(bootstrapReq.Deletes) != 0 {
		t.Fatalf("bootstrap writes=%d deletes=%d, want %d/0", len(bootstrapReq.Writes), len(bootstrapReq.Deletes), len(p1.Tuples))
	}

	// Idempotent no-op when unchanged.
	noopReq, err := PlanStructuralTupleDelta(openFGATestStoreID, openFGATestModelID, p1, p1)
	if err != nil {
		t.Fatalf("noop delta: %v", err)
	}
	if len(noopReq.Writes) != 0 || len(noopReq.Deletes) != 0 {
		t.Fatalf("expected noop delta, got %+v", noopReq)
	}

	// Org rename changes organization edges cleanly via Writes + Deletes.
	p2, err := ProjectCatalogStructuralTuples(v1, "globex")
	if err != nil {
		t.Fatal(err)
	}
	diffReq, err := PlanStructuralTupleDelta(openFGATestStoreID, openFGATestModelID, p1, p2)
	if err != nil {
		t.Fatalf("org change delta: %v", err)
	}
	if len(diffReq.Writes) == 0 || len(diffReq.Deletes) == 0 {
		t.Fatalf("expected non-empty org change writes and deletes: %+v", diffReq)
	}
}

func TestProjectCatalogStructuralTuplesFailClosed(t *testing.T) {
	projection := testStructuralProjectionWithDerivedAndChunkEntities(t, "projection-v2")

	// Reject invalid organization ID.
	if _, err := ProjectCatalogStructuralTuples(projection, "bad org"); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("invalid org error = %v", err)
	}

	// Reject non-published projection.
	stagedResources := make([]catalog.ResourceMetadata, len(projection.Resources))
	for i, r := range projection.Resources {
		r.ServingState = catalog.StateStaged
		r.ProjectionStatus = catalog.PendingProjectionStatus()
		stagedResources[i] = r
	}
	unpublished, err := catalog.NewProjection(projection.Scope, projection.Version, projection.SourceSnapshot, catalog.StateStaged, stagedResources)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ProjectCatalogStructuralTuples(unpublished, "acme"); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("unpublished projection error = %v", err)
	}

	// Reject unsupported entity dependency type (e.g. claim instead of document/chunk).
	broken := testStructuralProjectionWithDerivedAndChunkEntities(t, "projection-v2")
	var claimID protocol.ResourceID
	for _, r := range broken.Resources {
		if r.Type == protocol.ResourceClaim && r.IsServing() {
			claimID = r.ResourceID
			break
		}
	}
	for i := range broken.Resources {
		if broken.Resources[i].AuthorizationObject == "entity:alpha-subject" {
			broken.Resources[i].Dependencies = []protocol.ResourceID{claimID}
		}
	}
	if _, err := ProjectCatalogStructuralTuples(broken, "acme"); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("unsupported entity dependency error = %v", err)
	}

	// Reject human ACL relation tucked into StructuralTupleProjection.Validate().
	tampered, err := ProjectCatalogStructuralTuples(projection, "acme")
	if err != nil {
		t.Fatal(err)
	}
	tampered.Tuples = append(tampered.Tuples, Tuple{User: "user:alice", Relation: RelationViewer, Object: "document:source"})
	if err := tampered.Validate(); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("non-structural relation validate error = %v", err)
	}
}

func testStructuralProjectionWithDerivedAndChunkEntities(t *testing.T, projectionVersion string) catalog.Projection {
	t.Helper()
	base := testCatalogProjection(t, projectionVersion)

	// Wire entity:alpha-subject to depend on the chunk rather than directly on the document
	// to verify chunk -> AuthorizationResourceID resolution matches production build output.
	var chunkID protocol.ResourceID
	var docResource catalog.ResourceMetadata
	for _, r := range base.Resources {
		switch r.Type {
		case protocol.ResourceChunk:
			chunkID = r.ResourceID
		case protocol.ResourceDocument:
			docResource = r
		}
	}
	resources := append([]catalog.ResourceMetadata(nil), base.Resources...)
	for i := range resources {
		if resources[i].AuthorizationObject == "entity:alpha-subject" {
			resources[i].Dependencies = []protocol.ResourceID{chunkID}
		}
	}

	// Add a published ResourceDerivedArtifact whose artifact: object is not an OpenFGA type;
	// ProjectCatalogStructuralTuples must safely ignore it.
	artifactID, err := protocol.NewStableResourceID(base.Scope.TenantID, base.Scope.KnowledgeBaseID, protocol.ResourceDerivedArtifact, "artifacts/bundle")
	if err != nil {
		t.Fatal(err)
	}
	versions := docResource.Versions
	artifactDigest := protocol.NewContentDigest("bundle-summary")
	artifactMeta, err := catalog.NewResourceMetadata(
		base.Scope, protocol.ResourceDerivedArtifact, "artifacts/bundle",
		"artifact:"+string(artifactID), artifactID, artifactDigest, versions,
		catalog.SensitivityInternal, "security-authz",
	)
	if err != nil {
		t.Fatal(err)
	}
	artifactMeta.Dependencies = []protocol.ResourceID{docResource.ResourceID}
	secRec, err := protocol.NewDerivedArtifactSecurityRecord(
		string(protocol.DerivedArtifactSummary),
		"",
		protocol.DerivedArtifactResourceIdentity{
			ResourceID:              artifactMeta.ResourceID,
			Type:                    artifactMeta.Type,
			AuthorizationID:         artifactMeta.AuthorizationObject,
			AuthorizationResourceID: artifactMeta.AuthorizationResourceID,
			ContentDigest:           artifactMeta.ContentDigest,
			Versions:                artifactMeta.Versions,
		},
		[]protocol.DerivedArtifactSupportGroup{{
			SupportID: "support-all-documents",
			Resources: []protocol.DerivedArtifactResourceIdentity{{
				ResourceID:              docResource.ResourceID,
				Type:                    docResource.Type,
				AuthorizationID:         docResource.AuthorizationObject,
				AuthorizationResourceID: docResource.AuthorizationResourceID,
				ContentDigest:           docResource.ContentDigest,
				Versions:                docResource.Versions,
			}},
			Complete: true,
		}},
		"security-authz",
		protocol.AuthorizationContext{
			Version: protocol.SecurityContractVersion, TenantID: base.Scope.TenantID, KnowledgeBaseID: base.Scope.KnowledgeBaseID,
			PrincipalID: "local", SessionID: "materialize", RequestID: "req-1",
			AuthorizationModelID: openFGATestModelID, IdentityWatermark: "id-v1", ACLWatermark: versions.ACL,
			Consistency: protocol.ConsistencyHigherConsistency,
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	artifactMeta.DerivedArtifactSecurity = &secRec
	artifactMeta.ServingState = catalog.StatePublished
	artifactMeta.ProjectionStatus = catalog.SucceededProjectionStatus()
	resources = append(resources, artifactMeta)

	p, err := catalog.NewProjection(base.Scope, projectionVersion, base.SourceSnapshot, catalog.StatePublished, resources)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func testCatalogProjection(t *testing.T, projectionVersion string) catalog.Projection {
	t.Helper()
	scope := catalog.Scope{TenantID: "tenant-authz", KnowledgeBaseID: "kb-authz"}
	versions := protocol.ResourceVersions{
		Source: "source-v2", Content: "content-v2", ACL: "acl-v2",
		Index: "index-v2", Graph: "graph-v2", Projection: projectionVersion,
	}
	documentDigest := protocol.NewContentDigest("document-content")
	document := testPublishedMetadata(
		t, scope, protocol.ResourceDocument, "source", "document:source",
		documentDigest, versions,
	)
	snapshot, err := catalog.NewSourceSnapshot(
		scope,
		"source-authz",
		versions.Source,
		"security-authz",
		[]catalog.SourceDocumentSnapshot{{
			SourceKey: "source", SourceVersion: versions.Source, ContentDigest: documentDigest,
			ACLVersion: versions.ACL, AuthorizationObject: document.AuthorizationObject,
			Sensitivity: catalog.SensitivityInternal, SecurityDomain: "security-authz",
		}},
	)
	if err != nil {
		t.Fatal(err)
	}
	documentRef := catalog.DocumentVersionRef{
		ResourceID: document.ResourceID, SourceVersion: versions.Source,
		ContentVersion: versions.Content, ACLVersion: versions.ACL,
		ProjectionVersion: projectionVersion,
	}
	provenance := catalog.Provenance{
		DerivationMode: protocol.DerivationAllRequired,
		Supports: []catalog.Support{{
			SupportID: "support-source", Complete: true,
			Evidence: []catalog.EvidenceRef{{
				ResourceID: document.ResourceID, Type: protocol.ResourceDocument,
				Versions: versions, Document: documentRef,
			}},
		}},
	}
	predicate, err := protocol.NewClaimPredicateKey(string(protocol.ClaimPredicateRelatedTo))
	if err != nil {
		t.Fatal(err)
	}

	chunk, err := catalog.NewResourceMetadata(
		scope,
		protocol.ResourceChunk,
		"source#chunk:0",
		document.AuthorizationObject,
		document.ResourceID,
		protocol.NewContentDigest("document-chunk"),
		versions,
		catalog.SensitivityInternal,
		"security-authz",
	)
	if err != nil {
		t.Fatal(err)
	}
	chunk.ServingState = catalog.StatePublished
	chunk.ProjectionStatus = catalog.SucceededProjectionStatus()
	chunk.Dependencies = []protocol.ResourceID{document.ResourceID}

	resources := []catalog.ResourceMetadata{document, chunk}
	for _, suffix := range []string{"alpha", "zeta"} {
		subject := testPublishedMetadata(
			t, scope, protocol.ResourceEntity, suffix+"-subject", "entity:"+suffix+"-subject",
			protocol.NewContentDigest(suffix+"-subject"), versions,
		)
		subject.Dependencies = []protocol.ResourceID{document.ResourceID}
		object := testPublishedMetadata(
			t, scope, protocol.ResourceEntity, suffix+"-object", "entity:"+suffix+"-object",
			protocol.NewContentDigest(suffix+"-object"), versions,
		)
		object.Dependencies = []protocol.ResourceID{document.ResourceID}
		claim := testPublishedMetadata(
			t, scope, protocol.ResourceClaim, suffix, "claim:"+suffix,
			protocol.NewContentDigest("claim-content-must-not-escape-"+suffix), versions,
		)
		claim.ClaimRecord = &catalog.ClaimProjectionRecord{
			BindingState:      catalog.ClaimBindingSourceBacked,
			SubjectResourceID: subject.ResourceID,
			PredicateKey:      predicate,
			ObjectResourceID:  object.ResourceID,
			SourceDocument:    documentRef,
			Provenance:        provenance,
		}
		claim.Dependencies = canonicalTestResourceIDs(
			document.ResourceID, subject.ResourceID, object.ResourceID,
		)
		resources = append(resources, subject, object, claim)
	}

	unbound := testPublishedMetadata(
		t, scope, protocol.ResourceClaim, "unbound", "claim:unbound",
		protocol.NewContentDigest("unbound"), versions,
	)
	unbound.ClaimRecord = &catalog.ClaimProjectionRecord{
		BindingState:   catalog.ClaimBindingUnbound,
		SourceDocument: documentRef,
		Provenance:     provenance,
	}
	unbound.Dependencies = []protocol.ResourceID{document.ResourceID}
	resources = append(resources, unbound)

	revoked := testPublishedMetadata(
		t, scope, protocol.ResourceClaim, "revoked", "claim:revoked",
		protocol.NewContentDigest("revoked"), versions,
	)
	revoked.ServingState = catalog.StateRevoked
	revoked.ClaimRecord = &catalog.ClaimProjectionRecord{
		BindingState:   catalog.ClaimBindingUnbound,
		SourceDocument: documentRef,
		Provenance:     provenance,
	}
	revoked.Dependencies = []protocol.ResourceID{document.ResourceID}
	resources = append(resources, revoked)

	projection, err := catalog.NewProjection(
		scope, projectionVersion, snapshot.Ref(), catalog.StatePublished, resources,
	)
	if err != nil {
		t.Fatal(err)
	}
	return projection
}

func testPublishedMetadata(
	t *testing.T,
	scope catalog.Scope,
	resourceType protocol.ResourceType,
	sourceKey string,
	authorizationObject string,
	digest protocol.ContentDigest,
	versions protocol.ResourceVersions,
) catalog.ResourceMetadata {
	t.Helper()
	metadata, err := catalog.NewResourceMetadata(
		scope,
		resourceType,
		sourceKey,
		authorizationObject,
		"",
		digest,
		versions,
		catalog.SensitivityInternal,
		"security-authz",
	)
	if err != nil {
		t.Fatal(err)
	}
	metadata.ServingState = catalog.StatePublished
	metadata.ProjectionStatus = catalog.SucceededProjectionStatus()
	return metadata
}

func canonicalTestResourceIDs(resourceIDs ...protocol.ResourceID) []protocol.ResourceID {
	result := append([]protocol.ResourceID(nil), resourceIDs...)
	sort.Slice(result, func(i, j int) bool { return result[i] < result[j] })
	return result
}

func TestProjectCatalogStructuralTuplesNestedFoldersLocalReBACAndValidation(t *testing.T) {
	// 1. CanonicalFolderObject encoding, depth stratification, special chars, long path hash fallback, and root/depth>8 rejection.
	gotDepth1, err := CanonicalFolderObject("kb-1", "sources/eng/")
	if err != nil || gotDepth1 != "folder:kb-1/eng" {
		t.Fatalf("CanonicalFolderObject(eng) = (%q, %v)", gotDepth1, err)
	}
	gotObj, err := CanonicalFolderObject("kb-1", "sources/eng/rfcs/")
	if err != nil || gotObj != "folder_d2:kb-1/eng/rfcs" {
		t.Fatalf("CanonicalFolderObject(eng/rfcs) = (%q, %v)", gotObj, err)
	}
	encodedSpecial, err := CanonicalFolderObject("kb-1", "eng/q:a #1 %20")
	if err != nil {
		t.Fatalf("CanonicalFolderObject special chars error: %v", err)
	}
	if encodedSpecial != "folder_d2:kb-1/eng/q%3Aa%20%231%20%2520" {
		t.Fatalf("encodedSpecial = %q", encodedSpecial)
	}
	longRel := "eng/" + string(bytes.Repeat([]byte("a"), 260))
	hashedObj, err := CanonicalFolderObject("kb-1", longRel)
	if err != nil {
		t.Fatalf("CanonicalFolderObject long path error: %v", err)
	}
	if len(hashedObj) > 240 || !bytes.HasPrefix([]byte(hashedObj), []byte("folder_d2:kb-1/_sha256_")) {
		t.Fatalf("expected hash fallback for long folder path, got %q", hashedObj)
	}
	for _, bad := range []string{"", "sources", "sources/", "../outside", "a/b/c/d/e/f/g/h/i"} {
		if _, err := CanonicalFolderObject("kb-1", bad); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("CanonicalFolderObject(%q) = %v, want ErrInvalidRequest", bad, err)
		}
	}

	// 2. Build a published catalog projection with top-level + nested folders.
	scope := catalog.Scope{TenantID: "tenant-authz", KnowledgeBaseID: "kb-nested"}
	versions := protocol.ResourceVersions{
		Source: "source-v1", Content: "content-v1", ACL: "acl-v1",
		Index: "index-v1", Graph: "graph-v1", Projection: "projection-nested-v1",
	}
	docSpecs := []struct {
		key string
		obj string
	}{
		{"sources/root.md", "document:root"},
		{"sources/eng/rfcs/rfc-1.md", "document:rfc-1"},
		{"sources/eng/restricted/secret.md", "document:secret"},
		{"sources/hr/policy.md", "document:hr-policy"},
	}
	var resources []catalog.ResourceMetadata
	var snaps []catalog.SourceDocumentSnapshot
	for _, ds := range docSpecs {
		dig := protocol.NewContentDigest("body-" + ds.key)
		meta := testPublishedMetadata(t, scope, protocol.ResourceDocument, ds.key, ds.obj, dig, versions)
		resources = append(resources, meta)
		snaps = append(snaps, catalog.SourceDocumentSnapshot{
			SourceKey: ds.key, SourceVersion: versions.Source, ContentDigest: dig,
			ACLVersion: versions.ACL, AuthorizationObject: ds.obj,
			Sensitivity: catalog.SensitivityInternal, SecurityDomain: "security-authz",
		})
	}
	snapshot, err := catalog.NewSourceSnapshot(scope, "src-nested", versions.Source, "security-authz", snaps)
	if err != nil {
		t.Fatal(err)
	}
	proj, err := catalog.NewProjection(scope, versions.Projection, snapshot.Ref(), catalog.StatePublished, resources)
	if err != nil {
		t.Fatal(err)
	}

	structural, err := ProjectCatalogStructuralTuples(proj, "acme")
	if err != nil {
		t.Fatalf("ProjectCatalogStructuralTuples nested: %v", err)
	}
	if err := structural.Validate(); err != nil {
		t.Fatalf("Validate nested structural projection: %v", err)
	}

	wantTuples := map[Tuple]struct{}{
		{User: "knowledge_base:kb-nested", Relation: RelationParent, Object: "document:root"}:                  {},
		{User: "knowledge_base:kb-nested", Relation: RelationParent, Object: "folder:kb-nested/eng"}:           {},
		{User: "folder:kb-nested/eng", Relation: RelationParent, Object: "folder_d2:kb-nested/eng/rfcs"}:       {},
		{User: "folder_d2:kb-nested/eng/rfcs", Relation: RelationParent, Object: "document:rfc-1"}:             {},
		{User: "folder:kb-nested/eng", Relation: RelationParent, Object: "folder_d2:kb-nested/eng/restricted"}: {},
		{User: "folder_d2:kb-nested/eng/restricted", Relation: RelationParent, Object: "document:secret"}:      {},
		{User: "knowledge_base:kb-nested", Relation: RelationParent, Object: "folder:kb-nested/hr"}:            {},
		{User: "folder:kb-nested/hr", Relation: RelationParent, Object: "document:hr-policy"}:                  {},
	}
	for _, tuple := range structural.Tuples {
		delete(wantTuples, tuple)
	}
	if len(wantTuples) != 0 {
		t.Fatalf("missing nested folder structural tuples: %#v", wantTuples)
	}

	// 3. Evaluate LocalAuthorizer inheritance, sibling isolation, restriction, and ListObjects.
	allTuples := append([]Tuple{}, structural.Tuples...)
	allTuples = append(allTuples,
		Tuple{User: "user:alice", Relation: RelationMember, Object: "organization:acme"},
		Tuple{User: "user:bob", Relation: RelationMember, Object: "organization:acme"},
		Tuple{User: "user:alice", Relation: RelationViewer, Object: "folder:kb-nested/eng"},
		Tuple{User: "user:*", Relation: RelationRestricted, Object: "folder_d2:kb-nested/eng/restricted"},
		Tuple{User: "user:bob", Relation: RelationViewer, Object: "folder_d2:kb-nested/eng/restricted"},
	)
	authorizer, err := NewLocalAuthorizer(openFGATestModelID, allTuples)
	if err != nil {
		t.Fatalf("NewLocalAuthorizer: %v", err)
	}
	ctx := context.Background()
	check := func(user, obj string, want bool) {
		t.Helper()
		dec, err := authorizer.Check(ctx, CheckRequest{
			User: user, Relation: RelationCanView, Object: obj,
			AuthorizationModelID: openFGATestModelID, Consistency: ConsistencyHigherConsistency,
		})
		if err != nil || dec.Allowed != want {
			t.Fatalf("Check(%s, %s) = (allowed=%v, err=%v), want %v", user, obj, dec.Allowed, err, want)
		}
	}
	check("user:alice", "document:rfc-1", true)
	check("user:alice", "document:secret", false)
	check("user:alice", "document:hr-policy", false)
	check("user:alice", "document:root", false)
	check("user:bob", "document:secret", true)
	check("user:bob", "document:rfc-1", false)

	listFolders, err := authorizer.ListObjects(ctx, ListObjectsRequest{
		User: "user:alice", Relation: RelationCanView, Type: TypeFolder,
		AuthorizationModelID: openFGATestModelID, Consistency: ConsistencyHigherConsistency,
	})
	if err != nil {
		t.Fatalf("ListObjects(folder): %v", err)
	}
	if len(listFolders.Objects) != 1 || listFolders.Objects[0] != "folder:kb-nested/eng" {
		t.Fatalf("alice ListObjects(folder) = %+v, want [folder:kb-nested/eng]", listFolders.Objects)
	}
	listFoldersD2, err := authorizer.ListObjects(ctx, ListObjectsRequest{
		User: "user:alice", Relation: RelationCanView, Type: TypeFolderD2,
		AuthorizationModelID: openFGATestModelID, Consistency: ConsistencyHigherConsistency,
	})
	if err != nil {
		t.Fatalf("ListObjects(folder_d2): %v", err)
	}
	if len(listFoldersD2.Objects) != 1 || listFoldersD2.Objects[0] != "folder_d2:kb-nested/eng/rfcs" {
		t.Fatalf("alice ListObjects(folder_d2) = %+v, want [folder_d2:kb-nested/eng/rfcs]", listFoldersD2.Objects)
	}

	// 4. Invalid cross-level parent (folder_d2 -> folder_d2) rejected fail-closed.
	badParent := Tuple{User: "folder_d2:kb-nested/eng/rfcs", Relation: RelationParent, Object: "folder_d2:kb-nested/eng/other"}
	if err := badParent.Validate(); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("same-depth folder_d2 parent error = %v, want ErrInvalidRequest", err)
	}
	// Missing parent folder in structural projection fails Validate.
	orphan := StructuralTupleProjection{
		ProjectionVersion:   "prj-orphan",
		OrganizationObject:  "organization:acme",
		KnowledgeBaseObject: "knowledge_base:kb-nested",
		Tuples: []Tuple{
			{User: "organization:acme", Relation: RelationOrganization, Object: "folder_d2:kb-nested/eng/rfcs"},
			{User: "folder:kb-nested/eng", Relation: RelationParent, Object: "folder_d2:kb-nested/eng/rfcs"},
			{User: "organization:acme", Relation: RelationOrganization, Object: "knowledge_base:kb-nested"},
		},
	}
	sort.Slice(orphan.Tuples, func(i, j int) bool { return tupleLess(orphan.Tuples[i], orphan.Tuples[j]) })
	if err := orphan.Validate(); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("orphan folder structural projection error = %v, want ErrInvalidRequest", err)
	}
}
