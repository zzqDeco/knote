package catalog

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/zzqDeco/knote/internal/protocol"
)

func TestStableResourceIdentityAndImmutableSourceSnapshot(t *testing.T) {
	scope := testScope()
	documents := []SourceDocumentSnapshot{
		testSnapshotDocument("sources/b.md", "source-v2", "b"),
		testSnapshotDocument("sources/a.md", "source-v2", "a"),
	}
	snapshot, err := NewSourceSnapshot(scope, "git", "source-v2", "repo:knote", documents)
	if err != nil {
		t.Fatal(err)
	}
	digest := snapshot.Ref().Digest
	documents[0].SourceKey = "mutated-input"
	copy := snapshot.Documents()
	copy[0].SourceKey = "mutated-output"
	if got := snapshot.Documents(); got[0].SourceKey != "sources/a.md" || got[1].SourceKey != "sources/b.md" {
		t.Fatalf("snapshot documents were mutable or not canonical: %+v", got)
	}
	if snapshot.Ref().Digest != digest {
		t.Fatal("immutable snapshot digest changed after caller mutations")
	}
	if err := snapshot.Validate(); err != nil {
		t.Fatalf("validate immutable snapshot: %v", err)
	}

	first := testMetadata(t, scope, protocol.ResourceDocument, "sources/a.md", "body-v1", "source-v2", "content-v1", "projection-v2", "", "doc:a")
	second := testMetadata(t, scope, protocol.ResourceDocument, "sources/a.md", "body-v2", "source-v2", "content-v2", "projection-v2", "", "doc:a")
	if first.ResourceID != second.ResourceID {
		t.Fatalf("content update changed stable resource identity: %s != %s", first.ResourceID, second.ResourceID)
	}
	if first.ContentDigest == second.ContentDigest {
		t.Fatal("content update did not change the canonical content digest")
	}
	if first.Versions.Content == second.Versions.Content {
		t.Fatal("content update did not advance the content version")
	}
}

func TestResourceMetadataServingHandleRejectsNonServingLifecycle(t *testing.T) {
	metadata := testMetadata(
		t, testScope(), protocol.ResourceDocument, "sources/a.md", "body",
		"source-v1", "content-v1", "projection-v1", "", "document:a",
	)
	if _, err := metadata.ServingHandle(); err == nil {
		t.Fatal("staged resource produced a serving handle")
	}
	metadata = published(metadata)
	handle, err := metadata.ServingHandle()
	if err != nil {
		t.Fatal(err)
	}
	if handle.ResourceID != metadata.ResourceID || handle.AuthorizationID != metadata.AuthorizationObject ||
		handle.Versions != metadata.Versions || handle.ServingState != protocol.ServingActive {
		t.Fatalf("serving handle changed catalog identity: metadata=%+v handle=%+v", metadata, handle)
	}
	metadata.ServingState = StateRevoked
	if _, err := metadata.ServingHandle(); err == nil {
		t.Fatal("revoked resource produced a serving handle")
	}
}

func TestSourceSnapshotRejectsMixedVersionAndSecurityDomainAndRoundTrips(t *testing.T) {
	scope := testScope()
	wrongVersion := []SourceDocumentSnapshot{testSnapshotDocument("sources/a.md", "source-v1", "a")}
	if _, err := NewSourceSnapshot(scope, "git", "source-v2", "repo:knote", wrongVersion); err == nil {
		t.Fatal("snapshot accepted a document from another source version")
	}
	mixedDomains := []SourceDocumentSnapshot{
		testSnapshotDocument("sources/a.md", "source-v2", "a"),
		testSnapshotDocument("sources/b.md", "source-v2", "b"),
	}
	mixedDomains[1].SecurityDomain = "repo:other"
	if _, err := NewSourceSnapshot(scope, "git", "source-v2", "repo:knote", mixedDomains); err == nil {
		t.Fatal("snapshot accepted mixed security domains")
	}

	snapshot := testSnapshot(t, scope, "source-v2", "sources/a.md")
	data, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	var decoded SourceSnapshot
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(snapshot.Ref(), decoded.Ref()) || !reflect.DeepEqual(snapshot.Documents(), decoded.Documents()) {
		t.Fatalf("snapshot round trip changed value: before=%+v after=%+v", snapshot, decoded)
	}
}

func TestCanonicalTypesPinProvenanceToDocumentVersions(t *testing.T) {
	scope := testScope()
	snapshot := testSnapshot(t, scope, "source-v2", "sources/a.md")
	documentMetadata := testMetadata(t, scope, protocol.ResourceDocument, "sources/a.md", "document", "source-v2", "content-doc-v2", "projection-v2", "", "doc:a")
	document := Document{
		Metadata: documentMetadata, Snapshot: snapshot.Ref(), Path: "sources/a.md", Title: "A",
	}
	if err := document.Validate(); err != nil {
		t.Fatalf("document: %v", err)
	}

	chunkMetadata := testMetadata(t, scope, protocol.ResourceChunk, "sources/a.md#chunk:0", "chunk", "source-v2", "content-chunk-v2", "projection-v2", document.Metadata.ResourceID, document.Metadata.AuthorizationObject)
	chunk := Chunk{
		Metadata: chunkMetadata, Document: document.VersionRef(), Ordinal: 0, Span: [2]int{0, 5},
	}
	if err := chunk.Validate(); err != nil {
		t.Fatalf("chunk: %v", err)
	}

	provenance := Provenance{
		DerivationMode: protocol.DerivationAnySupport,
		Supports: []Support{{
			SupportID: "support-a-v2", Complete: true,
			Evidence: []EvidenceRef{chunk.EvidenceRef()},
		}},
	}
	claimMetadata := testMetadata(t, scope, protocol.ResourceClaim, "sources/a.md#claim:0", "claim", "source-v2", "content-claim-v2", "projection-v2", "", "claim:a:0")
	claim := Claim{
		Metadata: claimMetadata, SourceDocument: document.VersionRef(),
		BindingState: ClaimBindingUnbound,
		Text:         "A source-scoped claim", Confidence: "high", Provenance: provenance,
	}
	if claim.Metadata.AuthorizationResourceID != claim.Metadata.ResourceID {
		t.Fatal("claim authorization should be independent from its source document")
	}
	if err := claim.Validate(); err != nil {
		t.Fatalf("source-scoped claim: %v", err)
	}

	entity := Entity{
		Metadata: testMetadata(t, scope, protocol.ResourceEntity, "entity:a", "entity", "source-v2", "content-entity-v2", "projection-v2", "", "entity:a"),
		Name:     "A", EntityType: "Topic", Aliases: []string{"Topic A"}, Provenance: provenance,
	}
	artifact := DerivedArtifact{
		Metadata: testMetadata(t, scope, protocol.ResourceDerivedArtifact, "artifact:a", "artifact", "source-v2", "content-artifact-v2", "projection-v2", "", "artifact:a"),
		Kind:     "summary", Provenance: Provenance{Supports: provenance.Supports},
	}
	catalog := Catalog{
		Documents: []Document{document}, Chunks: []Chunk{chunk}, Entities: []Entity{entity},
		Claims: []Claim{claim}, DerivedArtifacts: []DerivedArtifact{artifact},
	}
	canonical, err := catalog.Canonical()
	if err != nil {
		t.Fatalf("canonical catalog: %v", err)
	}
	if canonical.DerivedArtifacts[0].Provenance.DerivationMode != protocol.DerivationAllRequired {
		t.Fatalf("derived artifact default was not materialized: %+v", canonical.DerivedArtifacts[0])
	}
	resources, err := canonical.ResourceMetadata()
	if err != nil {
		t.Fatalf("canonical catalog: %v", err)
	}
	if len(resources) != 5 {
		t.Fatalf("catalog resource count = %d, want 5", len(resources))
	}
	for i := 1; i < len(resources); i++ {
		if resources[i-1].ResourceID > resources[i].ResourceID {
			t.Fatalf("catalog metadata is not sorted: %+v", resources)
		}
	}

	wrongVersion := claim
	wrongVersion.SourceDocument.ContentVersion = "content-doc-v1"
	if err := wrongVersion.Validate(); err == nil {
		t.Fatal("claim provenance from another document version should fail")
	}
	staleEntity := entity
	staleEntity.Metadata.Versions.Projection = "projection-v3"
	if err := staleEntity.Validate(); err == nil {
		t.Fatal("entity accepted provenance from an older projection")
	}
}

func TestProjectionDocumentCountHandlesRevokedAndRemovedRecords(t *testing.T) {
	scope := testScope()
	withDocument := testSnapshot(t, scope, "source-v1", "sources/a.md")
	revoked := published(testMetadata(
		t, scope, protocol.ResourceDocument, "sources/a.md", "document", "source-v1",
		"content-v1", "projection-v1", "", "doc:a",
	))
	revoked.ServingState = StateRevoked
	if _, err := NewProjection(
		scope, "projection-v1", withDocument.Ref(), StatePublished, []ResourceMetadata{revoked},
	); err != nil {
		t.Fatalf("projection rejected a revoked document still present in the source snapshot: %v", err)
	}

	withoutDocument := testSnapshot(t, scope, "source-v2")
	tombstoned := revoked
	tombstoned.Versions.Source = "source-v2"
	tombstoned.Versions.Projection = "projection-v2"
	tombstoned.ServingState = StateTombstoned
	if _, err := NewProjection(
		scope, "projection-v2", withoutDocument.Ref(), StatePublished, []ResourceMetadata{tombstoned},
	); err != nil {
		t.Fatalf("projection counted a tombstoned document as part of the source snapshot: %v", err)
	}
}

func TestCatalogRejectsMixedSecurityDomains(t *testing.T) {
	scope := testScope()
	first := Document{Metadata: testMetadata(t, scope, protocol.ResourceDocument, "sources/a.md", "a", "source-v1", "content-a", "projection-v1", "", "doc:a"), Snapshot: testSnapshot(t, scope, "source-v1", "sources/a.md").Ref(), Path: "sources/a.md"}
	second := Document{Metadata: testMetadata(t, scope, protocol.ResourceDocument, "sources/b.md", "b", "source-v1", "content-b", "projection-v1", "", "doc:b"), Snapshot: testSnapshot(t, scope, "source-v1", "sources/b.md").Ref(), Path: "sources/b.md"}
	second.Metadata.SecurityDomain = "repo:other"
	if _, err := (Catalog{Documents: []Document{first, second}}).Canonical(); err == nil {
		t.Fatal("catalog accepted resources from multiple security domains")
	}
}

func TestCatalogRejectsUnresolvedCrossResourceReferences(t *testing.T) {
	scope := testScope()
	snapshot := testSnapshot(t, scope, "source-v2", "sources/a.md")
	document := Document{
		Metadata: testMetadata(t, scope, protocol.ResourceDocument, "sources/a.md", "document", "source-v2", "content-doc-v2", "projection-v2", "", "doc:a"),
		Snapshot: snapshot.Ref(),
		Path:     "sources/a.md",
	}
	chunk := Chunk{
		Metadata: testMetadata(t, scope, protocol.ResourceChunk, "sources/a.md#chunk:0", "chunk", "source-v2", "content-chunk-v2", "projection-v2", document.Metadata.ResourceID, document.Metadata.AuthorizationObject),
		Document: document.VersionRef(),
		Ordinal:  0,
		Span:     [2]int{0, 5},
	}
	provenance := Provenance{
		DerivationMode: protocol.DerivationAnySupport,
		Supports: []Support{{
			SupportID: "support-a-v2",
			Evidence:  []EvidenceRef{chunk.EvidenceRef()},
			Complete:  true,
		}},
	}
	claim := Claim{
		Metadata:       testMetadata(t, scope, protocol.ResourceClaim, "sources/a.md#claim:0", "claim", "source-v2", "content-claim-v2", "projection-v2", "", "claim:a:0"),
		BindingState:   ClaimBindingUnbound,
		SourceDocument: document.VersionRef(),
		Text:           "claim",
		Provenance:     provenance,
	}
	entity := Entity{
		Metadata:   testMetadata(t, scope, protocol.ResourceEntity, "entity:a", "entity", "source-v2", "content-entity-v2", "projection-v2", "", "entity:a"),
		Name:       "A",
		EntityType: "Topic",
		Provenance: provenance,
	}
	artifact := DerivedArtifact{
		Metadata:   testMetadata(t, scope, protocol.ResourceDerivedArtifact, "artifact:a", "artifact", "source-v2", "content-artifact-v2", "projection-v2", "", "artifact:a"),
		Kind:       "summary",
		Provenance: provenance,
	}

	tests := []struct {
		name    string
		catalog Catalog
	}{
		{name: "claim source document", catalog: Catalog{Chunks: []Chunk{chunk}, Claims: []Claim{claim}}},
		{name: "claim evidence", catalog: Catalog{Documents: []Document{document}, Claims: []Claim{claim}}},
		{name: "entity evidence", catalog: Catalog{Documents: []Document{document}, Entities: []Entity{entity}}},
		{name: "derived artifact evidence", catalog: Catalog{Documents: []Document{document}, DerivedArtifacts: []DerivedArtifact{artifact}}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := test.catalog.Validate(); err == nil {
				t.Fatal("catalog accepted an unresolved cross-resource reference")
			}
		})
	}
}

func TestCatalogRejectsChunkEvidenceAttributedToAnotherDocument(t *testing.T) {
	scope := testScope()
	snapshot := testSnapshot(t, scope, "source-v2", "sources/a.md", "sources/b.md")
	documentA := Document{
		Metadata: testMetadata(t, scope, protocol.ResourceDocument, "sources/a.md", "document-a", "source-v2", "content-a-v2", "projection-v2", "", "doc:a"),
		Snapshot: snapshot.Ref(),
		Path:     "sources/a.md",
	}
	documentB := Document{
		Metadata: testMetadata(t, scope, protocol.ResourceDocument, "sources/b.md", "document-b", "source-v2", "content-b-v2", "projection-v2", "", "doc:b"),
		Snapshot: snapshot.Ref(),
		Path:     "sources/b.md",
	}
	chunk := Chunk{
		Metadata: testMetadata(t, scope, protocol.ResourceChunk, "sources/a.md#chunk:0", "chunk-a", "source-v2", "content-chunk-v2", "projection-v2", documentA.Metadata.ResourceID, documentA.Metadata.AuthorizationObject),
		Document: documentA.VersionRef(),
		Ordinal:  0,
		Span:     [2]int{0, 5},
	}
	evidence := chunk.EvidenceRef()
	evidence.Document = documentB.VersionRef()
	entity := Entity{
		Metadata:   testMetadata(t, scope, protocol.ResourceEntity, "entity:a", "entity", "source-v2", "content-entity-v2", "projection-v2", "", "entity:a"),
		Name:       "A",
		EntityType: "Topic",
		Provenance: Provenance{
			DerivationMode: protocol.DerivationAnySupport,
			Supports: []Support{{
				SupportID: "support-a-v2",
				Evidence:  []EvidenceRef{evidence},
				Complete:  true,
			}},
		},
	}

	if err := (Catalog{
		Documents: []Document{documentA, documentB},
		Chunks:    []Chunk{chunk},
		Entities:  []Entity{entity},
	}).Validate(); err == nil {
		t.Fatal("catalog accepted chunk evidence attributed to another document")
	}
}

func TestCatalogRejectsClaimEvidenceAttributedToAnotherDocument(t *testing.T) {
	scope := testScope()
	snapshot := testSnapshot(t, scope, "source-v2", "sources/a.md", "sources/b.md")
	documentA := Document{
		Metadata: testMetadata(t, scope, protocol.ResourceDocument, "sources/a.md", "document-a", "source-v2", "content-a-v2", "projection-v2", "", "doc:a"),
		Snapshot: snapshot.Ref(), Path: "sources/a.md",
	}
	documentB := Document{
		Metadata: testMetadata(t, scope, protocol.ResourceDocument, "sources/b.md", "document-b", "source-v2", "content-b-v2", "projection-v2", "", "doc:b"),
		Snapshot: snapshot.Ref(), Path: "sources/b.md",
	}
	claim := Claim{
		Metadata:       testMetadata(t, scope, protocol.ResourceClaim, "claim:a", "claim", "source-v2", "content-claim-v2", "projection-v2", "", "claim:a"),
		BindingState:   ClaimBindingUnbound,
		SourceDocument: documentA.VersionRef(),
		Text:           "claim from document A",
		Provenance: Provenance{DerivationMode: protocol.DerivationAnySupport, Supports: []Support{{
			SupportID: "support-a", Evidence: []EvidenceRef{documentA.EvidenceRef()}, Complete: true,
		}}},
	}
	artifact := DerivedArtifact{
		Metadata: testMetadata(t, scope, protocol.ResourceDerivedArtifact, "artifact:a", "artifact", "source-v2", "content-artifact-v2", "projection-v2", "", "artifact:a"),
		Kind:     "summary",
		Provenance: Provenance{DerivationMode: protocol.DerivationAnySupport, Supports: []Support{{
			SupportID: "support-claim", Evidence: []EvidenceRef{{
				ResourceID: claim.Metadata.ResourceID, Type: claim.Metadata.Type,
				Versions: claim.Metadata.Versions, Document: documentB.VersionRef(),
			}}, Complete: true,
		}}},
	}

	if err := (Catalog{
		Documents: []Document{documentA, documentB}, Claims: []Claim{claim},
		DerivedArtifacts: []DerivedArtifact{artifact},
	}).Validate(); err == nil {
		t.Fatal("catalog accepted claim evidence attributed to another document")
	}
}

func TestCatalogRejectsChunkWithUnresolvedDocument(t *testing.T) {
	scope := testScope()
	snapshot := testSnapshot(t, scope, "source-v2", "sources/a.md")
	document := Document{
		Metadata: testMetadata(t, scope, protocol.ResourceDocument, "sources/a.md", "document", "source-v2", "content-doc-v2", "projection-v2", "", "doc:a"),
		Snapshot: snapshot.Ref(),
		Path:     "sources/a.md",
	}
	chunk := Chunk{
		Metadata: testMetadata(t, scope, protocol.ResourceChunk, "sources/a.md#chunk:0", "chunk", "source-v2", "content-chunk-v2", "projection-v2", document.Metadata.ResourceID, document.Metadata.AuthorizationObject),
		Document: document.VersionRef(),
		Ordinal:  0,
		Span:     [2]int{0, 5},
	}

	if err := (Catalog{Chunks: []Chunk{chunk}}).Validate(); err == nil {
		t.Fatal("catalog accepted a chunk whose document is absent")
	}
}

func TestProjectionRejectsResourceFromAnotherSourceVersion(t *testing.T) {
	scope := testScope()
	snapshot := testSnapshot(t, scope, "source-v2", "sources/a.md")
	resource := published(testMetadata(t, scope, protocol.ResourceDocument, "sources/a.md", "a", "source-v1", "content-v1", "projection-v2", "", "doc:a"))
	if _, err := NewProjection(scope, "projection-v2", snapshot.Ref(), StatePublished, []ResourceMetadata{resource}); err == nil {
		t.Fatal("projection accepted a resource from another source version")
	}
}

func TestProjectionValidatesServingChunkAuthorizationBoundary(t *testing.T) {
	scope := testScope()
	snapshot := testSnapshot(t, scope, "source-v2", "sources/a.md")
	document := published(testMetadata(t, scope, protocol.ResourceDocument, "sources/a.md", "document", "source-v2", "content-doc-v2", "projection-v2", "", "doc:a"))
	chunk := published(testMetadata(t, scope, protocol.ResourceChunk, "sources/a.md#chunk:0", "chunk", "source-v2", "content-chunk-v2", "projection-v2", document.ResourceID, document.AuthorizationObject))

	if _, err := NewProjection(scope, "projection-v2", snapshot.Ref(), StatePublished, []ResourceMetadata{document, chunk}); err != nil {
		t.Fatalf("valid serving chunk boundary: %v", err)
	}

	tests := []struct {
		name      string
		resources []ResourceMetadata
	}{
		{name: "missing parent", resources: []ResourceMetadata{chunk}},
		{name: "authorization object mismatch", resources: []ResourceMetadata{document, func() ResourceMetadata {
			mismatched := chunk
			mismatched.AuthorizationObject = "document:other"
			return mismatched
		}()}},
		{name: "acl version mismatch", resources: []ResourceMetadata{document, func() ResourceMetadata {
			mismatched := chunk
			mismatched.Versions.ACL = "acl-v2"
			return mismatched
		}()}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := NewProjection(scope, "projection-v2", snapshot.Ref(), StatePublished, test.resources); err == nil {
				t.Fatal("projection accepted an invalid serving chunk authorization boundary")
			}
		})
	}
}

func TestCatalogRejectsSelfReferentialAndCyclicProvenance(t *testing.T) {
	scope := testScope()
	snapshot := testSnapshot(t, scope, "source-v2", "sources/a.md")
	document := Document{
		Metadata: testMetadata(t, scope, protocol.ResourceDocument, "sources/a.md", "sources/a.md:source-v2", "source-v2", "content-doc-v2", "projection-v2", "", "document:sources/a.md"),
		Snapshot: snapshot.Ref(),
		Path:     "sources/a.md",
	}
	artifactA := DerivedArtifact{
		Metadata: testMetadata(t, scope, protocol.ResourceDerivedArtifact, "artifact:a", "artifact-a", "source-v2", "content-artifact-a-v2", "projection-v2", "", "artifact:a"),
		Kind:     "summary",
	}
	artifactB := DerivedArtifact{
		Metadata: testMetadata(t, scope, protocol.ResourceDerivedArtifact, "artifact:b", "artifact-b", "source-v2", "content-artifact-b-v2", "projection-v2", "", "artifact:b"),
		Kind:     "summary",
	}
	evidenceFor := func(metadata ResourceMetadata) EvidenceRef {
		return EvidenceRef{
			ResourceID: metadata.ResourceID,
			Type:       metadata.Type,
			Versions:   metadata.Versions,
			Document:   document.VersionRef(),
		}
	}
	provenanceFor := func(evidence EvidenceRef) Provenance {
		return Provenance{
			DerivationMode: protocol.DerivationAllRequired,
			Supports: []Support{{
				SupportID: "support-1",
				Evidence:  []EvidenceRef{evidence},
				Complete:  true,
			}},
		}
	}

	self := artifactA
	self.Provenance = provenanceFor(evidenceFor(self.Metadata))
	if err := (Catalog{Documents: []Document{document}, DerivedArtifacts: []DerivedArtifact{self}}).Validate(); err == nil {
		t.Fatal("catalog accepted self-referential provenance")
	}

	artifactA.Provenance = provenanceFor(evidenceFor(artifactB.Metadata))
	artifactB.Provenance = provenanceFor(evidenceFor(artifactA.Metadata))
	if err := (Catalog{
		Documents:        []Document{document},
		DerivedArtifacts: []DerivedArtifact{artifactA, artifactB},
	}).Validate(); err == nil {
		t.Fatal("catalog accepted a derived-resource provenance cycle")
	}
}

func TestDerivedArtifactSecurityMaterializesGroupedSupports(t *testing.T) {
	scope := testScope()
	snapshot := testSnapshot(t, scope, "source-v1", "sources/a.md", "sources/b.md")
	documentA := Document{
		Metadata: testMetadata(t, scope, protocol.ResourceDocument, "sources/a.md", "document-a", "source-v1", "content-a-v1", "projection-v1", "", "doc:a"),
		Snapshot: snapshot.Ref(), Path: "sources/a.md",
	}
	documentB := Document{
		Metadata: testMetadata(t, scope, protocol.ResourceDocument, "sources/b.md", "document-b", "source-v1", "content-b-v1", "projection-v1", "", "doc:b"),
		Snapshot: snapshot.Ref(), Path: "sources/b.md",
	}
	artifact := DerivedArtifact{
		Metadata: testMetadata(t, scope, protocol.ResourceDerivedArtifact, "artifact:summary", "artifact", "source-v1", "content-artifact-v1", "projection-v1", "", "artifact:summary"),
		Kind:     "summary",
		Provenance: Provenance{DerivationMode: protocol.DerivationAnySupport, Supports: []Support{
			{SupportID: "support-b", Evidence: []EvidenceRef{documentB.EvidenceRef()}, Complete: true},
			{SupportID: "support-a", Evidence: []EvidenceRef{documentA.EvidenceRef()}, Complete: true},
		}},
	}
	materializeDerivedArtifactSecurity(t, &artifact, documentA.Metadata, documentB.Metadata)
	catalog, err := (Catalog{
		Documents: []Document{documentB, documentA}, DerivedArtifacts: []DerivedArtifact{artifact},
	}).Canonical()
	if err != nil {
		t.Fatal(err)
	}
	record := catalog.DerivedArtifacts[0].Metadata.DerivedArtifactSecurity
	if record == nil || record.DerivationMode != protocol.DerivationAnySupport ||
		len(record.Supports) != 2 || record.Supports[0].SupportID != "support-a" ||
		record.Supports[1].SupportID != "support-b" {
		t.Fatalf("grouped security record was not materialized canonically: %+v", record)
	}
	resources, err := catalog.ResourceMetadata()
	if err != nil {
		t.Fatal(err)
	}
	for i := range resources {
		resources[i] = published(resources[i])
	}
	projection := testProjection(t, scope, "projection-v1", snapshot.Ref(), resources)
	if !projection.IsServing(artifact.Metadata.ResourceID) {
		t.Fatal("valid materialized derived artifact is not serving")
	}

	drifted := append([]ResourceMetadata(nil), resources...)
	for i := range drifted {
		if drifted[i].ResourceID != artifact.Metadata.ResourceID {
			continue
		}
		recordCopy := *drifted[i].DerivedArtifactSecurity
		recordCopy.Supports = append([]protocol.DerivedArtifactSupportGroup(nil), recordCopy.Supports...)
		recordCopy.Supports[0].Resources = append(
			[]protocol.DerivedArtifactResourceIdentity(nil), recordCopy.Supports[0].Resources...,
		)
		recordCopy.Supports[0].Resources[0].Versions.Content = "content-drifted"
		drifted[i].DerivedArtifactSecurity = &recordCopy
	}
	if _, err := NewProjection(scope, "projection-v1", snapshot.Ref(), StatePublished, drifted); err == nil {
		t.Fatal("projection accepted a derived support identity with version drift")
	}

	nonDerived := documentA.Metadata
	nonDerived.DerivedArtifactSecurity = record
	if err := nonDerived.Validate(); err == nil {
		t.Fatal("non-derived resource accepted a derived artifact security record")
	}
}

func TestProjectionAllowsAllRequiredIncompleteSupportGroup(t *testing.T) {
	scope := testScope()
	snapshot := testSnapshot(t, scope, "source-v1", "sources/a.md")
	document := Document{
		Metadata: testMetadata(t, scope, protocol.ResourceDocument, "sources/a.md", "document", "source-v1", "content-v1", "projection-v1", "", "doc:a"),
		Snapshot: snapshot.Ref(), Path: "sources/a.md",
	}
	artifact := DerivedArtifact{
		Metadata: testMetadata(t, scope, protocol.ResourceDerivedArtifact, "artifact:summary", "artifact", "source-v1", "content-artifact-v1", "projection-v1", "", "artifact:summary"),
		Kind:     "summary",
		Provenance: Provenance{DerivationMode: protocol.DerivationAllRequired, Supports: []Support{{
			SupportID: "required-document", Evidence: []EvidenceRef{document.EvidenceRef()}, Complete: false,
		}}},
	}
	materializeDerivedArtifactSecurity(t, &artifact, document.Metadata)
	resources, err := (Catalog{Documents: []Document{document}, DerivedArtifacts: []DerivedArtifact{artifact}}).ResourceMetadata()
	if err != nil {
		t.Fatal(err)
	}
	for index := range resources {
		resources[index] = published(resources[index])
	}
	projection := testProjection(t, scope, "projection-v1", snapshot.Ref(), resources)
	if !projection.IsServing(artifact.Metadata.ResourceID) {
		t.Fatal("all_required artifact with a partial required group was not serving")
	}
}

func TestDerivedArtifactSecurityComparisonIgnoresIndependentCanonicalOrdering(t *testing.T) {
	versions := protocol.ResourceVersions{
		Source: "source-v1", Content: "content-v1", ACL: "acl-v1",
		Index: "index-v1", Graph: "graph-v1", Projection: "projection-v1",
	}
	firstID := protocol.ResourceID("res_00000000000000000000000000000001")
	secondID := protocol.ResourceID("res_00000000000000000000000000000002")
	provenance := Provenance{DerivationMode: protocol.DerivationAllRequired, Supports: []Support{{
		SupportID: "support", Complete: true, Evidence: []EvidenceRef{
			{ResourceID: secondID, Type: protocol.ResourceDocument, Versions: versions},
			{ResourceID: firstID, Type: protocol.ResourceDocument, Versions: versions},
		},
	}}}
	record := protocol.DerivedArtifactSecurityRecord{
		Kind: "summary", DerivationMode: protocol.DerivationAllRequired,
		Supports: []protocol.DerivedArtifactSupportGroup{{
			SupportID: "support", Complete: true, Resources: []protocol.DerivedArtifactResourceIdentity{
				{ResourceID: firstID, Type: protocol.ResourceDocument, Versions: versions},
				{ResourceID: secondID, Type: protocol.ResourceDocument, Versions: versions},
			},
		}},
	}
	if err := validateDerivedArtifactRecordProvenance(
		DerivedArtifact{Kind: "summary"}, provenance, record,
	); err != nil {
		t.Fatalf("equivalent support resources depended on canonical ordering: %v", err)
	}
}

func TestPublishedProjectionRejectsServingResourceWithTerminalDependency(t *testing.T) {
	scope := testScope()
	snapshot := testSnapshot(t, scope, "source-v1", "sources/a.md")
	document := published(testMetadata(
		t, scope, protocol.ResourceDocument, "sources/a.md", "document", "source-v1",
		"content-document-v1", "projection-v1", "", "doc:a",
	))
	document.ServingState = StateRevoked
	entity := published(testMetadata(
		t, scope, protocol.ResourceEntity, "entity:a", "entity", "source-v1",
		"content-entity-v1", "projection-v1", "", "entity:a",
	))
	entity.Dependencies = []protocol.ResourceID{document.ResourceID}

	if _, err := NewProjection(
		scope, "projection-v1", snapshot.Ref(), StatePublished, []ResourceMetadata{document, entity},
	); err == nil {
		t.Fatal("published projection accepted a serving resource with a terminal dependency")
	}
}

func TestCatalogRejectsEntitySupportWithoutDocumentOrChunkEvidence(t *testing.T) {
	scope := testScope()
	snapshot := testSnapshot(t, scope, "source-v1", "sources/a.md")
	document := Document{
		Metadata: testMetadata(t, scope, protocol.ResourceDocument, "sources/a.md", "document", "source-v1", "content-document-v1", "projection-v1", "", "doc:a"),
		Snapshot: snapshot.Ref(), Path: "sources/a.md",
	}
	provenance := func(supportID string, evidence ...EvidenceRef) Provenance {
		return Provenance{DerivationMode: protocol.DerivationAnySupport, Supports: []Support{{
			SupportID: supportID, Evidence: evidence, Complete: true,
		}}}
	}
	grounded := Entity{
		Metadata: testMetadata(t, scope, protocol.ResourceEntity, "entity:grounded", "grounded", "source-v1", "content-grounded-v1", "projection-v1", "", "entity:grounded"),
		Name:     "Grounded", EntityType: "Topic", Provenance: provenance("support-document", document.EvidenceRef()),
	}
	ungrounded := Entity{
		Metadata: testMetadata(t, scope, protocol.ResourceEntity, "entity:ungrounded", "ungrounded", "source-v1", "content-ungrounded-v1", "projection-v1", "", "entity:ungrounded"),
		Name:     "Ungrounded", EntityType: "Topic", Provenance: provenance("support-entity", EvidenceRef{
			ResourceID: grounded.Metadata.ResourceID, Type: grounded.Metadata.Type,
			Versions: grounded.Metadata.Versions, Document: document.VersionRef(),
		}),
	}

	if err := (Catalog{Documents: []Document{document}, Entities: []Entity{grounded, ungrounded}}).Validate(); err == nil {
		t.Fatal("catalog accepted entity provenance without direct document or chunk evidence")
	}
}

func TestResourceMetadataDependenciesAreBackwardCompatibleJSON(t *testing.T) {
	metadata := testMetadata(t, testScope(), protocol.ResourceDocument, "sources/a.md", "document", "source-v1", "content-v1", "projection-v1", "", "doc:a")
	data, err := json.Marshal(metadata)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), `"dependencies"`) {
		t.Fatalf("empty dependencies should remain omitted: %s", data)
	}
	var decoded ResourceMetadata
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	if err := decoded.Validate(); err != nil {
		t.Fatalf("legacy metadata without dependencies is invalid: %v", err)
	}
	if len(decoded.Dependencies) != 0 {
		t.Fatalf("legacy metadata gained dependencies: %+v", decoded.Dependencies)
	}
}

func materializeDerivedArtifactSecurity(
	t *testing.T,
	artifact *DerivedArtifact,
	resources ...ResourceMetadata,
) {
	t.Helper()
	byID := make(map[protocol.ResourceID]ResourceMetadata, len(resources))
	for _, resource := range resources {
		byID[resource.ResourceID] = resource
	}
	artifact.Provenance = artifact.EffectiveProvenance().normalized()
	supports := make([]protocol.DerivedArtifactSupportGroup, 0, len(artifact.Provenance.Supports))
	for _, support := range artifact.Provenance.Supports {
		group := protocol.DerivedArtifactSupportGroup{
			SupportID: support.SupportID, Complete: support.Complete,
			Resources: make([]protocol.DerivedArtifactResourceIdentity, 0, len(support.Evidence)),
		}
		for _, evidence := range support.Evidence {
			resource, ok := byID[evidence.ResourceID]
			if !ok {
				t.Fatalf("missing security support resource %s", evidence.ResourceID)
			}
			group.Resources = append(group.Resources, derivedArtifactResourceIdentity(resource))
		}
		supports = append(supports, group)
	}
	auth := protocol.AuthorizationContext{
		Version:  protocol.SecurityContractVersion,
		TenantID: artifact.Metadata.Scope.TenantID, KnowledgeBaseID: artifact.Metadata.Scope.KnowledgeBaseID,
		PrincipalID: "user:test", SessionID: "session-test", RequestID: "request-test",
		AuthorizationModelID: "model-v1", IdentityWatermark: "identity-v1",
		ACLWatermark: "acl-watermark-v1", Consistency: protocol.ConsistencyHigherConsistency,
	}
	record, err := protocol.NewDerivedArtifactSecurityRecord(
		artifact.Kind, artifact.EffectiveProvenance().DerivationMode,
		derivedArtifactResourceIdentity(artifact.Metadata), supports,
		artifact.Metadata.SecurityDomain, auth,
	)
	if err != nil {
		t.Fatal(err)
	}
	artifact.Metadata.DerivedArtifactSecurity = &record
}

func testScope() Scope {
	return Scope{TenantID: "tenant-local", KnowledgeBaseID: "kb-default"}
}

func testSnapshotDocument(sourceKey, sourceVersion, content string) SourceDocumentSnapshot {
	return SourceDocumentSnapshot{
		SourceKey: sourceKey, SourceVersion: sourceVersion,
		ContentDigest: protocol.NewContentDigest(content), ACLVersion: "acl-v1",
		AuthorizationObject: "document:" + sourceKey, Sensitivity: SensitivityInternal,
		SecurityDomain: "repo:knote",
	}
}

func testSnapshot(t *testing.T, scope Scope, version string, sourceKeys ...string) SourceSnapshot {
	t.Helper()
	documents := make([]SourceDocumentSnapshot, len(sourceKeys))
	for i, sourceKey := range sourceKeys {
		documents[i] = testSnapshotDocument(sourceKey, version, sourceKey+":"+version)
	}
	snapshot, err := NewSourceSnapshot(scope, "git", version, "repo:knote", documents)
	if err != nil {
		t.Fatal(err)
	}
	return snapshot
}

func testVersions(source, content, projection string) protocol.ResourceVersions {
	return protocol.ResourceVersions{
		Source: source, Content: content, ACL: "acl-v1", Index: "index-v1",
		Graph: "graph-v1", Projection: projection,
	}
}

func testMetadata(
	t *testing.T,
	scope Scope,
	resourceType protocol.ResourceType,
	sourceKey string,
	content string,
	sourceVersion string,
	contentVersion string,
	projectionVersion string,
	authorizationResourceID protocol.ResourceID,
	authorizationObject string,
) ResourceMetadata {
	t.Helper()
	metadata, err := NewResourceMetadata(
		scope, resourceType, sourceKey, authorizationObject, authorizationResourceID,
		protocol.NewContentDigest(content), testVersions(sourceVersion, contentVersion, projectionVersion),
		SensitivityInternal, "repo:knote",
	)
	if err != nil {
		t.Fatal(err)
	}
	return metadata
}

func published(metadata ResourceMetadata) ResourceMetadata {
	metadata.ServingState = StatePublished
	metadata.ProjectionStatus = SucceededProjectionStatus()
	return metadata
}

func testProjection(
	t *testing.T,
	scope Scope,
	version string,
	snapshot SourceSnapshotRef,
	resources []ResourceMetadata,
) Projection {
	t.Helper()
	projection, err := NewProjection(scope, version, snapshot, StatePublished, resources)
	if err != nil {
		t.Fatal(err)
	}
	return projection
}
