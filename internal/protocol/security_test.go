package protocol

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestAuthorizationContextRoundTripAndValidation(t *testing.T) {
	auth := testAuthorizationContext()
	if err := auth.Validate(); err != nil {
		t.Fatalf("validate context: %v", err)
	}
	data, err := json.Marshal(auth)
	if err != nil {
		t.Fatalf("marshal context: %v", err)
	}
	for _, field := range []string{"tenant_id", "principal_id", "authorization_model_id", "acl_watermark"} {
		if !strings.Contains(string(data), `"`+field+`"`) {
			t.Fatalf("serialized context missing %s: %s", field, data)
		}
	}
	var decoded AuthorizationContext
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("unmarshal context: %v", err)
	}
	if decoded != auth {
		t.Fatalf("round trip mismatch:\nwant %#v\n got %#v", auth, decoded)
	}

	invalid := auth
	invalid.Version = "v2"
	if err := invalid.Validate(); err == nil {
		t.Fatal("unsupported context version should fail")
	}
	invalid = auth
	invalid.Consistency = "eventual"
	if err := invalid.Validate(); err == nil {
		t.Fatal("unsupported consistency should fail")
	}
	invalid = auth
	invalid.RequestID = ""
	if err := invalid.Validate(); err == nil {
		t.Fatal("missing request id should fail")
	}
}

func TestAuthorizationContextRequiresEverySecurityBinding(t *testing.T) {
	auth := testAuthorizationContext()
	tests := map[string]func(*AuthorizationContext){
		"version":                 func(value *AuthorizationContext) { value.Version = "" },
		"tenant":                  func(value *AuthorizationContext) { value.TenantID = "" },
		"knowledge base":          func(value *AuthorizationContext) { value.KnowledgeBaseID = "" },
		"principal":               func(value *AuthorizationContext) { value.PrincipalID = "" },
		"session":                 func(value *AuthorizationContext) { value.SessionID = "" },
		"request":                 func(value *AuthorizationContext) { value.RequestID = "" },
		"authorization model":     func(value *AuthorizationContext) { value.AuthorizationModelID = "" },
		"identity watermark":      func(value *AuthorizationContext) { value.IdentityWatermark = "" },
		"authorization watermark": func(value *AuthorizationContext) { value.ACLWatermark = "" },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			invalid := auth
			mutate(&invalid)
			if err := invalid.Validate(); err == nil {
				t.Fatalf("missing %s should fail", name)
			}
		})
	}
}

func TestStableResourceIDIgnoresMutableVersions(t *testing.T) {
	id, err := NewStableResourceID("local", "default", ResourceDocument, "sources/intro.md")
	if err != nil {
		t.Fatalf("stable resource id: %v", err)
	}
	if err := id.Validate(); err != nil {
		t.Fatalf("validate resource id: %v", err)
	}
	handleA := testResourceHandle(t, id)
	handleB := handleA
	handleB.Versions = ResourceVersions{
		Source: "source-v2", Content: "content-v2", ACL: "acl-v2",
		Index: "index-v2", Graph: "graph-v2", Projection: "projection-v2",
	}
	if handleA.ResourceID != handleB.ResourceID {
		t.Fatal("resource identity changed with mutable versions")
	}
	other, err := NewStableResourceID("local", "default", ResourceDocument, "sources/other.md")
	if err != nil {
		t.Fatalf("second stable resource id: %v", err)
	}
	if other == id {
		t.Fatal("different source keys produced the same resource id")
	}
}

func TestContentDigestBindsCanonicalContent(t *testing.T) {
	digest := NewContentDigest("authorized content")
	if err := digest.Validate(); err != nil {
		t.Fatalf("validate content digest: %v", err)
	}
	if digest == NewContentDigest("denied content") {
		t.Fatal("different content produced the same digest")
	}
	if err := ContentDigest("sha256:not-a-digest").Validate(); err == nil {
		t.Fatal("malformed content digest should fail")
	}
}

func TestResourceHandleValidatesAuthorizationScope(t *testing.T) {
	auth := testAuthorizationContext()
	id, err := NewStableResourceID(auth.TenantID, auth.KnowledgeBaseID, ResourceDocument, "sources/intro.md")
	if err != nil {
		t.Fatal(err)
	}
	resource := testResourceHandle(t, id)
	if err := resource.ValidateFor(auth); err != nil {
		t.Fatalf("validate scoped resource: %v", err)
	}

	crossTenant := resource
	crossTenant.TenantID = "other-tenant"
	if err := crossTenant.ValidateFor(auth); err == nil {
		t.Fatal("cross-tenant resource should fail")
	}
	crossKnowledgeBase := resource
	crossKnowledgeBase.KnowledgeBaseID = "other-kb"
	if err := crossKnowledgeBase.ValidateFor(auth); err == nil {
		t.Fatal("cross-knowledge-base resource should fail")
	}
	staleACL := resource
	staleACL.Versions.ACL = "acl-v0"
	if err := staleACL.ValidateFor(auth); err == nil {
		t.Fatal("resource from a stale ACL revision should fail")
	}
	invalidAuth := auth
	invalidAuth.RequestID = ""
	if err := resource.ValidateFor(invalidAuth); err == nil {
		t.Fatal("resource validation with an incomplete authorization context should fail")
	}
}

func TestProvenanceSemantics(t *testing.T) {
	id, err := NewStableResourceID("local", "default", ResourceDocument, "sources/intro.md")
	if err != nil {
		t.Fatal(err)
	}
	support := ProvenanceSupport{
		SupportID: "support-1", Resource: testResourceHandle(t, id),
		Evidence: []ResourceHandle{testResourceHandle(t, id)}, Complete: true,
	}
	if err := ValidateProvenance(DerivationAnySupport, []ProvenanceSupport{support}); err != nil {
		t.Fatalf("valid any-support provenance: %v", err)
	}
	incomplete := support
	incomplete.Complete = false
	if err := ValidateProvenance(DerivationAnySupport, []ProvenanceSupport{incomplete}); err == nil {
		t.Fatal("incomplete any-support provenance should fail")
	}
	if err := ValidateProvenance(DerivationAllRequired, []ProvenanceSupport{incomplete}); err != nil {
		t.Fatalf("partial supports may combine under all-required: %v", err)
	}
	if err := ValidateProvenance(DerivationAllRequired, nil); err == nil {
		t.Fatal("empty provenance should fail")
	}
}

func TestAuthorizationDecisionFailsClosed(t *testing.T) {
	id, err := NewStableResourceID("local", "default", ResourceDocument, "sources/intro.md")
	if err != nil {
		t.Fatal(err)
	}
	decision := testDecision(t, id)
	if !decision.Authorized() {
		t.Fatal("allow decision should authorize")
	}
	decision.Outcome = DecisionDeny
	if decision.Authorized() {
		t.Fatal("deny decision authorized")
	}
	decision.Outcome = DecisionIndeterminate
	if decision.Authorized() {
		t.Fatal("indeterminate decision authorized")
	}
	if err := decision.Validate(); err != nil {
		t.Fatalf("indeterminate is a valid fail-closed outcome: %v", err)
	}
	decision.CheckedAt = time.Time{}
	if err := decision.Validate(); err == nil {
		t.Fatal("decision without checked_at should fail validation")
	}
}

func TestAuthorizationDecisionValidatesContextBinding(t *testing.T) {
	auth := testAuthorizationContext()
	id, err := NewStableResourceID(auth.TenantID, auth.KnowledgeBaseID, ResourceDocument, "sources/intro.md")
	if err != nil {
		t.Fatal(err)
	}
	decision := testDecision(t, id)
	if err := decision.ValidateFor(auth); err != nil {
		t.Fatalf("validate context-bound decision: %v", err)
	}

	tests := map[string]func(*AuthorizationDecision){
		"request":             func(value *AuthorizationDecision) { value.RequestID = "other-request" },
		"session":             func(value *AuthorizationDecision) { value.SessionID = "other-session" },
		"principal":           func(value *AuthorizationDecision) { value.PrincipalID = "other-user" },
		"agent":               func(value *AuthorizationDecision) { value.AgentID = "other-agent" },
		"task":                func(value *AuthorizationDecision) { value.TaskID = "other-task" },
		"authorization model": func(value *AuthorizationDecision) { value.AuthorizationModelID = "model-v0" },
		"identity watermark":  func(value *AuthorizationDecision) { value.IdentityWatermark = "identity-v0" },
		"acl watermark":       func(value *AuthorizationDecision) { value.ACLWatermark = "acl-v0" },
		"consistency":         func(value *AuthorizationDecision) { value.Consistency = ConsistencyMinimizeLatency },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			stale := decision
			mutate(&stale)
			if err := stale.ValidateFor(auth); err == nil {
				t.Fatalf("decision with a stale %s binding should fail", name)
			}
		})
	}

	crossScope := decision
	crossScope.Resource.TenantID = "other-tenant"
	crossScope.AuthorizationResource = crossScope.Resource
	if err := crossScope.ValidateFor(auth); err == nil {
		t.Fatal("cross-scope decision should fail")
	}
}

func TestChunkAuthorizationUsesParentDocumentBoundary(t *testing.T) {
	documentID, err := NewStableResourceID("local", "default", ResourceDocument, "sources/intro.md")
	if err != nil {
		t.Fatal(err)
	}
	chunkID, err := NewStableResourceID("local", "default", ResourceChunk, "sources/intro.md#chunk-1")
	if err != nil {
		t.Fatal(err)
	}
	document := testResourceHandle(t, documentID)
	chunk := testResourceHandle(t, chunkID)
	chunk.Type = ResourceChunk
	chunk.AuthorizationID = document.AuthorizationID
	chunk.AuthorizationResourceID = document.ResourceID

	decision := testDecision(t, chunkID)
	decision.Resource = chunk
	decision.AuthorizationResource = document
	if err := decision.Validate(); err != nil {
		t.Fatalf("valid inherited document authorization: %v", err)
	}

	chunkScoped := decision
	chunkScoped.AuthorizationResource = chunk
	if err := chunkScoped.Validate(); err == nil {
		t.Fatal("chunk-scoped authorization should fail")
	}

	otherDocumentID, err := NewStableResourceID("local", "default", ResourceDocument, "sources/other.md")
	if err != nil {
		t.Fatal(err)
	}
	wrongParent := decision
	wrongParent.AuthorizationResource = testResourceHandle(t, otherDocumentID)
	wrongParent.AuthorizationResource.AuthorizationID = document.AuthorizationID
	if err := wrongParent.Validate(); err == nil {
		t.Fatal("authorization through a forged document with the same authorization object should fail")
	}

	selfBound := decision
	selfBound.Resource.AuthorizationResourceID = selfBound.Resource.ResourceID
	selfBound.AuthorizationResource = testResourceHandle(t, chunkID)
	selfBound.AuthorizationResource.AuthorizationID = selfBound.Resource.AuthorizationID
	if err := selfBound.Validate(); err == nil {
		t.Fatal("chunk authorization through a forged document sharing the chunk id should fail")
	}

	staleACL := decision
	staleACL.AuthorizationResource.Versions.ACL = "acl-v0"
	if err := staleACL.Validate(); err == nil {
		t.Fatal("chunk authorization through a parent with a different ACL version should fail")
	}
}

func TestEvidencePackageBinding(t *testing.T) {
	auth := testAuthorizationContext()
	id, err := NewStableResourceID("local", "default", ResourceDocument, "sources/intro.md")
	if err != nil {
		t.Fatal(err)
	}
	resource := testResourceHandle(t, id)
	fingerprint, err := NewVisibilityFingerprint(auth, resource.Versions.Projection)
	if err != nil {
		t.Fatalf("visibility fingerprint: %v", err)
	}
	support := ProvenanceSupport{
		SupportID: "support-1", Resource: resource,
		Evidence: []ResourceHandle{resource}, Complete: true,
	}
	pkg := EvidencePackage{
		Version:               SecurityContractVersion,
		TenantID:              auth.TenantID,
		KnowledgeBaseID:       auth.KnowledgeBaseID,
		PrincipalID:           auth.PrincipalID,
		SessionID:             auth.SessionID,
		RequestID:             auth.RequestID,
		AgentID:               auth.AgentID,
		TaskID:                auth.TaskID,
		AuthorizationModelID:  auth.AuthorizationModelID,
		IdentityWatermark:     auth.IdentityWatermark,
		ACLWatermark:          auth.ACLWatermark,
		Consistency:           auth.Consistency,
		ProjectionVersion:     resource.Versions.Projection,
		VisibilityFingerprint: fingerprint,
		Items: []EvidenceItem{{
			Resource: resource, Content: "authorized content", Derivation: DerivationAnySupport,
			Supports: []ProvenanceSupport{support}, Citation: Citation{Handle: "citation-1", Resource: resource},
		}},
		Decisions: []AuthorizationDecision{testDecision(t, id)},
	}
	if err := pkg.ValidateFor(auth); err != nil {
		t.Fatalf("valid evidence package: %v", err)
	}

	mismatched := pkg
	mismatched.PrincipalID = "another-user"
	if err := mismatched.ValidateFor(auth); err == nil {
		t.Fatal("principal mismatch should fail")
	}
	mismatched = pkg
	mismatched.VisibilityFingerprint = "vis_00000000000000000000000000000000"
	if err := mismatched.ValidateFor(auth); err == nil {
		t.Fatal("visibility fingerprint mismatch should fail")
	}
	mismatched = pkg
	mismatched.Decisions = append([]AuthorizationDecision(nil), pkg.Decisions...)
	mismatched.Decisions[0].RequestID = "another-request"
	if err := mismatched.ValidateFor(auth); err == nil {
		t.Fatal("decision from another request should fail")
	}
	mismatched = pkg
	mismatched.Decisions = append([]AuthorizationDecision(nil), pkg.Decisions...)
	mismatched.Decisions[0].SessionID = "another-session"
	if err := mismatched.ValidateFor(auth); err == nil {
		t.Fatal("decision from another session should fail")
	}
	mismatched = pkg
	mismatched.Decisions = append([]AuthorizationDecision(nil), pkg.Decisions...)
	mismatched.Decisions[0].AgentID = "another-agent"
	if err := mismatched.ValidateFor(auth); err == nil {
		t.Fatal("decision from another agent scope should fail")
	}
	mismatched = pkg
	mismatched.Decisions = append([]AuthorizationDecision(nil), pkg.Decisions...)
	mismatched.Decisions[0].TaskID = "another-task"
	if err := mismatched.ValidateFor(auth); err == nil {
		t.Fatal("decision from another task scope should fail")
	}
	mismatched = pkg
	mismatched.Decisions = append([]AuthorizationDecision(nil), pkg.Decisions...)
	mismatched.Decisions[0].PrincipalID = "another-user"
	if err := mismatched.ValidateFor(auth); err == nil {
		t.Fatal("decision for another principal should fail")
	}
	mismatched = pkg
	mismatched.Decisions = append([]AuthorizationDecision(nil), pkg.Decisions...)
	mismatched.Decisions[0].IdentityWatermark = "identity-v0"
	if err := mismatched.ValidateFor(auth); err == nil {
		t.Fatal("decision from another identity watermark should fail")
	}
	mismatched = pkg
	mismatched.Decisions = append([]AuthorizationDecision(nil), pkg.Decisions...)
	mismatched.Decisions[0].Consistency = ConsistencyMinimizeLatency
	if err := mismatched.ValidateFor(auth); err == nil {
		t.Fatal("decision from another consistency boundary should fail")
	}
	mismatched = pkg
	mismatched.Decisions = append([]AuthorizationDecision(nil), pkg.Decisions...)
	mismatched.Decisions[0].Relation = "can_edit"
	if err := mismatched.ValidateFor(auth); err == nil {
		t.Fatal("non-read allow decision should fail")
	}
	mismatched = pkg
	mismatched.Items = append([]EvidenceItem(nil), pkg.Items...)
	mismatched.Items[0].Supports = append([]ProvenanceSupport(nil), pkg.Items[0].Supports...)
	unauthorizedID, err := NewStableResourceID("local", "default", ResourceDocument, "sources/private.md")
	if err != nil {
		t.Fatal(err)
	}
	mismatched.Items[0].Supports[0].Evidence = []ResourceHandle{testResourceHandle(t, unauthorizedID)}
	if err := mismatched.ValidateFor(auth); err == nil {
		t.Fatal("unauthorized provenance evidence should fail")
	}
	mismatched = pkg
	mismatched.Items = append([]EvidenceItem(nil), pkg.Items...)
	mismatched.Items[0].Supports = append([]ProvenanceSupport(nil), pkg.Items[0].Supports...)
	mismatched.Items[0].Supports[0].Resource.Versions.Content = "content-v0"
	if err := mismatched.ValidateFor(auth); err == nil {
		t.Fatal("provenance from another resource version should fail")
	}
	mismatched = pkg
	mismatched.Decisions = append([]AuthorizationDecision(nil), pkg.Decisions...)
	mismatched.Decisions[0].Outcome = DecisionIndeterminate
	if err := mismatched.ValidateFor(auth); err == nil {
		t.Fatal("indeterminate evidence decision should fail closed")
	}
	mismatched = pkg
	mismatched.Items = append([]EvidenceItem(nil), pkg.Items...)
	mismatched.Items[0].Resource.Versions.Projection = "other-projection"
	if err := mismatched.ValidateFor(auth); err == nil {
		t.Fatal("projection mismatch should fail")
	}
	mismatched = pkg
	mismatched.Items = append([]EvidenceItem(nil), pkg.Items...)
	mismatched.Items[0].Resource.Versions.Content = "content-v2"
	mismatched.Items[0].Citation.Resource = mismatched.Items[0].Resource
	if err := mismatched.ValidateFor(auth); err == nil {
		t.Fatal("resource version not covered by the allow decision should fail")
	}
	mismatched = pkg
	mismatched.Items = append([]EvidenceItem(nil), pkg.Items...)
	mismatched.Items[0].Content = "denied content paired with an allowed handle"
	if err := mismatched.ValidateFor(auth); err == nil {
		t.Fatal("content not bound to the authorized handle should fail")
	}
	mismatched = pkg
	mismatched.Items = append([]EvidenceItem(nil), pkg.Items...)
	mismatched.Items[0].Citation.Resource.Versions.Content = "content-v0"
	if err := mismatched.ValidateFor(auth); err == nil {
		t.Fatal("citation with a stale resource handle should fail")
	}
}

func TestEvidencePackageRejectsDuplicateBindings(t *testing.T) {
	auth := testAuthorizationContext()
	firstID, err := NewStableResourceID(auth.TenantID, auth.KnowledgeBaseID, ResourceDocument, "sources/intro.md")
	if err != nil {
		t.Fatal(err)
	}
	first := testResourceHandle(t, firstID)
	pkg := testEvidencePackage(t, auth, first)

	duplicateResource := pkg
	duplicateResource.Items = append(append([]EvidenceItem(nil), pkg.Items...), pkg.Items[0])
	if err := duplicateResource.ValidateFor(auth); err == nil {
		t.Fatal("duplicate evidence resources should fail")
	}

	secondID, err := NewStableResourceID(auth.TenantID, auth.KnowledgeBaseID, ResourceDocument, "sources/other.md")
	if err != nil {
		t.Fatal(err)
	}
	second := testResourceHandle(t, secondID)
	duplicateDecision := pkg
	duplicateDecision.Decisions = append(append([]AuthorizationDecision(nil), pkg.Decisions...), pkg.Decisions[0])
	if err := duplicateDecision.ValidateFor(auth); err == nil {
		t.Fatal("duplicate decisions for one resource should fail")
	}

	secondDecision := testDecision(t, secondID)
	secondPackage := testEvidencePackage(t, auth, second)
	duplicateCitation := pkg
	duplicateCitation.Items = append(append([]EvidenceItem(nil), pkg.Items...), secondPackage.Items[0])
	duplicateCitation.Items[1].Citation.Handle = pkg.Items[0].Citation.Handle
	duplicateCitation.Decisions = append(append([]AuthorizationDecision(nil), pkg.Decisions...), secondDecision)
	if err := duplicateCitation.ValidateFor(auth); err == nil {
		t.Fatal("duplicate citation handles should fail")
	}
}

func TestEntityEvidenceRequiresAuthorizedSourceSupport(t *testing.T) {
	auth := testAuthorizationContext()
	entityID, err := NewStableResourceID("local", "default", ResourceEntity, "entity:knote")
	if err != nil {
		t.Fatal(err)
	}
	entity := testResourceHandle(t, entityID)
	entity.Type = ResourceEntity
	entity.ContentDigest = NewContentDigest("knote")
	entityDecision := testDecision(t, entityID)
	entityDecision.Resource = entity
	entityDecision.AuthorizationResource = entity

	fingerprint, err := NewVisibilityFingerprint(auth, entity.Versions.Projection)
	if err != nil {
		t.Fatal(err)
	}
	pkg := EvidencePackage{
		Version:               SecurityContractVersion,
		TenantID:              auth.TenantID,
		KnowledgeBaseID:       auth.KnowledgeBaseID,
		PrincipalID:           auth.PrincipalID,
		SessionID:             auth.SessionID,
		RequestID:             auth.RequestID,
		AgentID:               auth.AgentID,
		TaskID:                auth.TaskID,
		AuthorizationModelID:  auth.AuthorizationModelID,
		IdentityWatermark:     auth.IdentityWatermark,
		ACLWatermark:          auth.ACLWatermark,
		Consistency:           auth.Consistency,
		ProjectionVersion:     entity.Versions.Projection,
		VisibilityFingerprint: fingerprint,
		Items: []EvidenceItem{{
			Resource: entity, Content: "knote", Derivation: DerivationAnySupport,
			Supports: []ProvenanceSupport{{
				SupportID: "support-self", Resource: entity,
				Evidence: []ResourceHandle{entity}, Complete: true,
			}},
			Citation: Citation{Handle: "citation-entity", Resource: entity},
		}},
		Decisions: []AuthorizationDecision{entityDecision},
	}
	if err := pkg.ValidateFor(auth); err == nil {
		t.Fatal("entity self-support should fail")
	}

	documentID, err := NewStableResourceID("local", "default", ResourceDocument, "sources/intro.md")
	if err != nil {
		t.Fatal(err)
	}
	document := testResourceHandle(t, documentID)
	pkg.Items[0].Supports[0] = ProvenanceSupport{
		SupportID: "support-document", Resource: document,
		Evidence: []ResourceHandle{document}, Complete: true,
	}
	pkg.Decisions = append(pkg.Decisions, testDecision(t, documentID))
	if err := pkg.ValidateFor(auth); err != nil {
		t.Fatalf("entity with authorized document support: %v", err)
	}
}

func TestNestedEntityProvenanceRequiresAuthorizedSourceSupport(t *testing.T) {
	auth := testAuthorizationContext()
	documentID, err := NewStableResourceID("local", "default", ResourceDocument, "sources/intro.md")
	if err != nil {
		t.Fatal(err)
	}
	entityID, err := NewStableResourceID("local", "default", ResourceEntity, "entity:knote")
	if err != nil {
		t.Fatal(err)
	}
	document := testResourceHandle(t, documentID)
	entity := testResourceHandle(t, entityID)
	entity.Type = ResourceEntity
	fingerprint, err := NewVisibilityFingerprint(auth, document.Versions.Projection)
	if err != nil {
		t.Fatal(err)
	}
	pkg := EvidencePackage{
		Version: SecurityContractVersion, TenantID: auth.TenantID, KnowledgeBaseID: auth.KnowledgeBaseID,
		PrincipalID: auth.PrincipalID, SessionID: auth.SessionID, RequestID: auth.RequestID,
		AgentID: auth.AgentID, TaskID: auth.TaskID, AuthorizationModelID: auth.AuthorizationModelID,
		IdentityWatermark: auth.IdentityWatermark, ACLWatermark: auth.ACLWatermark,
		Consistency: auth.Consistency, ProjectionVersion: document.Versions.Projection,
		VisibilityFingerprint: fingerprint,
		Items: []EvidenceItem{{
			Resource: document, Content: "authorized content", Derivation: DerivationAnySupport,
			Supports: []ProvenanceSupport{{
				SupportID: "support-entity", Resource: entity,
				Evidence: []ResourceHandle{entity}, Complete: true,
			}},
			Citation: Citation{Handle: "citation-document", Resource: document},
		}},
		Decisions: []AuthorizationDecision{testDecision(t, documentID), testDecision(t, entityID)},
	}
	pkg.Decisions[1].Resource = entity
	pkg.Decisions[1].AuthorizationResource = entity
	if err := pkg.ValidateFor(auth); err == nil {
		t.Fatal("nested entity without a document or chunk support should fail")
	}

	pkg.Items[0].Supports = append(pkg.Items[0].Supports, ProvenanceSupport{
		SupportID: "support-grounded-entity", Resource: entity,
		Evidence: []ResourceHandle{entity, document}, Complete: true,
	})
	if err := pkg.ValidateFor(auth); err == nil {
		t.Fatal("an entity-only support should not borrow source support from another support")
	}

	pkg.Items[0].Supports[0].Evidence = []ResourceHandle{entity, document}
	if err := pkg.ValidateFor(auth); err != nil {
		t.Fatalf("nested entity with authorized document support: %v", err)
	}
}

func TestDerivedArtifactDefaultsToAllRequiredProvenance(t *testing.T) {
	auth := testAuthorizationContext()
	documentID, err := NewStableResourceID("local", "default", ResourceDocument, "sources/intro.md")
	if err != nil {
		t.Fatal(err)
	}
	artifactID, err := NewStableResourceID("local", "default", ResourceDerivedArtifact, "summary:default")
	if err != nil {
		t.Fatal(err)
	}
	document := testResourceHandle(t, documentID)
	artifact := testResourceHandle(t, artifactID)
	artifact.Type = ResourceDerivedArtifact
	artifact.ContentDigest = NewContentDigest("derived summary")
	fingerprint, err := NewVisibilityFingerprint(auth, artifact.Versions.Projection)
	if err != nil {
		t.Fatal(err)
	}
	artifactDecision := testDecision(t, artifactID)
	artifactDecision.Resource = artifact
	artifactDecision.AuthorizationResource = artifact
	pkg := EvidencePackage{
		Version: SecurityContractVersion, TenantID: auth.TenantID, KnowledgeBaseID: auth.KnowledgeBaseID,
		PrincipalID: auth.PrincipalID, SessionID: auth.SessionID, RequestID: auth.RequestID,
		AgentID: auth.AgentID, TaskID: auth.TaskID, AuthorizationModelID: auth.AuthorizationModelID,
		IdentityWatermark: auth.IdentityWatermark, ACLWatermark: auth.ACLWatermark,
		Consistency: auth.Consistency, ProjectionVersion: artifact.Versions.Projection,
		VisibilityFingerprint: fingerprint,
		Items: []EvidenceItem{{
			Resource: artifact, Content: "derived summary",
			Supports: []ProvenanceSupport{{
				SupportID: "support-document", Resource: document,
				Evidence: []ResourceHandle{document}, Complete: false,
			}},
			Citation: Citation{Handle: "citation-artifact", Resource: artifact},
		}},
		Decisions: []AuthorizationDecision{artifactDecision, testDecision(t, documentID)},
	}
	if err := pkg.ValidateFor(auth); err != nil {
		t.Fatalf("derived artifact should default to all_required: %v", err)
	}
}

func TestVisibilityFingerprintIncludesConsistency(t *testing.T) {
	auth := testAuthorizationContext()
	strict, err := NewVisibilityFingerprint(auth, "projection-v1")
	if err != nil {
		t.Fatal(err)
	}
	auth.Consistency = ConsistencyMinimizeLatency
	fast, err := NewVisibilityFingerprint(auth, "projection-v1")
	if err != nil {
		t.Fatal(err)
	}
	if strict == fast {
		t.Fatal("consistency preference must change the visibility fingerprint")
	}
}

func testAuthorizationContext() AuthorizationContext {
	return AuthorizationContext{
		Version:              SecurityContractVersion,
		TenantID:             "local",
		KnowledgeBaseID:      "default",
		PrincipalID:          "local-user",
		SessionID:            "session-1",
		RequestID:            "request-1",
		AgentID:              "agent-1",
		TaskID:               "task-1",
		AuthorizationModelID: "local-v1",
		IdentityWatermark:    "identity-v1",
		ACLWatermark:         "acl-v1",
		Consistency:          ConsistencyHigherConsistency,
	}
}

func testEvidencePackage(t *testing.T, auth AuthorizationContext, resource ResourceHandle) EvidencePackage {
	t.Helper()
	fingerprint, err := NewVisibilityFingerprint(auth, resource.Versions.Projection)
	if err != nil {
		t.Fatalf("visibility fingerprint: %v", err)
	}
	return EvidencePackage{
		Version:               SecurityContractVersion,
		TenantID:              auth.TenantID,
		KnowledgeBaseID:       auth.KnowledgeBaseID,
		PrincipalID:           auth.PrincipalID,
		SessionID:             auth.SessionID,
		RequestID:             auth.RequestID,
		AgentID:               auth.AgentID,
		TaskID:                auth.TaskID,
		AuthorizationModelID:  auth.AuthorizationModelID,
		IdentityWatermark:     auth.IdentityWatermark,
		ACLWatermark:          auth.ACLWatermark,
		Consistency:           auth.Consistency,
		ProjectionVersion:     resource.Versions.Projection,
		VisibilityFingerprint: fingerprint,
		Items: []EvidenceItem{{
			Resource:   resource,
			Content:    "authorized content",
			Derivation: DerivationAnySupport,
			Supports: []ProvenanceSupport{{
				SupportID: "support-" + string(resource.ResourceID),
				Resource:  resource,
				Evidence:  []ResourceHandle{resource},
				Complete:  true,
			}},
			Citation: Citation{Handle: "citation-" + string(resource.ResourceID), Resource: resource},
		}},
		Decisions: []AuthorizationDecision{testDecision(t, resource.ResourceID)},
	}
}

func testResourceHandle(t *testing.T, id ResourceID) ResourceHandle {
	t.Helper()
	handle := ResourceHandle{
		ResourceID: id, Type: ResourceDocument, TenantID: "local", KnowledgeBaseID: "default",
		AuthorizationID: "document:" + string(id), AuthorizationResourceID: id, ServingState: ServingActive,
		ContentDigest: NewContentDigest("authorized content"),
		Versions: ResourceVersions{
			Source: "source-v1", Content: "content-v1", ACL: "acl-v1",
			Index: "index-v1", Graph: "graph-v1", Projection: "projection-v1",
		},
	}
	if err := handle.Validate(); err != nil {
		t.Fatalf("validate resource handle: %v", err)
	}
	return handle
}

func testDecision(t *testing.T, id ResourceID) AuthorizationDecision {
	t.Helper()
	resource := testResourceHandle(t, id)
	decision := AuthorizationDecision{
		CorrelationID: "decision-1", RequestID: "request-1", SessionID: "session-1", PrincipalID: "local-user",
		AgentID: "agent-1", TaskID: "task-1",
		Relation: EvidenceReadRelation, Resource: resource, AuthorizationResource: resource,
		Outcome: DecisionAllow, AuthorizationModelID: "local-v1", IdentityWatermark: "identity-v1",
		ACLWatermark: "acl-v1", Consistency: ConsistencyHigherConsistency,
		CheckedAt: time.Unix(1, 0).UTC(),
	}
	if err := decision.Validate(); err != nil {
		t.Fatalf("validate decision: %v", err)
	}
	return decision
}

func TestEvidencePackageSupportingEvidenceValidation(t *testing.T) {
	auth := testAuthorizationContext()
	docID, err := NewStableResourceID("local", "default", ResourceDocument, "sources/doc.md")
	if err != nil {
		t.Fatal(err)
	}
	entityID, err := NewStableResourceID("local", "default", ResourceEntity, "sources/doc.md#entity:document")
	if err != nil {
		t.Fatal(err)
	}
	chunkID, err := NewStableResourceID("local", "default", ResourceChunk, "sources/doc.md#chunk:0")
	if err != nil {
		t.Fatal(err)
	}
	extraChunkID, err := NewStableResourceID("local", "default", ResourceChunk, "sources/doc.md#chunk:1")
	if err != nil {
		t.Fatal(err)
	}

	doc := testResourceHandle(t, docID)
	entity := ResourceHandle{
		ResourceID: entityID, Type: ResourceEntity, TenantID: "local", KnowledgeBaseID: "default",
		AuthorizationID: "entity:" + string(entityID), AuthorizationResourceID: entityID, ServingState: ServingActive,
		ContentDigest: NewContentDigest("Document Title"),
		Versions:      doc.Versions,
	}
	chunk := ResourceHandle{
		ResourceID: chunkID, Type: ResourceChunk, TenantID: "local", KnowledgeBaseID: "default",
		AuthorizationID: doc.AuthorizationID, AuthorizationResourceID: doc.ResourceID, ServingState: ServingActive,
		ContentDigest: NewContentDigest("chunk body text"),
		Versions:      doc.Versions,
	}
	extraChunk := ResourceHandle{
		ResourceID: extraChunkID, Type: ResourceChunk, TenantID: "local", KnowledgeBaseID: "default",
		AuthorizationID: doc.AuthorizationID, AuthorizationResourceID: doc.ResourceID, ServingState: ServingActive,
		ContentDigest: NewContentDigest("extra chunk body"),
		Versions:      doc.Versions,
	}

	makeDecision := func(idx string, resource, boundary ResourceHandle) AuthorizationDecision {
		d := AuthorizationDecision{
			CorrelationID: "dec-" + idx, RequestID: auth.RequestID, SessionID: auth.SessionID, PrincipalID: auth.PrincipalID,
			AgentID: auth.AgentID, TaskID: auth.TaskID,
			Relation: EvidenceReadRelation, Resource: resource, AuthorizationResource: boundary,
			Outcome: DecisionAllow, AuthorizationModelID: auth.AuthorizationModelID, IdentityWatermark: auth.IdentityWatermark,
			ACLWatermark: auth.ACLWatermark, Consistency: auth.Consistency, CheckedAt: time.Unix(1, 0).UTC(),
		}
		if err := d.Validate(); err != nil {
			t.Fatalf("decision %s: %v", idx, err)
		}
		return d
	}

	fingerprint, err := NewVisibilityFingerprint(auth, doc.Versions.Projection)
	if err != nil {
		t.Fatal(err)
	}
	validSupportChunk := EvidenceItem{
		Resource:   chunk,
		Content:    "chunk body text",
		Derivation: DerivationAnySupport,
		Supports: []ProvenanceSupport{{
			SupportID: "chunk-" + string(docID), Resource: doc, Evidence: []ResourceHandle{doc}, Complete: true,
		}},
		Citation: Citation{Handle: "artifact-" + string(chunkID), Resource: chunk},
	}

	basePkg := func() EvidencePackage {
		return EvidencePackage{
			Version:               SecurityContractVersion,
			TenantID:              auth.TenantID,
			KnowledgeBaseID:       auth.KnowledgeBaseID,
			PrincipalID:           auth.PrincipalID,
			SessionID:             auth.SessionID,
			RequestID:             auth.RequestID,
			AgentID:               auth.AgentID,
			TaskID:                auth.TaskID,
			AuthorizationModelID:  auth.AuthorizationModelID,
			IdentityWatermark:     auth.IdentityWatermark,
			ACLWatermark:          auth.ACLWatermark,
			Consistency:           auth.Consistency,
			ProjectionVersion:     doc.Versions.Projection,
			VisibilityFingerprint: fingerprint,
			Items: []EvidenceItem{{
				Resource:   entity,
				Content:    "Document Title",
				Derivation: DerivationAnySupport,
				Supports: []ProvenanceSupport{{
					SupportID: "entity-" + string(chunkID), Resource: doc, Evidence: []ResourceHandle{chunk}, Complete: true,
				}},
				Citation: Citation{Handle: "artifact-" + string(entityID), Resource: entity},
			}},
			SupportingEvidence: []EvidenceItem{validSupportChunk},
			Decisions: []AuthorizationDecision{
				makeDecision("entity", entity, entity),
				makeDecision("doc", doc, doc),
				makeDecision("chunk", chunk, doc),
			},
		}
	}

	pkg := basePkg()
	if err := pkg.ValidateFor(auth); err != nil {
		t.Fatalf("valid supporting evidence package: %v", err)
	}

	t.Run("rejects unreferenced chunk", func(t *testing.T) {
		p := basePkg()
		unreferenced := validSupportChunk
		unreferenced.Resource = extraChunk
		unreferenced.Content = "extra chunk body"
		unreferenced.Citation = Citation{Handle: "artifact-" + string(extraChunkID), Resource: extraChunk}
		p.SupportingEvidence = []EvidenceItem{unreferenced}
		p.Decisions = append(p.Decisions, makeDecision("extra", extraChunk, doc))
		if err := p.ValidateFor(auth); err == nil {
			t.Fatal("unreferenced supporting chunk should fail")
		}
	})

	t.Run("rejects non-chunk type", func(t *testing.T) {
		p := basePkg()
		nonChunk := validSupportChunk
		nonChunk.Resource = doc
		nonChunk.Content = "authorized content"
		nonChunk.Citation = Citation{Handle: "artifact-" + string(docID), Resource: doc}
		p.SupportingEvidence = []EvidenceItem{nonChunk}
		if err := p.ValidateFor(auth); err == nil {
			t.Fatal("non-chunk supporting evidence should fail")
		}
	})

	t.Run("rejects duplicate resource ID across items and supporting evidence", func(t *testing.T) {
		p := basePkg()
		p.SupportingEvidence = append(p.SupportingEvidence, validSupportChunk)
		if err := p.ValidateFor(auth); err == nil {
			t.Fatal("duplicate supporting chunk resource ID should fail")
		}
	})

	t.Run("rejects duplicate citation handle", func(t *testing.T) {
		p := basePkg()
		dup := validSupportChunk
		dup.Citation.Handle = p.Items[0].Citation.Handle
		p.SupportingEvidence = []EvidenceItem{dup}
		if err := p.ValidateFor(auth); err == nil {
			t.Fatal("duplicate supporting citation handle should fail")
		}
	})

	t.Run("rejects missing allow decision", func(t *testing.T) {
		p := basePkg()
		p.Decisions = p.Decisions[:2] // drop chunk allow decision
		if err := p.ValidateFor(auth); err == nil {
			t.Fatal("supporting chunk without allow decision should fail")
		}
	})

	t.Run("rejects mismatched content digest", func(t *testing.T) {
		p := basePkg()
		tampered := validSupportChunk
		tampered.Content = "tampered chunk text"
		p.SupportingEvidence = []EvidenceItem{tampered}
		if err := p.ValidateFor(auth); err == nil {
			t.Fatal("supporting chunk with mismatched content digest should fail")
		}
	})
}

func TestEvidenceMetadataAndQueryScopingValidation(t *testing.T) {
	validMeta := EvidenceMetadata{
		SourcePath:  "sources/eng/architecture.md",
		Title:       "Architecture",
		HeadingPath: "Overview > Storage",
		Span:        [2]int{12, 88},
		LineSpan:    [2]int{3, 9},
	}
	if err := validMeta.Validate(); err != nil {
		t.Fatalf("valid EvidenceMetadata failed: %v", err)
	}
	if err := (EvidenceMetadata{}).Validate(); err != nil {
		t.Fatalf("zero EvidenceMetadata failed: %v", err)
	}
	badMetas := []EvidenceMetadata{
		{Span: [2]int{-1, 10}},
		{Span: [2]int{10, 5}},
		{LineSpan: [2]int{0, 2}},
		{LineSpan: [2]int{5, 3}},
		{SourcePath: "sources/eng/doc.md\n"},
	}
	for i, meta := range badMetas {
		if err := meta.Validate(); err == nil {
			t.Fatalf("case %d: expected invalid EvidenceMetadata %+v to fail", i, meta)
		}
	}

	auth := testAuthorizationContext()
	validReq := QueryRequest{
		Question:      "architecture",
		Authorization: auth,
		TopK:          5,
		PathPrefix:    "eng/sub/",
	}
	if err := validReq.Validate(); err != nil {
		t.Fatalf("valid scoped QueryRequest failed: %v", err)
	}
	for _, badTopK := range []int{-1, MaxQueryTopK + 1} {
		req := validReq
		req.TopK = badTopK
		if err := req.Validate(); err == nil {
			t.Fatalf("top_k=%d should fail validation", badTopK)
		}
	}
	for _, badPrefix := range []string{"  ", " eng", "../secret", "/abs/path", "eng/../secret", "eng\\sub", "eng/\x00a"} {
		req := validReq
		req.PathPrefix = badPrefix
		if err := req.Validate(); err == nil {
			t.Fatalf("path_prefix=%q should fail validation", badPrefix)
		}
	}

	normCases := []struct {
		raw  string
		want string
	}{
		{"", ""},
		{"eng", "sources/eng"},
		{"eng/", "sources/eng/"},
		{"sources/eng/", "sources/eng/"},
		{"sources/eng/architecture.md", "sources/eng/architecture.md"},
		{"sources", "sources/"},
		{"sources/", "sources/"},
	}
	for _, tc := range normCases {
		got, err := NormalizeQueryPathPrefix(tc.raw)
		if err != nil {
			t.Fatalf("NormalizeQueryPathPrefix(%q) error: %v", tc.raw, err)
		}
		if got != tc.want {
			t.Fatalf("NormalizeQueryPathPrefix(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}

	if !MatchesQueryPathPrefix("sources/eng/a.md", "sources/eng") {
		t.Fatal("expected segment-prefix match for sources/eng/a.md")
	}
	if !MatchesQueryPathPrefix("sources/eng/a.md", "sources/eng/") {
		t.Fatal("expected directory-prefix match for sources/eng/a.md")
	}
	if MatchesQueryPathPrefix("sources/eng", "sources/eng/") {
		t.Fatal("directory-only prefix sources/eng/ must NOT match exact path sources/eng")
	}
	if !MatchesQueryPathPrefix("sources/eng/a.md", "sources/eng/a.md") {
		t.Fatal("expected exact match for sources/eng/a.md")
	}
	if MatchesQueryPathPrefix("sources/eng2/a.md", "sources/eng") {
		t.Fatal("sources/eng must NOT match sibling directory sources/eng2/a.md")
	}
	if MatchesQueryPathPrefix("sources/other.md", "sources/eng") {
		t.Fatal("sources/eng must NOT match sources/other.md")
	}
}
