package authz

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/zzqDeco/knote/internal/catalog"
	"github.com/zzqDeco/knote/internal/protocol"
)

func testNestedACLProjection(t *testing.T) catalog.Projection {
	t.Helper()
	scope := catalog.Scope{TenantID: "local", KnowledgeBaseID: "KnoteKB"}
	versions := protocol.ResourceVersions{
		Source: "source-v1", Content: "content-v1", ACL: "acl-v1",
		Index: "index-v1", Graph: "graph-v1", Projection: "prj-acl-v1",
	}
	docs := []struct {
		key string
		obj string
	}{
		{"sources/eng/rfcs/design.md", "document:design"},
		{"sources/eng/restricted/secret.md", "document:secret"},
		{"sources/hr/policy.md", "document:hr"},
	}
	var resources []catalog.ResourceMetadata
	var snaps []catalog.SourceDocumentSnapshot
	for _, d := range docs {
		dig := protocol.NewContentDigest("body-" + d.key)
		meta := testPublishedMetadata(t, scope, protocol.ResourceDocument, d.key, d.obj, dig, versions)
		resources = append(resources, meta)
		snaps = append(snaps, catalog.SourceDocumentSnapshot{
			SourceKey: d.key, SourceVersion: versions.Source, ContentDigest: dig,
			ACLVersion: versions.ACL, AuthorizationObject: d.obj,
			Sensitivity: catalog.SensitivityInternal, SecurityDomain: "security-authz",
		})
	}
	snap, err := catalog.NewSourceSnapshot(scope, "src-acl", versions.Source, "security-authz", snaps)
	if err != nil {
		t.Fatal(err)
	}
	proj, err := catalog.NewProjection(scope, versions.Projection, snap.Ref(), catalog.StatePublished, resources)
	if err != nil {
		t.Fatal(err)
	}
	return proj
}

func TestACLPolicyParseCompileDeltaAndStateRoundTrip(t *testing.T) {
	proj := testNestedACLProjection(t)

	rawYAML := `
version: 1
organization: acme
members:
  - alice
  - group:eng
  - user:bob
groups:
  eng:
    - alice
    - user:carol
knowledge_base:
  editors:
    - user:alice
folders:
  eng:
    viewers:
      - group:eng#member
  sources/eng/restricted/:
    restricted: true
    viewers:
      - user:bob
documents:
  eng/rfcs/design.md:
    editors:
      - user:carol
  sources/hr/policy.md:
    restricted: true
    viewers:
      - user:bob
`
	policy, err := ParseACLPolicy([]byte(rawYAML))
	if err != nil {
		t.Fatalf("ParseACLPolicy: %v", err)
	}
	compiled, err := CompileACLPolicyTuples(policy, proj)
	if err != nil {
		t.Fatalf("CompileACLPolicyTuples: %v", err)
	}
	if err := compiled.Validate(); err != nil {
		t.Fatalf("compiled.Validate: %v", err)
	}

	wantTuples := map[Tuple]struct{}{
		{User: "user:alice", Relation: RelationMember, Object: "group:eng"}:                        {},
		{User: "user:carol", Relation: RelationMember, Object: "group:eng"}:                        {},
		{User: "user:alice", Relation: RelationMember, Object: "organization:acme"}:                {},
		{User: "user:bob", Relation: RelationMember, Object: "organization:acme"}:                  {},
		{User: "group:eng#member", Relation: RelationMember, Object: "organization:acme"}:          {},
		{User: "user:alice", Relation: RelationEditor, Object: "knowledge_base:KnoteKB"}:           {},
		{User: "group:eng#member", Relation: RelationViewer, Object: "folder:KnoteKB/eng"}:         {},
		{User: "user:*", Relation: RelationRestricted, Object: "folder_d2:KnoteKB/eng/restricted"}: {},
		{User: "user:bob", Relation: RelationViewer, Object: "folder_d2:KnoteKB/eng/restricted"}:   {},
		{User: "user:carol", Relation: RelationEditor, Object: "document:design"}:                  {},
		{User: "user:*", Relation: RelationRestricted, Object: "document:hr"}:                      {},
		{User: "user:bob", Relation: RelationViewer, Object: "document:hr"}:                        {},
	}
	for _, tuple := range compiled.Tuples {
		if isStructuralRelation(tuple.Relation) {
			t.Fatalf("ACL compilation emitted structural relation: %+v", tuple)
		}
		delete(wantTuples, tuple)
	}
	if len(wantTuples) != 0 {
		t.Fatalf("missing compiled ACL tuples: %#v", wantTuples)
	}

	// Delta planning: bootstrap -> noop -> grant removal produces exact delete.
	bootReq, err := PlanACLTupleDelta(openFGATestStoreID, openFGATestModelID, ACLTupleProjection{}, compiled)
	if err != nil {
		t.Fatalf("bootstrap PlanACLTupleDelta: %v", err)
	}
	if len(bootReq.Writes) != len(compiled.Tuples) || len(bootReq.Deletes) != 0 {
		t.Fatalf("bootstrap writes=%d deletes=%d", len(bootReq.Writes), len(bootReq.Deletes))
	}

	noopReq, err := PlanACLTupleDelta(openFGATestStoreID, openFGATestModelID, compiled, compiled)
	if err != nil {
		t.Fatalf("noop PlanACLTupleDelta: %v", err)
	}
	if len(noopReq.Writes) != 0 || len(noopReq.Deletes) != 0 {
		t.Fatalf("expected noop delta, got %+v", noopReq)
	}

	// Save & reload state cleanly.
	statePath := filepath.Join(t.TempDir(), "openfga_acl_state.json")
	saved := ACLReconcileState{
		Version:              ACLReconcileStateVersion,
		StoreID:              openFGATestStoreID,
		AuthorizationModelID: openFGATestModelID,
		Projection:           compiled,
		UpdatedAt:            time.Now().UTC(),
	}
	if err := SaveACLReconcileState(statePath, saved); err != nil {
		t.Fatalf("SaveACLReconcileState: %v", err)
	}
	loaded, ok, err := LoadACLReconcileState(statePath)
	if err != nil || !ok {
		t.Fatalf("LoadACLReconcileState = (ok=%v, err=%v)", ok, err)
	}
	if len(loaded.Projection.Tuples) != len(compiled.Tuples) {
		t.Fatalf("reloaded tuple count = %d, want %d", len(loaded.Projection.Tuples), len(compiled.Tuples))
	}

	// Remove bob from eng/restricted and verify exact delete delta.
	updatedPolicy := policy
	updatedPolicy.Folders = map[string]ACLScopedGrantBlock{
		"eng":                    {Viewers: []string{"group:eng#member"}},
		"sources/eng/restricted": {Restricted: true},
	}
	updated, err := CompileACLPolicyTuples(updatedPolicy, proj)
	if err != nil {
		t.Fatal(err)
	}
	prev := PreviousACLProjectionForScope(loaded, ok, openFGATestStoreID, openFGATestModelID, updated)
	delta, err := PlanACLTupleDelta(openFGATestStoreID, openFGATestModelID, prev, updated)
	if err != nil {
		t.Fatal(err)
	}
	if len(delta.Writes) != 0 || len(delta.Deletes) != 1 ||
		delta.Deletes[0] != (Tuple{User: "user:bob", Relation: RelationViewer, Object: "folder_d2:KnoteKB/eng/restricted"}) {
		t.Fatalf("unexpected removal delta: writes=%+v deletes=%+v", delta.Writes, delta.Deletes)
	}
}

func TestACLPolicyFailClosedRejections(t *testing.T) {
	proj := testNestedACLProjection(t)

	// Unknown YAML field rejected.
	if _, err := ParseACLPolicy([]byte("version: 1\norganization: acme\nunknown_key: true\n")); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("unknown field error = %v, want ErrInvalidRequest", err)
	}
	// Multi-document YAML rejected.
	if _, err := ParseACLPolicy([]byte("version: 1\norganization: acme\n---\nversion: 1\n")); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("multi-doc YAML error = %v, want ErrInvalidRequest", err)
	}
	// Non-existent folder fails closed.
	badFolderPolicy, err := ParseACLPolicy([]byte("version: 1\norganization: acme\nfolders:\n  missing_dir:\n    viewers: [alice]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CompileACLPolicyTuples(badFolderPolicy, proj); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("missing folder error = %v, want ErrInvalidRequest", err)
	}
	// Non-existent document fails closed.
	badDocPolicy, err := ParseACLPolicy([]byte("version: 1\norganization: acme\ndocuments:\n  sources/eng/ghost.md:\n    viewers: [alice]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CompileACLPolicyTuples(badDocPolicy, proj); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("missing doc error = %v, want ErrInvalidRequest", err)
	}
	// Wildcard user:* in viewers rejected.
	badWildcardPolicy, err := ParseACLPolicy([]byte("version: 1\norganization: acme\nknowledge_base:\n  viewers: ['user:*']\n"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CompileACLPolicyTuples(badWildcardPolicy, proj); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("wildcard viewer error = %v, want ErrInvalidRequest", err)
	}
	// Structural relation injected into ACLTupleProjection fails Validate.
	tampered := ACLTupleProjection{
		ProjectionVersion:   "prj-1",
		OrganizationObject:  "organization:acme",
		KnowledgeBaseObject: "knowledge_base:KnoteKB",
		Tuples: []Tuple{
			{User: "knowledge_base:KnoteKB", Relation: RelationParent, Object: "document:design"},
		},
	}
	if err := tampered.Validate(); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("structural relation in ACLTupleProjection error = %v, want ErrInvalidRequest", err)
	}
	// Symlink ACL file rejected.
	tmp := t.TempDir()
	realFile := filepath.Join(tmp, "real.yaml")
	if err := os.WriteFile(realFile, []byte("version: 1\norganization: acme\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	linkFile := filepath.Join(tmp, "link.yaml")
	if err := os.Symlink(realFile, linkFile); err == nil {
		if _, err := LoadACLPolicyFile(linkFile); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("symlink ACL file error = %v, want ErrInvalidRequest", err)
		}
	}
}

func TestACLPolicyAdminsGroupManagersAndManagersDelta(t *testing.T) {
	proj := testNestedACLProjection(t)
	rawYAML := `
version: 1
organization: acme
admins:
  - root
  - group:admins
members:
  - lead
groups:
  admins: [root]
  eng: [alice]
group_managers:
  eng: [lead]
knowledge_base:
  managers: [user:kb_owner]
folders:
  eng:
    managers: [lead]
documents:
  eng/rfcs/design.md:
    managers: [user:doc_owner]
`
	policy, err := ParseACLPolicy([]byte(rawYAML))
	if err != nil {
		t.Fatalf("ParseACLPolicy: %v", err)
	}
	compiled, err := CompileACLPolicyTuples(policy, proj)
	if err != nil {
		t.Fatalf("CompileACLPolicyTuples: %v", err)
	}

	want := map[Tuple]struct{}{
		{User: "user:root", Relation: RelationAdmin, Object: "organization:acme"}:            {},
		{User: "group:admins#member", Relation: RelationAdmin, Object: "organization:acme"}:  {},
		{User: "user:lead", Relation: RelationManager, Object: "group:eng"}:                  {},
		{User: "user:kb_owner", Relation: RelationManager, Object: "knowledge_base:KnoteKB"}: {},
		{User: "user:lead", Relation: RelationManager, Object: "folder:KnoteKB/eng"}:         {},
		{User: "user:doc_owner", Relation: RelationManager, Object: "document:design"}:       {},
	}
	for _, tuple := range compiled.Tuples {
		if isStructuralRelation(tuple.Relation) {
			t.Fatalf("ACL compilation emitted structural relation: %+v", tuple)
		}
		delete(want, tuple)
	}
	if len(want) != 0 {
		t.Fatalf("missing delegated ACL tuples: %#v", want)
	}

	// Revoking lead from group_managers and folder managers generates exact deletes.
	updatedPolicy := policy
	updatedPolicy.GroupManagers = nil
	updatedPolicy.Folders = map[string]ACLScopedGrantBlock{"eng": {}}
	updated, err := CompileACLPolicyTuples(updatedPolicy, proj)
	if err != nil {
		t.Fatalf("updated CompileACLPolicyTuples: %v", err)
	}
	delta, err := PlanACLTupleDelta(openFGATestStoreID, openFGATestModelID, compiled, updated)
	if err != nil {
		t.Fatalf("PlanACLTupleDelta: %v", err)
	}
	if len(delta.Writes) != 0 || len(delta.Deletes) != 2 {
		t.Fatalf("unexpected manager revocation delta: writes=%+v deletes=%+v", delta.Writes, delta.Deletes)
	}
}
