package authorized_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zzqDeco/knote/internal/authz"
	"github.com/zzqDeco/knote/internal/controlstore"
	"github.com/zzqDeco/knote/internal/knowledge/authorized"
	"github.com/zzqDeco/knote/internal/objectstore"
	"github.com/zzqDeco/knote/internal/protocol"
)

type stubDocumentEmbedder struct {
	model string
	calls int
}

func (e *stubDocumentEmbedder) Model() string { return e.model }

func (e *stubDocumentEmbedder) Embed(_ context.Context, texts []string) ([][]float64, error) {
	e.calls++
	out := make([][]float64, len(texts))
	for i := range texts {
		out[i] = []float64{1.0, float64(i + 1)}
	}
	return out, nil
}

func TestDocumentManagerListReadPutDeleteMoveAndAntiOracle(t *testing.T) {
	ctx := context.Background()
	const (
		storeID = "01GAHCE4YVKPQEKZQHT2R89MQS"
		modelID = "01GAHCE4YVKPQEKZQHT2R89MQV"
	)
	scope := controlstore.Scope{
		TenantID:        "tenant-crud",
		KnowledgeBaseID: "KnoteKB",
		OrganizationID:  "acme",
	}

	objDir := t.TempDir()
	objects, err := objectstore.NewLocalStore(objectstore.LocalConfig{RootDir: objDir})
	if err != nil {
		t.Fatal(err)
	}
	control := controlstore.NewMemoryStore()
	fga, err := authz.NewLocalAuthorizer(modelID, nil)
	if err != nil {
		t.Fatal(err)
	}

	drain := func(t *testing.T) {
		t.Helper()
		for {
			n, err := controlstore.DrainFGAOutbox(ctx, control, storeID, modelID, fga, 128)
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
	engFolder, _, _, err := control.EnsureFolder(ctx, scope, "eng")
	if err != nil {
		t.Fatal(err)
	}
	hrFolder, _, _, err := control.EnsureFolder(ctx, scope, "hr")
	if err != nil {
		t.Fatal(err)
	}

	orgObj := authz.TypeOrganization + ":" + scope.OrganizationID
	kbObj := authz.TypeKnowledgeBase + ":" + scope.KnowledgeBaseID
	if _, _, err := control.ApplyACLMutation(ctx, controlstore.ACLMutationRequest{
		Scope: scope,
		Actor: "bootstrap",
		Writes: []controlstore.ACLGrant{
			{ObjectRef: orgObj, Relation: authz.RelationAdmin, SubjectRef: "user:root"},
			{ObjectRef: orgObj, Relation: authz.RelationMember, SubjectRef: "user:root"},
			{ObjectRef: orgObj, Relation: authz.RelationMember, SubjectRef: "user:alice"},
			{ObjectRef: orgObj, Relation: authz.RelationMember, SubjectRef: "user:bob"},
			{ObjectRef: orgObj, Relation: authz.RelationMember, SubjectRef: "user:carol"},
			{ObjectRef: kbObj, Relation: authz.RelationViewer, SubjectRef: "user:alice"},
			{ObjectRef: kbObj, Relation: authz.RelationViewer, SubjectRef: "user:bob"},
			{ObjectRef: engFolder.AuthzObject, Relation: authz.RelationEditor, SubjectRef: "user:alice"},
			{ObjectRef: hrFolder.AuthzObject, Relation: authz.RelationRestricted, SubjectRef: "user:*"},
			{ObjectRef: hrFolder.AuthzObject, Relation: authz.RelationEditor, SubjectRef: "user:carol"},
		},
		PreventEmptyOrgAdmin: true,
	}); err != nil {
		t.Fatal(err)
	}
	drain(t)

	embedder := &stubDocumentEmbedder{model: "test-embed-v1"}
	dm, err := authorized.NewDocumentManager(authorized.DocumentManagerOptions{
		Control:              control,
		Objects:              objects,
		Authorizer:           fga,
		TupleWriter:          fga,
		Scope:                scope,
		StoreID:              storeID,
		AuthorizationModelID: modelID,
		Embedder:             embedder,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Viewer-only bob cannot create in eng/.
	if _, err := dm.PutDocument(ctx, "bob", authorized.PutDocumentRequest{
		Path:    "eng/payments/spec.md",
		Content: "# Spec\n\nUnauthorized write.\n",
	}); !errors.Is(err, authorized.ErrProtectedContentUnavailable) {
		t.Fatalf("bob PutDocument err = %v, want ErrProtectedContentUnavailable", err)
	}

	// 2. Alice (eng editor) creates eng/payments/spec.md with CreateOnly=true.
	specV1 := strings.Join([]string{
		"# Payments Spec",
		"",
		"## Architecture",
		"",
		"Ledger uses double-entry accounting.",
		"",
		"## Rollout",
		"",
		"Phase 1 ships in Q2.",
		"Phase 2 ships in Q3.",
	}, "\n") + "\n"
	put1, err := dm.PutDocument(ctx, "alice", authorized.PutDocumentRequest{
		Path:       "eng/payments/spec.md",
		Content:    specV1,
		CreateOnly: true,
	})
	if err != nil {
		t.Fatalf("alice PutDocument create: %v", err)
	}
	if !put1.Created || put1.Path != "eng/payments/spec.md" || put1.ETag == "" || embedder.calls != 1 {
		t.Fatalf("unexpected put1 result=%+v embedderCalls=%d", put1, embedder.calls)
	}

	// Verify chunk vectors were stored on the controlstore record.
	storedDoc, err := control.GetDocumentByPath(ctx, scope.TenantID, scope.KnowledgeBaseID, "eng/payments/spec.md")
	if err != nil {
		t.Fatal(err)
	}
	if storedDoc.EmbeddingModel != "test-embed-v1" || len(storedDoc.ChunkVectors) == 0 {
		t.Fatalf("expected persisted chunk vectors, got model=%q vectors=%d", storedDoc.EmbeddingModel, len(storedDoc.ChunkVectors))
	}

	// 3. Anti-oracle on CreateOnly & IfMatch:
	//    - alice (authorized editor) gets ErrDocumentConflict on CreateOnly=true.
	//    - bob (viewer only) gets ErrProtectedContentUnavailable (NOT ErrDocumentConflict).
	if _, err := dm.PutDocument(ctx, "alice", authorized.PutDocumentRequest{
		Path:       "eng/payments/spec.md",
		Content:    "# Duplicate\n\nBody.\n",
		CreateOnly: true,
	}); !errors.Is(err, authorized.ErrDocumentConflict) {
		t.Fatalf("alice CreateOnly duplicate err = %v, want ErrDocumentConflict", err)
	}
	if _, err := dm.PutDocument(ctx, "bob", authorized.PutDocumentRequest{
		Path:       "eng/payments/spec.md",
		Content:    "# Duplicate\n\nBody.\n",
		CreateOnly: true,
	}); !errors.Is(err, authorized.ErrProtectedContentUnavailable) {
		t.Fatalf("bob CreateOnly anti-oracle err = %v, want ErrProtectedContentUnavailable", err)
	}

	// 4. Restricted ancestor check: alice cannot create inside restricted hr/ even in a brand-new subfolder.
	if _, err := dm.PutDocument(ctx, "alice", authorized.PutDocumentRequest{
		Path:    "hr/newsub/sneaky.md",
		Content: "# Sneaky\n\nShould be blocked.\n",
	}); !errors.Is(err, authorized.ErrProtectedContentUnavailable) {
		t.Fatalf("alice create under restricted hr/ err = %v, want ErrProtectedContentUnavailable", err)
	}

	// Carol (hr editor) creates hr/comp.md.
	carolPut, err := dm.PutDocument(ctx, "carol", authorized.PutDocumentRequest{
		Path:    "hr/comp.md",
		Content: "# Compensation Bands\n\nCANARY_HR_SECRET_99.\n",
	})
	if err != nil {
		t.Fatalf("carol PutDocument hr/comp.md: %v", err)
	}

	// 5. Delegated organization#admin (root) can read & edit inside restricted hr/.
	rootRead, err := dm.ReadDocument(ctx, "root", authorized.ReadDocumentRequest{Path: "hr/comp.md"})
	if err != nil || !strings.Contains(rootRead.Content, "CANARY_HR_SECRET_99") {
		t.Fatalf("root ReadDocument hr/comp.md = (%+v, %v)", rootRead, err)
	}
	if _, err := dm.PutDocument(ctx, "root", authorized.PutDocumentRequest{
		Path:        "hr/comp.md",
		Content:     "# Compensation Bands\n\nCANARY_HR_SECRET_99_UPDATED.\n",
		IfMatchETag: carolPut.ETag,
	}); err != nil {
		t.Fatalf("root PutDocument hr/comp.md: %v", err)
	}

	// 6. ListDocuments hides restricted hr/ completely from alice & bob.
	aliceList, err := dm.ListDocuments(ctx, "alice", "")
	if err != nil {
		t.Fatalf("alice ListDocuments: %v", err)
	}
	for _, f := range aliceList.Folders {
		if strings.HasPrefix(f.Path, "hr") {
			t.Fatalf("alice saw restricted folder %q in %+v", f.Path, aliceList.Folders)
		}
	}
	if len(aliceList.Documents) != 1 || aliceList.Documents[0].Path != "eng/payments/spec.md" {
		t.Fatalf("unexpected alice documents: %+v", aliceList.Documents)
	}
	aliceHRList, err := dm.ListDocuments(ctx, "alice", "hr")
	if err != nil || len(aliceHRList.Folders) != 0 || len(aliceHRList.Documents) != 0 {
		t.Fatalf("alice ListDocuments(hr) should be empty, got %+v err=%v", aliceHRList, err)
	}
	outsiderList, err := dm.ListDocuments(ctx, "outsider", "")
	if err != nil || len(outsiderList.Folders) != 0 || len(outsiderList.Documents) != 0 {
		t.Fatalf("outsider ListDocuments should be empty, got %+v err=%v", outsiderList, err)
	}

	// 7. ReadDocument slicing (full, heading, line range) + anti-oracle.
	fullRead, err := dm.ReadDocument(ctx, "bob", authorized.ReadDocumentRequest{Path: "eng/payments/spec.md"})
	if err != nil {
		t.Fatalf("bob ReadDocument full: %v", err)
	}
	if fullRead.ETag != put1.ETag || fullRead.TotalLines != 10 || fullRead.LineSpan != [2]int{1, 10} {
		t.Fatalf("unexpected fullRead metadata: %+v", fullRead)
	}
	headingRead, err := dm.ReadDocument(ctx, "bob", authorized.ReadDocumentRequest{
		Path:    "eng/payments/spec.md",
		Heading: "Rollout",
	})
	if err != nil || !strings.Contains(headingRead.Content, "Phase 1 ships in Q2.") || strings.Contains(headingRead.Content, "double-entry") {
		t.Fatalf("unexpected headingRead: %+v err=%v", headingRead, err)
	}
	lineRead, err := dm.ReadDocument(ctx, "bob", authorized.ReadDocumentRequest{
		Path:      "eng/payments/spec.md",
		StartLine: 3,
		EndLine:   5,
	})
	if err != nil || lineRead.LineSpan != [2]int{3, 5} || !strings.Contains(lineRead.Content, "double-entry") {
		t.Fatalf("unexpected lineRead: %+v err=%v", lineRead, err)
	}
	if _, err := dm.ReadDocument(ctx, "bob", authorized.ReadDocumentRequest{
		Path:      "eng/payments/spec.md",
		Heading:   "Rollout",
		StartLine: 1,
	}); !errors.Is(err, authorized.ErrDocumentInvalidInput) {
		t.Fatalf("combined heading+start_line err = %v, want ErrDocumentInvalidInput", err)
	}

	// Anti-oracle on ReadDocument: unauthorized hr/comp.md == nonexistent hr/missing.md.
	_, errUnauth := dm.ReadDocument(ctx, "alice", authorized.ReadDocumentRequest{Path: "hr/comp.md"})
	_, errMissing := dm.ReadDocument(ctx, "alice", authorized.ReadDocumentRequest{Path: "hr/missing.md"})
	if !errors.Is(errUnauth, authorized.ErrProtectedContentUnavailable) || !errors.Is(errMissing, authorized.ErrProtectedContentUnavailable) || errUnauth.Error() != errMissing.Error() {
		t.Fatalf("ReadDocument anti-oracle violated: unauth=%v missing=%v", errUnauth, errMissing)
	}

	// 8. Update with stale vs matching ETag.
	if _, err := dm.PutDocument(ctx, "alice", authorized.PutDocumentRequest{
		Path:        "eng/payments/spec.md",
		Content:     "# Updated\n\nBody.\n",
		IfMatchETag: "rev-999-stale",
	}); !errors.Is(err, authorized.ErrDocumentConflict) {
		t.Fatalf("stale IfMatchETag err = %v, want ErrDocumentConflict", err)
	}
	put2, err := dm.PutDocument(ctx, "alice", authorized.PutDocumentRequest{
		Path:        "eng/payments/spec.md",
		Content:     "# Payments Spec v2\n\nUpdated body.\n",
		IfMatchETag: put1.ETag,
	})
	if err != nil || put2.Created || put2.ETag == put1.ETag {
		t.Fatalf("alice update put2 = (%+v, %v)", put2, err)
	}

	// 9. MoveDocument authorization + anti-oracle + ETag conflict.
	if _, err := dm.MoveDocument(ctx, "alice", "eng/payments/spec.md", "hr/comp.md", put2.ETag); !errors.Is(err, authorized.ErrProtectedContentUnavailable) {
		t.Fatalf("alice move into restricted hr/comp.md err = %v, want ErrProtectedContentUnavailable (not conflict)", err)
	}
	if _, err := dm.MoveDocument(ctx, "alice", "eng/payments/spec.md", "eng/archive/spec-v2.md", "rev-0-bad"); !errors.Is(err, authorized.ErrDocumentConflict) {
		t.Fatalf("alice move bad ETag err = %v, want ErrDocumentConflict", err)
	}
	moved, err := dm.MoveDocument(ctx, "alice", "eng/payments/spec.md", "eng/archive/spec-v2.md", put2.ETag)
	if err != nil || moved.Path != "eng/archive/spec-v2.md" {
		t.Fatalf("alice move = (%+v, %v)", moved, err)
	}
	if _, err := dm.ReadDocument(ctx, "alice", authorized.ReadDocumentRequest{Path: "eng/payments/spec.md"}); !errors.Is(err, authorized.ErrProtectedContentUnavailable) {
		t.Fatalf("old path should be unreadable after move: %v", err)
	}

	// 10. Tampered objectstore blob fails ReadDocument closed.
	digestHex := strings.TrimPrefix(moved.ContentDigest, "sha256:")
	blobFile := filepath.Join(objDir, string(objectstore.NamespaceBlobs), "sha256", digestHex[:2], digestHex)
	origBytes, err := os.ReadFile(blobFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(blobFile, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(blobFile, []byte("TAMPERED"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := dm.ReadDocument(ctx, "alice", authorized.ReadDocumentRequest{Path: "eng/archive/spec-v2.md"}); !errors.Is(err, authorized.ErrProtectedContentUnavailable) {
		t.Fatalf("tampered ReadDocument err = %v, want ErrProtectedContentUnavailable", err)
	}
	// Restore blob so remaining tests succeed.
	if err := os.WriteFile(blobFile, origBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	// 11. ReadOnly manager blocks all mutations while allowing list/read.
	roDM, err := authorized.NewDocumentManager(authorized.DocumentManagerOptions{
		Control:              control,
		Objects:              objects,
		Authorizer:           fga,
		Scope:                scope,
		AuthorizationModelID: modelID,
		ReadOnly:             true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := roDM.PutDocument(ctx, "alice", authorized.PutDocumentRequest{Path: "eng/ro.md", Content: "# RO\n"}); !errors.Is(err, authorized.ErrReadOnlyInstance) {
		t.Fatalf("roDM PutDocument err = %v, want ErrReadOnlyInstance", err)
	}
	if _, err := roDM.DeleteDocument(ctx, "alice", "eng/archive/spec-v2.md", moved.ETag); !errors.Is(err, authorized.ErrReadOnlyInstance) {
		t.Fatalf("roDM DeleteDocument err = %v, want ErrReadOnlyInstance", err)
	}
	if _, err := roDM.MoveDocument(ctx, "alice", "eng/archive/spec-v2.md", "eng/ro2.md", moved.ETag); !errors.Is(err, authorized.ErrReadOnlyInstance) {
		t.Fatalf("roDM MoveDocument err = %v, want ErrReadOnlyInstance", err)
	}
	if _, err := roDM.ReadDocument(ctx, "alice", authorized.ReadDocumentRequest{Path: "eng/archive/spec-v2.md"}); err != nil {
		t.Fatalf("roDM ReadDocument should succeed: %v", err)
	}

	// 12. DeleteDocument authorization + ETag conflict + success.
	if _, err := dm.DeleteDocument(ctx, "bob", "eng/archive/spec-v2.md", moved.ETag); !errors.Is(err, authorized.ErrProtectedContentUnavailable) {
		t.Fatalf("bob DeleteDocument err = %v, want ErrProtectedContentUnavailable", err)
	}
	if _, err := dm.DeleteDocument(ctx, "alice", "eng/archive/spec-v2.md", "rev-0-stale"); !errors.Is(err, authorized.ErrDocumentConflict) {
		t.Fatalf("alice DeleteDocument stale ETag err = %v, want ErrDocumentConflict", err)
	}
	delRes, err := dm.DeleteDocument(ctx, "alice", "eng/archive/spec-v2.md", moved.ETag)
	if err != nil || !delRes.Deleted || delRes.Path != "eng/archive/spec-v2.md" {
		t.Fatalf("alice DeleteDocument = (%+v, %v)", delRes, err)
	}
	if _, err := dm.ReadDocument(ctx, "alice", authorized.ReadDocumentRequest{Path: "eng/archive/spec-v2.md"}); !errors.Is(err, authorized.ErrProtectedContentUnavailable) {
		t.Fatalf("deleted doc should fail ReadDocument closed: %v", err)
	}
	// Ensure protocol import stays explicitly validated for ResourceID shape.
	if err := protocol.ResourceID(delRes.DocID).Validate(); err != nil {
		t.Fatalf("invalid deleted DocID %q: %v", delRes.DocID, err)
	}
}
