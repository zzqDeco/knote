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

type countingDocEmbedder struct {
	model        string
	calls        int
	embeddedText []string
}

func (e *countingDocEmbedder) Model() string { return e.model }

func (e *countingDocEmbedder) Embed(_ context.Context, texts []string) ([][]float64, error) {
	e.calls++
	e.embeddedText = append(e.embeddedText, texts...)
	out := make([][]float64, len(texts))
	for i := range texts {
		out[i] = []float64{float64(len(texts[i])), 1.0}
	}
	return out, nil
}

func TestDocumentManagerPatchAntiOracleAndIncrementalEmbeddingReuse(t *testing.T) {
	ctx := context.Background()
	const (
		storeID = "01GAHCE4YVKPQEKZQHT2R89MQS"
		modelID = "01GAHCE4YVKPQEKZQHT2R89MQV"
	)
	scope := controlstore.Scope{
		TenantID:        "tenant-patch",
		KnowledgeBaseID: "PatchKB",
		OrganizationID:  "acme",
	}
	control := controlstore.NewMemoryStore()
	objects, err := objectstore.NewLocalStore(objectstore.LocalConfig{RootDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	fga, err := authz.NewLocalAuthorizer(modelID, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := control.EnsureKnowledgeBase(ctx, scope); err != nil {
		t.Fatal(err)
	}
	if _, _, err := control.ApplyACLMutation(ctx, controlstore.ACLMutationRequest{
		Scope: scope,
		Actor: "bootstrap",
		Writes: []controlstore.ACLGrant{
			{ObjectRef: "organization:acme", Relation: authz.RelationAdmin, SubjectRef: "user:alice"},
			{ObjectRef: "organization:acme", Relation: authz.RelationMember, SubjectRef: "user:alice"},
			{ObjectRef: "organization:acme", Relation: authz.RelationMember, SubjectRef: "user:bob"},
			{ObjectRef: "knowledge_base:PatchKB", Relation: authz.RelationViewer, SubjectRef: "user:bob"},
		},
		PreventEmptyOrgAdmin: true,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := controlstore.DrainFGAOutbox(ctx, control, storeID, modelID, fga, 128); err != nil {
		t.Fatal(err)
	}

	embedder := &countingDocEmbedder{model: "test-embed-v1"}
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

	// Create a multi-section document; initial Put embeds all 4 distinct heading chunks.
	initialBody := "# Runbook\n\n## Alpha\n\nAlpha body.\n\n## Beta\n\nBeta token old_val and old_val.\n\n## Gamma\n\nGamma body.\n"
	putRes, err := dm.PutDocument(ctx, "alice", authorized.PutDocumentRequest{
		Path:    "eng/runbook.md",
		Content: initialBody,
	})
	if err != nil {
		t.Fatalf("seed PutDocument: %v", err)
	}
	initialEmbedded := len(embedder.embeddedText)
	if initialEmbedded < 3 {
		t.Fatalf("expected >= 3 initial embedded chunks, got %d", initialEmbedded)
	}

	// 1. Anti-oracle: viewer bob cannot probe bad old_text or stale if_match via PatchDocument.
	if _, err := dm.PatchDocument(ctx, "bob", authorized.PatchDocumentRequest{
		Path:        "eng/runbook.md",
		Edits:       []authorized.DocumentTextEdit{{OldText: "NON_EXISTENT", NewText: "X"}},
		IfMatchETag: "rev-0-stale",
	}); !errors.Is(err, authorized.ErrProtectedContentUnavailable) {
		t.Fatalf("bob PatchDocument err = %v, want ErrProtectedContentUnavailable", err)
	}

	// 2. Authorized alice with stale IfMatchETag gets ErrDocumentConflict.
	if _, err := dm.PatchDocument(ctx, "alice", authorized.PatchDocumentRequest{
		Path:        "eng/runbook.md",
		Heading:     "Alpha",
		Content:     "Alpha updated.",
		IfMatchETag: "rev-0-stale",
	}); !errors.Is(err, authorized.ErrDocumentConflict) {
		t.Fatalf("alice stale IfMatch PatchDocument err = %v, want ErrDocumentConflict", err)
	}

	// 3. Patching ONLY the Alpha heading reuses unchanged chunks and calls Embed ONLY for the 1 modified chunk!
	embedder.calls = 0
	embedder.embeddedText = nil
	p1, err := dm.PatchDocument(ctx, "alice", authorized.PatchDocumentRequest{
		Path:        "eng/runbook.md",
		Heading:     "Alpha",
		Content:     "Alpha updated body.",
		IfMatchETag: putRes.ETag,
	})
	if err != nil {
		t.Fatalf("heading PatchDocument failed: %v", err)
	}
	if embedder.calls != 1 || len(embedder.embeddedText) != 1 || !strings.Contains(embedder.embeddedText[0], "Alpha updated body.") {
		t.Fatalf("expected incremental reuse to embed only 1 changed chunk, got calls=%d texts=%q", embedder.calls, embedder.embeddedText)
	}

	// 4. Edits mode rejects ambiguous multi-match without ReplaceAll, succeeds with ReplaceAll=true.
	if _, err := dm.PatchDocument(ctx, "alice", authorized.PatchDocumentRequest{
		Path:  "eng/runbook.md",
		Edits: []authorized.DocumentTextEdit{{OldText: "old_val", NewText: "new_val"}},
	}); !errors.Is(err, authorized.ErrDocumentInvalidInput) {
		t.Fatalf("ambiguous edit without replace_all err = %v, want ErrDocumentInvalidInput", err)
	}
	p2, err := dm.PatchDocument(ctx, "alice", authorized.PatchDocumentRequest{
		Path:        "eng/runbook.md",
		Edits:       []authorized.DocumentTextEdit{{OldText: "old_val", NewText: "new_val", ReplaceAll: true}},
		IfMatchETag: p1.ETag,
	})
	if err != nil {
		t.Fatalf("replace_all PatchDocument failed: %v", err)
	}
	readAfter, err := dm.ReadDocument(ctx, "alice", authorized.ReadDocumentRequest{Path: "eng/runbook.md"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(readAfter.Content, "Alpha updated body.") ||
		!strings.Contains(readAfter.Content, "Beta token new_val and new_val.") ||
		!strings.Contains(readAfter.Content, "Gamma body.") {
		t.Fatalf("unexpected patched document content:\n%s", readAfter.Content)
	}

	// 5. ReadOnly manager blocks PatchDocument.
	roDM, err := authorized.NewDocumentManager(authorized.DocumentManagerOptions{
		Control: control, Objects: objects, Authorizer: fga,
		Scope: scope, AuthorizationModelID: modelID, ReadOnly: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := roDM.PatchDocument(ctx, "alice", authorized.PatchDocumentRequest{
		Path: "eng/runbook.md", Heading: "Gamma", Content: "RO", IfMatchETag: p2.ETag,
	}); !errors.Is(err, authorized.ErrReadOnlyInstance) {
		t.Fatalf("roDM PatchDocument err = %v, want ErrReadOnlyInstance", err)
	}
}

func TestDocumentManagerRevisionHistoryAndRollback(t *testing.T) {
	ctx := context.Background()
	const (
		storeID = "01GAHCE4YVKPQEKZQHT2R89REV"
		modelID = "01GAHCE4YVKPQEKZQHT2R89RMV"
	)
	scope := controlstore.Scope{
		TenantID:        "tenant-rev",
		KnowledgeBaseID: "RevKB",
		OrganizationID:  "acme",
	}
	control := controlstore.NewMemoryStore()
	objects, err := objectstore.NewLocalStore(objectstore.LocalConfig{RootDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	fga, err := authz.NewLocalAuthorizer(modelID, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := control.EnsureKnowledgeBase(ctx, scope); err != nil {
		t.Fatal(err)
	}
	if _, _, err := control.ApplyACLMutation(ctx, controlstore.ACLMutationRequest{
		Scope: scope,
		Actor: "bootstrap",
		Writes: []controlstore.ACLGrant{
			{ObjectRef: "organization:acme", Relation: authz.RelationAdmin, SubjectRef: "user:alice"},
			{ObjectRef: "organization:acme", Relation: authz.RelationMember, SubjectRef: "user:alice"},
			{ObjectRef: "organization:acme", Relation: authz.RelationMember, SubjectRef: "user:bob"},
			{ObjectRef: "knowledge_base:RevKB", Relation: authz.RelationViewer, SubjectRef: "user:bob"},
		},
		PreventEmptyOrgAdmin: true,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := controlstore.DrainFGAOutbox(ctx, control, storeID, modelID, fga, 128); err != nil {
		t.Fatal(err)
	}

	dm, err := authorized.NewDocumentManager(authorized.DocumentManagerOptions{
		Control: control, Objects: objects, Authorizer: fga, TupleWriter: fga,
		Scope: scope, StoreID: storeID, AuthorizationModelID: modelID,
	})
	if err != nil {
		t.Fatal(err)
	}
	roDM, err := authorized.NewDocumentManager(authorized.DocumentManagerOptions{
		Control: control, Objects: objects, Authorizer: fga,
		Scope: scope, AuthorizationModelID: modelID, ReadOnly: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	v1Body := "# Service Guide\n\n## Caching\n\nREV_ONE_BODY.\n"
	v1, err := dm.PutDocument(ctx, "alice", authorized.PutDocumentRequest{Path: "eng/guide.md", Content: v1Body})
	if err != nil {
		t.Fatal(err)
	}
	v2, err := dm.PatchDocument(ctx, "alice", authorized.PatchDocumentRequest{
		Path: "eng/guide.md", Heading: "Caching", Content: "REV_TWO_BODY.", IfMatchETag: v1.ETag,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Bob (viewer) can list and read historical revisions with heading slice,
	// but cannot restore (anti-oracle before If-Match or revision existence).
	hist, err := dm.ListRevisions(ctx, "bob", "eng/guide.md", 0)
	if err != nil || len(hist.Revisions) != 2 {
		t.Fatalf("bob ListRevisions = (%+v, %v), want 2 revisions", hist, err)
	}
	if hist.Revisions[0].Revision != v2.CatalogRevision || hist.Revisions[0].Operation != "update" ||
		hist.Revisions[1].Revision != v1.CatalogRevision || hist.Revisions[1].Operation != "create" {
		t.Fatalf("unexpected revision list: %+v", hist.Revisions)
	}
	readV1, err := dm.ReadDocument(ctx, "bob", authorized.ReadDocumentRequest{
		Path: "eng/guide.md", Revision: v1.CatalogRevision, Heading: "Caching",
	})
	if err != nil || readV1.Revision != v1.CatalogRevision || !strings.Contains(readV1.Content, "REV_ONE_BODY.") {
		t.Fatalf("bob ReadDocument v1 = (%+v, %v)", readV1, err)
	}
	if _, err := dm.RestoreDocument(ctx, "bob", authorized.RestoreDocumentRequest{
		Path: "eng/guide.md", Revision: 999999, IfMatchETag: "stale-etag",
	}); !errors.Is(err, authorized.ErrProtectedContentUnavailable) {
		t.Fatalf("bob RestoreDocument anti-oracle err = %v, want ErrProtectedContentUnavailable", err)
	}
	if _, err := dm.ListRevisions(ctx, "carol", "eng/guide.md", 0); !errors.Is(err, authorized.ErrProtectedContentUnavailable) {
		t.Fatalf("carol ListRevisions err = %v, want ErrProtectedContentUnavailable", err)
	}
	if _, err := dm.ReadDocument(ctx, "carol", authorized.ReadDocumentRequest{Path: "eng/guide.md", Revision: v1.CatalogRevision}); !errors.Is(err, authorized.ErrProtectedContentUnavailable) {
		t.Fatalf("carol ReadDocument rev err = %v, want ErrProtectedContentUnavailable", err)
	}

	// ReadOnly blocks RestoreDocument.
	if _, err := roDM.RestoreDocument(ctx, "alice", authorized.RestoreDocumentRequest{
		Path: "eng/guide.md", Revision: v1.CatalogRevision,
	}); !errors.Is(err, authorized.ErrReadOnlyInstance) {
		t.Fatalf("roDM RestoreDocument err = %v, want ErrReadOnlyInstance", err)
	}

	// Conflict on stale If-Match and 400 on nonexistent revision for authorized writer.
	if _, err := dm.RestoreDocument(ctx, "alice", authorized.RestoreDocumentRequest{
		Path: "eng/guide.md", Revision: v1.CatalogRevision, IfMatchETag: v1.ETag,
	}); !errors.Is(err, authorized.ErrDocumentConflict) {
		t.Fatalf("stale IfMatch RestoreDocument err = %v, want ErrDocumentConflict", err)
	}
	if _, err := dm.RestoreDocument(ctx, "alice", authorized.RestoreDocumentRequest{
		Path: "eng/guide.md", Revision: 999999, IfMatchETag: v2.ETag,
	}); !errors.Is(err, authorized.ErrDocumentInvalidInput) {
		t.Fatalf("missing revision RestoreDocument err = %v, want ErrDocumentInvalidInput", err)
	}

	// Restore v1 creates a new forward revision (history grows 2 -> 3).
	restored, err := dm.RestoreDocument(ctx, "alice", authorized.RestoreDocumentRequest{
		Path: "eng/guide.md", Revision: v1.CatalogRevision, IfMatchETag: v2.ETag,
	})
	if err != nil {
		t.Fatalf("RestoreDocument v1: %v", err)
	}
	after, err := dm.ReadDocument(ctx, "bob", authorized.ReadDocumentRequest{Path: "eng/guide.md"})
	if err != nil || !strings.Contains(after.Content, "REV_ONE_BODY.") || after.ContentDigest != v1.ContentDigest {
		t.Fatalf("active doc after restore = (%+v, %v)", after, err)
	}
	histAfter, err := dm.ListRevisions(ctx, "bob", "eng/guide.md", 10)
	if err != nil || len(histAfter.Revisions) != 3 || histAfter.Revisions[0].Revision != restored.CatalogRevision {
		t.Fatalf("history after restore = (%+v, %v), want 3 revisions", histAfter, err)
	}
}
