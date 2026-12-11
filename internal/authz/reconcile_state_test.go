package authz

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/zzqDeco/knote/internal/catalog"
	"github.com/zzqDeco/knote/internal/protocol"
)

func TestStructuralReconcileStateValidate(t *testing.T) {
	proj, err := ProjectCatalogStructuralTuples(testStructuralProjectionWithDerivedAndChunkEntities(t, "projection-v1"), "acme")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)

	valid := StructuralReconcileState{
		Version:              StructuralReconcileStateVersion,
		StoreID:              openFGATestStoreID,
		AuthorizationModelID: openFGATestModelID,
		Projection:           proj,
		UpdatedAt:            now,
	}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid state failed validation: %v", err)
	}

	cases := []struct {
		name   string
		mutate func(*StructuralReconcileState)
	}{
		{name: "bad version", mutate: func(s *StructuralReconcileState) { s.Version = 2 }},
		{name: "zero version", mutate: func(s *StructuralReconcileState) { s.Version = 0 }},
		{name: "invalid store id", mutate: func(s *StructuralReconcileState) { s.StoreID = "not-a-ulid" }},
		{name: "invalid model id", mutate: func(s *StructuralReconcileState) { s.AuthorizationModelID = "latest" }},
		{name: "invalid projection", mutate: func(s *StructuralReconcileState) { s.Projection.ProjectionVersion = "" }},
		{name: "zero updated_at", mutate: func(s *StructuralReconcileState) { s.UpdatedAt = time.Time{} }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			candidate := valid
			tc.mutate(&candidate)
			if err := candidate.Validate(); !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("Validate() error = %v, want ErrInvalidRequest", err)
			}
		})
	}
}

func TestLoadSaveStructuralReconcileStateRoundTripAndAtomicity(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, ".knote", "nested", "openfga_structural_state.json")

	// Missing file returns (zero, false, nil).
	loaded, ok, err := LoadStructuralReconcileState(statePath)
	if err != nil || ok || loaded.Version != 0 {
		t.Fatalf("missing state = (%+v, %t, %v), want (zero, false, nil)", loaded, ok, err)
	}

	projV1, err := ProjectCatalogStructuralTuples(testStructuralProjectionWithDerivedAndChunkEntities(t, "projection-v1"), "acme")
	if err != nil {
		t.Fatal(err)
	}
	stateV1 := StructuralReconcileState{
		Version:              StructuralReconcileStateVersion,
		StoreID:              openFGATestStoreID,
		AuthorizationModelID: openFGATestModelID,
		Projection:           projV1,
		UpdatedAt:            time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC),
	}
	if err := SaveStructuralReconcileState(statePath, stateV1); err != nil {
		t.Fatalf("SaveStructuralReconcileState v1: %v", err)
	}

	raw, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasSuffix(raw, []byte("\n")) {
		t.Fatalf("persisted state lacks trailing newline: %q", raw)
	}

	loadedV1, ok, err := LoadStructuralReconcileState(statePath)
	if err != nil || !ok {
		t.Fatalf("LoadStructuralReconcileState v1 = (%t, %v)", ok, err)
	}
	if !reflect.DeepEqual(loadedV1, stateV1) {
		t.Fatalf("round-trip mismatch:\ngot:  %+v\nwant: %+v", loadedV1, stateV1)
	}

	// Overwrite with updated projection.
	projV2, err := ProjectCatalogStructuralTuples(testStructuralProjectionWithDerivedAndChunkEntities(t, "projection-v2"), "acme")
	if err != nil {
		t.Fatal(err)
	}
	stateV2 := StructuralReconcileState{
		Version:              StructuralReconcileStateVersion,
		StoreID:              openFGATestStoreID,
		AuthorizationModelID: openFGATestModelID,
		Projection:           projV2,
		UpdatedAt:            time.Date(2026, 5, 1, 11, 0, 0, 0, time.UTC),
	}
	if err := SaveStructuralReconcileState(statePath, stateV2); err != nil {
		t.Fatalf("SaveStructuralReconcileState v2: %v", err)
	}
	loadedV2, ok, err := LoadStructuralReconcileState(statePath)
	if err != nil || !ok {
		t.Fatalf("LoadStructuralReconcileState v2 = (%t, %v)", ok, err)
	}
	if !reflect.DeepEqual(loadedV2, stateV2) {
		t.Fatalf("overwrite mismatch:\ngot:  %+v\nwant: %+v", loadedV2, stateV2)
	}

	// Verify no temporary or backup files remain in parent directory.
	entries, err := os.ReadDir(filepath.Dir(statePath))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != filepath.Base(statePath) {
		t.Fatalf("unexpected leftover files in state dir: %+v", entries)
	}
}

func TestLoadSaveStructuralReconcileStateValidationAndSymlinkRejection(t *testing.T) {
	dir := t.TempDir()

	for _, badPath := range []string{"", "   ", ".", "..", " " + filepath.Join(dir, "state.json")} {
		if _, _, err := LoadStructuralReconcileState(badPath); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("Load(%q) error = %v, want ErrInvalidRequest", badPath, err)
		}
	}

	// Corrupt JSON fails cleanly.
	corruptPath := filepath.Join(dir, "corrupt.json")
	if err := os.WriteFile(corruptPath, []byte("{broken json"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadStructuralReconcileState(corruptPath); err == nil {
		t.Fatal("expected error loading corrupt JSON state")
	}

	// Directory path is rejected as non-regular.
	subDir := filepath.Join(dir, "subdir")
	if err := os.Mkdir(subDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadStructuralReconcileState(subDir); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("Load(dir) error = %v, want ErrInvalidRequest", subDir)
	}

	proj, err := ProjectCatalogStructuralTuples(testStructuralProjectionWithDerivedAndChunkEntities(t, "projection-v1"), "acme")
	if err != nil {
		t.Fatal(err)
	}
	valid := StructuralReconcileState{
		Version:              StructuralReconcileStateVersion,
		StoreID:              openFGATestStoreID,
		AuthorizationModelID: openFGATestModelID,
		Projection:           proj,
		UpdatedAt:            time.Now().UTC(),
	}
	if err := SaveStructuralReconcileState(subDir, valid); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("Save(dir) error = %v, want ErrInvalidRequest", err)
	}

	// Symlink target is rejected on both Load and Save.
	target := filepath.Join(dir, "real.json")
	if err := SaveStructuralReconcileState(target, valid); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(dir, "link.json")
	if err := os.Symlink(target, linkPath); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if _, _, err := LoadStructuralReconcileState(linkPath); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("Load(symlink) error = %v, want ErrInvalidRequest", err)
	}
	if err := SaveStructuralReconcileState(linkPath, valid); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("Save(symlink) error = %v, want ErrInvalidRequest", err)
	}
}

func TestSaveStructuralReconcileStateBackupFallbackPreservesExistingOnError(t *testing.T) {
	proj1, err := ProjectCatalogStructuralTuples(testStructuralProjectionWithDerivedAndChunkEntities(t, "projection-v1"), "acme")
	if err != nil {
		t.Fatal(err)
	}
	proj2, err := ProjectCatalogStructuralTuples(testStructuralProjectionWithDerivedAndChunkEntities(t, "projection-v2"), "acme")
	if err != nil {
		t.Fatal(err)
	}
	state1 := StructuralReconcileState{
		Version: StructuralReconcileStateVersion, StoreID: openFGATestStoreID, AuthorizationModelID: openFGATestModelID,
		Projection: proj1, UpdatedAt: time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC),
	}
	state2 := StructuralReconcileState{
		Version: StructuralReconcileStateVersion, StoreID: openFGATestStoreID, AuthorizationModelID: openFGATestModelID,
		Projection: proj2, UpdatedAt: time.Date(2026, 5, 1, 11, 0, 0, 0, time.UTC),
	}

	t.Run("windows-like overwrite via backup succeeds and removes backup", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "state.json")
		if err := SaveStructuralReconcileState(path, state1); err != nil {
			t.Fatal(err)
		}

		// Simulate os.Rename(tmp, path) failing when destination exists, then
		// succeeding once path is moved to backup.
		fakeRename := func(src, dst string) error {
			if dst == path && !strings.HasSuffix(src, ".bak") {
				if _, err := os.Lstat(dst); err == nil {
					return os.ErrExist
				}
			}
			return os.Rename(src, dst)
		}
		if err := saveStructuralReconcileState(path, state2, fakeRename); err != nil {
			t.Fatalf("save with backup fallback failed: %v", err)
		}
		got, ok, err := LoadStructuralReconcileState(path)
		if err != nil || !ok || !reflect.DeepEqual(got, state2) {
			t.Fatalf("got=(%+v, %t, %v), want state2", got, ok, err)
		}
		entries, err := os.ReadDir(filepath.Dir(path))
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 1 || entries[0].Name() != "state.json" {
			t.Fatalf("leftover files after backup fallback: %+v", entries)
		}
	})

	t.Run("failure after backup restores existing file without leaving path missing", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "state.json")
		if err := SaveStructuralReconcileState(path, state1); err != nil {
			t.Fatal(err)
		}

		fakeRename := func(src, dst string) error {
			if dst == path && strings.HasSuffix(src, ".tmp") {
				return errors.New("injected replace failure")
			}
			return os.Rename(src, dst)
		}
		if err := saveStructuralReconcileState(path, state2, fakeRename); err == nil {
			t.Fatal("expected save failure")
		}
		got, ok, err := LoadStructuralReconcileState(path)
		if err != nil || !ok || !reflect.DeepEqual(got, state1) {
			t.Fatalf("existing state lost or corrupted after error: (%+v, %t, %v)", got, ok, err)
		}
		entries, err := os.ReadDir(filepath.Dir(path))
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 1 || entries[0].Name() != "state.json" {
			t.Fatalf("leftover files after restore: %+v", entries)
		}
	})

	t.Run("backup rename failure preserves original file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "state.json")
		if err := SaveStructuralReconcileState(path, state1); err != nil {
			t.Fatal(err)
		}

		fakeRename := func(src, dst string) error {
			return errors.New("injected rename failure")
		}
		if err := saveStructuralReconcileState(path, state2, fakeRename); err == nil {
			t.Fatal("expected save failure")
		}
		got, ok, err := LoadStructuralReconcileState(path)
		if err != nil || !ok || !reflect.DeepEqual(got, state1) {
			t.Fatalf("existing state changed after error: (%+v, %t, %v)", got, ok, err)
		}
	})
}

func TestPreviousProjectionForScopeFallback(t *testing.T) {
	proj, err := ProjectCatalogStructuralTuples(testStructuralProjectionWithDerivedAndChunkEntities(t, "projection-v1"), "acme")
	if err != nil {
		t.Fatal(err)
	}
	state := StructuralReconcileState{
		Version:              StructuralReconcileStateVersion,
		StoreID:              openFGATestStoreID,
		AuthorizationModelID: openFGATestModelID,
		Projection:           proj,
		UpdatedAt:            time.Now().UTC(),
	}

	if got := PreviousProjectionForScope(state, false, openFGATestStoreID, openFGATestModelID, proj); len(got.Tuples) != 0 || got.ProjectionVersion != "" {
		t.Fatalf("hasState=false returned non-zero projection: %+v", got)
	}
	if got := PreviousProjectionForScope(state, true, openFGATestStoreID, openFGATestModelID, proj); !reflect.DeepEqual(got, proj) {
		t.Fatalf("matching scope did not return saved projection: %+v", got)
	}

	otherStore := "01GXSB9YR785C4FYS3C0RTG7B9"
	otherModel := "01GXSB9YR785C4FYS3C0RTG7B2"

	mismatches := []struct {
		name    string
		storeID string
		modelID string
		desired StructuralTupleProjection
	}{
		{name: "store mismatch", storeID: otherStore, modelID: openFGATestModelID, desired: proj},
		{name: "model mismatch", storeID: openFGATestStoreID, modelID: otherModel, desired: proj},
		{
			name: "org mismatch", storeID: openFGATestStoreID, modelID: openFGATestModelID,
			desired: StructuralTupleProjection{
				ProjectionVersion: "projection-v2", OrganizationObject: "organization:globex", KnowledgeBaseObject: proj.KnowledgeBaseObject,
			},
		},
		{
			name: "kb mismatch", storeID: openFGATestStoreID, modelID: openFGATestModelID,
			desired: StructuralTupleProjection{
				ProjectionVersion: "projection-v2", OrganizationObject: proj.OrganizationObject, KnowledgeBaseObject: "knowledge_base:kb-other",
			},
		},
	}
	for _, tc := range mismatches {
		t.Run(tc.name, func(t *testing.T) {
			got := PreviousProjectionForScope(state, true, tc.storeID, tc.modelID, tc.desired)
			if got.ProjectionVersion != "" || got.OrganizationObject != "" || got.KnowledgeBaseObject != "" || len(got.Tuples) != 0 {
				t.Fatalf("expected zero bootstrap fallback on %s, got %+v", tc.name, got)
			}
		})
	}
}

func TestStructuralReconcileDeltaPlanningWithPersistedState(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "openfga_structural_state.json")

	// Build two-document projection, then remove one document and add another.
	p1Cat := testTwoDocumentProjection(t, "projection-v1", true, false)
	p1, err := ProjectCatalogStructuralTuples(p1Cat, "acme")
	if err != nil {
		t.Fatal(err)
	}
	if err := SaveStructuralReconcileState(statePath, StructuralReconcileState{
		Version:              StructuralReconcileStateVersion,
		StoreID:              openFGATestStoreID,
		AuthorizationModelID: openFGATestModelID,
		Projection:           p1,
		UpdatedAt:            time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	// Simulate removing doc-b and adding doc-c (rename).
	p2Cat := testTwoDocumentProjection(t, "projection-v2", false, true)
	p2, err := ProjectCatalogStructuralTuples(p2Cat, "acme")
	if err != nil {
		t.Fatal(err)
	}

	loaded, hasState, err := LoadStructuralReconcileState(statePath)
	if err != nil || !hasState {
		t.Fatalf("load saved state = (%t, %v)", hasState, err)
	}
	prev := PreviousProjectionForScope(loaded, hasState, openFGATestStoreID, openFGATestModelID, p2)
	delta, err := PlanStructuralTupleDelta(openFGATestStoreID, openFGATestModelID, prev, p2)
	if err != nil {
		t.Fatalf("PlanStructuralTupleDelta: %v", err)
	}
	if len(delta.Writes) == 0 || len(delta.Deletes) == 0 {
		t.Fatalf("expected both writes and deletes for rename, got writes=%d deletes=%d", len(delta.Writes), len(delta.Deletes))
	}

	deletedObjects := map[string]bool{}
	for _, tuple := range delta.Deletes {
		deletedObjects[tuple.Object] = true
	}
	if !deletedObjects["document:doc-b"] {
		t.Fatalf("expected document:doc-b in deletes, got %+v", delta.Deletes)
	}
	writtenObjects := map[string]bool{}
	for _, tuple := range delta.Writes {
		writtenObjects[tuple.Object] = true
	}
	if !writtenObjects["document:doc-c"] {
		t.Fatalf("expected document:doc-c in writes, got %+v", delta.Writes)
	}
}

func testTwoDocumentProjection(t *testing.T, projectionVersion string, includeDocB, includeDocC bool) catalog.Projection {
	t.Helper()
	scope := catalog.Scope{TenantID: "tenant-authz", KnowledgeBaseID: "kb-authz"}
	versions := protocol.ResourceVersions{
		Source: "source-v1", Content: "content-v1", ACL: "acl-v1",
		Index: "index-v1", Graph: "graph-v1", Projection: projectionVersion,
	}
	docA := testPublishedMetadata(t, scope, protocol.ResourceDocument, "doc-a", "document:doc-a", protocol.NewContentDigest("doc-a"), versions)
	resources := []catalog.ResourceMetadata{docA}
	docs := []catalog.SourceDocumentSnapshot{{
		SourceKey: "doc-a", SourceVersion: versions.Source, ContentDigest: docA.ContentDigest,
		ACLVersion: versions.ACL, AuthorizationObject: docA.AuthorizationObject,
		Sensitivity: catalog.SensitivityInternal, SecurityDomain: "security-authz",
	}}
	if includeDocB {
		docB := testPublishedMetadata(t, scope, protocol.ResourceDocument, "doc-b", "document:doc-b", protocol.NewContentDigest("doc-b"), versions)
		resources = append(resources, docB)
		docs = append(docs, catalog.SourceDocumentSnapshot{
			SourceKey: "doc-b", SourceVersion: versions.Source, ContentDigest: docB.ContentDigest,
			ACLVersion: versions.ACL, AuthorizationObject: docB.AuthorizationObject,
			Sensitivity: catalog.SensitivityInternal, SecurityDomain: "security-authz",
		})
	}
	if includeDocC {
		docC := testPublishedMetadata(t, scope, protocol.ResourceDocument, "doc-c", "document:doc-c", protocol.NewContentDigest("doc-c"), versions)
		resources = append(resources, docC)
		docs = append(docs, catalog.SourceDocumentSnapshot{
			SourceKey: "doc-c", SourceVersion: versions.Source, ContentDigest: docC.ContentDigest,
			ACLVersion: versions.ACL, AuthorizationObject: docC.AuthorizationObject,
			Sensitivity: catalog.SensitivityInternal, SecurityDomain: "security-authz",
		})
	}
	snapshot, err := catalog.NewSourceSnapshot(scope, "source-authz", versions.Source, "security-authz", docs)
	if err != nil {
		t.Fatal(err)
	}
	projection, err := catalog.NewProjection(scope, projectionVersion, snapshot.Ref(), catalog.StatePublished, resources)
	if err != nil {
		t.Fatal(err)
	}
	return projection
}
