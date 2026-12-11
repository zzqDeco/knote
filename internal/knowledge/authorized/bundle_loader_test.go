package authorized_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/zzqDeco/knote/internal/catalog"
	"github.com/zzqDeco/knote/internal/knowledge/authorized"
	"github.com/zzqDeco/knote/internal/knowledge/kag"
	"github.com/zzqDeco/knote/internal/knowledge/versioned"
	"github.com/zzqDeco/knote/internal/protocol"
	"github.com/zzqDeco/knote/internal/repository"
	"github.com/zzqDeco/knote/internal/repository/local"
)

func TestBundleEvidenceLoaderUsesOnlyExactSelectedContent(t *testing.T) {
	ctx := context.Background()
	workspace := t.TempDir()
	if err := os.MkdirAll(filepath.Join(workspace, "sources"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workspace, "sources", "intro.md"), []byte("# Intro\n\nknote is local-first.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	store := local.New(workspace)
	service := versioned.New(versioned.Options{
		Workspace: workspace, Repo: store, Backend: bundleLoaderBackend{}, Mode: versioned.ModeFake,
	})
	if _, err := service.Build(ctx); err != nil {
		t.Fatal(err)
	}

	loader, err := authorized.NewBundleEvidenceLoader(store)
	if err != nil {
		t.Fatal(err)
	}
	scope, err := loader.CurrentAuthorizationScope(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if scope.TenantID != "local" || scope.KnowledgeBaseID == "" || scope.ACLWatermark == "" || scope.ProjectionVersion == "" {
		t.Fatalf("unexpected selected authorization scope: %+v", scope)
	}

	snapshot, err := store.ReadCurrentArtifactBundle(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var projection catalog.Projection
	if err := json.Unmarshal(snapshot.Files["projection.json"], &projection); err != nil {
		t.Fatal(err)
	}
	handles := make(map[protocol.ResourceType]protocol.ResourceHandle)
	for _, metadata := range projection.Resources {
		handle, err := metadata.ServingHandle()
		if err != nil {
			t.Fatal(err)
		}
		if _, exists := handles[handle.Type]; !exists {
			handles[handle.Type] = handle
		}
	}
	requested := []protocol.ResourceHandle{
		handles[protocol.ResourceChunk],
		handles[protocol.ResourceClaim],
		handles[protocol.ResourceEntity],
	}
	items, err := loader.Load(ctx, requested)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != len(requested) {
		t.Fatalf("loaded %d items, want %d", len(items), len(requested))
	}
	for index, item := range items {
		if item.Resource != requested[index] || protocol.NewContentDigest(item.Content) != requested[index].ContentDigest {
			t.Fatalf("loaded item %d does not match exact handle: %+v", index, item)
		}
		if len(item.Supports) == 0 {
			t.Fatalf("loaded item %d has no provenance", index)
		}
	}
	entity := items[2]
	for _, support := range entity.Supports {
		if support.Resource.Type != protocol.ResourceDocument || len(support.Evidence) != 1 ||
			support.Evidence[0].Type != protocol.ResourceChunk ||
			support.Evidence[0].AuthorizationResourceID != support.Resource.ResourceID {
			t.Fatalf("entity support does not bind chunk evidence to its parent document: %+v", support)
		}
	}

	stale := requested[0]
	stale.ContentDigest = protocol.NewContentDigest("stale")
	if _, err := loader.Load(ctx, []protocol.ResourceHandle{stale}); err == nil {
		t.Fatal("loader accepted a stale exact handle")
	}
	if _, err := loader.Load(ctx, []protocol.ResourceHandle{handles[protocol.ResourceDocument]}); err == nil {
		t.Fatal("loader accepted document metadata without selected bundle content")
	}
}

func TestBundleEvidenceLoaderRejectsTamperedSnapshot(t *testing.T) {
	snapshot := buildSelectedSnapshot(t)
	handle := selectedHandle(t, snapshot, protocol.ResourceEntity)
	snapshot.Files["entities.jsonl"] = append(snapshot.Files["entities.jsonl"], []byte("tampered")...)
	loader, err := authorized.NewBundleEvidenceLoader(staticSelectedReader{snapshot: snapshot})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := loader.Load(context.Background(), []protocol.ResourceHandle{handle}); err == nil {
		t.Fatal("loader accepted a digest-invalid selected snapshot")
	}
}

func TestBundleEvidenceLoaderAuthorizationScopeDoesNotReadEvidence(t *testing.T) {
	snapshot := buildSelectedSnapshot(t)
	bundleReads := 0
	loader, err := authorized.NewBundleEvidenceLoader(staticSelectedReader{
		snapshot: snapshot, bundleReads: &bundleReads,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := loader.CurrentAuthorizationScope(context.Background()); err != nil {
		t.Fatal(err)
	}
	if bundleReads != 0 {
		t.Fatalf("authorization scope read %d evidence bundles before authorization", bundleReads)
	}
}

func buildSelectedSnapshot(t *testing.T) repository.SelectedArtifactBundle {
	t.Helper()
	workspace := t.TempDir()
	if err := os.MkdirAll(filepath.Join(workspace, "sources"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workspace, "sources", "intro.md"), []byte("body"), 0o644); err != nil {
		t.Fatal(err)
	}
	store := local.New(workspace)
	service := versioned.New(versioned.Options{
		Workspace: workspace, Repo: store, Backend: bundleLoaderBackend{}, Mode: versioned.ModeFake,
	})
	if _, err := service.Build(context.Background()); err != nil {
		t.Fatal(err)
	}
	snapshot, err := store.ReadCurrentArtifactBundle(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return snapshot
}

func TestBundleEvidenceLoaderCachesVerifiedBundleAcrossLoadsAndInvalidatesOnPointerSwap(t *testing.T) {
	ctx := context.Background()
	workspace := t.TempDir()
	if err := os.MkdirAll(filepath.Join(workspace, "sources"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workspace, "sources", "intro.md"), []byte("# Intro\n\nfirst version body.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	store := local.New(workspace)
	service := versioned.New(versioned.Options{
		Workspace: workspace, Repo: store, Backend: bundleLoaderBackend{}, Mode: versioned.ModeFake,
	})
	if _, err := service.Build(ctx); err != nil {
		t.Fatal(err)
	}
	firstSnapshot, err := store.ReadCurrentArtifactBundle(ctx)
	if err != nil {
		t.Fatal(err)
	}
	firstChunk := selectedHandle(t, firstSnapshot, protocol.ResourceChunk)

	bundleReads := 0
	reader := &mutableSelectedReader{snapshot: firstSnapshot, bundleReads: &bundleReads}
	loader, err := authorized.NewBundleEvidenceLoader(reader)
	if err != nil {
		t.Fatal(err)
	}

	items, err := loader.Load(ctx, []protocol.ResourceHandle{firstChunk})
	if err != nil {
		t.Fatalf("first Load: %v", err)
	}
	if bundleReads != 1 || !strings.Contains(items[0].Content, "first version body") {
		t.Fatalf("first Load bundleReads=%d content=%q", bundleReads, items[0].Content)
	}
	if _, err := loader.Load(ctx, []protocol.ResourceHandle{firstChunk}); err != nil {
		t.Fatalf("second Load: %v", err)
	}
	if bundleReads != 1 {
		t.Fatalf("second Load on unchanged manifest read bundle %d times, want 1", bundleReads)
	}

	// Rebuild with updated source content and swap serving pointer.
	if err := os.WriteFile(filepath.Join(workspace, "sources", "intro.md"), []byte("# Intro\n\nsecond version body.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Build(ctx); err != nil {
		t.Fatal(err)
	}
	secondSnapshot, err := store.ReadCurrentArtifactBundle(ctx)
	if err != nil {
		t.Fatal(err)
	}
	secondChunk := selectedHandle(t, secondSnapshot, protocol.ResourceChunk)
	reader.setSnapshot(secondSnapshot)

	updated, err := loader.Load(ctx, []protocol.ResourceHandle{secondChunk})
	if err != nil {
		t.Fatalf("Load after pointer swap: %v", err)
	}
	if bundleReads != 2 || !strings.Contains(updated[0].Content, "second version body") {
		t.Fatalf("post-swap Load bundleReads=%d content=%q", bundleReads, updated[0].Content)
	}
}

type mutableSelectedReader struct {
	mu          sync.Mutex
	snapshot    repository.SelectedArtifactBundle
	bundleReads *int
}

func (r *mutableSelectedReader) setSnapshot(snapshot repository.SelectedArtifactBundle) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.snapshot = snapshot
}

func (r *mutableSelectedReader) ReadCurrentArtifactMetadata(context.Context) (repository.SelectedArtifactMetadata, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return repository.SelectedArtifactMetadata{
		Manifest:       r.snapshot.Manifest,
		ProjectionJSON: append([]byte(nil), r.snapshot.Files["projection.json"]...),
	}.Clone(), nil
}

func (r *mutableSelectedReader) ReadCurrentArtifactBundle(context.Context) (repository.SelectedArtifactBundle, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.bundleReads != nil {
		(*r.bundleReads)++
	}
	return r.snapshot.Clone(), nil
}

type staticSelectedReader struct {
	snapshot    repository.SelectedArtifactBundle
	bundleReads *int
}

func (r staticSelectedReader) ReadCurrentArtifactMetadata(context.Context) (repository.SelectedArtifactMetadata, error) {
	return repository.SelectedArtifactMetadata{
		Manifest:       r.snapshot.Manifest,
		ProjectionJSON: append([]byte(nil), r.snapshot.Files["projection.json"]...),
	}.Clone(), nil
}

func (r staticSelectedReader) ReadCurrentArtifactBundle(context.Context) (repository.SelectedArtifactBundle, error) {
	if r.bundleReads != nil {
		(*r.bundleReads)++
	}
	return r.snapshot.Clone(), nil
}

func selectedHandle(
	t *testing.T,
	snapshot repository.SelectedArtifactBundle,
	resourceType protocol.ResourceType,
) protocol.ResourceHandle {
	t.Helper()
	var projection catalog.Projection
	if err := json.Unmarshal(snapshot.Files["projection.json"], &projection); err != nil {
		t.Fatal(err)
	}
	for _, metadata := range projection.Resources {
		if metadata.Type != resourceType || !metadata.IsServing() {
			continue
		}
		handle, err := metadata.ServingHandle()
		if err != nil {
			t.Fatal(err)
		}
		return handle
	}
	t.Fatalf("selected projection has no serving %s", resourceType)
	return protocol.ResourceHandle{}
}

type bundleLoaderBackend struct{}

func (bundleLoaderBackend) Build(context.Context) (kag.Response, error) {
	return kag.Response{Data: map[string]any{"mode": "fake"}}, nil
}

func (bundleLoaderBackend) Query(context.Context, string) (kag.Response, error) {
	return kag.Response{Data: map[string]any{"answer": "fake", "mode": "fake"}}, nil
}

func (bundleLoaderBackend) Explain(context.Context, string) (kag.Response, error) {
	return kag.Response{Data: map[string]any{"answer": "fake", "mode": "fake"}}, nil
}

func (b bundleLoaderBackend) BuildInNamespace(ctx context.Context, _, _ string) (kag.Response, error) {
	return b.Build(ctx)
}

func (b bundleLoaderBackend) BuildInNamespaceWithCorpus(ctx context.Context, _, _ string, _ []kag.CorpusRecord) (kag.Response, error) {
	return b.Build(ctx)
}

func (b bundleLoaderBackend) QueryInNamespace(ctx context.Context, _ string, query string) (kag.Response, error) {
	return b.Query(ctx, query)
}

func (b bundleLoaderBackend) ExplainInNamespace(ctx context.Context, _ string, query string) (kag.Response, error) {
	return b.Explain(ctx, query)
}

func TestLocalStoreReadCurrentArtifactPointer(t *testing.T) {
	ctx := context.Background()
	workspace := t.TempDir()
	store := local.New(workspace)

	if _, err := store.ReadCurrentArtifactPointer(ctx); !errors.Is(err, repository.ErrArtifactCurrentNotFound) {
		t.Fatalf("missing artifacts ReadCurrentArtifactPointer err = %v, want ErrArtifactCurrentNotFound", err)
	}

	if err := os.MkdirAll(filepath.Join(workspace, "sources"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workspace, "sources", "intro.md"), []byte("# Intro\n\npointer test.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	service := versioned.New(versioned.Options{
		Workspace: workspace, Repo: store, Backend: bundleLoaderBackend{}, Mode: versioned.ModeFake,
	})
	buildRes, err := service.Build(ctx)
	if err != nil {
		t.Fatal(err)
	}

	pointer, err := store.ReadCurrentArtifactPointer(ctx)
	if err != nil {
		t.Fatalf("ReadCurrentArtifactPointer: %v", err)
	}
	if pointer.ProjectionID != buildRes.BundleManifest.ProjectionID ||
		pointer.ProjectionVersion != buildRes.BundleManifest.ProjectionVersion {
		t.Fatalf("unexpected pointer: %+v", pointer)
	}

	// Corrupting manifest.json and projection.json must not affect ReadCurrentArtifactPointer,
	// proving it reads only artifacts/current.json.
	bundleDir := filepath.Join(workspace, "artifacts", "bundles", pointer.ProjectionID)
	if err := os.WriteFile(filepath.Join(bundleDir, "manifest.json"), []byte("corrupt"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bundleDir, "projection.json"), []byte("corrupt"), 0o644); err != nil {
		t.Fatal(err)
	}
	pointerOnly, err := store.ReadCurrentArtifactPointer(ctx)
	if err != nil {
		t.Fatalf("ReadCurrentArtifactPointer after corrupting bundle files: %v", err)
	}
	if pointerOnly != pointer {
		t.Fatalf("pointer mismatch: got %+v want %+v", pointerOnly, pointer)
	}

	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := store.ReadCurrentArtifactPointer(canceledCtx); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled ReadCurrentArtifactPointer err = %v, want context.Canceled", err)
	}

	// Symlink current.json must be rejected.
	pointerPath := filepath.Join(workspace, "artifacts", "current.json")
	pointerBytes, err := os.ReadFile(pointerPath)
	if err != nil {
		t.Fatal(err)
	}
	symlinkTarget := filepath.Join(t.TempDir(), "current.json")
	if err := os.WriteFile(symlinkTarget, pointerBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(pointerPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(symlinkTarget, pointerPath); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if _, err := store.ReadCurrentArtifactPointer(ctx); err == nil || !strings.Contains(err.Error(), "regular file") {
		t.Fatalf("symlink ReadCurrentArtifactPointer err = %v, want regular file error", err)
	}
}

func TestBundleEvidenceLoaderPointerCacheHitsAndInvalidation(t *testing.T) {
	ctx := context.Background()
	workspace := t.TempDir()
	if err := os.MkdirAll(filepath.Join(workspace, "sources"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workspace, "sources", "intro.md"), []byte("# Intro\n\npointer v1 body.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	store := local.New(workspace)
	service := versioned.New(versioned.Options{
		Workspace: workspace, Repo: store, Backend: bundleLoaderBackend{}, Mode: versioned.ModeFake,
	})
	if _, err := service.Build(ctx); err != nil {
		t.Fatal(err)
	}
	v1Pointer, err := store.ReadCurrentArtifactPointer(ctx)
	if err != nil {
		t.Fatal(err)
	}
	v1Snapshot, err := store.ReadCurrentArtifactBundle(ctx)
	if err != nil {
		t.Fatal(err)
	}
	v1Chunk := selectedHandle(t, v1Snapshot, protocol.ResourceChunk)

	if err := os.WriteFile(filepath.Join(workspace, "sources", "intro.md"), []byte("# Intro\n\npointer v2 body.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Build(ctx); err != nil {
		t.Fatal(err)
	}
	v2Pointer, err := store.ReadCurrentArtifactPointer(ctx)
	if err != nil {
		t.Fatal(err)
	}
	v2Snapshot, err := store.ReadCurrentArtifactBundle(ctx)
	if err != nil {
		t.Fatal(err)
	}
	v2Chunk := selectedHandle(t, v2Snapshot, protocol.ResourceChunk)

	spy := &pointerSpySelectedReader{
		pointer:  v1Pointer,
		snapshot: v1Snapshot,
	}
	loader, err := authorized.NewBundleEvidenceLoader(spy)
	if err != nil {
		t.Fatal(err)
	}

	scope1, err := loader.CurrentAuthorizationScope(ctx)
	if err != nil {
		t.Fatalf("first CurrentAuthorizationScope: %v", err)
	}
	if spy.pointerReads != 2 || spy.metadataReads != 1 || spy.bundleReads != 0 {
		t.Fatalf("after cold scope: pointer=%d metadata=%d bundle=%d", spy.pointerReads, spy.metadataReads, spy.bundleReads)
	}
	scope2, err := loader.CurrentAuthorizationScope(ctx)
	if err != nil {
		t.Fatalf("warm CurrentAuthorizationScope: %v", err)
	}
	if scope2 != scope1 {
		t.Fatalf("warm scope = %+v, want %+v", scope2, scope1)
	}
	if spy.pointerReads != 3 || spy.metadataReads != 1 || spy.bundleReads != 0 {
		t.Fatalf("after warm scope: pointer=%d metadata=%d bundle=%d", spy.pointerReads, spy.metadataReads, spy.bundleReads)
	}

	items1, err := loader.Load(ctx, []protocol.ResourceHandle{v1Chunk})
	if err != nil {
		t.Fatalf("first Load: %v", err)
	}
	if !strings.Contains(items1[0].Content, "pointer v1 body") {
		t.Fatalf("unexpected v1 content: %q", items1[0].Content)
	}
	if spy.pointerReads != 5 || spy.metadataReads != 1 || spy.bundleReads != 1 {
		t.Fatalf("after cold load: pointer=%d metadata=%d bundle=%d", spy.pointerReads, spy.metadataReads, spy.bundleReads)
	}
	if _, err := loader.Load(ctx, []protocol.ResourceHandle{v1Chunk}); err != nil {
		t.Fatalf("warm Load: %v", err)
	}
	if spy.pointerReads != 6 || spy.metadataReads != 1 || spy.bundleReads != 1 {
		t.Fatalf("after warm load: pointer=%d metadata=%d bundle=%d", spy.pointerReads, spy.metadataReads, spy.bundleReads)
	}

	// Swap pointer to v2 -> invalidates both scope and index caches.
	spy.setState(v2Pointer, v2Snapshot)
	scopeV2, err := loader.CurrentAuthorizationScope(ctx)
	if err != nil {
		t.Fatalf("post-swap CurrentAuthorizationScope: %v", err)
	}
	if scopeV2.ProjectionVersion != v2Pointer.ProjectionVersion {
		t.Fatalf("post-swap scope version = %q, want %q", scopeV2.ProjectionVersion, v2Pointer.ProjectionVersion)
	}
	if spy.pointerReads != 8 || spy.metadataReads != 2 || spy.bundleReads != 1 {
		t.Fatalf("after post-swap scope: pointer=%d metadata=%d bundle=%d", spy.pointerReads, spy.metadataReads, spy.bundleReads)
	}
	items2, err := loader.Load(ctx, []protocol.ResourceHandle{v2Chunk})
	if err != nil {
		t.Fatalf("post-swap Load: %v", err)
	}
	if !strings.Contains(items2[0].Content, "pointer v2 body") {
		t.Fatalf("unexpected v2 content: %q", items2[0].Content)
	}
	if spy.pointerReads != 10 || spy.metadataReads != 2 || spy.bundleReads != 2 {
		t.Fatalf("after post-swap load: pointer=%d metadata=%d bundle=%d", spy.pointerReads, spy.metadataReads, spy.bundleReads)
	}

	// Loading before CurrentAuthorizationScope also warms the scope cache.
	freshSpy := &pointerSpySelectedReader{pointer: v2Pointer, snapshot: v2Snapshot}
	freshLoader, err := authorized.NewBundleEvidenceLoader(freshSpy)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := freshLoader.Load(ctx, []protocol.ResourceHandle{v2Chunk}); err != nil {
		t.Fatalf("fresh Load: %v", err)
	}
	if _, err := freshLoader.CurrentAuthorizationScope(ctx); err != nil {
		t.Fatalf("scope after Load: %v", err)
	}
	if freshSpy.metadataReads != 0 || freshSpy.bundleReads != 1 || freshSpy.pointerReads != 3 {
		t.Fatalf("load-warmed scope reads: pointer=%d metadata=%d bundle=%d", freshSpy.pointerReads, freshSpy.metadataReads, freshSpy.bundleReads)
	}
}

func TestBundleEvidenceLoaderPointerFailClosedOnDriftAndMismatch(t *testing.T) {
	ctx := context.Background()
	workspace := t.TempDir()
	if err := os.MkdirAll(filepath.Join(workspace, "sources"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workspace, "sources", "intro.md"), []byte("# Intro\n\nv1.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	store := local.New(workspace)
	service := versioned.New(versioned.Options{
		Workspace: workspace, Repo: store, Backend: bundleLoaderBackend{}, Mode: versioned.ModeFake,
	})
	if _, err := service.Build(ctx); err != nil {
		t.Fatal(err)
	}
	v1Pointer, err := store.ReadCurrentArtifactPointer(ctx)
	if err != nil {
		t.Fatal(err)
	}
	v1Snapshot, err := store.ReadCurrentArtifactBundle(ctx)
	if err != nil {
		t.Fatal(err)
	}
	v1Chunk := selectedHandle(t, v1Snapshot, protocol.ResourceChunk)

	if err := os.WriteFile(filepath.Join(workspace, "sources", "intro.md"), []byte("# Intro\n\nv2.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Build(ctx); err != nil {
		t.Fatal(err)
	}
	v2Pointer, err := store.ReadCurrentArtifactPointer(ctx)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Metadata ProjectionID mismatch against pointer fails closed.
	mismatchSpy := &pointerSpySelectedReader{
		pointer:  v2Pointer,
		snapshot: v1Snapshot,
	}
	mismatchLoader, err := authorized.NewBundleEvidenceLoader(mismatchSpy)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mismatchLoader.CurrentAuthorizationScope(ctx); err == nil {
		t.Fatal("CurrentAuthorizationScope accepted pointer/metadata projection mismatch")
	}
	if _, err := mismatchLoader.Load(ctx, []protocol.ResourceHandle{v1Chunk}); err == nil {
		t.Fatal("Load accepted pointer/bundle projection mismatch")
	}

	// 2. Pointer drift between initial read and post-read verification fails closed and does not cache.
	driftScopeSpy := &pointerSpySelectedReader{
		pointer:  v1Pointer,
		snapshot: v1Snapshot,
		onMetadata: func(r *pointerSpySelectedReader) {
			r.pointer = v2Pointer
		},
	}
	driftScopeLoader, err := authorized.NewBundleEvidenceLoader(driftScopeSpy)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := driftScopeLoader.CurrentAuthorizationScope(ctx); err == nil {
		t.Fatal("CurrentAuthorizationScope accepted drifted pointer")
	}

	driftLoadSpy := &pointerSpySelectedReader{
		pointer:  v1Pointer,
		snapshot: v1Snapshot,
		onBundle: func(r *pointerSpySelectedReader) {
			r.pointer = v2Pointer
		},
	}
	driftLoadLoader, err := authorized.NewBundleEvidenceLoader(driftLoadSpy)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := driftLoadLoader.Load(ctx, []protocol.ResourceHandle{v1Chunk}); err == nil {
		t.Fatal("Load accepted drifted pointer")
	}
}

type pointerSpySelectedReader struct {
	mu            sync.Mutex
	pointer       protocol.ArtifactCurrentPointer
	snapshot      repository.SelectedArtifactBundle
	pointerReads  int
	metadataReads int
	bundleReads   int
	onMetadata    func(*pointerSpySelectedReader)
	onBundle      func(*pointerSpySelectedReader)
}

func (r *pointerSpySelectedReader) setState(pointer protocol.ArtifactCurrentPointer, snapshot repository.SelectedArtifactBundle) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pointer = pointer
	r.snapshot = snapshot
}

func (r *pointerSpySelectedReader) ReadCurrentArtifactPointer(context.Context) (protocol.ArtifactCurrentPointer, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pointerReads++
	return r.pointer, nil
}

func (r *pointerSpySelectedReader) ReadCurrentArtifactMetadata(context.Context) (repository.SelectedArtifactMetadata, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.metadataReads++
	if r.onMetadata != nil {
		r.onMetadata(r)
	}
	return repository.SelectedArtifactMetadata{
		Manifest:       r.snapshot.Manifest,
		ProjectionJSON: append([]byte(nil), r.snapshot.Files["projection.json"]...),
	}.Clone(), nil
}

func (r *pointerSpySelectedReader) ReadCurrentArtifactBundle(context.Context) (repository.SelectedArtifactBundle, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.bundleReads++
	if r.onBundle != nil {
		r.onBundle(r)
	}
	return r.snapshot.Clone(), nil
}
