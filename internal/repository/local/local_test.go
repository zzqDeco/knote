package local

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zzqDeco/knote/internal/catalog"
	"github.com/zzqDeco/knote/internal/protocol"
	"github.com/zzqDeco/knote/internal/repository"
)

func TestStoreImplementsRepositoryContracts(t *testing.T) {
	var _ repository.Workspace = Store{}
	var _ repository.Versions = Store{}
}

func TestConfigSourcesAndSafeRead(t *testing.T) {
	ctx := context.Background()
	workspace := t.TempDir()
	store := New(workspace)

	mustWrite(t, filepath.Join(workspace, ".knote", "config.yaml"), "workspace: "+workspace+"\nknowledge:\n  namespace: CustomKB\n")
	loaded, err := store.Config(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Workspace != workspace || loaded.Knowledge.Namespace != "CustomKB" {
		t.Fatalf("config load lost fields: %+v", loaded)
	}

	mustWrite(t, filepath.Join(workspace, "sources", "b.txt"), "second\n")
	mustWrite(t, filepath.Join(workspace, "sources", "a.md"), "first\n")
	mustWrite(t, filepath.Join(workspace, "sources", "ignored.pdf"), "ignored\n")
	sources, err := store.ListSources(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got := sourcePaths(sources); strings.Join(got, ",") != "sources/a.md,sources/b.txt" {
		t.Fatalf("unexpected sources: %+v", sources)
	}
	data, err := store.ReadSource(ctx, "sources/a.md")
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "first\n" {
		t.Fatalf("unexpected source content: %q", data)
	}
	if _, err := store.ReadSource(ctx, "../outside.md"); err == nil {
		t.Fatal("path traversal should be rejected")
	}
	if _, err := store.ReadSource(ctx, ".knote/config.yaml"); err == nil {
		t.Fatal("non-source workspace files should be rejected")
	}
	outside := filepath.Join(t.TempDir(), "outside.md")
	mustWrite(t, outside, "secret\n")
	if err := os.Symlink(outside, filepath.Join(workspace, "sources", "linked.md")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if _, err := store.ReadSource(ctx, "sources/linked.md"); err == nil {
		t.Fatal("source symlink resolving outside the workspace should be rejected")
	}
}

func TestArtifactBundleCutoverIsImmutableDeterministicAndHasNoV1FlatExports(t *testing.T) {
	ctx := context.Background()
	workspace := t.TempDir()
	store := New(workspace)
	set := testBundleArtifactSet(t, "prj_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "first")
	if err := writeTestBundle(ctx, store, set); err != nil {
		t.Fatal(err)
	}
	bundleDir := filepath.Join(workspace, "artifacts", "bundles", set.BundleManifest.ProjectionID)
	manifestBefore := mustRead(t, filepath.Join(bundleDir, "manifest.json"))
	pointerBefore := mustRead(t, filepath.Join(workspace, "artifacts", "current.json"))
	if err := writeTestBundle(ctx, store, set); err != nil {
		t.Fatal(err)
	}
	if got := mustRead(t, filepath.Join(bundleDir, "manifest.json")); got != manifestBefore {
		t.Fatal("no-op build changed immutable v2 manifest")
	}
	if got := mustRead(t, filepath.Join(workspace, "artifacts", "current.json")); got != pointerBefore {
		t.Fatal("no-op build changed serving pointer")
	}

	current, err := store.ReadCurrentArtifactManifest(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if current.Version != 2 || current.ProjectionVersion != set.BundleManifest.ProjectionVersion ||
		current.Namespace != set.BundleManifest.Namespace || current.AuthorizationObject != set.BundleManifest.AuthorizationObject {
		t.Fatalf("unexpected current bundle manifest: %+v", current)
	}
	for _, flat := range []string{"manifest.json", "summaries.jsonl", "documents.jsonl"} {
		if _, err := os.Stat(filepath.Join(workspace, "artifacts", flat)); !os.IsNotExist(err) {
			t.Fatalf("unexpected flat v1 compatibility file artifacts/%s: %v", flat, err)
		}
	}

	mustWrite(t, filepath.Join(bundleDir, "summaries.jsonl"), "tampered\n")
	if err := writeTestBundle(ctx, store, set); err == nil || !strings.Contains(err.Error(), "immutable artifact bundle") {
		t.Fatalf("tampered immutable bundle was accepted: %v", err)
	}
}

func TestArtifactPointerFailurePreservesPreviouslyServingBundle(t *testing.T) {
	ctx := context.Background()
	workspace := t.TempDir()
	first := testBundleArtifactSet(t, "prj_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "first")
	second := testBundleArtifactSet(t, "prj_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "second")
	store := New(workspace)
	if err := writeTestBundle(ctx, store, first); err != nil {
		t.Fatal(err)
	}
	failing := Store{
		workspace: workspace,
		beforePointerWrite: func(protocol.ArtifactCurrentPointer) error {
			return errors.New("injected pointer failure")
		},
	}
	if err := writeTestBundle(ctx, failing, second); err == nil || !strings.Contains(err.Error(), "injected pointer failure") {
		t.Fatalf("expected pointer failure, got %v", err)
	}
	current, err := store.ReadCurrentArtifactManifest(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if current.ProjectionID != first.BundleManifest.ProjectionID {
		t.Fatalf("failed build advanced current pointer: %+v", current)
	}
	if _, err := os.Stat(filepath.Join(workspace, "artifacts", "bundles", second.BundleManifest.ProjectionID)); err != nil {
		t.Fatalf("fully written failed candidate may remain immutable for retry: %v", err)
	}
}

func TestPublishArtifactsInitialBaseAllowsExactlyOneCompetingSuccessor(t *testing.T) {
	ctx := context.Background()
	workspace := t.TempDir()
	store := New(workspace)
	first := testBundleArtifactSet(t, "prj_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "first")
	second := testBundleArtifactSet(t, "prj_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "second")
	if err := store.StageArtifacts(ctx, first); err != nil {
		t.Fatal(err)
	}
	if err := store.StageArtifacts(ctx, second); err != nil {
		t.Fatal(err)
	}

	expected := repository.ArtifactPublicationBase{Absent: true}
	assertOneArtifactPublicationSucceeds(t, workspace, expected, first, second)
}

func TestPublishArtifactsSameBaseAllowsExactlyOneDivergentSuccessor(t *testing.T) {
	ctx := context.Background()
	workspace := t.TempDir()
	store := New(workspace)
	base := testBundleArtifactSet(t, "prj_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "base")
	first := testBundleArtifactSet(t, "prj_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "first")
	second := testBundleArtifactSet(t, "prj_cccccccccccccccccccccccccccccccc", "second")
	if err := writeTestBundle(ctx, store, base); err != nil {
		t.Fatal(err)
	}
	if err := store.StageArtifacts(ctx, first); err != nil {
		t.Fatal(err)
	}
	if err := store.StageArtifacts(ctx, second); err != nil {
		t.Fatal(err)
	}

	expected := repository.ArtifactPublicationBase{ProjectionVersion: base.BundleManifest.ProjectionVersion}
	assertOneArtifactPublicationSucceeds(t, workspace, expected, first, second)
}

func TestPublishArtifactsLockWaitHonorsContextCancellation(t *testing.T) {
	workspace := t.TempDir()
	store := New(workspace)
	candidate := testBundleArtifactSet(t, "prj_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "candidate")
	if err := store.StageArtifacts(context.Background(), candidate); err != nil {
		t.Fatal(err)
	}
	lockPath := filepath.Join(workspace, "artifacts", artifactPublicationLockName)
	mustWrite(t, lockPath, `{"token":"active","created_at":"2026-01-01T00:00:00Z"}`)

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel()
	err := store.PublishArtifacts(
		ctx,
		repository.ArtifactPublicationBase{Absent: true},
		candidate.BundleManifest,
	)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("publication waiting on lock returned %v, want context deadline", err)
	}
	if _, err := os.Stat(filepath.Join(workspace, "artifacts", "current.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("canceled publication changed current pointer: %v", err)
	}
}

func TestPublishArtifactsRecoversStaleLock(t *testing.T) {
	ctx := context.Background()
	workspace := t.TempDir()
	store := New(workspace)
	candidate := testBundleArtifactSet(t, "prj_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "candidate")
	if err := store.StageArtifacts(ctx, candidate); err != nil {
		t.Fatal(err)
	}
	lockPath := filepath.Join(workspace, "artifacts", artifactPublicationLockName)
	mustWrite(t, lockPath, `{"token":"abandoned","created_at":"2026-01-01T00:00:00Z"}`)
	staleTime := time.Now().Add(-2 * artifactPublicationLockStale)
	if err := os.Chtimes(lockPath, staleTime, staleTime); err != nil {
		t.Fatal(err)
	}

	if err := store.PublishArtifacts(
		ctx,
		repository.ArtifactPublicationBase{Absent: true},
		candidate.BundleManifest,
	); err != nil {
		t.Fatalf("publish after stale lock recovery: %v", err)
	}
	if _, err := os.Stat(lockPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("publication lock remained after success: %v", err)
	}
}

func assertOneArtifactPublicationSucceeds(
	t *testing.T,
	workspace string,
	expected repository.ArtifactPublicationBase,
	first repository.ArtifactSet,
	second repository.ArtifactSet,
) {
	t.Helper()
	type result struct {
		projectionID string
		err          error
	}
	start := make(chan struct{})
	results := make(chan result, 2)
	for _, candidate := range []repository.ArtifactSet{first, second} {
		candidate := candidate
		go func() {
			<-start
			err := New(workspace).PublishArtifacts(context.Background(), expected, candidate.BundleManifest)
			results <- result{projectionID: candidate.BundleManifest.ProjectionID, err: err}
		}()
	}
	close(start)

	var winner string
	staleFailures := 0
	for range 2 {
		result := <-results
		switch {
		case result.err == nil:
			if winner != "" {
				t.Fatalf("both competing publications succeeded: %s and %s", winner, result.projectionID)
			}
			winner = result.projectionID
		case errors.Is(result.err, repository.ErrArtifactPublicationStaleBase):
			staleFailures++
		default:
			t.Fatalf("competing publication %s failed with unexpected error: %v", result.projectionID, result.err)
		}
	}
	if winner == "" || staleFailures != 1 {
		t.Fatalf("publication results winner=%q stale_failures=%d, want one each", winner, staleFailures)
	}
	current, err := New(workspace).ReadCurrentArtifactManifest(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if current.ProjectionID != winner {
		t.Fatalf("current projection = %s, want successful publication %s", current.ProjectionID, winner)
	}
}

func TestPublishArtifactsRejectsDamagedStagedBundleAndRecovers(t *testing.T) {
	for _, mutation := range []struct {
		name   string
		change func(t *testing.T, path string)
	}{
		{
			name: "corrupted",
			change: func(t *testing.T, path string) {
				t.Helper()
				data, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				mustWrite(t, path, string(append(data, []byte("corrupted\n")...)))
			},
		},
		{
			name: "deleted",
			change: func(t *testing.T, path string) {
				t.Helper()
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "symlinked",
			change: func(t *testing.T, path string) {
				t.Helper()
				data, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				target := filepath.Join(t.TempDir(), filepath.Base(path))
				if err := os.WriteFile(target, data, 0o644); err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target, path); err != nil {
					t.Skipf("symlink unavailable: %v", err)
				}
			},
		},
	} {
		for _, file := range []string{bundleManifestName, "summaries.jsonl", "projection.json"} {
			t.Run(mutation.name+"/"+file, func(t *testing.T) {
				ctx := context.Background()
				workspace := t.TempDir()
				store := New(workspace)
				first := testBundleArtifactSet(t, "prj_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "first")
				candidate := testBundleArtifactSet(t, "prj_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "second")
				if err := writeTestBundle(ctx, store, first); err != nil {
					t.Fatal(err)
				}
				if err := store.StageArtifacts(ctx, candidate); err != nil {
					t.Fatal(err)
				}
				base, err := store.currentArtifactPublicationBase(ctx)
				if err != nil {
					t.Fatal(err)
				}
				pointerBefore := mustRead(t, filepath.Join(workspace, "artifacts", "current.json"))
				bundleDir := filepath.Join(workspace, "artifacts", "bundles", candidate.BundleManifest.ProjectionID)
				publishing := Store{
					workspace: workspace,
					beforePointerWrite: func(protocol.ArtifactCurrentPointer) error {
						mutation.change(t, filepath.Join(bundleDir, file))
						return nil
					},
				}

				if err := publishing.PublishArtifacts(ctx, base, candidate.BundleManifest); err == nil {
					t.Fatalf("published bundle with %s %s", mutation.name, file)
				}
				if pointerAfter := mustRead(t, filepath.Join(workspace, "artifacts", "current.json")); pointerAfter != pointerBefore {
					t.Fatalf("damaged candidate advanced current pointer:\nbefore=%s\nafter=%s", pointerBefore, pointerAfter)
				}

				if err := os.RemoveAll(bundleDir); err != nil {
					t.Fatal(err)
				}
				if err := store.StageArtifacts(ctx, candidate); err != nil {
					t.Fatalf("restage repaired candidate: %v", err)
				}
				if err := store.PublishArtifacts(ctx, base, candidate.BundleManifest); err != nil {
					t.Fatalf("publish repaired candidate: %v", err)
				}
				current, err := store.ReadCurrentArtifactManifest(ctx)
				if err != nil {
					t.Fatal(err)
				}
				if current.ProjectionID != candidate.BundleManifest.ProjectionID {
					t.Fatalf("repaired candidate was not selected: %+v", current)
				}
			})
		}
	}
}

func TestArtifactReadsFailClosedWhenCurrentPointerIsMalformed(t *testing.T) {
	ctx := context.Background()
	workspace := t.TempDir()
	store := New(workspace)
	set := testBundleArtifactSet(t, "prj_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "first")
	if err := writeTestBundle(ctx, store, set); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(workspace, "artifacts", "current.json"), "{}\n")
	if _, err := store.ReadCurrentArtifactManifest(ctx); err == nil {
		t.Fatal("malformed v2 current pointer succeeded unexpectedly")
	}
	if _, err := store.ReadCurrentArtifactBundle(ctx); err == nil {
		t.Fatal("malformed v2 current pointer read bundle unexpectedly")
	}
}

func TestArtifactReadsFailClosedWhenSelectedBundleIsMissing(t *testing.T) {
	ctx := context.Background()
	workspace := t.TempDir()
	store := New(workspace)
	set := testBundleArtifactSet(t, "prj_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "first")
	if err := writeTestBundle(ctx, store, set); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(
		workspace, "artifacts", "bundles", set.BundleManifest.ProjectionID, "manifest.json",
	)); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ReadCurrentArtifactManifest(ctx); err == nil {
		t.Fatal("missing selected bundle succeeded unexpectedly")
	}
	if _, err := store.ReadCurrentArtifactBundle(ctx); err == nil {
		t.Fatal("missing selected bundle read bundle unexpectedly")
	}
}

func TestArtifactBundleRejectsSymlinkedProjectionDirectory(t *testing.T) {
	ctx := context.Background()
	workspace := t.TempDir()
	set := testBundleArtifactSet(t, "prj_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "first")
	bundlesDir := filepath.Join(workspace, "artifacts", "bundles")
	if err := os.MkdirAll(bundlesDir, 0o755); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(bundlesDir, set.BundleManifest.ProjectionID)); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if err := writeTestBundle(ctx, New(workspace), set); err == nil || !strings.Contains(err.Error(), "real directory") {
		t.Fatalf("symlinked bundle directory was accepted: %v", err)
	}
}

func TestArtifactBundleRejectsSymlinkedParents(t *testing.T) {
	for _, parent := range []string{"artifacts", "bundles"} {
		t.Run(parent, func(t *testing.T) {
			ctx := context.Background()
			workspace := t.TempDir()
			outside := t.TempDir()
			link := filepath.Join(workspace, "artifacts")
			if parent == "bundles" {
				if err := os.Mkdir(link, 0o755); err != nil {
					t.Fatal(err)
				}
				link = filepath.Join(link, "bundles")
			}
			if err := os.Symlink(outside, link); err != nil {
				t.Skipf("symlink unavailable: %v", err)
			}
			set := testBundleArtifactSet(t, "prj_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "first")
			if err := writeTestBundle(ctx, New(workspace), set); err == nil || !strings.Contains(err.Error(), "real directory") {
				t.Fatalf("symlinked %s directory was accepted: %v", parent, err)
			}
			escapedBundle := filepath.Join(outside, set.BundleManifest.ProjectionID)
			if parent == "artifacts" {
				escapedBundle = filepath.Join(outside, "bundles", set.BundleManifest.ProjectionID)
			}
			if _, err := os.Stat(escapedBundle); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("bundle escaped through symlinked %s directory: %v", parent, err)
			}
		})
	}
}

func TestArtifactBundleReadRejectsSymlinkedBundlesParent(t *testing.T) {
	ctx := context.Background()
	workspace := t.TempDir()
	store := New(workspace)
	set := testBundleArtifactSet(t, "prj_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "first")
	if err := writeTestBundle(ctx, store, set); err != nil {
		t.Fatal(err)
	}
	bundlesDir := filepath.Join(workspace, "artifacts", "bundles")
	outside := filepath.Join(t.TempDir(), "bundles")
	if err := os.Rename(bundlesDir, outside); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, bundlesDir); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if _, err := store.ReadCurrentArtifactManifest(ctx); err == nil || !strings.Contains(err.Error(), "real directory") {
		t.Fatalf("read accepted symlinked bundles directory: %v", err)
	}
}

func writeTestBundle(ctx context.Context, store Store, set repository.ArtifactSet) error {
	base, err := store.currentArtifactPublicationBase(ctx)
	if err != nil {
		return err
	}
	if err := store.StageArtifacts(ctx, set); err != nil {
		return err
	}
	return store.PublishArtifacts(ctx, base, set.BundleManifest)
}

func testBundleArtifactSet(t *testing.T, projectionID, summary string) repository.ArtifactSet {
	t.Helper()
	generatedAt := time.Unix(42, 0).UTC()
	scope := catalog.Scope{TenantID: "local", KnowledgeBaseID: "test"}
	resourceID, err := protocol.NewStableResourceID(scope.TenantID, scope.KnowledgeBaseID, protocol.ResourceDocument, "sources/test.md")
	if err != nil {
		t.Fatal(err)
	}
	versions := protocol.ResourceVersions{
		Source: "src_0123456789abcdef01234567", Content: "content_test_v1",
		ACL: "authz_0123456789abcdef01234567", Index: "index_" + projectionID,
		Graph: "graph_" + projectionID, Projection: projectionID,
	}
	metadata, err := catalog.NewResourceMetadata(
		scope, protocol.ResourceDocument, "sources/test.md", "document:"+string(resourceID), resourceID,
		protocol.NewContentDigest(summary), versions, catalog.SensitivityInternal, "local",
	)
	if err != nil {
		t.Fatal(err)
	}
	metadata.ServingState = catalog.StatePublished
	metadata.ProjectionStatus = catalog.SucceededProjectionStatus()
	snapshot := catalog.SourceSnapshotRef{
		Scope: scope, SourceID: "workspace", Version: versions.Source, SecurityDomain: "local",
		Digest: protocol.ContentDigest("sha256:" + strings.Repeat("1", 64)), DocumentCount: 1,
	}
	projection, err := catalog.NewProjection(scope, projectionID, snapshot, catalog.StatePublished, []catalog.ResourceMetadata{metadata})
	if err != nil {
		t.Fatal(err)
	}
	graphBindings, claimBindings, err := catalog.ProjectionGraphBindings(projection)
	if err != nil {
		t.Fatal(err)
	}
	manifest := protocol.ArtifactManifest{
		Version: 1, Workspace: "test", GeneratedAt: generatedAt, SourceCount: 1,
		DocumentCount: 1, SummaryCount: 1,
	}
	set := repository.ArtifactSet{
		Manifest: manifest,
		Documents: []protocol.Document{{
			DocumentID: string(resourceID), Path: "sources/test.md", ContentHash: "content-test", Mtime: time.Unix(0, 0).UTC(),
		}},
		Summaries:     []protocol.Summary{{SummaryID: "summary", Text: summary, EvidenceChunkIDs: []string{}}},
		GraphBindings: graphBindings, ClaimBindings: claimBindings, BuildReport: "# report\n",
		BundleManifest: protocol.ArtifactBundleManifest{
			Version: 2, ProjectionID: projectionID, ProjectionVersion: projectionID,
			Namespace:                   "KnoteKB__" + projectionID,
			AuthorizationObject:         "knowledge-base:test:" + projectionID,
			AuthorizationVersion:        "authz_0123456789abcdef01234567",
			GraphBindingContractVersion: protocol.GraphBindingContractVersion,
			SourceSnapshot: protocol.ArtifactSourceSnapshot{
				Version: "src_0123456789abcdef01234567",
				Digest:  strings.Repeat("1", 64), DocumentCount: 1,
			},
			GeneratedAt: generatedAt, Compatibility: manifest,
		},
	}
	projectionJSON, err := json.MarshalIndent(projection, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	set.ProjectionJSON = append(projectionJSON, '\n')
	set.ProjectionResourceCount = len(projection.Resources)
	payloads, err := repository.CanonicalArtifactFiles(set)
	if err != nil {
		t.Fatal(err)
	}
	set.BundleManifest.Files = repository.ArtifactFileDescriptors(payloads)
	return set
}

func mustRead(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestStatusDirtyIgnoresRuntimeFiles(t *testing.T) {
	ctx := context.Background()
	workspace := initRepo(t)
	store := New(workspace)
	mustWrite(t, filepath.Join(workspace, ".knote", "config.yaml"), "workspace: test\n")
	runGit(t, workspace, "add", ".")
	runGit(t, workspace, "commit", "-m", "initial")

	mustWrite(t, filepath.Join(workspace, ".knote", "cache", "idx.bin"), "{}\n")
	mustWrite(t, filepath.Join(workspace, ".knote", "openfga_structural_state.json"), "{}\n")
	status, err := store.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if status.Dirty {
		t.Fatal("runtime cache/state files should not make the knowledge workspace dirty")
	}
	mustWrite(t, filepath.Join(workspace, "sources", "intro.md"), "dirty\n")
	status, err = store.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !status.Dirty {
		t.Fatal("knowledge changes should still make the workspace dirty")
	}
}

func sourcePaths(sources []repository.Source) []string {
	paths := make([]string, 0, len(sources))
	for _, source := range sources {
		paths = append(paths, source.Path)
	}
	return paths
}

func TestGitDirtyIgnoresLeadingSpaceRuntimePathsAndDetectsRenames(t *testing.T) {
	cases := []struct {
		name string
		out  string
		want bool
	}{
		{name: "empty", out: "", want: false},
		{name: "leading space tracked runtime file", out: " M .knote/cache/entry.bin\x00", want: false},
		{name: "untracked runtime state file", out: "?? .knote/openfga_structural_state.json\x00", want: false},
		{name: "multiple runtime files", out: " M .knote/cache/a.bin\x00?? .knote/cluster_state.json\x00", want: false},
		{name: "runtime rename within runtime dir", out: "R  .knote/cache/b\x00.knote/cache/a\x00", want: false},
		{name: "rename out of sources into runtime", out: "R  .knote/cache/leaked.md\x00sources/doc.md\x00", want: true},
		{name: "modified knowledge source", out: " M sources/doc.md\x00", want: true},
		{name: "malformed porcelain entry fails dirty", out: "bad\x00", want: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := porcelainZHasNonRuntimeChanges(tc.out); got != tc.want {
				t.Fatalf("porcelainZHasNonRuntimeChanges(%q) = %v, want %v", tc.out, got, tc.want)
			}
		})
	}

	workspace := initRepo(t)
	mustWrite(t, filepath.Join(workspace, ".knote", "cache", "tracked.txt"), "v1\n")
	runGit(t, workspace, "add", "-f", ".gitignore", ".knote/cache/tracked.txt")
	runGit(t, workspace, "commit", "-m", "initial")

	// Modify only the tracked runtime-only file so git emits leading-space " M .knote/cache/tracked.txt".
	mustWrite(t, filepath.Join(workspace, ".knote", "cache", "tracked.txt"), "v2\n")
	if (gitClient{workspace: workspace}).Dirty(context.Background()) {
		t.Fatal("modifying a runtime-only path with leading-space porcelain status must not mark workspace dirty")
	}

	mustWrite(t, filepath.Join(workspace, "sources", "note.md"), "# Note\n")
	if !(gitClient{workspace: workspace}).Dirty(context.Background()) {
		t.Fatal("adding a knowledge source must mark workspace dirty")
	}
}

func initRepo(t *testing.T) string {
	t.Helper()
	workspace := t.TempDir()
	runGit(t, workspace, "init")
	runGit(t, workspace, "config", "user.email", "knote@example.com")
	runGit(t, workspace, "config", "user.name", "knote")
	mustWrite(t, filepath.Join(workspace, ".gitignore"), ".knote/sessions/\n")
	return workspace
}

func mustWrite(t *testing.T, path string, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func runGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, out)
	}
	return string(out)
}
