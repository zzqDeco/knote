package local

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"github.com/zzqDeco/knote/internal/repository"
)

func TestPruneOldArtifactBundlesNoOpsAndSafety(t *testing.T) {
	ctx := context.Background()

	t.Run("missing artifacts and bundles directories", func(t *testing.T) {
		store := New(t.TempDir())
		pruned, err := store.PruneOldArtifactBundles(ctx, 5)
		if err != nil || pruned != 0 {
			t.Fatalf("PruneOldArtifactBundles on empty workspace = (%d, %v), want (0, nil)", pruned, err)
		}
	})

	t.Run("retain <= 0 is a no-op", func(t *testing.T) {
		workspace := t.TempDir()
		store := New(workspace)
		b1 := testBundleArtifactSetWithTime(t, "prj_11111111111111111111111111111111", "one", time.Unix(100, 0).UTC())
		b2 := testBundleArtifactSetWithTime(t, "prj_22222222222222222222222222222222", "two", time.Unix(200, 0).UTC())
		b3 := testBundleArtifactSetWithTime(t, "prj_33333333333333333333333333333333", "three", time.Unix(300, 0).UTC())
		for _, set := range []repository.ArtifactSet{b1, b2, b3} {
			if err := store.WriteArtifacts(ctx, set); err != nil {
				t.Fatal(err)
			}
		}

		for _, retain := range []int{0, -1, -10} {
			pruned, err := store.PruneOldArtifactBundles(ctx, retain)
			if err != nil || pruned != 0 {
				t.Fatalf("PruneOldArtifactBundles(%d) = (%d, %v), want (0, nil)", retain, pruned, err)
			}
		}
		if got := listBundleDirs(t, workspace); len(got) != 3 {
			t.Fatalf("bundles changed when GC disabled: %v", got)
		}
	})

	t.Run("pre-publication staging without current.json is untouched", func(t *testing.T) {
		workspace := t.TempDir()
		store := New(workspace)
		b1 := testBundleArtifactSetWithTime(t, "prj_11111111111111111111111111111111", "one", time.Unix(100, 0).UTC())
		b2 := testBundleArtifactSetWithTime(t, "prj_22222222222222222222222222222222", "two", time.Unix(200, 0).UTC())
		for _, set := range []repository.ArtifactSet{b1, b2} {
			if err := store.StageArtifacts(ctx, set); err != nil {
				t.Fatal(err)
			}
		}
		pruned, err := store.PruneOldArtifactBundles(ctx, 1)
		if err != nil || pruned != 0 {
			t.Fatalf("PruneOldArtifactBundles before current.json = (%d, %v), want (0, nil)", pruned, err)
		}
		if got := listBundleDirs(t, workspace); len(got) != 2 {
			t.Fatalf("staged bundles were pruned prematurely: %v", got)
		}
	})

	t.Run("ignores non-dirs, symlinks, and dot-prefixed temp dirs", func(t *testing.T) {
		workspace := t.TempDir()
		store := New(workspace)
		b1 := testBundleArtifactSetWithTime(t, "prj_11111111111111111111111111111111", "one", time.Unix(100, 0).UTC())
		b2 := testBundleArtifactSetWithTime(t, "prj_22222222222222222222222222222222", "two", time.Unix(200, 0).UTC())
		b3 := testBundleArtifactSetWithTime(t, "prj_33333333333333333333333333333333", "three", time.Unix(300, 0).UTC())
		for _, set := range []repository.ArtifactSet{b1, b2, b3} {
			if err := store.WriteArtifacts(ctx, set); err != nil {
				t.Fatal(err)
			}
		}

		bundlesDir := filepath.Join(workspace, "artifacts", "bundles")
		regularFile := filepath.Join(bundlesDir, "README.txt")
		if err := os.WriteFile(regularFile, []byte("keep me"), 0o644); err != nil {
			t.Fatal(err)
		}
		stagingTmp := filepath.Join(bundlesDir, ".bundle-staging-tmp")
		if err := os.MkdirAll(stagingTmp, 0o755); err != nil {
			t.Fatal(err)
		}
		linkTarget := filepath.Join(t.TempDir(), "outside")
		if err := os.MkdirAll(linkTarget, 0o755); err != nil {
			t.Fatal(err)
		}
		linkPath := filepath.Join(bundlesDir, "prj_99999999999999999999999999999999")
		symlinkCreated := os.Symlink(linkTarget, linkPath) == nil

		pruned, err := store.PruneOldArtifactBundles(ctx, 2)
		if err != nil {
			t.Fatalf("PruneOldArtifactBundles: %v", err)
		}
		if pruned != 1 {
			t.Fatalf("pruned = %d, want 1", pruned)
		}
		if _, err := os.Stat(regularFile); err != nil {
			t.Fatalf("regular file in bundles dir was removed: %v", err)
		}
		if _, err := os.Stat(stagingTmp); err != nil {
			t.Fatalf("dot-prefixed temp dir was removed: %v", err)
		}
		if symlinkCreated {
			if _, err := os.Lstat(linkPath); err != nil {
				t.Fatalf("symlink entry was removed: %v", err)
			}
		}
	})
}

func TestPruneOldArtifactBundlesPreservesActiveServingBundleEvenIfOldest(t *testing.T) {
	ctx := context.Background()
	workspace := t.TempDir()
	store := New(workspace)

	b1 := testBundleArtifactSetWithTime(t, "prj_11111111111111111111111111111111", "oldest-active", time.Unix(100, 0).UTC())
	b2 := testBundleArtifactSetWithTime(t, "prj_22222222222222222222222222222222", "middle-old", time.Unix(200, 0).UTC())
	b3 := testBundleArtifactSetWithTime(t, "prj_33333333333333333333333333333333", "middle-new", time.Unix(300, 0).UTC())
	b4 := testBundleArtifactSetWithTime(t, "prj_44444444444444444444444444444444", "newest-staged", time.Unix(400, 0).UTC())

	// Publish b1 as active serving bundle, then stage newer unselected candidates b2, b3, b4.
	if err := store.WriteArtifacts(ctx, b1); err != nil {
		t.Fatal(err)
	}
	for _, set := range []repository.ArtifactSet{b2, b3, b4} {
		if err := store.StageArtifacts(ctx, set); err != nil {
			t.Fatal(err)
		}
	}

	// retain=2: keep active b1 (1 slot) + newest b4 (1 slot) = 2 total; prune b2 and b3.
	pruned, err := store.PruneOldArtifactBundles(ctx, 2)
	if err != nil {
		t.Fatalf("PruneOldArtifactBundles(2): %v", err)
	}
	if pruned != 2 {
		t.Fatalf("pruned = %d, want 2", pruned)
	}
	got := listBundleDirs(t, workspace)
	want := []string{b1.BundleManifest.ProjectionID, b4.BundleManifest.ProjectionID}
	sort.Strings(want)
	if len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("remaining bundles = %v, want %v", got, want)
	}

	// Active serving bundle remains readable and valid.
	selected, err := store.ReadCurrentArtifactBundle(ctx)
	if err != nil {
		t.Fatalf("ReadCurrentArtifactBundle after prune: %v", err)
	}
	if selected.Manifest.ProjectionID != b1.BundleManifest.ProjectionID {
		t.Fatalf("active bundle = %s, want %s", selected.Manifest.ProjectionID, b1.BundleManifest.ProjectionID)
	}

	// retain=1: keeps only active b1, prunes b4.
	pruned, err = store.PruneOldArtifactBundles(ctx, 1)
	if err != nil {
		t.Fatalf("PruneOldArtifactBundles(1): %v", err)
	}
	if pruned != 1 {
		t.Fatalf("pruned = %d, want 1", pruned)
	}
	got = listBundleDirs(t, workspace)
	if len(got) != 1 || got[0] != b1.BundleManifest.ProjectionID {
		t.Fatalf("remaining bundles after retain=1 = %v, want [%s]", got, b1.BundleManifest.ProjectionID)
	}
}

func TestPruneOldArtifactBundlesTieBreakAndModTimeFallback(t *testing.T) {
	ctx := context.Background()

	t.Run("equal manifest timestamps tie-break by directory name descending", func(t *testing.T) {
		workspace := t.TempDir()
		store := New(workspace)
		sameTime := time.Unix(42, 0).UTC()
		b1 := testBundleArtifactSetWithTime(t, "prj_11111111111111111111111111111111", "one", sameTime)
		b2 := testBundleArtifactSetWithTime(t, "prj_22222222222222222222222222222222", "two", sameTime)
		b3 := testBundleArtifactSetWithTime(t, "prj_33333333333333333333333333333333", "three", sameTime)

		if err := store.WriteArtifacts(ctx, b1); err != nil {
			t.Fatal(err)
		}
		if err := store.StageArtifacts(ctx, b2); err != nil {
			t.Fatal(err)
		}
		if err := store.StageArtifacts(ctx, b3); err != nil {
			t.Fatal(err)
		}

		pruned, err := store.PruneOldArtifactBundles(ctx, 2)
		if err != nil {
			t.Fatalf("PruneOldArtifactBundles: %v", err)
		}
		if pruned != 1 {
			t.Fatalf("pruned = %d, want 1", pruned)
		}
		got := listBundleDirs(t, workspace)
		want := []string{b1.BundleManifest.ProjectionID, b3.BundleManifest.ProjectionID}
		sort.Strings(want)
		if len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
			t.Fatalf("tie-break kept %v, want %v", got, want)
		}
	})

	t.Run("missing or zero Compatibility.GeneratedAt falls back to dir ModTime", func(t *testing.T) {
		workspace := t.TempDir()
		store := New(workspace)
		active := testBundleArtifactSetWithTime(t, "prj_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "active", time.Unix(10, 0).UTC())
		if err := store.WriteArtifacts(ctx, active); err != nil {
			t.Fatal(err)
		}

		bundlesDir := filepath.Join(workspace, "artifacts", "bundles")
		oldNoManifest := filepath.Join(bundlesDir, "prj_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
		newZeroGenAt := filepath.Join(bundlesDir, "prj_cccccccccccccccccccccccccccccccc")
		if err := os.MkdirAll(oldNoManifest, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(newZeroGenAt, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(newZeroGenAt, bundleManifestName), []byte(`{"version":2}`), 0o644); err != nil {
			t.Fatal(err)
		}

		oldTime := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
		newTime := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
		if err := os.Chtimes(oldNoManifest, oldTime, oldTime); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(newZeroGenAt, newTime, newTime); err != nil {
			t.Fatal(err)
		}

		pruned, err := store.PruneOldArtifactBundles(ctx, 2)
		if err != nil {
			t.Fatalf("PruneOldArtifactBundles: %v", err)
		}
		if pruned != 1 {
			t.Fatalf("pruned = %d, want 1", pruned)
		}
		got := listBundleDirs(t, workspace)
		want := []string{active.BundleManifest.ProjectionID, filepath.Base(newZeroGenAt)}
		sort.Strings(want)
		if len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
			t.Fatalf("modtime fallback kept %v, want %v", got, want)
		}
	})
}

func testBundleArtifactSetWithTime(t *testing.T, projectionID, summary string, generatedAt time.Time) repository.ArtifactSet {
	t.Helper()
	set := testBundleArtifactSet(t, projectionID, summary)
	set.Manifest.GeneratedAt = generatedAt
	set.BundleManifest.GeneratedAt = generatedAt
	set.BundleManifest.Compatibility = set.Manifest
	payloads, err := repository.CanonicalArtifactFiles(set)
	if err != nil {
		t.Fatal(err)
	}
	set.BundleManifest.Files = repository.ArtifactFileDescriptors(payloads)
	// Ensure JSON marshaling stays valid.
	if _, err := json.Marshal(set.BundleManifest); err != nil {
		t.Fatal(err)
	}
	return set
}

func listBundleDirs(t *testing.T, workspace string) []string {
	t.Helper()
	bundlesDir := filepath.Join(workspace, "artifacts", "bundles")
	entries, err := os.ReadDir(bundlesDir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		if entry.IsDir() && entry.Name()[0] != '.' {
			names = append(names, entry.Name())
		}
	}
	sort.Strings(names)
	return names
}

func TestPruneOldArtifactBundlesPrunesObsoleteProjectionJournals(t *testing.T) {
	ctx := context.Background()
	workspace := t.TempDir()
	store := New(workspace)

	ids := []string{
		"prj_11111111111111111111111111111111",
		"prj_22222222222222222222222222222222",
		"prj_33333333333333333333333333333333",
		"prj_44444444444444444444444444444444",
	}
	bases := []string{
		"projection-empty-000000000000000000000000",
		ids[0],
		ids[1],
		ids[2],
	}
	for i, id := range ids {
		set := testBundleArtifactSetWithTime(t, id, id, time.Unix(int64((i+1)*100), 0).UTC())
		if err := store.WriteArtifacts(ctx, set); err != nil {
			t.Fatal(err)
		}
		journalDir := filepath.Join(store.ProjectionStoreRoot(), "by-base", bases[i], "successors", id, "runs", "run-"+id)
		if err := os.MkdirAll(journalDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(journalDir, "run.json"), []byte(`{}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Add a symlink inside an obsolete successors dir and verify GC never follows or removes it.
	linkTarget := filepath.Join(t.TempDir(), "outside-journal")
	if err := os.MkdirAll(linkTarget, 0o755); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(store.ProjectionStoreRoot(), "by-base", bases[3], "successors", "prj_99999999999999999999999999999999")
	symlinkCreated := os.Symlink(linkTarget, linkPath) == nil

	pruned, err := store.PruneOldArtifactBundles(ctx, 2)
	if err != nil {
		t.Fatalf("PruneOldArtifactBundles: %v", err)
	}
	if pruned != 2 {
		t.Fatalf("pruned = %d, want 2", pruned)
	}

	// Only ids[2] and ids[3] remain in artifacts/bundles and in .knote/projections/by-base/*/successors/*.
	for i, id := range ids {
		projJournal := filepath.Join(store.ProjectionStoreRoot(), "by-base", bases[i], "successors", id)
		_, statErr := os.Stat(projJournal)
		if i < 2 {
			if !os.IsNotExist(statErr) {
				t.Fatalf("obsolete journal %s was not pruned: err=%v", projJournal, statErr)
			}
			// Empty obsolete base dir must also be cleaned up.
			baseDir := filepath.Join(store.ProjectionStoreRoot(), "by-base", bases[i])
			if _, baseErr := os.Stat(baseDir); !os.IsNotExist(baseErr) {
				t.Fatalf("empty obsolete base dir %s remained: err=%v", baseDir, baseErr)
			}
		} else if statErr != nil {
			t.Fatalf("retained journal %s was unexpectedly removed: %v", projJournal, statErr)
		}
	}
	if symlinkCreated {
		if _, err := os.Lstat(linkPath); err != nil {
			t.Fatalf("symlink inside successors was unexpectedly removed: %v", err)
		}
		if _, err := os.Stat(linkTarget); err != nil {
			t.Fatalf("symlink target outside workspace was affected: %v", err)
		}
	}
}
