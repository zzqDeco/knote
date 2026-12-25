package versioned

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zzqDeco/knote/internal/repository/local"
)

func TestVersionedBuildIncrementalChunkReuseParityWithColdBuild(t *testing.T) {
	ctx := context.Background()
	writeSource := func(workspace, name, content string) {
		t.Helper()
		path := filepath.Join(workspace, "sources", name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	multiChunkAlpha := "# Alpha Architecture\n\n" + strings.Repeat("Zero-trust enterprise retrieval enforces OpenFGA ReBAC before BM25 scoring. ", 35) + "\n"
	multiChunkBetaV1 := "# Beta 指南\n\n" + strings.Repeat("多字节中文内容切分与内容摘要增量复用校验。 ", 50) + "\n"
	multiChunkBetaV2 := "# Beta 指南修订版\n\n" + strings.Repeat("更新后的文档内容触发局部重切分但保持整体确定性。 ", 50) + "\n"
	multiChunkGamma := "# Gamma Runbook\n\n" + strings.Repeat("Deterministic bundle publication guarantees reproducible projection versions. ", 35) + "\n"

	// Workspace 1: build v1, then edit beta.md and rebuild incrementally (reusing alpha & gamma chunks).
	incWS := t.TempDir()
	writeSource(incWS, "alpha.md", multiChunkAlpha)
	writeSource(incWS, "beta.md", multiChunkBetaV1)
	writeSource(incWS, "gamma.md", multiChunkGamma)

	incStore := local.New(incWS)
	incSvc := New(Options{
		Workspace: incWS,
		Repo:      incStore,
		Versions:  incStore,
		Mode:      ModeNative,
	})
	if _, err := incSvc.Build(ctx); err != nil {
		t.Fatalf("initial incremental build: %v", err)
	}
	writeSource(incWS, "beta.md", multiChunkBetaV2)
	incRes, err := incSvc.Build(ctx)
	if err != nil {
		t.Fatalf("second incremental build: %v", err)
	}
	incBundle, err := incStore.ReadCurrentArtifactBundle(ctx)
	if err != nil {
		t.Fatalf("ReadCurrentArtifactBundle (incremental): %v", err)
	}

	// Verify batch_receipts.json was written for the projection run.
	batchMatches, err := filepath.Glob(filepath.Join(incStore.ProjectionStoreRoot(), "by-base", "*", "successors", incRes.BundleManifest.ProjectionVersion, "runs", "*", "results", "batch_receipts.json"))
	if err != nil || len(batchMatches) == 0 {
		t.Fatalf("expected batch_receipts.json for projection %s, glob=(%v, %v)", incRes.BundleManifest.ProjectionVersion, batchMatches, err)
	}

	// Workspace 2: cold build directly from the final v2 sources.
	coldWS := t.TempDir()
	writeSource(coldWS, "alpha.md", multiChunkAlpha)
	writeSource(coldWS, "beta.md", multiChunkBetaV2)
	writeSource(coldWS, "gamma.md", multiChunkGamma)

	coldStore := local.New(coldWS)
	coldSvc := New(Options{
		Workspace: coldWS,
		Repo:      coldStore,
		Versions:  coldStore,
		Mode:      ModeNative,
	})
	coldRes, err := coldSvc.Build(ctx)
	if err != nil {
		t.Fatalf("cold build: %v", err)
	}
	coldBundle, err := coldStore.ReadCurrentArtifactBundle(ctx)
	if err != nil {
		t.Fatalf("ReadCurrentArtifactBundle (cold): %v", err)
	}

	if incRes.BundleManifest.ProjectionVersion != coldRes.BundleManifest.ProjectionVersion {
		t.Fatalf("projection version mismatch: incremental=%s cold=%s", incRes.BundleManifest.ProjectionVersion, coldRes.BundleManifest.ProjectionVersion)
	}
	if len(incBundle.Files) != len(coldBundle.Files) {
		t.Fatalf("bundle file count mismatch: incremental=%d cold=%d", len(incBundle.Files), len(coldBundle.Files))
	}
	for name, coldBytes := range coldBundle.Files {
		incBytes, ok := incBundle.Files[name]
		if !ok {
			t.Fatalf("incremental bundle missing file %s", name)
		}
		if !bytes.Equal(incBytes, coldBytes) {
			t.Fatalf("artifact file %s differs between incremental chunk reuse and cold build", name)
		}
	}
}
