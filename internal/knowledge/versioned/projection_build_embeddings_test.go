package versioned

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/zzqDeco/knote/internal/protocol"
	"github.com/zzqDeco/knote/internal/repository/local"
)

type spyBuildEmbedder struct {
	model  string
	calls  [][]string
	factor float64
}

func (e *spyBuildEmbedder) Model() string { return e.model }

func (e *spyBuildEmbedder) Embed(_ context.Context, texts []string) ([][]float64, error) {
	e.calls = append(e.calls, append([]string(nil), texts...))
	f := e.factor
	if f == 0 {
		f = 1
	}
	out := make([][]float64, len(texts))
	for i, text := range texts {
		out[i] = []float64{float64(len(text)+1) * f, float64(i + 1)}
	}
	return out, nil
}

func TestVersionedBuildPersistsEmbeddingsAndReusesUnchangedDigests(t *testing.T) {
	workspace := t.TempDir()
	writeSourceFile := func(name, content string) {
		t.Helper()
		path := filepath.Join(workspace, "sources", name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	writeSourceFile("alpha.md", "# Alpha Guide\n\nAlpha security architecture specification.\n")
	writeSourceFile("beta.md", "# Beta Guide\n\nBeta operational runbook content.\n")

	store := local.New(workspace)
	embedder := &spyBuildEmbedder{model: "test-embed-v1"}
	svc := New(Options{
		Workspace: workspace,
		Repo:      store,
		Versions:  store,
		Mode:      ModeNative,
		Embedder:  embedder,
	})

	// 1. Cold build computes and persists embeddings.jsonl covered by manifest.json.
	res1, err := svc.Build(context.Background())
	if err != nil {
		t.Fatalf("first Build: %v", err)
	}
	if len(embedder.calls) != 1 || len(embedder.calls[0]) == 0 {
		t.Fatalf("expected 1 cold embedder call, got %+v", embedder.calls)
	}
	if res1.BuildData["embedding_model"] != "test-embed-v1" || res1.BuildData["embedding_reused"] != 0 {
		t.Fatalf("unexpected cold embedding build metadata: %+v", res1.BuildData)
	}
	bundle1, err := store.ReadCurrentArtifactBundle(context.Background())
	if err != nil {
		t.Fatalf("ReadCurrentArtifactBundle: %v", err)
	}
	if len(bundle1.Files[protocol.EmbeddingsArtifactPath]) == 0 {
		t.Fatal("expected embeddings.jsonl to be present in published bundle")
	}

	// 2. Idempotent rebuild reuses 100% of vectors with ZERO embedder calls.
	embedder.calls = nil
	res2, err := svc.Build(context.Background())
	if err != nil {
		t.Fatalf("second Build: %v", err)
	}
	if len(embedder.calls) != 0 {
		t.Fatalf("idempotent rebuild unexpectedly called embedder: %+v", embedder.calls)
	}
	if res2.BundleManifest.ProjectionVersion != res1.BundleManifest.ProjectionVersion {
		t.Fatalf("idempotent projection drifted: %s != %s", res2.BundleManifest.ProjectionVersion, res1.BundleManifest.ProjectionVersion)
	}
	if res2.BuildData["embedding_computed"] != 0 || res2.BuildData["embedding_reused"] != res1.BuildData["embedding_count"] {
		t.Fatalf("expected full embedding reuse on noop build, got %+v", res2.BuildData)
	}

	// 3. Edit only beta.md -> alpha.md digests are reused; only changed texts are embedded.
	writeSourceFile("beta.md", "# Beta Guide\n\nUpdated beta runbook revision two.\n")
	embedder.calls = nil
	res3, err := svc.Build(context.Background())
	if err != nil {
		t.Fatalf("incremental Build: %v", err)
	}
	reused, _ := res3.BuildData["embedding_reused"].(int)
	computed, _ := res3.BuildData["embedding_computed"].(int)
	if reused == 0 || computed == 0 || len(embedder.calls) != 1 || len(embedder.calls[0]) != computed {
		t.Fatalf("expected partial reuse + partial compute, got buildData=%+v calls=%d", res3.BuildData, len(embedder.calls))
	}

	// 4. Switching embedding model invalidates reuse and produces a distinct projection version.
	embedderV2 := &spyBuildEmbedder{model: "test-embed-v2", factor: 2}
	svcV2 := New(Options{
		Workspace: workspace,
		Repo:      store,
		Versions:  store,
		Mode:      ModeNative,
		Embedder:  embedderV2,
	})
	res4, err := svcV2.Build(context.Background())
	if err != nil {
		t.Fatalf("model switch Build: %v", err)
	}
	if res4.BundleManifest.ProjectionVersion == res3.BundleManifest.ProjectionVersion {
		t.Fatal("switching embedding model must produce a distinct projection_version")
	}
	if res4.BuildData["embedding_reused"] != 0 || res4.BuildData["embedding_model"] != "test-embed-v2" {
		t.Fatalf("switching model should recompute all vectors, got %+v", res4.BuildData)
	}
}
