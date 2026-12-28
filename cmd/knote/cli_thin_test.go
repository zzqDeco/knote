package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestThinCLICommandsAgainstMockRemoteServer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/healthz":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":           "ok",
				"backend":          "hybrid",
				"projection_ready": true,
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/kbs":
			_ = json.NewEncoder(w).Encode(listKBsResultCLI{
				DefaultKB: "eng",
				KnowledgeBases: []kbSummaryCLI{
					{KBID: "eng", TenantID: "acme", OrgID: "acme", IsDefault: true},
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/documents":
			_ = json.NewEncoder(w).Encode(cliListDocumentsResult{
				Folders: []cliFolderSummary{{Path: "eng", Depth: 1}},
				Documents: []cliDocumentSummary{
					{Path: "eng/guide.md", Title: "Guide", ETag: `"v1"`, ContentDigest: "sha256:0000"},
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/documents/eng/guide.md":
			_ = json.NewEncoder(w).Encode(cliReadDocumentResult{
				Path:    "eng/guide.md",
				Title:   "Guide",
				ETag:    `"v1"`,
				Content: "# Guide\n\nRemote body.\n",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	var stdout, stderr bytes.Buffer
	if code := runCLI([]string{"status", "--endpoint", srv.URL, "--json"}, nil, &stdout, &stderr); code != 0 {
		t.Fatalf("status failed: code=%d stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), `"status": "ok"`) {
		t.Fatalf("unexpected status output: %s", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := runCLI([]string{"kb", "list", "--endpoint", srv.URL, "--token", "tok"}, nil, &stdout, &stderr); code != 0 {
		t.Fatalf("kb list failed: code=%d stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "eng") {
		t.Fatalf("unexpected kb list output: %s", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := runCLI([]string{"doc", "get", "eng/guide.md", "--endpoint", srv.URL, "--token", "tok"}, nil, &stdout, &stderr); code != 0 {
		t.Fatalf("doc get failed: code=%d stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "Remote body.") {
		t.Fatalf("unexpected doc get output: %s", stdout.String())
	}

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "new.md"), []byte("# New\n\nBody.\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := runCLI([]string{"sync", "--dry-run", "--prefix", "eng", "--endpoint", srv.URL, "--token", "tok", dir}, nil, &stdout, &stderr); code != 0 {
		t.Fatalf("sync --dry-run failed: code=%d stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "created=1") {
		t.Fatalf("unexpected sync dry-run output: %s", stdout.String())
	}
}
