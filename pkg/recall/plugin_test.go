package recall_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/zzqDeco/knote/pkg/recall"
)

type stubPlugin struct {
	name string
	mode recall.DataMode
}

func (s stubPlugin) Name() string       { return s.name }
func (s stubPlugin) Mode() recall.DataMode { return s.mode }
func (s stubPlugin) Recall(_ context.Context, _ recall.RecallRequest) (recall.RecallResponse, error) {
	return recall.RecallResponse{Version: recall.ContractVersion}, nil
}

func TestRegistryRegisterOpenAndSortedList(t *testing.T) {
	const customName = "test-custom-go-plugin"
	recall.Register(customName, func(cfg map[string]string) (recall.Plugin, error) {
		return stubPlugin{name: cfg["label"], mode: recall.ModeStateless}, nil
	})

	registered := recall.Registered()
	if !slices.Contains(registered, "http") || !slices.Contains(registered, customName) {
		t.Fatalf("Registered() = %v, want to include http and %s", registered, customName)
	}
	if !slices.IsSorted(registered) {
		t.Fatalf("Registered() not sorted: %v", registered)
	}

	p, err := recall.Open(customName, map[string]string{"label": "my-custom"})
	if err != nil {
		t.Fatalf("Open(%q): %v", customName, err)
	}
	if p.Name() != "my-custom" || p.Mode() != recall.ModeStateless {
		t.Fatalf("unexpected opened plugin: name=%q mode=%q", p.Name(), p.Mode())
	}

	if _, err := recall.Open("nonexistent-plugin-xyz", nil); err == nil {
		t.Fatal("expected error for unknown plugin name")
	}
}

func TestHTTPPluginEndpointResolutionAndSecurityGuards(t *testing.T) {
	p1, err := recall.NewHTTPPlugin(recall.HTTPConfig{
		Endpoint: "http://127.0.0.1:9091",
		Mode:     recall.ModeIndexed,
	})
	if err != nil {
		t.Fatalf("NewHTTPPlugin base URL: %v", err)
	}
	if p1.RecallURL() != "http://127.0.0.1:9091/recall" || p1.IndexURL() != "http://127.0.0.1:9091/index" {
		t.Fatalf("unexpected derived URLs: recall=%q index=%q", p1.RecallURL(), p1.IndexURL())
	}

	p2, err := recall.NewHTTPPlugin(recall.HTTPConfig{
		Endpoint: "http://localhost:9091/v1/recall",
		Mode:     recall.ModeIndexed,
	})
	if err != nil {
		t.Fatalf("NewHTTPPlugin explicit /recall URL: %v", err)
	}
	if p2.RecallURL() != "http://localhost:9091/v1/recall" || p2.IndexURL() != "http://localhost:9091/v1/index" {
		t.Fatalf("unexpected sibling URLs: recall=%q index=%q", p2.RecallURL(), p2.IndexURL())
	}

	// Non-loopback http:// must be rejected by default.
	if _, err := recall.NewHTTPPlugin(recall.HTTPConfig{
		Endpoint: "http://recall-sidecar:9091",
	}); err == nil {
		t.Fatal("expected non-loopback http:// endpoint to fail without AllowHTTP")
	}
	// Non-loopback http:// succeeds with AllowHTTP=true.
	if _, err := recall.NewHTTPPlugin(recall.HTTPConfig{
		Endpoint:  "http://recall-sidecar:9091",
		AllowHTTP: true,
	}); err != nil {
		t.Fatalf("expected non-loopback http:// with AllowHTTP=true to succeed: %v", err)
	}
	// Embedded credentials, query string, and bearer token whitespace are rejected.
	for _, bad := range []recall.HTTPConfig{
		{Endpoint: "https://user:pass@example.com/recall"},
		{Endpoint: "https://example.com/recall?x=1"},
		{Endpoint: "https://example.com/recall#frag"},
		{Endpoint: "https://example.com/recall", BearerToken: " secret "},
		{Endpoint: "https://example.com/recall", Mode: "unknown"},
	} {
		if _, err := recall.NewHTTPPlugin(bad); err == nil {
			t.Fatalf("expected config %+v to fail validation", bad)
		}
	}
}

func TestHTTPPluginStatelessAndIndexedRoundTrip(t *testing.T) {
	var (
		gotAuth    string
		gotRecall  recall.RecallRequest
		gotDelta   recall.IndexDelta
		indexCalls int
	)
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/recall", func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		if err := json.NewDecoder(r.Body).Decode(&gotRecall); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(recall.RecallResponse{
			Version: recall.ContractVersion,
			Candidates: []recall.ScoredCandidate{
				{ResourceID: "res_1", Score: 0.92, ContentDigest: "sha256:abc"},
			},
		})
	})
	mux.HandleFunc("/v1/index", func(w http.ResponseWriter, r *http.Request) {
		indexCalls++
		if err := json.NewDecoder(r.Body).Decode(&gotDelta); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	plugin, err := recall.Open("http", map[string]string{
		"url":     srv.URL + "/v1",
		"mode":    string(recall.ModeIndexed),
		"token":   "top-secret-token",
		"timeout": "2s",
	})
	if err != nil {
		t.Fatalf("recall.Open(http): %v", err)
	}
	indexer, ok := plugin.(recall.Indexer)
	if !ok {
		t.Fatalf("HTTPPlugin must implement recall.Indexer")
	}

	if err := indexer.SyncDelta(context.Background(), recall.IndexDelta{
		TenantID:        "acme",
		KnowledgeBaseID: "KnoteKB",
		CatalogRevision: 5,
		FullReset:       true,
		UpsertedDocs: []recall.IndexedDocument{
			{DocID: "doc_1", DocEntityID: "ent_1", SourceKey: "eng/a.md", Title: "Doc A", ContentDigest: "sha256:111"},
		},
	}); err != nil {
		t.Fatalf("SyncDelta: %v", err)
	}
	if indexCalls != 1 || gotDelta.Version != recall.ContractVersion || gotDelta.CatalogRevision != 5 {
		t.Fatalf("unexpected delta received: calls=%d delta=%+v", indexCalls, gotDelta)
	}

	resp, err := plugin.Recall(context.Background(), recall.RecallRequest{
		TenantID:        "acme",
		KnowledgeBaseID: "KnoteKB",
		CatalogRevision: 5,
		Query:           "cold start",
		Limit:           5,
		Candidates:      []recall.CandidateInput{{ResourceID: "res_1", ResourceType: "entity"}},
	})
	if err != nil {
		t.Fatalf("Recall: %v", err)
	}
	if gotAuth != "Bearer top-secret-token" {
		t.Fatalf("Authorization header = %q, want Bearer top-secret-token", gotAuth)
	}
	if gotRecall.Version != recall.ContractVersion || gotRecall.Mode != recall.ModeIndexed {
		t.Fatalf("unexpected RecallRequest: %+v", gotRecall)
	}
	if len(resp.Candidates) != 1 || resp.Candidates[0].ResourceID != "res_1" || resp.Candidates[0].Score != 0.92 {
		t.Fatalf("unexpected RecallResponse: %+v", resp)
	}
}

func TestHTTPPluginRejectsRedirectsOversizedBodiesAndTimeouts(t *testing.T) {
	// 1. Redirect blocked (returns ErrHTTPStatus for 302).
	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://evil.example/steal", http.StatusFound)
	}))
	defer redirSrv.Close()

	pRedir, err := recall.NewHTTPPlugin(recall.HTTPConfig{Endpoint: redirSrv.URL, BearerToken: "secret"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = pRedir.Recall(context.Background(), recall.RecallRequest{Query: "q", Limit: 5})
	if !errors.Is(err, recall.ErrHTTPStatus) {
		t.Fatalf("expected ErrHTTPStatus on redirect, got %v", err)
	}

	// 2. Oversized body (> 16 MiB) rejected as ErrInvalidResponse.
	bigSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(bytes.Repeat([]byte("a"), (16<<20)+64))
	}))
	defer bigSrv.Close()

	pBig, err := recall.NewHTTPPlugin(recall.HTTPConfig{Endpoint: bigSrv.URL, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	_, err = pBig.Recall(context.Background(), recall.RecallRequest{Query: "q", Limit: 5})
	if !errors.Is(err, recall.ErrInvalidResponse) {
		t.Fatalf("expected ErrInvalidResponse on oversized response, got %v", err)
	}

	// 3. Slow server triggers per-call timeout.
	slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(2 * time.Second):
		case <-r.Context().Done():
		}
	}))
	defer slowSrv.Close()

	pSlow, err := recall.NewHTTPPlugin(recall.HTTPConfig{Endpoint: slowSrv.URL, Timeout: 50 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	_, err = pSlow.Recall(context.Background(), recall.RecallRequest{Query: "q", Limit: 5})
	if err == nil || (!errors.Is(err, context.DeadlineExceeded) && !strings.Contains(err.Error(), "deadline")) {
		t.Fatalf("expected deadline exceeded error, got %v", err)
	}
}
