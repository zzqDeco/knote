//go:build !windows

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zzqDeco/knote/internal/authz"
	"github.com/zzqDeco/knote/internal/gateway"
	"github.com/zzqDeco/knote/pkg/recall"
)

func TestLoadOptionalRecallPluginEnvConfigAndValidation(t *testing.T) {
	clearKnoteEnv(t)

	// Default: no recall plugin configured.
	opts, desc, err := loadOptionalRecallPlugin(nil, nil)
	if err != nil || opts != nil || desc != "" {
		t.Fatalf("empty env = (%v, %q, %v), want nil", opts, desc, err)
	}

	// Setting only KNOTE_RECALL_PLUGIN_URL automatically selects the "http" driver.
	t.Setenv(recallPluginURLEnv, "http://127.0.0.1:19991")
	t.Setenv(recallPluginPolicyEnv, "fuse")
	t.Setenv(recallPluginModeEnv, "indexed")
	t.Setenv(recallPluginCandidatesEnv, "128")
	opts, desc, err = loadOptionalRecallPlugin(nil, nil)
	if err != nil {
		t.Fatalf("auto http plugin failed: %v", err)
	}
	if opts == nil || opts.Plugin.Name() != "http" || opts.Plugin.Mode() != recall.ModeIndexed ||
		opts.Policy != recall.PolicyFuseRRF || opts.CandidatePoolSize != 128 {
		t.Fatalf("unexpected recall plugin opts: %+v", opts)
	}
	if desc != "http:indexed:fuse" {
		t.Fatalf("desc = %q, want http:indexed:fuse", desc)
	}
	if rv := retrieverVersionForRecall(permissionedRetrieverVersion, opts); !strings.Contains(rv, "+recall_http_indexed_fuse") {
		t.Fatalf("unexpected retriever version: %q", rv)
	}

	// Conflicting builtin + URL fails fast.
	t.Setenv(recallPluginEnv, "builtin")
	if _, _, err := loadOptionalRecallPlugin(nil, nil); err == nil {
		t.Fatal("expected error when KNOTE_RECALL_PLUGIN=builtin and URL is set")
	}

	// Invalid policy fails fast.
	clearKnoteEnv(t)
	t.Setenv(recallPluginURLEnv, "http://127.0.0.1:19991")
	t.Setenv(recallPluginPolicyEnv, "bogus")
	if _, _, err := loadOptionalRecallPlugin(nil, nil); err == nil {
		t.Fatal("expected error on invalid KNOTE_RECALL_PLUGIN_POLICY")
	}

	// KNOTE_EMBEDDING_MIN_SCORE validation.
	clearKnoteEnv(t)
	t.Setenv(embeddingMinScoreEnv, "0.35")
	minScore, err := loadOptionalEmbeddingMinScore()
	if err != nil || minScore != 0.35 {
		t.Fatalf("minScore = (%v, %v), want (0.35, nil)", minScore, err)
	}
	t.Setenv(embeddingMinScoreEnv, "1.2")
	if _, err := loadOptionalEmbeddingMinScore(); err == nil {
		t.Fatal("expected error for KNOTE_EMBEDDING_MIN_SCORE >= 1")
	}
}

func TestServeMCPRecallPluginEndToEndAndFallbackMetrics(t *testing.T) {
	clearKnoteEnv(t)

	const (
		storeID = "01J00000000000000000000P01"
		modelID = "01J00000000000000000000P02"
		secret  = "test-recall-plugin-e2e-jwt-secret-32-bytes"
	)
	localFGA, err := authz.NewLocalAuthorizer(modelID, nil)
	if err != nil {
		t.Fatal(err)
	}
	fgaSrv := newInMemoryOpenFGAHTTPServer(t, storeID, modelID, localFGA)
	defer fgaSrv.Close()

	var pluginFail atomic.Bool
	webhookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer recall-hook-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if pluginFail.Load() {
			http.Error(w, "upstream down", http.StatusBadGateway)
			return
		}
		var req recall.RecallRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		// Match Chinese cold-start doc when English cross-lingual query arrives!
		var hits []recall.ScoredCandidate
		for _, c := range req.Candidates {
			if strings.Contains(c.Text, "冷启动") || strings.Contains(c.Title, "冷启动") {
				hits = append(hits, recall.ScoredCandidate{ResourceID: c.ResourceID, Score: 0.95})
			}
		}
		_ = json.NewEncoder(w).Encode(recall.RecallResponse{
			Version:    recall.ContractVersion,
			Candidates: hits,
		})
	}))
	defer webhookSrv.Close()

	t.Setenv(openFGAEndpointEnv, fgaSrv.URL)
	t.Setenv(authz.APITokenEnv, "test-fga-token")
	t.Setenv(openFGAStoreIDEnv, storeID)
	t.Setenv(openFGAModelIDEnv, modelID)
	t.Setenv(mcpJWTSecretEnv, secret)
	t.Setenv(recallPluginURLEnv, webhookSrv.URL)
	t.Setenv(recallPluginTokenEnv, "recall-hook-token")
	t.Setenv(recallPluginModeEnv, "stateless")
	t.Setenv(recallPluginPolicyEnv, "fallback")
	t.Setenv(recallPluginTimeoutEnv, "2s")

	ctx := context.Background()
	rt, err := buildServeRuntime(ctx, serveOptions{
		DataDir:        t.TempDir(),
		TenantID:       "acme",
		KBID:           "eng",
		OrgID:          "acme",
		BootstrapAdmin: "alice",
	})
	if err != nil {
		t.Fatalf("buildServeRuntime with recall plugin: %v", err)
	}
	defer func() { _ = rt.Close() }()
	if rt.RecallPluginDesc != "http:stateless:fallback" {
		t.Fatalf("RecallPluginDesc = %q, want http:stateless:fallback", rt.RecallPluginDesc)
	}

	srv := httptest.NewServer(rt.HTTPHandler)
	defer srv.Close()

	aliceTok, err := gateway.SignHS256Token([]byte(secret), gateway.JWTClaims{
		Subject: "alice", IdentityWatermark: "wm_alice_rp", SessionID: "s_alice_rp", ExpiresAt: time.Now().Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}

	putReq, _ := http.NewRequest(http.MethodPut, srv.URL+"/v1/documents/blog/cold-start.md",
		strings.NewReader("# 推荐系统冷启动指南\n\n当新用户没有历史交互数据时采用内容特征与元学习推荐。\n"))
	putReq.Header.Set("Authorization", "Bearer "+aliceTok)
	putReq.Header.Set("Content-Type", "text/markdown")
	putResp, err := http.DefaultClient.Do(putReq)
	if err != nil || putResp.StatusCode != http.StatusCreated {
		t.Fatalf("PUT doc failed: resp=%v err=%v", putResp, err)
	}
	_ = putResp.Body.Close()

	callMCP := func(id int, query string) string {
		t.Helper()
		payload := map[string]any{
			"jsonrpc": "2.0",
			"id":      id,
			"method":  "tools/call",
			"params": map[string]any{
				"name":      "knote_retrieve_evidence",
				"arguments": map[string]any{"query": query},
			},
		}
		rawReq, _ := json.Marshal(payload)
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/mcp", bytes.NewReader(rawReq))
		req.Header.Set("Authorization", "Bearer "+aliceTok)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("MCP call %d: %v", id, err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("MCP HTTP=%d body=%s", resp.StatusCode, body)
		}
		return string(body)
	}

	// 1. Healthy webhook resolves English cross-lingual query against Chinese doc.
	gotOK := callMCP(1, "cold start recommendation for new users")
	if !strings.Contains(gotOK, "冷启动") {
		t.Fatalf("expected webhook recall to return Chinese cold-start doc, got: %s", gotOK)
	}

	// 2. Webhook goes down (HTTP 502) -> knote automatically falls back to built-in BM25F!
	pluginFail.Store(true)
	gotFB := callMCP(2, "推荐系统冷启动指南")
	if !strings.Contains(gotFB, "冷启动") {
		t.Fatalf("expected BM25F fallback to succeed when webhook returns 502, got: %s", gotFB)
	}

	// 3. Verify /metrics exposes closed-cardinality recall plugin metrics.
	mResp, err := http.Get(srv.URL + "/metrics")
	if err != nil {
		t.Fatalf("GET /metrics: %v", err)
	}
	mBody, _ := io.ReadAll(mResp.Body)
	_ = mResp.Body.Close()
	metricsText := string(mBody)
	for _, want := range []string{
		`knote_recall_plugin_calls_total{mode="stateless",outcome="ok"} 1`,
		`knote_recall_plugin_calls_total{mode="stateless",outcome="fallback"} 1`,
		`knote_recall_plugin_duration_seconds_count{mode="stateless"} 2`,
	} {
		if !strings.Contains(metricsText, want) {
			t.Fatalf("/metrics missing %q:\n%s", want, metricsText)
		}
	}
}
