package gateway_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/zzqDeco/knote/internal/authz"
	"github.com/zzqDeco/knote/internal/gateway"
	"github.com/zzqDeco/knote/internal/knowledge/authorized"
	"github.com/zzqDeco/knote/internal/knowledge/hybrid"
	"github.com/zzqDeco/knote/internal/protocol"
	"github.com/zzqDeco/knote/internal/telemetry"
)

func TestGatewayPrometheusMetricsExpositionAndAntiLeak(t *testing.T) {
	h := newGatewayTestHarness(t)
	metrics := gateway.NewMetrics()

	cache, err := authorized.NewQueryCache(128)
	if err != nil {
		t.Fatal(err)
	}
	loader, err := authorized.NewCatalogEvidenceLoader(authorized.CatalogEvidenceLoaderOptions{
		Control:         h.control,
		Objects:         h.objects,
		TenantID:        h.scopeCfg.TenantID,
		KnowledgeBaseID: h.scopeCfg.KnowledgeBaseID,
	})
	if err != nil {
		t.Fatal(err)
	}
	engine, err := hybrid.NewCatalogEngine(hybrid.CatalogOptions{
		Store:           h.control,
		TenantID:        h.scopeCfg.TenantID,
		KnowledgeBaseID: h.scopeCfg.KnowledgeBaseID,
	})
	if err != nil {
		t.Fatal(err)
	}
	svc, err := authorized.New(authorized.Options{
		Backend:          engine,
		Authorizer:       h.authorizer,
		Loader:           loader,
		Cache:            cache,
		RetrieverVersion: "hybrid-v1",
		RetrieveLimit:    10,
		EvidenceLimit:    4,
		Traversal: authorized.TraversalConfig{
			Enabled:          true,
			PredicateSources: []protocol.ClaimPredicateSourceKey{protocol.ClaimPredicatePartOf},
			ResourceKinds:    []protocol.GraphResourceKind{protocol.GraphResourceClaim, protocol.GraphResourceEntity},
			Direction:        protocol.TraversalOutbound,
			Limits: protocol.TraversalLimits{
				MaxDepth: 2, MaxFrontierWidth: 32, MaxCandidatesPerHop: 32,
				MaxTotalResources: 256, MaxBatchChecks: 50, MaxWallClockMillis: 5_000,
			},
		},
		Telemetry: metrics.TelemetrySink(),
	})
	if err != nil {
		t.Fatal(err)
	}
	scopeMgr, err := gateway.NewScopeManager(context.Background(), gateway.ScopeManagerOptions{
		StoreID:              testStoreID,
		AuthorizationModelID: testModelID,
		BackendName:          "hybrid",
		Cache:                cache,
		ScopeProvider:        loader,
	})
	if err != nil {
		t.Fatal(err)
	}
	authBackend, err := gateway.NewHS256JWTAuthenticator(gateway.HS256Config{Secret: []byte(testJWTSecret)})
	if err != nil {
		t.Fatal(err)
	}

	const metricsSecret = "scrape-secret-token-value"
	handler, err := gateway.NewHTTPHandler(gateway.ServerConfig{
		Service:            svc,
		Scope:              scopeMgr,
		Authenticator:      authBackend,
		AdminToken:         testAdminToken,
		ServerVersion:      "0.7.0-test",
		RateLimitPerMinute: 6, // burst = 5
		Metrics:            metrics,
		MetricsToken:       metricsSecret,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(handler)
	defer srv.Close()

	// 1. /metrics rejects non-GET and unauthorized requests when MetricsToken is set.
	postResp, err := http.Post(srv.URL+"/metrics", "text/plain", nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = postResp.Body.Close()
	if postResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST /metrics status = %d, want 405", postResp.StatusCode)
	}
	unauthResp, err := http.Get(srv.URL + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated GET /metrics status = %d, want 401", unauthResp.StatusCode)
	}

	// 2. Trigger auth failure, MCP retrieve_evidence, invalid params, rate limit (429), and admin refresh/revoke.
	badMCPReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	badMCPReq.Header.Set("Content-Type", "application/json")
	badMCPResp, err := http.DefaultClient.Do(badMCPReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = badMCPResp.Body.Close()
	if badMCPResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated /mcp status = %d, want 401", badMCPResp.StatusCode)
	}

	aliceJWT := h.signToken("alice-secret-principal-name", "wm_alice_secret")
	realAliceJWT := h.signToken("alice", "wm_alice_v1")

	querySecretText := "QUERY_CANARY_ALPHA_7731 OpenFGA"
	mcpBody := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"knote_retrieve_evidence","arguments":{"query":"` + querySecretText + `"}}}`
	for i := 0; i < 6; i++ {
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/mcp", strings.NewReader(mcpBody))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+realAliceJWT)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if i == 5 && resp.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("6th request status = %d, want 429", resp.StatusCode)
		}
	}

	// Also invoke with another principal (denied -> tool_error) and invalid params -> invalid_params.
	deniedReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/mcp", strings.NewReader(mcpBody))
	deniedReq.Header.Set("Content-Type", "application/json")
	deniedReq.Header.Set("Authorization", "Bearer "+aliceJWT)
	deniedResp, err := http.DefaultClient.Do(deniedReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = deniedResp.Body.Close()

	badParamsReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"knote_retrieve_evidence","arguments":{"query":"","smuggled":"x"}}}`))
	badParamsReq.Header.Set("Content-Type", "application/json")
	badParamsReq.Header.Set("Authorization", "Bearer "+aliceJWT)
	badParamsResp, err := http.DefaultClient.Do(badParamsReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = badParamsResp.Body.Close()

	// Admin refresh + revoke.
	refreshReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/admin/refresh", nil)
	refreshReq.Header.Set("Authorization", "Bearer "+testAdminToken)
	refreshResp, err := http.DefaultClient.Do(refreshReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = refreshResp.Body.Close()
	if refreshResp.StatusCode != http.StatusOK {
		t.Fatalf("admin refresh status = %d, want 200", refreshResp.StatusCode)
	}

	revokeReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/admin/revoke", strings.NewReader(`{"resource_ids":["`+string(h.docAliceID)+`"]}`))
	revokeReq.Header.Set("Content-Type", "application/json")
	revokeReq.Header.Set("Authorization", "Bearer "+testAdminToken)
	revokeResp, err := http.DefaultClient.Do(revokeReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = revokeResp.Body.Close()
	if revokeResp.StatusCode != http.StatusOK {
		t.Fatalf("admin revoke status = %d, want 200", revokeResp.StatusCode)
	}

	// Emit a direct telemetry record with batch check counts to verify sink bridge.
	if err := metrics.TelemetrySink().Emit(context.Background(), telemetry.Record{
		ContractVersion: telemetry.ContractVersion1,
		MetricScope:     telemetry.MetricScopeOperational,
		Event:           telemetry.EventPermissionedQuery,
		Stage:           telemetry.StageDiscover,
		Outcome:         telemetry.OutcomeAllowed,
		Budget:          telemetry.Budget{Name: telemetry.BudgetBatchCheckSize, Result: telemetry.BudgetPass},
		Counts:          telemetry.Counts{Candidates: 10, Allowed: 8, Dropped: 2, BatchCheckRPCs: 3, BatchChecks: 10},
		Durations:       telemetry.Durations{Duration: 42},
	}); err != nil {
		t.Fatalf("TelemetrySink.Emit: %v", err)
	}

	// 3. Scrape /metrics with valid bearer token.
	scrapeReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/metrics", nil)
	scrapeReq.Header.Set("Authorization", "Bearer "+metricsSecret)
	scrapeResp, err := http.DefaultClient.Do(scrapeReq)
	if err != nil {
		t.Fatal(err)
	}
	rawBody, err := io.ReadAll(scrapeResp.Body)
	_ = scrapeResp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if scrapeResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /metrics status = %d, want 200", scrapeResp.StatusCode)
	}
	if ct := scrapeResp.Header.Get("Content-Type"); !strings.Contains(ct, "text/plain") || !strings.Contains(ct, "0.0.4") {
		t.Fatalf("unexpected /metrics Content-Type: %q", ct)
	}
	body := string(rawBody)

	for _, want := range []string{
		"# TYPE knote_gateway_http_requests_total counter",
		`knote_gateway_http_requests_total{route="/mcp",method="POST",status="200"}`,
		`knote_gateway_http_requests_total{route="/mcp",method="POST",status="429"} 1`,
		`knote_gateway_auth_failures_total{route="/mcp"} 1`,
		`knote_gateway_auth_failures_total{route="/metrics"} 1`,
		"knote_gateway_rate_limited_total 1",
		`knote_gateway_mcp_rpc_total{rpc_method="tools/call",outcome="ok"}`,
		`knote_gateway_mcp_tool_calls_total{tool="knote_retrieve_evidence",outcome="ok"} 5`,
		`knote_gateway_mcp_tool_calls_total{tool="knote_retrieve_evidence",outcome="tool_error"} 1`,
		`knote_gateway_mcp_tool_calls_total{tool="knote_retrieve_evidence",outcome="invalid_params"} 1`,
		`knote_gateway_admin_actions_total{action="refresh",status="ok"} 1`,
		`knote_gateway_admin_actions_total{action="revoke",status="ok"} 1`,
		"knote_gateway_scope_revision_epoch 3",
		"knote_gateway_scope_in_sync 1",
		`knote_authorized_events_total{event="permissioned_query",stage="discover",outcome="allowed"}`,
		"knote_openfga_batch_check_rpcs_total ",
		"knote_openfga_batch_checks_total ",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("/metrics output missing %q:\n%s", want, body)
		}
	}

	// Verify histogram cumulative invariants: buckets are non-decreasing and le="+Inf" == _count.
	verifyHistogramInvariants(t, body, `knote_gateway_mcp_tool_duration_seconds`, `tool="knote_retrieve_evidence"`)
	verifyHistogramInvariants(t, body, `knote_gateway_http_request_duration_seconds`, `route="/mcp"`)

	// Strict content-free anti-leak check: no principal IDs, queries, canary text, or resource IDs.
	for _, forbidden := range []string{
		"alice-secret-principal-name",
		"wm_alice",
		querySecretText,
		"QUERY_CANARY_ALPHA_7731",
		aliceCanaryText,
		string(h.docAliceID),
		string(h.docSharedID),
		metricsSecret,
		testAdminToken,
	} {
		if strings.Contains(body, forbidden) {
			t.Fatalf("/metrics leaked sensitive token %q", forbidden)
		}
	}
}

func TestGatewayMetricsDisabledReturns404(t *testing.T) {
	h := newGatewayTestHarness(t)
	authBackend, err := gateway.NewHS256JWTAuthenticator(gateway.HS256Config{Secret: []byte(testJWTSecret)})
	if err != nil {
		t.Fatal(err)
	}
	handler, err := gateway.NewHTTPHandler(gateway.ServerConfig{
		Service:        h.service,
		Scope:          h.scope,
		Authenticator:  authBackend,
		DisableMetrics: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET /metrics with DisableMetrics=true status = %d, want 404", rec.Code)
	}
}

func TestGatewayMetricsWritePrometheusDeterministic(t *testing.T) {
	m := gateway.NewMetrics()
	m.RecordHTTPRequest("/mcp", "POST", 200, 15*time.Millisecond)
	m.RecordHTTPRequest("/healthz", "GET", 200, 2*time.Millisecond)
	m.RecordMCPToolCall("knote_retrieve_evidence", "ok", 12*time.Millisecond)
	m.RecordAdminAction("refresh", "ok")

	var first, second bytes.Buffer
	scope := &gateway.ScopeStatus{RevisionEpoch: 2, CacheEpoch: 3, ScopeInSync: true}
	if err := m.WritePrometheus(&first, scope); err != nil {
		t.Fatal(err)
	}
	if err := m.WritePrometheus(&second, scope); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first.Bytes(), second.Bytes()) {
		t.Fatalf("WritePrometheus output is not deterministic:\n%s\nvs\n%s", first.String(), second.String())
	}
}

func verifyHistogramInvariants(t *testing.T, body, metricName, labelMatch string) {
	t.Helper()
	var (
		prevBucket uint64
		seenBucket bool
		infBucket  uint64
		seenInf    bool
		countVal   uint64
		seenCount  bool
	)
	for _, line := range strings.Split(body, "\n") {
		if strings.HasPrefix(line, metricName+"_bucket{"+labelMatch+",") {
			fields := strings.Fields(line)
			if len(fields) != 2 {
				t.Fatalf("malformed histogram bucket line: %q", line)
			}
			val, err := strconv.ParseUint(fields[1], 10, 64)
			if err != nil {
				t.Fatalf("parse bucket count %q: %v", line, err)
			}
			if seenBucket && val < prevBucket {
				t.Fatalf("non-monotonic histogram buckets at %q: %d < %d", line, val, prevBucket)
			}
			prevBucket = val
			seenBucket = true
			if strings.Contains(line, `le="+Inf"`) {
				infBucket = val
				seenInf = true
			}
		} else if strings.HasPrefix(line, metricName+"_count{"+labelMatch+"}") {
			fields := strings.Fields(line)
			if len(fields) != 2 {
				t.Fatalf("malformed histogram count line: %q", line)
			}
			val, err := strconv.ParseUint(fields[1], 10, 64)
			if err != nil {
				t.Fatalf("parse count %q: %v", line, err)
			}
			countVal = val
			seenCount = true
		}
	}
	if !seenBucket || !seenInf || !seenCount || countVal == 0 || infBucket != countVal {
		t.Fatalf("histogram %s{%s} invariant failed: seenBucket=%t seenInf=%t seenCount=%t inf=%d count=%d",
			metricName, labelMatch, seenBucket, seenInf, seenCount, infBucket, countVal)
	}
}

func TestOutboxAndBlobGCMetricsExposition(t *testing.T) {
	m := gateway.NewMetrics()
	m.RecordOutboxDrain(true)
	m.RecordOutboxDrain(true)
	m.RecordOutboxDrain(false)
	m.SetOutboxBacklog(7, 12500*time.Millisecond)
	m.RecordBlobGC("manual", "ok", 3, 2048)
	m.RecordBlobGC("scheduled", "ok", 5, 4096)
	m.RecordBlobGC("scheduled", "error", 0, 0)
	m.RecordBlobGC("arbitrary_user_label", "weird", 0, 0)

	var buf bytes.Buffer
	if err := m.WritePrometheus(&buf, nil); err != nil {
		t.Fatalf("WritePrometheus: %v", err)
	}
	body := buf.String()
	for _, want := range []string{
		"knote_outbox_pending 7",
		"knote_outbox_oldest_age_seconds 12.500",
		`knote_outbox_drain_total{outcome="error"} 1`,
		`knote_outbox_drain_total{outcome="ok"} 2`,
		`knote_blob_gc_runs_total{mode="manual",outcome="ok"} 1`,
		`knote_blob_gc_runs_total{mode="manual",outcome="error"} 1`,
		`knote_blob_gc_runs_total{mode="scheduled",outcome="ok"} 1`,
		`knote_blob_gc_runs_total{mode="scheduled",outcome="error"} 1`,
		"knote_blob_gc_deleted_blobs_total 8",
		"knote_blob_gc_reclaimed_bytes_total 6144",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing metric line %q in:\n%s", want, body)
		}
	}
	if strings.Contains(body, "arbitrary_user_label") || strings.Contains(body, "weird") {
		t.Fatalf("unnormalized high-cardinality label leaked:\n%s", body)
	}
}

type failingAuthzStub struct {
	err error
}

func (f failingAuthzStub) BatchCheck(_ context.Context, _ authz.BatchCheckRequest) ([]authz.Decision, error) {
	return nil, f.err
}

func TestGatewayBackendErrorMetricsAndContentFreeErrorLog(t *testing.T) {
	h := newGatewayTestHarness(t)
	metrics := gateway.NewMetrics()
	var errLog bytes.Buffer

	// 1. Normal no-match query on healthy service must NOT increment backend_errors or write ErrorLog.
	authBackend, err := gateway.NewHS256JWTAuthenticator(gateway.HS256Config{
		Secret:   []byte(testJWTSecret),
		Issuer:   "https://auth.example.internal",
		Audience: "knote-mcp",
	})
	if err != nil {
		t.Fatal(err)
	}
	healthyHandler, err := gateway.NewHTTPHandler(gateway.ServerConfig{
		Service:       h.service,
		Scope:         h.scope,
		Authenticator: authBackend,
		Metrics:       metrics,
		ErrorLog:      &errLog,
		ServerVersion: "test-errlog-1.0",
	})
	if err != nil {
		t.Fatal(err)
	}
	healthySrv := httptest.NewServer(healthyHandler)
	defer healthySrv.Close()

	aliceTok := h.signToken("alice", "wm_alice")
	postQuery := func(baseURL, query string) {
		t.Helper()
		body, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      1,
			"method":  "tools/call",
			"params": map[string]any{
				"name":      "knote_retrieve_evidence",
				"arguments": map[string]any{"query": query},
			},
		})
		req, _ := http.NewRequest(http.MethodPost, baseURL+"/mcp", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+aliceTok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status=%d, want 200", resp.StatusCode)
		}
	}

	const secretNoMatchQuery = "SECRET_NO_MATCH_QUERY_CANARY_8812"
	postQuery(healthySrv.URL, secretNoMatchQuery)
	if errLog.Len() != 0 {
		t.Fatalf("expected silent ErrorLog on normal empty match, got: %s", errLog.String())
	}

	// 2. Backend timeout/unavailable increments knote_gateway_backend_errors_total and emits content-free JSON log.
	loader, err := authorized.NewCatalogEvidenceLoader(authorized.CatalogEvidenceLoaderOptions{
		Control:         h.control,
		Objects:         h.objects,
		TenantID:        h.scopeCfg.TenantID,
		KnowledgeBaseID: h.scopeCfg.KnowledgeBaseID,
	})
	if err != nil {
		t.Fatal(err)
	}
	engine, err := hybrid.NewCatalogEngine(hybrid.CatalogOptions{
		Store:           h.control,
		TenantID:        h.scopeCfg.TenantID,
		KnowledgeBaseID: h.scopeCfg.KnowledgeBaseID,
	})
	if err != nil {
		t.Fatal(err)
	}
	cache, err := authorized.NewQueryCache(32)
	if err != nil {
		t.Fatal(err)
	}
	timeoutSvc, err := authorized.New(authorized.Options{
		Backend:          engine,
		Authorizer:       failingAuthzStub{err: authz.ErrTimeout},
		Loader:           loader,
		Cache:            cache,
		RetrieverVersion: "timeout-test-v1",
		Traversal: authorized.TraversalConfig{
			Enabled:          true,
			PredicateSources: []protocol.ClaimPredicateSourceKey{protocol.ClaimPredicatePartOf},
			ResourceKinds:    []protocol.GraphResourceKind{protocol.GraphResourceClaim, protocol.GraphResourceEntity},
			Direction:        protocol.TraversalOutbound,
			Limits: protocol.TraversalLimits{
				MaxDepth: 2, MaxFrontierWidth: 16, MaxCandidatesPerHop: 16,
				MaxTotalResources: 256, MaxBatchChecks: 32, MaxWallClockMillis: 5_000,
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	timeoutScope, err := gateway.NewScopeManager(context.Background(), gateway.ScopeManagerOptions{
		StoreID:              testStoreID,
		AuthorizationModelID: testModelID,
		BackendName:          hybrid.Mode,
		Cache:                cache,
		ScopeProvider:        loader,
	})
	if err != nil {
		t.Fatal(err)
	}
	timeoutHandler, err := gateway.NewHTTPHandler(gateway.ServerConfig{
		Service:       timeoutSvc,
		Scope:         timeoutScope,
		Authenticator: authBackend,
		Metrics:       metrics,
		ErrorLog:      &errLog,
		ServerVersion: "test-errlog-1.0",
	})
	if err != nil {
		t.Fatal(err)
	}
	timeoutSrv := httptest.NewServer(timeoutHandler)
	defer timeoutSrv.Close()

	const secretTimeoutQuery = "TOP_SECRET_TIMEOUT_QUERY_9944"
	postQuery(timeoutSrv.URL, secretTimeoutQuery)

	if errLog.Len() == 0 {
		t.Fatalf("expected content-free JSON warning in ErrorLog on authz timeout")
	}
	logStr := errLog.String()
	if strings.Contains(logStr, secretTimeoutQuery) || strings.Contains(logStr, "alice") || strings.Contains(logStr, string(h.docAliceID)) {
		t.Fatalf("ErrorLog leaked sensitive query/principal/resource data: %s", logStr)
	}
	var logEntry map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(logStr)), &logEntry); err != nil {
		t.Fatalf("ErrorLog is not valid JSON: %v (%s)", err, logStr)
	}
	if logEntry["event"] != "mcp_backend_error" || logEntry["tool"] != "knote_retrieve_evidence" {
		t.Fatalf("unexpected ErrorLog entry: %+v", logEntry)
	}

	var prom bytes.Buffer
	if err := metrics.WritePrometheus(&prom, nil); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(prom.String(), `knote_gateway_backend_errors_total{tool="knote_retrieve_evidence",reason="authz_unavailable"} 1`) {
		t.Fatalf("expected knote_gateway_backend_errors_total counter in /metrics:\n%s", prom.String())
	}
}
