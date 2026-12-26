package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zzqDeco/knote/internal/authz"
	"github.com/zzqDeco/knote/internal/gateway"
	"github.com/zzqDeco/knote/internal/knowledge/versioned"
	"github.com/zzqDeco/knote/internal/protocol"
)

func TestCLIVersionAndUnknownCommandCompatibility(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := runCLI([]string{"--version"}, strings.NewReader(""), &stdout, &stderr); code != 0 {
		t.Fatalf("--version exit code=%d stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "version=") || !strings.Contains(stdout.String(), "commit=") {
		t.Fatalf("unexpected --version output: %q", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := runCLI([]string{"version"}, strings.NewReader(""), &stdout, &stderr); code != 0 {
		t.Fatalf("version exit code=%d stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "version=") {
		t.Fatalf("unexpected version output: %q", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := runCLI(nil, strings.NewReader(""), &stdout, &stderr); code != 0 {
		t.Fatalf("empty args exit code=%d stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "knote serve") || strings.Contains(stdout.String(), "knote tui") {
		t.Fatalf("unexpected usage output: %q", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := runCLI([]string{"tui"}, strings.NewReader(""), &stdout, &stderr); code != 2 {
		t.Fatalf("removed tui command exit code=%d, want 2", code)
	}
	if !strings.Contains(stderr.String(), "unknown command") {
		t.Fatalf("expected unknown command message for tui, got %q", stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := runCLI([]string{"does-not-exist"}, strings.NewReader(""), &stdout, &stderr); code != 2 {
		t.Fatalf("unknown command exit code=%d, want 2", code)
	}
	if !strings.Contains(stderr.String(), "unknown command") {
		t.Fatalf("expected unknown command message, got %q", stderr.String())
	}
}

func TestPermissionedFixturePrincipalAndTelemetryPathValidation(t *testing.T) {
	clearKnoteEnv(t)

	principal, err := permissionedFixturePrincipal()
	if err != nil || principal != "alice" {
		t.Fatalf("default principal = %q, %v; want alice", principal, err)
	}
	t.Setenv(permissionedPrincipalEnv, "bob")
	principal, err = permissionedFixturePrincipal()
	if err != nil || principal != "bob" {
		t.Fatalf("configured principal = %q, %v; want bob", principal, err)
	}
	t.Setenv(permissionedPrincipalEnv, "mallory")
	if _, err := permissionedFixturePrincipal(); err == nil || !strings.Contains(err.Error(), permissionedPrincipalEnv) {
		t.Fatalf("unknown principal should fail closed, got %v", err)
	}

	absTelemetry := filepath.Join(t.TempDir(), "telemetry.jsonl")
	t.Setenv(permissionedTelemetryPathEnv, absTelemetry)
	gotPath, err := optionalPermissionedTelemetryPath()
	if err != nil || gotPath != absTelemetry {
		t.Fatalf("absolute telemetry path = (%q, %v), want (%q, nil)", gotPath, err, absTelemetry)
	}
	t.Setenv(permissionedTelemetryPathEnv, "relative/telemetry.jsonl")
	if _, err := optionalPermissionedTelemetryPath(); err == nil || !strings.Contains(err.Error(), permissionedTelemetryPathEnv) {
		t.Fatalf("relative telemetry path should fail closed, got %v", err)
	}
}

func TestCLIBuildStatusAndReconcileDryRunZeroPython(t *testing.T) {
	clearKnoteEnv(t)

	workspace := t.TempDir()
	emptyWS := t.TempDir()

	// Empty non-git workspace reports projection_ready=false cleanly.
	var emptyOut, emptyErr bytes.Buffer
	if code := runCLI([]string{"status", "--workspace", emptyWS, "--json"}, strings.NewReader(""), &emptyOut, &emptyErr); code != 0 {
		t.Fatalf("empty status code=%d err=%s", code, emptyErr.String())
	}
	var emptyStatus struct {
		ProjectionReady bool `json:"projection_ready"`
		GitAvailable    bool `json:"git_available"`
	}
	if err := json.Unmarshal(emptyOut.Bytes(), &emptyStatus); err != nil {
		t.Fatalf("decode empty status: %v (%s)", err, emptyOut.String())
	}
	if emptyStatus.ProjectionReady || emptyStatus.GitAvailable {
		t.Fatalf("unexpected empty workspace status: %+v", emptyStatus)
	}

	// Build a cold workspace with zero Python and zero LLM env vars.
	if err := os.MkdirAll(filepath.Join(workspace, "sources"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(
		filepath.Join(workspace, "sources", "doc.md"),
		[]byte("# Security Architecture\n\nknote enforces OpenFGA pre-ranking authorization.\n"),
		0o644,
	); err != nil {
		t.Fatal(err)
	}

	var buildOut, buildErr bytes.Buffer
	if code := runCLI([]string{"build", "--workspace", workspace, "--json"}, strings.NewReader(""), &buildOut, &buildErr); code != 0 {
		t.Fatalf("knote build failed code=%d stderr=%s", code, buildErr.String())
	}
	var buildRes versioned.BuildResult
	if err := json.Unmarshal(buildOut.Bytes(), &buildRes); err != nil {
		t.Fatalf("decode BuildResult: %v\n%s", err, buildOut.String())
	}
	if buildRes.BundleManifest.ProjectionVersion == "" || buildRes.Manifest.DocumentCount != 1 {
		t.Fatalf("unexpected build result: %+v", buildRes)
	}
	if got := buildRes.BuildData["mode"]; got != string(versioned.ModeNative) {
		t.Fatalf("default build mode = %v, want %q", got, versioned.ModeNative)
	}

	// Status reports projection_ready=true on the built non-git workspace.
	var statusOut, statusErr bytes.Buffer
	if code := runCLI([]string{"status", "--workspace", workspace, "--json"}, strings.NewReader(""), &statusOut, &statusErr); code != 0 {
		t.Fatalf("status failed code=%d stderr=%s", code, statusErr.String())
	}
	var status struct {
		ProjectionReady   bool   `json:"projection_ready"`
		ProjectionVersion string `json:"projection_version"`
		GitAvailable      bool   `json:"git_available"`
	}
	if err := json.Unmarshal(statusOut.Bytes(), &status); err != nil {
		t.Fatal(err)
	}
	if !status.ProjectionReady || status.ProjectionVersion != buildRes.BundleManifest.ProjectionVersion || status.GitAvailable {
		t.Fatalf("unexpected built status: %+v", status)
	}

	// Reconcile --dry-run projects structural tuples covering kb, document, entity, and claim.
	var recOut, recErr bytes.Buffer
	if code := runCLI([]string{"reconcile", "--workspace", workspace, "--org", "acme", "--dry-run", "--json"}, strings.NewReader(""), &recOut, &recErr); code != 0 {
		t.Fatalf("reconcile --dry-run failed code=%d stderr=%s", code, recErr.String())
	}
	var rec struct {
		ProjectionVersion string        `json:"projection_version"`
		TupleCount        int           `json:"tuple_count"`
		Applied           bool          `json:"applied"`
		Tuples            []authz.Tuple `json:"tuples"`
	}
	if err := json.Unmarshal(recOut.Bytes(), &rec); err != nil {
		t.Fatalf("decode reconcile output: %v\n%s", err, recOut.String())
	}
	if rec.Applied || rec.TupleCount == 0 || rec.ProjectionVersion != buildRes.BundleManifest.ProjectionVersion {
		t.Fatalf("unexpected reconcile summary: %+v", rec)
	}
	seenTypes := map[string]bool{}
	for _, tuple := range rec.Tuples {
		if tuple.Relation == authz.RelationViewer || tuple.Relation == authz.RelationEditor ||
			tuple.Relation == authz.RelationRestricted || tuple.Relation == authz.RelationMember {
			t.Fatalf("reconcile dry-run emitted human/IdP ACL tuple: %+v", tuple)
		}
		typ, _, _ := strings.Cut(tuple.Object, ":")
		seenTypes[typ] = true
	}
	for _, want := range []string{authz.TypeKnowledgeBase, authz.TypeDocument, authz.TypeEntity, authz.TypeClaim} {
		if !seenTypes[want] {
			t.Fatalf("missing structural object type %s in reconcile tuples: %+v", want, seenTypes)
		}
	}
}

func TestCLIRetrieveFakeEvidenceOnly(t *testing.T) {
	clearKnoteEnv(t)
	t.Setenv(permissionedPrincipalEnv, "alice")

	workspace := t.TempDir()
	var stdout, stderr bytes.Buffer
	if code := runCLI([]string{"retrieve", "--workspace", workspace, "--fake", "--query", "local-first", "--json"}, strings.NewReader(""), &stdout, &stderr); code != 0 {
		t.Fatalf("knote retrieve failed code=%d stderr=%s", code, stderr.String())
	}
	if strings.Contains(stdout.String(), "DENIED CANARY") {
		t.Fatalf("retrieve leaked denied canary: %s", stdout.String())
	}
	var payload struct {
		Mode            string                   `json:"mode"`
		EvidencePackage protocol.EvidencePackage `json:"evidence_package"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &payload); err != nil {
		t.Fatalf("decode retrieve JSON: %v\n%s", err, stdout.String())
	}
	if payload.Mode != "evidence_only" || len(payload.EvidencePackage.Items) == 0 {
		t.Fatalf("unexpected retrieve payload: %+v", payload)
	}
}

func TestCLIRevokeAndRefreshAdminClient(t *testing.T) {
	clearKnoteEnv(t)
	const adminSecret = "test-cli-admin-token"
	const resID = "res_00000000000000000000000000000001"

	var lastPath, lastAuth string
	var lastRevokeReq struct {
		ResourceIDs []string `json:"resource_ids"`
		Retire      bool     `json:"retire"`
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lastPath = r.URL.Path
		lastAuth = r.Header.Get("Authorization")
		if r.URL.Path == "/v1/admin/revoke" {
			if err := json.NewDecoder(r.Body).Decode(&lastRevokeReq); err != nil {
				t.Errorf("decode revoke body: %v", err)
			}
			_, _ = w.Write([]byte(`{"revision_epoch":2,"cache_epoch":2,"revoked_count":1,"retired":true}`))
			return
		}
		_, _ = w.Write([]byte(`{"projection_version":"prj_test","revision_epoch":3,"cache_epoch":3,"scope_in_sync":true}`))
	}))
	defer srv.Close()

	// Missing KNOTE_ADMIN_TOKEN fails closed.
	t.Setenv(adminTokenEnv, "")
	var out, errBuf bytes.Buffer
	if code := runCLI([]string{"revoke", "--endpoint", srv.URL, "--resource", resID}, strings.NewReader(""), &out, &errBuf); code != 1 {
		t.Fatalf("missing admin token code=%d, want 1", code)
	}

	// Revoke with --retire sends proper Bearer token and JSON body.
	t.Setenv(adminTokenEnv, adminSecret)
	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"revoke", "--endpoint", srv.URL, "--resource", resID, "--retire", "--json"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("revoke failed code=%d stderr=%s", code, errBuf.String())
	}
	if lastPath != "/v1/admin/revoke" || lastAuth != "Bearer "+adminSecret || !lastRevokeReq.Retire || len(lastRevokeReq.ResourceIDs) != 1 || lastRevokeReq.ResourceIDs[0] != resID {
		t.Fatalf("unexpected revoke request: path=%s auth=%q req=%+v", lastPath, lastAuth, lastRevokeReq)
	}

	// Refresh triggers /v1/admin/refresh.
	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"revoke", "--endpoint", srv.URL, "--refresh", "--json"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("refresh failed code=%d stderr=%s", code, errBuf.String())
	}
	if lastPath != "/v1/admin/refresh" || lastAuth != "Bearer "+adminSecret {
		t.Fatalf("unexpected refresh request: path=%s auth=%q", lastPath, lastAuth)
	}
}

func TestServeRuntimeValidationAndHybridWiring(t *testing.T) {
	clearKnoteEnv(t)
	t.Setenv(mcpJWTSecretEnv, "")
	t.Setenv(adminTokenEnv, "")

	workspace := t.TempDir()
	if err := os.MkdirAll(filepath.Join(workspace, "sources"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workspace, "sources", "doc.md"), []byte("# Doc\n\nhybrid gateway test content\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	if code := runCLI([]string{"build", "--workspace", workspace}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("build failed: %s", errBuf.String())
	}

	ctx := context.Background()
	httpOpts := serveOptions{Workspace: workspace, ListenAddr: "127.0.0.1:0"}

	// Missing OpenFGA config fails closed.
	if _, err := buildServeRuntime(ctx, httpOpts); err == nil {
		t.Fatal("expected serve without OpenFGA config to fail closed")
	}

	t.Setenv(openFGAEndpointEnv, "http://127.0.0.1:8080")
	t.Setenv(openFGAStoreIDEnv, "01ARZ3NDEKTSV4RRFFQ69G5FAV")
	t.Setenv(openFGAModelIDEnv, "01ARZ3NDEKTSV4RRFFQ69G5FAW")
	t.Setenv(authz.APITokenEnv, "openfga-test-token")

	// Missing KNOTE_MCP_JWT_SECRET fails closed in HTTP mode.
	if _, err := buildServeRuntime(ctx, httpOpts); err == nil || !strings.Contains(err.Error(), mcpJWTSecretEnv) {
		t.Fatalf("expected missing JWT secret error, got %v", err)
	}

	// Short JWT secret fails closed.
	t.Setenv(mcpJWTSecretEnv, "too-short")
	if _, err := buildServeRuntime(ctx, httpOpts); err == nil {
		t.Fatal("expected short JWT secret to fail closed")
	}

	// Valid HTTP hybrid runtime builds cleanly with zero Python.
	t.Setenv(mcpJWTSecretEnv, "valid-hmac-secret-at-least-32-bytes")
	t.Setenv(adminTokenEnv, "valid-admin-token")
	rt, err := buildServeRuntime(ctx, httpOpts)
	if err != nil {
		t.Fatalf("buildServeRuntime HTTP hybrid failed: %v", err)
	}
	if rt.HTTPHandler == nil || rt.MCPHandler == nil || rt.Backend != permissionedBackendHybrid {
		t.Fatalf("incomplete serve HTTP runtime: %+v", rt)
	}

	// Metrics token whitespace fails closed; valid token guards /metrics, and DisableMetrics turns /metrics off.
	t.Setenv(metricsTokenEnv, " bad-token ")
	if _, err := buildServeRuntime(ctx, httpOpts); err == nil || !strings.Contains(err.Error(), metricsTokenEnv) {
		t.Fatalf("expected whitespace metrics token error, got %v", err)
	}
	t.Setenv(metricsTokenEnv, "valid-metrics-token")
	metricsRT, err := buildServeRuntime(ctx, httpOpts)
	if err != nil {
		t.Fatalf("buildServeRuntime with metrics token failed: %v", err)
	}
	rec := httptest.NewRecorder()
	metricsRT.HTTPHandler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated /metrics status = %d, want 401", rec.Code)
	}
	authedReq := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	authedReq.Header.Set("Authorization", "Bearer valid-metrics-token")
	rec = httptest.NewRecorder()
	metricsRT.HTTPHandler.ServeHTTP(rec, authedReq)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "knote_gateway_scope_in_sync 1") {
		t.Fatalf("authenticated /metrics = (%d, %s)", rec.Code, rec.Body.String())
	}
	t.Setenv(metricsTokenEnv, "")
	noMetricsOpts := httpOpts
	noMetricsOpts.DisableMetrics = true
	noMetricsRT, err := buildServeRuntime(ctx, noMetricsOpts)
	if err != nil {
		t.Fatalf("buildServeRuntime with DisableMetrics failed: %v", err)
	}
	rec = httptest.NewRecorder()
	noMetricsRT.HTTPHandler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("/metrics with DisableMetrics status = %d, want 404", rec.Code)
	}

	// Multi-replica cluster coordinator env validation and file coordinator wiring.
	clusterStateFile := filepath.Join(t.TempDir(), "cluster-state.json")
	t.Setenv(clusterStatePathEnv, "relative/state.json")
	if _, err := buildServeRuntime(ctx, httpOpts); err == nil {
		t.Fatal("expected relative KNOTE_CLUSTER_STATE_PATH to fail closed")
	}
	t.Setenv(clusterStatePathEnv, clusterStateFile)
	t.Setenv(clusterRedisURLEnv, "redis://127.0.0.1:6379/0")
	if _, err := buildServeRuntime(ctx, httpOpts); err == nil {
		t.Fatal("expected mutually exclusive KNOTE_CLUSTER_STATE_PATH + KNOTE_CLUSTER_REDIS_URL to fail closed")
	}
	t.Setenv(clusterRedisURLEnv, "")
	t.Setenv(clusterSyncIntervalEnv, "-5ms")
	if _, err := buildServeRuntime(ctx, httpOpts); err == nil {
		t.Fatal("expected negative KNOTE_CLUSTER_SYNC_INTERVAL to fail closed")
	}
	t.Setenv(clusterSyncIntervalEnv, "10ms")
	haRT, err := buildServeRuntime(ctx, httpOpts)
	if err != nil {
		t.Fatalf("buildServeRuntime with file cluster coordinator failed: %v", err)
	}
	defer func() { _ = haRT.Close() }()
	if haRT.ClusterMode != "file" {
		t.Fatalf("ClusterMode = %q, want file", haRT.ClusterMode)
	}
	t.Setenv(clusterStatePathEnv, "")
	t.Setenv(clusterSyncIntervalEnv, "")

	// Stdio mode requires principal + identity watermark and builds cleanly when present.
	stdioOpts := serveOptions{Workspace: workspace, MCPStdio: true}
	if _, err := buildServeRuntime(ctx, stdioOpts); err == nil || !strings.Contains(err.Error(), permissionedPrincipalEnv) {
		t.Fatalf("expected missing stdio principal error, got %v", err)
	}
	t.Setenv(permissionedPrincipalEnv, "alice")
	t.Setenv(permissionedIdentityWatermarkEnv, "wm_alice_stdio")
	stdioRT, err := buildServeRuntime(ctx, stdioOpts)
	if err != nil {
		t.Fatalf("buildServeRuntime stdio hybrid failed: %v", err)
	}
	if stdioRT.MCPHandler == nil || stdioRT.StdioClaims.PrincipalID != "alice" {
		t.Fatalf("incomplete stdio runtime: %+v", stdioRT)
	}

	// Embedding env validation fails closed on partial or insecure config, and wires model cleanly when valid.
	t.Setenv(embeddingEndpointEnv, "http://127.0.0.1:11434/v1/embeddings")
	if _, err := buildServeRuntime(ctx, httpOpts); err == nil || !strings.Contains(err.Error(), embeddingModelEnv) {
		t.Fatalf("expected missing embedding model error, got %v", err)
	}
	t.Setenv(embeddingEndpointEnv, "http://api.example.com/v1/embeddings")
	t.Setenv(embeddingModelEnv, "text-embedding-3-small")
	if _, err := buildServeRuntime(ctx, httpOpts); err == nil || !strings.Contains(err.Error(), "HTTPS") {
		t.Fatalf("expected non-loopback HTTP embedding endpoint to fail closed, got %v", err)
	}
	t.Setenv(embeddingEndpointEnv, "http://127.0.0.1:11434/v1/embeddings")
	embRT, err := buildServeRuntime(ctx, httpOpts)
	if err != nil {
		t.Fatalf("buildServeRuntime with valid loopback embedding config failed: %v", err)
	}
	if embRT.EmbeddingModel != "text-embedding-3-small" {
		t.Fatalf("EmbeddingModel = %q, want text-embedding-3-small", embRT.EmbeddingModel)
	}
}

func TestCLIReconcilePersistsStateAndPlansDeltaDeletes(t *testing.T) {
	clearKnoteEnv(t)

	const (
		testStoreID = "01GXSA8YR785C4FYS3C0RTG7B1"
		testModelID = "01GAHCE4YVKPQEKZQHT2R89MQV"
	)

	type writeCall struct {
		Writes  []authz.Tuple
		Deletes []authz.Tuple
	}
	var (
		mu         sync.Mutex
		calls      []writeCall
		failWrites bool
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/stores/"+testStoreID+"/write" {
			http.NotFound(w, r)
			return
		}
		mu.Lock()
		shouldFail := failWrites
		mu.Unlock()
		if shouldFail {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"code":"unavailable","message":"injected"}`))
			return
		}
		var body struct {
			Writes struct {
				TupleKeys []authz.Tuple `json:"tuple_keys"`
			} `json:"writes"`
			Deletes struct {
				TupleKeys []authz.Tuple `json:"tuple_keys"`
			} `json:"deletes"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode write request: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		calls = append(calls, writeCall{
			Writes:  body.Writes.TupleKeys,
			Deletes: body.Deletes.TupleKeys,
		})
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	t.Setenv(openFGAEndpointEnv, srv.URL)
	t.Setenv(openFGAStoreIDEnv, testStoreID)
	t.Setenv(openFGAModelIDEnv, testModelID)
	t.Setenv(authz.APITokenEnv, "openfga-test-token")

	workspace := t.TempDir()
	mustWriteCLIFile(t, filepath.Join(workspace, "sources", "alpha.md"), "# Alpha\n\nalpha content.\n")
	mustWriteCLIFile(t, filepath.Join(workspace, "sources", "beta.md"), "# Beta\n\nbeta content.\n")
	buildV1 := runCLIBuildJSON(t, workspace)

	type reconcileSummary struct {
		ProjectionVersion   string        `json:"projection_version"`
		OrganizationObject  string        `json:"organization_object"`
		KnowledgeBaseObject string        `json:"knowledge_base_object"`
		TupleCount          int           `json:"tuple_count"`
		WritesCount         int           `json:"writes_count"`
		DeletesCount        int           `json:"deletes_count"`
		Applied             bool          `json:"applied"`
		Tuples              []authz.Tuple `json:"tuples"`
	}

	// 1. First reconcile bootstraps all tuples and saves default state file.
	rec1 := runCLIReconcileJSON[reconcileSummary](t, []string{"reconcile", "--workspace", workspace, "--org", "acme", "--json"})
	if !rec1.Applied || rec1.WritesCount != rec1.TupleCount || rec1.DeletesCount != 0 || rec1.TupleCount == 0 {
		t.Fatalf("unexpected initial reconcile summary: %+v", rec1)
	}
	defaultStatePath := filepath.Join(workspace, ".knote", "openfga_structural_state.json")
	state1, ok, err := authz.LoadStructuralReconcileState(defaultStatePath)
	if err != nil || !ok || state1.Projection.ProjectionVersion != buildV1.BundleManifest.ProjectionVersion {
		t.Fatalf("default state after reconcile = (%+v, %t, %v)", state1, ok, err)
	}

	// 2. Repeating reconcile without changes is a zero-write, zero-delete no-op.
	mu.Lock()
	callsBeforeNoop := len(calls)
	mu.Unlock()
	rec2 := runCLIReconcileJSON[reconcileSummary](t, []string{"reconcile", "--workspace", workspace, "--org", "acme", "--json"})
	if !rec2.Applied || rec2.WritesCount != 0 || rec2.DeletesCount != 0 {
		t.Fatalf("expected idempotent noop reconcile, got %+v", rec2)
	}
	mu.Lock()
	callsAfterNoop := len(calls)
	mu.Unlock()
	if callsAfterNoop != callsBeforeNoop {
		t.Fatalf("noop reconcile unexpectedly called OpenFGA write: %d -> %d", callsBeforeNoop, callsAfterNoop)
	}

	// 3. Remove beta.md and add gamma.md, rebuild, and check --dry-run delta without mutating state or OpenFGA.
	if err := os.Remove(filepath.Join(workspace, "sources", "beta.md")); err != nil {
		t.Fatal(err)
	}
	mustWriteCLIFile(t, filepath.Join(workspace, "sources", "gamma.md"), "# Gamma\n\ngamma content.\n")
	buildV2 := runCLIBuildJSON(t, workspace)

	mu.Lock()
	callsBeforeDry := len(calls)
	mu.Unlock()
	dryRec := runCLIReconcileJSON[reconcileSummary](t, []string{"reconcile", "--workspace", workspace, "--org", "acme", "--dry-run", "--json"})
	if dryRec.Applied || dryRec.WritesCount == 0 || dryRec.DeletesCount == 0 || dryRec.ProjectionVersion != buildV2.BundleManifest.ProjectionVersion {
		t.Fatalf("unexpected dry-run delta summary: %+v", dryRec)
	}
	mu.Lock()
	callsAfterDry := len(calls)
	mu.Unlock()
	if callsAfterDry != callsBeforeDry {
		t.Fatalf("dry-run unexpectedly called OpenFGA write")
	}
	stateAfterDry, ok, err := authz.LoadStructuralReconcileState(defaultStatePath)
	if err != nil || !ok || stateAfterDry.Projection.ProjectionVersion != buildV1.BundleManifest.ProjectionVersion {
		t.Fatalf("dry-run mutated persisted state: (%+v, %t, %v)", stateAfterDry, ok, err)
	}

	// 3b. --dry-run without OpenFGA env vars still diffs against the persisted state scope.
	t.Setenv(openFGAEndpointEnv, "")
	t.Setenv(openFGAStoreIDEnv, "")
	t.Setenv(openFGAModelIDEnv, "")
	t.Setenv(authz.APITokenEnv, "")
	dryOfflineRec := runCLIReconcileJSON[reconcileSummary](t, []string{"reconcile", "--workspace", workspace, "--org", "acme", "--dry-run", "--json"})
	if dryOfflineRec.Applied || dryOfflineRec.WritesCount != dryRec.WritesCount || dryOfflineRec.DeletesCount != dryRec.DeletesCount {
		t.Fatalf("offline dry-run mismatch: got=%+v want writes=%d deletes=%d", dryOfflineRec, dryRec.WritesCount, dryRec.DeletesCount)
	}
	t.Setenv(openFGAEndpointEnv, srv.URL)
	t.Setenv(openFGAStoreIDEnv, testStoreID)
	t.Setenv(openFGAModelIDEnv, testModelID)
	t.Setenv(authz.APITokenEnv, "openfga-test-token")

	// 4. Failed ApplyTupleChanges must NOT update persisted state.
	mu.Lock()
	failWrites = true
	mu.Unlock()
	var failOut, failErr bytes.Buffer
	if code := runCLI([]string{"reconcile", "--workspace", workspace, "--org", "acme", "--json"}, strings.NewReader(""), &failOut, &failErr); code != 1 {
		t.Fatalf("failed OpenFGA reconcile exit code=%d, want 1", code)
	}
	stateAfterFail, ok, err := authz.LoadStructuralReconcileState(defaultStatePath)
	if err != nil || !ok || stateAfterFail.Projection.ProjectionVersion != buildV1.BundleManifest.ProjectionVersion {
		t.Fatalf("failed reconcile mutated persisted state: (%+v, %t, %v)", stateAfterFail, ok, err)
	}

	// 5. Live delta reconcile sends both writes and deletes and updates state.
	mu.Lock()
	failWrites = false
	callsBeforeDelta := len(calls)
	mu.Unlock()
	deltaRec := runCLIReconcileJSON[reconcileSummary](t, []string{"reconcile", "--workspace", workspace, "--org", "acme", "--json"})
	if !deltaRec.Applied || deltaRec.WritesCount != dryRec.WritesCount || deltaRec.DeletesCount != dryRec.DeletesCount {
		t.Fatalf("live delta summary=%+v, want writes=%d deletes=%d", deltaRec, dryRec.WritesCount, dryRec.DeletesCount)
	}
	mu.Lock()
	newCalls := append([]writeCall(nil), calls[callsBeforeDelta:]...)
	mu.Unlock()
	totalWrites, totalDeletes := 0, 0
	for _, call := range newCalls {
		totalWrites += len(call.Writes)
		totalDeletes += len(call.Deletes)
	}
	if totalWrites != deltaRec.WritesCount || totalDeletes != deltaRec.DeletesCount {
		t.Fatalf("OpenFGA received writes=%d deletes=%d, summary had %d/%d", totalWrites, totalDeletes, deltaRec.WritesCount, deltaRec.DeletesCount)
	}
	stateAfterDelta, ok, err := authz.LoadStructuralReconcileState(defaultStatePath)
	if err != nil || !ok || stateAfterDelta.Projection.ProjectionVersion != buildV2.BundleManifest.ProjectionVersion {
		t.Fatalf("persisted state not updated after delta reconcile: (%+v, %t, %v)", stateAfterDelta, ok, err)
	}

	// 6. Org scope mismatch falls back safely to bootstrap (zero deletes, full writes).
	orgRec := runCLIReconcileJSON[reconcileSummary](t, []string{"reconcile", "--workspace", workspace, "--org", "globex", "--json"})
	if !orgRec.Applied || orgRec.DeletesCount != 0 || orgRec.WritesCount != orgRec.TupleCount {
		t.Fatalf("org scope mismatch did not fall back to bootstrap: %+v", orgRec)
	}

	// 7. --full ignores saved state even when scope matches.
	fullRec := runCLIReconcileJSON[reconcileSummary](t, []string{"reconcile", "--workspace", workspace, "--org", "globex", "--full", "--json"})
	if !fullRec.Applied || fullRec.DeletesCount != 0 || fullRec.WritesCount != fullRec.TupleCount {
		t.Fatalf("--full did not force bootstrap write: %+v", fullRec)
	}

	// 8. Custom --state-file: corrupt state fails cleanly without calling OpenFGA, and --full recovers.
	customState := filepath.Join(t.TempDir(), "custom-state.json")
	mustWriteCLIFile(t, customState, "{corrupt json")
	mu.Lock()
	callsBeforeCorrupt := len(calls)
	mu.Unlock()
	var corruptOut, corruptErr bytes.Buffer
	if code := runCLI([]string{"reconcile", "--workspace", workspace, "--org", "globex", "--state-file", customState}, strings.NewReader(""), &corruptOut, &corruptErr); code != 1 {
		t.Fatalf("corrupt state file exit code=%d, want 1", code)
	}
	mu.Lock()
	callsAfterCorrupt := len(calls)
	mu.Unlock()
	if callsAfterCorrupt != callsBeforeCorrupt {
		t.Fatalf("corrupt state file triggered OpenFGA write")
	}
	recovered := runCLIReconcileJSON[reconcileSummary](t, []string{"reconcile", "--workspace", workspace, "--org", "globex", "--full", "--state-file", customState, "--json"})
	if !recovered.Applied || recovered.WritesCount != recovered.TupleCount {
		t.Fatalf("--full recovery failed: %+v", recovered)
	}
	if _, ok, err := authz.LoadStructuralReconcileState(customState); err != nil || !ok {
		t.Fatalf("custom state file not repaired by --full: ok=%t err=%v", ok, err)
	}

	// Empty --state-file is rejected with exit code 2.
	var emptyOut, emptyErr bytes.Buffer
	if code := runCLI([]string{"reconcile", "--workspace", workspace, "--org", "acme", "--state-file", ""}, strings.NewReader(""), &emptyOut, &emptyErr); code != 2 {
		t.Fatalf("empty --state-file exit code=%d, want 2", code)
	}
}

func TestCLIBuildRetainBundlesPrunesOldBundlesAndPreservesJSONSchema(t *testing.T) {
	clearKnoteEnv(t)

	workspace := t.TempDir()

	// Negative --retain-bundles fails with exit code 2.
	var negOut, negErr bytes.Buffer
	if code := runCLI([]string{"build", "--workspace", workspace, "--retain-bundles", "-1"}, strings.NewReader(""), &negOut, &negErr); code != 2 {
		t.Fatalf("negative --retain-bundles exit code=%d, want 2", code)
	}

	// Build 4 distinct snapshots with --retain-bundles 2 --json.
	var lastBuild versioned.BuildResult
	for i, content := range []string{"version one", "version two", "version three", "version four"} {
		mustWriteCLIFile(t, filepath.Join(workspace, "sources", "doc.md"), "# Doc\n\n"+content+"\n")
		var out, errBuf bytes.Buffer
		if code := runCLI([]string{"build", "--workspace", workspace, "--retain-bundles", "2", "--json"}, strings.NewReader(""), &out, &errBuf); code != 0 {
			t.Fatalf("build %d failed code=%d stderr=%s", i+1, code, errBuf.String())
		}
		if errBuf.Len() != 0 {
			t.Fatalf("unexpected stderr on clean build %d: %s", i+1, errBuf.String())
		}
		var res versioned.BuildResult
		if err := json.Unmarshal(out.Bytes(), &res); err != nil {
			t.Fatalf("decode BuildResult %d: %v\n%s", i+1, err, out.String())
		}
		if res.BundleManifest.ProjectionID == "" || res.Manifest.DocumentCount != 1 {
			t.Fatalf("unexpected BuildResult schema %d: %+v", i+1, res)
		}
		lastBuild = res
	}

	bundlesDir := filepath.Join(workspace, "artifacts", "bundles")
	if got := countNonHiddenBundleDirs(t, bundlesDir); got != 2 {
		t.Fatalf("bundle dir count after --retain-bundles 2 = %d, want 2", got)
	}
	if _, err := os.Stat(filepath.Join(bundlesDir, lastBuild.BundleManifest.ProjectionID)); err != nil {
		t.Fatalf("active bundle %s missing after GC: %v", lastBuild.BundleManifest.ProjectionID, err)
	}
	if _, err := os.Stat(filepath.Join(workspace, ".knote", "projections")); !os.IsNotExist(err) {
		t.Fatalf("unexpected legacy .knote/projections WAL directory: %v", err)
	}

	// Status confirms active bundle serves cleanly.
	var statusOut, statusErr bytes.Buffer
	if code := runCLI([]string{"status", "--workspace", workspace, "--json"}, strings.NewReader(""), &statusOut, &statusErr); code != 0 {
		t.Fatalf("status failed code=%d stderr=%s", code, statusErr.String())
	}
	var status struct {
		ProjectionReady   bool   `json:"projection_ready"`
		ProjectionVersion string `json:"projection_version"`
	}
	if err := json.Unmarshal(statusOut.Bytes(), &status); err != nil {
		t.Fatal(err)
	}
	if !status.ProjectionReady || status.ProjectionVersion != lastBuild.BundleManifest.ProjectionVersion {
		t.Fatalf("unexpected status after GC: %+v", status)
	}

	// --retain-bundles 0 disables GC and allows bundle count to grow past 2.
	for _, content := range []string{"version five", "version six"} {
		mustWriteCLIFile(t, filepath.Join(workspace, "sources", "doc.md"), "# Doc\n\n"+content+"\n")
		var out, errBuf bytes.Buffer
		if code := runCLI([]string{"build", "--workspace", workspace, "--retain-bundles", "0", "--json"}, strings.NewReader(""), &out, &errBuf); code != 0 {
			t.Fatalf("build with --retain-bundles 0 failed code=%d stderr=%s", code, errBuf.String())
		}
	}
	if got := countNonHiddenBundleDirs(t, bundlesDir); got != 4 {
		t.Fatalf("bundle dir count with --retain-bundles 0 = %d, want 4", got)
	}
}

func TestCLIACLCommandAndRevokeBySource(t *testing.T) {
	clearKnoteEnv(t)
	workspace := t.TempDir()
	mustWriteCLIFile(t, filepath.Join(workspace, "sources", "eng", "rfcs", "001.md"), "# RFC 001\n\nFolder ReBAC spec.\n")
	mustWriteCLIFile(t, filepath.Join(workspace, "sources", "eng", "secret.md"), "# Secret\n\nRestricted eng doc.\n")
	runCLIBuildJSON(t, workspace)

	aclYAML := `version: 1
organization: acme
members:
  - user:alice
  - group:eng#member
groups:
  eng:
    - user:alice
folders:
  eng:
    viewers: [group:eng#member]
documents:
  sources/eng/secret.md:
    restricted: true
    viewers: [user:alice]
`
	mustWriteCLIFile(t, filepath.Join(workspace, ".knote", "acl.yaml"), aclYAML)

	// Dry-run knote acl compiles cleanly without OpenFGA env.
	var out, errBuf bytes.Buffer
	if code := runCLI([]string{"acl", "--workspace", workspace, "--dry-run", "--json"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("knote acl --dry-run failed code=%d stderr=%s", code, errBuf.String())
	}
	var aclSummary struct {
		Applied     bool          `json:"applied"`
		TupleCount  int           `json:"tuple_count"`
		WritesCount int           `json:"writes_count"`
		Tuples      []authz.Tuple `json:"tuples"`
	}
	if err := json.Unmarshal(out.Bytes(), &aclSummary); err != nil {
		t.Fatalf("decode acl JSON: %v\n%s", err, out.String())
	}
	if aclSummary.Applied || aclSummary.TupleCount != 6 || aclSummary.WritesCount != 6 {
		t.Fatalf("unexpected acl dry-run summary: %+v", aclSummary)
	}

	// Revoke with --source sends normalized source_paths to /v1/admin/revoke.
	const adminSecret = "test-cli-source-revoke-token"
	t.Setenv(adminTokenEnv, adminSecret)
	var gotReq struct {
		ResourceIDs []string `json:"resource_ids"`
		SourcePaths []string `json:"source_paths"`
		Retire      bool     `json:"retire"`
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&gotReq); err != nil {
			t.Errorf("decode revoke body: %v", err)
		}
		_, _ = w.Write([]byte(`{"revision_epoch":2,"cache_epoch":2,"revoked_count":5,"retired":true}`))
	}))
	defer srv.Close()

	// Invalid path traversal fails fast with exit code 2.
	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"revoke", "--endpoint", srv.URL, "--source", "../secret"}, strings.NewReader(""), &out, &errBuf); code != 2 {
		t.Fatalf("invalid --source code = %d, want 2", code)
	}

	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"revoke", "--endpoint", srv.URL, "--source", "eng,sources/eng/secret.md", "--retire", "--json"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("revoke --source failed code=%d stderr=%s", code, errBuf.String())
	}
	if !gotReq.Retire || len(gotReq.SourcePaths) != 2 || gotReq.SourcePaths[0] != "sources/eng" || gotReq.SourcePaths[1] != "sources/eng/secret.md" {
		t.Fatalf("unexpected --source revoke payload: %+v", gotReq)
	}
}

func mustWriteCLIFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func runCLIBuildJSON(t *testing.T, workspace string) versioned.BuildResult {
	t.Helper()
	var out, errBuf bytes.Buffer
	if code := runCLI([]string{"build", "--workspace", workspace, "--json"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("knote build failed code=%d stderr=%s", code, errBuf.String())
	}
	var res versioned.BuildResult
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		t.Fatalf("decode BuildResult: %v\n%s", err, out.String())
	}
	return res
}

func runCLIReconcileJSON[T any](t *testing.T, args []string) T {
	t.Helper()
	var out, errBuf bytes.Buffer
	if code := runCLI(args, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("knote %v failed code=%d stderr=%s", args, code, errBuf.String())
	}
	var res T
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		t.Fatalf("decode reconcile JSON (%v): %v\n%s", args, err, out.String())
	}
	return res
}

func countNonHiddenBundleDirs(t *testing.T, bundlesDir string) int {
	t.Helper()
	entries, err := os.ReadDir(bundlesDir)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, entry := range entries {
		if entry.IsDir() && !strings.HasPrefix(entry.Name(), ".") {
			count++
		}
	}
	return count
}

func TestServeOnlineDataDirBootstrapAdminAndReadOnly(t *testing.T) {
	clearKnoteEnv(t)

	const (
		storeID   = "01GAHCE4YVKPQEKZQHT2R89MQS"
		modelID   = "01GAHCE4YVKPQEKZQHT2R89MQV"
		jwtSecret = "knote-serve-online-test-secret-32-bytes"
	)
	localFGA, err := authz.NewLocalAuthorizer(modelID, nil)
	if err != nil {
		t.Fatal(err)
	}
	fgaSrv := newInMemoryOpenFGAHTTPServer(t, storeID, modelID, localFGA)
	defer fgaSrv.Close()

	t.Setenv(openFGAEndpointEnv, fgaSrv.URL)
	t.Setenv(openFGAStoreIDEnv, storeID)
	t.Setenv(openFGAModelIDEnv, modelID)
	t.Setenv(authz.APITokenEnv, "test-openfga-token")
	t.Setenv(mcpJWTSecretEnv, jwtSecret)

	// Verify flag parsing & invalid KNOTE_READ_ONLY rejection.
	t.Setenv(readOnlyEnv, "not-a-bool")
	if _, code, err := parseServeFlags(nil, io.Discard); err == nil || code != 2 {
		t.Fatalf("invalid KNOTE_READ_ONLY = (code=%d, err=%v), want code=2", code, err)
	}
	t.Setenv(readOnlyEnv, "")

	dataDir := t.TempDir()
	opts, code, err := parseServeFlags([]string{
		"--data-dir", dataDir,
		"--tenant", "acme-tenant",
		"--kb", "EngKB",
		"--org", "acme",
		"--bootstrap-admin", "alice",
	}, io.Discard)
	if err != nil || code != 0 {
		t.Fatalf("parseServeFlags failed code=%d err=%v", code, err)
	}

	ctx := context.Background()
	rt, err := buildServeRuntime(ctx, opts)
	if err != nil {
		t.Fatalf("buildServeRuntime online data-dir: %v", err)
	}
	srv := httptest.NewServer(rt.HTTPHandler)

	signAlice := func() string {
		tok, err := gateway.SignHS256Token([]byte(jwtSecret), gateway.JWTClaims{
			Subject:           "alice",
			IdentityWatermark: "wm_alice",
			ExpiresAt:         time.Now().Add(time.Hour).Unix(),
		})
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	aliceTok := signAlice()

	// 1. Bootstrapped org admin alice creates a document via HTTP PUT.
	putReq, err := http.NewRequest(http.MethodPut, srv.URL+"/v1/documents/eng/welcome.md",
		strings.NewReader("# Welcome\n\nONLINE_DATADIR_BOOTSTRAP_CANARY.\n"))
	if err != nil {
		t.Fatal(err)
	}
	putReq.Header.Set("Authorization", "Bearer "+aliceTok)
	putReq.Header.Set("Content-Type", "text/markdown")
	putResp, err := http.DefaultClient.Do(putReq)
	if err != nil {
		t.Fatal(err)
	}
	putBody, _ := io.ReadAll(putResp.Body)
	putResp.Body.Close()
	if putResp.StatusCode != http.StatusCreated {
		t.Fatalf("PUT welcome.md status=%d body=%s", putResp.StatusCode, putBody)
	}

	// 2. Immediately retrieve via MCP knote_retrieve_evidence.
	mcpPayload := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"knote_retrieve_evidence","arguments":{"query":"ONLINE_DATADIR_BOOTSTRAP_CANARY"}}}`
	mcpReq, err := http.NewRequest(http.MethodPost, srv.URL+"/mcp", strings.NewReader(mcpPayload))
	if err != nil {
		t.Fatal(err)
	}
	mcpReq.Header.Set("Authorization", "Bearer "+aliceTok)
	mcpReq.Header.Set("Content-Type", "application/json")
	mcpResp, err := http.DefaultClient.Do(mcpReq)
	if err != nil {
		t.Fatal(err)
	}
	mcpBody, _ := io.ReadAll(mcpResp.Body)
	mcpResp.Body.Close()
	if mcpResp.StatusCode != http.StatusOK || !strings.Contains(string(mcpBody), "ONLINE_DATADIR_BOOTSTRAP_CANARY") {
		t.Fatalf("MCP retrieve status=%d body=%s", mcpResp.StatusCode, mcpBody)
	}
	srv.Close()
	if err := rt.Close(); err != nil {
		t.Fatalf("rt.Close: %v", err)
	}

	// 3. Restart against the SAME --data-dir with --bootstrap-admin alice + --read-only:
	//    bootstrap is idempotent, persisted doc is readable, and PUT returns 403 read_only.
	optsRO := opts
	optsRO.ReadOnly = true
	rt2, err := buildServeRuntime(ctx, optsRO)
	if err != nil {
		t.Fatalf("buildServeRuntime restart read-only: %v", err)
	}
	defer func() { _ = rt2.Close() }()
	srv2 := httptest.NewServer(rt2.HTTPHandler)
	defer srv2.Close()

	getReq, _ := http.NewRequest(http.MethodGet, srv2.URL+"/v1/documents/eng/welcome.md", nil)
	getReq.Header.Set("Authorization", "Bearer "+aliceTok)
	getResp, err := http.DefaultClient.Do(getReq)
	if err != nil {
		t.Fatal(err)
	}
	getBody, _ := io.ReadAll(getResp.Body)
	getResp.Body.Close()
	if getResp.StatusCode != http.StatusOK || !strings.Contains(string(getBody), "ONLINE_DATADIR_BOOTSTRAP_CANARY") {
		t.Fatalf("restarted GET status=%d body=%s", getResp.StatusCode, getBody)
	}

	roPutReq, _ := http.NewRequest(http.MethodPut, srv2.URL+"/v1/documents/eng/blocked.md", strings.NewReader("# Blocked\n"))
	roPutReq.Header.Set("Authorization", "Bearer "+aliceTok)
	roPutReq.Header.Set("Content-Type", "text/markdown")
	roPutResp, err := http.DefaultClient.Do(roPutReq)
	if err != nil {
		t.Fatal(err)
	}
	roPutResp.Body.Close()
	if roPutResp.StatusCode != http.StatusForbidden {
		t.Fatalf("read-only PUT status=%d, want 403", roPutResp.StatusCode)
	}
}

func newInMemoryOpenFGAHTTPServer(t *testing.T, storeID, modelID string, localFGA *authz.LocalAuthorizer) *httptest.Server {
	t.Helper()
	prefix := "/stores/" + storeID
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case prefix + "/write":
			var req struct {
				AuthorizationModelID string `json:"authorization_model_id"`
				Writes               *struct {
					TupleKeys []struct {
						User     string `json:"user"`
						Relation string `json:"relation"`
						Object   string `json:"object"`
					} `json:"tuple_keys"`
				} `json:"writes"`
				Deletes *struct {
					TupleKeys []struct {
						User     string `json:"user"`
						Relation string `json:"relation"`
						Object   string `json:"object"`
					} `json:"tuple_keys"`
				} `json:"deletes"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			var tw authz.TupleWriteRequest
			tw.StoreID = storeID
			tw.AuthorizationModelID = req.AuthorizationModelID
			if req.Writes != nil {
				for _, tk := range req.Writes.TupleKeys {
					tw.Writes = append(tw.Writes, authz.Tuple{User: tk.User, Relation: tk.Relation, Object: tk.Object})
				}
			}
			if req.Deletes != nil {
				for _, tk := range req.Deletes.TupleKeys {
					tw.Deletes = append(tw.Deletes, authz.Tuple{User: tk.User, Relation: tk.Relation, Object: tk.Object})
				}
			}
			if err := localFGA.ApplyTupleChanges(r.Context(), tw); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			_, _ = w.Write([]byte(`{}`))

		case prefix + "/check":
			var req struct {
				AuthorizationModelID string `json:"authorization_model_id"`
				TupleKey             struct {
					User     string `json:"user"`
					Relation string `json:"relation"`
					Object   string `json:"object"`
				} `json:"tuple_key"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			dec, err := localFGA.Check(r.Context(), authz.CheckRequest{
				User:                 req.TupleKey.User,
				Relation:             req.TupleKey.Relation,
				Object:               req.TupleKey.Object,
				AuthorizationModelID: req.AuthorizationModelID,
			})
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.Header().Set("Openfga-Authorization-Model-Id", modelID)
			_ = json.NewEncoder(w).Encode(map[string]any{"allowed": dec.Allowed})

		case prefix + "/batch-check":
			var req struct {
				AuthorizationModelID string `json:"authorization_model_id"`
				Checks               []struct {
					CorrelationID string `json:"correlation_id"`
					TupleKey      struct {
						User     string `json:"user"`
						Relation string `json:"relation"`
						Object   string `json:"object"`
					} `json:"tuple_key"`
				} `json:"checks"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			items := make([]authz.BatchCheckItem, len(req.Checks))
			for i, c := range req.Checks {
				items[i] = authz.BatchCheckItem{
					CorrelationID: c.CorrelationID,
					User:          c.TupleKey.User,
					Relation:      c.TupleKey.Relation,
					Object:        c.TupleKey.Object,
				}
			}
			decs, err := localFGA.BatchCheck(r.Context(), authz.BatchCheckRequest{
				AuthorizationModelID: req.AuthorizationModelID,
				Checks:               items,
			})
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			resMap := make(map[string]any, len(decs))
			for _, d := range decs {
				resMap[d.CorrelationID] = map[string]any{"allowed": d.Allowed}
			}
			w.Header().Set("Openfga-Authorization-Model-Id", modelID)
			_ = json.NewEncoder(w).Encode(map[string]any{"result": resMap})

		case prefix + "/list-objects":
			var req struct {
				AuthorizationModelID string `json:"authorization_model_id"`
				Type                 string `json:"type"`
				Relation             string `json:"relation"`
				User                 string `json:"user"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			res, err := localFGA.ListObjects(r.Context(), authz.ListObjectsRequest{
				User:                 req.User,
				Relation:             req.Relation,
				Type:                 req.Type,
				AuthorizationModelID: req.AuthorizationModelID,
			})
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.Header().Set("Openfga-Authorization-Model-Id", modelID)
			_ = json.NewEncoder(w).Encode(map[string]any{"objects": res.Objects})

		default:
			http.NotFound(w, r)
		}
	}))
}

func TestCLIRemoteDocPermSyncRetrieveAndStatusEndToEnd(t *testing.T) {
	clearKnoteEnv(t)

	const (
		storeID   = "01GAHCE4YVKPQEKZQHT2R89MQS"
		modelID   = "01GAHCE4YVKPQEKZQHT2R89MQV"
		jwtSecret = "knote-remote-cli-e2e-test-secret-32-bytes"
	)
	localFGA, err := authz.NewLocalAuthorizer(modelID, nil)
	if err != nil {
		t.Fatal(err)
	}
	fgaSrv := newInMemoryOpenFGAHTTPServer(t, storeID, modelID, localFGA)
	defer fgaSrv.Close()

	t.Setenv(openFGAEndpointEnv, fgaSrv.URL)
	t.Setenv(openFGAStoreIDEnv, storeID)
	t.Setenv(openFGAModelIDEnv, modelID)
	t.Setenv(authz.APITokenEnv, "test-openfga-token")
	t.Setenv(mcpJWTSecretEnv, jwtSecret)

	dataDir := t.TempDir()
	opts, code, err := parseServeFlags([]string{
		"--data-dir", dataDir,
		"--tenant", "acme-tenant",
		"--kb", "EngKB",
		"--org", "acme",
		"--bootstrap-admin", "root",
	}, io.Discard)
	if err != nil || code != 0 {
		t.Fatalf("parseServeFlags code=%d err=%v", code, err)
	}
	rt, err := buildServeRuntime(context.Background(), opts)
	if err != nil {
		t.Fatalf("buildServeRuntime: %v", err)
	}
	defer func() { _ = rt.Close() }()
	srv := httptest.NewServer(rt.HTTPHandler)
	defer srv.Close()

	sign := func(sub string) string {
		tok, err := gateway.SignHS256Token([]byte(jwtSecret), gateway.JWTClaims{
			Subject:           sub,
			IdentityWatermark: "wm_" + sub,
			ExpiresAt:         time.Now().Add(time.Hour).Unix(),
		})
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	rootTok := sign("root")
	aliceTok := sign("alice")

	runRemote := func(tok string, args ...string) (int, string, string) {
		t.Helper()
		full := append(append([]string{}, args...), "--endpoint", srv.URL, "--token", tok)
		var out, errBuf bytes.Buffer
		c := runCLI(full, strings.NewReader(""), &out, &errBuf)
		return c, out.String(), errBuf.String()
	}

	// 1. knote perm: root creates group:eng, adds alice, grants org member & eng folder editor.
	if c, _, e := runRemote(rootTok, "perm", "grant", "--type", "group", "--target", "eng", "--relation", "member", "--subject", "user:alice", "--json"); c != 0 {
		t.Fatalf("perm grant group member code=%d err=%s", c, e)
	}
	if c, _, e := runRemote(rootTok, "perm", "grant", "--type", "organization", "--relation", "member", "--subject", "group:eng#member", "--json"); c != 0 {
		t.Fatalf("perm grant org member code=%d err=%s", c, e)
	}
	if c, _, e := runRemote(rootTok, "perm", "grant", "--type", "folder", "--target", "eng", "--relation", "editor", "--subject", "group:eng#member", "--json"); c != 0 {
		t.Fatalf("perm grant folder editor code=%d err=%s", c, e)
	}
	if c, _, e := runRemote(rootTok, "perm", "restrict", "--type", "folder", "--target", "hr", "--json"); c != 0 {
		t.Fatalf("perm restrict hr code=%d err=%s", c, e)
	}
	if c, out, e := runRemote(rootTok, "perm", "get", "--type", "folder", "--target", "hr", "--json"); c != 0 || !strings.Contains(out, `"restricted": true`) {
		t.Fatalf("perm get hr code=%d out=%s err=%s", c, out, e)
	}

	// 2. knote sync: sync local directory into eng/ twice (2nd run unchanged), then delete extra.
	syncDir := t.TempDir()
	mustWriteCLIFile(t, filepath.Join(syncDir, "arch.md"), "# Architecture\n\n## Core\n\nREMOTE_SYNC_ARCH_CANARY.\n")
	mustWriteCLIFile(t, filepath.Join(syncDir, "sub", "guide.md"), "# Guide\n\nSee [[arch]].\n")

	c, out, e := runRemote(aliceTok, "sync", syncDir, "--prefix", "eng", "--json")
	if c != 0 {
		t.Fatalf("first sync code=%d err=%s", c, e)
	}
	var sync1 syncReport
	if err := json.Unmarshal([]byte(out), &sync1); err != nil {
		t.Fatalf("decode sync1: %v\n%s", err, out)
	}
	if len(sync1.Created) != 2 || len(sync1.Updated) != 0 || len(sync1.Unchanged) != 0 {
		t.Fatalf("unexpected sync1: %+v", sync1)
	}

	c, out, e = runRemote(aliceTok, "sync", syncDir, "--prefix", "eng", "--json")
	if c != 0 {
		t.Fatalf("second sync code=%d err=%s", c, e)
	}
	var sync2 syncReport
	if err := json.Unmarshal([]byte(out), &sync2); err != nil {
		t.Fatalf("decode sync2: %v\n%s", err, out)
	}
	if len(sync2.Unchanged) != 2 || len(sync2.Created) != 0 || len(sync2.Updated) != 0 {
		t.Fatalf("expected 2 unchanged on repeat sync, got %+v", sync2)
	}

	// Modify arch.md and remove sub/guide.md, then run --delete.
	mustWriteCLIFile(t, filepath.Join(syncDir, "arch.md"), "# Architecture v2\n\n## Core\n\nREMOTE_SYNC_ARCH_CANARY_V2.\n")
	if err := os.Remove(filepath.Join(syncDir, "sub", "guide.md")); err != nil {
		t.Fatal(err)
	}
	c, out, e = runRemote(aliceTok, "sync", syncDir, "--prefix", "eng", "--delete", "--json")
	if c != 0 {
		t.Fatalf("delete sync code=%d err=%s", c, e)
	}
	var sync3 syncReport
	if err := json.Unmarshal([]byte(out), &sync3); err != nil {
		t.Fatalf("decode sync3: %v\n%s", err, out)
	}
	if len(sync3.Updated) != 1 || len(sync3.Deleted) != 1 {
		t.Fatalf("unexpected sync3: %+v", sync3)
	}

	// 3. knote doc list / get / put / mv / rm.
	c, out, e = runRemote(aliceTok, "doc", "list", "--prefix", "eng", "--json")
	if c != 0 || !strings.Contains(out, "eng/arch.md") {
		t.Fatalf("doc list code=%d out=%s err=%s", c, out, e)
	}
	c, out, e = runRemote(aliceTok, "doc", "get", "eng/arch.md", "--heading", "Core")
	if c != 0 || !strings.Contains(out, "REMOTE_SYNC_ARCH_CANARY_V2") {
		t.Fatalf("doc get heading code=%d out=%q err=%s", c, out, e)
	}
	c, out, e = runRemote(aliceTok, "doc", "put", "eng/new.md", "--content", "# New\n\nCLI_PUT_BODY.\n", "--create-only", "--json")
	if c != 0 {
		t.Fatalf("doc put code=%d err=%s", c, e)
	}
	var putOut struct {
		ETag string `json:"etag"`
	}
	if err := json.Unmarshal([]byte(out), &putOut); err != nil || putOut.ETag == "" {
		t.Fatalf("decode doc put: %v out=%s", err, out)
	}
	c, out, e = runRemote(aliceTok, "doc", "mv", "eng/new.md", "eng/renamed.md", "--if-match", putOut.ETag, "--json")
	if c != 0 || !strings.Contains(out, "eng/renamed.md") {
		t.Fatalf("doc mv code=%d out=%s err=%s", c, out, e)
	}
	c, _, e = runRemote(aliceTok, "doc", "rm", "eng/renamed.md", "--json")
	if c != 0 {
		t.Fatalf("doc rm code=%d err=%s", c, e)
	}

	// 4. Remote knote retrieve --endpoint and knote status --endpoint.
	c, out, e = runRemote(aliceTok, "retrieve", "--query", "REMOTE_SYNC_ARCH_CANARY_V2", "--json")
	if c != 0 || !strings.Contains(out, "REMOTE_SYNC_ARCH_CANARY_V2") {
		t.Fatalf("remote retrieve code=%d out=%s err=%s", c, out, e)
	}
	c, out, e = runRemote(aliceTok, "status", "--json")
	if c != 0 || !strings.Contains(out, `"projection_ready": true`) || !strings.Contains(out, `"knowledge_base_id": "EngKB"`) {
		t.Fatalf("remote status code=%d out=%s err=%s", c, out, e)
	}
}

func clearKnoteEnv(t *testing.T) {
	t.Helper()
	for _, name := range []string{
		permissionedFakeEnv,
		permissionedPrincipalEnv,
		permissionedIdentityWatermarkEnv,
		openFGAEndpointEnv,
		openFGAStoreIDEnv,
		openFGAModelIDEnv,
		openFGATimeoutEnv,
		openFGAConsistencyEnv,
		permissionedTelemetryPathEnv,
		mcpJWTSecretEnv,
		mcpJWKSURLEnv,
		mcpJWTIssuerEnv,
		mcpJWTAudienceEnv,
		adminTokenEnv,
		adminAuditPathEnv,
		metricsTokenEnv,
		clusterStatePathEnv,
		clusterRedisURLEnv,
		clusterKeyPrefixEnv,
		clusterSyncIntervalEnv,
		embeddingEndpointEnv,
		embeddingModelEnv,
		embeddingAPIKeyEnv,
		embeddingTimeoutEnv,
		embeddingBatchSizeEnv,
		dataDirEnv,
		dbURLEnv,
		objectStoreEnv,
		tenantIDEnv,
		kbIDEnv,
		orgIDEnv,
		bootstrapAdminEnv,
		readOnlyEnv,
		remoteEndpointEnv,
		remoteTokenEnv,
		authz.APITokenEnv,
	} {
		t.Setenv(name, "")
	}
}
