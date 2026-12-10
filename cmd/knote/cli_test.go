package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zzqDeco/knote/internal/authz"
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
	if code := runCLI([]string{"does-not-exist"}, strings.NewReader(""), &stdout, &stderr); code != 2 {
		t.Fatalf("unknown command exit code=%d, want 2", code)
	}
	if !strings.Contains(stderr.String(), "unknown command") {
		t.Fatalf("expected unknown command message, got %q", stderr.String())
	}
}

func TestCLIBuildStatusAndReconcileDryRunZeroPython(t *testing.T) {
	clearEinoEnv(t)
	t.Setenv("KNOTE_KAG_FAKE", "")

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
	clearEinoEnv(t)
	t.Setenv("KNOTE_KAG_FAKE", "1")
	t.Setenv(permissionedPrincipalEnv, "alice")

	workspace := t.TempDir()
	var stdout, stderr bytes.Buffer
	if code := runCLI([]string{"retrieve", "--workspace", workspace, "--query", "local-first", "--json"}, strings.NewReader(""), &stdout, &stderr); code != 0 {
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
	clearEinoEnv(t)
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
	clearEinoEnv(t)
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
	httpOpts := serveOptions{Workspace: workspace, ListenAddr: "127.0.0.1:0", Backend: permissionedBackendHybrid}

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

	// Stdio mode requires principal + identity watermark and builds cleanly when present.
	stdioOpts := serveOptions{Workspace: workspace, MCPStdio: true, Backend: permissionedBackendHybrid}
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
}
