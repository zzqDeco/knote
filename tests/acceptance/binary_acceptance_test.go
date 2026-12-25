package acceptancetest

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zzqDeco/knote/internal/authz"
	"github.com/zzqDeco/knote/internal/catalog"
	"github.com/zzqDeco/knote/internal/knowledge/versioned"
	"github.com/zzqDeco/knote/internal/protocol"
	"github.com/zzqDeco/knote/internal/repository/local"
)

const (
	acceptanceStoreID       = "01GXSA8YR785C4FYS3C0RTG7B1"
	acceptanceModelID       = "01GAHCE4YVKPQEKZQHT2R89MQV"
	acceptanceOpenFGAToken  = "openfga-acceptance-secret-token"
	acceptanceJWTSecret     = "acceptance-hs256-jwt-secret-at-least-32-bytes"
	acceptanceAdminToken    = "acceptance-admin-secret-token"
	acceptanceBackendSecret = "OPENFGA_BACKEND_SECRET_CANARY_999"
	aliceCanary             = "ALICE_PRIVATE_CANARY_ALPHA_777"
	sharedCanary            = "SHARED_TEAM_CANARY_BETA_444"
)

func TestBuiltBinaryPermissionedEndToEndAcceptance(t *testing.T) {
	binPath := resolveAcceptanceBinary(t)

	// 1. --version sanity check.
	versionOut, versionErr, code := runBinary(t, binPath, []string{"--version"}, nil, "")
	if code != 0 || !strings.Contains(versionOut, "version=") {
		t.Fatalf("--version code=%d stdout=%q stderr=%q", code, versionOut, versionErr)
	}

	// 2. Start in-process OpenFGA 1.1 server backed by authz.LocalAuthorizer.
	fga := newMockOpenFGAServer(t)
	defer fga.Close()

	// 3. Cold workspace native build (zero Python, zero LLM).
	workspace := t.TempDir()
	mustWriteFile(t, filepath.Join(workspace, "sources", "alice-secret.md"),
		"# Alice Private Note\n\n"+aliceCanary+" confidential roadmap detail.\n")
	mustWriteFile(t, filepath.Join(workspace, "sources", "shared-guide.md"),
		"# Shared Engineering Guide\n\n"+sharedCanary+" team architecture handbook.\n")

	buildOut, buildErr, code := runBinary(t, binPath, []string{"build", "--workspace", workspace, "--json"}, nil, "")
	if code != 0 {
		t.Fatalf("knote build failed code=%d stderr=%s", code, buildErr)
	}
	var buildRes versioned.BuildResult
	if err := json.Unmarshal([]byte(buildOut), &buildRes); err != nil {
		t.Fatalf("decode build JSON: %v\n%s", err, buildOut)
	}
	if buildRes.BundleManifest.ProjectionVersion == "" || buildRes.Manifest.DocumentCount != 2 {
		t.Fatalf("unexpected build result: %+v", buildRes)
	}
	if got := buildRes.BuildData["mode"]; got != string(versioned.ModeNative) {
		t.Fatalf("build_data.mode = %v, want %q", got, versioned.ModeNative)
	}

	// Status reports projection_ready=true.
	statusOut, statusErr, code := runBinary(t, binPath, []string{"status", "--workspace", workspace, "--json"}, nil, "")
	if code != 0 {
		t.Fatalf("knote status failed code=%d stderr=%s", code, statusErr)
	}
	var statusPayload struct {
		ProjectionReady   bool   `json:"projection_ready"`
		ProjectionVersion string `json:"projection_version"`
	}
	if err := json.Unmarshal([]byte(statusOut), &statusPayload); err != nil {
		t.Fatalf("decode status JSON: %v\n%s", err, statusOut)
	}
	if !statusPayload.ProjectionReady || statusPayload.ProjectionVersion != buildRes.BundleManifest.ProjectionVersion {
		t.Fatalf("unexpected status payload: %+v", statusPayload)
	}

	// 4. Reconcile structural tuples into mock OpenFGA.
	fgaEnv := map[string]string{
		"KNOTE_OPENFGA_ENDPOINT":  fga.URL(),
		"KNOTE_OPENFGA_STORE_ID":  acceptanceStoreID,
		"KNOTE_OPENFGA_MODEL_ID":  acceptanceModelID,
		"KNOTE_OPENFGA_API_TOKEN": acceptanceOpenFGAToken,
	}
	recOut, recErr, code := runBinary(t, binPath, []string{"reconcile", "--workspace", workspace, "--org", "acme", "--json"}, fgaEnv, "")
	if code != 0 {
		t.Fatalf("knote reconcile failed code=%d stderr=%s", code, recErr)
	}
	var recPayload struct {
		Applied     bool `json:"applied"`
		WritesCount int  `json:"writes_count"`
	}
	if err := json.Unmarshal([]byte(recOut), &recPayload); err != nil {
		t.Fatalf("decode reconcile JSON: %v\n%s", err, recOut)
	}
	if !recPayload.Applied || recPayload.WritesCount == 0 {
		t.Fatalf("unexpected reconcile summary: %+v", recPayload)
	}

	// Inspect published projection to locate document resource IDs and grant subject ACLs.
	aliceDoc, sharedDoc := findPublishedDocs(t, workspace)
	aliceViewerTuple := authz.Tuple{User: "user:alice", Relation: authz.RelationViewer, Object: aliceDoc.AuthorizationObject}
	for _, tuple := range []authz.Tuple{
		{User: "user:alice", Relation: authz.RelationMember, Object: "organization:acme"},
		{User: "user:bob", Relation: authz.RelationMember, Object: "organization:acme"},
		aliceViewerTuple,
		{User: "user:alice", Relation: authz.RelationViewer, Object: sharedDoc.AuthorizationObject},
		{User: "user:bob", Relation: authz.RelationViewer, Object: sharedDoc.AuthorizationObject},
	} {
		if err := fga.authorizer.AddTuple(tuple); err != nil {
			t.Fatalf("AddTuple(%+v): %v", tuple, err)
		}
	}

	// 5. CLI retrieve: allowed vs denied vs backend failure.
	aliceRetrieveEnv := mergeEnv(fgaEnv, map[string]string{
		"KNOTE_PERMISSIONED_PRINCIPAL":          "alice",
		"KNOTE_PERMISSIONED_IDENTITY_WATERMARK": "wm_alice_v1",
	})
	retOut, retErr, code := runBinary(t, binPath, []string{"retrieve", "--workspace", workspace, "--query", aliceCanary, "--json"}, aliceRetrieveEnv, "")
	if code != 0 {
		t.Fatalf("alice retrieve failed code=%d stderr=%s", code, retErr)
	}
	if !strings.Contains(retOut, aliceCanary) {
		t.Fatalf("alice retrieve omitted authorized canary: %s", retOut)
	}

	bobRetrieveEnv := mergeEnv(fgaEnv, map[string]string{
		"KNOTE_PERMISSIONED_PRINCIPAL":          "bob",
		"KNOTE_PERMISSIONED_IDENTITY_WATERMARK": "wm_bob_v1",
	})
	bobOut, bobErr, code := runBinary(t, binPath, []string{"retrieve", "--workspace", workspace, "--query", aliceCanary, "--json"}, bobRetrieveEnv, "")
	if strings.Contains(bobOut, aliceCanary) || strings.Contains(bobErr, aliceCanary) {
		t.Fatalf("bob retrieve leaked alice canary! stdout=%s stderr=%s", bobOut, bobErr)
	}
	if code == 0 {
		var bobPayload struct {
			EvidencePackage protocol.EvidencePackage `json:"evidence_package"`
		}
		if err := json.Unmarshal([]byte(bobOut), &bobPayload); err != nil {
			t.Fatalf("decode bob retrieve JSON: %v", err)
		}
		for _, item := range bobPayload.EvidencePackage.Items {
			if item.Resource.ResourceID == aliceDoc.ResourceID {
				t.Fatalf("bob received alice document in evidence package: %+v", item)
			}
		}
	}

	// OpenFGA 503 failure must fail closed and never leak backend error secrets.
	fga.setFailBackend(true)
	failOut, failErr, code := runBinary(t, binPath, []string{"retrieve", "--workspace", workspace, "--query", sharedCanary, "--json"}, aliceRetrieveEnv, "")
	fga.setFailBackend(false)
	if code == 0 {
		t.Fatalf("retrieve succeeded while OpenFGA returned 503: %s", failOut)
	}
	if strings.Contains(failOut, acceptanceBackendSecret) || strings.Contains(failErr, acceptanceBackendSecret) {
		t.Fatalf("backend 503 leaked secret canary! stdout=%s stderr=%s", failOut, failErr)
	}

	// 6. Online HTTP MCP server (`knote serve`) end-to-end: /healthz, /mcp, /v1/admin/{revoke,refresh}.
	listenAddr := freeLocalAddr(t)
	serveEnv := mergeEnv(fgaEnv, map[string]string{
		"KNOTE_MCP_JWT_SECRET": acceptanceJWTSecret,
		"KNOTE_ADMIN_TOKEN":    acceptanceAdminToken,
	})
	serveCmd := exec.Command(binPath, "serve", "--workspace", workspace, "--listen", listenAddr)
	serveCmd.Env = buildEnvList(serveEnv)
	var serveStderr bytes.Buffer
	serveCmd.Stderr = &serveStderr
	if err := serveCmd.Start(); err != nil {
		t.Fatalf("start knote serve: %v", err)
	}
	t.Cleanup(func() {
		if serveCmd.Process != nil {
			_ = serveCmd.Process.Kill()
			_, _ = serveCmd.Process.Wait()
		}
	})

	baseURL := "http://" + listenAddr
	waitForHealthz(t, baseURL, &serveStderr)

	aliceJWT := signHS256(t, acceptanceJWTSecret, map[string]any{
		"sub": "alice", "identity_watermark": "wm_alice_v1", "exp": time.Now().Add(time.Hour).Unix(),
	})
	bobJWT := signHS256(t, acceptanceJWTSecret, map[string]any{
		"sub": "bob", "identity_watermark": "wm_bob_v1", "exp": time.Now().Add(time.Hour).Unix(),
	})

	// tools/list returns MCP tools.
	listResp := postMCP(t, baseURL+"/mcp", aliceJWT, map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/list",
	})
	for _, toolName := range []string{"knote_retrieve_evidence", "knote_open_citation", "knote_read_derived_artifact", "knote_scope_status"} {
		if !strings.Contains(listResp, toolName) {
			t.Fatalf("tools/list missing %s: %s", toolName, listResp)
		}
	}

	// Alice retrieves alice-secret over HTTP MCP and opens its citation.
	aliceMCP := postMCP(t, baseURL+"/mcp", aliceJWT, map[string]any{
		"jsonrpc": "2.0", "id": 2, "method": "tools/call",
		"params": map[string]any{
			"name":      "knote_retrieve_evidence",
			"arguments": map[string]any{"query": aliceCanary},
		},
	})
	if !strings.Contains(aliceMCP, aliceCanary) {
		t.Fatalf("alice HTTP MCP did not return authorized canary: %s", aliceMCP)
	}

	// Bob querying aliceCanary over HTTP MCP must never see aliceCanary.
	bobMCP := postMCP(t, baseURL+"/mcp", bobJWT, map[string]any{
		"jsonrpc": "2.0", "id": 3, "method": "tools/call",
		"params": map[string]any{
			"name":      "knote_retrieve_evidence",
			"arguments": map[string]any{"query": aliceCanary},
		},
	})
	if strings.Contains(bobMCP, aliceCanary) {
		t.Fatalf("bob HTTP MCP leaked alice canary: %s", bobMCP)
	}

	// Revoke Alice's viewer tuple and call `knote revoke` against the live server.
	if err := fga.authorizer.RemoveTuple(aliceViewerTuple); err != nil {
		t.Fatalf("RemoveTuple: %v", err)
	}
	adminEnv := map[string]string{"KNOTE_ADMIN_TOKEN": acceptanceAdminToken}
	revOut, revErr, code := runBinary(t, binPath, []string{
		"revoke", "--endpoint", baseURL, "--resource", string(aliceDoc.ResourceID), "--json",
	}, adminEnv, "")
	if code != 0 {
		t.Fatalf("knote revoke failed code=%d stderr=%s", code, revErr)
	}
	if !strings.Contains(revOut, `"revoked_count": 1`) && !strings.Contains(revOut, `"revoked_count":1`) {
		t.Fatalf("unexpected revoke response: %s", revOut)
	}

	// Alice re-querying aliceCanary after revocation must no longer receive it.
	aliceAfterRevoke := postMCP(t, baseURL+"/mcp", aliceJWT, map[string]any{
		"jsonrpc": "2.0", "id": 4, "method": "tools/call",
		"params": map[string]any{
			"name":      "knote_retrieve_evidence",
			"arguments": map[string]any{"query": aliceCanary},
		},
	})
	if strings.Contains(aliceAfterRevoke, aliceCanary) {
		t.Fatalf("alice HTTP MCP still leaked revoked canary after revoke: %s", aliceAfterRevoke)
	}

	// Admin refresh succeeds with valid token and fails with bad token.
	_, refErr, code := runBinary(t, binPath, []string{"revoke", "--endpoint", baseURL, "--refresh", "--json"}, adminEnv, "")
	if code != 0 {
		t.Fatalf("knote revoke --refresh failed code=%d stderr=%s", code, refErr)
	}
	_, _, badCode := runBinary(t, binPath, []string{"revoke", "--endpoint", baseURL, "--refresh"}, map[string]string{"KNOTE_ADMIN_TOKEN": "wrong-token"}, "")
	if badCode == 0 {
		t.Fatal("knote revoke --refresh with wrong admin token unexpectedly succeeded")
	}

	// 7. Stdio MCP mode (`knote serve --mcp-stdio`) end-to-end.
	stdioInput := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"acceptance","version":"1.0"}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		fmt.Sprintf(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"knote_retrieve_evidence","arguments":{"query":%q}}}`, sharedCanary),
	}, "\n") + "\n"
	stdioOut, stdioErr, code := runBinary(t, binPath, []string{"serve", "--workspace", workspace, "--mcp-stdio"}, bobRetrieveEnv, stdioInput)
	if code != 0 {
		t.Fatalf("knote serve --mcp-stdio failed code=%d stderr=%s", code, stdioErr)
	}
	if !strings.Contains(stdioOut, `"protocolVersion":"2025-03-26"`) || !strings.Contains(stdioOut, sharedCanary) {
		t.Fatalf("unexpected stdio MCP output: %s", stdioOut)
	}
	if strings.Contains(stdioOut, aliceCanary) {
		t.Fatalf("stdio MCP leaked alice canary to bob: %s", stdioOut)
	}
}

func resolveAcceptanceBinary(t *testing.T) string {
	t.Helper()
	if configured := strings.TrimSpace(os.Getenv("KNOTE_ACCEPTANCE_BIN")); configured != "" {
		abs, err := filepath.Abs(configured)
		if err != nil {
			t.Fatalf("resolve KNOTE_ACCEPTANCE_BIN: %v", err)
		}
		if _, err := os.Stat(abs); err != nil {
			t.Fatalf("KNOTE_ACCEPTANCE_BIN %s not found: %v", abs, err)
		}
		return abs
	}
	binName := "knote"
	if runtime.GOOS == "windows" {
		binName = "knote.exe"
	}
	binPath := filepath.Join(t.TempDir(), binName)
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	repoRoot := filepath.Clean(filepath.Join(wd, "..", ".."))
	buildCmd := exec.Command("go", "build", "-trimpath", "-o", binPath, "./cmd/knote")
	buildCmd.Dir = repoRoot
	buildCmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build acceptance binary: %v\n%s", err, out)
	}
	return binPath
}

type mockOpenFGAServer struct {
	server            *httptest.Server
	authorizer        *authz.LocalAuthorizer
	mu                sync.Mutex
	failBackend       bool
	batchCheckCalls   int
	streamedListCalls int
}

func newMockOpenFGAServer(t *testing.T) *mockOpenFGAServer {
	t.Helper()
	localAuthz, err := authz.NewLocalAuthorizer(acceptanceModelID, nil)
	if err != nil {
		t.Fatal(err)
	}
	m := &mockOpenFGAServer{authorizer: localAuthz}
	m.server = httptest.NewServer(http.HandlerFunc(m.handle))
	return m
}

func (m *mockOpenFGAServer) URL() string { return m.server.URL }
func (m *mockOpenFGAServer) Close()      { m.server.Close() }

func (m *mockOpenFGAServer) setFailBackend(fail bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.failBackend = fail
}

func (m *mockOpenFGAServer) counts() (batchChecks int, streamedLists int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.batchCheckCalls, m.streamedListCalls
}

func (m *mockOpenFGAServer) handle(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer "+acceptanceOpenFGAToken {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"code":"unauthenticated","message":"invalid token"}`))
		return
	}
	m.mu.Lock()
	shouldFail := m.failBackend
	m.mu.Unlock()
	if shouldFail {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = fmt.Fprintf(w, `{"code":"unavailable","message":%q}`, acceptanceBackendSecret)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	switch r.URL.Path {
	case "/stores/" + acceptanceStoreID + "/write":
		var body struct {
			Writes struct {
				TupleKeys []authz.Tuple `json:"tuple_keys"`
			} `json:"writes"`
			Deletes struct {
				TupleKeys []authz.Tuple `json:"tuple_keys"`
			} `json:"deletes"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		for _, tuple := range body.Writes.TupleKeys {
			if err := m.authorizer.AddTuple(tuple); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
		}
		for _, tuple := range body.Deletes.TupleKeys {
			_ = m.authorizer.RemoveTuple(tuple)
		}
		_, _ = w.Write([]byte(`{}`))
	case "/stores/" + acceptanceStoreID + "/check":
		var body struct {
			AuthorizationModelID string `json:"authorization_model_id"`
			TupleKey             struct {
				User     string `json:"user"`
				Relation string `json:"relation"`
				Object   string `json:"object"`
			} `json:"tuple_key"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		decision, err := m.authorizer.Check(r.Context(), authz.CheckRequest{
			User:                 body.TupleKey.User,
			Relation:             body.TupleKey.Relation,
			Object:               body.TupleKey.Object,
			AuthorizationModelID: body.AuthorizationModelID,
		})
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]bool{"allowed": decision.Allowed})
	case "/stores/" + acceptanceStoreID + "/batch-check":
		m.mu.Lock()
		m.batchCheckCalls++
		m.mu.Unlock()
		var body struct {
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
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		checks := make([]authz.BatchCheckItem, len(body.Checks))
		for i, c := range body.Checks {
			checks[i] = authz.BatchCheckItem{
				CorrelationID: c.CorrelationID,
				User:          c.TupleKey.User,
				Relation:      c.TupleKey.Relation,
				Object:        c.TupleKey.Object,
			}
		}
		decisions, err := m.authorizer.BatchCheck(r.Context(), authz.BatchCheckRequest{
			AuthorizationModelID: body.AuthorizationModelID,
			Checks:               checks,
		})
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		result := make(map[string]map[string]bool, len(decisions))
		for _, d := range decisions {
			result[d.CorrelationID] = map[string]bool{"allowed": d.Allowed}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"result": result})
	case "/stores/" + acceptanceStoreID + "/streamed-list-objects":
		m.mu.Lock()
		m.streamedListCalls++
		m.mu.Unlock()
		var body struct {
			AuthorizationModelID string `json:"authorization_model_id"`
			User                 string `json:"user"`
			Relation             string `json:"relation"`
			Type                 string `json:"type"`
			Consistency          string `json:"consistency"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		listed, err := m.authorizer.ListObjects(r.Context(), authz.ListObjectsRequest{
			User:                 body.User,
			Relation:             body.Relation,
			Type:                 body.Type,
			AuthorizationModelID: body.AuthorizationModelID,
		})
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/x-ndjson")
		w.WriteHeader(http.StatusOK)
		enc := json.NewEncoder(w)
		for _, obj := range listed.Objects {
			_ = enc.Encode(map[string]any{
				"result": map[string]string{"object": obj},
			})
		}
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func TestBuiltBinaryListObjectsPushdownEndToEnd(t *testing.T) {
	binPath := resolveAcceptanceBinary(t)
	fga := newMockOpenFGAServer(t)
	defer fga.Close()

	// Create 26 documents -> 52 entities (> MaxBatchChecks=50), triggering StreamedListObjects pushdown.
	workspace := t.TempDir()
	for i := 0; i < 26; i++ {
		content := fmt.Sprintf("# Pushdown Doc %02d\n\nCANARY_PUSHDOWN_DOC_%02d authorized search target.\n", i, i)
		mustWriteFile(t, filepath.Join(workspace, "sources", fmt.Sprintf("doc-%02d.md", i)), content)
	}
	if _, buildErr, code := runBinary(t, binPath, []string{"build", "--workspace", workspace, "--json"}, nil, ""); code != 0 {
		t.Fatalf("knote build failed code=%d stderr=%s", code, buildErr)
	}

	fgaEnv := map[string]string{
		"KNOTE_OPENFGA_ENDPOINT":  fga.URL(),
		"KNOTE_OPENFGA_STORE_ID":  acceptanceStoreID,
		"KNOTE_OPENFGA_MODEL_ID":  acceptanceModelID,
		"KNOTE_OPENFGA_API_TOKEN": acceptanceOpenFGAToken,
	}
	if _, recErr, code := runBinary(t, binPath, []string{"reconcile", "--workspace", workspace, "--org", "acme", "--json"}, fgaEnv, ""); code != 0 {
		t.Fatalf("knote reconcile failed code=%d stderr=%s", code, recErr)
	}

	// Grant alice access to doc-00..doc-04 only, and bob access to doc-21..doc-25 only.
	store := local.New(workspace)
	rawProj, err := store.ReadCurrentProjection(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var proj catalog.Projection
	if err := json.Unmarshal(rawProj, &proj); err != nil {
		t.Fatal(err)
	}
	for _, tuple := range []authz.Tuple{
		{User: "user:alice", Relation: authz.RelationMember, Object: "organization:acme"},
		{User: "user:bob", Relation: authz.RelationMember, Object: "organization:acme"},
	} {
		if err := fga.authorizer.AddTuple(tuple); err != nil {
			t.Fatal(err)
		}
	}
	for _, r := range proj.Resources {
		if r.Type != protocol.ResourceDocument || !r.IsServing() {
			continue
		}
		if r.SourceKey >= "sources/doc-00.md" && r.SourceKey <= "sources/doc-04.md" {
			if err := fga.authorizer.AddTuple(authz.Tuple{User: "user:alice", Relation: authz.RelationViewer, Object: r.AuthorizationObject}); err != nil {
				t.Fatal(err)
			}
		}
		if r.SourceKey >= "sources/doc-21.md" && r.SourceKey <= "sources/doc-25.md" {
			if err := fga.authorizer.AddTuple(authz.Tuple{User: "user:bob", Relation: authz.RelationViewer, Object: r.AuthorizationObject}); err != nil {
				t.Fatal(err)
			}
		}
	}

	aliceEnv := mergeEnv(fgaEnv, map[string]string{
		"KNOTE_PERMISSIONED_PRINCIPAL":          "alice",
		"KNOTE_PERMISSIONED_IDENTITY_WATERMARK": "wm_alice_pushdown",
	})
	out, errOut, code := runBinary(t, binPath, []string{"retrieve", "--workspace", workspace, "--query", "CANARY_PUSHDOWN_DOC_02", "--json"}, aliceEnv, "")
	if code != 0 {
		t.Fatalf("alice retrieve failed code=%d stderr=%s", code, errOut)
	}
	if !strings.Contains(out, "CANARY_PUSHDOWN_DOC_02") {
		t.Fatalf("alice retrieve omitted authorized doc-02: %s", out)
	}
	if strings.Contains(out, "CANARY_PUSHDOWN_DOC_23") {
		t.Fatalf("alice retrieve leaked bob doc-23: %s", out)
	}

	batchCount, listCount := fga.counts()
	if listCount != 1 {
		t.Fatalf("streamed-list-objects calls = %d, want 1", listCount)
	}
	if batchCount == 0 || batchCount > 5 {
		t.Fatalf("batch-check calls = %d, want small live traversal/final check count (1..5)", batchCount)
	}

	// Bob querying Alice's canary must never see it.
	bobEnv := mergeEnv(fgaEnv, map[string]string{
		"KNOTE_PERMISSIONED_PRINCIPAL":          "bob",
		"KNOTE_PERMISSIONED_IDENTITY_WATERMARK": "wm_bob_pushdown",
	})
	bobOut, bobErr, _ := runBinary(t, binPath, []string{"retrieve", "--workspace", workspace, "--query", "CANARY_PUSHDOWN_DOC_02", "--json"}, bobEnv, "")
	if strings.Contains(bobOut, "CANARY_PUSHDOWN_DOC_02") || strings.Contains(bobErr, "CANARY_PUSHDOWN_DOC_02") {
		t.Fatalf("bob leaked alice canary via pushdown! stdout=%s stderr=%s", bobOut, bobErr)
	}

	// Backend 503 on StreamedListObjects must fail closed and never leak backend secrets.
	fga.setFailBackend(true)
	failOut, failErr, code := runBinary(t, binPath, []string{"retrieve", "--workspace", workspace, "--query", "CANARY_PUSHDOWN_DOC_02", "--json"}, aliceEnv, "")
	fga.setFailBackend(false)
	if code == 0 {
		t.Fatalf("retrieve unexpectedly succeeded while OpenFGA returned 503: %s", failOut)
	}
	if strings.Contains(failOut, acceptanceBackendSecret) || strings.Contains(failErr, acceptanceBackendSecret) {
		t.Fatalf("503 on streamed-list-objects leaked secret! stdout=%s stderr=%s", failOut, failErr)
	}
}

func TestBuiltBinaryOfflineEmbeddingsAndHybridServeEndToEnd(t *testing.T) {
	binPath := resolveAcceptanceBinary(t)
	fga := newMockOpenFGAServer(t)
	defer fga.Close()

	// Mock OpenAI-compatible /v1/embeddings server returning deterministic 2D semantic vectors:
	// - Alice's private doc + semantic query map to [1, 0] (zero lexical overlap with doc words!)
	// - Shared doc maps to [0, 1]
	const (
		semanticModel = "mock-semantic-v1"
		semanticQuery = "zxq_pure_semantic_trigger_no_bm25_overlap"
	)
	var (
		embMu    sync.Mutex
		embCalls [][]string
	)
	embedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/embeddings" {
			http.NotFound(w, r)
			return
		}
		var req struct {
			Model string   `json:"model"`
			Input []string `json:"input"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		embMu.Lock()
		embCalls = append(embCalls, append([]string(nil), req.Input...))
		embMu.Unlock()

		data := make([]map[string]any, len(req.Input))
		for i, text := range req.Input {
			vec := []float64{0, 1}
			if strings.Contains(text, aliceCanary) || strings.Contains(text, "Alice Private Note") || text == semanticQuery {
				vec = []float64{1, 0}
			}
			data[i] = map[string]any{
				"index":     i,
				"embedding": vec,
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"data": data})
	}))
	defer embedSrv.Close()

	workspace := t.TempDir()
	mustWriteFile(t, filepath.Join(workspace, "sources", "alice-secret.md"),
		"# Alice Private Note\n\n"+aliceCanary+" confidential roadmap detail.\n")
	mustWriteFile(t, filepath.Join(workspace, "sources", "shared-guide.md"),
		"# Shared Engineering Guide\n\n"+sharedCanary+" team architecture handbook.\n")

	embEnv := map[string]string{
		"KNOTE_EMBEDDING_ENDPOINT": embedSrv.URL + "/v1/embeddings",
		"KNOTE_EMBEDDING_MODEL":    semanticModel,
	}

	// 1. Cold build persists embeddings.jsonl inside the immutable bundle.
	buildOut, buildErr, code := runBinary(t, binPath, []string{"build", "--workspace", workspace, "--json"}, embEnv, "")
	if code != 0 {
		t.Fatalf("knote build with embeddings failed code=%d stderr=%s", code, buildErr)
	}
	if !strings.Contains(buildOut, `"embeddings.jsonl"`) || !strings.Contains(buildOut, `"embedding_model": "`+semanticModel+`"`) {
		t.Fatalf("build output missing embeddings.jsonl or model metadata: %s", buildOut)
	}

	// 2. Edit shared-guide.md and rebuild -> unchanged Alice doc digests are reused!
	mustWriteFile(t, filepath.Join(workspace, "sources", "shared-guide.md"),
		"# Shared Engineering Guide\n\n"+sharedCanary+" updated revision two.\n")
	rebuildOut, rebuildErr, code := runBinary(t, binPath, []string{"build", "--workspace", workspace, "--json"}, embEnv, "")
	if code != 0 {
		t.Fatalf("incremental knote build failed code=%d stderr=%s", code, rebuildErr)
	}
	var rebuildRes versioned.BuildResult
	if err := json.Unmarshal([]byte(rebuildOut), &rebuildRes); err != nil {
		t.Fatalf("decode rebuild JSON: %v", err)
	}
	reusedFloat, _ := rebuildRes.BuildData["embedding_reused"].(float64)
	if reusedFloat < 1 {
		t.Fatalf("expected incremental build to reuse unchanged embeddings, build_data=%+v", rebuildRes.BuildData)
	}

	// 3. Reconcile & grant ACLs (Alice sees both, Bob sees only shared-guide).
	fgaEnv := map[string]string{
		"KNOTE_OPENFGA_ENDPOINT":  fga.URL(),
		"KNOTE_OPENFGA_STORE_ID":  acceptanceStoreID,
		"KNOTE_OPENFGA_MODEL_ID":  acceptanceModelID,
		"KNOTE_OPENFGA_API_TOKEN": acceptanceOpenFGAToken,
	}
	if _, recErr, code := runBinary(t, binPath, []string{"reconcile", "--workspace", workspace, "--org", "acme", "--json"}, fgaEnv, ""); code != 0 {
		t.Fatalf("reconcile failed code=%d stderr=%s", code, recErr)
	}
	aliceDoc, sharedDoc := findPublishedDocs(t, workspace)
	for _, tuple := range []authz.Tuple{
		{User: "user:alice", Relation: authz.RelationMember, Object: "organization:acme"},
		{User: "user:bob", Relation: authz.RelationMember, Object: "organization:acme"},
		{User: "user:alice", Relation: authz.RelationViewer, Object: aliceDoc.AuthorizationObject},
		{User: "user:alice", Relation: authz.RelationViewer, Object: sharedDoc.AuthorizationObject},
		{User: "user:bob", Relation: authz.RelationViewer, Object: sharedDoc.AuthorizationObject},
	} {
		if err := fga.authorizer.AddTuple(tuple); err != nil {
			t.Fatal(err)
		}
	}

	// 4. Start `knote serve` with KNOTE_EMBEDDING_* enabled and reset embedder call log.
	listenAddr := freeLocalAddr(t)
	serveEnv := mergeEnv(mergeEnv(fgaEnv, embEnv), map[string]string{
		"KNOTE_MCP_JWT_SECRET": acceptanceJWTSecret,
		"KNOTE_ADMIN_TOKEN":    acceptanceAdminToken,
	})
	serveCmd := exec.Command(binPath, "serve", "--workspace", workspace, "--listen", listenAddr)
	serveCmd.Env = buildEnvList(serveEnv)
	var serveStderr bytes.Buffer
	serveCmd.Stderr = &serveStderr
	if err := serveCmd.Start(); err != nil {
		t.Fatalf("start knote serve: %v", err)
	}
	t.Cleanup(func() {
		if serveCmd.Process != nil {
			_ = serveCmd.Process.Kill()
			_, _ = serveCmd.Process.Wait()
		}
	})
	baseURL := "http://" + listenAddr
	waitForHealthz(t, baseURL, &serveStderr)

	embMu.Lock()
	embCalls = nil
	embMu.Unlock()

	aliceJWT := signHS256(t, acceptanceJWTSecret, map[string]any{
		"sub": "alice", "identity_watermark": "wm_alice_emb", "exp": time.Now().Add(time.Hour).Unix(),
	})
	bobJWT := signHS256(t, acceptanceJWTSecret, map[string]any{
		"sub": "bob", "identity_watermark": "wm_bob_emb", "exp": time.Now().Add(time.Hour).Unix(),
	})

	// Alice sends a zero-lexical-overlap semantic query and receives Alice's doc via preloaded bundle vectors!
	aliceResp := postMCP(t, baseURL+"/mcp", aliceJWT, map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{
			"name":      "knote_retrieve_evidence",
			"arguments": map[string]any{"query": semanticQuery},
		},
	})
	if !strings.Contains(aliceResp, aliceCanary) {
		t.Fatalf("alice semantic MCP query omitted authorized doc: %s", aliceResp)
	}
	// Verify server made ONLY 1 embed call with ONLY the query string (0 document re-embeddings!).
	embMu.Lock()
	aliceEmbedCalls := append([][]string(nil), embCalls...)
	embMu.Unlock()
	if len(aliceEmbedCalls) != 1 || len(aliceEmbedCalls[0]) != 1 || aliceEmbedCalls[0][0] != semanticQuery {
		t.Fatalf("expected 1 query-only embed call from preloaded bundle, got %+v", aliceEmbedCalls)
	}

	// Bob sending the exact same semantic query must NEVER see Alice's private canary.
	bobResp := postMCP(t, baseURL+"/mcp", bobJWT, map[string]any{
		"jsonrpc": "2.0", "id": 2, "method": "tools/call",
		"params": map[string]any{
			"name":      "knote_retrieve_evidence",
			"arguments": map[string]any{"query": semanticQuery},
		},
	})
	if strings.Contains(bobResp, aliceCanary) {
		t.Fatalf("bob semantic MCP query leaked alice private canary: %s", bobResp)
	}
}

func TestBuiltBinaryMultiReplicaClusterRevokeAndRetireEndToEnd(t *testing.T) {
	binPath := resolveAcceptanceBinary(t)
	fga := newMockOpenFGAServer(t)
	defer fga.Close()

	workspace := t.TempDir()
	mustWriteFile(t, filepath.Join(workspace, "sources", "alice-secret.md"),
		"# Alice Private Note\n\n"+aliceCanary+" confidential cluster roadmap detail.\n")
	mustWriteFile(t, filepath.Join(workspace, "sources", "shared-guide.md"),
		"# Shared Engineering Guide\n\n"+sharedCanary+" cluster architecture handbook.\n")

	if _, buildErr, code := runBinary(t, binPath, []string{"build", "--workspace", workspace, "--json"}, nil, ""); code != 0 {
		t.Fatalf("knote build failed code=%d stderr=%s", code, buildErr)
	}
	fgaEnv := map[string]string{
		"KNOTE_OPENFGA_ENDPOINT":  fga.URL(),
		"KNOTE_OPENFGA_STORE_ID":  acceptanceStoreID,
		"KNOTE_OPENFGA_MODEL_ID":  acceptanceModelID,
		"KNOTE_OPENFGA_API_TOKEN": acceptanceOpenFGAToken,
	}
	if _, recErr, code := runBinary(t, binPath, []string{"reconcile", "--workspace", workspace, "--org", "acme", "--json"}, fgaEnv, ""); code != 0 {
		t.Fatalf("knote reconcile failed code=%d stderr=%s", code, recErr)
	}

	aliceDoc, sharedDoc := findPublishedDocs(t, workspace)
	aliceViewerTuple := authz.Tuple{User: "user:alice", Relation: authz.RelationViewer, Object: aliceDoc.AuthorizationObject}
	for _, tuple := range []authz.Tuple{
		{User: "user:alice", Relation: authz.RelationMember, Object: "organization:acme"},
		aliceViewerTuple,
		{User: "user:alice", Relation: authz.RelationViewer, Object: sharedDoc.AuthorizationObject},
	} {
		if err := fga.authorizer.AddTuple(tuple); err != nil {
			t.Fatal(err)
		}
	}

	clusterStatePath := filepath.Join(t.TempDir(), "cluster-state.json")
	serveEnv := mergeEnv(fgaEnv, map[string]string{
		"KNOTE_MCP_JWT_SECRET":         acceptanceJWTSecret,
		"KNOTE_ADMIN_TOKEN":            acceptanceAdminToken,
		"KNOTE_CLUSTER_STATE_PATH":     clusterStatePath,
		"KNOTE_CLUSTER_SYNC_INTERVAL":  "0s",
	})

	startReplica := func() string {
		t.Helper()
		addr := freeLocalAddr(t)
		cmd := exec.Command(binPath, "serve", "--workspace", workspace, "--listen", addr)
		cmd.Env = buildEnvList(serveEnv)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if err := cmd.Start(); err != nil {
			t.Fatalf("start replica knote serve: %v", err)
		}
		t.Cleanup(func() {
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
				_, _ = cmd.Process.Wait()
			}
		})
		baseURL := "http://" + addr
		waitForHealthz(t, baseURL, &stderr)
		return baseURL
	}

	baseURL1 := startReplica()
	baseURL2 := startReplica()

	aliceJWT := signHS256(t, acceptanceJWTSecret, map[string]any{
		"sub": "alice", "identity_watermark": "wm_alice_ha_bin", "exp": time.Now().Add(time.Hour).Unix(),
	})

	// 1. Warm query cache on Replica 2 -> Alice sees aliceCanary.
	warmResp := postMCP(t, baseURL2+"/mcp", aliceJWT, map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{
			"name":      "knote_retrieve_evidence",
			"arguments": map[string]any{"query": aliceCanary},
		},
	})
	if !strings.Contains(warmResp, aliceCanary) {
		t.Fatalf("replica2 initial query omitted aliceCanary: %s", warmResp)
	}

	// 2. Remove Alice's OpenFGA tuple for aliceDoc and invoke `knote revoke` ONLY against Replica 1.
	if err := fga.authorizer.RemoveTuple(aliceViewerTuple); err != nil {
		t.Fatalf("RemoveTuple: %v", err)
	}
	adminEnv := map[string]string{"KNOTE_ADMIN_TOKEN": acceptanceAdminToken}
	if _, revErr, code := runBinary(t, binPath, []string{
		"revoke", "--endpoint", baseURL1, "--resource", string(aliceDoc.ResourceID), "--json",
	}, adminEnv, ""); code != 0 {
		t.Fatalf("replica1 knote revoke failed code=%d stderr=%s", code, revErr)
	}

	// Replica 2 must immediately observe the cluster epoch bump and hide aliceCanary.
	afterRevokeResp := postMCP(t, baseURL2+"/mcp", aliceJWT, map[string]any{
		"jsonrpc": "2.0", "id": 2, "method": "tools/call",
		"params": map[string]any{
			"name":      "knote_retrieve_evidence",
			"arguments": map[string]any{"query": aliceCanary},
		},
	})
	if strings.Contains(afterRevokeResp, aliceCanary) {
		t.Fatalf("replica2 leaked revoked aliceCanary after replica1 revoke: %s", afterRevokeResp)
	}

	// 3. Globally retire sharedDoc via Replica 1 (--retire) while Alice's OpenFGA tuple remains active.
	if _, retErr, code := runBinary(t, binPath, []string{
		"revoke", "--endpoint", baseURL1, "--resource", string(sharedDoc.ResourceID), "--retire", "--json",
	}, adminEnv, ""); code != 0 {
		t.Fatalf("replica1 knote revoke --retire failed code=%d stderr=%s", code, retErr)
	}

	// Replica 2 must globally block sharedDoc across the cluster.
	afterRetireResp := postMCP(t, baseURL2+"/mcp", aliceJWT, map[string]any{
		"jsonrpc": "2.0", "id": 3, "method": "tools/call",
		"params": map[string]any{
			"name":      "knote_retrieve_evidence",
			"arguments": map[string]any{"query": sharedCanary},
		},
	})
	if strings.Contains(afterRetireResp, sharedCanary) {
		t.Fatalf("replica2 leaked globally retired sharedCanary after replica1 --retire: %s", afterRetireResp)
	}
}

func TestBuiltBinaryFolderReBACDeclarativeACLAndPathRevokeEndToEnd(t *testing.T) {
	binPath := resolveAcceptanceBinary(t)
	fga := newMockOpenFGAServer(t)
	defer fga.Close()

	const (
		engRFCCanary    = "ENG_RFC_INHERITED_CANARY_551"
		restrictedCanary = "ENG_RESTRICTED_SUBFOLDER_CANARY_662"
		hrCanary        = "HR_ISOLATED_FOLDER_CANARY_773"
	)

	workspace := t.TempDir()
	mustWriteFile(t, filepath.Join(workspace, "sources", "eng", "rfcs", "design.md"),
		"---\ntitle: RFC Design\n---\n# RFC Design\n\n## Architecture\n\n"+engRFCCanary+" recursive folder inheritance check.\n")
	mustWriteFile(t, filepath.Join(workspace, "sources", "eng", "restricted", "secret.md"),
		"# Eng Restricted\n\n"+restrictedCanary+" confidential subgroup document.\n")
	mustWriteFile(t, filepath.Join(workspace, "sources", "hr", "policy.md"),
		"# HR Policy\n\n"+hrCanary+" human resources policy document.\n")

	if _, buildErr, code := runBinary(t, binPath, []string{"build", "--workspace", workspace, "--json"}, nil, ""); code != 0 {
		t.Fatalf("knote build failed code=%d stderr=%s", code, buildErr)
	}

	fgaEnv := map[string]string{
		"KNOTE_OPENFGA_ENDPOINT":  fga.URL(),
		"KNOTE_OPENFGA_STORE_ID":  acceptanceStoreID,
		"KNOTE_OPENFGA_MODEL_ID":  acceptanceModelID,
		"KNOTE_OPENFGA_API_TOKEN": acceptanceOpenFGAToken,
	}

	// 1. Reconcile nested folder structural hierarchy into mock OpenFGA.
	if _, recErr, code := runBinary(t, binPath, []string{"reconcile", "--workspace", workspace, "--org", "acme", "--json"}, fgaEnv, ""); code != 0 {
		t.Fatalf("knote reconcile failed code=%d stderr=%s", code, recErr)
	}

	// 2. Declarative ACL sync via .knote/acl.yaml (`knote acl`):
	//    - group:eng (alice) views folder eng (inherits to eng/rfcs, blocked on eng/restricted and hr)
	//    - bob views restricted folder eng/restricted
	//    - carol views folder hr
	aclYAML := `version: 1
organization: acme
members:
  - user:alice
  - user:bob
  - user:carol
  - group:eng#member
groups:
  eng:
    - user:alice
folders:
  eng:
    viewers:
      - group:eng#member
  eng/restricted:
    restricted: true
    viewers:
      - user:bob
  hr:
    viewers:
      - user:carol
`
	mustWriteFile(t, filepath.Join(workspace, ".knote", "acl.yaml"), aclYAML)

	aclOut, aclErr, code := runBinary(t, binPath, []string{"acl", "--workspace", workspace, "--json"}, fgaEnv, "")
	if code != 0 {
		t.Fatalf("knote acl failed code=%d stderr=%s", code, aclErr)
	}
	var aclRes struct {
		Applied      bool `json:"applied"`
		WritesCount  int  `json:"writes_count"`
		DeletesCount int  `json:"deletes_count"`
	}
	if err := json.Unmarshal([]byte(aclOut), &aclRes); err != nil {
		t.Fatalf("decode acl JSON: %v\n%s", err, aclOut)
	}
	if !aclRes.Applied || aclRes.WritesCount == 0 || aclRes.DeletesCount != 0 {
		t.Fatalf("unexpected initial knote acl result: %+v", aclRes)
	}

	// Second knote acl run is an exact no-op.
	aclOut2, aclErr2, code := runBinary(t, binPath, []string{"acl", "--workspace", workspace, "--json"}, fgaEnv, "")
	if code != 0 {
		t.Fatalf("second knote acl failed code=%d stderr=%s", code, aclErr2)
	}
	var aclRes2 struct {
		WritesCount  int `json:"writes_count"`
		DeletesCount int `json:"deletes_count"`
	}
	if err := json.Unmarshal([]byte(aclOut2), &aclRes2); err != nil {
		t.Fatal(err)
	}
	if aclRes2.WritesCount != 0 || aclRes2.DeletesCount != 0 {
		t.Fatalf("expected idempotent second knote acl run, got %+v", aclRes2)
	}

	// 3. Start knote serve and verify folder inheritance, restriction, sibling isolation, and metadata.
	listenAddr := freeLocalAddr(t)
	serveEnv := mergeEnv(fgaEnv, map[string]string{
		"KNOTE_MCP_JWT_SECRET": acceptanceJWTSecret,
		"KNOTE_ADMIN_TOKEN":    acceptanceAdminToken,
	})
	serveCmd := exec.Command(binPath, "serve", "--workspace", workspace, "--listen", listenAddr)
	serveCmd.Env = buildEnvList(serveEnv)
	var serveStderr bytes.Buffer
	serveCmd.Stderr = &serveStderr
	if err := serveCmd.Start(); err != nil {
		t.Fatalf("start knote serve: %v", err)
	}
	t.Cleanup(func() {
		if serveCmd.Process != nil {
			_ = serveCmd.Process.Kill()
			_, _ = serveCmd.Process.Wait()
		}
	})
	baseURL := "http://" + listenAddr
	waitForHealthz(t, baseURL, &serveStderr)

	aliceJWT := signHS256(t, acceptanceJWTSecret, map[string]any{
		"sub": "alice", "identity_watermark": "wm_alice_f", "exp": time.Now().Add(time.Hour).Unix(),
	})
	bobJWT := signHS256(t, acceptanceJWTSecret, map[string]any{
		"sub": "bob", "identity_watermark": "wm_bob_f", "exp": time.Now().Add(time.Hour).Unix(),
	})
	carolJWT := signHS256(t, acceptanceJWTSecret, map[string]any{
		"sub": "carol", "identity_watermark": "wm_carol_f", "exp": time.Now().Add(time.Hour).Unix(),
	})

	callRetrieve := func(jwt, query, pathPrefix string) string {
		args := map[string]any{"query": query}
		if pathPrefix != "" {
			args["path_prefix"] = pathPrefix
		}
		return postMCP(t, baseURL+"/mcp", jwt, map[string]any{
			"jsonrpc": "2.0", "id": 1, "method": "tools/call",
			"params": map[string]any{"name": "knote_retrieve_evidence", "arguments": args},
		})
	}

	// Alice inherits read access to sources/eng/rfcs/design.md with full citation metadata.
	aliceEng := callRetrieve(aliceJWT, engRFCCanary, "eng")
	if !strings.Contains(aliceEng, engRFCCanary) || !strings.Contains(aliceEng, "sources/eng/rfcs/design.md") {
		t.Fatalf("alice folder-inherited query missing expected content/metadata: %s", aliceEng)
	}
	// Alice is blocked from restricted subfolder eng/restricted and sibling folder hr.
	if resp := callRetrieve(aliceJWT, restrictedCanary, ""); strings.Contains(resp, restrictedCanary) {
		t.Fatalf("alice leaked restricted subfolder canary: %s", resp)
	}
	if resp := callRetrieve(aliceJWT, hrCanary, ""); strings.Contains(resp, hrCanary) {
		t.Fatalf("alice leaked sibling hr canary: %s", resp)
	}
	// Bob reads eng/restricted directly but cannot read eng/rfcs.
	if resp := callRetrieve(bobJWT, restrictedCanary, ""); !strings.Contains(resp, restrictedCanary) {
		t.Fatalf("bob failed to read directly granted restricted subfolder: %s", resp)
	}
	if resp := callRetrieve(bobJWT, engRFCCanary, ""); strings.Contains(resp, engRFCCanary) {
		t.Fatalf("bob leaked eng/rfcs canary: %s", resp)
	}
	// Carol reads hr cleanly.
	if resp := callRetrieve(carolJWT, hrCanary, "hr"); !strings.Contains(resp, hrCanary) {
		t.Fatalf("carol failed to read hr folder: %s", resp)
	}

	// 4. Retire entire eng folder via `knote revoke --source sources/eng --retire`.
	adminEnv := map[string]string{"KNOTE_ADMIN_TOKEN": acceptanceAdminToken}
	if _, revErr, code := runBinary(t, binPath, []string{
		"revoke", "--endpoint", baseURL, "--source", "sources/eng", "--retire", "--json",
	}, adminEnv, ""); code != 0 {
		t.Fatalf("knote revoke --source sources/eng --retire failed code=%d stderr=%s", code, revErr)
	}

	// Both eng/rfcs (alice) and eng/restricted (bob) are immediately blocked; hr (carol) remains readable.
	if resp := callRetrieve(aliceJWT, engRFCCanary, ""); strings.Contains(resp, engRFCCanary) {
		t.Fatalf("alice still read retired eng/rfcs after folder revoke: %s", resp)
	}
	if resp := callRetrieve(bobJWT, restrictedCanary, ""); strings.Contains(resp, restrictedCanary) {
		t.Fatalf("bob still read retired eng/restricted after folder revoke: %s", resp)
	}
	if resp := callRetrieve(carolJWT, hrCanary, ""); !strings.Contains(resp, hrCanary) {
		t.Fatalf("unrevoked hr folder stopped working after eng folder revoke: %s", resp)
	}
}

func findPublishedDocs(t *testing.T, workspace string) (catalog.ResourceMetadata, catalog.ResourceMetadata) {
	t.Helper()
	store := local.New(workspace)
	raw, err := store.ReadCurrentProjection(context.Background())
	if err != nil {
		t.Fatalf("ReadCurrentProjection: %v", err)
	}
	var proj catalog.Projection
	if err := json.Unmarshal(raw, &proj); err != nil {
		t.Fatalf("unmarshal projection: %v", err)
	}
	var aliceDoc, sharedDoc catalog.ResourceMetadata
	for _, r := range proj.Resources {
		if r.Type != protocol.ResourceDocument || !r.IsServing() {
			continue
		}
		switch r.SourceKey {
		case "sources/alice-secret.md":
			aliceDoc = r
		case "sources/shared-guide.md":
			sharedDoc = r
		}
	}
	if aliceDoc.ResourceID == "" || sharedDoc.ResourceID == "" {
		t.Fatalf("missing published docs: alice=%+v shared=%+v", aliceDoc, sharedDoc)
	}
	return aliceDoc, sharedDoc
}

func runBinary(t *testing.T, bin string, args []string, extraEnv map[string]string, stdin string) (string, string, int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = buildEnvList(extraEnv)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	code := 0
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			code = exitErr.ExitCode()
		} else {
			t.Fatalf("exec %s %v: %v", bin, args, err)
		}
	}
	return stdout.String(), stderr.String(), code
}

func buildEnvList(extra map[string]string) []string {
	env := make([]string, 0, len(os.Environ())+len(extra))
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		if strings.HasPrefix(key, "KNOTE_") {
			continue
		}
		env = append(env, entry)
	}
	for k, v := range extra {
		env = append(env, k+"="+v)
	}
	return env
}

func mergeEnv(base, overlay map[string]string) map[string]string {
	out := make(map[string]string, len(base)+len(overlay))
	for k, v := range base {
		out[k] = v
	}
	for k, v := range overlay {
		out[k] = v
	}
	return out
}

func freeLocalAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func waitForHealthz(t *testing.T, baseURL string, stderr *bytes.Buffer) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := http.Get(baseURL + "/healthz")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("knote serve did not become healthy at %s; stderr=%s", baseURL, stderr.String())
}

func postMCP(t *testing.T, url, bearer string, payload any) string {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+bearer)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", url, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(bufio.NewReader(resp.Body))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST %s status=%d body=%s", url, resp.StatusCode, string(body))
	}
	return string(body)
}

func signHS256(t *testing.T, secret string, claims map[string]any) string {
	t.Helper()
	headerRaw, err := json.Marshal(map[string]string{"alg": "HS256", "typ": "JWT"})
	if err != nil {
		t.Fatal(err)
	}
	claimsRaw, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding
	signingInput := enc.EncodeToString(headerRaw) + "." + enc.EncodeToString(claimsRaw)
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(signingInput))
	return signingInput + "." + enc.EncodeToString(mac.Sum(nil))
}

func mustWriteFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}
