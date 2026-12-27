package acceptancetest

import (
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
)

const (
	acceptanceStoreID      = "01GXSA8YR785C4FYS3C0RTG7B1"
	acceptanceModelID      = "01GAHCE4YVKPQEKZQHT2R89MQV"
	acceptanceOpenFGAToken = "openfga-acceptance-secret-token"
	acceptanceJWTSecret    = "acceptance-hs256-jwt-secret-at-least-32-bytes"
	acceptanceAdminToken   = "acceptance-admin-secret-token"
)

func TestBuiltBinaryOnlineBootstrapSyncCRUDAndPermissionedRetrievalEndToEnd(t *testing.T) {
	binPath := resolveAcceptanceBinary(t)

	// 1. --version sanity check.
	versionOut, versionErr, code := runBinary(t, binPath, []string{"--version"}, nil, "")
	if code != 0 || !strings.Contains(versionOut, "version=") {
		t.Fatalf("--version code=%d stdout=%q stderr=%q", code, versionOut, versionErr)
	}

	// Removed offline commands must exit 2.
	for _, removed := range []string{"build", "reconcile", "acl", "tui"} {
		if _, _, c := runBinary(t, binPath, []string{removed}, nil, ""); c != 2 {
			t.Fatalf("removed command %q exit code=%d, want 2", removed, c)
		}
	}

	// 2. Start mock OpenFGA 1.1 server and real knote serve --data-dir subprocess.
	fga := newMockOpenFGAServer(t)
	defer fga.Close()

	dataDir := t.TempDir()
	listenAddr := pickFreeLoopbackAddr(t)
	baseURL := "http://" + listenAddr
	srvEnv := map[string]string{
		"KNOTE_OPENFGA_ENDPOINT":  fga.URL(),
		"KNOTE_OPENFGA_STORE_ID":  acceptanceStoreID,
		"KNOTE_OPENFGA_MODEL_ID":  acceptanceModelID,
		"KNOTE_OPENFGA_API_TOKEN": acceptanceOpenFGAToken,
		"KNOTE_MCP_JWT_SECRET":    acceptanceJWTSecret,
		"KNOTE_ADMIN_TOKEN":       acceptanceAdminToken,
	}
	stopSrv := startServeSubprocess(t, binPath, []string{
		"serve",
		"--data-dir", dataDir,
		"--tenant", "acme-tenant",
		"--kb", "EngKB",
		"--org", "acme",
		"--bootstrap-admin", "root",
		"--listen", listenAddr,
	}, srvEnv)
	defer stopSrv()
	waitForHealthz(t, baseURL)

	rootTok := signHS256JWT(t, "root", "wm_root")
	aliceTok := signHS256JWT(t, "alice", "wm_alice")
	bobTok := signHS256JWT(t, "bob", "wm_bob")

	runRemote := func(tok string, args ...string) (string, string, int) {
		t.Helper()
		full := append(append([]string{}, args...), "--endpoint", baseURL, "--token", tok)
		return runBinary(t, binPath, full, nil, "")
	}

	// 3. Provision group:eng, grant org members, eng editor (alice), viewer via group:eng#member (bob), restricted hr/ (root only).
	for _, permArgs := range [][]string{
		{"perm", "grant", "--type", "group", "--target", "eng", "--relation", "member", "--subject", "user:alice"},
		{"perm", "grant", "--type", "group", "--target", "eng", "--relation", "member", "--subject", "user:bob"},
		{"perm", "grant", "--type", "organization", "--relation", "member", "--subject", "group:eng#member"},
		{"perm", "grant", "--type", "knowledge_base", "--relation", "viewer", "--subject", "group:eng#member"},
		{"perm", "grant", "--type", "folder", "--target", "eng", "--relation", "editor", "--subject", "user:alice"},
		{"perm", "restrict", "--type", "folder", "--target", "hr"},
	} {
		if _, errOut, c := runRemote(rootTok, permArgs...); c != 0 {
			t.Fatalf("knote %v failed code=%d stderr=%s", permArgs, c, errOut)
		}
	}

	// 4. Sync cross-linked Markdown directory into eng/ (idempotent repeat run).
	syncDir := t.TempDir()
	mustWriteFile(t, filepath.Join(syncDir, "ledger.md"),
		"# Settlement Ledger\n\nDouble-entry settlement ledger invariants.\n")
	mustWriteFile(t, filepath.Join(syncDir, "checkout.md"),
		"# Checkout Service\n\nCheckout depends on [[ledger]] for finality.\n")

	out, errOut, c := runRemote(aliceTok, "sync", syncDir, "--prefix", "eng", "--json")
	if c != 0 || !strings.Contains(out, "eng/ledger.md") || !strings.Contains(out, "eng/checkout.md") {
		t.Fatalf("first sync code=%d out=%s err=%s", c, out, errOut)
	}
	out, errOut, c = runRemote(aliceTok, "sync", syncDir, "--prefix", "eng", "--json")
	if c != 0 || !strings.Contains(out, `"created": []`) || !strings.Contains(out, `"updated": []`) {
		t.Fatalf("second idempotent sync code=%d out=%s err=%s", c, out, errOut)
	}

	// Root puts a confidential HR doc.
	const hrCanary = "HR_CONFIDENTIAL_CANARY_9911"
	if _, errOut, c := runRemote(rootTok, "doc", "put", "hr/payroll.md", "--content", "# Payroll\n\n"+hrCanary+".\n"); c != 0 {
		t.Fatalf("root doc put hr/payroll.md failed code=%d err=%s", c, errOut)
	}

	// 5. knote status & doc list/get/put/mv/rm.
	out, errOut, c = runRemote(aliceTok, "status", "--json")
	if c != 0 || !strings.Contains(out, `"projection_ready": true`) {
		t.Fatalf("status code=%d out=%s err=%s", c, out, errOut)
	}
	out, errOut, c = runRemote(bobTok, "doc", "list", "--json")
	if c != 0 || strings.Contains(out, "hr/payroll.md") || !strings.Contains(out, "eng/ledger.md") {
		t.Fatalf("bob doc list leaked or missed docs: code=%d out=%s err=%s", c, out, errOut)
	}
	out, errOut, c = runRemote(bobTok, "doc", "get", "hr/payroll.md")
	if c == 0 || strings.Contains(out, hrCanary) {
		t.Fatalf("bob should be denied on hr/payroll.md: code=%d out=%s err=%s", c, out, errOut)
	}

	// 6. Remote retrieve with cross-doc Claim traversal + anti-oracle check on HR canary.
	out, errOut, c = runRemote(bobTok, "retrieve", "--query", "checkout finality", "--include-paths", "--json")
	if c != 0 || !strings.Contains(out, "sources/eng/ledger.md") {
		t.Fatalf("bob cross-doc retrieve code=%d out=%s err=%s", c, out, errOut)
	}
	out, _, c = runRemote(bobTok, "retrieve", "--query", hrCanary, "--json")
	if c == 0 || strings.Contains(out, hrCanary) {
		t.Fatalf("bob leaked hr canary: code=%d out=%s", c, out)
	}

	// 7. Live permission restriction revokes bob immediately without manual refresh.
	if _, errOut, c := runRemote(rootTok, "perm", "restrict", "--type", "folder", "--target", "eng"); c != 0 {
		t.Fatalf("restrict eng code=%d err=%s", c, errOut)
	}
	if bobAfter, _, c := runRemote(bobTok, "retrieve", "--query", "checkout finality", "--json"); c == 0 {
		t.Fatalf("expected bob denied immediately after eng/ restricted, got: %s", bobAfter)
	}

	// 8. --mcp-stdio mode runs cleanly against the same online --data-dir.
	stdioEnv := map[string]string{
		"KNOTE_OPENFGA_ENDPOINT":               fga.URL(),
		"KNOTE_OPENFGA_STORE_ID":               acceptanceStoreID,
		"KNOTE_OPENFGA_MODEL_ID":               acceptanceModelID,
		"KNOTE_OPENFGA_API_TOKEN":              acceptanceOpenFGAToken,
		"KNOTE_PERMISSIONED_PRINCIPAL":         "root",
		"KNOTE_PERMISSIONED_IDENTITY_WATERMARK": "wm_root_stdio",
	}
	stdioInput := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}` + "\n"
	stdioOut, stdioErr, c := runBinary(t, binPath, []string{
		"serve", "--mcp-stdio",
		"--data-dir", dataDir,
		"--tenant", "acme-tenant",
		"--kb", "EngKB",
		"--org", "acme",
	}, stdioEnv, stdioInput)
	if c != 0 || !strings.Contains(stdioOut, "knote_retrieve_evidence") || !strings.Contains(stdioOut, "knote_update_permissions") {
		t.Fatalf("mcp-stdio code=%d out=%s err=%s", c, stdioOut, stdioErr)
	}
}

func TestBuiltBinaryListObjectsPushdownEndToEnd(t *testing.T) {
	binPath := resolveAcceptanceBinary(t)
	fga := newMockOpenFGAServer(t)
	defer fga.Close()

	dataDir := t.TempDir()
	listenAddr := pickFreeLoopbackAddr(t)
	baseURL := "http://" + listenAddr
	stopSrv := startServeSubprocess(t, binPath, []string{
		"serve",
		"--data-dir", dataDir,
		"--tenant", "acme-tenant",
		"--kb", "PushdownKB",
		"--org", "acme",
		"--bootstrap-admin", "alice",
		"--rate-limit-rpm", "0",
		"--listen", listenAddr,
	}, map[string]string{
		"KNOTE_OPENFGA_ENDPOINT":  fga.URL(),
		"KNOTE_OPENFGA_STORE_ID":  acceptanceStoreID,
		"KNOTE_OPENFGA_MODEL_ID":  acceptanceModelID,
		"KNOTE_OPENFGA_API_TOKEN": acceptanceOpenFGAToken,
		"KNOTE_MCP_JWT_SECRET":    acceptanceJWTSecret,
	})
	defer stopSrv()
	waitForHealthz(t, baseURL)

	aliceTok := signHS256JWT(t, "alice", "wm_alice")
	syncDir := t.TempDir()
	for i := 0; i < 62; i++ {
		body := fmt.Sprintf("# Doc %02d\n\nGeneral engineering specification %02d.\n", i, i)
		if i == 5 {
			body = "# Special Doc 05\n\nPUSHDOWN_UNIQUE_NEEDLE_77.\n"
		}
		mustWriteFile(t, filepath.Join(syncDir, fmt.Sprintf("doc-%02d.md", i)), body)
	}
	if _, errOut, c := runBinary(t, binPath, []string{
		"sync", syncDir, "--prefix", "eng", "--endpoint", baseURL, "--token", aliceTok,
	}, nil, ""); c != 0 {
		t.Fatalf("sync 62 docs failed code=%d err=%s", c, errOut)
	}

	fga.ResetCounts()
	out, errOut, c := runBinary(t, binPath, []string{
		"retrieve", "--query", "PUSHDOWN_UNIQUE_NEEDLE_77", "--endpoint", baseURL, "--token", aliceTok, "--json",
	}, nil, "")
	if c != 0 || !strings.Contains(out, "PUSHDOWN_UNIQUE_NEEDLE_77") {
		t.Fatalf("retrieve failed code=%d out=%s err=%s", c, out, errOut)
	}
	if fga.ListObjectsCalls() == 0 {
		t.Fatalf("expected OpenFGA list-objects pushdown to be invoked for >50 objects")
	}
}

func TestBuiltBinaryOnlineEmbeddingsAndHybridServeEndToEnd(t *testing.T) {
	binPath := resolveAcceptanceBinary(t)
	fga := newMockOpenFGAServer(t)
	defer fga.Close()

	const semanticQuery = "zxq_pure_semantic_query_no_lexical_overlap"
	var (
		mu         sync.Mutex
		embedCalls int
	)
	embSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Model string   `json:"model"`
			Input []string `json:"input"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		embedCalls++
		mu.Unlock()
		data := make([]map[string]any, len(req.Input))
		for i, text := range req.Input {
			vec := []float64{0, 1}
			if strings.Contains(strings.ToLower(text), "alpha") || text == semanticQuery {
				vec = []float64{1, 0}
			}
			data[i] = map[string]any{"index": i, "embedding": vec}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"data": data})
	}))
	defer embSrv.Close()

	dataDir := t.TempDir()
	listenAddr := pickFreeLoopbackAddr(t)
	baseURL := "http://" + listenAddr
	stopSrv := startServeSubprocess(t, binPath, []string{
		"serve",
		"--data-dir", dataDir,
		"--tenant", "acme-tenant",
		"--kb", "HybridKB",
		"--org", "acme",
		"--bootstrap-admin", "alice",
		"--rate-limit-rpm", "0",
		"--listen", listenAddr,
	}, map[string]string{
		"KNOTE_OPENFGA_ENDPOINT":  fga.URL(),
		"KNOTE_OPENFGA_STORE_ID":  acceptanceStoreID,
		"KNOTE_OPENFGA_MODEL_ID":  acceptanceModelID,
		"KNOTE_OPENFGA_API_TOKEN": acceptanceOpenFGAToken,
		"KNOTE_MCP_JWT_SECRET":    acceptanceJWTSecret,
		"KNOTE_EMBEDDING_ENDPOINT": embSrv.URL + "/v1/embeddings",
		"KNOTE_EMBEDDING_MODEL":    "test-embed-v1",
	})
	defer stopSrv()
	waitForHealthz(t, baseURL)

	aliceTok := signHS256JWT(t, "alice", "wm_alice")
	if _, errOut, c := runBinary(t, binPath, []string{
		"doc", "put", "eng/alpha.md", "--content", "# Alpha Spec\n\nAlpha dense vector payload.\n",
		"--endpoint", baseURL, "--token", aliceTok,
	}, nil, ""); c != 0 {
		t.Fatalf("doc put alpha failed code=%d err=%s", c, errOut)
	}
	if _, errOut, c := runBinary(t, binPath, []string{
		"doc", "put", "eng/beta.md", "--content", "# Beta Notes\n\nBeta unrelated doc.\n",
		"--endpoint", baseURL, "--token", aliceTok,
	}, nil, ""); c != 0 {
		t.Fatalf("doc put beta failed code=%d err=%s", c, errOut)
	}

	mu.Lock()
	embedCalls = 0
	mu.Unlock()

	out, errOut, c := runBinary(t, binPath, []string{
		"retrieve", "--query", semanticQuery, "--endpoint", baseURL, "--token", aliceTok, "--json",
	}, nil, "")
	if c != 0 || !strings.Contains(out, "Alpha") {
		t.Fatalf("hybrid semantic retrieve failed code=%d out=%s err=%s", c, out, errOut)
	}
	mu.Lock()
	gotCalls := embedCalls
	mu.Unlock()
	if gotCalls != 1 {
		t.Fatalf("expected exactly 1 query-only embed call, got %d", gotCalls)
	}
}

func TestBuiltBinaryMultiReplicaSharedStorageAndRevokeEndToEnd(t *testing.T) {
	binPath := resolveAcceptanceBinary(t)
	fga := newMockOpenFGAServer(t)
	defer fga.Close()

	dataDir := t.TempDir()
	clusterState := filepath.Join(t.TempDir(), "cluster.json")
	addr1 := pickFreeLoopbackAddr(t)
	addr2 := pickFreeLoopbackAddr(t)
	url1 := "http://" + addr1
	url2 := "http://" + addr2
	commonEnv := map[string]string{
		"KNOTE_OPENFGA_ENDPOINT":   fga.URL(),
		"KNOTE_OPENFGA_STORE_ID":   acceptanceStoreID,
		"KNOTE_OPENFGA_MODEL_ID":   acceptanceModelID,
		"KNOTE_OPENFGA_API_TOKEN":  acceptanceOpenFGAToken,
		"KNOTE_MCP_JWT_SECRET":     acceptanceJWTSecret,
		"KNOTE_ADMIN_TOKEN":        acceptanceAdminToken,
		"KNOTE_CLUSTER_STATE_PATH": clusterState,
	}
	stop1 := startServeSubprocess(t, binPath, []string{
		"serve", "--data-dir", dataDir, "--tenant", "acme-tenant", "--kb", "HAKB", "--org", "acme",
		"--bootstrap-admin", "alice", "--listen", addr1,
	}, commonEnv)
	waitForHealthz(t, url1)

	aliceTok := signHS256JWT(t, "alice", "wm_alice")
	if _, errOut, c := runBinary(t, binPath, []string{
		"doc", "put", "eng/shared.md", "--content", "# Shared\n\nHA_REPLICA_CANARY_55.\n",
		"--endpoint", url1, "--token", aliceTok,
	}, nil, ""); c != 0 {
		t.Fatalf("replica1 doc put failed code=%d err=%s", c, errOut)
	}
	defer stop1()

	// Start replica2 against the same persisted --data-dir (single-writer EmbeddedStore;
	// multi-writer HA deployments use PostgreSQL via --db-url) + shared cluster coordinator.
	stop2 := startServeSubprocess(t, binPath, []string{
		"serve", "--data-dir", dataDir, "--tenant", "acme-tenant", "--kb", "HAKB", "--org", "acme",
		"--listen", addr2,
	}, commonEnv)
	defer stop2()
	waitForHealthz(t, url2)

	out, errOut, c := runBinary(t, binPath, []string{
		"retrieve", "--query", "HA_REPLICA_CANARY_55", "--endpoint", url2, "--token", aliceTok, "--json",
	}, nil, "")
	if c != 0 || !strings.Contains(out, "HA_REPLICA_CANARY_55") {
		t.Fatalf("replica2 retrieve failed code=%d out=%s err=%s", c, out, errOut)
	}

	// Revoke & retire by source path via replica1; replica2 syncs retired resources via cluster coordinator!
	revokeEnv := map[string]string{"KNOTE_ADMIN_TOKEN": acceptanceAdminToken}
	if _, errOut, c := runBinary(t, binPath, []string{
		"revoke", "--endpoint", url1, "--source", "eng/shared.md", "--retire", "--json",
	}, revokeEnv, ""); c != 0 {
		t.Fatalf("revoke --source failed code=%d err=%s", c, errOut)
	}
	time.Sleep(100 * time.Millisecond)
	if _, _, c := runBinary(t, binPath, []string{
		"retrieve", "--query", "HA_REPLICA_CANARY_55", "--endpoint", url2, "--token", aliceTok, "--json",
	}, nil, ""); c == 0 {
		t.Fatalf("expected replica2 to fail closed after replica1 retired eng/shared.md")
	}
}

func resolveAcceptanceBinary(t *testing.T) string {
	t.Helper()
	if envBin := strings.TrimSpace(os.Getenv("KNOTE_ACCEPTANCE_BIN")); envBin != "" {
		return envBin
	}
	tmpDir := t.TempDir()
	binPath := filepath.Join(tmpDir, "knote")
	if runtime.GOOS == "windows" {
		binPath += ".exe"
	}
	cmd := exec.Command("go", "build", "-o", binPath, "../../cmd/knote")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("build acceptance binary: %v\n%s", err, out)
	}
	return binPath
}

func runBinary(t *testing.T, binPath string, args []string, extraEnv map[string]string, stdin string) (string, string, int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binPath, args...)
	cmd.Env = mergeEnv(extraEnv)
	cmd.Stdin = strings.NewReader(stdin)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	code := 0
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			code = exitErr.ExitCode()
		} else {
			t.Fatalf("run %s %v: %v", binPath, args, err)
		}
	}
	return stdout.String(), stderr.String(), code
}

func startServeSubprocess(t *testing.T, binPath string, args []string, extraEnv map[string]string) func() {
	t.Helper()
	cmd := exec.Command(binPath, args...)
	cmd.Env = mergeEnv(extraEnv)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start serve subprocess: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	return func() {
		if cmd.Process != nil {
			_ = cmd.Process.Signal(os.Interrupt)
		}
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			_ = cmd.Process.Kill()
			<-done
		}
	}
}

func waitForHealthz(t *testing.T, baseURL string) {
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
	t.Fatalf("timed out waiting for %s/healthz", baseURL)
}

func pickFreeLoopbackAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func mergeEnv(extra map[string]string) []string {
	env := append([]string{}, os.Environ()...)
	for k, v := range extra {
		env = append(env, k+"="+v)
	}
	return env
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

func signHS256JWT(t *testing.T, subject, watermark string) string {
	t.Helper()
	header, _ := json.Marshal(map[string]string{"alg": "HS256", "typ": "JWT"})
	claims, _ := json.Marshal(map[string]any{
		"sub":                subject,
		"identity_watermark": watermark,
		"exp":                time.Now().Add(time.Hour).Unix(),
	})
	enc := base64.RawURLEncoding
	unsigned := enc.EncodeToString(header) + "." + enc.EncodeToString(claims)
	mac := hmac.New(sha256.New, []byte(acceptanceJWTSecret))
	_, _ = mac.Write([]byte(unsigned))
	return unsigned + "." + enc.EncodeToString(mac.Sum(nil))
}

type mockOpenFGAServer struct {
	srv              *httptest.Server
	localFGA         *authz.LocalAuthorizer
	mu               sync.Mutex
	listObjectsCalls int
}

func newMockOpenFGAServer(t *testing.T) *mockOpenFGAServer {
	t.Helper()
	localFGA, err := authz.NewLocalAuthorizer(acceptanceModelID, nil)
	if err != nil {
		t.Fatal(err)
	}
	m := &mockOpenFGAServer{localFGA: localFGA}
	prefix := "/stores/" + acceptanceStoreID
	m.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+acceptanceOpenFGAToken {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case prefix + "/read":
			var req struct {
				TupleKey *struct {
					User     string `json:"user"`
					Relation string `json:"relation"`
					Object   string `json:"object"`
				} `json:"tuple_key"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			var filter authz.Tuple
			if req.TupleKey != nil {
				filter = authz.Tuple{
					User:     req.TupleKey.User,
					Relation: req.TupleKey.Relation,
					Object:   req.TupleKey.Object,
				}
			}
			tuples, err := localFGA.ReadTuples(r.Context(), acceptanceStoreID, filter)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			items := make([]map[string]any, 0, len(tuples))
			for _, tp := range tuples {
				items = append(items, map[string]any{
					"key": map[string]any{
						"user":     tp.User,
						"relation": tp.Relation,
						"object":   tp.Object,
					},
					"timestamp": time.Now().UTC().Format(time.RFC3339),
				})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"tuples":             items,
				"continuation_token": "",
			})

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
			tw.StoreID = acceptanceStoreID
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
				User: req.TupleKey.User, Relation: req.TupleKey.Relation, Object: req.TupleKey.Object,
				AuthorizationModelID: req.AuthorizationModelID,
			})
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.Header().Set("Openfga-Authorization-Model-Id", acceptanceModelID)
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
				AuthorizationModelID: req.AuthorizationModelID, Checks: items,
			})
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			resMap := make(map[string]any, len(decs))
			for _, d := range decs {
				resMap[d.CorrelationID] = map[string]any{"allowed": d.Allowed}
			}
			w.Header().Set("Openfga-Authorization-Model-Id", acceptanceModelID)
			_ = json.NewEncoder(w).Encode(map[string]any{"result": resMap})

		case prefix + "/streamed-list-objects":
			m.mu.Lock()
			m.listObjectsCalls++
			m.mu.Unlock()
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
				User: req.User, Relation: req.Relation, Type: req.Type,
				AuthorizationModelID: req.AuthorizationModelID,
			})
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Openfga-Authorization-Model-Id", acceptanceModelID)
			for _, obj := range res.Objects {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"result": map[string]any{"object": obj},
				})
			}

		case prefix + "/list-objects":
			m.mu.Lock()
			m.listObjectsCalls++
			m.mu.Unlock()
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
				User: req.User, Relation: req.Relation, Type: req.Type,
				AuthorizationModelID: req.AuthorizationModelID,
			})
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.Header().Set("Openfga-Authorization-Model-Id", acceptanceModelID)
			_ = json.NewEncoder(w).Encode(map[string]any{"objects": res.Objects})

		default:
			rawBody, _ := io.ReadAll(r.Body)
			http.Error(w, "not found: "+r.URL.Path+" "+string(rawBody), http.StatusNotFound)
		}
	}))
	return m
}

func (m *mockOpenFGAServer) URL() string { return m.srv.URL }
func (m *mockOpenFGAServer) Close()      { m.srv.Close() }
func (m *mockOpenFGAServer) ResetCounts() {
	m.mu.Lock()
	m.listObjectsCalls = 0
	m.mu.Unlock()
}
func (m *mockOpenFGAServer) ListObjectsCalls() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.listObjectsCalls
}
