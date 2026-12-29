//go:build !windows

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
	"sync/atomic"
	"testing"

	"github.com/zzqDeco/knote/internal/authz"
	"github.com/zzqDeco/knote/internal/controlstore"
	"github.com/zzqDeco/knote/internal/gateway"
	"github.com/zzqDeco/knote/internal/knowledge/authorized"
	"github.com/zzqDeco/knote/internal/knowledge/hybrid"
	"github.com/zzqDeco/knote/internal/objectstore"
	"github.com/zzqDeco/knote/internal/protocol"
)

func startTokenAndPullTestServer(t *testing.T, getDocHits *atomic.Int64) (*httptest.Server, string) {
	t.Helper()
	ctx := context.Background()
	const (
		storeID = "01GAHCE4YVKPQEKZQHT2R89MQS"
		modelID = "01GAHCE4YVKPQEKZQHT2R89MQV"
		adminTk = "cli-test-admin-token"
	)
	scope := controlstore.Scope{
		TenantID:        "acme",
		KnowledgeBaseID: "EngKB",
		OrganizationID:  "acme",
	}

	ctrl := controlstore.NewMemoryStore()
	t.Cleanup(func() { _ = ctrl.Close() })
	obj, err := objectstore.NewLocalStore(objectstore.LocalConfig{RootDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	fga, err := authz.NewLocalAuthorizer(modelID, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ctrl.EnsureKnowledgeBase(ctx, scope); err != nil {
		t.Fatal(err)
	}
	orgObj := authz.TypeOrganization + ":" + scope.OrganizationID
	if _, _, err := ctrl.ApplyACLMutation(ctx, controlstore.ACLMutationRequest{
		Scope: scope,
		Writes: []controlstore.ACLGrant{
			{ObjectRef: orgObj, Relation: authz.RelationAdmin, SubjectRef: "user:alice"},
			{ObjectRef: orgObj, Relation: authz.RelationMember, SubjectRef: "user:alice"},
			{ObjectRef: authz.TypeKnowledgeBase + ":" + scope.KnowledgeBaseID, Relation: authz.RelationEditor, SubjectRef: "user:alice"},
		},
		Actor: "bootstrap",
	}); err != nil {
		t.Fatal(err)
	}
	for {
		n, err := controlstore.DrainFGAOutbox(ctx, ctrl, storeID, modelID, fga, 128)
		if err != nil {
			t.Fatal(err)
		}
		if n < 128 {
			break
		}
	}
	if _, err := controlstore.ReconcileOpenFGA(ctx, ctrl, scope, storeID, modelID, fga, fga, false); err != nil {
		t.Fatal(err)
	}

	engine, err := hybrid.NewCatalogEngine(hybrid.CatalogOptions{
		Store:           ctrl,
		TenantID:        scope.TenantID,
		KnowledgeBaseID: scope.KnowledgeBaseID,
	})
	if err != nil {
		t.Fatal(err)
	}
	loader, err := authorized.NewCatalogEvidenceLoader(authorized.CatalogEvidenceLoaderOptions{
		Control:         ctrl,
		Objects:         obj,
		TenantID:        scope.TenantID,
		KnowledgeBaseID: scope.KnowledgeBaseID,
	})
	if err != nil {
		t.Fatal(err)
	}
	cache, err := authorized.NewQueryCache(32)
	if err != nil {
		t.Fatal(err)
	}
	svc, err := authorized.New(authorized.Options{
		Backend:          engine,
		Authorizer:       fga,
		Loader:           loader,
		Cache:            cache,
		RetrieverVersion: "cli-test-v1",
	})
	if err != nil {
		t.Fatal(err)
	}
	docMgr, err := authorized.NewDocumentManager(authorized.DocumentManagerOptions{
		Control:              ctrl,
		Objects:              obj,
		Authorizer:           fga,
		TupleWriter:          fga,
		StoreID:              storeID,
		AuthorizationModelID: modelID,
		Scope:                scope,
	})
	if err != nil {
		t.Fatal(err)
	}
	permMgr, err := authorized.NewPermissionManager(authorized.PermissionManagerOptions{
		Control:              ctrl,
		Authorizer:           fga,
		TupleWriter:          fga,
		StoreID:              storeID,
		AuthorizationModelID: modelID,
		Scope:                scope,
	})
	if err != nil {
		t.Fatal(err)
	}
	scopeMgr, err := gateway.NewScopeManager(ctx, gateway.ScopeManagerOptions{
		StoreID:              storeID,
		AuthorizationModelID: modelID,
		BackendName:          "hybrid",
		Cache:                cache,
		ScopeProvider:        loader,
		AutoSyncScope:        true,
	})
	if err != nil {
		t.Fatal(err)
	}

	tokenStore := &controlstoreAccessTokenAdapter{store: ctrl, tenantID: scope.TenantID}
	patAuth, err := gateway.NewPATAuthenticator(tokenStore, protocol.ConsistencyHigherConsistency, nil)
	if err != nil {
		t.Fatal(err)
	}
	compAuth, err := gateway.NewCompositeAuthenticator(patAuth, nil)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := gateway.NewHTTPHandler(gateway.ServerConfig{
		Service:       svc,
		Scope:         scopeMgr,
		Documents:     docMgr,
		Permissions:   permMgr,
		TokenStore:    tokenStore,
		Authenticator: compAuth,
		AdminToken:    adminTk,
	})
	if err != nil {
		t.Fatal(err)
	}
	wrapped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if getDocHits != nil && r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/documents/") {
			getDocHits.Add(1)
		}
		handler.ServeHTTP(w, r)
	})
	srv := httptest.NewServer(wrapped)
	t.Cleanup(srv.Close)
	return srv, adminTk
}

func TestCLITokenLifecycleMCPConfigAndPullRoundTrip(t *testing.T) {
	t.Setenv(remoteEndpointEnv, "")
	t.Setenv(remoteTokenEnv, "")
	t.Setenv(adminTokenEnv, "")
	t.Setenv(remoteKBEnv, "")

	var getDocHits atomic.Int64
	srv, adminTk := startTokenAndPullTestServer(t, &getDocHits)

	run := func(args ...string) (int, string, string) {
		var outBuf, errBuf bytes.Buffer
		code := runCLI(args, strings.NewReader(""), &outBuf, &errBuf)
		return code, outBuf.String(), errBuf.String()
	}

	// 1. Admin creates a full read-write PAT for alice (permanent, ttl=0).
	code, out, errOut := run(
		"token", "create",
		"--endpoint", srv.URL,
		"--admin-token", adminTk,
		"--principal", "alice",
		"--name", "alice-laptop",
		"--agent", "fx",
		"--ttl", "30d",
		"--json",
	)
	if code != 0 {
		t.Fatalf("token create failed code=%d stderr=%s", code, errOut)
	}
	var rwRes cliCreateAccessTokenResult
	if err := json.Unmarshal([]byte(out), &rwRes); err != nil {
		t.Fatalf("decode token create JSON: %v\n%s", err, out)
	}
	if !strings.HasPrefix(rwRes.Token, gateway.AccessTokenPrefix) || rwRes.AccessToken.PrincipalID != "alice" || rwRes.AccessToken.ReadOnly {
		t.Fatalf("unexpected rw token: %+v", rwRes)
	}

	// 2. Self-service: alice uses her PAT to mint a read-only sub-token, list tokens, and test read-only guard.
	code, out, errOut = run(
		"token", "create",
		"--endpoint", srv.URL,
		"--token", rwRes.Token,
		"--name", "fx-readonly",
		"--read-only",
		"--kb", "EngKB",
		"--json",
	)
	if code != 0 {
		t.Fatalf("self-service token create failed code=%d stderr=%s", code, errOut)
	}
	var roRes cliCreateAccessTokenResult
	if err := json.Unmarshal([]byte(out), &roRes); err != nil {
		t.Fatalf("decode ro token JSON: %v", err)
	}
	if !roRes.AccessToken.ReadOnly || len(roRes.AccessToken.AllowedKBs) != 1 || roRes.AccessToken.AllowedKBs[0] != "EngKB" {
		t.Fatalf("unexpected ro token: %+v", roRes)
	}

	code, out, errOut = run("token", "list", "--endpoint", srv.URL, "--token", rwRes.Token, "--json")
	if code != 0 {
		t.Fatalf("token list failed code=%d stderr=%s", code, errOut)
	}
	var listRes cliListAccessTokensResult
	if err := json.Unmarshal([]byte(out), &listRes); err != nil || len(listRes.Tokens) != 2 {
		t.Fatalf("token list = %s err=%v", out, err)
	}

	// 3. Push local docs with rwRes.Token via knote sync, verify roRes.Token cannot write.
	srcDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(srcDir, "guides"), 0o755); err != nil {
		t.Fatal(err)
	}
	doc1 := "# Architecture\n\nKnote dual-plane control and CAS objectstore.\n"
	doc2 := "# Runbook\n\nRotate compromised PAT via knote token revoke.\n"
	if err := os.WriteFile(filepath.Join(srcDir, "arch.md"), []byte(doc1), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "guides", "runbook.md"), []byte(doc2), 0o644); err != nil {
		t.Fatal(err)
	}

	code, _, _ = run("sync", "--endpoint", srv.URL, "--token", roRes.Token, "--prefix", "eng", srcDir)
	if code == 0 {
		t.Fatalf("expected read-only PAT sync write to fail")
	}
	code, out, errOut = run("sync", "--endpoint", srv.URL, "--token", rwRes.Token, "--prefix", "eng", "--json", srcDir)
	if code != 0 {
		t.Fatalf("sync with rw PAT failed code=%d stderr=%s", code, errOut)
	}

	// 4. knote pull --dry-run on non-existent target dir must NOT create the directory.
	pullDir := filepath.Join(t.TempDir(), "pulled")
	code, out, errOut = run("pull", "--endpoint", srv.URL, "--token", roRes.Token, "--prefix", "eng", "--dry-run", "--json", pullDir)
	if code != 0 {
		t.Fatalf("pull --dry-run failed code=%d stderr=%s", code, errOut)
	}
	if _, err := os.Stat(pullDir); !os.IsNotExist(err) {
		t.Fatalf("pull --dry-run must not create target directory, stat err=%v", err)
	}
	var rep syncReport
	if err := json.Unmarshal([]byte(out), &rep); err != nil || len(rep.Created) != 2 || !rep.DryRun {
		t.Fatalf("unexpected dry-run pull report: %+v raw=%s", rep, out)
	}

	// 5. Real knote pull with read-only PAT downloads both files cleanly.
	getDocHits.Store(0)
	code, out, errOut = run("pull", "--endpoint", srv.URL, "--token", roRes.Token, "--prefix", "eng", "--json", pullDir)
	if code != 0 {
		t.Fatalf("pull failed code=%d stderr=%s", code, errOut)
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil || len(rep.Created) != 2 || len(rep.Unchanged) != 0 {
		t.Fatalf("unexpected initial pull report: %+v", rep)
	}
	if getDocHits.Load() != 2 {
		t.Fatalf("initial pull GET /v1/documents/{path} hits = %d, want 2", getDocHits.Load())
	}
	got1, err := os.ReadFile(filepath.Join(pullDir, "arch.md"))
	if err != nil || string(got1) != doc1 {
		t.Fatalf("pulled arch.md = %q err=%v, want %q", string(got1), err, doc1)
	}
	got2, err := os.ReadFile(filepath.Join(pullDir, "guides", "runbook.md"))
	if err != nil || string(got2) != doc2 {
		t.Fatalf("pulled guides/runbook.md = %q err=%v, want %q", string(got2), err, doc2)
	}

	// 6. Second pull must skip ALL downloads (SHA-256 unchanged -> 0 GET /v1/documents/{path} calls).
	getDocHits.Store(0)
	code, out, errOut = run("pull", "--endpoint", srv.URL, "--token", roRes.Token, "--prefix", "eng", "--json", pullDir)
	if code != 0 {
		t.Fatalf("second pull failed code=%d stderr=%s", code, errOut)
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil || len(rep.Unchanged) != 2 || len(rep.Created) != 0 || len(rep.Updated) != 0 {
		t.Fatalf("unexpected unchanged pull report: %+v", rep)
	}
	if getDocHits.Load() != 0 {
		t.Fatalf("unchanged pull made %d GET /v1/documents/{path} calls, want 0", getDocHits.Load())
	}

	// 7. Update one remote doc + add one extra local file -> pull updates 1 and preserves extra; pull --delete removes extra.
	doc1Updated := "# Architecture v2\n\nUpdated online by Agent.\n"
	tmpDoc := filepath.Join(t.TempDir(), "arch_v2.md")
	if err := os.WriteFile(tmpDoc, []byte(doc1Updated), 0o644); err != nil {
		t.Fatal(err)
	}
	code, _, errOut = run("doc", "put", "eng/arch.md", "--endpoint", srv.URL, "--token", rwRes.Token, "--file", tmpDoc)
	if code != 0 {
		t.Fatalf("doc put update failed code=%d stderr=%s", code, errOut)
	}
	extraLocal := filepath.Join(pullDir, "stale.md")
	if err := os.WriteFile(extraLocal, []byte("# Local Extra\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	getDocHits.Store(0)
	code, out, errOut = run("pull", "--endpoint", srv.URL, "--token", roRes.Token, "--prefix", "eng", "--json", pullDir)
	if code != 0 {
		t.Fatalf("incremental update pull failed code=%d stderr=%s", code, errOut)
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil || len(rep.Updated) != 1 || len(rep.Unchanged) != 1 || len(rep.Deleted) != 0 {
		t.Fatalf("unexpected incremental update report: %+v", rep)
	}
	if getDocHits.Load() != 1 {
		t.Fatalf("incremental update pull downloaded %d docs, want 1", getDocHits.Load())
	}
	if _, err := os.Stat(extraLocal); err != nil {
		t.Fatalf("pull without --delete removed local extra file: %v", err)
	}

	code, out, errOut = run("pull", "--endpoint", srv.URL, "--token", roRes.Token, "--prefix", "eng", "--delete", "--json", pullDir)
	if code != 0 {
		t.Fatalf("pull --delete failed code=%d stderr=%s", code, errOut)
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil || len(rep.Deleted) != 1 || rep.Deleted[0] != "eng/stale.md" {
		t.Fatalf("unexpected pull --delete report: %+v", rep)
	}
	if _, err := os.Stat(extraLocal); !os.IsNotExist(err) {
		t.Fatalf("pull --delete did not remove stale.md, stat err=%v", err)
	}

	// 8. Symlink inside pull directory must fail closed.
	symTarget := filepath.Join(t.TempDir(), "outside.md")
	if err := os.WriteFile(symTarget, []byte("# Outside\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(symTarget, filepath.Join(pullDir, "evil.md")); err != nil {
		t.Fatal(err)
	}
	code, _, errOut = run("pull", "--endpoint", srv.URL, "--token", roRes.Token, "--prefix", "eng", pullDir)
	if code == 0 || !strings.Contains(errOut, "symlink") {
		t.Fatalf("expected pull to refuse symlink, code=%d stderr=%s", code, errOut)
	}

	// 9. Revoke roRes token and verify immediate 401 failure on subsequent CLI call.
	code, out, errOut = run("token", "revoke", roRes.AccessToken.TokenID, "--endpoint", srv.URL, "--token", rwRes.Token, "--json")
	if code != 0 {
		t.Fatalf("token revoke failed code=%d stderr=%s", code, errOut)
	}
	code, _, _ = run("doc", "list", "--endpoint", srv.URL, "--token", roRes.Token)
	if code == 0 {
		t.Fatalf("expected revoked PAT doc list to fail")
	}

	// 10. knote mcp-config across generic/claude/cursor/fx/codex and stdio.
	for _, tc := range []struct {
		client  string
		wantSub string
	}{
		{"generic", `"type": "http"`},
		{"claude", `"Authorization": "Bearer knote_pat_demo"`},
		{"fx", `"X-Knote-KB": "EngKB"`},
		{"cursor", `"url": "https://knote.example.com/mcp"`},
		{"codex", `[mcp_servers.knote]`},
	} {
		code, out, errOut = run(
			"mcp-config",
			"--client", tc.client,
			"--endpoint", "https://knote.example.com",
			"--token", "knote_pat_demo",
			"--kb", "EngKB",
		)
		if code != 0 || !strings.Contains(out, tc.wantSub) {
			t.Fatalf("mcp-config(%s) code=%d want %q got stdout=%s stderr=%s", tc.client, code, tc.wantSub, out, errOut)
		}
		if tc.client == "cursor" && strings.Contains(out, `"type"`) {
			t.Fatalf("cursor mcp-config should omit type field: %s", out)
		}
	}
	code, out, errOut = run(
		"mcp-config",
		"--client", "fx",
		"--endpoint", "https://knote.example.com",
		"--kb", "EngKB",
	)
	if code != 0 || !strings.Contains(out, `"bearer_token_env": "KNOTE_TOKEN"`) || !strings.Contains(out, `"X-Knote-KB": "EngKB"`) || strings.Contains(out, `"Authorization"`) {
		t.Fatalf("mcp-config(fx default env) code=%d stdout=%s stderr=%s", code, out, errOut)
	}
	code, out, errOut = run("mcp-config", "--transport", "stdio", "--client", "codex", "--kb", "EngKB")
	if code != 0 || !strings.Contains(out, `"--mcp-stdio"`) || !strings.Contains(out, `KNOTE_OPENFGA_ENDPOINT`) {
		t.Fatalf("mcp-config(stdio/codex) code=%d stdout=%s stderr=%s", code, out, errOut)
	}
}
