package gateway_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zzqDeco/knote/internal/authz"
	"github.com/zzqDeco/knote/internal/controlstore"
	"github.com/zzqDeco/knote/internal/gateway"
	"github.com/zzqDeco/knote/internal/knowledge/authorized"
	"github.com/zzqDeco/knote/internal/knowledge/hybrid"
	"github.com/zzqDeco/knote/internal/objectstore"
	"github.com/zzqDeco/knote/internal/protocol"
)

type onlineGatewayHarness struct {
	t       *testing.T
	scope   controlstore.Scope
	control controlstore.Store
	objects objectstore.Store
	fga     *authz.LocalAuthorizer
	cache   *authorized.QueryCache
	scopeMg *gateway.ScopeManager
	docMgr  *authorized.DocumentManager
	server  *httptest.Server
}

func newOnlineGatewayHarness(
	t *testing.T,
	control controlstore.Store,
	objects objectstore.Store,
	fga *authz.LocalAuthorizer,
	scope controlstore.Scope,
	readOnly bool,
) *onlineGatewayHarness {
	t.Helper()
	ctx := context.Background()

	engine, err := hybrid.NewCatalogEngine(hybrid.CatalogOptions{
		Store:           control,
		TenantID:        scope.TenantID,
		KnowledgeBaseID: scope.KnowledgeBaseID,
	})
	if err != nil {
		t.Fatalf("NewCatalogEngine: %v", err)
	}
	loader, err := authorized.NewCatalogEvidenceLoader(authorized.CatalogEvidenceLoaderOptions{
		Control:         control,
		Objects:         objects,
		TenantID:        scope.TenantID,
		KnowledgeBaseID: scope.KnowledgeBaseID,
	})
	if err != nil {
		t.Fatalf("NewCatalogEvidenceLoader: %v", err)
	}
	cache, err := authorized.NewQueryCache(64)
	if err != nil {
		t.Fatalf("NewQueryCache: %v", err)
	}
	authSvc, err := authorized.New(authorized.Options{
		Backend:          engine,
		Authorizer:       fga,
		Loader:           loader,
		Cache:            cache,
		RetrieverVersion: "online-crud-v1",
		RetrieveLimit:    20,
		EvidenceLimit:    8,
		Traversal: authorized.TraversalConfig{
			Enabled:               true,
			BatchCheckConcurrency: 4,
			PredicateSources: []protocol.ClaimPredicateSourceKey{
				protocol.ClaimPredicateDependsOn,
				protocol.ClaimPredicateDerivedFrom,
				protocol.ClaimPredicatePartOf,
				protocol.ClaimPredicateRelatedTo,
				protocol.ClaimPredicateSupports,
			},
			ResourceKinds: []protocol.GraphResourceKind{
				protocol.GraphResourceClaim,
				protocol.GraphResourceEntity,
			},
			Direction: protocol.TraversalOutbound,
			Limits: protocol.TraversalLimits{
				MaxDepth: 3, MaxFrontierWidth: 32, MaxCandidatesPerHop: 32,
				MaxTotalResources: 10_000, MaxBatchChecks: 512, MaxWallClockMillis: 10_000,
			},
		},
	})
	if err != nil {
		t.Fatalf("authorized.New: %v", err)
	}
	docMgr, err := authorized.NewDocumentManager(authorized.DocumentManagerOptions{
		Control:              control,
		Objects:              objects,
		Authorizer:           fga,
		TupleWriter:          fga,
		Scope:                scope,
		StoreID:              testStoreID,
		AuthorizationModelID: testModelID,
		ReadOnly:             readOnly,
	})
	if err != nil {
		t.Fatalf("NewDocumentManager: %v", err)
	}
	scopeMgr, err := gateway.NewScopeManager(ctx, gateway.ScopeManagerOptions{
		StoreID:              testStoreID,
		AuthorizationModelID: testModelID,
		BackendName:          hybrid.Mode,
		Cache:                cache,
		ScopeProvider:        loader,
		AutoSyncScope:        true,
	})
	if err != nil {
		t.Fatalf("NewScopeManager: %v", err)
	}
	auth, err := gateway.NewHS256JWTAuthenticator(gateway.HS256Config{
		Secret:   []byte(testJWTSecret),
		Issuer:   "https://auth.example.internal",
		Audience: "knote-mcp",
	})
	if err != nil {
		t.Fatalf("NewHS256JWTAuthenticator: %v", err)
	}
	handler, err := gateway.NewHTTPHandler(gateway.ServerConfig{
		Service:       authSvc,
		Scope:         scopeMgr,
		Documents:     docMgr,
		ReadOnly:      readOnly,
		Authenticator: auth,
		AdminToken:    testAdminToken,
		ServerVersion: "online-test-1.0",
	})
	if err != nil {
		t.Fatalf("NewHTTPHandler: %v", err)
	}
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

	return &onlineGatewayHarness{
		t:       t,
		scope:   scope,
		control: control,
		objects: objects,
		fga:     fga,
		cache:   cache,
		scopeMg: scopeMgr,
		docMgr:  docMgr,
		server:  srv,
	}
}

func setupOnlineStoresAndACL(t *testing.T) (controlstore.Store, objectstore.Store, *authz.LocalAuthorizer, controlstore.Scope) {
	t.Helper()
	ctx := context.Background()
	scope := controlstore.Scope{
		TenantID:        "tenant-online",
		KnowledgeBaseID: "KnoteKB",
		OrganizationID:  "acme",
	}
	control := controlstore.NewMemoryStore()
	objects, err := objectstore.NewLocalStore(objectstore.LocalConfig{RootDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	fga, err := authz.NewLocalAuthorizer(testModelID, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := control.EnsureKnowledgeBase(ctx, scope); err != nil {
		t.Fatal(err)
	}
	engFolder, _, _, err := control.EnsureFolder(ctx, scope, "eng")
	if err != nil {
		t.Fatal(err)
	}
	hrFolder, _, _, err := control.EnsureFolder(ctx, scope, "hr")
	if err != nil {
		t.Fatal(err)
	}
	orgObj := authz.TypeOrganization + ":" + scope.OrganizationID
	kbObj := authz.TypeKnowledgeBase + ":" + scope.KnowledgeBaseID
	if _, _, err := control.ApplyACLMutation(ctx, controlstore.ACLMutationRequest{
		Scope: scope,
		Actor: "bootstrap",
		Writes: []controlstore.ACLGrant{
			{ObjectRef: orgObj, Relation: authz.RelationAdmin, SubjectRef: "user:root"},
			{ObjectRef: orgObj, Relation: authz.RelationMember, SubjectRef: "user:root"},
			{ObjectRef: orgObj, Relation: authz.RelationMember, SubjectRef: "user:alice"},
			{ObjectRef: orgObj, Relation: authz.RelationMember, SubjectRef: "user:bob"},
			{ObjectRef: orgObj, Relation: authz.RelationMember, SubjectRef: "user:carol"},
			{ObjectRef: kbObj, Relation: authz.RelationViewer, SubjectRef: "user:alice"},
			{ObjectRef: kbObj, Relation: authz.RelationViewer, SubjectRef: "user:bob"},
			{ObjectRef: engFolder.AuthzObject, Relation: authz.RelationEditor, SubjectRef: "user:alice"},
			{ObjectRef: hrFolder.AuthzObject, Relation: authz.RelationRestricted, SubjectRef: "user:*"},
			{ObjectRef: hrFolder.AuthzObject, Relation: authz.RelationEditor, SubjectRef: "user:carol"},
		},
		PreventEmptyOrgAdmin: true,
	}); err != nil {
		t.Fatal(err)
	}
	for {
		n, err := controlstore.DrainFGAOutbox(ctx, control, testStoreID, testModelID, fga, 128)
		if err != nil {
			t.Fatal(err)
		}
		if n == 0 {
			break
		}
	}
	return control, objects, fga, scope
}

func (h *onlineGatewayHarness) signToken(subject string) string {
	h.t.Helper()
	tok, err := gateway.SignHS256Token([]byte(testJWTSecret), gateway.JWTClaims{
		Subject:           subject,
		IdentityWatermark: "wm_" + subject,
		Issuer:            "https://auth.example.internal",
		Audience:          gateway.Audience{"knote-mcp"},
		ExpiresAt:         time.Now().Add(time.Hour).Unix(),
	})
	if err != nil {
		h.t.Fatalf("SignHS256Token: %v", err)
	}
	return tok
}

func (h *onlineGatewayHarness) callMCP(token string, method string, params any) (int, map[string]any) {
	h.t.Helper()
	payload := map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  method,
	}
	if params != nil {
		payload["params"] = params
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		h.t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, h.server.URL+"/mcp", bytes.NewReader(raw))
	if err != nil {
		h.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		h.t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(body, &out); err != nil {
		h.t.Fatalf("decode MCP response (%d): %v\n%s", resp.StatusCode, err, body)
	}
	return resp.StatusCode, out
}

func (h *onlineGatewayHarness) callMCPTool(token, toolName string, args map[string]any) (bool, map[string]any, string) {
	h.t.Helper()
	code, resp := h.callMCP(token, "tools/call", map[string]any{
		"name":      toolName,
		"arguments": args,
	})
	if code != http.StatusOK {
		h.t.Fatalf("MCP %s HTTP status=%d resp=%+v", toolName, code, resp)
	}
	if rpcErr, ok := resp["error"]; ok && rpcErr != nil {
		h.t.Fatalf("MCP %s JSON-RPC error: %+v", toolName, rpcErr)
	}
	result := resp["result"].(map[string]any)
	isErr, _ := result["isError"].(bool)
	var text string
	if content, ok := result["content"].([]any); ok && len(content) > 0 {
		if first, ok := content[0].(map[string]any); ok {
			text, _ = first["text"].(string)
		}
	}
	structured, _ := result["structuredContent"].(map[string]any)
	return isErr, structured, text
}

func (h *onlineGatewayHarness) doHTTP(method, path, token, contentType string, body []byte, extraHeaders ...[2]string) (*http.Response, []byte) {
	h.t.Helper()
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, h.server.URL+path, rdr)
	if err != nil {
		h.t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	for _, kv := range extraHeaders {
		req.Header.Set(kv[0], kv[1])
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		h.t.Fatal(err)
	}
	return resp, data
}

func TestOnlineMCPDocumentCRUDAndImmediateCrossDocRetrieval(t *testing.T) {
	control, objects, fga, scope := setupOnlineStoresAndACL(t)
	h := newOnlineGatewayHarness(t, control, objects, fga, scope, false)

	aliceTok := h.signToken("alice")
	bobTok := h.signToken("bob")

	// 1. tools/list advertises 3 core + 5 document CRUD tools.
	code, listResp := h.callMCP(aliceTok, "tools/list", nil)
	if code != http.StatusOK {
		t.Fatalf("tools/list HTTP=%d", code)
	}
	tools := listResp["result"].(map[string]any)["tools"].([]any)
	toolNames := make(map[string]bool)
	for _, raw := range tools {
		toolNames[raw.(map[string]any)["name"].(string)] = true
	}
	for _, want := range []string{
		"knote_retrieve_evidence",
		"knote_open_citation",
		"knote_scope_status",
		"knote_list_documents",
		"knote_read_document",
		"knote_list_revisions",
		"knote_put_document",
		"knote_patch_document",
		"knote_restore_document",
		"knote_delete_document",
		"knote_move_document",
	} {
		if !toolNames[want] {
			t.Fatalf("missing MCP tool %q in tools/list: %+v", want, toolNames)
		}
	}

	// 2. Alice writes two cross-linked docs via MCP knote_put_document.
	isErr, ledgerRes, errText := h.callMCPTool(aliceTok, "knote_put_document", map[string]any{
		"path":    "eng/ledger.md",
		"content": "# Settlement Ledger\n\nDouble-entry settlement ledger invariants.\n",
	})
	if isErr {
		t.Fatalf("put eng/ledger.md failed: %s", errText)
	}
	isErr, svcRes, errText := h.callMCPTool(aliceTok, "knote_put_document", map[string]any{
		"path":    "eng/service.md",
		"content": "# Payments Gateway\n\nPayments checkout depends on [[ledger]] for settlement finality.\n",
	})
	if isErr {
		t.Fatalf("put eng/service.md failed: %s", errText)
	}
	if ledgerRes["etag"] == "" || svcRes["cross_claim_count"].(float64) != 1 {
		t.Fatalf("expected cross_claim_count=1 on service.md, got %+v", svcRes)
	}

	// 3. Immediately retrieve evidence with include_paths=true WITHOUT any manual /v1/admin/refresh!
	isErr, retrRes, errText := h.callMCPTool(bobTok, "knote_retrieve_evidence", map[string]any{
		"query":         "checkout settlement finality",
		"include_paths": true,
	})
	if isErr {
		t.Fatalf("bob knote_retrieve_evidence failed: %s", errText)
	}
	encodedRetr, _ := json.Marshal(retrRes)
	if !strings.Contains(string(encodedRetr), "sources/eng/ledger.md") || !strings.Contains(string(encodedRetr), "settlement finality") {
		t.Fatalf("expected cross-doc claim to eng/ledger.md in retrieval output:\n%s", encodedRetr)
	}

	// 4. List + Read + Move + Delete + Re-create at exact same path!
	isErr, ephem1, errText := h.callMCPTool(aliceTok, "knote_put_document", map[string]any{
		"path":    "eng/ephemeral.md",
		"content": "# Ephemeral\n\nEPHEMERAL_TOKEN_V1.\n",
	})
	if isErr {
		t.Fatalf("put ephemeral v1 failed: %s", errText)
	}
	isErr, _, errText = h.callMCPTool(bobTok, "knote_retrieve_evidence", map[string]any{
		"query": "EPHEMERAL_TOKEN_V1",
	})
	if isErr {
		t.Fatalf("retrieve ephemeral v1 failed: %s", errText)
	}
	isErr, _, errText = h.callMCPTool(aliceTok, "knote_delete_document", map[string]any{
		"path":     "eng/ephemeral.md",
		"if_match": ephem1["etag"],
	})
	if isErr {
		t.Fatalf("delete ephemeral failed: %s", errText)
	}
	isErr, _, _ = h.callMCPTool(bobTok, "knote_retrieve_evidence", map[string]any{
		"query": "EPHEMERAL_TOKEN_V1",
	})
	if !isErr {
		t.Fatalf("expected deleted ephemeral doc to be unavailable in retrieval")
	}
	// Re-create at the exact same path -> lifecycle regrant must allow retrieval!
	isErr, _, errText = h.callMCPTool(aliceTok, "knote_put_document", map[string]any{
		"path":    "eng/ephemeral.md",
		"content": "# Ephemeral Reborn\n\nEPHEMERAL_TOKEN_V2_REBORN.\n",
	})
	if isErr {
		t.Fatalf("re-create ephemeral v2 failed: %s", errText)
	}
	isErr, rebornRetr, errText := h.callMCPTool(bobTok, "knote_retrieve_evidence", map[string]any{
		"query": "EPHEMERAL_TOKEN_V2_REBORN",
	})
	if isErr {
		t.Fatalf("retrieve reborn ephemeral v2 failed after delete+recreate: %s", errText)
	}
	rebornJSON, _ := json.Marshal(rebornRetr)
	if !strings.Contains(string(rebornJSON), "EPHEMERAL_TOKEN_V2_REBORN") {
		t.Fatalf("missing reborn content in retrieval: %s", rebornJSON)
	}
}

func TestOnlineHTTPDocumentCRUDAndAntiOracleStatusCodes(t *testing.T) {
	control, objects, fga, scope := setupOnlineStoresAndACL(t)
	h := newOnlineGatewayHarness(t, control, objects, fga, scope, false)

	aliceTok := h.signToken("alice")
	bobTok := h.signToken("bob")
	carolTok := h.signToken("carol")

	// Carol creates restricted hr/secret.md via JSON PUT -> 201 Created.
	resp, body := h.doHTTP(http.MethodPut, "/v1/documents/hr/secret.md", carolTok, "application/json",
		[]byte(`{"content":"# HR Secret\n\nCONFIDENTIAL_COMP_42.\n"}`))
	if resp.StatusCode != http.StatusCreated || resp.Header.Get("ETag") == "" {
		t.Fatalf("carol PUT hr/secret.md = %d etag=%q body=%s", resp.StatusCode, resp.Header.Get("ETag"), body)
	}

	// Alice creates eng/api.md via JSON PUT -> 201 Created.
	resp, body = h.doHTTP(http.MethodPut, "/v1/documents/eng/api.md", aliceTok, "application/json",
		[]byte(`{"content":"# API Guide\n\n## Auth\n\nUse bearer JWT.\n"}`))
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("alice PUT eng/api.md = %d body=%s", resp.StatusCode, body)
	}
	etag1 := resp.Header.Get("ETag")

	// Duplicate with If-None-Match: * -> 409 Conflict for authorized alice.
	resp, _ = h.doHTTP(http.MethodPut, "/v1/documents/eng/api.md", aliceTok, "text/markdown",
		[]byte("# Duplicate\n"), [2]string{"If-None-Match", "*"})
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("alice If-None-Match:* status = %d, want 409", resp.StatusCode)
	}

	// Update via raw text/markdown with stale If-Match -> 409 Conflict; matching If-Match -> 200 OK.
	resp, _ = h.doHTTP(http.MethodPut, "/v1/documents/eng/api.md", aliceTok, "text/markdown",
		[]byte("# API Guide v2\n\nUpdated.\n"), [2]string{"If-Match", `"rev-0-stale"`})
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("alice stale If-Match status = %d, want 409", resp.StatusCode)
	}
	resp, _ = h.doHTTP(http.MethodPut, "/v1/documents/eng/api.md", aliceTok, "text/markdown",
		[]byte("# API Guide v2\n\nUpdated.\n"), [2]string{"If-Match", `"` + etag1 + `"`})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("alice matching If-Match status = %d, want 200", resp.StatusCode)
	}
	etag2 := resp.Header.Get("ETag")

	// GET /v1/documents?prefix=eng and GET /v1/documents/eng/api.md.
	resp, body = h.doHTTP(http.MethodGet, "/v1/documents?prefix=eng", bobTok, "", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "eng/api.md") || strings.Contains(string(body), "hr/secret.md") {
		t.Fatalf("bob GET /v1/documents = %d body=%s", resp.StatusCode, body)
	}
	resp, body = h.doHTTP(http.MethodGet, "/v1/documents/eng/api.md?start_line=1&end_line=1", bobTok, "", nil)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("ETag") != etag2 || !strings.Contains(string(body), "# API Guide v2") {
		t.Fatalf("bob GET /v1/documents/eng/api.md = %d etag=%q body=%s", resp.StatusCode, resp.Header.Get("ETag"), body)
	}

	// Anti-oracle checks for unauthorized bob:
	// - GET restricted hr/secret.md -> 404 (identical to missing doc!)
	respUnauth, bodyUnauth := h.doHTTP(http.MethodGet, "/v1/documents/hr/secret.md", bobTok, "", nil)
	respMissing, bodyMissing := h.doHTTP(http.MethodGet, "/v1/documents/hr/does-not-exist.md", bobTok, "", nil)
	if respUnauth.StatusCode != http.StatusNotFound || respMissing.StatusCode != http.StatusNotFound || string(bodyUnauth) != string(bodyMissing) {
		t.Fatalf("HTTP GET anti-oracle failed: unauth=(%d,%s) missing=(%d,%s)", respUnauth.StatusCode, bodyUnauth, respMissing.StatusCode, bodyMissing)
	}
	// - PUT restricted hr/secret.md with If-None-Match:* -> 403 (NOT 409!)
	resp, _ = h.doHTTP(http.MethodPut, "/v1/documents/hr/secret.md", bobTok, "text/markdown",
		[]byte("# Probe\n"), [2]string{"If-None-Match", "*"})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("bob PUT hr/secret.md status = %d, want 403", resp.StatusCode)
	}
	// - DELETE restricted hr/secret.md -> 403
	resp, _ = h.doHTTP(http.MethodDelete, "/v1/documents/hr/secret.md", bobTok, "", nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("bob DELETE hr/secret.md status = %d, want 403", resp.StatusCode)
	}
	// - Move into restricted hr/ -> 403
	resp, _ = h.doHTTP(http.MethodPost, "/v1/documents:move", aliceTok, "application/json",
		[]byte(`{"from_path":"eng/api.md","to_path":"hr/moved.md"}`))
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("alice move into hr/ status = %d, want 403", resp.StatusCode)
	}

	// Authorized move + delete.
	resp, body = h.doHTTP(http.MethodPost, "/v1/documents:move", aliceTok, "application/json",
		[]byte(`{"from_path":"eng/api.md","to_path":"eng/api-v2.md","if_match":"`+etag2+`"}`))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("alice move status = %d body=%s", resp.StatusCode, body)
	}
	etag3 := resp.Header.Get("ETag")
	resp, _ = h.doHTTP(http.MethodDelete, "/v1/documents/eng/api-v2.md", aliceTok, "", nil, [2]string{"If-Match", etag3})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("alice delete status = %d, want 200", resp.StatusCode)
	}

	// Metrics endpoint must stay closed-cardinality (no raw document paths in labels).
	resp, metricsBody := h.doHTTP(http.MethodGet, "/metrics", "", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/metrics status = %d", resp.StatusCode)
	}
	mText := string(metricsBody)
	if !strings.Contains(mText, `route="/v1/documents/{path}"`) || strings.Contains(mText, "hr/secret.md") || strings.Contains(mText, "eng/api.md") {
		t.Fatalf("metrics cardinality or label check failed:\n%s", mText)
	}
}

func TestOnlineReadOnlyGatewayHidesAndRejectsWriteOperations(t *testing.T) {
	control, objects, fga, scope := setupOnlineStoresAndACL(t)
	writer := newOnlineGatewayHarness(t, control, objects, fga, scope, false)
	ro := newOnlineGatewayHarness(t, control, objects, fga, scope, true)

	aliceTok := ro.signToken("alice")
	// Seed a document via writable harness.
	resp, _ := writer.doHTTP(http.MethodPut, "/v1/documents/eng/doc.md", aliceTok, "text/markdown", []byte("# Doc\n\nReadonly check.\n"))
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("seed PUT status = %d", resp.StatusCode)
	}

	// Read-only tools/list exposes 6 tools (no put/patch/restore/delete/move).
	code, listResp := ro.callMCP(aliceTok, "tools/list", nil)
	if code != http.StatusOK {
		t.Fatalf("ro tools/list HTTP=%d", code)
	}
	tools := listResp["result"].(map[string]any)["tools"].([]any)
	if len(tools) != 6 {
		t.Fatalf("expected 6 tools in read-only mode, got %d: %+v", len(tools), tools)
	}
	for _, raw := range tools {
		name := raw.(map[string]any)["name"].(string)
		if name == "knote_put_document" || name == "knote_patch_document" || name == "knote_restore_document" || name == "knote_delete_document" || name == "knote_move_document" {
			t.Fatalf("read-only gateway exposed write tool %q", name)
		}
	}

	// Direct MCP write calls fail closed with read-only error.
	for _, call := range []struct {
		name string
		args map[string]any
	}{
		{"knote_put_document", map[string]any{"path": "eng/x.md", "content": "# X\n"}},
		{"knote_patch_document", map[string]any{"path": "eng/doc.md", "heading": "Doc", "content": "X"}},
		{"knote_restore_document", map[string]any{"path": "eng/doc.md", "revision": 1}},
		{"knote_delete_document", map[string]any{"path": "eng/doc.md"}},
		{"knote_move_document", map[string]any{"from_path": "eng/doc.md", "to_path": "eng/doc2.md"}},
	} {
		isErr, _, text := ro.callMCPTool(aliceTok, call.name, call.args)
		if !isErr || !strings.Contains(text, "read-only") {
			t.Fatalf("ro MCP %s = (isErr=%v, text=%q), want read-only error", call.name, isErr, text)
		}
	}

	// HTTP write routes return 403 read_only while GET succeeds.
	resp, _ = ro.doHTTP(http.MethodPut, "/v1/documents/eng/x.md", aliceTok, "text/markdown", []byte("# X\n"))
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("ro PUT status = %d, want 403", resp.StatusCode)
	}
	resp, _ = ro.doHTTP(http.MethodPatch, "/v1/documents/eng/doc.md", aliceTok, "application/json", []byte(`{"heading":"Doc","content":"X"}`))
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("ro PATCH status = %d, want 403", resp.StatusCode)
	}
	resp, _ = ro.doHTTP(http.MethodPost, "/v1/documents:restore", aliceTok, "application/json", []byte(`{"path":"eng/doc.md","revision":1}`))
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("ro restore status = %d, want 403", resp.StatusCode)
	}
	resp, _ = ro.doHTTP(http.MethodDelete, "/v1/documents/eng/doc.md", aliceTok, "", nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("ro DELETE status = %d, want 403", resp.StatusCode)
	}
	resp, _ = ro.doHTTP(http.MethodPost, "/v1/documents:move", aliceTok, "application/json", []byte(`{"from_path":"eng/doc.md","to_path":"eng/doc2.md"}`))
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("ro move status = %d, want 403", resp.StatusCode)
	}
	resp, _ = ro.doHTTP(http.MethodGet, "/v1/documents/eng/doc.md", aliceTok, "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("ro GET status = %d, want 200", resp.StatusCode)
	}
}

func TestMultiReplicaAutoSyncScopeWithoutManualRefresh(t *testing.T) {
	control, objects, fga, scope := setupOnlineStoresAndACL(t)
	replicaA := newOnlineGatewayHarness(t, control, objects, fga, scope, false)
	replicaB := newOnlineGatewayHarness(t, control, objects, fga, scope, false)

	aliceTok := replicaA.signToken("alice")
	bobTok := replicaB.signToken("bob")

	// 1. Replica A creates eng/spec.md (v1).
	resp, _ := replicaA.doHTTP(http.MethodPut, "/v1/documents/eng/spec.md", aliceTok, "text/markdown",
		[]byte("# Spec\n\nSPEC_ONLY_ALPHA_V1.\n"))
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("replicaA create v1 status = %d", resp.StatusCode)
	}
	etagV1 := resp.Header.Get("ETag")

	// 2. Replica B retrieves v1 (warming its QueryCache) without any manual /v1/admin/refresh!
	isErr, resB1, errText := replicaB.callMCPTool(bobTok, "knote_retrieve_evidence", map[string]any{
		"query": "SPEC_ONLY_ALPHA_V1",
	})
	if isErr {
		t.Fatalf("replicaB retrieve v1 failed: %s", errText)
	}
	if b, _ := json.Marshal(resB1); !strings.Contains(string(b), "SPEC_ONLY_ALPHA_V1") {
		t.Fatalf("replicaB missing v1 content: %s", b)
	}
	cacheEpochAfterV1 := replicaB.cache.Epoch()

	// 3. Replica A creates a brand-new unrelated document -> ProjectionVersion changes, AuthzEpoch unchanged!
	//    Replica B must see the new doc immediately WITHOUT rotating its QueryCache epoch.
	resp, _ = replicaA.doHTTP(http.MethodPut, "/v1/documents/eng/notes.md", aliceTok, "text/markdown",
		[]byte("# Notes\n\nNOTES_UNRELATED_CHARLIE.\n"))
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("replicaA create notes status = %d", resp.StatusCode)
	}
	isErr, resBNotes, errText := replicaB.callMCPTool(bobTok, "knote_retrieve_evidence", map[string]any{
		"query": "NOTES_UNRELATED_CHARLIE",
	})
	if isErr {
		t.Fatalf("replicaB retrieve new notes failed: %s", errText)
	}
	if b, _ := json.Marshal(resBNotes); !strings.Contains(string(b), "NOTES_UNRELATED_CHARLIE") {
		t.Fatalf("replicaB missing new notes content: %s", b)
	}
	if replicaB.cache.Epoch() != cacheEpochAfterV1 {
		t.Fatalf("replicaB cache epoch rotated from %d to %d on brand-new doc creation", cacheEpochAfterV1, replicaB.cache.Epoch())
	}

	// 4. Replica A updates eng/spec.md (v2) -> AuthzEpoch increments.
	//    Replica B auto-syncs, rotates cache epoch, evicts v1, and returns v2!
	resp, _ = replicaA.doHTTP(http.MethodPut, "/v1/documents/eng/spec.md", aliceTok, "text/markdown",
		[]byte("# Spec\n\nSPEC_ONLY_BRAVO_V2.\n"), [2]string{"If-Match", etagV1})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("replicaA update v2 status = %d", resp.StatusCode)
	}
	etagV2 := resp.Header.Get("ETag")
	isErr, resB2, errText := replicaB.callMCPTool(bobTok, "knote_retrieve_evidence", map[string]any{
		"query": "SPEC_ONLY_BRAVO_V2",
	})
	if isErr {
		t.Fatalf("replicaB retrieve v2 failed: %s", errText)
	}
	if b, _ := json.Marshal(resB2); !strings.Contains(string(b), "SPEC_ONLY_BRAVO_V2") {
		t.Fatalf("replicaB missing v2 content: %s", b)
	}
	if replicaB.cache.Epoch() <= cacheEpochAfterV1 {
		t.Fatalf("expected replicaB cache epoch to advance on update: before=%d after=%d", cacheEpochAfterV1, replicaB.cache.Epoch())
	}

	// 5. Replica A deletes eng/spec.md -> Replica B auto-syncs and fails closed!
	resp, _ = replicaA.doHTTP(http.MethodDelete, "/v1/documents/eng/spec.md", aliceTok, "", nil, [2]string{"If-Match", etagV2})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("replicaA delete status = %d", resp.StatusCode)
	}
	isErr, _, _ = replicaB.callMCPTool(bobTok, "knote_retrieve_evidence", map[string]any{
		"query": "SPEC_ONLY_BRAVO_V2",
	})
	if !isErr {
		t.Fatalf("expected replicaB to fail closed after replicaA deleted eng/spec.md")
	}
}

func TestOnlinePatchDocumentMCPAndHTTP(t *testing.T) {
	control, objects, fga, scope := setupOnlineStoresAndACL(t)
	h := newOnlineGatewayHarness(t, control, objects, fga, scope, false)

	aliceTok := h.signToken("alice")
	bobTok := h.signToken("bob")

	// Seed document.
	resp, _ := h.doHTTP(http.MethodPut, "/v1/documents/eng/guide.md", aliceTok, "text/markdown",
		[]byte("# Guide\n\n## Setup\n\nOld setup.\n\n## Limits\n\nMax retries: 3.\n"))
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("seed PUT status=%d", resp.StatusCode)
	}
	etag1 := resp.Header.Get("ETag")

	// 1. Patch heading via MCP knote_patch_document.
	isErr, mcpPatchRes, errText := h.callMCPTool(aliceTok, "knote_patch_document", map[string]any{
		"path":     "eng/guide.md",
		"heading":  "Setup",
		"content":  "Zero-step auto-bootstrap setup.",
		"if_match": etag1,
	})
	if isErr {
		t.Fatalf("MCP knote_patch_document failed: %s", errText)
	}
	etag2 := mcpPatchRes["etag"].(string)

	// 2. Patch exact snippet via HTTP PATCH /v1/documents/{path} with If-Match header.
	resp, body := h.doHTTP(http.MethodPatch, "/v1/documents/eng/guide.md", aliceTok, "application/json",
		[]byte(`{"edits":[{"old_text":"Max retries: 3.","new_text":"Max retries: 5."}]}`),
		[2]string{"If-Match", `"` + etag2 + `"`})
	if resp.StatusCode != http.StatusOK || resp.Header.Get("ETag") == "" {
		t.Fatalf("HTTP PATCH status=%d etag=%q body=%s", resp.StatusCode, resp.Header.Get("ETag"), body)
	}

	// 3. Viewer bob gets 403 forbidden on HTTP PATCH (anti-oracle).
	resp, _ = h.doHTTP(http.MethodPatch, "/v1/documents/eng/guide.md", bobTok, "application/json",
		[]byte(`{"edits":[{"old_text":"NO_MATCH","new_text":"X"}]}`))
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("bob HTTP PATCH status=%d, want 403", resp.StatusCode)
	}

	// 4. Verify combined patched document immediately retrievable.
	isErr, retrRes, errText := h.callMCPTool(bobTok, "knote_retrieve_evidence", map[string]any{
		"query": "Zero-step auto-bootstrap setup",
	})
	if isErr {
		t.Fatalf("bob retrieve patched content failed: %s", errText)
	}
	if b, _ := json.Marshal(retrRes); !strings.Contains(string(b), "Zero-step auto-bootstrap setup.") {
		t.Fatalf("expected patched content in retrieval: %s", b)
	}
}
