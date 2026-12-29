package gateway_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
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

type testControlTokenAdapter struct {
	store    controlstore.Store
	tenantID string
}

func (a *testControlTokenAdapter) CreateAccessToken(ctx context.Context, req gateway.CreateStoredAccessToken) (gateway.StoredAccessToken, error) {
	rec, err := a.store.CreateAccessToken(ctx, controlstore.CreateAccessTokenRequest{
		TenantID:    a.tenantID,
		TokenID:     req.TokenID,
		Name:        req.Name,
		PrincipalID: req.PrincipalID,
		SecretHash:  req.SecretHash,
		ReadOnly:    req.ReadOnly,
		AllowedKBs:  req.AllowedKBs,
		AgentID:     req.AgentID,
		CreatedBy:   req.CreatedBy,
		ExpiresAt:   req.ExpiresAt,
	})
	if err != nil {
		return gateway.StoredAccessToken{}, mapTestTokenErr(err)
	}
	return toTestStoredToken(rec), nil
}

func (a *testControlTokenAdapter) GetAccessToken(ctx context.Context, tokenID string) (gateway.StoredAccessToken, error) {
	rec, err := a.store.GetAccessToken(ctx, a.tenantID, tokenID)
	if err != nil {
		return gateway.StoredAccessToken{}, mapTestTokenErr(err)
	}
	return toTestStoredToken(rec), nil
}

func (a *testControlTokenAdapter) ListAccessTokens(ctx context.Context, principalID string) ([]gateway.StoredAccessToken, error) {
	recs, err := a.store.ListAccessTokens(ctx, a.tenantID, principalID)
	if err != nil {
		return nil, mapTestTokenErr(err)
	}
	out := make([]gateway.StoredAccessToken, len(recs))
	for i, r := range recs {
		out[i] = toTestStoredToken(r)
	}
	return out, nil
}

func (a *testControlTokenAdapter) RevokeAccessToken(ctx context.Context, tokenID, actor string) (gateway.StoredAccessToken, error) {
	rec, err := a.store.RevokeAccessToken(ctx, a.tenantID, tokenID, actor)
	if err != nil {
		return gateway.StoredAccessToken{}, mapTestTokenErr(err)
	}
	return toTestStoredToken(rec), nil
}

func toTestStoredToken(r controlstore.AccessTokenRecord) gateway.StoredAccessToken {
	return gateway.StoredAccessToken{
		TokenID:     r.TokenID,
		Name:        r.Name,
		PrincipalID: r.PrincipalID,
		SecretHash:  r.SecretHash,
		ReadOnly:    r.ReadOnly,
		AllowedKBs:  r.AllowedKBs,
		AgentID:     r.AgentID,
		CreatedBy:   r.CreatedBy,
		CreatedAt:   r.CreatedAt,
		ExpiresAt:   r.ExpiresAt,
		RevokedAt:   r.RevokedAt,
		RevokedBy:   r.RevokedBy,
	}
}

func mapTestTokenErr(err error) error {
	switch {
	case errors.Is(err, controlstore.ErrNotFound):
		return gateway.ErrAccessTokenNotFound
	case errors.Is(err, controlstore.ErrConflict):
		return gateway.ErrAccessTokenConflict
	case errors.Is(err, controlstore.ErrInvalidInput):
		return gateway.ErrAccessTokenInvalidInput
	default:
		return err
	}
}

type multiKBTestResolver struct {
	defaultKB string
	runtimes  map[string]*gateway.KBRuntime
}

func (r *multiKBTestResolver) DefaultKB() string { return r.defaultKB }

func (r *multiKBTestResolver) ResolveKB(_ context.Context, kbID string) (*gateway.KBRuntime, error) {
	if strings.TrimSpace(kbID) == "" {
		kbID = r.defaultKB
	}
	rt, ok := r.runtimes[kbID]
	if !ok {
		return nil, gateway.ErrKBNotFound
	}
	return rt, nil
}

func (r *multiKBTestResolver) ListVisibleKBs(_ context.Context, _ string) (gateway.ListKBsResult, error) {
	out := make([]gateway.KBSummary, 0, len(r.runtimes))
	for _, id := range []string{"EngKB", "SalesKB"} {
		if rt, ok := r.runtimes[id]; ok {
			out = append(out, gateway.KBSummary{
				KBID:      rt.KBID,
				TenantID:  rt.TenantID,
				OrgID:     rt.OrgID,
				IsDefault: rt.KBID == r.defaultKB,
			})
		}
	}
	return gateway.ListKBsResult{DefaultKB: r.defaultKB, KnowledgeBases: out}, nil
}

func (r *multiKBTestResolver) CreateKB(_ context.Context, _, _ string) (gateway.KBSummary, error) {
	return gateway.KBSummary{}, gateway.ErrKBInvalidInput
}

func buildTestKBRuntime(
	t *testing.T,
	ctrl controlstore.Store,
	obj objectstore.Store,
	fga *authz.LocalAuthorizer,
	scope controlstore.Scope,
) *gateway.KBRuntime {
	t.Helper()
	ctx := context.Background()
	if _, err := ctrl.EnsureKnowledgeBase(ctx, scope); err != nil {
		t.Fatalf("EnsureKnowledgeBase(%s): %v", scope.KnowledgeBaseID, err)
	}
	orgObj := authz.TypeOrganization + ":" + scope.OrganizationID
	if _, _, err := ctrl.ApplyACLMutation(ctx, controlstore.ACLMutationRequest{
		Scope: scope,
		Writes: []controlstore.ACLGrant{
			{ObjectRef: orgObj, Relation: authz.RelationAdmin, SubjectRef: "user:alice"},
			{ObjectRef: orgObj, Relation: authz.RelationMember, SubjectRef: "user:alice"},
			{ObjectRef: orgObj, Relation: authz.RelationMember, SubjectRef: "user:bob"},
			{ObjectRef: authz.TypeKnowledgeBase + ":" + scope.KnowledgeBaseID, Relation: authz.RelationEditor, SubjectRef: "user:alice"},
			{ObjectRef: authz.TypeKnowledgeBase + ":" + scope.KnowledgeBaseID, Relation: authz.RelationViewer, SubjectRef: "user:bob"},
		},
		Actor: "bootstrap",
	}); err != nil {
		t.Fatalf("ApplyACLMutation(%s): %v", scope.KnowledgeBaseID, err)
	}
	for {
		n, err := controlstore.DrainFGAOutbox(ctx, ctrl, testStoreID, testModelID, fga, 128)
		if err != nil {
			t.Fatalf("DrainFGAOutbox: %v", err)
		}
		if n < 128 {
			break
		}
	}
	if _, err := controlstore.ReconcileOpenFGA(ctx, ctrl, scope, testStoreID, testModelID, fga, fga, false); err != nil {
		t.Fatalf("ReconcileOpenFGA: %v", err)
	}

	engine, err := hybrid.NewCatalogEngine(hybrid.CatalogOptions{
		Store:           ctrl,
		TenantID:        scope.TenantID,
		KnowledgeBaseID: scope.KnowledgeBaseID,
	})
	if err != nil {
		t.Fatalf("NewCatalogEngine: %v", err)
	}
	loader, err := authorized.NewCatalogEvidenceLoader(authorized.CatalogEvidenceLoaderOptions{
		Control:         ctrl,
		Objects:         obj,
		TenantID:        scope.TenantID,
		KnowledgeBaseID: scope.KnowledgeBaseID,
	})
	if err != nil {
		t.Fatalf("NewCatalogEvidenceLoader: %v", err)
	}
	cache, err := authorized.NewQueryCache(32)
	if err != nil {
		t.Fatalf("NewQueryCache: %v", err)
	}
	svc, err := authorized.New(authorized.Options{
		Backend:          engine,
		Authorizer:       fga,
		Loader:           loader,
		Cache:            cache,
		RetrieverVersion: "pat-test-v1",
	})
	if err != nil {
		t.Fatalf("authorized.New: %v", err)
	}
	docMgr, err := authorized.NewDocumentManager(authorized.DocumentManagerOptions{
		Control:              ctrl,
		Objects:              obj,
		Authorizer:           fga,
		TupleWriter:          fga,
		StoreID:              testStoreID,
		AuthorizationModelID: testModelID,
		Scope:                scope,
	})
	if err != nil {
		t.Fatalf("NewDocumentManager: %v", err)
	}
	permMgr, err := authorized.NewPermissionManager(authorized.PermissionManagerOptions{
		Control:              ctrl,
		Authorizer:           fga,
		TupleWriter:          fga,
		StoreID:              testStoreID,
		AuthorizationModelID: testModelID,
		Scope:                scope,
	})
	if err != nil {
		t.Fatalf("NewPermissionManager: %v", err)
	}
	scopeMgr, err := gateway.NewScopeManager(ctx, gateway.ScopeManagerOptions{
		StoreID:              testStoreID,
		AuthorizationModelID: testModelID,
		BackendName:          "hybrid",
		Cache:                cache,
		ScopeProvider:        loader,
		AutoSyncScope:        true,
	})
	if err != nil {
		t.Fatalf("NewScopeManager: %v", err)
	}
	return &gateway.KBRuntime{
		KBID:        scope.KnowledgeBaseID,
		TenantID:    scope.TenantID,
		OrgID:       scope.OrganizationID,
		Service:     svc,
		Scope:       scopeMgr,
		Documents:   docMgr,
		Permissions: permMgr,
	}
}

func TestGatewayManagedPATLifecycleScopingAndAntiEscalation(t *testing.T) {
	ctx := context.Background()
	ctrl := controlstore.NewMemoryStore()
	defer func() { _ = ctrl.Close() }()
	obj, err := objectstore.NewLocalStore(objectstore.LocalConfig{RootDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	fga, err := authz.NewLocalAuthorizer(testModelID, nil)
	if err != nil {
		t.Fatal(err)
	}

	engScope := controlstore.Scope{TenantID: "acme", KnowledgeBaseID: "EngKB", OrganizationID: "acme"}
	salesScope := controlstore.Scope{TenantID: "acme", KnowledgeBaseID: "SalesKB", OrganizationID: "acme"}
	engRT := buildTestKBRuntime(t, ctrl, obj, fga, engScope)
	salesRT := buildTestKBRuntime(t, ctrl, obj, fga, salesScope)

	// Seed one document in each KB.
	if _, err := engRT.Documents.PutDocument(ctx, "alice", authorized.PutDocumentRequest{
		Path: "eng/spec.md", Content: "# Eng Spec\n\nSecret architecture notes.\n",
	}); err != nil {
		t.Fatalf("seed eng doc: %v", err)
	}
	if _, err := salesRT.Documents.PutDocument(ctx, "alice", authorized.PutDocumentRequest{
		Path: "sales/playbook.md", Content: "# Sales Playbook\n\nEnterprise closing guide.\n",
	}); err != nil {
		t.Fatalf("seed sales doc: %v", err)
	}
	_ = engRT.Scope.SyncNow(ctx)
	_ = salesRT.Scope.SyncNow(ctx)

	resolver := &multiKBTestResolver{
		defaultKB: "EngKB",
		runtimes:  map[string]*gateway.KBRuntime{"EngKB": engRT, "SalesKB": salesRT},
	}

	var nowMu sync.Mutex
	currentNow := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return currentNow
	}

	tokenStore := &testControlTokenAdapter{store: ctrl, tenantID: "acme"}
	patAuth, err := gateway.NewPATAuthenticator(tokenStore, protocol.ConsistencyHigherConsistency, nowFn)
	if err != nil {
		t.Fatal(err)
	}
	jwtSecret := []byte("0123456789abcdef0123456789abcdef")
	jwtAuth, err := gateway.NewHS256JWTAuthenticator(gateway.HS256Config{
		Secret: jwtSecret,
		Now:    nowFn,
	})
	if err != nil {
		t.Fatal(err)
	}
	compAuth, err := gateway.NewCompositeAuthenticator(patAuth, jwtAuth)
	if err != nil {
		t.Fatal(err)
	}

	var auditBuf bytes.Buffer
	handler, err := gateway.NewHTTPHandler(gateway.ServerConfig{
		Service:          engRT.Service,
		Scope:            engRT.Scope,
		Documents:        engRT.Documents,
		Permissions:      engRT.Permissions,
		KBResolver:       resolver,
		TokenStore:       tokenStore,
		Authenticator:    compAuth,
		AdminToken:       "super-admin-token",
		AdminAuditWriter: &auditBuf,
		AdminAuditNow:    nowFn,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(handler)
	defer srv.Close()

	doJSON := func(method, path, bearer string, body any) (int, []byte) {
		t.Helper()
		var rdr *bytes.Reader
		if body != nil {
			b, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			rdr = bytes.NewReader(b)
		} else {
			rdr = bytes.NewReader(nil)
		}
		req, err := http.NewRequest(method, srv.URL+path, rdr)
		if err != nil {
			t.Fatal(err)
		}
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(resp.Body)
		return resp.StatusCode, buf.Bytes()
	}

	// 1. Admin creates a read-only, SalesKB-scoped PAT for alice.
	status, raw := doJSON(http.MethodPost, "/v1/tokens", "super-admin-token", map[string]any{
		"name":         "fx-sales-ro",
		"principal_id": "alice",
		"read_only":    true,
		"allowed_kbs":  []string{"SalesKB"},
		"agent_id":     "fx",
		"ttl_seconds":  3600,
	})
	if status != http.StatusCreated {
		t.Fatalf("admin create PAT status=%d body=%s", status, raw)
	}
	var createdRO gateway.CreateAccessTokenResponse
	if err := json.Unmarshal(raw, &createdRO); err != nil {
		t.Fatalf("decode createdRO: %v", err)
	}
	if !strings.HasPrefix(createdRO.Token, gateway.AccessTokenPrefix) || !createdRO.AccessToken.ReadOnly || createdRO.AccessToken.Status != "active" {
		t.Fatalf("unexpected createdRO: %+v", createdRO)
	}

	// 2. GET /v1/tokens never leaks secret_hash or raw token.
	status, listRaw := doJSON(http.MethodGet, "/v1/tokens", "super-admin-token", nil)
	if status != http.StatusOK {
		t.Fatalf("admin list tokens status=%d body=%s", status, listRaw)
	}
	if strings.Contains(string(listRaw), createdRO.Token) || strings.Contains(string(listRaw), "secret_hash") {
		t.Fatalf("list tokens leaked secret material: %s", listRaw)
	}

	// 3. Scoped ReadOnly PAT: /v1/kbs shows only SalesKB; /v1/documents without kb auto-defaults to SalesKB; EngKB is hidden.
	status, kbsRaw := doJSON(http.MethodGet, "/v1/kbs", createdRO.Token, nil)
	if status != http.StatusOK {
		t.Fatalf("GET /v1/kbs with scoped PAT status=%d body=%s", status, kbsRaw)
	}
	var kbRes gateway.ListKBsResult
	if err := json.Unmarshal(kbsRaw, &kbRes); err != nil {
		t.Fatal(err)
	}
	if kbRes.DefaultKB != "SalesKB" || len(kbRes.KnowledgeBases) != 1 || kbRes.KnowledgeBases[0].KBID != "SalesKB" {
		t.Fatalf("scoped PAT /v1/kbs = %+v, want only SalesKB", kbRes)
	}

	status, docsRaw := doJSON(http.MethodGet, "/v1/documents", createdRO.Token, nil)
	if status != http.StatusOK || !strings.Contains(string(docsRaw), "sales/playbook.md") || strings.Contains(string(docsRaw), "eng/spec.md") {
		t.Fatalf("scoped PAT GET /v1/documents status=%d body=%s", status, docsRaw)
	}
	status, _ = doJSON(http.MethodGet, "/v1/documents?kb=EngKB", createdRO.Token, nil)
	if status != http.StatusNotFound {
		t.Fatalf("scoped PAT cross-KB GET status=%d, want 404", status)
	}

	// 4. ReadOnly PAT blocks HTTP writes (403 read_only) AND token self-mint/revoke (403 read_only).
	status, _ = doJSON(http.MethodPut, "/v1/documents/sales/new.md", createdRO.Token, map[string]any{"content": "# New\n"})
	if status != http.StatusForbidden {
		t.Fatalf("read-only PAT PUT doc status=%d, want 403", status)
	}
	status, _ = doJSON(http.MethodPost, "/v1/tokens", createdRO.Token, map[string]any{"name": "escalate", "read_only": false})
	if status != http.StatusForbidden {
		t.Fatalf("read-only PAT POST /v1/tokens status=%d, want 403", status)
	}
	status, _ = doJSON(http.MethodDelete, "/v1/tokens/"+createdRO.AccessToken.TokenID, createdRO.Token, nil)
	if status != http.StatusForbidden {
		t.Fatalf("read-only PAT DELETE /v1/tokens status=%d, want 403", status)
	}

	// 5. ReadOnly + AllowedKBs enforcement on MCP tools/list & tools/call.
	status, mcpListRaw := doJSON(http.MethodPost, "/mcp", createdRO.Token, map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/list",
	})
	if status != http.StatusOK {
		t.Fatalf("MCP tools/list status=%d body=%s", status, mcpListRaw)
	}
	for _, hiddenTool := range []string{"knote_put_document", "knote_patch_document", "knote_delete_document", "knote_move_document", "knote_restore_document", "knote_update_permissions"} {
		if strings.Contains(string(mcpListRaw), hiddenTool) {
			t.Fatalf("read-only PAT tools/list exposed write tool %s: %s", hiddenTool, mcpListRaw)
		}
	}
	status, mcpPutRaw := doJSON(http.MethodPost, "/mcp", createdRO.Token, map[string]any{
		"jsonrpc": "2.0", "id": 2, "method": "tools/call",
		"params": map[string]any{
			"name":      "knote_put_document",
			"arguments": map[string]any{"path": "sales/bad.md", "content": "# Blocked\n"},
		},
	})
	if status != http.StatusOK || !strings.Contains(string(mcpPutRaw), `"isError":true`) || !strings.Contains(string(mcpPutRaw), "read-only") {
		t.Fatalf("read-only PAT MCP put expected read-only tool error, got status=%d body=%s", status, mcpPutRaw)
	}
	status, mcpCrossKBRaw := doJSON(http.MethodPost, "/mcp", createdRO.Token, map[string]any{
		"jsonrpc": "2.0", "id": 3, "method": "tools/call",
		"params": map[string]any{
			"name":      "knote_list_documents",
			"arguments": map[string]any{"kb": "EngKB"},
		},
	})
	if status != http.StatusOK || !strings.Contains(string(mcpCrossKBRaw), `"isError":true`) {
		t.Fatalf("scoped PAT MCP cross-KB list expected error, got status=%d body=%s", status, mcpCrossKBRaw)
	}

	// 6. Self-service via HS256 JWT (CompositeAuthenticator coexistence) + anti-escalation & anti-oracle revoke.
	aliceJWT, err := gateway.SignHS256Token(jwtSecret, gateway.JWTClaims{
		Subject:           "alice",
		IdentityWatermark: "jwt-alice",
		ExpiresAt:         nowFn().Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	bobJWT, err := gateway.SignHS256Token(jwtSecret, gateway.JWTClaims{
		Subject:           "bob",
		IdentityWatermark: "jwt-bob",
		ExpiresAt:         nowFn().Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	// Alice cannot mint a token for bob.
	status, _ = doJSON(http.MethodPost, "/v1/tokens", aliceJWT, map[string]any{"name": "for-bob", "principal_id": "bob"})
	if status != http.StatusForbidden {
		t.Fatalf("alice minting for bob status=%d, want 403", status)
	}
	// Alice mints a SalesKB-scoped read-write PAT for herself.
	status, raw = doJSON(http.MethodPost, "/v1/tokens", aliceJWT, map[string]any{
		"name":        "alice-sales-rw",
		"allowed_kbs": []string{"SalesKB"},
	})
	if status != http.StatusCreated {
		t.Fatalf("alice self-mint PAT status=%d body=%s", status, raw)
	}
	var aliceSalesRW gateway.CreateAccessTokenResponse
	if err := json.Unmarshal(raw, &aliceSalesRW); err != nil {
		t.Fatal(err)
	}
	// KB-scoped RW PAT cannot escalate to unscoped or EngKB PAT.
	status, _ = doJSON(http.MethodPost, "/v1/tokens", aliceSalesRW.Token, map[string]any{"name": "widen-all"})
	if status != http.StatusForbidden {
		t.Fatalf("KB-scoped PAT widening to unscoped status=%d, want 403", status)
	}
	status, _ = doJSON(http.MethodPost, "/v1/tokens", aliceSalesRW.Token, map[string]any{"name": "widen-eng", "allowed_kbs": []string{"EngKB"}})
	if status != http.StatusForbidden {
		t.Fatalf("KB-scoped PAT widening to EngKB status=%d, want 403", status)
	}
	// Bob attempting to revoke alice's token receives anti-oracle 404.
	status, _ = doJSON(http.MethodDelete, "/v1/tokens/"+aliceSalesRW.AccessToken.TokenID, bobJWT, nil)
	if status != http.StatusNotFound {
		t.Fatalf("bob revoking alice token status=%d, want 404", status)
	}

	// 7. Revoking alice's SalesKB RW PAT immediately invalidates it (zero stale window).
	status, _ = doJSON(http.MethodDelete, "/v1/tokens/"+aliceSalesRW.AccessToken.TokenID, aliceJWT, nil)
	if status != http.StatusOK {
		t.Fatalf("alice revoking own PAT status=%d, want 200", status)
	}
	status, _ = doJSON(http.MethodGet, "/v1/documents", aliceSalesRW.Token, nil)
	if status != http.StatusUnauthorized {
		t.Fatalf("revoked PAT GET /v1/documents status=%d, want 401", status)
	}

	// 8. Expiry check on createdRO (TTL=3600s).
	nowMu.Lock()
	currentNow = currentNow.Add(2 * time.Hour)
	nowMu.Unlock()
	status, _ = doJSON(http.MethodGet, "/v1/documents", createdRO.Token, nil)
	if status != http.StatusUnauthorized {
		t.Fatalf("expired PAT GET /v1/documents status=%d, want 401", status)
	}

	// 9. Admin audit trail recorded create_token without secret leakage.
	if !strings.Contains(auditBuf.String(), `"action":"create_token"`) || strings.Contains(auditBuf.String(), createdRO.Token) {
		t.Fatalf("unexpected admin audit output: %s", auditBuf.String())
	}
}
