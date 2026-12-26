package gateway_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zzqDeco/knote/internal/authz"
	"github.com/zzqDeco/knote/internal/controlstore"
	"github.com/zzqDeco/knote/internal/gateway"
	"github.com/zzqDeco/knote/internal/knowledge/authorized"
	"github.com/zzqDeco/knote/internal/knowledge/hybrid"
	"github.com/zzqDeco/knote/internal/objectstore"
	"github.com/zzqDeco/knote/internal/protocol"
)

func newOnlineFullGatewayHarness(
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
		RetrieverVersion: "online-perm-v1",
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
	permMgr, err := authorized.NewPermissionManager(authorized.PermissionManagerOptions{
		Control:              control,
		Authorizer:           fga,
		TupleWriter:          fga,
		Scope:                scope,
		StoreID:              testStoreID,
		AuthorizationModelID: testModelID,
		ReadOnly:             readOnly,
	})
	if err != nil {
		t.Fatalf("NewPermissionManager: %v", err)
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
		Permissions:   permMgr,
		ReadOnly:      readOnly,
		Authenticator: auth,
		AdminToken:    testAdminToken,
		ServerVersion: "online-perm-test-1.0",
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

func TestOnlinePermissionsMCPHTTPMultiReplicaRevocationAndAntiLockout(t *testing.T) {
	control, objects, fga, scope := setupOnlineStoresAndACL(t)
	replicaA := newOnlineFullGatewayHarness(t, control, objects, fga, scope, false)
	replicaB := newOnlineFullGatewayHarness(t, control, objects, fga, scope, false)
	roReplica := newOnlineFullGatewayHarness(t, control, objects, fga, scope, true)

	rootTok := replicaA.signToken("root")
	aliceTok := replicaA.signToken("alice")
	bobTok := replicaB.signToken("bob")

	// 1. tools/list advertises 11 tools on writable gateway and 7 tools on read-only gateway.
	_, listA := replicaA.callMCP(rootTok, "tools/list", nil)
	toolsA := listA["result"].(map[string]any)["tools"].([]any)
	if len(toolsA) != 11 {
		t.Fatalf("expected 11 MCP tools on writable gateway, got %d", len(toolsA))
	}
	_, listRO := roReplica.callMCP(rootTok, "tools/list", nil)
	toolsRO := listRO["result"].(map[string]any)["tools"].([]any)
	if len(toolsRO) != 7 {
		t.Fatalf("expected 7 MCP tools on read-only gateway, got %d", len(toolsRO))
	}

	// 2. Seed a doc under eng/ and warm bob's QueryCache on replicaB.
	resp, _ := replicaA.doHTTP(http.MethodPut, "/v1/documents/eng/roadmap.md", aliceTok, "text/markdown",
		[]byte("# Roadmap\n\nPERM_LIVE_REVOCATION_CANARY_88.\n"))
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("seed eng/roadmap.md status=%d", resp.StatusCode)
	}
	isErr, resB1, errText := replicaB.callMCPTool(bobTok, "knote_retrieve_evidence", map[string]any{
		"query": "PERM_LIVE_REVOCATION_CANARY_88",
	})
	if isErr {
		t.Fatalf("bob retrieve before restrict failed: %s", errText)
	}
	if raw, _ := json.Marshal(resB1); !strings.Contains(string(raw), "PERM_LIVE_REVOCATION_CANARY_88") {
		t.Fatalf("bob missing canary before restrict: %s", raw)
	}
	cacheEpochBefore := replicaB.cache.Epoch()

	// 3. Root restricts folder eng/ via MCP knote_update_permissions on replicaA (only alice can view).
	isErr, permRes, errText := replicaA.callMCPTool(rootTok, "knote_update_permissions", map[string]any{
		"target_type": "folder",
		"target":      "eng",
		"grants": []map[string]string{
			{"relation": "restricted", "subject": "user:*"},
		},
	})
	if isErr || permRes["restricted"] != true {
		t.Fatalf("root restrict eng/ via MCP = (isErr=%v, res=%+v, text=%q)", isErr, permRes, errText)
	}

	// 4. ReplicaB automatically detects ACLWatermark advance, rotates QueryCache, and DENIES bob!
	isErr, _, _ = replicaB.callMCPTool(bobTok, "knote_retrieve_evidence", map[string]any{
		"query": "PERM_LIVE_REVOCATION_CANARY_88",
	})
	if !isErr {
		t.Fatalf("expected bob denied on replicaB immediately after eng/ restricted")
	}
	if replicaB.cache.Epoch() <= cacheEpochBefore {
		t.Fatalf("expected replicaB cache epoch to advance on ACL change: before=%d after=%d", cacheEpochBefore, replicaB.cache.Epoch())
	}

	// 5. Grant bob direct document viewer via HTTP POST /v1/permissions -> bob regains access!
	resp, body := replicaA.doHTTP(http.MethodPost, "/v1/permissions", rootTok, "application/json",
		[]byte(`{"target_type":"document","target":"eng/roadmap.md","grants":[{"relation":"viewer","subject":"user:bob"}]}`))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("HTTP POST /v1/permissions grant status=%d body=%s", resp.StatusCode, body)
	}
	isErr, _, errText = replicaB.callMCPTool(bobTok, "knote_retrieve_evidence", map[string]any{
		"query": "PERM_LIVE_REVOCATION_CANARY_88",
	})
	if isErr {
		t.Fatalf("bob should regain access after direct document viewer grant: %s", errText)
	}

	// 6. HTTP GET /v1/permissions returns grants for root, 403 for unauthorized bob.
	resp, body = replicaA.doHTTP(http.MethodGet, "/v1/permissions?target_type=document&target=eng/roadmap.md", rootTok, "", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "user:bob") {
		t.Fatalf("root GET /v1/permissions = (%d, %s)", resp.StatusCode, body)
	}
	resp, _ = replicaA.doHTTP(http.MethodGet, "/v1/permissions?target_type=document&target=eng/roadmap.md", bobTok, "", nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("bob GET /v1/permissions status = %d, want 403", resp.StatusCode)
	}

	// 7. Anti-lockout: HTTP POST removing last org admin returns 409 Conflict for root, 403 for bob.
	resp, _ = replicaA.doHTTP(http.MethodPost, "/v1/permissions", bobTok, "application/json",
		[]byte(`{"target_type":"organization","revokes":[{"relation":"admin","subject":"user:root"}]}`))
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("bob revoke last org admin status = %d, want 403", resp.StatusCode)
	}
	resp, _ = replicaA.doHTTP(http.MethodPost, "/v1/permissions", rootTok, "application/json",
		[]byte(`{"target_type":"organization","revokes":[{"relation":"admin","subject":"user:root"}]}`))
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("root revoke last org admin status = %d, want 409", resp.StatusCode)
	}

	// 8. Read-only replica allows GET /v1/permissions & knote_get_permissions, rejects mutations.
	resp, _ = roReplica.doHTTP(http.MethodGet, "/v1/permissions?target_type=organization", rootTok, "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("ro GET /v1/permissions status = %d, want 200", resp.StatusCode)
	}
	resp, _ = roReplica.doHTTP(http.MethodPost, "/v1/permissions", rootTok, "application/json",
		[]byte(`{"target_type":"organization","grants":[{"relation":"admin","subject":"user:alice"}]}`))
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("ro POST /v1/permissions status = %d, want 403", resp.StatusCode)
	}
	isErr, _, text := roReplica.callMCPTool(rootTok, "knote_update_permissions", map[string]any{
		"target_type": "organization",
		"grants":      []map[string]string{{"relation": "admin", "subject": "user:alice"}},
	})
	if !isErr || !strings.Contains(text, "read-only") {
		t.Fatalf("ro MCP knote_update_permissions = (isErr=%v, text=%q), want read-only", isErr, text)
	}

	// 9. Metrics endpoint attributes /v1/permissions & knote_update_permissions with closed cardinality.
	resp, mBody := replicaA.doHTTP(http.MethodGet, "/metrics", "", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/metrics status = %d", resp.StatusCode)
	}
	mText := string(mBody)
	if !strings.Contains(mText, `route="/v1/permissions"`) || !strings.Contains(mText, `tool="knote_update_permissions"`) {
		t.Fatalf("missing permission metrics labels:\n%s", mText)
	}
}
