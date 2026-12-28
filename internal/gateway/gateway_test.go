package gateway_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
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

const (
	testStoreID     = "01GXSA8YR785C4FYS3C0RTG7B1"
	testModelID     = "01GAHCE4YVKPQEKZQHT2R89MQV"
	testAdminToken  = "knote-admin-secret-token-value"
	testJWTSecret   = "knote-test-hmac-secret-at-least-32-bytes"
	aliceCanaryText = "CANARY_ALICE_PROJECT_OMEGA_9911"
)

type gatewayTestHarness struct {
	t           *testing.T
	scopeCfg    controlstore.Scope
	control     controlstore.Store
	objects     objectstore.Store
	authorizer  *authz.LocalAuthorizer
	service     *authorized.Service
	scope       *gateway.ScopeManager
	server      *httptest.Server
	mcpHandler  *gateway.MCPHandler
	docAliceID  protocol.ResourceID
	docSharedID protocol.ResourceID
}

func (h *gatewayTestHarness) upsertDoc(path, content string) controlstore.MutationResult {
	h.t.Helper()
	ctx := context.Background()
	info, err := objectstore.PutBytes(ctx, h.objects, objectstore.NamespaceBlobs, []byte(content))
	if err != nil {
		h.t.Fatalf("objectstore.PutBytes(%s): %v", path, err)
	}
	res, err := h.control.UpsertDocument(ctx, controlstore.UpsertDocumentRequest{
		Scope:         h.scopeCfg,
		Path:          path,
		RawMarkdown:   content,
		ContentDigest: info.Digest,
		UpdatedBy:     "alice",
	})
	if err != nil {
		h.t.Fatalf("control.UpsertDocument(%s): %v", path, err)
	}
	for {
		n, err := controlstore.DrainFGAOutbox(ctx, h.control, testStoreID, testModelID, h.authorizer, 128)
		if err != nil {
			h.t.Fatalf("DrainFGAOutbox: %v", err)
		}
		if n == 0 {
			break
		}
	}
	return res
}

func newGatewayTestHarness(t *testing.T) *gatewayTestHarness {
	t.Helper()
	ctx := context.Background()
	scopeCfg := controlstore.Scope{
		TenantID:        "tenant-gw",
		KnowledgeBaseID: "KnoteKB",
		OrganizationID:  "acme",
	}
	control := controlstore.NewMemoryStore()
	objects, err := objectstore.NewLocalStore(objectstore.LocalConfig{RootDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	authorizer, err := authz.NewLocalAuthorizer(testModelID, nil)
	if err != nil {
		t.Fatalf("NewLocalAuthorizer: %v", err)
	}
	if _, err := control.EnsureKnowledgeBase(ctx, scopeCfg); err != nil {
		t.Fatal(err)
	}
	if _, _, err := control.ApplyACLMutation(ctx, controlstore.ACLMutationRequest{
		Scope: scopeCfg,
		Actor: "bootstrap",
		Writes: []controlstore.ACLGrant{
			{ObjectRef: "organization:acme", Relation: authz.RelationAdmin, SubjectRef: "user:root"},
			{ObjectRef: "organization:acme", Relation: authz.RelationMember, SubjectRef: "user:root"},
			{ObjectRef: "organization:acme", Relation: authz.RelationMember, SubjectRef: "user:alice"},
			{ObjectRef: "organization:acme", Relation: authz.RelationMember, SubjectRef: "user:bob"},
		},
		PreventEmptyOrgAdmin: true,
	}); err != nil {
		t.Fatal(err)
	}

	h := &gatewayTestHarness{
		t:          t,
		scopeCfg:   scopeCfg,
		control:    control,
		objects:    objects,
		authorizer: authorizer,
	}
	aliceRes := h.upsertDoc("alice-only.md", "# Alice Secret Plan\n\n"+aliceCanaryText+" uses OpenFGA strict enforcement.\n")
	sharedRes := h.upsertDoc("shared-guide.md", "# Team Handbook\n\nAll engineers use enterprise permissioned hybrid retrieval.\n")
	h.docAliceID = aliceRes.Document.DocID
	h.docSharedID = sharedRes.Document.DocID

	if _, _, err := control.ApplyACLMutation(ctx, controlstore.ACLMutationRequest{
		Scope: scopeCfg,
		Actor: "bootstrap",
		Writes: []controlstore.ACLGrant{
			{ObjectRef: aliceRes.Document.AuthzObject, Relation: authz.RelationViewer, SubjectRef: "user:alice"},
			{ObjectRef: sharedRes.Document.AuthzObject, Relation: authz.RelationViewer, SubjectRef: "user:alice"},
			{ObjectRef: sharedRes.Document.AuthzObject, Relation: authz.RelationViewer, SubjectRef: "user:bob"},
		},
		PreventEmptyOrgAdmin: true,
	}); err != nil {
		t.Fatal(err)
	}
	for {
		n, err := controlstore.DrainFGAOutbox(ctx, control, testStoreID, testModelID, authorizer, 128)
		if err != nil {
			t.Fatal(err)
		}
		if n == 0 {
			break
		}
	}

	loader, err := authorized.NewCatalogEvidenceLoader(authorized.CatalogEvidenceLoaderOptions{
		Control:         control,
		Objects:         objects,
		TenantID:        scopeCfg.TenantID,
		KnowledgeBaseID: scopeCfg.KnowledgeBaseID,
	})
	if err != nil {
		t.Fatal(err)
	}
	cache, err := authorized.NewQueryCache(64)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := hybrid.NewCatalogEngine(hybrid.CatalogOptions{
		Store:           control,
		TenantID:        scopeCfg.TenantID,
		KnowledgeBaseID: scopeCfg.KnowledgeBaseID,
	})
	if err != nil {
		t.Fatal(err)
	}
	authSvc, err := authorized.New(authorized.Options{
		Backend:          engine,
		Authorizer:       authorizer,
		Loader:           loader,
		Cache:            cache,
		RetrieverVersion: "hybrid-v1",
		RetrieveLimit:    20,
		EvidenceLimit:    8,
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
	})
	if err != nil {
		t.Fatal(err)
	}

	scopeMgr, err := gateway.NewScopeManager(ctx, gateway.ScopeManagerOptions{
		StoreID:              testStoreID,
		AuthorizationModelID: testModelID,
		BackendName:          hybrid.Mode,
		Cache:                cache,
		ScopeProvider:        loader,
	})
	if err != nil {
		t.Fatal(err)
	}

	auth, err := gateway.NewHS256JWTAuthenticator(gateway.HS256Config{
		Secret:   []byte(testJWTSecret),
		Issuer:   "https://auth.example.internal",
		Audience: "knote-mcp",
	})
	if err != nil {
		t.Fatal(err)
	}

	handler, err := gateway.NewHTTPHandler(gateway.ServerConfig{
		Service:        authSvc,
		Scope:          scopeMgr,
		Authenticator:  auth,
		AdminToken:     testAdminToken,
		AllowedOrigins: []string{"https://app.example.internal"},
		ServerVersion:  "test-1.0",
	})
	if err != nil {
		t.Fatal(err)
	}
	mcpHandler, err := gateway.NewMCPHandler(authSvc, scopeMgr, "test-1.0")
	if err != nil {
		t.Fatal(err)
	}

	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)

	h.service = authSvc
	h.scope = scopeMgr
	h.server = server
	h.mcpHandler = mcpHandler
	return h
}

func (h *gatewayTestHarness) signToken(subject, watermark string, opts ...func(*gateway.JWTClaims)) string {
	h.t.Helper()
	claims := gateway.JWTClaims{
		Subject:           subject,
		IdentityWatermark: watermark,
		Issuer:            "https://auth.example.internal",
		Audience:          gateway.Audience{"knote-mcp"},
		ExpiresAt:         time.Now().Add(time.Hour).Unix(),
	}
	for _, opt := range opts {
		opt(&claims)
	}
	token, err := gateway.SignHS256Token([]byte(testJWTSecret), claims)
	if err != nil {
		h.t.Fatalf("SignHS256Token: %v", err)
	}
	return token
}

func (h *gatewayTestHarness) postMCP(token string, body any, headers ...[2]string) (*http.Response, []byte) {
	h.t.Helper()
	var payload []byte
	switch v := body.(type) {
	case string:
		payload = []byte(v)
	default:
		var err error
		payload, err = json.Marshal(v)
		if err != nil {
			h.t.Fatal(err)
		}
	}
	req, err := http.NewRequest(http.MethodPost, h.server.URL+"/mcp", bytes.NewReader(payload))
	if err != nil {
		h.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for _, kv := range headers {
		req.Header.Set(kv[0], kv[1])
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(resp.Body); err != nil {
		h.t.Fatal(err)
	}
	return resp, buf.Bytes()
}

func (h *gatewayTestHarness) callTool(token, name string, args any) (map[string]any, *struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}) {
	h.t.Helper()
	resp, raw := h.postMCP(token, map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      name,
			"arguments": args,
		},
	})
	if resp.StatusCode != http.StatusOK {
		h.t.Fatalf("POST /mcp status=%d body=%s", resp.StatusCode, raw)
	}
	var rpc struct {
		Result map[string]any `json:"result"`
		Error  *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(raw, &rpc); err != nil {
		h.t.Fatalf("decode RPC response: %v (raw=%s)", err, raw)
	}
	return rpc.Result, rpc.Error
}

func TestGatewayAuthAndOriginEnforcementFailClosed(t *testing.T) {
	h := newGatewayTestHarness(t)

	// Missing Bearer token -> 401 with WWW-Authenticate and generic error body.
	resp, raw := h.postMCP("", map[string]any{"jsonrpc": "2.0", "id": 1, "method": "ping"})
	if resp.StatusCode != http.StatusUnauthorized || resp.Header.Get("WWW-Authenticate") != "Bearer" {
		t.Fatalf("missing token status=%d www-auth=%q", resp.StatusCode, resp.Header.Get("WWW-Authenticate"))
	}
	if strings.Contains(string(raw), "secret") || strings.Contains(string(raw), "exp") {
		t.Fatalf("401 leaked internal detail: %s", raw)
	}

	// Health check is public and content-free.
	healthResp, err := http.Get(h.server.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	healthResp.Body.Close()
	if healthResp.StatusCode != http.StatusOK {
		t.Fatalf("/healthz status=%d", healthResp.StatusCode)
	}

	// Untrusted Origin -> 403 even before body/auth.
	validAlice := h.signToken("alice", "wm_alice")
	resp, _ = h.postMCP(validAlice, map[string]any{"jsonrpc": "2.0", "id": 1, "method": "ping"}, [2]string{"Origin", "https://evil.example"})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("untrusted origin status=%d, want 403", resp.StatusCode)
	}
	resp, _ = h.postMCP(validAlice, map[string]any{"jsonrpc": "2.0", "id": 1, "method": "ping"}, [2]string{"Origin", "https://app.example.internal"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("allowed origin status=%d, want 200", resp.StatusCode)
	}

	// Bad JWT variants -> all 401.
	badSig, err := gateway.SignHS256Token([]byte("different-wrong-secret-0123456789"), gateway.JWTClaims{
		Subject: "alice", IdentityWatermark: "wm_alice", Issuer: "https://auth.example.internal",
		Audience: gateway.Audience{"knote-mcp"}, ExpiresAt: time.Now().Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	algNoneHeader := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	algNonePayload := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"sub":"alice","identity_watermark":"wm_alice","iss":"https://auth.example.internal","aud":"knote-mcp","exp":%d}`, time.Now().Add(time.Hour).Unix())))
	algNone := algNoneHeader + "." + algNonePayload + ".sig"

	expired := h.signToken("alice", "wm_alice", func(c *gateway.JWTClaims) {
		c.ExpiresAt = time.Now().Add(-5 * time.Minute).Unix()
	})
	notBefore := h.signToken("alice", "wm_alice", func(c *gateway.JWTClaims) {
		c.NotBefore = time.Now().Add(10 * time.Minute).Unix()
	})
	wrongIss := h.signToken("alice", "wm_alice", func(c *gateway.JWTClaims) {
		c.Issuer = "https://wrong.issuer"
	})
	wrongAud := h.signToken("alice", "wm_alice", func(c *gateway.JWTClaims) {
		c.Audience = gateway.Audience{"other-aud"}
	})
	wildcardSub := h.signToken("*", "wm_alice")

	for name, tok := range map[string]string{
		"bad_sig":  badSig,
		"alg_none": algNone,
		"expired":  expired,
		"nbf":      notBefore,
		"issuer":   wrongIss,
		"audience": wrongAud,
		"wildcard": wildcardSub,
	} {
		r, _ := h.postMCP(tok, map[string]any{"jsonrpc": "2.0", "id": 1, "method": "ping"})
		if r.StatusCode != http.StatusUnauthorized {
			t.Fatalf("%s token status=%d, want 401", name, r.StatusCode)
		}
	}
}

func TestGatewayRejectsSmuggledPrincipalInToolArguments(t *testing.T) {
	h := newGatewayTestHarness(t)
	bobToken := h.signToken("bob", "wm_bob")

	// Attempt to smuggle principal_id inside knote_retrieve_evidence arguments.
	res, rpcErr := h.callTool(bobToken, "knote_retrieve_evidence", map[string]any{
		"query":        "hybrid retrieval",
		"principal_id": "alice",
	})
	if rpcErr == nil || rpcErr.Code != -32602 {
		t.Fatalf("expected JSON-RPC -32602 for smuggled field, got res=%+v err=%+v", res, rpcErr)
	}
}

func TestGatewayMultiUserConcurrencyAndCitationIsolation(t *testing.T) {
	h := newGatewayTestHarness(t)
	aliceToken := h.signToken("alice", "wm_alice")
	bobToken := h.signToken("bob", "wm_bob")

	var wg sync.WaitGroup
	errs := make(chan error, 12)
	for i := 0; i < 4; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			res, rpcErr := h.callTool(aliceToken, "knote_retrieve_evidence", map[string]any{
				"query":         aliceCanaryText,
				"include_paths": true,
			})
			if rpcErr != nil {
				errs <- fmt.Errorf("alice rpcErr: %+v", rpcErr)
				return
			}
			if res["isError"] == true {
				errs <- fmt.Errorf("alice got tool error: %+v", res)
				return
			}
			sc := res["structuredContent"].(map[string]any)
			if sc["mode"] != "evidence_only" {
				errs <- fmt.Errorf("unexpected mode: %v", sc["mode"])
			}
		}()
		go func() {
			defer wg.Done()
			res, rpcErr := h.callTool(bobToken, "knote_retrieve_evidence", map[string]any{
				"query": aliceCanaryText,
			})
			if rpcErr != nil {
				errs <- fmt.Errorf("bob rpcErr: %+v", rpcErr)
				return
			}
			rawRes, _ := json.Marshal(res)
			if strings.Contains(string(rawRes), aliceCanaryText) {
				errs <- fmt.Errorf("bob saw canary text: %s", rawRes)
				return
			}
			// Bob may get zero matching evidence on the canary query (fail-closed anti-oracle)
			// or only shared guide; check isError uses generic anti-oracle text if true.
			if res["isError"] == true {
				content := res["content"].([]any)[0].(map[string]any)["text"].(string)
				if content != authorized.ErrProtectedContentUnavailable.Error() {
					errs <- fmt.Errorf("bob error leaked details: %q", content)
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}

	// Alice retrieves evidence package and opens citation; bob trying to replay alice's package fails closed.
	aliceRes, rpcErr := h.callTool(aliceToken, "knote_retrieve_evidence", map[string]any{"query": aliceCanaryText})
	if rpcErr != nil || aliceRes["isError"] == true {
		t.Fatalf("alice retrieve failed: res=%+v err=%+v", aliceRes, rpcErr)
	}
	sc := aliceRes["structuredContent"].(map[string]any)
	pkg := sc["evidence_package"].(map[string]any)
	items := pkg["items"].([]any)
	firstCitation := items[0].(map[string]any)["citation"].(map[string]any)["handle"].(string)

	openRes, rpcErr := h.callTool(aliceToken, "knote_open_citation", map[string]any{
		"evidence_package": pkg,
		"citation_handle":  firstCitation,
	})
	if rpcErr != nil || openRes["isError"] == true {
		t.Fatalf("alice open citation failed: res=%+v err=%+v", openRes, rpcErr)
	}

	bobOpenRes, rpcErr := h.callTool(bobToken, "knote_open_citation", map[string]any{
		"evidence_package": pkg,
		"citation_handle":  firstCitation,
	})
	if rpcErr != nil || bobOpenRes["isError"] != true {
		t.Fatalf("bob opening alice citation should fail closed: res=%+v err=%+v", bobOpenRes, rpcErr)
	}
	bobErrText := bobOpenRes["content"].([]any)[0].(map[string]any)["text"].(string)
	if bobErrText != authorized.ErrCitationUnavailable.Error() {
		t.Fatalf("bob citation error = %q, want anti-oracle %q", bobErrText, authorized.ErrCitationUnavailable.Error())
	}
}

func TestGatewayLiveRevocationAndBundleRefresh(t *testing.T) {
	h := newGatewayTestHarness(t)
	aliceToken := h.signToken("alice", "wm_alice")
	bobToken := h.signToken("bob", "wm_bob")

	// Warm alice cache first.
	warmRes, _ := h.callTool(aliceToken, "knote_retrieve_evidence", map[string]any{"query": aliceCanaryText})
	if warmRes["isError"] == true {
		t.Fatalf("warm retrieve failed: %+v", warmRes)
	}
	warmPkg := warmRes["structuredContent"].(map[string]any)["evidence_package"].(map[string]any)
	warmCitation := warmPkg["items"].([]any)[0].(map[string]any)["citation"].(map[string]any)["handle"].(string)

	// Revoke alice's tuple in authorizer and call POST /v1/admin/revoke (retire: false).
	if err := h.authorizer.RemoveTuple(authz.Tuple{
		User: "user:alice", Relation: authz.RelationViewer, Object: "document:" + string(h.docAliceID),
	}); err != nil {
		t.Fatal(err)
	}

	// Missing admin bearer -> 401.
	unauthRevoke, err := http.Post(h.server.URL+"/v1/admin/revoke", "application/json",
		strings.NewReader(fmt.Sprintf(`{"resource_ids":[%q]}`, h.docAliceID)))
	if err != nil {
		t.Fatal(err)
	}
	unauthRevoke.Body.Close()
	if unauthRevoke.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated admin revoke status=%d, want 401", unauthRevoke.StatusCode)
	}

	revReq, _ := http.NewRequest(http.MethodPost, h.server.URL+"/v1/admin/revoke",
		strings.NewReader(fmt.Sprintf(`{"resource_ids":[%q]}`, h.docAliceID)))
	revReq.Header.Set("Authorization", "Bearer "+testAdminToken)
	revReq.Header.Set("Content-Type", "application/json")
	revResp, err := http.DefaultClient.Do(revReq)
	if err != nil {
		t.Fatal(err)
	}
	revResp.Body.Close()
	if revResp.StatusCode != http.StatusOK {
		t.Fatalf("admin revoke status=%d", revResp.StatusCode)
	}

	// Alice is now denied on both retrieve and prior citation, while bob still reads shared-guide.md!
	aliceDenied, _ := h.callTool(aliceToken, "knote_retrieve_evidence", map[string]any{"query": aliceCanaryText})
	if aliceDenied["isError"] != true {
		t.Fatalf("alice retrieve after revoke should fail closed: %+v", aliceDenied)
	}
	aliceCitDenied, _ := h.callTool(aliceToken, "knote_open_citation", map[string]any{
		"evidence_package": warmPkg,
		"citation_handle":  warmCitation,
	})
	if aliceCitDenied["isError"] != true {
		t.Fatalf("alice citation after revoke should fail closed: %+v", aliceCitDenied)
	}
	bobShared, _ := h.callTool(bobToken, "knote_retrieve_evidence", map[string]any{"query": "hybrid retrieval"})
	if bobShared["isError"] == true {
		t.Fatalf("bob shared retrieve after alice revoke should succeed: %+v", bobShared)
	}

	// Emergency global retirement (retire: true) blocks shared doc globally for bob too!
	retireReq, _ := http.NewRequest(http.MethodPost, h.server.URL+"/v1/admin/revoke",
		strings.NewReader(fmt.Sprintf(`{"resource_ids":[%q],"retire":true}`, h.docSharedID)))
	retireReq.Header.Set("Authorization", "Bearer "+testAdminToken)
	retireReq.Header.Set("Content-Type", "application/json")
	retireResp, err := http.DefaultClient.Do(retireReq)
	if err != nil {
		t.Fatal(err)
	}
	retireResp.Body.Close()
	if retireResp.StatusCode != http.StatusOK {
		t.Fatalf("admin retire status=%d", retireResp.StatusCode)
	}

	// Notice chunks of docShared carry docShared as AuthorizationResourceID, so FinishRequest
	// blocks any evidence referencing docShared globally!
	bobRetired, _ := h.callTool(bobToken, "knote_retrieve_evidence", map[string]any{"query": "hybrid retrieval"})
	if bobRetired["isError"] != true {
		t.Fatalf("bob retrieve after global retirement should fail closed: %+v", bobRetired)
	}

	// Update shared-guide.md in controlstore + objectstore without restarting server.
	resV2 := h.upsertDoc("shared-guide.md",
		"# Team Handbook v2\n\nAll engineers use enterprise permissioned hybrid retrieval and HOTRELOAD_TOKEN_V2.\n")
	projV2 := resV2.Watermark.ProjectionVersion()

	// Before /v1/admin/refresh, scope drift causes knote_scope_status to fail closed!
	beforeRefresh, _ := h.callTool(aliceToken, "knote_scope_status", map[string]any{})
	if beforeRefresh["isError"] != true {
		t.Fatalf("expected drifted catalog before refresh to fail closed, got %+v", beforeRefresh)
	}

	refreshReq, _ := http.NewRequest(http.MethodPost, h.server.URL+"/v1/admin/refresh", nil)
	refreshReq.Header.Set("Authorization", "Bearer "+testAdminToken)
	refreshResp, err := http.DefaultClient.Do(refreshReq)
	if err != nil {
		t.Fatal(err)
	}
	var refreshStatus gateway.ScopeStatus
	if err := json.NewDecoder(refreshResp.Body).Decode(&refreshStatus); err != nil {
		refreshResp.Body.Close()
		t.Fatal(err)
	}
	refreshResp.Body.Close()
	if refreshResp.StatusCode != http.StatusOK || !refreshStatus.ScopeInSync || refreshStatus.ProjectionVersion != projV2 {
		t.Fatalf("refresh status=%+v http=%d want projection=%s", refreshStatus, refreshResp.StatusCode, projV2)
	}

	afterRefresh, _ := h.callTool(aliceToken, "knote_scope_status", map[string]any{})
	if afterRefresh["isError"] == true {
		t.Fatalf("knote_scope_status after refresh failed: %+v", afterRefresh)
	}
	statusContent := afterRefresh["structuredContent"].(map[string]any)
	if statusContent["projection_version"] != projV2 {
		t.Fatalf("projection_version = %v, want %s", statusContent["projection_version"], projV2)
	}
}

func TestGatewayStdioMCPProtocolFlow(t *testing.T) {
	h := newGatewayTestHarness(t)
	claims := gateway.PrincipalClaims{
		PrincipalID:       "alice",
		IdentityWatermark: "wm_alice_stdio",
		SessionID:         "sess_stdio_1",
		Consistency:       protocol.ConsistencyHigherConsistency,
	}

	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test-client","version":"1.0"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"knote_retrieve_evidence","arguments":{"query":"OpenFGA strict enforcement"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"knote_scope_status","arguments":{}}}`,
	}, "\n") + "\n"

	var output bytes.Buffer
	if err := h.mcpHandler.ServeStdio(context.Background(), strings.NewReader(input), &output, claims); err != nil {
		t.Fatalf("ServeStdio: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(output.String()), "\n")
	if len(lines) != 4 {
		t.Fatalf("expected 4 stdio responses (notification skipped), got %d:\n%s", len(lines), output.String())
	}

	var initResp struct {
		Result struct {
			ProtocolVersion string `json:"protocolVersion"`
			ServerInfo      struct {
				Name string `json:"name"`
			} `json:"serverInfo"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(lines[0]), &initResp); err != nil {
		t.Fatal(err)
	}
	if initResp.Result.ProtocolVersion != gateway.MCPProtocolVersion || initResp.Result.ServerInfo.Name != "knote" {
		t.Fatalf("unexpected initialize response: %+v", initResp)
	}

	var listResp struct {
		Result struct {
			Tools []struct {
				Name string `json:"name"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(lines[1]), &listResp); err != nil {
		t.Fatal(err)
	}
	if len(listResp.Result.Tools) != 3 {
		t.Fatalf("expected 3 MCP tools, got %+v", listResp.Result.Tools)
	}

	var retrieveResp struct {
		Result struct {
			IsError           bool `json:"isError"`
			StructuredContent struct {
				Mode string `json:"mode"`
			} `json:"structuredContent"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(lines[2]), &retrieveResp); err != nil {
		t.Fatal(err)
	}
	if retrieveResp.Result.IsError || retrieveResp.Result.StructuredContent.Mode != "evidence_only" {
		t.Fatalf("unexpected stdio retrieve result: %+v", retrieveResp)
	}
}

func TestGatewayBodyOnlyQueryDeliversSupportingEvidenceAndProtectsChunkCitation(t *testing.T) {
	h := newGatewayTestHarness(t)
	aliceToken := h.signToken("alice", "wm_alice")
	bobToken := h.signToken("bob", "wm_bob")

	res, rpcErr := h.callTool(aliceToken, "knote_retrieve_evidence", map[string]any{
		"query":         "OpenFGA strict enforcement",
		"include_paths": true,
	})
	if rpcErr != nil || res["isError"] == true {
		t.Fatalf("alice retrieve failed: res=%+v err=%+v", res, rpcErr)
	}
	sc := res["structuredContent"].(map[string]any)
	pkg := sc["evidence_package"].(map[string]any)
	items := pkg["items"].([]any)
	if len(items) == 0 || items[0].(map[string]any)["content"] != "Alice Secret Plan" {
		t.Fatalf("unexpected primary items: %+v", items)
	}
	supportingRaw, ok := pkg["supporting_evidence"].([]any)
	if !ok || len(supportingRaw) != 1 {
		t.Fatalf("expected 1 supporting chunk in supporting_evidence, got %+v", pkg["supporting_evidence"])
	}
	supportItem := supportingRaw[0].(map[string]any)
	if !strings.Contains(supportItem["content"].(string), "OpenFGA strict enforcement") {
		t.Fatalf("supporting_evidence item omitted body text: %+v", supportItem)
	}
	citHandle := supportItem["citation"].(map[string]any)["handle"].(string)

	aliceOpenRes, rpcErr := h.callTool(aliceToken, "knote_open_citation", map[string]any{
		"evidence_package": pkg,
		"citation_handle":  citHandle,
	})
	if rpcErr != nil || aliceOpenRes["isError"] == true {
		t.Fatalf("alice open supporting citation failed: res=%+v err=%+v", aliceOpenRes, rpcErr)
	}
	citSC := aliceOpenRes["structuredContent"].(map[string]any)
	if !strings.Contains(citSC["content"].(string), "OpenFGA strict enforcement") {
		t.Fatalf("alice supporting citation content = %v", citSC["content"])
	}

	bobOpenRes, rpcErr := h.callTool(bobToken, "knote_open_citation", map[string]any{
		"evidence_package": pkg,
		"citation_handle":  citHandle,
	})
	if rpcErr != nil || bobOpenRes["isError"] != true {
		t.Fatalf("bob opening alice supporting citation should fail closed: res=%+v err=%+v", bobOpenRes, rpcErr)
	}
	bobErrText := bobOpenRes["content"].([]any)[0].(map[string]any)["text"].(string)
	if bobErrText != authorized.ErrCitationUnavailable.Error() {
		t.Fatalf("bob supporting citation error = %q, want %q", bobErrText, authorized.ErrCitationUnavailable.Error())
	}
}

func TestGatewayJWKSAuthEndToEndIsolation(t *testing.T) {
	h := newGatewayTestHarness(t)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{
				rsaPublicJWK("rsa-gw", "RS256", &rsaKey.PublicKey),
				ecPublicJWK("ec-gw", "ES256", &ecKey.PublicKey),
			},
		})
	}))
	defer jwksSrv.Close()

	jwksAuth, err := gateway.NewJWKSJWTAuthenticator(gateway.JWKSConfig{
		JWKSURL:  jwksSrv.URL,
		Issuer:   "https://oidc.example.internal",
		Audience: "knote-mcp",
	})
	if err != nil {
		t.Fatal(err)
	}
	handler, err := gateway.NewHTTPHandler(gateway.ServerConfig{
		Service:       h.service,
		Scope:         h.scope,
		Authenticator: jwksAuth,
		ServerVersion: "test-jwks-1.0",
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(handler)
	defer srv.Close()

	aliceToken := signRS256JWT(t, rsaKey, map[string]any{"alg": "RS256", "typ": "JWT", "kid": "rsa-gw"}, gateway.JWTClaims{
		Subject: "alice", IdentityWatermark: "wm_alice",
		Issuer: "https://oidc.example.internal", Audience: gateway.Audience{"knote-mcp"},
		ExpiresAt: time.Now().Add(time.Hour).Unix(),
	})
	bobToken := signES256JWT(t, ecKey, map[string]any{"alg": "ES256", "typ": "JWT", "kid": "ec-gw"}, gateway.JWTClaims{
		Subject: "bob", IdentityWatermark: "wm_bob",
		Issuer: "https://oidc.example.internal", Audience: gateway.Audience{"knote-mcp"},
		ExpiresAt: time.Now().Add(time.Hour).Unix(),
	})

	call := func(tok, query string) []byte {
		body, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      1,
			"method":  "tools/call",
			"params": map[string]any{
				"name":      "knote_retrieve_evidence",
				"arguments": map[string]any{"query": query},
			},
		})
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/mcp", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status=%d, want 200", resp.StatusCode)
		}
		var out bytes.Buffer
		_, _ = out.ReadFrom(resp.Body)
		return out.Bytes()
	}

	aliceRaw := call(aliceToken, aliceCanaryText)
	if !strings.Contains(string(aliceRaw), aliceCanaryText) {
		t.Fatalf("alice via JWKS RS256 did not receive authorized content: %s", aliceRaw)
	}
	bobRaw := call(bobToken, aliceCanaryText)
	if strings.Contains(string(bobRaw), aliceCanaryText) {
		t.Fatalf("bob via JWKS ES256 leaked alice canary: %s", bobRaw)
	}
}

func TestGatewayRetrieveScopingAndMetadata(t *testing.T) {
	h := newGatewayTestHarness(t)
	aliceToken := h.signToken("alice", "wm_alice")
	bobToken := h.signToken("bob", "wm_bob")

	// Valid scoped query with top_k & path_prefix returns populated citation metadata.
	res, rpcErr := h.callTool(aliceToken, "knote_retrieve_evidence", map[string]any{
		"query":       "OpenFGA strict enforcement",
		"top_k":       1,
		"path_prefix": "sources/alice-only.md",
	})
	if rpcErr != nil || res["isError"] == true {
		t.Fatalf("scoped retrieve failed: res=%+v err=%+v", res, rpcErr)
	}
	sc := res["structuredContent"].(map[string]any)
	pkg := sc["evidence_package"].(map[string]any)
	items := pkg["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("top_k=1 returned %d items, want 1", len(items))
	}
	meta := items[0].(map[string]any)["metadata"].(map[string]any)
	if meta["source_path"] != "sources/alice-only.md" {
		t.Fatalf("metadata.source_path = %v, want sources/alice-only.md", meta["source_path"])
	}
	if meta["title"] != "Alice Secret Plan" {
		t.Fatalf("metadata.title = %v, want Alice Secret Plan", meta["title"])
	}
	if supports, ok := pkg["supporting_evidence"].([]any); ok && len(supports) > 0 {
		supMeta := supports[0].(map[string]any)["metadata"].(map[string]any)
		if supMeta["source_path"] != "sources/alice-only.md" {
			t.Fatalf("supporting metadata.source_path = %v", supMeta["source_path"])
		}
		if supMeta["heading_path"] != "Alice Secret Plan" {
			t.Fatalf("supporting metadata.heading_path = %v", supMeta["heading_path"])
		}
	}

	// Bob scoping to Alice's unauthorized file fails closed with anti-oracle error.
	bobRes, rpcErr := h.callTool(bobToken, "knote_retrieve_evidence", map[string]any{
		"query":       "OpenFGA",
		"path_prefix": "sources/alice-only.md",
	})
	if rpcErr != nil || bobRes["isError"] != true {
		t.Fatalf("bob scoped retrieve on unauthorized path should fail closed: res=%+v err=%+v", bobRes, rpcErr)
	}
	bobErrText := bobRes["content"].([]any)[0].(map[string]any)["text"].(string)
	if bobErrText != authorized.ErrProtectedContentUnavailable.Error() {
		t.Fatalf("bob scoped error = %q, want %q", bobErrText, authorized.ErrProtectedContentUnavailable.Error())
	}

	// Invalid top_k and path traversal path_prefix return JSON-RPC -32602.
	for _, badArgs := range []map[string]any{
		{"query": "test", "top_k": -1},
		{"query": "test", "top_k": protocol.MaxQueryTopK + 1},
		{"query": "test", "path_prefix": "../secret"},
	} {
		_, rpcErr := h.callTool(aliceToken, "knote_retrieve_evidence", badArgs)
		if rpcErr == nil || rpcErr.Code != -32602 {
			t.Fatalf("bad args %+v: rpcErr = %+v, want -32602", badArgs, rpcErr)
		}
	}
}

func TestGatewayAdminRevokeBySourcePathsAndFolderPrefix(t *testing.T) {
	h := newGatewayTestHarness(t)
	aliceToken := h.signToken("alice", "wm_alice")

	// Alice initially retrieves aliceCanary cleanly.
	res, rpcErr := h.callTool(aliceToken, "knote_retrieve_evidence", map[string]any{
		"query": aliceCanaryText,
	})
	if rpcErr != nil || res["isError"] == true {
		t.Fatalf("initial alice retrieve failed: res=%+v err=%+v", res, rpcErr)
	}

	postAdminRevoke := func(body map[string]any) (*http.Response, []byte) {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequest(http.MethodPost, h.server.URL+"/v1/admin/revoke", bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+testAdminToken)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(resp.Body)
		return resp, buf.Bytes()
	}

	// Non-existent source path fails closed with HTTP 400.
	resp, _ := postAdminRevoke(map[string]any{
		"source_paths": []string{"sources/does-not-exist.md"},
		"retire":       true,
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("unknown source_paths status = %d, want 400", resp.StatusCode)
	}

	// Retire by source_paths ("alice-only.md") expands to doc + chunks + entities + claims.
	resp, rawBody := postAdminRevoke(map[string]any{
		"source_paths": []string{"alice-only.md"},
		"retire":       true,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("source_paths retire status = %d body=%s", resp.StatusCode, string(rawBody))
	}
	var revRes gateway.RevokeResult
	if err := json.Unmarshal(rawBody, &revRes); err != nil {
		t.Fatal(err)
	}
	if !revRes.Retired || revRes.RevokedCount < 4 {
		t.Fatalf("expected expanded revocation count >= 4 (doc+chunk+entities+claim), got %+v", revRes)
	}

	// Alice can no longer retrieve alice-only.md even though OpenFGA tuple still exists,
	// while shared-guide.md remains accessible.
	afterRes, rpcErr := h.callTool(aliceToken, "knote_retrieve_evidence", map[string]any{
		"query": aliceCanaryText,
	})
	if rpcErr != nil || afterRes["isError"] != true {
		t.Fatalf("retired source_paths doc should fail closed: res=%+v err=%+v", afterRes, rpcErr)
	}
	sharedRes, rpcErr := h.callTool(aliceToken, "knote_retrieve_evidence", map[string]any{
		"query": "enterprise permissioned hybrid retrieval",
	})
	if rpcErr != nil || sharedRes["isError"] == true {
		t.Fatalf("unrevoked shared-guide.md should stay readable: res=%+v err=%+v", sharedRes, rpcErr)
	}
}

type staticTestKBResolver struct {
	rt *gateway.KBRuntime
}

func (r *staticTestKBResolver) DefaultKB() string {
	return r.rt.KBID
}

func (r *staticTestKBResolver) ResolveKB(_ context.Context, kbID string) (*gateway.KBRuntime, error) {
	trimmed := strings.TrimSpace(kbID)
	if trimmed == "" || trimmed == r.rt.KBID {
		return r.rt, nil
	}
	return nil, gateway.ErrKBNotFound
}

func (r *staticTestKBResolver) ListVisibleKBs(_ context.Context, _ string) (gateway.ListKBsResult, error) {
	return gateway.ListKBsResult{
		DefaultKB: r.rt.KBID,
		KnowledgeBases: []gateway.KBSummary{{
			KBID:      r.rt.KBID,
			TenantID:  r.rt.TenantID,
			OrgID:     r.rt.OrgID,
			IsDefault: true,
		}},
	}, nil
}

func (r *staticTestKBResolver) CreateKB(_ context.Context, _, _ string) (gateway.KBSummary, error) {
	return gateway.KBSummary{}, gateway.ErrKBInvalidInput
}

func TestGatewayMCPToolsCallAcceptsMetaAndRejectsInvalidEnvelopes(t *testing.T) {
	ctx := context.Background()
	control, objects, fga, scope := setupOnlineStoresAndACL(t)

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
		RetrieverVersion: "meta-test-v1",
		RetrieveLimit:    20,
		EvidenceLimit:    8,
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
	resolver := &staticTestKBResolver{
		rt: &gateway.KBRuntime{
			KBID:        scope.KnowledgeBaseID,
			TenantID:    scope.TenantID,
			OrgID:       scope.OrganizationID,
			Service:     authSvc,
			Scope:       scopeMgr,
			Documents:   docMgr,
			Permissions: permMgr,
		},
	}
	auth, err := gateway.NewHS256JWTAuthenticator(gateway.HS256Config{
		Secret:   []byte(testJWTSecret),
		Issuer:   "https://auth.example.internal",
		Audience: "knote-mcp",
	})
	if err != nil {
		t.Fatalf("NewHS256JWTAuthenticator: %v", err)
	}
	httpHandler, err := gateway.NewHTTPHandler(gateway.ServerConfig{
		Service:       authSvc,
		Scope:         scopeMgr,
		Documents:     docMgr,
		Permissions:   permMgr,
		KBResolver:    resolver,
		Authenticator: auth,
		ServerVersion: "meta-test-1.0",
	})
	if err != nil {
		t.Fatalf("NewHTTPHandler: %v", err)
	}
	srv := httptest.NewServer(httpHandler)
	defer srv.Close()

	mcpHandler, err := gateway.NewMCPHandler(authSvc, scopeMgr, "meta-test-1.0")
	if err != nil {
		t.Fatalf("NewMCPHandler: %v", err)
	}
	mcpHandler.SetDocumentManager(docMgr, false)
	mcpHandler.SetPermissionManager(permMgr, false)
	mcpHandler.SetKBResolver(resolver)

	aliceToken, err := gateway.SignHS256Token([]byte(testJWTSecret), gateway.JWTClaims{
		Subject:           "alice",
		IdentityWatermark: "wm_alice",
		Issuer:            "https://auth.example.internal",
		Audience:          gateway.Audience{"knote-mcp"},
		ExpiresAt:         time.Now().Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatalf("SignHS256Token: %v", err)
	}

	type rpcErrShape struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	}
	postRaw := func(rawBody string) (int, map[string]any, *rpcErrShape) {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, srv.URL+"/mcp", strings.NewReader(rawBody))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+aliceToken)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(resp.Body)
		var decoded struct {
			Result map[string]any `json:"result"`
			Error  *rpcErrShape   `json:"error"`
		}
		if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
			t.Fatalf("decode RPC response (status=%d body=%s): %v", resp.StatusCode, buf.String(), err)
		}
		return resp.StatusCode, decoded.Result, decoded.Error
	}

	// 1. tools/call with _meta + task succeeds across CRUD, listing, scope status, and retrieval.
	status, res, rpcErr := postRaw(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"knote_put_document","arguments":{"path":"eng/meta.md","content":"# Meta Test\n\nMETA_ENVELOPE_TOKEN_42 uses OpenFGA.\n"},"_meta":{"progressToken":"fx-1","client":"fx"},"task":{"ttl":60000}}}`)
	if status != http.StatusOK || rpcErr != nil || res["isError"] == true {
		t.Fatalf("knote_put_document with _meta+task failed: status=%d res=%+v err=%+v", status, res, rpcErr)
	}

	for _, tc := range []struct {
		name string
		body string
	}{
		{
			name: "knote_list_kbs_with_meta_and_empty_args",
			body: `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"knote_list_kbs","arguments":{},"_meta":{"progressToken":"fx-1","client":"fx"},"task":{"ttl":60000}}}`,
		},
		{
			name: "knote_list_kbs_with_meta_omitted_args",
			body: `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"knote_list_kbs","_meta":{"progressToken":7}}}`,
		},
		{
			name: "knote_list_kbs_with_meta_null_args",
			body: `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"knote_list_kbs","arguments":null,"_meta":{"progressToken":7}}}`,
		},
		{
			name: "knote_scope_status_with_meta_omitted_args",
			body: `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"knote_scope_status","_meta":{"progressToken":7}}}`,
		},
		{
			name: "knote_scope_status_with_meta_null_args",
			body: `{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"knote_scope_status","arguments":null,"_meta":{"progressToken":7}}}`,
		},
		{
			name: "knote_list_documents_with_meta_omitted_args",
			body: `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"knote_list_documents","_meta":{"progressToken":7}}}`,
		},
		{
			name: "knote_list_documents_with_meta_null_args",
			body: `{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"knote_list_documents","arguments":null,"_meta":{"progressToken":7}}}`,
		},
		{
			name: "knote_read_document_with_meta_and_task",
			body: `{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"knote_read_document","arguments":{"path":"eng/meta.md"},"_meta":{"progressToken":"fx-1","client":"fx"},"task":{"ttl":60000}}}`,
		},
		{
			name: "knote_retrieve_evidence_with_meta_and_task",
			body: `{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"knote_retrieve_evidence","arguments":{"query":"META_ENVELOPE_TOKEN_42"},"_meta":{"progressToken":"fx-1","client":"fx"},"task":{"ttl":60000}}}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st, gotRes, gotErr := postRaw(tc.body)
			if st != http.StatusOK || gotErr != nil || gotRes["isError"] == true {
				t.Fatalf("%s failed: status=%d res=%+v err=%+v", tc.name, st, gotRes, gotErr)
			}
		})
	}

	// 2. Required-argument tools still fail closed with -32602 when arguments are omitted/null.
	for _, tc := range []struct {
		name string
		body string
	}{
		{
			name: "retrieve_omitted_args",
			body: `{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"knote_retrieve_evidence","_meta":{"progressToken":7}}}`,
		},
		{
			name: "retrieve_null_args",
			body: `{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"knote_retrieve_evidence","arguments":null,"_meta":{"progressToken":7}}}`,
		},
		{
			name: "read_document_omitted_args",
			body: `{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"knote_read_document","_meta":{"progressToken":7}}}`,
		},
		{
			name: "read_document_null_args",
			body: `{"jsonrpc":"2.0","id":14,"method":"tools/call","params":{"name":"knote_read_document","arguments":null,"_meta":{"progressToken":7}}}`,
		},
		// 3. Unknown or smuggled inner tool arguments STILL fail closed even with _meta present.
		{
			name: "list_kbs_unknown_inner_arg_with_meta",
			body: `{"jsonrpc":"2.0","id":15,"method":"tools/call","params":{"name":"knote_list_kbs","arguments":{"bogus":true},"_meta":{"progressToken":7}}}`,
		},
		{
			name: "retrieve_smuggled_principal_with_meta",
			body: `{"jsonrpc":"2.0","id":16,"method":"tools/call","params":{"name":"knote_retrieve_evidence","arguments":{"query":"OpenFGA","principal_id":"alice"},"_meta":{"progressToken":7}}}`,
		},
		// 4. Malformed outer tools/call params fail closed with -32602.
		{
			name: "params_null",
			body: `{"jsonrpc":"2.0","id":17,"method":"tools/call","params":null}`,
		},
		{
			name: "params_array",
			body: `{"jsonrpc":"2.0","id":18,"method":"tools/call","params":[]}`,
		},
		{
			name: "params_string",
			body: `{"jsonrpc":"2.0","id":19,"method":"tools/call","params":"str"}`,
		},
		{
			name: "params_missing_name",
			body: `{"jsonrpc":"2.0","id":20,"method":"tools/call","params":{"arguments":{},"_meta":{"progressToken":7}}}`,
		},
		{
			name: "params_wrong_case_Name",
			body: `{"jsonrpc":"2.0","id":21,"method":"tools/call","params":{"Name":"knote_list_kbs","arguments":{}}}`,
		},
		{
			name: "params_non_string_name",
			body: `{"jsonrpc":"2.0","id":22,"method":"tools/call","params":{"name":123,"arguments":{}}}`,
		},
		{
			name: "params_non_object_meta",
			body: `{"jsonrpc":"2.0","id":23,"method":"tools/call","params":{"name":"knote_list_kbs","_meta":"not-an-object"}}`,
		},
		{
			name: "params_non_object_arguments",
			body: `{"jsonrpc":"2.0","id":24,"method":"tools/call","params":{"name":"knote_list_kbs","arguments":[1,2]}}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st, gotRes, gotErr := postRaw(tc.body)
			if st != http.StatusOK || gotErr == nil || gotErr.Code != -32602 {
				t.Fatalf("%s: expected JSON-RPC -32602, got status=%d res=%+v err=%+v", tc.name, st, gotRes, gotErr)
			}
		})
	}

	// Trailing JSON in rawParams directly via HandleRPC (bypassing outer jsonRPCRequest framing).
	trailingResp, _, _ := mcpHandler.HandleRPC(ctx, []byte(`{"jsonrpc":"2.0","id":25,"method":"tools/call","params":{"name":"knote_list_kbs"}{}}`), gateway.PrincipalClaims{
		PrincipalID:       "alice",
		IdentityWatermark: "wm_alice",
	})
	if trailingResp.Error == nil || (trailingResp.Error.Code != -32700 && trailingResp.Error.Code != -32602) {
		t.Fatalf("expected parse/invalid_params error for trailing JSON, got %+v", trailingResp)
	}

	// 5. Stdio transport accepts _meta + omitted arguments too.
	stdioClaims := gateway.PrincipalClaims{
		PrincipalID:       "alice",
		IdentityWatermark: "wm_alice_stdio",
		SessionID:         "sess_stdio_meta",
		Consistency:       protocol.ConsistencyHigherConsistency,
	}
	stdioInput := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"knote_list_kbs","_meta":{"progressToken":"stdio-1"}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"knote_retrieve_evidence","arguments":{"query":"META_ENVELOPE_TOKEN_42"},"_meta":{"progressToken":2},"task":{"ttl":60000}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"knote_list_kbs","arguments":{"bogus":1},"_meta":{"progressToken":3}}}`,
	}, "\n") + "\n"
	var stdioOut bytes.Buffer
	if err := mcpHandler.ServeStdio(ctx, strings.NewReader(stdioInput), &stdioOut, stdioClaims); err != nil {
		t.Fatalf("ServeStdio: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(stdioOut.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 stdio lines, got %d:\n%s", len(lines), stdioOut.String())
	}
	for i, wantErr := range []bool{false, false, true} {
		var r struct {
			Result map[string]any `json:"result"`
			Error  *rpcErrShape   `json:"error"`
		}
		if err := json.Unmarshal([]byte(lines[i]), &r); err != nil {
			t.Fatalf("stdio line %d decode: %v", i, err)
		}
		if wantErr {
			if r.Error == nil || r.Error.Code != -32602 {
				t.Fatalf("stdio line %d: expected -32602, got %+v", i, r)
			}
		} else {
			if r.Error != nil || r.Result["isError"] == true {
				t.Fatalf("stdio line %d failed: %+v", i, r)
			}
		}
	}
}
