package gateway_test

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zzqDeco/knote/internal/authz"
	"github.com/zzqDeco/knote/internal/gateway"
	"github.com/zzqDeco/knote/internal/knowledge/authorized"
	"github.com/zzqDeco/knote/internal/knowledge/hybrid"
	"github.com/zzqDeco/knote/internal/protocol"
)

func TestMultiReplicaFileStateCoordinatorRevokeRetireAndRefresh(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "cluster-state.json")
	newCoord := func(t *testing.T) (gateway.StateCoordinator, gateway.DistributedRateLimiter) {
		t.Helper()
		coord, err := gateway.NewFileStateCoordinator(gateway.FileCoordinatorConfig{
			Path:                 statePath,
			StoreID:              testStoreID,
			AuthorizationModelID: testModelID,
			SyncInterval:         0,
			UseExplicitInterval:  true,
		})
		if err != nil {
			t.Fatalf("NewFileStateCoordinator: %v", err)
		}
		t.Cleanup(func() { _ = coord.Close() })
		return coord, nil
	}

	runMultiReplicaCoordinatorSuite(t, newCoord)

	// Store/model mismatch against an existing file fails closed on Bootstrap.
	wrongModelCoord, err := gateway.NewFileStateCoordinator(gateway.FileCoordinatorConfig{
		Path:                 statePath,
		StoreID:              testStoreID,
		AuthorizationModelID: "01ZZZZZZZZZZZZZZZZZZZZZZZZ",
		SyncInterval:         0,
		UseExplicitInterval:  true,
	})
	if err != nil {
		t.Fatalf("NewFileStateCoordinator mismatch setup: %v", err)
	}
	defer wrongModelCoord.Close()
	_, err = wrongModelCoord.Bootstrap(context.Background(), gateway.ClusterState{
		Version:              gateway.ClusterStateVersion,
		StoreID:              testStoreID,
		AuthorizationModelID: "01ZZZZZZZZZZZZZZZZZZZZZZZZ",
		TenantID:             "local",
		KnowledgeBaseID:      "KnoteKB",
		ProjectionVersion:    "prj_other",
		ACLWatermark:         "acl_other",
		ClusterEpoch:         1,
		UpdatedAt:            time.Now().UTC(),
	})
	if err == nil {
		t.Fatal("expected Bootstrap with mismatched model ID to fail closed")
	}
}

func TestMultiReplicaRedisStateCoordinatorRateLimitAndFailClosed(t *testing.T) {
	redisSrv := newInMemoryRESP2Server(t, "secret-redis-pass")
	defer redisSrv.Close()

	redisURL := fmt.Sprintf("redis://:%s@%s/0", "secret-redis-pass", redisSrv.Addr())
	newCoord := func(t *testing.T) (gateway.StateCoordinator, gateway.DistributedRateLimiter) {
		t.Helper()
		coord, err := gateway.NewRedisStateCoordinator(gateway.RedisCoordinatorConfig{
			URL:                  redisURL,
			StoreID:              testStoreID,
			AuthorizationModelID: testModelID,
			KeyPrefix:            "knote:test",
			SyncInterval:         0,
			UseExplicitInterval:  true,
			Timeout:              time.Second,
		})
		if err != nil {
			t.Fatalf("NewRedisStateCoordinator: %v", err)
		}
		t.Cleanup(func() { _ = coord.Close() })
		limiter, err := coord.RateLimiter(100)
		if err != nil {
			t.Fatalf("RateLimiter: %v", err)
		}
		return coord, limiter
	}

	runMultiReplicaCoordinatorSuite(t, newCoord)

	// Verify Redis keys never contain raw principal IDs.
	for _, key := range redisSrv.Keys() {
		if strings.Contains(key, "alice") || strings.Contains(key, "bob") {
			t.Fatalf("redis key leaked raw principal identifier: %q", key)
		}
	}

	// Distributed rate limit across 2 live replicas (RPM = 3 shared across both replicas).
	base := newGatewayTestHarness(t)
	c1, err := gateway.NewRedisStateCoordinator(gateway.RedisCoordinatorConfig{
		URL:                  redisURL,
		StoreID:              testStoreID,
		AuthorizationModelID: testModelID,
		KeyPrefix:            "knote:rltest",
		SyncInterval:         0,
		UseExplicitInterval:  true,
		Timeout:              time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	c2, err := gateway.NewRedisStateCoordinator(gateway.RedisCoordinatorConfig{
		URL:                  redisURL,
		StoreID:              testStoreID,
		AuthorizationModelID: testModelID,
		KeyPrefix:            "knote:rltest",
		SyncInterval:         0,
		UseExplicitInterval:  true,
		Timeout:              time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()

	lim1, err := c1.RateLimiter(3)
	if err != nil {
		t.Fatal(err)
	}
	lim2, err := c2.RateLimiter(3)
	if err != nil {
		t.Fatal(err)
	}

	r1 := buildReplicaServer(t, base, base.authorizer, c1, lim1, 3)
	defer r1.Close()
	r2 := buildReplicaServer(t, base, base.authorizer, c2, lim2, 3)
	defer r2.Close()

	aliceJWT := base.signToken("alice", "wm_alice_rl")
	pingPayload := `{"jsonrpc":"2.0","id":1,"method":"ping"}`

	// 2 requests to replica 1 + 1 request to replica 2 succeed (total = 3).
	for i, target := range []string{r1.URL, r1.URL, r2.URL} {
		status, _ := doPostJSON(t, target+"/mcp", aliceJWT, pingPayload)
		if status != http.StatusOK {
			t.Fatalf("request %d to %s status = %d, want 200", i+1, target, status)
		}
	}
	// 4th request to replica 2 hits distributed 429!
	status4, _ := doPostJSON(t, r2.URL+"/mcp", aliceJWT, pingPayload)
	if status4 != http.StatusTooManyRequests {
		t.Fatalf("4th distributed request across replicas status = %d, want 429", status4)
	}

	// Outage / fail-closed verification: stop Redis and confirm /healthz -> 503 and /mcp fails closed!
	redisSrv.Close()
	hzResp, err := http.Get(r1.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	_ = hzResp.Body.Close()
	if hzResp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("/healthz during Redis outage status = %d, want 503", hzResp.StatusCode)
	}

	bobJWT := base.signToken("bob", "wm_bob_outage")
	outageStatus, outageBody := doPostJSON(t, r1.URL+"/mcp", bobJWT, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"knote_retrieve_evidence","arguments":{"query":"OpenFGA"}}}`)
	if outageStatus != http.StatusServiceUnavailable && !strings.Contains(outageBody, authorized.ErrProtectedContentUnavailable.Error()) {
		t.Fatalf("expected fail-closed 503 or anti-oracle error during Redis outage, got status=%d body=%s", outageStatus, outageBody)
	}
	if strings.Contains(outageBody, aliceCanaryText) {
		t.Fatalf("leaked protected content during Redis outage: %s", outageBody)
	}
}

func runMultiReplicaCoordinatorSuite(
	t *testing.T,
	newCoord func(t *testing.T) (gateway.StateCoordinator, gateway.DistributedRateLimiter),
) {
	t.Helper()
	base := newGatewayTestHarness(t)

	coord1, lim1 := newCoord(t)
	coord2, lim2 := newCoord(t)

	replica1 := buildReplicaServer(t, base, base.authorizer, coord1, lim1, 100)
	defer replica1.Close()
	replica2 := buildReplicaServer(t, base, base.authorizer, coord2, lim2, 100)
	defer replica2.Close()

	aliceJWT := base.signToken("alice", "wm_alice_ha")
	retrieveBody := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"knote_retrieve_evidence","arguments":{"query":"OpenFGA"}}}`

	// 1. Warm query cache on Replica 2 for Alice -> sees aliceCanaryText.
	status, body := doPostJSON(t, replica2.URL+"/mcp", aliceJWT, retrieveBody)
	if status != http.StatusOK || !strings.Contains(body, aliceCanaryText) {
		t.Fatalf("initial replica2 retrieve failed: status=%d body=%s", status, body)
	}

	// 2. Revoke Alice's access to docAlice in OpenFGA, then send /v1/admin/revoke ONLY to Replica 1.
	if err := base.authorizer.RemoveTuple(authz.Tuple{
		User:     "user:alice",
		Relation: authz.RelationViewer,
		Object:   "document:" + string(base.docAliceID),
	}); err != nil {
		t.Fatalf("RemoveTuple: %v", err)
	}
	revStatus, revBody := doPostJSON(t, replica1.URL+"/v1/admin/revoke", testAdminToken, fmt.Sprintf(`{"resource_ids":[%q],"retire":false}`, base.docAliceID))
	if revStatus != http.StatusOK {
		t.Fatalf("replica1 /v1/admin/revoke failed: status=%d body=%s", revStatus, revBody)
	}

	// Replica 2 must observe the cluster epoch bump, invalidate its local cache, and hide aliceCanaryText!
	status, body = doPostJSON(t, replica2.URL+"/mcp", aliceJWT, retrieveBody)
	if status != http.StatusOK {
		t.Fatalf("replica2 post-revoke retrieve HTTP status=%d body=%s", status, body)
	}
	if strings.Contains(body, aliceCanaryText) {
		t.Fatalf("replica2 served stale cached canary after replica1 revoke: %s", body)
	}

	// 3. Globally retire docShared via Replica 1 (--retire) even though Alice still has OpenFGA access!
	retStatus, retBody := doPostJSON(t, replica1.URL+"/v1/admin/revoke", testAdminToken, fmt.Sprintf(`{"resource_ids":[%q],"retire":true}`, base.docSharedID))
	if retStatus != http.StatusOK {
		t.Fatalf("replica1 /v1/admin/revoke --retire failed: status=%d body=%s", retStatus, retBody)
	}

	// Replica 2 querying shared-guide must fail closed with anti-oracle error because docShared is globally retired!
	sharedQuery := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"knote_retrieve_evidence","arguments":{"query":"enterprise permissioned hybrid"}}}`
	status, body = doPostJSON(t, replica2.URL+"/mcp", aliceJWT, sharedQuery)
	if status != http.StatusOK || !strings.Contains(body, authorized.ErrProtectedContentUnavailable.Error()) {
		t.Fatalf("replica2 did not enforce cluster-wide retirement of docShared: status=%d body=%s", status, body)
	}
	if strings.Contains(body, "Team Handbook") {
		t.Fatalf("replica2 leaked retired document content: %s", body)
	}

	// 4. Update document in controlstore, call /v1/admin/refresh on Replica 1 -> Replica 2 adopts the new projection version!
	resV2 := base.upsertDoc("shared-guide.md",
		"# Team Handbook v2\n\nUpdated multi-replica cluster refresh guide.\n")
	newProjVer := resV2.Watermark.ProjectionVersion()
	refStatus, refBody := doPostJSON(t, replica1.URL+"/v1/admin/refresh", testAdminToken, "")
	if refStatus != http.StatusOK {
		t.Fatalf("replica1 /v1/admin/refresh failed: status=%d body=%s", refStatus, refBody)
	}

	scopeReq := `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"knote_scope_status","arguments":{}}}`
	status, body = doPostJSON(t, replica2.URL+"/mcp", aliceJWT, scopeReq)
	if status != http.StatusOK || !strings.Contains(body, newProjVer) {
		t.Fatalf("replica2 did not sync refreshed projection %s: status=%d body=%s", newProjVer, status, body)
	}

	// 5. Late-joining Replica 3 bootstraps directly onto ClusterEpoch > 1 with all retired resources enforced!
	coord3, lim3 := newCoord(t)
	replica3 := buildReplicaServer(t, base, base.authorizer, coord3, lim3, 100)
	defer replica3.Close()
	status, body = doPostJSON(t, replica3.URL+"/mcp", aliceJWT, scopeReq)
	if status != http.StatusOK || !strings.Contains(body, newProjVer) {
		t.Fatalf("late-joining replica3 did not bootstrap cluster state %s: status=%d body=%s", newProjVer, status, body)
	}
}

func buildReplicaServer(
	t *testing.T,
	base *gatewayTestHarness,
	authorizer authz.Authorizer,
	coord gateway.StateCoordinator,
	distLimiter gateway.DistributedRateLimiter,
	rpm int,
) *httptest.Server {
	t.Helper()
	loader, err := authorized.NewCatalogEvidenceLoader(authorized.CatalogEvidenceLoaderOptions{
		Control:         base.control,
		Objects:         base.objects,
		TenantID:        base.scopeCfg.TenantID,
		KnowledgeBaseID: base.scopeCfg.KnowledgeBaseID,
	})
	if err != nil {
		t.Fatal(err)
	}
	cache, err := authorized.NewQueryCache(128)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := hybrid.NewCatalogEngine(hybrid.CatalogOptions{
		Store:           base.control,
		TenantID:        base.scopeCfg.TenantID,
		KnowledgeBaseID: base.scopeCfg.KnowledgeBaseID,
	})
	if err != nil {
		t.Fatal(err)
	}
	svc, err := authorized.New(authorized.Options{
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
	scopeMgr, err := gateway.NewScopeManager(context.Background(), gateway.ScopeManagerOptions{
		StoreID:              testStoreID,
		AuthorizationModelID: testModelID,
		BackendName:          hybrid.Mode,
		Cache:                cache,
		ScopeProvider:        loader,
		Coordinator:          coord,
	})
	if err != nil {
		t.Fatalf("NewScopeManager replica: %v", err)
	}
	authBackend, err := gateway.NewHS256JWTAuthenticator(gateway.HS256Config{
		Secret:   []byte(testJWTSecret),
		Issuer:   "https://auth.example.internal",
		Audience: "knote-mcp",
	})
	if err != nil {
		t.Fatal(err)
	}
	handler, err := gateway.NewHTTPHandler(gateway.ServerConfig{
		Service:            svc,
		Scope:              scopeMgr,
		Authenticator:      authBackend,
		AdminToken:         testAdminToken,
		ServerVersion:      "0.7.0-ha-test",
		RateLimitPerMinute: rpm,
		DistributedLimiter: distLimiter,
	})
	if err != nil {
		t.Fatal(err)
	}
	return httptest.NewServer(handler)
}

func doPostJSON(t *testing.T, url, bearer, payload string) (int, string) {
	t.Helper()
	var bodyReader io.Reader
	if payload != "" {
		bodyReader = strings.NewReader(payload)
	}
	req, err := http.NewRequest(http.MethodPost, url, bodyReader)
	if err != nil {
		t.Fatal(err)
	}
	if payload != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(data)
}

type dynamicScopeProvider struct {
	mu    sync.RWMutex
	scope authorized.ArtifactAuthorizationScope
}

func (p *dynamicScopeProvider) CurrentAuthorizationScope(context.Context) (authorized.ArtifactAuthorizationScope, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.scope, nil
}

func (p *dynamicScopeProvider) set(proj, acl string) {
	p.mu.Lock()
	p.scope.ProjectionVersion = proj
	p.scope.ACLWatermark = acl
	p.mu.Unlock()
}

func TestAutoSyncScopeWithFileCoordinatorSurvivesACLWatermarkAdvancesAndPropagatesRevoke(t *testing.T) {
	ctx := context.Background()
	statePath := filepath.Join(t.TempDir(), "cluster-autosync.json")
	provider := &dynamicScopeProvider{
		scope: authorized.ArtifactAuthorizationScope{
			TenantID:          "acme",
			KnowledgeBaseID:   "ProdKB",
			ProjectionVersion: "prj_00000000000000000000000000000001",
			ACLWatermark:      "acl_1",
		},
	}

	newReplica := func() (*gateway.ScopeManager, gateway.StateCoordinator) {
		coord, err := gateway.NewFileStateCoordinator(gateway.FileCoordinatorConfig{
			Path:                 statePath,
			StoreID:              testStoreID,
			AuthorizationModelID: testModelID,
			SyncInterval:         0,
			UseExplicitInterval:  true,
		})
		if err != nil {
			t.Fatalf("NewFileStateCoordinator: %v", err)
		}
		t.Cleanup(func() { _ = coord.Close() })
		cache, err := authorized.NewQueryCache(32)
		if err != nil {
			t.Fatal(err)
		}
		mgr, err := gateway.NewScopeManager(ctx, gateway.ScopeManagerOptions{
			StoreID:              testStoreID,
			AuthorizationModelID: testModelID,
			BackendName:          hybrid.Mode,
			Cache:                cache,
			ScopeProvider:        provider,
			Coordinator:          coord,
			AutoSyncScope:        true,
		})
		if err != nil {
			t.Fatalf("NewScopeManager: %v", err)
		}
		return mgr, coord
	}

	r1, _ := newReplica()
	r2, _ := newReplica()
	claims := gateway.PrincipalClaims{
		PrincipalID:       "alice",
		IdentityWatermark: "wm-alice",
		SessionID:         "sess-1",
		Consistency:       protocol.ConsistencyHigherConsistency,
	}

	// Advance controlstore watermark locally without updating coordinator state.
	for _, step := range []struct{ proj, acl string }{
		{"prj_00000000000000000000000000000010", "acl_5"},
		{"prj_00000000000000000000000000000020", "acl_12"},
	} {
		provider.set(step.proj, step.acl)
		auth1, rev1, err := r1.BeginRequest(ctx, claims)
		if err != nil {
			t.Fatalf("r1 BeginRequest after %s/%s failed: %v", step.proj, step.acl, err)
		}
		if auth1.ACLWatermark != step.acl || rev1.ACLWatermark != step.acl {
			t.Fatalf("r1 watermark = %s/%s, want %s", auth1.ACLWatermark, rev1.ACLWatermark, step.acl)
		}
		auth2, rev2, err := r2.BeginRequest(ctx, claims)
		if err != nil {
			t.Fatalf("r2 BeginRequest after %s/%s failed: %v", step.proj, step.acl, err)
		}
		if auth2.ACLWatermark != step.acl || rev2.ACLWatermark != step.acl {
			t.Fatalf("r2 watermark = %s/%s, want %s", auth2.ACLWatermark, rev2.ACLWatermark, step.acl)
		}
	}

	// Revoke & retire a resource on Replica 1 -> Replica 2 enforces retirement while keeping acl_12.
	retiredID := protocol.ResourceID("res_11111111111111111111111111111111")
	if _, err := r1.Revoke(ctx, []protocol.ResourceID{retiredID}, true); err != nil {
		t.Fatalf("r1 Revoke retire: %v", err)
	}
	auth2, rev2, err := r2.BeginRequest(ctx, claims)
	if err != nil {
		t.Fatalf("r2 BeginRequest after cluster revoke: %v", err)
	}
	if auth2.ACLWatermark != "acl_12" {
		t.Fatalf("r2 ACLWatermark regressed to %s, want acl_12", auth2.ACLWatermark)
	}
	if err := r2.FinishRequest(ctx, rev2, []protocol.ResourceID{retiredID}); err == nil {
		t.Fatalf("expected r2 FinishRequest to fail closed on retired resource %s", retiredID)
	}
}

// inMemoryRESP2Server is a minimal in-process RESP2 TCP server supporting the
// exact Redis command subset used by RedisStateCoordinator (AUTH, SELECT, PING,
// GET, SET, WATCH, UNWATCH, MULTI, EXEC, INCR, PEXPIRE).
type inMemoryRESP2Server struct {
	ln       net.Listener
	password string

	mu       sync.Mutex
	kv       map[string]string
	versions map[string]uint64
	conns    map[net.Conn]struct{}
	closed   bool
}

func newInMemoryRESP2Server(t *testing.T, password string) *inMemoryRESP2Server {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &inMemoryRESP2Server{
		ln:       ln,
		password: password,
		kv:       make(map[string]string),
		versions: make(map[string]uint64),
		conns:    make(map[net.Conn]struct{}),
	}
	go s.acceptLoop()
	return s
}

func (s *inMemoryRESP2Server) Addr() string { return s.ln.Addr().String() }

func (s *inMemoryRESP2Server) Keys() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.kv))
	for k := range s.kv {
		out = append(out, k)
	}
	return out
}

func (s *inMemoryRESP2Server) Close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	conns := make([]net.Conn, 0, len(s.conns))
	for c := range s.conns {
		conns = append(conns, c)
	}
	s.mu.Unlock()
	_ = s.ln.Close()
	for _, c := range conns {
		_ = c.Close()
	}
}

func (s *inMemoryRESP2Server) acceptLoop() {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			_ = conn.Close()
			return
		}
		s.conns[conn] = struct{}{}
		s.mu.Unlock()
		go s.handleConn(conn)
	}
}

func (s *inMemoryRESP2Server) handleConn(conn net.Conn) {
	defer func() {
		s.mu.Lock()
		delete(s.conns, conn)
		s.mu.Unlock()
		_ = conn.Close()
	}()
	r := bufio.NewReader(conn)
	authed := s.password == ""
	watched := map[string]uint64{}
	inMulti := false
	var queued [][]string

	for {
		cmd, err := readTestRESPCommand(r)
		if err != nil {
			return
		}
		if len(cmd) == 0 {
			continue
		}
		op := strings.ToUpper(cmd[0])
		if op == "AUTH" {
			pass := cmd[len(cmd)-1]
			if s.password == "" || pass == s.password {
				authed = true
				_, _ = io.WriteString(conn, "+OK\r\n")
			} else {
				_, _ = io.WriteString(conn, "-WRONGPASS invalid password\r\n")
			}
			continue
		}
		if !authed {
			_, _ = io.WriteString(conn, "-NOAUTH Authentication required\r\n")
			continue
		}
		if inMulti && op != "EXEC" && op != "DISCARD" {
			queued = append(queued, cmd)
			_, _ = io.WriteString(conn, "+QUEUED\r\n")
			continue
		}
		switch op {
		case "PING":
			_, _ = io.WriteString(conn, "+PONG\r\n")
		case "SELECT":
			_, _ = io.WriteString(conn, "+OK\r\n")
		case "WATCH":
			s.mu.Lock()
			for _, k := range cmd[1:] {
				watched[k] = s.versions[k]
			}
			s.mu.Unlock()
			_, _ = io.WriteString(conn, "+OK\r\n")
		case "UNWATCH":
			watched = map[string]uint64{}
			_, _ = io.WriteString(conn, "+OK\r\n")
		case "MULTI":
			inMulti = true
			queued = nil
			_, _ = io.WriteString(conn, "+OK\r\n")
		case "DISCARD":
			inMulti = false
			queued = nil
			watched = map[string]uint64{}
			_, _ = io.WriteString(conn, "+OK\r\n")
		case "EXEC":
			inMulti = false
			s.mu.Lock()
			aborted := false
			for k, v := range watched {
				if s.versions[k] != v {
					aborted = true
					break
				}
			}
			watched = map[string]uint64{}
			if aborted {
				s.mu.Unlock()
				queued = nil
				_, _ = io.WriteString(conn, "*-1\r\n")
				continue
			}
			var replies []string
			for _, q := range queued {
				replies = append(replies, s.execSingleLocked(q))
			}
			queued = nil
			s.mu.Unlock()
			var b strings.Builder
			fmt.Fprintf(&b, "*%d\r\n", len(replies))
			for _, rep := range replies {
				b.WriteString(rep)
			}
			_, _ = io.WriteString(conn, b.String())
		default:
			s.mu.Lock()
			rep := s.execSingleLocked(cmd)
			s.mu.Unlock()
			_, _ = io.WriteString(conn, rep)
		}
	}
}

func (s *inMemoryRESP2Server) execSingleLocked(cmd []string) string {
	op := strings.ToUpper(cmd[0])
	switch op {
	case "GET":
		if len(cmd) < 2 {
			return "-ERR wrong number of arguments\r\n"
		}
		v, ok := s.kv[cmd[1]]
		if !ok {
			return "$-1\r\n"
		}
		return fmt.Sprintf("$%d\r\n%s\r\n", len(v), v)
	case "SET":
		if len(cmd) < 3 {
			return "-ERR wrong number of arguments\r\n"
		}
		s.kv[cmd[1]] = cmd[2]
		s.versions[cmd[1]]++
		return "+OK\r\n"
	case "INCR":
		if len(cmd) < 2 {
			return "-ERR wrong number of arguments\r\n"
		}
		var n int64
		if raw, ok := s.kv[cmd[1]]; ok {
			parsed, err := strconv.ParseInt(raw, 10, 64)
			if err != nil {
				return "-ERR value is not an integer\r\n"
			}
			n = parsed
		}
		n++
		s.kv[cmd[1]] = strconv.FormatInt(n, 10)
		s.versions[cmd[1]]++
		return fmt.Sprintf(":%d\r\n", n)
	case "PEXPIRE":
		if len(cmd) < 3 {
			return "-ERR wrong number of arguments\r\n"
		}
		if _, ok := s.kv[cmd[1]]; !ok {
			return ":0\r\n"
		}
		return ":1\r\n"
	default:
		return "-ERR unknown command\r\n"
	}
}

func readTestRESPCommand(r *bufio.Reader) ([]string, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return nil, err
	}
	line = strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
	if !strings.HasPrefix(line, "*") {
		return nil, fmt.Errorf("expected RESP array, got %q", line)
	}
	n, err := strconv.Atoi(line[1:])
	if err != nil || n < 0 {
		return nil, fmt.Errorf("invalid array length %q", line)
	}
	args := make([]string, n)
	for i := range n {
		hdr, err := r.ReadString('\n')
		if err != nil {
			return nil, err
		}
		hdr = strings.TrimSuffix(strings.TrimSuffix(hdr, "\n"), "\r")
		if !strings.HasPrefix(hdr, "$") {
			return nil, fmt.Errorf("expected bulk string, got %q", hdr)
		}
		blen, err := strconv.Atoi(hdr[1:])
		if err != nil || blen < 0 {
			return nil, fmt.Errorf("invalid bulk len %q", hdr)
		}
		buf := make([]byte, blen+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		args[i] = string(buf[:blen])
	}
	return args, nil
}

// Keep unused imports check clean across platforms.
var _ = json.Marshal
var _ = os.Stat
