package gateway_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zzqDeco/knote/internal/gateway"
)

func TestPrincipalRateLimiterTokenBucketAndBounds(t *testing.T) {
	if _, err := gateway.NewPrincipalRateLimiter(0); err == nil {
		t.Fatal("expected non-positive RPM to fail")
	}
	limiter, err := gateway.NewPrincipalRateLimiter(60) // burst = max(60/6, 5) = 10, 1 token/sec
	if err != nil {
		t.Fatal(err)
	}

	now := time.Unix(1_750_000_000, 0).UTC()
	for i := range 10 {
		allowed, retry := limiter.Allow("alice", now)
		if !allowed || retry != 0 {
			t.Fatalf("burst request %d should be allowed, got allowed=%v retry=%v", i, allowed, retry)
		}
	}
	allowed, retry := limiter.Allow("alice", now)
	if allowed || retry <= 0 {
		t.Fatalf("11th request should be denied with positive retryAfter, got allowed=%v retry=%v", allowed, retry)
	}

	// Independent principal bucket still has full burst.
	if ok, _ := limiter.Allow("bob", now); !ok {
		t.Fatal("bob should not be affected by alice rate limit")
	}

	// Refill 1 token after 1s; capped at burst after long idle.
	if ok, _ := limiter.Allow("alice", now.Add(time.Second)); !ok {
		t.Fatal("expected 1 token refilled after 1s")
	}
	if ok, _ := limiter.Allow("alice", now.Add(time.Second)); ok {
		t.Fatal("expected second request at +1s to be denied")
	}
	longIdle := now.Add(10 * time.Minute)
	for i := range 10 {
		if ok, _ := limiter.Allow("alice", longIdle); !ok {
			t.Fatalf("refilled burst %d should be allowed", i)
		}
	}
	if ok, _ := limiter.Allow("alice", longIdle); ok {
		t.Fatal("burst should be capped at 10 after idle")
	}

	// Bounded internal map evicts stalest principals above 10,000 entries.
	for i := range 12_000 {
		limiter.Allow(fmt.Sprintf("forged-principal-%05d", i), longIdle.Add(time.Duration(i)*time.Millisecond))
	}
	if got := limiter.Len(); got > 10_000 {
		t.Fatalf("rate limiter tracked %d entries, want <= 10000", got)
	}
}

func TestPrincipalRateLimiterConcurrentRace(t *testing.T) {
	limiter, err := gateway.NewPrincipalRateLimiter(600)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_750_000_000, 0).UTC()
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range 200 {
				limiter.Allow(fmt.Sprintf("user-%d-%d", id, i%50), now.Add(time.Duration(i)*time.Millisecond))
			}
		}(g)
	}
	wg.Wait()
}

type blockingAuthenticator struct {
	inner   gateway.Authenticator
	armed   atomic.Bool
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (b *blockingAuthenticator) Authenticate(ctx context.Context, r *http.Request) (gateway.PrincipalClaims, error) {
	if b.armed.Load() {
		b.once.Do(func() { close(b.entered) })
		<-b.release
	}
	return b.inner.Authenticate(ctx, r)
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

func TestGatewayRateLimitConcurrencyAndAdminAudit(t *testing.T) {
	h := newGatewayTestHarness(t)
	innerAuth, err := gateway.NewHS256JWTAuthenticator(gateway.HS256Config{
		Secret:   []byte(testJWTSecret),
		Issuer:   "https://auth.example.internal",
		Audience: "knote-mcp",
	})
	if err != nil {
		t.Fatal(err)
	}
	blocker := &blockingAuthenticator{
		inner:   innerAuth,
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}

	var auditBuf syncBuffer
	auditTime := time.Unix(1_750_000_123, 0).UTC()

	handler, err := gateway.NewHTTPHandler(gateway.ServerConfig{
		Service:               h.service,
		Scope:                 h.scope,
		Authenticator:         blocker,
		AdminToken:            testAdminToken,
		AllowedOrigins:        []string{"https://app.example.internal"},
		ServerVersion:         "test-rl-1.0",
		RateLimitPerMinute:    6, // burst = max(6/6, 5) = 5
		MaxConcurrentRequests: 1,
		AdminAuditWriter:      &auditBuf,
		AdminAuditNow:         func() time.Time { return auditTime },
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(handler)
	defer srv.Close()

	aliceToken := h.signToken("alice", "wm_alice")
	bobToken := h.signToken("bob", "wm_bob")

	doMCP := func(tok string) *http.Response {
		req, err := http.NewRequest(http.MethodPost, srv.URL+"/mcp",
			strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp
	}

	// 1. Concurrency limit: saturate slot 1 -> second concurrent request gets 503 server_busy.
	blocker.armed.Store(true)
	done1 := make(chan int, 1)
	go func() {
		resp := doMCP(bobToken)
		done1 <- resp.StatusCode
	}()
	<-blocker.entered

	busyResp := doMCP(bobToken)
	if busyResp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("concurrent overflow status=%d, want 503", busyResp.StatusCode)
	}
	blocker.armed.Store(false)
	close(blocker.release)
	if code := <-done1; code != http.StatusOK {
		t.Fatalf("first concurrent request status=%d, want 200", code)
	}

	// 2. Per-principal rate limit: burst=5 for alice -> 6th returns 429 with Retry-After >= 1.
	for i := range 5 {
		resp := doMCP(aliceToken)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("alice request %d status=%d, want 200", i, resp.StatusCode)
		}
	}
	rlResp := doMCP(aliceToken)
	if rlResp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("6th alice request status=%d, want 429", rlResp.StatusCode)
	}
	retryAfter, err := strconv.Atoi(rlResp.Header.Get("Retry-After"))
	if err != nil || retryAfter < 1 {
		t.Fatalf("expected Retry-After >= 1, got %q (err=%v)", rlResp.Header.Get("Retry-After"), err)
	}
	// Bob still has independent quota.
	if resp := doMCP(bobToken); resp.StatusCode != http.StatusOK {
		t.Fatalf("bob request status=%d, want 200", resp.StatusCode)
	}

	// 3. Admin audit log: ok + error on refresh and revoke, content-free single-line JSON.
	refreshReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/admin/refresh", nil)
	refreshReq.Header.Set("Authorization", "Bearer "+testAdminToken)
	refreshResp, err := http.DefaultClient.Do(refreshReq)
	if err != nil {
		t.Fatal(err)
	}
	refreshResp.Body.Close()
	if refreshResp.StatusCode != http.StatusOK {
		t.Fatalf("refresh status=%d", refreshResp.StatusCode)
	}

	revokeOKReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/admin/revoke",
		strings.NewReader(fmt.Sprintf(`{"resource_ids":[%q],"retire":true}`, h.docAliceID)))
	revokeOKReq.Header.Set("Authorization", "Bearer "+testAdminToken)
	revokeOKReq.Header.Set("Content-Type", "application/json")
	revokeOKResp, err := http.DefaultClient.Do(revokeOKReq)
	if err != nil {
		t.Fatal(err)
	}
	revokeOKResp.Body.Close()
	if revokeOKResp.StatusCode != http.StatusOK {
		t.Fatalf("revoke ok status=%d", revokeOKResp.StatusCode)
	}

	revokeErrReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/admin/revoke",
		strings.NewReader(`{"resource_ids":[]}`))
	revokeErrReq.Header.Set("Authorization", "Bearer "+testAdminToken)
	revokeErrReq.Header.Set("Content-Type", "application/json")
	revokeErrResp, err := http.DefaultClient.Do(revokeErrReq)
	if err != nil {
		t.Fatal(err)
	}
	revokeErrResp.Body.Close()
	if revokeErrResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("revoke err status=%d, want 400", revokeErrResp.StatusCode)
	}

	auditText := auditBuf.String()
	for _, forbidden := range []string{testAdminToken, string(h.docAliceID), "alice", "bob", aliceCanaryText} {
		if strings.Contains(auditText, forbidden) {
			t.Fatalf("admin audit leaked forbidden content %q:\n%s", forbidden, auditText)
		}
	}

	var events []gateway.AdminAuditEvent
	scanner := bufio.NewScanner(strings.NewReader(auditText))
	for scanner.Scan() {
		var ev gateway.AdminAuditEvent
		if err := json.Unmarshal(scanner.Bytes(), &ev); err != nil {
			t.Fatalf("decode audit line %q: %v", scanner.Text(), err)
		}
		events = append(events, ev)
	}
	if len(events) != 3 {
		t.Fatalf("expected 3 audit events, got %d:\n%s", len(events), auditText)
	}
	if events[0].Action != "refresh" || events[0].Status != "ok" || events[0].RevisionEpoch == 0 || !events[0].Timestamp.Equal(auditTime) {
		t.Fatalf("unexpected refresh audit event: %+v", events[0])
	}
	if events[1].Action != "revoke" || events[1].Status != "ok" || events[1].RevokedCount != 1 || !events[1].Retired {
		t.Fatalf("unexpected revoke ok audit event: %+v", events[1])
	}
	if events[2].Action != "revoke" || events[2].Status != "error" {
		t.Fatalf("unexpected revoke error audit event: %+v", events[2])
	}
}
