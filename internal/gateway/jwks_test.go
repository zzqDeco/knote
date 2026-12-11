package gateway_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zzqDeco/knote/internal/gateway"
	"github.com/zzqDeco/knote/internal/protocol"
)

type testJWKSProvider struct {
	mu     sync.RWMutex
	keys   []map[string]any
	fetches atomic.Int64
	status int
	delay  time.Duration
}

func (p *testJWKSProvider) setKeys(keys ...map[string]any) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.keys = keys
}

func (p *testJWKSProvider) handler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p.fetches.Add(1)
		if p.delay > 0 {
			time.Sleep(p.delay)
		}
		p.mu.RLock()
		status := p.status
		keys := append([]map[string]any(nil), p.keys...)
		p.mu.RUnlock()
		if status != 0 && status != http.StatusOK {
			http.Error(w, "upstream error", status)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": keys})
	}
}

func rsaPublicJWK(kid, alg string, pub *rsa.PublicKey) map[string]any {
	jwk := map[string]any{
		"kty": "RSA",
		"use": "sig",
		"n":   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
		"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
	}
	if kid != "" {
		jwk["kid"] = kid
	}
	if alg != "" {
		jwk["alg"] = alg
	}
	return jwk
}

func ecPublicJWK(kid, alg string, pub *ecdsa.PublicKey) map[string]any {
	xBytes := make([]byte, 32)
	yBytes := make([]byte, 32)
	pub.X.FillBytes(xBytes)
	pub.Y.FillBytes(yBytes)
	jwk := map[string]any{
		"kty": "EC",
		"crv": "P-256",
		"use": "sig",
		"x":   base64.RawURLEncoding.EncodeToString(xBytes),
		"y":   base64.RawURLEncoding.EncodeToString(yBytes),
	}
	if kid != "" {
		jwk["kid"] = kid
	}
	if alg != "" {
		jwk["alg"] = alg
	}
	return jwk
}

func signRS256JWT(t *testing.T, priv *rsa.PrivateKey, header map[string]any, claims gateway.JWTClaims) string {
	t.Helper()
	headerJSON, err := json.Marshal(header)
	if err != nil {
		t.Fatal(err)
	}
	payloadJSON, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	signingInput := base64.RawURLEncoding.EncodeToString(headerJSON) + "." +
		base64.RawURLEncoding.EncodeToString(payloadJSON)
	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func signES256JWT(t *testing.T, priv *ecdsa.PrivateKey, header map[string]any, claims gateway.JWTClaims) string {
	t.Helper()
	headerJSON, err := json.Marshal(header)
	if err != nil {
		t.Fatal(err)
	}
	payloadJSON, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	signingInput := base64.RawURLEncoding.EncodeToString(headerJSON) + "." +
		base64.RawURLEncoding.EncodeToString(payloadJSON)
	digest := sha256.Sum256([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func newBearerRequest(token string, headers ...[2]string) *http.Request {
	req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for _, h := range headers {
		req.Header.Set(h[0], h[1])
	}
	return req
}

func TestJWKSConfigValidation(t *testing.T) {
	if _, err := gateway.NewJWKSJWTAuthenticator(gateway.JWKSConfig{}); err == nil {
		t.Fatal("expected empty JWKSURL to fail")
	}
	if _, err := gateway.NewJWKSJWTAuthenticator(gateway.JWKSConfig{
		JWKSURL: "http://idp.example.com/.well-known/jwks.json",
	}); err == nil {
		t.Fatal("expected non-loopback http JWKSURL without AllowInsecureHTTP to fail")
	}
	if _, err := gateway.NewJWKSJWTAuthenticator(gateway.JWKSConfig{
		JWKSURL:           "http://idp.example.com/.well-known/jwks.json",
		AllowInsecureHTTP: true,
	}); err != nil {
		t.Fatalf("expected non-loopback http with AllowInsecureHTTP=true to succeed, got %v", err)
	}
	for _, u := range []string{
		"https://idp.example.com/.well-known/jwks.json",
		"http://localhost:8080/jwks.json",
		"http://127.0.0.1:8080/jwks.json",
		"http://[::1]:8080/jwks.json",
	} {
		if _, err := gateway.NewJWKSJWTAuthenticator(gateway.JWKSConfig{JWKSURL: u}); err != nil {
			t.Fatalf("expected URL %q to be valid, got %v", u, err)
		}
	}
	if _, err := gateway.NewJWKSJWTAuthenticator(gateway.JWKSConfig{
		JWKSURL:  "https://idp.example.com/jwks.json",
		CacheTTL: -time.Second,
	}); err == nil {
		t.Fatal("expected negative CacheTTL to fail")
	}
}

func TestJWKSAuthenticatorRS256ES256AndSecurityRejections(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	provider := &testJWKSProvider{}
	provider.setKeys(
		rsaPublicJWK("rsa-1", "RS256", &rsaKey.PublicKey),
		ecPublicJWK("ec-1", "", &ecKey.PublicKey), // alg optional on JWK
		map[string]any{ // encryption key must be ignored
			"kty": "RSA", "kid": "enc-1", "use": "enc",
			"n": base64.RawURLEncoding.EncodeToString(rsaKey.PublicKey.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(rsaKey.PublicKey.E)).Bytes()),
		},
	)
	srv := httptest.NewServer(provider.handler())
	defer srv.Close()

	now := time.Unix(1_750_000_000, 0).UTC()
	auth, err := gateway.NewJWKSJWTAuthenticator(gateway.JWKSConfig{
		JWKSURL:            srv.URL,
		Issuer:             "https://issuer.example.internal",
		Audience:           "knote-mcp",
		DefaultConsistency: protocol.ConsistencyHigherConsistency,
		Now:                func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	baseClaims := func() gateway.JWTClaims {
		return gateway.JWTClaims{
			Subject:           "alice",
			IdentityWatermark: "wm_alice",
			Issuer:            "https://issuer.example.internal",
			Audience:          gateway.Audience{"knote-mcp"},
			ExpiresAt:         now.Add(15 * time.Minute).Unix(),
			AgentID:           "agent_1",
			TaskID:            "task_1",
		}
	}

	// Valid RS256 with Mcp-Session-Id fallback.
	rsToken := signRS256JWT(t, rsaKey, map[string]any{"alg": "RS256", "typ": "JWT", "kid": "rsa-1"}, baseClaims())
	claims, err := auth.Authenticate(context.Background(), newBearerRequest(rsToken, [2]string{"Mcp-Session-Id", "sess_hdr_1"}))
	if err != nil {
		t.Fatalf("RS256 auth failed: %v", err)
	}
	if claims.PrincipalID != "alice" || claims.SessionID != "sess_hdr_1" || claims.AgentID != "agent_1" {
		t.Fatalf("unexpected RS256 claims: %+v", claims)
	}

	// Valid ES256 with empty typ and sid claim.
	esClaims := baseClaims()
	esClaims.SessionID = "sess_claim_2"
	esClaims.Consistency = string(protocol.ConsistencyMinimizeLatency)
	esToken := signES256JWT(t, ecKey, map[string]any{"alg": "ES256", "kid": "ec-1"}, esClaims)
	claims, err = auth.Authenticate(context.Background(), newBearerRequest(esToken))
	if err != nil {
		t.Fatalf("ES256 auth failed: %v", err)
	}
	if claims.SessionID != "sess_claim_2" || claims.Consistency != protocol.ConsistencyMinimizeLatency {
		t.Fatalf("unexpected ES256 claims: %+v", claims)
	}

	// Missing kid when multiple keys exist must fail closed.
	missingKidToken := signRS256JWT(t, rsaKey, map[string]any{"alg": "RS256", "typ": "JWT"}, baseClaims())
	if _, err := auth.Authenticate(context.Background(), newBearerRequest(missingKidToken)); !errors.Is(err, gateway.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for missing kid with multiple keys, got %v", err)
	}

	// Tampered signature -> ErrUnauthorized. Modify an interior base64url
	// character rather than the last 2 characters, since for 256-byte RS256
	// signatures the trailing 4 bits of the final base64url char are padding.
	tamperIdx := len(rsToken) - 10
	replacement := byte('A')
	if rsToken[tamperIdx] == replacement {
		replacement = 'B'
	}
	tampered := rsToken[:tamperIdx] + string(replacement) + rsToken[tamperIdx+1:]

	// Alg=none, HS256, alg confusion (ES256 against RSA kid), wrong iss/aud, expired, nbf, off-len ES256 sig, enc key.
	hsToken, err := gateway.SignHS256Token([]byte("0123456789abcdef0123456789abcdef"), baseClaims())
	if err != nil {
		t.Fatal(err)
	}
	algNone := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`)) + "." +
		base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"alice","identity_watermark":"wm_alice","iss":"https://issuer.example.internal","aud":"knote-mcp","exp":1800000000}`)) + ".sig"
	algConfusion := signES256JWT(t, ecKey, map[string]any{"alg": "ES256", "kid": "rsa-1"}, baseClaims())
	encKeyToken := signRS256JWT(t, rsaKey, map[string]any{"alg": "RS256", "kid": "enc-1"}, baseClaims())

	expiredClaims := baseClaims()
	expiredClaims.ExpiresAt = now.Add(-2 * time.Minute).Unix()
	expiredToken := signRS256JWT(t, rsaKey, map[string]any{"alg": "RS256", "kid": "rsa-1"}, expiredClaims)

	futureClaims := baseClaims()
	futureClaims.NotBefore = now.Add(2 * time.Minute).Unix()
	futureToken := signRS256JWT(t, rsaKey, map[string]any{"alg": "RS256", "kid": "rsa-1"}, futureClaims)

	wrongIssClaims := baseClaims()
	wrongIssClaims.Issuer = "https://evil.example"
	wrongIssToken := signRS256JWT(t, rsaKey, map[string]any{"alg": "RS256", "kid": "rsa-1"}, wrongIssClaims)

	wrongAudClaims := baseClaims()
	wrongAudClaims.Audience = gateway.Audience{"wrong-aud"}
	wrongAudToken := signRS256JWT(t, rsaKey, map[string]any{"alg": "RS256", "kid": "rsa-1"}, wrongAudClaims)

	shortES256 := esToken[:len(esToken)-4]

	for name, tok := range map[string]string{
		"tampered":      tampered,
		"hs256":         hsToken,
		"alg_none":      algNone,
		"alg_confusion": algConfusion,
		"enc_key":       encKeyToken,
		"expired":       expiredToken,
		"nbf":           futureToken,
		"wrong_iss":     wrongIssToken,
		"wrong_aud":     wrongAudToken,
		"short_es256":   shortES256,
	} {
		if _, err := auth.Authenticate(context.Background(), newBearerRequest(tok)); !errors.Is(err, gateway.ErrUnauthorized) {
			t.Fatalf("%s: expected ErrUnauthorized, got %v", name, err)
		}
	}

	// Single key in JWKS allows missing kid.
	provider.setKeys(ecPublicJWK("only-ec", "ES256", &ecKey.PublicKey))
	singleAuth, err := gateway.NewJWKSJWTAuthenticator(gateway.JWKSConfig{
		JWKSURL:  srv.URL,
		Issuer:   "https://issuer.example.internal",
		Audience: "knote-mcp",
		Now:      func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	noKidES := signES256JWT(t, ecKey, map[string]any{"alg": "ES256", "typ": "JWT"}, baseClaims())
	if _, err := singleAuth.Authenticate(context.Background(), newBearerRequest(noKidES)); err != nil {
		t.Fatalf("expected single-key JWKS without kid to succeed, got %v", err)
	}

	// Off-curve EC point in JWKS must be rejected.
	offCurveJWK := ecPublicJWK("bad-ec", "ES256", &ecKey.PublicKey)
	badY := new(big.Int).Add(ecKey.PublicKey.Y, big.NewInt(1))
	badYBytes := make([]byte, 32)
	badY.FillBytes(badYBytes)
	offCurveJWK["y"] = base64.RawURLEncoding.EncodeToString(badYBytes)
	provider.setKeys(offCurveJWK)
	offCurveAuth, err := gateway.NewJWKSJWTAuthenticator(gateway.JWKSConfig{
		JWKSURL:  srv.URL,
		Issuer:   "https://issuer.example.internal",
		Audience: "knote-mcp",
		Now:      func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	badECToken := signES256JWT(t, ecKey, map[string]any{"alg": "ES256", "kid": "bad-ec"}, baseClaims())
	if _, err := offCurveAuth.Authenticate(context.Background(), newBearerRequest(badECToken)); !errors.Is(err, gateway.ErrUnauthorized) {
		t.Fatalf("expected off-curve EC key to fail closed, got %v", err)
	}
}

func TestJWKSKeyRotationCooldownTTLAndConcurrentCoalescing(t *testing.T) {
	rsa1, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ec2, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsa3, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	provider := &testJWKSProvider{delay: 15 * time.Millisecond}
	provider.setKeys(rsaPublicJWK("k1", "RS256", &rsa1.PublicKey))
	srv := httptest.NewServer(provider.handler())
	defer srv.Close()

	var clockMu sync.Mutex
	now := time.Unix(1_750_000_000, 0).UTC()
	advance := func(d time.Duration) {
		clockMu.Lock()
		defer clockMu.Unlock()
		now = now.Add(d)
	}
	currentNow := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}

	auth, err := gateway.NewJWKSJWTAuthenticator(gateway.JWKSConfig{
		JWKSURL:         srv.URL,
		Issuer:          "https://issuer.example.internal",
		Audience:        "knote-mcp",
		CacheTTL:        5 * time.Minute,
		RefreshCooldown: 10 * time.Second,
		Now:             currentNow,
	})
	if err != nil {
		t.Fatal(err)
	}

	makeClaims := func() gateway.JWTClaims {
		return gateway.JWTClaims{
			Subject:           "alice",
			IdentityWatermark: "wm_alice",
			Issuer:            "https://issuer.example.internal",
			Audience:          gateway.Audience{"knote-mcp"},
			ExpiresAt:         currentNow().Add(time.Hour).Unix(),
		}
	}

	tok1 := signRS256JWT(t, rsa1, map[string]any{"alg": "RS256", "kid": "k1"}, makeClaims())

	// Concurrent cold start coalesces to 1 JWKS fetch.
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := auth.Authenticate(context.Background(), newBearerRequest(tok1)); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent cold start failed: %v", err)
	}
	if got := provider.fetches.Load(); got != 1 {
		t.Fatalf("expected 1 coalesced initial JWKS fetch, got %d", got)
	}

	// Rotate to k2 at +1s; concurrent unknown-kid requests coalesce into 1 forced refresh.
	advance(time.Second)
	provider.setKeys(
		rsaPublicJWK("k1", "RS256", &rsa1.PublicKey),
		ecPublicJWK("k2", "ES256", &ec2.PublicKey),
	)
	tok2 := signES256JWT(t, ec2, map[string]any{"alg": "ES256", "kid": "k2"}, makeClaims())

	errs2 := make(chan error, 12)
	for range 12 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := auth.Authenticate(context.Background(), newBearerRequest(tok2)); err != nil {
				errs2 <- err
			}
		}()
	}
	wg.Wait()
	close(errs2)
	for err := range errs2 {
		t.Fatalf("concurrent key rotation failed: %v", err)
	}
	if got := provider.fetches.Load(); got != 2 {
		t.Fatalf("expected 2 total fetches after rotation, got %d", got)
	}

	// Flood of unknown kids within RefreshCooldown must NOT hit JWKS server.
	advance(2 * time.Second)
	for _, bogusKid := range []string{"evil-1", "evil-2", "evil-3", "evil-4"} {
		badTok := signRS256JWT(t, rsa3, map[string]any{"alg": "RS256", "kid": bogusKid}, makeClaims())
		if _, err := auth.Authenticate(context.Background(), newBearerRequest(badTok)); !errors.Is(err, gateway.ErrUnauthorized) {
			t.Fatalf("expected ErrUnauthorized for %s, got %v", bogusKid, err)
		}
	}
	if got := provider.fetches.Load(); got != 2 {
		t.Fatalf("expected cooldown to suppress upstream fetches, got %d", got)
	}

	// After RefreshCooldown elapses, rotation to k3 succeeds.
	advance(10 * time.Second)
	provider.setKeys(rsaPublicJWK("k3", "RS256", &rsa3.PublicKey))
	tok3 := signRS256JWT(t, rsa3, map[string]any{"alg": "RS256", "kid": "k3"}, makeClaims())
	if _, err := auth.Authenticate(context.Background(), newBearerRequest(tok3)); err != nil {
		t.Fatalf("post-cooldown rotation failed: %v", err)
	}
	if got := provider.fetches.Load(); got != 3 {
		t.Fatalf("expected 3 fetches after post-cooldown rotation, got %d", got)
	}

	// If an unknown-kid refresh encounters upstream 500, existing cached k3 stays valid.
	advance(15 * time.Second)
	provider.mu.Lock()
	provider.status = http.StatusInternalServerError
	provider.mu.Unlock()

	unknownTok := signRS256JWT(t, rsa1, map[string]any{"alg": "RS256", "kid": "k-missing"}, makeClaims())
	if _, err := auth.Authenticate(context.Background(), newBearerRequest(unknownTok)); !errors.Is(err, gateway.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized when JWKS returns 500, got %v", err)
	}
	if _, err := auth.Authenticate(context.Background(), newBearerRequest(tok3)); err != nil {
		t.Fatalf("cached k3 should remain usable after failed forced refresh, got %v", err)
	}

	// Advancing past CacheTTL triggers TTL refresh.
	provider.mu.Lock()
	provider.status = http.StatusOK
	provider.mu.Unlock()
	advance(6 * time.Minute)
	tok3Fresh := signRS256JWT(t, rsa3, map[string]any{"alg": "RS256", "kid": "k3"}, makeClaims())
	if _, err := auth.Authenticate(context.Background(), newBearerRequest(tok3Fresh)); err != nil {
		t.Fatalf("TTL refresh auth failed: %v", err)
	}
	if got := provider.fetches.Load(); got != 5 {
		t.Fatalf("expected 5 fetches after TTL expiry, got %d", got)
	}
}
