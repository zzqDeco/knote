package gateway

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/zzqDeco/knote/internal/protocol"
)

const (
	defaultJWKSCacheTTL        = 5 * time.Minute
	defaultJWKSRefreshCooldown = 10 * time.Second
	defaultJWKSRequestTimeout  = 5 * time.Second
	maxJWKSResponseBytes       = 1 << 20 // 1 MiB
	maxJWKSRedirects           = 5
	maxJWTKeyIDChars           = 256
	minRSAModulusBits          = 1024
	es256SignatureBytes        = 64
	es256CoordinateBytes       = 32
)

// JWKSConfig configures the pure-Go stdlib OIDC/JWKS RS256/ES256 bearer JWT authenticator.
type JWKSConfig struct {
	JWKSURL            string
	Issuer             string
	Audience           string
	ClockSkew          time.Duration
	CacheTTL           time.Duration // default 5m
	RefreshCooldown    time.Duration // default 10s
	RequestTimeout     time.Duration // default 5s
	DefaultConsistency protocol.ConsistencyPreference
	HTTPClient         *http.Client
	AllowInsecureHTTP  bool // loopback http always allowed; non-loopback http requires true
	Now                func() time.Time
}

type jwksKey struct {
	kid string
	alg string
	rsa *rsa.PublicKey
	ec  *ecdsa.PublicKey
}

type jwksSnapshot struct {
	keys      []jwksKey
	fetchedAt time.Time
}

type inflightRefresh struct {
	done chan struct{}
	snap *jwksSnapshot
	err  error
}

// JWKSJWTAuthenticator verifies RFC 7519 JWTs signed with RS256 or ES256 using
// keys fetched and cached from an OIDC JWKS endpoint.
type JWKSJWTAuthenticator struct {
	jwksURL            string
	issuer             string
	audience           string
	clockSkew          time.Duration
	cacheTTL           time.Duration
	refreshCooldown    time.Duration
	requestTimeout     time.Duration
	defaultConsistency protocol.ConsistencyPreference
	httpClient         *http.Client
	now                func() time.Time

	mu               sync.Mutex
	snapshot         *jwksSnapshot
	lastForceRefresh time.Time
	inflight         *inflightRefresh
}

// NewJWKSJWTAuthenticator validates cfg and returns an OIDC/JWKS bearer authenticator.
func NewJWKSJWTAuthenticator(cfg JWKSConfig) (*JWKSJWTAuthenticator, error) {
	jwksURL, err := validateJWKSURL(cfg.JWKSURL, cfg.AllowInsecureHTTP)
	if err != nil {
		return nil, err
	}
	skew := cfg.ClockSkew
	if skew == 0 {
		skew = defaultClockSkew
	}
	if skew < 0 {
		return nil, fmt.Errorf("JWT clock skew cannot be negative")
	}
	cacheTTL := cfg.CacheTTL
	if cacheTTL == 0 {
		cacheTTL = defaultJWKSCacheTTL
	}
	if cacheTTL < 0 {
		return nil, fmt.Errorf("JWKS cache TTL cannot be negative")
	}
	refreshCooldown := cfg.RefreshCooldown
	if refreshCooldown == 0 {
		refreshCooldown = defaultJWKSRefreshCooldown
	}
	if refreshCooldown < 0 {
		return nil, fmt.Errorf("JWKS refresh cooldown cannot be negative")
	}
	requestTimeout := cfg.RequestTimeout
	if requestTimeout == 0 {
		requestTimeout = defaultJWKSRequestTimeout
	}
	if requestTimeout < 0 {
		return nil, fmt.Errorf("JWKS request timeout cannot be negative")
	}
	defaultConsistency := cfg.DefaultConsistency
	if defaultConsistency == "" {
		defaultConsistency = protocol.ConsistencyHigherConsistency
	}
	switch defaultConsistency {
	case protocol.ConsistencyHigherConsistency, protocol.ConsistencyMinimizeLatency:
	default:
		return nil, fmt.Errorf("unsupported default consistency %q", defaultConsistency)
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	httpClient := cfg.HTTPClient
	if httpClient == nil {
		allowInsecure := cfg.AllowInsecureHTTP
		httpClient = &http.Client{
			Timeout: requestTimeout,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= maxJWKSRedirects {
					return errors.New("too many JWKS redirects")
				}
				if _, err := validateJWKSURL(req.URL.String(), allowInsecure); err != nil {
					return err
				}
				return nil
			},
		}
	}

	return &JWKSJWTAuthenticator{
		jwksURL:            jwksURL,
		issuer:             strings.TrimSpace(cfg.Issuer),
		audience:           strings.TrimSpace(cfg.Audience),
		clockSkew:          skew,
		cacheTTL:           cacheTTL,
		refreshCooldown:    refreshCooldown,
		requestTimeout:     requestTimeout,
		defaultConsistency: defaultConsistency,
		httpClient:         httpClient,
		now:                now,
	}, nil
}

// Authenticate extracts and verifies the Authorization: Bearer RS256/ES256 JWT.
// All failures collapse to ErrUnauthorized so details never leak to callers.
func (a *JWKSJWTAuthenticator) Authenticate(ctx context.Context, r *http.Request) (PrincipalClaims, error) {
	if a == nil || r == nil || ctx == nil || ctx.Err() != nil {
		return PrincipalClaims{}, ErrUnauthorized
	}
	rawToken, ok := parseBearerToken(r.Header.Get("Authorization"))
	if !ok || len(rawToken) > maxBearerHeaderBytes {
		return PrincipalClaims{}, ErrUnauthorized
	}
	parts := strings.Split(rawToken, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return PrincipalClaims{}, ErrUnauthorized
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return PrincipalClaims{}, ErrUnauthorized
	}
	var header struct {
		Alg string `json:"alg"`
		Typ string `json:"typ"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return PrincipalClaims{}, ErrUnauthorized
	}
	if header.Typ != "" && !strings.EqualFold(header.Typ, "JWT") {
		return PrincipalClaims{}, ErrUnauthorized
	}
	if header.Alg != "RS256" && header.Alg != "ES256" {
		return PrincipalClaims{}, ErrUnauthorized
	}
	if len(header.Kid) > maxJWTKeyIDChars {
		return PrincipalClaims{}, ErrUnauthorized
	}

	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(signature) == 0 {
		return PrincipalClaims{}, ErrUnauthorized
	}
	if header.Alg == "ES256" && len(signature) != es256SignatureBytes {
		return PrincipalClaims{}, ErrUnauthorized
	}

	snap, err := a.getSnapshot(ctx, false)
	if err != nil {
		return PrincipalClaims{}, ErrUnauthorized
	}
	key, kidFound, matched := selectJWKSKey(snap, header.Alg, header.Kid)
	if !matched {
		if header.Kid == "" || kidFound {
			return PrincipalClaims{}, ErrUnauthorized
		}
		snap, err = a.getSnapshot(ctx, true)
		if err != nil {
			return PrincipalClaims{}, ErrUnauthorized
		}
		key, _, matched = selectJWKSKey(snap, header.Alg, header.Kid)
		if !matched {
			return PrincipalClaims{}, ErrUnauthorized
		}
	}

	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !verifyJWSSignature(key, header.Alg, digest[:], signature) {
		return PrincipalClaims{}, ErrUnauthorized
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return PrincipalClaims{}, ErrUnauthorized
	}
	var payload JWTClaims
	if err := json.Unmarshal(payloadBytes, &payload); err != nil {
		return PrincipalClaims{}, ErrUnauthorized
	}

	return a.validateJWKSClaims(r, rawToken, payload)
}

func (a *JWKSJWTAuthenticator) validateJWKSClaims(r *http.Request, rawToken string, payload JWTClaims) (PrincipalClaims, error) {
	nowUnix := a.currentTime().UTC().Unix()
	skewSeconds := int64(a.clockSkew / time.Second)
	if payload.ExpiresAt <= 0 || nowUnix > payload.ExpiresAt+skewSeconds {
		return PrincipalClaims{}, ErrUnauthorized
	}
	if payload.NotBefore > 0 && nowUnix+skewSeconds < payload.NotBefore {
		return PrincipalClaims{}, ErrUnauthorized
	}
	if a.issuer != "" && payload.Issuer != a.issuer {
		return PrincipalClaims{}, ErrUnauthorized
	}
	if a.audience != "" && !payload.Audience.contains(a.audience) {
		return PrincipalClaims{}, ErrUnauthorized
	}

	sessionID := payload.SessionID
	if sessionID == "" {
		if headerSession := strings.TrimSpace(r.Header.Get(mcpSessionIDHeaderName)); headerSession != "" {
			if err := validateGatewayToken("session_id", headerSession); err != nil {
				return PrincipalClaims{}, ErrUnauthorized
			}
			sessionID = headerSession
		} else {
			sum := sha256.Sum256([]byte(rawToken))
			sessionID = "mcp_" + hex.EncodeToString(sum[:12])
		}
	}

	consistency := a.defaultConsistency
	if payload.Consistency != "" {
		consistency = protocol.ConsistencyPreference(payload.Consistency)
	}

	claims := PrincipalClaims{
		PrincipalID:       payload.Subject,
		IdentityWatermark: payload.IdentityWatermark,
		SessionID:         sessionID,
		AgentID:           payload.AgentID,
		TaskID:            payload.TaskID,
		Consistency:       consistency,
	}
	if err := claims.Validate(); err != nil {
		return PrincipalClaims{}, ErrUnauthorized
	}
	return claims, nil
}

func (a *JWKSJWTAuthenticator) currentTime() time.Time {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.now()
}

func (a *JWKSJWTAuthenticator) getSnapshot(ctx context.Context, force bool) (*jwksSnapshot, error) {
	a.mu.Lock()
	now := a.now()
	snap := a.snapshot
	if !force && snap != nil && now.Sub(snap.fetchedAt) < a.cacheTTL {
		a.mu.Unlock()
		return snap, nil
	}
	if force && a.inflight == nil && !a.lastForceRefresh.IsZero() && now.Sub(a.lastForceRefresh) < a.refreshCooldown {
		a.mu.Unlock()
		if snap == nil {
			return nil, ErrUnauthorized
		}
		return snap, nil
	}
	call := a.inflight
	if call == nil {
		if force {
			a.lastForceRefresh = now
		}
		call = &inflightRefresh{done: make(chan struct{})}
		a.inflight = call
		go a.runRefresh(call)
	}
	a.mu.Unlock()

	select {
	case <-call.done:
		if call.err != nil {
			return nil, call.err
		}
		return call.snap, nil
	case <-ctx.Done():
		return nil, ErrUnauthorized
	}
}

func (a *JWKSJWTAuthenticator) runRefresh(call *inflightRefresh) {
	defer close(call.done)

	fetchCtx, cancel := context.WithTimeout(context.Background(), a.requestTimeout)
	defer cancel()

	keys, err := a.fetchJWKS(fetchCtx)

	a.mu.Lock()
	defer a.mu.Unlock()
	if a.inflight == call {
		a.inflight = nil
	}
	if err == nil {
		snap := &jwksSnapshot{
			keys:      keys,
			fetchedAt: a.now(),
		}
		a.snapshot = snap
		call.snap = snap
		return
	}
	call.err = err
}

func (a *JWKSJWTAuthenticator) fetchJWKS(ctx context.Context) ([]jwksKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.jwksURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")

	resp, err := a.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected JWKS HTTP status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxJWKSResponseBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxJWKSResponseBytes {
		return nil, fmt.Errorf("JWKS response exceeds maximum size")
	}
	return parseJWKSDocument(body)
}

type jwkEntry struct {
	Kty    string   `json:"kty"`
	Kid    string   `json:"kid"`
	Use    string   `json:"use"`
	KeyOps []string `json:"key_ops"`
	Alg    string   `json:"alg"`
	Crv    string   `json:"crv"`
	N      string   `json:"n"`
	E      string   `json:"e"`
	X      string   `json:"x"`
	Y      string   `json:"y"`
}

func parseJWKSDocument(body []byte) ([]jwksKey, error) {
	var doc struct {
		Keys []jwkEntry `json:"keys"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, err
	}
	if doc.Keys == nil {
		return nil, errors.New("JWKS document missing keys array")
	}
	keys := make([]jwksKey, 0, len(doc.Keys))
	for _, entry := range doc.Keys {
		key, ok := parseJWKEntry(entry)
		if ok {
			keys = append(keys, key)
		}
	}
	return keys, nil
}

func parseJWKEntry(entry jwkEntry) (jwksKey, bool) {
	if entry.Use != "" && entry.Use != "sig" {
		return jwksKey{}, false
	}
	if len(entry.KeyOps) > 0 && !containsString(entry.KeyOps, "verify") {
		return jwksKey{}, false
	}

	switch entry.Kty {
	case "RSA":
		if entry.Alg != "" && entry.Alg != "RS256" {
			return jwksKey{}, false
		}
		nBytes, err := base64.RawURLEncoding.DecodeString(entry.N)
		if err != nil || len(nBytes) == 0 {
			return jwksKey{}, false
		}
		eBytes, err := base64.RawURLEncoding.DecodeString(entry.E)
		if err != nil || len(eBytes) == 0 || len(eBytes) > 8 {
			return jwksKey{}, false
		}
		n := new(big.Int).SetBytes(nBytes)
		eInt := new(big.Int).SetBytes(eBytes)
		if n.Sign() <= 0 || n.BitLen() < minRSAModulusBits || !eInt.IsInt64() {
			return jwksKey{}, false
		}
		e := eInt.Int64()
		if e < 3 || e%2 == 0 || e > math.MaxInt32 {
			return jwksKey{}, false
		}
		return jwksKey{
			kid: entry.Kid,
			alg: entry.Alg,
			rsa: &rsa.PublicKey{N: n, E: int(e)},
		}, true

	case "EC":
		if entry.Crv != "P-256" {
			return jwksKey{}, false
		}
		if entry.Alg != "" && entry.Alg != "ES256" {
			return jwksKey{}, false
		}
		xBytes, err := base64.RawURLEncoding.DecodeString(entry.X)
		if err != nil || len(xBytes) == 0 || len(xBytes) > es256CoordinateBytes {
			return jwksKey{}, false
		}
		yBytes, err := base64.RawURLEncoding.DecodeString(entry.Y)
		if err != nil || len(yBytes) == 0 || len(yBytes) > es256CoordinateBytes {
			return jwksKey{}, false
		}
		x := new(big.Int).SetBytes(xBytes)
		y := new(big.Int).SetBytes(yBytes)
		curve := elliptic.P256()
		if x.Sign() < 0 || y.Sign() < 0 || !curve.IsOnCurve(x, y) {
			return jwksKey{}, false
		}
		pub := &ecdsa.PublicKey{Curve: curve, X: x, Y: y}
		if _, err := pub.ECDH(); err != nil {
			return jwksKey{}, false
		}
		return jwksKey{
			kid: entry.Kid,
			alg: entry.Alg,
			ec:  pub,
		}, true

	default:
		return jwksKey{}, false
	}
}

func selectJWKSKey(snap *jwksSnapshot, alg, kid string) (key jwksKey, kidFound bool, matched bool) {
	if snap == nil || len(snap.keys) == 0 {
		return jwksKey{}, false, false
	}
	if kid == "" {
		if len(snap.keys) != 1 {
			return jwksKey{}, false, false
		}
		candidate := snap.keys[0]
		if !keyMatchesAlg(candidate, alg) {
			return jwksKey{}, false, false
		}
		return candidate, true, true
	}

	var candidates []jwksKey
	for _, k := range snap.keys {
		if k.kid == kid {
			kidFound = true
			if keyMatchesAlg(k, alg) {
				candidates = append(candidates, k)
			}
		}
	}
	if len(candidates) != 1 {
		return jwksKey{}, kidFound, false
	}
	return candidates[0], true, true
}

func keyMatchesAlg(k jwksKey, alg string) bool {
	if k.alg != "" && k.alg != alg {
		return false
	}
	switch alg {
	case "RS256":
		return k.rsa != nil
	case "ES256":
		return k.ec != nil
	default:
		return false
	}
}

func verifyJWSSignature(key jwksKey, alg string, digest, sig []byte) bool {
	switch alg {
	case "RS256":
		if key.rsa == nil {
			return false
		}
		return rsa.VerifyPKCS1v15(key.rsa, crypto.SHA256, digest, sig) == nil
	case "ES256":
		if key.ec == nil || len(sig) != es256SignatureBytes {
			return false
		}
		rInt := new(big.Int).SetBytes(sig[:es256CoordinateBytes])
		sInt := new(big.Int).SetBytes(sig[es256CoordinateBytes:])
		if rInt.Sign() <= 0 || sInt.Sign() <= 0 {
			return false
		}
		return ecdsa.Verify(key.ec, digest, rInt, sInt)
	default:
		return false
	}
}

func validateJWKSURL(rawURL string, allowInsecureHTTP bool) (string, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return "", errors.New("JWKS URL is required")
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Hostname() == "" || parsed.User != nil {
		return "", errors.New("JWKS URL must be a valid HTTP/HTTPS URL")
	}
	scheme := strings.ToLower(parsed.Scheme)
	switch scheme {
	case "https":
		return trimmed, nil
	case "http":
		if isLoopbackHost(parsed.Hostname()) || allowInsecureHTTP {
			return trimmed, nil
		}
		return "", errors.New("JWKS URL must use https for non-loopback hosts unless AllowInsecureHTTP is enabled")
	default:
		return "", fmt.Errorf("JWKS URL scheme %q is unsupported", parsed.Scheme)
	}
}

func isLoopbackHost(host string) bool {
	normalized := strings.ToLower(strings.TrimSpace(host))
	if normalized == "localhost" {
		return true
	}
	ip := net.ParseIP(normalized)
	return ip != nil && ip.IsLoopback()
}

func containsString(items []string, target string) bool {
	for _, item := range items {
		if item == target {
			return true
		}
	}
	return false
}
