package gateway

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode"

	"github.com/zzqDeco/knote/internal/authz"
	"github.com/zzqDeco/knote/internal/protocol"
)

const (
	defaultClockSkew        = 30 * time.Second
	minHS256SecretBytes     = 16
	maxGatewayTokenChars    = 128
	maxBearerHeaderBytes    = 16 << 10
	mcpSessionIDHeaderName  = "Mcp-Session-Id"
)

// ErrUnauthorized is returned on any authentication or bearer token validation
// failure without leaking internal verification reasons.
var ErrUnauthorized = errors.New("unauthorized")

// PrincipalClaims represents the verified caller identity extracted solely at
// the trusted transport boundary (Bearer JWT, managed PAT, or process-level stdio binding).
type PrincipalClaims struct {
	PrincipalID       string
	IdentityWatermark string
	SessionID         string
	AgentID           string
	TaskID            string
	Consistency       protocol.ConsistencyPreference
	ReadOnly          bool
	AllowedKBs        []string
}

// AllowsKB reports whether these claims are permitted to access kbID. An empty
// AllowedKBs list means unrestricted (subject to OpenFGA ReBAC).
func (c PrincipalClaims) AllowsKB(kbID string) bool {
	if len(c.AllowedKBs) == 0 {
		return true
	}
	trimmed := strings.TrimSpace(kbID)
	if trimmed == "" {
		return false
	}
	for _, allowed := range c.AllowedKBs {
		if allowed == trimmed {
			return true
		}
	}
	return false
}

// Validate enforces all identity contract invariants on verified claims.
func (c PrincipalClaims) Validate() error {
	if err := authz.ValidateConcreteUserID(c.PrincipalID); err != nil {
		return fmt.Errorf("%w: principal_id: %v", ErrUnauthorized, err)
	}
	if err := validateGatewayToken("identity_watermark", c.IdentityWatermark); err != nil {
		return err
	}
	if err := validateGatewayToken("session_id", c.SessionID); err != nil {
		return err
	}
	if c.AgentID != "" {
		if err := validateGatewayToken("agent_id", c.AgentID); err != nil {
			return err
		}
	}
	if c.TaskID != "" {
		if err := validateGatewayToken("task_id", c.TaskID); err != nil {
			return err
		}
	}
	for _, kb := range c.AllowedKBs {
		if err := validateGatewayToken("allowed_kb", kb); err != nil {
			return err
		}
	}
	switch c.Consistency {
	case protocol.ConsistencyHigherConsistency, protocol.ConsistencyMinimizeLatency:
		return nil
	default:
		return fmt.Errorf("%w: unsupported consistency preference", ErrUnauthorized)
	}
}

// Authenticator authenticates incoming HTTP gateway requests and produces
// verified PrincipalClaims without inspecting MCP tool payloads.
type Authenticator interface {
	Authenticate(ctx context.Context, r *http.Request) (PrincipalClaims, error)
}

// StaticPrincipalAuthenticator binds a fixed process-level identity (used for
// local --mcp-stdio hosts and controlled tests).
type StaticPrincipalAuthenticator struct {
	claims PrincipalClaims
}

// NewStaticPrincipalAuthenticator validates and constructs a fixed principal authenticator.
func NewStaticPrincipalAuthenticator(claims PrincipalClaims) (*StaticPrincipalAuthenticator, error) {
	if claims.Consistency == "" {
		claims.Consistency = protocol.ConsistencyHigherConsistency
	}
	if err := claims.Validate(); err != nil {
		return nil, err
	}
	return &StaticPrincipalAuthenticator{claims: claims}, nil
}

// Claims returns the validated static principal claims.
func (a *StaticPrincipalAuthenticator) Claims() PrincipalClaims {
	if a == nil {
		return PrincipalClaims{}
	}
	return a.claims
}

// Authenticate satisfies Authenticator using the configured static claims.
func (a *StaticPrincipalAuthenticator) Authenticate(ctx context.Context, _ *http.Request) (PrincipalClaims, error) {
	if a == nil || ctx == nil || ctx.Err() != nil {
		return PrincipalClaims{}, ErrUnauthorized
	}
	return a.claims, nil
}

// HS256Config configures the pure-Go stdlib HS256 JWT bearer authenticator.
type HS256Config struct {
	Secret             []byte
	Issuer             string
	Audience           string
	ClockSkew          time.Duration
	DefaultConsistency protocol.ConsistencyPreference
	Now                func() time.Time
}

// HS256JWTAuthenticator verifies RFC 7519 JWTs signed with HMAC-SHA256.
type HS256JWTAuthenticator struct {
	secret             []byte
	issuer             string
	audience           string
	clockSkew          time.Duration
	defaultConsistency protocol.ConsistencyPreference
	now                func() time.Time
}

// JWTClaims describes the structured payload accepted and signed by knote's
// HS256 bearer authenticator.
type JWTClaims struct {
	Subject           string   `json:"sub"`
	IdentityWatermark string   `json:"identity_watermark"`
	SessionID         string   `json:"sid,omitempty"`
	AgentID           string   `json:"agent_id,omitempty"`
	TaskID            string   `json:"task_id,omitempty"`
	Consistency       string   `json:"consistency,omitempty"`
	Issuer            string   `json:"iss,omitempty"`
	Audience          Audience `json:"aud,omitempty"`
	ExpiresAt         int64    `json:"exp"`
	NotBefore         int64    `json:"nbf,omitempty"`
}

// Audience supports RFC 7519 string or string-array `aud` JSON encoding.
type Audience []string

// UnmarshalJSON decodes either a single JSON string or a JSON array of strings.
func (a *Audience) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		*a = nil
		return nil
	}
	if strings.HasPrefix(trimmed, "[") {
		var list []string
		if err := json.Unmarshal(data, &list); err != nil {
			return err
		}
		*a = list
		return nil
	}
	var single string
	if err := json.Unmarshal(data, &single); err != nil {
		return err
	}
	*a = []string{single}
	return nil
}

// MarshalJSON encodes a single-element audience as a JSON string or multiple as an array.
func (a Audience) MarshalJSON() ([]byte, error) {
	switch len(a) {
	case 0:
		return []byte("null"), nil
	case 1:
		return json.Marshal(a[0])
	default:
		return json.Marshal([]string(a))
	}
}

func (a Audience) contains(target string) bool {
	for _, item := range a {
		if item == target {
			return true
		}
	}
	return false
}

// NewHS256JWTAuthenticator validates config and returns an HS256 bearer authenticator.
func NewHS256JWTAuthenticator(cfg HS256Config) (*HS256JWTAuthenticator, error) {
	if len(cfg.Secret) < minHS256SecretBytes {
		return nil, fmt.Errorf("JWT HMAC secret must be at least %d bytes", minHS256SecretBytes)
	}
	skew := cfg.ClockSkew
	if skew == 0 {
		skew = defaultClockSkew
	}
	if skew < 0 {
		return nil, fmt.Errorf("JWT clock skew cannot be negative")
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
	secretCopy := append([]byte(nil), cfg.Secret...)
	return &HS256JWTAuthenticator{
		secret:             secretCopy,
		issuer:             strings.TrimSpace(cfg.Issuer),
		audience:           strings.TrimSpace(cfg.Audience),
		clockSkew:          skew,
		defaultConsistency: defaultConsistency,
		now:                now,
	}, nil
}

// Authenticate extracts and verifies the Authorization: Bearer HS256 JWT.
// All failures collapse to ErrUnauthorized so details never leak to callers.
func (a *HS256JWTAuthenticator) Authenticate(ctx context.Context, r *http.Request) (PrincipalClaims, error) {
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
	}
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return PrincipalClaims{}, ErrUnauthorized
	}
	if header.Alg != "HS256" {
		return PrincipalClaims{}, ErrUnauthorized
	}
	if header.Typ != "" && !strings.EqualFold(header.Typ, "JWT") {
		return PrincipalClaims{}, ErrUnauthorized
	}

	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(signature) != sha256.Size {
		return PrincipalClaims{}, ErrUnauthorized
	}
	mac := hmac.New(sha256.New, a.secret)
	mac.Write([]byte(parts[0]))
	mac.Write([]byte{'.'})
	mac.Write([]byte(parts[1]))
	expectedSig := mac.Sum(nil)
	if !hmac.Equal(signature, expectedSig) {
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

	nowUnix := a.now().UTC().Unix()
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

// SignHS256Token mints a compact HS256 JWT for tests and CLI helpers.
func SignHS256Token(secret []byte, claims JWTClaims) (string, error) {
	if len(secret) < minHS256SecretBytes {
		return "", fmt.Errorf("JWT HMAC secret must be at least %d bytes", minHS256SecretBytes)
	}
	headerJSON, err := json.Marshal(struct {
		Alg string `json:"alg"`
		Typ string `json:"typ"`
	}{Alg: "HS256", Typ: "JWT"})
	if err != nil {
		return "", err
	}
	payloadJSON, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	signingInput := base64.RawURLEncoding.EncodeToString(headerJSON) + "." +
		base64.RawURLEncoding.EncodeToString(payloadJSON)
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(signingInput))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return signingInput + "." + sig, nil
}

func parseBearerToken(headerValue string) (string, bool) {
	headerValue = strings.TrimSpace(headerValue)
	if len(headerValue) < len("Bearer ")+1 {
		return "", false
	}
	if !strings.EqualFold(headerValue[:len("Bearer ")], "Bearer ") {
		return "", false
	}
	token := strings.TrimSpace(headerValue[len("Bearer "):])
	if token == "" || strings.IndexFunc(token, unicode.IsSpace) >= 0 {
		return "", false
	}
	return token, true
}

func validateGatewayToken(name, value string) error {
	if value == "" || len(value) > maxGatewayTokenChars {
		return fmt.Errorf("%w: %s is empty or too long", ErrUnauthorized, name)
	}
	for _, r := range value {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return fmt.Errorf("%w: %s contains invalid characters", ErrUnauthorized, name)
		}
	}
	return nil
}
