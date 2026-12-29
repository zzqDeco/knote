package gateway

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/zzqDeco/knote/internal/authz"
	"github.com/zzqDeco/knote/internal/protocol"
)

const (
	// AccessTokenPrefix identifies managed Personal / Agent Access Tokens (PATs)
	// in Authorization: Bearer headers.
	AccessTokenPrefix = "knote_pat_"

	accessTokenIDHexLen     = 16 // 8 random bytes -> 16 lowercase hex chars
	accessTokenSecretHexLen = 48 // 24 random bytes (192 bits) -> 48 lowercase hex chars
	maxAccessTokenTTLSecs   = 10 * 365 * 24 * 3600
)

var (
	// ErrAccessTokenNotFound indicates a managed access token ID does not exist.
	ErrAccessTokenNotFound = errors.New("access token not found")
	// ErrAccessTokenConflict indicates a duplicate token ID collision.
	ErrAccessTokenConflict = errors.New("access token conflict")
	// ErrAccessTokenInvalidInput indicates malformed token parameters.
	ErrAccessTokenInvalidInput = errors.New("invalid access token input")
)

// StoredAccessToken is the gateway-local representation of a persisted managed
// access token row, keeping internal/gateway decoupled from internal/controlstore.
type StoredAccessToken struct {
	TokenID     string
	Name        string
	PrincipalID string
	SecretHash  string
	ReadOnly    bool
	AllowedKBs  []string
	AgentID     string
	CreatedBy   string
	CreatedAt   time.Time
	ExpiresAt   *time.Time
	RevokedAt   *time.Time
	RevokedBy   string
}

// CreateStoredAccessToken carries validated fields to persist a newly minted PAT.
type CreateStoredAccessToken struct {
	TokenID     string
	Name        string
	PrincipalID string
	SecretHash  string
	ReadOnly    bool
	AllowedKBs  []string
	AgentID     string
	CreatedBy   string
	ExpiresAt   *time.Time
}

// AccessTokenStore persists tenant-scoped managed access tokens without
// coupling internal/gateway to internal/controlstore.
type AccessTokenStore interface {
	CreateAccessToken(ctx context.Context, req CreateStoredAccessToken) (StoredAccessToken, error)
	GetAccessToken(ctx context.Context, tokenID string) (StoredAccessToken, error)
	ListAccessTokens(ctx context.Context, principalID string) ([]StoredAccessToken, error)
	RevokeAccessToken(ctx context.Context, tokenID, actor string) (StoredAccessToken, error)
}

// AccessTokenMetadata is the public, secret-free JSON metadata returned for a
// managed access token. It NEVER includes secret hashes or plaintext tokens.
type AccessTokenMetadata struct {
	TokenID     string     `json:"token_id"`
	Name        string     `json:"name"`
	PrincipalID string     `json:"principal_id"`
	ReadOnly    bool       `json:"read_only"`
	AllowedKBs  []string   `json:"allowed_kbs,omitempty"`
	AgentID     string     `json:"agent_id,omitempty"`
	Status      string     `json:"status"`
	CreatedBy   string     `json:"created_by"`
	CreatedAt   time.Time  `json:"created_at"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	RevokedAt   *time.Time `json:"revoked_at,omitempty"`
	RevokedBy   string     `json:"revoked_by,omitempty"`
}

// CreateAccessTokenResponse returns the raw secret token strictly once along
// with its secret-free metadata.
type CreateAccessTokenResponse struct {
	Token       string              `json:"token"`
	AccessToken AccessTokenMetadata `json:"access_token"`
}

// ListAccessTokensResponse wraps secret-free access token metadata rows.
type ListAccessTokensResponse struct {
	Tokens []AccessTokenMetadata `json:"tokens"`
}

// MintAccessTokenInput configures a newly created managed PAT.
type MintAccessTokenInput struct {
	Name        string
	PrincipalID string
	ReadOnly    bool
	AllowedKBs  []string
	AgentID     string
	CreatedBy   string
	ExpiresAt   *time.Time
}

func storedTokenToMetadata(rec StoredAccessToken, now time.Time) AccessTokenMetadata {
	status := "active"
	if rec.RevokedAt != nil {
		status = "revoked"
	} else if rec.ExpiresAt != nil && !now.UTC().Before(rec.ExpiresAt.UTC()) {
		status = "expired"
	}
	var allowedKBs []string
	if len(rec.AllowedKBs) > 0 {
		allowedKBs = append([]string(nil), rec.AllowedKBs...)
	}
	return AccessTokenMetadata{
		TokenID:     rec.TokenID,
		Name:        rec.Name,
		PrincipalID: rec.PrincipalID,
		ReadOnly:    rec.ReadOnly,
		AllowedKBs:  allowedKBs,
		AgentID:     rec.AgentID,
		Status:      status,
		CreatedBy:   rec.CreatedBy,
		CreatedAt:   rec.CreatedAt.UTC(),
		ExpiresAt:   rec.ExpiresAt,
		RevokedAt:   rec.RevokedAt,
		RevokedBy:   rec.RevokedBy,
	}
}

// MintAccessToken generates a cryptographically random managed PAT, stores only
// its SHA-256 hash in store, and returns the metadata + one-time raw token.
func MintAccessToken(
	ctx context.Context,
	store AccessTokenStore,
	in MintAccessTokenInput,
	now time.Time,
) (AccessTokenMetadata, string, error) {
	if store == nil {
		return AccessTokenMetadata{}, "", fmt.Errorf("%w: access token store is unavailable", ErrAccessTokenInvalidInput)
	}
	name := strings.TrimSpace(in.Name)
	if name == "" || len(name) > 128 {
		return AccessTokenMetadata{}, "", fmt.Errorf("%w: name is required", ErrAccessTokenInvalidInput)
	}
	principalID := strings.TrimSpace(in.PrincipalID)
	if err := authz.ValidateConcreteUserID(principalID); err != nil {
		return AccessTokenMetadata{}, "", fmt.Errorf("%w: principal_id: %v", ErrAccessTokenInvalidInput, err)
	}
	agentID := strings.TrimSpace(in.AgentID)
	if agentID != "" {
		if err := validateGatewayToken("agent_id", agentID); err != nil {
			return AccessTokenMetadata{}, "", fmt.Errorf("%w: agent_id is invalid", ErrAccessTokenInvalidInput)
		}
	}
	allowedKBs, err := normalizeAllowedKBs(in.AllowedKBs)
	if err != nil {
		return AccessTokenMetadata{}, "", err
	}
	createdBy := strings.TrimSpace(in.CreatedBy)
	if createdBy == "" {
		createdBy = "admin"
	}

	var idBytes [accessTokenIDHexLen / 2]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		return AccessTokenMetadata{}, "", fmt.Errorf("generate token id: %w", err)
	}
	var secretBytes [accessTokenSecretHexLen / 2]byte
	if _, err := rand.Read(secretBytes[:]); err != nil {
		return AccessTokenMetadata{}, "", fmt.Errorf("generate token secret: %w", err)
	}

	idHex := hex.EncodeToString(idBytes[:])
	secretHex := hex.EncodeToString(secretBytes[:])
	tokenID := "tok_" + idHex
	rawToken := AccessTokenPrefix + idHex + "_" + secretHex
	sum := sha256.Sum256([]byte(rawToken))
	secretHash := hex.EncodeToString(sum[:])

	stored, err := store.CreateAccessToken(ctx, CreateStoredAccessToken{
		TokenID:     tokenID,
		Name:        name,
		PrincipalID: principalID,
		SecretHash:  secretHash,
		ReadOnly:    in.ReadOnly,
		AllowedKBs:  allowedKBs,
		AgentID:     agentID,
		CreatedBy:   createdBy,
		ExpiresAt:   in.ExpiresAt,
	})
	if err != nil {
		return AccessTokenMetadata{}, "", err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	return storedTokenToMetadata(stored, now), rawToken, nil
}

func normalizeAllowedKBs(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		kb := strings.TrimSpace(item)
		if kb == "" {
			continue
		}
		if err := validateGatewayToken("allowed_kb", kb); err != nil {
			return nil, fmt.Errorf("%w: allowed_kb %q is invalid", ErrAccessTokenInvalidInput, kb)
		}
		if _, dup := seen[kb]; dup {
			continue
		}
		seen[kb] = struct{}{}
		out = append(out, kb)
	}
	sort.Strings(out)
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

func parsePATTokenID(rawToken string) (string, bool) {
	if !strings.HasPrefix(rawToken, AccessTokenPrefix) {
		return "", false
	}
	rest := strings.TrimPrefix(rawToken, AccessTokenPrefix)
	idHex, secretHex, ok := strings.Cut(rest, "_")
	if !ok || strings.Contains(secretHex, "_") {
		return "", false
	}
	if !isLowerHexString(idHex, accessTokenIDHexLen) || !isLowerHexString(secretHex, accessTokenSecretHexLen) {
		return "", false
	}
	return "tok_" + idHex, true
}

func isLowerHexString(val string, wantLen int) bool {
	if len(val) != wantLen {
		return false
	}
	for i := 0; i < len(val); i++ {
		c := val[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// PATAuthenticator verifies Authorization: Bearer knote_pat_... tokens against
// AccessTokenStore with zero stale-revocation cache window.
type PATAuthenticator struct {
	store              AccessTokenStore
	defaultConsistency protocol.ConsistencyPreference
	now                func() time.Time
}

// NewPATAuthenticator constructs a managed PAT authenticator.
func NewPATAuthenticator(
	store AccessTokenStore,
	defaultConsistency protocol.ConsistencyPreference,
	now func() time.Time,
) (*PATAuthenticator, error) {
	if store == nil {
		return nil, fmt.Errorf("PAT authenticator requires an access token store")
	}
	if defaultConsistency == "" {
		defaultConsistency = protocol.ConsistencyHigherConsistency
	}
	switch defaultConsistency {
	case protocol.ConsistencyHigherConsistency, protocol.ConsistencyMinimizeLatency:
	default:
		return nil, fmt.Errorf("unsupported default consistency %q", defaultConsistency)
	}
	if now == nil {
		now = time.Now
	}
	return &PATAuthenticator{
		store:              store,
		defaultConsistency: defaultConsistency,
		now:                now,
	}, nil
}

// Authenticate verifies a knote_pat_... bearer token against AccessTokenStore.
func (a *PATAuthenticator) Authenticate(ctx context.Context, r *http.Request) (PrincipalClaims, error) {
	if a == nil || a.store == nil || r == nil || ctx == nil || ctx.Err() != nil {
		return PrincipalClaims{}, ErrUnauthorized
	}
	rawToken, ok := parseBearerToken(r.Header.Get("Authorization"))
	if !ok || len(rawToken) > maxBearerHeaderBytes {
		return PrincipalClaims{}, ErrUnauthorized
	}
	tokenID, ok := parsePATTokenID(rawToken)
	if !ok {
		return PrincipalClaims{}, ErrUnauthorized
	}
	rec, err := a.store.GetAccessToken(ctx, tokenID)
	if err != nil {
		return PrincipalClaims{}, ErrUnauthorized
	}
	if rec.RevokedAt != nil {
		return PrincipalClaims{}, ErrUnauthorized
	}
	now := a.now().UTC()
	if rec.ExpiresAt != nil && !now.Before(rec.ExpiresAt.UTC()) {
		return PrincipalClaims{}, ErrUnauthorized
	}
	sum := sha256.Sum256([]byte(rawToken))
	gotHash := hex.EncodeToString(sum[:])
	if len(rec.SecretHash) != len(gotHash) || subtle.ConstantTimeCompare([]byte(gotHash), []byte(rec.SecretHash)) != 1 {
		return PrincipalClaims{}, ErrUnauthorized
	}

	sessionID := "pat_" + rec.TokenID
	if headerSession := strings.TrimSpace(r.Header.Get(mcpSessionIDHeaderName)); headerSession != "" {
		if err := validateGatewayToken("session_id", headerSession); err != nil {
			return PrincipalClaims{}, ErrUnauthorized
		}
		sessionID = headerSession
	}
	claims := PrincipalClaims{
		PrincipalID:       rec.PrincipalID,
		IdentityWatermark: "pat_" + rec.TokenID,
		SessionID:         sessionID,
		AgentID:           rec.AgentID,
		Consistency:       a.defaultConsistency,
		ReadOnly:          rec.ReadOnly,
		AllowedKBs:        append([]string(nil), rec.AllowedKBs...),
	}
	if err := claims.Validate(); err != nil {
		return PrincipalClaims{}, ErrUnauthorized
	}
	return claims, nil
}

// CompositeAuthenticator dispatches knote_pat_... bearer tokens exclusively to
// PATAuthenticator and all other bearer tokens to fallback (JWT/JWKS).
type CompositeAuthenticator struct {
	pat      *PATAuthenticator
	fallback Authenticator
}

// NewCompositeAuthenticator builds an Authenticator supporting managed PATs
// alongside an optional JWT/JWKS authenticator.
func NewCompositeAuthenticator(pat *PATAuthenticator, fallback Authenticator) (*CompositeAuthenticator, error) {
	if pat == nil && fallback == nil {
		return nil, fmt.Errorf("composite authenticator requires at least one backend")
	}
	return &CompositeAuthenticator{
		pat:      pat,
		fallback: fallback,
	}, nil
}

// Authenticate routes knote_pat_... tokens to PATAuthenticator and all others
// to fallback without cross-falling-back on invalid PATs.
func (a *CompositeAuthenticator) Authenticate(ctx context.Context, r *http.Request) (PrincipalClaims, error) {
	if a == nil || r == nil || ctx == nil || ctx.Err() != nil {
		return PrincipalClaims{}, ErrUnauthorized
	}
	rawToken, ok := parseBearerToken(r.Header.Get("Authorization"))
	if !ok {
		return PrincipalClaims{}, ErrUnauthorized
	}
	if strings.HasPrefix(rawToken, AccessTokenPrefix) {
		if a.pat == nil {
			return PrincipalClaims{}, ErrUnauthorized
		}
		return a.pat.Authenticate(ctx, r)
	}
	if a.fallback == nil {
		return PrincipalClaims{}, ErrUnauthorized
	}
	return a.fallback.Authenticate(ctx, r)
}

func filterVisibleKBsForClaims(res ListKBsResult, claims PrincipalClaims) ListKBsResult {
	if len(claims.AllowedKBs) == 0 {
		return res
	}
	filtered := make([]KBSummary, 0, len(res.KnowledgeBases))
	defaultAllowed := false
	for _, kb := range res.KnowledgeBases {
		if !claims.AllowsKB(kb.KBID) {
			continue
		}
		if kb.KBID == res.DefaultKB {
			defaultAllowed = true
		}
		filtered = append(filtered, kb)
	}
	defaultKB := res.DefaultKB
	if !defaultAllowed {
		if len(filtered) > 0 {
			defaultKB = filtered[0].KBID
		} else {
			defaultKB = ""
		}
	}
	for i := range filtered {
		filtered[i].IsDefault = filtered[i].KBID == defaultKB
	}
	return ListKBsResult{
		DefaultKB:      defaultKB,
		KnowledgeBases: filtered,
	}
}
