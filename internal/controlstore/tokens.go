package controlstore

import (
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/zzqDeco/knote/internal/authz"
)

const (
	accessTokenIDPrefix  = "tok_"
	minAccessTokenIDLen  = 8
	maxAccessTokenIDLen  = 72
	maxAccessTokenName   = 128
	maxAccessTokenAgent  = 128
	maxAccessTokenActor  = 128
	sha256HexDigestBytes = 64
)

func normalizeCreateAccessTokenRequest(req CreateAccessTokenRequest) (CreateAccessTokenRequest, error) {
	req.TenantID = strings.TrimSpace(req.TenantID)
	if err := validateIdentifierToken("tenant_id", req.TenantID); err != nil {
		return CreateAccessTokenRequest{}, err
	}
	req.TokenID = strings.TrimSpace(req.TokenID)
	if err := validateAccessTokenID(req.TokenID); err != nil {
		return CreateAccessTokenRequest{}, err
	}
	req.Name = strings.TrimSpace(req.Name)
	if err := validatePrintableText("name", req.Name, maxAccessTokenName); err != nil {
		return CreateAccessTokenRequest{}, err
	}
	req.PrincipalID = strings.TrimSpace(req.PrincipalID)
	if err := authz.ValidateConcreteUserID(req.PrincipalID); err != nil {
		return CreateAccessTokenRequest{}, fmt.Errorf("%w: principal_id: %v", ErrInvalidInput, err)
	}
	req.SecretHash = strings.TrimSpace(req.SecretHash)
	if !isLowerHexOfLen(req.SecretHash, sha256HexDigestBytes) {
		return CreateAccessTokenRequest{}, fmt.Errorf("%w: secret_hash must be a 64-character lowercase hex SHA-256 digest", ErrInvalidInput)
	}
	if len(req.AllowedKBs) > 0 {
		seen := make(map[string]struct{}, len(req.AllowedKBs))
		normalized := make([]string, 0, len(req.AllowedKBs))
		for _, rawKB := range req.AllowedKBs {
			kb := strings.TrimSpace(rawKB)
			if err := validateIdentifierToken("kb_id", kb); err != nil {
				return CreateAccessTokenRequest{}, err
			}
			if _, dup := seen[kb]; dup {
				continue
			}
			seen[kb] = struct{}{}
			normalized = append(normalized, kb)
		}
		sort.Strings(normalized)
		req.AllowedKBs = normalized
	} else {
		req.AllowedKBs = nil
	}
	req.AgentID = strings.TrimSpace(req.AgentID)
	if req.AgentID != "" {
		if len(req.AgentID) > maxAccessTokenAgent {
			return CreateAccessTokenRequest{}, fmt.Errorf("%w: agent_id must be at most %d characters", ErrInvalidInput, maxAccessTokenAgent)
		}
		for _, r := range req.AgentID {
			if unicode.IsSpace(r) || unicode.IsControl(r) {
				return CreateAccessTokenRequest{}, fmt.Errorf("%w: agent_id contains invalid character", ErrInvalidInput)
			}
		}
	}
	req.CreatedBy = strings.TrimSpace(req.CreatedBy)
	if err := validatePrintableText("created_by", req.CreatedBy, maxAccessTokenActor); err != nil {
		return CreateAccessTokenRequest{}, err
	}
	if req.ExpiresAt != nil {
		exp := req.ExpiresAt.UTC()
		req.ExpiresAt = &exp
	}
	return req, nil
}

func validateAccessTokenID(tokenID string) error {
	if len(tokenID) < minAccessTokenIDLen || len(tokenID) > maxAccessTokenIDLen {
		return fmt.Errorf("%w: token_id must be between %d and %d characters", ErrInvalidInput, minAccessTokenIDLen, maxAccessTokenIDLen)
	}
	if !strings.HasPrefix(tokenID, accessTokenIDPrefix) {
		return fmt.Errorf("%w: token_id must start with %q", ErrInvalidInput, accessTokenIDPrefix)
	}
	suffix := tokenID[len(accessTokenIDPrefix):]
	for i := 0; i < len(suffix); i++ {
		c := suffix[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z')) {
			return fmt.Errorf("%w: token_id suffix must be lowercase ASCII alphanumeric", ErrInvalidInput)
		}
	}
	return nil
}

func validatePrintableText(name, val string, maxRunes int) error {
	if val == "" {
		return fmt.Errorf("%w: %s is required", ErrInvalidInput, name)
	}
	count := 0
	for _, r := range val {
		if unicode.IsControl(r) {
			return fmt.Errorf("%w: %s contains control characters", ErrInvalidInput, name)
		}
		count++
		if count > maxRunes {
			return fmt.Errorf("%w: %s must be at most %d characters", ErrInvalidInput, name, maxRunes)
		}
	}
	return nil
}

func isLowerHexOfLen(val string, want int) bool {
	if len(val) != want {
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

func cloneAccessTokenRecord(in AccessTokenRecord) AccessTokenRecord {
	out := in
	if len(in.AllowedKBs) > 0 {
		out.AllowedKBs = append([]string(nil), in.AllowedKBs...)
	} else {
		out.AllowedKBs = nil
	}
	if in.ExpiresAt != nil {
		t := in.ExpiresAt.UTC()
		out.ExpiresAt = &t
	}
	if in.RevokedAt != nil {
		t := in.RevokedAt.UTC()
		out.RevokedAt = &t
	}
	out.CreatedAt = in.CreatedAt.UTC()
	return out
}

func sortAccessTokenRecords(records []AccessTokenRecord) {
	sort.Slice(records, func(i, j int) bool {
		if !records[i].CreatedAt.Equal(records[j].CreatedAt) {
			return records[i].CreatedAt.After(records[j].CreatedAt)
		}
		return records[i].TokenID < records[j].TokenID
	})
}

func normalizeRevokeActor(actor string) string {
	trimmed := strings.TrimSpace(actor)
	if trimmed == "" {
		return "admin"
	}
	return trimmed
}

func cloneOptionalTime(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	cp := t.UTC()
	return &cp
}
