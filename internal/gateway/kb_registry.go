package gateway

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/zzqDeco/knote/internal/knowledge/authorized"
)

var (
	// ErrKBNotFound indicates the requested knowledge base does not exist.
	ErrKBNotFound = errors.New("knowledge base not found")
	// ErrKBInvalidInput indicates malformed knowledge base or organization identifiers.
	ErrKBInvalidInput = errors.New("invalid knowledge base input")
)

// KBRuntime bundles the isolated per-knowledge-base services served by a
// single knote gateway process.
type KBRuntime struct {
	KBID        string
	TenantID    string
	OrgID       string
	Service     *authorized.Service
	Scope       *ScopeManager
	Documents   *authorized.DocumentManager
	Permissions *authorized.PermissionManager
	Reconciler  TupleReconciler
}

// KBSummary is the content-free metadata returned for each visible KB.
type KBSummary struct {
	KBID      string `json:"kb_id"`
	TenantID  string `json:"tenant_id"`
	OrgID     string `json:"organization_id"`
	IsDefault bool   `json:"is_default"`
}

// ListKBsResult lists the knowledge bases visible to the calling principal.
type ListKBsResult struct {
	DefaultKB      string      `json:"default_kb"`
	KnowledgeBases []KBSummary `json:"knowledge_bases"`
}

// KBResolver resolves per-request knowledge base runtimes without coupling
// internal/gateway to internal/controlstore.
type KBResolver interface {
	DefaultKB() string
	ResolveKB(ctx context.Context, kbID string) (*KBRuntime, error)
	ListVisibleKBs(ctx context.Context, principalID string) (ListKBsResult, error)
	CreateKB(ctx context.Context, kbID, orgID string) (KBSummary, error)
}

type singleKBResolver struct {
	defaultKB string
	rt        *KBRuntime
}

func (s *singleKBResolver) DefaultKB() string {
	return s.defaultKB
}

func (s *singleKBResolver) ResolveKB(_ context.Context, kbID string) (*KBRuntime, error) {
	trimmed := strings.TrimSpace(kbID)
	if trimmed == "" || (s.defaultKB != "" && trimmed == s.defaultKB) {
		return s.rt, nil
	}
	return nil, ErrKBNotFound
}

func (s *singleKBResolver) ListVisibleKBs(_ context.Context, _ string) (ListKBsResult, error) {
	var kbs []KBSummary
	if s.rt != nil && s.rt.KBID != "" {
		kbs = []KBSummary{{
			KBID:      s.rt.KBID,
			TenantID:  s.rt.TenantID,
			OrgID:     s.rt.OrgID,
			IsDefault: true,
		}}
	} else {
		kbs = []KBSummary{}
	}
	return ListKBsResult{
		DefaultKB:      s.defaultKB,
		KnowledgeBases: kbs,
	}, nil
}

func (s *singleKBResolver) CreateKB(_ context.Context, _, _ string) (KBSummary, error) {
	return KBSummary{}, ErrKBInvalidInput
}

func extractRequestKB(r *http.Request) string {
	if r == nil {
		return ""
	}
	if kb := strings.TrimSpace(r.URL.Query().Get("kb")); kb != "" {
		return kb
	}
	return strings.TrimSpace(r.Header.Get("X-Knote-KB"))
}
