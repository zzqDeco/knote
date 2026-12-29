package gateway

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/zzqDeco/knote/internal/knowledge/authorized"
	"github.com/zzqDeco/knote/internal/protocol"
)

// ReconcileResult reports the content-free counts from an admin OpenFGA tuple
// reconciliation pass.
type ReconcileResult struct {
	AuthoritativeCount int `json:"authoritative_count"`
	WrittenCount       int `json:"written_count"`
	DeletedCount       int `json:"deleted_count"`
}

// TupleReconciler replays authoritative control-plane tuples into OpenFGA.
type TupleReconciler interface {
	ReconcileTuples(ctx context.Context, prune bool) (ReconcileResult, error)
}

// TupleReconcilerFunc adapts a function into TupleReconciler.
type TupleReconcilerFunc func(ctx context.Context, prune bool) (ReconcileResult, error)

func (f TupleReconcilerFunc) ReconcileTuples(ctx context.Context, prune bool) (ReconcileResult, error) {
	return f(ctx, prune)
}

const (
	defaultMaxBodyBytes   int64 = 1 << 20 // 1 MiB
	defaultReadHeaderWait       = 5 * time.Second
	defaultReadTimeout          = 30 * time.Second
	defaultWriteTimeout         = 60 * time.Second
	defaultIdleTimeout          = 120 * time.Second
)

// ServerConfig wires the Streamable HTTP MCP endpoint, optional online
// document CRUD endpoints, and optional admin routes.
type ServerConfig struct {
	Service               *authorized.Service
	Scope                 *ScopeManager
	Documents             *authorized.DocumentManager
	Permissions           *authorized.PermissionManager
	Reconciler            TupleReconciler
	BlobGC                *authorized.BlobGarbageCollector
	KBResolver            KBResolver
	TokenStore            AccessTokenStore
	OutboxStatsFunc       func(ctx context.Context) (OutboxMetricsSnapshot, error)
	ReadOnly              bool
	Authenticator         Authenticator
	AdminToken            string
	AllowedOrigins        []string
	ServerVersion         string
	MaxBodyBytes          int64
	RateLimitPerMinute    int
	DistributedLimiter    DistributedRateLimiter
	MaxConcurrentRequests int
	AdminAuditWriter      io.Writer
	AdminAuditNow         func() time.Time
	ErrorLog              io.Writer
	Metrics               *Metrics
	DisableMetrics        bool
	MetricsToken          string
}

// NewHTTPHandler builds the authenticated Streamable HTTP MCP mux.
func NewHTTPHandler(cfg ServerConfig) (http.Handler, error) {
	if cfg.Service == nil || cfg.Scope == nil || cfg.Authenticator == nil {
		return nil, fmt.Errorf("gateway server requires authorized service, scope manager, and authenticator")
	}
	mcpHandler, err := NewMCPHandler(cfg.Service, cfg.Scope, cfg.ServerVersion)
	if err != nil {
		return nil, err
	}
	metrics := cfg.Metrics
	if metrics == nil && !cfg.DisableMetrics {
		metrics = NewMetrics()
	}
	if metrics != nil {
		mcpHandler.SetMetrics(metrics)
	}
	if cfg.ErrorLog != nil {
		mcpHandler.SetErrorLog(cfg.ErrorLog)
	}
	if cfg.Documents != nil {
		mcpHandler.SetDocumentManager(cfg.Documents, cfg.ReadOnly)
	}
	if cfg.Permissions != nil {
		mcpHandler.SetPermissionManager(cfg.Permissions, cfg.ReadOnly)
	}
	if cfg.KBResolver != nil {
		mcpHandler.SetKBResolver(cfg.KBResolver)
	}
	resolver := cfg.KBResolver
	if resolver == nil {
		defaultKB := ""
		defaultTenant := ""
		if st, err := cfg.Scope.Status(context.Background()); err == nil {
			defaultKB = st.KnowledgeBaseID
			defaultTenant = st.TenantID
		}
		resolver = &singleKBResolver{
			defaultKB: defaultKB,
			rt: &KBRuntime{
				KBID:        defaultKB,
				TenantID:    defaultTenant,
				Service:     cfg.Service,
				Scope:       cfg.Scope,
				Documents:   cfg.Documents,
				Permissions: cfg.Permissions,
				Reconciler:  cfg.Reconciler,
			},
		}
	}
	observeRoute := func(route string, next http.HandlerFunc) http.HandlerFunc {
		if metrics == nil {
			return next
		}
		return func(w http.ResponseWriter, r *http.Request) {
			metrics.IncInflight()
			defer metrics.DecInflight()
			start := time.Now()
			rec := &statusResponseWriter{ResponseWriter: w, statusCode: http.StatusOK}
			next(rec, r)
			metrics.RecordHTTPRequest(route, r.Method, rec.statusCode, time.Since(start))
		}
	}
	var limiter *PrincipalRateLimiter
	if cfg.DistributedLimiter == nil && cfg.RateLimitPerMinute > 0 {
		limiter, err = NewPrincipalRateLimiter(cfg.RateLimitPerMinute)
		if err != nil {
			return nil, err
		}
	}
	var sem chan struct{}
	if cfg.MaxConcurrentRequests > 0 {
		sem = make(chan struct{}, cfg.MaxConcurrentRequests)
	}
	audit := newAdminAuditEmitter(cfg.AdminAuditWriter, cfg.AdminAuditNow)

	maxBody := cfg.MaxBodyBytes
	if maxBody <= 0 {
		maxBody = defaultMaxBodyBytes
	}
	allowedOrigins := make(map[string]struct{}, len(cfg.AllowedOrigins))
	for _, origin := range cfg.AllowedOrigins {
		trimmed := strings.TrimSpace(origin)
		if trimmed != "" {
			allowedOrigins[trimmed] = struct{}{}
		}
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", observeRoute("/healthz", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed")
			return
		}
		status, err := cfg.Scope.Status(r.Context())
		if err != nil {
			writeJSONResponse(w, http.StatusServiceUnavailable, map[string]any{
				"status":           "unavailable",
				"projection_ready": false,
			})
			return
		}
		writeJSONResponse(w, http.StatusOK, map[string]any{
			"status":           "ok",
			"backend":          status.Backend,
			"projection_ready": status.ScopeInSync,
		})
	}))

	if !cfg.DisableMetrics && metrics != nil {
		mux.HandleFunc("/metrics", observeRoute("/metrics", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				w.Header().Set("Allow", http.MethodGet)
				writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed")
				return
			}
			if cfg.MetricsToken != "" && !authorizeAdminBearer(r.Header.Get("Authorization"), cfg.MetricsToken) {
				metrics.RecordAuthFailure("/metrics")
				w.Header().Set("WWW-Authenticate", "Bearer")
				writeJSONError(w, http.StatusUnauthorized, "unauthorized")
				return
			}
			var scopePtr *ScopeStatus
			if status, err := cfg.Scope.Status(r.Context()); err == nil {
				scopePtr = &status
			}
			if cfg.OutboxStatsFunc != nil {
				statsCtx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
				if snap, err := cfg.OutboxStatsFunc(statsCtx); err == nil {
					metrics.SetOutboxBacklog(snap.PendingCount, time.Duration(snap.OldestAgeSeconds*float64(time.Second)))
				}
				cancel()
			}
			var payload bytes.Buffer
			if err := metrics.WritePrometheus(&payload, scopePtr); err != nil {
				writeJSONError(w, http.StatusInternalServerError, "metrics_unavailable")
				return
			}
			w.Header().Set("Content-Type", prometheusContentType)
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(payload.Bytes())
		}))
	}

	guard := func(w http.ResponseWriter, r *http.Request, route string) (PrincipalClaims, func(), bool) {
		if !originAllowed(r.Header.Get("Origin"), allowedOrigins) {
			writeJSONError(w, http.StatusForbidden, "forbidden_origin")
			return PrincipalClaims{}, nil, false
		}
		release := func() {}
		if sem != nil {
			select {
			case sem <- struct{}{}:
				release = func() { <-sem }
			default:
				metrics.RecordConcurrencyRejected()
				writeJSONError(w, http.StatusServiceUnavailable, "server_busy")
				return PrincipalClaims{}, nil, false
			}
		}
		claims, err := cfg.Authenticator.Authenticate(r.Context(), r)
		if err != nil {
			release()
			metrics.RecordAuthFailure(route)
			w.Header().Set("WWW-Authenticate", "Bearer")
			writeJSONError(w, http.StatusUnauthorized, "unauthorized")
			return PrincipalClaims{}, nil, false
		}
		if cfg.DistributedLimiter != nil && cfg.RateLimitPerMinute > 0 {
			allowed, retryAfter, limErr := cfg.DistributedLimiter.Allow(r.Context(), claims.PrincipalID, time.Now())
			if limErr != nil {
				release()
				writeJSONError(w, http.StatusServiceUnavailable, "rate_limiter_unavailable")
				return PrincipalClaims{}, nil, false
			}
			if !allowed {
				release()
				metrics.RecordRateLimited()
				retrySecs := int(math.Ceil(retryAfter.Seconds()))
				if retrySecs < 1 {
					retrySecs = 1
				}
				w.Header().Set("Retry-After", strconv.Itoa(retrySecs))
				writeJSONError(w, http.StatusTooManyRequests, "rate_limited")
				return PrincipalClaims{}, nil, false
			}
		} else if limiter != nil {
			if allowed, retryAfter := limiter.Allow(claims.PrincipalID, time.Now()); !allowed {
				release()
				metrics.RecordRateLimited()
				retrySecs := int(math.Ceil(retryAfter.Seconds()))
				if retrySecs < 1 {
					retrySecs = 1
				}
				w.Header().Set("Retry-After", strconv.Itoa(retrySecs))
				writeJSONError(w, http.StatusTooManyRequests, "rate_limited")
				return PrincipalClaims{}, nil, false
			}
		}
		return claims, release, true
	}

	mux.HandleFunc("/mcp", observeRoute("/mcp", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed")
			return
		}
		claims, release, ok := guard(w, r, "/mcp")
		if !ok {
			return
		}
		defer release()
		if !isJSONContentType(r.Header.Get("Content-Type")) {
			writeJSONError(w, http.StatusUnsupportedMediaType, "unsupported_media_type")
			return
		}
		body, status, errMsg := readBoundedBody(w, r.Body, maxBody)
		if status != 0 {
			writeJSONError(w, status, errMsg)
			return
		}
		resp, isNotification, malformedHTTP := mcpHandler.HandleRPCWithKB(r.Context(), body, claims, extractRequestKB(r))
		if isNotification {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		if malformedHTTP {
			writeJSONResponse(w, http.StatusBadRequest, resp)
			return
		}
		writeJSONResponse(w, http.StatusOK, resp)
	}))

	if cfg.Documents != nil || cfg.KBResolver != nil {
		registerDocumentRoutes(mux, cfg, resolver, maxBody, observeRoute, guard)
	}
	if cfg.Permissions != nil || cfg.KBResolver != nil {
		registerPermissionRoutes(mux, cfg, resolver, maxBody, observeRoute, guard)
	}
	if cfg.TokenStore != nil {
		registerTokenRoutes(mux, cfg, resolver, maxBody, allowedOrigins, metrics, audit, observeRoute, guard)
	}
	if cfg.KBResolver != nil {
		mux.HandleFunc("/v1/kbs", observeRoute("/v1/kbs", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				w.Header().Set("Allow", http.MethodGet)
				writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed")
				return
			}
			claims, release, ok := guard(w, r, "/v1/kbs")
			if !ok {
				return
			}
			defer release()
			res, err := cfg.KBResolver.ListVisibleKBs(r.Context(), claims.PrincipalID)
			if err != nil {
				writeJSONError(w, http.StatusInternalServerError, "kb_list_failed")
				return
			}
			writeJSONResponse(w, http.StatusOK, filterVisibleKBsForClaims(res, claims))
		}))
	}

	if cfg.AdminToken != "" {
		mux.HandleFunc("/v1/admin/refresh", observeRoute("/v1/admin/refresh", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				w.Header().Set("Allow", http.MethodPost)
				writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed")
				return
			}
			if !originAllowed(r.Header.Get("Origin"), allowedOrigins) {
				writeJSONError(w, http.StatusForbidden, "forbidden_origin")
				return
			}
			if !authorizeAdminBearer(r.Header.Get("Authorization"), cfg.AdminToken) {
				metrics.RecordAuthFailure("/v1/admin/refresh")
				w.Header().Set("WWW-Authenticate", "Bearer")
				writeJSONError(w, http.StatusUnauthorized, "unauthorized")
				return
			}
			rt, err := resolver.ResolveKB(r.Context(), extractRequestKB(r))
			if err != nil {
				metrics.RecordAdminAction("refresh", "error")
				audit.emit(AdminAuditEvent{Action: "refresh", Status: "error"})
				writeJSONError(w, http.StatusNotFound, "not_found")
				return
			}
			status, err := rt.Scope.RefreshScope(r.Context())
			if err != nil {
				metrics.RecordAdminAction("refresh", "error")
				audit.emit(AdminAuditEvent{
					Action: "refresh",
					Status: "error",
				})
				writeJSONError(w, http.StatusInternalServerError, "refresh_failed")
				return
			}
			metrics.RecordAdminAction("refresh", "ok")
			audit.emit(AdminAuditEvent{
				Action:        "refresh",
				Status:        "ok",
				RevisionEpoch: status.RevisionEpoch,
				CacheEpoch:    status.CacheEpoch,
			})
			writeJSONResponse(w, http.StatusOK, status)
		}))

		mux.HandleFunc("/v1/admin/revoke", observeRoute("/v1/admin/revoke", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				w.Header().Set("Allow", http.MethodPost)
				writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed")
				return
			}
			if !originAllowed(r.Header.Get("Origin"), allowedOrigins) {
				writeJSONError(w, http.StatusForbidden, "forbidden_origin")
				return
			}
			if !authorizeAdminBearer(r.Header.Get("Authorization"), cfg.AdminToken) {
				metrics.RecordAuthFailure("/v1/admin/revoke")
				w.Header().Set("WWW-Authenticate", "Bearer")
				writeJSONError(w, http.StatusUnauthorized, "unauthorized")
				return
			}
			if !isJSONContentType(r.Header.Get("Content-Type")) {
				metrics.RecordAdminAction("revoke", "error")
				audit.emit(AdminAuditEvent{
					Action: "revoke",
					Status: "error",
				})
				writeJSONError(w, http.StatusUnsupportedMediaType, "unsupported_media_type")
				return
			}
			body, status, errMsg := readBoundedBody(w, r.Body, maxBody)
			if status != 0 {
				metrics.RecordAdminAction("revoke", "error")
				audit.emit(AdminAuditEvent{
					Action: "revoke",
					Status: "error",
				})
				writeJSONError(w, status, errMsg)
				return
			}
			var req struct {
				ResourceIDs []protocol.ResourceID `json:"resource_ids,omitempty"`
				SourcePaths []string              `json:"source_paths,omitempty"`
				Retire      bool                  `json:"retire,omitempty"`
			}
			if err := decodeStrictJSON(body, &req); err != nil {
				metrics.RecordAdminAction("revoke", "error")
				audit.emit(AdminAuditEvent{
					Action: "revoke",
					Status: "error",
				})
				writeJSONError(w, http.StatusBadRequest, "invalid_request")
				return
			}
			rt, err := resolver.ResolveKB(r.Context(), extractRequestKB(r))
			if err != nil {
				metrics.RecordAdminAction("revoke", "error")
				audit.emit(AdminAuditEvent{Action: "revoke", Status: "error"})
				writeJSONError(w, http.StatusNotFound, "not_found")
				return
			}
			result, err := rt.Scope.RevokeTargets(r.Context(), req.ResourceIDs, req.SourcePaths, req.Retire)
			if err != nil {
				metrics.RecordAdminAction("revoke", "error")
				audit.emit(AdminAuditEvent{
					Action: "revoke",
					Status: "error",
				})
				writeJSONError(w, http.StatusBadRequest, "invalid_revocation")
				return
			}
			metrics.RecordAdminAction("revoke", "ok")
			audit.emit(AdminAuditEvent{
				Action:        "revoke",
				Status:        "ok",
				RevisionEpoch: result.RevisionEpoch,
				CacheEpoch:    result.CacheEpoch,
				RevokedCount:  result.RevokedCount,
				Retired:       result.Retired,
			})
			writeJSONResponse(w, http.StatusOK, result)
		}))

		if cfg.Reconciler != nil || cfg.KBResolver != nil {
			mux.HandleFunc("/v1/admin/reconcile", observeRoute("/v1/admin/reconcile", func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost {
					w.Header().Set("Allow", http.MethodPost)
					writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed")
					return
				}
				if !originAllowed(r.Header.Get("Origin"), allowedOrigins) {
					writeJSONError(w, http.StatusForbidden, "forbidden_origin")
					return
				}
				if !authorizeAdminBearer(r.Header.Get("Authorization"), cfg.AdminToken) {
					metrics.RecordAuthFailure("/v1/admin/reconcile")
					w.Header().Set("WWW-Authenticate", "Bearer")
					writeJSONError(w, http.StatusUnauthorized, "unauthorized")
					return
				}
				if cfg.ReadOnly {
					metrics.RecordAdminAction("reconcile", "error")
					audit.emit(AdminAuditEvent{Action: "reconcile", Status: "error"})
					writeJSONError(w, http.StatusForbidden, "read_only")
					return
				}
				var req struct {
					Prune bool `json:"prune,omitempty"`
				}
				body, status, errMsg := readBoundedBody(w, r.Body, maxBody)
				if status != 0 {
					metrics.RecordAdminAction("reconcile", "error")
					audit.emit(AdminAuditEvent{Action: "reconcile", Status: "error"})
					writeJSONError(w, status, errMsg)
					return
				}
				if len(bytes.TrimSpace(body)) > 0 {
					if !isJSONContentType(r.Header.Get("Content-Type")) {
						metrics.RecordAdminAction("reconcile", "error")
						audit.emit(AdminAuditEvent{Action: "reconcile", Status: "error"})
						writeJSONError(w, http.StatusUnsupportedMediaType, "unsupported_media_type")
						return
					}
					if err := decodeStrictJSON(body, &req); err != nil {
						metrics.RecordAdminAction("reconcile", "error")
						audit.emit(AdminAuditEvent{Action: "reconcile", Status: "error"})
						writeJSONError(w, http.StatusBadRequest, "invalid_request")
						return
					}
				}
				rt, err := resolver.ResolveKB(r.Context(), extractRequestKB(r))
				if err != nil || rt.Reconciler == nil {
					metrics.RecordAdminAction("reconcile", "error")
					audit.emit(AdminAuditEvent{Action: "reconcile", Status: "error"})
					writeJSONError(w, http.StatusNotFound, "not_found")
					return
				}
				result, err := rt.Reconciler.ReconcileTuples(r.Context(), req.Prune)
				if err != nil {
					metrics.RecordAdminAction("reconcile", "error")
					audit.emit(AdminAuditEvent{Action: "reconcile", Status: "error"})
					writeJSONError(w, http.StatusInternalServerError, "reconcile_failed")
					return
				}
				_ = rt.Scope.SyncNow(r.Context())
				metrics.RecordAdminAction("reconcile", "ok")
				audit.emit(AdminAuditEvent{
					Action: "reconcile",
					Status: "ok",
				})
				writeJSONResponse(w, http.StatusOK, result)
			}))
		}

		if cfg.KBResolver != nil {
			mux.HandleFunc("/v1/admin/kbs", observeRoute("/v1/admin/kbs", func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost {
					w.Header().Set("Allow", http.MethodPost)
					writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed")
					return
				}
				if !originAllowed(r.Header.Get("Origin"), allowedOrigins) {
					writeJSONError(w, http.StatusForbidden, "forbidden_origin")
					return
				}
				if !authorizeAdminBearer(r.Header.Get("Authorization"), cfg.AdminToken) {
					metrics.RecordAuthFailure("/v1/admin/kbs")
					w.Header().Set("WWW-Authenticate", "Bearer")
					writeJSONError(w, http.StatusUnauthorized, "unauthorized")
					return
				}
				if cfg.ReadOnly {
					metrics.RecordAdminAction("create_kb", "error")
					audit.emit(AdminAuditEvent{Action: "create_kb", Status: "error"})
					writeJSONError(w, http.StatusForbidden, "read_only")
					return
				}
				if !isJSONContentType(r.Header.Get("Content-Type")) {
					metrics.RecordAdminAction("create_kb", "error")
					audit.emit(AdminAuditEvent{Action: "create_kb", Status: "error"})
					writeJSONError(w, http.StatusUnsupportedMediaType, "unsupported_media_type")
					return
				}
				body, status, errMsg := readBoundedBody(w, r.Body, maxBody)
				if status != 0 {
					metrics.RecordAdminAction("create_kb", "error")
					audit.emit(AdminAuditEvent{Action: "create_kb", Status: "error"})
					writeJSONError(w, status, errMsg)
					return
				}
				var req struct {
					KBID  string `json:"kb_id"`
					OrgID string `json:"organization_id,omitempty"`
				}
				if err := decodeStrictJSON(body, &req); err != nil || strings.TrimSpace(req.KBID) == "" {
					metrics.RecordAdminAction("create_kb", "error")
					audit.emit(AdminAuditEvent{Action: "create_kb", Status: "error"})
					writeJSONError(w, http.StatusBadRequest, "invalid_request")
					return
				}
				summary, err := cfg.KBResolver.CreateKB(r.Context(), req.KBID, req.OrgID)
				if err != nil {
					metrics.RecordAdminAction("create_kb", "error")
					audit.emit(AdminAuditEvent{Action: "create_kb", Status: "error"})
					if errors.Is(err, authorized.ErrReadOnlyInstance) {
						writeJSONError(w, http.StatusForbidden, "read_only")
						return
					}
					if errors.Is(err, ErrKBInvalidInput) {
						writeJSONError(w, http.StatusBadRequest, "invalid_request")
						return
					}
					writeJSONError(w, http.StatusInternalServerError, "create_kb_failed")
					return
				}
				metrics.RecordAdminAction("create_kb", "ok")
				audit.emit(AdminAuditEvent{Action: "create_kb", Status: "ok"})
				writeJSONResponse(w, http.StatusCreated, summary)
			}))
		}

		if cfg.BlobGC != nil {
			mux.HandleFunc("/v1/admin/gc", observeRoute("/v1/admin/gc", func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost {
					w.Header().Set("Allow", http.MethodPost)
					writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed")
					return
				}
				if !originAllowed(r.Header.Get("Origin"), allowedOrigins) {
					writeJSONError(w, http.StatusForbidden, "forbidden_origin")
					return
				}
				if !authorizeAdminBearer(r.Header.Get("Authorization"), cfg.AdminToken) {
					metrics.RecordAuthFailure("/v1/admin/gc")
					w.Header().Set("WWW-Authenticate", "Bearer")
					writeJSONError(w, http.StatusUnauthorized, "unauthorized")
					return
				}
				var req struct {
					DryRun        bool   `json:"dry_run,omitempty"`
					MinAgeSeconds *int64 `json:"min_age_seconds,omitempty"`
				}
				body, status, errMsg := readBoundedBody(w, r.Body, maxBody)
				if status != 0 {
					metrics.RecordAdminAction("gc", "error")
					audit.emit(AdminAuditEvent{Action: "gc", Status: "error"})
					writeJSONError(w, status, errMsg)
					return
				}
				if len(bytes.TrimSpace(body)) > 0 {
					if !isJSONContentType(r.Header.Get("Content-Type")) {
						metrics.RecordAdminAction("gc", "error")
						audit.emit(AdminAuditEvent{Action: "gc", Status: "error"})
						writeJSONError(w, http.StatusUnsupportedMediaType, "unsupported_media_type")
						return
					}
					if err := decodeStrictJSON(body, &req); err != nil {
						metrics.RecordAdminAction("gc", "error")
						audit.emit(AdminAuditEvent{Action: "gc", Status: "error"})
						writeJSONError(w, http.StatusBadRequest, "invalid_request")
						return
					}
				}
				minAge := authorized.DefaultGCMinAge
				if req.MinAgeSeconds != nil {
					if *req.MinAgeSeconds < 0 {
						metrics.RecordAdminAction("gc", "error")
						audit.emit(AdminAuditEvent{Action: "gc", Status: "error"})
						writeJSONError(w, http.StatusBadRequest, "invalid_request")
						return
					}
					minAge = time.Duration(*req.MinAgeSeconds) * time.Second
				}
				if !req.DryRun && cfg.ReadOnly {
					metrics.RecordAdminAction("gc", "error")
					audit.emit(AdminAuditEvent{Action: "gc", Status: "error"})
					writeJSONError(w, http.StatusForbidden, "read_only")
					return
				}
				result, err := cfg.BlobGC.Collect(r.Context(), authorized.BlobGCOptions{
					DryRun: req.DryRun,
					MinAge: minAge,
				})
				if err != nil {
					metrics.RecordAdminAction("gc", "error")
					metrics.RecordBlobGC("manual", "error", 0, 0)
					audit.emit(AdminAuditEvent{Action: "gc", Status: "error"})
					if errors.Is(err, authorized.ErrReadOnlyInstance) {
						writeJSONError(w, http.StatusForbidden, "read_only")
						return
					}
					if errors.Is(err, authorized.ErrDocumentInvalidInput) {
						writeJSONError(w, http.StatusBadRequest, "invalid_request")
						return
					}
					writeJSONError(w, http.StatusInternalServerError, "gc_failed")
					return
				}
				metrics.RecordAdminAction("gc", "ok")
				metrics.RecordBlobGC("manual", "ok", result.DeletedBlobs, result.ReclaimedBytes)
				audit.emit(AdminAuditEvent{
					Action: "gc",
					Status: "ok",
				})
				writeJSONResponse(w, http.StatusOK, result)
			}))
		}
	}

	return mux, nil
}

// NewHTTPServer creates an http.Server configured with defensive production timeouts.
func NewHTTPServer(listenAddr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              listenAddr,
		Handler:           handler,
		ReadHeaderTimeout: defaultReadHeaderWait,
		ReadTimeout:       defaultReadTimeout,
		WriteTimeout:      defaultWriteTimeout,
		IdleTimeout:       defaultIdleTimeout,
	}
}

func resolveAuthorizedKBRuntime(ctx context.Context, resolver KBResolver, claims PrincipalClaims, r *http.Request) (*KBRuntime, error) {
	if resolver == nil {
		return nil, ErrKBNotFound
	}
	reqKB := extractRequestKB(r)
	if reqKB == "" && len(claims.AllowedKBs) == 1 {
		reqKB = claims.AllowedKBs[0]
	}
	if reqKB != "" && !claims.AllowsKB(reqKB) {
		return nil, ErrKBNotFound
	}
	rt, err := resolver.ResolveKB(ctx, reqKB)
	if err != nil || rt == nil {
		return nil, ErrKBNotFound
	}
	resolvedKB := strings.TrimSpace(rt.KBID)
	if resolvedKB == "" && rt.Scope != nil {
		if st, stErr := rt.Scope.Status(ctx); stErr == nil {
			resolvedKB = strings.TrimSpace(st.KnowledgeBaseID)
		}
	}
	if resolvedKB != "" && !claims.AllowsKB(resolvedKB) {
		return nil, ErrKBNotFound
	}
	return rt, nil
}

func originAllowed(origin string, allowed map[string]struct{}) bool {
	if strings.TrimSpace(origin) == "" {
		return true
	}
	_, ok := allowed[origin]
	return ok
}

func isJSONContentType(headerValue string) bool {
	if strings.TrimSpace(headerValue) == "" {
		return false
	}
	mediaType, _, err := mime.ParseMediaType(headerValue)
	return err == nil && mediaType == "application/json"
}

func authorizeAdminBearer(headerValue, expectedToken string) bool {
	if expectedToken == "" {
		return false
	}
	token, ok := parseBearerToken(headerValue)
	if !ok {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(token), []byte(expectedToken)) == 1
}

func readBoundedBody(w http.ResponseWriter, body io.ReadCloser, maxBytes int64) ([]byte, int, string) {
	limited := http.MaxBytesReader(w, body, maxBytes)
	defer limited.Close()
	data, err := io.ReadAll(limited)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return nil, http.StatusRequestEntityTooLarge, "request_too_large"
		}
		return nil, http.StatusBadRequest, "invalid_body"
	}
	return data, 0, ""
}

func writeJSONResponse(w http.ResponseWriter, statusCode int, payload any) {
	encoded, err := json.Marshal(payload)
	if err != nil {
		http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(statusCode)
	_, _ = w.Write(append(encoded, '\n'))
}

func writeJSONError(w http.ResponseWriter, statusCode int, code string) {
	writeJSONResponse(w, statusCode, map[string]string{"error": code})
}

type statusResponseWriter struct {
	http.ResponseWriter
	statusCode  int
	wroteHeader bool
}

func (w *statusResponseWriter) WriteHeader(code int) {
	if !w.wroteHeader {
		w.statusCode = code
		w.wroteHeader = true
	}
	w.ResponseWriter.WriteHeader(code)
}
