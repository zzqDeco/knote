package gateway

import (
	"errors"
	"net/http"
	"strings"
	"time"
)

func registerTokenRoutes(
	mux *http.ServeMux,
	cfg ServerConfig,
	resolver KBResolver,
	maxBody int64,
	allowedOrigins map[string]struct{},
	metrics *Metrics,
	audit *adminAuditEmitter,
	observeRoute func(route string, next http.HandlerFunc) http.HandlerFunc,
	guard requestGuardFunc,
) {
	nowFn := func() time.Time {
		if cfg.AdminAuditNow != nil {
			return cfg.AdminAuditNow().UTC()
		}
		return time.Now().UTC()
	}

	authenticateTokenCaller := func(w http.ResponseWriter, r *http.Request, route string) (isAdmin bool, claims PrincipalClaims, release func(), ok bool) {
		if !originAllowed(r.Header.Get("Origin"), allowedOrigins) {
			writeJSONError(w, http.StatusForbidden, "forbidden_origin")
			return false, PrincipalClaims{}, nil, false
		}
		if cfg.AdminToken != "" && authorizeAdminBearer(r.Header.Get("Authorization"), cfg.AdminToken) {
			return true, PrincipalClaims{}, func() {}, true
		}
		claims, release, ok = guard(w, r, route)
		if !ok {
			return false, PrincipalClaims{}, nil, false
		}
		return false, claims, release, true
	}

	mux.HandleFunc("/v1/tokens", observeRoute("/v1/tokens", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodPost:
		default:
			w.Header().Set("Allow", "GET, POST")
			writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed")
			return
		}
		isAdmin, claims, release, ok := authenticateTokenCaller(w, r, "/v1/tokens")
		if !ok {
			return
		}
		defer release()

		if r.Method == http.MethodGet {
			filterPrincipal := strings.TrimSpace(r.URL.Query().Get("principal_id"))
			if !isAdmin {
				if filterPrincipal != "" && filterPrincipal != claims.PrincipalID {
					writeJSONError(w, http.StatusForbidden, "forbidden")
					return
				}
				filterPrincipal = claims.PrincipalID
			}
			stored, err := cfg.TokenStore.ListAccessTokens(r.Context(), filterPrincipal)
			if err != nil {
				if errors.Is(err, ErrAccessTokenInvalidInput) {
					writeJSONError(w, http.StatusBadRequest, "invalid_request")
					return
				}
				writeJSONError(w, http.StatusInternalServerError, "token_list_failed")
				return
			}
			now := nowFn()
			items := make([]AccessTokenMetadata, 0, len(stored))
			for _, rec := range stored {
				items = append(items, storedTokenToMetadata(rec, now))
			}
			writeJSONResponse(w, http.StatusOK, ListAccessTokensResponse{Tokens: items})
			return
		}

		// POST /v1/tokens
		recordAdminCreate := func(status string) {
			if isAdmin {
				metrics.RecordAdminAction("create_token", status)
				audit.emit(AdminAuditEvent{Action: "create_token", Status: status})
			}
		}
		if cfg.ReadOnly || (!isAdmin && claims.ReadOnly) {
			recordAdminCreate("error")
			writeJSONError(w, http.StatusForbidden, "read_only")
			return
		}
		if !isJSONContentType(r.Header.Get("Content-Type")) {
			recordAdminCreate("error")
			writeJSONError(w, http.StatusUnsupportedMediaType, "unsupported_media_type")
			return
		}
		body, status, errMsg := readBoundedBody(w, r.Body, maxBody)
		if status != 0 {
			recordAdminCreate("error")
			writeJSONError(w, status, errMsg)
			return
		}
		var req struct {
			Name        string   `json:"name"`
			PrincipalID string   `json:"principal_id,omitempty"`
			ReadOnly    bool     `json:"read_only,omitempty"`
			AllowedKBs  []string `json:"allowed_kbs,omitempty"`
			AgentID     string   `json:"agent_id,omitempty"`
			TTLSeconds  *int64   `json:"ttl_seconds,omitempty"`
		}
		if err := decodeStrictJSON(body, &req); err != nil {
			recordAdminCreate("error")
			writeJSONError(w, http.StatusBadRequest, "invalid_request")
			return
		}

		targetPrincipal := strings.TrimSpace(req.PrincipalID)
		createdBy := "admin"
		if isAdmin {
			if targetPrincipal == "" {
				recordAdminCreate("error")
				writeJSONError(w, http.StatusBadRequest, "invalid_request")
				return
			}
		} else {
			if targetPrincipal != "" && targetPrincipal != claims.PrincipalID {
				writeJSONError(w, http.StatusForbidden, "forbidden")
				return
			}
			targetPrincipal = claims.PrincipalID
			createdBy = claims.PrincipalID
		}

		allowedKBs, err := normalizeAllowedKBs(req.AllowedKBs)
		if err != nil {
			recordAdminCreate("error")
			writeJSONError(w, http.StatusBadRequest, "invalid_request")
			return
		}
		if !isAdmin && len(claims.AllowedKBs) > 0 {
			if len(allowedKBs) == 0 {
				writeJSONError(w, http.StatusForbidden, "forbidden")
				return
			}
			for _, kb := range allowedKBs {
				if !claims.AllowsKB(kb) {
					writeJSONError(w, http.StatusForbidden, "forbidden")
					return
				}
			}
		}
		if resolver != nil {
			for _, kb := range allowedKBs {
				if _, err := resolver.ResolveKB(r.Context(), kb); err != nil {
					recordAdminCreate("error")
					writeJSONError(w, http.StatusBadRequest, "invalid_request")
					return
				}
			}
		}

		now := nowFn()
		var expiresAt *time.Time
		if req.TTLSeconds != nil {
			secs := *req.TTLSeconds
			if secs < 0 || secs > maxAccessTokenTTLSecs {
				recordAdminCreate("error")
				writeJSONError(w, http.StatusBadRequest, "invalid_request")
				return
			}
			if secs > 0 {
				exp := now.Add(time.Duration(secs) * time.Second)
				expiresAt = &exp
			}
		}

		meta, rawToken, err := MintAccessToken(r.Context(), cfg.TokenStore, MintAccessTokenInput{
			Name:        req.Name,
			PrincipalID: targetPrincipal,
			ReadOnly:    req.ReadOnly,
			AllowedKBs:  allowedKBs,
			AgentID:     req.AgentID,
			CreatedBy:   createdBy,
			ExpiresAt:   expiresAt,
		}, now)
		if err != nil {
			recordAdminCreate("error")
			switch {
			case errors.Is(err, ErrAccessTokenInvalidInput):
				writeJSONError(w, http.StatusBadRequest, "invalid_request")
			case errors.Is(err, ErrAccessTokenConflict):
				writeJSONError(w, http.StatusConflict, "conflict")
			default:
				writeJSONError(w, http.StatusInternalServerError, "token_create_failed")
			}
			return
		}
		recordAdminCreate("ok")
		writeJSONResponse(w, http.StatusCreated, CreateAccessTokenResponse{
			Token:       rawToken,
			AccessToken: meta,
		})
	}))

	mux.HandleFunc("/v1/tokens/", observeRoute("/v1/tokens/{id}", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodDelete {
			w.Header().Set("Allow", http.MethodDelete)
			writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed")
			return
		}
		isAdmin, claims, release, ok := authenticateTokenCaller(w, r, "/v1/tokens/{id}")
		if !ok {
			return
		}
		defer release()

		recordAdminRevoke := func(status string) {
			if isAdmin {
				metrics.RecordAdminAction("revoke_token", status)
				audit.emit(AdminAuditEvent{Action: "revoke_token", Status: status})
			}
		}
		if cfg.ReadOnly || (!isAdmin && claims.ReadOnly) {
			recordAdminRevoke("error")
			writeJSONError(w, http.StatusForbidden, "read_only")
			return
		}

		tokenID := strings.TrimSpace(strings.TrimPrefix(r.URL.Path, "/v1/tokens/"))
		if tokenID == "" || strings.Contains(tokenID, "/") {
			recordAdminRevoke("error")
			writeJSONError(w, http.StatusBadRequest, "invalid_request")
			return
		}

		actor := "admin"
		if !isAdmin {
			actor = claims.PrincipalID
			existing, err := cfg.TokenStore.GetAccessToken(r.Context(), tokenID)
			if err != nil {
				switch {
				case errors.Is(err, ErrAccessTokenInvalidInput):
					writeJSONError(w, http.StatusBadRequest, "invalid_request")
				case errors.Is(err, ErrAccessTokenNotFound):
					writeJSONError(w, http.StatusNotFound, "not_found")
				default:
					writeJSONError(w, http.StatusInternalServerError, "token_revoke_failed")
				}
				return
			}
			// Anti-oracle: foreign token IDs return 404 not_found.
			if existing.PrincipalID != claims.PrincipalID {
				writeJSONError(w, http.StatusNotFound, "not_found")
				return
			}
		}

		revoked, err := cfg.TokenStore.RevokeAccessToken(r.Context(), tokenID, actor)
		if err != nil {
			recordAdminRevoke("error")
			switch {
			case errors.Is(err, ErrAccessTokenInvalidInput):
				writeJSONError(w, http.StatusBadRequest, "invalid_request")
			case errors.Is(err, ErrAccessTokenNotFound):
				writeJSONError(w, http.StatusNotFound, "not_found")
			default:
				writeJSONError(w, http.StatusInternalServerError, "token_revoke_failed")
			}
			return
		}
		recordAdminRevoke("ok")
		writeJSONResponse(w, http.StatusOK, storedTokenToMetadata(revoked, nowFn()))
	}))
}
