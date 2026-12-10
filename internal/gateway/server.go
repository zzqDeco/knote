package gateway

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/zzqDeco/knote/internal/knowledge/authorized"
	"github.com/zzqDeco/knote/internal/protocol"
)

const (
	defaultMaxBodyBytes   int64 = 1 << 20 // 1 MiB
	defaultReadHeaderWait       = 5 * time.Second
	defaultReadTimeout          = 30 * time.Second
	defaultWriteTimeout         = 60 * time.Second
	defaultIdleTimeout          = 120 * time.Second
)

// ServerConfig wires the Streamable HTTP MCP endpoint and optional admin routes.
type ServerConfig struct {
	Service        *authorized.Service
	Scope          *ScopeManager
	Authenticator  Authenticator
	AdminToken     string
	AllowedOrigins []string
	ServerVersion  string
	MaxBodyBytes   int64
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
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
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
	})

	mux.HandleFunc("/mcp", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed")
			return
		}
		if !originAllowed(r.Header.Get("Origin"), allowedOrigins) {
			writeJSONError(w, http.StatusForbidden, "forbidden_origin")
			return
		}
		claims, err := cfg.Authenticator.Authenticate(r.Context(), r)
		if err != nil {
			w.Header().Set("WWW-Authenticate", "Bearer")
			writeJSONError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if !isJSONContentType(r.Header.Get("Content-Type")) {
			writeJSONError(w, http.StatusUnsupportedMediaType, "unsupported_media_type")
			return
		}
		body, status, errMsg := readBoundedBody(w, r.Body, maxBody)
		if status != 0 {
			writeJSONError(w, status, errMsg)
			return
		}
		resp, isNotification, malformedHTTP := mcpHandler.HandleRPC(r.Context(), body, claims)
		if isNotification {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		if malformedHTTP {
			writeJSONResponse(w, http.StatusBadRequest, resp)
			return
		}
		writeJSONResponse(w, http.StatusOK, resp)
	})

	if cfg.AdminToken != "" {
		mux.HandleFunc("/v1/admin/refresh", func(w http.ResponseWriter, r *http.Request) {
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
				w.Header().Set("WWW-Authenticate", "Bearer")
				writeJSONError(w, http.StatusUnauthorized, "unauthorized")
				return
			}
			status, err := cfg.Scope.RefreshScope(r.Context())
			if err != nil {
				writeJSONError(w, http.StatusInternalServerError, "refresh_failed")
				return
			}
			writeJSONResponse(w, http.StatusOK, status)
		})

		mux.HandleFunc("/v1/admin/revoke", func(w http.ResponseWriter, r *http.Request) {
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
				w.Header().Set("WWW-Authenticate", "Bearer")
				writeJSONError(w, http.StatusUnauthorized, "unauthorized")
				return
			}
			if !isJSONContentType(r.Header.Get("Content-Type")) {
				writeJSONError(w, http.StatusUnsupportedMediaType, "unsupported_media_type")
				return
			}
			body, status, errMsg := readBoundedBody(w, r.Body, maxBody)
			if status != 0 {
				writeJSONError(w, status, errMsg)
				return
			}
			var req struct {
				ResourceIDs []protocol.ResourceID `json:"resource_ids"`
				Retire      bool                  `json:"retire,omitempty"`
			}
			if err := decodeStrictJSON(body, &req); err != nil {
				writeJSONError(w, http.StatusBadRequest, "invalid_request")
				return
			}
			result, err := cfg.Scope.Revoke(r.Context(), req.ResourceIDs, req.Retire)
			if err != nil {
				writeJSONError(w, http.StatusBadRequest, "invalid_revocation")
				return
			}
			writeJSONResponse(w, http.StatusOK, result)
		})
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
