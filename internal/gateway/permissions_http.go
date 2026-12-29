package gateway

import (
	"errors"
	"net/http"

	"github.com/zzqDeco/knote/internal/knowledge/authorized"
)

func registerPermissionRoutes(
	mux *http.ServeMux,
	cfg ServerConfig,
	resolver KBResolver,
	maxBody int64,
	observeRoute func(route string, next http.HandlerFunc) http.HandlerFunc,
	guard requestGuardFunc,
) {
	mux.HandleFunc("/v1/permissions", observeRoute("/v1/permissions", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodPost:
		default:
			w.Header().Set("Allow", "GET, POST")
			writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed")
			return
		}
		claims, release, ok := guard(w, r, "/v1/permissions")
		if !ok {
			return
		}
		defer release()

		rt, err := resolveAuthorizedKBRuntime(r.Context(), resolver, claims, r)
		if err != nil || rt.Permissions == nil {
			if r.Method == http.MethodGet {
				writeJSONError(w, http.StatusNotFound, "not_found")
			} else {
				writeJSONError(w, http.StatusForbidden, "forbidden")
			}
			return
		}

		if r.Method == http.MethodGet {
			q := r.URL.Query()
			res, err := rt.Permissions.GetPermissions(r.Context(), claims.PrincipalID, authorized.GetPermissionsRequest{
				TargetType: q.Get("target_type"),
				Target:     q.Get("target"),
			})
			if err != nil {
				writePermissionError(w, err)
				return
			}
			writeJSONResponse(w, http.StatusOK, res)
			return
		}

		if cfg.ReadOnly || claims.ReadOnly {
			writeJSONError(w, http.StatusForbidden, "read_only")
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
		var req authorized.UpdatePermissionsRequest
		if err := decodeStrictJSON(body, &req); err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid_request")
			return
		}
		res, err := rt.Permissions.UpdatePermissions(r.Context(), claims.PrincipalID, req)
		if err != nil {
			writePermissionError(w, err)
			return
		}
		_ = rt.Scope.SyncNow(r.Context())
		writeJSONResponse(w, http.StatusOK, res)
	}))
}

func writePermissionError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, authorized.ErrReadOnlyInstance):
		writeJSONError(w, http.StatusForbidden, "read_only")
	case errors.Is(err, authorized.ErrLastOrganizationAdmin):
		writeJSONError(w, http.StatusConflict, "last_organization_admin")
	case errors.Is(err, authorized.ErrPermissionInvalidInput):
		writeJSONError(w, http.StatusBadRequest, "invalid_request")
	case errors.Is(err, authorized.ErrProtectedContentUnavailable):
		writeJSONError(w, http.StatusForbidden, "forbidden")
	default:
		writeJSONError(w, http.StatusInternalServerError, "permission_operation_failed")
	}
}
