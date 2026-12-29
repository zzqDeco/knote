package gateway

import (
	"errors"
	"mime"
	"net/http"
	"strconv"
	"strings"

	"github.com/zzqDeco/knote/internal/knowledge/authorized"
)

type requestGuardFunc func(w http.ResponseWriter, r *http.Request, route string) (claims PrincipalClaims, release func(), ok bool)

func registerDocumentRoutes(
	mux *http.ServeMux,
	cfg ServerConfig,
	resolver KBResolver,
	maxBody int64,
	observeRoute func(route string, next http.HandlerFunc) http.HandlerFunc,
	guard requestGuardFunc,
) {
	mux.HandleFunc("/v1/documents", observeRoute("/v1/documents", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed")
			return
		}
		claims, release, ok := guard(w, r, "/v1/documents")
		if !ok {
			return
		}
		defer release()

		rt, err := resolveAuthorizedKBRuntime(r.Context(), resolver, claims, r)
		if err != nil || rt.Documents == nil {
			writeJSONError(w, http.StatusNotFound, "not_found")
			return
		}
		prefix := r.URL.Query().Get("prefix")
		res, err := rt.Documents.ListDocuments(r.Context(), claims.PrincipalID, prefix)
		if err != nil {
			writeDocumentReadError(w, err)
			return
		}
		writeJSONResponse(w, http.StatusOK, res)
	}))

	mux.HandleFunc("/v1/documents:revisions", observeRoute("/v1/documents:revisions", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed")
			return
		}
		claims, release, ok := guard(w, r, "/v1/documents:revisions")
		if !ok {
			return
		}
		defer release()

		rt, err := resolveAuthorizedKBRuntime(r.Context(), resolver, claims, r)
		if err != nil || rt.Documents == nil {
			writeJSONError(w, http.StatusNotFound, "not_found")
			return
		}
		q := r.URL.Query()
		docPath := strings.TrimSpace(q.Get("path"))
		if docPath == "" {
			writeJSONError(w, http.StatusBadRequest, "invalid_request")
			return
		}
		limit, err := parseOptionalPositiveInt(q.Get("limit"))
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid_request")
			return
		}
		res, err := rt.Documents.ListRevisions(r.Context(), claims.PrincipalID, docPath, limit)
		if err != nil {
			writeDocumentReadError(w, err)
			return
		}
		writeJSONResponse(w, http.StatusOK, res)
	}))

	mux.HandleFunc("/v1/documents:restore", observeRoute("/v1/documents:restore", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed")
			return
		}
		claims, release, ok := guard(w, r, "/v1/documents:restore")
		if !ok {
			return
		}
		defer release()

		if cfg.ReadOnly || claims.ReadOnly {
			writeJSONError(w, http.StatusForbidden, "read_only")
			return
		}
		if !isJSONContentType(r.Header.Get("Content-Type")) {
			writeJSONError(w, http.StatusUnsupportedMediaType, "unsupported_media_type")
			return
		}
		rt, err := resolveAuthorizedKBRuntime(r.Context(), resolver, claims, r)
		if err != nil || rt.Documents == nil {
			writeJSONError(w, http.StatusForbidden, "forbidden")
			return
		}
		body, status, errMsg := readBoundedBody(w, r.Body, maxBody)
		if status != 0 {
			writeJSONError(w, status, errMsg)
			return
		}
		var req struct {
			Path     string `json:"path"`
			Revision int64  `json:"revision"`
			IfMatch  string `json:"if_match,omitempty"`
		}
		if err := decodeStrictJSON(body, &req); err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid_request")
			return
		}
		ifMatch := strings.TrimSpace(req.IfMatch)
		if ifMatch == "" {
			ifMatch = parseIfMatchHeader(r.Header.Get("If-Match"))
		}
		res, err := rt.Documents.RestoreDocument(r.Context(), claims.PrincipalID, authorized.RestoreDocumentRequest{
			Path:        req.Path,
			Revision:    req.Revision,
			IfMatchETag: ifMatch,
		})
		if err != nil {
			writeDocumentWriteError(w, err)
			return
		}
		_ = rt.Scope.SyncNow(r.Context())
		w.Header().Set("ETag", res.ETag)
		writeJSONResponse(w, http.StatusOK, res)
	}))

	mux.HandleFunc("/v1/documents:move", observeRoute("/v1/documents:move", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed")
			return
		}
		claims, release, ok := guard(w, r, "/v1/documents:move")
		if !ok {
			return
		}
		defer release()

		if cfg.ReadOnly || claims.ReadOnly {
			writeJSONError(w, http.StatusForbidden, "read_only")
			return
		}
		if !isJSONContentType(r.Header.Get("Content-Type")) {
			writeJSONError(w, http.StatusUnsupportedMediaType, "unsupported_media_type")
			return
		}
		rt, err := resolveAuthorizedKBRuntime(r.Context(), resolver, claims, r)
		if err != nil || rt.Documents == nil {
			writeJSONError(w, http.StatusForbidden, "forbidden")
			return
		}
		body, status, errMsg := readBoundedBody(w, r.Body, maxBody)
		if status != 0 {
			writeJSONError(w, status, errMsg)
			return
		}
		var req struct {
			FromPath string `json:"from_path"`
			ToPath   string `json:"to_path"`
			IfMatch  string `json:"if_match,omitempty"`
		}
		if err := decodeStrictJSON(body, &req); err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid_request")
			return
		}
		ifMatch := strings.TrimSpace(req.IfMatch)
		if ifMatch == "" {
			ifMatch = parseIfMatchHeader(r.Header.Get("If-Match"))
		}
		res, err := rt.Documents.MoveDocument(r.Context(), claims.PrincipalID, req.FromPath, req.ToPath, ifMatch)
		if err != nil {
			writeDocumentWriteError(w, err)
			return
		}
		_ = rt.Scope.SyncNow(r.Context())
		w.Header().Set("ETag", res.ETag)
		writeJSONResponse(w, http.StatusOK, res)
	}))

	mux.HandleFunc("/v1/documents/", observeRoute("/v1/documents/{path}", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodPut, http.MethodPatch, http.MethodDelete:
		default:
			w.Header().Set("Allow", "GET, PUT, PATCH, DELETE")
			writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed")
			return
		}
		claims, release, ok := guard(w, r, "/v1/documents/{path}")
		if !ok {
			return
		}
		defer release()

		docPath := strings.TrimPrefix(r.URL.Path, "/v1/documents/")
		if strings.TrimSpace(docPath) == "" {
			writeJSONError(w, http.StatusBadRequest, "invalid_request")
			return
		}
		rt, err := resolveAuthorizedKBRuntime(r.Context(), resolver, claims, r)
		if err != nil || rt.Documents == nil {
			if r.Method == http.MethodGet {
				writeJSONError(w, http.StatusNotFound, "not_found")
			} else {
				writeJSONError(w, http.StatusForbidden, "forbidden")
			}
			return
		}

		effectiveReadOnly := cfg.ReadOnly || claims.ReadOnly
		switch r.Method {
		case http.MethodGet:
			handleHTTPGetDocument(w, r, rt, claims, docPath)
		case http.MethodPut:
			handleHTTPPutDocument(w, r, effectiveReadOnly, rt, maxBody, claims, docPath)
		case http.MethodPatch:
			handleHTTPPatchDocument(w, r, effectiveReadOnly, rt, maxBody, claims, docPath)
		case http.MethodDelete:
			handleHTTPDeleteDocument(w, r, effectiveReadOnly, rt, claims, docPath)
		}
	}))
}

func handleHTTPGetDocument(
	w http.ResponseWriter,
	r *http.Request,
	rt *KBRuntime,
	claims PrincipalClaims,
	docPath string,
) {
	q := r.URL.Query()
	heading := q.Get("heading")
	revision, err := parseOptionalPositiveInt64(q.Get("revision"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	startLine, err := parseOptionalPositiveInt(q.Get("start_line"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	endLine, err := parseOptionalPositiveInt(q.Get("end_line"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	res, err := rt.Documents.ReadDocument(r.Context(), claims.PrincipalID, authorized.ReadDocumentRequest{
		Path:      docPath,
		Revision:  revision,
		Heading:   heading,
		StartLine: startLine,
		EndLine:   endLine,
	})
	if err != nil {
		writeDocumentReadError(w, err)
		return
	}
	w.Header().Set("ETag", res.ETag)
	writeJSONResponse(w, http.StatusOK, res)
}

func handleHTTPPutDocument(
	w http.ResponseWriter,
	r *http.Request,
	readOnly bool,
	rt *KBRuntime,
	maxBody int64,
	claims PrincipalClaims,
	docPath string,
) {
	if readOnly {
		writeJSONError(w, http.StatusForbidden, "read_only")
		return
	}
	contentType := r.Header.Get("Content-Type")
	isJSON := isJSONContentType(contentType)
	isText := isMarkdownOrPlainContentType(contentType)
	if !isJSON && !isText {
		writeJSONError(w, http.StatusUnsupportedMediaType, "unsupported_media_type")
		return
	}

	body, status, errMsg := readBoundedBody(w, r.Body, maxBody)
	if status != 0 {
		writeJSONError(w, status, errMsg)
		return
	}

	var putReq authorized.PutDocumentRequest
	putReq.Path = docPath
	if isJSON {
		var payload struct {
			Content    string `json:"content"`
			IfMatch    string `json:"if_match,omitempty"`
			CreateOnly bool   `json:"create_only,omitempty"`
		}
		if err := decodeStrictJSON(body, &payload); err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid_request")
			return
		}
		putReq.Content = payload.Content
		putReq.IfMatchETag = strings.TrimSpace(payload.IfMatch)
		putReq.CreateOnly = payload.CreateOnly
	} else {
		putReq.Content = string(body)
	}

	if putReq.IfMatchETag == "" {
		putReq.IfMatchETag = parseIfMatchHeader(r.Header.Get("If-Match"))
	}
	if strings.TrimSpace(r.Header.Get("If-None-Match")) == "*" {
		putReq.CreateOnly = true
	}

	res, err := rt.Documents.PutDocument(r.Context(), claims.PrincipalID, putReq)
	if err != nil {
		writeDocumentWriteError(w, err)
		return
	}
	_ = rt.Scope.SyncNow(r.Context())
	w.Header().Set("ETag", res.ETag)
	code := http.StatusOK
	if res.Created {
		code = http.StatusCreated
	}
	writeJSONResponse(w, code, res)
}

func handleHTTPPatchDocument(
	w http.ResponseWriter,
	r *http.Request,
	readOnly bool,
	rt *KBRuntime,
	maxBody int64,
	claims PrincipalClaims,
	docPath string,
) {
	if readOnly {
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
	var payload struct {
		Heading string                        `json:"heading,omitempty"`
		Content string                        `json:"content,omitempty"`
		Edits   []authorized.DocumentTextEdit `json:"edits,omitempty"`
		IfMatch string                        `json:"if_match,omitempty"`
	}
	if err := decodeStrictJSON(body, &payload); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	ifMatch := strings.TrimSpace(payload.IfMatch)
	if ifMatch == "" {
		ifMatch = parseIfMatchHeader(r.Header.Get("If-Match"))
	}
	res, err := rt.Documents.PatchDocument(r.Context(), claims.PrincipalID, authorized.PatchDocumentRequest{
		Path:        docPath,
		Heading:     payload.Heading,
		Content:     payload.Content,
		Edits:       payload.Edits,
		IfMatchETag: ifMatch,
	})
	if err != nil {
		writeDocumentWriteError(w, err)
		return
	}
	_ = rt.Scope.SyncNow(r.Context())
	w.Header().Set("ETag", res.ETag)
	writeJSONResponse(w, http.StatusOK, res)
}

func handleHTTPDeleteDocument(
	w http.ResponseWriter,
	r *http.Request,
	readOnly bool,
	rt *KBRuntime,
	claims PrincipalClaims,
	docPath string,
) {
	if readOnly {
		writeJSONError(w, http.StatusForbidden, "read_only")
		return
	}
	ifMatch := parseIfMatchHeader(r.Header.Get("If-Match"))
	if ifMatch == "" {
		ifMatch = strings.TrimSpace(r.URL.Query().Get("if_match"))
	}
	res, err := rt.Documents.DeleteDocument(r.Context(), claims.PrincipalID, docPath, ifMatch)
	if err != nil {
		writeDocumentWriteError(w, err)
		return
	}
	_ = rt.Scope.SyncNow(r.Context())
	writeJSONResponse(w, http.StatusOK, res)
}

func writeDocumentReadError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, authorized.ErrDocumentInvalidInput):
		writeJSONError(w, http.StatusBadRequest, "invalid_request")
	case errors.Is(err, authorized.ErrProtectedContentUnavailable):
		writeJSONError(w, http.StatusNotFound, "not_found")
	default:
		writeJSONError(w, http.StatusNotFound, "not_found")
	}
}

func writeDocumentWriteError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, authorized.ErrReadOnlyInstance):
		writeJSONError(w, http.StatusForbidden, "read_only")
	case errors.Is(err, authorized.ErrDocumentConflict):
		writeJSONError(w, http.StatusConflict, "conflict")
	case errors.Is(err, authorized.ErrDocumentInvalidInput):
		writeJSONError(w, http.StatusBadRequest, "invalid_request")
	case errors.Is(err, authorized.ErrProtectedContentUnavailable):
		writeJSONError(w, http.StatusForbidden, "forbidden")
	default:
		writeJSONError(w, http.StatusInternalServerError, "document_write_failed")
	}
}

func parseIfMatchHeader(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	trimmed = strings.TrimPrefix(trimmed, "W/")
	trimmed = strings.Trim(trimmed, `"`)
	return strings.TrimSpace(trimmed)
}

func parseOptionalPositiveInt(raw string) (int, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0, nil
	}
	v, err := strconv.Atoi(trimmed)
	if err != nil || v <= 0 {
		return 0, errors.New("expected positive integer")
	}
	return v, nil
}

func parseOptionalPositiveInt64(raw string) (int64, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0, nil
	}
	v, err := strconv.ParseInt(trimmed, 10, 64)
	if err != nil || v <= 0 {
		return 0, errors.New("expected positive integer")
	}
	return v, nil
}

func isMarkdownOrPlainContentType(headerValue string) bool {
	if strings.TrimSpace(headerValue) == "" {
		return false
	}
	mediaType, _, err := mime.ParseMediaType(headerValue)
	return err == nil && (mediaType == "text/markdown" || mediaType == "text/plain")
}
