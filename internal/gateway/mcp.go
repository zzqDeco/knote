package gateway

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/zzqDeco/knote/internal/knowledge/authorized"
	"github.com/zzqDeco/knote/internal/knowledge/primitive"
	"github.com/zzqDeco/knote/internal/protocol"
)

const (
	// MCPProtocolVersion is the Streamable HTTP / Stdio MCP revision implemented by knote.
	MCPProtocolVersion = "2025-03-26"

	jsonRPCParseError     = -32700
	jsonRPCInvalidRequest = -32600
	jsonRPCMethodNotFound = -32601
	jsonRPCInvalidParams  = -32602
	jsonRPCInternalError  = -32603

	maxStdioMessageBytes = 1 << 20 // 1 MiB
)

// MCPHandler implements MCP JSON-RPC 2.0 over Streamable HTTP and stdio.
type MCPHandler struct {
	service       *authorized.Service
	scope         *ScopeManager
	serverVersion string
	metrics       *Metrics
	errorLogMu    sync.Mutex
	errorLog      io.Writer
	documents     *authorized.DocumentManager
	permissions   *authorized.PermissionManager
	kbResolver    KBResolver
	readOnly      bool
}

// SetKBResolver attaches a multi-KB resolver so MCP tools can route across
// multiple isolated knowledge bases hosted in one gateway process.
func (h *MCPHandler) SetKBResolver(r KBResolver) {
	if h == nil {
		return
	}
	h.kbResolver = r
}

func (h *MCPHandler) resolveToolRuntimeForClaims(ctx context.Context, claims PrincipalClaims, argKB, defaultKB string) (*KBRuntime, error) {
	targetKB := strings.TrimSpace(argKB)
	if targetKB == "" {
		targetKB = strings.TrimSpace(defaultKB)
	}
	if targetKB == "" && len(claims.AllowedKBs) == 1 {
		targetKB = claims.AllowedKBs[0]
	}
	if targetKB != "" && !claims.AllowsKB(targetKB) {
		return nil, ErrKBNotFound
	}
	if h.kbResolver != nil {
		rt, err := h.kbResolver.ResolveKB(ctx, targetKB)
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
	resolvedKB := ""
	if h.scope != nil {
		if status, err := h.scope.Status(ctx); err == nil {
			resolvedKB = strings.TrimSpace(status.KnowledgeBaseID)
		}
	}
	if targetKB != "" && resolvedKB != targetKB {
		return nil, ErrKBNotFound
	}
	if resolvedKB != "" && !claims.AllowsKB(resolvedKB) {
		return nil, ErrKBNotFound
	}
	return &KBRuntime{
		KBID:        resolvedKB,
		Service:     h.service,
		Scope:       h.scope,
		Documents:   h.documents,
		Permissions: h.permissions,
	}, nil
}

// SetMetrics attaches an optional content-free Prometheus metrics collector.
func (h *MCPHandler) SetMetrics(m *Metrics) {
	if h == nil {
		return
	}
	h.metrics = m
}

// SetErrorLog attaches an optional io.Writer for strictly content-free JSON
// operational warnings on genuine server-side backend/timeout failures.
func (h *MCPHandler) SetErrorLog(w io.Writer) {
	if h == nil {
		return
	}
	h.errorLogMu.Lock()
	h.errorLog = w
	h.errorLogMu.Unlock()
}

func (h *MCPHandler) recordBackendFailure(tool, kb, reason string, d time.Duration) {
	if h == nil || reason == "" {
		return
	}
	h.metrics.RecordBackendError(tool, reason)
	h.errorLogMu.Lock()
	w := h.errorLog
	if w != nil {
		line, err := json.Marshal(struct {
			TS         string `json:"ts"`
			Level      string `json:"level"`
			Event      string `json:"event"`
			Tool       string `json:"tool"`
			KB         string `json:"kb,omitempty"`
			Reason     string `json:"reason"`
			DurationMS int64  `json:"duration_ms"`
		}{
			TS:         time.Now().UTC().Format(time.RFC3339Nano),
			Level:      "warn",
			Event:      "mcp_backend_error",
			Tool:       normalizeMetricTool(tool),
			KB:         strings.TrimSpace(kb),
			Reason:     normalizeMetricBackendErrorReason(reason),
			DurationMS: d.Milliseconds(),
		})
		if err == nil {
			_, _ = w.Write(append(line, '\n'))
		}
	}
	h.errorLogMu.Unlock()
}

// SetDocumentManager attaches an optional online DocumentManager enabling
// account-permissioned document browsing and (when !readOnly) CRUD tools.
func (h *MCPHandler) SetDocumentManager(dm *authorized.DocumentManager, readOnly bool) {
	if h == nil {
		return
	}
	h.documents = dm
	h.readOnly = h.readOnly || readOnly
}

// SetPermissionManager attaches an optional online PermissionManager enabling
// delegated ReBAC permission inspection and (when !readOnly) update tools.
func (h *MCPHandler) SetPermissionManager(pm *authorized.PermissionManager, readOnly bool) {
	if h == nil {
		return
	}
	h.permissions = pm
	h.readOnly = h.readOnly || readOnly
}

// NewMCPHandler constructs an MCP protocol handler backed by the Evidence-First
// authorized service and server-side scope manager.
func NewMCPHandler(service *authorized.Service, scope *ScopeManager, serverVersion string) (*MCPHandler, error) {
	if service == nil || scope == nil {
		return nil, fmt.Errorf("MCP handler requires authorized service and scope manager")
	}
	if strings.TrimSpace(serverVersion) == "" {
		serverVersion = "dev"
	}
	return &MCPHandler{
		service:       service,
		scope:         scope,
		serverVersion: serverVersion,
	}, nil
}

type jsonRPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type jsonRPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *jsonRPCError   `json:"error,omitempty"`
}

type jsonRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type mcpToolDefinition struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

type mcpTextContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type mcpCallToolResult struct {
	Content           []mcpTextContent `json:"content"`
	StructuredContent any              `json:"structuredContent,omitempty"`
	IsError           bool             `json:"isError"`
}

// RetrieveEvidenceOutput is the structured Evidence-First response returned by
// knote_retrieve_evidence without inner LLM generation.
type RetrieveEvidenceOutput struct {
	Mode                  string                   `json:"mode"`
	ProjectionVersion     string                   `json:"projection_version"`
	VisibilityFingerprint string                   `json:"visibility_fingerprint"`
	EvidencePackage       protocol.EvidencePackage `json:"evidence_package"`
	Paths                 []primitive.GeneratePath `json:"paths,omitempty"`
}

type retrieveEvidenceArgs struct {
	KB           string `json:"kb,omitempty"`
	Query        string `json:"query"`
	IncludePaths bool   `json:"include_paths,omitempty"`
	TopK         int    `json:"top_k,omitempty"`
	PathPrefix   string `json:"path_prefix,omitempty"`
}

type openCitationArgs struct {
	KB              string          `json:"kb,omitempty"`
	EvidencePackage json.RawMessage `json:"evidence_package"`
	CitationHandle  string          `json:"citation_handle"`
}

type scopeStatusArgs struct {
	KB string `json:"kb,omitempty"`
}

type listDocumentsArgs struct {
	KB         string `json:"kb,omitempty"`
	PathPrefix string `json:"path_prefix,omitempty"`
}

type readDocumentArgs struct {
	KB        string `json:"kb,omitempty"`
	Path      string `json:"path"`
	Revision  int64  `json:"revision,omitempty"`
	Heading   string `json:"heading,omitempty"`
	StartLine int    `json:"start_line,omitempty"`
	EndLine   int    `json:"end_line,omitempty"`
}

type listRevisionsArgs struct {
	KB    string `json:"kb,omitempty"`
	Path  string `json:"path"`
	Limit int    `json:"limit,omitempty"`
}

type restoreDocumentArgs struct {
	KB       string `json:"kb,omitempty"`
	Path     string `json:"path"`
	Revision int64  `json:"revision"`
	IfMatch  string `json:"if_match,omitempty"`
}

type putDocumentArgs struct {
	KB         string `json:"kb,omitempty"`
	Path       string `json:"path"`
	Content    string `json:"content"`
	IfMatch    string `json:"if_match,omitempty"`
	CreateOnly bool   `json:"create_only,omitempty"`
}

type patchDocumentArgs struct {
	KB      string                        `json:"kb,omitempty"`
	Path    string                        `json:"path"`
	Heading string                        `json:"heading,omitempty"`
	Content string                        `json:"content,omitempty"`
	Edits   []authorized.DocumentTextEdit `json:"edits,omitempty"`
	IfMatch string                        `json:"if_match,omitempty"`
}

type deleteDocumentArgs struct {
	KB      string `json:"kb,omitempty"`
	Path    string `json:"path"`
	IfMatch string `json:"if_match,omitempty"`
}

type moveDocumentArgs struct {
	KB       string `json:"kb,omitempty"`
	FromPath string `json:"from_path"`
	ToPath   string `json:"to_path"`
	IfMatch  string `json:"if_match,omitempty"`
}

type getPermissionsArgs struct {
	KB         string `json:"kb,omitempty"`
	TargetType string `json:"target_type"`
	Target     string `json:"target,omitempty"`
}

type updatePermissionsArgs struct {
	KB         string                            `json:"kb,omitempty"`
	TargetType string                            `json:"target_type"`
	Target     string                            `json:"target,omitempty"`
	Grants     []authorized.PermissionGrantInput `json:"grants,omitempty"`
	Revokes    []authorized.PermissionGrantInput `json:"revokes,omitempty"`
}

// ServeStdio runs newline-delimited MCP JSON-RPC 2.0 over stdin/stdout using
// trusted process-level claims.
func (h *MCPHandler) ServeStdio(
	ctx context.Context,
	r io.Reader,
	w io.Writer,
	claims PrincipalClaims,
) error {
	if h == nil || r == nil || w == nil || ctx == nil {
		return fmt.Errorf("stdio server requires valid handler, streams, and context")
	}
	if err := claims.Validate(); err != nil {
		return err
	}
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64<<10), maxStdioMessageBytes)

	var writeMu sync.Mutex
	writeLine := func(resp jsonRPCResponse) error {
		encoded, err := json.Marshal(resp)
		if err != nil {
			return err
		}
		writeMu.Lock()
		defer writeMu.Unlock()
		if _, err := w.Write(append(encoded, '\n')); err != nil {
			return err
		}
		return nil
	}

	for scanner.Scan() {
		if err := ctx.Err(); err != nil {
			return nil
		}
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		resp, isNotification, _ := h.HandleRPC(ctx, line, claims)
		if isNotification {
			continue
		}
		if err := writeLine(resp); err != nil {
			return err
		}
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	return nil
}

// HandleRPC processes a single MCP JSON-RPC 2.0 request. It returns the response
// object, whether the request was a notification (requiring no response), and
// whether the payload itself failed JSON parsing/framing (suggesting HTTP 400).
func (h *MCPHandler) HandleRPC(
	ctx context.Context,
	raw []byte,
	claims PrincipalClaims,
) (resp jsonRPCResponse, isNotification bool, malformedHTTP bool) {
	return h.HandleRPCWithKB(ctx, raw, claims, "")
}

// HandleRPCWithKB processes a single MCP JSON-RPC 2.0 request using defaultKB
// when a tool call omits an explicit "kb" argument.
func (h *MCPHandler) HandleRPCWithKB(
	ctx context.Context,
	raw []byte,
	claims PrincipalClaims,
	defaultKB string,
) (resp jsonRPCResponse, isNotification bool, malformedHTTP bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		h.metrics.RecordMCPRPC("invalid", "error")
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      json.RawMessage("null"),
			Error:   &jsonRPCError{Code: jsonRPCParseError, Message: "invalid JSON-RPC payload"},
		}, false, true
	}

	var req jsonRPCRequest
	if err := decodeStrictJSON(trimmed, &req); err != nil {
		h.metrics.RecordMCPRPC("invalid", "error")
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      json.RawMessage("null"),
			Error:   &jsonRPCError{Code: jsonRPCParseError, Message: "invalid JSON-RPC request"},
		}, false, true
	}
	id := normalizeRPCID(req.ID)
	if req.JSONRPC != "2.0" || strings.TrimSpace(req.Method) == "" {
		h.metrics.RecordMCPRPC("invalid", "error")
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      id,
			Error:   &jsonRPCError{Code: jsonRPCInvalidRequest, Message: "invalid JSON-RPC 2.0 request"},
		}, false, true
	}
	if len(bytes.TrimSpace(req.ID)) == 0 && strings.HasPrefix(req.Method, "notifications/") {
		h.metrics.RecordMCPRPC(req.Method, "ok")
		return jsonRPCResponse{}, true, false
	}

	switch req.Method {
	case "initialize":
		result, rpcErr := h.handleInitialize(req.Params)
		h.recordRPCOutcome("initialize", rpcErr)
		return buildRPCResponse(id, result, rpcErr), false, false
	case "notifications/initialized":
		h.metrics.RecordMCPRPC("notifications/initialized", "ok")
		return jsonRPCResponse{}, true, false
	case "ping":
		h.metrics.RecordMCPRPC("ping", "ok")
		return buildRPCResponse(id, struct{}{}, nil), false, false
	case "tools/list":
		h.metrics.RecordMCPRPC("tools/list", "ok")
		return buildRPCResponse(id, map[string]any{"tools": h.toolDefinitionsForClaims(claims)}, nil), false, false
	case "tools/call":
		result, rpcErr := h.handleToolCall(ctx, req.Params, claims, defaultKB)
		h.recordRPCOutcome("tools/call", rpcErr)
		return buildRPCResponse(id, result, rpcErr), false, false
	default:
		h.metrics.RecordMCPRPC(req.Method, "error")
		return buildRPCResponse(id, nil, &jsonRPCError{
			Code:    jsonRPCMethodNotFound,
			Message: "method not found",
		}), false, false
	}
}

func (h *MCPHandler) recordRPCOutcome(method string, rpcErr *jsonRPCError) {
	if rpcErr != nil {
		h.metrics.RecordMCPRPC(method, "error")
		return
	}
	h.metrics.RecordMCPRPC(method, "ok")
}

func (h *MCPHandler) handleInitialize(rawParams json.RawMessage) (any, *jsonRPCError) {
	if trimmed := bytes.TrimSpace(rawParams); len(trimmed) > 0 && string(trimmed) != "null" {
		var params map[string]any
		if err := json.Unmarshal(trimmed, &params); err != nil {
			return nil, &jsonRPCError{Code: jsonRPCInvalidParams, Message: "invalid initialize params"}
		}
	}
	return map[string]any{
		"protocolVersion": MCPProtocolVersion,
		"capabilities": map[string]any{
			"tools": map[string]any{
				"listChanged": false,
			},
		},
		"serverInfo": map[string]any{
			"name":    "knote",
			"version": h.serverVersion,
		},
	}, nil
}

func (h *MCPHandler) handleToolCall(
	ctx context.Context,
	rawParams json.RawMessage,
	claims PrincipalClaims,
	defaultKB string,
) (any, *jsonRPCError) {
	params, err := decodeToolCallParams(rawParams)
	if err != nil {
		return nil, &jsonRPCError{Code: jsonRPCInvalidParams, Message: "invalid tools/call params"}
	}
	if strings.TrimSpace(params.Name) == "" {
		h.metrics.RecordMCPToolCall("unknown", "invalid_params", 0)
		return nil, &jsonRPCError{Code: jsonRPCInvalidParams, Message: "tool name is required"}
	}

	start := time.Now()
	recordResult := func(tool string, res mcpCallToolResult) mcpCallToolResult {
		outcome := "ok"
		if res.IsError {
			outcome = "tool_error"
		}
		h.metrics.RecordMCPToolCall(tool, outcome, time.Since(start))
		return res
	}

	switch params.Name {
	case "knote_list_kbs":
		if h.kbResolver == nil {
			h.metrics.RecordMCPToolCall(params.Name, "invalid_params", time.Since(start))
			return nil, &jsonRPCError{Code: jsonRPCInvalidParams, Message: "unknown tool"}
		}
		var args struct{}
		if trimmed := bytes.TrimSpace(params.Arguments); len(trimmed) > 0 && string(trimmed) != "null" {
			if err := decodeStrictJSON(trimmed, &args); err != nil {
				h.metrics.RecordMCPToolCall(params.Name, "invalid_params", time.Since(start))
				return nil, &jsonRPCError{Code: jsonRPCInvalidParams, Message: "invalid knote_list_kbs arguments"}
			}
		}
		res, err := h.kbResolver.ListVisibleKBs(ctx, claims.PrincipalID)
		if err != nil {
			return recordResult(params.Name, mcpToolError(authorized.ErrProtectedContentUnavailable.Error())), nil
		}
		return recordResult(params.Name, mcpToolSuccess(filterVisibleKBsForClaims(res, claims))), nil

	case "knote_retrieve_evidence":
		var args retrieveEvidenceArgs
		if err := decodeStrictJSON(params.Arguments, &args); err != nil ||
			strings.TrimSpace(args.Query) == "" ||
			args.TopK < 0 || args.TopK > protocol.MaxQueryTopK {
			h.metrics.RecordMCPToolCall(params.Name, "invalid_params", time.Since(start))
			return nil, &jsonRPCError{Code: jsonRPCInvalidParams, Message: "invalid knote_retrieve_evidence arguments"}
		}
		if args.PathPrefix != "" {
			if _, err := protocol.NormalizeQueryPathPrefix(args.PathPrefix); err != nil {
				h.metrics.RecordMCPToolCall(params.Name, "invalid_params", time.Since(start))
				return nil, &jsonRPCError{Code: jsonRPCInvalidParams, Message: "invalid knote_retrieve_evidence arguments"}
			}
		}
		return recordResult(params.Name, h.callRetrieveEvidence(ctx, claims, args, defaultKB)), nil

	case "knote_open_citation":
		var args openCitationArgs
		if err := decodeStrictJSON(params.Arguments, &args); err != nil || strings.TrimSpace(args.CitationHandle) == "" {
			h.metrics.RecordMCPToolCall(params.Name, "invalid_params", time.Since(start))
			return nil, &jsonRPCError{Code: jsonRPCInvalidParams, Message: "invalid knote_open_citation arguments"}
		}
		var pkg protocol.EvidencePackage
		if err := decodeStrictJSON(args.EvidencePackage, &pkg); err != nil {
			h.metrics.RecordMCPToolCall(params.Name, "invalid_params", time.Since(start))
			return nil, &jsonRPCError{Code: jsonRPCInvalidParams, Message: "invalid evidence_package argument"}
		}
		return recordResult(params.Name, h.callOpenCitation(ctx, claims, pkg, args.CitationHandle, args.KB, defaultKB)), nil

	case "knote_scope_status":
		var args scopeStatusArgs
		if trimmed := bytes.TrimSpace(params.Arguments); len(trimmed) > 0 && string(trimmed) != "null" {
			if err := decodeStrictJSON(trimmed, &args); err != nil {
				h.metrics.RecordMCPToolCall(params.Name, "invalid_params", time.Since(start))
				return nil, &jsonRPCError{Code: jsonRPCInvalidParams, Message: "invalid knote_scope_status arguments"}
			}
		}
		return recordResult(params.Name, h.callScopeStatus(ctx, claims, args.KB, defaultKB)), nil

	case "knote_list_documents":
		if h.documents == nil && h.kbResolver == nil {
			h.metrics.RecordMCPToolCall(params.Name, "invalid_params", time.Since(start))
			return nil, &jsonRPCError{Code: jsonRPCInvalidParams, Message: "unknown tool"}
		}
		var args listDocumentsArgs
		if trimmed := bytes.TrimSpace(params.Arguments); len(trimmed) > 0 && string(trimmed) != "null" {
			if err := decodeStrictJSON(trimmed, &args); err != nil {
				h.metrics.RecordMCPToolCall(params.Name, "invalid_params", time.Since(start))
				return nil, &jsonRPCError{Code: jsonRPCInvalidParams, Message: "invalid knote_list_documents arguments"}
			}
		}
		if args.PathPrefix != "" {
			if _, err := protocol.NormalizeQueryPathPrefix(args.PathPrefix); err != nil {
				h.metrics.RecordMCPToolCall(params.Name, "invalid_params", time.Since(start))
				return nil, &jsonRPCError{Code: jsonRPCInvalidParams, Message: "invalid knote_list_documents arguments"}
			}
		}
		return recordResult(params.Name, h.callListDocuments(ctx, claims, args, defaultKB)), nil

	case "knote_read_document":
		if h.documents == nil && h.kbResolver == nil {
			h.metrics.RecordMCPToolCall(params.Name, "invalid_params", time.Since(start))
			return nil, &jsonRPCError{Code: jsonRPCInvalidParams, Message: "unknown tool"}
		}
		var args readDocumentArgs
		if err := decodeStrictJSON(params.Arguments, &args); err != nil || strings.TrimSpace(args.Path) == "" {
			h.metrics.RecordMCPToolCall(params.Name, "invalid_params", time.Since(start))
			return nil, &jsonRPCError{Code: jsonRPCInvalidParams, Message: "invalid knote_read_document arguments"}
		}
		return recordResult(params.Name, h.callReadDocument(ctx, claims, args, defaultKB)), nil

	case "knote_list_revisions":
		if h.documents == nil && h.kbResolver == nil {
			h.metrics.RecordMCPToolCall(params.Name, "invalid_params", time.Since(start))
			return nil, &jsonRPCError{Code: jsonRPCInvalidParams, Message: "unknown tool"}
		}
		var args listRevisionsArgs
		if err := decodeStrictJSON(params.Arguments, &args); err != nil || strings.TrimSpace(args.Path) == "" {
			h.metrics.RecordMCPToolCall(params.Name, "invalid_params", time.Since(start))
			return nil, &jsonRPCError{Code: jsonRPCInvalidParams, Message: "invalid knote_list_revisions arguments"}
		}
		return recordResult(params.Name, h.callListRevisions(ctx, claims, args, defaultKB)), nil

	case "knote_restore_document":
		if h.documents == nil && h.kbResolver == nil {
			h.metrics.RecordMCPToolCall(params.Name, "invalid_params", time.Since(start))
			return nil, &jsonRPCError{Code: jsonRPCInvalidParams, Message: "unknown tool"}
		}
		if h.readOnly || claims.ReadOnly {
			return recordResult(params.Name, mcpToolError(authorized.ErrReadOnlyInstance.Error())), nil
		}
		var args restoreDocumentArgs
		if err := decodeStrictJSON(params.Arguments, &args); err != nil || strings.TrimSpace(args.Path) == "" || args.Revision <= 0 {
			h.metrics.RecordMCPToolCall(params.Name, "invalid_params", time.Since(start))
			return nil, &jsonRPCError{Code: jsonRPCInvalidParams, Message: "invalid knote_restore_document arguments"}
		}
		return recordResult(params.Name, h.callRestoreDocument(ctx, claims, args, defaultKB)), nil

	case "knote_put_document":
		if h.documents == nil && h.kbResolver == nil {
			h.metrics.RecordMCPToolCall(params.Name, "invalid_params", time.Since(start))
			return nil, &jsonRPCError{Code: jsonRPCInvalidParams, Message: "unknown tool"}
		}
		if h.readOnly || claims.ReadOnly {
			return recordResult(params.Name, mcpToolError(authorized.ErrReadOnlyInstance.Error())), nil
		}
		var args putDocumentArgs
		if err := decodeStrictJSON(params.Arguments, &args); err != nil || strings.TrimSpace(args.Path) == "" {
			h.metrics.RecordMCPToolCall(params.Name, "invalid_params", time.Since(start))
			return nil, &jsonRPCError{Code: jsonRPCInvalidParams, Message: "invalid knote_put_document arguments"}
		}
		return recordResult(params.Name, h.callPutDocument(ctx, claims, args, defaultKB)), nil

	case "knote_patch_document":
		if h.documents == nil && h.kbResolver == nil {
			h.metrics.RecordMCPToolCall(params.Name, "invalid_params", time.Since(start))
			return nil, &jsonRPCError{Code: jsonRPCInvalidParams, Message: "unknown tool"}
		}
		if h.readOnly || claims.ReadOnly {
			return recordResult(params.Name, mcpToolError(authorized.ErrReadOnlyInstance.Error())), nil
		}
		var args patchDocumentArgs
		if err := decodeStrictJSON(params.Arguments, &args); err != nil || strings.TrimSpace(args.Path) == "" {
			h.metrics.RecordMCPToolCall(params.Name, "invalid_params", time.Since(start))
			return nil, &jsonRPCError{Code: jsonRPCInvalidParams, Message: "invalid knote_patch_document arguments"}
		}
		return recordResult(params.Name, h.callPatchDocument(ctx, claims, args, defaultKB)), nil

	case "knote_delete_document":
		if h.documents == nil && h.kbResolver == nil {
			h.metrics.RecordMCPToolCall(params.Name, "invalid_params", time.Since(start))
			return nil, &jsonRPCError{Code: jsonRPCInvalidParams, Message: "unknown tool"}
		}
		if h.readOnly || claims.ReadOnly {
			return recordResult(params.Name, mcpToolError(authorized.ErrReadOnlyInstance.Error())), nil
		}
		var args deleteDocumentArgs
		if err := decodeStrictJSON(params.Arguments, &args); err != nil || strings.TrimSpace(args.Path) == "" {
			h.metrics.RecordMCPToolCall(params.Name, "invalid_params", time.Since(start))
			return nil, &jsonRPCError{Code: jsonRPCInvalidParams, Message: "invalid knote_delete_document arguments"}
		}
		return recordResult(params.Name, h.callDeleteDocument(ctx, claims, args, defaultKB)), nil

	case "knote_move_document":
		if h.documents == nil && h.kbResolver == nil {
			h.metrics.RecordMCPToolCall(params.Name, "invalid_params", time.Since(start))
			return nil, &jsonRPCError{Code: jsonRPCInvalidParams, Message: "unknown tool"}
		}
		if h.readOnly || claims.ReadOnly {
			return recordResult(params.Name, mcpToolError(authorized.ErrReadOnlyInstance.Error())), nil
		}
		var args moveDocumentArgs
		if err := decodeStrictJSON(params.Arguments, &args); err != nil ||
			strings.TrimSpace(args.FromPath) == "" ||
			strings.TrimSpace(args.ToPath) == "" {
			h.metrics.RecordMCPToolCall(params.Name, "invalid_params", time.Since(start))
			return nil, &jsonRPCError{Code: jsonRPCInvalidParams, Message: "invalid knote_move_document arguments"}
		}
		return recordResult(params.Name, h.callMoveDocument(ctx, claims, args, defaultKB)), nil

	case "knote_get_permissions":
		if h.permissions == nil && h.kbResolver == nil {
			h.metrics.RecordMCPToolCall(params.Name, "invalid_params", time.Since(start))
			return nil, &jsonRPCError{Code: jsonRPCInvalidParams, Message: "unknown tool"}
		}
		var args getPermissionsArgs
		if err := decodeStrictJSON(params.Arguments, &args); err != nil || strings.TrimSpace(args.TargetType) == "" {
			h.metrics.RecordMCPToolCall(params.Name, "invalid_params", time.Since(start))
			return nil, &jsonRPCError{Code: jsonRPCInvalidParams, Message: "invalid knote_get_permissions arguments"}
		}
		return recordResult(params.Name, h.callGetPermissions(ctx, claims, args, defaultKB)), nil

	case "knote_update_permissions":
		if h.permissions == nil && h.kbResolver == nil {
			h.metrics.RecordMCPToolCall(params.Name, "invalid_params", time.Since(start))
			return nil, &jsonRPCError{Code: jsonRPCInvalidParams, Message: "unknown tool"}
		}
		if h.readOnly || claims.ReadOnly {
			return recordResult(params.Name, mcpToolError(authorized.ErrReadOnlyInstance.Error())), nil
		}
		var args updatePermissionsArgs
		if err := decodeStrictJSON(params.Arguments, &args); err != nil || strings.TrimSpace(args.TargetType) == "" {
			h.metrics.RecordMCPToolCall(params.Name, "invalid_params", time.Since(start))
			return nil, &jsonRPCError{Code: jsonRPCInvalidParams, Message: "invalid knote_update_permissions arguments"}
		}
		return recordResult(params.Name, h.callUpdatePermissions(ctx, claims, args, defaultKB)), nil

	default:
		h.metrics.RecordMCPToolCall(params.Name, "invalid_params", time.Since(start))
		return nil, &jsonRPCError{Code: jsonRPCInvalidParams, Message: "unknown tool"}
	}
}

func (h *MCPHandler) callRetrieveEvidence(
	ctx context.Context,
	claims PrincipalClaims,
	args retrieveEvidenceArgs,
	defaultKB string,
) mcpCallToolResult {
	start := time.Now()
	kbLabel := strings.TrimSpace(args.KB)
	if kbLabel == "" {
		kbLabel = strings.TrimSpace(defaultKB)
	}
	rt, err := h.resolveToolRuntimeForClaims(ctx, claims, args.KB, defaultKB)
	if err != nil {
		return mcpToolError(authorized.ErrProtectedContentUnavailable.Error())
	}
	if kbLabel == "" && rt != nil {
		kbLabel = rt.KBID
	}
	authCtx, rev, err := rt.Scope.BeginRequest(ctx, claims)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			h.recordBackendFailure("knote_retrieve_evidence", kbLabel, "timeout", time.Since(start))
		} else if errors.Is(err, context.Canceled) {
			h.recordBackendFailure("knote_retrieve_evidence", kbLabel, "canceled", time.Since(start))
		}
		return mcpToolError(authorized.ErrProtectedContentUnavailable.Error())
	}
	res, err := rt.Service.RetrieveEvidence(ctx, protocol.QueryRequest{
		Question:      args.Query,
		Authorization: authCtx,
		TopK:          args.TopK,
		PathPrefix:    args.PathPrefix,
	})
	if err != nil {
		if reason, isBackend := authorized.ClassifyQueryFailure(res, err); isBackend {
			h.recordBackendFailure("knote_retrieve_evidence", kbLabel, reason, time.Since(start))
		}
		return mcpToolError(authorized.ErrProtectedContentUnavailable.Error())
	}
	if err := rt.Scope.FinishRequest(ctx, rev, evidencePackageResourceIDs(res.Evidence, res.Paths)); err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			h.recordBackendFailure("knote_retrieve_evidence", kbLabel, "timeout", time.Since(start))
		} else if errors.Is(err, context.Canceled) {
			h.recordBackendFailure("knote_retrieve_evidence", kbLabel, "canceled", time.Since(start))
		}
		return mcpToolError(authorized.ErrProtectedContentUnavailable.Error())
	}
	out := RetrieveEvidenceOutput{
		Mode:                  "evidence_only",
		ProjectionVersion:     res.Evidence.ProjectionVersion,
		VisibilityFingerprint: string(res.Evidence.VisibilityFingerprint),
		EvidencePackage:       res.Evidence,
	}
	if args.IncludePaths {
		out.Paths = res.Paths
	}
	return mcpToolSuccess(out)
}

func (h *MCPHandler) callOpenCitation(
	ctx context.Context,
	claims PrincipalClaims,
	pkg protocol.EvidencePackage,
	citationHandle string,
	argKB string,
	defaultKB string,
) mcpCallToolResult {
	rt, err := h.resolveToolRuntimeForClaims(ctx, claims, argKB, defaultKB)
	if err != nil {
		return mcpToolError(authorized.ErrCitationUnavailable.Error())
	}
	authCtx, rev, err := rt.Scope.BeginRequest(ctx, claims)
	if err != nil {
		return mcpToolError(authorized.ErrCitationUnavailable.Error())
	}
	item, err := rt.Service.OpenCitation(ctx, authCtx, pkg, citationHandle)
	if err != nil {
		return mcpToolError(authorized.ErrCitationUnavailable.Error())
	}
	if err := rt.Scope.FinishRequest(ctx, rev, evidenceItemResourceIDs(item)); err != nil {
		return mcpToolError(authorized.ErrCitationUnavailable.Error())
	}
	return mcpToolSuccess(item)
}

func (h *MCPHandler) callScopeStatus(ctx context.Context, claims PrincipalClaims, argKB, defaultKB string) mcpCallToolResult {
	rt, err := h.resolveToolRuntimeForClaims(ctx, claims, argKB, defaultKB)
	if err != nil {
		return mcpToolError(authorized.ErrProtectedContentUnavailable.Error())
	}
	if _, _, err := rt.Scope.BeginRequest(ctx, claims); err != nil {
		return mcpToolError(authorized.ErrProtectedContentUnavailable.Error())
	}
	status, err := rt.Scope.Status(ctx)
	if err != nil {
		return mcpToolError(authorized.ErrProtectedContentUnavailable.Error())
	}
	return mcpToolSuccess(status)
}

func (h *MCPHandler) callListDocuments(ctx context.Context, claims PrincipalClaims, args listDocumentsArgs, defaultKB string) mcpCallToolResult {
	if err := claims.Validate(); err != nil {
		return mcpToolError(authorized.ErrProtectedContentUnavailable.Error())
	}
	rt, err := h.resolveToolRuntimeForClaims(ctx, claims, args.KB, defaultKB)
	if err != nil || rt.Documents == nil {
		return mcpToolError(authorized.ErrProtectedContentUnavailable.Error())
	}
	res, err := rt.Documents.ListDocuments(ctx, claims.PrincipalID, args.PathPrefix)
	if err != nil {
		return mcpDocumentError(err)
	}
	return mcpToolSuccess(res)
}

func (h *MCPHandler) callReadDocument(ctx context.Context, claims PrincipalClaims, args readDocumentArgs, defaultKB string) mcpCallToolResult {
	if err := claims.Validate(); err != nil {
		return mcpToolError(authorized.ErrProtectedContentUnavailable.Error())
	}
	rt, err := h.resolveToolRuntimeForClaims(ctx, claims, args.KB, defaultKB)
	if err != nil || rt.Documents == nil {
		return mcpToolError(authorized.ErrProtectedContentUnavailable.Error())
	}
	res, err := rt.Documents.ReadDocument(ctx, claims.PrincipalID, authorized.ReadDocumentRequest{
		Path:      args.Path,
		Revision:  args.Revision,
		Heading:   args.Heading,
		StartLine: args.StartLine,
		EndLine:   args.EndLine,
	})
	if err != nil {
		return mcpDocumentError(err)
	}
	return mcpToolSuccess(res)
}

func (h *MCPHandler) callListRevisions(ctx context.Context, claims PrincipalClaims, args listRevisionsArgs, defaultKB string) mcpCallToolResult {
	if err := claims.Validate(); err != nil {
		return mcpToolError(authorized.ErrProtectedContentUnavailable.Error())
	}
	rt, err := h.resolveToolRuntimeForClaims(ctx, claims, args.KB, defaultKB)
	if err != nil || rt.Documents == nil {
		return mcpToolError(authorized.ErrProtectedContentUnavailable.Error())
	}
	res, err := rt.Documents.ListRevisions(ctx, claims.PrincipalID, args.Path, args.Limit)
	if err != nil {
		return mcpDocumentError(err)
	}
	return mcpToolSuccess(res)
}

func (h *MCPHandler) callRestoreDocument(ctx context.Context, claims PrincipalClaims, args restoreDocumentArgs, defaultKB string) mcpCallToolResult {
	if err := claims.Validate(); err != nil {
		return mcpToolError(authorized.ErrProtectedContentUnavailable.Error())
	}
	rt, err := h.resolveToolRuntimeForClaims(ctx, claims, args.KB, defaultKB)
	if err != nil || rt.Documents == nil {
		return mcpToolError(authorized.ErrProtectedContentUnavailable.Error())
	}
	res, err := rt.Documents.RestoreDocument(ctx, claims.PrincipalID, authorized.RestoreDocumentRequest{
		Path:        args.Path,
		Revision:    args.Revision,
		IfMatchETag: args.IfMatch,
	})
	if err != nil {
		return mcpDocumentError(err)
	}
	_ = rt.Scope.SyncNow(ctx)
	return mcpToolSuccess(res)
}

func (h *MCPHandler) callPutDocument(ctx context.Context, claims PrincipalClaims, args putDocumentArgs, defaultKB string) mcpCallToolResult {
	if err := claims.Validate(); err != nil {
		return mcpToolError(authorized.ErrProtectedContentUnavailable.Error())
	}
	rt, err := h.resolveToolRuntimeForClaims(ctx, claims, args.KB, defaultKB)
	if err != nil || rt.Documents == nil {
		return mcpToolError(authorized.ErrProtectedContentUnavailable.Error())
	}
	res, err := rt.Documents.PutDocument(ctx, claims.PrincipalID, authorized.PutDocumentRequest{
		Path:        args.Path,
		Content:     args.Content,
		IfMatchETag: args.IfMatch,
		CreateOnly:  args.CreateOnly,
	})
	if err != nil {
		return mcpDocumentError(err)
	}
	_ = rt.Scope.SyncNow(ctx)
	return mcpToolSuccess(res)
}

func (h *MCPHandler) callPatchDocument(ctx context.Context, claims PrincipalClaims, args patchDocumentArgs, defaultKB string) mcpCallToolResult {
	if err := claims.Validate(); err != nil {
		return mcpToolError(authorized.ErrProtectedContentUnavailable.Error())
	}
	rt, err := h.resolveToolRuntimeForClaims(ctx, claims, args.KB, defaultKB)
	if err != nil || rt.Documents == nil {
		return mcpToolError(authorized.ErrProtectedContentUnavailable.Error())
	}
	res, err := rt.Documents.PatchDocument(ctx, claims.PrincipalID, authorized.PatchDocumentRequest{
		Path:        args.Path,
		Heading:     args.Heading,
		Content:     args.Content,
		Edits:       args.Edits,
		IfMatchETag: args.IfMatch,
	})
	if err != nil {
		return mcpDocumentError(err)
	}
	_ = rt.Scope.SyncNow(ctx)
	return mcpToolSuccess(res)
}

func (h *MCPHandler) callDeleteDocument(ctx context.Context, claims PrincipalClaims, args deleteDocumentArgs, defaultKB string) mcpCallToolResult {
	if err := claims.Validate(); err != nil {
		return mcpToolError(authorized.ErrProtectedContentUnavailable.Error())
	}
	rt, err := h.resolveToolRuntimeForClaims(ctx, claims, args.KB, defaultKB)
	if err != nil || rt.Documents == nil {
		return mcpToolError(authorized.ErrProtectedContentUnavailable.Error())
	}
	res, err := rt.Documents.DeleteDocument(ctx, claims.PrincipalID, args.Path, args.IfMatch)
	if err != nil {
		return mcpDocumentError(err)
	}
	_ = rt.Scope.SyncNow(ctx)
	return mcpToolSuccess(res)
}

func (h *MCPHandler) callMoveDocument(ctx context.Context, claims PrincipalClaims, args moveDocumentArgs, defaultKB string) mcpCallToolResult {
	if err := claims.Validate(); err != nil {
		return mcpToolError(authorized.ErrProtectedContentUnavailable.Error())
	}
	rt, err := h.resolveToolRuntimeForClaims(ctx, claims, args.KB, defaultKB)
	if err != nil || rt.Documents == nil {
		return mcpToolError(authorized.ErrProtectedContentUnavailable.Error())
	}
	res, err := rt.Documents.MoveDocument(ctx, claims.PrincipalID, args.FromPath, args.ToPath, args.IfMatch)
	if err != nil {
		return mcpDocumentError(err)
	}
	_ = rt.Scope.SyncNow(ctx)
	return mcpToolSuccess(res)
}

func (h *MCPHandler) callGetPermissions(ctx context.Context, claims PrincipalClaims, args getPermissionsArgs, defaultKB string) mcpCallToolResult {
	if err := claims.Validate(); err != nil {
		return mcpToolError(authorized.ErrProtectedContentUnavailable.Error())
	}
	rt, err := h.resolveToolRuntimeForClaims(ctx, claims, args.KB, defaultKB)
	if err != nil || rt.Permissions == nil {
		return mcpToolError(authorized.ErrProtectedContentUnavailable.Error())
	}
	res, err := rt.Permissions.GetPermissions(ctx, claims.PrincipalID, authorized.GetPermissionsRequest{
		TargetType: args.TargetType,
		Target:     args.Target,
	})
	if err != nil {
		return mcpPermissionError(err)
	}
	return mcpToolSuccess(res)
}

func (h *MCPHandler) callUpdatePermissions(ctx context.Context, claims PrincipalClaims, args updatePermissionsArgs, defaultKB string) mcpCallToolResult {
	if err := claims.Validate(); err != nil {
		return mcpToolError(authorized.ErrProtectedContentUnavailable.Error())
	}
	rt, err := h.resolveToolRuntimeForClaims(ctx, claims, args.KB, defaultKB)
	if err != nil || rt.Permissions == nil {
		return mcpToolError(authorized.ErrProtectedContentUnavailable.Error())
	}
	res, err := rt.Permissions.UpdatePermissions(ctx, claims.PrincipalID, authorized.UpdatePermissionsRequest{
		TargetType: args.TargetType,
		Target:     args.Target,
		Grants:     args.Grants,
		Revokes:    args.Revokes,
	})
	if err != nil {
		return mcpPermissionError(err)
	}
	_ = rt.Scope.SyncNow(ctx)
	return mcpToolSuccess(res)
}

func mcpPermissionError(err error) mcpCallToolResult {
	switch {
	case errors.Is(err, authorized.ErrReadOnlyInstance):
		return mcpToolError(authorized.ErrReadOnlyInstance.Error())
	case errors.Is(err, authorized.ErrLastOrganizationAdmin):
		return mcpToolError(authorized.ErrLastOrganizationAdmin.Error())
	case errors.Is(err, authorized.ErrPermissionInvalidInput):
		return mcpToolError(err.Error())
	default:
		return mcpToolError(authorized.ErrProtectedContentUnavailable.Error())
	}
}

func mcpDocumentError(err error) mcpCallToolResult {
	switch {
	case errors.Is(err, authorized.ErrReadOnlyInstance):
		return mcpToolError(authorized.ErrReadOnlyInstance.Error())
	case errors.Is(err, authorized.ErrDocumentConflict):
		return mcpToolError("document conflict")
	case errors.Is(err, authorized.ErrDocumentInvalidInput):
		return mcpToolError(err.Error())
	default:
		return mcpToolError(authorized.ErrProtectedContentUnavailable.Error())
	}
}

func (h *MCPHandler) toolDefinitions() []mcpToolDefinition {
	return h.toolDefinitionsForClaims(PrincipalClaims{})
}

func (h *MCPHandler) toolDefinitionsForClaims(claims PrincipalClaims) []mcpToolDefinition {
	effectiveReadOnly := h.readOnly || claims.ReadOnly
	defs := mcpToolDefinitions()
	if h.documents != nil {
		defs = append(defs,
			mcpToolDefinition{
				Name:        "knote_list_documents",
				Description: "List authorized folders and Markdown documents visible to the authenticated principal under an optional path prefix.",
				InputSchema: map[string]any{
					"type":                 "object",
					"additionalProperties": false,
					"properties": map[string]any{
						"path_prefix": map[string]any{
							"type": "string",
						},
					},
				},
			},
			mcpToolDefinition{
				Name:        "knote_read_document",
				Description: "Read a digest-verified Markdown document (full text, heading section, or 1-indexed line range) when authorized with can_view.",
				InputSchema: map[string]any{
					"type":                 "object",
					"additionalProperties": false,
					"properties": map[string]any{
						"path": map[string]any{
							"type":      "string",
							"minLength": 1,
						},
						"heading": map[string]any{
							"type": "string",
						},
						"start_line": map[string]any{
							"type":    "integer",
							"minimum": 1,
						},
						"end_line": map[string]any{
							"type":    "integer",
							"minimum": 1,
						},
						"revision": map[string]any{
							"type":    "integer",
							"minimum": 1,
						},
					},
					"required": []string{"path"},
				},
			},
			mcpToolDefinition{
				Name:        "knote_list_revisions",
				Description: "List retained historical revision snapshots for an active document newest-first when authorized with can_view.",
				InputSchema: map[string]any{
					"type":                 "object",
					"additionalProperties": false,
					"properties": map[string]any{
						"path": map[string]any{
							"type":      "string",
							"minLength": 1,
						},
						"limit": map[string]any{
							"type":    "integer",
							"minimum": 1,
							"maximum": 50,
						},
					},
					"required": []string{"path"},
				},
			},
		)
		if !effectiveReadOnly {
			defs = append(defs,
				mcpToolDefinition{
					Name:        "knote_restore_document",
					Description: "Restore an active document to a retained historical revision as a new forward revision when authorized with can_edit and optional optimistic concurrency (if_match).",
					InputSchema: map[string]any{
						"type":                 "object",
						"additionalProperties": false,
						"properties": map[string]any{
							"path": map[string]any{
								"type":      "string",
								"minLength": 1,
							},
							"revision": map[string]any{
								"type":    "integer",
								"minimum": 1,
							},
							"if_match": map[string]any{
								"type": "string",
							},
						},
						"required": []string{"path", "revision"},
					},
				},
				mcpToolDefinition{
					Name:        "knote_put_document",
					Description: "Create or update a Markdown document under the authenticated principal's can_edit permissions with optional optimistic concurrency (if_match / create_only).",
					InputSchema: map[string]any{
						"type":                 "object",
						"additionalProperties": false,
						"properties": map[string]any{
							"path": map[string]any{
								"type":      "string",
								"minLength": 1,
							},
							"content": map[string]any{
								"type":      "string",
								"minLength": 1,
							},
							"if_match": map[string]any{
								"type": "string",
							},
							"create_only": map[string]any{
								"type": "boolean",
							},
						},
						"required": []string{"path", "content"},
					},
				},
				mcpToolDefinition{
					Name:        "knote_patch_document",
					Description: "Incrementally update an existing Markdown document by replacing one heading section (heading + content) or applying sequential exact search-and-replace edits (edits), preserving unchanged chunk embeddings and enforcing can_edit + optimistic concurrency (if_match).",
					InputSchema: map[string]any{
						"type":                 "object",
						"additionalProperties": false,
						"properties": map[string]any{
							"path": map[string]any{
								"type":      "string",
								"minLength": 1,
							},
							"heading": map[string]any{
								"type": "string",
							},
							"content": map[string]any{
								"type": "string",
							},
							"edits": map[string]any{
								"type": "array",
								"items": map[string]any{
									"type":                 "object",
									"additionalProperties": false,
									"properties": map[string]any{
										"old_text": map[string]any{
											"type":      "string",
											"minLength": 1,
										},
										"new_text": map[string]any{
											"type": "string",
										},
										"replace_all": map[string]any{
											"type": "boolean",
										},
									},
									"required": []string{"old_text", "new_text"},
								},
							},
							"if_match": map[string]any{
								"type": "string",
							},
						},
						"required": []string{"path"},
					},
				},
				mcpToolDefinition{
					Name:        "knote_delete_document",
					Description: "Delete a Markdown document under the authenticated principal's can_edit permissions with optional optimistic concurrency (if_match).",
					InputSchema: map[string]any{
						"type":                 "object",
						"additionalProperties": false,
						"properties": map[string]any{
							"path": map[string]any{
								"type":      "string",
								"minLength": 1,
							},
							"if_match": map[string]any{
								"type": "string",
							},
						},
						"required": []string{"path"},
					},
				},
				mcpToolDefinition{
					Name:        "knote_move_document",
					Description: "Atomically move or rename a Markdown document when authorized with can_edit on both source and destination.",
					InputSchema: map[string]any{
						"type":                 "object",
						"additionalProperties": false,
						"properties": map[string]any{
							"from_path": map[string]any{
								"type":      "string",
								"minLength": 1,
							},
							"to_path": map[string]any{
								"type":      "string",
								"minLength": 1,
							},
							"if_match": map[string]any{
								"type": "string",
							},
						},
						"required": []string{"from_path", "to_path"},
					},
				},
			)
		}
	}
	if h.permissions != nil {
		grantItemSchema := map[string]any{
			"type":                 "object",
			"additionalProperties": false,
			"properties": map[string]any{
				"relation": map[string]any{"type": "string", "minLength": 1},
				"subject":  map[string]any{"type": "string", "minLength": 1},
			},
			"required": []string{"relation", "subject"},
		}
		defs = append(defs, mcpToolDefinition{
			Name:        "knote_get_permissions",
			Description: "Inspect direct ReBAC ACL grants on an organization, group, knowledge_base, folder, or document when authorized with can_manage.",
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"properties": map[string]any{
					"target_type": map[string]any{
						"type": "string",
						"enum": []string{"organization", "group", "knowledge_base", "folder", "document"},
					},
					"target": map[string]any{
						"type": "string",
					},
				},
				"required": []string{"target_type"},
			},
		})
		if !effectiveReadOnly {
			defs = append(defs, mcpToolDefinition{
				Name:        "knote_update_permissions",
				Description: "Atomically grant or revoke direct ReBAC ACL entries on an organization, group, knowledge_base, folder, or document when authorized with can_manage.",
				InputSchema: map[string]any{
					"type":                 "object",
					"additionalProperties": false,
					"properties": map[string]any{
						"target_type": map[string]any{
							"type": "string",
							"enum": []string{"organization", "group", "knowledge_base", "folder", "document"},
						},
						"target": map[string]any{
							"type": "string",
						},
						"grants": map[string]any{
							"type":  "array",
							"items": grantItemSchema,
						},
						"revokes": map[string]any{
							"type":  "array",
							"items": grantItemSchema,
						},
					},
					"required": []string{"target_type"},
				},
			})
		}
	}
	if h.kbResolver != nil {
		defs = append(defs, mcpToolDefinition{
			Name:        "knote_list_kbs",
			Description: "List the knowledge bases visible to the authenticated principal on this knote server.",
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"properties":           map[string]any{},
			},
		})
		for i := range defs {
			if defs[i].Name == "knote_list_kbs" {
				continue
			}
			if props, ok := defs[i].InputSchema["properties"].(map[string]any); ok {
				props["kb"] = map[string]any{
					"type":        "string",
					"minLength":   1,
					"description": "Optional target knowledge base ID (defaults to the request/server default KB).",
				}
			}
		}
	}
	return defs
}

func mcpToolDefinitions() []mcpToolDefinition {
	return []mcpToolDefinition{
		{
			Name:        "knote_retrieve_evidence",
			Description: "Retrieve pre-authorized, digest-verified Knowledge Evidence without inner LLM synthesis; authorized backing chunk excerpts are included in evidence_package.supporting_evidence.",
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"properties": map[string]any{
					"query": map[string]any{
						"type":      "string",
						"minLength": 1,
					},
					"include_paths": map[string]any{
						"type": "boolean",
					},
					"top_k": map[string]any{
						"type":    "integer",
						"minimum": 1,
						"maximum": protocol.MaxQueryTopK,
					},
					"path_prefix": map[string]any{
						"type":      "string",
						"minLength": 1,
					},
				},
				"required": []string{"query"},
			},
		},
		{
			Name:        "knote_open_citation",
			Description: "Open and verify a cited evidence item from evidence_package.items or evidence_package.supporting_evidence under live permissions.",
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"properties": map[string]any{
					"evidence_package": map[string]any{
						"type": "object",
					},
					"citation_handle": map[string]any{
						"type":      "string",
						"minLength": 1,
					},
				},
				"required": []string{"evidence_package", "citation_handle"},
			},
		},
		{
			Name:        "knote_scope_status",
			Description: "Return content-free operational metadata for the active knowledge bundle and authorization epochs.",
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"properties":           map[string]any{},
			},
		},
	}
}

func mcpToolSuccess(payload any) mcpCallToolResult {
	encoded, err := json.Marshal(payload)
	if err != nil {
		return mcpToolError(authorized.ErrProtectedContentUnavailable.Error())
	}
	return mcpCallToolResult{
		Content:           []mcpTextContent{{Type: "text", Text: string(encoded)}},
		StructuredContent: payload,
		IsError:           false,
	}
}

func mcpToolError(message string) mcpCallToolResult {
	return mcpCallToolResult{
		Content: []mcpTextContent{{Type: "text", Text: message}},
		IsError: true,
	}
}

func buildRPCResponse(id json.RawMessage, result any, rpcErr *jsonRPCError) jsonRPCResponse {
	if rpcErr != nil {
		return jsonRPCResponse{JSONRPC: "2.0", ID: id, Error: rpcErr}
	}
	return jsonRPCResponse{JSONRPC: "2.0", ID: id, Result: result}
}

func normalizeRPCID(raw json.RawMessage) json.RawMessage {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return json.RawMessage("null")
	}
	return trimmed
}

type mcpToolCallParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments,omitempty"`
	Meta      json.RawMessage `json:"_meta,omitempty"`
}

func decodeToolCallParams(raw json.RawMessage) (mcpToolCallParams, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return mcpToolCallParams{}, fmt.Errorf("tools/call params must be a JSON object")
	}
	var rawFields map[string]json.RawMessage
	decoder := json.NewDecoder(bytes.NewReader(trimmed))
	if err := decoder.Decode(&rawFields); err != nil {
		return mcpToolCallParams{}, err
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return mcpToolCallParams{}, fmt.Errorf("unexpected trailing JSON data")
	}
	if _, hasName := rawFields["name"]; !hasName {
		return mcpToolCallParams{}, fmt.Errorf("missing tool name")
	}
	var params mcpToolCallParams
	if err := json.Unmarshal(trimmed, &params); err != nil {
		return mcpToolCallParams{}, err
	}
	if metaTrimmed := bytes.TrimSpace(params.Meta); len(metaTrimmed) > 0 && string(metaTrimmed) != "null" && metaTrimmed[0] != '{' {
		return mcpToolCallParams{}, fmt.Errorf("_meta must be a JSON object")
	}
	if argsTrimmed := bytes.TrimSpace(params.Arguments); len(argsTrimmed) > 0 && string(argsTrimmed) != "null" && argsTrimmed[0] != '{' {
		return mcpToolCallParams{}, fmt.Errorf("arguments must be a JSON object")
	}
	return params, nil
}

func decodeStrictJSON(raw json.RawMessage, dst any) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return fmt.Errorf("empty JSON payload")
	}
	decoder := json.NewDecoder(bytes.NewReader(trimmed))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dst); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return fmt.Errorf("unexpected trailing JSON data")
	}
	return nil
}

func evidencePackageResourceIDs(pkg protocol.EvidencePackage, paths []primitive.GeneratePath) []protocol.ResourceID {
	ids := make([]protocol.ResourceID, 0, len(pkg.Items)+len(pkg.SupportingEvidence)+len(pkg.Decisions)*2)
	for _, item := range pkg.Items {
		ids = append(ids, evidenceItemResourceIDs(item)...)
	}
	for _, item := range pkg.SupportingEvidence {
		ids = append(ids, evidenceItemResourceIDs(item)...)
	}
	for _, decision := range pkg.Decisions {
		ids = append(ids, decision.Resource.ResourceID, decision.AuthorizationResource.ResourceID)
	}
	for _, path := range paths {
		for _, r := range path.Resources {
			ids = append(ids, r.ResourceID, r.AuthorizationResourceID)
		}
	}
	return canonicalResourceIDs(ids)
}

func evidenceItemResourceIDs(item protocol.EvidenceItem) []protocol.ResourceID {
	ids := []protocol.ResourceID{item.Resource.ResourceID, item.Resource.AuthorizationResourceID}
	for _, support := range item.Supports {
		ids = append(ids, support.Resource.ResourceID, support.Resource.AuthorizationResourceID)
		for _, ev := range support.Evidence {
			ids = append(ids, ev.ResourceID, ev.AuthorizationResourceID)
		}
	}
	return canonicalResourceIDs(ids)
}
