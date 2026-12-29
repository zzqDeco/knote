package recall

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultHTTPTimeout is the default per-request timeout for HTTPPlugin calls.
	DefaultHTTPTimeout       = 3 * time.Second
	maxHTTPResponseBodyBytes = 16 << 20 // 16 MiB
)

var (
	// ErrHTTPStatus indicates a non-success HTTP status returned by a remote plugin.
	ErrHTTPStatus = errors.New("recall plugin returned non-2xx HTTP status")
	// ErrInvalidResponse indicates an invalid or oversized response payload.
	ErrInvalidResponse = errors.New("recall plugin returned invalid response")
)

// HTTPConfig configures the built-in pure-Go HTTP Webhook recall plugin driver.
type HTTPConfig struct {
	Name          string
	Endpoint      string
	IndexEndpoint string
	Mode          DataMode
	BearerToken   string
	Timeout       time.Duration
	AllowHTTP     bool
	HTTPClient    *http.Client
}

// HTTPPlugin implements Plugin and Indexer over knote's HTTP JSON Webhook
// protocol (knote.recall.v1) using only the Go standard library.
type HTTPPlugin struct {
	name          string
	mode          DataMode
	recallURL     string
	indexURL      string
	bearerToken   string
	timeout       time.Duration
	client        *http.Client
}

var (
	_ Plugin  = (*HTTPPlugin)(nil)
	_ Indexer = (*HTTPPlugin)(nil)
)

func init() {
	Register("http", openHTTPPluginFromMap)
}

func openHTTPPluginFromMap(cfg map[string]string) (Plugin, error) {
	mode := DataMode(strings.TrimSpace(cfg["mode"]))
	if mode == "" {
		mode = ModeStateless
	}
	var timeout time.Duration
	if raw := strings.TrimSpace(cfg["timeout"]); raw != "" {
		parsed, err := time.ParseDuration(raw)
		if err != nil || parsed <= 0 {
			return nil, fmt.Errorf("recall http plugin timeout must be a positive duration")
		}
		timeout = parsed
	}
	allowHTTP := false
	if raw := strings.TrimSpace(cfg["allow_http"]); raw != "" {
		parsed, err := strconv.ParseBool(raw)
		if err != nil {
			return nil, fmt.Errorf("recall http plugin allow_http must be a boolean")
		}
		allowHTTP = parsed
	}
	return NewHTTPPlugin(HTTPConfig{
		Name:          strings.TrimSpace(cfg["name"]),
		Endpoint:      strings.TrimSpace(cfg["url"]),
		IndexEndpoint: strings.TrimSpace(cfg["index_url"]),
		Mode:          mode,
		BearerToken:   cfg["token"],
		Timeout:       timeout,
		AllowHTTP:     allowHTTP,
	})
}

// NewHTTPPlugin validates cfg and constructs a pure-Go HTTP Webhook recall plugin.
func NewHTTPPlugin(cfg HTTPConfig) (*HTTPPlugin, error) {
	name := strings.TrimSpace(cfg.Name)
	if name == "" {
		name = "http"
	}
	mode := cfg.Mode
	if mode == "" {
		mode = ModeStateless
	}
	if err := mode.Validate(); err != nil {
		return nil, err
	}
	if cfg.BearerToken != "" && cfg.BearerToken != strings.TrimSpace(cfg.BearerToken) {
		return nil, fmt.Errorf("recall plugin bearer token must not contain leading or trailing whitespace")
	}
	timeout := cfg.Timeout
	if timeout == 0 {
		timeout = DefaultHTTPTimeout
	}
	if timeout < 0 {
		return nil, fmt.Errorf("recall plugin timeout must be positive")
	}

	recallURL, derivedIndexURL, err := resolveHTTPEndpoints(cfg.Endpoint, cfg.IndexEndpoint, cfg.AllowHTTP)
	if err != nil {
		return nil, err
	}
	indexURL := ""
	if mode == ModeIndexed {
		indexURL = derivedIndexURL
	}

	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}

	return &HTTPPlugin{
		name:        name,
		mode:        mode,
		recallURL:   recallURL,
		indexURL:    indexURL,
		bearerToken: cfg.BearerToken,
		timeout:     timeout,
		client:      httpClient,
	}, nil
}

// Name returns the configured plugin name.
func (p *HTTPPlugin) Name() string {
	if p == nil {
		return ""
	}
	return p.name
}

// Mode returns the configured data mode ("stateless" or "indexed").
func (p *HTTPPlugin) Mode() DataMode {
	if p == nil {
		return ModeStateless
	}
	return p.mode
}

// RecallURL returns the resolved POST endpoint used for Recall calls.
func (p *HTTPPlugin) RecallURL() string {
	if p == nil {
		return ""
	}
	return p.recallURL
}

// IndexURL returns the resolved POST endpoint used for SyncDelta calls (empty in stateless mode).
func (p *HTTPPlugin) IndexURL() string {
	if p == nil {
		return ""
	}
	return p.indexURL
}

// Recall sends a pre-authorized RecallRequest to the configured HTTP endpoint.
func (p *HTTPPlugin) Recall(ctx context.Context, req RecallRequest) (RecallResponse, error) {
	if p == nil || p.client == nil {
		return RecallResponse{}, fmt.Errorf("recall http plugin is not initialized")
	}
	if ctx == nil {
		return RecallResponse{}, fmt.Errorf("recall request requires a context")
	}
	if err := ctx.Err(); err != nil {
		return RecallResponse{}, err
	}
	if req.Version == "" {
		req.Version = ContractVersion
	}
	if req.Mode == "" {
		req.Mode = p.mode
	}

	body, status, err := p.postJSON(ctx, p.recallURL, req)
	if err != nil {
		return RecallResponse{}, err
	}
	if status != http.StatusOK {
		return RecallResponse{}, fmt.Errorf("%w: HTTP %d", ErrHTTPStatus, status)
	}

	var decoded RecallResponse
	if err := json.Unmarshal(body, &decoded); err != nil {
		return RecallResponse{}, fmt.Errorf("%w: decode recall response", ErrInvalidResponse)
	}
	if decoded.Version != "" && decoded.Version != ContractVersion {
		return RecallResponse{}, fmt.Errorf("%w: unsupported response version %q", ErrInvalidResponse, decoded.Version)
	}
	return decoded, nil
}

// SyncDelta sends an IndexDelta to the configured HTTP index endpoint in ModeIndexed.
func (p *HTTPPlugin) SyncDelta(ctx context.Context, delta IndexDelta) error {
	if p == nil || p.client == nil {
		return fmt.Errorf("recall http plugin is not initialized")
	}
	if ctx == nil {
		return fmt.Errorf("recall index sync requires a context")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if p.mode != ModeIndexed || p.indexURL == "" {
		return nil
	}
	if delta.Version == "" {
		delta.Version = ContractVersion
	}

	_, status, err := p.postJSON(ctx, p.indexURL, delta)
	if err != nil {
		return err
	}
	if status != http.StatusOK && status != http.StatusNoContent {
		return fmt.Errorf("%w: HTTP %d", ErrHTTPStatus, status)
	}
	return nil
}

func (p *HTTPPlugin) postJSON(ctx context.Context, targetURL string, payload any) ([]byte, int, error) {
	callCtx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()

	encoded, err := json.Marshal(payload)
	if err != nil {
		return nil, 0, fmt.Errorf("encode recall payload: %w", err)
	}
	httpReq, err := http.NewRequestWithContext(callCtx, http.MethodPost, targetURL, bytes.NewReader(encoded))
	if err != nil {
		return nil, 0, fmt.Errorf("create recall http request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "application/json")
	if p.bearerToken != "" {
		httpReq.Header.Set("Authorization", "Bearer "+p.bearerToken)
	}

	resp, err := p.client.Do(httpReq)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxHTTPResponseBodyBytes+1))
	if err != nil {
		return nil, resp.StatusCode, fmt.Errorf("read recall response: %w", err)
	}
	if int64(len(body)) > maxHTTPResponseBodyBytes {
		return nil, resp.StatusCode, fmt.Errorf("%w: response exceeded %d bytes", ErrInvalidResponse, maxHTTPResponseBodyBytes)
	}
	return body, resp.StatusCode, nil
}

func resolveHTTPEndpoints(rawEndpoint, rawIndexEndpoint string, allowHTTP bool) (recallURL, indexURL string, err error) {
	endpoint := strings.TrimSpace(rawEndpoint)
	if endpoint == "" {
		return "", "", fmt.Errorf("recall plugin endpoint is required")
	}
	parsed, err := validatePluginURL(endpoint, allowHTTP)
	if err != nil {
		return "", "", fmt.Errorf("recall endpoint: %w", err)
	}

	trimmedPath := strings.TrimRight(parsed.Path, "/")
	recallParsed := *parsed
	derivedIndexParsed := *parsed
	if strings.HasSuffix(trimmedPath, "/recall") {
		recallParsed.Path = trimmedPath
		derivedIndexParsed.Path = strings.TrimSuffix(trimmedPath, "/recall") + "/index"
	} else {
		recallParsed.Path = trimmedPath + "/recall"
		derivedIndexParsed.Path = trimmedPath + "/index"
	}

	recallURL = recallParsed.String()
	indexURL = derivedIndexParsed.String()

	if idxRaw := strings.TrimSpace(rawIndexEndpoint); idxRaw != "" {
		idxParsed, err := validatePluginURL(idxRaw, allowHTTP)
		if err != nil {
			return "", "", fmt.Errorf("recall index endpoint: %w", err)
		}
		indexURL = idxParsed.String()
	}
	return recallURL, indexURL, nil
}

func validatePluginURL(raw string, allowHTTP bool) (*url.URL, error) {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return nil, fmt.Errorf("must be an absolute HTTP(S) URL")
	}
	if parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, fmt.Errorf("must not contain credentials, query, or fragment")
	}
	if parsed.Scheme == "http" && !allowHTTP && !isLoopbackHost(parsed.Hostname()) {
		return nil, fmt.Errorf("non-loopback endpoint must use HTTPS unless allow_http is enabled")
	}
	return parsed, nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
