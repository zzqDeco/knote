package hybrid

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/zzqDeco/knote/internal/protocol"
)

const (
	defaultEmbeddingTimeout       = 15 * time.Second
	defaultEmbeddingBatchSize     = 64
	maxEmbeddingBatchSize         = 256
	maxEmbeddingResponseBodyBytes = 32 << 20 // 32 MiB
)

// OpenAICompatibleEmbedderConfig configures a pure-Go net/http client for
// OpenAI-compatible POST /v1/embeddings endpoints (OpenAI, Ollama, vLLM, etc.).
type OpenAICompatibleEmbedderConfig struct {
	Endpoint   string
	Model      string
	APIKey     string
	Timeout    time.Duration
	BatchSize  int
	HTTPClient *http.Client
}

// OpenAICompatibleEmbedder implements Embedder directly using net/http with
// zero external SDK dependencies.
type OpenAICompatibleEmbedder struct {
	endpoint  string
	model     string
	apiKey    string
	timeout   time.Duration
	batchSize int
	client    *http.Client
}

// NewOpenAICompatibleEmbedder validates config and builds a pure-Go embedder.
func NewOpenAICompatibleEmbedder(cfg OpenAICompatibleEmbedderConfig) (*OpenAICompatibleEmbedder, error) {
	endpoint := strings.TrimSpace(cfg.Endpoint)
	parsed, err := url.Parse(endpoint)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return nil, fmt.Errorf("embedding endpoint must be an absolute HTTP(S) URL")
	}
	if parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, fmt.Errorf("embedding endpoint must not contain credentials, query, or fragment")
	}
	if parsed.Scheme == "http" && !isLoopbackHost(parsed.Hostname()) {
		return nil, fmt.Errorf("non-loopback embedding endpoints must use HTTPS")
	}
	model := strings.TrimSpace(cfg.Model)
	if err := protocol.ValidateEmbeddingModel(model); err != nil {
		return nil, err
	}
	if cfg.APIKey != "" && cfg.APIKey != strings.TrimSpace(cfg.APIKey) {
		return nil, fmt.Errorf("embedding api key must not contain leading or trailing whitespace")
	}
	timeout := cfg.Timeout
	if timeout == 0 {
		timeout = defaultEmbeddingTimeout
	}
	if timeout < 0 {
		return nil, fmt.Errorf("embedding timeout must be positive")
	}
	batchSize := cfg.BatchSize
	if batchSize == 0 {
		batchSize = defaultEmbeddingBatchSize
	}
	if batchSize < 1 || batchSize > maxEmbeddingBatchSize {
		return nil, fmt.Errorf("embedding batch size must be between 1 and %d", maxEmbeddingBatchSize)
	}

	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{
			Timeout: timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	return &OpenAICompatibleEmbedder{
		endpoint:  endpoint,
		model:     model,
		apiKey:    cfg.APIKey,
		timeout:   timeout,
		batchSize: batchSize,
		client:    httpClient,
	}, nil
}

// Model returns the configured embedding model identifier.
func (e *OpenAICompatibleEmbedder) Model() string {
	if e == nil {
		return ""
	}
	return e.model
}

// Embed computes dense embeddings for texts in bounded batches via OpenAI's
// /embeddings JSON wire protocol.
func (e *OpenAICompatibleEmbedder) Embed(ctx context.Context, texts []string) ([][]float64, error) {
	if e == nil || e.client == nil {
		return nil, fmt.Errorf("embedding client is not initialized")
	}
	if ctx == nil {
		return nil, fmt.Errorf("embedding request requires a context")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(texts) == 0 {
		return nil, nil
	}

	results := make([][]float64, len(texts))
	for start := 0; start < len(texts); start += e.batchSize {
		end := start + e.batchSize
		if end > len(texts) {
			end = len(texts)
		}
		batchVecs, err := e.embedBatch(ctx, texts[start:end])
		if err != nil {
			return nil, err
		}
		copy(results[start:end], batchVecs)
	}
	return results, nil
}

func (e *OpenAICompatibleEmbedder) embedBatch(ctx context.Context, batch []string) ([][]float64, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	callCtx, cancel := context.WithTimeout(ctx, e.timeout)
	defer cancel()

	reqBody, err := json.Marshal(struct {
		Model          string   `json:"model"`
		Input          []string `json:"input"`
		EncodingFormat string   `json:"encoding_format"`
	}{
		Model:          e.model,
		Input:          batch,
		EncodingFormat: "float",
	})
	if err != nil {
		return nil, fmt.Errorf("encode embedding request: %w", err)
	}

	req, err := http.NewRequestWithContext(callCtx, http.MethodPost, e.endpoint, bytes.NewReader(reqBody))
	if err != nil {
		return nil, fmt.Errorf("create embedding request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if e.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+e.apiKey)
	}

	resp, err := e.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("embedding endpoint request failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxEmbeddingResponseBodyBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read embedding response: %w", err)
	}
	if int64(len(body)) > maxEmbeddingResponseBodyBytes {
		return nil, fmt.Errorf("embedding response exceeded %d bytes", maxEmbeddingResponseBodyBytes)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("embedding endpoint returned HTTP %d", resp.StatusCode)
	}

	var decoded struct {
		Data []struct {
			Index     int       `json:"index"`
			Embedding []float64 `json:"embedding"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &decoded); err != nil {
		return nil, fmt.Errorf("decode embedding response: %w", err)
	}
	if len(decoded.Data) != len(batch) {
		return nil, fmt.Errorf("embedding endpoint returned %d items for %d inputs", len(decoded.Data), len(batch))
	}

	out := make([][]float64, len(batch))
	seen := make([]bool, len(batch))
	for _, item := range decoded.Data {
		if item.Index < 0 || item.Index >= len(batch) {
			return nil, fmt.Errorf("embedding response contained out-of-range index %d", item.Index)
		}
		if seen[item.Index] {
			return nil, fmt.Errorf("embedding response contained duplicate index %d", item.Index)
		}
		if _, err := protocol.NormalizeEmbeddingVector(item.Embedding); err != nil {
			return nil, fmt.Errorf("embedding response item %d: %w", item.Index, err)
		}
		seen[item.Index] = true
		out[item.Index] = item.Embedding
	}
	return out, nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

var _ Embedder = (*OpenAICompatibleEmbedder)(nil)
