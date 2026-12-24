package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/zzqDeco/knote/internal/knowledge/hybrid"
)

const (
	embeddingEndpointEnv  = "KNOTE_EMBEDDING_ENDPOINT"
	embeddingModelEnv     = "KNOTE_EMBEDDING_MODEL"
	embeddingAPIKeyEnv    = "KNOTE_EMBEDDING_API_KEY"
	embeddingTimeoutEnv   = "KNOTE_EMBEDDING_TIMEOUT"
	embeddingBatchSizeEnv = "KNOTE_EMBEDDING_BATCH_SIZE"
)

func loadOptionalEmbedder() (*hybrid.OpenAICompatibleEmbedder, error) {
	endpoint := strings.TrimSpace(os.Getenv(embeddingEndpointEnv))
	model := strings.TrimSpace(os.Getenv(embeddingModelEnv))
	if endpoint == "" {
		if model != "" {
			return nil, fmt.Errorf("%s requires %s to be configured", embeddingModelEnv, embeddingEndpointEnv)
		}
		return nil, nil
	}
	if model == "" {
		return nil, fmt.Errorf("%s is required when %s is set", embeddingModelEnv, embeddingEndpointEnv)
	}

	var timeout time.Duration
	if raw := strings.TrimSpace(os.Getenv(embeddingTimeoutEnv)); raw != "" {
		parsed, err := time.ParseDuration(raw)
		if err != nil || parsed <= 0 {
			return nil, fmt.Errorf("%s must be a positive duration", embeddingTimeoutEnv)
		}
		timeout = parsed
	}

	var batchSize int
	if raw := strings.TrimSpace(os.Getenv(embeddingBatchSizeEnv)); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed <= 0 {
			return nil, fmt.Errorf("%s must be a positive integer", embeddingBatchSizeEnv)
		}
		batchSize = parsed
	}

	apiKey := os.Getenv(embeddingAPIKeyEnv)
	return hybrid.NewOpenAICompatibleEmbedder(hybrid.OpenAICompatibleEmbedderConfig{
		Endpoint:  endpoint,
		Model:     model,
		APIKey:    apiKey,
		Timeout:   timeout,
		BatchSize: batchSize,
	})
}

func loadOptionalVectorScorer() (hybrid.VectorScorer, string, error) {
	embedder, err := loadOptionalEmbedder()
	if err != nil || embedder == nil {
		return nil, "", err
	}
	scorer, err := hybrid.NewEmbeddingVectorScorer(embedder)
	if err != nil {
		return nil, "", err
	}
	return scorer, embedder.Model(), nil
}
