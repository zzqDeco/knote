//go:build !windows

package main

import (
	"fmt"
	"math"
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
	embeddingMinScoreEnv  = "KNOTE_EMBEDDING_MIN_SCORE"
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

func loadOptionalEmbeddingMinScore() (float64, error) {
	raw := strings.TrimSpace(os.Getenv(embeddingMinScoreEnv))
	if raw == "" {
		return 0, nil
	}
	parsed, err := strconv.ParseFloat(raw, 64)
	if err != nil || math.IsNaN(parsed) || math.IsInf(parsed, 0) || parsed < 0 || parsed >= 1 {
		return 0, fmt.Errorf("%s must be a number in [0, 1)", embeddingMinScoreEnv)
	}
	return parsed, nil
}
