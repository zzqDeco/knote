//go:build !windows

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/zzqDeco/knote/internal/gateway"
	"github.com/zzqDeco/knote/internal/knowledge/hybrid"
	"github.com/zzqDeco/knote/pkg/recall"
)

const (
	recallPluginEnv           = "KNOTE_RECALL_PLUGIN"
	recallPluginURLEnv        = "KNOTE_RECALL_PLUGIN_URL"
	recallPluginIndexURLEnv   = "KNOTE_RECALL_PLUGIN_INDEX_URL"
	recallPluginModeEnv       = "KNOTE_RECALL_PLUGIN_MODE"
	recallPluginPolicyEnv     = "KNOTE_RECALL_PLUGIN_POLICY"
	recallPluginTokenEnv      = "KNOTE_RECALL_PLUGIN_TOKEN"
	recallPluginTimeoutEnv    = "KNOTE_RECALL_PLUGIN_TIMEOUT"
	recallPluginCandidatesEnv = "KNOTE_RECALL_PLUGIN_CANDIDATES"
	recallPluginAllowHTTPEnv  = "KNOTE_RECALL_PLUGIN_ALLOW_HTTP"
	recallPluginOptPrefix     = "KNOTE_RECALL_PLUGIN_OPT_"
)

func loadOptionalRecallPlugin(
	metrics *gateway.Metrics,
	warnLog io.Writer,
) (*hybrid.RecallPluginOptions, string, error) {
	driverName := strings.TrimSpace(os.Getenv(recallPluginEnv))
	rawURL := strings.TrimSpace(os.Getenv(recallPluginURLEnv))
	if driverName == "" && rawURL != "" {
		driverName = "http"
	}
	if driverName == "" || strings.EqualFold(driverName, "builtin") || strings.EqualFold(driverName, "bm25f") {
		if rawURL != "" {
			return nil, "", fmt.Errorf("%s cannot be set when %s is %q", recallPluginURLEnv, recallPluginEnv, driverName)
		}
		return nil, "", nil
	}

	policy := recall.CombinePolicy(strings.TrimSpace(os.Getenv(recallPluginPolicyEnv)))
	if policy == "" {
		policy = recall.PolicyFallback
	}
	if err := policy.Validate(); err != nil {
		return nil, "", fmt.Errorf("%s: %w", recallPluginPolicyEnv, err)
	}

	candidatePoolSize := 64
	if rawCandidates := strings.TrimSpace(os.Getenv(recallPluginCandidatesEnv)); rawCandidates != "" {
		parsed, err := strconv.Atoi(rawCandidates)
		if err != nil || parsed < 1 || parsed > 1000 {
			return nil, "", fmt.Errorf("%s must be an integer between 1 and 1000", recallPluginCandidatesEnv)
		}
		candidatePoolSize = parsed
	}

	token := os.Getenv(recallPluginTokenEnv)
	if token != "" && token != strings.TrimSpace(token) {
		return nil, "", fmt.Errorf("%s must not contain leading or trailing whitespace", recallPluginTokenEnv)
	}

	cfg := make(map[string]string)
	for _, entry := range os.Environ() {
		k, v, ok := strings.Cut(entry, "=")
		if !ok || !strings.HasPrefix(k, recallPluginOptPrefix) {
			continue
		}
		optKey := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(k, recallPluginOptPrefix)))
		if optKey != "" {
			cfg[optKey] = v
		}
	}
	if rawURL != "" {
		cfg["url"] = rawURL
	}
	if rawIndexURL := strings.TrimSpace(os.Getenv(recallPluginIndexURLEnv)); rawIndexURL != "" {
		cfg["index_url"] = rawIndexURL
	}
	if rawMode := strings.TrimSpace(os.Getenv(recallPluginModeEnv)); rawMode != "" {
		cfg["mode"] = rawMode
	}
	if token != "" {
		cfg["token"] = token
	}
	if rawTimeout := strings.TrimSpace(os.Getenv(recallPluginTimeoutEnv)); rawTimeout != "" {
		cfg["timeout"] = rawTimeout
	}
	if rawAllowHTTP := strings.TrimSpace(os.Getenv(recallPluginAllowHTTPEnv)); rawAllowHTTP != "" {
		cfg["allow_http"] = rawAllowHTTP
	}

	plugin, err := recall.Open(driverName, cfg)
	if err != nil {
		return nil, "", fmt.Errorf("configure recall plugin %q: %w", driverName, err)
	}
	if err := recall.ValidatePluginName(plugin.Name()); err != nil {
		closeRecallPluginIfCloser(plugin)
		return nil, "", err
	}
	if err := plugin.Mode().Validate(); err != nil {
		closeRecallPluginIfCloser(plugin)
		return nil, "", err
	}

	var logMu sync.Mutex
	observer := func(ev hybrid.RecallPluginEvent) {
		if metrics != nil {
			metrics.RecordRecallPluginEvent(string(ev.Mode), ev.Outcome, ev.Duration)
		}
		if warnLog != nil && (ev.Outcome == "fallback" || ev.Outcome == "sync_error") {
			rec := struct {
				Timestamp  string `json:"ts"`
				Level      string `json:"level"`
				Event      string `json:"event"`
				KBID       string `json:"kb_id"`
				Plugin     string `json:"plugin"`
				Mode       string `json:"mode"`
				Outcome    string `json:"outcome"`
				Reason     string `json:"reason"`
				DurationMs int64  `json:"duration_ms"`
			}{
				Timestamp:  time.Now().UTC().Format(time.RFC3339Nano),
				Level:      "warn",
				Event:      "recall_plugin_fallback",
				KBID:       ev.KnowledgeBaseID,
				Plugin:     ev.PluginName,
				Mode:       string(ev.Mode),
				Outcome:    ev.Outcome,
				Reason:     classifyRecallPluginError(ev.Err),
				DurationMs: ev.Duration.Milliseconds(),
			}
			if line, err := json.Marshal(rec); err == nil {
				logMu.Lock()
				_, _ = warnLog.Write(append(line, '\n'))
				logMu.Unlock()
			}
		}
	}

	opts := &hybrid.RecallPluginOptions{
		Plugin:            plugin,
		Policy:            policy,
		CandidatePoolSize: candidatePoolSize,
		Observer:          observer,
	}
	desc := fmt.Sprintf("%s:%s:%s", plugin.Name(), plugin.Mode(), policy)
	return opts, desc, nil
}

func closeRecallPluginIfCloser(plugin recall.Plugin) error {
	if plugin == nil {
		return nil
	}
	if closer, ok := plugin.(recall.Closer); ok {
		return closer.Close()
	}
	return nil
}

func classifyRecallPluginError(err error) string {
	if err == nil {
		return "unavailable"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "timeout"
	}
	if errors.Is(err, context.Canceled) {
		return "canceled"
	}
	if errors.Is(err, recall.ErrHTTPStatus) {
		return "http_error"
	}
	if errors.Is(err, recall.ErrInvalidResponse) {
		return "invalid_response"
	}
	return "unavailable"
}

func retrieverVersionForRecall(base string, opts *hybrid.RecallPluginOptions) string {
	if opts == nil || opts.Plugin == nil {
		return base
	}
	var b strings.Builder
	for _, r := range opts.Plugin.Name() {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	cleanName := strings.Trim(b.String(), "_")
	if cleanName == "" {
		cleanName = "plugin"
	}
	return fmt.Sprintf("%s+recall_%s_%s_%s", base, cleanName, opts.Plugin.Mode(), opts.Policy)
}
