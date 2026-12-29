package gateway

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zzqDeco/knote/internal/telemetry"
)

const prometheusContentType = "text/plain; version=0.0.4; charset=utf-8"

var defaultLatencyBuckets = []float64{
	0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
}

type httpRequestKey struct {
	route  string
	method string
	status string
}

type mcpRPCKey struct {
	method  string
	outcome string
}

type mcpToolKey struct {
	tool    string
	outcome string
}

type backendErrorKey struct {
	tool   string
	reason string
}

type adminActionKey struct {
	action string
	status string
}

type blobGCKey struct {
	mode    string
	outcome string
}

type recallPluginMetricKey struct {
	mode    string
	outcome string
}

// OutboxMetricsSnapshot captures point-in-time OpenFGA outbox backlog stats
// exported on /metrics scrapes without importing internal/controlstore.
type OutboxMetricsSnapshot struct {
	PendingCount     int64
	OldestAgeSeconds float64
}

type authEventKey struct {
	event   string
	stage   string
	outcome string
}

type latencyHistogram struct {
	buckets []uint64
	count   uint64
	sum     float64
}

func newLatencyHistogram() *latencyHistogram {
	return &latencyHistogram{
		buckets: make([]uint64, len(defaultLatencyBuckets)),
	}
}

func (h *latencyHistogram) observe(seconds float64) {
	if seconds < 0 {
		seconds = 0
	}
	h.count++
	h.sum += seconds
	for i, bound := range defaultLatencyBuckets {
		if seconds <= bound {
			h.buckets[i]++
		}
	}
}

// Metrics tracks content-free, strictly closed-cardinality operational
// counters, gauges, and histograms for the knote gateway and authorized
// retrieval pipeline, rendered in Prometheus text exposition format 0.0.4
// without external dependencies.
type Metrics struct {
	mu sync.Mutex

	httpRequests     map[httpRequestKey]uint64
	httpDurations    map[string]*latencyHistogram
	authFailures     map[string]uint64
	mcpRPCs          map[mcpRPCKey]uint64
	mcpToolCalls     map[mcpToolKey]uint64
	mcpToolDurations map[string]*latencyHistogram
	backendErrors    map[backendErrorKey]uint64
	adminActions     map[adminActionKey]uint64
	blobGCRuns            map[blobGCKey]uint64
	recallPluginCalls     map[recallPluginMetricKey]uint64
	recallPluginDurations map[string]*latencyHistogram
	authorizedEvents      map[authEventKey]uint64
	stageDurations   map[string]*latencyHistogram

	inflight             atomic.Int64
	rateLimited          atomic.Uint64
	concurrencyRejected  atomic.Uint64
	batchCheckRPCs       atomic.Uint64
	batchChecks          atomic.Uint64
	outboxDrainOK        atomic.Uint64
	outboxDrainErr       atomic.Uint64
	outboxPending        atomic.Int64
	outboxOldestAgeMs    atomic.Int64
	blobGCDeleted        atomic.Uint64
	blobGCReclaimedBytes atomic.Uint64
}

// NewMetrics allocates an empty, concurrency-safe Metrics registry.
func NewMetrics() *Metrics {
	return &Metrics{
		httpRequests:     make(map[httpRequestKey]uint64),
		httpDurations:    make(map[string]*latencyHistogram),
		authFailures:     make(map[string]uint64),
		mcpRPCs:          make(map[mcpRPCKey]uint64),
		mcpToolCalls:     make(map[mcpToolKey]uint64),
		mcpToolDurations: make(map[string]*latencyHistogram),
		backendErrors:    make(map[backendErrorKey]uint64),
		adminActions:     make(map[adminActionKey]uint64),
		blobGCRuns:            make(map[blobGCKey]uint64),
		recallPluginCalls:     make(map[recallPluginMetricKey]uint64),
		recallPluginDurations: make(map[string]*latencyHistogram),
		authorizedEvents:      make(map[authEventKey]uint64),
		stageDurations:   make(map[string]*latencyHistogram),
	}
}

func (m *Metrics) IncInflight() {
	if m == nil {
		return
	}
	m.inflight.Add(1)
}

func (m *Metrics) DecInflight() {
	if m == nil {
		return
	}
	m.inflight.Add(-1)
}

func (m *Metrics) RecordHTTPRequest(route, method string, status int, d time.Duration) {
	if m == nil {
		return
	}
	normRoute := normalizeMetricRoute(route)
	normMethod := normalizeMetricMethod(method)
	statusStr := strconv.Itoa(status)

	m.mu.Lock()
	m.httpRequests[httpRequestKey{route: normRoute, method: normMethod, status: statusStr}]++
	h := m.httpDurations[normRoute]
	if h == nil {
		h = newLatencyHistogram()
		m.httpDurations[normRoute] = h
	}
	h.observe(d.Seconds())
	m.mu.Unlock()
}

func (m *Metrics) RecordAuthFailure(route string) {
	if m == nil {
		return
	}
	normRoute := normalizeMetricRoute(route)
	m.mu.Lock()
	m.authFailures[normRoute]++
	m.mu.Unlock()
}

func (m *Metrics) RecordRateLimited() {
	if m == nil {
		return
	}
	m.rateLimited.Add(1)
}

func (m *Metrics) RecordConcurrencyRejected() {
	if m == nil {
		return
	}
	m.concurrencyRejected.Add(1)
}

func (m *Metrics) RecordMCPRPC(rpcMethod, outcome string) {
	if m == nil {
		return
	}
	normMethod := normalizeMetricRPCMethod(rpcMethod)
	normOutcome := normalizeMetricOKError(outcome)
	m.mu.Lock()
	m.mcpRPCs[mcpRPCKey{method: normMethod, outcome: normOutcome}]++
	m.mu.Unlock()
}

func (m *Metrics) RecordMCPToolCall(tool, outcome string, d time.Duration) {
	if m == nil {
		return
	}
	normTool := normalizeMetricTool(tool)
	normOutcome := normalizeMetricToolOutcome(outcome)
	m.mu.Lock()
	m.mcpToolCalls[mcpToolKey{tool: normTool, outcome: normOutcome}]++
	h := m.mcpToolDurations[normTool]
	if h == nil {
		h = newLatencyHistogram()
		m.mcpToolDurations[normTool] = h
	}
	h.observe(d.Seconds())
	m.mu.Unlock()
}

// RecordBackendError increments the closed-cardinality server-side backend
// failure counter (timeouts, budget exhaustion, authz/store unavailability),
// strictly excluding normal policy denials and empty-match outcomes.
func (m *Metrics) RecordBackendError(tool, reason string) {
	if m == nil {
		return
	}
	normTool := normalizeMetricTool(tool)
	normReason := normalizeMetricBackendErrorReason(reason)
	m.mu.Lock()
	m.backendErrors[backendErrorKey{tool: normTool, reason: normReason}]++
	m.mu.Unlock()
}

func (m *Metrics) RecordAdminAction(action, status string) {
	if m == nil {
		return
	}
	normAction := normalizeMetricAdminAction(action)
	normStatus := normalizeMetricOKError(status)
	m.mu.Lock()
	m.adminActions[adminActionKey{action: normAction, status: normStatus}]++
	m.mu.Unlock()
}

// RecordOutboxDrain increments the OpenFGA outbox drain attempt counter.
func (m *Metrics) RecordOutboxDrain(ok bool) {
	if m == nil {
		return
	}
	if ok {
		m.outboxDrainOK.Add(1)
	} else {
		m.outboxDrainErr.Add(1)
	}
}

// SetOutboxBacklog updates the current OpenFGA outbox backlog depth and age gauges.
func (m *Metrics) SetOutboxBacklog(pending int64, oldestAge time.Duration) {
	if m == nil {
		return
	}
	if pending < 0 {
		pending = 0
	}
	if oldestAge < 0 {
		oldestAge = 0
	}
	m.outboxPending.Store(pending)
	m.outboxOldestAgeMs.Store(oldestAge.Milliseconds())
}

// RecordBlobGC records one manual or scheduled Blob GC pass and reclaimed totals.
func (m *Metrics) RecordBlobGC(mode, outcome string, deletedBlobs int, reclaimedBytes int64) {
	if m == nil {
		return
	}
	normMode := "manual"
	if mode == "scheduled" {
		normMode = "scheduled"
	}
	normOutcome := normalizeMetricOKError(outcome)
	m.mu.Lock()
	m.blobGCRuns[blobGCKey{mode: normMode, outcome: normOutcome}]++
	m.mu.Unlock()
	if deletedBlobs > 0 {
		m.blobGCDeleted.Add(uint64(deletedBlobs))
	}
	if reclaimedBytes > 0 {
		m.blobGCReclaimedBytes.Add(uint64(reclaimedBytes))
	}
}

// RecordRecallPluginEvent records one recall plugin query or index-sync attempt
// using strictly closed-cardinality labels (mode and outcome).
func (m *Metrics) RecordRecallPluginEvent(mode, outcome string, d time.Duration) {
	if m == nil {
		return
	}
	normMode := normalizeMetricRecallMode(mode)
	normOutcome := normalizeMetricRecallOutcome(outcome)
	m.mu.Lock()
	m.recallPluginCalls[recallPluginMetricKey{mode: normMode, outcome: normOutcome}]++
	if normOutcome == "ok" || normOutcome == "fallback" {
		h := m.recallPluginDurations[normMode]
		if h == nil {
			h = newLatencyHistogram()
			m.recallPluginDurations[normMode] = h
		}
		h.observe(d.Seconds())
	}
	m.mu.Unlock()
}

// TelemetrySink returns a closed-schema telemetry.Sink that folds validated
// operational telemetry records from internal/knowledge/authorized into
// Prometheus counters and histograms.
func (m *Metrics) TelemetrySink() telemetry.Sink {
	return &metricsTelemetrySink{metrics: m}
}

type metricsTelemetrySink struct {
	metrics *Metrics
}

func (s *metricsTelemetrySink) Emit(ctx context.Context, record telemetry.Record) error {
	if ctx == nil {
		return telemetry.ErrInvalidRecord
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := record.Validate(); err != nil {
		return err
	}
	if s.metrics == nil {
		return nil
	}
	s.metrics.recordTelemetryRecord(record)
	return nil
}

func (m *Metrics) recordTelemetryRecord(record telemetry.Record) {
	if record.Counts.BatchCheckRPCs > 0 {
		m.batchCheckRPCs.Add(record.Counts.BatchCheckRPCs)
	}
	if record.Counts.BatchChecks > 0 {
		m.batchChecks.Add(record.Counts.BatchChecks)
	}
	stage := string(record.Stage)
	durationMs := record.Durations.Duration
	if record.Durations.Latency > durationMs {
		durationMs = record.Durations.Latency
	}
	if record.Durations.Elapsed > durationMs {
		durationMs = record.Durations.Elapsed
	}

	m.mu.Lock()
	m.authorizedEvents[authEventKey{
		event:   string(record.Event),
		stage:   stage,
		outcome: string(record.Outcome),
	}]++
	h := m.stageDurations[stage]
	if h == nil {
		h = newLatencyHistogram()
		m.stageDurations[stage] = h
	}
	h.observe(float64(durationMs) / 1000.0)
	m.mu.Unlock()
}

// WritePrometheus renders all gateway and authorized telemetry metrics in
// deterministic Prometheus text exposition format 0.0.4.
func (m *Metrics) WritePrometheus(w io.Writer, scope *ScopeStatus) error {
	var buf bytes.Buffer

	m.mu.Lock()
	httpReqs := make([]httpRequestKey, 0, len(m.httpRequests))
	for k := range m.httpRequests {
		httpReqs = append(httpReqs, k)
	}
	sort.Slice(httpReqs, func(i, j int) bool {
		if httpReqs[i].route != httpReqs[j].route {
			return httpReqs[i].route < httpReqs[j].route
		}
		if httpReqs[i].method != httpReqs[j].method {
			return httpReqs[i].method < httpReqs[j].method
		}
		return httpReqs[i].status < httpReqs[j].status
	})
	httpReqVals := make([]uint64, len(httpReqs))
	for i, k := range httpReqs {
		httpReqVals[i] = m.httpRequests[k]
	}

	httpDurRoutes := sortedKeys(m.httpDurations)
	httpDurSnaps := snapshotHistograms(m.httpDurations, httpDurRoutes)

	authRoutes := sortedKeys(m.authFailures)
	authVals := make([]uint64, len(authRoutes))
	for i, r := range authRoutes {
		authVals[i] = m.authFailures[r]
	}

	rpcKeys := make([]mcpRPCKey, 0, len(m.mcpRPCs))
	for k := range m.mcpRPCs {
		rpcKeys = append(rpcKeys, k)
	}
	sort.Slice(rpcKeys, func(i, j int) bool {
		if rpcKeys[i].method != rpcKeys[j].method {
			return rpcKeys[i].method < rpcKeys[j].method
		}
		return rpcKeys[i].outcome < rpcKeys[j].outcome
	})
	rpcVals := make([]uint64, len(rpcKeys))
	for i, k := range rpcKeys {
		rpcVals[i] = m.mcpRPCs[k]
	}

	toolKeys := make([]mcpToolKey, 0, len(m.mcpToolCalls))
	for k := range m.mcpToolCalls {
		toolKeys = append(toolKeys, k)
	}
	sort.Slice(toolKeys, func(i, j int) bool {
		if toolKeys[i].tool != toolKeys[j].tool {
			return toolKeys[i].tool < toolKeys[j].tool
		}
		return toolKeys[i].outcome < toolKeys[j].outcome
	})
	toolVals := make([]uint64, len(toolKeys))
	for i, k := range toolKeys {
		toolVals[i] = m.mcpToolCalls[k]
	}

	toolDurNames := sortedKeys(m.mcpToolDurations)
	toolDurSnaps := snapshotHistograms(m.mcpToolDurations, toolDurNames)

	backendErrKeys := make([]backendErrorKey, 0, len(m.backendErrors))
	for k := range m.backendErrors {
		backendErrKeys = append(backendErrKeys, k)
	}
	sort.Slice(backendErrKeys, func(i, j int) bool {
		if backendErrKeys[i].tool != backendErrKeys[j].tool {
			return backendErrKeys[i].tool < backendErrKeys[j].tool
		}
		return backendErrKeys[i].reason < backendErrKeys[j].reason
	})
	backendErrVals := make([]uint64, len(backendErrKeys))
	for i, k := range backendErrKeys {
		backendErrVals[i] = m.backendErrors[k]
	}

	adminKeys := make([]adminActionKey, 0, len(m.adminActions))
	for k := range m.adminActions {
		adminKeys = append(adminKeys, k)
	}
	sort.Slice(adminKeys, func(i, j int) bool {
		if adminKeys[i].action != adminKeys[j].action {
			return adminKeys[i].action < adminKeys[j].action
		}
		return adminKeys[i].status < adminKeys[j].status
	})
	adminVals := make([]uint64, len(adminKeys))
	for i, k := range adminKeys {
		adminVals[i] = m.adminActions[k]
	}

	gcKeys := make([]blobGCKey, 0, len(m.blobGCRuns))
	for k := range m.blobGCRuns {
		gcKeys = append(gcKeys, k)
	}
	sort.Slice(gcKeys, func(i, j int) bool {
		if gcKeys[i].mode != gcKeys[j].mode {
			return gcKeys[i].mode < gcKeys[j].mode
		}
		return gcKeys[i].outcome < gcKeys[j].outcome
	})
	gcVals := make([]uint64, len(gcKeys))
	for i, k := range gcKeys {
		gcVals[i] = m.blobGCRuns[k]
	}

	recallKeys := make([]recallPluginMetricKey, 0, len(m.recallPluginCalls))
	for k := range m.recallPluginCalls {
		recallKeys = append(recallKeys, k)
	}
	sort.Slice(recallKeys, func(i, j int) bool {
		if recallKeys[i].mode != recallKeys[j].mode {
			return recallKeys[i].mode < recallKeys[j].mode
		}
		return recallKeys[i].outcome < recallKeys[j].outcome
	})
	recallVals := make([]uint64, len(recallKeys))
	for i, k := range recallKeys {
		recallVals[i] = m.recallPluginCalls[k]
	}
	recallDurModes := sortedKeys(m.recallPluginDurations)
	recallDurSnaps := snapshotHistograms(m.recallPluginDurations, recallDurModes)

	eventKeys := make([]authEventKey, 0, len(m.authorizedEvents))
	for k := range m.authorizedEvents {
		eventKeys = append(eventKeys, k)
	}
	sort.Slice(eventKeys, func(i, j int) bool {
		if eventKeys[i].event != eventKeys[j].event {
			return eventKeys[i].event < eventKeys[j].event
		}
		if eventKeys[i].stage != eventKeys[j].stage {
			return eventKeys[i].stage < eventKeys[j].stage
		}
		return eventKeys[i].outcome < eventKeys[j].outcome
	})
	eventVals := make([]uint64, len(eventKeys))
	for i, k := range eventKeys {
		eventVals[i] = m.authorizedEvents[k]
	}

	stageDurNames := sortedKeys(m.stageDurations)
	stageDurSnaps := snapshotHistograms(m.stageDurations, stageDurNames)
	m.mu.Unlock()

	buf.WriteString("# HELP knote_gateway_http_requests_total Total HTTP requests handled by the knote gateway.\n")
	buf.WriteString("# TYPE knote_gateway_http_requests_total counter\n")
	for i, k := range httpReqs {
		fmt.Fprintf(&buf, "knote_gateway_http_requests_total{route=%q,method=%q,status=%q} %d\n", k.route, k.method, k.status, httpReqVals[i])
	}

	buf.WriteString("# HELP knote_gateway_http_request_duration_seconds HTTP request duration in seconds by route.\n")
	buf.WriteString("# TYPE knote_gateway_http_request_duration_seconds histogram\n")
	writeHistogramFamily(&buf, "knote_gateway_http_request_duration_seconds", "route", httpDurRoutes, httpDurSnaps)

	buf.WriteString("# HELP knote_gateway_inflight_requests Current number of in-flight HTTP requests.\n")
	buf.WriteString("# TYPE knote_gateway_inflight_requests gauge\n")
	fmt.Fprintf(&buf, "knote_gateway_inflight_requests %d\n", m.inflight.Load())

	buf.WriteString("# HELP knote_gateway_auth_failures_total Total HTTP authentication failures by route.\n")
	buf.WriteString("# TYPE knote_gateway_auth_failures_total counter\n")
	for i, route := range authRoutes {
		fmt.Fprintf(&buf, "knote_gateway_auth_failures_total{route=%q} %d\n", route, authVals[i])
	}

	buf.WriteString("# HELP knote_gateway_rate_limited_total Total MCP requests rejected due to principal rate limiting.\n")
	buf.WriteString("# TYPE knote_gateway_rate_limited_total counter\n")
	fmt.Fprintf(&buf, "knote_gateway_rate_limited_total %d\n", m.rateLimited.Load())

	buf.WriteString("# HELP knote_gateway_concurrency_rejected_total Total MCP requests rejected due to concurrency saturation.\n")
	buf.WriteString("# TYPE knote_gateway_concurrency_rejected_total counter\n")
	fmt.Fprintf(&buf, "knote_gateway_concurrency_rejected_total %d\n", m.concurrencyRejected.Load())

	buf.WriteString("# HELP knote_gateway_mcp_rpc_total Total MCP JSON-RPC requests processed by method and outcome.\n")
	buf.WriteString("# TYPE knote_gateway_mcp_rpc_total counter\n")
	for i, k := range rpcKeys {
		fmt.Fprintf(&buf, "knote_gateway_mcp_rpc_total{rpc_method=%q,outcome=%q} %d\n", k.method, k.outcome, rpcVals[i])
	}

	buf.WriteString("# HELP knote_gateway_mcp_tool_calls_total Total MCP tool calls by tool name and outcome.\n")
	buf.WriteString("# TYPE knote_gateway_mcp_tool_calls_total counter\n")
	for i, k := range toolKeys {
		fmt.Fprintf(&buf, "knote_gateway_mcp_tool_calls_total{tool=%q,outcome=%q} %d\n", k.tool, k.outcome, toolVals[i])
	}

	buf.WriteString("# HELP knote_gateway_mcp_tool_duration_seconds MCP tool execution duration in seconds.\n")
	buf.WriteString("# TYPE knote_gateway_mcp_tool_duration_seconds histogram\n")
	writeHistogramFamily(&buf, "knote_gateway_mcp_tool_duration_seconds", "tool", toolDurNames, toolDurSnaps)

	buf.WriteString("# HELP knote_gateway_backend_errors_total Total server-side backend/timeout failures during MCP tool execution (excludes normal policy denials and empty matches).\n")
	buf.WriteString("# TYPE knote_gateway_backend_errors_total counter\n")
	for i, k := range backendErrKeys {
		fmt.Fprintf(&buf, "knote_gateway_backend_errors_total{tool=%q,reason=%q} %d\n", k.tool, k.reason, backendErrVals[i])
	}

	buf.WriteString("# HELP knote_gateway_admin_actions_total Total gateway admin API actions by action and status.\n")
	buf.WriteString("# TYPE knote_gateway_admin_actions_total counter\n")
	for i, k := range adminKeys {
		fmt.Fprintf(&buf, "knote_gateway_admin_actions_total{action=%q,status=%q} %d\n", k.action, k.status, adminVals[i])
	}

	var revEpoch, cacheEpoch uint64
	scopeInSync := 0
	if scope != nil {
		revEpoch = scope.RevisionEpoch
		cacheEpoch = scope.CacheEpoch
		if scope.ScopeInSync {
			scopeInSync = 1
		}
	}
	buf.WriteString("# HELP knote_gateway_scope_revision_epoch Current active authorization revision epoch.\n")
	buf.WriteString("# TYPE knote_gateway_scope_revision_epoch gauge\n")
	fmt.Fprintf(&buf, "knote_gateway_scope_revision_epoch %d\n", revEpoch)

	buf.WriteString("# HELP knote_gateway_scope_cache_epoch Current active query cache epoch.\n")
	buf.WriteString("# TYPE knote_gateway_scope_cache_epoch gauge\n")
	fmt.Fprintf(&buf, "knote_gateway_scope_cache_epoch %d\n", cacheEpoch)

	buf.WriteString("# HELP knote_gateway_scope_in_sync Whether the active gateway scope matches the selected workspace bundle (1=in sync, 0=out of sync).\n")
	buf.WriteString("# TYPE knote_gateway_scope_in_sync gauge\n")
	fmt.Fprintf(&buf, "knote_gateway_scope_in_sync %d\n", scopeInSync)

	buf.WriteString("# HELP knote_authorized_events_total Total validated operational telemetry events from the authorized retrieval pipeline.\n")
	buf.WriteString("# TYPE knote_authorized_events_total counter\n")
	for i, k := range eventKeys {
		fmt.Fprintf(&buf, "knote_authorized_events_total{event=%q,stage=%q,outcome=%q} %d\n", k.event, k.stage, k.outcome, eventVals[i])
	}

	buf.WriteString("# HELP knote_authorized_stage_duration_seconds Authorized retrieval pipeline stage duration in seconds.\n")
	buf.WriteString("# TYPE knote_authorized_stage_duration_seconds histogram\n")
	writeHistogramFamily(&buf, "knote_authorized_stage_duration_seconds", "stage", stageDurNames, stageDurSnaps)

	buf.WriteString("# HELP knote_openfga_batch_check_rpcs_total Total OpenFGA BatchCheck RPC calls recorded by operational telemetry.\n")
	buf.WriteString("# TYPE knote_openfga_batch_check_rpcs_total counter\n")
	fmt.Fprintf(&buf, "knote_openfga_batch_check_rpcs_total %d\n", m.batchCheckRPCs.Load())

	buf.WriteString("# HELP knote_openfga_batch_checks_total Total individual OpenFGA authorization checks evaluated in batches.\n")
	buf.WriteString("# TYPE knote_openfga_batch_checks_total counter\n")
	fmt.Fprintf(&buf, "knote_openfga_batch_checks_total %d\n", m.batchChecks.Load())

	buf.WriteString("# HELP knote_outbox_pending Current number of pending OpenFGA outbox entries awaiting sync.\n")
	buf.WriteString("# TYPE knote_outbox_pending gauge\n")
	fmt.Fprintf(&buf, "knote_outbox_pending %d\n", m.outboxPending.Load())

	buf.WriteString("# HELP knote_outbox_oldest_age_seconds Age in seconds of the oldest pending OpenFGA outbox entry.\n")
	buf.WriteString("# TYPE knote_outbox_oldest_age_seconds gauge\n")
	fmt.Fprintf(&buf, "knote_outbox_oldest_age_seconds %s\n", strconv.FormatFloat(float64(m.outboxOldestAgeMs.Load())/1000.0, 'f', 3, 64))

	buf.WriteString("# HELP knote_outbox_drain_total Total OpenFGA outbox background drain cycles by outcome.\n")
	buf.WriteString("# TYPE knote_outbox_drain_total counter\n")
	fmt.Fprintf(&buf, "knote_outbox_drain_total{outcome=\"error\"} %d\n", m.outboxDrainErr.Load())
	fmt.Fprintf(&buf, "knote_outbox_drain_total{outcome=\"ok\"} %d\n", m.outboxDrainOK.Load())

	buf.WriteString("# HELP knote_blob_gc_runs_total Total orphan Blob GC runs by trigger mode and outcome.\n")
	buf.WriteString("# TYPE knote_blob_gc_runs_total counter\n")
	for i, k := range gcKeys {
		fmt.Fprintf(&buf, "knote_blob_gc_runs_total{mode=%q,outcome=%q} %d\n", k.mode, k.outcome, gcVals[i])
	}

	buf.WriteString("# HELP knote_blob_gc_deleted_blobs_total Total orphan CAS blobs deleted by Blob GC.\n")
	buf.WriteString("# TYPE knote_blob_gc_deleted_blobs_total counter\n")
	fmt.Fprintf(&buf, "knote_blob_gc_deleted_blobs_total %d\n", m.blobGCDeleted.Load())

	buf.WriteString("# HELP knote_blob_gc_reclaimed_bytes_total Total bytes reclaimed from orphan CAS blobs by Blob GC.\n")
	buf.WriteString("# TYPE knote_blob_gc_reclaimed_bytes_total counter\n")
	fmt.Fprintf(&buf, "knote_blob_gc_reclaimed_bytes_total %d\n", m.blobGCReclaimedBytes.Load())

	buf.WriteString("# HELP knote_recall_plugin_calls_total Total recall plugin invocations and index syncs by mode and outcome.\n")
	buf.WriteString("# TYPE knote_recall_plugin_calls_total counter\n")
	for i, k := range recallKeys {
		fmt.Fprintf(&buf, "knote_recall_plugin_calls_total{mode=%q,outcome=%q} %d\n", k.mode, k.outcome, recallVals[i])
	}

	buf.WriteString("# HELP knote_recall_plugin_duration_seconds Recall plugin query execution duration in seconds by mode.\n")
	buf.WriteString("# TYPE knote_recall_plugin_duration_seconds histogram\n")
	writeHistogramFamily(&buf, "knote_recall_plugin_duration_seconds", "mode", recallDurModes, recallDurSnaps)

	_, err := w.Write(buf.Bytes())
	return err
}

func snapshotHistograms(src map[string]*latencyHistogram, keys []string) []latencyHistogram {
	snaps := make([]latencyHistogram, len(keys))
	for i, k := range keys {
		h := src[k]
		snaps[i] = latencyHistogram{
			buckets: append([]uint64(nil), h.buckets...),
			count:   h.count,
			sum:     h.sum,
		}
	}
	return snaps
}

func writeHistogramFamily(buf *bytes.Buffer, name, labelName string, keys []string, snaps []latencyHistogram) {
	for i, labelVal := range keys {
		h := snaps[i]
		for bi, bound := range defaultLatencyBuckets {
			le := strconv.FormatFloat(bound, 'g', -1, 64)
			fmt.Fprintf(buf, "%s_bucket{%s=%q,le=%q} %d\n", name, labelName, labelVal, le, h.buckets[bi])
		}
		fmt.Fprintf(buf, "%s_bucket{%s=%q,le=\"+Inf\"} %d\n", name, labelName, labelVal, h.count)
		fmt.Fprintf(buf, "%s_sum{%s=%q} %s\n", name, labelName, labelVal, strconv.FormatFloat(h.sum, 'g', -1, 64))
		fmt.Fprintf(buf, "%s_count{%s=%q} %d\n", name, labelName, labelVal, h.count)
	}
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func normalizeMetricRoute(route string) string {
	switch route {
	case "/healthz", "/mcp", "/metrics", "/v1/admin/refresh", "/v1/admin/revoke", "/v1/admin/reconcile", "/v1/admin/gc", "/v1/admin/kbs",
		"/v1/kbs", "/v1/tokens", "/v1/tokens/{id}", "/v1/documents", "/v1/documents/{path}", "/v1/documents:move", "/v1/documents:revisions", "/v1/documents:restore", "/v1/permissions":
		return route
	default:
		return "other"
	}
}

func normalizeMetricMethod(method string) string {
	switch method {
	case "GET", "POST", "PUT", "PATCH", "DELETE":
		return method
	default:
		return "OTHER"
	}
}

func normalizeMetricRPCMethod(method string) string {
	switch method {
	case "initialize", "notifications/initialized", "ping", "tools/list", "tools/call", "invalid":
		return method
	default:
		return "unknown"
	}
}

func normalizeMetricTool(tool string) string {
	switch tool {
	case "knote_retrieve_evidence", "knote_open_citation", "knote_scope_status", "knote_list_kbs",
		"knote_list_documents", "knote_read_document", "knote_list_revisions", "knote_put_document", "knote_patch_document", "knote_restore_document", "knote_delete_document", "knote_move_document",
		"knote_get_permissions", "knote_update_permissions":
		return tool
	default:
		return "unknown"
	}
}

func normalizeMetricToolOutcome(outcome string) string {
	switch outcome {
	case "ok", "tool_error", "invalid_params":
		return outcome
	default:
		return "tool_error"
	}
}

func normalizeMetricBackendErrorReason(reason string) string {
	switch reason {
	case "timeout", "canceled", "budget_exceeded", "authz_unavailable", "unavailable":
		return reason
	default:
		return "unavailable"
	}
}

func normalizeMetricAdminAction(action string) string {
	switch action {
	case "refresh", "revoke", "reconcile", "gc", "create_kb", "create_token", "revoke_token":
		return action
	default:
		return "unknown"
	}
}

func normalizeMetricOKError(status string) string {
	if status == "ok" {
		return "ok"
	}
	return "error"
}

func normalizeMetricRecallMode(mode string) string {
	if mode == "indexed" {
		return "indexed"
	}
	return "stateless"
}

func normalizeMetricRecallOutcome(outcome string) string {
	switch outcome {
	case "ok", "fallback", "sync_ok", "sync_error":
		return outcome
	default:
		return "fallback"
	}
}
