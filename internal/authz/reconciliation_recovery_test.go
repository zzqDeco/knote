package authz

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/zzqDeco/knote/internal/protocol"
	"github.com/zzqDeco/knote/internal/telemetry"
)

func TestTupleReconcilerWriteSuccessThenLifecycleCommitFailureCompensatesAndRetryConverges(t *testing.T) {
	ctx := context.Background()
	fixture := newRecoveryTestFixture(t)

	events := &reconciliationEvents{}
	writer := newTestPartialTupleWriter(fixture.current.Tuples(), events)
	revisions, err := NewAtomicRevisionPublisher(fixture.base)
	if err != nil {
		t.Fatal(err)
	}
	baseLifecycle, err := NewEpochRevocationLifecycle(ResourceInvalidatorFunc(func(_ context.Context, req InvalidationRequest) error {
		events.add("invalidate")
		return req.Validate()
	}))
	if err != nil {
		t.Fatal(err)
	}
	lifecycle := &injectableLifecycle{inner: baseLifecycle, failCommitOnce: true}
	sink := &multiTelemetrySink{}

	reconciler, err := NewTupleReconcilerWithOptions(writer, revisions, lifecycle, TupleReconcilerOptions{
		Telemetry: sink,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Attempt 1: tuple write succeeds, lifecycle.Commit fails -> verified compensation restores base state.
	report, err := reconciler.Reconcile(ctx, fixture.plan)
	if !errors.Is(err, ErrReconciliation) {
		t.Fatalf("commit failure error = %v, want ErrReconciliation", err)
	}
	if report.Outcome != ReconciliationCompensated || !report.Compensated || report.PendingRecovery || report.RevisionPublished {
		t.Fatalf("compensated report = %+v", report)
	}
	assertRevisionEqual(t, revisions, fixture.base)
	if got := writer.tupleSnapshot(); !reflect.DeepEqual(got, fixture.current.Tuples()) {
		t.Fatalf("compensated tuples = %+v, want base snapshot %+v", got, fixture.current.Tuples())
	}
	// Retired/modified resources are restored at base (zero over-revocation), while new grant stays fail-closed.
	assertLifecycleAllows(t, baseLifecycle, fixture.base, fixture.staleID, true)
	assertLifecycleAllows(t, baseLifecycle, fixture.base, fixture.keepID, true)
	assertLifecycleAllows(t, baseLifecycle, fixture.base, fixture.newID, false)
	assertLifecycleAllows(t, baseLifecycle, fixture.target, fixture.newID, false)

	// Attempt 2: retry converges cleanly to desired tuples and target revision.
	report2, err := reconciler.Reconcile(ctx, fixture.plan)
	if err != nil {
		t.Fatalf("retry after compensated commit failure: %v", err)
	}
	if report2.Outcome != ReconciliationSucceeded || !report2.RevisionPublished || report2.Compensated || report2.PendingRecovery {
		t.Fatalf("retry report = %+v", report2)
	}
	assertConverged(t, writer, revisions, baseLifecycle, fixture)
	assertTelemetrySequence(t, sink, []telemetry.Outcome{telemetry.OutcomeCompensated, telemetry.OutcomeOK})
}

func TestTupleReconcilerWriteSuccessThenPublishFailureCompensatesAndRetryConverges(t *testing.T) {
	ctx := context.Background()
	fixture := newRecoveryTestFixture(t)

	events := &reconciliationEvents{}
	writer := newTestPartialTupleWriter(fixture.current.Tuples(), events)
	baseRevisions, err := NewAtomicRevisionPublisher(fixture.base)
	if err != nil {
		t.Fatal(err)
	}
	revisions := &injectableRevisionPublisher{inner: baseRevisions, failPublishOnce: true}
	lifecycle, err := NewEpochRevocationLifecycle(ResourceInvalidatorFunc(func(_ context.Context, req InvalidationRequest) error {
		events.add("invalidate")
		return req.Validate()
	}))
	if err != nil {
		t.Fatal(err)
	}
	sink := &multiTelemetrySink{}

	reconciler, err := NewTupleReconcilerWithOptions(writer, revisions, lifecycle, TupleReconcilerOptions{
		Telemetry: sink,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Attempt 1: write + lifecycle.Commit succeed, Publish fails -> verified compensation restores base state.
	report, err := reconciler.Reconcile(ctx, fixture.plan)
	if !errors.Is(err, ErrReconciliation) {
		t.Fatalf("publish failure error = %v, want ErrReconciliation", err)
	}
	if report.Outcome != ReconciliationCompensated || !report.Compensated || report.PendingRecovery || report.RevisionPublished {
		t.Fatalf("compensated report = %+v", report)
	}
	assertRevisionEqual(t, revisions, fixture.base)
	if got := writer.tupleSnapshot(); !reflect.DeepEqual(got, fixture.current.Tuples()) {
		t.Fatalf("compensated tuples = %+v, want base snapshot %+v", got, fixture.current.Tuples())
	}
	// Retired/modified resources are readable again at base; new grant remains strictly fail-closed.
	assertLifecycleAllows(t, lifecycle, fixture.base, fixture.staleID, true)
	assertLifecycleAllows(t, lifecycle, fixture.base, fixture.keepID, true)
	assertLifecycleAllows(t, lifecycle, fixture.base, fixture.newID, false)
	assertLifecycleAllows(t, lifecycle, fixture.target, fixture.newID, false)

	// Attempt 2: retry converges cleanly.
	report2, err := reconciler.Reconcile(ctx, fixture.plan)
	if err != nil {
		t.Fatalf("retry after compensated publish failure: %v", err)
	}
	if report2.Outcome != ReconciliationSucceeded || !report2.RevisionPublished {
		t.Fatalf("retry report = %+v", report2)
	}
	assertConverged(t, writer, revisions, lifecycle, fixture)
	assertTelemetrySequence(t, sink, []telemetry.Outcome{telemetry.OutcomeCompensated, telemetry.OutcomeOK})
}

func TestTupleReconcilerLifecycleCommitFailureUncompensatedRecordsDurableRecoveryAndResumesAcrossRestart(t *testing.T) {
	ctx := context.Background()
	fixture := newRecoveryTestFixture(t)

	recoveryPath := filepath.Join(t.TempDir(), "reconciliation_recovery.json")
	recoveryStore, err := NewFileReconciliationRecoveryStore(recoveryPath)
	if err != nil {
		t.Fatal(err)
	}

	writer := newScriptedTupleWriter(fixture.current.Tuples(), nil, errors.New("compensation write unavailable"))
	revisions, err := NewAtomicRevisionPublisher(fixture.base)
	if err != nil {
		t.Fatal(err)
	}
	baseLifecycle, err := NewEpochRevocationLifecycle(ResourceInvalidatorFunc(func(_ context.Context, req InvalidationRequest) error {
		return req.Validate()
	}))
	if err != nil {
		t.Fatal(err)
	}
	lifecycle := &injectableLifecycle{inner: baseLifecycle, failCommitOnce: true}
	sink := &multiTelemetrySink{}

	reconciler, err := NewTupleReconcilerWithOptions(writer, revisions, lifecycle, TupleReconcilerOptions{
		Telemetry:     sink,
		RecoveryStore: recoveryStore,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Attempt 1: tuple write succeeds, Commit fails, compensation write also fails -> durable pending_recovery.
	report, err := reconciler.Reconcile(ctx, fixture.plan)
	if !errors.Is(err, ErrReconciliation) {
		t.Fatalf("pending recovery error = %v", err)
	}
	if report.Outcome != ReconciliationPendingRecovery || !report.PendingRecovery || report.Compensated || report.RevisionPublished {
		t.Fatalf("pending recovery report = %+v", report)
	}
	rec, ok, err := recoveryStore.Load(ctx)
	if err != nil || !ok || rec.Stage != ReconciliationStageTuplesApplied || rec.FailedStep != "lifecycle_commit" {
		t.Fatalf("persisted recovery record = (%+v, %t, %v)", rec, ok, err)
	}
	// Grants stay fail-closed at base revision while recovery is pending.
	assertLifecycleAllows(t, baseLifecycle, fixture.base, fixture.newID, false)

	// Submitting a different plan while recovery is pending fails closed with ErrReconciliationPending.
	divergentTarget := testAuthorizationRevision(3)
	divergentPlan, err := PlanCatalogTupleReconciliation(fixture.current, fixture.desired, fixture.base, divergentTarget)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reconciler.Reconcile(ctx, divergentPlan); !errors.Is(err, ErrReconciliationPending) {
		t.Fatalf("divergent plan error = %v, want ErrReconciliationPending", err)
	}

	// Simulate process restart: brand-new reconciler, fresh lifecycle, same durable recovery file & tuple store.
	writesBeforeResume := writer.calls
	freshLifecycle, err := NewEpochRevocationLifecycle(ResourceInvalidatorFunc(func(_ context.Context, req InvalidationRequest) error {
		return req.Validate()
	}))
	if err != nil {
		t.Fatal(err)
	}
	freshStore, err := NewFileReconciliationRecoveryStore(recoveryPath)
	if err != nil {
		t.Fatal(err)
	}
	restarted, err := NewTupleReconcilerWithOptions(writer, revisions, freshLifecycle, TupleReconcilerOptions{
		Telemetry:     sink,
		RecoveryStore: freshStore,
	})
	if err != nil {
		t.Fatal(err)
	}

	report2, err := restarted.Reconcile(ctx, fixture.plan)
	if err != nil {
		t.Fatalf("resume after restart: %v", err)
	}
	if report2.Outcome != ReconciliationSucceeded || !report2.RevisionPublished || report2.PendingRecovery {
		t.Fatalf("resumed report = %+v", report2)
	}
	if writer.calls != writesBeforeResume {
		t.Fatalf("resume unexpectedly re-wrote already-applied tuples: calls %d -> %d", writesBeforeResume, writer.calls)
	}
	if _, ok, err := freshStore.Load(ctx); err != nil || ok {
		t.Fatalf("recovery state was not cleared after resume: ok=%t err=%v", ok, err)
	}
	if _, err := os.Stat(recoveryPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("recovery file still exists after convergence: %v", err)
	}
	assertConverged(t, writer, revisions, freshLifecycle, fixture)
	assertTelemetrySequence(t, sink, []telemetry.Outcome{
		telemetry.OutcomePendingRecovery,
		telemetry.OutcomePendingRecovery,
		telemetry.OutcomeOK,
	})
}

func TestTupleReconcilerPublishFailurePendingRecoveryConvergesAcrossRestartAndAlreadyPublishedCrash(t *testing.T) {
	ctx := context.Background()
	fixture := newRecoveryTestFixture(t)

	recoveryPath := filepath.Join(t.TempDir(), "publish_recovery.json")
	recoveryStore, err := NewFileReconciliationRecoveryStore(recoveryPath)
	if err != nil {
		t.Fatal(err)
	}

	writer := newScriptedTupleWriter(fixture.current.Tuples(), nil)
	baseRevisions, err := NewAtomicRevisionPublisher(fixture.base)
	if err != nil {
		t.Fatal(err)
	}
	revisions := &injectableRevisionPublisher{inner: baseRevisions, failPublishOnce: true}
	lifecycle, err := NewEpochRevocationLifecycle(ResourceInvalidatorFunc(func(_ context.Context, req InvalidationRequest) error {
		return req.Validate()
	}))
	if err != nil {
		t.Fatal(err)
	}
	sink := &multiTelemetrySink{}

	reconciler, err := NewTupleReconcilerWithOptions(writer, revisions, lifecycle, TupleReconcilerOptions{
		Telemetry:           sink,
		RecoveryStore:       recoveryStore,
		DisableCompensation: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Attempt 1: Write + Commit succeed, Publish fails with compensation disabled -> pending_recovery persisted.
	report, err := reconciler.Reconcile(ctx, fixture.plan)
	if !errors.Is(err, ErrReconciliation) {
		t.Fatalf("publish failure error = %v", err)
	}
	if report.Outcome != ReconciliationPendingRecovery || !report.PendingRecovery || report.RevisionPublished {
		t.Fatalf("publish pending recovery report = %+v", report)
	}
	rec, ok, err := recoveryStore.Load(ctx)
	if err != nil || !ok || rec.Stage != ReconciliationStageLifecycleCommitted || rec.FailedStep != "revision_publish" {
		t.Fatalf("persisted publish recovery record = (%+v, %t, %v)", rec, ok, err)
	}
	// Pure grant remains fail-closed to base readers while target is unpublished.
	assertLifecycleAllows(t, lifecycle, fixture.base, fixture.newID, false)

	// Attempt 2: retry converges cleanly without rewriting tuples.
	writesBeforeRetry := writer.calls
	report2, err := reconciler.Reconcile(ctx, fixture.plan)
	if err != nil {
		t.Fatalf("retry publish recovery: %v", err)
	}
	if report2.Outcome != ReconciliationSucceeded || !report2.RevisionPublished {
		t.Fatalf("retry report = %+v", report2)
	}
	if writer.calls != writesBeforeRetry {
		t.Fatalf("publish recovery unexpectedly re-invoked writer: %d -> %d", writesBeforeRetry, writer.calls)
	}
	assertConverged(t, writer, revisions, lifecycle, fixture)

	// Also verify crash-after-publish recovery: if durable recovery record still exists when
	// revision publisher already moved to TargetRevision, retry clears recovery and succeeds.
	if err := recoveryStore.Save(ctx, rec); err != nil {
		t.Fatal(err)
	}
	report3, err := reconciler.Reconcile(ctx, fixture.plan)
	if err != nil {
		t.Fatalf("crash-after-publish recovery: %v", err)
	}
	if report3.Outcome != ReconciliationSucceeded || !report3.RevisionPublished {
		t.Fatalf("crash-after-publish report = %+v", report3)
	}
	if _, ok, err := recoveryStore.Load(ctx); err != nil || ok {
		t.Fatalf("recovery state not cleared after crash-after-publish: ok=%t err=%v", ok, err)
	}
	assertTelemetrySequence(t, sink, []telemetry.Outcome{
		telemetry.OutcomePendingRecovery,
		telemetry.OutcomeOK,
		telemetry.OutcomeOK,
	})
}

func TestTupleReconcilerRetryConvergesAfterEveryInjectedFailurePoint(t *testing.T) {
	ctx := context.Background()
	for _, point := range []string{"reserve", "prepare", "write", "commit_compensated", "commit_pending", "publish_compensated", "publish_pending"} {
		t.Run(point, func(t *testing.T) {
			fixture := newRecoveryTestFixture(t)
			events := &reconciliationEvents{}
			var writer *scriptedTupleWriter
			switch point {
			case "write":
				writer = newScriptedTupleWriter(fixture.current.Tuples(), errors.New("injected write error"), nil)
			case "commit_pending", "publish_pending":
				writer = newScriptedTupleWriter(fixture.current.Tuples(), nil, errors.New("injected compensation error"))
			default:
				writer = newScriptedTupleWriter(fixture.current.Tuples(), nil, nil, nil)
			}

			baseRevisions, err := NewAtomicRevisionPublisher(fixture.base)
			if err != nil {
				t.Fatal(err)
			}
			revisions := &injectableRevisionPublisher{
				inner:           baseRevisions,
				failReserveOnce: point == "reserve",
				failPublishOnce: point == "publish_compensated" || point == "publish_pending",
			}

			failInvalidateOnce := point == "prepare"
			baseLifecycle, err := NewEpochRevocationLifecycle(ResourceInvalidatorFunc(func(_ context.Context, req InvalidationRequest) error {
				events.add("invalidate")
				if failInvalidateOnce {
					failInvalidateOnce = false
					return errors.New("injected invalidation failure")
				}
				return req.Validate()
			}))
			if err != nil {
				t.Fatal(err)
			}
			lifecycle := &injectableLifecycle{
				inner:          baseLifecycle,
				failCommitOnce: point == "commit_compensated" || point == "commit_pending",
			}
			sink := &multiTelemetrySink{}
			reconciler, err := NewTupleReconcilerWithOptions(writer, revisions, lifecycle, TupleReconcilerOptions{
				Telemetry: sink,
			})
			if err != nil {
				t.Fatal(err)
			}

			firstReport, err := reconciler.Reconcile(ctx, fixture.plan)
			if err == nil {
				t.Fatalf("point %s unexpectedly succeeded on first attempt: %+v", point, firstReport)
			}
			reportJSON, _ := json.Marshal(firstReport)
			if bytes.Contains(reportJSON, []byte("claim:")) || bytes.Contains(reportJSON, []byte("res_")) {
				t.Fatalf("report leaked sensitive identifier: %s", reportJSON)
			}

			secondReport, err := reconciler.Reconcile(ctx, fixture.plan)
			if err != nil {
				t.Fatalf("retry after %s failed: %v", point, err)
			}
			if secondReport.Outcome != ReconciliationSucceeded || !secondReport.RevisionPublished {
				t.Fatalf("retry after %s report = %+v", point, secondReport)
			}
			assertConverged(t, writer, revisions, baseLifecycle, fixture)

			var wantFirst telemetry.Outcome
			switch point {
			case "commit_compensated", "publish_compensated":
				wantFirst = telemetry.OutcomeCompensated
			case "commit_pending", "publish_pending":
				wantFirst = telemetry.OutcomePendingRecovery
			default:
				wantFirst = telemetry.OutcomeFailed
			}
			assertTelemetrySequence(t, sink, []telemetry.Outcome{wantFirst, telemetry.OutcomeOK})
		})
	}
}

type recoveryTestFixture struct {
	keepID  protocol.ResourceID
	staleID protocol.ResourceID
	newID   protocol.ResourceID
	current CatalogTupleProjection
	desired CatalogTupleProjection
	base    AuthorizationRevision
	target  AuthorizationRevision
	plan    TupleReconciliationPlan
}

func newRecoveryTestFixture(t *testing.T) recoveryTestFixture {
	t.Helper()
	keepID := testClaimResourceID(t, "rec-keep")
	staleID := testClaimResourceID(t, "rec-stale")
	newID := testClaimResourceID(t, "rec-new")
	current := testTupleProjection(t, "projection-rec-v1", []testClaimTupleSpec{
		{resourceID: keepID, object: "claim:keep", source: "document:source", subject: "entity:keep-old", target: "entity:keep-object"},
		{resourceID: staleID, object: "claim:stale", source: "document:source", subject: "entity:stale-subject", target: "entity:stale-object"},
	})
	desired := testTupleProjection(t, "projection-rec-v2", []testClaimTupleSpec{
		{resourceID: keepID, object: "claim:keep", source: "document:source", subject: "entity:keep-new", target: "entity:keep-object"},
		{resourceID: newID, object: "claim:new", source: "document:source", subject: "entity:new-subject", target: "entity:new-object"},
	})
	base := testAuthorizationRevision(1)
	target := testAuthorizationRevision(2)
	plan, err := PlanCatalogTupleReconciliation(current, desired, base, target)
	if err != nil {
		t.Fatal(err)
	}
	return recoveryTestFixture{
		keepID: keepID, staleID: staleID, newID: newID,
		current: current, desired: desired, base: base, target: target, plan: plan,
	}
}

type tupleSnapshotter interface {
	tupleSnapshot() []Tuple
}

func assertConverged(
	t *testing.T,
	writer tupleSnapshotter,
	revisions RevisionPublisher,
	lifecycle RevocationLifecycle,
	f recoveryTestFixture,
) {
	t.Helper()
	assertRevisionEqual(t, revisions, f.target)
	if got := writer.tupleSnapshot(); !reflect.DeepEqual(got, f.desired.Tuples()) {
		t.Fatalf("final tuples = %+v, want %+v", got, f.desired.Tuples())
	}
	assertLifecycleAllows(t, lifecycle, f.base, f.keepID, false)
	assertLifecycleAllows(t, lifecycle, f.base, f.newID, false)
	assertLifecycleAllows(t, lifecycle, f.target, f.keepID, true)
	assertLifecycleAllows(t, lifecycle, f.target, f.newID, true)
	assertLifecycleAllows(t, lifecycle, f.target, f.staleID, false)
}

func assertRevisionEqual(t *testing.T, publisher RevisionPublisher, want AuthorizationRevision) {
	t.Helper()
	got, err := publisher.Current(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("current revision = %+v, want %+v", got, want)
	}
}

func assertLifecycleAllows(t *testing.T, lifecycle RevocationLifecycle, rev AuthorizationRevision, id protocol.ResourceID, want bool) {
	t.Helper()
	got, err := lifecycle.Allows(rev, id)
	if err != nil {
		t.Fatalf("Allows(epoch=%d, %s): %v", rev.Epoch, id, err)
	}
	if got != want {
		t.Fatalf("Allows(epoch=%d, %s) = %t, want %t", rev.Epoch, id, got, want)
	}
}

func assertTelemetrySequence(t *testing.T, sink *multiTelemetrySink, want []telemetry.Outcome) {
	t.Helper()
	records := sink.snapshot()
	if len(records) != len(want) {
		t.Fatalf("telemetry record count = %d, want %d (%+v)", len(records), len(want), records)
	}
	for i, rec := range records {
		if err := rec.Validate(); err != nil {
			t.Fatalf("telemetry record %d invalid: %v (%+v)", i, err, rec)
		}
		if rec.Event != telemetry.EventPermissionedReconciliation || rec.Stage != telemetry.StageReconciliation || rec.Outcome != want[i] {
			t.Fatalf("telemetry record %d = %+v, want outcome %q", i, rec, want[i])
		}
		raw, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), "claim:") || strings.Contains(string(raw), "res_") || strings.Contains(string(raw), "entity:") {
			t.Fatalf("telemetry record %d leaked content/identifier: %s", i, raw)
		}
	}
}

type injectableLifecycle struct {
	inner          *EpochRevocationLifecycle
	failCommitOnce bool
}

func (l *injectableLifecycle) Prepare(ctx context.Context, tr RevocationTransition) error {
	return l.inner.Prepare(ctx, tr)
}

func (l *injectableLifecycle) Commit(ctx context.Context, tr RevocationTransition) error {
	if l.failCommitOnce {
		l.failCommitOnce = false
		return errors.New("injected lifecycle commit failure")
	}
	return l.inner.Commit(ctx, tr)
}

func (l *injectableLifecycle) Compensate(ctx context.Context, tr RevocationTransition) error {
	return l.inner.Compensate(ctx, tr)
}

func (l *injectableLifecycle) Allows(rev AuthorizationRevision, id protocol.ResourceID) (bool, error) {
	return l.inner.Allows(rev, id)
}

type injectableRevisionPublisher struct {
	inner           *AtomicRevisionPublisher
	failReserveOnce bool
	failPublishOnce bool
}

func (p *injectableRevisionPublisher) Current(ctx context.Context) (AuthorizationRevision, error) {
	return p.inner.Current(ctx)
}

func (p *injectableRevisionPublisher) Reserve(ctx context.Context, base, target AuthorizationRevision) (RevisionReservation, error) {
	if p.failReserveOnce {
		p.failReserveOnce = false
		return RevisionReservation{}, errors.New("injected reserve failure")
	}
	return p.inner.Reserve(ctx, base, target)
}

func (p *injectableRevisionPublisher) Publish(ctx context.Context, res RevisionReservation) error {
	if p.failPublishOnce {
		p.failPublishOnce = false
		return errors.New("injected publish failure")
	}
	return p.inner.Publish(ctx, res)
}

func (p *injectableRevisionPublisher) Abort(res RevisionReservation) {
	p.inner.Abort(res)
}

type scriptedTupleWriter struct {
	mu      sync.Mutex
	tuples  map[Tuple]struct{}
	results []error
	calls   int
}

func newScriptedTupleWriter(initial []Tuple, results ...error) *scriptedTupleWriter {
	set := make(map[Tuple]struct{}, len(initial))
	for _, tuple := range initial {
		set[tuple] = struct{}{}
	}
	return &scriptedTupleWriter{tuples: set, results: results}
}

func (w *scriptedTupleWriter) ApplyTupleChanges(_ context.Context, req TupleWriteRequest) error {
	if err := req.Validate(); err != nil {
		return err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	idx := w.calls
	w.calls++
	if idx < len(w.results) && w.results[idx] != nil {
		return w.results[idx]
	}
	for _, tuple := range req.Deletes {
		delete(w.tuples, tuple)
	}
	for _, tuple := range req.Writes {
		w.tuples[tuple] = struct{}{}
	}
	return nil
}

func (w *scriptedTupleWriter) tupleSnapshot() []Tuple {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make([]Tuple, 0, len(w.tuples))
	for tuple := range w.tuples {
		out = append(out, tuple)
	}
	// Canonical sort via tupleLess.
	for i := 0; i < len(out); i++ {
		for j := i + 1; j < len(out); j++ {
			if tupleLess(out[j], out[i]) {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}

type multiTelemetrySink struct {
	mu      sync.Mutex
	records []telemetry.Record
}

func (s *multiTelemetrySink) Emit(_ context.Context, record telemetry.Record) error {
	s.mu.Lock()
	s.records = append(s.records, record)
	s.mu.Unlock()
	return nil
}

func (s *multiTelemetrySink) snapshot() []telemetry.Record {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]telemetry.Record(nil), s.records...)
}
