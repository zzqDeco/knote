package catalog

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zzqDeco/knote/internal/protocol"
)

func TestProjectionStoreReceiptBarrierAndCrashRecovery(t *testing.T) {
	store, current, plan := testProjectionStorePlan(t, t.TempDir(), "projection-v2")
	if err := store.Stage(plan); err != nil {
		t.Fatal(err)
	}
	results := SuccessfulResults(plan)
	for _, result := range results[:len(results)-1] {
		if err := store.RecordResult(plan, result); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.Finalize(plan, current); !errors.Is(err, ErrIncompleteReceipts) {
		t.Fatalf("Finalize error = %v, want ErrIncompleteReceipts", err)
	}
	assertServingVersion(t, store, current.Version)

	reopened, err := NewProjectionStore(store.Root())
	if err != nil {
		t.Fatal(err)
	}
	if err := reopened.RecordResult(plan, results[len(results)-1]); err != nil {
		t.Fatal(err)
	}
	first, err := reopened.Finalize(plan, current)
	if err != nil {
		t.Fatal(err)
	}
	if first.Projection.State != StatePublished || first.Report.RunState != RunSucceeded {
		t.Fatalf("successful finalize = %+v", first)
	}
	assertServingVersion(t, reopened, plan.Run.ProjectionVersion)

	second, err := reopened.Finalize(plan, current)
	if err != nil {
		t.Fatal(err)
	}
	if !second.IdempotentNoop || !reflect.DeepEqual(first.Projection, second.Projection) {
		t.Fatalf("duplicate finalize changed the outcome: first=%+v second=%+v", first, second)
	}
}

func TestProjectionStoreExecuteSkipsPersistedSuccessfulOperations(t *testing.T) {
	store, current, plan := testProjectionStorePlan(t, t.TempDir(), "projection-v2")
	if err := store.Stage(plan); err != nil {
		t.Fatal(err)
	}
	first := SuccessfulResults(plan)[0]
	if err := store.RecordResult(plan, first); err != nil {
		t.Fatal(err)
	}

	reopened, err := NewProjectionStore(store.Root())
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int64
	executor := OperationExecutorFunc(func(_ context.Context, operation ProjectionOperation) (OperationResult, error) {
		calls.Add(1)
		return OperationResult{OperationID: operation.OperationID, Outcome: OperationSucceeded}, nil
	})
	firstExecution, err := reopened.Execute(context.Background(), plan, current, executor)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := calls.Load(), int64(len(plan.Operations)-1); got != want {
		t.Fatalf("executor calls = %d, want %d", got, want)
	}
	secondExecution, err := reopened.Execute(context.Background(), plan, current, executor)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := calls.Load(), int64(len(plan.Operations)-1); got != want {
		t.Fatalf("duplicate execute reran side effects: calls = %d, want %d", got, want)
	}
	if !secondExecution.IdempotentNoop || !reflect.DeepEqual(firstExecution.Projection, secondExecution.Projection) {
		t.Fatal("duplicate execute did not return the persisted outcome")
	}
}

func TestProjectionStoreFailedOperationNeverAdvancesServingPointer(t *testing.T) {
	store, current, plan := testProjectionStorePlan(t, t.TempDir(), "projection-v2")
	var calls atomic.Int64
	executor := OperationExecutorFunc(func(_ context.Context, operation ProjectionOperation) (OperationResult, error) {
		calls.Add(1)
		if operation.Kind == OperationProjectACL {
			return OperationResult{}, errors.New("secret upstream ACL response")
		}
		return OperationResult{OperationID: operation.OperationID, Outcome: OperationSucceeded}, nil
	})
	execution, err := store.Execute(context.Background(), plan, current, executor)
	if err != nil {
		t.Fatal(err)
	}
	if execution.Projection.State != StateFailed || execution.Report.RunState != RunFailed {
		t.Fatalf("failed execution was not persisted as non-serving: %+v", execution)
	}
	if got, want := calls.Load(), int64(3); got != want {
		t.Fatalf("executor calls after ACL failure = %d, want %d", got, want)
	}
	assertServingVersion(t, store, current.Version)

	err = filepath.Walk(store.Root(), func(path string, info os.FileInfo, walkErr error) error {
		if walkErr != nil || info.IsDir() {
			return walkErr
		}
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		if strings.Contains(string(data), "secret upstream") {
			t.Fatalf("journal leaked executor error detail in %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestProjectionStorePersistedLaterFailureBlocksAllMissingOperations(t *testing.T) {
	store, current, plan := testProjectionStorePlan(t, t.TempDir(), "projection-v2")
	if err := store.Stage(plan); err != nil {
		t.Fatal(err)
	}
	failed := plan.Operations[len(plan.Operations)-1]
	if err := store.RecordResult(plan, OperationResult{
		OperationID: failed.OperationID,
		Outcome:     OperationFailed,
		ErrorCode:   "projector_failed",
	}); err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int64
	execution, err := store.Execute(
		context.Background(), plan, current, successfulCountingExecutor(&calls),
	)
	if err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 0 {
		t.Fatalf("executor ran %d operations despite a persisted later failure", calls.Load())
	}
	if execution.Projection.State != StateFailed || execution.Report.RunState != RunFailed {
		t.Fatalf("persisted failure did not produce a failed run: %+v", execution)
	}
	for _, operation := range plan.Operations[:len(plan.Operations)-1] {
		result, readErr := store.readResultLocked(plan.Run.RunID, operation.OperationID)
		if readErr != nil {
			t.Fatal(readErr)
		}
		if result.Outcome != OperationFailed || result.ErrorCode != "operation_blocked" {
			t.Fatalf("missing operation was not deterministically blocked: %+v", result)
		}
	}
	assertServingVersion(t, store, current.Version)
}

func TestProjectionStoreCancelledContextDoesNotReportExecutedOperations(t *testing.T) {
	store, current, plan := testProjectionStorePlan(t, t.TempDir(), "projection-v2")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var calls atomic.Int64
	execution, err := store.Execute(ctx, plan, current, successfulCountingExecutor(&calls))
	if err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 0 {
		t.Fatalf("executor calls = %d, want 0 for a cancelled context", calls.Load())
	}
	if len(execution.ExecutedOperationIDs) != 0 {
		t.Fatalf("cancelled execution reported operation IDs: %v", execution.ExecutedOperationIDs)
	}
	if execution.Projection.State != StateFailed || execution.Report.RunState != RunFailed {
		t.Fatalf("cancelled execution was not failed and non-serving: %+v", execution)
	}
	assertServingVersion(t, store, current.Version)
}

func TestProjectionStoreRejectsInapplicablePlanBeforeSideEffects(t *testing.T) {
	scope := testScope()
	baseSnapshot := testSnapshot(t, scope, "source-v1", "sources/current.md")
	currentResource := published(testMetadata(
		t, scope, protocol.ResourceDocument, "sources/current.md", "current",
		"source-v1", "content-current", "projection-v1", "", "doc:current",
	))
	current := testProjection(t, scope, "projection-v1", baseSnapshot.Ref(), []ResourceMetadata{currentResource})
	store, err := NewProjectionStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.InitializeServing(current); err != nil {
		t.Fatal(err)
	}

	foreignResource := published(testMetadata(
		t, scope, protocol.ResourceDocument, "sources/foreign.md", "foreign-v1",
		"source-v1", "content-foreign-v1", "projection-v1", "", "doc:foreign",
	))
	foreign := testProjection(t, scope, "projection-v1", baseSnapshot.Ref(), []ResourceMetadata{foreignResource})
	nextSnapshot := testSnapshot(t, scope, "source-v2", "sources/foreign.md")
	run := testRun(scope, foreign.Version, "projection-v2", nextSnapshot.Ref())
	desired := testMetadata(
		t, scope, protocol.ResourceDocument, "sources/foreign.md", "foreign-v2",
		"source-v2", "content-foreign-v2", "projection-v2", "", "doc:foreign",
	)
	plan, err := PlanResources(run, foreign, []ResourceMetadata{desired})
	if err != nil {
		t.Fatal(err)
	}

	var calls atomic.Int64
	if _, err := store.Execute(
		context.Background(), plan, current, successfulCountingExecutor(&calls),
	); err == nil {
		t.Fatal("Execute accepted a plan for another base resource set")
	}
	if calls.Load() != 0 {
		t.Fatalf("executor calls = %d, want 0 for an inapplicable plan", calls.Load())
	}
	persistedRun, err := store.readRunLocked(plan.Run.RunID)
	if err != nil {
		t.Fatal(err)
	}
	if persistedRun.State != RunStaged {
		t.Fatalf("inapplicable plan run state = %q, want staged", persistedRun.State)
	}
	for _, operation := range plan.Operations {
		if _, err := store.readResultLocked(plan.Run.RunID, operation.OperationID); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("inapplicable operation %s persisted a receipt: %v", operation.OperationID, err)
		}
	}
}

func TestIgnoreUnsupportedDirectoryFlushError(t *testing.T) {
	unsupportedInvalidFunction := errors.New("invalid function")
	unsupportedInvalidHandle := errors.New("invalid handle")
	unsupportedFilesystem := errors.New("not supported")
	ioFailure := errors.New("I/O failure")
	tests := []struct {
		name string
		err  error
		want error
	}{
		{name: "nil"},
		{name: "invalid function", err: unsupportedInvalidFunction},
		{name: "invalid handle", err: unsupportedInvalidHandle},
		{name: "wrapped not supported", err: fmt.Errorf("flush: %w", unsupportedFilesystem)},
		{name: "other error", err: ioFailure, want: ioFailure},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := ignoreUnsupportedDirectoryFlushError(
				test.err, unsupportedInvalidFunction, unsupportedInvalidHandle, unsupportedFilesystem,
			)
			if !errors.Is(got, test.want) || (got == nil) != (test.want == nil) {
				t.Fatalf("classification error = %v, want %v", got, test.want)
			}
		})
	}
}

func TestProjectionStoreLockSerializesIndependentInstances(t *testing.T) {
	root := t.TempDir()
	first, err := NewProjectionStore(root)
	if err != nil {
		t.Fatal(err)
	}
	second, err := NewProjectionStore(root)
	if err != nil {
		t.Fatal(err)
	}
	firstEntered := make(chan struct{})
	releaseFirst := make(chan struct{})
	firstDone := make(chan error, 1)
	go func() {
		firstDone <- first.withLock(func() error {
			close(firstEntered)
			<-releaseFirst
			return nil
		})
	}()
	<-firstEntered

	secondStarted := make(chan struct{})
	secondEntered := make(chan struct{})
	secondDone := make(chan error, 1)
	go func() {
		close(secondStarted)
		secondDone <- second.withLock(func() error {
			close(secondEntered)
			return nil
		})
	}()
	<-secondStarted
	select {
	case <-secondEntered:
		t.Fatal("second store entered the exclusive lock before the first released it")
	case <-time.After(100 * time.Millisecond):
	}
	close(releaseFirst)
	if err := <-firstDone; err != nil {
		t.Fatal(err)
	}
	select {
	case <-secondEntered:
	case <-time.After(5 * time.Second):
		t.Fatal("second store did not acquire the lock after release")
	}
	if err := <-secondDone; err != nil {
		t.Fatal(err)
	}
}

func TestProjectionStoreRejectsStaleCASBeforeSideEffects(t *testing.T) {
	root := t.TempDir()
	store, current, firstPlan := testProjectionStorePlan(t, root, "projection-v2")
	secondPlan := testProjectionStorePlanFromCurrent(t, current, "projection-v3")
	executor := successfulCountingExecutor(nil)
	if _, err := store.Execute(context.Background(), firstPlan, current, executor); err != nil {
		t.Fatal(err)
	}

	var staleCalls atomic.Int64
	stale, err := store.Execute(context.Background(), secondPlan, current, successfulCountingExecutor(&staleCalls))
	if !errors.Is(err, ErrStaleServingPointer) {
		t.Fatalf("stale Execute error = %v, want ErrStaleServingPointer", err)
	}
	if staleCalls.Load() != 0 {
		t.Fatalf("stale execution ran %d side effects", staleCalls.Load())
	}
	if stale.Projection.State != StateFailed || stale.Report.RunState != RunFailed {
		t.Fatalf("stale execution was not journaled as failed: %+v", stale)
	}
	assertServingVersion(t, store, firstPlan.Run.ProjectionVersion)
}

func TestProjectionStorePersistsNonServingProjectionWhenCASTurnsStaleAfterReceipts(t *testing.T) {
	root := t.TempDir()
	store, current, winner := testProjectionStorePlan(t, root, "projection-v2")
	stale := testProjectionStorePlanFromCurrent(t, current, "projection-v3")
	if err := store.Stage(stale); err != nil {
		t.Fatal(err)
	}
	for _, result := range SuccessfulResults(stale) {
		if err := store.RecordResult(stale, result); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.Execute(context.Background(), winner, current, successfulCountingExecutor(nil)); err != nil {
		t.Fatal(err)
	}

	execution, err := store.Finalize(stale, current)
	if !errors.Is(err, ErrStaleServingPointer) {
		t.Fatalf("Finalize error = %v, want ErrStaleServingPointer", err)
	}
	if execution.Projection.State != StateFailed || execution.Report.RunState != RunFailed {
		t.Fatalf("stale CAS outcome remained serving: %+v", execution)
	}
	for _, resource := range execution.Projection.Resources {
		if resource.IsServing() {
			t.Fatalf("stale CAS left resource serving: %+v", resource)
		}
	}
	assertServingVersion(t, store, winner.Run.ProjectionVersion)
}

func TestProjectionStoreRejectsUnverifiedBaseBeforeJournalingStaleFailure(t *testing.T) {
	root := t.TempDir()
	scope := testScope()
	baseSnapshot := testSnapshot(t, scope, "source-v1", "sources/current.md")
	currentResource := published(testMetadata(
		t, scope, protocol.ResourceDocument, "sources/current.md", "current",
		"source-v1", "content-current", "projection-v1", "", "doc:current",
	))
	current := testProjection(t, scope, "projection-v1", baseSnapshot.Ref(), []ResourceMetadata{currentResource})
	store, err := NewProjectionStore(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.InitializeServing(current); err != nil {
		t.Fatal(err)
	}
	winner := testProjectionStorePlanFromCurrent(t, current, "projection-v2")
	stale := testProjectionStorePlanFromCurrent(t, current, "projection-v3")
	if _, err := store.Execute(context.Background(), winner, current, successfulCountingExecutor(nil)); err != nil {
		t.Fatal(err)
	}

	forged := current
	forged.Resources = append([]ResourceMetadata(nil), current.Resources...)
	forged.Resources[0].AuthorizationObject += "-forged"
	if err := forged.Validate(); err != nil {
		t.Fatalf("forged projection must remain structurally valid: %v", err)
	}

	var calls atomic.Int64
	if _, err := store.Execute(
		context.Background(), stale, forged, successfulCountingExecutor(&calls),
	); !errors.Is(err, ErrJournalConflict) {
		t.Fatalf("stale Execute error = %v, want ErrJournalConflict", err)
	}
	if calls.Load() != 0 {
		t.Fatalf("stale Execute ran %d side effects", calls.Load())
	}
	if _, err := store.Finalize(stale, forged); !errors.Is(err, ErrJournalConflict) {
		t.Fatalf("stale Finalize error = %v, want ErrJournalConflict", err)
	}
	for _, operation := range stale.Operations {
		if _, err := store.readResultLocked(stale.Run.RunID, operation.OperationID); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("stale operation %s persisted a receipt: %v", operation.OperationID, err)
		}
	}
	if _, err := os.Stat(store.projectionPath(stale.Run.ProjectionVersion)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stale unverified projection was persisted: %v", err)
	}
	assertServingVersion(t, store, winner.Run.ProjectionVersion)
}

func TestProjectionStoreSerializesConcurrentCASContenders(t *testing.T) {
	root := t.TempDir()
	store, current, firstPlan := testProjectionStorePlan(t, root, "projection-v2a")
	secondPlan := testProjectionStorePlanFromCurrent(t, current, "projection-v2b")
	secondStore, err := NewProjectionStore(root)
	if err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	type outcome struct {
		execution ProjectionExecution
		err       error
	}
	outcomes := make(chan outcome, 2)
	var calls atomic.Int64
	var wg sync.WaitGroup
	for index, contender := range []struct {
		store *ProjectionStore
		plan  ProjectionPlan
	}{{store, firstPlan}, {secondStore, secondPlan}} {
		wg.Add(1)
		go func(index int, contender struct {
			store *ProjectionStore
			plan  ProjectionPlan
		}) {
			defer wg.Done()
			<-start
			execution, executeErr := contender.store.Execute(
				context.Background(), contender.plan, current, successfulCountingExecutor(&calls),
			)
			outcomes <- outcome{execution: execution, err: executeErr}
		}(index, contender)
	}
	close(start)
	wg.Wait()
	close(outcomes)

	succeeded, stale := 0, 0
	for result := range outcomes {
		switch {
		case result.err == nil && result.execution.Report.RunState == RunSucceeded:
			succeeded++
		case errors.Is(result.err, ErrStaleServingPointer):
			stale++
		default:
			t.Fatalf("unexpected contender outcome: execution=%+v err=%v", result.execution, result.err)
		}
	}
	if succeeded != 1 || stale != 1 {
		t.Fatalf("concurrent outcomes: succeeded=%d stale=%d", succeeded, stale)
	}
	if calls.Load() != int64(len(firstPlan.Operations)) {
		t.Fatalf("side effect calls = %d, want one plan's %d operations", calls.Load(), len(firstPlan.Operations))
	}
	pointer, err := store.ServingPointer()
	if err != nil {
		t.Fatal(err)
	}
	if pointer.ProjectionVersion != firstPlan.Run.ProjectionVersion &&
		pointer.ProjectionVersion != secondPlan.Run.ProjectionVersion {
		t.Fatalf("serving pointer = %+v", pointer)
	}
}

func TestProjectionStoreRollbackServingRestoresExactBaseAndRemovesCandidate(t *testing.T) {
	store, current, plan := testProjectionStorePlan(t, t.TempDir(), "projection-v2")
	execution, err := store.Execute(context.Background(), plan, current, successfulCountingExecutor(nil))
	if err != nil {
		t.Fatal(err)
	}
	if !execution.PointerAdvanced || execution.Projection.Version != plan.Run.ProjectionVersion {
		t.Fatalf("candidate was not selected before rollback: %+v", execution)
	}
	if err := store.RollbackServing(plan, current); err != nil {
		t.Fatal(err)
	}
	assertServingVersion(t, store, current.Version)
	if _, err := os.Stat(store.projectionPath(plan.Run.ProjectionVersion)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("rolled back candidate projection still exists: %v", err)
	}
	if run, err := store.Run(plan.Run.RunID); err != nil || run.State != RunSucceeded {
		t.Fatalf("rollback changed immutable run audit state: run=%+v err=%v", run, err)
	}
	if err := store.RollbackServing(plan, current); !errors.Is(err, ErrStaleServingPointer) {
		t.Fatalf("repeated rollback error = %v, want stale pointer", err)
	}
}

func TestProjectionStoreResultConflictsAreRejected(t *testing.T) {
	store, _, plan := testProjectionStorePlan(t, t.TempDir(), "projection-v2")
	if err := store.Stage(plan); err != nil {
		t.Fatal(err)
	}
	result := SuccessfulResults(plan)[0]
	if err := store.RecordResult(plan, result); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordResult(plan, result); err != nil {
		t.Fatalf("identical result was not idempotent: %v", err)
	}
	result.Outcome = OperationFailed
	result.ErrorCode = "conflict"
	if err := store.RecordResult(plan, result); !errors.Is(err, ErrJournalConflict) {
		t.Fatalf("conflicting result error = %v, want ErrJournalConflict", err)
	}
}

func TestProjectionStoreStageUsesCanonicalPlanBytes(t *testing.T) {
	store, _, plan := testProjectionStorePlan(t, t.TempDir(), "projection-v2")
	plan.Operations[0].Resource.Dependencies = make([]protocol.ResourceID, 0)
	if err := plan.Validate(); err != nil {
		t.Fatalf("plan with an empty non-nil dependency list is invalid: %v", err)
	}
	if err := store.Stage(plan); err != nil {
		t.Fatal(err)
	}
	if err := store.Stage(plan); err != nil {
		t.Fatalf("canonical plan retry: %v", err)
	}
}

func TestProjectionStoreUsesCanonicalProjectionEquality(t *testing.T) {
	scope := testScope()
	snapshot := testSnapshot(t, scope, "source-v1", "sources/a.md")
	document := published(testMetadata(
		t, scope, protocol.ResourceDocument, "sources/a.md", "content-v1",
		"source-v1", "content-v1", "projection-v1", "", "doc:a",
	))
	document.Dependencies = make([]protocol.ResourceID, 0)
	current := testProjection(t, scope, "projection-v1", snapshot.Ref(), []ResourceMetadata{document})
	if current.Resources[0].Dependencies == nil {
		t.Fatal("fixture lost its empty non-nil dependency list")
	}
	store, err := NewProjectionStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.InitializeServing(current); err != nil {
		t.Fatal(err)
	}
	if err := store.InitializeServing(current); err != nil {
		t.Fatalf("canonical InitializeServing retry: %v", err)
	}
	plan := testProjectionStorePlanFromCurrent(t, current, "projection-v2")
	var executorCalls atomic.Int64
	execution, err := store.Execute(context.Background(), plan, current, successfulCountingExecutor(&executorCalls))
	if err != nil {
		t.Fatalf("Execute with canonical base projection: %v", err)
	}
	if !execution.PointerAdvanced || execution.Report.RunState != RunSucceeded {
		t.Fatalf("execution = %+v", execution)
	}
	if executorCalls.Load() != int64(len(plan.Operations)) {
		t.Fatalf("executor calls = %d, want %d", executorCalls.Load(), len(plan.Operations))
	}
}

func TestProjectionStoreInitializeServingRetryResyncsVisiblePointer(t *testing.T) {
	scope := testScope()
	snapshot := testSnapshot(t, scope, "source-v1")
	projection := testProjection(t, scope, "projection-v1", snapshot.Ref(), nil)
	store, err := NewProjectionStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	injected := errors.New("injected serving pointer sync failure")
	visiblePointerSyncs := 0
	store.syncDirectory = func(path string) error {
		if path == store.Root() {
			if _, statErr := os.Stat(store.pointerPath()); statErr == nil {
				visiblePointerSyncs++
				if visiblePointerSyncs == 1 {
					return injected
				}
			}
		}
		return syncDirectory(path)
	}
	if err := store.InitializeServing(projection); !errors.Is(err, injected) {
		t.Fatalf("first InitializeServing error = %v, want injected sync failure", err)
	}
	if _, err := os.Stat(store.pointerPath()); err != nil {
		t.Fatalf("serving pointer is not visible after sync failure: %v", err)
	}
	if err := store.InitializeServing(projection); err != nil {
		t.Fatalf("InitializeServing retry: %v", err)
	}
	if visiblePointerSyncs != 2 {
		t.Fatalf("visible serving pointer syncs = %d, want 2", visiblePointerSyncs)
	}
}

func TestProjectionStoreAllowsNonPathSnapshotVersions(t *testing.T) {
	versions := []string{
		"2026-07-10T22:40:38Z",
		"sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
	}
	for _, snapshotVersion := range versions {
		t.Run(snapshotVersion, func(t *testing.T) {
			scope := testScope()
			currentSnapshot := testSnapshot(t, scope, snapshotVersion+"-current")
			current := testProjection(t, scope, "projection-v1", currentSnapshot.Ref(), nil)
			store, err := NewProjectionStore(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			if err := store.InitializeServing(current); err != nil {
				t.Fatalf("InitializeServing: %v", err)
			}

			nextSnapshot := testSnapshot(t, scope, snapshotVersion, "sources/a.md")
			run := testRun(scope, current.Version, "projection-v2", nextSnapshot.Ref())
			desired := testMetadata(
				t, scope, protocol.ResourceDocument, "sources/a.md", "content-v2",
				snapshotVersion, "content-v2", run.ProjectionVersion, "", "doc:a",
			)
			plan, err := PlanResources(run, current, []ResourceMetadata{desired})
			if err != nil {
				t.Fatal(err)
			}
			execution, err := store.Execute(context.Background(), plan, current, successfulCountingExecutor(nil))
			if err != nil {
				t.Fatalf("Execute: %v", err)
			}
			if execution.Pointer.SourceSnapshotVersion != snapshotVersion {
				t.Fatalf("pointer snapshot version = %q, want %q", execution.Pointer.SourceSnapshotVersion, snapshotVersion)
			}
			reopened, err := NewProjectionStore(store.Root())
			if err != nil {
				t.Fatal(err)
			}
			pointer, err := reopened.ServingPointer()
			if err != nil {
				t.Fatal(err)
			}
			if pointer.SourceSnapshotVersion != snapshotVersion {
				t.Fatalf("reopened pointer snapshot version = %q, want %q", pointer.SourceSnapshotVersion, snapshotVersion)
			}
		})
	}
}

func TestProjectionStoreIdempotentWriteRetriesParentSync(t *testing.T) {
	store, _, plan := testProjectionStorePlan(t, t.TempDir(), "projection-v2")
	path := store.resultPath(plan.Run.RunID, plan.Operations[0].OperationID)
	parent := filepath.Dir(path)
	injected := errors.New("injected directory sync failure")
	syncCalls := 0
	store.syncDirectory = func(path string) error {
		if path == parent {
			syncCalls++
			if syncCalls == 1 {
				return injected
			}
		}
		return nil
	}
	result := SuccessfulResults(plan)[0]
	if err := store.writeJSONOnce(path, result); !errors.Is(err, injected) {
		t.Fatalf("first write error = %v, want injected sync failure", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("renamed immutable record is not visible after sync failure: %v", err)
	}
	if err := store.writeJSONOnce(path, result); err != nil {
		t.Fatalf("idempotent retry did not repair parent sync: %v", err)
	}
	if syncCalls != 2 {
		t.Fatalf("parent sync calls = %d, want 2", syncCalls)
	}
}

func TestReplaceProjectionFileReplacesExistingTarget(t *testing.T) {
	directory := t.TempDir()
	target := filepath.Join(directory, "target.json")
	replacement := filepath.Join(directory, "replacement.json")
	if err := os.WriteFile(target, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(replacement, []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := replaceProjectionFile(replacement, target); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "new" {
		t.Fatalf("replacement contents = %q, want new", data)
	}
	if _, err := os.Stat(replacement); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("replacement source still exists: %v", err)
	}
}

func TestProjectionStoreExecuteRetryResyncsPersistedReceipts(t *testing.T) {
	store, current, plan := testProjectionStorePlan(t, t.TempDir(), "projection-v2")
	if err := store.Stage(plan); err != nil {
		t.Fatal(err)
	}
	resultsDir := store.resultsDir(plan.Run.RunID)
	injected := errors.New("injected receipt directory sync failure")
	syncCalls := 0
	store.syncDirectory = func(path string) error {
		if path == resultsDir {
			syncCalls++
			if syncCalls == 1 {
				return injected
			}
		}
		return syncDirectory(path)
	}
	var executorCalls atomic.Int64
	executor := successfulCountingExecutor(&executorCalls)
	if _, err := store.Execute(context.Background(), plan, current, executor); !errors.Is(err, injected) {
		t.Fatalf("first Execute error = %v, want injected sync failure", err)
	}
	if _, err := os.Stat(store.resultPath(plan.Run.RunID, plan.Operations[0].OperationID)); err != nil {
		t.Fatalf("receipt is not visible after sync failure: %v", err)
	}
	execution, err := store.Execute(context.Background(), plan, current, executor)
	if err != nil {
		t.Fatalf("Execute retry: %v", err)
	}
	if !execution.PointerAdvanced {
		t.Fatal("Execute retry did not advance the serving pointer")
	}
	if executorCalls.Load() != int64(len(plan.Operations)) {
		t.Fatalf("executor calls = %d, want %d", executorCalls.Load(), len(plan.Operations))
	}
	if syncCalls < 2 {
		t.Fatalf("receipt directory sync calls = %d, want at least 2", syncCalls)
	}
}

func TestCreateDirectoriesDurablyRetriesExistingParentSync(t *testing.T) {
	parent := t.TempDir()
	target := filepath.Join(parent, "journal")
	injected := errors.New("injected parent sync failure")
	if err := createDirectoriesDurably(target, func(path string) error {
		if path == parent {
			return injected
		}
		return nil
	}); !errors.Is(err, injected) {
		t.Fatalf("first create error = %v, want injected sync failure", err)
	}
	if info, err := os.Lstat(target); err != nil || !info.IsDir() {
		t.Fatalf("created directory is not visible after sync failure: info=%v err=%v", info, err)
	}
	syncCalls := 0
	if err := createDirectoriesDurably(target, func(path string) error {
		syncCalls++
		if path != parent {
			t.Fatalf("retry synced parent = %s, want %s", path, parent)
		}
		return nil
	}); err != nil {
		t.Fatalf("directory retry: %v", err)
	}
	if syncCalls != 1 {
		t.Fatalf("retry parent sync calls = %d, want 1", syncCalls)
	}
}

func TestNewProjectionStoreRetriesExistingRootParentSync(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "projections")
	injected := errors.New("injected root parent sync failure")
	if _, err := newProjectionStore(root, func(path string) error {
		if path == parent {
			return injected
		}
		return nil
	}); !errors.Is(err, injected) {
		t.Fatalf("first NewProjectionStore error = %v, want injected sync failure", err)
	}
	if info, err := os.Lstat(root); err != nil || !info.IsDir() {
		t.Fatalf("projection root is not visible after sync failure: info=%v err=%v", info, err)
	}

	rootParentSyncs := 0
	if _, err := newProjectionStore(root, func(path string) error {
		if path == parent {
			rootParentSyncs++
		}
		return nil
	}); err != nil {
		t.Fatalf("NewProjectionStore retry: %v", err)
	}
	if rootParentSyncs != 1 {
		t.Fatalf("root parent sync calls = %d, want 1", rootParentSyncs)
	}
}

func TestCreateDirectoriesDurablyDoesNotSyncUnchangedAncestorParent(t *testing.T) {
	ancestor := filepath.Join(t.TempDir(), "existing")
	if err := os.Mkdir(ancestor, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(ancestor, "runs", "run-1")
	forbidden := filepath.Dir(ancestor)
	var synced []string
	if err := createDirectoriesDurably(target, func(path string) error {
		if path == forbidden {
			return errors.New("unchanged ancestor parent was synced")
		}
		synced = append(synced, path)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	want := []string{ancestor, filepath.Join(ancestor, "runs")}
	if !reflect.DeepEqual(synced, want) {
		t.Fatalf("created directory parent syncs = %v, want %v", synced, want)
	}
}

func TestProjectionStoreWritesDeterministicPrivateJournalRecords(t *testing.T) {
	store, current, plan := testProjectionStorePlan(t, t.TempDir(), "projection-v2")
	if err := store.Stage(plan); err != nil {
		t.Fatal(err)
	}
	planPath := store.planPath(plan.Run.RunID)
	before, err := os.ReadFile(planPath)
	if err != nil {
		t.Fatal(err)
	}
	wantPlan, err := deterministicJSON(plan)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(wantPlan) {
		t.Fatalf("persisted plan is not canonical JSON:\ngot=%s\nwant=%s", before, wantPlan)
	}
	if err := store.Stage(plan); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(planPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(before) {
		t.Fatal("idempotent stage changed the persisted plan bytes")
	}
	if _, err := store.Execute(context.Background(), plan, current, successfulCountingExecutor(nil)); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		return
	}

	err = filepath.Walk(store.Root(), func(path string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if info.IsDir() {
			if got := info.Mode().Perm(); got != 0o700 {
				t.Fatalf("directory %s permissions = %o, want 700", path, got)
			}
			return nil
		}
		if got := info.Mode().Perm(); got != 0o600 {
			t.Fatalf("file %s permissions = %o, want 600", path, got)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestProjectionStoreSyncsEveryNewJournalDirectoryEntry(t *testing.T) {
	store, _, plan := testProjectionStorePlan(t, t.TempDir(), "projection-v2")
	var synced []string
	store.syncDirectory = func(path string) error {
		synced = append(synced, path)
		return syncDirectory(path)
	}
	if err := store.Stage(plan); err != nil {
		t.Fatal(err)
	}
	wantParents := []string{store.runsDir(), store.runDir(plan.Run.RunID)}
	if len(synced) < len(wantParents) || !reflect.DeepEqual(synced[:len(wantParents)], wantParents) {
		t.Fatalf("directory creation sync order = %v, want prefix %v", synced, wantParents)
	}
	for _, want := range wantParents {
		found := false
		for _, path := range synced {
			if path == want {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("new child of %s was not followed by a parent directory sync: events=%v", want, synced)
		}
	}
}

func TestProjectionStoreCrashBeforePointerThenCompetitorWins(t *testing.T) {
	root := t.TempDir()
	store, current, interrupted := testProjectionStorePlan(t, root, "projection-v2")
	competitor := testProjectionStorePlanFromCurrent(t, current, "projection-v3")
	crash := errors.New("simulated crash before pointer CAS")
	store.afterCandidatePersisted = func(ProjectionPlan) error { return crash }
	if _, err := store.Execute(context.Background(), interrupted, current, successfulCountingExecutor(nil)); !errors.Is(err, crash) {
		t.Fatalf("interrupted Execute error = %v, want simulated crash", err)
	}
	if _, err := os.Stat(store.runProjectionPath(interrupted.Run.RunID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("published run outcome existed before pointer CAS: %v", err)
	}
	assertServingVersion(t, store, current.Version)

	store.afterCandidatePersisted = nil
	if _, err := store.Execute(context.Background(), competitor, current, successfulCountingExecutor(nil)); err != nil {
		t.Fatal(err)
	}
	reopened, err := NewProjectionStore(root)
	if err != nil {
		t.Fatal(err)
	}
	failed, err := reopened.Execute(context.Background(), interrupted, current, successfulCountingExecutor(nil))
	if !errors.Is(err, ErrStaleServingPointer) {
		t.Fatalf("interrupted retry error = %v, want ErrStaleServingPointer", err)
	}
	if failed.Projection.State != StateFailed || failed.Report.RunState != RunFailed {
		t.Fatalf("pre-CAS crash was not durably failed: %+v", failed)
	}
	assertServingVersion(t, reopened, competitor.Run.ProjectionVersion)
}

func TestProjectionStoreCrashAfterPointerThenSuccessorReconcilesPredecessor(t *testing.T) {
	root := t.TempDir()
	store, current, interrupted := testProjectionStorePlan(t, root, "projection-v2")
	interruptedProjection, _, err := Replay(interrupted, current, SuccessfulResults(interrupted))
	if err != nil {
		t.Fatal(err)
	}
	successor := testProjectionStorePlanFromCurrent(t, interruptedProjection, "projection-v3")
	crash := errors.New("simulated crash after pointer CAS")
	store.afterPointerAdvanced = func(ServingPointer) error { return crash }
	if _, err := store.Execute(context.Background(), interrupted, current, successfulCountingExecutor(nil)); !errors.Is(err, crash) {
		t.Fatalf("interrupted Execute error = %v, want simulated crash", err)
	}
	assertServingVersion(t, store, interrupted.Run.ProjectionVersion)
	if _, err := os.Stat(store.runProjectionPath(interrupted.Run.RunID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("run outcome was finalized despite simulated post-pointer crash: %v", err)
	}

	store.afterPointerAdvanced = nil
	if _, err := store.Execute(context.Background(), successor, interruptedProjection, successfulCountingExecutor(nil)); err != nil {
		t.Fatal(err)
	}
	reopened, err := NewProjectionStore(root)
	if err != nil {
		t.Fatal(err)
	}
	recovered, err := reopened.Execute(context.Background(), interrupted, current, successfulCountingExecutor(nil))
	if err != nil {
		t.Fatal(err)
	}
	if recovered.Projection.State != StatePublished || recovered.Report.RunState != RunSucceeded {
		t.Fatalf("pointer-bound predecessor was not reconciled as succeeded: %+v", recovered)
	}
	assertServingVersion(t, reopened, successor.Run.ProjectionVersion)
}

func TestProjectionStoreSuccessorResyncsTerminalOwnerRun(t *testing.T) {
	store, current, predecessor := testProjectionStorePlan(t, t.TempDir(), "projection-v2")
	predecessorProjection, _, err := Replay(predecessor, current, SuccessfulResults(predecessor))
	if err != nil {
		t.Fatal(err)
	}
	successor := testProjectionStorePlanFromCurrent(t, predecessorProjection, "projection-v3")
	firstFailure := errors.New("injected predecessor terminal sync failure")
	recoveryFailure := errors.New("injected predecessor recovery sync failure")
	terminalSyncs := 0
	predecessorRunDir := store.runDir(predecessor.Run.RunID)
	store.syncDirectory = func(path string) error {
		if path == predecessorRunDir {
			run, readErr := store.readRunLocked(predecessor.Run.RunID)
			if readErr == nil && run.State == RunSucceeded {
				terminalSyncs++
				switch terminalSyncs {
				case 1:
					return firstFailure
				case 2:
					return recoveryFailure
				}
			}
		}
		return syncDirectory(path)
	}
	if _, err := store.Execute(context.Background(), predecessor, current, successfulCountingExecutor(nil)); !errors.Is(err, firstFailure) {
		t.Fatalf("predecessor Execute error = %v, want first sync failure", err)
	}
	assertServingVersion(t, store, predecessor.Run.ProjectionVersion)
	if _, err := store.Execute(context.Background(), successor, predecessorProjection, successfulCountingExecutor(nil)); !errors.Is(err, recoveryFailure) {
		t.Fatalf("successor reconciliation error = %v, want recovery sync failure", err)
	}
	assertServingVersion(t, store, predecessor.Run.ProjectionVersion)
	if _, err := store.Execute(context.Background(), successor, predecessorProjection, successfulCountingExecutor(nil)); err != nil {
		t.Fatalf("successor retry: %v", err)
	}
	if terminalSyncs < 3 {
		t.Fatalf("predecessor terminal run syncs = %d, want at least 3", terminalSyncs)
	}
	assertServingVersion(t, store, successor.Run.ProjectionVersion)
}

func TestProjectionStoreRetryResyncsRecoveredServingPointer(t *testing.T) {
	store, current, plan := testProjectionStorePlan(t, t.TempDir(), "projection-v2")
	injected := errors.New("injected serving pointer sync failure")
	candidatePersisted := false
	store.afterCandidatePersisted = func(ProjectionPlan) error {
		candidatePersisted = true
		return nil
	}
	rootSyncCalls := 0
	store.syncDirectory = func(path string) error {
		if candidatePersisted && path == store.Root() {
			rootSyncCalls++
			if rootSyncCalls == 1 {
				return injected
			}
		}
		return syncDirectory(path)
	}
	var executorCalls atomic.Int64
	executor := successfulCountingExecutor(&executorCalls)
	if _, err := store.Execute(context.Background(), plan, current, executor); !errors.Is(err, injected) {
		t.Fatalf("first Execute error = %v, want injected pointer sync failure", err)
	}
	assertServingVersion(t, store, plan.Run.ProjectionVersion)
	recovered, err := store.Execute(context.Background(), plan, current, executor)
	if err != nil {
		t.Fatalf("Execute recovery: %v", err)
	}
	if recovered.Projection.State != StatePublished || recovered.Report.RunState != RunSucceeded {
		t.Fatalf("recovered execution = %+v", recovered)
	}
	if rootSyncCalls != 2 {
		t.Fatalf("serving pointer root sync calls = %d, want 2", rootSyncCalls)
	}
	if executorCalls.Load() != int64(len(plan.Operations)) {
		t.Fatalf("executor calls = %d, want %d", executorCalls.Load(), len(plan.Operations))
	}
}

func TestProjectionStoreRejectsUnsafeRoot(t *testing.T) {
	if _, err := NewProjectionStore("relative/projections"); err == nil {
		t.Fatal("store accepted a relative root")
	}
	root := t.TempDir()
	target := filepath.Join(root, "target")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "projections")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := NewProjectionStore(link); err == nil {
		t.Fatal("store accepted a symlink root")
	}
}

func TestProjectionStoreRejectsPathLikeProjectionVersion(t *testing.T) {
	store, current, _ := testProjectionStorePlan(t, t.TempDir(), "projection-v2")
	plan := testProjectionStorePlanFromCurrent(t, current, "nested/projection-v2")
	if err := store.Stage(plan); err == nil {
		t.Fatal("store accepted a projection version containing a path separator")
	}
}

func TestValidateJournalTokenUsesPortableFilenameComponents(t *testing.T) {
	tests := []struct {
		name    string
		value   string
		wantErr bool
	}{
		{name: "canonical projection", value: "projection-v2"},
		{name: "canonical operation id", value: "op_0123456789abcdef"},
		{name: "canonical compact time", value: "2026-07-10T224038Z"},
		{name: "RFC3339 colon", value: "2026-07-10T22:40:38Z", wantErr: true},
		{name: "less than", value: "version<2", wantErr: true},
		{name: "greater than", value: "version>2", wantErr: true},
		{name: "quote", value: `version"2`, wantErr: true},
		{name: "pipe", value: "version|2", wantErr: true},
		{name: "question", value: "version?2", wantErr: true},
		{name: "asterisk", value: "version*2", wantErr: true},
		{name: "slash", value: "version/2", wantErr: true},
		{name: "backslash", value: `version\2`, wantErr: true},
		{name: "trailing dot", value: "projection-v2.", wantErr: true},
		{name: "trailing space", value: "projection-v2 ", wantErr: true},
		{name: "CON", value: "CON", wantErr: true},
		{name: "CON extension", value: "con.json", wantErr: true},
		{name: "PRN", value: "PrN", wantErr: true},
		{name: "AUX extension", value: "aux.log", wantErr: true},
		{name: "NUL", value: "NUL", wantErr: true},
		{name: "CLOCK extension", value: "clock$.json", wantErr: true},
		{name: "COM1", value: "COM1", wantErr: true},
		{name: "COM9 extension", value: "com9.txt", wantErr: true},
		{name: "LPT1", value: "lpt1", wantErr: true},
		{name: "LPT9 extension", value: "LPT9.log", wantErr: true},
		{name: "COM10 allowed", value: "COM10"},
		{name: "LPT0 allowed", value: "LPT0"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := validateJournalToken("version", test.value)
			if (err != nil) != test.wantErr {
				t.Fatalf("validateJournalToken(%q) error = %v, wantErr=%t", test.value, err, test.wantErr)
			}
		})
	}
}

func testProjectionStorePlan(t *testing.T, root, projectionVersion string) (*ProjectionStore, Projection, ProjectionPlan) {
	t.Helper()
	scope := testScope()
	currentSnapshot := testSnapshot(t, scope, "source-v1")
	current := testProjection(t, scope, "projection-v1", currentSnapshot.Ref(), nil)
	store, err := NewProjectionStore(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.InitializeServing(current); err != nil {
		t.Fatal(err)
	}
	return store, current, testProjectionStorePlanFromCurrent(t, current, projectionVersion)
}

func testProjectionStorePlanFromCurrent(t *testing.T, current Projection, projectionVersion string) ProjectionPlan {
	t.Helper()
	nextSnapshot := testSnapshot(t, current.Scope, "source-v2", "sources/a.md")
	run := testRun(current.Scope, current.Version, projectionVersion, nextSnapshot.Ref())
	run.RunID = "run-" + projectionVersion
	run.IdempotencyKey = "sync-" + projectionVersion
	desired := testMetadata(
		t, current.Scope, protocol.ResourceDocument, "sources/a.md", projectionVersion,
		"source-v2", "content-"+projectionVersion, projectionVersion, "", "doc:a",
	)
	plan, err := PlanResources(run, current, []ResourceMetadata{desired})
	if err != nil {
		t.Fatal(err)
	}
	return plan
}

func successfulCountingExecutor(calls *atomic.Int64) OperationExecutor {
	return OperationExecutorFunc(func(_ context.Context, operation ProjectionOperation) (OperationResult, error) {
		if calls != nil {
			calls.Add(1)
		}
		return OperationResult{OperationID: operation.OperationID, Outcome: OperationSucceeded}, nil
	})
}

func assertServingVersion(t *testing.T, store *ProjectionStore, want string) {
	t.Helper()
	pointer, err := store.ServingPointer()
	if err != nil {
		t.Fatal(err)
	}
	if pointer.ProjectionVersion != want {
		t.Fatalf("serving version = %q, want %q", pointer.ProjectionVersion, want)
	}
}

func TestProjectionStoreExecuteBatchPersistsSingleReceiptFileAndAdvancesPointer(t *testing.T) {
	scope := testScope()
	currentSnapshot := testSnapshot(t, scope, "source-v1")
	current := testProjection(t, scope, "projection-v1", currentSnapshot.Ref(), nil)
	store, err := NewProjectionStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.InitializeServing(current); err != nil {
		t.Fatal(err)
	}

	const docCount = 170 // 170 resources -> >500 planned operations (index + graph + artifact)
	sourceKeys := make([]string, docCount)
	desired := make([]ResourceMetadata, docCount)
	for i := range docCount {
		key := fmt.Sprintf("sources/doc-%03d.md", i)
		sourceKeys[i] = key
		desired[i] = testMetadata(
			t, scope, protocol.ResourceDocument, key, "projection-v2",
			"source-v2", fmt.Sprintf("content-%03d", i), "projection-v2", "", fmt.Sprintf("doc:%03d", i),
		)
	}
	nextSnapshot := testSnapshot(t, scope, "source-v2", sourceKeys...)
	run := testRun(scope, current.Version, "projection-v2", nextSnapshot.Ref())
	run.RunID = "run-batch-v2"
	run.IdempotencyKey = "sync-batch-v2"
	plan, err := PlanResources(run, current, desired)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Operations) < 500 {
		t.Fatalf("expected >=500 planned operations, got %d", len(plan.Operations))
	}

	var calls atomic.Int64
	execution, err := store.ExecuteBatch(context.Background(), plan, current, successfulCountingExecutor(&calls))
	if err != nil {
		t.Fatalf("ExecuteBatch: %v", err)
	}
	if !execution.PointerAdvanced || execution.Report.RunState != RunSucceeded {
		t.Fatalf("unexpected batch execution: %+v", execution)
	}
	if calls.Load() != int64(len(plan.Operations)) {
		t.Fatalf("executor calls = %d, want %d", calls.Load(), len(plan.Operations))
	}
	assertServingVersion(t, store, "projection-v2")

	entries, err := os.ReadDir(store.resultsDir(plan.Run.RunID))
	if err != nil {
		t.Fatalf("read results dir: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != batchResultsFilename {
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("expected only %s in results dir, got %v", batchResultsFilename, names)
	}

	// Idempotent retry performs zero executor calls and returns a no-op.
	retryExec, err := store.ExecuteBatch(context.Background(), plan, current, successfulCountingExecutor(&calls))
	if err != nil {
		t.Fatalf("ExecuteBatch retry: %v", err)
	}
	if !retryExec.IdempotentNoop || retryExec.PointerAdvanced || calls.Load() != int64(len(plan.Operations)) {
		t.Fatalf("unexpected retry execution: %+v calls=%d", retryExec, calls.Load())
	}
}

func TestProjectionStoreExecuteBatchBlocksSubsequentOperationsOnFailure(t *testing.T) {
	store, current, plan := testProjectionStorePlan(t, t.TempDir(), "projection-v2")
	if len(plan.Operations) < 2 {
		t.Fatalf("need at least 2 operations, got %d", len(plan.Operations))
	}
	var calls atomic.Int64
	executor := OperationExecutorFunc(func(_ context.Context, op ProjectionOperation) (OperationResult, error) {
		n := calls.Add(1)
		if n == 1 {
			return OperationResult{}, errors.New("boom")
		}
		return OperationResult{OperationID: op.OperationID, Outcome: OperationSucceeded}, nil
	})
	execution, err := store.ExecuteBatch(context.Background(), plan, current, executor)
	if err != nil {
		t.Fatalf("ExecuteBatch failure should persist failed run, got err=%v", err)
	}
	if execution.PointerAdvanced || execution.Report.RunState != RunFailed {
		t.Fatalf("expected failed run without pointer advance, got %+v", execution)
	}
	if calls.Load() != 1 {
		t.Fatalf("expected executor to stop after first failure, calls=%d", calls.Load())
	}
	assertServingVersion(t, store, "projection-v1")

	batchResults, err := store.readBatchResultsLocked(plan.Run.RunID)
	if err != nil {
		t.Fatalf("read batch receipts: %v", err)
	}
	if len(batchResults) != len(plan.Operations) {
		t.Fatalf("batch receipt count = %d, want %d", len(batchResults), len(plan.Operations))
	}
	byID := make(map[string]OperationResult, len(batchResults))
	for _, r := range batchResults {
		byID[r.OperationID] = r
	}
	if byID[plan.Operations[0].OperationID].ErrorCode != "operation_execution_failed" {
		t.Fatalf("first op receipt = %+v, want operation_execution_failed", byID[plan.Operations[0].OperationID])
	}
	for _, op := range plan.Operations[1:] {
		if byID[op.OperationID].ErrorCode != "operation_blocked" {
			t.Fatalf("subsequent op %s receipt = %+v, want operation_blocked", op.OperationID, byID[op.OperationID])
		}
	}
}

func TestProjectionStoreExecuteBatchRecoversInterruptedPointerOwnerAndDetectsConflict(t *testing.T) {
	store, current, plan := testProjectionStorePlan(t, t.TempDir(), "projection-v2")
	injected := errors.New("crash right after pointer advance")
	store.afterPointerAdvanced = func(ServingPointer) error { return injected }

	if _, err := store.ExecuteBatch(context.Background(), plan, current, successfulCountingExecutor(nil)); !errors.Is(err, injected) {
		t.Fatalf("first ExecuteBatch error = %v, want injected", err)
	}
	store.afterPointerAdvanced = nil
	assertServingVersion(t, store, "projection-v2")

	// Next successor plan triggers reconcilePointerOwnerLocked over batch_receipts.json.
	servingV2, err := store.ServingProjection()
	if err != nil {
		t.Fatalf("ServingProjection v2: %v", err)
	}
	planV3 := testProjectionStorePlanFromCurrent(t, servingV2, "projection-v3")
	execV3, err := store.ExecuteBatch(context.Background(), planV3, servingV2, successfulCountingExecutor(nil))
	if err != nil {
		t.Fatalf("ExecuteBatch v3 after crash recovery: %v", err)
	}
	if !execV3.PointerAdvanced {
		t.Fatal("v3 did not advance pointer after batch crash recovery")
	}
	assertServingVersion(t, store, "projection-v3")
	runV2, err := store.Run(plan.Run.RunID)
	if err != nil || runV2.State != RunSucceeded {
		t.Fatalf("recovered v2 run = (%+v, %v), want RunSucceeded", runV2, err)
	}

	// Conflicting individual receipt alongside batch_receipts.json must fail closed with ErrJournalConflict.
	conflictStore, conflictBase, conflictPlan := testProjectionStorePlan(t, t.TempDir(), "projection-v2")
	if err := conflictStore.Stage(conflictPlan); err != nil {
		t.Fatal(err)
	}
	batchRes := []OperationResult{{
		OperationID: conflictPlan.Operations[0].OperationID,
		Outcome:     OperationSucceeded,
	}}
	if err := conflictStore.writeBatchResultsOnceLocked(conflictPlan, batchRes); err != nil {
		t.Fatal(err)
	}
	if err := conflictStore.RecordResult(conflictPlan, OperationResult{
		OperationID: conflictPlan.Operations[0].OperationID,
		Outcome:     OperationFailed,
		ErrorCode:   "operation_execution_failed",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := conflictStore.ExecuteBatch(context.Background(), conflictPlan, conflictBase, successfulCountingExecutor(nil)); !errors.Is(err, ErrJournalConflict) {
		t.Fatalf("conflicting batch vs individual receipt error = %v, want ErrJournalConflict", err)
	}
}
