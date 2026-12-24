package authz

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"github.com/zzqDeco/knote/internal/protocol"
)

const ReconciliationRecoveryVersion = 1

var ErrReconciliationPending = errors.New("authorization reconciliation recovery is pending")

// ReconciliationStage identifies the last step that durably succeeded before a
// post-write reconciliation failure required recovery.
type ReconciliationStage string

const (
	// ReconciliationStageTuplesApplied indicates OpenFGA tuple writes/deletes
	// succeeded, but lifecycle.Commit failed and compensation did not complete.
	ReconciliationStageTuplesApplied ReconciliationStage = "tuples_applied"

	// ReconciliationStageLifecycleCommitted indicates OpenFGA tuple changes and
	// lifecycle.Commit both succeeded, but revisions.Publish failed and
	// compensation did not complete.
	ReconciliationStageLifecycleCommitted ReconciliationStage = "lifecycle_committed"
)

func (s ReconciliationStage) valid() bool {
	return s == ReconciliationStageTuplesApplied || s == ReconciliationStageLifecycleCommitted
}

// ReconciliationRecoveryRecord captures the minimum deterministic state
// required to resume an interrupted post-write reconciliation after a lifecycle
// commit or revision publish failure whose compensation could not be verified.
type ReconciliationRecoveryRecord struct {
	Version    int                     `json:"version"`
	Plan       TupleReconciliationPlan `json:"plan"`
	Stage      ReconciliationStage     `json:"stage"`
	FailedStep string                  `json:"failed_step"`
	UpdatedAt  time.Time               `json:"updated_at"`
}

func (r ReconciliationRecoveryRecord) Validate() error {
	if r.Version != ReconciliationRecoveryVersion {
		return fmt.Errorf("%w: recovery record version must be %d", ErrInvalidRequest, ReconciliationRecoveryVersion)
	}
	if err := r.Plan.Validate(); err != nil {
		return fmt.Errorf("recovery record plan: %w", err)
	}
	if r.Plan.IsNoop() {
		return fmt.Errorf("%w: recovery record cannot hold a no-op plan", ErrInvalidRequest)
	}
	if !r.Stage.valid() {
		return fmt.Errorf("%w: unsupported recovery stage %q", ErrInvalidRequest, r.Stage)
	}
	if err := validateToken("failed_step", r.FailedStep); err != nil {
		return err
	}
	if r.UpdatedAt.IsZero() {
		return fmt.Errorf("%w: recovery record updated_at is required", ErrInvalidRequest)
	}
	return nil
}

// MatchesPlan reports whether candidate is byte-for-byte identical to the
// pending recovery plan.
func (r ReconciliationRecoveryRecord) MatchesPlan(candidate TupleReconciliationPlan) bool {
	left, err := json.Marshal(r.Plan)
	if err != nil {
		return false
	}
	right, err := json.Marshal(candidate)
	if err != nil {
		return false
	}
	return bytes.Equal(left, right)
}

// ReconciliationRecoveryStore persists pending post-write reconciliation state
// so retries (including across process restarts) converge deterministically.
type ReconciliationRecoveryStore interface {
	Load(context.Context) (ReconciliationRecoveryRecord, bool, error)
	Save(context.Context, ReconciliationRecoveryRecord) error
	Clear(context.Context) error
}

// MemoryReconciliationRecoveryStore is an in-process ReconciliationRecoveryStore
// used by default when no durable store is injected into TupleReconcilerOptions.
type MemoryReconciliationRecoveryStore struct {
	mu      sync.Mutex
	has     bool
	current ReconciliationRecoveryRecord
}

func NewMemoryReconciliationRecoveryStore() *MemoryReconciliationRecoveryStore {
	return &MemoryReconciliationRecoveryStore{}
}

func (s *MemoryReconciliationRecoveryStore) Load(ctx context.Context) (ReconciliationRecoveryRecord, bool, error) {
	if s == nil || ctx == nil {
		return ReconciliationRecoveryRecord{}, false, fmt.Errorf("%w: recovery store unavailable", ErrInvalidRequest)
	}
	if err := ctx.Err(); err != nil {
		return ReconciliationRecoveryRecord{}, false, contextFailure(err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.has {
		return ReconciliationRecoveryRecord{}, false, nil
	}
	return cloneRecoveryRecord(s.current), true, nil
}

func (s *MemoryReconciliationRecoveryStore) Save(ctx context.Context, record ReconciliationRecoveryRecord) error {
	if s == nil || ctx == nil {
		return fmt.Errorf("%w: recovery store unavailable", ErrInvalidRequest)
	}
	if err := ctx.Err(); err != nil {
		return contextFailure(err)
	}
	if err := record.Validate(); err != nil {
		return err
	}
	s.mu.Lock()
	s.current = cloneRecoveryRecord(record)
	s.has = true
	s.mu.Unlock()
	return nil
}

func (s *MemoryReconciliationRecoveryStore) Clear(ctx context.Context) error {
	if s == nil || ctx == nil {
		return fmt.Errorf("%w: recovery store unavailable", ErrInvalidRequest)
	}
	if err := ctx.Err(); err != nil {
		return contextFailure(err)
	}
	s.mu.Lock()
	s.current = ReconciliationRecoveryRecord{}
	s.has = false
	s.mu.Unlock()
	return nil
}

// FileReconciliationRecoveryStore persists pending recovery records atomically
// to a local JSON file using temp-file write + fsync + cross-platform replace.
type FileReconciliationRecoveryStore struct {
	mu   sync.Mutex
	path string
}

func NewFileReconciliationRecoveryStore(path string) (*FileReconciliationRecoveryStore, error) {
	cleaned, err := validateStateFilePath(path)
	if err != nil {
		return nil, err
	}
	return &FileReconciliationRecoveryStore{path: cleaned}, nil
}

func (s *FileReconciliationRecoveryStore) Load(ctx context.Context) (ReconciliationRecoveryRecord, bool, error) {
	if s == nil || ctx == nil {
		return ReconciliationRecoveryRecord{}, false, fmt.Errorf("%w: recovery store unavailable", ErrInvalidRequest)
	}
	if err := ctx.Err(); err != nil {
		return ReconciliationRecoveryRecord{}, false, contextFailure(err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	info, err := os.Lstat(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return ReconciliationRecoveryRecord{}, false, nil
	}
	if err != nil {
		return ReconciliationRecoveryRecord{}, false, fmt.Errorf("stat reconciliation recovery record: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return ReconciliationRecoveryRecord{}, false, fmt.Errorf(
			"%w: reconciliation recovery record %q must be a regular file",
			ErrInvalidRequest,
			s.path,
		)
	}
	data, err := os.ReadFile(s.path)
	if err != nil {
		return ReconciliationRecoveryRecord{}, false, fmt.Errorf("read reconciliation recovery record: %w", err)
	}
	var record ReconciliationRecoveryRecord
	if err := json.Unmarshal(data, &record); err != nil {
		return ReconciliationRecoveryRecord{}, false, fmt.Errorf("decode reconciliation recovery record: %w", err)
	}
	if err := record.Validate(); err != nil {
		return ReconciliationRecoveryRecord{}, false, err
	}
	return record, true, nil
}

func (s *FileReconciliationRecoveryStore) Save(ctx context.Context, record ReconciliationRecoveryRecord) error {
	if s == nil || ctx == nil {
		return fmt.Errorf("%w: recovery store unavailable", ErrInvalidRequest)
	}
	if err := ctx.Err(); err != nil {
		return contextFailure(err)
	}
	if err := record.Validate(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if info, err := os.Lstat(s.path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return fmt.Errorf(
				"%w: reconciliation recovery record %q must be a regular file",
				ErrInvalidRequest,
				s.path,
			)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat reconciliation recovery record: %w", err)
	}

	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create reconciliation recovery directory: %w", err)
	}
	data, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		return fmt.Errorf("encode reconciliation recovery record: %w", err)
	}
	data = append(data, '\n')

	tmp, err := os.CreateTemp(dir, ".reconciliation_recovery-*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary reconciliation recovery record: %w", err)
	}
	tmpPath := tmp.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temporary reconciliation recovery record: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temporary reconciliation recovery record: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temporary reconciliation recovery record: %w", err)
	}
	if err := replaceStateFile(tmpPath, s.path, os.Rename); err != nil {
		return err
	}
	cleanupTmp = false
	if runtime.GOOS != "windows" {
		if d, err := os.Open(dir); err == nil {
			_ = d.Sync()
			_ = d.Close()
		}
	}
	return nil
}

func (s *FileReconciliationRecoveryStore) Clear(ctx context.Context) error {
	if s == nil || ctx == nil {
		return fmt.Errorf("%w: recovery store unavailable", ErrInvalidRequest)
	}
	if err := ctx.Err(); err != nil {
		return contextFailure(err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := os.Remove(s.path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove reconciliation recovery record: %w", err)
	}
	return nil
}

func cloneRecoveryRecord(record ReconciliationRecoveryRecord) ReconciliationRecoveryRecord {
	cloned := record
	cloned.Plan.Current.Bindings = append([]CatalogTupleBinding(nil), record.Plan.Current.Bindings...)
	cloned.Plan.Desired.Bindings = append([]CatalogTupleBinding(nil), record.Plan.Desired.Bindings...)
	cloned.Plan.Writes = append([]CatalogTupleBinding(nil), record.Plan.Writes...)
	cloned.Plan.Deletes = append([]CatalogTupleBinding(nil), record.Plan.Deletes...)
	cloned.Plan.RetiredResourceIDs = append([]protocol.ResourceID(nil), record.Plan.RetiredResourceIDs...)
	cloned.Plan.GrantedResourceIDs = append([]protocol.ResourceID(nil), record.Plan.GrantedResourceIDs...)
	return cloned
}

var (
	_ ReconciliationRecoveryStore = (*MemoryReconciliationRecoveryStore)(nil)
	_ ReconciliationRecoveryStore = (*FileReconciliationRecoveryStore)(nil)
)
