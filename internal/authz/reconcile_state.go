package authz

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const StructuralReconcileStateVersion = 1

// StructuralReconcileState persists the last successfully reconciled
// body-free structural tuple projection so subsequent reconciles can compute
// deterministic writes and deletes instead of always bootstrapping.
type StructuralReconcileState struct {
	Version              int                       `json:"version"`
	StoreID              string                    `json:"store_id"`
	AuthorizationModelID string                    `json:"authorization_model_id"`
	Projection           StructuralTupleProjection `json:"projection"`
	UpdatedAt            time.Time                 `json:"updated_at"`
}

// Validate verifies the state schema version, OpenFGA identifiers, canonical
// structural tuple projection, and non-zero timestamp.
func (s StructuralReconcileState) Validate() error {
	if s.Version != StructuralReconcileStateVersion {
		return fmt.Errorf(
			"%w: structural reconcile state version must be %d",
			ErrInvalidRequest,
			StructuralReconcileStateVersion,
		)
	}
	if err := validateStoreID(s.StoreID); err != nil {
		return err
	}
	if err := validateModelID(s.AuthorizationModelID); err != nil {
		return err
	}
	if err := s.Projection.Validate(); err != nil {
		return fmt.Errorf("structural reconcile state projection: %w", err)
	}
	if s.UpdatedAt.IsZero() {
		return fmt.Errorf("%w: updated_at is required", ErrInvalidRequest)
	}
	return nil
}

// LoadStructuralReconcileState loads and validates persisted structural
// reconciliation state. Missing files return (zero, false, nil); symlinks,
// non-regular files, malformed JSON, and invalid state fail closed.
func LoadStructuralReconcileState(path string) (StructuralReconcileState, bool, error) {
	cleaned, err := validateStateFilePath(path)
	if err != nil {
		return StructuralReconcileState{}, false, err
	}
	info, err := os.Lstat(cleaned)
	if errors.Is(err, os.ErrNotExist) {
		return StructuralReconcileState{}, false, nil
	}
	if err != nil {
		return StructuralReconcileState{}, false, fmt.Errorf("stat structural reconcile state: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return StructuralReconcileState{}, false, fmt.Errorf(
			"%w: structural reconcile state %q must be a regular file",
			ErrInvalidRequest,
			cleaned,
		)
	}
	data, err := os.ReadFile(cleaned)
	if err != nil {
		return StructuralReconcileState{}, false, fmt.Errorf("read structural reconcile state: %w", err)
	}
	var state StructuralReconcileState
	if err := json.Unmarshal(data, &state); err != nil {
		return StructuralReconcileState{}, false, fmt.Errorf("decode structural reconcile state: %w", err)
	}
	if err := state.Validate(); err != nil {
		return StructuralReconcileState{}, false, err
	}
	return state, true, nil
}

// SaveStructuralReconcileState validates and atomically persists state to path
// using a temp file in the parent directory and a cross-platform replace that
// never leaves path missing on error.
func SaveStructuralReconcileState(path string, state StructuralReconcileState) error {
	return saveStructuralReconcileState(path, state, os.Rename)
}

func saveStructuralReconcileState(
	path string,
	state StructuralReconcileState,
	rename func(string, string) error,
) error {
	cleaned, err := validateStateFilePath(path)
	if err != nil {
		return err
	}
	if err := state.Validate(); err != nil {
		return err
	}
	if info, err := os.Lstat(cleaned); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return fmt.Errorf(
				"%w: structural reconcile state %q must be a regular file",
				ErrInvalidRequest,
				cleaned,
			)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat structural reconcile state: %w", err)
	}

	dir := filepath.Dir(cleaned)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create structural reconcile state directory: %w", err)
	}

	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return fmt.Errorf("encode structural reconcile state: %w", err)
	}
	data = append(data, '\n')

	tmp, err := os.CreateTemp(dir, ".openfga_structural_state-*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary structural reconcile state: %w", err)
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
		return fmt.Errorf("write temporary structural reconcile state: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temporary structural reconcile state: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temporary structural reconcile state: %w", err)
	}

	if err := replaceStateFile(tmpPath, cleaned, rename); err != nil {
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

func replaceStateFile(tmpPath, dstPath string, rename func(string, string) error) error {
	renameErr := rename(tmpPath, dstPath)
	if renameErr == nil {
		return nil
	}
	info, statErr := os.Lstat(dstPath)
	if statErr != nil {
		return fmt.Errorf("replace structural reconcile state: %w", renameErr)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf(
			"%w: structural reconcile state %q must be a regular file",
			ErrInvalidRequest,
			dstPath,
		)
	}

	// On platforms (notably Windows) or filesystems where renaming over an
	// existing destination can fail, move the existing file aside to a backup,
	// swap the temp file in, and restore the backup if replacement fails.
	backupPath := tmpPath + ".bak"
	if bakErr := rename(dstPath, backupPath); bakErr != nil {
		return fmt.Errorf("replace structural reconcile state (backup failed: %v): %w", bakErr, renameErr)
	}
	if secondErr := rename(tmpPath, dstPath); secondErr != nil {
		if restoreErr := rename(backupPath, dstPath); restoreErr != nil {
			return errors.Join(
				fmt.Errorf("replace structural reconcile state: %w", secondErr),
				fmt.Errorf("restore structural reconcile state backup: %w", restoreErr),
			)
		}
		return fmt.Errorf("replace structural reconcile state: %w", secondErr)
	}
	_ = os.Remove(backupPath)
	return nil
}

func validateStateFilePath(path string) (string, error) {
	if strings.TrimSpace(path) == "" {
		return "", fmt.Errorf("%w: structural reconcile state path is required", ErrInvalidRequest)
	}
	if path != strings.TrimSpace(path) {
		return "", fmt.Errorf("%w: structural reconcile state path must not have surrounding whitespace", ErrInvalidRequest)
	}
	cleaned := filepath.Clean(path)
	if cleaned == "." || cleaned == ".." {
		return "", fmt.Errorf("%w: structural reconcile state path %q must reference a file", ErrInvalidRequest, path)
	}
	return cleaned, nil
}

// PreviousProjectionForScope returns state.Projection when hasState is true and
// storeID, modelID, organization, and knowledge_base all match desired;
// otherwise it returns a zero-value StructuralTupleProjection for a safe
// bootstrap write.
func PreviousProjectionForScope(
	state StructuralReconcileState,
	hasState bool,
	storeID, modelID string,
	desired StructuralTupleProjection,
) StructuralTupleProjection {
	if !hasState || storeID == "" || modelID == "" ||
		desired.OrganizationObject == "" || desired.KnowledgeBaseObject == "" {
		return StructuralTupleProjection{}
	}
	if state.StoreID == storeID &&
		state.AuthorizationModelID == modelID &&
		state.Projection.OrganizationObject == desired.OrganizationObject &&
		state.Projection.KnowledgeBaseObject == desired.KnowledgeBaseObject {
		return state.Projection
	}
	return StructuralTupleProjection{}
}
