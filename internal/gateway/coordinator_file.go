package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/zzqDeco/knote/internal/knowledge/authorized"
	"github.com/zzqDeco/knote/internal/protocol"
)

// FileCoordinatorConfig configures a shared-filesystem HA StateCoordinator.
type FileCoordinatorConfig struct {
	Path                 string
	StoreID              string
	AuthorizationModelID string
	SyncInterval         time.Duration
	UseExplicitInterval  bool
}

// FileStateCoordinator coordinates multi-replica gateway epochs, scope refreshes,
// and revocations over a shared filesystem path using cross-platform file locks
// and atomic temp-sync-replace writes.
type FileStateCoordinator struct {
	path         string
	lockPath     string
	storeID      string
	modelID      string
	syncInterval time.Duration

	mu       sync.Mutex
	cached   ClusterState
	hasCache bool
	lastSync time.Time
}

var _ StateCoordinator = (*FileStateCoordinator)(nil)

// NewFileStateCoordinator validates cfg and returns a shared-file StateCoordinator.
func NewFileStateCoordinator(cfg FileCoordinatorConfig) (*FileStateCoordinator, error) {
	rawPath := strings.TrimSpace(cfg.Path)
	if rawPath == "" || rawPath != cfg.Path || !filepath.IsAbs(rawPath) {
		return nil, fmt.Errorf("cluster state path must be an absolute path without surrounding whitespace")
	}
	cleaned := filepath.Clean(rawPath)
	if cleaned == filepath.VolumeName(cleaned)+string(filepath.Separator) {
		return nil, fmt.Errorf("cluster state path cannot be a filesystem root")
	}
	if cfg.SyncInterval < 0 {
		return nil, fmt.Errorf("cluster sync interval must be >= 0")
	}
	syncInterval := cfg.SyncInterval
	if !cfg.UseExplicitInterval && syncInterval == 0 {
		syncInterval = DefaultClusterSyncInterval
	}
	if err := ensureRegularOrAbsent(cleaned); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(cleaned), 0o700); err != nil {
		return nil, fmt.Errorf("create cluster state directory: %w", err)
	}
	return &FileStateCoordinator{
		path:         cleaned,
		lockPath:     cleaned + ".lock",
		storeID:      cfg.StoreID,
		modelID:      cfg.AuthorizationModelID,
		syncInterval: syncInterval,
	}, nil
}

func (c *FileStateCoordinator) Bootstrap(ctx context.Context, initial ClusterState) (ClusterState, error) {
	if ctx == nil {
		return ClusterState{}, fmt.Errorf("cluster coordinator requires a context")
	}
	if err := ctx.Err(); err != nil {
		return ClusterState{}, err
	}
	if err := initial.Validate(); err != nil {
		return ClusterState{}, err
	}
	if err := ensureClusterScopeMatch(initial, c.storeID, c.modelID); err != nil {
		return ClusterState{}, err
	}

	var result ClusterState
	err := c.withFileLock(func() error {
		existing, err := c.readStateFile()
		if err == nil {
			if err := ensureClusterScopeMatch(existing, c.storeID, c.modelID); err != nil {
				return err
			}
			result = existing
			return nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := c.writeStateFileAtomic(initial); err != nil {
			return err
		}
		result = initial
		return nil
	})
	if err != nil {
		return ClusterState{}, err
	}
	c.setCache(result)
	return result.Clone(), nil
}

func (c *FileStateCoordinator) Load(ctx context.Context) (ClusterState, error) {
	if ctx == nil {
		return ClusterState{}, fmt.Errorf("cluster coordinator requires a context")
	}
	if err := ctx.Err(); err != nil {
		return ClusterState{}, err
	}

	c.mu.Lock()
	if c.hasCache && c.syncInterval > 0 && time.Since(c.lastSync) < c.syncInterval {
		out := c.cached.Clone()
		c.mu.Unlock()
		return out, nil
	}
	c.mu.Unlock()

	state, err := c.readStateFile()
	if err != nil {
		return ClusterState{}, err
	}
	if err := ensureClusterScopeMatch(state, c.storeID, c.modelID); err != nil {
		return ClusterState{}, err
	}
	c.setCache(state)
	return state.Clone(), nil
}

func (c *FileStateCoordinator) PublishRefresh(
	ctx context.Context,
	scope authorized.ArtifactAuthorizationScope,
	now time.Time,
) (ClusterState, error) {
	if ctx == nil {
		return ClusterState{}, fmt.Errorf("cluster coordinator requires a context")
	}
	if err := ctx.Err(); err != nil {
		return ClusterState{}, err
	}

	var next ClusterState
	err := c.withFileLock(func() error {
		current, err := c.readStateFile()
		if err != nil {
			return err
		}
		if err := ensureClusterScopeMatch(current, c.storeID, c.modelID); err != nil {
			return err
		}
		updated, err := mergeClusterRefresh(current, scope, now)
		if err != nil {
			return err
		}
		if err := c.writeStateFileAtomic(updated); err != nil {
			return err
		}
		next = updated
		return nil
	})
	if err != nil {
		return ClusterState{}, err
	}
	c.setCache(next)
	return next.Clone(), nil
}

func (c *FileStateCoordinator) PublishRevoke(
	ctx context.Context,
	resourceIDs []protocol.ResourceID,
	retire bool,
	now time.Time,
) (ClusterState, error) {
	if ctx == nil {
		return ClusterState{}, fmt.Errorf("cluster coordinator requires a context")
	}
	if err := ctx.Err(); err != nil {
		return ClusterState{}, err
	}

	var next ClusterState
	err := c.withFileLock(func() error {
		current, err := c.readStateFile()
		if err != nil {
			return err
		}
		if err := ensureClusterScopeMatch(current, c.storeID, c.modelID); err != nil {
			return err
		}
		updated, err := mergeClusterRevoke(current, resourceIDs, retire, now)
		if err != nil {
			return err
		}
		if err := c.writeStateFileAtomic(updated); err != nil {
			return err
		}
		next = updated
		return nil
	})
	if err != nil {
		return ClusterState{}, err
	}
	c.setCache(next)
	return next.Clone(), nil
}

func (c *FileStateCoordinator) Close() error { return nil }

func (c *FileStateCoordinator) setCache(state ClusterState) {
	c.mu.Lock()
	c.cached = state.Clone()
	c.hasCache = true
	c.lastSync = time.Now()
	c.mu.Unlock()
}

func (c *FileStateCoordinator) withFileLock(fn func() error) (err error) {
	if err := ensureRegularOrAbsent(c.lockPath); err != nil {
		return err
	}
	lock, err := acquireCoordinatorFileLock(c.lockPath)
	if err != nil {
		return err
	}
	defer func() {
		err = errors.Join(err, lock.Close())
	}()
	return fn()
}

func (c *FileStateCoordinator) readStateFile() (ClusterState, error) {
	info, err := os.Lstat(c.path)
	if err != nil {
		return ClusterState{}, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return ClusterState{}, fmt.Errorf("cluster state path %q must be a regular file", c.path)
	}
	data, err := os.ReadFile(c.path)
	if err != nil {
		return ClusterState{}, err
	}
	var state ClusterState
	if err := json.Unmarshal(data, &state); err != nil {
		return ClusterState{}, fmt.Errorf("decode cluster state: %w", err)
	}
	if err := state.Validate(); err != nil {
		return ClusterState{}, err
	}
	return state, nil
}

func (c *FileStateCoordinator) writeStateFileAtomic(state ClusterState) error {
	if err := ensureRegularOrAbsent(c.path); err != nil {
		return err
	}
	encoded, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	encoded = append(encoded, '\n')

	tmp, err := os.CreateTemp(filepath.Dir(c.path), ".knote-cluster-state-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(encoded); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := replaceCoordinatorFile(tmpPath, c.path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func ensureRegularOrAbsent(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("cluster state path %q must be a regular file", path)
	}
	return nil
}
