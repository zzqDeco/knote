package gateway

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/zzqDeco/knote/internal/authz"
	"github.com/zzqDeco/knote/internal/knowledge/authorized"
	"github.com/zzqDeco/knote/internal/protocol"
)

const (
	// ClusterStateVersion is the wire/storage schema version for multi-replica HA state.
	ClusterStateVersion = 1

	// MaxRetainedRevocationEpochs bounds RecentRevocations stored in ClusterState
	// so cluster payloads stay small and constant-size.
	MaxRetainedRevocationEpochs = 64

	// DefaultClusterSyncInterval controls how frequently replicas re-read shared
	// coordinator state on hot paths.
	DefaultClusterSyncInterval = 50 * time.Millisecond

	// DefaultClusterKeyPrefix is the Redis key namespace used when KNOTE_CLUSTER_KEY_PREFIX is unset.
	DefaultClusterKeyPrefix = "knote:ha"
)

var (
	// ErrClusterScopeMismatch indicates the coordinator holds state for a different
	// OpenFGA store or authorization model than this gateway replica.
	ErrClusterScopeMismatch = errors.New("cluster state store or authorization model mismatch")

	// ErrClusterCoordinatorConflict indicates optimistic CAS retries were exhausted.
	ErrClusterCoordinatorConflict = errors.New("cluster state concurrent update conflict")
)

// ClusterRevocationBatch records a single epoch's revoked resource IDs (content-free).
type ClusterRevocationBatch struct {
	Epoch       uint64                `json:"epoch"`
	ResourceIDs []protocol.ResourceID `json:"resource_ids"`
	UpdatedAt   time.Time             `json:"updated_at"`
}

// ClusterState is the content-free, strongly versioned control-plane state shared
// across knote serve replicas.
type ClusterState struct {
	Version              int                      `json:"version"`
	StoreID              string                   `json:"store_id"`
	AuthorizationModelID string                   `json:"authorization_model_id"`
	TenantID             string                   `json:"tenant_id"`
	KnowledgeBaseID      string                   `json:"knowledge_base_id"`
	ProjectionVersion    string                   `json:"projection_version"`
	ACLWatermark         string                   `json:"acl_watermark"`
	ClusterEpoch         uint64                   `json:"cluster_epoch"`
	RetiredResources     []protocol.ResourceID    `json:"retired_resources,omitempty"`
	RecentRevocations    []ClusterRevocationBatch `json:"recent_revocations,omitempty"`
	UpdatedAt            time.Time                `json:"updated_at"`
}

// Validate enforces structural and security invariants on shared cluster state.
func (s ClusterState) Validate() error {
	if s.Version != ClusterStateVersion {
		return fmt.Errorf("unsupported cluster state version %d", s.Version)
	}
	if strings.TrimSpace(s.StoreID) == "" {
		return fmt.Errorf("cluster state store_id is required")
	}
	if strings.TrimSpace(s.AuthorizationModelID) == "" {
		return fmt.Errorf("cluster state authorization_model_id is required")
	}
	if strings.TrimSpace(s.TenantID) == "" {
		return fmt.Errorf("cluster state tenant_id is required")
	}
	if strings.TrimSpace(s.KnowledgeBaseID) == "" {
		return fmt.Errorf("cluster state knowledge_base_id is required")
	}
	if strings.TrimSpace(s.ProjectionVersion) == "" {
		return fmt.Errorf("cluster state projection_version is required")
	}
	if strings.TrimSpace(s.ACLWatermark) == "" {
		return fmt.Errorf("cluster state acl_watermark is required")
	}
	if s.ClusterEpoch == 0 {
		return fmt.Errorf("cluster state cluster_epoch must be positive")
	}
	if s.UpdatedAt.IsZero() {
		return fmt.Errorf("cluster state updated_at is required")
	}
	for _, id := range s.RetiredResources {
		if err := id.Validate(); err != nil {
			return fmt.Errorf("cluster state retired resource: %w", err)
		}
	}
	var prevEpoch uint64
	for _, batch := range s.RecentRevocations {
		if batch.Epoch == 0 || batch.Epoch > s.ClusterEpoch {
			return fmt.Errorf("cluster state revocation batch epoch %d out of range [1,%d]", batch.Epoch, s.ClusterEpoch)
		}
		if batch.Epoch <= prevEpoch {
			return fmt.Errorf("cluster state revocation batches must have strictly increasing epochs")
		}
		prevEpoch = batch.Epoch
		if len(batch.ResourceIDs) == 0 {
			return fmt.Errorf("cluster state revocation batch %d has no resource_ids", batch.Epoch)
		}
		for _, id := range batch.ResourceIDs {
			if err := id.Validate(); err != nil {
				return fmt.Errorf("cluster state revocation batch %d resource: %w", batch.Epoch, err)
			}
		}
		if batch.UpdatedAt.IsZero() {
			return fmt.Errorf("cluster state revocation batch %d updated_at is required", batch.Epoch)
		}
	}
	return nil
}

// Clone returns a deep copy so callers cannot mutate cached coordinator state.
func (s ClusterState) Clone() ClusterState {
	out := s
	if len(s.RetiredResources) > 0 {
		out.RetiredResources = append([]protocol.ResourceID(nil), s.RetiredResources...)
	}
	if len(s.RecentRevocations) > 0 {
		out.RecentRevocations = make([]ClusterRevocationBatch, len(s.RecentRevocations))
		for i, b := range s.RecentRevocations {
			out.RecentRevocations[i] = ClusterRevocationBatch{
				Epoch:       b.Epoch,
				ResourceIDs: append([]protocol.ResourceID(nil), b.ResourceIDs...),
				UpdatedAt:   b.UpdatedAt,
			}
		}
	}
	return out
}

// StateCoordinator synchronizes ClusterState across multiple knote serve replicas.
type StateCoordinator interface {
	Bootstrap(ctx context.Context, initial ClusterState) (ClusterState, error)
	Load(ctx context.Context) (ClusterState, error)
	PublishRefresh(ctx context.Context, scope authorized.ArtifactAuthorizationScope, now time.Time) (ClusterState, error)
	PublishRevoke(ctx context.Context, resourceIDs []protocol.ResourceID, retire bool, now time.Time) (ClusterState, error)
	Close() error
}

// DistributedRateLimiter enforces fail-closed per-principal request limits across replicas.
type DistributedRateLimiter interface {
	Allow(ctx context.Context, principalID string, now time.Time) (allowed bool, retryAfter time.Duration, err error)
}

func ensureClusterScopeMatch(state ClusterState, storeID, modelID string) error {
	if storeID != "" && state.StoreID != storeID {
		return fmt.Errorf("%w: store_id %q != %q", ErrClusterScopeMismatch, state.StoreID, storeID)
	}
	if modelID != "" && state.AuthorizationModelID != modelID {
		return fmt.Errorf("%w: authorization_model_id %q != %q", ErrClusterScopeMismatch, state.AuthorizationModelID, modelID)
	}
	return nil
}

func mergeClusterRefresh(
	current ClusterState,
	scope authorized.ArtifactAuthorizationScope,
	now time.Time,
) (ClusterState, error) {
	if err := current.Validate(); err != nil {
		return ClusterState{}, err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	next := current.Clone()
	next.TenantID = scope.TenantID
	next.KnowledgeBaseID = scope.KnowledgeBaseID
	next.ProjectionVersion = scope.ProjectionVersion
	next.ACLWatermark = scope.ACLWatermark
	next.ClusterEpoch = current.ClusterEpoch + 1
	next.UpdatedAt = now
	if err := next.Validate(); err != nil {
		return ClusterState{}, err
	}
	return next, nil
}

func mergeClusterRevoke(
	current ClusterState,
	resourceIDs []protocol.ResourceID,
	retire bool,
	now time.Time,
) (ClusterState, error) {
	if err := current.Validate(); err != nil {
		return ClusterState{}, err
	}
	canonical := canonicalResourceIDs(resourceIDs)
	if len(canonical) == 0 {
		return ClusterState{}, fmt.Errorf("%w: at least one resource_id is required", authz.ErrInvalidRequest)
	}
	for _, id := range canonical {
		if err := id.Validate(); err != nil {
			return ClusterState{}, fmt.Errorf("%w: %v", authz.ErrInvalidRequest, err)
		}
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	next := current.Clone()
	next.ClusterEpoch = current.ClusterEpoch + 1
	next.UpdatedAt = now
	if retire {
		merged := make([]protocol.ResourceID, 0, len(next.RetiredResources)+len(canonical))
		merged = append(merged, next.RetiredResources...)
		merged = append(merged, canonical...)
		next.RetiredResources = canonicalResourceIDs(merged)
	}
	next.RecentRevocations = append(next.RecentRevocations, ClusterRevocationBatch{
		Epoch:       next.ClusterEpoch,
		ResourceIDs: canonical,
		UpdatedAt:   now,
	})
	if len(next.RecentRevocations) > MaxRetainedRevocationEpochs {
		next.RecentRevocations = append(
			[]ClusterRevocationBatch(nil),
			next.RecentRevocations[len(next.RecentRevocations)-MaxRetainedRevocationEpochs:]...,
		)
	}
	if err := next.Validate(); err != nil {
		return ClusterState{}, err
	}
	return next, nil
}
