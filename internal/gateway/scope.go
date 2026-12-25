package gateway

import (
	"context"
	"fmt"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zzqDeco/knote/internal/authz"
	"github.com/zzqDeco/knote/internal/knowledge/authorized"
	"github.com/zzqDeco/knote/internal/protocol"
)

const defaultGatewayIdentityWatermark = "gateway-scope-v1"

// ScopeProvider returns the active authorization scope of the currently
// selected published artifact bundle.
type ScopeProvider interface {
	CurrentAuthorizationScope(ctx context.Context) (authorized.ArtifactAuthorizationScope, error)
}

// RevocationPathResolver is optionally implemented by ScopeProvider (such as
// *authorized.BundleEvidenceLoader) to expand workspace source file paths or
// folder prefixes into serving resource IDs for revocation/retirement.
type RevocationPathResolver interface {
	ResolveRevocationTargets(ctx context.Context, sourcePaths []string) ([]protocol.ResourceID, error)
}

// ScopeManagerOptions configures the server-side authorization scope, revision,
// and revocation coordinator.
type ScopeManagerOptions struct {
	StoreID              string
	AuthorizationModelID string
	BackendName          string
	Cache                *authorized.QueryCache
	ScopeProvider        ScopeProvider
	Coordinator          StateCoordinator
	Now                  func() time.Time
}

// ScopeStatus is the content-free operational metadata exposed via knote_scope_status
// and POST /v1/admin/refresh.
type ScopeStatus struct {
	TenantID             string `json:"tenant_id"`
	KnowledgeBaseID      string `json:"knowledge_base_id"`
	ProjectionVersion    string `json:"projection_version"`
	AuthorizationModelID string `json:"authorization_model_id"`
	RevisionEpoch        uint64 `json:"revision_epoch"`
	CacheEpoch           uint64 `json:"cache_epoch"`
	Backend              string `json:"backend"`
	ScopeInSync          bool   `json:"scope_in_sync"`
}

// RevokeResult is the content-free operational result returned by POST /v1/admin/revoke.
type RevokeResult struct {
	RevisionEpoch uint64 `json:"revision_epoch"`
	CacheEpoch    uint64 `json:"cache_epoch"`
	RevokedCount  int    `json:"revoked_count"`
	Retired       bool   `json:"retired"`
}

// ScopeManager maintains server-side bundle scope binding, atomic authorization
// revisions, epoch cache invalidation, and fail-closed resource retirement.
type ScopeManager struct {
	storeID       string
	modelID       string
	backendName   string
	cache         *authorized.QueryCache
	publisher     *authz.AtomicRevisionPublisher
	lifecycle     *authz.EpochRevocationLifecycle
	scopeProvider ScopeProvider
	coordinator   StateCoordinator
	now           func() time.Time

	scopeMu            sync.RWMutex
	scope              authorized.ArtifactAuthorizationScope
	retired            map[protocol.ResourceID]struct{}
	appliedRevokeEpoch uint64
	requestSeq         atomic.Uint64
}

// NewScopeManager reads the initial selected bundle scope and initializes atomic
// revision and epoch revocation state.
func NewScopeManager(ctx context.Context, opts ScopeManagerOptions) (*ScopeManager, error) {
	if ctx == nil || opts.ScopeProvider == nil {
		return nil, fmt.Errorf("scope manager requires a context and scope provider")
	}
	if opts.Cache == nil {
		return nil, fmt.Errorf("scope manager requires a query cache")
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.BackendName == "" {
		opts.BackendName = "hybrid"
	}
	scope, err := opts.ScopeProvider.CurrentAuthorizationScope(ctx)
	if err != nil {
		return nil, fmt.Errorf("load initial authorization scope: %w", err)
	}
	initial := authz.AuthorizationRevision{
		StoreID:              opts.StoreID,
		AuthorizationModelID: opts.AuthorizationModelID,
		IdentityWatermark:    defaultGatewayIdentityWatermark,
		ACLWatermark:         scope.ACLWatermark,
		Epoch:                1,
	}
	publisher, err := authz.NewAtomicRevisionPublisher(initial)
	if err != nil {
		return nil, fmt.Errorf("initialize authorization revision publisher: %w", err)
	}
	lifecycle, err := authz.NewEpochRevocationLifecycle(authz.ResourceInvalidatorFunc(
		func(ctx context.Context, request authz.InvalidationRequest) error {
			if err := request.Validate(); err != nil {
				return err
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			revokedAt := opts.Now().UTC()
			if revokedAt.IsZero() {
				revokedAt = time.Now().UTC()
			}
			for _, resourceID := range request.ResourceIDs {
				if _, err := opts.Cache.InvalidateResource(resourceID, revokedAt); err != nil {
					return err
				}
			}
			return nil
		},
	))
	if err != nil {
		return nil, fmt.Errorf("initialize revocation lifecycle: %w", err)
	}
	mgr := &ScopeManager{
		storeID:            opts.StoreID,
		modelID:            opts.AuthorizationModelID,
		backendName:        opts.BackendName,
		cache:              opts.Cache,
		publisher:          publisher,
		lifecycle:          lifecycle,
		scopeProvider:      opts.ScopeProvider,
		coordinator:        opts.Coordinator,
		now:                opts.Now,
		scope:              scope,
		retired:            make(map[protocol.ResourceID]struct{}),
		appliedRevokeEpoch: 1,
	}
	if opts.Coordinator != nil {
		initialCluster := ClusterState{
			Version:              ClusterStateVersion,
			StoreID:              opts.StoreID,
			AuthorizationModelID: opts.AuthorizationModelID,
			TenantID:             scope.TenantID,
			KnowledgeBaseID:      scope.KnowledgeBaseID,
			ProjectionVersion:    scope.ProjectionVersion,
			ACLWatermark:         scope.ACLWatermark,
			ClusterEpoch:         1,
			UpdatedAt:            mgr.nowUTC(),
		}
		clusterState, err := opts.Coordinator.Bootstrap(ctx, initialCluster)
		if err != nil {
			return nil, fmt.Errorf("bootstrap cluster state coordinator: %w", err)
		}
		mgr.scopeMu.Lock()
		applyErr := mgr.applyClusterStateLocked(ctx, clusterState)
		mgr.scopeMu.Unlock()
		if applyErr != nil {
			return nil, fmt.Errorf("apply initial cluster state: %w", applyErr)
		}
	}
	return mgr, nil
}

// BeginRequest constructs a fresh per-request AuthorizationContext strictly from
// verified caller claims and the server-side bound bundle scope.
func (m *ScopeManager) BeginRequest(
	ctx context.Context,
	claims PrincipalClaims,
) (protocol.AuthorizationContext, authz.AuthorizationRevision, error) {
	if m == nil || m.publisher == nil || m.lifecycle == nil || m.scopeProvider == nil || ctx == nil {
		return protocol.AuthorizationContext{}, authz.AuthorizationRevision{}, authorized.ErrProtectedContentUnavailable
	}
	if err := claims.Validate(); err != nil {
		return protocol.AuthorizationContext{}, authz.AuthorizationRevision{}, ErrUnauthorized
	}
	if err := m.syncCluster(ctx); err != nil {
		return protocol.AuthorizationContext{}, authz.AuthorizationRevision{}, authorized.ErrProtectedContentUnavailable
	}
	liveScope, err := m.scopeProvider.CurrentAuthorizationScope(ctx)
	if err != nil {
		return protocol.AuthorizationContext{}, authz.AuthorizationRevision{}, authorized.ErrProtectedContentUnavailable
	}
	bound := m.boundScope()
	if liveScope != bound {
		return protocol.AuthorizationContext{}, authz.AuthorizationRevision{}, authorized.ErrProtectedContentUnavailable
	}
	rev, err := m.publisher.Current(ctx)
	if err != nil || rev.StoreID != m.storeID || rev.AuthorizationModelID != m.modelID || rev.ACLWatermark != bound.ACLWatermark {
		return protocol.AuthorizationContext{}, authz.AuthorizationRevision{}, authorized.ErrProtectedContentUnavailable
	}
	authCtx := protocol.AuthorizationContext{
		Version:              protocol.SecurityContractVersion,
		TenantID:             bound.TenantID,
		KnowledgeBaseID:      bound.KnowledgeBaseID,
		PrincipalID:          claims.PrincipalID,
		SessionID:            claims.SessionID,
		RequestID:            fmt.Sprintf("req_mcp_%020d", m.requestSeq.Add(1)),
		AuthorizationModelID: rev.AuthorizationModelID,
		IdentityWatermark:    claims.IdentityWatermark,
		ACLWatermark:         rev.ACLWatermark,
		AgentID:              claims.AgentID,
		TaskID:               claims.TaskID,
		Consistency:          claims.Consistency,
	}
	if err := authCtx.Validate(); err != nil {
		return protocol.AuthorizationContext{}, authz.AuthorizationRevision{}, authorized.ErrProtectedContentUnavailable
	}
	return authCtx, rev, nil
}

// FinishRequest ensures the bound scope and revision epoch did not advance and
// no touched resource was retired while the operation ran.
func (m *ScopeManager) FinishRequest(
	ctx context.Context,
	expected authz.AuthorizationRevision,
	resourceIDs []protocol.ResourceID,
) error {
	if m == nil || m.publisher == nil || m.lifecycle == nil || m.scopeProvider == nil || ctx == nil {
		return authorized.ErrProtectedContentUnavailable
	}
	if err := m.syncCluster(ctx); err != nil {
		return authorized.ErrProtectedContentUnavailable
	}
	liveScope, err := m.scopeProvider.CurrentAuthorizationScope(ctx)
	if err != nil || liveScope != m.boundScope() {
		return authorized.ErrProtectedContentUnavailable
	}
	current, err := m.publisher.Current(ctx)
	if err != nil || current != expected {
		return authorized.ErrProtectedContentUnavailable
	}
	for _, resourceID := range canonicalResourceIDs(resourceIDs) {
		allowed, err := m.lifecycle.Allows(expected, resourceID)
		if err != nil || !allowed {
			return authorized.ErrProtectedContentUnavailable
		}
	}
	return nil
}

// RefreshScope reloads the selected bundle scope, rotates the query cache epoch
// (failing closed prior in-flight reads), and publishes the new revision.
func (m *ScopeManager) RefreshScope(ctx context.Context) (ScopeStatus, error) {
	if m == nil || m.publisher == nil || m.scopeProvider == nil || m.cache == nil || ctx == nil {
		return ScopeStatus{}, fmt.Errorf("scope manager is unavailable")
	}
	nextScope, err := m.scopeProvider.CurrentAuthorizationScope(ctx)
	if err != nil {
		return ScopeStatus{}, fmt.Errorf("read current authorization scope: %w", err)
	}

	if m.coordinator != nil {
		clusterState, err := m.coordinator.PublishRefresh(ctx, nextScope, m.nowUTC())
		if err != nil {
			return ScopeStatus{}, fmt.Errorf("publish cluster refresh: %w", err)
		}
		m.scopeMu.Lock()
		applyErr := m.applyClusterStateLocked(ctx, clusterState)
		bound := m.scope
		m.scopeMu.Unlock()
		if applyErr != nil {
			return ScopeStatus{}, fmt.Errorf("apply cluster refresh: %w", applyErr)
		}
		rev, err := m.publisher.Current(ctx)
		if err != nil {
			return ScopeStatus{}, fmt.Errorf("read authorization revision: %w", err)
		}
		return ScopeStatus{
			TenantID:             bound.TenantID,
			KnowledgeBaseID:      bound.KnowledgeBaseID,
			ProjectionVersion:    bound.ProjectionVersion,
			AuthorizationModelID: rev.AuthorizationModelID,
			RevisionEpoch:        rev.Epoch,
			CacheEpoch:           m.cache.Epoch(),
			Backend:              m.backendName,
			ScopeInSync:          nextScope == bound,
		}, nil
	}

	m.scopeMu.Lock()
	defer m.scopeMu.Unlock()

	current, err := m.publisher.Current(ctx)
	if err != nil {
		return ScopeStatus{}, fmt.Errorf("read authorization revision: %w", err)
	}
	target := current
	target.ACLWatermark = nextScope.ACLWatermark
	target.Epoch++

	reservation, err := m.publisher.Reserve(ctx, current, target)
	if err != nil {
		return ScopeStatus{}, fmt.Errorf("reserve authorization revision: %w", err)
	}
	now := m.nowUTC()
	cacheResult, err := m.cache.RotateEpoch(now)
	if err != nil {
		m.publisher.Abort(reservation)
		return ScopeStatus{}, fmt.Errorf("rotate cache epoch: %w", err)
	}
	if err := m.publisher.Publish(ctx, reservation); err != nil {
		m.publisher.Abort(reservation)
		return ScopeStatus{}, fmt.Errorf("publish authorization revision: %w", err)
	}
	m.scope = nextScope
	return ScopeStatus{
		TenantID:             nextScope.TenantID,
		KnowledgeBaseID:      nextScope.KnowledgeBaseID,
		ProjectionVersion:    nextScope.ProjectionVersion,
		AuthorizationModelID: target.AuthorizationModelID,
		RevisionEpoch:        target.Epoch,
		CacheEpoch:           cacheResult.Epoch,
		Backend:              m.backendName,
		ScopeInSync:          true,
	}, nil
}

// RevokeTargets resolves any workspace source file or folder prefixes into
// serving resource IDs, merges them with explicit resourceIDs, and applies
// epoch revocation/retirement fail-closed.
func (m *ScopeManager) RevokeTargets(
	ctx context.Context,
	resourceIDs []protocol.ResourceID,
	sourcePaths []string,
	retire bool,
) (RevokeResult, error) {
	if m == nil || m.publisher == nil || m.lifecycle == nil || m.cache == nil || ctx == nil {
		return RevokeResult{}, fmt.Errorf("scope manager is unavailable")
	}
	merged := append([]protocol.ResourceID(nil), resourceIDs...)
	if len(sourcePaths) > 0 {
		resolver, ok := m.scopeProvider.(RevocationPathResolver)
		if !ok {
			return RevokeResult{}, fmt.Errorf("%w: source_paths revocation is unsupported by scope provider", authz.ErrInvalidRequest)
		}
		resolved, err := resolver.ResolveRevocationTargets(ctx, sourcePaths)
		if err != nil {
			return RevokeResult{}, fmt.Errorf("%w: %v", authz.ErrInvalidRequest, err)
		}
		merged = append(merged, resolved...)
	}
	return m.Revoke(ctx, merged, retire)
}

// Revoke handles live ACL revocation or emergency global resource retirement.
// When retire is false, touched resources are tombstoned and the cache epoch is
// rotated so revoked in-flight reads fail closed immediately while authorized
// principals continue reading via live OpenFGA checks in the new epoch.
// When retire is true, EpochRevocationLifecycle additionally blocks those
// resources globally for all callers.
func (m *ScopeManager) Revoke(
	ctx context.Context,
	resourceIDs []protocol.ResourceID,
	retire bool,
) (RevokeResult, error) {
	if m == nil || m.publisher == nil || m.lifecycle == nil || m.cache == nil || ctx == nil {
		return RevokeResult{}, fmt.Errorf("scope manager is unavailable")
	}
	canonical := canonicalResourceIDs(resourceIDs)
	if len(canonical) == 0 {
		return RevokeResult{}, fmt.Errorf("%w: at least one resource_id is required", authz.ErrInvalidRequest)
	}
	for _, id := range canonical {
		if err := id.Validate(); err != nil {
			return RevokeResult{}, fmt.Errorf("%w: %v", authz.ErrInvalidRequest, err)
		}
	}

	if m.coordinator != nil {
		clusterState, err := m.coordinator.PublishRevoke(ctx, canonical, retire, m.nowUTC())
		if err != nil {
			return RevokeResult{}, fmt.Errorf("publish cluster revocation: %w", err)
		}
		m.scopeMu.Lock()
		applyErr := m.applyClusterStateLocked(ctx, clusterState)
		m.scopeMu.Unlock()
		if applyErr != nil {
			return RevokeResult{}, fmt.Errorf("apply cluster revocation: %w", applyErr)
		}
		rev, err := m.publisher.Current(ctx)
		if err != nil {
			return RevokeResult{}, fmt.Errorf("read authorization revision: %w", err)
		}
		return RevokeResult{
			RevisionEpoch: rev.Epoch,
			CacheEpoch:    m.cache.Epoch(),
			RevokedCount:  len(canonical),
			Retired:       retire,
		}, nil
	}

	m.scopeMu.Lock()
	defer m.scopeMu.Unlock()

	current, err := m.publisher.Current(ctx)
	if err != nil {
		return RevokeResult{}, fmt.Errorf("read authorization revision: %w", err)
	}
	target := current
	target.Epoch++

	reservation, err := m.publisher.Reserve(ctx, current, target)
	if err != nil {
		return RevokeResult{}, fmt.Errorf("reserve authorization revision: %w", err)
	}
	published := false
	defer func() {
		if !published {
			m.publisher.Abort(reservation)
		}
	}()

	now := m.nowUTC()
	if retire {
		transition := authz.RevocationTransition{
			BaseRevision:       current,
			TargetRevision:     target,
			RetiredResourceIDs: canonical,
		}
		if err := m.lifecycle.Prepare(ctx, transition); err != nil {
			return RevokeResult{}, fmt.Errorf("prepare resource retirement: %w", err)
		}
		if err := m.lifecycle.Commit(ctx, transition); err != nil {
			return RevokeResult{}, fmt.Errorf("commit resource retirement: %w", err)
		}
	} else {
		for _, id := range canonical {
			if _, err := m.cache.InvalidateResource(id, now); err != nil {
				return RevokeResult{}, fmt.Errorf("invalidate resource cache: %w", err)
			}
		}
	}

	cacheResult, err := m.cache.RotateEpoch(now)
	if err != nil {
		return RevokeResult{}, fmt.Errorf("rotate cache epoch: %w", err)
	}
	if err := m.publisher.Publish(ctx, reservation); err != nil {
		return RevokeResult{}, fmt.Errorf("publish revocation revision: %w", err)
	}
	published = true
	return RevokeResult{
		RevisionEpoch: target.Epoch,
		CacheEpoch:    cacheResult.Epoch,
		RevokedCount:  len(canonical),
		Retired:       retire,
	}, nil
}

// Status returns content-free operational metadata about the active scope and epochs.
func (m *ScopeManager) Status(ctx context.Context) (ScopeStatus, error) {
	if m == nil || m.publisher == nil || m.scopeProvider == nil || ctx == nil {
		return ScopeStatus{}, fmt.Errorf("scope manager is unavailable")
	}
	if err := m.syncCluster(ctx); err != nil {
		return ScopeStatus{}, fmt.Errorf("sync cluster state: %w", err)
	}
	liveScope, liveErr := m.scopeProvider.CurrentAuthorizationScope(ctx)
	bound := m.boundScope()
	rev, err := m.publisher.Current(ctx)
	if err != nil {
		return ScopeStatus{}, fmt.Errorf("read authorization revision: %w", err)
	}
	var cacheEpoch uint64
	if m.cache != nil {
		cacheEpoch = m.cache.Epoch()
	}
	return ScopeStatus{
		TenantID:             bound.TenantID,
		KnowledgeBaseID:      bound.KnowledgeBaseID,
		ProjectionVersion:    bound.ProjectionVersion,
		AuthorizationModelID: rev.AuthorizationModelID,
		RevisionEpoch:        rev.Epoch,
		CacheEpoch:           cacheEpoch,
		Backend:              m.backendName,
		ScopeInSync:          liveErr == nil && liveScope == bound,
	}, nil
}

func (m *ScopeManager) syncCluster(ctx context.Context) error {
	if m.coordinator == nil {
		return nil
	}
	state, err := m.coordinator.Load(ctx)
	if err != nil {
		return err
	}
	m.scopeMu.RLock()
	upToDate := m.appliedRevokeEpoch == state.ClusterEpoch &&
		m.scope.TenantID == state.TenantID &&
		m.scope.KnowledgeBaseID == state.KnowledgeBaseID &&
		m.scope.ProjectionVersion == state.ProjectionVersion &&
		m.scope.ACLWatermark == state.ACLWatermark &&
		len(state.RetiredResources) == len(m.retired)
	m.scopeMu.RUnlock()
	if upToDate {
		return nil
	}

	m.scopeMu.Lock()
	defer m.scopeMu.Unlock()
	return m.applyClusterStateLocked(ctx, state)
}

func (m *ScopeManager) applyClusterStateLocked(ctx context.Context, state ClusterState) error {
	if err := state.Validate(); err != nil {
		return err
	}
	if err := ensureClusterScopeMatch(state, m.storeID, m.modelID); err != nil {
		return err
	}
	current, err := m.publisher.Current(ctx)
	if err != nil {
		return fmt.Errorf("read local authorization revision: %w", err)
	}
	if state.ClusterEpoch < current.Epoch {
		return fmt.Errorf("cluster epoch %d regressed behind local epoch %d", state.ClusterEpoch, current.Epoch)
	}

	var newRetired []protocol.ResourceID
	for _, id := range state.RetiredResources {
		if _, exists := m.retired[id]; !exists {
			newRetired = append(newRetired, id)
		}
	}
	newRetired = canonicalResourceIDs(newRetired)

	targetScope := authorized.ArtifactAuthorizationScope{
		TenantID:          state.TenantID,
		KnowledgeBaseID:   state.KnowledgeBaseID,
		ProjectionVersion: state.ProjectionVersion,
		ACLWatermark:      state.ACLWatermark,
	}

	if state.ClusterEpoch == current.Epoch {
		if len(newRetired) > 0 || state.ACLWatermark != current.ACLWatermark {
			return fmt.Errorf("cluster state diverged at epoch %d", state.ClusterEpoch)
		}
		m.scope = targetScope
		m.appliedRevokeEpoch = state.ClusterEpoch
		return nil
	}

	target := current
	target.ACLWatermark = state.ACLWatermark
	target.Epoch = state.ClusterEpoch

	reservation, err := m.publisher.Reserve(ctx, current, target)
	if err != nil {
		return fmt.Errorf("reserve cluster authorization revision: %w", err)
	}
	published := false
	defer func() {
		if !published {
			m.publisher.Abort(reservation)
		}
	}()

	if len(newRetired) > 0 {
		transition := authz.RevocationTransition{
			BaseRevision:       current,
			TargetRevision:     target,
			RetiredResourceIDs: newRetired,
		}
		if err := m.lifecycle.Prepare(ctx, transition); err != nil {
			return fmt.Errorf("prepare cluster resource retirement: %w", err)
		}
		if err := m.lifecycle.Commit(ctx, transition); err != nil {
			return fmt.Errorf("commit cluster resource retirement: %w", err)
		}
	}
	for _, batch := range state.RecentRevocations {
		if batch.Epoch <= m.appliedRevokeEpoch {
			continue
		}
		for _, id := range batch.ResourceIDs {
			if _, err := m.cache.InvalidateResource(id, batch.UpdatedAt); err != nil {
				return fmt.Errorf("invalidate cluster revoked resource: %w", err)
			}
		}
	}
	if _, err := m.cache.RotateEpoch(m.nowUTC()); err != nil {
		return fmt.Errorf("rotate cache epoch during cluster sync: %w", err)
	}
	if err := m.publisher.Publish(ctx, reservation); err != nil {
		return fmt.Errorf("publish cluster authorization revision: %w", err)
	}
	published = true
	for _, id := range newRetired {
		m.retired[id] = struct{}{}
	}
	m.scope = targetScope
	m.appliedRevokeEpoch = state.ClusterEpoch
	return nil
}

func (m *ScopeManager) boundScope() authorized.ArtifactAuthorizationScope {
	m.scopeMu.RLock()
	defer m.scopeMu.RUnlock()
	return m.scope
}

func (m *ScopeManager) nowUTC() time.Time {
	now := m.now().UTC()
	if now.IsZero() {
		return time.Now().UTC()
	}
	return now
}

func canonicalResourceIDs(resourceIDs []protocol.ResourceID) []protocol.ResourceID {
	seen := make(map[protocol.ResourceID]struct{}, len(resourceIDs))
	for _, id := range resourceIDs {
		if id != "" {
			seen[id] = struct{}{}
		}
	}
	out := make([]protocol.ResourceID, 0, len(seen))
	for id := range seen {
		out = append(out, id)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}
