package gateway

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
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
// *authorized.CatalogEvidenceLoader) to expand workspace source file paths or
// folder prefixes into serving resource IDs for revocation/retirement.
type RevocationPathResolver interface {
	ResolveRevocationTargets(ctx context.Context, sourcePaths []string) ([]protocol.ResourceID, error)
}

// RevocationSyncProvider is optionally implemented by ScopeProvider (such as
// *authorized.CatalogEvidenceLoader) so online ScopeManager replicas can
// auto-sync controlstore catalog revisions, ACL watermarks, and revocation
// batches without requiring manual /v1/admin/refresh calls.
type RevocationSyncProvider interface {
	ListRevocationsSince(ctx context.Context, afterEpoch uint64) ([]authorized.CatalogRevocationEvent, uint64, error)
}

type activeResourceChecker interface {
	ActiveResourceIDs(ctx context.Context, candidates []protocol.ResourceID) ([]protocol.ResourceID, error)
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
	AutoSyncScope        bool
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
	autoSyncScope bool
	now           func() time.Time

	scopeMu             sync.RWMutex
	scope               authorized.ArtifactAuthorizationScope
	retired             map[protocol.ResourceID]struct{}
	controlRetired      map[protocol.ResourceID]struct{}
	appliedRevokeEpoch  uint64
	appliedControlEpoch uint64
	requestSeq          atomic.Uint64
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
		storeID:             opts.StoreID,
		modelID:             opts.AuthorizationModelID,
		backendName:         opts.BackendName,
		cache:               opts.Cache,
		publisher:           publisher,
		lifecycle:           lifecycle,
		scopeProvider:       opts.ScopeProvider,
		coordinator:         opts.Coordinator,
		autoSyncScope:       opts.AutoSyncScope,
		now:                 opts.Now,
		scope:               scope,
		retired:             make(map[protocol.ResourceID]struct{}),
		controlRetired:      make(map[protocol.ResourceID]struct{}),
		appliedRevokeEpoch:  1,
		appliedControlEpoch: parseControlEpoch(scope.ACLWatermark),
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

// SyncNow reconciles this replica's bound scope, query cache epoch, and
// revocation lifecycle with the authoritative controlstore watermark when
// AutoSyncScope is enabled. ProjectionVersion-only updates (such as adding a
// brand-new document) advance in place without flushing the query cache;
// ACLWatermark changes pull revocation events, invalidate affected resources,
// rotate the query cache epoch, and publish a new AuthorizationRevision.
func (m *ScopeManager) SyncNow(ctx context.Context) error {
	if m == nil || !m.autoSyncScope {
		return nil
	}
	if m.publisher == nil || m.lifecycle == nil || m.scopeProvider == nil || m.cache == nil || ctx == nil {
		return fmt.Errorf("scope manager is unavailable")
	}
	liveScope, err := m.scopeProvider.CurrentAuthorizationScope(ctx)
	if err != nil {
		return err
	}

	m.scopeMu.RLock()
	inSync := liveScope == m.scope
	m.scopeMu.RUnlock()
	if inSync {
		return nil
	}

	m.scopeMu.Lock()
	defer m.scopeMu.Unlock()

	if liveScope == m.scope {
		return nil
	}
	if liveScope.TenantID != m.scope.TenantID || liveScope.KnowledgeBaseID != m.scope.KnowledgeBaseID {
		return fmt.Errorf("live scope %s/%s does not match bound %s/%s",
			liveScope.TenantID, liveScope.KnowledgeBaseID, m.scope.TenantID, m.scope.KnowledgeBaseID)
	}

	// Case 1: Only ProjectionVersion changed (ACLWatermark unchanged).
	// Keep existing QueryCache and revision epoch intact unless a previously
	// deleted/retired resource ID was re-created at the same path.
	if liveScope.ACLWatermark == m.scope.ACLWatermark {
		regranted, err := m.detectRegrantedControlResourcesLocked(ctx, nil)
		if err != nil {
			return err
		}
		if len(regranted) > 0 {
			current, err := m.publisher.Current(ctx)
			if err != nil {
				return fmt.Errorf("read authorization revision: %w", err)
			}
			target := current
			target.Epoch++
			reservation, err := m.publisher.Reserve(ctx, current, target)
			if err != nil {
				return fmt.Errorf("reserve regrant revision: %w", err)
			}
			published := false
			defer func() {
				if !published {
					m.publisher.Abort(reservation)
				}
			}()
			transition := authz.RevocationTransition{
				BaseRevision:       current,
				TargetRevision:     target,
				GrantedResourceIDs: regranted,
			}
			if err := m.lifecycle.Prepare(ctx, transition); err != nil {
				return fmt.Errorf("prepare regrant transition: %w", err)
			}
			if err := m.lifecycle.Commit(ctx, transition); err != nil {
				return fmt.Errorf("commit regrant transition: %w", err)
			}
			if _, err := m.cache.RotateEpoch(m.nowUTC()); err != nil {
				return fmt.Errorf("rotate cache epoch during regrant: %w", err)
			}
			if err := m.publisher.Publish(ctx, reservation); err != nil {
				return fmt.Errorf("publish regrant revision: %w", err)
			}
			published = true
			for _, id := range regranted {
				delete(m.controlRetired, id)
			}
		}
		m.scope.ProjectionVersion = liveScope.ProjectionVersion
		return nil
	}

	// Case 2: ACLWatermark changed (doc update/delete/move, ACL mutation, or revocation).
	var (
		allInvalidated      []protocol.ResourceID
		retiredCandidates   []protocol.ResourceID
		maxControlEpochSeen = parseControlEpoch(liveScope.ACLWatermark)
	)
	if revSync, ok := m.scopeProvider.(RevocationSyncProvider); ok {
		events, currentEpoch, err := revSync.ListRevocationsSince(ctx, m.appliedControlEpoch)
		if err != nil {
			return fmt.Errorf("sync controlstore revocations: %w", err)
		}
		if currentEpoch > maxControlEpochSeen {
			maxControlEpochSeen = currentEpoch
		}
		for _, ev := range events {
			if ev.Epoch > maxControlEpochSeen {
				maxControlEpochSeen = ev.Epoch
			}
			allInvalidated = append(allInvalidated, ev.ResourceIDs...)
			if ev.Retired {
				retiredCandidates = append(retiredCandidates, ev.ResourceIDs...)
			}
		}
	}
	allInvalidated = canonicalResourceIDs(allInvalidated)
	retiredCandidates = canonicalResourceIDs(retiredCandidates)

	// Exclude resources that are already active again (e.g. replica syncing across
	// delete+recreate) from permanent retirement while still invalidating cache.
	newlyRetired := retiredCandidates
	if len(retiredCandidates) > 0 {
		if checker, ok := m.scopeProvider.(activeResourceChecker); ok {
			activeNow, err := checker.ActiveResourceIDs(ctx, retiredCandidates)
			if err != nil {
				return fmt.Errorf("check active retired candidates: %w", err)
			}
			if len(activeNow) > 0 {
				activeSet := make(map[protocol.ResourceID]struct{}, len(activeNow))
				for _, id := range activeNow {
					activeSet[id] = struct{}{}
				}
				filtered := make([]protocol.ResourceID, 0, len(retiredCandidates))
				for _, id := range retiredCandidates {
					if _, active := activeSet[id]; !active {
						filtered = append(filtered, id)
					}
				}
				newlyRetired = filtered
			}
		}
	}

	retiredSet := make(map[protocol.ResourceID]struct{}, len(newlyRetired))
	for _, id := range newlyRetired {
		retiredSet[id] = struct{}{}
	}
	regranted, err := m.detectRegrantedControlResourcesLocked(ctx, retiredSet)
	if err != nil {
		return err
	}

	current, err := m.publisher.Current(ctx)
	if err != nil {
		return fmt.Errorf("read authorization revision: %w", err)
	}
	target := current
	target.ACLWatermark = liveScope.ACLWatermark
	target.Epoch++

	reservation, err := m.publisher.Reserve(ctx, current, target)
	if err != nil {
		return fmt.Errorf("reserve synced authorization revision: %w", err)
	}
	published := false
	defer func() {
		if !published {
			m.publisher.Abort(reservation)
		}
	}()

	now := m.nowUTC()
	if len(newlyRetired) > 0 || len(regranted) > 0 {
		transition := authz.RevocationTransition{
			BaseRevision:       current,
			TargetRevision:     target,
			RetiredResourceIDs: newlyRetired,
			GrantedResourceIDs: regranted,
		}
		if err := m.lifecycle.Prepare(ctx, transition); err != nil {
			return fmt.Errorf("prepare synced revocation lifecycle: %w", err)
		}
		if err := m.lifecycle.Commit(ctx, transition); err != nil {
			return fmt.Errorf("commit synced revocation lifecycle: %w", err)
		}
	}
	for _, id := range allInvalidated {
		if _, err := m.cache.InvalidateResource(id, now); err != nil {
			return fmt.Errorf("invalidate synced resource cache: %w", err)
		}
	}
	if _, err := m.cache.RotateEpoch(now); err != nil {
		return fmt.Errorf("rotate cache epoch during auto-sync: %w", err)
	}
	if err := m.publisher.Publish(ctx, reservation); err != nil {
		return fmt.Errorf("publish synced authorization revision: %w", err)
	}
	published = true

	for _, id := range newlyRetired {
		m.controlRetired[id] = struct{}{}
	}
	for _, id := range regranted {
		delete(m.controlRetired, id)
	}
	m.scope = liveScope
	if maxControlEpochSeen > m.appliedControlEpoch {
		m.appliedControlEpoch = maxControlEpochSeen
	}
	return nil
}

func (m *ScopeManager) detectRegrantedControlResourcesLocked(
	ctx context.Context,
	exclude map[protocol.ResourceID]struct{},
) ([]protocol.ResourceID, error) {
	if len(m.controlRetired) == 0 {
		return nil, nil
	}
	checker, ok := m.scopeProvider.(activeResourceChecker)
	if !ok {
		return nil, nil
	}
	candidates := make([]protocol.ResourceID, 0, len(m.controlRetired))
	for id := range m.controlRetired {
		if _, skip := exclude[id]; skip {
			continue
		}
		candidates = append(candidates, id)
	}
	if len(candidates) == 0 {
		return nil, nil
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i] < candidates[j] })
	return checker.ActiveResourceIDs(ctx, candidates)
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
	if m.autoSyncScope {
		if err := m.SyncNow(ctx); err != nil {
			return protocol.AuthorizationContext{}, authz.AuthorizationRevision{}, authorized.ErrProtectedContentUnavailable
		}
	}
	liveScope, err := m.scopeProvider.CurrentAuthorizationScope(ctx)
	if err != nil {
		return protocol.AuthorizationContext{}, authz.AuthorizationRevision{}, authorized.ErrProtectedContentUnavailable
	}
	bound := m.boundScope()
	if liveScope != bound {
		if m.autoSyncScope {
			if err := m.SyncNow(ctx); err != nil {
				return protocol.AuthorizationContext{}, authz.AuthorizationRevision{}, authorized.ErrProtectedContentUnavailable
			}
			liveScope, err = m.scopeProvider.CurrentAuthorizationScope(ctx)
			if err != nil {
				return protocol.AuthorizationContext{}, authz.AuthorizationRevision{}, authorized.ErrProtectedContentUnavailable
			}
			bound = m.boundScope()
		}
		if liveScope != bound {
			return protocol.AuthorizationContext{}, authz.AuthorizationRevision{}, authorized.ErrProtectedContentUnavailable
		}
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
	if err != nil {
		return authorized.ErrProtectedContentUnavailable
	}
	bound := m.boundScope()
	if m.autoSyncScope {
		if liveScope.TenantID != bound.TenantID ||
			liveScope.KnowledgeBaseID != bound.KnowledgeBaseID ||
			liveScope.ACLWatermark != bound.ACLWatermark {
			return authorized.ErrProtectedContentUnavailable
		}
	} else if liveScope != bound {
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
	if m.autoSyncScope {
		if err := m.SyncNow(ctx); err != nil {
			return ScopeStatus{}, fmt.Errorf("auto-sync scope: %w", err)
		}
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
	if m.autoSyncScope {
		if err := m.SyncNow(ctx); err != nil {
			return ScopeStatus{}, fmt.Errorf("auto-sync scope: %w", err)
		}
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
	var upToDate bool
	if m.autoSyncScope {
		upToDate = m.appliedRevokeEpoch == state.ClusterEpoch &&
			m.scope.TenantID == state.TenantID &&
			m.scope.KnowledgeBaseID == state.KnowledgeBaseID &&
			len(state.RetiredResources) == len(m.retired)
	} else {
		upToDate = m.appliedRevokeEpoch == state.ClusterEpoch &&
			m.scope.TenantID == state.TenantID &&
			m.scope.KnowledgeBaseID == state.KnowledgeBaseID &&
			m.scope.ProjectionVersion == state.ProjectionVersion &&
			m.scope.ACLWatermark == state.ACLWatermark &&
			len(state.RetiredResources) == len(m.retired)
	}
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

	var newRetired []protocol.ResourceID
	for _, id := range state.RetiredResources {
		if _, exists := m.retired[id]; !exists {
			newRetired = append(newRetired, id)
		}
	}
	newRetired = canonicalResourceIDs(newRetired)

	if m.autoSyncScope {
		if state.TenantID != m.scope.TenantID || state.KnowledgeBaseID != m.scope.KnowledgeBaseID {
			return fmt.Errorf("cluster scope %s/%s does not match bound %s/%s",
				state.TenantID, state.KnowledgeBaseID, m.scope.TenantID, m.scope.KnowledgeBaseID)
		}
		if state.ClusterEpoch < m.appliedRevokeEpoch {
			return fmt.Errorf("cluster epoch %d regressed behind applied cluster epoch %d", state.ClusterEpoch, m.appliedRevokeEpoch)
		}
		if state.ClusterEpoch == m.appliedRevokeEpoch {
			if len(newRetired) > 0 {
				return fmt.Errorf("cluster state diverged at epoch %d", state.ClusterEpoch)
			}
			return nil
		}
		current, err := m.publisher.Current(ctx)
		if err != nil {
			return fmt.Errorf("read local authorization revision: %w", err)
		}
		target := current
		target.Epoch++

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
		m.appliedRevokeEpoch = state.ClusterEpoch
		return nil
	}

	current, err := m.publisher.Current(ctx)
	if err != nil {
		return fmt.Errorf("read local authorization revision: %w", err)
	}
	if state.ClusterEpoch < current.Epoch {
		return fmt.Errorf("cluster epoch %d regressed behind local epoch %d", state.ClusterEpoch, current.Epoch)
	}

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

func parseControlEpoch(aclWatermark string) uint64 {
	raw, ok := strings.CutPrefix(strings.TrimSpace(aclWatermark), "acl_")
	if !ok || raw == "" {
		return 0
	}
	val, err := strconv.ParseUint(raw, 10, 64)
	if err != nil {
		return 0
	}
	return val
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
