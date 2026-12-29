//go:build !windows

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/zzqDeco/knote/internal/authz"
	"github.com/zzqDeco/knote/internal/controlstore"
	"github.com/zzqDeco/knote/internal/gateway"
	"github.com/zzqDeco/knote/internal/knowledge/authorized"
	"github.com/zzqDeco/knote/internal/knowledge/hybrid"
	"github.com/zzqDeco/knote/internal/knowledge/primitive"
	"github.com/zzqDeco/knote/internal/objectstore"
	"github.com/zzqDeco/knote/internal/telemetry"
)

const maxMountedKBs = 128

type kbRuntimeManager struct {
	mu             sync.RWMutex
	mounted        map[string]*gateway.KBRuntime
	coordinators   []gateway.StateCoordinator
	ctrlStore      controlstore.Store
	objStore       objectstore.Store
	authorizer     *authz.OpenFGAAuthorizer
	openFGA        authz.OpenFGAConfig
	storeCreated   bool
	vectorScorer   hybrid.VectorScorer
	docEmbedder    authorized.DocumentEmbedder
	recallOpts     *hybrid.RecallPluginOptions
	telemetrySink  telemetry.Sink
	backendName    string
	tenantID       string
	defaultKBID    string
	defaultOrgID   string
	bootstrapAdmin string
	readOnly       bool
	rateLimitRPM   int
	defaultCoord   gateway.StateCoordinator
}

func (m *kbRuntimeManager) DefaultKB() string {
	return m.defaultKBID
}

func (m *kbRuntimeManager) mountKB(ctx context.Context, scope controlstore.Scope, isDefault bool) (*gateway.KBRuntime, error) {
	if err := scope.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %v", gateway.ErrKBInvalidInput, err)
	}
	if scope.TenantID != m.tenantID {
		return nil, fmt.Errorf("%w: tenant %q does not match server tenant %q", gateway.ErrKBInvalidInput, scope.TenantID, m.tenantID)
	}

	m.mu.RLock()
	if existing, ok := m.mounted[scope.KnowledgeBaseID]; ok {
		m.mu.RUnlock()
		return existing, nil
	}
	m.mu.RUnlock()

	m.mu.Lock()
	defer m.mu.Unlock()
	if existing, ok := m.mounted[scope.KnowledgeBaseID]; ok {
		return existing, nil
	}
	if len(m.mounted) >= maxMountedKBs {
		return nil, fmt.Errorf("%w: mounted knowledge base limit (%d) reached", gateway.ErrKBInvalidInput, maxMountedKBs)
	}

	if m.readOnly {
		wm, err := m.ctrlStore.CurrentWatermark(ctx, scope.TenantID, scope.KnowledgeBaseID)
		if err != nil {
			if errors.Is(err, controlstore.ErrNotFound) {
				return nil, fmt.Errorf("%w: knowledge base %s", gateway.ErrKBNotFound, scope.KnowledgeBaseID)
			}
			return nil, fmt.Errorf("read knowledge base watermark %s: %w", scope.KnowledgeBaseID, err)
		}
		if scope.OrganizationID != "" && wm.Scope.OrganizationID != scope.OrganizationID {
			return nil, fmt.Errorf("%w: knowledge base %q belongs to organization %q, not %q",
				gateway.ErrKBInvalidInput, scope.KnowledgeBaseID, wm.Scope.OrganizationID, scope.OrganizationID)
		}
		scope = wm.Scope
	} else {
		if _, err := m.ctrlStore.EnsureKnowledgeBase(ctx, scope); err != nil {
			return nil, fmt.Errorf("ensure knowledge base %s: %w", scope.KnowledgeBaseID, err)
		}
		if m.bootstrapAdmin != "" {
			if err := applyBootstrapAdminGrant(ctx, m.ctrlStore, scope, m.bootstrapAdmin); err != nil {
				return nil, fmt.Errorf("apply bootstrap admin grant for %s: %w", scope.KnowledgeBaseID, err)
			}
		}
		if err := drainControlstoreOutbox(ctx, m.ctrlStore, m.openFGA.StoreID, m.openFGA.AuthorizationModelID, m.authorizer); err != nil {
			return nil, fmt.Errorf("drain initial OpenFGA outbox for %s: %w", scope.KnowledgeBaseID, err)
		}
		needReconcile := m.storeCreated
		if !needReconcile {
			var err error
			needReconcile, err = controlstore.NeedsOpenFGAReconcile(ctx, scope, m.openFGA.StoreID, m.authorizer)
			if err != nil {
				return nil, fmt.Errorf("probe OpenFGA tuple state for %s: %w", scope.KnowledgeBaseID, err)
			}
		}
		if needReconcile {
			if _, err := controlstore.ReconcileOpenFGA(
				ctx, m.ctrlStore, scope, m.openFGA.StoreID, m.openFGA.AuthorizationModelID, m.authorizer, m.authorizer, false,
			); err != nil {
				return nil, fmt.Errorf("reconcile authoritative OpenFGA tuples for %s: %w", scope.KnowledgeBaseID, err)
			}
		}
	}

	cache, err := authorized.NewQueryCache(permissionedQueryCacheSize)
	if err != nil {
		return nil, fmt.Errorf("initialize query cache for %s: %w", scope.KnowledgeBaseID, err)
	}
	catalogEngine, err := hybrid.NewCatalogEngine(hybrid.CatalogOptions{
		Store:           m.ctrlStore,
		TenantID:        scope.TenantID,
		KnowledgeBaseID: scope.KnowledgeBaseID,
		VectorScorer:    m.vectorScorer,
		RecallPlugin:    m.recallOpts,
	})
	if err != nil {
		return nil, fmt.Errorf("initialize catalog hybrid engine for %s: %w", scope.KnowledgeBaseID, err)
	}
	catalogLoader, err := authorized.NewCatalogEvidenceLoader(authorized.CatalogEvidenceLoaderOptions{
		Control:         m.ctrlStore,
		Objects:         m.objStore,
		TenantID:        scope.TenantID,
		KnowledgeBaseID: scope.KnowledgeBaseID,
	})
	if err != nil {
		return nil, fmt.Errorf("initialize catalog evidence loader for %s: %w", scope.KnowledgeBaseID, err)
	}
	docMgr, err := authorized.NewDocumentManager(authorized.DocumentManagerOptions{
		Control:              m.ctrlStore,
		Objects:              m.objStore,
		Authorizer:           m.authorizer,
		TupleWriter:          m.authorizer,
		Scope:                scope,
		StoreID:              m.openFGA.StoreID,
		AuthorizationModelID: m.openFGA.AuthorizationModelID,
		Embedder:             m.docEmbedder,
		ReadOnly:             m.readOnly,
	})
	if err != nil {
		return nil, fmt.Errorf("initialize document manager for %s: %w", scope.KnowledgeBaseID, err)
	}
	permMgr, err := authorized.NewPermissionManager(authorized.PermissionManagerOptions{
		Control:              m.ctrlStore,
		Authorizer:           m.authorizer,
		TupleWriter:          m.authorizer,
		Scope:                scope,
		StoreID:              m.openFGA.StoreID,
		AuthorizationModelID: m.openFGA.AuthorizationModelID,
		ReadOnly:             m.readOnly,
	})
	if err != nil {
		return nil, fmt.Errorf("initialize permission manager for %s: %w", scope.KnowledgeBaseID, err)
	}

	var primitiveBackend primitive.Backend = catalogEngine
	service, err := authorized.New(authorized.Options{
		Backend:                       primitiveBackend,
		Authorizer:                    m.authorizer,
		Loader:                        catalogLoader,
		Cache:                         cache,
		RetrieverVersion:                      retrieverVersionForRecall(permissionedRetrieverVersion, m.recallOpts),
		RetrieveLimit:                         12,
		EvidenceLimit:                         8,
		DisableClaimListObjects:               true,
		PreserveRequestConsistencyOnLiveGates: m.openFGA.Consistency == authz.ConsistencyMinimizeLatency,
		TraversalListObjectsThreshold:         authz.MaxBatchChecks,
		Traversal:                     productionTraversalConfig(),
		Telemetry:                     m.telemetrySink,
	})
	if err != nil {
		return nil, fmt.Errorf("initialize authorized service for %s: %w", scope.KnowledgeBaseID, err)
	}

	var coord gateway.StateCoordinator
	ownsCoord := false
	if isDefault && m.defaultCoord != nil {
		coord = m.defaultCoord
	} else {
		coord, err = loadOptionalClusterCoordinatorForKB(m.openFGA, scope.KnowledgeBaseID, isDefault)
		if err != nil {
			return nil, err
		}
		ownsCoord = coord != nil
	}
	scopeMgr, err := gateway.NewScopeManager(ctx, gateway.ScopeManagerOptions{
		StoreID:              m.openFGA.StoreID,
		AuthorizationModelID: m.openFGA.AuthorizationModelID,
		BackendName:          m.backendName,
		Cache:                cache,
		ScopeProvider:        catalogLoader,
		Coordinator:          coord,
		AutoSyncScope:        true,
	})
	if err != nil {
		if ownsCoord && coord != nil {
			_ = coord.Close()
		}
		return nil, fmt.Errorf("initialize scope manager for %s: %w", scope.KnowledgeBaseID, err)
	}

	reconciler := gateway.TupleReconcilerFunc(func(callCtx context.Context, prune bool) (gateway.ReconcileResult, error) {
		if m.readOnly {
			return gateway.ReconcileResult{}, authorized.ErrReadOnlyInstance
		}
		res, err := controlstore.ReconcileOpenFGA(
			callCtx, m.ctrlStore, scope, m.openFGA.StoreID, m.openFGA.AuthorizationModelID, m.authorizer, m.authorizer, prune,
		)
		if err != nil {
			return gateway.ReconcileResult{}, err
		}
		return gateway.ReconcileResult{
			AuthoritativeCount: res.AuthoritativeCount,
			WrittenCount:       res.WrittenCount,
			DeletedCount:       res.DeletedCount,
		}, nil
	})

	rt := &gateway.KBRuntime{
		KBID:        scope.KnowledgeBaseID,
		TenantID:    scope.TenantID,
		OrgID:       scope.OrganizationID,
		Service:     service,
		Scope:       scopeMgr,
		Documents:   docMgr,
		Permissions: permMgr,
		Reconciler:  reconciler,
	}
	m.mounted[scope.KnowledgeBaseID] = rt
	if ownsCoord && coord != nil {
		m.coordinators = append(m.coordinators, coord)
	}
	return rt, nil
}

func (m *kbRuntimeManager) ResolveKB(ctx context.Context, kbID string) (*gateway.KBRuntime, error) {
	target := strings.TrimSpace(kbID)
	if target == "" {
		target = m.defaultKBID
	}
	m.mu.RLock()
	rt, ok := m.mounted[target]
	m.mu.RUnlock()
	if ok {
		return rt, nil
	}
	wm, err := m.ctrlStore.CurrentWatermark(ctx, m.tenantID, target)
	if err != nil {
		if errors.Is(err, controlstore.ErrNotFound) {
			return nil, gateway.ErrKBNotFound
		}
		return nil, err
	}
	return m.mountKB(ctx, wm.Scope, target == m.defaultKBID)
}

func (m *kbRuntimeManager) ListVisibleKBs(ctx context.Context, principalID string) (gateway.ListKBsResult, error) {
	if err := authz.ValidateConcreteUserID(principalID); err != nil {
		return gateway.ListKBsResult{
			DefaultKB:      m.defaultKBID,
			KnowledgeBases: []gateway.KBSummary{},
		}, nil
	}
	scopes, err := m.ctrlStore.ListKnowledgeBases(ctx, m.tenantID)
	if err != nil {
		return gateway.ListKBsResult{}, err
	}
	userRef := authz.TypeUser + ":" + principalID
	var allowed []gateway.KBSummary
	const batchSize = 50
	for start := 0; start < len(scopes); start += batchSize {
		end := start + batchSize
		if end > len(scopes) {
			end = len(scopes)
		}
		items := make([]authz.BatchCheckItem, end-start)
		for i, sc := range scopes[start:end] {
			items[i] = authz.BatchCheckItem{
				CorrelationID: fmt.Sprintf("kb-%d", start+i),
				User:          userRef,
				Relation:      authz.RelationCanView,
				Object:        authz.TypeKnowledgeBase + ":" + sc.KnowledgeBaseID,
			}
		}
		decisions, err := m.authorizer.BatchCheck(ctx, authz.BatchCheckRequest{
			AuthorizationModelID: m.openFGA.AuthorizationModelID,
			Consistency:          m.openFGA.Consistency,
			Checks:               items,
		})
		if err != nil {
			return gateway.ListKBsResult{}, err
		}
		for i, dec := range decisions {
			if dec.Allowed {
				sc := scopes[start+i]
				allowed = append(allowed, gateway.KBSummary{
					KBID:      sc.KnowledgeBaseID,
					TenantID:  sc.TenantID,
					OrgID:     sc.OrganizationID,
					IsDefault: sc.KnowledgeBaseID == m.defaultKBID,
				})
			}
		}
	}
	sort.Slice(allowed, func(i, j int) bool { return allowed[i].KBID < allowed[j].KBID })
	if allowed == nil {
		allowed = []gateway.KBSummary{}
	}
	return gateway.ListKBsResult{
		DefaultKB:      m.defaultKBID,
		KnowledgeBases: allowed,
	}, nil
}

func (m *kbRuntimeManager) CreateKB(ctx context.Context, kbID, orgID string) (gateway.KBSummary, error) {
	if m.readOnly {
		return gateway.KBSummary{}, authorized.ErrReadOnlyInstance
	}
	cleanKB := strings.TrimSpace(kbID)
	cleanOrg := strings.TrimSpace(orgID)
	if cleanOrg == "" {
		cleanOrg = m.defaultOrgID
	}
	scope := controlstore.Scope{
		TenantID:        m.tenantID,
		KnowledgeBaseID: cleanKB,
		OrganizationID:  cleanOrg,
	}
	if err := scope.Validate(); err != nil {
		return gateway.KBSummary{}, fmt.Errorf("%w: %v", gateway.ErrKBInvalidInput, err)
	}
	rt, err := m.mountKB(ctx, scope, cleanKB == m.defaultKBID)
	if err != nil {
		return gateway.KBSummary{}, err
	}
	return gateway.KBSummary{
		KBID:      rt.KBID,
		TenantID:  rt.TenantID,
		OrgID:     rt.OrgID,
		IsDefault: rt.KBID == m.defaultKBID,
	}, nil
}

func (m *kbRuntimeManager) Close() error {
	m.mu.Lock()
	coords := append([]gateway.StateCoordinator(nil), m.coordinators...)
	m.coordinators = nil
	m.mu.Unlock()
	var firstErr error
	for _, c := range coords {
		if err := c.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func parseAdditionalKBSpecs(raw, defaultOrg string) ([]struct{ KBID, OrgID string }, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var specs []struct{ KBID, OrgID string }
	seen := make(map[string]struct{})
	for _, part := range strings.Split(raw, ",") {
		item := strings.TrimSpace(part)
		if item == "" {
			continue
		}
		kbPart, orgPart, hasAt := strings.Cut(item, "@")
		kbID := strings.TrimSpace(kbPart)
		orgID := strings.TrimSpace(orgPart)
		if !hasAt || orgID == "" {
			orgID = defaultOrg
		}
		if kbID == "" {
			return nil, fmt.Errorf("invalid --kbs entry %q", item)
		}
		if _, dup := seen[kbID]; dup {
			continue
		}
		seen[kbID] = struct{}{}
		specs = append(specs, struct{ KBID, OrgID string }{KBID: kbID, OrgID: orgID})
	}
	return specs, nil
}

func loadOptionalClusterCoordinatorForKB(
	openFGA authz.OpenFGAConfig,
	kbID string,
	isDefault bool,
) (gateway.StateCoordinator, error) {
	statePath := strings.TrimSpace(os.Getenv(clusterStatePathEnv))
	redisURL := strings.TrimSpace(os.Getenv(clusterRedisURLEnv))
	if statePath == "" && redisURL == "" {
		return nil, nil
	}
	syncInterval := gateway.DefaultClusterSyncInterval
	useExplicit := false
	if rawInterval := strings.TrimSpace(os.Getenv(clusterSyncIntervalEnv)); rawInterval != "" {
		parsed, err := time.ParseDuration(rawInterval)
		if err != nil || parsed < 0 {
			return nil, fmt.Errorf("%s must be a non-negative Go duration", clusterSyncIntervalEnv)
		}
		syncInterval = parsed
		useExplicit = true
	}
	if statePath != "" {
		targetPath := statePath
		if !isDefault {
			ext := filepath.Ext(statePath)
			base := strings.TrimSuffix(statePath, ext)
			if ext == "" {
				ext = ".json"
			}
			targetPath = base + "." + kbID + ext
		}
		coord, err := gateway.NewFileStateCoordinator(gateway.FileCoordinatorConfig{
			Path:                 targetPath,
			StoreID:              openFGA.StoreID,
			AuthorizationModelID: openFGA.AuthorizationModelID,
			SyncInterval:         syncInterval,
			UseExplicitInterval:  useExplicit,
		})
		if err != nil {
			return nil, fmt.Errorf("configure file cluster coordinator for %s: %w", kbID, err)
		}
		return coord, nil
	}
	prefix := strings.TrimSpace(os.Getenv(clusterKeyPrefixEnv))
	if !isDefault {
		if prefix == "" {
			prefix = gateway.DefaultClusterKeyPrefix
		}
		prefix = prefix + ":" + kbID
	}
	coord, err := gateway.NewRedisStateCoordinator(gateway.RedisCoordinatorConfig{
		URL:                  redisURL,
		StoreID:              openFGA.StoreID,
		AuthorizationModelID: openFGA.AuthorizationModelID,
		KeyPrefix:            prefix,
		SyncInterval:         syncInterval,
		UseExplicitInterval:  useExplicit,
	})
	if err != nil {
		return nil, fmt.Errorf("configure redis cluster coordinator for %s: %w", kbID, err)
	}
	return coord, nil
}
