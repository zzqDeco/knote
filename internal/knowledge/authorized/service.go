package authorized

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/zzqDeco/knote/internal/authz"
	"github.com/zzqDeco/knote/internal/knowledge/primitive"
	"github.com/zzqDeco/knote/internal/protocol"
	"github.com/zzqDeco/knote/internal/telemetry"
)

var (
	errNoEvidence                   = errors.New("authorized query found no evidence")
	errIncompleteCandidateDiscovery = errors.New("authorized candidate discovery exceeded its hard limit")
)

const (
	defaultRetrieveLimit         = 20
	defaultEvidenceLimit         = 8
	maxPrimitiveLimit            = 100
	defaultMaxDiscoveryResources = primitive.MaxRetrieveAllowedResources
	defaultEvidenceCacheTTL      = 15 * time.Second
	maxSupportingChunksPerItem   = 2
	maxSupportingChunksTotal     = 16
)

type EvidenceLoader interface {
	Load(context.Context, []protocol.ResourceHandle) ([]protocol.EvidenceItem, error)
}

type Options struct {
	Backend                    primitive.Backend
	Authorizer                 authz.BatchChecker
	Loader                     EvidenceLoader
	Cache                      *QueryCache
	Traversal                  TraversalConfig
	RetrieverVersion           string
	RetrieveLimit              int
	EvidenceLimit              int
	ExpandLimit                int
	MaxDiscoveryResources      int
	EvidenceCacheTTL           time.Duration
	DisableListObjectsPushdown    bool
	// DisableClaimListObjects excludes authz.TypeClaim from StreamedListObjects
	// pushdown so multi-branch claim intersections stay on bounded BatchCheck
	// while document and entity continue using O(authorized) StreamedListObjects.
	DisableClaimListObjects bool
	// PreserveRequestConsistencyOnLiveGates honors authorization.Consistency
	// (e.g., minimize_latency with OpenFGA cache-controller invalidation and
	// ScopeManager epoch rotation) on QueryCache revalidation and OpenCitation
	// checks instead of overriding them to higher_consistency.
	PreserveRequestConsistencyOnLiveGates bool
	ListObjectsThreshold                  int
	// TraversalListObjectsThreshold enables OpenFGA StreamedListObjects pushdown
	// during Claim traversal, final evidence gating, and cache revalidation when
	// > 0 and unique objects of an eligible type (document, entity, claim) meet
	// or exceed this threshold. Zero (default) preserves BatchCheck-only traversal.
	TraversalListObjectsThreshold int
	Now                           func() time.Time
	Telemetry                     telemetry.Sink
}

type Service struct {
	backend                       primitive.Backend
	authorizer                    authz.BatchChecker
	loader                        EvidenceLoader
	cache                         *QueryCache
	retrieverVersion              string
	retrieveLimit                 int
	evidenceLimit                 int
	maxDiscoveryResources         int
	evidenceCacheTTL              time.Duration
	disableListObjectsPushdown            bool
	disableClaimListObjects               bool
	preserveRequestConsistencyOnLiveGates bool
	listObjectsThreshold                  int
	traversalListObjectsThreshold int
	traversal                     traversalConfig
	traversalDigest               traversalPlanDigest
	now                           func() time.Time
	telemetry                     telemetry.Sink
}

// EvidenceResult is the Evidence-First output returned to external Agents
// (MCP clients or HTTP gateways) without invoking inner answer generation.
type EvidenceResult struct {
	Evidence  protocol.EvidencePackage
	Paths     []primitive.GeneratePath
	Traversal *TraversalReport
}

type resolvedAuthorizedEvidence struct {
	items          []protocol.EvidenceItem
	supporting     []protocol.EvidenceItem
	traversalPaths []traversalPath
	traversalPlan  traversalPlanDigest
	checked        checkedEvidence
}

func New(options Options) (*Service, error) {
	if options.Backend == nil {
		return nil, fmt.Errorf("authorized retrieval requires a primitive backend")
	}
	if options.Authorizer == nil {
		return nil, fmt.Errorf("authorized retrieval requires an authorizer")
	}
	if options.Loader == nil {
		return nil, fmt.Errorf("authorized retrieval requires an evidence loader")
	}
	if options.Cache != nil {
		if !options.Cache.initialized() {
			return nil, fmt.Errorf("authorized query cache is not initialized")
		}
		if err := validateTextToken("retriever_version", options.RetrieverVersion); err != nil {
			return nil, fmt.Errorf("authorized query cache: %w", err)
		}
	}
	if options.RetrieveLimit == 0 {
		options.RetrieveLimit = defaultRetrieveLimit
	}
	if options.EvidenceLimit == 0 {
		options.EvidenceLimit = defaultEvidenceLimit
	}
	if err := validateLimit("retrieve_limit", options.RetrieveLimit, false); err != nil {
		return nil, err
	}
	if err := validateLimit("evidence_limit", options.EvidenceLimit, false); err != nil {
		return nil, err
	}
	if options.ExpandLimit != 0 {
		return nil, fmt.Errorf("legacy untyped expand_limit is not supported; configure a typed traversal plan")
	}
	maxDiscovery := options.MaxDiscoveryResources
	if maxDiscovery == 0 {
		maxDiscovery = defaultMaxDiscoveryResources
	}
	if maxDiscovery < 1 || maxDiscovery > primitive.MaxRetrieveAllowedResources {
		return nil, fmt.Errorf("max_discovery_resources must be between 1 and %d", primitive.MaxRetrieveAllowedResources)
	}
	if options.ListObjectsThreshold < 0 {
		return nil, fmt.Errorf("list_objects_threshold must be non-negative")
	}
	if options.TraversalListObjectsThreshold < 0 {
		return nil, fmt.Errorf("traversal_list_objects_threshold must be non-negative")
	}
	listObjectsThreshold := options.ListObjectsThreshold
	if listObjectsThreshold == 0 {
		listObjectsThreshold = authz.MaxBatchChecks
	}
	traversal, traversalDigest, err := normalizeTraversalConfig(options.Traversal)
	if err != nil {
		return nil, err
	}
	if options.Now == nil {
		options.Now = time.Now
	}
	if options.Telemetry == nil {
		options.Telemetry = telemetry.NopSink{}
	}
	evidenceCacheTTL := options.EvidenceCacheTTL
	if options.Cache != nil && evidenceCacheTTL == 0 {
		evidenceCacheTTL = defaultEvidenceCacheTTL
	}
	return &Service{
		backend: options.Backend, authorizer: options.Authorizer, loader: options.Loader, cache: options.Cache,
		retrieverVersion: options.RetrieverVersion,
		retrieveLimit: options.RetrieveLimit, evidenceLimit: options.EvidenceLimit,
		maxDiscoveryResources:      maxDiscovery,
		evidenceCacheTTL:              evidenceCacheTTL,
		disableListObjectsPushdown:            options.DisableListObjectsPushdown,
		disableClaimListObjects:               options.DisableClaimListObjects,
		preserveRequestConsistencyOnLiveGates: options.PreserveRequestConsistencyOnLiveGates,
		listObjectsThreshold:                  listObjectsThreshold,
		traversalListObjectsThreshold: options.TraversalListObjectsThreshold,
		traversal:                     traversal, traversalDigest: traversalDigest,
		now: options.Now, telemetry: options.Telemetry,
	}, nil
}

// RetrieveEvidence executes the fail-closed discovery, pre-ranking
// authorization, scoped retrieval, optional bounded Claim traversal, exact
// verified bundle loading, and final live OpenFGA gate, returning the
// digest-verified EvidencePackage without invoking inner answer generation.
func (s *Service) RetrieveEvidence(ctx context.Context, request protocol.QueryRequest) (result EvidenceResult, err error) {
	if ctx == nil {
		return EvidenceResult{}, fmt.Errorf("authorized query requires a context")
	}
	if err := request.Validate(); err != nil {
		return EvidenceResult{}, fmt.Errorf("authorized query: %w", err)
	}
	queryContext := withRequestBlobMemo(ctx)
	var budget *traversalBudget
	if s.traversal.enabled {
		var cancel context.CancelFunc
		budget, queryContext, cancel = newTraversalBudget(queryContext, s.traversal.limits, s.now)
		defer cancel()
		defer func() {
			report := budget.report()
			result.Traversal = &report
			_ = s.telemetry.Emit(ctx, traversalTelemetryRecord(report, result.Evidence, err))
		}()
		if err := budget.check(); err != nil {
			return EvidenceResult{}, err
		}
	}
	cacheEpoch := s.cache.currentEpoch()
	effectiveRetrieve := s.effectiveRetrieveLimit(request.TopK)
	effectiveLimit := s.effectiveEvidenceLimit(request.TopK)
	useEvidenceCache := s.cache != nil && s.evidenceCacheTTL > 0
	var cacheKey queryCacheKey
	if useEvidenceCache {
		cacheKey = newQueryCacheKey(
			request, s.retrieverVersion,
			effectiveRetrieve, effectiveLimit,
			s.traversalDigest,
		)
		if snapshot, ok := s.cache.getEvidence(cacheKey, s.now().UTC()); ok {
			rebound, bindings, revalErr := s.revalidateCachedEvidence(queryContext, request, snapshot.result, budget)
			resourceIDs := evidenceResourceIDs(bindings.handles, bindings.boundaries)
			if revalErr != nil {
				if isAbortOrBudgetError(revalErr) {
					return EvidenceResult{}, revalErr
				}
				if s.cache.containsInvalidatedSince(cacheEpoch, resourceIDs) {
					s.cache.deleteEvidenceIfRevision(cacheKey, snapshot.revision)
					return EvidenceResult{}, ErrProtectedContentUnavailable
				}
				s.cache.deleteEvidenceIfRevision(cacheKey, snapshot.revision)
				if budget != nil {
					clear(budget.resources)
					budget.clearPreLoadListSets()
				}
			} else if s.cache.containsInvalidatedSince(cacheEpoch, resourceIDs) {
				s.cache.deleteEvidenceIfRevision(cacheKey, snapshot.revision)
				return EvidenceResult{}, ErrProtectedContentUnavailable
			} else if s.cache.containsEvidenceRevision(cacheKey, snapshot.revision) {
				if budget != nil {
					budget.setSelectedPaths(len(rebound.Evidence.Items))
					budget.setCompletePaths(len(rebound.Evidence.Items))
				}
				return rebound, nil
			} else {
				s.cache.deleteEvidenceIfRevision(cacheKey, snapshot.revision)
				if budget != nil {
					clear(budget.resources)
					budget.clearPreLoadListSets()
				}
			}
		}
	}
	resolved, err := s.resolveAuthorizedEvidence(queryContext, request, budget)
	if err != nil {
		return EvidenceResult{}, err
	}
	checkedAt := s.now().UTC()
	if checkedAt.IsZero() {
		return EvidenceResult{}, fmt.Errorf("authorized query final evidence check returned a zero timestamp")
	}
	evidencePackage, err := buildEvidencePackageWithSupporting(
		request.Authorization, resolved.items, resolved.supporting, resolved.checked, checkedAt,
	)
	if err != nil {
		return EvidenceResult{}, fmt.Errorf("authorized query evidence package: %w", err)
	}
	var paths []primitive.GeneratePath
	if s.traversal.enabled {
		paths, err = generateTraversalPaths(resolved.traversalPaths)
		if err != nil || len(paths) != len(resolved.items) {
			return EvidenceResult{}, errInvalidTraversalResponse
		}
	}
	if s.cache != nil && s.cache.containsInvalidatedSince(cacheEpoch, evidenceResourceIDs(resolved.checked.handles, resolved.checked.boundaries)) {
		return EvidenceResult{}, ErrProtectedContentUnavailable
	}
	result = EvidenceResult{Evidence: evidencePackage, Paths: paths}
	if useEvidenceCache && !s.cache.putEvidenceAtEpochAt(cacheEpoch, cacheKey, result, checkedAt, s.evidenceCacheTTL) {
		return EvidenceResult{}, ErrProtectedContentUnavailable
	}
	return result, nil
}

// ResourcePathMatcher is an optional EvidenceLoader extension used to narrow
// already-authorized resource handles by a normalized workspace path prefix
// before relevance ranking.
type ResourcePathMatcher interface {
	FilterHandlesByPathPrefix(ctx context.Context, handles []protocol.ResourceHandle, normalizedPrefix string) ([]protocol.ResourceHandle, error)
}

// SupportingChunkRanker is an optional EvidenceLoader extension used to rank
// already-authorized candidate supporting chunk handles by lexical relevance
// to the query before capping supporting evidence per item.
type SupportingChunkRanker interface {
	RankSupportingChunks(ctx context.Context, query string, handles []protocol.ResourceHandle) []protocol.ResourceHandle
}

func (s *Service) effectiveEvidenceLimit(topK int) int {
	if topK <= 0 {
		return s.evidenceLimit
	}
	if topK > maxPrimitiveLimit {
		return maxPrimitiveLimit
	}
	return topK
}

func (s *Service) effectiveRetrieveLimit(topK int) int {
	limit := s.retrieveLimit
	if topK > limit {
		limit = topK
		if s.traversal.enabled && s.traversal.limits.MaxFrontierWidth > 0 && limit > s.traversal.limits.MaxFrontierWidth {
			limit = s.traversal.limits.MaxFrontierWidth
		}
	}
	if limit > maxPrimitiveLimit {
		limit = maxPrimitiveLimit
	}
	return limit
}

func (s *Service) resolveAuthorizedEvidence(
	queryContext context.Context,
	request protocol.QueryRequest,
	budget *traversalBudget,
) (resolvedAuthorizedEvidence, error) {
	authorization := request.Authorization
	effectiveLimit := s.effectiveEvidenceLimit(request.TopK)
	pathPrefix, err := protocol.NormalizeQueryPathPrefix(request.PathPrefix)
	if err != nil {
		return resolvedAuthorizedEvidence{}, fmt.Errorf("authorized query path_prefix: %w", err)
	}
	retrieveLimit := s.effectiveRetrieveLimit(request.TopK)
	retrieved, usedPushdown, err := s.tryRetrievePreAuthorized(
		queryContext, authorization, request.Question, pathPrefix, retrieveLimit, budget,
	)
	if err != nil {
		return resolvedAuthorizedEvidence{}, err
	}
	if !usedPushdown {
		allowedResources, err := s.discoverAuthorizedResources(queryContext, authorization, budget)
		if err != nil {
			return resolvedAuthorizedEvidence{}, err
		}
		if pathPrefix != "" {
			if matcher, ok := s.loader.(ResourcePathMatcher); ok {
				allowedResources, err = matcher.FilterHandlesByPathPrefix(queryContext, allowedResources, pathPrefix)
				if err != nil {
					if budget != nil {
						return resolvedAuthorizedEvidence{}, traversalExternalCallError(budget, err)
					}
					return resolvedAuthorizedEvidence{}, fmt.Errorf("authorized query path filter: %w", err)
				}
				if len(allowedResources) == 0 {
					return resolvedAuthorizedEvidence{}, errNoEvidence
				}
			}
		}
		retrieveRequest := primitive.RetrieveRequest{
			Authorization:    authorization,
			Query:            request.Question,
			AllowedResources: allowedResources,
			Limit:            retrieveLimit,
		}
		retrieved, err = s.backend.Retrieve(queryContext, retrieveRequest)
		if err != nil {
			if budget != nil {
				return resolvedAuthorizedEvidence{}, traversalExternalCallError(budget, err)
			}
			return resolvedAuthorizedEvidence{}, fmt.Errorf("authorized query retrieve: %w", err)
		}
		if budget != nil {
			if err := budget.check(); err != nil {
				return resolvedAuthorizedEvidence{}, err
			}
		}
		if err := retrieved.ValidateFor(retrieveRequest); err != nil {
			if budget != nil {
				return resolvedAuthorizedEvidence{}, errInvalidTraversalResponse
			}
			return resolvedAuthorizedEvidence{}, fmt.Errorf("authorized query retrieve result: %w", err)
		}
	}
	if len(retrieved.Candidates) == 0 {
		return resolvedAuthorizedEvidence{}, errNoEvidence
	}

	var selected []primitive.CandidateHandle
	var traversalPaths []traversalPath
	var traversalGroups []traversalTerminalGroup
	var traversalPlan traversalPlanDigest
	if s.traversal.enabled {
		execution, err := s.executeTraversal(queryContext, authorization, retrieved.Candidates, budget)
		if err != nil {
			return resolvedAuthorizedEvidence{}, err
		}
		traversalPlan = execution.planDigest
		traversalGroups = execution.terminalGroups()
		if pathPrefix != "" && len(traversalGroups) > 0 {
			if matcher, ok := s.loader.(ResourcePathMatcher); ok {
				groupHandles := make([]protocol.ResourceHandle, len(traversalGroups))
				for i, g := range traversalGroups {
					groupHandles[i] = g.candidate.Resource
				}
				matched, err := matcher.FilterHandlesByPathPrefix(queryContext, groupHandles, pathPrefix)
				if err != nil {
					if budget != nil {
						return resolvedAuthorizedEvidence{}, traversalExternalCallError(budget, err)
					}
					return resolvedAuthorizedEvidence{}, fmt.Errorf("authorized query path filter: %w", err)
				}
				if len(matched) == 0 {
					return resolvedAuthorizedEvidence{}, errNoEvidence
				}
				matchedSet := make(map[protocol.ResourceID]struct{}, len(matched))
				for _, h := range matched {
					matchedSet[h.ResourceID] = struct{}{}
				}
				filteredGroups := make([]traversalTerminalGroup, 0, len(matched))
				for _, g := range traversalGroups {
					if _, ok := matchedSet[g.candidate.Resource.ResourceID]; ok {
						filteredGroups = append(filteredGroups, g)
					}
				}
				traversalGroups = filteredGroups
			}
		}
		selected = traversalGroupCandidates(traversalGroups)
	} else {
		// Discovery authorized every exact resource before the provider ranked
		// it, and RetrieveResult.ValidateFor proved the provider stayed inside
		// that scope. The final evidence check below remains the live revocation
		// gate immediately before evidence return.
		candidateLimit := effectiveLimit
		if pathPrefix != "" && len(retrieved.Candidates) > candidateLimit {
			candidateLimit = len(retrieved.Candidates)
		}
		selected = appendCandidates(nil, retrieved.Candidates, candidateLimit)
	}
	if len(selected) == 0 {
		return resolvedAuthorizedEvidence{}, errNoEvidence
	}

	handles := make([]protocol.ResourceHandle, len(selected))
	for index, candidate := range selected {
		handles[index] = candidate.Resource
	}
	if budget != nil {
		if err := budget.check(); err != nil {
			return resolvedAuthorizedEvidence{}, err
		}
	}
	items, err := s.loadExact(queryContext, authorization, handles)
	if err != nil {
		if budget != nil {
			return resolvedAuthorizedEvidence{}, traversalExternalCallError(budget, err)
		}
		return resolvedAuthorizedEvidence{}, fmt.Errorf("authorized query load evidence: %w", err)
	}
	if budget != nil {
		if err := budget.check(); err != nil {
			return resolvedAuthorizedEvidence{}, err
		}
	}
	var checked checkedEvidence
	if s.traversal.enabled {
		items, traversalPaths, checked, err = s.finalizeTraversalEvidence(
			queryContext, authorization, items, traversalGroups, effectiveLimit, pathPrefix, budget,
		)
		if err == nil {
			budget.setCompletePaths(len(items))
		}
	} else {
		items, checked, err = s.checkEvidenceWithScope(queryContext, authorization, "f", items, effectiveLimit, pathPrefix)
	}
	if err != nil {
		if errors.Is(err, errNoEvidence) {
			return resolvedAuthorizedEvidence{}, errNoEvidence
		}
		return resolvedAuthorizedEvidence{}, fmt.Errorf("authorized query final evidence check: %w", err)
	}
	supporting, err := s.resolveSupportingEvidence(
		queryContext, authorization, request.Question, items, traversalPaths, checked, budget,
	)
	if err != nil {
		return resolvedAuthorizedEvidence{}, err
	}
	items, checked = compactAuthorizedEvidence(items, supporting, traversalPaths, checked)
	return resolvedAuthorizedEvidence{
		items:          items,
		supporting:     supporting,
		traversalPaths: traversalPaths,
		traversalPlan:  traversalPlan,
		checked:        checked,
	}, nil
}

func (s *Service) resolveSupportingEvidence(
	ctx context.Context,
	authorization protocol.AuthorizationContext,
	question string,
	items []protocol.EvidenceItem,
	traversalPaths []traversalPath,
	checked checkedEvidence,
	budget *traversalBudget,
) ([]protocol.EvidenceItem, error) {
	if len(items) == 0 {
		return nil, nil
	}
	itemByID := make(map[protocol.ResourceID]protocol.EvidenceItem, len(items))
	for _, item := range items {
		itemByID[item.Resource.ResourceID] = item
	}
	allowedDecisions := make(map[protocol.ResourceID]protocol.ResourceHandle, len(checked.handles))
	for _, handle := range checked.handles {
		if decision, ok := checked.objects[handle.AuthorizationID]; ok && decision.allowed {
			allowedDecisions[handle.ResourceID] = handle
		}
	}

	maxTotal := maxSupportingChunksTotal
	if scaled := len(items) * 2; scaled > maxTotal {
		maxTotal = scaled
	}
	if maxTotal > maxPrimitiveLimit*2 {
		maxTotal = maxPrimitiveLimit * 2
	}
	chunkHandles := make([]protocol.ResourceHandle, 0)
	seenChunks := make(map[protocol.ResourceID]struct{})
	for index, item := range items {
		if item.Resource.Type == protocol.ResourceChunk {
			continue
		}
		itemChunks, err := extractAuthorizedItemChunkHandles(item, itemByID, allowedDecisions)
		if err != nil {
			return nil, err
		}
		if len(itemChunks) == 0 {
			continue
		}
		if len(itemChunks) > 1 && index < len(traversalPaths) && len(traversalPaths[index].resources) > 1 {
			seed := traversalPaths[index].resources[0]
			itemChunks, err = s.narrowSupportingChunksBySeed(
				ctx, authorization, seed, item.Resource.ResourceID, itemChunks, itemByID, budget,
			)
			if err != nil {
				return nil, err
			}
		}
		if len(itemChunks) > 1 {
			if ranker, ok := s.loader.(SupportingChunkRanker); ok {
				itemChunks = ranker.RankSupportingChunks(ctx, question, itemChunks)
			}
		}
		perItemAdded := 0
		for _, handle := range itemChunks {
			if perItemAdded >= maxSupportingChunksPerItem || len(chunkHandles) >= maxTotal {
				break
			}
			if _, exists := seenChunks[handle.ResourceID]; exists {
				continue
			}
			seenChunks[handle.ResourceID] = struct{}{}
			chunkHandles = append(chunkHandles, handle)
			perItemAdded++
		}
		if len(chunkHandles) >= maxTotal {
			break
		}
	}
	if len(chunkHandles) == 0 {
		return nil, nil
	}
	if budget != nil {
		if err := budget.check(); err != nil {
			return nil, err
		}
	}
	supporting, err := s.loadExact(ctx, authorization, chunkHandles)
	if err != nil {
		if budget != nil {
			return nil, traversalExternalCallError(budget, err)
		}
		return nil, fmt.Errorf("authorized query load supporting evidence: %w", err)
	}
	if err := validateLoadedSupportingItems(supporting, allowedDecisions); err != nil {
		return nil, err
	}
	return supporting, nil
}

func compactAuthorizedEvidence(
	items []protocol.EvidenceItem,
	supporting []protocol.EvidenceItem,
	traversalPaths []traversalPath,
	checked checkedEvidence,
) ([]protocol.EvidenceItem, checkedEvidence) {
	if len(items) == 0 {
		return items, checked
	}
	selectedChunks := make(map[protocol.ResourceID]struct{}, len(supporting))
	for _, sup := range supporting {
		selectedChunks[sup.Resource.ResourceID] = struct{}{}
	}

	compactedItems := make([]protocol.EvidenceItem, len(items))
	for i, item := range items {
		compacted := item
		if item.Derivation == protocol.DerivationAnySupport && len(item.Supports) > 1 && allSingleChunkSupports(item.Supports) {
			kept := make([]protocol.ProvenanceSupport, 0, len(selectedChunks))
			for _, sup := range item.Supports {
				if _, ok := selectedChunks[sup.Evidence[0].ResourceID]; ok {
					kept = append(kept, sup)
				}
			}
			if len(kept) == 0 {
				kept = []protocol.ProvenanceSupport{item.Supports[0]}
			}
			compacted.Supports = kept
		}
		compactedItems[i] = compacted
	}

	needed := make(map[protocol.ResourceID]struct{}, len(compactedItems)*4+len(supporting)*2)
	addHandle := func(h protocol.ResourceHandle) {
		needed[h.ResourceID] = struct{}{}
		needed[h.AuthorizationResourceID] = struct{}{}
		if b, ok := checked.boundaries[h.ResourceID]; ok {
			needed[b.ResourceID] = struct{}{}
		}
	}
	addItem := func(item protocol.EvidenceItem) {
		addHandle(item.Resource)
		for _, sup := range item.Supports {
			addHandle(sup.Resource)
			for _, ev := range sup.Evidence {
				addHandle(ev)
			}
		}
	}
	for _, item := range compactedItems {
		addItem(item)
	}
	for _, supItem := range supporting {
		addItem(supItem)
	}
	for _, path := range traversalPaths {
		for _, res := range path.resources {
			addHandle(res)
		}
	}

	compactedHandles := make([]protocol.ResourceHandle, 0, len(needed))
	compactedBoundaries := make(map[protocol.ResourceID]protocol.ResourceHandle, len(needed))
	for _, h := range checked.handles {
		if _, ok := needed[h.ResourceID]; !ok {
			continue
		}
		compactedHandles = append(compactedHandles, h)
		if b, ok := checked.boundaries[h.ResourceID]; ok {
			compactedBoundaries[h.ResourceID] = b
		}
	}
	checked.handles = compactedHandles
	checked.boundaries = compactedBoundaries
	return compactedItems, checked
}

func allSingleChunkSupports(supports []protocol.ProvenanceSupport) bool {
	if len(supports) == 0 {
		return false
	}
	for _, sup := range supports {
		if len(sup.Evidence) != 1 || sup.Evidence[0].Type != protocol.ResourceChunk {
			return false
		}
	}
	return true
}

func extractAuthorizedItemChunkHandles(
	item protocol.EvidenceItem,
	itemByID map[protocol.ResourceID]protocol.EvidenceItem,
	allowedDecisions map[protocol.ResourceID]protocol.ResourceHandle,
) ([]protocol.ResourceHandle, error) {
	chunks := make([]protocol.ResourceHandle, 0)
	seen := make(map[protocol.ResourceID]struct{})
	for _, support := range item.Supports {
		for _, evidence := range support.Evidence {
			if evidence.Type != protocol.ResourceChunk {
				continue
			}
			if _, inItems := itemByID[evidence.ResourceID]; inItems {
				continue
			}
			if _, dup := seen[evidence.ResourceID]; dup {
				continue
			}
			allowed, ok := allowedDecisions[evidence.ResourceID]
			if !ok || allowed != evidence {
				return nil, fmt.Errorf("supporting chunk %s is not authorized", evidence.ResourceID)
			}
			seen[evidence.ResourceID] = struct{}{}
			chunks = append(chunks, evidence)
		}
	}
	return chunks, nil
}

func (s *Service) narrowSupportingChunksBySeed(
	ctx context.Context,
	authorization protocol.AuthorizationContext,
	seed protocol.ResourceHandle,
	terminalID protocol.ResourceID,
	itemChunks []protocol.ResourceHandle,
	itemByID map[protocol.ResourceID]protocol.EvidenceItem,
	budget *traversalBudget,
) ([]protocol.ResourceHandle, error) {
	if seed.ResourceID == terminalID || seed.Type != protocol.ResourceEntity {
		return itemChunks, nil
	}
	seedItem, ok := itemByID[seed.ResourceID]
	if !ok {
		if budget != nil {
			if err := budget.check(); err != nil {
				return nil, err
			}
		}
		loadedSeed, err := s.loadExact(ctx, authorization, []protocol.ResourceHandle{seed})
		if err != nil {
			if budget != nil {
				return nil, traversalExternalCallError(budget, err)
			}
			return nil, fmt.Errorf("authorized query load traversal seed: %w", err)
		}
		seedItem = loadedSeed[0]
		itemByID[seed.ResourceID] = seedItem
	}
	seedChunkIDs := make(map[protocol.ResourceID]struct{})
	for _, support := range seedItem.Supports {
		for _, evidence := range support.Evidence {
			if evidence.Type == protocol.ResourceChunk {
				seedChunkIDs[evidence.ResourceID] = struct{}{}
			}
		}
	}
	if len(seedChunkIDs) == 0 {
		return itemChunks, nil
	}
	narrowed := make([]protocol.ResourceHandle, 0, len(itemChunks))
	for _, handle := range itemChunks {
		if _, match := seedChunkIDs[handle.ResourceID]; match {
			narrowed = append(narrowed, handle)
		}
	}
	if len(narrowed) == 0 {
		return itemChunks, nil
	}
	return narrowed, nil
}

func validateLoadedSupportingItems(
	supporting []protocol.EvidenceItem,
	allowedDecisions map[protocol.ResourceID]protocol.ResourceHandle,
) error {
	for _, chunkItem := range supporting {
		if chunkItem.Resource.Type != protocol.ResourceChunk {
			return fmt.Errorf("supporting resource %s must have type %q", chunkItem.Resource.ResourceID, protocol.ResourceChunk)
		}
		allowedChunk, ok := allowedDecisions[chunkItem.Resource.ResourceID]
		if !ok || allowedChunk != chunkItem.Resource {
			return fmt.Errorf("supporting chunk %s is not authorized", chunkItem.Resource.ResourceID)
		}
		for _, support := range chunkItem.Supports {
			allowedSup, ok := allowedDecisions[support.Resource.ResourceID]
			if !ok || allowedSup != support.Resource {
				return fmt.Errorf("supporting chunk %s support %s is not authorized", chunkItem.Resource.ResourceID, support.Resource.ResourceID)
			}
			for _, ev := range support.Evidence {
				allowedEv, ok := allowedDecisions[ev.ResourceID]
				if !ok || allowedEv != ev {
					return fmt.Errorf("supporting chunk %s evidence %s is not authorized", chunkItem.Resource.ResourceID, ev.ResourceID)
				}
			}
		}
	}
	return nil
}

func (s *Service) tryRetrievePreAuthorized(
	ctx context.Context,
	authorization protocol.AuthorizationContext,
	question string,
	pathPrefix string,
	retrieveLimit int,
	budget *traversalBudget,
) (primitive.RetrieveResult, bool, error) {
	if s.disableListObjectsPushdown {
		return primitive.RetrieveResult{}, false, nil
	}
	preRetriever, ok := s.backend.(primitive.PreAuthorizedRetriever)
	if !ok {
		return primitive.RetrieveResult{}, false, nil
	}
	lister, ok := s.authorizer.(authz.ObjectLister)
	if !ok {
		return primitive.RetrieveResult{}, false, nil
	}
	if pathPrefix != "" {
		if _, hasMatcher := s.loader.(ResourcePathMatcher); !hasMatcher {
			return primitive.RetrieveResult{}, false, nil
		}
	}

	resourceTypes := []protocol.ResourceType{
		protocol.ResourceChunk,
		protocol.ResourceClaim,
		protocol.ResourceDocument,
		protocol.ResourceEntity,
	}
	objTypes := []string{
		authz.TypeClaim,
		authz.TypeDocument,
		authz.TypeEntity,
	}
	if s.traversal.enabled {
		resourceTypes = []protocol.ResourceType{protocol.ResourceEntity}
		objTypes = []string{authz.TypeEntity}
	} else if s.disableClaimListObjects {
		// Non-traversal mode includes ResourceClaim; fall back to Discover +
		// partitionDiscoveryByObjectType so claims stay on bounded BatchCheck.
		return primitive.RetrieveResult{}, false, nil
	}

	if budget != nil {
		if err := budget.check(); err != nil {
			return primitive.RetrieveResult{}, false, err
		}
	}
	activeCount, err := preRetriever.ActiveResourceCountForTypes(ctx, authorization, resourceTypes)
	if err != nil {
		// Fall back to Discover so existing error mapping/validation remains exact.
		return primitive.RetrieveResult{}, false, nil
	}
	if activeCount == 0 {
		return primitive.RetrieveResult{}, true, errNoEvidence
	}
	if activeCount <= s.listObjectsThreshold {
		// Small KBs stay on BatchCheck below the ListObjects threshold.
		return primitive.RetrieveResult{}, false, nil
	}

	consistency, err := canonicalConsistency(authorization.Consistency)
	if err != nil {
		if budget != nil {
			return primitive.RetrieveResult{}, false, errInvalidTraversalResponse
		}
		return primitive.RetrieveResult{}, false, fmt.Errorf("authorized query discovery consistency: %w", err)
	}

	allowedAuthzIDs := make(map[string]struct{})
	perTypeAllowed := make(map[string]map[string]struct{}, len(objTypes))
	for _, objType := range objTypes {
		var startedAt time.Time
		if budget != nil {
			if err := budget.reserveBatchCheck(); err != nil {
				return primitive.RetrieveResult{}, false, err
			}
			startedAt = budget.now().UTC()
		}
		listed, callErr := lister.ListObjects(ctx, authz.ListObjectsRequest{
			User:                 "user:" + authorization.PrincipalID,
			Relation:             authz.RelationCanView,
			Type:                 objType,
			AuthorizationModelID: authorization.AuthorizationModelID,
			Consistency:          consistency,
			MaxObjects:           authz.DefaultMaxListObjects,
		})
		if budget != nil {
			budget.recordBatchCheckLatency(startedAt)
			if err := budget.check(); err != nil {
				return primitive.RetrieveResult{}, false, err
			}
		}
		if errors.Is(callErr, authz.ErrUnsupported) || (callErr == nil && listed.Truncated) {
			return primitive.RetrieveResult{}, false, nil
		}
		if callErr != nil {
			if budget != nil {
				if errors.Is(callErr, authz.ErrInvalidRequest) || errors.Is(callErr, authz.ErrModelMismatch) {
					return primitive.RetrieveResult{}, false, errInvalidTraversalResponse
				}
				budget.recordBatchCheckFailure()
				return primitive.RetrieveResult{}, false, nil
			}
			return primitive.RetrieveResult{}, false, fmt.Errorf("authorized query discovery list objects: %w", callErr)
		}
		if listed.AuthorizationModelID != authorization.AuthorizationModelID {
			if budget != nil {
				budget.recordBatchCheckFailure()
				return primitive.RetrieveResult{}, false, nil
			}
			return primitive.RetrieveResult{}, false, fmt.Errorf("authorized query discovery list objects: %w", authz.ErrModelMismatch)
		}
		typeSet := make(map[string]struct{}, len(listed.Objects))
		prefix := objType + ":"
		for _, obj := range listed.Objects {
			if !strings.HasPrefix(obj, prefix) {
				if budget != nil {
					budget.recordBatchCheckFailure()
					return primitive.RetrieveResult{}, false, nil
				}
				return primitive.RetrieveResult{}, false, fmt.Errorf("authorized query discovery list objects: %w", authz.ErrMalformedResponse)
			}
			typeSet[obj] = struct{}{}
			allowedAuthzIDs[obj] = struct{}{}
		}
		perTypeAllowed[objType] = typeSet
	}

	if budget != nil && s.traversalListObjectsThreshold > 0 {
		for objType, typeSet := range perTypeAllowed {
			budget.setPreLoadListSet(objType, typeSet)
		}
	}

	preReq := primitive.PreAuthorizedRetrieveRequest{
		Authorization:   authorization,
		ResourceTypes:   resourceTypes,
		AllowedAuthzIDs: allowedAuthzIDs,
		PathPrefix:      pathPrefix,
		Query:           question,
		Limit:           retrieveLimit,
	}
	preRes, err := preRetriever.RetrievePreAuthorized(ctx, preReq)
	if err != nil {
		if budget != nil {
			return primitive.RetrieveResult{}, true, traversalExternalCallError(budget, err)
		}
		return primitive.RetrieveResult{}, true, fmt.Errorf("authorized query retrieve: %w", err)
	}
	if budget != nil {
		if err := budget.check(); err != nil {
			return primitive.RetrieveResult{}, true, err
		}
	}
	if err := preRes.ValidateFor(preReq); err != nil {
		if budget != nil {
			return primitive.RetrieveResult{}, true, errInvalidTraversalResponse
		}
		return primitive.RetrieveResult{}, true, fmt.Errorf("authorized query retrieve result: %w", err)
	}
	if budget != nil {
		budget.recordHopCounts(0, TraversalPhaseDiscovery, preRes.EvaluatedCount, preRes.AuthorizedCount, preRes.DeniedCount)
		if len(preRes.Candidates) > 0 {
			handles := make([]protocol.ResourceHandle, len(preRes.Candidates))
			for i, c := range preRes.Candidates {
				handles[i] = c.Resource
			}
			if err := budget.addResources(handles); err != nil {
				return primitive.RetrieveResult{}, true, err
			}
		}
	}
	if len(preRes.Candidates) == 0 {
		return primitive.RetrieveResult{}, true, errNoEvidence
	}
	return primitive.RetrieveResult{
		Mode:       preRes.Mode,
		Candidates: preRes.Candidates,
	}, true, nil
}

func (s *Service) discoverAuthorizedResources(
	ctx context.Context,
	authorization protocol.AuthorizationContext,
	budget *traversalBudget,
) ([]protocol.ResourceHandle, error) {
	resourceTypes := []protocol.ResourceType{
		protocol.ResourceChunk,
		protocol.ResourceClaim,
		protocol.ResourceDocument,
		protocol.ResourceEntity,
	}
	if s.traversal.enabled {
		resourceTypes = []protocol.ResourceType{protocol.ResourceEntity}
	}
	maxDiscovery := s.maxDiscoveryResources
	if maxDiscovery <= 0 {
		maxDiscovery = defaultMaxDiscoveryResources
	}
	if budget != nil && budget.limits.MaxTotalResources < maxDiscovery {
		maxDiscovery = budget.limits.MaxTotalResources
	}
	var (
		cursor             protocol.ResourceID
		allDiscovered      []protocol.ResourceHandle
		expectedProjection string
	)
	for {
		request := primitive.DiscoverRequest{
			Authorization:   authorization,
			ResourceTypes:   resourceTypes,
			Limit:           maxPrimitiveLimit,
			AfterResourceID: cursor,
		}
		if budget != nil {
			if err := budget.check(); err != nil {
				return nil, err
			}
		}
		discovered, err := s.backend.Discover(ctx, request)
		if err != nil {
			if budget != nil {
				return nil, traversalExternalCallError(budget, err)
			}
			return nil, fmt.Errorf("authorized query discover: %w", err)
		}
		if budget != nil {
			if err := budget.check(); err != nil {
				return nil, err
			}
		}
		if err := discovered.ValidateFor(request); err != nil {
			if budget != nil {
				return nil, errInvalidTraversalResponse
			}
			return nil, fmt.Errorf("authorized query discover result: %w", err)
		}
		for _, resource := range discovered.Resources {
			if expectedProjection == "" {
				expectedProjection = resource.Versions.Projection
			} else if resource.Versions.Projection != expectedProjection {
				if budget != nil {
					return nil, errInvalidTraversalResponse
				}
				return nil, fmt.Errorf("authorized query discover projection drifted across pages")
			}
		}
		allDiscovered = append(allDiscovered, discovered.Resources...)
		if len(allDiscovered) > maxDiscovery {
			if budget != nil {
				return nil, errTraversalBudgetExceeded
			}
			return nil, errIncompleteCandidateDiscovery
		}
		if discovered.Complete {
			break
		}
		if len(allDiscovered) >= maxDiscovery {
			if budget != nil {
				return nil, errTraversalBudgetExceeded
			}
			return nil, errIncompleteCandidateDiscovery
		}
		cursor = discovered.Resources[len(discovered.Resources)-1].ResourceID
	}
	if len(allDiscovered) == 0 {
		return nil, errNoEvidence
	}

	if budget != nil {
		if err := budget.addResources(allDiscovered); err != nil {
			return nil, err
		}
		checks, err := s.authorizeDiscoveredTraversal(ctx, authorization, allDiscovered, budget)
		if err != nil {
			return nil, err
		}
		budget.recordHop(0, TraversalPhaseDiscovery, allDiscovered, checks)
		allowed := make([]protocol.ResourceHandle, 0, len(allDiscovered))
		for _, resource := range allDiscovered {
			if checks[resource.AuthorizationID].allowed {
				allowed = append(allowed, resource)
			}
		}
		if len(allowed) == 0 {
			return nil, errNoEvidence
		}
		return allowed, nil
	}

	return s.authorizeDiscoveredDirect(ctx, authorization, allDiscovered)
}

func (s *Service) isListObjectsEligible(authorizationID string) (string, bool) {
	objType, eligible := listObjectsEligibleType(authorizationID)
	if !eligible {
		return "", false
	}
	if objType == authz.TypeClaim && s.disableClaimListObjects {
		return "", false
	}
	return objType, true
}

func listObjectsEligibleType(authorizationID string) (string, bool) {
	typeName, id, ok := strings.Cut(authorizationID, ":")
	if !ok || id == "" || id == "*" {
		return "", false
	}
	switch typeName {
	case authz.TypeDocument, authz.TypeEntity, authz.TypeClaim:
		return typeName, true
	default:
		return "", false
	}
}

type discoveryTypePartition struct {
	pushdownTypes  []string
	byType         map[string][]protocol.ResourceHandle
	uniqueByType   map[string][]string
	fallbackHandle []protocol.ResourceHandle
}

func partitionDiscoveryByObjectType(
	resources []protocol.ResourceHandle,
	threshold int,
	eligibleFn func(string) (string, bool),
) discoveryTypePartition {
	if eligibleFn == nil {
		eligibleFn = listObjectsEligibleType
	}
	byType := make(map[string][]protocol.ResourceHandle)
	seenByType := make(map[string]map[string]struct{})
	uniqueByType := make(map[string][]string)
	var nonPushdown []protocol.ResourceHandle

	for _, resource := range resources {
		objType, eligible := eligibleFn(resource.AuthorizationID)
		if !eligible {
			nonPushdown = append(nonPushdown, resource)
			continue
		}
		byType[objType] = append(byType[objType], resource)
		seen := seenByType[objType]
		if seen == nil {
			seen = make(map[string]struct{})
			seenByType[objType] = seen
		}
		if _, dup := seen[resource.AuthorizationID]; !dup {
			seen[resource.AuthorizationID] = struct{}{}
			uniqueByType[objType] = append(uniqueByType[objType], resource.AuthorizationID)
		}
	}

	var pushdownTypes []string
	fallback := append([]protocol.ResourceHandle(nil), nonPushdown...)
	for objType, unique := range uniqueByType {
		if len(unique) > threshold {
			pushdownTypes = append(pushdownTypes, objType)
		} else {
			fallback = append(fallback, byType[objType]...)
		}
	}
	sort.Strings(pushdownTypes)
	return discoveryTypePartition{
		pushdownTypes:  pushdownTypes,
		byType:         byType,
		uniqueByType:   uniqueByType,
		fallbackHandle: fallback,
	}
}

func (s *Service) authorizeDiscoveredTraversal(
	ctx context.Context,
	authorization protocol.AuthorizationContext,
	resources []protocol.ResourceHandle,
	budget *traversalBudget,
) (map[string]objectCheck, error) {
	lister, ok := s.authorizer.(authz.ObjectLister)
	if !ok || s.disableListObjectsPushdown {
		return s.checkTraversalResources(ctx, authorization, "tr-discover", resources, budget)
	}
	for _, resource := range resources {
		if err := resource.ValidateFor(authorization); err != nil {
			return nil, errInvalidTraversalResponse
		}
	}
	partition := partitionDiscoveryByObjectType(resources, s.listObjectsThreshold, s.isListObjectsEligible)
	if len(partition.pushdownTypes) == 0 {
		return s.checkTraversalResources(ctx, authorization, "tr-discover", resources, budget)
	}
	consistency, err := canonicalConsistency(authorization.Consistency)
	if err != nil {
		return nil, errInvalidTraversalResponse
	}

	checks := make(map[string]objectCheck, len(resources))
	fallback := append([]protocol.ResourceHandle(nil), partition.fallbackHandle...)
	for _, objType := range partition.pushdownTypes {
		if err := budget.reserveBatchCheck(); err != nil {
			return nil, err
		}
		startedAt := budget.now().UTC()
		listed, callErr := lister.ListObjects(ctx, authz.ListObjectsRequest{
			User:                 "user:" + authorization.PrincipalID,
			Relation:             authz.RelationCanView,
			Type:                 objType,
			AuthorizationModelID: authorization.AuthorizationModelID,
			Consistency:          consistency,
			MaxObjects:           authz.DefaultMaxListObjects,
		})
		budget.recordBatchCheckLatency(startedAt)
		if err := budget.check(); err != nil {
			return nil, err
		}
		if errors.Is(callErr, authz.ErrUnsupported) || (callErr == nil && listed.Truncated) {
			fallback = append(fallback, partition.byType[objType]...)
			continue
		}
		if callErr != nil {
			if errors.Is(callErr, authz.ErrInvalidRequest) || errors.Is(callErr, authz.ErrModelMismatch) {
				return nil, errInvalidTraversalResponse
			}
			budget.recordBatchCheckFailure()
			continue
		}
		if listed.AuthorizationModelID != authorization.AuthorizationModelID {
			budget.recordBatchCheckFailure()
			continue
		}
		allowedSet := make(map[string]struct{}, len(listed.Objects))
		prefix := objType + ":"
		malformed := false
		for _, obj := range listed.Objects {
			if !strings.HasPrefix(obj, prefix) {
				malformed = true
				break
			}
			allowedSet[obj] = struct{}{}
		}
		if malformed {
			budget.recordBatchCheckFailure()
			continue
		}
		if s.traversalListObjectsThreshold > 0 && budget != nil {
			budget.setPreLoadListSet(objType, allowedSet)
		}
		for _, authID := range partition.uniqueByType[objType] {
			if _, ok := allowedSet[authID]; ok {
				checks[authID] = objectCheck{allowed: true}
			} else {
				checks[authID] = objectCheck{allowed: false}
				budget.recordPolicyDenial()
			}
		}
	}

	if len(fallback) > 0 {
		fallbackChecks, err := s.checkTraversalResources(ctx, authorization, "tr-discover", fallback, budget)
		if err != nil {
			return nil, err
		}
		for authID, decision := range fallbackChecks {
			checks[authID] = decision
		}
	}
	return checks, budget.check()
}

func (s *Service) authorizeDiscoveredDirect(
	ctx context.Context,
	authorization protocol.AuthorizationContext,
	allDiscovered []protocol.ResourceHandle,
) ([]protocol.ResourceHandle, error) {
	lister, ok := s.authorizer.(authz.ObjectLister)
	if !ok || s.disableListObjectsPushdown {
		return s.authorizeDiscoveredDirectBatchCheck(ctx, authorization, allDiscovered)
	}
	for _, resource := range allDiscovered {
		if err := resource.ValidateFor(authorization); err != nil {
			return nil, fmt.Errorf("authorized query discovery resource: %w", err)
		}
	}
	partition := partitionDiscoveryByObjectType(allDiscovered, s.listObjectsThreshold, s.isListObjectsEligible)
	if len(partition.pushdownTypes) == 0 {
		return s.authorizeDiscoveredDirectBatchCheck(ctx, authorization, allDiscovered)
	}
	consistency, err := canonicalConsistency(authorization.Consistency)
	if err != nil {
		return nil, fmt.Errorf("authorized query discovery consistency: %w", err)
	}

	allowedAuthIDs := make(map[string]struct{})
	fallback := append([]protocol.ResourceHandle(nil), partition.fallbackHandle...)
	for _, objType := range partition.pushdownTypes {
		listed, callErr := lister.ListObjects(ctx, authz.ListObjectsRequest{
			User:                 "user:" + authorization.PrincipalID,
			Relation:             authz.RelationCanView,
			Type:                 objType,
			AuthorizationModelID: authorization.AuthorizationModelID,
			Consistency:          consistency,
			MaxObjects:           authz.DefaultMaxListObjects,
		})
		if errors.Is(callErr, authz.ErrUnsupported) || (callErr == nil && listed.Truncated) {
			fallback = append(fallback, partition.byType[objType]...)
			continue
		}
		if callErr != nil {
			return nil, fmt.Errorf("authorized query discovery list objects: %w", callErr)
		}
		if listed.AuthorizationModelID != authorization.AuthorizationModelID {
			return nil, fmt.Errorf("authorized query discovery list objects: %w", authz.ErrModelMismatch)
		}
		prefix := objType + ":"
		for _, obj := range listed.Objects {
			if !strings.HasPrefix(obj, prefix) {
				return nil, fmt.Errorf("authorized query discovery list objects: %w", authz.ErrMalformedResponse)
			}
			allowedAuthIDs[obj] = struct{}{}
		}
	}

	allowedFallbackIDs := make(map[protocol.ResourceID]struct{})
	if len(fallback) > 0 {
		fallbackAllowed, err := s.authorizeDiscoveredDirectBatchCheck(ctx, authorization, fallback)
		if err != nil && !errors.Is(err, errNoEvidence) {
			return nil, err
		}
		for _, resource := range fallbackAllowed {
			allowedFallbackIDs[resource.ResourceID] = struct{}{}
		}
	}

	allowed := make([]protocol.ResourceHandle, 0, len(allDiscovered))
	for _, resource := range allDiscovered {
		if _, ok := allowedAuthIDs[resource.AuthorizationID]; ok {
			allowed = append(allowed, resource)
			continue
		}
		if _, ok := allowedFallbackIDs[resource.ResourceID]; ok {
			allowed = append(allowed, resource)
		}
	}
	if len(allowed) == 0 {
		return nil, errNoEvidence
	}
	return allowed, nil
}

func (s *Service) authorizeDiscoveredDirectBatchCheck(
	ctx context.Context,
	authorization protocol.AuthorizationContext,
	resources []protocol.ResourceHandle,
) ([]protocol.ResourceHandle, error) {
	candidates := make([]primitive.CandidateHandle, len(resources))
	for index, resource := range resources {
		candidates[index] = primitive.CandidateHandle{Resource: resource}
	}
	allowed, err := s.filterAuthorizedCandidates(ctx, authorization, "pre-rank", candidates)
	if err != nil {
		return nil, fmt.Errorf("authorized query discovery authorization: %w", err)
	}
	if len(allowed) == 0 {
		return nil, errNoEvidence
	}
	result := make([]protocol.ResourceHandle, len(allowed))
	for index, candidate := range allowed {
		result[index] = candidate.Resource
	}
	return result, nil
}

type checkedEvidence struct {
	handles    []protocol.ResourceHandle
	boundaries map[protocol.ResourceID]protocol.ResourceHandle
	projection string
	objects    map[string]objectCheck
}

type revalidatedPackage struct {
	evidence protocol.EvidencePackage
	items    []protocol.EvidenceItem
	bindings checkedEvidence
}

func isAbortOrBudgetError(err error) bool {
	return errors.Is(err, context.Canceled) ||
		errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, errTraversalBudgetExceeded)
}

func (s *Service) revalidateCachedEvidence(
	ctx context.Context,
	request protocol.QueryRequest,
	cached EvidenceResult,
	budget *traversalBudget,
) (EvidenceResult, checkedEvidence, error) {
	if !s.traversal.enabled && len(cached.Paths) != 0 {
		return EvidenceResult{}, checkedEvidence{}, ErrProtectedContentUnavailable
	}
	revalidated, bindings, err := s.revalidateCachedPackage(ctx, request, cached.Evidence, budget)
	if err != nil {
		return EvidenceResult{}, bindings, err
	}
	var paths []primitive.GeneratePath
	if s.traversal.enabled {
		if len(cached.Paths) != len(revalidated.items) {
			return EvidenceResult{}, bindings, ErrProtectedContentUnavailable
		}
		boundByID := make(map[protocol.ResourceID]protocol.ResourceHandle, len(bindings.handles))
		for _, handle := range bindings.handles {
			boundByID[handle.ResourceID] = handle
		}
		paths = make([]primitive.GeneratePath, len(cached.Paths))
		for index, path := range cached.Paths {
			cloned := path.Clone()
			if err := cloned.Validate(); err != nil {
				return EvidenceResult{}, bindings, ErrProtectedContentUnavailable
			}
			if cloned.Resources[len(cloned.Resources)-1] != revalidated.items[index].Resource {
				return EvidenceResult{}, bindings, ErrProtectedContentUnavailable
			}
			for _, resource := range cloned.Resources {
				bound, ok := boundByID[resource.ResourceID]
				if !ok || bound != resource ||
					resource.ValidateFor(request.Authorization) != nil ||
					resource.Versions.Projection != revalidated.evidence.ProjectionVersion {
					return EvidenceResult{}, bindings, ErrProtectedContentUnavailable
				}
			}
			paths[index] = cloned
		}
	}
	return EvidenceResult{
		Evidence: revalidated.evidence,
		Paths:    paths,
	}, bindings, nil
}

func (s *Service) revalidateCachedPackage(
	ctx context.Context,
	request protocol.QueryRequest,
	cachedEvidence protocol.EvidencePackage,
	budget *traversalBudget,
) (revalidatedPackage, checkedEvidence, error) {
	original := authorizationFromPackage(cachedEvidence)
	if err := cachedEvidence.ValidateFor(original); err != nil {
		return revalidatedPackage{}, checkedEvidence{}, ErrProtectedContentUnavailable
	}
	expectedFingerprint, err := protocol.NewVisibilityFingerprint(
		request.Authorization,
		cachedEvidence.ProjectionVersion,
	)
	if err != nil || expectedFingerprint != cachedEvidence.VisibilityFingerprint {
		return revalidatedPackage{}, checkedEvidence{}, ErrProtectedContentUnavailable
	}
	bindings, err := cachedDecisionBindings(request.Authorization, cachedEvidence)
	if err != nil {
		return revalidatedPackage{}, checkedEvidence{}, ErrProtectedContentUnavailable
	}
	if budget != nil {
		budgetResources := append([]protocol.ResourceHandle(nil), bindings.handles...)
		for _, resource := range bindings.handles {
			budgetResources = append(budgetResources, bindings.boundaries[resource.ResourceID])
		}
		if err := budget.addResources(budgetResources); err != nil {
			return revalidatedPackage{}, bindings, err
		}
	}
	if _, err := s.checkCachedDecisionBindings(
		ctx, request.Authorization, "cache", bindings, budget,
	); err != nil {
		if budget != nil {
			if budgetErr := budget.check(); budgetErr != nil {
				return revalidatedPackage{}, bindings, budgetErr
			}
		}
		if isAbortOrBudgetError(err) {
			return revalidatedPackage{}, bindings, err
		}
		return revalidatedPackage{}, bindings, ErrProtectedContentUnavailable
	}
	nItems := len(cachedEvidence.Items)
	nSupporting := len(cachedEvidence.SupportingEvidence)
	combinedHandles := make([]protocol.ResourceHandle, nItems+nSupporting)
	for index, item := range cachedEvidence.Items {
		combinedHandles[index] = item.Resource
	}
	for index, item := range cachedEvidence.SupportingEvidence {
		combinedHandles[nItems+index] = item.Resource
	}
	rawCombined, err := s.loadExact(ctx, request.Authorization, combinedHandles)
	if err != nil {
		if budget != nil {
			if budgetErr := budget.check(); budgetErr != nil {
				return revalidatedPackage{}, bindings, budgetErr
			}
		}
		if isAbortOrBudgetError(err) {
			return revalidatedPackage{}, bindings, err
		}
		return revalidatedPackage{}, bindings, ErrProtectedContentUnavailable
	}
	loaded, ok := reloadSelectedEvidenceItems(rawCombined[:nItems], cachedEvidence.Items)
	if !ok {
		return revalidatedPackage{}, bindings, ErrProtectedContentUnavailable
	}
	var loadedSupporting []protocol.EvidenceItem
	if nSupporting > 0 {
		reloadedSupporting, ok := reloadSelectedEvidenceItems(rawCombined[nItems:], cachedEvidence.SupportingEvidence)
		if !ok {
			return revalidatedPackage{}, bindings, ErrProtectedContentUnavailable
		}
		loadedSupporting = reloadedSupporting
	}
	checked, err := s.checkCachedDecisionBindings(
		ctx, request.Authorization, "cache-final", bindings, budget,
	)
	if err != nil {
		if budget != nil {
			if budgetErr := budget.check(); budgetErr != nil {
				return revalidatedPackage{}, bindings, budgetErr
			}
		}
		if isAbortOrBudgetError(err) {
			return revalidatedPackage{}, bindings, err
		}
		return revalidatedPackage{}, bindings, ErrProtectedContentUnavailable
	}
	checkedAt := s.now().UTC()
	if checkedAt.IsZero() {
		return revalidatedPackage{}, bindings, ErrProtectedContentUnavailable
	}
	evidencePackage, err := buildEvidencePackageWithSupporting(
		request.Authorization, loaded, loadedSupporting, checked, checkedAt,
	)
	if err != nil {
		return revalidatedPackage{}, bindings, ErrProtectedContentUnavailable
	}
	return revalidatedPackage{
		evidence: evidencePackage,
		items:    loaded,
		bindings: checked,
	}, bindings, nil
}

func cachedDecisionBindings(
	authorization protocol.AuthorizationContext,
	evidence protocol.EvidencePackage,
) (checkedEvidence, error) {
	if err := authorization.Validate(); err != nil || len(evidence.Decisions) == 0 {
		return checkedEvidence{}, ErrProtectedContentUnavailable
	}
	bindings := checkedEvidence{
		handles:    make([]protocol.ResourceHandle, 0, len(evidence.Decisions)),
		boundaries: make(map[protocol.ResourceID]protocol.ResourceHandle, len(evidence.Decisions)),
		projection: evidence.ProjectionVersion,
	}
	seen := make(map[protocol.ResourceID]protocol.ResourceHandle, len(evidence.Decisions))
	for _, decision := range evidence.Decisions {
		resource := decision.Resource
		boundary := decision.AuthorizationResource
		if err := resource.ValidateFor(authorization); err != nil ||
			boundary.ValidateFor(authorization) != nil ||
			resource.Versions.Projection != bindings.projection ||
			boundary.Versions.Projection != bindings.projection ||
			validateBoundary(resource, boundary) != nil {
			return checkedEvidence{}, ErrProtectedContentUnavailable
		}
		if existing, duplicate := seen[resource.ResourceID]; duplicate {
			if existing != resource || bindings.boundaries[resource.ResourceID] != boundary {
				return checkedEvidence{}, ErrProtectedContentUnavailable
			}
			continue
		}
		seen[resource.ResourceID] = resource
		bindings.handles = append(bindings.handles, resource)
		bindings.boundaries[resource.ResourceID] = boundary
	}
	return bindings, nil
}

func (s *Service) checkCachedDecisionBindings(
	ctx context.Context,
	authorization protocol.AuthorizationContext,
	stage string,
	bindings checkedEvidence,
	budget *traversalBudget,
) (checkedEvidence, error) {
	boundaries := make([]protocol.ResourceHandle, len(bindings.handles))
	for index, resource := range bindings.handles {
		boundary, ok := bindings.boundaries[resource.ResourceID]
		if !ok {
			return checkedEvidence{}, ErrProtectedContentUnavailable
		}
		boundaries[index] = boundary
	}
	var (
		checked map[string]objectCheck
		err     error
	)
	if budget == nil {
		checked, err = s.checkLiveObjects(ctx, authorization, stage, boundaries)
	} else {
		if !s.preserveRequestConsistencyOnLiveGates {
			authorization.Consistency = protocol.ConsistencyHigherConsistency
		}
		checked, err = s.checkTraversalResources(ctx, authorization, stage, boundaries, budget)
	}
	if err != nil {
		return checkedEvidence{}, err
	}
	objects := make(map[string]objectCheck, len(bindings.handles))
	for index, resource := range bindings.handles {
		result, ok := checked[boundaries[index].AuthorizationID]
		if !ok || !result.allowed {
			return checkedEvidence{}, ErrProtectedContentUnavailable
		}
		objects[resource.AuthorizationID] = result
	}
	bindings.objects = objects
	return bindings, nil
}

func (s *Service) checkEvidenceWithScope(
	ctx context.Context,
	authorization protocol.AuthorizationContext,
	stage string,
	items []protocol.EvidenceItem,
	limit int,
	pathPrefix string,
) ([]protocol.EvidenceItem, checkedEvidence, error) {
	handles, _, _, err := collectEvidenceHandles(authorization, items)
	if err != nil {
		return nil, checkedEvidence{}, err
	}
	objects, err := s.checkObjects(ctx, authorization, stage, handles)
	if err != nil {
		return nil, checkedEvidence{}, err
	}
	selected := selectAuthorizedEvidenceItems(items, objects)
	if pathPrefix != "" {
		filtered := make([]protocol.EvidenceItem, 0, len(selected))
		for _, item := range selected {
			if protocol.MatchesQueryPathPrefix(item.Metadata.SourcePath, pathPrefix) {
				filtered = append(filtered, item)
			}
		}
		selected = filtered
	}
	if limit > 0 && len(selected) > limit {
		selected = selected[:limit]
	}
	if len(selected) == 0 {
		return nil, checkedEvidence{}, errNoEvidence
	}
	checked, err := checkedEvidenceForItems(authorization, selected, objects)
	if err != nil {
		return nil, checkedEvidence{}, err
	}
	return selected, checked, nil
}

func buildEvidencePackage(
	authorization protocol.AuthorizationContext,
	items []protocol.EvidenceItem,
	checked checkedEvidence,
	checkedAt time.Time,
) (protocol.EvidencePackage, error) {
	return buildEvidencePackageWithSupporting(authorization, items, nil, checked, checkedAt)
}

func buildEvidencePackageWithSupporting(
	authorization protocol.AuthorizationContext,
	items []protocol.EvidenceItem,
	supporting []protocol.EvidenceItem,
	checked checkedEvidence,
	checkedAt time.Time,
) (protocol.EvidencePackage, error) {
	decisions := make([]protocol.AuthorizationDecision, len(checked.handles))
	for index, resource := range checked.handles {
		result := checked.objects[resource.AuthorizationID]
		decision := protocol.AuthorizationDecision{
			CorrelationID:         result.correlationID,
			RequestID:             authorization.RequestID,
			SessionID:             authorization.SessionID,
			PrincipalID:           authorization.PrincipalID,
			AgentID:               authorization.AgentID,
			TaskID:                authorization.TaskID,
			Relation:              protocol.EvidenceReadRelation,
			Resource:              resource,
			AuthorizationResource: checked.boundaries[resource.ResourceID],
			Outcome:               protocol.DecisionAllow,
			AuthorizationModelID:  authorization.AuthorizationModelID,
			IdentityWatermark:     authorization.IdentityWatermark,
			ACLWatermark:          authorization.ACLWatermark,
			Consistency:           authorization.Consistency,
			CheckedAt:             checkedAt,
		}
		if err := decision.ValidateFor(authorization); err != nil {
			return protocol.EvidencePackage{}, fmt.Errorf("authorization decision for resource %s: %w", resource.ResourceID, err)
		}
		decisions[index] = decision
	}
	fingerprint, err := protocol.NewVisibilityFingerprint(authorization, checked.projection)
	if err != nil {
		return protocol.EvidencePackage{}, fmt.Errorf("visibility fingerprint: %w", err)
	}
	result := protocol.EvidencePackage{
		Version:               protocol.SecurityContractVersion,
		TenantID:              authorization.TenantID,
		KnowledgeBaseID:       authorization.KnowledgeBaseID,
		PrincipalID:           authorization.PrincipalID,
		SessionID:             authorization.SessionID,
		RequestID:             authorization.RequestID,
		AgentID:               authorization.AgentID,
		TaskID:                authorization.TaskID,
		AuthorizationModelID:  authorization.AuthorizationModelID,
		IdentityWatermark:     authorization.IdentityWatermark,
		ACLWatermark:          authorization.ACLWatermark,
		Consistency:           authorization.Consistency,
		ProjectionVersion:     checked.projection,
		VisibilityFingerprint: fingerprint,
		Items:                 cloneEvidenceItems(items),
		SupportingEvidence:    cloneEvidenceItems(supporting),
		Decisions:             decisions,
	}
	if err := result.ValidateFor(authorization); err != nil {
		return protocol.EvidencePackage{}, err
	}
	return result, nil
}

func (s *Service) OpenCitation(
	ctx context.Context,
	current protocol.AuthorizationContext,
	evidencePackage protocol.EvidencePackage,
	citationHandle string,
) (protocol.EvidenceItem, error) {
	if ctx == nil {
		return protocol.EvidenceItem{}, ErrCitationUnavailable
	}
	original := authorizationFromPackage(evidencePackage)
	if err := evidencePackage.ValidateFor(original); err != nil {
		return protocol.EvidenceItem{}, ErrCitationUnavailable
	}
	if err := current.Validate(); err != nil {
		return protocol.EvidenceItem{}, ErrCitationUnavailable
	}
	if err := validateCurrentCitationContext(current, original); err != nil {
		return protocol.EvidenceItem{}, ErrCitationUnavailable
	}
	if err := validateTextToken("citation_handle", citationHandle); err != nil {
		return protocol.EvidenceItem{}, ErrCitationUnavailable
	}
	var cited *protocol.EvidenceItem
	findCited := func(items []protocol.EvidenceItem) bool {
		for index := range items {
			if items[index].Citation.Handle != citationHandle {
				continue
			}
			if cited != nil {
				return false
			}
			cited = &items[index]
		}
		return true
	}
	if !findCited(evidencePackage.Items) || !findCited(evidencePackage.SupportingEvidence) || cited == nil {
		return protocol.EvidenceItem{}, ErrCitationUnavailable
	}
	bindings, err := cachedDecisionBindings(current, evidencePackage)
	if err != nil {
		return protocol.EvidenceItem{}, ErrCitationUnavailable
	}
	resourceIDs := evidenceResourceIDs(bindings.handles, bindings.boundaries)
	cacheEpoch := s.cache.currentEpoch()
	if s.cache != nil && s.cache.containsInvalidatedSince(cacheEpoch, resourceIDs) {
		return protocol.EvidenceItem{}, ErrCitationUnavailable
	}
	if _, err := s.checkCachedDecisionBindings(ctx, current, "c", bindings, nil); err != nil {
		return protocol.EvidenceItem{}, ErrCitationUnavailable
	}
	loaded, err := s.loadExact(ctx, current, []protocol.ResourceHandle{cited.Resource})
	if err != nil {
		return protocol.EvidenceItem{}, ErrCitationUnavailable
	}
	selected, ok := reloadSelectedEvidenceItem(loaded[0], *cited)
	if !ok {
		return protocol.EvidenceItem{}, ErrCitationUnavailable
	}
	if _, err := s.checkCachedDecisionBindings(ctx, current, "c-final", bindings, nil); err != nil {
		return protocol.EvidenceItem{}, ErrCitationUnavailable
	}
	if s.cache != nil && s.cache.containsInvalidatedSince(cacheEpoch, resourceIDs) {
		return protocol.EvidenceItem{}, ErrCitationUnavailable
	}
	return selected, nil
}

type objectCheck struct {
	correlationID string
	allowed       bool
}

func (s *Service) filterAuthorizedCandidates(
	ctx context.Context,
	authorization protocol.AuthorizationContext,
	stage string,
	candidates []primitive.CandidateHandle,
) ([]primitive.CandidateHandle, error) {
	if len(candidates) == 0 {
		return nil, nil
	}
	handles := make([]protocol.ResourceHandle, len(candidates))
	for index, candidate := range candidates {
		handles[index] = candidate.Resource
	}
	checked, err := s.checkObjects(ctx, authorization, stage, handles)
	if err != nil {
		return nil, err
	}
	approved := make([]primitive.CandidateHandle, 0, len(candidates))
	for _, candidate := range candidates {
		if checked[candidate.Resource.AuthorizationID].allowed {
			approved = append(approved, candidate)
		}
	}
	return approved, nil
}

func (s *Service) checkObjects(
	ctx context.Context,
	authorization protocol.AuthorizationContext,
	stage string,
	resources []protocol.ResourceHandle,
) (map[string]objectCheck, error) {
	if err := authorization.Validate(); err != nil {
		return nil, err
	}
	consistency, err := canonicalConsistency(authorization.Consistency)
	if err != nil {
		return nil, err
	}
	objects := make([]string, 0, len(resources))
	seen := make(map[string]struct{}, len(resources))
	for index, resource := range resources {
		if err := resource.ValidateFor(authorization); err != nil {
			return nil, fmt.Errorf("resource %d: %w", index, err)
		}
		if _, duplicate := seen[resource.AuthorizationID]; duplicate {
			continue
		}
		seen[resource.AuthorizationID] = struct{}{}
		objects = append(objects, resource.AuthorizationID)
	}
	if len(objects) == 0 {
		return nil, fmt.Errorf("authorization check requires at least one resource")
	}
	result := make(map[string]objectCheck, len(objects))
	for start := 0; start < len(objects); start += authz.MaxBatchChecks {
		end := start + authz.MaxBatchChecks
		if end > len(objects) {
			end = len(objects)
		}
		request := authz.BatchCheckRequest{
			AuthorizationModelID: authorization.AuthorizationModelID,
			Consistency:          consistency,
			Checks:               make([]authz.BatchCheckItem, end-start),
		}
		expected := make(map[string]string, len(request.Checks))
		for index, object := range objects[start:end] {
			correlationID := deterministicCorrelationID(stage, start+index, object)
			request.Checks[index] = authz.BatchCheckItem{
				CorrelationID: correlationID,
				User:          "user:" + authorization.PrincipalID,
				Relation:      authz.RelationCanView,
				Object:        object,
			}
			expected[correlationID] = object
		}
		if err := request.Validate(); err != nil {
			return nil, fmt.Errorf("batch request: %w", err)
		}
		decisions, err := s.authorizer.BatchCheck(ctx, request)
		if err != nil {
			return nil, fmt.Errorf("batch check: %w", err)
		}
		if len(decisions) != len(request.Checks) {
			return nil, fmt.Errorf("batch check returned %d decisions for %d checks", len(decisions), len(request.Checks))
		}
		seenDecisions := make(map[string]struct{}, len(decisions))
		for _, decision := range decisions {
			object, ok := expected[decision.CorrelationID]
			if !ok {
				return nil, fmt.Errorf("batch check returned unexpected correlation_id %q", decision.CorrelationID)
			}
			if _, duplicate := seenDecisions[decision.CorrelationID]; duplicate {
				return nil, fmt.Errorf("batch check returned duplicate correlation_id %q", decision.CorrelationID)
			}
			seenDecisions[decision.CorrelationID] = struct{}{}
			if decision.AuthorizationModelID != authorization.AuthorizationModelID {
				return nil, fmt.Errorf("batch check correlation_id %q returned authorization model %q", decision.CorrelationID, decision.AuthorizationModelID)
			}
			result[object] = objectCheck{correlationID: decision.CorrelationID, allowed: decision.Allowed}
		}
		for _, check := range request.Checks {
			if _, ok := seenDecisions[check.CorrelationID]; !ok {
				return nil, fmt.Errorf("batch check omitted correlation_id %q", check.CorrelationID)
			}
		}
	}
	return result, nil
}

func (s *Service) loadExact(
	ctx context.Context,
	authorization protocol.AuthorizationContext,
	requested []protocol.ResourceHandle,
) ([]protocol.EvidenceItem, error) {
	loaded, err := s.loader.Load(ctx, append([]protocol.ResourceHandle(nil), requested...))
	if err != nil {
		return nil, err
	}
	if len(loaded) != len(requested) {
		return nil, fmt.Errorf("loader returned %d items for %d handles", len(loaded), len(requested))
	}
	byID := make(map[protocol.ResourceID]protocol.EvidenceItem, len(loaded))
	for index, item := range loaded {
		if _, duplicate := byID[item.Resource.ResourceID]; duplicate {
			return nil, fmt.Errorf("loader returned duplicate resource %s", item.Resource.ResourceID)
		}
		byID[item.Resource.ResourceID] = item
		if err := validateLoadedItem(authorization, item); err != nil {
			return nil, fmt.Errorf("loader item %d: %w", index, err)
		}
	}
	ordered := make([]protocol.EvidenceItem, len(requested))
	for index, handle := range requested {
		item, ok := byID[handle.ResourceID]
		if !ok {
			return nil, fmt.Errorf("loader omitted resource %s", handle.ResourceID)
		}
		if item.Resource != handle {
			return nil, fmt.Errorf("loader changed resource handle %s", handle.ResourceID)
		}
		ordered[index] = item
	}
	return ordered, nil
}

func validateLoadedItem(authorization protocol.AuthorizationContext, item protocol.EvidenceItem) error {
	if err := item.Resource.ValidateFor(authorization); err != nil {
		return err
	}
	if strings.TrimSpace(item.Content) == "" {
		return fmt.Errorf("resource %s has empty content", item.Resource.ResourceID)
	}
	if protocol.NewContentDigest(item.Content) != item.Resource.ContentDigest {
		return fmt.Errorf("resource %s content does not match its handle", item.Resource.ResourceID)
	}
	if err := protocol.ValidateProvenance(item.Derivation, item.Supports); err != nil {
		return err
	}
	for _, support := range item.Supports {
		if err := validateEvidenceHandle(authorization, item.Resource.Versions.Projection, support.Resource); err != nil {
			return err
		}
		for _, evidence := range support.Evidence {
			if err := validateEvidenceHandle(authorization, item.Resource.Versions.Projection, evidence); err != nil {
				return err
			}
		}
	}
	if err := validateTextToken("citation_handle", item.Citation.Handle); err != nil {
		return err
	}
	if item.Citation.Resource != item.Resource {
		return fmt.Errorf("citation resource does not match evidence resource %s", item.Resource.ResourceID)
	}
	return nil
}

func collectEvidenceHandles(
	authorization protocol.AuthorizationContext,
	items []protocol.EvidenceItem,
) ([]protocol.ResourceHandle, map[protocol.ResourceID]protocol.ResourceHandle, string, error) {
	ordered := make([]protocol.ResourceHandle, 0, len(items))
	seen := make(map[protocol.ResourceID]protocol.ResourceHandle)
	chunkBoundaries := make(map[protocol.ResourceID]protocol.ResourceHandle)
	projection := ""
	add := func(resource protocol.ResourceHandle) error {
		if err := resource.ValidateFor(authorization); err != nil {
			return err
		}
		if projection == "" {
			projection = resource.Versions.Projection
		} else if resource.Versions.Projection != projection {
			return fmt.Errorf("resource %s crosses projection %q", resource.ResourceID, projection)
		}
		if existing, duplicate := seen[resource.ResourceID]; duplicate {
			if existing != resource {
				return fmt.Errorf("resource %s has conflicting handles", resource.ResourceID)
			}
			return nil
		}
		seen[resource.ResourceID] = resource
		ordered = append(ordered, resource)
		return nil
	}
	recordChunkBoundary := func(resource protocol.ResourceHandle, supports []protocol.ProvenanceSupport) error {
		if resource.Type != protocol.ResourceChunk {
			return nil
		}
		boundary, err := boundaryFromSupports(resource, supports)
		if err != nil {
			return err
		}
		if existing, duplicate := chunkBoundaries[resource.ResourceID]; duplicate && existing != boundary {
			return fmt.Errorf("chunk %s has conflicting parent authorization boundaries", resource.ResourceID)
		}
		chunkBoundaries[resource.ResourceID] = boundary
		return nil
	}
	for _, item := range items {
		if err := add(item.Resource); err != nil {
			return nil, nil, "", err
		}
		for _, support := range item.Supports {
			if err := add(support.Resource); err != nil {
				return nil, nil, "", err
			}
			for _, evidence := range support.Evidence {
				if err := add(evidence); err != nil {
					return nil, nil, "", err
				}
			}
		}
		if item.Derivation == protocol.DerivationAnySupport {
			for _, support := range item.Supports {
				currentSupport := []protocol.ProvenanceSupport{support}
				if err := recordChunkBoundary(item.Resource, currentSupport); err != nil {
					return nil, nil, "", err
				}
				if err := recordChunkBoundary(support.Resource, currentSupport); err != nil {
					return nil, nil, "", err
				}
				for _, evidence := range support.Evidence {
					if err := recordChunkBoundary(evidence, currentSupport); err != nil {
						return nil, nil, "", err
					}
				}
			}
			continue
		}
		if err := recordChunkBoundary(item.Resource, item.Supports); err != nil {
			return nil, nil, "", err
		}
		for _, support := range item.Supports {
			if err := recordChunkBoundary(support.Resource, item.Supports); err != nil {
				return nil, nil, "", err
			}
			for _, evidence := range support.Evidence {
				if err := recordChunkBoundary(evidence, item.Supports); err != nil {
					return nil, nil, "", err
				}
			}
		}
	}
	boundaries := make(map[protocol.ResourceID]protocol.ResourceHandle, len(ordered))
	for _, resource := range ordered {
		boundary := resource
		if resource.Type == protocol.ResourceChunk {
			boundary = chunkBoundaries[resource.ResourceID]
		}
		if err := validateBoundary(resource, boundary); err != nil {
			return nil, nil, "", err
		}
		boundaries[resource.ResourceID] = boundary
	}
	return ordered, boundaries, projection, nil
}

func boundaryFromSupports(resource protocol.ResourceHandle, supports []protocol.ProvenanceSupport) (protocol.ResourceHandle, error) {
	if resource.Type != protocol.ResourceChunk {
		return resource, nil
	}
	var boundary protocol.ResourceHandle
	found := false
	consider := func(candidate protocol.ResourceHandle) error {
		if candidate.ResourceID != resource.AuthorizationResourceID {
			return nil
		}
		if found && boundary != candidate {
			return fmt.Errorf("chunk %s has conflicting parent authorization boundaries", resource.ResourceID)
		}
		boundary = candidate
		found = true
		return nil
	}
	for _, support := range supports {
		if err := consider(support.Resource); err != nil {
			return protocol.ResourceHandle{}, err
		}
		for _, evidence := range support.Evidence {
			if err := consider(evidence); err != nil {
				return protocol.ResourceHandle{}, err
			}
		}
	}
	if !found {
		return protocol.ResourceHandle{}, fmt.Errorf("chunk %s has no parent authorization boundary in provenance supports", resource.ResourceID)
	}
	return boundary, nil
}

func validateBoundary(resource, boundary protocol.ResourceHandle) error {
	decision := protocol.AuthorizationDecision{
		CorrelationID: "boundary", RequestID: "boundary", SessionID: "boundary", PrincipalID: "boundary",
		Relation: protocol.EvidenceReadRelation, Resource: resource, AuthorizationResource: boundary,
		Outcome: protocol.DecisionAllow, AuthorizationModelID: "boundary", IdentityWatermark: "boundary",
		ACLWatermark: "boundary", Consistency: protocol.ConsistencyHigherConsistency,
		CheckedAt: time.Unix(1, 0).UTC(),
	}
	if err := decision.Validate(); err != nil {
		return fmt.Errorf("resource %s authorization boundary: %w", resource.ResourceID, err)
	}
	return nil
}

func validateEvidenceHandle(authorization protocol.AuthorizationContext, projection string, resource protocol.ResourceHandle) error {
	if err := resource.ValidateFor(authorization); err != nil {
		return err
	}
	if resource.Versions.Projection != projection {
		return fmt.Errorf("resource %s crosses projection %q", resource.ResourceID, projection)
	}
	return nil
}

func appendCandidates(target, candidates []primitive.CandidateHandle, limit int) []primitive.CandidateHandle {
	seen := make(map[protocol.ResourceID]struct{}, len(target)+len(candidates))
	for _, candidate := range target {
		seen[candidate.Resource.ResourceID] = struct{}{}
	}
	for _, candidate := range candidates {
		if len(target) >= limit {
			break
		}
		if _, duplicate := seen[candidate.Resource.ResourceID]; duplicate {
			continue
		}
		seen[candidate.Resource.ResourceID] = struct{}{}
		target = append(target, candidate)
	}
	return target
}

func authorizationFromPackage(evidencePackage protocol.EvidencePackage) protocol.AuthorizationContext {
	return protocol.AuthorizationContext{
		Version: evidencePackage.Version, TenantID: evidencePackage.TenantID,
		KnowledgeBaseID: evidencePackage.KnowledgeBaseID, PrincipalID: evidencePackage.PrincipalID,
		SessionID: evidencePackage.SessionID, RequestID: evidencePackage.RequestID,
		AgentID: evidencePackage.AgentID, TaskID: evidencePackage.TaskID,
		AuthorizationModelID: evidencePackage.AuthorizationModelID,
		IdentityWatermark:    evidencePackage.IdentityWatermark, ACLWatermark: evidencePackage.ACLWatermark,
		Consistency: evidencePackage.Consistency,
	}
}

func validateCurrentCitationContext(current, original protocol.AuthorizationContext) error {
	bindings := []struct {
		name, current, original string
	}{
		{"tenant_id", current.TenantID, original.TenantID},
		{"knowledge_base_id", current.KnowledgeBaseID, original.KnowledgeBaseID},
		{"principal_id", current.PrincipalID, original.PrincipalID},
		{"session_id", current.SessionID, original.SessionID},
		{"agent_id", current.AgentID, original.AgentID},
		{"task_id", current.TaskID, original.TaskID},
	}
	for _, binding := range bindings {
		if binding.current != binding.original {
			return fmt.Errorf("open citation current %s does not match evidence package", binding.name)
		}
	}
	return nil
}

func canonicalConsistency(value protocol.ConsistencyPreference) (authz.Consistency, error) {
	switch value {
	case protocol.ConsistencyMinimizeLatency:
		return authz.ConsistencyMinimizeLatency, nil
	case protocol.ConsistencyHigherConsistency:
		return authz.ConsistencyHigherConsistency, nil
	default:
		return "", fmt.Errorf("unsupported consistency preference %q", value)
	}
}

func deterministicCorrelationID(stage string, index int, object string) string {
	sum := sha256.Sum256([]byte(stage + "\x00" + object))
	return fmt.Sprintf("%s-%03d-%x", stage, index, sum[:8])
}

func validateLimit(name string, value int, allowZero bool) error {
	if allowZero && value == 0 {
		return nil
	}
	if value < 1 || value > maxPrimitiveLimit {
		return fmt.Errorf("%s must be between 1 and %d", name, maxPrimitiveLimit)
	}
	return nil
}

func validateTextToken(name, value string) error {
	if strings.TrimSpace(value) == "" {
		return fmt.Errorf("%s is required", name)
	}
	if strings.TrimSpace(value) != value {
		return fmt.Errorf("%s contains leading or trailing whitespace", name)
	}
	if strings.IndexFunc(value, unicode.IsControl) >= 0 {
		return fmt.Errorf("%s contains control characters", name)
	}
	return nil
}
