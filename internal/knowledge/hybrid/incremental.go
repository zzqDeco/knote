package hybrid

import (
	"context"
	"fmt"
	"path"
	"sort"
	"strings"
	"sync"

	"github.com/zzqDeco/knote/internal/controlstore"
	"github.com/zzqDeco/knote/internal/knowledge/primitive"
	"github.com/zzqDeco/knote/internal/protocol"
)

// CatalogOptions configures an incremental MVCC pure-Go hybrid primitive
// backend driven by a transactional controlstore.Store.
type CatalogOptions struct {
	Store           controlstore.Store
	TenantID        string
	KnowledgeBaseID string
	VectorScorer    VectorScorer
	RecallPlugin    *RecallPluginOptions
}

// CatalogEngine implements primitive.Backend over controlstore.Store using
// Copy-on-Write single-document delta updates keyed by catalog_revision.
type CatalogEngine struct {
	store        controlstore.Store
	tenantID     string
	kbID         string
	vectorScorer VectorScorer
	recallOpts   *RecallPluginOptions

	pluginSyncMu    sync.Mutex
	pluginSyncedRev int64

	mu      sync.RWMutex
	current *catalogIndexSnapshot
}

var (
	_ primitive.Backend                = (*CatalogEngine)(nil)
	_ primitive.PreAuthorizedRetriever = (*CatalogEngine)(nil)
)

type baseResourceEntry struct {
	ResourceID              protocol.ResourceID
	DocID                   protocol.ResourceID
	IsDocEntity             bool
	Type                    protocol.ResourceType
	TenantID                string
	KnowledgeBaseID         string
	AuthorizationID         string
	AuthorizationResourceID protocol.ResourceID
	ContentDigest           protocol.ContentDigest
	SourceVersion           string
	ContentVersion          string
	SourceKey               string
	Title                   string
	HeadingPath             string
}

func (b baseResourceEntry) stamp(projectionVersion, aclWatermark string) protocol.ResourceHandle {
	return protocol.ResourceHandle{
		ResourceID:              b.ResourceID,
		Type:                    b.Type,
		TenantID:                b.TenantID,
		KnowledgeBaseID:         b.KnowledgeBaseID,
		AuthorizationID:         b.AuthorizationID,
		AuthorizationResourceID: b.AuthorizationResourceID,
		ContentDigest:           b.ContentDigest,
		Versions: protocol.ResourceVersions{
			Source:     b.SourceVersion,
			Content:    b.ContentVersion,
			ACL:        aclWatermark,
			Index:      projectionVersion,
			Graph:      projectionVersion,
			Projection: projectionVersion,
		},
		ServingState: protocol.ServingActive,
	}
}

func (b baseResourceEntry) matchesHandle(h protocol.ResourceHandle) bool {
	return b.ResourceID == h.ResourceID &&
		b.Type == h.Type &&
		b.TenantID == h.TenantID &&
		b.KnowledgeBaseID == h.KnowledgeBaseID &&
		b.AuthorizationID == h.AuthorizationID &&
		b.AuthorizationResourceID == h.AuthorizationResourceID &&
		b.ContentDigest == h.ContentDigest &&
		b.SourceVersion == h.Versions.Source &&
		b.ContentVersion == h.Versions.Content &&
		h.ServingState == protocol.ServingActive
}

type indexedDocEntry struct {
	docID            protocol.ResourceID
	resourceIDs      []protocol.ResourceID
	claims           []claimRow
	embeddingModel   string
	embeddingDigests []protocol.ContentDigest
}

type catalogIndexSnapshot struct {
	watermark          controlstore.Watermark
	docsByID           map[protocol.ResourceID]*indexedDocEntry
	baseResources      map[protocol.ResourceID]baseResourceEntry
	typeCounts         map[protocol.ResourceType]int
	sortedResourceIDs  []protocol.ResourceID
	claims             []claimRow
	textByID           map[protocol.ResourceID]string
	tokenized          map[protocol.ResourceID]tokenizedDoc
	postings           map[string][]protocol.ResourceID
	embeddingsModel    string
	embeddingsByDigest map[protocol.ContentDigest][]float64
	embeddingRefCount  map[protocol.ContentDigest]int
}

// NewCatalogEngine creates a pure-Go incremental hybrid primitive backend.
func NewCatalogEngine(opts CatalogOptions) (*CatalogEngine, error) {
	if opts.Store == nil {
		return nil, fmt.Errorf("hybrid catalog engine requires a controlstore.Store")
	}
	if strings.TrimSpace(opts.TenantID) == "" || strings.TrimSpace(opts.KnowledgeBaseID) == "" {
		return nil, fmt.Errorf("hybrid catalog engine requires tenant_id and knowledge_base_id")
	}
	recallOpts, err := normalizeRecallPluginOptions(opts.RecallPlugin)
	if err != nil {
		return nil, fmt.Errorf("hybrid catalog engine recall plugin: %w", err)
	}
	return &CatalogEngine{
		store:        opts.Store,
		tenantID:     opts.TenantID,
		kbID:         opts.KnowledgeBaseID,
		vectorScorer: opts.VectorScorer,
		recallOpts:   recallOpts,
	}, nil
}

// CurrentRevision returns the catalog_revision currently materialized in memory
// (0 if no snapshot has been loaded yet).
func (e *CatalogEngine) CurrentRevision() int64 {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.current == nil {
		return 0
	}
	return e.current.watermark.CatalogRevision
}

// Discover returns a sorted, paginated slice of body-free resource handles
// using O(log N) binary search over the current MVCC snapshot.
func (e *CatalogEngine) Discover(ctx context.Context, req primitive.DiscoverRequest) (primitive.DiscoverResult, error) {
	if err := req.Validate(); err != nil {
		return primitive.DiscoverResult{}, err
	}
	snap, err := e.syncSnapshot(ctx)
	if err != nil {
		return primitive.DiscoverResult{}, err
	}
	if req.Authorization.TenantID != e.tenantID || req.Authorization.KnowledgeBaseID != e.kbID {
		return primitive.DiscoverResult{}, fmt.Errorf("%w: authorization scope does not match catalog engine", primitive.ErrInvalidGraphBinding)
	}
	if req.Authorization.ACLWatermark != snap.watermark.ACLWatermark() {
		return primitive.DiscoverResult{}, fmt.Errorf("%w: authorization ACL watermark %q does not match catalog %q",
			primitive.ErrInvalidGraphBinding, req.Authorization.ACLWatermark, snap.watermark.ACLWatermark())
	}

	typeAllowed := make(map[protocol.ResourceType]struct{}, len(req.ResourceTypes))
	for _, rt := range req.ResourceTypes {
		typeAllowed[rt] = struct{}{}
	}

	startIdx := 0
	if req.AfterResourceID != "" {
		startIdx = sort.Search(len(snap.sortedResourceIDs), func(i int) bool {
			return snap.sortedResourceIDs[i] > req.AfterResourceID
		})
	}

	projVer := snap.watermark.ProjectionVersion()
	aclVer := snap.watermark.ACLWatermark()

	matched := make([]protocol.ResourceHandle, 0, req.Limit)
	complete := true
	for i := startIdx; i < len(snap.sortedResourceIDs); i++ {
		base := snap.baseResources[snap.sortedResourceIDs[i]]
		if _, ok := typeAllowed[base.Type]; !ok {
			continue
		}
		if len(matched) == req.Limit {
			complete = false
			break
		}
		matched = append(matched, base.stamp(projVer, aclVer))
	}

	result := primitive.DiscoverResult{
		Mode:      Mode,
		Resources: matched,
		Complete:  complete,
	}
	if err := result.ValidateFor(req); err != nil {
		return primitive.DiscoverResult{}, err
	}
	return result, nil
}

// Retrieve scores and ranks ONLY pre-authorized req.AllowedResources using
// scoped BM25 and optional pre-filtered Vector RRF fusion over the MVCC snapshot.
func (e *CatalogEngine) Retrieve(ctx context.Context, req primitive.RetrieveRequest) (primitive.RetrieveResult, error) {
	if err := req.Validate(); err != nil {
		return primitive.RetrieveResult{}, err
	}
	snap, err := e.syncSnapshot(ctx)
	if err != nil {
		return primitive.RetrieveResult{}, err
	}
	if req.Authorization.ACLWatermark != snap.watermark.ACLWatermark() {
		return primitive.RetrieveResult{}, fmt.Errorf("%w: authorization ACL watermark mismatch", primitive.ErrInvalidGraphBinding)
	}

	allowedIDs := make([]protocol.ResourceID, len(req.AllowedResources))
	for idx, handle := range req.AllowedResources {
		base, ok := snap.baseResources[handle.ResourceID]
		if !ok || !base.matchesHandle(handle) {
			return primitive.RetrieveResult{}, fmt.Errorf("%w: allowed resource %s is stale or absent", primitive.ErrInvalidGraphBinding, handle.ResourceID)
		}
		allowedIDs[idx] = handle.ResourceID
	}

	projVer := snap.watermark.ProjectionVersion()
	aclVer := snap.watermark.ACLWatermark()
	finalScores, err := e.scoreAllowedResources(ctx, snap, req.Query, "", req.Limit, allowedIDs, projVer, aclVer)
	if err != nil {
		return primitive.RetrieveResult{}, err
	}

	candidates := make([]primitive.CandidateHandle, 0, len(allowedIDs))
	for _, handle := range req.AllowedResources {
		score := finalScores[handle.ResourceID]
		if score <= 0 {
			continue
		}
		if score > 1 {
			score = 1
		}
		candidates = append(candidates, primitive.CandidateHandle{
			Resource: handle,
			Score:    score,
		})
	}
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].Score != candidates[j].Score {
			return candidates[i].Score > candidates[j].Score
		}
		return candidates[i].Resource.ResourceID < candidates[j].Resource.ResourceID
	})
	if len(candidates) > req.Limit {
		candidates = candidates[:req.Limit]
	}

	result := primitive.RetrieveResult{
		Mode:       Mode,
		Candidates: candidates,
	}
	if err := result.ValidateFor(req); err != nil {
		return primitive.RetrieveResult{}, err
	}
	return result, nil
}

// ActiveResourceCountForTypes returns the exact O(1) active resource count in
// the current MVCC snapshot matching resourceTypes after validating tenant,
// knowledge base, and ACL watermark binding.
func (e *CatalogEngine) ActiveResourceCountForTypes(
	ctx context.Context,
	authorization protocol.AuthorizationContext,
	resourceTypes []protocol.ResourceType,
) (int, error) {
	if err := authorization.Validate(); err != nil {
		return 0, fmt.Errorf("%w: %v", primitive.ErrInvalidGraphBinding, err)
	}
	snap, err := e.syncSnapshot(ctx)
	if err != nil {
		return 0, err
	}
	if authorization.TenantID != e.tenantID || authorization.KnowledgeBaseID != e.kbID {
		return 0, fmt.Errorf("%w: authorization scope does not match catalog engine", primitive.ErrInvalidGraphBinding)
	}
	if authorization.ACLWatermark != snap.watermark.ACLWatermark() {
		return 0, fmt.Errorf("%w: authorization ACL watermark %q does not match catalog %q",
			primitive.ErrInvalidGraphBinding, authorization.ACLWatermark, snap.watermark.ACLWatermark())
	}
	total := 0
	for _, rt := range resourceTypes {
		total += snap.typeCounts[rt]
	}
	return total, nil
}

// RetrievePreAuthorized filters the MVCC snapshot in-place by req.ResourceTypes,
// pre-authorized req.AllowedAuthzIDs, and optional req.PathPrefix before running
// strictly scoped BM25 + optional pre-filtered Vector RRF ranking. Because
// unauthorized resources never enter allowedIDs and handles are stamped lazily
// only for winning candidates (or vector scoring), this scales smoothly beyond
// 10,000 entities while preserving bit-for-bit score parity with Discover+Retrieve.
func (e *CatalogEngine) RetrievePreAuthorized(
	ctx context.Context,
	req primitive.PreAuthorizedRetrieveRequest,
) (primitive.PreAuthorizedRetrieveResult, error) {
	if err := req.Validate(); err != nil {
		return primitive.PreAuthorizedRetrieveResult{}, err
	}
	snap, err := e.syncSnapshot(ctx)
	if err != nil {
		return primitive.PreAuthorizedRetrieveResult{}, err
	}
	if req.Authorization.TenantID != e.tenantID || req.Authorization.KnowledgeBaseID != e.kbID {
		return primitive.PreAuthorizedRetrieveResult{}, fmt.Errorf("%w: authorization scope does not match catalog engine", primitive.ErrInvalidGraphBinding)
	}
	if req.Authorization.ACLWatermark != snap.watermark.ACLWatermark() {
		return primitive.PreAuthorizedRetrieveResult{}, fmt.Errorf("%w: authorization ACL watermark %q does not match catalog %q",
			primitive.ErrInvalidGraphBinding, req.Authorization.ACLWatermark, snap.watermark.ACLWatermark())
	}

	typeAllowed := make(map[protocol.ResourceType]struct{}, len(req.ResourceTypes))
	for _, rt := range req.ResourceTypes {
		typeAllowed[rt] = struct{}{}
	}

	projVer := snap.watermark.ProjectionVersion()
	aclVer := snap.watermark.ACLWatermark()

	var (
		evaluatedCount  int
		authorizedCount int
		deniedCount     int
		allowedIDs      []protocol.ResourceID
	)

	for _, resID := range snap.sortedResourceIDs {
		base := snap.baseResources[resID]
		if _, ok := typeAllowed[base.Type]; !ok {
			continue
		}
		evaluatedCount++
		if _, allowed := req.AllowedAuthzIDs[base.AuthorizationID]; !allowed {
			deniedCount++
			continue
		}
		authorizedCount++
		if req.PathPrefix != "" && !protocol.MatchesQueryPathPrefix(base.SourceKey, req.PathPrefix) {
			continue
		}
		allowedIDs = append(allowedIDs, resID)
	}

	if len(allowedIDs) == 0 {
		return primitive.PreAuthorizedRetrieveResult{
			Mode:            Mode,
			EvaluatedCount:  evaluatedCount,
			AuthorizedCount: authorizedCount,
			DeniedCount:     deniedCount,
		}, nil
	}

	finalScores, err := e.scoreAllowedResources(ctx, snap, req.Query, req.PathPrefix, req.Limit, allowedIDs, projVer, aclVer)
	if err != nil {
		return primitive.PreAuthorizedRetrieveResult{}, err
	}

	type scoredID struct {
		id    protocol.ResourceID
		score float64
	}
	scored := make([]scoredID, 0, len(finalScores))
	for _, resID := range allowedIDs {
		score := finalScores[resID]
		if score <= 0 {
			continue
		}
		if score > 1 {
			score = 1
		}
		scored = append(scored, scoredID{id: resID, score: score})
	}
	sort.Slice(scored, func(i, j int) bool {
		if scored[i].score != scored[j].score {
			return scored[i].score > scored[j].score
		}
		return scored[i].id < scored[j].id
	})
	if len(scored) > req.Limit {
		scored = scored[:req.Limit]
	}

	candidates := make([]primitive.CandidateHandle, len(scored))
	for i, s := range scored {
		candidates[i] = primitive.CandidateHandle{
			Resource: snap.baseResources[s.id].stamp(projVer, aclVer),
			Score:    s.score,
		}
	}

	res := primitive.PreAuthorizedRetrieveResult{
		Mode:            Mode,
		Candidates:      candidates,
		EvaluatedCount:  evaluatedCount,
		AuthorizedCount: authorizedCount,
		DeniedCount:     deniedCount,
	}
	if err := res.ValidateFor(req); err != nil {
		return primitive.PreAuthorizedRetrieveResult{}, err
	}
	return res, nil
}

const (
	// partOfTransitionScore preserves 100% of a matched body statement's
	// relevance score when lifting intra-document to its owning DocumentEntity.
	partOfTransitionScore = 1.0

	// crossDocClaimTransitionScore applies a deterministic per-hop decay to
	// cross-document Claim edges so direct document matches outrank 1-hop
	// neighbors, which in turn outrank deeper multi-hop neighbors.
	crossDocClaimTransitionScore = 0.85

	// crossDocIndexClaimTransitionScore applies stronger decay to cross-document
	// links pointing into directory/index pages (README.md, index.md) so
	// back-to-TOC links do not crowd substantive articles out of top results.
	crossDocIndexClaimTransitionScore = 0.40

	// indexDocScoreFactor gently demotes directory/index pages (README.md,
	// index.md) on substantive topic queries while still letting them surface
	// when no substantive doc matches or when the query targets an index/TOC.
	indexDocScoreFactor = 0.55
)

func isIndexDocumentSourceKey(sourceKey string) bool {
	base := strings.ToLower(path.Base(strings.TrimSpace(sourceKey)))
	return base == "readme.md" || base == "index.md"
}

func queryTargetsIndexDocument(query string) bool {
	lower := strings.ToLower(query)
	for _, marker := range []string{"readme", "index", "目录", "索引", "导航"} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func applyDocumentCorroboration(
	allowedIDs []protocol.ResourceID,
	baseResources map[protocol.ResourceID]baseResourceEntry,
	scores map[protocol.ResourceID]float64,
) map[protocol.ResourceID]float64 {
	if len(scores) < 2 {
		return scores
	}
	type docUnitScore struct {
		id    protocol.ResourceID
		score float64
	}
	type docUnitKey struct {
		docID protocol.ResourceID
		rtype protocol.ResourceType
	}
	unitsByDoc := make(map[docUnitKey][]docUnitScore)
	docContainerIDs := make(map[protocol.ResourceID][]protocol.ResourceID)
	for _, id := range allowedIDs {
		sc := scores[id]
		if sc <= 0 {
			continue
		}
		base, ok := baseResources[id]
		if !ok || base.DocID == "" {
			continue
		}
		if base.Type == protocol.ResourceDocument || base.IsDocEntity {
			docContainerIDs[base.DocID] = append(docContainerIDs[base.DocID], id)
			continue
		}
		if base.Type == protocol.ResourceChunk || base.Type == protocol.ResourceEntity {
			k := docUnitKey{docID: base.DocID, rtype: base.Type}
			unitsByDoc[k] = append(unitsByDoc[k], docUnitScore{id: id, score: sc})
		}
	}

	var adjusted map[protocol.ResourceID]float64
	ensureAdjusted := func() map[protocol.ResourceID]float64 {
		if adjusted == nil {
			adjusted = make(map[protocol.ResourceID]float64, len(scores))
			for k, v := range scores {
				adjusted[k] = v
			}
		}
		return adjusted
	}

	docBonus := make(map[protocol.ResourceID]float64)
	for k, units := range unitsByDoc {
		if len(units) < 2 {
			continue
		}
		sort.Slice(units, func(i, j int) bool {
			if units[i].score != units[j].score {
				return units[i].score > units[j].score
			}
			return units[i].id < units[j].id
		})
		bonus := 0.08 * units[1].score
		if len(units) >= 3 {
			bonus += 0.04 * units[2].score
		}
		if bonus <= 0 {
			continue
		}
		out := ensureAdjusted()
		boosted := units[0].score + bonus
		if boosted > 1.0 {
			boosted = 1.0
		}
		out[units[0].id] = boosted
		if bonus > docBonus[k.docID] {
			docBonus[k.docID] = bonus
		}
	}
	if adjusted == nil {
		return scores
	}
	for docID, bonus := range docBonus {
		for _, containerID := range docContainerIDs[docID] {
			if prev := adjusted[containerID]; prev > 0 {
				boosted := prev + bonus
				if boosted > 1.0 {
					boosted = 1.0
				}
				adjusted[containerID] = boosted
			}
		}
	}
	return adjusted
}

func applySourceStructureAdjustments(
	query string,
	allowedIDs []protocol.ResourceID,
	baseResources map[protocol.ResourceID]baseResourceEntry,
	scores map[protocol.ResourceID]float64,
) map[protocol.ResourceID]float64 {
	if len(scores) == 0 || queryTargetsIndexDocument(query) {
		return scores
	}
	adjusted := make(map[protocol.ResourceID]float64, len(scores))
	for _, id := range allowedIDs {
		score, ok := scores[id]
		if !ok || score <= 0 {
			continue
		}
		if base, exists := baseResources[id]; exists && isIndexDocumentSourceKey(base.SourceKey) {
			score *= indexDocScoreFactor
		}
		adjusted[id] = score
	}
	return adjusted
}

// Expand executes one deterministic structural hop over the MVCC snapshot's
// source-backed claim edges.
func (e *CatalogEngine) Expand(ctx context.Context, req primitive.ExpandRequest) (primitive.ExpandResult, error) {
	if err := req.Validate(); err != nil {
		return primitive.ExpandResult{}, err
	}
	snap, err := e.syncSnapshot(ctx)
	if err != nil {
		return primitive.ExpandResult{}, err
	}
	plan := req.Operation.Parameters
	if plan.IdentityVersion != protocol.GraphBindingContractVersion {
		return primitive.ExpandResult{}, fmt.Errorf("%w: unsupported identity version", primitive.ErrInvalidGraphBinding)
	}
	if req.Authorization.ACLWatermark != snap.watermark.ACLWatermark() {
		return primitive.ExpandResult{}, fmt.Errorf("%w: authorization ACL watermark mismatch", primitive.ErrInvalidGraphBinding)
	}
	partOfPred, err := protocol.NewClaimPredicateKey(string(protocol.ClaimPredicatePartOf))
	if err != nil {
		return primitive.ExpandResult{}, fmt.Errorf("%w: part_of predicate: %v", primitive.ErrInvalidGraphBinding, err)
	}

	frontierScores := make(map[protocol.ResourceID]float64, len(req.Frontier))
	for _, candidate := range req.Frontier {
		base, ok := snap.baseResources[candidate.Resource.ResourceID]
		if !ok || !base.matchesHandle(candidate.Resource) {
			return primitive.ExpandResult{}, fmt.Errorf("%w: frontier resource %s is stale or absent", primitive.ErrInvalidGraphBinding, candidate.Resource.ResourceID)
		}
		frontierScores[candidate.Resource.ResourceID] = candidate.Score
	}

	predicates := make(map[protocol.ClaimPredicateKey]struct{}, len(plan.PredicateKeys))
	for _, key := range plan.PredicateKeys {
		predicates[key] = struct{}{}
	}
	kinds := make(map[protocol.GraphResourceKind]struct{}, len(plan.ResourceKinds))
	for _, kind := range plan.ResourceKinds {
		kinds[kind] = struct{}{}
	}

	matching := make([]claimRow, 0)
	for _, claim := range snap.claims {
		if _, ok := predicates[claim.PredicateKey]; !ok {
			continue
		}
		if !claimMatchesFilters(claim, plan.Filters) {
			continue
		}
		claimBase, okClaim := snap.baseResources[claim.ClaimResourceID]
		objBase, okObj := snap.baseResources[claim.ObjectResourceID]
		if !okClaim || !okObj {
			continue
		}
		if claimBase.Type != protocol.ResourceClaim || objBase.Type != protocol.ResourceEntity {
			return primitive.ExpandResult{}, fmt.Errorf("%w: invalid claim edge shape", primitive.ErrInvalidGraphBinding)
		}
		if req.Phase == primitive.ExpandPhaseEntityToClaim {
			if _, ok := frontierScores[claim.SubjectResourceID]; !ok {
				continue
			}
			_, allowClaim := kinds[protocol.GraphResourceClaim]
			_, allowObj := kinds[protocol.GraphResourceKind(objBase.Type)]
			if !allowClaim && !allowObj {
				continue
			}
		} else {
			if _, ok := frontierScores[claim.ClaimResourceID]; !ok {
				continue
			}
			if _, allowObj := kinds[protocol.GraphResourceKind(objBase.Type)]; !allowObj {
				continue
			}
		}
		matching = append(matching, claim)
	}

	sort.SliceStable(matching, func(i, j int) bool {
		left, right := matching[i], matching[j]
		if req.Phase == primitive.ExpandPhaseEntityToClaim {
			leftPartOf := left.PredicateKey == partOfPred
			rightPartOf := right.PredicateKey == partOfPred
			if leftPartOf != rightPartOf {
				return leftPartOf
			}
			lScore := frontierScores[left.SubjectResourceID]
			rScore := frontierScores[right.SubjectResourceID]
			if lScore != rScore {
				return lScore > rScore
			}
		} else {
			lScore := frontierScores[left.ClaimResourceID]
			rScore := frontierScores[right.ClaimResourceID]
			if lScore != rScore {
				return lScore > rScore
			}
		}
		return compareClaimRows(left, right, plan.Order) < 0
	})

	selectedTargets := make(map[protocol.ResourceID]struct{})
	for _, claim := range matching {
		targetID := claim.ObjectResourceID
		if req.Phase == primitive.ExpandPhaseEntityToClaim {
			targetID = claim.ClaimResourceID
		}
		if _, seen := selectedTargets[targetID]; seen {
			continue
		}
		if len(selectedTargets) == req.Limit {
			continue
		}
		selectedTargets[targetID] = struct{}{}
	}

	candidateScores := make(map[protocol.ResourceID]float64, len(selectedTargets))
	expansions := make([]primitive.ExpansionHandle, 0, len(matching))
	for _, claim := range matching {
		sourceID := claim.ClaimResourceID
		targetID := claim.ObjectResourceID
		score := 1.0
		if req.Phase == primitive.ExpandPhaseEntityToClaim {
			sourceID = claim.SubjectResourceID
			targetID = claim.ClaimResourceID
			if claim.PredicateKey == partOfPred {
				score = partOfTransitionScore
			} else if isIndexDocumentSourceKey(snap.baseResources[claim.ObjectResourceID].SourceKey) {
				score = crossDocIndexClaimTransitionScore
			} else {
				score = crossDocClaimTransitionScore
			}
		}
		if _, ok := selectedTargets[targetID]; !ok {
			continue
		}
		if existing, ok := candidateScores[targetID]; !ok || score > existing {
			candidateScores[targetID] = score
		}
		expansions = append(expansions, primitive.ExpansionHandle{
			FromResourceID:  sourceID,
			ToResourceID:    targetID,
			ClaimResourceID: claim.ClaimResourceID,
			PredicateKey:    claim.PredicateKey,
			Hop:             1,
		})
	}

	projVer := plan.ProjectionVersion
	aclVer := req.Authorization.ACLWatermark
	candidates := make([]primitive.CandidateHandle, 0, len(candidateScores))
	for targetID, score := range candidateScores {
		candidates = append(candidates, primitive.CandidateHandle{
			Resource: snap.baseResources[targetID].stamp(projVer, aclVer),
			Score:    score,
		})
	}
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].Score != candidates[j].Score {
			return candidates[i].Score > candidates[j].Score
		}
		return candidates[i].Resource.ResourceID < candidates[j].Resource.ResourceID
	})
	sort.Slice(expansions, func(i, j int) bool {
		left, right := expansions[i], expansions[j]
		if left.Hop != right.Hop {
			return left.Hop < right.Hop
		}
		if left.FromResourceID != right.FromResourceID {
			return left.FromResourceID < right.FromResourceID
		}
		if left.ToResourceID != right.ToResourceID {
			return left.ToResourceID < right.ToResourceID
		}
		if left.ClaimResourceID != right.ClaimResourceID {
			return left.ClaimResourceID < right.ClaimResourceID
		}
		return left.PredicateKey < right.PredicateKey
	})

	result := primitive.ExpandResult{
		Mode:       Mode,
		Candidates: candidates,
		Expansions: expansions,
	}
	if err := result.ValidateFor(req); err != nil {
		return primitive.ExpandResult{}, err
	}
	return result, nil
}

func (e *CatalogEngine) syncSnapshot(ctx context.Context) (*catalogIndexSnapshot, error) {
	if e == nil || e.store == nil {
		return nil, fmt.Errorf("%w: hybrid catalog engine is unavailable", primitive.ErrInvalidGraphBinding)
	}
	if ctx == nil {
		return nil, fmt.Errorf("%w: context is required", primitive.ErrInvalidGraphBinding)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	wm, err := e.store.CurrentWatermark(ctx, e.tenantID, e.kbID)
	if err != nil {
		return nil, fmt.Errorf("%w: read catalog watermark: %v", primitive.ErrInvalidGraphBinding, err)
	}

	e.mu.RLock()
	cur := e.current
	e.mu.RUnlock()
	if cur != nil && cur.watermark.CatalogRevision == wm.CatalogRevision {
		if cur.watermark.AuthzEpoch == wm.AuthzEpoch {
			return cur, nil
		}
		// Only authz_epoch changed: zero-copy shallow watermark update.
		e.mu.Lock()
		if e.current != nil && e.current.watermark.CatalogRevision == wm.CatalogRevision {
			next := *e.current
			next.watermark = wm
			e.current = &next
			e.mu.Unlock()
			return &next, nil
		}
		e.mu.Unlock()
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	if e.current != nil && e.current.watermark.CatalogRevision == wm.CatalogRevision {
		if e.current.watermark.AuthzEpoch != wm.AuthzEpoch {
			next := *e.current
			next.watermark = wm
			e.current = &next
		}
		return e.current, nil
	}

	if e.current == nil || wm.CatalogRevision < e.current.watermark.CatalogRevision {
		snapWM, docs, err := e.store.LoadCatalogSnapshot(ctx, e.tenantID, e.kbID)
		if err != nil {
			return nil, fmt.Errorf("%w: load catalog snapshot: %v", primitive.ErrInvalidGraphBinding, err)
		}
		built, err := buildCatalogSnapshot(snapWM, docs)
		if err != nil {
			return nil, err
		}
		e.current = built
		return built, nil
	}

	delta, err := e.store.LoadCatalogDelta(ctx, e.tenantID, e.kbID, e.current.watermark.CatalogRevision)
	if err != nil {
		return nil, fmt.Errorf("%w: load catalog delta: %v", primitive.ErrInvalidGraphBinding, err)
	}
	if delta.FullReset {
		built, err := buildCatalogSnapshot(delta.Watermark, delta.UpsertedDocs)
		if err != nil {
			return nil, err
		}
		e.current = built
		return built, nil
	}
	next, err := applyCatalogDelta(e.current, delta)
	if err != nil {
		return nil, err
	}
	e.current = next
	return next, nil
}

func buildCatalogSnapshot(wm controlstore.Watermark, docs []controlstore.DocumentRecord) (*catalogIndexSnapshot, error) {
	snap := &catalogIndexSnapshot{
		watermark:          wm,
		docsByID:           make(map[protocol.ResourceID]*indexedDocEntry, len(docs)),
		baseResources:      make(map[protocol.ResourceID]baseResourceEntry, len(docs)*6),
		textByID:           make(map[protocol.ResourceID]string, len(docs)*6),
		tokenized:          make(map[protocol.ResourceID]tokenizedDoc, len(docs)*6),
		postings:           make(map[string][]protocol.ResourceID),
		embeddingsByDigest: make(map[protocol.ContentDigest][]float64),
		embeddingRefCount:  make(map[protocol.ContentDigest]int),
	}
	for _, doc := range docs {
		if err := indexDocumentIntoSnapshot(snap, doc); err != nil {
			return nil, err
		}
	}
	finalizeCatalogSnapshotIndexes(snap)
	return snap, nil
}

func applyCatalogDelta(prev *catalogIndexSnapshot, delta controlstore.ChangelogDelta) (*catalogIndexSnapshot, error) {
	// Copy-on-Write shallow clone of top-level maps while preserving unchanged
	// tokenizedDoc entries and untouched postings slices!
	next := &catalogIndexSnapshot{
		watermark:          delta.Watermark,
		docsByID:           make(map[protocol.ResourceID]*indexedDocEntry, len(prev.docsByID)+len(delta.UpsertedDocs)),
		baseResources:      make(map[protocol.ResourceID]baseResourceEntry, len(prev.baseResources)),
		textByID:           make(map[protocol.ResourceID]string, len(prev.textByID)),
		tokenized:          make(map[protocol.ResourceID]tokenizedDoc, len(prev.tokenized)),
		postings:           make(map[string][]protocol.ResourceID, len(prev.postings)),
		embeddingsModel:    prev.embeddingsModel,
		embeddingsByDigest: make(map[protocol.ContentDigest][]float64, len(prev.embeddingsByDigest)),
		embeddingRefCount:  make(map[protocol.ContentDigest]int, len(prev.embeddingRefCount)),
	}
	for k, v := range prev.docsByID {
		next.docsByID[k] = v
	}
	for k, v := range prev.baseResources {
		next.baseResources[k] = v
	}
	for k, v := range prev.textByID {
		next.textByID[k] = v
	}
	for k, v := range prev.tokenized {
		next.tokenized[k] = v
	}
	for k, v := range prev.postings {
		next.postings[k] = v
	}
	for k, v := range prev.embeddingsByDigest {
		next.embeddingsByDigest[k] = v
	}
	for k, v := range prev.embeddingRefCount {
		next.embeddingRefCount[k] = v
	}

	// Track which posting terms have been detached so we copy each touched
	// posting slice at most once instead of mutating prev's backing array!
	detachedTerms := make(map[string]bool)
	detachPosting := func(term string) []protocol.ResourceID {
		if !detachedTerms[term] {
			orig := next.postings[term]
			cp := make([]protocol.ResourceID, len(orig))
			copy(cp, orig)
			next.postings[term] = cp
			detachedTerms[term] = true
		}
		return next.postings[term]
	}

	removeDoc := func(docID protocol.ResourceID) {
		old, ok := next.docsByID[docID]
		if !ok {
			return
		}
		delete(next.docsByID, docID)
		for _, resID := range old.resourceIDs {
			if tok, exists := next.tokenized[resID]; exists {
				for term := range tok.tf {
					list := detachPosting(term)
					list = removeSortedResourceID(list, resID)
					if len(list) == 0 {
						delete(next.postings, term)
					} else {
						next.postings[term] = list
					}
				}
				delete(next.tokenized, resID)
			}
			delete(next.baseResources, resID)
			delete(next.textByID, resID)
		}
		for _, dig := range old.embeddingDigests {
			if count := next.embeddingRefCount[dig]; count <= 1 {
				delete(next.embeddingRefCount, dig)
				delete(next.embeddingsByDigest, dig)
			} else {
				next.embeddingRefCount[dig] = count - 1
			}
		}
	}

	for _, id := range delta.RemovedDocIDs {
		removeDoc(id)
	}
	for _, doc := range delta.UpsertedDocs {
		removeDoc(doc.DocID)
		if err := indexDocumentIntoSnapshotWithCoW(next, doc, detachPosting); err != nil {
			return nil, err
		}
	}
	finalizeCatalogSnapshotIndexes(next)
	return next, nil
}

func indexDocumentIntoSnapshot(snap *catalogIndexSnapshot, doc controlstore.DocumentRecord) error {
	return indexDocumentIntoSnapshotWithCoW(snap, doc, func(term string) []protocol.ResourceID {
		return snap.postings[term]
	})
}

func indexDocumentIntoSnapshotWithCoW(
	snap *catalogIndexSnapshot,
	doc controlstore.DocumentRecord,
	getMutablePosting func(term string) []protocol.ResourceID,
) error {
	if doc.State != controlstore.DocumentStateActive {
		return nil
	}
	partOfPred, err := protocol.NewClaimPredicateKey(string(protocol.ClaimPredicatePartOf))
	if err != nil {
		return fmt.Errorf("%w: part_of predicate: %v", primitive.ErrInvalidGraphBinding, err)
	}

	docHex := strings.TrimPrefix(string(doc.ContentDigest), "sha256:")
	if len(docHex) < 24 {
		return fmt.Errorf("%w: invalid document content_digest %q", primitive.ErrInvalidGraphBinding, doc.ContentDigest)
	}
	srcVer := "src_" + docHex[:24]
	docContentVer := "content_" + docHex[:24]

	entry := &indexedDocEntry{
		docID:          doc.DocID,
		resourceIDs:    make([]protocol.ResourceID, 0, 2+len(doc.Chunks)*3+len(doc.CrossClaims)),
		claims:         make([]claimRow, 0, len(doc.Chunks)+len(doc.CrossClaims)),
		embeddingModel: doc.EmbeddingModel,
	}

	docTitle := strings.TrimSpace(doc.Title)
	if docTitle == "" {
		docTitle = doc.SourceKey
	}
	slugText := extractSourceSlugText(doc.SourceKey)

	addRes := func(base baseResourceEntry, rawText string, fields ...fieldText) {
		base.DocID = doc.DocID
		base.SourceKey = doc.SourceKey
		base.Title = docTitle
		snap.baseResources[base.ResourceID] = base
		entry.resourceIDs = append(entry.resourceIDs, base.ResourceID)
		if rawText != "" {
			snap.textByID[base.ResourceID] = rawText
		}
		var tok tokenizedDoc
		if len(fields) > 0 {
			tok = tokenizeWeightedFields(fields...)
		} else if rawText != "" {
			tok = tokenizeText(rawText)
		}
		if len(tok.tf) > 0 {
			snap.tokenized[base.ResourceID] = tok
			for term := range tok.tf {
				list := getMutablePosting(term)
				snap.postings[term] = insertSortedResourceID(list, base.ResourceID)
			}
		}
	}

	// 1. Document handle.
	addRes(baseResourceEntry{
		ResourceID:              doc.DocID,
		Type:                    protocol.ResourceDocument,
		TenantID:                doc.Scope.TenantID,
		KnowledgeBaseID:         doc.Scope.KnowledgeBaseID,
		AuthorizationID:         doc.AuthzObject,
		AuthorizationResourceID: doc.DocID,
		ContentDigest:           doc.ContentDigest,
		SourceVersion:           srcVer,
		ContentVersion:          docContentVer,
	}, docTitle, fieldText{text: docTitle, weight: 3}, fieldText{text: slugText, weight: 2})

	// 2. Document entity handle.
	docTitleDigest := protocol.NewContentDigest(docTitle)
	addRes(baseResourceEntry{
		ResourceID:              doc.DocEntityID,
		IsDocEntity:             true,
		Type:                    protocol.ResourceEntity,
		TenantID:                doc.Scope.TenantID,
		KnowledgeBaseID:         doc.Scope.KnowledgeBaseID,
		AuthorizationID:         "entity:" + string(doc.DocEntityID),
		AuthorizationResourceID: doc.DocEntityID,
		ContentDigest:           docTitleDigest,
		SourceVersion:           srcVer,
		ContentVersion:          contentVersionOf(docTitleDigest),
	}, docTitle, fieldText{text: docTitle, weight: 3}, fieldText{text: slugText, weight: 2})

	// 3. Chunks, Statement entities, and part_of claims.
	for _, ch := range doc.Chunks {
		chVer := contentVersionOf(ch.ChunkDigest)
		chunkFields := []fieldText{
			{text: ch.Text, weight: 1},
			{text: ch.HeadingPath, weight: 2},
		}
		if ch.Ordinal == 0 && slugText != "" {
			chunkFields = append(chunkFields, fieldText{text: slugText, weight: 1})
		}
		addRes(baseResourceEntry{
			ResourceID:              ch.ChunkID,
			Type:                    protocol.ResourceChunk,
			TenantID:                doc.Scope.TenantID,
			KnowledgeBaseID:         doc.Scope.KnowledgeBaseID,
			AuthorizationID:         doc.AuthzObject,
			AuthorizationResourceID: doc.DocID,
			ContentDigest:           ch.ChunkDigest,
			SourceVersion:           srcVer,
			ContentVersion:          chVer,
			HeadingPath:             ch.HeadingPath,
		}, ch.Text, chunkFields...)

		addRes(baseResourceEntry{
			ResourceID:              ch.StatementEntityID,
			Type:                    protocol.ResourceEntity,
			TenantID:                doc.Scope.TenantID,
			KnowledgeBaseID:         doc.Scope.KnowledgeBaseID,
			AuthorizationID:         "entity:" + string(ch.StatementEntityID),
			AuthorizationResourceID: ch.StatementEntityID,
			ContentDigest:           ch.ChunkDigest,
			SourceVersion:           srcVer,
			ContentVersion:          chVer,
			HeadingPath:             ch.HeadingPath,
		}, ch.Text, chunkFields...)

		addRes(baseResourceEntry{
			ResourceID:              ch.PartOfClaimID,
			Type:                    protocol.ResourceClaim,
			TenantID:                doc.Scope.TenantID,
			KnowledgeBaseID:         doc.Scope.KnowledgeBaseID,
			AuthorizationID:         "claim:" + string(ch.PartOfClaimID),
			AuthorizationResourceID: ch.PartOfClaimID,
			ContentDigest:           ch.PartOfClaimDigest,
			SourceVersion:           srcVer,
			ContentVersion:          contentVersionOf(ch.PartOfClaimDigest),
		}, ch.PartOfClaimText)

		entry.claims = append(entry.claims, claimRow{
			ClaimResourceID:          ch.PartOfClaimID,
			SubjectResourceID:        ch.StatementEntityID,
			PredicateKey:             partOfPred,
			ObjectResourceID:         doc.DocEntityID,
			SourceDocumentResourceID: doc.DocID,
			Derivation:               protocol.DerivationAnySupport,
		})
	}

	// 4. Resolved cross-document claims.
	for _, cc := range doc.CrossClaims {
		addRes(baseResourceEntry{
			ResourceID:              cc.ClaimID,
			Type:                    protocol.ResourceClaim,
			TenantID:                doc.Scope.TenantID,
			KnowledgeBaseID:         doc.Scope.KnowledgeBaseID,
			AuthorizationID:         "claim:" + string(cc.ClaimID),
			AuthorizationResourceID: cc.ClaimID,
			ContentDigest:           cc.ContentDigest,
			SourceVersion:           srcVer,
			ContentVersion:          contentVersionOf(cc.ContentDigest),
		}, cc.Text)

		entry.claims = append(entry.claims, claimRow{
			ClaimResourceID:          cc.ClaimID,
			SubjectResourceID:        cc.SubjectEntityID,
			PredicateKey:             cc.PredicateKey,
			ObjectResourceID:         cc.ObjectEntityID,
			SourceDocumentResourceID: doc.DocID,
			Derivation:               protocol.DerivationAnySupport,
		})
	}

	// 5. Optional precomputed chunk vectors.
	if len(doc.ChunkVectors) > 0 {
		if snap.embeddingsModel == "" && doc.EmbeddingModel != "" {
			snap.embeddingsModel = doc.EmbeddingModel
		}
		for dig, vec := range doc.ChunkVectors {
			cp := make([]float64, len(vec))
			copy(cp, vec)
			snap.embeddingsByDigest[dig] = cp
			snap.embeddingRefCount[dig]++
			entry.embeddingDigests = append(entry.embeddingDigests, dig)
		}
	}

	snap.docsByID[doc.DocID] = entry
	return nil
}

func finalizeCatalogSnapshotIndexes(snap *catalogIndexSnapshot) {
	sortedIDs := make([]protocol.ResourceID, 0, len(snap.baseResources))
	typeCounts := make(map[protocol.ResourceType]int, 4)
	for id, base := range snap.baseResources {
		sortedIDs = append(sortedIDs, id)
		typeCounts[base.Type]++
	}
	sort.Slice(sortedIDs, func(i, j int) bool { return sortedIDs[i] < sortedIDs[j] })
	snap.sortedResourceIDs = sortedIDs
	snap.typeCounts = typeCounts

	totalClaims := 0
	docIDs := make([]protocol.ResourceID, 0, len(snap.docsByID))
	for id, entry := range snap.docsByID {
		docIDs = append(docIDs, id)
		totalClaims += len(entry.claims)
	}
	sort.Slice(docIDs, func(i, j int) bool { return docIDs[i] < docIDs[j] })
	claims := make([]claimRow, 0, totalClaims)
	for _, id := range docIDs {
		claims = append(claims, snap.docsByID[id].claims...)
	}
	snap.claims = claims
}

func contentVersionOf(d protocol.ContentDigest) string {
	hexPart := strings.TrimPrefix(string(d), "sha256:")
	if len(hexPart) >= 24 {
		return "content_" + hexPart[:24]
	}
	return "content_" + hexPart
}

func insertSortedResourceID(list []protocol.ResourceID, id protocol.ResourceID) []protocol.ResourceID {
	idx := sort.Search(len(list), func(i int) bool { return list[i] >= id })
	if idx < len(list) && list[idx] == id {
		return list
	}
	list = append(list, "")
	copy(list[idx+1:], list[idx:])
	list[idx] = id
	return list
}

func removeSortedResourceID(list []protocol.ResourceID, id protocol.ResourceID) []protocol.ResourceID {
	idx := sort.Search(len(list), func(i int) bool { return list[i] >= id })
	if idx >= len(list) || list[idx] != id {
		return list
	}
	copy(list[idx:], list[idx+1:])
	return list[:len(list)-1]
}
