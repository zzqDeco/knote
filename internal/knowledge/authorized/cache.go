package authorized

import (
	"crypto/sha256"
	"fmt"
	"sync"
	"time"

	"github.com/zzqDeco/knote/internal/knowledge/primitive"
	"github.com/zzqDeco/knote/internal/protocol"
)

const maxQueryCacheCapacity = 10_000

// QueryCache is a bounded, insertion-ordered cache for authorized query
// results. Entries are only usable through Service, which revalidates every
// authorization and evidence boundary before returning a hit.
//
// Revocations are tracked per resource inside the current cache epoch. When
// the bounded tombstone set reaches maxInvalidations, QueryCache rotates to a
// new epoch (clearing stale entries and tombstones while failing closed any
// in-flight operation started in the previous epoch) instead of permanently
// disabling the cache.
type QueryCache struct {
	mu               sync.Mutex
	capacity         int
	maxInvalidations int
	now              func() time.Time
	epoch            uint64
	nextRevision     uint64
	entries          map[queryCacheKey]queryCacheEntry
	evidenceEntries  map[queryCacheKey]evidenceCacheEntry
	invalidated      map[protocol.ResourceID]struct{}
}

type queryCacheKey struct {
	questionDigest      [sha256.Size]byte
	contractVersion     string
	tenantID            string
	knowledgeBaseID     string
	principalID         string
	authorizationModel  string
	identityWatermark   string
	aclWatermark        string
	agentID             string
	taskID              string
	consistency         protocol.ConsistencyPreference
	retrieverVersion    string
	promptVersion       string
	retrieveLimit       int
	evidenceLimit       int
	traversalPlanDigest traversalPlanDigest
	traversalPathDigest traversalPlanDigest
}

type queryCacheEntry struct {
	revision    uint64
	result      QueryResult
	resourceIDs map[protocol.ResourceID]struct{}
}

type queryCacheSnapshot struct {
	revision uint64
	result   QueryResult
}

type evidenceCacheEntry struct {
	revision    uint64
	expiresAt   time.Time
	result      EvidenceResult
	resourceIDs map[protocol.ResourceID]struct{}
}

type evidenceCacheSnapshot struct {
	revision uint64
	result   EvidenceResult
}

// CacheInvalidationResult contains operational metadata only. It deliberately
// excludes cache keys and content-bearing query or result fields.
type CacheInvalidationResult struct {
	ObservedAt         time.Time     `json:"observed_at"`
	PropagationLatency time.Duration `json:"propagation_latency"`
	RemovedEntries     int           `json:"removed_entries"`
	Epoch              uint64        `json:"epoch,omitempty"`
	EpochRotated       bool          `json:"epoch_rotated,omitempty"`
}

// NewQueryCache creates a bounded cache. Capacity is counted in complete query
// results rather than bytes.
func NewQueryCache(capacity int) (*QueryCache, error) {
	return newQueryCache(capacity, time.Now)
}

func newQueryCache(capacity int, now func() time.Time) (*QueryCache, error) {
	return newQueryCacheWithLimits(capacity, maxQueryCacheCapacity, now)
}

func newQueryCacheWithLimits(capacity int, maxInvalidations int, now func() time.Time) (*QueryCache, error) {
	if capacity < 1 || capacity > maxQueryCacheCapacity {
		return nil, fmt.Errorf("authorized query cache capacity must be between 1 and %d", maxQueryCacheCapacity)
	}
	if maxInvalidations < 1 || maxInvalidations > maxQueryCacheCapacity {
		return nil, fmt.Errorf("authorized query cache invalidation limit must be between 1 and %d", maxQueryCacheCapacity)
	}
	if now == nil {
		return nil, fmt.Errorf("authorized query cache clock is required")
	}
	return &QueryCache{
		capacity:         capacity,
		maxInvalidations: maxInvalidations,
		now:              now,
		epoch:            1,
		entries:          make(map[queryCacheKey]queryCacheEntry, capacity),
		evidenceEntries:  make(map[queryCacheKey]evidenceCacheEntry, capacity),
		invalidated:      make(map[protocol.ResourceID]struct{}),
	}, nil
}

func newQueryCacheKey(
	request protocol.QueryRequest,
	retrieverVersion string,
	promptVersion string,
	retrieveLimit int,
	evidenceLimit int,
	traversalPlanDigest traversalPlanDigest,
	traversalPathDigest traversalPlanDigest,
) queryCacheKey {
	authorization := request.Authorization
	return queryCacheKey{
		questionDigest:      sha256.Sum256([]byte(request.Question)),
		contractVersion:     authorization.Version,
		tenantID:            authorization.TenantID,
		knowledgeBaseID:     authorization.KnowledgeBaseID,
		principalID:         authorization.PrincipalID,
		authorizationModel:  authorization.AuthorizationModelID,
		identityWatermark:   authorization.IdentityWatermark,
		aclWatermark:        authorization.ACLWatermark,
		agentID:             authorization.AgentID,
		taskID:              authorization.TaskID,
		consistency:         authorization.Consistency,
		retrieverVersion:    retrieverVersion,
		promptVersion:       promptVersion,
		retrieveLimit:       retrieveLimit,
		evidenceLimit:       evidenceLimit,
		traversalPlanDigest: traversalPlanDigest,
		traversalPathDigest: traversalPathDigest,
	}
}

func (c *QueryCache) initialized() bool {
	return c != nil && c.capacity > 0 && c.maxInvalidations > 0 && c.epoch > 0 && c.now != nil && c.entries != nil && c.evidenceEntries != nil && c.invalidated != nil
}

// Epoch returns the current monotonic cache generation epoch, or 0 if nil.
func (c *QueryCache) Epoch() uint64 {
	return c.currentEpoch()
}

func (c *QueryCache) currentEpoch() uint64 {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.epoch
}

func (c *QueryCache) get(key queryCacheKey) (queryCacheSnapshot, bool) {
	if c == nil {
		return queryCacheSnapshot{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.entries[key]
	if !ok {
		return queryCacheSnapshot{}, false
	}
	return queryCacheSnapshot{revision: entry.revision, result: cloneQueryResult(entry.result)}, true
}

// put returns false when a revocation tombstone prevents this result from
// becoming current. Service uses the result to fail an in-flight query closed.
func (c *QueryCache) put(key queryCacheKey, result QueryResult) bool {
	return c.putAtEpoch(0, key, result)
}

func (c *QueryCache) putAtEpoch(startEpoch uint64, key queryCacheKey, result QueryResult) bool {
	if c == nil {
		return false
	}
	cloned := cloneQueryResult(result)
	resourceIDs := queryResultResourceIDs(cloned)

	c.mu.Lock()
	defer c.mu.Unlock()
	if startEpoch != 0 && c.epoch != startEpoch {
		return false
	}
	for resourceID := range resourceIDs {
		if _, revoked := c.invalidated[resourceID]; revoked {
			return false
		}
	}
	c.nextRevision++
	if _, exists := c.entries[key]; !exists && len(c.entries) >= c.capacity {
		c.evictOldestLocked()
	}
	c.entries[key] = queryCacheEntry{
		revision: c.nextRevision, result: cloned, resourceIDs: resourceIDs,
	}
	return true
}

func (c *QueryCache) deleteIfRevision(key queryCacheKey, revision uint64) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if entry, ok := c.entries[key]; ok && entry.revision == revision {
		delete(c.entries, key)
	}
}

func (c *QueryCache) containsRevision(key queryCacheKey, revision uint64) bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.entries[key]
	return ok && entry.revision == revision
}

func (c *QueryCache) getEvidence(key queryCacheKey, now time.Time) (evidenceCacheSnapshot, bool) {
	if c == nil || now.IsZero() {
		return evidenceCacheSnapshot{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.evidenceEntries[key]
	if !ok {
		return evidenceCacheSnapshot{}, false
	}
	if now.UTC().After(entry.expiresAt) {
		delete(c.evidenceEntries, key)
		return evidenceCacheSnapshot{}, false
	}
	return evidenceCacheSnapshot{revision: entry.revision, result: cloneEvidenceResult(entry.result)}, true
}

func (c *QueryCache) putEvidenceAtEpoch(startEpoch uint64, key queryCacheKey, result EvidenceResult, ttl time.Duration) bool {
	if c == nil || !c.initialized() || ttl <= 0 {
		return false
	}
	return c.putEvidenceAtEpochAt(startEpoch, key, result, c.now().UTC(), ttl)
}

func (c *QueryCache) putEvidenceAtEpochAt(
	startEpoch uint64,
	key queryCacheKey,
	result EvidenceResult,
	now time.Time,
	ttl time.Duration,
) bool {
	if c == nil || !c.initialized() || ttl <= 0 || now.IsZero() {
		return false
	}
	cloned := cloneEvidenceResult(result)
	resourceIDs := queryEvidenceResourceIDs(cloned)
	expiresAt := now.UTC().Add(ttl)

	c.mu.Lock()
	defer c.mu.Unlock()
	if startEpoch != 0 && c.epoch != startEpoch {
		return false
	}
	for resourceID := range resourceIDs {
		if _, revoked := c.invalidated[resourceID]; revoked {
			return false
		}
	}
	c.nextRevision++
	if _, exists := c.evidenceEntries[key]; !exists && len(c.evidenceEntries) >= c.capacity {
		c.evictOldestEvidenceLocked()
	}
	c.evidenceEntries[key] = evidenceCacheEntry{
		revision:    c.nextRevision,
		expiresAt:   expiresAt,
		result:      cloned,
		resourceIDs: resourceIDs,
	}
	return true
}

func (c *QueryCache) deleteEvidenceIfRevision(key queryCacheKey, revision uint64) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if entry, ok := c.evidenceEntries[key]; ok && entry.revision == revision {
		delete(c.evidenceEntries, key)
	}
}

func (c *QueryCache) containsEvidenceRevision(key queryCacheKey, revision uint64) bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.evidenceEntries[key]
	return ok && entry.revision == revision
}

func (c *QueryCache) containsInvalidatedResource(resourceIDs []protocol.ResourceID) bool {
	return c.containsInvalidatedSince(0, resourceIDs)
}

func (c *QueryCache) containsInvalidatedSince(startEpoch uint64, resourceIDs []protocol.ResourceID) bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if startEpoch != 0 && c.epoch != startEpoch {
		return true
	}
	for _, resourceID := range resourceIDs {
		if _, invalidated := c.invalidated[resourceID]; invalidated {
			return true
		}
	}
	return false
}

// RotateEpoch advances the cache generation, evicting all cached entries and
// bounded tombstones from the prior epoch while failing closed any in-flight
// operations that began before the rotation.
func (c *QueryCache) RotateEpoch(revokedAt time.Time) (CacheInvalidationResult, error) {
	if revokedAt.IsZero() {
		return CacheInvalidationResult{}, fmt.Errorf("rotate authorized query cache epoch requires a timestamp")
	}
	if c == nil || !c.initialized() {
		return CacheInvalidationResult{}, fmt.Errorf("authorized query cache is not initialized")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	observedAt := c.now().UTC()
	if observedAt.IsZero() {
		return CacheInvalidationResult{}, fmt.Errorf("authorized query cache clock returned a zero timestamp")
	}
	removed := len(c.entries) + len(c.evidenceEntries)
	c.epoch++
	clear(c.entries)
	clear(c.evidenceEntries)
	clear(c.invalidated)
	latency := observedAt.Sub(revokedAt.UTC())
	if latency < 0 {
		latency = 0
	}
	return CacheInvalidationResult{
		ObservedAt:         observedAt,
		PropagationLatency: latency,
		RemovedEntries:     removed,
		Epoch:              c.epoch,
		EpochRotated:       true,
	}, nil
}

// InvalidateResource removes every entry whose evidence, provenance, decision,
// citation, or trace references resourceID. Within the current epoch, the
// resource stays tombstoned so an in-flight query cannot repopulate it. When
// the bounded tombstone set reaches maxInvalidations, QueryCache rotates to a
// new epoch (clearing old entries and tombstones and rejecting in-flight reads
// from the prior epoch) and records resourceID in the fresh epoch.
func (c *QueryCache) InvalidateResource(resourceID protocol.ResourceID, revokedAt time.Time) (CacheInvalidationResult, error) {
	if err := resourceID.Validate(); err != nil {
		return CacheInvalidationResult{}, fmt.Errorf("invalidate authorized query cache resource: %w", err)
	}
	if revokedAt.IsZero() {
		return CacheInvalidationResult{}, fmt.Errorf("invalidate authorized query cache requires a revocation timestamp")
	}
	if c == nil || !c.initialized() {
		return CacheInvalidationResult{}, fmt.Errorf("authorized query cache is not initialized")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	observedAt := c.now().UTC()
	if observedAt.IsZero() {
		return CacheInvalidationResult{}, fmt.Errorf("authorized query cache clock returned a zero timestamp")
	}
	if _, exists := c.invalidated[resourceID]; !exists && len(c.invalidated) >= c.maxInvalidations {
		removed := len(c.entries) + len(c.evidenceEntries)
		c.epoch++
		clear(c.entries)
		clear(c.evidenceEntries)
		clear(c.invalidated)
		c.invalidated[resourceID] = struct{}{}
		latency := observedAt.Sub(revokedAt.UTC())
		if latency < 0 {
			latency = 0
		}
		return CacheInvalidationResult{
			ObservedAt:         observedAt,
			PropagationLatency: latency,
			RemovedEntries:     removed,
			Epoch:              c.epoch,
			EpochRotated:       true,
		}, nil
	}
	c.invalidated[resourceID] = struct{}{}
	removed := 0
	for key, entry := range c.entries {
		if _, contains := entry.resourceIDs[resourceID]; !contains {
			continue
		}
		delete(c.entries, key)
		removed++
	}
	for key, entry := range c.evidenceEntries {
		if _, contains := entry.resourceIDs[resourceID]; !contains {
			continue
		}
		delete(c.evidenceEntries, key)
		removed++
	}
	latency := observedAt.Sub(revokedAt.UTC())
	if latency < 0 {
		latency = 0
	}
	return CacheInvalidationResult{
		ObservedAt:         observedAt,
		PropagationLatency: latency,
		RemovedEntries:     removed,
		Epoch:              c.epoch,
	}, nil
}

func (c *QueryCache) evictOldestLocked() {
	var oldestKey queryCacheKey
	var oldestRevision uint64
	found := false
	for key, entry := range c.entries {
		if !found || entry.revision < oldestRevision {
			oldestKey = key
			oldestRevision = entry.revision
			found = true
		}
	}
	if found {
		delete(c.entries, oldestKey)
	}
}

func (c *QueryCache) evictOldestEvidenceLocked() {
	var oldestKey queryCacheKey
	var oldestRevision uint64
	found := false
	for key, entry := range c.evidenceEntries {
		if !found || entry.revision < oldestRevision {
			oldestKey = key
			oldestRevision = entry.revision
			found = true
		}
	}
	if found {
		delete(c.evidenceEntries, oldestKey)
	}
}

func cloneQueryResult(source QueryResult) QueryResult {
	clone := source
	clone.Traversal = nil
	clone.Generation = cloneGeneration(source.Generation)
	clone.Evidence = cloneEvidencePackage(source.Evidence)
	return clone
}

func cloneEvidenceResult(source EvidenceResult) EvidenceResult {
	clone := source
	clone.Traversal = nil
	clone.Evidence = cloneEvidencePackage(source.Evidence)
	if source.Paths != nil {
		clone.Paths = make([]primitive.GeneratePath, len(source.Paths))
		for index, path := range source.Paths {
			clone.Paths[index] = path.Clone()
		}
	}
	return clone
}

func cloneEvidencePackage(source protocol.EvidencePackage) protocol.EvidencePackage {
	clone := source
	clone.Items = cloneEvidenceItems(source.Items)
	clone.SupportingEvidence = cloneEvidenceItems(source.SupportingEvidence)
	if source.Decisions != nil {
		clone.Decisions = append([]protocol.AuthorizationDecision(nil), source.Decisions...)
	}
	return clone
}

func cloneGeneration(source primitive.GenerateResult) primitive.GenerateResult {
	clone := source
	if source.Citations != nil {
		clone.Citations = append([]primitive.CitationHandle(nil), source.Citations...)
	}
	if source.EvidenceResourceIDs != nil {
		clone.EvidenceResourceIDs = append([]protocol.ResourceID(nil), source.EvidenceResourceIDs...)
	}
	if source.Trace.ResourceIDs != nil {
		clone.Trace.ResourceIDs = append([]protocol.ResourceID(nil), source.Trace.ResourceIDs...)
	}
	return clone
}

func cloneEvidenceItems(source []protocol.EvidenceItem) []protocol.EvidenceItem {
	if source == nil {
		return nil
	}
	clone := make([]protocol.EvidenceItem, len(source))
	for itemIndex, item := range source {
		clone[itemIndex] = item
		if item.Supports == nil {
			continue
		}
		clone[itemIndex].Supports = make([]protocol.ProvenanceSupport, len(item.Supports))
		for supportIndex, support := range item.Supports {
			clone[itemIndex].Supports[supportIndex] = support
			if support.Evidence != nil {
				clone[itemIndex].Supports[supportIndex].Evidence = append(
					[]protocol.ResourceHandle(nil), support.Evidence...,
				)
			}
		}
	}
	return clone
}

func queryResultResourceIDs(result QueryResult) map[protocol.ResourceID]struct{} {
	resourceIDs := make(map[protocol.ResourceID]struct{})
	addEvidencePackageResourceIDs(resourceIDs, result.Evidence)
	for _, citation := range result.Generation.Citations {
		if citation.ResourceID != "" {
			resourceIDs[citation.ResourceID] = struct{}{}
		}
	}
	for _, resourceID := range result.Generation.EvidenceResourceIDs {
		if resourceID != "" {
			resourceIDs[resourceID] = struct{}{}
		}
	}
	for _, resourceID := range result.Generation.Trace.ResourceIDs {
		if resourceID != "" {
			resourceIDs[resourceID] = struct{}{}
		}
	}
	return resourceIDs
}

func queryEvidenceResourceIDs(result EvidenceResult) map[protocol.ResourceID]struct{} {
	resourceIDs := make(map[protocol.ResourceID]struct{})
	addEvidencePackageResourceIDs(resourceIDs, result.Evidence)
	for _, path := range result.Paths {
		for _, resource := range path.Resources {
			if resource.ResourceID != "" {
				resourceIDs[resource.ResourceID] = struct{}{}
			}
		}
	}
	return resourceIDs
}

func addEvidencePackageResourceIDs(resourceIDs map[protocol.ResourceID]struct{}, pkg protocol.EvidencePackage) {
	add := func(resourceID protocol.ResourceID) {
		if resourceID != "" {
			resourceIDs[resourceID] = struct{}{}
		}
	}
	addEvidenceItems := func(items []protocol.EvidenceItem) {
		for _, item := range items {
			add(item.Resource.ResourceID)
			add(item.Citation.Resource.ResourceID)
			for _, support := range item.Supports {
				add(support.Resource.ResourceID)
				for _, evidence := range support.Evidence {
					add(evidence.ResourceID)
				}
			}
		}
	}
	addEvidenceItems(pkg.Items)
	addEvidenceItems(pkg.SupportingEvidence)
	for _, decision := range pkg.Decisions {
		add(decision.Resource.ResourceID)
		add(decision.AuthorizationResource.ResourceID)
	}
}
