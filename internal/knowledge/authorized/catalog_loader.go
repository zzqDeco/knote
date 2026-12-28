package authorized

import (
	"context"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"unicode"

	"github.com/zzqDeco/knote/internal/controlstore"
	"github.com/zzqDeco/knote/internal/objectstore"
	"github.com/zzqDeco/knote/internal/protocol"
)

// ArtifactAuthorizationScope identifies the active tenant, knowledge base,
// ACL watermark, and projection version bound to the serving catalog.
type ArtifactAuthorizationScope struct {
	TenantID          string
	KnowledgeBaseID   string
	ACLWatermark      string
	ProjectionVersion string
}

// CatalogRevocationEvent describes one controlstore revocation or retirement
// batch consumed by multi-replica gateway scope synchronization.
type CatalogRevocationEvent struct {
	Epoch       uint64
	Retired     bool
	ResourceIDs []protocol.ResourceID
}

// CatalogEvidenceLoaderOptions configures a tamper-verified EvidenceLoader
// backed by a transactional controlstore.Store and content-addressed
// objectstore.Store.
type CatalogEvidenceLoaderOptions struct {
	Control         controlstore.Store
	Objects         objectstore.Store
	TenantID        string
	KnowledgeBaseID string
}

// CatalogEvidenceLoader materializes evidence items from controlstore metadata
// while cryptographically verifying every protected byte range against the
// immutable SHA-256 blob in objectstore.Store.
type CatalogEvidenceLoader struct {
	control  controlstore.Store
	objects  objectstore.Store
	tenantID string
	kbID     string

	mu      sync.RWMutex
	current *catalogLoaderSnapshot
}

var (
	_ EvidenceLoader        = (*CatalogEvidenceLoader)(nil)
	_ ResourcePathMatcher   = (*CatalogEvidenceLoader)(nil)
	_ SupportingChunkRanker = (*CatalogEvidenceLoader)(nil)
)

type catalogResourceBinding struct {
	handle        protocol.ResourceHandle // stamped with source/content versions; projection/ACL overridden per request
	docID         protocol.ResourceID
	sourceKey     string
	chunkOrdinal  int // >= 0 for chunk, statement entity, part_of claim, or cross claim
	isDocEntity   bool
	isPartOfClaim bool
	crossClaimIdx int // >= 0 for cross claim
}

type catalogLoaderSnapshot struct {
	watermark    controlstore.Watermark
	docs         map[protocol.ResourceID]controlstore.DocumentRecord
	resources    map[protocol.ResourceID]catalogResourceBinding
	docResources map[protocol.ResourceID][]protocol.ResourceID
}

// NewCatalogEvidenceLoader constructs a CatalogEvidenceLoader.
func NewCatalogEvidenceLoader(opts CatalogEvidenceLoaderOptions) (*CatalogEvidenceLoader, error) {
	if opts.Control == nil {
		return nil, fmt.Errorf("catalog evidence loader requires controlstore.Store")
	}
	if opts.Objects == nil {
		return nil, fmt.Errorf("catalog evidence loader requires objectstore.Store")
	}
	if strings.TrimSpace(opts.TenantID) == "" || strings.TrimSpace(opts.KnowledgeBaseID) == "" {
		return nil, fmt.Errorf("catalog evidence loader requires tenant_id and knowledge_base_id")
	}
	return &CatalogEvidenceLoader{
		control:  opts.Control,
		objects:  opts.Objects,
		tenantID: opts.TenantID,
		kbID:     opts.KnowledgeBaseID,
	}, nil
}

// CurrentAuthorizationScope returns the active authorization scope bound to the
// current controlstore watermark.
func (l *CatalogEvidenceLoader) CurrentAuthorizationScope(ctx context.Context) (ArtifactAuthorizationScope, error) {
	if l == nil || l.control == nil || ctx == nil {
		return ArtifactAuthorizationScope{}, fmt.Errorf("catalog evidence loader is unavailable")
	}
	if err := ctx.Err(); err != nil {
		return ArtifactAuthorizationScope{}, err
	}
	wm, err := l.control.CurrentWatermark(ctx, l.tenantID, l.kbID)
	if err != nil {
		return ArtifactAuthorizationScope{}, fmt.Errorf("read catalog watermark: %w", err)
	}
	return ArtifactAuthorizationScope{
		TenantID:          wm.Scope.TenantID,
		KnowledgeBaseID:   wm.Scope.KnowledgeBaseID,
		ACLWatermark:      wm.ACLWatermark(),
		ProjectionVersion: wm.ProjectionVersion(),
	}, nil
}

// ListRevocationsSince returns controlstore revocation/retirement batches with
// epoch strictly greater than afterEpoch along with the current authoritative
// controlstore authorization epoch.
func (l *CatalogEvidenceLoader) ListRevocationsSince(
	ctx context.Context,
	afterEpoch uint64,
) ([]CatalogRevocationEvent, uint64, error) {
	if l == nil || l.control == nil || ctx == nil {
		return nil, 0, fmt.Errorf("catalog evidence loader is unavailable")
	}
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	events, wm, err := l.control.ListRevocationsSince(ctx, l.tenantID, l.kbID, int64(afterEpoch))
	if err != nil {
		return nil, 0, fmt.Errorf("list catalog revocations: %w", err)
	}
	out := make([]CatalogRevocationEvent, 0, len(events))
	for _, ev := range events {
		if ev.Epoch <= 0 {
			continue
		}
		out = append(out, CatalogRevocationEvent{
			Epoch:       uint64(ev.Epoch),
			Retired:     ev.Retired,
			ResourceIDs: append([]protocol.ResourceID(nil), ev.ResourceIDs...),
		})
	}
	var currentEpoch uint64
	if wm.AuthzEpoch > 0 {
		currentEpoch = uint64(wm.AuthzEpoch)
	}
	return out, currentEpoch, nil
}

// ActiveResourceIDs returns the canonical sorted subset of candidates that are
// currently active in the latest catalog snapshot.
func (l *CatalogEvidenceLoader) ActiveResourceIDs(
	ctx context.Context,
	candidates []protocol.ResourceID,
) ([]protocol.ResourceID, error) {
	if l == nil || l.control == nil || ctx == nil {
		return nil, fmt.Errorf("catalog evidence loader is unavailable")
	}
	if len(candidates) == 0 {
		return nil, nil
	}
	snap, err := l.syncSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	seen := make(map[protocol.ResourceID]struct{}, len(candidates))
	out := make([]protocol.ResourceID, 0, len(candidates))
	for _, id := range candidates {
		if _, dup := seen[id]; dup {
			continue
		}
		if _, active := snap.resources[id]; active {
			seen[id] = struct{}{}
			out = append(out, id)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out, nil
}

// Load materializes and cryptographically verifies each requested handle
// against objectstore.Store.
func (l *CatalogEvidenceLoader) Load(ctx context.Context, handles []protocol.ResourceHandle) ([]protocol.EvidenceItem, error) {
	if ctx == nil {
		return nil, fmt.Errorf("catalog evidence load requires a context")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(handles) == 0 {
		return nil, fmt.Errorf("catalog evidence load requires resources")
	}
	snap, err := l.syncSnapshot(ctx)
	if err != nil {
		return nil, err
	}

	memoStore := blobStoreForLoad(ctx, l.objects)
	items := make([]protocol.EvidenceItem, len(handles))
	for i, requested := range handles {
		if requested.Versions.ACL != snap.watermark.ACLWatermark() {
			return nil, fmt.Errorf("resource %s ACL watermark %q does not match current %q",
				requested.ResourceID, requested.Versions.ACL, snap.watermark.ACLWatermark())
		}
		binding, ok := snap.resources[requested.ResourceID]
		if !ok || !bindingMatchesRequested(binding.handle, requested) {
			return nil, fmt.Errorf("resource %s does not match active catalog handle", requested.ResourceID)
		}
		item, err := l.materializeItem(ctx, snap, memoStore, binding, requested)
		if err != nil {
			return nil, err
		}
		if protocol.NewContentDigest(item.Content) != requested.ContentDigest {
			return nil, fmt.Errorf("resource %s content digest mismatch", requested.ResourceID)
		}
		items[i] = item
	}
	return items, nil
}

type requestBlobMemoKey struct{}

type requestBlobMemo struct {
	mu    sync.Mutex
	blobs map[protocol.ContentDigest][]byte
}

func withRequestBlobMemo(ctx context.Context) context.Context {
	if ctx == nil {
		return nil
	}
	if _, ok := ctx.Value(requestBlobMemoKey{}).(*requestBlobMemo); ok {
		return ctx
	}
	return context.WithValue(ctx, requestBlobMemoKey{}, &requestBlobMemo{
		blobs: make(map[protocol.ContentDigest][]byte),
	})
}

func blobStoreForLoad(ctx context.Context, inner objectstore.Store) objectstore.Store {
	if ctx != nil {
		if memo, ok := ctx.Value(requestBlobMemoKey{}).(*requestBlobMemo); ok && memo != nil {
			return &batchMemoObjectStore{
				inner: inner,
				memo:  memo,
			}
		}
	}
	return newBatchMemoObjectStore(inner)
}

// batchMemoObjectStore deduplicates SHA-256 verified GetBlob calls by
// ContentDigest strictly within the lifetime of a single Load or
// RetrieveEvidence invocation.
type batchMemoObjectStore struct {
	inner objectstore.Store
	memo  *requestBlobMemo
}

func newBatchMemoObjectStore(inner objectstore.Store) *batchMemoObjectStore {
	return &batchMemoObjectStore{
		inner: inner,
		memo: &requestBlobMemo{
			blobs: make(map[protocol.ContentDigest][]byte),
		},
	}
}

func (s *batchMemoObjectStore) PutBlob(ctx context.Context, ns objectstore.Namespace, digest protocol.ContentDigest, r io.Reader, size int64) (objectstore.BlobInfo, error) {
	return s.inner.PutBlob(ctx, ns, digest, r, size)
}

func (s *batchMemoObjectStore) GetBlob(ctx context.Context, ns objectstore.Namespace, digest protocol.ContentDigest) ([]byte, error) {
	if ns == objectstore.NamespaceBlobs && s.memo != nil {
		s.memo.mu.Lock()
		cached, ok := s.memo.blobs[digest]
		s.memo.mu.Unlock()
		if ok {
			return cached, nil
		}
	}
	data, err := s.inner.GetBlob(ctx, ns, digest)
	if err != nil {
		return nil, err
	}
	if ns == objectstore.NamespaceBlobs && s.memo != nil {
		s.memo.mu.Lock()
		s.memo.blobs[digest] = data
		s.memo.mu.Unlock()
	}
	return data, nil
}

func (s *batchMemoObjectStore) HeadBlob(ctx context.Context, ns objectstore.Namespace, digest protocol.ContentDigest) (objectstore.BlobInfo, error) {
	return s.inner.HeadBlob(ctx, ns, digest)
}

func (s *batchMemoObjectStore) DeleteBlob(ctx context.Context, ns objectstore.Namespace, digest protocol.ContentDigest) error {
	return s.inner.DeleteBlob(ctx, ns, digest)
}

func (s *batchMemoObjectStore) WalkBlobs(ctx context.Context, ns objectstore.Namespace, fn func(objectstore.BlobInfo) error) error {
	return s.inner.WalkBlobs(ctx, ns, fn)
}

// FilterHandlesByPathPrefix filters an already-authorized slice of resource
// handles to those belonging to documents matching normalizedPrefix.
func (l *CatalogEvidenceLoader) FilterHandlesByPathPrefix(
	ctx context.Context,
	handles []protocol.ResourceHandle,
	normalizedPrefix string,
) ([]protocol.ResourceHandle, error) {
	if normalizedPrefix == "" {
		return handles, nil
	}
	snap, err := l.syncSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	filtered := make([]protocol.ResourceHandle, 0, len(handles))
	for _, h := range handles {
		binding, ok := snap.resources[h.ResourceID]
		if !ok || !bindingMatchesRequested(binding.handle, h) {
			return nil, fmt.Errorf("resource %s does not match active catalog handle", h.ResourceID)
		}
		if protocol.MatchesQueryPathPrefix(binding.sourceKey, normalizedPrefix) {
			filtered = append(filtered, h)
		}
	}
	return filtered, nil
}

// RankSupportingChunks orders candidate supporting chunk handles by lexical
// relevance to query using only the in-memory catalog snapshot (zero blob I/O),
// stably preserving the original handle order on ties or zero matches.
func (l *CatalogEvidenceLoader) RankSupportingChunks(
	ctx context.Context,
	query string,
	handles []protocol.ResourceHandle,
) []protocol.ResourceHandle {
	if l == nil || len(handles) <= 1 || strings.TrimSpace(query) == "" {
		return handles
	}
	queryTerms := weightedSupportingQueryTerms(query)
	if len(queryTerms) == 0 {
		return handles
	}
	snap, err := l.syncSnapshot(ctx)
	if err != nil {
		return handles
	}

	type scoredChunk struct {
		handle protocol.ResourceHandle
		score  float64
		orig   int
	}
	scored := make([]scoredChunk, len(handles))
	anyPositive := false
	for idx, h := range handles {
		sc := scoredChunk{handle: h, orig: idx}
		if binding, ok := snap.resources[h.ResourceID]; ok {
			if doc, docOK := snap.docs[binding.docID]; docOK && binding.chunkOrdinal >= 0 && binding.chunkOrdinal < len(doc.Chunks) {
				ch := doc.Chunks[binding.chunkOrdinal]
				text := ch.Text
				if ch.HeadingPath != "" {
					text = ch.HeadingPath + "\n" + ch.Text
				}
				sc.score = scoreChunkTextForTerms(text, queryTerms)
				if sc.score > 0 {
					anyPositive = true
				}
			}
		}
		scored[idx] = sc
	}
	if !anyPositive {
		return handles
	}
	sort.SliceStable(scored, func(i, j int) bool {
		if scored[i].score != scored[j].score {
			return scored[i].score > scored[j].score
		}
		return scored[i].orig < scored[j].orig
	})
	ranked := make([]protocol.ResourceHandle, len(scored))
	for i, sc := range scored {
		ranked[i] = sc.handle
	}
	return ranked
}

func weightedSupportingQueryTerms(query string) map[string]float64 {
	raw := extractSupportingTokens(query)
	if len(raw) == 0 {
		return nil
	}
	hasMultiChar := false
	for _, tok := range raw {
		if !isSingleHanToken(tok) {
			hasMultiChar = true
			break
		}
	}
	weights := make(map[string]float64, len(raw))
	for _, tok := range raw {
		w := 1.0
		if hasMultiChar && isSingleHanToken(tok) {
			w = 0.20
		}
		if w > weights[tok] {
			weights[tok] = w
		}
	}
	return weights
}

func scoreChunkTextForTerms(text string, queryTerms map[string]float64) float64 {
	tokens := extractSupportingTokens(text)
	if len(tokens) == 0 {
		return 0
	}
	tf := make(map[string]int, len(queryTerms))
	for _, tok := range tokens {
		if _, wanted := queryTerms[tok]; wanted {
			tf[tok]++
		}
	}
	score := 0.0
	for tok, count := range tf {
		bonus := count - 1
		if bonus > 5 {
			bonus = 5
		}
		score += queryTerms[tok] * (1.0 + 0.1*float64(bonus))
	}
	return score
}

func extractSupportingTokens(text string) []string {
	if strings.TrimSpace(text) == "" {
		return nil
	}
	var (
		tokens  []string
		latin   []rune
		prevHan rune
		hasHan  bool
	)
	flushLatin := func() {
		if len(latin) > 0 {
			tokens = append(tokens, string(latin))
			latin = latin[:0]
		}
	}
	resetHan := func() {
		prevHan = 0
		hasHan = false
	}
	for _, r := range text {
		switch {
		case unicode.Is(unicode.Han, r):
			flushLatin()
			tokens = append(tokens, string(r))
			if hasHan {
				tokens = append(tokens, string([]rune{prevHan, r}))
			}
			prevHan = r
			hasHan = true
		case unicode.IsLetter(r) || unicode.IsDigit(r):
			resetHan()
			latin = append(latin, unicode.ToLower(r))
		default:
			flushLatin()
			resetHan()
		}
	}
	flushLatin()
	return tokens
}

func isSingleHanToken(tok string) bool {
	var count int
	var only rune
	for _, r := range tok {
		count++
		if count > 1 {
			return false
		}
		only = r
	}
	return count == 1 && unicode.Is(unicode.Han, only)
}

// ResolveRevocationTargets expands source file paths or folder prefixes into
// the complete sorted set of active resource IDs (including incoming cross-doc
// claims targeting matched documents). Fails closed if any path matches zero
// active documents.
func (l *CatalogEvidenceLoader) ResolveRevocationTargets(
	ctx context.Context,
	sourcePaths []string,
) ([]protocol.ResourceID, error) {
	if len(sourcePaths) == 0 {
		return nil, fmt.Errorf("at least one source path is required")
	}
	prefixes := make([]string, len(sourcePaths))
	for i, raw := range sourcePaths {
		if strings.TrimSpace(raw) == "" {
			return nil, fmt.Errorf("source path cannot be empty")
		}
		normalized, err := protocol.NormalizeQueryPathPrefix(raw)
		if err != nil {
			return nil, fmt.Errorf("source path %q: %w", raw, err)
		}
		prefixes[i] = normalized
	}
	snap, err := l.syncSnapshot(ctx)
	if err != nil {
		return nil, err
	}

	matchedDocIDs := make(map[protocol.ResourceID]struct{})
	for i, prefix := range prefixes {
		count := 0
		for docID, doc := range snap.docs {
			if doc.State != controlstore.DocumentStateActive {
				continue
			}
			if protocol.MatchesQueryPathPrefix(doc.SourceKey, prefix) {
				matchedDocIDs[docID] = struct{}{}
				count++
			}
		}
		if count == 0 {
			return nil, fmt.Errorf("no serving document matches source path %q", sourcePaths[i])
		}
	}

	targetSet := make(map[protocol.ResourceID]struct{})
	for resID, binding := range snap.resources {
		if _, matched := matchedDocIDs[binding.docID]; matched {
			targetSet[resID] = struct{}{}
		}
	}
	// Include incoming cross-document claims targeting any matched document.
	for _, doc := range snap.docs {
		for _, cc := range doc.CrossClaims {
			if _, matched := matchedDocIDs[cc.TargetDocID]; matched {
				targetSet[cc.ClaimID] = struct{}{}
			}
		}
	}

	out := make([]protocol.ResourceID, 0, len(targetSet))
	for id := range targetSet {
		out = append(out, id)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	if len(out) == 0 {
		return nil, fmt.Errorf("no serving resources matched revocation targets")
	}
	return out, nil
}

func (l *CatalogEvidenceLoader) materializeItem(
	ctx context.Context,
	snap *catalogLoaderSnapshot,
	objStore objectstore.Store,
	binding catalogResourceBinding,
	requested protocol.ResourceHandle,
) (protocol.EvidenceItem, error) {
	doc, ok := snap.docs[binding.docID]
	if !ok || doc.State != controlstore.DocumentStateActive {
		return protocol.EvidenceItem{}, fmt.Errorf("owning document %s is not active", binding.docID)
	}
	projVer := requested.Versions.Projection
	aclVer := requested.Versions.ACL

	stamp := func(resID protocol.ResourceID) (protocol.ResourceHandle, error) {
		b, exists := snap.resources[resID]
		if !exists {
			return protocol.ResourceHandle{}, fmt.Errorf("supporting resource %s is not active", resID)
		}
		h := b.handle
		h.Versions.Projection = projVer
		h.Versions.Index = projVer
		h.Versions.Graph = projVer
		h.Versions.ACL = aclVer
		return h, nil
	}

	docHandle, err := stamp(doc.DocID)
	if err != nil {
		return protocol.EvidenceItem{}, err
	}

	verifyChunkSlice := func(ch controlstore.ChunkRecord) (string, error) {
		slice, err := objectstore.SliceVerifiedBlob(
			ctx, objStore, objectstore.NamespaceBlobs, doc.ContentDigest,
			int64(ch.Span[0]), int64(ch.Span[1]-ch.Span[0]),
		)
		if err != nil {
			return "", fmt.Errorf("verify chunk %s from objectstore: %w", ch.ChunkID, err)
		}
		if objectstore.DigestBytes(slice) != ch.ChunkDigest {
			return "", fmt.Errorf("chunk %s objectstore slice digest mismatch", ch.ChunkID)
		}
		return string(slice), nil
	}

	var (
		content  string
		supports []protocol.ProvenanceSupport
		meta     protocol.EvidenceMetadata
	)
	meta.SourcePath = doc.SourceKey
	meta.Title = doc.Title

	switch requested.Type {
	case protocol.ResourceDocument:
		raw, err := objStore.GetBlob(ctx, objectstore.NamespaceBlobs, doc.ContentDigest)
		if err != nil {
			return protocol.EvidenceItem{}, fmt.Errorf("verify document %s from objectstore: %w", doc.DocID, err)
		}
		content = string(raw)
		supports = []protocol.ProvenanceSupport{{
			SupportID: "document-" + string(doc.DocID),
			Resource:  docHandle,
			Evidence:  []protocol.ResourceHandle{docHandle},
			Complete:  true,
		}}

	case protocol.ResourceChunk:
		ch := doc.Chunks[binding.chunkOrdinal]
		verifiedText, err := verifyChunkSlice(ch)
		if err != nil {
			return protocol.EvidenceItem{}, err
		}
		content = verifiedText
		supports = []protocol.ProvenanceSupport{{
			SupportID: "chunk-" + string(doc.DocID),
			Resource:  docHandle,
			Evidence:  []protocol.ResourceHandle{docHandle},
			Complete:  true,
		}}
		meta.HeadingPath = ch.HeadingPath
		meta.Span = ch.Span
		meta.LineSpan = ch.LineSpan

	case protocol.ResourceEntity:
		if binding.isDocEntity {
			// Verify the backing document blob is intact in objectstore.
			if _, err := objStore.GetBlob(ctx, objectstore.NamespaceBlobs, doc.ContentDigest); err != nil {
				return protocol.EvidenceItem{}, fmt.Errorf("verify document entity %s blob: %w", doc.DocID, err)
			}
			title := strings.TrimSpace(doc.Title)
			if title == "" {
				title = doc.SourceKey
			}
			content = title
			chunkOrder := make([]controlstore.ChunkRecord, len(doc.Chunks))
			copy(chunkOrder, doc.Chunks)
			sort.Slice(chunkOrder, func(i, j int) bool { return chunkOrder[i].ChunkID < chunkOrder[j].ChunkID })
			supports = make([]protocol.ProvenanceSupport, len(chunkOrder))
			for i, ch := range chunkOrder {
				chHandle, err := stamp(ch.ChunkID)
				if err != nil {
					return protocol.EvidenceItem{}, err
				}
				supports[i] = protocol.ProvenanceSupport{
					SupportID: "entity-" + string(ch.ChunkID),
					Resource:  docHandle,
					Evidence:  []protocol.ResourceHandle{chHandle},
					Complete:  true,
				}
			}
		} else {
			ch := doc.Chunks[binding.chunkOrdinal]
			verifiedText, err := verifyChunkSlice(ch)
			if err != nil {
				return protocol.EvidenceItem{}, err
			}
			chHandle, err := stamp(ch.ChunkID)
			if err != nil {
				return protocol.EvidenceItem{}, err
			}
			content = verifiedText
			supports = []protocol.ProvenanceSupport{{
				SupportID: "entity-" + string(ch.ChunkID),
				Resource:  docHandle,
				Evidence:  []protocol.ResourceHandle{chHandle},
				Complete:  true,
			}}
			meta.HeadingPath = ch.HeadingPath
			meta.Span = ch.Span
			meta.LineSpan = ch.LineSpan
		}

	case protocol.ResourceClaim:
		ch := doc.Chunks[binding.chunkOrdinal]
		if _, err := verifyChunkSlice(ch); err != nil {
			return protocol.EvidenceItem{}, err
		}
		chHandle, err := stamp(ch.ChunkID)
		if err != nil {
			return protocol.EvidenceItem{}, err
		}
		if binding.isPartOfClaim {
			content = ch.PartOfClaimText
		} else {
			cc := doc.CrossClaims[binding.crossClaimIdx]
			if _, ok := snap.docs[cc.TargetDocID]; !ok {
				return protocol.EvidenceItem{}, fmt.Errorf("cross-claim %s target document %s is no longer active", cc.ClaimID, cc.TargetDocID)
			}
			content = cc.Text
		}
		supports = []protocol.ProvenanceSupport{{
			SupportID: "support-" + string(ch.ChunkID),
			Resource:  docHandle,
			Evidence:  []protocol.ResourceHandle{chHandle},
			Complete:  true,
		}}
		meta.HeadingPath = ch.HeadingPath
		meta.Span = ch.Span
		meta.LineSpan = ch.LineSpan

	default:
		return protocol.EvidenceItem{}, fmt.Errorf("resource %s type %q is unsupported by catalog loader", requested.ResourceID, requested.Type)
	}

	item := protocol.EvidenceItem{
		Resource:   requested,
		Content:    content,
		Derivation: protocol.DerivationAnySupport,
		Supports:   supports,
		Citation:   protocol.Citation{Handle: "artifact-" + string(requested.ResourceID), Resource: requested},
		Metadata:   meta,
	}
	if err := protocol.ValidateProvenance(item.Derivation, item.Supports); err != nil {
		return protocol.EvidenceItem{}, fmt.Errorf("resource %s provenance: %w", requested.ResourceID, err)
	}
	return item, nil
}

func (l *CatalogEvidenceLoader) syncSnapshot(ctx context.Context) (*catalogLoaderSnapshot, error) {
	wm, err := l.control.CurrentWatermark(ctx, l.tenantID, l.kbID)
	if err != nil {
		return nil, fmt.Errorf("read catalog watermark: %w", err)
	}

	l.mu.RLock()
	cur := l.current
	l.mu.RUnlock()
	if cur != nil && cur.watermark.CatalogRevision == wm.CatalogRevision {
		if cur.watermark.AuthzEpoch == wm.AuthzEpoch {
			return cur, nil
		}
		l.mu.Lock()
		if l.current != nil && l.current.watermark.CatalogRevision == wm.CatalogRevision {
			next := *l.current
			next.watermark = wm
			l.current = &next
			l.mu.Unlock()
			return &next, nil
		}
		l.mu.Unlock()
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	if l.current != nil && l.current.watermark.CatalogRevision == wm.CatalogRevision {
		if l.current.watermark.AuthzEpoch != wm.AuthzEpoch {
			next := *l.current
			next.watermark = wm
			l.current = &next
		}
		return l.current, nil
	}

	if l.current == nil || wm.CatalogRevision < l.current.watermark.CatalogRevision {
		snapWM, docs, err := l.control.LoadCatalogSnapshot(ctx, l.tenantID, l.kbID)
		if err != nil {
			return nil, fmt.Errorf("load catalog snapshot: %w", err)
		}
		built := buildCatalogLoaderSnapshot(snapWM, docs)
		l.current = built
		return built, nil
	}

	delta, err := l.control.LoadCatalogDelta(ctx, l.tenantID, l.kbID, l.current.watermark.CatalogRevision)
	if err != nil {
		return nil, fmt.Errorf("load catalog delta: %w", err)
	}
	if delta.FullReset {
		built := buildCatalogLoaderSnapshot(delta.Watermark, delta.UpsertedDocs)
		l.current = built
		return built, nil
	}

	next := &catalogLoaderSnapshot{
		watermark:    delta.Watermark,
		docs:         make(map[protocol.ResourceID]controlstore.DocumentRecord, len(l.current.docs)+len(delta.UpsertedDocs)),
		resources:    make(map[protocol.ResourceID]catalogResourceBinding, len(l.current.resources)+len(delta.UpsertedDocs)*6),
		docResources: make(map[protocol.ResourceID][]protocol.ResourceID, len(l.current.docResources)+len(delta.UpsertedDocs)),
	}
	for k, v := range l.current.docs {
		next.docs[k] = v
	}
	for k, v := range l.current.resources {
		next.resources[k] = v
	}
	for k, v := range l.current.docResources {
		next.docResources[k] = v
	}
	for _, id := range delta.RemovedDocIDs {
		removeDocFromCatalogLoaderSnapshot(next, id)
	}
	for _, doc := range delta.UpsertedDocs {
		removeDocFromCatalogLoaderSnapshot(next, doc.DocID)
		if doc.State == controlstore.DocumentStateActive {
			indexDocIntoCatalogLoaderSnapshot(next, doc)
		}
	}
	l.current = next
	return next, nil
}

func buildCatalogLoaderSnapshot(wm controlstore.Watermark, docs []controlstore.DocumentRecord) *catalogLoaderSnapshot {
	snap := &catalogLoaderSnapshot{
		watermark:    wm,
		docs:         make(map[protocol.ResourceID]controlstore.DocumentRecord, len(docs)),
		resources:    make(map[protocol.ResourceID]catalogResourceBinding, len(docs)*6),
		docResources: make(map[protocol.ResourceID][]protocol.ResourceID, len(docs)),
	}
	for _, doc := range docs {
		if doc.State != controlstore.DocumentStateActive {
			continue
		}
		indexDocIntoCatalogLoaderSnapshot(snap, doc)
	}
	return snap
}

func removeDocFromCatalogLoaderSnapshot(snap *catalogLoaderSnapshot, docID protocol.ResourceID) {
	if ids, ok := snap.docResources[docID]; ok {
		for _, resID := range ids {
			delete(snap.resources, resID)
		}
		delete(snap.docResources, docID)
	}
	delete(snap.docs, docID)
}

func indexDocIntoCatalogLoaderSnapshot(snap *catalogLoaderSnapshot, doc controlstore.DocumentRecord) {
	if doc.State != controlstore.DocumentStateActive {
		return
	}
	snap.docs[doc.DocID] = doc

	docHex := strings.TrimPrefix(string(doc.ContentDigest), "sha256:")
	srcVer := "src_" + docHex[:min(24, len(docHex))]
	docContentVer := "content_" + docHex[:min(24, len(docHex))]

	makeHandle := func(id protocol.ResourceID, rt protocol.ResourceType, authzID string, authzResID protocol.ResourceID, dig protocol.ContentDigest, contentVer string) protocol.ResourceHandle {
		return protocol.ResourceHandle{
			ResourceID:              id,
			Type:                    rt,
			TenantID:                doc.Scope.TenantID,
			KnowledgeBaseID:         doc.Scope.KnowledgeBaseID,
			AuthorizationID:         authzID,
			AuthorizationResourceID: authzResID,
			ContentDigest:           dig,
			Versions: protocol.ResourceVersions{
				Source:  srcVer,
				Content: contentVer,
			},
			ServingState: protocol.ServingActive,
		}
	}

	ownedIDs := make([]protocol.ResourceID, 0, 2+len(doc.Chunks)*3+len(doc.CrossClaims))
	putBinding := func(id protocol.ResourceID, b catalogResourceBinding) {
		snap.resources[id] = b
		ownedIDs = append(ownedIDs, id)
	}

	putBinding(doc.DocID, catalogResourceBinding{
		handle:        makeHandle(doc.DocID, protocol.ResourceDocument, doc.AuthzObject, doc.DocID, doc.ContentDigest, docContentVer),
		docID:         doc.DocID,
		sourceKey:     doc.SourceKey,
		chunkOrdinal:  -1,
		crossClaimIdx: -1,
	})

	title := strings.TrimSpace(doc.Title)
	if title == "" {
		title = doc.SourceKey
	}
	titleDig := protocol.NewContentDigest(title)
	putBinding(doc.DocEntityID, catalogResourceBinding{
		handle:        makeHandle(doc.DocEntityID, protocol.ResourceEntity, "entity:"+string(doc.DocEntityID), doc.DocEntityID, titleDig, contentVerForDigest(titleDig)),
		docID:         doc.DocID,
		sourceKey:     doc.SourceKey,
		chunkOrdinal:  -1,
		isDocEntity:   true,
		crossClaimIdx: -1,
	})

	chunkOrdinalByID := make(map[protocol.ResourceID]int, len(doc.Chunks))
	for ord, ch := range doc.Chunks {
		chunkOrdinalByID[ch.ChunkID] = ord
		chVer := contentVerForDigest(ch.ChunkDigest)
		putBinding(ch.ChunkID, catalogResourceBinding{
			handle:        makeHandle(ch.ChunkID, protocol.ResourceChunk, doc.AuthzObject, doc.DocID, ch.ChunkDigest, chVer),
			docID:         doc.DocID,
			sourceKey:     doc.SourceKey,
			chunkOrdinal:  ord,
			crossClaimIdx: -1,
		})
		putBinding(ch.StatementEntityID, catalogResourceBinding{
			handle:        makeHandle(ch.StatementEntityID, protocol.ResourceEntity, "entity:"+string(ch.StatementEntityID), ch.StatementEntityID, ch.ChunkDigest, chVer),
			docID:         doc.DocID,
			sourceKey:     doc.SourceKey,
			chunkOrdinal:  ord,
			crossClaimIdx: -1,
		})
		putBinding(ch.PartOfClaimID, catalogResourceBinding{
			handle:        makeHandle(ch.PartOfClaimID, protocol.ResourceClaim, "claim:"+string(ch.PartOfClaimID), ch.PartOfClaimID, ch.PartOfClaimDigest, contentVerForDigest(ch.PartOfClaimDigest)),
			docID:         doc.DocID,
			sourceKey:     doc.SourceKey,
			chunkOrdinal:  ord,
			isPartOfClaim: true,
			crossClaimIdx: -1,
		})
	}

	for idx, cc := range doc.CrossClaims {
		ord, ok := chunkOrdinalByID[cc.SourceChunkID]
		if !ok {
			continue
		}
		putBinding(cc.ClaimID, catalogResourceBinding{
			handle:        makeHandle(cc.ClaimID, protocol.ResourceClaim, "claim:"+string(cc.ClaimID), cc.ClaimID, cc.ContentDigest, contentVerForDigest(cc.ContentDigest)),
			docID:         doc.DocID,
			sourceKey:     doc.SourceKey,
			chunkOrdinal:  ord,
			crossClaimIdx: idx,
		})
	}
	snap.docResources[doc.DocID] = ownedIDs
}

func bindingMatchesRequested(stored, requested protocol.ResourceHandle) bool {
	return stored.ResourceID == requested.ResourceID &&
		stored.Type == requested.Type &&
		stored.TenantID == requested.TenantID &&
		stored.KnowledgeBaseID == requested.KnowledgeBaseID &&
		stored.AuthorizationID == requested.AuthorizationID &&
		stored.AuthorizationResourceID == requested.AuthorizationResourceID &&
		stored.ContentDigest == requested.ContentDigest &&
		stored.Versions.Source == requested.Versions.Source &&
		stored.Versions.Content == requested.Versions.Content &&
		requested.ServingState == protocol.ServingActive
}

func contentVerForDigest(d protocol.ContentDigest) string {
	hexPart := strings.TrimPrefix(string(d), "sha256:")
	if len(hexPart) >= 24 {
		return "content_" + hexPart[:24]
	}
	return "content_" + hexPart
}
