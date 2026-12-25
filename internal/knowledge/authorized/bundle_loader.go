package authorized

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"

	"github.com/zzqDeco/knote/internal/catalog"
	"github.com/zzqDeco/knote/internal/protocol"
	"github.com/zzqDeco/knote/internal/repository"
)

// ArtifactAuthorizationScope is the trusted authorization scope bound to the
// currently selected immutable artifact bundle.
type ArtifactAuthorizationScope struct {
	TenantID          string
	KnowledgeBaseID   string
	ACLWatermark      string
	ProjectionVersion string
}

// BundleEvidenceLoader materializes evidence only from a verified selected
// artifact bundle. It intentionally supports only resource kinds whose exact
// content is present in the bundle, and caches the verified immutable index
// keyed by the selected pointer (or manifest fingerprint for legacy readers).
type BundleEvidenceLoader struct {
	reader             repository.SelectedArtifactReader
	mu                 sync.RWMutex
	cachedKey          [sha256.Size]byte
	cachedValid        bool
	cachedPointerValid bool
	cachedPointer      protocol.ArtifactCurrentPointer
	cachedIndex        selectedBundleIndex
	cachedScopeValid   bool
	cachedScopePointer protocol.ArtifactCurrentPointer
	cachedScope        ArtifactAuthorizationScope
}

func NewBundleEvidenceLoader(reader repository.SelectedArtifactReader) (*BundleEvidenceLoader, error) {
	if reader == nil {
		return nil, fmt.Errorf("selected artifact reader is required")
	}
	return &BundleEvidenceLoader{reader: reader}, nil
}

func (l *BundleEvidenceLoader) CurrentAuthorizationScope(ctx context.Context) (ArtifactAuthorizationScope, error) {
	if l == nil || l.reader == nil {
		return ArtifactAuthorizationScope{}, fmt.Errorf("bundle evidence loader is unavailable")
	}
	if ctx == nil {
		return ArtifactAuthorizationScope{}, fmt.Errorf("bundle authorization scope requires a context")
	}
	if err := ctx.Err(); err != nil {
		return ArtifactAuthorizationScope{}, err
	}
	if pointerReader, ok := l.reader.(repository.SelectedArtifactPointerReader); ok {
		return l.currentAuthorizationScopeByPointer(ctx, pointerReader)
	}
	metadata, err := l.reader.ReadCurrentArtifactMetadata(ctx)
	if err != nil {
		return ArtifactAuthorizationScope{}, fmt.Errorf("read selected artifact metadata: %w", err)
	}
	if err := metadata.Validate(); err != nil {
		return ArtifactAuthorizationScope{}, fmt.Errorf("validate selected artifact metadata: %w", err)
	}
	return authorizationScopeFromValidatedMetadata(metadata)
}

func (l *BundleEvidenceLoader) currentAuthorizationScopeByPointer(
	ctx context.Context,
	pointerReader repository.SelectedArtifactPointerReader,
) (ArtifactAuthorizationScope, error) {
	pointer, err := pointerReader.ReadCurrentArtifactPointer(ctx)
	if err != nil {
		return ArtifactAuthorizationScope{}, fmt.Errorf("read selected artifact pointer: %w", err)
	}
	if err := pointer.Validate(); err != nil {
		return ArtifactAuthorizationScope{}, fmt.Errorf("validate selected artifact pointer: %w", err)
	}
	l.mu.RLock()
	if l.cachedScopeValid && l.cachedScopePointer == pointer {
		scope := l.cachedScope
		l.mu.RUnlock()
		return scope, nil
	}
	l.mu.RUnlock()

	metadata, err := l.reader.ReadCurrentArtifactMetadata(ctx)
	if err != nil {
		return ArtifactAuthorizationScope{}, fmt.Errorf("read selected artifact metadata: %w", err)
	}
	if err := metadata.Validate(); err != nil {
		return ArtifactAuthorizationScope{}, fmt.Errorf("validate selected artifact metadata: %w", err)
	}
	if metadata.Manifest.ProjectionID != pointer.ProjectionID ||
		metadata.Manifest.ProjectionVersion != pointer.ProjectionVersion {
		return ArtifactAuthorizationScope{}, fmt.Errorf("selected artifact metadata does not match current pointer")
	}
	scope, err := authorizationScopeFromValidatedMetadata(metadata)
	if err != nil {
		return ArtifactAuthorizationScope{}, err
	}
	pointer2, err := pointerReader.ReadCurrentArtifactPointer(ctx)
	if err != nil {
		return ArtifactAuthorizationScope{}, fmt.Errorf("re-read selected artifact pointer: %w", err)
	}
	if pointer2 != pointer {
		return ArtifactAuthorizationScope{}, fmt.Errorf("selected artifact pointer changed during verification")
	}
	l.mu.Lock()
	l.cachedScopePointer = pointer
	l.cachedScope = scope
	l.cachedScopeValid = true
	l.mu.Unlock()
	return scope, nil
}

func authorizationScopeFromValidatedMetadata(metadata repository.SelectedArtifactMetadata) (ArtifactAuthorizationScope, error) {
	projection, err := selectedProjection(metadata.Manifest, metadata.ProjectionJSON)
	if err != nil {
		return ArtifactAuthorizationScope{}, err
	}
	return authorizationScopeFromProjection(metadata.Manifest, projection), nil
}

func authorizationScopeFromProjection(
	manifest protocol.ArtifactBundleManifest,
	projection catalog.Projection,
) ArtifactAuthorizationScope {
	return ArtifactAuthorizationScope{
		TenantID:          projection.Scope.TenantID,
		KnowledgeBaseID:   projection.Scope.KnowledgeBaseID,
		ACLWatermark:      manifest.AuthorizationVersion,
		ProjectionVersion: projection.Version,
	}
}

func (l *BundleEvidenceLoader) Load(ctx context.Context, handles []protocol.ResourceHandle) ([]protocol.EvidenceItem, error) {
	if ctx == nil {
		return nil, fmt.Errorf("bundle evidence load requires a context")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(handles) == 0 {
		return nil, fmt.Errorf("bundle evidence load requires resources")
	}
	index, err := l.loadIndex(ctx)
	if err != nil {
		return nil, err
	}
	items := make([]protocol.EvidenceItem, len(handles))
	for position, requested := range handles {
		selected, ok := index.handles[requested.ResourceID]
		if !ok || selected != requested {
			return nil, fmt.Errorf("resource %s does not match the selected artifact handle", requested.ResourceID)
		}
		item, err := index.evidenceItem(requested)
		if err != nil {
			return nil, err
		}
		if protocol.NewContentDigest(item.Content) != requested.ContentDigest {
			return nil, fmt.Errorf("resource %s content does not match the selected artifact handle", requested.ResourceID)
		}
		items[position] = item
	}
	return items, nil
}

// FilterHandlesByPathPrefix filters an already-authorized slice of resource
// handles to those belonging to documents matching normalizedPrefix.
func (l *BundleEvidenceLoader) FilterHandlesByPathPrefix(
	ctx context.Context,
	handles []protocol.ResourceHandle,
	normalizedPrefix string,
) ([]protocol.ResourceHandle, error) {
	if normalizedPrefix == "" {
		return handles, nil
	}
	index, err := l.loadIndex(ctx)
	if err != nil {
		return nil, err
	}
	filtered := make([]protocol.ResourceHandle, 0, len(handles))
	for _, handle := range handles {
		selected, ok := index.handles[handle.ResourceID]
		if !ok || selected != handle {
			return nil, fmt.Errorf("resource %s does not match the selected artifact handle", handle.ResourceID)
		}
		if protocol.MatchesQueryPathPrefix(index.sourcePathByResource[handle.ResourceID], normalizedPrefix) {
			filtered = append(filtered, handle)
		}
	}
	return filtered, nil
}

// ResolveRevocationTargets expands one or more workspace source file paths or
// folder prefixes (e.g. "sources/eng", "eng/spec.md") into the complete sorted
// set of serving resource IDs (documents, chunks, entities, source/object
// claims, and dependent derived artifacts) to revoke or retire. It fails closed
// if any input path is invalid or matches zero serving documents.
func (l *BundleEvidenceLoader) ResolveRevocationTargets(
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
	index, err := l.loadIndex(ctx)
	if err != nil {
		return nil, err
	}

	matchedPaths := make(map[string]struct{})
	for i, prefix := range prefixes {
		count := 0
		for docID, doc := range index.documents {
			if _, serving := index.handles[docID]; !serving {
				continue
			}
			if protocol.MatchesQueryPathPrefix(doc.Path, prefix) {
				matchedPaths[doc.Path] = struct{}{}
				count++
			}
		}
		if count == 0 {
			return nil, fmt.Errorf("no serving document matches source path %q", sourcePaths[i])
		}
	}

	targetSet := make(map[protocol.ResourceID]struct{})
	for resourceID, handle := range index.handles {
		if srcPath, ok := index.sourcePathByResource[resourceID]; ok {
			if _, matched := matchedPaths[srcPath]; matched {
				targetSet[resourceID] = struct{}{}
				continue
			}
		}
		switch handle.Type {
		case protocol.ResourceClaim:
			meta, ok := index.metadata[resourceID]
			if !ok || meta.ClaimRecord == nil {
				continue
			}
			for _, endpointID := range []protocol.ResourceID{
				meta.ClaimRecord.SubjectResourceID,
				meta.ClaimRecord.ObjectResourceID,
			} {
				if srcPath, ok := index.sourcePathByResource[endpointID]; ok {
					if _, matched := matchedPaths[srcPath]; matched {
						targetSet[resourceID] = struct{}{}
						break
					}
				}
			}
		case protocol.ResourceDerivedArtifact:
			if index.derivedDependsOnMatchedPath(resourceID, matchedPaths) {
				targetSet[resourceID] = struct{}{}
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

func (i selectedBundleIndex) derivedDependsOnMatchedPath(
	derivedID protocol.ResourceID,
	matchedPaths map[string]struct{},
) bool {
	meta, ok := i.metadata[derivedID]
	if !ok {
		return false
	}
	checkDep := func(depID protocol.ResourceID) bool {
		if srcPath, ok := i.sourcePathByResource[depID]; ok {
			if _, matched := matchedPaths[srcPath]; matched {
				return true
			}
		}
		if doc, ok := i.documents[depID]; ok {
			if _, matched := matchedPaths[doc.Path]; matched {
				return true
			}
		}
		return false
	}
	for _, depID := range meta.Dependencies {
		if checkDep(depID) {
			return true
		}
	}
	if meta.DerivedArtifactSecurity != nil {
		for _, group := range meta.DerivedArtifactSecurity.Supports {
			for _, res := range group.Resources {
				if checkDep(res.ResourceID) || checkDep(res.AuthorizationResourceID) {
					return true
				}
			}
		}
	}
	return false
}

type selectedBundleIndex struct {
	snapshot             repository.SelectedArtifactBundle
	projection           catalog.Projection
	metadata             map[protocol.ResourceID]catalog.ResourceMetadata
	handles              map[protocol.ResourceID]protocol.ResourceHandle
	documents            map[protocol.ResourceID]protocol.Document
	chunks               map[protocol.ResourceID]protocol.Chunk
	entities             map[protocol.ResourceID]protocol.Entity
	claims               map[protocol.ResourceID]protocol.Claim
	sourcePathByResource map[protocol.ResourceID]string
}

func manifestFingerprint(manifest protocol.ArtifactBundleManifest) ([sha256.Size]byte, error) {
	encoded, err := json.Marshal(manifest)
	if err != nil {
		return [sha256.Size]byte{}, fmt.Errorf("fingerprint artifact manifest: %w", err)
	}
	return sha256.Sum256(encoded), nil
}

func (l *BundleEvidenceLoader) loadIndex(ctx context.Context) (selectedBundleIndex, error) {
	if l == nil || l.reader == nil {
		return selectedBundleIndex{}, fmt.Errorf("bundle evidence loader is unavailable")
	}
	if ctx == nil {
		return selectedBundleIndex{}, fmt.Errorf("bundle evidence load requires a context")
	}
	if err := ctx.Err(); err != nil {
		return selectedBundleIndex{}, err
	}
	if pointerReader, ok := l.reader.(repository.SelectedArtifactPointerReader); ok {
		return l.loadIndexByPointer(ctx, pointerReader)
	}
	return l.loadIndexByMetadata(ctx)
}

func (l *BundleEvidenceLoader) loadIndexByPointer(
	ctx context.Context,
	pointerReader repository.SelectedArtifactPointerReader,
) (selectedBundleIndex, error) {
	pointer, err := pointerReader.ReadCurrentArtifactPointer(ctx)
	if err != nil {
		return selectedBundleIndex{}, fmt.Errorf("read selected artifact pointer: %w", err)
	}
	if err := pointer.Validate(); err != nil {
		return selectedBundleIndex{}, fmt.Errorf("validate selected artifact pointer: %w", err)
	}
	l.mu.RLock()
	if l.cachedValid && l.cachedPointerValid && l.cachedPointer == pointer {
		cached := l.cachedIndex
		l.mu.RUnlock()
		return cached, nil
	}
	l.mu.RUnlock()

	snapshot, err := l.reader.ReadCurrentArtifactBundle(ctx)
	if err != nil {
		return selectedBundleIndex{}, fmt.Errorf("read selected artifact bundle: %w", err)
	}
	if err := snapshot.Validate(); err != nil {
		return selectedBundleIndex{}, fmt.Errorf("validate selected artifact bundle: %w", err)
	}
	if snapshot.Manifest.ProjectionID != pointer.ProjectionID ||
		snapshot.Manifest.ProjectionVersion != pointer.ProjectionVersion {
		return selectedBundleIndex{}, fmt.Errorf("selected artifact bundle does not match current pointer")
	}
	projection, err := selectedProjection(snapshot.Manifest, snapshot.Files["projection.json"])
	if err != nil {
		return selectedBundleIndex{}, err
	}
	index, err := buildSelectedBundleIndex(snapshot, projection)
	if err != nil {
		return selectedBundleIndex{}, err
	}
	key, err := manifestFingerprint(snapshot.Manifest)
	if err != nil {
		return selectedBundleIndex{}, err
	}
	pointer2, err := pointerReader.ReadCurrentArtifactPointer(ctx)
	if err != nil {
		return selectedBundleIndex{}, fmt.Errorf("re-read selected artifact pointer: %w", err)
	}
	if pointer2 != pointer {
		return selectedBundleIndex{}, fmt.Errorf("selected artifact bundle changed during verification")
	}
	scope := authorizationScopeFromProjection(snapshot.Manifest, projection)
	l.mu.Lock()
	l.cachedKey = key
	l.cachedPointer = pointer
	l.cachedPointerValid = true
	l.cachedIndex = index
	l.cachedValid = true
	l.cachedScopePointer = pointer
	l.cachedScope = scope
	l.cachedScopeValid = true
	l.mu.Unlock()
	return index, nil
}

func (l *BundleEvidenceLoader) loadIndexByMetadata(ctx context.Context) (selectedBundleIndex, error) {
	metadata, err := l.reader.ReadCurrentArtifactMetadata(ctx)
	if err != nil {
		return selectedBundleIndex{}, fmt.Errorf("read selected artifact metadata: %w", err)
	}
	if err := metadata.Validate(); err != nil {
		return selectedBundleIndex{}, fmt.Errorf("validate selected artifact metadata: %w", err)
	}
	key, err := manifestFingerprint(metadata.Manifest)
	if err != nil {
		return selectedBundleIndex{}, err
	}
	l.mu.RLock()
	if l.cachedValid && l.cachedKey == key {
		cached := l.cachedIndex
		l.mu.RUnlock()
		return cached, nil
	}
	l.mu.RUnlock()

	snapshot, err := l.reader.ReadCurrentArtifactBundle(ctx)
	if err != nil {
		return selectedBundleIndex{}, fmt.Errorf("read selected artifact bundle: %w", err)
	}
	if err := snapshot.Validate(); err != nil {
		return selectedBundleIndex{}, fmt.Errorf("validate selected artifact bundle: %w", err)
	}
	bundleKey, err := manifestFingerprint(snapshot.Manifest)
	if err != nil {
		return selectedBundleIndex{}, err
	}
	if bundleKey != key {
		return selectedBundleIndex{}, fmt.Errorf("selected artifact bundle changed during verification")
	}
	projection, err := selectedProjection(snapshot.Manifest, snapshot.Files["projection.json"])
	if err != nil {
		return selectedBundleIndex{}, err
	}
	index, err := buildSelectedBundleIndex(snapshot, projection)
	if err != nil {
		return selectedBundleIndex{}, err
	}
	l.mu.Lock()
	l.cachedKey = key
	l.cachedPointerValid = false
	l.cachedIndex = index
	l.cachedValid = true
	l.mu.Unlock()
	return index, nil
}

func buildSelectedBundleIndex(
	snapshot repository.SelectedArtifactBundle,
	projection catalog.Projection,
) (selectedBundleIndex, error) {
	index := selectedBundleIndex{
		snapshot: snapshot, projection: projection,
		metadata: make(map[protocol.ResourceID]catalog.ResourceMetadata, len(projection.Resources)),
		handles:  make(map[protocol.ResourceID]protocol.ResourceHandle, len(projection.Resources)),
	}
	for _, metadata := range projection.Resources {
		if _, duplicate := index.metadata[metadata.ResourceID]; duplicate {
			return selectedBundleIndex{}, fmt.Errorf("selected artifact resource %s is duplicated", metadata.ResourceID)
		}
		index.metadata[metadata.ResourceID] = metadata
		if !metadata.IsServing() {
			continue
		}
		handle, err := metadata.ServingHandle()
		if err != nil {
			return selectedBundleIndex{}, fmt.Errorf("selected artifact resource %s: %w", metadata.ResourceID, err)
		}
		index.handles[metadata.ResourceID] = handle
	}
	var err error
	if index.documents, err = decodeResourceJSONL[protocol.Document](snapshot.Files["documents.jsonl"], func(item protocol.Document) string { return item.DocumentID }); err != nil {
		return selectedBundleIndex{}, fmt.Errorf("decode selected artifact documents: %w", err)
	}
	if index.chunks, err = decodeResourceJSONL[protocol.Chunk](snapshot.Files["chunks.jsonl"], func(item protocol.Chunk) string { return item.ChunkID }); err != nil {
		return selectedBundleIndex{}, fmt.Errorf("decode selected artifact chunks: %w", err)
	}
	if index.entities, err = decodeResourceJSONL[protocol.Entity](snapshot.Files["entities.jsonl"], func(item protocol.Entity) string { return item.EntityID }); err != nil {
		return selectedBundleIndex{}, fmt.Errorf("decode selected artifact entities: %w", err)
	}
	if index.claims, err = decodeResourceJSONL[protocol.Claim](snapshot.Files["claims.jsonl"], func(item protocol.Claim) string { return item.ClaimID }); err != nil {
		return selectedBundleIndex{}, fmt.Errorf("decode selected artifact claims: %w", err)
	}
	index.sourcePathByResource = make(map[protocol.ResourceID]string, len(index.handles))
	for resourceID, handle := range index.handles {
		if doc, ok := index.sourceDocumentFor(resourceID, handle); ok {
			index.sourcePathByResource[resourceID] = doc.Path
		}
	}
	return index, nil
}

func (i selectedBundleIndex) sourceDocumentFor(
	resourceID protocol.ResourceID,
	handle protocol.ResourceHandle,
) (protocol.Document, bool) {
	switch handle.Type {
	case protocol.ResourceDocument:
		doc, ok := i.documents[resourceID]
		return doc, ok
	case protocol.ResourceChunk:
		doc, ok := i.documents[handle.AuthorizationResourceID]
		return doc, ok
	case protocol.ResourceEntity:
		meta, ok := i.metadata[resourceID]
		if !ok {
			return protocol.Document{}, false
		}
		for _, depID := range meta.Dependencies {
			if doc, ok := i.documents[depID]; ok {
				return doc, true
			}
			if depMeta, ok := i.metadata[depID]; ok && depMeta.Type == protocol.ResourceChunk {
				if doc, ok := i.documents[depMeta.AuthorizationResourceID]; ok {
					return doc, true
				}
			}
		}
	case protocol.ResourceClaim:
		meta, ok := i.metadata[resourceID]
		if !ok || meta.ClaimRecord == nil {
			return protocol.Document{}, false
		}
		doc, ok := i.documents[meta.ClaimRecord.SourceDocument.ResourceID]
		return doc, ok
	}
	return protocol.Document{}, false
}

func selectedProjection(
	manifest protocol.ArtifactBundleManifest,
	projectionJSON []byte,
) (catalog.Projection, error) {
	if manifest.GraphBindingContractVersion != protocol.GraphBindingContractVersion {
		return catalog.Projection{}, fmt.Errorf("selected artifact graph binding contract is not current")
	}
	var projection catalog.Projection
	if err := json.Unmarshal(projectionJSON, &projection); err != nil {
		return catalog.Projection{}, fmt.Errorf("decode selected artifact projection: %w", err)
	}
	if err := projection.Validate(); err != nil {
		return catalog.Projection{}, fmt.Errorf("validate selected artifact projection: %w", err)
	}
	if projection.Version != manifest.ProjectionVersion || projection.State != catalog.StatePublished {
		return catalog.Projection{}, fmt.Errorf("selected artifact projection does not match the serving manifest")
	}
	for _, metadata := range projection.Resources {
		if metadata.Scope != projection.Scope || metadata.Versions.Projection != projection.Version ||
			metadata.Versions.ACL != manifest.AuthorizationVersion {
			return catalog.Projection{}, fmt.Errorf("selected artifact resource %s crosses the serving revision", metadata.ResourceID)
		}
	}
	return projection, nil
}

func (i selectedBundleIndex) evidenceItem(resource protocol.ResourceHandle) (protocol.EvidenceItem, error) {
	metadata, ok := i.metadata[resource.ResourceID]
	if !ok {
		return protocol.EvidenceItem{}, fmt.Errorf("resource %s is absent from the selected artifact projection", resource.ResourceID)
	}
	var (
		content     string
		derivation  = protocol.DerivationAnySupport
		supports    []protocol.ProvenanceSupport
		itemMeta    protocol.EvidenceMetadata
		err         error
	)
	switch resource.Type {
	case protocol.ResourceChunk:
		chunk, ok := i.chunks[resource.ResourceID]
		if !ok {
			return protocol.EvidenceItem{}, fmt.Errorf("resource %s has no selected chunk content", resource.ResourceID)
		}
		if protocol.ResourceID(chunk.DocumentID) != metadata.AuthorizationResourceID ||
			!sameResourceIDs(metadata.Dependencies, []protocol.ResourceID{metadata.AuthorizationResourceID}) {
			return protocol.EvidenceItem{}, fmt.Errorf("resource %s chunk provenance differs from projection", resource.ResourceID)
		}
		content = chunk.Text
		supports, err = i.supportsFromIDs("chunk", []string{chunk.DocumentID})
		if doc, ok := i.documents[metadata.AuthorizationResourceID]; ok {
			itemMeta = protocol.EvidenceMetadata{
				SourcePath:  doc.Path,
				Title:       doc.Title,
				HeadingPath: chunk.HeadingPath,
				Span:        chunk.Span,
				LineSpan:    chunk.LineSpan,
			}
		}
	case protocol.ResourceEntity:
		entity, ok := i.entities[resource.ResourceID]
		if !ok {
			return protocol.EvidenceItem{}, fmt.Errorf("resource %s has no selected entity content", resource.ResourceID)
		}
		if !sameResourceIDs(metadata.Dependencies, stringResourceIDs(entity.EvidenceChunkIDs)) {
			return protocol.EvidenceItem{}, fmt.Errorf("resource %s entity provenance differs from projection", resource.ResourceID)
		}
		content = entity.Name
		supports, err = i.supportsFromIDs("entity", entity.EvidenceChunkIDs)
		if doc, ok := i.sourceDocumentFor(resource.ResourceID, resource); ok {
			itemMeta.SourcePath = doc.Path
			itemMeta.Title = doc.Title
		}
		if entity.Type == "Statement" && len(entity.EvidenceChunkIDs) == 1 {
			if chunk, ok := i.chunks[protocol.ResourceID(entity.EvidenceChunkIDs[0])]; ok {
				itemMeta.HeadingPath = chunk.HeadingPath
				itemMeta.Span = chunk.Span
				itemMeta.LineSpan = chunk.LineSpan
			}
		}
	case protocol.ResourceClaim:
		claim, ok := i.claims[resource.ResourceID]
		if !ok {
			return protocol.EvidenceItem{}, fmt.Errorf("resource %s has no selected claim content", resource.ResourceID)
		}
		if metadata.ClaimRecord == nil || !metadata.ClaimRecord.IsSourceBacked() {
			return protocol.EvidenceItem{}, fmt.Errorf("resource %s has no source-backed claim record", resource.ResourceID)
		}
		if !sameResourceIDs(stringResourceIDs(claim.EvidenceChunkIDs), claimEvidenceResourceIDs(*metadata.ClaimRecord)) {
			return protocol.EvidenceItem{}, fmt.Errorf("resource %s claim provenance differs from projection", resource.ResourceID)
		}
		content = claim.Text
		derivation = metadata.ClaimRecord.Provenance.DerivationMode
		supports, err = i.claimSupports(*metadata.ClaimRecord)
		if doc, ok := i.documents[metadata.ClaimRecord.SourceDocument.ResourceID]; ok {
			itemMeta.SourcePath = doc.Path
			itemMeta.Title = doc.Title
		}
		if len(claim.EvidenceChunkIDs) == 1 {
			if chunk, ok := i.chunks[protocol.ResourceID(claim.EvidenceChunkIDs[0])]; ok {
				itemMeta.HeadingPath = chunk.HeadingPath
				itemMeta.Span = chunk.Span
				itemMeta.LineSpan = chunk.LineSpan
			}
		}
	default:
		return protocol.EvidenceItem{}, fmt.Errorf("resource %s has no loadable content in the selected artifact bundle", resource.ResourceID)
	}
	if err != nil {
		return protocol.EvidenceItem{}, fmt.Errorf("resource %s provenance: %w", resource.ResourceID, err)
	}
	item := protocol.EvidenceItem{
		Resource: resource, Content: content, Derivation: derivation, Supports: supports,
		Citation: protocol.Citation{Handle: "artifact-" + string(resource.ResourceID), Resource: resource},
		Metadata: itemMeta,
	}
	if err := protocol.ValidateProvenance(item.Derivation, item.Supports); err != nil {
		return protocol.EvidenceItem{}, fmt.Errorf("resource %s provenance: %w", resource.ResourceID, err)
	}
	return item, nil
}

func (i selectedBundleIndex) supportsFromIDs(prefix string, ids []string) ([]protocol.ProvenanceSupport, error) {
	if len(ids) == 0 {
		return nil, fmt.Errorf("evidence resources are required")
	}
	ordered := append([]string(nil), ids...)
	sort.Strings(ordered)
	supports := make([]protocol.ProvenanceSupport, len(ordered))
	for position, value := range ordered {
		if position > 0 && ordered[position-1] == value {
			return nil, fmt.Errorf("evidence resource %s is duplicated", value)
		}
		id := protocol.ResourceID(value)
		handle, ok := i.handles[id]
		if !ok {
			return nil, fmt.Errorf("evidence resource %s is not serving in the selected projection", value)
		}
		resource := handle
		if handle.Type == protocol.ResourceChunk {
			resource, ok = i.handles[handle.AuthorizationResourceID]
			if !ok || resource.Type != protocol.ResourceDocument {
				return nil, fmt.Errorf("evidence chunk %s has no serving parent document", value)
			}
		}
		supports[position] = protocol.ProvenanceSupport{
			SupportID: prefix + "-" + value, Resource: resource,
			Evidence: []protocol.ResourceHandle{handle}, Complete: true,
		}
	}
	return supports, nil
}

func (i selectedBundleIndex) claimSupports(record catalog.ClaimProjectionRecord) ([]protocol.ProvenanceSupport, error) {
	document, ok := i.handles[record.SourceDocument.ResourceID]
	if !ok || document.Type != protocol.ResourceDocument {
		return nil, fmt.Errorf("claim source document is not serving")
	}
	supports := make([]protocol.ProvenanceSupport, len(record.Provenance.Supports))
	for position, support := range record.Provenance.Supports {
		evidence := make([]protocol.ResourceHandle, len(support.Evidence))
		for evidencePosition, ref := range support.Evidence {
			handle, ok := i.handles[ref.ResourceID]
			if !ok || handle.Type != ref.Type || handle.Versions != ref.Versions {
				return nil, fmt.Errorf("claim support %s does not match selected evidence", support.SupportID)
			}
			evidence[evidencePosition] = handle
		}
		supports[position] = protocol.ProvenanceSupport{
			SupportID: support.SupportID, Resource: document,
			Evidence: evidence, Complete: support.Complete,
		}
	}
	return supports, nil
}

func decodeResourceJSONL[T any](data []byte, key func(T) string) (map[protocol.ResourceID]T, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	items := make(map[protocol.ResourceID]T)
	for {
		var item T
		if err := decoder.Decode(&item); err != nil {
			if err == io.EOF {
				break
			}
			return nil, err
		}
		value := key(item)
		if strings.TrimSpace(value) == "" || value != strings.TrimSpace(value) {
			return nil, fmt.Errorf("resource id is invalid")
		}
		id := protocol.ResourceID(value)
		if err := id.Validate(); err != nil {
			return nil, err
		}
		if _, duplicate := items[id]; duplicate {
			return nil, fmt.Errorf("resource %s is duplicated", id)
		}
		items[id] = item
	}
	return items, nil
}

func stringResourceIDs(values []string) []protocol.ResourceID {
	ids := make([]protocol.ResourceID, len(values))
	for index, value := range values {
		ids[index] = protocol.ResourceID(value)
	}
	return ids
}

func claimEvidenceResourceIDs(record catalog.ClaimProjectionRecord) []protocol.ResourceID {
	set := make(map[protocol.ResourceID]struct{})
	for _, support := range record.Provenance.Supports {
		for _, evidence := range support.Evidence {
			set[evidence.ResourceID] = struct{}{}
		}
	}
	ids := make([]protocol.ResourceID, 0, len(set))
	for id := range set {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	return ids
}

func sameResourceIDs(left, right []protocol.ResourceID) bool {
	left = append([]protocol.ResourceID(nil), left...)
	right = append([]protocol.ResourceID(nil), right...)
	sort.Slice(left, func(i, j int) bool { return left[i] < left[j] })
	sort.Slice(right, func(i, j int) bool { return right[i] < right[j] })
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] || (index > 0 && left[index-1] == left[index]) {
			return false
		}
	}
	return true
}
