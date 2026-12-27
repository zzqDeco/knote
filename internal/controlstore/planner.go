package controlstore

import (
	"fmt"
	"path"
	"reflect"
	"sort"
	"strings"
	"time"

	"github.com/zzqDeco/knote/internal/authz"
	"github.com/zzqDeco/knote/internal/markdown"
	"github.com/zzqDeco/knote/internal/protocol"
)

type changelogEntry struct {
	Revision       int64                 `json:"revision"`
	Op             string                `json:"op"`
	DocID          protocol.ResourceID   `json:"doc_id,omitempty"`
	SourceKey      string                `json:"source_key,omitempty"`
	AffectedDocIDs []protocol.ResourceID `json:"affected_doc_ids,omitempty"`
	RemovedDocIDs  []protocol.ResourceID `json:"removed_doc_ids,omitempty"`
	CreatedAt      time.Time             `json:"created_at"`
}

type kbState struct {
	Watermark   Watermark                                     `json:"watermark"`
	Folders     map[string]FolderRecord                       `json:"folders"`
	Documents   map[protocol.ResourceID]DocumentRecord        `json:"documents"`
	RawLinks    map[protocol.ResourceID][]markdown.RawLink    `json:"raw_links"`
	ACLGrants   map[string]ACLGrant                           `json:"acl_grants"`
	Revisions   map[protocol.ResourceID][]DocumentRevisionRecord `json:"revisions,omitempty"`
	Changelog   []changelogEntry                              `json:"changelog"`
	Revocations []RevocationEvent                             `json:"revocations"`
}

func newKBState(scope Scope, now time.Time) *kbState {
	return &kbState{
		Watermark: Watermark{
			Scope:           scope,
			CatalogRevision: 1,
			AuthzEpoch:      1,
			UpdatedAt:       now.UTC(),
		},
		Folders:   make(map[string]FolderRecord),
		Documents: make(map[protocol.ResourceID]DocumentRecord),
		RawLinks:  make(map[protocol.ResourceID][]markdown.RawLink),
		ACLGrants: make(map[string]ACLGrant),
		Revisions: make(map[protocol.ResourceID][]DocumentRevisionRecord),
	}
}

func newDocumentRevisionRecord(doc DocumentRecord, revision int64, op string, createdAt time.Time) DocumentRevisionRecord {
	return DocumentRevisionRecord{
		Revision:      revision,
		DocID:         doc.DocID,
		SourceKey:     doc.SourceKey,
		DisplayPath:   doc.DisplayPath,
		Title:         doc.Title,
		ContentDigest: doc.ContentDigest,
		SizeBytes:     doc.SizeBytes,
		ETag:          doc.ETag,
		Operation:     op,
		UpdatedBy:     doc.UpdatedBy,
		CreatedAt:     createdAt.UTC(),
	}
}

func appendDocumentRevision(state *kbState, rec DocumentRevisionRecord, maxKeep int) {
	if state.Revisions == nil {
		state.Revisions = make(map[protocol.ResourceID][]DocumentRevisionRecord)
	}
	if maxKeep <= 0 {
		maxKeep = DefaultMaxDocumentRevisions
	}
	existing := state.Revisions[rec.DocID]
	updated := make([]DocumentRevisionRecord, 0, len(existing)+1)
	replaced := false
	for _, r := range existing {
		if r.Revision == rec.Revision {
			updated = append(updated, rec)
			replaced = true
		} else {
			updated = append(updated, r)
		}
	}
	if !replaced {
		updated = append(updated, rec)
	}
	sort.Slice(updated, func(i, j int) bool {
		return updated[i].Revision > updated[j].Revision
	})
	if len(updated) > maxKeep {
		updated = updated[:maxKeep]
	}
	state.Revisions[rec.DocID] = updated
}

type plannedMutation struct {
	Watermark            Watermark
	Document             DocumentRecord
	Folder               FolderRecord
	NewFolders           []FolderRecord
	UpsertedDocs         []DocumentRecord
	CrossClaimOnlyDocs   []DocumentRecord
	UpsertedRawLinks     map[protocol.ResourceID][]markdown.RawLink
	DeletedDocIDs        []protocol.ResourceID
	ACLAdded             []ACLGrant
	ACLRemoved           []authz.Tuple
	RevisionRecord       *DocumentRevisionRecord
	RevisionMigrateFrom  protocol.ResourceID
	RevisionMigrateTo    protocol.ResourceID
	RevisionDeleteDocID  protocol.ResourceID
	Changelog            *changelogEntry
	Revocation           *RevocationEvent
	TupleWrites          []authz.Tuple
	TupleDeletes         []authz.Tuple
	InvalidatedResources []protocol.ResourceID
}

func aclGrantMapKey(objectRef, relation, subjectRef string) string {
	return objectRef + "\x00" + relation + "\x00" + subjectRef
}

func kbKey(tenantID, kbID string) string {
	return tenantID + "\x00" + kbID
}

func isStructuralRelation(rel string) bool {
	switch rel {
	case authz.RelationOrganization, authz.RelationParent,
		authz.RelationSourceDocument, authz.RelationSubject, authz.RelationObject:
		return true
	default:
		return false
	}
}

func kbOrganizationTuple(scope Scope) authz.Tuple {
	return authz.Tuple{
		User:     authz.TypeOrganization + ":" + scope.OrganizationID,
		Relation: authz.RelationOrganization,
		Object:   authz.TypeKnowledgeBase + ":" + scope.KnowledgeBaseID,
	}
}

func folderStructuralTuples(scope Scope, folder FolderRecord) ([]authz.Tuple, error) {
	orgObj := authz.TypeOrganization + ":" + scope.OrganizationID
	parentObj := authz.TypeKnowledgeBase + ":" + scope.KnowledgeBaseID
	if folder.ParentFolderPath != "" {
		var err error
		parentObj, err = authz.CanonicalFolderObject(scope.KnowledgeBaseID, folder.ParentFolderPath)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
		}
	}
	tuples := []authz.Tuple{
		{User: orgObj, Relation: authz.RelationOrganization, Object: folder.AuthzObject},
		{User: parentObj, Relation: authz.RelationParent, Object: folder.AuthzObject},
	}
	for _, t := range tuples {
		if err := t.Validate(); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
		}
	}
	return tuples, nil
}

func documentStructuralTuples(scope Scope, doc DocumentRecord) ([]authz.Tuple, error) {
	if doc.State != DocumentStateActive {
		return nil, nil
	}
	orgObj := authz.TypeOrganization + ":" + scope.OrganizationID
	docObj := doc.AuthzObject
	docEntityObj := authz.TypeEntity + ":" + string(doc.DocEntityID)

	tuples := make([]authz.Tuple, 0, 4+len(doc.Chunks)*6+len(doc.CrossClaims)*4)
	tuples = append(tuples,
		authz.Tuple{User: orgObj, Relation: authz.RelationOrganization, Object: docObj},
		authz.Tuple{User: doc.ParentAuthzObject, Relation: authz.RelationParent, Object: docObj},
		authz.Tuple{User: orgObj, Relation: authz.RelationOrganization, Object: docEntityObj},
		authz.Tuple{User: docObj, Relation: authz.RelationSourceDocument, Object: docEntityObj},
	)
	for _, ch := range doc.Chunks {
		stmtObj := authz.TypeEntity + ":" + string(ch.StatementEntityID)
		partOfObj := authz.TypeClaim + ":" + string(ch.PartOfClaimID)
		tuples = append(tuples,
			authz.Tuple{User: orgObj, Relation: authz.RelationOrganization, Object: stmtObj},
			authz.Tuple{User: docObj, Relation: authz.RelationSourceDocument, Object: stmtObj},
			authz.Tuple{User: orgObj, Relation: authz.RelationOrganization, Object: partOfObj},
			authz.Tuple{User: docObj, Relation: authz.RelationSourceDocument, Object: partOfObj},
			authz.Tuple{User: stmtObj, Relation: authz.RelationSubject, Object: partOfObj},
			authz.Tuple{User: docEntityObj, Relation: authz.RelationObject, Object: partOfObj},
		)
	}
	for _, cc := range doc.CrossClaims {
		claimObj := authz.TypeClaim + ":" + string(cc.ClaimID)
		subjObj := authz.TypeEntity + ":" + string(cc.SubjectEntityID)
		objObj := authz.TypeEntity + ":" + string(cc.ObjectEntityID)
		tuples = append(tuples,
			authz.Tuple{User: orgObj, Relation: authz.RelationOrganization, Object: claimObj},
			authz.Tuple{User: docObj, Relation: authz.RelationSourceDocument, Object: claimObj},
			authz.Tuple{User: subjObj, Relation: authz.RelationSubject, Object: claimObj},
			authz.Tuple{User: objObj, Relation: authz.RelationObject, Object: claimObj},
		)
	}
	for _, t := range tuples {
		if err := t.Validate(); err != nil {
			return nil, fmt.Errorf("%w: invalid structural tuple %+v: %v", ErrInvalidInput, t, err)
		}
	}
	return tuples, nil
}

func structuralTupleSnapshot(state *kbState) (map[authz.Tuple]struct{}, error) {
	scope := state.Watermark.Scope
	set := make(map[authz.Tuple]struct{})
	kbTuple := kbOrganizationTuple(scope)
	if err := kbTuple.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	set[kbTuple] = struct{}{}

	for _, f := range state.Folders {
		ft, err := folderStructuralTuples(scope, f)
		if err != nil {
			return nil, err
		}
		for _, t := range ft {
			set[t] = struct{}{}
		}
	}
	for _, doc := range state.Documents {
		if doc.State != DocumentStateActive {
			continue
		}
		dt, err := documentStructuralTuples(scope, doc)
		if err != nil {
			return nil, err
		}
		for _, t := range dt {
			set[t] = struct{}{}
		}
	}
	return set, nil
}

func authoritativeTuplesFromState(state *kbState) ([]authz.Tuple, error) {
	set, err := structuralTupleSnapshot(state)
	if err != nil {
		return nil, err
	}
	for _, g := range state.ACLGrants {
		t := authz.Tuple{
			User:     g.SubjectRef,
			Relation: g.Relation,
			Object:   g.ObjectRef,
		}
		if err := t.Validate(); err != nil {
			return nil, fmt.Errorf("%w: invalid acl grant tuple %+v: %v", ErrInvalidInput, t, err)
		}
		set[t] = struct{}{}
	}
	out := make([]authz.Tuple, 0, len(set))
	for t := range set {
		out = append(out, t)
	}
	sortTuples(out)
	return out, nil
}

func diffTupleSets(before, after map[authz.Tuple]struct{}) (writes, deletes []authz.Tuple) {
	for t := range before {
		if _, ok := after[t]; !ok {
			deletes = append(deletes, t)
		}
	}
	for t := range after {
		if _, ok := before[t]; !ok {
			writes = append(writes, t)
		}
	}
	sortTuples(deletes)
	sortTuples(writes)
	return writes, deletes
}

func sortTuples(tuples []authz.Tuple) {
	sort.Slice(tuples, func(i, j int) bool {
		if tuples[i].Object != tuples[j].Object {
			return tuples[i].Object < tuples[j].Object
		}
		if tuples[i].Relation != tuples[j].Relation {
			return tuples[i].Relation < tuples[j].Relation
		}
		return tuples[i].User < tuples[j].User
	})
}

func dedupSortedTuples(tuples []authz.Tuple) []authz.Tuple {
	if len(tuples) == 0 {
		return nil
	}
	sortTuples(tuples)
	out := tuples[:1]
	for i := 1; i < len(tuples); i++ {
		if tuples[i] != out[len(out)-1] {
			out = append(out, tuples[i])
		}
	}
	return out
}

func docOwnedResourceIDs(doc DocumentRecord) []protocol.ResourceID {
	set := make(map[protocol.ResourceID]struct{}, 2+len(doc.Chunks)*3+len(doc.CrossClaims))
	set[doc.DocID] = struct{}{}
	set[doc.DocEntityID] = struct{}{}
	for _, ch := range doc.Chunks {
		set[ch.ChunkID] = struct{}{}
		set[ch.StatementEntityID] = struct{}{}
		set[ch.PartOfClaimID] = struct{}{}
	}
	for _, cc := range doc.CrossClaims {
		set[cc.ClaimID] = struct{}{}
	}
	out := make([]protocol.ResourceID, 0, len(set))
	for id := range set {
		out = append(out, id)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func ensureFoldersInState(state *kbState, chain []string, now time.Time) ([]FolderRecord, error) {
	var created []FolderRecord
	kbID := state.Watermark.Scope.KnowledgeBaseID
	for idx, relDir := range chain {
		if _, exists := state.Folders[relDir]; exists {
			continue
		}
		folderObj, err := authz.CanonicalFolderObject(kbID, relDir)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
		}
		parentDir := ""
		if idx > 0 {
			parentDir = chain[idx-1]
		}
		rec := FolderRecord{
			FolderPath:       relDir,
			ParentFolderPath: parentDir,
			Depth:            idx + 1,
			AuthzObject:      folderObj,
			CreatedAt:        now.UTC(),
		}
		state.Folders[relDir] = rec
		created = append(created, rec)
	}
	return created, nil
}

func buildDocumentRecord(
	scope Scope,
	sourceKey, displayPath string,
	folderChain []string,
	rawMarkdown string,
	contentDigest protocol.ContentDigest,
	newRevision int64,
	embeddingModel string,
	chunkVectors map[protocol.ContentDigest][]float64,
	updatedBy string,
	now time.Time,
) (DocumentRecord, []markdown.RawLink, error) {
	if strings.TrimSpace(rawMarkdown) == "" {
		return DocumentRecord{}, nil, fmt.Errorf("%w: document content must contain non-whitespace text", ErrInvalidInput)
	}
	actualDigest := protocol.NewContentDigest(rawMarkdown)
	if contentDigest != "" && contentDigest != actualDigest {
		return DocumentRecord{}, nil, fmt.Errorf("%w: content_digest %q does not match markdown body %q", ErrInvalidInput, contentDigest, actualDigest)
	}
	contentDigest = actualDigest

	parsed := markdown.Parse(rawMarkdown, sourceKey, markdown.DefaultChunkLimit)
	if len(parsed.Chunks) == 0 {
		return DocumentRecord{}, nil, fmt.Errorf("%w: parsed document produced zero chunks", ErrInvalidInput)
	}

	docID, err := protocol.NewStableResourceID(scope.TenantID, scope.KnowledgeBaseID, protocol.ResourceDocument, sourceKey)
	if err != nil {
		return DocumentRecord{}, nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	docEntityID, err := protocol.NewStableResourceID(scope.TenantID, scope.KnowledgeBaseID, protocol.ResourceEntity, sourceKey+"#entity:document")
	if err != nil {
		return DocumentRecord{}, nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}

	folderPath := ""
	parentObj := authz.TypeKnowledgeBase + ":" + scope.KnowledgeBaseID
	if len(folderChain) > 0 {
		folderPath = folderChain[len(folderChain)-1]
		parentObj, err = authz.CanonicalFolderObject(scope.KnowledgeBaseID, folderPath)
		if err != nil {
			return DocumentRecord{}, nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
		}
	}

	chunks := make([]ChunkRecord, len(parsed.Chunks))
	for ord, ch := range parsed.Chunks {
		chunkKey := fmt.Sprintf("%s#chunk:%d", sourceKey, ord)
		chunkID, err := protocol.NewStableResourceID(scope.TenantID, scope.KnowledgeBaseID, protocol.ResourceChunk, chunkKey)
		if err != nil {
			return DocumentRecord{}, nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
		}
		stmtID, err := protocol.NewStableResourceID(scope.TenantID, scope.KnowledgeBaseID, protocol.ResourceEntity, chunkKey+"#entity:statement")
		if err != nil {
			return DocumentRecord{}, nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
		}
		partOfID, err := protocol.NewStableResourceID(scope.TenantID, scope.KnowledgeBaseID, protocol.ResourceClaim, chunkKey+"#claim:part-of-document")
		if err != nil {
			return DocumentRecord{}, nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
		}
		partOfText := markdown.CompactClaimText(ch.Text)
		chunks[ord] = ChunkRecord{
			Ordinal:           ord,
			ChunkKey:          chunkKey,
			ChunkID:           chunkID,
			StatementEntityID: stmtID,
			PartOfClaimID:     partOfID,
			PartOfClaimText:   partOfText,
			PartOfClaimDigest: protocol.NewContentDigest(partOfText),
			HeadingPath:       ch.HeadingPath,
			Span:              ch.Span,
			LineSpan:          ch.LineSpan,
			ChunkDigest:       protocol.NewContentDigest(ch.Text),
			Text:              ch.Text,
		}
	}

	var copiedVectors map[protocol.ContentDigest][]float64
	if len(chunkVectors) > 0 {
		copiedVectors = make(map[protocol.ContentDigest][]float64, len(chunkVectors))
		for k, v := range chunkVectors {
			cp := make([]float64, len(v))
			copy(cp, v)
			copiedVectors[k] = cp
		}
	}

	hexPart := strings.TrimPrefix(string(contentDigest), "sha256:")
	etag := fmt.Sprintf("rev-%d-%s", newRevision, hexPart[:16])

	rec := DocumentRecord{
		Scope:             scope,
		DocID:             docID,
		DocEntityID:       docEntityID,
		SourceKey:         sourceKey,
		DisplayPath:       displayPath,
		FolderPath:        folderPath,
		ParentAuthzObject: parentObj,
		AuthzObject:       authz.TypeDocument + ":" + string(docID),
		Title:             parsed.Title,
		ContentDigest:     contentDigest,
		SizeBytes:         int64(len(rawMarkdown)),
		ETag:              etag,
		State:             DocumentStateActive,
		Frontmatter:       parsed.Frontmatter,
		ChunkCount:        len(chunks),
		Chunks:            chunks,
		EmbeddingModel:    embeddingModel,
		ChunkVectors:      copiedVectors,
		UpdatedBy:         updatedBy,
		UpdatedAt:         now.UTC(),
	}
	return rec, parsed.RawLinks, nil
}

// resolveAllCrossClaims recomputes CrossClaims across all active documents in
// state from their stored RawLinks and returns the IDs of documents whose
// CrossClaims slice changed (plus any removed CrossClaim ResourceIDs).
func resolveAllCrossClaims(state *kbState) (changedDocs []protocol.ResourceID, removedClaimIDs []protocol.ResourceID, err error) {
	scope := state.Watermark.Scope
	activeSourceKeys := make([]string, 0, len(state.Documents))
	activeBySourceKey := make(map[string]DocumentRecord, len(state.Documents))
	for _, doc := range state.Documents {
		if doc.State != DocumentStateActive {
			continue
		}
		activeSourceKeys = append(activeSourceKeys, doc.SourceKey)
		activeBySourceKey[doc.SourceKey] = doc
	}
	sort.Strings(activeSourceKeys)
	knownPaths, uniqueBasenames := markdown.BuildUniqueBasenameIndex(activeSourceKeys)

	docIDs := make([]protocol.ResourceID, 0, len(state.Documents))
	for id, doc := range state.Documents {
		if doc.State == DocumentStateActive {
			docIDs = append(docIDs, id)
		}
	}
	sort.Slice(docIDs, func(i, j int) bool { return docIDs[i] < docIDs[j] })

	for _, docID := range docIDs {
		doc := state.Documents[docID]
		rawLinks := state.RawLinks[docID]

		type dedupKey struct {
			chunkOrdinal int
			predicate    protocol.ClaimPredicateSourceKey
			targetKey    string
		}
		seen := make(map[dedupKey]struct{})
		newClaims := make([]CrossClaimRecord, 0)

		for _, rl := range rawLinks {
			if rl.ChunkOrdinal < 0 || rl.ChunkOrdinal >= len(doc.Chunks) {
				continue
			}
			targetSourceKey, ok := markdown.ResolveSourceLink(doc.SourceKey, rl.RawTarget, knownPaths, uniqueBasenames)
			if !ok {
				continue
			}
			targetDoc, ok := activeBySourceKey[targetSourceKey]
			if !ok || targetDoc.DocID == doc.DocID {
				continue
			}
			dk := dedupKey{chunkOrdinal: rl.ChunkOrdinal, predicate: rl.Predicate, targetKey: targetSourceKey}
			if _, dup := seen[dk]; dup {
				continue
			}
			seen[dk] = struct{}{}

			ch := doc.Chunks[rl.ChunkOrdinal]
			predKey, err := protocol.NewClaimPredicateKey(string(rl.Predicate))
			if err != nil {
				return nil, nil, fmt.Errorf("%w: invalid claim predicate %q: %v", ErrInvalidInput, rl.Predicate, err)
			}
			claimKey := fmt.Sprintf("%s#claim:%s:%s", ch.ChunkKey, rl.Predicate, targetSourceKey)
			claimID, err := protocol.NewStableResourceID(scope.TenantID, scope.KnowledgeBaseID, protocol.ResourceClaim, claimKey)
			if err != nil {
				return nil, nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
			}
			text := fmt.Sprintf("%s %s %s", doc.SourceKey, rl.Predicate, targetSourceKey)
			newClaims = append(newClaims, CrossClaimRecord{
				ClaimID:         claimID,
				ClaimKey:        claimKey,
				SourceDocID:     doc.DocID,
				SourceChunkID:   ch.ChunkID,
				SubjectEntityID: ch.StatementEntityID,
				Predicate:       rl.Predicate,
				PredicateKey:    predKey,
				TargetDocID:     targetDoc.DocID,
				TargetSourceKey: targetSourceKey,
				ObjectEntityID:  targetDoc.DocEntityID,
				Text:            text,
				ContentDigest:   protocol.NewContentDigest(text),
			})
		}
		sort.Slice(newClaims, func(i, j int) bool {
			if newClaims[i].ClaimID != newClaims[j].ClaimID {
				return newClaims[i].ClaimID < newClaims[j].ClaimID
			}
			return newClaims[i].ClaimKey < newClaims[j].ClaimKey
		})

		if len(newClaims) == 0 {
			newClaims = nil
		}
		if !reflect.DeepEqual(doc.CrossClaims, newClaims) {
			newSet := make(map[protocol.ResourceID]struct{}, len(newClaims))
			for _, cc := range newClaims {
				newSet[cc.ClaimID] = struct{}{}
			}
			for _, oldCC := range doc.CrossClaims {
				if _, kept := newSet[oldCC.ClaimID]; !kept {
					removedClaimIDs = append(removedClaimIDs, oldCC.ClaimID)
				}
			}
			doc.CrossClaims = newClaims
			state.Documents[docID] = doc
			changedDocs = append(changedDocs, docID)
		}
	}
	return changedDocs, removedClaimIDs, nil
}

func planEnsureFolder(state *kbState, rawFolderPath string, now time.Time) (plannedMutation, error) {
	relDir, chain, err := NormalizeFolderPath(rawFolderPath)
	if err != nil {
		return plannedMutation{}, err
	}
	beforeTuples, err := structuralTupleSnapshot(state)
	if err != nil {
		return plannedMutation{}, err
	}
	newFolders, err := ensureFoldersInState(state, chain, now)
	if err != nil {
		return plannedMutation{}, err
	}
	afterTuples, err := structuralTupleSnapshot(state)
	if err != nil {
		return plannedMutation{}, err
	}
	writes, deletes := diffTupleSets(beforeTuples, afterTuples)
	state.Watermark.UpdatedAt = now.UTC()
	return plannedMutation{
		Watermark:    state.Watermark,
		Folder:       state.Folders[relDir],
		NewFolders:   newFolders,
		TupleWrites:  writes,
		TupleDeletes: deletes,
	}, nil
}

func planUpsertDocument(state *kbState, req UpsertDocumentRequest, now time.Time) (plannedMutation, error) {
	if err := req.Scope.Validate(); err != nil {
		return plannedMutation{}, err
	}
	sourceKey, displayPath, folderChain, err := NormalizeDocumentPath(req.Path)
	if err != nil {
		return plannedMutation{}, err
	}
	docID, err := protocol.NewStableResourceID(req.Scope.TenantID, req.Scope.KnowledgeBaseID, protocol.ResourceDocument, sourceKey)
	if err != nil {
		return plannedMutation{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}

	existing, hasExisting := state.Documents[docID]
	existingActive := hasExisting && existing.State == DocumentStateActive
	if req.CreateOnly && existingActive {
		return plannedMutation{}, fmt.Errorf("%w: document %q already exists", ErrConflict, displayPath)
	}
	if req.IfMatchETag != "" {
		if !existingActive || existing.ETag != req.IfMatchETag {
			return plannedMutation{}, fmt.Errorf("%w: document %q etag mismatch", ErrConflict, displayPath)
		}
	}

	beforeTuples, err := structuralTupleSnapshot(state)
	if err != nil {
		return plannedMutation{}, err
	}
	var oldOwned []protocol.ResourceID
	if existingActive {
		oldOwned = docOwnedResourceIDs(existing)
	}

	newRev := state.Watermark.CatalogRevision + 1
	docRec, rawLinks, err := buildDocumentRecord(
		state.Watermark.Scope, sourceKey, displayPath, folderChain,
		req.RawMarkdown, req.ContentDigest, newRev,
		req.EmbeddingModel, req.ChunkVectors, req.UpdatedBy, now,
	)
	if err != nil {
		return plannedMutation{}, err
	}

	newFolders, err := ensureFoldersInState(state, folderChain, now)
	if err != nil {
		return plannedMutation{}, err
	}

	state.Documents[docID] = docRec
	state.RawLinks[docID] = rawLinks

	changedLinkDocs, removedClaimIDs, err := resolveAllCrossClaims(state)
	if err != nil {
		return plannedMutation{}, err
	}
	afterTuples, err := structuralTupleSnapshot(state)
	if err != nil {
		return plannedMutation{}, err
	}
	writes, deletes := diffTupleSets(beforeTuples, afterTuples)

	affectedSet := map[protocol.ResourceID]struct{}{docID: {}}
	for _, id := range changedLinkDocs {
		affectedSet[id] = struct{}{}
	}
	affectedDocIDs := sortedResourceIDKeys(affectedSet)

	invalidatedSet := make(map[protocol.ResourceID]struct{})
	if existingActive {
		for _, id := range oldOwned {
			invalidatedSet[id] = struct{}{}
		}
	}
	for _, id := range removedClaimIDs {
		invalidatedSet[id] = struct{}{}
	}
	invalidated := sortedResourceIDKeys(invalidatedSet)

	state.Watermark.CatalogRevision = newRev
	state.Watermark.UpdatedAt = now.UTC()

	var revEvent *RevocationEvent
	if len(invalidated) > 0 {
		state.Watermark.AuthzEpoch++
		ev := RevocationEvent{
			Epoch:       state.Watermark.AuthzEpoch,
			Retired:     false,
			ResourceIDs: invalidated,
			CreatedAt:   now.UTC(),
		}
		state.Revocations = append(state.Revocations, ev)
		revEvent = &ev
	}

	entry := changelogEntry{
		Revision:       newRev,
		Op:             "upsert_doc",
		DocID:          docID,
		SourceKey:      sourceKey,
		AffectedDocIDs: affectedDocIDs,
		CreatedAt:      now.UTC(),
	}
	state.Changelog = append(state.Changelog, entry)

	revOp := "create"
	if existingActive {
		revOp = "update"
	}
	revRec := newDocumentRevisionRecord(state.Documents[docID], newRev, revOp, now)
	appendDocumentRevision(state, revRec, DefaultMaxDocumentRevisions)

	upsertedDocs := make([]DocumentRecord, 0, len(affectedDocIDs))
	upsertedRawLinks := make(map[protocol.ResourceID][]markdown.RawLink, len(affectedDocIDs))
	for _, id := range affectedDocIDs {
		upsertedDocs = append(upsertedDocs, cloneDocumentRecord(state.Documents[id]))
		upsertedRawLinks[id] = append([]markdown.RawLink(nil), state.RawLinks[id]...)
	}

	return plannedMutation{
		Watermark:            state.Watermark,
		Document:             cloneDocumentRecord(state.Documents[docID]),
		NewFolders:           newFolders,
		UpsertedDocs:         upsertedDocs,
		UpsertedRawLinks:     upsertedRawLinks,
		RevisionRecord:       &revRec,
		Changelog:            &entry,
		Revocation:           revEvent,
		TupleWrites:          writes,
		TupleDeletes:         deletes,
		InvalidatedResources: invalidated,
	}, nil
}

func planDeleteDocument(state *kbState, rawPath, ifMatchETag, actor string, now time.Time) (plannedMutation, error) {
	sourceKey, displayPath, _, err := NormalizeDocumentPath(rawPath)
	if err != nil {
		return plannedMutation{}, err
	}
	docID, err := protocol.NewStableResourceID(state.Watermark.Scope.TenantID, state.Watermark.Scope.KnowledgeBaseID, protocol.ResourceDocument, sourceKey)
	if err != nil {
		return plannedMutation{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	existing, ok := state.Documents[docID]
	if !ok || existing.State != DocumentStateActive {
		return plannedMutation{}, fmt.Errorf("%w: document %q", ErrNotFound, displayPath)
	}
	if ifMatchETag != "" && existing.ETag != ifMatchETag {
		return plannedMutation{}, fmt.Errorf("%w: document %q etag mismatch", ErrConflict, displayPath)
	}

	beforeTuples, err := structuralTupleSnapshot(state)
	if err != nil {
		return plannedMutation{}, err
	}
	invalidatedSet := make(map[protocol.ResourceID]struct{})
	for _, id := range docOwnedResourceIDs(existing) {
		invalidatedSet[id] = struct{}{}
	}

	delete(state.Documents, docID)
	delete(state.RawLinks, docID)
	delete(state.Revisions, docID)

	changedLinkDocs, removedClaimIDs, err := resolveAllCrossClaims(state)
	if err != nil {
		return plannedMutation{}, err
	}
	for _, id := range removedClaimIDs {
		invalidatedSet[id] = struct{}{}
	}
	afterTuples, err := structuralTupleSnapshot(state)
	if err != nil {
		return plannedMutation{}, err
	}
	writes, deletes := diffTupleSets(beforeTuples, afterTuples)

	var aclRemoved []authz.Tuple
	for k, g := range state.ACLGrants {
		if g.ObjectRef == existing.AuthzObject {
			delete(state.ACLGrants, k)
			t := authz.Tuple{User: g.SubjectRef, Relation: g.Relation, Object: g.ObjectRef}
			aclRemoved = append(aclRemoved, t)
			deletes = append(deletes, t)
		}
	}
	sortTuples(aclRemoved)
	deletes = dedupSortedTuples(deletes)

	invalidated := sortedResourceIDKeys(invalidatedSet)
	newRev := state.Watermark.CatalogRevision + 1
	state.Watermark.CatalogRevision = newRev
	state.Watermark.AuthzEpoch++
	state.Watermark.UpdatedAt = now.UTC()

	revEvent := RevocationEvent{
		Epoch:       state.Watermark.AuthzEpoch,
		Retired:     true,
		ResourceIDs: invalidated,
		CreatedAt:   now.UTC(),
	}
	state.Revocations = append(state.Revocations, revEvent)

	entry := changelogEntry{
		Revision:       newRev,
		Op:             "delete_doc",
		DocID:          docID,
		SourceKey:      sourceKey,
		AffectedDocIDs: changedLinkDocs,
		RemovedDocIDs:  []protocol.ResourceID{docID},
		CreatedAt:      now.UTC(),
	}
	state.Changelog = append(state.Changelog, entry)

	upsertedDocs := make([]DocumentRecord, 0, len(changedLinkDocs))
	upsertedRawLinks := make(map[protocol.ResourceID][]markdown.RawLink, len(changedLinkDocs))
	for _, id := range changedLinkDocs {
		upsertedDocs = append(upsertedDocs, cloneDocumentRecord(state.Documents[id]))
		upsertedRawLinks[id] = append([]markdown.RawLink(nil), state.RawLinks[id]...)
	}

	return plannedMutation{
		Watermark:            state.Watermark,
		UpsertedDocs:         upsertedDocs,
		UpsertedRawLinks:     upsertedRawLinks,
		DeletedDocIDs:        []protocol.ResourceID{docID},
		ACLRemoved:           aclRemoved,
		RevisionDeleteDocID:  docID,
		Changelog:            &entry,
		Revocation:           &revEvent,
		TupleWrites:          writes,
		TupleDeletes:         deletes,
		InvalidatedResources: invalidated,
	}, nil
}

func planMoveDocument(
	state *kbState,
	fromPath, toPath, rawMarkdown string,
	contentDigest protocol.ContentDigest,
	ifMatchETag, actor string,
	now time.Time,
) (plannedMutation, error) {
	fromSourceKey, fromDisplay, _, err := NormalizeDocumentPath(fromPath)
	if err != nil {
		return plannedMutation{}, err
	}
	toSourceKey, toDisplay, toFolderChain, err := NormalizeDocumentPath(toPath)
	if err != nil {
		return plannedMutation{}, err
	}
	if fromSourceKey == toSourceKey {
		return plannedMutation{}, fmt.Errorf("%w: source and destination path %q are identical", ErrInvalidInput, fromDisplay)
	}

	scope := state.Watermark.Scope
	fromDocID, err := protocol.NewStableResourceID(scope.TenantID, scope.KnowledgeBaseID, protocol.ResourceDocument, fromSourceKey)
	if err != nil {
		return plannedMutation{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	toDocID, err := protocol.NewStableResourceID(scope.TenantID, scope.KnowledgeBaseID, protocol.ResourceDocument, toSourceKey)
	if err != nil {
		return plannedMutation{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}

	fromDoc, ok := state.Documents[fromDocID]
	if !ok || fromDoc.State != DocumentStateActive {
		return plannedMutation{}, fmt.Errorf("%w: source document %q", ErrNotFound, fromDisplay)
	}
	if ifMatchETag != "" && fromDoc.ETag != ifMatchETag {
		return plannedMutation{}, fmt.Errorf("%w: document %q etag mismatch", ErrConflict, fromDisplay)
	}
	if existingTo, exists := state.Documents[toDocID]; exists && existingTo.State == DocumentStateActive {
		return plannedMutation{}, fmt.Errorf("%w: destination document %q already exists", ErrConflict, toDisplay)
	}
	actualDigest := protocol.NewContentDigest(rawMarkdown)
	if contentDigest != "" && contentDigest != actualDigest {
		return plannedMutation{}, fmt.Errorf("%w: content_digest does not match raw markdown", ErrInvalidInput)
	}
	if actualDigest != fromDoc.ContentDigest {
		return plannedMutation{}, fmt.Errorf("%w: move body digest %s does not match stored document digest %s", ErrConflict, actualDigest, fromDoc.ContentDigest)
	}

	beforeTuples, err := structuralTupleSnapshot(state)
	if err != nil {
		return plannedMutation{}, err
	}
	invalidatedSet := make(map[protocol.ResourceID]struct{})
	for _, id := range docOwnedResourceIDs(fromDoc) {
		invalidatedSet[id] = struct{}{}
	}

	newRev := state.Watermark.CatalogRevision + 1
	toDoc, toRawLinks, err := buildDocumentRecord(
		scope, toSourceKey, toDisplay, toFolderChain,
		rawMarkdown, actualDigest, newRev,
		fromDoc.EmbeddingModel, fromDoc.ChunkVectors, actor, now,
	)
	if err != nil {
		return plannedMutation{}, err
	}

	newFolders, err := ensureFoldersInState(state, toFolderChain, now)
	if err != nil {
		return plannedMutation{}, err
	}
	delete(state.Documents, fromDocID)
	delete(state.RawLinks, fromDocID)
	state.Documents[toDocID] = toDoc
	state.RawLinks[toDocID] = toRawLinks

	changedLinkDocs, removedClaimIDs, err := resolveAllCrossClaims(state)
	if err != nil {
		return plannedMutation{}, err
	}
	for _, id := range removedClaimIDs {
		invalidatedSet[id] = struct{}{}
	}
	afterTuples, err := structuralTupleSnapshot(state)
	if err != nil {
		return plannedMutation{}, err
	}
	writes, deletes := diffTupleSets(beforeTuples, afterTuples)

	var (
		aclAdded   []ACLGrant
		aclRemoved []authz.Tuple
	)
	for k, g := range state.ACLGrants {
		if g.ObjectRef == toDoc.AuthzObject {
			delete(state.ACLGrants, k)
			t := authz.Tuple{User: g.SubjectRef, Relation: g.Relation, Object: g.ObjectRef}
			aclRemoved = append(aclRemoved, t)
			deletes = append(deletes, t)
		}
	}
	for k, g := range state.ACLGrants {
		if g.ObjectRef != fromDoc.AuthzObject {
			continue
		}
		delete(state.ACLGrants, k)
		oldTuple := authz.Tuple{User: g.SubjectRef, Relation: g.Relation, Object: fromDoc.AuthzObject}
		aclRemoved = append(aclRemoved, oldTuple)
		deletes = append(deletes, oldTuple)

		migrated := g
		migrated.ObjectRef = toDoc.AuthzObject
		state.ACLGrants[aclGrantMapKey(migrated.ObjectRef, migrated.Relation, migrated.SubjectRef)] = migrated
		aclAdded = append(aclAdded, migrated)
		writes = append(writes, authz.Tuple{User: migrated.SubjectRef, Relation: migrated.Relation, Object: migrated.ObjectRef})
	}
	sortTuples(aclRemoved)
	sort.Slice(aclAdded, func(i, j int) bool {
		return aclGrantMapKey(aclAdded[i].ObjectRef, aclAdded[i].Relation, aclAdded[i].SubjectRef) <
			aclGrantMapKey(aclAdded[j].ObjectRef, aclAdded[j].Relation, aclAdded[j].SubjectRef)
	})
	writes = dedupSortedTuples(writes)
	deletes = dedupSortedTuples(deletes)

	affectedSet := map[protocol.ResourceID]struct{}{toDocID: {}}
	for _, id := range changedLinkDocs {
		affectedSet[id] = struct{}{}
	}
	affectedDocIDs := sortedResourceIDKeys(affectedSet)
	invalidated := sortedResourceIDKeys(invalidatedSet)

	state.Watermark.CatalogRevision = newRev
	state.Watermark.AuthzEpoch++
	state.Watermark.UpdatedAt = now.UTC()

	revEvent := RevocationEvent{
		Epoch:       state.Watermark.AuthzEpoch,
		Retired:     true,
		ResourceIDs: invalidated,
		CreatedAt:   now.UTC(),
	}
	state.Revocations = append(state.Revocations, revEvent)

	entry := changelogEntry{
		Revision:       newRev,
		Op:             "move_doc",
		DocID:          toDocID,
		SourceKey:      toSourceKey,
		AffectedDocIDs: affectedDocIDs,
		RemovedDocIDs:  []protocol.ResourceID{fromDocID},
		CreatedAt:      now.UTC(),
	}
	state.Changelog = append(state.Changelog, entry)

	if state.Revisions == nil {
		state.Revisions = make(map[protocol.ResourceID][]DocumentRevisionRecord)
	}
	if prior := state.Revisions[fromDocID]; len(prior) > 0 {
		migratedRevs := make([]DocumentRevisionRecord, len(prior))
		for i, r := range prior {
			r.DocID = toDocID
			migratedRevs[i] = r
		}
		state.Revisions[toDocID] = migratedRevs
	} else {
		delete(state.Revisions, toDocID)
	}
	delete(state.Revisions, fromDocID)
	moveRevRec := newDocumentRevisionRecord(state.Documents[toDocID], newRev, "move", now)
	appendDocumentRevision(state, moveRevRec, DefaultMaxDocumentRevisions)

	upsertedDocs := make([]DocumentRecord, 0, len(affectedDocIDs))
	upsertedRawLinks := make(map[protocol.ResourceID][]markdown.RawLink, len(affectedDocIDs))
	for _, id := range affectedDocIDs {
		upsertedDocs = append(upsertedDocs, cloneDocumentRecord(state.Documents[id]))
		upsertedRawLinks[id] = append([]markdown.RawLink(nil), state.RawLinks[id]...)
	}

	return plannedMutation{
		Watermark:            state.Watermark,
		Document:             cloneDocumentRecord(state.Documents[toDocID]),
		NewFolders:           newFolders,
		UpsertedDocs:         upsertedDocs,
		UpsertedRawLinks:     upsertedRawLinks,
		DeletedDocIDs:        []protocol.ResourceID{fromDocID},
		ACLAdded:             aclAdded,
		ACLRemoved:           aclRemoved,
		RevisionRecord:       &moveRevRec,
		RevisionMigrateFrom:  fromDocID,
		RevisionMigrateTo:    toDocID,
		Changelog:            &entry,
		Revocation:           &revEvent,
		TupleWrites:          writes,
		TupleDeletes:         deletes,
		InvalidatedResources: invalidated,
	}, nil
}

func planACLMutation(state *kbState, req ACLMutationRequest, now time.Time) (plannedMutation, error) {
	if err := req.Scope.Validate(); err != nil {
		return plannedMutation{}, err
	}
	working := make(map[string]ACLGrant, len(state.ACLGrants))
	for k, g := range state.ACLGrants {
		working[k] = g
	}

	writeSet := make(map[authz.Tuple]ACLGrant)
	for _, g := range req.Writes {
		t := authz.Tuple{User: g.SubjectRef, Relation: g.Relation, Object: g.ObjectRef}
		if isStructuralRelation(t.Relation) {
			return plannedMutation{}, fmt.Errorf("%w: structural relation %q cannot be modified via ACL mutation", ErrInvalidInput, t.Relation)
		}
		if err := t.Validate(); err != nil {
			return plannedMutation{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
		}
		if g.GrantedBy == "" {
			g.GrantedBy = req.Actor
		}
		if g.GrantedAt.IsZero() {
			g.GrantedAt = now.UTC()
		}
		writeSet[t] = g
	}

	deleteSet := make(map[authz.Tuple]struct{})
	for _, t := range req.Deletes {
		if isStructuralRelation(t.Relation) {
			return plannedMutation{}, fmt.Errorf("%w: structural relation %q cannot be modified via ACL mutation", ErrInvalidInput, t.Relation)
		}
		if err := t.Validate(); err != nil {
			return plannedMutation{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
		}
		if _, conflict := writeSet[t]; conflict {
			return plannedMutation{}, fmt.Errorf("%w: tuple %+v appears in both writes and deletes", ErrInvalidInput, t)
		}
		deleteSet[t] = struct{}{}
	}

	var added []ACLGrant
	var removed []authz.Tuple
	var tupleWrites []authz.Tuple
	var tupleDeletes []authz.Tuple

	for t := range deleteSet {
		key := aclGrantMapKey(t.Object, t.Relation, t.User)
		if _, exists := working[key]; exists {
			delete(working, key)
			removed = append(removed, t)
		}
		// Emit delete to OpenFGA even if ledger already lacked it so convergence holds.
		tupleDeletes = append(tupleDeletes, t)
	}
	for t, g := range writeSet {
		key := aclGrantMapKey(t.Object, t.Relation, t.User)
		if _, exists := working[key]; !exists {
			tupleWrites = append(tupleWrites, t)
		}
		working[key] = g
		added = append(added, g)
	}

	if req.PreventEmptyOrgAdmin {
		orgObj := authz.TypeOrganization + ":" + state.Watermark.Scope.OrganizationID
		adminCount := 0
		for _, g := range working {
			if g.ObjectRef == orgObj && g.Relation == authz.RelationAdmin {
				adminCount++
			}
		}
		if adminCount == 0 {
			return plannedMutation{}, ErrLastAdmin
		}
	}

	sortTuples(tupleWrites)
	sortTuples(tupleDeletes)
	sortTuples(removed)
	sort.Slice(added, func(i, j int) bool {
		return aclGrantMapKey(added[i].ObjectRef, added[i].Relation, added[i].SubjectRef) <
			aclGrantMapKey(added[j].ObjectRef, added[j].Relation, added[j].SubjectRef)
	})

	state.ACLGrants = working
	state.Watermark.AuthzEpoch++
	state.Watermark.UpdatedAt = now.UTC()

	return plannedMutation{
		Watermark:    state.Watermark,
		ACLAdded:     added,
		ACLRemoved:   removed,
		TupleWrites:  tupleWrites,
		TupleDeletes: tupleDeletes,
	}, nil
}

func planRevocation(state *kbState, resourceIDs []protocol.ResourceID, retire bool, now time.Time) (plannedMutation, error) {
	if len(resourceIDs) == 0 {
		return plannedMutation{}, fmt.Errorf("%w: revocation requires at least one resource_id", ErrInvalidInput)
	}
	idSet := make(map[protocol.ResourceID]struct{}, len(resourceIDs))
	for _, id := range resourceIDs {
		if err := id.Validate(); err != nil {
			return plannedMutation{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
		}
		idSet[id] = struct{}{}
	}

	var (
		beforeTuples  map[authz.Tuple]struct{}
		retiredDocIDs []protocol.ResourceID
		err           error
	)
	if retire {
		beforeTuples, err = structuralTupleSnapshot(state)
		if err != nil {
			return plannedMutation{}, err
		}
		for docID, doc := range state.Documents {
			if doc.State != DocumentStateActive {
				continue
			}
			if _, hit := idSet[docID]; hit {
				for _, owned := range docOwnedResourceIDs(doc) {
					idSet[owned] = struct{}{}
				}
				doc.State = DocumentStateRetired
				doc.CrossClaims = nil
				doc.UpdatedAt = now.UTC()
				state.Documents[docID] = doc
				retiredDocIDs = append(retiredDocIDs, docID)
			}
		}
		sort.Slice(retiredDocIDs, func(i, j int) bool { return retiredDocIDs[i] < retiredDocIDs[j] })
	}

	var (
		changedLinkDocs []protocol.ResourceID
		removedClaimIDs []protocol.ResourceID
		writes          []authz.Tuple
		deletes         []authz.Tuple
		aclRemoved      []authz.Tuple
		entry           *changelogEntry
		upsertedDocs    []DocumentRecord
		upsertedLinks   map[protocol.ResourceID][]markdown.RawLink
	)
	if len(retiredDocIDs) > 0 {
		changedLinkDocs, removedClaimIDs, err = resolveAllCrossClaims(state)
		if err != nil {
			return plannedMutation{}, err
		}
		for _, id := range removedClaimIDs {
			idSet[id] = struct{}{}
		}
		afterTuples, err := structuralTupleSnapshot(state)
		if err != nil {
			return plannedMutation{}, err
		}
		writes, deletes = diffTupleSets(beforeTuples, afterTuples)

		retiredObjSet := make(map[string]struct{}, len(retiredDocIDs))
		for _, docID := range retiredDocIDs {
			retiredObjSet[authz.TypeDocument+":"+string(docID)] = struct{}{}
		}
		for k, g := range state.ACLGrants {
			if _, ok := retiredObjSet[g.ObjectRef]; ok {
				delete(state.ACLGrants, k)
				t := authz.Tuple{User: g.SubjectRef, Relation: g.Relation, Object: g.ObjectRef}
				aclRemoved = append(aclRemoved, t)
				deletes = append(deletes, t)
			}
		}
		sortTuples(aclRemoved)
		deletes = dedupSortedTuples(deletes)

		newRev := state.Watermark.CatalogRevision + 1
		state.Watermark.CatalogRevision = newRev
		e := changelogEntry{
			Revision:       newRev,
			Op:             "retire_doc",
			AffectedDocIDs: changedLinkDocs,
			RemovedDocIDs:  retiredDocIDs,
			CreatedAt:      now.UTC(),
		}
		state.Changelog = append(state.Changelog, e)
		entry = &e

		upsertedDocs = make([]DocumentRecord, 0, len(retiredDocIDs)+len(changedLinkDocs))
		upsertedLinks = make(map[protocol.ResourceID][]markdown.RawLink, len(changedLinkDocs))
		for _, id := range retiredDocIDs {
			upsertedDocs = append(upsertedDocs, cloneDocumentRecord(state.Documents[id]))
		}
		for _, id := range changedLinkDocs {
			upsertedDocs = append(upsertedDocs, cloneDocumentRecord(state.Documents[id]))
			upsertedLinks[id] = append([]markdown.RawLink(nil), state.RawLinks[id]...)
		}
	}

	canonicalIDs := sortedResourceIDKeys(idSet)
	state.Watermark.AuthzEpoch++
	state.Watermark.UpdatedAt = now.UTC()
	revEvent := RevocationEvent{
		Epoch:       state.Watermark.AuthzEpoch,
		Retired:     retire,
		ResourceIDs: canonicalIDs,
		CreatedAt:   now.UTC(),
	}
	state.Revocations = append(state.Revocations, revEvent)

	return plannedMutation{
		Watermark:            state.Watermark,
		UpsertedDocs:         upsertedDocs,
		UpsertedRawLinks:     upsertedLinks,
		ACLRemoved:           aclRemoved,
		Changelog:            entry,
		Revocation:           &revEvent,
		TupleWrites:          writes,
		TupleDeletes:         deletes,
		InvalidatedResources: canonicalIDs,
	}, nil
}

func sortedResourceIDKeys(set map[protocol.ResourceID]struct{}) []protocol.ResourceID {
	if len(set) == 0 {
		return nil
	}
	out := make([]protocol.ResourceID, 0, len(set))
	for id := range set {
		out = append(out, id)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func cloneDocumentRecord(in DocumentRecord) DocumentRecord {
	out := in
	if len(in.Frontmatter.DependsOn) > 0 {
		out.Frontmatter.DependsOn = append([]string(nil), in.Frontmatter.DependsOn...)
	}
	if len(in.Frontmatter.DerivedFrom) > 0 {
		out.Frontmatter.DerivedFrom = append([]string(nil), in.Frontmatter.DerivedFrom...)
	}
	if len(in.Frontmatter.Supports) > 0 {
		out.Frontmatter.Supports = append([]string(nil), in.Frontmatter.Supports...)
	}
	if len(in.Frontmatter.RelatedTo) > 0 {
		out.Frontmatter.RelatedTo = append([]string(nil), in.Frontmatter.RelatedTo...)
	}
	if len(in.Chunks) > 0 {
		out.Chunks = append([]ChunkRecord(nil), in.Chunks...)
	}
	if len(in.CrossClaims) > 0 {
		out.CrossClaims = append([]CrossClaimRecord(nil), in.CrossClaims...)
	}
	if len(in.ChunkVectors) > 0 {
		out.ChunkVectors = make(map[protocol.ContentDigest][]float64, len(in.ChunkVectors))
		for k, v := range in.ChunkVectors {
			cp := make([]float64, len(v))
			copy(cp, v)
			out.ChunkVectors[k] = cp
		}
	}
	return out
}

func folderMatchesPrefix(folderPath, normalizedPrefix string) bool {
	if normalizedPrefix == "" {
		return true
	}
	full := "sources/" + folderPath
	return protocol.MatchesQueryPathPrefix(full, normalizedPrefix) ||
		strings.HasPrefix(full+"/", strings.TrimSuffix(normalizedPrefix, "/")+"/")
}

// computeDeltaFromChangelog computes a ChangelogDelta from changelog entries
// strictly after afterRevision against current active documents.
func computeDeltaFromChangelog(wm Watermark, docs map[protocol.ResourceID]DocumentRecord, entries []changelogEntry, afterRevision int64) ChangelogDelta {
	if afterRevision <= 0 {
		all := make([]DocumentRecord, 0, len(docs))
		for _, doc := range docs {
			if doc.State == DocumentStateActive {
				all = append(all, cloneDocumentRecord(doc))
			}
		}
		sort.Slice(all, func(i, j int) bool { return all[i].DocID < all[j].DocID })
		return ChangelogDelta{
			Watermark:    wm,
			FullReset:    true,
			UpsertedDocs: all,
		}
	}
	if afterRevision >= wm.CatalogRevision {
		return ChangelogDelta{Watermark: wm}
	}

	touched := make(map[protocol.ResourceID]struct{})
	for _, e := range entries {
		if e.Revision <= afterRevision {
			continue
		}
		for _, id := range e.AffectedDocIDs {
			touched[id] = struct{}{}
		}
		for _, id := range e.RemovedDocIDs {
			touched[id] = struct{}{}
		}
	}

	var upserted []DocumentRecord
	var removed []protocol.ResourceID
	for id := range touched {
		if doc, ok := docs[id]; ok && doc.State == DocumentStateActive {
			upserted = append(upserted, cloneDocumentRecord(doc))
		} else {
			removed = append(removed, id)
		}
	}
	sort.Slice(upserted, func(i, j int) bool { return upserted[i].DocID < upserted[j].DocID })
	sort.Slice(removed, func(i, j int) bool { return removed[i] < removed[j] })
	return ChangelogDelta{
		Watermark:     wm,
		FullReset:     false,
		UpsertedDocs:  upserted,
		RemovedDocIDs: removed,
	}
}

func parentFolderOf(folderPath string) string {
	dir := path.Dir(folderPath)
	if dir == "." || dir == "/" {
		return ""
	}
	return dir
}
