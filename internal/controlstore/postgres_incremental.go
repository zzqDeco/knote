package controlstore

import (
	"context"
	"encoding/json"
	"fmt"
	"path"
	"reflect"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/zzqDeco/knote/internal/authz"
	"github.com/zzqDeco/knote/internal/markdown"
	"github.com/zzqDeco/knote/internal/protocol"
)

type pgDocHeader struct {
	DocID       protocol.ResourceID
	DocEntityID protocol.ResourceID
	SourceKey   string
	SourceStem  string
}

type pgLinkResolutionTarget struct {
	doc      *DocumentRecord
	rawLinks []markdown.RawLink
}

// backfillIndexKeys populates source_stem and target_key on any rows created
// before the PR 3 schema migration so existing v0.9.0 PostgreSQL databases
// upgrade seamlessly without manual SQL.
func (s *PostgresStore) backfillIndexKeys(ctx context.Context) error {
	docRows, err := s.pool.Query(ctx, `
SELECT tenant_id, kb_id, doc_id, source_key
FROM knote_documents
WHERE source_stem = ''
`)
	if err != nil {
		return fmt.Errorf("controlstore: query unindexed source_stem: %w", err)
	}
	type docUpdate struct {
		tenantID, kbID, docID, stem string
	}
	var docUpdates []docUpdate
	for docRows.Next() {
		var u docUpdate
		var sk string
		if err := docRows.Scan(&u.tenantID, &u.kbID, &u.docID, &sk); err != nil {
			docRows.Close()
			return fmt.Errorf("controlstore: scan unindexed source_stem: %w", err)
		}
		u.stem = markdown.SourceKeyStem(sk)
		if u.stem != "" {
			docUpdates = append(docUpdates, u)
		}
	}
	if err := docRows.Err(); err != nil {
		docRows.Close()
		return err
	}
	docRows.Close()
	for _, u := range docUpdates {
		if _, err := s.pool.Exec(ctx, `
UPDATE knote_documents
SET source_stem = $4
WHERE tenant_id = $1 AND kb_id = $2 AND doc_id = $3
`, u.tenantID, u.kbID, u.docID, u.stem); err != nil {
			return fmt.Errorf("controlstore: backfill source_stem: %w", err)
		}
	}

	linkRows, err := s.pool.Query(ctx, `
SELECT tenant_id, kb_id, source_doc_id, chunk_ordinal, predicate, raw_target
FROM knote_document_links
WHERE target_key = '' AND raw_target <> ''
`)
	if err != nil {
		return fmt.Errorf("controlstore: query unindexed target_key: %w", err)
	}
	type linkUpdate struct {
		tenantID, kbID, sourceDocID, predicate, rawTarget, targetKey string
		chunkOrdinal                                                 int
	}
	var linkUpdates []linkUpdate
	for linkRows.Next() {
		var u linkUpdate
		if err := linkRows.Scan(&u.tenantID, &u.kbID, &u.sourceDocID, &u.chunkOrdinal, &u.predicate, &u.rawTarget); err != nil {
			linkRows.Close()
			return fmt.Errorf("controlstore: scan unindexed target_key: %w", err)
		}
		if k := markdown.LinkMatchKey(u.rawTarget); k != "" {
			u.targetKey = k
			linkUpdates = append(linkUpdates, u)
		}
	}
	if err := linkRows.Err(); err != nil {
		linkRows.Close()
		return err
	}
	linkRows.Close()
	for _, u := range linkUpdates {
		if _, err := s.pool.Exec(ctx, `
UPDATE knote_document_links
SET target_key = $7
WHERE tenant_id = $1 AND kb_id = $2 AND source_doc_id = $3 AND chunk_ordinal = $4 AND predicate = $5 AND raw_target = $6
`, u.tenantID, u.kbID, u.sourceDocID, u.chunkOrdinal, u.predicate, u.rawTarget, u.targetKey); err != nil {
			return fmt.Errorf("controlstore: backfill target_key: %w", err)
		}
	}
	return nil
}

func loadFoldersOnlyStateTx(ctx context.Context, tx pgx.Tx, wm Watermark, folderPaths []string) (*kbState, error) {
	tenantID, kbID := wm.Scope.TenantID, wm.Scope.KnowledgeBaseID
	st := &kbState{
		Watermark: wm,
		Folders:   make(map[string]FolderRecord),
		Documents: make(map[protocol.ResourceID]DocumentRecord),
		RawLinks:  make(map[protocol.ResourceID][]markdown.RawLink),
		ACLGrants: make(map[string]ACLGrant),
	}
	var (
		rows pgx.Rows
		err  error
	)
	if len(folderPaths) > 0 {
		rows, err = tx.Query(ctx, `
SELECT folder_path, parent_folder_path, depth, authz_object, created_at
FROM knote_folders
WHERE tenant_id = $1 AND kb_id = $2 AND folder_path = ANY($3)
`, tenantID, kbID, folderPaths)
	} else {
		rows, err = tx.Query(ctx, `
SELECT folder_path, parent_folder_path, depth, authz_object, created_at
FROM knote_folders
WHERE tenant_id = $1 AND kb_id = $2
`, tenantID, kbID)
	}
	if err != nil {
		return nil, fmt.Errorf("controlstore: query folders: %w", err)
	}
	for rows.Next() {
		var f FolderRecord
		if err := rows.Scan(&f.FolderPath, &f.ParentFolderPath, &f.Depth, &f.AuthzObject, &f.CreatedAt); err != nil {
			rows.Close()
			return nil, fmt.Errorf("controlstore: scan folder: %w", err)
		}
		f.CreatedAt = f.CreatedAt.UTC()
		st.Folders[f.FolderPath] = f
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, fmt.Errorf("controlstore: iterate folders: %w", err)
	}
	rows.Close()
	return st, nil
}

func loadLightDocsByIDsTx(
	ctx context.Context,
	tx pgx.Tx,
	scope Scope,
	docIDs []protocol.ResourceID,
	includeVectors bool,
) (map[protocol.ResourceID]DocumentRecord, error) {
	out := make(map[protocol.ResourceID]DocumentRecord, len(docIDs))
	if len(docIDs) == 0 {
		return out, nil
	}
	idStrs := make([]string, len(docIDs))
	for i, id := range docIDs {
		idStrs[i] = string(id)
	}
	vecExpr := "'{}'::jsonb"
	if includeVectors {
		vecExpr = "chunk_vectors_json"
	}
	query := fmt.Sprintf(`
SELECT doc_id, doc_entity_id, source_key, display_path, folder_path, parent_authz_object, authz_object,
       title, content_digest, size_bytes, etag, state, frontmatter_json, cross_claims_json,
       embedding_model, %s, updated_by, updated_at
FROM knote_documents
WHERE tenant_id = $1 AND kb_id = $2 AND doc_id = ANY($3)
`, vecExpr)
	docs, err := queryDocuments(ctx, tx, scope, query, scope.TenantID, scope.KnowledgeBaseID, idStrs)
	if err != nil {
		return nil, err
	}
	for _, doc := range docs {
		out[doc.DocID] = doc
	}
	if len(out) == 0 {
		return out, nil
	}

	// Attach lightweight chunk headers (NO chunk_text or part_of_claim_text).
	foundIDs := make([]string, 0, len(out))
	for id := range out {
		foundIDs = append(foundIDs, string(id))
	}
	rows, err := tx.Query(ctx, `
SELECT doc_id, ordinal, chunk_key, chunk_id, statement_entity_id, part_of_claim_id
FROM knote_document_chunks
WHERE tenant_id = $1 AND kb_id = $2 AND doc_id = ANY($3)
ORDER BY doc_id, ordinal
`, scope.TenantID, scope.KnowledgeBaseID, foundIDs)
	if err != nil {
		return nil, fmt.Errorf("controlstore: query light chunk headers: %w", err)
	}
	for rows.Next() {
		var docIDStr, chunkIDStr, stmtIDStr, partOfIDStr string
		var ch ChunkRecord
		if err := rows.Scan(&docIDStr, &ch.Ordinal, &ch.ChunkKey, &chunkIDStr, &stmtIDStr, &partOfIDStr); err != nil {
			rows.Close()
			return nil, fmt.Errorf("controlstore: scan light chunk header: %w", err)
		}
		ch.ChunkID = protocol.ResourceID(chunkIDStr)
		ch.StatementEntityID = protocol.ResourceID(stmtIDStr)
		ch.PartOfClaimID = protocol.ResourceID(partOfIDStr)
		docID := protocol.ResourceID(docIDStr)
		doc := out[docID]
		doc.Chunks = append(doc.Chunks, ch)
		doc.ChunkCount = len(doc.Chunks)
		out[docID] = doc
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, fmt.Errorf("controlstore: iterate light chunk headers: %w", err)
	}
	rows.Close()
	return out, nil
}

func loadRawLinksForDocsTx(
	ctx context.Context,
	tx pgx.Tx,
	tenantID, kbID string,
	docIDs []protocol.ResourceID,
) (map[protocol.ResourceID][]markdown.RawLink, error) {
	out := make(map[protocol.ResourceID][]markdown.RawLink, len(docIDs))
	if len(docIDs) == 0 {
		return out, nil
	}
	idStrs := make([]string, len(docIDs))
	for i, id := range docIDs {
		idStrs[i] = string(id)
	}
	rows, err := tx.Query(ctx, `
SELECT source_doc_id, chunk_ordinal, predicate, raw_target
FROM knote_document_links
WHERE tenant_id = $1 AND kb_id = $2 AND source_doc_id = ANY($3)
ORDER BY source_doc_id, chunk_ordinal, predicate, raw_target
`, tenantID, kbID, idStrs)
	if err != nil {
		return nil, fmt.Errorf("controlstore: query links for docs: %w", err)
	}
	for rows.Next() {
		var docIDStr, predStr, rawTarget string
		var ordinal int
		if err := rows.Scan(&docIDStr, &ordinal, &predStr, &rawTarget); err != nil {
			rows.Close()
			return nil, fmt.Errorf("controlstore: scan doc link: %w", err)
		}
		docID := protocol.ResourceID(docIDStr)
		out[docID] = append(out[docID], markdown.RawLink{
			ChunkOrdinal: ordinal,
			Predicate:    protocol.ClaimPredicateSourceKey(predStr),
			RawTarget:    rawTarget,
		})
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, fmt.Errorf("controlstore: iterate doc links: %w", err)
	}
	rows.Close()
	return out, nil
}

func findNeighborDocIDsByMatchKeysTx(
	ctx context.Context,
	tx pgx.Tx,
	tenantID, kbID string,
	matchKeys []string,
	exclude map[protocol.ResourceID]struct{},
) ([]protocol.ResourceID, error) {
	if len(matchKeys) == 0 {
		return nil, nil
	}
	rows, err := tx.Query(ctx, `
SELECT DISTINCT source_doc_id
FROM knote_document_links
WHERE tenant_id = $1 AND kb_id = $2 AND target_key = ANY($3)
ORDER BY source_doc_id
`, tenantID, kbID, matchKeys)
	if err != nil {
		return nil, fmt.Errorf("controlstore: query link neighbors: %w", err)
	}
	var ids []protocol.ResourceID
	for rows.Next() {
		var idStr string
		if err := rows.Scan(&idStr); err != nil {
			rows.Close()
			return nil, fmt.Errorf("controlstore: scan link neighbor: %w", err)
		}
		id := protocol.ResourceID(idStr)
		if _, skip := exclude[id]; skip {
			continue
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, fmt.Errorf("controlstore: iterate link neighbors: %w", err)
	}
	rows.Close()
	return ids, nil
}

func collectLinkQueryCandidates(targets []pgLinkResolutionTarget) (exactPaths []string, bareStems []string) {
	exactSet := make(map[string]struct{})
	stemSet := make(map[string]struct{})

	addCandidates := func(base string) {
		for _, suffix := range []string{"", ".md", ".txt"} {
			c := base + suffix
			if strings.HasPrefix(c, "sources/") {
				exactSet[c] = struct{}{}
			}
		}
	}

	for _, t := range targets {
		if t.doc == nil {
			continue
		}
		currentSourcePath := t.doc.SourceKey
		for _, rl := range t.rawLinks {
			raw := strings.TrimSpace(rl.RawTarget)
			if raw == "" || strings.HasPrefix(raw, "#") || strings.Contains(raw, "\\") {
				continue
			}
			lower := strings.ToLower(raw)
			if strings.HasPrefix(lower, "http://") ||
				strings.HasPrefix(lower, "https://") ||
				strings.HasPrefix(lower, "mailto:") ||
				strings.HasPrefix(lower, "tel:") ||
				strings.HasPrefix(lower, "data:") ||
				strings.HasPrefix(lower, "file:") {
				continue
			}
			if idx := strings.IndexAny(raw, "#?"); idx >= 0 {
				raw = strings.TrimSpace(raw[:idx])
			}
			if raw == "" || strings.HasPrefix(raw, "/") {
				continue
			}
			relClean := path.Clean(path.Join(path.Dir(currentSourcePath), raw))
			addCandidates(relClean)
			rootClean := path.Clean(path.Join("sources", strings.TrimPrefix(raw, "sources/")))
			addCandidates(rootClean)
			if !strings.Contains(raw, "/") {
				stem := strings.ToLower(strings.TrimSuffix(strings.TrimSuffix(raw, ".md"), ".txt"))
				if stem != "" {
					stemSet[stem] = struct{}{}
				}
			}
		}
	}

	exactPaths = make([]string, 0, len(exactSet))
	for p := range exactSet {
		exactPaths = append(exactPaths, p)
	}
	sort.Strings(exactPaths)
	bareStems = make([]string, 0, len(stemSet))
	for s := range stemSet {
		bareStems = append(bareStems, s)
	}
	sort.Strings(bareStems)
	return exactPaths, bareStems
}

// resolveTargetedCrossClaimsTx recomputes CrossClaims ONLY for targets using
// O(outgoing_links) indexed point lookups on knote_documents, adjusted for
// in-transaction addedActive and removedActive source_keys.
func resolveTargetedCrossClaimsTx(
	ctx context.Context,
	tx pgx.Tx,
	scope Scope,
	targets []pgLinkResolutionTarget,
	addedActive map[string]pgDocHeader,
	removedActive map[string]struct{},
) (changedDocIDs []protocol.ResourceID, removedClaimIDs []protocol.ResourceID, err error) {
	if len(targets) == 0 {
		return nil, nil, nil
	}

	exactPaths, bareStems := collectLinkQueryCandidates(targets)

	activeBySourceKey := make(map[string]pgDocHeader)
	knownPaths := make(map[string]struct{})
	stemToSourceKeys := make(map[string]map[string]struct{})

	addHeader := func(h pgDocHeader) {
		if _, removed := removedActive[h.SourceKey]; removed {
			return
		}
		knownPaths[h.SourceKey] = struct{}{}
		activeBySourceKey[h.SourceKey] = h
		stem := h.SourceStem
		if stem == "" {
			stem = markdown.SourceKeyStem(h.SourceKey)
		}
		if stemToSourceKeys[stem] == nil {
			stemToSourceKeys[stem] = make(map[string]struct{})
		}
		stemToSourceKeys[stem][h.SourceKey] = struct{}{}
	}

	if len(exactPaths) > 0 {
		rows, qErr := tx.Query(ctx, `
SELECT doc_id, doc_entity_id, source_key, source_stem
FROM knote_documents
WHERE tenant_id = $1 AND kb_id = $2 AND state = $3 AND source_key = ANY($4)
`, scope.TenantID, scope.KnowledgeBaseID, string(DocumentStateActive), exactPaths)
		if qErr != nil {
			return nil, nil, fmt.Errorf("controlstore: query exact link targets: %w", qErr)
		}
		for rows.Next() {
			var docIDStr, entityIDStr, sk, stem string
			if scanErr := rows.Scan(&docIDStr, &entityIDStr, &sk, &stem); scanErr != nil {
				rows.Close()
				return nil, nil, fmt.Errorf("controlstore: scan exact link target: %w", scanErr)
			}
			addHeader(pgDocHeader{
				DocID:       protocol.ResourceID(docIDStr),
				DocEntityID: protocol.ResourceID(entityIDStr),
				SourceKey:   sk,
				SourceStem:  stem,
			})
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, nil, err
		}
		rows.Close()
	}

	if len(bareStems) > 0 {
		rows, qErr := tx.Query(ctx, `
SELECT doc_id, doc_entity_id, source_key, source_stem
FROM knote_documents
WHERE tenant_id = $1 AND kb_id = $2 AND state = $3 AND source_stem = ANY($4)
`, scope.TenantID, scope.KnowledgeBaseID, string(DocumentStateActive), bareStems)
		if qErr != nil {
			return nil, nil, fmt.Errorf("controlstore: query stem link targets: %w", qErr)
		}
		for rows.Next() {
			var docIDStr, entityIDStr, sk, stem string
			if scanErr := rows.Scan(&docIDStr, &entityIDStr, &sk, &stem); scanErr != nil {
				rows.Close()
				return nil, nil, fmt.Errorf("controlstore: scan stem link target: %w", scanErr)
			}
			addHeader(pgDocHeader{
				DocID:       protocol.ResourceID(docIDStr),
				DocEntityID: protocol.ResourceID(entityIDStr),
				SourceKey:   sk,
				SourceStem:  stem,
			})
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, nil, err
		}
		rows.Close()
	}

	for _, h := range addedActive {
		knownPaths[h.SourceKey] = struct{}{}
		activeBySourceKey[h.SourceKey] = h
		stem := h.SourceStem
		if stem == "" {
			stem = markdown.SourceKeyStem(h.SourceKey)
		}
		if stemToSourceKeys[stem] == nil {
			stemToSourceKeys[stem] = make(map[string]struct{})
		}
		stemToSourceKeys[stem][h.SourceKey] = struct{}{}
	}

	uniqueBasenames := make(map[string]string, len(bareStems))
	for _, stem := range bareStems {
		pathsForStem := stemToSourceKeys[stem]
		if len(pathsForStem) == 1 {
			for sk := range pathsForStem {
				uniqueBasenames[stem] = sk
			}
		}
	}

	sort.Slice(targets, func(i, j int) bool { return targets[i].doc.DocID < targets[j].doc.DocID })

	for _, t := range targets {
		doc := t.doc
		type dedupKey struct {
			chunkOrdinal int
			predicate    protocol.ClaimPredicateSourceKey
			targetKey    string
		}
		seen := make(map[dedupKey]struct{})
		newClaims := make([]CrossClaimRecord, 0)

		for _, rl := range t.rawLinks {
			if rl.ChunkOrdinal < 0 || rl.ChunkOrdinal >= len(doc.Chunks) {
				continue
			}
			targetSourceKey, ok := markdown.ResolveSourceLink(doc.SourceKey, rl.RawTarget, knownPaths, uniqueBasenames)
			if !ok {
				continue
			}
			targetHdr, ok := activeBySourceKey[targetSourceKey]
			if !ok || targetHdr.DocID == doc.DocID {
				continue
			}
			dk := dedupKey{chunkOrdinal: rl.ChunkOrdinal, predicate: rl.Predicate, targetKey: targetSourceKey}
			if _, dup := seen[dk]; dup {
				continue
			}
			seen[dk] = struct{}{}

			ch := doc.Chunks[rl.ChunkOrdinal]
			predKey, predErr := protocol.NewClaimPredicateKey(string(rl.Predicate))
			if predErr != nil {
				return nil, nil, fmt.Errorf("%w: invalid claim predicate %q: %v", ErrInvalidInput, rl.Predicate, predErr)
			}
			claimKey := fmt.Sprintf("%s#claim:%s:%s", ch.ChunkKey, rl.Predicate, targetSourceKey)
			claimID, idErr := protocol.NewStableResourceID(scope.TenantID, scope.KnowledgeBaseID, protocol.ResourceClaim, claimKey)
			if idErr != nil {
				return nil, nil, fmt.Errorf("%w: %v", ErrInvalidInput, idErr)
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
				TargetDocID:     targetHdr.DocID,
				TargetSourceKey: targetSourceKey,
				ObjectEntityID:  targetHdr.DocEntityID,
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
			changedDocIDs = append(changedDocIDs, doc.DocID)
		}
	}
	return changedDocIDs, removedClaimIDs, nil
}

func crossClaimStructuralTuples(scope Scope, doc DocumentRecord) ([]authz.Tuple, error) {
	if doc.State != DocumentStateActive || len(doc.CrossClaims) == 0 {
		return nil, nil
	}
	orgObj := authz.TypeOrganization + ":" + scope.OrganizationID
	docObj := doc.AuthzObject
	tuples := make([]authz.Tuple, 0, len(doc.CrossClaims)*4)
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
			return nil, fmt.Errorf("%w: invalid cross-claim tuple %+v: %v", ErrInvalidInput, t, err)
		}
	}
	return tuples, nil
}

func addTuplesToSet(set map[authz.Tuple]struct{}, tuples []authz.Tuple) {
	for _, t := range tuples {
		set[t] = struct{}{}
	}
}

func loadACLGrantsForObjectsTx(
	ctx context.Context,
	tx pgx.Tx,
	tenantID, kbID string,
	objectRefs []string,
) ([]ACLGrant, error) {
	if len(objectRefs) == 0 {
		return nil, nil
	}
	rows, err := tx.Query(ctx, `
SELECT object_ref, relation, subject_ref, granted_by, granted_at
FROM knote_acl_grants
WHERE tenant_id = $1 AND kb_id = $2 AND object_ref = ANY($3)
ORDER BY object_ref, relation, subject_ref
`, tenantID, kbID, objectRefs)
	if err != nil {
		return nil, fmt.Errorf("controlstore: query scoped acl grants: %w", err)
	}
	var out []ACLGrant
	for rows.Next() {
		var g ACLGrant
		if err := rows.Scan(&g.ObjectRef, &g.Relation, &g.SubjectRef, &g.GrantedBy, &g.GrantedAt); err != nil {
			rows.Close()
			return nil, fmt.Errorf("controlstore: scan scoped acl grant: %w", err)
		}
		g.GrantedAt = g.GrantedAt.UTC()
		out = append(out, g)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	return out, nil
}

func unionChangedPathMatchKeys(sourceKeys ...string) []string {
	set := make(map[string]struct{}, len(sourceKeys)*2)
	for _, sk := range sourceKeys {
		for _, k := range markdown.ChangedPathMatchKeys(sk) {
			set[k] = struct{}{}
		}
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func planUpsertDocumentPostgresTx(
	ctx context.Context,
	tx pgx.Tx,
	wm Watermark,
	req UpsertDocumentRequest,
	now time.Time,
) (plannedMutation, error) {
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

	existingMap, err := loadLightDocsByIDsTx(ctx, tx, wm.Scope, []protocol.ResourceID{docID}, false)
	if err != nil {
		return plannedMutation{}, err
	}
	existing, hasExisting := existingMap[docID]
	existingActive := hasExisting && existing.State == DocumentStateActive
	if req.CreateOnly && existingActive {
		return plannedMutation{}, fmt.Errorf("%w: document %q already exists", ErrConflict, displayPath)
	}
	if req.IfMatchETag != "" {
		if !existingActive || existing.ETag != req.IfMatchETag {
			return plannedMutation{}, fmt.Errorf("%w: document %q etag mismatch", ErrConflict, displayPath)
		}
	}

	var newFolders []FolderRecord
	if len(folderChain) > 0 {
		folderState, err := loadFoldersOnlyStateTx(ctx, tx, wm, folderChain)
		if err != nil {
			return plannedMutation{}, err
		}
		newFolders, err = ensureFoldersInState(folderState, folderChain, now)
		if err != nil {
			return plannedMutation{}, err
		}
	}

	beforeTuples := make(map[authz.Tuple]struct{})
	var oldOwned []protocol.ResourceID
	if existingActive {
		oldOwned = docOwnedResourceIDs(existing)
		dt, err := documentStructuralTuples(wm.Scope, existing)
		if err != nil {
			return plannedMutation{}, err
		}
		addTuplesToSet(beforeTuples, dt)
	}

	newRev := wm.CatalogRevision + 1
	docRec, rawLinks, err := buildDocumentRecord(
		wm.Scope, sourceKey, displayPath, folderChain,
		req.RawMarkdown, req.ContentDigest, newRev,
		req.EmbeddingModel, req.ChunkVectors, req.UpdatedBy, now,
	)
	if err != nil {
		return plannedMutation{}, err
	}

	targets := []pgLinkResolutionTarget{{doc: &docRec, rawLinks: rawLinks}}
	neighborDocs := make(map[protocol.ResourceID]*DocumentRecord)

	// Only when a brand-new (or previously retired) source_key enters the active set
	// can other documents' CrossClaims change.
	if !existingActive {
		matchKeys := unionChangedPathMatchKeys(sourceKey)
		neighborIDs, err := findNeighborDocIDsByMatchKeysTx(
			ctx, tx, wm.Scope.TenantID, wm.Scope.KnowledgeBaseID, matchKeys,
			map[protocol.ResourceID]struct{}{docID: {}},
		)
		if err != nil {
			return plannedMutation{}, err
		}
		if len(neighborIDs) > 0 {
			loadedNeighbors, err := loadLightDocsByIDsTx(ctx, tx, wm.Scope, neighborIDs, false)
			if err != nil {
				return plannedMutation{}, err
			}
			neighborLinks, err := loadRawLinksForDocsTx(ctx, tx, wm.Scope.TenantID, wm.Scope.KnowledgeBaseID, neighborIDs)
			if err != nil {
				return plannedMutation{}, err
			}
			for _, nid := range neighborIDs {
				nd, ok := loadedNeighbors[nid]
				if !ok || nd.State != DocumentStateActive {
					continue
				}
				ct, err := crossClaimStructuralTuples(wm.Scope, nd)
				if err != nil {
					return plannedMutation{}, err
				}
				addTuplesToSet(beforeTuples, ct)
				ndCopy := nd
				neighborDocs[nid] = &ndCopy
				targets = append(targets, pgLinkResolutionTarget{doc: &ndCopy, rawLinks: neighborLinks[nid]})
			}
		}
	}

	addedActive := map[string]pgDocHeader{
		docRec.SourceKey: {
			DocID:       docRec.DocID,
			DocEntityID: docRec.DocEntityID,
			SourceKey:   docRec.SourceKey,
			SourceStem:  markdown.SourceKeyStem(docRec.SourceKey),
		},
	}
	changedDocIDs, removedClaimIDs, err := resolveTargetedCrossClaimsTx(ctx, tx, wm.Scope, targets, addedActive, nil)
	if err != nil {
		return plannedMutation{}, err
	}

	afterTuples := make(map[authz.Tuple]struct{})
	for _, f := range newFolders {
		ft, err := folderStructuralTuples(wm.Scope, f)
		if err != nil {
			return plannedMutation{}, err
		}
		addTuplesToSet(afterTuples, ft)
	}
	dtAfter, err := documentStructuralTuples(wm.Scope, docRec)
	if err != nil {
		return plannedMutation{}, err
	}
	addTuplesToSet(afterTuples, dtAfter)
	for _, nd := range neighborDocs {
		ct, err := crossClaimStructuralTuples(wm.Scope, *nd)
		if err != nil {
			return plannedMutation{}, err
		}
		addTuplesToSet(afterTuples, ct)
	}
	writes, deletes := diffTupleSets(beforeTuples, afterTuples)

	affectedSet := map[protocol.ResourceID]struct{}{docID: {}}
	var crossClaimOnlyDocs []DocumentRecord
	for _, id := range changedDocIDs {
		affectedSet[id] = struct{}{}
		if nd, isNeighbor := neighborDocs[id]; isNeighbor {
			crossClaimOnlyDocs = append(crossClaimOnlyDocs, cloneDocumentRecord(*nd))
		}
	}
	sort.Slice(crossClaimOnlyDocs, func(i, j int) bool { return crossClaimOnlyDocs[i].DocID < crossClaimOnlyDocs[j].DocID })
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

	wm.CatalogRevision = newRev
	wm.UpdatedAt = now.UTC()
	var revEvent *RevocationEvent
	if len(invalidated) > 0 {
		wm.AuthzEpoch++
		ev := RevocationEvent{
			Epoch:       wm.AuthzEpoch,
			Retired:     false,
			ResourceIDs: invalidated,
			CreatedAt:   now.UTC(),
		}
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

	revOp := "create"
	if existingActive {
		revOp = "update"
	}
	revRec := newDocumentRevisionRecord(docRec, newRev, revOp, now)

	return plannedMutation{
		Watermark:            wm,
		Document:             cloneDocumentRecord(docRec),
		NewFolders:           newFolders,
		UpsertedDocs:         []DocumentRecord{cloneDocumentRecord(docRec)},
		CrossClaimOnlyDocs:   crossClaimOnlyDocs,
		UpsertedRawLinks:     map[protocol.ResourceID][]markdown.RawLink{docID: append([]markdown.RawLink(nil), rawLinks...)},
		RevisionRecord:       &revRec,
		Changelog:            &entry,
		Revocation:           revEvent,
		TupleWrites:          writes,
		TupleDeletes:         deletes,
		InvalidatedResources: invalidated,
	}, nil
}

func planDeleteDocumentPostgresTx(
	ctx context.Context,
	tx pgx.Tx,
	wm Watermark,
	rawPath, ifMatchETag string,
	now time.Time,
) (plannedMutation, error) {
	sourceKey, displayPath, _, err := NormalizeDocumentPath(rawPath)
	if err != nil {
		return plannedMutation{}, err
	}
	docID, err := protocol.NewStableResourceID(wm.Scope.TenantID, wm.Scope.KnowledgeBaseID, protocol.ResourceDocument, sourceKey)
	if err != nil {
		return plannedMutation{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}

	existingMap, err := loadLightDocsByIDsTx(ctx, tx, wm.Scope, []protocol.ResourceID{docID}, false)
	if err != nil {
		return plannedMutation{}, err
	}
	existing, ok := existingMap[docID]
	if !ok || existing.State != DocumentStateActive {
		return plannedMutation{}, fmt.Errorf("%w: document %q", ErrNotFound, displayPath)
	}
	if ifMatchETag != "" && existing.ETag != ifMatchETag {
		return plannedMutation{}, fmt.Errorf("%w: document %q etag mismatch", ErrConflict, displayPath)
	}

	beforeTuples := make(map[authz.Tuple]struct{})
	dt, err := documentStructuralTuples(wm.Scope, existing)
	if err != nil {
		return plannedMutation{}, err
	}
	addTuplesToSet(beforeTuples, dt)

	invalidatedSet := make(map[protocol.ResourceID]struct{})
	for _, id := range docOwnedResourceIDs(existing) {
		invalidatedSet[id] = struct{}{}
	}

	matchKeys := unionChangedPathMatchKeys(sourceKey)
	neighborIDs, err := findNeighborDocIDsByMatchKeysTx(
		ctx, tx, wm.Scope.TenantID, wm.Scope.KnowledgeBaseID, matchKeys,
		map[protocol.ResourceID]struct{}{docID: {}},
	)
	if err != nil {
		return plannedMutation{}, err
	}

	var targets []pgLinkResolutionTarget
	neighborDocs := make(map[protocol.ResourceID]*DocumentRecord, len(neighborIDs))
	if len(neighborIDs) > 0 {
		loadedNeighbors, err := loadLightDocsByIDsTx(ctx, tx, wm.Scope, neighborIDs, false)
		if err != nil {
			return plannedMutation{}, err
		}
		neighborLinks, err := loadRawLinksForDocsTx(ctx, tx, wm.Scope.TenantID, wm.Scope.KnowledgeBaseID, neighborIDs)
		if err != nil {
			return plannedMutation{}, err
		}
		for _, nid := range neighborIDs {
			nd, ok := loadedNeighbors[nid]
			if !ok || nd.State != DocumentStateActive {
				continue
			}
			ct, err := crossClaimStructuralTuples(wm.Scope, nd)
			if err != nil {
				return plannedMutation{}, err
			}
			addTuplesToSet(beforeTuples, ct)
			ndCopy := nd
			neighborDocs[nid] = &ndCopy
			targets = append(targets, pgLinkResolutionTarget{doc: &ndCopy, rawLinks: neighborLinks[nid]})
		}
	}

	removedActive := map[string]struct{}{sourceKey: {}}
	changedLinkDocs, removedClaimIDs, err := resolveTargetedCrossClaimsTx(ctx, tx, wm.Scope, targets, nil, removedActive)
	if err != nil {
		return plannedMutation{}, err
	}
	for _, id := range removedClaimIDs {
		invalidatedSet[id] = struct{}{}
	}

	afterTuples := make(map[authz.Tuple]struct{})
	for _, nd := range neighborDocs {
		ct, err := crossClaimStructuralTuples(wm.Scope, *nd)
		if err != nil {
			return plannedMutation{}, err
		}
		addTuplesToSet(afterTuples, ct)
	}
	writes, deletes := diffTupleSets(beforeTuples, afterTuples)

	aclGrants, err := loadACLGrantsForObjectsTx(ctx, tx, wm.Scope.TenantID, wm.Scope.KnowledgeBaseID, []string{existing.AuthzObject})
	if err != nil {
		return plannedMutation{}, err
	}
	var aclRemoved []authz.Tuple
	for _, g := range aclGrants {
		t := authz.Tuple{User: g.SubjectRef, Relation: g.Relation, Object: g.ObjectRef}
		aclRemoved = append(aclRemoved, t)
		deletes = append(deletes, t)
	}
	sortTuples(aclRemoved)
	deletes = dedupSortedTuples(deletes)

	var crossClaimOnlyDocs []DocumentRecord
	for _, id := range changedLinkDocs {
		if nd, ok := neighborDocs[id]; ok {
			crossClaimOnlyDocs = append(crossClaimOnlyDocs, cloneDocumentRecord(*nd))
		}
	}
	sort.Slice(crossClaimOnlyDocs, func(i, j int) bool { return crossClaimOnlyDocs[i].DocID < crossClaimOnlyDocs[j].DocID })

	invalidated := sortedResourceIDKeys(invalidatedSet)
	newRev := wm.CatalogRevision + 1
	wm.CatalogRevision = newRev
	wm.AuthzEpoch++
	wm.UpdatedAt = now.UTC()

	revEvent := RevocationEvent{
		Epoch:       wm.AuthzEpoch,
		Retired:     true,
		ResourceIDs: invalidated,
		CreatedAt:   now.UTC(),
	}
	entry := changelogEntry{
		Revision:       newRev,
		Op:             "delete_doc",
		DocID:          docID,
		SourceKey:      sourceKey,
		AffectedDocIDs: changedLinkDocs,
		RemovedDocIDs:  []protocol.ResourceID{docID},
		CreatedAt:      now.UTC(),
	}

	return plannedMutation{
		Watermark:            wm,
		CrossClaimOnlyDocs:   crossClaimOnlyDocs,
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

func planMoveDocumentPostgresTx(
	ctx context.Context,
	tx pgx.Tx,
	wm Watermark,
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
	scope := wm.Scope
	fromDocID, err := protocol.NewStableResourceID(scope.TenantID, scope.KnowledgeBaseID, protocol.ResourceDocument, fromSourceKey)
	if err != nil {
		return plannedMutation{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	toDocID, err := protocol.NewStableResourceID(scope.TenantID, scope.KnowledgeBaseID, protocol.ResourceDocument, toSourceKey)
	if err != nil {
		return plannedMutation{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}

	// Load fromDoc WITH chunk_vectors_json so cached chunk vectors carry over; load toDoc to check conflicts.
	pairMap, err := loadLightDocsByIDsTx(ctx, tx, scope, []protocol.ResourceID{fromDocID, toDocID}, true)
	if err != nil {
		return plannedMutation{}, err
	}
	fromDoc, ok := pairMap[fromDocID]
	if !ok || fromDoc.State != DocumentStateActive {
		return plannedMutation{}, fmt.Errorf("%w: source document %q", ErrNotFound, fromDisplay)
	}
	if ifMatchETag != "" && fromDoc.ETag != ifMatchETag {
		return plannedMutation{}, fmt.Errorf("%w: document %q etag mismatch", ErrConflict, fromDisplay)
	}
	if existingTo, exists := pairMap[toDocID]; exists && existingTo.State == DocumentStateActive {
		return plannedMutation{}, fmt.Errorf("%w: destination document %q already exists", ErrConflict, toDisplay)
	}
	actualDigest := protocol.NewContentDigest(rawMarkdown)
	if contentDigest != "" && contentDigest != actualDigest {
		return plannedMutation{}, fmt.Errorf("%w: content_digest does not match raw markdown", ErrInvalidInput)
	}
	if actualDigest != fromDoc.ContentDigest {
		return plannedMutation{}, fmt.Errorf("%w: move body digest %s does not match stored document digest %s", ErrConflict, actualDigest, fromDoc.ContentDigest)
	}

	var newFolders []FolderRecord
	if len(toFolderChain) > 0 {
		folderState, err := loadFoldersOnlyStateTx(ctx, tx, wm, toFolderChain)
		if err != nil {
			return plannedMutation{}, err
		}
		newFolders, err = ensureFoldersInState(folderState, toFolderChain, now)
		if err != nil {
			return plannedMutation{}, err
		}
	}

	beforeTuples := make(map[authz.Tuple]struct{})
	dtFrom, err := documentStructuralTuples(scope, fromDoc)
	if err != nil {
		return plannedMutation{}, err
	}
	addTuplesToSet(beforeTuples, dtFrom)

	invalidatedSet := make(map[protocol.ResourceID]struct{})
	for _, id := range docOwnedResourceIDs(fromDoc) {
		invalidatedSet[id] = struct{}{}
	}

	newRev := wm.CatalogRevision + 1
	toDoc, toRawLinks, err := buildDocumentRecord(
		scope, toSourceKey, toDisplay, toFolderChain,
		rawMarkdown, actualDigest, newRev,
		fromDoc.EmbeddingModel, fromDoc.ChunkVectors, actor, now,
	)
	if err != nil {
		return plannedMutation{}, err
	}

	targets := []pgLinkResolutionTarget{{doc: &toDoc, rawLinks: toRawLinks}}
	neighborDocs := make(map[protocol.ResourceID]*DocumentRecord)

	matchKeys := unionChangedPathMatchKeys(fromSourceKey, toSourceKey)
	neighborIDs, err := findNeighborDocIDsByMatchKeysTx(
		ctx, tx, scope.TenantID, scope.KnowledgeBaseID, matchKeys,
		map[protocol.ResourceID]struct{}{fromDocID: {}, toDocID: {}},
	)
	if err != nil {
		return plannedMutation{}, err
	}
	if len(neighborIDs) > 0 {
		loadedNeighbors, err := loadLightDocsByIDsTx(ctx, tx, scope, neighborIDs, false)
		if err != nil {
			return plannedMutation{}, err
		}
		neighborLinks, err := loadRawLinksForDocsTx(ctx, tx, scope.TenantID, scope.KnowledgeBaseID, neighborIDs)
		if err != nil {
			return plannedMutation{}, err
		}
		for _, nid := range neighborIDs {
			nd, ok := loadedNeighbors[nid]
			if !ok || nd.State != DocumentStateActive {
				continue
			}
			ct, err := crossClaimStructuralTuples(scope, nd)
			if err != nil {
				return plannedMutation{}, err
			}
			addTuplesToSet(beforeTuples, ct)
			ndCopy := nd
			neighborDocs[nid] = &ndCopy
			targets = append(targets, pgLinkResolutionTarget{doc: &ndCopy, rawLinks: neighborLinks[nid]})
		}
	}

	addedActive := map[string]pgDocHeader{
		toDoc.SourceKey: {
			DocID:       toDoc.DocID,
			DocEntityID: toDoc.DocEntityID,
			SourceKey:   toDoc.SourceKey,
			SourceStem:  markdown.SourceKeyStem(toDoc.SourceKey),
		},
	}
	removedActive := map[string]struct{}{fromSourceKey: {}}
	changedLinkDocs, removedClaimIDs, err := resolveTargetedCrossClaimsTx(ctx, tx, scope, targets, addedActive, removedActive)
	if err != nil {
		return plannedMutation{}, err
	}
	for _, id := range removedClaimIDs {
		invalidatedSet[id] = struct{}{}
	}

	afterTuples := make(map[authz.Tuple]struct{})
	for _, f := range newFolders {
		ft, err := folderStructuralTuples(scope, f)
		if err != nil {
			return plannedMutation{}, err
		}
		addTuplesToSet(afterTuples, ft)
	}
	dtTo, err := documentStructuralTuples(scope, toDoc)
	if err != nil {
		return plannedMutation{}, err
	}
	addTuplesToSet(afterTuples, dtTo)
	for _, nd := range neighborDocs {
		ct, err := crossClaimStructuralTuples(scope, *nd)
		if err != nil {
			return plannedMutation{}, err
		}
		addTuplesToSet(afterTuples, ct)
	}
	writes, deletes := diffTupleSets(beforeTuples, afterTuples)

	aclGrants, err := loadACLGrantsForObjectsTx(ctx, tx, scope.TenantID, scope.KnowledgeBaseID, []string{fromDoc.AuthzObject, toDoc.AuthzObject})
	if err != nil {
		return plannedMutation{}, err
	}
	var (
		aclAdded   []ACLGrant
		aclRemoved []authz.Tuple
	)
	for _, g := range aclGrants {
		if g.ObjectRef == toDoc.AuthzObject {
			t := authz.Tuple{User: g.SubjectRef, Relation: g.Relation, Object: g.ObjectRef}
			aclRemoved = append(aclRemoved, t)
			deletes = append(deletes, t)
		}
	}
	for _, g := range aclGrants {
		if g.ObjectRef != fromDoc.AuthzObject {
			continue
		}
		oldTuple := authz.Tuple{User: g.SubjectRef, Relation: g.Relation, Object: fromDoc.AuthzObject}
		aclRemoved = append(aclRemoved, oldTuple)
		deletes = append(deletes, oldTuple)

		migrated := g
		migrated.ObjectRef = toDoc.AuthzObject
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
	var crossClaimOnlyDocs []DocumentRecord
	for _, id := range changedLinkDocs {
		affectedSet[id] = struct{}{}
		if nd, ok := neighborDocs[id]; ok {
			crossClaimOnlyDocs = append(crossClaimOnlyDocs, cloneDocumentRecord(*nd))
		}
	}
	sort.Slice(crossClaimOnlyDocs, func(i, j int) bool { return crossClaimOnlyDocs[i].DocID < crossClaimOnlyDocs[j].DocID })
	affectedDocIDs := sortedResourceIDKeys(affectedSet)
	invalidated := sortedResourceIDKeys(invalidatedSet)

	wm.CatalogRevision = newRev
	wm.AuthzEpoch++
	wm.UpdatedAt = now.UTC()

	revEvent := RevocationEvent{
		Epoch:       wm.AuthzEpoch,
		Retired:     true,
		ResourceIDs: invalidated,
		CreatedAt:   now.UTC(),
	}
	entry := changelogEntry{
		Revision:       newRev,
		Op:             "move_doc",
		DocID:          toDocID,
		SourceKey:      toSourceKey,
		AffectedDocIDs: affectedDocIDs,
		RemovedDocIDs:  []protocol.ResourceID{fromDocID},
		CreatedAt:      now.UTC(),
	}

	moveRevRec := newDocumentRevisionRecord(toDoc, newRev, "move", now)

	return plannedMutation{
		Watermark:            wm,
		Document:             cloneDocumentRecord(toDoc),
		NewFolders:           newFolders,
		UpsertedDocs:         []DocumentRecord{cloneDocumentRecord(toDoc)},
		CrossClaimOnlyDocs:   crossClaimOnlyDocs,
		UpsertedRawLinks:     map[protocol.ResourceID][]markdown.RawLink{toDocID: append([]markdown.RawLink(nil), toRawLinks...)},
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

func planRevocationPostgresTx(
	ctx context.Context,
	tx pgx.Tx,
	wm Watermark,
	resourceIDs []protocol.ResourceID,
	retire bool,
	now time.Time,
) (plannedMutation, error) {
	if len(resourceIDs) == 0 {
		return plannedMutation{}, fmt.Errorf("%w: revocation requires at least one resource_id", ErrInvalidInput)
	}
	idSet := make(map[protocol.ResourceID]struct{}, len(resourceIDs))
	candidateIDs := make([]protocol.ResourceID, 0, len(resourceIDs))
	for _, id := range resourceIDs {
		if err := id.Validate(); err != nil {
			return plannedMutation{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
		}
		if _, dup := idSet[id]; !dup {
			idSet[id] = struct{}{}
			candidateIDs = append(candidateIDs, id)
		}
	}

	// Fast path: non-retire revocation never touches documents, chunks, links, or ACL grants.
	if !retire {
		canonicalIDs := sortedResourceIDKeys(idSet)
		wm.AuthzEpoch++
		wm.UpdatedAt = now.UTC()
		revEvent := RevocationEvent{
			Epoch:       wm.AuthzEpoch,
			Retired:     false,
			ResourceIDs: canonicalIDs,
			CreatedAt:   now.UTC(),
		}
		return plannedMutation{
			Watermark:            wm,
			Revocation:           &revEvent,
			InvalidatedResources: canonicalIDs,
		}, nil
	}

	scope := wm.Scope
	loadedCandidates, err := loadLightDocsByIDsTx(ctx, tx, scope, candidateIDs, false)
	if err != nil {
		return plannedMutation{}, err
	}
	beforeTuples := make(map[authz.Tuple]struct{})
	var (
		retiredDocIDs   []protocol.ResourceID
		retiredKeys     []string
		retiredAuthzObj []string
		excludeMap      = make(map[protocol.ResourceID]struct{})
		removedActive   = make(map[string]struct{})
	)
	for _, id := range candidateIDs {
		doc, ok := loadedCandidates[id]
		if !ok || doc.State != DocumentStateActive {
			continue
		}
		dt, err := documentStructuralTuples(scope, doc)
		if err != nil {
			return plannedMutation{}, err
		}
		addTuplesToSet(beforeTuples, dt)
		for _, owned := range docOwnedResourceIDs(doc) {
			idSet[owned] = struct{}{}
		}
		retiredDocIDs = append(retiredDocIDs, doc.DocID)
		retiredKeys = append(retiredKeys, doc.SourceKey)
		retiredAuthzObj = append(retiredAuthzObj, doc.AuthzObject)
		excludeMap[doc.DocID] = struct{}{}
		removedActive[doc.SourceKey] = struct{}{}
	}
	sort.Slice(retiredDocIDs, func(i, j int) bool { return retiredDocIDs[i] < retiredDocIDs[j] })

	var (
		changedLinkDocs    []protocol.ResourceID
		removedClaimIDs    []protocol.ResourceID
		writes             []authz.Tuple
		deletes            []authz.Tuple
		aclRemoved         []authz.Tuple
		entry              *changelogEntry
		crossClaimOnlyDocs []DocumentRecord
	)
	if len(retiredDocIDs) > 0 {
		matchKeys := unionChangedPathMatchKeys(retiredKeys...)
		neighborIDs, err := findNeighborDocIDsByMatchKeysTx(ctx, tx, scope.TenantID, scope.KnowledgeBaseID, matchKeys, excludeMap)
		if err != nil {
			return plannedMutation{}, err
		}
		var targets []pgLinkResolutionTarget
		neighborDocs := make(map[protocol.ResourceID]*DocumentRecord, len(neighborIDs))
		if len(neighborIDs) > 0 {
			loadedNeighbors, err := loadLightDocsByIDsTx(ctx, tx, scope, neighborIDs, false)
			if err != nil {
				return plannedMutation{}, err
			}
			neighborLinks, err := loadRawLinksForDocsTx(ctx, tx, scope.TenantID, scope.KnowledgeBaseID, neighborIDs)
			if err != nil {
				return plannedMutation{}, err
			}
			for _, nid := range neighborIDs {
				nd, ok := loadedNeighbors[nid]
				if !ok || nd.State != DocumentStateActive {
					continue
				}
				ct, err := crossClaimStructuralTuples(scope, nd)
				if err != nil {
					return plannedMutation{}, err
				}
				addTuplesToSet(beforeTuples, ct)
				ndCopy := nd
				neighborDocs[nid] = &ndCopy
				targets = append(targets, pgLinkResolutionTarget{doc: &ndCopy, rawLinks: neighborLinks[nid]})
			}
		}

		changedLinkDocs, removedClaimIDs, err = resolveTargetedCrossClaimsTx(ctx, tx, scope, targets, nil, removedActive)
		if err != nil {
			return plannedMutation{}, err
		}
		for _, id := range removedClaimIDs {
			idSet[id] = struct{}{}
		}
		afterTuples := make(map[authz.Tuple]struct{})
		for _, nd := range neighborDocs {
			ct, err := crossClaimStructuralTuples(scope, *nd)
			if err != nil {
				return plannedMutation{}, err
			}
			addTuplesToSet(afterTuples, ct)
		}
		writes, deletes = diffTupleSets(beforeTuples, afterTuples)

		aclGrants, err := loadACLGrantsForObjectsTx(ctx, tx, scope.TenantID, scope.KnowledgeBaseID, retiredAuthzObj)
		if err != nil {
			return plannedMutation{}, err
		}
		for _, g := range aclGrants {
			t := authz.Tuple{User: g.SubjectRef, Relation: g.Relation, Object: g.ObjectRef}
			aclRemoved = append(aclRemoved, t)
			deletes = append(deletes, t)
		}
		sortTuples(aclRemoved)
		deletes = dedupSortedTuples(deletes)

		// Mark retired docs in-place in knote_documents without rewriting chunks/vectors.
		for _, docID := range retiredDocIDs {
			if _, err := tx.Exec(ctx, `
UPDATE knote_documents
SET state = $4, cross_claims_json = '[]'::jsonb, updated_at = $5
WHERE tenant_id = $1 AND kb_id = $2 AND doc_id = $3
`, scope.TenantID, scope.KnowledgeBaseID, string(docID), string(DocumentStateRetired), now.UTC()); err != nil {
				return plannedMutation{}, fmt.Errorf("controlstore: mark retired document %s: %w", docID, err)
			}
		}
		for _, id := range changedLinkDocs {
			if nd, ok := neighborDocs[id]; ok {
				crossClaimOnlyDocs = append(crossClaimOnlyDocs, cloneDocumentRecord(*nd))
			}
		}
		sort.Slice(crossClaimOnlyDocs, func(i, j int) bool { return crossClaimOnlyDocs[i].DocID < crossClaimOnlyDocs[j].DocID })

		newRev := wm.CatalogRevision + 1
		wm.CatalogRevision = newRev
		e := changelogEntry{
			Revision:       newRev,
			Op:             "retire_doc",
			AffectedDocIDs: changedLinkDocs,
			RemovedDocIDs:  retiredDocIDs,
			CreatedAt:      now.UTC(),
		}
		entry = &e
	}

	canonicalIDs := sortedResourceIDKeys(idSet)
	wm.AuthzEpoch++
	wm.UpdatedAt = now.UTC()
	revEvent := RevocationEvent{
		Epoch:       wm.AuthzEpoch,
		Retired:     true,
		ResourceIDs: canonicalIDs,
		CreatedAt:   now.UTC(),
	}

	return plannedMutation{
		Watermark:            wm,
		CrossClaimOnlyDocs:   crossClaimOnlyDocs,
		ACLRemoved:           aclRemoved,
		Changelog:            entry,
		Revocation:           &revEvent,
		TupleWrites:          writes,
		TupleDeletes:         deletes,
		InvalidatedResources: canonicalIDs,
	}, nil
}

func updateCrossClaimsOnlyTx(ctx context.Context, tx pgx.Tx, tenantID, kbID string, docs []DocumentRecord) error {
	for _, doc := range docs {
		cc := doc.CrossClaims
		if cc == nil {
			cc = []CrossClaimRecord{}
		}
		ccJSON, err := json.Marshal(cc)
		if err != nil {
			return fmt.Errorf("controlstore: marshal neighbor cross_claims: %w", err)
		}
		if _, err := tx.Exec(ctx, `
UPDATE knote_documents
SET cross_claims_json = $4
WHERE tenant_id = $1 AND kb_id = $2 AND doc_id = $3
`, tenantID, kbID, string(doc.DocID), ccJSON); err != nil {
			return fmt.Errorf("controlstore: update neighbor cross_claims %q: %w", doc.DisplayPath, err)
		}
	}
	return nil
}
