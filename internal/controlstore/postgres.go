package controlstore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/zzqDeco/knote/internal/authz"
	"github.com/zzqDeco/knote/internal/markdown"
	"github.com/zzqDeco/knote/internal/protocol"
)

const postgresSchemaDDL = `
CREATE TABLE IF NOT EXISTS knote_knowledge_bases (
    tenant_id TEXT NOT NULL,
    kb_id TEXT NOT NULL,
    org_id TEXT NOT NULL,
    catalog_revision BIGINT NOT NULL DEFAULT 1,
    authz_epoch BIGINT NOT NULL DEFAULT 1,
    updated_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, kb_id)
);

CREATE TABLE IF NOT EXISTS knote_folders (
    tenant_id TEXT NOT NULL,
    kb_id TEXT NOT NULL,
    folder_path TEXT NOT NULL,
    parent_folder_path TEXT NOT NULL,
    depth INT NOT NULL,
    authz_object TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, kb_id, folder_path)
);

CREATE TABLE IF NOT EXISTS knote_documents (
    tenant_id TEXT NOT NULL,
    kb_id TEXT NOT NULL,
    doc_id TEXT NOT NULL,
    doc_entity_id TEXT NOT NULL,
    source_key TEXT NOT NULL,
    source_stem TEXT NOT NULL DEFAULT '',
    display_path TEXT NOT NULL,
    folder_path TEXT NOT NULL,
    parent_authz_object TEXT NOT NULL,
    authz_object TEXT NOT NULL,
    title TEXT NOT NULL,
    content_digest TEXT NOT NULL,
    size_bytes BIGINT NOT NULL,
    etag TEXT NOT NULL,
    state TEXT NOT NULL,
    frontmatter_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    cross_claims_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    embedding_model TEXT NOT NULL DEFAULT '',
    chunk_vectors_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    updated_by TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, kb_id, doc_id),
    UNIQUE (tenant_id, kb_id, source_key)
);

CREATE TABLE IF NOT EXISTS knote_document_chunks (
    tenant_id TEXT NOT NULL,
    kb_id TEXT NOT NULL,
    doc_id TEXT NOT NULL,
    ordinal INT NOT NULL,
    chunk_key TEXT NOT NULL,
    chunk_id TEXT NOT NULL,
    statement_entity_id TEXT NOT NULL,
    part_of_claim_id TEXT NOT NULL,
    part_of_claim_text TEXT NOT NULL,
    part_of_claim_digest TEXT NOT NULL,
    heading_path TEXT NOT NULL,
    byte_start INT NOT NULL,
    byte_end INT NOT NULL,
    line_start INT NOT NULL,
    line_end INT NOT NULL,
    chunk_digest TEXT NOT NULL,
    chunk_text TEXT NOT NULL,
    PRIMARY KEY (tenant_id, kb_id, doc_id, ordinal)
);

CREATE TABLE IF NOT EXISTS knote_document_links (
    tenant_id TEXT NOT NULL,
    kb_id TEXT NOT NULL,
    source_doc_id TEXT NOT NULL,
    chunk_ordinal INT NOT NULL,
    predicate TEXT NOT NULL,
    raw_target TEXT NOT NULL,
    target_key TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (tenant_id, kb_id, source_doc_id, chunk_ordinal, predicate, raw_target)
);

CREATE TABLE IF NOT EXISTS knote_document_revisions (
    tenant_id TEXT NOT NULL,
    kb_id TEXT NOT NULL,
    doc_id TEXT NOT NULL,
    revision BIGINT NOT NULL,
    source_key TEXT NOT NULL,
    display_path TEXT NOT NULL,
    title TEXT NOT NULL,
    content_digest TEXT NOT NULL,
    size_bytes BIGINT NOT NULL,
    etag TEXT NOT NULL,
    operation TEXT NOT NULL,
    updated_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, kb_id, doc_id, revision)
);

CREATE TABLE IF NOT EXISTS knote_acl_grants (
    tenant_id TEXT NOT NULL,
    kb_id TEXT NOT NULL,
    object_ref TEXT NOT NULL,
    relation TEXT NOT NULL,
    subject_ref TEXT NOT NULL,
    granted_by TEXT NOT NULL,
    granted_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, kb_id, object_ref, relation, subject_ref)
);

CREATE TABLE IF NOT EXISTS knote_changelog (
    tenant_id TEXT NOT NULL,
    kb_id TEXT NOT NULL,
    revision BIGINT NOT NULL,
    op TEXT NOT NULL,
    doc_id TEXT NOT NULL DEFAULT '',
    source_key TEXT NOT NULL DEFAULT '',
    affected_doc_ids_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    removed_doc_ids_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, kb_id, revision)
);

CREATE TABLE IF NOT EXISTS knote_revocations (
    tenant_id TEXT NOT NULL,
    kb_id TEXT NOT NULL,
    epoch BIGINT NOT NULL,
    retired BOOLEAN NOT NULL DEFAULT FALSE,
    resource_ids_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, kb_id, epoch)
);

CREATE TABLE IF NOT EXISTS knote_fga_outbox (
    id BIGSERIAL PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    kb_id TEXT NOT NULL,
    org_id TEXT NOT NULL,
    writes_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    deletes_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS knote_access_tokens (
    tenant_id TEXT NOT NULL,
    token_id TEXT NOT NULL,
    name TEXT NOT NULL,
    principal_id TEXT NOT NULL,
    secret_hash TEXT NOT NULL,
    read_only BOOLEAN NOT NULL DEFAULT FALSE,
    allowed_kbs_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    agent_id TEXT NOT NULL DEFAULT '',
    created_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NULL,
    revoked_at TIMESTAMPTZ NULL,
    revoked_by TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (tenant_id, token_id)
);

ALTER TABLE knote_documents ADD COLUMN IF NOT EXISTS source_stem TEXT NOT NULL DEFAULT '';
ALTER TABLE knote_document_links ADD COLUMN IF NOT EXISTS target_key TEXT NOT NULL DEFAULT '';

CREATE INDEX IF NOT EXISTS idx_knote_docs_kb_state ON knote_documents (tenant_id, kb_id, state);
CREATE INDEX IF NOT EXISTS idx_knote_docs_kb_state_stem ON knote_documents (tenant_id, kb_id, state, source_stem);
CREATE INDEX IF NOT EXISTS idx_knote_chunks_kb_doc ON knote_document_chunks (tenant_id, kb_id, doc_id);
CREATE INDEX IF NOT EXISTS idx_knote_links_kb_doc ON knote_document_links (tenant_id, kb_id, source_doc_id);
CREATE INDEX IF NOT EXISTS idx_knote_links_kb_target_key ON knote_document_links (tenant_id, kb_id, target_key);
CREATE INDEX IF NOT EXISTS idx_knote_acl_kb_obj ON knote_acl_grants (tenant_id, kb_id, object_ref);
CREATE INDEX IF NOT EXISTS idx_knote_doc_revisions_kb_doc_rev ON knote_document_revisions (tenant_id, kb_id, doc_id, revision DESC);
CREATE INDEX IF NOT EXISTS idx_knote_tokens_tenant_principal ON knote_access_tokens (tenant_id, principal_id, created_at DESC);
`

// PostgresStore implements Store on PostgreSQL via pure-Go pgxpool (CGO_ENABLED=0),
// serializing per-KB writes with SELECT ... FOR UPDATE on knote_knowledge_bases.
type PostgresStore struct {
	pool *pgxpool.Pool
	now  func() time.Time
}

var _ Store = (*PostgresStore)(nil)

// NewPostgresStore connects to PostgreSQL, verifies connectivity, and runs
// idempotent schema migrations.
func NewPostgresStore(ctx context.Context, dsn string) (*PostgresStore, error) {
	if err := checkCtx(ctx); err != nil {
		return nil, err
	}
	if strings.TrimSpace(dsn) == "" {
		return nil, fmt.Errorf("%w: postgres DSN is empty", ErrInvalidInput)
	}
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("%w: parse postgres DSN: %v", ErrInvalidInput, err)
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("controlstore: connect postgres: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("controlstore: ping postgres: %w", err)
	}
	s := &PostgresStore{
		pool: pool,
		now:  time.Now,
	}
	if err := s.Migrate(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	return s, nil
}

// Migrate applies the idempotent PostgreSQL control-plane DDL.
func (s *PostgresStore) Migrate(ctx context.Context) error {
	if err := checkCtx(ctx); err != nil {
		return err
	}
	if _, err := s.pool.Exec(ctx, postgresSchemaDDL); err != nil {
		return fmt.Errorf("controlstore: migrate postgres schema: %w", err)
	}
	return s.backfillIndexKeys(ctx)
}

func (s *PostgresStore) Close() error {
	if s != nil && s.pool != nil {
		s.pool.Close()
	}
	return nil
}

func (s *PostgresStore) EnsureKnowledgeBase(ctx context.Context, scope Scope) (Watermark, error) {
	if err := checkCtx(ctx); err != nil {
		return Watermark{}, err
	}
	if err := scope.Validate(); err != nil {
		return Watermark{}, err
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return Watermark{}, fmt.Errorf("controlstore: begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	wm, err := s.ensureAndLockKBTx(ctx, tx, scope, s.now().UTC())
	if err != nil {
		return Watermark{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Watermark{}, fmt.Errorf("controlstore: commit ensure kb: %w", err)
	}
	return wm, nil
}

func (s *PostgresStore) ensureAndLockKBTx(ctx context.Context, tx pgx.Tx, scope Scope, now time.Time) (Watermark, error) {
	tag, err := tx.Exec(ctx, `
INSERT INTO knote_knowledge_bases (tenant_id, kb_id, org_id, catalog_revision, authz_epoch, updated_at)
VALUES ($1, $2, $3, 1, 1, $4)
ON CONFLICT (tenant_id, kb_id) DO NOTHING
`, scope.TenantID, scope.KnowledgeBaseID, scope.OrganizationID, now)
	if err != nil {
		return Watermark{}, fmt.Errorf("controlstore: insert kb: %w", err)
	}

	wm, err := lockKBRowTx(ctx, tx, scope.TenantID, scope.KnowledgeBaseID)
	if err != nil {
		return Watermark{}, err
	}
	if wm.Scope.OrganizationID != scope.OrganizationID {
		return Watermark{}, fmt.Errorf("%w: knowledge base %q belongs to organization %q, not %q",
			ErrConflict, scope.KnowledgeBaseID, wm.Scope.OrganizationID, scope.OrganizationID)
	}
	if tag.RowsAffected() > 0 {
		kbTuple := kbOrganizationTuple(scope)
		if err := kbTuple.Validate(); err != nil {
			return Watermark{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
		}
		if _, err := insertOutboxTx(ctx, tx, scope, []authz.Tuple{kbTuple}, nil, now); err != nil {
			return Watermark{}, err
		}
	}
	return wm, nil
}

func lockKBRowTx(ctx context.Context, tx pgx.Tx, tenantID, kbID string) (Watermark, error) {
	var wm Watermark
	wm.Scope.TenantID = tenantID
	wm.Scope.KnowledgeBaseID = kbID
	err := tx.QueryRow(ctx, `
SELECT org_id, catalog_revision, authz_epoch, updated_at
FROM knote_knowledge_bases
WHERE tenant_id = $1 AND kb_id = $2
FOR UPDATE
`, tenantID, kbID).Scan(&wm.Scope.OrganizationID, &wm.CatalogRevision, &wm.AuthzEpoch, &wm.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Watermark{}, fmt.Errorf("%w: knowledge base %s/%s", ErrNotFound, tenantID, kbID)
	}
	if err != nil {
		return Watermark{}, fmt.Errorf("controlstore: lock kb: %w", err)
	}
	wm.UpdatedAt = wm.UpdatedAt.UTC()
	return wm, nil
}

func loadKBACLAndFoldersTx(ctx context.Context, tx pgx.Tx, wm Watermark) (*kbState, error) {
	tenantID, kbID := wm.Scope.TenantID, wm.Scope.KnowledgeBaseID
	st := &kbState{
		Watermark: wm,
		Folders:   make(map[string]FolderRecord),
		Documents: make(map[protocol.ResourceID]DocumentRecord),
		RawLinks:  make(map[protocol.ResourceID][]markdown.RawLink),
		ACLGrants: make(map[string]ACLGrant),
	}

	// 1. Folders.
	fRows, err := tx.Query(ctx, `
SELECT folder_path, parent_folder_path, depth, authz_object, created_at
FROM knote_folders
WHERE tenant_id = $1 AND kb_id = $2
`, tenantID, kbID)
	if err != nil {
		return nil, fmt.Errorf("controlstore: query folders: %w", err)
	}
	for fRows.Next() {
		var f FolderRecord
		if err := fRows.Scan(&f.FolderPath, &f.ParentFolderPath, &f.Depth, &f.AuthzObject, &f.CreatedAt); err != nil {
			fRows.Close()
			return nil, fmt.Errorf("controlstore: scan folder: %w", err)
		}
		f.CreatedAt = f.CreatedAt.UTC()
		st.Folders[f.FolderPath] = f
	}
	if err := fRows.Err(); err != nil {
		fRows.Close()
		return nil, fmt.Errorf("controlstore: iterate folders: %w", err)
	}
	fRows.Close()

	// 2. Authoritative ACL grants.
	aRows, err := tx.Query(ctx, `
SELECT object_ref, relation, subject_ref, granted_by, granted_at
FROM knote_acl_grants
WHERE tenant_id = $1 AND kb_id = $2
`, tenantID, kbID)
	if err != nil {
		return nil, fmt.Errorf("controlstore: query acl grants: %w", err)
	}
	for aRows.Next() {
		var g ACLGrant
		if err := aRows.Scan(&g.ObjectRef, &g.Relation, &g.SubjectRef, &g.GrantedBy, &g.GrantedAt); err != nil {
			aRows.Close()
			return nil, fmt.Errorf("controlstore: scan acl grant: %w", err)
		}
		g.GrantedAt = g.GrantedAt.UTC()
		st.ACLGrants[aclGrantMapKey(g.ObjectRef, g.Relation, g.SubjectRef)] = g
	}
	if err := aRows.Err(); err != nil {
		aRows.Close()
		return nil, fmt.Errorf("controlstore: iterate acl grants: %w", err)
	}
	aRows.Close()

	return st, nil
}

type pgQuerier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

func queryDocuments(ctx context.Context, q pgQuerier, scope Scope, sql string, args ...any) ([]DocumentRecord, error) {
	rows, err := q.Query(ctx, sql, args...)
	if err != nil {
		return nil, fmt.Errorf("controlstore: query documents: %w", err)
	}
	var docs []DocumentRecord
	for rows.Next() {
		var (
			doc                               DocumentRecord
			docID, docEntityID, digest, state string
			fmJSON, ccJSON, vecJSON           []byte
		)
		if err := rows.Scan(
			&docID, &docEntityID, &doc.SourceKey, &doc.DisplayPath, &doc.FolderPath,
			&doc.ParentAuthzObject, &doc.AuthzObject, &doc.Title, &digest, &doc.SizeBytes,
			&doc.ETag, &state, &fmJSON, &ccJSON, &doc.EmbeddingModel, &vecJSON,
			&doc.UpdatedBy, &doc.UpdatedAt,
		); err != nil {
			rows.Close()
			return nil, fmt.Errorf("controlstore: scan document: %w", err)
		}
		doc.Scope = scope
		doc.DocID = protocol.ResourceID(docID)
		doc.DocEntityID = protocol.ResourceID(docEntityID)
		doc.ContentDigest = protocol.ContentDigest(digest)
		doc.State = DocumentState(state)
		doc.UpdatedAt = doc.UpdatedAt.UTC()
		if len(fmJSON) > 0 {
			if err := json.Unmarshal(fmJSON, &doc.Frontmatter); err != nil {
				rows.Close()
				return nil, fmt.Errorf("controlstore: decode frontmatter: %w", err)
			}
		}
		if len(ccJSON) > 0 {
			if err := json.Unmarshal(ccJSON, &doc.CrossClaims); err != nil {
				rows.Close()
				return nil, fmt.Errorf("controlstore: decode cross_claims: %w", err)
			}
			if len(doc.CrossClaims) == 0 {
				doc.CrossClaims = nil
			}
		}
		if len(vecJSON) > 0 {
			var vecs map[protocol.ContentDigest][]float64
			if err := json.Unmarshal(vecJSON, &vecs); err != nil {
				rows.Close()
				return nil, fmt.Errorf("controlstore: decode chunk_vectors: %w", err)
			}
			if len(vecs) > 0 {
				doc.ChunkVectors = vecs
			}
		}
		docs = append(docs, doc)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, fmt.Errorf("controlstore: iterate documents: %w", err)
	}
	rows.Close()
	return docs, nil
}

func attachChunksToDocs(ctx context.Context, q pgQuerier, tenantID, kbID string, docs map[protocol.ResourceID]DocumentRecord) error {
	if len(docs) == 0 {
		return nil
	}
	docIDs := make([]string, 0, len(docs))
	for id := range docs {
		docIDs = append(docIDs, string(id))
	}
	rows, err := q.Query(ctx, `
SELECT doc_id, ordinal, chunk_key, chunk_id, statement_entity_id, part_of_claim_id,
       part_of_claim_text, part_of_claim_digest, heading_path,
       byte_start, byte_end, line_start, line_end, chunk_digest, chunk_text
FROM knote_document_chunks
WHERE tenant_id = $1 AND kb_id = $2 AND doc_id = ANY($3)
ORDER BY doc_id, ordinal
`, tenantID, kbID, docIDs)
	if err != nil {
		return fmt.Errorf("controlstore: query chunks: %w", err)
	}
	for rows.Next() {
		var (
			docIDStr, chunkIDStr, stmtIDStr, partOfIDStr, partOfDigestStr, chunkDigestStr string
			ch                                                                            ChunkRecord
		)
		if err := rows.Scan(
			&docIDStr, &ch.Ordinal, &ch.ChunkKey, &chunkIDStr, &stmtIDStr, &partOfIDStr,
			&ch.PartOfClaimText, &partOfDigestStr, &ch.HeadingPath,
			&ch.Span[0], &ch.Span[1], &ch.LineSpan[0], &ch.LineSpan[1],
			&chunkDigestStr, &ch.Text,
		); err != nil {
			rows.Close()
			return fmt.Errorf("controlstore: scan chunk: %w", err)
		}
		ch.ChunkID = protocol.ResourceID(chunkIDStr)
		ch.StatementEntityID = protocol.ResourceID(stmtIDStr)
		ch.PartOfClaimID = protocol.ResourceID(partOfIDStr)
		ch.PartOfClaimDigest = protocol.ContentDigest(partOfDigestStr)
		ch.ChunkDigest = protocol.ContentDigest(chunkDigestStr)
		docID := protocol.ResourceID(docIDStr)
		doc := docs[docID]
		doc.Chunks = append(doc.Chunks, ch)
		doc.ChunkCount = len(doc.Chunks)
		docs[docID] = doc
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return fmt.Errorf("controlstore: iterate chunks: %w", err)
	}
	rows.Close()
	return nil
}

func persistPlanTx(ctx context.Context, tx pgx.Tx, plan plannedMutation, now time.Time) (int64, error) {
	scope := plan.Watermark.Scope
	tenantID, kbID := scope.TenantID, scope.KnowledgeBaseID

	for _, f := range plan.NewFolders {
		if _, err := tx.Exec(ctx, `
INSERT INTO knote_folders (tenant_id, kb_id, folder_path, parent_folder_path, depth, authz_object, created_at)
VALUES ($1, $2, $3, $4, $5, $6, $7)
ON CONFLICT (tenant_id, kb_id, folder_path) DO NOTHING
`, tenantID, kbID, f.FolderPath, f.ParentFolderPath, f.Depth, f.AuthzObject, f.CreatedAt); err != nil {
			return 0, fmt.Errorf("controlstore: insert folder %q: %w", f.FolderPath, err)
		}
	}

	for _, delID := range plan.DeletedDocIDs {
		if _, err := tx.Exec(ctx, `DELETE FROM knote_document_chunks WHERE tenant_id = $1 AND kb_id = $2 AND doc_id = $3`, tenantID, kbID, string(delID)); err != nil {
			return 0, fmt.Errorf("controlstore: delete chunks: %w", err)
		}
		if _, err := tx.Exec(ctx, `DELETE FROM knote_document_links WHERE tenant_id = $1 AND kb_id = $2 AND source_doc_id = $3`, tenantID, kbID, string(delID)); err != nil {
			return 0, fmt.Errorf("controlstore: delete links: %w", err)
		}
		if _, err := tx.Exec(ctx, `DELETE FROM knote_documents WHERE tenant_id = $1 AND kb_id = $2 AND doc_id = $3`, tenantID, kbID, string(delID)); err != nil {
			return 0, fmt.Errorf("controlstore: delete document: %w", err)
		}
	}

	for _, doc := range plan.UpsertedDocs {
		fmJSON, err := json.Marshal(doc.Frontmatter)
		if err != nil {
			return 0, fmt.Errorf("controlstore: marshal frontmatter: %w", err)
		}
		cc := doc.CrossClaims
		if cc == nil {
			cc = []CrossClaimRecord{}
		}
		ccJSON, err := json.Marshal(cc)
		if err != nil {
			return 0, fmt.Errorf("controlstore: marshal cross_claims: %w", err)
		}
		vecs := doc.ChunkVectors
		if vecs == nil {
			vecs = map[protocol.ContentDigest][]float64{}
		}
		vecJSON, err := json.Marshal(vecs)
		if err != nil {
			return 0, fmt.Errorf("controlstore: marshal chunk_vectors: %w", err)
		}
		if _, err := tx.Exec(ctx, `
INSERT INTO knote_documents (
    tenant_id, kb_id, doc_id, doc_entity_id, source_key, source_stem, display_path, folder_path,
    parent_authz_object, authz_object, title, content_digest, size_bytes, etag, state,
    frontmatter_json, cross_claims_json, embedding_model, chunk_vectors_json, updated_by, updated_at
) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21)
ON CONFLICT (tenant_id, kb_id, doc_id) DO UPDATE SET
    doc_entity_id = EXCLUDED.doc_entity_id,
    source_key = EXCLUDED.source_key,
    source_stem = EXCLUDED.source_stem,
    display_path = EXCLUDED.display_path,
    folder_path = EXCLUDED.folder_path,
    parent_authz_object = EXCLUDED.parent_authz_object,
    authz_object = EXCLUDED.authz_object,
    title = EXCLUDED.title,
    content_digest = EXCLUDED.content_digest,
    size_bytes = EXCLUDED.size_bytes,
    etag = EXCLUDED.etag,
    state = EXCLUDED.state,
    frontmatter_json = EXCLUDED.frontmatter_json,
    cross_claims_json = EXCLUDED.cross_claims_json,
    embedding_model = EXCLUDED.embedding_model,
    chunk_vectors_json = EXCLUDED.chunk_vectors_json,
    updated_by = EXCLUDED.updated_by,
    updated_at = EXCLUDED.updated_at
`, tenantID, kbID, string(doc.DocID), string(doc.DocEntityID), doc.SourceKey, markdown.SourceKeyStem(doc.SourceKey),
			doc.DisplayPath, doc.FolderPath, doc.ParentAuthzObject, doc.AuthzObject, doc.Title, string(doc.ContentDigest),
			doc.SizeBytes, doc.ETag, string(doc.State), fmJSON, ccJSON, doc.EmbeddingModel, vecJSON,
			doc.UpdatedBy, doc.UpdatedAt); err != nil {
			return 0, fmt.Errorf("controlstore: upsert document %q: %w", doc.DisplayPath, err)
		}

		if _, err := tx.Exec(ctx, `DELETE FROM knote_document_chunks WHERE tenant_id = $1 AND kb_id = $2 AND doc_id = $3`, tenantID, kbID, string(doc.DocID)); err != nil {
			return 0, fmt.Errorf("controlstore: clear document chunks: %w", err)
		}
		for _, ch := range doc.Chunks {
			if _, err := tx.Exec(ctx, `
INSERT INTO knote_document_chunks (
    tenant_id, kb_id, doc_id, ordinal, chunk_key, chunk_id, statement_entity_id,
    part_of_claim_id, part_of_claim_text, part_of_claim_digest, heading_path,
    byte_start, byte_end, line_start, line_end, chunk_digest, chunk_text
) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)
`, tenantID, kbID, string(doc.DocID), ch.Ordinal, ch.ChunkKey, string(ch.ChunkID),
				string(ch.StatementEntityID), string(ch.PartOfClaimID), ch.PartOfClaimText,
				string(ch.PartOfClaimDigest), ch.HeadingPath, ch.Span[0], ch.Span[1],
				ch.LineSpan[0], ch.LineSpan[1], string(ch.ChunkDigest), ch.Text); err != nil {
				return 0, fmt.Errorf("controlstore: insert chunk %d: %w", ch.Ordinal, err)
			}
		}

		if rawLinks, ok := plan.UpsertedRawLinks[doc.DocID]; ok {
			if _, err := tx.Exec(ctx, `DELETE FROM knote_document_links WHERE tenant_id = $1 AND kb_id = $2 AND source_doc_id = $3`, tenantID, kbID, string(doc.DocID)); err != nil {
				return 0, fmt.Errorf("controlstore: clear document links: %w", err)
			}
			for _, rl := range rawLinks {
				if _, err := tx.Exec(ctx, `
INSERT INTO knote_document_links (tenant_id, kb_id, source_doc_id, chunk_ordinal, predicate, raw_target, target_key)
VALUES ($1,$2,$3,$4,$5,$6,$7)
ON CONFLICT DO NOTHING
`, tenantID, kbID, string(doc.DocID), rl.ChunkOrdinal, string(rl.Predicate), rl.RawTarget, markdown.LinkMatchKey(rl.RawTarget)); err != nil {
					return 0, fmt.Errorf("controlstore: insert link: %w", err)
				}
			}
		}
	}

	if err := updateCrossClaimsOnlyTx(ctx, tx, tenantID, kbID, plan.CrossClaimOnlyDocs); err != nil {
		return 0, err
	}

	for _, rem := range plan.ACLRemoved {
		if _, err := tx.Exec(ctx, `
DELETE FROM knote_acl_grants
WHERE tenant_id = $1 AND kb_id = $2 AND object_ref = $3 AND relation = $4 AND subject_ref = $5
`, tenantID, kbID, rem.Object, rem.Relation, rem.User); err != nil {
			return 0, fmt.Errorf("controlstore: delete acl grant: %w", err)
		}
	}
	for _, add := range plan.ACLAdded {
		if _, err := tx.Exec(ctx, `
INSERT INTO knote_acl_grants (tenant_id, kb_id, object_ref, relation, subject_ref, granted_by, granted_at)
VALUES ($1,$2,$3,$4,$5,$6,$7)
ON CONFLICT (tenant_id, kb_id, object_ref, relation, subject_ref) DO UPDATE SET
    granted_by = EXCLUDED.granted_by,
    granted_at = EXCLUDED.granted_at
`, tenantID, kbID, add.ObjectRef, add.Relation, add.SubjectRef, add.GrantedBy, add.GrantedAt); err != nil {
			return 0, fmt.Errorf("controlstore: upsert acl grant: %w", err)
		}
	}

	if plan.RevisionDeleteDocID != "" {
		if _, err := tx.Exec(ctx, `
DELETE FROM knote_document_revisions
WHERE tenant_id = $1 AND kb_id = $2 AND doc_id = $3
`, tenantID, kbID, string(plan.RevisionDeleteDocID)); err != nil {
			return 0, fmt.Errorf("controlstore: delete document revisions: %w", err)
		}
	}
	if plan.RevisionMigrateFrom != "" && plan.RevisionMigrateTo != "" {
		if _, err := tx.Exec(ctx, `
DELETE FROM knote_document_revisions
WHERE tenant_id = $1 AND kb_id = $2 AND doc_id = $3
`, tenantID, kbID, string(plan.RevisionMigrateTo)); err != nil {
			return 0, fmt.Errorf("controlstore: clear destination document revisions: %w", err)
		}
		if _, err := tx.Exec(ctx, `
UPDATE knote_document_revisions
SET doc_id = $4
WHERE tenant_id = $1 AND kb_id = $2 AND doc_id = $3
`, tenantID, kbID, string(plan.RevisionMigrateFrom), string(plan.RevisionMigrateTo)); err != nil {
			return 0, fmt.Errorf("controlstore: migrate document revisions: %w", err)
		}
	}
	if plan.RevisionRecord != nil {
		rec := *plan.RevisionRecord
		if _, err := tx.Exec(ctx, `
INSERT INTO knote_document_revisions (
    tenant_id, kb_id, doc_id, revision, source_key, display_path, title,
    content_digest, size_bytes, etag, operation, updated_by, created_at
) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
ON CONFLICT (tenant_id, kb_id, doc_id, revision) DO UPDATE SET
    source_key = EXCLUDED.source_key,
    display_path = EXCLUDED.display_path,
    title = EXCLUDED.title,
    content_digest = EXCLUDED.content_digest,
    size_bytes = EXCLUDED.size_bytes,
    etag = EXCLUDED.etag,
    operation = EXCLUDED.operation,
    updated_by = EXCLUDED.updated_by,
    created_at = EXCLUDED.created_at
`, tenantID, kbID, string(rec.DocID), rec.Revision, rec.SourceKey, rec.DisplayPath, rec.Title,
			string(rec.ContentDigest), rec.SizeBytes, rec.ETag, rec.Operation, rec.UpdatedBy, rec.CreatedAt); err != nil {
			return 0, fmt.Errorf("controlstore: insert document revision: %w", err)
		}
		if _, err := tx.Exec(ctx, `
DELETE FROM knote_document_revisions
WHERE tenant_id = $1 AND kb_id = $2 AND doc_id = $3
  AND revision NOT IN (
      SELECT revision FROM knote_document_revisions
      WHERE tenant_id = $1 AND kb_id = $2 AND doc_id = $3
      ORDER BY revision DESC
      LIMIT $4
  )
`, tenantID, kbID, string(rec.DocID), DefaultMaxDocumentRevisions); err != nil {
			return 0, fmt.Errorf("controlstore: prune document revisions: %w", err)
		}
	}

	if plan.Changelog != nil {
		aff := plan.Changelog.AffectedDocIDs
		if aff == nil {
			aff = []protocol.ResourceID{}
		}
		rem := plan.Changelog.RemovedDocIDs
		if rem == nil {
			rem = []protocol.ResourceID{}
		}
		affJSON, err := json.Marshal(aff)
		if err != nil {
			return 0, err
		}
		remJSON, err := json.Marshal(rem)
		if err != nil {
			return 0, err
		}
		if _, err := tx.Exec(ctx, `
INSERT INTO knote_changelog (tenant_id, kb_id, revision, op, doc_id, source_key, affected_doc_ids_json, removed_doc_ids_json, created_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
`, tenantID, kbID, plan.Changelog.Revision, plan.Changelog.Op, string(plan.Changelog.DocID),
			plan.Changelog.SourceKey, affJSON, remJSON, plan.Changelog.CreatedAt); err != nil {
			return 0, fmt.Errorf("controlstore: insert changelog: %w", err)
		}
	}

	if plan.Revocation != nil {
		resJSON, err := json.Marshal(plan.Revocation.ResourceIDs)
		if err != nil {
			return 0, err
		}
		if _, err := tx.Exec(ctx, `
INSERT INTO knote_revocations (tenant_id, kb_id, epoch, retired, resource_ids_json, created_at)
VALUES ($1,$2,$3,$4,$5,$6)
`, tenantID, kbID, plan.Revocation.Epoch, plan.Revocation.Retired, resJSON, plan.Revocation.CreatedAt); err != nil {
			return 0, fmt.Errorf("controlstore: insert revocation: %w", err)
		}
	}

	var outboxID int64
	if len(plan.TupleWrites) > 0 || len(plan.TupleDeletes) > 0 {
		var err error
		outboxID, err = insertOutboxTx(ctx, tx, scope, plan.TupleWrites, plan.TupleDeletes, now)
		if err != nil {
			return 0, err
		}
	}

	if _, err := tx.Exec(ctx, `
UPDATE knote_knowledge_bases
SET catalog_revision = $3, authz_epoch = $4, updated_at = $5
WHERE tenant_id = $1 AND kb_id = $2
`, tenantID, kbID, plan.Watermark.CatalogRevision, plan.Watermark.AuthzEpoch, plan.Watermark.UpdatedAt); err != nil {
		return 0, fmt.Errorf("controlstore: update kb watermark: %w", err)
	}
	return outboxID, nil
}

func insertOutboxTx(ctx context.Context, tx pgx.Tx, scope Scope, writes, deletes []authz.Tuple, now time.Time) (int64, error) {
	if writes == nil {
		writes = []authz.Tuple{}
	}
	if deletes == nil {
		deletes = []authz.Tuple{}
	}
	wJSON, err := json.Marshal(writes)
	if err != nil {
		return 0, err
	}
	dJSON, err := json.Marshal(deletes)
	if err != nil {
		return 0, err
	}
	var id int64
	if err := tx.QueryRow(ctx, `
INSERT INTO knote_fga_outbox (tenant_id, kb_id, org_id, writes_json, deletes_json, created_at)
VALUES ($1,$2,$3,$4,$5,$6)
RETURNING id
`, scope.TenantID, scope.KnowledgeBaseID, scope.OrganizationID, wJSON, dJSON, now).Scan(&id); err != nil {
		return 0, fmt.Errorf("controlstore: insert outbox: %w", err)
	}
	return id, nil
}

func (s *PostgresStore) ListKnowledgeBases(ctx context.Context, tenantID string) ([]Scope, error) {
	if err := checkCtx(ctx); err != nil {
		return nil, err
	}
	var (
		rows pgx.Rows
		err  error
	)
	if tenantID != "" {
		rows, err = s.pool.Query(ctx, `
SELECT tenant_id, kb_id, org_id
FROM knote_knowledge_bases
WHERE tenant_id = $1
ORDER BY tenant_id, kb_id
`, tenantID)
	} else {
		rows, err = s.pool.Query(ctx, `
SELECT tenant_id, kb_id, org_id
FROM knote_knowledge_bases
ORDER BY tenant_id, kb_id
`)
	}
	if err != nil {
		return nil, fmt.Errorf("controlstore: list knowledge bases: %w", err)
	}
	defer rows.Close()
	out := make([]Scope, 0)
	for rows.Next() {
		var sc Scope
		if err := rows.Scan(&sc.TenantID, &sc.KnowledgeBaseID, &sc.OrganizationID); err != nil {
			return nil, fmt.Errorf("controlstore: scan knowledge base: %w", err)
		}
		out = append(out, sc)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *PostgresStore) CurrentWatermark(ctx context.Context, tenantID, kbID string) (Watermark, error) {
	if err := checkCtx(ctx); err != nil {
		return Watermark{}, err
	}
	var wm Watermark
	wm.Scope.TenantID = tenantID
	wm.Scope.KnowledgeBaseID = kbID
	err := s.pool.QueryRow(ctx, `
SELECT org_id, catalog_revision, authz_epoch, updated_at
FROM knote_knowledge_bases
WHERE tenant_id = $1 AND kb_id = $2
`, tenantID, kbID).Scan(&wm.Scope.OrganizationID, &wm.CatalogRevision, &wm.AuthzEpoch, &wm.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Watermark{}, fmt.Errorf("%w: knowledge base %s/%s", ErrNotFound, tenantID, kbID)
	}
	if err != nil {
		return Watermark{}, fmt.Errorf("controlstore: query watermark: %w", err)
	}
	wm.UpdatedAt = wm.UpdatedAt.UTC()
	return wm, nil
}

func (s *PostgresStore) UpsertDocument(ctx context.Context, req UpsertDocumentRequest) (MutationResult, error) {
	if err := checkCtx(ctx); err != nil {
		return MutationResult{}, err
	}
	if err := req.Scope.Validate(); err != nil {
		return MutationResult{}, err
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return MutationResult{}, fmt.Errorf("controlstore: begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	now := s.now().UTC()
	wm, err := s.ensureAndLockKBTx(ctx, tx, req.Scope, now)
	if err != nil {
		return MutationResult{}, err
	}
	planned, err := planUpsertDocumentPostgresTx(ctx, tx, wm, req, now)
	if err != nil {
		return MutationResult{}, err
	}
	outboxID, err := persistPlanTx(ctx, tx, planned, now)
	if err != nil {
		return MutationResult{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return MutationResult{}, fmt.Errorf("controlstore: commit upsert: %w", err)
	}
	return MutationResult{
		Document:             planned.Document,
		Watermark:            planned.Watermark,
		OutboxID:             outboxID,
		TupleWrites:          planned.TupleWrites,
		TupleDeletes:         planned.TupleDeletes,
		InvalidatedResources: planned.InvalidatedResources,
	}, nil
}

func (s *PostgresStore) DeleteDocument(ctx context.Context, scope Scope, rawPath string, ifMatchETag string, actor string) (MutationResult, error) {
	if err := checkCtx(ctx); err != nil {
		return MutationResult{}, err
	}
	if err := scope.Validate(); err != nil {
		return MutationResult{}, err
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return MutationResult{}, fmt.Errorf("controlstore: begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	now := s.now().UTC()
	wm, err := lockKBRowTx(ctx, tx, scope.TenantID, scope.KnowledgeBaseID)
	if err != nil {
		return MutationResult{}, err
	}
	planned, err := planDeleteDocumentPostgresTx(ctx, tx, wm, rawPath, ifMatchETag, now)
	if err != nil {
		return MutationResult{}, err
	}
	outboxID, err := persistPlanTx(ctx, tx, planned, now)
	if err != nil {
		return MutationResult{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return MutationResult{}, fmt.Errorf("controlstore: commit delete: %w", err)
	}
	return MutationResult{
		Watermark:            planned.Watermark,
		OutboxID:             outboxID,
		TupleWrites:          planned.TupleWrites,
		TupleDeletes:         planned.TupleDeletes,
		InvalidatedResources: planned.InvalidatedResources,
	}, nil
}

func (s *PostgresStore) MoveDocument(
	ctx context.Context,
	scope Scope,
	fromPath, toPath, rawMarkdown string,
	contentDigest protocol.ContentDigest,
	ifMatchETag string,
	actor string,
) (MutationResult, error) {
	if err := checkCtx(ctx); err != nil {
		return MutationResult{}, err
	}
	if err := scope.Validate(); err != nil {
		return MutationResult{}, err
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return MutationResult{}, fmt.Errorf("controlstore: begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	now := s.now().UTC()
	wm, err := lockKBRowTx(ctx, tx, scope.TenantID, scope.KnowledgeBaseID)
	if err != nil {
		return MutationResult{}, err
	}
	planned, err := planMoveDocumentPostgresTx(ctx, tx, wm, fromPath, toPath, rawMarkdown, contentDigest, ifMatchETag, actor, now)
	if err != nil {
		return MutationResult{}, err
	}
	outboxID, err := persistPlanTx(ctx, tx, planned, now)
	if err != nil {
		return MutationResult{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return MutationResult{}, fmt.Errorf("controlstore: commit move: %w", err)
	}
	return MutationResult{
		Document:             planned.Document,
		Watermark:            planned.Watermark,
		OutboxID:             outboxID,
		TupleWrites:          planned.TupleWrites,
		TupleDeletes:         planned.TupleDeletes,
		InvalidatedResources: planned.InvalidatedResources,
	}, nil
}

func (s *PostgresStore) GetDocumentByPath(ctx context.Context, tenantID, kbID, rawPath string) (DocumentRecord, error) {
	return s.getDocumentByPath(ctx, tenantID, kbID, rawPath, true)
}

// GetDocumentWithoutVectors loads active document metadata and chunks without
// decoding chunk_vectors_json (used by read paths that never inspect embeddings).
func (s *PostgresStore) GetDocumentWithoutVectors(ctx context.Context, tenantID, kbID, rawPath string) (DocumentRecord, error) {
	return s.getDocumentByPath(ctx, tenantID, kbID, rawPath, false)
}

func (s *PostgresStore) getDocumentByPath(ctx context.Context, tenantID, kbID, rawPath string, includeVectors bool) (DocumentRecord, error) {
	if err := checkCtx(ctx); err != nil {
		return DocumentRecord{}, err
	}
	sourceKey, displayPath, _, err := NormalizeDocumentPath(rawPath)
	if err != nil {
		return DocumentRecord{}, err
	}
	wm, err := s.CurrentWatermark(ctx, tenantID, kbID)
	if err != nil {
		return DocumentRecord{}, fmt.Errorf("%w: document %q", ErrNotFound, displayPath)
	}
	vecCol := "chunk_vectors_json"
	if !includeVectors {
		vecCol = "'{}'::jsonb"
	}
	docs, err := queryDocuments(ctx, s.pool, wm.Scope, `
SELECT doc_id, doc_entity_id, source_key, display_path, folder_path, parent_authz_object, authz_object,
       title, content_digest, size_bytes, etag, state, frontmatter_json, cross_claims_json,
       embedding_model, `+vecCol+`, updated_by, updated_at
FROM knote_documents
WHERE tenant_id = $1 AND kb_id = $2 AND source_key = $3 AND state = $4
`, tenantID, kbID, sourceKey, string(DocumentStateActive))
	if err != nil {
		return DocumentRecord{}, err
	}
	if len(docs) == 0 {
		return DocumentRecord{}, fmt.Errorf("%w: document %q", ErrNotFound, displayPath)
	}
	m := map[protocol.ResourceID]DocumentRecord{docs[0].DocID: docs[0]}
	if err := attachChunksToDocs(ctx, s.pool, tenantID, kbID, m); err != nil {
		return DocumentRecord{}, err
	}
	return m[docs[0].DocID], nil
}

func (s *PostgresStore) GetDocumentByID(ctx context.Context, tenantID, kbID string, docID protocol.ResourceID) (DocumentRecord, error) {
	if err := checkCtx(ctx); err != nil {
		return DocumentRecord{}, err
	}
	wm, err := s.CurrentWatermark(ctx, tenantID, kbID)
	if err != nil {
		return DocumentRecord{}, fmt.Errorf("%w: document %s", ErrNotFound, docID)
	}
	docs, err := queryDocuments(ctx, s.pool, wm.Scope, `
SELECT doc_id, doc_entity_id, source_key, display_path, folder_path, parent_authz_object, authz_object,
       title, content_digest, size_bytes, etag, state, frontmatter_json, cross_claims_json,
       embedding_model, chunk_vectors_json, updated_by, updated_at
FROM knote_documents
WHERE tenant_id = $1 AND kb_id = $2 AND doc_id = $3 AND state = $4
`, tenantID, kbID, string(docID), string(DocumentStateActive))
	if err != nil {
		return DocumentRecord{}, err
	}
	if len(docs) == 0 {
		return DocumentRecord{}, fmt.Errorf("%w: document %s", ErrNotFound, docID)
	}
	m := map[protocol.ResourceID]DocumentRecord{docs[0].DocID: docs[0]}
	if err := attachChunksToDocs(ctx, s.pool, tenantID, kbID, m); err != nil {
		return DocumentRecord{}, err
	}
	return m[docs[0].DocID], nil
}

func escapeSQLLikePrefix(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(s)
}

func (s *PostgresStore) ListDocuments(ctx context.Context, tenantID, kbID, pathPrefix string) ([]DocumentRecord, error) {
	if err := checkCtx(ctx); err != nil {
		return nil, err
	}
	normalizedPrefix, err := protocol.NormalizeQueryPathPrefix(pathPrefix)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	wm, err := s.CurrentWatermark(ctx, tenantID, kbID)
	if err != nil {
		return nil, err
	}
	prefixExact := strings.TrimSuffix(normalizedPrefix, "/")
	prefixLike := ""
	if prefixExact != "" {
		prefixLike = escapeSQLLikePrefix(prefixExact) + "/%"
	}
	rows, err := s.pool.Query(ctx, `
SELECT d.doc_id, d.doc_entity_id, d.source_key, d.display_path, d.folder_path,
       d.parent_authz_object, d.authz_object, d.title, d.content_digest, d.size_bytes,
       d.etag, d.state, d.embedding_model, d.updated_by, d.updated_at,
       COALESCE(c.cnt, 0) AS chunk_count
FROM knote_documents d
LEFT JOIN (
    SELECT doc_id, COUNT(*) AS cnt
    FROM knote_document_chunks
    WHERE tenant_id = $1 AND kb_id = $2
    GROUP BY doc_id
) c ON c.doc_id = d.doc_id
WHERE d.tenant_id = $1 AND d.kb_id = $2 AND d.state = $3
  AND ($4 = '' OR d.source_key = $4 OR d.source_key LIKE $5 ESCAPE '\')
ORDER BY d.display_path
`, tenantID, kbID, string(DocumentStateActive), prefixExact, prefixLike)
	if err != nil {
		return nil, fmt.Errorf("controlstore: list documents: %w", err)
	}
	var out []DocumentRecord
	for rows.Next() {
		var (
			doc                               DocumentRecord
			docID, docEntityID, digest, state string
		)
		if err := rows.Scan(
			&docID, &docEntityID, &doc.SourceKey, &doc.DisplayPath, &doc.FolderPath,
			&doc.ParentAuthzObject, &doc.AuthzObject, &doc.Title, &digest, &doc.SizeBytes,
			&doc.ETag, &state, &doc.EmbeddingModel, &doc.UpdatedBy, &doc.UpdatedAt, &doc.ChunkCount,
		); err != nil {
			rows.Close()
			return nil, fmt.Errorf("controlstore: scan listed document: %w", err)
		}
		if normalizedPrefix != "" && !protocol.MatchesQueryPathPrefix(doc.SourceKey, normalizedPrefix) {
			continue
		}
		doc.Scope = wm.Scope
		doc.DocID = protocol.ResourceID(docID)
		doc.DocEntityID = protocol.ResourceID(docEntityID)
		doc.ContentDigest = protocol.ContentDigest(digest)
		doc.State = DocumentState(state)
		doc.UpdatedAt = doc.UpdatedAt.UTC()
		out = append(out, doc)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, fmt.Errorf("controlstore: iterate listed documents: %w", err)
	}
	rows.Close()
	return out, nil
}

func (s *PostgresStore) ListFolders(ctx context.Context, tenantID, kbID, pathPrefix string) ([]FolderRecord, error) {
	if err := checkCtx(ctx); err != nil {
		return nil, err
	}
	normalizedPrefix, err := protocol.NormalizeQueryPathPrefix(pathPrefix)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	if _, err := s.CurrentWatermark(ctx, tenantID, kbID); err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `
SELECT folder_path, parent_folder_path, depth, authz_object, created_at
FROM knote_folders
WHERE tenant_id = $1 AND kb_id = $2
ORDER BY folder_path
`, tenantID, kbID)
	if err != nil {
		return nil, fmt.Errorf("controlstore: list folders: %w", err)
	}
	var out []FolderRecord
	for rows.Next() {
		var f FolderRecord
		if err := rows.Scan(&f.FolderPath, &f.ParentFolderPath, &f.Depth, &f.AuthzObject, &f.CreatedAt); err != nil {
			rows.Close()
			return nil, fmt.Errorf("controlstore: scan folder: %w", err)
		}
		f.CreatedAt = f.CreatedAt.UTC()
		if !folderMatchesPrefix(f.FolderPath, normalizedPrefix) {
			continue
		}
		out = append(out, f)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, fmt.Errorf("controlstore: iterate folders: %w", err)
	}
	rows.Close()
	return out, nil
}

func (s *PostgresStore) LoadCatalogSnapshot(ctx context.Context, tenantID, kbID string) (Watermark, []DocumentRecord, error) {
	if err := checkCtx(ctx); err != nil {
		return Watermark{}, nil, err
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return Watermark{}, nil, fmt.Errorf("controlstore: begin snapshot tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var wm Watermark
	wm.Scope.TenantID = tenantID
	wm.Scope.KnowledgeBaseID = kbID
	err = tx.QueryRow(ctx, `
SELECT org_id, catalog_revision, authz_epoch, updated_at
FROM knote_knowledge_bases
WHERE tenant_id = $1 AND kb_id = $2
`, tenantID, kbID).Scan(&wm.Scope.OrganizationID, &wm.CatalogRevision, &wm.AuthzEpoch, &wm.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Watermark{}, nil, fmt.Errorf("%w: knowledge base %s/%s", ErrNotFound, tenantID, kbID)
	}
	if err != nil {
		return Watermark{}, nil, fmt.Errorf("controlstore: snapshot watermark: %w", err)
	}
	wm.UpdatedAt = wm.UpdatedAt.UTC()

	docs, err := queryDocuments(ctx, tx, wm.Scope, `
SELECT doc_id, doc_entity_id, source_key, display_path, folder_path, parent_authz_object, authz_object,
       title, content_digest, size_bytes, etag, state, frontmatter_json, cross_claims_json,
       embedding_model, chunk_vectors_json, updated_by, updated_at
FROM knote_documents
WHERE tenant_id = $1 AND kb_id = $2 AND state = $3
ORDER BY doc_id
`, tenantID, kbID, string(DocumentStateActive))
	if err != nil {
		return Watermark{}, nil, err
	}
	byID := make(map[protocol.ResourceID]DocumentRecord, len(docs))
	order := make([]protocol.ResourceID, len(docs))
	for i, d := range docs {
		byID[d.DocID] = d
		order[i] = d.DocID
	}
	if err := attachChunksToDocs(ctx, tx, tenantID, kbID, byID); err != nil {
		return Watermark{}, nil, err
	}
	out := make([]DocumentRecord, len(order))
	for i, id := range order {
		out[i] = byID[id]
	}
	return wm, out, nil
}

func (s *PostgresStore) LoadCatalogDelta(ctx context.Context, tenantID, kbID string, afterRevision int64) (ChangelogDelta, error) {
	if err := checkCtx(ctx); err != nil {
		return ChangelogDelta{}, err
	}
	if afterRevision <= 0 {
		wm, docs, err := s.LoadCatalogSnapshot(ctx, tenantID, kbID)
		if err != nil {
			return ChangelogDelta{}, err
		}
		return ChangelogDelta{
			Watermark:    wm,
			FullReset:    true,
			UpsertedDocs: docs,
		}, nil
	}

	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return ChangelogDelta{}, fmt.Errorf("controlstore: begin delta tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var wm Watermark
	wm.Scope.TenantID = tenantID
	wm.Scope.KnowledgeBaseID = kbID
	err = tx.QueryRow(ctx, `
SELECT org_id, catalog_revision, authz_epoch, updated_at
FROM knote_knowledge_bases
WHERE tenant_id = $1 AND kb_id = $2
`, tenantID, kbID).Scan(&wm.Scope.OrganizationID, &wm.CatalogRevision, &wm.AuthzEpoch, &wm.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return ChangelogDelta{}, fmt.Errorf("%w: knowledge base %s/%s", ErrNotFound, tenantID, kbID)
	}
	if err != nil {
		return ChangelogDelta{}, fmt.Errorf("controlstore: delta watermark: %w", err)
	}
	wm.UpdatedAt = wm.UpdatedAt.UTC()
	if afterRevision >= wm.CatalogRevision {
		return ChangelogDelta{Watermark: wm}, nil
	}

	rows, err := tx.Query(ctx, `
SELECT affected_doc_ids_json, removed_doc_ids_json
FROM knote_changelog
WHERE tenant_id = $1 AND kb_id = $2 AND revision > $3
ORDER BY revision
`, tenantID, kbID, afterRevision)
	if err != nil {
		return ChangelogDelta{}, fmt.Errorf("controlstore: query changelog: %w", err)
	}
	touched := make(map[protocol.ResourceID]struct{})
	for rows.Next() {
		var affJSON, remJSON []byte
		if err := rows.Scan(&affJSON, &remJSON); err != nil {
			rows.Close()
			return ChangelogDelta{}, fmt.Errorf("controlstore: scan changelog: %w", err)
		}
		var aff, rem []protocol.ResourceID
		if len(affJSON) > 0 {
			if err := json.Unmarshal(affJSON, &aff); err != nil {
				rows.Close()
				return ChangelogDelta{}, err
			}
		}
		if len(remJSON) > 0 {
			if err := json.Unmarshal(remJSON, &rem); err != nil {
				rows.Close()
				return ChangelogDelta{}, err
			}
		}
		for _, id := range aff {
			touched[id] = struct{}{}
		}
		for _, id := range rem {
			touched[id] = struct{}{}
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return ChangelogDelta{}, err
	}
	rows.Close()

	if len(touched) == 0 {
		return ChangelogDelta{Watermark: wm}, nil
	}
	touchedStrs := make([]string, 0, len(touched))
	for id := range touched {
		touchedStrs = append(touchedStrs, string(id))
	}
	sort.Strings(touchedStrs)

	docs, err := queryDocuments(ctx, tx, wm.Scope, `
SELECT doc_id, doc_entity_id, source_key, display_path, folder_path, parent_authz_object, authz_object,
       title, content_digest, size_bytes, etag, state, frontmatter_json, cross_claims_json,
       embedding_model, chunk_vectors_json, updated_by, updated_at
FROM knote_documents
WHERE tenant_id = $1 AND kb_id = $2 AND doc_id = ANY($3) AND state = $4
ORDER BY doc_id
`, tenantID, kbID, touchedStrs, string(DocumentStateActive))
	if err != nil {
		return ChangelogDelta{}, err
	}
	activeByID := make(map[protocol.ResourceID]DocumentRecord, len(docs))
	for _, d := range docs {
		activeByID[d.DocID] = d
	}
	if err := attachChunksToDocs(ctx, tx, tenantID, kbID, activeByID); err != nil {
		return ChangelogDelta{}, err
	}

	var upserted []DocumentRecord
	var removed []protocol.ResourceID
	for _, sID := range touchedStrs {
		id := protocol.ResourceID(sID)
		if doc, ok := activeByID[id]; ok {
			upserted = append(upserted, doc)
		} else {
			removed = append(removed, id)
		}
	}
	return ChangelogDelta{
		Watermark:     wm,
		FullReset:     false,
		UpsertedDocs:  upserted,
		RemovedDocIDs: removed,
	}, nil
}

func (s *PostgresStore) EnsureFolder(ctx context.Context, scope Scope, rawFolderPath string) (FolderRecord, []authz.Tuple, int64, error) {
	if err := checkCtx(ctx); err != nil {
		return FolderRecord{}, nil, 0, err
	}
	if err := scope.Validate(); err != nil {
		return FolderRecord{}, nil, 0, err
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return FolderRecord{}, nil, 0, fmt.Errorf("controlstore: begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	now := s.now().UTC()
	wm, err := s.ensureAndLockKBTx(ctx, tx, scope, now)
	if err != nil {
		return FolderRecord{}, nil, 0, err
	}
	st, err := loadFoldersOnlyStateTx(ctx, tx, wm, nil)
	if err != nil {
		return FolderRecord{}, nil, 0, err
	}
	planned, err := planEnsureFolder(st, rawFolderPath, now)
	if err != nil {
		return FolderRecord{}, nil, 0, err
	}
	outboxID, err := persistPlanTx(ctx, tx, planned, now)
	if err != nil {
		return FolderRecord{}, nil, 0, err
	}
	if err := tx.Commit(ctx); err != nil {
		return FolderRecord{}, nil, 0, fmt.Errorf("controlstore: commit ensure folder: %w", err)
	}
	return planned.Folder, planned.TupleWrites, outboxID, nil
}

func (s *PostgresStore) ListACLGrants(ctx context.Context, tenantID, kbID, objectRef string) ([]ACLGrant, error) {
	if err := checkCtx(ctx); err != nil {
		return nil, err
	}
	if _, err := s.CurrentWatermark(ctx, tenantID, kbID); err != nil {
		return nil, err
	}
	var (
		rows pgx.Rows
		err  error
	)
	if objectRef == "" {
		rows, err = s.pool.Query(ctx, `
SELECT object_ref, relation, subject_ref, granted_by, granted_at
FROM knote_acl_grants
WHERE tenant_id = $1 AND kb_id = $2
ORDER BY object_ref, relation, subject_ref
`, tenantID, kbID)
	} else {
		rows, err = s.pool.Query(ctx, `
SELECT object_ref, relation, subject_ref, granted_by, granted_at
FROM knote_acl_grants
WHERE tenant_id = $1 AND kb_id = $2 AND object_ref = $3
ORDER BY object_ref, relation, subject_ref
`, tenantID, kbID, objectRef)
	}
	if err != nil {
		return nil, fmt.Errorf("controlstore: list acl grants: %w", err)
	}
	var out []ACLGrant
	for rows.Next() {
		var g ACLGrant
		if err := rows.Scan(&g.ObjectRef, &g.Relation, &g.SubjectRef, &g.GrantedBy, &g.GrantedAt); err != nil {
			rows.Close()
			return nil, fmt.Errorf("controlstore: scan acl grant: %w", err)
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

func (s *PostgresStore) ApplyACLMutation(ctx context.Context, req ACLMutationRequest) (Watermark, int64, error) {
	if err := checkCtx(ctx); err != nil {
		return Watermark{}, 0, err
	}
	if err := req.Scope.Validate(); err != nil {
		return Watermark{}, 0, err
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return Watermark{}, 0, fmt.Errorf("controlstore: begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	now := s.now().UTC()
	wm, err := s.ensureAndLockKBTx(ctx, tx, req.Scope, now)
	if err != nil {
		return Watermark{}, 0, err
	}
	st, err := loadKBACLAndFoldersTx(ctx, tx, wm)
	if err != nil {
		return Watermark{}, 0, err
	}
	planned, err := planACLMutation(st, req, now)
	if err != nil {
		return Watermark{}, 0, err
	}
	outboxID, err := persistPlanTx(ctx, tx, planned, now)
	if err != nil {
		return Watermark{}, 0, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Watermark{}, 0, fmt.Errorf("controlstore: commit acl mutation: %w", err)
	}
	return planned.Watermark, outboxID, nil
}

func (s *PostgresStore) RecordRevocation(ctx context.Context, scope Scope, resourceIDs []protocol.ResourceID, retire bool, actor string) (Watermark, error) {
	if err := checkCtx(ctx); err != nil {
		return Watermark{}, err
	}
	if err := scope.Validate(); err != nil {
		return Watermark{}, err
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return Watermark{}, fmt.Errorf("controlstore: begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	now := s.now().UTC()
	wm, err := lockKBRowTx(ctx, tx, scope.TenantID, scope.KnowledgeBaseID)
	if err != nil {
		return Watermark{}, err
	}
	planned, err := planRevocationPostgresTx(ctx, tx, wm, resourceIDs, retire, now)
	if err != nil {
		return Watermark{}, err
	}
	if _, err := persistPlanTx(ctx, tx, planned, now); err != nil {
		return Watermark{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Watermark{}, fmt.Errorf("controlstore: commit revocation: %w", err)
	}
	return planned.Watermark, nil
}

func (s *PostgresStore) ListRevocationsSince(ctx context.Context, tenantID, kbID string, afterEpoch int64) ([]RevocationEvent, Watermark, error) {
	if err := checkCtx(ctx); err != nil {
		return nil, Watermark{}, err
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, Watermark{}, fmt.Errorf("controlstore: begin revocations tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var wm Watermark
	wm.Scope.TenantID = tenantID
	wm.Scope.KnowledgeBaseID = kbID
	err = tx.QueryRow(ctx, `
SELECT org_id, catalog_revision, authz_epoch, updated_at
FROM knote_knowledge_bases
WHERE tenant_id = $1 AND kb_id = $2
`, tenantID, kbID).Scan(&wm.Scope.OrganizationID, &wm.CatalogRevision, &wm.AuthzEpoch, &wm.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, Watermark{}, fmt.Errorf("%w: knowledge base %s/%s", ErrNotFound, tenantID, kbID)
	}
	if err != nil {
		return nil, Watermark{}, fmt.Errorf("controlstore: revocation watermark: %w", err)
	}
	wm.UpdatedAt = wm.UpdatedAt.UTC()

	rows, err := tx.Query(ctx, `
SELECT epoch, retired, resource_ids_json, created_at
FROM knote_revocations
WHERE tenant_id = $1 AND kb_id = $2 AND epoch > $3
ORDER BY epoch
`, tenantID, kbID, afterEpoch)
	if err != nil {
		return nil, Watermark{}, fmt.Errorf("controlstore: query revocations: %w", err)
	}
	var out []RevocationEvent
	for rows.Next() {
		var ev RevocationEvent
		var resJSON []byte
		if err := rows.Scan(&ev.Epoch, &ev.Retired, &resJSON, &ev.CreatedAt); err != nil {
			rows.Close()
			return nil, Watermark{}, fmt.Errorf("controlstore: scan revocation: %w", err)
		}
		ev.CreatedAt = ev.CreatedAt.UTC()
		if len(resJSON) > 0 {
			if err := json.Unmarshal(resJSON, &ev.ResourceIDs); err != nil {
				rows.Close()
				return nil, Watermark{}, err
			}
		}
		out = append(out, ev)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, Watermark{}, err
	}
	rows.Close()
	return out, wm, nil
}

func (s *PostgresStore) PendingFGAOutbox(ctx context.Context, limit int) ([]FGAOutboxEntry, error) {
	if err := checkCtx(ctx); err != nil {
		return nil, err
	}
	if limit <= 0 {
		limit = 64
	}
	rows, err := s.pool.Query(ctx, `
SELECT id, tenant_id, kb_id, org_id, writes_json, deletes_json, created_at
FROM knote_fga_outbox
ORDER BY id ASC
LIMIT $1
`, limit)
	if err != nil {
		return nil, fmt.Errorf("controlstore: query outbox: %w", err)
	}
	var out []FGAOutboxEntry
	for rows.Next() {
		var (
			e            FGAOutboxEntry
			wJSON, dJSON []byte
		)
		if err := rows.Scan(&e.ID, &e.Scope.TenantID, &e.Scope.KnowledgeBaseID, &e.Scope.OrganizationID, &wJSON, &dJSON, &e.CreatedAt); err != nil {
			rows.Close()
			return nil, fmt.Errorf("controlstore: scan outbox: %w", err)
		}
		e.CreatedAt = e.CreatedAt.UTC()
		if len(wJSON) > 0 {
			if err := json.Unmarshal(wJSON, &e.Writes); err != nil {
				rows.Close()
				return nil, err
			}
		}
		if len(dJSON) > 0 {
			if err := json.Unmarshal(dJSON, &e.Deletes); err != nil {
				rows.Close()
				return nil, err
			}
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	return out, nil
}

func (s *PostgresStore) AckFGAOutbox(ctx context.Context, id int64) error {
	if err := checkCtx(ctx); err != nil {
		return err
	}
	if _, err := s.pool.Exec(ctx, `DELETE FROM knote_fga_outbox WHERE id = $1`, id); err != nil {
		return fmt.Errorf("controlstore: ack outbox %d: %w", id, err)
	}
	return nil
}

func (s *PostgresStore) AckFGAOutboxBatch(ctx context.Context, ids []int64) error {
	if err := checkCtx(ctx); err != nil {
		return err
	}
	if len(ids) == 0 {
		return nil
	}
	if _, err := s.pool.Exec(ctx, `DELETE FROM knote_fga_outbox WHERE id = ANY($1)`, ids); err != nil {
		return fmt.Errorf("controlstore: ack outbox batch: %w", err)
	}
	return nil
}

func (s *PostgresStore) DrainOutboxBatch(ctx context.Context, limit int, apply func(FGAOutboxEntry) error) (int, error) {
	if err := checkCtx(ctx); err != nil {
		return 0, err
	}
	if limit <= 0 {
		limit = 64
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return 0, fmt.Errorf("controlstore: begin outbox drain tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	rows, err := tx.Query(ctx, `
SELECT id, tenant_id, kb_id, org_id, writes_json, deletes_json, created_at
FROM knote_fga_outbox
ORDER BY id ASC
LIMIT $1
FOR UPDATE
`, limit)
	if err != nil {
		return 0, fmt.Errorf("controlstore: lock outbox batch: %w", err)
	}
	var entries []FGAOutboxEntry
	for rows.Next() {
		var (
			e            FGAOutboxEntry
			wJSON, dJSON []byte
		)
		if err := rows.Scan(&e.ID, &e.Scope.TenantID, &e.Scope.KnowledgeBaseID, &e.Scope.OrganizationID, &wJSON, &dJSON, &e.CreatedAt); err != nil {
			rows.Close()
			return 0, fmt.Errorf("controlstore: scan locked outbox: %w", err)
		}
		e.CreatedAt = e.CreatedAt.UTC()
		if len(wJSON) > 0 {
			if err := json.Unmarshal(wJSON, &e.Writes); err != nil {
				rows.Close()
				return 0, err
			}
		}
		if len(dJSON) > 0 {
			if err := json.Unmarshal(dJSON, &e.Deletes); err != nil {
				rows.Close()
				return 0, err
			}
		}
		entries = append(entries, e)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, err
	}
	rows.Close()
	if len(entries) == 0 {
		return 0, nil
	}

	ackedIDs := make([]int64, 0, len(entries))
	var applyErr error
	for _, e := range entries {
		if err := apply(e); err != nil {
			applyErr = err
			break
		}
		ackedIDs = append(ackedIDs, e.ID)
	}
	if len(ackedIDs) > 0 {
		if _, err := tx.Exec(ctx, `DELETE FROM knote_fga_outbox WHERE id = ANY($1)`, ackedIDs); err != nil {
			if applyErr != nil {
				return 0, applyErr
			}
			return 0, fmt.Errorf("controlstore: delete drained outbox batch: %w", err)
		}
		if err := tx.Commit(ctx); err != nil {
			if applyErr != nil {
				return 0, applyErr
			}
			return 0, fmt.Errorf("controlstore: commit drained outbox batch: %w", err)
		}
	}
	return len(ackedIDs), applyErr
}

func (s *PostgresStore) AuthoritativeTuples(ctx context.Context, tenantID, kbID string) ([]authz.Tuple, error) {
	if err := checkCtx(ctx); err != nil {
		return nil, err
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, fmt.Errorf("controlstore: begin authoritative tuples tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var wm Watermark
	wm.Scope.TenantID = tenantID
	wm.Scope.KnowledgeBaseID = kbID
	err = tx.QueryRow(ctx, `
SELECT org_id, catalog_revision, authz_epoch, updated_at
FROM knote_knowledge_bases
WHERE tenant_id = $1 AND kb_id = $2
`, tenantID, kbID).Scan(&wm.Scope.OrganizationID, &wm.CatalogRevision, &wm.AuthzEpoch, &wm.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("%w: knowledge base %s/%s", ErrNotFound, tenantID, kbID)
	}
	if err != nil {
		return nil, fmt.Errorf("controlstore: authoritative tuples watermark: %w", err)
	}
	wm.UpdatedAt = wm.UpdatedAt.UTC()

	st := &kbState{
		Watermark: wm,
		Folders:   make(map[string]FolderRecord),
		Documents: make(map[protocol.ResourceID]DocumentRecord),
		ACLGrants: make(map[string]ACLGrant),
	}

	fRows, err := tx.Query(ctx, `
SELECT folder_path, parent_folder_path, depth, authz_object, created_at
FROM knote_folders
WHERE tenant_id = $1 AND kb_id = $2
`, tenantID, kbID)
	if err != nil {
		return nil, fmt.Errorf("controlstore: authoritative folders: %w", err)
	}
	for fRows.Next() {
		var f FolderRecord
		if err := fRows.Scan(&f.FolderPath, &f.ParentFolderPath, &f.Depth, &f.AuthzObject, &f.CreatedAt); err != nil {
			fRows.Close()
			return nil, fmt.Errorf("controlstore: scan folder: %w", err)
		}
		f.CreatedAt = f.CreatedAt.UTC()
		st.Folders[f.FolderPath] = f
	}
	if err := fRows.Err(); err != nil {
		fRows.Close()
		return nil, err
	}
	fRows.Close()

	// Load only structural fields (omit chunk_vectors_json and chunk_text).
	docs, err := queryDocuments(ctx, tx, wm.Scope, `
SELECT doc_id, doc_entity_id, source_key, display_path, folder_path, parent_authz_object, authz_object,
       title, content_digest, size_bytes, etag, state, '{}'::jsonb, cross_claims_json,
       '', '{}'::jsonb, updated_by, updated_at
FROM knote_documents
WHERE tenant_id = $1 AND kb_id = $2 AND state = $3
`, tenantID, kbID, string(DocumentStateActive))
	if err != nil {
		return nil, err
	}
	docIDs := make([]string, 0, len(docs))
	for _, doc := range docs {
		st.Documents[doc.DocID] = doc
		docIDs = append(docIDs, string(doc.DocID))
	}
	if len(docIDs) > 0 {
		cRows, err := tx.Query(ctx, `
SELECT doc_id, ordinal, chunk_id, statement_entity_id, part_of_claim_id
FROM knote_document_chunks
WHERE tenant_id = $1 AND kb_id = $2 AND doc_id = ANY($3)
ORDER BY doc_id, ordinal
`, tenantID, kbID, docIDs)
		if err != nil {
			return nil, fmt.Errorf("controlstore: authoritative chunk ids: %w", err)
		}
		for cRows.Next() {
			var docIDStr, chunkIDStr, stmtIDStr, partOfIDStr string
			var ordinal int
			if err := cRows.Scan(&docIDStr, &ordinal, &chunkIDStr, &stmtIDStr, &partOfIDStr); err != nil {
				cRows.Close()
				return nil, fmt.Errorf("controlstore: scan authoritative chunk id: %w", err)
			}
			docID := protocol.ResourceID(docIDStr)
			doc := st.Documents[docID]
			doc.Chunks = append(doc.Chunks, ChunkRecord{
				Ordinal:           ordinal,
				ChunkID:           protocol.ResourceID(chunkIDStr),
				StatementEntityID: protocol.ResourceID(stmtIDStr),
				PartOfClaimID:     protocol.ResourceID(partOfIDStr),
			})
			st.Documents[docID] = doc
		}
		if err := cRows.Err(); err != nil {
			cRows.Close()
			return nil, err
		}
		cRows.Close()
	}

	aRows, err := tx.Query(ctx, `
SELECT object_ref, relation, subject_ref, granted_by, granted_at
FROM knote_acl_grants
WHERE tenant_id = $1 AND kb_id = $2
`, tenantID, kbID)
	if err != nil {
		return nil, fmt.Errorf("controlstore: authoritative acl grants: %w", err)
	}
	for aRows.Next() {
		var g ACLGrant
		if err := aRows.Scan(&g.ObjectRef, &g.Relation, &g.SubjectRef, &g.GrantedBy, &g.GrantedAt); err != nil {
			aRows.Close()
			return nil, fmt.Errorf("controlstore: scan acl grant: %w", err)
		}
		g.GrantedAt = g.GrantedAt.UTC()
		st.ACLGrants[aclGrantMapKey(g.ObjectRef, g.Relation, g.SubjectRef)] = g
	}
	if err := aRows.Err(); err != nil {
		aRows.Close()
		return nil, err
	}
	aRows.Close()

	return authoritativeTuplesFromState(st)
}

func (s *PostgresStore) ListDocumentRevisions(ctx context.Context, tenantID, kbID, rawPath string, limit int) ([]DocumentRevisionRecord, error) {
	if err := checkCtx(ctx); err != nil {
		return nil, err
	}
	sourceKey, displayPath, _, err := NormalizeDocumentPath(rawPath)
	if err != nil {
		return nil, err
	}
	docID, err := protocol.NewStableResourceID(tenantID, kbID, protocol.ResourceDocument, sourceKey)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	if limit <= 0 || limit > DefaultMaxDocumentRevisions {
		limit = DefaultMaxDocumentRevisions
	}
	var exists int
	if err := s.pool.QueryRow(ctx, `
SELECT 1 FROM knote_documents
WHERE tenant_id = $1 AND kb_id = $2 AND doc_id = $3 AND state = 'active'
`, tenantID, kbID, string(docID)).Scan(&exists); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("%w: document %q", ErrNotFound, displayPath)
		}
		return nil, fmt.Errorf("controlstore: lookup active document for revisions: %w", err)
	}
	rows, err := s.pool.Query(ctx, `
SELECT revision, doc_id, source_key, display_path, title, content_digest,
       size_bytes, etag, operation, updated_by, created_at
FROM knote_document_revisions
WHERE tenant_id = $1 AND kb_id = $2 AND doc_id = $3
ORDER BY revision DESC
LIMIT $4
`, tenantID, kbID, string(docID), limit)
	if err != nil {
		return nil, fmt.Errorf("controlstore: query document revisions: %w", err)
	}
	defer rows.Close()
	out := make([]DocumentRevisionRecord, 0)
	for rows.Next() {
		var r DocumentRevisionRecord
		var docIDStr, digestStr string
		if err := rows.Scan(&r.Revision, &docIDStr, &r.SourceKey, &r.DisplayPath, &r.Title,
			&digestStr, &r.SizeBytes, &r.ETag, &r.Operation, &r.UpdatedBy, &r.CreatedAt); err != nil {
			return nil, fmt.Errorf("controlstore: scan document revision: %w", err)
		}
		r.DocID = protocol.ResourceID(docIDStr)
		r.ContentDigest = protocol.ContentDigest(digestStr)
		r.CreatedAt = r.CreatedAt.UTC()
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *PostgresStore) GetDocumentRevision(ctx context.Context, tenantID, kbID, rawPath string, revision int64) (DocumentRevisionRecord, error) {
	if err := checkCtx(ctx); err != nil {
		return DocumentRevisionRecord{}, err
	}
	if revision <= 0 {
		return DocumentRevisionRecord{}, fmt.Errorf("%w: revision must be positive", ErrInvalidInput)
	}
	sourceKey, displayPath, _, err := NormalizeDocumentPath(rawPath)
	if err != nil {
		return DocumentRevisionRecord{}, err
	}
	docID, err := protocol.NewStableResourceID(tenantID, kbID, protocol.ResourceDocument, sourceKey)
	if err != nil {
		return DocumentRevisionRecord{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	var exists int
	if err := s.pool.QueryRow(ctx, `
SELECT 1 FROM knote_documents
WHERE tenant_id = $1 AND kb_id = $2 AND doc_id = $3 AND state = 'active'
`, tenantID, kbID, string(docID)).Scan(&exists); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return DocumentRevisionRecord{}, fmt.Errorf("%w: document %q", ErrNotFound, displayPath)
		}
		return DocumentRevisionRecord{}, fmt.Errorf("controlstore: lookup active document for revision: %w", err)
	}
	var r DocumentRevisionRecord
	var docIDStr, digestStr string
	if err := s.pool.QueryRow(ctx, `
SELECT revision, doc_id, source_key, display_path, title, content_digest,
       size_bytes, etag, operation, updated_by, created_at
FROM knote_document_revisions
WHERE tenant_id = $1 AND kb_id = $2 AND doc_id = $3 AND revision = $4
`, tenantID, kbID, string(docID), revision).Scan(&r.Revision, &docIDStr, &r.SourceKey, &r.DisplayPath, &r.Title,
		&digestStr, &r.SizeBytes, &r.ETag, &r.Operation, &r.UpdatedBy, &r.CreatedAt); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return DocumentRevisionRecord{}, fmt.Errorf("%w: revision %d for document %q", ErrNotFound, revision, displayPath)
		}
		return DocumentRevisionRecord{}, fmt.Errorf("controlstore: get document revision: %w", err)
	}
	r.DocID = protocol.ResourceID(docIDStr)
	r.ContentDigest = protocol.ContentDigest(digestStr)
	r.CreatedAt = r.CreatedAt.UTC()
	return r, nil
}

func (s *PostgresStore) OutboxStats(ctx context.Context) (OutboxStats, error) {
	if err := checkCtx(ctx); err != nil {
		return OutboxStats{}, err
	}
	var count int64
	var oldest *time.Time
	if err := s.pool.QueryRow(ctx, `SELECT COUNT(*), MIN(created_at) FROM knote_fga_outbox`).Scan(&count, &oldest); err != nil {
		return OutboxStats{}, fmt.Errorf("controlstore: query outbox stats: %w", err)
	}
	var st OutboxStats
	st.PendingCount = count
	if oldest != nil && !oldest.IsZero() {
		st.OldestAt = oldest.UTC()
	}
	return st, nil
}

func (s *PostgresStore) ReferencedBlobs(ctx context.Context) (map[protocol.ContentDigest]struct{}, error) {
	if err := checkCtx(ctx); err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `
SELECT DISTINCT content_digest FROM (
    SELECT content_digest FROM knote_documents WHERE content_digest <> ''
    UNION
    SELECT content_digest FROM knote_document_revisions WHERE content_digest <> ''
) AS refs
`)
	if err != nil {
		return nil, fmt.Errorf("controlstore: query referenced blobs: %w", err)
	}
	refs := make(map[protocol.ContentDigest]struct{})
	for rows.Next() {
		var dig string
		if err := rows.Scan(&dig); err != nil {
			rows.Close()
			return nil, fmt.Errorf("controlstore: scan referenced blob: %w", err)
		}
		if dig != "" {
			refs[protocol.ContentDigest(dig)] = struct{}{}
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	return refs, nil
}

func (s *PostgresStore) CreateAccessToken(ctx context.Context, req CreateAccessTokenRequest) (AccessTokenRecord, error) {
	if err := checkCtx(ctx); err != nil {
		return AccessTokenRecord{}, err
	}
	norm, err := normalizeCreateAccessTokenRequest(req)
	if err != nil {
		return AccessTokenRecord{}, err
	}
	kbsJSON, err := json.Marshal(norm.AllowedKBs)
	if err != nil {
		return AccessTokenRecord{}, fmt.Errorf("controlstore: marshal allowed_kbs: %w", err)
	}
	if len(norm.AllowedKBs) == 0 {
		kbsJSON = []byte("[]")
	}
	now := s.now().UTC()
	var insertedID string
	err = s.pool.QueryRow(ctx, `
INSERT INTO knote_access_tokens (
    tenant_id, token_id, name, principal_id, secret_hash, read_only,
    allowed_kbs_json, agent_id, created_by, created_at, expires_at
) VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8, $9, $10, $11)
ON CONFLICT (tenant_id, token_id) DO NOTHING
RETURNING token_id
`, norm.TenantID, norm.TokenID, norm.Name, norm.PrincipalID, norm.SecretHash, norm.ReadOnly,
		string(kbsJSON), norm.AgentID, norm.CreatedBy, now, norm.ExpiresAt).Scan(&insertedID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return AccessTokenRecord{}, fmt.Errorf("%w: access token %q already exists", ErrConflict, norm.TokenID)
		}
		return AccessTokenRecord{}, fmt.Errorf("controlstore: insert access token: %w", err)
	}
	return AccessTokenRecord{
		TenantID:    norm.TenantID,
		TokenID:     norm.TokenID,
		Name:        norm.Name,
		PrincipalID: norm.PrincipalID,
		SecretHash:  norm.SecretHash,
		ReadOnly:    norm.ReadOnly,
		AllowedKBs:  append([]string(nil), norm.AllowedKBs...),
		AgentID:     norm.AgentID,
		CreatedBy:   norm.CreatedBy,
		CreatedAt:   now,
		ExpiresAt:   cloneOptionalTime(norm.ExpiresAt),
	}, nil
}

func scanAccessTokenRow(row pgx.Row) (AccessTokenRecord, error) {
	var rec AccessTokenRecord
	var kbsRaw []byte
	var expiresAt, revokedAt *time.Time
	if err := row.Scan(
		&rec.TenantID, &rec.TokenID, &rec.Name, &rec.PrincipalID, &rec.SecretHash,
		&rec.ReadOnly, &kbsRaw, &rec.AgentID, &rec.CreatedBy, &rec.CreatedAt,
		&expiresAt, &revokedAt, &rec.RevokedBy,
	); err != nil {
		return AccessTokenRecord{}, err
	}
	if len(kbsRaw) > 0 {
		var kbs []string
		if err := json.Unmarshal(kbsRaw, &kbs); err != nil {
			return AccessTokenRecord{}, fmt.Errorf("controlstore: unmarshal allowed_kbs: %w", err)
		}
		if len(kbs) > 0 {
			rec.AllowedKBs = kbs
		}
	}
	rec.CreatedAt = rec.CreatedAt.UTC()
	rec.ExpiresAt = cloneOptionalTime(expiresAt)
	rec.RevokedAt = cloneOptionalTime(revokedAt)
	return rec, nil
}

func (s *PostgresStore) GetAccessToken(ctx context.Context, tenantID, tokenID string) (AccessTokenRecord, error) {
	if err := checkCtx(ctx); err != nil {
		return AccessTokenRecord{}, err
	}
	tenantID = strings.TrimSpace(tenantID)
	tokenID = strings.TrimSpace(tokenID)
	if err := validateIdentifierToken("tenant_id", tenantID); err != nil {
		return AccessTokenRecord{}, err
	}
	if err := validateAccessTokenID(tokenID); err != nil {
		return AccessTokenRecord{}, err
	}
	row := s.pool.QueryRow(ctx, `
SELECT tenant_id, token_id, name, principal_id, secret_hash, read_only,
       allowed_kbs_json, agent_id, created_by, created_at, expires_at, revoked_at, revoked_by
FROM knote_access_tokens
WHERE tenant_id = $1 AND token_id = $2
`, tenantID, tokenID)
	rec, err := scanAccessTokenRow(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return AccessTokenRecord{}, fmt.Errorf("%w: access token %q", ErrNotFound, tokenID)
		}
		return AccessTokenRecord{}, fmt.Errorf("controlstore: get access token: %w", err)
	}
	return rec, nil
}

func (s *PostgresStore) ListAccessTokens(ctx context.Context, tenantID, principalID string) ([]AccessTokenRecord, error) {
	if err := checkCtx(ctx); err != nil {
		return nil, err
	}
	tenantID = strings.TrimSpace(tenantID)
	if err := validateIdentifierToken("tenant_id", tenantID); err != nil {
		return nil, err
	}
	principalID = strings.TrimSpace(principalID)
	if principalID != "" {
		if err := authz.ValidateConcreteUserID(principalID); err != nil {
			return nil, fmt.Errorf("%w: principal_id: %v", ErrInvalidInput, err)
		}
	}
	var (
		rows pgx.Rows
		err  error
	)
	if principalID == "" {
		rows, err = s.pool.Query(ctx, `
SELECT tenant_id, token_id, name, principal_id, secret_hash, read_only,
       allowed_kbs_json, agent_id, created_by, created_at, expires_at, revoked_at, revoked_by
FROM knote_access_tokens
WHERE tenant_id = $1
ORDER BY created_at DESC, token_id ASC
`, tenantID)
	} else {
		rows, err = s.pool.Query(ctx, `
SELECT tenant_id, token_id, name, principal_id, secret_hash, read_only,
       allowed_kbs_json, agent_id, created_by, created_at, expires_at, revoked_at, revoked_by
FROM knote_access_tokens
WHERE tenant_id = $1 AND principal_id = $2
ORDER BY created_at DESC, token_id ASC
`, tenantID, principalID)
	}
	if err != nil {
		return nil, fmt.Errorf("controlstore: list access tokens: %w", err)
	}
	defer rows.Close()
	out := make([]AccessTokenRecord, 0)
	for rows.Next() {
		rec, err := scanAccessTokenRow(rows)
		if err != nil {
			return nil, fmt.Errorf("controlstore: scan access token: %w", err)
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *PostgresStore) RevokeAccessToken(ctx context.Context, tenantID, tokenID, actor string) (AccessTokenRecord, error) {
	if err := checkCtx(ctx); err != nil {
		return AccessTokenRecord{}, err
	}
	tenantID = strings.TrimSpace(tenantID)
	tokenID = strings.TrimSpace(tokenID)
	if err := validateIdentifierToken("tenant_id", tenantID); err != nil {
		return AccessTokenRecord{}, err
	}
	if err := validateAccessTokenID(tokenID); err != nil {
		return AccessTokenRecord{}, err
	}
	actor = normalizeRevokeActor(actor)
	if err := validatePrintableText("actor", actor, maxAccessTokenActor); err != nil {
		return AccessTokenRecord{}, err
	}
	now := s.now().UTC()
	row := s.pool.QueryRow(ctx, `
UPDATE knote_access_tokens
SET revoked_at = COALESCE(revoked_at, $3),
    revoked_by = CASE WHEN revoked_at IS NULL THEN $4 ELSE revoked_by END
WHERE tenant_id = $1 AND token_id = $2
RETURNING tenant_id, token_id, name, principal_id, secret_hash, read_only,
          allowed_kbs_json, agent_id, created_by, created_at, expires_at, revoked_at, revoked_by
`, tenantID, tokenID, now, actor)
	rec, err := scanAccessTokenRow(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return AccessTokenRecord{}, fmt.Errorf("%w: access token %q", ErrNotFound, tokenID)
		}
		return AccessTokenRecord{}, fmt.Errorf("controlstore: revoke access token: %w", err)
	}
	return rec, nil
}
