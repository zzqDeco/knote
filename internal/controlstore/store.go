package controlstore

import (
	"context"
	"errors"
	"fmt"
	"time"
	"unicode"

	"github.com/zzqDeco/knote/internal/authz"
	"github.com/zzqDeco/knote/internal/markdown"
	"github.com/zzqDeco/knote/internal/protocol"
)

var (
	ErrNotFound     = errors.New("controlstore: resource not found")
	ErrConflict     = errors.New("controlstore: concurrent modification or etag mismatch")
	ErrInvalidInput = errors.New("controlstore: invalid input")
	ErrLastAdmin    = errors.New("controlstore: cannot remove the last organization admin")
)

// DocumentState represents the lifecycle state of a managed document record.
type DocumentState string

const (
	DocumentStateActive  DocumentState = "active"
	DocumentStateRetired DocumentState = "retired"
)

// Scope identifies a tenant knowledge base and its owning OpenFGA organization.
type Scope struct {
	TenantID        string `json:"tenant_id"`
	KnowledgeBaseID string `json:"knowledge_base_id"`
	OrganizationID  string `json:"organization_id"`
}

// Validate checks that all scope identifiers are non-empty safe tokens.
func (s Scope) Validate() error {
	for name, val := range map[string]string{
		"tenant_id":         s.TenantID,
		"knowledge_base_id": s.KnowledgeBaseID,
		"organization_id":   s.OrganizationID,
	} {
		if err := validateIdentifierToken(name, val); err != nil {
			return err
		}
	}
	return nil
}

func validateIdentifierToken(name, val string) error {
	if val == "" || len(val) > 128 {
		return fmt.Errorf("%w: %s must be between 1 and 128 characters", ErrInvalidInput, name)
	}
	for _, r := range val {
		if unicode.IsSpace(r) || unicode.IsControl(r) || r == ':' || r == '#' || r == '*' || r == '/' || r == '\\' {
			return fmt.Errorf("%w: %s contains invalid character %q", ErrInvalidInput, name, r)
		}
	}
	return nil
}

// Watermark captures the authoritative monotonic catalog revision and
// authorization epoch for one knowledge base.
type Watermark struct {
	Scope           Scope     `json:"scope"`
	CatalogRevision int64     `json:"catalog_revision"`
	AuthzEpoch      int64     `json:"authz_epoch"`
	UpdatedAt       time.Time `json:"updated_at"`
}

// ProjectionVersion returns the canonical ResourceVersions.Projection token
// ("prj_<32hex>") bound monotonically to CatalogRevision.
func (w Watermark) ProjectionVersion() string {
	rev := w.CatalogRevision
	if rev < 0 {
		rev = 0
	}
	return fmt.Sprintf("prj_%032x", uint64(rev))
}

// ACLWatermark returns the canonical AuthorizationContext.ACLWatermark token
// bound to AuthzEpoch.
func (w Watermark) ACLWatermark() string {
	return fmt.Sprintf("acl_%d", w.AuthzEpoch)
}

// FolderRecord represents one directory in the acyclic 8-level folder DAG.
type FolderRecord struct {
	FolderPath       string    `json:"folder_path"`
	ParentFolderPath string    `json:"parent_folder_path"`
	Depth            int       `json:"depth"`
	AuthzObject      string    `json:"authz_object"`
	CreatedAt        time.Time `json:"created_at"`
}

// ChunkRecord stores one parsed structure-aware chunk and its deterministic
// graph identifiers for a managed document.
type ChunkRecord struct {
	Ordinal           int                    `json:"ordinal"`
	ChunkKey          string                 `json:"chunk_key"`
	ChunkID           protocol.ResourceID    `json:"chunk_id"`
	StatementEntityID protocol.ResourceID    `json:"statement_entity_id"`
	PartOfClaimID     protocol.ResourceID    `json:"part_of_claim_id"`
	PartOfClaimText   string                 `json:"part_of_claim_text"`
	PartOfClaimDigest protocol.ContentDigest `json:"part_of_claim_digest"`
	HeadingPath       string                 `json:"heading_path,omitempty"`
	Span              [2]int                 `json:"span"`
	LineSpan          [2]int                 `json:"line_span"`
	ChunkDigest       protocol.ContentDigest `json:"chunk_digest"`
	Text              string                 `json:"text"`
}

// CrossClaimRecord represents a resolved cross-document Claim edge emitted from
// a document chunk to another active document's Document entity.
type CrossClaimRecord struct {
	ClaimID         protocol.ResourceID              `json:"claim_id"`
	ClaimKey        string                           `json:"claim_key"`
	SourceDocID     protocol.ResourceID              `json:"source_doc_id"`
	SourceChunkID   protocol.ResourceID              `json:"source_chunk_id"`
	SubjectEntityID protocol.ResourceID              `json:"subject_entity_id"`
	Predicate       protocol.ClaimPredicateSourceKey `json:"predicate"`
	PredicateKey    protocol.ClaimPredicateKey       `json:"predicate_key"`
	TargetDocID     protocol.ResourceID              `json:"target_doc_id"`
	TargetSourceKey string                           `json:"target_source_key"`
	ObjectEntityID  protocol.ResourceID              `json:"object_entity_id"`
	Text            string                           `json:"text"`
	ContentDigest   protocol.ContentDigest           `json:"content_digest"`
}

// DocumentRecord is the complete authoritative control-plane representation of
// a single managed Markdown document.
type DocumentRecord struct {
	Scope             Scope                                `json:"scope"`
	DocID             protocol.ResourceID                  `json:"doc_id"`
	DocEntityID       protocol.ResourceID                  `json:"doc_entity_id"`
	SourceKey         string                               `json:"source_key"`
	DisplayPath       string                               `json:"display_path"`
	FolderPath        string                               `json:"folder_path"`
	ParentAuthzObject string                               `json:"parent_authz_object"`
	AuthzObject       string                               `json:"authz_object"`
	Title             string                               `json:"title"`
	ContentDigest     protocol.ContentDigest               `json:"content_digest"`
	SizeBytes         int64                                `json:"size_bytes"`
	ETag              string                               `json:"etag"`
	State             DocumentState                        `json:"state"`
	Frontmatter       markdown.Frontmatter                 `json:"frontmatter"`
	ChunkCount        int                                  `json:"chunk_count,omitempty"`
	Chunks            []ChunkRecord                        `json:"chunks"`
	CrossClaims       []CrossClaimRecord                   `json:"cross_claims,omitempty"`
	EmbeddingModel    string                               `json:"embedding_model,omitempty"`
	ChunkVectors      map[protocol.ContentDigest][]float64 `json:"chunk_vectors,omitempty"`
	UpdatedBy         string                               `json:"updated_by"`
	UpdatedAt         time.Time                            `json:"updated_at"`
}

// DefaultMaxDocumentRevisions bounds retained historical snapshots per document
// so CAS blob storage remains bounded while still protecting recent edits for rollback.
const DefaultMaxDocumentRevisions = 50

// DocumentRevisionRecord captures one immutable point-in-time snapshot of a
// managed document backed by its SHA-256 CAS blob in objectstore.
type DocumentRevisionRecord struct {
	Revision      int64                  `json:"revision"`
	DocID         protocol.ResourceID    `json:"doc_id"`
	SourceKey     string                 `json:"source_key"`
	DisplayPath   string                 `json:"display_path"`
	Title         string                 `json:"title"`
	ContentDigest protocol.ContentDigest `json:"content_digest"`
	SizeBytes     int64                  `json:"size_bytes"`
	ETag          string                 `json:"etag"`
	Operation     string                 `json:"operation"` // "create", "update", "move"
	UpdatedBy     string                 `json:"updated_by,omitempty"`
	CreatedAt     time.Time              `json:"created_at"`
}

// UpsertDocumentRequest describes a single-document create or update mutation.
type UpsertDocumentRequest struct {
	Scope          Scope
	Path           string
	RawMarkdown    string
	ContentDigest  protocol.ContentDigest
	IfMatchETag    string
	CreateOnly     bool
	EmbeddingModel string
	ChunkVectors   map[protocol.ContentDigest][]float64
	UpdatedBy      string
}

// MutationResult captures the transactional outcome of a document mutation,
// including the emitted OpenFGA tuple delta and invalidated resource IDs.
type MutationResult struct {
	Document             DocumentRecord
	Watermark            Watermark
	OutboxID             int64
	TupleWrites          []authz.Tuple
	TupleDeletes         []authz.Tuple
	InvalidatedResources []protocol.ResourceID
}

// ACLGrant records one authoritative non-structural ReBAC grant in the ledger.
type ACLGrant struct {
	ObjectRef  string    `json:"object_ref"`
	Relation   string    `json:"relation"`
	SubjectRef string    `json:"subject_ref"`
	GrantedBy  string    `json:"granted_by"`
	GrantedAt  time.Time `json:"granted_at"`
}

// ACLMutationRequest atomically updates ACL grants in the ledger and outbox.
type ACLMutationRequest struct {
	Scope                Scope
	Writes               []ACLGrant
	Deletes              []authz.Tuple
	Actor                string
	PreventEmptyOrgAdmin bool
}

// FGAOutboxEntry stores a deterministic batch of OpenFGA tuple changes pending
// synchronization to the ReBAC engine.
type FGAOutboxEntry struct {
	ID        int64         `json:"id"`
	Scope     Scope         `json:"scope"`
	Writes    []authz.Tuple `json:"writes,omitempty"`
	Deletes   []authz.Tuple `json:"deletes,omitempty"`
	CreatedAt time.Time     `json:"created_at"`
}

// RevocationEvent records a cluster-wide epoch revocation or retirement entry.
type RevocationEvent struct {
	Epoch       int64                 `json:"epoch"`
	Retired     bool                  `json:"retired"`
	ResourceIDs []protocol.ResourceID `json:"resource_ids"`
	CreatedAt   time.Time             `json:"created_at"`
}

// ChangelogDelta delivers incremental document additions, updates, and removals
// since a replica's previous catalog revision.
type ChangelogDelta struct {
	Watermark     Watermark             `json:"watermark"`
	FullReset     bool                  `json:"full_reset"`
	UpsertedDocs  []DocumentRecord      `json:"upserted_docs,omitempty"`
	RemovedDocIDs []protocol.ResourceID `json:"removed_doc_ids,omitempty"`
}

// OutboxStats summarizes pending OpenFGA outbox depth and oldest entry age.
type OutboxStats struct {
	PendingCount int64     `json:"pending_count"`
	OldestAt     time.Time `json:"oldest_at,omitempty"`
}

// AccessTokenRecord stores one managed Personal / Agent Access Token (PAT)
// metadata row alongside its SHA-256 secret hash (never plaintext).
type AccessTokenRecord struct {
	TenantID    string     `json:"tenant_id"`
	TokenID     string     `json:"token_id"`
	Name        string     `json:"name"`
	PrincipalID string     `json:"principal_id"`
	SecretHash  string     `json:"secret_hash"`
	ReadOnly    bool       `json:"read_only,omitempty"`
	AllowedKBs  []string   `json:"allowed_kbs,omitempty"`
	AgentID     string     `json:"agent_id,omitempty"`
	CreatedBy   string     `json:"created_by"`
	CreatedAt   time.Time  `json:"created_at"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	RevokedAt   *time.Time `json:"revoked_at,omitempty"`
	RevokedBy   string     `json:"revoked_by,omitempty"`
}

// CreateAccessTokenRequest describes a new managed access token row to persist.
type CreateAccessTokenRequest struct {
	TenantID    string
	TokenID     string
	Name        string
	PrincipalID string
	SecretHash  string
	ReadOnly    bool
	AllowedKBs  []string
	AgentID     string
	CreatedBy   string
	ExpiresAt   *time.Time
}

// Store is the transactional relational control plane backing online document
// CRUD, dynamic cross-document graph maintenance, ACL ledgers, OpenFGA outbox
// synchronization, and multi-replica incremental index feeds.
type Store interface {
	EnsureKnowledgeBase(ctx context.Context, scope Scope) (Watermark, error)
	ListKnowledgeBases(ctx context.Context, tenantID string) ([]Scope, error)
	CurrentWatermark(ctx context.Context, tenantID, kbID string) (Watermark, error)

	UpsertDocument(ctx context.Context, req UpsertDocumentRequest) (MutationResult, error)
	DeleteDocument(ctx context.Context, scope Scope, rawPath string, ifMatchETag string, actor string) (MutationResult, error)
	MoveDocument(ctx context.Context, scope Scope, fromPath, toPath, rawMarkdown string, contentDigest protocol.ContentDigest, ifMatchETag string, actor string) (MutationResult, error)

	GetDocumentByPath(ctx context.Context, tenantID, kbID, rawPath string) (DocumentRecord, error)
	GetDocumentByID(ctx context.Context, tenantID, kbID string, docID protocol.ResourceID) (DocumentRecord, error)
	ListDocuments(ctx context.Context, tenantID, kbID, pathPrefix string) ([]DocumentRecord, error)
	ListFolders(ctx context.Context, tenantID, kbID, pathPrefix string) ([]FolderRecord, error)
	ListDocumentRevisions(ctx context.Context, tenantID, kbID, rawPath string, limit int) ([]DocumentRevisionRecord, error)
	GetDocumentRevision(ctx context.Context, tenantID, kbID, rawPath string, revision int64) (DocumentRevisionRecord, error)

	LoadCatalogSnapshot(ctx context.Context, tenantID, kbID string) (Watermark, []DocumentRecord, error)
	LoadCatalogDelta(ctx context.Context, tenantID, kbID string, afterRevision int64) (ChangelogDelta, error)

	EnsureFolder(ctx context.Context, scope Scope, rawFolderPath string) (FolderRecord, []authz.Tuple, int64, error)
	ListACLGrants(ctx context.Context, tenantID, kbID, objectRef string) ([]ACLGrant, error)
	ApplyACLMutation(ctx context.Context, req ACLMutationRequest) (Watermark, int64, error)

	RecordRevocation(ctx context.Context, scope Scope, resourceIDs []protocol.ResourceID, retire bool, actor string) (Watermark, error)
	ListRevocationsSince(ctx context.Context, tenantID, kbID string, afterEpoch int64) ([]RevocationEvent, Watermark, error)

	PendingFGAOutbox(ctx context.Context, limit int) ([]FGAOutboxEntry, error)
	AckFGAOutbox(ctx context.Context, id int64) error
	OutboxStats(ctx context.Context) (OutboxStats, error)

	AuthoritativeTuples(ctx context.Context, tenantID, kbID string) ([]authz.Tuple, error)
	ReferencedBlobs(ctx context.Context) (map[protocol.ContentDigest]struct{}, error)

	CreateAccessToken(ctx context.Context, req CreateAccessTokenRequest) (AccessTokenRecord, error)
	GetAccessToken(ctx context.Context, tenantID, tokenID string) (AccessTokenRecord, error)
	ListAccessTokens(ctx context.Context, tenantID, principalID string) ([]AccessTokenRecord, error)
	RevokeAccessToken(ctx context.Context, tenantID, tokenID, actor string) (AccessTokenRecord, error)

	Close() error
}

// ReconcileResult reports the outcome of reconciling authoritative controlstore
// tuples into an OpenFGA store.
type ReconcileResult struct {
	AuthoritativeCount int `json:"authoritative_count"`
	WrittenCount       int `json:"written_count"`
	DeletedCount       int `json:"deleted_count"`
}

// NeedsOpenFGAReconcile checks whether the canonical knowledge-base
// organization tuple exists in the OpenFGA store; when missing (e.g. a newly
// bootstrapped store or restarted ephemeral OpenFGA instance), a full
// authoritative tuple replay is required.
func NeedsOpenFGAReconcile(
	ctx context.Context,
	scope Scope,
	storeID string,
	reader authz.TupleReader,
) (bool, error) {
	if err := scope.Validate(); err != nil {
		return false, err
	}
	if reader == nil {
		return false, fmt.Errorf("%w: tuple reader is required", ErrInvalidInput)
	}
	found, err := reader.ReadTuples(ctx, storeID, kbOrganizationTuple(scope))
	if err != nil {
		return false, err
	}
	return len(found) == 0, nil
}

// ReconcileOpenFGA drains pending outbox entries and reconciles the complete
// authoritative structural + ACL tuple snapshot for scope into OpenFGA. When
// prune is true, tuples present in the store outside the authoritative snapshot
// are deleted as well.
func ReconcileOpenFGA(
	ctx context.Context,
	store Store,
	scope Scope,
	storeID, modelID string,
	reader authz.TupleReader,
	writer authz.TupleWriter,
	prune bool,
) (ReconcileResult, error) {
	if store == nil || reader == nil || writer == nil {
		return ReconcileResult{}, fmt.Errorf("%w: store, tuple reader, and tuple writer are required", ErrInvalidInput)
	}
	if err := scope.Validate(); err != nil {
		return ReconcileResult{}, err
	}
	const drainBatch = 128
	for round := 0; round < 64; round++ {
		n, err := DrainFGAOutbox(ctx, store, storeID, modelID, writer, drainBatch)
		if err != nil {
			return ReconcileResult{}, err
		}
		if n < drainBatch {
			break
		}
	}

	want, err := store.AuthoritativeTuples(ctx, scope.TenantID, scope.KnowledgeBaseID)
	if err != nil {
		return ReconcileResult{}, err
	}
	have, err := reader.ReadTuples(ctx, storeID, authz.Tuple{})
	if err != nil {
		return ReconcileResult{}, err
	}

	haveSet := make(map[authz.Tuple]struct{}, len(have))
	for _, t := range have {
		haveSet[t] = struct{}{}
	}
	wantSet := make(map[authz.Tuple]struct{}, len(want))
	for _, t := range want {
		wantSet[t] = struct{}{}
	}

	var writes []authz.Tuple
	for _, t := range want {
		if _, exists := haveSet[t]; !exists {
			writes = append(writes, t)
		}
	}
	var deletes []authz.Tuple
	if prune {
		pruneKeepSet := make(map[authz.Tuple]struct{}, len(wantSet))
		for t := range wantSet {
			pruneKeepSet[t] = struct{}{}
		}
		allScopes, err := store.ListKnowledgeBases(ctx, "")
		if err != nil {
			return ReconcileResult{}, fmt.Errorf("list knowledge bases for prune: %w", err)
		}
		for _, sc := range allScopes {
			if sc.TenantID == scope.TenantID && sc.KnowledgeBaseID == scope.KnowledgeBaseID {
				continue
			}
			otherTuples, err := store.AuthoritativeTuples(ctx, sc.TenantID, sc.KnowledgeBaseID)
			if err != nil {
				return ReconcileResult{}, fmt.Errorf("load authoritative tuples for sibling kb %s/%s: %w", sc.TenantID, sc.KnowledgeBaseID, err)
			}
			for _, t := range otherTuples {
				pruneKeepSet[t] = struct{}{}
			}
		}
		for _, t := range have {
			if _, keep := pruneKeepSet[t]; !keep {
				deletes = append(deletes, t)
			}
		}
	}
	sortTuples(writes)
	sortTuples(deletes)

	if len(writes) > 0 || len(deletes) > 0 {
		if err := writer.ApplyTupleChanges(ctx, authz.TupleWriteRequest{
			StoreID:              storeID,
			AuthorizationModelID: modelID,
			Writes:               writes,
			Deletes:              deletes,
		}); err != nil {
			return ReconcileResult{}, fmt.Errorf("apply reconciled tuples: %w", err)
		}
	}
	return ReconcileResult{
		AuthoritativeCount: len(want),
		WrittenCount:       len(writes),
		DeletedCount:       len(deletes),
	}, nil
}

// batchOutboxAcker is an optional Store extension allowing DrainFGAOutbox to
// acknowledge an entire batch of applied outbox IDs in a single persistence
// round-trip instead of N individual deletes/fsyncs.
type batchOutboxAcker interface {
	AckFGAOutboxBatch(ctx context.Context, ids []int64) error
}

// transactionalOutboxDrainer is an optional Store extension (implemented by
// PostgresStore) that claims a FIFO batch under FOR UPDATE so concurrent
// replicas serialize outbox replay without duplicate writes or out-of-order
// grant/revoke application, and deletes all applied IDs in one SQL statement.
type transactionalOutboxDrainer interface {
	DrainOutboxBatch(ctx context.Context, limit int, apply func(FGAOutboxEntry) error) (int, error)
}

// DrainFGAOutbox flushes up to limit pending OpenFGA outbox entries in strict
// FIFO order through writer and acknowledges each applied entry.
func DrainFGAOutbox(
	ctx context.Context,
	store Store,
	storeID, modelID string,
	writer authz.TupleWriter,
	limit int,
) (int, error) {
	if store == nil || writer == nil {
		return 0, fmt.Errorf("%w: store and tuple writer are required", ErrInvalidInput)
	}
	if limit <= 0 {
		limit = 64
	}
	applyEntry := func(entry FGAOutboxEntry) error {
		if len(entry.Writes) == 0 && len(entry.Deletes) == 0 {
			return nil
		}
		req := authz.TupleWriteRequest{
			StoreID:              storeID,
			AuthorizationModelID: modelID,
			Writes:               entry.Writes,
			Deletes:              entry.Deletes,
		}
		if err := writer.ApplyTupleChanges(ctx, req); err != nil {
			return fmt.Errorf("apply outbox %d: %w", entry.ID, err)
		}
		return nil
	}
	if drainer, ok := store.(transactionalOutboxDrainer); ok {
		return drainer.DrainOutboxBatch(ctx, limit, applyEntry)
	}

	entries, err := store.PendingFGAOutbox(ctx, limit)
	if err != nil {
		return 0, err
	}
	if len(entries) == 0 {
		return 0, nil
	}
	if batchAcker, ok := store.(batchOutboxAcker); ok {
		ackedIDs := make([]int64, 0, len(entries))
		var applyErr error
		for _, entry := range entries {
			if err := applyEntry(entry); err != nil {
				applyErr = err
				break
			}
			ackedIDs = append(ackedIDs, entry.ID)
		}
		if len(ackedIDs) > 0 {
			if ackErr := batchAcker.AckFGAOutboxBatch(ctx, ackedIDs); ackErr != nil {
				if applyErr != nil {
					return 0, applyErr
				}
				return 0, fmt.Errorf("ack outbox batch: %w", ackErr)
			}
		}
		return len(ackedIDs), applyErr
	}

	applied := 0
	for _, entry := range entries {
		if err := applyEntry(entry); err != nil {
			return applied, err
		}
		if err := store.AckFGAOutbox(ctx, entry.ID); err != nil {
			return applied, fmt.Errorf("ack outbox %d: %w", entry.ID, err)
		}
		applied++
	}
	return applied, nil
}
