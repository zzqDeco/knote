package authorized

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/zzqDeco/knote/internal/authz"
	"github.com/zzqDeco/knote/internal/controlstore"
	"github.com/zzqDeco/knote/internal/markdown"
	"github.com/zzqDeco/knote/internal/objectstore"
	"github.com/zzqDeco/knote/internal/protocol"
)

var (
	// ErrDocumentConflict indicates an optimistic concurrency ETag mismatch,
	// CreateOnly collision, or move target collision for an authorized writer.
	ErrDocumentConflict = errors.New("document conflict")
	// ErrDocumentInvalidInput indicates malformed path, empty body, or invalid
	// read slice parameters.
	ErrDocumentInvalidInput = errors.New("invalid document input")
	// ErrReadOnlyInstance indicates a mutating operation was attempted against
	// a gateway mounted in read-only mode.
	ErrReadOnlyInstance = errors.New("instance is configured read-only")
)

const (
	defaultOutboxDrainLimit = 128
	maxOutboxDrainRounds    = 64
)

// DocumentEmbedder produces dense vector embeddings for document chunks at
// write time so hybrid retrieval can immediately score new/updated content.
type DocumentEmbedder interface {
	Model() string
	Embed(ctx context.Context, texts []string) ([][]float64, error)
}

// DocumentManagerOptions configures account-permissioned online document
// navigation and CRUD over controlstore.Store + objectstore.Store + OpenFGA.
type DocumentManagerOptions struct {
	Control              controlstore.Store
	Objects              objectstore.Store
	Authorizer           authz.Authorizer
	TupleWriter          authz.TupleWriter
	Scope                controlstore.Scope
	StoreID              string
	AuthorizationModelID string
	Embedder             DocumentEmbedder
	ReadOnly             bool
	OutboxDrainLimit     int
}

// DocumentSummary is the authorized catalog metadata returned for each visible
// document in ListDocuments.
type DocumentSummary struct {
	Path          string    `json:"path"`
	SourceKey     string    `json:"source_key"`
	DocID         string    `json:"doc_id"`
	Title         string    `json:"title"`
	FolderPath    string    `json:"folder_path,omitempty"`
	ETag          string    `json:"etag"`
	ContentDigest string    `json:"content_digest"`
	SizeBytes     int64     `json:"size_bytes"`
	ChunkCount    int       `json:"chunk_count"`
	UpdatedBy     string    `json:"updated_by,omitempty"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// FolderSummary is an authorized directory visible to the calling principal.
type FolderSummary struct {
	Path  string `json:"path"`
	Depth int    `json:"depth"`
}

// ListDocumentsResult lists authorized folders and documents under an optional
// path prefix with zero existence leakage for unauthorized paths.
type ListDocumentsResult struct {
	PathPrefix string            `json:"path_prefix,omitempty"`
	Folders    []FolderSummary   `json:"folders"`
	Documents  []DocumentSummary `json:"documents"`
}

// ReadDocumentRequest requests a full document (or a historical revision when
// Revision > 0) or a heading/line slice.
type ReadDocumentRequest struct {
	Path      string `json:"path"`
	Revision  int64  `json:"revision,omitempty"`
	Heading   string `json:"heading,omitempty"`
	StartLine int    `json:"start_line,omitempty"`
	EndLine   int    `json:"end_line,omitempty"`
}

// ReadDocumentResult returns cryptographically verified Markdown content,
// optimistic concurrency ETag, outline headings, and line span.
type ReadDocumentResult struct {
	Path          string               `json:"path"`
	SourceKey     string               `json:"source_key"`
	DocID         string               `json:"doc_id"`
	Revision      int64                `json:"revision,omitempty"`
	Title         string               `json:"title"`
	ETag          string               `json:"etag"`
	ContentDigest string               `json:"content_digest"`
	SizeBytes     int64                `json:"size_bytes"`
	TotalLines    int                  `json:"total_lines"`
	LineSpan      [2]int               `json:"line_span"`
	Headings      []string             `json:"headings"`
	Content       string               `json:"content"`
	Frontmatter   markdown.Frontmatter `json:"frontmatter,omitempty"`
	UpdatedBy     string               `json:"updated_by,omitempty"`
	UpdatedAt     time.Time            `json:"updated_at"`
}

// DocumentRevisionSummary is the authorized metadata for one retained snapshot
// returned by ListRevisions.
type DocumentRevisionSummary struct {
	Revision      int64     `json:"revision"`
	DocID         string    `json:"doc_id"`
	Path          string    `json:"path"`
	Title         string    `json:"title"`
	ETag          string    `json:"etag"`
	ContentDigest string    `json:"content_digest"`
	SizeBytes     int64     `json:"size_bytes"`
	Operation     string    `json:"operation"`
	UpdatedBy     string    `json:"updated_by,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
}

// ListRevisionsResult returns retained document revisions newest-first.
type ListRevisionsResult struct {
	Path      string                    `json:"path"`
	DocID     string                    `json:"doc_id"`
	Revisions []DocumentRevisionSummary `json:"revisions"`
}

// RestoreDocumentRequest rolls an active document back to a retained historical
// revision by writing a new forward revision with verified CAS content.
type RestoreDocumentRequest struct {
	Path        string `json:"path"`
	Revision    int64  `json:"revision"`
	IfMatchETag string `json:"if_match,omitempty"`
}

// PutDocumentRequest creates or updates a managed Markdown document.
type PutDocumentRequest struct {
	Path        string `json:"path"`
	Content     string `json:"content"`
	IfMatchETag string `json:"if_match,omitempty"`
	CreateOnly  bool   `json:"create_only,omitempty"`
}

// DocumentTextEdit describes one exact UTF-8 search-and-replace mutation.
type DocumentTextEdit struct {
	OldText    string `json:"old_text"`
	NewText    string `json:"new_text"`
	ReplaceAll bool   `json:"replace_all,omitempty"`
}

// PatchDocumentRequest incrementally updates an existing Markdown document by
// either replacing a heading section OR applying sequential exact text edits.
type PatchDocumentRequest struct {
	Path        string             `json:"path"`
	Heading     string             `json:"heading,omitempty"`
	Content     string             `json:"content,omitempty"`
	Edits       []DocumentTextEdit `json:"edits,omitempty"`
	IfMatchETag string             `json:"if_match,omitempty"`
}

// PutDocumentResult captures the committed control-plane metadata after
// PutDocument or MoveDocument.
type PutDocumentResult struct {
	Created         bool      `json:"created"`
	Path            string    `json:"path"`
	SourceKey       string    `json:"source_key"`
	DocID           string    `json:"doc_id"`
	Title           string    `json:"title"`
	ETag            string    `json:"etag"`
	ContentDigest   string    `json:"content_digest"`
	SizeBytes       int64     `json:"size_bytes"`
	ChunkCount      int       `json:"chunk_count"`
	CrossClaimCount int       `json:"cross_claim_count"`
	CatalogRevision int64     `json:"catalog_revision"`
	AuthzEpoch      int64     `json:"authz_epoch"`
	UpdatedBy       string    `json:"updated_by,omitempty"`
	UpdatedAt       time.Time `json:"updated_at"`
}

// DeleteDocumentResult captures the committed deletion metadata.
type DeleteDocumentResult struct {
	Deleted         bool   `json:"deleted"`
	Path            string `json:"path"`
	SourceKey       string `json:"source_key"`
	DocID           string `json:"doc_id"`
	CatalogRevision int64  `json:"catalog_revision"`
	AuthzEpoch      int64  `json:"authz_epoch"`
}

// documentWithoutVectorsReader is an optional controlstore extension that
// omits chunk_vectors_json when loading document metadata for ReadDocument.
type documentWithoutVectorsReader interface {
	GetDocumentWithoutVectors(ctx context.Context, tenantID, kbID, rawPath string) (controlstore.DocumentRecord, error)
}

// DocumentManager enforces fail-closed, anti-oracle ReBAC checks before every
// online document list, read, create, update, delete, or move operation.
type DocumentManager struct {
	control          controlstore.Store
	objects          objectstore.Store
	authorizer       authz.Authorizer
	tupleWriter      authz.TupleWriter
	scope            controlstore.Scope
	storeID          string
	modelID          string
	embedder         DocumentEmbedder
	readOnly         bool
	outboxDrainLimit int
}

// NewDocumentManager validates options and constructs a DocumentManager.
func NewDocumentManager(opts DocumentManagerOptions) (*DocumentManager, error) {
	if opts.Control == nil {
		return nil, fmt.Errorf("document manager requires controlstore.Store")
	}
	if opts.Objects == nil {
		return nil, fmt.Errorf("document manager requires objectstore.Store")
	}
	if opts.Authorizer == nil {
		return nil, fmt.Errorf("document manager requires authz.Authorizer")
	}
	if !opts.ReadOnly && opts.TupleWriter == nil {
		return nil, fmt.Errorf("writable document manager requires authz.TupleWriter")
	}
	if err := opts.Scope.Validate(); err != nil {
		return nil, fmt.Errorf("document manager scope: %w", err)
	}
	if strings.TrimSpace(opts.AuthorizationModelID) == "" {
		return nil, fmt.Errorf("document manager requires authorization_model_id")
	}
	if !opts.ReadOnly && strings.TrimSpace(opts.StoreID) == "" {
		return nil, fmt.Errorf("writable document manager requires store_id")
	}
	drainLimit := opts.OutboxDrainLimit
	if drainLimit <= 0 {
		drainLimit = defaultOutboxDrainLimit
	}
	return &DocumentManager{
		control:          opts.Control,
		objects:          opts.Objects,
		authorizer:       opts.Authorizer,
		tupleWriter:      opts.TupleWriter,
		scope:            opts.Scope,
		storeID:          opts.StoreID,
		modelID:          opts.AuthorizationModelID,
		embedder:         opts.Embedder,
		readOnly:         opts.ReadOnly,
		outboxDrainLimit: drainLimit,
	}, nil
}

// ReadOnly reports whether mutating operations are disabled on this manager.
func (m *DocumentManager) ReadOnly() bool {
	return m != nil && m.readOnly
}

// ListDocuments returns only folders and documents the principal can view
// under pathPrefix using ListObjects pushdown with BatchCheck fallback.
func (m *DocumentManager) ListDocuments(
	ctx context.Context,
	principalID string,
	pathPrefix string,
) (ListDocumentsResult, error) {
	if m == nil || ctx == nil {
		return ListDocumentsResult{}, ErrProtectedContentUnavailable
	}
	if err := ctx.Err(); err != nil {
		return ListDocumentsResult{}, err
	}
	userRef, err := validatePrincipalUserRef(principalID)
	if err != nil {
		return ListDocumentsResult{}, ErrProtectedContentUnavailable
	}

	normalizedPrefix := ""
	displayPrefix := ""
	if strings.TrimSpace(pathPrefix) != "" {
		normalizedPrefix, err = protocol.NormalizeQueryPathPrefix(pathPrefix)
		if err != nil {
			return ListDocumentsResult{}, fmt.Errorf("%w: %v", ErrDocumentInvalidInput, err)
		}
		displayPrefix = strings.TrimPrefix(normalizedPrefix, "sources/")
		if displayPrefix == "sources" {
			displayPrefix = ""
		}
	}

	docs, err := m.control.ListDocuments(ctx, m.scope.TenantID, m.scope.KnowledgeBaseID, normalizedPrefix)
	if err != nil {
		return ListDocumentsResult{}, mapControlError(err, ErrProtectedContentUnavailable)
	}
	folders, err := m.control.ListFolders(ctx, m.scope.TenantID, m.scope.KnowledgeBaseID, normalizedPrefix)
	if err != nil {
		return ListDocumentsResult{}, mapControlError(err, ErrProtectedContentUnavailable)
	}

	allowedDocs, err := m.filterAuthorizedDocuments(ctx, userRef, docs)
	if err != nil {
		return ListDocumentsResult{}, ErrProtectedContentUnavailable
	}

	// Build visible folder set: folders explicitly viewable by principal OR
	// ancestor folders of an already-visible document within the listed folders.
	visibleFolderPaths := make(map[string]struct{})
	for _, doc := range allowedDocs {
		if doc.FolderPath == "" {
			continue
		}
		parts := strings.Split(doc.FolderPath, "/")
		for i := range parts {
			visibleFolderPaths[strings.Join(parts[:i+1], "/")] = struct{}{}
		}
	}

	var foldersToCheck []controlstore.FolderRecord
	for _, f := range folders {
		if _, alreadyVisible := visibleFolderPaths[f.FolderPath]; alreadyVisible {
			continue
		}
		foldersToCheck = append(foldersToCheck, f)
	}
	if len(foldersToCheck) > 0 {
		objRefs := make([]string, len(foldersToCheck))
		for i, f := range foldersToCheck {
			objRefs[i] = f.AuthzObject
		}
		allowedMap, err := m.batchCheckObjects(ctx, userRef, authz.RelationCanView, objRefs)
		if err != nil {
			return ListDocumentsResult{}, ErrProtectedContentUnavailable
		}
		for _, f := range foldersToCheck {
			if allowedMap[f.AuthzObject] {
				visibleFolderPaths[f.FolderPath] = struct{}{}
			}
		}
	}

	folderSummaries := make([]FolderSummary, 0, len(visibleFolderPaths))
	for _, f := range folders {
		if _, ok := visibleFolderPaths[f.FolderPath]; !ok {
			continue
		}
		folderSummaries = append(folderSummaries, FolderSummary{
			Path:  f.FolderPath,
			Depth: f.Depth,
		})
	}
	sort.Slice(folderSummaries, func(i, j int) bool { return folderSummaries[i].Path < folderSummaries[j].Path })

	docSummaries := make([]DocumentSummary, 0, len(allowedDocs))
	for _, doc := range allowedDocs {
		chunkCount := doc.ChunkCount
		if chunkCount == 0 {
			chunkCount = len(doc.Chunks)
		}
		docSummaries = append(docSummaries, DocumentSummary{
			Path:          doc.DisplayPath,
			SourceKey:     doc.SourceKey,
			DocID:         string(doc.DocID),
			Title:         doc.Title,
			FolderPath:    doc.FolderPath,
			ETag:          doc.ETag,
			ContentDigest: string(doc.ContentDigest),
			SizeBytes:     doc.SizeBytes,
			ChunkCount:    chunkCount,
			UpdatedBy:     doc.UpdatedBy,
			UpdatedAt:     doc.UpdatedAt,
		})
	}
	sort.Slice(docSummaries, func(i, j int) bool { return docSummaries[i].Path < docSummaries[j].Path })

	return ListDocumentsResult{
		PathPrefix: displayPrefix,
		Folders:    folderSummaries,
		Documents:  docSummaries,
	}, nil
}

// ReadDocument checks live can_view permission BEFORE loading metadata or
// content, then verifies the immutable SHA-256 blob in objectstore and returns
// either the full document or the requested heading / 1-indexed line slice.
func (m *DocumentManager) ReadDocument(
	ctx context.Context,
	principalID string,
	req ReadDocumentRequest,
) (ReadDocumentResult, error) {
	if m == nil || ctx == nil {
		return ReadDocumentResult{}, ErrProtectedContentUnavailable
	}
	if err := ctx.Err(); err != nil {
		return ReadDocumentResult{}, err
	}
	userRef, err := validatePrincipalUserRef(principalID)
	if err != nil {
		return ReadDocumentResult{}, ErrProtectedContentUnavailable
	}

	sourceKey, _, _, err := controlstore.NormalizeDocumentPath(req.Path)
	if err != nil {
		return ReadDocumentResult{}, fmt.Errorf("%w: %v", ErrDocumentInvalidInput, err)
	}
	if req.Revision < 0 {
		return ReadDocumentResult{}, fmt.Errorf("%w: revision must be non-negative", ErrDocumentInvalidInput)
	}
	heading := strings.TrimSpace(req.Heading)
	if req.StartLine < 0 || req.EndLine < 0 {
		return ReadDocumentResult{}, fmt.Errorf("%w: start_line and end_line must be non-negative", ErrDocumentInvalidInput)
	}
	if req.EndLine > 0 && req.StartLine > req.EndLine {
		return ReadDocumentResult{}, fmt.Errorf("%w: start_line %d exceeds end_line %d", ErrDocumentInvalidInput, req.StartLine, req.EndLine)
	}
	if heading != "" && (req.StartLine > 0 || req.EndLine > 0) {
		return ReadDocumentResult{}, fmt.Errorf("%w: heading and start_line/end_line cannot be combined", ErrDocumentInvalidInput)
	}

	docID, err := protocol.NewStableResourceID(m.scope.TenantID, m.scope.KnowledgeBaseID, protocol.ResourceDocument, sourceKey)
	if err != nil {
		return ReadDocumentResult{}, fmt.Errorf("%w: %v", ErrDocumentInvalidInput, err)
	}
	docObj := authz.TypeDocument + ":" + string(docID)

	// Fail closed BEFORE touching controlstore/objectstore (anti-oracle).
	allowed, err := m.checkSingle(ctx, userRef, authz.RelationCanView, docObj)
	if err != nil || !allowed {
		return ReadDocumentResult{}, ErrProtectedContentUnavailable
	}

	var doc controlstore.DocumentRecord
	if reader, ok := m.control.(documentWithoutVectorsReader); ok {
		doc, err = reader.GetDocumentWithoutVectors(ctx, m.scope.TenantID, m.scope.KnowledgeBaseID, sourceKey)
	} else {
		doc, err = m.control.GetDocumentByPath(ctx, m.scope.TenantID, m.scope.KnowledgeBaseID, sourceKey)
	}
	if err != nil {
		return ReadDocumentResult{}, ErrProtectedContentUnavailable
	}

	readRevision := int64(0)
	digest := doc.ContentDigest
	etag := doc.ETag
	title := doc.Title
	sizeBytes := doc.SizeBytes
	updatedBy := doc.UpdatedBy
	updatedAt := doc.UpdatedAt
	chunks := doc.Chunks
	frontmatter := doc.Frontmatter
	if req.Revision > 0 {
		rev, err := m.control.GetDocumentRevision(ctx, m.scope.TenantID, m.scope.KnowledgeBaseID, sourceKey, req.Revision)
		if err != nil {
			return ReadDocumentResult{}, ErrProtectedContentUnavailable
		}
		readRevision = rev.Revision
		digest = rev.ContentDigest
		etag = rev.ETag
		title = rev.Title
		sizeBytes = rev.SizeBytes
		updatedBy = rev.UpdatedBy
		updatedAt = rev.CreatedAt
	}

	rawBytes, err := m.objects.GetBlob(ctx, objectstore.NamespaceBlobs, digest)
	if err != nil {
		return ReadDocumentResult{}, ErrProtectedContentUnavailable
	}
	raw := string(rawBytes)
	if protocol.NewContentDigest(raw) != digest {
		return ReadDocumentResult{}, ErrProtectedContentUnavailable
	}
	if req.Revision > 0 {
		parsed := markdown.Parse(raw, sourceKey, markdown.DefaultChunkLimit)
		frontmatter = parsed.Frontmatter
		chunks = make([]controlstore.ChunkRecord, len(parsed.Chunks))
		for i, ch := range parsed.Chunks {
			chunks[i] = controlstore.ChunkRecord{
				Ordinal:     i,
				HeadingPath: ch.HeadingPath,
				Span:        ch.Span,
				LineSpan:    ch.LineSpan,
				Text:        ch.Text,
			}
		}
	}

	lines := splitDocumentLines(raw)
	totalLines := len(lines)
	if totalLines == 0 {
		totalLines = 1
	}
	headings := uniqueDocumentHeadings(chunks)

	content := raw
	lineSpan := [2]int{1, totalLines}
	switch {
	case heading != "":
		sliced, span, ok := sliceDocumentByHeading(raw, chunks, heading)
		if !ok {
			return ReadDocumentResult{}, fmt.Errorf("%w: heading %q not found", ErrDocumentInvalidInput, heading)
		}
		content = sliced
		lineSpan = span
	case req.StartLine > 0 || req.EndLine > 0:
		start := req.StartLine
		if start == 0 {
			start = 1
		}
		end := req.EndLine
		if end == 0 || end > totalLines {
			end = totalLines
		}
		if start > totalLines || start > end {
			return ReadDocumentResult{}, fmt.Errorf("%w: line range %d-%d out of bounds (total_lines=%d)", ErrDocumentInvalidInput, start, end, totalLines)
		}
		content = strings.Join(lines[start-1:end], "\n")
		lineSpan = [2]int{start, end}
	}

	return ReadDocumentResult{
		Path:          doc.DisplayPath,
		SourceKey:     doc.SourceKey,
		DocID:         string(doc.DocID),
		Revision:      readRevision,
		Title:         title,
		ETag:          etag,
		ContentDigest: string(digest),
		SizeBytes:     sizeBytes,
		TotalLines:    totalLines,
		LineSpan:      lineSpan,
		Headings:      headings,
		Content:       content,
		Frontmatter:   frontmatter,
		UpdatedBy:     updatedBy,
		UpdatedAt:     updatedAt,
	}, nil
}

// ListRevisions checks live can_view permission BEFORE touching controlstore,
// then returns retained historical snapshots for the active document newest-first.
func (m *DocumentManager) ListRevisions(
	ctx context.Context,
	principalID string,
	rawPath string,
	limit int,
) (ListRevisionsResult, error) {
	if m == nil || ctx == nil {
		return ListRevisionsResult{}, ErrProtectedContentUnavailable
	}
	if err := ctx.Err(); err != nil {
		return ListRevisionsResult{}, err
	}
	userRef, err := validatePrincipalUserRef(principalID)
	if err != nil {
		return ListRevisionsResult{}, ErrProtectedContentUnavailable
	}
	if limit < 0 {
		return ListRevisionsResult{}, fmt.Errorf("%w: limit must be non-negative", ErrDocumentInvalidInput)
	}
	sourceKey, _, _, err := controlstore.NormalizeDocumentPath(rawPath)
	if err != nil {
		return ListRevisionsResult{}, fmt.Errorf("%w: %v", ErrDocumentInvalidInput, err)
	}
	docID, err := protocol.NewStableResourceID(m.scope.TenantID, m.scope.KnowledgeBaseID, protocol.ResourceDocument, sourceKey)
	if err != nil {
		return ListRevisionsResult{}, fmt.Errorf("%w: %v", ErrDocumentInvalidInput, err)
	}
	docObj := authz.TypeDocument + ":" + string(docID)

	// Fail closed BEFORE touching controlstore (anti-oracle).
	allowed, err := m.checkSingle(ctx, userRef, authz.RelationCanView, docObj)
	if err != nil || !allowed {
		return ListRevisionsResult{}, ErrProtectedContentUnavailable
	}

	doc, err := m.control.GetDocumentByPath(ctx, m.scope.TenantID, m.scope.KnowledgeBaseID, sourceKey)
	if err != nil {
		return ListRevisionsResult{}, ErrProtectedContentUnavailable
	}
	revs, err := m.control.ListDocumentRevisions(ctx, m.scope.TenantID, m.scope.KnowledgeBaseID, sourceKey, limit)
	if err != nil {
		return ListRevisionsResult{}, ErrProtectedContentUnavailable
	}
	out := make([]DocumentRevisionSummary, len(revs))
	for i, r := range revs {
		out[i] = DocumentRevisionSummary{
			Revision:      r.Revision,
			DocID:         string(r.DocID),
			Path:          doc.DisplayPath,
			Title:         r.Title,
			ETag:          r.ETag,
			ContentDigest: string(r.ContentDigest),
			SizeBytes:     r.SizeBytes,
			Operation:     r.Operation,
			UpdatedBy:     r.UpdatedBy,
			CreatedAt:     r.CreatedAt,
		}
	}
	return ListRevisionsResult{
		Path:      doc.DisplayPath,
		DocID:     string(doc.DocID),
		Revisions: out,
	}, nil
}

// RestoreDocument checks live can_edit permission BEFORE evaluating If-Match or
// revision existence, verifies the historical CAS blob, and commits the restored
// content as a new forward revision (never rewriting history).
func (m *DocumentManager) RestoreDocument(
	ctx context.Context,
	principalID string,
	req RestoreDocumentRequest,
) (PutDocumentResult, error) {
	if m == nil || ctx == nil {
		return PutDocumentResult{}, ErrProtectedContentUnavailable
	}
	if m.readOnly {
		return PutDocumentResult{}, ErrReadOnlyInstance
	}
	if err := ctx.Err(); err != nil {
		return PutDocumentResult{}, err
	}
	userRef, err := validatePrincipalUserRef(principalID)
	if err != nil {
		return PutDocumentResult{}, ErrProtectedContentUnavailable
	}
	if req.Revision <= 0 {
		return PutDocumentResult{}, fmt.Errorf("%w: revision must be positive", ErrDocumentInvalidInput)
	}
	sourceKey, displayPath, _, err := controlstore.NormalizeDocumentPath(req.Path)
	if err != nil {
		return PutDocumentResult{}, fmt.Errorf("%w: %v", ErrDocumentInvalidInput, err)
	}
	docID, err := protocol.NewStableResourceID(m.scope.TenantID, m.scope.KnowledgeBaseID, protocol.ResourceDocument, sourceKey)
	if err != nil {
		return PutDocumentResult{}, fmt.Errorf("%w: %v", ErrDocumentInvalidInput, err)
	}
	docObj := authz.TypeDocument + ":" + string(docID)

	// Fail closed BEFORE touching controlstore/objectstore or checking ETag (anti-oracle).
	allowed, err := m.checkSingle(ctx, userRef, authz.RelationCanEdit, docObj)
	if err != nil || !allowed {
		return PutDocumentResult{}, ErrProtectedContentUnavailable
	}

	existing, err := m.control.GetDocumentByPath(ctx, m.scope.TenantID, m.scope.KnowledgeBaseID, sourceKey)
	if err != nil {
		return PutDocumentResult{}, ErrProtectedContentUnavailable
	}
	ifMatch := strings.TrimSpace(req.IfMatchETag)
	if ifMatch != "" && existing.ETag != ifMatch {
		return PutDocumentResult{}, fmt.Errorf("%w: document %q etag mismatch", ErrDocumentConflict, displayPath)
	}

	rev, err := m.control.GetDocumentRevision(ctx, m.scope.TenantID, m.scope.KnowledgeBaseID, sourceKey, req.Revision)
	if err != nil {
		if errors.Is(err, controlstore.ErrNotFound) {
			return PutDocumentResult{}, fmt.Errorf("%w: revision %d not found for document %q", ErrDocumentInvalidInput, req.Revision, displayPath)
		}
		return PutDocumentResult{}, mapControlError(err, ErrProtectedContentUnavailable)
	}

	rawBytes, err := m.objects.GetBlob(ctx, objectstore.NamespaceBlobs, rev.ContentDigest)
	if err != nil {
		return PutDocumentResult{}, fmt.Errorf("load revision blob: %w", err)
	}
	restored := string(rawBytes)
	if protocol.NewContentDigest(restored) != rev.ContentDigest {
		return PutDocumentResult{}, ErrProtectedContentUnavailable
	}

	var (
		embeddingModel string
		chunkVectors   map[protocol.ContentDigest][]float64
	)
	if m.embedder != nil {
		embeddingModel, chunkVectors, err = m.embedDocumentChunksWithReuse(ctx, sourceKey, restored, &existing)
		if err != nil {
			return PutDocumentResult{}, fmt.Errorf("embed restored document chunks: %w", err)
		}
	}

	res, err := m.control.UpsertDocument(ctx, controlstore.UpsertDocumentRequest{
		Scope:          m.scope,
		Path:           sourceKey,
		RawMarkdown:    restored,
		ContentDigest:  rev.ContentDigest,
		IfMatchETag:    existing.ETag,
		EmbeddingModel: embeddingModel,
		ChunkVectors:   chunkVectors,
		UpdatedBy:      principalID,
	})
	if err != nil {
		return PutDocumentResult{}, mapControlError(err, ErrProtectedContentUnavailable)
	}
	if err := m.drainOutbox(ctx); err != nil {
		return PutDocumentResult{}, fmt.Errorf("sync authorization tuples: %w", err)
	}
	return putResultFromMutation(false, res), nil
}

// PutDocument authorizes can_edit BEFORE conflict checks (existing document
// can_edit, or deepest existing ancestor folder / KB can_edit for new files),
// stores immutable content in objectstore, commits the transactional catalog
// update, and synchronously drains the OpenFGA outbox.
func (m *DocumentManager) PutDocument(
	ctx context.Context,
	principalID string,
	req PutDocumentRequest,
) (PutDocumentResult, error) {
	if m == nil || ctx == nil {
		return PutDocumentResult{}, ErrProtectedContentUnavailable
	}
	if m.readOnly {
		return PutDocumentResult{}, ErrReadOnlyInstance
	}
	if err := ctx.Err(); err != nil {
		return PutDocumentResult{}, err
	}
	userRef, err := validatePrincipalUserRef(principalID)
	if err != nil {
		return PutDocumentResult{}, ErrProtectedContentUnavailable
	}
	sourceKey, _, folderChain, err := controlstore.NormalizeDocumentPath(req.Path)
	if err != nil {
		return PutDocumentResult{}, fmt.Errorf("%w: %v", ErrDocumentInvalidInput, err)
	}
	if strings.TrimSpace(req.Content) == "" {
		return PutDocumentResult{}, fmt.Errorf("%w: document content must not be empty", ErrDocumentInvalidInput)
	}

	existing, getErr := m.control.GetDocumentByPath(ctx, m.scope.TenantID, m.scope.KnowledgeBaseID, sourceKey)
	exists := false
	if getErr == nil {
		exists = true
	} else if !errors.Is(getErr, controlstore.ErrNotFound) {
		return PutDocumentResult{}, ErrProtectedContentUnavailable
	}

	// Anti-oracle: authorize BEFORE evaluating IfMatchETag or CreateOnly.
	var authTarget string
	if exists {
		authTarget = existing.AuthzObject
	} else {
		authTarget, err = m.deepestExistingParentObject(ctx, folderChain)
		if err != nil {
			return PutDocumentResult{}, ErrProtectedContentUnavailable
		}
	}
	allowed, err := m.checkSingle(ctx, userRef, authz.RelationCanEdit, authTarget)
	if err != nil || !allowed {
		return PutDocumentResult{}, ErrProtectedContentUnavailable
	}

	blobInfo, err := objectstore.PutBytes(ctx, m.objects, objectstore.NamespaceBlobs, []byte(req.Content))
	if err != nil {
		return PutDocumentResult{}, fmt.Errorf("store document blob: %w", err)
	}

	var (
		embeddingModel string
		chunkVectors   map[protocol.ContentDigest][]float64
	)
	if m.embedder != nil {
		var existingPtr *controlstore.DocumentRecord
		if exists {
			existingPtr = &existing
		}
		embeddingModel, chunkVectors, err = m.embedDocumentChunksWithReuse(ctx, sourceKey, req.Content, existingPtr)
		if err != nil {
			return PutDocumentResult{}, fmt.Errorf("embed document chunks: %w", err)
		}
	}

	res, err := m.control.UpsertDocument(ctx, controlstore.UpsertDocumentRequest{
		Scope:          m.scope,
		Path:           sourceKey,
		RawMarkdown:    req.Content,
		ContentDigest:  blobInfo.Digest,
		IfMatchETag:    strings.TrimSpace(req.IfMatchETag),
		CreateOnly:     req.CreateOnly,
		EmbeddingModel: embeddingModel,
		ChunkVectors:   chunkVectors,
		UpdatedBy:      principalID,
	})
	if err != nil {
		return PutDocumentResult{}, mapControlError(err, ErrProtectedContentUnavailable)
	}
	if err := m.drainOutbox(ctx); err != nil {
		return PutDocumentResult{}, fmt.Errorf("sync authorization tuples: %w", err)
	}

	return putResultFromMutation(!exists, res), nil
}

// PatchDocument authorizes live can_edit on the target document BEFORE reading
// controlstore or objectstore (anti-oracle), applies either a heading-section
// replacement or sequential exact text edits, reuses unchanged chunk embeddings,
// and commits atomically against existing.ETag to prevent lost-update races.
func (m *DocumentManager) PatchDocument(
	ctx context.Context,
	principalID string,
	req PatchDocumentRequest,
) (PutDocumentResult, error) {
	if m == nil || ctx == nil {
		return PutDocumentResult{}, ErrProtectedContentUnavailable
	}
	if m.readOnly {
		return PutDocumentResult{}, ErrReadOnlyInstance
	}
	if err := ctx.Err(); err != nil {
		return PutDocumentResult{}, err
	}
	userRef, err := validatePrincipalUserRef(principalID)
	if err != nil {
		return PutDocumentResult{}, ErrProtectedContentUnavailable
	}
	sourceKey, _, _, err := controlstore.NormalizeDocumentPath(req.Path)
	if err != nil {
		return PutDocumentResult{}, fmt.Errorf("%w: %v", ErrDocumentInvalidInput, err)
	}

	heading := strings.TrimSpace(req.Heading)
	hasHeading := heading != ""
	hasEdits := len(req.Edits) > 0
	if hasHeading == hasEdits {
		return PutDocumentResult{}, fmt.Errorf("%w: specify exactly one of heading or edits", ErrDocumentInvalidInput)
	}
	if hasEdits {
		if req.Content != "" {
			return PutDocumentResult{}, fmt.Errorf("%w: content cannot be combined with edits", ErrDocumentInvalidInput)
		}
		for i, edit := range req.Edits {
			if edit.OldText == "" {
				return PutDocumentResult{}, fmt.Errorf("%w: edits[%d].old_text must not be empty", ErrDocumentInvalidInput, i)
			}
			if edit.OldText == edit.NewText {
				return PutDocumentResult{}, fmt.Errorf("%w: edits[%d].old_text and new_text are identical", ErrDocumentInvalidInput, i)
			}
		}
	}

	docID, err := protocol.NewStableResourceID(m.scope.TenantID, m.scope.KnowledgeBaseID, protocol.ResourceDocument, sourceKey)
	if err != nil {
		return PutDocumentResult{}, fmt.Errorf("%w: %v", ErrDocumentInvalidInput, err)
	}
	docObj := authz.TypeDocument + ":" + string(docID)

	// Anti-oracle: authorize BEFORE reading existence, ETag, headings, or body.
	allowed, err := m.checkSingle(ctx, userRef, authz.RelationCanEdit, docObj)
	if err != nil || !allowed {
		return PutDocumentResult{}, ErrProtectedContentUnavailable
	}

	existing, err := m.control.GetDocumentByPath(ctx, m.scope.TenantID, m.scope.KnowledgeBaseID, sourceKey)
	if err != nil {
		return PutDocumentResult{}, ErrProtectedContentUnavailable
	}
	if reqETag := strings.TrimSpace(req.IfMatchETag); reqETag != "" && existing.ETag != reqETag {
		return PutDocumentResult{}, fmt.Errorf("%w: document %q etag mismatch", ErrDocumentConflict, existing.DisplayPath)
	}

	rawBytes, err := m.objects.GetBlob(ctx, objectstore.NamespaceBlobs, existing.ContentDigest)
	if err != nil {
		return PutDocumentResult{}, ErrProtectedContentUnavailable
	}
	raw := string(rawBytes)
	if protocol.NewContentDigest(raw) != existing.ContentDigest {
		return PutDocumentResult{}, ErrProtectedContentUnavailable
	}

	var patched string
	if hasHeading {
		patched, err = markdown.ReplaceHeadingSection(raw, heading, req.Content)
		if err != nil {
			return PutDocumentResult{}, fmt.Errorf("%w: %v", ErrDocumentInvalidInput, err)
		}
	} else {
		patched = raw
		for i, edit := range req.Edits {
			count := strings.Count(patched, edit.OldText)
			if count == 0 {
				return PutDocumentResult{}, fmt.Errorf("%w: edits[%d].old_text not found in document", ErrDocumentInvalidInput, i)
			}
			if count > 1 && !edit.ReplaceAll {
				return PutDocumentResult{}, fmt.Errorf("%w: edits[%d].old_text matched %d occurrences; provide more context or set replace_all=true", ErrDocumentInvalidInput, i, count)
			}
			if edit.ReplaceAll {
				patched = strings.ReplaceAll(patched, edit.OldText, edit.NewText)
			} else {
				patched = strings.Replace(patched, edit.OldText, edit.NewText, 1)
			}
		}
	}
	if strings.TrimSpace(patched) == "" {
		return PutDocumentResult{}, fmt.Errorf("%w: patched document content must not be empty", ErrDocumentInvalidInput)
	}

	blobInfo, err := objectstore.PutBytes(ctx, m.objects, objectstore.NamespaceBlobs, []byte(patched))
	if err != nil {
		return PutDocumentResult{}, fmt.Errorf("store patched document blob: %w", err)
	}

	var (
		embeddingModel string
		chunkVectors   map[protocol.ContentDigest][]float64
	)
	if m.embedder != nil {
		embeddingModel, chunkVectors, err = m.embedDocumentChunksWithReuse(ctx, sourceKey, patched, &existing)
		if err != nil {
			return PutDocumentResult{}, fmt.Errorf("embed patched document chunks: %w", err)
		}
	}

	// Always pin UpsertDocument to existing.ETag so concurrent writers cannot be
	// silently overwritten by a stale read-modify-write patch.
	res, err := m.control.UpsertDocument(ctx, controlstore.UpsertDocumentRequest{
		Scope:          m.scope,
		Path:           sourceKey,
		RawMarkdown:    patched,
		ContentDigest:  blobInfo.Digest,
		IfMatchETag:    existing.ETag,
		EmbeddingModel: embeddingModel,
		ChunkVectors:   chunkVectors,
		UpdatedBy:      principalID,
	})
	if err != nil {
		return PutDocumentResult{}, mapControlError(err, ErrProtectedContentUnavailable)
	}
	if err := m.drainOutbox(ctx); err != nil {
		return PutDocumentResult{}, fmt.Errorf("sync authorization tuples: %w", err)
	}
	return putResultFromMutation(false, res), nil
}

// DeleteDocument checks live can_edit on the target document BEFORE evaluating
// existence or If-Match, deletes it transactionally, and drains the FGA outbox.
func (m *DocumentManager) DeleteDocument(
	ctx context.Context,
	principalID string,
	rawPath string,
	ifMatchETag string,
) (DeleteDocumentResult, error) {
	if m == nil || ctx == nil {
		return DeleteDocumentResult{}, ErrProtectedContentUnavailable
	}
	if m.readOnly {
		return DeleteDocumentResult{}, ErrReadOnlyInstance
	}
	if err := ctx.Err(); err != nil {
		return DeleteDocumentResult{}, err
	}
	userRef, err := validatePrincipalUserRef(principalID)
	if err != nil {
		return DeleteDocumentResult{}, ErrProtectedContentUnavailable
	}
	sourceKey, displayPath, _, err := controlstore.NormalizeDocumentPath(rawPath)
	if err != nil {
		return DeleteDocumentResult{}, fmt.Errorf("%w: %v", ErrDocumentInvalidInput, err)
	}
	docID, err := protocol.NewStableResourceID(m.scope.TenantID, m.scope.KnowledgeBaseID, protocol.ResourceDocument, sourceKey)
	if err != nil {
		return DeleteDocumentResult{}, fmt.Errorf("%w: %v", ErrDocumentInvalidInput, err)
	}
	docObj := authz.TypeDocument + ":" + string(docID)

	// Fail closed BEFORE touching controlstore (anti-oracle).
	allowed, err := m.checkSingle(ctx, userRef, authz.RelationCanEdit, docObj)
	if err != nil || !allowed {
		return DeleteDocumentResult{}, ErrProtectedContentUnavailable
	}

	res, err := m.control.DeleteDocument(ctx, m.scope, sourceKey, strings.TrimSpace(ifMatchETag), principalID)
	if err != nil {
		return DeleteDocumentResult{}, mapControlError(err, ErrProtectedContentUnavailable)
	}
	if err := m.drainOutbox(ctx); err != nil {
		return DeleteDocumentResult{}, fmt.Errorf("sync authorization tuples: %w", err)
	}

	return DeleteDocumentResult{
		Deleted:         true,
		Path:            displayPath,
		SourceKey:       sourceKey,
		DocID:           string(docID),
		CatalogRevision: res.Watermark.CatalogRevision,
		AuthzEpoch:      res.Watermark.AuthzEpoch,
	}, nil
}

// MoveDocument checks live can_edit on BOTH source and destination BEFORE
// evaluating ETag or destination conflict, reloads verified content from
// objectstore, commits the atomic move, and drains the OpenFGA outbox.
func (m *DocumentManager) MoveDocument(
	ctx context.Context,
	principalID string,
	fromPath string,
	toPath string,
	ifMatchETag string,
) (PutDocumentResult, error) {
	if m == nil || ctx == nil {
		return PutDocumentResult{}, ErrProtectedContentUnavailable
	}
	if m.readOnly {
		return PutDocumentResult{}, ErrReadOnlyInstance
	}
	if err := ctx.Err(); err != nil {
		return PutDocumentResult{}, err
	}
	userRef, err := validatePrincipalUserRef(principalID)
	if err != nil {
		return PutDocumentResult{}, ErrProtectedContentUnavailable
	}
	fromSourceKey, _, _, err := controlstore.NormalizeDocumentPath(fromPath)
	if err != nil {
		return PutDocumentResult{}, fmt.Errorf("%w: from_path: %v", ErrDocumentInvalidInput, err)
	}
	toSourceKey, _, toFolderChain, err := controlstore.NormalizeDocumentPath(toPath)
	if err != nil {
		return PutDocumentResult{}, fmt.Errorf("%w: to_path: %v", ErrDocumentInvalidInput, err)
	}
	if fromSourceKey == toSourceKey {
		return PutDocumentResult{}, fmt.Errorf("%w: source and destination paths are identical", ErrDocumentInvalidInput)
	}

	fromDocID, err := protocol.NewStableResourceID(m.scope.TenantID, m.scope.KnowledgeBaseID, protocol.ResourceDocument, fromSourceKey)
	if err != nil {
		return PutDocumentResult{}, fmt.Errorf("%w: %v", ErrDocumentInvalidInput, err)
	}
	fromDocObj := authz.TypeDocument + ":" + string(fromDocID)

	// 1. Check can_edit on source document first (anti-oracle).
	allowedSrc, err := m.checkSingle(ctx, userRef, authz.RelationCanEdit, fromDocObj)
	if err != nil || !allowedSrc {
		return PutDocumentResult{}, ErrProtectedContentUnavailable
	}

	// 2. Check can_edit on destination (existing dest doc OR deepest existing
	//    dest ancestor folder / KB) BEFORE exposing any 409 conflict.
	var destAuthTarget string
	existingDest, destErr := m.control.GetDocumentByPath(ctx, m.scope.TenantID, m.scope.KnowledgeBaseID, toSourceKey)
	switch {
	case destErr == nil:
		destAuthTarget = existingDest.AuthzObject
	case errors.Is(destErr, controlstore.ErrNotFound):
		destAuthTarget, err = m.deepestExistingParentObject(ctx, toFolderChain)
		if err != nil {
			return PutDocumentResult{}, ErrProtectedContentUnavailable
		}
	default:
		return PutDocumentResult{}, ErrProtectedContentUnavailable
	}
	allowedDest, err := m.checkSingle(ctx, userRef, authz.RelationCanEdit, destAuthTarget)
	if err != nil || !allowedDest {
		return PutDocumentResult{}, ErrProtectedContentUnavailable
	}

	// 3. Load source metadata and tamper-verified content blob.
	fromDoc, err := m.control.GetDocumentByPath(ctx, m.scope.TenantID, m.scope.KnowledgeBaseID, fromSourceKey)
	if err != nil {
		return PutDocumentResult{}, ErrProtectedContentUnavailable
	}
	rawBytes, err := m.objects.GetBlob(ctx, objectstore.NamespaceBlobs, fromDoc.ContentDigest)
	if err != nil {
		return PutDocumentResult{}, ErrProtectedContentUnavailable
	}

	res, err := m.control.MoveDocument(
		ctx,
		m.scope,
		fromSourceKey,
		toSourceKey,
		string(rawBytes),
		fromDoc.ContentDigest,
		strings.TrimSpace(ifMatchETag),
		principalID,
	)
	if err != nil {
		return PutDocumentResult{}, mapControlError(err, ErrProtectedContentUnavailable)
	}
	if err := m.drainOutbox(ctx); err != nil {
		return PutDocumentResult{}, fmt.Errorf("sync authorization tuples: %w", err)
	}

	return putResultFromMutation(false, res), nil
}

func (m *DocumentManager) filterAuthorizedDocuments(
	ctx context.Context,
	userRef string,
	docs []controlstore.DocumentRecord,
) ([]controlstore.DocumentRecord, error) {
	if len(docs) == 0 {
		return nil, nil
	}
	if lister, ok := m.authorizer.(authz.ObjectLister); ok {
		res, err := lister.ListObjects(ctx, authz.ListObjectsRequest{
			User:                 userRef,
			Relation:             authz.RelationCanView,
			Type:                 authz.TypeDocument,
			AuthorizationModelID: m.modelID,
			Consistency:          authz.ConsistencyHigherConsistency,
		})
		if err == nil && !res.Truncated {
			allowedSet := make(map[string]struct{}, len(res.Objects))
			for _, obj := range res.Objects {
				allowedSet[obj] = struct{}{}
			}
			out := make([]controlstore.DocumentRecord, 0, len(docs))
			for _, doc := range docs {
				if _, ok := allowedSet[doc.AuthzObject]; ok {
					out = append(out, doc)
				}
			}
			return out, nil
		}
	}

	objRefs := make([]string, len(docs))
	for i, doc := range docs {
		objRefs[i] = doc.AuthzObject
	}
	allowedMap, err := m.batchCheckObjects(ctx, userRef, authz.RelationCanView, objRefs)
	if err != nil {
		return nil, err
	}
	out := make([]controlstore.DocumentRecord, 0, len(docs))
	for _, doc := range docs {
		if allowedMap[doc.AuthzObject] {
			out = append(out, doc)
		}
	}
	return out, nil
}

func (m *DocumentManager) batchCheckObjects(
	ctx context.Context,
	userRef string,
	relation string,
	objects []string,
) (map[string]bool, error) {
	allowed := make(map[string]bool, len(objects))
	for start := 0; start < len(objects); start += authz.MaxBatchChecks {
		end := start + authz.MaxBatchChecks
		if end > len(objects) {
			end = len(objects)
		}
		chunk := objects[start:end]
		checks := make([]authz.BatchCheckItem, len(chunk))
		corrToObj := make(map[string]string, len(chunk))
		for i, obj := range chunk {
			cid := fmt.Sprintf("c-%d", i)
			checks[i] = authz.BatchCheckItem{
				CorrelationID: cid,
				User:          userRef,
				Relation:      relation,
				Object:        obj,
			}
			corrToObj[cid] = obj
		}
		decisions, err := m.authorizer.BatchCheck(ctx, authz.BatchCheckRequest{
			AuthorizationModelID: m.modelID,
			Consistency:          authz.ConsistencyHigherConsistency,
			Checks:               checks,
		})
		if err != nil {
			return nil, err
		}
		if len(decisions) != len(checks) {
			return nil, authz.ErrIncompleteResponse
		}
		for _, dec := range decisions {
			if dec.AuthorizationModelID != m.modelID {
				return nil, authz.ErrModelMismatch
			}
			if obj, ok := corrToObj[dec.CorrelationID]; ok {
				allowed[obj] = dec.Allowed
			}
		}
	}
	return allowed, nil
}

func (m *DocumentManager) checkSingle(
	ctx context.Context,
	userRef string,
	relation string,
	objectRef string,
) (bool, error) {
	dec, err := m.authorizer.Check(ctx, authz.CheckRequest{
		User:                 userRef,
		Relation:             relation,
		Object:               objectRef,
		AuthorizationModelID: m.modelID,
		Consistency:          authz.ConsistencyHigherConsistency,
	})
	if err != nil {
		return false, err
	}
	if dec.AuthorizationModelID != m.modelID {
		return false, authz.ErrModelMismatch
	}
	return dec.Allowed, nil
}

func (m *DocumentManager) deepestExistingParentObject(
	ctx context.Context,
	folderChain []string,
) (string, error) {
	kbObj := authz.TypeKnowledgeBase + ":" + m.scope.KnowledgeBaseID
	if len(folderChain) == 0 {
		return kbObj, nil
	}
	folders, err := m.control.ListFolders(ctx, m.scope.TenantID, m.scope.KnowledgeBaseID, "")
	if err != nil {
		return "", err
	}
	byPath := make(map[string]controlstore.FolderRecord, len(folders))
	for _, f := range folders {
		byPath[f.FolderPath] = f
	}
	for i := len(folderChain) - 1; i >= 0; i-- {
		if existing, ok := byPath[folderChain[i]]; ok {
			return existing.AuthzObject, nil
		}
	}
	return kbObj, nil
}

func (m *DocumentManager) embedDocumentChunksWithReuse(
	ctx context.Context,
	sourceKey string,
	rawMarkdown string,
	existing *controlstore.DocumentRecord,
) (string, map[protocol.ContentDigest][]float64, error) {
	parsed := markdown.Parse(rawMarkdown, sourceKey, markdown.DefaultChunkLimit)
	if len(parsed.Chunks) == 0 {
		return "", nil, nil
	}
	modelName := m.embedder.Model()
	var reusable map[protocol.ContentDigest][]float64
	if existing != nil && existing.EmbeddingModel == modelName && len(existing.ChunkVectors) > 0 {
		reusable = existing.ChunkVectors
	}

	out := make(map[protocol.ContentDigest][]float64, len(parsed.Chunks))
	missingDigests := make([]protocol.ContentDigest, 0, len(parsed.Chunks))
	missingTexts := make([]string, 0, len(parsed.Chunks))
	seen := make(map[protocol.ContentDigest]struct{}, len(parsed.Chunks))

	for _, ch := range parsed.Chunks {
		dig := protocol.NewContentDigest(ch.Text)
		if _, dup := seen[dig]; dup {
			continue
		}
		seen[dig] = struct{}{}
		if vec, ok := reusable[dig]; ok && len(vec) > 0 {
			cp := make([]float64, len(vec))
			copy(cp, vec)
			out[dig] = cp
			continue
		}
		missingDigests = append(missingDigests, dig)
		missingTexts = append(missingTexts, ch.Text)
	}

	if len(missingTexts) > 0 {
		vecs, err := m.embedder.Embed(ctx, missingTexts)
		if err != nil {
			return "", nil, err
		}
		if len(vecs) != len(missingDigests) {
			return "", nil, fmt.Errorf("embedder returned %d vectors for %d chunks", len(vecs), len(missingDigests))
		}
		for i, dig := range missingDigests {
			out[dig] = vecs[i]
		}
	}
	return modelName, out, nil
}

func (m *DocumentManager) drainOutbox(ctx context.Context) error {
	for round := 0; round < maxOutboxDrainRounds; round++ {
		n, err := controlstore.DrainFGAOutbox(ctx, m.control, m.storeID, m.modelID, m.tupleWriter, m.outboxDrainLimit)
		if err != nil {
			return err
		}
		if n < m.outboxDrainLimit {
			return nil
		}
	}
	return fmt.Errorf("openfga outbox drain did not converge within %d rounds", maxOutboxDrainRounds)
}

func putResultFromMutation(created bool, res controlstore.MutationResult) PutDocumentResult {
	return PutDocumentResult{
		Created:         created,
		Path:            res.Document.DisplayPath,
		SourceKey:       res.Document.SourceKey,
		DocID:           string(res.Document.DocID),
		Title:           res.Document.Title,
		ETag:            res.Document.ETag,
		ContentDigest:   string(res.Document.ContentDigest),
		SizeBytes:       res.Document.SizeBytes,
		ChunkCount:      len(res.Document.Chunks),
		CrossClaimCount: len(res.Document.CrossClaims),
		CatalogRevision: res.Watermark.CatalogRevision,
		AuthzEpoch:      res.Watermark.AuthzEpoch,
		UpdatedBy:       res.Document.UpdatedBy,
		UpdatedAt:       res.Document.UpdatedAt,
	}
}

func validatePrincipalUserRef(principalID string) (string, error) {
	if err := authz.ValidateConcreteUserID(principalID); err != nil {
		return "", err
	}
	return authz.TypeUser + ":" + principalID, nil
}

func mapControlError(err, fallback error) error {
	switch {
	case errors.Is(err, controlstore.ErrConflict):
		return fmt.Errorf("%w: %v", ErrDocumentConflict, err)
	case errors.Is(err, controlstore.ErrInvalidInput):
		return fmt.Errorf("%w: %v", ErrDocumentInvalidInput, err)
	case errors.Is(err, controlstore.ErrNotFound):
		return fallback
	default:
		return fallback
	}
}

func splitDocumentLines(raw string) []string {
	if raw == "" {
		return nil
	}
	trimmed := strings.TrimSuffix(raw, "\n")
	lines := strings.Split(trimmed, "\n")
	for i := range lines {
		lines[i] = strings.TrimSuffix(lines[i], "\r")
	}
	return lines
}

func uniqueDocumentHeadings(chunks []controlstore.ChunkRecord) []string {
	seen := make(map[string]struct{}, len(chunks))
	out := make([]string, 0, len(chunks))
	for _, ch := range chunks {
		if ch.HeadingPath == "" {
			continue
		}
		if _, dup := seen[ch.HeadingPath]; dup {
			continue
		}
		seen[ch.HeadingPath] = struct{}{}
		out = append(out, ch.HeadingPath)
	}
	return out
}

func sliceDocumentByHeading(raw string, chunks []controlstore.ChunkRecord, query string) (string, [2]int, bool) {
	want := normalizeHeadingQuery(query)
	if want == "" {
		return "", [2]int{}, false
	}
	collect := func(match func(hp string) bool) (string, [2]int, bool) {
		minByte, maxByte := -1, -1
		minLine, maxLine := -1, -1
		for _, ch := range chunks {
			if ch.HeadingPath == "" || !match(ch.HeadingPath) {
				continue
			}
			if ch.Span[0] < 0 || ch.Span[1] > len(raw) || ch.Span[0] >= ch.Span[1] {
				continue
			}
			if minByte < 0 || ch.Span[0] < minByte {
				minByte = ch.Span[0]
			}
			if ch.Span[1] > maxByte {
				maxByte = ch.Span[1]
			}
			if minLine < 0 || ch.LineSpan[0] < minLine {
				minLine = ch.LineSpan[0]
			}
			if ch.LineSpan[1] > maxLine {
				maxLine = ch.LineSpan[1]
			}
		}
		if minByte < 0 || maxByte <= minByte {
			return "", [2]int{}, false
		}
		return raw[minByte:maxByte], [2]int{minLine, maxLine}, true
	}

	// Pass 1: exact heading path or prefix (e.g. "Design > API" matches itself and subsections).
	if s, span, ok := collect(func(hp string) bool {
		norm := normalizeHeadingQuery(hp)
		return norm == want || strings.HasPrefix(norm, want+" > ")
	}); ok {
		return s, span, true
	}

	// Pass 2: match any heading segment (e.g. "API" matches "Design > API" and its subsections).
	return collect(func(hp string) bool {
		parts := strings.Split(hp, " > ")
		for _, p := range parts {
			if normalizeHeadingQuery(p) == want {
				return true
			}
		}
		return false
	})
}

func normalizeHeadingQuery(s string) string {
	parts := strings.Split(s, ">")
	cleaned := make([]string, 0, len(parts))
	for _, p := range parts {
		trimmed := strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(p), "#"))
		if trimmed != "" {
			cleaned = append(cleaned, strings.ToLower(trimmed))
		}
	}
	return strings.Join(cleaned, " > ")
}
