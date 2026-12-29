package controlstore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/zzqDeco/knote/internal/authz"
	"github.com/zzqDeco/knote/internal/markdown"
	"github.com/zzqDeco/knote/internal/protocol"
)

const embeddedSnapshotVersion = 1

type embeddedSnapshot struct {
	Version      int                                     `json:"version"`
	NextOutboxID int64                                   `json:"next_outbox_id"`
	KBs          map[string]*kbState                     `json:"kbs"`
	Outbox       []FGAOutboxEntry                        `json:"outbox"`
	AccessTokens map[string]map[string]AccessTokenRecord `json:"access_tokens,omitempty"`
}

// EmbeddedStore is a zero-external-dependency, pure-Go transactional
// controlstore.Store backed by memory or an atomically persisted local file.
type EmbeddedStore struct {
	mu           sync.RWMutex
	filePath     string
	now          func() time.Time
	nextOutboxID int64
	kbs          map[string]*kbState
	outbox       []FGAOutboxEntry
	accessTokens map[string]map[string]AccessTokenRecord
}

var _ Store = (*EmbeddedStore)(nil)

// NewMemoryStore creates an in-memory Store suitable for fast unit tests.
func NewMemoryStore() *EmbeddedStore {
	return &EmbeddedStore{
		now:          time.Now,
		nextOutboxID: 1,
		kbs:          make(map[string]*kbState),
		accessTokens: make(map[string]map[string]AccessTokenRecord),
	}
}

// NewEmbeddedStore opens or initializes a crash-safe local file-backed Store.
// Symlink paths are rejected fail-closed.
func NewEmbeddedStore(filePath string) (*EmbeddedStore, error) {
	cleaned := filepath.Clean(strings.TrimSpace(filePath))
	if cleaned == "" || cleaned == "." {
		return nil, fmt.Errorf("%w: embedded store path is empty", ErrInvalidInput)
	}
	if info, err := os.Lstat(cleaned); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("%w: embedded store path %q must not be a symlink", ErrInvalidInput, cleaned)
		}
		if info.IsDir() {
			cleaned = filepath.Join(cleaned, "controlstore.json")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("controlstore: stat %q: %w", cleaned, err)
	} else if filepath.Ext(cleaned) == "" {
		cleaned = filepath.Join(cleaned, "controlstore.json")
	}

	dir := filepath.Dir(cleaned)
	if info, err := os.Lstat(dir); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return nil, fmt.Errorf("%w: embedded store parent %q must be a real directory", ErrInvalidInput, dir)
		}
	} else if errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return nil, fmt.Errorf("controlstore: create directory %q: %w", dir, err)
		}
	} else {
		return nil, fmt.Errorf("controlstore: stat directory %q: %w", dir, err)
	}

	s := &EmbeddedStore{
		filePath:     cleaned,
		now:          time.Now,
		nextOutboxID: 1,
		kbs:          make(map[string]*kbState),
		accessTokens: make(map[string]map[string]AccessTokenRecord),
	}
	if err := s.loadFromDisk(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *EmbeddedStore) loadFromDisk() error {
	info, err := os.Lstat(s.filePath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("controlstore: lstat %q: %w", s.filePath, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("%w: state file %q must be a regular file", ErrInvalidInput, s.filePath)
	}
	f, err := openStateFile(s.filePath)
	if err != nil {
		return fmt.Errorf("controlstore: open %q: %w", s.filePath, err)
	}
	defer f.Close()
	data, err := io.ReadAll(f)
	if err != nil {
		return fmt.Errorf("controlstore: read %q: %w", s.filePath, err)
	}
	var snap embeddedSnapshot
	if err := json.Unmarshal(data, &snap); err != nil {
		return fmt.Errorf("controlstore: decode %q: %w", s.filePath, err)
	}
	if snap.Version != embeddedSnapshotVersion {
		return fmt.Errorf("%w: unsupported embedded snapshot version %d", ErrInvalidInput, snap.Version)
	}
	if snap.NextOutboxID < 1 {
		snap.NextOutboxID = 1
	}
	if snap.KBs == nil {
		snap.KBs = make(map[string]*kbState)
	}
	for _, st := range snap.KBs {
		if st.Folders == nil {
			st.Folders = make(map[string]FolderRecord)
		}
		if st.Documents == nil {
			st.Documents = make(map[protocol.ResourceID]DocumentRecord)
		}
		if st.RawLinks == nil {
			st.RawLinks = make(map[protocol.ResourceID][]markdown.RawLink)
		}
		if st.ACLGrants == nil {
			st.ACLGrants = make(map[string]ACLGrant)
		}
	}
	s.nextOutboxID = snap.NextOutboxID
	s.kbs = snap.KBs
	s.outbox = snap.Outbox
	s.accessTokens = make(map[string]map[string]AccessTokenRecord, len(snap.AccessTokens))
	for tenantID, byToken := range snap.AccessTokens {
		copied := make(map[string]AccessTokenRecord, len(byToken))
		for tokenID, rec := range byToken {
			copied[tokenID] = cloneAccessTokenRecord(rec)
		}
		s.accessTokens[tenantID] = copied
	}
	return nil
}

func (s *EmbeddedStore) persistLocked() error {
	if s.filePath == "" {
		return nil
	}
	if info, err := os.Lstat(s.filePath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return fmt.Errorf("%w: state file %q must be a regular file", ErrInvalidInput, s.filePath)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("controlstore: lstat %q: %w", s.filePath, err)
	}

	snap := embeddedSnapshot{
		Version:      embeddedSnapshotVersion,
		NextOutboxID: s.nextOutboxID,
		KBs:          s.kbs,
		Outbox:       s.outbox,
		AccessTokens: s.accessTokens,
	}
	data, err := json.Marshal(snap)
	if err != nil {
		return fmt.Errorf("controlstore: encode state: %w", err)
	}
	data = append(data, '\n')

	dir := filepath.Dir(s.filePath)
	tmp, err := os.CreateTemp(dir, ".controlstore-*.tmp")
	if err != nil {
		return fmt.Errorf("controlstore: create temp state: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o640); err != nil {
		return fmt.Errorf("controlstore: chmod temp state: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		return fmt.Errorf("controlstore: write temp state: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("controlstore: sync temp state: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("controlstore: close temp state: %w", err)
	}
	if err := replaceStateFile(tmpPath, s.filePath); err != nil {
		return fmt.Errorf("controlstore: replace state %q: %w", s.filePath, err)
	}
	cleanup = false
	if err := syncStateDir(dir); err != nil {
		return fmt.Errorf("controlstore: sync state dir: %w", err)
	}
	return nil
}

func (s *EmbeddedStore) cloneStateLocked(key string) (*kbState, bool) {
	orig, ok := s.kbs[key]
	if !ok {
		return nil, false
	}
	cp := &kbState{
		Watermark: orig.Watermark,
		Folders:   make(map[string]FolderRecord, len(orig.Folders)),
		Documents: make(map[protocol.ResourceID]DocumentRecord, len(orig.Documents)),
		RawLinks:  make(map[protocol.ResourceID][]markdown.RawLink, len(orig.RawLinks)),
		ACLGrants: make(map[string]ACLGrant, len(orig.ACLGrants)),
		Revisions: make(map[protocol.ResourceID][]DocumentRevisionRecord, len(orig.Revisions)),
	}
	for k, v := range orig.Folders {
		cp.Folders[k] = v
	}
	for k, v := range orig.Documents {
		cp.Documents[k] = cloneDocumentRecord(v)
	}
	for k, v := range orig.RawLinks {
		if len(v) > 0 {
			cp.RawLinks[k] = append([]markdown.RawLink(nil), v...)
		}
	}
	for k, v := range orig.ACLGrants {
		cp.ACLGrants[k] = v
	}
	for k, v := range orig.Revisions {
		if len(v) > 0 {
			cp.Revisions[k] = append([]DocumentRevisionRecord(nil), v...)
		}
	}
	if len(orig.Changelog) > 0 {
		cp.Changelog = make([]changelogEntry, len(orig.Changelog))
		for i, e := range orig.Changelog {
			ce := e
			if len(e.AffectedDocIDs) > 0 {
				ce.AffectedDocIDs = append([]protocol.ResourceID(nil), e.AffectedDocIDs...)
			}
			if len(e.RemovedDocIDs) > 0 {
				ce.RemovedDocIDs = append([]protocol.ResourceID(nil), e.RemovedDocIDs...)
			}
			cp.Changelog[i] = ce
		}
	}
	if len(orig.Revocations) > 0 {
		cp.Revocations = make([]RevocationEvent, len(orig.Revocations))
		for i, r := range orig.Revocations {
			re := r
			if len(r.ResourceIDs) > 0 {
				re.ResourceIDs = append([]protocol.ResourceID(nil), r.ResourceIDs...)
			}
			cp.Revocations[i] = re
		}
	}
	return cp, true
}

func (s *EmbeddedStore) enqueueOutboxLocked(scope Scope, writes, deletes []authz.Tuple, now time.Time) int64 {
	if len(writes) == 0 && len(deletes) == 0 {
		return 0
	}
	id := s.nextOutboxID
	s.nextOutboxID++
	s.outbox = append(s.outbox, FGAOutboxEntry{
		ID:        id,
		Scope:     scope,
		Writes:    append([]authz.Tuple(nil), writes...),
		Deletes:   append([]authz.Tuple(nil), deletes...),
		CreatedAt: now.UTC(),
	})
	return id
}

func (s *EmbeddedStore) ensureKBLocked(scope Scope, now time.Time) (*kbState, bool, error) {
	if err := scope.Validate(); err != nil {
		return nil, false, err
	}
	key := kbKey(scope.TenantID, scope.KnowledgeBaseID)
	if existing, ok := s.kbs[key]; ok {
		if existing.Watermark.Scope.OrganizationID != scope.OrganizationID {
			return nil, false, fmt.Errorf("%w: knowledge base %q belongs to organization %q, not %q",
				ErrConflict, scope.KnowledgeBaseID, existing.Watermark.Scope.OrganizationID, scope.OrganizationID)
		}
		return existing, false, nil
	}
	st := newKBState(scope, now)
	s.kbs[key] = st
	kbTuple := kbOrganizationTuple(scope)
	if err := kbTuple.Validate(); err != nil {
		delete(s.kbs, key)
		return nil, false, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	s.enqueueOutboxLocked(scope, []authz.Tuple{kbTuple}, nil, now)
	return st, true, nil
}

func (s *EmbeddedStore) EnsureKnowledgeBase(ctx context.Context, scope Scope) (Watermark, error) {
	if err := checkCtx(ctx); err != nil {
		return Watermark{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now().UTC()
	st, created, err := s.ensureKBLocked(scope, now)
	if err != nil {
		return Watermark{}, err
	}
	if created {
		if err := s.persistLocked(); err != nil {
			return Watermark{}, err
		}
	}
	return st.Watermark, nil
}

func (s *EmbeddedStore) ListKnowledgeBases(ctx context.Context, tenantID string) ([]Scope, error) {
	if err := checkCtx(ctx); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Scope, 0, len(s.kbs))
	for _, st := range s.kbs {
		sc := st.Watermark.Scope
		if tenantID != "" && sc.TenantID != tenantID {
			continue
		}
		out = append(out, sc)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].TenantID != out[j].TenantID {
			return out[i].TenantID < out[j].TenantID
		}
		return out[i].KnowledgeBaseID < out[j].KnowledgeBaseID
	})
	return out, nil
}

func (s *EmbeddedStore) CurrentWatermark(ctx context.Context, tenantID, kbID string) (Watermark, error) {
	if err := checkCtx(ctx); err != nil {
		return Watermark{}, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	st, ok := s.kbs[kbKey(tenantID, kbID)]
	if !ok {
		return Watermark{}, fmt.Errorf("%w: knowledge base %s/%s", ErrNotFound, tenantID, kbID)
	}
	return st.Watermark, nil
}

func (s *EmbeddedStore) UpsertDocument(ctx context.Context, req UpsertDocumentRequest) (MutationResult, error) {
	if err := checkCtx(ctx); err != nil {
		return MutationResult{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now().UTC()
	key := kbKey(req.Scope.TenantID, req.Scope.KnowledgeBaseID)
	if _, _, err := s.ensureKBLocked(req.Scope, now); err != nil {
		return MutationResult{}, err
	}
	working, ok := s.cloneStateLocked(key)
	if !ok {
		return MutationResult{}, fmt.Errorf("%w: knowledge base state unavailable", ErrNotFound)
	}
	planned, err := planUpsertDocument(working, req, now)
	if err != nil {
		return MutationResult{}, err
	}
	prev := s.kbs[key]
	prevOutboxLen := len(s.outbox)
	prevNextID := s.nextOutboxID

	s.kbs[key] = working
	outboxID := s.enqueueOutboxLocked(req.Scope, planned.TupleWrites, planned.TupleDeletes, now)
	if err := s.persistLocked(); err != nil {
		s.kbs[key] = prev
		s.outbox = s.outbox[:prevOutboxLen]
		s.nextOutboxID = prevNextID
		return MutationResult{}, err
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

func (s *EmbeddedStore) DeleteDocument(ctx context.Context, scope Scope, rawPath string, ifMatchETag string, actor string) (MutationResult, error) {
	if err := checkCtx(ctx); err != nil {
		return MutationResult{}, err
	}
	if err := scope.Validate(); err != nil {
		return MutationResult{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now().UTC()
	key := kbKey(scope.TenantID, scope.KnowledgeBaseID)
	working, ok := s.cloneStateLocked(key)
	if !ok {
		return MutationResult{}, fmt.Errorf("%w: knowledge base %s/%s", ErrNotFound, scope.TenantID, scope.KnowledgeBaseID)
	}
	planned, err := planDeleteDocument(working, rawPath, ifMatchETag, actor, now)
	if err != nil {
		return MutationResult{}, err
	}
	prev := s.kbs[key]
	prevOutboxLen := len(s.outbox)
	prevNextID := s.nextOutboxID

	s.kbs[key] = working
	outboxID := s.enqueueOutboxLocked(scope, planned.TupleWrites, planned.TupleDeletes, now)
	if err := s.persistLocked(); err != nil {
		s.kbs[key] = prev
		s.outbox = s.outbox[:prevOutboxLen]
		s.nextOutboxID = prevNextID
		return MutationResult{}, err
	}
	return MutationResult{
		Watermark:            planned.Watermark,
		OutboxID:             outboxID,
		TupleWrites:          planned.TupleWrites,
		TupleDeletes:         planned.TupleDeletes,
		InvalidatedResources: planned.InvalidatedResources,
	}, nil
}

func (s *EmbeddedStore) MoveDocument(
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
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now().UTC()
	key := kbKey(scope.TenantID, scope.KnowledgeBaseID)
	working, ok := s.cloneStateLocked(key)
	if !ok {
		return MutationResult{}, fmt.Errorf("%w: knowledge base %s/%s", ErrNotFound, scope.TenantID, scope.KnowledgeBaseID)
	}
	planned, err := planMoveDocument(working, fromPath, toPath, rawMarkdown, contentDigest, ifMatchETag, actor, now)
	if err != nil {
		return MutationResult{}, err
	}
	prev := s.kbs[key]
	prevOutboxLen := len(s.outbox)
	prevNextID := s.nextOutboxID

	s.kbs[key] = working
	outboxID := s.enqueueOutboxLocked(scope, planned.TupleWrites, planned.TupleDeletes, now)
	if err := s.persistLocked(); err != nil {
		s.kbs[key] = prev
		s.outbox = s.outbox[:prevOutboxLen]
		s.nextOutboxID = prevNextID
		return MutationResult{}, err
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

func (s *EmbeddedStore) GetDocumentByPath(ctx context.Context, tenantID, kbID, rawPath string) (DocumentRecord, error) {
	if err := checkCtx(ctx); err != nil {
		return DocumentRecord{}, err
	}
	sourceKey, displayPath, _, err := NormalizeDocumentPath(rawPath)
	if err != nil {
		return DocumentRecord{}, err
	}
	docID, err := protocol.NewStableResourceID(tenantID, kbID, protocol.ResourceDocument, sourceKey)
	if err != nil {
		return DocumentRecord{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	st, ok := s.kbs[kbKey(tenantID, kbID)]
	if !ok {
		return DocumentRecord{}, fmt.Errorf("%w: document %q", ErrNotFound, displayPath)
	}
	doc, ok := st.Documents[docID]
	if !ok || doc.State != DocumentStateActive {
		return DocumentRecord{}, fmt.Errorf("%w: document %q", ErrNotFound, displayPath)
	}
	return cloneDocumentRecord(doc), nil
}

func (s *EmbeddedStore) GetDocumentByID(ctx context.Context, tenantID, kbID string, docID protocol.ResourceID) (DocumentRecord, error) {
	if err := checkCtx(ctx); err != nil {
		return DocumentRecord{}, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	st, ok := s.kbs[kbKey(tenantID, kbID)]
	if !ok {
		return DocumentRecord{}, fmt.Errorf("%w: document %s", ErrNotFound, docID)
	}
	doc, ok := st.Documents[docID]
	if !ok || doc.State != DocumentStateActive {
		return DocumentRecord{}, fmt.Errorf("%w: document %s", ErrNotFound, docID)
	}
	return cloneDocumentRecord(doc), nil
}

func (s *EmbeddedStore) ListDocuments(ctx context.Context, tenantID, kbID, pathPrefix string) ([]DocumentRecord, error) {
	if err := checkCtx(ctx); err != nil {
		return nil, err
	}
	normalizedPrefix, err := protocol.NormalizeQueryPathPrefix(pathPrefix)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	st, ok := s.kbs[kbKey(tenantID, kbID)]
	if !ok {
		return nil, fmt.Errorf("%w: knowledge base %s/%s", ErrNotFound, tenantID, kbID)
	}
	out := make([]DocumentRecord, 0, len(st.Documents))
	for _, doc := range st.Documents {
		if doc.State != DocumentStateActive {
			continue
		}
		if normalizedPrefix != "" && !protocol.MatchesQueryPathPrefix(doc.SourceKey, normalizedPrefix) {
			continue
		}
		out = append(out, cloneDocumentRecord(doc))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].DisplayPath < out[j].DisplayPath })
	return out, nil
}

func (s *EmbeddedStore) ListFolders(ctx context.Context, tenantID, kbID, pathPrefix string) ([]FolderRecord, error) {
	if err := checkCtx(ctx); err != nil {
		return nil, err
	}
	normalizedPrefix, err := protocol.NormalizeQueryPathPrefix(pathPrefix)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	st, ok := s.kbs[kbKey(tenantID, kbID)]
	if !ok {
		return nil, fmt.Errorf("%w: knowledge base %s/%s", ErrNotFound, tenantID, kbID)
	}
	out := make([]FolderRecord, 0, len(st.Folders))
	for _, f := range st.Folders {
		if !folderMatchesPrefix(f.FolderPath, normalizedPrefix) {
			continue
		}
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].FolderPath < out[j].FolderPath })
	return out, nil
}

func (s *EmbeddedStore) LoadCatalogSnapshot(ctx context.Context, tenantID, kbID string) (Watermark, []DocumentRecord, error) {
	if err := checkCtx(ctx); err != nil {
		return Watermark{}, nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	st, ok := s.kbs[kbKey(tenantID, kbID)]
	if !ok {
		return Watermark{}, nil, fmt.Errorf("%w: knowledge base %s/%s", ErrNotFound, tenantID, kbID)
	}
	docs := make([]DocumentRecord, 0, len(st.Documents))
	for _, doc := range st.Documents {
		if doc.State == DocumentStateActive {
			docs = append(docs, cloneDocumentRecord(doc))
		}
	}
	sort.Slice(docs, func(i, j int) bool { return docs[i].DocID < docs[j].DocID })
	return st.Watermark, docs, nil
}

func (s *EmbeddedStore) LoadCatalogDelta(ctx context.Context, tenantID, kbID string, afterRevision int64) (ChangelogDelta, error) {
	if err := checkCtx(ctx); err != nil {
		return ChangelogDelta{}, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	st, ok := s.kbs[kbKey(tenantID, kbID)]
	if !ok {
		return ChangelogDelta{}, fmt.Errorf("%w: knowledge base %s/%s", ErrNotFound, tenantID, kbID)
	}
	return computeDeltaFromChangelog(st.Watermark, st.Documents, st.Changelog, afterRevision), nil
}

func (s *EmbeddedStore) EnsureFolder(ctx context.Context, scope Scope, rawFolderPath string) (FolderRecord, []authz.Tuple, int64, error) {
	if err := checkCtx(ctx); err != nil {
		return FolderRecord{}, nil, 0, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now().UTC()
	key := kbKey(scope.TenantID, scope.KnowledgeBaseID)
	if _, _, err := s.ensureKBLocked(scope, now); err != nil {
		return FolderRecord{}, nil, 0, err
	}
	working, ok := s.cloneStateLocked(key)
	if !ok {
		return FolderRecord{}, nil, 0, fmt.Errorf("%w: knowledge base state unavailable", ErrNotFound)
	}
	planned, err := planEnsureFolder(working, rawFolderPath, now)
	if err != nil {
		return FolderRecord{}, nil, 0, err
	}
	prev := s.kbs[key]
	prevOutboxLen := len(s.outbox)
	prevNextID := s.nextOutboxID

	s.kbs[key] = working
	outboxID := s.enqueueOutboxLocked(scope, planned.TupleWrites, planned.TupleDeletes, now)
	if err := s.persistLocked(); err != nil {
		s.kbs[key] = prev
		s.outbox = s.outbox[:prevOutboxLen]
		s.nextOutboxID = prevNextID
		return FolderRecord{}, nil, 0, err
	}
	return planned.Folder, planned.TupleWrites, outboxID, nil
}

func (s *EmbeddedStore) ListACLGrants(ctx context.Context, tenantID, kbID, objectRef string) ([]ACLGrant, error) {
	if err := checkCtx(ctx); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	st, ok := s.kbs[kbKey(tenantID, kbID)]
	if !ok {
		return nil, fmt.Errorf("%w: knowledge base %s/%s", ErrNotFound, tenantID, kbID)
	}
	out := make([]ACLGrant, 0, len(st.ACLGrants))
	for _, g := range st.ACLGrants {
		if objectRef != "" && g.ObjectRef != objectRef {
			continue
		}
		out = append(out, g)
	}
	sort.Slice(out, func(i, j int) bool {
		return aclGrantMapKey(out[i].ObjectRef, out[i].Relation, out[i].SubjectRef) <
			aclGrantMapKey(out[j].ObjectRef, out[j].Relation, out[j].SubjectRef)
	})
	return out, nil
}

func (s *EmbeddedStore) ApplyACLMutation(ctx context.Context, req ACLMutationRequest) (Watermark, int64, error) {
	if err := checkCtx(ctx); err != nil {
		return Watermark{}, 0, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now().UTC()
	key := kbKey(req.Scope.TenantID, req.Scope.KnowledgeBaseID)
	if _, _, err := s.ensureKBLocked(req.Scope, now); err != nil {
		return Watermark{}, 0, err
	}
	working, ok := s.cloneStateLocked(key)
	if !ok {
		return Watermark{}, 0, fmt.Errorf("%w: knowledge base state unavailable", ErrNotFound)
	}
	planned, err := planACLMutation(working, req, now)
	if err != nil {
		return Watermark{}, 0, err
	}
	prev := s.kbs[key]
	prevOutboxLen := len(s.outbox)
	prevNextID := s.nextOutboxID

	s.kbs[key] = working
	outboxID := s.enqueueOutboxLocked(req.Scope, planned.TupleWrites, planned.TupleDeletes, now)
	if err := s.persistLocked(); err != nil {
		s.kbs[key] = prev
		s.outbox = s.outbox[:prevOutboxLen]
		s.nextOutboxID = prevNextID
		return Watermark{}, 0, err
	}
	return planned.Watermark, outboxID, nil
}

func (s *EmbeddedStore) RecordRevocation(ctx context.Context, scope Scope, resourceIDs []protocol.ResourceID, retire bool, actor string) (Watermark, error) {
	if err := checkCtx(ctx); err != nil {
		return Watermark{}, err
	}
	if err := scope.Validate(); err != nil {
		return Watermark{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now().UTC()
	key := kbKey(scope.TenantID, scope.KnowledgeBaseID)
	working, ok := s.cloneStateLocked(key)
	if !ok {
		return Watermark{}, fmt.Errorf("%w: knowledge base %s/%s", ErrNotFound, scope.TenantID, scope.KnowledgeBaseID)
	}
	planned, err := planRevocation(working, resourceIDs, retire, now)
	if err != nil {
		return Watermark{}, err
	}
	prev := s.kbs[key]
	prevOutboxLen := len(s.outbox)
	prevNextID := s.nextOutboxID

	s.kbs[key] = working
	_ = s.enqueueOutboxLocked(scope, planned.TupleWrites, planned.TupleDeletes, now)
	if err := s.persistLocked(); err != nil {
		s.kbs[key] = prev
		s.outbox = s.outbox[:prevOutboxLen]
		s.nextOutboxID = prevNextID
		return Watermark{}, err
	}
	return planned.Watermark, nil
}

func (s *EmbeddedStore) ListRevocationsSince(ctx context.Context, tenantID, kbID string, afterEpoch int64) ([]RevocationEvent, Watermark, error) {
	if err := checkCtx(ctx); err != nil {
		return nil, Watermark{}, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	st, ok := s.kbs[kbKey(tenantID, kbID)]
	if !ok {
		return nil, Watermark{}, fmt.Errorf("%w: knowledge base %s/%s", ErrNotFound, tenantID, kbID)
	}
	var out []RevocationEvent
	for _, ev := range st.Revocations {
		if ev.Epoch > afterEpoch {
			cp := ev
			cp.ResourceIDs = append([]protocol.ResourceID(nil), ev.ResourceIDs...)
			out = append(out, cp)
		}
	}
	return out, st.Watermark, nil
}

func (s *EmbeddedStore) PendingFGAOutbox(ctx context.Context, limit int) ([]FGAOutboxEntry, error) {
	if err := checkCtx(ctx); err != nil {
		return nil, err
	}
	if limit <= 0 {
		limit = 64
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	n := len(s.outbox)
	if n > limit {
		n = limit
	}
	out := make([]FGAOutboxEntry, n)
	for i := 0; i < n; i++ {
		e := s.outbox[i]
		e.Writes = append([]authz.Tuple(nil), e.Writes...)
		e.Deletes = append([]authz.Tuple(nil), e.Deletes...)
		out[i] = e
	}
	return out, nil
}

func (s *EmbeddedStore) AckFGAOutbox(ctx context.Context, id int64) error {
	return s.AckFGAOutboxBatch(ctx, []int64{id})
}

func (s *EmbeddedStore) AckFGAOutboxBatch(ctx context.Context, ids []int64) error {
	if err := checkCtx(ctx); err != nil {
		return err
	}
	if len(ids) == 0 {
		return nil
	}
	removeSet := make(map[int64]struct{}, len(ids))
	for _, id := range ids {
		removeSet[id] = struct{}{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	next := make([]FGAOutboxEntry, 0, len(s.outbox))
	removed := 0
	for _, e := range s.outbox {
		if _, ok := removeSet[e.ID]; ok {
			removed++
			continue
		}
		next = append(next, e)
	}
	if removed == 0 {
		return nil
	}
	prev := s.outbox
	s.outbox = next
	if err := s.persistLocked(); err != nil {
		s.outbox = prev
		return err
	}
	return nil
}

func (s *EmbeddedStore) OutboxStats(ctx context.Context) (OutboxStats, error) {
	if err := checkCtx(ctx); err != nil {
		return OutboxStats{}, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.outbox) == 0 {
		return OutboxStats{}, nil
	}
	oldest := s.outbox[0].CreatedAt.UTC()
	for _, e := range s.outbox[1:] {
		ts := e.CreatedAt.UTC()
		if !ts.IsZero() && (oldest.IsZero() || ts.Before(oldest)) {
			oldest = ts
		}
	}
	return OutboxStats{
		PendingCount: int64(len(s.outbox)),
		OldestAt:     oldest,
	}, nil
}

func (s *EmbeddedStore) AuthoritativeTuples(ctx context.Context, tenantID, kbID string) ([]authz.Tuple, error) {
	if err := checkCtx(ctx); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	st, ok := s.kbs[kbKey(tenantID, kbID)]
	if !ok {
		return nil, fmt.Errorf("%w: knowledge base %s/%s", ErrNotFound, tenantID, kbID)
	}
	return authoritativeTuplesFromState(st)
}

func (s *EmbeddedStore) ListDocumentRevisions(ctx context.Context, tenantID, kbID, rawPath string, limit int) ([]DocumentRevisionRecord, error) {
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
	s.mu.RLock()
	defer s.mu.RUnlock()
	st, ok := s.kbs[kbKey(tenantID, kbID)]
	if !ok {
		return nil, fmt.Errorf("%w: document %q", ErrNotFound, displayPath)
	}
	doc, ok := st.Documents[docID]
	if !ok || doc.State != DocumentStateActive {
		return nil, fmt.Errorf("%w: document %q", ErrNotFound, displayPath)
	}
	revs := st.Revisions[docID]
	if len(revs) == 0 {
		return []DocumentRevisionRecord{}, nil
	}
	if len(revs) > limit {
		revs = revs[:limit]
	}
	out := make([]DocumentRevisionRecord, len(revs))
	copy(out, revs)
	return out, nil
}

func (s *EmbeddedStore) GetDocumentRevision(ctx context.Context, tenantID, kbID, rawPath string, revision int64) (DocumentRevisionRecord, error) {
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
	s.mu.RLock()
	defer s.mu.RUnlock()
	st, ok := s.kbs[kbKey(tenantID, kbID)]
	if !ok {
		return DocumentRevisionRecord{}, fmt.Errorf("%w: document %q", ErrNotFound, displayPath)
	}
	doc, ok := st.Documents[docID]
	if !ok || doc.State != DocumentStateActive {
		return DocumentRevisionRecord{}, fmt.Errorf("%w: document %q", ErrNotFound, displayPath)
	}
	for _, r := range st.Revisions[docID] {
		if r.Revision == revision {
			return r, nil
		}
	}
	return DocumentRevisionRecord{}, fmt.Errorf("%w: revision %d for document %q", ErrNotFound, revision, displayPath)
}

func (s *EmbeddedStore) ReferencedBlobs(ctx context.Context) (map[protocol.ContentDigest]struct{}, error) {
	if err := checkCtx(ctx); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	refs := make(map[protocol.ContentDigest]struct{})
	for _, st := range s.kbs {
		for _, doc := range st.Documents {
			if doc.ContentDigest != "" {
				refs[doc.ContentDigest] = struct{}{}
			}
		}
		for _, revs := range st.Revisions {
			for _, rev := range revs {
				if rev.ContentDigest != "" {
					refs[rev.ContentDigest] = struct{}{}
				}
			}
		}
	}
	return refs, nil
}

func (s *EmbeddedStore) CreateAccessToken(ctx context.Context, req CreateAccessTokenRequest) (AccessTokenRecord, error) {
	if err := checkCtx(ctx); err != nil {
		return AccessTokenRecord{}, err
	}
	norm, err := normalizeCreateAccessTokenRequest(req)
	if err != nil {
		return AccessTokenRecord{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.accessTokens == nil {
		s.accessTokens = make(map[string]map[string]AccessTokenRecord)
	}
	byTenant := s.accessTokens[norm.TenantID]
	if byTenant != nil {
		if _, exists := byTenant[norm.TokenID]; exists {
			return AccessTokenRecord{}, fmt.Errorf("%w: access token %q already exists", ErrConflict, norm.TokenID)
		}
	} else {
		byTenant = make(map[string]AccessTokenRecord)
		s.accessTokens[norm.TenantID] = byTenant
	}
	rec := AccessTokenRecord{
		TenantID:    norm.TenantID,
		TokenID:     norm.TokenID,
		Name:        norm.Name,
		PrincipalID: norm.PrincipalID,
		SecretHash:  norm.SecretHash,
		ReadOnly:    norm.ReadOnly,
		AllowedKBs:  append([]string(nil), norm.AllowedKBs...),
		AgentID:     norm.AgentID,
		CreatedBy:   norm.CreatedBy,
		CreatedAt:   s.now().UTC(),
		ExpiresAt:   cloneOptionalTime(norm.ExpiresAt),
	}
	byTenant[norm.TokenID] = rec
	if err := s.persistLocked(); err != nil {
		delete(byTenant, norm.TokenID)
		return AccessTokenRecord{}, err
	}
	return cloneAccessTokenRecord(rec), nil
}

func (s *EmbeddedStore) GetAccessToken(ctx context.Context, tenantID, tokenID string) (AccessTokenRecord, error) {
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
	s.mu.RLock()
	defer s.mu.RUnlock()
	byTenant := s.accessTokens[tenantID]
	if byTenant == nil {
		return AccessTokenRecord{}, fmt.Errorf("%w: access token %q", ErrNotFound, tokenID)
	}
	rec, ok := byTenant[tokenID]
	if !ok {
		return AccessTokenRecord{}, fmt.Errorf("%w: access token %q", ErrNotFound, tokenID)
	}
	return cloneAccessTokenRecord(rec), nil
}

func (s *EmbeddedStore) ListAccessTokens(ctx context.Context, tenantID, principalID string) ([]AccessTokenRecord, error) {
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
	s.mu.RLock()
	defer s.mu.RUnlock()
	byTenant := s.accessTokens[tenantID]
	out := make([]AccessTokenRecord, 0, len(byTenant))
	for _, rec := range byTenant {
		if principalID != "" && rec.PrincipalID != principalID {
			continue
		}
		out = append(out, cloneAccessTokenRecord(rec))
	}
	sortAccessTokenRecords(out)
	return out, nil
}

func (s *EmbeddedStore) RevokeAccessToken(ctx context.Context, tenantID, tokenID, actor string) (AccessTokenRecord, error) {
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
	s.mu.Lock()
	defer s.mu.Unlock()
	byTenant := s.accessTokens[tenantID]
	if byTenant == nil {
		return AccessTokenRecord{}, fmt.Errorf("%w: access token %q", ErrNotFound, tokenID)
	}
	rec, ok := byTenant[tokenID]
	if !ok {
		return AccessTokenRecord{}, fmt.Errorf("%w: access token %q", ErrNotFound, tokenID)
	}
	if rec.RevokedAt != nil {
		return cloneAccessTokenRecord(rec), nil
	}
	prev := rec
	now := s.now().UTC()
	rec.RevokedAt = &now
	rec.RevokedBy = actor
	byTenant[tokenID] = rec
	if err := s.persistLocked(); err != nil {
		byTenant[tokenID] = prev
		return AccessTokenRecord{}, err
	}
	return cloneAccessTokenRecord(rec), nil
}

func (s *EmbeddedStore) Close() error {
	return nil
}

func checkCtx(ctx context.Context) error {
	if ctx == nil {
		return fmt.Errorf("%w: context is nil", ErrInvalidInput)
	}
	return ctx.Err()
}

func openStateFile(path string) (*os.File, error) {
	return os.Open(path)
}

func replaceStateFile(source, destination string) error {
	return os.Rename(source, destination)
}

func syncStateDir(path string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
