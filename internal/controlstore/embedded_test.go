package controlstore

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/zzqDeco/knote/internal/protocol"
)

func TestMemoryStoreContract(t *testing.T) {
	scope := Scope{TenantID: "tenant-mem", KnowledgeBaseID: "KnoteKB", OrganizationID: "acme"}
	RunStoreContractSuite(t, func(t *testing.T) Store {
		return NewMemoryStore()
	}, scope)
}

func TestEmbeddedStoreContractAndDiskReload(t *testing.T) {
	scope := Scope{TenantID: "tenant-emb", KnowledgeBaseID: "KnoteKB", OrganizationID: "acme"}
	RunStoreContractSuite(t, func(t *testing.T) Store {
		s, err := NewEmbeddedStore(filepath.Join(t.TempDir(), "state"))
		if err != nil {
			t.Fatal(err)
		}
		return s
	}, scope)

	// Verify full persistence round-trip across reopen.
	ctx := context.Background()
	stateDir := filepath.Join(t.TempDir(), "persist")
	s1, err := Open(ctx, stateDir)
	if err != nil {
		t.Fatalf("Open(dir): %v", err)
	}
	body := "# Persistent Note\n\nSurvives restart.\n"
	res, err := s1.UpsertDocument(ctx, UpsertDocumentRequest{
		Scope:         scope,
		Path:          "eng/persist.md",
		RawMarkdown:   body,
		ContentDigest: protocol.NewContentDigest(body),
		UpdatedBy:     "alice",
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = s1.Close()

	s2, err := Open(ctx, stateDir)
	if err != nil {
		t.Fatalf("re-Open(dir): %v", err)
	}
	defer func() { _ = s2.Close() }()

	doc, err := s2.GetDocumentByPath(ctx, scope.TenantID, scope.KnowledgeBaseID, "eng/persist.md")
	if err != nil {
		t.Fatalf("GetDocumentByPath after reload: %v", err)
	}
	if doc.ETag != res.Document.ETag || doc.Title != "Persistent Note" {
		t.Fatalf("reloaded doc mismatch: got %+v, want etag=%s", doc, res.Document.ETag)
	}
	outbox, err := s2.PendingFGAOutbox(ctx, 10)
	if err != nil || len(outbox) == 0 {
		t.Fatalf("reloaded outbox = (%d, %v), want >= 1", len(outbox), err)
	}
}
