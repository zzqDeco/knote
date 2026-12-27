package authorized

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/zzqDeco/knote/internal/controlstore"
	"github.com/zzqDeco/knote/internal/objectstore"
)

func TestBlobGarbageCollectorGraceWindowDryRunReadOnlyAndMultiKB(t *testing.T) {
	ctx := context.Background()
	control := controlstore.NewMemoryStore()
	rootDir := t.TempDir()
	objects, err := objectstore.NewLocalStore(objectstore.LocalConfig{RootDir: rootDir})
	if err != nil {
		t.Fatal(err)
	}

	scopeA := controlstore.Scope{TenantID: "t1", KnowledgeBaseID: "kbA", OrganizationID: "org1"}
	scopeB := controlstore.Scope{TenantID: "t1", KnowledgeBaseID: "kbB", OrganizationID: "org1"}

	// Seed active doc in kbA and active doc in kbB.
	bodyA1 := "# Doc A v1\n\nSuperseded content.\n"
	infoA1, err := objectstore.PutBytes(ctx, objects, objectstore.NamespaceBlobs, []byte(bodyA1))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := control.UpsertDocument(ctx, controlstore.UpsertDocumentRequest{
		Scope: scopeA, Path: "eng/a.md", RawMarkdown: bodyA1, ContentDigest: infoA1.Digest, UpdatedBy: "alice",
	}); err != nil {
		t.Fatal(err)
	}

	bodyA2 := "# Doc A v2\n\nActive content.\n"
	infoA2, err := objectstore.PutBytes(ctx, objects, objectstore.NamespaceBlobs, []byte(bodyA2))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := control.UpsertDocument(ctx, controlstore.UpsertDocumentRequest{
		Scope: scopeA, Path: "eng/a.md", RawMarkdown: bodyA2, ContentDigest: infoA2.Digest, UpdatedBy: "alice",
	}); err != nil {
		t.Fatal(err)
	}

	bodyB := "# Doc B\n\nShared objectstore another KB.\n"
	infoB, err := objectstore.PutBytes(ctx, objects, objectstore.NamespaceBlobs, []byte(bodyB))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := control.UpsertDocument(ctx, controlstore.UpsertDocumentRequest{
		Scope: scopeB, Path: "ops/b.md", RawMarkdown: bodyB, ContentDigest: infoB.Digest, UpdatedBy: "bob",
	}); err != nil {
		t.Fatal(err)
	}

	// Create and delete a doc in kbA so its blob becomes a genuine orphan.
	bodyDel := "# Deleted Doc\n\nEligible for GC after grace window.\n"
	infoDel, err := objectstore.PutBytes(ctx, objects, objectstore.NamespaceBlobs, []byte(bodyDel))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := control.UpsertDocument(ctx, controlstore.UpsertDocumentRequest{
		Scope: scopeA, Path: "eng/deleted.md", RawMarkdown: bodyDel, ContentDigest: infoDel.Digest, UpdatedBy: "alice",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := control.DeleteDocument(ctx, scopeA, "eng/deleted.md", "", "alice"); err != nil {
		t.Fatal(err)
	}

	// Write one recent unreferenced blob (simulating in-flight PutDocument).
	recentInfo, err := objectstore.PutBytes(ctx, objects, objectstore.NamespaceBlobs, []byte("# Recent In-Flight\n"))
	if err != nil {
		t.Fatal(err)
	}

	// Backdate infoA1 (retained historical revision), infoA2, infoB, and infoDel mtimes by 2 hours while leaving recentInfo fresh.
	oldTime := time.Now().UTC().Add(-2 * time.Hour)
	for _, info := range []objectstore.BlobInfo{infoA1, infoA2, infoB, infoDel} {
		hexPart, err := objectstore.ParseDigestHex(info.Digest)
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(rootDir, "blobs", "sha256", hexPart[:2], hexPart)
		if err := os.Chtimes(p, oldTime, oldTime); err != nil {
			t.Fatal(err)
		}
	}

	// Read-only collector allows dry-run but blocks destructive sweep.
	roGC, err := NewBlobGarbageCollector(control, objects, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := roGC.Collect(ctx, BlobGCOptions{DryRun: false, MinAge: time.Hour}); !errors.Is(err, ErrReadOnlyInstance) {
		t.Fatalf("read-only non-dry-run GC err = %v, want ErrReadOnlyInstance", err)
	}
	dryRes, err := roGC.Collect(ctx, BlobGCOptions{DryRun: true, MinAge: time.Hour})
	if err != nil {
		t.Fatalf("dry-run GC: %v", err)
	}
	if dryRes.ScannedBlobs != 5 || dryRes.ProtectedRecentBlobs != 1 || dryRes.OrphanBlobs != 1 || dryRes.DeletedBlobs != 0 {
		t.Fatalf("unexpected dry-run GC result: %+v", dryRes)
	}

	// Writable sweep deletes ONLY old orphan infoDel; historical revision infoA1, active infoA2, multi-KB infoB, and recentInfo remain intact.
	gc, err := NewBlobGarbageCollector(control, objects, false)
	if err != nil {
		t.Fatal(err)
	}
	res, err := gc.Collect(ctx, BlobGCOptions{DryRun: false, MinAge: time.Hour})
	if err != nil {
		t.Fatalf("GC collect: %v", err)
	}
	if res.OrphanBlobs != 1 || res.DeletedBlobs != 1 || res.ReclaimedBytes != infoDel.Size || res.ProtectedRecentBlobs != 1 {
		t.Fatalf("unexpected GC result: %+v", res)
	}
	if _, err := objects.HeadBlob(ctx, objectstore.NamespaceBlobs, infoDel.Digest); !errors.Is(err, objectstore.ErrNotFound) {
		t.Fatalf("deleted doc orphan infoDel should be deleted, got err=%v", err)
	}
	for _, keep := range []objectstore.BlobInfo{infoA1, infoA2, infoB, recentInfo} {
		if _, err := objects.HeadBlob(ctx, objectstore.NamespaceBlobs, keep.Digest); err != nil {
			t.Fatalf("blob %s must be preserved, got err=%v", keep.Digest, err)
		}
	}
}
