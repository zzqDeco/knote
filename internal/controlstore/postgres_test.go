package controlstore

import (
	"context"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/zzqDeco/knote/internal/authz"
	"github.com/zzqDeco/knote/internal/markdown"
	"github.com/zzqDeco/knote/internal/protocol"
)

func TestPostgresStoreContract(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("KNOTE_TEST_POSTGRES_URL"))
	if dsn == "" {
		t.Skip("KNOTE_TEST_POSTGRES_URL not set; skipping live PostgreSQL contract suite")
	}
	uniqueSuffix := fmt.Sprintf("pg_%d", time.Now().UTC().UnixNano())
	scope := Scope{
		TenantID:        "tenant-" + uniqueSuffix,
		KnowledgeBaseID: "KB_" + uniqueSuffix,
		OrganizationID:  "org-" + uniqueSuffix,
	}
	RunStoreContractSuite(t, func(t *testing.T) Store {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		s, err := Open(ctx, dsn)
		if err != nil {
			t.Fatalf("Open(postgres): %v", err)
		}
		return s
	}, scope)
}

func TestPostgresIncrementalPlannerMatchesEmbeddedStore(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("KNOTE_TEST_POSTGRES_URL"))
	if dsn == "" {
		t.Skip("KNOTE_TEST_POSTGRES_URL not set; skipping PostgreSQL differential equivalence test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	uniqueSuffix := fmt.Sprintf("diff_%d", time.Now().UTC().UnixNano())
	scope := Scope{
		TenantID:        "tenant-" + uniqueSuffix,
		KnowledgeBaseID: "KB_" + uniqueSuffix,
		OrganizationID:  "org-" + uniqueSuffix,
	}
	ref := NewMemoryStore()
	pg, err := Open(ctx, dsn)
	if err != nil {
		t.Fatalf("Open(postgres): %v", err)
	}
	defer func() { _ = pg.Close() }()

	if _, err := ref.EnsureKnowledgeBase(ctx, scope); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.EnsureKnowledgeBase(ctx, scope); err != nil {
		t.Fatal(err)
	}

	assertEqualMutation := func(step string, a, b MutationResult) {
		t.Helper()
		if a.Watermark.CatalogRevision != b.Watermark.CatalogRevision || a.Watermark.AuthzEpoch != b.Watermark.AuthzEpoch {
			t.Fatalf("%s watermark mismatch: ref=%+v pg=%+v", step, a.Watermark, b.Watermark)
		}
		if !reflect.DeepEqual(a.TupleWrites, b.TupleWrites) {
			t.Fatalf("%s TupleWrites mismatch:\nref=%+v\npg=%+v", step, a.TupleWrites, b.TupleWrites)
		}
		if !reflect.DeepEqual(a.TupleDeletes, b.TupleDeletes) {
			t.Fatalf("%s TupleDeletes mismatch:\nref=%+v\npg=%+v", step, a.TupleDeletes, b.TupleDeletes)
		}
		if !reflect.DeepEqual(a.InvalidatedResources, b.InvalidatedResources) {
			t.Fatalf("%s InvalidatedResources mismatch:\nref=%+v\npg=%+v", step, a.InvalidatedResources, b.InvalidatedResources)
		}
		if !reflect.DeepEqual(a.Document.CrossClaims, b.Document.CrossClaims) {
			t.Fatalf("%s CrossClaims mismatch:\nref=%+v\npg=%+v", step, a.Document.CrossClaims, b.Document.CrossClaims)
		}
	}

	assertEqualSnapshots := func(step string) {
		t.Helper()
		refTuples, err := ref.AuthoritativeTuples(ctx, scope.TenantID, scope.KnowledgeBaseID)
		if err != nil {
			t.Fatalf("%s ref AuthoritativeTuples: %v", step, err)
		}
		pgTuples, err := pg.AuthoritativeTuples(ctx, scope.TenantID, scope.KnowledgeBaseID)
		if err != nil {
			t.Fatalf("%s pg AuthoritativeTuples: %v", step, err)
		}
		if !reflect.DeepEqual(refTuples, pgTuples) {
			t.Fatalf("%s AuthoritativeTuples mismatch:\nref=%d\npg=%d", step, len(refTuples), len(pgTuples))
		}
		refWM, refDocs, err := ref.LoadCatalogSnapshot(ctx, scope.TenantID, scope.KnowledgeBaseID)
		if err != nil {
			t.Fatalf("%s ref snapshot: %v", step, err)
		}
		pgWM, pgDocs, err := pg.LoadCatalogSnapshot(ctx, scope.TenantID, scope.KnowledgeBaseID)
		if err != nil {
			t.Fatalf("%s pg snapshot: %v", step, err)
		}
		if refWM.CatalogRevision != pgWM.CatalogRevision || refWM.AuthzEpoch != pgWM.AuthzEpoch || len(refDocs) != len(pgDocs) {
			t.Fatalf("%s snapshot header mismatch: ref=(%d,%d,%d) pg=(%d,%d,%d)",
				step, refWM.CatalogRevision, refWM.AuthzEpoch, len(refDocs), pgWM.CatalogRevision, pgWM.AuthzEpoch, len(pgDocs))
		}
		for i := range refDocs {
			if refDocs[i].DocID != pgDocs[i].DocID ||
				refDocs[i].ContentDigest != pgDocs[i].ContentDigest ||
				!reflect.DeepEqual(refDocs[i].CrossClaims, pgDocs[i].CrossClaims) ||
				!reflect.DeepEqual(refDocs[i].ChunkVectors, pgDocs[i].ChunkVectors) {
				t.Fatalf("%s doc[%d] (%s) mismatch:\nref_claims=%+v ref_vecs=%+v\npg_claims=%+v pg_vecs=%+v",
					step, i, refDocs[i].DisplayPath, refDocs[i].CrossClaims, refDocs[i].ChunkVectors, pgDocs[i].CrossClaims, pgDocs[i].ChunkVectors)
			}
		}
	}

	upsertBoth := func(step, p, body string, vecs map[protocol.ContentDigest][]float64) (MutationResult, MutationResult) {
		t.Helper()
		req := UpsertDocumentRequest{
			Scope:          scope,
			Path:           p,
			RawMarkdown:    body,
			EmbeddingModel: "test-embed",
			ChunkVectors:   vecs,
			UpdatedBy:      "alice",
		}
		r1, err := ref.UpsertDocument(ctx, req)
		if err != nil {
			t.Fatalf("%s ref upsert: %v", step, err)
		}
		r2, err := pg.UpsertDocument(ctx, req)
		if err != nil {
			t.Fatalf("%s pg upsert: %v", step, err)
		}
		assertEqualMutation(step, r1, r2)
		assertEqualSnapshots(step)
		return r1, r2
	}

	// 1. Create linker doc with forward links before targets exist + chunk vector to ensure neighbor vectors survive cross-claim updates!
	linkerBody := "# Linker\n\nUses [[dup]], [[v1.2]], and [Rel](../fin/ledger.md).\n"
	linkerParsed := markdown.Parse(linkerBody, "sources/eng/linker.md", markdown.DefaultChunkLimit)
	linkerVecs := map[protocol.ContentDigest][]float64{
		protocol.NewContentDigest(linkerParsed.Chunks[0].Text): {0.25, 0.75},
	}
	upsertBoth("1-create-linker", "eng/linker.md", linkerBody, linkerVecs)

	// 2. Create targets: eng/dup.md (unique basename!), eng/v1.2.md (dotted name!), fin/ledger.md (relative path).
	upsertBoth("2-create-dup1", "eng/dup.md", "# Dup 1\n\nFirst dup.\n", nil)
	upsertBoth("3-create-v12", "eng/v1.2.md", "# Version 1.2\n\nDotted stem.\n", nil)
	upsertBoth("4-create-ledger", "fin/ledger.md", "# Ledger\n\nSee [[linker]].\n", nil)

	// 3. In-place update of eng/dup.md (active path set unchanged!).
	upsertBoth("5-inplace-dup1", "eng/dup.md", "# Dup 1 v2\n\nUpdated body referencing [[v1.2]].\n", nil)

	// 4. Create second ops/dup.md -> bare [[dup]] becomes ambiguous, dropping linker's CrossClaim to dup!
	_, dup2PG := upsertBoth("6-create-dup2-ambiguous", "ops/dup.md", "# Dup 2\n\nCollision.\n", nil)

	// 5. Delete ops/dup.md -> bare [[dup]] becomes unique again, restoring linker's CrossClaim to eng/dup.md!
	dRef, err := ref.DeleteDocument(ctx, scope, "ops/dup.md", dup2PG.Document.ETag, "alice")
	if err != nil {
		t.Fatal(err)
	}
	dPG, err := pg.DeleteDocument(ctx, scope, "ops/dup.md", dup2PG.Document.ETag, "alice")
	if err != nil {
		t.Fatal(err)
	}
	assertEqualMutation("7-delete-dup2-restore-unique", dRef, dPG)
	assertEqualSnapshots("7-delete-dup2-restore-unique")

	// 6. Attach direct ACL grant and move eng/linker.md -> arch/linker-moved.md (preserves vectors & ACL!).
	linkerObj := authz.TypeDocument + ":" + string(func() protocol.ResourceID {
		id, _ := protocol.NewStableResourceID(scope.TenantID, scope.KnowledgeBaseID, protocol.ResourceDocument, "sources/eng/linker.md")
		return id
	}())
	aclReq := ACLMutationRequest{
		Scope: scope,
		Actor: "root",
		Writes: []ACLGrant{
			{ObjectRef: "organization:" + scope.OrganizationID, Relation: authz.RelationAdmin, SubjectRef: "user:root"},
			{ObjectRef: linkerObj, Relation: authz.RelationViewer, SubjectRef: "user:bob"},
		},
		PreventEmptyOrgAdmin: true,
	}
	if _, _, err := ref.ApplyACLMutation(ctx, aclReq); err != nil {
		t.Fatal(err)
	}
	if _, _, err := pg.ApplyACLMutation(ctx, aclReq); err != nil {
		t.Fatal(err)
	}
	mRef, err := ref.MoveDocument(ctx, scope, "eng/linker.md", "arch/linker-moved.md", linkerBody, protocol.NewContentDigest(linkerBody), "", "alice")
	if err != nil {
		t.Fatal(err)
	}
	mPG, err := pg.MoveDocument(ctx, scope, "eng/linker.md", "arch/linker-moved.md", linkerBody, protocol.NewContentDigest(linkerBody), "", "alice")
	if err != nil {
		t.Fatal(err)
	}
	assertEqualMutation("8-move-linker", mRef, mPG)
	assertEqualSnapshots("8-move-linker")

	// 7. Non-retire revocation + retire revocation.
	if _, err := ref.RecordRevocation(ctx, scope, []protocol.ResourceID{mRef.Document.DocID}, false, "root"); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.RecordRevocation(ctx, scope, []protocol.ResourceID{mPG.Document.DocID}, false, "root"); err != nil {
		t.Fatal(err)
	}
	assertEqualSnapshots("9-non-retire-revoke")

	if _, err := ref.RecordRevocation(ctx, scope, []protocol.ResourceID{mRef.Document.DocID}, true, "root"); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.RecordRevocation(ctx, scope, []protocol.ResourceID{mPG.Document.DocID}, true, "root"); err != nil {
		t.Fatal(err)
	}
	assertEqualSnapshots("10-retire-revoke")

	// 8. Verify ListDocuments populates ChunkCount cleanly and ReferencedBlobs contains active digests.
	listedPG, err := pg.ListDocuments(ctx, scope.TenantID, scope.KnowledgeBaseID, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(listedPG) != 3 {
		t.Fatalf("pg ListDocuments count = %d, want 3", len(listedPG))
	}
	for _, d := range listedPG {
		if d.ChunkCount <= 0 {
			t.Fatalf("pg ListDocuments(%s) missing ChunkCount: %+v", d.DisplayPath, d)
		}
	}
	refsPG, err := pg.ReferencedBlobs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range listedPG {
		if _, ok := refsPG[d.ContentDigest]; !ok {
			t.Fatalf("pg ReferencedBlobs missing active digest %s", d.ContentDigest)
		}
	}
}

func TestCollectLinkQueryCandidatesUnit(t *testing.T) {
	doc := &DocumentRecord{SourceKey: "sources/eng/design.md"}
	targets := []pgLinkResolutionTarget{{
		doc: doc,
		rawLinks: []markdown.RawLink{
			{ChunkOrdinal: 0, Predicate: protocol.ClaimPredicateDependsOn, RawTarget: "../fin/ledger.md#sec"},
			{ChunkOrdinal: 0, Predicate: protocol.ClaimPredicateRelatedTo, RawTarget: "v1.2"},
			{ChunkOrdinal: 0, Predicate: protocol.ClaimPredicateRelatedTo, RawTarget: "https://example.com/ignore"},
			{ChunkOrdinal: 0, Predicate: protocol.ClaimPredicateRelatedTo, RawTarget: "#local"},
		},
	}}
	exactPaths, bareStems := collectLinkQueryCandidates(targets)
	wantExact := map[string]bool{
		"sources/fin/ledger.md": true,
		"sources/eng/v1.2.md":   true,
		"sources/v1.2.md":       true,
	}
	gotExact := make(map[string]bool, len(exactPaths))
	for _, p := range exactPaths {
		gotExact[p] = true
	}
	for want := range wantExact {
		if !gotExact[want] {
			t.Fatalf("missing exact candidate %q in %v", want, exactPaths)
		}
	}
	if !reflect.DeepEqual(bareStems, []string{"v1.2"}) {
		t.Fatalf("bareStems = %v, want [v1.2]", bareStems)
	}
}

func TestOpenInvalidDSNs(t *testing.T) {
	ctx := context.Background()
	if _, err := Open(ctx, ""); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("empty DSN err = %v, want ErrInvalidInput", err)
	}
	if _, err := Open(ctx, "mysql://localhost/db"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("unsupported scheme err = %v, want ErrInvalidInput", err)
	}
	if _, err := NewPostgresStore(ctx, ""); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("empty postgres DSN err = %v, want ErrInvalidInput", err)
	}
}
