package controlstore

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zzqDeco/knote/internal/authz"
	"github.com/zzqDeco/knote/internal/protocol"
)

const (
	contractStoreID = "01GAHCE4YVKPQEKZQHT2R89MQS"
	contractModelID = "01GAHCE4YVKPQEKZQHT2R89MQV"
)

// RunStoreContractSuite exercises the full transactional, graph-resolution,
// ETag CAS, ACL anti-lockout, revocation, changelog delta, and OpenFGA outbox
// contract against any Store implementation (Memory, Embedded, Postgres).
func RunStoreContractSuite(t *testing.T, newStore func(t *testing.T) Store, scope Scope) {
	t.Helper()
	ctx := context.Background()
	store := newStore(t)
	defer func() { _ = store.Close() }()

	fga, err := authz.NewLocalAuthorizer(contractModelID, nil)
	if err != nil {
		t.Fatal(err)
	}
	drain := func(t *testing.T) {
		t.Helper()
		for {
			n, err := DrainFGAOutbox(ctx, store, contractStoreID, contractModelID, fga, 128)
			if err != nil {
				t.Fatalf("DrainFGAOutbox: %v", err)
			}
			if n == 0 {
				break
			}
		}
	}

	// 1. Ensure KB & bootstrap org admin + folder grants.
	wm0, err := store.EnsureKnowledgeBase(ctx, scope)
	if err != nil {
		t.Fatalf("EnsureKnowledgeBase: %v", err)
	}
	if wm0.CatalogRevision < 1 || wm0.AuthzEpoch < 1 {
		t.Fatalf("unexpected initial watermark: %+v", wm0)
	}
	drain(t)

	orgObj := authz.TypeOrganization + ":" + scope.OrganizationID
	kbObj := authz.TypeKnowledgeBase + ":" + scope.KnowledgeBaseID
	wmACL, _, err := store.ApplyACLMutation(ctx, ACLMutationRequest{
		Scope: scope,
		Actor: "bootstrap",
		Writes: []ACLGrant{
			{ObjectRef: orgObj, Relation: authz.RelationAdmin, SubjectRef: "user:root"},
			{ObjectRef: orgObj, Relation: authz.RelationMember, SubjectRef: "user:alice"},
			{ObjectRef: orgObj, Relation: authz.RelationMember, SubjectRef: "user:carol"},
			{ObjectRef: kbObj, Relation: authz.RelationViewer, SubjectRef: "user:alice"},
		},
		PreventEmptyOrgAdmin: true,
	})
	if err != nil {
		t.Fatalf("ApplyACLMutation bootstrap: %v", err)
	}
	if wmACL.AuthzEpoch <= wm0.AuthzEpoch {
		t.Fatalf("expected authz_epoch bump, got %d <= %d", wmACL.AuthzEpoch, wm0.AuthzEpoch)
	}
	drain(t)

	// Removing the last org admin must fail with ErrLastAdmin.
	if _, _, err := store.ApplyACLMutation(ctx, ACLMutationRequest{
		Scope:                scope,
		Actor:                "root",
		Deletes:              []authz.Tuple{{User: "user:root", Relation: authz.RelationAdmin, Object: orgObj}},
		PreventEmptyOrgAdmin: true,
	}); !errors.Is(err, ErrLastAdmin) {
		t.Fatalf("removing last org admin err = %v, want ErrLastAdmin", err)
	}

	// Structural relation in ACL mutation must be rejected.
	if _, _, err := store.ApplyACLMutation(ctx, ACLMutationRequest{
		Scope: scope,
		Actor: "root",
		Writes: []ACLGrant{
			{ObjectRef: kbObj, Relation: authz.RelationOrganization, SubjectRef: orgObj},
		},
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("structural relation in ACL err = %v, want ErrInvalidInput", err)
	}

	// Ensure restricted folder hr/ before any document exists.
	hrFolder, hrTuples, _, err := store.EnsureFolder(ctx, scope, "hr")
	if err != nil {
		t.Fatalf("EnsureFolder(hr): %v", err)
	}
	if hrFolder.Depth != 1 || len(hrTuples) != 2 {
		t.Fatalf("unexpected hr folder = %+v tuples=%+v", hrFolder, hrTuples)
	}
	if _, _, err := store.ApplyACLMutation(ctx, ACLMutationRequest{
		Scope: scope,
		Actor: "root",
		Writes: []ACLGrant{
			{ObjectRef: hrFolder.AuthzObject, Relation: authz.RelationRestricted, SubjectRef: "user:*"},
			{ObjectRef: hrFolder.AuthzObject, Relation: authz.RelationViewer, SubjectRef: "user:carol"},
		},
	}); err != nil {
		t.Fatalf("restrict hr folder: %v", err)
	}
	drain(t)

	// 2. Out-of-order upload: payment-rfc.md links to [[ledger]] before ledger.md exists.
	rfcBody := "---\ntitle: Payment RFC\n---\n# Settlement\n\nDepends on [[ledger]] for double-entry accounting.\n"
	resRFC, err := store.UpsertDocument(ctx, UpsertDocumentRequest{
		Scope:         scope,
		Path:          "eng/payment-rfc.md",
		RawMarkdown:   rfcBody,
		ContentDigest: protocol.NewContentDigest(rfcBody),
		CreateOnly:    true,
		UpdatedBy:     "alice",
	})
	if err != nil {
		t.Fatalf("UpsertDocument payment-rfc: %v", err)
	}
	if len(resRFC.Document.CrossClaims) != 0 {
		t.Fatalf("expected 0 resolved cross claims before ledger exists, got %+v", resRFC.Document.CrossClaims)
	}
	drain(t)

	// CreateOnly conflict on duplicate path.
	if _, err := store.UpsertDocument(ctx, UpsertDocumentRequest{
		Scope:       scope,
		Path:        "eng/payment-rfc.md",
		RawMarkdown: rfcBody,
		CreateOnly:  true,
		UpdatedBy:   "alice",
	}); !errors.Is(err, ErrConflict) {
		t.Fatalf("CreateOnly duplicate err = %v, want ErrConflict", err)
	}

	// Blank markdown and digest mismatch rejected fail-closed.
	if _, err := store.UpsertDocument(ctx, UpsertDocumentRequest{
		Scope:       scope,
		Path:        "eng/blank.md",
		RawMarkdown: "   \n\t\n",
		UpdatedBy:   "alice",
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("blank doc err = %v, want ErrInvalidInput", err)
	}
	if _, err := store.UpsertDocument(ctx, UpsertDocumentRequest{
		Scope:         scope,
		Path:          "eng/bad-digest.md",
		RawMarkdown:   "# Hello\n",
		ContentDigest: protocol.NewContentDigest("# Other\n"),
		UpdatedBy:     "alice",
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("digest mismatch err = %v, want ErrInvalidInput", err)
	}

	// Upload eng/ledger.md -> payment-rfc.md's [[ledger]] must auto-resolve!
	revBeforeLedger := resRFC.Watermark.CatalogRevision
	ledgerBody := "# Double-Entry Ledger\n\nAtomic debit and credit invariants.\n"
	resLedger, err := store.UpsertDocument(ctx, UpsertDocumentRequest{
		Scope:         scope,
		Path:          "eng/ledger.md",
		RawMarkdown:   ledgerBody,
		ContentDigest: protocol.NewContentDigest(ledgerBody),
		UpdatedBy:     "alice",
	})
	if err != nil {
		t.Fatalf("UpsertDocument ledger: %v", err)
	}
	drain(t)

	refreshedRFC, err := store.GetDocumentByPath(ctx, scope.TenantID, scope.KnowledgeBaseID, "eng/payment-rfc.md")
	if err != nil {
		t.Fatalf("GetDocumentByPath payment-rfc: %v", err)
	}
	if len(refreshedRFC.CrossClaims) != 1 || refreshedRFC.CrossClaims[0].TargetDocID != resLedger.Document.DocID {
		t.Fatalf("expected auto-resolved cross claim to ledger, got %+v", refreshedRFC.CrossClaims)
	}
	crossClaimObj := authz.TypeClaim + ":" + string(refreshedRFC.CrossClaims[0].ClaimID)
	dec, err := fga.Check(ctx, authz.CheckRequest{
		User: "user:alice", Relation: authz.RelationCanView, Object: crossClaimObj, AuthorizationModelID: contractModelID,
	})
	if err != nil || !dec.Allowed {
		t.Fatalf("expected alice can_view auto-resolved claim %s: allowed=%v err=%v", crossClaimObj, dec.Allowed, err)
	}

	// LoadCatalogDelta since revBeforeLedger must include BOTH ledger and refreshed payment-rfc!
	delta, err := store.LoadCatalogDelta(ctx, scope.TenantID, scope.KnowledgeBaseID, revBeforeLedger)
	if err != nil {
		t.Fatalf("LoadCatalogDelta: %v", err)
	}
	if delta.FullReset || len(delta.UpsertedDocs) != 2 || len(delta.RemovedDocIDs) != 0 {
		t.Fatalf("unexpected delta after ledger upsert: full=%v upserted=%d removed=%d",
			delta.FullReset, len(delta.UpsertedDocs), len(delta.RemovedDocIDs))
	}

	// 3. Ambiguity test: uploading fin/ledger.md makes bare [[ledger]] ambiguous -> auto-unresolved!
	finLedgerBody := "# Finance Ledger\n\nQuarterly book close.\n"
	resFinLedger, err := store.UpsertDocument(ctx, UpsertDocumentRequest{
		Scope:       scope,
		Path:        "fin/ledger.md",
		RawMarkdown: finLedgerBody,
		UpdatedBy:   "alice",
	})
	if err != nil {
		t.Fatalf("UpsertDocument fin/ledger: %v", err)
	}
	drain(t)
	// Note: eng/payment-rfc.md is in eng/, so Rule 1 (same directory eng/ledger.md) STILL resolves!
	// Upload a neutral doc docs/overview.md with bare [[ledger]] to verify basename ambiguity!
	overviewBody := "# Overview\n\nMentions bare [[ledger]] without directory.\n"
	resOverview, err := store.UpsertDocument(ctx, UpsertDocumentRequest{
		Scope:       scope,
		Path:        "docs/overview.md",
		RawMarkdown: overviewBody,
		UpdatedBy:   "alice",
	})
	if err != nil {
		t.Fatalf("UpsertDocument docs/overview: %v", err)
	}
	if len(resOverview.Document.CrossClaims) != 0 {
		t.Fatalf("expected 0 claims on ambiguous bare [[ledger]], got %+v", resOverview.Document.CrossClaims)
	}
	drain(t)

	// Delete fin/ledger.md -> bare [[ledger]] becomes unique again -> docs/overview.md auto-resolves!
	if _, err := store.DeleteDocument(ctx, scope, "fin/ledger.md", "wrong-etag", "alice"); !errors.Is(err, ErrConflict) {
		t.Fatalf("DeleteDocument wrong etag err = %v, want ErrConflict", err)
	}
	if _, err := store.DeleteDocument(ctx, scope, "fin/ledger.md", resFinLedger.Document.ETag, "alice"); err != nil {
		t.Fatalf("DeleteDocument fin/ledger: %v", err)
	}
	drain(t)
	refreshedOverview, err := store.GetDocumentByPath(ctx, scope.TenantID, scope.KnowledgeBaseID, "docs/overview.md")
	if err != nil {
		t.Fatalf("GetDocumentByPath overview: %v", err)
	}
	if len(refreshedOverview.CrossClaims) != 1 || refreshedOverview.CrossClaims[0].TargetDocID != resLedger.Document.DocID {
		t.Fatalf("expected docs/overview.md [[ledger]] to auto-resolve after fin/ledger deletion, got %+v", refreshedOverview.CrossClaims)
	}

	// 4. Optimistic concurrency IfMatchETag on UpsertDocument.
	if _, err := store.UpsertDocument(ctx, UpsertDocumentRequest{
		Scope:       scope,
		Path:        "eng/ledger.md",
		RawMarkdown: ledgerBody + "\nUpdate v2.\n",
		IfMatchETag: "stale-etag",
		UpdatedBy:   "alice",
	}); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale IfMatchETag err = %v, want ErrConflict", err)
	}
	ledgerBodyV2 := ledgerBody + "\nUpdate v2.\n"
	resLedgerV2, err := store.UpsertDocument(ctx, UpsertDocumentRequest{
		Scope:       scope,
		Path:        "eng/ledger.md",
		RawMarkdown: ledgerBodyV2,
		IfMatchETag: resLedger.Document.ETag,
		UpdatedBy:   "alice",
	})
	if err != nil {
		t.Fatalf("valid IfMatchETag upsert: %v", err)
	}
	drain(t)

	// 5. MoveDocument: move eng/ledger.md into restricted hr/ledger.md -> alice loses view on doc AND incoming claim!
	resMoved, err := store.MoveDocument(
		ctx, scope, "eng/ledger.md", "hr/ledger.md",
		ledgerBodyV2, resLedgerV2.Document.ContentDigest, resLedgerV2.Document.ETag, "root",
	)
	if err != nil {
		t.Fatalf("MoveDocument eng/ledger -> hr/ledger: %v", err)
	}
	drain(t)

	// Old path gone, new path exists under restricted hr/.
	if _, err := store.GetDocumentByPath(ctx, scope.TenantID, scope.KnowledgeBaseID, "eng/ledger.md"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("old moved path err = %v, want ErrNotFound", err)
	}
	decAliceMoved, err := fga.Check(ctx, authz.CheckRequest{
		User: "user:alice", Relation: authz.RelationCanView, Object: resMoved.Document.AuthzObject, AuthorizationModelID: contractModelID,
	})
	if err != nil || decAliceMoved.Allowed {
		t.Fatalf("expected alice denied on moved hr/ledger.md: allowed=%v err=%v", decAliceMoved.Allowed, err)
	}
	decCarolMoved, err := fga.Check(ctx, authz.CheckRequest{
		User: "user:carol", Relation: authz.RelationCanView, Object: resMoved.Document.AuthzObject, AuthorizationModelID: contractModelID,
	})
	if err != nil || !decCarolMoved.Allowed {
		t.Fatalf("expected carol allowed on moved hr/ledger.md: allowed=%v err=%v", decCarolMoved.Allowed, err)
	}
	// Overview's [[ledger]] now resolves to hr/ledger.md; alice must be DENIED on that cross-doc claim!
	overviewAfterMove, err := store.GetDocumentByPath(ctx, scope.TenantID, scope.KnowledgeBaseID, "docs/overview.md")
	if err != nil {
		t.Fatalf("GetDocumentByPath overview after move: %v", err)
	}
	if len(overviewAfterMove.CrossClaims) != 1 || overviewAfterMove.CrossClaims[0].TargetSourceKey != "sources/hr/ledger.md" {
		t.Fatalf("expected overview claim retargeted to hr/ledger.md, got %+v", overviewAfterMove.CrossClaims)
	}
	movedClaimObj := authz.TypeClaim + ":" + string(overviewAfterMove.CrossClaims[0].ClaimID)
	decAliceClaim, err := fga.Check(ctx, authz.CheckRequest{
		User: "user:alice", Relation: authz.RelationCanView, Object: movedClaimObj, AuthorizationModelID: contractModelID,
	})
	if err != nil || decAliceClaim.Allowed {
		t.Fatalf("expected alice denied on cross-claim targeting restricted hr/ledger.md: allowed=%v err=%v", decAliceClaim.Allowed, err)
	}

	// 6. RecordRevocation with retire=true removes document from active snapshot and records revocation event.
	epochBeforeRetire := resMoved.Watermark.AuthzEpoch
	wmRetire, err := store.RecordRevocation(ctx, scope, []protocol.ResourceID{resMoved.Document.DocID}, true, "root")
	if err != nil {
		t.Fatalf("RecordRevocation retire: %v", err)
	}
	drain(t)
	if _, err := store.GetDocumentByPath(ctx, scope.TenantID, scope.KnowledgeBaseID, "hr/ledger.md"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("retired doc still returned as active: err=%v", err)
	}
	revs, wmAfterRev, err := store.ListRevocationsSince(ctx, scope.TenantID, scope.KnowledgeBaseID, epochBeforeRetire)
	if err != nil || wmAfterRev.AuthzEpoch != wmRetire.AuthzEpoch || len(revs) == 0 || !revs[len(revs)-1].Retired {
		t.Fatalf("ListRevocationsSince = (%+v, %+v, %v)", revs, wmAfterRev, err)
	}

	// 7. Concurrent writes to distinct paths serialize cleanly without gaps in catalog_revision.
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			p := fmt.Sprintf("eng/concurrent-%d.md", i)
			_, err := store.UpsertDocument(ctx, UpsertDocumentRequest{
				Scope:       scope,
				Path:        p,
				RawMarkdown: fmt.Sprintf("# Concurrent %d\n\nBody %d.\n", i, i),
				UpdatedBy:   "alice",
			})
			if err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent upsert failed: %v", err)
	}
	docsList, err := store.ListDocuments(ctx, scope.TenantID, scope.KnowledgeBaseID, "eng")
	if err != nil {
		t.Fatalf("ListDocuments(eng): %v", err)
	}
	if len(docsList) != 9 { // payment-rfc.md + 8 concurrent docs
		t.Fatalf("ListDocuments(eng) count = %d, want 9", len(docsList))
	}

	// 8. Direct document ACL grants migrate cleanly across MoveDocument and are
	//    purged on DeleteDocument so re-creating at the same path never inherits zombie grants.
	secretBody := "# Direct ACL Doc\n\nSecret content.\n"
	aclDocRes, err := store.UpsertDocument(ctx, UpsertDocumentRequest{
		Scope:       scope,
		Path:        "eng/direct-acl.md",
		RawMarkdown: secretBody,
		UpdatedBy:   "alice",
	})
	if err != nil {
		t.Fatalf("UpsertDocument direct-acl: %v", err)
	}
	drain(t)
	if _, _, err := store.ApplyACLMutation(ctx, ACLMutationRequest{
		Scope: scope,
		Actor: "root",
		Writes: []ACLGrant{
			{ObjectRef: aclDocRes.Document.AuthzObject, Relation: authz.RelationRestricted, SubjectRef: "user:*"},
			{ObjectRef: aclDocRes.Document.AuthzObject, Relation: authz.RelationViewer, SubjectRef: "user:carol"},
		},
		PreventEmptyOrgAdmin: true,
	}); err != nil {
		t.Fatalf("ApplyACLMutation direct doc grants: %v", err)
	}
	drain(t)

	// Move direct-acl.md -> eng/direct-acl-moved.md: restricted + carol viewer must follow!
	movedACLRes, err := store.MoveDocument(
		ctx, scope, "eng/direct-acl.md", "eng/direct-acl-moved.md",
		secretBody, aclDocRes.Document.ContentDigest, aclDocRes.Document.ETag, "alice",
	)
	if err != nil {
		t.Fatalf("MoveDocument direct-acl: %v", err)
	}
	drain(t)

	oldGrants, err := store.ListACLGrants(ctx, scope.TenantID, scope.KnowledgeBaseID, aclDocRes.Document.AuthzObject)
	if err != nil || len(oldGrants) != 0 {
		t.Fatalf("expected 0 remaining ACL grants on old doc path after move, got %+v err=%v", oldGrants, err)
	}
	newGrants, err := store.ListACLGrants(ctx, scope.TenantID, scope.KnowledgeBaseID, movedACLRes.Document.AuthzObject)
	if err != nil || len(newGrants) != 2 {
		t.Fatalf("expected 2 migrated ACL grants on moved doc, got %+v err=%v", newGrants, err)
	}
	decAliceRestricted, err := fga.Check(ctx, authz.CheckRequest{
		User: "user:alice", Relation: authz.RelationCanView, Object: movedACLRes.Document.AuthzObject, AuthorizationModelID: contractModelID,
	})
	if err != nil || decAliceRestricted.Allowed {
		t.Fatalf("expected alice denied on moved restricted doc: allowed=%v err=%v", decAliceRestricted.Allowed, err)
	}
	decCarolMovedDirect, err := fga.Check(ctx, authz.CheckRequest{
		User: "user:carol", Relation: authz.RelationCanView, Object: movedACLRes.Document.AuthzObject, AuthorizationModelID: contractModelID,
	})
	if err != nil || !decCarolMovedDirect.Allowed {
		t.Fatalf("expected carol allowed on moved restricted doc: allowed=%v err=%v", decCarolMovedDirect.Allowed, err)
	}

	// Delete moved doc and re-create at the exact same path -> carol's old direct grant must be gone!
	if _, err := store.DeleteDocument(ctx, scope, "eng/direct-acl-moved.md", movedACLRes.Document.ETag, "alice"); err != nil {
		t.Fatalf("DeleteDocument direct-acl-moved: %v", err)
	}
	drain(t)
	afterDelGrants, err := store.ListACLGrants(ctx, scope.TenantID, scope.KnowledgeBaseID, movedACLRes.Document.AuthzObject)
	if err != nil || len(afterDelGrants) != 0 {
		t.Fatalf("expected 0 ACL grants after delete, got %+v err=%v", afterDelGrants, err)
	}
	rebornRes, err := store.UpsertDocument(ctx, UpsertDocumentRequest{
		Scope:       scope,
		Path:        "eng/direct-acl-moved.md",
		RawMarkdown: "# Reborn Clean Doc\n\nPublic eng doc.\n",
		UpdatedBy:   "alice",
	})
	if err != nil {
		t.Fatalf("UpsertDocument reborn direct-acl-moved: %v", err)
	}
	drain(t)
	decAliceReborn, err := fga.Check(ctx, authz.CheckRequest{
		User: "user:alice", Relation: authz.RelationCanView, Object: rebornRes.Document.AuthzObject, AuthorizationModelID: contractModelID,
	})
	if err != nil || !decAliceReborn.Allowed {
		t.Fatalf("expected alice allowed on clean reborn doc (no zombie restricted): allowed=%v err=%v", decAliceReborn.Allowed, err)
	}
	decCarolReborn, err := fga.Check(ctx, authz.CheckRequest{
		User: "user:carol", Relation: authz.RelationCanView, Object: rebornRes.Document.AuthzObject, AuthorizationModelID: contractModelID,
	})
	if err != nil || decCarolReborn.Allowed {
		t.Fatalf("expected carol denied on clean reborn doc (no zombie direct viewer): allowed=%v err=%v", decCarolReborn.Allowed, err)
	}

	// 9. AuthoritativeTuples + ReconcileOpenFGA heals a wiped/restarted empty authorizer
	//    and optionally prunes stale tuples when prune=true.
	wantTuples, err := store.AuthoritativeTuples(ctx, scope.TenantID, scope.KnowledgeBaseID)
	if err != nil || len(wantTuples) == 0 {
		t.Fatalf("AuthoritativeTuples: len=%d err=%v", len(wantTuples), err)
	}
	wipedFGA, err := authz.NewLocalAuthorizer(contractModelID, nil)
	if err != nil {
		t.Fatal(err)
	}
	needs, err := NeedsOpenFGAReconcile(ctx, scope, contractStoreID, wipedFGA)
	if err != nil || !needs {
		t.Fatalf("NeedsOpenFGAReconcile on wiped FGA = (%v, %v), want (true, nil)", needs, err)
	}
	recRes, err := ReconcileOpenFGA(ctx, store, scope, contractStoreID, contractModelID, wipedFGA, wipedFGA, false)
	if err != nil {
		t.Fatalf("ReconcileOpenFGA heal: %v", err)
	}
	if recRes.AuthoritativeCount != len(wantTuples) || recRes.WrittenCount != len(wantTuples) || recRes.DeletedCount != 0 {
		t.Fatalf("ReconcileOpenFGA heal result = %+v, want auth=%d written=%d deleted=0", recRes, len(wantTuples), len(wantTuples))
	}
	needsAfter, err := NeedsOpenFGAReconcile(ctx, scope, contractStoreID, wipedFGA)
	if err != nil || needsAfter {
		t.Fatalf("NeedsOpenFGAReconcile after heal = (%v, %v), want (false, nil)", needsAfter, err)
	}
	decHealed, err := wipedFGA.Check(ctx, authz.CheckRequest{
		User: "user:alice", Relation: authz.RelationCanView, Object: rebornRes.Document.AuthzObject, AuthorizationModelID: contractModelID,
	})
	if err != nil || !decHealed.Allowed {
		t.Fatalf("expected alice allowed on healed FGA: allowed=%v err=%v", decHealed.Allowed, err)
	}
	// Inject a stale tuple and verify prune=true removes it.
	stale := authz.Tuple{User: "user:carol", Relation: authz.RelationViewer, Object: rebornRes.Document.AuthzObject}
	if err := wipedFGA.ApplyTupleChanges(ctx, authz.TupleWriteRequest{
		StoreID: contractStoreID, AuthorizationModelID: contractModelID, Writes: []authz.Tuple{stale},
	}); err != nil {
		t.Fatal(err)
	}
	pruneRes, err := ReconcileOpenFGA(ctx, store, scope, contractStoreID, contractModelID, wipedFGA, wipedFGA, true)
	if err != nil {
		t.Fatalf("ReconcileOpenFGA prune: %v", err)
	}
	if pruneRes.WrittenCount != 0 || pruneRes.DeletedCount != 1 {
		t.Fatalf("ReconcileOpenFGA prune result = %+v, want written=0 deleted=1", pruneRes)
	}

	// 10. Document revision history, retention cap, move migration, delete purge,
	//     and ReferencedBlobs GC safety.
	revPath := "eng/revisions.md"
	revMovedPath := "eng/revisions-moved.md"
	r1Body := "# Rev 1\n\nInitial version.\n"
	r1Res, err := store.UpsertDocument(ctx, UpsertDocumentRequest{
		Scope: scope, Path: revPath, RawMarkdown: r1Body, UpdatedBy: "alice",
	})
	if err != nil {
		t.Fatalf("rev1 upsert: %v", err)
	}
	r2Body := "# Rev 2\n\nSecond version.\n"
	r2Res, err := store.UpsertDocument(ctx, UpsertDocumentRequest{
		Scope: scope, Path: revPath, RawMarkdown: r2Body, IfMatchETag: r1Res.Document.ETag, UpdatedBy: "alice",
	})
	if err != nil {
		t.Fatalf("rev2 upsert: %v", err)
	}
	docRevs, err := store.ListDocumentRevisions(ctx, scope.TenantID, scope.KnowledgeBaseID, revPath, 10)
	if err != nil || len(docRevs) != 2 {
		t.Fatalf("ListDocumentRevisions len=%d err=%v, want 2", len(docRevs), err)
	}
	if docRevs[0].Revision != r2Res.Watermark.CatalogRevision || docRevs[0].Operation != "update" ||
		docRevs[1].Revision != r1Res.Watermark.CatalogRevision || docRevs[1].Operation != "create" {
		t.Fatalf("unexpected revision order/ops: %+v", docRevs)
	}
	gotRev1, err := store.GetDocumentRevision(ctx, scope.TenantID, scope.KnowledgeBaseID, revPath, r1Res.Watermark.CatalogRevision)
	if err != nil || gotRev1.ContentDigest != r1Res.Document.ContentDigest {
		t.Fatalf("GetDocumentRevision(r1) = (%+v, %v), want digest %s", gotRev1, err, r1Res.Document.ContentDigest)
	}
	limited, err := store.ListDocumentRevisions(ctx, scope.TenantID, scope.KnowledgeBaseID, revPath, 1)
	if err != nil || len(limited) != 1 || limited[0].Revision != r2Res.Watermark.CatalogRevision {
		t.Fatalf("ListDocumentRevisions limit=1 = (%+v, %v)", limited, err)
	}
	refsWithHistory, err := store.ReferencedBlobs(ctx)
	if err != nil {
		t.Fatalf("ReferencedBlobs with history: %v", err)
	}
	if _, ok := refsWithHistory[r1Res.Document.ContentDigest]; !ok {
		t.Fatalf("historical revision r1 digest %s must be protected in ReferencedBlobs", r1Res.Document.ContentDigest)
	}

	// Move preserves prior revisions and appends "move".
	movedRevRes, err := store.MoveDocument(ctx, scope, revPath, revMovedPath, r2Body, r2Res.Document.ContentDigest, r2Res.Document.ETag, "alice")
	if err != nil {
		t.Fatalf("MoveDocument revisions: %v", err)
	}
	movedRevs, err := store.ListDocumentRevisions(ctx, scope.TenantID, scope.KnowledgeBaseID, revMovedPath, 10)
	if err != nil || len(movedRevs) != 3 {
		t.Fatalf("ListDocumentRevisions after move len=%d err=%v, want 3", len(movedRevs), err)
	}
	if movedRevs[0].Operation != "move" || movedRevs[0].Revision != movedRevRes.Watermark.CatalogRevision ||
		movedRevs[2].ContentDigest != r1Res.Document.ContentDigest {
		t.Fatalf("unexpected revisions after move: %+v", movedRevs)
	}

	// Exceed retention cap (DefaultMaxDocumentRevisions = 50): oldest r1 must be evicted.
	lastETag := movedRevRes.Document.ETag
	for i := 0; i < DefaultMaxDocumentRevisions; i++ {
		up, err := store.UpsertDocument(ctx, UpsertDocumentRequest{
			Scope: scope, Path: revMovedPath,
			RawMarkdown: fmt.Sprintf("# Rev Cap %d\n\nCap body %d.\n", i, i),
			IfMatchETag: lastETag, UpdatedBy: "alice",
		})
		if err != nil {
			t.Fatalf("cap upsert %d: %v", i, err)
		}
		lastETag = up.Document.ETag
	}
	cappedRevs, err := store.ListDocumentRevisions(ctx, scope.TenantID, scope.KnowledgeBaseID, revMovedPath, 100)
	if err != nil || len(cappedRevs) != DefaultMaxDocumentRevisions {
		t.Fatalf("capped ListDocumentRevisions len=%d err=%v, want %d", len(cappedRevs), err, DefaultMaxDocumentRevisions)
	}
	if _, err := store.GetDocumentRevision(ctx, scope.TenantID, scope.KnowledgeBaseID, revMovedPath, r1Res.Watermark.CatalogRevision); !errors.Is(err, ErrNotFound) {
		t.Fatalf("evicted revision r1 err = %v, want ErrNotFound", err)
	}
	refsAfterCap, err := store.ReferencedBlobs(ctx)
	if err != nil {
		t.Fatalf("ReferencedBlobs after cap: %v", err)
	}
	if _, ok := refsAfterCap[r1Res.Document.ContentDigest]; ok {
		t.Fatalf("evicted revision r1 digest %s should no longer be in ReferencedBlobs", r1Res.Document.ContentDigest)
	}

	// Delete purges all retained revisions and releases blobs from ReferencedBlobs.
	newestDigest := cappedRevs[0].ContentDigest
	if _, err := store.DeleteDocument(ctx, scope, revMovedPath, lastETag, "alice"); err != nil {
		t.Fatalf("DeleteDocument revisions: %v", err)
	}
	if _, err := store.ListDocumentRevisions(ctx, scope.TenantID, scope.KnowledgeBaseID, revMovedPath, 10); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ListDocumentRevisions after delete err = %v, want ErrNotFound", err)
	}
	refsAfterDel, err := store.ReferencedBlobs(ctx)
	if err != nil {
		t.Fatalf("ReferencedBlobs after delete: %v", err)
	}
	if _, ok := refsAfterDel[newestDigest]; ok {
		t.Fatalf("deleted doc digest %s should no longer be in ReferencedBlobs", newestDigest)
	}

	// 11. OutboxStats reflects pending backlog before drain and zeroes cleanly after drain.
	if _, err := store.UpsertDocument(ctx, UpsertDocumentRequest{
		Scope: scope, Path: "eng/outbox-stats.md", RawMarkdown: "# Outbox Stats\n\nPending tuple check.\n", UpdatedBy: "alice",
	}); err != nil {
		t.Fatalf("outbox stats upsert: %v", err)
	}
	pendingStats, err := store.OutboxStats(ctx)
	if err != nil {
		t.Fatalf("OutboxStats pending: %v", err)
	}
	if pendingStats.PendingCount < 1 || pendingStats.OldestAt.IsZero() {
		t.Fatalf("expected non-empty outbox stats before drain, got %+v", pendingStats)
	}
	drain(t)
	emptyStats, err := store.OutboxStats(ctx)
	if err != nil {
		t.Fatalf("OutboxStats drained: %v", err)
	}
	if emptyStats.PendingCount != 0 || !emptyStats.OldestAt.IsZero() {
		t.Fatalf("expected empty outbox stats after drain, got %+v", emptyStats)
	}

	// 12. ListKnowledgeBases scopes by tenant and sorts deterministically.
	scope2 := Scope{TenantID: scope.TenantID, KnowledgeBaseID: "AAA-kb", OrganizationID: scope.OrganizationID}
	otherTenant := Scope{TenantID: scope.TenantID + "-other", KnowledgeBaseID: "other-kb", OrganizationID: "other-org"}
	if _, err := store.EnsureKnowledgeBase(ctx, scope2); err != nil {
		t.Fatalf("EnsureKnowledgeBase(scope2): %v", err)
	}
	if _, err := store.EnsureKnowledgeBase(ctx, otherTenant); err != nil {
		t.Fatalf("EnsureKnowledgeBase(otherTenant): %v", err)
	}
	drain(t)
	listedKBs, err := store.ListKnowledgeBases(ctx, scope.TenantID)
	if err != nil {
		t.Fatalf("ListKnowledgeBases: %v", err)
	}
	if len(listedKBs) != 2 || listedKBs[0].KnowledgeBaseID != scope2.KnowledgeBaseID || listedKBs[1].KnowledgeBaseID != scope.KnowledgeBaseID {
		t.Fatalf("ListKnowledgeBases(%s) = %+v, want [%s, %s]", scope.TenantID, listedKBs, scope2.KnowledgeBaseID, scope.KnowledgeBaseID)
	}

	// 13. Multi-KB ReconcileOpenFGA(..., prune=true) in a shared OpenFGA store
	//     must prune ONLY rogue tuples and preserve every sibling KB's tuples.
	hrScope := Scope{TenantID: scope.TenantID, KnowledgeBaseID: "hr-sibling", OrganizationID: scope.OrganizationID}
	if _, err := store.EnsureKnowledgeBase(ctx, hrScope); err != nil {
		t.Fatalf("EnsureKnowledgeBase(hrScope): %v", err)
	}
	hrDocRes, err := store.UpsertDocument(ctx, UpsertDocumentRequest{
		Scope:       hrScope,
		Path:        "policies/comp.md",
		RawMarkdown: "# HR Comp\n\nSibling KB policy.\n",
		UpdatedBy:   "alice",
	})
	if err != nil {
		t.Fatalf("UpsertDocument(hrScope): %v", err)
	}
	if _, _, err := store.ApplyACLMutation(ctx, ACLMutationRequest{
		Scope: hrScope,
		Actor: "root",
		Writes: []ACLGrant{
			{ObjectRef: authz.TypeKnowledgeBase + ":" + hrScope.KnowledgeBaseID, Relation: authz.RelationViewer, SubjectRef: "user:carol"},
		},
	}); err != nil {
		t.Fatalf("ApplyACLMutation(hrScope): %v", err)
	}
	drain(t)

	sharedFGA, err := authz.NewLocalAuthorizer(contractModelID, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, sc := range []Scope{scope, scope2, otherTenant, hrScope} {
		if _, err := ReconcileOpenFGA(ctx, store, sc, contractStoreID, contractModelID, sharedFGA, sharedFGA, false); err != nil {
			t.Fatalf("seed sharedFGA for %s/%s: %v", sc.TenantID, sc.KnowledgeBaseID, err)
		}
	}
	rogueTuple := authz.Tuple{User: "user:mallory", Relation: authz.RelationViewer, Object: "document:rogue_orphan_doc"}
	if err := sharedFGA.ApplyTupleChanges(ctx, authz.TupleWriteRequest{
		StoreID: contractStoreID, AuthorizationModelID: contractModelID, Writes: []authz.Tuple{rogueTuple},
	}); err != nil {
		t.Fatalf("inject rogue tuple: %v", err)
	}

	multiPruneRes, err := ReconcileOpenFGA(ctx, store, scope, contractStoreID, contractModelID, sharedFGA, sharedFGA, true)
	if err != nil {
		t.Fatalf("multi-KB ReconcileOpenFGA prune: %v", err)
	}
	if multiPruneRes.WrittenCount != 0 || multiPruneRes.DeletedCount != 1 {
		t.Fatalf("multi-KB ReconcileOpenFGA prune = %+v, want written=0 deleted=1", multiPruneRes)
	}
	allRemaining, err := sharedFGA.ReadTuples(ctx, contractStoreID, authz.Tuple{})
	if err != nil {
		t.Fatalf("ReadTuples after multi-KB prune: %v", err)
	}
	remainingSet := make(map[authz.Tuple]struct{}, len(allRemaining))
	for _, tup := range allRemaining {
		remainingSet[tup] = struct{}{}
	}
	if _, rogueStillPresent := remainingSet[rogueTuple]; rogueStillPresent {
		t.Fatalf("rogue tuple %+v was not pruned", rogueTuple)
	}
	hrWantTuples, err := store.AuthoritativeTuples(ctx, hrScope.TenantID, hrScope.KnowledgeBaseID)
	if err != nil {
		t.Fatalf("AuthoritativeTuples(hrScope): %v", err)
	}
	for _, tup := range hrWantTuples {
		if _, ok := remainingSet[tup]; !ok {
			t.Fatalf("multi-KB prune deleted sibling KB tuple: %+v", tup)
		}
	}
	decCarolHR, err := sharedFGA.Check(ctx, authz.CheckRequest{
		User: "user:carol", Relation: authz.RelationCanView, Object: hrDocRes.Document.AuthzObject, AuthorizationModelID: contractModelID,
	})
	if err != nil || !decCarolHR.Allowed {
		t.Fatalf("expected carol to retain can_view on sibling hr doc after eng prune: allowed=%v err=%v", decCarolHR.Allowed, err)
	}

	// Managed access tokens (PAT) contract: create, conflict, get, list/filter, idempotent revoke.
	exp := time.Now().UTC().Add(24 * time.Hour).Truncate(time.Second)
	hash1 := strings.Repeat("a", 64)
	hash2 := strings.Repeat("b", 64)
	created1, err := store.CreateAccessToken(ctx, CreateAccessTokenRequest{
		TenantID:    scope.TenantID,
		TokenID:     "tok_0011223344556677",
		Name:        "fx-agent",
		PrincipalID: "alice",
		SecretHash:  hash1,
		ReadOnly:    true,
		AllowedKBs:  []string{"HRKB", "EngKB", "EngKB"},
		AgentID:     "fx",
		CreatedBy:   "admin",
		ExpiresAt:   &exp,
	})
	if err != nil {
		t.Fatalf("CreateAccessToken(1): %v", err)
	}
	if created1.TokenID != "tok_0011223344556677" || !created1.ReadOnly || len(created1.AllowedKBs) != 2 ||
		created1.AllowedKBs[0] != "EngKB" || created1.AllowedKBs[1] != "HRKB" {
		t.Fatalf("unexpected created token 1: %+v", created1)
	}
	if _, err := store.CreateAccessToken(ctx, CreateAccessTokenRequest{
		TenantID:    scope.TenantID,
		TokenID:     "tok_0011223344556677",
		Name:        "dup",
		PrincipalID: "alice",
		SecretHash:  hash1,
		CreatedBy:   "admin",
	}); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate CreateAccessToken err = %v, want ErrConflict", err)
	}
	created2, err := store.CreateAccessToken(ctx, CreateAccessTokenRequest{
		TenantID:    scope.TenantID,
		TokenID:     "tok_8899aabbccddeeff",
		Name:        "bob-cli",
		PrincipalID: "bob",
		SecretHash:  hash2,
		CreatedBy:   "bob",
	})
	if err != nil {
		t.Fatalf("CreateAccessToken(2): %v", err)
	}
	got1, err := store.GetAccessToken(ctx, scope.TenantID, created1.TokenID)
	if err != nil || got1.SecretHash != hash1 || got1.AgentID != "fx" {
		t.Fatalf("GetAccessToken(1) = %+v, err=%v", got1, err)
	}
	if _, err := store.GetAccessToken(ctx, scope.TenantID, "tok_ffffffffffffffff"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing GetAccessToken err = %v, want ErrNotFound", err)
	}
	allToks, err := store.ListAccessTokens(ctx, scope.TenantID, "")
	if err != nil || len(allToks) != 2 {
		t.Fatalf("ListAccessTokens(all) = %d, err=%v", len(allToks), err)
	}
	aliceToks, err := store.ListAccessTokens(ctx, scope.TenantID, "alice")
	if err != nil || len(aliceToks) != 1 || aliceToks[0].TokenID != created1.TokenID {
		t.Fatalf("ListAccessTokens(alice) = %+v, err=%v", aliceToks, err)
	}
	rev1, err := store.RevokeAccessToken(ctx, scope.TenantID, created1.TokenID, "admin")
	if err != nil || rev1.RevokedAt == nil || rev1.RevokedBy != "admin" {
		t.Fatalf("RevokeAccessToken(1) = %+v, err=%v", rev1, err)
	}
	rev1Again, err := store.RevokeAccessToken(ctx, scope.TenantID, created1.TokenID, "alice")
	if err != nil || rev1Again.RevokedAt == nil || !rev1Again.RevokedAt.Equal(*rev1.RevokedAt) || rev1Again.RevokedBy != "admin" {
		t.Fatalf("idempotent RevokeAccessToken(1) = %+v, want original revoke metadata %+v, err=%v", rev1Again, rev1, err)
	}
	if _, err := store.RevokeAccessToken(ctx, scope.TenantID, "tok_ffffffffffffffff", "admin"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("RevokeAccessToken(missing) err = %v, want ErrNotFound", err)
	}
	if _, err := store.GetAccessToken(ctx, "other_tenant", created2.TokenID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-tenant GetAccessToken err = %v, want ErrNotFound", err)
	}
}

func TestEmbeddedStoreAccessTokenDiskPersistenceAndLegacyCompat(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	stateFile := filepath.Join(dir, "controlstore.json")

	// 1. Legacy v1 snapshot without access_tokens key must load cleanly.
	legacyJSON := `{"version":1,"next_outbox_id":1,"kbs":{},"outbox":[]}`
	if err := os.WriteFile(stateFile, []byte(legacyJSON), 0o640); err != nil {
		t.Fatal(err)
	}
	store, err := NewEmbeddedStore(stateFile)
	if err != nil {
		t.Fatalf("NewEmbeddedStore(legacy v1): %v", err)
	}
	exp := time.Now().UTC().Add(48 * time.Hour).Truncate(time.Second)
	hash := strings.Repeat("c", 64)
	if _, err := store.CreateAccessToken(ctx, CreateAccessTokenRequest{
		TenantID:    "acme",
		TokenID:     "tok_1234567890abcdef",
		Name:        "fx-prod",
		PrincipalID: "alice",
		SecretHash:  hash,
		ReadOnly:    true,
		AllowedKBs:  []string{"EngKB"},
		AgentID:     "fx",
		CreatedBy:   "admin",
		ExpiresAt:   &exp,
	}); err != nil {
		t.Fatalf("CreateAccessToken: %v", err)
	}
	if _, err := store.RevokeAccessToken(ctx, "acme", "tok_1234567890abcdef", "admin"); err != nil {
		t.Fatalf("RevokeAccessToken: %v", err)
	}
	_ = store.Close()

	// 2. Reopen from disk and verify exact token + revocation metadata survived.
	reopened, err := NewEmbeddedStore(stateFile)
	if err != nil {
		t.Fatalf("reopen NewEmbeddedStore: %v", err)
	}
	defer func() { _ = reopened.Close() }()
	got, err := reopened.GetAccessToken(ctx, "acme", "tok_1234567890abcdef")
	if err != nil {
		t.Fatalf("GetAccessToken after reload: %v", err)
	}
	if got.SecretHash != hash || !got.ReadOnly || len(got.AllowedKBs) != 1 || got.AllowedKBs[0] != "EngKB" || got.RevokedAt == nil || got.RevokedBy != "admin" {
		t.Fatalf("reloaded access token mismatch: %+v", got)
	}
}
