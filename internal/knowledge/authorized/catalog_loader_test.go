package authorized_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zzqDeco/knote/internal/authz"
	"github.com/zzqDeco/knote/internal/controlstore"
	"github.com/zzqDeco/knote/internal/knowledge/authorized"
	"github.com/zzqDeco/knote/internal/knowledge/hybrid"
	"github.com/zzqDeco/knote/internal/objectstore"
	"github.com/zzqDeco/knote/internal/protocol"
)

func TestCatalogControlAndObjectStoreEndToEndAuthorizedLifecycle(t *testing.T) {
	ctx := context.Background()
	const (
		storeID = "01GAHCE4YVKPQEKZQHT2R89MQS"
		modelID = "01GAHCE4YVKPQEKZQHT2R89MQV"
	)
	scope := controlstore.Scope{TenantID: "tenant-e2e", KnowledgeBaseID: "KnoteKB", OrganizationID: "acme"}

	objDir := t.TempDir()
	objects, err := objectstore.NewLocalStore(objectstore.LocalConfig{RootDir: objDir})
	if err != nil {
		t.Fatal(err)
	}
	control := controlstore.NewMemoryStore()
	fga, err := authz.NewLocalAuthorizer(modelID, nil)
	if err != nil {
		t.Fatal(err)
	}

	drain := func(t *testing.T) {
		t.Helper()
		for {
			n, err := controlstore.DrainFGAOutbox(ctx, control, storeID, modelID, fga, 128)
			if err != nil {
				t.Fatalf("DrainFGAOutbox: %v", err)
			}
			if n == 0 {
				break
			}
		}
	}

	putDoc := func(t *testing.T, path, body, ifMatch string) controlstore.MutationResult {
		t.Helper()
		info, err := objectstore.PutBytes(ctx, objects, objectstore.NamespaceBlobs, []byte(body))
		if err != nil {
			t.Fatalf("objectstore.PutBytes(%s): %v", path, err)
		}
		res, err := control.UpsertDocument(ctx, controlstore.UpsertDocumentRequest{
			Scope:         scope,
			Path:          path,
			RawMarkdown:   body,
			ContentDigest: info.Digest,
			IfMatchETag:   ifMatch,
			UpdatedBy:     "alice",
		})
		if err != nil {
			t.Fatalf("control.UpsertDocument(%s): %v", path, err)
		}
		drain(t)
		return res
	}

	// Bootstrap KB & ACLs: alice sees KB except restricted hr/; carol sees KB + hr/.
	if _, err := control.EnsureKnowledgeBase(ctx, scope); err != nil {
		t.Fatal(err)
	}
	hrFolder, _, _, err := control.EnsureFolder(ctx, scope, "hr")
	if err != nil {
		t.Fatal(err)
	}
	orgObj := authz.TypeOrganization + ":" + scope.OrganizationID
	kbObj := authz.TypeKnowledgeBase + ":" + scope.KnowledgeBaseID
	if _, _, err := control.ApplyACLMutation(ctx, controlstore.ACLMutationRequest{
		Scope: scope,
		Actor: "bootstrap",
		Writes: []controlstore.ACLGrant{
			{ObjectRef: orgObj, Relation: authz.RelationAdmin, SubjectRef: "user:root"},
			{ObjectRef: orgObj, Relation: authz.RelationMember, SubjectRef: "user:alice"},
			{ObjectRef: orgObj, Relation: authz.RelationMember, SubjectRef: "user:carol"},
			{ObjectRef: kbObj, Relation: authz.RelationViewer, SubjectRef: "user:alice"},
			{ObjectRef: kbObj, Relation: authz.RelationViewer, SubjectRef: "user:carol"},
			{ObjectRef: hrFolder.AuthzObject, Relation: authz.RelationRestricted, SubjectRef: "user:*"},
			{ObjectRef: hrFolder.AuthzObject, Relation: authz.RelationViewer, SubjectRef: "user:carol"},
		},
		PreventEmptyOrgAdmin: true,
	}); err != nil {
		t.Fatal(err)
	}
	drain(t)

	// Wire CatalogEngine + CatalogEvidenceLoader + authorized.Service with Claim traversal!
	engine, err := hybrid.NewCatalogEngine(hybrid.CatalogOptions{
		Store:           control,
		TenantID:        scope.TenantID,
		KnowledgeBaseID: scope.KnowledgeBaseID,
	})
	if err != nil {
		t.Fatal(err)
	}
	loader, err := authorized.NewCatalogEvidenceLoader(authorized.CatalogEvidenceLoaderOptions{
		Control:         control,
		Objects:         objects,
		TenantID:        scope.TenantID,
		KnowledgeBaseID: scope.KnowledgeBaseID,
	})
	if err != nil {
		t.Fatal(err)
	}
	cache, err := authorized.NewQueryCache(64)
	if err != nil {
		t.Fatal(err)
	}
	svc, err := authorized.New(authorized.Options{
		Backend:          engine,
		Authorizer:       fga,
		Loader:           loader,
		Cache:            cache,
		RetrieverVersion: "catalog-e2e-v1",
		Traversal: authorized.TraversalConfig{
			Enabled:               true,
			BatchCheckConcurrency: 4,
			PredicateSources: []protocol.ClaimPredicateSourceKey{
				protocol.ClaimPredicateDependsOn,
				protocol.ClaimPredicateDerivedFrom,
				protocol.ClaimPredicatePartOf,
				protocol.ClaimPredicateRelatedTo,
				protocol.ClaimPredicateSupports,
			},
			ResourceKinds: []protocol.GraphResourceKind{
				protocol.GraphResourceClaim,
				protocol.GraphResourceEntity,
			},
			Direction: protocol.TraversalOutbound,
			Limits: protocol.TraversalLimits{
				MaxDepth: 3, MaxFrontierWidth: 32, MaxCandidatesPerHop: 32,
				MaxTotalResources: 10_000, MaxBatchChecks: 512, MaxWallClockMillis: 15_000,
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	authFor := func(t *testing.T, principal string) protocol.AuthorizationContext {
		t.Helper()
		sc, err := loader.CurrentAuthorizationScope(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return protocol.AuthorizationContext{
			Version:              protocol.SecurityContractVersion,
			TenantID:             sc.TenantID,
			KnowledgeBaseID:      sc.KnowledgeBaseID,
			PrincipalID:          principal,
			SessionID:            "sess-" + principal,
			RequestID:            "req-" + principal,
			AuthorizationModelID: modelID,
			IdentityWatermark:    "id-v1",
			ACLWatermark:         sc.ACLWatermark,
			Consistency:          protocol.ConsistencyHigherConsistency,
		}
	}

	// 1. Out-of-order upload: payment-rfc -> [[ledger]], then ledger, then restricted hr/salary.
	putDoc(t, "eng/payment-rfc.md", "---\ntitle: Payment RFC\n---\n# Settlement\n\nPayment settlement pipeline uses [[ledger]] for reconciliation.\n", "")
	ledgerRes := putDoc(t, "eng/ledger.md", "# Double-Entry Ledger\n\nLEDGER_ATOMIC_INVARIANT ensures balanced debits and credits.\n", "")
	putDoc(t, "hr/salary.md", "# Salary Bands\n\nRESTRICTED_PAY_BAND_L7 confidential compensation.\n", "")

	// 2. Alice queries "settlement reconciliation": multi-hop Claim traversal reaches ledger.md supporting chunks!
	evAlice, err := svc.RetrieveEvidence(ctx, protocol.QueryRequest{
		Authorization: authFor(t, "alice"),
		Question:      "settlement reconciliation",
	})
	if err != nil {
		t.Fatalf("alice RetrieveEvidence: %v", err)
	}
	var sawRFC, sawLedger bool
	for _, item := range append(append([]protocol.EvidenceItem(nil), evAlice.Evidence.Items...), evAlice.Evidence.SupportingEvidence...) {
		if item.Metadata.SourcePath == "sources/eng/payment-rfc.md" {
			sawRFC = true
		}
		if item.Metadata.SourcePath == "sources/eng/ledger.md" && strings.Contains(item.Content, "LEDGER_ATOMIC_INVARIANT") {
			sawLedger = true
		}
	}
	if !sawRFC || !sawLedger {
		t.Fatalf("expected multi-hop traversal to include payment-rfc and ledger supporting chunk: sawRFC=%v sawLedger=%v", sawRFC, sawLedger)
	}

	// Alice cannot see hr/salary.md and receives the exact same anti-oracle error as a nonexistent token.
	_, errUnauthorized := svc.RetrieveEvidence(ctx, protocol.QueryRequest{
		Authorization: authFor(t, "alice"),
		Question:      "RESTRICTED_PAY_BAND_L7",
	})
	_, errNonexistent := svc.RetrieveEvidence(ctx, protocol.QueryRequest{
		Authorization: authFor(t, "alice"),
		Question:      "NONEXISTENT_CANARY_TOKEN_999",
	})
	if errUnauthorized == nil || errNonexistent == nil || errUnauthorized.Error() != errNonexistent.Error() {
		t.Fatalf("anti-oracle mismatch: unauthorized=%v nonexistent=%v", errUnauthorized, errNonexistent)
	}

	// 3. Adding an UNRELATED new doc does NOT break OpenCitation on payment-rfc!
	putDoc(t, "eng/unrelated.md", "# Unrelated Runbook\n\nZero overlap.\n", "")
	citedHandle := evAlice.Evidence.Items[0].Citation.Handle
	opened, err := svc.OpenCitation(ctx, authFor(t, "alice"), evAlice.Evidence, citedHandle)
	if err != nil {
		t.Fatalf("OpenCitation after unrelated doc addition failed: %v", err)
	}
	if opened.Citation.Handle != citedHandle {
		t.Fatalf("opened citation handle = %q, want %q", opened.Citation.Handle, citedHandle)
	}

	// 4. Single-document ETag update on eng/ledger.md is immediately searchable via incremental delta!
	ledgerBodyV2 := "# Double-Entry Ledger\n\nLEDGER_V2_ZERO_DRIFT guarantees balanced postings.\n"
	ledgerResV2 := putDoc(t, "eng/ledger.md", ledgerBodyV2, ledgerRes.Document.ETag)
	evV2, err := svc.RetrieveEvidence(ctx, protocol.QueryRequest{
		Authorization: authFor(t, "alice"),
		Question:      "LEDGER_V2_ZERO_DRIFT",
	})
	if err != nil || len(evV2.Evidence.Items) == 0 {
		t.Fatalf("alice RetrieveEvidence after incremental ledger update: (%+v, %v)", evV2, err)
	}

	// 5. Move eng/ledger.md into restricted hr/ledger.md -> alice loses cross-doc traversal; carol keeps it!
	if _, err := control.MoveDocument(
		ctx, scope, "eng/ledger.md", "hr/ledger.md",
		ledgerBodyV2, ledgerResV2.Document.ContentDigest, ledgerResV2.Document.ETag, "root",
	); err != nil {
		t.Fatalf("MoveDocument: %v", err)
	}
	drain(t)

	evAliceAfterMove, err := svc.RetrieveEvidence(ctx, protocol.QueryRequest{
		Authorization: authFor(t, "alice"),
		Question:      "settlement reconciliation",
	})
	if err != nil {
		t.Fatalf("alice RetrieveEvidence after move: %v", err)
	}
	for _, item := range append(append([]protocol.EvidenceItem(nil), evAliceAfterMove.Evidence.Items...), evAliceAfterMove.Evidence.SupportingEvidence...) {
		if strings.Contains(item.Metadata.SourcePath, "hr/") || strings.Contains(item.Content, "LEDGER_V2_ZERO_DRIFT") {
			t.Fatalf("alice leaked moved restricted hr/ledger.md content: %+v", item)
		}
	}

	evCarolAfterMove, err := svc.RetrieveEvidence(ctx, protocol.QueryRequest{
		Authorization: authFor(t, "carol"),
		Question:      "settlement reconciliation",
	})
	if err != nil {
		t.Fatalf("carol RetrieveEvidence after move: %v", err)
	}
	sawMovedLedgerForCarol := false
	for _, item := range append(append([]protocol.EvidenceItem(nil), evCarolAfterMove.Evidence.Items...), evCarolAfterMove.Evidence.SupportingEvidence...) {
		if item.Metadata.SourcePath == "sources/hr/ledger.md" && strings.Contains(item.Content, "LEDGER_V2_ZERO_DRIFT") {
			sawMovedLedgerForCarol = true
		}
	}
	if !sawMovedLedgerForCarol {
		t.Fatalf("expected carol to traverse into moved hr/ledger.md")
	}

	// 6. ResolveRevocationTargets includes both hr/ledger.md resources AND incoming cross-doc claims!
	revTargets, err := loader.ResolveRevocationTargets(ctx, []string{"hr/ledger.md"})
	if err != nil || len(revTargets) < 6 {
		t.Fatalf("ResolveRevocationTargets(hr/ledger.md) = (%d, %v), want >= 6", len(revTargets), err)
	}

	// 7. Tampering with the backing ObjectStore blob causes fail-closed rejection:
	// CatalogEvidenceLoader returns objectstore.ErrDigestMismatch, and authorized.Service
	// collapses it into an opaque fail-closed error without leaking internal details.
	tamperedHex := strings.TrimPrefix(string(ledgerResV2.Document.ContentDigest), "sha256:")
	blobPath := filepath.Join(objDir, "blobs", "sha256", tamperedHex[:2], tamperedHex)
	if err := os.WriteFile(blobPath, []byte("TAMPERED BYTES!"), 0o640); err != nil {
		t.Fatalf("tamper blob file: %v", err)
	}
	if _, err := svc.RetrieveEvidence(ctx, protocol.QueryRequest{
		Authorization: authFor(t, "carol"),
		Question:      "LEDGER_V2_ZERO_DRIFT",
	}); err == nil {
		t.Fatalf("tampered objectstore query unexpectedly succeeded")
	}
	var ledgerChunkHandle protocol.ResourceHandle
	for _, item := range evCarolAfterMove.Evidence.SupportingEvidence {
		if item.Metadata.SourcePath == "sources/hr/ledger.md" {
			ledgerChunkHandle = item.Resource
			break
		}
	}
	if _, err := loader.Load(ctx, []protocol.ResourceHandle{ledgerChunkHandle}); !errors.Is(err, objectstore.ErrDigestMismatch) {
		t.Fatalf("loader.Load tampered blob err = %v, want objectstore.ErrDigestMismatch", err)
	}
}

type countingObjectStore struct {
	inner       objectstore.Store
	getBlobHits int
}

func (c *countingObjectStore) PutBlob(ctx context.Context, ns objectstore.Namespace, digest protocol.ContentDigest, r io.Reader, size int64) (objectstore.BlobInfo, error) {
	return c.inner.PutBlob(ctx, ns, digest, r, size)
}

func (c *countingObjectStore) GetBlob(ctx context.Context, ns objectstore.Namespace, digest protocol.ContentDigest) ([]byte, error) {
	c.getBlobHits++
	return c.inner.GetBlob(ctx, ns, digest)
}

func (c *countingObjectStore) HeadBlob(ctx context.Context, ns objectstore.Namespace, digest protocol.ContentDigest) (objectstore.BlobInfo, error) {
	return c.inner.HeadBlob(ctx, ns, digest)
}

func (c *countingObjectStore) DeleteBlob(ctx context.Context, ns objectstore.Namespace, digest protocol.ContentDigest) error {
	return c.inner.DeleteBlob(ctx, ns, digest)
}

func (c *countingObjectStore) WalkBlobs(ctx context.Context, ns objectstore.Namespace, fn func(objectstore.BlobInfo) error) error {
	return c.inner.WalkBlobs(ctx, ns, fn)
}

func TestCatalogEvidenceLoaderDeduplicatesGetBlobPerBatchAndRechecksAcrossCalls(t *testing.T) {
	ctx := context.Background()
	scope := controlstore.Scope{TenantID: "tenant-memo", KnowledgeBaseID: "KnoteKB", OrganizationID: "acme"}
	control := controlstore.NewMemoryStore()
	defer control.Close()
	if _, err := control.EnsureKnowledgeBase(ctx, scope); err != nil {
		t.Fatal(err)
	}
	objDir := filepath.Join(t.TempDir(), "objects")
	rawObj, err := objectstore.NewLocalStore(objectstore.LocalConfig{RootDir: objDir})
	if err != nil {
		t.Fatal(err)
	}
	counting := &countingObjectStore{inner: rawObj}

	body := "# Multi Chunk\n\n## Alpha\n\nAlpha content paragraph.\n\n## Beta\n\nBeta content paragraph.\n\n## Gamma\n\nGamma content paragraph.\n"
	info, err := objectstore.PutBytes(ctx, rawObj, objectstore.NamespaceBlobs, []byte(body))
	if err != nil {
		t.Fatal(err)
	}
	mut, err := control.UpsertDocument(ctx, controlstore.UpsertDocumentRequest{
		Scope:         scope,
		Path:          "eng/multi.md",
		RawMarkdown:   body,
		ContentDigest: info.Digest,
		UpdatedBy:     "alice",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(mut.Document.Chunks) < 3 {
		t.Fatalf("expected >= 3 chunks, got %d", len(mut.Document.Chunks))
	}

	loader, err := authorized.NewCatalogEvidenceLoader(authorized.CatalogEvidenceLoaderOptions{
		Control:         control,
		Objects:         counting,
		TenantID:        scope.TenantID,
		KnowledgeBaseID: scope.KnowledgeBaseID,
	})
	if err != nil {
		t.Fatal(err)
	}

	projVer := mut.Watermark.ProjectionVersion()
	aclVer := mut.Watermark.ACLWatermark()
	docHex := strings.TrimPrefix(string(mut.Document.ContentDigest), "sha256:")
	srcVer := "src_" + docHex[:min(24, len(docHex))]

	handles := make([]protocol.ResourceHandle, 3)
	for i := 0; i < 3; i++ {
		ch := mut.Document.Chunks[i]
		chHex := strings.TrimPrefix(string(ch.ChunkDigest), "sha256:")
		handles[i] = protocol.ResourceHandle{
			ResourceID:              ch.ChunkID,
			Type:                    protocol.ResourceChunk,
			TenantID:                scope.TenantID,
			KnowledgeBaseID:         scope.KnowledgeBaseID,
			AuthorizationID:         mut.Document.AuthzObject,
			AuthorizationResourceID: mut.Document.DocID,
			ContentDigest:           ch.ChunkDigest,
			Versions: protocol.ResourceVersions{
				Source:     srcVer,
				Content:    "content_" + chHex[:min(24, len(chHex))],
				ACL:        aclVer,
				Index:      projVer,
				Graph:      projVer,
				Projection: projVer,
			},
			ServingState: protocol.ServingActive,
		}
	}

	// Single batch of 3 sibling chunks hits objectstore GetBlob exactly once.
	items, err := loader.Load(ctx, handles)
	if err != nil {
		t.Fatalf("loader.Load batch: %v", err)
	}
	if len(items) != 3 {
		t.Fatalf("loaded %d items, want 3", len(items))
	}
	if counting.getBlobHits != 1 {
		t.Fatalf("getBlobHits = %d, want 1 (per-batch deduplication)", counting.getBlobHits)
	}

	// Tampering before the next Load call MUST still be detected (no cross-call caching).
	tamperedHex := strings.TrimPrefix(string(mut.Document.ContentDigest), "sha256:")
	blobPath := filepath.Join(objDir, "blobs", "sha256", tamperedHex[:2], tamperedHex)
	if err := os.Chmod(blobPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(blobPath, []byte("TAMPERED!"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loader.Load(ctx, handles[:1]); !errors.Is(err, objectstore.ErrDigestMismatch) {
		t.Fatalf("expected ErrDigestMismatch on tampered next Load, got %v", err)
	}
	if counting.getBlobHits != 2 {
		t.Fatalf("getBlobHits after second Load = %d, want 2", counting.getBlobHits)
	}
}

type stubBiasEmbedder struct {
	query string
}

func (e stubBiasEmbedder) Embed(_ context.Context, texts []string) ([][]float64, error) {
	out := make([][]float64, len(texts))
	for i, txt := range texts {
		switch {
		case txt == e.query:
			out[i] = []float64{1.0, 0.0}
		case strings.Contains(txt, "BODY_ONLY_CANARY_TOKEN"):
			// Low positive cosine so body-only statement ranks behind filler titles in vector space
			// (RRF ~0.775: before fix 0.775^4 = 0.361 lost to 0-hop titles; after fix 0.775 * 1.0 wins #1).
			out[i] = []float64{0.02, 0.9998}
		case strings.Contains(txt, "Linked Neighbor Target"):
			// Low vector score so Linked Neighbor Target is only surfaced via 1-hop cross-doc traversal.
			out[i] = []float64{0.005, 0.9999}
		case strings.HasPrefix(txt, "Service Doc "):
			// High vector similarity on 0-hop doc titles to stress-test 1-hop body lifting.
			out[i] = []float64{0.95, 0.312}
		default:
			out[i] = []float64{0.50, 0.866}
		}
	}
	return out, nil
}

func TestCatalogRetrieveBodyOnlyLiftingAndExplicitTopKAboveDefault(t *testing.T) {
	ctx := context.Background()
	const (
		storeID = "01GAHCE4YVKPQEKZQHT2R89MQS"
		modelID = "01GAHCE4YVKPQEKZQHT2R89MQV"
		canary  = "BODY_ONLY_CANARY_TOKEN"
	)
	scope := controlstore.Scope{TenantID: "tenant-rank", KnowledgeBaseID: "KnoteKB", OrganizationID: "acme"}

	objects, err := objectstore.NewLocalStore(objectstore.LocalConfig{RootDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	control := controlstore.NewMemoryStore()
	defer control.Close()
	fga, err := authz.NewLocalAuthorizer(modelID, nil)
	if err != nil {
		t.Fatal(err)
	}

	drain := func() {
		t.Helper()
		for {
			n, err := controlstore.DrainFGAOutbox(ctx, control, storeID, modelID, fga, 128)
			if err != nil {
				t.Fatalf("DrainFGAOutbox: %v", err)
			}
			if n == 0 {
				break
			}
		}
	}

	if _, err := control.EnsureKnowledgeBase(ctx, scope); err != nil {
		t.Fatal(err)
	}
	orgObj := authz.TypeOrganization + ":" + scope.OrganizationID
	kbObj := authz.TypeKnowledgeBase + ":" + scope.KnowledgeBaseID
	if _, _, err := control.ApplyACLMutation(ctx, controlstore.ACLMutationRequest{
		Scope: scope,
		Actor: "bootstrap",
		Writes: []controlstore.ACLGrant{
			{ObjectRef: orgObj, Relation: authz.RelationAdmin, SubjectRef: "user:alice"},
			{ObjectRef: orgObj, Relation: authz.RelationMember, SubjectRef: "user:alice"},
			{ObjectRef: kbObj, Relation: authz.RelationViewer, SubjectRef: "user:alice"},
		},
		PreventEmptyOrgAdmin: true,
	}); err != nil {
		t.Fatal(err)
	}
	drain()

	putDoc := func(path, body string) {
		t.Helper()
		info, err := objectstore.PutBytes(ctx, objects, objectstore.NamespaceBlobs, []byte(body))
		if err != nil {
			t.Fatalf("PutBytes(%s): %v", path, err)
		}
		if _, err := control.UpsertDocument(ctx, controlstore.UpsertDocumentRequest{
			Scope:         scope,
			Path:          path,
			RawMarkdown:   body,
			ContentDigest: info.Digest,
			UpdatedBy:     "alice",
		}); err != nil {
			t.Fatalf("UpsertDocument(%s): %v", path, err)
		}
		drain()
	}

	// 25 filler documents with high title vector similarity + 1 cross-linked target + 1 body-only canary doc.
	for i := 1; i <= 25; i++ {
		putDoc(
			fmt.Sprintf("eng/service-%02d.md", i),
			fmt.Sprintf("# Service Doc %02d\n\nGeneric operational handbook entry %02d.\n", i, i),
		)
	}
	putDoc("eng/neighbor.md", "# Linked Neighbor Target\n\nDownstream protocol specification.\n")
	putDoc("secret/plan.md", fmt.Sprintf("# Secret Plan\n\n%s references [[neighbor]].\n", canary))

	vecScorer, err := hybrid.NewEmbeddingVectorScorer(stubBiasEmbedder{query: canary})
	if err != nil {
		t.Fatal(err)
	}
	engine, err := hybrid.NewCatalogEngine(hybrid.CatalogOptions{
		Store:           control,
		TenantID:        scope.TenantID,
		KnowledgeBaseID: scope.KnowledgeBaseID,
		VectorScorer:    vecScorer,
	})
	if err != nil {
		t.Fatal(err)
	}
	loader, err := authorized.NewCatalogEvidenceLoader(authorized.CatalogEvidenceLoaderOptions{
		Control:         control,
		Objects:         objects,
		TenantID:        scope.TenantID,
		KnowledgeBaseID: scope.KnowledgeBaseID,
	})
	if err != nil {
		t.Fatal(err)
	}
	cache, err := authorized.NewQueryCache(64)
	if err != nil {
		t.Fatal(err)
	}
	svc, err := authorized.New(authorized.Options{
		Backend:          engine,
		Authorizer:       fga,
		Loader:           loader,
		Cache:            cache,
		RetrieverVersion: "catalog-rank-v1",
		RetrieveLimit:    12,
		EvidenceLimit:    8,
		Traversal: authorized.TraversalConfig{
			Enabled:               true,
			BatchCheckConcurrency: 4,
			PredicateSources: []protocol.ClaimPredicateSourceKey{
				protocol.ClaimPredicatePartOf,
				protocol.ClaimPredicateRelatedTo,
			},
			ResourceKinds: []protocol.GraphResourceKind{
				protocol.GraphResourceClaim,
				protocol.GraphResourceEntity,
			},
			Direction: protocol.TraversalOutbound,
			Limits: protocol.TraversalLimits{
				MaxDepth: 3, MaxFrontierWidth: 100, MaxCandidatesPerHop: 100,
				MaxTotalResources: 10_000, MaxBatchChecks: 512, MaxWallClockMillis: 15_000,
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	makeAuth := func(reqID string) protocol.AuthorizationContext {
		t.Helper()
		sc, err := loader.CurrentAuthorizationScope(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return protocol.AuthorizationContext{
			Version:              protocol.SecurityContractVersion,
			TenantID:             sc.TenantID,
			KnowledgeBaseID:      sc.KnowledgeBaseID,
			PrincipalID:          "alice",
			SessionID:            "sess-rank",
			RequestID:            reqID,
			AuthorizationModelID: modelID,
			IdentityWatermark:    "wm-alice",
			ACLWatermark:         sc.ACLWatermark,
			Consistency:          protocol.ConsistencyHigherConsistency,
		}
	}

	// 1. Body-only query at default TopK=0 (EvidenceLimit=8) MUST rank secret/plan.md #1
	//    and its 1-hop cross-doc neighbor strictly after it (#2).
	resCanary, err := svc.RetrieveEvidence(ctx, protocol.QueryRequest{
		Authorization: makeAuth("req-canary"),
		Question:      canary,
	})
	if err != nil {
		t.Fatalf("RetrieveEvidence(canary): %v", err)
	}
	if len(resCanary.Evidence.Items) < 2 {
		t.Fatalf("expected >= 2 items, got %d", len(resCanary.Evidence.Items))
	}
	if resCanary.Evidence.Items[0].Content != "Secret Plan" {
		t.Fatalf("expected rank #1 to be Secret Plan (lossless part_of lift), got %q", resCanary.Evidence.Items[0].Content)
	}
	if resCanary.Evidence.Items[1].Content != "Linked Neighbor Target" {
		t.Fatalf("expected rank #2 to be Linked Neighbor Target (0.85 cross-doc hop), got %q", resCanary.Evidence.Items[1].Content)
	}
	foundCanarySupport := false
	for _, sup := range resCanary.Evidence.SupportingEvidence {
		if strings.Contains(sup.Content, canary) {
			foundCanarySupport = true
			break
		}
	}
	if !foundCanarySupport {
		t.Fatalf("expected %s in SupportingEvidence", canary)
	}

	// 2. Explicit TopK above default EvidenceLimit (8) honors TopK up to MaxQueryTopK (100)
	//    and scales RetrieveLimit, SupportingEvidence cap, and QueryCache key accordingly.
	resDefault, err := svc.RetrieveEvidence(ctx, protocol.QueryRequest{
		Authorization: makeAuth("req-top-default"),
		Question:      "operational handbook",
	})
	if err != nil {
		t.Fatalf("RetrieveEvidence(TopK=0): %v", err)
	}
	if len(resDefault.Evidence.Items) != 8 {
		t.Fatalf("TopK=0 returned %d items, want default 8", len(resDefault.Evidence.Items))
	}

	resTop18, err := svc.RetrieveEvidence(ctx, protocol.QueryRequest{
		Authorization: makeAuth("req-top-18"),
		Question:      "operational handbook",
		TopK:          18,
	})
	if err != nil {
		t.Fatalf("RetrieveEvidence(TopK=18): %v", err)
	}
	if len(resTop18.Evidence.Items) != 18 {
		t.Fatalf("TopK=18 returned %d items, want 18", len(resTop18.Evidence.Items))
	}
	if len(resTop18.Evidence.SupportingEvidence) != 18 {
		t.Fatalf("TopK=18 returned %d supporting chunks, want 18", len(resTop18.Evidence.SupportingEvidence))
	}

	resTop3, err := svc.RetrieveEvidence(ctx, protocol.QueryRequest{
		Authorization: makeAuth("req-top-3"),
		Question:      "operational handbook",
		TopK:          3,
	})
	if err != nil {
		t.Fatalf("RetrieveEvidence(TopK=3): %v", err)
	}
	if len(resTop3.Evidence.Items) != 3 {
		t.Fatalf("TopK=3 returned %d items, want 3", len(resTop3.Evidence.Items))
	}
}

type spyAuthzCounters struct {
	inner           *authz.LocalAuthorizer
	batchCheckCalls int
	listObjectCalls int
}

func (s *spyAuthzCounters) Check(ctx context.Context, req authz.CheckRequest) (authz.Decision, error) {
	return s.inner.Check(ctx, req)
}

func (s *spyAuthzCounters) BatchCheck(ctx context.Context, req authz.BatchCheckRequest) ([]authz.Decision, error) {
	s.batchCheckCalls++
	return s.inner.BatchCheck(ctx, req)
}

func (s *spyAuthzCounters) ListObjects(ctx context.Context, req authz.ListObjectsRequest) (authz.ListObjectsResult, error) {
	s.listObjectCalls++
	return s.inner.ListObjects(ctx, req)
}

func TestCatalogRetrieveDeduplicatesGetBlobAndAvoidsCacheHitListObjects(t *testing.T) {
	ctx := context.Background()
	const (
		storeID = "01GAHCE4YVKPQEKZQHT2R89MQS"
		modelID = "01GAHCE4YVKPQEKZQHT2R89MQV"
	)
	scope := controlstore.Scope{TenantID: "tenant-dedup", KnowledgeBaseID: "KnoteKB", OrganizationID: "acme"}

	rawObj, err := objectstore.NewLocalStore(objectstore.LocalConfig{RootDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	countingObj := &countingObjectStore{inner: rawObj}
	control := controlstore.NewMemoryStore()
	defer control.Close()
	localFGA, err := authz.NewLocalAuthorizer(modelID, nil)
	if err != nil {
		t.Fatal(err)
	}
	spyFGA := &spyAuthzCounters{inner: localFGA}

	drain := func() {
		t.Helper()
		for {
			n, err := controlstore.DrainFGAOutbox(ctx, control, storeID, modelID, localFGA, 128)
			if err != nil {
				t.Fatalf("DrainFGAOutbox: %v", err)
			}
			if n == 0 {
				break
			}
		}
	}

	if _, err := control.EnsureKnowledgeBase(ctx, scope); err != nil {
		t.Fatal(err)
	}
	orgObj := authz.TypeOrganization + ":" + scope.OrganizationID
	kbObj := authz.TypeKnowledgeBase + ":" + scope.KnowledgeBaseID
	if _, _, err := control.ApplyACLMutation(ctx, controlstore.ACLMutationRequest{
		Scope: scope,
		Actor: "bootstrap",
		Writes: []controlstore.ACLGrant{
			{ObjectRef: orgObj, Relation: authz.RelationAdmin, SubjectRef: "user:alice"},
			{ObjectRef: orgObj, Relation: authz.RelationMember, SubjectRef: "user:alice"},
			{ObjectRef: kbObj, Relation: authz.RelationViewer, SubjectRef: "user:alice"},
		},
		PreventEmptyOrgAdmin: true,
	}); err != nil {
		t.Fatal(err)
	}
	drain()

	// Seed 60 docs (120+ entities, > authz.MaxBatchChecks=50) so ListObjects triggers on discovery.
	for i := 1; i <= 60; i++ {
		body := fmt.Sprintf("# Runbook %02d\n\nOperational runbook %02d for deployment.\n", i, i)
		if i <= 3 {
			body = fmt.Sprintf("# Dedup Target %02d\n\nUNIQUE_DEDUP_CANARY section details for doc %02d.\n", i, i)
		}
		info, err := objectstore.PutBytes(ctx, rawObj, objectstore.NamespaceBlobs, []byte(body))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := control.UpsertDocument(ctx, controlstore.UpsertDocumentRequest{
			Scope:         scope,
			Path:          fmt.Sprintf("eng/doc-%02d.md", i),
			RawMarkdown:   body,
			ContentDigest: info.Digest,
			UpdatedBy:     "alice",
		}); err != nil {
			t.Fatal(err)
		}
	}
	drain()

	engine, err := hybrid.NewCatalogEngine(hybrid.CatalogOptions{
		Store:           control,
		TenantID:        scope.TenantID,
		KnowledgeBaseID: scope.KnowledgeBaseID,
	})
	if err != nil {
		t.Fatal(err)
	}
	loader, err := authorized.NewCatalogEvidenceLoader(authorized.CatalogEvidenceLoaderOptions{
		Control:         control,
		Objects:         countingObj,
		TenantID:        scope.TenantID,
		KnowledgeBaseID: scope.KnowledgeBaseID,
	})
	if err != nil {
		t.Fatal(err)
	}
	cache, err := authorized.NewQueryCache(64)
	if err != nil {
		t.Fatal(err)
	}
	svc, err := authorized.New(authorized.Options{
		Backend:                       engine,
		Authorizer:                    spyFGA,
		Loader:                        loader,
		Cache:                         cache,
		RetrieverVersion:              "catalog-dedup-v1",
		RetrieveLimit:                 12,
		EvidenceLimit:                 8,
		TraversalListObjectsThreshold: authz.MaxBatchChecks,
		Traversal: authorized.TraversalConfig{
			Enabled:               true,
			BatchCheckConcurrency: 4,
			PredicateSources: []protocol.ClaimPredicateSourceKey{
				protocol.ClaimPredicatePartOf,
				protocol.ClaimPredicateRelatedTo,
			},
			ResourceKinds: []protocol.GraphResourceKind{
				protocol.GraphResourceClaim,
				protocol.GraphResourceEntity,
			},
			Direction: protocol.TraversalOutbound,
			Limits: protocol.TraversalLimits{
				MaxDepth: 3, MaxFrontierWidth: 100, MaxCandidatesPerHop: 100,
				MaxTotalResources: 10_000, MaxBatchChecks: 512, MaxWallClockMillis: 15_000,
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	sc, err := loader.CurrentAuthorizationScope(ctx)
	if err != nil {
		t.Fatal(err)
	}
	authCtx := protocol.AuthorizationContext{
		Version:              protocol.SecurityContractVersion,
		TenantID:             sc.TenantID,
		KnowledgeBaseID:      sc.KnowledgeBaseID,
		PrincipalID:          "alice",
		SessionID:            "sess-dedup",
		RequestID:            "req-1",
		AuthorizationModelID: modelID,
		IdentityWatermark:    "wm-alice",
		ACLWatermark:         sc.ACLWatermark,
		Consistency:          protocol.ConsistencyHigherConsistency,
	}

	// 1. Fresh miss: 3 unique docs returned across Items + SupportingEvidence -> exactly 3 GetBlob calls (1x, not 2x),
	//    and only 1 ListObjects call (tr-discover entity; tr-start/tr-object reuse preLoadListSet; tr-final uses BatchCheck).
	res1, err := svc.RetrieveEvidence(ctx, protocol.QueryRequest{
		Authorization: authCtx,
		Question:      "UNIQUE_DEDUP_CANARY",
	})
	if err != nil {
		t.Fatalf("fresh RetrieveEvidence: %v", err)
	}
	if len(res1.Evidence.Items) < 3 || len(res1.Evidence.SupportingEvidence) != 3 {
		t.Fatalf("expected >=3 items + 3 supporting chunks, got %d + %d", len(res1.Evidence.Items), len(res1.Evidence.SupportingEvidence))
	}
	if countingObj.getBlobHits != 3 {
		t.Fatalf("fresh miss GetBlob count = %d, want 3 (1 per unique doc across items + supporting)", countingObj.getBlobHits)
	}
	if spyFGA.listObjectCalls != 1 {
		t.Fatalf("fresh miss ListObjects calls = %d, want 1 (entity discovery reused in tr-start/tr-object, BatchCheck for tr-final)", spyFGA.listObjectCalls)
	}

	// 2. Cache hit: reset counters -> exactly 3 GetBlob calls (1x combined load, not 2x)
	//    and 0 ListObjects calls (live BatchCheck for cache + cache-final).
	countingObj.getBlobHits = 0
	spyFGA.listObjectCalls = 0
	spyFGA.batchCheckCalls = 0
	authCtx.RequestID = "req-2"
	res2, err := svc.RetrieveEvidence(ctx, protocol.QueryRequest{
		Authorization: authCtx,
		Question:      "UNIQUE_DEDUP_CANARY",
	})
	if err != nil {
		t.Fatalf("cached RetrieveEvidence: %v", err)
	}
	if len(res2.Evidence.Items) != len(res1.Evidence.Items) || len(res2.Evidence.SupportingEvidence) != 3 {
		t.Fatalf("cached expected %d items + 3 supporting chunks, got %d + %d", len(res1.Evidence.Items), len(res2.Evidence.Items), len(res2.Evidence.SupportingEvidence))
	}
	if countingObj.getBlobHits != 3 {
		t.Fatalf("cache hit GetBlob count = %d, want 3 (1 combined batch load per unique doc)", countingObj.getBlobHits)
	}
	if spyFGA.listObjectCalls != 0 {
		t.Fatalf("cache hit ListObjects calls = %d, want 0", spyFGA.listObjectCalls)
	}
	if spyFGA.batchCheckCalls == 0 {
		t.Fatalf("expected live BatchCheck calls on cache hit, got 0")
	}
}

func TestCatalogEvidenceLoaderIncrementalCoWParity(t *testing.T) {
	ctx := context.Background()
	scope := controlstore.Scope{TenantID: "tenant-cow", KnowledgeBaseID: "KnoteKB", OrganizationID: "acme"}
	objects, err := objectstore.NewLocalStore(objectstore.LocalConfig{RootDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	control := controlstore.NewMemoryStore()
	defer control.Close()
	if _, err := control.EnsureKnowledgeBase(ctx, scope); err != nil {
		t.Fatal(err)
	}

	putDoc := func(path, body, ifMatch string) controlstore.MutationResult {
		t.Helper()
		info, err := objectstore.PutBytes(ctx, objects, objectstore.NamespaceBlobs, []byte(body))
		if err != nil {
			t.Fatalf("PutBytes(%s): %v", path, err)
		}
		res, err := control.UpsertDocument(ctx, controlstore.UpsertDocumentRequest{
			Scope:         scope,
			Path:          path,
			RawMarkdown:   body,
			ContentDigest: info.Digest,
			IfMatchETag:   ifMatch,
			UpdatedBy:     "alice",
		})
		if err != nil {
			t.Fatalf("UpsertDocument(%s): %v", path, err)
		}
		return res
	}

	incLoader, err := authorized.NewCatalogEvidenceLoader(authorized.CatalogEvidenceLoaderOptions{
		Control:         control,
		Objects:         objects,
		TenantID:        scope.TenantID,
		KnowledgeBaseID: scope.KnowledgeBaseID,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Step 1: initial docs + sync snapshot.
	a1 := putDoc("eng/alpha.md", "# Alpha\n\nLinks to [[beta]].\n", "")
	b1 := putDoc("eng/beta.md", "# Beta\n\nOriginal beta body.\n", "")
	c1 := putDoc("ops/gamma.md", "# Gamma\n\nUnchanged doc across deltas.\n", "")
	if _, err := incLoader.ActiveResourceIDs(ctx, []protocol.ResourceID{a1.Document.DocID, b1.Document.DocID, c1.Document.DocID}); err != nil {
		t.Fatal(err)
	}

	// Step 2: update beta, add delta, move alpha -> eng/alpha-moved.md, delete beta.
	b2 := putDoc("eng/beta.md", "# Beta Updated\n\nUpdated beta paragraph.\n", b1.Document.ETag)
	if _, err := incLoader.ActiveResourceIDs(ctx, []protocol.ResourceID{b2.Document.DocID}); err != nil {
		t.Fatal(err)
	}
	d1 := putDoc("eng/delta.md", "# Delta\n\nLinks to [[gamma]].\n", "")
	if _, err := control.MoveDocument(ctx, scope, "eng/alpha.md", "eng/alpha-moved.md", "# Alpha\n\nLinks to [[beta]].\n", a1.Document.ContentDigest, a1.Document.ETag, "alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := control.DeleteDocument(ctx, scope, "eng/beta.md", b2.Document.ETag, "alice"); err != nil {
		t.Fatal(err)
	}

	// Compare incremental loader against a brand-new fresh-snapshot loader.
	freshLoader, err := authorized.NewCatalogEvidenceLoader(authorized.CatalogEvidenceLoaderOptions{
		Control:         control,
		Objects:         objects,
		TenantID:        scope.TenantID,
		KnowledgeBaseID: scope.KnowledgeBaseID,
	})
	if err != nil {
		t.Fatal(err)
	}

	candidates := []protocol.ResourceID{
		a1.Document.DocID, a1.Document.DocEntityID,
		b1.Document.DocID, b1.Document.DocEntityID,
		c1.Document.DocID, c1.Document.DocEntityID, c1.Document.Chunks[0].ChunkID,
		d1.Document.DocID, d1.Document.DocEntityID, d1.Document.Chunks[0].ChunkID,
	}
	incActive, err := incLoader.ActiveResourceIDs(ctx, candidates)
	if err != nil {
		t.Fatalf("incLoader.ActiveResourceIDs: %v", err)
	}
	freshActive, err := freshLoader.ActiveResourceIDs(ctx, candidates)
	if err != nil {
		t.Fatalf("freshLoader.ActiveResourceIDs: %v", err)
	}
	if len(incActive) != len(freshActive) {
		t.Fatalf("ActiveResourceIDs mismatch: inc=%v fresh=%v", incActive, freshActive)
	}
	for i := range incActive {
		if incActive[i] != freshActive[i] {
			t.Fatalf("ActiveResourceIDs[%d] = %s, want %s", i, incActive[i], freshActive[i])
		}
	}

	// Verify revocation targets for unchanged gamma (including incoming cross-claim from delta) match identically.
	incRev, err := incLoader.ResolveRevocationTargets(ctx, []string{"ops/gamma.md"})
	if err != nil {
		t.Fatalf("incLoader.ResolveRevocationTargets: %v", err)
	}
	freshRev, err := freshLoader.ResolveRevocationTargets(ctx, []string{"ops/gamma.md"})
	if err != nil {
		t.Fatalf("freshLoader.ResolveRevocationTargets: %v", err)
	}
	if len(incRev) != len(freshRev) {
		t.Fatalf("ResolveRevocationTargets mismatch: inc=%v fresh=%v", incRev, freshRev)
	}
	for i := range incRev {
		if incRev[i] != freshRev[i] {
			t.Fatalf("ResolveRevocationTargets[%d] = %s, want %s", i, incRev[i], freshRev[i])
		}
	}

	// Verify unchanged doc c1 loads identically via incremental CoW snapshot.
	sc, err := incLoader.CurrentAuthorizationScope(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cHex := strings.TrimPrefix(string(c1.Document.ContentDigest), "sha256:")
	ch := c1.Document.Chunks[0]
	chHex := strings.TrimPrefix(string(ch.ChunkDigest), "sha256:")
	handle := protocol.ResourceHandle{
		ResourceID:              ch.ChunkID,
		Type:                    protocol.ResourceChunk,
		TenantID:                scope.TenantID,
		KnowledgeBaseID:         scope.KnowledgeBaseID,
		AuthorizationID:         c1.Document.AuthzObject,
		AuthorizationResourceID: c1.Document.DocID,
		ContentDigest:           ch.ChunkDigest,
		Versions: protocol.ResourceVersions{
			Source:     "src_" + cHex[:min(24, len(cHex))],
			Content:    "content_" + chHex[:min(24, len(chHex))],
			ACL:        sc.ACLWatermark,
			Index:      sc.ProjectionVersion,
			Graph:      sc.ProjectionVersion,
			Projection: sc.ProjectionVersion,
		},
		ServingState: protocol.ServingActive,
	}
	incItems, err := incLoader.Load(ctx, []protocol.ResourceHandle{handle})
	if err != nil {
		t.Fatalf("incLoader.Load unchanged doc: %v", err)
	}
	freshItems, err := freshLoader.Load(ctx, []protocol.ResourceHandle{handle})
	if err != nil {
		t.Fatalf("freshLoader.Load unchanged doc: %v", err)
	}
	if len(incItems) != 1 || len(freshItems) != 1 || incItems[0].Content != freshItems[0].Content {
		t.Fatalf("loaded content mismatch: inc=%+v fresh=%+v", incItems, freshItems)
	}
}

type claimListObjectsSpyAuthz struct {
	delegate           *authz.LocalAuthorizer
	claimListCalls     int
	entityListCalls    int
	batchCheckCalls    int
	batchConsistencies []authz.Consistency
}

func (s *claimListObjectsSpyAuthz) BatchCheck(ctx context.Context, req authz.BatchCheckRequest) ([]authz.Decision, error) {
	s.batchCheckCalls++
	s.batchConsistencies = append(s.batchConsistencies, req.Consistency)
	return s.delegate.BatchCheck(ctx, req)
}

func (s *claimListObjectsSpyAuthz) ListObjects(ctx context.Context, req authz.ListObjectsRequest) (authz.ListObjectsResult, error) {
	switch req.Type {
	case authz.TypeClaim:
		s.claimListCalls++
	case authz.TypeEntity:
		s.entityListCalls++
	}
	return s.delegate.ListObjects(ctx, req)
}

func TestRetrieveEvidenceCompactsMultiChunkDocEntityAndRanksRelevantChunks(t *testing.T) {
	ctx := context.Background()
	const (
		storeID = "01GAHCE4YVKPQEKZQHT2R89MQS"
		modelID = "01GAHCE4YVKPQEKZQHT2R89MQV"
	)
	scope := controlstore.Scope{TenantID: "tenant-compact", KnowledgeBaseID: "KnoteKB", OrganizationID: "acme"}
	objects, err := objectstore.NewLocalStore(objectstore.LocalConfig{RootDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	control := controlstore.NewMemoryStore()
	defer control.Close()
	fga, err := authz.NewLocalAuthorizer(modelID, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := control.EnsureKnowledgeBase(ctx, scope); err != nil {
		t.Fatal(err)
	}
	orgObj := authz.TypeOrganization + ":" + scope.OrganizationID
	kbObj := authz.TypeKnowledgeBase + ":" + scope.KnowledgeBaseID
	if _, _, err := control.ApplyACLMutation(ctx, controlstore.ACLMutationRequest{
		Scope: scope,
		Actor: "bootstrap",
		Writes: []controlstore.ACLGrant{
			{ObjectRef: orgObj, Relation: authz.RelationAdmin, SubjectRef: "user:root"},
			{ObjectRef: orgObj, Relation: authz.RelationMember, SubjectRef: "user:alice"},
			{ObjectRef: kbObj, Relation: authz.RelationViewer, SubjectRef: "user:alice"},
		},
		PreventEmptyOrgAdmin: true,
	}); err != nil {
		t.Fatal(err)
	}

	buildLongDoc := func(title, targetToken, linkTarget string) string {
		var sb strings.Builder
		sb.WriteString("# " + title + "\n\n")
		for i := 1; i <= 40; i++ {
			sb.WriteString(fmt.Sprintf("## Section %02d\n\n", i))
			if i == 35 {
				sb.WriteString(fmt.Sprintf("Deep section thirty-five explains %s in full detail", targetToken))
				if linkTarget != "" {
					sb.WriteString(" and references [[" + linkTarget + "]]")
				}
				sb.WriteString(".\n\n")
			} else {
				sb.WriteString(fmt.Sprintf("General architectural paragraph %02d for %s.\n\n", i, title))
			}
		}
		return sb.String()
	}

	putDoc := func(path, body string) {
		t.Helper()
		info, err := objectstore.PutBytes(ctx, objects, objectstore.NamespaceBlobs, []byte(body))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := control.UpsertDocument(ctx, controlstore.UpsertDocumentRequest{
			Scope:         scope,
			Path:          path,
			RawMarkdown:   body,
			ContentDigest: info.Digest,
			UpdatedBy:     "alice",
		}); err != nil {
			t.Fatal(err)
		}
		for {
			n, err := controlstore.DrainFGAOutbox(ctx, control, storeID, modelID, fga, 256)
			if err != nil {
				t.Fatal(err)
			}
			if n == 0 {
				break
			}
		}
	}

	putDoc("eng/doc-a.md", buildLongDoc("Doc Alpha", "COMPACT_NEEDLE_771", "doc-b"))
	putDoc("eng/doc-b.md", buildLongDoc("Doc Beta", "COMPACT_NEEDLE_771", "doc-c"))
	putDoc("eng/doc-c.md", buildLongDoc("Doc Gamma", "COMPACT_NEEDLE_771", ""))

	engine, err := hybrid.NewCatalogEngine(hybrid.CatalogOptions{
		Store: control, TenantID: scope.TenantID, KnowledgeBaseID: scope.KnowledgeBaseID,
	})
	if err != nil {
		t.Fatal(err)
	}
	loader, err := authorized.NewCatalogEvidenceLoader(authorized.CatalogEvidenceLoaderOptions{
		Control: control, Objects: objects, TenantID: scope.TenantID, KnowledgeBaseID: scope.KnowledgeBaseID,
	})
	if err != nil {
		t.Fatal(err)
	}
	cache, err := authorized.NewQueryCache(64)
	if err != nil {
		t.Fatal(err)
	}
	spy := &claimListObjectsSpyAuthz{delegate: fga}
	svc, err := authorized.New(authorized.Options{
		Backend:                       engine,
		Authorizer:                    spy,
		Loader:                        loader,
		Cache:                         cache,
		RetrieverVersion:              "compact-v1",
		RetrieveLimit:                 12,
		EvidenceLimit:                 5,
		DisableClaimListObjects:       true,
		TraversalListObjectsThreshold: 1, // Force pushdown attempt on all eligible types; claim must still stay off ListObjects!
		Traversal: authorized.TraversalConfig{
			Enabled:               true,
			BatchCheckConcurrency: 2,
			PredicateSources: []protocol.ClaimPredicateSourceKey{
				protocol.ClaimPredicatePartOf,
				protocol.ClaimPredicateRelatedTo,
			},
			ResourceKinds: []protocol.GraphResourceKind{
				protocol.GraphResourceClaim,
				protocol.GraphResourceEntity,
			},
			Direction: protocol.TraversalOutbound,
			Limits: protocol.TraversalLimits{
				MaxDepth: 2, MaxFrontierWidth: 32, MaxCandidatesPerHop: 32,
				MaxTotalResources: 10_000, MaxBatchChecks: 512, MaxWallClockMillis: 15_000,
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	sc, err := loader.CurrentAuthorizationScope(ctx)
	if err != nil {
		t.Fatal(err)
	}
	authFor := func(reqID string) protocol.AuthorizationContext {
		return protocol.AuthorizationContext{
			Version:              protocol.SecurityContractVersion,
			TenantID:             sc.TenantID,
			KnowledgeBaseID:      sc.KnowledgeBaseID,
			PrincipalID:          "alice",
			SessionID:            "sess-compact",
			RequestID:            reqID,
			AuthorizationModelID: modelID,
			IdentityWatermark:    "wm-alice",
			ACLWatermark:         sc.ACLWatermark,
			Consistency:          protocol.ConsistencyHigherConsistency,
		}
	}

	// 1. Fresh retrieval compacts 40-chunk DocEntity supports and decisions dramatically.
	res, err := svc.RetrieveEvidence(ctx, protocol.QueryRequest{
		Authorization: authFor("req-compact-1"),
		Question:      "COMPACT_NEEDLE_771",
		TopK:          3,
	})
	if err != nil {
		t.Fatalf("RetrieveEvidence: %v", err)
	}
	if err := res.Evidence.ValidateFor(authFor("req-compact-1")); err != nil {
		t.Fatalf("ValidateFor compacted package: %v", err)
	}
	if spy.claimListCalls != 0 {
		t.Fatalf("DisableClaimListObjects=true made %d ListObjects(claim) calls, want 0", spy.claimListCalls)
	}
	if res.Traversal == nil || res.Traversal.BatchCheckCount == 0 {
		t.Fatalf("expected non-zero BatchCheckCount in TraversalReport, got %+v", res.Traversal)
	}
	for _, item := range res.Evidence.Items {
		if len(item.Supports) > 4 {
			t.Fatalf("expected compacted item.Supports <= 4 (not 40 chunks), got %d on %s", len(item.Supports), item.Metadata.SourcePath)
		}
	}
	if len(res.Evidence.Decisions) > 30 {
		t.Fatalf("expected compacted Decisions <= 30 (not 120+ unreferenced chunks), got %d", len(res.Evidence.Decisions))
	}
	encodedPkg, err := json.Marshal(res.Evidence)
	if err != nil {
		t.Fatal(err)
	}
	if len(encodedPkg) > 64*1024 {
		t.Fatalf("compacted EvidencePackage size = %d bytes, expected <= 64 KB", len(encodedPkg))
	}
	sawNeedleChunk := false
	for _, sup := range res.Evidence.SupportingEvidence {
		if strings.Contains(sup.Content, "COMPACT_NEEDLE_771") && strings.Contains(sup.Metadata.HeadingPath, "Section 35") {
			sawNeedleChunk = true
			break
		}
	}
	if !sawNeedleChunk {
		t.Fatalf("expected Section 35 needle chunk in SupportingEvidence, got %+v", res.Evidence.SupportingEvidence)
	}

	// 2. Warm QueryCache hit and OpenCitation both pass on the compacted EvidencePackage.
	resWarm, err := svc.RetrieveEvidence(ctx, protocol.QueryRequest{
		Authorization: authFor("req-compact-2"),
		Question:      "COMPACT_NEEDLE_771",
		TopK:          3,
	})
	if err != nil {
		t.Fatalf("warm cached RetrieveEvidence: %v", err)
	}
	if len(resWarm.Evidence.Items) != len(res.Evidence.Items) || len(resWarm.Evidence.Decisions) != len(res.Evidence.Decisions) {
		t.Fatalf("warm cache diverged: fresh=(%d,%d) warm=(%d,%d)",
			len(res.Evidence.Items), len(res.Evidence.Decisions),
			len(resWarm.Evidence.Items), len(resWarm.Evidence.Decisions))
	}
	if _, err := svc.OpenCitation(ctx, authFor("req-compact-cite-item"), res.Evidence, res.Evidence.Items[0].Citation.Handle); err != nil {
		t.Fatalf("OpenCitation(item) on compacted package: %v", err)
	}
	if _, err := svc.OpenCitation(ctx, authFor("req-compact-cite-sup"), res.Evidence, res.Evidence.SupportingEvidence[0].Citation.Handle); err != nil {
		t.Fatalf("OpenCitation(supporting) on compacted package: %v", err)
	}

	// 3. ClassifyQueryFailure distinguishes normal empty/denied vs backend timeout/unavailable.
	_, noEvErr := svc.RetrieveEvidence(ctx, protocol.QueryRequest{
		Authorization: authFor("req-compact-miss"),
		Question:      "ZZZABSENTNEEDLE9999",
	})
	if noEvErr == nil {
		t.Fatalf("expected error for absent token query, got nil")
	}
	if reason, isBackend := authorized.ClassifyQueryFailure(authorized.EvidenceResult{}, noEvErr); isBackend || reason != "" {
		t.Fatalf("ClassifyQueryFailure(noEvidence) = (%q, %v), want (\"\", false)", reason, isBackend)
	}
	if reason, isBackend := authorized.ClassifyQueryFailure(authorized.EvidenceResult{}, context.DeadlineExceeded); !isBackend || reason != "timeout" {
		t.Fatalf("ClassifyQueryFailure(DeadlineExceeded) = (%q, %v), want (\"timeout\", true)", reason, isBackend)
	}
	if reason, isBackend := authorized.ClassifyQueryFailure(authorized.EvidenceResult{
		Traversal: &authorized.TraversalReport{BatchCheckFailureCount: 1},
	}, noEvErr); !isBackend || reason != "authz_unavailable" {
		t.Fatalf("ClassifyQueryFailure(BatchCheckFailureCount>0) = (%q, %v), want (\"authz_unavailable\", true)", reason, isBackend)
	}

	// 4. PreserveRequestConsistencyOnLiveGates=true honors minimize_latency on warm QueryCache hits & OpenCitation.
	minSpy := &claimListObjectsSpyAuthz{delegate: fga}
	minCache, err := authorized.NewQueryCache(32)
	if err != nil {
		t.Fatal(err)
	}
	minSvc, err := authorized.New(authorized.Options{
		Backend:                               engine,
		Authorizer:                            minSpy,
		Loader:                                loader,
		Cache:                                 minCache,
		RetrieverVersion:                      "compact-minlat-v1",
		RetrieveLimit:                         12,
		EvidenceLimit:                         5,
		DisableClaimListObjects:               true,
		PreserveRequestConsistencyOnLiveGates: true,
		TraversalListObjectsThreshold:         authz.MaxBatchChecks,
		Traversal: authorized.TraversalConfig{
			Enabled:               true,
			BatchCheckConcurrency: 2,
			PredicateSources:      []protocol.ClaimPredicateSourceKey{protocol.ClaimPredicatePartOf, protocol.ClaimPredicateRelatedTo},
			ResourceKinds:         []protocol.GraphResourceKind{protocol.GraphResourceClaim, protocol.GraphResourceEntity},
			Direction:             protocol.TraversalOutbound,
			Limits: protocol.TraversalLimits{
				MaxDepth: 2, MaxFrontierWidth: 32, MaxCandidatesPerHop: 32,
				MaxTotalResources: 10_000, MaxBatchChecks: 512, MaxWallClockMillis: 15_000,
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	minAuth := func(reqID string) protocol.AuthorizationContext {
		a := authFor(reqID)
		a.Consistency = protocol.ConsistencyMinimizeLatency
		return a
	}
	minRes1, err := minSvc.RetrieveEvidence(ctx, protocol.QueryRequest{
		Authorization: minAuth("req-min-1"),
		Question:      "COMPACT_NEEDLE_771",
		TopK:          3,
	})
	if err != nil {
		t.Fatalf("minSvc cold RetrieveEvidence: %v", err)
	}
	minSpy.batchConsistencies = nil
	if _, err := minSvc.RetrieveEvidence(ctx, protocol.QueryRequest{
		Authorization: minAuth("req-min-2"),
		Question:      "COMPACT_NEEDLE_771",
		TopK:          3,
	}); err != nil {
		t.Fatalf("minSvc warm RetrieveEvidence: %v", err)
	}
	if _, err := minSvc.OpenCitation(ctx, minAuth("req-min-cite"), minRes1.Evidence, minRes1.Evidence.Items[0].Citation.Handle); err != nil {
		t.Fatalf("minSvc OpenCitation: %v", err)
	}
	if len(minSpy.batchConsistencies) == 0 {
		t.Fatalf("expected BatchCheck calls on warm cache + OpenCitation")
	}
	for i, c := range minSpy.batchConsistencies {
		if c != authz.ConsistencyMinimizeLatency {
			t.Fatalf("live gate BatchCheck[%d] consistency = %q, want %q", i, c, authz.ConsistencyMinimizeLatency)
		}
	}
}
