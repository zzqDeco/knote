package authorized

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/zzqDeco/knote/internal/authz"
	"github.com/zzqDeco/knote/internal/knowledge/primitive"
	"github.com/zzqDeco/knote/internal/protocol"
)

func TestOpenCitationRechecksDirectAndGroupRevocationsWithStaleWatermarks(t *testing.T) {
	for _, test := range []struct {
		name      string
		principal string
		tuples    []authz.Tuple
		revoke    authz.Tuple
	}{
		{
			name: "direct share", principal: "bob",
			tuples: []authz.Tuple{
				{User: "user:bob", Relation: authz.RelationMember, Object: "organization:acme"},
				{User: "organization:acme", Relation: authz.RelationOrganization, Object: "document:" + string(queryTestModelID)},
				{User: "user:bob", Relation: authz.RelationViewer, Object: "document:" + string(queryTestModelID)},
			},
			revoke: authz.Tuple{User: "user:bob", Relation: authz.RelationViewer, Object: "document:" + string(queryTestModelID)},
		},
		{
			name: "group removal", principal: "alice",
			tuples: []authz.Tuple{
				{User: "user:alice", Relation: authz.RelationMember, Object: "group:engineering"},
				{User: "group:engineering#member", Relation: authz.RelationMember, Object: "organization:acme"},
				{User: "organization:acme", Relation: authz.RelationOrganization, Object: "document:" + string(queryTestModelID)},
				{User: "group:engineering#member", Relation: authz.RelationViewer, Object: "document:" + string(queryTestModelID)},
			},
			revoke: authz.Tuple{User: "user:alice", Relation: authz.RelationMember, Object: "group:engineering"},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			document := queryTestDocument(queryTestModelID, "STALE_WATERMARK_CONTENT_CANARY", "projection-v1")
			item := revocationTestItem(document, "STALE_WATERMARK_CONTENT_CANARY")
			authorization := queryTestAuthorization(test.principal, "request-live-recheck")
			authorization.AuthorizationModelID = cacheTestLocalModel
			authorization.Consistency = protocol.ConsistencyMinimizeLatency
			local, err := authz.NewLocalAuthorizer(cacheTestLocalModel, test.tuples)
			if err != nil {
				t.Fatal(err)
			}
			service, err := New(Options{
				Backend:    &queryTestKAG{retrieveResult: queryTestRetrieve(document)},
				Authorizer: local,
				Loader:     &queryTestLoader{items: map[protocol.ResourceID]protocol.EvidenceItem{document.ResourceID: item}},
				RetrieveLimit: 10, EvidenceLimit: 2, Now: time.Now,
			})
			if err != nil {
				t.Fatal(err)
			}

			res, err := service.RetrieveEvidence(context.Background(), protocol.QueryRequest{
				Question: "q", Authorization: authorization,
			})
			if err != nil {
				t.Fatalf("RetrieveEvidence before revoke failed: %v", err)
			}
			if _, err := service.OpenCitation(context.Background(), authorization, res.Evidence, item.Citation.Handle); err != nil {
				t.Fatalf("OpenCitation before revoke failed: %v", err)
			}
			if err := local.RemoveTuple(test.revoke); err != nil {
				t.Fatal(err)
			}
			if _, err := service.OpenCitation(context.Background(), authorization, res.Evidence, item.Citation.Handle); !errors.Is(err, ErrCitationUnavailable) {
				t.Fatalf("OpenCitation after revoke = %v, want ErrCitationUnavailable", err)
			} else if strings.Contains(err.Error(), test.principal) || strings.Contains(err.Error(), "CANARY") {
				t.Fatalf("live revocation error leaked protected data: %v", err)
			}
		})
	}
}

func TestIntermediateClaimRevocationFailsClosedAndTombstonesCache(t *testing.T) {
	document := queryTestDocument(queryTestModelID, "content", "projection-v1")
	claim := revocationTestClaim(t, "revoked-intermediate-claim")
	authorization := queryTestAuthorization("alice", "request-revoked-claim")
	evidence := revocationTestEvidenceWithIntermediateClaim(
		t, authorization, queryTestItem(document), claim,
	)

	t.Run("live deny", func(t *testing.T) {
		authorizer := &queryTestAuthorizer{decide: func(_ int, request authz.BatchCheckRequest) ([]authz.Decision, error) {
			return queryTestDecisions(request, func(check authz.BatchCheckItem) bool {
				return check.Object != claim.AuthorizationID
			}), nil
		}}
		loader := &queryTestLoader{load: func([]protocol.ResourceHandle) ([]protocol.EvidenceItem, error) {
			return nil, errors.New("authorization-only Claim denial should precede loading")
		}}
		service, err := New(Options{
			Backend: &queryTestKAG{}, Authorizer: authorizer, Loader: loader,
			RetrieveLimit: 10, EvidenceLimit: 2, Now: time.Now,
		})
		if err != nil {
			t.Fatal(err)
		}

		if _, err := service.OpenCitation(
			context.Background(), authorization, evidence, evidence.Items[0].Citation.Handle,
		); !errors.Is(err, ErrCitationUnavailable) || err.Error() != ErrCitationUnavailable.Error() {
			t.Fatalf("denied intermediate Claim citation error = %v", err)
		}
		if len(loader.calls) != 0 {
			t.Fatalf("denied intermediate Claim reached loader: %#v", loader.calls)
		}
	})

	t.Run("tombstone", func(t *testing.T) {
		cacheNow := time.Date(2026, 7, 14, 9, 0, 0, 0, time.UTC)
		cache, err := newQueryCache(4, func() time.Time { return cacheNow })
		if err != nil {
			t.Fatal(err)
		}
		authorizer := &queryTestAuthorizer{}
		loader := &queryTestLoader{load: func(handles []protocol.ResourceHandle) ([]protocol.EvidenceItem, error) {
			if len(handles) != 1 || handles[0] != document {
				return nil, fmt.Errorf("loader received authorization-only path resources: %#v", handles)
			}
			return []protocol.EvidenceItem{queryTestItem(document)}, nil
		}}
		service, err := New(Options{
			Backend: &queryTestKAG{}, Authorizer: authorizer, Loader: loader, Cache: cache,
			RetrieverVersion: "retriever-v1",
			RetrieveLimit:    10, EvidenceLimit: 2, Now: func() time.Time { return cacheNow },
		})
		if err != nil {
			t.Fatal(err)
		}
		key := cacheTestKey(
			protocol.QueryRequest{Question: "claim cache", Authorization: authorization},
			"retriever-v1",
		)
		cached := EvidenceResult{Evidence: evidence}
		if !cache.putEvidenceAtEpoch(cache.Epoch(), key, cached, 15*time.Second) {
			t.Fatal("cache entry with an intermediate Claim was rejected before revocation")
		}

		report, err := cache.InvalidateResource(claim.ResourceID, cacheNow.Add(-time.Second))
		if err != nil {
			t.Fatal(err)
		}
		if report.RemovedEntries != 1 {
			t.Fatalf("intermediate Claim invalidation report = %#v, want 1 removed", report)
		}
		if _, ok := cache.getEvidence(key, cacheNow); ok {
			t.Fatal("intermediate Claim tombstone did not evict the bound cache entry")
		}
		if cache.putEvidenceAtEpoch(cache.Epoch(), key, cached, 15*time.Second) {
			t.Fatal("intermediate Claim tombstone allowed an in-flight cache put")
		}
		if _, err := service.OpenCitation(
			context.Background(), authorization, evidence, evidence.Items[0].Citation.Handle,
		); !errors.Is(err, ErrCitationUnavailable) || err.Error() != ErrCitationUnavailable.Error() {
			t.Fatalf("tombstoned intermediate Claim citation error = %v", err)
		}
		if len(loader.calls) != 0 {
			t.Fatalf("tombstoned intermediate Claim reached loader: %#v", loader.calls)
		}
	})
}

func TestRevocationPreventsInFlightRetrieveEvidenceResult(t *testing.T) {
	document := queryTestDocument(queryTestModelID, "content", "projection-v1")
	backend := &blockingRetrieveKAG{
		document: document, started: make(chan struct{}), release: make(chan struct{}),
	}
	cache := mustQueryCache(t, 2)
	authorizer := &queryTestAuthorizer{}
	loader := &queryTestLoader{items: map[protocol.ResourceID]protocol.EvidenceItem{
		document.ResourceID: queryTestItem(document),
	}}
	service, err := New(Options{
		Backend: backend, Authorizer: authorizer, Loader: loader, Cache: cache,
		RetrieverVersion: "retriever-v1", RetrieveLimit: 10, EvidenceLimit: 2,
		Now: func() time.Time { return time.Date(2026, 7, 13, 10, 0, 0, 0, time.UTC) },
	})
	if err != nil {
		t.Fatal(err)
	}
	authorization := queryTestAuthorization("alice", "request-in-flight")
	authorization.Consistency = protocol.ConsistencyMinimizeLatency
	type queryOutcome struct {
		result EvidenceResult
		err    error
	}
	done := make(chan queryOutcome, 1)
	go func() {
		result, err := service.RetrieveEvidence(context.Background(), protocol.QueryRequest{
			Question: "IN_FLIGHT_QUESTION_CANARY", Authorization: authorization,
		})
		done <- queryOutcome{result: result, err: err}
	}()
	<-backend.started
	if _, err := cache.InvalidateResource(document.ResourceID, time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	close(backend.release)
	outcome := <-done
	if !errors.Is(outcome.err, ErrProtectedContentUnavailable) {
		t.Fatalf("in-flight RetrieveEvidence error = %v, want ErrProtectedContentUnavailable", outcome.err)
	}
	if strings.Contains(outcome.err.Error(), "CANARY") || len(outcome.result.Evidence.Items) != 0 {
		t.Fatalf("in-flight RetrieveEvidence leaked protected result: %#v, %v", outcome.result, outcome.err)
	}
}

func TestRevocationTombstoneDeniesCitationWhenAuthorizationStillAllows(t *testing.T) {
	document := queryTestDocument(queryTestModelID, "content", "projection-v1")
	cache := mustQueryCache(t, 4)
	authorizer := &queryTestAuthorizer{}
	service, err := New(Options{
		Backend:    &queryTestKAG{retrieveResult: queryTestRetrieve(document)},
		Authorizer: authorizer,
		Loader: &queryTestLoader{items: map[protocol.ResourceID]protocol.EvidenceItem{
			document.ResourceID: queryTestItem(document),
		}},
		Cache: cache, RetrieverVersion: "retriever-v1",
		RetrieveLimit: 10, EvidenceLimit: 2,
		Now: func() time.Time { return time.Date(2026, 7, 13, 12, 0, 0, 0, time.UTC) },
	})
	if err != nil {
		t.Fatal(err)
	}
	authorization := queryTestAuthorization("alice", "request-resource-revoke")
	result, err := service.RetrieveEvidence(context.Background(), protocol.QueryRequest{Question: "q", Authorization: authorization})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cache.InvalidateResource(document.ResourceID, time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	citationHandle := result.Evidence.Items[0].Citation.Handle
	if _, err := service.OpenCitation(context.Background(), authorization, result.Evidence, citationHandle); !errors.Is(err, ErrCitationUnavailable) {
		t.Fatalf("revoked citation remained openable: %v", err)
	}
}

type blockingRetrieveKAG struct {
	document protocol.ResourceHandle
	started  chan struct{}
	release  chan struct{}
}

func (b *blockingRetrieveKAG) Discover(context.Context, primitive.DiscoverRequest) (primitive.DiscoverResult, error) {
	return primitive.DiscoverResult{
		Mode: "fake", Resources: []protocol.ResourceHandle{b.document}, Complete: true,
	}, nil
}

func (b *blockingRetrieveKAG) Retrieve(ctx context.Context, _ primitive.RetrieveRequest) (primitive.RetrieveResult, error) {
	close(b.started)
	select {
	case <-ctx.Done():
		return primitive.RetrieveResult{}, ctx.Err()
	case <-b.release:
	}
	return queryTestRetrieve(b.document), nil
}

func (*blockingRetrieveKAG) Expand(context.Context, primitive.ExpandRequest) (primitive.ExpandResult, error) {
	return primitive.ExpandResult{}, nil
}

func revocationTestEvidenceWithIntermediateClaim(
	t *testing.T,
	authorization protocol.AuthorizationContext,
	item protocol.EvidenceItem,
	claim protocol.ResourceHandle,
) protocol.EvidencePackage {
	t.Helper()
	handles, boundaries, projection, err := collectEvidenceHandles(
		authorization, []protocol.EvidenceItem{item},
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := claim.ValidateFor(authorization); err != nil {
		t.Fatal(err)
	}
	if claim.Type != protocol.ResourceClaim || claim.Versions.Projection != projection {
		t.Fatal("intermediate Claim must match the evidence projection")
	}
	handles = append(handles, claim)
	boundaries[claim.ResourceID] = claim
	objects := make(map[string]objectCheck, len(handles))
	for index, handle := range handles {
		objects[handle.AuthorizationID] = objectCheck{
			correlationID: fmt.Sprintf("binding-resource-%d", index), allowed: true,
		}
	}
	evidence, err := buildEvidencePackage(
		authorization,
		[]protocol.EvidenceItem{item},
		checkedEvidence{handles: handles, boundaries: boundaries, projection: projection, objects: objects},
		time.Unix(1, 0).UTC(),
	)
	if err != nil {
		t.Fatal(err)
	}
	return evidence
}

func revocationTestClaim(t *testing.T, sourceKey string) protocol.ResourceHandle {
	t.Helper()
	resourceID, err := protocol.NewStableResourceID(
		"tenant-1", "kb-1", protocol.ResourceClaim, sourceKey,
	)
	if err != nil {
		t.Fatal(err)
	}
	claim := queryTestDocument(resourceID, "claim", "projection-v1")
	claim.Type = protocol.ResourceClaim
	claim.AuthorizationID = "claim:" + string(resourceID)
	return claim
}

func revocationTestItem(resource protocol.ResourceHandle, content string) protocol.EvidenceItem {
	return protocol.EvidenceItem{
		Resource: resource, Content: content, Derivation: protocol.DerivationAnySupport,
		Supports: []protocol.ProvenanceSupport{{
			SupportID: "support-" + string(resource.ResourceID), Resource: resource,
			Evidence: []protocol.ResourceHandle{resource}, Complete: true,
		}},
		Citation: protocol.Citation{Handle: "citation-" + string(resource.ResourceID), Resource: resource},
	}
}
