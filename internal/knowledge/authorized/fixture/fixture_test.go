package fixture

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/zzqDeco/knote/internal/authz"
	"github.com/zzqDeco/knote/internal/knowledge/authorized"
	"github.com/zzqDeco/knote/internal/knowledge/primitive"
	"github.com/zzqDeco/knote/internal/protocol"
)

func TestAuthorizationCreatesFreshValidRequestIDs(t *testing.T) {
	first := Authorization(Alice, "session-fixture")
	second := Authorization(Alice, "session-fixture")
	if err := first.Validate(); err != nil {
		t.Fatalf("first authorization is invalid: %v", err)
	}
	if err := second.Validate(); err != nil {
		t.Fatalf("second authorization is invalid: %v", err)
	}
	if first.RequestID == second.RequestID {
		t.Fatalf("Authorization reused request ID %q", first.RequestID)
	}
}

func TestServiceIsolatesFakeRetrieveEvidenceByPrincipal(t *testing.T) {
	backend := &fakePrimitiveBackend{}
	service, err := New(backend)
	if err != nil {
		t.Fatal(err)
	}

	alice, err := service.RetrieveEvidence(context.Background(), protocol.QueryRequest{
		Question:      "What is knote?",
		Authorization: Authorization(Alice, "session-alice"),
	})
	if err != nil {
		t.Fatalf("Alice query failed: %v", err)
	}
	assertResourceIDs(t, alice.Evidence.Items, []protocol.ResourceID{introResourceID, overviewResourceID})
	for _, item := range alice.Evidence.Items {
		if strings.Contains(item.Content, deniedCanaryContent) {
			t.Fatal("Alice evidence contains the denied canary")
		}
	}

	bob, err := service.RetrieveEvidence(context.Background(), protocol.QueryRequest{
		Question:      "What is knote?",
		Authorization: Authorization(Bob, "session-bob"),
	})
	if err != nil {
		t.Fatalf("Bob query failed: %v", err)
	}
	assertResourceIDs(t, bob.Evidence.Items, []protocol.ResourceID{overviewResourceID})
	for _, item := range bob.Evidence.Items {
		if strings.Contains(item.Content, deniedCanaryContent) {
			t.Fatal("Bob evidence contains the denied canary")
		}
	}
	if backend.expandCalls != 0 {
		t.Fatalf("fixture enabled expansion: got %d calls", backend.expandCalls)
	}
	if len(backend.retrieveRequests) != 2 {
		t.Fatalf("got %d retrieve calls, want 2", len(backend.retrieveRequests))
	}
	if backend.retrieveRequests[0].Limit != 3 || backend.retrieveRequests[1].Limit != 3 {
		t.Fatalf("retrieve limits = %d, %d; want 3", backend.retrieveRequests[0].Limit, backend.retrieveRequests[1].Limit)
	}
}

func TestServiceFailsClosedForUnknownPrincipal(t *testing.T) {
	backend := &fakePrimitiveBackend{}
	service, err := New(backend)
	if err != nil {
		t.Fatal(err)
	}

	_, err = service.RetrieveEvidence(context.Background(), protocol.QueryRequest{
		Question:      "What is knote?",
		Authorization: Authorization("mallory", "session-mallory"),
	})
	if err == nil {
		t.Fatal("unknown principal query succeeded")
	}
	if backend.expandCalls != 0 {
		t.Fatalf("unknown principal reached expansion %d time(s)", backend.expandCalls)
	}
}

func TestServiceRejectsChangedFakeRetrieveHandle(t *testing.T) {
	changed := fixtureResource(introResourceID, introContent)
	changed.Versions.Content = "content_fake_v2"
	backend := &fakePrimitiveBackend{
		retrieveResult: &primitive.RetrieveResult{
			Mode:       "fake",
			Candidates: []primitive.CandidateHandle{{Resource: changed, Score: 0.99}},
		},
		bypassRetrieveScope: true,
	}
	service, err := New(backend)
	if err != nil {
		t.Fatal(err)
	}

	_, err = service.RetrieveEvidence(context.Background(), protocol.QueryRequest{
		Question:      "What is knote?",
		Authorization: Authorization(Alice, "session-changed-handle"),
	})
	if err == nil || !strings.Contains(err.Error(), "outside the exact authorized retrieval scope") {
		t.Fatalf("changed handle error = %v", err)
	}
}

func TestApplicationRevocationHidesRevokedEvidenceWithoutPoisoningUnrelatedResources(t *testing.T) {
	backend := &fakePrimitiveBackend{}
	cache, err := authorized.NewQueryCache(8)
	if err != nil {
		t.Fatal(err)
	}
	application, err := NewApplication(backend, ApplicationOptions{
		Cache: cache, RetrieverVersion: "fixture-retriever-v1",
	})
	if err != nil {
		t.Fatal(err)
	}
	authorization := Authorization(Alice, "session-revocation")
	result, err := application.Service.RetrieveEvidence(context.Background(), protocol.QueryRequest{
		Question: "What is knote?", Authorization: authorization,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := application.Service.OpenCitation(context.Background(), authorization, result.Evidence, "cite_intro"); err != nil {
		t.Fatalf("intro citation was denied before revocation: %v", err)
	}
	if err := application.RemoveTuple(authz.Tuple{
		User: "user:" + Alice, Relation: authz.RelationMember, Object: fakePrivateReaders,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := application.Cache.InvalidateResource(introResourceID, time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := application.Service.OpenCitation(context.Background(), authorization, result.Evidence, "cite_intro"); !errors.Is(err, authorized.ErrCitationUnavailable) {
		t.Fatalf("revoked citation remained openable: %v", err)
	}

	after, err := application.Service.RetrieveEvidence(context.Background(), protocol.QueryRequest{
		Question: "What is knote?", Authorization: authorization,
	})
	if err != nil {
		t.Fatalf("unrelated authorized evidence was poisoned by revocation: %v", err)
	}
	assertResourceIDs(t, after.Evidence.Items, []protocol.ResourceID{overviewResourceID})
	for _, item := range after.Evidence.Items {
		if strings.Contains(item.Content, introContent) || strings.Contains(item.Content, deniedCanaryContent) {
			t.Fatalf("post-revocation evidence leaked hidden content: %q", item.Content)
		}
	}
}

type fakePrimitiveBackend struct {
	discoverRequests    []primitive.DiscoverRequest
	retrieveResult      *primitive.RetrieveResult
	bypassRetrieveScope bool
	retrieveRequests    []primitive.RetrieveRequest
	expandCalls         int
}

func (b *fakePrimitiveBackend) Discover(_ context.Context, request primitive.DiscoverRequest) (primitive.DiscoverResult, error) {
	b.discoverRequests = append(b.discoverRequests, request)
	return primitive.DiscoverResult{
		Mode: "fake",
		Resources: []protocol.ResourceHandle{
			fixtureResource(introResourceID, introContent),
			fixtureResource(deniedCanaryResourceID, deniedCanaryContent),
			fixtureResource(overviewResourceID, overviewContent),
		},
		Complete: true,
	}, nil
}

func (b *fakePrimitiveBackend) Retrieve(_ context.Context, request primitive.RetrieveRequest) (primitive.RetrieveResult, error) {
	b.retrieveRequests = append(b.retrieveRequests, request)
	var result primitive.RetrieveResult
	if b.retrieveResult != nil {
		result = *b.retrieveResult
	} else {
		result = primitive.RetrieveResult{
			Mode: "fake",
			Candidates: []primitive.CandidateHandle{
				{Resource: fixtureResource(introResourceID, introContent), Score: 0.99},
				{Resource: fixtureResource(deniedCanaryResourceID, deniedCanaryContent), Score: 0.98},
				{Resource: fixtureResource(overviewResourceID, overviewContent), Score: 0.90},
			},
		}
	}
	if b.bypassRetrieveScope {
		return result, nil
	}
	allowed := make(map[protocol.ResourceID]protocol.ResourceHandle, len(request.AllowedResources))
	for _, resource := range request.AllowedResources {
		allowed[resource.ResourceID] = resource
	}
	filtered := result
	filtered.Candidates = nil
	for _, candidate := range result.Candidates {
		if resource, ok := allowed[candidate.Resource.ResourceID]; ok && resource == candidate.Resource {
			filtered.Candidates = append(filtered.Candidates, candidate)
		}
	}
	return filtered, nil
}

func (b *fakePrimitiveBackend) Expand(context.Context, primitive.ExpandRequest) (primitive.ExpandResult, error) {
	b.expandCalls++
	return primitive.ExpandResult{}, errors.New("fixture expansion must be disabled")
}

func TestNewFakeBackendIsolatesEvidenceByPrincipal(t *testing.T) {
	service, err := New(NewFakeBackend())
	if err != nil {
		t.Fatal(err)
	}
	alice, err := service.RetrieveEvidence(context.Background(), protocol.QueryRequest{
		Question:      "What is knote?",
		Authorization: Authorization(Alice, "session-alice-native"),
	})
	if err != nil {
		t.Fatalf("Alice query failed: %v", err)
	}
	assertResourceIDs(t, alice.Evidence.Items, []protocol.ResourceID{introResourceID, overviewResourceID})
	for _, item := range alice.Evidence.Items {
		if strings.Contains(item.Content, deniedCanaryContent) {
			t.Fatal("Alice evidence leaked denied canary")
		}
	}
	bob, err := service.RetrieveEvidence(context.Background(), protocol.QueryRequest{
		Question:      "What is knote?",
		Authorization: Authorization(Bob, "session-bob-native"),
	})
	if err != nil {
		t.Fatalf("Bob query failed: %v", err)
	}
	assertResourceIDs(t, bob.Evidence.Items, []protocol.ResourceID{overviewResourceID})
	for _, item := range bob.Evidence.Items {
		if strings.Contains(item.Content, deniedCanaryContent) || strings.Contains(item.Content, introContent) {
			t.Fatalf("Bob evidence leaked unauthorized content: %q", item.Content)
		}
	}
}

func assertResourceIDs(t *testing.T, items []protocol.EvidenceItem, want []protocol.ResourceID) {
	t.Helper()
	got := make([]protocol.ResourceID, len(items))
	for index, item := range items {
		got[index] = item.Resource.ResourceID
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("evidence resource IDs = %v, want %v", got, want)
	}
}
