package authorized

import (
	"context"
	"errors"
	"reflect"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/zzqDeco/knote/internal/authz"
	"github.com/zzqDeco/knote/internal/knowledge/primitive"
	"github.com/zzqDeco/knote/internal/protocol"
	"github.com/zzqDeco/knote/internal/telemetry"
)

type spyListObjectsAuthorizer struct {
	mu              sync.Mutex
	delegate        *authz.LocalAuthorizer
	batchCheckCalls int
	listObjectCalls int
	listRequests    []authz.ListObjectsRequest
	listErr         error
	forceTruncated  bool
	overrideResult  *authz.ListObjectsResult
}

func (a *spyListObjectsAuthorizer) BatchCheck(ctx context.Context, req authz.BatchCheckRequest) ([]authz.Decision, error) {
	a.mu.Lock()
	a.batchCheckCalls++
	a.mu.Unlock()
	return a.delegate.BatchCheck(ctx, req)
}

func (a *spyListObjectsAuthorizer) ListObjects(ctx context.Context, req authz.ListObjectsRequest) (authz.ListObjectsResult, error) {
	a.mu.Lock()
	a.listObjectCalls++
	a.listRequests = append(a.listRequests, req)
	listErr := a.listErr
	forceTruncated := a.forceTruncated
	override := a.overrideResult
	a.mu.Unlock()
	if listErr != nil {
		return authz.ListObjectsResult{AuthorizationModelID: req.AuthorizationModelID}, listErr
	}
	if forceTruncated {
		return authz.ListObjectsResult{AuthorizationModelID: req.AuthorizationModelID, Truncated: true}, nil
	}
	if override != nil {
		return *override, nil
	}
	return a.delegate.ListObjects(ctx, req)
}

type pushdownTelemetryRecorder struct {
	records []telemetry.Record
}

func (r *pushdownTelemetryRecorder) Emit(_ context.Context, record telemetry.Record) error {
	r.records = append(r.records, record)
	return nil
}

var (
	_ authz.BatchChecker = (*spyListObjectsAuthorizer)(nil)
	_ authz.ObjectLister = (*spyListObjectsAuthorizer)(nil)
)

func buildPushdownFixture(t *testing.T, totalEntities int, allowedCount int) (
	*traversalTestBackend,
	*queryTestLoader,
	*authz.LocalAuthorizer,
	protocol.ResourceHandle,
	protocol.ResourceHandle,
	protocol.ResourceHandle,
) {
	t.Helper()
	if totalEntities < 3 || allowedCount < 2 || allowedCount > totalEntities {
		t.Fatalf("invalid fixture parameters: total=%d allowed=%d", totalEntities, allowedCount)
	}

	predicate := traversalTestPredicate(t, protocol.ClaimPredicatePartOf)
	entities := make([]protocol.ResourceHandle, totalEntities)
	for i := 0; i < totalEntities; i++ {
		entities[i] = traversalTestResource(i+1, protocol.ResourceEntity, "a")
	}
	sort.Slice(entities, func(i, j int) bool { return entities[i].ResourceID < entities[j].ResourceID })

	start := entities[0]
	terminal := entities[1]
	claim := traversalTestResource(0x8001, protocol.ResourceClaim, "content")
	doc := traversalTestResource(0x8003, protocol.ResourceDocument, "parent")
	deniedDoc := traversalTestResource(0x8004, protocol.ResourceDocument, "denied")

	tuples := []authz.Tuple{
		{User: "user:alice", Relation: authz.RelationMember, Object: "organization:acme"},
		{User: "organization:acme", Relation: authz.RelationOrganization, Object: "knowledge_base:kb1"},
		{User: "organization:acme", Relation: authz.RelationOrganization, Object: doc.AuthorizationID},
		{User: "knowledge_base:kb1", Relation: authz.RelationParent, Object: doc.AuthorizationID},
		{User: "user:alice", Relation: authz.RelationViewer, Object: doc.AuthorizationID},
		{User: "organization:acme", Relation: authz.RelationOrganization, Object: deniedDoc.AuthorizationID},
		{User: "knowledge_base:kb1", Relation: authz.RelationParent, Object: deniedDoc.AuthorizationID},
	}
	for i, entity := range entities {
		srcDoc := deniedDoc.AuthorizationID
		if i < allowedCount {
			srcDoc = doc.AuthorizationID
		}
		tuples = append(tuples,
			authz.Tuple{User: "organization:acme", Relation: authz.RelationOrganization, Object: entity.AuthorizationID},
			authz.Tuple{User: srcDoc, Relation: authz.RelationSourceDocument, Object: entity.AuthorizationID},
		)
	}
	tuples = append(tuples,
		authz.Tuple{User: "organization:acme", Relation: authz.RelationOrganization, Object: claim.AuthorizationID},
		authz.Tuple{User: doc.AuthorizationID, Relation: authz.RelationSourceDocument, Object: claim.AuthorizationID},
		authz.Tuple{User: start.AuthorizationID, Relation: authz.RelationSubject, Object: claim.AuthorizationID},
		authz.Tuple{User: terminal.AuthorizationID, Relation: authz.RelationObject, Object: claim.AuthorizationID},
	)

	localAuthz, err := authz.NewLocalAuthorizer(queryTestAuthModel, tuples)
	if err != nil {
		t.Fatalf("NewLocalAuthorizer: %v", err)
	}

	backend := &traversalTestBackend{
		retrieve: traversalTestRetrieve(start),
		discoverFunc: func(request primitive.DiscoverRequest) (primitive.DiscoverResult, error) {
			page := make([]protocol.ResourceHandle, 0, len(entities))
			for _, resource := range entities {
				if request.AfterResourceID != "" && resource.ResourceID <= request.AfterResourceID {
					continue
				}
				page = append(page, resource)
			}
			complete := len(page) <= request.Limit
			if len(page) > request.Limit {
				page = page[:request.Limit]
			}
			return primitive.DiscoverResult{Mode: "fake", Resources: page, Complete: complete}, nil
		},
		expand: func(_ context.Context, _ int, request primitive.ExpandRequest) (primitive.ExpandResult, error) {
			if request.Phase == primitive.ExpandPhaseEntityToClaim {
				if len(request.Frontier) == 1 && request.Frontier[0].Resource.ResourceID == start.ResourceID {
					return traversalTestExpansion(
						[]primitive.CandidateHandle{{Resource: claim, Score: 0.9}},
						[]primitive.ExpansionHandle{traversalTestEdge(start, claim, claim, predicate)},
					), nil
				}
				return primitive.ExpandResult{Mode: "fake"}, nil
			}
			if len(request.Frontier) == 1 && request.Frontier[0].Resource.ResourceID == claim.ResourceID {
				return traversalTestExpansion(
					[]primitive.CandidateHandle{{Resource: terminal, Score: 0.8}},
					[]primitive.ExpansionHandle{traversalTestEdge(claim, terminal, claim, predicate)},
				), nil
			}
			return primitive.ExpandResult{Mode: "fake"}, nil
		},
	}
	loader := &queryTestLoader{
		items: map[protocol.ResourceID]protocol.EvidenceItem{
			terminal.ResourceID: traversalTestEvidence(terminal, doc),
		},
	}
	return backend, loader, localAuthz, start, claim, terminal
}

func pushdownTestTraversalConfig() TraversalConfig {
	return TraversalConfig{
		Enabled:               true,
		BatchCheckConcurrency: 4,
		PredicateSources:      []protocol.ClaimPredicateSourceKey{protocol.ClaimPredicatePartOf},
		ResourceKinds: []protocol.GraphResourceKind{
			protocol.GraphResourceClaim,
			protocol.GraphResourceEntity,
		},
		Direction: protocol.TraversalOutbound,
		Limits: protocol.TraversalLimits{
			MaxDepth: 3, MaxFrontierWidth: 32, MaxCandidatesPerHop: 32,
			MaxTotalResources: 10_000, MaxBatchChecks: 512, MaxWallClockMillis: 15_000,
		},
	}
}

func TestListObjectsPushdownCutsDiscoveryRPCsAndMatchesBatchCheckParity(t *testing.T) {
	const totalEntities = 600
	const allowedCount = 120
	backendPushdown, loaderPushdown, localAuthz, start, claim, terminal := buildPushdownFixture(t, totalEntities, allowedCount)
	backendBatch, loaderBatch, _, _, _, _ := buildPushdownFixture(t, totalEntities, allowedCount)

	spyPushdown := &spyListObjectsAuthorizer{delegate: localAuthz}
	svcPushdown, err := New(Options{
		Backend: backendPushdown, Authorizer: spyPushdown, Loader: loaderPushdown,
		RetrieveLimit: 20, EvidenceLimit: 8, Traversal: pushdownTestTraversalConfig(),
	})
	if err != nil {
		t.Fatalf("New pushdown service: %v", err)
	}

	spyBatch := &spyListObjectsAuthorizer{delegate: localAuthz}
	svcBatch, err := New(Options{
		Backend: backendBatch, Authorizer: spyBatch, Loader: loaderBatch,
		RetrieveLimit: 20, EvidenceLimit: 8, Traversal: pushdownTestTraversalConfig(),
		DisableListObjectsPushdown: true,
	})
	if err != nil {
		t.Fatalf("New batch service: %v", err)
	}

	req := protocol.QueryRequest{
		Question:      "pushdown parity query",
		Authorization: queryTestAuthorization("alice", "req-pushdown-1"),
	}
	resPushdown, err := svcPushdown.RetrieveEvidence(context.Background(), req)
	if err != nil {
		t.Fatalf("pushdown RetrieveEvidence: %v", err)
	}
	resBatch, err := svcBatch.RetrieveEvidence(context.Background(), req)
	if err != nil {
		t.Fatalf("batch RetrieveEvidence: %v", err)
	}

	// Pushdown used exactly 1 ListObjects RPC instead of 12 discovery BatchCheck RPCs.
	if spyPushdown.listObjectCalls != 1 {
		t.Fatalf("listObjectCalls = %d, want 1", spyPushdown.listObjectCalls)
	}
	if spyBatch.listObjectCalls != 0 {
		t.Fatalf("disabled pushdown made %d ListObjects calls, want 0", spyBatch.listObjectCalls)
	}
	if spyBatch.batchCheckCalls-spyPushdown.batchCheckCalls != 12 {
		t.Fatalf("expected pushdown to eliminate 12 discovery BatchCheck RPCs, got batch=%d pushdown=%d",
			spyBatch.batchCheckCalls, spyPushdown.batchCheckCalls)
	}

	// Exact pre-ranking AllowedResources and HopDrops parity.
	if !reflect.DeepEqual(backendPushdown.lastRetrieve.AllowedResources, backendBatch.lastRetrieve.AllowedResources) {
		t.Fatalf("allowed resources diverged between pushdown (%d) and BatchCheck (%d)",
			len(backendPushdown.lastRetrieve.AllowedResources), len(backendBatch.lastRetrieve.AllowedResources))
	}
	if len(backendPushdown.lastRetrieve.AllowedResources) != allowedCount {
		t.Fatalf("allowed resources = %d, want %d", len(backendPushdown.lastRetrieve.AllowedResources), allowedCount)
	}
	if !reflect.DeepEqual(resPushdown.Traversal.HopDrops, resBatch.Traversal.HopDrops) {
		t.Fatalf("hop drops diverged: pushdown=%+v batch=%+v", resPushdown.Traversal.HopDrops, resBatch.Traversal.HopDrops)
	}
	if len(resPushdown.Paths) != 1 || !reflect.DeepEqual(
		traversalGeneratePathResourceIDs(resPushdown.Paths[0]),
		[]protocol.ResourceID{start.ResourceID, claim.ResourceID, terminal.ResourceID},
	) {
		t.Fatalf("unexpected pushdown paths: %+v", resPushdown.Paths)
	}
}

func TestListObjectsPushdownFallbacksAndFailClosedBehavior(t *testing.T) {
	t.Run("falls back safely to BatchCheck when Truncated", func(t *testing.T) {
		backend, loader, localAuthz, _, _, _ := buildPushdownFixture(t, 120, 40)
		spy := &spyListObjectsAuthorizer{delegate: localAuthz, forceTruncated: true}
		svc, err := New(Options{
			Backend: backend, Authorizer: spy, Loader: loader,
			RetrieveLimit: 20, EvidenceLimit: 8, Traversal: pushdownTestTraversalConfig(),
		})
		if err != nil {
			t.Fatal(err)
		}
		res, err := svc.RetrieveEvidence(context.Background(), protocol.QueryRequest{
			Question: "truncated fallback", Authorization: queryTestAuthorization("alice", "req-trunc"),
		})
		if err != nil {
			t.Fatalf("truncated fallback failed: %v", err)
		}
		if spy.listObjectCalls != 1 || spy.batchCheckCalls < 3 || len(res.Evidence.Items) != 1 {
			t.Fatalf("expected 1 list call + BatchCheck fallback, got list=%d batch=%d items=%d",
				spy.listObjectCalls, spy.batchCheckCalls, len(res.Evidence.Items))
		}
		if len(backend.lastRetrieve.AllowedResources) != 40 {
			t.Fatalf("allowed = %d, want 40", len(backend.lastRetrieve.AllowedResources))
		}
	})

	t.Run("falls back safely to BatchCheck on ErrUnsupported", func(t *testing.T) {
		backend, loader, localAuthz, _, _, _ := buildPushdownFixture(t, 120, 40)
		spy := &spyListObjectsAuthorizer{delegate: localAuthz, listErr: authz.ErrUnsupported}
		svc, err := New(Options{
			Backend: backend, Authorizer: spy, Loader: loader,
			RetrieveLimit: 20, EvidenceLimit: 8, Traversal: pushdownTestTraversalConfig(),
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := svc.RetrieveEvidence(context.Background(), protocol.QueryRequest{
			Question: "unsupported fallback", Authorization: queryTestAuthorization("alice", "req-unsup"),
		}); err != nil {
			t.Fatalf("ErrUnsupported fallback failed: %v", err)
		}
		if spy.listObjectCalls != 1 || spy.batchCheckCalls < 3 {
			t.Fatalf("expected fallback to BatchCheck, got list=%d batch=%d", spy.listObjectCalls, spy.batchCheckCalls)
		}
	})

	t.Run("fails closed with OutcomeFailed on ErrUnavailable without fallback", func(t *testing.T) {
		backend, loader, localAuthz, _, _, _ := buildPushdownFixture(t, 120, 40)
		spy := &spyListObjectsAuthorizer{delegate: localAuthz, listErr: authz.ErrUnavailable}
		sink := &pushdownTelemetryRecorder{}
		svc, err := New(Options{
			Backend: backend, Authorizer: spy, Loader: loader,
			RetrieveLimit: 20, EvidenceLimit: 8, Traversal: pushdownTestTraversalConfig(),
			Telemetry: sink,
		})
		if err != nil {
			t.Fatal(err)
		}
		_, err = svc.RetrieveEvidence(context.Background(), protocol.QueryRequest{
			Question: "unavailable fail-closed", Authorization: queryTestAuthorization("alice", "req-unavail"),
		})
		if err == nil {
			t.Fatal("expected ErrUnavailable to fail closed")
		}
		if spy.batchCheckCalls != 0 {
			t.Fatalf("ErrUnavailable must NOT fall back to BatchCheck, got %d calls", spy.batchCheckCalls)
		}
		if backend.retrieveCalls != 0 {
			t.Fatalf("Retrieve must NOT run when discovery pushdown fails, got %d calls", backend.retrieveCalls)
		}
		if len(sink.records) != 1 || sink.records[0].Outcome != telemetry.OutcomeFailed {
			t.Fatalf("telemetry records = %+v, want single OutcomeFailed", sink.records)
		}
	})

	t.Run("all-denied pushdown emits OutcomeDenied and skips Retrieve", func(t *testing.T) {
		backend, loader, localAuthz, _, _, _ := buildPushdownFixture(t, 120, 40)
		spy := &spyListObjectsAuthorizer{delegate: localAuthz}
		sink := &pushdownTelemetryRecorder{}
		svc, err := New(Options{
			Backend: backend, Authorizer: spy, Loader: loader,
			RetrieveLimit: 20, EvidenceLimit: 8, Traversal: pushdownTestTraversalConfig(),
			Telemetry: sink,
		})
		if err != nil {
			t.Fatal(err)
		}
		_, err = svc.RetrieveEvidence(context.Background(), protocol.QueryRequest{
			Question: "outsider denied", Authorization: queryTestAuthorization("outsider", "req-denied"),
		})
		if !errors.Is(err, errNoEvidence) {
			t.Fatalf("outsider err = %v, want errNoEvidence", err)
		}
		if spy.listObjectCalls != 1 || spy.batchCheckCalls != 0 || backend.retrieveCalls != 0 {
			t.Fatalf("expected 1 list call, 0 batch checks, 0 retrieves; got list=%d batch=%d retrieve=%d",
				spy.listObjectCalls, spy.batchCheckCalls, backend.retrieveCalls)
		}
		if len(sink.records) != 1 || sink.records[0].Outcome != telemetry.OutcomeDenied {
			t.Fatalf("telemetry records = %+v, want single OutcomeDenied", sink.records)
		}
	})

	t.Run("rejects wrong-type object in ListObjectsResult fail-closed", func(t *testing.T) {
		backend, loader, localAuthz, _, _, _ := buildPushdownFixture(t, 120, 40)
		spy := &spyListObjectsAuthorizer{
			delegate: localAuthz,
			overrideResult: &authz.ListObjectsResult{
				Objects:              []string{"document:wrong-type"},
				AuthorizationModelID: queryTestAuthModel,
			},
		}
		svc, err := New(Options{
			Backend: backend, Authorizer: spy, Loader: loader,
			RetrieveLimit: 20, EvidenceLimit: 8, Traversal: pushdownTestTraversalConfig(),
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := svc.RetrieveEvidence(context.Background(), protocol.QueryRequest{
			Question: "malformed list result", Authorization: queryTestAuthorization("alice", "req-malformed"),
		}); err == nil {
			t.Fatal("expected wrong-type object in ListObjectsResult to fail closed")
		}
		if spy.batchCheckCalls != 0 || backend.retrieveCalls != 0 {
			t.Fatalf("malformed pushdown leaked into BatchCheck=%d or Retrieve=%d", spy.batchCheckCalls, backend.retrieveCalls)
		}
	})
}

func TestListObjectsPushdownDirectNonTraversalMode(t *testing.T) {
	backend, loader, localAuthz, start, _, _ := buildPushdownFixture(t, 120, 30)
	doc := traversalTestResource(0x8003, protocol.ResourceDocument, "parent")
	loader.items[start.ResourceID] = traversalTestEvidence(start, doc)

	spy := &spyListObjectsAuthorizer{delegate: localAuthz}
	svc, err := New(Options{
		Backend:              backend,
		Authorizer:           spy,
		Loader:               loader,
		RetrieveLimit:        20,
		EvidenceLimit:        8,
		ListObjectsThreshold: 10,
		Now:                  func() time.Time { return time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC) },
	})
	if err != nil {
		t.Fatalf("New direct service: %v", err)
	}
	res, err := svc.RetrieveEvidence(context.Background(), protocol.QueryRequest{
		Question:      "direct pushdown",
		Authorization: queryTestAuthorization("alice", "req-direct-1"),
	})
	if err != nil {
		t.Fatalf("direct RetrieveEvidence: %v", err)
	}
	if spy.listObjectCalls != 1 {
		t.Fatalf("direct mode listObjectCalls = %d, want 1", spy.listObjectCalls)
	}
	// Only 1 final live BatchCheck (for the 1 selected evidence item), zero discovery BatchChecks.
	if spy.batchCheckCalls != 1 {
		t.Fatalf("direct mode batchCheckCalls = %d, want 1 (final gate only)", spy.batchCheckCalls)
	}
	if len(res.Evidence.Items) != 1 || res.Evidence.Items[0].Resource.ResourceID != start.ResourceID {
		t.Fatalf("unexpected direct evidence items: %+v", res.Evidence.Items)
	}
}

type revokingLoadWrapper struct {
	inner  EvidenceLoader
	onLoad func()
}

func (l *revokingLoadWrapper) Load(ctx context.Context, handles []protocol.ResourceHandle) ([]protocol.EvidenceItem, error) {
	items, err := l.inner.Load(ctx, handles)
	if err == nil && l.onLoad != nil {
		fn := l.onLoad
		l.onLoad = nil
		fn()
	}
	return items, err
}

func TestTraversalListObjectsPushdownParityLiveFinalGateAndFallback(t *testing.T) {
	t.Run("exact parity with zero BatchCheck RPCs", func(t *testing.T) {
		const totalEntities = 120
		const allowedCount = 40
		backendPD, loaderPD, localAuthz, _, _, _ := buildPushdownFixture(t, totalEntities, allowedCount)
		backendBC, loaderBC, _, _, _, _ := buildPushdownFixture(t, totalEntities, allowedCount)

		spyPD := &spyListObjectsAuthorizer{delegate: localAuthz}
		svcPD, err := New(Options{
			Backend:                       backendPD,
			Authorizer:                    spyPD,
			Loader:                        loaderPD,
			RetrieveLimit:                 20,
			EvidenceLimit:                 8,
			Traversal:                     pushdownTestTraversalConfig(),
			TraversalListObjectsThreshold: 1,
		})
		if err != nil {
			t.Fatal(err)
		}

		spyBC := &spyListObjectsAuthorizer{delegate: localAuthz}
		svcBC, err := New(Options{
			Backend:                    backendBC,
			Authorizer:                 spyBC,
			Loader:                     loaderBC,
			RetrieveLimit:              20,
			EvidenceLimit:              8,
			Traversal:                  pushdownTestTraversalConfig(),
			DisableListObjectsPushdown: true,
		})
		if err != nil {
			t.Fatal(err)
		}

		req := protocol.QueryRequest{
			Question:      "traversal list objects parity",
			Authorization: queryTestAuthorization("alice", "req-tr-lo-parity"),
		}
		resPD, err := svcPD.RetrieveEvidence(context.Background(), req)
		if err != nil {
			t.Fatalf("pushdown RetrieveEvidence: %v", err)
		}
		resBC, err := svcBC.RetrieveEvidence(context.Background(), req)
		if err != nil {
			t.Fatalf("batch RetrieveEvidence: %v", err)
		}

		if spyPD.batchCheckCalls != 0 {
			t.Fatalf("expected 0 BatchCheck RPCs with TraversalListObjectsThreshold=1, got %d", spyPD.batchCheckCalls)
		}
		if spyPD.listObjectCalls == 0 {
			t.Fatalf("expected ListObjects calls, got 0")
		}
		if !reflect.DeepEqual(resPD.Evidence.Items, resBC.Evidence.Items) {
			t.Fatalf("items diverged between pushdown and BatchCheck")
		}
		if !reflect.DeepEqual(resPD.Paths, resBC.Paths) {
			t.Fatalf("paths diverged between pushdown and BatchCheck")
		}
		if !reflect.DeepEqual(resPD.Traversal.HopDrops, resBC.Traversal.HopDrops) {
			t.Fatalf("hop drops diverged: pd=%+v bc=%+v", resPD.Traversal.HopDrops, resBC.Traversal.HopDrops)
		}
		if err := resPD.Evidence.ValidateFor(req.Authorization); err != nil {
			t.Fatalf("pushdown EvidencePackage.ValidateFor: %v", err)
		}
	})

	t.Run("mid-query revocation fails closed at live tr-final gate", func(t *testing.T) {
		backend, baseLoader, localAuthz, _, _, _ := buildPushdownFixture(t, 120, 40)
		doc := traversalTestResource(0x8003, protocol.ResourceDocument, "parent")
		revokingLoader := &revokingLoadWrapper{
			inner: baseLoader,
			onLoad: func() {
				_ = localAuthz.RemoveTuple(authz.Tuple{
					User:     "user:alice",
					Relation: authz.RelationViewer,
					Object:   doc.AuthorizationID,
				})
			},
		}
		spy := &spyListObjectsAuthorizer{delegate: localAuthz}
		svc, err := New(Options{
			Backend:                       backend,
			Authorizer:                    spy,
			Loader:                        revokingLoader,
			RetrieveLimit:                 20,
			EvidenceLimit:                 8,
			Traversal:                     pushdownTestTraversalConfig(),
			TraversalListObjectsThreshold: 1,
		})
		if err != nil {
			t.Fatal(err)
		}
		_, err = svc.RetrieveEvidence(context.Background(), protocol.QueryRequest{
			Question:      "mid-query revoke",
			Authorization: queryTestAuthorization("alice", "req-tr-lo-revoke"),
		})
		if !errors.Is(err, errNoEvidence) {
			t.Fatalf("expected mid-query revocation to fail closed with errNoEvidence, got %v", err)
		}
	})

	t.Run("falls back safely to BatchCheck when ListObjects is Truncated", func(t *testing.T) {
		backend, loader, localAuthz, _, _, _ := buildPushdownFixture(t, 120, 40)
		spy := &spyListObjectsAuthorizer{delegate: localAuthz, forceTruncated: true}
		svc, err := New(Options{
			Backend:                       backend,
			Authorizer:                    spy,
			Loader:                        loader,
			RetrieveLimit:                 20,
			EvidenceLimit:                 8,
			Traversal:                     pushdownTestTraversalConfig(),
			TraversalListObjectsThreshold: 1,
		})
		if err != nil {
			t.Fatal(err)
		}
		res, err := svc.RetrieveEvidence(context.Background(), protocol.QueryRequest{
			Question:      "truncated traversal fallback",
			Authorization: queryTestAuthorization("alice", "req-tr-lo-trunc"),
		})
		if err != nil {
			t.Fatalf("truncated fallback failed: %v", err)
		}
		if spy.batchCheckCalls == 0 || len(res.Evidence.Items) != 1 {
			t.Fatalf("expected BatchCheck fallback and 1 item, got batch=%d items=%d", spy.batchCheckCalls, len(res.Evidence.Items))
		}
	})
}
