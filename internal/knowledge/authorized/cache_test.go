package authorized

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zzqDeco/knote/internal/authz"
	"github.com/zzqDeco/knote/internal/knowledge/primitive"
	"github.com/zzqDeco/knote/internal/protocol"
)

const cacheTestLocalModel = "01GAHCE4YVKPQEKZQHT2R89MQV"

func TestQueryCacheRebindsValidatedHitToCurrentRequest(t *testing.T) {
	document := queryTestDocument(queryTestModelID, "content", "projection-v1")
	backend := &queryTestKAG{retrieveResult: queryTestRetrieve(document)}
	authorizer := &queryTestAuthorizer{}
	loader := &queryTestLoader{items: map[protocol.ResourceID]protocol.EvidenceItem{
		document.ResourceID: queryTestItem(document),
	}}
	cache := mustQueryCache(t, 8)
	service := cacheTestService(t, backend, authorizer, loader, cache, "retriever-v1", "prompt-v1")

	firstAuthorization := queryTestAuthorization("alice", "request-cache-1")
	first, err := service.Query(context.Background(), protocol.QueryRequest{
		Question: "cache question", Authorization: firstAuthorization,
	})
	if err != nil {
		t.Fatal(err)
	}
	first.Generation.Answer = "mutated answer"
	first.Generation.Citations[0].Handle = "mutated-citation"
	first.Evidence.Items[0].Content = "mutated content"
	first.Evidence.Items[0].Supports[0].Evidence = nil

	current := firstAuthorization
	current.SessionID = "session-2"
	current.RequestID = "request-cache-2"
	second, err := service.Query(context.Background(), protocol.QueryRequest{
		Question: "cache question", Authorization: current,
	})
	if err != nil {
		t.Fatal(err)
	}
	if backend.retrieveCalls != 1 || backend.generateCalls != 1 {
		t.Fatalf("valid hit called retrieve=%d generate=%d", backend.retrieveCalls, backend.generateCalls)
	}
	if len(authorizer.calls) != 4 {
		t.Fatalf("authorization calls = %d, want fresh and cache pre/final checks", len(authorizer.calls))
	}
	if len(loader.calls) != 2 {
		t.Fatalf("loader calls = %d, want exact reload on cache hit", len(loader.calls))
	}
	if second.Generation.Answer != "authorized answer" || second.Generation.Citations[0].Handle == "mutated-citation" {
		t.Fatalf("cache was mutated through caller result: %#v", second.Generation)
	}
	if second.Evidence.Items[0].Content != "content" || len(second.Evidence.Items[0].Supports[0].Evidence) != 1 {
		t.Fatalf("cached evidence was mutated through caller result: %#v", second.Evidence.Items[0])
	}
	if err := second.Evidence.ValidateFor(current); err != nil {
		t.Fatalf("current evidence binding: %v", err)
	}
	for _, decision := range second.Evidence.Decisions {
		if decision.RequestID != current.RequestID || decision.SessionID != current.SessionID {
			t.Fatalf("stale cached decision binding: %#v", decision)
		}
	}
}

func TestQueryCacheSeparatesVisibilityAndExecutionVersions(t *testing.T) {
	document := queryTestDocument(queryTestModelID, "content", "projection-v1")
	backend := &queryTestKAG{retrieveResult: queryTestRetrieve(document)}
	authorizer := &queryTestAuthorizer{}
	loader := &queryTestLoader{items: map[protocol.ResourceID]protocol.EvidenceItem{
		document.ResourceID: queryTestItem(document),
	}}
	cache := mustQueryCache(t, 32)
	service := cacheTestService(t, backend, authorizer, loader, cache, "retriever-v1", "prompt-v1")
	base := queryTestAuthorization("alice", "request-base")
	query := func(current protocol.AuthorizationContext, currentService *Service) {
		t.Helper()
		if _, err := currentService.Query(context.Background(), protocol.QueryRequest{
			Question: "same question", Authorization: current,
		}); err != nil {
			t.Fatal(err)
		}
	}
	query(base, service)

	variations := []struct {
		name   string
		change func(*protocol.AuthorizationContext)
	}{
		{name: "principal", change: func(value *protocol.AuthorizationContext) { value.PrincipalID = "bob" }},
		{name: "model", change: func(value *protocol.AuthorizationContext) { value.AuthorizationModelID = "01ARZ3NDEKTSV4RRFFQ69G5FAA" }},
		{name: "identity watermark", change: func(value *protocol.AuthorizationContext) { value.IdentityWatermark = "identity-v2" }},
		{name: "acl watermark", change: func(value *protocol.AuthorizationContext) { value.ACLWatermark = "acl-v2" }},
		{name: "agent", change: func(value *protocol.AuthorizationContext) { value.AgentID = "agent-2" }},
		{name: "task", change: func(value *protocol.AuthorizationContext) { value.TaskID = "task-2" }},
		{name: "consistency", change: func(value *protocol.AuthorizationContext) { value.Consistency = protocol.ConsistencyMinimizeLatency }},
	}
	for index, variation := range variations {
		t.Run(variation.name, func(t *testing.T) {
			current := base
			current.RequestID = fmt.Sprintf("request-variation-%d", index)
			variation.change(&current)
			if variation.name == "acl watermark" {
				currentDocument := document
				currentDocument.Versions.ACL = current.ACLWatermark
				backend.retrieveResult = queryTestRetrieve(currentDocument)
				loader.items[document.ResourceID] = queryTestItem(currentDocument)
				defer func() {
					backend.retrieveResult = queryTestRetrieve(document)
					loader.items[document.ResourceID] = queryTestItem(document)
				}()
			}
			before := backend.retrieveCalls
			query(current, service)
			if backend.retrieveCalls != before+1 {
				t.Fatalf("variation reused another visibility scope")
			}
		})
	}

	for _, test := range []struct {
		name      string
		retriever string
		prompt    string
	}{
		{name: "retriever", retriever: "retriever-v2", prompt: "prompt-v1"},
		{name: "prompt", retriever: "retriever-v1", prompt: "prompt-v2"},
	} {
		t.Run(test.name, func(t *testing.T) {
			versioned := cacheTestService(t, backend, authorizer, loader, cache, test.retriever, test.prompt)
			current := base
			current.RequestID = "request-" + test.name
			before := backend.retrieveCalls
			query(current, versioned)
			if backend.retrieveCalls != before+1 {
				t.Fatalf("%s version reused another cache entry", test.name)
			}
		})
	}
}

func TestQueryCacheSeparatesQueryPlanLimits(t *testing.T) {
	request := protocol.QueryRequest{
		Question: "same plan question", Authorization: queryTestAuthorization("alice", "request-plan"),
	}
	base := newQueryCacheKey(request, "retriever-v1", "prompt-v1", 10, 1, traversalPlanDigest{}, traversalPlanDigest{})
	for name, changed := range map[string]queryCacheKey{
		"retrieve": newQueryCacheKey(request, "retriever-v1", "prompt-v1", 11, 1, traversalPlanDigest{}, traversalPlanDigest{}),
		"evidence": newQueryCacheKey(request, "retriever-v1", "prompt-v1", 10, 2, traversalPlanDigest{}, traversalPlanDigest{}),
	} {
		if base == changed {
			t.Fatalf("%s limit did not change cache key", name)
		}
	}

	documentA := queryTestDocument(queryTestModelID, "a", "projection-v1")
	documentB := queryTestDocument(queryTestOtherID, "b", "projection-v1")
	backend := &queryTestKAG{retrieveResult: queryTestRetrieve(documentA, documentB)}
	authorizer := &queryTestAuthorizer{}
	loader := &queryTestLoader{items: map[protocol.ResourceID]protocol.EvidenceItem{
		documentA.ResourceID: queryTestItem(documentA),
		documentB.ResourceID: queryTestItem(documentB),
	}}
	cache := mustQueryCache(t, 4)
	small := cacheTestServiceWithLimits(
		t, backend, authorizer, loader, cache, "retriever-v1", "prompt-v1", 10, 1,
	)
	large := cacheTestServiceWithLimits(
		t, backend, authorizer, loader, cache, "retriever-v1", "prompt-v1", 10, 2,
	)
	first, err := small.Query(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if len(first.Evidence.Items) != 1 {
		t.Fatalf("small plan evidence count = %d", len(first.Evidence.Items))
	}
	request.Authorization.RequestID = "request-plan-large"
	second, err := large.Query(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if backend.retrieveCalls != 2 || backend.generateCalls != 2 {
		t.Fatalf("larger plan reused smaller result: retrieve=%d generate=%d", backend.retrieveCalls, backend.generateCalls)
	}
	if len(second.Evidence.Items) != 2 {
		t.Fatalf("large plan evidence count = %d, want 2", len(second.Evidence.Items))
	}
}

func TestQueryCacheKeySeparatesTraversalPlanDigests(t *testing.T) {
	request := protocol.QueryRequest{
		Question: "same traversal question", Authorization: queryTestAuthorization("alice", "request-traversal-plan"),
	}
	baseDigest := cacheTestTraversalPlanDigest(
		t, 1, protocol.ClaimPredicateLocatedIn, protocol.ClaimPredicateSupports,
	)
	base := newQueryCacheKey(request, "retriever-v1", "prompt-v1", 10, 4, baseDigest, traversalPlanDigest{})
	variations := []struct {
		name   string
		digest traversalPlanDigest
	}{
		{
			name: "limit",
			digest: cacheTestTraversalPlanDigest(
				t, 2, protocol.ClaimPredicateLocatedIn, protocol.ClaimPredicateSupports,
			),
		},
		{
			name:   "predicate allowlist",
			digest: cacheTestTraversalPlanDigest(t, 1, protocol.ClaimPredicateLocatedIn),
		},
	}
	for _, variation := range variations {
		t.Run(variation.name, func(t *testing.T) {
			if variation.digest == baseDigest {
				t.Fatal("different canonical traversal plans produced the same digest")
			}
			changed := newQueryCacheKey(
				request, "retriever-v1", "prompt-v1", 10, 4, variation.digest, traversalPlanDigest{},
			)
			if changed == base {
				t.Fatal("different traversal plan digests shared a cache key")
			}
		})
	}
}

func TestQueryCacheKeyReusesEqualCanonicalTraversalPlanDigest(t *testing.T) {
	firstDigest := cacheTestTraversalPlanDigest(
		t, 1, protocol.ClaimPredicateSupports, protocol.ClaimPredicateLocatedIn,
	)
	secondDigest := cacheTestTraversalPlanDigest(
		t, 1, protocol.ClaimPredicateLocatedIn, protocol.ClaimPredicateSupports,
	)
	if firstDigest != secondDigest {
		t.Fatal("equivalent traversal plans produced different canonical digests")
	}
	request := protocol.QueryRequest{
		Question:      "canonical traversal question",
		Authorization: queryTestAuthorization("alice", "request-canonical-traversal-plan"),
	}
	first := newQueryCacheKey(request, "retriever-v1", "prompt-v1", 10, 4, firstDigest, traversalPlanDigest{})
	second := newQueryCacheKey(request, "retriever-v1", "prompt-v1", 10, 4, secondDigest, traversalPlanDigest{})
	if first != second {
		t.Fatal("equal canonical traversal plan digests did not share a cache key")
	}
}

func TestQueryCacheRevocationFallsBackToFreshAuthorizedEvidence(t *testing.T) {
	revoked := queryTestDocument(queryTestModelID, "content", "projection-v1")
	alternative := queryTestDocument(queryTestOtherID, "b", "projection-v1")
	backend := &queryTestKAG{retrieveResult: queryTestRetrieve(revoked)}
	allowedObject := revoked.AuthorizationID
	authorizer := &queryTestAuthorizer{decide: func(_ int, request authz.BatchCheckRequest) ([]authz.Decision, error) {
		return queryTestDecisions(request, func(check authz.BatchCheckItem) bool {
			return check.Object == allowedObject
		}), nil
	}}
	loader := &queryTestLoader{items: map[protocol.ResourceID]protocol.EvidenceItem{
		revoked.ResourceID:     queryTestItem(revoked),
		alternative.ResourceID: queryTestItem(alternative),
	}}
	cache := mustQueryCache(t, 8)
	service := cacheTestService(t, backend, authorizer, loader, cache, "retriever-v1", "prompt-v1")
	authorization := queryTestAuthorization("alice", "request-before-revoke")
	authorization.Consistency = protocol.ConsistencyMinimizeLatency
	request := protocol.QueryRequest{Question: "revoked question", Authorization: authorization}
	first, err := service.Query(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(first.Generation.EvidenceResourceIDs, []protocol.ResourceID{revoked.ResourceID}) {
		t.Fatalf("initial generation evidence = %v", first.Generation.EvidenceResourceIDs)
	}

	allowedObject = alternative.AuthorizationID
	backend.retrieveResult = queryTestRetrieve(revoked, alternative)
	request.Authorization.RequestID = "request-after-revoke"
	second, err := service.Query(context.Background(), request)
	if err != nil {
		t.Fatalf("fresh fallback after cache revocation: %v", err)
	}
	if got := second.Generation.EvidenceResourceIDs; !reflect.DeepEqual(got, []protocol.ResourceID{alternative.ResourceID}) {
		t.Fatalf("fresh generation evidence = %v", got)
	}
	if len(backend.lastGenerate.Evidence) != 1 || backend.lastGenerate.Evidence[0].Resource != alternative {
		t.Fatalf("unauthorized evidence reached generation: %#v", backend.lastGenerate.Evidence)
	}
	if backend.retrieveCalls != 2 || backend.generateCalls != 2 {
		t.Fatalf("fresh fallback calls: retrieve=%d generate=%d", backend.retrieveCalls, backend.generateCalls)
	}
	if got := authorizer.calls[2].Consistency; got != authz.ConsistencyHigherConsistency {
		t.Fatalf("cache live recheck consistency = %q", got)
	}

	request.Authorization.RequestID = "request-after-refresh"
	third, err := service.Query(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if backend.retrieveCalls != 2 || backend.generateCalls != 2 {
		t.Fatalf("fresh result was not cached: retrieve=%d generate=%d", backend.retrieveCalls, backend.generateCalls)
	}
	if got := third.Generation.EvidenceResourceIDs; !reflect.DeepEqual(got, []protocol.ResourceID{alternative.ResourceID}) {
		t.Fatalf("refreshed cache evidence = %v", got)
	}
	if err := third.Evidence.ValidateFor(request.Authorization); err != nil {
		t.Fatalf("refreshed cache binding: %v", err)
	}
}

func TestQueryCacheStaleRevisionDoesNotDeleteConcurrentRefresh(t *testing.T) {
	stale := queryTestDocument(queryTestModelID, "content", "projection-v1")
	fresh := queryTestDocument(queryTestOtherID, "b", "projection-v1")
	backend := &queryTestKAG{retrieveResult: queryTestRetrieve(stale)}
	cacheCheckStarted := make(chan struct{})
	continueCacheCheck := make(chan struct{})
	freshCheckStarted := make(chan struct{})
	continueFreshCheck := make(chan struct{})
	authorizer := &queryTestAuthorizer{decide: func(call int, request authz.BatchCheckRequest) ([]authz.Decision, error) {
		switch call {
		case 2:
			close(cacheCheckStarted)
			<-continueCacheCheck
		case 4:
			close(freshCheckStarted)
			<-continueFreshCheck
		}
		return queryTestDecisions(request, func(authz.BatchCheckItem) bool { return true }), nil
	}}
	loader := &queryTestLoader{items: map[protocol.ResourceID]protocol.EvidenceItem{
		stale.ResourceID: queryTestItem(stale), fresh.ResourceID: queryTestItem(fresh),
	}}
	cache := mustQueryCache(t, 8)
	service := cacheTestService(t, backend, authorizer, loader, cache, "retriever-v1", "prompt-v1")
	request := protocol.QueryRequest{
		Question: "revision race", Authorization: queryTestAuthorization("alice", "request-prime"),
	}
	prime, err := service.Query(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	key := cacheTestKey(request, "retriever-v1", "prompt-v1")
	staleSnapshot, ok := cache.get(key)
	if !ok {
		t.Fatal("primed cache entry missing")
	}

	backend.retrieveResult = queryTestRetrieve(fresh)
	request.Authorization.RequestID = "request-racing"
	type queryOutcome struct {
		result QueryResult
		err    error
	}
	outcomes := make(chan queryOutcome, 1)
	go func() {
		result, queryErr := service.Query(context.Background(), request)
		outcomes <- queryOutcome{result: result, err: queryErr}
	}()
	<-cacheCheckStarted

	concurrent := cloneQueryResult(prime)
	concurrent.Generation.Answer = "concurrent refresh"
	if !cache.put(key, concurrent) {
		t.Fatal("concurrent cache refresh was rejected")
	}
	refreshedSnapshot, ok := cache.get(key)
	if !ok || refreshedSnapshot.revision == staleSnapshot.revision {
		t.Fatalf("concurrent refresh revision = %d, stale = %d", refreshedSnapshot.revision, staleSnapshot.revision)
	}
	close(continueCacheCheck)
	select {
	case <-freshCheckStarted:
	case outcome := <-outcomes:
		t.Fatalf("stale revision returned before fresh path: result=%#v err=%v", outcome.result, outcome.err)
	}

	duringFresh, ok := cache.get(key)
	if !ok || duringFresh.revision != refreshedSnapshot.revision || duringFresh.result.Generation.Answer != "concurrent refresh" {
		t.Fatalf("concurrent refresh was deleted: %#v", duringFresh)
	}
	close(continueFreshCheck)
	outcome := <-outcomes
	if outcome.err != nil {
		t.Fatal(outcome.err)
	}
	if got := outcome.result.Generation.EvidenceResourceIDs; !reflect.DeepEqual(got, []protocol.ResourceID{fresh.ResourceID}) {
		t.Fatalf("fresh race result evidence = %v", got)
	}
	finalSnapshot, ok := cache.get(key)
	if !ok || finalSnapshot.revision <= refreshedSnapshot.revision {
		t.Fatalf("fresh result did not replace concurrent cache entry: %#v", finalSnapshot)
	}
	if got := finalSnapshot.result.Generation.EvidenceResourceIDs; !reflect.DeepEqual(got, []protocol.ResourceID{fresh.ResourceID}) {
		t.Fatalf("final cache evidence = %v", got)
	}
}

func TestQueryCacheReauthorizesLocalTupleRevocations(t *testing.T) {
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
			document := queryTestDocument(queryTestModelID, "content", "projection-v1")
			backend := &queryTestKAG{retrieveResult: queryTestRetrieve(document)}
			local, err := authz.NewLocalAuthorizer(cacheTestLocalModel, test.tuples)
			if err != nil {
				t.Fatal(err)
			}
			loader := &queryTestLoader{items: map[protocol.ResourceID]protocol.EvidenceItem{
				document.ResourceID: queryTestItem(document),
			}}
			cache := mustQueryCache(t, 4)
			service := cacheTestService(t, backend, local, loader, cache, "retriever-v1", "prompt-v1")
			authorization := queryTestAuthorization(test.principal, "request-before")
			authorization.AuthorizationModelID = cacheTestLocalModel
			authorization.Consistency = protocol.ConsistencyMinimizeLatency
			request := protocol.QueryRequest{Question: "tuple revoke", Authorization: authorization}
			if _, err := service.Query(context.Background(), request); err != nil {
				t.Fatal(err)
			}
			if err := local.RemoveTuple(test.revoke); err != nil {
				t.Fatal(err)
			}
			request.Authorization.RequestID = "request-after"
			_, err = service.Query(context.Background(), request)
			if !errors.Is(err, errNoEvidence) {
				t.Fatalf("revoked tuple returned error %v", err)
			}
			if backend.retrieveCalls != 1 || backend.generateCalls != 1 {
				t.Fatalf(
					"revoked tuple reached retrieval or generation: retrieve=%d generate=%d",
					backend.retrieveCalls, backend.generateCalls,
				)
			}
			if strings.Contains(err.Error(), test.principal) ||
				strings.Contains(err.Error(), string(document.ResourceID)) {
				t.Fatalf("revoked tuple error leaked metadata or content: %v", err)
			}
		})
	}
}

func TestQueryCacheInvalidationMeasuresLatencyAndCoversProvenance(t *testing.T) {
	now := time.Date(2026, 7, 13, 6, 0, 5, 0, time.UTC)
	cache, err := newQueryCache(2, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	parent := queryTestDocument(queryTestOtherID, "parent", "projection-v1")
	chunk := queryTestChunk(queryTestModelID, parent, "chunk")
	request := protocol.QueryRequest{Question: "sensitive question", Authorization: queryTestAuthorization("alice", "request-invalidate")}
	cache.put(cacheTestKey(request, "retriever-v1", "prompt-v1"), QueryResult{
		Generation: primitive.GenerateResult{Answer: "sensitive answer"},
		Evidence: protocol.EvidencePackage{Items: []protocol.EvidenceItem{
			queryTestChunkItem(chunk, parent),
		}},
	})
	key := cacheTestKey(request, "retriever-v1", "prompt-v1")
	snapshot, ok := cache.get(key)
	if !ok {
		t.Fatal("cache entry missing before invalidation")
	}

	report, err := cache.InvalidateResource(parent.ResourceID, now.Add(-3*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if report.ObservedAt != now || report.PropagationLatency != 3*time.Second || report.RemovedEntries != 1 {
		t.Fatalf("invalidation report = %#v", report)
	}
	if strings.Contains(fmt.Sprintf("%+v", report), request.Question) || strings.Contains(fmt.Sprintf("%+v", report), "sensitive answer") {
		t.Fatalf("invalidation report leaked content: %#v", report)
	}
	if cache.containsRevision(key, snapshot.revision) {
		t.Fatal("in-flight snapshot remained current after invalidation")
	}
	if _, ok := cache.get(key); ok {
		t.Fatal("provenance-bound cache entry survived parent revocation")
	}
	if accepted := cache.put(key, QueryResult{
		Evidence: protocol.EvidencePackage{Items: []protocol.EvidenceItem{
			queryTestChunkItem(chunk, parent),
		}},
	}); accepted {
		t.Fatal("in-flight result was accepted after resource invalidation")
	}
	if _, ok := cache.get(key); ok {
		t.Fatal("in-flight result repopulated a resource-invalidated cache entry")
	}
}

func TestQueryCacheClonesValuesAndEvictsOldestDeterministically(t *testing.T) {
	cache := mustQueryCache(t, 2)
	document := queryTestDocument(queryTestModelID, "content", "projection-v1")
	result := QueryResult{
		Generation: primitive.GenerateResult{
			Answer:              "answer",
			Citations:           []primitive.CitationHandle{{Handle: "citation", ResourceID: document.ResourceID}},
			EvidenceResourceIDs: []protocol.ResourceID{document.ResourceID},
			Trace:               primitive.GenerationTrace{ResourceIDs: []protocol.ResourceID{document.ResourceID}, Count: 1},
		},
		Evidence: protocol.EvidencePackage{Items: []protocol.EvidenceItem{queryTestItem(document)}},
	}
	key := func(question string) queryCacheKey {
		return cacheTestKey(protocol.QueryRequest{
			Question: question, Authorization: queryTestAuthorization("alice", "request-"+question),
		}, "retriever-v1", "prompt-v1")
	}
	cache.put(key("one"), result)
	cache.put(key("two"), result)
	first, ok := cache.get(key("one"))
	if !ok {
		t.Fatal("first entry missing")
	}
	first.result.Generation.Citations[0].Handle = "changed"
	first.result.Generation.Trace.ResourceIDs[0] = queryTestOtherID
	first.result.Evidence.Items[0].Supports[0].Evidence[0] = queryTestDocument(queryTestOtherID, "parent", "projection-v1")
	again, ok := cache.get(key("one"))
	if !ok || again.result.Generation.Citations[0].Handle != "citation" ||
		again.result.Generation.Trace.ResourceIDs[0] != document.ResourceID ||
		again.result.Evidence.Items[0].Supports[0].Evidence[0] != document {
		t.Fatalf("cache returned caller-mutated value: %#v", again.result)
	}

	cache.put(key("three"), result)
	if _, ok := cache.get(key("one")); ok {
		t.Fatal("oldest inserted entry was not evicted")
	}
	if _, ok := cache.get(key("two")); !ok {
		t.Fatal("second entry was evicted instead of oldest")
	}
	if _, ok := cache.get(key("three")); !ok {
		t.Fatal("new entry missing")
	}
}

func TestQueryCacheConcurrentAccess(t *testing.T) {
	cache := mustQueryCache(t, 16)
	document := queryTestDocument(queryTestModelID, "content", "projection-v1")
	result := QueryResult{
		Generation: primitive.GenerateResult{Answer: "answer"},
		Evidence:   protocol.EvidencePackage{Items: []protocol.EvidenceItem{queryTestItem(document)}},
	}
	revokedAt := time.Now().Add(-time.Second)
	var workers sync.WaitGroup
	for worker := 0; worker < 24; worker++ {
		workers.Add(1)
		go func(worker int) {
			defer workers.Done()
			for iteration := 0; iteration < 50; iteration++ {
				request := protocol.QueryRequest{
					Question:      fmt.Sprintf("question-%d", (worker+iteration)%20),
					Authorization: queryTestAuthorization("alice", fmt.Sprintf("request-%d-%d", worker, iteration)),
				}
				key := cacheTestKey(request, "retriever-v1", "prompt-v1")
				cache.put(key, result)
				cache.get(key)
				if iteration%10 == 0 {
					if _, err := cache.InvalidateResource(document.ResourceID, revokedAt); err != nil {
						t.Errorf("invalidate: %v", err)
						return
					}
				}
			}
		}(worker)
	}
	workers.Wait()
}

func TestQueryCacheConfigurationFailsClosed(t *testing.T) {
	if _, err := NewQueryCache(0); err == nil {
		t.Fatal("zero cache capacity succeeded")
	}
	cache := mustQueryCache(t, 1)
	document := queryTestDocument(queryTestModelID, "content", "projection-v1")
	options := Options{
		Backend:    &queryTestKAG{retrieveResult: queryTestRetrieve(document)},
		Authorizer: &queryTestAuthorizer{},
		Loader: &queryTestLoader{items: map[protocol.ResourceID]protocol.EvidenceItem{
			document.ResourceID: queryTestItem(document),
		}},
		Cache: cache,
	}
	if _, err := New(options); err == nil || !strings.Contains(err.Error(), "retriever_version") {
		t.Fatalf("missing cache versions error = %v", err)
	}
	options.RetrieverVersion = "retriever-v1"
	if _, err := New(options); err == nil || !strings.Contains(err.Error(), "prompt_version") {
		t.Fatalf("missing prompt version error = %v", err)
	}
	if _, err := cache.InvalidateResource("not-a-resource", time.Now()); err == nil {
		t.Fatal("invalid resource invalidation succeeded")
	}
	if _, err := cache.InvalidateResource(queryTestModelID, time.Time{}); err == nil {
		t.Fatal("zero revocation timestamp succeeded")
	}
}

func mustQueryCache(t *testing.T, capacity int) *QueryCache {
	t.Helper()
	cache, err := NewQueryCache(capacity)
	if err != nil {
		t.Fatal(err)
	}
	return cache
}

func cacheTestService(
	t *testing.T,
	backend *queryTestKAG,
	authorizer authz.BatchChecker,
	loader *queryTestLoader,
	cache *QueryCache,
	retrieverVersion string,
	promptVersion string,
) *Service {
	return cacheTestServiceWithLimits(
		t, backend, authorizer, loader, cache, retrieverVersion, promptVersion, 10, 4,
	)
}

func cacheTestServiceWithLimits(
	t *testing.T,
	backend *queryTestKAG,
	authorizer authz.BatchChecker,
	loader *queryTestLoader,
	cache *QueryCache,
	retrieverVersion string,
	promptVersion string,
	retrieveLimit int,
	evidenceLimit int,
) *Service {
	t.Helper()
	service, err := New(Options{
		Backend: backend, Authorizer: authorizer, Loader: loader, Cache: cache,
		RetrieverVersion: retrieverVersion, PromptVersion: promptVersion,
		RetrieveLimit: retrieveLimit, EvidenceLimit: evidenceLimit,
		Now: func() time.Time { return time.Date(2026, 7, 13, 6, 0, 0, 0, time.UTC) },
	})
	if err != nil {
		t.Fatal(err)
	}
	return service
}

func TestQueryCacheRotatesEpochInsteadOfDisablingAfter10000Revocations(t *testing.T) {
	now := time.Date(2026, 7, 13, 6, 0, 0, 0, time.UTC)
	cache, err := newQueryCache(16, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	document := queryTestDocument(queryTestModelID, "content", "projection-v1")
	backend := &queryTestKAG{retrieveResult: queryTestRetrieve(document)}
	authorizer := &queryTestAuthorizer{}
	loader := &queryTestLoader{items: map[protocol.ResourceID]protocol.EvidenceItem{
		document.ResourceID: queryTestItem(document),
	}}
	service := cacheTestService(t, backend, authorizer, loader, cache, "retriever-v1", "prompt-v1")

	if _, err := service.Query(context.Background(), protocol.QueryRequest{
		Question: "before-rotation", Authorization: queryTestAuthorization("alice", "req-before"),
	}); err != nil {
		t.Fatalf("initial query failed: %v", err)
	}
	if cache.Epoch() != 1 {
		t.Fatalf("initial epoch = %d, want 1", cache.Epoch())
	}

	rotations := 0
	revokedAt := now.Add(-time.Second)
	var lastRevoked protocol.ResourceID
	for index := 1; index <= maxQueryCacheCapacity+2_000; index++ {
		lastRevoked = protocol.ResourceID(fmt.Sprintf("res_%032x", index))
		res, err := cache.InvalidateResource(lastRevoked, revokedAt)
		if err != nil {
			t.Fatalf("invalidate %d failed: %v", index, err)
		}
		if res.EpochRotated {
			rotations++
		}
	}
	if rotations != 1 || cache.Epoch() != 2 {
		t.Fatalf("rotations=%d epoch=%d, want 1 rotation to epoch 2", rotations, cache.Epoch())
	}
	if !cache.containsInvalidatedResource([]protocol.ResourceID{lastRevoked}) {
		t.Fatal("most recently revoked resource must remain tombstoned in new epoch")
	}

	// Unrelated valid resources must remain queryable and cacheable (no permanent global DoS).
	after, err := service.Query(context.Background(), protocol.QueryRequest{
		Question: "after-12k-revocations", Authorization: queryTestAuthorization("alice", "req-after-1"),
	})
	if err != nil {
		t.Fatalf("query after 12,000 revocations failed (global DoS regression): %v", err)
	}
	if after.Generation.Answer != "authorized answer" {
		t.Fatalf("unexpected answer after rotation: %q", after.Generation.Answer)
	}
	beforeCalls := backend.retrieveCalls
	if _, err := service.Query(context.Background(), protocol.QueryRequest{
		Question: "after-12k-revocations", Authorization: queryTestAuthorization("alice", "req-after-2"),
	}); err != nil {
		t.Fatalf("cached query after rotation failed: %v", err)
	}
	if backend.retrieveCalls != beforeCalls {
		t.Fatalf("cache should serve hits cleanly in new epoch: retrieveCalls %d -> %d", beforeCalls, backend.retrieveCalls)
	}
}

func TestQueryCacheEpochRotationRejectsInFlightQueryFromPriorEpoch(t *testing.T) {
	now := time.Date(2026, 7, 13, 6, 0, 0, 0, time.UTC)
	cache, err := newQueryCacheWithLimits(8, 2, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	document := queryTestDocument(queryTestModelID, "content", "projection-v1")
	request := protocol.QueryRequest{
		Question: "in-flight", Authorization: queryTestAuthorization("alice", "req-inflight"),
	}
	key := cacheTestKey(request, "retriever-v1", "prompt-v1")
	result := QueryResult{
		Generation: primitive.GenerateResult{Answer: "answer"},
		Evidence:   protocol.EvidencePackage{Items: []protocol.EvidenceItem{queryTestItem(document)}},
	}

	startEpoch := cache.currentEpoch()
	if _, err := cache.InvalidateResource("res_00000000000000000000000000000001", now); err != nil {
		t.Fatal(err)
	}
	if _, err := cache.InvalidateResource("res_00000000000000000000000000000002", now); err != nil {
		t.Fatal(err)
	}
	// 3rd unique invalidation triggers epoch rotation from 1 -> 2.
	rotated, err := cache.InvalidateResource("res_00000000000000000000000000000003", now)
	if err != nil {
		t.Fatal(err)
	}
	if !rotated.EpochRotated || rotated.Epoch != 2 {
		t.Fatalf("expected epoch rotation to 2, got %+v", rotated)
	}
	if !cache.containsInvalidatedSince(startEpoch, []protocol.ResourceID{document.ResourceID}) {
		t.Fatal("in-flight operation from prior epoch must fail closed after rotation")
	}
	if cache.putAtEpoch(startEpoch, key, result) {
		t.Fatal("in-flight result from prior epoch must not repopulate cache")
	}
	// A fresh operation starting in epoch 2 succeeds and populates the cache.
	freshEpoch := cache.currentEpoch()
	if cache.containsInvalidatedSince(freshEpoch, []protocol.ResourceID{document.ResourceID}) {
		t.Fatal("fresh operation for unrelated resource in new epoch should not be blocked")
	}
	if !cache.putAtEpoch(freshEpoch, key, result) {
		t.Fatal("fresh operation in new epoch should populate cache")
	}
	// Explicit RotateEpoch clears entries and bumps epoch to 3.
	explicit, err := cache.RotateEpoch(now)
	if err != nil {
		t.Fatal(err)
	}
	if !explicit.EpochRotated || explicit.Epoch != 3 || explicit.RemovedEntries != 1 {
		t.Fatalf("explicit RotateEpoch = %+v, want epoch=3 removed=1", explicit)
	}
	if _, ok := cache.get(key); ok {
		t.Fatal("RotateEpoch did not evict prior epoch entry")
	}
}

func TestQueryCacheQuestionDigestIsExact(t *testing.T) {
	base := protocol.QueryRequest{Question: "question", Authorization: queryTestAuthorization("alice", "request-1")}
	changed := base
	changed.Question = "question "
	if reflect.DeepEqual(
		cacheTestKey(base, "retriever-v1", "prompt-v1"),
		cacheTestKey(changed, "retriever-v1", "prompt-v1"),
	) {
		t.Fatal("different exact questions shared a cache key")
	}
}

func TestEvidenceCacheClonesValuesTTLEvictionAndEpochInvalidation(t *testing.T) {
	now := time.Date(2026, 7, 13, 6, 0, 0, 0, time.UTC)
	cache, err := newQueryCacheWithLimits(2, 2, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	start := queryTestDocument(queryTestModelID, "a", "projection-v1")
	start.Type = protocol.ResourceEntity
	start.AuthorizationID = "entity:" + string(start.ResourceID)
	claim := queryTestDocument(queryTestOtherID, "b", "projection-v1")
	claim.Type = protocol.ResourceClaim
	claim.AuthorizationID = "claim:" + string(claim.ResourceID)
	terminal := queryTestDocument(queryTestThirdID, "c", "projection-v1")
	terminal.Type = protocol.ResourceEntity
	terminal.AuthorizationID = "entity:" + string(terminal.ResourceID)
	chunk := queryTestChunk(queryTestFourthID, terminal, "chunk")
	predicate, err := protocol.NewClaimPredicateKey(string(protocol.ClaimPredicatePartOf))
	if err != nil {
		t.Fatal(err)
	}

	makeKey := func(question string) queryCacheKey {
		return newQueryCacheKey(
			protocol.QueryRequest{
				Question:      question,
				Authorization: queryTestAuthorization("alice", "req-"+question),
			},
			"retriever-v1", "evidence-only", 10, 4,
			traversalPlanDigest{}, traversalPlanDigest{},
		)
	}
	sampleResult := EvidenceResult{
		Evidence: protocol.EvidencePackage{
			Items:              []protocol.EvidenceItem{queryTestItem(terminal)},
			SupportingEvidence: []protocol.EvidenceItem{queryTestChunkItem(chunk, terminal)},
			Decisions: []protocol.AuthorizationDecision{{
				Resource:              terminal,
				AuthorizationResource: terminal,
			}},
		},
		Paths: []primitive.GeneratePath{{
			Resources: []protocol.ResourceHandle{start, claim, terminal},
			ClaimBindings: []primitive.GeneratePathClaimBinding{{
				ParentResourceID: start.ResourceID,
				ClaimResourceID:  claim.ResourceID,
				ObjectResourceID: terminal.ResourceID,
				PredicateKey:     predicate,
			}},
		}},
		Traversal: &TraversalReport{CompletePathCount: 1},
	}

	key1 := makeKey("q1")
	key2 := makeKey("q2")
	key3 := makeKey("q3")

	if !cache.putEvidenceAtEpoch(cache.Epoch(), key1, sampleResult, 10*time.Second) {
		t.Fatal("putEvidenceAtEpoch rejected valid entry")
	}
	if cache.putEvidenceAtEpoch(cache.Epoch(), key1, sampleResult, 0) {
		t.Fatal("putEvidenceAtEpoch accepted zero TTL")
	}
	snap, ok := cache.getEvidence(key1, now.Add(10*time.Second))
	if !ok {
		t.Fatal("expected evidence cache hit before expiration")
	}
	if snap.result.Traversal != nil {
		t.Fatal("evidence cache persisted TraversalReport")
	}
	// Mutate caller copy and verify cached entry is unaffected.
	snap.result.Evidence.Items[0].Content = "mutated"
	snap.result.Evidence.SupportingEvidence[0].Content = "mutated-chunk"
	snap.result.Paths[0].Resources[1] = terminal
	snap.result.Paths[0].ClaimBindings[0].ClaimResourceID = terminal.ResourceID
	again, ok := cache.getEvidence(key1, now)
	if !ok {
		t.Fatal("expected hit after caller mutation")
	}
	if again.result.Evidence.Items[0].Content != "c" ||
		again.result.Evidence.SupportingEvidence[0].Content != "chunk" ||
		again.result.Paths[0].Resources[1] != claim ||
		again.result.Paths[0].ClaimBindings[0].ClaimResourceID != claim.ResourceID {
		t.Fatalf("caller mutation leaked into evidence cache: %+v", again.result)
	}

	// TTL expiration lazy-deletes entry.
	if _, ok := cache.getEvidence(key1, now.Add(10*time.Second+time.Millisecond)); ok {
		t.Fatal("expired evidence entry returned hit")
	}
	if cache.containsEvidenceRevision(key1, snap.revision) {
		t.Fatal("expired evidence entry was not lazy-deleted")
	}

	// Capacity eviction via evictOldestEvidenceLocked.
	if !cache.putEvidenceAtEpoch(cache.Epoch(), key1, sampleResult, 10*time.Second) {
		t.Fatal("put key1 failed")
	}
	if !cache.putEvidenceAtEpoch(cache.Epoch(), key2, sampleResult, 10*time.Second) {
		t.Fatal("put key2 failed")
	}
	if !cache.putEvidenceAtEpoch(cache.Epoch(), key3, sampleResult, 10*time.Second) {
		t.Fatal("put key3 failed")
	}
	if _, ok := cache.getEvidence(key1, now); ok {
		t.Fatal("oldest evidence entry key1 was not evicted")
	}
	if _, ok := cache.getEvidence(key2, now); !ok {
		t.Fatal("key2 should remain cached")
	}
	if _, ok := cache.getEvidence(key3, now); !ok {
		t.Fatal("key3 should remain cached")
	}

	// InvalidateResource covering path resource evicts matching evidence entries.
	report, err := cache.InvalidateResource(claim.ResourceID, now.Add(-time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if report.RemovedEntries != 2 {
		t.Fatalf("InvalidateResource removed=%d, want 2 evidence entries", report.RemovedEntries)
	}
	if cache.putEvidenceAtEpoch(cache.Epoch(), key1, sampleResult, 10*time.Second) {
		t.Fatal("tombstoned path resource allowed cache repopulation")
	}

	// RotateEpoch clears evidenceEntries and counts them in RemovedEntries.
	cleanResult := EvidenceResult{
		Evidence: protocol.EvidencePackage{
			Items:     []protocol.EvidenceItem{queryTestItem(start)},
			Decisions: []protocol.AuthorizationDecision{{Resource: start, AuthorizationResource: start}},
		},
	}
	priorEpoch := cache.Epoch()
	if !cache.putEvidenceAtEpoch(priorEpoch, key1, cleanResult, 10*time.Second) {
		t.Fatal("clean result put failed")
	}
	rotReport, err := cache.RotateEpoch(now)
	if err != nil {
		t.Fatal(err)
	}
	if !rotReport.EpochRotated || rotReport.RemovedEntries != 1 {
		t.Fatalf("RotateEpoch report = %+v, want EpochRotated=true RemovedEntries=1", rotReport)
	}
	if cache.putEvidenceAtEpoch(priorEpoch, key2, cleanResult, 10*time.Second) {
		t.Fatal("in-flight put from prior epoch succeeded after RotateEpoch")
	}
}

func TestEvidenceCacheConcurrentAccess(t *testing.T) {
	now := time.Date(2026, 7, 13, 6, 0, 0, 0, time.UTC)
	cache, err := newQueryCache(16, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	document := queryTestDocument(queryTestModelID, "content", "projection-v1")
	result := EvidenceResult{
		Evidence: protocol.EvidencePackage{
			Items:     []protocol.EvidenceItem{queryTestItem(document)},
			Decisions: []protocol.AuthorizationDecision{{Resource: document, AuthorizationResource: document}},
		},
	}
	revokedAt := now.Add(-time.Second)
	var workers sync.WaitGroup
	for worker := 0; worker < 16; worker++ {
		workers.Add(1)
		go func(worker int) {
			defer workers.Done()
			for iteration := 0; iteration < 50; iteration++ {
				req := protocol.QueryRequest{
					Question:      fmt.Sprintf("ev-q-%d", (worker+iteration)%12),
					Authorization: queryTestAuthorization("alice", fmt.Sprintf("ev-req-%d-%d", worker, iteration)),
				}
				key := newQueryCacheKey(req, "retriever-v1", "evidence-only", 10, 4, traversalPlanDigest{}, traversalPlanDigest{})
				epoch := cache.Epoch()
				cache.putEvidenceAtEpoch(epoch, key, result, 15*time.Second)
				cache.getEvidence(key, now.Add(time.Duration(iteration%20)*time.Second))
				if iteration%12 == 0 {
					if _, err := cache.InvalidateResource(document.ResourceID, revokedAt); err != nil {
						t.Errorf("invalidate: %v", err)
						return
					}
				}
			}
		}(worker)
	}
	workers.Wait()
}

func TestRetrieveEvidenceCacheHitSkipsDiscoveryAndReauthorizesHigherConsistency(t *testing.T) {
	document := queryTestDocument(queryTestModelID, "content", "projection-v1")
	backend := &queryTestKAG{retrieveResult: queryTestRetrieve(document)}
	authorizer := &queryTestAuthorizer{}
	loader := &queryTestLoader{items: map[protocol.ResourceID]protocol.EvidenceItem{
		document.ResourceID: queryTestItem(document),
	}}
	cache := mustQueryCache(t, 8)
	service := cacheTestService(t, backend, authorizer, loader, cache, "retriever-v1", "prompt-v1")

	firstAuth := queryTestAuthorization("alice", "req-ev-1")
	firstAuth.Consistency = protocol.ConsistencyMinimizeLatency
	first, err := service.RetrieveEvidence(context.Background(), protocol.QueryRequest{
		Question: "cache evidence question", Authorization: firstAuth,
	})
	if err != nil {
		t.Fatal(err)
	}
	first.Evidence.Items[0].Content = "caller mutated"

	secondAuth := firstAuth
	secondAuth.SessionID = "session-ev-2"
	secondAuth.RequestID = "req-ev-2"
	second, err := service.RetrieveEvidence(context.Background(), protocol.QueryRequest{
		Question: "cache evidence question", Authorization: secondAuth,
	})
	if err != nil {
		t.Fatal(err)
	}
	if backend.discoverCalls != 1 || backend.retrieveCalls != 1 || backend.generateCalls != 0 {
		t.Fatalf("cache hit unexpected backend calls: discover=%d retrieve=%d generate=%d",
			backend.discoverCalls, backend.retrieveCalls, backend.generateCalls)
	}
	if len(authorizer.calls) != 4 {
		t.Fatalf("authorizer calls = %d, want 4 (2 fresh + 2 live cache checks)", len(authorizer.calls))
	}
	for _, call := range authorizer.calls[2:] {
		if call.Consistency != authz.ConsistencyHigherConsistency {
			t.Fatalf("cache hit check consistency = %q, want %q", call.Consistency, authz.ConsistencyHigherConsistency)
		}
	}
	if len(loader.calls) != 2 {
		t.Fatalf("loader calls = %d, want exact reload on cache hit", len(loader.calls))
	}
	if second.Evidence.Items[0].Content != "content" {
		t.Fatalf("cached evidence leaked mutation: %+v", second.Evidence.Items[0])
	}
	if err := second.Evidence.ValidateFor(secondAuth); err != nil {
		t.Fatalf("rebound evidence package invalid: %v", err)
	}
	if len(cache.entries) != 0 || len(cache.evidenceEntries) != 1 {
		t.Fatalf("cache maps: entries=%d evidenceEntries=%d, want 0/1", len(cache.entries), len(cache.evidenceEntries))
	}
}

func cacheTestKey(request protocol.QueryRequest, retrieverVersion, promptVersion string) queryCacheKey {
	return newQueryCacheKey(
		request, retrieverVersion, promptVersion, 10, 4,
		traversalPlanDigest{}, traversalPlanDigest{},
	)
}

func cacheTestTraversalPlanDigest(
	t *testing.T,
	maxDepth int,
	predicateSources ...protocol.ClaimPredicateSourceKey,
) traversalPlanDigest {
	t.Helper()
	_, digest, err := normalizeTraversalConfig(TraversalConfig{
		Enabled:          true,
		PredicateSources: predicateSources,
		ResourceKinds:    []protocol.GraphResourceKind{protocol.GraphResourceEntity},
		Direction:        protocol.TraversalOutbound,
		Limits: protocol.TraversalLimits{
			MaxDepth: maxDepth, MaxFrontierWidth: 64, MaxCandidatesPerHop: 64,
			MaxTotalResources: 128, MaxBatchChecks: 16, MaxWallClockMillis: 5_000,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if digest == (traversalPlanDigest{}) {
		t.Fatal("canonical traversal plan digest is empty")
	}
	return digest
}
