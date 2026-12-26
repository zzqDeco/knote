package authz

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestLocalAuthorizerListObjectsMatchesCheckParity(t *testing.T) {
	const modelID = "01GAHCE4YVKPQEKZQHT2R89MQV"
	tuples := []Tuple{
		{User: "user:alice", Relation: RelationMember, Object: "group:eng"},
		{User: "group:eng#member", Relation: RelationMember, Object: "organization:acme"},
		{User: "user:bob", Relation: RelationMember, Object: "organization:acme"},
		{User: "organization:acme", Relation: RelationOrganization, Object: "knowledge_base:kb1"},
		{User: "group:eng#member", Relation: RelationViewer, Object: "knowledge_base:kb1"},

		// doc1 inherited from kb1 -> visible to alice, not bob
		{User: "organization:acme", Relation: RelationOrganization, Object: "document:doc1"},
		{User: "knowledge_base:kb1", Relation: RelationParent, Object: "document:doc1"},
		{User: "organization:acme", Relation: RelationOrganization, Object: "entity:ent1"},
		{User: "document:doc1", Relation: RelationSourceDocument, Object: "entity:ent1"},

		// doc2 restricted -> hidden from alice even with kb1 viewer, directly visible to bob
		{User: "organization:acme", Relation: RelationOrganization, Object: "document:doc2"},
		{User: "knowledge_base:kb1", Relation: RelationParent, Object: "document:doc2"},
		{User: "user:*", Relation: RelationRestricted, Object: "document:doc2"},
		{User: "user:bob", Relation: RelationViewer, Object: "document:doc2"},
		{User: "organization:acme", Relation: RelationOrganization, Object: "entity:ent2"},
		{User: "document:doc2", Relation: RelationSourceDocument, Object: "entity:ent2"},

		// ent3 inherits from doc1, plus claim1 linking ent1 -> ent3
		{User: "organization:acme", Relation: RelationOrganization, Object: "entity:ent3"},
		{User: "document:doc1", Relation: RelationSourceDocument, Object: "entity:ent3"},
		{User: "organization:acme", Relation: RelationOrganization, Object: "claim:clm1"},
		{User: "document:doc1", Relation: RelationSourceDocument, Object: "claim:clm1"},
		{User: "entity:ent1", Relation: RelationSubject, Object: "claim:clm1"},
		{User: "entity:ent3", Relation: RelationObject, Object: "claim:clm1"},

		// claim2 links ent1 -> ent2 (ent2 denied for alice, ent1 denied for bob) -> denied for both
		{User: "organization:acme", Relation: RelationOrganization, Object: "claim:clm2"},
		{User: "document:doc1", Relation: RelationSourceDocument, Object: "claim:clm2"},
		{User: "entity:ent1", Relation: RelationSubject, Object: "claim:clm2"},
		{User: "entity:ent2", Relation: RelationObject, Object: "claim:clm2"},
	}

	authorizer, err := NewLocalAuthorizer(modelID, tuples)
	if err != nil {
		t.Fatalf("NewLocalAuthorizer: %v", err)
	}

	cases := []struct {
		user     string
		objType  string
		expected []string
	}{
		{"user:alice", TypeDocument, []string{"document:doc1"}},
		{"user:alice", TypeEntity, []string{"entity:ent1", "entity:ent3"}},
		{"user:alice", TypeClaim, []string{"claim:clm1"}},
		{"user:bob", TypeDocument, []string{"document:doc2"}},
		{"user:bob", TypeEntity, []string{"entity:ent2"}},
		{"user:bob", TypeClaim, []string{}},
		{"user:outsider", TypeEntity, []string{}},
	}
	for _, tc := range cases {
		res, err := authorizer.ListObjects(context.Background(), ListObjectsRequest{
			User:                 tc.user,
			Relation:             RelationCanView,
			Type:                 tc.objType,
			AuthorizationModelID: modelID,
			Consistency:          ConsistencyHigherConsistency,
		})
		if err != nil {
			t.Fatalf("ListObjects(%s, %s): %v", tc.user, tc.objType, err)
		}
		if res.Truncated {
			t.Fatalf("ListObjects(%s, %s) unexpectedly truncated", tc.user, tc.objType)
		}
		if !reflect.DeepEqual(res.Objects, tc.expected) {
			t.Fatalf("ListObjects(%s, %s) = %v, want %v", tc.user, tc.objType, res.Objects, tc.expected)
		}
	}

	// Truncation when MaxObjects is exceeded.
	trunc, err := authorizer.ListObjects(context.Background(), ListObjectsRequest{
		User:                 "user:alice",
		Relation:             RelationCanView,
		Type:                 TypeEntity,
		AuthorizationModelID: modelID,
		MaxObjects:           1,
	})
	if err != nil {
		t.Fatalf("truncated ListObjects error: %v", err)
	}
	if !trunc.Truncated || len(trunc.Objects) != 0 {
		t.Fatalf("expected Truncated=true with empty slice, got %+v", trunc)
	}

	// Model mismatch fails closed.
	_, err = authorizer.ListObjects(context.Background(), ListObjectsRequest{
		User:                 "user:alice",
		Relation:             RelationCanView,
		Type:                 TypeEntity,
		AuthorizationModelID: "01GAHCE4YVKPQEKZQHT2R89MQW",
	})
	if !errors.Is(err, ErrModelMismatch) {
		t.Fatalf("model mismatch err = %v, want %v", err, ErrModelMismatch)
	}
}

func TestOpenFGAAuthorizerListObjectsStreamedSuccessAndValidation(t *testing.T) {
	const (
		storeID = "01GXSA8YR785C4FYS3C0RTG7B1"
		modelID = "01GAHCE4YVKPQEKZQHT2R89MQV"
	)
	t.Setenv(APITokenEnv, "test-openfga-token")

	var gotBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/stores/"+storeID+"/streamed-list-objects" {
			http.NotFound(w, r)
			return
		}
		if err := json.NewDecoder(r.Body).Decode(&gotBody); err != nil {
			t.Errorf("decode body: %v", err)
		}
		w.Header().Set("Content-Type", "application/x-ndjson")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(strings.Join([]string{
			`{"result":{"object":"entity:z"}}`,
			`{"result":{"object":"entity:a"}}`,
			`{"result":{"object":"entity:z"}}`,
		}, "\n") + "\n"))
	}))
	defer srv.Close()

	client, err := NewOpenFGA(OpenFGAConfig{
		Endpoint:             srv.URL,
		StoreID:              storeID,
		AuthorizationModelID: modelID,
		Timeout:              2 * time.Second,
		Consistency:          ConsistencyHigherConsistency,
	})
	if err != nil {
		t.Fatalf("NewOpenFGA: %v", err)
	}

	res, err := client.ListObjects(context.Background(), ListObjectsRequest{
		User:                 "user:alice",
		Relation:             RelationCanView,
		Type:                 TypeEntity,
		AuthorizationModelID: modelID,
		Consistency:          ConsistencyHigherConsistency,
	})
	if err != nil {
		t.Fatalf("ListObjects: %v", err)
	}
	want := []string{"entity:a", "entity:z"}
	if res.Truncated || !reflect.DeepEqual(res.Objects, want) {
		t.Fatalf("ListObjects = %+v, want objects=%v truncated=false", res, want)
	}
	if gotBody["authorization_model_id"] != modelID || gotBody["consistency"] != "HIGHER_CONSISTENCY" ||
		gotBody["type"] != TypeEntity || gotBody["relation"] != RelationCanView || gotBody["user"] != "user:alice" {
		t.Fatalf("unexpected wire request body: %+v", gotBody)
	}
}

func TestOpenFGAAuthorizerListObjectsTruncationAndFailureModes(t *testing.T) {
	const (
		storeID = "01GXSA8YR785C4FYS3C0RTG7B1"
		modelID = "01GAHCE4YVKPQEKZQHT2R89MQV"
	)
	t.Setenv(APITokenEnv, "test-openfga-token")

	t.Run("truncates cleanly at MaxObjects", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/x-ndjson")
			_, _ = w.Write([]byte(`{"result":{"object":"entity:1"}}` + "\n" + `{"result":{"object":"entity:2"}}` + "\n" + `{"result":{"object":"entity:3"}}` + "\n"))
		}))
		defer srv.Close()
		client, err := NewOpenFGA(OpenFGAConfig{
			Endpoint: srv.URL, StoreID: storeID, AuthorizationModelID: modelID, Timeout: 2 * time.Second,
		})
		if err != nil {
			t.Fatal(err)
		}
		res, err := client.ListObjects(context.Background(), ListObjectsRequest{
			User: "user:alice", Relation: RelationCanView, Type: TypeEntity, AuthorizationModelID: modelID, MaxObjects: 2,
		})
		if err != nil {
			t.Fatalf("expected truncated nil error, got %v", err)
		}
		if !res.Truncated || len(res.Objects) != 0 {
			t.Fatalf("got %+v, want Truncated=true", res)
		}
	})

	t.Run("rejects wrong object type fail-closed", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/x-ndjson")
			_, _ = w.Write([]byte(`{"result":{"object":"document:wrong-type"}}` + "\n"))
		}))
		defer srv.Close()
		client, err := NewOpenFGA(OpenFGAConfig{
			Endpoint: srv.URL, StoreID: storeID, AuthorizationModelID: modelID, Timeout: 2 * time.Second,
		})
		if err != nil {
			t.Fatal(err)
		}
		_, err = client.ListObjects(context.Background(), ListObjectsRequest{
			User: "user:alice", Relation: RelationCanView, Type: TypeEntity, AuthorizationModelID: modelID,
		})
		if !errors.Is(err, ErrMalformedResponse) {
			t.Fatalf("wrong type err = %v, want %v", err, ErrMalformedResponse)
		}
	})

	t.Run("fails closed on mid-stream error", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/x-ndjson")
			_, _ = w.Write([]byte(`{"result":{"object":"entity:1"}}` + "\n" + `{"error":{"code":13,"message":"backend exploded"}}` + "\n"))
		}))
		defer srv.Close()
		client, err := NewOpenFGA(OpenFGAConfig{
			Endpoint: srv.URL, StoreID: storeID, AuthorizationModelID: modelID, Timeout: 2 * time.Second,
		})
		if err != nil {
			t.Fatal(err)
		}
		_, err = client.ListObjects(context.Background(), ListObjectsRequest{
			User: "user:alice", Relation: RelationCanView, Type: TypeEntity, AuthorizationModelID: modelID,
		})
		if !errors.Is(err, ErrUnavailable) {
			t.Fatalf("mid-stream error = %v, want %v", err, ErrUnavailable)
		}
	})

	t.Run("maps 404 and 501 to ErrUnsupported while 503 stays ErrUnavailable", func(t *testing.T) {
		for _, tc := range []struct {
			status  int
			wantErr error
		}{
			{http.StatusNotFound, ErrUnsupported},
			{http.StatusNotImplemented, ErrUnsupported},
			{http.StatusServiceUnavailable, ErrUnavailable},
		} {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(`{"code":"error","message":"status test"}`))
			}))
			client, err := NewOpenFGA(OpenFGAConfig{
				Endpoint: srv.URL, StoreID: storeID, AuthorizationModelID: modelID, Timeout: 2 * time.Second,
			})
			if err != nil {
				srv.Close()
				t.Fatal(err)
			}
			_, err = client.ListObjects(context.Background(), ListObjectsRequest{
				User: "user:alice", Relation: RelationCanView, Type: TypeEntity, AuthorizationModelID: modelID,
			})
			srv.Close()
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("HTTP %d -> err = %v, want %v", tc.status, err, tc.wantErr)
			}
		}
	})

	t.Run("timeout maps to ErrTimeout", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-time.After(500 * time.Millisecond):
			case <-r.Context().Done():
			}
		}))
		defer srv.Close()
		client, err := NewOpenFGA(OpenFGAConfig{
			Endpoint: srv.URL, StoreID: storeID, AuthorizationModelID: modelID, Timeout: 40 * time.Millisecond,
		})
		if err != nil {
			t.Fatal(err)
		}
		_, err = client.ListObjects(context.Background(), ListObjectsRequest{
			User: "user:alice", Relation: RelationCanView, Type: TypeEntity, AuthorizationModelID: modelID,
		})
		if !errors.Is(err, ErrTimeout) {
			t.Fatalf("timeout err = %v, want %v", err, ErrTimeout)
		}
	})
}

func TestLocalAuthorizerListObjectsDelegatedManagerRelations(t *testing.T) {
	const modelID = "01GAHCE4YVKPQEKZQHT2R89MQV"
	tuples := []Tuple{
		{User: "user:root", Relation: RelationAdmin, Object: "organization:acme"},
		{User: "user:lead", Relation: RelationMember, Object: "organization:acme"},
		{User: "user:lead", Relation: RelationManager, Object: "group:eng"},
		{User: "organization:acme", Relation: RelationOrganization, Object: "knowledge_base:kb1"},
		{User: "organization:acme", Relation: RelationOrganization, Object: "folder:kb1/eng"},
		{User: "knowledge_base:kb1", Relation: RelationParent, Object: "folder:kb1/eng"},
		{User: "user:lead", Relation: RelationManager, Object: "folder:kb1/eng"},
		{User: "organization:acme", Relation: RelationOrganization, Object: "folder_d2:kb1/eng/secret"},
		{User: "folder:kb1/eng", Relation: RelationParent, Object: "folder_d2:kb1/eng/secret"},
		{User: "user:*", Relation: RelationRestricted, Object: "folder_d2:kb1/eng/secret"},
		{User: "organization:acme", Relation: RelationOrganization, Object: "folder:kb1/hr"},
		{User: "knowledge_base:kb1", Relation: RelationParent, Object: "folder:kb1/hr"},
		{User: "organization:acme", Relation: RelationOrganization, Object: "document:eng-secret"},
		{User: "folder_d2:kb1/eng/secret", Relation: RelationParent, Object: "document:eng-secret"},
		{User: "organization:acme", Relation: RelationOrganization, Object: "document:hr-policy"},
		{User: "folder:kb1/hr", Relation: RelationParent, Object: "document:hr-policy"},
	}

	authorizer, err := NewLocalAuthorizer(modelID, tuples)
	if err != nil {
		t.Fatalf("NewLocalAuthorizer: %v", err)
	}

	cases := []struct {
		user     string
		relation string
		objType  string
		want     []string
	}{
		{"user:root", RelationCanManage, TypeOrganization, []string{"organization:acme"}},
		{"user:root", RelationCanManage, TypeKnowledgeBase, []string{"knowledge_base:kb1"}},
		{"user:root", RelationCanManage, TypeDocument, []string{"document:eng-secret", "document:hr-policy"}},
		{"user:lead", RelationCanManage, TypeGroup, []string{"group:eng"}},
		{"user:lead", RelationCanManage, TypeKnowledgeBase, []string{}},
		{"user:lead", RelationCanManage, TypeFolder, []string{"folder:kb1/eng"}},
		{"user:lead", RelationCanManage, TypeFolderD2, []string{"folder_d2:kb1/eng/secret"}},
		{"user:lead", RelationCanManage, TypeDocument, []string{"document:eng-secret"}},
		{"user:lead", RelationCanEdit, TypeDocument, []string{"document:eng-secret"}},
		{"user:lead", RelationCanView, TypeDocument, []string{"document:eng-secret"}},
	}
	for _, tc := range cases {
		res, err := authorizer.ListObjects(context.Background(), ListObjectsRequest{
			User:                 tc.user,
			Relation:             tc.relation,
			Type:                 tc.objType,
			AuthorizationModelID: modelID,
			Consistency:          ConsistencyHigherConsistency,
		})
		if err != nil {
			t.Fatalf("ListObjects(%s, %s, %s): %v", tc.user, tc.relation, tc.objType, err)
		}
		if !reflect.DeepEqual(res.Objects, tc.want) {
			t.Fatalf("ListObjects(%s, %s, %s) = %v, want %v", tc.user, tc.relation, tc.objType, res.Objects, tc.want)
		}
	}
}
