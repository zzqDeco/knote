package authz_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	openfga "github.com/openfga/go-sdk"

	"github.com/zzqDeco/knote/internal/authz"
	"github.com/zzqDeco/knote/internal/authz/model"
)

type mockBootstrapFGAServer struct {
	mu                sync.Mutex
	stores            []openfga.Store
	modelsByID        map[string][]openfga.AuthorizationModel
	tuplesByID        map[string][]authz.Tuple
	hydrateResponses  bool
	createCalls       int
	writeModCall      int
}

func newMockBootstrapFGAServer(t *testing.T) (*mockBootstrapFGAServer, *httptest.Server) {
	t.Helper()
	m := &mockBootstrapFGAServer{
		modelsByID: make(map[string][]openfga.AuthorizationModel),
		tuplesByID: make(map[string][]authz.Tuple),
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		m.mu.Lock()
		defer m.mu.Unlock()

		path := r.URL.Path
		switch {
		case path == "/stores" && r.Method == http.MethodGet:
			nameFilter := r.URL.Query().Get("name")
			var out []openfga.Store
			for _, st := range m.stores {
				if nameFilter == "" || st.Name == nameFilter {
					out = append(out, st)
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"stores":             out,
				"continuation_token": "",
			})
		case path == "/stores" && r.Method == http.MethodPost:
			var body struct {
				Name string `json:"name"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			m.createCalls++
			id := "01J0000000000000000000000" + string(rune('A'+m.createCalls-1))
			now := time.Now().UTC()
			st := openfga.Store{Id: id, Name: body.Name, CreatedAt: now, UpdatedAt: now}
			m.stores = append(m.stores, st)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(st)
		case strings.HasPrefix(path, "/stores/") && strings.HasSuffix(path, "/authorization-models") && r.Method == http.MethodGet:
			storeID := strings.TrimSuffix(strings.TrimPrefix(path, "/stores/"), "/authorization-models")
			models := m.modelsByID[storeID]
			// OpenFGA returns newest model first.
			rev := make([]any, 0, len(models))
			for i := len(models) - 1; i >= 0; i-- {
				if m.hydrateResponses {
					rev = append(rev, hydrateOpenFGAModelResponse(t, models[i]))
				} else {
					rev = append(rev, models[i])
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"authorization_models": rev,
				"continuation_token":   "",
			})
		case strings.HasPrefix(path, "/stores/") && strings.HasSuffix(path, "/authorization-models") && r.Method == http.MethodPost:
			storeID := strings.TrimSuffix(strings.TrimPrefix(path, "/stores/"), "/authorization-models")
			var req openfga.WriteAuthorizationModelRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			m.writeModCall++
			modID := "01M0000000000000000000000" + string(rune('A'+m.writeModCall-1))
			m.modelsByID[storeID] = append(m.modelsByID[storeID], openfga.AuthorizationModel{
				Id:              modID,
				SchemaVersion:   req.SchemaVersion,
				TypeDefinitions: req.TypeDefinitions,
				Conditions:      req.Conditions,
			})
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"authorization_model_id": modID})
		case strings.HasPrefix(path, "/stores/") && strings.HasSuffix(path, "/read") && r.Method == http.MethodPost:
			storeID := strings.TrimSuffix(strings.TrimPrefix(path, "/stores/"), "/read")
			var req struct {
				TupleKey *struct {
					User     string `json:"user"`
					Relation string `json:"relation"`
					Object   string `json:"object"`
				} `json:"tuple_key"`
				PageSize          int    `json:"page_size"`
				ContinuationToken string `json:"continuation_token"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			var filtered []authz.Tuple
			for _, tp := range m.tuplesByID[storeID] {
				if req.TupleKey != nil {
					if req.TupleKey.User != "" && tp.User != req.TupleKey.User {
						continue
					}
					if req.TupleKey.Relation != "" && tp.Relation != req.TupleKey.Relation {
						continue
					}
					if req.TupleKey.Object != "" && tp.Object != req.TupleKey.Object {
						continue
					}
				}
				filtered = append(filtered, tp)
			}
			start := 0
			if req.ContinuationToken == "page2" {
				start = 1
			}
			end := len(filtered)
			nextTok := ""
			if start == 0 && len(filtered) > 1 {
				end = 1
				nextTok = "page2"
			}
			out := make([]map[string]any, 0, end-start)
			for _, tp := range filtered[start:end] {
				out = append(out, map[string]any{
					"key": map[string]any{
						"user":     tp.User,
						"relation": tp.Relation,
						"object":   tp.Object,
					},
					"timestamp": time.Now().UTC().Format(time.RFC3339),
				})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"tuples":             out,
				"continuation_token": nextTok,
			})
		default:
			http.Error(w, "not found", http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return m, srv
}

func TestBootstrapOpenFGAIdempotentCreateReuseAndUpgrade(t *testing.T) {
	mock, srv := newMockBootstrapFGAServer(t)
	ctx := context.Background()

	// 1. Fresh server creates store + writes embedded model.
	res1, err := authz.BootstrapOpenFGA(ctx, authz.OpenFGABootstrapOptions{
		Endpoint:  srv.URL,
		APIToken:  "dev-token",
		StoreName: "knote-acme-kb",
		Timeout:   3 * time.Second,
	})
	if err != nil {
		t.Fatalf("first bootstrap failed: %v", err)
	}
	if !res1.StoreCreated || !res1.ModelCreated {
		t.Fatalf("expected StoreCreated=true ModelCreated=true, got %+v", res1)
	}

	// 2. Restart with identical embedded model reuses existing store and model without creating duplicates.
	res2, err := authz.BootstrapOpenFGA(ctx, authz.OpenFGABootstrapOptions{
		Endpoint:  srv.URL,
		APIToken:  "dev-token",
		StoreName: "knote-acme-kb",
		Timeout:   3 * time.Second,
	})
	if err != nil {
		t.Fatalf("second bootstrap failed: %v", err)
	}
	if res2.StoreCreated || res2.ModelCreated {
		t.Fatalf("expected idempotent reuse, got %+v", res2)
	}
	if res2.Config.StoreID != res1.Config.StoreID || res2.Config.AuthorizationModelID != res1.Config.AuthorizationModelID {
		t.Fatalf("reused IDs mismatch: got %+v want %+v", res2.Config, res1.Config)
	}

	// 3. Model upgrade (different model JSON) reuses store and writes a new model ID.
	upgradedModel := []byte(`{"schema_version":"1.1","type_definitions":[{"type":"user"}]}`)
	res3, err := authz.BootstrapOpenFGA(ctx, authz.OpenFGABootstrapOptions{
		Endpoint:  srv.URL,
		APIToken:  "dev-token",
		StoreName: "knote-acme-kb",
		ModelJSON: upgradedModel,
		Timeout:   3 * time.Second,
	})
	if err != nil {
		t.Fatalf("upgrade bootstrap failed: %v", err)
	}
	if res3.StoreCreated || !res3.ModelCreated {
		t.Fatalf("expected StoreCreated=false ModelCreated=true on upgrade, got %+v", res3)
	}
	if res3.Config.StoreID != res1.Config.StoreID || res3.Config.AuthorizationModelID == res1.Config.AuthorizationModelID {
		t.Fatalf("expected same store and new model id: got %+v old %+v", res3.Config, res1.Config)
	}
	if mock.createCalls != 1 || mock.writeModCall != 2 {
		t.Fatalf("createCalls=%d writeModCall=%d, want 1 and 2", mock.createCalls, mock.writeModCall)
	}

	// 4. Explicit StoreID + ModelID takes fast path without calling server.
	res4, err := authz.BootstrapOpenFGA(ctx, authz.OpenFGABootstrapOptions{
		Endpoint:             "http://127.0.0.1:1",
		APIToken:             "dev-token",
		StoreID:              res1.Config.StoreID,
		AuthorizationModelID: res1.Config.AuthorizationModelID,
		ModelJSON:            model.AuthorizationModelJSON,
		Timeout:              3 * time.Second,
	})
	if err != nil {
		t.Fatalf("explicit fast path failed: %v", err)
	}
	if res4.StoreCreated || res4.ModelCreated {
		t.Fatalf("fast path should not create resources: %+v", res4)
	}
}

func TestOpenFGAReadTuplesPaginationAndFilter(t *testing.T) {
	mock, srv := newMockBootstrapFGAServer(t)
	t.Setenv(authz.APITokenEnv, "dev-token")

	res, err := authz.BootstrapOpenFGA(context.Background(), authz.OpenFGABootstrapOptions{
		Endpoint:  srv.URL,
		StoreName: "knote-read-test",
		Timeout:   3 * time.Second,
	})
	if err != nil {
		t.Fatalf("bootstrap: %v", err)
	}

	t1 := authz.Tuple{User: "organization:acme", Relation: authz.RelationOrganization, Object: "knowledge_base:kb1"}
	t2 := authz.Tuple{User: "user:alice", Relation: authz.RelationAdmin, Object: "organization:acme"}
	mock.mu.Lock()
	mock.tuplesByID[res.Config.StoreID] = []authz.Tuple{t2, t1}
	mock.mu.Unlock()

	authorizer, err := authz.NewOpenFGA(res.Config)
	if err != nil {
		t.Fatalf("NewOpenFGA: %v", err)
	}
	all, err := authorizer.ReadTuples(context.Background(), res.Config.StoreID, authz.Tuple{})
	if err != nil {
		t.Fatalf("ReadTuples all: %v", err)
	}
	if len(all) != 2 || all[0] != t1 || all[1] != t2 {
		t.Fatalf("ReadTuples all = %+v, want [%+v %+v]", all, t1, t2)
	}

	filtered, err := authorizer.ReadTuples(context.Background(), res.Config.StoreID, t1)
	if err != nil {
		t.Fatalf("ReadTuples filtered: %v", err)
	}
	if len(filtered) != 1 || filtered[0] != t1 {
		t.Fatalf("ReadTuples filtered = %+v, want [%+v]", filtered, t1)
	}
}

// hydrateOpenFGAModelResponse mimics OpenFGA v1.15.1 protobuf-hydrated JSON
// responses that emit explicit empty/zero default fields omitted by
// `fga model transform`.
func hydrateOpenFGAModelResponse(t *testing.T, mod openfga.AuthorizationModel) map[string]any {
	t.Helper()
	raw, err := json.Marshal(mod)
	if err != nil {
		t.Fatalf("marshal authorization model: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal authorization model: %v", err)
	}
	if _, ok := doc["conditions"]; !ok {
		doc["conditions"] = map[string]any{}
	}
	if typeDefs, ok := doc["type_definitions"].([]any); ok {
		for _, tdAny := range typeDefs {
			td, ok := tdAny.(map[string]any)
			if !ok {
				continue
			}
			if _, ok := td["relations"]; !ok {
				td["relations"] = map[string]any{}
			}
			if mdAny, ok := td["metadata"]; !ok || mdAny == nil {
				td["metadata"] = nil
			} else if md, ok := mdAny.(map[string]any); ok {
				if _, ok := md["module"]; !ok {
					md["module"] = ""
				}
				if _, ok := md["source_info"]; !ok {
					md["source_info"] = nil
				}
				if rels, ok := md["relations"].(map[string]any); ok {
					for relName, relMDAny := range rels {
						relMD, ok := relMDAny.(map[string]any)
						if !ok {
							continue
						}
						if _, ok := relMD["module"]; !ok {
							relMD["module"] = ""
						}
						if _, ok := relMD["source_info"]; !ok {
							relMD["source_info"] = nil
						}
						if refsAny, ok := relMD["directly_related_user_types"]; !ok || refsAny == nil {
							relMD["directly_related_user_types"] = []any{}
						} else if refs, ok := refsAny.([]any); ok {
							for _, refAny := range refs {
								if ref, ok := refAny.(map[string]any); ok {
									if _, ok := ref["condition"]; !ok {
										ref["condition"] = ""
									}
								}
							}
						}
						rels[relName] = relMD
					}
				}
			}
			if rels, ok := td["relations"].(map[string]any); ok {
				hydrateOpenFGAUsersets(rels)
			}
		}
	}
	return doc
}

func hydrateOpenFGAUsersets(v any) {
	switch val := v.(type) {
	case map[string]any:
		if cu, ok := val["computedUserset"].(map[string]any); ok {
			if _, ok := cu["object"]; !ok {
				cu["object"] = ""
			}
		}
		if ttu, ok := val["tupleToUserset"].(map[string]any); ok {
			if ts, ok := ttu["tupleset"].(map[string]any); ok {
				if _, ok := ts["object"]; !ok {
					ts["object"] = ""
				}
			}
		}
		for _, child := range val {
			hydrateOpenFGAUsersets(child)
		}
	case []any:
		for _, child := range val {
			hydrateOpenFGAUsersets(child)
		}
	}
}

func TestBootstrapOpenFGAReusesServerHydratedModel(t *testing.T) {
	mock, srv := newMockBootstrapFGAServer(t)
	mock.hydrateResponses = true
	ctx := context.Background()

	// 1. Fresh server creates store + writes embedded model.
	res1, err := authz.BootstrapOpenFGA(ctx, authz.OpenFGABootstrapOptions{
		Endpoint:  srv.URL,
		APIToken:  "dev-token",
		StoreName: "knote-hydrated-test",
		Timeout:   3 * time.Second,
	})
	if err != nil {
		t.Fatalf("first bootstrap failed: %v", err)
	}
	if !res1.StoreCreated || !res1.ModelCreated {
		t.Fatalf("expected StoreCreated=true ModelCreated=true, got %+v", res1)
	}

	// 2. Restart against OpenFGA v1.15.1-hydrated JSON reuses the exact same store & model.
	res2, err := authz.BootstrapOpenFGA(ctx, authz.OpenFGABootstrapOptions{
		Endpoint:  srv.URL,
		APIToken:  "dev-token",
		StoreName: "knote-hydrated-test",
		Timeout:   3 * time.Second,
	})
	if err != nil {
		t.Fatalf("second bootstrap failed: %v", err)
	}
	if res2.StoreCreated || res2.ModelCreated {
		t.Fatalf("expected idempotent reuse of hydrated model, got %+v", res2)
	}
	if res2.Config.StoreID != res1.Config.StoreID || res2.Config.AuthorizationModelID != res1.Config.AuthorizationModelID {
		t.Fatalf("reused IDs mismatch: got %+v want %+v", res2.Config, res1.Config)
	}
	if mock.writeModCall != 1 {
		t.Fatalf("writeModCall=%d, want 1", mock.writeModCall)
	}

	// 3. Removing "wildcard":{} from restricted must still be detected as drift (no false-positive reuse).
	noWildcard := strings.Replace(
		string(model.AuthorizationModelJSON),
		`{"type":"user","wildcard":{}}`,
		`{"type":"user"}`,
		1,
	)
	if noWildcard == string(model.AuthorizationModelJSON) {
		t.Fatal("failed to construct no-wildcard model mutation")
	}
	res3, err := authz.BootstrapOpenFGA(ctx, authz.OpenFGABootstrapOptions{
		Endpoint:  srv.URL,
		APIToken:  "dev-token",
		StoreName: "knote-hydrated-test",
		ModelJSON: []byte(noWildcard),
		Timeout:   3 * time.Second,
	})
	if err != nil {
		t.Fatalf("wildcard mutation bootstrap failed: %v", err)
	}
	if res3.StoreCreated || !res3.ModelCreated {
		t.Fatalf("expected ModelCreated=true when wildcard marker removed, got %+v", res3)
	}
	if res3.Config.AuthorizationModelID == res1.Config.AuthorizationModelID {
		t.Fatalf("expected new model id after wildcard mutation, still got %s", res3.Config.AuthorizationModelID)
	}

	// 4. Changing a relation definition ("this":{} -> computedUserset) must also trigger a new model.
	changedRel := strings.Replace(
		noWildcard,
		`"member":{"this":{}}`,
		`"member":{"computedUserset":{"relation":"manager"}}`,
		1,
	)
	if changedRel == noWildcard {
		t.Fatal("failed to construct relation mutation")
	}
	res4, err := authz.BootstrapOpenFGA(ctx, authz.OpenFGABootstrapOptions{
		Endpoint:  srv.URL,
		APIToken:  "dev-token",
		StoreName: "knote-hydrated-test",
		ModelJSON: []byte(changedRel),
		Timeout:   3 * time.Second,
	})
	if err != nil {
		t.Fatalf("relation mutation bootstrap failed: %v", err)
	}
	if res4.StoreCreated || !res4.ModelCreated {
		t.Fatalf("expected ModelCreated=true when relation changed, got %+v", res4)
	}
	if res4.Config.AuthorizationModelID == res3.Config.AuthorizationModelID {
		t.Fatalf("expected new model id after relation mutation, still got %s", res4.Config.AuthorizationModelID)
	}
	if mock.createCalls != 1 || mock.writeModCall != 3 {
		t.Fatalf("createCalls=%d writeModCall=%d, want 1 and 3", mock.createCalls, mock.writeModCall)
	}
}
