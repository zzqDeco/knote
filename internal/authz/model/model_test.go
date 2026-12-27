package model_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"sort"
	"strings"
	"testing"

	openfga "github.com/openfga/go-sdk"
	"gopkg.in/yaml.v3"

	"github.com/zzqDeco/knote/internal/authz"
	"github.com/zzqDeco/knote/internal/authz/model"
)

const testModelID = "01GAHCE4YVKPQEKZQHT2R89MQV"

type modelTestSuite struct {
	ModelFile string          `yaml:"model_file"`
	Tests     []modelTestCase `yaml:"tests"`
}

type modelTestCase struct {
	Name   string        `yaml:"name"`
	Tuples []authz.Tuple `yaml:"tuples"`
	Check  []modelCheck  `yaml:"check"`
}

type modelCheck struct {
	User       string          `yaml:"user"`
	Object     string          `yaml:"object"`
	Assertions map[string]bool `yaml:"assertions"`
}

func TestAuthorizationModelTruthTable(t *testing.T) {
	data, err := os.ReadFile("authorization.fga.yaml")
	if err != nil {
		t.Fatalf("read model tests: %v", err)
	}
	var suite modelTestSuite
	if err := yaml.Unmarshal(data, &suite); err != nil {
		t.Fatalf("parse model tests: %v", err)
	}
	source, err := os.ReadFile(suite.ModelFile)
	if err != nil {
		t.Fatalf("read referenced model: %v", err)
	}
	if string(source) != model.AuthorizationModel {
		t.Fatal("embedded authorization model differs from the tested model file")
	}

	required := map[string]bool{
		"cross-tenant-direct-share":                                    false,
		"group-membership-add":                                         false,
		"group-membership-remove":                                      false,
		"inherited-read-and-edit":                                      false,
		"restricted-child-blocks-only-inheritance":                     false,
		"direct-share":                                                 false,
		"direct-share-revoke":                                          false,
		"entity-claim-policy-oracle":                                   false,
		"org-admin-global-manage-and-implicit-membership":              false,
		"delegated-folder-manager-subtree-autonomy":                    false,
		"restricted-folder-blocks-editor-but-preserves-parent-manager": false,
		"group-manager-delegation":                                     false,
	}
	for _, testCase := range suite.Tests {
		testCase := testCase
		t.Run(testCase.Name, func(t *testing.T) {
			required[testCase.Name] = true
			if err := authz.ValidateTuples(testCase.Tuples); err != nil {
				t.Fatalf("OpenFGA tuple snapshot preflight: %v", err)
			}
			authorizer, err := authz.NewLocalAuthorizer(testModelID, testCase.Tuples)
			if err != nil {
				t.Fatalf("create local authorizer: %v", err)
			}
			for _, check := range testCase.Check {
				relations := make([]string, 0, len(check.Assertions))
				for relation := range check.Assertions {
					relations = append(relations, relation)
				}
				sort.Strings(relations)
				for _, relation := range relations {
					decision, err := authorizer.Check(context.Background(), authz.CheckRequest{
						User:                 check.User,
						Relation:             relation,
						Object:               check.Object,
						AuthorizationModelID: testModelID,
						Consistency:          authz.ConsistencyHigherConsistency,
					})
					if err != nil {
						t.Fatalf("check %s %s on %s: %v", check.User, relation, check.Object, err)
					}
					if decision.Allowed != check.Assertions[relation] {
						t.Fatalf("check %s %s on %s: got %t, want %t", check.User, relation, check.Object, decision.Allowed, check.Assertions[relation])
					}
				}
			}
		})
	}
	for name, covered := range required {
		if !covered {
			t.Errorf("required model scenario %q is missing", name)
		}
	}
}

func TestOpenFGATupleSnapshotPreflightRejectsDuplicateClaimBindings(t *testing.T) {
	tests := []struct {
		name      string
		relation  string
		duplicate string
	}{
		{name: "source", relation: authz.RelationSourceDocument, duplicate: "document:stale"},
		{name: "subject", relation: authz.RelationSubject, duplicate: "entity:stale-subject"},
		{name: "object", relation: authz.RelationObject, duplicate: "entity:stale-object"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			tuples := []authz.Tuple{
				{User: "organization:acme", Relation: authz.RelationOrganization, Object: "claim:edge"},
				{User: "document:current", Relation: authz.RelationSourceDocument, Object: "claim:edge"},
				{User: "entity:subject", Relation: authz.RelationSubject, Object: "claim:edge"},
				{User: "entity:object", Relation: authz.RelationObject, Object: "claim:edge"},
				{User: test.duplicate, Relation: test.relation, Object: "claim:edge"},
			}
			if err := authz.ValidateTuples(tuples); !errors.Is(err, authz.ErrInvalidRequest) {
				t.Fatalf("preflight error = %v, want %v", err, authz.ErrInvalidRequest)
			}
		})
	}
}

func TestEmbeddedAuthorizationModelJSONParity(t *testing.T) {
	if len(model.AuthorizationModelJSON) == 0 {
		t.Fatal("embedded AuthorizationModelJSON is empty")
	}
	var req openfga.WriteAuthorizationModelRequest
	if err := json.Unmarshal(model.AuthorizationModelJSON, &req); err != nil {
		t.Fatalf("unmarshal AuthorizationModelJSON into WriteAuthorizationModelRequest: %v", err)
	}
	if req.SchemaVersion != "1.1" {
		t.Fatalf("schema_version = %q, want 1.1", req.SchemaVersion)
	}

	jsonTypes := make(map[string]map[string]struct{}, len(req.TypeDefinitions))
	for _, td := range req.TypeDefinitions {
		rels := make(map[string]struct{})
		if td.Relations != nil {
			for rel := range *td.Relations {
				rels[rel] = struct{}{}
			}
		}
		jsonTypes[td.Type] = rels
	}

	dslTypes := make(map[string]map[string]struct{})
	currentType := ""
	for _, rawLine := range strings.Split(model.AuthorizationModel, "\n") {
		line := strings.TrimSpace(rawLine)
		if strings.HasPrefix(line, "type ") {
			currentType = strings.TrimSpace(strings.TrimPrefix(line, "type "))
			dslTypes[currentType] = make(map[string]struct{})
			continue
		}
		if currentType != "" && strings.HasPrefix(line, "define ") {
			rest := strings.TrimPrefix(line, "define ")
			if idx := strings.IndexByte(rest, ':'); idx > 0 {
				rel := strings.TrimSpace(rest[:idx])
				dslTypes[currentType][rel] = struct{}{}
			}
		}
	}

	if len(jsonTypes) != len(dslTypes) {
		t.Fatalf("type count mismatch: json=%d dsl=%d", len(jsonTypes), len(dslTypes))
	}
	for typeName, dslRels := range dslTypes {
		jsonRels, ok := jsonTypes[typeName]
		if !ok {
			t.Fatalf("type %q missing from AuthorizationModelJSON", typeName)
		}
		if len(jsonRels) != len(dslRels) {
			t.Fatalf("type %q relation count mismatch: json=%d dsl=%d", typeName, len(jsonRels), len(dslRels))
		}
		for rel := range dslRels {
			if _, ok := jsonRels[rel]; !ok {
				t.Fatalf("type %q relation %q missing from AuthorizationModelJSON", typeName, rel)
			}
		}
	}
}
