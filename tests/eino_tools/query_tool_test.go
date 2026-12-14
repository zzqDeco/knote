package einotoolstest

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	einotools "github.com/zzqDeco/knote/internal/eino/tools"
	"github.com/zzqDeco/knote/internal/knowledge/authorized/fixture"
	"github.com/zzqDeco/knote/internal/knowledge/versioned"
	"github.com/zzqDeco/knote/internal/protocol"
	"github.com/zzqDeco/knote/internal/repository/local"
)

func TestQueryToolUsesNativeArtifacts(t *testing.T) {
	ctx := context.Background()
	workspace := t.TempDir()
	if err := os.MkdirAll(filepath.Join(workspace, "sources"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workspace, "sources", "intro.md"), []byte("# Intro\n\nknote is pure Go.\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	repo := local.New(workspace)
	svc := versioned.New(versioned.Options{
		Workspace: workspace,
		Repo:      repo,
		Versions:  repo,
		Mode:      versioned.ModeNative,
	})
	if _, err := svc.Build(ctx); err != nil {
		t.Fatal(err)
	}

	out, err := einotools.ByName(svc)[einotools.NameQuery].InvokableRun(ctx, `{"question":"what is this knowledge base?"}`)
	if err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		Answer       string `json:"answer"`
		Mode         string `json:"mode"`
		AdapterError string `json:"adapter_error"`
	}
	if err := json.Unmarshal([]byte(out), &decoded); err != nil {
		t.Fatalf("query tool returned invalid JSON %q: %v", out, err)
	}
	if decoded.Mode != string(versioned.ModeNative) || !strings.Contains(decoded.Answer, "Built 1 documents and 1 chunks.") || decoded.AdapterError != "" {
		t.Fatalf("query tool did not return native summary answer: %+v", decoded)
	}
}

func TestPermissionedQueryToolIsolatesFakeEvidenceByPrincipal(t *testing.T) {
	workspace := t.TempDir()
	permissioned, err := fixture.New(fixture.NewFakeBackend())
	if err != nil {
		t.Fatal(err)
	}
	query := func(ctx context.Context, request protocol.QueryRequest) (einotools.PermissionedQueryResult, error) {
		result, err := permissioned.Query(ctx, request)
		if err != nil {
			return einotools.PermissionedQueryResult{}, err
		}
		return einotools.PermissionedQueryResult{
			Answer: result.Generation.Answer, Mode: result.Generation.Mode, EvidencePackage: result.Evidence,
		}, nil
	}
	legacy := versioned.New(versioned.Options{Workspace: workspace, Mode: versioned.ModeNative})
	tool := einotools.ByNameWithOptions(einotools.Options{Service: legacy, PermissionedQuery: query})[einotools.NameQuery]

	for _, test := range []struct {
		principal string
		wantItems int
	}{
		{principal: fixture.Alice, wantItems: 2},
		{principal: fixture.Bob, wantItems: 1},
	} {
		authorization := fixture.Authorization(test.principal, "session-"+test.principal)
		ctx, err := protocol.WithAuthorizationContext(context.Background(), authorization)
		if err != nil {
			t.Fatal(err)
		}
		out, err := tool.InvokableRun(ctx, `{"question":"what is knote?"}`)
		if err != nil {
			t.Fatalf("%s query failed: %v", test.principal, err)
		}
		if strings.Contains(out, "DENIED CANARY") {
			t.Fatalf("%s result leaked denied canary: %s", test.principal, out)
		}
		var decoded struct {
			EvidencePackage protocol.EvidencePackage `json:"evidence_package"`
		}
		if err := json.Unmarshal([]byte(out), &decoded); err != nil {
			t.Fatalf("decode %s query result: %v", test.principal, err)
		}
		if got := len(decoded.EvidencePackage.Items); got != test.wantItems {
			t.Fatalf("%s evidence items = %d, want %d", test.principal, got, test.wantItems)
		}
		if err := decoded.EvidencePackage.ValidateFor(authorization); err != nil {
			t.Fatalf("%s evidence package is invalid: %v", test.principal, err)
		}
	}
}
