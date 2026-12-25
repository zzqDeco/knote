package repository

import (
	"context"
	"os/exec"
	"strings"
	"testing"
)

func TestInterfaceCompileContracts(t *testing.T) {
	var _ Workspace = noopWorkspace{}
	var _ Versions = noopVersions{}
}

func TestRepositoryPackageImportBoundary(t *testing.T) {
	out, err := exec.Command("go", "list", "-f", "{{join .Imports \"\\n\"}}", ".").Output()
	if err != nil {
		t.Fatalf("go list repository imports: %v", err)
	}
	for _, forbidden := range []string{
		"/internal/agent",
		"/internal/knowledge",
		"/internal/repository/local",
	} {
		if strings.Contains(string(out), forbidden) {
			t.Fatalf("repository imports forbidden package %s:\n%s", forbidden, out)
		}
	}
}

type noopWorkspace struct{}

func (noopWorkspace) Config(context.Context) (Config, error)             { return Config{}, nil }
func (noopWorkspace) ListSources(context.Context) ([]Source, error)      { return nil, nil }
func (noopWorkspace) ReadSource(context.Context, string) ([]byte, error) { return nil, nil }

type noopVersions struct{}

func (noopVersions) Status(context.Context) (Status, error) { return Status{}, nil }
