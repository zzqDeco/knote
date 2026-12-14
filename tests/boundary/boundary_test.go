package boundarytest

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestDirectAgentPackageRemoved(t *testing.T) {
	if _, err := os.Stat(filepath.Join(repoRoot(), "internal", "agent")); !os.IsNotExist(err) {
		t.Fatalf("internal/agent should not exist in Eino-only runtime, stat err=%v", err)
	}
}

func TestKAGAndAdaptersRemoved(t *testing.T) {
	for _, rel := range []string{
		filepath.Join("internal", "knowledge", "kag"),
		filepath.Join("adapters", "kag"),
		"adapters",
	} {
		if _, err := os.Stat(filepath.Join(repoRoot(), rel)); !os.IsNotExist(err) {
			t.Fatalf("%s must remain removed in pure-Go knote, stat err=%v", rel, err)
		}
	}
}

func TestVersionedKnowledgePackageImportBoundary(t *testing.T) {
	cmd := exec.Command("go", "list", "-f", "{{join .Imports \"\\n\"}}", "./internal/knowledge/versioned")
	cmd.Dir = repoRoot()
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list versioned knowledge imports: %v", err)
	}
	for _, forbidden := range []string{
		"/internal/agent",
		"/internal/runtime",
		"/internal/tui",
		"/internal/repository/" + "local",
	} {
		if strings.Contains(string(out), forbidden) {
			t.Fatalf("versioned knowledge imports forbidden package %s:\n%s", forbidden, out)
		}
	}
}

func TestRuntimePackageImportBoundary(t *testing.T) {
	cmd := exec.Command("go", "list", "-f", "{{join .Imports \"\\n\"}}", "./internal/runtime")
	cmd.Dir = repoRoot()
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list runtime imports: %v", err)
	}
	for _, forbidden := range []string{
		"/internal/agent",
		"/internal/tui",
		"/internal/knowledge/" + "kag",
		"/internal/repository/" + "local",
		"/internal/" + "kag",
	} {
		if strings.Contains(string(out), forbidden) {
			t.Fatalf("runtime imports forbidden package %s:\n%s", forbidden, out)
		}
	}
}

func TestRuntimeEinoPackageImportBoundary(t *testing.T) {
	cmd := exec.Command("go", "list", "-f", "{{join .Imports \"\\n\"}}", "./internal/runtime/eino")
	cmd.Dir = repoRoot()
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list runtime/eino imports: %v", err)
	}
	for _, forbidden := range []string{
		"/internal/tui",
		"/internal/agent",
		"/internal/knowledge/" + "kag",
		"/internal/repository/" + "local",
	} {
		if strings.Contains(string(out), forbidden) {
			t.Fatalf("runtime/eino imports forbidden package %s:\n%s", forbidden, out)
		}
	}
}

func TestTUIPackageImportBoundary(t *testing.T) {
	cmd := exec.Command("go", "list", "-f", "{{join .Imports \"\\n\"}}", "./internal/tui")
	cmd.Dir = repoRoot()
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list tui imports: %v", err)
	}
	for _, forbidden := range []string{
		"/internal/agent",
		"/internal/knowledge",
		"/internal/repository",
	} {
		if strings.Contains(string(out), forbidden) {
			t.Fatalf("tui imports forbidden package %s:\n%s", forbidden, out)
		}
	}
}

func TestHybridKnowledgePackageImportBoundary(t *testing.T) {
	cmd := exec.Command("go", "list", "-f", "{{join .Imports \"\\n\"}}", "./internal/knowledge/hybrid")
	cmd.Dir = repoRoot()
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list hybrid imports: %v", err)
	}
	for _, forbidden := range []string{
		"/internal/tui",
		"/internal/runtime",
		"/internal/knowledge/" + "kag",
		"/internal/repository/" + "local",
	} {
		if strings.Contains(string(out), forbidden) {
			t.Fatalf("hybrid knowledge imports forbidden package %s:\n%s", forbidden, out)
		}
	}
}

func TestGatewayPackageImportBoundary(t *testing.T) {
	cmd := exec.Command("go", "list", "-f", "{{join .Imports \"\\n\"}}", "./internal/gateway")
	cmd.Dir = repoRoot()
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list gateway imports: %v", err)
	}
	for _, forbidden := range []string{
		"/internal/tui",
		"/internal/runtime",
		"/internal/eino",
		"/internal/knowledge/" + "kag",
		"/internal/repository/" + "local",
	} {
		if strings.Contains(string(out), forbidden) {
			t.Fatalf("gateway imports forbidden package %s:\n%s", forbidden, out)
		}
	}
}

func TestAuthorizedKnowledgePackageImportBoundary(t *testing.T) {
	forbidden := []string{
		"/internal/knowledge/" + "kag",
		"/internal/tui",
		"/internal/runtime",
		"/internal/eino",
		"/internal/repository/" + "local",
	}
	for _, pkg := range []string{"./internal/knowledge/authorized", "./internal/knowledge/authorized/fixture"} {
		assertPackageImportsForbid(t, pkg, forbidden)
	}
}

func TestPrimitiveKnowledgePackageImportBoundary(t *testing.T) {
	assertPackageImportsForbid(t, "./internal/knowledge/primitive", []string{
		"/internal/knowledge/" + "kag",
		"/internal/knowledge/" + "hybrid",
		"/internal/knowledge/" + "authorized",
		"/internal/knowledge/" + "versioned",
		"/internal/authz",
		"/internal/gateway",
		"/internal/runtime",
		"/internal/tui",
		"/internal/repository",
	})
}

func assertPackageImportsForbid(t *testing.T, pkg string, forbidden []string) {
	t.Helper()
	cmd := exec.Command("go", "list", "-f", "{{join .Imports \"\\n\"}}", pkg)
	cmd.Dir = repoRoot()
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list %s imports: %v", pkg, err)
	}
	for _, item := range forbidden {
		if strings.Contains(string(out), item) {
			t.Fatalf("%s imports forbidden package %s:\n%s", pkg, item, out)
		}
	}
}

func repoRoot() string {
	return filepath.Clean(filepath.Join("..", ".."))
}
