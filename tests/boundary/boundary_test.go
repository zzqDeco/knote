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
		t.Fatalf("internal/agent should not exist in pure-Go knote, stat err=%v", err)
	}
}

func TestTUIAndEinoRemoved(t *testing.T) {
	for _, rel := range []string{
		filepath.Join("internal", "tui"),
		filepath.Join("internal", "runtime"),
		filepath.Join("internal", "runtime", "eino"),
		filepath.Join("internal", "eino"),
		filepath.Join("tests", "eino_tools"),
	} {
		if _, err := os.Stat(filepath.Join(repoRoot(), rel)); !os.IsNotExist(err) {
			t.Fatalf("%s must remain removed in MCP-first pure-Go knote, stat err=%v", rel, err)
		}
	}

	goModBytes, err := os.ReadFile(filepath.Join(repoRoot(), "go.mod"))
	if err != nil {
		t.Fatalf("read go.mod: %v", err)
	}
	goMod := string(goModBytes)
	for _, forbiddenDep := range []string{
		"github.com/charmbracelet/bubbletea",
		"github.com/charmbracelet/bubbles",
		"github.com/charmbracelet/lipgloss",
		"github.com/cloudwego/eino",
	} {
		if strings.Contains(goMod, forbiddenDep) {
			t.Fatalf("go.mod must not depend on removed TUI/Eino module %s", forbiddenDep)
		}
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

func TestLegacyPrototypeSurfacesRemoved(t *testing.T) {
	for _, rel := range []string{
		filepath.Join("internal", "knowledge", "service.go"),
		filepath.Join("internal", "catalog", "projection_store.go"),
		filepath.Join("internal", "authz", "reconciliation.go"),
		filepath.Join("internal", "protocol", "protected_content.go"),
		filepath.Join("internal", "protocol", "protected_query.go"),
	} {
		if _, err := os.Stat(filepath.Join(repoRoot(), rel)); !os.IsNotExist(err) {
			t.Fatalf("%s must remain removed in pure-Go knote, stat err=%v", rel, err)
		}
	}
}

func TestCatalogPackageIsPureInMemory(t *testing.T) {
	cmd := exec.Command("go", "list", "-f", "{{join .Imports \"\\n\"}}", "./internal/catalog")
	cmd.Dir = repoRoot()
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list catalog imports: %v", err)
	}
	for _, imp := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		imp = strings.TrimSpace(imp)
		if imp == "" {
			continue
		}
		if imp == "os" || imp == "syscall" ||
			strings.HasPrefix(imp, "golang.org/x/sys") ||
			strings.Contains(imp, "/internal/repository") {
			t.Fatalf("internal/catalog must stay pure in-memory; forbidden import %q:\n%s", imp, out)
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

func TestObjectStorePackageImportBoundary(t *testing.T) {
	assertPackageImportsForbid(t, "./internal/objectstore", []string{
		"/internal/gateway",
		"/internal/knowledge",
		"/internal/authz",
		"/internal/catalog",
		"/internal/repository",
		"/internal/tui",
		"/internal/runtime",
		"/internal/eino",
	})
}

func TestMarkdownPackageImportBoundary(t *testing.T) {
	cmd := exec.Command("go", "list", "-f", "{{join .Imports \"\\n\"}}", "./internal/markdown")
	cmd.Dir = repoRoot()
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list markdown imports: %v", err)
	}
	for _, imp := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		imp = strings.TrimSpace(imp)
		if imp == "" {
			continue
		}
		if imp == "os" || imp == "net" || imp == "syscall" ||
			strings.HasPrefix(imp, "golang.org/x/sys") ||
			strings.Contains(imp, "/internal/gateway") ||
			strings.Contains(imp, "/internal/authz") ||
			strings.Contains(imp, "/internal/catalog") ||
			strings.Contains(imp, "/internal/repository") ||
			strings.Contains(imp, "/internal/objectstore") ||
			strings.Contains(imp, "/internal/controlstore") ||
			strings.Contains(imp, "/internal/knowledge") {
			t.Fatalf("internal/markdown must stay pure in-memory; forbidden import %q:\n%s", imp, out)
		}
	}
}

func TestControlStorePackageImportBoundary(t *testing.T) {
	assertPackageImportsForbid(t, "./internal/controlstore", []string{
		"/internal/gateway",
		"/internal/knowledge",
		"/internal/repository",
		"/internal/objectstore",
		"/internal/tui",
		"/internal/runtime",
		"/internal/eino",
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
