package boundarytest

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestLegacyOfflineAndPrototypeSurfacesRemoved(t *testing.T) {
	for _, rel := range []string{
		filepath.Join("internal", "agent"),
		filepath.Join("internal", "tui"),
		filepath.Join("internal", "runtime"),
		filepath.Join("internal", "eino"),
		filepath.Join("tests", "eino_tools"),
		filepath.Join("internal", "knowledge", "kag"),
		"adapters",
		filepath.Join("internal", "knowledge", "service.go"),
		filepath.Join("internal", "authz", "reconciliation.go"),
		filepath.Join("internal", "protocol", "protected_content.go"),
		filepath.Join("internal", "protocol", "protected_query.go"),
		filepath.Join("internal", "protocol", "derived_artifact_security.go"),
		filepath.Join("internal", "knowledge", "versioned"),
		filepath.Join("internal", "repository"),
		filepath.Join("internal", "repository", "local"),
		filepath.Join("internal", "catalog"),
		filepath.Join("internal", "knowledge", "authorized", "bundle_loader.go"),
		filepath.Join("internal", "knowledge", "authorized", "derived_bundle_loader.go"),
		filepath.Join("internal", "knowledge", "authorized", "derived_artifact.go"),
		filepath.Join("internal", "knowledge", "authorized", "derived_read.go"),
		filepath.Join("internal", "knowledge", "authorized", "derived_policy.go"),
		filepath.Join("internal", "knowledge", "hybrid", "engine.go"),
		filepath.Join("internal", "authz", "structural_projection.go"),
		filepath.Join("internal", "authz", "acl_policy.go"),
		filepath.Join("internal", "authz", "reconcile_state.go"),
		filepath.Join("cmd", "knote", "acl.go"),
	} {
		if _, err := os.Stat(filepath.Join(repoRoot(), rel)); !os.IsNotExist(err) {
			t.Fatalf("%s must remain removed in pure-online knote, stat err=%v", rel, err)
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

func TestHybridKnowledgePackageImportBoundary(t *testing.T) {
	assertPackageImportsForbid(t, "./internal/knowledge/hybrid", []string{
		"/internal/tui",
		"/internal/runtime",
		"/internal/knowledge/" + "kag",
		"/internal/knowledge/" + "versioned",
		"/internal/repository",
		"/internal/catalog",
	})
}

func TestGatewayPackageImportBoundary(t *testing.T) {
	assertPackageImportsForbid(t, "./internal/gateway", []string{
		"/internal/tui",
		"/internal/runtime",
		"/internal/eino",
		"/internal/knowledge/" + "kag",
		"/internal/knowledge/" + "versioned",
		"/internal/repository",
		"/internal/catalog",
	})
}

func TestAuthorizedKnowledgePackageImportBoundary(t *testing.T) {
	forbidden := []string{
		"/internal/knowledge/" + "kag",
		"/internal/knowledge/" + "versioned",
		"/internal/tui",
		"/internal/runtime",
		"/internal/eino",
		"/internal/repository",
		"/internal/catalog",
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
		"/internal/catalog",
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
		"/internal/catalog",
		"/internal/objectstore",
		"/internal/tui",
		"/internal/runtime",
		"/internal/eino",
	})
}

func TestWindowsThinCLIDependencyBoundary(t *testing.T) {
	cmd := exec.Command("go", "list", "-f", "{{join .Deps \"\\n\"}}", "./cmd/knote")
	cmd.Dir = repoRoot()
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=windows", "GOARCH=amd64")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list windows deps for ./cmd/knote: %v", err)
	}
	deps := string(out)
	for _, forbidden := range []string{
		"/internal/controlstore",
		"/internal/objectstore",
		"/internal/authz",
		"/internal/gateway",
		"/internal/knowledge",
		"/internal/markdown",
		"/internal/telemetry",
		"/pkg/recall",
		"github.com/jackc/pgx",
		"github.com/openfga/go-sdk",
		"gopkg.in/yaml",
	} {
		if strings.Contains(deps, forbidden) {
			t.Fatalf("Windows thin CLI (./cmd/knote) must not transitively depend on server package %q:\n%s", forbidden, deps)
		}
	}
}

func TestRecallSDKPackageImportBoundary(t *testing.T) {
	cmd := exec.Command("go", "list", "-f", "{{join .Deps \"\\n\"}}", "./pkg/recall")
	cmd.Dir = repoRoot()
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list ./pkg/recall deps: %v", err)
	}
	for _, dep := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		dep = strings.TrimSpace(dep)
		if dep == "" {
			continue
		}
		firstSeg, _, _ := strings.Cut(dep, "/")
		isExternalModule := strings.Contains(firstSeg, ".")
		if strings.HasPrefix(dep, "github.com/zzqDeco/knote/internal/") ||
			(isExternalModule && !strings.HasPrefix(dep, "github.com/zzqDeco/knote/pkg/recall")) {
			t.Fatalf("public SDK ./pkg/recall must remain stdlib-only without knote internal or external module deps; found %q:\n%s", dep, out)
		}
	}
}

func TestDockerfileCopiesAllModuleSourceRoots(t *testing.T) {
	cmd := exec.Command("go", "list", "-f", "{{join .Deps \"\\n\"}}", "./cmd/knote")
	cmd.Dir = repoRoot()
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list ./cmd/knote deps: %v", err)
	}
	roots := map[string]struct{}{"cmd": {}}
	const modPrefix = "github.com/zzqDeco/knote/"
	for _, dep := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		dep = strings.TrimSpace(dep)
		if !strings.HasPrefix(dep, modPrefix) {
			continue
		}
		rest := strings.TrimPrefix(dep, modPrefix)
		root, _, _ := strings.Cut(rest, "/")
		if root != "" {
			roots[root] = struct{}{}
		}
	}
	raw, err := os.ReadFile(filepath.Join(repoRoot(), "Dockerfile"))
	if err != nil {
		t.Fatalf("read Dockerfile: %v", err)
	}
	dockerfile := string(raw)
	for root := range roots {
		want := "COPY " + root + " ./" + root
		if !strings.Contains(dockerfile, want) {
			t.Fatalf("Dockerfile missing %q required by ./cmd/knote", want)
		}
	}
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
