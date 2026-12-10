package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	tea "github.com/charmbracelet/bubbletea"

	einotools "github.com/zzqDeco/knote/internal/eino/tools"
	"github.com/zzqDeco/knote/internal/knowledge/kag"
	"github.com/zzqDeco/knote/internal/knowledge/versioned"
	"github.com/zzqDeco/knote/internal/protocol"
	"github.com/zzqDeco/knote/internal/repository/local"
	"github.com/zzqDeco/knote/internal/runtime"
	runtimeeino "github.com/zzqDeco/knote/internal/runtime/eino"
	"github.com/zzqDeco/knote/internal/tui"
)

var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

func main() {
	os.Exit(runCLI(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func runCLI(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return runLegacyRoot(args, stdout, stderr)
	}
	switch args[0] {
	case "serve":
		return runServeCommand(args[1:], stdin, stdout, stderr)
	case "build":
		return runBuildCommand(args[1:], stdout, stderr)
	case "retrieve":
		return runRetrieveCommand(args[1:], stdout, stderr)
	case "reconcile":
		return runReconcileCommand(args[1:], stdout, stderr)
	case "revoke":
		return runRevokeCommand(args[1:], stdout, stderr)
	case "status":
		return runStatusCommand(args[1:], stdout, stderr)
	case "tui":
		return runTUICommand(args[1:], stdout, stderr)
	case "version":
		fmt.Fprintf(stdout, "version=%s commit=%s date=%s\n", version, commit, date)
		return 0
	case "help":
		printCLIUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n", args[0])
		printCLIUsage(stderr)
		return 2
	}
}

func runLegacyRoot(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("knote", flag.ContinueOnError)
	fs.SetOutput(stderr)
	workspace := fs.String("workspace", ".", "workspace path")
	resume := fs.String("resume", "", "session id to resume")
	showVersion := fs.Bool("version", false, "print version")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *showVersion {
		fmt.Fprintf(stdout, "version=%s commit=%s date=%s\n", version, commit, date)
		return 0
	}
	return runTUI(*workspace, *resume, stderr)
}

func runTUICommand(args []string, _ io.Writer, stderr io.Writer) int {
	fs := flag.NewFlagSet("tui", flag.ContinueOnError)
	fs.SetOutput(stderr)
	workspace := fs.String("workspace", ".", "workspace path")
	resume := fs.String("resume", "", "session id to resume")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	return runTUI(*workspace, *resume, stderr)
}

func runTUI(workspace, resume string, stderr io.Writer) int {
	rt, events, err := newRuntime(context.Background(), workspace, resume)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	program := tea.NewProgram(tui.New(rt, events), tea.WithAltScreen())
	if _, err := program.Run(); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

func printCLIUsage(w io.Writer) {
	fmt.Fprint(w, `Usage:
  knote [flags]                    Launch interactive TUI (legacy default)
  knote serve [flags]              Run online Streamable HTTP / stdio MCP gateway
  knote build [flags]              Build immutable knowledge bundle
  knote retrieve [flags]           Retrieve pre-authorized evidence without inner LLM
  knote reconcile [flags]          Project and reconcile structural OpenFGA tuples
  knote revoke [flags]             Revoke resources or refresh bundle on running server
  knote status [flags]             Show workspace bundle and git status
  knote tui [flags]                Launch optional maintenance TUI
  knote version                    Print version metadata
`)
}

func newRuntime(ctx context.Context, workspacePath string, resumeID string) (runtime.Runtime, []protocol.Event, error) {
	workspace, err := filepath.Abs(workspacePath)
	if err != nil {
		return nil, nil, err
	}
	if err := validateRuntimeMode(); err != nil {
		return nil, nil, err
	}
	repo := local.New(workspace)
	repoCfg, err := repo.Config(ctx)
	if err != nil {
		return nil, nil, err
	}
	effectiveFake := repoCfg.KAG.Fake
	if os.Getenv("KNOTE_KAG_FAKE") == "1" {
		effectiveFake = true
	}
	repoCfg.Workspace = workspace
	if err := repo.SaveConfig(ctx, repoCfg); err != nil {
		return nil, nil, err
	}
	runtimeCfg := repoCfg
	runtimeCfg.KAG.Fake = effectiveFake
	knowledgeMode := versioned.ModeReal
	if effectiveFake {
		knowledgeMode = versioned.ModeFake
	}
	permissionedConfig, err := loadPermissionedRuntimeConfig(effectiveFake)
	if err != nil {
		return nil, nil, err
	}
	kagClient := kag.Client{
		AdapterPath:          runtimeCfg.KAG.AdapterPath,
		Workspace:            workspace,
		Host:                 runtimeCfg.KAG.Host,
		Fake:                 effectiveFake,
		ConfigPath:           runtimeCfg.KAG.ConfigPath,
		ProjectID:            runtimeCfg.KAG.ProjectID,
		Namespace:            runtimeCfg.KAG.Namespace,
		Language:             runtimeCfg.KAG.Language,
		RuntimeDir:           runtimeCfg.KAG.RuntimeDir,
		PermissionedProvider: permissionedConfig.Provider,
	}
	knowledgeService := versioned.New(versioned.Options{Workspace: workspace, Repo: repo, Versions: repo, Backend: kagClient, Mode: knowledgeMode})
	permissionedApplication, err := newPermissionedApplication(ctx, permissionedConfig, kagClient, repo)
	if err != nil {
		return nil, nil, err
	}
	var authorizationProvider runtime.AuthorizationContextProvider
	var permissionedQuery einotools.PermissionedQuery
	var protectedContentAuthorizer runtime.ProtectedContentAuthorizer
	var permissionedScopeRefresh func(context.Context) error
	var permissionedSessionRebind func(context.Context, string) error
	var rt *runtime.Manager
	if permissionedApplication != nil {
		authorizationProvider = permissionedApplication.AuthorizationContextProvider()
		permissionedQuery = func(ctx context.Context, request protocol.QueryRequest) (einotools.PermissionedQueryResult, error) {
			result, err := permissionedApplication.Query(ctx, request)
			if err != nil {
				return einotools.PermissionedQueryResult{}, err
			}
			return einotools.PermissionedQueryResult{
				Answer:          result.Generation.Answer,
				Mode:            result.Generation.Mode,
				EvidencePackage: result.Evidence,
			}, nil
		}
		protectedContentAuthorizer = permissionedApplication.AuthorizeProtectedContent
		if !permissionedConfig.Fake {
			permissionedScopeRefresh = permissionedApplication.RefreshAuthorizationScope
			permissionedSessionRebind = func(ctx context.Context, sessionID string) error {
				if rt == nil {
					return fmt.Errorf("permissioned runtime is not initialized")
				}
				return rt.RebindSessionAuthorization(ctx, sessionID)
			}
		}
	}
	sideEffects := runtime.NewSideEffectBridge()
	approvedEinoTools := einotools.ByNameWithOptions(einotools.Options{
		Service:           knowledgeService,
		PermissionedQuery: permissionedQuery,
		SideEffectGate:    func(context.Context, einotools.SideEffectRequest) error { return nil },
	})
	approvedEinoTools = permissionedSideEffectToolMap(approvedEinoTools, permissionedConfig.Enabled)
	var fakeBuildAuthorization runtime.AuthorizationContextProvider
	if permissionedConfig.Fake {
		fakeBuildAuthorization, err = fakeBuildAuthorizationProvider(workspace, repo, permissionedConfig.Principal)
		if err != nil {
			return nil, nil, err
		}
	}
	allEinoTools := einotools.NewWithOptions(einotools.Options{
		Service:           knowledgeService,
		PermissionedQuery: permissionedQuery,
		SideEffectGate: newEinoSideEffectGate(
			sideEffects, approvedEinoTools, fakeBuildAuthorization, permissionedScopeRefresh, permissionedSessionRebind,
		),
	})
	slashTools := permissionedSlashTools(allEinoTools, permissionedConfig.Enabled)
	modelTools := permissionedModelTools(allEinoTools, permissionedConfig.Enabled)
	toolExecutor := runtimeeino.NewToolExecutor(slashTools)
	einoRunner, err := newEinoRunner(ctx, runtimeCfg, modelTools)
	if err != nil {
		return nil, nil, err
	}
	capabilities := runtime.DefaultSessionCapabilityProfile()
	if permissionedConfig.Enabled {
		capabilities = runtime.PermissionedSessionCapabilityProfile()
	}
	rt = runtime.New(runtime.Dependencies{
		Workspace:                    workspace,
		Config:                       runtimeCfg,
		Sessions:                     repo,
		Versions:                     repo,
		WorkspaceRepo:                repo,
		Knowledge:                    knowledgeService,
		Capabilities:                 capabilities,
		RunnerMode:                   runtime.RunnerModeEino,
		EinoRunner:                   einoRunner,
		AuthorizationContextProvider: authorizationProvider,
		ProtectedContentAuthorizer:   protectedContentAuthorizer,
		SideEffects:                  sideEffects,
		ToolExecutor:                 toolExecutor,
		NewSessionID:                 local.NewSessionID,
	})
	events, err := rt.Start(ctx, runtime.StartOptions{ResumeID: resumeID})
	return rt, events, err
}

func validateRuntimeMode() error {
	mode := strings.TrimSpace(os.Getenv("KNOTE_RUNTIME_MODE"))
	if mode == "" || mode == string(runtime.RunnerModeEino) {
		return nil
	}
	return fmt.Errorf("KNOTE_RUNTIME_MODE=%q is not supported; knote uses the Eino runtime only", mode)
}
