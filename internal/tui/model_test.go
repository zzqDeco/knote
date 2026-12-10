package tui

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/zzqDeco/knote/internal/protocol"
	"github.com/zzqDeco/knote/internal/repository/local"
	"github.com/zzqDeco/knote/internal/runtime"
)

func TestInputHistoryCyclesComposerValues(t *testing.T) {
	model := newTestModel(t)

	model.composer.SetValue("/help")
	updateModel(t, &model, tea.KeyMsg{Type: tea.KeyEnter})
	model.composer.SetValue("/status")
	updateModel(t, &model, tea.KeyMsg{Type: tea.KeyEnter})

	updateModel(t, &model, tea.KeyMsg{Type: tea.KeyUp})
	if got := model.composer.Value(); got != "/status" {
		t.Fatalf("first history step = %q, want /status", got)
	}
	updateModel(t, &model, tea.KeyMsg{Type: tea.KeyUp})
	if got := model.composer.Value(); got != "/help" {
		t.Fatalf("second history step = %q, want /help", got)
	}
	updateModel(t, &model, tea.KeyMsg{Type: tea.KeyDown})
	if got := model.composer.Value(); got != "/status" {
		t.Fatalf("history down = %q, want /status", got)
	}
	updateModel(t, &model, tea.KeyMsg{Type: tea.KeyDown})
	if got := model.composer.Value(); got != "" {
		t.Fatalf("history draft restore = %q, want empty", got)
	}
}

func TestConfirmRejectClosesOverlayWithoutRunningBuild(t *testing.T) {
	model := newTestModel(t)
	workspace := model.runtime.Workspace()

	model.composer.SetValue("/build")
	updateModel(t, &model, tea.KeyMsg{Type: tea.KeyEnter})
	if model.pendingConfirm == nil || model.overlayMode != overlayConfirm {
		t.Fatalf("build did not enter confirm overlay: pending=%v overlay=%s", model.pendingConfirm, model.overlayMode)
	}

	updateModel(t, &model, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'n'}})
	if model.pendingConfirm != nil {
		t.Fatalf("reject did not clear pending confirm: %+v", model.pendingConfirm)
	}
	if model.overlayMode != overlayNone {
		t.Fatalf("reject did not close overlay: %s", model.overlayMode)
	}
	if _, err := os.Stat(filepath.Join(workspace, "artifacts", "manifest.json")); !os.IsNotExist(err) {
		t.Fatalf("rejected build wrote artifacts: %v", err)
	}
}

func TestConfirmAuthorizationFailureRestoresCanonicalOverlayAndRetriesOnce(t *testing.T) {
	providerCalls := 0
	model := newTestModelWithAuthorizationProvider(t, func(_ context.Context, sessionID string) (protocol.AuthorizationContext, error) {
		providerCalls++
		if providerCalls == 2 {
			return protocol.AuthorizationContext{}, fmt.Errorf("authorization service temporarily unavailable")
		}
		return testTUIAuthorizationContext(sessionID), nil
	})

	model.composer.SetValue("/build")
	updateModel(t, &model, tea.KeyMsg{Type: tea.KeyEnter})
	if model.pendingConfirm == nil || model.overlayMode != overlayConfirm {
		t.Fatalf("build did not enter confirm overlay: pending=%v overlay=%s", model.pendingConfirm, model.overlayMode)
	}
	canonical := *model.pendingConfirm

	updateModel(t, &model, tea.KeyMsg{Type: tea.KeyEnter})
	if providerCalls != 2 {
		t.Fatalf("authorization calls after failed approval = %d, want 2", providerCalls)
	}
	if model.pendingConfirm == nil || *model.pendingConfirm != canonical {
		t.Fatalf("failed approval did not restore canonical confirmation: got=%+v want=%+v", model.pendingConfirm, canonical)
	}
	if model.overlayMode != overlayConfirm {
		t.Fatalf("failed approval overlay = %s, want %s", model.overlayMode, overlayConfirm)
	}
	if got := countTUIEvents(model.events, protocol.EventToolComplete); got != 0 {
		t.Fatalf("failed approval executed build %d times", got)
	}

	updateModel(t, &model, tea.KeyMsg{Type: tea.KeyEnter})
	if providerCalls != 3 {
		t.Fatalf("authorization calls after retry = %d, want 3", providerCalls)
	}
	if model.pendingConfirm != nil || model.overlayMode != overlayNone {
		t.Fatalf("successful retry did not clear confirmation: pending=%+v overlay=%s", model.pendingConfirm, model.overlayMode)
	}
	if got := countTUIEvents(model.events, protocol.EventToolComplete); got != 1 {
		t.Fatalf("successful retry executions = %d, want 1", got)
	}
}

func TestOverlaySwitchAndEsc(t *testing.T) {
	model := newTestModel(t)

	model.composer.SetValue("/tasks")
	updateModel(t, &model, tea.KeyMsg{Type: tea.KeyEnter})
	if model.overlayMode != overlayTasks || !strings.Contains(model.overlay, "tasks") {
		t.Fatalf("/tasks did not show tasks overlay: mode=%s overlay=%q", model.overlayMode, model.overlay)
	}
	updateModel(t, &model, tea.KeyMsg{Type: tea.KeyEsc})
	if model.overlayMode != overlayNone || strings.TrimSpace(model.overlay) != "" {
		t.Fatalf("esc did not close overlay: mode=%s overlay=%q", model.overlayMode, model.overlay)
	}
}

func TestClearProjectsTranscriptWithoutDeletingSession(t *testing.T) {
	model := newTestModel(t)
	store := local.New(model.runtime.Workspace())
	sessionID := model.runtime.SessionID()

	model.composer.SetValue("/help")
	updateModel(t, &model, tea.KeyMsg{Type: tea.KeyEnter})
	model.composer.SetValue("/clear")
	updateModel(t, &model, tea.KeyMsg{Type: tea.KeyEnter})

	if got := strings.TrimSpace(renderTranscript(model.events)); got != "knote ready" {
		t.Fatalf("clear should project empty transcript, got:\n%s", got)
	}
	events, err := store.Load(context.Background(), sessionID)
	if err != nil {
		t.Fatal(err)
	}
	if !hasTUIEvent(events, protocol.EventViewClear) || len(events) == 0 {
		t.Fatalf("clear did not persist a view event while keeping history: %+v", events)
	}
}

func TestResumeDoesNotReviveStaleConfirmation(t *testing.T) {
	model := newTestModel(t)
	sessionID := model.runtime.SessionID()

	model.composer.SetValue("/build")
	updateModel(t, &model, tea.KeyMsg{Type: tea.KeyEnter})
	if model.pendingConfirm == nil {
		t.Fatal("/build did not create a pending confirmation")
	}
	updateModel(t, &model, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'n'}})
	if model.pendingConfirm != nil {
		t.Fatal("rejecting /build did not clear pending confirmation")
	}

	model.composer.SetValue("/new")
	updateModel(t, &model, tea.KeyMsg{Type: tea.KeyEnter})
	if model.runtime.SessionID() == sessionID {
		t.Fatal("/new did not switch sessions")
	}

	model.composer.SetValue("/resume " + sessionID)
	updateModel(t, &model, tea.KeyMsg{Type: tea.KeyEnter})
	if model.pendingConfirm != nil {
		t.Fatalf("resume revived stale confirmation: %+v", model.pendingConfirm)
	}

	model.composer.SetValue("/build")
	updateModel(t, &model, tea.KeyMsg{Type: tea.KeyEnter})
	if model.pendingConfirm == nil || model.pendingConfirm.Action != "build" {
		t.Fatalf("/build after resume did not create a fresh confirmation: %+v", model.pendingConfirm)
	}
}

func TestComposerTypingDoesNotScrollTranscriptAndConfirmAllowsCtrlC(t *testing.T) {
	model := newTestModel(t)
	var lines []protocol.Event
	for i := 0; i < 60; i++ {
		lines = append(lines, protocol.Event{
			Type:    protocol.EventAssistantDone,
			Message: fmt.Sprintf("line %02d", i),
		})
	}
	model.events = append(model.events, lines...)
	model.refreshViewport()
	model.viewport.GotoTop()
	initialOffset := model.viewport.YOffset

	for _, r := range []rune{'j', 'd', 'f', ' '} {
		updateModel(t, &model, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
	}
	if model.viewport.YOffset != initialOffset {
		t.Fatalf("typing in composer scrolled transcript: yoffset=%d want=%d", model.viewport.YOffset, initialOffset)
	}
	if got := model.composer.Value(); got != "jdf " {
		t.Fatalf("composer value = %q, want %q", got, "jdf ")
	}

	model.composer.SetValue("/build")
	updateModel(t, &model, tea.KeyMsg{Type: tea.KeyEnter})
	if model.pendingConfirm == nil {
		t.Fatal("/build did not enter confirm modal")
	}
	_, cmd := model.Update(tea.KeyMsg{Type: tea.KeyCtrlC})
	if cmd == nil {
		t.Fatal("ctrl+c during confirmation modal must return quit command")
	}
	if _, ok := cmd().(tea.QuitMsg); !ok {
		t.Fatalf("ctrl+c command returned %T, want tea.QuitMsg", cmd())
	}
}

func newTestModel(t *testing.T) Model {
	t.Helper()
	return newTestModelWithAuthorizationProvider(t, nil)
}

func newTestModelWithAuthorizationProvider(t *testing.T, provider runtime.AuthorizationContextProvider) Model {
	t.Helper()
	workspace := t.TempDir()
	mustRun(t, workspace, "git", "init")
	t.Setenv("KNOTE_KAG_FAKE", "1")
	rt, initial, err := newTestAgent(t, workspace, provider)
	if err != nil {
		t.Fatal(err)
	}
	model := New(rt, initial)
	model.width = 100
	model.height = 30
	model.resize()
	model.refreshOverlay()
	model.refreshViewport()
	return model
}

func newTestAgent(t *testing.T, workspace string, provider runtime.AuthorizationContextProvider) (runtime.Runtime, []protocol.Event, error) {
	t.Helper()
	ctx := context.Background()
	repo := local.New(workspace)
	cfg, err := repo.Config(ctx)
	if err != nil {
		return nil, nil, err
	}
	cfg.KAG.Fake = true
	cfg.Workspace = workspace
	if err := repo.SaveConfig(ctx, cfg); err != nil {
		return nil, nil, err
	}
	bridge := runtime.NewSideEffectBridge()
	toolExecutor := &fakeToolExecutor{}
	toolExecutor.onInvoke = func(ctx context.Context, sessionID string, toolName string, args string) ([]protocol.Event, error) {
		action := strings.TrimPrefix(toolName, "knote_")
		return nil, bridge.Request(ctx, runtime.SideEffectRequest{
			ToolName:        toolName,
			Action:          action,
			ArgumentsInJSON: args,
			Summary:         fmt.Sprintf("Run %s.", toolName),
			Execute: func(context.Context, runtime.SideEffectRequest) ([]protocol.Event, error) {
				return []protocol.Event{protocol.NewEvent(protocol.EventToolComplete, sessionID, toolName+" complete", nil)}, nil
			},
		})
	}
	rt := runtime.New(runtime.Dependencies{
		Workspace:                    workspace,
		Config:                       cfg,
		Sessions:                     repo,
		Versions:                     repo,
		WorkspaceRepo:                repo,
		EinoRunner:                   fakeEinoRunner{},
		AuthorizationContextProvider: provider,
		SideEffects:                  bridge,
		ToolExecutor:                 toolExecutor,
		NewSessionID:                 local.NewSessionID,
	})
	initial, err := rt.Start(ctx, runtime.StartOptions{})
	return rt, initial, err
}

type fakeEinoRunner struct{}

func (fakeEinoRunner) Ready(context.Context) error {
	return nil
}

func (fakeEinoRunner) ToolInventory(context.Context) ([]runtime.RunnerToolInfo, error) {
	return []runtime.RunnerToolInfo{{Name: "knote_query", Description: "query knowledge"}}, nil
}

func (fakeEinoRunner) Run(_ context.Context, input runtime.EinoRunInput) ([]protocol.Event, error) {
	return []protocol.Event{protocol.NewEvent(protocol.EventAssistantDone, input.SessionID, "fake answer", nil)}, nil
}

type fakeToolExecutor struct {
	onInvoke func(context.Context, string, string, string) ([]protocol.Event, error)
}

func (e *fakeToolExecutor) Invoke(ctx context.Context, sessionID string, toolName string, argumentsInJSON string) ([]protocol.Event, error) {
	if e.onInvoke != nil {
		return e.onInvoke(ctx, sessionID, toolName, argumentsInJSON)
	}
	return []protocol.Event{protocol.NewEvent(protocol.EventToolComplete, sessionID, toolName+" complete", nil)}, nil
}

func updateModel(t *testing.T, model *Model, msg tea.Msg) {
	t.Helper()
	next, _ := model.Update(msg)
	updated, ok := next.(Model)
	if !ok {
		t.Fatalf("unexpected model type %T", next)
	}
	*model = updated
}

func hasTUIEvent(events []protocol.Event, eventType protocol.EventType) bool {
	for _, event := range events {
		if event.Type == eventType {
			return true
		}
	}
	return false
}

func countTUIEvents(events []protocol.Event, eventType protocol.EventType) int {
	count := 0
	for _, event := range events {
		if event.Type == eventType {
			count++
		}
	}
	return count
}

func testTUIAuthorizationContext(sessionID string) protocol.AuthorizationContext {
	return protocol.AuthorizationContext{
		Version:              protocol.SecurityContractVersion,
		TenantID:             "local",
		KnowledgeBaseID:      "default",
		PrincipalID:          "local-user",
		SessionID:            sessionID,
		RequestID:            "request-1",
		AgentID:              "agent-1",
		TaskID:               "task-1",
		AuthorizationModelID: "local-v1",
		IdentityWatermark:    "identity-v1",
		ACLWatermark:         "acl-v1",
		Consistency:          protocol.ConsistencyHigherConsistency,
	}
}

func mustRun(t *testing.T, dir string, name string, args ...string) {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%s %v failed: %v\n%s", name, args, err, out)
	}
}
