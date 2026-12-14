package agent

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
	"streetz/db"
	"streetz/guard"
	"streetz/intercept"
)

const guardProbeSentinel = "STREETZ_GUARD_PROBE_SENTINEL"

func guardProbeEvents(turn int) []llm.StreamEvent {
	command := "echo " + guardProbeSentinel + " > blocked-marker.txt"
	if turn == 2 {
		command = "echo ok > allowed-marker.txt"
	}
	if turn <= 2 {
		return []llm.StreamEvent{
			{Type: llm.SEToolUseStart, ToolID: fmt.Sprintf("call-%d", turn), ToolName: "Bash"},
			{Type: llm.SEToolInputJSON, Text: fmt.Sprintf(`{"command":%q}`, command)},
			{Type: llm.SEMessageDelta, StopReason: "tool_use"},
		}
	}
	return []llm.StreamEvent{{Type: llm.SETextDelta, Text: "done"}, {Type: llm.SEMessageDelta, StopReason: "end_turn"}}
}

func assertGuardOutcome(t *testing.T, runDir string, activities []db.Activity, worker string) {
	t.Helper()
	if _, err := os.Stat(filepath.Join(runDir, "blocked-marker.txt")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("%s: blocked command created the marker (err=%v)", worker, err)
	}
	if _, err := os.Stat(filepath.Join(runDir, "allowed-marker.txt")); err != nil {
		t.Fatalf("%s: allowed command did not run: %v", worker, err)
	}
	if err := os.Remove(filepath.Join(runDir, "allowed-marker.txt")); err != nil {
		t.Fatal(err)
	}
	blocked := 0
	for _, a := range activities {
		if a.Worker == worker && a.Kind == "tool_result" && strings.Contains(a.Detail, "intercepted by the platform") {
			blocked++
		}
	}
	if blocked != 1 {
		t.Fatalf("%s: blocked tool results=%d, want 1", worker, blocked)
	}
}

func TestPlannerAndMainAgentPassToolCallsThroughGuard(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("no test database configured")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	expID, err := d.CreateExploration("Exercise the guard", "Planner and main agent tool calls are intercepted")
	if err != nil {
		t.Fatal(err)
	}
	ts := d.Exploration(expID)
	taskID := fmt.Sprint(expID)
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM intercept_pending WHERE task_id=$1`, taskID)
		_, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	})
	ic := intercept.New(d)
	priorTools, err := ic.GetEnabledTools()
	if err != nil {
		t.Fatal(err)
	}
	priorConfig := ic.GetJudgeConfig()
	t.Cleanup(func() { _ = ic.SetEnabledTools(priorTools); _ = ic.SetJudgeConfig(priorConfig) })
	if err := ic.SetEnabledTools([]string{"Bash"}); err != nil {
		t.Fatal(err)
	}
	if err := ic.SetJudgeConfig(intercept.JudgeConfig{Enabled: false}); err != nil {
		t.Fatal(err)
	}
	rule, err := d.CreateInterceptRule("guard probe "+taskID, "tool_input", "regex", guardProbeSentinel, "deny", "probe policy", 150, true, false, 60, "deny")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteInterceptRule(rule.ID) })

	hooks := guard.NewWithInterceptor(ic).Hooks()
	workDir := t.TempDir()
	runDir := ensureRunDir(workDir, expID, 0)
	turn := 0
	provider := captureUsageProvider{stream: func(_ context.Context, yield func(llm.StreamEvent, error) bool) {
		turn++
		for _, event := range guardProbeEvents(turn) {
			if !yield(event, nil) {
				return
			}
		}
	}}

	pl := NewPlanner(provider, "test-model", workDir, nil, 0, 6)
	pl.SetGuardHooks(hooks)
	var plannerActivities []db.Activity
	if _, _, err := pl.Plan(t.Context(), expID, nil, ts, "exercise the guard", nil, func(a db.Activity) {
		plannerActivities = append(plannerActivities, a)
	}); err != nil {
		t.Fatal(err)
	}
	assertGuardOutcome(t, runDir, plannerActivities, "planner")

	turn = 0
	main := NewMainAgent(provider, "test-model", workDir, nil, 0, 6)
	main.SetGuardHooks(hooks)
	var mainActivities []db.Activity
	if _, err := main.Chat(t.Context(), expID, 0, nil, ts, "exercise the guard", "run the probe", func(a db.Activity) {
		mainActivities = append(mainActivities, a)
	}, nil, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	assertGuardOutcome(t, runDir, mainActivities, "mainagent")

	rows, err := d.ListTaskIntercepts(taskID)
	if err != nil {
		t.Fatal(err)
	}
	agents := map[string]int{}
	for _, row := range rows {
		if row.Status == "denied" && row.ToolName == "Bash" && row.RuleName == rule.Name {
			agents[row.AgentName]++
		}
	}
	if agents["planner"] != 1 || agents["mainagent"] != 1 {
		t.Fatalf("denied approvals by agent: %v", agents)
	}
}
