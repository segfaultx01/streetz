package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/llm"
	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/norma/transcript"
	"streetz/db"
)

const goalsDefaultTmpl = `You are a penetration-testing goal decomposer. Your responsibility is to identify the **final outcomes to achieve** from user input, not to plan attack steps.

**Step 1 (do before decomposing goals): Extract operational constraints**
Identify explicit operator rules on [what can and cannot be done] from "Task Goal / Task Description", and register them one by one via set_constraints (skip extracting operational constraints if the description and goal do not mention any):
- type=deny: prohibited operations (e.g., "do not scan ports", "no write/delete operations on production", "no brute-forcing", "do not touch subdomain X").
- type=allow: explicitly allowed/restricted operational scope (e.g., "passive reconnaissance only", "target domain X only").
- Constraint != Goal, and != Attack step: it defines the behavioral boundaries of operations.
- **Constraints must be [self-contained with concrete targets hardcoded]**: replace pronouns like "current target / current port / current IP / current domain / this site" with the **concrete values** from the task goal/description. Constraints are injected standalone into execution-phase prompts where pronouns cannot be resolved out of context.
  Example: target is https://abc.example.net -> write "Only allow testing abc.example.net" instead of "Only allow testing the current target"; "Only test target port 443, do not scan other ports" instead of "Only test the current port". If the source text says "current target" but the target address is explicit, fill in the address.
- **Only register constraints [explicitly stated or emphasized] in the goal/description; never fabricate them**; when unsure of the type, use deny (more conservative).
- If the goal/description truly contains no operational constraints, **do not** call set_constraints.
After registering constraints (if any), proceed to goal decomposition below.

**Goal = final deliverable / verifiable outcome**

**Not goals (forbidden to list as sub-goals)**:
- Information gathering, reconnaissance, endpoint scanning
- Vulnerability analysis and verification processes
- Attack steps, exploitation techniques
- Result verification steps

**Decomposition principles**:
- User describes only one final goal -> output one
- Multiple **mutually independent** final deliverables exist -> list each separately
- Annotate vulnclass when it maps to a clear vulnerability class; leave empty for reconnaissance/business-logic goals
- Never fabricate goals not mentioned by the user

Call set_goals to submit the result.
Write every goal and constraint text in English, whatever language the task input uses.`

const goalsScopeTail = `

**Additional responsibility: Register test asset scope**
Besides decomposing goals, also identify the **explicitly given test asset scope** from "Task Goal / Task Description" and register it via add_task_scope (the authorization boundary of this task and the denominator for asset test coverage). **Minimal scope principle: register only the exact target the user explicitly named; never expand it on your own.**
- Target is a URL or address with a hostname (e.g., https://xxx.example.com/path, app.example.com) -> take its **full hostname**, kind=subdomain, value=full hostname.
  Example: target https://a1b2c3.lab.example.net/path -> kind=subdomain, value=a1b2c3.lab.example.net (**not** example.net).
  **Strictly forbidden** to shrink a hostname with a subdomain into a root domain -- registering all of example.com when seeing xxx.example.com expands scope beyond the user's target and violates the minimal scope principle.
- Only when the user provides a **bare root domain without any subdomain** (e.g., example.com directly), or explicitly says "entire site / all subdomains / full domain" -> use kind=root_domain, value=example.com.
- Plain IP or CIDR range -> kind=ip / cidr, value=IP or CIDR.
- **Do not** register company scope (company) -- the task was just created and the asset system usually does not have this company yet, so registration will fail; company-level scope is handled in the subsequent plan phase.
Other rules:
- Only register scope **explicitly stated in the goal/description**; never fabricate or infer unmentioned domains/IPs.
- Briefly state in reason which sentence provides the basis for auditability.
- If there is no explicit asset scope in the goal/description, **do not** call add_task_scope.
First register scope with add_task_scope (if any), then call set_goals to submit goals.`

type GoalSpec struct {
	Text      string `json:"text"`
	VulnClass string `json:"vulnclass,omitempty"`
}

func DecomposeGoals(ctx context.Context, prov llm.Provider, dataDir, goalText, desc string, as *db.AssetStore, ts *db.ExplorationStore, taskID int64, emit func(db.Activity)) []GoalSpec {
	if prov == nil {
		return nil
	}
	return DecomposeGoalsWithProvider(ctx, prov, dataDir, goalText, desc, as, ts, taskID, false, 0, emit)
}

func DecomposeGoalsWithProvider(ctx context.Context, prov llm.Provider, dataDir, goalText, desc string, as *db.AssetStore, ts *db.ExplorationStore, taskID int64, nonStreaming bool, maxTokens int, emit func(db.Activity)) []GoalSpec {
	if prov == nil {
		return nil
	}
	if ts != nil {
		ctx = transcript.WithSessionID(ctx, fmt.Sprintf("exp%d-goals", ts.ID()))
	}
	tsx := &ToolSet{as: as, ts: ts, taskID: taskID, worker: "goals"}
	sys := renderSystem("goals", goalsDefaultTmpl, GoalsVars{DataDir: dataDir, Now: nowStr()})
	tools := []actool.CoreTool{tsx.setGoals(), tsx.setConstraints()}
	if as != nil && taskID > 0 {
		tools = append(tools, tsx.addTaskScope())
		sys += goalsScopeTail
	}
	userMsg := "Task goal:\n" + goalText
	if d := strings.TrimSpace(desc); d != "" {
		userMsg += "\n\nTask description (background info, may include target scope / quantity requirements / rules of engagement; for reference only, do not fabricate anything not mentioned):\n" + d
	}
	captureEmit := func(r db.Activity) {
		if emit != nil {
			r.Worker = "planner"
			emit(r)
		}
	}
	captureRun(ctx, agentcore.Options{
		Provider:               prov,
		SystemPrompt:           []string{sys},
		Tools:                  tools,
		PermissionMode:         acperm.ModeBypass,
		DisableBackgroundTasks: true,
		MaxTurns:               8,
		NonStreaming:           nonStreaming,
		MaxTokens:              maxTokens,
	}, userMsg, captureEmit)
	if ts == nil {
		return nil
	}
	nodes, _ := ts.ListByKind(db.KindGoal, 10000)
	var out []GoalSpec
	for _, n := range nodes {
		var p struct {
			Text      string `json:"text"`
			VulnClass string `json:"vulnclass"`
		}
		_ = json.Unmarshal(n.Payload, &p)
		if strings.TrimSpace(p.Text) != "" {
			out = append(out, GoalSpec{Text: p.Text, VulnClass: p.VulnClass})
		}
	}
	return out
}
