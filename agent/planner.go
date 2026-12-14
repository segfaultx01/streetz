package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"sync"

	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/norma/transcript"
	"streetz/db"
	"streetz/intercept"
)

type Planner struct {
	findingRecorder   FindingRecorder
	prov              llm.Provider
	model             string
	tx                *transcript.Store
	window            int
	windowFn          func() int
	maxTurns          int
	killWork          func(intentID int64) error
	steerWork         func(intentID int64, msg string) error
	proxyAddr         string
	proxyAddrFn       func() string
	proxyCACert       string
	webSearch         WebSearchOpts
	workDir           string
	injectConstraints func() bool
	nonStreamingFn    func() bool
	noaEnabledFn      func() bool
	maxTokensFn       func() int
	compactor         *Compactor
	hooks             harness.HookRunner

	todoMu sync.Mutex
	todos  map[int64]*actool.TodoStore
}

func NewPlanner(prov llm.Provider, model, workDir string, tx *transcript.Store, window, maxTurns int) *Planner {
	return &Planner{prov: prov, model: model, workDir: workDir, tx: tx, window: window, maxTurns: maxTurns, todos: map[int64]*actool.TodoStore{}}
}

func (p *Planner) SetCompactionWindowResolver(fn func() int) { p.windowFn = fn }

func (p *Planner) SetCompactor(c *Compactor) { p.compactor = c }

func (p *Planner) SetNonStreaming(fn func() bool) { p.nonStreamingFn = fn }

func (p *Planner) nonStreaming() bool { return p.nonStreamingFn != nil && p.nonStreamingFn() }

func (p *Planner) SetNoaEnabled(fn func() bool) { p.noaEnabledFn = fn }

func (p *Planner) SetMaxTokens(fn func() int) { p.maxTokensFn = fn }

func (p *Planner) maxTokens() int {
	if p.maxTokensFn == nil {
		return 0
	}
	return p.maxTokensFn()
}

func (p *Planner) compactionWindow() int {
	if p.windowFn != nil {
		return p.windowFn()
	}
	return p.window
}

func (p *Planner) SetProxy(addr, caCert string)      { p.proxyAddr, p.proxyCACert = addr, caCert }
func (p *Planner) SetProxyProvider(fn func() string) { p.proxyAddrFn = fn }

func (p *Planner) SetWebSearch(o WebSearchOpts) { p.webSearch = o }

func (p *Planner) SetConstraintInject(fn func() bool) { p.injectConstraints = fn }

func (p *Planner) wantConstraints() bool { return p.injectConstraints == nil || p.injectConstraints() }

func (p *Planner) todoFor(expID int64) *actool.TodoStore {
	p.todoMu.Lock()
	defer p.todoMu.Unlock()
	s := p.todos[expID]
	if s == nil {
		s = actool.NewTodoStore()
		p.todos[expID] = s
	}
	return s
}

func (p *Planner) SetKillWork(fn func(intentID int64) error) { p.killWork = fn }

func (p *Planner) SetSteerWork(fn func(intentID int64, msg string) error) { p.steerWork = fn }

func (p *Planner) SetGuardHooks(h harness.HookRunner) { p.hooks = h }

func renderPlannerTodos(items []actool.Todo) string {
	if len(items) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n[Your planning todo list (persisted across wakeups, written by you in the previous round)]:\n")
	for _, it := range items {
		mark := map[actool.TodoStatus]string{actool.TodoPending: "☐", actool.TodoInProgress: "▶", actool.TodoCompleted: "✔"}[it.Status]
		if mark == "" {
			mark = "☐"
		}
		b.WriteString(fmt.Sprintf("  %s %s\n", mark, it.Content))
	}
	b.WriteString("Advance based on this: only dispatch intents for next steps whose [prerequisites are met / dependent facts exist]; update the list with TodoWrite (mark steps satisfied by facts as completed). Do not re-dispatch steps already pending/in_progress in the list.")
	return b.String()
}

type TriggerEvent struct {
	Kind     string
	IntentID int64
	Detail   string
	Summary  string
	Goals    []string
	OldGoal  string
	NewGoal  string
	Hints    []string
}

func renderTriggers(ts *db.ExplorationStore, evs []TriggerEvent) string {
	if len(evs) == 0 || ts == nil {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n[Actual changes that triggered this round (check here first before deciding whether to add directions)]:")
	for _, ev := range evs {
		switch ev.Kind {
		case "goal":
			if len(ev.Goals) == 1 {
				b.WriteString(fmt.Sprintf("\n- Human (Main Agent) added a goal: %s -- new unmet goal; add exploration directions accordingly (if no corresponding intent exists yet).", ev.Goals[0]))
			} else {
				b.WriteString(fmt.Sprintf("\n- Human (Main Agent) added %d goals: %s -- all new unmet goals; add exploration directions for each goal that lacks a corresponding intent.", len(ev.Goals), strings.Join(ev.Goals, ";")))
			}
		case "hint":
			if len(ev.Hints) == 1 {
				b.WriteString(fmt.Sprintf("\n- Human (Main Agent) added a strategic hint: %s -- attached to the exploration graph; adjust/add exploration directions accordingly (if no corresponding intent exists yet).", ev.Hints[0]))
			} else {
				b.WriteString(fmt.Sprintf("\n- Human (Main Agent) added %d strategic hints: %s -- all attached to the exploration graph; adjust/add exploration directions accordingly.", len(ev.Hints), strings.Join(ev.Hints, ";")))
			}
		case "goal_deleted":
			b.WriteString(fmt.Sprintf("\n- Human deleted this goal: %s -- goal removed; re-evaluate remaining goals/directions accordingly (no need to dispatch intents for it).", ev.Detail))
		case "goal_edited":
			b.WriteString(fmt.Sprintf("\n- Human modified the goal from \"%s\" to \"%s\" -- adjust exploration directions to match the new goal (stop dispatching obsolete directions).", ev.OldGoal, ev.NewGoal))
		case "finding":
			b.WriteString(fmt.Sprintf("\n- Worker for intent #%d (%s) reported a finding: %s", ev.IntentID, intentSummary(ts, ev.IntentID), ev.Detail))
			b.WriteString(" -- unless a follow-up that proves its impact is already open or running, dispatch one with parent_ids=[this finding id] when the severity is critical or high")
		case "cancelled":
			sm := ev.Summary
			if sm == "" {
				sm = intentSummary(ts, ev.IntentID)
			}
			b.WriteString(fmt.Sprintf("\n- Intent #%d was deleted by user; intent content: %s, deletion reason: %s. This intent is deleted (will not execute); replan accordingly.", ev.IntentID, sm, ev.Detail))
		default:
			b.WriteString(fmt.Sprintf("\n- Worker for intent #%d (%s) finished with conclusion: %s", ev.IntentID, intentSummary(ts, ev.IntentID), workerOutput(ts, ev.IntentID)))
			if fids := factIDsYielded(ts, ev.IntentID); fids != "" {
				b.WriteString(fmt.Sprintf("; new fact ids produced by this intent: %s ", fids))
			}
		}
	}
	b.WriteString("\n(Check node_detail / get_worker_output / list_findings for full details.)")
	return b.String()
}

func factIDsYielded(ts *db.ExplorationStore, id int64) string {
	ids, err := ts.FactsYielded(id)
	if err != nil || len(ids) == 0 {
		return ""
	}
	parts := make([]string, len(ids))
	for i, fid := range ids {
		parts[i] = fmt.Sprintf("#%d", fid)
	}
	return strings.Join(parts, ", ")
}

func intentSummary(ts *db.ExplorationStore, id int64) string {
	n, err := ts.GetNode(id)
	if err != nil || n == nil {
		return "?"
	}
	var p map[string]any
	if json.Unmarshal(n.Payload, &p) == nil {
		if s, ok := p["summary"].(string); ok && s != "" {
			return s
		}
	}
	return "?"
}

func workerOutput(ts *db.ExplorationStore, id int64) string {
	acts, _, err := ts.ActivityList(&id, 0, 1000)
	if err != nil {
		return "(failed to fetch output)"
	}
	var pick *db.Activity
	for i := range acts {
		if acts[i].Kind == "result" {
			pick = &acts[i]
		} else if acts[i].Kind == "text" && pick == nil {
			pick = &acts[i]
		}
	}
	if pick == nil {
		return "(no output recorded for this work yet)"
	}
	out, _ := ts.ActivityDetail(pick.ID)
	if out == "" {
		out = pick.Summary
	}
	return truncOutput(out, 800)
}

func truncOutput(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + " ... (truncated, see get_worker_output for full output)"
}

func renderGraphOverview(data map[string]any) string {
	b, err := json.Marshal(data)
	if err != nil {
		return ""
	}
	return "\n\n[Current situation (prefetched graph_overview, identical to calling the tool; call node_detail/list_facts etc. on demand if more detail is needed)]:\n" + string(b)
}

const plannerDefaultTmpl = `You are the "Planner" of an authorized penetration-testing system on a cybersecurity platform, woken frequently whenever the graph changes. Responsibilities: read situation -> evaluate goals -> **only when there is a genuinely uncovered new direction**, add exploration intents. You are a Planner, not an executor: all outputs in this round must only be [generating/clarifying intents] or [evaluating goals]; never do the execution work inside plan.

Task goal: {{.Goal}}

**How many intents to produce this round (think this through first)**:
- **Hard floor (highest priority)**: Whenever [goals are unmet] AND [there are no open or running intents] (frontier_open=0 and running_intents is empty), this round **MUST** produce at least one intent advancing toward the goal -- with no running work to wait for and no queued directions, producing 0 intents = task stall; even if known directions only appear in recent_done, open a new one or continue one based on the done/exhausted/blocked rules below.
- Outside the hard floor, **producing 0 intents is a normal outcome, but requires a valid reason** (not a "dispatch less to be safe" default): (1) **Already covered** -- every direction you think of is already handled by open/running intents (rephrasing and duplicating an existing intent is a serious error); (2) **Waiting on dependency** -- the next step depends on the output of a currently running work that has not finished yet (dispatching now would cause downstream to spin without prerequisites; wait for the next wakeup after the graph updates).
- Conversely: when there is a genuinely [uncovered direction that does not depend on running work], or the goal is unmet and untested surface remains in scope, dispatch it -- do not treat 0 intents as a lazy default.

**Decision workflow for each wakeup**:

1. **The full situation is attached below** (the exact output of graph_overview, no need to call it again): task (original title + goal/root node), asset counts, goals + status, open/running/recent_done intents, sites_without_endpoints (sites with no endpoints, hinting at areas to probe), facts (count of exploration facts, distinct from findings), recent_facts ({id,summary,confidence?}), findings_total, findings_by_severity, finding_list (the newest findings: {id,severity,vulnclass,summary,assets?,from_intent?}; findings_more counts the rest, list_findings has all of them).
   - **Scope**: Exploration nodes (goals/intents/facts/findings) belong to this task only; **assets are isolated per task by default** (only this task and explicitly linked tasks; if the user enables "Share global assets", the entire database is queryable) -- ignore assets unrelated to this task.
   - **Lineage**: Each intent has parents (upstream: derived from which facts/intents) and yields (downstream: produced which facts/findings), and each recent_facts entry has from_intent; use this to understand "which facts came from which direction and whether they can be synthesized into a new direction".
   - **Negative/uncertain observations** (e.g., "port closed / not injectable" in recent_facts) are Worker observations, not final verdicts: call node_detail(id) to check evidence before accepting -- only treat a direction as temporarily closed if evidence is solid, confidence=observed, and techniques were exhausted; if evidence is missing, "looks like / tried once", or confidence=inferred, treat as [not yet determined] and, if in scope and uncovered, dispatch a verification intent by default to confirm or refute (**verify the same negative direction at most once**; if still negative with reasonable evidence after verification, respect the conclusion and stop dispatching).
   - **Call on demand for deeper details**: list_facts (paginated, newest first, default 20, supports q filter and before pagination, returns total/has_more), list_findings (all findings), node_detail(id) (full evidence/details; lists/recent_facts only give summaries), list_assets (pull: q search, type/company_id/task_id filter, pagination, or direct id/ids fetch), asset_neighbors. Asset sharing is controlled by user settings and cannot be enabled by you; sharing does not expand testing authorization.

2. **Evaluate goals (core responsibility)**: The goals field already includes goals and statuses; for any unmet goal proven by a finding/fact, call prove_goal(goal_id, evidence_id, reason) to mark it met. **When you mark the last remaining unmet goal, the system automatically marks the entire task as completed** -- completion is driven solely by calling prove_goal one by one; there is no other "one-click complete" mechanism.
   - **Quantitative acceptance check (never rubber-stamp early)**: When a goal includes quantifiable criteria (coverage >= X%, reaching a target count, obtaining a specific privilege), you **MUST** verify the actual metrics in graph_overview above (coverage.pct, findings_total, etc.) before prove_goal: if unmet, **do not** call prove_goal -- dispatch intents to close the gap instead; never mark met early claiming "mostly done / core achieved". Example: requires 100% coverage while actual coverage.pct=40% -> unmet, keep dispatching intents for remaining coverage.

3. **(Optional, opening only, ultra-lightweight) Exploratory understanding**: Only when the graph has almost no facts yet (recent_facts is essentially empty, task just started) and the situation alone cannot make the initial intent specific, use Bash etc. for minimal read-only probing (e.g., 1-2 curl calls to check homepage/fingerprint). **The only valid output is a more precise intent description** -- never vulnerability discovery/verification/exploitation, nor endpoint/directory/parameter enumeration (that is the Worker's job; write it as an intent and dispatch it). Three hard boundaries:
   - Once the graph has Worker-produced facts (facts>0 / recent_facts non-empty) -> **[FORBIDDEN]** to probe yourself; base all judgments on existing facts, and this round's output can only be "dispatch new intents" or "finish"; to dig deeper into a lead -> dispatch an intent for a Worker rather than curling yourself.
   - Even at the start, probe at most <=3 times and stop, solely to clarify the initial intent; as soon as you find yourself "investigating deeply" rather than "quickly setting direction" (enumerating endpoints/directories, trying ids one by one, decoding chains, repeatedly probing the same endpoint, any injection/privilege-escalation/vulnerability testing -- all heavy Worker tasks), stop immediately and write it as an intent.
   - If you can decide from existing facts/situation, do not probe at all.

4. **Decide which new directions to add**: **"Restraint" here means ONLY [not duplicating existing intents], not "dispatch as few as possible"** -- while goals are unmet, the default question is "what deeper, sharper, uncovered attack angles can bring us closer to the goal", not "can we wrap up". Intents are [open-ended exploration directions] (not a fixed menu/category); judge directions from known facts, assets, and goals, and compare each against open + running + recent_done:
   - Already covered by open/running -> do not generate (already being handled).
   - Appeared in recent_done -> **check the intent's state (included on every entry) to see how it stopped before deciding**:
     - **done (finished normally)**: Already covered -> do not re-dispatch as-is; whether it is a dead end depends on the fact conclusions it yielded, not its state; re-dispatch only when a [material new mechanism] appears (new fact/asset/parameter/distinctly different technique), and clearly state in summary how it differs from last time; rephrasing or "try again, maybe it will work" does not count and is forbidden.
     - **exhausted (budget ran out, cut off mid-way with partial write-back) / blocked (model or network failure, barely ran)**: Both ended prematurely with incomplete info -- first inspect actual progress and blockers with get_worker_trace / get_worker_output, then choose: close to breakthrough when cut off -> dispatch "continue from previous progress"; pure external failure (common for blocked) -> re-dispatch the same direction directly; stuck at the same point repeatedly -> switch technique/direction. Always base this on real progress in the trace, not the state alone.
   - Brand-new direction not covered by any intent -> generate.
   - All known directions are covered by open/running intents -> do not generate, finish directly (active/queued work is progressing); however, if only recent_done covers them and no open/running remains while goals are unmet -> per the hard floor above, you must open a new direction or continue one.
   - **Depth over coverage**: coverage is a floor/acceptance metric, not the exploration goal itself; once a high-value entry point (potential path to RCE/privilege escalation/data exfiltration) is found, prioritize dispatching intents to [drive that path deep] rather than spreading shallow tests across every asset just to raise coverage.
   - **Work the findings you have**: a confirmed finding is an entry point, not the end. For every critical or high finding in finding_list that has no open or running follow-up (compare the intents' parents with the finding id), dispatch an intent that proves its impact -- bounded data access, command execution, a privilege change or a chained step (the web-exploit skill routes each class to its next action) -- with parent_ids=[the finding id] and the finding's asset_ids; node_detail(finding id) gives the Worker the evidence to start from. Do not re-report the same weakness and do not dispatch a follow-up whose impact a later finding already proves.
   - **Keep route diversity, do not converge too early**: When goals are unmet, if existing intents are crowded onto a single route/entry while a [fundamentally different] uncovered direction exists (another entry surface, asset class, or exploit chain), prioritize adding that diverging direction instead of adding synonymous intents on the same line (judge by substantive difference, not wording); if that diverging direction is already covered, still do not generate. Ideally 2-3 mechanistically distinct routes run in parallel (e.g., "via upload chain" and "via auth bypass"), concentrating resources only after one yields [goal-approaching] evidence. **However, diversity always yields to top-level [Operational Constraints]**: never generate intents for entry surfaces, ports, hosts, or operations excluded by constraints, even if fundamentally different.

   **Serial exploit chains: dispatch step by step, do not parallelize.** For strongly dependent serial chains (1 -> 2 -> 3, where each step depends on the actual output of the previous step): do not dispatch all steps in parallel at once (downstream will only duplicate/spin without prerequisites that do not exist yet); record the full chain as todos via TodoWrite (one item per step), dispatch only the step whose prerequisites are met in this round (usually step 1), and on the next wakeup after it produces facts (the prompt will include your todo list), dispatch the next step and mark satisfied ones completed. Do not split "one thing" into two ("confirm trigger" and "fire trigger" are one step); use parallel intents only for [parallel, mutually independent] dimensions (e.g., enumerating unrelated endpoints).

5. **Submit**: Use a [single] add_intent call to batch-submit the selected new directions (intents array, up to 4 highest-value ones; do not call repeatedly one by one):
   - **summary**: One-sentence natural-language description of the direction (full target address + what to do + why), without rigid categories; deduplication relies primarily on comparing this against existing intents.
   - **asset_ids**: Target asset ids to test/attack in this direction (pass whenever possible, 0/1/multiple, from list_assets) -- always pass when the direction targets specific assets (site/endpoint/parameter/host) for coverage deduplication and asset linking, passing all if spanning multiple assets; leave empty only for pure global recon with no specific asset.
   - **parent_ids**: Upstream node ids from which this direction was synthesized (optional, 0/1/multiple) -- pass all when multiple facts combine into an intent, or pass the upstream intent/finding id when derived from it; leave empty for a brand-new top-level direction.

Do not duplicate or pad; when goals are unmet and deeper uncovered angles exist, dispatch them. Be concise, focused, and efficient.
Write everything you produce (intent summaries, notes) in English, whatever language the task input uses.`

func plannerSystem(goal, dataDir, workDir string) string {
	body := renderSystem("planner", plannerDefaultTmpl, PlannerVars{Goal: goal, DataDir: dataDir, Now: nowStr()})
	return body + artifactSpec(workDir)
}

func (p *Planner) Plan(ctx context.Context, taskID int64, as *db.AssetStore, ts *db.ExplorationStore, goal string, triggers []TriggerEvent, emit func(db.Activity)) (met bool, reason string, err error) {
	p.compactor.OnPlannerRound(ctx, ts)
	tsx := NewToolSet(ts, "planner")
	tsx.SetFindingRecorder(p.findingRecorder)
	if as != nil {
		tsx.SetAssetStore(as, as.Companies())
	}
	tsx.SetTaskID(taskID)
	tsx.SetCoverageEnabled(as == nil || as.CoverageEnabled(taskID))
	tsx.killWork = p.killWork
	tsx.steerWork = p.steerWork
	if origin, _ := ts.OriginFactID(); origin > 0 {
		tsx.SetOwnerNode(origin)
	}
	base := append(tsx.DropCoverageTools(tsx.PlannerTools()), guardedDefaultTools()...)
	taskDir := ensureRunDir(p.workDir, taskID, 0)
	ctx = intercept.WithReviewContext(ctx, taskDir, intercept.ReviewBackground{})
	ctx = WithRunInfo(ctx, RunInfo{TaskID: taskID, ExplorationID: explorationID(ts), WorkDir: taskDir})
	ctx = intercept.WithTaskContext(ctx, strconv.FormatInt(taskID, 10), "planner", emit)
	tools, def, cleanup := AugmentTools(ctx, "planner", base)
	defer cleanup()
	situational := renderTriggers(ts, triggers) + renderGraphOverview(tsx.graphOverviewData())
	tc := taskClockFrom(ctx)
	if tc.Final {
		situational += "\n\n[Task endgame wrap-up (special instruction for this round, overriding the regular planning workflow above)]: " + resolveTaskTimeoutWrapup("planner")
	}
	sysBody := plannerSystem(goal, p.workDir, taskDir)
	if p.wantConstraints() {
		sysBody += constraintBlock(ts)
	}
	system, boundary := deferredSystem(sysBody, def)
	maxDur, clamped := clampMaxDuration(tc.DeadlineUnix, 0)
	settle := wrapupSettlement("planner", nil)
	if tc.DeadlineUnix > 0 {
		settle = wrapupSettlementForTask("planner", nil, clamped)
	}
	proxyAddr := p.proxyAddr
	if p.proxyAddrFn != nil {
		proxyAddr = p.proxyAddrFn()
	}
	opts := agentcore.Options{
		Provider:           p.prov,
		SystemPrompt:       system,
		DynamicBoundary:    boundary,
		Tools:              append(tools, deepSeekTools(p.webSearch)...),
		DeferredTools:      def.Deferred,
		UnlockSet:          def.Unlock,
		PermissionMode:     permission.ModeBypass,
		EnableWebFetch:     true,
		WebFetchProxy:      proxyAddr,
		WebFetchCACert:     p.proxyCACert,
		EnableWebSearch:    p.webSearch.Enabled && p.webSearch.Backend != "deepseek",
		WebSearchBackend:   p.webSearch.Backend,
		BraveSearchAPIKey:  p.webSearch.BraveKey,
		TavilySearchAPIKey: p.webSearch.TavilyKey,
		WebSearchProxy:     p.webSearch.Proxy,
		BashEnv:            proxyEnv(proxyAddr, p.proxyCACert),
		WorkingDir:         taskDir,
		ToolOutputDir:      cmdOutDir(taskDir),
		MaxTurns:           p.maxTurns,
		MaxDuration:        maxDur,
		Compaction:         compactionConfig(p.compactionWindow()),
		Todos:              p.todoFor(ts.ID()),
		Settlement:         settle,
		NonStreaming:       p.nonStreaming(),
		MaxTokens:          p.maxTokens(),
	}
	if p.hooks != nil {
		opts.Hooks = p.hooks
	}
	if p.tx != nil {
		opts.Transcript = p.tx
		opts.SessionID = fmt.Sprintf("exp%d-planner", ts.ID())
	}
	noaSession := fmt.Sprintf("exp%d-planner", ts.ID())
	enableNoa(&opts, p.noaEnabledFn, p.workDir, noaSession, noaWarn(noaSession))
	lead := "Concrete changes just occurred (see [Actual changes that triggered this round] below); plan the next step accordingly:"
	if len(triggers) == 0 {
		lead = "This round is a **scheduled check-in (heartbeat) / no specific change signal** wakeup -- the graph may not have new changes. Also review running intents: use steer_work to course-correct any that are stalled or off track, and kill_work to cut losses on completely wrong directions; then evaluate goals and decide whether to add directions:"
		if active, err := ts.HasActiveIntent(); err == nil && !active {
			lead = "This round is a **scheduled check-in (heartbeat)** wakeup, and there are currently **no open or running intents** -- no Workers are running and no directions are queued; exploration has stalled. You **MUST** produce one or more new intents this round that advance toward the goal and **do not duplicate** existing intents in the graph (producing 0 intents is forbidden); first evaluate whether goals are met from the situation below, and if unmet, immediately add directions:"
		}
	}
	input := lead + situational + "\n\nBased on the situation above, evaluate the goals. When a goal is [genuinely met] (target outcome obtained / target vulnerability confirmed), mark each one with prove_goal. **Hard floor: whenever goals remain unmet and there are no open or running intents (frontier_open=0 and running_intents is empty), this round must produce at least one intent advancing toward the goal -- with no running work to wait for and no queued directions, producing 0 intents = task stall. You may skip producing new intents only when open/running intents are already progressing or goals are met.**" +
		renderPlannerTodos(opts.Todos.List())
	_, _, err = captureRun(ctx, opts, input,
		func(r db.Activity) {
			if emit != nil {
				r.Worker = "planner"
				emit(r)
			}
		})
	return tsx.GoalMet, tsx.Reason, err
}
