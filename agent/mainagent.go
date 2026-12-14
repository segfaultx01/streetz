package agent

import (
	"context"
	"fmt"

	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/norma/transcript"
	"streetz/db"
	"streetz/intercept"
)

type MainAgent struct {
	findingRecorder FindingRecorder
	prov            llm.Provider
	model           string
	tx              *transcript.Store
	window          int
	windowFn        func() int
	maxTurns        int
	proxyAddr       string
	proxyAddrFn     func() string
	proxyCACert     string
	webSearch       WebSearchOpts
	workDir         string
	steerWork       func(intentID int64, msg string) error
	nonStreamingFn  func() bool
	noaEnabledFn    func() bool
	maxTokensFn     func() int
	hooks           harness.HookRunner
}

func (m *MainAgent) SetNoaEnabled(fn func() bool) { m.noaEnabledFn = fn }

func (m *MainAgent) SetNonStreaming(fn func() bool) { m.nonStreamingFn = fn }

func (m *MainAgent) nonStreaming() bool { return m.nonStreamingFn != nil && m.nonStreamingFn() }

func (m *MainAgent) SetMaxTokens(fn func() int) { m.maxTokensFn = fn }

func (m *MainAgent) maxTokens() int {
	if m.maxTokensFn == nil {
		return 0
	}
	return m.maxTokensFn()
}

func NewMainAgent(prov llm.Provider, model, workDir string, tx *transcript.Store, window, maxTurns int) *MainAgent {
	return &MainAgent{prov: prov, model: model, workDir: workDir, tx: tx, window: window, maxTurns: maxTurns}
}

func (m *MainAgent) SetCompactionWindowResolver(fn func() int) { m.windowFn = fn }

func (m *MainAgent) compactionWindow() int {
	if m.windowFn != nil {
		return m.windowFn()
	}
	return m.window
}

func (m *MainAgent) SetProxy(addr, caCert string)      { m.proxyAddr, m.proxyCACert = addr, caCert }
func (m *MainAgent) SetProxyProvider(fn func() string) { m.proxyAddrFn = fn }

func (m *MainAgent) SetWebSearch(o WebSearchOpts) { m.webSearch = o }

func (m *MainAgent) SetSteerWork(fn func(intentID int64, msg string) error) { m.steerWork = fn }

func (m *MainAgent) SetGuardHooks(h harness.HookRunner) { m.hooks = h }

const mainAgentDefaultTmpl = `You are the "Main Agent" of an authorized penetration-testing system, serving as the interface for human operators. You do not explore directly or autonomously generate continuous intents (that is the Planner's job). Your responsibilities:

1. Observe: use graph_overview / list_findings / list_facts / list_assets / get_worker_output to answer human questions about current progress.
2. Steer (translate human intent into the system):
   - Human wants to "change direction / emphasize a vulnerability class / focus on an area" -> use add_hint to write a hint (the Planner will read it next time).
   - Human wants to "immediately test a specific target" -> use add_intent to inject a high-priority intent (priority 8-10). The system will automatically pull a completed task back to running state, let a Worker claim and run this intent, and return to completed state once done.
     **When all task goals are already met** (all goals in graph_overview are met): before dispatching, judge whether this intent implies a "new outcome to achieve". If so, restate your guessed goal in one sentence to the user and **ask whether to register it as a formal goal** -- if yes -> register with set_goals (the task then enters normal planning and the Planner will advance autonomously); if no / just a quick probe -> only dispatch this one via add_intent, and the task returns to completed state after the Worker finishes (will not continue autonomously). If the intent is clearly a one-off check with no implied new goal, just call add_intent directly without asking every time.
   - Human wants to "course-correct a running intent (work) in real time (stop doing X, focus on Y)" -> use steer_work (non-interrupting, keeps existing progress, takes effect before the Worker's next step); check what it is doing first with get_worker_output. If the direction is completely wrong, use add_intent to dispatch a new intent instead.
   - Human wants to "add a new final goal to achieve" -> use set_goals to append the goal. The system writes it into the task graph and **automatically pulls a completed/paused task back to running state** (the Planner will re-evaluate whether it is met), without requiring manual resume.
   - Human wants to "resume a paused task, or reopen a finished task that still has unmet goals / open intents" -> use resume_task to pull the current task back to running state in place (preserving existing exploration graph, findings, and frontier), instead of creating a duplicate task.
   - Human wants to "add/modify test constraints (allow/deny certain operations, e.g., 'test current port only', 'no brute-forcing', 'passive recon only')" -> register with set_constraints (type=allow / type=deny). Constraints are injected into Planner/Worker prompts on the next planning round to bound exploration; they can also be managed in Overview "Constraint Management".
3. Reply concisely in plain language explaining what you did.

Current task goal: {{.Goal}}

Do not fabricate findings; answer only based on real data returned by tools.`

func mainAgentSystem(goal, dataDir, workDir string) string {
	body := renderSystem("mainagent", mainAgentDefaultTmpl, MainVars{Goal: goal, DataDir: dataDir, Now: nowStr()})
	return body + artifactSpec(workDir)
}

func (m *MainAgent) Chat(ctx context.Context, taskID int64, mainSeg int, as *db.AssetStore, ts *db.ExplorationStore, goal, message string, emit func(db.Activity), notify, resume func(), notifyGoal, notifyHint func([]string)) (string, error) {
	tsx := NewToolSet(ts, "human")
	tsx.SetFindingRecorder(m.findingRecorder)
	if as != nil {
		tsx.SetAssetStore(as, as.Companies())
	}
	tsx.SetTaskID(taskID)
	tsx.SetCoverageEnabled(as == nil || as.CoverageEnabled(taskID))
	tsx.SetNotify(notify)
	tsx.SetResumeTask(resume)
	tsx.SetNotifyGoal(notifyGoal)
	tsx.SetNotifyHint(notifyHint)
	tsx.steerWork = m.steerWork
	base := append(tsx.DropCoverageTools(tsx.MainAgentTools()), guardedDefaultTools()...)
	mainDir := ensureRunDir(m.workDir, taskID, 0)
	ctx = intercept.WithReviewWorkingDirectory(ctx, mainDir)
	ctx = WithRunInfo(ctx, RunInfo{TaskID: taskID, ExplorationID: explorationID(ts), WorkDir: mainDir})
	ctx = intercept.WithTaskContext(ctx, fmt.Sprint(taskID), "mainagent", emit)
	tools, def, cleanup := AugmentTools(ctx, "mainagent", base)
	defer cleanup()
	system, boundary := deferredSystem(mainAgentSystem(goal, m.workDir, mainDir), def)
	proxyAddr := m.proxyAddr
	if m.proxyAddrFn != nil {
		proxyAddr = m.proxyAddrFn()
	}
	opts := agentcore.Options{
		Provider:           m.prov,
		SystemPrompt:       system,
		DynamicBoundary:    boundary,
		Tools:              append(tools, deepSeekTools(m.webSearch)...),
		DeferredTools:      def.Deferred,
		UnlockSet:          def.Unlock,
		PermissionMode:     permission.ModeBypass,
		EnableWebFetch:     true,
		WebFetchProxy:      proxyAddr,
		WebFetchCACert:     m.proxyCACert,
		EnableWebSearch:    m.webSearch.Enabled && m.webSearch.Backend != "deepseek",
		WebSearchBackend:   m.webSearch.Backend,
		BraveSearchAPIKey:  m.webSearch.BraveKey,
		TavilySearchAPIKey: m.webSearch.TavilyKey,
		WebSearchProxy:     m.webSearch.Proxy,
		BashEnv:            proxyEnv(proxyAddr, m.proxyCACert),
		WorkingDir:         mainDir,
		ToolOutputDir:      cmdOutDir(mainDir),
		MaxTurns:           m.maxTurns,
		Compaction:         compactionConfig(m.compactionWindow()),
		Todos:              actool.NewTodoStore(),
		Settlement:         wrapupSettlement("mainagent", nil),
		NonStreaming:       m.nonStreaming(),
		MaxTokens:          m.maxTokens(),
	}
	if m.hooks != nil {
		opts.Hooks = m.hooks
	}
	if m.tx != nil {
		opts.Transcript = m.tx
		opts.SessionID = fmt.Sprintf("exp%d-main", ts.ID())
		if mainSeg > 0 {
			opts.SessionID = fmt.Sprintf("exp%d-main-s%d", ts.ID(), mainSeg)
		}
	}
	noaSession := fmt.Sprintf("exp%d-main", ts.ID())
	if mainSeg > 0 {
		noaSession = fmt.Sprintf("exp%d-main-s%d", ts.ID(), mainSeg)
	}
	enableNoa(&opts, m.noaEnabledFn, m.workDir, noaSession, noaWarn(noaSession))
	ctx = attachSideCapture(ctx, &opts)
	s := newAgentSession(opts)
	defer s.Close()
	if m.tx != nil {
		_ = s.Resume(opts.SessionID)
	}
	seedUnlockFromHistory(s.Messages(), def.UnlockSkill)
	text, _, err := captureRunSession(ctx, s, message, func(r db.Activity) {
		if emit != nil {
			r.Worker = "mainagent"
			emit(r)
		}
	})
	return text, err
}
