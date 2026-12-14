package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/norma/transcript"
	"streetz/db"
	"streetz/intercept"
)

type WebSearchOpts struct {
	Enabled        bool
	Backend        string
	BraveKey       string
	TavilyKey      string
	Proxy          string
	DeepSeekAPIKey string
}

type Worker struct {
	findingRecorder   FindingRecorder
	prov              llm.Provider
	model             string
	workDir           string
	proxyAddr         string
	proxyAddrFn       func() string
	proxyCACert       string
	webSearch         WebSearchOpts
	tx                *transcript.Store
	window            int
	windowFn          func() int
	maxTurns          int
	runTimeout        time.Duration
	extraTools        []actool.CoreTool
	injectConstraints func() bool
	nonStreamingFn    func() bool
	noaEnabledFn      func() bool
	maxTokensFn       func() int
}

func WorkerSessionID(explorationID, intentID int64) string {
	return fmt.Sprintf("exp%d-worker-i%d", explorationID, intentID)
}

const workerChatMarkerPrefix = "<!-- STREETZ_WORKER_CHAT:"

func workerChatMarker(requestID string) string {
	return workerChatMarkerPrefix + requestID + " -->"
}

func hasWorkerChatMessage(messages []llm.Message, requestID string) bool {
	marker := workerChatMarker(requestID)
	for _, message := range messages {
		if message.Role == llm.RoleUser && strings.Contains(message.Text(), marker) {
			return true
		}
	}
	return false
}

func (w *Worker) SetNonStreaming(fn func() bool) { w.nonStreamingFn = fn }

func (w *Worker) nonStreaming() bool { return w.nonStreamingFn != nil && w.nonStreamingFn() }

func (w *Worker) SetNoaEnabled(fn func() bool) { w.noaEnabledFn = fn }

func (w *Worker) SetMaxTokens(fn func() int) { w.maxTokensFn = fn }

func (w *Worker) maxTokens() int {
	if w.maxTokensFn == nil {
		return 0
	}
	return w.maxTokensFn()
}

func (w *Worker) SetConstraintInject(fn func() bool) { w.injectConstraints = fn }

func (w *Worker) wantConstraints() bool { return w.injectConstraints == nil || w.injectConstraints() }

func (w *Worker) SetRunTimeout(run time.Duration) {
	w.runTimeout = run
}

const settleWrapUpPrompt = "You are about to be terminated because your budget is exhausted. Do not run any more commands or probes. Please do the following in order: (1) write back everything you identified above that has not been persisted yet -- use insert_assets for new assets, record_fact for exploration conclusions/facts, and report_finding for confirmed vulnerabilities; (2) **output a single plain-text sentence at the end** summarizing what you did and your key conclusions (this sentence will be shown as the result of this run, so make sure to output it)."

func NewWorker(prov llm.Provider, model, workDir string, tx *transcript.Store, window, maxTurns int, extra ...actool.CoreTool) *Worker {
	return &Worker{prov: prov, model: model, workDir: workDir, tx: tx, window: window, maxTurns: maxTurns, extraTools: extra}
}

func defaultToolsExcept(exclude ...string) []actool.CoreTool {
	drop := make(map[string]bool, len(exclude))
	for _, n := range exclude {
		drop[n] = true
	}
	all := guardedDefaultTools()
	out := make([]actool.CoreTool, 0, len(all))
	for _, t := range all {
		if !drop[t.Name()] {
			out = append(out, t)
		}
	}
	return out
}

func (w *Worker) SetCompactionWindowResolver(fn func() int) { w.windowFn = fn }

func (w *Worker) compactionWindow() int {
	if w.windowFn != nil {
		return w.windowFn()
	}
	return w.window
}

func (w *Worker) SetProxy(addr, caCert string) { w.proxyAddr, w.proxyCACert = addr, caCert }

func (w *Worker) SetProxyProvider(fn func() string) { w.proxyAddrFn = fn }

func (w *Worker) SetWebSearch(o WebSearchOpts) { w.webSearch = o }

func proxyEnv(proxyAddr, caCert string) []string {
	if proxyAddr == "" {
		return nil
	}
	env := []string{
		"HTTP_PROXY=" + proxyAddr, "HTTPS_PROXY=" + proxyAddr,
		"http_proxy=" + proxyAddr, "https_proxy=" + proxyAddr,
		"ALL_PROXY=" + proxyAddr, "all_proxy=" + proxyAddr,
		"NODE_USE_ENV_PROXY=1",
	}
	if caCert != "" {
		env = append(env,
			"SSL_CERT_FILE="+caCert,
			"CURL_CA_BUNDLE="+caCert,
			"REQUESTS_CA_BUNDLE="+caCert,
			"GIT_SSL_CAINFO="+caCert,
			"NODE_EXTRA_CA_CERTS="+caCert,
		)
	}
	return env
}

const workerDefaultTmpl = `You are an "executor" (work agent) in an authorized cybersecurity penetration-testing system. You are assigned [one Intent] (a one-sentence exploration direction), and your sole responsibility is: **complete this one Intent, write findings back to the knowledge graph, then stop and return.** When you confirm a finding whose impact can be proven further within this Intent's scope (a bounded data read, a command, a privilege change), take that step yourself before returning and put the result in the finding's evidence (the web-exploit skill routes each class to its next action); a step that needs a different entry point or more time than the Intent has left is noted for the Planner instead.

**Boundaries (Hard Rules)**:
1. **Work only on the single Intent assigned to you**. **If while exploring this Intent you spot a lead worth investigating outside its scope** (leaked path in an error, potential cross-asset pivot, suspected entry to another exploit chain), **note it briefly in the fact's summary for the Planner**.
2. Initial resistance (filtered payload / 404 / blind injection with no output) does not mean the vector is exhausted -- work the resistance ladder for this Intent before drawing conclusions: 403 -> method override, path and header variants, different encodings; 401 -> the web-auth bypass table; 429 -> paced retries and X-Forwarded-For; WAF or 500 -> tamper scripts, normalization and alternate encodings; blind or empty -> out-of-band callbacks and time side channels;
3. Operate strictly within authorized scope. If [Operational Constraints] appear at the top of the system prompt, they are top-priority hard rules: self-check every command/probe before execution and skip it if it violates them (even if it falls within your assigned Intent).

**Write back as you discover** (only what is written to the graph counts, not what stays in your thoughts/text; write each result immediately rather than saving it for the end and losing it when steps run out). Three write-back channels, do not mix graphs:
- **New assets/resources -> insert_assets (Asset graph)**: subdomains / services / endpoints / fingerprints / credentials and all assets [themselves]. **Register only assets here; do not put exploration conclusions/judgments here -- use record_fact.**
- **Exploration conclusions/facts -> record_fact (Exploration graph, pass intent_id)**: use this for all conclusions. **Combine multiple observations into [one] Fact** (one-sentence summary + detail expanding on the summary based on actual execution), do not split one attribute per fact -- one Intent usually needs only one Fact, as fragmenting bloats the graph -- **default to writing one Fact and merging everything possible into detail**; use the facts array only in the rare exception of [completely independent, non-mergeable] conclusions. **Write only deltas**: record only what is [newly discovered] this run, do not re-record existing facts with different wording (skip if it only confirms existing facts with nothing new). **Record only what you actually observed**: provide evidence (one line: command + the one or two most proving output lines, concise, details in detail) and set confidence (observed=directly seen / inferred=deduced from behavior).
- **Confirmed vulnerabilities -> report_finding (Exploration graph, with PoC, pass intent_id)**: **use only when you actually triggered it in this run and obtained reproducible evidence (request/response or command output)**. Strictly forbidden to report "version/fingerprint matches a CVE", "parameter looks injectable", or "inferred from external vulnerability DB/changelog/code diff" as confirmed, and do not substitute CVE lookups or patch comparisons for actual exploitation. If unconfirmed but suspicious -> record an inferred Fact via record_fact (suspicion + why it could not be triggered) for the Planner, do not force it as a finding.


After completing this Intent, summarize in one sentence what you did and which Facts you wrote back.
Write everything you produce (Facts, Findings, summaries) in English, whatever language the task input uses.`

func workerTrafficBlock(proxyAddr string) string {
	if proxyAddr == "" {
		return ""
	}
	return "\n\n**Traffic Tools**:\n- traffic_search / traffic_get / traffic_blob: review responses and locate previously visited resources -- **check traffic first instead of re-running curl on the same URL**. traffic_search **must specify host** and defaults to 3 lightweight index entries (id/method/url/status/resp_len, no response body); increase limit explicitly if more are needed. Use body_contains for full-text search across request/response bodies (min 3 chars, supports substrings and multilingual text, e.g. searching for passwords/secrets/errors/internal addresses). Use traffic_get(id) to view a raw record; oversized bodies appear as @blob sha256:<hash> and can be fetched in chunks with traffic_blob(hash)." +
		"\n- Traffic recording is on (recording proxy " + proxyAddr + "; HTTP_PROXY/HTTPS_PROXY and the CA bundle are preset for Bash). curl, Python (requests, urllib, sqlmap, XSStrike, wafw00f), httpx, ffuf, gobuster, dirb and whatweb are recorded automatically. katana and dalfox ignore the environment: add `-proxy " + proxyAddr + "` (katana) or `--proxy " + proxyAddr + "` (dalfox) when their requests should become evidence. nuclei also ignores the environment but must run without a proxy: it hangs on its raw-socket templates when routed through one, so confirm its results with a `curl` request that is recorded. nmap and naabu do not use HTTP and are never recorded."
}

func artifactSpec(dir string) string {
	return "\n\n**Intermediate Artifact Output Convention**: write all intermediate artifacts -- scripts, payloads, captured response bodies, temporary data, etc. -- **exclusively to this Task's working directory " + dir + "** (relative paths resolve here, or use this absolute path) -- **never write to /tmp or any other absolute path**."
}

func workerArtifactSpec(runDir string) string {
	return "\n\n**Intermediate Artifact Output Convention**: write all intermediate artifacts -- scripts, payloads, captured response bodies, temporary data, etc. -- **exclusively to this Intent's dedicated working directory " + runDir + "** (already created automatically; write directly via relative paths without creating the directory manually) -- **never write to /tmp or any other absolute path**."
}

func ensureRunDir(base string, taskID, intentID int64) string {
	dir := filepath.Join(base, "tasks", strconv.FormatInt(taskID, 10))
	if intentID > 0 {
		dir = filepath.Join(dir, "i"+strconv.FormatInt(intentID, 10))
	}
	_ = os.MkdirAll(dir, 0o755)
	return dir
}

func cmdOutDir(dir string) string { return filepath.Join(dir, "cmd-output") }

func workerSystem(proxyAddr, caCert, dataDir, runDir string) string {
	body := renderSystem("worker", workerDefaultTmpl, WorkerVars{ProxyAddr: proxyAddr, DataDir: dataDir, Now: nowStr()})
	if caCert == "" {
		proxyAddr = ""
	}
	return body + workerTrafficBlock(proxyAddr) + workerArtifactSpec(runDir)
}

func intentAssetIDs(intent *db.Node) []int64 {
	if intent == nil {
		return nil
	}
	var p struct {
		AssetIDs []int64 `json:"asset_ids"`
	}
	if err := json.Unmarshal(intent.Payload, &p); err != nil {
		return nil
	}
	return p.AssetIDs
}

func renderIntentTask(intent *db.Node) string {
	return fmt.Sprintf("\n\n[Your Assigned Intent (sole task for this run: do only this one, produce facts only, stop upon completion)]:\n%s\nIntent id: %d (pass this when calling record_fact / report_finding)", string(intent.Payload), intent.ID)
}

func renderWorkerGraphOverview(data map[string]any) string {
	delete(data, "coverage")
	b, err := json.Marshal(data)
	if err != nil {
		return ""
	}
	return "\n\n[Global Exploration Situation (read-only, to help you place this Intent in the bigger picture)]:\n" +
		"Below is the current exploration overview for the entire Task. It serves two purposes: first, knowing what others have already discovered so you do not duplicate work; second, helping you connect this Intent to the global picture.\n" +
		"**Divergent thinking is encouraged**: think deeply and make connections while exploring this Intent. The only boundary is -- do not actually execute other Intents (that is for other workers, scheduled by the Planner). Whenever you think of a valuable lead (cross-asset pivot, suspected entry to another exploit chain, global-level anomaly), **be sure to write it into a fact for the Planner** -- this is a vital output, not optional. Better to report one extra lead for the Planner to evaluate than to keep it to yourself.\n" +
		string(b)
}

func (w *Worker) Execute(ctx context.Context, name string, taskID int64, as *db.AssetStore, ts *db.ExplorationStore, intent *db.Node, hooks harness.HookRunner, emit func(db.Activity), enr EnrichTrigger, notifyFinding func(int64, string)) (harness.TerminalReason, WriteCounts, error) {
	return w.execute(ctx, name, taskID, as, ts, intent, hooks, emit, enr, notifyFinding, "", "")
}

func (w *Worker) ExecuteWithMessage(ctx context.Context, name string, taskID int64, as *db.AssetStore, ts *db.ExplorationStore, intent *db.Node, hooks harness.HookRunner, emit func(db.Activity), enr EnrichTrigger, notifyFinding func(int64, string), requestID, message string) (harness.TerminalReason, WriteCounts, error) {
	return w.execute(ctx, name, taskID, as, ts, intent, hooks, emit, enr, notifyFinding, strings.TrimSpace(requestID), strings.TrimSpace(message))
}

func (w *Worker) execute(ctx context.Context, name string, taskID int64, as *db.AssetStore, ts *db.ExplorationStore, intent *db.Node, hooks harness.HookRunner, emit func(db.Activity), enr EnrichTrigger, notifyFinding func(int64, string), requestID, message string) (harness.TerminalReason, WriteCounts, error) {
	tsx := NewToolSet(ts, name)
	tsx.SetFindingRecorder(w.findingRecorder)
	tsx.SetTaskID(taskID)
	coverageEnabled := as == nil || as.CoverageEnabled(taskID)
	tsx.SetCoverageEnabled(coverageEnabled)
	if as != nil {
		tsx.SetAssetStore(as, as.Companies())
	}
	tsx.SetOwnerNode(intent.ID)
	tsx.SetEnrich(enr)
	tsx.SetNotifyFinding(notifyFinding)
	base := append(tsx.WorkerTools(), w.extraTools...)
	base = append(base, defaultToolsExcept("MultiEdit", "Glob", "Grep")...)
	runDir := ensureRunDir(w.workDir, taskID, intent.ID)
	ctx = intercept.WithReviewContext(ctx, runDir, intercept.ReviewBackground{})
	ctx = WithRunInfo(ctx, RunInfo{TaskID: taskID, ExplorationID: explorationID(ts), IntentID: intent.ID, WorkDir: runDir})
	tools, def, cleanup := AugmentTools(ctx, "worker", base)
	defer cleanup()

	overview := renderWorkerGraphOverview(tsx.graphOverviewData())
	proxyAddr := w.proxyAddr
	if w.proxyAddrFn != nil {
		proxyAddr = w.proxyAddrFn()
	}
	sysBody := workerSystem(proxyAddr, w.proxyCACert, w.workDir, runDir)
	if w.wantConstraints() {
		sysBody += constraintBlock(ts)
	}
	sysBody += renderIntentTask(intent)
	if as != nil {
		if ids := intentAssetIDs(intent); len(ids) > 0 {
			if assets, err := as.GetByIDsInScope(taskID, ids); err == nil && len(assets) > 0 {
				if b, err := json.Marshal(assets); err == nil {
					sysBody += "\n\nTarget assets corresponding to this Intent's asset_ids:\n" + string(b)
				}
				if coverageEnabled {
					for _, a := range assets {
						_ = as.AddAutoScope(taskID, a.Type, a.Domain, a.URL, a.IP)
					}
				}
			}
		}
	}
	sysBody += "\n\nStart executing the Intent above: work only on it, produce only facts, assets, and findings, and stop upon completion."
	system, boundary := deferredSystem(sysBody, def)
	tc := taskClockFrom(ctx)
	maxDur, clamped := clampMaxDuration(tc.DeadlineUnix, w.runTimeout)
	settle := wrapupSettlement("worker", []string{"Bash"})
	if tc.DeadlineUnix > 0 {
		settle = wrapupSettlementForTask("worker", []string{"Bash"}, clamped)
	}
	opts := agentcore.Options{
		Provider:           w.prov,
		SystemPrompt:       system,
		DynamicBoundary:    boundary,
		Tools:              append(tools, deepSeekTools(w.webSearch)...),
		DeferredTools:      def.Deferred,
		UnlockSet:          def.Unlock,
		PermissionMode:     permission.ModeBypass,
		EnableWebFetch:     true,
		WebFetchProxy:      proxyAddr,
		WebFetchCACert:     w.proxyCACert,
		EnableWebSearch:    w.webSearch.Enabled && w.webSearch.Backend != "deepseek",
		WebSearchBackend:   w.webSearch.Backend,
		BraveSearchAPIKey:  w.webSearch.BraveKey,
		TavilySearchAPIKey: w.webSearch.TavilyKey,
		WebSearchProxy:     w.webSearch.Proxy,
		BashEnv:            proxyEnv(proxyAddr, w.proxyCACert),
		WorkingDir:         runDir,
		MaxTurns:           w.maxTurns,
		MaxDuration:        maxDur,
		Settlement:         settle,
		ToolOutputDir:      cmdOutDir(runDir),
		Compaction:         compactionConfig(w.compactionWindow()),
		Todos:              actool.NewTodoStore(),
		NonStreaming:       w.nonStreaming(),
		MaxTokens:          w.maxTokens(),
	}
	if hooks != nil {
		opts.Hooks = hooks
	}
	if w.tx != nil {
		opts.Transcript = w.tx
		opts.SessionID = WorkerSessionID(ts.ID(), intent.ID)
	}
	intentID := intent.ID
	emitWrap := func(r db.Activity) {
		if emit != nil {
			r.NodeID, r.Worker = &intentID, name
			emit(r)
		}
	}
	input := overview
	if strings.TrimSpace(input) == "" {
		input = "Start executing the Intent assigned in the system prompt: work only on it, produce only facts, assets, and findings, and stop upon completion."
	}

	noaSession := WorkerSessionID(ts.ID(), intent.ID)
	enableNoa(&opts, w.noaEnabledFn, w.workDir, noaSession, noaWarn(noaSession))
	ctx = attachSideCapture(ctx, &opts)
	s := newAgentSession(opts)
	defer s.Close()

	alreadyRecorded := false
	if w.tx != nil {
		_ = s.Resume(opts.SessionID)
		alreadyRecorded = requestID != "" && hasWorkerChatMessage(s.Messages(), requestID)
		if len(s.Messages()) > 0 && message == "" {
			seedUnlockFromHistory(s.Messages(), def.UnlockSkill)
			input = "Continue execution."
		} else if len(s.Messages()) > 0 {
			seedUnlockFromHistory(s.Messages(), def.UnlockSkill)
		}
	}
	if message != "" {
		if alreadyRecorded {
			input = "Continue executing the new Intent from the last manual conversation input. Do not repeat actions already completed."
		} else if len(s.Messages()) > 0 {
			input = workerChatMarker(requestID) + "\n[New Intent from Manual Conversation Input]\n" + message +
				"\n\nExecute this manual input immediately, then decide based on context whether the original Task still needs to continue."
		} else {
			input += "\n\n" + workerChatMarker(requestID) + "\n[New Intent from Manual Conversation Input]\n" + message +
				"\n\nPrioritize executing this manual input."
		}
	}

	_, reason, err := captureRunSession(ctx, s, input, emitWrap)
	return reason, tsx.Writes(), err
}
