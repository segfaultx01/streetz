package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
	"streetz/agent"
	"streetz/db"
	"streetz/intercept"
)

type retestProvider struct {
	complete func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error)
}

func (p retestProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return p.complete(ctx, req)
}
func (p retestProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		yield(llm.StreamEvent{}, errors.New("test expects non-streaming"))
	}
}

func newRetestServer(t *testing.T) (*Server, int64) {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("test postgres not configured")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	td := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{ctx: ctx, m: &Manager{pg: pg, dir: td, tasks: map[string]*Task{}},
		chatBusy: map[string]bool{}, chatCancel: map[string]context.CancelCauseFunc{}}
	if err := s.seedFindingRetester(); err != nil {
		t.Fatal(err)
	}
	fid, err := pg.AddFinding(0, 0, "retest-server", "Retest test", "high", "summary", "original proof", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	oldAugment, oldResolve, oldPrompt := agent.ToolAugment, agent.ToolResolve, agent.PromptOverride
	agent.ToolAugment = func(context.Context, string) ([]actool.CoreTool, agent.DeferredInfo, func()) {
		return s.findingRetestTools(), agent.DeferredInfo{}, func() {}
	}
	agent.ToolResolve = nil
	agent.PromptOverride = func(string) (string, bool) { return agent.RetesterDefaultPrompt, true }
	t.Cleanup(func() {
		cancel()
		waitRetestIdle(t, s)
		agent.ToolAugment, agent.ToolResolve, agent.PromptOverride = oldAugment, oldResolve, oldPrompt
		_, _ = pg.Exec(`DELETE FROM conversations WHERE id IN (SELECT conversation_id FROM finding_retests WHERE finding_id=$1)`, fid)
		_, _ = pg.DeleteFinding(fid)
		pg.Close()
	})
	return s, fid
}

func setRetestProvider(s *Server, p retestProvider) {
	s.chatAgent = agent.NewChatAgent(p, "test", s.m.dir, nil, 10000)
	s.chatAgent.SetNonStreaming(func() bool { return true })
}

func retestRequest(handler http.HandlerFunc, method string, id int64, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "/", strings.NewReader(body))
	r.SetPathValue("id", strconv.FormatInt(id, 10))
	w := httptest.NewRecorder()
	handler(w, r)
	return w
}

func waitRetestIdle(t *testing.T, s *Server) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		s.chatMu.Lock()
		n := len(s.chatBusy)
		s.chatMu.Unlock()
		if n == 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Error("conversation did not become idle")
}

func TestRetestActiveStatusLifecycle(t *testing.T) {
	s, fid := newRetestServer(t)
	check := func(want string, conversationID int64) {
		t.Helper()
		w := retestRequest(s.listActiveFindingRetests, http.MethodGet, 0, "")
		if w.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
		}
		var body struct {
			Retests []db.ActiveFindingRetest `json:"retests"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		var matches []db.ActiveFindingRetest
		for _, item := range body.Retests {
			if item.FindingID == fid {
				matches = append(matches, item)
			}
		}
		if want == "" {
			if len(matches) != 0 {
				t.Fatalf("terminal retest still active: %+v", matches)
			}
		} else if len(matches) != 1 || matches[0].Status != want || matches[0].ConversationID != conversationID {
			t.Fatalf("active=%+v want status=%s conversation=%d", matches, want, conversationID)
		}
		for _, field := range []string{`"snapshot"`, `"evidence"`, `"notes"`, `"summary"`} {
			if strings.Contains(w.Body.String(), field) {
				t.Fatalf("status response leaks %s", field)
			}
		}
	}
	check("", 0)
	for _, terminal := range []string{"completed", "failed", "stopped"} {
		r, c, _, err := s.m.pg.CreateFindingRetest(t.Context(), fid, "private notes", db.RetestModeRetest)
		if err != nil {
			t.Fatal(err)
		}
		check("pending", c.ID)
		if _, err := s.m.pg.StartFindingRetest(t.Context(), r.ID); err != nil {
			t.Fatal(err)
		}
		check("running", c.ID)
		if terminal == "completed" {
			if err := s.m.pg.RecordFindingRetestResult(t.Context(), c.ID, db.RetestResult{Verdict: "fixed", Summary: "summary", Evidence: "proof", Baseline: "control"}); err != nil {
				t.Fatal(err)
			}
			check("running", c.ID)
		}
		if err := s.m.pg.FinishFindingRetest(r.ID, terminal, ""); err != nil {
			t.Fatal(err)
		}
		check("", 0)
	}
}

func TestRetestHTTPThroughConversationAndTools(t *testing.T) {
	s, fid := newRetestServer(t)
	entered, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	setRetestProvider(s, retestProvider{complete: func(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		n := calls.Add(1)
		if n == 1 {
			close(entered)
			select {
			case <-release:
			case <-ctx.Done():
				return llm.Message{}, "", llm.Usage{}, ctx.Err()
			}
		}
		name, input := "get_finding_retest_context", `{}`
		if n == 2 {
			serialized, _ := json.Marshal(req.Messages)
			if !bytes.Contains(serialized, []byte("original proof")) {
				t.Error("agent did not receive source evidence")
			}
			name, input = "record_finding_retest_result", `{"verdict":"inconclusive","summary":"Missing test login session","evidence":"Reviewed original evidence; currently lacking a valid login session to confirm remediation status."}`
		}
		if n > 2 {
			return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("Retest verdict saved")}}, "end_turn", llm.Usage{}, nil
		}
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: strconv.Itoa(int(n)), Name: name, Input: json.RawMessage(input)}}}, "tool_use", llm.Usage{}, nil
	}})
	w := retestRequest(s.startFindingRetest, "POST", fid, `{"notes":"Verify original endpoint only"}`)
	if w.Code != 202 {
		t.Fatalf("create: %d %s", w.Code, w.Body)
	}
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("provider not called")
	}
	dup := retestRequest(s.startFindingRetest, "POST", fid, `{}`)
	if dup.Code != 200 || !strings.Contains(dup.Body.String(), `"created":false`) {
		t.Fatalf("duplicate %d %s", dup.Code, dup.Body)
	}
	close(release)
	waitRetestIdle(t, s)
	rows, err := s.m.pg.ListFindingRetests(fid)
	if err != nil || len(rows) != 1 || rows[0].Status != "completed" || rows[0].Verdict != "inconclusive" {
		t.Fatalf("history=%+v err=%v", rows, err)
	}
	if calls.Load() != 3 {
		t.Fatal("unexpected LLM calls", calls.Load())
	}
	f, _ := s.m.pg.GetFinding(fid)
	if f.Status != db.FindingPending || f.Evidence != "original proof" {
		t.Fatal("source modified")
	}
	listing := retestRequest(s.listFindingRetests, "GET", fid, "")
	if listing.Code != 200 || strings.Contains(listing.Body.String(), `"snapshot"`) {
		t.Fatalf("history %d %s", listing.Code, listing.Body)
	}
	res, err := s.findingRetestTools()[1].Call(intercept.WithConvID(t.Context(), *rows[0].ConversationID), json.RawMessage(`{"verdict":"fixed","summary":"bad overwrite","evidence":"bad"}`), nil)
	if err != nil || !res.IsError {
		t.Fatal("sealed result accepted", res, err)
	}
}

func TestRetestStopsFailuresAndNoVerdict(t *testing.T) {
	for _, mode := range []string{"stop", "failure", "no_verdict"} {
		t.Run(mode, func(t *testing.T) {
			s, fid := newRetestServer(t)
			setRetestProvider(s, retestProvider{complete: func(ctx context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
				if mode == "stop" {
					<-ctx.Done()
					return llm.Message{}, "", llm.Usage{}, ctx.Err()
				}
				if mode == "failure" {
					return llm.Message{}, "", llm.Usage{}, errors.New("test model failed")
				}
				return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("Verdict not saved")}}, "end_turn", llm.Usage{}, nil
			}})
			w := retestRequest(s.startFindingRetest, "POST", fid, `{}`)
			if w.Code != 202 {
				t.Fatalf("create %d %s", w.Code, w.Body)
			}
			if mode == "stop" {
				var body struct {
					Retest db.FindingRetest `json:"retest"`
				}
				_ = json.Unmarshal(w.Body.Bytes(), &body)
				stop := retestRequest(s.pgStopConversation, "POST", *body.Retest.ConversationID, `{}`)
				if stop.Code != 200 || !strings.Contains(stop.Body.String(), "stopping") {
					t.Fatalf("immediate stop: %d %s", stop.Code, stop.Body)
				}
			}
			waitRetestIdle(t, s)
			rows, _ := s.m.pg.ListFindingRetests(fid)
			want := "failed"
			if mode == "stop" {
				want = "stopped"
			}
			if len(rows) != 1 || rows[0].Status != want || rows[0].Error == "" {
				t.Fatalf("expected %s: %+v", want, rows)
			}
		})
	}
}

func TestRetestFixedUpdatesFindingThroughConversation(t *testing.T) {
	s, fid := newRetestServer(t)
	var calls atomic.Int32
	setRetestProvider(s, retestProvider{complete: func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		if calls.Add(1) == 1 {
			return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: "fixed-result", Name: "record_finding_retest_result", Input: json.RawMessage(`{"verdict":"fixed","summary":"Fix verified","evidence":"Original trigger condition no longer works while normal baseline remains functional.","baseline":"Fresh session control returns 200; original payload now returns 401."}`)}}}, "tool_use", llm.Usage{}, nil
		}
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("Verdict saved")}}, "end_turn", llm.Usage{}, nil
	}})
	w := retestRequest(s.startFindingRetest, "POST", fid, `{}`)
	if w.Code != http.StatusAccepted {
		t.Fatalf("create: %d %s", w.Code, w.Body)
	}
	waitRetestIdle(t, s)
	f, err := s.m.pg.GetFinding(fid)
	if err != nil || f.Status != db.FindingFixed || f.Evidence != "original proof" {
		t.Fatalf("fixed finding=%+v err=%v", f, err)
	}
	w = retestRequest(s.patchFinding, "PATCH", fid, `{"status":"fixed"}`)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"status":"fixed"`) {
		t.Fatalf("manual fixed: %d %s", w.Code, w.Body)
	}
}

func TestRetestValidationSeedingAndScope(t *testing.T) {
	s, fid := newRetestServer(t)
	for _, tc := range []struct {
		id   int64
		body string
		code int
	}{{0, `{}`, 400}, {fid, `{`, 400}, {fid, `{"notes":"` + strings.Repeat("text", 4001) + `"}`, 400}, {999999999, `{}`, 404}, {fid, `{}`, 503}} {
		w := retestRequest(s.startFindingRetest, "POST", tc.id, tc.body)
		if w.Code != tc.code {
			t.Fatalf("code=%d want=%d %s", w.Code, tc.code, w.Body)
		}
	}
	rows, _ := s.m.pg.ListFindingRetests(fid)
	if len(rows) != 0 {
		t.Fatal("invalid request created state")
	}
	for _, tool := range s.findingRetestTools() {
		res, err := tool.Call(t.Context(), json.RawMessage(`{"verdict":"fixed","summary":"x","evidence":"y"}`), nil)
		if err != nil || !res.IsError {
			t.Fatal("unassociated conversation accepted", tool.Name(), res, err)
		}
	}
	a, _ := s.m.pg.GetAgentByKey(db.FindingRetestAgentKey)
	if a == nil || a.Builtin {
		t.Fatal("missing editable retester")
	}
	var triggers int
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM agent_triggers WHERE agent_key=$1`, db.FindingRetestAgentKey).Scan(&triggers); err != nil || triggers != 0 {
		t.Fatal("unexpected automatic trigger", triggers, err)
	}
	if _, err := s.m.pg.SavePrompt(a.ID, "customized retest prompt", "test", "test"); err != nil {
		t.Fatal(err)
	}
	if err := s.seedFindingRetester(); err != nil {
		t.Fatal(err)
	}
	var prompt string
	if err := s.m.pg.QueryRow(`SELECT p.template_text FROM agent_prompts p JOIN agents a ON a.current_prompt_id=p.id WHERE a.key=$1`, a.Key).Scan(&prompt); err != nil || prompt != "customized retest prompt" {
		t.Fatal("seed overwrote prompt", prompt, err)
	}
	_, _ = s.m.pg.SavePrompt(a.ID, agent.RetesterDefaultPrompt, "restore", "test")
}

func TestReproduceRunStoresScriptCommandAndOutput(t *testing.T) {
	s, fid := newRetestServer(t)
	var convID int64
	var calls atomic.Int32
	setRetestProvider(s, retestProvider{complete: func(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		n := calls.Add(1)
		name, input := "get_finding_retest_context", `{}`
		switch n {
		case 2:
			name, input = "record_finding_retest_result", `{"verdict":"reproduced","summary":"no script","evidence":"none","impact":"PII: 2 fields","baseline":"401 without token"}`
		case 3:
			serialized, _ := json.Marshal(req.Messages)
			if !bytes.Contains(serialized, []byte("requires the reproduction script")) {
				t.Error("reproduced verdict without a script was accepted")
			}
			dir := filepath.Join(s.m.dir, "sessions", s.convBusyKey(convID))
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			script := "print('RESULT: admin session forged')\n"
			if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("repro_finding_%d.py", fid)), []byte(script), 0o644); err != nil {
				t.Fatal(err)
			}
			raw, _ := json.Marshal(map[string]string{"verdict": "reproduced", "summary": "Forged session works", "evidence": "## Run\nScript forged the session.",
				"impact": "KIND: pii; name, e-mail and 5 reward codes of uid 1", "baseline": "GET /me with no token returns 401; the forged token returns 200", "caveats": "PATCHed the name and restored it",
				"script_path": fmt.Sprintf("repro_finding_%d.py", fid), "command": fmt.Sprintf("python3 repro_finding_%d.py", fid), "output": "HTTP 200\nIMPACT: KIND: pii; name, e-mail\nRESULT: admin session forged"})
			name, input = "record_finding_retest_result", string(raw)
		case 4:
			return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("Verdict saved")}}, "end_turn", llm.Usage{}, nil
		}
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: strconv.Itoa(int(n)), Name: name, Input: json.RawMessage(input)}}}, "tool_use", llm.Usage{}, nil
	}})
	w := retestRequest(s.startFindingRetest, "POST", fid, `{"mode":"reproduce"}`)
	if w.Code != http.StatusAccepted {
		t.Fatalf("create: %d %s", w.Code, w.Body)
	}
	var body struct {
		Retest db.FindingRetest `json:"retest"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || body.Retest.Mode != db.RetestModeReproduce {
		t.Fatalf("start body %s err=%v", w.Body, err)
	}
	convID = *body.Retest.ConversationID
	waitRetestIdle(t, s)
	rows, err := s.m.pg.ListFindingRetests(fid)
	if err != nil || len(rows) != 1 {
		t.Fatalf("history=%+v err=%v", rows, err)
	}
	r := rows[0]
	if r.Status != "completed" || r.Verdict != "reproduced" || r.Mode != db.RetestModeReproduce {
		t.Fatalf("run=%+v", r)
	}
	if r.Command != fmt.Sprintf("python3 repro_finding_%d.py", fid) || r.Output != "HTTP 200\nIMPACT: KIND: pii; name, e-mail\nRESULT: admin session forged" || !strings.HasPrefix(r.Script, "print('RESULT: admin session forged')") {
		t.Fatalf("script details not stored: %+v", r)
	}
	if !strings.HasPrefix(r.Impact, "KIND: pii") || r.Baseline == "" || r.Caveats == "" {
		t.Fatalf("impact details not stored: impact=%q baseline=%q caveats=%q", r.Impact, r.Baseline, r.Caveats)
	}
	if f, _ := s.m.pg.GetFinding(fid); f != nil && f.TaskID != nil {
		copied := filepath.Join(s.m.dir, "tasks", strconv.FormatInt(*f.TaskID, 10), "repro", fmt.Sprintf("repro_finding_%d.py", fid))
		if r.ScriptPath != copied {
			t.Fatalf("script path %q want %q", r.ScriptPath, copied)
		}
		if data, err := os.ReadFile(copied); err != nil || string(data) != r.Script {
			t.Fatalf("task workspace copy: %q err=%v", data, err)
		}
	}
	var title string
	_ = s.m.pg.QueryRow(`SELECT title FROM conversations WHERE id=$1`, convID).Scan(&title)
	if !strings.HasPrefix(title, fmt.Sprintf("Reproduce #%d", fid)) {
		t.Fatalf("conversation title %q", title)
	}
}

func TestReproduceFixedVerdictKeepsFindingStatus(t *testing.T) {
	s, fid := newRetestServer(t)
	var calls atomic.Int32
	setRetestProvider(s, retestProvider{complete: func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		if calls.Add(1) == 1 {
			return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: "fixed", Name: "record_finding_retest_result", Input: json.RawMessage(`{"verdict":"fixed","summary":"Not observed","evidence":"Trigger no longer works.","baseline":"control 200, payload 401"}`)}}}, "tool_use", llm.Usage{}, nil
		}
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("saved")}}, "end_turn", llm.Usage{}, nil
	}})
	w := retestRequest(s.startFindingRetest, "POST", fid, `{"mode":"reproduce"}`)
	if w.Code != http.StatusAccepted {
		t.Fatalf("create: %d %s", w.Code, w.Body)
	}
	waitRetestIdle(t, s)
	f, err := s.m.pg.GetFinding(fid)
	if err != nil || f.Status != db.FindingPending {
		t.Fatalf("reproduce run changed the finding status: %+v err=%v", f, err)
	}
	w = retestRequest(s.startFindingRetest, "POST", fid, `{"mode":"exploit"}`)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("unknown mode accepted: %d %s", w.Code, w.Body)
	}
}

func TestRetestScriptPathIsConfinedToDataDirectory(t *testing.T) {
	s, fid := newRetestServer(t)
	r, c, _, err := s.m.pg.CreateFindingRetest(t.Context(), fid, "", db.RetestModeReproduce)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.pg.StartFindingRetest(t.Context(), r.ID); err != nil {
		t.Fatal(err)
	}
	ctx := intercept.WithConvID(t.Context(), c.ID)
	outside := filepath.Join(t.TempDir(), "outside.py")
	if err := os.WriteFile(outside, []byte("print(1)"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{outside, "../../../../etc/hostname", "missing.py"} {
		res, err := s.findingRetestTools()[1].Call(agent.WithRunInfo(ctx, agent.RunInfo{WorkDir: filepath.Join(s.m.dir, "sessions", "x")}), json.RawMessage(`{"verdict":"reproduced","summary":"s","evidence":"e","command":"python3 x","script_path":"`+path+`"}`), nil)
		if err != nil || !res.IsError {
			t.Fatalf("script path %q accepted: %v %v", path, res, err)
		}
	}
	rows, _ := s.m.pg.ListFindingRetests(fid)
	if len(rows) != 1 || rows[0].Verdict != "" {
		t.Fatalf("rejected script was stored: %+v", rows)
	}
	s.finishRetest(r.ID, "failed", "test")
}

func TestFindingHostsAndHostMatching(t *testing.T) {
	f := &db.DBFinding{VulnClass: "JWT", Evidence: "GET https://API.example.com:8443/me with token, see http://example.com/a", Summary: "no url here"}
	hosts := findingHosts(f)
	if !slices.Equal(hosts, []string{"api.example.com", "example.com"}) {
		t.Fatalf("hosts=%v", hosts)
	}
	if !hostMatches("api.example.com", hosts) || !hostMatches("cdn.example.com", hosts) || hostMatches("evil.org", hosts) {
		t.Fatal("host matching wrong")
	}
}

func TestRetestFromFindingCaseUsesTopMemberAndItsReport(t *testing.T) {
	s, _ := newRetestServer(t)
	task, err := s.m.pg.CreateTask("case retest", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	ids := []int64{}
	for _, sev := range []string{"medium", "critical", "high"} {
		id, err := s.m.pg.AddFinding(task.ID, 0, "IDOR", "order access", sev, "GET /orders/{id}", "original PoC "+sev, "worker", nil)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	cid, err := s.m.pg.MergeFindingCase(t.Context(), task.ID, ids, "IDOR on orders", "same endpoint", "test")
	if err != nil {
		t.Fatal(err)
	}
	merged, err := s.m.pg.GetFindingCase(cid)
	if err != nil || merged == nil {
		t.Fatalf("case=%+v err=%v", merged, err)
	}
	if err := s.m.pg.UpdateFindingCaseReport(t.Context(), cid, merged.Version, "IDOR on orders", "## Unified report\nReproduction Steps: another user's order is returned.", "critical", "critical impact"); err != nil {
		t.Fatal(err)
	}
	var emptyID int64
	if err := s.m.pg.QueryRow(`INSERT INTO finding_cases(origin_task_id,title,reason) VALUES (0,'empty case','test') RETURNING id`).Scan(&emptyID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		waitRetestIdle(t, s)
		for _, id := range ids {
			_, _ = s.m.pg.Exec(`DELETE FROM conversations WHERE id IN (SELECT conversation_id FROM finding_retests WHERE finding_id=$1)`, id)
		}
		_, _ = s.m.pg.Exec(`DELETE FROM finding_cases WHERE id=$1`, emptyID)
		_, _ = s.m.pg.Exec(`DELETE FROM findings WHERE task_id=$1`, task.ID)
		_ = s.m.pg.DeleteTask(task.ID)
	})

	var calls atomic.Int32
	setRetestProvider(s, retestProvider{complete: func(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		n := calls.Add(1)
		name, input := "get_finding_retest_context", `{}`
		switch n {
		case 2:
			serialized, _ := json.Marshal(req.Messages)
			if !bytes.Contains(serialized, []byte("Unified report")) || !bytes.Contains(serialized, []byte("finding_case")) {
				t.Error("the case report was not given to the agent")
			}
			name, input = "record_finding_retest_result", `{"verdict":"inconclusive","summary":"No account","evidence":"Login required."}`
		case 3:
			return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("saved")}}, "end_turn", llm.Usage{}, nil
		}
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: strconv.Itoa(int(n)), Name: name, Input: json.RawMessage(input)}}}, "tool_use", llm.Usage{}, nil
	}})
	w := retestRequest(s.startFindingCaseRetest, "POST", cid, `{"mode":"reproduce"}`)
	if w.Code != http.StatusAccepted {
		t.Fatalf("create: %d %s", w.Code, w.Body)
	}
	var body struct {
		Retest db.FindingRetest `json:"retest"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || body.Retest.FindingID != ids[1] {
		t.Fatalf("run started on the wrong member: %s err=%v", w.Body, err)
	}
	waitRetestIdle(t, s)
	rows, err := s.m.pg.ListFindingCaseRetests(cid)
	if err != nil || len(rows) != 1 || rows[0].FindingID != ids[1] || rows[0].Status != "completed" {
		t.Fatalf("case history=%+v err=%v", rows, err)
	}
	if w = retestRequest(s.startFindingCaseRetest, "POST", emptyID, `{}`); w.Code != http.StatusConflict {
		t.Fatalf("empty case accepted: %d %s", w.Code, w.Body)
	}
	if w = retestRequest(s.startFindingCaseRetest, "POST", cid+1000000, `{}`); w.Code != http.StatusNotFound {
		t.Fatalf("unknown case accepted: %d %s", w.Code, w.Body)
	}
}
