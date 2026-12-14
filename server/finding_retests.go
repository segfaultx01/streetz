package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	actool "github.com/Autumn-27/norma/tool"
	"streetz/agent"
	"streetz/db"
	"streetz/intercept"
)

func (s *Server) listActiveFindingRetests(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	items, err := pg.ListActiveFindingRetests(r.Context())
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"retests": items})
}

func (s *Server) listFindingRetests(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	f, err := pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	items, err := pg.ListFindingRetests(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"retests": items})
}

func (s *Server) listFindingCaseRetests(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad finding case id")
		return
	}
	items, err := pg.ListFindingCaseRetests(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"retests": items})
}

func (s *Server) startFindingRetest(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	s.startRetest(w, r, id)
}

func (s *Server) startFindingCaseRetest(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad finding case id")
		return
	}
	c, findingID, err := pg.FindingCaseRetestTarget(r.Context(), id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if c == nil {
		writeErr(w, 404, "finding case not found")
		return
	}
	if findingID == 0 {
		writeErr(w, 409, "This finding case has no findings to reproduce")
		return
	}
	s.startRetest(w, r, findingID)
}

func (s *Server) startRetest(w http.ResponseWriter, r *http.Request, id int64) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Notes string `json:"notes"`
		Mode  string `json:"mode"`
	}
	if !decodeConversationRequest(w, r, &req) {
		return
	}
	req.Notes = strings.TrimSpace(req.Notes)
	if utf8.RuneCountInString(req.Notes) > 4000 {
		writeErr(w, 400, "Retest notes cannot exceed 4000 characters")
		return
	}
	if req.Mode != "" && req.Mode != db.RetestModeRetest && req.Mode != db.RetestModeReproduce {
		writeErr(w, 400, "mode must be retest or reproduce")
		return
	}
	f, err := pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	a, err := pg.GetAgentByKey(db.FindingRetestAgentKey)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if a == nil || !a.Enabled {
		writeErr(w, 409, "Finding Retest Agent does not exist or is not enabled; please configure retester in Agent Management")
		return
	}
	for _, key := range []string{"get_finding_retest_context", "record_finding_retest_result"} {
		t, err := pg.GetTool(key)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if t == nil || !t.Enabled || !slices.Contains(t.Agents, a.Key) {
			writeErr(w, 409, "Please enable and bind tools for the Retest Agent: "+key)
			return
		}
	}
	if s.resolveChatAgent(&db.Conversation{AgentKey: a.Key}) == nil {
		writeErr(w, 503, s.chatUnavailableReason())
		return
	}
	if s.ctx.Err() != nil {
		writeErr(w, 503, "Service is stopping")
		return
	}
	retest, conv, created, err := pg.CreateFindingRetest(r.Context(), id, req.Notes, req.Mode)
	if errors.Is(err, sql.ErrNoRows) {
		writeErr(w, 404, "finding not found")
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if created {
		busyKey := s.convBusyKey(conv.ID)
		s.chatMu.Lock()
		s.chatBusy[busyKey] = true
		s.chatMu.Unlock()
		s.runConversation(conv, retest.InitialMessage(), busyKey)
	}
	code := http.StatusOK
	if created {
		code = http.StatusAccepted
	}
	writeJSON(w, code, map[string]any{"retest": retest, "created": created})
}

func (s *Server) findingRetestTools() []actool.CoreTool {
	return []actool.CoreTool{
		roTool("get_finding_retest_context", "Read the finding evidence snapshot, retest status, additional notes, and current task constraints associated with the current retest session. When the finding belongs to a finding case, the unified report of that case is included as the description of the whole weakness to reproduce. Takes no arguments and can only read the current session.",
			objSchema(map[string]any{}), func(ctx context.Context, _ json.RawMessage) (actool.Result, error) {
				r, err := s.m.pg.FindingRetestForConversation(ctx, intercept.ConvIDFromContext(ctx))
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if r == nil {
					return actool.Errorf("Current session is not linked to a retest record; please start a retest from finding details"), nil
				}
				var constraints []db.Constraint
				var findingCase any
				var task any
				f, err := s.m.pg.GetFinding(r.FindingID)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if f != nil && f.TaskID != nil {
					if t, ok := s.m.Task(strconv.FormatInt(*f.TaskID, 10)); ok {
						constraints, err = t.Store.ListConstraints()
						if err != nil {
							return actool.Errorf(err.Error()), nil
						}
					}
					task = map[string]any{"id": *f.TaskID, "created_at": f.CreatedAt, "finding_created_at": f.CreatedAt}
					if t, err := s.m.pg.GetTask(*f.TaskID); err == nil && t != nil {
						task = map[string]any{"id": *f.TaskID, "created_at": t.CreatedAt, "description": t.Description, "goal": t.Goal}
					}
				}
				if f != nil {
					if cid, err := s.m.pg.FindingCaseID(f.ID); err != nil {
						return actool.Errorf(err.Error()), nil
					} else if cid > 0 {
						if c, err := s.m.pg.GetFindingCase(cid); err != nil {
							return actool.Errorf(err.Error()), nil
						} else if c != nil {
							report := c.Report
							truncated := len([]rune(report)) > maxRetestCaseReport
							if truncated {
								report = string([]rune(report)[:maxRetestCaseReport])
							}
							findingCase = map[string]any{"id": c.ID, "title": c.Title, "severity": c.Severity, "report": report, "report_truncated": truncated}
						}
					}
				}
				return jsonResult(map[string]any{"retest": r, "finding_case": findingCase, "task": task, "traffic_capture": s.m.TrafficEnabled(), "current_constraints": constraints})
			}),
		wrTool("record_finding_retest_result", "Save the sole verdict for the current retest session together with the observed impact, the clean baseline and the reproduction script, the exact command that ran it and its output. A reproduced verdict requires impact, baseline, script_path, command and output; a fixed verdict requires baseline. Impact must name what was actually obtained (PII fields and record counts, extracted rows, file content, command output, written state), not just a status code. Baseline must state the control that shows the difference. Original finding evidence and report remain unchanged. When a retest session completes with verdict fixed, the system marks the finding as fixed; other verdicts keep the original status. Provide the real output of this run, and state blocking reasons if the weakness could not be confirmed.",
			objSchema(map[string]any{
				"verdict":     map[string]any{"type": "string", "enum": []string{"reproduced", "fixed", "inconclusive"}},
				"summary":     strParam("Summary of this run: verdict, the impact obtained, what the script does and how to run it again"),
				"evidence":    strParam("Markdown: what the script does, actual observations, the baseline comparison, and rationale for this verdict; if inconclusive, list what was checked and the blocking reasons"),
				"impact":      strParam("Required for reproduced: concrete impact with names and counts, e.g. 'KIND: pii; 14 profile fields (name, e-mail, birthday, points) and 29 memberships of uid a5fb..., 5 redeemable reward codes'; or 'KIND: shell; uid=33(www-data), /etc/passwd readable, DB password from config'"),
				"baseline":    strParam("Required for reproduced and fixed: the clean control, e.g. what a fresh/nonexistent identifier returns, what the unauthenticated request returns, or what the same request without the payload does, and how the exploit result differs from it"),
				"caveats":     strParam("State changes this run made and whether they were restored; and whether the victim object pre-existed the original task or was created by it (then the proof rests on scan-created data)"),
				"script_path": strParam("Path of the standalone reproduction script written and run in this session"),
				"command":     strParam("Exact command that ran the script, as a user would run it again"),
				"output":      strParam("Stdout and stderr of that run, including its IMPACT and RESULT lines"),
			}, "verdict", "summary", "evidence"), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
				var a struct {
					Verdict    string `json:"verdict"`
					Summary    string `json:"summary"`
					Evidence   string `json:"evidence"`
					Impact     string `json:"impact"`
					Baseline   string `json:"baseline"`
					Caveats    string `json:"caveats"`
					ScriptPath string `json:"script_path"`
					Command    string `json:"command"`
					Output     string `json:"output"`
				}
				if err := json.Unmarshal(in, &a); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				convID := intercept.ConvIDFromContext(ctx)
				r, err := s.m.pg.FindingRetestForConversation(ctx, convID)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if r == nil {
					return actool.Errorf("Current session is not linked to a retest record; please start a retest from finding details"), nil
				}
				script, scriptPath, err := s.readRetestScript(ctx, a.ScriptPath, r.FindingID)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				res := db.RetestResult{Verdict: a.Verdict, Summary: a.Summary, Evidence: a.Evidence,
					Impact: a.Impact, Baseline: a.Baseline, Caveats: a.Caveats,
					ScriptPath: scriptPath, Command: a.Command, Output: a.Output, Script: script}
				if err := s.m.pg.RecordFindingRetestResult(ctx, convID, res); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				out := map[string]any{"saved": true, "verdict": a.Verdict, "script_path": scriptPath}
				if a.Verdict != "inconclusive" {
					bound, err := s.autoBindRetestTraffic(ctx, r)
					if err != nil {
						out["traffic_warning"] = err.Error()
					} else if bound > 0 {
						out["bound_traffic"] = bound
					}
				}
				return jsonResult(out)
			}),
	}
}

func findingHosts(f *db.DBFinding) []string {
	set := map[string]bool{}
	add := func(host string) {
		host = strings.ToLower(strings.TrimSpace(host))
		if host != "" {
			set[host] = true
		}
	}
	for _, raw := range []string{f.VulnClass, f.Summary, f.Evidence, f.Report} {
		for _, m := range reEvidenceURL.FindAllStringSubmatch(raw, -1) {
			add(m[1])
		}
	}
	return slices.Sorted(maps.Keys(set))
}

var reEvidenceURL = regexp.MustCompile(`https?://([^/\s"'<>:)]+)`)

func hostMatches(host string, candidates []string) bool {
	host = strings.ToLower(host)
	for _, candidate := range candidates {
		if host == candidate || strings.HasSuffix(host, "."+candidate) || strings.HasSuffix(candidate, "."+host) {
			return true
		}
	}
	return false
}

func (s *Server) autoBindRetestTraffic(ctx context.Context, retest *db.FindingRetest) (int, error) {
	tr := s.m.Traffic()
	if tr == nil {
		return 0, nil
	}
	f, err := s.m.pg.GetFinding(retest.FindingID)
	if err != nil || f == nil {
		return 0, err
	}
	since := retest.CreatedAt.Unix()
	if retest.StartedAt != nil {
		since = retest.StartedAt.Unix()
	}
	metas, err := tr.Search("", 0, 500)
	if err != nil {
		return 0, err
	}
	bound := map[string]bool{}
	if rows, err := s.m.pg.Query(`SELECT s.source_traffic_id FROM finding_traffic_bindings b
	JOIN traffic_evidence_snapshots s ON s.id=b.snapshot_id WHERE b.finding_id=$1`, f.ID); err == nil {
		for rows.Next() {
			var id string
			if rows.Scan(&id) == nil {
				bound[id] = true
			}
		}
		rows.Close()
	}
	hosts := findingHosts(f)
	picked := []db.TrafficRef{}
	for _, m := range metas {
		if m.TS < since-5 {
			break
		}
		if len(hosts) > 0 && !hostMatches(m.Host, hosts) {
			continue
		}
		if bound[m.ID] {
			continue
		}
		role := "proof"
		if m.Status >= 400 {
			role = "baseline"
		}
		picked = append(picked, db.TrafficRef{TrafficID: m.ID, Role: role})
		if len(picked) >= 6 {
			break
		}
	}
	if len(picked) == 0 {
		return 0, nil
	}
	slices.Reverse(picked)
	if _, err := s.evidenceStore().Bind(ctx, f.ID, picked); err != nil {
		return 0, err
	}
	return len(picked), nil
}

func (s *Server) readRetestScript(ctx context.Context, path string, findingID int64) (string, string, error) {
	if path == "" {
		return "", "", nil
	}
	root, err := filepath.Abs(s.m.dir)
	if err != nil {
		return "", "", err
	}
	if !filepath.IsAbs(path) {
		if wd := agent.RunInfoFrom(ctx).WorkDir; wd != "" {
			path = filepath.Join(wd, path)
		} else {
			path = filepath.Join(root, path)
		}
	}
	full := filepath.Clean(path)
	if rel, err := filepath.Rel(root, full); err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", "", errors.New("script_path must point to a file inside the Streetz data directory")
	}
	info, err := os.Stat(full)
	if err != nil {
		return "", "", fmt.Errorf("script_path: %w", err)
	}
	if !info.Mode().IsRegular() {
		return "", "", errors.New("script_path must point to a regular file")
	}
	if info.Size() > db.MaxRetestScriptBytes {
		return "", "", errors.New("the reproduction script is larger than 256KB")
	}
	data, err := os.ReadFile(full)
	if err != nil {
		return "", "", err
	}
	if !utf8.Valid(data) {
		return "", "", errors.New("the reproduction script must be a text file")
	}
	stored := full
	f, err := s.m.pg.GetFinding(findingID)
	if err != nil {
		return "", "", err
	}
	if f != nil && f.TaskID != nil {
		dir := filepath.Join(s.m.dir, "tasks", strconv.FormatInt(*f.TaskID, 10), "repro")
		if err := os.MkdirAll(dir, 0o755); err == nil {
			if dest := filepath.Join(dir, filepath.Base(full)); os.WriteFile(dest, data, 0o644) == nil {
				stored = dest
			}
		}
	}
	return string(data), stored, nil
}

var retestTrafficTools = []string{"get_finding_traffic", "traffic_search", "traffic_get", "traffic_blob"}

var retestBindTools = []string{"bind_finding_traffic"}

const maxRetestCaseReport = 24000

func (s *Server) seedFindingRetester() error {
	for _, t := range s.findingRetestTools() {
		schema, _ := json.Marshal(t.InputSchema())
		bindings, _ := json.Marshal([]string{db.FindingRetestAgentKey})
		if err := s.m.pg.SeedTool(t.Name(), t.Description(), schema, bindings); err != nil {
			return err
		}
		if err := s.m.pg.RefreshToolDefaults(t.Name(), t.Description(), schema); err != nil {
			return err
		}
	}
	if err := s.seedRetesterAgent(); err != nil {
		return err
	}
	const trafficFlag = "finding_retester_traffic_tools_v1"
	if v, _, _ := s.m.pg.GetSetting(trafficFlag); v != "true" {
		if err := s.m.pg.AddAgentToToolBinding(db.FindingRetestAgentKey, retestTrafficTools); err != nil {
			return err
		}
		if err := s.m.pg.SetSetting(trafficFlag, "true"); err != nil {
			return err
		}
	}
	const bindFlag = "finding_retester_bind_tool_v1"
	if v, _, _ := s.m.pg.GetSetting(bindFlag); v != "true" {
		if err := s.m.pg.AddAgentToToolBinding(db.FindingRetestAgentKey, retestBindTools); err != nil {
			return err
		}
		if err := s.m.pg.SetSetting(bindFlag, "true"); err != nil {
			return err
		}
	}
	const promptFlag = "retester_prompt_impact_v3"
	if v, _, _ := s.m.pg.GetSetting(promptFlag); v == "true" {
		return nil
	}
	a, err := s.m.pg.GetAgentByKey(db.FindingRetestAgentKey)
	if err != nil || a == nil {
		return err
	}
	cur, err := s.m.pg.CurrentPrompt(a.ID)
	if err != nil {
		return err
	}
	if agent.IsLegacyRetesterPrompt(cur) {
		if _, err := s.m.pg.ResetPromptToDefault(a.ID, agent.RetesterDefaultPrompt); err != nil {
			return err
		}
		log.Printf("[prompts] Appended new default version for retester prompt (standalone reproduction script with command and output, one-time)")
	}
	return s.m.pg.SetSetting(promptFlag, "true")
}

func (s *Server) seedRetesterAgent() error {
	const flag = "finding_retester_seed_v1"
	tx, err := s.m.pg.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.Exec(`SELECT pg_advisory_xact_lock(7337741010)`); err != nil {
		return err
	}
	var done string
	err = tx.QueryRow(`SELECT value FROM settings WHERE key=$1`, flag).Scan(&done)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if done == "true" {
		return nil
	}
	var id int64
	err = tx.QueryRow(`INSERT INTO agents(key,name,description,role,builtin,enabled)
	VALUES ($1,'Finding Retest','Started from a finding; writes a standalone reproduction script, runs it against the target and saves the script, the command and the output with a verdict.','assistant',false,true)
	ON CONFLICT (key) DO NOTHING RETURNING id`, db.FindingRetestAgentKey).Scan(&id)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if id > 0 {
		var pid int64
		if err = tx.QueryRow(`INSERT INTO agent_prompts(agent_id,version,template_text,note,updated_by)
		VALUES ($1,1,$2,'Built-in default','system') RETURNING id`, id, agent.RetesterDefaultPrompt).Scan(&pid); err != nil {
			return err
		}
		if _, err = tx.Exec(`UPDATE agents SET current_prompt_id=$1 WHERE id=$2`, pid, id); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`INSERT INTO settings(key,value) VALUES ($1,'true') ON CONFLICT(key) DO UPDATE SET value='true'`, flag); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Server) finishRetest(id int64, status, reason string) {
	if err := s.m.pg.FinishFindingRetest(id, status, reason); err != nil {
		log.Printf("[retest %d] finish: %v", id, err)
	}
}
