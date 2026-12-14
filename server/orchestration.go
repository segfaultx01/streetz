package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	"streetz/agent"
	"streetz/db"
	"streetz/intercept"
)

func jsonResult(v any) (actool.Result, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	return actool.Text(string(b)), nil
}

//nolint:unused // used as the hostTools provider in wireAgentAugment
func (s *Server) hostTools() ([]actool.CoreTool, map[string][]string) {
	tools := append(s.m.HostTools(), s.orchestrationTools()...)
	tools = append(tools, s.findingRetestTools()...)
	tools = append(tools, s.platformTools()...)
	tools = append(tools, s.shodanTools()...)
	custom, err := s.customTools()
	if err != nil {
		log.Printf("[custom-tool] Load failed: %v", err)
		return tools, nil
	}
	tools = append(tools, custom...)
	deferred := map[string][]string{}
	rows, _ := s.m.pg.ListCustomTools()
	for _, t := range rows {
		if t.Deferred && t.Enabled {
			deferred[t.Key] = t.Agents
		}
	}
	return tools, deferred
}

func (s *Server) orchestrationTools() []actool.CoreTool {
	return append([]actool.CoreTool{
		s.toolListTasks(),
		s.toolListLLMProfiles(),
		s.toolSpawnTask(),
		s.toolPauseTask(),
		s.toolResumeTask(),
		s.toolGetTaskGraph(),
		s.toolListTaskFindings(),
		s.toolAddHint(),
		s.toolSetTaskGoals(),
		s.toolAddTaskIntent(),
		s.toolGetWorkerTrace(),
		s.toolListWorkerTraces(),
		s.toolSearchWorkerTraces(),
		s.toolGetTaskNodeDetail(),
		s.toolUpdateFindingReport(),
		s.toolGetFindingTraffic(),
		s.toolBindFindingTraffic(),
	}, s.findingCaseTools()...)
}

func strParam(desc string) map[string]any {
	return map[string]any{"type": "string", "description": desc}
}

func parseProfileID(raw json.RawMessage) int64 {
	if len(raw) == 0 {
		return 0
	}
	var n int64
	if json.Unmarshal(raw, &n) == nil {
		return n
	}
	var str string
	if json.Unmarshal(raw, &str) == nil {
		v, _ := strconv.ParseInt(strings.TrimSpace(str), 10, 64)
		return v
	}
	return 0
}

func objSchema(props map[string]any, required ...string) map[string]any {
	m := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		req := make([]any, len(required))
		for i, r := range required {
			req[i] = r
		}
		m["required"] = req
	}
	return m
}

func roTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: name, Description: desc, Schema: schema,
		ReadOnly:   func(json.RawMessage) bool { return true },
		Concurrent: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return run(ctx, in)
		},
	})
}

func wrTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: name, Description: desc, Schema: schema,
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return run(ctx, in)
		},
	})
}

func (s *Server) lookupTask(raw string) (*Task, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, false
	}
	if t, ok := s.m.Task(trimmed); ok {
		return t, true
	}
	if id, ok := canonicalTaskID(trimmed); ok {
		return s.m.Task(id)
	}
	return nil, false
}

func (s *Server) delegateToTask(ctx context.Context, in json.RawMessage, pick func(*agent.ToolSet) actool.CoreTool) (actool.Result, error) {
	var head struct {
		TaskID string `json:"task_id"`
	}
	_ = json.Unmarshal(in, &head)
	if strings.TrimSpace(head.TaskID) == "" {
		return actool.Errorf("task_id is required"), nil
	}
	t, ok := s.lookupTask(head.TaskID)
	if !ok {
		return actool.Errorf("task does not exist: " + head.TaskID), nil
	}
	if s.engine != nil {
		if !s.engine.beginTaskOperation(t.ID) {
			return actool.Errorf("Task is being deleted, cannot operate: " + t.ID), nil
		}
		defer s.engine.decInflight(t.ID)
	}
	var m map[string]json.RawMessage
	_ = json.Unmarshal(in, &m)
	delete(m, "task_id")
	inner, _ := json.Marshal(m)
	tsx := agent.NewToolSet(t.Store, "orchestrator")
	if taskIDInt, err := strconv.ParseInt(t.ID, 10, 64); err == nil && taskIDInt > 0 {
		tsx.SetTaskID(taskIDInt)
	}
	if s.m.Assets() != nil {
		tsx.SetAssetStore(s.m.Assets(), s.m.Assets().Companies())
	}
	tsx.SetNotify(t.Notify)
	tsx.SetResumeTask(func() { s.reviveTask(t) })
	tsx.SetNotifyGoal(t.NotifyGoal)
	tsx.SetNotifyHint(t.NotifyHint)
	return pick(tsx).Call(ctx, inner, nil)
}

func (s *Server) toolListTasks() actool.CoreTool {
	return roTool("list_tasks",
		"List all tasks (id/description/goal/status/elapsed duration/parent task/LLM profile) so the orchestration agent can oversee global progress, spot stalled tasks, and see which LLM each uses. Elapsed duration counts only active execution time, excluding paused, queued, and post-terminal time. llm_profile: profile name used by task planner/worker; (active profile) = follows global active profile.",
		objSchema(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			profName := map[int64]string{}
			if profs, err := s.m.pg.ListProfiles(); err == nil {
				for _, p := range profs {
					profName[p.ID] = p.Name
				}
			}
			out := make([]map[string]any, 0)
			for _, t := range s.m.List() {
				status := s.deriveTaskStatus(t)
				lifecycle := t.lifecycleSnapshot()
				dur := taskRunSeconds(lifecycle.ActiveRunSeconds, lifecycle.RunSegmentStartedAt, time.Now().Unix(), status, lifecycle.Paused, lifecycle.Queued)
				row := map[string]any{"id": t.ID, "description": t.Description, "goal": t.Goal, "status": status, "run_seconds": dur}
				if t.ParentRef != "" {
					row["parent_ref"] = t.ParentRef
				}
				llmState := t.llmStateSnapshot()
				if llmState.ProfileID == nil {
					row["llm_profile"] = "(active profile)"
				} else if n, ok := profName[*llmState.ProfileID]; ok {
					row["llm_profile"] = n
				} else {
					row["llm_profile"] = fmt.Sprintf("#%d(deleted)", *llmState.ProfileID)
				}
				out = append(out, row)
			}
			return jsonResult(out)
		})
}

func (s *Server) toolListLLMProfiles() actool.CoreTool {
	return roTool("list_llm_profiles",
		"List available LLM profiles: id, name, model, format, and whether it is the active profile. Pass id to spawn_task's llm_profile_id parameter to assign a dedicated LLM to a subtask (e.g. cheaper model for recon, stronger model for exploitation). Excludes API Key.",
		objSchema(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			profs, err := s.m.pg.ListProfiles()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			out := make([]map[string]any, 0, len(profs))
			for _, p := range profs {
				out = append(out, map[string]any{
					"id": p.ID, "name": p.Name, "model": p.Model, "format": p.Format, "is_active": p.IsDefault,
				})
			}
			return jsonResult(map[string]any{"profiles": out})
		})
}

func (s *Server) toolSpawnTask() actool.CoreTool {
	return wrTool("spawn_task",
		"Create a new subtask and start the exploration engine, returning task_id. Used to dispatch a unit of work (e.g. a challenge/target) as an independent task. parent_ref is optional: set to the parent task id associated with the current orchestration for parent-child linking.",
		objSchema(map[string]any{
			"description":            strParam("Task description (short title)"),
			"goal":                   strParam("Task goal (what to achieve)"),
			"parent_ref":             strParam("Optional: parent task id (for parent-child linking)"),
			"source_task_ids":        map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": fmt.Sprintf("Optional: list of source task ids for read-only inheritance (up to %d). The subtask can read-only reference assets/conclusions discovered by these tasks as a starting point; unlike parent_ref's pure parent-child pointer, this inherits content.", db.MaxTaskSourceCount)},
			"llm_profile_id":         map[string]any{"type": "integer", "description": "Optional: LLM profile id for this subtask's planner/worker (see list_llm_profiles); leave empty to inherit from parent task, then fall back to global active profile"},
			"no_result_seconds":      map[string]any{"type": "integer", "description": "Optional: check once after this many cumulative active runtime seconds and stop if qualifying findings are below threshold. 0 = disabled, positive minimum is 60s; paused and queued time excluded"},
			"no_result_min_findings": map[string]any{"type": "integer", "description": "Minimum distinct findings for no-progress stop-loss, default 1; false positives excluded"},
			"no_result_min_severity": map[string]any{"type": "string", "enum": []string{"", "low", "medium", "high", "critical"}, "description": "Minimum finding severity to count (inclusive and above), empty = unlimited"},
			"timeout_seconds":        map[string]any{"type": "integer", "description": "Optional: task-level timeout (seconds). Triggers graceful wrap-up and enters timeout terminal state when reached; empty or 0 = no limit"},
			"plan_heartbeat_seconds": map[string]any{"type": "integer", "description": "Optional: planner heartbeat interval (seconds). When this duration elapses since last planning completion/task start with no triggers -> triggers a planning round (deadlock fallback + wake up to supervise in-flight workers). Empty or 0 = default 600 (10min);"},
			"seed_first_intent":      map[string]any{"type": "boolean", "description": "Optional: enable for simple tasks to dispatch a seed intent (content = description + goal) on creation so workers start testing immediately without waiting for the first planner round; default false (standard plan-then-execute)."},
		}, "description", "goal"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Description          string          `json:"description"`
				Goal                 string          `json:"goal"`
				ParentRef            string          `json:"parent_ref"`
				SourceTaskIDs        []string        `json:"source_task_ids"`
				LLMProfileID         json.RawMessage `json:"llm_profile_id"`
				NoResultSeconds      int             `json:"no_result_seconds"`
				NoResultMinFindings  int             `json:"no_result_min_findings"`
				NoResultMinSeverity  string          `json:"no_result_min_severity"`
				TimeoutSeconds       int             `json:"timeout_seconds"`
				PlanHeartbeatSeconds int             `json:"plan_heartbeat_seconds"`
				SeedFirstIntent      bool            `json:"seed_first_intent"`
			}
			_ = json.Unmarshal(in, &a)
			if strings.TrimSpace(a.Description) == "" {
				a.Description = "Untitled Task"
			}
			if strings.TrimSpace(a.Goal) == "" {
				return actool.Errorf("goal is required"), nil
			}
			if a.TimeoutSeconds < 0 {
				a.TimeoutSeconds = 0
			}
			if len(a.SourceTaskIDs) > db.MaxTaskSourceCount {
				return actool.Errorf(fmt.Sprintf("At most %d related tasks can be selected", db.MaxTaskSourceCount)), nil
			}
			sourceIDs := make([]int64, 0, len(a.SourceTaskIDs))
			seenSources := map[int64]bool{}
			for _, raw := range a.SourceTaskIDs {
				id, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
				if err != nil || id <= 0 || seenSources[id] {
					return actool.Errorf("Invalid or duplicate related task id"), nil
				}
				if _, ok := s.m.Task(strconv.FormatInt(id, 10)); !ok {
					return actool.Errorf(fmt.Sprintf("Related task #%d does not exist", id)), nil
				}
				seenSources[id] = true
				sourceIDs = append(sourceIDs, id)
			}
			var pin *int64
			if id := parseProfileID(a.LLMProfileID); id > 0 {
				if _, ok := s.loadProfileConfig(id); !ok {
					return actool.Errorf(fmt.Sprintf("LLM profile #%d does not exist or has no API Key configured", id)), nil
				}
				pin = &id
			} else if a.ParentRef != "" {
				if pt, ok := s.m.Task(a.ParentRef); ok {
					pin = pt.LLMProfileID
				}
			}
			var llmIDs []int64
			if pin != nil {
				llmIDs = []int64{*pin}
			}
			name := ""
			autoTitleEnabled := s.m.pg.GetBool(db.SettingTaskAutoTitle, false)
			if autoTitleEnabled {
				if err := ctx.Err(); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				active, activeErr := s.m.pg.ActiveProfile()
				if activeErr != nil {
					log.Printf("[auto-title] active profile lookup failed: %v", activeErr)
				} else if active == nil {
					log.Printf("[auto-title] no active profile")
				} else if prov, _, providerOK := s.providerForProfile(active.ID); providerOK {
					titleCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
					defer cancel()
					generated, titleErr := agent.GenerateAutoTitle(titleCtx, prov, a.Description+"\n"+a.Goal)
					if err := ctx.Err(); err != nil {
						return actool.Errorf(err.Error()), nil
					}
					if titleErr == nil {
						name = generated
					} else {
						log.Printf("[auto-title] task title generation failed: %v", titleErr)
					}
				} else {
					log.Printf("[auto-title] task provider unavailable for active profile %d", active.ID)
				}
			}
			if autoTitleEnabled {
				if err := ctx.Err(); err != nil {
					return actool.Errorf(err.Error()), nil
				}
			}
			t, err := s.m.CreateTaskWithOptions(a.Description, a.Goal, db.TaskCreateOptions{
				Name:            name,
				SourceTaskIDs:   sourceIDs,
				LLMProfileIDs:   llmIDs,
				NoResultSeconds: a.NoResultSeconds, NoResultMinFindings: a.NoResultMinFindings, NoResultMinSeverity: a.NoResultMinSeverity,
				TimeoutSeconds:       a.TimeoutSeconds,
				PlanHeartbeatSeconds: a.PlanHeartbeatSeconds,
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if a.ParentRef != "" {
				t.ParentRef = a.ParentRef
				if id, e := strconv.ParseInt(t.ID, 10, 64); e == nil {
					_ = s.m.PG().SetParentRef(id, a.ParentRef)
				}
			}
			s.launchTask(t, a.Description+" "+a.Goal, a.SeedFirstIntent)
			return actool.Text(fmt.Sprintf("task created: %s", t.ID)), nil
		})
}

func (s *Server) toolPauseTask() actool.CoreTool {
	return wrTool("pause_task", "Pause the specified task (stop its planner/worker loop).",
		objSchema(map[string]any{"task_id": strParam("Task id to pause")}, "task_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				TaskID string `json:"task_id"`
			}
			_ = json.Unmarshal(in, &a)
			t, ok := s.m.Task(a.TaskID)
			if !ok {
				return actool.Errorf("task does not exist: " + a.TaskID), nil
			}
			if _, err := s.applyTaskControlWithCause(t, "pause", agent.AbortPausedByOrchestrator); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text("task paused: " + a.TaskID), nil
		})
}

func (s *Server) toolResumeTask() actool.CoreTool {
	return wrTool("resume_task",
		"Resume a paused task, or reopen in-place a finished (done/failed/timeout) task that still has unfinished goals or open intents (preserving the existing exploration graph, findings, and frontier without creating duplicate tasks). When the user asks to continue/reopen an existing task, prefer this tool (or set_task_goals / add_task_intent) instead of spawn_task.",
		objSchema(map[string]any{"task_id": strParam("Task id to resume/reopen; may be omitted in an in-task Main Agent conversation (defaults to current task)")}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				TaskID string `json:"task_id"`
			}
			_ = json.Unmarshal(in, &a)
			rawID := strings.TrimSpace(a.TaskID)
			if info := agent.RunInfoFrom(ctx); info.TaskID > 0 {
				curID := strconv.FormatInt(info.TaskID, 10)
				if rawID == "" {
					rawID = curID
				} else if canon, ok := canonicalTaskID(rawID); !ok || canon != curID {
					return actool.Errorf(fmt.Sprintf("Currently in task #%s context; can only resume the current task", curID)), nil
				}
			}
			if rawID == "" {
				return actool.Errorf("task_id is required"), nil
			}
			t, ok := s.lookupTask(rawID)
			if !ok {
				return actool.Errorf("task does not exist: " + rawID), nil
			}
			res, err := s.resumeOrReopenTask(t, agent.AbortPausedByOrchestrator)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"task_id": t.ID, "status": res.Status, "queued": res.Queued})
		})
}

func (s *Server) toolGetTaskGraph() actool.CoreTool {
	return roTool("get_task_graph", "Read the exploration graph overview of the specified task (same as graph_overview: asset counts/frontier/findings/coverage, etc.), specified by task_id.",
		objSchema(map[string]any{"task_id": strParam("Task id")}, "task_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).GraphOverviewTool)
		})
}

func (s *Server) toolListTaskFindings() actool.CoreTool {
	return roTool("list_task_findings", "Read confirmed findings of the specified task (including flag/PoC; each item has id/task_id/intent_id/vulnclass/severity/summary/status), specified by task_id.",
		objSchema(map[string]any{"task_id": strParam("Task id")}, "task_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).ListFindingsTool)
		})
}

func (s *Server) toolAddHint() actool.CoreTool {
	return wrTool("add_task_hint", "Inject a strategic hint into the specified task (read by the task's planner in the next intent-generation round).\n"+
		"Prefer batch: submit multiple hints in the hints array at once (returns ids array with the same length and order as hints, failed items have id=0); for a single hint, omit hints and pass top-level text.",
		objSchema(map[string]any{
			"task_id":      strParam("Task id"),
			"hints":        map[string]any{"type": "array", "description": "[Preferred] Array of hints; each item has the same fields as top-level (text/asset_ids/traffic_refs).", "items": objSchema(map[string]any{"text": strParam("Hint content"), "asset_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}}, "traffic_refs": agent.HintTrafficSchema()})},
			"text":         strParam("[Single] Hint content"),
			"traffic_refs": agent.HintTrafficSchema(),
			"asset_ids":    map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "Anchored asset id(s) (optional, 0/1/multiple; asset ids within this task)"},
		}, "task_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).AddHintTool)
		})
}

func (s *Server) toolSetTaskGoals() actool.CoreTool {
	return wrTool("set_task_goals",
		"Add exploration goal(s) to the specified task, write them into the task graph, and automatically bring completed/paused tasks back to running to continue planning and execution (preserving the existing graph and findings without spawning a new task).\n"+
			"Prefer batch: submit multiple goals in the goals array at once (returns ids with the same length and order, failed items have id=0, see errors for details); for a single goal, omit goals and pass top-level text.",
		objSchema(map[string]any{
			"task_id":   strParam("Task id"),
			"goals":     map[string]any{"type": "array", "description": "[Preferred] Array of goals to add, processed in order. Each item: text (required, an independently verifiable final goal) + vulnclass (optional).", "items": objSchema(map[string]any{"text": strParam("An independently verifiable final goal"), "vulnclass": strParam("Optional: corresponding vulnerability class, e.g. SQLi/IDOR")}, "text")},
			"text":      strParam("[Single] One independently verifiable final Goal"),
			"vulnclass": strParam("[Single] Corresponding vulnerability class (if clear), e.g. SQLi/IDOR; leave empty for business logic goals"),
		}, "task_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).SetGoalsTool)
		})
}

func (s *Server) toolAddTaskIntent() actool.CoreTool {
	return wrTool("add_task_intent",
		"Directly dispatch exploration intent(s) to the specified task's frontier and automatically bring completed/paused tasks back to running for workers to claim and execute (preserving the existing graph and findings without spawning a new task).\n"+
			"Prefer batch: submit multiple directions in the intents array at once (returns ids with the same length and order, failed items have id=0, see errors for details); for a single intent, omit intents and pass top-level summary.",
		objSchema(map[string]any{
			"task_id":    strParam("Task id"),
			"intents":    map[string]any{"type": "array", "description": "[Preferred] Array of exploration directions to add; each item has the same fields as top-level (summary/asset_ids/parent_ids/priority).", "items": objSchema(map[string]any{"summary": strParam("Exploration direction summary"), "asset_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}}, "parent_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}}, "priority": map[string]any{"type": "integer"}}, "summary")},
			"summary":    strParam("[Single] One-sentence description of this exploration direction: what to do + why"),
			"asset_ids":  map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "Target asset id(s) (optional, 0/1/multiple)"},
			"parent_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "Upstream anchor fact/finding node id(s) (optional, 0/1/multiple; leave empty for a new top-level direction)"},
			"priority":   map[string]any{"type": "integer", "description": "Priority 0-10, default 5; 8-10 recommended for urgent direct intents"},
		}, "task_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).AddIntentTool)
		})
}

func (s *Server) toolGetWorkerTrace() actool.CoreTool {
	return roTool("get_task_worker_trace",
		"Inspect the execution trace of a work (intent) in the specified task: call get_task_worker_trace(task_id, intent_id) for step summaries, then pass step_ids=[...] to fetch full details of those steps (max 5 per call; extra ids are truncated to the first 5).",
		objSchema(map[string]any{
			"task_id":   strParam("Task id"),
			"intent_id": map[string]any{"type": "integer", "description": "Intent id (work within this task)"},
			"step_ids":  map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "Optional: step ids to fetch full content for (max 5 per call; only the first 5 are returned, remaining are listed in omitted_step_ids)"},
		}, "task_id", "intent_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).GetWorkerTraceTool)
		})
}

func (s *Server) toolListWorkerTraces() actool.CoreTool {
	return roTool("list_task_worker_traces", "List works (intents) executed in the specified task along with their step counts to identify which ones are worth inspecting (then use get_task_worker_trace).",
		objSchema(map[string]any{"task_id": strParam("Task id")}, "task_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).ListWorkerTracesTool)
		})
}

func (s *Server) toolSearchWorkerTraces() actool.CoreTool {
	return roTool("search_task_worker_traces", "Search execution traces across all works in the specified task by keyword (returns matching step summaries + intent_id).",
		objSchema(map[string]any{"task_id": strParam("Task id"), "q": strParam("Search keyword")}, "task_id", "q"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).SearchWorkerTracesTool)
		})
}

func (s *Server) toolGetTaskNodeDetail() actool.CoreTool {
	return roTool("get_task_node_detail",
		"Read full content of an exploration graph node in the specified task (finding/fact/intent/goal: summary + details/evidence/PoC). id is the exploration node id (e.g. returned by report_finding or listed in list_task_findings). Use it to fetch full evidence before writing a vulnerability report.",
		objSchema(map[string]any{
			"task_id": strParam("Task id"),
			"id":      map[string]any{"type": "integer", "description": "Exploration graph node id (not Asset id)"},
		}, "task_id", "id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).NodeDetailTool)
		})
}

func (s *Server) toolUpdateFindingReport() actool.CoreTool {
	return wrTool("update_finding_report",
		"Write/update the [Detailed Report] for a recorded finding (full Markdown text, replacing previous content). Pass the id returned by report_finding (the number in \"finding recorded: <id>\") as finding_id. Recommended sections: Vulnerability Overview, Impact & Risk, Reproduction Steps, Evidence/PoC, and Remediation.",
		objSchema(map[string]any{
			"finding_id":       map[string]any{"type": "integer", "description": "Target finding id (id returned by report_finding)"},
			"report":           strParam("Full detailed report in Markdown format"),
			"evidence_version": map[string]any{"type": "integer", "description": "Evidence version returned by get_finding_traffic; prevents the report from overwriting newer evidence updates"},
		}, "finding_id", "report"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				EvidenceVersion *int64          `json:"evidence_version"`
				FindingID       json.RawMessage `json:"finding_id"`
				Report          string          `json:"report"`
			}
			_ = json.Unmarshal(in, &a)
			nodeID := parseProfileID(a.FindingID)
			if nodeID <= 0 {
				return actool.Errorf("Invalid finding_id"), nil
			}
			fid, err := s.m.pg.FindingIDByNodeID(nodeID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if fid > 0 {
				if err := s.checkCaseReviewScope(ctx, "update_finding_report", findingCaseRequest{FindingID: json.RawMessage(i64s(fid))}); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if f, err := s.m.pg.GetFinding(fid); err == nil && f != nil && f.TaskID != nil {
					if err := s.archiveFindingScreenshots(*f.TaskID, a.Report); err != nil {
						return actool.Errorf("Failed to archive report screenshots: " + err.Error()), nil
					}
				}
				if conversationID := intercept.ConvIDFromContext(ctx); conversationID > 0 {
					if err := s.m.pg.SetFindingReportConversationID(fid, conversationID); err != nil {
						return actool.Errorf("Failed to link report conversation: " + err.Error()), nil
					}
				}
			}
			n, err := s.m.pg.SetFindingReportVersionByNodeID(ctx, nodeID, a.Report, a.EvidenceVersion)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if n == 0 {
				return actool.Errorf(fmt.Sprintf("No finding record found for finding_id=%d (register it with report_finding first)", nodeID)), nil
			}
			return actool.Text(fmt.Sprintf("finding %d report updated (%d chars)", nodeID, len(a.Report))), nil
		})
}

func (s *Server) deriveTaskStatus(t *Task) string {
	lifecycle := t.lifecycleSnapshot()
	switch {
	case isTerminalStatus(lifecycle.Status):
		return lifecycle.Status
	case lifecycle.Paused || s.engine.IsPaused(t.ID):
		return "paused"
	case s.engine.ReadyFor(t) && s.engine.Started(t.ID):
		return "running"
	}
	return "created"
}

func defaultOrchestrationToolBindings(name string) json.RawMessage {
	switch {
	case name == "resume_task":
		return json.RawMessage(`["auto","mainagent"]`)
	case name == "bind_finding_traffic" || strings.Contains(name, "finding_case") || name == "search_finding_duplicates" || name == "get_finding_record" || name == "merge_finding_records":
		return json.RawMessage(`["reporter"]`)
	default:
		return json.RawMessage(`["auto"]`)
	}
}

func (s *Server) seedOrchestrationTools() {
	autoAgents, _ := json.Marshal([]string{"auto"})
	for _, t := range s.orchestrationTools() {
		schema, _ := json.Marshal(t.InputSchema())
		_ = s.m.PG().SeedTool(t.Name(), t.Description(), schema, defaultOrchestrationToolBindings(t.Name()))
	}
	for _, t := range s.platformTools() {
		schema, _ := json.Marshal(t.InputSchema())
		_ = s.m.PG().SeedTool(t.Name(), t.Description(), schema, autoAgents)
	}
	s.seedShodanTools()
	s.refreshBuiltinToolSchemas()
	s.seedAutoDefaultBindings()
	s.seedTaskReopenBindings()
	s.seedPlannerDefaultBindings()
	s.seedPlannerListAssetsBinding()
	s.seedCompanyScopeRebind()
	s.seedWorkerReadToolsUnbind()
	s.seedWorkerReadbackRebind()
	s.seedAutoReportFindingBinding()
	s.unbindGoalMetDefault()
	s.reseedGoalsPrompt()
	s.reseedAutoPrompt()
	s.reseedMainAgentPrompt()
	s.reseedPlannerPrompt()
	s.reseedWorkerPrompt()
	s.reseedWorkerPromptV7()
	s.seedReporterAgent()
	s.upgradeReporterTriggerMessage()
	s.migrateReporterWorkflow()
	if s.m.pg.GetBool(settingBrowserScreenshot, defaultBrowserScreenshot) {
		if err := s.setReporterBrowserScreenshotVisibility(true); err != nil {
			log.Printf("[reporter] Failed to sync screenshot MCP startup config: %v", err)
		}
	}
	s.seedFindingTrafficTools()
	s.seedFindingWorkflowTools()
	s.seedFindingCaseTools()
}

func (s *Server) migrateReporterWorkflow() {
	const flag = "reporter_workflow_markdown_v2"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }()

	reporter, err := s.m.pg.GetAgentByKey("reporter")
	if err != nil || reporter == nil {
		return
	}
	if current, err := s.m.pg.CurrentPrompt(reporter.ID); err == nil &&
		(strings.Contains(current, "update_finding_reproduction") || strings.Contains(current, "Vulnerability reproduction writer agent")) {
		if _, err := s.m.pg.ResetPromptToDefault(reporter.ID, agent.ReporterDefaultPrompt); err != nil {
			log.Printf("[reporter] Failed to migrate legacy prompt: %v", err)
		} else {
			log.Printf("[reporter] Migrated legacy reproduction-steps prompt to Markdown report workflow")
		}
	}

	_ = s.m.pg.AddAgentToToolBinding("reporter", []string{
		"update_finding_report", "get_finding_traffic", "bind_finding_traffic",
		"get_task_node_detail", "list_task_findings", "get_task_worker_trace",
		"list_task_worker_traces", "search_task_worker_traces", "get_task_graph",
	})
	if _, err := s.m.pg.Exec(`UPDATE tools SET enabled=false, updated_at=now() WHERE key='update_finding_reproduction' AND system`); err != nil {
		log.Printf("[reporter] Failed to disable legacy reproduction tool: %v", err)
	}

	triggers, err := s.m.pg.ListTriggersFor("reporter")
	if err != nil {
		log.Printf("[reporter] Failed to read triggers: %v", err)
		return
	}
	for _, t := range triggers {
		if !t.OnToolCall || !strings.Contains(t.ToolCallMessage, "update_finding_reproduction") {
			continue
		}
		t.ToolCallMessage = reporterToolCallMessage
		if err := s.m.pg.UpdateTrigger(t); err != nil {
			log.Printf("[reporter] Failed to migrate legacy trigger: %v", err)
			continue
		}
		log.Printf("[reporter] Migrated legacy reproduction trigger to report-saving workflow")
	}
}

func (s *Server) refreshBuiltinToolSchemas() {
	const flag = "tool_schema_refresh_v9_task_reopen_tools"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	tools := append(s.orchestrationTools(), s.platformTools()...)
	for _, t := range tools {
		schema, _ := json.Marshal(t.InputSchema())
		if err := s.m.pg.RefreshToolDefaults(t.Name(), t.Description(), schema); err != nil {
			log.Printf("[tools] refresh %s schema failed: %v", t.Name(), err)
		}
	}
	refreshBuiltin := map[string]bool{"goal_met": true, "insert_assets": true, "list_facts": true}
	for _, sd := range agent.BuiltinToolSeeds() {
		if !refreshBuiltin[sd.Key] {
			continue
		}
		schema, _ := json.Marshal(sd.Schema)
		if err := s.m.pg.RefreshToolDefaults(sd.Key, sd.Desc, schema); err != nil {
			log.Printf("[tools] refresh %s desc failed: %v", sd.Key, err)
		}
	}
	_ = s.m.pg.SetSetting(flag, "true")
	log.Printf("[tools] Refreshed orchestration/platform tool schemas to code defaults (one-time)")
}

func (s *Server) unbindGoalMetDefault() {
	const flag = "goal_met_unbind_default_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if err := s.m.pg.RemoveAgentFromTool("planner", "goal_met"); err != nil {
		log.Printf("[tools] Failed to unbind goal_met from planner: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

func (s *Server) reseedGoalsPrompt() {
	const flag = "goals_prompt_english_v2"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }()
	a, err := s.m.pg.GetAgentByKey("goals")
	if err != nil || a == nil {
		return
	}
	tmpl := agent.BuiltinPromptSeeds()["goals"]
	if tmpl == "" {
		return
	}
	if cur, err := s.m.pg.CurrentPrompt(a.ID); err == nil && cur == tmpl {
		return
	}
	if _, err := s.m.pg.ResetPromptToDefault(a.ID, tmpl); err != nil {
		log.Printf("[prompts] Failed to reset goals prompt to new default: %v", err)
		return
	}
	log.Printf("[prompts] Appended new default version for goals prompt (constraint extraction step and English output, one-time)")
}

func (s *Server) reseedMainAgentPrompt() {
	const flag = "mainagent_prompt_task_reopen_v2"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }()
	a, err := s.m.pg.GetAgentByKey("mainagent")
	if err != nil || a == nil {
		return
	}
	tmpl := agent.BuiltinPromptSeeds()["mainagent"]
	if tmpl == "" {
		return
	}
	if cur, err := s.m.pg.CurrentPrompt(a.ID); err == nil && cur == tmpl {
		return
	}
	if _, err := s.m.pg.ResetPromptToDefault(a.ID, tmpl); err != nil {
		log.Printf("[prompts] Failed to reset mainagent prompt to new default: %v", err)
		return
	}
	log.Printf("[prompts] Appended new default version for mainagent prompt (added follow-up goal creation after goal completion, one-time)")
}

func (s *Server) reseedAutoPrompt() {
	const flag = "auto_prompt_task_reopen_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }()
	a, err := s.m.pg.GetAgentByKey("auto")
	if err != nil || a == nil {
		return
	}
	tmpl := agent.BuiltinPromptSeeds()["auto"]
	if tmpl == "" {
		return
	}
	if cur, err := s.m.pg.CurrentPrompt(a.ID); err == nil && cur == tmpl {
		return
	}
	if _, err := s.m.pg.ResetPromptToDefault(a.ID, tmpl); err != nil {
		log.Printf("[prompts] Failed to reset auto prompt to new default: %v", err)
		return
	}
	log.Printf("[prompts] Appended new default version for auto prompt (added resume_task/set_task_goals/add_task_intent, one-time)")
}

func (s *Server) reseedPlannerPrompt() {
	const flag = "planner_prompt_compact_realistic_v4"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }()
	a, err := s.m.pg.GetAgentByKey("planner")
	if err != nil || a == nil {
		return
	}
	tmpl := agent.BuiltinPromptSeeds()["planner"]
	if tmpl == "" {
		return
	}
	if cur, err := s.m.pg.CurrentPrompt(a.ID); err == nil && cur == tmpl {
		return
	}
	if _, err := s.m.pg.ResetPromptToDefault(a.ID, tmpl); err != nil {
		log.Printf("[prompts] Failed to reset planner prompt to new default: %v", err)
		return
	}
	log.Printf("[prompts] Appended new default version for planner prompt (finding context in graph overview, follow-up intents for critical and high findings, English output, one-time)")
}

func (s *Server) reseedWorkerPrompt() {
	const flag = "worker_prompt_compact_v6"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }()
	a, err := s.m.pg.GetAgentByKey("worker")
	if err != nil || a == nil {
		return
	}
	tmpl := agent.BuiltinPromptSeeds()["worker"]
	if tmpl == "" {
		return
	}
	if cur, err := s.m.pg.CurrentPrompt(a.ID); err == nil && cur == tmpl {
		return
	}
	if _, err := s.m.pg.ResetPromptToDefault(a.ID, tmpl); err != nil {
		log.Printf("[prompts] Failed to reset worker prompt to new default: %v", err)
		return
	}
	log.Printf("[prompts] Appended new default version for worker prompt (prove the impact of a confirmed finding within the intent, English output, one-time)")
}

func (s *Server) reseedWorkerPromptV7() {
	const flag = "worker_prompt_resistance_v7"
	const mark = "try all bypass techniques for this Intent before drawing conclusions;"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }()
	a, err := s.m.pg.GetAgentByKey("worker")
	if err != nil || a == nil {
		return
	}
	tmpl := agent.BuiltinPromptSeeds()["worker"]
	if tmpl == "" {
		return
	}
	cur, err := s.m.pg.CurrentPrompt(a.ID)
	if err == nil && !strings.Contains(cur, mark) {
		return
	}
	if _, err := s.m.pg.ResetPromptToDefault(a.ID, tmpl); err != nil {
		log.Printf("[prompts] Failed to reset worker prompt to the resistance-ladder default: %v", err)
		return
	}
	log.Printf("[prompts] Appended new default version for worker prompt (resistance ladder for 403/401/429/WAF/blind vectors, one-time)")
}

const reporterToolCallMessage = "A finding was just registered by report_finding above. Read finding_id (standalone finding record ID) and finding_node_id (exploration node ID) from the returned JSON," +
	"first call get_finding_traffic(finding_id) to read the current evidence list and its version (an empty list is normal; write the report as usual);" +
	"if runtime instructions enable auto-binding, verify and associate this finding's traffic before reading. Use finding_node_id for node details." +
	"finally call update_finding_report(finding_id=finding_node_id, report, evidence_version=<actual_version_read>) to save," +
	"evidence_version is required, otherwise the report will be permanently marked as stale. Do not mix up the two IDs."

const reporterToolCallMessageV1 = "A finding was just registered by report_finding above. Extract finding_id" +
	"(the number in tool output \"finding recorded: <id>\") and the task id from the trigger context, write the detailed report for this finding according to your role," +
	"and finally call update_finding_report(finding_id, report) to save."

func (s *Server) upgradeReporterTriggerMessage() {
	const flag = "reporter_trigger_evidence_version_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }()
	triggers, err := s.m.pg.ListTriggersFor("reporter")
	if err != nil {
		log.Printf("[reporter] Failed to read triggers: %v", err)
		return
	}
	for _, t := range triggers {
		if !t.OnToolCall || t.ToolCallMessage != reporterToolCallMessageV1 {
			continue
		}
		t.ToolCallMessage = reporterToolCallMessage
		if err := s.m.pg.UpdateTrigger(t); err != nil {
			log.Printf("[reporter] Failed to upgrade trigger message: %v", err)
			return
		}
		log.Printf("[reporter] Trigger message upgraded to read and pass back evidence_version")
	}
}

func (s *Server) seedReporterAgent() {
	const flag = "reporter_agent_seed_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }()

	if exist, _ := s.m.pg.GetAgentByKey("reporter"); exist != nil {
		return
	}
	a, err := s.m.pg.CreateAgent("reporter", "Report Writing",
		"Detailed vulnerability report writer: triggered automatically on new finding, retrieves evidence and execution trace, then writes and saves a Markdown report.")
	if err != nil {
		log.Printf("[reporter] Failed to create agent: %v", err)
		return
	}
	if err := s.m.pg.SeedPromptIfEmpty(a.ID, agent.ReporterDefaultPrompt); err != nil {
		log.Printf("[reporter] Failed to seed prompt: %v", err)
	}
	if err := s.m.pg.SetAgentTriggerBehavior("reporter", "parallel", "none", 5); err != nil {
		log.Printf("[reporter] Failed to set trigger run policy: %v", err)
	}
	if err := s.m.pg.AddAgentToToolBinding("reporter", []string{
		"update_finding_report", "get_task_node_detail", "list_task_findings",
		"get_task_worker_trace", "list_task_worker_traces", "search_task_worker_traces",
		"get_task_graph",
	}); err != nil {
		log.Printf("[reporter] Failed to bind tools: %v", err)
	}
	if _, err := s.m.pg.CreateTrigger(&db.AgentTrigger{
		AgentKey:        "reporter",
		Enabled:         true,
		OnToolCall:      true,
		ToolNames:       []string{"report_finding"},
		ToolCallMessage: reporterToolCallMessage,
	}); err != nil {
		log.Printf("[reporter] Failed to create trigger: %v", err)
	}
	log.Printf("[reporter] Provisioned \"Report Writer\" agent + finding trigger")
}

func (s *Server) seedAutoReportFindingBinding() {
	const flag = "auto_report_finding_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("auto", []string{"report_finding"}); err != nil {
		log.Printf("[auto] Failed to set default binding for report_finding: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

func (s *Server) seedPlannerDefaultBindings() {
	const flag = "planner_report_finding_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("planner", []string{"report_finding"}); err != nil {
		log.Printf("[planner] Failed to set default binding for report_finding: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

func (s *Server) seedPlannerListAssetsBinding() {
	const flag = "planner_list_assets_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("planner", []string{"list_assets"}); err != nil {
		log.Printf("[planner] Failed to set default binding for list_assets: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

func (s *Server) seedCompanyScopeRebind() {
	const flag = "company_scope_rebind_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("planner", []string{"add_company_scope"}); err != nil {
		log.Printf("[planner] Failed to set default binding for add_company_scope: %v", err)
		return
	}
	if err := s.m.pg.RemoveAgentFromTool("worker", "add_company_scope"); err != nil {
		log.Printf("[worker] Failed to unbind add_company_scope: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

func (s *Server) seedWorkerReadToolsUnbind() {
	const flag = "worker_readtools_unbind_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	for _, k := range []string{
		"list_facts", "list_companies", "list_worker_traces",
	} {
		if err := s.m.pg.RemoveAgentFromTool("worker", k); err != nil {
			log.Printf("[worker] Failed to unbind %s from worker: %v", k, err)
			return
		}
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

func (s *Server) seedWorkerReadbackRebind() {
	const flag = "worker_readback_rebind_v2"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("worker", []string{
		"search_all_worker_traces", "get_worker_trace", "node_detail",
	}); err != nil {
		log.Printf("[worker] Failed to bind review/detail tools: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

func (s *Server) seedAutoDefaultBindings() {
	const flag = "auto_default_bindings_v3"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	keys := make([]string, 0, len(platformToolKeys)+12)
	for _, t := range s.orchestrationTools() {
		keys = append(keys, t.Name())
	}
	keys = append(keys, platformToolKeys...)
	keys = append(keys, "insert_assets", "add_company_scope", "list_assets")
	if err := s.m.pg.AddAgentToToolBinding("auto", keys); err != nil {
		log.Printf("[auto] Failed to set default bindings: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

func (s *Server) seedTaskReopenBindings() {
	const flag = "task_reopen_bindings_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("auto", []string{"resume_task", "set_task_goals", "add_task_intent"}); err != nil {
		log.Printf("[auto] Failed to set default bindings for task reopen/steering tools: %v", err)
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("mainagent", []string{"resume_task"}); err != nil {
		log.Printf("[mainagent] Failed to set default binding for resume_task: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}
