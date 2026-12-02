package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

const maxBatchControlIDs = 100

type taskControlResult struct {
	ID     string `json:"id"`
	Paused bool   `json:"paused"`
	Queued bool   `json:"queued"`
	Status string `json:"status"`
}

type intentControlResult struct {
	ID      int64             `json:"id"`
	State   string            `json:"state"`
	Deleted *db.IntentCleanup `json:"deleted,omitempty"`
}

type parsedTaskID struct {
	id    string
	valid bool
}

func normalizeBatchTaskIDs(raw []string) []parsedTaskID {
	seen := map[string]bool{}
	seenInvalid := map[string]bool{}
	taskIDs := make([]parsedTaskID, 0, len(raw))
	for _, item := range raw {
		trimmed := strings.TrimSpace(item)
		id, valid := canonicalTaskID(trimmed)
		if !valid {
			if seenInvalid[trimmed] {
				continue
			}
			seenInvalid[trimmed] = true
			taskIDs = append(taskIDs, parsedTaskID{id: trimmed})
			continue
		}
		if seen[id] {
			continue
		}
		seen[id] = true
		taskIDs = append(taskIDs, parsedTaskID{id: id, valid: true})
	}
	return taskIDs
}

type batchControlItem struct {
	ID     string `json:"id"`
	OK     bool   `json:"ok"`
	Status string `json:"status,omitempty"`
	Queued bool   `json:"queued,omitempty"`
	Error  string `json:"error,omitempty"`
}

func (s *Server) resumeAdmissionMode(t *Task) string {
	if t == nil {
		return "resume"
	}
	lifecycle := t.lifecycleSnapshot()
	if lifecycle.QueueMode == "bootstrap" {
		return "bootstrap"
	}
	if lifecycle.FirstRunAt == 0 {
		goals, err := t.Store.ListByKind(db.KindGoal, 1)
		if err == nil && len(goals) == 0 {
			return "bootstrap"
		}
	}
	return "resume"
}

func (s *Server) applyTaskControl(t *Task, action string) (taskControlResult, error) {
	return s.applyTaskControlWithCause(t, action, agent.AbortPausedByUser)
}

func (s *Server) applyTaskControlWithCause(t *Task, action string, pauseCause error) (taskControlResult, error) {
	if t == nil {
		return taskControlResult{}, fmt.Errorf("task not found")
	}
	out := taskControlResult{ID: t.ID}
	switch action {
	case "pause":
		s.concMu.Lock()
		defer s.concMu.Unlock()
		current, exists := s.m.Task(t.ID)
		if !exists || current != t || s.engine.IsDeleting(t.ID) {
			return out, fmt.Errorf("This task is being deleted and cannot be controlled")
		}
		if !s.engine.beginTaskOperation(t.ID) {
			return out, fmt.Errorf("This task is being deleted and cannot be controlled")
		}
		defer s.engine.decInflight(t.ID)
		lifecycle := t.lifecycleSnapshot()
		if isTerminalStatus(lifecycle.Status) {
			return out, fmt.Errorf("Finished tasks cannot be paused")
		}
		if lifecycle.Paused {
			if pauseCause != agent.AbortPausedBySchedule {
				if pauseCause == nil {
					pauseCause = agent.AbortPausedByUser
				}
				reason := "paused_by_user"
				if pauseCause == agent.AbortPausedByOrchestrator {
					reason = "paused_by_orchestrator"
				}
				if pauseCause == agent.AbortPausedByProxy {
					reason = "paused_by_proxy"
				}
				if _, err := s.m.pg.Exec(`UPDATE tasks SET schedule_paused=false, pause_reason=$2 WHERE id=$1`, t.ID, reason); err != nil {
					return out, err
				}
				t.updateLifecycle(func(state *taskLifecycleState) {
					state.PauseReason = reason
					state.ReconnectAttempt = 0
					state.ReconnectMax = 0
					state.ReconnectNextAt = 0
					state.ReconnectExhausted = false
					state.ReconnectLastError = ""
				})
				s.engine.Pause(t.ID, pauseCause)
				out.Paused = true
				out.Status = "paused"
				return out, nil
			}
			return out, fmt.Errorf("Task is already paused")
		}
		wasQueued := lifecycle.Queued
		wasEnginePaused := s.engine.IsPaused(t.ID)
		if pauseCause == nil {
			pauseCause = agent.AbortPausedByUser
		}
		s.engine.Pause(t.ID, pauseCause)
		reason := "paused_by_user"
		if pauseCause == agent.AbortPausedBySchedule {
			reason = "paused_by_schedule"
		}
		if pauseCause == agent.AbortPausedByOrchestrator {
			reason = "paused_by_orchestrator"
		}
		if pauseCause == agent.AbortPausedByProxy {
			reason = "paused_by_proxy"
		}
		if err := s.m.ApplyTaskPauseOriginReason(t.ID, reason, pauseCause == agent.AbortPausedBySchedule); err != nil {
			stillProxyPaused := t.lifecycleSnapshot().PauseReason == "paused_by_proxy"
			if !stillProxyPaused && !wasEnginePaused && !wasQueued {
				s.engine.Resume(t)
			}
			return out, err
		}
		s.cancelTaskChat(t.ID, agent.AbortChatPausedWithTask)
		out.Paused, out.Status = true, "paused"
		go s.reconcileConcurrency()
	case "resume":
		queued, err := s.admitTaskWhenScheduled(t, "resume", true, pauseCause == agent.AbortPausedBySchedule)
		if err != nil {
			return out, err
		}
		out.Queued = queued
		out.Status = map[bool]string{true: "queued", false: "running"}[queued]
	default:
		return out, fmt.Errorf("action must be pause|resume")
	}
	log.Printf("[task] #%s %s", t.ID, map[string]string{"pause": "Paused", "resume": "Resumed"}[action])
	return out, nil
}

func (s *Server) resumeOrReopenTask(t *Task, cause error) (taskControlResult, error) {
	if t == nil {
		return taskControlResult{}, fmt.Errorf("task not found")
	}
	out := taskControlResult{ID: t.ID}
	lifecycle := t.lifecycleSnapshot()
	if !isTerminalStatus(lifecycle.Status) {
		if lifecycle.Paused || s.engine.IsPaused(t.ID) {
			return s.applyTaskControlWithCause(t, "resume", cause)
		}
		if lifecycle.Queued {
			return out, fmt.Errorf("Task is already queued to run; no need to resume")
		}
		if s.engine.Started(t.ID) {
			return out, fmt.Errorf("Task is already running; no need to resume")
		}
		mode := s.resumeAdmissionMode(t)
		queued, err := s.admitTask(t, mode)
		if err != nil {
			return out, err
		}
		out.Queued = queued
		out.Status = map[bool]string{true: "queued", false: "running"}[queued]
		return out, nil
	}

	if !s.engine.beginTaskOperation(t.ID) {
		return out, fmt.Errorf("Task is being deleted and cannot be resumed")
	}
	defer s.engine.decInflight(t.ID)

	current, exists := s.m.Task(t.ID)
	if !exists || current != t || s.engine.IsDeleting(t.ID) {
		return out, fmt.Errorf("Task is being deleted and cannot be resumed")
	}
	lifecycle = t.lifecycleSnapshot()
	if !isTerminalStatus(lifecycle.Status) {
		if lifecycle.Paused || s.engine.IsPaused(t.ID) {
			return s.applyTaskControlWithCause(t, "resume", cause)
		}
		out.Queued = lifecycle.Queued
		out.Status = s.deriveTaskStatus(t)
		return out, nil
	}

	hasOpenGoal, err := t.Store.HasOpenGoal()
	if err != nil {
		return out, err
	}
	hasActiveIntent, err := t.Store.HasActiveIntent()
	if err != nil {
		return out, err
	}
	mode := "resume"
	if !hasOpenGoal && !hasActiveIntent {
		goals, gErr := t.Store.ListByKind(db.KindGoal, 1)
		if gErr == nil && len(goals) == 0 && lifecycle.FirstRunAt == 0 {
			mode = "bootstrap"
		} else {
			return out, fmt.Errorf("All task goals are achieved and there are no pending (open) intents, so the task cannot be resumed directly; add new goals via set_goals/set_task_goals or dispatch a new intent via add_intent/add_task_intent first (the system will automatically transition the task back to running)")
		}
	}
	queued, err := s.admitTask(t, mode)
	if err != nil {
		return out, err
	}
	out.Queued = queued
	out.Status = map[bool]string{true: "queued", false: "running"}[queued]
	summary := "Task reopened; continuing remaining exploration work"
	if queued {
		summary = "Task reopened and queued, waiting for an execution slot"
	}
	s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: "text", Summary: summary})
	log.Printf("[task] #%s reopened to continue running (from=%s status=%s)", t.ID, lifecycle.Status, out.Status)
	return out, nil
}

func intentSummaryOf(n *db.Node) string {
	if n == nil {
		return ""
	}
	var p map[string]any
	if json.Unmarshal(n.Payload, &p) == nil {
		if s, ok := p["summary"].(string); ok {
			return s
		}
	}
	return ""
}

func (s *Server) applyIntentControl(ctx context.Context, t *Task, iid int64, action, reason, mode string) (intentControlResult, error) {
	out := intentControlResult{ID: iid}
	node, err := t.Store.GetNode(iid)
	if err != nil {
		return out, err
	}
	if node == nil {
		if inherited, sourceErr := t.Store.GetNodeWithSources(iid); sourceErr == nil && inherited != nil && inherited.Inherited {
			return out, fmt.Errorf("Inherited intents are read-only and cannot be controlled")
		}
		return out, fmt.Errorf("intent not found")
	}
	if node.Kind != db.KindIntent {
		return out, fmt.Errorf("node is not an intent")
	}
	switch action {
	case "pause":
		if node.State != "running" {
			return out, fmt.Errorf("Only running intents can be paused")
		}
		if err := s.engine.ControlWork(ctx, iid, "pause"); err != nil {
			return out, err
		}
		out.State = "paused"
	case "resume":
		if node.State != "paused" {
			return out, fmt.Errorf("Only paused intents can be resumed")
		}
		changed, err := t.Store.CompareAndSetIntentState(iid, "paused", "open")
		if err != nil {
			return out, err
		}
		if !changed {
			return out, fmt.Errorf("%w: intent is no longer in paused state", db.ErrIntentStateConflict)
		}
		t.Notify()
		out.State = "open"
	case "cancel":
		if node.State != "running" && node.State != "paused" && node.State != "open" {
			return out, fmt.Errorf("Only open/running/paused intents can be deleted")
		}
		reason = strings.TrimSpace(reason)
		if reason == "" {
			return out, fmt.Errorf("Enter a deletion reason")
		}
		if node.State == "running" {
			if err := s.engine.ControlWork(ctx, iid, "cancel"); err != nil {
				return out, err
			}
		}
		summary := intentSummaryOf(node)
		if mode == "hard" {
			cleanup, err := t.Store.CancelIntent(iid)
			if err != nil {
				return out, err
			}
			s.cancelWorkerSide(t.ID, t.ExpID, iid)
			t.NotifyCancelled(iid, summary, reason)
			out.Deleted = &cleanup
			out.State = ""
		} else {
			if _, err := t.Store.SoftDeleteIntent(iid, reason); err != nil {
				return out, err
			}
			s.cancelWorkerSide(t.ID, t.ExpID, iid)
			t.NotifyCancelled(iid, summary, reason)
			out.State = db.StateIntentDeleted
		}
	default:
		return out, fmt.Errorf("action must be pause|resume|cancel")
	}
	return out, nil
}

func (s *Server) controlTasksBatch(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
	var req struct {
		TaskIDs []string `json:"task_ids"`
		Action  string   `json:"action"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if req.Action != "pause" && req.Action != "resume" {
		writeErr(w, 400, "action must be pause|resume")
		return
	}
	taskIDs := normalizeBatchTaskIDs(req.TaskIDs)
	if len(taskIDs) == 0 || len(taskIDs) > maxBatchControlIDs {
		writeErr(w, 400, fmt.Sprintf("Select between 1 and %d task IDs", maxBatchControlIDs))
		return
	}
	items := make([]batchControlItem, 0, len(taskIDs))
	for _, parsed := range taskIDs {
		item := batchControlItem{ID: parsed.id}
		if !parsed.valid {
			item.Error = "bad task id"
			items = append(items, item)
			continue
		}
		t, ok := s.m.Task(parsed.id)
		if !ok {
			item.Error = "task not found"
			items = append(items, item)
			continue
		}
		result, err := s.applyTaskControl(t, req.Action)
		if err != nil {
			item.Error = err.Error()
		} else {
			item.OK, item.Status, item.Queued = true, result.Status, result.Queued
		}
		items = append(items, item)
	}
	writeJSON(w, 200, map[string]any{"items": items})
}
