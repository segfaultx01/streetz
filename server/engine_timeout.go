package server

import (
	"context"
	"fmt"
	"log"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

const (
	settleDrainGrace     = 90 * time.Second
	deadlinePollInterval = 2 * time.Second
	deadlineMaxSleep     = 30 * time.Second
)

func (e *Engine) isSettling(taskID string) bool {
	v, _ := e.settling.Load(taskID)
	b, _ := v.(bool)
	return b
}

func (e *Engine) markSettling(taskID string) bool {
	_, loaded := e.settling.LoadOrStore(taskID, true)
	return !loaded
}

func (e *Engine) inflightCounter(taskID string) *int64 {
	v, _ := e.inflight.LoadOrStore(taskID, new(int64))
	return v.(*int64)
}

func (e *Engine) beginTaskOperation(taskID string) bool {
	e.deleteMu.RLock()
	defer e.deleteMu.RUnlock()
	if e.IsDeleting(taskID) {
		return false
	}
	atomic.AddInt64(e.inflightCounter(taskID), 1)
	return true
}

func (e *Engine) decInflight(taskID string) { atomic.AddInt64(e.inflightCounter(taskID), -1) }
func (e *Engine) inflightCount(taskID string) int64 {
	return atomic.LoadInt64(e.inflightCounter(taskID))
}

func (e *Engine) taskDeadline(t *Task) int64 {
	if v, ok := e.deadline.Load(t.ID); ok {
		return v.(int64)
	}
	deadlineAt := t.lifecycleSnapshot().DeadlineAt
	if deadlineAt > 0 {
		e.deadline.Store(t.ID, deadlineAt)
		return deadlineAt
	}
	return 0
}

func (e *Engine) resetTimeoutRevival(taskID string) {
	e.settling.Delete(taskID)
	e.deadline.Delete(taskID)
	e.stamped.Delete(taskID)
	e.coordStarted.Delete(taskID)
}

func (e *Engine) stampFirstRun(t *Task) {
	if t.TimeoutSeconds <= 0 {
		return
	}
	if _, loaded := e.stamped.LoadOrStore(t.ID, true); loaded {
		return
	}
	dl, err := e.m.StampTaskFirstRun(t.ID)
	if err != nil {
		log.Printf("[deadline] task %s failed to stamp first_run: %v", t.ID, err)
		e.stamped.Delete(t.ID)
		return
	}
	if dl > 0 {
		e.deadline.Store(t.ID, dl)
		log.Printf("[deadline] task %s first run, deadline at %s", t.ID, time.Unix(dl, 0).Format("2006-01-02 15:04:05"))
	}
}

func (e *Engine) clockCtx(base context.Context, t *Task, final bool) context.Context {
	dl := e.taskDeadline(t)
	if dl <= 0 && !final {
		return base
	}
	return agent.WithTaskClock(base, agent.TaskClock{DeadlineUnix: dl, Final: final})
}

func needsNoResultCoordinator(t *Task) bool {
	state := t.lifecycleSnapshot()
	return t.NoResultSeconds > 0 && (state.NoResultCheckedAt == 0 || state.StopReason == db.StopReasonNoResult)
}

func (e *Engine) startDeadlineCoordinator(ctx context.Context, t *Task) {
	if t == nil || (t.TimeoutSeconds <= 0 && !needsNoResultCoordinator(t)) {
		return
	}
	e.deleteMu.RLock()
	if e.IsDeleting(t.ID) {
		e.deleteMu.RUnlock()
		return
	}
	token := new(int)
	if _, loaded := e.coordStarted.LoadOrStore(t.ID, token); loaded {
		e.deleteMu.RUnlock()
		return
	}
	rt := e.registerTaskRoutines(ctx, t.ID, 1)
	e.deleteMu.RUnlock()
	runTaskRoutine(rt, func(loopCtx context.Context) {
		defer func() {
			if e.coordStarted.CompareAndDelete(t.ID, token) && loopCtx.Err() == nil && !e.isSettling(t.ID) && !isTerminalStatus(e.m.TaskStatus(t.ID)) {
				e.startDeadlineCoordinator(ctx, t)
			}
		}()
		e.deadlineCoordinator(loopCtx, t)
	})
}

func (e *Engine) deadlineCoordinator(ctx context.Context, t *Task) {
	for {
		if ctx.Err() != nil || isTerminalStatus(e.m.TaskStatus(t.ID)) {
			return
		}
		state := t.lifecycleSnapshot()
		if state.NoResultCheckedAt > 0 && state.StopReason == db.StopReasonNoResult {
			e.settleTask(ctx, t, db.StopReasonNoResult)
			return
		}
		nap := deadlineMaxSleep
		if dl := e.taskDeadline(t); dl > 0 {
			remaining := time.Until(time.Unix(dl, 0))
			if remaining <= 0 {
				e.settleTask(ctx, t, "")
				return
			}
			nap = min(nap, remaining)
		} else if t.TimeoutSeconds > 0 {
			nap = deadlinePollInterval
		}
		if t.NoResultSeconds > 0 && state.NoResultCheckedAt == 0 {
			remaining := noResultRemaining(t.NoResultSeconds, state, time.Now().Unix())
			if remaining <= 0 {
				stop, err := e.checkNoResultCheckpoint(t)
				if err != nil {
					log.Printf("[no-result] task %s check failed: %v", t.ID, err)
					nap = deadlinePollInterval
				} else if stop {
					e.settleTask(ctx, t, db.StopReasonNoResult)
					return
				}
			} else {
				nap = min(nap, remaining)
			}
		}
		if t.TimeoutSeconds <= 0 && (t.NoResultSeconds <= 0 || t.lifecycleSnapshot().NoResultCheckedAt > 0) {
			return
		}
		if sleepCtx(ctx, nap) {
			return
		}
	}
}

func (e *Engine) checkNoResultCheckpoint(t *Task) (bool, error) {
	e.m.taskStateMu.Lock()
	defer e.m.taskStateMu.Unlock()
	state := t.lifecycleSnapshot()
	if state.NoResultCheckedAt > 0 || isTerminalStatus(state.Status) || noResultRemaining(t.NoResultSeconds, state, time.Now().Unix()) > 0 {
		return false, nil
	}
	id, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil {
		return false, err
	}
	minimum := max(1, t.NoResultMinFindings)
	count, stop, checked, err := e.m.pg.CheckNoResultCheckpoint(context.Background(), id, minimum, t.NoResultMinSeverity)
	if err != nil || checked == nil {
		return false, err
	}
	t.updateLifecycle(func(s *taskLifecycleState) {
		s.NoResultCheckedAt = checked.Unix()
		if stop {
			s.StopReason = db.StopReasonNoResult
		}
	})
	severity := t.NoResultMinSeverity
	if severity == "" {
		severity = "Any severity"
	} else {
		severity += "and above"
	}
	summary := fmt.Sprintf("No-result check passed: qualifying findings %d/%d (severity %s); task continues without further checks", count, minimum, severity)
	if stop {
		runtime := taskRunSeconds(state.ActiveRunSeconds, state.RunSegmentStartedAt, checked.Unix(), state.Status, state.Paused, state.Queued) - state.NoResultBaseSeconds
		summary = fmt.Sprintf("No-result stop-loss: ran %s, qualifying findings %d/%d (severity %s); task stopped automatically", time.Duration(runtime)*time.Second, count, minimum, severity)
	}
	e.emitActivity(t, db.Activity{Worker: "system", Kind: "text", Summary: summary})
	return stop, nil
}

func (e *Engine) settleTask(ctx context.Context, t *Task, reason string) {
	if !e.markSettling(t.ID) {
		return
	}
	log.Printf("[deadline] task %s entering wrap-up sequence, reason=%s", t.ID, reason)

	hardStop := time.Now().Add(settleDrainGrace)
	for e.inflightCount(t.ID) > 0 {
		if time.Now().After(hardStop) {
			log.Printf("[deadline] task %s drain timed out (%s), force-canceling active runs", t.ID, settleDrainGrace)
			cause := agent.AbortSettleDrainTimeout
			if reason == db.StopReasonNoResult {
				cause = agent.AbortNoResultStop
			}
			e.cancelExec(t.ID, cause)
			_ = sleepCtx(ctx, 3*time.Second)
			break
		}
		if sleepCtx(ctx, 500*time.Millisecond) {
			return
		}
	}

	met := e.runFinalPlannerRound(ctx, t, reason)
	if !e.beginTaskOperation(t.ID) {
		return
	}
	defer e.decInflight(t.ID)

	status := "timeout"
	if met {
		status = "done"
	}
	won, err := e.m.SetTaskStatusGuardedReason(t.ID, status, reason)
	switch {
	case err != nil:
		log.Printf("[deadline] task %s failed to persist terminal state: %v", t.ID, err)
	case won:
		log.Printf("[deadline] task %s wrap-up completed, terminal_state=%s", t.ID, status)
	default:
		log.Printf("[deadline] task %s already in terminal state at wrap-up, keeping existing status", t.ID)
	}
}

func (e *Engine) runFinalPlannerRound(ctx context.Context, t *Task, reason string) (met bool) {
	if e.IsDeleting(t.ID) {
		return false
	}
	planner, _ := e.snapshotFor(t)
	for planner == nil {
		if sleepCtx(ctx, deadlinePollInterval) {
			return false
		}
		if isTerminalStatus(e.m.TaskStatus(t.ID)) {
			return false
		}
		if e.IsDeleting(t.ID) {
			return false
		}
		planner, _ = e.snapshotFor(t)
	}
	fctx := e.clockCtx(ctx, t, true)
	if !e.beginTaskOperation(t.ID) {
		return false
	}
	defer e.decInflight(t.ID)
	emit := func(r db.Activity) { e.emitActivity(t, r) }
	label := "Task timeout finalization"
	if reason == db.StopReasonNoResult {
		label = "No-result stop-loss wrap-up"
	}
	e.emitActivity(t, db.Activity{Worker: "planner", Kind: "round",
		Summary: fmt.Sprintf("%s - Final verdict (round %d)", label, e.nextPlannerRound(t.ID))})
	tTaskID, _ := strconv.ParseInt(t.ID, 10, 64)
	e.BeginLLMCall(t.ID)
	met, decision, err := planner.Plan(fctx, tTaskID, e.m.assets, t.Store, t.Goal, t.drainTriggers(), emit)
	e.EndLLMCall(t.ID)
	if err != nil {
		log.Printf("[deadline] task %s final planning error: %v", t.ID, err)
	} else if met {
		log.Printf("[deadline] task %s final verdict goal achieved: %s", t.ID, decision)
	}
	return met
}
