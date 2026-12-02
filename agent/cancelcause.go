package agent

import (
	"context"
	"errors"
	"fmt"
)

type AbortCause struct {
	Code  string
	Short string
	Text  string
}

func (c *AbortCause) Error() string { return c.Text }

func cause(code, short, text string) *AbortCause {
	return &AbortCause{Code: code, Short: short, Text: text}
}

func Causef(code, short, format string, args ...any) *AbortCause {
	return &AbortCause{Code: code, Short: short, Text: fmt.Sprintf(format, args...)}
}

var (
	AbortPausedBySchedule = cause("paused_by_schedule", "Schedule window ended, pausing task", "The task will resume in the next schedule window; this execution has stopped")
	AbortPausedByProxy    = cause("paused_by_proxy", "Global proxy error, pausing task", "Global egress proxy connection failed, task paused; it will automatically resume once the proxy recovers")
	AbortPausedByUser     = cause("paused_by_user", "User paused the task",
		"User paused the task via the task control API (POST /api/tasks/{id}/control, action=pause). This Planner/Worker run was actively canceled; running intents will return to frontier(open) and be re-claimed to run from the start after resuming")
	AbortPausedByOrchestrator = cause("paused_by_orchestrator", "Orchestration Agent paused the task",
		"Orchestration Agent called the pause_task tool to pause this task. This Planner/Worker run was actively canceled; running intents will return to frontier(open) and re-execute after resuming")
	AbortTaskDeleted = cause("task_deleted", "Task was deleted",
		"Task is being deleted (DELETE /api/tasks/{id}); the deletion barrier canceled the running Planner, Worker, and Main Agent for this task; results from this run will no longer be used")
	AbortPausedOnReload = cause("paused_on_reload", "Backend restored the paused state of the task",
		"Backend restored the task's paused state on startup based on persisted database state. This run was canceled; normally no Agent is running during recovery")
	AbortGoalMet = cause("goal_met", "Planner determined the task goal has been met",
		"Planner determined the task goal has been met and marked the task as done, then canceled still-running Workers; these intents will be marked as stopped rather than failed")
	AbortNoResultStop = cause("no_result_stop", "Wait time for fruitless stop-loss drain has expired",
		"Task reached the fruitless checkpoint without meeting vulnerability count and severity requirements; hard cancellation executed after the 90-second drain grace period; intents are marked as exhausted, while written facts and assets are preserved")
	AbortSettleDrainTimeout = cause("settle_drain_timeout", "Wait time for task timeout drain has expired",
		"Task reached timeout and waited for running Workers to drain gracefully, but the 90-second drain grace period was insufficient, so hard cancellation was executed; intents will be marked as exhausted, while facts and assets written during drain are preserved")

	AbortKilledByPlanner = cause("killed_by_planner", "Planner terminated this intent",
		"Planner called kill_work to actively terminate this intent, usually indicating it went off track or has no further value; the intent will be marked as stopped and will not be automatically re-claimed")
	AbortWorkPausedByUser = cause("work_paused_by_user", "User paused this Worker intent",
		"User paused the running Worker. This call was canceled and the intent transitioned to paused; all registered intents, facts, findings, and activity logs are preserved, and it will re-execute from the start upon resume")
	AbortWorkCancelledByUser = cause("work_cancelled_by_user", "User deleted this Worker intent",
		"User deleted the running Worker. This call was canceled; after the Worker exits the write section, the server handles the intent according to the user's chosen deletion mode -- soft delete only marks it as deleted and keeps all outputs, while hard delete cascades to remove this intent and downstream nodes supported solely by it")
	AbortWorkFinished = cause("work_finished", "Worker finished normally and released context",
		"Worker finished normally and the engine released its context resources in detachWork. This is not a runtime interruption; if it appears in an interruption message, a race condition occurred between cancellation and teardown events")
	AbortPausedRaceGuard = cause("paused_race_guard", "Refused to start new run while task is paused",
		"While the task is paused, the engine refuses to issue a new execution context to prevent a race between claim and pause from launching a Worker; claimed intents will return to frontier")

	AbortChatStoppedByUser = cause("chat_stopped_by_user", "User stopped this conversation turn",
		"User clicked stop to actively abort this Main Agent or session Agent run. Activity logs already generated are preserved, and you can continue sending the next message")
	AbortChatPausedWithTask = cause("chat_paused_with_task", "Task paused and aborted Main Agent conversation",
		"When the user paused the task, the running Main Agent conversation was also canceled synchronously. Activity logs already generated are preserved; this turn's message will not be automatically replayed after resuming")
	AbortChatTurnFinished = cause("chat_turn_finished", "This conversation turn finished normally and released context",
		"This conversation turn finished normally and the server is releasing its context resources. This is not a runtime interruption; if it appears in an interruption message, a race condition occurred between cancellation and teardown events")

	AbortShutdown = cause("shutdown", "Backend process is shutting down",
		"Backend process received SIGINT or SIGTERM and is restarting, updating, or shutting down. All running Agents will be canceled; residual running intents will be reset to open and re-executed after restart")
	AbortRunHardTimeout = cause("run_hard_timeout", "Hard timeout fallback for single run triggered",
		"Single run exceeded the soft wall-clock budget plus extra grace period, indicating a model request or a tool did not return for a long time and prevented normal turn-boundary teardown. Check the last unreturned tool call before the interruption")
)

func AbortReason(ctx context.Context) (code, short, text string, ok bool) {
	c := context.Cause(ctx)
	if c == nil {
		return "", "", "", false
	}
	var ac *AbortCause
	if errors.As(c, &ac) {
		return ac.Code, ac.Short, ac.Text, true
	}
	switch {
	case errors.Is(c, context.DeadlineExceeded):
		return "deadline_exceeded", "Upstream context reached deadline",
			"Upstream context reached deadline, but the caller did not attach a named cause via WithTimeoutCause: " + c.Error(), true
	case errors.Is(c, context.Canceled):
		return "canceled_no_cause", "Canceler did not attach a named cause",
			"Upstream context was canceled, but the canceler did not attach a named cause via context.WithCancelCause; register a cause in agent/cancelcause.go and wire it into this cancellation point", true
	default:
		return "other", firstLine(c.Error(), 80), c.Error(), true
	}
}
