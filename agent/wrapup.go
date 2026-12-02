package agent

import (
	"strings"

	"github.com/Autumn-27/norma/harness"
)

var WrapupOverride func(agentKey string) (string, bool)

var WrapupMaxTurnsOverride func(agentKey string) (int, bool)

var wrapupDefaults = map[string]string{
	"worker":    settleWrapUpPrompt,
	"planner":   plannerWrapUpDefault,
	"mainagent": mainAgentWrapUpDefault,
}

var wrapupTurnDefaults = map[string]int{
	"worker":    10,
	"planner":   10,
	"mainagent": 10,
}

const genericWrapupTurns = 10

const plannerWrapUpDefault = "Your step budget for this planning round is nearly exhausted -- note that only [this round] is ending; the system will wake you again as the situation evolves to continue planning, this is not Task termination, so do not try to wrap up the entire plan here. Persist the conclusions you have already reached so this round is not wasted, but [do not force filler Intents just to wrap up] (0 Intents in a round is completely normal): (1) if you have identified exploration directions [ready to dispatch now], batch-submit them in one add_intent call (do not hold back ready ideas); (2) for any Goal proven achieved by a Finding/Fact, call prove_goal to mark it met (do not miss any); (3) if you identified a multi-step serial exploit chain, record it with TodoWrite so you can resume dispatching on the next wake-up. End this round immediately afterward without outputting summary text."

const mainAgentWrapUpDefault = "Your step budget is nearly exhausted and this interaction is about to end. Do not start any new exploration or actions. Please **output a single plain-text sentence** summarizing current progress, key conclusions, and recommended next steps for the user."

const genericWrapUpDefault = "You are about to be terminated because your budget is exhausted. First write back any completed results not yet persisted, then **output a single plain-text sentence** summarizing what you did and your key conclusions (this sentence will be displayed as the result of this run)."

func WrapupDefault(agentKey string) string {
	if d, ok := wrapupDefaults[agentKey]; ok {
		return d
	}
	return genericWrapUpDefault
}

func WrapupTurnsDefault(agentKey string) int {
	if n, ok := wrapupTurnDefaults[agentKey]; ok {
		return n
	}
	return genericWrapupTurns
}

func resolveWrapup(agentKey string) string {
	if WrapupOverride != nil {
		if t, ok := WrapupOverride(agentKey); ok && strings.TrimSpace(t) != "" {
			return t
		}
	}
	return WrapupDefault(agentKey)
}

func resolveWrapupTurns(agentKey string) int {
	if WrapupMaxTurnsOverride != nil {
		if v, ok := WrapupMaxTurnsOverride(agentKey); ok && v > 0 {
			return v
		}
	}
	return WrapupTurnsDefault(agentKey)
}

func wrapupSettlement(agentKey string, disabledTools []string) *harness.Settlement {
	return &harness.Settlement{
		Prompt:        resolveWrapup(agentKey),
		DisabledTools: disabledTools,
		MaxTurns:      resolveWrapupTurns(agentKey),
	}
}

var (
	WrapupTaskTimeoutOverride      func(agentKey string) (string, bool)
	WrapupTaskTimeoutTurnsOverride func(agentKey string) (int, bool)
)

var taskTimeoutWrapupDefaults = map[string]string{
	"worker":  workerTaskTimeoutDefault,
	"planner": plannerTaskTimeoutDefault,
}

const workerTaskTimeoutDefault = "**The entire Task has reached its timeout limit and is about to end** (this is not your single-run budget, the whole exploration is ending). Last chance: (1) persist [all] findings you identified that have not been written back yet -- insert_assets for new assets, record_fact for exploration conclusions/facts, report_finding for confirmed vulnerabilities; (2) do not start any new commands or probes; (3) **output a single plain-text sentence at the end** summarizing your key conclusions for this Intent."

const plannerTaskTimeoutDefault = "**The entire Task has reached its timeout limit and is about to end** (not just this round, the entire Task is terminating). Based on [all] current Facts and Findings, make one final Goal evaluation: call prove_goal to mark any Goal proven by evidence as met (do not miss any). **Do not generate any new Intents** (newly dispatched Intents will not be executed). Finish right after evaluation without outputting summary text."

func TaskTimeoutWrapupDefault(agentKey string) string {
	return taskTimeoutWrapupDefaults[agentKey]
}

func resolveTaskTimeoutWrapup(agentKey string) string {
	if WrapupTaskTimeoutOverride != nil {
		if t, ok := WrapupTaskTimeoutOverride(agentKey); ok && strings.TrimSpace(t) != "" {
			return t
		}
	}
	return TaskTimeoutWrapupDefault(agentKey)
}

func resolveTaskTimeoutTurns(agentKey string) int {
	if WrapupTaskTimeoutTurnsOverride != nil {
		if v, ok := WrapupTaskTimeoutTurnsOverride(agentKey); ok && v > 0 {
			return v
		}
	}
	return resolveWrapupTurns(agentKey)
}

func wrapupSettlementForTask(agentKey string, disabledTools []string, clamped bool) *harness.Settlement {
	perRun := resolveWrapup(agentKey)
	st := &harness.Settlement{
		Prompt:        perRun,
		DisabledTools: disabledTools,
		MaxTurns:      resolveWrapupTurns(agentKey),
	}
	if clamped {
		if tt := resolveTaskTimeoutWrapup(agentKey); tt != "" {
			st.PromptByReason = map[harness.TerminalReason]string{
				harness.ReasonTimeout:  tt,
				harness.ReasonMaxTurns: perRun,
			}
			st.MaxTurns = resolveTaskTimeoutTurns(agentKey)
		}
	}
	return st
}
