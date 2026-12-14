import type { Activity, FindingCase, FindingRetest, Severity } from "./types";

export type ReproSubject = { findingId: string; findingName?: string } | { caseId: string; title: string };

export const REPRO_PHASES = ["read", "write", "run", "save"] as const;

export function reproButtonVariant(severity: Severity | ""): "default" | "outline" {
  return severity === "critical" || severity === "high" ? "default" : "outline";
}

export function caseTopSeverity(counts: Pick<FindingCase, "critical" | "high" | "medium" | "low">): Severity {
  if (counts.critical) return "critical";
  if (counts.high) return "high";
  if (counts.medium) return "medium";
  return "low";
}

const scriptRunPattern =
  /(?:^|[\s;&|`$>(\\])(?:\S*\/)?(?:python3?|bash|sh)\s+(?:\S*\/)?repro_finding_\d+\.(?:py|sh)\b/i;
const scriptExecPattern = /(?:^|[\s;&|`$>(\\])(?:\.\/|\S*\/)repro_finding_\d+\.sh\b/;

export function isActiveRetest(retest: FindingRetest) {
  return retest.status === "pending" || retest.status === "running";
}

export function reproPhase(activity: Activity[], retest: FindingRetest): number {
  if (!isActiveRetest(retest)) return 0;
  let written = false;
  let ran = false;
  let saved = false;
  for (const step of activity) {
    if (step.kind !== "tool_use") continue;
    if (step.tool === "Write" || step.summary.includes("repro_finding_")) written = true;
    if (scriptRunPattern.test(step.summary) || scriptExecPattern.test(step.summary)) {
      written = true;
      ran = true;
    } else if (written && step.tool === "Bash" && /\.(?:py|sh)\b/.test(step.summary)) {
      ran = true;
    }
    if (step.tool === "record_finding_retest_result") saved = true;
  }
  return 1 + Number(written) + Number(ran) + Number(saved);
}

export function retestLabelKey(retest: FindingRetest): string {
  if (retest.status === "pending") return "repro.status.pending";
  if (retest.status === "running") {
    return retest.mode === "reproduce" ? "repro.status.reproducing" : "repro.status.retesting";
  }
  if (retest.status === "completed") {
    if (retest.verdict === "reproduced") {
      return retest.mode === "reproduce" ? "repro.status.reproduced" : "repro.status.stillReproducible";
    }
    if (retest.verdict === "fixed") {
      return retest.mode === "reproduce" ? "repro.status.notReproduced" : "repro.status.fixConfirmed";
    }
    return "repro.status.inconclusive";
  }
  return retest.status === "failed" ? "repro.status.failed" : "repro.status.stopped";
}

export function retestTone(retest: FindingRetest): "default" | "secondary" | "destructive" | "outline" {
  if (retest.status === "running") return "default";
  if (retest.status === "completed" && retest.verdict === "reproduced") return "destructive";
  if (retest.status === "completed" && retest.verdict === "fixed") return "secondary";
  return "outline";
}
