import { toolInputText } from "@/lib/execution-display";
import type { Activity, Task, TaskNode } from "@/lib/types";

export function fmtTokens(n: number): string {
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(n >= 10_000_000 ? 0 : 1)}M`;
  if (n >= 1000) return `${(n / 1000).toFixed(n >= 10_000 ? 0 : 1)}k`;
  return String(n);
}

export function fmtDuration(sec: number): string {
  if (sec <= 0) return "—";
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  const m = Math.floor((sec % 3600) / 60);
  const s = sec % 60;
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  if (m > 0) return `${m}m ${s}s`;
  return `${s}s`;
}

export function fmtRelative(iso: string, nowMs = Date.now()): string {
  const then = Date.parse(iso);
  if (!Number.isFinite(then)) return "—";
  const seconds = Math.max(0, Math.round((nowMs - then) / 1000));
  if (seconds < 45) return "just now";
  if (seconds < 3600) return `${Math.round(seconds / 60)} min ago`;
  if (seconds < 86400) return `${Math.round(seconds / 3600)} h ago`;
  return `${Math.round(seconds / 86400)} d ago`;
}

export function taskRunSeconds(task: Task, nowSec: number): number {
  const active = Math.max(0, Math.floor(task.active_run_seconds ?? 0));
  const segmentStart = task.run_segment_started_unix ?? 0;
  if (task.status === "running" && !task.paused && !task.queued && segmentStart > 0) {
    return active + Math.max(0, nowSec - segmentStart);
  }
  return active;
}

export function intentSummary(node: TaskNode): string {
  const fallback = node.payload ?? "";
  try {
    const payload = JSON.parse(fallback);
    return payload && typeof payload.summary === "string" ? payload.summary : fallback;
  } catch {
    return fallback;
  }
}

export function latestToolForIntent(activity: Activity[], intentId: string): Activity | undefined {
  for (let index = activity.length - 1; index >= 0; index--) {
    const item = activity[index];
    if (item.kind === "tool_use" && item.intent_id === intentId) return item;
  }
  return undefined;
}

export function lastToolCalls(activity: Activity[], count: number): Activity[] {
  const out: Activity[] = [];
  for (let index = activity.length - 1; index >= 0 && out.length < count; index--) {
    if (activity[index].kind === "tool_use") out.unshift(activity[index]);
  }
  return out;
}

export function recentToolErrors(activity: Activity[], count: number): Activity[] {
  const out: Activity[] = [];
  for (let index = activity.length - 1; index >= 0 && out.length < count; index--) {
    const item = activity[index];
    if (item.is_error && item.kind !== "result") out.unshift(item);
  }
  return out;
}

export function interruptedRuns(activity: Activity[], count: number): Activity[] {
  const out: Activity[] = [];
  for (let index = activity.length - 1; index >= 0 && out.length < count; index--) {
    const item = activity[index];
    if (item.is_error && item.kind === "result") out.unshift(item);
  }
  return out;
}

export function toolCallFor(result: Activity, activity: Activity[]): Activity | undefined {
  if (!result.tool_use_id) return undefined;
  for (let index = activity.length - 1; index >= 0; index--) {
    const call = activity[index];
    if (call.kind === "tool_use" && call.tool_use_id === result.tool_use_id) return call;
  }
  return undefined;
}

export function runStopText(item: Activity): string {
  return item.summary
    .trim()
    .replace(/^\(/, "")
    .replace(/\)$/, "")
    .replace(/^No text Summary, terminal state \w+:\s*/i, "")
    .replace(/^Run budget limit reached \([^)]*\), /i, "Budget limit: ")
    .trim();
}

export function toolCallText(item: Activity, max = 160): string {
  let text = item.summary.replace(/\s+/g, " ").trim();
  if (item.tool && text.startsWith(`${item.tool} `)) text = text.slice(item.tool.length + 1);
  if (item.tool) text = toolInputText(item.tool, text).replace(/\s+/g, " ").trim();
  return text.length > max ? `${text.slice(0, max - 1)}…` : text;
}

export function workerLabel(worker: string): string {
  const match = worker.match(/^work#(\d+)$/);
  if (match) return `Worker ${match[1]}`;
  if (worker === "work" || worker === "worker") return "Worker";
  if (worker === "planner") return "Planner";
  if (worker === "mainagent" || worker === "main") return "Main Agent";
  return worker ? worker[0].toUpperCase() + worker.slice(1) : "Background";
}
