"use client";
import * as React from "react";

import { CircleAlertIcon, CirclePauseIcon, RadioIcon } from "lucide-react";

import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { type UITranslate, useUITranslation } from "@/i18n/use-ui-translation";
import { stripTargetPrefix, taskTargets } from "@/lib/targets";
import {
  fmtRelative,
  intentSummary,
  interruptedRuns,
  lastToolCalls,
  latestToolForIntent,
  recentToolErrors,
  runStopText,
  toolCallFor,
  toolCallText,
  workerLabel,
} from "@/lib/task-display";
import type { Activity, Task, TaskNode } from "@/lib/types";

function Metric({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <span className="inline-flex items-baseline gap-1.5 whitespace-nowrap">
      <span className="text-muted-foreground text-xs">{label}</span>
      <span className="tabular-nums">{children}</span>
    </span>
  );
}

function idleText(task: Task, ui: UITranslate): string {
  if (task.paused || task.status === "paused") return ui("taskUI.pausedHint");
  if (["done", "failed", "timeout"].includes(task.status)) return ui("taskUI.finishedHint");
  return ui("taskUI.planningHint");
}

function lastActivityMs(task: Task, activity: Activity[]): number {
  const last = activity[activity.length - 1];
  return Math.max((task.last_activity_unix ?? 0) * 1000, last ? Date.parse(last.ts) || 0 : 0);
}

export function LiveStatusCard({ task, intents, activity }: { task: Task; intents: TaskNode[]; activity: Activity[] }) {
  const { ui } = useUITranslation();
  const [now, setNow] = React.useState(() => Date.now());
  React.useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), 30000);
    return () => clearInterval(timer);
  }, []);
  const targets = taskTargets(task);
  const lastMs = lastActivityMs(task, activity);
  const runningTotal = intents.filter((item) => item.state === "running").length;
  const open = intents.filter((item) => item.state === "open").length;
  const blocked = intents.filter((item) => item.state === "blocked").length;
  const steps = lastToolCalls(activity, 4);
  const errors = recentToolErrors(activity, 3);
  const interrupts = interruptedRuns(activity, 3);
  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <RadioIcon className="size-4 text-primary" /> {ui("taskUI.liveStatus")}
        </CardTitle>
        <CardDescription>{ui("taskUI.liveStatusHelp")}</CardDescription>
      </CardHeader>
      <CardContent className="grid gap-5 lg:grid-cols-[minmax(0,1fr)_minmax(0,1.4fr)]">
        <div className="flex flex-col gap-3">
          <div className="flex flex-wrap gap-x-5 gap-y-2 text-sm">
            <Metric label={ui("taskUI.lastActivity")}>
              {lastMs > 0 ? fmtRelative(new Date(lastMs).toISOString(), now) : ui("taskUI.noActivity")}
            </Metric>
            <Metric label={ui("taskUI.workers")}>{ui("taskUI.workersInFlight", { count: task.in_flight ?? 0 })}</Metric>
            <Metric label={ui("taskUI.goals")}>
              {ui("taskUI.goalsProgress", { met: task.goals_met ?? 0, total: task.goals_total ?? 0 })}
            </Metric>
          </div>
          <Metric label={ui("taskUI.intentsLabel")}>
            {ui("taskUI.intentsSummary", { running: runningTotal, open, blocked })}
          </Metric>
          <div className="flex flex-col gap-1.5">
            <div className="font-medium text-muted-foreground text-xs">{ui("taskUI.workingNow")}</div>
            {runningTotal === 0 ? (
              <p className="text-muted-foreground text-sm">{idleText(task, ui)}</p>
            ) : (
              <ul className="flex flex-col gap-1.5">
                {intents
                  .filter((item) => item.state === "running")
                  .slice(0, 6)
                  .map((item) => {
                    const tool = latestToolForIntent(activity, item.id);
                    return (
                      <li key={item.id} className="flex flex-col gap-0.5 rounded-md border px-2.5 py-1.5">
                        <span className="break-words text-sm">{stripTargetPrefix(intentSummary(item), targets)}</span>
                        {tool ? (
                          <span className="truncate text-muted-foreground text-xs" title={toolCallText(tool, 600)}>
                            {workerLabel(tool.worker)} · {tool.tool}: {toolCallText(tool, 110)} ·{" "}
                            {fmtRelative(tool.ts, now)}
                          </span>
                        ) : (
                          <span className="text-muted-foreground text-xs">{ui("taskUI.startingStep")}</span>
                        )}
                      </li>
                    );
                  })}
              </ul>
            )}
          </div>
        </div>
        <div className="flex flex-col gap-4">
          <div className="flex flex-col gap-1.5">
            <div className="font-medium text-muted-foreground text-xs">{ui("taskUI.latestSteps")}</div>
            {steps.length === 0 ? (
              <p className="text-muted-foreground text-sm">{ui("taskUI.noSteps")}</p>
            ) : (
              <ul className="flex flex-col gap-1">
                {steps.map((item) => (
                  <li key={item.seq} className="flex items-baseline gap-2 text-xs">
                    <span className="shrink-0 font-medium">{workerLabel(item.worker)}</span>
                    <span className="min-w-0 flex-1 truncate text-muted-foreground" title={toolCallText(item, 600)}>
                      {item.tool ? `${item.tool}: ` : ""}
                      {toolCallText(item, 140)}
                    </span>
                    <span className="shrink-0 text-muted-foreground tabular-nums">{fmtRelative(item.ts, now)}</span>
                  </li>
                ))}
              </ul>
            )}
          </div>
          <div className="flex flex-col gap-1.5">
            <div className="font-medium text-muted-foreground text-xs">{ui("taskUI.recentErrors")}</div>
            {errors.length === 0 ? (
              <p className="text-muted-foreground text-sm">{ui("taskUI.noErrors")}</p>
            ) : (
              <ul className="flex flex-col gap-1">
                {errors.map((item) => {
                  const call = toolCallFor(item, activity);
                  return (
                    <li key={item.seq} className="flex items-start gap-1.5 text-red-600 text-xs dark:text-red-400">
                      <CircleAlertIcon className="mt-0.5 size-3.5 shrink-0" />
                      <span className="min-w-0 flex-1 break-words" title={toolCallText(item, 600)}>
                        {workerLabel(item.worker)} ·{" "}
                        {call ? `${call.tool ?? "tool"}: ${toolCallText(call, 150)}` : toolCallText(item, 150)}
                      </span>
                    </li>
                  );
                })}
              </ul>
            )}
          </div>
          {interrupts.length > 0 && (
            <div className="flex flex-col gap-1.5">
              <div className="font-medium text-muted-foreground text-xs">{ui("taskUI.interruptedRuns")}</div>
              <ul className="flex flex-col gap-1">
                {interrupts.map((item) => (
                  <li key={item.seq} className="flex items-start gap-1.5 text-amber-600 text-xs dark:text-amber-400">
                    <CirclePauseIcon className="mt-0.5 size-3.5 shrink-0" />
                    <span className="min-w-0 flex-1 break-words">
                      {workerLabel(item.worker)} · {runStopText(item)}
                    </span>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      </CardContent>
    </Card>
  );
}
