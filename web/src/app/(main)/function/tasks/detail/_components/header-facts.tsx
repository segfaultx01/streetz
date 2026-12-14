"use client";
import * as React from "react";

import { TargetRow } from "@/components/target-check";
import { type UITranslate, useUITranslation } from "@/i18n/use-ui-translation";
import { taskTargets } from "@/lib/targets";
import { fmtDuration, fmtRelative, fmtTokens, taskRunSeconds } from "@/lib/task-display";
import type { Task } from "@/lib/types";

function Fact({ label, title, children }: { label: string; title?: string; children: React.ReactNode }) {
  return (
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap" title={title}>
      <span className="text-muted-foreground/70">{label}</span>
      <span className="text-foreground tabular-nums">{children}</span>
    </span>
  );
}

function severityCounts(task: Task, ui: UITranslate) {
  const f = task.findings;
  if (!f) return null;
  const seg = (n: number, cls: string) => <span className={n > 0 ? cls : "text-muted-foreground"}>{n}</span>;
  return (
    <Fact label={ui("taskUI.findingsLabel")} title={ui("taskUI.severityTitle")}>
      {seg(f.critical, "text-rose-600 dark:text-rose-400")}
      <span className="text-muted-foreground">/</span>
      {seg(f.high, "text-red-600 dark:text-red-400")}
      <span className="text-muted-foreground">/</span>
      {seg(f.medium, "text-amber-600 dark:text-amber-400")}
      <span className="text-muted-foreground">/</span>
      {seg(f.low, "text-slate-600 dark:text-slate-400")}
    </Fact>
  );
}

export function HeaderFacts({ task }: { task: Task }) {
  const { ui } = useUITranslation();
  const [now, setNow] = React.useState(() => Date.now());
  React.useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), 30000);
    return () => clearInterval(timer);
  }, []);
  const tokens = task.tokens;
  const lastActivity = task.last_activity_unix ?? 0;
  return (
    <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs">
      <TargetRow targets={taskTargets(task)} />
      {severityCounts(task, ui)}
      {task.in_flight !== undefined && (
        <Fact label={ui("taskUI.intentsLabel")}>{ui("taskUI.intentsRunning", { count: task.in_flight })}</Fact>
      )}
      <Fact label={ui("taskUI.runTime")}>{fmtDuration(taskRunSeconds(task, Math.floor(now / 1000)))}</Fact>
      {tokens && (tokens.input_tokens > 0 || tokens.output_tokens > 0) && (
        <Fact label={ui("taskUI.modelTokens")} title={ui("taskUI.tokensTitle")}>
          {fmtTokens(tokens.input_tokens)} · {fmtTokens(tokens.cache_read_tokens)} · {fmtTokens(tokens.output_tokens)}
        </Fact>
      )}
      <Fact label={ui("taskUI.lastActivity")}>
        {lastActivity > 0 ? fmtRelative(new Date(lastActivity * 1000).toISOString(), now) : ui("taskUI.noActivity")}
      </Fact>
    </div>
  );
}
