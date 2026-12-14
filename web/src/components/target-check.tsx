"use client";
import * as React from "react";

import { CircleAlertIcon, CircleCheckIcon, ClockIcon, RefreshCwIcon } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Spinner } from "@/components/ui/spinner";
import { type UITranslate, useUITranslation } from "@/i18n/use-ui-translation";
import { api } from "@/lib/api";
import { isLoopbackTarget, targetHost } from "@/lib/targets";
import type { TargetCheck } from "@/lib/types";

export type TargetCheckState = Record<string, TargetCheck | "pending">;
type Tone = "unknown" | "pending" | "ok" | "warn" | "bad";

const DOT: Record<Tone, string> = {
  unknown: "bg-muted-foreground/40",
  pending: "bg-muted-foreground/40 animate-pulse",
  ok: "bg-emerald-500",
  warn: "bg-amber-500",
  bad: "bg-red-500",
};

const TEXT: Record<Tone, string> = {
  unknown: "text-muted-foreground",
  pending: "text-muted-foreground",
  ok: "text-emerald-600 dark:text-emerald-400",
  warn: "text-amber-600 dark:text-amber-400",
  bad: "text-red-600 dark:text-red-400",
};

export function useTargetChecks() {
  const [results, setResults] = React.useState<TargetCheckState>({});
  const known = React.useRef(new Set<string>());
  const check = React.useCallback((addresses: string[], force = false) => {
    const fresh = addresses.filter((address) => force || !known.current.has(address));
    if (fresh.length === 0) return;
    for (const address of fresh) known.current.add(address);
    setResults((prev) => {
      const next = { ...prev };
      for (const address of fresh) next[address] = "pending";
      return next;
    });
    for (const address of fresh) {
      api
        .checkTarget(address)
        .then((result) => setResults((prev) => ({ ...prev, [address]: result })))
        .catch((error: Error) =>
          setResults((prev) => ({ ...prev, [address]: { address, ok: false, error: error.message } })),
        );
    }
  }, []);
  return { results, check };
}

function toneOf(result: TargetCheck | "pending" | undefined): Tone {
  if (!result) return "unknown";
  if (result === "pending") return "pending";
  if (!result.ok) return "bad";
  if (result.tcp_open || (result.status ?? 0) >= 400) return "warn";
  return "ok";
}

function detailOf(result: TargetCheck | "pending" | undefined, ui: UITranslate): string {
  if (!result) return ui("taskUI.targetNone");
  if (result === "pending") return ui("taskUI.targetChecking");
  if (!result.ok) return result.error || ui("taskUI.targetSilent");
  if (result.tcp_open) return ui("taskUI.targetPortOnly");
  const parts = [`HTTP ${result.status}`];
  if (result.latency_ms !== undefined) parts.push(`${result.latency_ms} ms`);
  if (result.title) parts.push(result.title);
  if (result.server) parts.push(result.server);
  return parts.join(" | ");
}

function answered(result: TargetCheck): boolean {
  return result.ok && !result.tcp_open;
}

function verdictOf(result: TargetCheck, ui: UITranslate): string {
  if (!result.ok) return ui("taskUI.targetSilent");
  if (result.tcp_open) return ui("taskUI.targetPortOnly");
  const latency = result.latency_ms !== undefined ? `, ${result.latency_ms} ms` : "";
  return `${ui("taskUI.targetAnswered")}: HTTP ${result.status}${latency}`;
}

export function TargetChip({
  address,
  result,
  onCheck,
}: {
  address: string;
  result?: TargetCheck | "pending";
  onCheck: () => void;
}) {
  const { ui } = useUITranslation();
  const tone = toneOf(result);
  const answeredOk = result !== "pending" && result !== undefined && answered(result);
  return (
    <button
      type="button"
      onClick={onCheck}
      title={`${address} - ${detailOf(result, ui)}`}
      className="inline-flex max-w-64 items-center gap-1.5 rounded-md border px-2 py-0.5 text-xs transition-colors hover:bg-muted"
    >
      <span className={`size-1.5 shrink-0 rounded-full ${DOT[tone]}`} />
      <span className="truncate font-mono">{targetHost(address)}</span>
      {answeredOk && result && <span className={`shrink-0 ${TEXT[tone]}`}>HTTP {result.status}</span>}
    </button>
  );
}

export function TargetRow({ targets }: { targets: string[] }) {
  const { ui } = useUITranslation();
  const { results, check } = useTargetChecks();
  return (
    <div className="flex min-w-0 flex-wrap items-center gap-1.5 text-xs">
      <span className="text-muted-foreground">{ui("taskUI.target")}:</span>
      {targets.length === 0 ? (
        <span className="text-muted-foreground italic">{ui("taskUI.targetNone")}</span>
      ) : (
        targets.map((address) => (
          <TargetChip
            key={address}
            address={address}
            result={results[address]}
            onCheck={() => check([address], true)}
          />
        ))
      )}
    </div>
  );
}

export function TargetCheckPanel({
  targets,
  results,
  onCheck,
}: {
  targets: string[];
  results: TargetCheckState;
  onCheck: () => void;
}) {
  const { ui } = useUITranslation();
  const checked = targets.some((address) => results[address] && results[address] !== "pending");
  const checking = targets.some((address) => results[address] === "pending");
  return (
    <div className="grid gap-2">
      <div className="flex flex-wrap items-center gap-2">
        <Button type="button" size="sm" variant="outline" onClick={onCheck} disabled={targets.length === 0 || checking}>
          {checking ? <Spinner data-icon="inline-start" /> : <RefreshCwIcon />}
          {checked ? ui("taskUI.targetRecheck") : ui("taskUI.targetCheck")}
        </Button>
      </div>
      {targets.map((address) => (
        <TargetCheckLine key={address} address={address} result={results[address]} />
      ))}
    </div>
  );
}

function TargetCheckLine({ address, result }: { address: string; result?: TargetCheck | "pending" }) {
  const { ui } = useUITranslation();
  const loopback = isLoopbackTarget(address);
  if (!result) return null;
  const tone = toneOf(result);
  if (result === "pending") {
    return (
      <div className="flex min-w-0 items-center gap-1.5 text-xs">
        <ClockIcon className="size-3.5 shrink-0 animate-pulse text-muted-foreground" />
        <span className="truncate font-mono">{address}</span>
        <span className="text-muted-foreground">{ui("taskUI.targetChecking")}</span>
      </div>
    );
  }
  const ok = answered(result);
  return (
    <div className="grid gap-0.5 text-xs">
      <div className="flex min-w-0 items-center gap-1.5">
        {ok ? (
          <CircleCheckIcon className="size-3.5 shrink-0 text-emerald-600 dark:text-emerald-400" />
        ) : (
          <CircleAlertIcon className={`size-3.5 shrink-0 ${result.tcp_open ? TEXT.warn : TEXT.bad}`} />
        )}
        <span className="truncate font-mono">{address}</span>
      </div>
      <span className={TEXT[tone]}>{verdictOf(result, ui)}</span>
      {!result.ok && result.error && <span className="text-muted-foreground">{result.error}</span>}
      {result.title && <span className="truncate text-muted-foreground">{result.title}</span>}
      {result.server && (
        <span className="text-muted-foreground">
          {result.server}
          {result.powered_by ? `, ${result.powered_by}` : ""}
        </span>
      )}
      {result.tls_warning && <span className={TEXT.warn}>{result.tls_warning}</span>}
      {loopback && <span className={TEXT.warn}>{ui("taskUI.targetLoopback", { host: targetHost(address) })}</span>}
    </div>
  );
}
