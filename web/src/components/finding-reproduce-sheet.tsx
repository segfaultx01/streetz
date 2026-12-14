"use client";
import * as React from "react";

import Link from "next/link";

import { CheckIcon, ChevronDownIcon, ExternalLinkIcon, PlayIcon, SquareIcon, ZapIcon } from "lucide-react";
import { toast } from "sonner";

import { FindingRetestDialog } from "@/components/finding-retest-dialog";
import { Markdown } from "@/components/markdown";
import { RetestRunDetails } from "@/components/retest-run-details";
import { Transcript } from "@/components/transcript";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from "@/components/ui/empty";
import { Sheet, SheetContent, SheetDescription, SheetFooter, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Skeleton } from "@/components/ui/skeleton";
import { Spinner } from "@/components/ui/spinner";
import { useUITranslation } from "@/i18n/use-ui-translation";
import { mergeActivities } from "@/lib/activity-merge";
import { api } from "@/lib/api";
import { isActiveRetest, REPRO_PHASES, type ReproSubject, reproPhase, retestLabelKey, retestTone } from "@/lib/retest";
import type { Activity, FindingRetest } from "@/lib/types";
import { cn } from "@/lib/utils";

const stepTone = { done: "text-muted-foreground", active: "font-medium", todo: "text-muted-foreground/60" };

export function FindingReproduceSheet({
  subject,
  autoStart = false,
  focusId,
  readOnly = false,
  onStarted,
  onCompleted,
  onClose,
}: {
  subject: ReproSubject;
  autoStart?: boolean;
  focusId?: number;
  readOnly?: boolean;
  onStarted?: (retest: FindingRetest) => void;
  onCompleted?: () => void;
  onClose: () => void;
}) {
  const { ui } = useUITranslation();
  const findingId = "findingId" in subject ? subject.findingId : null;
  const findingName = "findingId" in subject ? subject.findingName : undefined;
  const caseId = "caseId" in subject ? subject.caseId : null;
  const caseTitle = "caseId" in subject ? subject.title : "";
  const [items, setItems] = React.useState<FindingRetest[] | null>(null);
  const [selectedId, setSelectedId] = React.useState<number | null>(focusId ?? null);
  const [loadError, setLoadError] = React.useState("");
  const [starting, setStarting] = React.useState(false);
  const [stopping, setStopping] = React.useState(false);
  const [notesOpen, setNotesOpen] = React.useState(false);
  const [stepsOpen, setStepsOpen] = React.useState(true);
  const [activity, setActivity] = React.useState<Activity[]>([]);
  const [running, setRunning] = React.useState(false);
  const [stepsError, setStepsError] = React.useState("");
  const requestSeq = React.useRef(0);
  const startLock = React.useRef(false);
  const autoStarted = React.useRef(false);
  const previousItems = React.useRef<FindingRetest[]>([]);
  const cursor = React.useRef(0);
  const stepsRef = React.useRef<HTMLDivElement | null>(null);

  const load = React.useCallback(async () => {
    const seq = ++requestSeq.current;
    try {
      const rows = caseId ? await api.findingCaseRetests(caseId) : await api.findingRetests(findingId ?? "");
      if (seq !== requestSeq.current) return;
      const finished = previousItems.current.some(
        (item) => isActiveRetest(item) && rows.some((row) => row.id === item.id && !isActiveRetest(row)),
      );
      previousItems.current = rows;
      setItems(rows);
      setLoadError("");
      if (finished) onCompleted?.();
    } catch (e) {
      if (seq === requestSeq.current) setLoadError((e as Error).message);
    }
  }, [caseId, findingId, onCompleted]);

  React.useEffect(() => {
    void load();
    return () => {
      requestSeq.current++;
    };
  }, [load]);

  React.useEffect(() => {
    if (loadError || !items?.some(isActiveRetest)) return;
    const timer = setTimeout(() => void load(), 3000);
    return () => clearTimeout(timer);
  }, [loadError, items, load]);

  const current = items?.find((item) => item.id === selectedId) ?? items?.find(isActiveRetest) ?? items?.[0] ?? null;
  const conversationId = current?.conversation_id ?? null;
  const active = current ? isActiveRetest(current) : false;
  const others = items?.filter((item) => item.id !== current?.id) ?? [];
  const phase = active && current ? reproPhase(activity, current) : 0;

  React.useEffect(() => {
    setActivity([]);
    setStepsError("");
    cursor.current = 0;
    if (conversationId == null) {
      setRunning(false);
      return;
    }
    let live = true;
    api
      .conversationHistory(conversationId, 0, 200)
      .then((page) => {
        if (!live) return;
        setActivity(page.items);
        cursor.current = page.cursor;
        setRunning(page.running);
      })
      .catch((e: Error) => {
        if (live) setStepsError(e.message);
      });
    return () => {
      live = false;
    };
  }, [conversationId]);

  React.useEffect(() => {
    if (conversationId == null || (!running && !active)) return;
    let live = true;
    let timer: ReturnType<typeof setTimeout>;
    const poll = async () => {
      try {
        const page = await api.conversationMessages(conversationId, cursor.current);
        if (!live) return;
        if (page.items.length) setActivity((currentItems) => mergeActivities(currentItems, page.items));
        cursor.current = Math.max(cursor.current, page.cursor);
        setRunning(page.running);
        setStepsError("");
      } catch (e) {
        if (live && !cursor.current) setStepsError((e as Error).message);
      } finally {
        if (live) timer = setTimeout(() => void poll(), 1000);
      }
    };
    void poll();
    return () => {
      live = false;
      clearTimeout(timer);
    };
  }, [conversationId, running, active]);

  React.useEffect(() => {
    const el = running && activity.length ? stepsRef.current : null;
    if (el) el.scrollTop = el.scrollHeight;
  }, [activity.length, running]);

  function track(retest: FindingRetest) {
    requestSeq.current++;
    previousItems.current = [retest, ...previousItems.current.filter((item) => item.id !== retest.id)];
    setItems(previousItems.current);
    setSelectedId(retest.id);
    setStepsOpen(true);
    onStarted?.(retest);
    void load();
  }

  async function start() {
    if (startLock.current) return;
    startLock.current = true;
    setStarting(true);
    try {
      const result = caseId
        ? await api.startFindingCaseRetest(caseId, "reproduce")
        : await api.startFindingRetest(findingId ?? "", "", "reproduce");
      track(result.retest);
      if (!result.created) toast.info(ui("repro.alreadyRunning"));
    } catch (e) {
      toast.error(ui("repro.startFailed", { message: (e as Error).message }));
    } finally {
      startLock.current = false;
      setStarting(false);
    }
  }

  async function stop() {
    if (conversationId == null || stopping) return;
    setStopping(true);
    try {
      await api.stopConversation(conversationId);
    } catch (e) {
      toast.error(ui("repro.stopFailed", { message: (e as Error).message }));
    } finally {
      setStopping(false);
    }
  }

  React.useEffect(() => {
    if (!autoStart || autoStarted.current) return;
    autoStarted.current = true;
    void start();
  });

  const runDate = (retest: FindingRetest) =>
    ui("repro.run", {
      id: retest.id,
      date: new Date(retest.created_at).toLocaleString(ui("screen.91610255157661")),
    });

  let startLabel = ui("repro.build");
  if (starting) startLabel = ui("repro.starting");
  else if (current) startLabel = ui("repro.runAgain");

  return (
    <>
      <Sheet open onOpenChange={(open) => !open && onClose()}>
        <SheetContent className="flex flex-col gap-0 p-0 data-[side=right]:w-[56rem] data-[side=right]:max-w-full data-[side=right]:sm:max-w-[56rem]">
          <SheetHeader className="border-b pr-12">
            <SheetTitle>
              {caseId ? ui("repro.caseTitle", { title: caseTitle }) : ui("repro.title", { id: findingId })}
            </SheetTitle>
            <SheetDescription className="break-words">
              {findingName ? <span className="block text-foreground">{findingName}</span> : null}
              {caseId ? ui("repro.caseDescription") : ui("repro.description")}
            </SheetDescription>
          </SheetHeader>
          <div className="flex min-h-0 flex-1 flex-col gap-4 overflow-y-auto p-4">
            {loadError ? (
              <Alert variant="destructive">
                <AlertDescription className="flex flex-wrap items-center gap-2">
                  {ui("repro.loadFailed", { message: loadError })}
                  <Button variant="outline" size="sm" onClick={() => void load()}>
                    {ui("screen.b8784c8dd5636f")}
                  </Button>
                </AlertDescription>
              </Alert>
            ) : null}
            {!loadError && items === null ? (
              <>
                <Skeleton className="h-5 w-64" />
                <Skeleton className="h-40 w-full" />
                <Skeleton className="h-64 w-full" />
              </>
            ) : null}
            {!loadError && items && !current ? (
              <Empty className="py-10">
                <EmptyHeader>
                  <EmptyTitle>{ui("repro.emptyTitle")}</EmptyTitle>
                  <EmptyDescription className="text-center">{ui("repro.emptyDescription")}</EmptyDescription>
                </EmptyHeader>
              </Empty>
            ) : null}
            {current ? (
              <>
                <div className="flex flex-wrap items-center gap-2">
                  <Badge variant={retestTone(current)}>{ui(retestLabelKey(current))}</Badge>
                  <span className="text-muted-foreground text-xs">{runDate(current)}</span>
                  {caseId ? (
                    <Button asChild variant="ghost" size="sm" className="text-muted-foreground">
                      <Link href={`/function/findings/detail?id=${current.finding_id}`}>
                        {ui("repro.memberFinding", { id: current.finding_id })}
                      </Link>
                    </Button>
                  ) : null}
                  {conversationId != null ? (
                    <Button asChild variant="ghost" size="sm" className="ml-auto">
                      <Link href={`/chat?c=${conversationId}`}>
                        <ExternalLinkIcon data-icon="inline-start" />
                        {ui("repro.openChat")}
                      </Link>
                    </Button>
                  ) : null}
                </div>
                {current.notes ? (
                  <p className="whitespace-pre-wrap break-words text-muted-foreground text-xs">
                    {ui("screen.3788b51dd962ff")}
                    {current.notes}
                  </p>
                ) : null}
                {active ? (
                  <section className="flex flex-col gap-3 rounded-lg border p-3">
                    <div>
                      <p className="flex items-center gap-2 font-medium">
                        <Spinner />
                        {ui("repro.building")}
                      </p>
                      <p className="mt-1 text-muted-foreground text-sm">{ui("repro.buildingHelp")}</p>
                    </div>
                    <ol className="flex flex-col gap-1.5">
                      {REPRO_PHASES.map((key, index) => {
                        let state: "done" | "active" | "todo" = "todo";
                        if (index + 1 < phase) state = "done";
                        else if (index + 1 === phase) state = "active";
                        return (
                          <li key={key} className={cn("flex items-center gap-2 text-sm", stepTone[state])}>
                            {state === "done" ? <CheckIcon className="size-4" /> : null}
                            {state === "active" ? <Spinner /> : null}
                            {state === "todo" ? <span className="inline-block size-4 rounded-full border" /> : null}
                            {ui(`repro.phase.${key}`)}
                          </li>
                        );
                      })}
                    </ol>
                  </section>
                ) : null}
                {current.status === "completed" && current.summary ? (
                  <section className="rounded-lg border p-3">
                    <p className="mb-1 font-medium">{ui("repro.result")}</p>
                    <p className="whitespace-pre-wrap break-words text-sm">{current.summary}</p>
                  </section>
                ) : null}
                {current.impact ? (
                  <section className="rounded-lg border border-primary/40 bg-primary/5 p-3">
                    <p className="mb-1 flex items-center gap-2 font-medium">
                      <ZapIcon className="size-4" />
                      {ui("repro.impact")}
                    </p>
                    <p className="whitespace-pre-wrap break-words font-mono text-xs">{current.impact}</p>
                  </section>
                ) : null}
                {current.baseline ? (
                  <section className="rounded-lg border p-3">
                    <p className="mb-1 font-medium">{ui("repro.baseline")}</p>
                    <p className="whitespace-pre-wrap break-words text-sm">{current.baseline}</p>
                  </section>
                ) : null}
                {current.caveats ? (
                  <section className="rounded-lg border border-dashed p-3">
                    <p className="mb-1 font-medium">{ui("repro.caveats")}</p>
                    <p className="whitespace-pre-wrap break-words text-muted-foreground text-sm">{current.caveats}</p>
                  </section>
                ) : null}
                {current.error ? (
                  <Alert variant="destructive">
                    <AlertDescription>{current.error}</AlertDescription>
                  </Alert>
                ) : null}
                {current.output || current.command || current.script ? <RetestRunDetails retest={current} /> : null}
                {!active && current.status === "completed" && !current.script ? (
                  <p className="text-muted-foreground text-sm">{ui("repro.noScript")}</p>
                ) : null}
                {conversationId != null ? (
                  <section className="flex min-w-0 flex-col gap-2">
                    <button
                      type="button"
                      aria-expanded={stepsOpen}
                      onClick={() => setStepsOpen((value) => !value)}
                      className="flex items-center gap-1 rounded px-1 font-medium hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                    >
                      <ChevronDownIcon className={cn("size-4 transition-transform", !stepsOpen && "-rotate-90")} />
                      {ui("repro.steps")}
                    </button>
                    {stepsOpen ? (
                      <div ref={stepsRef} className="h-[22rem] overflow-y-auto rounded-lg border p-3">
                        {activity.length ? (
                          <Transcript
                            activity={activity}
                            chat
                            live={running}
                            fetchDetail={(seq) => api.conversationMsgDetail(conversationId, seq)}
                          />
                        ) : (
                          <p className={cn("text-sm", stepsError ? "text-destructive" : "text-muted-foreground")}>
                            {stepsError ? ui("repro.stepsFailed", { message: stepsError }) : ui("repro.stepsEmpty")}
                          </p>
                        )}
                      </div>
                    ) : null}
                  </section>
                ) : null}
                {current.status === "completed" && current.evidence ? (
                  <details className="min-w-0">
                    <summary className="cursor-pointer font-medium">{ui("repro.evidence")}</summary>
                    <div className="mt-3 overflow-x-auto rounded-lg border p-3">
                      <Markdown text={current.evidence} />
                    </div>
                  </details>
                ) : null}
                {others.length ? (
                  <section className="flex flex-col gap-2">
                    <p className="font-medium">{ui("repro.runs")}</p>
                    <div className="flex flex-col gap-1">
                      {others.map((item) => (
                        <button
                          key={item.id}
                          type="button"
                          onClick={() => {
                            setSelectedId(item.id);
                            setStepsOpen(true);
                          }}
                          className="flex flex-wrap items-center gap-2 rounded-md border px-3 py-2 text-left hover:bg-muted/50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                        >
                          <Badge variant={retestTone(item)}>{ui(retestLabelKey(item))}</Badge>
                          <span className="text-muted-foreground text-xs">{runDate(item)}</span>
                          {caseId ? (
                            <span className="text-muted-foreground text-xs">
                              {ui("repro.memberFinding", { id: item.finding_id })}
                            </span>
                          ) : null}
                          {item.command ? (
                            <code className="min-w-0 truncate font-mono text-xs">{item.command}</code>
                          ) : null}
                        </button>
                      ))}
                    </div>
                  </section>
                ) : null}
              </>
            ) : null}
          </div>
          <SheetFooter className="flex-row flex-wrap items-center justify-end gap-2 border-t">
            {active && conversationId != null ? (
              <Button variant="destructive" onClick={() => void stop()} disabled={stopping}>
                <SquareIcon data-icon="inline-start" />
                {ui("repro.stop")}
              </Button>
            ) : null}
            {!active && !readOnly ? (
              <>
                {findingId ? (
                  <Button variant="outline" onClick={() => setNotesOpen(true)}>
                    {ui("repro.retestNotes")}
                  </Button>
                ) : null}
                <Button onClick={() => void start()} disabled={starting}>
                  {starting ? <Spinner data-icon="inline-start" /> : <PlayIcon data-icon="inline-start" />}
                  {startLabel}
                </Button>
              </>
            ) : null}
          </SheetFooter>
        </SheetContent>
      </Sheet>
      {notesOpen && findingId ? (
        <FindingRetestDialog
          findingId={findingId}
          findingName={findingName}
          onClose={() => setNotesOpen(false)}
          onStarted={track}
        />
      ) : null}
    </>
  );
}
