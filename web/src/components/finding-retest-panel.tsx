"use client";
import * as React from "react";

import { PlayIcon } from "lucide-react";

import { FindingReproduceSheet } from "@/components/finding-reproduce-sheet";
import { FindingRetestDialog } from "@/components/finding-retest-dialog";
import { Markdown } from "@/components/markdown";
import { RetestRunDetails } from "@/components/retest-run-details";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from "@/components/ui/empty";
import { Skeleton } from "@/components/ui/skeleton";
import { Spinner } from "@/components/ui/spinner";
import { useUITranslation } from "@/i18n/use-ui-translation";
import { api } from "@/lib/api";
import { isActiveRetest, retestLabelKey, retestTone } from "@/lib/retest";
import type { FindingRetest } from "@/lib/types";

export function FindingRetestPanel({
  findingId,
  findingName,
  readOnly = false,
  onCompleted,
  reloadKey = 0,
  onReproduce,
  onViewRun,
}: {
  findingId: string;
  findingName?: string;
  readOnly?: boolean;
  onCompleted?: () => void;
  reloadKey?: number;
  onReproduce?: () => void;
  onViewRun?: (retestId: number) => void;
}) {
  const { ui } = useUITranslation();

  const [items, setItems] = React.useState<FindingRetest[] | null>(null);
  const [error, setError] = React.useState("");
  const [notesOpen, setNotesOpen] = React.useState(false);
  const [sheet, setSheet] = React.useState<{ autoStart: boolean; focusId?: number } | null>(null);
  const requestSeq = React.useRef(0);
  const previousItems = React.useRef<FindingRetest[]>([]);
  const seenReloadKey = React.useRef(reloadKey);

  const load = React.useCallback(async () => {
    const seq = ++requestSeq.current;
    try {
      const rows = await api.findingRetests(findingId);
      if (seq !== requestSeq.current) return;
      const completed = previousItems.current.some(
        (item) => isActiveRetest(item) && rows.some((row) => row.id === item.id && !isActiveRetest(row)),
      );
      previousItems.current = rows;
      setItems(rows);
      setError("");
      if (completed) onCompleted?.();
    } catch (e) {
      if (seq === requestSeq.current) setError((e as Error).message);
    }
  }, [findingId, onCompleted]);

  React.useEffect(() => {
    void load();
    return () => {
      requestSeq.current++;
    };
  }, [load]);

  React.useEffect(() => {
    if (seenReloadKey.current === reloadKey) return;
    seenReloadKey.current = reloadKey;
    void load();
  }, [load, reloadKey]);

  React.useEffect(() => {
    if (error || !items?.some(isActiveRetest)) return;
    const timer = setTimeout(() => void load(), 3000);
    return () => clearTimeout(timer);
  }, [error, items, load]);

  function track(retest: FindingRetest) {
    requestSeq.current++;
    const rows = [retest, ...previousItems.current.filter((item) => item.id !== retest.id)];
    previousItems.current = rows;
    setItems(rows);
    setError("");
    void load();
  }

  const running = items?.find(isActiveRetest);
  const reproduce = () => (onReproduce ? onReproduce() : setSheet({ autoStart: true }));
  const viewRun = (retestId: number) =>
    onViewRun ? onViewRun(retestId) : setSheet({ autoStart: false, focusId: retestId });

  return (
    <Card>
      <CardHeader className="flex flex-col gap-3">
        <div className="flex min-w-0 flex-col gap-1.5">
          <CardTitle>{ui("repro.panel.title")}</CardTitle>
          <CardDescription>{ui("repro.panel.description")}</CardDescription>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {running ? (
            <Button variant="outline" size="sm" onClick={() => viewRun(running.id)}>
              <Spinner data-icon="inline-start" />
              {ui("repro.viewRun")}
            </Button>
          ) : null}
          {!running && !readOnly ? (
            <>
              <Button
                variant="outline"
                size="sm"
                onClick={() => setNotesOpen(true)}
                disabled={items === null || !!error}
              >
                {ui("repro.retestNotes")}
              </Button>
              <Button size="sm" onClick={reproduce} disabled={items === null || !!error}>
                <PlayIcon data-icon="inline-start" />
                {ui("repro.action")}
              </Button>
            </>
          ) : null}
        </div>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        {error ? (
          <Alert variant="destructive">
            <AlertDescription className="flex flex-wrap items-center gap-2">
              {ui("repro.loadFailed", { message: error })}
              <Button variant="outline" size="sm" onClick={() => void load()}>
                {ui("screen.b8784c8dd5636f")}
              </Button>
            </AlertDescription>
          </Alert>
        ) : null}
        {!error && items === null ? <Skeleton className="h-16 w-full" /> : null}
        {!error && items?.length === 0 ? (
          <Empty>
            <EmptyHeader>
              <EmptyTitle>{ui("repro.panel.emptyTitle")}</EmptyTitle>
              <EmptyDescription>{ui("repro.panel.emptyDescription")}</EmptyDescription>
            </EmptyHeader>
          </Empty>
        ) : null}
        {!error && items
          ? items.map((item) => (
              <div key={item.id} className="flex min-w-0 flex-col gap-2 rounded-lg border p-3">
                <div className="flex flex-wrap items-center gap-2">
                  <Badge variant={retestTone(item)}>{ui(retestLabelKey(item))}</Badge>
                  <span className="text-muted-foreground text-xs">
                    #{item.id} · {new Date(item.created_at).toLocaleString(ui("screen.91610255157661"))}
                  </span>
                  <Button variant="ghost" size="sm" className="ml-auto" onClick={() => viewRun(item.id)}>
                    {ui("repro.viewRun")}
                  </Button>
                </div>
                {item.status === "completed" && item.summary ? (
                  <p className="whitespace-pre-wrap break-words text-sm">{item.summary}</p>
                ) : null}
                {item.impact ? (
                  <p className="whitespace-pre-wrap break-words rounded-md border border-primary/40 bg-primary/5 px-2 py-1.5 font-mono text-xs">
                    {item.impact}
                  </p>
                ) : null}
                {item.baseline ? (
                  <p className="whitespace-pre-wrap break-words text-muted-foreground text-xs">
                    {ui("repro.baseline")}
                    {item.baseline}
                  </p>
                ) : null}
                {item.caveats ? (
                  <p className="whitespace-pre-wrap break-words text-muted-foreground text-xs">
                    {ui("repro.caveats")}
                    {item.caveats}
                  </p>
                ) : null}
                {item.error ? (
                  <p className="whitespace-pre-wrap break-words text-destructive text-sm">{item.error}</p>
                ) : null}
                {item.notes ? (
                  <p className="whitespace-pre-wrap break-words text-muted-foreground text-xs">
                    {ui("screen.3788b51dd962ff")}
                    {item.notes}
                  </p>
                ) : null}
                {item.output || item.command || item.script ? <RetestRunDetails retest={item} /> : null}
                {item.status === "completed" && item.evidence ? (
                  <details className="min-w-0">
                    <summary className="cursor-pointer text-sm">{ui("repro.evidence")}</summary>
                    <div className="mt-3 overflow-x-auto">
                      <Markdown text={item.evidence} />
                    </div>
                  </details>
                ) : null}
              </div>
            ))
          : null}
      </CardContent>
      {notesOpen ? (
        <FindingRetestDialog
          findingId={findingId}
          findingName={findingName}
          onClose={() => setNotesOpen(false)}
          onStarted={track}
        />
      ) : null}
      {sheet ? (
        <FindingReproduceSheet
          key={sheet.focusId ?? "new"}
          subject={{ findingId, findingName }}
          autoStart={sheet.autoStart}
          focusId={sheet.focusId}
          readOnly={readOnly}
          onStarted={track}
          onCompleted={load}
          onClose={() => setSheet(null)}
        />
      ) : null}
    </Card>
  );
}
