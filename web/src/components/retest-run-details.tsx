"use client";
import type * as React from "react";

import { DownloadIcon, FileTextIcon, TerminalIcon } from "lucide-react";

import { CopyButton } from "@/components/copy-button";
import { Button } from "@/components/ui/button";
import { useUITranslation } from "@/i18n/use-ui-translation";
import type { FindingRetest } from "@/lib/types";

function downloadText(name: string, text: string) {
  const url = URL.createObjectURL(new Blob([text], { type: "text/plain;charset=utf-8" }));
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

function RunBlock({
  title,
  icon,
  path,
  text,
  download,
  prompt,
}: {
  title: string;
  icon: React.ReactNode;
  path?: string;
  text: string;
  download?: string;
  prompt?: boolean;
}) {
  const { ui } = useUITranslation();

  return (
    <section className="flex min-w-0 flex-col overflow-hidden rounded-lg border">
      <header className="flex flex-wrap items-center gap-2 border-b bg-muted/40 px-3 py-2">
        <h4 className="flex min-w-0 items-center gap-2 font-medium text-sm">
          {icon}
          {title}
          {path ? <span className="truncate font-mono font-normal text-muted-foreground text-xs">{path}</span> : null}
        </h4>
        <div className="ml-auto flex shrink-0 items-center gap-1">
          {download ? (
            <Button type="button" size="sm" variant="outline" onClick={() => downloadText(download, text)}>
              <DownloadIcon data-icon="inline-start" />
              {ui("repro.download")}
            </Button>
          ) : null}
          <CopyButton text={text} />
        </div>
      </header>
      <pre className="m-0 max-h-96 overflow-auto whitespace-pre-wrap break-words px-3 py-2 font-mono text-xs leading-5">
        {prompt ? <span className="select-none text-muted-foreground">$ </span> : null}
        {text}
      </pre>
    </section>
  );
}

export function RetestRunDetails({ retest }: { retest: FindingRetest }) {
  const { ui } = useUITranslation();
  const fileName = retest.script_path.split("/").pop() || `repro_finding_${retest.finding_id}`;

  return (
    <div className="flex min-w-0 flex-col gap-3">
      {retest.output ? (
        <RunBlock title={ui("repro.output")} icon={<TerminalIcon className="size-4" />} text={retest.output} />
      ) : null}
      {retest.command ? (
        <>
          <RunBlock
            title={ui("repro.command")}
            icon={<TerminalIcon className="size-4" />}
            text={retest.command}
            prompt
          />
          <p className="-mt-1 text-muted-foreground text-xs">
            {retest.script_path ? ui("repro.commandPath", { path: retest.script_path }) : ui("repro.commandHint")}
          </p>
        </>
      ) : null}
      {retest.script ? (
        <RunBlock
          title={ui("repro.script")}
          icon={<FileTextIcon className="size-4" />}
          path={fileName}
          text={retest.script}
          download={fileName}
        />
      ) : null}
    </div>
  );
}
