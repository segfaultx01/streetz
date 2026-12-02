import type { TFunction } from "i18next";

export type ToolDetailPart = { kind: "command" | "output"; text: string; failed?: boolean };

export function toolInputText(tool: string, raw: string): string {
  if (tool !== "Bash") return raw;
  try {
    const o = JSON.parse(raw);
    if (o && typeof o.command === "string") return o.command;
  } catch {
  }
  const m = raw.match(/"command"\s*:\s*"((?:\\.|[^"\\])*)/);
  if (m) {
    try {
      return JSON.parse('"' + m[1] + '"');
    } catch {
      return m[1].replace(/\\(["\\/nrt])/g, (_s, c) => (c === "n" ? "\n" : c === "r" ? "\r" : c === "t" ? "\t" : c));
    }
  }
  return raw;
}

export function formatToolDetail(
  parts: ToolDetailPart[],
  toolName: string,
  outputIsError: boolean,
  translate: TFunction,
): string {
  return parts
    .map((part) => {
      const label = translate(part.kind === "command" ? "chatUI.command" : "chatUI.output");
      const status = part.kind === "output" ? (outputIsError ? " ✕" : " ✓") : "";
      const body = part.failed ? translate("chatUI.loadFailed") : part.text || translate("chatUI.empty");
      return `[${label}${status}]\\n${part.kind === "command" ? toolInputText(toolName, body) : body}`;
    })
    .join("\n\n");
}
