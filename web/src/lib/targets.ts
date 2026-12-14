import type { Task } from "@/lib/types";

const ADDRESS_SOURCE = String.raw`\b(?:https?://[^\s"'<>]+|(?:\d{1,3}(?:\.\d{1,3}){3}|\[[0-9a-fA-F:.]+\]|(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}|host\.docker\.internal|localhost)(?::\d{1,5})?)(?![\w-])`;
const ADDRESS_TOKEN = new RegExp(ADDRESS_SOURCE, "g");
const LIST_HEAD = new RegExp(`^[\\s,;/|]*(?:(?:and|or|plus)[\\s,;/|]*)*(${ADDRESS_SOURCE})`, "iy");
const TRAILING = ".,;:!?)]}>'\"";
const LEADING_VERB = /^(?:On|on|Test|test|Assess|assess|Against|against)\s+/;

function trimToken(raw: string): string {
  let token = raw;
  while (token.length > 0 && TRAILING.includes(token[token.length - 1])) token = token.slice(0, -1);
  return token;
}

function listedTargets(text: string): string[] {
  const out: string[] = [];
  let rest = text;
  while (rest) {
    LIST_HEAD.lastIndex = 0;
    const match = LIST_HEAD.exec(rest);
    if (!match) break;
    const token = trimToken(match[1]);
    if (token && !out.includes(token)) out.push(token);
    rest = rest.slice(match[0].length - (match[1].length - token.length));
  }
  return out;
}

function addressTokens(text: string, allowBareDomain: boolean): string[] {
  const out: string[] = [];
  for (const match of text.matchAll(ADDRESS_TOKEN)) {
    const token = trimToken(match[0]);
    const bare = !token.includes("://") && !/:\d+(?:\/|$)/.test(token);
    if (token && (!bare || allowBareDomain) && !out.includes(token)) out.push(token);
  }
  return out;
}

export function parseTargetInput(text: string): string[] {
  const out: string[] = [];
  for (const raw of text.split(/[\n,;]+/)) {
    const address = raw.trim();
    if (address && !out.includes(address)) out.push(address);
  }
  return out;
}

function parseAddress(address: string): URL | null {
  try {
    return new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(address) ? address : `http://${address}`);
  } catch {
    return null;
  }
}

export function targetHost(address: string): string {
  const parsed = parseAddress(address);
  return parsed?.host ? parsed.host : address;
}

export function isLoopbackTarget(address: string): boolean {
  const host = (parseAddress(address)?.hostname ?? "").replace(/^\[|\]$/g, "");
  return host === "localhost" || host === "0.0.0.0" || host === "::1" || host.startsWith("127.");
}

export function splitTargetLine(text: string): { targets: string[]; body: string } {
  const match = text.match(/^\s*Targets?\s*:\s*([^\n]*)(?:\n+|$)/i);
  if (!match) return { targets: [], body: text.trim() };
  return { targets: listedTargets(match[1]), body: text.slice(match[0].length).trim() };
}

export function taskTargets(task: Pick<Task, "targets" | "description" | "goal">): string[] {
  return task.targets?.length ? task.targets : extractTargets(task.description, task.goal);
}

export function extractTargets(description: string, goal: string): string[] {
  const listed = splitTargetLine(description).targets;
  if (listed.length > 0) return listed;
  const first: string | undefined = addressTokens(`${description} ${goal}`, false)[0];
  return first ? [first] : [];
}

export function withTargetLine(addresses: string[], text: string): string {
  const line = `Target: ${addresses.join(", ")}`;
  const body = text.trim();
  return body ? `${line}\n\n${body}` : line;
}

export function goalNeedsTargetLine(addresses: string[], goal: string): boolean {
  return addresses.length > 0 && !addresses.every((address) => goal.includes(address));
}

export function stripTargetPrefix(summary: string, targets: string[]): string {
  let text = summary.trim();
  for (const address of targets) {
    for (const form of new Set([address, targetHost(address)])) {
      const pattern = new RegExp(`(?:${LEADING_VERB.source})${escapeRegExp(form)}/?(?:\\s*[,;:\\-–—]\\s*|\\s+)`);
      text = text.replace(pattern, "");
    }
  }
  text = text.trim();
  return /^[a-z]/.test(text) ? text[0].toUpperCase() + text.slice(1) : text;
}

function escapeRegExp(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}
