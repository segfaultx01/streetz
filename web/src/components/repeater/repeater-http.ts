import type { RepeaterSendResponse } from "@/lib/types";

export type RepeaterInitial = {
  method?: string;
  url?: string;
  headersText?: string;
  body?: string;
  rawRequest?: string;
  targetOrigin?: string;
};

export function parseHeadersText(text: string): Record<string, string> {
  const result: Record<string, string> = {};
  for (const line of text.replace(/\r\n?/g, "\n").split("\n")) {
    const separator = line.indexOf(":");
    if (separator <= 0) continue;
    const name = line.slice(0, separator).trim();
    const value = line.slice(separator + 1).trim();
    if (!name) continue;
    const existingName = Object.keys(result).find((item) => item.toLowerCase() === name.toLowerCase());
    if (!existingName) {
      result[name] = value;
    } else {
      const separator = existingName.toLowerCase() === "cookie" ? "; " : ", ";
      result[existingName] = `${result[existingName]}${separator}${value}`;
    }
  }
  return result;
}

export function formatHeaders(headers: Record<string, string[]> | Record<string, string>): string {
  return Object.entries(headers)
    .flatMap(([name, value]) =>
      Array.isArray(value) ? value.map((item) => `${name}: ${item}`) : [`${name}: ${value}`],
    )
    .join("\n");
}

export function buildRawResponse(response: RepeaterSendResponse): string {
  if (!response.status) return "";
  const statusLine = `${response.proto || "HTTP/1.1"} ${response.status_text || response.status}`.trim();
  const headers = formatHeaders(response.headers);
  return `${statusLine}\n${headers}\n\n${response.body}`;
}

export function headersFromReqHead(reqHead?: string): string {
  if (!reqHead) return "";
  const lines = reqHead.replace(/\r\n?/g, "\n").split("\n");
  let requestLine = -1;
  for (let index = 0; index < lines.length; index += 1) {
    const candidate = lines[index].trim();
    if (!candidate) continue;
    if (/^(?:[A-Z]+)\s+\S+\s+HTTP\/\d(?:\.\d)?$/i.test(candidate)) requestLine = index;
    break;
  }
  const start = requestLine >= 0 ? requestLine + 1 : 0;
  return lines.slice(start).join("\n").replace(/\n+$/, "");
}

export function getHostHeader(headersText: string): string {
  const headers = parseHeadersText(headersText);
  const name = Object.keys(headers).find((key) => key.toLowerCase() === "host");
  return name ? headers[name] : "";
}

export function setHostHeader(headersText: string, host: string): string {
  const lines = headersText.replace(/\r\n?/g, "\n").split("\n");
  const first = lines.findIndex((line) => /^\s*host\s*:/i.test(line));
  const value = host.replace(/[\r\n]/g, "").trim();
  const result = lines.flatMap((line, index) => {
    if (!/^\s*host\s*:/i.test(line)) return [line];
    return index === first && value ? [`Host: ${value}`] : [];
  });
  if (first < 0 && value) result.unshift(`Host: ${value}`);
  return result.join("\n");
}

export function splitRequestText(text: string): { headersText: string; body: string } {
  const separator = /\r?\n\r?\n/.exec(text);
  if (!separator) return { headersText: text, body: "" };
  return { headersText: text.slice(0, separator.index), body: text.slice(separator.index + separator[0].length) };
}

export function joinRequestText(headersText: string, body: string): string {
  if (!headersText && !body) return "";
  return `${headersText.replace(/(?:\r?\n)+$/, "")}\n\n${body}`;
}

export function requestFromTraffic(
  raw: string,
  exchange: { method: string; url: string; host: string },
): RepeaterInitial {
  const firstLine = /^[^\r\n]+(?:\r?\n|$)/.exec(raw);
  if (!firstLine || !/^[A-Z]+\s+\S+\s+HTTP\/\d(?:\.\d)?\r?\n?$/i.test(firstLine[0])) {
    throw new Error("The request is incomplete and cannot be sent to Repeater");
  }
  const request = splitRequestText(raw.slice(firstLine[0].length));
  if (/…\[truncated\] @blob sha256:[a-f0-9]{64}/.test(request.body)) {
    throw new Error("The request body is truncated. Download the full body before importing");
  }
  const host = extractHttpHost(exchange.url) || exchange.host;
  const headersText = getHostHeader(request.headersText)
    ? request.headersText
    : setHostHeader(request.headersText, host);
  const rawRequest = `${firstLine[0].trimEnd()}\n${joinRequestText(headersText, request.body)}`;
  const parsed = parseRawRequest(rawRequest, connectionOrigin(exchange.url));
  return {
    method: parsed.method,
    url: parsed.url,
    headersText: parsed.headersText,
    body: parsed.body,
    rawRequest,
    targetOrigin: connectionOrigin(exchange.url),
  };
}

type SplitHttpUrl = {
  origin: string;
  host: string;
  base: string;
  rest: string;
};

function splitRawHttpUrl(raw: string): SplitHttpUrl | null {
  const trimmed = raw.trim();
  if (!/^https?:\/\//i.test(trimmed)) return null;
  const schemeEnd = trimmed.indexOf("://") + 3;
  const restOffset = trimmed.slice(schemeEnd).search(/[/?#]/);
  const restIndex = restOffset < 0 ? trimmed.length : schemeEnd + restOffset;
  const authority = trimmed.slice(schemeEnd, restIndex);
  if (!authority || authority.includes("\\")) return null;
  try {
    const parsed = new URL(trimmed.slice(0, restIndex));
    if (!/^https?:$/.test(parsed.protocol) || !parsed.host) return null;
    return {
      origin: parsed.origin,
      host: parsed.host,
      base: parsed.href.replace(/\/$/, ""),
      rest: trimmed.slice(restIndex),
    };
  } catch {
    return null;
  }
}

function normalizeRequestTarget(rest: string): string {
  if (!rest) return "/";
  return rest.startsWith("?") ? `/${rest}` : rest;
}

export function extractHttpHost(url: string): string {
  const parsed = splitRawHttpUrl(url);
  return parsed ? parsed.host : "";
}

export function rawRequestTarget(url: string): string {
  const parsed = splitRawHttpUrl(url);
  if (!parsed) return "";
  return normalizeRequestTarget(parsed.rest.split("#", 1)[0]);
}

export function connectionOrigin(url: string): string {
  const parsed = splitRawHttpUrl(url);
  return parsed ? parsed.origin : "";
}

export function buildRawRequest(request: RepeaterInitial): string {
  if (request.rawRequest !== undefined) return request.rawRequest;
  const parsed = splitRawHttpUrl(request.url ?? "");
  const target = parsed ? normalizeRequestTarget(parsed.rest.split("#", 1)[0]) : "/";
  const host = parsed ? parsed.host : "";
  const headersText = request.headersText?.trim() ? request.headersText : `Host: ${host}`;
  return `${request.method ?? "GET"} ${target} HTTP/1.1\n${joinRequestText(headersText, request.body ?? "")}`;
}

export function parseRawRequest(
  text: string,
  targetOrigin = "",
): { method: string; url: string; headersText: string; body: string; httpVersion: string } {
  const newline = text.indexOf("\n");
  const line = (newline < 0 ? text : text.slice(0, newline)).trim();
  const match = /^([A-Za-z]+)\s+(\S+)\s+(HTTP\/(?:1\.[01]|2(?:\.0)?))$/.exec(line);
  if (!match) throw new Error("The request line should look like: POST /path HTTP/1.1");
  const parts = splitRequestText(newline < 0 ? "" : text.slice(newline + 1));
  const requestTarget = match[2];
  let url: string;
  if (/^https?:\/\//i.test(requestTarget)) {
    const parsed = splitRawHttpUrl(requestTarget);
    if (!parsed) throw new TypeError(`Invalid URL: ${requestTarget}`);
    if (parsed.rest.includes("#")) throw new Error("Request paths cannot contain URL fragments. Use %23 for #");
    url = `${parsed.base}${normalizeRequestTarget(parsed.rest)}`;
  } else {
    if (!requestTarget.startsWith("/")) throw new Error("The request path must start with / or be a full http/https URL");
    const origin = connectionOrigin(targetOrigin) || connectionOrigin(`https://${getHostHeader(parts.headersText)}`);
    if (!origin) throw new Error("Enter a Host header or set the destination");
    if (requestTarget.includes("#")) throw new Error("Request paths cannot contain URL fragments. Use %23 for #");
    url = `${origin}${requestTarget}`;
  }
  return {
    ...parts,
    method: match[1].toUpperCase(),
    url,
    httpVersion: match[3] === "HTTP/2" ? "HTTP/2.0" : match[3],
  };
}

export function requestFromEvidence(initial: RepeaterInitial, requestHead?: string): RepeaterInitial {
  const firstLine = requestHead?.trimStart().split(/\r?\n/, 1)[0] || "";
  if (!/^[A-Za-z]+\s+\S+\s+HTTP\/\d(?:\.\d)?$/.test(firstLine)) return initial;
  const rawRequest = `${firstLine}\n${joinRequestText(initial.headersText ?? "", initial.body ?? "")}`;
  return { ...initial, rawRequest, targetOrigin: connectionOrigin(initial.url ?? "") };
}
