export const KIND_LABEL: Record<string, string> = {
  dingtalk: "notify.kinds.dingtalk",
  feishu: "notify.kinds.feishu",
  wecom: "notify.kinds.wecom",
  webhook: "notify.kinds.webhook",
  telegram: "Telegram",
  email: "notify.kinds.email",
};

export type FieldKind = "text" | "password" | "number" | "select" | "textarea" | "switch" | "kv" | "list";
export interface FieldDef {
  key: string;
  label: string;
  kind: FieldKind;
  placeholder?: string;
  help?: string;
  options?: { value: string; label: string }[];
}
export const CHANNEL_FIELDS: Record<string, FieldDef[]> = {
  dingtalk: [
    {
      key: "webhook",
      label: "notify.fields.webhook",
      kind: "text",
      placeholder: "https://oapi.dingtalk.com/robot/send?access_token=...",
    },
    {
      key: "secret",
      label: "notify.fields.signingSecret",
      kind: "password",
      help: "notify.fields.dingtalkSecretHelp",
    },
  ],
  feishu: [
    {
      key: "webhook",
      label: "notify.fields.webhook",
      kind: "text",
      placeholder: "https://open.feishu.cn/open-apis/bot/v2/hook/...",
    },
    {
      key: "secret",
      label: "notify.fields.verificationSecret",
      kind: "password",
      help: "notify.fields.feishuSecretHelp",
    },
  ],
  wecom: [
    {
      key: "webhook",
      label: "notify.fields.webhook",
      kind: "text",
      placeholder: "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=...",
    },
  ],
  webhook: [
    {
      key: "url",
      label: "notify.fields.targetUrl",
      kind: "text",
      placeholder: "https://your-endpoint.example.com/hook",
    },
    {
      key: "method",
      label: "notify.fields.method",
      kind: "select",
      options: [
        { value: "POST", label: "notify.fields.post" },
        { value: "PUT", label: "notify.fields.put" },
        { value: "PATCH", label: "notify.fields.patch" },
        { value: "GET", label: "notify.fields.get" },
      ],
    },
    { key: "headers", label: "notify.fields.headers", kind: "kv", help: "notify.fields.headersHelp" },
    {
      key: "body_template",
      label: "notify.fields.bodyTemplate",
      kind: "textarea",
      help: "notify.fields.bodyTemplateHelp",
    },
  ],
  telegram: [
    { key: "bot_token", label: "Bot Token", kind: "password", placeholder: "123456:ABC-DEF..." },
    { key: "chat_id", label: "Chat ID", kind: "text", placeholder: "-1001234567890" },
    {
      key: "base_url",
      label: "notify.fields.apiUrl",
      kind: "text",
      placeholder: "https://api.telegram.org",
      help: "notify.fields.apiUrlHelp",
    },
  ],
  email: [
    { key: "host", label: "notify.fields.smtpHost", kind: "text", placeholder: "smtp.example.com" },
    {
      key: "port",
      label: "notify.fields.port",
      kind: "number",
      placeholder: "587",
      help: "notify.fields.portHelp",
    },
    { key: "username", label: "notify.fields.username", kind: "text" },
    { key: "password", label: "notify.fields.password", kind: "password" },
    { key: "from", label: "notify.fields.from", kind: "text", placeholder: "streetz@example.com" },
    { key: "to", label: "notify.fields.to", kind: "list", help: "notify.fields.toHelp" },
    { key: "tls", label: "notify.fields.tls", kind: "switch", help: "notify.fields.tlsHelp" },
  ],
};

export const SEVERITY_OPTIONS = [
  { value: "", label: "notify.severity.any" },
  { value: "low", label: "notify.severity.low" },
  { value: "medium", label: "notify.severity.medium" },
  { value: "high", label: "notify.severity.high" },
  { value: "critical", label: "notify.severity.critical" },
];

export type ChannelForm = {
  name: string;
  kind: string;
  mode: "realtime" | "digest";
  enabled: boolean;
  ratePerMin: string;
  config: Record<string, unknown>;
  minSeverity: string;
  includeText: string;
  excludeText: string;
  taskIDsText: string;
  assetIDsText: string;
  onStatusChange: boolean;
};

export const emptyForm = (kind: string): ChannelForm => ({
  name: "",
  kind,
  mode: "realtime",
  enabled: true,
  ratePerMin: "",
  config: {},
  minSeverity: "",
  includeText: "",
  excludeText: "",
  taskIDsText: "",
  assetIDsText: "",
  onStatusChange: false,
});

export function parseKV(text: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of text.split("\n")) {
    const t = line.trim();
    if (!t) continue;
    const i = t.indexOf("=");
    if (i > 0) out[t.slice(0, i).trim()] = t.slice(i + 1).trim();
  }
  return out;
}
export function parseIDs(text: string): number[] {
  return text
    .split(/[\s,，]+/)
    .map((s) => s.trim())
    .filter(Boolean)
    .map((s) => Number(s))
    .filter((n) => Number.isFinite(n) && n > 0);
}
export function parseKeywords(text: string): string[] {
  return text
    .split(/[\n,，]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}
