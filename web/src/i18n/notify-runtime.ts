import type { TFunction } from "i18next";

import { localizedError } from "./errors";

const messages: Record<string, string> = {
  "Invalid channel type": "notify.runtime.invalidKind",
  "Channel name is required": "notify.runtime.nameMissing",
  "Notification channel not found": "notify.runtime.notFound",
  "Invalid channel ID": "notify.runtime.invalidChannelId",
  "Invalid delivery ID": "notify.runtime.invalidDeliveryId",
  "Rate limit cannot be negative": "notify.runtime.negativeRate",
  "Webhook URL is required": "notify.runtime.webhookRequired",
  "SMTP server is required": "notify.runtime.smtpRequired",
  "SMTP port must be between 1 and 65535": "notify.runtime.smtpPort",
  "Sender address is required": "notify.runtime.senderRequired",
  "At least one recipient is required": "notify.runtime.recipientRequired",
  "Bot token is required": "notify.runtime.botTokenRequired",
  "Chat ID is required": "notify.runtime.chatIdRequired",
  "Target URL is required": "notify.runtime.targetRequired",
  "The rendered body template is not valid JSON": "notify.runtime.invalidTemplateJson",
  "Hostname is required": "notify.runtime.hostRequired",
  "Too many redirects": "notify.runtime.redirectLimit",
};
const prefixes: [string, string][] = [
  ["Invalid channel type, allowed: ", "notify.runtime.kindOptions"],
  ["Invalid Webhook URL: ", "notify.runtime.webhookInvalid"],
  ["invalid API URL: ", "notify.runtime.apiInvalid"],
  ["invalid target URL: ", "notify.runtime.targetInvalid"],
  ["request body template syntax error: ", "notify.runtime.templateSyntax"],
  ["failed to render request body template: ", "notify.runtime.templateRender"],
  ["Request body is not valid JSON: ", "notify.runtime.requestJson"],
];
export function notificationError(error: unknown, translate: TFunction): string {
  const value = localizedError(error, translate);
  if (messages[value]) return translate(messages[value]);
  for (const [prefix, key] of prefixes) {
    if (value.startsWith(prefix)) return translate(key, { detail: value.slice(prefix.length) });
  }
  return value;
}
