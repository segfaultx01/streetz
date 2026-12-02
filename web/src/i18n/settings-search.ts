import type { i18n } from "i18next";

export function matchesSettingsQuery(instance: Pick<i18n, "t">, keywordKey: string, query: string): boolean {
  const normalized = query.trim().toLowerCase();
  if (!normalized) return true;
  return instance.t(keywordKey).toLowerCase().includes(normalized);
}
