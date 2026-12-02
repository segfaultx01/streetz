"use client";

import { enUS } from "date-fns/locale/en-US";

export function useDateLocale() {
  return { locale: "en", dateLocale: enUS, datePattern: "MMM d, yyyy" } as const;
}
