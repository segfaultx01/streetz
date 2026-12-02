"use client";

import { type ReactNode, useEffect, useState } from "react";

import { I18nextProvider } from "react-i18next";

import { createAppI18n } from "./instance";

export function AppI18nProvider({ children }: { children: ReactNode }) {
  const [instance] = useState(createAppI18n);

  useEffect(() => {
    document.documentElement.lang = instance.language;
    document.title = instance.t("meta.title");
    document.querySelector('meta[name="description"]')?.setAttribute("content", instance.t("meta.description"));
  }, [instance]);

  return <I18nextProvider i18n={instance}>{children}</I18nextProvider>;
}
