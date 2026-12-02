"use client";

import { useMemo } from "react";

import { useTranslation } from "react-i18next";

export function useLiveTranslation() {
  const translation = useTranslation();
  const { i18n } = translation;
  const liveT = useMemo(() => i18n.t.bind(i18n), [i18n]);
  return { ...translation, liveT };
}
