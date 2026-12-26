"use client";

import { useEffect, useSyncExternalStore } from "react";
import type { Locale } from "@/lib/i18n/translations";

const localeListeners = new Set<() => void>();

function subscribeLocale(listener: () => void): () => void {
  localeListeners.add(listener);
  if (typeof window !== "undefined") {
    window.addEventListener("storage", listener);
  }
  return () => {
    localeListeners.delete(listener);
    if (typeof window !== "undefined") {
      window.removeEventListener("storage", listener);
    }
  };
}

function readLocaleSnapshot(): Locale {
  try {
    const saved = localStorage.getItem("shieldpeek_locale");
    return saved === "en" || saved === "id" ? saved : "en";
  } catch {
    return "en";
  }
}

export function setStoredLocale(nextLocale: Locale): void {
  try {
    localStorage.setItem("shieldpeek_locale", nextLocale);
  } catch {
    // Ignore storage quota errors
  }
  for (const listener of localeListeners) {
    listener();
  }
}

export function useAppLocale(): [Locale, (nextLocale: Locale) => void] {
  const locale = useSyncExternalStore<Locale>(
    subscribeLocale,
    readLocaleSnapshot,
    () => "en"
  );

  useEffect(() => {
    document.documentElement.setAttribute("lang", locale);
  }, [locale]);

  return [locale, setStoredLocale];
}
