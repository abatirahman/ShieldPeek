"use client";

import React from "react";
import Link from "next/link";
import { ArrowLeft, Shield } from "lucide-react";
import { useAppLocale } from "@/lib/i18n/use-locale";

interface SubpageShellProps {
  title: string;
  subtitle: string;
  children: React.ReactNode;
}

export function SubpageShell({ title, subtitle, children }: SubpageShellProps) {
  const [locale, setLocale] = useAppLocale();

  return (
    <div className="min-h-screen flex flex-col" style={{ backgroundColor: "var(--bg)" }}>
      <header
        className="sticky top-0 z-30 border-b"
        style={{
          backgroundColor: "var(--surface)",
          borderColor: "var(--border)",
        }}
      >
        <div className="mx-auto flex max-w-5xl items-center justify-between gap-3 px-4 py-2.5 sm:px-6">
          <Link
            href="/"
            className="inline-flex min-h-11 items-center gap-2.5 rounded-xl px-2 text-left"
          >
            <span
              className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl"
              style={{ backgroundColor: "var(--primary)", color: "#FFFFFF" }}
            >
              <Shield className="h-4 w-4" aria-hidden="true" />
            </span>
            <span className="text-base font-extrabold tracking-tight">ShieldPeek</span>
          </Link>

          <div className="flex items-center gap-2">
            <div
              className="inline-flex items-center gap-1 rounded-xl border-[1.5px] p-0.5"
              style={{
                backgroundColor: "var(--bg)",
                borderColor: "var(--border-strong)",
              }}
              role="group"
              aria-label="Language switcher"
            >
              {(["en", "id"] as const).map((lang) => {
                const active = locale === lang;
                return (
                  <button
                    key={lang}
                    type="button"
                    aria-pressed={active}
                    onClick={() => setLocale(lang)}
                    className="relative focus-visible:z-10 inline-flex min-h-11 min-w-11 items-center justify-center rounded-lg px-3 text-xs font-bold uppercase transition cursor-pointer"
                    style={{
                      backgroundColor: active ? "var(--primary)" : "transparent",
                      color: active ? "var(--primary-fg)" : "var(--text)",
                    }}
                  >
                    {lang}
                  </button>
                );
              })}
            </div>

            <Link
              href="/"
              className="btn-surface inline-flex min-h-11 items-center gap-1.5 rounded-xl px-4 text-xs font-bold"
            >
              <ArrowLeft className="h-4 w-4 shrink-0" aria-hidden="true" />
              <span className="hidden sm:inline">
                {locale === "id" ? "Kembali ke Pemindai" : "Back to Scanner"}
              </span>
            </Link>
          </div>
        </div>
      </header>

      <section
        className="py-10 sm:py-12"
        style={{ backgroundColor: "var(--primary)", color: "#FFFFFF" }}
      >
        <div className="mx-auto max-w-5xl px-4 sm:px-6 space-y-2">
          <h1 className="text-2xl sm:text-4xl font-extrabold tracking-tight">{title}</h1>
          <p className="max-w-2xl text-sm sm:text-base" style={{ color: "var(--hero-muted)" }}>
            {subtitle}
          </p>
        </div>
      </section>

      <main className="mx-auto w-full max-w-5xl flex-1 px-4 py-8 sm:px-6 space-y-6">
        {children}
      </main>

      <footer
        className="mt-10 border-t py-6 text-xs"
        style={{
          backgroundColor: "var(--surface)",
          borderColor: "var(--border)",
          color: "var(--muted)",
        }}
      >
        <div className="mx-auto max-w-5xl px-4 sm:px-6 flex flex-col sm:flex-row items-center justify-between gap-3">
          <div>
            {locale === "id"
              ? "ShieldPeek · Auditor Keamanan Web Langsung"
              : "ShieldPeek · Live Web Security Auditor"}
          </div>
          <nav aria-label="Legal and methodology links" className="flex flex-wrap items-center gap-4">
            <Link
              href="/methodology"
              className="inline-flex min-h-11 items-center font-semibold hover:underline"
              style={{ color: "var(--primary)" }}
            >
              {locale === "id" ? "Metodologi" : "Methodology"}
            </Link>
            <Link
              href="/privacy"
              className="inline-flex min-h-11 items-center font-semibold hover:underline"
              style={{ color: "var(--primary)" }}
            >
              {locale === "id" ? "Privasi" : "Privacy"}
            </Link>
            <Link
              href="/terms"
              className="inline-flex min-h-11 items-center font-semibold hover:underline"
              style={{ color: "var(--primary)" }}
            >
              {locale === "id" ? "Ketentuan" : "Terms"}
            </Link>
          </nav>
        </div>
      </footer>
    </div>
  );
}
