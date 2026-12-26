"use client";

import React, { useEffect } from "react";
import Link from "next/link";
import { AlertCircle, ArrowLeft, RotateCcw } from "lucide-react";
import { useAppLocale } from "@/lib/i18n/use-locale";

export default function ErrorPage({
  error,
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  const [locale] = useAppLocale();
  const isId = locale === "id";

  useEffect(() => {
    console.error("[ShieldPeek][Boundary]", error.message);
  }, [error]);

  return (
    <div
      className="min-h-screen flex flex-col items-center justify-center px-4 py-12"
      style={{ backgroundColor: "var(--bg)", color: "var(--text)" }}
    >
      <div className="surface-panel max-w-md w-full rounded-2xl p-6 sm:p-8 text-center space-y-5 shadow-sm">
        <span
          className="mx-auto flex h-12 w-12 items-center justify-center rounded-2xl border-2"
          style={{ borderColor: "var(--danger)", color: "var(--danger)" }}
        >
          <AlertCircle className="h-6 w-6" aria-hidden="true" />
        </span>

        <div className="space-y-1.5">
          <h1 className="text-xl sm:text-2xl font-extrabold tracking-tight">
            {isId ? "Terjadi kesalahan" : "Something went wrong"}
          </h1>
          <p className="text-xs sm:text-sm" style={{ color: "var(--muted)" }}>
            {isId
              ? "Kesalahan tak terduga menghentikan halaman ini. Anda dapat mencoba lagi atau kembali ke pemindai."
              : "An unexpected error interrupted this page. You can retry or return to the scanner."}
          </p>
        </div>

        <div className="flex flex-wrap items-center justify-center gap-2.5">
          <button
            type="button"
            onClick={() => reset()}
            className="btn-primary inline-flex min-h-11 items-center gap-2 rounded-xl px-5 text-xs sm:text-sm font-bold cursor-pointer"
          >
            <RotateCcw className="h-4 w-4 shrink-0" aria-hidden="true" />
            {isId ? "Coba lagi" : "Try again"}
          </button>

          <Link
            href="/"
            className="btn-surface inline-flex min-h-11 items-center gap-2 rounded-xl px-5 text-xs sm:text-sm font-bold"
          >
            <ArrowLeft className="h-4 w-4 shrink-0" aria-hidden="true" />
            {isId ? "Beranda" : "Home"}
          </Link>
        </div>
      </div>
    </div>
  );
}
