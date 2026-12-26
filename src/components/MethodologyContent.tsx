"use client";

import React from "react";
import { AlertTriangle, CheckCircle2, Info } from "lucide-react";
import { SubpageShell } from "@/components/SubpageShell";
import { RECOMMENDED_HEADERS } from "@/lib/audit/scoring";
import type { CoreHeaderKey } from "@/lib/audit/types";
import { translations } from "@/lib/i18n/translations";
import { useAppLocale } from "@/lib/i18n/use-locale";

export function MethodologyContent() {
  const [locale] = useAppLocale();
  const isId = locale === "id";
  const t = translations[locale];

  const headerEntries = Object.entries(RECOMMENDED_HEADERS) as Array<
    [CoreHeaderKey, (typeof RECOMMENDED_HEADERS)[CoreHeaderKey]]
  >;
  const totalHeaderWeight = headerEntries.reduce((sum, [, meta]) => sum + meta.maxScore, 0);

  return (
    <SubpageShell
      title={isId ? "Metodologi Audit & Keterbatasan" : "Audit Methodology & Limitations"}
      subtitle={
        isId
          ? "Bobot penilaian transparan yang dibaca langsung dari mesin skor kami, beserta apa yang dapat dan tidak dapat dibuktikan oleh pemeriksaan ini."
          : "Transparent scoring weights read directly from our scoring engine, plus what this check can and cannot prove."
      }
    >
      {/* 1. Core Header Weights (sourced directly from RECOMMENDED_HEADERS) */}
      <section className="surface-panel rounded-2xl p-5 sm:p-7 space-y-4 shadow-sm">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-lg font-extrabold tracking-tight">
            {isId
              ? `1. Bobot Header Keamanan HTTP (Total ${totalHeaderWeight} Poin)`
              : `1. HTTP Security Header Weights (${totalHeaderWeight} Points Total)`}
          </h2>
          <span
            className="rounded-full px-3 py-1 text-xs font-bold tabular-nums border"
            style={{
              backgroundColor: "var(--bg)",
              borderColor: "var(--border-strong)",
            }}
          >
            {isId ? "8 Kontrol Utama" : "8 Core Controls"}
          </span>
        </div>

        <div className="overflow-x-auto rounded-xl border" style={{ borderColor: "var(--border)" }}>
          <table className="w-full text-left text-xs sm:text-sm">
            <thead style={{ backgroundColor: "var(--bg)", color: "var(--muted)" }}>
              <tr>
                <th className="px-4 py-3 font-bold">Header</th>
                <th className="px-4 py-3 font-bold">
                  {isId ? "Bobot Maks" : "Max Weight"}
                </th>
                <th className="px-4 py-3 font-bold">
                  {isId ? "Vektor Serangan yang Dicegah" : "Attack Vector Mitigated"}
                </th>
              </tr>
            </thead>
            <tbody className="divide-y" style={{ borderColor: "var(--border)" }}>
              {headerEntries.map(([key, meta]) => (
                <tr key={key} style={{ borderColor: "var(--border)" }}>
                  <td className="px-4 py-3 font-code font-bold">{meta.name}</td>
                  <td className="px-4 py-3 font-bold tabular-nums">
                    {meta.maxScore} {t.headersSection.points}
                  </td>
                  <td className="px-4 py-3" style={{ color: "var(--muted)" }}>
                    {isId ? t.headerDetails[key].attackVector : meta.attackVector}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* 2. Deductions & Grade Scale */}
      <section className="surface-panel rounded-2xl p-5 sm:p-7 space-y-4 shadow-sm">
        <h2 className="text-lg font-extrabold tracking-tight">
          {isId
            ? "2. Pengurangan Skor, Penalti Transport & Skala Nilai"
            : "2. Deductions, Transport Penalty & Grade Scale"}
        </h2>

        <div className="grid gap-4 md:grid-cols-3">
          <div className="inset-panel rounded-xl p-4 space-y-1.5">
            <h3 className="text-sm font-bold">
              {isId ? "Kebocoran Banner Server" : "Server Banner Leaks"}
            </h3>
            <p className="text-xs leading-relaxed" style={{ color: "var(--muted)" }}>
              {isId ? (
                <>
                  Header yang mengekspos versi seperti <code className="font-code">Server</code>,{" "}
                  <code className="font-code">X-Powered-By</code>, atau{" "}
                  <code className="font-code">X-AspNet-Version</code> mengurangi{" "}
                  <strong>5 poin</strong> (dengan nomor versi) atau <strong>3 poin</strong> (nama framework), maksimal{" "}
                  <strong>-15 poin</strong>.
                </>
              ) : (
                <>
                  Version-exposing <code className="font-code">Server</code>,{" "}
                  <code className="font-code">X-Powered-By</code>, or{" "}
                  <code className="font-code">X-AspNet-Version</code> headers deduct{" "}
                  <strong>5 pts</strong> (with version) or <strong>3 pts</strong> (framework name), capped at{" "}
                  <strong>-15 pts</strong>.
                </>
              )}
            </p>
          </div>

          <div className="inset-panel rounded-xl p-4 space-y-1.5">
            <h3 className="text-sm font-bold">
              {isId ? "Atribut Keamanan Cookie" : "Cookie Flags"}
            </h3>
            <p className="text-xs leading-relaxed" style={{ color: "var(--muted)" }}>
              {isId ? (
                <>
                  Setiap <code className="font-code">Set-Cookie</code> tanpa{" "}
                  <code className="font-code">Secure</code> (-3),{" "}
                  <code className="font-code">HttpOnly</code> (-2, dikecualikan untuk token CSRF yang dibaca JS), atau{" "}
                  <code className="font-code">SameSite</code> (-2) mengurangi skor, maksimal{" "}
                  <strong>-15 poin</strong>.
                </>
              ) : (
                <>
                  Each <code className="font-code">Set-Cookie</code> missing{" "}
                  <code className="font-code">Secure</code> (-3),{" "}
                  <code className="font-code">HttpOnly</code> (-2, waived for JS-readable CSRF tokens), or{" "}
                  <code className="font-code">SameSite</code> (-2) reduces score, capped at{" "}
                  <strong>-15 pts</strong>.
                </>
              )}
            </p>
          </div>

          <div className="inset-panel rounded-xl p-4 space-y-1.5">
            <h3 className="text-sm font-bold">
              {isId ? "Penalti HTTP Tanpa Enkripsi" : "Plaintext HTTP Penalty"}
            </h3>
            <p className="text-xs leading-relaxed" style={{ color: "var(--muted)" }}>
              {isId ? (
                <>
                  Melayani endpoint akhir melalui <code className="font-code">http://</code> atau gagal mengalihkan HTTP port 80 ke HTTPS mengurangi{" "}
                  <strong>-10 poin</strong>.
                </>
              ) : (
                <>
                  Serving the final endpoint over <code className="font-code">http://</code> or failing to redirect port 80 HTTP to HTTPS deducts{" "}
                  <strong>-10 pts</strong>.
                </>
              )}
            </p>
          </div>
        </div>

        <p className="text-xs sm:text-sm" style={{ color: "var(--muted)" }}>
          {isId ? (
            <>
              <strong>Nilai Huruf:</strong> A+ (95–100), A (85–94), B (75–84), C (60–74), D (40–59), F (0–39).
              Jika respons HTTP utama tidak dapat diperiksa (timeout atau tantangan WAF), pemindaian ditandai{" "}
              <strong>Tanpa Skor</strong>. Jika pemeriksaan sekunder (TLS, port 80, DNS) timeout, nilai huruf ditahan dan ditandai{" "}
              <strong>Tidak Lengkap</strong> (serta <strong>Provisional</strong> bila port 80 belum dapat diperiksa, karena hingga 10 poin masih dapat dikurangi).
            </>
          ) : (
            <>
              <strong>Letter Grades:</strong> A+ (95–100), A (85–94), B (75–84), C (60–74), D (40–59), F (0–39).
              If the main HTTP response cannot be checked (timeout or WAF challenge), the scan is{" "}
              <strong>Unscored</strong>. If secondary checks (TLS, port 80, DNS) time out, the letter grade is withheld and marked{" "}
              <strong>Incomplete</strong> (and <strong>Provisional</strong> when port 80 is unchecked, as up to 10 points could still be deducted).
            </>
          )}
        </p>
      </section>

      {/* 3. Staged HSTS Rollout Warning */}
      <section
        className="surface-panel rounded-2xl p-5 sm:p-7 space-y-3 border-l-4 shadow-sm"
        style={{ borderLeftColor: "var(--warning)" }}
      >
        <div className="flex items-center gap-2">
          <AlertTriangle className="h-5 w-5 shrink-0" style={{ color: "var(--warning)" }} aria-hidden="true" />
          <h2 className="text-lg font-extrabold tracking-tight">
            {isId
              ? "3. Mengapa Rekomendasi HSTS Dimulai dari 1 Hari (Penerapan Bertahap)"
              : "3. Why Recommended HSTS Starts at 1 Day (Staged Rollout)"}
          </h2>
        </div>
        <p className="text-xs sm:text-sm leading-relaxed" style={{ color: "var(--muted)" }}>
          {isId ? (
            <>
              Nilai <code className="font-code">max-age</code> yang tinggi pada{" "}
              <code className="font-code">Strict-Transport-Security</code> atau opsi{" "}
              <code className="font-code">includeSubDomains</code> dapat mengunci pengguna dari subdomain HTTPS yang belum siap selama berbulan-bulan.
              Karena itu, potongan konfigurasi ShieldPeek dimulai dengan aman di{" "}
              <code className="font-code">max-age=86400</code> (1 hari) tanpa{" "}
              <code className="font-code">includeSubDomains</code> atau <code className="font-code">preload</code>.
              <strong> Catatan:</strong> Karena mesin skor mensyaratkan minimal 6 bulan hingga 1 tahun untuk nilai penuh,{" "}
              <strong>pemindaian ulang masih akan menampilkan peringatan sampai max-age dinaikkan</strong> secara bertahap (
              <code className="font-code">86400 → 604800 → 31536000 → 63072000</code>) setelah HTTPS terkonfirmasi berjalan di seluruh situs.
            </>
          ) : (
            <>
              A high <code className="font-code">Strict-Transport-Security</code>{" "}
              <code className="font-code">max-age</code> or <code className="font-code">includeSubDomains</code> can lock visitors out of broken HTTPS subdomains for months.
              Therefore, ShieldPeek&apos;s generated snippets start safely at{" "}
              <code className="font-code">max-age=86400</code> (1 day) without{" "}
              <code className="font-code">includeSubDomains</code> or <code className="font-code">preload</code>.
              <strong> Note:</strong> Because the scoring engine requires at least 6 months to 1 year for full marks,{" "}
              <strong>a rescan will still show a warning until you raise max-age</strong> step-by-step (
              <code className="font-code">86400 → 604800 → 31536000 → 63072000</code>) after confirming HTTPS works across your site.
            </>
          )}
        </p>
      </section>

      {/* 4. Limitations */}
      <section className="surface-panel rounded-2xl p-5 sm:p-7 space-y-3 shadow-sm">
        <div className="flex items-center gap-2">
          <Info className="h-5 w-5 shrink-0" style={{ color: "var(--primary)" }} aria-hidden="true" />
          <h2 className="text-lg font-extrabold tracking-tight">
            {isId ? "4. Batasan Keamanan Penting" : "4. Important Security Limitations"}
          </h2>
        </div>
        <ul className="space-y-2 text-xs sm:text-sm" style={{ color: "var(--muted)" }}>
          <li className="flex items-start gap-2">
            <CheckCircle2 className="h-4 w-4 shrink-0 mt-0.5" style={{ color: "var(--pass)" }} aria-hidden="true" />
            <span>
              {isId ? (
                <>
                  <strong>Skor tinggi (A atau A+) TIDAK berarti situs bebas dari kerentanan.</strong>{" "}
                  ShieldPeek hanya memeriksa header respons HTTP tanpa autentikasi, metadata handshake TLS, dan record DNS (CAA, SPF, DMARC).
                </>
              ) : (
                <>
                  <strong>A high score (A or A+) does NOT mean a site is free of vulnerabilities.</strong>{" "}
                  ShieldPeek only inspects unauthenticated HTTP response headers, TLS handshake metadata, and DNS records (CAA, SPF, DMARC).
                </>
              )}
            </span>
          </li>
          <li className="flex items-start gap-2">
            <CheckCircle2 className="h-4 w-4 shrink-0 mt-0.5" style={{ color: "var(--pass)" }} aria-hidden="true" />
            <span>
              {isId
                ? "Alat ini tidak menguji logika bisnis aplikasi, celah autentikasi/otorisasi, injeksi SQL, sink DOM XSS, dependensi usang, atau pengerasan internal server."
                : "It does not test application business logic, authentication/authorization flaws, SQL injection, DOM XSS sinks, outdated dependencies, or internal server hardening."}
            </span>
          </li>
          <li className="flex items-start gap-2">
            <CheckCircle2 className="h-4 w-4 shrink-0 mt-0.5" style={{ color: "var(--pass)" }} aria-hidden="true" />
            <span>
              {isId ? (
                <>
                  Hanya port 80 dan 443 yang diperiksa, dan target yang dilindungi halaman tantangan bot/WAF ditandai <strong>Tanpa Skor</strong> alih-alih dianggap gagal secara keliru.
                </>
              ) : (
                <>
                  Only ports 80 and 443 are probed, and targets protected by bot/WAF interstitials are marked <strong>Unscored</strong> rather than falsely failed.
                </>
              )}
            </span>
          </li>
        </ul>
      </section>
    </SubpageShell>
  );
}
