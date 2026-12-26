"use client";

import React from "react";
import { SubpageShell } from "@/components/SubpageShell";
import { useAppLocale } from "@/lib/i18n/use-locale";

export function TermsContent() {
  const [locale] = useAppLocale();
  const isId = locale === "id";

  return (
    <SubpageShell
      title={isId ? "Ketentuan Penggunaan" : "Terms of Use"}
      subtitle={
        isId
          ? "Ketentuan penggunaan pemeriksaan konfigurasi keamanan web langsung pada ShieldPeek."
          : "Terms governing responsible use of ShieldPeek's live configuration checks."
      }
    >
      <section className="surface-panel rounded-2xl p-5 sm:p-7 space-y-4 shadow-sm text-xs sm:text-sm leading-relaxed">
        <p className="text-xs font-bold" style={{ color: "var(--muted)" }}>
          {isId ? "Terakhir diperbarui: 26 Desember 2026" : "Last updated: December 26, 2026"}
        </p>

        {isId ? (
          <>
            <h2 className="text-lg font-extrabold tracking-tight">
              1. Hanya untuk Target Publik &amp; yang Diizinkan
            </h2>
            <p style={{ color: "var(--muted)" }}>
              Anda hanya boleh menggunakan ShieldPeek untuk memeriksa domain publik yang Anda miliki atau berwenang untuk dievaluasi.
              Target jaringan privat, loopback, link-local, dan internal diblokir secara otomatis.
              Dilarang menggunakan skrip otomatis untuk melewati batas laju (rate limit) atau membebani server pihak ketiga.
            </p>

            <h2 className="text-lg font-extrabold tracking-tight pt-2">
              2. Panduan Informasi — Tanpa Jaminan
            </h2>
            <p style={{ color: "var(--muted)" }}>
              Skor audit, nilai huruf, dan potongan konfigurasi server disediakan &ldquo;sebagaimana adanya&rdquo; untuk tujuan informasi.
              Anda bertanggung jawab menguji perubahan konfigurasi (terutama <code className="font-code">Content-Security-Policy</code> dan <code className="font-code">Strict-Transport-Security</code>) di staging atau mode Report-Only sebelum menerapkannya ke produksi.
            </p>

            <h2 className="text-lg font-extrabold tracking-tight pt-2">
              3. Bukan Pengganti Uji Penetrasi
            </h2>
            <p style={{ color: "var(--muted)" }}>
              ShieldPeek hanya memeriksa header respons HTTP, sertifikat TLS, dan record DNS publik.
              Skor tinggi tidak menjamin aplikasi atau server bebas dari celah keamanan.
            </p>

            <h2 className="text-lg font-extrabold tracking-tight pt-2">
              4. Kontak Pengelola
            </h2>
            <p style={{ color: "var(--muted)" }}>
              Dikelola oleh <strong>Ikhwanul Fahmy</strong> · Email:{" "}
              <a
                href="mailto:fahmyikhwan19@gmail.com"
                className="font-semibold underline"
                style={{ color: "var(--primary)" }}
              >
                fahmyikhwan19@gmail.com
              </a>{" "}
              · GitHub:{" "}
              <a
                href="https://github.com/abatirahman/ShieldPeek"
                target="_blank"
                rel="noopener noreferrer"
                className="font-semibold underline"
                style={{ color: "var(--primary)" }}
              >
                https://github.com/abatirahman/ShieldPeek
              </a>
            </p>
          </>
        ) : (
          <>
            <h2 className="text-lg font-extrabold tracking-tight">
              1. Authorized &amp; Public Targets Only
            </h2>
            <p style={{ color: "var(--muted)" }}>
              You may use ShieldPeek only to inspect public domains you own or have authorization to evaluate.
              Private, loopback, link-local, and internal network targets are blocked automatically.
              Do not use automated scripts to bypass rate limits or overwhelm third-party servers.
            </p>

            <h2 className="text-lg font-extrabold tracking-tight pt-2">
              2. Informational Guidance — No Warranty
            </h2>
            <p style={{ color: "var(--muted)" }}>
              Audit scores, grades, and generated server configuration snippets are provided &ldquo;as is&rdquo; for informational purposes.
              You are responsible for testing configuration changes (especially <code className="font-code">Content-Security-Policy</code> and <code className="font-code">Strict-Transport-Security</code>) in staging or Report-Only mode before deploying to production.
            </p>

            <h2 className="text-lg font-extrabold tracking-tight pt-2">
              3. Not a Penetration Test
            </h2>
            <p style={{ color: "var(--muted)" }}>
              ShieldPeek inspects HTTP response headers, TLS certificates, and public DNS records only.
              A high score does not guarantee that an application or server is free of security vulnerabilities.
            </p>

            <h2 className="text-lg font-extrabold tracking-tight pt-2">
              4. Maintainer Contact
            </h2>
            <p style={{ color: "var(--muted)" }}>
              Maintained by <strong>Ikhwanul Fahmy</strong> · Email:{" "}
              <a
                href="mailto:fahmyikhwan19@gmail.com"
                className="font-semibold underline"
                style={{ color: "var(--primary)" }}
              >
                fahmyikhwan19@gmail.com
              </a>{" "}
              · GitHub:{" "}
              <a
                href="https://github.com/abatirahman/ShieldPeek"
                target="_blank"
                rel="noopener noreferrer"
                className="font-semibold underline"
                style={{ color: "var(--primary)" }}
              >
                https://github.com/abatirahman/ShieldPeek
              </a>
            </p>
          </>
        )}
      </section>
    </SubpageShell>
  );
}
