"use client";

import React from "react";
import { SubpageShell } from "@/components/SubpageShell";
import { useAppLocale } from "@/lib/i18n/use-locale";

export function PrivacyContent() {
  const [locale] = useAppLocale();
  const isId = locale === "id";

  return (
    <SubpageShell
      title={isId ? "Pemberitahuan Privasi" : "Privacy Notice"}
      subtitle={
        isId
          ? "Penjelasan akurat mengenai data yang diproses, dicatat, dan disimpan sementara saat Anda menjalankan audit."
          : "An accurate account of what ShieldPeek processes, logs, and temporarily stores when you run a scan."
      }
    >
      <section className="surface-panel rounded-2xl p-5 sm:p-7 space-y-4 shadow-sm text-xs sm:text-sm leading-relaxed">
        <p className="text-xs font-bold" style={{ color: "var(--muted)" }}>
          {isId ? "Terakhir diperbarui: 26 Desember 2026" : "Last updated: December 26, 2026"}
        </p>

        {isId ? (
          <>
            <h2 className="text-lg font-extrabold tracking-tight">
              1. Tanpa Database Riwayat Pindai atau Akun Pengguna
            </h2>
            <p style={{ color: "var(--muted)" }}>
              ShieldPeek tidak memerlukan login dan tidak menyimpan laporan audit, nilai header target, atau hasil pemindaian ke dalam database permanen.
              Tidak ada pelacak iklan pihak ketiga atau cookie analitik yang dimuat.
            </p>

            <h2 className="text-lg font-extrabold tracking-tight pt-2">
              2. Log Akses Hosting &amp; Server
            </h2>
            <p style={{ color: "var(--muted)" }}>
              Saat Anda membuka tautan berbagi seperti <code className="font-code">/?url=example.com</code> atau menjalankan pemindaian melalui{" "}
              <code className="font-code">/api/scan</code> maupun <code className="font-code">/api/scan/stream</code>, log akses HTTP standar pada platform hosting (seperti Vercel Edge dan runtime Node.js) dapat mencatat path permintaan, parameter kueri, stempel waktu, dan alamat IP klien.{" "}
              <strong>Oleh karena itu, domain dalam tautan berbagi dapat muncul di log hosting.</strong>
            </p>

            <h2 className="text-lg font-extrabold tracking-tight pt-2">
              3. Data Rate-Limiting (Upstash Redis / Vercel KV)
            </h2>
            <p style={{ color: "var(--muted)" }}>
              Untuk mencegah penyalahgunaan dan melindungi server target, permintaan API di lingkungan produksi dibatasi (25 permintaan per menit per klien).
              ShieldPeek membaca header IP klien yang diverifikasi platform (<code className="font-code">x-vercel-forwarded-for</code> atau header proxy tepercaya yang dikonfigurasi) dan{" "}
              <strong>
                menyimpan kunci IP yang di-hash dengan HMAC-SHA256 berdurasi 60 detik
              </strong>{" "}
              (<code className="font-code">shieldpeek:rl:&lt;hmac&gt;:&lt;window&gt;</code>) di Upstash Redis / Vercel KV, bukan alamat IP mentah, dengan kedaluwarsa otomatis 60 detik (<code className="font-code">PEXPIRE</code>).
            </p>

            <h2 className="text-lg font-extrabold tracking-tight pt-2">
              4. Permintaan Keluar ke Domain Target
            </h2>
            <p style={{ color: "var(--muted)" }}>
              Saat Anda menekan tombol Audit, ShieldPeek mengirimkan kueri DNS, permintaan HTTP(S) GET, dan handshake TLS langsung ke domain target yang Anda masukkan dengan identitas{" "}
              <code className="font-code">User-Agent: ShieldPeek-SecurityAuditor/1.0</code>.
            </p>

            <h2 className="text-lg font-extrabold tracking-tight pt-2">
              5. Penyimpanan Lokal Browser
            </h2>
            <p style={{ color: "var(--muted)" }}>
              Browser Anda hanya menyimpan pilihan bahasa antarmuka (<code className="font-code">shieldpeek_locale</code>: <code className="font-code">en</code> atau <code className="font-code">id</code>) di <code className="font-code">localStorage</code>.
            </p>

            <h2 className="text-lg font-extrabold tracking-tight pt-2">
              6. Kontak Pengelola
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
              1. No Scan History Database or User Accounts
            </h2>
            <p style={{ color: "var(--muted)" }}>
              ShieldPeek does not require login and does not store submitted scan reports, target header values, or audit results in a persistent database.
              No third-party advertising trackers or analytics cookies are loaded.
            </p>

            <h2 className="text-lg font-extrabold tracking-tight pt-2">
              2. Hosting &amp; Server Access Logs
            </h2>
            <p style={{ color: "var(--muted)" }}>
              When you visit a shared URL such as <code className="font-code">/?url=example.com</code> or trigger a scan via{" "}
              <code className="font-code">/api/scan</code> or <code className="font-code">/api/scan/stream</code>, standard HTTP access logs on our hosting platform (such as Vercel Edge and Node.js runtime logs) may record the request path, query parameters, timestamp, and client IP address.{" "}
              <strong>As a result, the domain in a shared URL may appear in hosting logs.</strong>
            </p>

            <h2 className="text-lg font-extrabold tracking-tight pt-2">
              3. Rate-Limiting Data (Upstash Redis / Vercel KV)
            </h2>
            <p style={{ color: "var(--muted)" }}>
              To prevent abuse and protect target servers, production API requests are rate-limited (25 requests per minute per client).
              ShieldPeek reads the platform-verified client IP header (<code className="font-code">x-vercel-forwarded-for</code> or configured trusted proxy header) and{" "}
              <strong>
                stores a 60-second HMAC-SHA256 hashed IP key
              </strong>{" "}
              (<code className="font-code">shieldpeek:rl:&lt;hmac&gt;:&lt;window&gt;</code>) in Upstash Redis / Vercel KV rather than raw IP addresses, with automatic 60-second expiration (<code className="font-code">PEXPIRE</code>).
            </p>

            <h2 className="text-lg font-extrabold tracking-tight pt-2">
              4. Outbound Requests to Target Domains
            </h2>
            <p style={{ color: "var(--muted)" }}>
              When you click Audit Target, ShieldPeek performs live DNS lookups, HTTP(S) GET requests, and TLS socket handshakes to the target domain you entered, using{" "}
              <code className="font-code">User-Agent: ShieldPeek-SecurityAuditor/1.0</code>.
            </p>

            <h2 className="text-lg font-extrabold tracking-tight pt-2">
              5. Browser Local Storage
            </h2>
            <p style={{ color: "var(--muted)" }}>
              Your browser stores only your selected UI language (<code className="font-code">shieldpeek_locale</code>: <code className="font-code">en</code> or <code className="font-code">id</code>) in <code className="font-code">localStorage</code>.
            </p>

            <h2 className="text-lg font-extrabold tracking-tight pt-2">
              6. Maintainer Contact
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
