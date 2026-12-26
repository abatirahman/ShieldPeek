import type { Metadata } from "next";
import { SubpageShell } from "@/components/SubpageShell";

export const metadata: Metadata = {
  title: "Terms of Use — ShieldPeek",
  description:
    "Terms of use for running public HTTP header, TLS, and DNS security checks on ShieldPeek.",
};

export default function TermsPage() {
  return (
    <SubpageShell
      title="Terms of Use"
      subtitle="Draft terms governing responsible use of ShieldPeek's live configuration checks."
    >
      <section className="surface-panel rounded-2xl p-5 sm:p-7 space-y-4 shadow-sm text-xs sm:text-sm leading-relaxed">
        <h2 className="text-lg font-extrabold tracking-tight">1. Authorized &amp; Public Targets Only</h2>
        <p style={{ color: "var(--muted)" }}>
          You may use ShieldPeek only to inspect public domains you own or have authorization to evaluate.
          Private, loopback, link-local, and internal network targets are blocked automatically.
          Do not use automated scripts to bypass rate limits or overwhelm third-party servers.
        </p>

        <h2 className="text-lg font-extrabold tracking-tight pt-2">2. Informational Guidance — No Warranty</h2>
        <p style={{ color: "var(--muted)" }}>
          Audit scores, grades, and generated server configuration snippets are provided &ldquo;as is&rdquo; for informational purposes.
          You are responsible for testing configuration changes (especially <code className="font-code">Content-Security-Policy</code> and <code className="font-code">Strict-Transport-Security</code>) in staging or Report-Only mode before deploying to production.
        </p>

        <h2 className="text-lg font-extrabold tracking-tight pt-2">3. Not a Penetration Test</h2>
        <p style={{ color: "var(--muted)" }}>
          ShieldPeek inspects HTTP response headers, TLS certificates, and public DNS records only.
          A high score does not guarantee that an application or server is free of security vulnerabilities.
        </p>
      </section>
    </SubpageShell>
  );
}
