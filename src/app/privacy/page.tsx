import type { Metadata } from "next";
import { SubpageShell } from "@/components/SubpageShell";

export const metadata: Metadata = {
  title: "Privacy Notice — ShieldPeek",
  description:
    "Accurate disclosure of what ShieldPeek processes, rate-limit storage in Upstash Redis, and hosting access logs.",
};

export default function PrivacyPage() {
  return (
    <SubpageShell
      title="Privacy Notice"
      subtitle="An accurate account of what ShieldPeek processes, logs, and temporarily stores when you run a scan."
    >
      <section className="surface-panel rounded-2xl p-5 sm:p-7 space-y-4 shadow-sm text-xs sm:text-sm leading-relaxed">
        <h2 className="text-lg font-extrabold tracking-tight">1. No Scan History Database or User Accounts</h2>
        <p style={{ color: "var(--muted)" }}>
          ShieldPeek does not require login and does not store submitted scan reports, target header values, or audit results in a persistent database.
          No third-party advertising trackers or analytics cookies are loaded.
        </p>

        <h2 className="text-lg font-extrabold tracking-tight pt-2">2. Hosting &amp; Server Access Logs</h2>
        <p style={{ color: "var(--muted)" }}>
          When you visit a shared URL such as <code className="font-code">/?url=example.com</code> or trigger a scan via{" "}
          <code className="font-code">/api/scan</code> or <code className="font-code">/api/scan/stream</code>, standard HTTP access logs on our hosting platform (such as Vercel Edge and Node.js runtime logs) may record the request path, query parameters, timestamp, and client IP address.{" "}
          <strong>As a result, the domain in a shared URL may appear in hosting logs.</strong>
        </p>

        <h2 className="text-lg font-extrabold tracking-tight pt-2">3. Rate-Limiting Data (Upstash Redis / Vercel KV)</h2>
        <p style={{ color: "var(--muted)" }}>
          To prevent abuse and protect target servers, production API requests are rate-limited (25 requests per minute per client IP).
          ShieldPeek reads the platform-verified client IP header (<code className="font-code">x-vercel-forwarded-for</code> or configured trusted proxy header) and increments a short-lived counter key (<code className="font-code">shieldpeek:rl:&lt;ip&gt;:&lt;window&gt;</code>) in Upstash Redis / Vercel KV with a 60-second automatic expiration (<code className="font-code">PEXPIRE</code>).
        </p>

        <h2 className="text-lg font-extrabold tracking-tight pt-2">4. Outbound Requests to Target Domains</h2>
        <p style={{ color: "var(--muted)" }}>
          When you click Audit Target, ShieldPeek performs live DNS lookups, HTTP(S) GET requests, and TLS socket handshakes to the target domain you entered, using{" "}
          <code className="font-code">User-Agent: ShieldPeek-SecurityAuditor/1.0</code>.
        </p>

        <h2 className="text-lg font-extrabold tracking-tight pt-2">5. Browser Local Storage</h2>
        <p style={{ color: "var(--muted)" }}>
          Your browser stores only your selected UI language (<code className="font-code">shieldpeek_locale</code>: <code className="font-code">en</code> or <code className="font-code">id</code>) in <code className="font-code">localStorage</code>.
        </p>
      </section>
    </SubpageShell>
  );
}
