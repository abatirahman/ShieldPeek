import Link from "next/link";
import { ArrowLeft, Shield } from "lucide-react";

export default function NotFound() {
  return (
    <div
      className="min-h-screen flex flex-col items-center justify-center px-4 py-12"
      style={{ backgroundColor: "var(--bg)", color: "var(--text)" }}
    >
      <div className="surface-panel max-w-md w-full rounded-2xl p-6 sm:p-8 text-center space-y-4 shadow-sm">
        <span
          className="mx-auto flex h-12 w-12 items-center justify-center rounded-2xl"
          style={{ backgroundColor: "var(--primary)", color: "#FFFFFF" }}
        >
          <Shield className="h-6 w-6" aria-hidden="true" />
        </span>

        <div className="space-y-1.5">
          <p className="text-xs font-bold uppercase tracking-wider" style={{ color: "var(--muted)" }}>
            404 · Page Not Found
          </p>
          <h1 className="text-2xl font-extrabold tracking-tight">
            We couldn&apos;t find that page.
          </h1>
          <p className="text-xs sm:text-sm" style={{ color: "var(--muted)" }}>
            The link may be outdated or the route does not exist.
          </p>
        </div>

        <Link
          href="/"
          className="btn-primary inline-flex min-h-11 items-center justify-center gap-2 rounded-xl px-5 text-sm font-bold"
        >
          <ArrowLeft className="h-4 w-4 shrink-0" aria-hidden="true" />
          Return to ShieldPeek
        </Link>
      </div>
    </div>
  );
}
