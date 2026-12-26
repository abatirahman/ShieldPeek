import React, { Suspense } from "react";
import { ShieldPeekDashboard } from "@/components/ShieldPeekDashboard";

export default function HomePage() {
  return (
    <Suspense
      fallback={
        <div
          className="min-h-screen flex items-center justify-center text-sm"
          style={{ backgroundColor: "var(--bg)", color: "var(--muted)" }}
        >
          Loading ShieldPeek Auditor...
        </div>
      }
    >
      <ShieldPeekDashboard />
    </Suspense>
  );
}
