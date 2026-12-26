import React, { Suspense } from "react";
import type { Metadata } from "next";
import { connection } from "next/server";
import { ShieldPeekDashboard } from "@/components/ShieldPeekDashboard";

export async function generateMetadata({
  searchParams,
}: {
  searchParams: Promise<{ url?: string; compare?: string }>;
}): Promise<Metadata> {
  const params = await searchParams;
  const targetUrl = params.url?.trim();
  const compareUrl = params.compare?.trim();
  const hasSharedTarget = Boolean(targetUrl || compareUrl);

  if (hasSharedTarget) {
    const label = compareUrl ? `${targetUrl} vs ${compareUrl}` : targetUrl;
    return {
      title: `Audit: ${label} — ShieldPeek`,
      robots: {
        index: false,
        follow: false,
      },
    };
  }

  return {
    robots: {
      index: true,
      follow: true,
    },
  };
}

export default async function HomePage() {
  await connection();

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
