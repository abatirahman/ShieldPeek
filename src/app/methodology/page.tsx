import type { Metadata } from "next";
import { MethodologyContent } from "@/components/MethodologyContent";

export const metadata: Metadata = {
  title: "Scoring Methodology & Limitations — ShieldPeek",
  description:
    "Exact header weights, deduction caps, staged HSTS rollout rationale, incomplete scan rules, and security limitations of ShieldPeek.",
};

export default function MethodologyPage() {
  return <MethodologyContent />;
}
