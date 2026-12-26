import type { Metadata } from "next";
import { TermsContent } from "@/components/TermsContent";

export const metadata: Metadata = {
  title: "Terms of Use — ShieldPeek",
  description:
    "Terms of use for running public HTTP header, TLS, and DNS security checks on ShieldPeek.",
};

export default function TermsPage() {
  return <TermsContent />;
}
