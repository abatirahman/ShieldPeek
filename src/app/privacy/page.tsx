import type { Metadata } from "next";
import { PrivacyContent } from "@/components/PrivacyContent";

export const metadata: Metadata = {
  title: "Privacy Notice — ShieldPeek",
  description:
    "Accurate disclosure of what ShieldPeek processes, HMAC-SHA256 rate-limit keys in Upstash Redis, and hosting access logs.",
};

export default function PrivacyPage() {
  return <PrivacyContent />;
}
