export type AuditStatus = "pass" | "warn" | "fail";

export type LetterGrade = "A+" | "A" | "B" | "C" | "D" | "F";

export type CoreHeaderKey =
  | "strict-transport-security"
  | "content-security-policy"
  | "x-frame-options"
  | "x-content-type-options"
  | "referrer-policy"
  | "permissions-policy"
  | "cross-origin-opener-policy"
  | "cross-origin-resource-policy";

export type FixStackId =
  | "nginx"
  | "apache"
  | "nextjs"
  | "vercel"
  | "laravel"
  | "express"
  | "cloudflare"
  | "caddy";

export interface HeaderAuditItem {
  key: CoreHeaderKey;
  headerName: string;
  status: AuditStatus;
  value: string | null;
  recommendedValue: string;
  score: number;
  maxScore: number;
  attackVector: string;
  summaryKey: string;
  finding: string;
  findingId: string;
}

export interface InfoLeakItem {
  headerName: string;
  value: string;
  status: "pass" | "warn" | "fail";
  hasVersion: boolean;
  deduction: number;
  description: string;
  descriptionId: string;
}

export interface CookieAuditItem {
  name: string;
  rawPreview: string;
  secure: boolean;
  httpOnly: boolean;
  sameSite: string | null;
  status: AuditStatus;
  issues: string[];
  issuesId: string[];
  deduction: number;
}

export interface RedirectHop {
  url: string;
  statusCode: number;
  location: string | null;
}

export interface TlsInspectionResult {
  available: boolean;
  checkedHost: string;
  protocol: string | null;
  cipherName: string | null;
  cipherVersion: string | null;
  issuer: string | null;
  subject: string | null;
  validFrom: string | null;
  validTo: string | null;
  daysRemaining: number | null;
  isExpired: boolean;
  isExpiringSoon: boolean;
  sanCount: number;
  sanPreview: string[];
  authorized: boolean;
  authorizationError: string | null;
  redirectsHttpToHttps: boolean | null;
  error: string | null;
}

export interface DnsRecordCheck {
  status: "present" | "missing" | "error";
  records: string[];
  detail: string;
  detailId: string;
}

export interface DnsSecurityResult {
  domain: string;
  caa: DnsRecordCheck;
  spf: DnsRecordCheck;
  dmarc: DnsRecordCheck;
}

export interface ScoreBreakdown {
  headerPoints: number;
  maxHeaderPoints: number;
  leakDeduction: number;
  cookieDeduction: number;
  tlsBonusOrPenalty: number;
  totalScore: number;
  grade: LetterGrade;
}

export interface FixSnippet {
  stack: FixStackId;
  label: string;
  filename: string;
  language: string;
  code: string;
  targetedHeaders: string[];
}

export interface RawHeaderEntry {
  name: string;
  value: string;
}

export interface ScanReport {
  inputUrl: string;
  normalizedUrl: string;
  finalUrl: string;
  hostname: string;
  statusCode: number;
  responseTimeMs: number;
  scannedAt: string;
  redirects: RedirectHop[];
  score: number;
  grade: LetterGrade;
  breakdown: ScoreBreakdown;
  headers: HeaderAuditItem[];
  leaks: InfoLeakItem[];
  cookies: CookieAuditItem[];
  rawHeaders: RawHeaderEntry[];
  tls: TlsInspectionResult;
  dns: DnsSecurityResult;
  fixes: Record<FixStackId, FixSnippet>;
  missingOrWeakCount: number;
}
