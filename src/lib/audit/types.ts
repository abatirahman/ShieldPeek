export type AuditStatus = "pass" | "warn" | "fail" | "unchecked";

export type FindingSeverity = "high" | "medium" | "low" | "info";

export type ScanCompleteness = "complete" | "incomplete" | "unscored";

export type HttpCheckOutcome =
  | "ok"
  | "waf_blocked"
  | "rate_limited"
  | "server_error"
  | "timeout"
  | "unreachable";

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

export interface AuditFinding {
  id: string;
  category: "headers" | "tls" | "dns" | "cookies" | "leaks";
  title: string;
  titleId: string;
  status: AuditStatus;
  severity: FindingSeverity;
  rawEvidence: string;
  explanation: string;
  explanationId: string;
  fix: string;
  fixId: string;
  referenceUrl: string;
  referenceLabel: string;
}

export interface HeaderAuditItem {
  key: CoreHeaderKey;
  headerName: string;
  status: AuditStatus;
  severity: FindingSeverity;
  value: string | null;
  reportOnlyValue?: string | null;
  rawEvidence: string;
  recommendedValue: string;
  score: number;
  maxScore: number;
  attackVector: string;
  summaryKey: string;
  finding: string;
  findingId: string;
  fix: string;
  fixId: string;
  referenceUrl: string;
  referenceLabel: string;
}

export interface InfoLeakItem {
  headerName: string;
  value: string;
  status: "pass" | "warn" | "fail";
  severity: FindingSeverity;
  rawEvidence: string;
  hasVersion: boolean;
  deduction: number;
  description: string;
  descriptionId: string;
  fix: string;
  fixId: string;
  referenceUrl: string;
  referenceLabel: string;
}

export interface CookieAuditItem {
  name: string;
  rawPreview: string;
  rawEvidence: string;
  secure: boolean;
  httpOnly: boolean;
  sameSite: string | null;
  status: AuditStatus;
  severity: FindingSeverity;
  issues: string[];
  issuesId: string[];
  fix: string;
  fixId: string;
  referenceUrl: string;
  referenceLabel: string;
  deduction: number;
}

export interface RedirectHop {
  url: string;
  statusCode: number;
  location: string | null;
}

export interface TlsInspectionResult {
  available: boolean;
  status: AuditStatus;
  severity: FindingSeverity;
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
  httpToHttpsStatus: AuditStatus | "not_applicable";
  rawEvidence: string;
  explanation: string;
  explanationId: string;
  fix: string;
  fixId: string;
  referenceUrl: string;
  referenceLabel: string;
  error: string | null;
}

export interface DnsRecordCheck {
  status: "present" | "missing" | "unchecked";
  severity: FindingSeverity;
  records: string[];
  rawEvidence: string;
  detail: string;
  detailId: string;
  fix: string;
  fixId: string;
  referenceUrl: string;
  referenceLabel: string;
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
  totalScore: number | null;
  grade: LetterGrade | null;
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

export type ScanStageId = "dns_validation" | "http_headers" | "tls_handshake" | "dns_records" | "complete";

export interface ScanStageEvent {
  stage: ScanStageId;
  state: "running" | "done" | "unchecked";
  timestamp: string;
  detail?: string;
}

export interface ScanReport {
  inputUrl: string;
  normalizedUrl: string;
  finalUrl: string;
  hostname: string;
  statusCode: number | null;
  responseTimeMs: number;
  scannedAt: string;
  completeness: ScanCompleteness;
  httpOutcome: HttpCheckOutcome;
  httpOutcomeReason: string | null;
  httpOutcomeReasonId: string | null;
  uncheckedItems: string[];
  uncheckedItemsId: string[];
  redirects: RedirectHop[];
  score: number | null;
  scoreIsProvisional: boolean;
  provisionalMaxDeduction: number;
  provisionalReason: string | null;
  provisionalReasonId: string | null;
  grade: LetterGrade | null;
  breakdown: ScoreBreakdown;
  cspReportOnly: string | null;
  headers: HeaderAuditItem[];
  leaks: InfoLeakItem[];
  cookies: CookieAuditItem[];
  findings: AuditFinding[];
  rawHeaders: RawHeaderEntry[];
  tls: TlsInspectionResult;
  dns: DnsSecurityResult;
  fixes: Record<FixStackId, FixSnippet>;
  missingOrWeakCount: number;
}
