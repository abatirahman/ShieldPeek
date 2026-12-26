import dns from "node:dns/promises";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import tls from "node:tls";
import { generateSmartFixes } from "@/lib/audit/fixes";
import {
  assembleUnifiedFindings,
  auditCookies,
  auditInfoLeaks,
  buildUncheckedHeaders,
  evaluateSecurityPosture,
  normalizeHeaderInput,
} from "@/lib/audit/scoring";
import type {
  AuditStatus,
  DnsRecordCheck,
  DnsSecurityResult,
  FindingSeverity,
  HttpCheckOutcome,
  RawHeaderEntry,
  RedirectHop,
  ScanCompleteness,
  ScanReport,
  ScanStageEvent,
  TlsInspectionResult,
} from "@/lib/audit/types";
import {
  createPinnedLookup,
  SsrfError,
  validateTargetUrl,
  type DnsLookupFn,
  type DnsLookupRecord,
} from "@/lib/security/ssrf";

export const MAX_REDIRECT_HOPS = 5;
export const TOTAL_FETCH_TIMEOUT_MS = 8_000;
export const PER_HOP_SOCKET_TIMEOUT_MS = 5_000;
export const MAX_RESPONSE_HEADER_BYTES = 32 * 1024; // 32 KB hard header limit
export const MAX_BODY_SNIFF_BYTES = 16 * 1024; // 16 KB hard body read cap
const TLS_HANDSHAKE_TIMEOUT_MS = 4_500;
const DNS_QUERY_TIMEOUT_MS = 3_500;
const HTTP_UPGRADE_PROBE_TIMEOUT_MS = 3_000;

const TLS_REFERENCE_URL =
  "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html";
const TLS_REFERENCE_LABEL = "OWASP: Transport Layer Security Cheat Sheet";
const DNS_SECURITY_REFERENCE_URL = "https://developer.mozilla.org/en-US/docs/Web/Security";
const DNS_SECURITY_REFERENCE_LABEL = "MDN: Web Security";

export class ScanExecutionError extends Error {
  public readonly statusCode: number;
  public readonly code: string;

  constructor(message: string, statusCode = 502, code = "SCAN_FAILED") {
    super(message);
    this.name = "ScanExecutionError";
    this.statusCode = statusCode;
    this.code = code;
  }
}

export interface PinnedHttpRequestOptions {
  url: URL;
  hostname: string;
  validatedRecords: DnsLookupRecord[];
  timeoutMs: number;
  maxBodyBytes?: number;
  maxHeaderBytes?: number;
  signal?: AbortSignal;
}

export interface PinnedHttpResponse {
  statusCode: number;
  rawHeaders: RawHeaderEntry[];
  headerMap: Map<string, string>;
  setCookies: string[];
  location: string | null;
  bodySnippet: string;
  bytesRead: number;
  truncatedBody: boolean;
}

/**
 * Performs an HTTP(S) GET request using `node:http` / `node:https` pinned directly
 * to the pre-validated IP address(es) via a custom `lookup` callback:
 * - Preserves `Host` header and TLS `servername` (SNI).
 * - Sets `agent: false` so pooled connections are NEVER reused across targets or hops.
 * - Enforces `maxHeaderSize` (32 KB) and truncates/destroys body stream at `maxBodyBytes` (16 KB).
 */
export function requestPinnedHttp(
  opts: PinnedHttpRequestOptions
): Promise<PinnedHttpResponse> {
  const isHttps = opts.url.protocol === "https:";
  const maxBodyBytes = opts.maxBodyBytes ?? MAX_BODY_SNIFF_BYTES;
  const maxHeaderBytes = opts.maxHeaderBytes ?? MAX_RESPONSE_HEADER_BYTES;
  const pinnedLookup = createPinnedLookup(opts.hostname, opts.validatedRecords);
  const isIpLiteral = net.isIP(opts.hostname) !== 0;
  const hostHeader = isIpLiteral && net.isIPv6(opts.hostname) ? `[${opts.hostname}]` : opts.hostname;
  const requestPath = `${opts.url.pathname || "/"}${opts.url.search || ""}`;

  return new Promise<PinnedHttpResponse>((resolve, reject) => {
    let settled = false;

    const finishResolve = (val: PinnedHttpResponse) => {
      if (settled) return;
      settled = true;
      clearTimeout(hardTimer);
      opts.signal?.removeEventListener("abort", onAbort);
      resolve(val);
    };

    const finishReject = (err: Error) => {
      if (settled) return;
      settled = true;
      clearTimeout(hardTimer);
      opts.signal?.removeEventListener("abort", onAbort);
      reject(err);
    };

    let reqRef: http.ClientRequest | null = null;
    const onAbort = () => {
      reqRef?.destroy();
      finishReject(new ScanExecutionError("Scan aborted by client.", 499, "CLIENT_ABORTED"));
    };

    if (opts.signal?.aborted) {
      finishReject(new ScanExecutionError("Scan aborted by client.", 499, "CLIENT_ABORTED"));
      return;
    }
    opts.signal?.addEventListener("abort", onAbort, { once: true });

    const requestOptions: https.RequestOptions = {
      protocol: opts.url.protocol,
      hostname: opts.hostname,
      port: isHttps ? 443 : 80,
      path: requestPath,
      method: "GET",
      // Disable connection pooling completely so sockets are never shared across targets
      agent: false,
      lookup: pinnedLookup,
      maxHeaderSize: maxHeaderBytes,
      headers: {
        Host: hostHeader,
        "User-Agent": "ShieldPeek-SecurityAuditor/1.0 (+https://shieldpeek.vercel.app)",
        Accept: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
        "Accept-Encoding": "identity",
        Connection: "close",
      },
      ...(isHttps
        ? {
            servername: isIpLiteral ? undefined : opts.hostname,
            rejectUnauthorized: false,
          }
        : {}),
    };

    const transport = isHttps ? https : http;
    const req = transport.request(requestOptions, (res) => {
      const statusCode = res.statusCode ?? 0;

      // Parse rawHeaders accurately preserving original casing and multi-value Set-Cookie
      const rawHeaders: RawHeaderEntry[] = [];
      const headerMap = new Map<string, string>();
      const setCookies: string[] = [];

      for (let i = 0; i < res.rawHeaders.length; i += 2) {
        const name = res.rawHeaders[i] ?? "";
        const value = res.rawHeaders[i + 1] ?? "";
        if (!name) continue;
        rawHeaders.push({ name, value });
        const lower = name.toLowerCase();
        if (lower === "set-cookie") {
          setCookies.push(value);
        } else {
          headerMap.set(lower, headerMap.has(lower) ? `${headerMap.get(lower)}, ${value}` : value);
        }
      }

      const location = headerMap.get("location") ?? null;

      // For redirects or 0-byte body limits, immediately close stream without reading body
      if (maxBodyBytes <= 0 || [301, 302, 303, 307, 308].includes(statusCode)) {
        res.destroy();
        req.destroy();
        finishResolve({
          statusCode,
          rawHeaders,
          headerMap,
          setCookies,
          location,
          bodySnippet: "",
          bytesRead: 0,
          truncatedBody: false,
        });
        return;
      }

      const chunks: Buffer[] = [];
      let bytesRead = 0;
      let truncatedBody = false;

      const completeWithChunks = () => {
        const bodySnippet = Buffer.concat(chunks).toString("utf8");
        finishResolve({
          statusCode,
          rawHeaders,
          headerMap,
          setCookies,
          location,
          bodySnippet,
          bytesRead,
          truncatedBody,
        });
      };

      res.on("data", (chunk: Buffer | string) => {
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        const remaining = maxBodyBytes - bytesRead;
        if (remaining <= 0) {
          truncatedBody = true;
          res.destroy();
          req.destroy();
          completeWithChunks();
          return;
        }

        if (buf.length >= remaining) {
          chunks.push(buf.subarray(0, remaining));
          bytesRead += remaining;
          truncatedBody = buf.length > remaining;
          res.destroy();
          req.destroy();
          completeWithChunks();
        } else {
          chunks.push(buf);
          bytesRead += buf.length;
        }
      });

      res.once("end", completeWithChunks);
      res.once("close", completeWithChunks);
      res.once("error", () => {
        // If headers were already parsed and we received partial body, still resolve headers
        completeWithChunks();
      });
    });

    const hardTimer = setTimeout(() => {
      req.destroy();
      const timeoutErr = Object.assign(
        new ScanExecutionError(
          `HTTP request timed out after ${opts.timeoutMs}ms`,
          504,
          "ETIMEDOUT"
        ),
        { code: "ETIMEDOUT" }
      );
      finishReject(timeoutErr);
    }, opts.timeoutMs);

    req.setTimeout(opts.timeoutMs, () => {
      req.destroy();
      const timeoutErr = Object.assign(
        new ScanExecutionError(
          `Socket timed out after ${opts.timeoutMs}ms`,
          504,
          "ETIMEDOUT"
        ),
        { code: "ETIMEDOUT" }
      );
      finishReject(timeoutErr);
    });

    req.once("error", (err: NodeJS.ErrnoException) => {
      if (err instanceof SsrfError) {
        finishReject(err);
        return;
      }
      if (err.code === "HPE_HEADER_OVERFLOW") {
        finishReject(
          new ScanExecutionError(
            `Target response headers exceeded ${maxHeaderBytes} bytes limit.`,
            502,
            "HEADER_OVERFLOW"
          )
        );
        return;
      }
      if (err.code === "ETIMEDOUT") {
        finishReject(
          new ScanExecutionError(
            `Target timed out after ${opts.timeoutMs}ms.`,
            504,
            "ETIMEDOUT"
          )
        );
        return;
      }
      finishReject(
        Object.assign(
          new ScanExecutionError(
            `Connection failed (${err.code || err.message}).`,
            502,
            err.code || "ECONNFAILED"
          ),
          { code: err.code }
        )
      );
    });

    reqRef = req;
    req.end();
  });
}

function withTimeout<T>(promise: Promise<T>, ms: number, label: string): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => {
      reject(Object.assign(new Error(`${label} timed out after ${ms}ms`), { code: "ETIMEDOUT" }));
    }, ms);

    promise.then(
      (val) => {
        clearTimeout(timer);
        resolve(val);
      },
      (err) => {
        clearTimeout(timer);
        reject(err);
      }
    );
  });
}

function isDnsNotFoundError(err: unknown): boolean {
  if (!err || typeof err !== "object") return false;
  const code = (err as { code?: string }).code;
  return code === "ENODATA" || code === "ENOTFOUND" || code === "ENOMSG" || code === "EBADNAME";
}

function getCandidateDomains(hostname: string): string[] {
  if (net.isIP(hostname) !== 0) {
    return [];
  }
  const clean = hostname.toLowerCase().replace(/\.+$/, "");
  const parts = clean.split(".");
  if (parts.length <= 2) {
    return [clean];
  }
  const secondLevel = parts[parts.length - 2];
  const isCompoundTld =
    parts.length >= 3 &&
    ["co", "ac", "go", "or", "web", "sch", "com", "net", "org", "gov", "edu"].includes(
      secondLevel
    ) &&
    parts[parts.length - 1].length === 2;

  const apex = isCompoundTld ? parts.slice(-3).join(".") : parts.slice(-2).join(".");
  return apex === clean ? [clean] : [clean, apex];
}

async function checkCaaRecords(candidates: string[]): Promise<DnsRecordCheck> {
  for (const domain of candidates) {
    try {
      const records = await withTimeout(dns.resolveCaa(domain), DNS_QUERY_TIMEOUT_MS, "CAA lookup");
      if (records && records.length > 0) {
        const formatted = records.map((rec) => {
          const tag = rec.issue
            ? `issue "${rec.issue}"`
            : rec.issuewild
              ? `issuewild "${rec.issuewild}"`
              : rec.iodef
                ? `iodef "${rec.iodef}"`
                : JSON.stringify(rec);
          return `${rec.critical ?? 0} ${tag}`;
        });
        return {
          status: "present",
          severity: "info",
          records: formatted,
          rawEvidence: `${domain} CAA -> ${formatted.join(" | ")}`,
          detail: `Restricts certificate issuance via ${formatted.length} CAA record(s) (${domain}).`,
          detailId: `Membatasi penerbitan sertifikat melalui ${formatted.length} record CAA (${domain}).`,
          fix: "No change required.",
          fixId: "Tidak perlu perubahan.",
          referenceUrl: TLS_REFERENCE_URL,
          referenceLabel: TLS_REFERENCE_LABEL,
        };
      }
    } catch (err) {
      if (!isDnsNotFoundError(err)) {
        return {
          status: "unchecked",
          severity: "info",
          records: [],
          rawEvidence: `${domain} CAA -> <could not check: resolver timeout or SERVFAIL>`,
          detail: "Could not check CAA record because the DNS query timed out or returned SERVFAIL.",
          detailId: "Tidak dapat memeriksa record CAA karena kueri DNS timeout atau SERVFAIL.",
          fix: "Verify authoritative DNS server responsiveness for CAA queries.",
          fixId: "Periksa responsivitas server DNS otoritatif untuk kueri tipe CAA.",
          referenceUrl: TLS_REFERENCE_URL,
          referenceLabel: TLS_REFERENCE_LABEL,
        };
      }
    }
  }

  return {
    status: "missing",
    severity: "low",
    records: [],
    rawEvidence: `${candidates[0] ?? "domain"} CAA -> <no record>`,
    detail: "No CAA record published. Any public CA can issue certificates for this domain.",
    detailId:
      "Record CAA belum dipublikasikan. Semua CA publik dapat menerbitkan sertifikat untuk domain ini.",
    fix: 'Publish a DNS CAA record authorizing only your CA (e.g. 0 issue "letsencrypt.org").',
    fixId: 'Publikasikan record DNS CAA yang membatasi CA resmi Anda (mis. 0 issue "letsencrypt.org").',
    referenceUrl: TLS_REFERENCE_URL,
    referenceLabel: TLS_REFERENCE_LABEL,
  };
}

async function checkSpfRecords(candidates: string[]): Promise<DnsRecordCheck> {
  for (const domain of candidates) {
    try {
      const txtChunks = await withTimeout(
        dns.resolveTxt(domain),
        DNS_QUERY_TIMEOUT_MS,
        "SPF lookup"
      );
      const joined = txtChunks.map((chunks) => chunks.join(""));
      const spfRecords = joined.filter((line) => /^v=spf1\b/i.test(line.trim()));
      if (spfRecords.length > 0) {
        return {
          status: "present",
          severity: "info",
          records: spfRecords,
          rawEvidence: `${domain} TXT -> ${spfRecords.join(" | ")}`,
          detail: `SPF sender policy active on ${domain}.`,
          detailId: `Kebijakan pengirim email SPF aktif pada ${domain}.`,
          fix: "No change required.",
          fixId: "Tidak perlu perubahan.",
          referenceUrl: DNS_SECURITY_REFERENCE_URL,
          referenceLabel: DNS_SECURITY_REFERENCE_LABEL,
        };
      }
    } catch (err) {
      if (!isDnsNotFoundError(err)) {
        return {
          status: "unchecked",
          severity: "info",
          records: [],
          rawEvidence: `${domain} TXT (SPF) -> <could not check: resolver timeout or SERVFAIL>`,
          detail: "Could not check SPF TXT record due to DNS timeout or resolver failure.",
          detailId: "Tidak dapat memeriksa record TXT SPF karena timeout atau kendala resolver DNS.",
          fix: "Retry scan or verify authoritative TXT DNS resolution.",
          fixId: "Ulangi pemindaian atau periksa resolusi DNS TXT pada nameserver domain.",
          referenceUrl: DNS_SECURITY_REFERENCE_URL,
          referenceLabel: DNS_SECURITY_REFERENCE_LABEL,
        };
      }
    }
  }

  return {
    status: "missing",
    severity: "low",
    records: [],
    rawEvidence: `${candidates[0] ?? "domain"} TXT (SPF) -> <no v=spf1 record>`,
    detail: "No TXT record starting with v=spf1 found.",
    detailId: "Tidak ditemukan record TXT dengan awalan v=spf1.",
    fix: 'Publish a TXT record with your authorized senders (or "v=spf1 -all" if the domain sends no email).',
    fixId:
      'Publikasikan record TXT daftar server email resmi (atau "v=spf1 -all" jika domain tidak mengirim email).',
    referenceUrl: DNS_SECURITY_REFERENCE_URL,
    referenceLabel: DNS_SECURITY_REFERENCE_LABEL,
  };
}

async function checkDmarcRecords(candidates: string[]): Promise<DnsRecordCheck> {
  for (const domain of candidates) {
    const dmarcHost = `_dmarc.${domain}`;
    try {
      const txtChunks = await withTimeout(
        dns.resolveTxt(dmarcHost),
        DNS_QUERY_TIMEOUT_MS,
        "DMARC lookup"
      );
      const joined = txtChunks.map((chunks) => chunks.join(""));
      const dmarcRecords = joined.filter((line) => /^v=DMARC1\b/i.test(line.trim()));
      if (dmarcRecords.length > 0) {
        const policyMatch = dmarcRecords[0].match(/\bp\s*=\s*([a-zA-Z]+)/);
        const policy = policyMatch ? policyMatch[1].toLowerCase() : "configured";
        return {
          status: "present",
          severity: "info",
          records: dmarcRecords,
          rawEvidence: `${dmarcHost} TXT -> ${dmarcRecords.join(" | ")}`,
          detail: `DMARC record active at ${dmarcHost} (policy: ${policy}).`,
          detailId: `Record DMARC aktif pada ${dmarcHost} (kebijakan: ${policy}).`,
          fix:
            policy === "none"
              ? "DMARC is in monitoring mode (p=none). Move to p=quarantine or p=reject once reports are clean."
              : "No change required.",
          fixId:
            policy === "none"
              ? "DMARC masih dalam mode pantau (p=none). Tingkatkan ke p=quarantine atau p=reject setelah siap."
              : "Tidak perlu perubahan.",
          referenceUrl: DNS_SECURITY_REFERENCE_URL,
          referenceLabel: DNS_SECURITY_REFERENCE_LABEL,
        };
      }
    } catch (err) {
      if (!isDnsNotFoundError(err)) {
        return {
          status: "unchecked",
          severity: "info",
          records: [],
          rawEvidence: `${dmarcHost} TXT -> <could not check: resolver timeout or SERVFAIL>`,
          detail: "Could not check DMARC TXT record due to DNS timeout or resolver error.",
          detailId: "Tidak dapat memeriksa record TXT DMARC karena timeout atau kendala resolver DNS.",
          fix: "Retry scan or verify authoritative DNS resolution for _dmarc subdomain.",
          fixId: "Ulangi pemindaian atau periksa resolusi DNS otoritatif untuk subdomain _dmarc.",
          referenceUrl: DNS_SECURITY_REFERENCE_URL,
          referenceLabel: DNS_SECURITY_REFERENCE_LABEL,
        };
      }
    }
  }

  return {
    status: "missing",
    severity: "low",
    records: [],
    rawEvidence: `_dmarc.${candidates[0] ?? "domain"} TXT -> <no v=DMARC1 record>`,
    detail: "No _dmarc TXT record (v=DMARC1) found. Domain may be vulnerable to email spoofing.",
    detailId:
      "Record TXT _dmarc (v=DMARC1) tidak ditemukan. Domain berisiko dipalsukan pengirim emailnya.",
    fix: 'Publish a TXT record at _dmarc.<domain> (e.g. "v=DMARC1; p=quarantine; rua=mailto:dmarc@yourdomain").',
    fixId:
      'Publikasikan record TXT pada _dmarc.<domain> (mis. "v=DMARC1; p=quarantine; rua=mailto:dmarc@domainanda").',
    referenceUrl: DNS_SECURITY_REFERENCE_URL,
    referenceLabel: DNS_SECURITY_REFERENCE_LABEL,
  };
}

export async function inspectDnsSecurity(hostname: string): Promise<DnsSecurityResult> {
  const candidates = getCandidateDomains(hostname);
  if (candidates.length === 0) {
    const naCheck: DnsRecordCheck = {
      status: "present",
      severity: "info",
      records: ["N/A (IP literal target)"],
      rawEvidence: "Direct IP target — domain CAA/SPF/DMARC records not applicable",
      detail: "DNS domain policies do not apply to direct IP targets.",
      detailId: "Kebijakan DNS domain tidak berlaku pada pemindaian alamat IP langsung.",
      fix: "No change required.",
      fixId: "Tidak perlu perubahan.",
      referenceUrl: DNS_SECURITY_REFERENCE_URL,
      referenceLabel: DNS_SECURITY_REFERENCE_LABEL,
    };
    return {
      domain: hostname,
      caa: naCheck,
      spf: naCheck,
      dmarc: naCheck,
    };
  }

  const [caa, spf, dmarc] = await Promise.all([
    checkCaaRecords(candidates),
    checkSpfRecords(candidates),
    checkDmarcRecords(candidates),
  ]);

  return {
    domain: candidates[candidates.length - 1],
    caa,
    spf,
    dmarc,
  };
}

function formatCertificateParty(party: tls.Certificate | undefined): string | null {
  if (!party) return null;
  const org = Array.isArray(party.O) ? party.O[0] : party.O;
  const cn = Array.isArray(party.CN) ? party.CN[0] : party.CN;
  if (org && cn && org !== cn) {
    return `${org} (${cn})`;
  }
  return cn || org || null;
}

export async function inspectTlsCertificate(
  hostname: string,
  validatedRecords: DnsLookupRecord[],
  redirectsHttpToHttps: boolean | null,
  httpToHttpsStatus: AuditStatus | "not_applicable"
): Promise<TlsInspectionResult> {
  return new Promise<TlsInspectionResult>((resolve) => {
    let settled = false;
    const isIpLiteral = net.isIP(hostname) !== 0;
    const pinnedLookup = createPinnedLookup(hostname, validatedRecords);

    const finish = (result: TlsInspectionResult) => {
      if (settled) return;
      settled = true;
      resolve(result);
    };

    const socket = tls.connect({
      host: hostname,
      port: 443,
      servername: isIpLiteral ? undefined : hostname,
      lookup: pinnedLookup,
      rejectUnauthorized: false,
      timeout: TLS_HANDSHAKE_TIMEOUT_MS,
    });

    const buildUncheckedTls = (reason: string, reasonId: string): TlsInspectionResult => ({
      available: false,
      status: "unchecked",
      severity: "info",
      checkedHost: hostname,
      protocol: null,
      cipherName: null,
      cipherVersion: null,
      issuer: null,
      subject: null,
      validFrom: null,
      validTo: null,
      daysRemaining: null,
      isExpired: false,
      isExpiringSoon: false,
      sanCount: 0,
      sanPreview: [],
      authorized: false,
      authorizationError: null,
      redirectsHttpToHttps,
      httpToHttpsStatus,
      rawEvidence: `TLS :443 -> <could not check: ${reason}>`,
      explanation: `Could not verify TLS certificate on port 443: ${reason}`,
      explanationId: `Tidak dapat memeriksa sertifikat TLS pada port 443: ${reasonId}`,
      fix: "Verify port 443 reachability and ensure TLSv1.2+ with a valid public CA certificate is configured.",
      fixId: "Pastikan port 443 dapat dijangkau dan telah dikonfigurasi dengan TLSv1.2+ serta sertifikat CA valid.",
      referenceUrl: TLS_REFERENCE_URL,
      referenceLabel: TLS_REFERENCE_LABEL,
      error: reason,
    });

    const hardTimer = setTimeout(() => {
      socket.destroy();
      finish(
        buildUncheckedTls(
          "TLS handshake timed out on port 443.",
          "Koneksi handshake TLS pada port 443 mengalami timeout."
        )
      );
    }, TLS_HANDSHAKE_TIMEOUT_MS);

    socket.once("secureConnect", () => {
      clearTimeout(hardTimer);
      try {
        const protocol = socket.getProtocol() ?? null;
        const cipher = socket.getCipher();
        const cert = socket.getPeerCertificate(false);
        const authorized = socket.authorized;
        const authErr = socket.authorizationError ? String(socket.authorizationError) : null;

        if (!cert || Object.keys(cert).length === 0) {
          socket.destroy();
          finish({
            available: false,
            status: "fail",
            severity: "high",
            checkedHost: hostname,
            protocol,
            cipherName: cipher?.standardName ?? cipher?.name ?? null,
            cipherVersion: cipher?.version ?? null,
            issuer: null,
            subject: null,
            validFrom: null,
            validTo: null,
            daysRemaining: null,
            isExpired: false,
            isExpiringSoon: false,
            sanCount: 0,
            sanPreview: [],
            authorized,
            authorizationError: authErr,
            redirectsHttpToHttps,
            httpToHttpsStatus,
            rawEvidence: `TLS :443 -> ${protocol ?? "unknown"} (no X.509 peer certificate presented)`,
            explanation: "TLS endpoint completed handshake without presenting a valid X.509 server certificate.",
            explanationId: "Endpoint TLS menyelesaikan koneksi tanpa menyajikan sertifikat server X.509.",
            fix: "Configure a valid X.509 TLS certificate issued by a trusted public Certificate Authority.",
            fixId: "Pasang sertifikat TLS X.509 valid dari Otoritas Sertifikat (CA) publik terpercaya.",
            referenceUrl: TLS_REFERENCE_URL,
            referenceLabel: TLS_REFERENCE_LABEL,
            error: "Peer did not present an X.509 certificate.",
          });
          return;
        }

        const validFromTs = cert.valid_from ? Date.parse(cert.valid_from) : NaN;
        const validToTs = cert.valid_to ? Date.parse(cert.valid_to) : NaN;
        const validFrom = Number.isFinite(validFromTs)
          ? new Date(validFromTs).toISOString()
          : cert.valid_from || null;
        const validTo = Number.isFinite(validToTs)
          ? new Date(validToTs).toISOString()
          : cert.valid_to || null;

        const daysRemaining = Number.isFinite(validToTs)
          ? Math.floor((validToTs - Date.now()) / 86_400_000)
          : null;

        const sanEntries = cert.subjectaltname
          ? cert.subjectaltname
              .split(",")
              .map((s) => s.trim().replace(/^DNS:|^IP Address:/i, ""))
              .filter(Boolean)
          : [];

        const isExpired = daysRemaining !== null && daysRemaining < 0;
        const isExpiringSoon = daysRemaining !== null && daysRemaining >= 0 && daysRemaining <= 30;
        const isLegacyTls = protocol === "TLSv1" || protocol === "TLSv1.1" || protocol === "SSLv3";
        const cipherDisplay = cipher?.standardName ?? cipher?.name ?? null;
        const issuerDisplay = formatCertificateParty(cert.issuer);
        const subjectDisplay = formatCertificateParty(cert.subject) ?? hostname;

        let status: AuditStatus = "pass";
        let severity: FindingSeverity = "info";
        let explanation = `Negotiated ${protocol ?? "TLS"} (${cipherDisplay ?? "cipher"}) with trusted certificate (${daysRemaining ?? "?"} days remaining).`;
        let explanationId = `Berhasil negosiasi ${protocol ?? "TLS"} (${cipherDisplay ?? "cipher"}) dengan sertifikat terpercaya (${daysRemaining ?? "?"} hari tersisa).`;
        let fix = "No change required.";
        let fixId = "Tidak perlu perubahan.";

        if (isExpired || !authorized || isLegacyTls) {
          status = "fail";
          severity = "high";
          if (isExpired) {
            explanation = `TLS certificate expired ${Math.abs(daysRemaining ?? 0)} day(s) ago (${validTo ?? ""}).`;
            explanationId = `Sertifikat TLS telah kedaluwarsa ${Math.abs(daysRemaining ?? 0)} hari lalu (${validTo ?? ""}).`;
            fix = "Renew and deploy a valid X.509 certificate immediately (automate renewal via ACME / Let's Encrypt).";
            fixId = "Perbarui sertifikat TLS X.509 segera dan aktifkan perpanjangan otomatis (mis. ACME / Let's Encrypt).";
          } else if (!authorized) {
            explanation = `TLS certificate chain is untrusted (${authErr ?? "untrusted CA or hostname mismatch"}).`;
            explanationId = `Rantai sertifikat TLS tidak terpercaya (${authErr ?? "CA tidak dikenal atau nama host tidak cocok"}).`;
            fix = "Install the full intermediate CA certificate bundle and ensure Subject Alternative Names include this hostname.";
            fixId = "Pasang rantai sertifikat intermediate CA lengkap dan pastikan SAN mencakup nama domain ini.";
          } else {
            explanation = `Deprecated TLS protocol "${protocol}" negotiated. Browsers and PCI/OWASP standards require TLSv1.2 or TLSv1.3.`;
            explanationId = `Protokol TLS usang "${protocol}" terdeteksi. Standar modern mewajibkan minimal TLSv1.2 atau TLSv1.3.`;
            fix = "Disable SSLv3, TLSv1.0, and TLSv1.1; enable only TLSv1.2 and TLSv1.3.";
            fixId = "Nonaktifkan SSLv3, TLSv1.0, dan TLSv1.1; hanya izinkan TLSv1.2 dan TLSv1.3.";
          }
        } else if (isExpiringSoon) {
          status = "warn";
          severity = "medium";
          explanation = `TLS certificate expires soon (${daysRemaining} days remaining on ${validTo ?? ""}).`;
          explanationId = `Masa berlaku sertifikat TLS segera berakhir (${daysRemaining} hari tersisa hingga ${validTo ?? ""}).`;
          fix = "Verify automated certificate renewal runs before expiration.";
          fixId = "Pastikan otomatisasi perpanjangan sertifikat berjalan sebelum tanggal kedaluwarsa.";
        }

        const rawEvidence = `${protocol ?? "TLS"} / ${cipherDisplay ?? "unknown-cipher"} | Subject: ${subjectDisplay} | Issuer: ${issuerDisplay ?? "unknown"} | Expires: ${validTo ?? "N/A"} | Trusted: ${authorized}`;

        socket.destroy();
        finish({
          available: true,
          status,
          severity,
          checkedHost: hostname,
          protocol,
          cipherName: cipherDisplay,
          cipherVersion: cipher?.version ?? null,
          issuer: issuerDisplay,
          subject: subjectDisplay,
          validFrom,
          validTo,
          daysRemaining,
          isExpired,
          isExpiringSoon,
          sanCount: sanEntries.length,
          sanPreview: sanEntries.slice(0, 8),
          authorized,
          authorizationError: authErr,
          redirectsHttpToHttps,
          httpToHttpsStatus,
          rawEvidence,
          explanation,
          explanationId,
          fix,
          fixId,
          referenceUrl: TLS_REFERENCE_URL,
          referenceLabel: TLS_REFERENCE_LABEL,
          error: null,
        });
      } catch (err) {
        socket.destroy();
        finish(
          buildUncheckedTls(
            err instanceof Error ? err.message : "TLS inspection error.",
            "Terjadi kesalahan saat membaca metadata sertifikat TLS."
          )
        );
      }
    });

    socket.once("timeout", () => {
      clearTimeout(hardTimer);
      socket.destroy();
      finish(
        buildUncheckedTls(
          "TLS socket timed out on port 443.",
          "Koneksi socket TLS pada port 443 mengalami timeout."
        )
      );
    });

    socket.once("error", (err: NodeJS.ErrnoException) => {
      clearTimeout(hardTimer);
      socket.destroy();
      if (err.code === "ECONNREFUSED") {
        finish({
          available: false,
          status: "fail",
          severity: "high",
          checkedHost: hostname,
          protocol: null,
          cipherName: null,
          cipherVersion: null,
          issuer: null,
          subject: null,
          validFrom: null,
          validTo: null,
          daysRemaining: null,
          isExpired: false,
          isExpiringSoon: false,
          sanCount: 0,
          sanPreview: [],
          authorized: false,
          authorizationError: null,
          redirectsHttpToHttps,
          httpToHttpsStatus,
          rawEvidence: "TLS :443 -> ECONNREFUSED (HTTPS port 443 closed)",
          explanation: "Port 443 refused the connection; HTTPS / TLS is not enabled on this host.",
          explanationId: "Port 443 menolak koneksi; HTTPS / TLS tidak aktif pada host ini.",
          fix: "Enable HTTPS on port 443 with TLSv1.2/TLSv1.3 and a trusted CA certificate.",
          fixId: "Aktifkan layanan HTTPS pada port 443 dengan TLSv1.2/TLSv1.3 dan sertifikat CA terpercaya.",
          referenceUrl: TLS_REFERENCE_URL,
          referenceLabel: TLS_REFERENCE_LABEL,
          error: "Port 443 refused connection (HTTPS not enabled).",
        });
        return;
      }

      finish(
        buildUncheckedTls(
          `Port 443 unreachable (${err.code || err.message}).`,
          `Port 443 tidak dapat dijangkau (${err.code || err.message}).`
        )
      );
    });
  });
}

async function probeHttpToHttpsUpgrade(
  hostname: string,
  validatedRecords: DnsLookupRecord[]
): Promise<{ redirects: boolean | null; status: AuditStatus }> {
  const httpUrl = new URL(`http://${net.isIPv6(hostname) ? `[${hostname}]` : hostname}/`);
  try {
    const res = await requestPinnedHttp({
      url: httpUrl,
      hostname,
      validatedRecords,
      timeoutMs: HTTP_UPGRADE_PROBE_TIMEOUT_MS,
      maxBodyBytes: 0,
    });

    if ([301, 302, 303, 307, 308].includes(res.statusCode) && res.location) {
      const resolved = new URL(res.location, httpUrl);
      const upgrades = resolved.protocol === "https:";
      return { redirects: upgrades, status: upgrades ? "pass" : "fail" };
    }

    return { redirects: false, status: "fail" };
  } catch (err) {
    const code = (err as { code?: string })?.code;
    if (code === "ECONNREFUSED") {
      // Port 80 explicitly closed (TCP RST) — plaintext HTTP is not served
      return { redirects: null, status: "pass" };
    }
    return { redirects: null, status: "unchecked" };
  }
}

export interface ManualFetchResult {
  normalizedUrl: string;
  finalUrl: string;
  finalHostname: string;
  finalValidatedRecords: DnsLookupRecord[];
  initialProtocol: string;
  finalProtocol: string;
  statusCode: number;
  headers: Headers;
  rawHeaders: RawHeaderEntry[];
  headerMap: Map<string, string>;
  setCookies: string[];
  bodySnippet: string;
  bytesRead: number;
  redirects: RedirectHop[];
  responseTimeMs: number;
}

const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

export interface ManualFetchOptions {
  lookupFn?: DnsLookupFn;
  requestFn?: (opts: PinnedHttpRequestOptions) => Promise<PinnedHttpResponse>;
  totalTimeoutMs?: number;
  maxBodyBytes?: number;
  signal?: AbortSignal;
}

/**
 * Follows up to 5 HTTP(S) redirects manually using DNS-rebinding-proof IP-pinned requests
 * (`agent: false`, custom `lookup`) and re-validates SSRF on EVERY redirect hop.
 */
export async function fetchWithManualRedirects(
  rawUrl: string,
  lookupFnOrOptions?: DnsLookupFn | ManualFetchOptions
): Promise<ManualFetchResult> {
  const opts: ManualFetchOptions =
    typeof lookupFnOrOptions === "function"
      ? { lookupFn: lookupFnOrOptions }
      : lookupFnOrOptions ?? {};

  const lookupFn = opts.lookupFn;
  const requestFn = opts.requestFn ?? requestPinnedHttp;
  const totalTimeoutMs = opts.totalTimeoutMs ?? TOTAL_FETCH_TIMEOUT_MS;
  const maxBodyBytes = opts.maxBodyBytes ?? MAX_BODY_SNIFF_BYTES;

  const initialValidated = await validateTargetUrl(rawUrl, lookupFn);
  const normalizedUrl = initialValidated.normalizedUrl;
  const initialProtocol = initialValidated.url.protocol;

  let currentUrl = initialValidated.url;
  let currentHostname = initialValidated.hostname;
  let currentRecords = initialValidated.resolvedRecords;
  const redirects: RedirectHop[] = [];

  const startMs = performance.now();

  for (let hop = 0; hop <= MAX_REDIRECT_HOPS; hop++) {
    if (opts.signal?.aborted) {
      throw new ScanExecutionError("Scan aborted by client.", 499, "CLIENT_ABORTED");
    }
    const elapsedMs = performance.now() - startMs;
    const remainingBudgetMs = Math.floor(totalTimeoutMs - elapsedMs);
    if (remainingBudgetMs <= 100) {
      throw Object.assign(
        new ScanExecutionError(
          `Target timed out after ${totalTimeoutMs / 1000} seconds.`,
          504,
          "ETIMEDOUT"
        ),
        { code: "ETIMEDOUT" }
      );
    }

    const hopTimeoutMs = Math.min(PER_HOP_SOCKET_TIMEOUT_MS, remainingBudgetMs);
    const response = await requestFn({
      url: currentUrl,
      hostname: currentHostname,
      validatedRecords: currentRecords,
      timeoutMs: hopTimeoutMs,
      maxBodyBytes,
      signal: opts.signal,
    });

    if (REDIRECT_STATUSES.has(response.statusCode) && response.location) {
      if (hop === MAX_REDIRECT_HOPS) {
        throw new ScanExecutionError(
          `Redirect loop or excessive redirects (exceeded max ${MAX_REDIRECT_HOPS} hops).`,
          502,
          "TOO_MANY_REDIRECTS"
        );
      }

      let nextCandidateUrl: URL;
      try {
        nextCandidateUrl = new URL(response.location, currentUrl);
      } catch {
        throw new ScanExecutionError(
          `Server returned a malformed redirect Location header ("${response.location}").`,
          502,
          "INVALID_REDIRECT"
        );
      }

      // Re-run full anti-SSRF validation & DNS pinning on EVERY redirect hop!
      const nextValidated = await validateTargetUrl(nextCandidateUrl.toString(), lookupFn);

      redirects.push({
        url: currentUrl.toString(),
        statusCode: response.statusCode,
        location: nextValidated.normalizedUrl,
      });

      currentUrl = nextValidated.url;
      currentHostname = nextValidated.hostname;
      currentRecords = nextValidated.resolvedRecords;
      continue;
    }

    const responseTimeMs = Math.max(1, Math.round(performance.now() - startMs));
    const webHeaders = new Headers();
    for (const entry of response.rawHeaders) {
      try {
        webHeaders.append(entry.name, entry.value);
      } catch {
        // Ignore malformed non-token header names in Web Headers mirror while keeping rawHeaders intact
      }
    }

    return {
      normalizedUrl,
      finalUrl: currentUrl.toString(),
      finalHostname: currentHostname,
      finalValidatedRecords: currentRecords,
      initialProtocol,
      finalProtocol: currentUrl.protocol,
      statusCode: response.statusCode,
      headers: webHeaders,
      rawHeaders: response.rawHeaders,
      headerMap: response.headerMap,
      setCookies: response.setCookies,
      bodySnippet: response.bodySnippet,
      bytesRead: response.bytesRead,
      redirects,
      responseTimeMs,
    };
  }

  throw new ScanExecutionError("Maximum redirect hops exceeded.", 502, "TOO_MANY_REDIRECTS");
}

/**
 * Inspects HTTP status code, headers, and bounded body snippet to classify the response:
 * - WAF / bot challenge (`waf_blocked` -> unscored)
 * - Normal HTTP 429 rate-limit (`rate_limited` -> unscored; scanner was throttled)
 * - Normal HTTP 500–599 server/gateway errors (`server_error` -> unscored; crash/fallback response)
 * - Normal HTTP 2xx, non-redirect 3xx, and non-429 4xx including normal origin 403 & 404 (`ok` -> scored)
 */
export function detectHttpCheckOutcome(
  statusCode: number,
  headerMap: Map<string, string>,
  bodySnippet: string
): { outcome: HttpCheckOutcome; reason: string | null; reasonId: string | null } {
  const cfMitigated = headerMap.get("cf-mitigated")?.toLowerCase() ?? "";
  const vercelMitigated = headerMap.get("x-vercel-mitigated")?.toLowerCase() ?? "";
  const dataDome = headerMap.get("x-datadome")?.toLowerCase() ?? "";
  const amznWaf = headerMap.get("x-amzn-waf-action")?.toLowerCase() ?? "";
  const server = headerMap.get("server")?.toLowerCase() ?? "";

  if (cfMitigated.includes("challenge") || vercelMitigated || dataDome === "protected" || amznWaf) {
    return {
      outcome: "waf_blocked",
      reason: `Edge WAF or bot challenge intercepted the scan (HTTP ${statusCode}); origin headers could not be checked.`,
      reasonId: `WAF atau tantangan anti-bot memblokir pemindaian (HTTP ${statusCode}); header server utama tidak dapat diperiksa.`,
    };
  }

  if (statusCode === 403 || statusCode === 429 || statusCode === 503) {
    const lowerBody = bodySnippet.toLowerCase();
    const hasChallengeSignature =
      lowerBody.includes("just a moment...") ||
      lowerBody.includes("cf-browser-verification") ||
      lowerBody.includes("__cf_chl_") ||
      lowerBody.includes("attention required! | cloudflare") ||
      lowerBody.includes("enable javascript and cookies to continue") ||
      (server.includes("akamaighost") && lowerBody.includes("access denied")) ||
      (server.includes("sucuri") && lowerBody.includes("access denied")) ||
      lowerBody.includes("incapsula incident id");

    if (hasChallengeSignature) {
      return {
        outcome: "waf_blocked",
        reason: `WAF / bot protection interstitial detected (HTTP ${statusCode}); origin response headers could not be checked.`,
        reasonId: `Halaman proteksi WAF / anti-bot terdeteksi (HTTP ${statusCode}); header aplikasi asli tidak dapat diperiksa.`,
      };
    }
  }

  if (statusCode === 429) {
    return {
      outcome: "rate_limited",
      reason:
        "Target returned HTTP 429 Too Many Requests (scanner throttled); normal origin response headers could not be checked.",
      reasonId:
        "Target mengembalikan HTTP 429 Too Many Requests (pemindai dibatasi); header respons normal tidak dapat diperiksa.",
    };
  }

  if (statusCode >= 500 && statusCode <= 599) {
    return {
      outcome: "server_error",
      reason: `Target returned server/gateway error HTTP ${statusCode}; error fallback pages cannot be scored reliably.`,
      reasonId: `Target mengembalikan galat server/gateway HTTP ${statusCode}; halaman galat tidak dapat diberi skor secara akurat.`,
    };
  }

  return {
    outcome: "ok",
    reason: null,
    reasonId: null,
  };
}

export interface FullScanOptions {
  lookupFn?: DnsLookupFn;
  requestFn?: (opts: PinnedHttpRequestOptions) => Promise<PinnedHttpResponse>;
  onStage?: (event: ScanStageEvent) => void;
  signal?: AbortSignal;
}

/**
 * Orchestrates all 4 real security audit layers with DNS-pinned sockets and
 * explicit separation between failed checks and unchecked items:
 * - If main HTTP cannot be checked (timeout, connection error, WAF challenge, 502-504),
 *   returns `completeness: "unscored"`, `score: null`, `grade: null`.
 * - If main HTTP succeeds, but any secondary check (TLS, port-80 redirect probe, or DNS)
 *   could not be checked, returns `completeness: "incomplete"`, numeric HTTP `score`, and `grade: null`.
 * - Otherwise returns `completeness: "complete"`, numeric `score`, and `grade` (`A+`..`F`).
 */
export async function runFullSecurityScan(
  rawInputUrl: string,
  lookupFnOrOptions?: DnsLookupFn | FullScanOptions
): Promise<ScanReport> {
  const options: FullScanOptions =
    typeof lookupFnOrOptions === "function"
      ? { lookupFn: lookupFnOrOptions }
      : lookupFnOrOptions ?? {};

  const emitStage = (
    stage: ScanStageEvent["stage"],
    state: ScanStageEvent["state"],
    detail?: string
  ) => {
    options.onStage?.({
      stage,
      state,
      timestamp: new Date().toISOString(),
      detail,
    });
  };

  emitStage("dns_validation", "running");
  const initialValidated = await validateTargetUrl(rawInputUrl, options.lookupFn);
  emitStage("dns_validation", "done", initialValidated.hostname);

  emitStage("http_headers", "running");
  const scanStartMs = performance.now();

  let httpResult: ManualFetchResult | null = null;
  let httpOutcome: HttpCheckOutcome = "ok";
  let httpOutcomeReason: string | null = null;
  let httpOutcomeReasonId: string | null = null;

  try {
    httpResult = await fetchWithManualRedirects(rawInputUrl, {
      lookupFn: options.lookupFn,
      requestFn: options.requestFn,
      signal: options.signal,
    });

    const detected = detectHttpCheckOutcome(
      httpResult.statusCode,
      httpResult.headerMap,
      httpResult.bodySnippet
    );
    httpOutcome = detected.outcome;
    httpOutcomeReason = detected.reason;
    httpOutcomeReasonId = detected.reasonId;
    emitStage(
      "http_headers",
      httpOutcome === "ok" ? "done" : "unchecked",
      `HTTP ${httpResult.statusCode}`
    );
  } catch (err) {
    // Re-throw SSRF blocks and client aborts immediately!
    if (err instanceof SsrfError || (err instanceof ScanExecutionError && err.code === "CLIENT_ABORTED")) {
      throw err;
    }

    const code = (err as { code?: string })?.code;
    const msg = err instanceof Error ? err.message : "HTTP request failed";
    if (code === "ETIMEDOUT") {
      httpOutcome = "timeout";
      httpOutcomeReason = "Main HTTP request timed out before origin headers were received.";
      httpOutcomeReasonId =
        "Permintaan HTTP utama mengalami timeout sebelum header server diterima.";
    } else {
      httpOutcome = "unreachable";
      httpOutcomeReason = `Main HTTP response could not be checked: ${msg}`;
      httpOutcomeReasonId = `Respons HTTP utama tidak dapat diperiksa: ${msg}`;
    }
    emitStage("http_headers", "unchecked", httpOutcomeReason);
  }

  const finalHostname = httpResult?.finalHostname ?? initialValidated.hostname;
  const finalRecords = httpResult?.finalValidatedRecords ?? initialValidated.resolvedRecords;
  const finalUrl = httpResult?.finalUrl ?? initialValidated.normalizedUrl;
  const initialProtocol = httpResult?.initialProtocol ?? initialValidated.url.protocol;
  const finalProtocol = httpResult?.finalProtocol ?? initialValidated.url.protocol;
  const isHttps = finalProtocol === "https:";
  const responseTimeMs =
    httpResult?.responseTimeMs ?? Math.max(1, Math.round(performance.now() - scanStartMs));

  emitStage("tls_handshake", "running");
  emitStage("dns_records", "running");

  let upgradePromise: Promise<{ redirects: boolean | null; status: AuditStatus | "not_applicable" }>;
  if (httpResult && initialProtocol === "http:") {
    upgradePromise = Promise.resolve({
      redirects: isHttps,
      status: isHttps ? "pass" : "fail",
    });
  } else {
    upgradePromise = probeHttpToHttpsUpgrade(finalHostname, finalRecords);
  }

  const [upgradeResult, dnsResult] = await Promise.all([
    upgradePromise,
    inspectDnsSecurity(finalHostname),
  ]);

  const dnsHasUnchecked =
    dnsResult.caa.status === "unchecked" ||
    dnsResult.spf.status === "unchecked" ||
    dnsResult.dmarc.status === "unchecked";
  emitStage("dns_records", dnsHasUnchecked ? "unchecked" : "done");

  const tlsResult = await inspectTlsCertificate(
    finalHostname,
    finalRecords,
    upgradeResult.redirects,
    upgradeResult.status
  );
  emitStage("tls_handshake", tlsResult.status === "unchecked" ? "unchecked" : "done");

  const uncheckedItems: string[] = [];
  const uncheckedItemsId: string[] = [];

  if (httpOutcome !== "ok") {
    uncheckedItems.push(httpOutcomeReason ?? "Main HTTP response could not be checked.");
    uncheckedItemsId.push(httpOutcomeReasonId ?? "Respons HTTP utama tidak dapat diperiksa.");
  }
  if (tlsResult.status === "unchecked") {
    uncheckedItems.push("TLS certificate handshake on port 443 timed out or was unreachable.");
    uncheckedItemsId.push("Handshake sertifikat TLS pada port 443 mengalami timeout atau tidak terjangkau.");
  }
  if (tlsResult.httpToHttpsStatus === "unchecked") {
    uncheckedItems.push(
      "Port 80 HTTP → HTTPS redirect check timed out (provisional score: up to 10 points could still be deducted)."
    );
    uncheckedItemsId.push(
      "Pemeriksaan pengalihan HTTP → HTTPS pada port 80 mengalami timeout (skor provisional: hingga 10 poin masih dapat dikurangi)."
    );
  }
  if (dnsResult.caa.status === "unchecked") {
    uncheckedItems.push("DNS CAA record query timed out or failed.");
    uncheckedItemsId.push("Kueri record DNS CAA mengalami timeout atau gagal.");
  }
  if (dnsResult.spf.status === "unchecked") {
    uncheckedItems.push("DNS SPF TXT record query timed out or failed.");
    uncheckedItemsId.push("Kueri record DNS TXT SPF mengalami timeout atau gagal.");
  }
  if (dnsResult.dmarc.status === "unchecked") {
    uncheckedItems.push("DNS DMARC TXT record query timed out or failed.");
    uncheckedItemsId.push("Kueri record DNS TXT DMARC mengalami timeout atau gagal.");
  }

  const scannedAt = new Date().toISOString();

  // Case 1: Main HTTP could not be checked -> Unscored (score: null, grade: null)
  if (httpOutcome !== "ok" || !httpResult) {
    const reasonEn = httpOutcomeReason ?? "Main HTTP response could not be checked.";
    const reasonId = httpOutcomeReasonId ?? "Respons HTTP utama tidak dapat diperiksa.";
    const uncheckedHeaders = buildUncheckedHeaders(reasonEn, reasonId);
    const normalizedObserved = httpResult
      ? normalizeHeaderInput(httpResult.rawHeaders, httpResult.setCookies)
      : null;
    const observedRaw = normalizedObserved?.rawHeaders ?? [];
    const observedLeaks = normalizedObserved ? auditInfoLeaks(normalizedObserved.map).items : [];
    const observedCookies = normalizedObserved
      ? auditCookies(normalizedObserved.setCookies, isHttps).items
      : [];
    const fixes = generateSmartFixes(uncheckedHeaders);
    const findings = assembleUnifiedFindings({
      headers: uncheckedHeaders,
      leaks: observedLeaks,
      cookies: observedCookies,
      tls: tlsResult,
      dns: dnsResult,
    });

    emitStage("complete", "unchecked", reasonEn);

    return {
      inputUrl: rawInputUrl.trim(),
      normalizedUrl: initialValidated.normalizedUrl,
      finalUrl,
      hostname: finalHostname,
      statusCode: httpResult?.statusCode ?? null,
      responseTimeMs,
      scannedAt,
      completeness: "unscored",
      httpOutcome,
      httpOutcomeReason: reasonEn,
      httpOutcomeReasonId: reasonId,
      uncheckedItems,
      uncheckedItemsId,
      redirects: httpResult?.redirects ?? [],
      score: null,
      scoreIsProvisional: false,
      provisionalMaxDeduction: 0,
      provisionalReason: null,
      provisionalReasonId: null,
      grade: null,
      breakdown: {
        headerPoints: 0,
        maxHeaderPoints: 100,
        leakDeduction: 0,
        cookieDeduction: 0,
        tlsBonusOrPenalty: 0,
        totalScore: null,
        grade: null,
      },
      cspReportOnly: null,
      headers: uncheckedHeaders,
      leaks: observedLeaks,
      cookies: observedCookies,
      findings,
      rawHeaders: observedRaw,
      tls: tlsResult,
      dns: dnsResult,
      fixes,
      missingOrWeakCount: 0,
    };
  }

  // Case 2 & 3: Main HTTP succeeded -> evaluate headers, leaks, cookies, and port-80 plaintext exposure
  const evaluation = evaluateSecurityPosture({
    headers: httpResult.rawHeaders,
    setCookies: httpResult.setCookies,
    isHttps,
    httpToHttpsStatus: tlsResult.httpToHttpsStatus,
  });

  const completeness: ScanCompleteness =
    uncheckedItems.length > 0 ? "incomplete" : "complete";
  // When incomplete, show numeric HTTP score + "Incomplete" badge, never a letter grade!
  const finalGrade = completeness === "complete" ? evaluation.grade : null;
  const scoreIsProvisional = isHttps && tlsResult.httpToHttpsStatus === "unchecked";
  const provisionalMaxDeduction = scoreIsProvisional ? 10 : 0;
  const provisionalReason = scoreIsProvisional
    ? "Provisional score: port 80 HTTP → HTTPS redirect could not be checked; up to 10 points could still be deducted if port 80 serves plaintext HTTP without redirecting to HTTPS."
    : null;
  const provisionalReasonId = scoreIsProvisional
    ? "Skor provisional: pengalihan HTTP → HTTPS pada port 80 tidak dapat diperiksa; hingga 10 poin masih dapat dikurangi jika port 80 melayani HTTP tanpa pengalihan ke HTTPS."
    : null;

  const fixes = generateSmartFixes(evaluation.headers);
  const findings = assembleUnifiedFindings({
    headers: evaluation.headers,
    leaks: evaluation.leaks,
    cookies: evaluation.cookies,
    tls: tlsResult,
    dns: dnsResult,
  });

  emitStage("complete", completeness === "complete" ? "done" : "unchecked");

  return {
    inputUrl: rawInputUrl.trim(),
    normalizedUrl: httpResult.normalizedUrl,
    finalUrl: httpResult.finalUrl,
    hostname: httpResult.finalHostname,
    statusCode: httpResult.statusCode,
    responseTimeMs: httpResult.responseTimeMs,
    scannedAt,
    completeness,
    httpOutcome: "ok",
    httpOutcomeReason: null,
    httpOutcomeReasonId: null,
    uncheckedItems,
    uncheckedItemsId,
    redirects: httpResult.redirects,
    score: evaluation.score,
    scoreIsProvisional,
    provisionalMaxDeduction,
    provisionalReason,
    provisionalReasonId,
    grade: finalGrade,
    breakdown: {
      ...evaluation.breakdown,
      grade: finalGrade,
    },
    cspReportOnly: evaluation.cspReportOnly,
    headers: evaluation.headers,
    leaks: evaluation.leaks,
    cookies: evaluation.cookies,
    findings,
    rawHeaders: evaluation.rawHeaders,
    tls: tlsResult,
    dns: dnsResult,
    fixes,
    missingOrWeakCount: evaluation.missingOrWeakCount,
  };
}
