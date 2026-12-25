import dns from "node:dns/promises";
import net from "node:net";
import tls from "node:tls";
import { generateSmartFixes } from "@/lib/audit/fixes";
import { evaluateSecurityPosture } from "@/lib/audit/scoring";
import type {
  DnsRecordCheck,
  DnsSecurityResult,
  RedirectHop,
  ScanReport,
  TlsInspectionResult,
} from "@/lib/audit/types";
import { SsrfError, validateTargetUrl, type DnsLookupFn } from "@/lib/security/ssrf";

const MAX_REDIRECT_HOPS = 5;
const TOTAL_FETCH_TIMEOUT_MS = 8_000;
const TLS_HANDSHAKE_TIMEOUT_MS = 4_500;
const DNS_QUERY_TIMEOUT_MS = 3_500;
const HTTP_UPGRADE_PROBE_TIMEOUT_MS = 3_000;

export class ScanExecutionError extends Error {
  public readonly statusCode: number;

  constructor(message: string, statusCode = 502) {
    super(message);
    this.name = "ScanExecutionError";
    this.statusCode = statusCode;
  }
}

function withTimeout<T>(promise: Promise<T>, ms: number, label: string): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => {
      reject(new Error(`${label} timed out after ${ms}ms`));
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
  return (
    code === "ENODATA" ||
    code === "ENOTFOUND" ||
    code === "ENOMSG" ||
    code === "EBADNAME"
  );
}

/**
 * Extract organizational fallback domain for www/subdomains (e.g. www.github.com -> github.com)
 * so CAA, SPF, and DMARC checks follow RFC organizational domain inheritance.
 */
function getCandidateDomains(hostname: string): string[] {
  if (net.isIP(hostname) !== 0) {
    return [];
  }
  const clean = hostname.toLowerCase().replace(/\.+$/, "");
  const parts = clean.split(".");
  if (parts.length <= 2) {
    return [clean];
  }
  // Handle common two-part public suffixes like .co.id, .ac.id, .co.uk, .com.au
  const secondLevel = parts[parts.length - 2];
  const isCompoundTld =
    parts.length >= 3 &&
    ["co", "ac", "go", "or", "web", "sch", "com", "net", "org", "gov", "edu"].includes(secondLevel) &&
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
          records: formatted,
          detail: `Restricts certificate issuance via ${formatted.length} CAA record(s) (${domain}).`,
          detailId: `Membatasi penerbitan sertifikat melalui ${formatted.length} record CAA (${domain}).`,
        };
      }
    } catch (err) {
      if (!isDnsNotFoundError(err)) {
        return {
          status: "error",
          records: [],
          detail: "CAA lookup timed out or resolver returned an error.",
          detailId: "Pemeriksaan DNS CAA mengalami timeout atau kendala resolver.",
        };
      }
    }
  }

  return {
    status: "missing",
    records: [],
    detail: "No CAA record published. Any public CA can issue certificates for this domain.",
    detailId: "Record CAA belum dipublikasikan. Semua CA publik dapat menerbitkan sertifikat untuk domain ini.",
  };
}

async function checkSpfRecords(candidates: string[]): Promise<DnsRecordCheck> {
  for (const domain of candidates) {
    try {
      const txtChunks = await withTimeout(dns.resolveTxt(domain), DNS_QUERY_TIMEOUT_MS, "SPF lookup");
      const joined = txtChunks.map((chunks) => chunks.join(""));
      const spfRecords = joined.filter((line) => /^v=spf1\b/i.test(line.trim()));
      if (spfRecords.length > 0) {
        return {
          status: "present",
          records: spfRecords,
          detail: `SPF sender policy active on ${domain}.`,
          detailId: `Kebijakan pengirim email SPF aktif pada ${domain}.`,
        };
      }
    } catch (err) {
      if (!isDnsNotFoundError(err)) {
        return {
          status: "error",
          records: [],
          detail: "SPF TXT lookup timed out or resolver failed.",
          detailId: "Pemeriksaan DNS TXT untuk SPF mengalami timeout.",
        };
      }
    }
  }

  return {
    status: "missing",
    records: [],
    detail: "No TXT record starting with v=spf1 found.",
    detailId: "Tidak ditemukan record TXT dengan awalan v=spf1.",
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
          records: dmarcRecords,
          detail: `DMARC record active at ${dmarcHost} (policy: ${policy}).`,
          detailId: `Record DMARC aktif pada ${dmarcHost} (kebijakan: ${policy}).`,
        };
      }
    } catch (err) {
      if (!isDnsNotFoundError(err)) {
        return {
          status: "error",
          records: [],
          detail: "DMARC TXT lookup timed out or resolver failed.",
          detailId: "Pemeriksaan DNS TXT untuk DMARC mengalami timeout.",
        };
      }
    }
  }

  return {
    status: "missing",
    records: [],
    detail: "No _dmarc TXT record (v=DMARC1) found. Domain may be vulnerable to email spoofing.",
    detailId: "Record TXT _dmarc (v=DMARC1) tidak ditemukan. Domain berisiko dipalsukan pengirim emailnya.",
  };
}

export async function inspectDnsSecurity(hostname: string): Promise<DnsSecurityResult> {
  const candidates = getCandidateDomains(hostname);
  if (candidates.length === 0) {
    const naCheck: DnsRecordCheck = {
      status: "missing",
      records: [],
      detail: "DNS domain policies do not apply to direct IP targets.",
      detailId: "Kebijakan DNS domain tidak berlaku pada pemindaian alamat IP langsung.",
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
  redirectsHttpToHttps: boolean | null
): Promise<TlsInspectionResult> {
  return new Promise<TlsInspectionResult>((resolve) => {
    let settled = false;
    const isIpLiteral = net.isIP(hostname) !== 0;

    const finish = (result: TlsInspectionResult) => {
      if (settled) return;
      settled = true;
      resolve(result);
    };

    const socket = tls.connect({
      host: hostname,
      port: 443,
      servername: isIpLiteral ? undefined : hostname,
      rejectUnauthorized: false,
      timeout: TLS_HANDSHAKE_TIMEOUT_MS,
    });

    const hardTimer = setTimeout(() => {
      socket.destroy();
      finish({
        available: false,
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
        error: "TLS handshake timed out on port 443.",
      });
    }, TLS_HANDSHAKE_TIMEOUT_MS);

    socket.once("secureConnect", () => {
      clearTimeout(hardTimer);
      try {
        const protocol = socket.getProtocol() ?? null;
        const cipher = socket.getCipher();
        const cert = socket.getPeerCertificate(false);
        const authorized = socket.authorized;
        const authErr = socket.authorizationError
          ? String(socket.authorizationError)
          : null;

        if (!cert || Object.keys(cert).length === 0) {
          socket.end();
          finish({
            available: false,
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

        socket.end();
        finish({
          available: true,
          checkedHost: hostname,
          protocol,
          cipherName: cipher?.standardName ?? cipher?.name ?? null,
          cipherVersion: cipher?.version ?? null,
          issuer: formatCertificateParty(cert.issuer),
          subject: formatCertificateParty(cert.subject) ?? hostname,
          validFrom,
          validTo,
          daysRemaining,
          isExpired: daysRemaining !== null && daysRemaining < 0,
          isExpiringSoon: daysRemaining !== null && daysRemaining >= 0 && daysRemaining <= 30,
          sanCount: sanEntries.length,
          sanPreview: sanEntries.slice(0, 8),
          authorized,
          authorizationError: authErr,
          redirectsHttpToHttps,
          error: null,
        });
      } catch (err) {
        socket.destroy();
        finish({
          available: false,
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
          error: err instanceof Error ? err.message : "TLS inspection error.",
        });
      }
    });

    socket.once("timeout", () => {
      clearTimeout(hardTimer);
      socket.destroy();
      finish({
        available: false,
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
        error: "TLS socket timed out on port 443.",
      });
    });

    socket.once("error", (err) => {
      clearTimeout(hardTimer);
      socket.destroy();
      finish({
        available: false,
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
        error: `Port 443 unreachable or TLS refused (${err.message}).`,
      });
    });
  });
}

async function probeHttpToHttpsUpgrade(hostname: string): Promise<boolean | null> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), HTTP_UPGRADE_PROBE_TIMEOUT_MS);
  try {
    const httpUrl = `http://${net.isIPv6(hostname) ? `[${hostname}]` : hostname}/`;
    const res = await fetch(httpUrl, {
      method: "GET",
      redirect: "manual",
      signal: controller.signal,
      headers: {
        "User-Agent": "ShieldPeek-SecurityAuditor/1.0",
      },
    });
    const status = res.status;
    const loc = res.headers.get("location");
    await res.body?.cancel().catch(() => {});

    if ([301, 302, 303, 307, 308].includes(status) && loc) {
      const resolved = new URL(loc, httpUrl);
      return resolved.protocol === "https:";
    }
    return false;
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

interface ManualFetchResult {
  normalizedUrl: string;
  finalUrl: string;
  finalHostname: string;
  initialProtocol: string;
  finalProtocol: string;
  statusCode: number;
  headers: Headers;
  setCookies: string[];
  redirects: RedirectHop[];
  responseTimeMs: number;
}

const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

export async function fetchWithManualRedirects(
  rawUrl: string,
  lookupFn?: DnsLookupFn
): Promise<ManualFetchResult> {
  const initialValidated = await validateTargetUrl(rawUrl, lookupFn);
  const normalizedUrl = initialValidated.normalizedUrl;
  const initialProtocol = initialValidated.url.protocol;

  let currentUrl = initialValidated.url;
  let currentHostname = initialValidated.hostname;
  const redirects: RedirectHop[] = [];

  const controller = new AbortController();
  const startMs = performance.now();
  const timeoutId = setTimeout(() => controller.abort(), TOTAL_FETCH_TIMEOUT_MS);

  try {
    for (let hop = 0; hop <= MAX_REDIRECT_HOPS; hop++) {
      let response: Response;
      try {
        response = await fetch(currentUrl.toString(), {
          method: "GET",
          redirect: "manual",
          signal: controller.signal,
          headers: {
            "User-Agent":
              "Mozilla/5.0 (compatible; ShieldPeek/1.0; +https://shieldpeek.vercel.app)",
            Accept: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
          },
        });
      } catch (err) {
        if (controller.signal.aborted) {
          throw new ScanExecutionError(
            `Target timed out after ${TOTAL_FETCH_TIMEOUT_MS / 1000} seconds.`,
            504
          );
        }
        const detail = err instanceof Error ? err.message : "Network error";
        throw new ScanExecutionError(`Failed to connect to ${currentHostname}: ${detail}`, 502);
      }

      const status = response.status;
      const locationHeader = response.headers.get("location");
      const clonedHeaders = new Headers(response.headers);
      const setCookies =
        typeof response.headers.getSetCookie === "function"
          ? response.headers.getSetCookie()
          : [];

      // Cancel body stream right after capturing headers to prevent large payload downloads
      await response.body?.cancel().catch(() => {});

      if (REDIRECT_STATUSES.has(status) && locationHeader) {
        if (hop === MAX_REDIRECT_HOPS) {
          throw new ScanExecutionError(
            `Redirect loop or excessive redirects (exceeded max ${MAX_REDIRECT_HOPS} hops).`,
            502
          );
        }

        let nextCandidateUrl: URL;
        try {
          nextCandidateUrl = new URL(locationHeader, currentUrl);
        } catch {
          throw new ScanExecutionError(
            `Server returned a malformed redirect Location header ("${locationHeader}").`,
            502
          );
        }

        // Re-run full anti-SSRF validation on EVERY redirect hop!
        const nextValidated = await validateTargetUrl(nextCandidateUrl.toString(), lookupFn);

        redirects.push({
          url: currentUrl.toString(),
          statusCode: status,
          location: nextValidated.normalizedUrl,
        });

        currentUrl = nextValidated.url;
        currentHostname = nextValidated.hostname;
        continue;
      }

      const responseTimeMs = Math.max(1, Math.round(performance.now() - startMs));
      return {
        normalizedUrl,
        finalUrl: currentUrl.toString(),
        finalHostname: currentHostname,
        initialProtocol,
        finalProtocol: currentUrl.protocol,
        statusCode: status,
        headers: clonedHeaders,
        setCookies,
        redirects,
        responseTimeMs,
      };
    }

    throw new ScanExecutionError("Maximum redirect hops exceeded.", 502);
  } catch (err) {
    if (err instanceof SsrfError || err instanceof ScanExecutionError) {
      throw err;
    }
    throw new ScanExecutionError(
      err instanceof Error ? err.message : "Unexpected scan failure.",
      502
    );
  } finally {
    clearTimeout(timeoutId);
  }
}

/**
 * Orchestrates all 4 real security audit layers:
 * 1. HTTP Security Headers (8 core controls)
 * 2. Leakage & Set-Cookie Audit
 * 3. Node.js TLS Certificate & HTTP->HTTPS Upgrade Inspection
 * 4. Node.js DNS CAA / SPF / DMARC Security Verification
 */
export async function runFullSecurityScan(
  rawInputUrl: string,
  lookupFn?: DnsLookupFn
): Promise<ScanReport> {
  const httpResult = await fetchWithManualRedirects(rawInputUrl, lookupFn);
  const isHttps = httpResult.finalProtocol === "https:";

  // Determine HTTP -> HTTPS redirect behavior
  let redirectsHttpToHttpsPromise: Promise<boolean | null>;
  if (httpResult.initialProtocol === "http:") {
    redirectsHttpToHttpsPromise = Promise.resolve(isHttps);
  } else {
    redirectsHttpToHttpsPromise = probeHttpToHttpsUpgrade(httpResult.finalHostname);
  }

  const [redirectsHttpToHttps, dnsResult] = await Promise.all([
    redirectsHttpToHttpsPromise,
    inspectDnsSecurity(httpResult.finalHostname),
  ]);

  const tlsResult = await inspectTlsCertificate(
    httpResult.finalHostname,
    redirectsHttpToHttps
  );

  const evaluation = evaluateSecurityPosture({
    headers: httpResult.headers,
    setCookies: httpResult.setCookies,
    isHttps,
  });

  const fixes = generateSmartFixes(evaluation.headers);

  return {
    inputUrl: rawInputUrl.trim(),
    normalizedUrl: httpResult.normalizedUrl,
    finalUrl: httpResult.finalUrl,
    hostname: httpResult.finalHostname,
    statusCode: httpResult.statusCode,
    responseTimeMs: httpResult.responseTimeMs,
    scannedAt: new Date().toISOString(),
    redirects: httpResult.redirects,
    score: evaluation.score,
    grade: evaluation.grade,
    breakdown: evaluation.breakdown,
    headers: evaluation.headers,
    leaks: evaluation.leaks,
    cookies: evaluation.cookies,
    rawHeaders: evaluation.rawHeaders,
    tls: tlsResult,
    dns: dnsResult,
    fixes,
    missingOrWeakCount: evaluation.missingOrWeakCount,
  };
}
