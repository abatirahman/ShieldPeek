import type {
  AuditFinding,
  AuditStatus,
  CookieAuditItem,
  CoreHeaderKey,
  DnsRecordCheck,
  DnsSecurityResult,
  FindingSeverity,
  HeaderAuditItem,
  InfoLeakItem,
  LetterGrade,
  RawHeaderEntry,
  ScoreBreakdown,
  TlsInspectionResult,
} from "@/lib/audit/types";

export interface ScoringInput {
  headers: Headers | RawHeaderEntry[] | Record<string, string | string[] | undefined>;
  setCookies?: string[];
  isHttps?: boolean;
  httpToHttpsStatus?: AuditStatus | "not_applicable";
}

export interface ScoringEvaluation {
  score: number;
  grade: LetterGrade;
  breakdown: ScoreBreakdown;
  cspReportOnly: string | null;
  headers: HeaderAuditItem[];
  leaks: InfoLeakItem[];
  cookies: CookieAuditItem[];
  rawHeaders: RawHeaderEntry[];
  missingOrWeakCount: number;
}

export interface HeaderControlMeta {
  name: string;
  value: string;
  maxScore: number;
  attackVector: string;
  failSeverity: FindingSeverity;
  warnSeverity: FindingSeverity;
  referenceUrl: string;
  referenceLabel: string;
  defaultFix: string;
  defaultFixId: string;
}

export const RECOMMENDED_HEADERS: Record<CoreHeaderKey, HeaderControlMeta> = {
  "content-security-policy": {
    name: "Content-Security-Policy",
    value:
      "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; font-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; upgrade-insecure-requests",
    maxScore: 22,
    attackVector: "Cross-Site Scripting (XSS) & Data Injection",
    failSeverity: "high",
    warnSeverity: "medium",
    referenceUrl:
      "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy-Report-Only",
    referenceLabel: "MDN: Content-Security-Policy & Report-Only",
    defaultFix:
      "Deploy this policy first as Content-Security-Policy-Report-Only to verify zero legitimate scripts or styles break, then switch the header name to Content-Security-Policy.",
    defaultFixId:
      "Terapkan kebijakan ini terlebih dahulu menggunakan Content-Security-Policy-Report-Only untuk memastikan skrip atau gaya sah tidak terblokir, lalu ubah menjadi Content-Security-Policy.",
  },
  "strict-transport-security": {
    name: "Strict-Transport-Security",
    value: "max-age=86400",
    maxScore: 20,
    attackVector: "SSL Stripping & Man-in-the-Middle (MITM)",
    failSeverity: "high",
    warnSeverity: "medium",
    referenceUrl:
      "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security",
    referenceLabel: "MDN: Strict-Transport-Security",
    defaultFix:
      "Start with max-age=86400 (1 day) over HTTPS to verify nothing breaks, then raise it to at least 31536000 (1 year). Treat includeSubDomains as an explicit opt-in only when all subdomains serve valid HTTPS.",
    defaultFixId:
      "Mulai dengan max-age=86400 (1 hari) melalui HTTPS untuk memastikan tidak ada kendala, lalu naikkan ke minimal 31536000 (1 tahun). Perlakukan includeSubDomains sebagai opsi opt-in hanya jika semua subdomain sudah melayani HTTPS yang valid.",
  },
  "x-frame-options": {
    name: "X-Frame-Options",
    value: "DENY",
    maxScore: 12,
    attackVector: "Clickjacking / UI Redressing",
    failSeverity: "medium",
    warnSeverity: "low",
    referenceUrl:
      "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Frame-Options",
    referenceLabel: "MDN: X-Frame-Options",
    defaultFix:
      "Set X-Frame-Options: DENY (or SAMEORIGIN if same-origin framing is needed) alongside CSP frame-ancestors.",
    defaultFixId:
      "Atur X-Frame-Options: DENY (atau SAMEORIGIN bila butuh iframe internal) bersama direktif CSP frame-ancestors.",
  },
  "x-content-type-options": {
    name: "X-Content-Type-Options",
    value: "nosniff",
    maxScore: 12,
    attackVector: "MIME-Type Confusion & Drive-By Execution",
    failSeverity: "medium",
    warnSeverity: "low",
    referenceUrl:
      "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options",
    referenceLabel: "MDN: X-Content-Type-Options",
    defaultFix: "Send X-Content-Type-Options: nosniff on all responses.",
    defaultFixId: "Kirim X-Content-Type-Options: nosniff pada seluruh respons HTTP.",
  },
  "referrer-policy": {
    name: "Referrer-Policy",
    value: "strict-origin-when-cross-origin",
    maxScore: 10,
    attackVector: "Cross-Origin URL & Token Leakage",
    failSeverity: "low",
    warnSeverity: "low",
    referenceUrl:
      "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Referrer-Policy",
    referenceLabel: "MDN: Referrer-Policy",
    defaultFix:
      "Set Referrer-Policy: strict-origin-when-cross-origin (or no-referrer for sensitive portals).",
    defaultFixId:
      "Atur Referrer-Policy: strict-origin-when-cross-origin (atau no-referrer untuk aplikasi sensitif).",
  },
  "permissions-policy": {
    name: "Permissions-Policy",
    value: "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
    maxScore: 10,
    attackVector: "Unauthorized Browser Sensor & API Abuse",
    failSeverity: "low",
    warnSeverity: "low",
    referenceUrl:
      "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Permissions-Policy",
    referenceLabel: "MDN: Permissions-Policy",
    defaultFix:
      "Disable unused browser hardware and sensor APIs explicitly via Permissions-Policy (e.g. camera=(), microphone=(), geolocation=()).",
    defaultFixId:
      "Nonaktifkan akses API perangkat keras browser yang tidak diperlukan melalui Permissions-Policy (mis. camera=(), microphone=(), geolocation=()).",
  },
  "cross-origin-opener-policy": {
    name: "Cross-Origin-Opener-Policy",
    value: "same-origin-allow-popups",
    maxScore: 7,
    attackVector: "Cross-Origin Window Hijacking & Spectre",
    failSeverity: "low",
    warnSeverity: "low",
    referenceUrl:
      "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Cross-Origin-Opener-Policy",
    referenceLabel: "MDN: Cross-Origin-Opener-Policy",
    defaultFix:
      "Set Cross-Origin-Opener-Policy: same-origin-allow-popups by default. same-origin is stricter, but it can break OAuth sign-in or payment popups that rely on window.opener.",
    defaultFixId:
      "Atur Cross-Origin-Opener-Policy: same-origin-allow-popups secara default. Nilai same-origin lebih ketat, tetapi dapat memutus popup login OAuth atau pembayaran yang membutuhkan window.opener.",
  },
  "cross-origin-resource-policy": {
    name: "Cross-Origin-Resource-Policy",
    value: "same-origin",
    maxScore: 7,
    attackVector: "Cross-Site Script Inclusion (XSSI) & Side-Channels",
    failSeverity: "low",
    warnSeverity: "low",
    referenceUrl:
      "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Cross-Origin-Resource-Policy",
    referenceLabel: "MDN: Cross-Origin-Resource-Policy",
    defaultFix:
      "Set Cross-Origin-Resource-Policy: same-origin (or same-site; use cross-origin only on public static asset CDNs).",
    defaultFixId:
      "Atur Cross-Origin-Resource-Policy: same-origin (atau same-site; gunakan cross-origin hanya pada CDN aset publik).",
  },
};

const CORE_HEADER_ORDER: CoreHeaderKey[] = [
  "strict-transport-security",
  "content-security-policy",
  "x-frame-options",
  "x-content-type-options",
  "referrer-policy",
  "permissions-policy",
  "cross-origin-opener-policy",
  "cross-origin-resource-policy",
];

export function computeLetterGrade(score: number): LetterGrade {
  if (score >= 95) return "A+";
  if (score >= 85) return "A";
  if (score >= 75) return "B";
  if (score >= 60) return "C";
  if (score >= 40) return "D";
  return "F";
}

export function normalizeHeaderInput(
  input: ScoringInput["headers"],
  explicitSetCookies?: string[]
): { map: Map<string, string>; rawHeaders: RawHeaderEntry[]; setCookies: string[] } {
  const map = new Map<string, string>();
  const rawHeaders: RawHeaderEntry[] = [];
  const extractedCookies: string[] = explicitSetCookies ? [...explicitSetCookies] : [];

  if (typeof Headers !== "undefined" && input instanceof Headers) {
    if (!explicitSetCookies && typeof input.getSetCookie === "function") {
      extractedCookies.push(...input.getSetCookie());
    }
    input.forEach((value, key) => {
      const lower = key.toLowerCase();
      if (lower === "set-cookie") {
        if (!explicitSetCookies && extractedCookies.length === 0) {
          extractedCookies.push(value);
        }
        rawHeaders.push({ name: key, value });
        return;
      }
      map.set(lower, map.has(lower) ? `${map.get(lower)}, ${value}` : value);
      rawHeaders.push({ name: key, value });
    });
  } else if (Array.isArray(input)) {
    for (const entry of input) {
      const lower = entry.name.toLowerCase();
      rawHeaders.push({ name: entry.name, value: entry.value });
      if (lower === "set-cookie") {
        if (!explicitSetCookies) {
          extractedCookies.push(entry.value);
        }
        continue;
      }
      map.set(lower, map.has(lower) ? `${map.get(lower)}, ${entry.value}` : entry.value);
    }
  } else {
    for (const [key, rawVal] of Object.entries(input)) {
      if (rawVal === undefined) continue;
      const lower = key.toLowerCase();
      if (Array.isArray(rawVal)) {
        if (lower === "set-cookie") {
          if (!explicitSetCookies) {
            extractedCookies.push(...rawVal);
          }
          for (const c of rawVal) {
            rawHeaders.push({ name: key, value: c });
          }
          continue;
        }
        const joined = rawVal.join(", ");
        map.set(lower, joined);
        rawHeaders.push({ name: key, value: joined });
      } else {
        if (lower === "set-cookie") {
          if (!explicitSetCookies) {
            extractedCookies.push(rawVal);
          }
          rawHeaders.push({ name: key, value: rawVal });
          continue;
        }
        map.set(lower, rawVal);
        rawHeaders.push({ name: key, value: rawVal });
      }
    }
  }

  return { map, rawHeaders, setCookies: extractedCookies };
}

function buildHeaderItem(
  key: CoreHeaderKey,
  params: {
    status: AuditStatus;
    severity: FindingSeverity;
    value: string | null;
    reportOnlyValue?: string | null;
    rawEvidence: string;
    score: number;
    finding: string;
    findingId: string;
    fix?: string;
    fixId?: string;
  }
): HeaderAuditItem {
  const meta = RECOMMENDED_HEADERS[key];
  return {
    key,
    headerName: meta.name,
    status: params.status,
    severity: params.severity,
    value: params.value,
    reportOnlyValue: params.reportOnlyValue ?? null,
    rawEvidence: params.rawEvidence,
    recommendedValue: meta.value,
    score: params.score,
    maxScore: meta.maxScore,
    attackVector: meta.attackVector,
    summaryKey: key,
    finding: params.finding,
    findingId: params.findingId,
    fix:
      params.fix ??
      (params.status === "pass"
        ? "No change required."
        : meta.defaultFix),
    fixId:
      params.fixId ??
      (params.status === "pass"
        ? "Tidak perlu perubahan."
        : meta.defaultFixId),
    referenceUrl: meta.referenceUrl,
    referenceLabel: meta.referenceLabel,
  };
}

/**
 * Produces an explicit `"unchecked"` header list when the main HTTP response
 * could not be verified (timeout, connection reset, or WAF challenge).
 * Unchecked headers never count as failures.
 */
export function buildUncheckedHeaders(reason: string, reasonId: string): HeaderAuditItem[] {
  return CORE_HEADER_ORDER.map((key) =>
    buildHeaderItem(key, {
      status: "unchecked",
      severity: "info",
      value: null,
      rawEvidence: `Could not check (${reason})`,
      score: 0,
      finding: `Could not verify ${RECOMMENDED_HEADERS[key].name}: ${reason}`,
      findingId: `Tidak dapat memeriksa ${RECOMMENDED_HEADERS[key].name}: ${reasonId}`,
      fix: "Re-run the audit from an allowlisted network or inspect origin response headers directly.",
      fixId: "Jalankan ulang audit dari jaringan yang diizinkan atau periksa header server origin secara langsung.",
    })
  );
}

function parseCspDirectives(csp: string): Map<string, string[]> {
  const directives = new Map<string, string[]>();
  for (const chunk of csp.split(";")) {
    const trimmed = chunk.trim();
    if (!trimmed) continue;
    const parts = trimmed.split(/\s+/);
    const name = parts[0].toLowerCase();
    const values = parts.slice(1).map((v) => v.toLowerCase());
    if (!directives.has(name)) {
      directives.set(name, values);
    }
  }
  return directives;
}

function evaluateHsts(value: string | null, isHttps: boolean): HeaderAuditItem {
  const meta = RECOMMENDED_HEADERS["strict-transport-security"];
  if (!value) {
    return buildHeaderItem("strict-transport-security", {
      status: "fail",
      severity: meta.failSeverity,
      value: null,
      rawEvidence: "Strict-Transport-Security: <missing>",
      score: 0,
      finding:
        "Missing HSTS header. Initial HTTP connections remain vulnerable to SSL-stripping MITM attacks.",
      findingId:
        "Header HSTS tidak ditemukan. Koneksi HTTP awal rentan terhadap serangan SSL-stripping MITM.",
    });
  }

  const rawEvidence = `Strict-Transport-Security: ${value}`;

  if (!isHttps) {
    return buildHeaderItem("strict-transport-security", {
      status: "warn",
      severity: meta.warnSeverity,
      value,
      rawEvidence: `${rawEvidence} (received over plaintext HTTP)`,
      score: 5,
      finding:
        "HSTS header sent over plain HTTP. Browsers ignore HSTS directives unless delivered over HTTPS.",
      findingId:
        "Header HSTS dikirim melalui HTTP biasa. Browser mengabaikan HSTS kecuali dikirim lewat HTTPS.",
      fix: "Redirect HTTP to HTTPS first, then serve Strict-Transport-Security on HTTPS responses.",
      fixId: "Alihkan HTTP ke HTTPS terlebih dahulu, lalu kirim Strict-Transport-Security pada respons HTTPS.",
    });
  }

  const maxAgeMatch = value.match(/max-age\s*=\s*"?(\d+)"?/i);
  if (!maxAgeMatch) {
    return buildHeaderItem("strict-transport-security", {
      status: "fail",
      severity: meta.failSeverity,
      value,
      rawEvidence,
      score: 0,
      finding: "Invalid HSTS header: missing required max-age directive.",
      findingId: "Header HSTS tidak valid: direktif max-age tidak ditemukan.",
    });
  }

  const maxAge = Number(maxAgeMatch[1]);
  if (maxAge <= 0) {
    return buildHeaderItem("strict-transport-security", {
      status: "fail",
      severity: meta.failSeverity,
      value,
      rawEvidence,
      score: 0,
      finding: "HSTS max-age is set to 0, which immediately revokes HSTS protection in browsers.",
      findingId: "HSTS max-age bernilai 0 yang justru menonaktifkan perlindungan HSTS di browser.",
    });
  }

  if (maxAge < 15_552_000) {
    return buildHeaderItem("strict-transport-security", {
      status: "warn",
      severity: meta.warnSeverity,
      value,
      rawEvidence,
      score: 10,
      finding: `HSTS max-age (${maxAge}s) is shorter than 6 months (15552000s). Increase to at least 1 year.`,
      findingId: `Nilai HSTS max-age (${maxAge} detik) kurang dari 6 bulan. Tingkatkan minimal menjadi 1 tahun.`,
    });
  }

  const hasSubdomains = /includesubdomains/i.test(value);
  const hasPreload = /preload/i.test(value);
  const extras = [hasSubdomains ? "includeSubDomains" : null, hasPreload ? "preload" : null]
    .filter(Boolean)
    .join(" + ");

  return buildHeaderItem("strict-transport-security", {
    status: "pass",
    severity: "info",
    value,
    rawEvidence,
    score: meta.maxScore,
    finding: `Strong HSTS policy enforced (max-age=${maxAge}s${extras ? `, ${extras}` : ""}).`,
    findingId: `Kebijakan HSTS kuat telah aktif (max-age=${maxAge} detik${extras ? `, ${extras}` : ""}).`,
  });
}

function evaluateCsp(
  value: string | null,
  reportOnlyValue: string | null
): { item: HeaderAuditItem; hasFrameAncestors: boolean } {
  const meta = RECOMMENDED_HEADERS["content-security-policy"];

  if (!value || !value.trim()) {
    const hasReportOnly = Boolean(reportOnlyValue && reportOnlyValue.trim());
    const rawEvidence = hasReportOnly
      ? `Content-Security-Policy: <missing> | Content-Security-Policy-Report-Only: ${reportOnlyValue}`
      : "Content-Security-Policy: <missing>";

    const finding = hasReportOnly
      ? "Enforced Content-Security-Policy is missing, though Content-Security-Policy-Report-Only is active (monitoring only, does not block XSS yet)."
      : "Missing Content-Security-Policy header. No browser-level defense against XSS or script injection.";

    const findingId = hasReportOnly
      ? "Header Content-Security-Policy penegakan belum ada, namun Content-Security-Policy-Report-Only terdeteksi aktif (hanya memantau, belum memblokir XSS)."
      : "Header Content-Security-Policy tidak ditemukan. Tidak ada perlindungan lapisan browser terhadap XSS.";

    const fix = hasReportOnly
      ? "Review violation reports from your existing Content-Security-Policy-Report-Only header, then promote the verified policy to an enforced Content-Security-Policy header."
      : "Start by rolling out Content-Security-Policy-Report-Only with a reporting endpoint to catch false positives without breaking your site, then promote it to an enforced Content-Security-Policy header.";

    const fixId = hasReportOnly
      ? "Tinjau laporan pelanggaran dari header Content-Security-Policy-Report-Only Anda saat ini, lalu promosikan menjadi header Content-Security-Policy aktif."
      : "Mulai dengan menerapkan Content-Security-Policy-Report-Only terlebih dahulu agar tidak merusak fungsi situs, lalu ubah menjadi Content-Security-Policy setelah bebas pelanggaran.";

    return {
      hasFrameAncestors: false,
      item: buildHeaderItem("content-security-policy", {
        status: "fail",
        severity: meta.failSeverity,
        value: null,
        reportOnlyValue,
        rawEvidence,
        score: 0,
        finding,
        findingId,
        fix,
        fixId,
      }),
    };
  }

  const rawEvidence = reportOnlyValue
    ? `Content-Security-Policy: ${value} | Content-Security-Policy-Report-Only: ${reportOnlyValue}`
    : `Content-Security-Policy: ${value}`;

  const directives = parseCspDirectives(value);
  const frameAncestors = directives.get("frame-ancestors");
  const hasFrameAncestors = Boolean(
    frameAncestors && frameAncestors.length > 0 && !frameAncestors.includes("*")
  );

  const scriptPolicy = directives.get("script-src") ?? directives.get("default-src");
  if (!scriptPolicy) {
    return {
      hasFrameAncestors,
      item: buildHeaderItem("content-security-policy", {
        status: "warn",
        severity: meta.warnSeverity,
        value,
        reportOnlyValue,
        rawEvidence,
        score: 12,
        finding:
          "CSP is present but defines neither script-src nor default-src, leaving script origins unrestricted.",
        findingId:
          "CSP tersedia namun tidak mendefinisikan script-src maupun default-src sehingga asal skrip tidak dibatasi.",
        fix: "Test stricter default-src 'self' and script-src nonces/hashes using Content-Security-Policy-Report-Only first, then update your enforced Content-Security-Policy.",
        fixId:
          "Uji penambahan default-src 'self' dan script-src berbasis nonce/hash menggunakan Content-Security-Policy-Report-Only terlebih dahulu sebelum memperbarui CSP aktif.",
      }),
    };
  }

  const hasUnsafeEval = scriptPolicy.includes("'unsafe-eval'");
  const hasWildcardScript =
    scriptPolicy.includes("*") || scriptPolicy.includes("http:") || scriptPolicy.includes("data:");
  const hasUnsafeInline = scriptPolicy.includes("'unsafe-inline'");
  const hasModernInlineOverride = scriptPolicy.some(
    (tok) =>
      tok === "'strict-dynamic'" ||
      tok.startsWith("'nonce-") ||
      tok.startsWith("'sha256-") ||
      tok.startsWith("'sha384-") ||
      tok.startsWith("'sha512-")
  );

  if (hasUnsafeEval || hasWildcardScript || (hasUnsafeInline && !hasModernInlineOverride)) {
    const reasons: string[] = [];
    if (hasUnsafeInline && !hasModernInlineOverride) reasons.push("'unsafe-inline'");
    if (hasUnsafeEval) reasons.push("'unsafe-eval'");
    if (hasWildcardScript) reasons.push("broad wildcard/data: source");

    return {
      hasFrameAncestors,
      item: buildHeaderItem("content-security-policy", {
        status: "warn",
        severity: meta.warnSeverity,
        value,
        reportOnlyValue,
        rawEvidence,
        score: 12,
        finding: `CSP is active but weakened by ${reasons.join(" and ")} in script execution policy.`,
        findingId: `CSP aktif namun diperlemah oleh penggunaan ${reasons.join(" dan ")} pada kebijakan eksekusi skrip.`,
        fix: "Stage a nonce- or hash-based script-src without 'unsafe-inline'/'unsafe-eval' in Content-Security-Policy-Report-Only first, then enforce it in Content-Security-Policy.",
        fixId:
          "Uji kebijakan script-src berbasis nonce/hash tanpa 'unsafe-inline'/'unsafe-eval' melalui Content-Security-Policy-Report-Only terlebih dahulu, lalu terapkan pada Content-Security-Policy.",
      }),
    };
  }

  return {
    hasFrameAncestors,
    item: buildHeaderItem("content-security-policy", {
      status: "pass",
      severity: "info",
      value,
      reportOnlyValue,
      rawEvidence,
      score: meta.maxScore,
      finding: "Strict Content-Security-Policy enforced without unsafe script directives.",
      findingId: "Content-Security-Policy ketat telah aktif tanpa direktif skrip berbahaya.",
    }),
  };
}

function evaluateXfo(value: string | null, cspHasFrameAncestors: boolean): HeaderAuditItem {
  const meta = RECOMMENDED_HEADERS["x-frame-options"];
  if (!value) {
    if (cspHasFrameAncestors) {
      return buildHeaderItem("x-frame-options", {
        status: "warn",
        severity: meta.warnSeverity,
        value: null,
        rawEvidence: "X-Frame-Options: <missing> (CSP frame-ancestors present)",
        score: 8,
        finding:
          "X-Frame-Options not set, though CSP frame-ancestors protects modern browsers. Add DENY for defense-in-depth.",
        findingId:
          "X-Frame-Options belum diatur, meski CSP frame-ancestors melindungi browser modern. Tambahkan DENY untuk pertahanan berlapis.",
      });
    }

    return buildHeaderItem("x-frame-options", {
      status: "fail",
      severity: meta.failSeverity,
      value: null,
      rawEvidence: "X-Frame-Options: <missing>",
      score: 0,
      finding:
        "Missing X-Frame-Options (and no CSP frame-ancestors). Page can be framed for Clickjacking attacks.",
      findingId:
        "X-Frame-Options tidak ditemukan (dan tanpa CSP frame-ancestors). Halaman rentan disematkan untuk serangan Clickjacking.",
    });
  }

  const rawEvidence = `X-Frame-Options: ${value}`;
  const normalized = value.trim().toUpperCase();
  if (normalized === "DENY" || normalized === "SAMEORIGIN") {
    return buildHeaderItem("x-frame-options", {
      status: "pass",
      severity: "info",
      value,
      rawEvidence,
      score: meta.maxScore,
      finding: `Clickjacking protection active via X-Frame-Options: ${normalized}.`,
      findingId: `Perlindungan anti-Clickjacking aktif melalui X-Frame-Options: ${normalized}.`,
    });
  }

  return buildHeaderItem("x-frame-options", {
    status: "fail",
    severity: meta.failSeverity,
    value,
    rawEvidence,
    score: 0,
    finding: `Deprecated or unrecognized X-Frame-Options value "${value}". Use DENY or SAMEORIGIN.`,
    findingId: `Nilai X-Frame-Options "${value}" sudah usang atau tidak dikenali. Gunakan DENY atau SAMEORIGIN.`,
  });
}

function evaluateXcto(value: string | null): HeaderAuditItem {
  const meta = RECOMMENDED_HEADERS["x-content-type-options"];
  if (!value) {
    return buildHeaderItem("x-content-type-options", {
      status: "fail",
      severity: meta.failSeverity,
      value: null,
      rawEvidence: "X-Content-Type-Options: <missing>",
      score: 0,
      finding:
        "Missing X-Content-Type-Options: nosniff. Browsers may MIME-sniff responses into executable scripts.",
      findingId:
        "X-Content-Type-Options: nosniff tidak ditemukan. Browser dapat menebak ulang MIME respons menjadi skrip aktif.",
    });
  }

  const rawEvidence = `X-Content-Type-Options: ${value}`;
  const tokens = value.split(",").map((v) => v.trim().toLowerCase());
  if (tokens.includes("nosniff")) {
    return buildHeaderItem("x-content-type-options", {
      status: "pass",
      severity: "info",
      value,
      rawEvidence,
      score: meta.maxScore,
      finding: "MIME-type sniffing strictly disabled via nosniff.",
      findingId: "MIME-type sniffing telah dinonaktifkan secara ketat dengan nosniff.",
    });
  }

  return buildHeaderItem("x-content-type-options", {
    status: "fail",
    severity: meta.failSeverity,
    value,
    rawEvidence,
    score: 0,
    finding: `Invalid X-Content-Type-Options value "${value}". Expected "nosniff".`,
    findingId: `Nilai X-Content-Type-Options "${value}" tidak valid. Seharusnya "nosniff".`,
  });
}

const STRONG_REFERRER_POLICIES = new Set([
  "no-referrer",
  "same-origin",
  "strict-origin",
  "strict-origin-when-cross-origin",
]);

const PARTIAL_REFERRER_POLICIES = new Set([
  "origin",
  "origin-when-cross-origin",
  "no-referrer-when-downgrade",
]);

function evaluateReferrerPolicy(value: string | null): HeaderAuditItem {
  const meta = RECOMMENDED_HEADERS["referrer-policy"];
  if (!value) {
    return buildHeaderItem("referrer-policy", {
      status: "fail",
      severity: meta.failSeverity,
      value: null,
      rawEvidence: "Referrer-Policy: <missing>",
      score: 0,
      finding:
        "Missing Referrer-Policy header. Explicit policy recommended to prevent cross-origin URL path leaks.",
      findingId:
        "Header Referrer-Policy tidak diatur. Kebijakan eksplisit disarankan untuk mencegah kebocoran path URL.",
    });
  }

  const rawEvidence = `Referrer-Policy: ${value}`;
  const tokens = value
    .split(",")
    .map((t) => t.trim().toLowerCase())
    .filter(Boolean);
  const effective = tokens[tokens.length - 1] ?? "";

  if (STRONG_REFERRER_POLICIES.has(effective)) {
    return buildHeaderItem("referrer-policy", {
      status: "pass",
      severity: "info",
      value,
      rawEvidence,
      score: meta.maxScore,
      finding: `Strong Referrer-Policy configured (${effective}). Cross-origin path & query tokens are stripped.`,
      findingId: `Referrer-Policy aman telah diterapkan (${effective}). Path dan token URL lintas-origin terlindungi.`,
    });
  }

  if (PARTIAL_REFERRER_POLICIES.has(effective)) {
    return buildHeaderItem("referrer-policy", {
      status: "warn",
      severity: meta.warnSeverity,
      value,
      rawEvidence,
      score: 5,
      finding: `Referrer-Policy "${effective}" may leak URLs during HTTPS→HTTPS navigation. Prefer strict-origin-when-cross-origin.`,
      findingId: `Referrer-Policy "${effective}" masih dapat membocorkan URL antar HTTPS. Gunakan strict-origin-when-cross-origin.`,
    });
  }

  return buildHeaderItem("referrer-policy", {
    status: "fail",
    severity: "medium",
    value,
    rawEvidence,
    score: 0,
    finding: `Unsafe or unrecognized Referrer-Policy "${value}". Full URLs including tokens may leak to third parties.`,
    findingId: `Referrer-Policy "${value}" tidak aman atau tidak valid. URL lengkap beserta token berisiko bocor ke pihak ketiga.`,
  });
}

function evaluatePermissionsPolicy(
  value: string | null,
  legacyFeaturePolicy: string | null
): HeaderAuditItem {
  const meta = RECOMMENDED_HEADERS["permissions-policy"];
  if (!value) {
    if (legacyFeaturePolicy) {
      return buildHeaderItem("permissions-policy", {
        status: "warn",
        severity: meta.warnSeverity,
        value: null,
        rawEvidence: `Permissions-Policy: <missing> | Feature-Policy: ${legacyFeaturePolicy}`,
        score: 4,
        finding: "Deprecated Feature-Policy detected without modern Permissions-Policy syntax.",
        findingId:
          "Hanya ditemukan header usang Feature-Policy tanpa sintaks Permissions-Policy modern.",
      });
    }

    return buildHeaderItem("permissions-policy", {
      status: "fail",
      severity: meta.failSeverity,
      value: null,
      rawEvidence: "Permissions-Policy: <missing>",
      score: 0,
      finding:
        "Missing Permissions-Policy header. Browser hardware APIs (camera, mic, geolocation) are not explicitly locked down.",
      findingId:
        "Header Permissions-Policy tidak ditemukan. Akses API sensor browser (kamera, mikrofon, lokasi) belum dikunci.",
    });
  }

  const rawEvidence = `Permissions-Policy: ${value}`;
  const directives = value
    .split(",")
    .map((d) => d.trim())
    .filter(Boolean);
  const allWildcard = directives.length > 0 && directives.every((d) => /=\s*\*/.test(d));

  if (allWildcard) {
    return buildHeaderItem("permissions-policy", {
      status: "warn",
      severity: meta.warnSeverity,
      value,
      rawEvidence,
      score: 4,
      finding:
        "Permissions-Policy grants wildcard (*) access across directives. Restrict unused features with =().",
      findingId:
        "Permissions-Policy mengizinkan akses wildcard (*). Batasi fitur yang tidak digunakan dengan =().",
    });
  }

  return buildHeaderItem("permissions-policy", {
    status: "pass",
    severity: "info",
    value,
    rawEvidence,
    score: meta.maxScore,
    finding: `Permissions-Policy restricts ${directives.length} browser feature directive(s).`,
    findingId: `Permissions-Policy membatasi ${directives.length} direktif fitur sensitif browser.`,
  });
}

function evaluateCoop(value: string | null): HeaderAuditItem {
  const meta = RECOMMENDED_HEADERS["cross-origin-opener-policy"];
  if (!value) {
    return buildHeaderItem("cross-origin-opener-policy", {
      status: "fail",
      severity: meta.failSeverity,
      value: null,
      rawEvidence: "Cross-Origin-Opener-Policy: <missing>",
      score: 0,
      finding:
        "Missing Cross-Origin-Opener-Policy. Browsing context shares window references with cross-origin tabs.",
      findingId:
        "Cross-Origin-Opener-Policy tidak diatur. Konteks jendela tidak terisolasi dari tab lintas-origin.",
    });
  }

  const rawEvidence = `Cross-Origin-Opener-Policy: ${value}`;
  const primary = value.split(";")[0].trim().toLowerCase();
  if (
    primary === "same-origin" ||
    primary === "same-origin-allow-popups" ||
    primary === "noopener-allow-popups"
  ) {
    return buildHeaderItem("cross-origin-opener-policy", {
      status: "pass",
      severity: "info",
      value,
      rawEvidence,
      score: meta.maxScore,
      finding: `Cross-origin window isolation active (${primary}).`,
      findingId: `Isolasi jendela lintas-origin aktif (${primary}).`,
    });
  }

  if (primary === "unsafe-none") {
    return buildHeaderItem("cross-origin-opener-policy", {
      status: "warn",
      severity: meta.warnSeverity,
      value,
      rawEvidence,
      score: 2,
      finding:
        "COOP is explicitly set to unsafe-none, disabling cross-origin browsing context isolation.",
      findingId: "COOP diatur ke unsafe-none sehingga menonaktifkan isolasi jendela lintas-origin.",
    });
  }

  return buildHeaderItem("cross-origin-opener-policy", {
    status: "fail",
    severity: meta.failSeverity,
    value,
    rawEvidence,
    score: 0,
    finding: `Unrecognized Cross-Origin-Opener-Policy "${value}". Expected same-origin.`,
    findingId: `Nilai Cross-Origin-Opener-Policy "${value}" tidak dikenali. Gunakan same-origin.`,
  });
}

function evaluateCorp(value: string | null): HeaderAuditItem {
  const meta = RECOMMENDED_HEADERS["cross-origin-resource-policy"];
  if (!value) {
    return buildHeaderItem("cross-origin-resource-policy", {
      status: "fail",
      severity: meta.failSeverity,
      value: null,
      rawEvidence: "Cross-Origin-Resource-Policy: <missing>",
      score: 0,
      finding:
        "Missing Cross-Origin-Resource-Policy. Responses can be embedded cross-origin via <img> or <script>.",
      findingId:
        "Cross-Origin-Resource-Policy tidak ditemukan. Respons dapat dimuat lintas-origin lewat <img> atau <script>.",
    });
  }

  const rawEvidence = `Cross-Origin-Resource-Policy: ${value}`;
  const primary = value.split(";")[0].trim().toLowerCase();
  if (primary === "same-origin" || primary === "same-site") {
    return buildHeaderItem("cross-origin-resource-policy", {
      status: "pass",
      severity: "info",
      value,
      rawEvidence,
      score: meta.maxScore,
      finding: `Cross-origin resource loading restricted to ${primary}.`,
      findingId: `Pemuatan sumber daya lintas-origin dibatasi ketat pada ${primary}.`,
    });
  }

  if (primary === "cross-origin") {
    return buildHeaderItem("cross-origin-resource-policy", {
      status: "warn",
      severity: meta.warnSeverity,
      value,
      rawEvidence,
      score: 4,
      finding:
        "CORP is set to cross-origin. Ensure this endpoint does not serve authenticated user data.",
      findingId:
        "CORP diatur ke cross-origin. Pastikan endpoint ini tidak menyajikan data pengguna terautentikasi.",
    });
  }

  return buildHeaderItem("cross-origin-resource-policy", {
    status: "fail",
    severity: meta.failSeverity,
    value,
    rawEvidence,
    score: 0,
    finding: `Invalid Cross-Origin-Resource-Policy "${value}". Use same-origin or same-site.`,
    findingId: `Nilai Cross-Origin-Resource-Policy "${value}" tidak valid. Gunakan same-origin atau same-site.`,
  });
}

const LEAK_HEADER_DEFS: Array<{ lower: string; display: string; alwaysFlag: boolean }> = [
  { lower: "server", display: "Server", alwaysFlag: false },
  { lower: "x-powered-by", display: "X-Powered-By", alwaysFlag: true },
  { lower: "x-aspnet-version", display: "X-AspNet-Version", alwaysFlag: true },
  { lower: "x-aspnetmvc-version", display: "X-AspNetMvc-Version", alwaysFlag: true },
  { lower: "x-generator", display: "X-Generator", alwaysFlag: true },
];

const LEAK_REFERENCE_URL =
  "https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html";
const LEAK_REFERENCE_LABEL = "OWASP: HTTP Headers Cheat Sheet";

export function auditInfoLeaks(
  headerMap: Map<string, string>
): { items: InfoLeakItem[]; totalDeduction: number } {
  const items: InfoLeakItem[] = [];
  let deductionSum = 0;

  for (const def of LEAK_HEADER_DEFS) {
    const val = headerMap.get(def.lower);
    if (!val) continue;

    const rawEvidence = `${def.display}: ${val}`;
    const hasVersion = /\d+\.\d+/.test(val);
    if (hasVersion) {
      deductionSum += 5;
      items.push({
        headerName: def.display,
        value: val,
        status: "fail",
        severity: "medium",
        rawEvidence,
        hasVersion: true,
        deduction: 5,
        description: `Exposes exact software version ("${val}"), enabling targeted CVE fingerprinting.`,
        descriptionId: `Mengekspos nomor versi perangkat lunak ("${val}") yang memudahkan pencocokan celah CVE.`,
        fix: `Suppress version tokens or strip the ${def.display} header in your web server / framework config (e.g. server_tokens off in Nginx, poweredByHeader: false in Next.js).`,
        fixId: `Sembunyikan nomor versi atau hapus header ${def.display} pada konfigurasi server/framework (mis. server_tokens off di Nginx, poweredByHeader: false di Next.js).`,
        referenceUrl: LEAK_REFERENCE_URL,
        referenceLabel: LEAK_REFERENCE_LABEL,
      });
    } else if (def.alwaysFlag) {
      deductionSum += 3;
      items.push({
        headerName: def.display,
        value: val,
        status: "warn",
        severity: "low",
        rawEvidence,
        hasVersion: false,
        deduction: 3,
        description: `Discloses backend framework ("${val}"). Remove ${def.display} in production.`,
        descriptionId: `Mengungkapkan teknologi backend ("${val}"). Hapus header ${def.display} di lingkungan produksi.`,
        fix: `Disable the ${def.display} response header in your framework settings (e.g. app.disable("x-powered-by") in Express or poweredByHeader: false in Next.js).`,
        fixId: `Nonaktifkan pengiriman header ${def.display} pada pengaturan aplikasi Anda.`,
        referenceUrl: LEAK_REFERENCE_URL,
        referenceLabel: LEAK_REFERENCE_LABEL,
      });
    } else {
      items.push({
        headerName: def.display,
        value: val,
        status: "pass",
        severity: "info",
        rawEvidence,
        hasVersion: false,
        deduction: 0,
        description: `Generic server identifier ("${val}") with no software version leaked.`,
        descriptionId: `Identitas server generik ("${val}") tanpa kebocoran nomor versi.`,
        fix: "No change required.",
        fixId: "Tidak perlu perubahan.",
        referenceUrl: LEAK_REFERENCE_URL,
        referenceLabel: LEAK_REFERENCE_LABEL,
      });
    }
  }

  return {
    items,
    totalDeduction: Math.min(15, deductionSum),
  };
}

const COOKIE_REFERENCE_URL =
  "https://developer.mozilla.org/en-US/docs/Web/HTTP/Cookies";
const COOKIE_REFERENCE_LABEL = "MDN: Using HTTP Cookies (Security)";

const ANTI_CSRF_COOKIE_NAME_REGEX =
  /^(?:__(?:host|secure)-)?(?:(?:xsrf|csrf)[-_]?token|csrftoken|xsrftoken|_csrf|_xsrf)$/i;

/**
 * Strips directives that browsers ignore in `Content-Security-Policy-Report-Only`
 * (such as `upgrade-insecure-requests`).
 */
export function toReportOnlyCsp(csp: string): string {
  return csp
    .split(";")
    .map((d) => d.trim())
    .filter((d) => d.length > 0 && d.toLowerCase() !== "upgrade-insecure-requests")
    .join("; ");
}

function maskCookieValue(rawValue: string): string {
  if (!rawValue) return "<empty>";
  if (rawValue.length <= 4) return `<redacted (${rawValue.length} chars)>`;
  return `${rawValue.slice(0, 2)}… (${rawValue.length} chars)`;
}

export function auditCookies(
  setCookies: string[],
  isHttps = true
): { items: CookieAuditItem[]; totalDeduction: number } {
  const items: CookieAuditItem[] = [];
  let deductionSum = 0;

  for (const rawCookie of setCookies) {
    const trimmed = rawCookie.trim();
    if (!trimmed) continue;

    const segments = trimmed
      .split(";")
      .map((s) => s.trim())
      .filter(Boolean);
    const nameVal = segments[0] ?? "";
    const eqIndex = nameVal.indexOf("=");
    const name = eqIndex > 0 ? nameVal.slice(0, eqIndex).trim() : nameVal || "unnamed_cookie";
    const rawValue = eqIndex >= 0 ? nameVal.slice(eqIndex + 1) : "";
    const maskedVal = maskCookieValue(rawValue);
    const isAntiCsrfCookie = ANTI_CSRF_COOKIE_NAME_REGEX.test(name);

    let secure = false;
    let httpOnly = false;
    let sameSite: string | null = null;
    let pathAttr: string | null = null;
    let hasDomainAttr = false;

    for (const attr of segments.slice(1)) {
      const lowerAttr = attr.toLowerCase();
      if (lowerAttr === "secure") {
        secure = true;
      } else if (lowerAttr === "httponly") {
        httpOnly = true;
      } else if (lowerAttr.startsWith("samesite=")) {
        sameSite = attr.slice("samesite=".length).trim();
      } else if (lowerAttr.startsWith("path=")) {
        pathAttr = attr.slice("path=".length).trim();
      } else if (lowerAttr.startsWith("domain=")) {
        hasDomainAttr = true;
      }
    }

    const issues: string[] = [];
    const issuesId: string[] = [];
    const missingAttrsEn: string[] = [];
    const missingAttrsId: string[] = [];
    let cookieDeduction = 0;
    let critical = false;

    if (!secure) {
      critical = true;
      cookieDeduction += 3;
      missingAttrsEn.push("Secure");
      missingAttrsId.push("Secure");
      issues.push(
        isHttps
          ? "Missing Secure flag (cookie can leak over plaintext HTTP)."
          : "Missing Secure flag over unencrypted HTTP."
      );
      issuesId.push("Atribut Secure tidak aktif (cookie berisiko terkirim lewat koneksi HTTP biasa).");
    }

    if (!httpOnly && !isAntiCsrfCookie) {
      cookieDeduction += 2;
      missingAttrsEn.push("HttpOnly");
      missingAttrsId.push("HttpOnly");
      issues.push("Missing HttpOnly flag (accessible via document.cookie in XSS).");
      issuesId.push(
        "Atribut HttpOnly tidak aktif (dapat dibaca melalui document.cookie saat terjadi XSS)."
      );
    }

    const lowerSameSite = sameSite?.toLowerCase() ?? null;
    if (!lowerSameSite) {
      cookieDeduction += 2;
      missingAttrsEn.push("SameSite=Lax (or Strict)");
      missingAttrsId.push("SameSite=Lax (atau Strict)");
      issues.push("Missing explicit SameSite attribute (Strict or Lax recommended for CSRF defense).");
      issuesId.push(
        "Atribut SameSite belum diatur secara eksplisit (disarankan Strict atau Lax untuk mencegah CSRF)."
      );
    } else if (lowerSameSite === "none" && !secure) {
      critical = true;
      cookieDeduction += 3;
      issues.push(
        "SameSite=None requires the Secure attribute; modern browsers reject or downgrade it."
      );
      issuesId.push(
        "SameSite=None wajib disertai atribut Secure agar tidak ditolak browser modern."
      );
    } else if (!["strict", "lax", "none"].includes(lowerSameSite)) {
      cookieDeduction += 2;
      missingAttrsEn.push("SameSite=Lax (or Strict)");
      missingAttrsId.push("SameSite=Lax (atau Strict)");
      issues.push(`Invalid SameSite value "${sameSite}".`);
      issuesId.push(`Nilai SameSite "${sameSite}" tidak valid.`);
    }

    if (name.startsWith("__Host-") && (!secure || pathAttr !== "/" || hasDomainAttr)) {
      critical = true;
      cookieDeduction += 2;
      if (pathAttr !== "/") {
        missingAttrsEn.push("Path=/");
        missingAttrsId.push("Path=/");
      }
      if (hasDomainAttr) {
        missingAttrsEn.push("remove Domain attribute");
        missingAttrsId.push("hapus atribut Domain");
      }
      issues.push("__Host- prefix requires Secure, Path=/, and no Domain attribute.");
      issuesId.push("Prefix __Host- mewajibkan atribut Secure, Path=/, dan tanpa atribut Domain.");
    } else if (name.startsWith("__Secure-") && !secure) {
      critical = true;
      cookieDeduction += 2;
      issues.push("__Secure- prefix requires the Secure attribute.");
      issuesId.push("Prefix __Secure- mewajibkan atribut Secure.");
    }

    let status: AuditStatus = "pass";
    let severity: FindingSeverity = "info";
    if (critical) {
      status = "fail";
      severity = "high";
    } else if (issues.length > 0) {
      status = "warn";
      severity = "medium";
    }

    deductionSum += cookieDeduction;
    const attrSummary = segments.slice(1).join("; ");
    const rawPreview = `${name}=${maskedVal}${attrSummary ? `; ${attrSummary}` : ""}`;

    const fixEn =
      status === "pass"
        ? "No change required."
        : missingAttrsEn.length > 0
          ? `Add ${missingAttrsEn.join("; ")} to "${name}".`
          : `Ensure "${name}" uses Secure with SameSite=None over HTTPS.`;
    const fixId =
      status === "pass"
        ? "Tidak perlu perubahan."
        : missingAttrsId.length > 0
          ? `Tambahkan ${missingAttrsId.join("; ")} pada cookie "${name}".`
          : `Pastikan cookie "${name}" menggunakan Secure bersama SameSite=None melalui HTTPS.`;

    items.push({
      name,
      rawPreview,
      rawEvidence: `Set-Cookie: ${rawPreview}`,
      secure,
      httpOnly,
      sameSite,
      status,
      severity,
      issues,
      issuesId,
      fix: fixEn,
      fixId,
      referenceUrl: COOKIE_REFERENCE_URL,
      referenceLabel: COOKIE_REFERENCE_LABEL,
      deduction: cookieDeduction,
    });
  }

  return {
    items,
    totalDeduction: Math.min(15, deductionSum),
  };
}

/**
 * Deterministic 0–100 security scoring engine evaluating the 8 core HTTP
 * security headers, version-leaking server banners, and Set-Cookie attributes.
 */
export function evaluateSecurityPosture(input: ScoringInput): ScoringEvaluation {
  const isHttps = input.isHttps ?? true;
  const { map, rawHeaders, setCookies } = normalizeHeaderInput(input.headers, input.setCookies);

  const cspReportOnly = map.get("content-security-policy-report-only") ?? null;
  const cspEval = evaluateCsp(map.get("content-security-policy") ?? null, cspReportOnly);
  const hstsItem = evaluateHsts(map.get("strict-transport-security") ?? null, isHttps);
  const xfoItem = evaluateXfo(map.get("x-frame-options") ?? null, cspEval.hasFrameAncestors);
  const xctoItem = evaluateXcto(map.get("x-content-type-options") ?? null);
  const referrerItem = evaluateReferrerPolicy(map.get("referrer-policy") ?? null);
  const permissionsItem = evaluatePermissionsPolicy(
    map.get("permissions-policy") ?? null,
    map.get("feature-policy") ?? null
  );
  const coopItem = evaluateCoop(map.get("cross-origin-opener-policy") ?? null);
  const corpItem = evaluateCorp(map.get("cross-origin-resource-policy") ?? null);

  const headers: HeaderAuditItem[] = [
    hstsItem,
    cspEval.item,
    xfoItem,
    xctoItem,
    referrerItem,
    permissionsItem,
    coopItem,
    corpItem,
  ];

  const headerPoints = headers.reduce((acc, item) => acc + item.score, 0);
  const maxHeaderPoints = headers.reduce((acc, item) => acc + item.maxScore, 0);

  const leakAudit = auditInfoLeaks(map);
  const cookieAudit = auditCookies(setCookies, isHttps);
  const exposesPlaintextHttp = !isHttps || input.httpToHttpsStatus === "fail";
  const tlsBonusOrPenalty = exposesPlaintextHttp ? -10 : 0;

  const rawTotal =
    headerPoints - leakAudit.totalDeduction - cookieAudit.totalDeduction + tlsBonusOrPenalty;
  const totalScore = Math.max(0, Math.min(100, Math.round(rawTotal)));
  const grade = computeLetterGrade(totalScore);
  const missingOrWeakCount = headers.filter(
    (h) => h.status === "fail" || h.status === "warn"
  ).length;

  return {
    score: totalScore,
    grade,
    breakdown: {
      headerPoints,
      maxHeaderPoints,
      leakDeduction: leakAudit.totalDeduction,
      cookieDeduction: cookieAudit.totalDeduction,
      tlsBonusOrPenalty,
      totalScore,
      grade,
    },
    cspReportOnly,
    headers,
    leaks: leakAudit.items,
    cookies: cookieAudit.items,
    rawHeaders,
    missingOrWeakCount,
  };
}

const SEVERITY_ORDER: Record<FindingSeverity, number> = {
  high: 0,
  medium: 1,
  low: 2,
  info: 3,
};

function mapDnsStatusToAuditStatus(s: DnsRecordCheck["status"]): AuditStatus {
  if (s === "present") return "pass";
  if (s === "unchecked") return "unchecked";
  return "warn";
}

/**
 * Assembles a unified list of AuditFinding objects across HTTP Headers, TLS, DNS,
 * Cookies, and Server Leaks — each carrying severity, rawEvidence, explanation, fix,
 * and an MDN or OWASP reference link.
 */
export function assembleUnifiedFindings(params: {
  headers: HeaderAuditItem[];
  leaks: InfoLeakItem[];
  cookies: CookieAuditItem[];
  tls: TlsInspectionResult;
  dns: DnsSecurityResult;
}): AuditFinding[] {
  const findings: AuditFinding[] = [];

  for (const h of params.headers) {
    findings.push({
      id: `header:${h.key}`,
      category: "headers",
      title: h.headerName,
      titleId: h.headerName,
      status: h.status,
      severity: h.severity,
      rawEvidence: h.rawEvidence,
      explanation: h.finding,
      explanationId: h.findingId,
      fix: h.fix,
      fixId: h.fixId,
      referenceUrl: h.referenceUrl,
      referenceLabel: h.referenceLabel,
    });
  }

  findings.push({
    id: "tls:certificate",
    category: "tls",
    title: "TLS Certificate & Transport",
    titleId: "Sertifikat TLS & Transport",
    status: params.tls.status,
    severity: params.tls.severity,
    rawEvidence: params.tls.rawEvidence,
    explanation: params.tls.explanation,
    explanationId: params.tls.explanationId,
    fix: params.tls.fix,
    fixId: params.tls.fixId,
    referenceUrl: params.tls.referenceUrl,
    referenceLabel: params.tls.referenceLabel,
  });

  if (params.tls.httpToHttpsStatus !== "not_applicable") {
    const upgStatus = params.tls.httpToHttpsStatus;
    findings.push({
      id: "tls:https-redirect",
      category: "tls",
      title: "HTTP → HTTPS Redirect (Port 80)",
      titleId: "Pengalihan HTTP → HTTPS (Port 80)",
      status: upgStatus,
      severity: upgStatus === "fail" ? "medium" : "info",
      rawEvidence:
        params.tls.redirectsHttpToHttps === true
          ? "Port 80 HTTP redirects (301/302/307/308) to https://"
          : upgStatus === "unchecked"
            ? "Port 80 probe timed out (could not check)"
            : params.tls.redirectsHttpToHttps === false
              ? "Port 80 HTTP did not redirect to https://"
              : "Port 80 closed (no plaintext HTTP listener)",
      explanation:
        params.tls.redirectsHttpToHttps === true
          ? "Plaintext HTTP requests on port 80 automatically upgrade to HTTPS."
          : upgStatus === "unchecked"
            ? "Could not verify port 80 redirect behavior because the port 80 connection timed out."
            : params.tls.redirectsHttpToHttps === false
              ? "Port 80 serves responses without redirecting users to HTTPS."
              : "Port 80 refuses plaintext TCP connections while HTTPS is served on port 443.",
      explanationId:
        params.tls.redirectsHttpToHttps === true
          ? "Permintaan HTTP biasa pada port 80 otomatis dialihkan ke HTTPS."
          : upgStatus === "unchecked"
            ? "Tidak dapat memverifikasi pengalihan port 80 karena koneksi mengalami timeout."
            : params.tls.redirectsHttpToHttps === false
              ? "Port 80 merespons tanpa mengalihkan pengguna ke HTTPS."
              : "Port 80 menutup koneksi HTTP biasa sementara HTTPS dilayani di port 443.",
      fix:
        upgStatus === "fail"
          ? "Configure an HTTP 301 permanent redirect from port 80 to https://$host$request_uri."
          : "No change required.",
      fixId:
        upgStatus === "fail"
          ? "Konfigurasikan pengalihan permanen HTTP 301 dari port 80 ke https://$host$request_uri."
          : "Tidak perlu perubahan.",
      referenceUrl:
        "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html",
      referenceLabel: "OWASP: Transport Layer Security Cheat Sheet",
    });
  }

  for (const leak of params.leaks) {
    findings.push({
      id: `leak:${leak.headerName.toLowerCase()}`,
      category: "leaks",
      title: `Server Banner: ${leak.headerName}`,
      titleId: `Banner Server: ${leak.headerName}`,
      status: leak.status,
      severity: leak.severity,
      rawEvidence: leak.rawEvidence,
      explanation: leak.description,
      explanationId: leak.descriptionId,
      fix: leak.fix,
      fixId: leak.fixId,
      referenceUrl: leak.referenceUrl,
      referenceLabel: leak.referenceLabel,
    });
  }

  for (const cookie of params.cookies) {
    findings.push({
      id: `cookie:${cookie.name}`,
      category: "cookies",
      title: `Cookie: ${cookie.name}`,
      titleId: `Cookie: ${cookie.name}`,
      status: cookie.status,
      severity: cookie.severity,
      rawEvidence: cookie.rawEvidence,
      explanation:
        cookie.issues.length > 0
          ? cookie.issues.join(" ")
          : "Cookie sets Secure, HttpOnly, and SameSite attributes.",
      explanationId:
        cookie.issuesId.length > 0
          ? cookie.issuesId.join(" ")
          : "Cookie telah mengaktifkan atribut Secure, HttpOnly, dan SameSite.",
      fix: cookie.fix,
      fixId: cookie.fixId,
      referenceUrl: cookie.referenceUrl,
      referenceLabel: cookie.referenceLabel,
    });
  }

  const dnsEntries: Array<{ id: string; title: string; rec: DnsRecordCheck }> = [
    { id: "dns:caa", title: "DNS CAA Record", rec: params.dns.caa },
    { id: "dns:spf", title: "DNS SPF Record", rec: params.dns.spf },
    { id: "dns:dmarc", title: "DNS DMARC Record", rec: params.dns.dmarc },
  ];

  for (const d of dnsEntries) {
    findings.push({
      id: d.id,
      category: "dns",
      title: d.title,
      titleId: d.title,
      status: mapDnsStatusToAuditStatus(d.rec.status),
      severity: d.rec.severity,
      rawEvidence: d.rec.rawEvidence,
      explanation: d.rec.detail,
      explanationId: d.rec.detailId,
      fix: d.rec.fix,
      fixId: d.rec.fixId,
      referenceUrl: d.rec.referenceUrl,
      referenceLabel: d.rec.referenceLabel,
    });
  }

  return findings.sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity]);
}
