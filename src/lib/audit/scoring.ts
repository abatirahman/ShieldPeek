import type {
  AuditStatus,
  CookieAuditItem,
  CoreHeaderKey,
  HeaderAuditItem,
  InfoLeakItem,
  LetterGrade,
  RawHeaderEntry,
  ScoreBreakdown,
} from "@/lib/audit/types";

export interface ScoringInput {
  headers: Headers | RawHeaderEntry[] | Record<string, string | string[] | undefined>;
  setCookies?: string[];
  isHttps?: boolean;
}

export interface ScoringEvaluation {
  score: number;
  grade: LetterGrade;
  breakdown: ScoreBreakdown;
  headers: HeaderAuditItem[];
  leaks: InfoLeakItem[];
  cookies: CookieAuditItem[];
  rawHeaders: RawHeaderEntry[];
  missingOrWeakCount: number;
}

export const RECOMMENDED_HEADERS: Record<CoreHeaderKey, { name: string; value: string; maxScore: number; attackVector: string }> = {
  "content-security-policy": {
    name: "Content-Security-Policy",
    value:
      "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; font-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; upgrade-insecure-requests",
    maxScore: 22,
    attackVector: "Cross-Site Scripting (XSS) & Data Injection",
  },
  "strict-transport-security": {
    name: "Strict-Transport-Security",
    value: "max-age=63072000; includeSubDomains; preload",
    maxScore: 20,
    attackVector: "SSL Stripping & Man-in-the-Middle (MITM)",
  },
  "x-frame-options": {
    name: "X-Frame-Options",
    value: "DENY",
    maxScore: 12,
    attackVector: "Clickjacking / UI Redressing",
  },
  "x-content-type-options": {
    name: "X-Content-Type-Options",
    value: "nosniff",
    maxScore: 12,
    attackVector: "MIME-Type Confusion & Drive-By Execution",
  },
  "referrer-policy": {
    name: "Referrer-Policy",
    value: "strict-origin-when-cross-origin",
    maxScore: 10,
    attackVector: "Cross-Origin URL & Token Leakage",
  },
  "permissions-policy": {
    name: "Permissions-Policy",
    value: "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
    maxScore: 10,
    attackVector: "Unauthorized Browser Sensor & API Abuse",
  },
  "cross-origin-opener-policy": {
    name: "Cross-Origin-Opener-Policy",
    value: "same-origin",
    maxScore: 7,
    attackVector: "Cross-Origin Window Hijacking & Spectre",
  },
  "cross-origin-resource-policy": {
    name: "Cross-Origin-Resource-Policy",
    value: "same-origin",
    maxScore: 7,
    attackVector: "Cross-Site Script Inclusion (XSSI) & Side-Channels",
  },
};

export function computeLetterGrade(score: number): LetterGrade {
  if (score >= 95) return "A+";
  if (score >= 85) return "A";
  if (score >= 75) return "B";
  if (score >= 60) return "C";
  if (score >= 40) return "D";
  return "F";
}

function normalizeHeaderInput(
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
    return {
      key: "strict-transport-security",
      headerName: meta.name,
      status: "fail",
      value: null,
      recommendedValue: meta.value,
      score: 0,
      maxScore: meta.maxScore,
      attackVector: meta.attackVector,
      summaryKey: "strict-transport-security",
      finding: "Missing HSTS header. Initial HTTP connections remain vulnerable to SSL-stripping MITM attacks.",
      findingId: "Header HSTS tidak ditemukan. Koneksi HTTP awal rentan terhadap serangan SSL-stripping MITM.",
    };
  }

  if (!isHttps) {
    return {
      key: "strict-transport-security",
      headerName: meta.name,
      status: "warn",
      value,
      recommendedValue: meta.value,
      score: 5,
      maxScore: meta.maxScore,
      attackVector: meta.attackVector,
      summaryKey: "strict-transport-security",
      finding: "HSTS header sent over plain HTTP. Browsers ignore HSTS directives unless delivered over HTTPS.",
      findingId: "Header HSTS dikirim melalui HTTP biasa. Browser mengabaikan HSTS kecuali dikirim lewat HTTPS.",
    };
  }

  const maxAgeMatch = value.match(/max-age\s*=\s*"?(\d+)"?/i);
  if (!maxAgeMatch) {
    return {
      key: "strict-transport-security",
      headerName: meta.name,
      status: "fail",
      value,
      recommendedValue: meta.value,
      score: 0,
      maxScore: meta.maxScore,
      attackVector: meta.attackVector,
      summaryKey: "strict-transport-security",
      finding: "Invalid HSTS header: missing required max-age directive.",
      findingId: "Header HSTS tidak valid: direktif max-age tidak ditemukan.",
    };
  }

  const maxAge = Number(maxAgeMatch[1]);
  if (maxAge <= 0) {
    return {
      key: "strict-transport-security",
      headerName: meta.name,
      status: "fail",
      value,
      recommendedValue: meta.value,
      score: 0,
      maxScore: meta.maxScore,
      attackVector: meta.attackVector,
      summaryKey: "strict-transport-security",
      finding: "HSTS max-age is set to 0, which immediately revokes HSTS protection in browsers.",
      findingId: "HSTS max-age bernilai 0 yang justru menonaktifkan perlindungan HSTS di browser.",
    };
  }

  if (maxAge < 15_552_000) {
    return {
      key: "strict-transport-security",
      headerName: meta.name,
      status: "warn",
      value,
      recommendedValue: meta.value,
      score: 10,
      maxScore: meta.maxScore,
      attackVector: meta.attackVector,
      summaryKey: "strict-transport-security",
      finding: `HSTS max-age (${maxAge}s) is shorter than 6 months (15552000s). Increase to at least 1 year.`,
      findingId: `Nilai HSTS max-age (${maxAge} detik) kurang dari 6 bulan. Tingkatkan minimal menjadi 1 tahun.`,
    };
  }

  const hasSubdomains = /includesubdomains/i.test(value);
  const hasPreload = /preload/i.test(value);
  const extras = [hasSubdomains ? "includeSubDomains" : null, hasPreload ? "preload" : null]
    .filter(Boolean)
    .join(" + ");

  return {
    key: "strict-transport-security",
    headerName: meta.name,
    status: "pass",
    value,
    recommendedValue: meta.value,
    score: meta.maxScore,
    maxScore: meta.maxScore,
    attackVector: meta.attackVector,
    summaryKey: "strict-transport-security",
    finding: `Strong HSTS policy enforced (max-age=${maxAge}s${extras ? `, ${extras}` : ""}).`,
    findingId: `Kebijakan HSTS kuat telah aktif (max-age=${maxAge} detik${extras ? `, ${extras}` : ""}).`,
  };
}

function evaluateCsp(value: string | null): { item: HeaderAuditItem; hasFrameAncestors: boolean } {
  const meta = RECOMMENDED_HEADERS["content-security-policy"];
  if (!value || !value.trim()) {
    return {
      hasFrameAncestors: false,
      item: {
        key: "content-security-policy",
        headerName: meta.name,
        status: "fail",
        value: null,
        recommendedValue: meta.value,
        score: 0,
        maxScore: meta.maxScore,
        attackVector: meta.attackVector,
        summaryKey: "content-security-policy",
        finding: "Missing Content-Security-Policy header. No browser-level defense against XSS or script injection.",
        findingId: "Header Content-Security-Policy tidak ditemukan. Tidak ada perlindungan lapisan browser terhadap XSS.",
      },
    };
  }

  const directives = parseCspDirectives(value);
  const frameAncestors = directives.get("frame-ancestors");
  const hasFrameAncestors = Boolean(frameAncestors && frameAncestors.length > 0 && !frameAncestors.includes("*"));

  const scriptPolicy = directives.get("script-src") ?? directives.get("default-src");
  if (!scriptPolicy) {
    return {
      hasFrameAncestors,
      item: {
        key: "content-security-policy",
        headerName: meta.name,
        status: "warn",
        value,
        recommendedValue: meta.value,
        score: 12,
        maxScore: meta.maxScore,
        attackVector: meta.attackVector,
        summaryKey: "content-security-policy",
        finding: "CSP is present but defines neither script-src nor default-src, leaving script origins unrestricted.",
        findingId: "CSP tersedia namun tidak mendefinisikan script-src maupun default-src sehingga asal skrip tidak dibatasi.",
      },
    };
  }

  const hasUnsafeEval = scriptPolicy.includes("'unsafe-eval'");
  const hasWildcardScript = scriptPolicy.includes("*") || scriptPolicy.includes("http:") || scriptPolicy.includes("data:");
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
      item: {
        key: "content-security-policy",
        headerName: meta.name,
        status: "warn",
        value,
        recommendedValue: meta.value,
        score: 12,
        maxScore: meta.maxScore,
        attackVector: meta.attackVector,
        summaryKey: "content-security-policy",
        finding: `CSP is active but weakened by ${reasons.join(" and ")} in script execution policy.`,
        findingId: `CSP aktif namun diperlemah oleh penggunaan ${reasons.join(" dan ")} pada kebijakan eksekusi skrip.`,
      },
    };
  }

  return {
    hasFrameAncestors,
    item: {
      key: "content-security-policy",
      headerName: meta.name,
      status: "pass",
      value,
      recommendedValue: meta.value,
      score: meta.maxScore,
      maxScore: meta.maxScore,
      attackVector: meta.attackVector,
      summaryKey: "content-security-policy",
      finding: "Strict Content-Security-Policy enforced without unsafe script directives.",
      findingId: "Content-Security-Policy ketat telah aktif tanpa direktif skrip berbahaya.",
    },
  };
}

function evaluateXfo(value: string | null, cspHasFrameAncestors: boolean): HeaderAuditItem {
  const meta = RECOMMENDED_HEADERS["x-frame-options"];
  if (!value) {
    if (cspHasFrameAncestors) {
      return {
        key: "x-frame-options",
        headerName: meta.name,
        status: "warn",
        value: null,
        recommendedValue: meta.value,
        score: 8,
        maxScore: meta.maxScore,
        attackVector: meta.attackVector,
        summaryKey: "x-frame-options",
        finding: "X-Frame-Options not set, though CSP frame-ancestors protects modern browsers. Add DENY for defense-in-depth.",
        findingId: "X-Frame-Options belum diatur, meski CSP frame-ancestors melindungi browser modern. Tambahkan DENY untuk pertahanan berlapis.",
      };
    }

    return {
      key: "x-frame-options",
      headerName: meta.name,
      status: "fail",
      value: null,
      recommendedValue: meta.value,
      score: 0,
      maxScore: meta.maxScore,
      attackVector: meta.attackVector,
      summaryKey: "x-frame-options",
      finding: "Missing X-Frame-Options (and no CSP frame-ancestors). Page can be framed for Clickjacking attacks.",
      findingId: "X-Frame-Options tidak ditemukan (dan tanpa CSP frame-ancestors). Halaman rentan disematkan untuk serangan Clickjacking.",
    };
  }

  const normalized = value.trim().toUpperCase();
  if (normalized === "DENY" || normalized === "SAMEORIGIN") {
    return {
      key: "x-frame-options",
      headerName: meta.name,
      status: "pass",
      value,
      recommendedValue: meta.value,
      score: meta.maxScore,
      maxScore: meta.maxScore,
      attackVector: meta.attackVector,
      summaryKey: "x-frame-options",
      finding: `Clickjacking protection active via X-Frame-Options: ${normalized}.`,
      findingId: `Perlindungan anti-Clickjacking aktif melalui X-Frame-Options: ${normalized}.`,
    };
  }

  return {
    key: "x-frame-options",
    headerName: meta.name,
    status: "fail",
    value,
    recommendedValue: meta.value,
    score: 0,
    maxScore: meta.maxScore,
    attackVector: meta.attackVector,
    summaryKey: "x-frame-options",
    finding: `Deprecated or unrecognized X-Frame-Options value "${value}". Use DENY or SAMEORIGIN.`,
    findingId: `Nilai X-Frame-Options "${value}" sudah usang atau tidak dikenali. Gunakan DENY atau SAMEORIGIN.`,
  };
}

function evaluateXcto(value: string | null): HeaderAuditItem {
  const meta = RECOMMENDED_HEADERS["x-content-type-options"];
  if (!value) {
    return {
      key: "x-content-type-options",
      headerName: meta.name,
      status: "fail",
      value: null,
      recommendedValue: meta.value,
      score: 0,
      maxScore: meta.maxScore,
      attackVector: meta.attackVector,
      summaryKey: "x-content-type-options",
      finding: "Missing X-Content-Type-Options: nosniff. Browsers may MIME-sniff responses into executable scripts.",
      findingId: "X-Content-Type-Options: nosniff tidak ditemukan. Browser dapat menebak ulang MIME respons menjadi skrip aktif.",
    };
  }

  const tokens = value.split(",").map((v) => v.trim().toLowerCase());
  if (tokens.includes("nosniff")) {
    return {
      key: "x-content-type-options",
      headerName: meta.name,
      status: "pass",
      value,
      recommendedValue: meta.value,
      score: meta.maxScore,
      maxScore: meta.maxScore,
      attackVector: meta.attackVector,
      summaryKey: "x-content-type-options",
      finding: "MIME-type sniffing strictly disabled via nosniff.",
      findingId: "MIME-type sniffing telah dinonaktifkan secara ketat dengan nosniff.",
    };
  }

  return {
    key: "x-content-type-options",
    headerName: meta.name,
    status: "fail",
    value,
    recommendedValue: meta.value,
    score: 0,
    maxScore: meta.maxScore,
    attackVector: meta.attackVector,
    summaryKey: "x-content-type-options",
    finding: `Invalid X-Content-Type-Options value "${value}". Expected "nosniff".`,
    findingId: `Nilai X-Content-Type-Options "${value}" tidak valid. Seharusnya "nosniff".`,
  };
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
    return {
      key: "referrer-policy",
      headerName: meta.name,
      status: "fail",
      value: null,
      recommendedValue: meta.value,
      score: 0,
      maxScore: meta.maxScore,
      attackVector: meta.attackVector,
      summaryKey: "referrer-policy",
      finding: "Missing Referrer-Policy header. Explicit policy recommended to prevent cross-origin URL path leaks.",
      findingId: "Header Referrer-Policy tidak diatur. Kebijakan eksplisit disarankan untuk mencegah kebocoran path URL.",
    };
  }

  const tokens = value
    .split(",")
    .map((t) => t.trim().toLowerCase())
    .filter(Boolean);
  const effective = tokens[tokens.length - 1] ?? "";

  if (STRONG_REFERRER_POLICIES.has(effective)) {
    return {
      key: "referrer-policy",
      headerName: meta.name,
      status: "pass",
      value,
      recommendedValue: meta.value,
      score: meta.maxScore,
      maxScore: meta.maxScore,
      attackVector: meta.attackVector,
      summaryKey: "referrer-policy",
      finding: `Strong Referrer-Policy configured (${effective}). Cross-origin path & query tokens are stripped.`,
      findingId: `Referrer-Policy aman telah diterapkan (${effective}). Path dan token URL lintas-origin terlindungi.`,
    };
  }

  if (PARTIAL_REFERRER_POLICIES.has(effective)) {
    return {
      key: "referrer-policy",
      headerName: meta.name,
      status: "warn",
      value,
      recommendedValue: meta.value,
      score: 5,
      maxScore: meta.maxScore,
      attackVector: meta.attackVector,
      summaryKey: "referrer-policy",
      finding: `Referrer-Policy "${effective}" may leak URLs during HTTPS→HTTPS navigation. Prefer strict-origin-when-cross-origin.`,
      findingId: `Referrer-Policy "${effective}" masih dapat membocorkan URL antar HTTPS. Gunakan strict-origin-when-cross-origin.`,
    };
  }

  return {
    key: "referrer-policy",
    headerName: meta.name,
    status: "fail",
    value,
    recommendedValue: meta.value,
    score: 0,
    maxScore: meta.maxScore,
    attackVector: meta.attackVector,
    summaryKey: "referrer-policy",
    finding: `Unsafe or unrecognized Referrer-Policy "${value}". Full URLs including tokens may leak to third parties.`,
    findingId: `Referrer-Policy "${value}" tidak aman atau tidak valid. URL lengkap beserta token berisiko bocor ke pihak ketiga.`,
  };
}

function evaluatePermissionsPolicy(value: string | null, legacyFeaturePolicy: string | null): HeaderAuditItem {
  const meta = RECOMMENDED_HEADERS["permissions-policy"];
  if (!value) {
    if (legacyFeaturePolicy) {
      return {
        key: "permissions-policy",
        headerName: meta.name,
        status: "warn",
        value: null,
        recommendedValue: meta.value,
        score: 4,
        maxScore: meta.maxScore,
        attackVector: meta.attackVector,
        summaryKey: "permissions-policy",
        finding: "Deprecated Feature-Policy detected without modern Permissions-Policy syntax.",
        findingId: "Hanya ditemukan header usang Feature-Policy tanpa sintaks Permissions-Policy modern.",
      };
    }

    return {
      key: "permissions-policy",
      headerName: meta.name,
      status: "fail",
      value: null,
      recommendedValue: meta.value,
      score: 0,
      maxScore: meta.maxScore,
      attackVector: meta.attackVector,
      summaryKey: "permissions-policy",
      finding: "Missing Permissions-Policy header. Browser hardware APIs (camera, mic, geolocation) are not explicitly locked down.",
      findingId: "Header Permissions-Policy tidak ditemukan. Akses API sensor browser (kamera, mikrofon, lokasi) belum dikunci.",
    };
  }

  const directives = value
    .split(",")
    .map((d) => d.trim())
    .filter(Boolean);
  const allWildcard = directives.length > 0 && directives.every((d) => /=\s*\*/.test(d));

  if (allWildcard) {
    return {
      key: "permissions-policy",
      headerName: meta.name,
      status: "warn",
      value,
      recommendedValue: meta.value,
      score: 4,
      maxScore: meta.maxScore,
      attackVector: meta.attackVector,
      summaryKey: "permissions-policy",
      finding: "Permissions-Policy grants wildcard (*) access across directives. Restrict unused features with =().",
      findingId: "Permissions-Policy mengizinkan akses wildcard (*). Batasi fitur yang tidak digunakan dengan =().",
    };
  }

  return {
    key: "permissions-policy",
    headerName: meta.name,
    status: "pass",
    value,
    recommendedValue: meta.value,
    score: meta.maxScore,
    maxScore: meta.maxScore,
    attackVector: meta.attackVector,
    summaryKey: "permissions-policy",
    finding: `Permissions-Policy restricts ${directives.length} browser feature directive(s).`,
    findingId: `Permissions-Policy membatasi ${directives.length} direktif fitur sensitif browser.`,
  };
}

function evaluateCoop(value: string | null): HeaderAuditItem {
  const meta = RECOMMENDED_HEADERS["cross-origin-opener-policy"];
  if (!value) {
    return {
      key: "cross-origin-opener-policy",
      headerName: meta.name,
      status: "fail",
      value: null,
      recommendedValue: meta.value,
      score: 0,
      maxScore: meta.maxScore,
      attackVector: meta.attackVector,
      summaryKey: "cross-origin-opener-policy",
      finding: "Missing Cross-Origin-Opener-Policy. Browsing context shares window references with cross-origin tabs.",
      findingId: "Cross-Origin-Opener-Policy tidak diatur. Konteks jendela tidak terisolasi dari tab lintas-origin.",
    };
  }

  const primary = value.split(";")[0].trim().toLowerCase();
  if (
    primary === "same-origin" ||
    primary === "same-origin-allow-popups" ||
    primary === "noopener-allow-popups"
  ) {
    return {
      key: "cross-origin-opener-policy",
      headerName: meta.name,
      status: "pass",
      value,
      recommendedValue: meta.value,
      score: meta.maxScore,
      maxScore: meta.maxScore,
      attackVector: meta.attackVector,
      summaryKey: "cross-origin-opener-policy",
      finding: `Cross-origin window isolation active (${primary}).`,
      findingId: `Isolasi jendela lintas-origin aktif (${primary}).`,
    };
  }

  if (primary === "unsafe-none") {
    return {
      key: "cross-origin-opener-policy",
      headerName: meta.name,
      status: "warn",
      value,
      recommendedValue: meta.value,
      score: 2,
      maxScore: meta.maxScore,
      attackVector: meta.attackVector,
      summaryKey: "cross-origin-opener-policy",
      finding: "COOP is explicitly set to unsafe-none, disabling cross-origin browsing context isolation.",
      findingId: "COOP diatur ke unsafe-none sehingga menonaktifkan isolasi jendela lintas-origin.",
    };
  }

  return {
    key: "cross-origin-opener-policy",
    headerName: meta.name,
    status: "fail",
    value,
    recommendedValue: meta.value,
    score: 0,
    maxScore: meta.maxScore,
    attackVector: meta.attackVector,
    summaryKey: "cross-origin-opener-policy",
    finding: `Unrecognized Cross-Origin-Opener-Policy "${value}". Expected same-origin.`,
    findingId: `Nilai Cross-Origin-Opener-Policy "${value}" tidak dikenali. Gunakan same-origin.`,
  };
}

function evaluateCorp(value: string | null): HeaderAuditItem {
  const meta = RECOMMENDED_HEADERS["cross-origin-resource-policy"];
  if (!value) {
    return {
      key: "cross-origin-resource-policy",
      headerName: meta.name,
      status: "fail",
      value: null,
      recommendedValue: meta.value,
      score: 0,
      maxScore: meta.maxScore,
      attackVector: meta.attackVector,
      summaryKey: "cross-origin-resource-policy",
      finding: "Missing Cross-Origin-Resource-Policy. Responses can be embedded cross-origin via <img> or <script>.",
      findingId: "Cross-Origin-Resource-Policy tidak ditemukan. Respons dapat dimuat lintas-origin lewat <img> atau <script>.",
    };
  }

  const primary = value.split(";")[0].trim().toLowerCase();
  if (primary === "same-origin" || primary === "same-site") {
    return {
      key: "cross-origin-resource-policy",
      headerName: meta.name,
      status: "pass",
      value,
      recommendedValue: meta.value,
      score: meta.maxScore,
      maxScore: meta.maxScore,
      attackVector: meta.attackVector,
      summaryKey: "cross-origin-resource-policy",
      finding: `Cross-origin resource loading restricted to ${primary}.`,
      findingId: `Pemuatan sumber daya lintas-origin dibatasi ketat pada ${primary}.`,
    };
  }

  if (primary === "cross-origin") {
    return {
      key: "cross-origin-resource-policy",
      headerName: meta.name,
      status: "warn",
      value,
      recommendedValue: meta.value,
      score: 4,
      maxScore: meta.maxScore,
      attackVector: meta.attackVector,
      summaryKey: "cross-origin-resource-policy",
      finding: "CORP is set to cross-origin. Ensure this endpoint does not serve authenticated user data.",
      findingId: "CORP diatur ke cross-origin. Pastikan endpoint ini tidak menyajikan data pengguna terautentikasi.",
    };
  }

  return {
    key: "cross-origin-resource-policy",
    headerName: meta.name,
    status: "fail",
    value,
    recommendedValue: meta.value,
    score: 0,
    maxScore: meta.maxScore,
    attackVector: meta.attackVector,
    summaryKey: "cross-origin-resource-policy",
    finding: `Invalid Cross-Origin-Resource-Policy "${value}". Use same-origin or same-site.`,
    findingId: `Nilai Cross-Origin-Resource-Policy "${value}" tidak valid. Gunakan same-origin atau same-site.`,
  };
}

const LEAK_HEADER_DEFS: Array<{ lower: string; display: string; alwaysFlag: boolean }> = [
  { lower: "server", display: "Server", alwaysFlag: false },
  { lower: "x-powered-by", display: "X-Powered-By", alwaysFlag: true },
  { lower: "x-aspnet-version", display: "X-AspNet-Version", alwaysFlag: true },
  { lower: "x-aspnetmvc-version", display: "X-AspNetMvc-Version", alwaysFlag: true },
  { lower: "x-generator", display: "X-Generator", alwaysFlag: true },
];

export function auditInfoLeaks(headerMap: Map<string, string>): { items: InfoLeakItem[]; totalDeduction: number } {
  const items: InfoLeakItem[] = [];
  let deductionSum = 0;

  for (const def of LEAK_HEADER_DEFS) {
    const val = headerMap.get(def.lower);
    if (!val) continue;

    const hasVersion = /\d+\.\d+/.test(val);
    if (hasVersion) {
      deductionSum += 5;
      items.push({
        headerName: def.display,
        value: val,
        status: "fail",
        hasVersion: true,
        deduction: 5,
        description: `Exposes exact software version ("${val}"), enabling targeted CVE fingerprinting.`,
        descriptionId: `Mengekspos nomor versi perangkat lunak ("${val}") yang memudahkan pencocokan celah CVE.`,
      });
    } else if (def.alwaysFlag) {
      deductionSum += 3;
      items.push({
        headerName: def.display,
        value: val,
        status: "warn",
        hasVersion: false,
        deduction: 3,
        description: `Discloses backend framework ("${val}"). Remove ${def.display} in production.`,
        descriptionId: `Mengungkapkan teknologi backend ("${val}"). Hapus header ${def.display} di lingkungan produksi.`,
      });
    } else {
      items.push({
        headerName: def.display,
        value: val,
        status: "pass",
        hasVersion: false,
        deduction: 0,
        description: `Generic server identifier ("${val}") with no software version leaked.`,
        descriptionId: `Identitas server generik ("${val}") tanpa kebocoran nomor versi.`,
      });
    }
  }

  return {
    items,
    totalDeduction: Math.min(15, deductionSum),
  };
}

export function auditCookies(setCookies: string[], isHttps = true): { items: CookieAuditItem[]; totalDeduction: number } {
  const items: CookieAuditItem[] = [];
  let deductionSum = 0;

  for (const rawCookie of setCookies) {
    const trimmed = rawCookie.trim();
    if (!trimmed) continue;

    const segments = trimmed.split(";").map((s) => s.trim()).filter(Boolean);
    const nameVal = segments[0] ?? "";
    const eqIndex = nameVal.indexOf("=");
    const name = eqIndex > 0 ? nameVal.slice(0, eqIndex).trim() : nameVal || "unnamed_cookie";
    const rawValue = eqIndex >= 0 ? nameVal.slice(eqIndex + 1) : "";
    const maskedVal =
      rawValue.length > 10 ? `${rawValue.slice(0, 6)}… (${rawValue.length} chars)` : rawValue || "<empty>";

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
    let cookieDeduction = 0;
    let critical = false;

    if (!secure) {
      critical = true;
      cookieDeduction += 3;
      issues.push(
        isHttps
          ? "Missing Secure flag (cookie can leak over plaintext HTTP)."
          : "Missing Secure flag over unencrypted HTTP."
      );
      issuesId.push("Atribut Secure tidak aktif (cookie berisiko terkirim lewat koneksi HTTP biasa).");
    }

    if (!httpOnly) {
      cookieDeduction += 2;
      issues.push("Missing HttpOnly flag (accessible via document.cookie in XSS).");
      issuesId.push("Atribut HttpOnly tidak aktif (dapat dibaca melalui document.cookie saat terjadi XSS).");
    }

    const lowerSameSite = sameSite?.toLowerCase() ?? null;
    if (!lowerSameSite) {
      cookieDeduction += 2;
      issues.push("Missing explicit SameSite attribute (Strict or Lax recommended for CSRF defense).");
      issuesId.push("Atribut SameSite belum diatur secara eksplisit (disarankan Strict atau Lax untuk mencegah CSRF).");
    } else if (lowerSameSite === "none" && !secure) {
      critical = true;
      cookieDeduction += 3;
      issues.push("SameSite=None requires the Secure attribute; modern browsers reject or downgrade it.");
      issuesId.push("SameSite=None wajib disertai atribut Secure agar tidak ditolak browser modern.");
    } else if (!["strict", "lax", "none"].includes(lowerSameSite)) {
      cookieDeduction += 2;
      issues.push(`Invalid SameSite value "${sameSite}".`);
      issuesId.push(`Nilai SameSite "${sameSite}" tidak valid.`);
    }

    if (name.startsWith("__Host-") && (!secure || pathAttr !== "/" || hasDomainAttr)) {
      critical = true;
      cookieDeduction += 2;
      issues.push("__Host- prefix requires Secure, Path=/, and no Domain attribute.");
      issuesId.push("Prefix __Host- mewajibkan atribut Secure, Path=/, dan tanpa atribut Domain.");
    } else if (name.startsWith("__Secure-") && !secure) {
      critical = true;
      cookieDeduction += 2;
      issues.push("__Secure- prefix requires the Secure attribute.");
      issuesId.push("Prefix __Secure- mewajibkan atribut Secure.");
    }

    let status: AuditStatus = "pass";
    if (critical) {
      status = "fail";
    } else if (issues.length > 0) {
      status = "warn";
    }

    deductionSum += cookieDeduction;
    const attrSummary = segments.slice(1).join("; ");
    items.push({
      name,
      rawPreview: `${name}=${maskedVal}${attrSummary ? `; ${attrSummary}` : ""}`,
      secure,
      httpOnly,
      sameSite,
      status,
      issues,
      issuesId,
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

  const cspEval = evaluateCsp(map.get("content-security-policy") ?? null);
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
  const tlsBonusOrPenalty = isHttps ? 0 : -10;

  const rawTotal =
    headerPoints - leakAudit.totalDeduction - cookieAudit.totalDeduction + tlsBonusOrPenalty;
  const totalScore = Math.max(0, Math.min(100, Math.round(rawTotal)));
  const grade = computeLetterGrade(totalScore);
  const missingOrWeakCount = headers.filter((h) => h.status !== "pass").length;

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
    headers,
    leaks: leakAudit.items,
    cookies: cookieAudit.items,
    rawHeaders,
    missingOrWeakCount,
  };
}
