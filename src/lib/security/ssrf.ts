import dns from "node:dns/promises";
import net from "node:net";

export type SsrfErrorCode =
  | "EMPTY_URL"
  | "URL_TOO_LONG"
  | "INVALID_URL"
  | "INVALID_SCHEME"
  | "CREDENTIALS_NOT_ALLOWED"
  | "NON_STANDARD_PORT"
  | "BLOCKED_HOSTNAME"
  | "PRIVATE_IP_BLOCKED"
  | "DNS_RESOLUTION_FAILED";

export class SsrfError extends Error {
  public readonly code: SsrfErrorCode;
  public readonly statusCode: number;

  constructor(code: SsrfErrorCode, message: string, statusCode = 400) {
    super(message);
    this.name = "SsrfError";
    this.code = code;
    this.statusCode = statusCode;
  }
}

export interface DnsLookupRecord {
  address: string;
  family: number;
}

export type DnsLookupFn = (hostname: string) => Promise<DnsLookupRecord[]>;

export interface ValidatedTarget {
  url: URL;
  normalizedUrl: string;
  hostname: string;
  resolvedAddresses: string[];
}

const ALLOWED_PROTOCOLS = new Set(["http:", "https:"]);
const ALLOWED_PORTS = new Set(["", "80", "443"]);

const BLOCKED_EXACT_HOSTNAMES = new Set([
  "localhost",
  "localhost.localdomain",
  "ip6-localhost",
  "ip6-loopback",
  "broadcasthost",
  "metadata",
  "metadata.google.internal",
  "metadata.goog",
  "instance-data",
  "kubernetes",
  "kubernetes.default",
  "kubernetes.default.svc",
]);

const BLOCKED_HOSTNAME_SUFFIXES = [
  ".localhost",
  ".local",
  ".localdomain",
  ".internal",
  ".intranet",
  ".corp",
  ".home",
  ".home.arpa",
  ".lan",
  ".arpa",
  ".svc.cluster.local",
];

/**
 * Parse a strict dotted-quad IPv4 string into an unsigned 32-bit integer.
 * Returns null if not a valid canonical IPv4 string.
 */
export function parseIPv4ToUint32(ip: string): number | null {
  const parts = ip.split(".");
  if (parts.length !== 4) {
    return null;
  }

  let result = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) {
      return null;
    }
    if (part.length > 1 && part.startsWith("0")) {
      return null;
    }
    const octet = Number(part);
    if (!Number.isInteger(octet) || octet < 0 || octet > 255) {
      return null;
    }
    result = ((result << 8) | octet) >>> 0;
  }

  return result >>> 0;
}

function inCidrV4(ipUint32: number, networkUint32: number, prefixBits: number): boolean {
  const mask = prefixBits === 0 ? 0 : (~0 << (32 - prefixBits)) >>> 0;
  return ((ipUint32 & mask) >>> 0) === ((networkUint32 & mask) >>> 0);
}

const BLOCKED_IPV4_CIDRS: Array<[number, number]> = [
  [0x00000000, 8], // 0.0.0.0/8 ("This" network)
  [0x0a000000, 8], // 10.0.0.0/8 (RFC 1918 Private)
  [0x64400000, 10], // 100.64.0.0/10 (RFC 6598 Shared / CGNAT)
  [0x7f000000, 8], // 127.0.0.0/8 (Loopback)
  [0xa9fe0000, 16], // 169.254.0.0/16 (Link-local & Cloud Metadata 169.254.169.254)
  [0xac100000, 12], // 172.16.0.0/12 (RFC 1918 Private)
  [0xc0000000, 24], // 192.0.0.0/24 (IETF Protocol Assignments)
  [0xc0a80000, 16], // 192.168.0.0/16 (RFC 1918 Private)
  [0xc6120000, 15], // 198.18.0.0/15 (Benchmarking)
  [0xe0000000, 4], // 224.0.0.0/4 (Multicast)
  [0xf0000000, 4], // 240.0.0.0/4 (Reserved & Broadcast 255.255.255.255)
];

export function isPublicIPv4(ip: string): boolean {
  const ipUint32 = parseIPv4ToUint32(ip);
  if (ipUint32 === null) {
    return false;
  }

  for (const [network, prefix] of BLOCKED_IPV4_CIDRS) {
    if (inCidrV4(ipUint32, network, prefix)) {
      return false;
    }
  }

  return true;
}

/**
 * Expand an IPv6 string (including compressed `::` and embedded IPv4 tail)
 * into 8 unsigned 16-bit integer groups. Returns null if invalid or scoped.
 */
export function expandIPv6ToGroups(rawIp: string): number[] | null {
  const trimmed = rawIp.trim().replace(/^\[|\]$/g, "");
  // Scoped / zone-indexed IPv6 (e.g. fe80::1%eth0) is strictly local
  if (!trimmed || trimmed.includes("%")) {
    return null;
  }

  if (net.isIPv6(trimmed) === false) {
    return null;
  }

  let working = trimmed.toLowerCase();

  // Convert trailing dotted-quad IPv4 (e.g. ::ffff:127.0.0.1) into two 16-bit hex groups
  const lastColon = working.lastIndexOf(":");
  if (lastColon !== -1 && working.slice(lastColon + 1).includes(".")) {
    const ipv4Tail = working.slice(lastColon + 1);
    const v4Int = parseIPv4ToUint32(ipv4Tail);
    if (v4Int === null) {
      return null;
    }
    const high = ((v4Int >>> 16) & 0xffff).toString(16);
    const low = (v4Int & 0xffff).toString(16);
    working = `${working.slice(0, lastColon)}:${high}:${low}`;
  }

  const doubleColonParts = working.split("::");
  if (doubleColonParts.length > 2) {
    return null;
  }

  const parseSegmentList = (segment: string): number[] | null => {
    if (segment === "") {
      return [];
    }
    const tokens = segment.split(":");
    const nums: number[] = [];
    for (const token of tokens) {
      if (!/^[0-9a-f]{1,4}$/.test(token)) {
        return null;
      }
      nums.push(parseInt(token, 16));
    }
    return nums;
  };

  let groups: number[];
  if (doubleColonParts.length === 2) {
    const left = parseSegmentList(doubleColonParts[0]);
    const right = parseSegmentList(doubleColonParts[1]);
    if (!left || !right || left.length + right.length >= 8) {
      return null;
    }
    const zeroFill = new Array<number>(8 - left.length - right.length).fill(0);
    groups = [...left, ...zeroFill, ...right];
  } else {
    const parsed = parseSegmentList(working);
    if (!parsed || parsed.length !== 8) {
      return null;
    }
    groups = parsed;
  }

  return groups.length === 8 ? groups : null;
}

function groupsToIPv4String(high16: number, low16: number): string {
  const a = (high16 >>> 8) & 0xff;
  const b = high16 & 0xff;
  const c = (low16 >>> 8) & 0xff;
  const d = low16 & 0xff;
  return `${a}.${b}.${c}.${d}`;
}

export function isPublicIPv6(ip: string): boolean {
  const g = expandIPv6ToGroups(ip);
  if (!g) {
    return false;
  }

  const first6Zero = g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0;
  const first5Zero = g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0;

  // Unspecified (::) and Loopback (::1)
  if (first6Zero && g[6] === 0 && (g[7] === 0 || g[7] === 1)) {
    return false;
  }

  // IPv4-mapped IPv6 (::ffff:0:0/96, e.g. ::ffff:127.0.0.1 or ::ffff:169.254.169.254)
  if (first5Zero && g[5] === 0xffff) {
    return isPublicIPv4(groupsToIPv4String(g[6], g[7]));
  }

  // IPv4-translated IPv6 (::ffff:0:0:0/96)
  if (g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0xffff && g[5] === 0) {
    return isPublicIPv4(groupsToIPv4String(g[6], g[7]));
  }

  // IPv4-compatible IPv6 (::/96 other than :: and ::1)
  if (first6Zero) {
    return isPublicIPv4(groupsToIPv4String(g[6], g[7]));
  }

  // NAT64 well-known & local-use prefixes (64:ff9b::/96 and 64:ff9b:1::/48)
  if (g[0] === 0x0064 && g[1] === 0xff9b) {
    return isPublicIPv4(groupsToIPv4String(g[6], g[7]));
  }

  // 6to4 (2002::/16) embeds IPv4 in groups[1..2]
  if (g[0] === 0x2002) {
    return isPublicIPv4(groupsToIPv4String(g[1], g[2]));
  }

  // Unique Local Address (fc00::/7 -> fc00..fdff)
  if ((g[0] & 0xfe00) === 0xfc00) {
    return false;
  }

  // Link-Local Unicast (fe80::/10 -> fe80..febf)
  if ((g[0] & 0xffc0) === 0xfe80) {
    return false;
  }

  // Deprecated Site-Local (fec0::/10 -> fec0..feff)
  if ((g[0] & 0xffc0) === 0xfec0) {
    return false;
  }

  // Multicast (ff00::/8)
  if ((g[0] & 0xff00) === 0xff00) {
    return false;
  }

  // Discard-only prefix (100::/64)
  if (g[0] === 0x0100 && g[1] === 0 && g[2] === 0 && g[3] === 0) {
    return false;
  }

  // Documentation prefix (2001:db8::/32)
  if (g[0] === 0x2001 && g[1] === 0x0db8) {
    return false;
  }

  return true;
}

/**
 * Verify if an IPv4 or IPv6 literal is strictly routable on the public internet.
 */
export function isPublicIp(ip: string): boolean {
  const cleaned = ip.trim().replace(/^\[|\]$/g, "");
  const version = net.isIP(cleaned);
  if (version === 4) {
    return isPublicIPv4(cleaned);
  }
  if (version === 6) {
    return isPublicIPv6(cleaned);
  }
  return false;
}

/**
 * Check whether a hostname is an internal, loopback, or local-only name.
 */
export function isBlockedHostname(rawHostname: string): boolean {
  const stripped = rawHostname.trim().replace(/^\[|\]$/g, "").replace(/\.+$/, "").toLowerCase();
  if (!stripped) {
    return true;
  }

  if (BLOCKED_EXACT_HOSTNAMES.has(stripped)) {
    return true;
  }

  for (const suffix of BLOCKED_HOSTNAME_SUFFIXES) {
    if (stripped.endsWith(suffix)) {
      return true;
    }
  }

  // If it is not an IP literal, require a multi-label public FQDN (at least one dot)
  if (net.isIP(stripped) === 0) {
    if (!stripped.includes(".")) {
      return true;
    }
    // Reject pure numeric single/multi segments that fail valid TLD rules (e.g. 0x7f000001)
    const labels = stripped.split(".");
    const tld = labels[labels.length - 1];
    if (!tld || /^\d+$/.test(tld) || !/^[a-z0-9-]{2,63}$/.test(tld)) {
      return true;
    }
  }

  return false;
}

/**
 * Normalize and syntactically validate a user-supplied URL or domain string.
 * Rejects bad schemes, embedded credentials, non-standard ports, internal hostnames,
 * and private IP literals before any network call is attempted.
 */
export function normalizeTargetUrl(rawInput: string): URL {
  const trimmed = rawInput.trim();
  if (!trimmed) {
    throw new SsrfError("EMPTY_URL", "Please enter a valid domain or URL.");
  }

  if (trimmed.length > 2048) {
    throw new SsrfError("URL_TOO_LONG", "Target URL exceeds the maximum length of 2048 characters.");
  }

  if (trimmed.startsWith("//")) {
    throw new SsrfError("INVALID_SCHEME", "Protocol-relative URLs are not permitted. Use http:// or https://.");
  }

  const hasExplicitScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed);
  const candidate = hasExplicitScheme ? trimmed : `https://${trimmed}`;

  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    throw new SsrfError("INVALID_URL", "Malformed URL. Please provide a valid domain or HTTP(S) URL.");
  }

  if (!ALLOWED_PROTOCOLS.has(parsed.protocol)) {
    throw new SsrfError(
      "INVALID_SCHEME",
      `Unsupported URL scheme "${parsed.protocol}". Only http: and https: are allowed.`
    );
  }

  if (parsed.username !== "" || parsed.password !== "") {
    throw new SsrfError(
      "CREDENTIALS_NOT_ALLOWED",
      "Embedded credentials (user:pass@host) are forbidden for security reasons."
    );
  }

  // Also guard against raw '@' in authority when username/password might be empty (e.g., https://@example.com)
  const authorityMatch = candidate.match(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/([^/?#]*)/);
  if (authorityMatch && authorityMatch[1].includes("@")) {
    throw new SsrfError(
      "CREDENTIALS_NOT_ALLOWED",
      "Embedded credentials or '@' in URL authority are forbidden."
    );
  }

  if (!ALLOWED_PORTS.has(parsed.port)) {
    throw new SsrfError(
      "NON_STANDARD_PORT",
      `Port ${parsed.port} is not allowed. Only standard web ports (80 and 443) are permitted.`
    );
  }

  const rawHost = parsed.hostname.replace(/^\[|\]$/g, "").replace(/\.+$/, "");
  if (!rawHost) {
    throw new SsrfError("INVALID_URL", "Target URL is missing a valid hostname.");
  }

  // Check IP literals immediately
  if (net.isIP(rawHost) !== 0) {
    if (!isPublicIp(rawHost)) {
      throw new SsrfError(
        "PRIVATE_IP_BLOCKED",
        `Target IP address (${rawHost}) is private, loopback, link-local, or reserved.`
      );
    }
    return parsed;
  }

  if (isBlockedHostname(rawHost)) {
    throw new SsrfError(
      "BLOCKED_HOSTNAME",
      `Hostname "${rawHost}" is restricted (localhost, internal, or invalid public domain).`
    );
  }

  return parsed;
}

const defaultDnsLookup: DnsLookupFn = async (hostname: string) => {
  return dns.lookup(hostname, { all: true, verbatim: true });
};

/**
 * Full anti-SSRF validator: normalizes URL, resolves all A/AAAA DNS records,
 * and asserts EVERY resolved IPv4 and IPv6 address is strictly public.
 */
export async function validateTargetUrl(
  rawInput: string,
  lookupFn: DnsLookupFn = defaultDnsLookup
): Promise<ValidatedTarget> {
  const parsed = normalizeTargetUrl(rawInput);
  const cleanHost = parsed.hostname.replace(/^\[|\]$/g, "").replace(/\.+$/, "");

  // Direct IP literal already validated in normalizeTargetUrl
  if (net.isIP(cleanHost) !== 0) {
    return {
      url: parsed,
      normalizedUrl: parsed.toString(),
      hostname: cleanHost,
      resolvedAddresses: [cleanHost],
    };
  }

  let records: DnsLookupRecord[];
  try {
    records = await lookupFn(cleanHost);
  } catch {
    throw new SsrfError(
      "DNS_RESOLUTION_FAILED",
      `Unable to resolve DNS records for "${cleanHost}". Verify that the domain exists.`,
      422
    );
  }

  if (!Array.isArray(records) || records.length === 0) {
    throw new SsrfError(
      "DNS_RESOLUTION_FAILED",
      `No A or AAAA records returned for "${cleanHost}".`,
      422
    );
  }

  const resolvedAddresses: string[] = [];
  for (const record of records) {
    if (!record?.address || !isPublicIp(record.address)) {
      throw new SsrfError(
        "PRIVATE_IP_BLOCKED",
        `Hostname "${cleanHost}" resolved to a non-public IP address (${record?.address ?? "unknown"}). Request blocked by anti-SSRF policy.`,
        403
      );
    }
    resolvedAddresses.push(record.address);
  }

  return {
    url: parsed,
    normalizedUrl: parsed.toString(),
    hostname: cleanHost.toLowerCase(),
    resolvedAddresses,
  };
}

// ---------------------------------------------------------------------------
// Lightweight Per-IP In-Memory Rate Limiter
// ---------------------------------------------------------------------------

interface RateBucket {
  timestamps: number[];
}

const rateBuckets = new Map<string, RateBucket>();
const MAX_BUCKETS = 2000;

export interface RateLimitResult {
  allowed: boolean;
  remaining: number;
  retryAfterSeconds: number;
}

export function checkRateLimit(
  clientIp: string,
  maxRequests = 20,
  windowMs = 60_000,
  now = Date.now()
): RateLimitResult {
  const key = clientIp.trim() || "anonymous";

  // Prune old buckets opportunistically to keep memory strictly bounded
  if (rateBuckets.size > MAX_BUCKETS) {
    for (const [bucketKey, bucket] of rateBuckets) {
      const active = bucket.timestamps.filter((t) => now - t < windowMs);
      if (active.length === 0) {
        rateBuckets.delete(bucketKey);
      } else {
        bucket.timestamps = active;
      }
      if (rateBuckets.size <= MAX_BUCKETS / 2) {
        break;
      }
    }
  }

  const existing = rateBuckets.get(key) ?? { timestamps: [] };
  const activeTimestamps = existing.timestamps.filter((t) => now - t < windowMs);

  if (activeTimestamps.length >= maxRequests) {
    const oldest = activeTimestamps[0] ?? now;
    const retryAfterSeconds = Math.max(1, Math.ceil((windowMs - (now - oldest)) / 1000));
    existing.timestamps = activeTimestamps;
    rateBuckets.set(key, existing);
    return {
      allowed: false,
      remaining: 0,
      retryAfterSeconds,
    };
  }

  activeTimestamps.push(now);
  rateBuckets.set(key, { timestamps: activeTimestamps });

  return {
    allowed: true,
    remaining: Math.max(0, maxRequests - activeTimestamps.length),
    retryAfterSeconds: 0,
  };
}

export function resetRateLimiter(): void {
  rateBuckets.clear();
}
