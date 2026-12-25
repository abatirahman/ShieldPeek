import type { LookupAddress } from "node:dns";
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
  family: 4 | 6;
}

export type DnsLookupFn = (
  hostname: string
) => Promise<Array<{ address: string; family: number }>>;

export interface ValidatedTarget {
  url: URL;
  normalizedUrl: string;
  hostname: string;
  resolvedAddresses: string[];
  resolvedRecords: DnsLookupRecord[];
}

const ALLOWED_PROTOCOLS = new Set(["http:", "https:"]);
const DNS_LOOKUP_TIMEOUT_MS = 3_000;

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
  [0x00000000, 8], // 0.0.0.0/8 ("This" host/network, RFC 1122)
  [0x0a000000, 8], // 10.0.0.0/8 (Private-Use, RFC 1918)
  [0x64400000, 10], // 100.64.0.0/10 (Shared CGNAT Address Space, RFC 6598)
  [0x7f000000, 8], // 127.0.0.0/8 (Loopback, RFC 1122)
  [0xa9fe0000, 16], // 169.254.0.0/16 (Link-Local & Cloud Metadata 169.254.169.254, RFC 3927)
  [0xac100000, 12], // 172.16.0.0/12 (Private-Use, RFC 1918)
  [0xc0000000, 24], // 192.0.0.0/24 (IETF Protocol Assignments, RFC 6890)
  [0xc0000200, 24], // 192.0.2.0/24 (TEST-NET-1 Documentation, RFC 5737)
  [0xc0586300, 24], // 192.88.99.0/24 (6to4 Relay Anycast, deprecated RFC 7526)
  [0xc0a80000, 16], // 192.168.0.0/16 (Private-Use, RFC 1918)
  [0xc6120000, 15], // 198.18.0.0/15 (Benchmarking, RFC 2544)
  [0xc6336400, 24], // 198.51.100.0/24 (TEST-NET-2 Documentation, RFC 5737)
  [0xcb007100, 24], // 203.0.113.0/24 (TEST-NET-3 Documentation, RFC 5737)
  [0xe0000000, 4], // 224.0.0.0/4 (Multicast, RFC 5771)
  [0xf0000000, 4], // 240.0.0.0/4 (Reserved & Limited Broadcast 255.255.255.255, RFC 1112)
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

  // Convert trailing dotted-quad IPv4 (e.g. ::ffff:127.0.0.1 or 64:ff9b::10.0.0.1) into two 16-bit hex groups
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

/**
 * Strict whitelist-first IPv6 check:
 * - Blocks ALL IPv4-mapped (::ffff:0:0/96), IPv4-translated (::ffff:0:0:0/96),
 *   IPv4-compatible (::/96), NAT64 well-known & local-use (64:ff9b::/96, 64:ff9b:1::/48,
 *   covering all RFC 6052 prefix lengths /32../96), 6to4 (2002::/16), Teredo & IETF
 *   protocol blocks (2001:0000::/23, including 2001::/32 Teredo, 2001:2::/48 Benchmarking,
 *   2001:10::/28 & 2001:20::/28 ORCHIDv1/v2), Documentation (2001:db8::/32),
 *   ULA (fc00::/7), Link-Local (fe80::/10), Multicast (ff00::/8), Loopback (::1),
 *   Unspecified (::), and Discard (100::/64).
 * - Permits ONLY globally routable IANA Global Unicast (2000::/3) outside special blocks.
 */
export function isPublicIPv6(ip: string): boolean {
  const g = expandIPv6ToGroups(ip);
  if (!g) {
    return false;
  }

  // Must reside inside IANA Global Unicast 2000::/3 (0x2000..0x3fff).
  // This automatically rejects ::, ::1, ::ffff:0:0/96 (IPv4-mapped),
  // 64:ff9b::/96 & 64:ff9b:1::/48 (NAT64), 100::/64 (Discard),
  // fc00::/7 (ULA), fe80::/10 (Link-Local), fec0::/10 (Site-Local), and ff00::/8 (Multicast).
  if ((g[0] & 0xe000) !== 0x2000) {
    return false;
  }

  // Reject 6to4 transition addresses (2002::/16, deprecated RFC 7526)
  if (g[0] === 0x2002) {
    return false;
  }

  // Reject IETF Protocol Assignments (2001:0000::/23 -> g[0] === 0x2001 && g[1] < 0x0200)
  // Covers Teredo (2001:0000::/32), Benchmarking (2001:0002::/48),
  // ORCHID (2001:0010::/28), ORCHIDv2 (2001:0020::/28), NAT64 discovery, etc.
  if (g[0] === 0x2001 && (g[1] & 0xfe00) === 0x0000) {
    return false;
  }

  // Reject Documentation prefix (2001:db8::/32, RFC 3849)
  if (g[0] === 0x2001 && g[1] === 0x0db8) {
    return false;
  }

  // Reject Direct Delegation AS112 Service (2620:4f:8000::/48, RFC 7534)
  if (g[0] === 0x2620 && g[1] === 0x004f && g[2] === 0x8000) {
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
 * Rejects bad schemes, embedded credentials, non-standard ports (allowing only 80 for HTTP
 * and 443 for HTTPS), internal hostnames, and private IP literals before any network call.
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

  const authorityMatch = candidate.match(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/([^/?#]*)/);
  if (authorityMatch && authorityMatch[1].includes("@")) {
    throw new SsrfError(
      "CREDENTIALS_NOT_ALLOWED",
      "Embedded credentials or '@' in URL authority are forbidden."
    );
  }

  // Strictly allow only port 80 on http: and port 443 on https: (note: URL normalizes default ports to "")
  if (parsed.port !== "") {
    const allowedExplicitPort = parsed.protocol === "http:" ? "80" : "443";
    if (parsed.port !== allowedExplicitPort) {
      throw new SsrfError(
        "NON_STANDARD_PORT",
        `Port ${parsed.port} is not allowed for ${parsed.protocol}. Only standard ports 80 (HTTP) and 443 (HTTPS) are permitted.`
      );
    }
  }

  const rawHost = parsed.hostname.replace(/^\[|\]$/g, "").replace(/\.+$/, "");
  if (!rawHost) {
    throw new SsrfError("INVALID_URL", "Target URL is missing a valid hostname.");
  }

  if (net.isIP(rawHost) !== 0) {
    if (!isPublicIp(rawHost)) {
      throw new SsrfError(
        "PRIVATE_IP_BLOCKED",
        `Target IP address (${rawHost}) is private, loopback, link-local, or reserved.`,
        403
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
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      reject(new Error(`DNS lookup timed out after ${DNS_LOOKUP_TIMEOUT_MS}ms`));
    }, DNS_LOOKUP_TIMEOUT_MS);

    dns
      .lookup(hostname, { all: true, verbatim: true })
      .then((res) => {
        clearTimeout(timer);
        resolve(res);
      })
      .catch((err) => {
        clearTimeout(timer);
        reject(err);
      });
  });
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
  const literalVersion = net.isIP(cleanHost);

  if (literalVersion === 4 || literalVersion === 6) {
    return {
      url: parsed,
      normalizedUrl: parsed.toString(),
      hostname: cleanHost,
      resolvedAddresses: [cleanHost],
      resolvedRecords: [{ address: cleanHost, family: literalVersion }],
    };
  }

  let records: Array<{ address: string; family: number }>;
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
  const resolvedRecords: DnsLookupRecord[] = [];

  for (const record of records) {
    const detectedFamily = record?.address ? net.isIP(record.address) : 0;
    if (!record?.address || (detectedFamily !== 4 && detectedFamily !== 6) || !isPublicIp(record.address)) {
      throw new SsrfError(
        "PRIVATE_IP_BLOCKED",
        `Hostname "${cleanHost}" resolved to a non-public IP address (${record?.address ?? "unknown"}). Request blocked by anti-SSRF policy.`,
        403
      );
    }
    resolvedAddresses.push(record.address);
    resolvedRecords.push({
      address: record.address,
      family: detectedFamily,
    });
  }

  return {
    url: parsed,
    normalizedUrl: parsed.toString(),
    hostname: cleanHost.toLowerCase(),
    resolvedAddresses,
    resolvedRecords,
  };
}

/**
 * Creates a DNS-rebinding-proof `net.LookupFunction` bound to a single validated hostname
 * and its pre-validated public IP records.
 *
 * Correctly handles both single-address callbacks (`callback(err, address, family)`)
 * and `options.all === true` array callbacks (`callback(err, [{ address, family }])`),
 * which Node.js v20+ Happy Eyeballs (`autoSelectFamily`) passes by default.
 */
export function createPinnedLookup(
  expectedHostname: string,
  validatedRecords: DnsLookupRecord[]
): net.LookupFunction {
  const normalizedExpected = expectedHostname
    .trim()
    .replace(/^\[|\]$/g, "")
    .replace(/\.+$/, "")
    .toLowerCase();

  if (validatedRecords.length === 0) {
    throw new SsrfError(
      "DNS_RESOLUTION_FAILED",
      `Cannot create pinned lookup for "${expectedHostname}" without validated records.`
    );
  }

  for (const rec of validatedRecords) {
    if (!isPublicIp(rec.address)) {
      throw new SsrfError(
        "PRIVATE_IP_BLOCKED",
        `Pinned lookup rejected non-public IP "${rec.address}".`,
        403
      );
    }
  }

  return ((
    hostname: string,
    options: unknown,
    callback?: unknown
  ) => {
    const actualCallback = (typeof options === "function" ? options : callback) as (
      err: NodeJS.ErrnoException | null,
      addressOrList?: string | LookupAddress[],
      family?: number
    ) => void;

    const opts: { family?: number | "IPv4" | "IPv6"; all?: boolean } =
      typeof options === "number"
        ? { family: options }
        : typeof options === "object" && options !== null
          ? (options as { family?: number | "IPv4" | "IPv6"; all?: boolean })
          : {};

    const normalizedRequested = hostname
      .trim()
      .replace(/^\[|\]$/g, "")
      .replace(/\.+$/, "")
      .toLowerCase();

    if (normalizedRequested !== normalizedExpected) {
      const mismatchErr = Object.assign(
        new SsrfError(
          "BLOCKED_HOSTNAME",
          `Pinned lookup blocked unexpected hostname "${hostname}" (expected "${expectedHostname}").`,
          403
        ),
        { code: "EACCES" }
      );
      actualCallback(mismatchErr);
      return;
    }

    const wantedFamily =
      opts.family === 4 || opts.family === "IPv4"
        ? 4
        : opts.family === 6 || opts.family === "IPv6"
          ? 6
          : 0;

    const matching =
      wantedFamily === 0
        ? validatedRecords
        : validatedRecords.filter((r) => r.family === wantedFamily);

    if (matching.length === 0) {
      const notFoundErr = Object.assign(new Error(`queryA/AAAA ENODATA ${hostname}`), {
        code: "ENOTFOUND",
      });
      if (opts.all) {
        actualCallback(notFoundErr, []);
      } else {
        actualCallback(notFoundErr);
      }
      return;
    }

    if (opts.all) {
      const list: LookupAddress[] = matching.map((r) => ({
        address: r.address,
        family: r.family,
      }));
      actualCallback(null, list);
      return;
    }

    const first = matching[0]!;
    actualCallback(null, first.address, first.family);
  }) as net.LookupFunction;
}

// Re-export synchronous in-memory rate-limit primitives for backward compatibility & unit tests
export {
  checkMemoryRateLimit as checkRateLimit,
  resetMemoryRateLimiter as resetRateLimiter,
  type RateLimitResult,
} from "@/lib/security/rate-limit";
