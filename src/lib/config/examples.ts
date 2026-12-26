export const QUICK_TLD_SUFFIXES = [".com", ".id", ".my.id", ".biz.id"] as const;

export type QuickTldSuffix = (typeof QUICK_TLD_SUFFIXES)[number];

const COMPOUND_AND_SINGLE_TLD_REGEX =
  /\.(?:my\.id|biz\.id|co\.id|or\.id|ac\.id|sch\.id|web\.id|go\.id|net\.id|[a-z]{2,15})$/i;

/**
 * Appends a TLD suffix to the current domain input, or replaces an existing
 * TLD suffix while preserving any leading scheme (`https://`), port (`:8443`),
 * and trailing path/query/hash.
 */
export function applyTldSuffix(currentInput: string, suffix: string): string {
  const trimmed = currentInput.trim();
  if (!trimmed) {
    return "";
  }

  const schemeMatch = trimmed.match(/^(https?:\/\/)/i);
  const scheme = schemeMatch ? schemeMatch[1] : "";
  const afterScheme = scheme ? trimmed.slice(scheme.length) : trimmed;

  const slashIdx = afterScheme.search(/[/?#]/);
  const authorityPart = slashIdx >= 0 ? afterScheme.slice(0, slashIdx) : afterScheme;
  const restPart = slashIdx >= 0 ? afterScheme.slice(slashIdx) : "";

  const portMatch = authorityPart.match(/^(.*?)(:\d+)$/);
  const hostRaw = portMatch ? portMatch[1] : authorityPart;
  const portPart = portMatch ? portMatch[2] : "";

  const cleanHost = hostRaw.replace(/\.+$/, "");
  if (!cleanHost) {
    return `${scheme}${suffix}${portPart}${restPart}`;
  }

  const withoutTld = cleanHost.replace(COMPOUND_AND_SINGLE_TLD_REGEX, "");
  const baseHost = withoutTld || cleanHost;
  return `${scheme}${baseHost}${suffix}${portPart}${restPart}`;
}
