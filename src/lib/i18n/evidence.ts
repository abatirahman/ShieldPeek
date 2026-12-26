import type { Locale } from "@/lib/i18n/translations";

/**
 * Translates structural evidence wrapper labels (like `<missing>`, `Could not check`,
 * `<no record>`, `<empty>`, and port-80/TLS status descriptions) into Bahasa Indonesia
 * while leaving actual raw header values, cipher names, and DNS records untouched.
 */
export function localizeEvidence(rawEvidence: string, locale: Locale): string {
  if (locale !== "id") return rawEvidence;

  let text = rawEvidence;

  // Header & cookie placeholders
  text = text.replace(/: <missing>$/, ": <tidak ada>");
  text = text.replace(/<empty>/g, "<kosong>");
  text = text.replace(/<redacted \((\d+) chars\)>/g, "<disensor ($1 karakter)>");
  text = text.replace(/… \((\d+) chars\)/g, "… ($1 karakter)");
  text = text.replace(/^Could not check \((.+)\)$/, "Tidak dapat diperiksa ($1)");

  // Port 80 redirect evidence
  if (text === "Port 80 HTTP redirects (301/302/307/308) to https://") {
    return "Port 80 HTTP mengalihkan (301/302/307/308) ke https://";
  }
  if (text === "Port 80 probe timed out (could not check)") {
    return "Pemeriksaan port 80 mengalami timeout (tidak dapat diperiksa)";
  }
  if (text === "Port 80 HTTP did not redirect to https://") {
    return "Port 80 HTTP tidak mengalihkan ke https://";
  }
  if (text === "Port 80 closed (no plaintext HTTP listener)") {
    return "Port 80 tertutup (tidak ada listener HTTP biasa)";
  }

  // TLS evidence
  if (text === "Plaintext HTTP endpoint (no TLS transport)") {
    return "Endpoint HTTP biasa (tanpa transport TLS)";
  }
  if (text === "TLS handshake timed out or refused on port 443") {
    return "Handshake TLS mengalami timeout atau ditolak pada port 443";
  }
  text = text.replace(/ · Issuer=/g, " · Penerbit=");
  text = text.replace(/ · ValidUntil=/g, " · BerlakuHingga=");
  text = text.replace(/ · Trusted=yes$/g, " · Terpercaya=ya");
  text = text.replace(/ · Trusted=no/g, " · Terpercaya=tidak");

  // DNS evidence suffixes
  text = text.replace(/ -> <no record>$/, " -> <tidak ada record>");
  text = text.replace(/ -> <no v=spf1 record>$/, " -> <tidak ada record v=spf1>");
  text = text.replace(/ -> <no v=DMARC1 record>$/, " -> <tidak ada record v=DMARC1>");
  text = text.replace(
    / -> <could not check: resolver timeout or SERVFAIL>$/,
    " -> <tidak dapat diperiksa: timeout resolver atau SERVFAIL>"
  );

  return text;
}
