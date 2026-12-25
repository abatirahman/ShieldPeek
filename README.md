# ShieldPeek

**Stateless, Zero-Database Web Security Header, SSL/TLS & DNS Auditor** built with **Next.js (App Router)**, **TypeScript**, **Tailwind CSS v4**, and **Node.js Runtime (`node:tls` & `node:dns/promises`)**. Ready for 1-click deployment to **Vercel**.

## Capabilities

- **Strict Anti-SSRF Defense (`src/lib/security/ssrf.ts`)**:
  - Allows only `http:` and `https:` on standard ports (`80`, `443`), rejects embedded credentials and internal/localhost hostnames.
  - Resolves all `A`/`AAAA` DNS records and blocks private, loopback, link-local/cloud-metadata (`169.254.169.254`), CGNAT, multicast, reserved, and IPv4-mapped IPv6 addresses (`::ffff:127.0.0.1`, etc.).
  - Re-validates every manual HTTP redirect hop (max 5 hops, 8-second total timeout) plus per-IP in-memory rate limiting.
- **4 Real Security Audit Layers (`src/lib/audit/scanner.ts` & `scoring.ts`)**:
  1. **8 Core HTTP Security Headers**: `Strict-Transport-Security`, `Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, `Cross-Origin-Opener-Policy`, and `Cross-Origin-Resource-Policy`.
  2. **Leakage & Cookie Audit**: Flags version-leaking headers (`Server`, `X-Powered-By`, `X-AspNet-Version`) and audits `Set-Cookie` flags (`Secure`, `HttpOnly`, `SameSite`, `__Host-`/`__Secure-`).
  3. **Live SSL/TLS Certificate Inspector (`node:tls`)**: Negotiated protocol (`TLSv1.3`/`TLSv1.2`), cipher suite, CA issuer, subject, validity countdown, SAN count, and HTTP → HTTPS upgrade check.
  4. **DNS Security Check (`node:dns/promises`)**: Authoritative `CAA`, `SPF` (`v=spf1`), and `DMARC` (`_dmarc.<domain>`) verification.
- **Dynamic 8-Stack Smart Fix Generator (`src/lib/audit/fixes.ts`)**:
  - Generates copy-paste configs **strictly for missing or weak headers** across **Nginx**, **Apache (`.htaccess`)**, **Next.js**, **Vercel (`vercel.json`)**, **Laravel**, **Express (Helmet)**, **Cloudflare**, and **Caddy**.
- **Modern Security Dashboard**:
  - High-contrast Dark Mode (`#090d16`) + Light Mode toggle, bilingual **English (`EN`) / Bahasa Indonesia (`ID`)**, Side-by-Side Domain Comparison (`/?url=a.com&compare=b.com`), Shareable URLs, and `.md` / `.json` report exports.

## Local Development

```bash
npm install
npm run dev
```

Open `http://localhost:3000`.

## Verification

```bash
npm test
npm run build
```
