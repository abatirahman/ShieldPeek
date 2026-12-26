<div align="center">

# ShieldPeek

**Live HTTP Security Header, TLS/SSL & DNS Auditor with Safe-Rollout Remediation**

<p align="center">
  <a href="https://shieldpeek.vercel.app"><img src="https://img.shields.io/badge/Live_Demo-shieldpeek.vercel.app-4F2BD9?style=flat-square" alt="Live Demo" /></a>
  <a href="https://nextjs.org/"><img src="https://img.shields.io/badge/Next.js-16.5-1B1B3A?style=flat-square&logo=next.js&logoColor=white" alt="Next.js" /></a>
  <a href="https://www.typescriptlang.org/"><img src="https://img.shields.io/badge/TypeScript-5-3178C6?style=flat-square&logo=typescript&logoColor=white" alt="TypeScript" /></a>
  <a href="https://vitest.dev/"><img src="https://img.shields.io/badge/Vitest-59_Passing-15803D?style=flat-square&logo=vitest&logoColor=white" alt="Vitest" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-FFC93C?style=flat-square" alt="License: MIT" /></a>
</p>

<br />

<img width="2688" height="1512" alt="shieldpeek" src="https://github.com/user-attachments/assets/b5b7694a-9cae-4531-b597-f98edc685f11" />


[Try Live App](https://shieldpeek.vercel.app) · [Scoring Methodology](https://shieldpeek.vercel.app/methodology) · [Privacy](https://shieldpeek.vercel.app/privacy) · [Report an Issue](https://github.com/abatirahman/ShieldPeek/issues)

</div>

---

## Overview

**ShieldPeek** is a fast web security auditing tool built using Next.js 16. Enter any public domain or compare two domains side-by-side do instantly check HTTP security headers, cookie flags, TLS/SSL handshakes, and DNS anti-spoofing records. You can then generate remediation configurations ready for copy-pasting, tailored to your specific tech stack all without affecting your production environment.

---

## What ShieldPeek Audits

| Layer | Checks Included |
| :--- | :--- |
| **HTTP Security Headers** | 8 core controls (`Content-Security-Policy`, `Strict-Transport-Security`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, `COOP`, `CORP`) + server version leakage (`Server`, `X-Powered-By`, etc.) |
| **Cookie Security** | `Secure`, `HttpOnly`, and `SameSite` flag analysis on `Set-Cookie` headers, with smart exemptions for JS-readable anti-CSRF tokens (`XSRF-TOKEN`, `CSRF-TOKEN`, etc.) and masked values in exports |
| **TLS / SSL Handshake** | Live Node.js TLS socket inspection: protocol version (`TLSv1.3` / `TLSv1.2`), cipher suite, issuer, certificate validity countdown, and HTTP-to-HTTPS enforcement |
| **DNS Anti-Spoofing** | Live lookups for **CAA**, **SPF (`TXT`)**, and **DMARC (`_dmarc`)** records |
| **8-Stack Smart Fixes** | Copy-paste snippets for **Nginx, Apache, Next.js, Vercel, Laravel, Express (Helmet), Cloudflare, and Caddy**—defaulting safely to `Content-Security-Policy-Report-Only` (without `upgrade-insecure-requests`) and staged HSTS rollout (`max-age=86400`), with explicit opt-ins and warnings for enforcing CSP, `includeSubDomains`, and `preload` |

---

## Security & Architecture Highlights

- **DNS-Pinned Transport & Anti-SSRF:** Uses custom `node:http`, `node:https`, and `node:tls` lookups to pin resolved IPs per request and block private/loopback/link-local IPv4 & IPv6 ranges (including across redirect hops) to prevent DNS rebinding and SSRF.
- **Real-Time SSE Streaming:** `GET /api/scan/stream` shares identical validation, audit execution, and rate limiting with `POST /api/scan`, streaming real scan stages and aborting sockets immediately on client disconnect.
- **Per-Request Nonce CSP (`A+ 100/100` Self-Posture):** Enforces a cryptographic per-request nonce CSP via Next.js 16 `src/proxy.ts` (`'strict-dynamic'`, no `'unsafe-inline'` or `'unsafe-eval'` for scripts in production) alongside strict security headers.
- **Export & Share Safely:** Export audit reports as **Markdown (`.md`)** or **JSON (`.json`)** with cookie values redacted, and share `/?url=...` links as pre-fill only (never auto-scanning, with `noindex` metadata).

---

## Data Transparency & Privacy

ShieldPeek is designed to minimize data retention:

- **No Scan History Database:** Audit results are computed on demand and never persisted to a database.
- **No Analytics or Tracking Scripts:** Zero third-party trackers or marketing pixels.
- **Privacy-Preserving Rate Limiting:** Production rate limiting uses Upstash Redis with a **60-second TTL** keyed by a truncated **HMAC-SHA256 hash** of the client IP (`shieldpeek:rl:<hmac>:<window>`)—raw IP addresses are never stored in Redis.
- **Minimal Browser Storage:** `localStorage` stores only your language preference (`shieldpeek_locale`).

> **Scope & Limitations:** A high ShieldPeek score confirms strong HTTP/TLS/DNS hardening—it does **not** guarantee a site is free from application-level vulnerabilities (such as SQLi, IDOR, auth flaws, or business-logic bugs). See [`/methodology`](https://shieldpeek.vercel.app/methodology) for full scoring weights and limitations.

---

## Tech Stack

- **Framework:** Next.js 16.5 (App Router, Turbopack, `proxy.ts`) + React 19 + TypeScript
- **Styling & Motion:** Tailwind CSS v4, `motion/react` (with `reducedMotion="user"`), self-hosted Plus Jakarta Sans & IBM Plex Mono
- **Rate Limiting:** Upstash Redis (REST API) with fail-closed production guard
- **Testing:** Vitest (`59` unit tests across scoring, SSRF, smart fixes, TLD helpers, SSE client, and rate-limit hashing)

---

## Local Development

### Prerequisites
- Node.js `20+`
- npm `10+`

### Setup

```bash
git clone [https://github.com/abatirahman/ShieldPeek.git](https://github.com/abatirahman/ShieldPeek.git)
cd ShieldPeek
npm install
```

Create a `.env.local` file (optional in `next dev`, required for production `next start`):

```env
UPSTASH_REDIS_REST_URL="[https://your-instance.upstash.io](https://your-instance.upstash.io)"
UPSTASH_REDIS_REST_TOKEN="your-upstash-rest-token"
RATE_LIMIT_SALT="your-random-32-byte-hex-secret"
NEXT_PUBLIC_SITE_URL="http://localhost:3000"
```

Generate a strong `RATE_LIMIT_SALT`:

```bash
openssl rand -hex 32
```

Run locally:

```bash
npm run dev
```

### Verification Commands

```bash
npm run lint
npx tsc --noEmit
npm test
npm run build
```

---

## License

Licensed under the [MIT License](LICENSE).

Built by **Ikhwanul Fahmy** ([@abatirahman](https://github.com/abatirahman)).
