# ShieldPeek

**Stateless, Zero-Database Web Security Header, SSL/TLS & DNS Auditor** built with **Next.js (App Router)**, **TypeScript**, **Tailwind CSS v4**, and **Node.js Runtime (`node:http`, `node:https`, `node:tls` & `node:dns/promises`)**.

## Security & Architecture Highlights

- **Strict Anti-SSRF & DNS-Rebinding Defense (`src/lib/security/ssrf.ts` & `src/lib/audit/scanner.ts`)**:
  - Allows only `http:` (port `80`) and `https:` (port `443`); rejects embedded credentials, localhost, and internal domains.
  - Blocks private, loopback, link-local / cloud metadata (`169.254.0.0/16`), CGNAT (`100.64.0.0/10`), `0.0.0.0/8`, TEST-NET, multicast, reserved IPv4, and all non-Global-Unicast IPv6 ranges (including IPv4-mapped `::ffff:0:0/96`, 6to4 `2002::/16`, NAT64 `64:ff9b::/96` & `64:ff9b:1::/48`, Teredo, ORCHIDv2, ULA, and link-local).
  - Prevents TOCTOU DNS rebinding by connecting directly to the validated IP via a custom `lookup` callback (supporting Node's `options.all = true`) on `node:http`, `node:https`, and `node:tls` while preserving `Host` and TLS SNI (`servername`), with `agent: false` (zero pooled socket reuse across validated targets).
  - Enforces per-hop (`5s`) and total (`8s`) timeouts, max `5` redirects (re-validating DNS + IP pinning on every hop), `32 KB` max response header size, and `16 KB` max body read truncation.
- **Honest Completeness & Scoring (`src/lib/audit/scoring.ts`)**:
  - Distinguishes `"fail"` from `"unchecked"` (`Could not check`).
  - Withholds both score and grade (`Unscored`) when the main HTTP response times out, hits a WAF/bot challenge, is rate-limited (`429`), or returns a `5xx` server error.
  - Marks results `Incomplete` (withholding any letter grade) when a secondary check (`TLS`, `port-80 HTTP→HTTPS probe`, or `DNS`) times out, and labels the score `Provisional` (noting up to `10` points could still be deducted) if the port-80 probe could not be checked.

---

## Local Development

In `development` (`NODE_ENV !== "production"`), ShieldPeek uses a bounded in-memory sliding-window rate limiter automatically:

```bash
npm install
npm run dev
```

Open `http://localhost:3000`.

---

## Production Rate-Limiting Setup (Required)

In `production` (`NODE_ENV === "production"`), ShieldPeek **never silently falls back to per-instance memory** for rate limiting. If shared Upstash Redis / Vercel KV variables are missing or the Redis store fails/times out, ShieldPeek logs a `CRITICAL` error to `stderr` and **fails closed with `HTTP 503 Service Unavailable`** (`RATE_LIMIT_UNAVAILABLE`).

### 1. Provision Shared Redis / KV Store (Vercel Serverless)

1. In your **Vercel Dashboard**, open your project → **Storage** (or **Marketplace** → **Upstash → Upstash for Redis**) and create/connect a Redis database, **or** create a free Redis database at `https://console.upstash.com`.
2. Configure the REST environment variables on your production deployment (Vercel Marketplace sets these automatically when linked):

```bash
UPSTASH_REDIS_REST_URL="https://<your-endpoint>.upstash.io"
UPSTASH_REDIS_REST_TOKEN="<your-rest-token>"
```

*(Legacy Vercel KV aliases `KV_REST_API_URL` and `KV_REST_API_TOKEN` are also supported automatically.)*

### 2. Trusted Client IP Configuration

- **On Vercel (`VERCEL=1` set automatically by Vercel):** ShieldPeek trusts **only** `x-vercel-forwarded-for` (and Vercel's `x-real-ip`), which Vercel Edge overwrites and strips from client requests. Untrusted `x-forwarded-for` headers are ignored.
- **Self-Hosted Node.js / Docker behind a Reverse Proxy (Nginx / Cloudflare):** Set `TRUST_PROXY="1"` and `TRUSTED_IP_HEADER` to the exact header overwritten by your reverse proxy (for example `TRUSTED_IP_HEADER="cf-connecting-ip"` or `TRUSTED_IP_HEADER="x-real-ip"`), alongside `UPSTASH_REDIS_REST_URL` and `UPSTASH_REDIS_REST_TOKEN`.

### 3. Optional Defense-in-Depth: Vercel Firewall (WAF)

In **Vercel Dashboard → Firewall → Configure → Add Rule**, add an edge Rate Limiting rule matching Path `/api/scan` (starts with) to throttle abusive bursts at the CDN edge before serverless function execution.

---

## Verification

```bash
npm run lint
npx tsc --noEmit
npm test
npm run build
```
