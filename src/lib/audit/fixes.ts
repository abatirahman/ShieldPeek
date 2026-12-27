import { toReportOnlyCsp } from "@/lib/audit/scoring";
import type { CoreHeaderKey, FixSnippet, FixStackId, HeaderAuditItem } from "@/lib/audit/types";

export const FIX_STACK_ORDER: FixStackId[] = [
  "nginx",
  "apache",
  "nextjs",
  "vercel",
  "laravel",
  "express",
  "cloudflare",
  "caddy",
];

export interface SmartFixOptions {
  cspMode?: "report-only" | "enforce";
  hstsIncludeSubDomains?: boolean;
  hstsPreload?: boolean;
}

function resolveOptions(options?: SmartFixOptions): Required<SmartFixOptions> {
  const hstsPreload = Boolean(options?.hstsPreload);
  return {
    cspMode: options?.cspMode === "enforce" ? "enforce" : "report-only",
    hstsIncludeSubDomains: hstsPreload || Boolean(options?.hstsIncludeSubDomains),
    hstsPreload,
  };
}

function resolveHeaderOutput(
  item: HeaderAuditItem,
  opts: Required<SmartFixOptions>
): { headerName: string; value: string } {
  if (item.key === "content-security-policy") {
    if (opts.cspMode === "report-only") {
      return {
        headerName: "Content-Security-Policy-Report-Only",
        value: toReportOnlyCsp(item.recommendedValue),
      };
    }
    return {
      headerName: "Content-Security-Policy",
      value: item.recommendedValue,
    };
  }

  if (item.key === "strict-transport-security") {
    if (opts.hstsPreload) {
      return {
        headerName: item.headerName,
        value: "max-age=63072000; includeSubDomains; preload",
      };
    }
    if (opts.hstsIncludeSubDomains) {
      return {
        headerName: item.headerName,
        value: "max-age=86400; includeSubDomains",
      };
    }
    return {
      headerName: item.headerName,
      value: "max-age=86400",
    };
  }

  return {
    headerName: item.headerName,
    value: item.recommendedValue,
  };
}

function escapeDoubleQuotes(val: string): string {
  return val.replace(/\\/g, "\\\\").replace(/"/g, '\\"');
}

function escapeSingleQuotes(val: string): string {
  return val.replace(/\\/g, "\\\\").replace(/'/g, "\\'");
}

function buildHelmetBlock(
  item: HeaderAuditItem,
  opts: Required<SmartFixOptions>
): string | null {
  const hstsMaxAge = opts.hstsPreload ? 63072000 : 86400;
  const isReportOnly = opts.cspMode === "report-only";

  const map: Partial<Record<CoreHeaderKey, string>> = {
    "strict-transport-security": `  // Rollout HSTS (increase maxAge gradually: 86400 -> 604800 -> 31536000 -> 63072000)\n  strictTransportSecurity: {\n    maxAge: ${hstsMaxAge},\n    includeSubDomains: ${opts.hstsIncludeSubDomains},\n    preload: ${opts.hstsPreload},\n  },`,
    "content-security-policy": `  // ${isReportOnly ? "Report-Only mode (safe rollout — monitors violations without blocking)" : "ENFORCING mode (blocks violating scripts/styles immediately)"}\n  contentSecurityPolicy: {\n    reportOnly: ${isReportOnly},\n    directives: {\n      defaultSrc: ["'self'"],\n      scriptSrc: ["'self'"],\n      styleSrc: ["'self'", "'unsafe-inline'"],\n      imgSrc: ["'self'", "data:", "https:"],\n      fontSrc: ["'self'"],\n      objectSrc: ["'none'"],\n      baseUri: ["'self'"],\n      frameAncestors: ["'none'"],${isReportOnly ? "" : "\n      upgradeInsecureRequests: [],"}\n    },\n  },`,
    "x-frame-options": `  // Hardens: X-Frame-Options\n  frameguard: { action: "deny" },`,
    "x-content-type-options": `  // Hardens: X-Content-Type-Options\n  xContentTypeOptions: true,`,
    "referrer-policy": `  // Hardens: Referrer-Policy\n  referrerPolicy: { policy: "strict-origin-when-cross-origin" },`,
    "cross-origin-opener-policy": `  // Hardens: Cross-Origin-Opener-Policy (same-origin-allow-popups keeps OAuth/payment popups working; same-origin is stricter)\n  crossOriginOpenerPolicy: { policy: "same-origin-allow-popups" },`,
    "cross-origin-resource-policy": `  // Hardens: Cross-Origin-Resource-Policy\n  crossOriginResourcePolicy: { policy: "same-origin" },`,
  };

  return map[item.key] ?? null;
}

/**
 * Generates ready-to-paste remediation configs across 8 production stacks
 * STRICTLY for headers whose audit status is "fail" or "warn" (omitting "pass" and "unchecked" headers).
 *
 * Safe rollout defaults:
 * - Emits `Content-Security-Policy-Report-Only` (without `upgrade-insecure-requests`) by default.
 * - Defaults `Strict-Transport-Security` to `max-age=86400` without `includeSubDomains` or `preload`.
 */
export function generateSmartFixes(
  headers: HeaderAuditItem[],
  options?: SmartFixOptions
): Record<FixStackId, FixSnippet> {
  const opts = resolveOptions(options);
  const actionable = headers.filter((h) => h.status === "fail" || h.status === "warn");
  const allUnchecked = headers.length > 0 && headers.every((h) => h.status === "unchecked");
  const includesCsp = actionable.some((h) => h.key === "content-security-policy");
  const includesHsts = actionable.some((h) => h.key === "strict-transport-security");

  const resolvedPairs = actionable.map((h) => resolveHeaderOutput(h, opts));
  const targetedHeaders = resolvedPairs.map((p) => p.headerName);

  if (actionable.length === 0) {
    const cleanMsg = allUnchecked
      ? "Main HTTP response could not be checked. No header patch generated."
      : "All 8 core HTTP security headers passed inspection. No configuration changes needed.";

    return {
      nginx: {
        stack: "nginx",
        label: "Nginx",
        filename: "/etc/nginx/conf.d/security-headers.conf",
        language: "nginx",
        code: `# ${cleanMsg}`,
        targetedHeaders: [],
      },
      apache: {
        stack: "apache",
        label: "Apache (.htaccess)",
        filename: ".htaccess",
        language: "apache",
        code: `# ${cleanMsg}`,
        targetedHeaders: [],
      },
      nextjs: {
        stack: "nextjs",
        label: "Next.js",
        filename: "next.config.ts",
        language: "typescript",
        code: `// ${cleanMsg}`,
        targetedHeaders: [],
      },
      vercel: {
        stack: "vercel",
        label: "Vercel (vercel.json)",
        filename: "vercel.json",
        language: "json",
        code: `{\n  "_comment": "${cleanMsg}"\n}`,
        targetedHeaders: [],
      },
      laravel: {
        stack: "laravel",
        label: "Laravel",
        filename: "app/Http/Middleware/SecurityHeaders.php",
        language: "php",
        code: `<?php\n// ${cleanMsg}`,
        targetedHeaders: [],
      },
      express: {
        stack: "express",
        label: "Express (Helmet)",
        filename: "src/middleware/security.ts",
        language: "typescript",
        code: `// ${cleanMsg}`,
        targetedHeaders: [],
      },
      cloudflare: {
        stack: "cloudflare",
        label: "Cloudflare",
        filename: "cloudflare-worker-headers.js",
        language: "javascript",
        code: `// ${cleanMsg}`,
        targetedHeaders: [],
      },
      caddy: {
        stack: "caddy",
        label: "Caddy",
        filename: "Caddyfile",
        language: "caddyfile",
        code: `# ${cleanMsg}`,
        targetedHeaders: [],
      },
    };
  }

  const rolloutNotes: string[] = [];
  if (includesCsp) {
    rolloutNotes.push(
      opts.cspMode === "report-only"
        ? "CSP is in Report-Only mode (monitors violations without blocking)."
        : "WARNING: CSP is in ENFORCING mode (blocks violating resources immediately)."
    );
  }
  if (includesHsts && !opts.hstsPreload) {
    rolloutNotes.push(
      "HSTS starts at max-age=86400 (1 day; rescans still warn until max-age >= 31536000). Raise gradually: 86400 -> 604800 -> 31536000 -> 63072000."
    );
  }

  const hashComments = rolloutNotes.map((n) => `# ${n}`);
  const slashComments = rolloutNotes.map((n) => `// ${n}`);

  // 1. Nginx
  const nginxLines = [
    "# Add inside your server { ... } block",
    ...hashComments,
    ...resolvedPairs.map(
      (p) => `add_header ${p.headerName} "${escapeDoubleQuotes(p.value)}" always;`
    ),
  ];

  // 2. Apache (.htaccess)
  const apacheLines = [
    "<IfModule mod_headers.c>",
    ...hashComments.map((c) => `  ${c}`),
    ...resolvedPairs.map(
      (p) => `  Header always set ${p.headerName} "${escapeDoubleQuotes(p.value)}"`
    ),
    "</IfModule>",
  ];

  // 3. Next.js (next.config.ts)
  const nextHeaderEntries = resolvedPairs
    .map(
      (p) =>
        `          {\n            key: "${p.headerName}",\n            value: "${escapeDoubleQuotes(p.value)}",\n          },`
    )
    .join("\n");
  const nextjsCode = `${slashComments.length > 0 ? `${slashComments.join("\n")}\n` : ""}import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  async headers() {
    return [
      {
        source: "/(.*)",
        headers: [
${nextHeaderEntries}
        ],
      },
    ];
  },
};

export default nextConfig;`;

  // 4. Vercel (vercel.json)
  const vercelJsonObj: Record<string, unknown> = {
    ...(rolloutNotes.length > 0 ? { _rolloutNote: rolloutNotes.join(" ") } : {}),
    headers: [
      {
        source: "/(.*)",
        headers: resolvedPairs.map((p) => ({
          key: p.headerName,
          value: p.value,
        })),
      },
    ],
  };
  const vercelCode = JSON.stringify(vercelJsonObj, null, 2);

  // 5. Laravel Middleware
  const laravelSetters = resolvedPairs
    .map(
      (p) =>
        `        $response->headers->set('${p.headerName}', '${escapeSingleQuotes(p.value)}');`
    )
    .join("\n");
  const laravelCode = `<?php

namespace App\\Http\\Middleware;

use Closure;
use Illuminate\\Http\\Request;
use Symfony\\Component\\HttpFoundation\\Response;

class SecurityHeaders
{
    public function handle(Request $request, Closure $next): Response
    {
        /** @var Response $response */
        $response = $next($request);

${slashComments.length > 0 ? `${slashComments.map((c) => `        ${c}`).join("\n")}\n` : ""}${laravelSetters}

        return $response;
    }
}`;

  // 6. Express (Helmet)
  const helmetBlocks = actionable
    .map((h) => buildHelmetBlock(h, opts))
    .filter((b): b is string => b !== null);
  const permissionsItem = actionable.find((h) => h.key === "permissions-policy");

  const expressParts: string[] = [];
  if (helmetBlocks.length > 0) {
    expressParts.push(`import helmet from "helmet";`);
  }
  expressParts.push(`import type { Express } from "express";\n`);
  expressParts.push(`export function applySecurityHeaders(app: Express): void {`);
  if (helmetBlocks.length > 0) {
    expressParts.push(
      `  app.use(\n    helmet({\n      // Only enable remediation for missing/weak headers:\n${helmetBlocks
        .map((b) => "    " + b.replace(/\n/g, "\n    "))
        .join("\n")}\n    })\n  );`
    );
  }
  if (permissionsItem) {
    expressParts.push(
      `  app.use((_req, res, next) => {\n    res.setHeader("${permissionsItem.headerName}", "${escapeDoubleQuotes(permissionsItem.recommendedValue)}");\n    next();\n  });`
    );
  }
  expressParts.push(`}`);
  const expressCode = expressParts.join("\n");

  // 7. Cloudflare (Workers / Transform Rule Header Patch)
  const cfSetters = resolvedPairs
    .map(
      (p) =>
        `    headers.set("${p.headerName}", "${escapeDoubleQuotes(p.value)}");`
    )
    .join("\n");
  const cloudflareCode = `${slashComments.length > 0 ? `${slashComments.join("\n")}\n` : ""}export default {
  async fetch(request, env) {
    const response = await fetch(request);
    const headers = new Headers(response.headers);

${cfSetters}

    return new Response(response.body, {
      status: response.status,
      statusText: response.statusText,
      headers,
    });
  },
};`;

  // 8. Caddy (Caddyfile)
  const caddyLines = [
    "example.com {",
    "  header {",
    ...hashComments.map((c) => `    ${c}`),
    ...resolvedPairs.map(
      (p) => `    ${p.headerName} "${escapeDoubleQuotes(p.value)}"`
    ),
    "  }",
    "}",
  ];

  return {
    nginx: {
      stack: "nginx",
      label: "Nginx",
      filename: "/etc/nginx/conf.d/security-headers.conf",
      language: "nginx",
      code: nginxLines.join("\n"),
      targetedHeaders,
    },
    apache: {
      stack: "apache",
      label: "Apache (.htaccess)",
      filename: ".htaccess",
      language: "apache",
      code: apacheLines.join("\n"),
      targetedHeaders,
    },
    nextjs: {
      stack: "nextjs",
      label: "Next.js",
      filename: "next.config.ts",
      language: "typescript",
      code: nextjsCode,
      targetedHeaders,
    },
    vercel: {
      stack: "vercel",
      label: "Vercel (vercel.json)",
      filename: "vercel.json",
      language: "json",
      code: vercelCode,
      targetedHeaders,
    },
    laravel: {
      stack: "laravel",
      label: "Laravel",
      filename: "app/Http/Middleware/SecurityHeaders.php",
      language: "php",
      code: laravelCode,
      targetedHeaders,
    },
    express: {
      stack: "express",
      label: "Express (Helmet)",
      filename: "src/middleware/security.ts",
      language: "typescript",
      code: expressCode,
      targetedHeaders,
    },
    cloudflare: {
      stack: "cloudflare",
      label: "Cloudflare",
      filename: "cloudflare-worker-headers.js",
      language: "javascript",
      code: cloudflareCode,
      targetedHeaders,
    },
    caddy: {
      stack: "caddy",
      label: "Caddy",
      filename: "Caddyfile",
      language: "caddyfile",
      code: caddyLines.join("\n"),
      targetedHeaders,
    },
  };
}
