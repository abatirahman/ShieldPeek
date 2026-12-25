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

function escapeDoubleQuotes(val: string): string {
  return val.replace(/\\/g, "\\\\").replace(/"/g, '\\"');
}

function escapeSingleQuotes(val: string): string {
  return val.replace(/\\/g, "\\\\").replace(/'/g, "\\'");
}

function buildHelmetBlock(item: HeaderAuditItem): string | null {
  const map: Partial<Record<CoreHeaderKey, string>> = {
    "strict-transport-security": `  // Hardens: Strict-Transport-Security\n  strictTransportSecurity: {\n    maxAge: 63072000,\n    includeSubDomains: true,\n    preload: true,\n  },`,
    "content-security-policy": `  // Hardens: Content-Security-Policy\n  contentSecurityPolicy: {\n    directives: {\n      defaultSrc: ["'self'"],\n      scriptSrc: ["'self'"],\n      styleSrc: ["'self'", "'unsafe-inline'"],\n      imgSrc: ["'self'", "data:", "https:"],\n      objectSrc: ["'none'"],\n      baseUri: ["'self'"],\n      frameAncestors: ["'none'"],\n    },\n  },`,
    "x-frame-options": `  // Hardens: X-Frame-Options\n  frameguard: { action: "deny" },`,
    "x-content-type-options": `  // Hardens: X-Content-Type-Options\n  xContentTypeOptions: true,`,
    "referrer-policy": `  // Hardens: Referrer-Policy\n  referrerPolicy: { policy: "strict-origin-when-cross-origin" },`,
    "cross-origin-opener-policy": `  // Hardens: Cross-Origin-Opener-Policy\n  crossOriginOpenerPolicy: { policy: "same-origin" },`,
    "cross-origin-resource-policy": `  // Hardens: Cross-Origin-Resource-Policy\n  crossOriginResourcePolicy: { policy: "same-origin" },`,
  };

  return map[item.key] ?? null;
}

/**
 * Generates ready-to-paste remediation configs across 8 production stacks
 * STRICTLY for headers whose audit status is "fail" or "warn" (omitting all "pass" headers).
 */
export function generateSmartFixes(headers: HeaderAuditItem[]): Record<FixStackId, FixSnippet> {
  const actionable = headers.filter((h) => h.status !== "pass");
  const targetedHeaders = actionable.map((h) => h.headerName);

  if (actionable.length === 0) {
    const cleanMsg = "All 8 core HTTP security headers passed inspection. No configuration changes needed.";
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

  // 1. Nginx
  const nginxLines = [
    "# Add inside your server { ... } block",
    ...actionable.map(
      (h) => `add_header ${h.headerName} "${escapeDoubleQuotes(h.recommendedValue)}" always;`
    ),
  ];

  // 2. Apache (.htaccess)
  const apacheLines = [
    "<IfModule mod_headers.c>",
    ...actionable.map(
      (h) => `  Header always set ${h.headerName} "${escapeDoubleQuotes(h.recommendedValue)}"`
    ),
    "</IfModule>",
  ];

  // 3. Next.js (next.config.ts)
  const nextHeaderEntries = actionable
    .map(
      (h) =>
        `          {\n            key: "${h.headerName}",\n            value: "${escapeDoubleQuotes(h.recommendedValue)}",\n          },`
    )
    .join("\n");
  const nextjsCode = `import type { NextConfig } from "next";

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
  const vercelJsonObj = {
    headers: [
      {
        source: "/(.*)",
        headers: actionable.map((h) => ({
          key: h.headerName,
          value: h.recommendedValue,
        })),
      },
    ],
  };
  const vercelCode = JSON.stringify(vercelJsonObj, null, 2);

  // 5. Laravel Middleware
  const laravelSetters = actionable
    .map(
      (h) =>
        `        $response->headers->set('${h.headerName}', '${escapeSingleQuotes(h.recommendedValue)}');`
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

${laravelSetters}

        return $response;
    }
}`;

  // 6. Express (Helmet)
  const helmetBlocks = actionable
    .map((h) => buildHelmetBlock(h))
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
  const cfSetters = actionable
    .map(
      (h) =>
        `    headers.set("${h.headerName}", "${escapeDoubleQuotes(h.recommendedValue)}");`
    )
    .join("\n");
  const cloudflareCode = `export default {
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
    ...actionable.map(
      (h) => `    ${h.headerName} "${escapeDoubleQuotes(h.recommendedValue)}"`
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
