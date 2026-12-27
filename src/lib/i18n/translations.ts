import type { CoreHeaderKey } from "@/lib/audit/types";

export type Locale = "en" | "id";

export interface HeaderTranslation {
  title: string;
  attackVector: string;
  whyItMatters: string;
  recommendationNote: string;
}

export interface TranslationDictionary {
  meta: {
    tagline: string;
    statelessBadge: string;
  };
  nav: {
    singleScan: string;
    compareMode: string;
    themeLight: string;
    themeDark: string;
    githubReady: string;
  };
  hero: {
    eyebrow: string;
    titleStart: string;
    titleHighlight: string;
    subtitle: string;
    singleSiteTab: string;
    compareTab: string;
    tldHelperLabel: string;
    tldEmptyHint: string;
    sharedPrefillHint: string;
    primaryPlaceholder: string;
    comparePlaceholder: string;
    scanButton: string;
    scanningButton: string;
    compareButton: string;
    enableCompare: string;
    disableCompare: string;
    quickExamples: string;
  };
  whatWeCheck: {
    title: string;
    subtitle: string;
    headersCategory: string;
    tlsCategory: string;
    dnsCategory: string;
    cookiesCategory: string;
    fixesCategory: string;
  };
  stages: {
    title: string;
    dns_validation: string;
    http_headers: string;
    tls_handshake: string;
    dns_records: string;
    complete: string;
    running: string;
    done: string;
    unchecked: string;
    pending: string;
  };
  resultSections: {
    priorityFixesTitle: string;
    priorityFixesSubtitle: string;
    noPriorityFixes: string;
    showAllFixes: string;
    showTopFixes: string;
    viewDetail: string;
    categoryDetailsTitle: string;
    categoryDetailsSubtitle: string;
    headersCategory: string;
    serverLeaksCategory: string;
    cookiesCategory: string;
    tlsCategory: string;
    dnsCategory: string;
    rawHeadersToggle: string;
    showRawHeaders: string;
    hideRawHeaders: string;
  };
  features: {
    headersTitle: string;
    headersDesc: string;
    tlsTitle: string;
    tlsDesc: string;
    dnsTitle: string;
    dnsDesc: string;
    fixesTitle: string;
    fixesDesc: string;
  };
  summary: {
    executiveSummary: string;
    securityScore: string;
    outOf100: string;
    responseTime: string;
    scannedAtLabel: string;
    finalUrl: string;
    tlsProtocol: string;
    certExpiry: string;
    daysLeft: string;
    expired: string;
    notApplicable: string;
    copyShareLink: string;
    copiedLink: string;
    exportMd: string;
    exportJson: string;
    redirectsFollowed: string;
    directConnection: string;
    passedHeaders: string;
    issuesFound: string;
    allClear: string;
    incompleteBadge: string;
    incompleteNoticeTitle: string;
    provisionalBadge: string;
    unscoredBadge: string;
    unscoredNoticeTitle: string;
    noHttpStatus: string;
    scoreScopeNote: string;
  };
  tabs: {
    headersCookies: string;
    tlsDns: string;
    smartFixes: string;
    rawHeaders: string;
  };
  status: {
    pass: string;
    warn: string;
    fail: string;
    unchecked: string;
    present: string;
    missing: string;
    error: string;
  };
  severity: {
    label: string;
    high: string;
    medium: string;
    low: string;
    info: string;
  };
  findingFields: {
    rawEvidence: string;
    fixLabel: string;
    referenceLabel: string;
    cspReportOnlyNote: string;
  };
  headersSection: {
    coreHeadersTitle: string;
    coreHeadersSubtitle: string;
    currentValue: string;
    notSet: string;
    recommendedValue: string;
    prevents: string;
    whyItMatters: string;
    points: string;
    leakageTitle: string;
    leakageSubtitle: string;
    noLeaksDetected: string;
    cookiesTitle: string;
    cookiesSubtitle: string;
    noCookiesDetected: string;
    cookieFlags: string;
  };
  tlsSection: {
    certInspectorTitle: string;
    certInspectorSubtitle: string;
    tlsUnavailable: string;
    protocol: string;
    cipherSuite: string;
    issuer: string;
    subject: string;
    validFrom: string;
    validTo: string;
    validityTimeline: string;
    sanCount: string;
    httpToHttps: string;
    enforced: string;
    notEnforced: string;
    trustedCert: string;
    untrustedCert: string;
    dnsTitle: string;
    dnsSubtitle: string;
    caaDesc: string;
    spfDesc: string;
    dmarcDesc: string;
    noRecordsFound: string;
  };
  fixesSection: {
    title: string;
    subtitle: string;
    allHeadersPassingTitle: string;
    allHeadersPassingDesc: string;
    copyCode: string;
    copiedCode: string;
    targetingHeaders: string;
    configFileLabel: string;
    cspModeLabel: string;
    cspReportOnlyLabel: string;
    cspEnforceLabel: string;
    cspEnforceWarning: string;
    hstsRolloutNote: string;
    hstsIncludeSubDomainsLabel: string;
    hstsIncludeSubDomainsWarning: string;
    hstsPreloadLabel: string;
    hstsPreloadWarning: string;
  };
  rawSection: {
    title: string;
    subtitle: string;
    searchPlaceholder: string;
    headerColumn: string;
    valueColumn: string;
    sortAsc: string;
    sortDesc: string;
    noMatch: string;
    copyRaw: string;
  };
  compare: {
    title: string;
    subtitle: string;
    winner: string;
    tied: string;
    noWinnerNotice: string;
    leadBadge: string;
    metricColumn: string;
    overallGrade: string;
    numericScore: string;
    responseLatency: string;
    tlsVersion: string;
    certDaysLeft: string;
    httpsRedirect: string;
    infoLeaks: string;
    insecureCookies: string;
    dnsCaa: string;
    dnsSpf: string;
    dnsDmarc: string;
    inspectTargetA: string;
    inspectTargetB: string;
    leaksCount: string;
    clean: string;
    daysUnit: string;
  };
  errors: {
    scanFailed: string;
    tryAgain: string;
    rateLimitedTitle: string;
    rateLimitedDetail: string;
    serviceUnavailableTitle: string;
    serviceUnavailableDetail: string;
  };
  footer: {
    builtWith: string;
    privacyNote: string;
    methodologyLink: string;
    privacyLink: string;
    termsLink: string;
  };
  headerDetails: Record<CoreHeaderKey, HeaderTranslation>;
}

export const translations: Record<Locale, TranslationDictionary> = {
  en: {
    meta: {
      tagline: "Web Security Header, SSL/TLS & DNS Auditor",
      statelessBadge: "Live Security Check",
    },
    nav: {
      singleScan: "Single Audit",
      compareMode: "Compare Domains",
      themeLight: "Light",
      themeDark: "Dark",
      githubReady: "Live Check",
    },
    hero: {
      eyebrow: "Real-Time Application Security Posture Audit",
      titleStart: "How secure is your site's setup?",
      titleHighlight: "",
      subtitle:
        "Check HTTP headers, TLS and DNS, then get the config to fix them.",
      singleSiteTab: "Single site",
      compareTab: "Compare",
      tldHelperLabel: "Domain suffix:",
      tldEmptyHint: "Type a site name first (for example: namasitus), then pick a domain suffix.",
      sharedPrefillHint:
        "Domain pre-filled from shared link. Press Audit Target (or Compare Both) to start the scan.",
      primaryPlaceholder: "namasitus.my.id",
      comparePlaceholder: "pembanding.my.id",
      scanButton: "Audit Target",
      scanningButton: "Auditing...",
      compareButton: "Compare Both",
      enableCompare: "Compare Mode",
      disableCompare: "Single Mode",
      quickExamples: "Domain suffix:",
    },
    whatWeCheck: {
      title: "What we check",
      subtitle: "Four live security checks run in one pass without saving your scan history.",
      headersCategory: "Headers",
      tlsCategory: "TLS",
      dnsCategory: "DNS",
      cookiesCategory: "Cookies",
      fixesCategory: "Smart Fixes",
    },
    stages: {
      title: "Live Audit Progress",
      dns_validation: "Validating target address",
      http_headers: "Inspecting HTTP Headers",
      tls_handshake: "Checking TLS & Port 80",
      dns_records: "Querying CAA, SPF & DMARC",
      complete: "Finalizing Audit Score",
      running: "Running",
      done: "Done",
      unchecked: "Could not check",
      pending: "Queued",
    },
    resultSections: {
      priorityFixesTitle: "Priority Fixes",
      priorityFixesSubtitle:
        "Top missing or weak controls sorted by security impact — click any row to jump to its details.",
      noPriorityFixes:
        "No priority header, cookie, TLS, or DNS weaknesses require immediate action.",
      showAllFixes: "Show all",
      showTopFixes: "Show top 3",
      viewDetail: "Details",
      categoryDetailsTitle: "Category Details",
      categoryDetailsSubtitle:
        "Full inspection breakdown grouped by Headers, Server Leaks, Cookies, TLS, and DNS.",
      headersCategory: "Headers",
      serverLeaksCategory: "Server Leaks",
      cookiesCategory: "Cookies",
      tlsCategory: "TLS",
      dnsCategory: "DNS",
      rawHeadersToggle: "Raw HTTP Response Headers",
      showRawHeaders: "Show raw headers",
      hideRawHeaders: "Hide raw headers",
    },
    features: {
      headersTitle: "8 Core Security Headers + Cookies",
      headersDesc:
        "Deep directive parsing for CSP, HSTS, Framing, MIME sniffing, Cross-Origin isolation, Set-Cookie flags, and banner version leaks.",
      tlsTitle: "Live TLS Certificate Check",
      tlsDesc:
        "Inspects negotiated TLSv1.3/1.2 protocol, AEAD cipher suite, X.509 issuer chain, SAN count, expiry countdown, and HTTP→HTTPS enforcement.",
      dnsTitle: "DNS Trust & Anti-Spoofing",
      dnsDesc:
        "Queries authoritative CAA certificate policies, SPF sender policies, and _dmarc records to detect domain spoofing exposure.",
      fixesTitle: "Dynamic 8-Stack Smart Fixes",
      fixesDesc:
        "Generates drop-in remediation snippets exclusively for missing or weak headers across Nginx, Apache, Next.js, Vercel, Laravel, Express, Cloudflare & Caddy.",
    },
    summary: {
      executiveSummary: "Executive Audit Summary",
      securityScore: "Security Score",
      outOf100: "/ 100",
      responseTime: "Latency",
      scannedAtLabel: "Scanned",
      finalUrl: "Final Endpoint",
      tlsProtocol: "TLS / Cipher",
      certExpiry: "Certificate Validity",
      daysLeft: "days left",
      expired: "Expired",
      notApplicable: "N/A",
      copyShareLink: "Copy Share Link",
      copiedLink: "Link Copied",
      exportMd: "Export .md",
      exportJson: "Export .json",
      redirectsFollowed: "redirect hop(s)",
      directConnection: "Direct 0-hop",
      passedHeaders: "headers passed",
      issuesFound: "header issue(s) to harden",
      allClear: "All 8 core headers hardened",
      incompleteBadge: "Incomplete",
      incompleteNoticeTitle: "Some secondary checks could not be completed (grade withheld):",
      provisionalBadge: "Provisional",
      unscoredBadge: "Unscored",
      unscoredNoticeTitle: "Main HTTP response could not be checked (no score or grade):",
      noHttpStatus: "No HTTP Response",
      scoreScopeNote:
        "Score reflects HTTP security headers, server leaks, cookie flags, and HTTP→HTTPS redirect only. TLS certificate details and DNS records (CAA, SPF, DMARC) are reported for visibility and are not included in the 0–100 score.",
    },
    tabs: {
      headersCookies: "Security Headers & Cookies",
      tlsDns: "SSL/TLS & DNS",
      smartFixes: "Smart Fixes",
      rawHeaders: "Raw Headers",
    },
    status: {
      pass: "PASS",
      warn: "WARN",
      fail: "FAIL",
      unchecked: "COULD NOT CHECK",
      present: "CONFIGURED",
      missing: "MISSING",
      error: "COULD NOT CHECK",
    },
    severity: {
      label: "Severity",
      high: "High",
      medium: "Medium",
      low: "Low",
      info: "Info",
    },
    findingFields: {
      rawEvidence: "Raw Evidence",
      fixLabel: "Recommended Fix",
      referenceLabel: "Reference",
      cspReportOnlyNote:
        "Rollout tip: Deploy as Content-Security-Policy-Report-Only first to monitor violations without breaking pages before enforcing Content-Security-Policy.",
    },
    headersSection: {
      coreHeadersTitle: "HTTP Security Headers (8 Core Controls)",
      coreHeadersSubtitle:
        "Click any row to inspect the current directive value, attack vector prevented, and hardening recommendation.",
      currentValue: "Current Header Value",
      notSet: "Not sent by server",
      recommendedValue: "Recommended Policy",
      prevents: "Mitigates",
      whyItMatters: "Security Impact",
      points: "pts",
      leakageTitle: "Server Fingerprint & Info Leakage",
      leakageSubtitle:
        "Checks Server, X-Powered-By, and X-AspNet-Version headers for exposed software version numbers.",
      noLeaksDetected:
        "Zero version-leaking headers detected. Server technology stack is cleanly obfuscated.",
      cookiesTitle: "Cookie Security Audit (Set-Cookie)",
      cookiesSubtitle:
        "Audits Secure, HttpOnly, SameSite, and prefix attributes on every cookie returned during the HTTP handshake.",
      noCookiesDetected:
        "No Set-Cookie headers were returned on the initial response.",
      cookieFlags: "Attributes",
    },
    tlsSection: {
      certInspectorTitle: "SSL / TLS Certificate & Transport Inspector",
      certInspectorSubtitle:
        "Verified directly via Node.js TLS socket handshake against port 443.",
      tlsUnavailable: "TLS certificate data is unavailable for this endpoint.",
      protocol: "Negotiated Protocol",
      cipherSuite: "Cipher Suite",
      issuer: "Certificate Authority (Issuer)",
      subject: "Subject Common Name",
      validFrom: "Issued On",
      validTo: "Expires On",
      validityTimeline: "Certificate Lifespan Remaining",
      sanCount: "Subject Alt Names (SANs)",
      httpToHttps: "HTTP → HTTPS Upgrade",
      enforced: "Enforced (Redirects to HTTPS)",
      notEnforced: "Not Enforced",
      trustedCert: "Trusted CA Chain",
      untrustedCert: "Untrusted / Self-Signed",
      dnsTitle: "DNS Security & Domain Anti-Spoofing",
      dnsSubtitle:
        "Authoritative DNS lookups for certificate issuance restriction (CAA) and email domain spoofing protection (SPF & DMARC).",
      caaDesc:
        "Restricts which Certificate Authorities are permitted to issue TLS certificates for this domain.",
      spfDesc:
        "Specifies authorized mail servers via TXT (v=spf1) to prevent forged sender addresses.",
      dmarcDesc:
        "Defines enforcement policy at _dmarc.<domain> (v=DMARC1) for unauthorized email spoofing.",
      noRecordsFound: "No matching DNS records published.",
    },
    fixesSection: {
      title: "Dynamic Smart Fix Generator",
      subtitle:
        "Generated strictly for missing or weak headers detected in this scan — safe rollout defaults are enabled automatically.",
      allHeadersPassingTitle: "Zero Header Remediation Needed!",
      allHeadersPassingDesc:
        "All 8 core HTTP security headers passed inspection on this target. No configuration patch is required.",
      copyCode: "Copy Config",
      copiedCode: "Copied!",
      targetingHeaders: "Hardening headers:",
      configFileLabel: "Target file:",
      cspModeLabel: "CSP Mode",
      cspReportOnlyLabel: "Report-Only (Recommended)",
      cspEnforceLabel: "Enforce (Blocking)",
      cspEnforceWarning:
        "Warning: Enforcing Content-Security-Policy blocks violating scripts and styles immediately. Test in Report-Only mode first to avoid breaking your site.",
      hstsRolloutNote:
        "HSTS starts at max-age=86400 (1 day). A rescan will still warn until max-age is raised to at least 31536000 (1 year): 86400 → 604800 → 31536000 → 63072000.",
      hstsIncludeSubDomainsLabel: "Include includeSubDomains",
      hstsIncludeSubDomainsWarning:
        "Warning: Browsers will refuse plain HTTP on every subdomain. Only enable if all subdomains serve valid HTTPS.",
      hstsPreloadLabel: "Include preload (sets max-age=63072000 & includeSubDomains)",
      hstsPreloadWarning:
        "Warning: HSTS preload is baked into browsers and slow to undo. Confirm every subdomain is permanently HTTPS-ready first.",
    },
    rawSection: {
      title: "Raw HTTP Response Headers",
      subtitle:
        "Unmodified response headers captured from the final destination hop.",
      searchPlaceholder: "Filter headers by name or value...",
      headerColumn: "Header Name",
      valueColumn: "Header Value",
      sortAsc: "Sort A → Z",
      sortDesc: "Sort Z → A",
      noMatch: "No raw headers match your filter.",
      copyRaw: "Copy All Raw",
    },
    compare: {
      title: "Side-by-Side Security Comparison",
      subtitle:
        "Head-to-head comparison across HTTP headers, TLS posture, server leakage, cookies, and DNS security records.",
      winner: "Stronger Posture",
      tied: "Tied Score",
      noWinnerNotice:
        "No overall winner declared because at least one scan is incomplete, provisional, or unscored.",
      leadBadge: "Lead",
      metricColumn: "Security Control",
      overallGrade: "Letter Grade",
      numericScore: "Audit Score",
      responseLatency: "Response Time",
      tlsVersion: "TLS Protocol",
      certDaysLeft: "Cert Validity Remaining",
      httpsRedirect: "HTTP → HTTPS Redirect",
      infoLeaks: "Version-Leaking Headers",
      insecureCookies: "Weak Cookies",
      dnsCaa: "DNS CAA Record",
      dnsSpf: "DNS SPF Record",
      dnsDmarc: "DNS DMARC Record",
      inspectTargetA: "Deep Dive: Primary Target",
      inspectTargetB: "Deep Dive: Comparison Target",
      leaksCount: "flagged",
      clean: "0 issues",
      daysUnit: "days",
    },
    errors: {
      scanFailed: "Security Audit Blocked or Failed",
      tryAgain: "Check the domain and try again",
      rateLimitedTitle: "Too Many Requests (HTTP 429)",
      rateLimitedDetail: "Rate limit exceeded. Please wait before running another scan.",
      serviceUnavailableTitle: "Audit Service Temporarily Unavailable (HTTP 503)",
      serviceUnavailableDetail:
        "Shared rate limiting could not be verified. Please try again shortly.",
    },
    footer: {
      builtWith: "ShieldPeek · Live Web Security Auditor",
      privacyNote: "No scan history stored · Shared rate limiting active in production",
      methodologyLink: "Methodology",
      privacyLink: "Privacy",
      termsLink: "Terms",
    },
    headerDetails: {
      "strict-transport-security": {
        title: "Strict-Transport-Security (HSTS)",
        attackVector: "SSL Stripping & Man-in-the-Middle (MITM) Downgrade",
        whyItMatters:
          "Forces browsers to connect exclusively over HTTPS for the entire max-age duration, preventing attackers on public Wi-Fi from intercepting initial plaintext HTTP requests.",
        recommendationNote:
          "Start at max-age=86400 (1 day), raise to 31536000 (1 year) once verified, and enable includeSubDomains only as an explicit opt-in when every subdomain supports HTTPS.",
      },
      "content-security-policy": {
        title: "Content-Security-Policy (CSP)",
        attackVector: "Cross-Site Scripting (XSS) & Malicious Script Injection",
        whyItMatters:
          "Restricts which origins can execute scripts, load styles, or embed frames, neutralizing reflected/stored XSS and supply-chain Magecart skimmers.",
        recommendationNote:
          "Avoid 'unsafe-inline' and 'unsafe-eval' in script-src; use nonces, hashes, or strict 'self' allowlists.",
      },
      "x-frame-options": {
        title: "X-Frame-Options",
        attackVector: "Clickjacking / UI Redressing",
        whyItMatters:
          "Prevents malicious third-party sites from embedding your application inside an invisible iframe to trick users into clicking unintended actions.",
        recommendationNote:
          "Set to DENY (or SAMEORIGIN if same-origin framing is required), ideally paired with CSP frame-ancestors.",
      },
      "x-content-type-options": {
        title: "X-Content-Type-Options",
        attackVector: "MIME-Type Confusion & Drive-By Script Execution",
        whyItMatters:
          "Stops browsers from MIME-sniffing user-uploaded text or image files into executable HTML or JavaScript.",
        recommendationNote: "Must be set strictly to nosniff.",
      },
      "referrer-policy": {
        title: "Referrer-Policy",
        attackVector: "Sensitive URL Path & Session Token Leakage via Referer",
        whyItMatters:
          "Controls how much of the current URL (such as reset tokens or private resource IDs) is leaked in the Referer header when navigating to external domains.",
        recommendationNote:
          "Use strict-origin-when-cross-origin or no-referrer to strip paths on cross-origin requests.",
      },
      "permissions-policy": {
        title: "Permissions-Policy",
        attackVector: "Unauthorized Browser Sensor & Hardware API Abuse",
        whyItMatters:
          "Explicitly disables powerful browser features (camera, microphone, geolocation, payment, USB) so injected third-party scripts or iframes cannot access them.",
        recommendationNote:
          "Disable unused sensitive APIs explicitly, e.g. camera=(), microphone=(), geolocation=().",
      },
      "cross-origin-opener-policy": {
        title: "Cross-Origin-Opener-Policy (COOP)",
        attackVector: "Cross-Origin Window Hijacking (Tabnabbing) & Spectre Side-Channels",
        whyItMatters:
          "Isolates your browsing context group from cross-origin popups/windows so untrusted pages cannot access window.opener or share OS process memory.",
        recommendationNote:
          "Use same-origin-allow-popups by default. same-origin is stricter, but it can break OAuth or payment popups.",
      },
      "cross-origin-resource-policy": {
        title: "Cross-Origin-Resource-Policy (CORP)",
        attackVector: "Cross-Site Script Inclusion (XSSI) & Speculative Side-Channel Leaks",
        whyItMatters:
          "Instructs the browser to block cross-origin pages from loading your authenticated responses via <script> or <img> tags.",
        recommendationNote:
          "Set to same-origin or same-site for web apps (use cross-origin only on public CDN assets).",
      },
    },
  },
  id: {
    meta: {
      tagline: "Auditor Header Keamanan Web, SSL/TLS & DNS",
      statelessBadge: "Cek Keamanan Langsung",
    },
    nav: {
      singleScan: "Audit Tunggal",
      compareMode: "Bandingkan Domain",
      themeLight: "Terang",
      themeDark: "Gelap",
      githubReady: "Cek Langsung",
    },
    hero: {
      eyebrow: "Audit Postur Keamanan Aplikasi Web Real-Time",
      titleStart: "Seberapa aman konfigurasi situs Anda?",
      titleHighlight: "",
      subtitle:
        "Periksa header HTTP, TLS, dan DNS, lalu dapatkan konfigurasi perbaikannya.",
      singleSiteTab: "Satu situs",
      compareTab: "Bandingkan",
      tldHelperLabel: "Akhiran domain:",
      tldEmptyHint: "Ketik nama situs terlebih dahulu (mis. namasitus), lalu pilih akhiran domain.",
      sharedPrefillHint:
        "Domain sudah diisi dari tautan berbagi. Tekan Audit Sekarang (atau Bandingkan) untuk memulai pemindaian.",
      primaryPlaceholder: "namasitus.my.id",
      comparePlaceholder: "pembanding.my.id",
      scanButton: "Audit Sekarang",
      scanningButton: "Memindai...",
      compareButton: "Bandingkan",
      enableCompare: "Mode Banding",
      disableCompare: "Mode Tunggal",
      quickExamples: "Akhiran domain:",
    },
    whatWeCheck: {
      title: "Apa yang kami periksa",
      subtitle: "Empat pemeriksaan langsung dijalankan dalam satu proses tanpa menyimpan riwayat pindai.",
      headersCategory: "Header",
      tlsCategory: "TLS",
      dnsCategory: "DNS",
      cookiesCategory: "Cookie",
      fixesCategory: "Perbaikan Cerdas",
    },
    stages: {
      title: "Progres Audit Langsung",
      dns_validation: "Memvalidasi alamat target",
      http_headers: "Memeriksa Header HTTP",
      tls_handshake: "Memeriksa TLS & Port 80",
      dns_records: "Mengueri CAA, SPF & DMARC",
      complete: "Menghitung Skor Akhir",
      running: "Berjalan",
      done: "Selesai",
      unchecked: "Tidak dapat diperiksa",
      pending: "Menunggu",
    },
    resultSections: {
      priorityFixesTitle: "Perbaikan Prioritas",
      priorityFixesSubtitle:
        "Kontrol teratas yang hilang atau lemah berdasarkan dampak keamanan — klik baris untuk melihat detailnya.",
      noPriorityFixes:
        "Tidak ada kelemahan header, cookie, TLS, atau DNS yang memerlukan tindakan segera.",
      showAllFixes: "Tampilkan semua",
      showTopFixes: "Tampilkan 3 teratas",
      viewDetail: "Detail",
      categoryDetailsTitle: "Detail per Kategori",
      categoryDetailsSubtitle:
        "Rincian pemeriksaan lengkap untuk Header, Kebocoran Server, Cookie, TLS, dan DNS.",
      headersCategory: "Header",
      serverLeaksCategory: "Kebocoran Server",
      cookiesCategory: "Cookie",
      tlsCategory: "TLS",
      dnsCategory: "DNS",
      rawHeadersToggle: "Header Respons HTTP Mentah",
      showRawHeaders: "Tampilkan header mentah",
      hideRawHeaders: "Sembunyikan header mentah",
    },
    features: {
      headersTitle: "8 Header Keamanan Inti + Cookie",
      headersDesc:
        "Analisis mendalam direktif CSP, HSTS, anti-Clickjacking, MIME sniffing, isolasi Cross-Origin, atribut Set-Cookie, dan kebocoran versi server.",
      tlsTitle: "Pemeriksaan Sertifikat TLS Langsung",
      tlsDesc:
        "Memeriksa protokol TLSv1.3/1.2, cipher suite, rantai penerbit X.509, jumlah SAN, sisa hari masa berlaku sertifikat, dan redirect HTTP→HTTPS.",
      dnsTitle: "Keamanan DNS & Anti-Spoofing",
      dnsDesc:
        "Memeriksa record otoritatif CAA, kebijakan pengirim SPF, dan _dmarc untuk mendeteksi celah pemalsuan domain.",
      fixesTitle: "Perbaikan Cerdas 8 Stack",
      fixesDesc:
        "Menghasilkan kode konfigurasi siap-tempel khusus untuk header yang hilang atau lemah pada Nginx, Apache, Next.js, Vercel, Laravel, Express, Cloudflare & Caddy.",
    },
    summary: {
      executiveSummary: "Ringkasan Eksekutif Audit",
      securityScore: "Skor Keamanan",
      outOf100: "/ 100",
      responseTime: "Waktu Respons",
      scannedAtLabel: "Waktu Pindai",
      finalUrl: "URL Akhir",
      tlsProtocol: "TLS / Cipher",
      certExpiry: "Masa Berlaku Sertifikat",
      daysLeft: "hari tersisa",
      expired: "Kedaluwarsa",
      notApplicable: "N/A",
      copyShareLink: "Salin Tautan",
      copiedLink: "Tersalin",
      exportMd: "Ekspor .md",
      exportJson: "Ekspor .json",
      redirectsFollowed: "lompatan redirect",
      directConnection: "Langsung (0 redirect)",
      passedHeaders: "header lulus",
      issuesFound: "header perlu diperkuat",
      allClear: "Seluruh 8 header inti aman",
      incompleteBadge: "Tidak Lengkap",
      incompleteNoticeTitle: "Beberapa pemeriksaan sekunder tidak dapat diselesaikan (nilai huruf ditahan):",
      provisionalBadge: "Provisional",
      unscoredBadge: "Tanpa Skor",
      unscoredNoticeTitle: "Respons HTTP utama tidak dapat diperiksa (tanpa skor atau nilai):",
      noHttpStatus: "Tanpa Respons HTTP",
      scoreScopeNote:
        "Skor hanya menghitung header keamanan HTTP, kebocoran banner server, atribut cookie, dan pengalihan HTTP→HTTPS. Detail sertifikat TLS dan record DNS (CAA, SPF, DMARC) tetap dilaporkan untuk visibilitas, namun tidak masuk dalam perhitungan skor 0–100.",
    },
    tabs: {
      headersCookies: "Header Keamanan & Cookie",
      tlsDns: "SSL/TLS & DNS",
      smartFixes: "Perbaikan Cerdas",
      rawHeaders: "Header Mentah",
    },
    status: {
      pass: "AMAN",
      warn: "PERINGATAN",
      fail: "GAGAL",
      unchecked: "TIDAK DAPAT DIPERIKSA",
      present: "TERKONFIGURASI",
      missing: "TIDAK ADA",
      error: "TIDAK DAPAT DIPERIKSA",
    },
    severity: {
      label: "Keparahan",
      high: "Tinggi",
      medium: "Sedang",
      low: "Rendah",
      info: "Info",
    },
    findingFields: {
      rawEvidence: "Bukti Mentah",
      fixLabel: "Saran Perbaikan",
      referenceLabel: "Referensi",
      cspReportOnlyNote:
        "Tips penerapan: Gunakan Content-Security-Policy-Report-Only terlebih dahulu untuk memantau pelanggaran tanpa merusak halaman sebelum mengaktifkan Content-Security-Policy.",
    },
    headersSection: {
      coreHeadersTitle: "Header Keamanan HTTP (8 Kontrol Utama)",
      coreHeadersSubtitle:
        "Klik baris mana pun untuk melihat nilai header saat ini, vektor serangan yang dicegah, dan rekomendasi penguatan.",
      currentValue: "Nilai Header Saat Ini",
      notSet: "Tidak dikirim oleh server",
      recommendedValue: "Rekomendasi Konfigurasi",
      prevents: "Mencegah Serangan",
      whyItMatters: "Dampak Keamanan",
      points: "poin",
      leakageTitle: "Kebocoran Informasi & Versi Server",
      leakageSubtitle:
        "Memeriksa header Server, X-Powered-By, dan X-AspNet-Version terhadap eksposur nomor versi perangkat lunak.",
      noLeaksDetected:
        "Tidak ditemukan kebocoran versi server. Identitas teknologi backend terlindungi dengan baik.",
      cookiesTitle: "Audit Keamanan Cookie (Set-Cookie)",
      cookiesSubtitle:
        "Memeriksa atribut Secure, HttpOnly, SameSite, dan prefix pada setiap cookie yang dikirim server.",
      noCookiesDetected:
        "Tidak ada header Set-Cookie pada respons awal.",
      cookieFlags: "Atribut",
    },
    tlsSection: {
      certInspectorTitle: "Inspektor Sertifikat SSL / TLS & Transport",
      certInspectorSubtitle:
        "Diverifikasi langsung melalui koneksi socket TLS Node.js pada port 443.",
      tlsUnavailable: "Data sertifikat TLS tidak tersedia untuk endpoint ini.",
      protocol: "Protokol Negosiasi",
      cipherSuite: "Cipher Suite",
      issuer: "Otoritas Sertifikat (Issuer)",
      subject: "Subjek (Common Name)",
      validFrom: "Diterbitkan Pada",
      validTo: "Berakhir Pada",
      validityTimeline: "Sisa Masa Berlaku Sertifikat",
      sanCount: "Jumlah Domain Alternatif (SAN)",
      httpToHttps: "Pengalihan HTTP → HTTPS",
      enforced: "Aktif (Otomatis ke HTTPS)",
      notEnforced: "Tidak Dialihkan",
      trustedCert: "Rantai CA Terpercaya",
      untrustedCert: "Tidak Terpercaya / Self-Signed",
      dnsTitle: "Keamanan DNS & Anti-Spoofing Domain",
      dnsSubtitle:
        "Pemeriksaan DNS otoritatif untuk pembatasan penerbitan sertifikat (CAA) dan perlindungan pemalsuan email domain (SPF & DMARC).",
      caaDesc:
        "Membatasi Otoritas Sertifikat (CA) mana saja yang diizinkan menerbitkan sertifikat TLS untuk domain ini.",
      spfDesc:
        "Menentukan server email resmi melalui TXT (v=spf1) untuk mencegah pemalsuan pengirim.",
      dmarcDesc:
        "Menetapkan kebijakan penegakan pada _dmarc.<domain> (v=DMARC1) terhadap spoofing email.",
      noRecordsFound: "Tidak ada record DNS yang dipublikasikan.",
    },
    fixesSection: {
      title: "Generator Perbaikan Cerdas (Smart Fixes)",
      subtitle:
        "Dibuat khusus untuk header yang hilang atau lemah — default penerapan yang aman aktif secara otomatis.",
      allHeadersPassingTitle: "Tidak Perlu Perbaikan Header!",
      allHeadersPassingDesc:
        "Seluruh 8 header keamanan HTTP utama telah lulus audit pada target ini. Konfigurasi Anda sudah optimal.",
      copyCode: "Salin Kode",
      copiedCode: "Tersalin!",
      targetingHeaders: "Memperbaiki header:",
      configFileLabel: "File konfigurasi:",
      cspModeLabel: "Mode CSP",
      cspReportOnlyLabel: "Report-Only (Disarankan)",
      cspEnforceLabel: "Enforce (Memblokir)",
      cspEnforceWarning:
        "Peringatan: Mode Enforce Content-Security-Policy langsung memblokir skrip dan gaya yang melanggar. Uji terlebih dahulu dengan Report-Only agar situs tidak rusak.",
      hstsRolloutNote:
        "HSTS dimulai dari max-age=86400 (1 hari). Pemindaian ulang masih akan menampilkan peringatan sampai max-age dinaikkan minimal ke 31536000 (1 tahun): 86400 → 604800 → 31536000 → 63072000.",
      hstsIncludeSubDomainsLabel: "Sertakan includeSubDomains",
      hstsIncludeSubDomainsWarning:
        "Peringatan: Browser akan menolak HTTP biasa di seluruh subdomain. Aktifkan hanya jika semua subdomain sudah memakai HTTPS yang valid.",
      hstsPreloadLabel: "Sertakan preload (mengatur max-age=63072000 & includeSubDomains)",
      hstsPreloadWarning:
        "Peringatan: Daftar preload HSTS tertanam di browser dan lambat dibatalkan. Pastikan semua subdomain sudah siap HTTPS permanen.",
    },
    rawSection: {
      title: "Header Respons HTTP Mentah",
      subtitle:
        "Seluruh header HTTP asli yang diterima dari endpoint tujuan akhir.",
      searchPlaceholder: "Cari nama atau nilai header...",
      headerColumn: "Nama Header",
      valueColumn: "Nilai Header",
      sortAsc: "Urutkan A → Z",
      sortDesc: "Urutkan Z → A",
      noMatch: "Tidak ada header yang cocok dengan pencarian Anda.",
      copyRaw: "Salin Semua",
    },
    compare: {
      title: "Perbandingan Keamanan Side-by-Side",
      subtitle:
        "Perbandingan langsung mencakup header HTTP, postur TLS, kebocoran server, keamanan cookie, dan record DNS.",
      winner: "Postur Lebih Kuat",
      tied: "Skor Imbang",
      noWinnerNotice:
        "Tidak ada pemenang keseluruhan karena minimal satu pemindaian berstatus tidak lengkap, provisional, atau tanpa skor.",
      leadBadge: "Unggul",
      metricColumn: "Kontrol Keamanan",
      overallGrade: "Predikat Nilai",
      numericScore: "Skor Audit",
      responseLatency: "Waktu Respons",
      tlsVersion: "Protokol TLS",
      certDaysLeft: "Sisa Masa Sertifikat",
      httpsRedirect: "Redirect HTTP → HTTPS",
      infoLeaks: "Header Bocor Versi",
      insecureCookies: "Cookie Lemah",
      dnsCaa: "Record DNS CAA",
      dnsSpf: "Record DNS SPF",
      dnsDmarc: "Record DNS DMARC",
      inspectTargetA: "Detail Lengkap: Target Utama",
      inspectTargetB: "Detail Lengkap: Target Pembanding",
      leaksCount: "temuan",
      clean: "0 masalah",
      daysUnit: "hari",
    },
    errors: {
      scanFailed: "Audit Keamanan Diblokir atau Gagal",
      tryAgain: "Periksa kembali nama domain dan coba lagi",
      rateLimitedTitle: "Terlalu Banyak Permintaan (HTTP 429)",
      rateLimitedDetail: "Batas pemindaian tercapai. Silakan tunggu sebentar sebelum memindai lagi.",
      serviceUnavailableTitle: "Layanan Audit Tidak Tersedia Sementara (HTTP 503)",
      serviceUnavailableDetail:
        "Rate limiting bersama tidak dapat diverifikasi. Silakan coba lagi beberapa saat.",
    },
    footer: {
      builtWith: "ShieldPeek · Auditor Keamanan Web Langsung",
      privacyNote: "Riwayat pindai tidak disimpan · Rate limiting bersama aktif di produksi",
      methodologyLink: "Metodologi",
      privacyLink: "Privasi",
      termsLink: "Ketentuan",
    },
    headerDetails: {
      "strict-transport-security": {
        title: "Strict-Transport-Security (HSTS)",
        attackVector: "SSL Stripping & Serangan Man-in-the-Middle (MITM)",
        whyItMatters:
          "Memaksa browser hanya terhubung melalui HTTPS sepanjang durasi max-age sehingga penyerang di jaringan publik tidak dapat menyadap koneksi HTTP awal.",
        recommendationNote:
          "Mulai dari max-age=86400 (1 hari), naikkan ke 31536000 (1 tahun) setelah terverifikasi, dan aktifkan includeSubDomains hanya secara opt-in jika seluruh subdomain mendukung HTTPS.",
      },
      "content-security-policy": {
        title: "Content-Security-Policy (CSP)",
        attackVector: "Cross-Site Scripting (XSS) & Injeksi Skrip Berbahaya",
        whyItMatters:
          "Membatasi sumber skrip, stylesheet, dan frame yang boleh dijalankan browser untuk menetralisir XSS dan pencurian data pihak ketiga.",
        recommendationNote:
          "Hindari 'unsafe-inline' dan 'unsafe-eval' pada script-src; gunakan nonce, hash, atau daftar putih ketat.",
      },
      "x-frame-options": {
        title: "X-Frame-Options",
        attackVector: "Clickjacking / Manipulasi Antarmuka Iframe",
        whyItMatters:
          "Mencegah situs berbahaya menyematkan halaman Anda ke dalam iframe transparan untuk mengecoh pengguna mengklik tombol tersembunyi.",
        recommendationNote:
          "Atur ke DENY (atau SAMEORIGIN jika butuh iframe internal), dikombinasikan dengan CSP frame-ancestors.",
      },
      "x-content-type-options": {
        title: "X-Content-Type-Options",
        attackVector: "MIME-Type Sniffing & Eksekusi File Unggahan",
        whyItMatters:
          "Mencegah browser menebak ulang tipe MIME file teks atau gambar menjadi HTML/JavaScript yang dapat dieksekusi.",
        recommendationNote: "Wajib diatur secara eksplisit ke nosniff.",
      },
      "referrer-policy": {
        title: "Referrer-Policy",
        attackVector: "Kebocoran Path URL & Token Sesi melalui Header Referer",
        whyItMatters:
          "Mengontrol seberapa banyak informasi URL (seperti token reset atau ID privat) yang ikut terkirim ke situs eksternal saat pengguna berpindah tautan.",
        recommendationNote:
          "Gunakan strict-origin-when-cross-origin atau no-referrer agar path sensitif tidak bocor lintas domain.",
      },
      "permissions-policy": {
        title: "Permissions-Policy",
        attackVector: "Penyalahgunaan Sensor Browser & API Perangkat Keras",
        whyItMatters:
          "Menonaktifkan akses kamera, mikrofon, geolokasi, dan pembayaran agar skrip pihak ketiga atau iframe tidak dapat menyalahgunakannya.",
        recommendationNote:
          "Matikan fitur sensitif yang tidak dipakai, misalnya camera=(), microphone=(), geolocation=().",
      },
      "cross-origin-opener-policy": {
        title: "Cross-Origin-Opener-Policy (COOP)",
        attackVector: "Pembajakan Jendela Lintas-Origin (Tabnabbing) & Side-Channel Spectre",
        whyItMatters:
          "Mengisolasi konteks jendela tab Anda dari popup eksternal agar halaman asing tidak dapat memanipulasi window.opener atau berbagi memori proses.",
        recommendationNote:
          "Gunakan same-origin-allow-popups secara default. Nilai same-origin lebih ketat, tetapi dapat memutus popup login OAuth atau pembayaran.",
      },
      "cross-origin-resource-policy": {
        title: "Cross-Origin-Resource-Policy (CORP)",
        attackVector: "Cross-Site Script Inclusion (XSSI) & Kebocoran Sumber Daya Lintas-Situs",
        whyItMatters:
          "Memerintahkan browser memblokir situs eksternal yang mencoba memuat respons terautentikasi Anda lewat tag <script> atau <img>.",
        recommendationNote:
          "Gunakan same-origin atau same-site untuk aplikasi web (gunakan cross-origin hanya pada CDN aset publik).",
      },
    },
  },
};
