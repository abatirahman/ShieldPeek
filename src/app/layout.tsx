import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "ShieldPeek — Web Security Header, SSL/TLS & DNS Auditor",
  description:
    "Stateless, production-grade HTTP Security Header, SSL/TLS Certificate, Cookie & DNS (CAA, SPF, DMARC) Auditor with dynamic 8-stack Smart Remediation.",
};

const themeInitScript = `
(function() {
  try {
    var saved = localStorage.getItem('shieldpeek_theme');
    var theme = (saved === 'light' || saved === 'dark') ? saved : 'dark';
    document.documentElement.setAttribute('data-theme', theme);
  } catch (e) {
    document.documentElement.setAttribute('data-theme', 'dark');
  }
})();
`;

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" data-theme="dark" suppressHydrationWarning>
      <head>
        <script dangerouslySetInnerHTML={{ __html: themeInitScript }} />
      </head>
      <body className="min-h-screen bg-grid-pattern selection:bg-blue-500/30">
        {children}
      </body>
    </html>
  );
}
