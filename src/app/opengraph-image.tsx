import { ImageResponse } from "next/og";

export const alt = "ShieldPeek — Web Security Header, SSL/TLS & DNS Auditor";
export const size = {
  width: 1200,
  height: 630,
};
export const contentType = "image/png";

export default function OpenGraphImage() {
  return new ImageResponse(
    (
      <div
        style={{
          width: "100%",
          height: "100%",
          display: "flex",
          flexDirection: "column",
          justifyContent: "space-between",
          backgroundColor: "#4F2BD9",
          color: "#FFFFFF",
          padding: "64px",
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: "18px" }}>
          <div
            style={{
              width: "56px",
              height: "56px",
              borderRadius: "14px",
              backgroundColor: "#0FB5A6",
              display: "flex",
              alignItems: "center",
              justifyContent: "center",
              fontSize: "28px",
              fontWeight: 800,
              color: "#1B1B3A",
            }}
          >
            S
          </div>
          <span style={{ fontSize: "34px", fontWeight: 800 }}>ShieldPeek</span>
        </div>

        <div style={{ display: "flex", flexDirection: "column", gap: "20px", maxWidth: "920px" }}>
          <div style={{ fontSize: "64px", fontWeight: 800, lineHeight: 1.1 }}>
            How secure is your site&apos;s setup?
          </div>
          <div style={{ fontSize: "30px", color: "#E9E4FF", lineHeight: 1.35 }}>
            Check HTTP headers, TLS and DNS, then get the config to fix them.
          </div>
        </div>

        <div style={{ display: "flex", gap: "14px" }}>
          <div
            style={{
              backgroundColor: "#FFFFFF",
              color: "#1B1B3A",
              padding: "10px 22px",
              borderRadius: "999px",
              fontSize: "22px",
              fontWeight: 700,
            }}
          >
            Headers
          </div>
          <div
            style={{
              backgroundColor: "#0FB5A6",
              color: "#1B1B3A",
              padding: "10px 22px",
              borderRadius: "999px",
              fontSize: "22px",
              fontWeight: 700,
            }}
          >
            TLS
          </div>
          <div
            style={{
              backgroundColor: "#FFC93C",
              color: "#1B1B3A",
              padding: "10px 22px",
              borderRadius: "999px",
              fontSize: "22px",
              fontWeight: 700,
            }}
          >
            DNS
          </div>
          <div
            style={{
              backgroundColor: "#FF6B4A",
              color: "#1B1B3A",
              padding: "10px 22px",
              borderRadius: "999px",
              fontSize: "22px",
              fontWeight: 700,
            }}
          >
            8-Stack Configs
          </div>
        </div>
      </div>
    ),
    {
      ...size,
    }
  );
}
