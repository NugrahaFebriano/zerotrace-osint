import { ImageResponse } from "next/og";

export async function GET(req: Request) {
  const { searchParams } = new URL(req.url);

  // Strictly anonymized numerical & receipt parameters ONLY — 0% PII ever accepted or rendered!
  const score = Math.min(100, Math.max(0, Number(searchParams.get("score") || "18")));
  const grade = (searchParams.get("grade") || "A").slice(0, 3).replace(/[^A-F+]/g, "") || "A";
  const findings = Math.max(0, Number(searchParams.get("findings") || "0"));
  const scrubbed = Math.max(0, Number(searchParams.get("scrubbed") || "0"));
  const digest = (searchParams.get("digest") || "7251668423e68c2619c6").replace(/[^0-9a-f]/gi, "").slice(0, 20);
  const chain = searchParams.get("chain") === "1";

  const accent =
    score >= 60 ? "#ff4545" : score >= 35 ? "#f5a623" : "#c5ff4a";

  const img = new ImageResponse(
    (
      <div
        style={{
          width: "1200px",
          height: "630px",
          display: "flex",
          flexDirection: "column",
          justifyContent: "space-between",
          backgroundColor: "#000000",
          backgroundImage:
            "radial-gradient(circle at 18% 15%, rgba(197, 255, 74, 0.14), transparent 46%)",
          color: "#f4f6f0",
          padding: "48px 56px",
          fontFamily: "monospace",
          border: "2px solid #262b22",
        }}
      >
        {/* Top Blueprint Bar */}
        <div
          style={{
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
            borderBottom: "1px solid #191c17",
            paddingBottom: "22px",
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: "16px" }}>
            <div
              style={{
                width: "44px",
                height: "44px",
                backgroundColor: "#c5ff4a",
                display: "flex",
                alignItems: "center",
                justifyContent: "center",
                color: "#000000",
                fontSize: "21px",
                fontWeight: 900,
              }}
            >
              ZT
            </div>
            <div style={{ display: "flex", flexDirection: "column" }}>
              <span style={{ fontSize: "25px", fontWeight: 800, letterSpacing: "3px", color: "#ffffff" }}>
                ZEROTRACE // T3N ENCLAVE
              </span>
              <span style={{ fontSize: "13px", color: "#939a8c", letterSpacing: "1.5px" }}>
                CONFIDENTIAL SELF-OSINT & DEFENSIVE DORKING PROTOCOL
              </span>
            </div>
          </div>

          <div
            style={{
              display: "flex",
              alignItems: "center",
              padding: "10px 18px",
              backgroundColor: "#c5ff4a",
              color: "#000000",
              fontSize: "14px",
              fontWeight: 800,
              letterSpacing: "1px",
            }}
          >
            AUDITED PRIVATELY IN @terminal3io CONFIDENTIAL TEE
          </div>
        </div>

        {/* Center Score & Blueprint Standings */}
        <div style={{ display: "flex", alignItems: "stretch", justifyContent: "space-between", gap: "28px" }}>
          <div
            style={{
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              padding: "32px 44px",
              backgroundColor: "#060706",
              border: `2px solid ${accent}`,
              width: "610px",
            }}
          >
            <div style={{ display: "flex", flexDirection: "column" }}>
              <span style={{ fontSize: "13px", color: "#939a8c", letterSpacing: "2px" }}>
                DIGITAL EXPOSURE SCORE
              </span>
              <div style={{ display: "flex", alignItems: "baseline", gap: "10px", marginTop: "8px" }}>
                <span style={{ fontSize: "92px", fontWeight: 900, color: accent, lineHeight: 1 }}>
                  {score}
                </span>
                <span style={{ fontSize: "26px", color: "#5c6356" }}>/100</span>
              </div>
              <span style={{ fontSize: "13px", color: "#f4f6f0", marginTop: "12px", letterSpacing: "1px" }}>
                {score <= 25
                  ? "LOW PUBLIC FOOTPRINT"
                  : score <= 58
                    ? "MODERATE CORRELATION SURFACE"
                    : "HIGH DOXXING / ATO EXPOSURE"}
              </span>
            </div>

            <div style={{ width: "1px", height: "128px", backgroundColor: "#262b22" }} />

            <div style={{ display: "flex", flexDirection: "column", alignItems: "center" }}>
              <span style={{ fontSize: "13px", color: "#939a8c", letterSpacing: "2px" }}>
                DEFENSE GRADE
              </span>
              <span
                style={{
                  fontSize: "82px",
                  fontWeight: 900,
                  color: "#ffffff",
                  lineHeight: 1.05,
                  marginTop: "6px",
                }}
              >
                {grade}
              </span>
              <span style={{ fontSize: "13px", color: "#c5ff4a", marginTop: "8px", fontWeight: 700 }}>
                0% RAW PII EXPOSED
              </span>
            </div>
          </div>

          <div style={{ display: "flex", flexDirection: "column", justifyContent: "space-between", width: "440px", gap: "14px" }}>
            <div
              style={{
                display: "flex",
                justifyContent: "space-between",
                alignItems: "center",
                padding: "18px 22px",
                backgroundColor: "#060706",
                border: "1px solid #262b22",
              }}
            >
              <span style={{ color: "#939a8c", fontSize: "14px", letterSpacing: "1px" }}>PUBLIC VECTORS AUDITED</span>
              <span style={{ color: "#ffffff", fontSize: "22px", fontWeight: 800 }}>{findings}</span>
            </div>

            <div
              style={{
                display: "flex",
                justifyContent: "space-between",
                alignItems: "center",
                padding: "18px 22px",
                backgroundColor: "#060706",
                border: "1px solid #262b22",
              }}
            >
              <span style={{ color: "#939a8c", fontSize: "14px", letterSpacing: "1px" }}>PII SCRUBBED IN WASM TEE</span>
              <span style={{ color: "#c5ff4a", fontSize: "22px", fontWeight: 800 }}>{scrubbed}</span>
            </div>

            <div
              style={{
                display: "flex",
                justifyContent: "space-between",
                alignItems: "center",
                padding: "18px 22px",
                backgroundColor: "#060706",
                border: "1px solid #262b22",
              }}
            >
              <span style={{ color: "#939a8c", fontSize: "14px", letterSpacing: "1px" }}>DOXXING CHAIN BRIDGE</span>
              <span
                style={{
                  color: chain ? "#f5a623" : "#c5ff4a",
                  fontSize: "17px",
                  fontWeight: 800,
                }}
              >
                {chain ? "DETECTED" : "ISOLATED"}
              </span>
            </div>
          </div>
        </div>

        {/* Footer Merkle Receipt */}
        <div
          style={{
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
            paddingTop: "18px",
            borderTop: "1px solid #191c17",
            fontSize: "13px",
            color: "#5c6356",
            letterSpacing: "1px",
          }}
        >
          <span>WASM32-WASIP2 MERKLE CLAIMS DIGEST: sha256:{digest}…</span>
          <span style={{ color: "#c5ff4a" }}>
            TERMINAL 3 CONFIDENTIAL COMPUTE
          </span>
        </div>
      </div>
    ),
    {
      width: 1200,
      height: 630,
    }
  );

  // Buffer stream so Twitterbot/X receives an explicit Content-Length (not Transfer-Encoding: chunked)
  // and Vercel Edge CDN caches the rendered PNG card instantaneously.
  const buf = await img.arrayBuffer();
  return new Response(buf, {
    status: 200,
    headers: {
      "Content-Type": "image/png",
      "Content-Length": String(buf.byteLength),
      "Cache-Control": "public, max-age=86400, s-maxage=86400, stale-while-revalidate=604800",
    },
  });
}
