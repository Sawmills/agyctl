import React from "react";
import { interpolate, spring, useCurrentFrame, useVideoConfig } from "remotion";
import { Badge, COLORS, FONTS, SceneShell, TerminalWindow, typeText } from "../theme";

export const SceneRoutingRelay: React.FC = () => {
  const frame = useCurrentFrame();
  const { fps } = useVideoConfig();

  const typed = typeText("agyctl agy --model claude-opus-5-5-high", frame, 5, 1.7);
  const showEval = frame >= 28;
  const showLaunch = frame >= 52;

  const pulseProgress = ((frame - 55) % 45) / 45;
  const showPulse = frame >= 55;

  const diagramIn = spring({ frame: frame - 42, fps, config: { damping: 20, stiffness: 120 } });

  return (
    <SceneShell stepLabel="02 / BUCKET-AWARE ROUTING & LOOPBACK RELAY" accent={COLORS.amber}>
      <div
        style={{
          padding: "118px 72px 60px",
          height: "100%",
          display: "flex",
          flexDirection: "column",
          gap: 28,
        }}
      >
        <div>
          <div style={{ fontSize: 48, fontWeight: 800, letterSpacing: "-0.03em" }}>
            Smart Bucket Routing + Zero-<code style={{ color: COLORS.amber }}>$HOME</code>-Breakage Relay
          </div>
          <div style={{ fontSize: 23, color: COLORS.textMuted, marginTop: 8 }}>
            Routes by demanded model bucket, swaps Bearer tokens in-flight via{" "}
            <code style={{ color: COLORS.cyan }}>HTTPS_PROXY</code> +{" "}
            <code style={{ color: COLORS.cyan }}>AGY_CA_CERT</code>, and leaves{" "}
            <code>git</code> / <code>ssh</code> / <code>cargo</code> untouched.
          </div>
        </div>

        {/* Top terminal */}
        <TerminalWindow title="zsh — bucket-aware launch">
          <div style={{ fontSize: 23 }}>
            <span style={{ color: COLORS.emerald }}>❯ </span>
            <span style={{ color: COLORS.text }}>{typed}</span>
          </div>

          {showEval && (
            <div style={{ marginTop: 18, display: "flex", flexDirection: "column", gap: 8, fontSize: 19 }}>
              <div style={{ color: COLORS.textMuted }}>
                [agyctl] inferred demand:{" "}
                <span style={{ color: COLORS.amber, fontWeight: 700 }}>Claude/GPT Models (3P)</span>
              </div>
              <div style={{ display: "flex", gap: 24, marginTop: 4 }}>
                <span style={{ color: COLORS.rose }}>
                  ✖ ultra-1 · 3P 0% (skipped, Gemini 95%)
                </span>
                <span style={{ color: COLORS.emerald, fontWeight: 700 }}>
                  ✔ ultra-2 · 3P 90% (SELECTED)
                </span>
                <span style={{ color: COLORS.textDim }}>
                  – free-acct · 3P ineligible
                </span>
              </div>
            </div>
          )}

          {showLaunch && (
            <div style={{ marginTop: 14, fontSize: 19, color: COLORS.cyan }}>
              [agyctl] launching agy on `ultra-2` via loopback relay http://127.0.0.1:54129
              (useG1Credits=false, $HOME unchanged)
            </div>
          )}
        </TerminalWindow>

        {/* Bottom animated relay architecture */}
        <div
          style={{
            flex: 1,
            opacity: diagramIn,
            transform: `translateY(${interpolate(diagramIn, [0, 1], [24, 0])}px)`,
            backgroundColor: "rgba(15, 23, 42, 0.78)",
            border: `1px solid ${COLORS.borderBright}`,
            borderRadius: 18,
            padding: "32px 40px",
            display: "grid",
            gridTemplateColumns: "1fr 110px 1.25fr 110px 1.15fr",
            alignItems: "center",
          }}
        >
          {/* Node 1: agy CLI */}
          <div
            style={{
              backgroundColor: COLORS.bgElevated,
              border: `2px solid ${COLORS.cyan}`,
              borderRadius: 16,
              padding: "24px 24px",
            }}
          >
            <div style={{ fontSize: 24, fontWeight: 700, color: COLORS.cyan }}>agy CLI Process</div>
            <div style={{ fontFamily: FONTS.mono, fontSize: 16, color: COLORS.textMuted, marginTop: 10 }}>
              $HOME = /Users/you ✓
              <br />
              HTTPS_PROXY=127.0.0.1:54129
              <br />
              AGY_CA_CERT=~/.agyctl/ca/relay-ca.pem
            </div>
          </div>

          {/* Connector 1 */}
          <div style={{ position: "relative", height: 4, backgroundColor: COLORS.borderBright }}>
            {showPulse && (
              <div
                style={{
                  position: "absolute",
                  top: -6,
                  left: `${pulseProgress * 92}%`,
                  width: 16,
                  height: 16,
                  borderRadius: "50%",
                  backgroundColor: COLORS.cyan,
                  boxShadow: `0 0 16px ${COLORS.cyan}`,
                }}
              />
            )}
          </div>

          {/* Node 2: agyctl relay */}
          <div
            style={{
              backgroundColor: COLORS.bgElevated,
              border: `2px solid ${COLORS.amber}`,
              borderRadius: 16,
              padding: "24px 24px",
            }}
          >
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
              <span style={{ fontSize: 24, fontWeight: 700, color: COLORS.amber }}>agyctl relay</span>
              <Badge label="LOOPBACK" color={COLORS.amber} bg={COLORS.amberSoft} style={{ fontSize: 13, padding: "4px 10px" }} />
            </div>
            <div style={{ fontFamily: FONTS.mono, fontSize: 16, color: COLORS.text, marginTop: 12, lineHeight: 1.55 }}>
              1. Swaps <span style={{ color: COLORS.emerald }}>Authorization: Bearer</span>
              <br />
              2. Classifies 429 / 503 / 401
              <br />
              3. Logs sanitized evidence only
            </div>
          </div>

          {/* Connector 2 */}
          <div style={{ display: "flex", flexDirection: "column", gap: 58 }}>
            <div style={{ position: "relative", height: 4, backgroundColor: COLORS.emerald }}>
              {showPulse && (
                <div
                  style={{
                    position: "absolute",
                    top: -6,
                    left: `${pulseProgress * 92}%`,
                    width: 16,
                    height: 16,
                    borderRadius: "50%",
                    backgroundColor: COLORS.emerald,
                    boxShadow: `0 0 16px ${COLORS.emerald}`,
                  }}
                />
              )}
            </div>
            <div style={{ height: 3, borderTop: `3px dashed ${COLORS.textDim}` }} />
          </div>

          {/* Node 3: Upstreams */}
          <div style={{ display: "flex", flexDirection: "column", gap: 18 }}>
            <div
              style={{
                backgroundColor: COLORS.emeraldSoft,
                border: `1px solid ${COLORS.emerald}`,
                borderRadius: 14,
                padding: "16px 20px",
              }}
            >
              <div style={{ fontSize: 18, fontWeight: 700, color: COLORS.emerald }}>
                Google Antigravity APIs (Swapped)
              </div>
              <div style={{ fontFamily: FONTS.mono, fontSize: 14, color: COLORS.textMuted, marginTop: 4 }}>
                daily-cloudcode-pa · aicode · businessaicode
              </div>
            </div>

            <div
              style={{
                backgroundColor: COLORS.bgElevated,
                border: `1px solid ${COLORS.borderBright}`,
                borderRadius: 14,
                padding: "16px 20px",
              }}
            >
              <div style={{ fontSize: 18, fontWeight: 700, color: COLORS.text }}>
                Everything Else (Raw TCP Tunnel)
              </div>
              <div style={{ fontFamily: FONTS.mono, fontSize: 14, color: COLORS.textDim, marginTop: 4 }}>
                github.com · crates.io · npmjs.org · AWS
              </div>
            </div>
          </div>
        </div>
      </div>
    </SceneShell>
  );
};
