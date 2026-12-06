import React from "react";
import { interpolate, spring, useCurrentFrame, useVideoConfig } from "remotion";
import { Badge, COLORS, FONTS, SceneShell, TerminalWindow } from "../theme";

const SHIELDS = [
  {
    flag: "--allow-resets",
    title: "Banked Quota Resets",
    detail:
      "Spends soonest-expiring reset only on an exhausted bucket via POST /v1internal:claimBankedQuotaReset with requestId idempotency.",
    color: COLORS.cyan,
    bg: COLORS.cyanSoft,
  },
  {
    flag: "--allow-overage",
    title: "Google One AI Credits",
    detail:
      'Every `agyctl agy` launch injects `--settings \'{"useG1Credits":false}\'` by default so AI credits never drain silently.',
    color: COLORS.amber,
    bg: COLORS.amberSoft,
  },
  {
    flag: "--allow-billing",
    title: "GCP PAYG & API Keys",
    detail:
      "Usage-based accounts are excluded from auto-selection and recovery unless explicitly authorized.",
    color: COLORS.rose,
    bg: COLORS.roseSoft,
  },
];

export const SceneResetsShields: React.FC = () => {
  const frame = useCurrentFrame();
  const { fps } = useVideoConfig();

  const step1 = frame >= 8;
  const step2 = frame >= 34;
  const step3 = frame >= 60;
  const step4 = frame >= 86;

  return (
    <SceneShell stepLabel="03 / 429 RECOVERY, BANKED RESETS & COST SHIELDS" accent={COLORS.rose}>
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
            Automatic 429 Recovery & Three Strict Cost Boundaries
          </div>
          <div style={{ fontSize: 23, color: COLORS.textMuted, marginTop: 8 }}>
            Never lose flow on a 5-hour wall, and never get surprised by silent overage charges.
          </div>
        </div>

        <div style={{ display: "grid", gridTemplateColumns: "1.08fr 0.92fr", gap: 30, flex: 1 }}>
          {/* Left: Live 429 failover + banked reset redemption */}
          <TerminalWindow title="zsh — automatic failover & banked resets">
            <div style={{ display: "flex", flexDirection: "column", gap: 18, fontSize: 18 }}>
              {step1 && (
                <div
                  style={{
                    padding: "14px 18px",
                    borderRadius: 12,
                    backgroundColor: COLORS.roseSoft,
                    border: `1px solid ${COLORS.rose}66`,
                    color: COLORS.rose,
                  }}
                >
                  ✖ HTTP 429 RESOURCE_EXHAUSTED on `ultra-2` (3p-5h bucket exhausted)
                </div>
              )}

              {step2 && (
                <div style={{ color: COLORS.amber }}>
                  ↻ [agyctl] excluding `ultra-2` → auto-selected `ultra-1` (3p-5h: 100%)
                </div>
              )}

              {step3 && (
                <div style={{ color: COLORS.emerald }}>
                  ✔ [agyctl] resuming `--conversation 055a398f` seamlessly on `ultra-1`
                </div>
              )}

              {step4 && (
                <div
                  style={{
                    marginTop: 12,
                    padding: "18px 20px",
                    borderRadius: 14,
                    backgroundColor: "rgba(56, 189, 248, 0.08)",
                    border: `1px solid ${COLORS.cyan}44`,
                  }}
                >
                  <div style={{ color: COLORS.text, marginBottom: 10 }}>
                    <span style={{ color: COLORS.emerald }}>❯ </span>
                    agyctl reset ultra-2 -y
                  </div>
                  <div style={{ color: COLORS.cyan, fontSize: 17, lineHeight: 1.5 }}>
                    Selected soonest-expiring reset: <strong>reset-2026-12-10</strong>
                    <br />
                    POST /v1internal:claimBankedQuotaReset (idempotent requestId)
                    <br />
                    <span style={{ color: COLORS.emerald }}>
                      ✔ Redeemed! ultra-2 3p-5h restored → 100%
                    </span>
                  </div>
                </div>
              )}
            </div>
          </TerminalWindow>

          {/* Right: 3 independent safety shields */}
          <div style={{ display: "flex", flexDirection: "column", gap: 20 }}>
            {SHIELDS.map((s, idx) => {
              const p = spring({
                frame: frame - (14 + idx * 14),
                fps,
                config: { damping: 20, stiffness: 130 },
              });
              return (
                <div
                  key={s.flag}
                  style={{
                    opacity: p,
                    transform: `translateX(${interpolate(p, [0, 1], [34, 0])}px)`,
                    backgroundColor: "rgba(15, 23, 42, 0.85)",
                    border: `1px solid ${COLORS.borderBright}`,
                    borderLeft: `4px solid ${s.color}`,
                    borderRadius: 16,
                    padding: "20px 24px",
                  }}
                >
                  <div
                    style={{
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "space-between",
                      marginBottom: 10,
                    }}
                  >
                    <span style={{ fontSize: 22, fontWeight: 700, color: COLORS.text }}>
                      {s.title}
                    </span>
                    <Badge
                      label={s.flag}
                      color={s.color}
                      bg={s.bg}
                      style={{ fontSize: 15, padding: "5px 12px" }}
                    />
                  </div>
                  <div
                    style={{
                      fontSize: 17,
                      lineHeight: 1.45,
                      color: COLORS.textMuted,
                      fontFamily: FONTS.sans,
                    }}
                  >
                    {s.detail}
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      </div>
    </SceneShell>
  );
};
