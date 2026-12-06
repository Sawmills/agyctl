import React from "react";
import { interpolate, spring, useCurrentFrame, useVideoConfig } from "remotion";
import { COLORS, FONTS, SceneShell, TerminalWindow, typeText } from "../theme";

type QuotaRow = {
  group: string;
  window: string;
  pct: number;
  reset: string;
  color: string;
};

const QUOTA_ROWS: QuotaRow[] = [
  { group: "Gemini Models", window: "5-hour", pct: 94, reset: "in 4h 23m", color: COLORS.cyan },
  { group: "Gemini Models", window: "Weekly", pct: 90, reset: "in 6d 18h", color: COLORS.cyan },
  { group: "Claude & GPT (3P)", window: "5-hour", pct: 100, reset: "-", color: COLORS.amber },
  { group: "Claude & GPT (3P)", window: "Weekly", pct: 100, reset: "-", color: COLORS.amber },
];

const FLEET_ROWS = [
  {
    alias: "* ultra-1",
    plan: "ultra",
    gem: "94% / 90%",
    p3: "100% / 100%",
    resets: "2/0",
    credits: "0",
    state: "server (1L)",
    pace: "-4 behind",
    paceColor: COLORS.emerald,
  },
  {
    alias: "  ultra-2",
    plan: "ultra",
    gem: "62% / 84%",
    p3: "40% / 78%",
    resets: "1/0",
    credits: "42",
    state: "server (0L)",
    pace: "+2 ahead",
    paceColor: COLORS.amber,
  },
  {
    alias: "  pro-work",
    plan: "pro",
    gem: "100% / 96%",
    p3: "95% / 95%",
    resets: "-",
    credits: "0",
    state: "local",
    pace: "-6 behind",
    paceColor: COLORS.emerald,
  },
];

export const SceneUsageStatus: React.FC = () => {
  const frame = useCurrentFrame();
  const { fps } = useVideoConfig();

  const cmd1 = typeText("agyctl usage", frame, 6, 1.4);
  const showUsage = frame >= 20;
  const cmd2 = typeText("agyctl status", frame, 70, 1.4);
  const showFleet = frame >= 84;

  const leftSpring = spring({ frame, fps, config: { damping: 20, stiffness: 120 } });
  const rightSpring = spring({ frame: frame - 55, fps, config: { damping: 20, stiffness: 120 } });

  return (
    <SceneShell stepLabel="01 / LIVE DUAL-GROUP USAGE & FLEET PACE" accent={COLORS.cyan}>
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
            Live Gemini + Claude/GPT Quotas, Credits, and Banked Resets
          </div>
          <div style={{ fontSize: 23, color: COLORS.textMuted, marginTop: 8 }}>
            Direct <code style={{ color: COLORS.cyan }}>retrieveUserQuotaSummary</code> +{" "}
            <code style={{ color: COLORS.cyan }}>loadCodeAssist</code> polling with zero keyring mutation.
          </div>
        </div>

        <div style={{ display: "grid", gridTemplateColumns: "0.95fr 1.15fr", gap: 30, flex: 1 }}>
          {/* Left: agyctl usage */}
          <TerminalWindow
            title="zsh — agyctl usage"
            style={{
              opacity: leftSpring,
              transform: `translateY(${interpolate(leftSpring, [0, 1], [24, 0])}px)`,
            }}
          >
            <div style={{ fontSize: 22, marginBottom: 20 }}>
              <span style={{ color: COLORS.emerald }}>❯ </span>
              <span style={{ color: COLORS.text }}>{cmd1}</span>
            </div>

            {showUsage && (
              <div>
                <div style={{ fontSize: 19, marginBottom: 20, color: COLORS.text }}>
                  <span style={{ fontWeight: 700, color: COLORS.cyan }}>ultra-1</span>{" "}
                  <span style={{ color: COLORS.textMuted }}>(dev@example.com, plan: ultra)</span>
                </div>

                <div style={{ display: "flex", flexDirection: "column", gap: 18 }}>
                  {QUOTA_ROWS.map((row, idx) => {
                    const barAnim = spring({
                      frame: frame - (24 + idx * 6),
                      fps,
                      config: { damping: 22, stiffness: 100 },
                    });
                    const widthPct = row.pct * barAnim;
                    return (
                      <div key={`${row.group}-${row.window}`}>
                        <div
                          style={{
                            display: "flex",
                            justifyContent: "space-between",
                            fontSize: 18,
                            marginBottom: 7,
                          }}
                        >
                          <span>
                            <span style={{ color: row.color, fontWeight: 600 }}>{row.group}</span>{" "}
                            <span style={{ color: COLORS.textMuted }}>· {row.window}</span>
                          </span>
                          <span>
                            <span style={{ fontWeight: 700, color: COLORS.text }}>
                              {Math.round(widthPct)}%
                            </span>{" "}
                            <span style={{ color: COLORS.textDim, fontSize: 16 }}>
                              {row.reset}
                            </span>
                          </span>
                        </div>
                        <div
                          style={{
                            height: 14,
                            borderRadius: 999,
                            backgroundColor: "#1E293B",
                            overflow: "hidden",
                          }}
                        >
                          <div
                            style={{
                              height: "100%",
                              width: `${widthPct}%`,
                              borderRadius: 999,
                              backgroundColor: row.color,
                              boxShadow: `0 0 12px ${row.color}88`,
                            }}
                          />
                        </div>
                      </div>
                    );
                  })}
                </div>

                <div
                  style={{
                    marginTop: 28,
                    padding: "14px 18px",
                    borderRadius: 12,
                    backgroundColor: "rgba(56, 189, 248, 0.08)",
                    border: `1px solid ${COLORS.cyan}33`,
                    fontSize: 18,
                    color: COLORS.text,
                    display: "flex",
                    justifyContent: "space-between",
                  }}
                >
                  <span>
                    AI Credits: <strong style={{ color: COLORS.amber }}>0</strong>
                  </span>
                  <span>
                    Banked Resets: <strong style={{ color: COLORS.emerald }}>2/0</strong>{" "}
                    <span style={{ color: COLORS.textMuted }}>(total/claimable)</span>
                  </span>
                </div>
              </div>
            )}
          </TerminalWindow>

          {/* Right: agyctl status */}
          <TerminalWindow
            title="zsh — agyctl status --watch"
            style={{
              opacity: rightSpring,
              transform: `translateY(${interpolate(rightSpring, [0, 1], [24, 0])}px)`,
            }}
          >
            <div style={{ fontSize: 22, marginBottom: 20 }}>
              <span style={{ color: COLORS.emerald }}>❯ </span>
              <span style={{ color: COLORS.text }}>{cmd2}</span>
            </div>

            {showFleet && (
              <div style={{ fontSize: 16 }}>
                {/* Header */}
                <div
                  style={{
                    display: "grid",
                    gridTemplateColumns: "1.35fr 0.7fr 1.25fr 1.35fr 0.75fr 1.15fr 1.15fr",
                    color: COLORS.textDim,
                    paddingBottom: 12,
                    borderBottom: `1px solid ${COLORS.borderBright}`,
                    fontWeight: 700,
                  }}
                >
                  <span>Account</span>
                  <span>Plan</span>
                  <span>Gemini</span>
                  <span>3P (Claude)</span>
                  <span>Resets</span>
                  <span>State</span>
                  <span>Pace</span>
                </div>

                {/* Rows */}
                {FLEET_ROWS.map((r, idx) => {
                  const rowOpacity = interpolate(frame - (88 + idx * 8), [0, 10], [0, 1], {
                    extrapolateLeft: "clamp",
                    extrapolateRight: "clamp",
                  });
                  return (
                    <div
                      key={r.alias}
                      style={{
                        opacity: rowOpacity,
                        display: "grid",
                        gridTemplateColumns: "1.35fr 0.7fr 1.25fr 1.35fr 0.75fr 1.15fr 1.15fr",
                        padding: "16px 0",
                        borderBottom: `1px solid ${COLORS.border}`,
                        alignItems: "center",
                      }}
                    >
                      <span style={{ color: idx === 0 ? COLORS.emerald : COLORS.text, fontWeight: 700 }}>
                        {r.alias}
                      </span>
                      <span style={{ color: COLORS.violet }}>{r.plan}</span>
                      <span style={{ color: COLORS.cyan }}>{r.gem}</span>
                      <span style={{ color: COLORS.amber }}>{r.p3}</span>
                      <span style={{ color: COLORS.text }}>{r.resets}</span>
                      <span style={{ color: COLORS.textMuted }}>{r.state}</span>
                      <span style={{ color: r.paceColor, fontWeight: 600 }}>{r.pace}</span>
                    </div>
                  );
                })}

                {/* Fleet summary */}
                <div
                  style={{
                    marginTop: 22,
                    padding: "14px 18px",
                    borderRadius: 12,
                    backgroundColor: COLORS.emeraldSoft,
                    border: `1px solid ${COLORS.emerald}44`,
                    display: "flex",
                    justifyContent: "space-between",
                    fontSize: 18,
                  }}
                >
                  <span style={{ fontWeight: 700, color: COLORS.emerald }}>Fleet Pace</span>
                  <span style={{ color: COLORS.text }}>
                    gem <strong style={{ color: COLORS.emerald }}>-3 behind</strong> · 3p{" "}
                    <strong style={{ color: COLORS.emerald }}>-5 behind</strong>
                  </span>
                </div>

                <div
                  style={{
                    marginTop: 18,
                    fontSize: 16,
                    color: COLORS.textMuted,
                    fontFamily: FONTS.sans,
                  }}
                >
                  Also exports <code style={{ color: COLORS.cyan }}>--json</code> (schema v1) and feeds{" "}
                  <code style={{ color: COLORS.cyan }}>agyctl statusline</code> for tmux, Starship, and Herdr.
                </div>
              </div>
            )}
          </TerminalWindow>
        </div>
      </div>
    </SceneShell>
  );
};
