import React from "react";
import { interpolate, spring, useCurrentFrame, useVideoConfig } from "remotion";
import { Badge, COLORS, FONTS, SceneShell } from "../theme";

const SURFACES = [
  { label: "agy CLI (macOS + Linux)", color: COLORS.cyan, bg: COLORS.cyanSoft },
  { label: "Antigravity 2.0 App", color: COLORS.violet, bg: COLORS.violetSoft },
  { label: "IDE Extensions", color: COLORS.amber, bg: COLORS.amberSoft },
  { label: "Python SDK & ACP", color: COLORS.emerald, bg: COLORS.emeraldSoft },
];

const PILLARS = [
  {
    title: "Dual-Group Quotas",
    desc: "Separate 5h & weekly tracking for Gemini and Claude/GPT (3P) + banked resets",
    accent: COLORS.cyan,
  },
  {
    title: "Zero-$HOME Relay",
    desc: "HTTPS_PROXY + AGY_CA_CERT swaps Bearer tokens in-flight; git/ssh/cargo stay intact",
    accent: COLORS.amber,
  },
  {
    title: "HA Account Server",
    desc: "AES-256-GCM vault + PostgreSQL advisory leases keep refresh tokens off laptops",
    accent: COLORS.emerald,
  },
];

export const SceneIntro: React.FC = () => {
  const frame = useCurrentFrame();
  const { fps } = useVideoConfig();

  const titleSpring = spring({ frame, fps, config: { damping: 18, stiffness: 120 } });
  const titleY = interpolate(titleSpring, [0, 1], [42, 0]);
  const titleOpacity = interpolate(frame, [0, 16], [0, 1], { extrapolateRight: "clamp" });

  return (
    <SceneShell accent={COLORS.cyan}>
      <div
        style={{
          height: "100%",
          display: "flex",
          flexDirection: "column",
          alignItems: "center",
          justifyContent: "center",
          padding: "0 100px",
          textAlign: "center",
        }}
      >
        <div
          style={{
            opacity: titleOpacity,
            transform: `translateY(${titleY}px)`,
            display: "flex",
            flexDirection: "column",
            alignItems: "center",
          }}
        >
          <Badge
            label="OPEN SOURCE · RUST 2024 · APACHE-2.0"
            color={COLORS.cyan}
            bg={COLORS.cyanSoft}
            style={{ fontSize: 18, marginBottom: 28, letterSpacing: "0.06em" }}
          />
          <div
            style={{
              fontSize: 124,
              fontWeight: 800,
              letterSpacing: "-0.045em",
              lineHeight: 1.0,
              background: `linear-gradient(135deg, #FFFFFF 0%, ${COLORS.cyan} 55%, ${COLORS.violet} 100%)`,
              WebkitBackgroundClip: "text",
              WebkitTextFillColor: "transparent",
              marginBottom: 22,
            }}
          >
            agyctl
          </div>
          <div
            style={{
              fontSize: 40,
              fontWeight: 600,
              color: COLORS.text,
              maxWidth: 1180,
              lineHeight: 1.28,
              letterSpacing: "-0.02em",
            }}
          >
            Multi-Account Control Plane for Google Antigravity
          </div>
        </div>

        {/* Surface pills */}
        <div
          style={{
            display: "flex",
            gap: 16,
            marginTop: 40,
            flexWrap: "wrap",
            justifyContent: "center",
          }}
        >
          {SURFACES.map((s, idx) => {
            const p = spring({
              frame: frame - (16 + idx * 5),
              fps,
              config: { damping: 20, stiffness: 160 },
            });
            return (
              <div
                key={s.label}
                style={{
                  opacity: p,
                  transform: `translateY(${interpolate(p, [0, 1], [18, 0])}px)`,
                }}
              >
                <Badge label={s.label} color={s.color} bg={s.bg} />
              </div>
            );
          })}
        </div>

        {/* Three engineering pillars */}
        <div
          style={{
            display: "grid",
            gridTemplateColumns: "repeat(3, 1fr)",
            gap: 24,
            marginTop: 54,
            width: "100%",
            maxWidth: 1520,
          }}
        >
          {PILLARS.map((card, idx) => {
            const p = spring({
              frame: frame - (38 + idx * 8),
              fps,
              config: { damping: 22, stiffness: 130 },
            });
            return (
              <div
                key={card.title}
                style={{
                  opacity: p,
                  transform: `translateY(${interpolate(p, [0, 1], [28, 0])}px)`,
                  backgroundColor: "rgba(15, 23, 42, 0.78)",
                  border: `1px solid ${COLORS.borderBright}`,
                  borderTop: `3px solid ${card.accent}`,
                  borderRadius: 16,
                  padding: "26px 28px",
                  textAlign: "left",
                }}
              >
                <div
                  style={{
                    fontSize: 25,
                    fontWeight: 700,
                    color: COLORS.text,
                    marginBottom: 10,
                  }}
                >
                  {card.title}
                </div>
                <div
                  style={{
                    fontSize: 19,
                    lineHeight: 1.45,
                    color: COLORS.textMuted,
                    fontFamily: FONTS.sans,
                  }}
                >
                  {card.desc}
                </div>
              </div>
            );
          })}
        </div>
      </div>
    </SceneShell>
  );
};
