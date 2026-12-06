import React from "react";
import { interpolate, spring, useCurrentFrame, useVideoConfig } from "remotion";
import { Badge, COLORS, FONTS, SceneShell, TerminalWindow, typeText } from "../theme";

export const SceneOutro: React.FC = () => {
  const frame = useCurrentFrame();
  const { fps } = useVideoConfig();

  const cardSpring = spring({ frame, fps, config: { damping: 20, stiffness: 120 } });
  const installCmd = typeText(
    "cargo install --git https://github.com/Sawmills/agyctl --locked",
    frame,
    8,
    2.4,
  );

  return (
    <SceneShell accent={COLORS.violet}>
      <div
        style={{
          height: "100%",
          display: "flex",
          flexDirection: "column",
          alignItems: "center",
          justifyContent: "center",
          padding: "0 120px",
          textAlign: "center",
          opacity: cardSpring,
          transform: `translateY(${interpolate(cardSpring, [0, 1], [30, 0])}px)`,
        }}
      >
        <div
          style={{
            fontSize: 78,
            fontWeight: 800,
            letterSpacing: "-0.04em",
            background: `linear-gradient(135deg, #FFFFFF 0%, ${COLORS.cyan} 55%, ${COLORS.emerald} 100%)`,
            WebkitBackgroundClip: "text",
            WebkitTextFillColor: "transparent",
            marginBottom: 16,
          }}
        >
          Stay in Flow Past Every Quota Wall.
        </div>

        <div style={{ fontSize: 28, color: COLORS.textMuted, marginBottom: 42 }}>
          Start locally in 30 seconds — scale to your team with PostgreSQL HA when ready.
        </div>

        <TerminalWindow title="Quick Start" style={{ width: "100%", maxWidth: 1180, textAlign: "left" }}>
          <div style={{ fontSize: 24, marginBottom: 20 }}>
            <span style={{ color: COLORS.emerald }}>❯ </span>
            <span style={{ color: COLORS.text }}>{installCmd}</span>
          </div>
          <div
            style={{
              display: "grid",
              gridTemplateColumns: "repeat(3, 1fr)",
              gap: 20,
              marginTop: 22,
              paddingTop: 20,
              borderTop: `1px solid ${COLORS.border}`,
              fontSize: 19,
            }}
          >
            <div>
              <div style={{ color: COLORS.cyan, fontWeight: 700 }}>1. Capture & Add</div>
              <div style={{ color: COLORS.textMuted, marginTop: 6 }}>agyctl save ultra-1</div>
              <div style={{ color: COLORS.textMuted }}>agyctl login ultra-2</div>
            </div>
            <div>
              <div style={{ color: COLORS.amber, fontWeight: 700 }}>2. Monitor & Reset</div>
              <div style={{ color: COLORS.textMuted, marginTop: 6 }}>agyctl usage</div>
              <div style={{ color: COLORS.textMuted }}>agyctl resets</div>
            </div>
            <div>
              <div style={{ color: COLORS.emerald, fontWeight: 700 }}>3. Launch & Scale</div>
              <div style={{ color: COLORS.textMuted, marginTop: 6 }}>agyctl agy</div>
              <div style={{ color: COLORS.textMuted }}>agyctl app-auth enable</div>
            </div>
          </div>
        </TerminalWindow>

        <div style={{ display: "flex", gap: 18, marginTop: 42, alignItems: "center" }}>
          <Badge label="github.com/Sawmills/agyctl" color={COLORS.cyan} bg={COLORS.cyanSoft} />
          <Badge label="Apache-2.0" color={COLORS.emerald} bg={COLORS.emeraldSoft} />
          <Badge label="macOS · Linux · K8s" color={COLORS.violet} bg={COLORS.violetSoft} />
        </div>
      </div>
    </SceneShell>
  );
};
