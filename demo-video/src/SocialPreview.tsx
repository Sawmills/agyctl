import React from "react";
import { AbsoluteFill } from "remotion";
import { Badge, COLORS, FONTS, TerminalWindow } from "./theme";

/** 1280x640 GitHub Repository Social Preview / OpenGraph Banner */
export const SocialPreview: React.FC = () => {
  return (
    <AbsoluteFill
      style={{
        backgroundColor: COLORS.bg,
        fontFamily: FONTS.sans,
        color: COLORS.text,
        padding: "54px 64px",
        display: "grid",
        gridTemplateColumns: "1.05fr 0.95fr",
        gap: 44,
        alignItems: "center",
        overflow: "hidden",
      }}
    >
      <div
        style={{
          position: "absolute",
          inset: 0,
          backgroundImage:
            "radial-gradient(rgba(148, 163, 184, 0.14) 1px, transparent 1px)",
          backgroundSize: "28px 28px",
          opacity: 0.5,
        }}
      />
      <div
        style={{
          position: "absolute",
          top: -180,
          left: -120,
          width: 560,
          height: 560,
          borderRadius: "50%",
          background: `radial-gradient(circle, ${COLORS.cyan}26 0%, transparent 70%)`,
          filter: "blur(24px)",
        }}
      />
      <div
        style={{
          position: "absolute",
          bottom: -200,
          right: -120,
          width: 520,
          height: 520,
          borderRadius: "50%",
          background: `radial-gradient(circle, ${COLORS.violet}24 0%, transparent 70%)`,
          filter: "blur(28px)",
        }}
      />

      {/* Left Column: Branding */}
      <div style={{ position: "relative", zIndex: 2 }}>
        <Badge
          label="RUST 2024 · APACHE-2.0"
          color={COLORS.cyan}
          bg={COLORS.cyanSoft}
          style={{ fontSize: 15, padding: "6px 14px", marginBottom: 20 }}
        />
        <div
          style={{
            fontSize: 92,
            fontWeight: 800,
            letterSpacing: "-0.045em",
            lineHeight: 1.0,
            background: `linear-gradient(135deg, #FFFFFF 0%, ${COLORS.cyan} 58%, ${COLORS.emerald} 100%)`,
            WebkitBackgroundClip: "text",
            WebkitTextFillColor: "transparent",
            marginBottom: 18,
          }}
        >
          agyctl
        </div>
        <div
          style={{
            fontSize: 27,
            fontWeight: 600,
            lineHeight: 1.32,
            color: COLORS.text,
            marginBottom: 24,
          }}
        >
          Multi-Account Manager, Dual-Bucket Quota Monitor & HA Server for Google Antigravity
        </div>
        <div style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
          <Badge label="Gemini + 3P Routing" color={COLORS.cyan} bg={COLORS.cyanSoft} style={{ fontSize: 14, padding: "6px 12px" }} />
          <Badge label="Zero-$HOME Relay" color={COLORS.amber} bg={COLORS.amberSoft} style={{ fontSize: 14, padding: "6px 12px" }} />
          <Badge label="Banked Resets" color={COLORS.emerald} bg={COLORS.emeraldSoft} style={{ fontSize: 14, padding: "6px 12px" }} />
          <Badge label="App & IDE app-auth" color={COLORS.violet} bg={COLORS.violetSoft} style={{ fontSize: 14, padding: "6px 12px" }} />
        </div>
      </div>

      {/* Right Column: Live Terminal Preview */}
      <div style={{ position: "relative", zIndex: 2 }}>
        <TerminalWindow title="agyctl usage">
          <div style={{ fontSize: 16, marginBottom: 16 }}>
            <span style={{ color: COLORS.emerald }}>❯ </span>
            <span style={{ color: COLORS.text }}>agyctl usage</span>
          </div>
          <div style={{ fontSize: 14, color: COLORS.textMuted, marginBottom: 14 }}>
            <strong style={{ color: COLORS.cyan }}>ultra-1</strong> (plan: ultra)
          </div>
          {[
            { label: "Gemini · 5h", pct: 94, color: COLORS.cyan },
            { label: "Gemini · Wk", pct: 90, color: COLORS.cyan },
            { label: "Claude/3P · 5h", pct: 100, color: COLORS.amber },
            { label: "Claude/3P · Wk", pct: 100, color: COLORS.amber },
          ].map((row) => (
            <div key={row.label} style={{ marginBottom: 12 }}>
              <div style={{ display: "flex", justifyContent: "space-between", fontSize: 14, marginBottom: 4 }}>
                <span style={{ color: row.color }}>{row.label}</span>
                <span style={{ color: COLORS.text, fontWeight: 700 }}>{row.pct}%</span>
              </div>
              <div style={{ height: 10, borderRadius: 999, backgroundColor: "#1E293B" }}>
                <div
                  style={{
                    height: "100%",
                    width: `${row.pct}%`,
                    borderRadius: 999,
                    backgroundColor: row.color,
                  }}
                />
              </div>
            </div>
          ))}
          <div
            style={{
              marginTop: 16,
              paddingTop: 12,
              borderTop: `1px solid ${COLORS.border}`,
              fontSize: 14,
              display: "flex",
              justifyContent: "space-between",
              color: COLORS.textMuted,
            }}
          >
            <span>
              AI Credits: <strong style={{ color: COLORS.amber }}>0</strong>
            </span>
            <span>
              Banked Resets: <strong style={{ color: COLORS.emerald }}>2/0</strong>
            </span>
          </div>
        </TerminalWindow>
      </div>
    </AbsoluteFill>
  );
};
