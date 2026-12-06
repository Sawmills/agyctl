import React from "react";
import { interpolate, spring, useCurrentFrame, useVideoConfig } from "remotion";
import { Badge, COLORS, FONTS, SceneShell } from "../theme";

const CLIENTS = [
  {
    name: "MacBook Pro · Desktop & IDEs",
    cmd: "agyctl app-auth enable --account ultra-1",
    desc: "launchd refreshes short-lived access tokens into OS Keychain for Antigravity 2.0 App, VS Code, JetBrains, Zed, Xcode.",
    badge: "NO REFRESH TOKEN ON DISK",
    color: COLORS.cyan,
    bg: COLORS.cyanSoft,
  },
  {
    name: "Linux Devbox · Swarms & Lanes",
    cmd: "agyctl lease acquire --group 3p --lane worker-1",
    desc: "Soft multi-lane leases disperse /swarm, /teamwork, and Herdr workers across distinct accounts and quota pools.",
    badge: "SWARM-AWARE LEASES",
    color: COLORS.amber,
    bg: COLORS.amberSoft,
  },
  {
    name: "Teammates · Account Loans",
    cmd: "agyctl loans lend ultra-2 --to teammate@co.com",
    desc: "Time-bounded grants with borrower backoff and full audit trail; borrowers cannot redeem lender banked resets.",
    badge: "AUDITED LOANS",
    color: COLORS.violet,
    bg: COLORS.violetSoft,
  },
];

export const SceneCentralAppAuth: React.FC = () => {
  const frame = useCurrentFrame();
  const { fps } = useVideoConfig();

  const hubSpring = spring({ frame, fps, config: { damping: 20, stiffness: 120 } });

  return (
    <SceneShell stepLabel="04 / AGYCTL-CENTRAL HA SERVER & APP-AUTH" accent={COLORS.emerald}>
      <div
        style={{
          padding: "118px 72px 60px",
          height: "100%",
          display: "flex",
          flexDirection: "column",
          gap: 30,
        }}
      >
        <div>
          <div style={{ fontSize: 48, fontWeight: 800, letterSpacing: "-0.03em" }}>
            One Refresh Owner Across Every Machine, App, and Teammate
          </div>
          <div style={{ fontSize: 23, color: COLORS.textMuted, marginTop: 8 }}>
            <code style={{ color: COLORS.emerald }}>agyctl-central</code> ships with PostgreSQL HA,
            AES-256-GCM vault encryption, web dashboard, Dockerfile, and ArgoCD Kustomize overlays.
          </div>
        </div>

        <div style={{ display: "grid", gridTemplateColumns: "0.88fr 1.12fr", gap: 36, flex: 1 }}>
          {/* Left: Central HA Server Hub */}
          <div
            style={{
              opacity: hubSpring,
              transform: `scale(${interpolate(hubSpring, [0, 1], [0.94, 1])})`,
              backgroundColor: COLORS.bgElevated,
              border: `2px solid ${COLORS.emerald}`,
              borderRadius: 20,
              padding: "32px 32px",
              display: "flex",
              flexDirection: "column",
              justifyContent: "space-between",
              boxShadow: `0 0 48px ${COLORS.emerald}1A`,
            }}
          >
            <div>
              <Badge
                label="AGYCTL-CENTRAL · HA (3 REPLICAS)"
                color={COLORS.emerald}
                bg={COLORS.emeraldSoft}
                style={{ fontSize: 15, marginBottom: 20 }}
              />
              <div style={{ fontSize: 34, fontWeight: 800, color: COLORS.text, marginBottom: 14 }}>
                Encrypted Vault & Single Refresh Owner
              </div>
              <div style={{ fontSize: 19, color: COLORS.textMuted, lineHeight: 1.55 }}>
                Google OAuth refresh tokens are encrypted at rest with AES-256-GCM and refreshed by
                at most one replica via PostgreSQL advisory locks.
              </div>
            </div>

            <div
              style={{
                marginTop: 22,
                padding: "16px 18px",
                borderRadius: 12,
                backgroundColor: "rgba(7, 9, 15, 0.72)",
                border: `1px solid ${COLORS.borderBright}`,
                fontFamily: FONTS.mono,
                fontSize: 15,
                display: "flex",
                flexDirection: "column",
                gap: 8,
              }}
            >
              <div style={{ display: "flex", justifyContent: "space-between" }}>
                <span style={{ color: COLORS.textMuted }}>refresh_token</span>
                <span style={{ color: COLORS.rose, fontWeight: 700 }}>LOCKED IN VAULT</span>
              </div>
              <div style={{ display: "flex", justifyContent: "space-between" }}>
                <span style={{ color: COLORS.textMuted }}>leased access_token</span>
                <span style={{ color: COLORS.emerald, fontWeight: 700 }}>SHORT-LIVED (&lt;= 60m)</span>
              </div>
            </div>

            <div
              style={{
                display: "grid",
                gridTemplateColumns: "1fr 1fr",
                gap: 14,
                marginTop: 24,
                fontFamily: FONTS.mono,
                fontSize: 16,
              }}
            >
              {[
                "✓ Company SSO Enroll",
                "✓ AES-256-GCM Vault",
                "✓ PG Advisory Leases",
                "✓ Built-in Web UI",
                "✓ /v1/*/resets/claim",
                "✓ K8s + ArgoCD Ready",
              ].map((item) => (
                <div
                  key={item}
                  style={{
                    padding: "10px 14px",
                    borderRadius: 10,
                    backgroundColor: "rgba(52, 211, 153, 0.08)",
                    border: `1px solid ${COLORS.emerald}33`,
                    color: COLORS.emerald,
                  }}
                >
                  {item}
                </div>
              ))}
            </div>
          </div>

          {/* Right: Connected Surfaces */}
          <div style={{ display: "flex", flexDirection: "column", gap: 20, justifyContent: "center" }}>
            {CLIENTS.map((c, idx) => {
              const p = spring({
                frame: frame - (16 + idx * 14),
                fps,
                config: { damping: 20, stiffness: 130 },
              });
              return (
                <div
                  key={c.name}
                  style={{
                    opacity: p,
                    transform: `translateX(${interpolate(p, [0, 1], [32, 0])}px)`,
                    backgroundColor: "rgba(15, 23, 42, 0.85)",
                    border: `1px solid ${COLORS.borderBright}`,
                    borderLeft: `4px solid ${c.color}`,
                    borderRadius: 16,
                    padding: "20px 24px",
                  }}
                >
                  <div
                    style={{
                      display: "flex",
                      justifyContent: "space-between",
                      alignItems: "center",
                      marginBottom: 8,
                    }}
                  >
                    <span style={{ fontSize: 22, fontWeight: 700, color: COLORS.text }}>
                      {c.name}
                    </span>
                    <Badge
                      label={c.badge}
                      color={c.color}
                      bg={c.bg}
                      style={{ fontSize: 13, padding: "4px 10px" }}
                    />
                  </div>
                  <div
                    style={{
                      fontFamily: FONTS.mono,
                      fontSize: 16,
                      color: c.color,
                      marginBottom: 8,
                    }}
                  >
                    ❯ {c.cmd}
                  </div>
                  <div style={{ fontSize: 17, color: COLORS.textMuted, lineHeight: 1.4 }}>
                    {c.desc}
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
