/**
 * LabShell — shared layout wrapper for all module lab pages.
 * Renders: module header, OWASP tag, attack/defense lists, then children.
 */
import React, { useState } from "react";

export default function LabShell({ module, title, color, owasp, description, attacks, defenses, children }) {
  const [showInfo, setShowInfo] = useState(true);

  return (
    <div style={{ padding: "24px", maxWidth: "1200px", margin: "0 auto", fontFamily: "monospace" }}>
      {/* Header */}
      <div style={{
        background: "#0d1117", border: `1px solid ${color}30`, borderRadius: "10px",
        padding: "20px 24px", marginBottom: "20px",
      }}>
        <div style={{ display: "flex", alignItems: "center", gap: "12px", marginBottom: "8px" }}>
          <span style={{
            background: color + "20", color, border: `1px solid ${color}`,
            padding: "3px 10px", borderRadius: "4px", fontSize: "11px", fontWeight: "bold",
          }}>MODULE {module}</span>
          <h1 style={{ color, fontSize: "20px", margin: 0 }}>{title}</h1>
          <span style={{
            marginLeft: "auto", background: "#1e2d3d", color: "#94a3b8",
            padding: "3px 10px", borderRadius: "4px", fontSize: "10px", border: "1px solid #334155",
          }}>{owasp}</span>
          <button onClick={() => setShowInfo(v => !v)}
            style={{ background: "transparent", border: "1px solid #334155", color: "#64748b", padding: "3px 8px", borderRadius: "4px", cursor: "pointer", fontSize: "11px" }}>
            {showInfo ? "Hide Info" : "Show Info"}
          </button>
        </div>
        <p style={{ color: "#94a3b8", fontSize: "13px", margin: 0, lineHeight: 1.6 }}>{description}</p>
      </div>

      {/* Attack / Defense info */}
      {showInfo && (
        <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "12px", marginBottom: "20px" }}>
          <div style={{ background: "#2d0a0a", border: "1px solid #7f1d1d", borderRadius: "8px", padding: "16px" }}>
            <div style={{ color: "#f87171", fontSize: "12px", fontWeight: "bold", marginBottom: "8px" }}>⚔️ Attack Vectors</div>
            {attacks.map((a, i) => (
              <div key={i} style={{ color: "#fca5a5", fontSize: "12px", marginBottom: "4px" }}>• {a}</div>
            ))}
          </div>
          <div style={{ background: "#052e16", border: "1px solid #166534", borderRadius: "8px", padding: "16px" }}>
            <div style={{ color: "#86efac", fontSize: "12px", fontWeight: "bold", marginBottom: "8px" }}>🛡️ Defense Mechanisms</div>
            {defenses.map((d, i) => (
              <div key={i} style={{ color: "#86efac", fontSize: "12px", marginBottom: "4px" }}>✓ {d}</div>
            ))}
          </div>
        </div>
      )}

      {/* Lab content */}
      <div style={{ background: "#0d1117", border: "1px solid #1e2d3d", borderRadius: "10px", padding: "24px" }}>
        {children}
      </div>
    </div>
  );
}
