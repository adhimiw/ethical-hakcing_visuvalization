import React, { useState } from "react";
import axios from "axios";
import LabShell from "./LabShell";

export default function CSRFLab() {
  const [to, setTo] = useState("attacker@evil.com");
  const [amount, setAmount] = useState("5000");
  const [csrfToken, setCsrfToken] = useState("");
  const [sessionId, setSessionId] = useState("");
  const [results, setResults] = useState({});

  const getCSRFToken = async () => {
    try {
      const { data } = await axios.get("/api/csrf/token");
      setCsrfToken(data.csrfToken);
      setSessionId(data.sessionId);
    } catch(e) {}
  };

  const fire = async (key, secure, origin, useToken) => {
    const headers = { Origin: origin };
    if (useToken) { headers["X-CSRF-Token"] = csrfToken; headers["X-Session-ID"] = sessionId; }
    try {
      const { data } = await axios.post(
        secure ? "/api/csrf/transfer/secure" : "/api/csrf/transfer/vulnerable",
        { to, amount, csrfToken: useToken ? csrfToken : undefined },
        { headers }
      );
      setResults(r => ({ ...r, [key]: data }));
    } catch(e) { setResults(r => ({ ...r, [key]: e.response?.data })); }
  };

  return (
    <LabShell
      module="7" title="CSRF Attack" color="#8b5cf6"
      owasp="OWASP A01:2021 — Broken Access Control"
      description="CSRF tricks a victim's browser into making requests to another site using their active session cookie. A malicious page can auto-submit a bank transfer form — the browser attaches the victim's session cookies automatically. The vulnerable endpoint executes the transfer; the secure one validates Origin + CSRF token."
      attacks={["Auto-submit form from evil.com — browser sends session cookie","State-changing GET request exploited via image tag","JSON CSRF via fetch from evil.com","Subdomain takeover to bypass same-origin"]}
      defenses={["SameSite=Strict cookie attribute","Synchronizer token pattern (per-request CSRF token)","Origin/Referer header validation","Double submit cookie pattern"]}
    >
      <div style={s.inputs}>
        <div>
          <div style={s.label}>Transfer To</div>
          <input style={s.input} value={to} onChange={e => setTo(e.target.value)} placeholder="recipient@evil.com" />
        </div>
        <div>
          <div style={s.label}>Amount ($)</div>
          <input style={s.input} value={amount} onChange={e => setAmount(e.target.value)} type="number" />
        </div>
        <div>
          <div style={s.label}>CSRF Token (for secure tests)</div>
          <div style={{ display: "flex", gap: "6px", alignItems: "center" }}>
            <input style={{ ...s.input, flex: 1 }} value={csrfToken.slice(0, 20) + (csrfToken.length > 20 ? "..." : "")} readOnly placeholder="Get token first..." />
            <button style={s.btn} onClick={getCSRFToken}>Get Token</button>
          </div>
        </div>
      </div>

      <div style={s.scenarioGrid}>
        {[
          {
            key: "evil_vuln",
            label: "🌐 Scenario 1: Request from evil.com → Vulnerable",
            desc: "Simulates attacker's page sending forged request",
            secure: false, origin: "http://evil-site.com", useToken: false,
            isAttack: true,
          },
          {
            key: "evil_secure",
            label: "🌐 Scenario 2: Request from evil.com → Secure",
            desc: "Same forged request hits the protected endpoint",
            secure: true, origin: "http://evil-site.com", useToken: false,
            isAttack: true,
          },
          {
            key: "legit_no_token",
            label: "🔑 Scenario 3: Legitimate origin, no CSRF token",
            desc: "Real app, but forgot to include the token",
            secure: true, origin: "http://localhost:5173", useToken: false,
            isAttack: false,
          },
          {
            key: "legit_with_token",
            label: "✅ Scenario 4: Legitimate origin + valid CSRF token",
            desc: "Correct implementation — transfer should succeed",
            secure: true, origin: "http://localhost:5173", useToken: true,
            isAttack: false,
          },
        ].map((sc) => (
          <div key={sc.key} style={{ ...s.scenario, border: `1px solid ${sc.isAttack ? "#7f1d1d" : "#1e3a5f"}` }}>
            <div style={{ color: sc.isAttack ? "#f87171" : "#38bdf8", fontSize: "12px", fontWeight: "bold" }}>{sc.label}</div>
            <div style={{ color: "#64748b", fontSize: "11px", marginBottom: "8px" }}>{sc.desc}</div>
            <div style={{ color: "#334155", fontSize: "10px", marginBottom: "8px", fontFamily: "monospace" }}>
              Origin: {sc.origin} | Token: {sc.useToken ? "✓" : "✗"}
            </div>
            <button
              style={sc.isAttack ? s.dangerBtn : s.secureBtn}
              onClick={() => fire(sc.key, sc.secure, sc.origin, sc.useToken)}
              disabled={sc.useToken && !csrfToken}>
              {sc.isAttack ? "🎯 Launch Attack" : "🔑 Send Request"}
            </button>
            {results[sc.key] && (
              <div style={{
                marginTop: "8px", padding: "8px", borderRadius: "4px",
                background: results[sc.key]?.blocked ? "#052e16" : results[sc.key]?.transferred ? (sc.isAttack ? "#2d0a0a" : "#052e16") : "#1e2d3d",
              }}>
                {results[sc.key]?.blocked && <div style={{ color: "#86efac", fontSize: "11px", fontWeight: "bold" }}>🛡️ {results[sc.key].reason}</div>}
                {results[sc.key]?.transferred && sc.isAttack && <div style={{ color: "#f87171", fontSize: "11px", fontWeight: "bold" }}>💀 Transfer executed from evil.com!</div>}
                {results[sc.key]?.transferred && !sc.isAttack && <div style={{ color: "#86efac", fontSize: "11px" }}>✓ Transfer approved (legitimate request)</div>}
                {results[sc.key]?.defense && <div style={{ color: "#64748b", fontSize: "10px" }}>Defense: {results[sc.key].defense}</div>}
              </div>
            )}
          </div>
        ))}
      </div>
    </LabShell>
  );
}

const s = {
  inputs: { display: "grid", gridTemplateColumns: "1fr 1fr 2fr", gap: "12px", marginBottom: "20px" },
  label: { color: "#64748b", fontSize: "11px", marginBottom: "4px" },
  input: { width: "100%", background: "#1e2d3d", border: "1px solid #334155", borderRadius: "4px", padding: "8px 10px", color: "#e2e8f0", fontSize: "12px", outline: "none" },
  btn: { background: "#8b5cf6", color: "#fff", border: "none", padding: "8px 12px", borderRadius: "4px", cursor: "pointer", fontSize: "11px", whiteSpace: "nowrap" },
  scenarioGrid: { display: "grid", gridTemplateColumns: "1fr 1fr", gap: "12px" },
  scenario: { background: "#0d1117", borderRadius: "8px", padding: "14px" },
  dangerBtn: { width: "100%", background: "#7f1d1d", color: "#fca5a5", border: "1px solid #991b1b", padding: "7px", borderRadius: "4px", cursor: "pointer", fontSize: "12px" },
  secureBtn: { width: "100%", background: "#052e16", color: "#86efac", border: "1px solid #166534", padding: "7px", borderRadius: "4px", cursor: "pointer", fontSize: "12px" },
};
