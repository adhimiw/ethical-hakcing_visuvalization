import React, { useState, useEffect, useCallback } from "react";
import axios from "axios";

const ATTACK_COLORS = {
  brute_force: "#ef4444", credential_stuffing: "#f97316",
  otp_bypass_attempt: "#eab308", captcha_bypass_attempt: "#8b5cf6",
  hold_bypass_attempt: "#06b6d4", rapid_fire_login: "#ec4899",
  email_enumeration: "#64748b", sql_injection: "#ef4444",
  xss_injection: "#f97316", jwt_alg_none_attack: "#eab308",
  jwt_replay_attack: "#f59e0b", jwt_token_confusion: "#fbbf24",
  malicious_file_upload: "#22c55e", idor_access_control: "#3b82f6",
  csrf_attack: "#8b5cf6", reconnaissance: "#ec4899",
};

const MODULE_MAP = {
  brute_force: "M1:Auth", rapid_fire_login: "M1:Auth", hold_bypass_attempt: "M1:Auth",
  otp_bypass_attempt: "M1:Auth", captcha_bypass_attempt: "M1:Auth", email_enumeration: "M1:Auth",
  sql_injection: "M2:SQLi", xss_injection: "M3:XSS",
  jwt_alg_none_attack: "M4:JWT", jwt_replay_attack: "M4:JWT", jwt_token_confusion: "M4:JWT",
  malicious_file_upload: "M5:Upload", idor_access_control: "M6:IDOR",
  csrf_attack: "M7:CSRF", reconnaissance: "M8:Recon",
};

export default function Dashboard() {
  const [stats, setStats] = useState(null);
  const [logs, setLogs] = useState([]);
  const [llmSummary, setLlmSummary] = useState("");
  const [moduleReport, setModuleReport] = useState({ text: "", module: "" });
  const [llmQ, setLlmQ] = useState("");
  const [llmA, setLlmA] = useState("");
  const [loading, setLoading] = useState({});
  const [filter, setFilter] = useState("all");

  const setL = (k, v) => setLoading(p => ({ ...p, [k]: v }));

  const loadData = useCallback(async () => {
    try {
      const [s, l] = await Promise.all([
        axios.get("/api/admin/stats"),
        axios.get("/api/admin/attack-logs?limit=50"),
      ]);
      setStats(s.data);
      setLogs(l.data.logs);
    } catch {}
  }, []);

  useEffect(() => { loadData(); const t = setInterval(loadData, 8000); return () => clearInterval(t); }, []);

  const getSummary = async () => {
    setL("sum", true);
    try {
      const { data } = await axios.get("http://localhost:5050/summary");
      setLlmSummary(data.summary + (data.byType ? `\n\nAttacks by type: ${JSON.stringify(data.byType)}` : ""));
    } catch { setLlmSummary("LLM agent not reachable. Is Ollama running?"); }
    setL("sum", false);
  };

  const getModuleReport = async (mod) => {
    setL("mod", true);
    try {
      const { data } = await axios.get(`http://localhost:5050/module-report/${mod}`);
      setModuleReport({ text: data.report + `\n\nCount: ${data.count} | Avg Risk: ${data.avgRisk}/100 | Blocked: ${data.blockedPercent}%`, module: mod.toUpperCase() });
    } catch { setModuleReport({ text: "LLM not reachable.", module: mod }); }
    setL("mod", false);
  };

  const askLLM = async () => {
    if (!llmQ.trim()) return;
    setL("ask", true);
    try {
      const { data } = await axios.post("http://localhost:5050/analyze", { question: llmQ });
      setLlmA(data.answer);
    } catch { setLlmA("LLM not reachable."); }
    setL("ask", false);
  };

  const filteredLogs = filter === "all" ? logs : logs.filter(l => {
    if (filter === "blocked") return l.blocked;
    if (filter === "passed") return !l.blocked;
    return MODULE_MAP[l.attackType] === filter;
  });

  return (
    <div style={{ padding: "24px", maxWidth: "1400px", margin: "0 auto", fontFamily: "monospace" }}>
      <div style={{ color: "#38bdf8", fontSize: "22px", fontWeight: "bold", marginBottom: "4px" }}>📊 AuthGuard Lab — Attack Dashboard</div>
      <div style={{ color: "#64748b", fontSize: "12px", marginBottom: "20px" }}>Live attack monitor · Refreshes every 8s · {logs.length} recent events</div>

      {/* Stats grid */}
      {stats && (
        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(140px,1fr))", gap: "10px", marginBottom: "24px" }}>
          {[
            { n: stats.users.total, l: "Users", c: "#38bdf8" },
            { n: stats.users.verified, l: "Verified", c: "#22c55e" },
            { n: stats.users.locked, l: "Locked", c: "#ef4444" },
            { n: stats.attacks.total, l: "Total Attacks", c: "#f97316" },
            ...stats.attacks.byType.slice(0, 8).map(t => ({
              n: t.count, l: t._id?.replace(/_/g," ").slice(0,16), c: ATTACK_COLORS[t._id] || "#64748b"
            })),
          ].map((item, i) => (
            <div key={i} style={{ background: "#0d1117", border: `1px solid ${item.c}20`, borderRadius: "8px", padding: "14px" }}>
              <div style={{ fontSize: "28px", fontWeight: "bold", color: item.c }}>{item.n}</div>
              <div style={{ color: "#64748b", fontSize: "11px" }}>{item.l}</div>
            </div>
          ))}
        </div>
      )}

      {/* LLM Panel */}
      <div style={{ background: "#0d1117", border: "1px solid #1e3a5f", borderRadius: "10px", padding: "20px", marginBottom: "20px" }}>
        <div style={{ color: "#38bdf8", fontSize: "14px", fontWeight: "bold", marginBottom: "12px" }}>
          🤖 Ollama Security Agent — llama3.2:3b (your RTX 4050)
        </div>
        <div style={{ display: "flex", gap: "8px", flexWrap: "wrap", marginBottom: "12px" }}>
          <button style={btn("#38bdf8")} onClick={getSummary} disabled={loading.sum}>
            {loading.sum ? "Analyzing..." : "Get 1h Threat Summary"}
          </button>
          {["auth","sqli","xss","jwt","upload","idor","csrf","recon"].map(m => (
            <button key={m} style={btn("#64748b", "small")} onClick={() => getModuleReport(m)} disabled={loading.mod}>
              Report: {m.toUpperCase()}
            </button>
          ))}
        </div>
        {llmSummary && <div style={llmBox}>{llmSummary}</div>}
        {moduleReport.text && <div style={llmBox}><b style={{ color: "#38bdf8" }}>Module {moduleReport.module}:</b>{"\n"}{moduleReport.text}</div>}

        <div style={{ display: "flex", gap: "8px", marginTop: "12px" }}>
          <input style={inputSt} placeholder="Ask the AI: 'What is SQL injection?', 'How does CSRF work?'..."
            value={llmQ} onChange={e => setLlmQ(e.target.value)}
            onKeyDown={e => e.key === "Enter" && askLLM()} />
          <button style={btn("#8b5cf6")} onClick={askLLM} disabled={loading.ask}>
            {loading.ask ? "Thinking..." : "Ask AI"}
          </button>
        </div>
        {llmA && <div style={{ ...llmBox, marginTop: "10px" }}>{llmA}</div>}
      </div>

      {/* Filter bar */}
      <div style={{ display: "flex", gap: "6px", flexWrap: "wrap", marginBottom: "12px" }}>
        {["all","blocked","passed","M1:Auth","M2:SQLi","M3:XSS","M4:JWT","M5:Upload","M6:IDOR","M7:CSRF","M8:Recon"].map(f => (
          <button key={f} onClick={() => setFilter(f)} style={{
            background: filter === f ? "#1e3a5f" : "#0d1117",
            border: `1px solid ${filter === f ? "#38bdf8" : "#334155"}`,
            color: filter === f ? "#38bdf8" : "#64748b",
            padding: "4px 10px", borderRadius: "4px", cursor: "pointer", fontSize: "11px",
          }}>{f}</button>
        ))}
        <button style={{ marginLeft: "auto", ...btn("#64748b","small") }} onClick={loadData}>↻ Refresh</button>
      </div>

      {/* Logs table */}
      <div style={{ background: "#0d1117", border: "1px solid #1e2d3d", borderRadius: "10px", overflow: "hidden" }}>
        <table style={{ width: "100%", borderCollapse: "collapse" }}>
          <thead>
            <tr style={{ background: "#0a0f14" }}>
              {["Time","Module","Attack Type","IP","Endpoint","Blocked","Risk","LLM Analysis"].map(h => (
                <th key={h} style={{ padding: "10px 12px", color: "#334155", fontSize: "10px", textTransform: "uppercase", textAlign: "left", borderBottom: "1px solid #1e2d3d" }}>{h}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {filteredLogs.length === 0 ? (
              <tr><td colSpan={8} style={{ padding: "32px", textAlign: "center", color: "#334155", fontSize: "12px" }}>
                No attacks yet — run <code style={{ color: "#38bdf8" }}>make attack</code> to simulate all modules
              </td></tr>
            ) : filteredLogs.map((l, i) => (
              <tr key={i} style={{ borderBottom: "1px solid #0a0f14" }}>
                <td style={td}><span style={{ color: "#334155" }}>{new Date(l.timestamp).toLocaleTimeString()}</span></td>
                <td style={td}><span style={{ color: "#38bdf8", fontSize: "10px" }}>{MODULE_MAP[l.attackType] || "—"}</span></td>
                <td style={td}><span style={{ color: ATTACK_COLORS[l.attackType] || "#94a3b8", fontSize: "11px" }}>{l.attackType?.replace(/_/g," ")}</span></td>
                <td style={td}><span style={{ color: "#64748b", fontFamily: "monospace", fontSize: "10px" }}>{l.ip}</span></td>
                <td style={td}><span style={{ color: "#334155", fontFamily: "monospace", fontSize: "10px" }}>{l.endpoint}</span></td>
                <td style={td}>{l.blocked ? <span style={{ color: "#22c55e", fontSize: "11px" }}>🛡️ Yes</span> : <span style={{ color: "#f97316", fontSize: "11px" }}>⚠️ No</span>}</td>
                <td style={td}>
                  {l.riskScore != null ? (
                    <span style={{
                      background: l.riskScore >= 75 ? "#450a0a" : l.riskScore >= 50 ? "#431407" : "#052e16",
                      color: l.riskScore >= 75 ? "#f87171" : l.riskScore >= 50 ? "#fb923c" : "#86efac",
                      padding: "1px 6px", borderRadius: "3px", fontSize: "11px", fontWeight: "bold",
                    }}>{l.riskScore}</span>
                  ) : <span style={{ color: "#334155", fontSize: "10px" }}>…</span>}
                </td>
                <td style={{ ...td, maxWidth: "240px", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                  <span style={{ color: "#64748b", fontSize: "10px" }}>{l.llmAnalysis || <span style={{ color: "#1e2d3d" }}>pending LLM...</span>}</span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

const td = { padding: "9px 12px" };
const inputSt = { flex: 1, background: "#1e2d3d", border: "1px solid #334155", borderRadius: "4px", padding: "8px 12px", color: "#e2e8f0", fontSize: "12px", outline: "none", fontFamily: "monospace" };
const llmBox = { background: "#0a0f14", border: "1px solid #1e2d3d", borderRadius: "6px", padding: "12px", color: "#94a3b8", fontSize: "12px", lineHeight: 1.7, whiteSpace: "pre-wrap" };
const btn = (c, size) => ({
  background: c + "20", color: c, border: `1px solid ${c}40`,
  padding: size === "small" ? "5px 10px" : "7px 14px",
  borderRadius: "4px", cursor: "pointer", fontSize: size === "small" ? "11px" : "12px",
  fontFamily: "monospace",
});
