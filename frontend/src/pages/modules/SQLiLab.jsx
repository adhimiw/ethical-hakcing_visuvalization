import React, { useState } from "react";
import axios from "axios";
import LabShell from "./LabShell";

export default function SQLiLab() {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [search, setSearch] = useState("");
  const [vulnResult, setVulnResult] = useState(null);
  const [secureResult, setSecureResult] = useState(null);
  const [searchVuln, setSearchVuln] = useState(null);
  const [searchSecure, setSearchSecure] = useState(null);
  const [loading, setLoading] = useState({});

  const setL = (k, v) => setLoading(p => ({...p, [k]: v}));

  const fireVuln = async () => {
    setL("vuln", true);
    try {
      const { data } = await axios.post("/api/sqli/vulnerable", { username, password });
      setVulnResult(data);
    } catch(e) { setVulnResult(e.response?.data); }
    setL("vuln", false);
  };

  const fireSecure = async () => {
    setL("sec", true);
    try {
      const { data } = await axios.post("/api/sqli/secure", { username, password });
      setSecureResult(data);
    } catch(e) { setSecureResult(e.response?.data); }
    setL("sec", false);
  };

  const fireSearchVuln = async () => {
    setL("sv", true);
    try {
      const { data } = await axios.get(`/api/sqli/vulnerable-search?name=${encodeURIComponent(search)}`);
      setSearchVuln(data);
    } catch(e) { setSearchVuln(e.response?.data); }
    setL("sv", false);
  };

  const fireSearchSecure = async () => {
    setL("ss", true);
    try {
      const { data } = await axios.get(`/api/sqli/secure-search?name=${encodeURIComponent(search)}`);
      setSearchSecure(data);
    } catch(e) { setSearchSecure(e.response?.data); }
    setL("ss", false);
  };

  const payloads = [
    { label: "Classic bypass", u: "' OR '1'='1", p: "anything" },
    { label: "Admin via comment", u: "admin'--", p: "wrong" },
    { label: "UNION dump", u: "' UNION SELECT username,password,role,secret,id FROM users--", p: "x" },
    { label: "Drop table", u: "x'; DROP TABLE users;--", p: "y" },
  ];

  return (
    <LabShell
      module="2"
      title="SQL Injection"
      color="#ef4444"
      owasp="OWASP A03:2021 — Injection"
      description="SQL injection lets attackers manipulate database queries by injecting SQL code into input fields. Try the payloads below — watch the vulnerable endpoint return all users, then see the secure endpoint block every attempt."
      attacks={[
        "' OR '1'='1 — bypasses login (always true)",
        "' UNION SELECT ... — dumps full table",
        "admin'-- — comments out password check",
        "'; DROP TABLE users; -- — destroys data",
      ]}
      defenses={[
        "Parameterized queries (prepared statements)",
        "Joi input validation — rejects special chars",
        "SQL injection pattern detection",
        "Principle of least privilege on DB user",
      ]}
    >
      {/* Quick payload injector */}
      <div style={styles.section}>
        <div style={styles.sectionTitle}>⚡ Quick Payloads</div>
        <div style={styles.payloadGrid}>
          {payloads.map((p, i) => (
            <button key={i} style={styles.payloadBtn}
              onClick={() => { setUsername(p.u); setPassword(p.p); }}>
              {p.label}
            </button>
          ))}
        </div>
      </div>

      {/* Login form */}
      <div style={styles.dualPanel}>
        <div style={styles.panel}>
          <div style={styles.panelTitle(true)}>💀 VULNERABLE — Raw string interpolation</div>
          <input style={styles.input} placeholder="Username" value={username} onChange={e => setUsername(e.target.value)} />
          <input style={styles.input} placeholder="Password" value={password} onChange={e => setPassword(e.target.value)} />
          <button style={styles.dangerBtn} onClick={fireVuln} disabled={loading.vuln}>
            {loading.vuln ? "Firing..." : "Fire at Vulnerable"}
          </button>
          {vulnResult && <ResultBox data={vulnResult} isVuln />}
        </div>

        <div style={styles.panel}>
          <div style={styles.panelTitle(false)}>🛡️ SECURE — Parameterized query</div>
          <input style={styles.input} placeholder="Username" value={username} onChange={e => setUsername(e.target.value)} />
          <input style={styles.input} placeholder="Password" value={password} onChange={e => setPassword(e.target.value)} />
          <button style={styles.secureBtn} onClick={fireSecure} disabled={loading.sec}>
            {loading.sec ? "Testing..." : "Fire at Secure"}
          </button>
          {secureResult && <ResultBox data={secureResult} />}
        </div>
      </div>

      {/* Search injection */}
      <div style={styles.section}>
        <div style={styles.sectionTitle}>🔍 UNION-based Search Injection</div>
        <div style={{ display: "flex", gap: "8px", marginBottom: "12px" }}>
          <input style={{ ...styles.input, flex: 1, marginBottom: 0 }}
            placeholder="Search (try: ' UNION SELECT username,password,role,secret,id FROM users--)"
            value={search} onChange={e => setSearch(e.target.value)} />
        </div>
        <div style={{ display: "flex", gap: "8px" }}>
          <button style={styles.dangerBtn} onClick={fireSearchVuln} disabled={loading.sv}>
            Vulnerable Search
          </button>
          <button style={styles.secureBtn} onClick={fireSearchSecure} disabled={loading.ss}>
            Secure Search
          </button>
        </div>
        {searchVuln && <ResultBox data={searchVuln} isVuln label="Vulnerable Search" />}
        {searchSecure && <ResultBox data={searchSecure} label="Secure Search" />}
      </div>
    </LabShell>
  );
}

function ResultBox({ data, isVuln, label }) {
  const isBlocked = data?.blocked || data?.secure;
  const hasRows = data?.results?.length > 0 || (data?.user && data.found);
  return (
    <div style={{
      marginTop: "12px", padding: "12px", borderRadius: "6px",
      background: isVuln && hasRows ? "#2d0a0a" : isBlocked ? "#052e16" : "#1e2d3d",
      border: `1px solid ${isVuln && hasRows ? "#991b1b" : isBlocked ? "#166534" : "#334155"}`,
    }}>
      {label && <div style={{ color: "#64748b", fontSize: "11px", marginBottom: "4px" }}>{label}</div>}
      {isVuln && hasRows && <div style={{ color: "#f87171", marginBottom: "6px", fontWeight: "bold" }}>⚠️ DATA LEAKED</div>}
      {isBlocked && <div style={{ color: "#86efac", marginBottom: "6px", fontWeight: "bold" }}>🛡️ BLOCKED</div>}
      {data?.query && <div style={{ color: "#f59e0b", fontSize: "11px", fontFamily: "monospace", marginBottom: "6px", wordBreak: "break-all" }}>SQL: {data.query}</div>}
      <pre style={{ color: "#94a3b8", fontSize: "11px", margin: 0, overflow: "auto", maxHeight: "200px" }}>
        {JSON.stringify(data, null, 2)}
      </pre>
    </div>
  );
}

const styles = {
  section: { marginBottom: "24px" },
  sectionTitle: { color: "#94a3b8", fontSize: "13px", fontWeight: "bold", marginBottom: "10px" },
  payloadGrid: { display: "flex", gap: "8px", flexWrap: "wrap" },
  payloadBtn: { background: "#1e2d3d", border: "1px solid #334155", color: "#f59e0b", padding: "6px 12px", borderRadius: "4px", cursor: "pointer", fontSize: "12px", fontFamily: "monospace" },
  dualPanel: { display: "grid", gridTemplateColumns: "1fr 1fr", gap: "16px", marginBottom: "24px" },
  panel: { background: "#0d1117", border: "1px solid #1e2d3d", borderRadius: "8px", padding: "16px" },
  panelTitle: (vuln) => ({ color: vuln ? "#ef4444" : "#22c55e", fontSize: "12px", fontWeight: "bold", marginBottom: "12px" }),
  input: { width: "100%", background: "#1e2d3d", border: "1px solid #334155", borderRadius: "4px", padding: "8px 12px", color: "#e2e8f0", fontSize: "13px", marginBottom: "8px", outline: "none", fontFamily: "monospace" },
  dangerBtn: { background: "#7f1d1d", color: "#fca5a5", border: "1px solid #991b1b", padding: "8px 16px", borderRadius: "4px", cursor: "pointer", fontSize: "13px", width: "100%" },
  secureBtn: { background: "#052e16", color: "#86efac", border: "1px solid #166534", padding: "8px 16px", borderRadius: "4px", cursor: "pointer", fontSize: "13px", width: "100%" },
};
