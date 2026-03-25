import React, { useState } from "react";
import axios from "axios";
import LabShell from "./LabShell";

export default function ReconLab() {
  const [email, setEmail] = useState("");
  const [results, setResults] = useState({});

  const fire = async (key, path, method = "get", body) => {
    try {
      const { data } = method === "post"
        ? await axios.post(path, body)
        : await axios.get(path);
      setResults(r => ({ ...r, [key]: data }));
    } catch(e) { setResults(r => ({ ...r, [key]: e.response?.data })); }
  };

  return (
    <LabShell
      module="8" title="Reconnaissance & Information Disclosure" color="#ec4899"
      owasp="OWASP A05:2021 — Security Misconfiguration"
      description="Reconnaissance is phase 1 of every attack. Attackers probe for: verbose error messages leaking stack traces, different responses that reveal whether an email exists, server headers exposing exact versions, and common paths like /admin or /.env. Each probe here is logged and analyzed by the LLM."
      attacks={["Stack trace leaks DB credentials and server config","Error message differences reveal registered emails","Server headers expose exact version numbers","Scanner probes /admin /wp-admin /.env paths"]}
      defenses={["Generic error messages — real cause logged server-side","Identical responses for existing/non-existing emails","Remove X-Powered-By, generic Server header","Honeypot endpoints that log any access"]}
    >
      <div style={s.grid}>
        {/* Error disclosure */}
        <div style={s.box}>
          <div style={s.title}>🔍 Error Disclosure</div>
          <p style={s.desc}>See what an app reveals when it crashes</p>
          <div style={{ display: "flex", gap: "8px" }}>
            <button style={s.dangerBtn} onClick={() => fire("err_v", "/api/recon/error/verbose")}>Verbose (Vulnerable)</button>
            <button style={s.secureBtn} onClick={() => fire("err_s", "/api/recon/error/secure")}>Secure</button>
          </div>
          {results.err_v && (
            <div style={s.result("#991b1b")}>
              <div style={{ color: "#f87171", fontSize: "11px", fontWeight: "bold" }}>⚠️ Stack trace + credentials leaked!</div>
              <div style={{ color: "#fca5a5", fontSize: "10px", fontFamily: "monospace" }}>{results.err_v.error}</div>
              {results.err_v.config && <pre style={s.pre}>{JSON.stringify(results.err_v.config, null, 2)}</pre>}
            </div>
          )}
          {results.err_s && (
            <div style={s.result("#166534")}>
              <div style={{ color: "#86efac", fontSize: "11px" }}>🛡️ Generic error + ID only. Stack hidden.</div>
              <div style={{ color: "#64748b", fontSize: "10px" }}>Error ID: {results.err_s.errorId}</div>
            </div>
          )}
        </div>

        {/* User enumeration */}
        <div style={s.box}>
          <div style={s.title}>👤 User Enumeration</div>
          <input style={s.input} placeholder="Try: alice@lab.local or fake@nowhere.com"
            value={email} onChange={e => setEmail(e.target.value)} />
          <div style={{ display: "flex", gap: "8px" }}>
            <button style={s.dangerBtn} onClick={() => fire("enum_v", "/api/recon/enumerate/vulnerable", "post", { email })}>
              Vulnerable
            </button>
            <button style={s.secureBtn} onClick={() => fire("enum_s", "/api/recon/enumerate/secure", "post", { email })}>
              Secure
            </button>
          </div>
          {results.enum_v && (
            <div style={s.result("#991b1b")}>
              <div style={{ color: "#f87171", fontSize: "11px", fontWeight: "bold" }}>⚠️ Different message reveals account existence!</div>
              <div style={{ color: "#fca5a5", fontSize: "11px" }}>{results.enum_v.message}</div>
            </div>
          )}
          {results.enum_s && (
            <div style={s.result("#166534")}>
              <div style={{ color: "#86efac", fontSize: "11px" }}>🛡️ Same message regardless of email existence</div>
              <div style={{ color: "#64748b", fontSize: "11px" }}>{results.enum_s.message}</div>
            </div>
          )}
        </div>

        {/* Honeypots */}
        <div style={s.box}>
          <div style={s.title}>🍯 Honeypot Scanner Traps</div>
          <p style={s.desc}>These paths are traps. Any access = scanner/attacker detected. Click to simulate a scanner probing them.</p>
          <div style={{ display: "flex", gap: "6px", flexWrap: "wrap" }}>
            {["/admin", "/wp-admin", "/phpmyadmin", "/env", "/backup.zip"].map(path => (
              <button key={path} style={s.scanBtn}
                onClick={() => fire(`honey_${path}`, `/api/recon/${path.replace("/","")}`).catch(()=>{})}>
                {path}
              </button>
            ))}
          </div>
          {Object.keys(results).filter(k => k.startsWith("honey_")).map(k => (
            <div key={k} style={s.result("#7f1d1d")}>
              <div style={{ color: "#f87171", fontSize: "11px" }}>
                🍯 {results[k].triggered} — Access logged to attack dashboard!
              </div>
            </div>
          ))}
        </div>

        {/* Headers */}
        <div style={s.box}>
          <div style={s.title}>📡 Server Fingerprinting</div>
          <p style={s.desc}>Headers can reveal exact server versions — attackers use this to find exploits</p>
          <div style={{ display: "flex", gap: "8px" }}>
            <button style={s.dangerBtn} onClick={() => fire("hdr_v", "/api/recon/headers/vulnerable")}>Vulnerable Headers</button>
            <button style={s.secureBtn} onClick={() => fire("hdr_s", "/api/recon/headers/secure")}>Secure Headers</button>
          </div>
          {results.hdr_v && (
            <div style={s.result("#991b1b")}>
              <div style={{ color: "#f87171", fontSize: "11px", fontWeight: "bold" }}>⚠️ Version exposed in response headers</div>
              <div style={{ color: "#64748b", fontSize: "11px" }}>{results.hdr_v.message}</div>
            </div>
          )}
          {results.hdr_s && (
            <div style={s.result("#166534")}>
              <div style={{ color: "#86efac", fontSize: "11px" }}>🛡️ {results.hdr_s.defense}</div>
            </div>
          )}
        </div>

        {/* Request fingerprint */}
        <div style={{ ...s.box, gridColumn: "1/-1" }}>
          <div style={s.title}>🔎 Your Request Fingerprint</div>
          <p style={s.desc}>This is what the server sees about every request you make — useful for bot detection</p>
          <button style={s.secureBtn} onClick={() => fire("fp", "/api/recon/fingerprint")}>Show My Fingerprint</button>
          {results.fp && <pre style={{ ...s.pre, maxHeight: "200px", marginTop: "10px" }}>{JSON.stringify(results.fp.fingerprint, null, 2)}</pre>}
        </div>
      </div>
    </LabShell>
  );
}

const s = {
  grid: { display: "grid", gridTemplateColumns: "1fr 1fr", gap: "16px" },
  box: { background: "#0d1117", border: "1px solid #1e2d3d", borderRadius: "8px", padding: "16px" },
  title: { color: "#ec4899", fontSize: "13px", fontWeight: "bold", marginBottom: "6px" },
  desc: { color: "#64748b", fontSize: "12px", marginBottom: "10px" },
  input: { width: "100%", background: "#1e2d3d", border: "1px solid #334155", borderRadius: "4px", padding: "7px 10px", color: "#e2e8f0", fontSize: "12px", marginBottom: "8px", outline: "none" },
  dangerBtn: { background: "#7f1d1d", color: "#fca5a5", border: "1px solid #991b1b", padding: "6px 12px", borderRadius: "4px", cursor: "pointer", fontSize: "11px" },
  secureBtn: { background: "#052e16", color: "#86efac", border: "1px solid #166534", padding: "6px 12px", borderRadius: "4px", cursor: "pointer", fontSize: "11px" },
  scanBtn: { background: "#1e2d3d", border: "1px solid #334155", color: "#ec4899", padding: "4px 10px", borderRadius: "4px", cursor: "pointer", fontSize: "11px", fontFamily: "monospace" },
  result: (border) => ({ marginTop: "8px", padding: "8px", borderRadius: "4px", background: "#0d1117", border: `1px solid ${border}` }),
  pre: { color: "#94a3b8", fontSize: "10px", margin: 0, overflow: "auto", maxHeight: "150px", background: "#1e2d3d", padding: "8px", borderRadius: "4px" },
};
