import React, { useState } from "react";
import axios from "axios";
import LabShell from "./LabShell";

export default function IDORLab() {
  const [userId, setUserId] = useState("1");
  const [targetId, setTargetId] = useState("3");
  const [results, setResults] = useState({});

  const fire = async (key, secure, path, body) => {
    const base = secure ? "secure" : "vulnerable";
    const fullPath = `/api/idor/${base}/${path}?userId=${userId}`;
    try {
      const method = body ? "post" : "get";
      const { data } = await axios[method](fullPath, body || undefined);
      setResults(r => ({ ...r, [key]: { ...data, _secure: secure } }));
    } catch(e) {
      setResults(r => ({ ...r, [key]: { ...(e.response?.data||{}), _secure: secure } }));
    }
  };

  return (
    <LabShell
      module="6" title="IDOR & Broken Access Control" color="#3b82f6"
      owasp="OWASP A01:2021 — Broken Access Control"
      description="IDOR (Insecure Direct Object Reference) occurs when an app uses user-controllable input to access objects directly. As User 1, try accessing User 3's (admin) profile — the vulnerable endpoint returns SSN and balance. The secure endpoint enforces object-level authorization."
      attacks={["Access other user's profile by changing ID","Read another user's order history","Mass assignment: send role:admin in request body","Horizontal privilege escalation (user→user)","Vertical privilege escalation (user→admin)"]}
      defenses={["Object-level authorization on every request","Check: WHERE resource.ownerId = authenticatedUser","Field whitelist — role/balance never updated from body","Indirect references (UUIDs instead of sequential IDs)","Verify ownership before any data access"]}
    >
      <div style={s.controls}>
        <div>
          <div style={s.label}>Authenticated as User ID</div>
          <select style={s.select} value={userId} onChange={e => setUserId(e.target.value)}>
            <option value="1">User 1 (alice)</option>
            <option value="2">User 2 (bob)</option>
            <option value="3">User 3 (admin)</option>
          </select>
        </div>
        <div>
          <div style={s.label}>Target Resource ID</div>
          <select style={s.select} value={targetId} onChange={e => setTargetId(e.target.value)}>
            <option value="1">Profile 1 (alice)</option>
            <option value="2">Profile 2 (bob)</option>
            <option value="3">Profile 3 (admin) ← juicy target</option>
          </select>
        </div>
      </div>

      <div style={s.grid}>
        {[
          { key: "profile", label: "User Profile (SSN + Balance)", path: `profile/${targetId}` },
          { key: "order", label: "Order History (Order #102, owned by User 2)", path: "order/102" },
        ].map(({ key, label, path }) => (
          <div key={key} style={s.row}>
            <div style={s.rowLabel}>{label}</div>
            <div style={{ display: "flex", gap: "8px" }}>
              <button style={s.dangerBtn} onClick={() => fire(key + "_v", false, path)}>Vulnerable ↗</button>
              <button style={s.secureBtn} onClick={() => fire(key + "_s", true, path)}>Secure ↗</button>
            </div>
            <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "8px", marginTop: "8px" }}>
              {results[key + "_v"] && <ResultBox data={results[key + "_v"]} isVuln />}
              {results[key + "_s"] && <ResultBox data={results[key + "_s"]} />}
            </div>
          </div>
        ))}

        <div style={s.row}>
          <div style={s.rowLabel}>Mass Assignment — Send role:admin in request body</div>
          <div style={{ display: "flex", gap: "8px" }}>
            <button style={s.dangerBtn}
              onClick={() => fire("mass_v", false, "mass-assignment/", { role: "admin", balance: 999999 })}>
              Vulnerable
            </button>
            <button style={s.secureBtn}
              onClick={() => fire("mass_s", true, "mass-assignment/", { role: "admin", balance: 999999 })}>
              Secure
            </button>
          </div>
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "8px", marginTop: "8px" }}>
            {results["mass_v"] && <ResultBox data={results["mass_v"]} isVuln />}
            {results["mass_s"] && <ResultBox data={results["mass_s"]} />}
          </div>
        </div>
      </div>
    </LabShell>
  );
}

function ResultBox({ data, isVuln }) {
  const isIDOR = data?.isIDOR || data?.isAttack;
  const isBlocked = data?.blocked;
  return (
    <div style={{
      padding: "10px", borderRadius: "6px",
      background: isVuln && (isIDOR) ? "#2d0a0a" : isBlocked ? "#052e16" : "#0d1117",
      border: `1px solid ${isVuln && isIDOR ? "#991b1b" : isBlocked ? "#166534" : "#1e2d3d"}`,
    }}>
      {isVuln && isIDOR && <div style={{ color: "#f87171", fontSize: "11px", fontWeight: "bold" }}>⚠️ IDOR: Unauthorized access!</div>}
      {isBlocked && <div style={{ color: "#86efac", fontSize: "11px", fontWeight: "bold" }}>🛡️ Blocked</div>}
      {data?.data?.ssn && <div style={{ color: "#f87171", fontSize: "11px" }}>SSN exposed: {data.data.ssn}</div>}
      {data?.data?.balance && <div style={{ color: "#f87171", fontSize: "11px" }}>Balance exposed: ${data.data.balance}</div>}
      {data?.reason && <div style={{ color: "#86efac", fontSize: "11px" }}>{data.reason}</div>}
      {data?.updatedUser?.role === "admin" && <div style={{ color: "#f87171", fontSize: "11px", fontWeight: "bold" }}>Role escalated to ADMIN!</div>}
    </div>
  );
}

const s = {
  controls: { display: "flex", gap: "16px", marginBottom: "20px" },
  label: { color: "#64748b", fontSize: "12px", marginBottom: "4px" },
  select: { background: "#1e2d3d", border: "1px solid #334155", color: "#e2e8f0", padding: "8px 12px", borderRadius: "4px", fontSize: "12px" },
  grid: { display: "flex", flexDirection: "column", gap: "16px" },
  row: { background: "#0d1117", border: "1px solid #1e2d3d", borderRadius: "8px", padding: "16px" },
  rowLabel: { color: "#94a3b8", fontSize: "12px", fontWeight: "bold", marginBottom: "8px" },
  dangerBtn: { background: "#7f1d1d", color: "#fca5a5", border: "1px solid #991b1b", padding: "6px 14px", borderRadius: "4px", cursor: "pointer", fontSize: "12px" },
  secureBtn: { background: "#052e16", color: "#86efac", border: "1px solid #166534", padding: "6px 14px", borderRadius: "4px", cursor: "pointer", fontSize: "12px" },
};
