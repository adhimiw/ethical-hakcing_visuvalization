import React, { useState } from "react";
import axios from "axios";
import LabShell from "./LabShell";

export default function JWTLab() {
  const [tokens, setTokens] = useState(null);
  const [algNoneResult, setAlgNoneResult] = useState(null);
  const [weakResult, setWeakResult] = useState(null);
  const [refreshResult, setRefreshResult] = useState(null);
  const [currentRefresh, setCurrentRefresh] = useState("");

  const issueTokens = async () => {
    try {
      const { data } = await axios.post("/api/jwt/issue", { userId: "1", role: "user" });
      setTokens(data);
      setCurrentRefresh(data.refreshToken);
    } catch(e) { setTokens(e.response?.data); }
  };

  const testAlgNone = async () => {
    // Craft alg:none token manually
    const header = btoa(JSON.stringify({ alg: "none", typ: "JWT" })).replace(/=/g,"").replace(/\+/g,"-").replace(/\//g,"_");
    const payload = btoa(JSON.stringify({ sub: "admin", role: "admin", type: "access" })).replace(/=/g,"").replace(/\+/g,"-").replace(/\//g,"_");
    const algNoneToken = `${header}.${payload}.`;
    try {
      const { data } = await axios.post("/api/jwt/attack/alg-none", { token: algNoneToken });
      setAlgNoneResult({ ...data, craftedToken: algNoneToken });
    } catch(e) { setAlgNoneResult(e.response?.data); }
  };

  const testWeakSecret = async () => {
    try {
      const { data } = await axios.post("/api/jwt/attack/weak-secret", {});
      setWeakResult(data);
    } catch(e) { setWeakResult(e.response?.data); }
  };

  const testRefreshRotation = async () => {
    const oldRefresh = currentRefresh;
    if (!oldRefresh) return;
    try {
      // Rotate once
      const { data } = await axios.post("/api/jwt/refresh", { refreshToken: oldRefresh });
      setCurrentRefresh(data.refreshToken);
      // Try to replay old token
      try {
        const replay = await axios.post("/api/jwt/refresh", { refreshToken: oldRefresh });
        setRefreshResult({ rotated: data, replayResult: "NOT BLOCKED — old token still works!", replayData: replay.data });
      } catch(re) {
        setRefreshResult({ rotated: data, replayBlocked: true, replayError: re.response?.data?.error });
      }
    } catch(e) { setRefreshResult(e.response?.data); }
  };

  return (
    <LabShell
      module="4" title="JWT Security" color="#eab308"
      owasp="OWASP A02:2021 — Cryptographic Failures"
      description="JWT (JSON Web Tokens) are widely misused. Common attacks: alg:none bypass (unsigned tokens accepted), weak secret brute-force, refresh token replay. Each attack is demonstrated live with your local backend."
      attacks={["alg:none — craft unsigned token claiming admin role","Weak secret brute-force (common wordlist)","Refresh token replay after rotation","Token type confusion (using access as refresh)"]}
      defenses={["Explicit algorithm whitelist: algorithms: ['HS256']","Strong secret: crypto.randomBytes(64)","Refresh rotation: old token blacklisted in Redis","Type claim validation on every request"]}
    >
      <div style={s.grid}>
        {/* Issue tokens */}
        <div style={s.box}>
          <div style={s.boxTitle}>1️⃣ Issue Token Pair</div>
          <p style={s.desc}>Get access (15m) + refresh (7d) tokens</p>
          <button style={s.btn} onClick={issueTokens}>Issue Tokens</button>
          {tokens && (
            <div style={s.result}>
              <TokenDisplay label="Access Token (15m)" token={tokens.accessToken} />
              <TokenDisplay label="Refresh Token (7d)" token={tokens.refreshToken} />
              <div style={s.decoded}>
                <div style={s.mini}>Decoded payload:</div>
                <pre style={s.pre}>{JSON.stringify(tokens.decoded, null, 2)}</pre>
              </div>
            </div>
          )}
        </div>

        {/* alg:none */}
        <div style={s.box}>
          <div style={s.boxTitle}>2️⃣ alg:none Attack</div>
          <p style={s.desc}>Crafts a token with no signature claiming admin role. Server MUST reject it.</p>
          <button style={s.dangerBtn} onClick={testAlgNone}>Launch alg:none Attack</button>
          {algNoneResult && (
            <div style={s.result}>
              {algNoneResult.blocked
                ? <div style={s.blocked}>🛡️ BLOCKED: {algNoneResult.defense}</div>
                : <div style={s.pwned}>💀 BYPASSED — Admin token accepted!</div>}
              <div style={s.mini}>Crafted token (3rd segment empty = no signature):</div>
              <div style={{ color: "#f59e0b", fontSize: "10px", wordBreak: "break-all", fontFamily: "monospace" }}>
                {algNoneResult.craftedToken}
              </div>
            </div>
          )}
        </div>

        {/* Weak secret */}
        <div style={s.box}>
          <div style={s.boxTitle}>3️⃣ Weak Secret Brute Force</div>
          <p style={s.desc}>Token signed with "secret" — cracked by trying 8 common words.</p>
          <button style={s.dangerBtn} onClick={testWeakSecret}>Brute Force Secret</button>
          {weakResult && (
            <div style={s.result}>
              {weakResult.cracked
                ? <div style={s.pwned}>💀 Cracked with: "{weakResult.crackedWith}"!</div>
                : <div style={s.blocked}>🛡️ Not cracked</div>}
              <div style={s.mini}>Tried: {weakResult.triedSecrets?.join(", ")}</div>
              <div style={s.mini}>Defense: {weakResult.defense}</div>
              <div style={s.mini}>Strong example: <span style={{ color: "#38bdf8", fontSize: "10px" }}>{weakResult.strongSecretExample?.slice(0,32)}...</span></div>
            </div>
          )}
        </div>

        {/* Refresh rotation */}
        <div style={s.box}>
          <div style={s.boxTitle}>4️⃣ Refresh Token Rotation</div>
          <p style={s.desc}>Issue tokens first, then rotate. Old token is blacklisted in Redis instantly.</p>
          <button style={{ ...s.btn, opacity: currentRefresh ? 1 : 0.4 }}
            onClick={testRefreshRotation} disabled={!currentRefresh}>
            Rotate & Try Replay
          </button>
          {refreshResult && (
            <div style={s.result}>
              {refreshResult.replayBlocked
                ? <div style={s.blocked}>🛡️ Replay BLOCKED: {refreshResult.replayError}</div>
                : refreshResult.replayResult
                ? <div style={s.pwned}>💀 {refreshResult.replayResult}</div>
                : <pre style={s.pre}>{JSON.stringify(refreshResult, null, 2)}</pre>}
            </div>
          )}
        </div>
      </div>
    </LabShell>
  );
}

function TokenDisplay({ label, token }) {
  if (!token) return null;
  const [h, p] = token.split(".");
  return (
    <div style={{ marginBottom: "8px" }}>
      <div style={{ color: "#64748b", fontSize: "10px" }}>{label}</div>
      <div style={{ fontFamily: "monospace", fontSize: "10px", wordBreak: "break-all" }}>
        <span style={{ color: "#ef4444" }}>{h}</span>.
        <span style={{ color: "#22c55e" }}>{p}</span>.
        <span style={{ color: "#3b82f6" }}>{"<sig>"}</span>
      </div>
    </div>
  );
}

const s = {
  grid: { display: "grid", gridTemplateColumns: "1fr 1fr", gap: "16px" },
  box: { background: "#0d1117", border: "1px solid #1e2d3d", borderRadius: "8px", padding: "16px" },
  boxTitle: { color: "#eab308", fontSize: "13px", fontWeight: "bold", marginBottom: "6px" },
  desc: { color: "#64748b", fontSize: "12px", marginBottom: "10px" },
  btn: { background: "#1e3a5f", color: "#38bdf8", border: "1px solid #1e3a5f", padding: "8px 16px", borderRadius: "4px", cursor: "pointer", fontSize: "12px", width: "100%" },
  dangerBtn: { background: "#7f1d1d", color: "#fca5a5", border: "1px solid #991b1b", padding: "8px 16px", borderRadius: "4px", cursor: "pointer", fontSize: "12px", width: "100%" },
  result: { marginTop: "12px", padding: "10px", background: "#1e2d3d", borderRadius: "4px" },
  blocked: { color: "#86efac", fontSize: "12px", fontWeight: "bold", marginBottom: "6px" },
  pwned:   { color: "#f87171", fontSize: "12px", fontWeight: "bold", marginBottom: "6px" },
  decoded: { marginTop: "8px" },
  mini: { color: "#64748b", fontSize: "11px", marginTop: "4px" },
  pre: { color: "#94a3b8", fontSize: "10px", margin: 0, overflow: "auto", maxHeight: "120px" },
};
