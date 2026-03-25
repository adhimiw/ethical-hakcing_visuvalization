import React, { useState } from "react";
import axios from "axios";

const s = {
  page: { display: "flex", justifyContent: "center", alignItems: "center", minHeight: "90vh", padding: "24px" },
  card: { background: "#1e2d3d", border: "1px solid #334155", borderRadius: "12px", padding: "32px", width: "100%", maxWidth: "420px" },
  title: { color: "#38bdf8", fontSize: "22px", fontWeight: "bold", marginBottom: "8px" },
  sub: { color: "#64748b", fontSize: "13px", marginBottom: "24px" },
  label: { color: "#94a3b8", fontSize: "12px", marginBottom: "4px", display: "block" },
  input: { width: "100%", background: "#0f1117", border: "1px solid #334155", borderRadius: "6px", padding: "10px 14px", color: "#e2e8f0", fontSize: "14px", marginBottom: "16px", outline: "none" },
  btn: { width: "100%", padding: "12px", borderRadius: "6px", border: "none", fontSize: "15px", fontWeight: "bold", cursor: "pointer", background: "#38bdf8", color: "#0f1117" },
  error: { background: "#450a0a", border: "1px solid #991b1b", borderRadius: "6px", padding: "10px", color: "#fca5a5", fontSize: "13px", marginBottom: "16px" },
  success: { background: "#052e16", border: "1px solid #166534", borderRadius: "6px", padding: "12px", color: "#86efac", fontSize: "13px", marginBottom: "16px" },
};

export default function Register() {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");

  const handleSubmit = async (e) => {
    e.preventDefault();
    setLoading(true);
    setError("");
    try {
      const { data } = await axios.post("/api/auth/register", { email, password });
      setSuccess(`✓ ${data.message}`);
    } catch (e) {
      setError(e.response?.data?.error || "Registration failed");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div style={s.page}>
      <div style={s.card}>
        <div style={s.title}>✉️ Create Account</div>
        <div style={s.sub}>A verification email will be sent to MailHog (localhost:8026)</div>

        {error && <div style={s.error}>{error}</div>}
        {success && <div style={s.success}>{success}<br/><a href="http://localhost:8026" target="_blank" rel="noreferrer" style={{ color: "#38bdf8" }}>Open MailHog →</a></div>}

        <form onSubmit={handleSubmit}>
          <label style={s.label}>Email</label>
          <input style={s.input} type="email" value={email} onChange={(e) => setEmail(e.target.value)} placeholder="you@example.com" required />
          <label style={s.label}>Password (min 8 chars)</label>
          <input style={s.input} type="password" value={password} onChange={(e) => setPassword(e.target.value)} placeholder="••••••••" minLength={8} required />
          <button type="submit" disabled={loading} style={s.btn}>{loading ? "Creating..." : "Create Account"}</button>
        </form>

        <p style={{ color: "#64748b", fontSize: "12px", marginTop: "16px", textAlign: "center" }}>
          Have an account? <a href="/login" style={{ color: "#38bdf8" }}>Login</a>
        </p>
      </div>
    </div>
  );
}
