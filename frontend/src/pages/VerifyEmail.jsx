import React, { useEffect, useState } from "react";
import axios from "axios";

export default function VerifyEmail() {
  const [status, setStatus] = useState("loading");
  const [message, setMessage] = useState("");

  useEffect(() => {
    const token = new URLSearchParams(window.location.search).get("token");
    if (!token) { setStatus("error"); setMessage("Missing token."); return; }
    axios.get(`/api/auth/verify-email?token=${token}`)
      .then(({ data }) => { setStatus("success"); setMessage(data.message); })
      .catch((e) => { setStatus("error"); setMessage(e.response?.data?.error || "Verification failed"); });
  }, []);

  const s = {
    page: { display: "flex", justifyContent: "center", alignItems: "center", minHeight: "90vh" },
    card: { background: "#1e2d3d", border: "1px solid #334155", borderRadius: "12px", padding: "40px", maxWidth: "400px", textAlign: "center" },
  };

  return (
    <div style={s.page}>
      <div style={s.card}>
        {status === "loading" && <p style={{ color: "#94a3b8" }}>Verifying email...</p>}
        {status === "success" && <>
          <div style={{ color: "#86efac", fontSize: "48px" }}>✓</div>
          <h2 style={{ color: "#38bdf8", margin: "16px 0 8px" }}>Email Verified!</h2>
          <p style={{ color: "#94a3b8" }}>{message}</p>
          <a href="/login" style={{ color: "#38bdf8", display: "block", marginTop: "16px" }}>→ Go to Login</a>
        </>}
        {status === "error" && <>
          <div style={{ color: "#f87171", fontSize: "48px" }}>✗</div>
          <h2 style={{ color: "#f87171", margin: "16px 0 8px" }}>Verification Failed</h2>
          <p style={{ color: "#94a3b8" }}>{message}</p>
        </>}
      </div>
    </div>
  );
}
