import React, { useState, useEffect } from "react";
import axios from "axios";

const API = "/api";

const styles = {
  page: { display: "flex", justifyContent: "center", alignItems: "center", minHeight: "90vh", padding: "24px" },
  card: { background: "#1e2d3d", border: "1px solid #334155", borderRadius: "12px", padding: "32px", width: "100%", maxWidth: "400px", textAlign: "center" },
  title: { color: "#38bdf8", fontSize: "22px", fontWeight: "bold", marginBottom: "8px" },
  sub: { color: "#64748b", fontSize: "13px", marginBottom: "24px" },
  otpRow: { display: "flex", gap: "10px", justifyContent: "center", marginBottom: "20px" },
  otpInput: { width: "46px", height: "56px", background: "#0f1117", border: "2px solid #334155", borderRadius: "8px", color: "#e2e8f0", fontSize: "24px", textAlign: "center", outline: "none" },
  otpInputFocus: { border: "2px solid #38bdf8" },
  btn: { width: "100%", padding: "12px", borderRadius: "6px", border: "none", fontSize: "15px", fontWeight: "bold", cursor: "pointer", background: "#38bdf8", color: "#0f1117" },
  disabledBtn: { background: "#334155", color: "#64748b", cursor: "not-allowed" },
  error: { background: "#450a0a", border: "1px solid #991b1b", borderRadius: "6px", padding: "10px", color: "#fca5a5", fontSize: "13px", marginBottom: "16px" },
  success: { background: "#052e16", border: "1px solid #166534", borderRadius: "6px", padding: "10px", color: "#86efac", fontSize: "13px", marginBottom: "16px" },
  timer: { color: "#94a3b8", fontSize: "13px", marginBottom: "16px" },
};

export default function OTPVerify() {
  const [digits, setDigits] = useState(["", "", "", "", "", ""]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");
  const [countdown, setCountdown] = useState(300);

  const params = new URLSearchParams(window.location.search);
  const otpSessionToken = params.get("token");

  useEffect(() => {
    if (countdown <= 0) return;
    const t = setInterval(() => setCountdown((c) => c - 1), 1000);
    return () => clearInterval(t);
  }, [countdown]);

  const handleDigit = (i, val) => {
    if (!/^\d?$/.test(val)) return;
    const next = [...digits];
    next[i] = val;
    setDigits(next);
    if (val && i < 5) {
      document.getElementById(`otp-${i + 1}`)?.focus();
    }
  };

  const handleKeyDown = (i, e) => {
    if (e.key === "Backspace" && !digits[i] && i > 0) {
      document.getElementById(`otp-${i - 1}`)?.focus();
    }
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    const otp = digits.join("");
    if (otp.length !== 6) return setError("Enter all 6 digits");

    setLoading(true);
    setError("");
    try {
      const { data } = await axios.post(`${API}/auth/verify-otp`, {
        otpSessionToken,
        otp,
      });
      setSuccess(`✓ Logged in as ${data.user.email}`);
      localStorage.setItem("accessToken", data.accessToken);
      setTimeout(() => window.location.href = "/dashboard", 1500);
    } catch (e) {
      setError(e.response?.data?.error || "OTP verification failed");
      setDigits(["", "", "", "", "", ""]);
      document.getElementById("otp-0")?.focus();
    } finally {
      setLoading(false);
    }
  };

  const resendOTP = async () => {
    try {
      await axios.post(`${API}/auth/resend-otp`, { otpSessionToken });
      setCountdown(300);
      setError("");
      setSuccess("New OTP sent to your email.");
    } catch (e) {
      setError(e.response?.data?.error || "Failed to resend OTP");
    }
  };

  const mins = Math.floor(countdown / 60);
  const secs = countdown % 60;

  return (
    <div style={styles.page}>
      <div style={styles.card}>
        <div style={styles.title}>📧 Verify OTP</div>
        <div style={styles.sub}>
          Check MailHog at{" "}
          <a href="http://localhost:8026" target="_blank" rel="noreferrer" style={{ color: "#38bdf8" }}>
            localhost:8026
          </a>{" "}
          for your 6-digit code.
        </div>

        {error && <div style={styles.error}>{error}</div>}
        {success && <div style={styles.success}>{success}</div>}

        <form onSubmit={handleSubmit}>
          <div style={styles.otpRow}>
            {digits.map((d, i) => (
              <input
                key={i}
                id={`otp-${i}`}
                style={styles.otpInput}
                type="text"
                inputMode="numeric"
                maxLength={1}
                value={d}
                onChange={(e) => handleDigit(i, e.target.value)}
                onKeyDown={(e) => handleKeyDown(i, e)}
                autoFocus={i === 0}
              />
            ))}
          </div>

          <div style={styles.timer}>
            {countdown > 0
              ? `OTP expires in ${mins}:${secs.toString().padStart(2, "0")}`
              : "OTP expired — request a new one"}
          </div>

          <button
            type="submit"
            disabled={loading || digits.join("").length !== 6}
            style={{ ...styles.btn, ...(loading || digits.join("").length !== 6 ? styles.disabledBtn : {}) }}
          >
            {loading ? "Verifying..." : "✓ Verify OTP"}
          </button>
        </form>

        <button
          type="button"
          onClick={resendOTP}
          style={{ ...styles.btn, background: "transparent", color: "#38bdf8", border: "1px solid #38bdf8", marginTop: "12px" }}
        >
          Resend OTP
        </button>
      </div>
    </div>
  );
}
