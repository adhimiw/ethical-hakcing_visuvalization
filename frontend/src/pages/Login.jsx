import React, { useState, useEffect, useRef, useCallback } from "react";
import axios from "axios";

const API = "/api";

const styles = {
  page: { display: "flex", justifyContent: "center", alignItems: "center", minHeight: "90vh", padding: "24px" },
  card: { background: "#1e2d3d", border: "1px solid #334155", borderRadius: "12px", padding: "32px", width: "100%", maxWidth: "440px" },
  title: { color: "#38bdf8", fontSize: "24px", fontWeight: "bold", marginBottom: "8px" },
  sub: { color: "#64748b", fontSize: "13px", marginBottom: "24px" },
  label: { color: "#94a3b8", fontSize: "12px", marginBottom: "4px", display: "block" },
  input: { width: "100%", background: "#0f1117", border: "1px solid #334155", borderRadius: "6px", padding: "10px 14px", color: "#e2e8f0", fontSize: "14px", marginBottom: "16px", outline: "none" },
  btn: { width: "100%", padding: "12px", borderRadius: "6px", border: "none", fontSize: "15px", fontWeight: "bold", cursor: "pointer", transition: "opacity 0.2s" },
  holdBtn: { background: "#1e40af", color: "#fff", userSelect: "none", touchAction: "none" },
  holdBtnActive: { background: "#38bdf8", color: "#0f1117" },
  submitBtn: { background: "#38bdf8", color: "#0f1117", marginTop: "8px" },
  disabledBtn: { background: "#334155", color: "#64748b", cursor: "not-allowed" },
  captchaBox: { background: "#0f1117", borderRadius: "6px", padding: "12px", marginBottom: "16px", border: "1px solid #334155" },
  captchaRow: { display: "flex", alignItems: "center", gap: "12px", marginBottom: "8px" },
  refreshBtn: { background: "transparent", border: "1px solid #38bdf8", color: "#38bdf8", borderRadius: "4px", padding: "4px 10px", cursor: "pointer", fontSize: "12px" },
  holdProgress: { height: "4px", background: "#334155", borderRadius: "2px", overflow: "hidden", marginBottom: "12px" },
  holdBar: { height: "100%", background: "#38bdf8", transition: "width 0.1s linear", borderRadius: "2px" },
  error: { background: "#450a0a", border: "1px solid #991b1b", borderRadius: "6px", padding: "10px 14px", color: "#fca5a5", fontSize: "13px", marginBottom: "16px" },
  success: { background: "#052e16", border: "1px solid #166534", borderRadius: "6px", padding: "10px 14px", color: "#86efac", fontSize: "13px", marginBottom: "16px" },
  badge: { display: "inline-block", padding: "2px 8px", borderRadius: "9999px", fontSize: "11px", fontWeight: "bold", marginBottom: "8px" },
  defenseGrid: { display: "grid", gridTemplateColumns: "1fr 1fr", gap: "6px", marginBottom: "16px" },
  defenseItem: { padding: "6px 10px", borderRadius: "6px", fontSize: "11px", textAlign: "center" },
};

const MIN_HOLD_MS = 1800;

export default function Login() {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");

  // Hold button state
  const [holdToken, setHoldToken] = useState(null);
  const [holdProgress, setHoldProgress] = useState(0);
  const [holdDuration, setHoldDuration] = useState(0);
  const [holdPassed, setHoldPassed] = useState(false);
  const holdStartRef = useRef(null);
  const holdIntervalRef = useRef(null);

  // Captcha state
  const [captchaSvg, setCaptchaSvg] = useState("");
  const [captchaId, setCaptchaId] = useState("");
  const [captchaAnswer, setCaptchaAnswer] = useState("");
  const [captchaPassToken, setCaptchaPassToken] = useState(null);

  // Form state
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");

  const defenses = [
    { label: "Hold Button", passed: holdPassed, icon: "🖱️" },
    { label: "Captcha", passed: !!captchaPassToken, icon: "🧩" },
    { label: "Rate Limit", passed: true, icon: "⏱️" },
    { label: "OTP Next", passed: false, icon: "📧" },
  ];

  // ── Fetch hold token on mount ──────────────────────────
  useEffect(() => {
    fetchHoldToken();
    fetchCaptcha();
  }, []);

  const fetchHoldToken = async () => {
    try {
      const { data } = await axios.get(`${API}/auth/hold-token`);
      setHoldToken(data.holdToken);
      setHoldPassed(false);
      setHoldProgress(0);
      setHoldDuration(0);
    } catch (e) {}
  };

  const fetchCaptcha = async () => {
    try {
      const { data } = await axios.get(`${API}/captcha/generate`);
      setCaptchaSvg(data.svg);
      setCaptchaId(data.captchaId);
      setCaptchaAnswer("");
      setCaptchaPassToken(null);
    } catch (e) {}
  };

  // ── Hold button handlers ───────────────────────────────
  const startHold = (e) => {
    e.preventDefault();
    if (holdPassed) return;
    holdStartRef.current = Date.now();
    holdIntervalRef.current = setInterval(() => {
      const elapsed = Date.now() - holdStartRef.current;
      const pct = Math.min((elapsed / MIN_HOLD_MS) * 100, 100);
      setHoldProgress(pct);
      setHoldDuration(elapsed);
      if (elapsed >= MIN_HOLD_MS) {
        clearInterval(holdIntervalRef.current);
        setHoldPassed(true);
      }
    }, 50);
  };

  const endHold = () => {
    if (holdIntervalRef.current) clearInterval(holdIntervalRef.current);
    if (!holdPassed) {
      setHoldProgress(0);
      setHoldDuration(0);
    }
  };

  // ── Verify captcha ─────────────────────────────────────
  const verifyCaptcha = async () => {
    if (captchaPassToken) return;
    try {
      const { data } = await axios.post(`${API}/captcha/verify`, { captchaId, captchaAnswer });
      if (data.valid) {
        setCaptchaPassToken(data.captchaPassToken);
        setMessage("Captcha verified ✓");
      }
    } catch (e) {
      setError(e.response?.data?.error || "Wrong captcha");
      fetchCaptcha();
    }
  };

  // ── Submit login ───────────────────────────────────────
  const handleSubmit = async (e) => {
    e.preventDefault();
    setError("");
    setMessage("");

    if (!holdPassed) return setError("Please hold the login button for 2 seconds first.");
    if (!captchaPassToken) return setError("Please solve the captcha first.");
    if (!holdToken) return setError("Hold token missing. Refresh.");

    setLoading(true);
    try {
      const { data } = await axios.post(`${API}/auth/login`, {
        email,
        password,
        holdToken,
        holdDurationMs: holdDuration,
        captchaPassToken,
      });

      setMessage(data.message);
      // Redirect to OTP page
      window.location.href = `/otp?token=${data.otpSessionToken}`;
    } catch (e) {
      const err = e.response?.data;
      setError(err?.error || "Login failed");
      fetchHoldToken(); // Reset hold token on error
      if (err?.attemptsRemaining === 0) {
        setMessage("Account locked for 15 minutes.");
      }
    } finally {
      setLoading(false);
    }
  };

  return (
    <div style={styles.page}>
      <div style={styles.card}>
        <div style={styles.title}>🔐 AuthGuard Login</div>
        <div style={styles.sub}>Module 1 — Authentication Defense Layers</div>

        {/* Defense status */}
        <div style={styles.defenseGrid}>
          {defenses.map((d) => (
            <div key={d.label} style={{
              ...styles.defenseItem,
              background: d.passed ? "#052e16" : "#1e1e2e",
              border: `1px solid ${d.passed ? "#166534" : "#334155"}`,
              color: d.passed ? "#86efac" : "#64748b",
            }}>
              {d.icon} {d.label} {d.passed ? "✓" : "○"}
            </div>
          ))}
        </div>

        {error && <div style={styles.error}>{error}</div>}
        {message && <div style={styles.success}>{message}</div>}

        <form onSubmit={handleSubmit}>
          <label style={styles.label}>Email</label>
          <input style={styles.input} type="email" value={email}
            onChange={(e) => setEmail(e.target.value)} placeholder="you@example.com" required />

          <label style={styles.label}>Password</label>
          <input style={styles.input} type="password" value={password}
            onChange={(e) => setPassword(e.target.value)} placeholder="••••••••" required />

          {/* Captcha */}
          {!captchaPassToken ? (
            <div style={styles.captchaBox}>
              <label style={styles.label}>Solve Captcha</label>
              <div style={styles.captchaRow}>
                <div dangerouslySetInnerHTML={{ __html: captchaSvg }} />
                <button type="button" style={styles.refreshBtn} onClick={fetchCaptcha}>↻ New</button>
              </div>
              <div style={{ display: "flex", gap: "8px" }}>
                <input style={{ ...styles.input, marginBottom: 0, flex: 1 }}
                  value={captchaAnswer}
                  onChange={(e) => setCaptchaAnswer(e.target.value)}
                  placeholder="Enter captcha text..." maxLength={6} />
                <button type="button"
                  style={{ ...styles.btn, ...styles.submitBtn, width: "auto", padding: "10px 16px" }}
                  onClick={verifyCaptcha}>
                  Verify
                </button>
              </div>
            </div>
          ) : (
            <div style={{ ...styles.defenseItem, ...{ background: "#052e16", border: "1px solid #166534", color: "#86efac", marginBottom: "16px", padding: "10px" } }}>
              🧩 Captcha verified ✓
            </div>
          )}

          {/* Hold button */}
          <label style={{ ...styles.label, marginBottom: "8px" }}>
            Hold to Login {holdPassed ? "✓" : `(hold for ${MIN_HOLD_MS / 1000}s)`}
          </label>
          <div style={styles.holdProgress}>
            <div style={{ ...styles.holdBar, width: `${holdProgress}%` }} />
          </div>
          <button
            type="button"
            style={{ ...styles.btn, ...(holdPassed ? styles.submitBtn : styles.holdBtn) }}
            onMouseDown={startHold}
            onMouseUp={endHold}
            onMouseLeave={endHold}
            onTouchStart={startHold}
            onTouchEnd={endHold}
          >
            {holdPassed ? "✓ Hold Complete" : holdProgress > 0 ? `Hold... ${Math.round(holdProgress)}%` : "🖱️ Press & Hold to Continue"}
          </button>

          <button
            type="submit"
            disabled={loading || !holdPassed || !captchaPassToken}
            style={{ ...styles.btn, ...(loading || !holdPassed || !captchaPassToken ? styles.disabledBtn : styles.submitBtn), marginTop: "12px" }}
          >
            {loading ? "Verifying..." : "→ Send OTP & Login"}
          </button>
        </form>

        <p style={{ color: "#64748b", fontSize: "12px", marginTop: "16px", textAlign: "center" }}>
          No account? <a href="/register" style={{ color: "#38bdf8" }}>Register</a>
          {" · "}Check emails at{" "}
          <a href="http://localhost:8026" target="_blank" rel="noreferrer" style={{ color: "#38bdf8" }}>
            MailHog :8026
          </a>
        </p>
      </div>
    </div>
  );
}
