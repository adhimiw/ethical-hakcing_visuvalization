/**
 * MODULE 7 — CSRF (Cross-Site Request Forgery) Defense
 * ──────────────────────────────────────────────────────
 * Demonstrates:
 *   - CSRF attack simulation (malicious form submitting as victim)
 *   - Synchronizer token pattern (double submit)
 *   - SameSite cookie defense
 *   - Origin/Referer checking
 */

const express = require("express");
const crypto = require("crypto");
const { getRedis } = require("../../config/redis");
const AttackLog = require("../../models/AttackLog");

const router = express.Router();

// Log CSRF attack
const logCSRF = async (req, reason, blocked) => {
  await AttackLog.create({
    ip: req.ip, userAgent: req.get("User-Agent"),
    endpoint: req.path, method: req.method,
    attackType: "csrf_attack",
    blocked, reason,
    payload: { headers: { origin: req.get("origin"), referer: req.get("referer") }, body: req.body },
  }).catch(() => {});
};

// ── GET /api/csrf/token ────────────────────────────────────
// Issues a CSRF token (synchronizer token pattern)
router.get("/token", async (req, res) => {
  const token = crypto.randomBytes(32).toString("hex");
  const redis = getRedis();
  const sessionId = req.headers["x-session-id"] || crypto.randomUUID();

  await redis.set(`csrf:${sessionId}`, token, "EX", 3600);

  res.set("X-Session-ID", sessionId);
  res.json({ csrfToken: token, sessionId, expiresIn: 3600 });
});

// ── POST /api/csrf/transfer/vulnerable ────────────────────
// No CSRF check — any site can forge this
router.post("/transfer/vulnerable", async (req, res) => {
  const { to, amount } = req.body;
  const origin = req.get("origin");

  const isSuspicious = origin && !origin.includes("localhost:5173");
  if (isSuspicious) await logCSRF(req, `CSRF: forged request from origin: ${origin}`, false);

  res.json({
    vulnerable: true,
    transferred: true,
    to, amount,
    from: "victim@lab.local",
    warning: isSuspicious
      ? `⚠️ CSRF: Request came from ${origin} — not your app!`
      : "Transfer executed",
  });
});

// ── POST /api/csrf/transfer/secure ────────────────────────
// Validates CSRF token + Origin header
router.post("/transfer/secure", async (req, res) => {
  // 1. Origin check
  const origin = req.get("origin");
  const allowedOrigins = ["http://localhost:5173", "http://localhost:80", "http://frontend:5173"];

  if (origin && !allowedOrigins.includes(origin)) {
    await logCSRF(req, `CSRF blocked — bad origin: ${origin}`, true);
    return res.status(403).json({
      secure: true, blocked: true,
      reason: `Origin not allowed: ${origin}`,
      defense: "Origin header validation",
    });
  }

  // 2. CSRF token validation
  const csrfToken = req.headers["x-csrf-token"] || req.body?.csrfToken;
  const sessionId = req.headers["x-session-id"];

  if (!csrfToken || !sessionId) {
    await logCSRF(req, "CSRF blocked — missing token/session", true);
    return res.status(403).json({
      secure: true, blocked: true,
      reason: "Missing CSRF token or session ID",
      defense: "Synchronizer token pattern — every state-changing request needs a token",
    });
  }

  const redis = getRedis();
  const storedToken = await redis.get(`csrf:${sessionId}`);

  if (!storedToken || storedToken !== csrfToken) {
    await logCSRF(req, `CSRF token mismatch: expected ${storedToken}, got ${csrfToken}`, true);
    return res.status(403).json({
      secure: true, blocked: true,
      reason: "CSRF token mismatch",
      defense: "Synchronizer token doesn't match server-side stored value",
    });
  }

  // Rotate token after use
  const newToken = crypto.randomBytes(32).toString("hex");
  await redis.set(`csrf:${sessionId}`, newToken, "EX", 3600);

  const { to, amount } = req.body;
  res.json({
    secure: true, blocked: false,
    transferred: true,
    to, amount,
    from: "victim@lab.local",
    newCsrfToken: newToken,
    defense: "Origin validated + CSRF token verified + token rotated",
  });
});

// ── GET /api/csrf/explain ─────────────────────────────────
router.get("/explain", (req, res) => {
  res.json({
    attack: "Cross-Site Request Forgery (CSRF)",
    scenario: "Victim visits evil.com while logged into bank.com. evil.com auto-submits a form to bank.com/transfer — browser attaches session cookies automatically.",
    defenses: [
      { method: "SameSite Cookie", how: "Set-Cookie: session=...; SameSite=Strict — cookie not sent on cross-site requests" },
      { method: "CSRF Token (Synchronizer Pattern)", how: "Server issues random token, stored server-side. Every form must include it. Attacker can't read it from another origin (SOP)." },
      { method: "Origin/Referer Header Validation", how: "Check Origin: header on all state-changing requests. Must match allowed domains." },
      { method: "Double Submit Cookie", how: "Set CSRF token in cookie AND request body. Server compares both. Works without server-side state." },
    ],
  });
});

module.exports = router;
