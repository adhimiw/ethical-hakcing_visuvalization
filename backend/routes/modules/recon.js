/**
 * MODULE 8 — Reconnaissance & Enumeration Defense
 * ──────────────────────────────────────────────────
 * Demonstrates:
 *   - Information leakage (verbose errors, stack traces, version headers)
 *   - User enumeration via timing attacks
 *   - Directory/endpoint enumeration
 *   - Honeypot endpoints (catch scanners)
 *   - Defense: generic errors, constant-time comparisons, honeypots
 */

const express = require("express");
const crypto = require("crypto");
const AttackLog = require("../../models/AttackLog");

const router = express.Router();

// Fake users for timing demo
const USERS = { "alice@lab.local": true, "bob@lab.local": true };

// Log recon activity
const logRecon = async (req, reason, blocked) => {
  await AttackLog.create({
    ip: req.ip, userAgent: req.get("User-Agent"),
    endpoint: req.path, method: req.method,
    attackType: "reconnaissance",
    blocked, reason,
    payload: { query: req.query, body: req.body },
  }).catch(() => {});
};

// ── GET /api/recon/error/verbose ──────────────────────────
// Leaks stack traces (bad practice)
router.get("/error/verbose", (req, res) => {
  try {
    throw new Error("Database connection failed: mysql://root:password123@db:3306/users");
  } catch (err) {
    res.status(500).json({
      vulnerable: true,
      error: err.message,
      stack: err.stack,
      config: { dbHost: "db", dbUser: "root", dbPass: "password123", nodeVersion: process.version },
      warning: "⚠️ Leaks database credentials, stack trace, server config",
    });
  }
});

// ── GET /api/recon/error/secure ───────────────────────────
router.get("/error/secure", (req, res) => {
  try {
    throw new Error("Database connection failed: mysql://root:password123@db:3306/users");
  } catch {
    const errorId = crypto.randomUUID();
    // Log the real error server-side, return only an ID
    console.error(`[${errorId}] Internal error occurred`);
    res.status(500).json({
      secure: true,
      error: "An internal error occurred",
      errorId,
      defense: "Generic error message — real cause logged server-side only",
    });
  }
});

// ── GET /api/recon/enumerate/vulnerable ───────────────────
// Returns different messages for existing vs non-existing users
router.post("/enumerate/vulnerable", async (req, res) => {
  const { email } = req.body;
  const exists = !!USERS[email];

  if (!exists) {
    await logRecon(req, `User enumeration: ${email} probed (not found)`, false);
  }

  // Different response leaks existence
  res.json({
    vulnerable: true,
    message: exists ? "Password reset email sent" : "No account found with that email",
    emailExists: exists,
    warning: "⚠️ Different messages reveal whether email is registered",
  });
});

// ── POST /api/recon/enumerate/secure ──────────────────────
router.post("/enumerate/secure", async (req, res) => {
  const { email } = req.body;

  // Constant-time delay regardless of user existence (prevent timing enumeration)
  const start = Date.now();
  const exists = !!USERS[email];
  const elapsed = Date.now() - start;
  const pad = Math.max(0, 200 - elapsed); // pad to consistent ~200ms
  await new Promise((r) => setTimeout(r, pad));

  // SAME message whether user exists or not
  res.json({
    secure: true,
    message: "If an account with that email exists, you will receive a reset link.",
    defense: [
      "Identical response for existing and non-existing emails",
      "Constant-time response (~200ms) prevents timing oracle",
    ],
  });
});

// ── GET /api/recon/headers/vulnerable ─────────────────────
router.get("/headers/vulnerable", (req, res) => {
  res.set({
    "X-Powered-By": "Express/4.18.2",
    "Server": "nginx/1.25.0",
    "X-AspNet-Version": "4.0.30319",
  });
  res.json({ message: "Headers reveal tech stack — attacker knows exact versions to exploit" });
});

// ── GET /api/recon/headers/secure ─────────────────────────
router.get("/headers/secure", (req, res) => {
  // Remove all version-leaking headers
  res.removeHeader("X-Powered-By");
  res.set({ "Server": "AuthGuard", "X-Robots-Tag": "noindex" });
  res.json({
    secure: true,
    defense: "X-Powered-By removed, generic Server header, no version info",
  });
});

// ── 🍯 Honeypot endpoints ─────────────────────────────────
// Any access to these is guaranteed to be a scanner/bot
const HONEYPOTS = ["/admin", "/wp-admin", "/phpmyadmin", "/.env", "/config.php", "/backup.zip"];

HONEYPOTS.forEach((path) => {
  router.get(path.replace("/", "") || "honeypot", async (req, res) => {
    await logRecon(req, `Honeypot triggered: ${path}`, true);
    // Respond with 200 + fake content to slow down attacker
    res.status(200).json({
      honeypot: true,
      triggered: path,
      message: "Access logged. This endpoint is monitored.",
      defense: "Honeypot: legitimate users never access these paths — any hit is a scanner",
    });
  });
});

// ── GET /api/recon/fingerprint ────────────────────────────
router.get("/fingerprint", (req, res) => {
  const fingerprint = {
    ip: req.ip,
    userAgent: req.get("User-Agent"),
    accept: req.get("Accept"),
    acceptLanguage: req.get("Accept-Language"),
    acceptEncoding: req.get("Accept-Encoding"),
    connection: req.get("Connection"),
    via: req.get("Via"),
    xForwardedFor: req.get("X-Forwarded-For"),
  };
  res.json({
    fingerprint,
    note: "This is what the server sees about every request — use for bot detection",
  });
});

module.exports = router;
