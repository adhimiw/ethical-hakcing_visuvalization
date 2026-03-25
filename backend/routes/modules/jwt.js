/**
 * MODULE 4 — JWT Security
 * ────────────────────────
 * Demonstrates common JWT attacks and their defenses:
 *
 *  1. Algorithm Confusion (alg:none / RS256→HS256)
 *  2. Weak secret brute-force
 *  3. Token theft / no revocation
 *  4. Refresh token rotation
 *  5. Secure short-lived access + long-lived refresh
 */

const express = require("express");
const jwt = require("jsonwebtoken");
const { getRedis } = require("../../config/redis");
const AttackLog = require("../../models/AttackLog");

const router = express.Router();

const ACCESS_TTL  = "15m";
const REFRESH_TTL = "7d";
const REFRESH_TTL_SECONDS = 7 * 24 * 3600;

// ── Log JWT attack ────────────────────────────────────────
const logJWT = async (req, attackType, reason, blocked = true) => {
  await AttackLog.create({
    ip: req.ip,
    userAgent: req.get("User-Agent"),
    endpoint: req.path,
    method: req.method,
    attackType,
    blocked,
    reason,
    payload: req.body,
  }).catch(() => {});
};

// ── POST /api/jwt/issue ───────────────────────────────────
// Issues access + refresh token pair (secure)
router.post("/issue", (req, res) => {
  const { userId = "demo_user", role = "user" } = req.body;

  const accessToken = jwt.sign(
    { sub: userId, role, type: "access" },
    process.env.JWT_SECRET,
    { expiresIn: ACCESS_TTL, algorithm: "HS256" }
  );

  const refreshToken = jwt.sign(
    { sub: userId, type: "refresh", jti: `${userId}_${Date.now()}` },
    process.env.JWT_REFRESH_SECRET,
    { expiresIn: REFRESH_TTL, algorithm: "HS256" }
  );

  res.json({
    accessToken,
    refreshToken,
    accessExpiresIn: ACCESS_TTL,
    refreshExpiresIn: REFRESH_TTL,
    decoded: jwt.decode(accessToken),
  });
});

// ── POST /api/jwt/refresh ─────────────────────────────────
// Refresh token rotation — old token invalidated immediately
router.post("/refresh", async (req, res) => {
  const { refreshToken } = req.body;
  if (!refreshToken) return res.status(400).json({ error: "Missing refresh token" });

  let payload;
  try {
    payload = jwt.verify(refreshToken, process.env.JWT_REFRESH_SECRET, {
      algorithms: ["HS256"], // Explicitly allow only HS256
    });
  } catch (err) {
    await logJWT(req, "jwt_replay_attack", `Refresh verify failed: ${err.message}`);
    return res.status(401).json({ error: "Invalid or expired refresh token" });
  }

  if (payload.type !== "refresh") {
    await logJWT(req, "jwt_token_confusion", "Access token used as refresh token");
    return res.status(401).json({ error: "Token type mismatch" });
  }

  // Check if token is revoked (Redis blacklist)
  const redis = getRedis();
  const revoked = await redis.get(`jwt_revoked:${payload.jti}`);
  if (revoked) {
    await logJWT(req, "jwt_replay_attack", `Revoked token reuse: ${payload.jti}`);
    return res.status(401).json({ error: "Token has been revoked (rotation enforced)" });
  }

  // Revoke old refresh token immediately (rotation)
  await redis.set(`jwt_revoked:${payload.jti}`, "1", "EX", REFRESH_TTL_SECONDS);

  // Issue new pair
  const newJti = `${payload.sub}_${Date.now()}`;
  const newAccess = jwt.sign(
    { sub: payload.sub, type: "access" },
    process.env.JWT_SECRET,
    { expiresIn: ACCESS_TTL, algorithm: "HS256" }
  );
  const newRefresh = jwt.sign(
    { sub: payload.sub, type: "refresh", jti: newJti },
    process.env.JWT_REFRESH_SECRET,
    { expiresIn: REFRESH_TTL, algorithm: "HS256" }
  );

  res.json({
    accessToken: newAccess,
    refreshToken: newRefresh,
    rotated: true,
    previousJti: payload.jti,
    defense: "Old refresh token immediately revoked — replay blocked",
  });
});

// ── POST /api/jwt/revoke ──────────────────────────────────
router.post("/revoke", async (req, res) => {
  const { refreshToken } = req.body;
  if (!refreshToken) return res.status(400).json({ error: "Missing token" });

  let payload;
  try {
    payload = jwt.decode(refreshToken);
  } catch {
    return res.status(400).json({ error: "Invalid token format" });
  }

  if (!payload?.jti) return res.status(400).json({ error: "No JTI in token" });

  const redis = getRedis();
  await redis.set(`jwt_revoked:${payload.jti}`, "1", "EX", REFRESH_TTL_SECONDS);

  res.json({ revoked: true, jti: payload.jti, defense: "Token added to Redis blacklist" });
});

// ── POST /api/jwt/attack/alg-none ────────────────────────
// Simulates "alg:none" attack — server MUST reject
router.post("/attack/alg-none", async (req, res) => {
  const { token } = req.body;

  try {
    // Proper secure verification: explicitly list allowed algorithms
    jwt.verify(token, process.env.JWT_SECRET, { algorithms: ["HS256"] });
    return res.json({ blocked: false, warning: "Token accepted (unexpected)" });
  } catch (err) {
    await logJWT(req, "jwt_alg_none_attack", `alg:none attack blocked: ${err.message}`);
    return res.json({
      blocked: true,
      attack: "alg:none",
      error: err.message,
      defense: "Server explicitly requires algorithms: ['HS256'] — alg:none rejected",
    });
  }
});

// ── POST /api/jwt/attack/weak-secret ─────────────────────
// Shows how a weak secret can be cracked
router.post("/attack/weak-secret", (req, res) => {
  const WEAK_SECRET = "secret";
  const COMMON_SECRETS = ["secret", "password", "123456", "jwt", "key", "token"];

  const payload = { sub: "admin", role: "admin" };
  const weakToken = jwt.sign(payload, WEAK_SECRET, { expiresIn: "1h" });

  // Simulate brute force
  let cracked = false;
  let crackedWith = "";
  for (const s of COMMON_SECRETS) {
    try {
      jwt.verify(weakToken, s);
      cracked = true;
      crackedWith = s;
      break;
    } catch {}
  }

  res.json({
    attack: "weak_secret_brute_force",
    weakToken,
    cracked,
    crackedWith,
    triedSecrets: COMMON_SECRETS,
    defense: "Use crypto.randomBytes(64).toString('hex') for JWT secrets — never dictionary words",
    strongSecretExample: require("crypto").randomBytes(32).toString("hex"),
  });
});

// ── GET /api/jwt/verify ───────────────────────────────────
router.get("/verify", (req, res) => {
  const auth = req.headers.authorization;
  if (!auth?.startsWith("Bearer ")) {
    return res.status(401).json({ error: "Missing Authorization header" });
  }

  const token = auth.slice(7);
  try {
    const payload = jwt.verify(token, process.env.JWT_SECRET, { algorithms: ["HS256"] });
    res.json({ valid: true, payload, defense: "Token verified with explicit algorithm" });
  } catch (err) {
    res.status(401).json({ valid: false, error: err.message });
  }
});

module.exports = router;
