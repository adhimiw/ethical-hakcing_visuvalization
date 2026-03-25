const { RateLimiterRedis } = require("rate-limiter-flexible");
const { getRedis } = require("../config/redis");
const AttackLog = require("../models/AttackLog");

// ── Helper: log attack ────────────────────────────────────
const logAttack = async (req, attackType, reason, blocked = true) => {
  try {
    await AttackLog.create({
      ip: req.ip,
      userAgent: req.get("User-Agent"),
      endpoint: req.path,
      method: req.method,
      attackType,
      blocked,
      reason,
      payload: { body: req.body, query: req.query },
    });
  } catch (e) {
    console.error("Failed to log attack:", e.message);
  }
};

// ── 1. Brute Force Limiter: 5 failed logins per IP per 15 min ──
const createBruteForceLimiter = () => {
  return new RateLimiterRedis({
    storeClient: getRedis(),
    keyPrefix: "bf_login",
    points: 5,           // max attempts
    duration: 15 * 60,  // 15 min window
    blockDuration: 15 * 60, // block for 15 min
  });
};

// ── 2. Global Login Rate Limiter: 20 req per IP per 5 min ──
const createGlobalLoginLimiter = () => {
  return new RateLimiterRedis({
    storeClient: getRedis(),
    keyPrefix: "global_login",
    points: 20,
    duration: 5 * 60,
    blockDuration: 10 * 60,
  });
};

// ── Express middleware: rate limit login route ─────────────
const loginRateLimitMiddleware = async (req, res, next) => {
  let bruteLimiter, globalLimiter;

  try {
    bruteLimiter = createBruteForceLimiter();
    globalLimiter = createGlobalLoginLimiter();
  } catch (err) {
    // Redis not ready — fail open in dev
    return next();
  }

  const key = req.ip;

  try {
    await Promise.all([
      bruteLimiter.consume(key),
      globalLimiter.consume(key),
    ]);
    next();
  } catch (rlRejected) {
    const retrySecs = Math.round(rlRejected.msBeforeNext / 1000) || 60;

    await logAttack(req, "rapid_fire_login", `Rate limit exceeded. Retry in ${retrySecs}s`);

    res.set("Retry-After", String(retrySecs));
    return res.status(429).json({
      error: "Too many login attempts. Please wait before trying again.",
      retryAfter: retrySecs,
    });
  }
};

// ── OTP Rate Limiter: 3 attempts per 10 min ────────────────
const otpRateLimitMiddleware = async (req, res, next) => {
  let limiter;
  try {
    limiter = new RateLimiterRedis({
      storeClient: getRedis(),
      keyPrefix: "otp_limit",
      points: 3,
      duration: 10 * 60,
      blockDuration: 30 * 60,
    });
  } catch {
    return next();
  }

  try {
    await limiter.consume(req.ip);
    next();
  } catch (err) {
    await logAttack(req, "otp_bypass_attempt", "OTP rate limit exceeded");
    return res.status(429).json({
      error: "Too many OTP attempts. Account temporarily locked.",
      retryAfter: Math.round(err.msBeforeNext / 1000),
    });
  }
};

module.exports = { loginRateLimitMiddleware, otpRateLimitMiddleware, logAttack };
