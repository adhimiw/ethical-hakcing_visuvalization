/**
 * Hold-Button Middleware
 * ─────────────────────
 * Defends against automated bots by requiring the client to
 * prove it "held" a button for a minimum duration before submitting.
 *
 * Flow:
 *   1. Client requests a hold token  → GET /api/auth/hold-token
 *   2. Server stores token + timestamp in Redis (TTL 60s)
 *   3. User presses & holds button (min 2 seconds)
 *   4. Client sends token + elapsed_ms in login body
 *   5. Server validates token exists & duration >= MIN_HOLD_MS
 *
 * Why this works against bots:
 *   - Scripts submit instantly; they won't fake hold timing
 *   - Token is single-use (deleted after use)
 *   - Token expires in 60 seconds (prevents replay)
 */

const { getRedis } = require("../config/redis");
const { v4: uuidv4 } = require("uuid");
const { logAttack } = require("./rateLimiter");

const HOLD_TOKEN_TTL = 60;       // seconds
const MIN_HOLD_MS = 1800;        // 1.8 seconds minimum hold

// ── Generate a hold token ─────────────────────────────────
const generateHoldToken = async (req, res) => {
  const token = uuidv4();
  const redis = getRedis();

  await redis.set(
    `hold:${token}`,
    JSON.stringify({ ip: req.ip, createdAt: Date.now() }),
    "EX",
    HOLD_TOKEN_TTL
  );

  return res.json({ holdToken: token, minHoldMs: MIN_HOLD_MS });
};

// ── Validate hold token middleware ────────────────────────
const validateHoldToken = async (req, res, next) => {
  const { holdToken, holdDurationMs } = req.body;

  if (!holdToken) {
    await logAttack(req, "hold_bypass_attempt", "Missing hold token");
    return res.status(400).json({ error: "Hold token required. Please use the login form." });
  }

  const redis = getRedis();
  const key = `hold:${holdToken}`;
  const data = await redis.get(key);

  if (!data) {
    await logAttack(req, "hold_bypass_attempt", "Invalid or expired hold token");
    return res.status(400).json({ error: "Invalid or expired hold token. Refresh and try again." });
  }

  const parsed = JSON.parse(data);

  // IP must match
  if (parsed.ip !== req.ip) {
    await logAttack(req, "hold_bypass_attempt", "Hold token IP mismatch");
    await redis.del(key);
    return res.status(400).json({ error: "Token IP mismatch detected." });
  }

  // Duration check
  const duration = parseInt(holdDurationMs || "0");
  if (duration < MIN_HOLD_MS) {
    await logAttack(req, "hold_bypass_attempt", `Hold duration too short: ${duration}ms`);
    return res.status(400).json({
      error: `Please hold the login button for at least ${MIN_HOLD_MS / 1000} seconds.`,
      required: MIN_HOLD_MS,
      provided: duration,
    });
  }

  // Single-use: delete token
  await redis.del(key);

  next();
};

module.exports = { generateHoldToken, validateHoldToken };
