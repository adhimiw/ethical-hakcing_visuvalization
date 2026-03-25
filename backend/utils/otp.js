/**
 * OTP Utility — AuthGuard Lab
 * ────────────────────────────
 * Generates 6-digit OTPs, stores them in Redis with TTL,
 * and verifies them. Single-use only.
 */

const { getRedis } = require("../config/redis");
const crypto = require("crypto");

const OTP_TTL_SECONDS = 5 * 60; // 5 minutes
const OTP_LENGTH = 6;

// ── Generate and store OTP ────────────────────────────────
const generateOTP = async (userId) => {
  const otp = crypto.randomInt(100000, 999999).toString(); // Cryptographically secure
  const redis = getRedis();

  const key = `otp:${userId}`;

  // Invalidate any previous OTP
  await redis.del(key);

  // Store new OTP
  await redis.set(key, otp, "EX", OTP_TTL_SECONDS);

  return { otp, expiresInSeconds: OTP_TTL_SECONDS };
};

// ── Verify OTP ────────────────────────────────────────────
const verifyOTP = async (userId, inputOtp) => {
  const redis = getRedis();
  const key = `otp:${userId}`;

  const stored = await redis.get(key);

  if (!stored) {
    return { valid: false, reason: "OTP expired or not found" };
  }

  // Constant-time comparison to prevent timing attacks
  const storedBuf = Buffer.from(stored.padEnd(8, "0"));
  const inputBuf = Buffer.from(inputOtp.padEnd(8, "0"));
  const match = crypto.timingSafeEqual(storedBuf, inputBuf);

  if (!match) {
    return { valid: false, reason: "Incorrect OTP" };
  }

  // Single-use: delete after success
  await redis.del(key);

  return { valid: true };
};

// ── Get remaining TTL ─────────────────────────────────────
const getOTPTTL = async (userId) => {
  const redis = getRedis();
  const ttl = await redis.ttl(`otp:${userId}`);
  return ttl; // -2 = key doesn't exist, -1 = no expire
};

module.exports = { generateOTP, verifyOTP, getOTPTTL };
