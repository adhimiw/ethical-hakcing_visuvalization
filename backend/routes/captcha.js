/**
 * Captcha Routes — AuthGuard Lab
 * ────────────────────────────────
 * Generates SVG captcha images and validates responses.
 * 100% local — no Google reCaptcha or external services.
 */

const express = require("express");
const svgCaptcha = require("svg-captcha");
const { getRedis } = require("../config/redis");
const { v4: uuidv4 } = require("uuid");
const { logAttack } = require("../middleware/rateLimiter");

const router = express.Router();

const CAPTCHA_TTL = 120; // 2 minutes

// ── GET /api/captcha/generate ────────────────────────────
router.get("/generate", async (req, res) => {
  const captcha = svgCaptcha.create({
    size: 5,           // 5 characters
    noise: 3,          // noise lines
    color: true,
    background: "#1e2d3d",
    fontSize: 55,
    width: 180,
    height: 60,
  });

  const captchaId = uuidv4();
  const redis = getRedis();

  await redis.set(
    `captcha:${captchaId}`,
    captcha.text.toLowerCase(),
    "EX",
    CAPTCHA_TTL
  );

  res.json({
    captchaId,
    svg: captcha.data,
    expiresIn: CAPTCHA_TTL,
  });
});

// ── POST /api/captcha/verify ─────────────────────────────
router.post("/verify", async (req, res) => {
  const { captchaId, captchaAnswer } = req.body;

  if (!captchaId || !captchaAnswer) {
    return res.status(400).json({ valid: false, error: "Missing captcha fields" });
  }

  const redis = getRedis();
  const stored = await redis.get(`captcha:${captchaId}`);

  if (!stored) {
    await logAttack(req, "captcha_bypass_attempt", "Expired or unknown captchaId");
    return res.status(400).json({ valid: false, error: "Captcha expired. Get a new one." });
  }

  const isValid = stored === captchaAnswer.toLowerCase().trim();
  await redis.del(`captcha:${captchaId}`); // Single-use

  if (!isValid) {
    await logAttack(req, "captcha_bypass_attempt", `Wrong answer: "${captchaAnswer}"`);
    return res.status(400).json({ valid: false, error: "Incorrect captcha answer." });
  }

  // Issue a short-lived captcha-pass token for the login route
  const passToken = uuidv4();
  await redis.set(`captcha_pass:${passToken}`, req.ip, "EX", 60);

  return res.json({ valid: true, captchaPassToken: passToken });
});

module.exports = router;
