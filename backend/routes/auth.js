/**
 * Auth Routes — AuthGuard Lab Module 1
 * ──────────────────────────────────────
 * Implements all 5 login protections:
 *   1. Hold-Press Button
 *   2. Captcha (local SVG)
 *   3. OTP (email via MailHog)
 *   4. Password attempt limits (auto-lock)
 *   5. Email verification (required before login)
 */

const express = require("express");
const jwt = require("jsonwebtoken");
const crypto = require("crypto");
const { v4: uuidv4 } = require("uuid");
const Joi = require("joi");

const User = require("../models/User");
const { loginRateLimitMiddleware, otpRateLimitMiddleware, logAttack } = require("../middleware/rateLimiter");
const { generateHoldToken, validateHoldToken } = require("../middleware/holdButton");
const { generateOTP, verifyOTP } = require("../utils/otp");
const { sendOTPEmail, sendVerificationEmail } = require("../utils/email");
const { getRedis } = require("../config/redis");

const router = express.Router();

// ── Validation Schemas ────────────────────────────────────
const registerSchema = Joi.object({
  email: Joi.string().email().required(),
  password: Joi.string().min(8).max(128).required(),
});

const loginSchema = Joi.object({
  email: Joi.string().email().required(),
  password: Joi.string().max(256).required(),
  holdToken: Joi.string().uuid().required(),
  holdDurationMs: Joi.number().min(0).required(),
  captchaPassToken: Joi.string().uuid().required(),
});

// ── Helpers ───────────────────────────────────────────────
const signTokens = (userId) => {
  const access = jwt.sign({ sub: userId }, process.env.JWT_SECRET, { expiresIn: "15m" });
  const refresh = jwt.sign({ sub: userId }, process.env.JWT_REFRESH_SECRET, { expiresIn: "7d" });
  return { access, refresh };
};

// ── GET /api/auth/hold-token ──────────────────────────────
router.get("/hold-token", generateHoldToken);

// ── POST /api/auth/register ───────────────────────────────
router.post("/register", async (req, res, next) => {
  try {
    const { error, value } = registerSchema.validate(req.body);
    if (error) return res.status(400).json({ error: error.details[0].message });

    const { email, password } = value;

    const existing = await User.findOne({ email });
    if (existing) {
      // Don't leak that the email exists — generic message
      return res.status(409).json({ error: "Registration failed. Try a different email." });
    }

    const verifyToken = crypto.randomBytes(32).toString("hex");
    const user = await User.create({
      email,
      password,
      emailVerificationToken: verifyToken,
      emailVerificationExpires: new Date(Date.now() + 24 * 60 * 60 * 1000),
    });

    await sendVerificationEmail(email, verifyToken);

    res.status(201).json({
      message: "Account created. Check your email (MailHog at :8025) to verify.",
    });
  } catch (err) {
    next(err);
  }
});

// ── GET /api/auth/verify-email ────────────────────────────
router.get("/verify-email", async (req, res, next) => {
  try {
    const { token } = req.query;
    if (!token) return res.status(400).json({ error: "Missing token" });

    const user = await User.findOne({
      emailVerificationToken: token,
      emailVerificationExpires: { $gt: Date.now() },
    });

    if (!user) return res.status(400).json({ error: "Invalid or expired verification link." });

    user.isEmailVerified = true;
    user.emailVerificationToken = undefined;
    user.emailVerificationExpires = undefined;
    await user.save();

    res.json({ message: "Email verified. You can now log in." });
  } catch (err) {
    next(err);
  }
});

// ── POST /api/auth/login ──────────────────────────────────
// Pipeline: Rate limit → Hold token → Captcha pass → Credentials → OTP trigger
router.post(
  "/login",
  loginRateLimitMiddleware,
  validateHoldToken,
  async (req, res, next) => {
    try {
      // 1. Validate Captcha Pass Token
      const { captchaPassToken, email, password } = req.body;
      const redis = getRedis();

      const captchaPassIp = await redis.get(`captcha_pass:${captchaPassToken}`);
      if (!captchaPassIp || captchaPassIp !== req.ip) {
        await logAttack(req, "captcha_bypass_attempt", "Missing or invalid captcha pass");
        return res.status(400).json({ error: "Please solve the captcha first." });
      }
      await redis.del(`captcha_pass:${captchaPassToken}`);

      // 2. Find user (don't leak existence)
      const user = await User.findOne({ email: email.toLowerCase() });
      if (!user) {
        // Mimic real timing to prevent user enumeration via timing attack
        await new Promise((r) => setTimeout(r, 200 + Math.random() * 200));
        await logAttack(req, "email_enumeration", `Login attempt for unknown email: ${email}`, false);
        return res.status(401).json({ error: "Invalid email or password." });
      }

      // 3. Email verification check
      if (!user.isEmailVerified) {
        return res.status(403).json({
          error: "Email not verified. Check MailHog at localhost:8025.",
        });
      }

      // 4. Account lock check
      if (user.isLocked()) {
        const remaining = Math.ceil((user.lockedUntil - Date.now()) / 1000 / 60);
        return res.status(423).json({
          error: `Account locked due to too many failed attempts. Try again in ${remaining} minute(s).`,
          lockedUntilMs: user.lockedUntil.getTime(),
        });
      }

      // 5. Password check
      const isPasswordCorrect = await user.comparePassword(password);
      if (!isPasswordCorrect) {
        await user.incrementFailedAttempts();
        await logAttack(req, "brute_force", `Wrong password attempt #${user.failedLoginAttempts}`, false);

        const remaining = 5 - user.failedLoginAttempts;
        return res.status(401).json({
          error: `Invalid email or password. ${remaining > 0 ? `${remaining} attempt(s) remaining.` : "Account is now locked."}`,
          attemptsRemaining: Math.max(0, remaining),
        });
      }

      // 6. Password OK — trigger OTP
      await user.resetFailedAttempts();
      const { otp, expiresInSeconds } = await generateOTP(user._id.toString());
      await sendOTPEmail(user.email, otp, expiresInSeconds);

      // Partially signed token for OTP step
      const otpSessionToken = jwt.sign(
        { sub: user._id, stage: "otp_pending" },
        process.env.JWT_SECRET,
        { expiresIn: "10m" }
      );

      return res.json({
        message: "OTP sent to your email (check MailHog at localhost:8025).",
        otpSessionToken,
        otpExpiresIn: expiresInSeconds,
      });
    } catch (err) {
      next(err);
    }
  }
);

// ── POST /api/auth/verify-otp ─────────────────────────────
router.post("/verify-otp", otpRateLimitMiddleware, async (req, res, next) => {
  try {
    const { otpSessionToken, otp } = req.body;

    if (!otpSessionToken || !otp) {
      return res.status(400).json({ error: "Missing OTP session token or OTP code." });
    }

    let payload;
    try {
      payload = jwt.verify(otpSessionToken, process.env.JWT_SECRET);
    } catch {
      return res.status(401).json({ error: "OTP session expired. Please login again." });
    }

    if (payload.stage !== "otp_pending") {
      return res.status(400).json({ error: "Invalid session state." });
    }

    const result = await verifyOTP(payload.sub, otp);
    if (!result.valid) {
      await logAttack(req, "otp_bypass_attempt", result.reason, false);
      return res.status(401).json({ error: result.reason });
    }

    // OTP passed — issue full tokens
    const user = await User.findById(payload.sub);
    user.lastLoginIp = req.ip;
    await user.save();

    const { access, refresh } = signTokens(user._id.toString());

    return res.json({
      message: "Login successful.",
      accessToken: access,
      refreshToken: refresh,
      user: { id: user._id, email: user.email, role: user.role },
    });
  } catch (err) {
    next(err);
  }
});

// ── POST /api/auth/resend-otp ─────────────────────────────
router.post("/resend-otp", otpRateLimitMiddleware, async (req, res, next) => {
  try {
    const { otpSessionToken } = req.body;
    let payload;
    try {
      payload = jwt.verify(otpSessionToken, process.env.JWT_SECRET);
    } catch {
      return res.status(401).json({ error: "Session expired. Login again." });
    }

    const user = await User.findById(payload.sub);
    if (!user) return res.status(404).json({ error: "User not found." });

    const { otp, expiresInSeconds } = await generateOTP(user._id.toString());
    await sendOTPEmail(user.email, otp, expiresInSeconds);

    res.json({ message: "New OTP sent.", expiresIn: expiresInSeconds });
  } catch (err) {
    next(err);
  }
});

module.exports = router;
