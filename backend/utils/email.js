/**
 * Email Utility — AuthGuard Lab
 * ──────────────────────────────
 * Uses Nodemailer + MailHog (local SMTP — no internet needed)
 * View emails at: http://localhost:8025
 */

const nodemailer = require("nodemailer");

const transporter = nodemailer.createTransport({
  host: process.env.SMTP_HOST || "mailhog",
  port: parseInt(process.env.SMTP_PORT || "1025"),
  secure: false,
  auth: null, // MailHog requires no auth
});

// ── Send OTP Email ────────────────────────────────────────
const sendOTPEmail = async (email, otp, expiresInSeconds = 300) => {
  const expiresInMins = Math.floor(expiresInSeconds / 60);

  await transporter.sendMail({
    from: process.env.EMAIL_FROM || "noreply@authguard.local",
    to: email,
    subject: "AuthGuard — Your One-Time Password",
    text: `Your OTP is: ${otp}\nExpires in ${expiresInMins} minutes.\nNever share this code.`,
    html: `
      <div style="font-family: monospace; max-width: 480px; margin: auto; padding: 24px; background: #0f1117; color: #e2e8f0; border-radius: 8px; border: 1px solid #1e2d3d;">
        <h2 style="color: #38bdf8;">🔐 AuthGuard Lab</h2>
        <p>Your one-time password:</p>
        <div style="font-size: 36px; font-weight: bold; letter-spacing: 8px; color: #38bdf8; padding: 16px; background: #1e2d3d; border-radius: 6px; text-align: center;">
          ${otp}
        </div>
        <p style="color: #94a3b8; font-size: 12px; margin-top: 16px;">
          Expires in <strong>${expiresInMins} minutes</strong>.<br/>
          If you didn't request this, ignore this email.
        </p>
      </div>
    `,
  });
};

// ── Send Email Verification ───────────────────────────────
const sendVerificationEmail = async (email, token) => {
  const verifyUrl = `http://localhost:5173/verify-email?token=${token}`;

  await transporter.sendMail({
    from: process.env.EMAIL_FROM || "noreply@authguard.local",
    to: email,
    subject: "AuthGuard — Verify Your Email",
    text: `Verify your email: ${verifyUrl}\nExpires in 24 hours.`,
    html: `
      <div style="font-family: monospace; max-width: 480px; margin: auto; padding: 24px; background: #0f1117; color: #e2e8f0; border-radius: 8px; border: 1px solid #1e2d3d;">
        <h2 style="color: #38bdf8;">🔐 AuthGuard Lab</h2>
        <p>Click the button below to verify your email address:</p>
        <a href="${verifyUrl}" style="display: inline-block; margin: 16px 0; padding: 12px 24px; background: #38bdf8; color: #0f1117; text-decoration: none; border-radius: 6px; font-weight: bold;">
          Verify Email
        </a>
        <p style="color: #94a3b8; font-size: 12px;">Link expires in 24 hours.</p>
      </div>
    `,
  });
};

module.exports = { sendOTPEmail, sendVerificationEmail };
