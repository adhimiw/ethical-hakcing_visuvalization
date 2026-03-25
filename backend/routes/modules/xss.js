/**
 * MODULE 3 — XSS (Cross-Site Scripting) Defense
 * ────────────────────────────────────────────────
 * Demonstrates:
 *   - Stored XSS (comment injection into DB)
 *   - Reflected XSS (search param echoed back)
 *   - DOM XSS patterns
 *   - Defense: sanitization, CSP, output encoding
 */

const express = require("express");
const mongoose = require("mongoose");
const Joi = require("joi");
const AttackLog = require("../../models/AttackLog");

const router = express.Router();

// ── Comment model (for stored XSS) ───────────────────────
const commentSchema = new mongoose.Schema({
  author: String,
  content: String,          // vulnerable: raw HTML stored
  contentSafe: String,      // secure: sanitized version
  ip: String,
  isXSS: Boolean,
  createdAt: { type: Date, default: Date.now },
});
const Comment = mongoose.models.Comment || mongoose.model("Comment", commentSchema);

// ── XSS Pattern Detector ──────────────────────────────────
const XSS_PATTERNS = [
  /<script[\s\S]*?>[\s\S]*?<\/script>/gi,
  /javascript\s*:/gi,
  /on\w+\s*=\s*["']?[^"']*["']?/gi,   // onclick=, onerror=, etc.
  /<iframe/gi,
  /<object/gi,
  /<embed/gi,
  /eval\s*\(/gi,
  /document\.(cookie|location|write)/gi,
  /<img[^>]+src[^>]*onerror/gi,
  /expression\s*\(/gi,
  /vbscript\s*:/gi,
];

const detectXSS = (input) => {
  if (!input || typeof input !== "string") return false;
  return XSS_PATTERNS.some((p) => p.test(input));
};

// ── HTML Encoder (manual output encoding) ─────────────────
const encodeHTML = (str) => {
  if (!str) return "";
  return str
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#x27;")
    .replace(/\//g, "&#x2F;");
};

// ── Log XSS attempt ───────────────────────────────────────
const logXSS = async (req, payload, blocked) => {
  await AttackLog.create({
    ip: req.ip,
    userAgent: req.get("User-Agent"),
    endpoint: req.path,
    method: req.method,
    attackType: "xss_injection",
    blocked,
    reason: `XSS pattern detected: ${JSON.stringify(payload).slice(0, 200)}`,
    payload,
  }).catch(() => {});
};

// ── POST /api/xss/comment/vulnerable ─────────────────────
// Stores raw HTML (intentionally vulnerable — for demo)
router.post("/comment/vulnerable", async (req, res) => {
  const { author, content } = req.body;
  const isXSS = detectXSS(author) || detectXSS(content);

  const comment = await Comment.create({
    author: author || "Anonymous",
    content: content || "",
    contentSafe: encodeHTML(content || ""),
    ip: req.ip,
    isXSS,
  });

  if (isXSS) await logXSS(req, { author, content }, false);

  res.json({
    vulnerable: true,
    stored: true,
    comment: { id: comment._id, author: comment.author, content: comment.content },
    warning: "⚠️ Raw HTML stored — XSS payload will execute when rendered!",
    isXSSDetected: isXSS,
  });
});

// ── POST /api/xss/comment/secure ─────────────────────────
const commentSchema2 = Joi.object({
  author: Joi.string().max(50).required(),
  content: Joi.string().max(500).required(),
});

router.post("/comment/secure", async (req, res) => {
  const { error, value } = commentSchema2.validate(req.body);
  if (error) return res.status(400).json({ error: error.details[0].message });

  if (detectXSS(value.author) || detectXSS(value.content)) {
    await logXSS(req, value, true);
    return res.status(400).json({
      secure: true,
      blocked: true,
      reason: "XSS pattern detected and rejected",
      defense: "Input sanitization + pattern detection",
    });
  }

  const encoded = encodeHTML(value.content);
  const comment = await Comment.create({
    author: encodeHTML(value.author),
    content: encoded,
    contentSafe: encoded,
    ip: req.ip,
    isXSS: false,
  });

  res.json({
    secure: true,
    blocked: false,
    comment: { id: comment._id, author: comment.author, content: comment.contentSafe },
    defense: "Output HTML-encoded — script tags rendered as plain text",
  });
});

// ── GET /api/xss/comments ─────────────────────────────────
router.get("/comments", async (req, res) => {
  const comments = await Comment.find().sort({ createdAt: -1 }).limit(20).lean();
  res.json({ comments });
});

// ── GET /api/xss/reflected/vulnerable ────────────────────
// Echoes query param directly (reflected XSS demo)
router.get("/reflected/vulnerable", async (req, res) => {
  const { search } = req.query;
  const isXSS = detectXSS(search);
  if (isXSS) await logXSS(req, { search }, false);

  // Returns raw HTML — browser would execute scripts in this
  res.setHeader("Content-Type", "text/html");
  res.send(`
    <html>
      <body>
        <h3>Search results for: ${search}</h3>
        <p style="color:red">⚠️ VULNERABLE: Input reflected without encoding</p>
        <p>XSS detected: ${isXSS}</p>
      </body>
    </html>
  `);
});

// ── GET /api/xss/reflected/secure ─────────────────────────
router.get("/reflected/secure", async (req, res) => {
  const { search } = req.query;
  const isXSS = detectXSS(search);
  if (isXSS) {
    await logXSS(req, { search }, true);
    return res.status(400).json({
      secure: true, blocked: true,
      reason: "XSS in reflected input blocked",
      defense: "Input rejected before reflection",
    });
  }
  res.json({
    secure: true,
    search: encodeHTML(search || ""),
    defense: "Output HTML-encoded",
    csp: "Content-Security-Policy: default-src 'self'; script-src 'none'",
  });
});

// ── GET /api/xss/csp-headers ──────────────────────────────
// Returns example CSP headers
router.get("/csp-headers", (req, res) => {
  res.set({
    "Content-Security-Policy": [
      "default-src 'self'",
      "script-src 'self' 'nonce-abc123'",
      "style-src 'self' 'unsafe-inline'",
      "img-src 'self' data:",
      "font-src 'self'",
      "object-src 'none'",
      "base-uri 'self'",
      "form-action 'self'",
      "frame-ancestors 'none'",
    ].join("; "),
    "X-XSS-Protection": "1; mode=block",
    "X-Content-Type-Options": "nosniff",
  });
  res.json({
    message: "CSP headers set — check response headers",
    explanation: {
      "default-src 'self'": "Only load resources from same origin",
      "script-src 'self'": "Blocks inline scripts and external JS",
      "object-src 'none'": "Blocks Flash/plugins",
      "frame-ancestors 'none'": "Prevents clickjacking",
    },
  });
});

module.exports = router;
