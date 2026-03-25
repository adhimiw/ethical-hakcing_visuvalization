/**
 * MODULE 5 — File Upload Vulnerabilities
 * ─────────────────────────────────────────
 * Demonstrates:
 *   - Unrestricted file upload (web shell upload)
 *   - MIME type spoofing bypass
 *   - Path traversal in filenames
 *   - Defense: whitelist, magic bytes, sandbox storage
 */

const express = require("express");
const multer = require("multer");
const path = require("path");
const fs = require("fs");
const crypto = require("crypto");
const AttackLog = require("../../models/AttackLog");

const router = express.Router();

// ── Upload directories ────────────────────────────────────
const UPLOAD_VULNERABLE = "/tmp/authguard-uploads/vulnerable";
const UPLOAD_SECURE = "/tmp/authguard-uploads/secure";
[UPLOAD_VULNERABLE, UPLOAD_SECURE].forEach((d) => fs.mkdirSync(d, { recursive: true }));

// ── Dangerous file extensions ─────────────────────────────
const DANGEROUS_EXTENSIONS = new Set([
  ".php", ".php3", ".php4", ".php5", ".phtml",
  ".asp", ".aspx", ".jsp", ".jspx",
  ".js", ".ts", ".py", ".rb", ".pl", ".sh", ".bash",
  ".exe", ".dll", ".so", ".bat", ".cmd",
  ".svg",  // SVGs can contain XSS
]);

// ── Allowed MIME types (whitelist) ────────────────────────
const ALLOWED_MIMES = new Set([
  "image/jpeg", "image/png", "image/gif", "image/webp",
  "application/pdf",
  "text/plain",
]);

// ── Allowed extensions ────────────────────────────────────
const ALLOWED_EXTENSIONS = new Set([".jpg", ".jpeg", ".png", ".gif", ".webp", ".pdf", ".txt"]);

// ── Magic bytes check (first 8 bytes of file) ─────────────
const MAGIC_BYTES = {
  "image/jpeg": [0xff, 0xd8, 0xff],
  "image/png": [0x89, 0x50, 0x4e, 0x47],
  "image/gif": [0x47, 0x49, 0x46, 0x38],
  "application/pdf": [0x25, 0x50, 0x44, 0x46],
};

const checkMagicBytes = (buffer, mimeType) => {
  const magic = MAGIC_BYTES[mimeType];
  if (!magic) return true; // No magic bytes rule — allow
  return magic.every((byte, i) => buffer[i] === byte);
};

// Log upload attack
const logUpload = async (req, reason, blocked, filename) => {
  await AttackLog.create({
    ip: req.ip, userAgent: req.get("User-Agent"),
    endpoint: req.path, method: "POST",
    attackType: "malicious_file_upload",
    blocked, reason,
    payload: { filename },
  }).catch(() => {});
};

// ── Vulnerable upload (no checks at all) ─────────────────
const vulnStorage = multer.diskStorage({
  destination: UPLOAD_VULNERABLE,
  filename: (req, file, cb) => cb(null, file.originalname), // Path traversal possible!
});
const vulnUpload = multer({ storage: vulnStorage, limits: { fileSize: 5 * 1024 * 1024 } });

router.post("/vulnerable", vulnUpload.single("file"), async (req, res) => {
  if (!req.file) return res.status(400).json({ error: "No file" });
  const ext = path.extname(req.file.originalname).toLowerCase();
  const isDangerous = DANGEROUS_EXTENSIONS.has(ext);
  if (isDangerous) await logUpload(req, `Dangerous file uploaded without blocking: ${ext}`, false, req.file.originalname);

  res.json({
    vulnerable: true,
    filename: req.file.filename,
    mimetype: req.file.mimetype,
    size: req.file.size,
    isDangerous,
    savedAt: path.join(UPLOAD_VULNERABLE, req.file.filename),
    warning: "⚠️ No checks — .php webshells, .exe, anything accepted!",
  });
});

// ── Secure upload (full validation pipeline) ─────────────
const secureStorage = multer.memoryStorage(); // buffer first — check before saving
const secureUpload = multer({
  storage: secureStorage,
  limits: { fileSize: 2 * 1024 * 1024 }, // 2MB max
  fileFilter: (req, file, cb) => {
    // Step 1: MIME whitelist
    if (!ALLOWED_MIMES.has(file.mimetype)) {
      req.uploadError = `MIME type not allowed: ${file.mimetype}`;
      return cb(null, false);
    }
    // Step 2: Extension whitelist
    const ext = path.extname(file.originalname).toLowerCase();
    if (!ALLOWED_EXTENSIONS.has(ext)) {
      req.uploadError = `Extension not allowed: ${ext}`;
      return cb(null, false);
    }
    cb(null, true);
  },
});

router.post("/secure", secureUpload.single("file"), async (req, res) => {
  if (!req.file) {
    await logUpload(req, req.uploadError || "Upload rejected by fileFilter", true, req.body?.filename || "unknown");
    return res.status(400).json({
      secure: true, blocked: true,
      reason: req.uploadError || "File rejected",
      defense: "MIME whitelist + extension whitelist in fileFilter",
    });
  }

  // Step 3: Magic bytes verification
  const mimeOk = checkMagicBytes(req.file.buffer, req.file.mimetype);
  if (!mimeOk) {
    await logUpload(req, `Magic bytes mismatch for ${req.file.mimetype}`, true, req.file.originalname);
    return res.status(400).json({
      secure: true, blocked: true,
      reason: "File content doesn't match declared MIME type (possible spoofing)",
      defense: "Magic bytes check — Content-Type header can be spoofed, actual bytes cannot",
    });
  }

  // Step 4: Path traversal prevention — rename with UUID
  const ext = path.extname(req.file.originalname).toLowerCase();
  const safeFilename = `${crypto.randomUUID()}${ext}`;

  fs.writeFileSync(path.join(UPLOAD_SECURE, safeFilename), req.file.buffer);

  res.json({
    secure: true, blocked: false,
    originalName: req.file.originalname,
    savedAs: safeFilename,
    size: req.file.size,
    mimetype: req.file.mimetype,
    defense: [
      "1. MIME type whitelist enforced",
      "2. Extension whitelist enforced",
      "3. Magic bytes verified",
      "4. Filename randomized (UUID) — path traversal impossible",
      "5. Stored outside web root",
    ],
  });
});

// ── GET /api/upload/attacks ───────────────────────────────
router.get("/attacks", (req, res) => {
  res.json({
    attacks: [
      {
        name: "Web Shell Upload",
        example: "Upload evil.php containing <?php system($_GET['cmd']); ?>",
        impact: "Remote Code Execution — full server takeover",
        defense: "Extension whitelist rejects .php",
      },
      {
        name: "MIME Spoofing",
        example: "Rename evil.php to evil.php.jpg — Content-Type: image/jpeg",
        impact: "Bypasses naive MIME-only checks",
        defense: "Magic bytes check verifies actual file content",
      },
      {
        name: "Path Traversal",
        example: "filename: ../../../etc/cron.d/evil",
        impact: "Overwrite system files",
        defense: "UUID rename — original filename never used for storage",
      },
      {
        name: "Zip Bomb",
        example: "42.zip (42 bytes → 42 petabytes uncompressed)",
        impact: "Denial of service via resource exhaustion",
        defense: "2MB hard limit + no auto-extraction",
      },
    ],
  });
});

module.exports = router;
