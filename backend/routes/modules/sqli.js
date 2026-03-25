/**
 * MODULE 2 — SQL Injection Defense
 * ──────────────────────────────────
 * Two endpoints side by side:
 *   /api/sqli/vulnerable  — intentionally broken (for demo)
 *   /api/sqli/secure      — parameterized, validated, safe
 *
 * Both backed by SQLite (no extra Docker service needed).
 * The "vulnerable" route runs raw string interpolation so you
 * can fire ' OR '1'='1 and watch it break in real time.
 */

const express = require("express");
const Database = require("better-sqlite3");
const Joi = require("joi");
const AttackLog = require("../../models/AttackLog");

const router = express.Router();

// ── SQLite in-memory DB with seed data ───────────────────
const db = new Database(":memory:");

db.exec(`
  CREATE TABLE users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL,
    password TEXT NOT NULL,
    role TEXT DEFAULT 'user',
    secret TEXT
  );
  INSERT INTO users VALUES (1,'admin','Admin@1234','admin','FLAG{sql_admin_secret}');
  INSERT INTO users VALUES (2,'alice','alice123','user','nothing_here');
  INSERT INTO users VALUES (3,'bob','bob456','user','nothing_here');
`);

db.exec(`
  CREATE TABLE products (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT,
    price REAL,
    hidden INTEGER DEFAULT 0
  );
  INSERT INTO products VALUES (1,'Widget A',9.99,0);
  INSERT INTO products VALUES (2,'Widget B',19.99,0);
  INSERT INTO products VALUES (3,'SECRET INTERNAL PRODUCT',0,1);
`);

// ── SQL Injection Pattern Detector ───────────────────────
const SQL_PATTERNS = [
  /(\s|'|")(OR|AND)\s+['"]?1['"]?\s*=\s*['"]?1/i,
  /UNION\s+SELECT/i,
  /DROP\s+TABLE/i,
  /;\s*(DELETE|INSERT|UPDATE|DROP)/i,
  /--\s*$/,
  /\/\*.*\*\//,
  /xp_cmdshell/i,
  /EXEC\s*\(/i,
  /'[^']*'/,
];

const detectSQLi = (input) => {
  if (!input || typeof input !== "string") return false;
  return SQL_PATTERNS.some((p) => p.test(input));
};

// ── Log SQL injection attempt ─────────────────────────────
const logSQLi = async (req, payload, blocked) => {
  await AttackLog.create({
    ip: req.ip,
    userAgent: req.get("User-Agent"),
    endpoint: req.path,
    method: req.method,
    attackType: "sql_injection",
    blocked,
    reason: `SQLi pattern detected in input: ${JSON.stringify(payload)}`,
    payload,
  }).catch(() => {});
};

// ── GET /api/sqli/seed ────────────────────────────────────
router.get("/seed", (req, res) => {
  const users = db.prepare("SELECT id, username, role FROM users").all();
  const products = db.prepare("SELECT id, name, price FROM products WHERE hidden=0").all();
  res.json({ users, products, note: "Seeded data for SQL injection demo" });
});

// ── POST /api/sqli/vulnerable — INTENTIONALLY BROKEN ─────
// DO NOT USE IN PRODUCTION — for education only
router.post("/vulnerable", async (req, res) => {
  const { username, password } = req.body;
  const isSQLi = detectSQLi(username) || detectSQLi(password);

  await logSQLi(req, { username, password }, false); // not blocked — educational

  try {
    // Deliberately unsafe raw string interpolation
    const raw = `SELECT * FROM users WHERE username='${username}' AND password='${password}'`;
    const rows = db.prepare(raw).all();

    return res.json({
      vulnerable: true,
      query: raw,
      results: rows,
      count: rows.length,
      warning: "⚠️ This route is intentionally vulnerable for educational purposes.",
      isSQLiDetected: isSQLi,
    });
  } catch (err) {
    return res.status(500).json({ error: err.message, query: err.query });
  }
});

// ── GET /api/sqli/vulnerable-search ──────────────────────
router.get("/vulnerable-search", async (req, res) => {
  const { name } = req.query;
  await logSQLi(req, { name }, false);
  try {
    const raw = `SELECT * FROM products WHERE name LIKE '%${name}%'`;
    const rows = db.prepare(raw).all();
    return res.json({ vulnerable: true, query: raw, results: rows });
  } catch (err) {
    return res.status(500).json({ error: err.message });
  }
});

// ── POST /api/sqli/secure ─────────────────────────────────
const secureSchema = Joi.object({
  username: Joi.string().alphanum().min(1).max(50).required(),
  password: Joi.string().min(1).max(128).required(),
});

router.post("/secure", async (req, res) => {
  // Step 1: Joi validation
  const { error, value } = secureSchema.validate(req.body);
  if (error) {
    await logSQLi(req, req.body, true);
    return res.status(400).json({
      secure: true,
      blocked: true,
      reason: "Input validation failed: " + error.details[0].message,
      defense: "Joi schema rejects non-alphanumeric characters before query runs",
    });
  }

  // Step 2: SQLi pattern check
  if (detectSQLi(value.username) || detectSQLi(value.password)) {
    await logSQLi(req, value, true);
    return res.status(400).json({
      secure: true,
      blocked: true,
      reason: "SQL injection pattern detected",
      defense: "Pattern matching blocked the request before DB access",
    });
  }

  // Step 3: Parameterized query — SAFE
  const stmt = db.prepare("SELECT id, username, role FROM users WHERE username = ? AND password = ?");
  const row = stmt.get(value.username, value.password);

  return res.json({
    secure: true,
    blocked: false,
    found: !!row,
    user: row ? { id: row.id, username: row.username, role: row.role } : null,
    defense: "Parameterized query used — SQL injection is impossible",
  });
});

// ── GET /api/sqli/secure-search ───────────────────────────
router.get("/secure-search", async (req, res) => {
  const { name } = req.query;

  if (!name || typeof name !== "string" || name.length > 100) {
    return res.status(400).json({ error: "Invalid search input" });
  }

  if (detectSQLi(name)) {
    await logSQLi(req, { name }, true);
    return res.status(400).json({
      secure: true,
      blocked: true,
      reason: "SQL injection pattern detected in search",
    });
  }

  const stmt = db.prepare("SELECT id, name, price FROM products WHERE name LIKE ? AND hidden = 0");
  const rows = stmt.all(`%${name}%`);
  return res.json({ secure: true, results: rows });
});

module.exports = router;
