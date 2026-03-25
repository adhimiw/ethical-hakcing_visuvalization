/**
 * MODULE 6 — IDOR & Broken Access Control
 * ──────────────────────────────────────────
 * IDOR = Insecure Direct Object Reference
 * User can access /api/idor/vulnerable/profile/2 and see user #2's data
 * even when authenticated as user #1.
 *
 * Defense: Object-level authorization on every request.
 */

const express = require("express");
const mongoose = require("mongoose");
const jwt = require("jsonwebtoken");
const AttackLog = require("../../models/AttackLog");

const router = express.Router();

// ── Fake users dataset (in-memory) ────────────────────────
const FAKE_USERS = {
  1: { id: 1, username: "alice", email: "alice@lab.local", balance: 500.00, ssn: "123-45-6789", role: "user" },
  2: { id: 2, username: "bob",   email: "bob@lab.local",   balance: 1200.50, ssn: "987-65-4321", role: "user" },
  3: { id: 3, username: "admin", email: "admin@lab.local", balance: 99999.99, ssn: "000-00-0001", role: "admin" },
};

const FAKE_ORDERS = {
  101: { id: 101, userId: 1, item: "Widget A", price: 9.99, status: "shipped" },
  102: { id: 102, userId: 2, item: "Widget B", price: 19.99, status: "pending" },
  103: { id: 103, userId: 1, item: "Widget C", price: 4.99, status: "delivered" },
};

// ── JWT auth middleware (for demo — uses same secret) ─────
const authMiddleware = (req, res, next) => {
  const auth = req.headers.authorization;
  if (!auth?.startsWith("Bearer ")) {
    // For demo, allow unauthenticated with userId from body/query
    req.userId = parseInt(req.query.userId || req.body?.userId || "1");
    return next();
  }
  try {
    const payload = jwt.verify(auth.slice(7), process.env.JWT_SECRET, { algorithms: ["HS256"] });
    req.userId = parseInt(payload.sub) || 1;
    next();
  } catch {
    req.userId = 1;
    next();
  }
};

// Log IDOR attack
const logIDOR = async (req, requestedId, reason, blocked) => {
  await AttackLog.create({
    ip: req.ip, userAgent: req.get("User-Agent"),
    endpoint: req.path, method: req.method,
    attackType: "idor_access_control",
    blocked, reason,
    payload: { requestedId, authenticatedAs: req.userId },
  }).catch(() => {});
};

// ── GET /api/idor/vulnerable/profile/:id ─────────────────
// No ownership check — any user can view any profile
router.get("/vulnerable/profile/:id", authMiddleware, async (req, res) => {
  const requestedId = parseInt(req.params.id);
  const user = FAKE_USERS[requestedId];

  if (!user) return res.status(404).json({ error: "User not found" });

  const isIDOR = req.userId !== requestedId;
  if (isIDOR) await logIDOR(req, requestedId, `User ${req.userId} accessed user ${requestedId}'s profile`, false);

  res.json({
    vulnerable: true,
    isIDOR,
    authenticatedAs: req.userId,
    viewedProfile: requestedId,
    data: user, // Returns SSN, balance, email — DANGEROUS!
    warning: isIDOR ? "⚠️ IDOR: You accessed another user's private data!" : "Own profile",
  });
});

// ── GET /api/idor/secure/profile/:id ─────────────────────
// Object-level authorization: can only view own profile
router.get("/secure/profile/:id", authMiddleware, async (req, res) => {
  const requestedId = parseInt(req.params.id);

  // Authorization check: user can only access their own profile
  if (req.userId !== requestedId && FAKE_USERS[req.userId]?.role !== "admin") {
    await logIDOR(req, requestedId, `IDOR attempt blocked: user ${req.userId} tried to access user ${requestedId}`, true);
    return res.status(403).json({
      secure: true,
      blocked: true,
      reason: "Access denied: you can only view your own profile",
      defense: "Object-level authorization enforced on every request",
      authenticatedAs: req.userId,
      requestedId,
    });
  }

  const user = FAKE_USERS[requestedId];
  if (!user) return res.status(404).json({ error: "User not found" });

  // Admins get full data, users get sanitized view
  const safeUser = req.userId === requestedId
    ? { id: user.id, username: user.username, email: user.email, balance: user.balance }
    : user; // admin sees all

  res.json({
    secure: true, blocked: false,
    data: safeUser,
    defense: "Authorization checked — only own data returned",
  });
});

// ── GET /api/idor/vulnerable/order/:id ───────────────────
router.get("/vulnerable/order/:id", authMiddleware, async (req, res) => {
  const orderId = parseInt(req.params.id);
  const order = FAKE_ORDERS[orderId];
  if (!order) return res.status(404).json({ error: "Order not found" });

  const isIDOR = order.userId !== req.userId;
  if (isIDOR) await logIDOR(req, orderId, `User ${req.userId} accessed order ${orderId} owned by user ${order.userId}`, false);

  res.json({ vulnerable: true, isIDOR, order, warning: isIDOR ? "⚠️ IDOR: Accessed someone else's order!" : "Own order" });
});

// ── GET /api/idor/secure/order/:id ───────────────────────
router.get("/secure/order/:id", authMiddleware, async (req, res) => {
  const orderId = parseInt(req.params.id);
  const order = FAKE_ORDERS[orderId];

  if (!order) return res.status(404).json({ error: "Order not found" });

  if (order.userId !== req.userId) {
    await logIDOR(req, orderId, `IDOR attempt blocked`, true);
    return res.status(403).json({
      secure: true, blocked: true,
      reason: "Order does not belong to authenticated user",
      defense: "Ownership check: WHERE order.userId = authenticatedUserId",
    });
  }

  res.json({ secure: true, blocked: false, order });
});

// ── POST /api/idor/mass-assignment/vulnerable ─────────────
// Allows updating role via body (mass assignment attack)
router.post("/mass-assignment/vulnerable", authMiddleware, async (req, res) => {
  const user = { ...FAKE_USERS[req.userId] };
  // Dangerous: blindly merging req.body — attacker can set role: "admin"
  Object.assign(user, req.body);
  const isAttack = req.body.role === "admin" && FAKE_USERS[req.userId]?.role !== "admin";
  if (isAttack) await logIDOR(req, req.userId, "Mass assignment privilege escalation", false);

  res.json({
    vulnerable: true, isAttack,
    updatedUser: user,
    warning: isAttack ? "⚠️ PRIVILEGE ESCALATION: role changed to admin via mass assignment!" : "No escalation",
  });
});

// ── POST /api/idor/mass-assignment/secure ─────────────────
router.post("/mass-assignment/secure", authMiddleware, async (req, res) => {
  // Whitelist only safe fields
  const { username, email } = req.body;
  const user = { ...FAKE_USERS[req.userId] };

  if (username) user.username = username;
  if (email) user.email = email;
  // role, balance, ssn are NEVER updated from request body

  if (req.body.role || req.body.balance || req.body.ssn) {
    await logIDOR(req, req.userId, "Mass assignment attempt blocked", true);
    return res.json({
      secure: true, blocked: true,
      reason: "Attempt to update privileged fields (role/balance/ssn) rejected",
      updatedUser: user,
      defense: "Field whitelist: only username/email updatable — role/balance/ssn ignored",
    });
  }

  res.json({ secure: true, blocked: false, updatedUser: user, defense: "Only whitelisted fields updated" });
});

module.exports = router;
