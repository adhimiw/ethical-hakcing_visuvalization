/**
 * Admin Routes — AuthGuard Lab
 * Real-time attack dashboard data
 */

const express = require("express");
const AttackLog = require("../models/AttackLog");
const User = require("../models/User");

const router = express.Router();

// ── GET /api/admin/attack-logs ────────────────────────────
router.get("/attack-logs", async (req, res) => {
  const limit = parseInt(req.query.limit || "50");
  const logs = await AttackLog.find()
    .sort({ timestamp: -1 })
    .limit(limit)
    .lean();
  res.json({ logs, total: await AttackLog.countDocuments() });
});

// ── GET /api/admin/stats ──────────────────────────────────
router.get("/stats", async (req, res) => {
  const [totalUsers, verifiedUsers, lockedUsers, totalAttacks, attacksByType] = await Promise.all([
    User.countDocuments(),
    User.countDocuments({ isEmailVerified: true }),
    User.countDocuments({ lockedUntil: { $gt: new Date() } }),
    AttackLog.countDocuments(),
    AttackLog.aggregate([
      { $group: { _id: "$attackType", count: { $sum: 1 } } },
      { $sort: { count: -1 } },
    ]),
  ]);

  res.json({
    users: { total: totalUsers, verified: verifiedUsers, locked: lockedUsers },
    attacks: { total: totalAttacks, byType: attacksByType },
  });
});

// ── DELETE /api/admin/clear-logs ──────────────────────────
router.delete("/clear-logs", async (req, res) => {
  await AttackLog.deleteMany({});
  res.json({ message: "Logs cleared." });
});

module.exports = router;
