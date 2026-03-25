const mongoose = require("mongoose");

const attackLogSchema = new mongoose.Schema({
  timestamp: { type: Date, default: Date.now },
  ip: String,
  userAgent: String,
  endpoint: String,
  method: String,
  attackType: {
    type: String,
    enum: [
      "brute_force",
      "credential_stuffing",
      "otp_bypass_attempt",
      "captcha_bypass_attempt",
      "rapid_fire_login",
      "hold_bypass_attempt",
      "email_enumeration",
      "suspicious_activity",
      "csrf_attack",
      "malicious_file_upload",
      "idor_access_control",
      "reconnaissance",
      "sql_injection",
      "xss_injection",
      "jwt_tampering",
      "jwt_replay_attack",
      "jwt_token_confusion",
      "jwt_alg_none_attack"
    ],
  },
  blocked: { type: Boolean, default: false },
  reason: String,
  payload: mongoose.Schema.Types.Mixed,
  llmAnalysis: String,     // Filled by Ollama agent
  riskScore: Number,       // 0–100 from LLM
});

module.exports = mongoose.model("AttackLog", attackLogSchema);
