// MongoDB Init Script — AuthGuard Lab
db = db.getSiblingDB("authguard");

db.createCollection("users");
db.createCollection("login_attempts");
db.createCollection("otp_logs");
db.createCollection("attack_logs");

// Indexes for performance
db.users.createIndex({ email: 1 }, { unique: true });
db.login_attempts.createIndex({ ip: 1, createdAt: 1 });
db.login_attempts.createIndex({ createdAt: 1 }, { expireAfterSeconds: 3600 });
db.attack_logs.createIndex({ timestamp: -1 });

print("✅ AuthGuard DB initialized");
