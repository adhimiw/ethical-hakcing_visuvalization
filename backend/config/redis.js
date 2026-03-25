const Redis = require("ioredis");

let client;

const connectRedis = () => {
  client = new Redis({
    host: process.env.REDIS_HOST || "redis",
    port: parseInt(process.env.REDIS_PORT || "6379"),
    password: process.env.REDIS_PASS || "",
    retryStrategy: (times) => Math.min(times * 50, 2000),
  });

  client.on("connect", () => console.log("✅ Redis connected"));
  client.on("error", (err) => console.error("❌ Redis error:", err));

  return client;
};

const getRedis = () => {
  if (!client) throw new Error("Redis not initialized. Call connectRedis() first.");
  return client;
};

module.exports = { connectRedis, getRedis };
