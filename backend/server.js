require("dotenv").config();
const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const morgan = require("morgan");
const mongoose = require("mongoose");

// ── Core Routes (Module 1) ────────────────────────────────
const authRoutes    = require("./routes/auth");
const captchaRoutes = require("./routes/captcha");
const adminRoutes   = require("./routes/admin");

// ── Module Routes ─────────────────────────────────────────
const sqliRoutes    = require("./routes/modules/sqli");
const xssRoutes     = require("./routes/modules/xss");
const jwtRoutes     = require("./routes/modules/jwt");
const uploadRoutes  = require("./routes/modules/fileupload");
const idorRoutes    = require("./routes/modules/idor");
const csrfRoutes    = require("./routes/modules/csrf");
const reconRoutes   = require("./routes/modules/recon");

const { connectRedis } = require("./config/redis");

const app = express();
const PORT = process.env.PORT || 3001;

// ── Security Headers ──────────────────────────────────────
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'"],
      styleSrc: ["'self'", "'unsafe-inline'"],
      imgSrc: ["'self'", "data:"],
      objectSrc: ["'none'"],
      frameAncestors: ["'none'"],
    },
  },
  crossOriginEmbedderPolicy: false,
}));

app.use(cors({
  origin: [
    "http://localhost:5173",
    "http://frontend:5173",
    "http://localhost:80",
    "http://localhost",
  ],
  credentials: true,
}));

app.use(express.json({ limit: "10kb" }));
app.use(morgan("combined"));

// ── MongoDB ───────────────────────────────────────────────
mongoose.connect(process.env.MONGO_URI)
  .then(() => console.log("✅ MongoDB connected"))
  .catch(err => console.error("❌ MongoDB error:", err));

// ── Redis ─────────────────────────────────────────────────
connectRedis();

// ── Routes ────────────────────────────────────────────────
app.use("/api/auth",    authRoutes);
app.use("/api/captcha", captchaRoutes);
app.use("/api/admin",   adminRoutes);

// Modules
app.use("/api/sqli",    sqliRoutes);
app.use("/api/xss",     xssRoutes);
app.use("/api/jwt",     jwtRoutes);
app.use("/api/upload",  uploadRoutes);
app.use("/api/idor",    idorRoutes);
app.use("/api/csrf",    csrfRoutes);
app.use("/api/recon",   reconRoutes);

// ── Health ────────────────────────────────────────────────
app.get("/health", (req, res) => res.json({
  status: "ok",
  modules: ["auth","sqli","xss","jwt","upload","idor","csrf","recon"],
  timestamp: new Date().toISOString(),
}));

// ── Global Error Handler ──────────────────────────────────
app.use((err, req, res, next) => {
  console.error(err.stack);
  // Never leak stack traces in production
  res.status(err.status || 500).json({
    error: process.env.NODE_ENV === "development" ? err.message : "Internal Server Error",
  });
});

app.listen(PORT, () => {
  console.log(`
  ██████╗ ██╗   ██╗ ██████╗██╗  ██╗  ██████╗ ██╗   ██╗ █████╗ ██████╗ ██████╗  
  ██╔══██╗╚██╗ ██╔╝██╔════╝██║ ██╔╝ ██╔════╝ ██║   ██║██╔══██╗██╔══██╗██╔══██╗ 
  ██████╔╝ ╚████╔╝ ██║     █████╔╝  ██║  ███╗██║   ██║███████║██████╔╝██║  ██║ 
  ██╔══██╗  ╚██╔╝  ██║     ██╔═██╗  ██║   ██║██║   ██║██╔══██║██╔══██╗██║  ██║ 
  ██║  ██║   ██║   ╚██████╗██║  ██╗ ╚██████╔╝╚██████╔╝██║  ██║██║  ██║██████╔╝ 
  ╚═╝  ╚═╝   ╚═╝    ╚═════╝╚═╝  ╚═╝  ╚═════╝  ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝╚═════╝
  
  🚀 AuthGuard Lab — Port ${PORT}
  📦 Modules: Auth | SQLi | XSS | JWT | Upload | IDOR | CSRF | Recon
  `);
});
