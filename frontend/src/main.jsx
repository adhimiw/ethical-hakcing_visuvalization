import React from "react";
import ReactDOM from "react-dom/client";
import { BrowserRouter, Routes, Route, Link, useLocation } from "react-router-dom";
import Login from "./pages/Login";
import Register from "./pages/Register";
import Dashboard from "./pages/Dashboard";
import VerifyEmail from "./pages/VerifyEmail";
import OTPVerify from "./pages/OTPVerify";
import SQLiLab from "./pages/modules/SQLiLab";
import XSSLab from "./pages/modules/XSSLab";
import JWTLab from "./pages/modules/JWTLab";
import UploadLab from "./pages/modules/UploadLab";
import IDORLab from "./pages/modules/IDORLab";
import CSRFLab from "./pages/modules/CSRFLab";
import ReconLab from "./pages/modules/ReconLab";

const MODULES = [
  { path: "/lab/sqli",   label: "M2: SQLi",   color: "#ef4444" },
  { path: "/lab/xss",    label: "M3: XSS",    color: "#f97316" },
  { path: "/lab/jwt",    label: "M4: JWT",    color: "#eab308" },
  { path: "/lab/upload", label: "M5: Upload", color: "#22c55e" },
  { path: "/lab/idor",   label: "M6: IDOR",   color: "#3b82f6" },
  { path: "/lab/csrf",   label: "M7: CSRF",   color: "#8b5cf6" },
  { path: "/lab/recon",  label: "M8: Recon",  color: "#ec4899" },
];

function Nav() {
  const loc = useLocation();
  return (
    <nav style={{
      background: "#0d1117", padding: "10px 20px", display: "flex",
      gap: "12px", alignItems: "center", flexWrap: "wrap",
      borderBottom: "1px solid #1e3a5f", position: "sticky", top: 0, zIndex: 100,
    }}>
      <Link to="/" style={{ color: "#38bdf8", fontWeight: "bold", fontSize: "16px", textDecoration: "none", fontFamily: "monospace", whiteSpace: "nowrap" }}>
        🔐 AuthGuard Lab
      </Link>
      <Link to="/login" style={navLink(loc.pathname === "/login")}>M1: Auth</Link>
      {MODULES.map((m) => (
        <Link key={m.path} to={m.path} style={{
          ...navLink(loc.pathname === m.path),
          color: loc.pathname === m.path ? m.color : "#64748b",
          borderColor: loc.pathname === m.path ? m.color : "transparent",
        }}>{m.label}</Link>
      ))}
      <Link to="/dashboard" style={{ ...navLink(loc.pathname === "/dashboard"), marginLeft: "auto" }}>
        📊 Dashboard
      </Link>
      <a href="http://localhost:8026" target="_blank" rel="noreferrer"
        style={{ color: "#64748b", textDecoration: "none", fontSize: "12px" }}>MailHog↗</a>
    </nav>
  );
}

const navLink = (active) => ({
  color: active ? "#38bdf8" : "#64748b",
  textDecoration: "none",
  fontSize: "12px",
  padding: "4px 8px",
  borderRadius: "4px",
  border: `1px solid ${active ? "#38bdf8" : "transparent"}`,
  fontFamily: "monospace",
  whiteSpace: "nowrap",
});

function App() {
  return (
    <BrowserRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
      <Nav />
      <Routes>
        <Route path="/"               element={<Login />} />
        <Route path="/login"          element={<Login />} />
        <Route path="/register"       element={<Register />} />
        <Route path="/verify-email"   element={<VerifyEmail />} />
        <Route path="/otp"            element={<OTPVerify />} />
        <Route path="/dashboard"      element={<Dashboard />} />
        <Route path="/lab/sqli"       element={<SQLiLab />} />
        <Route path="/lab/xss"        element={<XSSLab />} />
        <Route path="/lab/jwt"        element={<JWTLab />} />
        <Route path="/lab/upload"     element={<UploadLab />} />
        <Route path="/lab/idor"       element={<IDORLab />} />
        <Route path="/lab/csrf"       element={<CSRFLab />} />
        <Route path="/lab/recon"      element={<ReconLab />} />
      </Routes>
    </BrowserRouter>
  );
}

ReactDOM.createRoot(document.getElementById("root")).render(<App />);
