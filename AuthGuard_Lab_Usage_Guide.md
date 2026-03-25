# 🛡️ AuthGuard Lab — Official Usage Guide

AuthGuard Lab is a complete, fully localized web application security environment. It features 8 interactive security modules, an automated attack simulator, and an AI-powered Threat Intelligence Dashboard run by a local Ollama LLM (llama3.2:3b).

This guide explains how to use each part of the lab, how to trigger attacks, and how the AI agent monitors threats.

---

## 🚀 1. The Dashboard & Threat Agent (`http://localhost:5173/dashboard`)
This is the nerve center of the lab. All traffic, whether legitimate or malicious, is processed by the Node.js backend and funneled into MongoDB.
1. Every 30 seconds, the **Python Ollama Agent** reads new Attack Logs.
2. It sends the payload context to your local `llama3.2:3b` model.
3. The LLM generates a **Risk Score (0-100)**, identifies the **OWASP Technique**, and provides a plaintext explanation of how the attack works and whether it was blocked.

**AI Chat:**
At the top of the dashboard, you have an "Ask the AI" chatbox. **(Yes, it is 100% working!)** You can ask it questions like *"What is SQL injection?"* or *"How to prevent CSRF?"* and it will answer strictly based on the local model — entirely offline.

---

## ⚔️ 2. The Attacker Simulator
You don't need to manually type attacks (though you can!). AuthGuard comes with a Python-based automated testing suite that will fire off real exploits against your vulnerable and secure API endpoints.

**Run All Attacks (Simulate full breach):**
```bash
docker compose run --rm attacker-sim --all
```

**Run Specific Module Attacks:**
```bash
docker compose run --rm attacker-sim --module sqli
docker compose run --rm attacker-sim --module xss
```
Once you run these commands, check the Dashboard. You will see rows populate in real-time with the attack queries, whether the backend BLOCKED them, and the LLM's live analysis.

---

## 🧩 3. The 8 Security Modules
Access these from the navigation bar on the main app `http://localhost:5173/`. Each module presents a **Vulnerable** (broken) and a **Secure** (hardened) component side-by-side.

### M1 — Authentication Defense (`/login`)
A hardened login page featuring 5 critical defense layers:
*   **Hold Button:** You must hold for 1.8 seconds. Stops automated instant-click burst scripts.
*   **CAPTCHA:** Locally generated SVG image. Defeats simple OCR scripts.
*   **Rate & Password Limiting:** 5 failed attempts = 15-minute lock.
*   **OTP (Email Verification):** A 6-digit pin is sent required. (Check `http://localhost:8026` for MailHog inbox).

### M2 — SQL Injection (SQLi) (`/lab/sqli`)
*   **Vulnerable:** Uses raw string interpolation: ```SELECT * FROM users WHERE username='${username}'```. You can inject `' OR '1'='1` to bypass the login check.
*   **Secure:** Uses parameterized execution (Prepared Statements) AND Joi input validation blocking non-alphanumeric characters.

### M3 — Cross-Site Scripting (XSS) (`/lab/xss`)
*   **Vulnerable:** Any comment posted to the feed is rendered raw via `dangerouslySetInnerHTML`. Submitting `<script>alert(1)</script>` triggers JavaScript for all visitors.
*   **Secure:** Encodes HTML entities and enforces a strict `Content-Security-Policy` header.

### M4 — JSON Web Tokens (JWT) (`/lab/jwt`)
*   **Vulnerable:** Accepts weak secrets (which can be brute-forced), allows token re-use, and doesn't enforce signature algorithms.
*   **Secure:** Implements explicit `HS256` whitelisting, 256-bit secure secrets, short-lived 15-minute scopes, and a Redis token blacklist to revoke stolen session IDs instantly.

### M5 — File Upload (`/lab/upload`)
*   **Vulnerable:** Accepts any file size, keeps the original file name, and stores it in the active web-root `/public` directory. A "Honeypot" for webshell uploads (`.php`).
*   **Secure:** Reads the "Magic Bytes" (the actual hex signatures at the start of a file) instead of trusting the `.png` extension, renames files to UUIDs to prevent path traversal, and enforces 2MB caps.

### M6 — Insecure Direct Object Reference (IDOR) (`/lab/idor`)
*   **Vulnerable:** The backend trusts the ID provided in the URL string: `/api/idor/profile/1`. Altering that number lets anyone view the Administrator's SSN or balance.
*   **Secure:** Validates `req.userId` against the requested user's database ID before sending any payload.

### M7 — Cross-Site Request Forgery (CSRF) (`/lab/csrf`)
*   **Vulnerable:** Uses loosely configured session cookies. A separate simulated origin window automatically executes bank transfers simply by loading malicious code in the background.
*   **Secure:** Adds the Synchronizer Token Pattern (CSRF tokens are randomly generated strings checked on POST), enforces `SameSite=Strict` on cookies, and validates Origin headers.

### M8 — Reconnaissance (`/lab/recon`)
The reconnaissance phase of a hack.
*   **Vulnerable (Error Leaks & User Enum):** Crashing endpoints leaks verbose Node/SQL stack-traces and reveals database credentials. Form responses confirm if an email exists vs does not exist.
*   **Secure (Honeypots):** The server returns flat generic errors (with tracking ID for internal use). Same messages for user validation.
*   **The Scanner Traps (Internal):** Endpoints like `/wp-admin` and `/phpmyadmin` return **404 Not Found**, but instantly log an IP address as a "Scanner" threat in the database.

---
## 🛑 Note on Console Page Errors
When viewing the application (especially XSS and Recon modules), you will see **404 Not Found**, **400 Bad Request**, and **500 Internal Server Error** codes in your Chrome/browser DevTools console.

**This is entirely intentional.** 
The React frontend intentionally makes these bad calls to trigger the Node Backend's security layers so that they can be flagged inside the database and analyzed by the LLM on your Analytics Dashboard! Do not attempt to "fix" these errors; they are part of the lab curriculum.