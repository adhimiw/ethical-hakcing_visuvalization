# Backend Modules Reference

This document describes backend behavior from actual code in `backend/`.

## Backend Entry And Route Mounting

`backend/server.js` mounts:

- `/api/auth` -> `backend/routes/auth.js`
- `/api/captcha` -> `backend/routes/captcha.js`
- `/api/admin` -> `backend/routes/admin.js`
- `/api/sqli` -> `backend/routes/modules/sqli.js`
- `/api/xss` -> `backend/routes/modules/xss.js`
- `/api/jwt` -> `backend/routes/modules/jwt.js`
- `/api/upload` -> `backend/routes/modules/fileupload.js`
- `/api/idor` -> `backend/routes/modules/idor.js`
- `/api/csrf` -> `backend/routes/modules/csrf.js`
- `/api/recon` -> `backend/routes/modules/recon.js`

Also available:

- `GET /health`

## Core Security Middleware And Helpers

### `backend/middleware/rateLimiter.js`

- Login limits with Redis (`bf_login`, `global_login` keys).
- OTP rate limiting (`otp_limit` key).
- `logAttack()` writes standardized `AttackLog` entries.

### `backend/middleware/holdButton.js`

- Generates hold token (`GET /api/auth/hold-token` via auth route).
- Validates hold duration and IP binding.
- Enforces single-use hold tokens with TTL.

### `backend/utils/otp.js`

- Generates 6-digit OTP with Redis TTL (`otp:<userId>`).
- Constant-time compare on verification.
- OTP invalidated on success (single use).

### `backend/utils/email.js`

- Sends OTP and verification mail via MailHog SMTP.

## Data Models

### `backend/models/User.js`

- Email/password identity.
- Password hash in pre-save hook.
- Lockout state (`failedLoginAttempts`, `lockedUntil`).
- Role (`user` or `admin`), email verification state, login metadata.

### `backend/models/AttackLog.js`

- Captures attack metadata:
  - `attackType`
  - `blocked`
  - `reason`
  - `endpoint`, `method`, `ip`, `userAgent`
  - payload snapshot
- LLM enrichment fields:
  - `llmAnalysis`
  - `riskScore`

## Core Routes

### `backend/routes/auth.js`

- `GET /hold-token`
- `POST /register`
- `GET /verify-email`
- `POST /login`
- `POST /verify-otp`
- `POST /resend-otp`

Login pipeline in code:

1. Redis/IP login rate-limit middleware
2. Hold token validation middleware
3. Captcha pass token validation
4. User lookup with enumeration-safe behavior
5. Email verification check
6. Lockout check
7. Password verify
8. OTP issue and email send

### `backend/routes/captcha.js`

- `GET /generate`
- `POST /verify`

### `backend/routes/admin.js`

- `GET /attack-logs`
- `GET /stats`
- `DELETE /clear-logs`

## Module Route Inventory

### Module 2 SQLi (`backend/routes/modules/sqli.js`)

- `GET /seed`
- `POST /vulnerable`
- `GET /vulnerable-search`
- `POST /secure`
- `GET /secure-search`

### Module 3 XSS (`backend/routes/modules/xss.js`)

- `POST /comment/vulnerable`
- `POST /comment/secure`
- `GET /comments`
- `GET /reflected/vulnerable`
- `GET /reflected/secure`
- `GET /csp-headers`

### Module 4 JWT (`backend/routes/modules/jwt.js`)

- `POST /issue`
- `POST /refresh`
- `POST /revoke`
- `POST /attack/alg-none`
- `POST /attack/weak-secret`
- `GET /verify`

### Module 5 Upload (`backend/routes/modules/fileupload.js`)

- `POST /vulnerable`
- `POST /secure`
- `GET /attacks`

### Module 6 IDOR (`backend/routes/modules/idor.js`)

- `GET /vulnerable/profile/:id`
- `GET /secure/profile/:id`
- `GET /vulnerable/order/:id`
- `GET /secure/order/:id`
- `POST /mass-assignment/vulnerable`
- `POST /mass-assignment/secure`

### Module 7 CSRF (`backend/routes/modules/csrf.js`)

- `GET /token`
- `POST /transfer/vulnerable`
- `POST /transfer/secure`
- `GET /explain`

### Module 8 Recon (`backend/routes/modules/recon.js`)

- `GET /error/verbose`
- `GET /error/secure`
- `POST /enumerate/vulnerable`
- `POST /enumerate/secure`
- `GET /headers/vulnerable`
- `GET /headers/secure`
- Honeypot endpoints generated from:
  - `/admin`
  - `/wp-admin`
  - `/phpmyadmin`
  - `/.env`
  - `/config.php`
  - `/backup.zip`
- `GET /fingerprint`

## Data Store Usage By Module

| Module | Mongo | Redis | SQLite | In-memory |
|---|---|---|---|---|
| Auth | User, AttackLog | hold, captcha pass, otp, rate limits | No | No |
| SQLi | AttackLog | No | Yes (`better-sqlite3`, memory DB) | No |
| XSS | Comment, AttackLog | No | No | No |
| JWT | AttackLog | revoked refresh JTIs | No | No |
| Upload | AttackLog | No | No | File system (`/tmp/authguard-uploads/*`) |
| IDOR | AttackLog | No | No | Fake users/orders objects |
| CSRF | AttackLog | csrf tokens by session ID | No | No |
| Recon | AttackLog | No | No | Fake users map + honeypot paths |

## Notes

- The backend is designed for local educational use and intentionally exposes vulnerable paths.
- Use secure paths in any non-lab setting.
- Keep docs synchronized when endpoint contracts change.

