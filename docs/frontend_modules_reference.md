# Frontend Modules Reference

This document describes frontend behavior from actual code in `frontend/src/`.

## Route Wiring

`frontend/src/main.jsx` defines routes:

- `/` and `/login` -> `pages/Login.jsx`
- `/register` -> `pages/Register.jsx`
- `/verify-email` -> `pages/VerifyEmail.jsx`
- `/otp` -> `pages/OTPVerify.jsx`
- `/dashboard` -> `pages/Dashboard.jsx`
- `/lab/sqli` -> `pages/modules/SQLiLab.jsx`
- `/lab/xss` -> `pages/modules/XSSLab.jsx`
- `/lab/jwt` -> `pages/modules/JWTLab.jsx`
- `/lab/upload` -> `pages/modules/UploadLab.jsx`
- `/lab/idor` -> `pages/modules/IDORLab.jsx`
- `/lab/csrf` -> `pages/modules/CSRFLab.jsx`
- `/lab/recon` -> `pages/modules/ReconLab.jsx`

## Core Auth Pages

### `pages/Login.jsx`

Implements Module 1 auth flow UI:

- Calls `GET /api/auth/hold-token`
- Calls `GET /api/captcha/generate`
- Calls `POST /api/captcha/verify`
- Calls `POST /api/auth/login`
- Redirects to `/otp?token=<otpSessionToken>`

Local UI controls:

- Hold-to-login interaction (minimum duration)
- Captcha challenge and verification
- Error and lockout messaging

### `pages/Register.jsx`

- Calls `POST /api/auth/register`
- Shows verification guidance to MailHog UI (`:8026`)

### `pages/OTPVerify.jsx`

- Reads `token` from query string
- Calls `POST /api/auth/verify-otp`
- Calls `POST /api/auth/resend-otp`
- Stores `accessToken` in `localStorage`
- Redirects to `/dashboard`

### `pages/VerifyEmail.jsx`

- Reads `token` query parameter
- Calls `GET /api/auth/verify-email?token=<token>`
- Renders success/error state

## Dashboard Page

### `pages/Dashboard.jsx`

Pulls operational telemetry:

- `GET /api/admin/stats`
- `GET /api/admin/attack-logs?limit=50`

AI sidecar calls:

- `GET http://localhost:5050/summary`
- `GET http://localhost:5050/module-report/{mod}`
- `POST http://localhost:5050/analyze`

UI features:

- Attack stats cards
- Filtered event table
- Risk score display
- Module report actions

## Shared Module Layout

### `pages/modules/LabShell.jsx`

Common wrapper used by module pages:

- Module badge and OWASP label
- Attack vectors panel
- Defense mechanisms panel
- Shared styling and content container

## Module Pages And API Calls

### `pages/modules/SQLiLab.jsx`

- `POST /api/sqli/vulnerable`
- `POST /api/sqli/secure`
- `GET /api/sqli/vulnerable-search`
- `GET /api/sqli/secure-search`

### `pages/modules/XSSLab.jsx`

- `GET /api/xss/comments`
- `POST /api/xss/comment/vulnerable`
- `POST /api/xss/comment/secure`

### `pages/modules/JWTLab.jsx`

- `POST /api/jwt/issue`
- `POST /api/jwt/attack/alg-none`
- `POST /api/jwt/attack/weak-secret`
- `POST /api/jwt/refresh` (rotation + replay check flow)

### `pages/modules/UploadLab.jsx`

- `POST /api/upload/vulnerable` (multipart form)
- `POST /api/upload/secure` (multipart form)

### `pages/modules/IDORLab.jsx`

- `GET /api/idor/vulnerable/profile/:id?userId=...`
- `GET /api/idor/secure/profile/:id?userId=...`
- `GET /api/idor/vulnerable/order/:id?userId=...`
- `GET /api/idor/secure/order/:id?userId=...`
- `POST /api/idor/vulnerable/mass-assignment/...`
- `POST /api/idor/secure/mass-assignment/...`

### `pages/modules/CSRFLab.jsx`

- `GET /api/csrf/token`
- `POST /api/csrf/transfer/vulnerable`
- `POST /api/csrf/transfer/secure`

### `pages/modules/ReconLab.jsx`

- `GET /api/recon/error/verbose`
- `GET /api/recon/error/secure`
- `POST /api/recon/enumerate/vulnerable`
- `POST /api/recon/enumerate/secure`
- `GET /api/recon/headers/vulnerable`
- `GET /api/recon/headers/secure`
- `GET /api/recon/fingerprint`
- Scanner/honeypot probes via `/api/recon/*`

## Frontend Documentation Notes

- Module UI behavior is intentionally explicit to show vulnerable vs secure outcomes.
- API result payloads are rendered directly in several pages to support learning.
- Keep endpoint paths in sync with backend docs when changes are made.

