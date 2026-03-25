# Module 07: CSRF

## Scope

Module 7 demonstrates cross-site request forgery and secure request validation.

## Backend File

- `backend/routes/modules/csrf.js`

## Frontend File

- `frontend/src/pages/modules/CSRFLab.jsx`

## API Endpoints

- `GET /api/csrf/token`
- `POST /api/csrf/transfer/vulnerable`
- `POST /api/csrf/transfer/secure`
- `GET /api/csrf/explain`

## Vulnerable Path Details

- `/transfer/vulnerable` processes state-changing request without CSRF checks.
- Attack simulation uses foreign `Origin` header to show forged context risk.

## Secure Path Details

`/transfer/secure` enforces:

1. Origin allowlist validation
2. Presence of `X-CSRF-Token`
3. Presence of `X-Session-ID`
4. Redis token match (`csrf:<sessionId>`)
5. Token rotation after successful use

## Logging

- CSRF attempts logged as `csrf_attack`.
- Logs include origin/referer context and request body.

## Frontend Behavior

`CSRFLab.jsx` provides scenario testing:

- Evil origin to vulnerable endpoint
- Evil origin to secure endpoint
- Legit origin without token
- Legit origin with valid token

The page can fetch and display CSRF token/session pair from `GET /api/csrf/token`.

## Test Checklist

- Send request with malicious origin to vulnerable transfer and observe execution.
- Send same request to secure transfer and confirm block.
- Send legit origin without token and confirm block.
- Fetch token/session and perform legit secure transfer successfully.

