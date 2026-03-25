# Module 01: Authentication Defense

## Scope

Module 1 implements layered login protections and account onboarding.

## Backend Files

- `backend/routes/auth.js`
- `backend/routes/captcha.js`
- `backend/middleware/holdButton.js`
- `backend/middleware/rateLimiter.js`
- `backend/utils/otp.js`
- `backend/utils/email.js`
- `backend/models/User.js`

## Frontend Files

- `frontend/src/pages/Login.jsx`
- `frontend/src/pages/Register.jsx`
- `frontend/src/pages/OTPVerify.jsx`
- `frontend/src/pages/VerifyEmail.jsx`

## API Endpoints

### Auth

- `GET /api/auth/hold-token`
- `POST /api/auth/register`
- `GET /api/auth/verify-email`
- `POST /api/auth/login`
- `POST /api/auth/verify-otp`
- `POST /api/auth/resend-otp`

### Captcha

- `GET /api/captcha/generate`
- `POST /api/captcha/verify`

## Implemented Defense Layers

1. Hold button token and minimum hold duration validation
2. SVG captcha challenge with single-use answer token
3. Login request rate limits via Redis
4. Password attempt lockout on the user account
5. OTP stage before final token issuance
6. Email verification required before login completion

## Login Pipeline (Actual Behavior)

1. Frontend fetches hold token and captcha challenge.
2. User completes hold action and captcha verification.
3. Frontend submits login payload with:
   - `email`
   - `password`
   - `holdToken`
   - `holdDurationMs`
   - `captchaPassToken`
4. Backend checks rate limits and hold token middleware.
5. Backend validates captcha pass token against Redis and IP.
6. Backend validates account status, lockout, and password.
7. Backend generates OTP and sends mail (MailHog SMTP).
8. Frontend sends OTP with `otpSessionToken`.
9. Backend verifies OTP and returns access/refresh tokens.

## Key Security Decisions

- Generic auth error messages to reduce user enumeration.
- Deliberate timing noise when unknown email is supplied.
- OTP compare uses timing-safe comparison.
- Redis keys use short TTLs and single-use deletion.

## Attack Logging

Related `attackType` values observed in code:

- `brute_force`
- `rapid_fire_login`
- `captcha_bypass_attempt`
- `hold_bypass_attempt`
- `otp_bypass_attempt`
- `email_enumeration`

## Frontend UX Notes

- `Login.jsx` shows defense status badges and blocks submit until hold + captcha pass.
- `OTPVerify.jsx` includes countdown timer and resend flow.
- `Register.jsx` and `VerifyEmail.jsx` complete email verification lifecycle.

## Test Checklist

- Register user and verify email link.
- Confirm login fails without hold token.
- Confirm login fails with invalid captcha pass token.
- Confirm lockout triggers after repeated bad password attempts.
- Confirm OTP required and OTP replay fails.

