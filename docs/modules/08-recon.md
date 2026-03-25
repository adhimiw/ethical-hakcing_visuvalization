# Module 08: Reconnaissance And Information Disclosure

## Scope

Module 8 demonstrates reconnaissance phase behavior and secure anti-enumeration patterns.

## Backend File

- `backend/routes/modules/recon.js`

## Frontend File

- `frontend/src/pages/modules/ReconLab.jsx`

## API Endpoints

- `GET /api/recon/error/verbose`
- `GET /api/recon/error/secure`
- `POST /api/recon/enumerate/vulnerable`
- `POST /api/recon/enumerate/secure`
- `GET /api/recon/headers/vulnerable`
- `GET /api/recon/headers/secure`
- Honeypot routes from code list:
  - `/api/recon/admin`
  - `/api/recon/wp-admin`
  - `/api/recon/phpmyadmin`
  - `/api/recon/.env`
  - `/api/recon/config.php`
  - `/api/recon/backup.zip`
- `GET /api/recon/fingerprint`

## Vulnerable Path Details

- Verbose error path returns stack and sensitive config-like data.
- Vulnerable enumeration returns different messages based on account existence.
- Vulnerable headers reveal implementation version clues.

## Secure Path Details

- Generic error payload with generated error ID.
- Constant-time style response padding for enumeration reduction.
- Uniform user-facing response for unknown vs known email.
- Genericized server headers.
- Honeypot route instrumentation for scanner detection.

## Logging

- Recon activities logged as `reconnaissance`.
- Honeypot hits are explicitly captured as suspicious behavior.

## Frontend Behavior

`ReconLab.jsx` includes:

- Verbose vs secure error test controls
- Enumeration test input and dual endpoint calls
- Honeypot trigger buttons
- Header disclosure checks
- Fingerprint inspection panel

## Test Checklist

- Trigger verbose error and confirm sensitive detail exposure.
- Trigger secure error and confirm generic output.
- Compare vulnerable and secure enumeration responses.
- Trigger honeypot endpoints and verify events appear in dashboard logs.
- Fetch fingerprint output and inspect captured request metadata.

