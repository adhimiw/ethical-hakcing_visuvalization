# AuthGuard Docs

This folder contains module-level technical documentation generated from the current codebase.

## Contents

- `backend_modules_reference.md`
  - Full backend module map (core routes, module routes, middleware, models, data stores).
- `frontend_modules_reference.md`
  - Full frontend module map (pages, module UIs, route wiring, API usage).
- `modules/01-authentication.md`
- `modules/02-sqli.md`
- `modules/03-xss.md`
- `modules/04-jwt.md`
- `modules/05-file-upload.md`
- `modules/06-idor.md`
- `modules/07-csrf.md`
- `modules/08-recon.md`
- `project_report_package/`
  - Long-form generated report package (DOCX, PDF, screenshots).

## Source Of Truth

These docs are based on direct reading of:

- `backend/server.js`
- `backend/routes/auth.js`
- `backend/routes/captcha.js`
- `backend/routes/admin.js`
- `backend/routes/modules/*.js`
- `frontend/src/main.jsx`
- `frontend/src/pages/*.jsx`
- `frontend/src/pages/modules/*.jsx`

When implementation changes, update docs in the same PR to keep behavior and docs aligned.

