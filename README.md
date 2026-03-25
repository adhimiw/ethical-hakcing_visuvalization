# AuthGuard Lab

Complete ethical hacking learning lab with vulnerable and secure implementations side by side.

- 8 security modules mapped to OWASP-style attack classes
- Full local stack with Docker Compose
- React frontend + Express backend + MongoDB + Redis + Nginx
- Ollama-based local AI security analysis sidecar
- Automated attacker simulator for reproducible attack runs

## Table Of Contents

1. [What This Project Is](#what-this-project-is)
2. [Architecture Deep Dive](#architecture-deep-dive)
3. [Module Coverage](#module-coverage)
4. [Screenshots](#screenshots)
5. [Generated Project Report And Assets](#generated-project-report-and-assets)
6. [Repository Structure](#repository-structure)
7. [Prerequisites](#prerequisites)
8. [Quick Start](#quick-start)
9. [Attack Simulation Commands](#attack-simulation-commands)
10. [Service Ports](#service-ports)
11. [How Security Data Flows](#how-security-data-flows)
12. [Known Local-Lab Notes](#known-local-lab-notes)

## What This Project Is

AuthGuard Lab is a teaching platform, not just a demo app. Each module intentionally includes:

- A vulnerable endpoint to demonstrate exploit mechanics
- A secure endpoint to demonstrate mitigation
- Attack logging into MongoDB
- Optional AI analysis via local Ollama model

This gives learners a full loop:

1. Attempt attack
2. Observe behavior
3. See what was blocked or bypassed
4. Read mitigation rationale in API response and dashboard

## Architecture Deep Dive

### High-Level System Context

```mermaid
flowchart LR
    U[Browser User] --> N[Nginx :80]
    N --> F[Frontend React Vite :5173]
    N --> B[Backend Express :3001]

    B --> M[(MongoDB :27017)]
    B --> R[(Redis :6379)]
    B --> H[MailHog SMTP/UI :2525/:8026]

    B --> A[Attack Logs Collection]
    A --> O[Ollama Agent FastAPI :5050]
    O --> L[Ollama Model API :11434]
    L --> G[llama3.2:3b]

    S[attacker-sim] --> B
    D[Dashboard UI] --> B
    D --> O
```

### Request/Defense Sequence (Auth Module Example)

```mermaid
sequenceDiagram
    participant UI as Login UI
    participant API as Backend /api/auth
    participant REDIS as Redis
    participant DB as MongoDB
    participant MAIL as MailHog

    UI->>API: GET /hold-token
    API->>REDIS: store hold token + TTL
    API-->>UI: holdToken

    UI->>API: POST /captcha/verify
    API->>REDIS: validate captcha + issue captchaPassToken
    API-->>UI: captchaPassToken

    UI->>API: POST /auth/login (email, pass, holdToken, captchaPassToken)
    API->>REDIS: rate-limit checks
    API->>REDIS: hold-token + captcha-pass validation
    API->>DB: user lookup + password check + lockout state
    API->>REDIS: generate OTP
    API->>MAIL: send OTP email
    API-->>UI: otpSessionToken

    UI->>API: POST /auth/verify-otp
    API->>REDIS: verify OTP
    API->>DB: update last login metadata
    API-->>UI: accessToken + refreshToken
```

### Security Boundaries

- Edge boundary: Nginx request shaping and baseline headers
- API boundary: route-level middleware, validation, and auth logic
- State boundary: Redis for short-lived controls, MongoDB for durable logs/users
- Analysis boundary: Ollama agent enriches logs without owning auth logic
- Simulation boundary: attacker-sim generates controlled offensive traffic

## Module Coverage

| Module | Focus | Typical Vulnerable Pattern | Secure Pattern |
|---|---|---|---|
| M1 Auth | Login hardening | bypass attempts, brute force | hold token, captcha pass token, OTP, lockout, rate limits |
| M2 SQLi | Injection | raw SQL string interpolation | Joi validation + parameterized SQL |
| M3 XSS | Stored/reflected XSS | raw HTML echo/store | pattern checks + output encoding + CSP |
| M4 JWT | Token abuse | alg confusion, replay, weak secret | explicit alg allowlist + refresh rotation + revoke list |
| M5 Upload | Malicious files | unrestricted upload | MIME/extension allowlist + magic bytes + UUID filenames |
| M6 IDOR | Broken access control | object access without ownership checks | object-level authorization |
| M7 CSRF | Cross-site request forgery | missing origin/token checks | origin validation + synchronizer token + rotation |
| M8 Recon | Info disclosure/enumeration | verbose errors and fingerprint leakage | generic errors, uniform responses, honeypots |

## Screenshots

### Login And Auth Flow UI

![Login Page](docs/project_report_package/screenshots/login_page.png)
![Register Page](docs/project_report_package/screenshots/register.png)
![OTP Page](docs/project_report_package/screenshots/otp.png)

### Dashboard And Module Labs

![Dashboard](docs/project_report_package/screenshots/dashboard.png)
![SQLi Lab](docs/project_report_package/screenshots/sqli_lab.png)
![XSS Lab](docs/project_report_package/screenshots/xss_lab.png)
![JWT Lab](docs/project_report_package/screenshots/jwt_lab.png)
![Upload Lab](docs/project_report_package/screenshots/upload_lab.png)
![IDOR Lab](docs/project_report_package/screenshots/idor_lab.png)
![CSRF Lab](docs/project_report_package/screenshots/csrf_lab.png)
![Recon Lab](docs/project_report_package/screenshots/recon_lab.png)

## Generated Project Report And Assets

All generated documentation artifacts are stored in:

- `docs/project_report_package/`

Main files:

- `docs/project_report_package/AuthGuard_Lab_Project_Report_50Page.docx`
- `docs/project_report_package/AuthGuard_Lab_Project_Report_50Page.pdf`
- `docs/project_report_package/README.md`
- `docs/project_report_package/screenshots/*.png`

## Module Documentation In `docs/`

Code-based module reports are available in:

- `docs/README.md`
- `docs/backend_modules_reference.md`
- `docs/frontend_modules_reference.md`
- `docs/modules/01-authentication.md`
- `docs/modules/02-sqli.md`
- `docs/modules/03-xss.md`
- `docs/modules/04-jwt.md`
- `docs/modules/05-file-upload.md`
- `docs/modules/06-idor.md`
- `docs/modules/07-csrf.md`
- `docs/modules/08-recon.md`

## Repository Structure

```text
authguard-lab/
|-- backend/
|   |-- server.js
|   |-- routes/
|   |   |-- auth.js
|   |   |-- captcha.js
|   |   |-- admin.js
|   |   `-- modules/
|   |       |-- sqli.js
|   |       |-- xss.js
|   |       |-- jwt.js
|   |       |-- fileupload.js
|   |       |-- idor.js
|   |       |-- csrf.js
|   |       `-- recon.js
|   |-- middleware/
|   |-- models/
|   |-- utils/
|   `-- config/
|-- frontend/
|   |-- src/main.jsx
|   `-- src/pages/
|       |-- Login.jsx
|       |-- Register.jsx
|       |-- OTPVerify.jsx
|       |-- VerifyEmail.jsx
|       |-- Dashboard.jsx
|       `-- modules/
|-- attacker-sim/simulate.py
|-- ollama-agent/agent.py
|-- nginx/nginx.conf
|-- db/init.js
|-- docker-compose.yml
`-- Makefile
```

## Prerequisites

- Docker Desktop with Compose v2
- Node.js 18+ (for optional local frontend run)
- Python 3.11+ (for attacker-sim and local tooling)
- NVIDIA Container Toolkit (optional, for GPU Ollama acceleration)

## Quick Start

```bash
cd authguard-lab
make up
```

Open:

- Frontend: `http://localhost:5173`
- Dashboard: `http://localhost:5173/dashboard`
- MailHog UI: `http://localhost:8026`
- Backend health: `http://localhost:3001/health`
- Ollama agent: `http://localhost:5050/status`

Stop:

```bash
make down
```

## Attack Simulation Commands

```bash
make attack
make attack-auth
make attack-sqli
make attack-xss
make attack-jwt
make attack-upload
make attack-idor
make attack-csrf
make attack-recon
```

## Service Ports

| Service | Host Port | Notes |
|---|---:|---|
| Frontend (Vite) | 5173 | Main UI |
| Backend (Express) | 3001 | API server |
| MongoDB | 27017 | Users and attack logs |
| Redis | 6379 | OTP, rate limits, csrf, token state |
| MailHog SMTP | 2525 | Host mapped to container SMTP 1025 |
| MailHog UI | 8026 | Email inbox UI |
| Ollama | 11434 | Local model API |
| Ollama Agent | 5050 | Threat analysis sidecar |
| Nginx | 80 | Reverse proxy entrypoint |

## How Security Data Flows

1. Requests hit module endpoints in `backend/routes/*`.
2. Security controls execute in middleware and route validation.
3. Attack events are persisted via `AttackLog` model.
4. Dashboard polls `/api/admin/stats` and `/api/admin/attack-logs`.
5. Ollama agent reads pending logs and enriches them with:
   - explanation
   - OWASP-style technique mapping
   - risk score
   - suggested countermeasure

## Known Local-Lab Notes

- This project is intentionally educational and includes vulnerable routes by design.
- Default compose secrets are development-only; do not reuse them in production.
- Some behaviors are intentionally noisy to demonstrate attack detection paths.
- Run only in controlled local environments you own.
