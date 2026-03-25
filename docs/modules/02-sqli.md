# Module 02: SQL Injection

## Scope

Module 2 demonstrates SQL injection by exposing vulnerable and secure query paths side by side.

## Backend File

- `backend/routes/modules/sqli.js`

## Frontend File

- `frontend/src/pages/modules/SQLiLab.jsx`

## API Endpoints

- `GET /api/sqli/seed`
- `POST /api/sqli/vulnerable`
- `GET /api/sqli/vulnerable-search`
- `POST /api/sqli/secure`
- `GET /api/sqli/secure-search`

## Data Layer

- Uses `better-sqlite3` in-memory DB (`:memory:`).
- Seeds `users` and `products` tables at module load.

## Vulnerable Path Details

- `POST /vulnerable` builds SQL with string interpolation.
- `GET /vulnerable-search` builds `LIKE` query with raw query param.
- Inputs can alter SQL semantics (`OR`, `UNION`, comments, etc.).

## Secure Path Details

- `POST /secure`:
  - Joi validation (`username` alphanumeric)
  - injection pattern detection
  - parameterized query (`?` placeholders)
- `GET /secure-search`:
  - input length/type checks
  - injection pattern check
  - parameterized `LIKE` query

## Attack Detection And Logging

- SQLi pattern detector includes regex checks for:
  - boolean bypass
  - `UNION SELECT`
  - comments
  - destructive statements
- Attempts logged to `AttackLog` as `sql_injection`.

## Frontend Behavior

`SQLiLab.jsx` provides:

- Quick payload buttons
- Dual fire actions:
  - vulnerable login query
  - secure login query
- Dual search actions:
  - vulnerable search
  - secure search
- Response display includes raw SQL query when returned by API

## Example Payloads Used In UI

- `' OR '1'='1`
- `admin'--`
- `' UNION SELECT username,password,role,secret,id FROM users--`
- `x'; DROP TABLE users;--`

## Test Checklist

- Confirm vulnerable route returns unexpected records for bypass payloads.
- Confirm secure route rejects payloads with `blocked` behavior.
- Confirm vulnerable search leaks hidden or unintended data with union payload.
- Confirm secure search blocks suspicious input.

