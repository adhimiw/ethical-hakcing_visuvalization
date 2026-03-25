# Module 04: JWT Security

## Scope

Module 4 demonstrates common JWT failures and corresponding defensive controls.

## Backend File

- `backend/routes/modules/jwt.js`

## Frontend File

- `frontend/src/pages/modules/JWTLab.jsx`

## API Endpoints

- `POST /api/jwt/issue`
- `POST /api/jwt/refresh`
- `POST /api/jwt/revoke`
- `POST /api/jwt/attack/alg-none`
- `POST /api/jwt/attack/weak-secret`
- `GET /api/jwt/verify`

## Implemented Controls

- Explicit algorithm allowlist (`HS256`) on verify.
- Access and refresh token separation.
- Refresh token rotation.
- Redis revoke-list by `jti`.
- Token-type checks to reduce token confusion.

## Vulnerability Demonstrations

- `attack/alg-none`: tests unsigned token acceptance.
- `attack/weak-secret`: demonstrates dictionary cracking impact.
- Refresh replay: old refresh token should fail after rotation.

## Logging

JWT-related attack types written to `AttackLog`:

- `jwt_alg_none_attack`
- `jwt_replay_attack`
- `jwt_token_confusion`

## Frontend Behavior

`JWTLab.jsx` performs:

1. Token issuance (`/issue`)
2. Crafted `alg:none` token test
3. Weak-secret simulation test
4. Refresh rotation + replay attempt sequence

Result UI marks blocked vs bypass behavior.

## Test Checklist

- Confirm `/attack/alg-none` returns blocked behavior.
- Confirm weak-secret simulation shows crack path and mitigation note.
- Confirm replaying old refresh token after rotation returns failure.
- Confirm `/verify` rejects malformed or expired bearer token.

