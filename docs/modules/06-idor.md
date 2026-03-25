# Module 06: IDOR And Broken Access Control

## Scope

Module 6 demonstrates insecure direct object reference and mass-assignment privilege escalation.

## Backend File

- `backend/routes/modules/idor.js`

## Frontend File

- `frontend/src/pages/modules/IDORLab.jsx`

## API Endpoints

- `GET /api/idor/vulnerable/profile/:id`
- `GET /api/idor/secure/profile/:id`
- `GET /api/idor/vulnerable/order/:id`
- `GET /api/idor/secure/order/:id`
- `POST /api/idor/vulnerable/mass-assignment/...`
- `POST /api/idor/secure/mass-assignment/...`

## Data Source Model

This module uses in-memory datasets:

- `FAKE_USERS`
- `FAKE_ORDERS`

This is intentional for deterministic local demonstrations.

## Vulnerable Path Details

- Direct object fetch without ownership checks.
- Sensitive profile data exposed when ID changes.
- Blind object merge allows role escalation (`role: "admin"`).

## Secure Path Details

- Ownership verification before resource return.
- Admin override explicitly handled.
- Whitelist update model for mutable fields.
- Blocks role/balance/ssn updates from request body.

## Logging

- Access-control attacks logged as `idor_access_control`.
- Log payload includes requested object and effective user context.

## Frontend Behavior

`IDORLab.jsx` includes:

- Selector for authenticated user context (`userId` query)
- Selector for target object ID
- Parallel vulnerable vs secure calls for profile and order
- Mass-assignment test buttons for vulnerable and secure paths

## Test Checklist

- Access profile as different `userId` through vulnerable path.
- Confirm secure path returns block response for non-owner.
- Attempt order access as non-owner and verify secure block.
- Submit role escalation payload and confirm secure rejection.

