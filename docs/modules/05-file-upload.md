# Module 05: File Upload Vulnerabilities

## Scope

Module 5 demonstrates unrestricted upload risks and secure validation pipeline design.

## Backend File

- `backend/routes/modules/fileupload.js`

## Frontend File

- `frontend/src/pages/modules/UploadLab.jsx`

## API Endpoints

- `POST /api/upload/vulnerable`
- `POST /api/upload/secure`
- `GET /api/upload/attacks`

## Storage Behavior

- Vulnerable path writes files into `/tmp/authguard-uploads/vulnerable`.
- Secure path writes files into `/tmp/authguard-uploads/secure`.

## Vulnerable Path Details

- Accepts broad upload input.
- Reuses `originalname` in filename callback.
- Can permit risky extensions if not filtered.
- Demonstrates web shell and traversal risk concepts.

## Secure Path Details

`/secure` applies layered checks:

1. MIME allowlist check
2. Extension allowlist check
3. Magic-bytes validation for content authenticity
4. UUID filename rewrite
5. Size limit (`2MB`)
6. Storage outside normal web root pattern

## Logging

- Malicious attempts logged as `malicious_file_upload`.
- Reason field records rejected condition (MIME, extension, magic bytes, etc.).

## Frontend Behavior

`UploadLab.jsx` allows:

- Choosing file for vulnerable upload path
- Choosing same file for secure upload path
- Simulating `evil.php` shell file through generated `File` object
- Rendering block status and returned defense chain

## Test Checklist

- Upload `evil.php` to vulnerable endpoint and observe behavior.
- Upload `evil.php` to secure endpoint and verify rejection.
- Attempt spoofed extension and confirm secure rejection path.
- Verify secure endpoint returns renamed UUID file when accepted.

