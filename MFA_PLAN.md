# Optional Multi-Factor Authentication (MFA) Implementation Plan for MedTrack

## 1. Recommended Mechanism
Implement **TOTP (RFC 6238)** using `pyotp` with encrypted TOTP secrets and hashed single-use recovery codes (with optional WebAuthn/passkeys in a later iteration).

## 2. Database Schema Additions (via Alembic Migration)
Add columns to `users` and a `user_recovery_codes` table:
- `users.mfa_enabled` (`Boolean`, default `false`, not null)
- `users.mfa_secret_encrypted` (`Text`, nullable — encrypted at rest using Fernet key derived from a dedicated `MFA_ENCRYPTION_KEY` environment variable, never `SECRET_KEY` alone)
- `users.mfa_enrolled_at` (`DateTime(timezone=True)`, nullable)
- `user_recovery_codes` (`id`, `user_id` FK -> `users.id` ON DELETE CASCADE, `code_hash` Argon2id/SHA-256, `used_at`, `created_at`)

## 3. Enrollment Flow (`/account/mfa/setup`)
1. Require active authenticated session + re-entry of current password (`sudo` mode).
2. Generate `pyotp.random_base32()` secret and store temporarily in server-side signed session until verified.
3. Render `otpauth://totp/MedTrack:<username>` QR code in the UI (never persist `mfa_enabled=True` until a valid 6-digit code is confirmed).
4. On valid TOTP verification, encrypt and save `mfa_secret_encrypted`, generate 8 single-use recovery codes (display once, store only hashes), set `mfa_enabled=True`, and write `MFA_ENROLLED` to `audit_logs`.

## 4. Login Step-Up Flow (`/login` -> `/login/mfa`)
1. After verifying username + Argon2id password in `/login`, if `user.mfa_enabled` is `True`:
   - Do **not** call `login_user(user)` yet.
   - Store `session["pending_mfa_user_id"] = user.id` and `session["pending_mfa_expires"]` (5-minute TTL), plus `remember` preference.
   - Redirect to `/login/mfa`.
2. On `/login/mfa` (rate-limited with `Flask-Limiter`):
   - Verify 6-digit TOTP (`valid_window=1`) or a single-use recovery code.
   - On success: clear pending keys, rotate session, call `login_user(user)`, and log `MFA_VERIFIED` in `audit_logs`.
   - On failure: increment failure counter, apply rate limiting/lockout, and log `MFA_FAILED`.

## 5. Role-Based Policy & Admin Recovery
- Require MFA by policy for `Super Admin` and `Hospital Admin` accounts (`MFA_REQUIRED_ROLES`).
- Provide an admin-only MFA reset action (`Super Admin` or scoped `Hospital Admin`) that disables MFA, invalidates recovery codes, sets `must_change_password=True` if appropriate, and logs `MFA_RESET_BY_ADMIN` in `audit_logs`.
