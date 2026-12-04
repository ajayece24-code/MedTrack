"""TOTP Multi-Factor Authentication (RFC 6238), Fernet secret encryption, and recovery codes."""

import base64
from io import BytesIO
import hashlib
import hmac
import secrets
import time

from cryptography.fernet import Fernet, InvalidToken
import pyotp
import qrcode

from extensions import db
from models import UserRecoveryCode, utcnow
from security import get_role_name, hash_password, verify_password_with_upgrade

RECOVERY_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
RECOVERY_CODE_COUNT = 8


def _build_fernet(app_config):
    """Build a Fernet instance from dedicated MFA_ENCRYPTION_KEY (or domain-separated HKDF-like fallback)."""
    raw_key = (app_config.get("MFA_ENCRYPTION_KEY") or "").strip()
    if raw_key:
        try:
            return Fernet(raw_key.encode("utf-8"))
        except (ValueError, TypeError):
            derived = base64.urlsafe_b64encode(hashlib.sha256(raw_key.encode("utf-8")).digest())
            return Fernet(derived)

    secret_key = (app_config.get("SECRET_KEY") or "").encode("utf-8")
    domain_digest = hmac.new(secret_key, b"medtrack-mfa-fernet-key-v1", hashlib.sha256).digest()
    return Fernet(base64.urlsafe_b64encode(domain_digest))


def encrypt_totp_secret(secret, app_config):
    """Encrypt a Base32 TOTP secret at rest using Fernet."""
    if not secret:
        raise ValueError("TOTP secret must not be empty.")
    return _build_fernet(app_config).encrypt(secret.encode("utf-8")).decode("utf-8")


def decrypt_totp_secret(encrypted_secret, app_config):
    """Decrypt a stored Fernet-encrypted Base32 TOTP secret."""
    if not encrypted_secret:
        return None
    try:
        return _build_fernet(app_config).decrypt(encrypted_secret.encode("utf-8")).decode("utf-8")
    except InvalidToken:
        return None


def generate_totp_secret():
    """Generate a fresh 160-bit Base32 TOTP secret."""
    return pyotp.random_base32()


def build_totp_provisioning_uri(secret, username, issuer_name="MedTrack"):
    """Build an otpauth:// URI compatible with standard authenticator apps."""
    return pyotp.TOTP(secret).provisioning_uri(name=username, issuer_name=issuer_name)


def render_qr_data_uri(provisioning_uri):
    """Render an otpauth:// URI as an inline PNG data URI (CSP img-src data:)."""
    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=6,
        border=2,
    )
    qr.add_data(provisioning_uri)
    qr.make(fit=True)
    img = qr.make_image(fill_color="#0f172a", back_color="#ffffff")
    buf = BytesIO()
    img.save(buf, format="PNG")
    encoded = base64.b64encode(buf.getvalue()).decode("ascii")
    return f"data:image/png;base64,{encoded}"


def normalize_totp_code(raw_code):
    """Strip spaces/hyphens from a 6-digit TOTP input."""
    cleaned = "".join(ch for ch in (raw_code or "") if ch.isdigit())
    return cleaned


def verify_totp_with_replay_protection(secret, raw_code, last_verified_step=None, now_ts=None, valid_window=1):
    """Verify a 6-digit TOTP code within ±valid_window steps and block time-step replay.

    Returns (True, matched_step) if valid and not replayed, else (False, None).
    """
    code = normalize_totp_code(raw_code)
    if len(code) != 6 or not secret:
        return False, None

    totp = pyotp.TOTP(secret)
    ts = int(time.time() if now_ts is None else now_ts)
    interval = totp.interval
    current_step = ts // interval

    for offset in range(-valid_window, valid_window + 1):
        candidate_step = current_step + offset
        if candidate_step < 0:
            continue
        expected_code = totp.at(candidate_step * interval)
        if hmac.compare_digest(expected_code, code):
            if last_verified_step is not None and candidate_step <= last_verified_step:
                return False, None
            return True, candidate_step
    return False, None


def generate_recovery_codes(count=RECOVERY_CODE_COUNT):
    """Generate high-entropy single-use recovery codes formatted as XXXXX-XXXXX."""
    codes = []
    for _ in range(count):
        part1 = "".join(secrets.choice(RECOVERY_ALPHABET) for _ in range(5))
        part2 = "".join(secrets.choice(RECOVERY_ALPHABET) for _ in range(5))
        codes.append(f"{part1}-{part2}")
    return codes


def normalize_recovery_code(raw_code):
    """Normalize user-submitted recovery code (strip whitespace/dashes, uppercase)."""
    return "".join(ch for ch in (raw_code or "").upper() if ch.isalnum())


def replace_user_recovery_codes(user, raw_codes):
    """Invalidate all prior recovery codes for user and store Argon2id hashes of new ones."""
    db.session.execute(db.delete(UserRecoveryCode).where(UserRecoveryCode.user_id == user.id))
    for raw in raw_codes:
        normalized = normalize_recovery_code(raw)
        db.session.add(
            UserRecoveryCode(
                user_id=user.id,
                code_hash=hash_password(normalized),
            )
        )


def consume_recovery_code(user, raw_code):
    """Verify and atomically mark a single-use recovery code as used. Returns bool."""
    normalized = normalize_recovery_code(raw_code)
    if len(normalized) < 8:
        return False

    candidates = db.session.execute(
        db.select(UserRecoveryCode)
        .filter(
            UserRecoveryCode.user_id == user.id,
            UserRecoveryCode.used_at.is_(None),
        )
        .order_by(UserRecoveryCode.id.asc())
    ).scalars().all()

    now = utcnow()
    for row in candidates:
        ok, upgraded = verify_password_with_upgrade(row.code_hash, normalized)
        if ok:
            if upgraded:
                row.code_hash = upgraded
            row.used_at = now
            return True
    return False


def count_unused_recovery_codes(user):
    """Return count of remaining unused recovery codes for a user."""
    if not user or not getattr(user, "id", None):
        return 0
    return int(
        db.session.execute(
            db.select(db.func.count(UserRecoveryCode.id)).filter(
                UserRecoveryCode.user_id == user.id,
                UserRecoveryCode.used_at.is_(None),
            )
        ).scalar_one()
        or 0
    )


def is_mfa_required_for_user(user, app_config):
    """Return True if user's role requires MFA enrollment under active policy."""
    if not user or not getattr(user, "is_authenticated", False):
        return False
    role_name = get_role_name(user)
    required_roles = set(app_config.get("MFA_REQUIRED_ROLES") or ())
    if role_name not in required_roles:
        return False
    return bool(app_config.get("MFA_ENFORCE_FOR_REQUIRED_ROLES") or app_config.get("IS_PRODUCTION"))


def reset_user_mfa_state(user, require_password_change=False):
    """Clear MFA enrollment, replay state, and recovery codes for a user."""
    user.mfa_enabled = False
    user.mfa_secret_encrypted = None
    user.mfa_enrolled_at = None
    user.mfa_last_verified_step = None
    user.mfa_failed_attempts = 0
    user.mfa_locked_until = None
    if require_password_change:
        user.must_change_password = True
    db.session.execute(db.delete(UserRecoveryCode).where(UserRecoveryCode.user_id == user.id))
