"""Application, PostgreSQL, and security configuration for MedTrack."""

from datetime import timedelta
import os
from pathlib import Path
import secrets


def _load_dotenv():
    """Load key=value pairs from a local .env file if present (without overriding env)."""
    env_path = Path(__file__).resolve().parent / ".env"
    if not env_path.is_file():
        return
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


_load_dotenv()


def _env_bool(name, default=False):
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def normalize_database_url(raw_url):
    """Normalize PostgreSQL URL schemes for SQLAlchemy."""
    if not raw_url:
        return None
    cleaned = raw_url.strip()
    if cleaned.startswith("postgres://"):
        return "postgresql://" + cleaned[len("postgres://") :]
    return cleaned


def build_engine_options(database_uri):
    """Build SQLAlchemy engine options tailored to the configured database backend."""
    options = {"pool_pre_ping": True}
    if database_uri and database_uri.startswith("postgresql"):
        options.update(
            {
                "pool_size": int(os.environ.get("DB_POOL_SIZE", 5)),
                "max_overflow": int(os.environ.get("DB_MAX_OVERFLOW", 10)),
                "pool_timeout": int(os.environ.get("DB_POOL_TIMEOUT", 30)),
                "pool_recycle": int(os.environ.get("DB_POOL_RECYCLE", 1800)),
            }
        )
        sslmode = (os.environ.get("DB_SSLMODE") or "").strip()
        if sslmode:
            options["connect_args"] = {"sslmode": sslmode}
    return options


PLACEHOLDER_SECRETS = {
    "",
    "<replace-with-secure-random-secret>",
    "change-me",
    "dev",
    "secret",
}


class Config:
    """Default production-oriented application configuration."""

    _RAW_SECRET_KEY = (os.environ.get("SECRET_KEY") or "").strip()
    SECRET_KEY_EXPLICIT = bool(_RAW_SECRET_KEY) and _RAW_SECRET_KEY not in PLACEHOLDER_SECRETS
    SECRET_KEY = _RAW_SECRET_KEY if SECRET_KEY_EXPLICIT else secrets.token_hex(32)

    SQLALCHEMY_DATABASE_URI = normalize_database_url(os.environ.get("DATABASE_URL"))
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SQLALCHEMY_ENGINE_OPTIONS = build_engine_options(SQLALCHEMY_DATABASE_URI)

    # Environment, Deployment Separation & Proxy Settings
    IS_PRODUCTION = (
        os.environ.get("FLASK_ENV", "").strip().lower() == "production"
        or os.environ.get("MEDTRACK_ENV", "").strip().lower() == "production"
    )
    APP_DEPLOYMENT_MODE = (
        os.environ.get("APP_DEPLOYMENT_MODE") or ("production" if IS_PRODUCTION else "development")
    ).strip().lower()
    DEMO_MODE = _env_bool("DEMO_MODE", default=(APP_DEPLOYMENT_MODE == "demo"))
    TRUST_PROXY_HEADERS = _env_bool("TRUST_PROXY_HEADERS", default=IS_PRODUCTION)
    WEB_CONCURRENCY = int(os.environ.get("WEB_CONCURRENCY", os.environ.get("GUNICORN_WORKERS", 1)))

    # Persistent Upload Storage (survives container/PaaS redeployments when mounted on a persistent disk)
    PERSISTENT_STORAGE_DIR = (os.environ.get("PERSISTENT_STORAGE_DIR") or "").strip() or None
    PUBLIC_UPLOAD_ROOT = (
        (os.environ.get("PUBLIC_UPLOAD_ROOT") or "").strip()
        or (os.path.join(PERSISTENT_STORAGE_DIR, "public_uploads") if PERSISTENT_STORAGE_DIR else None)
    )
    PRIVATE_UPLOAD_ROOT = (
        (os.environ.get("PRIVATE_UPLOAD_ROOT") or "").strip()
        or (os.path.join(PERSISTENT_STORAGE_DIR, "private_uploads") if PERSISTENT_STORAGE_DIR else None)
    )

    # Session & Cookie Security
    PERMANENT_SESSION_LIFETIME = timedelta(hours=int(os.environ.get("SESSION_LIFETIME_HOURS", 8)))
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = _env_bool("SESSION_COOKIE_SECURE", default=IS_PRODUCTION)
    REMEMBER_COOKIE_DURATION = timedelta(days=7)
    REMEMBER_COOKIE_HTTPONLY = True
    REMEMBER_COOKIE_SAMESITE = "Lax"
    REMEMBER_COOKIE_SECURE = _env_bool("SESSION_COOKIE_SECURE", default=IS_PRODUCTION)
    HSTS_SECONDS = int(os.environ.get("HSTS_SECONDS", 31536000))

    # Request & Upload Limits
    MAX_CONTENT_LENGTH = int(os.environ.get("MAX_CONTENT_LENGTH_MB", 16)) * 1024 * 1024

    # CSRF & Rate Limiting
    WTF_CSRF_ENABLED = True
    RATELIMIT_ENABLED = _env_bool("RATELIMIT_ENABLED", default=True)
    RATELIMIT_STORAGE_URI = os.environ.get("RATELIMIT_STORAGE_URI", "memory://")
    RATELIMIT_HEADERS_ENABLED = True
    ALLOW_INMEMORY_RATELIMIT = _env_bool("ALLOW_INMEMORY_RATELIMIT", default=False)
    REQUIRE_DISTRIBUTED_RATELIMIT = _env_bool(
        "REQUIRE_DISTRIBUTED_RATELIMIT",
        default=(IS_PRODUCTION and WEB_CONCURRENCY > 1),
    )
    LOGIN_RATE_LIMIT = os.environ.get("LOGIN_RATE_LIMIT", "5 per minute")
    CONTACT_RATE_LIMIT = os.environ.get("CONTACT_RATE_LIMIT", "20 per minute")

    # Account & Password Policies
    ACCOUNT_LOCKOUT_THRESHOLD = int(os.environ.get("ACCOUNT_LOCKOUT_THRESHOLD", 5))
    ACCOUNT_LOCKOUT_MINUTES = int(os.environ.get("ACCOUNT_LOCKOUT_MINUTES", 15))
    PASSWORD_RESET_EXPIRY_MINUTES = int(os.environ.get("PASSWORD_RESET_EXPIRY_MINUTES", 30))

    # Multi-Factor Authentication (TOTP RFC 6238)
    _RAW_MFA_KEY = (os.environ.get("MFA_ENCRYPTION_KEY") or "").strip()
    MFA_ENCRYPTION_KEY = _RAW_MFA_KEY if _RAW_MFA_KEY and _RAW_MFA_KEY not in PLACEHOLDER_SECRETS else ""
    MFA_ISSUER_NAME = os.environ.get("MFA_ISSUER_NAME", "MedTrack").strip() or "MedTrack"
    _RAW_MFA_ROLES = (os.environ.get("MFA_REQUIRED_ROLES") or "Super Admin,Hospital Admin").strip()
    MFA_REQUIRED_ROLES = tuple(r.strip() for r in _RAW_MFA_ROLES.split(",") if r.strip())
    MFA_ENFORCE_FOR_REQUIRED_ROLES = _env_bool("MFA_ENFORCE_FOR_REQUIRED_ROLES", default=IS_PRODUCTION)
    MFA_RATE_LIMIT = os.environ.get("MFA_RATE_LIMIT", "5 per minute")
    MFA_PENDING_TTL_SECONDS = int(os.environ.get("MFA_PENDING_TTL_SECONDS", 300))

    # Logging
    LOG_LEVEL = os.environ.get("LOG_LEVEL", "INFO").strip().upper()
    LOG_FILE = (
        os.environ.get("LOG_FILE", "").strip()
        or (os.path.join(PERSISTENT_STORAGE_DIR, "logs", "medtrack.log") if PERSISTENT_STORAGE_DIR else "")
    )

    ITEMS_PER_PAGE = int(os.environ.get("ITEMS_PER_PAGE", 15))
