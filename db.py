"""Database extension re-exports for MedTrack (SQLAlchemy ORM)."""

from extensions import db, migrate

__all__ = ["db", "migrate"]
