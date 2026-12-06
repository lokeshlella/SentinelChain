"""User accounts for the dashboard: salted password hashes and signed (HS256) access tokens."""

from app.services.auth.service import AuthService

__all__ = ["AuthService"]
