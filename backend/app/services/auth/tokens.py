"""Access tokens: JSON Web Tokens signed with HMAC-SHA256 (HS256).

A token carries the user id (``sub``), issue and expiry times and the issuer. It is stateless: the API
checks the signature and expiry, then loads the user, so a deleted or deactivated account stops
working immediately even with a token that has not expired yet.
"""

from __future__ import annotations

import logging
import os
import secrets
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

import jwt

from app.core.config import Settings
from app.core.exceptions import AuthenticationError

logger = logging.getLogger("sentinel.auth")

ALGORITHM = "HS256"
ISSUER = "sentinel-chain"
SECRET_FILE = ".auth-secret"

_secret_lock = threading.Lock()


@dataclass(frozen=True)
class IssuedToken:
    token: str
    expires_at: datetime
    expires_in: int  # seconds


def signing_key(settings: Settings) -> str:
    """AUTH_SECRET_KEY, or a random key generated once and kept in the workspace (mode 0600)."""
    if settings.auth_secret_key:
        return settings.auth_secret_key
    path = settings.workspace_path / SECRET_FILE
    with _secret_lock:
        try:
            key = path.read_text(encoding="utf-8").strip()
            if len(key) >= 32:
                return key
        except FileNotFoundError:
            pass
        key = secrets.token_urlsafe(48)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(key)
        logger.warning("AUTH_SECRET_KEY is not set: generated a signing key in %s", path)
        return key


def issue_token(user_id: int, settings: Settings, *, now: datetime | None = None) -> IssuedToken:
    issued_at = now or datetime.now(timezone.utc)
    ttl = timedelta(minutes=max(1, settings.auth_token_ttl_minutes))
    expires_at = issued_at + ttl
    payload = {"sub": str(user_id), "iss": ISSUER, "iat": issued_at, "exp": expires_at}
    token = jwt.encode(payload, signing_key(settings), algorithm=ALGORITHM)
    return IssuedToken(token=token, expires_at=expires_at, expires_in=int(ttl.total_seconds()))


def user_id_from_token(token: str, settings: Settings) -> int:
    """The user id a valid token was issued for; AuthenticationError for anything else."""
    try:
        payload = jwt.decode(
            token,
            signing_key(settings),
            algorithms=[ALGORITHM],
            issuer=ISSUER,
            options={"require": ["sub", "exp", "iat", "iss"]},
        )
        return int(payload["sub"])
    except jwt.ExpiredSignatureError as exc:
        raise AuthenticationError("Your session has expired. Sign in again.", details={"reason": "expired_token"}) from exc
    except (jwt.InvalidTokenError, ValueError, TypeError) as exc:
        raise AuthenticationError("Invalid access token. Sign in again.", details={"reason": "invalid_token"}) from exc
