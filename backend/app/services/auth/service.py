"""User accounts: registration, sign-in and token resolution."""

from __future__ import annotations

import logging
import re
from functools import lru_cache

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.exceptions import AuthenticationError, ConflictError, ValidationFailedError
from app.db.base import utcnow
from app.models import User
from app.services.auth.passwords import hash_password, verify_password
from app.services.auth.tokens import IssuedToken, issue_token, user_id_from_token

logger = logging.getLogger("sentinel.auth")

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
MIN_PASSWORD = 8
MAX_PASSWORD = 128
BAD_CREDENTIALS = "Incorrect email or password."


@lru_cache(maxsize=4)
def _dummy_hash(iterations: int) -> str:
    """Verified against when the email is unknown, so both failures take the same time."""
    return hash_password("sentinel-chain-timing-equaliser", iterations)


def normalise_email(email: str) -> str:
    return (email or "").strip().lower()


def password_problem(password: str) -> str | None:
    """Why ``password`` is not acceptable, or None."""
    if len(password) < MIN_PASSWORD:
        return f"Password must be at least {MIN_PASSWORD} characters."
    if len(password) > MAX_PASSWORD:
        return f"Password must be at most {MAX_PASSWORD} characters."
    if not re.search(r"[A-Za-z]", password) or not re.search(r"\d", password):
        return "Password must contain at least one letter and one number."
    return None


class AuthService:
    def __init__(self, db: Session, settings: Settings):
        self.db = db
        self.settings = settings

    def register(self, full_name: str, email: str, password: str) -> User:
        name = " ".join((full_name or "").split())
        address = normalise_email(email)
        if len(name) < 2:
            raise ValidationFailedError("Enter your full name.", details={"field": "full_name"})
        if len(name) > 120:
            raise ValidationFailedError("Full name must be at most 120 characters.", details={"field": "full_name"})
        if len(address) > 255 or not EMAIL_RE.match(address):
            raise ValidationFailedError("Enter a valid email address.", details={"field": "email"})
        problem = password_problem(password or "")
        if problem:
            raise ValidationFailedError(problem, details={"field": "password"})
        if self.db.scalar(select(User.user_id).where(User.email == address)) is not None:
            raise ConflictError("An account with this email already exists.", details={"field": "email"})
        user = User(full_name=name, email=address, password_hash=hash_password(password, self.settings.auth_password_iterations))
        self.db.add(user)
        try:
            self.db.commit()
        except IntegrityError as exc:  # registered concurrently between the check and the insert
            self.db.rollback()
            raise ConflictError("An account with this email already exists.", details={"field": "email"}) from exc
        self.db.refresh(user)
        logger.info("Registered user id=%s", user.user_id)
        return user

    def authenticate(self, email: str, password: str) -> User:
        user = self.db.scalar(select(User).where(User.email == normalise_email(email)))
        if user is None:
            verify_password(password or "", _dummy_hash(self.settings.auth_password_iterations))
            raise AuthenticationError(BAD_CREDENTIALS, details={"reason": "bad_credentials"})
        if not verify_password(password or "", user.password_hash) or not user.is_active:
            raise AuthenticationError(BAD_CREDENTIALS, details={"reason": "bad_credentials"})
        user.last_login_at = utcnow()
        self.db.commit()
        return user

    def issue(self, user: User) -> IssuedToken:
        return issue_token(user.user_id, self.settings)

    def user_from_token(self, token: str) -> User:
        user = self.db.get(User, user_id_from_token(token, self.settings))
        if user is None or not user.is_active:
            raise AuthenticationError("This account no longer exists. Sign in again.", details={"reason": "unknown_user"})
        return user
