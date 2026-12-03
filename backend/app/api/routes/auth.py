"""Sign-up, sign-in and the signed-in user (dashboard accounts)."""

from __future__ import annotations

from fastapi import APIRouter
from sqlalchemy.orm import Session

from app.api import deps
from app.core.config import Settings
from app.models import User
from app.schemas.auth import AuthConfigOut, LoginRequest, RegisterRequest, TokenOut, UserOut
from app.services.auth import AuthService

router = APIRouter(prefix="/auth", tags=["auth"])


def _token_response(service: AuthService, user: User) -> TokenOut:
    issued = service.issue(user)
    return TokenOut(access_token=issued.token, expires_in=issued.expires_in, expires_at=issued.expires_at, user=UserOut.model_validate(user))


@router.get("/config", response_model=AuthConfigOut, summary="Whether the API needs a signed-in user")
def auth_config(settings: Settings = deps.SettingsDep) -> AuthConfigOut:
    return AuthConfigOut(auth_required=settings.auth_required)


@router.post("/register", response_model=TokenOut, status_code=201, summary="Create an account and sign in")
def register(body: RegisterRequest, db: Session = deps.DbDep, settings: Settings = deps.SettingsDep) -> TokenOut:
    service = AuthService(db, settings)
    return _token_response(service, service.register(body.full_name, body.email, body.password))


@router.post("/login", response_model=TokenOut, summary="Sign in with email and password")
def login(body: LoginRequest, db: Session = deps.DbDep, settings: Settings = deps.SettingsDep) -> TokenOut:
    service = AuthService(db, settings)
    return _token_response(service, service.authenticate(body.email, body.password))


@router.get("/me", response_model=UserOut, summary="The signed-in user")
def me(user: User = deps.CurrentUserDep) -> UserOut:
    return UserOut.model_validate(user)
