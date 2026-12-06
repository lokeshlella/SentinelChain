"""Request / response models of the /api/auth routes."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field


class RegisterRequest(BaseModel):
    # Lengths are checked again by AuthService with readable messages; these only bound the input.
    full_name: str = Field(max_length=500, description="Shown in the dashboard")
    email: str = Field(max_length=500)
    password: str = Field(max_length=500, description="At least 8 characters with a letter and a number")


class LoginRequest(BaseModel):
    email: str = Field(max_length=500)
    password: str = Field(max_length=500)


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    user_id: int
    full_name: str
    email: str
    created_at: datetime
    last_login_at: datetime | None = None


class TokenOut(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int = Field(description="Seconds until the token expires")
    expires_at: datetime
    user: UserOut


class AuthConfigOut(BaseModel):
    auth_required: bool = Field(description="True when the API needs a signed-in user's bearer token")
