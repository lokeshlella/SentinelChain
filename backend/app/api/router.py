"""Aggregates all route modules under the API prefix."""

from __future__ import annotations

from fastapi import APIRouter, Depends

from app.api import deps
from app.api.routes import analyses, auth, dashboard, dependencies, findings, health, remediations, repositories, vulnerabilities

# Health, features and the sign-in routes stay open; everything else needs a signed-in user
# while AUTH_REQUIRED is on (deps.require_user).
signed_in = [Depends(deps.require_user)]

api_router = APIRouter()
api_router.include_router(health.router)
api_router.include_router(auth.router)
api_router.include_router(dashboard.router, dependencies=signed_in)
api_router.include_router(repositories.router, dependencies=signed_in)
api_router.include_router(analyses.router, dependencies=signed_in)
api_router.include_router(dependencies.router, dependencies=signed_in)
api_router.include_router(vulnerabilities.router, dependencies=signed_in)
api_router.include_router(findings.router, dependencies=signed_in)
api_router.include_router(remediations.router, dependencies=signed_in)
