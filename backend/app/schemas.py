"""Pydantic request and response schemas for WAR ROOM."""

from typing import Optional
from pydantic import BaseModel, Field


class SignupRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=100)
    email: str = Field(..., min_length=3, max_length=255)
    password: str = Field(..., min_length=6, max_length=128)


class LoginRequest(BaseModel):
    email: str = Field(..., min_length=3, max_length=255)
    password: str = Field(..., min_length=1, max_length=128)


class GitHubConnectRequest(BaseModel):
    github_token: str = Field(..., min_length=4)


class GitHubSelectRepoRequest(BaseModel):
    repo_full_name: str = Field(..., min_length=3)
    default_branch: Optional[str] = "main"


class SentryValidateRequest(BaseModel):
    sentry_api_key: str = Field(..., min_length=8)
    sentry_org: Optional[str] = None
    sentry_project: Optional[str] = None


class AppUrlVerifyRequest(BaseModel):
    app_url: str = Field(..., min_length=4)


class SimulateIncidentRequest(BaseModel):
    status_code: int = 500
    error_message: str = "Simulated 500 Internal Server Error during health check"


class ProfileUpdateRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=100)


class PasswordChangeWithOtpRequest(BaseModel):
    otp: str = Field(..., min_length=6, max_length=6)
    new_password: str = Field(..., min_length=6, max_length=128)
