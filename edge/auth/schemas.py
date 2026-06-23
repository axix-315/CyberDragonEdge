"""
Pydantic schemas for auth API. No password in responses.
"""
from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field


class UserCreate(BaseModel):
    """Admin creates user. Password sent once and hashed server-side."""

    username: str = Field(..., min_length=1, max_length=64)
    password: str = Field(..., min_length=8)
    role: Literal["viewer", "admin"] = "viewer"


class UserResponse(BaseModel):
    """User in API response; never include password_hash."""

    id: int
    username: str
    role: str
    created_at: datetime

    model_config = {"from_attributes": True}


class LoginRequest(BaseModel):
    """Login form body."""

    username: str = Field(..., min_length=1)
    password: str = Field(..., min_length=1)


class Token(BaseModel):
    """JWT access token returned on successful login."""

    access_token: str
    token_type: str = "bearer"


class LoginLogResponse(BaseModel):
    """Single login log entry for audit listing."""

    id: int
    username_attempted: str
    ip_address: str
    success: bool
    created_at: datetime

    model_config = {"from_attributes": True}
