"""
Example protected dashboard route. JWT required via get_current_user.
"""
from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends

from edge.auth.auth import get_current_user
from edge.auth.models import User

router = APIRouter(tags=["dashboard"])


@router.get("/dashboard")
def dashboard_protected(
    current_user: Annotated[User, Depends(get_current_user)],
) -> dict:
    """Example protected route: requires valid JWT (cookie or Bearer)."""
    return {
        "message": "Protected",
        "user": current_user.username,
        "role": current_user.role,
    }
