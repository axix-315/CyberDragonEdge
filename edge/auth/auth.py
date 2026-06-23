"""
Password hashing (passlib), JWT (python-jose), lockout, and dependencies.
Token from cookie (access_token) or Authorization: Bearer.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Annotated, Optional

from fastapi import Depends, HTTPException, Request, status
from jose import JWTError, jwt
from passlib.context import CryptContext
from sqlalchemy.orm import Session

from edge.auth.config import AuthConfig
from edge.auth.database import get_db
from edge.auth.models import User

# bcrypt via passlib; default rounds sufficient for OT edge
pwd_ctx = CryptContext(schemes=["bcrypt"], deprecated="auto", bcrypt__rounds=12)


def get_auth_config() -> AuthConfig:
    """Dependency: load auth config from env."""
    return AuthConfig.from_env()


def hash_password(plain: str) -> str:
    """One-way hash; never store plaintext."""
    return pwd_ctx.hash(plain)


def verify_password(plain: str, hashed: str) -> bool:
    """Constant-time comparison via passlib."""
    return pwd_ctx.verify(plain, hashed)


def create_access_token(
    config: AuthConfig,
    subject: str,
    expires_delta: Optional[timedelta] = None,
) -> str:
    """Encode JWT with expiry. subject = username or user id string."""
    expire = datetime.now(timezone.utc) + (
        expires_delta or timedelta(minutes=config.access_token_expire_minutes)
    )
    to_encode = {"sub": subject, "exp": expire}
    return jwt.encode(to_encode, config.secret_key, algorithm=config.algorithm)


def decode_token(config: AuthConfig, token: str) -> Optional[str]:
    """Decode and return sub (username) or None if invalid/expired."""
    try:
        payload = jwt.decode(token, config.secret_key, algorithms=[config.algorithm])
        return payload.get("sub")
    except JWTError:
        return None


def get_token_from_request(request: Request, cookie_name: str = "access_token") -> Optional[str]:
    """Token from Authorization: Bearer or from cookie (for server-rendered pages)."""
    auth_header = request.headers.get("Authorization")
    if auth_header and auth_header.lower().startswith("bearer "):
        return auth_header[7:].strip()
    return request.cookies.get(cookie_name)


def get_current_user(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    config: Annotated[AuthConfig, Depends(get_auth_config)],
) -> User:
    """Dependency: validate JWT and return User. Raises 401 if missing/invalid."""
    token = get_token_from_request(request)
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Not authenticated",
            headers={"WWW-Authenticate": "Bearer"},
        )
    username = decode_token(config, token)
    if not username:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token",
            headers={"WWW-Authenticate": "Bearer"},
        )
    user = db.query(User).filter(User.username == username).first()
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found",
            headers={"WWW-Authenticate": "Bearer"},
        )
    if user.is_locked():
        raise HTTPException(
            status_code=status.HTTP_423_LOCKED,
            detail="Account locked due to failed attempts. Try again later.",
        )
    return user


def require_admin(user: Annotated[User, Depends(get_current_user)]) -> User:
    """Dependency: require role admin. Raises 403 if viewer."""
    if user.role != "admin":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Admin required")
    return user
