"""
Auth configuration from environment. Secure defaults for OT.
"""
from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(slots=True, frozen=True)
class AuthConfig:
    """JWT and hashing config. SECRET_KEY must be set when auth is enabled."""

    secret_key: str
    algorithm: str
    access_token_expire_minutes: int
    lockout_after_failures: int = 5
    lockout_minutes: int = 15

    @classmethod
    def from_env(cls) -> AuthConfig:
        secret = os.environ.get("SECRET_KEY", "").strip()
        if not secret:
            raise ValueError(
                "SECRET_KEY must be set for auth (e.g. 32+ char random string)"
            )
        algo = os.environ.get("JWT_ALGORITHM", "HS256").strip()
        expire_s = os.environ.get("ACCESS_TOKEN_EXPIRE_MINUTES", "30").strip()
        try:
            expire = int(expire_s)
        except ValueError:
            expire = 30
        lockout_n = int(os.environ.get("LOCKOUT_AFTER_FAILURES", "5"))
        lockout_m = int(os.environ.get("LOCKOUT_MINUTES", "15"))
        return cls(
            secret_key=secret,
            algorithm=algo,
            access_token_expire_minutes=max(1, expire),
            lockout_after_failures=max(1, lockout_n),
            lockout_minutes=max(1, lockout_m),
        )
