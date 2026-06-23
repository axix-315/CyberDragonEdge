"""
SQLAlchemy models for users and login audit. No plaintext passwords.
"""
from __future__ import annotations

from datetime import datetime, timezone as tz
from typing import Optional

from sqlalchemy import Boolean, Column, DateTime, ForeignKey, Integer, String
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func

from edge.auth.base import Base


class User(Base):
    """Dashboard user. password_hash only; never store plaintext."""

    __tablename__ = "users"

    id = Column(Integer, primary_key=True, autoincrement=True)
    username = Column(String(64), unique=True, nullable=False, index=True)
    password_hash = Column(String(255), nullable=False)
    role = Column(String(32), nullable=False, default="viewer")  # viewer | admin
    failed_attempts = Column(Integer, nullable=False, default=0)
    locked_until = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)

    login_logs = relationship("LoginLog", back_populates="user")

    def is_locked(self, now: Optional[datetime] = None) -> bool:
        if self.locked_until is None:
            return False
        n = now or datetime.now(tz.utc)
        lock_utc = self.locked_until if self.locked_until.tzinfo else self.locked_until.replace(tzinfo=tz.utc)
        return n < lock_utc


class LoginLog(Base):
    """Audit log for each login attempt (IP, success/failure, timestamp)."""

    __tablename__ = "login_logs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True)  # null if username not found
    username_attempted = Column(String(64), nullable=False)
    ip_address = Column(String(45), nullable=False)
    success = Column(Boolean, nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)

    user = relationship("User", back_populates="login_logs")
