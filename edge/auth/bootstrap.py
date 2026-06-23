"""
One-time bootstrap: create initial admin from env if no users exist.
"""
from __future__ import annotations

import os

from sqlalchemy.orm import Session

from edge.auth.auth import hash_password
import edge.auth.database as _db
from edge.auth.models import User


def ensure_initial_admin() -> None:
    """
    If users table is empty and EDGE_ADMIN_USERNAME + EDGE_ADMIN_PASSWORD are set,
    create one admin user. Safe to call at startup.
    """
    if _db._SessionLocal is None:
        return
    username = (os.environ.get("EDGE_ADMIN_USERNAME") or "").strip()
    password = (os.environ.get("EDGE_ADMIN_PASSWORD") or "").strip()
    if not username or not password or len(password) < 8:
        return
    db: Session = _db._SessionLocal()
    try:
        if db.query(User).first() is not None:
            return
        db.add(
            User(
                username=username,
                password_hash=hash_password(password),
                role="admin",
            )
        )
        db.commit()
    finally:
        db.close()
