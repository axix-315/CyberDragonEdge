"""
CyberDragon Edge – production-grade auth module.

JWT + bcrypt + RBAC (viewer/admin) + login audit. Uses existing PostgreSQL.
"""
from edge.auth.auth import get_current_user, require_admin
from edge.auth.database import get_db, init_engine
from edge.auth.models import LoginLog, User

__all__ = [
    "get_current_user",
    "require_admin",
    "get_db",
    "init_engine",
    "User",
    "LoginLog",
]
