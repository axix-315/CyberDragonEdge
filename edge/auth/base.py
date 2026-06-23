"""
SQLAlchemy declarative base for auth models. Separate module to avoid circular imports.
"""
from sqlalchemy.orm import declarative_base

Base = declarative_base()
