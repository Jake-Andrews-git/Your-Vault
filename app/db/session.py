from __future__ import annotations

from typing import Generator

from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.config import get_settings


def _build_engine():
    settings = get_settings()
    database_url = settings.database_url
    connect_args = {}
    poolclass = None

    if database_url.startswith("sqlite"):
        connect_args = {"check_same_thread": False}
        if ":memory:" in database_url:
            poolclass = StaticPool

    engine_kwargs = {
        "pool_pre_ping": True,
        "connect_args": connect_args,
    }
    if poolclass is not None:
        engine_kwargs["poolclass"] = poolclass

    return create_engine(database_url, **engine_kwargs)


engine = _build_engine()
SessionLocal = sessionmaker(bind=engine, autocommit=False, autoflush=False, class_=Session)


def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
