"""SQLAlchemy 2.0 async-compatible database session management.

In production/Docker Compose (`postgresql+asyncpg`), runs native asyncpg.
For local SQLite test URLs on Windows sandbox where `aiosqlite` worker threads can block
on ProactorEventLoop socket pairs, uses a zero-thread async session wrapper over
SQLAlchemy's synchronous SQLite engine with `PRAGMA foreign_keys=ON`.
"""

from __future__ import annotations

from collections.abc import AsyncGenerator
from typing import Any

from sqlalchemy import create_engine, event
from sqlalchemy.engine import Engine
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import Session, sessionmaker

from cyberrange_api.config import get_settings_sync


class SyncBackedAsyncSession:
    """Thin async adapter wrapping a synchronous SQLAlchemy Session for SQLite test runs."""

    def __init__(self, sync_session: Session) -> None:
        self._sync = sync_session

    def add(self, instance: Any) -> None:
        self._sync.add(instance)

    def add_all(self, instances: Any) -> None:
        self._sync.add_all(instances)

    async def execute(self, statement: Any, *args: Any, **kwargs: Any) -> Any:
        return self._sync.execute(statement, *args, **kwargs)

    async def flush(self) -> None:
        self._sync.flush()

    async def commit(self) -> None:
        self._sync.commit()

    async def rollback(self) -> None:
        self._sync.rollback()

    async def refresh(self, instance: Any) -> None:
        self._sync.refresh(instance)

    async def close(self) -> None:
        self._sync.close()


_sync_engine: Engine | None = None
_sync_session_factory: sessionmaker[Session] | None = None
_async_engine: AsyncEngine | None = None
_async_session_factory: async_sessionmaker[AsyncSession] | None = None
_use_sync_sqlite: bool = True


def _attach_sqlite_fk(engine: Engine) -> None:
    if engine.url.get_backend_name() == "sqlite":

        @event.listens_for(engine, "connect")
        def _set_sqlite_pragma(dbapi_connection: Any, _connection_record: Any) -> None:
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()


def configure_database(database_url: str) -> Engine | AsyncEngine:
    """Configure database engine (uses sync SQLite adapter for sqlite:// or sqlite+aiosqlite://)."""
    global _sync_engine, _sync_session_factory, _async_engine, _async_session_factory, _use_sync_sqlite
    if database_url.startswith("sqlite"):
        _use_sync_sqlite = True
        sync_url = database_url.replace("sqlite+aiosqlite://", "sqlite://")
        _sync_engine = create_engine(
            sync_url, future=True, connect_args={"check_same_thread": False}
        )
        _attach_sqlite_fk(_sync_engine)
        _sync_session_factory = sessionmaker(
            bind=_sync_engine, expire_on_commit=False, autoflush=False
        )
        return _sync_engine
    _use_sync_sqlite = False
    _async_engine = create_async_engine(database_url, future=True)
    _async_session_factory = async_sessionmaker(
        bind=_async_engine, expire_on_commit=False, autoflush=False
    )
    return _async_engine


async def get_db_session() -> Any:
    global _sync_engine, _sync_session_factory, _async_engine, _async_session_factory
    settings = get_settings_sync()
    if _sync_session_factory is None and _async_session_factory is None:
        configure_database(settings.database_url)
    if _use_sync_sqlite and _sync_session_factory is not None:
        sync_sess = _sync_session_factory()
        return SyncBackedAsyncSession(sync_sess)
    assert _async_session_factory is not None
    return _async_session_factory()
