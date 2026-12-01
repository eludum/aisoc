from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime

from sqlalchemy import create_engine, event, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from .models import KV, Base, utcnow


class Database:
    def __init__(self, url: str) -> None:
        kwargs: dict = {}
        if url.startswith("sqlite"):
            kwargs["connect_args"] = {"check_same_thread": False, "timeout": 30}
            if url in ("sqlite://", "sqlite:///:memory:"):
                kwargs["poolclass"] = StaticPool  # one shared in-memory DB across threads
        self.engine: Engine = create_engine(url, future=True, **kwargs)
        if url.startswith("sqlite"):
            @event.listens_for(self.engine, "connect")
            def _pragmas(dbapi_conn, _):  # pragma: no cover - trivial
                cur = dbapi_conn.cursor()
                cur.execute("PRAGMA journal_mode=WAL")
                cur.execute("PRAGMA foreign_keys=ON")
                cur.close()
        self._sessions = sessionmaker(self.engine, expire_on_commit=False, future=True)

    def create_all(self) -> None:
        Base.metadata.create_all(self.engine)

    @contextmanager
    def session(self) -> Iterator[Session]:
        s = self._sessions()
        try:
            yield s
            s.commit()
        except Exception:
            s.rollback()
            raise
        finally:
            s.close()

    # -- tiny KV helpers -------------------------------------------------------------
    def get_kv(self, key: str) -> str | None:
        with self.session() as s:
            row = s.get(KV, key)
            return row.value if row else None

    def get_kv_time(self, key: str) -> datetime | None:
        v = self.get_kv(key)
        return datetime.fromisoformat(v) if v else None

    def set_kv(self, key: str, value: str) -> None:
        with self.session() as s:
            row = s.get(KV, key)
            if row is None:
                s.add(KV(key=key, value=value))
            else:
                row.value = value
                row.updated_at = utcnow()

    def set_kv_time(self, key: str, when: datetime | None = None) -> None:
        self.set_kv(key, (when or utcnow()).isoformat())

    def kv_items(self, prefix: str) -> dict[str, str]:
        with self.session() as s:
            rows = s.scalars(select(KV).where(KV.key.like(f"{prefix}%"))).all()
            return {r.key: r.value for r in rows}
