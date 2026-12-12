"""Storage repositories.

Default implementation uses SQLite. In-memory and other adapters can be added later
behind the ``Repository`` port without changing core logic.
"""

from __future__ import annotations

import sqlite3
from typing import Any, Generic, TypeVar

from autonomous_soc.core.interfaces import Repository

T = TypeVar("T")


class Repository(Repository, Generic[T]):
    """Base repository for domain aggregates."""

    def add(self, aggregate: T) -> None:  # pragma: no cover - interface
        raise NotImplementedError

    def get(self, aggregate_type: type[T], id: str) -> T | None:  # pragma: no cover - interface
        raise NotImplementedError

    def save(self, aggregate: T) -> None:  # pragma: no cover - interface
        raise NotImplementedError


class SQLiteRepository(Repository[T]):
    """SQLite-backed repository using JSON serialization for aggregates."""

    def __init__(self, db_path: str, table: str = "aggregates") -> None:
        self.db_path = db_path
        self.table = table
        self._conn = sqlite3.connect(db_path)
        self._conn.execute(
            f"CREATE TABLE IF NOT EXISTS {table} (id TEXT PRIMARY KEY, type TEXT, data TEXT)"
        )
        self._conn.commit()

    def add(self, aggregate: T) -> None:
        aid = (
            getattr(aggregate, "alert_id", None)
            or getattr(aggregate, "incident_id", None)
            or str(aggregate)
        )
        self._conn.execute(
            f"INSERT OR REPLACE INTO {self.table} (id, type, data) VALUES (?, ?, ?)",
            (str(aid), type(aggregate).__name__, aggregate.model_dump_json()),
        )
        self._conn.commit()

    def get(self, aggregate_type: type[T], id: str) -> T | None:
        row = self._conn.execute(
            f"SELECT data FROM {self.table} WHERE id = ? AND type = ?",
            (id, aggregate_type.__name__),
        ).fetchone()
        if row is None:
            return None
        return aggregate_type.model_validate_json(row[0])

    def save(self, aggregate: T) -> None:
        self.add(aggregate)

    def close(self) -> None:
        self._conn.close()
