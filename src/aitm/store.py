"""Optional persistence of analyses in SQLite (standard library only).

Enabled by ``AITM_DB_PATH``. One writer process at a time: run a single replica when it is on, or keep
the service stateless (the default) and store reports in your repos. Schema changes are applied
automatically at startup through numbered migrations, tracked with ``PRAGMA user_version``.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

from aitm.models import ThreatReport

MIGRATIONS: list[str] = [
    # 1: initial schema
    """
    CREATE TABLE analyses (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        created_at TEXT NOT NULL,
        created_by TEXT NOT NULL,
        model_json TEXT NOT NULL,
        report_json TEXT NOT NULL,
        total INTEGER NOT NULL,
        open INTEGER NOT NULL,
        critical INTEGER NOT NULL,
        risk_score INTEGER NOT NULL
    );
    CREATE INDEX analyses_created_at ON analyses(created_at);
    """,
]
SCHEMA_VERSION = len(MIGRATIONS)


class StoreError(RuntimeError):
    pass


def _now() -> datetime:
    return datetime.now(UTC)


class Store:
    def __init__(self, path: str | Path, retention_days: int = 0) -> None:
        self.path = Path(path)
        self.retention_days = retention_days
        self._lock = threading.Lock()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA foreign_keys=ON")
        self._db.execute("PRAGMA busy_timeout=5000")
        self.migrate()
        self.purge()

    # ------------------------------------------------------------------ schema
    def version(self) -> int:
        return int(self._db.execute("PRAGMA user_version").fetchone()[0])

    def migrate(self) -> int:
        with self._lock:
            current = self.version()
            if current > SCHEMA_VERSION:
                raise StoreError(
                    f"database schema v{current} is newer than this app (v{SCHEMA_VERSION}); upgrade the app"
                )
            for i in range(current, SCHEMA_VERSION):
                self._db.executescript(f"BEGIN; {MIGRATIONS[i]} PRAGMA user_version={i + 1}; COMMIT;")
            return SCHEMA_VERSION - current

    def ping(self) -> bool:
        try:
            with self._lock:
                self._db.execute("SELECT 1").fetchone()
            return True
        except sqlite3.Error:
            return False

    # ------------------------------------------------------------------ data
    def save(self, name: str, model: dict, report: ThreatReport, created_by: str) -> dict:
        rid = uuid.uuid4().hex[:16]
        s = report.summary
        row = (
            rid,
            name[:200],
            _now().isoformat(timespec="seconds"),
            created_by[:128],
            json.dumps(model, separators=(",", ":")),
            report.model_dump_json(),
            s.total,
            s.open,
            int(s.by_severity.get("critical", 0)),
            s.risk_score,
        )
        with self._lock:
            self._db.execute("INSERT INTO analyses VALUES (?,?,?,?,?,?,?,?,?,?)", row)
        self.purge()
        return self.get(rid, with_report=False) or {}

    def list(self, limit: int = 50, offset: int = 0, q: str = "") -> list[dict]:
        sql = "SELECT id,name,created_at,created_by,total,open,critical,risk_score FROM analyses"
        args: list = []
        if q:
            sql += " WHERE name LIKE ? ESCAPE '\\'"
            args.append("%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%")
        sql += " ORDER BY created_at DESC, id LIMIT ? OFFSET ?"
        args += [max(1, min(limit, 500)), max(0, offset)]
        with self._lock:
            return [dict(r) for r in self._db.execute(sql, args).fetchall()]

    def get(self, rid: str, with_report: bool = True) -> dict | None:
        with self._lock:
            r = self._db.execute("SELECT * FROM analyses WHERE id=?", (rid,)).fetchone()
        if r is None:
            return None
        d = dict(r)
        model, report = d.pop("model_json"), d.pop("report_json")
        if with_report:
            d["model"] = json.loads(model)
            d["report"] = json.loads(report)
        return d

    def report(self, rid: str) -> ThreatReport | None:
        with self._lock:
            r = self._db.execute("SELECT report_json FROM analyses WHERE id=?", (rid,)).fetchone()
        return ThreatReport.model_validate_json(r[0]) if r else None

    def delete(self, rid: str) -> bool:
        with self._lock:
            return self._db.execute("DELETE FROM analyses WHERE id=?", (rid,)).rowcount > 0

    def count(self) -> int:
        with self._lock:
            return int(self._db.execute("SELECT COUNT(*) FROM analyses").fetchone()[0])

    def purge(self) -> int:
        if self.retention_days <= 0:
            return 0
        cutoff = (_now() - timedelta(days=self.retention_days)).isoformat(timespec="seconds")
        with self._lock:
            return self._db.execute("DELETE FROM analyses WHERE created_at < ?", (cutoff,)).rowcount

    # ------------------------------------------------------------------ backup
    def backup(self, dest: str | Path) -> Path:
        """Online, consistent copy of the database (safe while the app is running)."""
        dest = Path(dest)
        if dest.exists():
            raise StoreError(f"{dest} already exists")
        dest.parent.mkdir(parents=True, exist_ok=True)
        target = sqlite3.connect(dest)
        try:
            with self._lock:
                self._db.backup(target)
        finally:
            target.close()
        return dest

    def close(self) -> None:
        self._db.close()


def restore(src: str | Path, dest: str | Path) -> Path:
    """Copy a backup into place. Stop the app first; this replaces the database file."""
    src, dest = Path(src), Path(dest)
    check = sqlite3.connect(f"file:{src}?mode=ro", uri=True)
    try:
        if check.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            raise StoreError(f"{src} failed the integrity check")
        version = int(check.execute("PRAGMA user_version").fetchone()[0])
        if version > SCHEMA_VERSION:
            raise StoreError(f"{src} has schema v{version}, newer than this app (v{SCHEMA_VERSION})")
        dest.parent.mkdir(parents=True, exist_ok=True)
        for suffix in ("-wal", "-shm"):
            Path(str(dest) + suffix).unlink(missing_ok=True)
        out = sqlite3.connect(dest)
        try:
            check.backup(out)
        finally:
            out.close()
    finally:
        check.close()
    return dest
