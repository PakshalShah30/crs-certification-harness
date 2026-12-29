"""Remembers every run, so progress and new problems are easy to see."""
from __future__ import annotations

import sqlite3
from dataclasses import dataclass, field
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY, target TEXT NOT NULL, started TEXT NOT NULL, engine TEXT NOT NULL,
    contract TEXT NOT NULL, verdict TEXT NOT NULL, passed INTEGER, failed INTEGER, skipped INTEGER, label TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS results (
    run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    check_id TEXT NOT NULL, name TEXT NOT NULL, status TEXT NOT NULL, PRIMARY KEY (run_id, check_id)
);
CREATE INDEX IF NOT EXISTS runs_by_target ON runs (target, id);
"""
BROKEN = ("fail", "error")


@dataclass
class PastRun:
    id: int
    started: str
    engine: str
    contract: str
    verdict: str
    passed: int
    failed: int
    skipped: int
    label: str

    @property
    def pass_rate(self) -> float:
        ran = self.passed + self.failed
        return 100 * self.passed / ran if ran else 0.0


@dataclass
class Changes:
    """What is different since the run before."""

    new: list[str] = field(default_factory=list)
    fixed: list[str] = field(default_factory=list)
    still: list[str] = field(default_factory=list)


class History:
    def __init__(self, path: Path | str):
        if str(path) != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(path)
        self.db.execute("PRAGMA foreign_keys = ON")
        self.db.executescript(SCHEMA)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.db.close()

    def save(self, run, label: str = "") -> int:
        with self.db:
            row = self.db.execute(
                "INSERT INTO runs (target, started, engine, contract, verdict, passed, failed, skipped, label) VALUES (?,?,?,?,?,?,?,?,?)",
                (run.target.name, run.started.isoformat(timespec="seconds"), run.engine, run.contract.version, run.verdict,
                 run.count("pass"), len(run.failures), run.count("skip"), label),
            )  # fmt: skip
            self.db.executemany(
                "INSERT INTO results VALUES (?,?,?,?)", [(row.lastrowid, c.id, c.name, c.status) for c in run.checks]
            )
        return row.lastrowid

    def runs(self, target: str, limit: int = 20) -> list[PastRun]:
        rows = self.db.execute(
            "SELECT id, started, engine, contract, verdict, passed, failed, skipped, label FROM runs WHERE target = ? ORDER BY id DESC LIMIT ?",
            (target, limit),
        )
        return [PastRun(*row) for row in rows][::-1]

    def targets(self) -> list[str]:
        return [row[0] for row in self.db.execute("SELECT DISTINCT target FROM runs ORDER BY target")]

    def changes(self, target: str, run_id: int) -> Changes | None:
        """Compare a run with the one before it, or None if it is the first.

        A check that was skipped or didn't exist last time is not counted as
        new or fixed, because nothing is known about how it would have gone.
        """
        before = self.db.execute("SELECT MAX(id) FROM runs WHERE target = ? AND id < ?", (target, run_id)).fetchone()[0]
        if before is None:
            return None
        found = Changes()
        rows = self.db.execute(
            "SELECT now.name, old.status, now.status FROM results now JOIN results old ON old.check_id = now.check_id AND old.run_id = ? WHERE now.run_id = ? ORDER BY now.rowid",
            (before, run_id),
        )
        for name, old, now in rows:
            if now in BROKEN:
                (found.still if old in BROKEN else found.new if old == "pass" else []).append(name)
            elif now == "pass" and old in BROKEN:
                found.fixed.append(name)
        return found
