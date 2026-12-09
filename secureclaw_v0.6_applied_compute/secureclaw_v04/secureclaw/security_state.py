
"""Persistent agent security state for SecureClaw."""

import sqlite3
import threading

from pathlib import Path
from contextlib import contextmanager


class SecurityState:
    """Persist consecutive denials and agent quarantine."""

    def __init__(self, path: Path, threshold: int = 3):

        if threshold < 1:
            raise ValueError("threshold must be positive")

        self.threshold = threshold

        path.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        self.db = sqlite3.connect(
            path,
            check_same_thread=False,
            timeout=30,
            isolation_level=None,
        )

        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA busy_timeout=30000")

        self.lock = threading.RLock()

        self.db.execute("""
            CREATE TABLE IF NOT EXISTS agent_security (
                agent_id TEXT PRIMARY KEY,
                violation_count INTEGER NOT NULL DEFAULT 0,
                quarantined INTEGER NOT NULL DEFAULT 0,
                updated_at INTEGER NOT NULL,
                CHECK (violation_count >= 0),
                CHECK (quarantined IN (0, 1))
            )
        """)

    @contextmanager
    def transaction(self):

        with self.lock:

            self.db.execute("BEGIN IMMEDIATE")

            try:
                yield

            except BaseException:
                self.db.rollback()
                raise

            else:
                self.db.commit()

    def get_state(self, agent_id: str) -> dict:

        with self.lock:

            row = self.db.execute("""
                SELECT violation_count, quarantined
                FROM agent_security
                WHERE agent_id = ?
            """, (agent_id,)).fetchone()

        if row is None:

            return {
                "agent_id": agent_id,
                "violation_count": 0,
                "quarantined": False,
            }

        return {
            "agent_id": agent_id,
            "violation_count": row[0],
            "quarantined": bool(row[1]),
        }

    def is_quarantined(self, agent_id: str) -> bool:

        return self.get_state(agent_id)["quarantined"]

    def record(self, agent_id: str, allowed: bool) -> bool:
        """Record a backward-compatible authorization decision."""

        if type(allowed) is not bool:
            raise ValueError("allowed must be a boolean")

        return self.record_outcome(
            agent_id,
            "success" if allowed else "security_violation",
        )

    def record_outcome(
        self,
        agent_id: str,
        outcome: str,
    ) -> bool:
        """Record a classified outcome and return quarantine status."""

        if outcome not in (
            "success",
            "security_violation",
            "operational_failure",
        ):
            raise ValueError("unknown security outcome")

        with self.transaction():

            current = self.get_state(agent_id)

            count = current["violation_count"]
            quarantined = current["quarantined"]

            # A quarantined agent cannot clear its own state.
            if quarantined:
                return True

            if outcome == "operational_failure":
                return quarantined

            if outcome == "success":
                count = 0
            else:
                count += 1

            quarantined = count >= self.threshold

            self.db.execute("""
                INSERT INTO agent_security (
                    agent_id,
                    violation_count,
                    quarantined,
                    updated_at
                )
                VALUES (?, ?, ?, unixepoch())

                ON CONFLICT(agent_id) DO UPDATE SET
                    violation_count = excluded.violation_count,
                    quarantined = excluded.quarantined,
                    updated_at = excluded.updated_at
            """, (
                agent_id,
                count,
                int(quarantined),
            ))

            return quarantined

    def close(self):

        with self.lock:
            self.db.close()
