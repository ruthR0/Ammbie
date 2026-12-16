"""SQLite storage for scan history."""
from __future__ import annotations

import os
import sqlite3
from datetime import datetime, timezone

DB_PATH = os.environ.get("AMMBIE_DB") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "ammbie.db")


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    with _connect() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                input_type TEXT NOT NULL,
                raw_input TEXT NOT NULL,
                url TEXT,
                host TEXT,
                risk INTEGER,
                level TEXT,
                created_at TEXT NOT NULL
            )
            """
        )


def add_scan(input_type: str, raw_input: str, url: str, host: str, risk: int, level: str) -> dict:
    created_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with _connect() as conn:
        cur = conn.execute(
            "INSERT INTO scans (input_type, raw_input, url, host, risk, level, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (input_type, raw_input, url, host, risk, level, created_at),
        )
        scan_id = cur.lastrowid
    return {
        "id": scan_id,
        "inputType": input_type,
        "rawInput": raw_input,
        "url": url,
        "host": host,
        "risk": risk,
        "level": level,
        "createdAt": created_at,
    }


def list_scans(limit: int = 6) -> list[dict]:
    with _connect() as conn:
        rows = conn.execute(
            "SELECT id, input_type, raw_input, url, host, risk, level, created_at "
            "FROM scans ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [
        {
            "id": row["id"],
            "inputType": row["input_type"],
            "rawInput": row["raw_input"],
            "url": row["url"],
            "host": row["host"],
            "risk": row["risk"],
            "level": row["level"],
            "createdAt": row["created_at"],
        }
        for row in rows
    ]


def clear_scans() -> int:
    with _connect() as conn:
        cur = conn.execute("DELETE FROM scans")
        return cur.rowcount


def get_stats() -> dict:
    with _connect() as conn:
        total = conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
        rows = conn.execute("SELECT level, COUNT(*) AS n FROM scans GROUP BY level").fetchall()
        last = conn.execute("SELECT MAX(created_at) FROM scans").fetchone()[0]
    by_level = {"safe": 0, "warn": 0, "danger": 0}
    for row in rows:
        if row["level"] in by_level:
            by_level[row["level"]] = row["n"]
    return {"totalScans": total, "byLevel": by_level, "lastScanAt": last}
