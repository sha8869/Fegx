"""
Simple SQLite persistence for scanned emails.
"""

import json
import sqlite3
from pathlib import Path
from typing import Any, Dict, List, Optional

from backend.config import DB_PATH


def get_connection(db_path: Optional[Path] = None) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path or DB_PATH))
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path: Optional[Path] = None) -> None:
    conn = get_connection(db_path)
    cur = conn.cursor()
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS scans (
            id TEXT PRIMARY KEY,
            created_at TEXT NOT NULL,
            sha256_raw TEXT NOT NULL,
            sender_masked TEXT,
            subject_masked TEXT,
            verdict TEXT NOT NULL,
            risk_score REAL NOT NULL,
            s_c REAL NOT NULL,
            s_h REAL NOT NULL,
            s_g REAL NOT NULL,
            origin_confidence REAL NOT NULL,
            origin_country TEXT,
            latency_ms REAL NOT NULL,
            result_json TEXT NOT NULL
        )
        """
    )
    conn.commit()
    conn.close()


def save_scan(record: Dict[str, Any], db_path: Optional[Path] = None) -> None:
    conn = get_connection(db_path)
    cur = conn.cursor()
    cur.execute(
        """
        INSERT OR REPLACE INTO scans (
            id, created_at, sha256_raw, sender_masked, subject_masked,
            verdict, risk_score, s_c, s_h, s_g, origin_confidence,
            origin_country, latency_ms, result_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            record["id"],
            record["created_at"],
            record["sha256_raw"],
            record["sender_masked"],
            record["subject_masked"],
            record["verdict"],
            record["risk_score"],
            record["s_c"],
            record["s_h"],
            record["s_g"],
            record["origin_confidence"],
            record["origin_country"],
            record["latency_ms"],
            json.dumps(record["result"]),
        ),
    )
    conn.commit()
    conn.close()


def list_scans(limit: int = 50, db_path: Optional[Path] = None) -> List[Dict[str, Any]]:
    conn = get_connection(db_path)
    cur = conn.cursor()
    cur.execute(
        """
        SELECT id, created_at, sha256_raw, sender_masked, subject_masked,
               verdict, risk_score, s_c, s_h, s_g, origin_confidence,
               origin_country, latency_ms
        FROM scans ORDER BY created_at DESC LIMIT ?
        """,
        (limit,),
    )
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return rows


def get_scan(scan_id: str, db_path: Optional[Path] = None) -> Optional[Dict[str, Any]]:
    conn = get_connection(db_path)
    cur = conn.cursor()
    cur.execute("SELECT * FROM scans WHERE id = ?", (scan_id,))
    row = cur.fetchone()
    conn.close()
    if not row:
        return None
    d = dict(row)
    d["result"] = json.loads(d["result_json"])
    return d
