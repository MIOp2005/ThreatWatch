import sqlite3
from pathlib import Path
from datetime import datetime, timezone

DB_PATH = Path(__file__).with_name("threatwatch.db")

def connect():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with connect() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                source_ip TEXT NOT NULL,
                username TEXT,
                event_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                description TEXT NOT NULL,
                raw_log TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'Open',
                created_at TEXT NOT NULL
            )
        """)

def add_event(event):
    with connect() as conn:
        cur = conn.execute("""
            INSERT INTO events
            (timestamp, source_ip, username, event_type, severity,
             description, raw_log, status, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, 'Open', ?)
        """, (
            event["timestamp"], event["source_ip"], event.get("username"),
            event["event_type"], event["severity"], event["description"],
            event["raw_log"], datetime.now(timezone.utc).isoformat()
        ))
        return cur.lastrowid

def list_events(limit=100):
    with connect() as conn:
        rows = conn.execute(
            "SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(row) for row in rows]

def update_status(event_id, status):
    with connect() as conn:
        cur = conn.execute(
            "UPDATE events SET status = ? WHERE id = ?",
            (status, event_id)
        )
        return cur.rowcount > 0

def dashboard_stats():
    with connect() as conn:
        total = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        open_count = conn.execute(
            "SELECT COUNT(*) FROM events WHERE status != 'Resolved'"
        ).fetchone()[0]
        critical = conn.execute(
            "SELECT COUNT(*) FROM events WHERE severity = 'Critical'"
        ).fetchone()[0]
        high = conn.execute(
            "SELECT COUNT(*) FROM events WHERE severity = 'High'"
        ).fetchone()[0]
        severity_rows = conn.execute(
            "SELECT severity, COUNT(*) AS count FROM events GROUP BY severity"
        ).fetchall()
        type_rows = conn.execute(
            "SELECT event_type, COUNT(*) AS count FROM events GROUP BY event_type"
        ).fetchall()
        return {
            "total": total,
            "open": open_count,
            "critical": critical,
            "high": high,
            "severity": {r["severity"]: r["count"] for r in severity_rows},
            "types": {r["event_type"]: r["count"] for r in type_rows}
        }
