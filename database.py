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
                created_at TEXT NOT NULL,
                source TEXT NOT NULL DEFAULT 'Uploaded'
            )
        """)
        columns = {row["name"] for row in conn.execute("PRAGMA table_info(events)")}
        if "source" not in columns:
            conn.execute("ALTER TABLE events ADD COLUMN source TEXT NOT NULL DEFAULT 'Uploaded'")

        # Older versions stored demo records without a source label. Reclassify
        # the built-in sample log indicators so they cannot appear as real uploads.
        conn.execute("""
            UPDATE events SET source = 'Demo'
            WHERE raw_log LIKE '%185.22.10.8%'
               OR raw_log LIKE '%192.0.2.44%'
               OR raw_log LIKE '%198.51.100.23%'
               OR raw_log LIKE '%203.0.113.5%'
               OR raw_log LIKE '%203.0.113.9%'
        """)

def add_event(event, source="Uploaded"):
    with connect() as conn:
        cur = conn.execute("""
            INSERT INTO events
            (timestamp, source_ip, username, event_type, severity,
             description, raw_log, status, created_at, source)
            VALUES (?, ?, ?, ?, ?, ?, ?, 'Open', ?, ?)
        """, (
            event["timestamp"], event["source_ip"], event.get("username"),
            event["event_type"], event["severity"], event["description"],
            event["raw_log"], datetime.now(timezone.utc).isoformat(), source
        ))
        return cur.lastrowid

def list_events(limit=100, source=None):
    with connect() as conn:
        if source in {"Demo", "Uploaded"}:
            rows = conn.execute(
                "SELECT * FROM events WHERE source = ? ORDER BY id DESC LIMIT ?",
                (source, limit)
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(row) for row in rows]

def delete_demo_events():
    with connect() as conn:
        cur = conn.execute("""
            DELETE FROM events
            WHERE source = 'Demo'
               OR raw_log LIKE '%185.22.10.8%'
               OR raw_log LIKE '%192.0.2.44%'
               OR raw_log LIKE '%198.51.100.23%'
               OR raw_log LIKE '%203.0.113.5%'
               OR raw_log LIKE '%203.0.113.9%'
        """)
        return cur.rowcount

def update_status(event_id, status):
    with connect() as conn:
        cur = conn.execute(
            "UPDATE events SET status = ? WHERE id = ?",
            (status, event_id)
        )
        return cur.rowcount > 0

def dashboard_stats(source=None):
    with connect() as conn:
        where = " WHERE source = ?" if source in {"Demo", "Uploaded"} else ""
        params = (source,) if where else ()
        total = conn.execute("SELECT COUNT(*) FROM events" + where, params).fetchone()[0]
        open_count = conn.execute(
            "SELECT COUNT(*) FROM events" + where + (" AND" if where else " WHERE") + " status != 'Resolved'",
            params
        ).fetchone()[0]
        critical = conn.execute(
            "SELECT COUNT(*) FROM events" + where + (" AND" if where else " WHERE") + " severity = 'Critical'",
            params
        ).fetchone()[0]
        high = conn.execute(
            "SELECT COUNT(*) FROM events" + where + (" AND" if where else " WHERE") + " severity = 'High'",
            params
        ).fetchone()[0]
        severity_rows = conn.execute(
            "SELECT severity, COUNT(*) AS count FROM events" + where + " GROUP BY severity", params
        ).fetchall()
        type_rows = conn.execute(
            "SELECT event_type, COUNT(*) AS count FROM events" + where + " GROUP BY event_type", params
        ).fetchall()
        return {
            "total": total,
            "open": open_count,
            "critical": critical,
            "high": high,
            "severity": {r["severity"]: r["count"] for r in severity_rows},
            "types": {r["event_type"]: r["count"] for r in type_rows}
        }
