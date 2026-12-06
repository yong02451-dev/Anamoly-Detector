import sqlite3
import json
from datetime import datetime
from models import WitnessEvent
from time_utils import to_utc

DB_PATH = "witness_events.db"


def init_db(db_path: str = DB_PATH):
    """Create the witness_events table if it doesn't already exist."""
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS witness_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            full_path TEXT,
            filename TEXT NOT NULL,
            sha1 TEXT,
            artifact_type TEXT NOT NULL,
            event_type TEXT NOT NULL,
            timestamp TEXT NOT NULL,
            host TEXT NOT NULL,
            metadata TEXT
        )
    """)
    conn.commit()
    conn.close()


def save_events(event: "WitnessEvent", db_path: str = DB_PATH):
    """Insert one WitnessEvent into the database."""
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()
    cursor.execute("""
        INSERT INTO witness_events
            (full_path, filename, sha1, artifact_type, event_type, timestamp, host, metadata)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        event.full_path,
        event.filename,
        event.sha1,
        event.artifact_type,
        event.event_type,
        event.timestamp.isoformat(),   # datetime -> ISO string, since SQLite has no real datetime type
        event.host,
        json.dumps(event.metadata),    # dict -> JSON string
    ))
    conn.commit()
    conn.close()


def get_all_events(db_path: str = DB_PATH) -> list[dict]:
    """Fetch all rows, decoding metadata and timestamp back into usable Python types."""
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row   # lets us access columns by name
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM witness_events")
    rows = cursor.fetchall()
    conn.close()

    results = []
    for row in rows:
        results.append({
            "id": row["id"],
            "full_path": row["full_path"],
            "filename": row["filename"],
            "sha1": row["sha1"],
            "artifact_type": row["artifact_type"],
            "event_type": row["event_type"],
            "timestamp": datetime.fromisoformat(row["timestamp"]),
            "host": row["host"],
            "metadata": json.loads(row["metadata"]) if row["metadata"] else {},
        })
    return results


if __name__ == "__main__":
    init_db()

    e1 = WitnessEvent(
        full_path="C:\\Users\\bob\\powershell.exe",
        filename="",
        sha1="abc123",
        artifact_type="prefetch",
        event_type="execution",
        timestamp=to_utc(1751500000, "unix_epoch"),
        host="PC1",
        metadata={"run_count": 3},
    )
    save_events(e1)

    all_events = get_all_events()
    for e in all_events:
        print(e)