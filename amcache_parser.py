# parsers/amcache_parser.py

import csv
from datetime import datetime, timezone

from models import WitnessEvent
from store import init_db, save_events


def parse_amcache_csv(csv_path: str, host: str) -> list:
    """
    Parses an AmcacheParser.exe 'UnassociatedFileEntries' CSV into
    WitnessEvent objects. This is the artifact most useful for hash-based
    correlation, since it's one of the few that reliably provides SHA1.
    """
    events = []

    with open(csv_path, newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        for row in reader:
            e = _row_to_witness_event(row, host)
            if e:
                events.append(e)

    return events


def _row_to_witness_event(row: dict, host: str) -> "WitnessEvent | None":
    full_path = row.get("FullPath")
    sha1 = row.get("SHA1")
    last_write = row.get("FileKeyLastWriteTimestamp")
    is_os_component = row.get("IsOsComponent")

    if not full_path or not last_write:
        return None

    try:
        # e.g. "2026-07-22 09:14:48" — space-separated, already UTC per Amcache convention
        timestamp = datetime.strptime(last_write, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
    except ValueError:
        return None

    return WitnessEvent(
        full_path=full_path,
        filename="",   # auto-derived in __post_init__ from full_path
        sha1=sha1 if sha1 else None,
        artifact_type="amcache",
        event_type="execution",   # Amcache generally reflects execution/first-seen, not just passive presence
        timestamp=timestamp,
        host=host,
        metadata={
            "is_os_component": is_os_component,
            "product_name": row.get("ProductName"),
            "version": row.get("Version"),
            "link_date": row.get("LinkDate"),
        },
    )


if __name__ == "__main__":
    init_db()

    csv_path = r"C:\Users\kumar\OneDrive\Desktop\amcache_output\20260722172626_Amcache_UnassociatedFileEntries.csv"  # adjust to your actual path
    events = parse_amcache_csv(csv_path, host="THEFLASH")

    print(f"Parsed {len(events)} amcache events")
    for e in events[:5]:
        print(f"  - {e.filename}  sha1={e.sha1}  time={e.timestamp}")

    for e in events:
        save_events(e)

    print("Saved to witness_events.db")