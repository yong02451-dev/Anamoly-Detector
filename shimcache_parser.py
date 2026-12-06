# parsers/shimcache_parser.py

import csv
from datetime import datetime, timezone

from models import WitnessEvent
from store import init_db, save_events


def parse_shimcache_csv(csv_path: str, host: str) -> list:
    """
    Parses an AppCompatCacheParser.exe CSV output file into WitnessEvent objects.
    Uses the real 'Executed' column to distinguish confirmed execution from
    mere file presence, rather than assuming all ShimCache entries mean execution.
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
    path = row.get("Path")
    last_modified = row.get("LastModifiedTimeUTC")
    executed_flag = row.get("Executed")   # "Yes" / "No"

    if not path or not last_modified:
        return None

    try:
        # Already UTC per the column name, space-separated, no offset suffix
        timestamp = datetime.strptime(last_modified, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
    except ValueError:
        return None

    event_type = "execution" if executed_flag == "Yes" else "presence"

    return WitnessEvent(
        full_path=path,
        filename="",   # derived automatically in __post_init__ from full_path
        sha1=None,      # ShimCache doesn't provide a file hash
        artifact_type="shimcache",
        event_type=event_type,
        timestamp=timestamp,
        host=host,
        metadata={
            "executed_flag": executed_flag,
            "control_set": row.get("ControlSet"),
            "duplicate": row.get("Duplicate"),
            "source_file": row.get("SourceFile"),
        },
    )


if __name__ == "__main__":
    init_db()

    csv_path = r"C:\Users\kumar\OneDrive\Desktop\shimcache_output\20260722172351_Windows10C_11_THEFLASH_AppCompatCache.csv"  # adjust to your actual path
    events = parse_shimcache_csv(csv_path, host="THEFLASH")

    print(f"Parsed {len(events)} shimcache events")
    for e in events[:5]:
        print(f"  - {e.filename}  event_type={e.event_type}  time={e.timestamp}")

    for e in events:
        save_events(e)

    print("Saved to witness_events.db")