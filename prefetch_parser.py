# parsers/prefetch_parser.py
import sys
import csv
from datetime import datetime, timezone

from models import WitnessEvent
from store import init_db, save_events

try:
    csv.field_size_limit(sys.maxsize)
except OverflowError:
    csv.field_size_limit(2**31 - 1)


def parse_prefetch_csv(csv_path: str, host: str) -> list:
    """
    Parses a PECmd.exe CSV output file into WitnessEvent objects.
    NOTE: PECmd's CSV does not include a real launch full_path — only
    ExecutableName (filename) and the .pf file's own SourceFilename.
    So full_path stays None for Prefetch entries; matching relies on filename.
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
    exe_name = row.get("ExecutableName")
    last_run = row.get("LastRun")
    run_count = row.get("RunCount")
    pf_hash = row.get("Hash")          # NOT a sha1 — internal PF path-hash, metadata only
    source_pf_file = row.get("SourceFilename")

    if not exe_name or not last_run:
        return None

    try:
        # PECmd default output: "2026-07-22 09:53:58", no timezone marker.
        # Treated as UTC here — verify this assumption against your PECmd
        # invocation (some flags/versions render local time instead).
        timestamp = datetime.strptime(last_run, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
    except ValueError:
        return None

    return WitnessEvent(
        full_path=None,          # not available from PECmd's CSV — see note above
        filename=exe_name,
        sha1=None,                # PECmd doesn't provide a real file SHA1
        artifact_type="prefetch",
        event_type="execution",
        timestamp=timestamp,
        host=host,
        metadata={
            "run_count": run_count,
            "prefetch_hash": pf_hash,      # PF-internal path hash, not SHA1
            "source_pf_file": source_pf_file,
        },
    )


if __name__ == "__main__":
    init_db()

    csv_path = r"C:\Users\kumar\OneDrive\Desktop\pecmd_output\20260722114301_PECmd_Output.csv"  # adjust to your actual path
    events = parse_prefetch_csv(csv_path, host="MY-REAL-PC")

    print(f"Parsed {len(events)} prefetch events")
    for e in events[:5]:
        print(f"  - {e.filename}  run_count={e.metadata.get('run_count')}  time={e.timestamp}")

    for e in events:
        save_events(e)

    print("Saved to witness_events.db")