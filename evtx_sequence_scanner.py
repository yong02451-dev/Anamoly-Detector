# parsers/evtx_sequence_scanner.py

import xml.etree.ElementTree as ET
from dataclasses import dataclass
from datetime import datetime

import Evtx.Evtx as evtx

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}


@dataclass
class RecordIdEntry:
    """
    A minimal, lightweight record — NOT a WitnessEvent. Used only for
    sequence-integrity checking, not for correlation or execution evidence.
    """
    host: str
    channel: str
    record_id: int
    timestamp: datetime
    event_id: int


def _parse_evtx_timestamp(time_str: str) -> datetime:
    normalized = time_str.replace("Z", "+00:00").replace(" ", "T", 1)
    return datetime.fromisoformat(normalized)


def scan_all_record_ids(path: str) -> list:
    """
    Reads EVERY record in a .evtx file (regardless of Event ID) and extracts
    just enough to check sequence integrity: host, channel, record_id, time.
    This is intentionally separate from the filtered execution-evidence
    parser, since gap detection is only meaningful against the FULL sequence,
    not a filtered subset.
    """
    entries = []

    with evtx.Evtx(path) as log:
        for record in log.records():
            try:
                xml_str = record.xml()
                entry = _record_to_entry(xml_str)
            except Exception:
                continue

            if entry:
                entries.append(entry)

    return entries


def _record_to_entry(xml_str: str) -> "RecordIdEntry | None":
    root = ET.fromstring(xml_str)
    system = root.find("e:System", NS)
    if system is None:
        return None

    event_id_elem = system.find("e:EventID", NS)
    time_created_elem = system.find("e:TimeCreated", NS)
    computer_elem = system.find("e:Computer", NS)
    record_id_elem = system.find("e:EventRecordID", NS)
    channel_elem = system.find("e:Channel", NS)

    if event_id_elem is None or time_created_elem is None or record_id_elem is None:
        return None

    time_str = time_created_elem.attrib.get("SystemTime")
    if not time_str:
        return None

    return RecordIdEntry(
        host=computer_elem.text if computer_elem is not None else "UNKNOWN-HOST",
        channel=channel_elem.text if channel_elem is not None else "UNKNOWN",
        record_id=int(record_id_elem.text),
        timestamp=_parse_evtx_timestamp(time_str),
        event_id=int(event_id_elem.text),
    )


if __name__ == "__main__":
    from correlator import detect_recordid_gaps

    path = r"C:\Users\kumar\OneDrive\Desktop\Security.evtx"   # adjust to your file
    entries = scan_all_record_ids(path)

    print(f"Scanned {len(entries)} total records (unfiltered) from {path}")
    if entries:
        print(f"RecordID range: {min(e.record_id for e in entries)} to {max(e.record_id for e in entries)}")

    gaps = detect_recordid_gaps(entries)

    print(f"\nFound {len(gaps)} record ID gap(s)")
    for g in gaps:
        print(f"  {g['channel']} on {g['host']}: {g['gap_start_record_id']} -> {g['gap_end_record_id']} ({g['records_missing']} missing)")