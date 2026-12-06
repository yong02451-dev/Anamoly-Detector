# parsers/sysmon_parser.py

import xml.etree.ElementTree as ET
from datetime import datetime

import Evtx.Evtx as evtx

from models import WitnessEvent
from store import init_db, save_events

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}


def parse_sysmon_file(path: str) -> list:
    """
    Reads a Sysmon Operational .evtx file and converts relevant events
    (currently: Event ID 1 = Process Create) into WitnessEvent objects.
    """
    events = []

    with evtx.Evtx(path) as log:
        for record in log.records():
            try:
                xml_str = record.xml()
                witness_event = _record_to_witness_event(xml_str)
            except Exception:
                continue

            if witness_event:
                events.append(witness_event)

    return events


def _parse_evtx_timestamp(time_str: str) -> datetime:
    normalized = time_str.replace("Z", "+00:00").replace(" ", "T", 1)
    return datetime.fromisoformat(normalized)


def _record_to_witness_event(xml_str: str) -> "WitnessEvent | None":
    root = ET.fromstring(xml_str)

    system = root.find("e:System", NS)
    if system is None:
        return None

    event_id_elem = system.find("e:EventID", NS)
    time_created_elem = system.find("e:TimeCreated", NS)
    computer_elem = system.find("e:Computer", NS)
    record_id_elem = system.find("e:EventRecordID", NS) 
    channel_elem = system.find("e:Channel", NS)
    

    if event_id_elem is None or time_created_elem is None:
        return None

    event_id = int(event_id_elem.text)
    
    record_id = int(record_id_elem.text) if record_id_elem is not None else None 
    
    channel = channel_elem.text if channel_elem is not None else "UNKNOWN"

    # Only handling Event ID 1 (Process Create) for now — the artifact your
    # detector cares about. Other IDs (3=network, 11=file create, etc.)
    # could be added later as separate event_types if useful.
    if event_id != 1:
        return None

    time_str = time_created_elem.attrib.get("SystemTime")
    if not time_str:
        return None
    timestamp = _parse_evtx_timestamp(time_str)

    host = computer_elem.text if computer_elem is not None else "UNKNOWN-HOST"

    event_data = root.find("e:EventData", NS)
    if event_data is None:
        return None

    fields = {}
    for data in event_data.findall("e:Data", NS):
        name = data.attrib.get("Name")
        fields[name] = data.text

    full_path = fields.get("Image")           # Sysmon's field name for the executable path
    command_line = fields.get("CommandLine")
    parent_image = fields.get("ParentImage")
    hashes_raw = fields.get("Hashes")          # e.g. "MD5=ABC...,SHA256=DEF...,IMPHASH=..."

    sha1 = None
    if hashes_raw:
        for part in hashes_raw.split(","):
            if part.startswith("SHA1="):
                sha1 = part.split("=", 1)[1]
                break

    metadata = {
        "event_id": event_id,
        "command_line": command_line,
        "parent_image": parent_image,
        "process_guid": fields.get("ProcessGuid"),
        "user": fields.get("User"),
        "record_id": record_id,
        "channel":channel
    }

    return WitnessEvent(
        full_path=full_path,
        filename="",   # auto-derived from full_path in __post_init__
        sha1=sha1,
        artifact_type="sysmon",
        event_type="execution",
        timestamp=timestamp,
        host=host,
        metadata=metadata,
    )


if __name__ == "__main__":
    init_db()

    path = r"C:\Users\kumar\OneDrive\Desktop\Sysmon.evtx"   # adjust to your actual file path
    parsed_events = parse_sysmon_file(path)

    print(f"Parsed {len(parsed_events)} sysmon process-create events")
    for e in parsed_events[:5]:
        print(f"  - host={e.host}  path={e.full_path}  sha1={e.sha1}  time={e.timestamp}")

    for e in parsed_events:
        save_events(e)

    print("Saved to witness_events.db")