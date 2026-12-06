# parsers/eventlog_parser.py

import xml.etree.ElementTree as ET
from datetime import datetime

import Evtx.Evtx as evtx

from models import WitnessEvent
from store import init_db, save_events

# Event Log XML uses this namespace on every element — needed to query tags correctly
NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}


def parse_evtx_file(path: str) -> list:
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
    """
    python-evtx can hand back timestamps like:
      '2026-06-03 13:16:19.364307+00:00'   (space separator)
    or
      '2026-07-09T12:34:56.789012Z'        (ISO with Z)
    Normalize both into something datetime.fromisoformat() can parse.
    """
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

    time_str = time_created_elem.attrib.get("SystemTime")
    if not time_str:
        return None
    timestamp = _parse_evtx_timestamp(time_str)

    host = computer_elem.text if computer_elem is not None else "UNKNOWN-HOST"

    metadata = {"event_id": event_id, "record_id": record_id, "channel": channel}
    full_path = None
    filename = ""
    event_type = "unknown"

    # Event ID 4688 = new process created (needs Audit Process Creation enabled)
    if event_id == 4688:
        event_type = "execution"
        event_data = root.find("e:EventData", NS)
        if event_data is not None:
            for data in event_data.findall("e:Data", NS):
                name = data.attrib.get("Name")
                if name == "NewProcessName":
                    full_path = data.text
                elif name == "CommandLine":
                    metadata["command_line"] = data.text
                elif name == "ProcessId":
                    metadata["process_id"] = data.text

    # Event ID 1102 = Security log cleared, 104 = System/other log cleared
    elif event_id in (1102, 104):
        event_type = "log_cleared"

    else:
        # Not an event type we care about for now — skip it
        return None

    return WitnessEvent(
        full_path=full_path,
        filename=filename,
        sha1=None,   # Event Logs don't carry file hashes
        artifact_type="eventlog",
        event_type=event_type,
        timestamp=timestamp,
        host=host,
        metadata=metadata,
    )


if __name__ == "__main__":
    init_db()

    path = r"C:\Users\kumar\OneDrive\Desktop\System.evtx"   # adjust to your actual file path
    parsed_events = parse_evtx_file(path)

    print(f"Parsed {len(parsed_events)} relevant events from {path}")

    for e in parsed_events[:5]:
        print(f"  - host={e.host}  {e.event_type}  id={e.metadata.get('event_id')}  time={e.timestamp}  path={e.full_path}")

    for e in parsed_events:
        save_events(e)

    print("Saved to witness_events.db")