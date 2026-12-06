# core/correlator.py

from models import WitnessEvent
from time_utils import to_utc
from datetime import timedelta


class UnionFind:
    """
    Tracks groups of items where any two items sharing a connection
    end up in the same group, even transitively (A-B, B-C => A,B,C together).
    """

    def __init__(self):
        self.parent = {}  # maps item -> its parent (starts as itself)

    def add(self, item):
        if item not in self.parent:
            self.parent[item] = item  # a new item starts as its own group

    def find(self, item):
        # Follow parent pointers until we hit an item that is its own parent (the "root")
        while self.parent[item] != item:
            item = self.parent[item]
        return item

    def union(self, item1, item2):
        root1 = self.find(item1)
        root2 = self.find(item2)
        if root1 != root2:
            self.parent[root2] = root1  # merge the two groups
            
def detect_recordid_gaps(entries: list) -> list:
    """
    Takes a list of RecordIdEntry (from scan_all_record_ids — the FULL,
    unfiltered sequence) and checks for gaps in numbering, grouped by
    (host, channel) since each channel has its own independent sequence.
    """
    from collections import defaultdict

    grouped = defaultdict(list)
    for entry in entries:
        grouped[(entry.host, entry.channel)].append(entry)

    gaps = []

    for (host, channel), group_entries in grouped.items():
        sorted_entries = sorted(group_entries, key=lambda e: e.record_id)

        for i in range(1, len(sorted_entries)):
            prev_entry = sorted_entries[i - 1]
            curr_entry = sorted_entries[i]

            expected_next = prev_entry.record_id + 1
            if curr_entry.record_id != expected_next:
                gaps.append({
                    "host": host,
                    "channel": channel,
                    "gap_start_record_id": prev_entry.record_id,
                    "gap_end_record_id": curr_entry.record_id,
                    "records_missing": curr_entry.record_id - expected_next,
                    "before_timestamp": prev_entry.timestamp,
                    "after_timestamp": curr_entry.timestamp,
                })

    return gaps    


def group_events(events: list) -> dict:
    """
    Groups WitnessEvents together if they share any match key
    (path, filename, or sha1), even transitively through a chain
    of shared keys across different events.

    Returns: dict mapping a root key -> list of WitnessEvents in that group.
    """
    uf = UnionFind()

    # First pass: register every key this event has, and union them together
    # (all keys belonging to the same single event obviously describe the same entity)
    for event in events:
        keys = event.get_match_keys()
        for key in keys:
            uf.add(key)
        for i in range(1, len(keys)):
            uf.union(keys[0], keys[i])

    # Second pass: assign each event to a group based on the root of any one of its keys
    groups = {}
    for event in events:
        keys = event.get_match_keys()
        if not keys:
            continue  # an event with zero identifying info can't be grouped at all
        root = uf.find(keys[0])
        groups.setdefault(root, []).append(event)

    return groups

def get_host_events_in_window(events: list, host: str, center_time, window_seconds: int) -> list:
    """
    Returns all events on a given host, within +/- window_seconds of center_time,
    regardless of entity (path/name/hash). Used for host-level tamper-evidence
    checks like 'was there a log-cleared event near this gap?'
    """
    from datetime import timedelta

    window_start = center_time - timedelta(seconds=window_seconds)
    window_end = center_time + timedelta(seconds=window_seconds)

    matches = []
    for event in events:
        if event.host != host:
            continue
        if window_start <= event.timestamp <= window_end:
            matches.append(event)
    return matches


def get_latest_state_before(events: list, host: str, event_type: str, before_time) -> "WitnessEvent | None":
    """
    Finds the most recent event of a given event_type on a host,
    at or before a given timestamp. Used for state-like facts
    (e.g. audit policy) that remain true until changed, rather than
    one-time occurrences near a specific moment.
    """
    candidates = [
        e for e in events
        if e.host == host and e.event_type == event_type and e.timestamp <= before_time
    ]
    if not candidates:
        return None
    return max(candidates, key=lambda e: e.timestamp)



def dict_to_witness_event(d: dict) -> WitnessEvent:
    return WitnessEvent(
        full_path=d["full_path"],
        filename=d["filename"],
        sha1=d["sha1"],
        artifact_type=d["artifact_type"],
        event_type=d["event_type"],
        timestamp=d["timestamp"],
        host=d["host"],
        metadata=d["metadata"],
    )
    

    



if __name__ == "__main__":
    from store import get_all_events

    rows = get_all_events()
    events = [dict_to_witness_event(r) for r in rows]

    groups = group_events(events)

    print(f"Total events: {len(events)}")
    print(f"Total groups: {len(groups)}\n")

    for root, members in groups.items():
        print(f"Group: {root}  ({len(members)} events)")
        for m in members:
            print(f"  - host={m.host}  artifact={m.artifact_type}  event_type={m.event_type}  time={m.timestamp}")
        print()
        
    tampered_group_time = to_utc(1751520000, "unix_epoch")  # scenario 3's base_time

    nearby = get_host_events_in_window(
        events, host="HOST-TAMPERED-03",
        center_time=tampered_group_time, window_seconds=300
    )
    print("Events near HOST-TAMPERED-03 gap:")
    for e in nearby:
        print(f"  - {e.artifact_type} / {e.event_type}  time={e.timestamp}")