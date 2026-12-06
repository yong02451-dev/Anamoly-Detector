# core/anomaly_detector.py

from correlator import group_events, get_host_events_in_window, get_latest_state_before, dict_to_witness_event
from store import get_all_events


# Artifacts we'd expect to see for a normal execution, if fully logged.
# You can tune this per scenario later (e.g. servers don't have prefetch by default).
EXPECTED_ARTIFACTS = {"shimcache", "amcache", "prefetch", "eventlog"}


def detect_anomalies(events: list, expected_artifacts: set = EXPECTED_ARTIFACTS, window_seconds: int = 300) -> list:
    """
    For each entity group, check which expected artifacts are missing.
    If any are missing, look at host-level context (log-cleared events,
    audit policy state) to score how suspicious the gap actually is.
    """
    groups = group_events(events)
    findings = []

    for root, members in groups.items():
        execution_artifacts = set(m.artifact_type for m in members if m.event_type == "execution")

    # Require corroboration from at least 2 independent artifacts before
    # treating this as worth investigating at all. A single Amcache hit
    # (which records nearly every file ever seen) is too weak on its own.
        if len(execution_artifacts) < 2:
            continue

        present_artifacts = set(m.artifact_type for m in members)
        missing_artifacts = expected_artifacts - present_artifacts

        if not missing_artifacts:
            continue

        host = members[0].host
        anchor_time = min(m.timestamp for m in members)  # earliest sighting of this entity

        severity = 20  # base score just for having a gap at all
        evidence = []

        nearby = get_host_events_in_window(events, host=host, center_time=anchor_time, window_seconds=window_seconds)

        for e in nearby:
            if e.event_type == "log_cleared":
                severity += 40
                evidence.append(f"log_cleared (event {e.metadata.get('event_id')}) at {e.timestamp}")
                
        host_has_sysmon = any(e.artifact_type == "sysmon" and e.host == host for e in events)
        if host_has_sysmon and "sysmon" not in present_artifacts:
            severity += 15
            evidence.append("Sysmon is installed on this host but has no record of this entity")

        # Separate check: audit policy is a STATE, not a nearby event — look it up differently
        policy_event = get_latest_state_before(events, host=host, event_type="audit_policy_state", before_time=anchor_time)
        if policy_event and policy_event.metadata.get("process_auditing") == "disabled":
            severity -= 30
            evidence.append(f"audit policy was disabled as of {policy_event.timestamp} (innocent explanation)")

        severity = max(0, severity)  # don't let it go negative

        findings.append({
            "entity": root,
            "host": host,
            "anchor_time": anchor_time,
            "present_artifacts": present_artifacts,
            "missing_artifacts": missing_artifacts,
            "severity": severity,
            "evidence": evidence,
            "members": members
        })

    # Highest suspicion first
    findings.sort(key=lambda f: f["severity"], reverse=True)
    return findings


def print_report(findings: list):
    if not findings:
        print("No anomalies found.")
        return

    print(f"{len(findings)} anomaly candidate(s) found:\n")
    for f in findings:
        print(f"[severity {f['severity']}] {f['entity']}")
        print(f"  host: {f['host']}")
        print(f"  present: {sorted(f['present_artifacts'])}")
        print(f"  missing: {sorted(f['missing_artifacts'])}")
        if f["evidence"]:
            print(f"  evidence:")
            for ev in f["evidence"]:
                print(f"    - {ev}")
        else:
            print(f"  evidence: none found")
        print()


if __name__ == "__main__":
    rows = get_all_events()
    events = [dict_to_witness_event(r) for r in rows]

    findings = detect_anomalies(events)
    print_report(findings)