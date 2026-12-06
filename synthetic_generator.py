# data/synthetic_generator.py

from datetime import timedelta

from models import WitnessEvent
from time_utils import to_utc
from store import init_db, save_event


def generate_all_scenarios():
    init_db()

    scenario_1_clean_execution()
    scenario_2_missing_eventlog_no_tamper_evidence()
    scenario_3_missing_eventlog_with_log_cleared()
    scenario_4_missing_eventlog_audit_disabled()
    scenario_5_missing_prefetch()
    scenario_6_renamed_binary()

    print("All synthetic scenarios generated and saved to witness_events.db")


# ---------------------------------------------------------------------------
# Scenario 1: Clean, normal execution — all 4 artifacts agree, nothing suspicious.
# ---------------------------------------------------------------------------
def scenario_1_clean_execution():
    host = "HOST-CLEAN-01"
    base_time = to_utc(1751500000, "unix_epoch")
    path = "C:\\Windows\\System32\\powershell.exe"
    sha1 = "aaa111"

    save_event(WitnessEvent(
        full_path=path, filename="", sha1=sha1,
        artifact_type="shimcache", event_type="presence",
        timestamp=base_time, host=host,
        metadata={},
    ))
    save_event(WitnessEvent(
        full_path=path, filename="", sha1=sha1,
        artifact_type="amcache", event_type="execution",
        timestamp=base_time + timedelta(seconds=5), host=host,
        metadata={},
    ))
    save_event(WitnessEvent(
        full_path=path, filename="", sha1=sha1,
        artifact_type="prefetch", event_type="execution",
        timestamp=base_time + timedelta(seconds=10), host=host,
        metadata={"run_count": 1},
    ))
    save_event(WitnessEvent(
        full_path=path, filename="", sha1=sha1,
        artifact_type="eventlog", event_type="execution",
        timestamp=base_time + timedelta(seconds=2), host=host,
        metadata={"event_id": 4688},
    ))


# ---------------------------------------------------------------------------
# Scenario 2: Missing from Event Log, NO tamper evidence nearby (ambiguous).
# ---------------------------------------------------------------------------
def scenario_2_missing_eventlog_no_tamper_evidence():
    host = "HOST-AMBIGUOUS-02"
    base_time = to_utc(1751510000, "unix_epoch")
    path = "C:\\Users\\alice\\Downloads\\powershell.exe"
    sha1 = "bbb222"

    save_event(WitnessEvent(
        full_path=path, filename="", sha1=sha1,
        artifact_type="shimcache", event_type="presence",
        timestamp=base_time, host=host,
        metadata={},
    ))
    save_event(WitnessEvent(
        full_path=path, filename="", sha1=sha1,
        artifact_type="amcache", event_type="execution",
        timestamp=base_time + timedelta(seconds=3), host=host,
        metadata={},
    ))
    # deliberately no eventlog / prefetch entry, and no 1102 event either.


# ---------------------------------------------------------------------------
# Scenario 3: Missing from Event Log, WITH a log-cleared (1102) event nearby.
# ---------------------------------------------------------------------------
def scenario_3_missing_eventlog_with_log_cleared():
    host = "HOST-TAMPERED-03"
    base_time = to_utc(1751520000, "unix_epoch")
    path = "C:\\Windows\\Temp\\powershell.exe"
    sha1 = "ccc333"

    save_event(WitnessEvent(
        full_path=path, filename="", sha1=sha1,
        artifact_type="shimcache", event_type="presence",
        timestamp=base_time, host=host,
        metadata={},
    ))
    save_event(WitnessEvent(
        full_path=path, filename="", sha1=sha1,
        artifact_type="amcache", event_type="execution",
        timestamp=base_time + timedelta(seconds=4), host=host,
        metadata={},
    ))
    save_event(WitnessEvent(
        full_path=None, filename="", sha1=None,
        artifact_type="eventlog", event_type="log_cleared",
        timestamp=base_time + timedelta(minutes=2), host=host,
        metadata={"event_id": 1102, "log_channel": "Security"},
    ))
    # No 4688 entry — it got wiped.


# ---------------------------------------------------------------------------
# Scenario 4: Missing from Event Log, but audit policy was DISABLED (innocent).
# ---------------------------------------------------------------------------
def scenario_4_missing_eventlog_audit_disabled():
    host = "HOST-INNOCENT-04"
    base_time = to_utc(1751530000, "unix_epoch")
    path = "C:\\Program Files\\Tools\\powershell.exe"
    sha1 = "ddd444"

    save_event(WitnessEvent(
        full_path=path, filename="", sha1=sha1,
        artifact_type="shimcache", event_type="presence",
        timestamp=base_time, host=host,
        metadata={},
    ))
    save_event(WitnessEvent(
        full_path=path, filename="", sha1=sha1,
        artifact_type="amcache", event_type="execution",
        timestamp=base_time + timedelta(seconds=6), host=host,
        metadata={},
    ))
    save_event(WitnessEvent(
        full_path=None, filename="", sha1=None,
        artifact_type="registry", event_type="audit_policy_state",
        timestamp=base_time - timedelta(days=1), host=host,
        metadata={"ProcessCreationIncludeCmdLine_Enabled": False, "process_auditing": "disabled"},
    ))


# ---------------------------------------------------------------------------
# Scenario 5: Missing from Prefetch, present everywhere else.
# ---------------------------------------------------------------------------
def scenario_5_missing_prefetch():
    host = "HOST-NOPREFETCH-05"
    base_time = to_utc(1751540000, "unix_epoch")
    path = "C:\\Windows\\System32\\powershell.exe"
    sha1 = "eee555"

    save_event(WitnessEvent(
        full_path=path, filename="", sha1=sha1,
        artifact_type="shimcache", event_type="presence",
        timestamp=base_time, host=host,
        metadata={},
    ))
    save_event(WitnessEvent(
        full_path=path, filename="", sha1=sha1,
        artifact_type="amcache", event_type="execution",
        timestamp=base_time + timedelta(seconds=2), host=host,
        metadata={},
    ))
    save_event(WitnessEvent(
        full_path=path, filename="", sha1=sha1,
        artifact_type="eventlog", event_type="execution",
        timestamp=base_time + timedelta(seconds=1), host=host,
        metadata={"event_id": 4688},
    ))
    # No prefetch .pf entry at all.


# ---------------------------------------------------------------------------
# Scenario 6: Renamed binary — same SHA1, different filename/path.
# ---------------------------------------------------------------------------
def scenario_6_renamed_binary():
    host = "HOST-RENAMED-06"
    base_time = to_utc(1751550000, "unix_epoch")
    sha1 = "fff666"

    save_event(WitnessEvent(
        full_path="C:\\Users\\bob\\evil.exe", filename="", sha1=sha1,
        artifact_type="amcache", event_type="execution",
        timestamp=base_time, host=host,
        metadata={},
    ))
    save_event(WitnessEvent(
        full_path="C:\\Windows\\System32\\svchost.exe", filename="", sha1=sha1,
        artifact_type="shimcache", event_type="presence",
        timestamp=base_time + timedelta(seconds=3), host=host,
        metadata={},
    ))
    # No eventlog entry — combined with the rename, should be high-suspicion later.


if __name__ == "__main__":
    generate_all_scenarios()