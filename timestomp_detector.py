# timestomp_detector.py
"""
Scores the files flagged by mft_parser using what the OTHER artifacts say about them.

A $SI/$FN mismatch on its own is weak evidence: installers and archive tools legitimately
copy files with their original timestamps, so thousands of benign files show it. What makes
it interesting is corroboration from independent artifacts - the same idea as the rest of
this tool:

  +15  $SI created is earlier than $FN created (by at least a minute)
  +10  $SI created has zero sub-second precision (typical of timestomp tools)
  +10  the file lives in a user-writable location (Temp, AppData, Public, ProgramData...)
  +20  the same path also shows EXECUTION in another artifact (Amcache/Prefetch/Sysmon...)
  +20  ...and that execution is dated BEFORE the file's own $SI created time
  +15  $SI created is a day or more before the PE compile time recorded by Amcache
  +10  executed, and the file has since been deleted

Findings below `min_severity` are hidden. Every point is listed in the finding's evidence so
an analyst can see exactly why it scored what it did.
"""
from collections import defaultdict
from datetime import datetime, timedelta, timezone

from path_intel import directory_class, split_path

MIN_DELTA_SECONDS = 60          # smaller $SI/$FN gaps are file-system noise, not forgery


def _dt(value):
    if not value:
        return None
    try:
        d = datetime.fromisoformat(str(value).replace("Z", "+00:00").replace(" ", "T", 1))
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def _human(seconds: float) -> str:
    s = abs(int(seconds))
    if s >= 86400 * 2:
        return f"{s // 86400} days"
    if s >= 3600:
        return f"{s // 3600} hours"
    if s >= 60:
        return f"{s // 60} minutes"
    return f"{s} seconds"


def detect_timestomping(events: list, min_severity: int = 20) -> list:
    by_path = defaultdict(list)          # (host, lower path)  -> non-MFT events
    by_name_only = defaultdict(list)     # (host, filename)    -> events that have no path (Prefetch)
    for e in events:
        if e.artifact_type == "mft":
            continue
        if e.full_path:
            by_path[(e.host, e.full_path.lower().replace("/", "\\"))].append(e)
        else:
            by_name_only[(e.host, e.filename)].append(e)

    findings = []
    for m in (e for e in events if e.artifact_type == "mft"):
        meta = m.metadata
        si, fn = _dt(meta.get("si_created")), _dt(meta.get("fn_created"))
        delta = meta.get("delta_seconds")
        path = m.full_path.lower().replace("/", "\\")
        directory, _ = split_path(path)

        severity, evidence, tags = 0, [], []
        if meta.get("si_before_fn") and delta is not None and delta >= MIN_DELTA_SECONDS:
            severity += 15
            tags.append("SI<FN")
            evidence.append(f"$SI created {si:%Y-%m-%d %H:%M:%S} is {_human(delta)} earlier than "
                            f"$FN created {fn:%Y-%m-%d %H:%M:%S} ($FN is written by the kernel, $SI can be rewritten)")
        if meta.get("usec_zeros"):
            severity += 10
            tags.append("uSecZeros")
            evidence.append("$SI created has zero sub-second precision (typical of timestomp tools; "
                            "genuine NTFS times almost never end in .0000000)")
        if severity == 0:
            continue                      # nothing left once noise-level gaps are discounted

        if directory_class(directory) == "user_writable":
            severity += 10
            tags.append("user-writable")
            evidence.append(f"located in a user-writable folder ({directory})")

        related = list(by_path.get((m.host, path), [])) + list(by_name_only.get((m.host, m.filename), []))
        executions = [e for e in related if e.event_type == "execution"]
        if executions:
            severity += 20
            tags.append("executed")
            arts = sorted({e.artifact_type for e in executions})
            evidence.append(f"also shows execution in: {', '.join(arts)}")
            earliest = min(executions, key=lambda e: e.timestamp)
            if si and earliest.timestamp < si - timedelta(seconds=60):
                severity += 20
                tags.append("ran-before-created")
                evidence.append(
                    f"execution evidence ({earliest.artifact_type}, {earliest.timestamp:%Y-%m-%d %H:%M:%S}) is dated "
                    f"BEFORE the file's $SI created time ({si:%Y-%m-%d %H:%M:%S}) - the file claims to be younger "
                    f"than its own first run (a replaced/updated file can do this too)")
            if not meta.get("in_use", True):
                severity += 10
                tags.append("deleted")
                evidence.append("executed, and the file has since been deleted")

        for a in related:
            if a.artifact_type == "amcache":
                link = _dt((a.metadata or {}).get("link_date"))
                if si and link and si + timedelta(days=1) < link:
                    severity += 15
                    tags.append("created-before-compiled")
                    evidence.append(f"$SI created {si:%Y-%m-%d} is before the PE compile time {link:%Y-%m-%d} "
                                    f"recorded by Amcache (reproducible builds can fake compile times)")
                    break

        severity = min(100, severity)
        if severity < min_severity:
            continue
        findings.append({
            "entity": m.full_path, "host": m.host, "path": m.full_path, "severity": severity,
            "indicators": tags, "evidence": evidence,
            "si_created": meta.get("si_created"), "fn_created": meta.get("fn_created"),
            "delta_seconds": delta, "members": [m] + related,
        })

    findings.sort(key=lambda f: (-f["severity"], f["path"]))
    return findings
