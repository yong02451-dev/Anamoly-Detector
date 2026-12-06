# mft_parser.py
"""
Parses the CSV produced by Eric Zimmerman's MFTECmd:

    MFTECmd.exe -f C:\\$MFT --csv C:\\out --csvf mft.csv        (run as Administrator)

Every NTFS file has TWO sets of timestamps: $STANDARD_INFORMATION ($SI, columns
*0x10) which user-level tools can rewrite, and $FILE_NAME ($FN, columns *0x30)
which only the kernel writes. Timestomping tools change $SI but not $FN, so a
file whose $SI "Created" is EARLIER than its $FN "Created", or whose $SI time has
zero sub-second precision, deserves a look.

A real $MFT has hundreds of thousands of rows, so this parser keeps only
executable/script files that show an indicator (and skips noisy OS servicing
folders); the rest never reach the database.

Column names used (verified against MFTECmd output descriptions):
  required: ParentPath, FileName, Created0x10, Created0x30
  optional: InUse, IsDirectory, Extension, EntryNumber, LastModified0x10/0x30,
            SI<FN, uSecZeros, Copied
"""
import csv
import re
import sys
from datetime import datetime, timezone

from models import WitnessEvent

try:
    csv.field_size_limit(sys.maxsize)
except OverflowError:
    csv.field_size_limit(2 ** 31 - 1)

REQUIRED_COLUMNS = ("ParentPath", "FileName", "Created0x10", "Created0x30")

EXEC_EXTENSIONS = {
    ".exe", ".dll", ".sys", ".scr", ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse",
    ".wsf", ".hta", ".lnk", ".msi", ".jar", ".com", ".cpl", ".ocx", ".a3x", ".au3",
}

# OS servicing / package stores: files here are copied with preserved timestamps by design,
# so "$SI earlier than $FN" is normal and would bury the real findings.
NOISY_PREFIXES = (
    r"c:\windows\winsxs", r"c:\windows\servicing", r"c:\windows\systemapps",
    r"c:\program files\windowsapps", r"c:\windows\assembly", r"c:\windows\installer",
    r"c:\windows\softwaredistribution", r"c:\windows\system32\driverstore",
    r"c:\windows\system32\catroot", r"c:\windows\immersivecontrolpanel",
)


class MftFormatError(ValueError):
    """The CSV doesn't look like MFTECmd's $MFT output."""


def parse_mft_time(value):
    """'2026-07-22 09:14:48.1234567' -> (aware UTC datetime, fraction digits) or (None, '')."""
    m = re.match(r"^\s*(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2})(?:\.(\d+))?", value or "")
    if not m:
        return None, ""
    try:
        dt = datetime.fromisoformat(f"{m.group(1)}T{m.group(2)}").replace(tzinfo=timezone.utc)
    except ValueError:
        return None, ""
    frac = m.group(3) or ""
    if frac:
        dt = dt.replace(microsecond=int((frac + "000000")[:6]))
    return dt, frac


def _flag(value):
    v = (value or "").strip().lower()
    if v in ("true", "1", "yes"):
        return True
    if v in ("false", "0", "no"):
        return False
    return None


def build_full_path(parent_path: str, file_name: str, drive: str = "C:") -> str:
    """MFTECmd's ParentPath is relative to the volume root ('.\\Users\\x' or '.')."""
    p = (parent_path or "").strip()
    if re.match(r"^[A-Za-z]:", p):
        base = p.rstrip("\\/")
    else:
        rel = "" if p == "." else (p[2:] if p.startswith((".\\", "./")) else p.lstrip("\\/"))
        base = drive.rstrip("\\") + ("\\" + rel.rstrip("\\/") if rel else "")
    return f"{base}\\{file_name}"


def parse_mft_csv(csv_path: str, host: str, drive: str = "C:", include_noisy: bool = False,
                  stats: dict = None) -> list:
    """Returns WitnessEvents (artifact 'mft', event_type 'timestomp_indicator', timestamp = $SI created).
    `stats`, if given, is filled with rows_read / executable_rows / kept / skipped_noisy."""
    stats = stats if stats is not None else {}
    stats.update(rows_read=0, executable_rows=0, skipped_noisy=0, kept=0)
    events = []

    with open(csv_path, newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        missing = [c for c in REQUIRED_COLUMNS if c not in (reader.fieldnames or [])]
        if missing:
            raise MftFormatError(
                f"Not an MFTECmd $MFT CSV - missing column(s) {missing}. Found: {reader.fieldnames}")

        for row in reader:
            stats["rows_read"] += 1
            if _flag(row.get("IsDirectory")):
                continue
            name = row.get("FileName") or ""
            ext = (row.get("Extension") or "").strip().lower()
            if ext and not ext.startswith("."):
                ext = "." + ext
            if not ext:
                dot = name.rfind(".")
                ext = name[dot:].lower() if dot > 0 else ""
            if ext not in EXEC_EXTENSIONS:
                continue
            stats["executable_rows"] += 1

            full_path = build_full_path(row.get("ParentPath"), name, drive)
            if not include_noisy and full_path.lower().startswith(NOISY_PREFIXES):
                stats["skipped_noisy"] += 1
                continue

            si_c, si_frac = parse_mft_time(row.get("Created0x10"))
            fn_c, _ = parse_mft_time(row.get("Created0x30"))
            if si_c is None:
                continue

            # Computed from the timestamps themselves (the CSV flags are only a fallback).
            delta = (fn_c - si_c).total_seconds() if fn_c else None
            si_before_fn = (delta is not None and delta > 0)
            if delta is None:
                si_before_fn = bool(_flag(row.get("SI<FN")))
            usec_zeros = (set(si_frac) == {"0"}) if si_frac else bool(_flag(row.get("uSecZeros")))

            if not (si_before_fn or usec_zeros):
                continue

            si_m, _ = parse_mft_time(row.get("LastModified0x10"))
            fn_m, _ = parse_mft_time(row.get("LastModified0x30"))
            iso = lambda d: d.isoformat() if d else None
            events.append(WitnessEvent(
                full_path=full_path, filename="", sha1=None,
                artifact_type="mft", event_type="timestomp_indicator",
                timestamp=si_c, host=host,
                metadata={
                    "si_created": iso(si_c), "fn_created": iso(fn_c),
                    "si_modified": iso(si_m), "fn_modified": iso(fn_m),
                    "delta_seconds": delta, "si_before_fn": si_before_fn, "usec_zeros": usec_zeros,
                    "in_use": _flag(row.get("InUse")) is not False,
                    "entry_number": row.get("EntryNumber"),
                    "copied_flag": _flag(row.get("Copied")),
                }))
            stats["kept"] += 1

    return events


if __name__ == "__main__":
    from store import init_db, save_events
    if len(sys.argv) < 3:
        sys.exit("usage: python mft_parser.py <mft.csv> <HOSTNAME> [drive, default C:]")
    init_db()
    st = {}
    evs = parse_mft_csv(sys.argv[1], sys.argv[2], sys.argv[3] if len(sys.argv) > 3 else "C:", stats=st)
    print(st)
    print(f"{save_events(evs)} new rows saved")
