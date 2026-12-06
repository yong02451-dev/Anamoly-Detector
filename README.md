# Timeline Anomaly Detector

A Windows DFIR tool that cross-references forensic artifacts to find anti-forensics activity:
execution evidence that exists in some artifacts but is missing from others, cleared logs,
timestomped files, and file paths that security blogs name as abused by malware.

Python + SQLite + a PySide6 desktop GUI. Built and tested against artifacts from a real Windows machine.

## The idea

When a program runs on Windows, several independent artifacts record it in different ways. An attacker
who wipes one (usually the Event Log) rarely cleans all of them. This tool puts every artifact into one
schema, links the records that describe the same file, and scores the contradictions, separating
*suspicious* gaps (missing **and** signs of tampering) from *innocent* ones (the log didn't exist yet).

| Artifact | Collected with | What it contributes |
|---|---|---|
| Event Log (4688, 1102, 104) | `wevtutil` / any `.evtx` | process creation, log-cleared events |
| Sysmon (Event ID 1) | `wevtutil` | process creation with SHA1 and parent |
| Prefetch | PECmd (CSV) | last run time and run count (file name only, no path) |
| ShimCache | AppCompatCacheParser (CSV) | path and an `Executed` flag |
| Amcache | AmcacheParser (CSV) | path, SHA1, PE compile time |
| $MFT | MFTECmd (CSV) | `$STANDARD_INFORMATION` vs `$FILE_NAME` timestamps |

## How it works

```
 .evtx / tool CSVs  ->  parsers  ->  WitnessEvent (one schema)  ->  SQLite
                                                                      |
        correlator (Union-Find on host + path / name / SHA1)  <-------+
                |
     +----------+--------------------+---------------------+
     | anomaly detector      | timestomp detector    | path intelligence
     | (gaps + tamper score) | ($SI/$FN + evidence)  | (blog-scraped paths vs logs)
     +-----------------------+-----------------------+----------------------+
                                     PySide6 GUI
```

## Detections

### 1. Cross-artifact gaps (`anamoly_detector.py`)
Records are linked into one *entity* when they share a host and a path, file name or SHA1, including
transitively, so a renamed binary is still linked through its hash. An entity is investigated only if at
least **two independent artifacts** claim it *executed* (a lone Amcache entry is too weak, since Amcache lists
nearly every file ever seen). Then:

| Evidence | Effect |
|---|---|
| Expected artifact missing (ShimCache, Amcache, Prefetch, Event Log) | base score 20 |
| `log_cleared` (1102/104) within 5 minutes of the latest execution | +40 |
| Sysmon was already running on the host (its first record is earlier than the newest execution evidence) but has no record | +15 |
| Audit policy disabled (state event) | -30 |
| The Event Log didn't exist yet: the host's first 4688 is later than the entity's newest execution evidence | Event Log is no longer counted as missing |

Log start times come from the data itself, not a hardcoded date.

### 2. Log integrity (`evtx_sequence_scanner.py`)
Reads **every** record of an `.evtx`, then checks that each channel's RecordIDs are continuous per host
and channel (channels are numbered independently). A gap means records are missing.

### 3. Timestomping (`mft_parser.py`, `timestomp_detector.py`)
Timestomping tools rewrite `$STANDARD_INFORMATION`; `$FILE_NAME` is written by the kernel. The parser keeps
executables and scripts that show an indicator and skips OS servicing folders (WinSxS and similar). The
detector scores them with the other artifacts. Findings below 20 are hidden.

| Evidence | Points |
|---|---|
| `$SI` created earlier than `$FN` created by at least 60 s | +15 |
| `$SI` created has zero sub-second precision | +10 |
| In a user-writable folder (Temp, AppData, Public, ProgramData, Downloads...) | +10 |
| Same path also shows execution in another artifact | +20 |
| ...and that execution is dated **before** the file's `$SI` created time | +20 |
| `$SI` created is a day or more before the PE compile time (Amcache) | +15 |
| Executed, then deleted | +10 |

Every point is listed in the finding's evidence, because a `$SI`/`$FN` gap alone is common (installers do it).

### 4. Path intelligence (`path_intel.py`)
Scrapes the security blogs listed in `blog_sources.txt` for the paths malware and tools execute from,
stores each path **with its source URL and a snippet**, and matches them against the execution paths in your logs.

- Polite fetching: honours `robots.txt`, waits between requests, identifies itself, skips PDFs and other non-text content.
- Normalizes `<username>`, `%APPDATA%`, `$env:TEMP`, `\\host\C$\...` and escaped backslashes to wildcard patterns.
- Match tiers: **exact** (50, +5 per extra independent article, up to 70), **name in a user-writable folder** (25+,
  needs a file name named by 2+ articles, generic names such as `setup.exe` are ignored), built-in system
  tools (10, off by default).
- A wrong extraction can only cause a visible false positive that shows which articles back it; it can never hide a detection.

## Quick start

```bash
python -m pip install PySide6 python-evtx pytest
python -m pytest -q          # 45 tests, offline
python window.py             # the GUI (run it from the project folder)
```

Developed on Python 3.11. The database is `witness_events.db`, created in the current folder.

**Collect artifacts** (Administrator PowerShell; PECmd, AppCompatCacheParser, AmcacheParser and MFTECmd are
Eric Zimmerman's free tools):

```powershell
wevtutil epl Security Security.evtx
wevtutil epl "Microsoft-Windows-Sysmon/Operational" Sysmon.evtx
PECmd.exe -d C:\Windows\Prefetch --csv .\pecmd
AppCompatCacheParser.exe --csv .\shimcache
AmcacheParser.exe -f C:\Windows\AppCompat\Programs\Amcache.hve --csv .\amcache   # use the UnassociatedFileEntries CSV
MFTECmd.exe -f 'C:\$MFT' --csv .\mft --csvf mft.csv                              # single quotes matter
```

Process-creation events (4688) exist only after auditing is enabled:
`auditpol /set /subcategory:"Process Creation" /success:enable`.

**In the GUI:** `Import` loads each artifact (the host name prompt is pre-filled from the database, so every
artifact of one machine uses the same host). `Intel` imports the MFT CSV and refreshes the blog intelligence.
Tabs: All Events, Anomaly Findings, Log Integrity, Timestomping, Suspicious Paths.

**Try it without real evidence** (use an empty folder so it doesn't mix with real data):

```bash
python synthetic_generator.py     # six scenarios into witness_events.db
python anamoly_detector.py        # tampered host 60, three at 20, explained host 0, clean host absent
```
`sample_mft_output.csv` is a small synthetic MFTECmd-format file for trying the MFT import.

## Layout

```
models.py                WitnessEvent schema + normalization (host, SHA1, path case)
time_utils.py            FILETIME / epoch -> UTC
store.py                 SQLite: bulk insert, duplicate skipping, host cleanup
correlator.py            Union-Find entity grouping, host-window lookups, RecordID gap check
anamoly_detector.py      cross-artifact gap detection and scoring
timestomp_detector.py    $SI/$FN scoring with cross-artifact evidence
path_intel.py            blog fetching, path extraction, matching
eventlogparser.py  sysmon_parser.py  prefetch_parser.py  shimcache_parser.py
amcache_parser.py  evtx_sequence_scanner.py  mft_parser.py
window.py  gui_extras.py PySide6 GUI
synthetic_generator.py   six hand-built scenarios
blog_sources.txt  sample_mft_output.csv
test_core.py  test_intel_mft.py
```

## What real data taught the design

- **Normalize identity.** One machine appeared under three host names (`TheFlash`, `THEFLASH`, a leftover
  placeholder) and Sysmon wrote SHA1s in upper case while Amcache used lower case, so artifacts silently
  never linked. Host, SHA1 and path case are now normalized in one place.
- **Execution is not presence.** Treating "ShimCache saw the file" as execution made nearly every file on the
  machine look anomalous; the two-artifact gate fixed that.
- **A log can't be missing what predates it.** Without per-host log start times, everything older than the
  audit policy looked like tampering.
- **State vs event.** "Was auditing on?" is a standing fact, so it is looked up as "latest state before time T",
  not as a ±5 minute window like a log clear.
- **Fast, repeatable imports.** One transaction per import and a unique index, so re-importing an export adds nothing.

## Validation status

| Component | Tested on |
|---|---|
| Five artifact parsers, correlation, anomaly scoring | artifacts from the author's own Windows machine (about 2,000 events), the six synthetic scenarios, unit tests |
| RecordID gap scan | a real Security log (continuous) and unit tests with injected gaps |
| Timestomp detection | unit tests and a synthetic MFTECmd-format file; **not yet run on a real $MFT** |
| Path intelligence | unit tests, a local HTTP server, path formats seen in public reports; **not yet run against the live blog list** |

## Known limitations

- Entities link on file name as well as path, so copies of the same file name on one host merge into one
  entity (Prefetch only records names).
- ShimCache's timestamp is the file's modified time and Amcache's is when its key was written, so "newest
  execution evidence" is approximate; an old binary re-run later could be treated as predating a log.
- The audit-policy check works, but no parser collects that policy yet; only the synthetic scenarios produce it.
- Prefetch has no launch path; only the latest run time is read.
- No DLL-load (Sysmon Event ID 7) analysis. The RecordID gap check catches only a narrow class of tampering.
- Scores are heuristic points, not probabilities. Expect to tune the `$SI`/`$FN` threshold on a real machine.
- Blog text is unstructured. Path extraction can misread prose, so always check the article behind a match.

## Repo hygiene

`witness_events.db` and the exports contain real host names, paths and command lines. They are in
`.gitignore` and must not be committed. Don't commit credentials.

## Credits

Eric Zimmerman's PECmd, AppCompatCacheParser, AmcacheParser and MFTECmd; [python-evtx](https://github.com/williballenthin/python-evtx); PySide6.
