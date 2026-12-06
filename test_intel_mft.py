"""
Tests for path intelligence (scraping/extraction/matching) and MFT timestomp detection.
    python -m pytest -q
Everything runs offline: the fetch tests talk to a tiny HTTP server on localhost.
"""
import csv
import http.server
import os
import threading
from datetime import datetime, timedelta, timezone

import pytest

import path_intel as pi
from models import WitnessEvent
from mft_parser import MftFormatError, build_full_path, parse_mft_csv, parse_mft_time
from timestomp_detector import detect_timestomping

HERE = os.path.dirname(os.path.abspath(__file__))
T0 = datetime(2026, 7, 22, 12, 0, tzinfo=timezone.utc)


def paths(text):
    return [p for p, _ in pi.extract_paths(text)]


# ============================================================ extraction / normalization
def test_user_placeholders_become_wildcards():
    assert paths(r"C:\Users\<username>\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\Drivers.js") == \
        [r"c:\users\*\appdata\roaming\microsoft\windows\start menu\programs\startup\drivers.js"]
    assert paths(r"C:\Users\user\AppData\Local\Temp\a.dll") == [r"c:\users\*\appdata\local\temp\a.dll"]


def test_escaped_backslashes_and_lost_user_names():
    assert paths(r'wscript C:\\ProgramData\\Cypher\\Drivers.js') == [r"c:\programdata\cypher\drivers.js"]
    assert paths(r"C:\\Users\\\\AppData\\Local\\Temp\\x.exe") == [r"c:\users\*\appdata\local\temp\x.exe"]


def test_environment_variables_are_expanded():
    got = paths(r"%APPDATA%\a\b.exe then $env:TEMP\l.ps1 and %LOCALAPPDATA%\Temp\c.dll")
    assert got == [r"c:\users\*\appdata\roaming\a\b.exe",
                   r"c:\users\*\appdata\local\temp\l.ps1",
                   r"c:\users\*\appdata\local\temp\c.dll"]


def test_unc_admin_share_and_extended_prefix():
    assert paths(r"copy \\10.0.0.5\C$\ProgramData\stage\tool.exe now") == [r"c:\programdata\stage\tool.exe"]
    assert paths(r"\\?\C:\Users\Public\a.dll") == [r"c:\users\public\a.dll"]


def test_unusable_paths_are_skipped():
    assert paths(r"C:\Users\user\AppData\Local\...\nbveek.exe") == []          # elided
    assert paths(r"hunt C:\Users\*\Desktop\*.msi") == []                       # wildcard file name
    assert paths(r"%UNKNOWNVAR%\x.exe") == []
    assert paths(r"-include:C:\windows\system32\config\SYSTEM,C:\Temp\noext") == []   # no file extension


def test_prose_between_paths_is_not_swallowed():
    assert paths(r"moved from C:\Windows\Temp\ then executed C:\Users\Public\evil.exe quietly") == \
        [r"c:\users\public\evil.exe"]
    assert paths(r"a.ps1 saved at $env:TEMP\l.ps1 and also %LOCALAPPDATA%\Temp\c.dll") == \
        [r"c:\users\*\appdata\local\temp\l.ps1", r"c:\users\*\appdata\local\temp\c.dll"]


def test_json_is_not_mistaken_for_js_and_stream_suffix_is_dropped():
    assert paths(r"C:\Users\x\AppData\Roaming\AppState.json and C:\Users\x\AppData\Roaming\run.js") == \
        [r"c:\users\x\appdata\roaming\run.js"]
    assert paths(r"C:\Users\x\AppData\Local\Temp\n.exe:Zone.Identifier") == [r"c:\users\x\appdata\local\temp\n.exe"]


def test_html_to_text_keeps_paths_whole_and_ignores_scripts():
    title, text = pi.html_to_text(
        "<html><head><title>Post</title></head><body><p>Dropped <code>C:\\Users\\Public\\</code><code>run.exe</code>"
        "<script>var a='C:\\\\no\\\\x.exe'</script></p></body></html>")
    assert title == "Post"
    assert paths(text) == [r"c:\users\public\run.exe"]


def test_directory_classification():
    assert pi.directory_class(r"c:\users\public") == "user_writable"
    assert pi.directory_class(r"c:\users\kumar\appdata\local\temp") == "user_writable"
    assert pi.directory_class(r"c:\windows\temp") == "user_writable"      # beats the c:\windows rule
    assert pi.directory_class(r"c:\windows\system32") == "system_tool"
    assert pi.directory_class(r"c:\rbne\dxqu") == "other"


# ============================================================ storage + matching
def test_ingest_is_idempotent_and_counts_independent_sources(tmp_path):
    db = str(tmp_path / "i.db")
    text = r"seen at C:\Users\Public\evil.exe and C:\Users\Public\evil.exe again"
    assert pi.ingest_text("http://a/1", text, db_path=db) == 1             # deduped inside the document
    pi.ingest_text("http://a/1", text, db_path=db)                          # re-ingest replaces, never doubles
    pi.ingest_text("http://b/2", text, db_path=db)
    intel = pi.load_intel(db)
    assert len(intel) == 1 and intel[0]["source_count"] == 2
    assert intel[0]["sources"] == ["http://a/1", "http://b/2"]


def ev(path, host="PC1", art="sysmon", secs=0):
    return WitnessEvent(full_path=path, filename="", sha1=None, artifact_type=art, event_type="execution",
                        timestamp=T0 + timedelta(seconds=secs), host=host)


def make_intel(tmp_path, docs):
    db = str(tmp_path / "m.db")
    for url, text in docs.items():
        pi.ingest_text(url, text, db_path=db)
    return pi.load_intel(db)


def test_exact_match_with_user_wildcard_and_severity_by_source_count(tmp_path):
    doc = r"payload at C:\Users\<user>\AppData\Roaming\eliqykz\client32.exe"
    one = make_intel(tmp_path, {"http://a": doc})
    f = pi.match_intel([ev(r"C:\Users\Kumar\AppData\Roaming\eliqykz\client32.exe")], one)
    assert len(f) == 1 and f[0]["tier"] == "exact" and f[0]["severity"] == 50 and f[0]["sources"] == ["http://a"]
    many = make_intel(tmp_path, {"http://a": doc, "http://b": doc, "http://c": doc})
    assert pi.match_intel([ev(r"C:\Users\Kumar\AppData\Roaming\eliqykz\client32.exe")], many)[0]["severity"] == 60


def test_nothing_matches_unrelated_paths(tmp_path):
    intel = make_intel(tmp_path, {"http://a": r"C:\ProgramData\evil\a.exe"})
    assert pi.match_intel([ev(r"C:\Windows\System32\notepad.exe")], intel) == []


def test_name_in_user_writable_folder_needs_two_sources(tmp_path):
    one = make_intel(tmp_path, {"http://a": r"fake C:\Windows\System32\svchost.exe"})
    two = make_intel(tmp_path, {"http://a": r"fake C:\Windows\System32\svchost.exe",
                                "http://b": r"real C:\Windows\System32\svchost.exe"})
    sneaky = ev(r"C:\Users\kumar\AppData\Local\Temp\svchost.exe")
    assert pi.match_intel([sneaky], one) == []
    f = pi.match_intel([sneaky], two)
    assert len(f) == 1 and f[0]["tier"] == "name+location" and f[0]["severity"] == 25
    # the genuine binary in System32 must NOT be flagged
    assert pi.match_intel([ev(r"C:\Windows\System32\svchost.exe")], two) == []


def test_generic_names_and_system_tools_are_quiet_by_default(tmp_path):
    docs = {"http://a": r"C:\Windows\System32\certutil.exe and C:\Users\Public\setup.exe",
            "http://b": r"C:\Windows\System32\certutil.exe and C:\ProgramData\setup.exe"}
    intel = make_intel(tmp_path, docs)
    assert pi.match_intel([ev(r"C:\Windows\System32\certutil.exe"),
                           ev(r"C:\Users\kumar\AppData\Local\Temp\setup.exe")], intel) == []
    loud = pi.match_intel([ev(r"C:\Windows\System32\certutil.exe")], intel, include_system_tools=True)
    assert loud[0]["tier"] == "system_tool" and loud[0]["severity"] == 10


def test_findings_merge_artifacts_per_host_and_path(tmp_path):
    intel = make_intel(tmp_path, {"http://a": r"C:\Users\Public\evil.exe"})
    f = pi.match_intel([ev(r"C:\Users\Public\evil.exe", art="amcache"), ev(r"c:\users\public\EVIL.exe", art="sysmon", secs=9),
                        ev(r"C:\Users\Public\evil.exe", host="PC2")], intel)
    assert len(f) == 2
    pc1 = [x for x in f if x["host"] == "PC1"][0]
    assert pc1["artifact_types"] == ["amcache", "sysmon"]


# ============================================================ polite fetching (localhost server)
class _Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        pages = {
            "/robots.txt": ("text/plain", "User-agent: *\nDisallow: /private/\n"),
            "/ok.html": ("text/html; charset=utf-8", "<title>Good</title><p>Run <code>C:\\Users\\Public\\x.exe</code></p>"),
            "/private/no.html": ("text/html", "<p>C:\\Users\\Public\\secret.exe</p>"),
            "/file.pdf": ("application/pdf", "%PDF"),
        }
        if self.path in pages:
            ctype, body = pages[self.path]
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.end_headers()
            self.wfile.write(body.encode())
        else:
            self.send_response(404)
            self.end_headers()


@pytest.fixture
def server():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def test_refresh_respects_robots_skips_unsupported_and_survives_failures(server, tmp_path):
    db = str(tmp_path / "f.db")
    urls = [server + "/ok.html", server + "/private/no.html", server + "/file.pdf", server + "/missing.html"]
    slept = []
    res = pi.refresh_intel(urls, delay=2.0, db_path=db, sleep=slept.append)
    by = {r["url"].rsplit("/", 1)[-1]: r for r in res}
    assert by["ok.html"]["status"] == "ok" and by["ok.html"]["paths"] == 1
    assert "robots" in by["no.html"]["error"]
    assert "unsupported" in by["file.pdf"]["error"]
    assert "404" in by["missing.html"]["error"]
    assert slept == [2.0, 2.0, 2.0]                                    # rate limited between requests
    assert [e["pattern"] for e in pi.load_intel(db)] == [r"c:\users\public\x.exe"]   # blocked page stored nothing


def test_read_source_list_ignores_comments_and_duplicates(tmp_path):
    p = tmp_path / "s.txt"
    p.write_text("# header\nhttp://a/1  # inline\n\nhttp://a/1\nhttp://b/2\n")
    assert pi.read_source_list(str(p)) == ["http://a/1", "http://b/2"]


# ============================================================ MFT parsing
def test_time_parsing_and_path_building():
    dt, frac = parse_mft_time("2026-07-22 09:14:48.1234567")
    assert (dt.year, dt.microsecond, frac) == (2026, 123456, "1234567")
    assert parse_mft_time("garbage") == (None, "")
    assert build_full_path(r".\Users\x", "a.exe") == r"C:\Users\x\a.exe"
    assert build_full_path(".", "a.exe") == r"C:\a.exe"
    assert build_full_path(r".hidden\y", "a.exe") == r"C:\.hidden\y\a.exe"
    assert build_full_path(r".\Temp", "a.exe", "D:") == r"D:\Temp\a.exe"


def test_sample_csv_keeps_only_real_candidates():
    stats = {}
    evs = parse_mft_csv(os.path.join(HERE, "sample_mft_output.csv"), "demo-pc", stats=stats)
    assert sorted(e.filename for e in evs) == ["payload.dll", "vendor.exe", "winhelper.exe"]
    assert stats["skipped_noisy"] == 1 and stats["kept"] == 3
    stomped = [e for e in evs if e.filename == "winhelper.exe"][0]
    assert stomped.full_path == r"C:\Users\demo\AppData\Local\Temp\winhelper.exe"
    assert stomped.metadata["usec_zeros"] and stomped.metadata["si_before_fn"] and stomped.host == "DEMO-PC"
    assert [e for e in evs if e.filename == "payload.dll"][0].metadata["in_use"] is False


def test_wrong_csv_fails_with_a_clear_message(tmp_path):
    p = tmp_path / "x.csv"
    p.write_text("a,b\n1,2\n")
    with pytest.raises(MftFormatError) as e:
        parse_mft_csv(str(p), "pc")
    assert "ParentPath" in str(e.value)


# ============================================================ timestomp scoring
def mft(path, si, fn, usec=False, in_use=True, host="PC1"):
    si_dt, fn_dt = datetime.fromisoformat(si).replace(tzinfo=timezone.utc), datetime.fromisoformat(fn).replace(tzinfo=timezone.utc)
    delta = (fn_dt - si_dt).total_seconds()
    return WitnessEvent(full_path=path, filename="", sha1=None, artifact_type="mft", event_type="timestomp_indicator",
                        timestamp=si_dt, host=host,
                        metadata={"si_created": si_dt.isoformat(), "fn_created": fn_dt.isoformat(), "delta_seconds": delta,
                                  "si_before_fn": delta > 0, "usec_zeros": usec, "in_use": in_use})


def run(path, artifacts=(), **kw):
    return detect_timestomping([mft(path, **kw)] + list(artifacts))


TEMP_EXE = r"C:\Users\kumar\AppData\Local\Temp\winhelper.exe"


def test_si_fn_gap_alone_in_a_system_folder_is_not_reported():
    assert run(r"C:\Program Files\Vendor\v.exe", si="2024-05-01T08:00:00", fn="2026-07-01T09:00:00") == []


def test_classic_stomp_in_temp_is_reported_with_every_reason():
    f = run(TEMP_EXE, si="2019-03-04T10:00:00", fn="2026-07-20T14:22:31", usec=True)[0]
    assert f["severity"] == 35 and set(f["indicators"]) == {"SI<FN", "uSecZeros", "user-writable"}
    assert len(f["evidence"]) == 3


def test_tiny_si_fn_gaps_are_ignored():
    assert run(TEMP_EXE, si="2026-07-20T14:22:00", fn="2026-07-20T14:22:20") == []


def test_execution_in_another_artifact_raises_severity():
    amcache = ev(TEMP_EXE, art="amcache", secs=0)                    # runs at T0 = 2026-07-22
    f = run(TEMP_EXE, [amcache], si="2019-03-04T10:00:00", fn="2026-07-20T14:22:31", usec=True)[0]
    assert "executed" in f["indicators"] and f["severity"] == 55 and "ran-before-created" not in f["indicators"]


def test_execution_dated_before_the_file_existed_is_flagged():
    early = WitnessEvent(full_path=TEMP_EXE, filename="", sha1=None, artifact_type="sysmon", event_type="execution",
                         timestamp=datetime(2026, 7, 1, tzinfo=timezone.utc), host="PC1")
    f = run(TEMP_EXE, [early], si="2026-07-10T00:00:00", fn="2026-07-20T00:00:00", usec=True)[0]
    assert "ran-before-created" in f["indicators"] and f["severity"] == 75


def test_prefetch_matches_by_file_name_and_other_hosts_never_leak():
    pf = WitnessEvent(full_path=None, filename="winhelper.exe", sha1=None, artifact_type="prefetch",
                      event_type="execution", timestamp=T0, host="PC1")
    other_host = ev(TEMP_EXE, host="PC2", art="amcache")
    f = run(TEMP_EXE, [pf, other_host], si="2019-03-04T10:00:00", fn="2026-07-20T14:22:31", usec=True)[0]
    assert "executed" in f["indicators"] and len(f["members"]) == 2


def test_deleted_executed_file_and_compile_time_check():
    am = WitnessEvent(full_path=TEMP_EXE, filename="", sha1=None, artifact_type="amcache", event_type="execution",
                      timestamp=T0, host="PC1", metadata={"link_date": "2025-06-01 00:00:00"})
    f = run(TEMP_EXE, [am], si="2019-03-04T10:00:00", fn="2026-07-20T14:22:31", usec=True, in_use=False)[0]
    assert {"deleted", "created-before-compiled"} <= set(f["indicators"])
