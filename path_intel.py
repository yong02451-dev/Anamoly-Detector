"""
Path intelligence: scrape security blogs for the file paths malware and attacker
tools execute from, keep every path tied to the article it came from, and match
those paths against the execution evidence already in the database.

Why provenance matters: a scraper can mis-read prose. So every stored path keeps
its source URL and a short snippet, matches are tiered by how specific they are,
and a match always shows which articles back it - an analyst can check it in
seconds instead of trusting a black box. A wrong extraction can only produce a
(visible, explainable) false positive; it can never suppress a real detection.

Pipeline:  fetch (robots.txt, rate limit)  ->  html_to_text  ->  extract_paths
           ->  normalize (placeholders / env vars)  ->  store  ->  match_intel
"""
import re
import sqlite3
import time
import urllib.error
import urllib.parse
import urllib.request
import urllib.robotparser
from collections import defaultdict
from datetime import datetime, timezone
from html.parser import HTMLParser

DB_PATH = "witness_events.db"
USER_AGENT = "TimelineAnomalyDetector/1.0 (educational DFIR research; extracts file paths only)"
MAX_BYTES = 3_000_000

# ------------------------------------------------------------------ html -> text
class _TextExtractor(HTMLParser):
    _SKIP = {"script", "style", "noscript", "svg", "template"}
    _BREAK = {"p", "br", "li", "tr", "div", "pre", "h1", "h2", "h3", "h4", "h5", "h6",
              "table", "ul", "ol", "blockquote", "section", "article"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts, self.title = [], ""
        self._skip, self._in_title = 0, False

    def handle_starttag(self, tag, attrs):
        if tag in self._SKIP:
            self._skip += 1
        if tag == "title":
            self._in_title = True
        if tag in self._BREAK:
            self.parts.append("\n")

    def handle_endtag(self, tag):
        if tag in self._SKIP and self._skip:
            self._skip -= 1
        if tag == "title":
            self._in_title = False
        if tag in self._BREAK:
            self.parts.append("\n")

    def handle_data(self, data):
        if self._in_title:
            self.title += data
        if not self._skip:
            self.parts.append(data)


def html_to_text(html: str):
    """Returns (title, visible text). Inline tags (code/span/a) never split a path."""
    parser = _TextExtractor()
    parser.feed(html)
    return " ".join(parser.title.split()), "".join(parser.parts)


# ------------------------------------------------------------------ extraction
_EXTS = "exe|dll|sys|scr|ps1|psm1|bat|cmd|vbs|vbe|jse|js|wsf|hta|lnk|msi|jar|py|a3x|au3|com|cpl|ocx"
_PLACEHOLDER = r"(?:<[^<>\\/\r\n]{1,40}>|\[[^\[\]\\/\r\n]{1,40}\])"   # <username>  [Username]
_CH = r"[^\\/:?\"|<>\[\]%\r\n]"                               # '%' excluded: see _SEGMENT
_ENV_SEGMENT = r"%[A-Za-z_][A-Za-z0-9_()]*%(?=\\)"                  # %USERNAME% as a WHOLE folder name
# A '%VAR%' may only be a complete segment. Otherwise prose between two paths
# ("a.ps1 and %LOCALAPPDATA%\\x.dll") gets swallowed into one bogus path.
_SEGMENT = rf"(?:{_ENV_SEGMENT}|(?:{_PLACEHOLDER}|{_CH})+)"
_FILE = r"[\w.\-$@~+#&%!^={}*]+?"

PATH_RE = re.compile(
    r"(?<![A-Za-z0-9])"
    r"(?P<start>[A-Za-z]:|%[A-Za-z_][A-Za-z0-9_()]*%|\$env:[A-Za-z_][A-Za-z0-9_]*)"
    rf"(?P<dirs>(?:\\+{_SEGMENT})*)"
    rf"\\+(?P<file>{_FILE})\.(?P<ext>{_EXTS})(?![A-Za-z0-9_])",
    re.IGNORECASE)

_UNC_ADMIN_SHARE = re.compile(r"\\\\[\w.\-]+\\([A-Za-z])\$(?=\\)")   # \\host\C$\x  ->  C:\x
_EXTENDED_PREFIX = re.compile(r"\\\\\?\\")                            # \\?\C:\x     ->  C:\x

ENV_MAP = {   # environment variable -> canonical (lower-case) location; * = any user
    "appdata": r"c:\users\*\appdata\roaming",
    "localappdata": r"c:\users\*\appdata\local",
    "temp": r"c:\users\*\appdata\local\temp",
    "tmp": r"c:\users\*\appdata\local\temp",
    "userprofile": r"c:\users\*",
    "homepath": r"c:\users\*",
    "programdata": r"c:\programdata",
    "allusersprofile": r"c:\programdata",
    "public": r"c:\users\public",
    "windir": r"c:\windows",
    "systemroot": r"c:\windows",
    "systemdrive": "c:",
    "programfiles": r"c:\program files",
    "programfiles(x86)": r"c:\program files (x86)",
    "commonprogramfiles": r"c:\program files\common files",
}
_USER_WORDS = {"user", "username", "yourusername", "youruser", "victim", "victimuser", "redacted"}


def _unescape(p: str) -> str:
    """JSON/C-style 'C:\\\\Users\\\\x.exe' -> 'C:\\Users\\x.exe' (only when EVERY run is doubled)."""
    runs = re.findall(r"\\+", p)
    if runs and all(len(r) % 2 == 0 for r in runs):
        p = re.sub(r"\\{2}", r"\\", p)
    return p


def normalize_path(raw: str):
    """
    Canonical lower-case form with single backslashes; user names, <placeholders> and
    %USERNAME% become '*'; environment variables are expanded to their usual location.
    Returns None for paths we can't use as an indicator (elided with '...', wildcard
    file name, unknown variable, prose swallowed by the match).
    """
    p = raw.strip().strip("\"'`")
    p = _unescape(p).replace("/", "\\")
    if "..." in p or "\u2026" in p:
        return None

    m = re.match(r"^(%[^%\\]+%|\$env:[A-Za-z_][A-Za-z0-9_]*)(\\.*)$", p, re.IGNORECASE)
    if m:
        name = m.group(1).lower().replace("$env:", "").strip("%")
        if name not in ENV_MAP:
            return None
        p = ENV_MAP[name] + m.group(2)
    elif not re.match(r"^[A-Za-z]:\\", p):
        return None

    raw_segments = p.split("\\")
    segments = [raw_segments[0].lower()]
    for i, seg in enumerate(raw_segments[1:], start=1):
        s = seg.strip()
        prev = segments[-1] if segments else ""
        if s == "":
            if prev == "users" and i < len(raw_segments) - 1:
                segments.append("*")        # user name was lost (e.g. stripped by HTML)
            continue
        low = s.lower()
        if len(s.split()) > 4:
            return None                       # a sentence, not a folder
        if re.fullmatch(r"<[^<>]+>|\[[^\[\]]+\]|\{user(?:name)?\}", s):
            segments.append("*")
        elif prev == "users" and low in _USER_WORDS:
            segments.append("*")
        elif "%" in low:
            if low in ("%username%", "%user%"):
                segments.append("*")
            else:
                return None
        else:
            segments.append(low)

    if len(segments) < 2:
        return None
    filename = segments[-1]
    if "*" in filename or "?" in filename or "." not in filename:
        return None
    return "\\".join(segments)


def extract_paths(text: str, context_chars: int = 90):
    """Returns [(normalized_path, short_snippet)], one entry per distinct path in the text."""
    text = _EXTENDED_PREFIX.sub("", _UNC_ADMIN_SHARE.sub(r"\1:", text))
    seen, out = set(), []
    for m in PATH_RE.finditer(text):
        norm = normalize_path(m.group(0))
        if not norm or norm in seen:
            continue
        seen.add(norm)
        snippet = " ".join(text[max(0, m.start() - context_chars): m.end() + context_chars].split())
        out.append((norm, snippet))
    return out


# ------------------------------------------------------------------ classification
USER_WRITABLE_DIRS = [
    r"c:\users\public", r"c:\programdata", r"c:\windows\temp", r"c:\users\*\appdata",
    r"c:\users\*\downloads", r"c:\users\*\desktop", r"c:\users\*\documents",
    r"c:\users\*\music", r"c:\users\*\pictures", r"c:\users\*\videos", r"c:\perflogs",
    r"c:\$recycle.bin", r"c:\temp", r"c:\tmp",
]
SYSTEM_DIRS = [r"c:\windows", r"c:\program files", r"c:\program files (x86)"]


def pattern_regex(pattern: str, prefix_only: bool = False):
    """'*' matches one-or-more non-backslash characters (a path segment)."""
    body = r"[^\\]+".join(re.escape(part) for part in pattern.split("*"))
    return re.compile(rf"^{body}(?:\\.*)?$" if prefix_only else rf"^{body}$")


def directory_class(directory: str) -> str:
    """'user_writable' | 'system_tool' | 'other' - where a file lives."""
    d = directory.lower()
    for prefix in USER_WRITABLE_DIRS:          # checked first: c:\windows\temp is user-writable
        if pattern_regex(prefix, prefix_only=True).match(d):
            return "user_writable"
    for prefix in SYSTEM_DIRS:
        if pattern_regex(prefix, prefix_only=True).match(d):
            return "system_tool"
    return "other"


def split_path(norm: str):
    directory, _, filename = norm.rpartition("\\")
    return directory, filename


# ------------------------------------------------------------------ storage
def init_intel_db(db_path: str = DB_PATH):
    conn = sqlite3.connect(db_path)
    conn.execute("""CREATE TABLE IF NOT EXISTS intel_sources (
        url TEXT PRIMARY KEY, title TEXT, fetched_at TEXT, status TEXT,
        path_count INTEGER, error TEXT)""")
    conn.execute("""CREATE TABLE IF NOT EXISTS intel_paths (
        id INTEGER PRIMARY KEY AUTOINCREMENT, pattern TEXT NOT NULL, filename TEXT NOT NULL,
        directory TEXT NOT NULL, path_class TEXT NOT NULL, source_url TEXT NOT NULL,
        snippet TEXT, first_seen TEXT NOT NULL, UNIQUE(pattern, source_url))""")
    conn.commit()
    conn.close()


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def ingest_text(url: str, text: str, title: str = "", db_path: str = DB_PATH) -> int:
    """Extract and store the paths in one document. Re-ingesting a URL replaces its rows."""
    init_intel_db(db_path)
    rows = []
    for norm, snippet in extract_paths(text):
        directory, filename = split_path(norm)
        rows.append((norm, filename, directory, directory_class(directory), url, snippet, _now()))
    conn = sqlite3.connect(db_path)
    conn.execute("DELETE FROM intel_paths WHERE source_url = ?", (url,))
    conn.executemany("INSERT OR IGNORE INTO intel_paths (pattern, filename, directory, path_class, "
                     "source_url, snippet, first_seen) VALUES (?,?,?,?,?,?,?)", rows)
    conn.execute("INSERT OR REPLACE INTO intel_sources VALUES (?,?,?,?,?,?)",
                 (url, title, _now(), "ok", len(rows), ""))
    conn.commit()
    conn.close()
    return len(rows)


def _record_failure(url, status, error, db_path):
    init_intel_db(db_path)
    conn = sqlite3.connect(db_path)
    conn.execute("INSERT OR REPLACE INTO intel_sources VALUES (?,?,?,?,?,?)",
                 (url, "", _now(), status, 0, error))
    conn.commit()
    conn.close()


# ------------------------------------------------------------------ polite fetching
class IntelFetchError(Exception):
    pass


def robots_allows(url: str, timeout: float = 10.0) -> bool:
    """RFC 9309: a missing robots.txt (4xx) means allowed; a server error or an
    unreachable host means we don't scrape (be conservative)."""
    parts = urllib.parse.urlsplit(url)
    robots_url = f"{parts.scheme}://{parts.netloc}/robots.txt"
    try:
        req = urllib.request.Request(robots_url, headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read(500_000).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code < 500
    except Exception:
        return False
    rp = urllib.robotparser.RobotFileParser()
    rp.parse(body.splitlines())
    return rp.can_fetch(USER_AGENT, url)


def fetch_page(url: str, timeout: float = 20.0):
    """Returns (title, text). Raises IntelFetchError with a short reason on any refusal."""
    if urllib.parse.urlsplit(url).scheme not in ("http", "https"):
        raise IntelFetchError("only http(s) URLs are supported")
    if not robots_allows(url):
        raise IntelFetchError("blocked by robots.txt")
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT,
                                               "Accept": "text/html,application/xhtml+xml,text/plain"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            ctype = resp.headers.get("Content-Type", "").lower()
            charset = resp.headers.get_content_charset() or "utf-8"
            data = resp.read(MAX_BYTES + 1)
    except urllib.error.HTTPError as e:
        raise IntelFetchError(f"HTTP {e.code}")
    except Exception as e:
        raise IntelFetchError(f"fetch failed: {e}")
    if not any(t in ctype for t in ("html", "text/plain", "xml")):
        raise IntelFetchError(f"unsupported content type ({ctype or 'unknown'})")
    body = data[:MAX_BYTES].decode(charset, errors="replace")
    if "html" in ctype or "xml" in ctype:
        return html_to_text(body)
    return "", body


def read_source_list(path: str):
    """One URL per line; blank lines and '# comments' are ignored."""
    urls = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.split("#", 1)[0].strip()
            if line and line not in urls:
                urls.append(line)
    return urls


def refresh_intel(urls, delay: float = 2.0, db_path: str = DB_PATH, progress=None, sleep=time.sleep):
    """Fetch every URL (rate-limited, robots-aware) and store its paths.
    Returns [{url, status, paths, error}]; one bad URL never stops the rest."""
    init_intel_db(db_path)
    results = []
    for i, url in enumerate(urls):
        if i:
            sleep(delay)
        try:
            title, text = fetch_page(url)
            n = ingest_text(url, text, title, db_path)
            results.append({"url": url, "status": "ok", "paths": n, "error": ""})
        except IntelFetchError as e:
            _record_failure(url, "error", str(e), db_path)
            results.append({"url": url, "status": "error", "paths": 0, "error": str(e)})
        if progress:
            progress(results[-1])
    return results


# ------------------------------------------------------------------ loading + matching
def load_intel(db_path: str = DB_PATH):
    """One entry per distinct path, with every blog that mentions it."""
    init_intel_db(db_path)
    conn = sqlite3.connect(db_path)
    rows = conn.execute("SELECT pattern, filename, directory, path_class, source_url, snippet "
                        "FROM intel_paths ORDER BY pattern").fetchall()
    conn.close()
    grouped = {}
    for pattern, filename, directory, path_class, url, snippet in rows:
        e = grouped.setdefault(pattern, {"pattern": pattern, "filename": filename, "directory": directory,
                                         "path_class": path_class, "sources": [], "snippet": snippet})
        e["sources"].append(url)
    for e in grouped.values():
        e["source_count"] = len(e["sources"])
    return sorted(grouped.values(), key=lambda e: -e["source_count"])


# File names too common in legitimate software to be a signal on their own.
GENERIC_FILENAMES = {
    "setup.exe", "install.exe", "installer.exe", "update.exe", "updater.exe", "uninstall.exe",
    "uninst.exe", "test.exe", "app.exe", "run.exe", "launcher.exe", "main.exe", "start.exe",
    "file.exe", "payload.exe", "sample.exe", "python.exe", "pythonw.exe", "node.exe",
    "java.exe", "javaw.exe", "code.exe",
}


def match_intel(events, intel, min_sources: int = 1, min_name_sources: int = 2,
                include_system_tools: bool = False):
    """
    Compare execution paths seen on hosts with the scraped intelligence.
      exact          the host ran a path an article names (wildcards for user names ok)   50+
      name+location  the host ran a file NAMED in >= min_name_sources articles from a
                     user-writable folder (e.g. a system-binary name running from AppData) 25+
      system_tool    a commonly abused built-in tool ran from its normal path (opt-in; noisy) 10
    Severity rises with the number of independent articles backing the match.
    """
    exact, wild = {}, []
    name_sources, name_entry = defaultdict(set), {}
    for e in intel:
        name_sources[e["filename"]].update(e["sources"])
        name_entry.setdefault(e["filename"], e)
        if e["source_count"] < min_sources:
            continue
        if e["path_class"] == "system_tool" and not include_system_tools:
            continue
        if "*" in e["pattern"]:
            wild.append((pattern_regex(e["pattern"]), e))
        else:
            exact[e["pattern"]] = e

    seen = {}
    for ev in events:
        if ev.full_path:
            seen.setdefault((ev.host, ev.full_path.lower().replace("/", "\\")), []).append(ev)

    findings = []
    for (host, path), evs in seen.items():
        entry = exact.get(path)
        if entry is None:
            entry = next((e for rx, e in wild if rx.match(path)), None)
        tier = None
        if entry is not None:
            tier = "system_tool" if entry["path_class"] == "system_tool" else "exact"
            severity = 10 if tier == "system_tool" else 50 + min(20, 5 * (entry["source_count"] - 1))
            sources = entry["sources"]
        else:
            directory, filename = split_path(path)
            n = len(name_sources.get(filename, ()))
            if (filename not in GENERIC_FILENAMES and n >= min_name_sources
                    and directory_class(directory) == "user_writable"):
                entry = name_entry[filename]
                tier, severity = "name+location", 25 + min(15, 5 * (n - min_name_sources))
                sources = sorted(name_sources[filename])
        if tier is None:
            continue
        findings.append({
            "host": host, "path": path, "tier": tier, "severity": severity,
            "pattern": entry["pattern"], "source_count": len(sources), "sources": sources,
            "snippet": entry["snippet"],
            "artifact_types": sorted({e.artifact_type for e in evs}),
            "last_seen": max(e.timestamp for e in evs),
        })
    findings.sort(key=lambda f: (-f["severity"], f["path"]))
    return findings


if __name__ == "__main__":
    import sys
    urls = read_source_list(sys.argv[1] if len(sys.argv) > 1 else "blog_sources.txt")
    for r in refresh_intel(urls, progress=lambda r: print(f"{r['status']:5} {r['paths']:4} paths  {r['url']}  {r['error']}")):
        pass
    print(f"{len(load_intel())} distinct paths stored")
