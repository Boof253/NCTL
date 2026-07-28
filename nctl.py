#!/usr/bin/env python3
"""
NCTL — Nessus Control Toolkit
==============================
An interactive, menu-driven toolkit for working with a Nessus Professional
/ Manager instance: exporting and consolidating scan results, launching,
scheduling, and copying scans, and cross-referencing results against a
Versa Maestro portal export. No CLI flags — everything is driven from the
in-terminal menu. Login happens once at startup, before the main menu ever
appears, and stays alive for the whole session (no re-prompting between
menu options, no logout until you actually choose Exit).

Main Menu
---------
  1. Export Pipeline   — submenu covering the phases below
  2. Single Folder     — pick one scan folder, then pick specific scans in
                         it, and run the export pipeline on just those
  3. Scan Launcher     — find scans (browse/list-all/search), launch now
  4. Scan Scheduler    — find scans, set a native recurring Nessus schedule
  5. Scan Copier       — find scans, copy them (+ only the latest run's
                         results, not the full history) into another folder
  6. Settings          — export format, PDF chapters, output dir, etc.
  7. Exit              — logs out of Nessus and quits

Export Pipeline submenu
------------------------
  Phase 1  Export      : Download every completed scan as xlsx and/or pdf,
                         mirroring the folder structure.
  Phase 2  Consolidate : Merge all per-scan xlsx/pdf files per folder into
                         one consolidated xlsx (Summary + Breakdown +
                         Findings) and one merged pdf per folder. Optionally
                         cross-references a portal export file:
                           • .xlsx (Versa Maestro export) — matches devices
                             by IP across every sheet in the file (any
                             number of sheets) and injects OssPack Version /
                             SPack Version / SPack Release Date next to each
                             matched Host in the Findings sheet.
                           • .txt (pasted Versa portal summary) — populates
                             Director/OSSPack versions and a vuln-name table.
  Phase 3  Sort/Clean  : Copy all consolidated xlsx → flat xls/ folder,
                         pdf → flat pdf/ folder (no subfolders). Then for
                         every xlsx: deduplicate findings and write a
                         severity count table into Summary.
  Maestro Lookup       : Re-runs the Phase 2 IP-matching pass against VA
                         report xlsx files that already exist on disk — no
                         export/consolidate needed, just point it at any
                         folder plus a Maestro portal export.

Other features
--------------
  • creds.mfp           — drop a creds.mfp file next to this script
                          (ip="", port="", username="", password="") to
                          skip the login prompt entirely; on a failed
                          auto-login you're offered a retry or manual entry.
  • Session logging     — every run's full console output (including
                          progress bars and tracebacks) is mirrored to
                          <output-dir>/logs/session_<timestamp>.log.
  • Back navigation     — the multi-step wizards (Scan Launcher/Scheduler/
                          Copier, Single Folder) accept 'b'/'back' at every
                          prompt instead of forcing a restart.

Output layout:
  nessus_report_<YYYYMMDD>_<HHMMSS>/    ← default output dir (timestamped per run)
  ├── logs/
  │   └── session_<timestamp>.log
  ├── <Folder A>/                       ← per-scan files (phase 1)
  │   ├── ScanA_20250511.xlsx
  │   └── ScanA_20250511.pdf
  ├── consolidated_reports/             ← phase 2 output
  │   ├── <Folder A>/
  │   │   ├── Folder A_consolidated.xlsx
  │   │   └── Folder A_consolidated.pdf
  ├── xls/                              ← phase 3: flat, all xlsx here
  │   ├── Folder A_consolidated.xlsx
  │   └── Folder B_consolidated.xlsx
  └── pdf/                              ← phase 3: flat, all pdf here
      ├── Folder A_consolidated.pdf
      └── Folder B_consolidated.pdf

Requirements:
    pip3 install requests openpyxl pypdf tqdm
"""

import csv
import getpass
import io
import os
import re
import shutil
import signal
import sys
import time
import requests
from collections import defaultdict
from datetime import datetime

from openpyxl import Workbook, load_workbook
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter

try:
    from tqdm import tqdm
    HAS_TQDM = True
except ImportError:
    HAS_TQDM = False

requests.packages.urllib3.disable_warnings(
    requests.packages.urllib3.exceptions.InsecureRequestWarning
)

# ══════════════════════════════════════════════════════════════════════════════
# CONSTANTS & STYLES
# ══════════════════════════════════════════════════════════════════════════════
SEVERITY_ORDER   = ["Critical", "High", "Medium", "Low", "Info", "None"]
SEVERITY_DISPLAY = ["Critical", "High", "Medium", "Low", "Info"]   # no None in tables
SEVERITY_COLORS = {
    "Critical": ("9B0000", "FFFFFF"),
    "High":     ("C00000", "FFFFFF"),
    "Medium":   ("E26B0A", "FFFFFF"),
    "Low":      ("FFD700", "000000"),
    "Info":     ("4472C4", "FFFFFF"),
    "None":     ("D9D9D9", "000000"),
}

_thin        = Side(style="thin", color="CCCCCC")
THIN_BORDER  = Border(left=_thin, right=_thin, top=_thin, bottom=_thin)
HEADER_FILL  = PatternFill("solid", start_color="1F4E79")
HEADER_FONT  = Font(bold=True, color="FFFFFF", name="Arial", size=10)
TITLE_FONT   = Font(bold=True, color="1F4E79", name="Arial", size=13)
SUBTEXT_FONT = Font(italic=True, color="595959", name="Arial", size=9)
NORMAL_FONT  = Font(name="Arial", size=9)
BOLD_FONT    = Font(bold=True, name="Arial", size=10)

PDF_CHAPTER_OPTIONS = {
    "1": ("vuln_hosts_summary", "Executive / Hosts Summary"),
    "2": ("vuln_by_host",       "Vulnerabilities by Host  [default]"),
    "3": ("vuln_by_plugin",     "Vulnerabilities by Plugin"),
    "4": ("remediations",       "Remediations"),
    "5": ("compliance_exec",    "Compliance Executive Summary"),
    "6": ("compliance",         "Compliance Detail"),
}

DEDUP_KEY_HEADERS = ["Plugin ID", "Host", "Risk", "Name", "Plugin Name", "Port", "Protocol"]

# Columns to exclude from xlsx output — not useful for analysts, speeds up export
EXCLUDED_COLUMNS = {"Plugin ID", "Protocol", "Synopsis", "See Also"}


# Standard cell alignment for all data cells in Findings sheets (built once, reused)
_DATA_ALIGN_OBJ = Alignment(horizontal="center", vertical="center", wrap_text=True)


# ══════════════════════════════════════════════════════════════════════════════
# LOGGING — mirror everything printed (including progress bars/tracebacks) to
# a file under <output_dir>/logs/, in addition to the console.
# ══════════════════════════════════════════════════════════════════════════════
class _Tee:
    """A write-target that fans writes out to multiple underlying streams —
    used to duplicate stdout/stderr into a log file without changing any of
    the print()/tqdm calls elsewhere in the script."""
    def __init__(self, *streams):
        self.streams = streams

    def write(self, data):
        for s in self.streams:
            try:
                s.write(data)
                s.flush()
            except Exception:
                pass

    def flush(self):
        for s in self.streams:
            try:
                s.flush()
            except Exception:
                pass

    def isatty(self):
        return any(getattr(s, "isatty", lambda: False)() for s in self.streams)


def setup_session_logging(cfg):
    """
    Mirrors all stdout/stderr for this run — every printed line, progress
    bar, and traceback — into <output_dir>/logs/session_<timestamp>.log,
    in addition to the normal console output. Returns the log file path.
    """
    logs_dir = os.path.join(cfg["output_dir"], "logs")
    os.makedirs(logs_dir, exist_ok=True)
    ts       = datetime.now().strftime("%Y%m%d_%H%M%S")
    log_path = os.path.join(logs_dir, f"session_{ts}.log")
    log_file = open(log_path, "a", encoding="utf-8")
    log_file.write(f"{'=' * 80}\n")
    log_file.write(f"NCTL (Nessus Control Toolkit) session started {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
    log_file.write(f"{'=' * 80}\n")
    log_file.flush()

    sys.stdout = _Tee(sys.stdout, log_file)
    sys.stderr = _Tee(sys.stderr, log_file)
    return log_path


# ══════════════════════════════════════════════════════════════════════════════
# PROGRESS BAR HELPERS
# ══════════════════════════════════════════════════════════════════════════════
class _BarStub:
    def update(self, n=1):        pass
    def set_postfix_str(self, s): pass
    def set_description(self, s): pass
    def write(self, s):           print(s)
    def close(self):              pass
    def __enter__(self):          return self
    def __exit__(self, *a):       pass


def make_bar(total, desc, position=0, colour="cyan", unit="item", leave=None):
    if HAS_TQDM:
        return tqdm(
            total=total, desc=desc, position=position,
            leave=(position == 0) if leave is None else leave,
            colour=colour, unit=unit,
            bar_format="{l_bar}{bar}| {n_fmt}/{total_fmt} {unit} [{elapsed}<{remaining}]",
        )
    return _BarStub()


def wait_until_ready(desc, poll_fn, poll_sec, max_polls):
    bar = make_bar(max_polls, desc, position=1, colour="yellow", unit="s")
    for _ in range(max_polls):
        if poll_fn():
            bar.update(max_polls); bar.close(); return True
        bar.update(1); time.sleep(poll_sec)
    bar.close(); return False


# ══════════════════════════════════════════════════════════════════════════════
# SHARED STYLE / UTIL HELPERS
# ══════════════════════════════════════════════════════════════════════════════
def safe_name(name):
    return re.sub(r'[\\/*?:"<>|]', "_", name).strip()


def strip_copy_of(name):
    """Remove leading 'Copy of ' (any case, any amount) from a name."""
    return re.sub(r'(?i)^(copy of\s+)+', "", name).strip()


def divider(char="═", width=64):
    print(char * width)


BACK = "__BACK__"   # sentinel returned by ask() when the user types b/back


def ask(prompt, default=None, secret=False, allow_back=False):
    tag     = "  ['b'=back]" if allow_back else ""
    display = f"{prompt}{tag} [{default}]: " if default else f"{prompt}{tag}: "
    try:
        val = getpass.getpass(display) if secret else input(display).strip()
    except (EOFError, KeyboardInterrupt):
        print(); return default or ""
    if allow_back and val.strip().lower() in ("b", "back"):
        return BACK
    return val if val else (default or "")


def parse_number_selection(raw, max_n):
    """
    Parses input like '1,3,5' or '1-4' or '1,3-5,8' into a sorted list of
    valid 1-based indices within [1, max_n]. Returns [] if nothing valid.
    """
    raw = raw.strip()
    if not raw:
        return []
    if raw.lower() == "all":
        return list(range(1, max_n + 1))

    result = set()
    for part in raw.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            bounds = part.split("-", 1)
            if len(bounds) == 2 and bounds[0].strip().isdigit() and bounds[1].strip().isdigit():
                lo, hi = int(bounds[0]), int(bounds[1])
                if lo > hi:
                    lo, hi = hi, lo
                for n in range(lo, hi + 1):
                    if 1 <= n <= max_n:
                        result.add(n)
        elif part.isdigit():
            n = int(part)
            if 1 <= n <= max_n:
                result.add(n)
    return sorted(result)


def ask_choice(prompt, choices, default=None):
    print(f"\n  {prompt}")
    for i, (key, label) in enumerate(choices, 1):
        marker = "  ◄" if default and key == default else ""
        print(f"    {i}. {label}{marker}")
    default_idx = str(next((i for i, (k, _) in enumerate(choices, 1) if k == default), 1))
    while True:
        raw = ask("  Choice", default=default_idx)
        if raw.isdigit() and 1 <= int(raw) <= len(choices):
            return choices[int(raw) - 1][0]
        print(f"  ✗ Enter a number between 1 and {len(choices)}")


def order_fields(fieldnames):
    """
    Ensure column order in Findings sheet:
      - All normal columns first (as Nessus returns them, minus excluded)
      - Plugin Output forced to last column
    """
    fnames = list(fieldnames)
    if "Plugin Output" in fnames:
        fnames.remove("Plugin Output")
        fnames.append("Plugin Output")
    return fnames


_SEV_FILL_CACHE: dict = {}

def sev_fill(sev):
    """Cached — PatternFill/Font are expensive to construct; cache by severity."""
    if sev not in _SEV_FILL_CACHE:
        bg, fg = SEVERITY_COLORS.get(sev, ("FFFFFF", "000000"))
        _SEV_FILL_CACHE[sev] = (
            PatternFill("solid", start_color=bg),
            Font(color=fg, name="Arial", size=9),
        )
    return _SEV_FILL_CACHE[sev]


def style_header_row(ws, row_num, ncols):
    for c in range(1, ncols + 1):
        cell = ws.cell(row=row_num, column=c)
        cell.fill      = HEADER_FILL
        cell.font      = HEADER_FONT
        cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
        cell.border    = THIN_BORDER


def autofit(ws, max_width=58):
    for col_cells in ws.columns:
        col_letter = get_column_letter(col_cells[0].column)
        max_len    = max((len(str(c.value or "")) for c in col_cells), default=8)
        ws.column_dimensions[col_letter].width = min(max_len + 3, max_width)


def sev_sort_key(sev_val):
    sev = (sev_val or "None").strip()
    return SEVERITY_ORDER.index(sev) if sev in SEVERITY_ORDER else len(SEVERITY_ORDER)


def count_severities(rows, risk_key="Risk"):
    """
    Count unique vulnerabilities per severity — matches Nessus UI exactly.
    Nessus UI counts unique Plugin IDs per severity, NOT per-host rows.
    e.g. one plugin affecting 34 hosts = 1 High finding in Nessus UI.
    Falls back to plain row-count if Plugin ID column is absent.
    """
    counts = {s: 0 for s in SEVERITY_ORDER}
    seen   = set()   # (plugin_id, severity) already counted
    for row in rows:
        sev       = (row.get(risk_key) or "None").strip()
        plugin_id = str(row.get("Plugin ID", "") or "").strip()
        if plugin_id:
            key = (plugin_id, sev)
            if key in seen:
                continue
            seen.add(key)
        if sev in counts:
            counts[sev] += 1
    return counts


# ══════════════════════════════════════════════════════════════════════════════
# NESSUS API
# ══════════════════════════════════════════════════════════════════════════════
def _raise_detailed(r, url):
    """Raises with Nessus's actual error-body message (e.g. a specific
    permission reason) instead of just the generic HTTP reason phrase."""
    if not r.ok:
        try:
            detail = r.json().get("error", "") or r.text
        except Exception:
            detail = r.text
        raise requests.exceptions.HTTPError(
            f"{r.status_code} error for {url} — {detail or 'no detail'}", response=r
        )


def _get(url, hdrs):
    r = requests.get(url, verify=False, headers=hdrs)
    _raise_detailed(r, url)
    return r

def _post(url, hdrs, data=None):
    r = requests.post(url, verify=False, headers=hdrs, json=data or {})
    _raise_detailed(r, url)
    return r

def _delete(url, hdrs):
    requests.delete(url, verify=False, headers=hdrs)

def _put(url, hdrs, data=None):
    r = requests.put(url, verify=False, headers=hdrs, json=data or {})
    _raise_detailed(r, url)
    return r


def get_api_token(base_url):
    """
    Extract the X-API-Token from nessus6.js.
    Nessus Professional requires this token on all state-changing requests
    (PUT, POST for scan edits) — without it, those return 412.
    The token is embedded as a static string in the JS bundle.
    """
    try:
        r = requests.get(f"{base_url}/nessus6.js", verify=False)
        match = re.search(r'[Kk]ey\s*[=:]\s*["\']([0-9a-fA-F-]{36})["\']', r.text)
        if not match:
            # broader fallback pattern
            match = re.search(r'"([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})"', r.text)
        if match:
            return match.group(1)
    except Exception:
        pass
    return ""


CREDS_FILENAME = "creds.mfp"


def _creds_file_path():
    """Looks for creds.mfp sitting next to this script (not the CWD)."""
    try:
        script_dir = os.path.dirname(os.path.abspath(__file__))
    except NameError:
        script_dir = os.getcwd()
    return os.path.join(script_dir, CREDS_FILENAME)


def parse_creds_file(path):
    """
    Parses a simple creds.mfp file:
        ip=""
        port=""
        username=""
        password=""
    Returns {"ip":.., "port":.., "username":.., "password":..} (values
    default to "" if a line is missing). Returns {} if the file can't be
    read at all.
    """
    result = {"ip": "", "port": "", "username": "", "password": ""}
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            text = f.read()
    except Exception:
        return {}
    for m in re.finditer(r'(?im)^\s*(ip|port|username|password)\s*=\s*"([^"]*)"\s*$', text):
        result[m.group(1).lower()] = m.group(2)
    return result


def nessus_login(base_url, username, password):
    r = requests.post(f"{base_url}/session", verify=False,
                      headers={"Content-Type": "application/json"},
                      json={"username": username, "password": password})
    r.raise_for_status()
    token     = r.json()["token"]
    api_token = get_api_token(base_url)
    hdrs = {
        "X-Cookie":     f"token={token}",
        "X-API-Token":  api_token,
        "Content-Type": "application/json",
    }
    return hdrs, token


def nessus_logout(base_url, token):
    try:
        _delete(f"{base_url}/session", {"X-Cookie": f"token={token}"})
    except Exception:
        pass   # best-effort logout


def nessus_ensure_login(cfg):
    """
    Return (hdrs, token) for the current session.
    If not logged in yet (or session expired):
      - If creds.mfp exists next to the script with usable ip/username, log
        in with it automatically — no prompt. On failure, show the error and
        offer to retry the file (e.g. after fixing it) or switch to manual
        entry.
      - Otherwise, prompt for credentials as before.
    Stores hdrs+token in cfg so subsequent calls reuse the same session.
    """
    # Probe existing session
    if cfg.get("_hdrs") and cfg.get("_token"):
        try:
            _get(f"{cfg['base_url']}/session", cfg["_hdrs"])
            return cfg["_hdrs"], cfg["_token"]   # still valid
        except Exception:
            pass   # session expired — fall through to re-login

    creds_path = _creds_file_path()

    while os.path.isfile(creds_path):
        creds = parse_creds_file(creds_path)
        if not (creds.get("ip") and creds.get("username")):
            print(f"  ⚠  {CREDS_FILENAME} found but missing 'ip'/'username' — falling back to manual login.")
            break

        server = creds["ip"]
        port   = creds.get("port") or "8834"
        user   = creds["username"]
        passwd = creds.get("password", "")
        cfg.update({"server": server, "port": port, "user": user, "passwd": passwd,
                    "base_url": f"https://{server}:{port}"})
        print(f"\n  Found {CREDS_FILENAME} — logging in as '{user}' @ {server}:{port} ...")

        try:
            hdrs, token = nessus_login(cfg["base_url"], cfg["user"], cfg["passwd"])
            cfg["_hdrs"]  = hdrs
            cfg["_token"] = token
            _SCAN_CACHE.pop(cfg.get("base_url", ""), None)
            return hdrs, token
        except Exception as e:
            print(f"  ✗ Login failed using {CREDS_FILENAME}: {e}")
            next_step = ask_choice("What would you like to do?",
                                    [("retry", "Try again with creds.mfp"),
                                     ("manual", "Enter credentials manually")],
                                    default="retry")
            if next_step == "manual":
                break   # fall through to the manual flow below
            # else: loop and retry the creds file (e.g. after fixing it)

    # Manual entry (either no creds.mfp, it's unusable, or the user opted out of it)
    collect_nessus_creds(cfg)
    try:
        hdrs, token = nessus_login(cfg["base_url"], cfg["user"], cfg["passwd"])
    except Exception as e:
        raise RuntimeError(f"Login failed: {e}")
    cfg["_hdrs"]  = hdrs
    cfg["_token"] = token
    _SCAN_CACHE.pop(cfg.get("base_url", ""), None)   # clear stale cache on login
    return hdrs, token


_SCAN_CACHE: dict = {}   # {base_url: (folders, scans)} — cleared on login

def fetch_scans(base_url, hdrs, force_refresh=False):
    """Fetch scans list with session-level cache. Pass force_refresh=True after launching scans."""
    if not force_refresh and base_url in _SCAN_CACHE:
        return _SCAN_CACHE[base_url]
    data    = _get(f"{base_url}/scans", hdrs).json()
    folders = {f["id"]: f["name"] for f in data.get("folders", [])}
    result  = folders, data.get("scans") or []
    _SCAN_CACHE[base_url] = result
    return result


def list_folders_with_counts(base_url, hdrs):
    """Returns [(folder_name, scan_count), ...] sorted alphabetically."""
    folders, scans = fetch_scans(base_url, hdrs)
    counts = defaultdict(int)
    for scan in scans:
        fid = scan.get("folder_id")
        counts[folders.get(fid, f"folder_{fid}")] += 1
    return sorted(counts.items(), key=lambda x: x[0].lower())


def list_folders_with_ids(base_url, hdrs):
    """Returns [(folder_id, folder_name, scan_count), ...] sorted alphabetically — used
    wherever a destination folder_id is actually needed (e.g. copying a scan)."""
    folders, scans = fetch_scans(base_url, hdrs)
    counts = defaultdict(int)
    for scan in scans:
        counts[scan.get("folder_id")] += 1
    result = [(fid, fname, counts.get(fid, 0)) for fid, fname in folders.items()]
    return sorted(result, key=lambda x: x[1].lower())


def list_scans_in_folder(base_url, hdrs, folder_name):
    """Returns [(scan_id, scan_name, status), ...] for scans in the given folder, sorted by name."""
    folders, scans = fetch_scans(base_url, hdrs)
    matched = [
        (s["id"], s.get("name", f"scan_{s['id']}"), s.get("status", "unknown"))
        for s in scans
        if folders.get(s.get("folder_id"), f"folder_{s.get('folder_id')}") == folder_name
    ]
    return sorted(matched, key=lambda x: x[1].lower())


def list_all_scans(base_url, hdrs):
    """Returns [(scan_id, scan_name, status, folder_name), ...] for every scan on the server, sorted by name."""
    folders, scans = fetch_scans(base_url, hdrs)
    result = [
        (s["id"], s.get("name", f"scan_{s['id']}"), s.get("status", "unknown"),
         folders.get(s.get("folder_id"), f"folder_{s.get('folder_id')}"))
        for s in scans
    ]
    return sorted(result, key=lambda x: x[1].lower())


def search_scans(base_url, hdrs, keyword):
    """
    Returns [(scan_id, scan_name, status, folder_name), ...] whose name
    contains at least one of the given keywords (case-insensitive, OR logic).
    Accepts either a single term or multiple comma-separated terms, e.g.
    "VA" or "VA, PT, prod" — matches are deduplicated and kept name-sorted.
    """
    terms = [t.strip().lower() for t in keyword.split(",") if t.strip()]
    if not terms:
        return []
    return [s for s in list_all_scans(base_url, hdrs) if any(t in s[1].lower() for t in terms)]


def export_scan_nessus_file(base_url, hdrs, scan_id, scan_name, history_id=None):
    """
    Export a scan (or one specific history entry of it) as a raw .nessus
    XML file — this is the only export format that carries actual scan
    RESULTS, not just findings tables. Pass history_id to grab exactly one
    run instead of whatever Nessus considers "current".
    """
    payload = {"format": "nessus"}
    if history_id is not None:
        payload["history_id"] = history_id
    r = _post(f"{base_url}/scans/{scan_id}/export", hdrs, payload)
    file_id, token_val = r.json()["file"], r.json().get("token", "")
    if not wait_until_ready(
        f"    ⏳ .nessus  [{scan_name[:28]}]",
        lambda: _get(f"{base_url}/scans/{scan_id}/export/{file_id}/status", hdrs).json().get("status") == "ready",
        2, 120
    ): raise TimeoutError(f".nessus export timed out (scan {scan_id})")
    return _download_export(base_url, hdrs, scan_id, file_id, token_val).content


def get_latest_history_id(base_url, hdrs, scan_id):
    """
    Returns (history_id, human_readable_date) for a scan's most recent
    completed/imported run, or (None, None) if the scan has no history yet
    (e.g. it's never been launched).
    """
    data    = _get(f"{base_url}/scans/{scan_id}", hdrs).json()
    history = data.get("history") or []
    if not history:
        return None, None
    latest = max(history, key=lambda h: h.get("last_modification_date", 0) or 0)
    ts     = latest.get("last_modification_date")
    desc   = datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S") if ts else "unknown date"
    return latest.get("history_id"), desc


def upload_file_to_nessus(base_url, hdrs, file_bytes, filename):
    """Uploads raw bytes to Nessus's staging area (POST /file/upload) and
    returns the server-side filename to reference in a subsequent import."""
    upload_hdrs = {k: v for k, v in hdrs.items() if k.lower() != "content-type"}
    files = {"Filedata": (filename, file_bytes, "text/xml")}
    r = requests.post(f"{base_url}/file/upload", verify=False, headers=upload_hdrs, files=files)
    r.raise_for_status()
    return r.json().get("fileuploaded")


def import_scan_file(base_url, hdrs, uploaded_filename, folder_id=None):
    """Imports a previously-uploaded .nessus file as a brand-new scan (with
    whatever single run's results were embedded in that file)."""
    payload = {"file": uploaded_filename, "password": ""}
    if folder_id is not None:
        payload["folder_id"] = folder_id
    r = _post(f"{base_url}/scans/import", hdrs, payload)
    return r.json()


def rename_scan(base_url, hdrs, scan_id, new_name):
    r = _put(f"{base_url}/scans/{scan_id}", hdrs, {"settings": {"name": new_name}})
    return r.json() if r.content else {}


def _extract_scan_info(resp_json):
    """Nessus sometimes nests the scan object under a 'scan' key and
    sometimes returns it at the top level, depending on the endpoint."""
    if isinstance(resp_json, dict) and isinstance(resp_json.get("scan"), dict):
        return resp_json["scan"]
    return resp_json if isinstance(resp_json, dict) else {}


def copy_scan_with_latest_history(base_url, hdrs, scan_id, scan_name, folder_id=None):
    """
    Copies a scan AND its most recent run's results — nothing more.
    Nessus's native /scans/{id}/copy only duplicates the configuration with
    zero results, so instead this:
      1. Finds the scan's most recent history entry.
      2. Exports just that one run as a .nessus file (not the full history —
         keeps this fast and small).
      3. Uploads it back to Nessus and imports it as a brand-new scan.
      4. Renames the import to match Nessus's usual "Copy of ..." convention.
    The original scan and every bit of its history are left untouched.
    Falls back to a plain config-only copy if the scan has never been run.
    Returns (new_scan_dict, history_date_or_None).
    """
    history_id, history_desc = get_latest_history_id(base_url, hdrs, scan_id)

    if history_id is None:
        new_scan = _extract_scan_info(copy_scan(base_url, hdrs, scan_id, folder_id=folder_id))
        return new_scan, None

    nessus_bytes = export_scan_nessus_file(base_url, hdrs, scan_id, scan_name, history_id=history_id)
    uploaded     = upload_file_to_nessus(base_url, hdrs, nessus_bytes, f"{safe_name(scan_name)}.nessus")
    imported     = _extract_scan_info(import_scan_file(base_url, hdrs, uploaded, folder_id=folder_id))

    new_id   = imported.get("id") or imported.get("scan_id")
    new_name = f"Copy of {strip_copy_of(scan_name)}"
    if new_id:
        try:
            rename_scan(base_url, hdrs, new_id, new_name)
            imported["name"] = new_name
        except Exception:
            pass   # cosmetic only — the copy itself already succeeded

    return imported, history_desc


def launch_scan(base_url, hdrs, scan_id):
    """Trigger an immediate scan run. Returns the scan_uuid of the launched run."""
    r = _post(f"{base_url}/scans/{scan_id}/launch", hdrs, {})
    return r.json().get("scan_uuid", "")


def copy_scan(base_url, hdrs, scan_id, folder_id=None):
    """
    Copy a scan via Nessus's native POST /scans/{id}/copy. This creates a
    brand-new scan (new scan_id) — the original is left completely untouched.
    Pass folder_id to land the copy directly in a specific folder; omit it
    to copy into the same folder as the source scan.
    NOTE: this endpoint copies configuration ONLY — no results/history come
    along. Use copy_scan_with_latest_history() if you want the latest run's
    results carried over too.
    Returns the new scan's JSON object.
    """
    payload = {}
    if folder_id is not None:
        payload["folder_id"] = folder_id
    r = _post(f"{base_url}/scans/{scan_id}/copy", hdrs, payload)
    return r.json()


def set_scan_schedule(base_url, hdrs, scan_id, rrule, starttime, timezone="Asia/Kolkata"):
    """
    Enable Nessus-native recurring schedule on a scan via PUT /scans/{id}.
    Fetches existing scan settings first and merges schedule fields on top so
    Nessus does not reject the request for missing required fields or move the
    scan out of its folder.
    """
    freq_match  = re.search(r'FREQ=([A-Z]+)', rrule)
    launch_freq = freq_match.group(1) if freq_match else "MONTHLY"

    if "INTERVAL=" not in rrule:
        rrule = re.sub(r'(FREQ=[A-Z]+)', r'\1;INTERVAL=1', rrule, count=1)

    # Fetch full current scan details — carry ALL existing settings forward
    current  = _get(f"{base_url}/scans/{scan_id}", hdrs).json()
    info     = current.get("info", {})
    existing = current.get("settings", {})

    merged_settings = dict(existing)
    merged_settings.setdefault("name",         info.get("name", ""))
    merged_settings.setdefault("text_targets", info.get("targets", ""))
    merged_settings.setdefault("description",  info.get("description", ""))
    # Keep folder_id — omitting it moves the scan to "My Scans"
    folder_id = info.get("folder_id") or existing.get("folder_id")
    if folder_id is not None:
        merged_settings["folder_id"] = folder_id

    merged_settings.update({
        "enabled":       True,
        "launch":        launch_freq,
        "rrules":        rrule,
        "starttime":     starttime,
        "timezone":      timezone,
        "schedule_scan": "yes",
    })

    r = requests.put(f"{base_url}/scans/{scan_id}", verify=False,
                     headers=hdrs, json={"settings": merged_settings})
    if not r.ok:
        try:    detail = r.json().get("error", "") or r.text
        except: detail = r.text
        raise requests.exceptions.HTTPError(
            f"{r.status_code} — {detail or 'no detail'}", response=r)
    return r.json() if r.content else {}


# ── RRULE builder — guided menu, no need to memorize iCal syntax ──────────────
WEEKDAY_CODES = {
    "1": ("MO", "Monday"),    "2": ("TU", "Tuesday"),  "3": ("WE", "Wednesday"),
    "4": ("TH", "Thursday"),  "5": ("FR", "Friday"),   "6": ("SA", "Saturday"),
    "7": ("SU", "Sunday"),
}


def build_rrule_interactive():
    """
    Walks the user through building an iCal RRULE string for a Nessus schedule.
    Returns (rrule_string, human_description), or BACK if the user backs out
    of the frequency menu (any sub-prompt backing out just re-shows that menu).
    """
    while True:
        print()
        print("  How often should this scan run?")
        print("    1. Daily")
        print("    2. Weekly (on a specific weekday)")
        print("    3. Monthly — on a specific date (e.g. 21st of every month)")
        print("    4. Monthly — on the Nth weekday (e.g. 3rd Sunday of every month)")
        freq_choice = ask("  Choice", default="3", allow_back=True)
        if freq_choice == BACK:
            return BACK

        if freq_choice == "1":
            return "FREQ=DAILY", "Every day"

        if freq_choice == "2":
            print()
            for k, (code, label) in WEEKDAY_CODES.items():
                print(f"    {k}. {label}")
            wd = ask("  Day of week", default="7", allow_back=True)
            if wd == BACK: continue
            code, label = WEEKDAY_CODES.get(wd, ("SU", "Sunday"))
            return f"FREQ=WEEKLY;BYDAY={code}", f"Every week on {label}"

        if freq_choice == "3":
            day = ask("  Day of month (1-31)", default="21", allow_back=True)
            if day == BACK: continue
            try:
                day_int = max(1, min(31, int(day)))
            except ValueError:
                day_int = 21
            return f"FREQ=MONTHLY;BYMONTHDAY={day_int}", f"Every month on day {day_int}"

        if freq_choice == "4":
            print()
            print("    Which occurrence?")
            print("      1. 1st    2. 2nd    3. 3rd    4. 4th    5. Last")
            nth_raw = ask("    Choice", default="3", allow_back=True)
            if nth_raw == BACK: continue
            nth_map = {"1": "1", "2": "2", "3": "3", "4": "4", "5": "-1"}
            nth = nth_map.get(nth_raw, "3")
            nth_label = {"1": "1st", "2": "2nd", "3": "3rd", "4": "4th", "-1": "last"}[nth]

            print()
            for k, (code, label) in WEEKDAY_CODES.items():
                print(f"    {k}. {label}")
            wd = ask("  Day of week", default="7", allow_back=True)
            if wd == BACK: continue
            code, label = WEEKDAY_CODES.get(wd, ("SU", "Sunday"))

            return f"FREQ=MONTHLY;BYDAY={nth}{code}", f"Every month on the {nth_label} {label}"

        print("  ✗ Enter a number between 1 and 4")


def build_starttime_interactive(default_hour="20", default_minute="00"):
    """
    Ask for the time-of-day the scan should kick off at, and the anchor date.
    Returns (starttime_str, human_desc), or BACK if the user backs out at the
    date prompt (backing out of hour/minute just re-asks from the date).
    """
    while True:
        print()
        today = datetime.now()
        date_str = ask("  Anchor start date (YYYY-MM-DD) — first occurrence on/after this date",
                       default=today.strftime("%Y-%m-%d"), allow_back=True)
        if date_str == BACK:
            return BACK
        hour = ask("  Hour (24h, 0-23)", default=default_hour, allow_back=True)
        if hour == BACK: continue
        minute = ask("  Minute (0-59)", default=default_minute, allow_back=True)
        if minute == BACK: continue

        try:
            date_part = datetime.strptime(date_str.strip(), "%Y-%m-%d")
        except ValueError:
            print("  ⚠  Invalid date, using today.")
            date_part = today

        try:
            h = max(0, min(23, int(hour)))
        except ValueError:
            h = 20
        try:
            m = max(0, min(59, int(minute)))
        except ValueError:
            m = 0

        starttime = date_part.strftime("%Y%m%d") + f"T{h:02d}{m:02d}00"
        human     = f"{date_part.strftime('%Y-%m-%d')} at {h:02d}:{m:02d}"
        return starttime, human


def _download_export(base_url, hdrs, scan_id, file_id, token_val):
    try:    return _get(f"{base_url}/scans/{scan_id}/export/{file_id}/download", hdrs)
    except: return _get(f"{base_url}/tokens/{token_val}/download", hdrs)


def export_scan_csv(base_url, hdrs, scan_id, scan_name):
    r = _post(f"{base_url}/scans/{scan_id}/export", hdrs, {"format": "csv"})
    file_id, token_val = r.json()["file"], r.json().get("token", "")
    if not wait_until_ready(
        f"    ⏳ CSV  [{scan_name[:32]}]",
        lambda: _get(f"{base_url}/scans/{scan_id}/export/{file_id}/status", hdrs).json().get("status") == "ready",
        2, 120
    ): raise TimeoutError(f"CSV export timed out (scan {scan_id})")
    return _download_export(base_url, hdrs, scan_id, file_id, token_val).text


def export_scan_pdf(base_url, hdrs, scan_id, scan_name, chapters):
    r = _post(f"{base_url}/scans/{scan_id}/export", hdrs, {"format": "pdf", "chapters": chapters})
    file_id, token_val = r.json()["file"], r.json().get("token", "")
    if not wait_until_ready(
        f"    ⏳ PDF  [{scan_name[:32]}]",
        lambda: _get(f"{base_url}/scans/{scan_id}/export/{file_id}/status", hdrs).json().get("status") == "ready",
        3, 180
    ): raise TimeoutError(f"PDF export timed out (scan {scan_id})")
    return _download_export(base_url, hdrs, scan_id, file_id, token_val).content


# ══════════════════════════════════════════════════════════════════════════════
# PER-SCAN EXCEL BUILDER  (Phase 1)
# ══════════════════════════════════════════════════════════════════════════════
def _write_scan_summary(wb, scan_name, scan_id, folder_name, status, rows, fieldnames):
    ws = wb.create_sheet("Summary")
    counts = count_severities(rows)   # unique-plugin counts, matches Nessus UI
    hosts  = set()
    for row in rows:
        h = row.get("Host", "") or row.get("IP Address", "")
        if h: hosts.add(h)

    unique_total = sum(counts[s] for s in SEVERITY_ORDER if s != "None")

    ws.column_dimensions["A"].width = 22
    ws.column_dimensions["B"].width = 40
    ws["A1"] = strip_copy_of(scan_name);  ws["A1"].font = TITLE_FONT;  ws.merge_cells("A1:B1")
    ws["A2"] = f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"
    ws["A2"].font = SUBTEXT_FONT;  ws.merge_cells("A2:B2")
    ws.append([])

    for k, v in [("Scan ID", str(scan_id)), ("Scan Name", strip_copy_of(scan_name)),
                 ("Folder", folder_name), ("Status", status),
                 ("Unique Hosts", str(len(hosts))),
                 ("Unique Vulnerabilities", str(unique_total)),
                 ("Total Rows (all hosts)", str(len(rows)))]:
        r = ws.max_row + 1
        ws.cell(row=r, column=1, value=k).font = BOLD_FONT
        ws.cell(row=r, column=2, value=v).font  = NORMAL_FONT

    # Severity count table — unique plugins, matches Nessus UI
    ws.append([])
    ws.append(["Severity", "Unique Plugins"])
    style_header_row(ws, ws.max_row, 2)
    for sev in SEVERITY_ORDER:
        r = ws.max_row + 1
        c1 = ws.cell(row=r, column=1, value=sev)
        c2 = ws.cell(row=r, column=2, value=counts[sev])
        fill, font = sev_fill(sev)
        for cell in (c1, c2):
            cell.fill = fill;  cell.font = font;  cell.border = THIN_BORDER
        c2.alignment = Alignment(horizontal="center")


def _write_findings_sheet(wb, rows, fieldnames):
    ws = wb.create_sheet("Findings")
    if not fieldnames:
        ws["A1"] = "No data";  return

    # Fix column order: Plugin Output last
    fnames  = order_fields(fieldnames)
    sev_idx = fnames.index("Risk") + 1 if "Risk" in fnames else None

    ws.append(fnames);  style_header_row(ws, 1, len(fnames));  ws.freeze_panes = "A2"

    # Sort by severity only — Critical first, regardless of file name
    for row in sorted(rows, key=lambda r: sev_sort_key(r.get("Risk", "None"))):
        ws.append([row.get(f, "") for f in fnames])
        rn = ws.max_row
        ws.row_dimensions[rn].height = 40   # comfortable height for wrapped text
        for c in range(1, len(fnames) + 1):
            cell           = ws.cell(row=rn, column=c)
            cell.font      = NORMAL_FONT
            cell.border    = THIN_BORDER
            cell.alignment = _DATA_ALIGN_OBJ
        if sev_idx:
            fill, font = sev_fill((row.get("Risk") or "None").strip())
            ws.cell(row=rn, column=sev_idx).fill = fill
            ws.cell(row=rn, column=sev_idx).font = font
    autofit(ws)


def build_scan_excel(scan_name, scan_id, folder_name, status, csv_text):
    wb = Workbook();  wb.remove(wb.active)
    rows, fieldnames = [], []
    if csv_text:
        reader = csv.DictReader(io.StringIO(csv_text))
        all_fields = reader.fieldnames or []
        # Drop unwanted columns — Plugin ID, Protocol, Synopsis, See Also
        fieldnames = [f for f in all_fields if f not in EXCLUDED_COLUMNS]
        # Filter Risk=None at source; strip excluded columns from each row
        rows = [
            {k: v for k, v in r.items() if k not in EXCLUDED_COLUMNS}
            for r in reader
            if str(r.get("Risk", "") or "").strip().lower() not in ("none", "", "n/a", "-")
        ]
    _write_scan_summary(wb, scan_name, scan_id, folder_name, status, rows, fieldnames)
    _write_findings_sheet(wb, rows, fieldnames)
    return wb, rows, fieldnames


# ══════════════════════════════════════════════════════════════════════════════
# CONSOLIDATED EXCEL BUILDER  (Phase 2)
# ══════════════════════════════════════════════════════════════════════════════
def read_findings_from_xlsx(xlsx_path):
    try:
        wb = load_workbook(xlsx_path, read_only=True, data_only=True)
    except Exception as e:
        print(f"\n  ✗ Cannot open {os.path.basename(xlsx_path)}: {e}"); return [], []
    ws_name = next((n for n in wb.sheetnames if n.lower() == "findings"), None)
    if not ws_name: wb.close(); return [], []
    raw = list(wb[ws_name].iter_rows(values_only=True));  wb.close()
    if not raw: return [], []
    all_fields = [str(h) if h is not None else "" for h in raw[0]]
    # Drop excluded columns; determine indices to keep
    keep_idx   = [i for i, h in enumerate(all_fields) if h not in EXCLUDED_COLUMNS]
    fieldnames = [all_fields[i] for i in keep_idx]
    # Determine Risk column index (within kept columns) for filtering
    risk_idx   = next((i for i, h in enumerate(all_fields) if h.lower() in ("risk", "severity", "risk level")), None)
    rows = []
    for r in raw[1:]:
        risk_val = str(r[risk_idx] or "").strip().lower() if risk_idx is not None else ""
        if risk_val in ("none", "", "n/a", "-"):
            continue
        rows.append({all_fields[i]: (str(r[i]) if r[i] is not None else "") for i in keep_idx})
    return fieldnames, rows


def build_consolidated_excel(folder_name, file_data, portal_data=None):
    """file_data: list of (filename, fieldnames, rows)"""
    wb = Workbook();  wb.remove(wb.active)
    all_rows, per_file_counts = [], []
    seen_fields, seen_set = [], set()

    for fname, fieldnames, rows in file_data:
        for f in fieldnames:
            if f not in seen_set: seen_fields.append(f);  seen_set.add(f)
        counts  = count_severities(rows)
        # Strip "Copy of" prefix for clean display in File Name column
        display_name = strip_copy_of(fname)
        for row in rows:
            row["File Name"] = display_name;  all_rows.append(row)
        per_file_counts.append({"file": display_name, **counts})

    final_fields = ["File Name"] + [f for f in seen_fields if f != "File Name"]
    all_rows.sort(key=lambda r: (r.get("File Name", ""), sev_sort_key(r.get("Risk", "None"))))

    total_counts = {s: sum(fc[s] for fc in per_file_counts) for s in SEVERITY_ORDER}
    # Unique-plugin total across all files (for header line)
    unique_total = sum(total_counts[s] for s in SEVERITY_ORDER if s != "None")

    # ── Summary sheet ──────────────────────────────────────────────────────
    ws = wb.create_sheet("Summary")

    # Column widths
    ws.column_dimensions["A"].width = 8    # # column
    ws.column_dimensions["B"].width = 65   # vuln names
    ws.column_dimensions["C"].width = 45   # Closure Comments

    # Title — no "Generated:" label, no extra info next to scan count
    ws["A1"] = f"{folder_name} — Consolidated Scan Summary"
    ws["A1"].font = TITLE_FONT
    ws.merge_cells("A1:C1")
    ws["A2"] = f"{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}   |   Scans: {len(file_data)}"
    ws["A2"].font = SUBTEXT_FONT
    ws.merge_cells("A2:C2")
    ws.append([])

    # ── Block A: Version info (from portal file if provided) ───────────────
    pd = portal_data or {}
    dir_ver  = pd.get("director_version", "")
    osp_ver  = pd.get("osspack_version",  "")
    if dir_ver or osp_ver:
        ws.cell(row=ws.max_row + 1, column=1, value="Version Information").font = Font(
            bold=True, color="1F4E79", name="Arial", size=11)
        for label, value in [("Director Version", dir_ver), ("OSSPack Version", osp_ver)]:
            r = ws.max_row + 1
            c1 = ws.cell(row=r, column=1, value=label)
            c2 = ws.cell(row=r, column=2, value=value)
            c1.font = BOLD_FONT;  c1.border = THIN_BORDER
            c2.font = NORMAL_FONT;  c2.border = THIN_BORDER
        ws.append([])
        ws.append([])

    # ── Block B: Unique vulnerability names + Closure Comments ─────────────
    # Collect unique names from findings (deduplicated by exact name string)
    sev_rank = {s: i for i, s in enumerate(SEVERITY_ORDER)}
    name_sev: dict = {}   # name → worst severity seen (for sort only)
    name_col = next((f for f in ["Name", "Plugin Name"] if f in seen_set), None)
    if name_col:
        for row in all_rows:
            name = str(row.get(name_col, "") or "").strip()
            sev  = str(row.get("Risk", "") or "").strip()
            if not name:
                continue
            cur_rank = sev_rank.get(name_sev.get(name, "None"), 999)
            new_rank = sev_rank.get(sev, 999)
            if new_rank < cur_rank:
                name_sev[name] = sev

    # Merge portal-file names that aren't already in the findings
    for pn in pd.get("vuln_names", []):
        if pn not in name_sev:
            name_sev[pn] = "Unknown"

    # Sort: severity order first, then alphabetically — no duplicates possible
    sorted_vulns = sorted(
        name_sev.items(),
        key=lambda x: (sev_rank.get(x[1], 998), x[0].lower())
    )

    vuln_hdr_row = ws.max_row + 1
    vuln_headers = ["#", "Unique Vulnerability Name", "Closure Comments"]
    ws.append(vuln_headers)
    style_header_row(ws, vuln_hdr_row, len(vuln_headers))

    for idx, (vname, _vsev) in enumerate(sorted_vulns, start=1):
        r = ws.max_row + 1
        c_num = ws.cell(row=r, column=1, value=idx)
        c_num.font      = NORMAL_FONT
        c_num.border    = THIN_BORDER
        c_num.alignment = Alignment(horizontal="center", vertical="center")
        c_name = ws.cell(row=r, column=2, value=vname)
        c_name.font      = NORMAL_FONT
        c_name.border    = THIN_BORDER
        c_name.alignment = Alignment(horizontal="left", vertical="center", wrap_text=True)
        c_com = ws.cell(row=r, column=3, value="")
        c_com.font      = NORMAL_FONT
        c_com.border    = THIN_BORDER
        c_com.alignment = Alignment(horizontal="left", vertical="center", wrap_text=True)
        ws.row_dimensions[r].height = 30

    # Freeze panes below the vuln table header for easy scrolling
    ws.freeze_panes = f"A{vuln_hdr_row + 1}"

    # ── Breakdown sheet — Scan Severity Breakdown table ─────────────────────
    ws_bd = wb.create_sheet("Breakdown")
    ws_bd.column_dimensions["A"].width = 55
    ws_bd.column_dimensions["B"].width = 14
    for i in range(len(SEVERITY_DISPLAY)):
        ws_bd.column_dimensions[get_column_letter(3 + i)].width = 12

    ws_bd["A1"] = f"{folder_name} — Scan Severity Breakdown"
    ws_bd["A1"].font = TITLE_FONT
    ncols_hdr = 2 + len(SEVERITY_DISPLAY)
    ws_bd.merge_cells(f"A1:{get_column_letter(ncols_hdr)}1")
    ws_bd["A2"] = f"Unique Vulnerabilities: {unique_total}   |   Total Rows: {len(all_rows)}"
    ws_bd["A2"].font = SUBTEXT_FONT
    ws_bd.merge_cells(f"A2:{get_column_letter(ncols_hdr)}2")
    ws_bd.append([])

    headers = ["File Name", "Unique Plugins"] + SEVERITY_DISPLAY
    ws_bd.append(headers);  style_header_row(ws_bd, ws_bd.max_row, len(headers))

    for fc in per_file_counts:
        row_vals = [fc["file"], sum(fc[s] for s in SEVERITY_DISPLAY)]
        for sev in SEVERITY_DISPLAY: row_vals.append(fc[sev])
        ws_bd.append(row_vals);  rn = ws_bd.max_row
        ws_bd.cell(row=rn, column=1).font   = NORMAL_FONT
        ws_bd.cell(row=rn, column=1).border = THIN_BORDER
        ws_bd.cell(row=rn, column=2).font   = BOLD_FONT
        ws_bd.cell(row=rn, column=2).border = THIN_BORDER
        ws_bd.cell(row=rn, column=2).alignment = Alignment(horizontal="center")
        for col_off, sev in enumerate(SEVERITY_DISPLAY, start=3):
            cell = ws_bd.cell(row=rn, column=col_off)
            fill, font = sev_fill(sev)
            cell.fill = fill;  cell.font = font;  cell.border = THIN_BORDER
            cell.alignment = Alignment(horizontal="center")

    # Totals row
    ws_bd.append([])
    total_row = ["TOTAL", sum(total_counts[s] for s in SEVERITY_DISPLAY)] + [total_counts[s] for s in SEVERITY_DISPLAY]
    ws_bd.append(total_row);  rn = ws_bd.max_row
    for c in range(1, len(total_row) + 1):
        cell = ws_bd.cell(row=rn, column=c)
        cell.font = Font(bold=True, name="Arial", size=10, color="FFFFFF")
        cell.fill = HEADER_FILL;  cell.border = THIN_BORDER
        cell.alignment = Alignment(horizontal="center")
    ws_bd.freeze_panes = "A5"

    # ── Findings sheet ─────────────────────────────────────────────────────
    ws2 = wb.create_sheet("Findings")
    if not final_fields or not all_rows:
        ws2["A1"] = "No findings data.";  return wb

    # Fix column order: Plugin Output last
    final_fields = order_fields(final_fields)
    sev_col = final_fields.index("Risk") + 1       if "Risk"      in final_fields else None
    fn_col  = final_fields.index("File Name") + 1  if "File Name" in final_fields else None

    ws2.append(final_fields);  style_header_row(ws2, 1, len(final_fields));  ws2.freeze_panes = "A2"

    # Sort by severity only — Critical first across all files
    all_rows.sort(key=lambda r: sev_sort_key(r.get("Risk", "None")))

    for row in all_rows:
        ws2.append([row.get(f, "") for f in final_fields])
        rn = ws2.max_row
        ws2.row_dimensions[rn].height = 40
        for c in range(1, len(final_fields) + 1):
            cell           = ws2.cell(row=rn, column=c)
            cell.font      = NORMAL_FONT
            cell.border    = THIN_BORDER
            cell.alignment = _DATA_ALIGN_OBJ
        if fn_col:  ws2.cell(row=rn, column=fn_col).font = BOLD_FONT
        if sev_col:
            fill, font = sev_fill((row.get("Risk") or "None").strip())
            ws2.cell(row=rn, column=sev_col).fill = fill
            ws2.cell(row=rn, column=sev_col).font = font
    autofit(ws2)
    return wb


# ══════════════════════════════════════════════════════════════════════════════
# PDF MERGE  (Phase 2)
# ══════════════════════════════════════════════════════════════════════════════
def merge_pdfs(pdf_files, output_path):
    try:
        from pypdf import PdfWriter, PdfReader
    except ImportError:
        try:    from PyPDF2 import PdfWriter, PdfReader
        except: raise ImportError("pypdf not installed — run: pip3 install pypdf")
    writer = PdfWriter()
    for p in pdf_files:
        for page in PdfReader(p).pages: writer.add_page(page)
    with open(output_path, "wb") as f: writer.write(f)



# ══════════════════════════════════════════════════════════════════════════════
# PORTAL DATA PARSER
# ══════════════════════════════════════════════════════════════════════════════
def parse_portal_file(path):
    """
    Reads a plain-text file you paste from the Versa portal.
    Expected format (loose — all fields are optional):

        Director version details : versa-director-20250710-...-22.1.4-B
        OSSPACK Version : 20260108

        Unique Vulnerabilities
        Apache Log4j 2.0-beta9 < 2.25.3 MitM
        Apache Tomcat 9.0.0.M1 < 9.0.108
        ...

    Lines before "Unique Vulnerabilities" are scanned for key: value pairs.
    Lines after that header (non-blank) are treated as vulnerability names.

    Returns:
        {
          "director_version": str,
          "osspack_version":  str,
          "vuln_names":       [str, ...]   # in file order
        }
    """
    result = {"director_version": "", "osspack_version": "", "vuln_names": []}
    if not path or not os.path.isfile(path):
        return result

    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            lines = [l.rstrip() for l in f]
    except Exception as e:
        print(f"  ⚠  Could not read portal file: {e}")
        return result

    in_vulns = False
    for line in lines:
        stripped = line.strip()
        if not stripped:
            continue

        low = stripped.lower()

        # Section header
        if low.startswith("unique vulnerabilit"):
            in_vulns = True
            continue

        if in_vulns:
            result["vuln_names"].append(stripped)
            continue

        # Key : value pairs before the vuln section
        if ":" in stripped:
            key, _, val = stripped.partition(":")
            key_low = key.strip().lower()
            val = val.strip()
            # Strip parenthetical suffixes like "(Director version details)"
            val = re.sub(r'\s*\(.*?\)\s*$', '', val).strip()
            if "director" in key_low and "version" in key_low:
                result["director_version"] = val
            elif "osspack" in key_low or "spack" in key_low:
                result["osspack_version"] = val

    return result


PORTAL_IP_COLUMNS      = ["Management IP (Private)", "Management IP (Public)", "Control IP (Private)"]
PORTAL_VERSION_COLUMNS = ["OssPack Version", "SPack Version", "SPack Release Date"]


def parse_portal_ip_xlsx(path):
    """
    Reads a Versa Maestro portal export (.xlsx) — one sheet per device
    category (Directors, Controllers, Gateways, ...), each with (at least)
    these columns somewhere in its header row:
        Management IP (Private), Management IP (Public), Control IP (Private)
        OssPack Version, SPack Version, SPack Release Date
    Any sheet named "Summary" is skipped (it's just category totals).

    Returns { ip_string: {"osspack_version": .., "spack_version": ..,
                           "spack_release_date": ..} }
    An IP that shows up in more than one of the three IP columns for a
    device maps to the same version info.
    """
    ip_map = {}
    if not path or not os.path.isfile(path):
        return ip_map
    try:
        wb = load_workbook(path, read_only=True, data_only=True)
    except Exception as e:
        print(f"  ⚠  Could not read portal xlsx: {e}")
        return ip_map

    used_sheets, skipped_sheets = [], []
    for sheet_name in wb.sheetnames:
        if sheet_name.strip().lower() == "summary":
            continue
        ws   = wb[sheet_name]
        rows = ws.iter_rows(values_only=True)
        try:
            header = next(rows)
        except StopIteration:
            skipped_sheets.append(sheet_name);  continue
        header_idx = {str(h).strip().lower(): i for i, h in enumerate(header) if h}

        ip_cols = [header_idx[c.lower()] for c in PORTAL_IP_COLUMNS if c.lower() in header_idx]
        if not ip_cols:
            skipped_sheets.append(sheet_name);  continue   # sheet doesn't carry IP columns
        used_sheets.append(sheet_name)

        ver_idx = {c: header_idx.get(c.lower()) for c in PORTAL_VERSION_COLUMNS}

        for row in rows:
            info = {
                "osspack_version":    str(row[ver_idx["OssPack Version"]] or "").strip()
                                      if ver_idx.get("OssPack Version") is not None else "",
                "spack_version":      str(row[ver_idx["SPack Version"]] or "").strip()
                                      if ver_idx.get("SPack Version") is not None else "",
                "spack_release_date": str(row[ver_idx["SPack Release Date"]] or "").strip()
                                      if ver_idx.get("SPack Release Date") is not None else "",
            }
            if not any(info.values()):
                continue
            for ci in ip_cols:
                ip_val = str(row[ci] or "").strip()
                if ip_val:
                    ip_map[ip_val] = info
    wb.close()

    print(f"  ✓ Portal xlsx: scanned {len(used_sheets)} sheet(s) with IP data — {', '.join(used_sheets) or 'none'}")
    if skipped_sheets:
        print(f"    (skipped {len(skipped_sheets)}: {', '.join(skipped_sheets)} — no IP columns found)")
    return ip_map


def apply_ip_match_to_consolidated(xlsx_path, ip_map):
    """
    Opens one consolidated xlsx, finds the Findings sheet's Host column, and
    for every row whose Host IP is found in ip_map, writes OssPack Version /
    SPack Version / SPack Release Date into three columns inserted right
    after Host (columns are reused, not duplicated, on repeat runs).
    Returns (matched_rows, total_rows_with_a_host).
    """
    try:
        wb = load_workbook(xlsx_path)
    except Exception as e:
        print(f"    ✗ {os.path.basename(xlsx_path)} — cannot open: {e}")
        return 0, 0, []

    ws = next((wb[n] for n in wb.sheetnames if n.lower() == "findings"), None)
    if ws is None or ws.max_row < 2:
        wb.close();  return 0, 0, []

    header   = [c.value for c in ws[1]]
    host_col = next((i + 1 for i, h in enumerate(header)
                     if str(h or "").strip().lower() in ("host", "ip address")), None)
    if not host_col:
        wb.close();  return 0, 0, []

    new_headers = ["OssPack Version", "SPack Version", "SPack Release Date"]
    existing    = {str(h or "").strip(): i + 1 for i, h in enumerate(header)}

    if all(h in existing for h in new_headers) and existing[new_headers[0]] == host_col + 1:
        # Columns already present from a previous run — reuse them in place
        osspack_col, spack_col, date_col = (existing[h] for h in new_headers)
    else:
        ws.insert_cols(host_col + 1, amount=3)
        osspack_col, spack_col, date_col = host_col + 1, host_col + 2, host_col + 3
        for off, label in enumerate(new_headers):
            cell = ws.cell(row=1, column=host_col + 1 + off, value=label)
            cell.fill      = HEADER_FILL
            cell.font      = HEADER_FONT
            cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
            cell.border    = THIN_BORDER

    matched, total = 0, 0
    unmatched_sample = []
    for r in range(2, ws.max_row + 1):
        host_val = str(ws.cell(row=r, column=host_col).value or "").strip()
        if not host_val:
            continue
        total += 1
        info = ip_map.get(host_val)
        for col, key in ((osspack_col, "osspack_version"),
                          (spack_col,   "spack_version"),
                          (date_col,    "spack_release_date")):
            cell           = ws.cell(row=r, column=col, value=(info.get(key, "") if info else ""))
            cell.font      = NORMAL_FONT
            cell.border    = THIN_BORDER
            cell.alignment = _DATA_ALIGN_OBJ
        if info:
            matched += 1
        elif len(unmatched_sample) < 5 and host_val not in unmatched_sample:
            unmatched_sample.append(host_val)

    autofit(ws)
    wb.save(xlsx_path)
    wb.close()
    return matched, total, unmatched_sample


def run_ip_matching_pass(con_root, ip_map):
    """Walks every consolidated xlsx under con_root and injects OssPack/SPack
    info next to the Host IP wherever it matches the portal export."""
    if not ip_map:
        print("  ⚠  Portal xlsx had no usable IP/version data — skipping IP match.")
        return

    xlsx_files = []
    for root, _, files in os.walk(con_root):
        for f in files:
            if f.lower().endswith(".xlsx"):
                xlsx_files.append(os.path.join(root, f))

    if not xlsx_files:
        print("  ⚠  No consolidated xlsx files found to match against portal data.")
        return

    print()
    divider("─")
    print("  Matching portal IPs into consolidated reports")
    divider("─")
    bar = make_bar(len(xlsx_files), "  IP matching", position=0, colour="yellow", unit="file")
    total_matched, total_rows = 0, 0
    unmatched_samples = []
    for path in xlsx_files:
        fname = os.path.basename(path)
        bar.set_postfix_str(fname[:35])
        matched, total, sample = apply_ip_match_to_consolidated(path, ip_map)
        total_matched += matched;  total_rows += total
        for h in sample:
            if h not in unmatched_samples:
                unmatched_samples.append(h)
        pct = f"{(matched / total * 100):.0f}%" if total else "n/a"
        bar.write(f"    ✓ {fname}  |  {matched}/{total} hosts matched ({pct})")
        bar.update(1)
    bar.set_postfix_str("done");  bar.close()

    if total_rows and total_matched == 0:
        print()
        print("  ⚠  Zero hosts matched — here's a quick comparison to help diagnose why:")
        print(f"     Host values from your report : {', '.join(unmatched_samples[:5]) or '(none)'}")
        print(f"     IPs found in the portal file  : {', '.join(list(ip_map.keys())[:5])}")
        print("     If these look like different networks/subnets, the scan and portal")
        print("     export just don't cover the same devices. If they look like the same")
        print("     range but still don't line up, check for typos, CIDR suffixes, or")
        print("     whether the Host field uses a different IP than the portal's")
        print("     Management/Control columns (e.g. a Data IP).")
    print(f"\n  Total: {total_matched}/{total_rows} rows matched across {len(xlsx_files)} file(s)\n")


def load_portal_file(path):
    """
    Loads whatever portal export the user points us at.
      - .xlsx / .xlsm → Maestro portal export (IP + OssPack/SPack columns).
                         Used later for the IP-matching pass.
      - anything else → the older pasted-text summary (Director/OSSPack
                         version + unique vuln names) used in the Summary sheet.
    Returns (portal_data, portal_ip_map) — exactly one of the two is populated.
    """
    if not path or not os.path.isfile(path):
        return {}, {}
    if path.lower().endswith((".xlsx", ".xlsm")):
        return {}, parse_portal_ip_xlsx(path)
    return parse_portal_file(path), {}


# ══════════════════════════════════════════════════════════════════════════════
# PHASE 1 — EXPORT FROM NESSUS
# ══════════════════════════════════════════════════════════════════════════════
def run_phase1(cfg, folder_filter=None, scan_ids=None):
    base_url = cfg["base_url"];  root_dir = cfg["output_dir"]
    do_xlsx  = cfg["format"] in ("xlsx", "both")
    do_pdf   = cfg["format"] in ("pdf",  "both")

    print(f"\n  Connecting to {base_url} ...")
    try:
        hdrs, token = nessus_ensure_login(cfg)
    except Exception as e:
        print(f"  ✗ {e}\n");  return {}
    print("  ✓ Logged in\n")

    folder_data = defaultdict(list)
    try:
        folders, scans = fetch_scans(base_url, hdrs)
        if not scans: print("  ✗ No scans found."); return {}

        folder_scans = defaultdict(list)
        for scan in scans:
            fid = scan.get("folder_id")
            folder_scans[folders.get(fid, f"folder_{fid}")].append(scan)

        # Restrict to a single folder if requested
        if folder_filter:
            if folder_filter not in folder_scans:
                print(f"  ✗ Folder '{folder_filter}' not found on server.");  return {}
            folder_scans = {folder_filter: folder_scans[folder_filter]}
            scans = folder_scans[folder_filter]

        # Restrict to specific scan IDs if requested (e.g. user hand-picked scans)
        if scan_ids:
            for fname in list(folder_scans.keys()):
                folder_scans[fname] = [s for s in folder_scans[fname] if s["id"] in scan_ids]
                if not folder_scans[fname]:
                    del folder_scans[fname]
            scans = [s for s in scans if s["id"] in scan_ids]
            if not scans:
                print("  ✗ None of the selected scans were found on server.");  return {}

        completed   = [s for s in scans if s.get("status") in ("completed", "imported")]
        tasks_each  = (1 if do_xlsx else 0) + (1 if do_pdf else 0)
        overall     = make_bar(len(completed) * tasks_each, "  Overall", position=0, colour="green", unit="task")

        print(f"  Folders : {len(folder_scans)}")
        print(f"  Scans   : {len(scans)}  ({len(completed)} eligible, {len(scans)-len(completed)} skipped)\n")

        for folder_name, scan_list in folder_scans.items():
            folder_path = os.path.join(root_dir, safe_name(folder_name))
            os.makedirs(folder_path, exist_ok=True)
            eligible = sum(1 for s in scan_list if s.get("status") in ("completed", "imported"))
            print(f"\n  📁 {folder_name}  ({eligible}/{len(scan_list)} eligible)")

            for scan in scan_list:
                scan_id   = scan["id"]
                scan_name = scan.get("name", f"scan_{scan_id}")
                status    = scan.get("status", "unknown")
                modified  = datetime.fromtimestamp(scan.get("last_modification_date", 0)).strftime("%Y%m%d")
                base      = safe_name(f"{strip_copy_of(scan_name)}_{modified}")

                if status not in ("completed", "imported"):
                    print(f"     ⚠  Skipping '{scan_name}' — {status}");  continue

                overall.write(f"\n     ↳ [{scan_id}] {scan_name}")
                fieldnames, rows, pdf_path, scan_ok = [], [], None, False

                if do_xlsx:
                    try:
                        overall.set_postfix_str(f"xlsx › {scan_name[:25]}")
                        csv_text  = export_scan_csv(base_url, hdrs, scan_id, scan_name)
                        row_count = max(0, csv_text.count("\n") - 1)
                        if cfg["skip_empty"] and row_count == 0:
                            print(f"       [xlsx] 0 findings — skipped")
                        else:
                            wb, rows, fieldnames = build_scan_excel(scan_name, scan_id, folder_name, status, csv_text)
                            wb.save(os.path.join(folder_path, f"{base}.xlsx"))
                            print(f"       [xlsx] ✓  {row_count} findings saved")
                            scan_ok = True
                    except Exception as e: print(f"       [xlsx] ✗  {e}")
                    overall.update(1)

                if do_pdf:
                    try:
                        overall.set_postfix_str(f"pdf  › {scan_name[:25]}")
                        pdf_bytes = export_scan_pdf(base_url, hdrs, scan_id, scan_name, cfg["pdf_chapters"])
                        pdf_path  = os.path.join(folder_path, f"{base}.pdf")
                        with open(pdf_path, "wb") as f: f.write(pdf_bytes)
                        print(f"       [pdf]  ✓  {len(pdf_bytes)//1024} KB saved")
                        scan_ok = True
                    except Exception as e: print(f"       [pdf]  ✗  {e}")
                    overall.update(1)

                if scan_ok:
                    folder_data[folder_name].append({
                        "filename": f"{base}.xlsx", "fieldnames": fieldnames,
                        "rows": rows, "pdf_path": pdf_path,
                    })

        overall.set_postfix_str("complete");  overall.close()
        print(f"\n\n  Phase 1 complete.\n")
    except Exception as e:
        print(f"\n  ✗ Phase 1 error: {e}")
    return folder_data


# ══════════════════════════════════════════════════════════════════════════════
# PHASE 2 — CONSOLIDATE
# ══════════════════════════════════════════════════════════════════════════════
def run_phase2_memory(folder_data, con_root, do_xlsx, do_pdf, portal_data=None):
    folders    = sorted(folder_data.keys())
    tasks_each = (1 if do_xlsx else 0) + (1 if do_pdf else 0)
    overall    = make_bar(len(folders) * tasks_each, "  Consolidating", position=0, colour="magenta", unit="folder")

    for folder_name in folders:
        entries    = folder_data[folder_name]
        folder_dst = os.path.join(con_root, safe_name(folder_name))
        os.makedirs(folder_dst, exist_ok=True)
        overall.write(f"\n  📁 {folder_name}  ({len(entries)} scan(s))")

        if do_xlsx:
            overall.set_postfix_str(f"xlsx › {folder_name[:25]}")
            xlsx_data = [(e["filename"], e["fieldnames"], e["rows"]) for e in entries if e.get("fieldnames")]
            if xlsx_data:
                try:
                    cur = make_bar(len(xlsx_data), f"     Building [{folder_name[:20]}]",
                                   position=1, colour="cyan", unit="scan", leave=False)
                    verified = []
                    for item in xlsx_data:
                        cur.set_postfix_str(item[0][:30])
                        verified.append(item);  cur.update(1)
                    cur.close()
                    wb = build_consolidated_excel(folder_name, verified, portal_data=portal_data)
                    out_name = safe_name(f"{folder_name}_consolidated.xlsx")
                    wb.save(os.path.join(folder_dst, out_name))
                    overall.write(f"     [xlsx] ✓  {out_name}")
                except Exception as e: overall.write(f"     [xlsx] ✗  {e}")
            else: overall.write(f"     [xlsx] ⚠  No findings data")
            overall.update(1)

        if do_pdf:
            overall.set_postfix_str(f"pdf  › {folder_name[:25]}")
            pdf_paths = [e["pdf_path"] for e in entries if e.get("pdf_path")]
            if pdf_paths:
                try:
                    cur = make_bar(len(pdf_paths), f"     Merging  [{folder_name[:20]}]",
                                   position=1, colour="cyan", unit="file", leave=False)
                    for p in pdf_paths:
                        cur.set_postfix_str(os.path.basename(p)[:30])
                        cur.update(1)
                    cur.close()
                    out_name = safe_name(f"{folder_name}_consolidated.pdf")
                    out_path = os.path.join(folder_dst, out_name)
                    merge_pdfs(pdf_paths, out_path)
                    overall.write(f"     [pdf]  ✓  {out_name}  ({os.path.getsize(out_path)//1024} KB)")
                except Exception as e: overall.write(f"     [pdf]  ✗  {e}")
            else: overall.write(f"     [pdf]  ⚠  No PDFs to merge")
            overall.update(1)

    overall.set_postfix_str("complete");  overall.close()
    print(f"\n  Phase 2 complete.\n")


def run_phase2_disk(reports_dir, con_root, do_xlsx, do_pdf, portal_data=None):
    folder_entries = sorted(
        [e for e in os.scandir(reports_dir) if e.is_dir() and e.name not in ("consolidated_reports","xls","pdf")],
        key=lambda e: e.name.lower()
    )
    if not folder_entries: print("  ✗ No subfolders found."); return

    tasks_each = (1 if do_xlsx else 0) + (1 if do_pdf else 0)
    overall    = make_bar(len(folder_entries) * tasks_each, "  Consolidating", position=0, colour="magenta", unit="folder")

    for entry in folder_entries:
        folder_name = entry.name
        folder_dst  = os.path.join(con_root, folder_name)
        os.makedirs(folder_dst, exist_ok=True)
        xlsx_files = sorted([os.path.join(entry.path, f) for f in os.listdir(entry.path) if f.endswith(".xlsx")])
        pdf_files  = sorted([os.path.join(entry.path, f) for f in os.listdir(entry.path) if f.endswith(".pdf")])
        overall.write(f"\n  📁 {folder_name}  (xlsx: {len(xlsx_files)}, pdf: {len(pdf_files)})")

        if do_xlsx:
            overall.set_postfix_str(f"xlsx › {folder_name[:25]}")
            if xlsx_files:
                try:
                    file_data = []
                    cur = make_bar(len(xlsx_files), f"     Reading [{folder_name[:20]}]",
                                   position=1, colour="cyan", unit="file", leave=False)
                    for p in xlsx_files:
                        cur.set_postfix_str(os.path.basename(p)[:30])
                        fn, rows = read_findings_from_xlsx(p)
                        file_data.append((os.path.basename(p), fn, rows))
                        cur.update(1)
                    cur.close()
                    overall.write(f"     [xlsx] Building consolidated workbook ({len(file_data)} scans)...")
                    wb = build_consolidated_excel(folder_name, file_data, portal_data=portal_data)
                    out_name = safe_name(f"{folder_name}_consolidated.xlsx")
                    wb.save(os.path.join(folder_dst, out_name))
                    overall.write(f"     [xlsx] ✓  {out_name}")
                except Exception as e: overall.write(f"     [xlsx] ✗  {e}")
            else: overall.write(f"     [xlsx] ⚠  No xlsx files")
            overall.update(1)

        if do_pdf:
            overall.set_postfix_str(f"pdf  › {folder_name[:25]}")
            if pdf_files:
                try:
                    cur = make_bar(len(pdf_files), f"     Merging  [{folder_name[:20]}]",
                                   position=1, colour="cyan", unit="file", leave=False)
                    for p in pdf_files:
                        cur.set_postfix_str(os.path.basename(p)[:30])
                        cur.update(1)
                    cur.close()
                    out_name = safe_name(f"{folder_name}_consolidated.pdf")
                    out_path = os.path.join(folder_dst, out_name)
                    merge_pdfs(pdf_files, out_path)
                    overall.write(f"     [pdf]  ✓  {out_name}  ({os.path.getsize(out_path)//1024} KB)")
                except Exception as e: overall.write(f"     [pdf]  ✗  {e}")
            else: overall.write(f"     [pdf]  ⚠  No PDF files")
            overall.update(1)

    overall.set_postfix_str("complete");  overall.close()
    print(f"\n  Phase 2 complete.\n")


# ══════════════════════════════════════════════════════════════════════════════
# PHASE 3 HELPERS — column detection, clean, dedup, summary update
# ══════════════════════════════════════════════════════════════════════════════
def find_col(header_row, *names):
    for idx, cell in enumerate(header_row, start=1):
        if str(cell.value or "").strip().lower() in [n.lower() for n in names]:
            return idx
    return None


def find_risk_col(header_row):
    return find_col(header_row, "risk", "severity", "risk level") or 5


def is_none_risk(value):
    if value is None: return True
    return str(value).strip().lower() in ("none", "", "n/a", "-")


def build_dedup_key(row_cells, key_cols):
    parts = []
    for col in key_cols:
        val = str(row_cells[col - 1].value or "").strip().lower() if (col and col <= len(row_cells)) else ""
        parts.append(val)
    return tuple(parts)


def process_findings_sheet(ws, xlsx_path):
    all_rows = list(ws.iter_rows(values_only=False))
    if not all_rows: return {"before": 0, "none_removed": 0, "dups_removed": 0, "kept": 0, "severity_counts": {}}

    header_row  = all_rows[0]
    data_rows   = all_rows[1:]
    rows_before = len(data_rows)
    risk_col    = find_risk_col(header_row)
    key_cols    = [find_col(header_row, h) for h in DEDUP_KEY_HEADERS]

    # Single pass: deduplicate only (Risk=None already excluded at export time)
    none_removed = 0   # kept for stats dict compatibility
    seen, kept_rows, dups_removed = set(), [], 0
    for row in data_rows:
        key = build_dedup_key(row, key_cols)
        if key in seen: dups_removed += 1
        else: seen.add(key);  kept_rows.append(row)

    # Count unique Plugin IDs per severity (matches Nessus UI exactly)
    plugin_col  = find_col(header_row, "Plugin ID", "plugin id", "pluginid")
    sev_counts  = {s: 0 for s in SEVERITY_ORDER if s != "None"}
    seen_plugin = set()   # (plugin_id, severity) already counted
    for row in kept_rows:
        sev       = str(row[risk_col - 1].value or "").strip() if risk_col <= len(row) else ""
        plugin_id = str(row[plugin_col - 1].value or "").strip() if (plugin_col and plugin_col <= len(row)) else ""
        if plugin_id:
            key = (plugin_id, sev)
            if key in seen_plugin:
                continue
            seen_plugin.add(key)
        if sev in sev_counts:
            sev_counts[sev] += 1

    if (none_removed + dups_removed) == 0:
        return {"before": rows_before, "none_removed": 0, "dups_removed": 0,
                "kept": rows_before, "severity_counts": sev_counts}

    # Rewrite sheet — apply alignment, wrap text, row height, sev colour
    fname    = os.path.basename(xlsx_path)
    file_bar = make_bar(len(kept_rows), f"    Writing  [{fname[:33]}]", position=1,
                        colour="cyan", unit="row", leave=False)
    ws.delete_rows(2, ws.max_row)

    for row_data in kept_rows:
        new_idx = ws.max_row + 1
        ws.row_dimensions[new_idx].height = 40
        for col_idx, src_cell in enumerate(row_data, start=1):
            dest           = ws.cell(row=new_idx, column=col_idx)
            dest.value     = src_cell.value
            dest.font      = NORMAL_FONT
            dest.border    = THIN_BORDER
            dest.alignment = _DATA_ALIGN_OBJ
            if col_idx == risk_col:
                sev = str(src_cell.value or "").strip()
                if sev in SEVERITY_COLORS:
                    fill, font = sev_fill(sev);  dest.fill = fill;  dest.font = font
        file_bar.update(1)
    file_bar.close()

    return {"before": rows_before, "none_removed": none_removed,
            "dups_removed": dups_removed, "kept": len(kept_rows), "severity_counts": sev_counts}


def update_summary_sheet(wb, stats):
    """No-op — Summary sheet is fully built in Phase 2. Phase 3 does not append to it."""
    pass


# ══════════════════════════════════════════════════════════════════════════════
# PHASE 3 — SORT (flat) + CLEAN + DEDUP
# ══════════════════════════════════════════════════════════════════════════════
def sort_files_flat(source_dir, out_root):
    """Copy all xlsx → out_root/xls/  and  all pdf → out_root/pdf/  (NO subfolders)."""
    xls_root = os.path.join(out_root, "xls")
    pdf_root = os.path.join(out_root, "pdf")
    os.makedirs(xls_root, exist_ok=True)
    os.makedirs(pdf_root, exist_ok=True)

    xlsx_files, pdf_files = [], []
    for root, dirs, files in os.walk(source_dir):
        dirs[:] = [d for d in dirs if d not in ("xls", "pdf")]
        for fname in sorted(files):
            abs_path = os.path.join(root, fname)
            if fname.lower().endswith(".xlsx"): xlsx_files.append((abs_path, fname))
            elif fname.lower().endswith(".pdf"): pdf_files.append((abs_path, fname))

    total = len(xlsx_files) + len(pdf_files)
    if total == 0:
        print("  ⚠  No xlsx or pdf files found.");  return xls_root, pdf_root, []

    print(f"\n  Found {len(xlsx_files)} xlsx  +  {len(pdf_files)} pdf  files\n")
    overall     = make_bar(total, "  Sorting files", position=0, colour="green", unit="file")
    copied_xlsx = []

    for abs_src, fname in xlsx_files:
        dest = os.path.join(xls_root, fname)
        # Handle filename collisions by appending parent folder name
        if os.path.exists(dest):
            parent = os.path.basename(os.path.dirname(abs_src))
            name, ext = os.path.splitext(fname)
            dest = os.path.join(xls_root, f"{name}__{safe_name(parent)}{ext}")
        shutil.copy2(abs_src, dest)
        overall.set_postfix_str(f"xlsx › {fname[:30]}")
        overall.update(1);  copied_xlsx.append(dest)

    for abs_src, fname in pdf_files:
        dest = os.path.join(pdf_root, fname)
        if os.path.exists(dest):
            parent = os.path.basename(os.path.dirname(abs_src))
            name, ext = os.path.splitext(fname)
            dest = os.path.join(pdf_root, f"{name}__{safe_name(parent)}{ext}")
        shutil.copy2(abs_src, dest)
        overall.set_postfix_str(f"pdf  › {fname[:30]}")
        overall.update(1)

    overall.set_postfix_str("done");  overall.close()
    print(f"\n  ✓ xlsx → {xls_root}  ({len(copied_xlsx)} files)")
    print(f"  ✓ pdf  → {pdf_root}\n")
    return xls_root, pdf_root, copied_xlsx


def clean_all_xlsx(xlsx_paths):
    if not xlsx_paths: print("  ⚠  No xlsx files to process."); return
    overall = make_bar(len(xlsx_paths), "  Cleaning xlsx", position=0, colour="magenta", unit="file")
    totals  = {"before": 0, "none_removed": 0, "dups_removed": 0, "kept": 0, "errors": 0}

    for xlsx_path in xlsx_paths:
        fname = os.path.basename(xlsx_path)
        overall.set_postfix_str(f"{fname[:35]}")
        try:
            wb = load_workbook(xlsx_path)
            findings_ws = next(
                (wb[n] for n in wb.sheetnames if n.lower() == "findings"),
                wb[wb.sheetnames[1]] if len(wb.sheetnames) > 1 else None,
            )
            if findings_ws is None:
                print(f"\n    ⚠  {fname} — no Findings sheet, skipping")
                overall.update(1);  continue

            stats = process_findings_sheet(findings_ws, xlsx_path)
            update_summary_sheet(wb, stats)
            wb.save(xlsx_path);  wb.close()

            for k in ("before", "none_removed", "dups_removed", "kept"):
                totals[k] += stats[k]

            sev   = stats.get("severity_counts", {})
            dedup = f"{stats['dups_removed']} duplicates removed" if stats["dups_removed"] else "no duplicates"
            overall.write(f"    ✓ {fname}  |  Rows: {stats['before']} → {stats['kept']}  ({dedup})"
                          f"  |  C:{sev.get('Critical',0)} H:{sev.get('High',0)}"
                          f" M:{sev.get('Medium',0)} L:{sev.get('Low',0)}")

        except Exception as e:
            overall.write(f"    ✗ {fname}  —  ERROR: {e}");  totals["errors"] += 1
        overall.update(1)

    overall.set_postfix_str("done");  overall.close()
    print()
    divider("─")
    print("  Clean & Dedup Summary")
    divider("─")
    print(f"  Files processed  : {len(xlsx_paths)}")
    print(f"  Rows before dedup: {totals['before']}")
    print(f"  Duplicates removed: {totals['dups_removed']}")
    print(f"  Rows kept         : {totals['kept']}")
    if totals["errors"]: print(f"  Errors                : {totals['errors']}")
    divider("─")


def run_phase3(con_root, out_root, do_xlsx, do_pdf, copied_xlsx_from_phase2=None):
    """Sort consolidated files flat + clean/dedup all xlsx."""
    print()
    divider("─")
    print("  PHASE 3 — Sort flat + Clean + Deduplicate")
    divider("─")

    xls_dir, pdf_dir, copied_xlsx = sort_files_flat(con_root, out_root)

    # Use in-memory list if coming straight from phase 2, else use disk copies
    to_clean = copied_xlsx_from_phase2 if copied_xlsx_from_phase2 else copied_xlsx

    if do_xlsx and to_clean:
        print()
        divider("─")
        print(f"  Cleaning {len(to_clean)} xlsx file(s)")
        divider("─")
        clean_all_xlsx(to_clean)

    return xls_dir, pdf_dir


# ══════════════════════════════════════════════════════════════════════════════
# SETTINGS MENU
# ══════════════════════════════════════════════════════════════════════════════
def settings_menu(cfg):
    while True:
        print()
        divider("─")
        print("  Settings")
        divider("─")
        print(f"  1. Format           : {cfg['format'].upper()}")
        print(f"  2. PDF chapters     : {cfg['pdf_chapters']}")
        print(f"  3. Output directory : {cfg['output_dir']}")
        print(f"  4. Skip empty scans : {'Yes' if cfg['skip_empty'] else 'No'}")
        print(f"  5. Back")
        divider("─")
        c = ask("  Option", default="5")
        if c == "1":
            cfg["format"] = ask_choice("Export format:",
                [("both","Excel + PDF"), ("xlsx","Excel only"), ("pdf","PDF only")], default=cfg["format"])
        elif c == "2":
            print("\n  Available PDF chapters:")
            for k, (val, label) in PDF_CHAPTER_OPTIONS.items(): print(f"    {k}. {label}")
            raw = ask("  Enter numbers separated by commas (e.g. 1,2)", default="2")
            chapters = [PDF_CHAPTER_OPTIONS[x.strip()][0] for x in raw.split(",") if x.strip() in PDF_CHAPTER_OPTIONS]
            if chapters: cfg["pdf_chapters"] = ",".join(chapters);  print(f"  ✓ Set to: {cfg['pdf_chapters']}")
            else: print("  ✗ Invalid — keeping current")
        elif c == "3":
            val = ask("  Output directory", default=cfg["output_dir"])
            cfg["output_dir"] = os.path.abspath(val)
        elif c == "4":
            cfg["skip_empty"] = not cfg["skip_empty"]
            print(f"  ✓ Skip empty scans → {'Yes' if cfg['skip_empty'] else 'No'}")
        elif c == "5": break
        else: print("  ✗ Invalid option")


# ══════════════════════════════════════════════════════════════════════════════
# SCAN LAUNCHER
# ══════════════════════════════════════════════════════════════════════════════
def scan_launcher_menu(cfg):
    """
    List folders → pick one → list scans → pick multiple → launch them now.
    Type 'b'/'back' at any prompt to step back instead of quitting.
    """
    print()
    divider("─")
    print("  Scan Launcher")
    divider("─")

    try:
        hdrs, token = nessus_ensure_login(cfg)
    except Exception as e:
        print(f"  ✗ {e}");  return

    base_url = cfg["base_url"]
    STEP_FOLDER, STEP_SCANS, STEP_CONFIRM = range(3)
    step = STEP_FOLDER
    selected_folder, scans_in_folder, chosen = None, [], []

    while True:
        try:
            if step == STEP_FOLDER:
                folder_list = list_folders_with_counts(base_url, hdrs)
                if not folder_list:
                    print("  ✗ No folders found.");  return
                print()
                for i, (fname, count) in enumerate(folder_list, 1):
                    print(f"    {i:>3}. {fname}  ({count} scan{'s' if count != 1 else ''})")
                print()
                raw = ask("  Enter folder number", default="1", allow_back=True)
                if raw == BACK:
                    return
                if not raw.isdigit() or not (1 <= int(raw) <= len(folder_list)):
                    print(f"  ✗ Enter a number between 1 and {len(folder_list)}");  continue

                selected_folder = folder_list[int(raw) - 1][0]
                scans_in_folder = list_scans_in_folder(base_url, hdrs, selected_folder)
                if not scans_in_folder:
                    print(f"  ✗ No scans found in '{selected_folder}'.");  continue
                step = STEP_SCANS
                continue

            if step == STEP_SCANS:
                print(f"\n  📁 {selected_folder}\n")
                for i, (sid, sname, status) in enumerate(scans_in_folder, 1):
                    print(f"    {i:>3}. {strip_copy_of(sname)}  [{status}]")
                print()
                raw_sel = ask("  Scan number(s) to launch — comma/range, or 'all'",
                              default="all", allow_back=True)
                if raw_sel == BACK:
                    step = STEP_FOLDER;  continue
                indices = parse_number_selection(raw_sel, len(scans_in_folder))
                if not indices:
                    print("  ✗ No valid scan numbers selected.");  continue
                chosen = [scans_in_folder[i - 1] for i in indices]
                step = STEP_CONFIRM
                continue

            if step == STEP_CONFIRM:
                print(f"\n  About to launch {len(chosen)} scan(s):")
                for sid, sname, status in chosen:
                    print(f"    • {strip_copy_of(sname)}")
                confirm = ask("\n  Proceed? (y/n)", default="y", allow_back=True)
                if confirm == BACK:
                    step = STEP_SCANS;  continue
                if confirm.lower() not in ("y", "yes"):
                    print("  Cancelled.");  return

                print()
                bar = make_bar(len(chosen), "  Launching", position=0, colour="green", unit="scan")
                launched, failed = 0, 0
                for sid, sname, status in chosen:
                    try:
                        uuid = launch_scan(base_url, hdrs, sid)
                        _SCAN_CACHE.pop(base_url, None)   # invalidate cache after launch
                        bar.write(f"    ✓ {strip_copy_of(sname)}  (uuid: {uuid[:8]}...)")
                        launched += 1
                    except Exception as e:
                        bar.write(f"    ✗ {strip_copy_of(sname)}  —  {e}")
                        failed += 1
                    bar.update(1)
                bar.close()

                print()
                divider("─")
                print(f"  Launched: {launched}   Failed: {failed}")
                divider("─")
                return

        except Exception as e:
            print(f"  ✗ Error: {e}")
            return


# ══════════════════════════════════════════════════════════════════════════════
# SCAN COPIER
# ══════════════════════════════════════════════════════════════════════════════
def scan_copier_menu(cfg):
    """
    Search scans by keyword → pick one or more → pick a destination folder →
    copy them there, bringing along ONLY the latest run's results (not the
    full history — keeps this fast and light). Originals are never touched.
    Type 'b'/'back' at any prompt to step back instead of quitting.
    """
    print()
    divider("─")
    print("  Scan Copier")
    divider("─")

    try:
        hdrs, token = nessus_ensure_login(cfg)
    except Exception as e:
        print(f"  ✗ {e}");  return

    base_url = cfg["base_url"]
    STEP_SEARCH, STEP_SCANS, STEP_FOLDER, STEP_CONFIRM = range(4)
    step = STEP_SEARCH

    candidates = []   # [(scan_id, scan_name, status, folder_name), ...]
    chosen     = []
    dest_id = dest_name = None

    while True:
        try:
            if step == STEP_SEARCH:
                print()
                kw = ask("  Search keyword(s) — comma-separated for multiple, blank = list all",
                         default="", allow_back=True)
                if kw == BACK:
                    return
                candidates = search_scans(base_url, hdrs, kw) if kw.strip() else list_all_scans(base_url, hdrs)
                if not candidates:
                    suffix = f" matching '{kw}'" if kw.strip() else ""
                    print(f"  ✗ No scans found{suffix}.");  continue
                step = STEP_SCANS
                continue

            if step == STEP_SCANS:
                print(f"\n  Matching scans ({len(candidates)})\n")
                for i, (sid, sname, status, fname) in enumerate(candidates, 1):
                    print(f"    {i:>3}. {strip_copy_of(sname)}  [{fname}]  [{status}]")
                print()
                raw_sel = ask("  Scan number(s) to copy — comma/range, or 'all'",
                              default="all", allow_back=True)
                if raw_sel == BACK:
                    step = STEP_SEARCH;  continue
                indices = parse_number_selection(raw_sel, len(candidates))
                if not indices:
                    print("  ✗ No valid scan numbers selected.");  continue
                chosen = [candidates[i - 1] for i in indices]
                step = STEP_FOLDER
                continue

            if step == STEP_FOLDER:
                folder_list = list_folders_with_ids(base_url, hdrs)
                if not folder_list:
                    print("  ✗ No folders found.");  step = STEP_SCANS;  continue
                print()
                print("  Copy the selected scan(s) into which folder?\n")
                for i, (fid, fname, count) in enumerate(folder_list, 1):
                    print(f"    {i:>3}. {fname}  ({count} scan{'s' if count != 1 else ''})")
                print()
                raw = ask("  Enter destination folder number", default="1", allow_back=True)
                if raw == BACK:
                    step = STEP_SCANS;  continue
                if not raw.isdigit() or not (1 <= int(raw) <= len(folder_list)):
                    print(f"  ✗ Enter a number between 1 and {len(folder_list)}");  continue
                dest_id, dest_name, _ = folder_list[int(raw) - 1]
                step = STEP_CONFIRM
                continue

            if step == STEP_CONFIRM:
                print(f"\n  About to COPY {len(chosen)} scan(s) into '{dest_name}':")
                print("  (originals are left untouched — this only creates copies)\n")
                for sid, sname, status, fname in chosen:
                    same = "  (same folder — copy will land alongside original)" if fname == dest_name else ""
                    print(f"    • {strip_copy_of(sname)}  [{fname}]{same}")
                confirm = ask("\n  Proceed? (y/n)", default="y", allow_back=True)
                if confirm == BACK:
                    step = STEP_FOLDER;  continue
                if confirm.lower() not in ("y", "yes"):
                    print("  Cancelled.");  return

                print()
                bar = make_bar(len(chosen), "  Copying", position=0, colour="cyan", unit="scan")
                copied, failed = 0, 0
                for sid, sname, status, fname in chosen:
                    try:
                        new_scan, history_desc = copy_scan_with_latest_history(
                            base_url, hdrs, sid, sname, folder_id=dest_id)
                        new_name = new_scan.get("name") or f"Copy of {strip_copy_of(sname)}"
                        new_id   = new_scan.get("id") or new_scan.get("scan_id") or "?"
                        tag      = f"  (history: {history_desc})" if history_desc else "  (no history yet — config only)"
                        bar.write(f"    ✓ {strip_copy_of(sname)}  →  '{new_name}'  (id: {new_id}){tag}")
                        copied += 1
                    except Exception as e:
                        bar.write(f"    ✗ {strip_copy_of(sname)}  —  {e}")
                        failed += 1
                    bar.update(1)
                bar.close()
                _SCAN_CACHE.pop(base_url, None)   # invalidate cache — new scans now exist

                print()
                divider("─")
                print(f"  Copied: {copied}   Failed: {failed}")
                print(f"  Only the latest run's results were carried over (not full history).")
                print(f"  Originals were not touched — only new copies were created.")
                divider("─")
                return

        except Exception as e:
            print(f"  ✗ Error: {e}")
            return


# ══════════════════════════════════════════════════════════════════════════════
# SCAN SCHEDULER
# ══════════════════════════════════════════════════════════════════════════════
def scan_scheduler_menu(cfg):
    """
    Multi-step wizard to schedule scans in Nessus.
    Type 'b'/'back' at any prompt to step back instead of quitting the script.

    Three ways to find scans:
      1. Browse by folder (original flow)
      2. List every scan on the server, regardless of folder
      3. Search scans by name (substring match), regardless of folder
    Either way you land on the same scan-selection → rrule → starttime →
    timezone → confirm pipeline.
    """
    print()
    divider("─")
    print("  Scan Scheduler")
    divider("─")

    try:
        hdrs, token = nessus_ensure_login(cfg)
    except Exception as e:
        print(f"  ✗ {e}");  return

    base_url = cfg["base_url"]
    (STEP_SOURCE, STEP_FOLDER, STEP_SCANS, STEP_RRULE,
     STEP_STARTTIME, STEP_TZ, STEP_CONFIRM) = range(7)
    step = STEP_SOURCE

    selected_folder = None      # set only when browsing by folder
    candidates      = []        # [(scan_id, scan_name, status, folder_name), ...]
    chosen          = []
    rrule = freq_desc = starttime = time_desc = tz = None

    while True:
        try:
            if step == STEP_SOURCE:
                print()
                print("  How do you want to find scans?")
                print("    1. Browse by folder")
                print("    2. List all scans")
                print("    3. Search scans by name")
                print("    4. Back to main menu")
                src = ask("  Choice", default="1")
                if src == "1":
                    step = STEP_FOLDER
                elif src == "2":
                    candidates = list_all_scans(base_url, hdrs)
                    if not candidates:
                        print("  ✗ No scans found on server.");  continue
                    selected_folder = None
                    step = STEP_SCANS
                elif src == "3":
                    kw = ask("  Search keyword(s) — comma-separated for multiple", default="", allow_back=True)
                    if kw == BACK: continue
                    if not kw.strip():
                        print("  ✗ Enter a keyword to search.");  continue
                    candidates = search_scans(base_url, hdrs, kw)
                    if not candidates:
                        print(f"  ✗ No scans matching '{kw}'.");  continue
                    selected_folder = None
                    step = STEP_SCANS
                elif src == "4":
                    return
                else:
                    print("  ✗ Invalid option")
                continue

            if step == STEP_FOLDER:
                folder_list = list_folders_with_counts(base_url, hdrs)
                if not folder_list:
                    print("  ✗ No folders found.");  step = STEP_SOURCE;  continue
                print()
                for i, (fname, count) in enumerate(folder_list, 1):
                    print(f"    {i:>3}. {fname}  ({count} scan{'s' if count != 1 else ''})")
                print()
                raw = ask("  Enter folder number", default="1", allow_back=True)
                if raw == BACK:
                    step = STEP_SOURCE;  continue
                if not raw.isdigit() or not (1 <= int(raw) <= len(folder_list)):
                    print(f"  ✗ Enter a number between 1 and {len(folder_list)}");  continue

                selected_folder = folder_list[int(raw) - 1][0]
                scans_in_folder = list_scans_in_folder(base_url, hdrs, selected_folder)
                if not scans_in_folder:
                    print(f"  ✗ No scans found in '{selected_folder}'.");  continue
                candidates = [(sid, sname, status, selected_folder) for sid, sname, status in scans_in_folder]
                step = STEP_SCANS
                continue

            if step == STEP_SCANS:
                label = f"📁 {selected_folder}" if selected_folder else "Matching scans"
                print(f"\n  {label}\n")
                for i, (sid, sname, status, fname) in enumerate(candidates, 1):
                    tag = "" if selected_folder else f"  [{fname}]"
                    print(f"    {i:>3}. {strip_copy_of(sname)}{tag}  [{status}]")
                print()
                raw_sel = ask("  Scan number(s) to schedule — comma/range, or 'all'",
                              default="all", allow_back=True)
                if raw_sel == BACK:
                    selected_folder = None
                    step = STEP_SOURCE;  continue
                indices = parse_number_selection(raw_sel, len(candidates))
                if not indices:
                    print("  ✗ No valid scan numbers selected.");  continue
                chosen = [candidates[i - 1] for i in indices]
                step = STEP_RRULE
                continue

            if step == STEP_RRULE:
                result = build_rrule_interactive()
                if result == BACK:
                    step = STEP_SCANS;  continue
                rrule, freq_desc = result
                step = STEP_STARTTIME
                continue

            if step == STEP_STARTTIME:
                result = build_starttime_interactive()
                if result == BACK:
                    step = STEP_RRULE;  continue
                starttime, time_desc = result
                step = STEP_TZ
                continue

            if step == STEP_TZ:
                tz = ask("  Timezone (IANA name)", default="Asia/Kolkata", allow_back=True)
                if tz == BACK:
                    step = STEP_STARTTIME;  continue
                step = STEP_CONFIRM
                continue

            if step == STEP_CONFIRM:
                print()
                divider("─")
                print("  Schedule summary")
                divider("─")
                print(f"  Frequency : {freq_desc}")
                print(f"  Starts    : {time_desc}  ({tz})")
                print(f"  RRULE     : {rrule}")
                print(f"  Scans     : {len(chosen)} scan(s)"
                      + (f" in '{selected_folder}'" if selected_folder else ""))
                for sid, sname, status, fname in chosen:
                    tag = "" if selected_folder else f"  [{fname}]"
                    print(f"    • {strip_copy_of(sname)}{tag}")
                divider("─")

                confirm = ask("\n  Apply this schedule? (y/n)", default="y", allow_back=True)
                if confirm == BACK:
                    step = STEP_TZ;  continue
                if confirm.lower() not in ("y", "yes"):
                    print("  Cancelled.");  return

                print()
                bar = make_bar(len(chosen), "  Scheduling", position=0, colour="magenta", unit="scan")
                scheduled, failed = 0, 0
                for sid, sname, status, fname in chosen:
                    try:
                        set_scan_schedule(base_url, hdrs, sid, rrule, starttime, tz)
                        bar.write(f"    ✓ {strip_copy_of(sname)}")
                        scheduled += 1
                    except Exception as e:
                        bar.write(f"    ✗ {strip_copy_of(sname)}  —  {e}")
                        failed += 1
                    bar.update(1)
                bar.close()

                print()
                divider("─")
                print(f"  Scheduled: {scheduled}   Failed: {failed}")
                print(f"  These schedules now live in Nessus — they run automatically,")
                print(f"  even if this script isn't running.")
                divider("─")
                return

        except Exception as e:
            print(f"  ✗ Error: {e}")
            return


# ══════════════════════════════════════════════════════════════════════════════
# MAIN
# ══════════════════════════════════════════════════════════════════════════════
def print_banner():
    divider()
    print("  NCTL — Nessus Control Toolkit")
    print(f"  {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    if not HAS_TQDM:
        print()
        print("  ⚠  tqdm not installed — no progress bars")
        print("     Run:  pip3 install tqdm")
    divider()


def collect_nessus_creds(cfg):
    print()
    server = ask("  Nessus host (IP or hostname)", default=cfg.get("server", "localhost"))
    port   = ask("  Port", default=cfg.get("port", "8834"))
    user   = ask("  Username", default=cfg.get("user", ""))
    passwd = ask("  Password", secret=True)
    cfg.update({"server": server, "port": port, "user": user, "passwd": passwd,
                "base_url": f"https://{server}:{port}"})


def print_done(cfg, con_root, xls_dir=None, pdf_dir=None):
    print()
    divider()
    print("  ✅  All done!")
    print(f"  Per-scan reports : {cfg['output_dir']}")
    print(f"  Consolidated     : {con_root}")
    if xls_dir: print(f"  xlsx (flat)      : {xls_dir}")
    if pdf_dir: print(f"  pdf  (flat)      : {pdf_dir}")
    divider()
    print()


# ══════════════════════════════════════════════════════════════════════════════
# EXPORT PIPELINE  (submenu — export/consolidate/sort phases)
# ══════════════════════════════════════════════════════════════════════════════
def export_pipeline_menu(cfg):
    """
    Export → Consolidate → Sort/Clean/Dedup, in whatever combination you need.
    Lives in its own submenu now that the script also launches, schedules,
    and copies scans — "export" no longer means the whole tool.
    """
    while True:
        print()
        divider("─")
        print("  Export Pipeline")
        divider("─")
        print("  1. Full Pipeline     — Export → Consolidate → Sort/Clean/Dedup")
        print("  2. Phase 1 only      — Export scans from Nessus")
        print("  3. Phase 2 only      — Consolidate existing per-scan reports")
        print("  4. Phase 3 only      — Sort flat + Clean + Deduplicate xlsx")
        print("  5. Phase 2 + 3       — Consolidate then Sort/Clean/Dedup")
        print("  6. Maestro Lookup    — Match a Maestro portal export against existing VA report xlsx files")
        print("  7. Back to main menu")
        divider("─")
        choice = ask("  Option", default="1")

        if choice == "7":
            return

        if choice == "6":
            # ── Maestro Lookup — run the IP match against reports that already exist ──
            print()
            divider("─")
            print("  Maestro Lookup")
            divider("─")
            default_reports = os.path.join(cfg["output_dir"], "consolidated_reports")
            reports_path = ask("  Path containing VA report xlsx files", default=default_reports, allow_back=True)
            if reports_path == BACK:
                continue
            reports_path = os.path.abspath(reports_path.strip())
            if not os.path.isdir(reports_path):
                print(f"  ✗ Not found: {reports_path}");  continue

            pf = ask("  Maestro portal export path (.xlsx)", default="", allow_back=True)
            if pf == BACK:
                continue
            if not pf.strip():
                print("  ✗ Portal file path is required.");  continue

            portal_data, portal_ip_map = load_portal_file(pf.strip())
            if not portal_ip_map:
                print("  ✗ No IP/version data found in that file — is it a Maestro xlsx export?")
                continue

            run_ip_matching_pass(reports_path, portal_ip_map)
            continue

        if choice not in ("1", "2", "3", "4", "5"):
            print("  ✗ Invalid option — enter 1 to 7")
            continue

        root_dir = cfg["output_dir"]
        con_root = os.path.join(root_dir, "consolidated_reports")
        os.makedirs(root_dir, exist_ok=True)
        os.makedirs(con_root, exist_ok=True)

        do_xlsx = cfg["format"] in ("xlsx", "both")
        do_pdf  = cfg["format"] in ("pdf",  "both")

        folder_data  = {}
        xls_dir = pdf_dir = None

        # ── Phase 1 ────────────────────────────────────────────────────
        if choice in ("1", "2"):
            print()
            divider("─")
            print("  PHASE 1 — Exporting scans from Nessus")
            divider("─")
            folder_data = run_phase1(cfg)

        # ── Phase 2 ────────────────────────────────────────────────────
        if choice in ("1", "3", "5"):
            print()
            divider("─")
            print("  PHASE 2 — Consolidating per-folder")
            divider("─")

            # Ask for optional portal data file once before processing
            portal_data, portal_ip_map = {}, {}
            if do_xlsx:
                print()
                print("  Portal data file (optional):")
                print("  • .xlsx — Maestro portal export: matches devices by IP and adds")
                print("    OssPack Version / SPack Version / SPack Release Date next to Host.")
                print("    (crawls every sheet in the file automatically — any count works.)")
                print("  • .txt  — pasted Versa portal summary: populates Director/OSSPack")
                print("    versions and pre-fills the vuln table.")
                pf = ask("  Portal file path (leave blank to skip)", default="")
                if pf.strip():
                    portal_data, portal_ip_map = load_portal_file(pf.strip())
                    if portal_ip_map:
                        print(f"  ✓ Loaded portal xlsx — {len(portal_ip_map)} IP(s) with version data")
                    elif portal_data.get("director_version") or portal_data.get("vuln_names"):
                        print(f"  ✓ Loaded: Director={portal_data['director_version'] or 'n/a'}"
                              f"  OSSPack={portal_data['osspack_version'] or 'n/a'}"
                              f"  Vulns={len(portal_data['vuln_names'])}")
                    else:
                        print("  ⚠  File loaded but no recognisable data found — continuing without it")
                print()

            if choice in ("1", "5"):
                if folder_data:
                    run_phase2_memory(folder_data, con_root, do_xlsx, do_pdf, portal_data=portal_data)
                else:
                    src = ask("  Path to per-scan reports directory", default=root_dir)
                    run_phase2_disk(os.path.abspath(src), con_root, do_xlsx, do_pdf, portal_data=portal_data)

            if choice == "3":
                src = ask("  Path to per-scan reports directory", default=root_dir)
                run_phase2_disk(os.path.abspath(src), con_root, do_xlsx, do_pdf, portal_data=portal_data)

            if portal_ip_map:
                run_ip_matching_pass(con_root, portal_ip_map)

        # ── Phase 3 ────────────────────────────────────────────────────
        if choice in ("1", "5", "4"):
            if choice == "4":
                src = ask("  Path to consolidated_reports folder",
                          default=os.path.join(root_dir, "consolidated_reports"))
                con_root = os.path.abspath(src)
                if not os.path.isdir(con_root):
                    print(f"  ✗ Not found: {con_root}");  continue

            xls_dir, pdf_dir = run_phase3(con_root, root_dir, do_xlsx, do_pdf)

        print_done(cfg, con_root, xls_dir, pdf_dir)


cfg_ref = {}   # module-level ref so signal handler can logout on Ctrl+C


def ensure_startup_login(cfg):
    """
    Logs in to Nessus once, right at startup, before the main menu is ever
    shown — instead of waiting for the first menu option that needs it.
    Retries on failure (there's no menu to fall back to yet), and only gives
    up if the user explicitly declines to try again.
    """
    print()
    divider("─")
    print("  Nessus Login")
    divider("─")
    while True:
        try:
            nessus_ensure_login(cfg)
            print(f"  ✓ Logged in to {cfg['base_url']} as '{cfg['user']}'\n")
            return
        except Exception as e:
            print(f"\n  ✗ {e}")
            retry = ask("  Try logging in again? (y/n)", default="y")
            if retry.lower() not in ("y", "yes"):
                print("\n  Cannot continue without a Nessus login. Exiting.\n")
                sys.exit(1)


def main():
    global cfg_ref
    cfg = {
        "server": "localhost", "port": "8834",
        "user": "", "passwd": "",
        "base_url": "https://localhost:8834",
        "output_dir": os.path.abspath(f"./nessus_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}"),
        "format": "both", "pdf_chapters": "vuln_by_host", "skip_empty": False,
    }

    cfg_ref = cfg
    log_path = setup_session_logging(cfg)
    print_banner()
    print(f"  Logging full session output to: {log_path}")

    ensure_startup_login(cfg)

    while True:
        print()
        divider("─")
        print("  Main Menu")
        divider("─")
        print("  1. Export Pipeline   — Export → Consolidate → Sort/Clean/Dedup")
        print("  2. Single Folder     — Pick one scan folder, run export pipeline on it")
        print("  3. Scan Launcher     — Pick a folder + scans, launch them now")
        print("  4. Scan Scheduler    — Pick a folder + scans, set a recurring schedule")
        print("  5. Scan Copier       — Find scans, copy them + latest history to another folder")
        print("  6. Settings          — Format, PDF chapters, output dir …")
        print("  7. Exit")
        divider("─")
        choice = ask("  Option", default="1")

        if choice == "7":
            if cfg.get("_token"):
                nessus_logout(cfg.get("base_url", ""), cfg["_token"])
            print("\n  Goodbye!\n");  sys.exit(0)

        elif choice == "6":
            settings_menu(cfg)

        elif choice == "5":
            scan_copier_menu(cfg)

        elif choice == "4":
            scan_scheduler_menu(cfg)

        elif choice == "3":
            scan_launcher_menu(cfg)

        elif choice == "2":
            # ── Single Folder pipeline ───────────────────────────────────────
            print()
            divider("─")
            print("  Fetching scan folders from Nessus...")
            divider("─")
            try:
                hdrs, token = nessus_ensure_login(cfg)
            except Exception as e:
                print(f"  ✗ {e}");  continue

            base_url = cfg["base_url"]
            STEP_FOLDER, STEP_SCANS = range(2)
            step = STEP_FOLDER
            selected_folder, scans_in_folder, chosen_ids = None, [], None

            while True:
                if step == STEP_FOLDER:
                    folder_list = list_folders_with_counts(base_url, hdrs)
                    if not folder_list:
                        print("  ✗ No folders found.");  selected_folder = None;  break

                    print()
                    for i, (fname, count) in enumerate(folder_list, 1):
                        print(f"    {i:>3}. {fname}  ({count} scan{'s' if count != 1 else ''})")
                    print()

                    raw = ask("  Enter folder number", default="1", allow_back=True)
                    if raw == BACK:
                        selected_folder = None;  break
                    if not raw.isdigit() or not (1 <= int(raw) <= len(folder_list)):
                        print(f"  ✗ Enter a number between 1 and {len(folder_list)}");  continue

                    selected_folder = folder_list[int(raw) - 1][0]
                    scans_in_folder = list_scans_in_folder(base_url, hdrs, selected_folder)
                    if not scans_in_folder:
                        print(f"  ✗ No scans found in '{selected_folder}'.");  continue
                    step = STEP_SCANS
                    continue

                if step == STEP_SCANS:
                    print(f"\n  📁 {selected_folder}\n")
                    for i, (sid, sname, status) in enumerate(scans_in_folder, 1):
                        print(f"    {i:>3}. {strip_copy_of(sname)}  [{status}]")
                    print()
                    raw_sel = ask("  Scan number(s) to run — comma/range, or 'all'",
                                  default="all", allow_back=True)
                    if raw_sel == BACK:
                        step = STEP_FOLDER;  continue
                    indices = parse_number_selection(raw_sel, len(scans_in_folder))
                    if not indices:
                        print("  ✗ No valid scan numbers selected.");  continue
                    chosen = [scans_in_folder[i - 1] for i in indices]
                    chosen_ids = {sid for sid, sname, status in chosen}
                    print(f"\n  ✓ Selected {len(chosen)} scan(s) in: {selected_folder}\n")
                    break

            if not selected_folder or not chosen_ids:
                continue

            root_dir = cfg["output_dir"]
            con_root = os.path.join(root_dir, "consolidated_reports")
            os.makedirs(root_dir, exist_ok=True)
            os.makedirs(con_root, exist_ok=True)
            do_xlsx = cfg["format"] in ("xlsx", "both")
            do_pdf  = cfg["format"] in ("pdf",  "both")

            divider("─")
            print("  PHASE 1 — Exporting selected scans from Nessus")
            divider("─")
            folder_data = run_phase1(cfg, folder_filter=selected_folder, scan_ids=chosen_ids)

            if folder_data:
                divider("─")
                print("  PHASE 2 — Consolidating")
                divider("─")
                portal_data, portal_ip_map = {}, {}
                if do_xlsx:
                    pf = ask("  Portal file path (.xlsx for IP match, or .txt — leave blank to skip)", default="")
                    if pf.strip():
                        portal_data, portal_ip_map = load_portal_file(pf.strip())
                run_phase2_memory(folder_data, con_root, do_xlsx, do_pdf, portal_data=portal_data)
                if portal_ip_map:
                    run_ip_matching_pass(con_root, portal_ip_map)

                xls_dir, pdf_dir = run_phase3(con_root, root_dir, do_xlsx, do_pdf)
                print_done(cfg, con_root, xls_dir, pdf_dir)
            else:
                print("  ✗ No data exported for this folder — skipping consolidation.")

        elif choice == "1":
            export_pipeline_menu(cfg)

        else:
            print("  ✗ Invalid option — enter 1 to 7")


if __name__ == "__main__":
    # ── Kill switch ─────────────────────────────────────────────────────────────
    # A single Ctrl+C may only interrupt a blocking call (e.g. a requests.get
    # stuck waiting on Nessus), not the whole script, depending on where the
    # signal lands. Pressing Ctrl+C a second time forces an immediate hard
    # exit via os._exit(), which terminates the process unconditionally —
    # no cleanup, no exception propagation, no chance of hanging again.
    _interrupt_count = {"n": 0}

    def _sigint_handler(signum, frame):
        _interrupt_count["n"] += 1
        if _interrupt_count["n"] >= 2:
            print("\n\n  ⚠  Force-killing now.\n")
            os._exit(1)
        print("\n\n  Interrupted — press Ctrl+C again within a few seconds to force-quit.\n")
        raise KeyboardInterrupt

    signal.signal(signal.SIGINT, _sigint_handler)

    try:
        main()
    except KeyboardInterrupt:
        if cfg_ref.get("_token"):
            nessus_logout(cfg_ref.get("base_url", ""), cfg_ref["_token"])
        print("\n\n  Interrupted. Exiting.\n")
        sys.exit(0)
