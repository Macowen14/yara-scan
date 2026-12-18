#!/usr/bin/env python3
"""
Auto-scan files arriving in a Downloads directory.
Quarantines suspicious files and generates JSON+Markdown reports.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import threading
import uuid
from collections import Counter
from dataclasses import dataclass, asdict, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

# ============================================================
# Configuration
# ============================================================
DOWNLOADS_DIR = Path.home() / "Downloads"
QUARANTINE_DIR = Path.home() / ".quarantine"
REPORTS_DIR = Path.home() / ".scan_reports"
LOG_FILE = REPORTS_DIR / "scanner.log"
YARA_RULES_DIR = Path.home() / ".yara_rules"   

IGNORE_SUFFIXES = {".crdownload", ".part", ".tmp", ".download", ".partial"}

STABILITY_CHECKS = 3
STABILITY_INTERVAL = 0.7

MAX_ARCHIVE_DEPTH = 3
MAX_EXTRACT_BYTES = 500 * 1024 * 1024
MAX_EXTRACT_FILES = 2000
MAX_ENTROPY_SAMPLE = 4 * 1024 * 1024   # bytes sampled for entropy
TIMEOUT = 300
FILE_TYPE_TIMEOUT = 20

ARCHIVE_EXTENSIONS = {
    ".zip", ".gz", ".7z", ".rar", ".tar", ".bz2", ".xz", ".zst",
    ".tgz", ".tbz2", ".txz",
}
ARCHIVE_MIME_PREFIXES = (
    "application/zip", "application/x-tar", "application/gzip",
    "application/x-gzip", "application/x-7z", "application/vnd.rar",
    "application/x-rar", "application/x-bzip", "application/x-xz",
    "application/zstd",
)

# Severity → weight. Findings carry a severity; the engine sums weights.
SEVERITY_WEIGHTS = {
    "info": 0,
    "low": 10,
    "medium": 25,
    "high": 50,
    "critical": 100,
}

# Verdict thresholds
SUSPICIOUS_THRESHOLD = 25
MALICIOUS_THRESHOLD = 100

# ============================================================
# Extension → expected MIME prefixes
# ============================================================
# Each entry is a tuple of *prefixes*; a match means
# mime.startswith(prefix) is True for any prefix.
# Multiple entries handle container formats (OOXML is ZIP),
# and libmagic platform variation.
EXT_MAP: dict[str, tuple[str, ...]] = {
    # --- Documents ---
    ".pdf":  ("application/pdf",),
    ".doc":  ("application/msword", "application/x-ole-storage", "application/CDFV2"),
    ".docx": (
        "application/vnd.openxmlformats-officedocument.wordprocessingml",
        "application/zip",          # container — will be checked deeper
    ),
    ".xls":  ("application/vnd.ms-excel", "application/x-ole-storage", "application/CDFV2"),
    ".xlsx": (
        "application/vnd.openxmlformats-officedocument.spreadsheetml",
        "application/zip",
    ),
    ".ppt":  ("application/vnd.ms-powerpoint", "application/x-ole-storage", "application/CDFV2"),
    ".pptx": (
        "application/vnd.openxmlformats-officedocument.presentationml",
        "application/zip",
    ),
    ".odt":  ("application/vnd.oasis.opendocument.text", "application/zip"),
    ".ods":  ("application/vnd.oasis.opendocument.spreadsheet", "application/zip"),
    ".odp":  ("application/vnd.oasis.opendocument.presentation", "application/zip"),
    ".rtf":  ("application/rtf", "text/rtf"),
    ".csv":  ("text/csv", "text/plain"),
    ".txt":  ("text/plain",),
    ".md":   ("text/plain", "text/markdown"),

    # --- Images ---
    ".jpg":  ("image/jpeg",),
    ".jpeg": ("image/jpeg",),
    ".png":  ("image/png",),
    ".gif":  ("image/gif",),
    ".webp": ("image/webp",),
    ".bmp":  ("image/bmp", "image/x-ms-bmp"),
    ".tif":  ("image/tiff",),
    ".tiff": ("image/tiff",),
    ".svg":  ("image/svg+xml", "text/xml", "application/xml", "text/plain"),
    ".ico":  ("image/vnd.microsoft.icon", "image/x-icon"),
    ".heic": ("image/heic",),

    # --- Archives ---
    ".zip":  ("application/zip",),
    ".gz":   ("application/gzip", "application/x-gzip"),
    ".7z":   ("application/x-7z-compressed",),
    ".rar":  ("application/vnd.rar", "application/x-rar"),
    ".tar":  ("application/x-tar",),
    ".bz2":  ("application/x-bzip2", "application/x-bzip"),
    ".xz":   ("application/x-xz",),
    ".zst":  ("application/zstd",),

    # --- Executables / packages ---
    ".exe":  ("application/x-dosexec", "application/x-msdownload"),
    ".dll":  ("application/x-dosexec", "application/x-msdownload"),
    ".msi":  ("application/x-msi", "application/x-dosexec"),
    ".elf":  ("application/x-executable", "application/x-pie-executable",
              "application/x-sharedlib"),
    ".deb":  ("application/vnd.debian.binary-package", "application/x-ar", "application/ar"),
    ".rpm":  ("application/x-rpm", "application/x-rpm-binary"),
    ".sh":   ("text/x-shellscript", "application/x-shellscript", "text/plain"),
    ".py":   ("text/x-python", "text/x-script.python", "text/plain"),
    ".js":   ("text/javascript", "application/javascript", "text/plain"),
    ".ps1":  ("text/plain", "text/x-powershell"),

    # --- Media ---
    ".mp3":  ("audio/mpeg",),
    ".mp4":  ("video/mp4",),
    ".mkv":  ("video/x-matroska",),
    ".wav":  ("audio/x-wav", "audio/wav"),
    ".flac": ("audio/flac", "audio/x-flac"),
}

# Extensions that are *by themselves* executable / dangerous
EXECUTABLE_EXTENSIONS = {
    ".exe", ".dll", ".scr", ".bat", ".cmd", ".com", ".pif", ".cpl",
    ".msi", ".msp", ".jar", ".lnk", ".hta", ".vbs", ".vbe", ".js",
    ".jse", ".wsf", ".wsh", ".ps1", ".psm1", ".reg",
    ".elf", ".so", ".run", ".appimage",
}

# MIME types that indicate "this is actually runnable code"
EXECUTABLE_MIMES = (
    "application/x-dosexec",
    "application/x-msdownload",
    "application/x-executable",
    "application/x-pie-executable",
    "application/x-sharedlib",
    "application/x-msi",
    "application/java-archive",
)

# ============================================================
# Logging
# ============================================================
REPORTS_DIR.mkdir(parents=True, exist_ok=True)
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[logging.FileHandler(LOG_FILE), logging.StreamHandler()],
)
log = logging.getLogger("scanner")


# ============================================================
# Data model
# ============================================================
@dataclass
class Finding:
    code: str
    severity: str        # info|low|medium|high|critical
    message: str
    detail: Optional[str] = None

    @property
    def weight(self) -> int:
        return SEVERITY_WEIGHTS[self.severity]


@dataclass
class ScanResult:
    path: str
    size: int
    sha256: str
    scanned_at: str
    file_type: str = ""
    mime: str = ""
    extension: str = ""
    entropy: float = 0.0
    exiftool: dict = field(default_factory=dict)
    clamav: dict = field(default_factory=dict)
    archive: dict = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    score: int = 0
    verdict: str = "clean"     # clean | suspicious | malicious | unverifiable
    action: str = "none"
    quarantined_to: Optional[str] = None

    def add(self, code: str, severity: str, message: str, detail: str | None = None) -> None:
        self.findings.append(Finding(code, severity, message, detail))


# ============================================================
# Helpers
# ============================================================
def sha256_of(path: Path, chunk: int = 1 << 20) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(chunk), b""):
            h.update(block)
    return h.hexdigest()


def entropy_of(path: Path, sample: int = MAX_ENTROPY_SAMPLE) -> float:
    """Shannon entropy in bits/byte. ~8.0 = encrypted/packed, <5 = text-ish."""
    try:
        size = path.stat().st_size
        if size == 0:
            return 0.0
        with path.open("rb") as f:
            data = f.read(min(size, sample))
        if not data:
            return 0.0
        counts = Counter(data)
        n = len(data)
        return -sum((c / n) * math.log2(c / n) for c in counts.values())
    except OSError:
        return 0.0


def run(cmd: list[str], timeout: int = TIMEOUT) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(
            cmd, capture_output=True, text=True,
            timeout=timeout, check=False, errors="replace",
        )
    except subprocess.TimeoutExpired:
        log.warning("Timeout: %s", " ".join(cmd))
        return subprocess.CompletedProcess(cmd, 124, "", "timeout")
    except FileNotFoundError:
        log.error("Tool not found: %s", cmd[0])
        return subprocess.CompletedProcess(cmd, 127, "", f"{cmd[0]} not found")


def wait_until_stable(path: Path) -> bool:
    last = -1
    stable = 0
    for _ in range(STABILITY_CHECKS * 3):
        if not path.exists():
            return False
        try:
            size = path.stat().st_size
        except OSError:
            return False
        if size == last and size > 0:
            stable += 1
            if stable >= STABILITY_CHECKS:
                return True
        else:
            stable = 0
            last = size
        time.sleep(STABILITY_INTERVAL)
    return False


# ============================================================
# Scanners
# ============================================================
def scan_file_type(path: Path, res: ScanResult) -> None:
    """Identify MIME + magic; compare against EXT_MAP with graduated severity."""
    r = run(["file", "-b", "--mime-type", str(path)], timeout=FILE_TYPE_TIMEOUT)
    mime = r.stdout.strip()
    res.mime = mime
    res.file_type = mime or "unknown"
    res.extension = path.suffix.lower()

    if r.returncode == 124:
        res.add("file_type_timeout", "info", "File type identification timed out")
        return
    if r.returncode != 0:
        res.add("file_type_error", "info",
                f"File type identification failed: {r.stderr.strip()[:120]}")
        return

    expected = EXT_MAP.get(res.extension)

    # --- Unknown extension: info only, no score ---
    if expected is None:
        res.add("unknown_extension", "info",
                f"Unknown extension: {res.extension or '(none)'}")
        # Still check: is it executable content?
        if mime.startswith(EXECUTABLE_MIMES):
            res.add("exe_content_unknown_ext", "medium",
                    f"Executable content with unknown extension ({res.extension or 'none'})",
                    mime)
        return

    # --- Known extension: check MIME ---
    matched = any(mime.startswith(p) for p in expected)
    if matched:
        return

    # Descriptions are only needed for mismatches; avoiding this second process
    # for every matching archive member makes recursive scans much faster.
    description = run(
        ["file", "-b", str(path)],
        timeout=FILE_TYPE_TIMEOUT,
    )
    desc = description.stdout.strip()
    if desc:
        res.file_type = f"{mime} ({desc})"

    # Graduated severity based on what was *expected* vs what was *found*
    ext_claims_exec = res.extension in EXECUTABLE_EXTENSIONS
    content_is_exec = mime.startswith(EXECUTABLE_MIMES)

    if content_is_exec and not ext_claims_exec:
        # e.g. invoice.pdf is actually an EXE → classic malware trick
        res.add("mime_mismatch_exe", "critical",
                f"{res.extension} identified as executable ({mime})",
                desc)
    elif ext_claims_exec and not content_is_exec:
        res.add("mime_mismatch_claimed_exe", "low",
                f"{res.extension} is not executable content ({mime})")
    else:
        res.add("mime_mismatch", "medium",
                f"Extension {res.extension} → MIME {mime} "
                f"(expected one of {', '.join(expected)})")

def scan_yara(path: Path, res: ScanResult) -> None:
    tool = shutil.which("yara")
    if not tool:
        res.add("yara_missing", "info", "yara not installed")
        return
    rules = YARA_RULES_DIR
    if not rules.exists() or not any(rules.glob("*.yar*")):
        res.add("yara_no_rules", "info", "No YARA rules configured")
        return

    r = run([tool, "-s", "-r", str(rules), str(path)])
    if r.returncode != 0 and not r.stdout.strip():
        return
    matches = re.findall(r"^(\S+)\s+", r.stdout, re.MULTILINE)
    if matches:
        uniq = sorted(set(matches))
        res.add("yara_match", "high",
                f"YARA matched: {', '.join(uniq)}",
                r.stdout.strip()[:300])
        

def scan_entropy(path: Path, res: ScanResult) -> None:
    """High entropy suggests encryption/packing. Informational only for
    non-executable files; stronger signal for executables."""
    e = entropy_of(path)
    res.entropy = round(e, 3)

    ext_is_archive = res.extension in {".zip", ".gz", ".7z", ".rar",
                                       ".tar", ".bz2", ".xz", ".zst"}
    ext_is_media = res.extension in {".jpg", ".jpeg", ".png", ".mp3",
                                     ".mp4", ".mkv", ".heic"}
    if ext_is_archive or ext_is_media:
        return  # already expected to be high-entropy

    if e > 7.5 and res.extension in EXECUTABLE_EXTENSIONS:
        res.add("high_entropy_exe", "medium",
                f"Executable has high entropy ({e:.2f}) — possibly packed",
                None)
    elif e > 7.9:
        res.add("high_entropy", "low",
                f"Unusually high entropy ({e:.2f})")


def scan_exiftool(path: Path, res: ScanResult) -> None:
    r = run(["exiftool", "-j", "-n", str(path)])
    if r.returncode != 0 or not r.stdout.strip():
        return
    try:
        meta = json.loads(r.stdout)[0]
    except (json.JSONDecodeError, IndexError):
        return

    keep = {k: v for k, v in meta.items()
            if any(k.startswith(p) for p in
                   ("File", "Author", "Creator", "Producer", "Company",
                    "Software", "Title", "CreateDate", "ModifyDate",
                    "MIME", "PDF", "XMP", "Warning", "Error"))}
    res.exiftool = keep

    if "Error" in meta:
        res.add("exiftool_error", "low", f"exiftool: {meta['Error']}")
    elif "Warning" in meta:
        res.add("exiftool_warning", "info", f"exiftool: {meta['Warning']}")


def scan_clamav(path: Path, res: ScanResult) -> None:
    tool = shutil.which("clamdscan") or shutil.which("clamscan")
    if not tool:
        res.add("clamav_missing", "info", "ClamAV not installed")
        return

    r = run([tool, "--no-summary", "--stdout", str(path)])
    if r.returncode == 1 or "FOUND" in r.stdout:
        sig = re.search(r":\s*(.+?)\s+FOUND", r.stdout)
        name = sig.group(1) if sig else "unknown"
        res.clamav = {"infected": True, "signature": name}
        res.add("clamav_infected", "critical",
                f"ClamAV: {name}", name)
    elif r.returncode == 0:
        res.clamav = {"infected": False}
    else:
        res.clamav = {"infected": None, "error": r.stderr.strip()[:200]}
        res.add("clamav_error", "info", f"ClamAV error: {r.stderr.strip()[:120]}")


def scan_archive(path: Path, res: ScanResult, depth: int = 0) -> None:
    """List archive; enforce limits *before* extraction; recurse on extracted."""
    if (path.suffix.lower() not in ARCHIVE_EXTENSIONS
            and not any(res.mime.startswith(prefix) for prefix in ARCHIVE_MIME_PREFIXES)):
        return

    if depth > MAX_ARCHIVE_DEPTH:
        res.add("archive_depth", "medium",
                f"Archive recursion depth exceeded ({depth})")
        return

    listing = run(["7z", "l", "-slt", str(path)])
    if listing.returncode != 0:
        return  # not an archive

    entries = re.findall(r"^Path = (.+)$", listing.stdout, re.MULTILINE)
    sizes = [int(x) for x in re.findall(r"^Size = (\d+)$", listing.stdout, re.MULTILINE)]
    total_size = sum(sizes)
    count = len(entries)

    res.archive = {
        "entries": count,
        "total_size": total_size,
        "files": entries[:50],
    }

    # --- Pre-extraction checks (feedback item #4) ---
    blocked = False

    if count > MAX_EXTRACT_FILES:
        res.add("archive_too_many_files", "high",
                f"Archive has {count} files (limit {MAX_EXTRACT_FILES})")
        blocked = True
    if total_size > MAX_EXTRACT_BYTES:
        res.add("archive_too_large", "high",
                f"Archive expands to {total_size} bytes "
                f"(limit {MAX_EXTRACT_BYTES})")
        blocked = True

    # Compression ratio = bomb heuristic
    try:
        archive_size = path.stat().st_size
        if archive_size > 0 and total_size / archive_size > 100:
            res.add("archive_ratio", "high",
                    f"Compression ratio {total_size / archive_size:.0f}:1 "
                    f"— possible zip bomb")
            blocked = True
    except OSError:
        pass

    # Suspicious entries (checked on listing even if extraction blocked)
    bad = [e for e in entries
           if Path(e).suffix.lower() in EXECUTABLE_EXTENSIONS]
    if bad:
        res.add("archive_executables", "high",
                f"Archive contains {len(bad)} executable(s)",
                ", ".join(bad[:5]))

    if "Encrypted = +" in listing.stdout or "Headers Error" in listing.stdout:
        res.add("archive_encrypted", "medium",
                "Encrypted archive — contents unverifiable")
        res.verdict = "unverifiable"
        blocked = True

    if blocked:
        return  # refuse to extract

    # --- Safe extraction + recursion ---
    with tempfile.TemporaryDirectory() as td:
        # 7z can enforce memory limits with -mem; still rely on our caps
        r2 = run(["7z", "x", "-y", f"-o{td}", str(path)])
        if r2.returncode != 0:
            res.add("archive_extract_failed", "info",
                    "7z extraction failed", r2.stderr.strip()[:120])
            return

        # Post-extraction: double-check actual disk usage
        actual_bytes = 0
        actual_files = 0
        for root, _, files in os.walk(td):
            for fn in files:
                actual_files += 1
                try:
                    actual_bytes += (Path(root) / fn).stat().st_size
                except OSError:
                    pass
                if actual_files > MAX_EXTRACT_FILES or actual_bytes > MAX_EXTRACT_BYTES:
                    res.add("archive_oversize_extract", "high",
                            "Extracted size exceeded limits during extraction")
                    return

        scanned_members = 0
        for root, _, files in os.walk(td):
            for fn in files:
                sub = Path(root) / fn
                try:
                    sub_res = scan_one_file(
                        sub,
                        recurse=True,
                        depth=depth + 1,
                        scan_auxiliary=False,
                    )
                    scanned_members += 1
                    if scanned_members % 50 == 0:
                        log.info("Scanned %d members in %s", scanned_members, path.name)
                    # Fold inner findings, scaled down to avoid double-counting
                    for f in sub_res.findings:
                        if f.severity in ("info", "low"):
                            continue
                        res.findings.append(Finding(
                            f"inner:{f.code}",
                            f.severity,
                            f"[archive] {f.message}",
                            f.detail,
                        ))
                except Exception as e:  # noqa
                    log.debug("inner scan failed for %s: %s", sub, e)


# ============================================================
# Orchestration
# ============================================================
def scan_one_file(
    path: Path,
    recurse: bool = True,
    depth: int = 0,
    scan_auxiliary: bool = True,
) -> ScanResult:
    st = path.stat()
    res = ScanResult(
        path=str(path),
        size=st.st_size,
        sha256=sha256_of(path),
        scanned_at=datetime.now(timezone.utc).isoformat(),
    )

    scan_file_type(path, res)
    scan_entropy(path, res)
    if scan_auxiliary:
        scan_exiftool(path, res)
        scan_clamav(path, res)
    if recurse:
        scan_archive(path, res, depth=depth)

    # --- Scoring: sum finding weights, apply verdict thresholds ---
    res.score = sum(f.weight for f in res.findings)

    # Unverifiable overrides clean only
    if res.verdict != "unverifiable":
        if res.score >= MALICIOUS_THRESHOLD:
            res.verdict = "malicious"
        elif res.score >= SUSPICIOUS_THRESHOLD:
            res.verdict = "suspicious"
        else:
            res.verdict = "clean"

    return res


def quarantine(path: Path) -> Optional[Path]:
    """Move a suspicious file to quarantine without overwriting prior samples."""
    QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)

    # Prefixes remain parseable by the restore command.  A UUID prevents
    # collisions when multiple files arrive with the same name in one second.
    target = QUARANTINE_DIR / f"{int(time.time())}_{uuid.uuid4().hex[:8]}_{path.name}"
    try:
        shutil.move(str(path), target)
        log.info("Quarantined: %s -> %s", path, target)
        return target
    except Exception as e:
        log.error("Quarantine failed for %s: %s", path, e)
        return None


def write_report(res: ScanResult) -> Path:
    """Write machine-readable JSON and human-readable Markdown reports atomically."""
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%f")
    digest = res.sha256[:12] or "unknown"
    safe_name = re.sub(r"[^A-Za-z0-9._-]+", "_", Path(res.path).name).strip("._") or "unnamed"
    base = REPORTS_DIR / f"{stamp}_{digest}_{safe_name}"

    serializable = asdict(res)
    json_path = base.with_suffix(".json")
    md_path = base.with_suffix(".md")

    # Write a sibling temporary file first, then replace it.  This avoids
    # leaving a partial report if the process is interrupted.
    fd, temp_json = tempfile.mkstemp(prefix=".report-", suffix=".json", dir=REPORTS_DIR)
    os.close(fd)
    temp_json_path = Path(temp_json)
    temp_json_path.write_text(json.dumps(serializable, indent=2), encoding="utf-8")
    temp_json_path.replace(json_path)

    md = [
        f"# Scan Report — {Path(res.path).name}",
        f"- **Path:** `{res.path}`",
        f"- **Size:** {res.size} bytes",
        f"- **SHA-256:** `{res.sha256}`",
        f"- **MIME:** `{res.mime}`",
        f"- **Entropy:** {res.entropy:.2f} bits/byte",
        f"- **Scanned:** {res.scanned_at}",
        f"- **Verdict:** **{res.verdict.upper()}** (score {res.score})",
        f"- **Action:** {res.action}" + (
            f" → `{res.quarantined_to}`" if res.quarantined_to else ""
        ),
        "",
        "## Findings",
    ]
    if res.findings:
        for f in res.findings:
            md.append(f"- `[{f.severity}]` {f.code} — {f.message}"
                      + (f"  \n  `{f.detail}`" if f.detail else ""))
    else:
        md.append("- none")

    md += ["", "## ClamAV", json.dumps(res.clamav, indent=2)]
    md += ["", "## Archive", json.dumps(res.archive, indent=2)]
    md += ["", "## Metadata (trimmed)",
           json.dumps(res.exiftool, indent=2, default=str)]

    fd, temp_md = tempfile.mkstemp(prefix=".report-", suffix=".md", dir=REPORTS_DIR)
    os.close(fd)
    temp_md_path = Path(temp_md)
    temp_md_path.write_text("\n".join(md), encoding="utf-8")
    temp_md_path.replace(md_path)
    return md_path


def prune_old_reports(max_age_days: int = 30) -> None:
    cutoff = time.time() - max_age_days * 86400
    for p in REPORTS_DIR.iterdir():
        if p.name == "scanner.log":
            continue
        try:
            if p.stat().st_mtime < cutoff:
                p.unlink()
        except OSError:
            pass


def process_file(path: Path) -> None:
    if path.suffix.lower() in IGNORE_SUFFIXES:
        return
    if not path.is_file():
        return
    if QUARANTINE_DIR in path.parents:
        return

    log.info("New file: %s", path)
    if not wait_until_stable(path):
        log.warning("File not stable / vanished: %s", path)
        return

    try:
        res = scan_one_file(path)
    except Exception as e:
        log.exception("Scan failed for %s: %s", path, e)
        return

    if res.verdict in ("malicious", "suspicious"):
        q = quarantine(path)
        res.action = "quarantined"
        res.quarantined_to = str(q) if q else None

    report = write_report(res)
    log.info("Report: %s — verdict=%s score=%d",
             report, res.verdict, res.score)


# ============================================================
# Watchdog
# ============================================================
class DownloadHandler(FileSystemEventHandler):
    """Debounce repeated watchdog notifications for the same file."""

    def __init__(self) -> None:
        super().__init__()
        self._lock = threading.Lock()
        self._active: set[str] = set()

    def _process_once(self, path: Path) -> None:
        key = str(path.absolute())
        with self._lock:
            if key in self._active:
                return
            self._active.add(key)
        try:
            process_file(path)
        finally:
            with self._lock:
                self._active.discard(key)

    def on_created(self, event):
        if event.is_directory:
            return
        p = Path(event.src_path)
        time.sleep(0.5)
        self._process_once(p)

    def on_moved(self, event):
        if event.is_directory:
            return
        self._process_once(Path(event.dest_path))


# ============================================================
# CLI
# ============================================================
def configure_paths(args: argparse.Namespace) -> None:
    """Apply CLI path overrides to the existing single-file configuration."""
    global DOWNLOADS_DIR, QUARANTINE_DIR, REPORTS_DIR, LOG_FILE, YARA_RULES_DIR

    if getattr(args, "downloads", None):
        DOWNLOADS_DIR = Path(args.downloads).expanduser().resolve()
    if getattr(args, "quarantine", None):
        QUARANTINE_DIR = Path(args.quarantine).expanduser().resolve()
    if getattr(args, "reports", None):
        REPORTS_DIR = Path(args.reports).expanduser().resolve()
    if getattr(args, "yara_rules", None):
        YARA_RULES_DIR = Path(args.yara_rules).expanduser().resolve()

    LOG_FILE = REPORTS_DIR / "scanner.log"
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    for handler in list(log.handlers):
        log.removeHandler(handler)
        handler.close()
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        handlers=[logging.FileHandler(LOG_FILE), logging.StreamHandler()],
        force=True,
    )
    globals()["log"] = logging.getLogger("scanner")


def cmd_watch(args):
    configure_paths(args)
    DOWNLOADS_DIR.mkdir(parents=True, exist_ok=True)
    prune_old_reports()
    log.info("Watching %s", DOWNLOADS_DIR)
    observer = Observer()
    observer.schedule(DownloadHandler(), str(DOWNLOADS_DIR), recursive=False)
    observer.start()
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        observer.stop()
    observer.join()


def cmd_scan(args):
    configure_paths(args)
    p = Path(args.path).expanduser().resolve()
    if not p.is_file():
        print(f"Not a file: {p}", file=sys.stderr)
        sys.exit(2)
    try:
        res = scan_one_file(p)
    except (OSError, subprocess.SubprocessError) as exc:
        print(f"Scan failed: {exc}", file=sys.stderr)
        sys.exit(2)
    report = write_report(res)
    print(f"Verdict: {res.verdict} (score {res.score})")
    print(f"Report:  {report}")
    sys.exit(0 if res.verdict == "clean" else 1)


def cmd_restore(args):
    configure_paths(args)
    src = Path(args.quarantined).expanduser()
    if not src.is_file():
        print(f"Not found: {src}", file=sys.stderr)
        sys.exit(2)
    # Accept both the original timestamp prefix and timestamp + UUID names.
    name = re.sub(r"^\d+_[0-9a-f]{8}_", "", src.name)
    name = re.sub(r"^\d+_", "", name)
    dest_dir = Path(args.to).expanduser().resolve() if args.to else DOWNLOADS_DIR
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest = dest_dir / name
    if dest.exists():
        print(f"Refusing to overwrite: {dest}", file=sys.stderr)
        sys.exit(1)
    shutil.move(str(src), dest)
    print(f"Restored: {dest}")


def main():
    ap = argparse.ArgumentParser(
        description="Auto-scan files, quarantine risky downloads, and write reports",
    )
    sub = ap.add_subparsers(dest="cmd", required=True)

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--downloads", help="Downloads directory (watch mode)")
    common.add_argument("--quarantine", help="Quarantine directory")
    common.add_argument("--reports", help="Report and log directory")
    common.add_argument("--yara-rules", help="YARA rules directory")

    sub.add_parser(
        "watch",
        parents=[common],
        help="Watch Downloads and scan on arrival",
    ).set_defaults(func=cmd_watch)

    p_scan = sub.add_parser(
        "scan",
        parents=[common],
        help="Scan one file immediately",
    )
    p_scan.add_argument("path")
    p_scan.set_defaults(func=cmd_scan)

    p_restore = sub.add_parser(
        "restore",
        parents=[common],
        help="Restore a quarantined file",
    )
    p_restore.add_argument("quarantined")
    p_restore.add_argument("--to", help="Destination dir (default: Downloads)")
    p_restore.set_defaults(func=cmd_restore)

    args = ap.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()