"""Small, dependency-free helpers shared by plugins."""

from __future__ import annotations

import hashlib
import ipaddress
import math
import os
import re
import stat
import subprocess
import sys
import time
import zlib
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Iterator, Optional, Sequence

# Hide console windows of helper processes when running as a GUI app.
CREATE_NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0
CREATE_NEW_CONSOLE = 0x00000010 if sys.platform == "win32" else 0
CREATE_NEW_PROCESS_GROUP = 0x00000200 if sys.platform == "win32" else 0


# --------------------------------------------------------------------------
# hashing / entropy
# --------------------------------------------------------------------------


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def hash_bytes(data: bytes) -> dict[str, str]:
    return {
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def hash_file(path: str | Path, algorithms: Sequence[str] = ("md5", "sha1", "sha256"),
              max_bytes: Optional[int] = None) -> dict[str, str]:
    """Hash a file in chunks. Returns {} if the file cannot be read."""
    hashers = {name: hashlib.new(name) for name in algorithms if name != "crc32"}
    crc = 0
    read = 0
    try:
        with open(path, "rb") as fh:
            while True:
                chunk = fh.read(1024 * 1024)
                if not chunk:
                    break
                if max_bytes is not None and read + len(chunk) > max_bytes:
                    chunk = chunk[: max_bytes - read]
                read += len(chunk)
                for h in hashers.values():
                    h.update(chunk)
                if "crc32" in algorithms:
                    crc = zlib.crc32(chunk, crc)
                if max_bytes is not None and read >= max_bytes:
                    break
    except OSError:
        return {}
    result = {name: h.hexdigest() for name, h in hashers.items()}
    if "crc32" in algorithms:
        result["crc32"] = f"{crc & 0xFFFFFFFF:08x}"
    return result


def read_file_safely(path: str | Path, max_bytes: int = 64 * 1024 * 1024) -> bytes:
    try:
        with open(path, "rb") as fh:
            return fh.read(max_bytes)
    except OSError:
        return b""


# --------------------------------------------------------------------------
# strings
# --------------------------------------------------------------------------

_ASCII_RE_CACHE: dict[int, re.Pattern] = {}
_WIDE_RE_CACHE: dict[int, re.Pattern] = {}


def extract_strings(data: bytes, min_length: int = 5, max_strings: int = 200000,
                    wide: bool = True) -> Iterator[tuple[int, str, str]]:
    """Yield ``(offset, string, encoding)`` for printable ASCII and UTF-16LE strings."""
    if min_length not in _ASCII_RE_CACHE:
        _ASCII_RE_CACHE[min_length] = re.compile(rb"[\x20-\x7e\t]{%d,}" % min_length)
        _WIDE_RE_CACHE[min_length] = re.compile(rb"(?:[\x20-\x7e\t]\x00){%d,}" % min_length)
    count = 0
    for m in _ASCII_RE_CACHE[min_length].finditer(data):
        yield m.start(), m.group().decode("ascii", "replace"), "ascii"
        count += 1
        if count >= max_strings:
            return
    if wide:
        for m in _WIDE_RE_CACHE[min_length].finditer(data):
            try:
                yield m.start(), m.group().decode("utf-16le"), "wide"
            except UnicodeDecodeError:
                continue
            count += 1
            if count >= max_strings:
                return


# --------------------------------------------------------------------------
# processes
# --------------------------------------------------------------------------


@dataclass
class CommandResult:
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False
    duration: float = 0.0

    @property
    def ok(self) -> bool:
        return self.returncode == 0 and not self.timed_out


def run_command(args: Sequence[str] | str, timeout: float = 120, cwd: Optional[str] = None,
                env: Optional[dict] = None, input_text: Optional[str] = None,
                encoding: str = "utf-8") -> CommandResult:
    """Run a helper process without flashing a console window.

    ``input_text`` (str or bytes) is fed to stdin; without it stdin is ``DEVNULL`` so a
    child never blocks on, or inherits, the (possibly invalid) stdin of the windowed GUI.
    """
    start = time.time()
    stdin_kwargs: dict = {}
    if input_text is None:
        stdin_kwargs["stdin"] = subprocess.DEVNULL
    elif isinstance(input_text, str):
        stdin_kwargs["input"] = input_text.encode(encoding, "replace")
    else:
        stdin_kwargs["input"] = bytes(input_text)
    try:
        proc = subprocess.run(
            args,
            cwd=cwd,
            env=env,
            capture_output=True,
            timeout=timeout,
            creationflags=CREATE_NO_WINDOW,
            shell=isinstance(args, str),
            **stdin_kwargs,
        )
        return CommandResult(
            proc.returncode,
            proc.stdout.decode(encoding, "replace") if proc.stdout else "",
            proc.stderr.decode(encoding, "replace") if proc.stderr else "",
            False,
            time.time() - start,
        )
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout.decode(encoding, "replace") if exc.stdout else ""
        err = exc.stderr.decode(encoding, "replace") if exc.stderr else ""
        return CommandResult(-1, out, err, True, time.time() - start)
    except (OSError, ValueError) as exc:
        return CommandResult(-1, "", str(exc), False, time.time() - start)


def run_powershell(script: str, timeout: float = 120) -> CommandResult:
    """Run a PowerShell snippet (UTF-8 output) and return the result."""
    prefix = "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8;$ProgressPreference='SilentlyContinue';"
    return run_command(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", prefix + script],
        timeout=timeout,
    )


# --------------------------------------------------------------------------
# naming / formatting
# --------------------------------------------------------------------------


#: names Windows reserves for devices - also with an extension ("nul.txt") on older versions
_DEVICE_NAMES = frozenset({"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)),
                           *(f"LPT{i}" for i in range(1, 10))})


def safe_filename(name: str, max_length: int = 80) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("._") or "sample"
    if cleaned.split(".", 1)[0].upper() in _DEVICE_NAMES:      # "nul" cannot be a file or folder name
        cleaned = "_" + cleaned
    return cleaned[:max_length]


def identifier(name: str, max_length: int = 60) -> str:
    """Make a string usable as a rule identifier (letters, digits, underscore)."""
    cleaned = re.sub(r"[^A-Za-z0-9_]+", "_", name).strip("_") or "sample"
    if cleaned[0].isdigit():
        cleaned = "s_" + cleaned
    return cleaned[:max_length]


def human_size(num: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if abs(num) < 1024:
            return f"{num:.0f} {unit}" if unit == "B" else f"{num:.1f} {unit}"
        num /= 1024
    return f"{num:.1f} TB"


def truncate(text: str, length: int = 200) -> str:
    text = text or ""
    return text if len(text) <= length else text[: length - 3] + "..."


def defang(value: str) -> str:
    return (value.replace("http://", "hxxp://").replace("https://", "hxxps://")
            .replace(".", "[.]", value.count(".")))


def unique(items: Iterable) -> list:
    seen = set()
    out = []
    for item in items:
        key = item.lower() if isinstance(item, str) else item
        if key in seen:
            continue
        seen.add(key)
        out.append(item)
    return out


# --------------------------------------------------------------------------
# network helpers
# --------------------------------------------------------------------------


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def is_public_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return not (ip.is_private or ip.is_loopback or ip.is_multicast or ip.is_link_local
                or ip.is_reserved or ip.is_unspecified)


_MULTI_PART_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.jp", "co.kr", "co.in",
    "com.br", "com.cn", "com.tr", "com.mx", "co.za", "com.sg", "com.hk", "com.tw", "co.nz", "com.ar",
    "com.ru", "net.ru", "org.ru", "com.ua", "co.il", "com.pl", "com.vn",
}


def registered_domain(domain: str) -> str:
    """Approximate the registrable domain (eTLD+1) of ``domain``."""
    parts = domain.lower().rstrip(".").split(".")
    if len(parts) <= 2:
        return ".".join(parts)
    if ".".join(parts[-2:]) in _MULTI_PART_SUFFIXES:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def domain_matches(domain: str, patterns: Iterable[str]) -> bool:
    """True if ``domain`` equals or is a sub-domain of any pattern (``*.x`` allowed)."""
    d = domain.lower().rstrip(".")
    for pat in patterns:
        p = pat.lower().strip().lstrip("*").lstrip(".")
        if not p:
            continue
        if d == p or d.endswith("." + p):
            return True
    return False


# --------------------------------------------------------------------------
# Windows path / registry normalisation
# --------------------------------------------------------------------------

_HIVE_ALIASES = {
    "HKEY_LOCAL_MACHINE": "HKLM",
    "HKEY_CURRENT_USER": "HKCU",
    "HKEY_USERS": "HKU",
    "HKEY_CLASSES_ROOT": "HKCR",
    "HKEY_CURRENT_CONFIG": "HKCC",
    "\\REGISTRY\\MACHINE": "HKLM",
    "\\REGISTRY\\USER": "HKU",
    "REGISTRY\\MACHINE": "HKLM",
    "REGISTRY\\USER": "HKU",
}


def normalize_registry_key(key: str, user_sid: str = "") -> str:
    """Normalise registry paths from different sources to ``HKLM\\..`` / ``HKCU\\..`` form."""
    if not key:
        return key
    k = key.strip().replace("/", "\\")
    upper = k.upper()
    for long, short in _HIVE_ALIASES.items():
        if upper.startswith(long.upper()):
            k = short + k[len(long):]
            upper = k.upper()
            break
    if user_sid:
        sid_upper = user_sid.upper()
        for prefix, repl in ((f"HKU\\{sid_upper}_CLASSES", "HKCU\\Software\\Classes"),
                             (f"HKU\\{sid_upper}", "HKCU")):
            if upper.startswith(prefix):
                k = repl + k[len(prefix):]
                break
    if k.upper().startswith("HKLM\\SOFTWARE\\CLASSES"):
        pass
    return k.rstrip("\\")


def registry_key_without_hive(key: str) -> str:
    """Strip the hive (and HKU\\<SID>) prefix: ``HKCU\\Software\\X`` -> ``\\Software\\X``."""
    k = key
    m = re.match(r"^(HKLM|HKCU|HKCR|HKCC|HKEY_[A-Z_]+)(\\|$)", k, re.I)
    if m:
        return "\\" + k[m.end():] if k[m.end():] else "\\"
    m = re.match(r"^HKU\\[^\\]+(\\|$)", k, re.I)
    if m:
        return "\\" + k[m.end():]
    return k if k.startswith("\\") else "\\" + k


_ENV_PATHS: Optional[list[tuple[str, str]]] = None


def _env_path_map() -> list[tuple[str, str]]:
    global _ENV_PATHS
    if _ENV_PATHS is None:
        pairs = []
        for var in ("LOCALAPPDATA", "APPDATA", "TEMP", "USERPROFILE", "PROGRAMDATA", "PUBLIC",
                    "PROGRAMFILES(X86)", "PROGRAMFILES", "SYSTEMROOT"):
            val = os.environ.get(var)
            if val:
                pairs.append((os.path.normcase(os.path.abspath(val)), f"%{var}%"))
        # longest first so %LOCALAPPDATA% wins over %USERPROFILE%
        pairs.sort(key=lambda p: len(p[0]), reverse=True)
        _ENV_PATHS = pairs
    return _ENV_PATHS


def env_path(path: str) -> str:
    """Replace machine specific prefixes with environment variables (for portable IOCs)."""
    if not path:
        return path
    norm = os.path.normcase(path)
    for prefix, var in _env_path_map():
        if norm.startswith(prefix + os.sep) or norm == prefix:
            return var + path[len(prefix):]
    return path


def user_agnostic_path(path: str) -> str:
    """``C:\\Users\\bob\\AppData\\x.exe`` -> ``\\AppData\\x.exe`` (for Sigma ``|endswith``)."""
    m = re.match(r"^[A-Za-z]:\\Users\\[^\\]+(\\.*)$", path, re.IGNORECASE)
    if m:
        return m.group(1)
    m = re.match(r"^[A-Za-z]:(\\.*)$", path)
    if m:
        return m.group(1)
    return path


_REPARSE_POINT = 0x400            # FILE_ATTRIBUTE_REPARSE_POINT
_NAME_SURROGATE = 0x20000000      # reparse tag bit of links: symbolic links, junctions, mount points
FILE_ATTRIBUTE_HIDDEN = 0x2


def is_link_entry(entry: os.DirEntry) -> bool:
    """Symbolic link, directory junction or another reparse point that refers to a different path.

    Reparse points that are ordinary data (OneDrive placeholders, deduplicated or compressed files) are not links.
    """
    if entry.is_symlink():
        return True
    is_junction = getattr(entry, "is_junction", None)       # Python 3.12+
    if is_junction is not None and is_junction():
        return True
    st = entry.stat(follow_symlinks=False)
    if not getattr(st, "st_file_attributes", 0) & _REPARSE_POINT:
        return False
    tag = getattr(st, "st_reparse_tag", 0)
    return not tag or bool(tag & _NAME_SURROGATE)


def is_link_stat(st: os.stat_result) -> bool:
    """Like :func:`is_link_entry`, for the result of ``os.stat(path, follow_symlinks=False)``."""
    if stat.S_ISLNK(st.st_mode):
        return True
    if not getattr(st, "st_file_attributes", 0) & _REPARSE_POINT:
        return False
    tag = getattr(st, "st_reparse_tag", 0)
    return not tag or bool(tag & _NAME_SURROGATE)


def is_hidden_entry(entry: os.DirEntry) -> bool:
    """FILE_ATTRIBUTE_HIDDEN is set (Windows), or the name starts with a dot (elsewhere)."""
    try:
        attrs = getattr(entry.stat(follow_symlinks=False), "st_file_attributes", None)
    except OSError:
        attrs = None
    if attrs is not None:
        return bool(attrs & FILE_ATTRIBUTE_HIDDEN)
    return entry.name.startswith(".")


def is_subpath(path: str, parent: str) -> bool:
    try:
        p = os.path.normcase(os.path.abspath(path))
        q = os.path.normcase(os.path.abspath(parent))
        return p == q or p.startswith(q.rstrip("\\/") + os.sep)
    except (TypeError, ValueError):
        return False


def matches_any(value: str, patterns: Iterable[str]) -> bool:
    """Case-insensitive regular-expression search against several patterns."""
    for pat in patterns:
        try:
            if re.search(pat, value, re.IGNORECASE):
                return True
        except re.error:
            if pat.lower() in value.lower():
                return True
    return False


def wait_with_cancel(seconds: float, cancelled, step: float = 0.2) -> bool:
    """Sleep up to ``seconds``; return False if ``cancelled()`` became true."""
    end = time.time() + seconds
    while time.time() < end:
        if cancelled():
            return False
        time.sleep(min(step, max(0.0, end - time.time())))
    return True
