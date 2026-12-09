"""Helpers shared by the HTML / CSV / STIX reporters (not a plugin module).

Everything here works on a plain :class:`~adapt.core.models.AnalysisReport`
so reports can be regenerated from a saved ``report.json``.
"""

from __future__ import annotations

import datetime as _dt
import ipaddress
import json
import os
import re
from pathlib import Path, PurePath
from typing import Any, Iterable, Optional
from urllib.parse import quote

# --------------------------------------------------------------------------
# defanging
# --------------------------------------------------------------------------

_DEFANG_TYPES = {"url", "domain", "ip", "email"}
_SCHEME_RE = re.compile(r"^(?i:(https?|ftps?|wss?|tcp|udp|smb|file))://")


def defang(value: str, ioc_type: str = "") -> str:
    """Defang network indicators (``http`` -> ``hxxp``, ``.`` -> ``[.]``, ``@`` -> ``[@]``).

    Non-network IOC types (paths, registry keys, mutexes, ...) are returned unchanged.
    An empty ``ioc_type`` means "guess": the value is defanged when it looks like a URL/host.
    """
    value = value or ""
    t = (ioc_type or "").lower()
    if t and t not in _DEFANG_TYPES:
        return value
    if not t and not (_SCHEME_RE.match(value) or re.fullmatch(r"[\w.-]+\.[A-Za-z]{2,}|[\d.]+", value)):
        return value
    out = value
    m = _SCHEME_RE.match(out)
    if m:
        scheme = m.group(1)
        replacement = {"http": "hxxp", "https": "hxxps", "ftp": "fxp", "ftps": "fxps"}.get(scheme.lower(), scheme)
        out = replacement + "[://]" + out[m.end():]
    if t == "ip" and ":" in out and "." not in out:  # IPv6
        return out.replace(":", "[:]")
    out = out.replace(".", "[.]")
    if t == "email" or (not t and "@" in out):
        out = out.replace("@", "[@]")
    return out


# --------------------------------------------------------------------------
# time helpers
# --------------------------------------------------------------------------


def parse_iso(value: Any) -> Optional[_dt.datetime]:
    if not value or not isinstance(value, str):
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = _dt.datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.astimezone()
    return dt


def stix_timestamp(value: Any = None) -> str:
    """ISO string / epoch / None -> STIX timestamp ``YYYY-MM-DDTHH:MM:SS.mmmZ`` (UTC)."""
    dt: Optional[_dt.datetime] = None
    if isinstance(value, (int, float)) and value > 0:
        try:
            dt = _dt.datetime.fromtimestamp(float(value), tz=_dt.timezone.utc)
        except (OverflowError, OSError, ValueError):
            dt = None
    elif isinstance(value, str):
        dt = parse_iso(value)
    if dt is None:
        dt = _dt.datetime.now(_dt.timezone.utc)
    dt = dt.astimezone(_dt.timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def duration_text(seconds: Any) -> str:
    try:
        sec = float(seconds)
    except (TypeError, ValueError):
        return ""
    if sec < 0:
        return ""
    if sec < 60:
        return f"{sec:.1f} s"
    minutes, rest = divmod(int(round(sec)), 60)
    if minutes < 60:
        return f"{minutes} min {rest} s"
    hours, minutes = divmod(minutes, 60)
    return f"{hours} h {minutes} min"


# --------------------------------------------------------------------------
# JSON helpers
# --------------------------------------------------------------------------


def to_plain(obj: Any) -> Any:
    """Dataclasses / paths / bytes -> JSON compatible structures."""
    from adapt.core.models import _to_jsonable  # local import: keep module importable standalone

    return _to_jsonable(obj)


def plain_bundle(report: Any) -> dict:
    """``report.bundle`` as a dict - ``{}`` for a single-file sample or a damaged value (SampleBundle or dict)."""
    value = to_plain(getattr(report, "bundle", None))
    return value if isinstance(value, dict) else {}


def pretty_json(obj: Any, max_chars: int = 200000) -> str:
    try:
        text = json.dumps(to_plain(obj), indent=2, ensure_ascii=False, default=str, sort_keys=False)
    except Exception as exc:  # pragma: no cover - defensive
        text = f"<<unserialisable: {exc}>>"
    if max_chars and len(text) > max_chars:
        text = text[:max_chars] + f"\n... (truncated, {len(text) - max_chars} more characters)"
    return text


def compact_json(obj: Any, max_chars: int = 2000) -> str:
    try:
        text = json.dumps(to_plain(obj), ensure_ascii=False, default=str)
    except Exception:  # pragma: no cover - defensive
        text = str(obj)
    if max_chars and len(text) > max_chars:
        text = text[:max_chars] + "..."
    return text


# --------------------------------------------------------------------------
# relative links
# --------------------------------------------------------------------------


def _href_from_parts(parts: Iterable[str]) -> str:
    # quote every segment (":" -> %3A) so a crafted path can never become "javascript:..."
    return "/".join(quote(str(p), safe="") for p in parts if p not in ("", "."))


class LinkResolver:
    """Turns file paths stored in a report into links relative to the report folder.

    Absolute paths outside the report folder are re-based when the same
    ``artifacts\\...`` / ``rules\\...`` sub-path exists inside the current
    folder (report folder moved or copied). Anything else yields ``None``
    (rendered as plain text) because only relative links are emitted.
    """

    REBASE_DIRS = ("artifacts", "rules")

    def __init__(self, output_dir: str | Path, original_dirs: Iterable[str] = ()):
        self.root = Path(output_dir).resolve()
        self.original = [os.path.normcase(str(Path(d))) for d in original_dirs if d]
        # lexical prefixes (resolved + as given) used before any file system access
        self._prefixes = {os.path.normcase(str(self.root)).rstrip("\\/"),
                          os.path.normcase(os.path.abspath(str(output_dir))).rstrip("\\/")}

    def _inside(self, candidate: Path) -> bool:
        """Purely lexical containment check (no file system access)."""
        try:
            text = os.path.normcase(os.path.abspath(str(candidate)))
        except (OSError, ValueError):
            return False
        return any(text == pre or text.startswith(pre + os.sep) for pre in self._prefixes)

    def rel(self, path: Any, must_exist: bool = False) -> Optional[str]:
        """Return the relative path (OS separators) or None."""
        if not path or not isinstance(path, (str, PurePath)):
            return None
        text = str(path).strip()
        if not text or "\x00" in text or re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]+:", text):
            return None  # URLs / schemes ("javascript:", "http:") are never links (drive letters are 1 char)
        p = Path(text)
        candidates = []
        if not p.is_absolute():
            candidates.append((self.root / p))
        else:
            candidates.append(p)
            norm = os.path.normcase(str(p))
            for orig in self.original:
                if norm.startswith(orig.rstrip("\\/") + os.sep):
                    candidates.append(self.root / norm[len(orig.rstrip("\\/")) + 1:])
            parts = p.parts
            for i in range(len(parts) - 1, 0, -1):
                if parts[i].lower() in self.REBASE_DIRS:
                    candidates.append(self.root.joinpath(*parts[i:]))
                    break
        for index, cand in enumerate(candidates):
            if not self._inside(cand):
                # never touch paths outside the report folder: no probing of arbitrary files and no
                # network access for UNC paths taken from sample data (e.g. \\attacker\share\x)
                continue
            try:
                resolved = cand.resolve()
                relative = resolved.relative_to(self.root)
            except (OSError, ValueError):
                continue
            if (must_exist or index > 0) and not resolved.exists():
                continue  # re-based candidates are only used when the file really exists
            return str(relative)
        return None

    def href(self, path: Any, must_exist: bool = False) -> Optional[str]:
        rel = self.rel(path, must_exist)
        if rel is None:
            return None
        href = _href_from_parts(Path(rel).parts)
        return href or None


def href_between(target: str | Path, base_dir: str | Path) -> Optional[str]:
    """Relative href from ``base_dir`` to ``target`` (None when on another drive)."""
    try:
        rel = os.path.relpath(str(Path(target).resolve()), str(Path(base_dir).resolve()))
    except ValueError:
        return None
    parts = Path(rel).parts
    out = []
    for part in parts:
        out.append(".." if part == ".." else quote(part, safe=""))
    return "/".join(out) or None


# --------------------------------------------------------------------------
# MITRE ATT&CK
# --------------------------------------------------------------------------

_MITRE_RE = re.compile(r"^(T\d{4})(?:\.(\d{3}))?$", re.IGNORECASE)
_TACTIC_RE = re.compile(r"^TA\d{4}$", re.IGNORECASE)


def mitre_url(technique: Any) -> Optional[str]:
    if not isinstance(technique, str):
        return None
    tid = technique.strip()
    m = _MITRE_RE.match(tid)
    if m:
        base, sub = m.group(1).upper(), m.group(2)
        return f"https://attack.mitre.org/techniques/{base}/{sub}/" if sub else \
            f"https://attack.mitre.org/techniques/{base}/"
    if _TACTIC_RE.match(tid):
        return f"https://attack.mitre.org/tactics/{tid.upper()}/"
    return None


# --------------------------------------------------------------------------
# IOC helpers
# --------------------------------------------------------------------------


def ip_version(value: str) -> int:
    try:
        return ipaddress.ip_address(value.strip().strip("[]")).version
    except ValueError:
        return 0


def strip_ip_port(value: str) -> str:
    v = value.strip()
    m = re.fullmatch(r"\[([0-9a-fA-F:.]+)\](?::\d{1,5})?", v)
    if m:
        return m.group(1)
    m = re.fullmatch(r"(\d{1,3}(?:\.\d{1,3}){3})(?::\d{1,5})?", v)
    if m:
        return m.group(1)
    return v


def ioc_rows(report, include_whitelisted: bool = False) -> list[dict[str, Any]]:
    """IOC rows shared by CSV/HTML (sorted by type, value)."""
    rows = []
    for ioc in report.iocs:
        if ioc.whitelisted and not include_whitelisted:
            continue
        ioc_type = str(ioc.type or "")
        value = str(ioc.value or "")
        rows.append({
            "type": ioc_type,
            "value": value,
            "defanged": defang(value, ioc_type),
            "sources": [str(s) for s in (ioc.sources or []) if s not in (None, "")],
            "context": str(ioc.context or ""),
            "confidence": str(ioc.confidence or ""),
            "whitelisted": bool(ioc.whitelisted),
        })
    rows.sort(key=lambda r: (r["type"], r["value"].lower()))
    return rows


def human_size(num: Any) -> str:
    try:
        n = float(num)
    except (TypeError, ValueError):
        return ""
    for unit in ("B", "KB", "MB", "GB"):
        if abs(n) < 1024:
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def atomic_write_text(path: Path, text: str, encoding: str = "utf-8") -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    # backslashreplace: a lone surrogate (broken file name in the report) must not stop the report being written
    tmp.write_text(text, encoding=encoding, errors="backslashreplace", newline="")
    os.replace(tmp, path)
