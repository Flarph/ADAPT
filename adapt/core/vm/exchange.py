"""Files exchanged between the host and the guest agent of a disposable VM.

Both sides only ever *replace* files atomically (write ``<name>.tmp`` then
``os.replace``), so a reader never sees half-written JSON. Readers enforce size
limits because everything written by the guest is untrusted: the sample ran
there with administrator rights and could tamper with the output folder.
"""

from __future__ import annotations

import copy
import json
import os
import re
import stat
import time
from pathlib import Path
from typing import Any, Iterable, Optional

from adapt import __version__
from adapt.core.bundle import is_safe_rel
from adapt.core.models import BundleFile, SampleBundle, now_iso
from adapt.core.utils import is_link_entry, safe_filename

JOB_FORMAT = "adapt-vm-job"
JOB_VERSION = 1

JOB_FILE = "job.json"
STATUS_FILE = "status.json"
DONE_FILE = "done.json"
CANCEL_FILE = "cancel.flag"
SAMPLE_DIR = "sample"
ADAPT_SUBDIR = "adapt"
TOOLS_SUBDIR = "tools"
RESULT_DIR = "result"
REPORT_FILE = "report.json"
CONSOLE_LOG = "guest_console.log"
BOOTSTRAP_LOG = "bootstrap.log"

MAX_JOB_BYTES = 8 * 1024 * 1024
MAX_STATUS_BYTES = 256 * 1024
MAX_DONE_BYTES = 1024 * 1024
#: most files of a multi-file sample a job may list (the collector stops far earlier with the default limits)
MAX_BUNDLE_FILES = 5000

#: guest states written to status.json / done.json
STATE_STARTING = "starting"
STATE_RUNNING = "running"
STATE_DONE = "done"
STATE_ERROR = "error"
STATE_REFUSED = "refused"
STATE_CANCELLED = "cancelled"
FINAL_STATES = (STATE_DONE, STATE_ERROR, STATE_REFUSED, STATE_CANCELLED)

#: configuration never sent to the guest: host paths and host-only settings
HOST_ONLY_CONFIG_KEYS = ("tools", "general.output_dir", "general.extra_plugin_dirs", "dynamic.staging_dir", "vm")

#: drop-in folders copied into the guest so external plugins, signatures and tool definitions work there too
DROP_IN_FOLDERS = ("plugins", "signatures", "yara_rules", "tools.d")


class ExchangeError(ValueError):
    """An exchange file is missing, too large or malformed."""


# ---------------------------------------------------------------- json io
_LONE_SURROGATE = re.compile("[\ud800-\udfff]")


def clean_text(value: str) -> str:
    """Replace lone UTF-16 surrogates (e.g. from a ``\\ud800`` JSON escape or a broken file name) with U+FFFD.

    Such strings cannot be encoded as UTF-8, so a single one would stop every report from being written.
    """
    return _LONE_SURROGATE.sub("\ufffd", value) if _LONE_SURROGATE.search(value) else value


def clean_strings(node: Any) -> Any:
    """:func:`clean_text` applied to every string of decoded JSON, dictionary keys included."""
    if isinstance(node, str):
        return clean_text(node)
    if isinstance(node, dict):
        return {(clean_text(k) if isinstance(k, str) else k): clean_strings(v) for k, v in node.items()}
    if isinstance(node, list):
        return [clean_strings(v) for v in node]
    return node


def write_json_atomic(path: Path, data: Any, retries: int = 40) -> None:
    """Write JSON so readers see either the old or the new file, never a partial one."""
    path = Path(path)
    tmp = path.with_name(path.name + ".tmp")
    # lone surrogates can only occur inside JSON strings: written as \udXXX escapes the file stays valid JSON
    payload = json.dumps(data, indent=2, ensure_ascii=False, default=str).encode("utf-8", "backslashreplace")
    with open(tmp, "wb") as fh:
        fh.write(payload)
        fh.flush()
        try:
            os.fsync(fh.fileno())
        except OSError:
            pass
    last: Optional[Exception] = None
    for _ in range(max(1, retries)):
        try:
            os.replace(tmp, path)
            return
        except PermissionError as exc:  # reader has the file open (Windows sharing violation) - retry
            last = exc
            time.sleep(0.05)
    try:
        tmp.unlink()
    except OSError:
        pass
    if last is not None:
        raise last


def read_json_limited(path: Path, max_bytes: int) -> Optional[dict]:
    """Read a JSON object. None when the file does not exist (yet) or is being replaced.

    Raises :class:`ExchangeError` when the file is larger than ``max_bytes`` or is not a JSON object.
    """
    path = Path(path)
    try:
        size = path.stat().st_size
    except OSError:
        return None
    if size > max_bytes:
        raise ExchangeError(f"{path.name} is too large ({size} bytes, limit {max_bytes})")
    try:
        with open(path, "rb") as fh:
            raw = fh.read(max_bytes + 1)
    except OSError:
        return None  # replaced while opening, or still locked by the writer
    if len(raw) > max_bytes:
        raise ExchangeError(f"{path.name} is too large (limit {max_bytes} bytes)")
    try:
        data = clean_strings(json.loads(raw.decode("utf-8-sig", errors="replace")))
    except (ValueError, RecursionError):
        return None  # a non-atomic writer (bootstrap.cmd) may still be writing - try again later
    if not isinstance(data, dict):
        raise ExchangeError(f"{path.name} does not contain a JSON object")
    return data


# -------------------------------------------------------------------- job
def _pop_dotted(data: dict, key: str) -> None:
    parts = [p for p in key.split(".") if p]
    node: Any = data
    for part in parts[:-1]:
        if not isinstance(node, dict) or part not in node:
            return
        node = node[part]
    if isinstance(node, dict):
        node.pop(parts[-1], None)


#: absolute paths that exist in every Windows installation, the VM included, and say nothing about the host
_GUEST_ROOTS = ("windows", "programdata", "program files", "program files (x86)", "users\\public",
                "users\\default")
_SHARED_PROFILES = frozenset({"public", "default", "default user", "all users"})
_DRIVE_PATH = re.compile(r"^\s*['\"]?([A-Za-z]):[\\/]*(.*)$", re.DOTALL)
_PROFILE_PATH = re.compile(r"[A-Za-z]:[\\/]+users[\\/]+([^\\/\"';,]+)", re.IGNORECASE)
_REGEX_CHARS = frozenset("[](){}*+?^$|")
_TOKEN_SPLIT = re.compile(r"[\\/\s'\"=;,:|<>*?]+")


class _HostIdentity:
    """Recognises configuration strings that would tell the guest who and where the host is."""

    def __init__(self, names: Iterable[str] = ()):
        try:
            import getpass

            names = [*names, getpass.getuser()]
        except Exception:  # pragma: no cover - no user name available
            names = list(names)
        self.names = {str(n).strip().lower() for n in names if n and len(str(n).strip()) >= 2}
        homes = (os.path.expanduser("~"), os.environ.get("USERPROFILE", ""), os.environ.get("HOME", ""))
        self.homes = {h.lower().replace("/", "\\").rstrip("\\") for h in homes if h and h != "~" and len(h) > 3}

    def leaks(self, text: str) -> bool:
        """A path-like string containing the host's home folder, a user profile or the host user name."""
        if "\\" not in text and "/" not in text:
            return False          # plain words ("user", "Mutant") are never treated as identities
        low = text.lower().replace("/", "\\")
        if any(home in low for home in self.homes):
            return True
        for match in _PROFILE_PATH.finditer(text):
            name = match.group(1).strip().lower()
            if name and name not in _SHARED_PROFILES and not name.startswith("%") \
                    and not (_REGEX_CHARS & set(name)):
                return True
        return bool(self.names and self.names & set(_TOKEN_SPLIT.split(low)))


def _host_only_path(text: str) -> bool:
    """An absolute path that does not exist in the VM (another drive, or not below a standard Windows folder)."""
    match = _DRIVE_PATH.match(text)
    if not match:
        return False
    if match.group(1).lower() != "c":
        return True               # the VM has a C: drive only
    rest = re.sub(r"[\\/]+", r"\\", match.group(2)).strip().strip("\\").lower()
    if not rest:
        return False
    return not any(rest == root or rest.startswith(root + "\\") for root in _GUEST_ROOTS)


def _scrub(node: Any, is_leak, depth: int = 0) -> Any:
    """Remove the strings for which ``is_leak`` is true from dicts and lists (in place, recursively).

    A dict entry whose string - or whose list lost every item - is removed, so the guest uses the default.
    """
    if depth > 64:
        return node
    if isinstance(node, dict):
        for key in list(node):
            value = node[key]
            if isinstance(value, str):
                if is_leak(value):
                    del node[key]
            elif isinstance(value, list):
                kept = _scrub(value, is_leak, depth + 1)
                if value and not kept:
                    del node[key]
                else:
                    node[key] = kept
            elif isinstance(value, dict):
                _scrub(value, is_leak, depth + 1)
        return node
    if isinstance(node, list):
        kept = []
        for item in node:
            if isinstance(item, str) and is_leak(item):
                continue
            if isinstance(item, (dict, list)):
                item = _scrub(item, is_leak, depth + 1)
            kept.append(item)
        return kept
    return node


def guest_config(config, identity: Iterable[str] = ()) -> dict:
    """The host configuration minus host paths, host-only settings and the host's identity.

    * the sections in :data:`HOST_ONLY_CONFIG_KEYS` are removed;
    * plugin options (``plugins.*``) holding an absolute path that does not exist in the VM are removed, so the
      plugin uses its default there (``C:\\Windows`` / ``C:\\ProgramData`` ... paths are kept);
    * anywhere in the configuration, path-like strings that contain the host's home folder, a user profile
      folder or one of the ``identity`` names (host user / computer name) are removed.
    """
    data = copy.deepcopy(config.as_dict())
    for key in HOST_ONLY_CONFIG_KEYS:
        _pop_dotted(data, key)
    host = _HostIdentity(identity)
    if isinstance(data.get("plugins"), dict):
        _scrub(data["plugins"], lambda text: _host_only_path(text) or host.leaks(text))
    _scrub(data, host.leaks)
    return data


def guest_options(options) -> dict:
    """Analysis options for the guest: only the dynamic phase, never another VM."""
    data = dict(options.to_dict())
    data.update({"static": False, "dynamic": True, "vm_mode": "never", "output_dir": "",
                 "allow_physical_host": False})
    return data


def build_job(ctx, run_id: str, sysmon: Optional[dict] = None, shutdown_when_done: bool = True,
              guest: Optional[dict] = None) -> dict:
    """Describe the run for the guest agent. Contains no host paths and no host user name.

    ``guest`` carries the few ``vm.*`` settings the guest needs (the ``vm`` section itself is host-only),
    e.g. ``{"disable_defender": False}``.
    """
    s = ctx.sample
    env = getattr(ctx, "environment", None)
    identity = [str(getattr(env, attr, "") or "") for attr in ("username", "hostname")]
    bundle = getattr(ctx.report, "bundle", None)
    job = {
        "format": JOB_FORMAT,
        "version": JOB_VERSION,
        "tool_version": __version__,
        "run_id": run_id,
        "analysis_id": str(ctx.report.meta.get("analysis_id") or run_id),
        "created": now_iso(),
        "options": guest_options(ctx.options),
        "sample": {
            "name": s.name, "file": f"{SAMPLE_DIR}/{s.name}", "size": s.size, "md5": s.md5, "sha1": s.sha1,
            "sha256": s.sha256, "file_type": s.file_type, "category": s.category, "extension": s.extension,
            "mime": s.mime,
        },
        "file_type": dict(ctx.report.meta.get("file_type") or {}),
        "pe_exports": [str(e) for e in (ctx.shared.get("pe_exports") or [])][:5000],
        "config": guest_config(ctx.config, identity),
        "shutdown_when_done": bool(shutdown_when_done),
        "sysmon": dict(sysmon or {}),
        "guest": dict(guest or {}),
    }
    if bundle is not None:
        job["bundle"] = bundle_job(bundle)
        job["sample"]["file"] = f"{job['bundle']['root']}/{bundle.entry}"
    return job


# ---------------------------------------------------------------- multi-file samples
_BUNDLE_FILE_FIELDS = ("path", "size", "md5", "sha1", "sha256", "file_type", "category", "extension", "is_entry",
                       "hidden", "analysed", "note")


def bundle_folder(bundle: SampleBundle) -> str:
    """Folder below the exchange's ``sample`` folder that receives the files of a multi-file sample."""
    return safe_filename(bundle.name or "sample", 60) or "sample"


def bundle_job(bundle: SampleBundle) -> dict:
    """The ``bundle`` entry of job.json: relative paths, types and hashes - no host path."""
    return {
        "name": bundle.name,
        "root": f"{SAMPLE_DIR}/{bundle_folder(bundle)}",
        "entry": bundle.entry,
        "entry_reason": bundle.entry_reason,
        "entry_confident": bool(bundle.entry_confident),
        "source": bundle.source,
        "sha256": bundle.sha256,
        "total_size": bundle.total_size,
        "files": [{key: getattr(f, key) for key in _BUNDLE_FILE_FIELDS} for f in bundle.files],
    }


def bundle_from_job(spec: dict, root: Path | str) -> SampleBundle:
    """Rebuild the multi-file sample of a (validated) job in the guest; ``root`` holds its files there."""
    def text(value: Any) -> str:
        return clean_text(str(value)) if value is not None else ""

    files = []
    for raw in spec.get("files") or []:
        try:
            size = max(0, int(raw.get("size") or 0))
        except (TypeError, ValueError, OverflowError):     # OverflowError: 1e400 / Infinity in the JSON
            size = 0
        files.append(BundleFile(
            path=text(raw.get("path")).replace("\\", "/"), size=size, md5=text(raw.get("md5")),
            sha1=text(raw.get("sha1")), sha256=text(raw.get("sha256")), file_type=text(raw.get("file_type")),
            category=text(raw.get("category")) or "unknown", extension=text(raw.get("extension")),
            is_entry=bool(raw.get("is_entry")), hidden=bool(raw.get("hidden")), analysed=bool(raw.get("analysed")),
            note=text(raw.get("note"))))
    try:
        total = max(0, int(spec.get("total_size") or 0)) or sum(f.size for f in files)
    except (TypeError, ValueError, OverflowError):
        total = sum(f.size for f in files)
    # validate_job accepts an entry that differs from its file's path in case or separators: use the file's own
    # spelling, so that the entry is found by everything that compares paths exactly (e.g. stage_bundle)
    entry = text(spec.get("entry")).replace("\\", "/")
    entry = {f.path.lower(): f.path for f in files}.get(entry.lower(), entry)
    return SampleBundle(name=text(spec.get("name")) or Path(str(root)).name, root=str(root),
                        entry=entry, entry_reason=text(spec.get("entry_reason")),
                        entry_confident=bool(spec.get("entry_confident", True)), files=files, file_count=len(files),
                        total_size=total, sha256=text(spec.get("sha256")), source=text(spec.get("source")) or "folder")


def validate_job(job: Any) -> dict:
    """Basic structural validation of job.json (guest side)."""
    if not isinstance(job, dict) or job.get("format") != JOB_FORMAT:
        raise ExchangeError("not an ADAPT VM job file")
    try:
        version = int(job.get("version", 0))
    except (TypeError, ValueError):
        version = 0
    if version != JOB_VERSION:
        raise ExchangeError(f"unsupported job version {job.get('version')!r} (expected {JOB_VERSION})")
    sample = job.get("sample")
    if not isinstance(sample, dict) or not sample.get("name") or not sample.get("file"):
        raise ExchangeError("job.json does not describe a sample")
    rel = str(sample["file"]).replace("\\", "/")
    if rel.startswith("/") or ":" in rel or ".." in rel.split("/"):
        raise ExchangeError("job.json: invalid sample path")
    for key in ("options", "config", "file_type", "sysmon", "guest"):
        if not isinstance(job.get(key, {}), dict):
            raise ExchangeError(f"job.json: '{key}' must be an object")
    if job.get("bundle") is not None:
        _validate_bundle(job["bundle"], rel)
    return job


def _validate_bundle(bundle: Any, sample_rel: str) -> None:
    if not isinstance(bundle, dict):
        raise ExchangeError("job.json: 'bundle' must be an object")
    root = str(bundle.get("root") or "").replace("\\", "/")
    if not is_safe_rel(root):
        raise ExchangeError("job.json: invalid folder of the multi-file sample")
    files = bundle.get("files")
    if not isinstance(files, list) or not files or len(files) > MAX_BUNDLE_FILES:
        raise ExchangeError("job.json: invalid file list of the multi-file sample")
    paths = set()
    for item in files:
        path = str(item.get("path") or "") if isinstance(item, dict) else ""
        if not is_safe_rel(path):
            raise ExchangeError("job.json: invalid file path in the multi-file sample")
        paths.add(path.replace("\\", "/").lower())
    entry = str(bundle.get("entry") or "").replace("\\", "/")
    if entry.lower() not in paths or sample_rel.lower() != f"{root}/{entry}".lower():
        raise ExchangeError("job.json: the entry file is not part of the multi-file sample")


#: kept as module attributes for callers of the old private helper (moved to adapt.core.utils)
_REPARSE_POINT = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
_NAME_SURROGATE = 0x20000000      # reparse tag bit of links: symbolic links, junctions, mount points
_is_link = is_link_entry


def folder_size(path: Path, limit_files: int = 200000) -> int:
    """Total size of regular files below ``path`` (does not follow symbolic links or junctions)."""
    total = 0
    count = 0
    stack = [str(path)]
    while stack:
        current = stack.pop()
        try:
            with os.scandir(current) as it:
                for entry in it:
                    count += 1
                    if count > limit_files:
                        return total
                    try:
                        if _is_link(entry):
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(entry.path)
                        elif entry.is_file(follow_symlinks=False):
                            total += entry.stat(follow_symlinks=False).st_size
                    except OSError:
                        continue
        except OSError:
            continue
    return total
