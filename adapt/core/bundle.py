"""Samples made of several files ("bundles").

A lot of malware only works together with the files next to it: a signed executable that side-loads a
malicious DLL from its own folder, a shortcut or script that starts a payload shipped alongside it, an
installer with its data files, a ZIP archive with a decoy and a hidden loader... Analysing each of those
files on its own misses the behaviour - the executable fails to find its DLL, the script finds nothing to run.

A *bundle* keeps such files together:

* :class:`BundleSpec` is what the user asked for (a folder, a set of files below a common folder, or a
  ZIP archive that was extracted);
* :func:`collect` walks it safely (no links / junctions, size and count limits), hashes and identifies
  every file and picks the *entry* - the file ADAPT launches - with :func:`choose_entry`;
* :func:`stage_bundle` copies the files into one staging folder, keeping the folder structure, so the
  entry finds everything it expects next to it.

The entry heuristics are deliberately simple and explainable (every score is listed in the report), and the
user can always override the choice (``--entry`` / "Choose entry point..." in the GUI).
"""

from __future__ import annotations

import ctypes
import hashlib
import os
import re
import shutil
import stat
import sys
import zipfile
import zlib
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any, Callable, Iterable, Optional, Sequence

from adapt.core.filetypes import identify
from adapt.core.models import BundleFile, SampleBundle
from adapt.core.utils import (FILE_ATTRIBUTE_HIDDEN, hash_file, is_hidden_entry, is_link_entry, is_link_stat,
                              is_subpath)

#: bytes read for file type identification (enough for the ISO 9660 signature at 0x8001)
IDENTIFY_BYTES = 0x9000
#: bytes of a candidate searched for the names of the other files
REFERENCE_SCAN_BYTES = 2 * 1024 * 1024
#: reference scoring is skipped above this many (candidate x file name) searches (very large bundles)
REFERENCE_SCAN_BUDGET = 6000
#: folders of archives that only hold metadata of the packing tool
_ARCHIVE_METADATA_DIRS = ("__macosx/",)
#: how the files of a bundle were given to ADAPT (``SampleBundle.source``) -> display title for the reports
SOURCE_TITLES = {"folder": "Folder", "files": "Selected files", "archive": "ZIP archive", "image": "Disk image"}


class BundleError(ValueError):
    """The bundle cannot be built (missing or empty folder, unreadable archive...)."""


# --------------------------------------------------------------------------------------------- spec
@dataclass
class BundleSpec:
    """Files analysed together as one sample.

    ``files`` holds paths relative to ``root``; when it is empty every file below ``root`` belongs to the
    bundle. ``entry`` (relative path or file name) forces the file that is launched.
    """

    root: str
    files: list[str] = field(default_factory=list)
    entry: str = ""
    name: str = ""
    source: str = ""                       # folder | files | archive ("" = derived from ``files``)
    archive: dict[str, Any] = field(default_factory=dict)
    cleanup_root: bool = False             # root is a temporary folder (extracted archive) - delete when done

    def __post_init__(self) -> None:
        self.root = str(self.root)
        self.files = [normalize_rel(f) for f in (self.files or []) if normalize_rel(f)]
        self.entry = normalize_rel(self.entry) if self.entry else ""

    @property
    def display_name(self) -> str:
        return self.name or Path(self.root).name or str(self.root)

    @property
    def kind(self) -> str:
        return self.source or ("files" if self.files else "folder")

    def __str__(self) -> str:
        return str(self.root)

    @classmethod
    def from_files(cls, paths: Iterable[str | Path], entry: str | Path = "", name: str = "") -> "BundleSpec":
        """Loose files analysed together: the root is their deepest common folder."""
        items = [Path(os.path.abspath(str(p))) for p in paths]
        if not items:
            raise BundleError("no files selected")
        try:
            root = Path(os.path.commonpath([str(p.parent) for p in items]))
        except ValueError as exc:          # files on different drives
            raise BundleError("the selected files must be on the same drive") from exc
        rels = [p.relative_to(root).as_posix() for p in items]
        entry_rel = ""
        if entry:
            ep = Path(os.path.abspath(str(entry)))
            try:
                entry_rel = ep.relative_to(root).as_posix()
            except ValueError:
                entry_rel = str(entry)
        return cls(root=str(root), files=rels, entry=entry_rel, name=name or root.name, source="files")


def normalize_rel(rel: str | Path) -> str:
    """``"sub\\\\x.dll"`` -> ``"sub/x.dll"`` (no leading/trailing separators, no ``.`` parts)."""
    text = str(rel or "").replace("\\", "/").strip()
    parts = [p for p in text.split("/") if p not in ("", ".")]
    return "/".join(parts)


def is_safe_rel(rel: str) -> bool:
    """A relative path that stays inside its root: no drive, no ``..``, not absolute."""
    text = str(rel or "").replace("\\", "/")
    if not text or text.startswith("/") or ":" in text:
        return False
    parts = text.split("/")
    return ".." not in parts and all(parts)


def combined_hash(files: Iterable[BundleFile]) -> str:
    """SHA-256 over the sorted ``relative path + sha256`` of every file (identifies the bundle as a whole)."""
    h = hashlib.sha256()
    for line in sorted(f"{f.path.lower()}\0{f.sha256.lower()}\n" for f in files):
        h.update(line.encode("utf-8", "surrogatepass"))
    return h.hexdigest()


# ------------------------------------------------------------------------------------------- limits
@dataclass
class CollectLimits:
    max_files: int = 500
    max_total_bytes: int = 1024 * 1024 * 1024
    max_depth: int = 12

    @classmethod
    def from_config(cls, config) -> "CollectLimits":
        def num(key: str, default: int) -> int:
            try:
                return max(1, int(config.get(key, default) or default))
            except (TypeError, ValueError):
                return default
        return cls(max_files=num("bundle.max_files", 500),
                   max_total_bytes=num("bundle.max_total_mb", 1024) * 1024 * 1024,
                   max_depth=num("bundle.max_depth", 12))


# ------------------------------------------------------------------------------------------ collect
def _read_head(path: Path, size: int = IDENTIFY_BYTES) -> bytes:
    """The first bytes of ``path`` for :func:`identify`; raises OSError when the file cannot be opened."""
    with open(path, "rb") as fh:
        return fh.read(size)


def _member(root: Path, rel: str, size: int, hidden: bool) -> BundleFile:
    """Raises OSError when the file cannot be read (locked, no access): :func:`collect` then skips it."""
    path = root / rel
    head = _read_head(path)
    hashes = hash_file(path, ("md5", "sha1", "sha256"))
    if not hashes.get("sha256"):                 # hash_file() returns {} instead of raising
        raise OSError("the file could not be read")
    info = identify(path, head)
    note = "extension does not match the content" if info.extension_mismatch else ""
    return BundleFile(path=rel, size=size, md5=hashes.get("md5", ""), sha1=hashes.get("sha1", ""),
                      sha256=hashes.get("sha256", ""), file_type=info.description, category=info.category,
                      extension=PurePosixPath(rel).suffix.lower(), hidden=hidden, note=note)


def _walk(root: Path, limits: CollectLimits, cancelled: Callable[[], bool]):
    """``(found, skipped)``: ``(rel, size, hidden)`` breadth first (top-level files before sub-folders)."""
    skipped: list[dict[str, Any]] = []
    found: list[tuple[str, int, bool]] = []
    queue: deque[tuple[Path, str, int]] = deque([(root, "", 0)])
    while queue:
        if cancelled():
            break
        folder, prefix, depth = queue.popleft()
        try:
            with os.scandir(folder) as it:
                entries = sorted(it, key=lambda e: e.name.lower())
        except OSError as exc:
            skipped.append({"path": prefix or ".", "reason": f"cannot list the folder ({exc.strerror or exc})"})
            continue
        subdirs = []
        for entry in entries:
            rel = f"{prefix}/{entry.name}" if prefix else entry.name
            try:
                if is_link_entry(entry):
                    skipped.append({"path": rel, "reason": "symbolic link or junction (not followed)"})
                    continue
                if entry.is_dir(follow_symlinks=False):
                    subdirs.append((entry, rel))
                    continue
                if not entry.is_file(follow_symlinks=False):
                    skipped.append({"path": rel, "reason": "not a regular file"})
                    continue
                size = entry.stat(follow_symlinks=False).st_size
                found.append((rel, size, is_hidden_entry(entry)))
            except OSError as exc:
                skipped.append({"path": rel, "reason": f"unreadable ({exc.strerror or exc})"})
        for entry, rel in subdirs:
            if depth + 1 > limits.max_depth:
                skipped.append({"path": rel + "/", "reason": f"deeper than {limits.max_depth} folder levels"})
            else:
                queue.append((Path(entry.path), rel, depth + 1))
    return found, skipped


def _listed(root: Path, files: Sequence[str]):
    """Explicitly selected files (``BundleSpec.files``)."""
    skipped: list[dict[str, Any]] = []
    found: list[tuple[str, int, bool]] = []
    seen: set[str] = set()
    for rel in files:
        if rel.lower() in seen:
            continue
        seen.add(rel.lower())
        if not is_safe_rel(rel):
            skipped.append({"path": rel, "reason": "outside the bundle folder"})
            continue
        path = root / rel
        try:
            st = os.stat(path, follow_symlinks=False)
            if is_link_stat(st):
                skipped.append({"path": rel, "reason": "symbolic link or junction (not followed)"})
                continue
            if not stat.S_ISREG(st.st_mode):
                skipped.append({"path": rel, "reason": "not a regular file"})
                continue
            hidden = bool(getattr(st, "st_file_attributes", 0) & FILE_ATTRIBUTE_HIDDEN)
            found.append((rel, st.st_size, hidden))
        except OSError as exc:
            skipped.append({"path": rel, "reason": f"unreadable ({exc.strerror or exc})"})
    return found, skipped


def collect(spec: BundleSpec, limits: Optional[CollectLimits] = None,
            cancelled: Optional[Callable[[], bool]] = None) -> tuple[SampleBundle, list[str]]:
    """Walk, hash and identify the files of ``spec`` and choose the entry file.

    Returns the bundle and a list of warnings for the report. Raises :class:`BundleError` when the
    folder does not exist or contains no usable file.
    """
    limits = limits or CollectLimits()
    cancelled = cancelled or (lambda: False)
    root = Path(spec.root)
    if not root.is_dir():
        raise BundleError(f"folder not found: {root}")
    if spec.files:
        found, skipped = _listed(root, spec.files)
    else:
        found, skipped = _walk(root, limits, cancelled)
    warnings: list[str] = []
    members: list[BundleFile] = []
    total = 0
    limited = 0
    for rel, size, hidden in found:
        if cancelled():
            break
        if len(members) >= limits.max_files:
            skipped.append({"path": rel, "reason": f"more than {limits.max_files} files"})
            limited += 1
            continue
        if total + size > limits.max_total_bytes:
            skipped.append({"path": rel, "reason": f"bundle larger than {limits.max_total_bytes // (1024 * 1024)} MB"})
            limited += 1
            continue
        try:
            members.append(_member(root, rel, size, hidden))
        except OSError as exc:
            skipped.append({"path": rel, "reason": f"unreadable ({exc.strerror or exc})"})
            continue
        total += size
    if not members:
        raise BundleError(f"no readable files in {root}")
    if limited:
        warnings.append(f"bundle limits reached: {limited} file(s) were not included (see the bundle file list)")
    choice = choose_entry(members, spec.entry, root)
    if choice.warning:
        warnings.append(choice.warning)
    for m in members:
        m.is_entry = m.path == choice.path
    bundle = SampleBundle(
        name=spec.display_name, root=str(root), entry=choice.path, entry_reason=choice.reason,
        entry_confident=choice.confident, files=members, file_count=len(members), total_size=total,
        sha256=combined_hash(members), skipped=skipped, source=spec.kind, archive=dict(spec.archive or {}))
    if not choice.confident and choice.candidates and not spec.entry:
        alternatives = ", ".join(c for c, _s in choice.candidates[1:4])
        warnings.append(f"entry file chosen automatically: {choice.path} ({choice.reason}); "
                        f"other candidates: {alternatives or 'none'} - choose another with --entry / "
                        f"'Choose entry point...'")
    return bundle, warnings


# -------------------------------------------------------------------------------------- entry choice
#: base score of each launchable file type (higher = more likely to be what a victim opens)
ENTRY_BASE_SCORES = {
    "lnk": 110, "pe_exe": 100,
    "script_bat": 70, "script_ps1": 70, "script_vbs": 70, "script_js": 70, "script_wsf": 70, "script_hta": 70,
    "msi": 65, "script_sct": 60, "jar": 60, "script_py": 55,
    "office_ole": 50, "office_ooxml": 50, "rtf": 50, "onenote": 50, "chm": 50, "pdf": 45, "iso": 45,
    "url": 40, "html": 40, "reg": 35, "inf": 35, "pe_dll": 30,
}
_ENTRY_NAME_HINTS = ("setup", "install", "installer", "launch", "launcher", "start", "run", "main", "loader",
                     "update", "updater", "app", "client", "invoice", "document", "open")
_ENTRY_NAME_PREFIXES = ("setup", "install", "launch", "start", "loader", "update")
_ENTRY_NAME_PENALTIES = (("unins", 40), ("uninstall", 40), ("vc_redist", 20), ("vcredist", 20),
                         ("dotnetfx", 20), ("crashreport", 20), ("crashpad", 20))
_REF_MIN_NAME = 5


@dataclass
class EntryChoice:
    path: str
    reason: str
    confident: bool
    candidates: list[tuple[str, int]] = field(default_factory=list)   # (relative path, score), best first
    warning: str = ""


def _autorun_target(root: Optional[Path], members: Sequence[BundleFile]) -> str:
    """Relative path named by ``open=`` / ``shellexecute=`` in a top-level autorun.inf."""
    if root is None:
        return ""
    inf = next((m for m in members if m.path.lower() == "autorun.inf"), None)
    if inf is None:
        return ""
    try:
        with open(root / inf.path, "rb") as fh:
            text = fh.read(65536)
    except OSError:
        return ""
    from adapt.core.filetypes import decode_text

    in_section = False
    for raw in decode_text(text).splitlines():
        line = raw.strip()
        if line.startswith("["):
            in_section = line.lower().startswith("[autorun")
            continue
        if not in_section or "=" not in line:
            continue
        key, _, value = line.partition("=")
        if key.strip().lower() not in ("open", "shellexecute", "shell\\open\\command"):
            continue
        value = value.strip()
        target = value[1:].split('"', 1)[0] if value.startswith('"') else value.split(" ", 1)[0]
        target = normalize_rel(target).lower()
        for m in members:
            if m.path.lower() == target:
                return m.path
    return ""


def _references(root: Optional[Path], candidate: BundleFile, names: Sequence[tuple[str, bytes, bytes]]) -> list[str]:
    """Other members whose file name occurs in the first bytes of ``candidate`` (ASCII or UTF-16LE).

    ``names`` holds ``(relative path, ascii name, utf-16le name)`` of the members worth looking for.
    """
    if root is None:
        return []
    try:
        with open(root.joinpath(*candidate.path.split("/")), "rb") as fh:
            data = fh.read(REFERENCE_SCAN_BYTES).lower()
    except OSError:
        return []
    found = []
    for rel, ascii_name, wide in names:
        if rel == candidate.path:
            continue
        if (ascii_name and ascii_name in data) or wide in data:
            found.append(rel)
    return found


def _reference_names(members: Sequence[BundleFile]) -> list[tuple[str, bytes, bytes]]:
    out = []
    for m in members:
        name = PurePosixPath(m.path).name.lower()
        if len(name) < _REF_MIN_NAME:
            continue
        try:
            ascii_name = name.encode("ascii")
        except UnicodeEncodeError:
            ascii_name = b""
        out.append((m.path, ascii_name, name.encode("utf-16-le")))
    return out


def _name_score(rel: str) -> tuple[int, list[str]]:
    stem = PurePosixPath(rel).stem.lower()
    tokens = set(re.split(r"[^a-z0-9]+", stem))
    score, why = 0, []
    for pattern, penalty in _ENTRY_NAME_PENALTIES:
        if stem.startswith(pattern):
            score -= penalty
            why.append(f"name '{pattern}*' -{penalty}")
            break
    else:
        if any(t in _ENTRY_NAME_HINTS for t in tokens) or stem.startswith(_ENTRY_NAME_PREFIXES):
            score += 15
            why.append("name hint +15")
    return score, why


def rank_entries(members: Sequence[BundleFile], root: Optional[Path] = None) -> list[tuple[str, int, list[str]]]:
    """Every launchable member with its score and the reasons, best first."""
    candidates = [m for m in members if m.category in ENTRY_BASE_SCORES]
    if not candidates:
        return []
    min_depth = min(m.path.count("/") for m in members)
    autorun = _autorun_target(root, members)
    refs: dict[str, list[str]] = {}
    names = _reference_names(members) if len(members) > 1 else []
    if names and len(candidates) * len(names) <= REFERENCE_SCAN_BUDGET:
        refs = {m.path: _references(root, m, names) for m in candidates}
    referenced_by: dict[str, int] = {}
    for src, targets in refs.items():
        for t in targets:
            referenced_by[t] = referenced_by.get(t, 0) + 1
    ranked = []
    for m in candidates:
        why = [f"{m.category} {ENTRY_BASE_SCORES[m.category]}"]
        score = ENTRY_BASE_SCORES[m.category]
        if m.path == autorun:
            score += 1000
            why.append("named in autorun.inf +1000")
        if m.path.count("/") == min_depth:
            score += 20
            why.append("top level +20")
        if m.hidden:
            score -= 25
            why.append("hidden -25")
        name_bonus, name_why = _name_score(m.path)
        score += name_bonus
        why += name_why
        n_refs = len(refs.get(m.path, []))
        if n_refs:
            bonus = min(60, 20 * n_refs)
            score += bonus
            why.append(f"refers to {n_refs} other file(s) +{bonus}")
        n_by = referenced_by.get(m.path, 0)
        if n_by:
            malus = min(30, 10 * n_by)
            score -= malus
            why.append(f"started by {n_by} other file(s) -{malus}")
        ranked.append((m.path, score, why))
    ranked.sort(key=lambda r: (-r[1], r[0].count("/"), len(r[0]), r[0].lower()))
    return ranked


def choose_entry(members: Sequence[BundleFile], explicit: str = "", root: Optional[Path | str] = None) -> EntryChoice:
    """Pick the file to launch: the user's choice, else the best scoring launchable file."""
    root_path = Path(root) if root else None
    ranked = rank_entries(members, root_path)
    candidates = [(path, score) for path, score, _why in ranked]
    warning = ""
    if explicit:
        want = normalize_rel(explicit).lower()
        match = next((m for m in members if m.path.lower() == want), None)
        if match is None:
            by_name = [m for m in members if PurePosixPath(m.path).name.lower() == PurePosixPath(want).name]
            match = by_name[0] if len(by_name) == 1 else None
        if match is not None:
            return EntryChoice(match.path, "chosen by the user", True, candidates)
        warning = f"requested entry file '{explicit}' is not part of the bundle - chosen automatically instead"
    if not ranked:
        largest = max(members, key=lambda m: (m.size, m.path))
        return EntryChoice(largest.path, "no file in the bundle can be launched (largest file shown)", False,
                           [], warning)
    best_path, best_score, best_why = ranked[0]
    margin = best_score - ranked[1][1] if len(ranked) > 1 else 999
    confident = margin >= 10
    reason = "highest score: " + ", ".join(best_why) + f" = {best_score}"
    if len(ranked) == 1:
        reason = "only file that can be launched"
    return EntryChoice(best_path, reason, confident, candidates, warning)


# ------------------------------------------------------------------------------------------ staging
def _set_hidden(path: Path) -> None:
    if os.name != "nt":
        return
    try:
        attrs = ctypes.windll.kernel32.GetFileAttributesW(str(path))
        if attrs != -1 and attrs != 0xFFFFFFFF:
            ctypes.windll.kernel32.SetFileAttributesW(str(path), attrs | FILE_ATTRIBUTE_HIDDEN)
    except (AttributeError, OSError):  # pragma: no cover - best effort
        pass


def stage_bundle(bundle: SampleBundle, dest: Path, source_root: Optional[str | Path] = None) -> Path:
    """Copy every file of ``bundle`` below ``dest`` (folder structure and hidden attribute kept).

    Returns the staged entry file. Raises OSError when a file cannot be copied (e.g. blocked by antivirus).
    """
    src_root = Path(source_root or bundle.root)
    dest = Path(dest)
    dest.mkdir(parents=True, exist_ok=True)
    entry_path = dest
    for f in bundle.files:
        if not is_safe_rel(f.path):
            raise OSError(f"unsafe path in bundle: {f.path!r}")
        target = dest.joinpath(*f.path.split("/"))
        if not is_subpath(str(target), str(dest)):
            raise OSError(f"unsafe path in bundle: {f.path!r}")
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src_root.joinpath(*f.path.split("/")), target)
        if f.hidden:
            _set_hidden(target)
        if f.path == bundle.entry:
            entry_path = target
    return entry_path


# ------------------------------------------------------------------------------------------ archives
_WIN_INVALID = re.compile(r'[<>:"|?*\x00-\x1f]')
_RESERVED = re.compile(r"^(con|prn|aux|nul|com[0-9]|lpt[0-9])(\..*)?$", re.IGNORECASE)


def _safe_member_name(name: str) -> str:
    """Archive member name -> safe relative path ("" when it must be skipped)."""
    text = name.replace("\\", "/")
    if text.startswith("/") or re.match(r"^[A-Za-z]:", text):
        return ""
    parts = []
    for part in text.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            return ""
        part = _WIN_INVALID.sub("_", part).rstrip(" .")
        if not part:
            part = "_"
        if _RESERVED.match(part):
            part = "_" + part
        parts.append(part)
    return "/".join(parts)


def is_zip_archive(category: str, mime: str) -> bool:
    """A plain ZIP archive (not an Office document or a Java archive, which are ZIP files too)."""
    return category == "archive" and mime == "application/zip"


def extract_zip(path: str | Path, dest: str | Path, passwords: Sequence[str] = (),
                limits: Optional[CollectLimits] = None,
                cancelled: Optional[Callable[[], bool]] = None) -> dict[str, Any]:
    """Extract a ZIP archive without letting it escape ``dest`` (zip slip) or exhaust the disk (zip bomb).

    Encrypted archives are tried with ``passwords`` (ZipCrypto). Returns ``{"files", "skipped",
    "password_used", "root"}`` where ``root`` is the folder to analyse (a lone top-level folder is entered).
    Raises :class:`BundleError` when the archive cannot be read.
    """
    limits = limits or CollectLimits()
    cancelled = cancelled or (lambda: False)
    dest = Path(dest)
    dest.mkdir(parents=True, exist_ok=True)
    skipped: list[dict[str, Any]] = []
    written = 0
    names: set[str] = set()                  # the members extracted so far
    total = 0
    password_used: Optional[str] = None
    pw_list = [p for p in passwords if p]
    try:
        zf = zipfile.ZipFile(path)
    except (zipfile.BadZipFile, OSError, ValueError) as exc:
        raise BundleError(f"cannot read the ZIP archive: {exc}") from exc
    with zf:
        for info in zf.infolist():
            if cancelled():
                break
            if info.is_dir():
                continue
            if info.filename.replace("\\", "/").lower().startswith(_ARCHIVE_METADATA_DIRS):
                continue                     # resource forks added by the macOS archiver
            rel = _safe_member_name(info.filename)
            if not rel:
                skipped.append({"path": info.filename, "reason": "unsafe path in the archive (not extracted)"})
                continue
            if rel.count("/") > limits.max_depth:
                skipped.append({"path": rel, "reason": f"deeper than {limits.max_depth} folder levels"})
                continue
            if written >= limits.max_files:
                skipped.append({"path": rel, "reason": f"more than {limits.max_files} files"})
                continue
            if total + info.file_size > limits.max_total_bytes:
                skipped.append({"path": rel, "reason": "archive content larger than the bundle size limit"})
                continue
            target = dest.joinpath(*rel.split("/"))
            if not is_subpath(str(target), str(dest)):
                skipped.append({"path": rel, "reason": "unsafe path in the archive (not extracted)"})
                continue
            if target.exists():
                if target.is_dir():
                    reason = "a folder with the same name was already extracted"
                elif rel in names:
                    reason = "duplicate file name"
                else:
                    reason = "duplicate file name (differs only in case)"
                skipped.append({"path": rel, "reason": reason})
                continue
            try:
                target.parent.mkdir(parents=True, exist_ok=True)
            except OSError as exc:              # "a.txt" then "a.txt/b.txt": a file is in the way of the folder
                reason = ("a file with the same name as one of its folders was already extracted"
                          if isinstance(exc, FileExistsError) else f"cannot create its folder ({exc.strerror or exc})")
                skipped.append({"path": rel, "reason": reason})
                continue
            encrypted = bool(info.flag_bits & 0x1)
            tries: list[Optional[str]] = [None]
            if encrypted:
                tries = ([password_used] if password_used else []) + [p for p in pw_list if p != password_used]
                if not tries:
                    raise BundleError("the ZIP archive is encrypted and no archive passwords are configured "
                                      "(bundle.archive_passwords)")
            budget = limits.max_total_bytes - total
            ok = False
            last_error = ""
            for pw in tries:
                try:
                    size = _extract_member(zf, info, target, pw, budget)
                except NotImplementedError as exc:
                    raise BundleError(f"unsupported ZIP compression or encryption (AES?) - extract the archive "
                                      f"with 7-Zip and analyse the folder ({exc})") from exc
                except _TooLarge:
                    _unlink(target)
                    skipped.append({"path": rel, "reason": "archive content larger than the bundle size limit"})
                    ok = None
                    break
                except (RuntimeError, zipfile.BadZipFile, zipfile.LargeZipFile, ValueError, OSError,
                        EOFError, zlib.error) as exc:
                    _unlink(target)
                    last_error = str(exc)
                    continue
                total += size
                written += 1
                names.add(rel)
                if encrypted:
                    password_used = pw
                ok = True
                break
            if ok is False:
                if encrypted:
                    raise BundleError("the ZIP archive is encrypted and none of the configured passwords "
                                      "(bundle.archive_passwords) worked")
                skipped.append({"path": rel, "reason": f"cannot extract ({last_error or 'corrupt'})"})
    if not written:
        raise BundleError("the ZIP archive contains no file that could be extracted")
    root = dest
    for _ in range(3):                       # "sample.zip" -> "sample/..." : analyse the inner folder
        try:
            entries = list(root.iterdir())
        except OSError:
            break
        if len(entries) == 1 and entries[0].is_dir():
            root = entries[0]
        else:
            break
    return {"files": written, "skipped": skipped, "password_used": password_used, "root": str(root)}


class _TooLarge(Exception):
    pass


def _extract_member(zf: zipfile.ZipFile, info: zipfile.ZipInfo, target: Path, pwd: Optional[str],
                    budget: int) -> int:
    """Stream one member to ``target``; stops when more than ``budget`` bytes come out (lying headers)."""
    size = 0
    with zf.open(info, pwd=pwd.encode("utf-8") if pwd else None) as src, open(target, "wb") as dst:
        while True:
            chunk = src.read(1024 * 1024)
            if not chunk:
                break
            size += len(chunk)
            if size > budget:
                raise _TooLarge()
            dst.write(chunk)
    return size


def _unlink(path: Path) -> None:
    try:
        path.unlink()
    except OSError:
        pass


def remove_tree(path: str | Path) -> None:
    """Delete a temporary folder (read-only and hidden files included); errors are ignored."""
    def _retry(func, p, _exc):
        try:
            os.chmod(p, stat.S_IWRITE)
            func(p)
        except OSError:
            pass

    if not path or not Path(path).exists():
        return
    if sys.version_info >= (3, 12):
        shutil.rmtree(path, onexc=_retry)
    else:  # pragma: no cover - older Python
        shutil.rmtree(path, onerror=_retry)


def _unique_names(names: Iterable[str]) -> list[str]:
    """``names`` without case-insensitive duplicates (the first spelling wins), sorted case-insensitively."""
    first: dict[str, str] = {}
    for name in names:
        first.setdefault(name.lower(), name)
    return sorted(first.values(), key=str.lower)


def pe_brief(static: Any) -> dict[str, Any]:
    """The few PE facts kept for each file of a bundle (``report.static["bundle"]["members"][rel]["pe"]``).

    ``static`` is a report's ``static`` section; ``{}`` when it holds no PE analysis. Signatures that reason
    about how the files of a bundle fit together (DLL side-loading...) read this instead of the full analysis.
    """
    pe = static.get("pe") if isinstance(static, dict) else None
    if not isinstance(pe, dict) or not pe:
        return {}
    signature = pe.get("signature") if isinstance(pe.get("signature"), dict) else {}
    exports = [e for e in (pe.get("exports") or []) if isinstance(e, dict)]
    forwards = [str(e["forwarder"]) for e in exports if e.get("forwarder")]
    imports = pe.get("imports") if isinstance(pe.get("imports"), dict) else {}
    return {
        "is_dll": bool(pe.get("is_dll")),
        "dll_name": str(pe.get("dll_name") or ""),
        "imports": sorted({str(dll).lower() for dll in imports})[:200],
        "exports": len(exports),
        "forwarded_exports": len(forwards),
        "forward_targets": _unique_names(f.rsplit(".", 1)[0] for f in forwards)[:10],   # DLL names: any case
        "signed": bool(signature.get("present")),
        "signers": [str(n) for n in (signature.get("common_names") or [])][:3],
    }
