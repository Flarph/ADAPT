"""Filesystem monitor: ``ReadDirectoryChangesW`` watches (watchdog) on user and system folders.

* ``start()`` schedules one recursive watch per directory (environment variables
  expanded, nested directories watched once, unreadable ones skipped with a single
  warning).  The run's output folder, ADAPT's own folders and *other* ADAPT
  staging folders are ignored; this run's staging folder is watched (the staged
  sample itself is ignored unless it gets deleted).
* Raw events are collapsed per path (:class:`~adapt.plugins.dynamic._fs_watch.FsCollector`):
  a file that is created, written 500 times and deleted again becomes ONE
  ``created+deleted`` event; the raw counts of busy paths are listed in
  ``report.dynamic["filesystem"]["storms"]``.
* Created / modified files (neither noise nor the staged sample) are copied to
  ``artifacts/dropped/<name>_<sha8>.infected`` by a background thread (~0.5 s
  debounce, shared read access); ``stop()`` re-copies files that changed later.
  Dropped files are only *read* (copy + hashes), never executed or opened otherwise.
* Created executables / scripts are registered with the process tracker
  (``ctx.tracker.add_watch_path``) so that processes started from dropped files
  are adopted into the sample's process tree.

Noise handling (documented choice): paths matching ``whitelist.file_noise`` are
KEPT with ``noise=True`` (never copied) up to ``max_noise_events`` paths; further
noise paths are only counted (``noise_dropped``).  Paths first changed *before*
the sample was launched are background activity and are flagged the same way
(option ``baseline_is_noise``).  Events after the monitoring window
(``ctx.execution.monitor_end``, i.e. ADAPT's own tear-down) are dropped.
"""

from __future__ import annotations

import os
import re
import sys
import threading
import time
from pathlib import Path
from typing import Optional

from adapt.core import filetypes, paths
from adapt.core.models import FileEvent, ts_to_iso
from adapt.core.plugin import DynamicMonitor, PluginOption, PluginUnavailable
from adapt.plugins.dynamic import _fs_watch as fw

try:  # optional dependency
    from watchdog.events import FileSystemEventHandler as _WatchdogHandler

    HAVE_WATCHDOG = True
except Exception:  # pragma: no cover - watchdog missing
    _WatchdogHandler = object  # type: ignore[assignment,misc]
    HAVE_WATCHDOG = False

SOURCE = "watchdog"

DEFAULT_WATCH_DIRS = [
    "%USERPROFILE%",
    "%TEMP%",
    "%PROGRAMDATA%",
    "%PUBLIC%",
    r"%WINDIR%\Temp",
    r"%WINDIR%\System32\Tasks",
    r"%WINDIR%\System32\drivers\etc",
]

# ReadDirectoryChangesW notify filter: names, size, last write, creation time (no last-access / attribute
# noise).  Attributes + security descriptor changes are added with option include_attrib_changes.
_FILE_NAME, _DIR_NAME, _ATTRIBUTES, _SIZE, _LAST_WRITE, _CREATION, _SECURITY = (
    0x1, 0x2, 0x4, 0x8, 0x10, 0x40, 0x100)
NOTIFY_MASK = _FILE_NAME | _DIR_NAME | _SIZE | _LAST_WRITE | _CREATION
NOTIFY_MASK_ATTRIB = NOTIFY_MASK | _ATTRIBUTES | _SECURITY

#: seconds after ctx.execution.monitor_end during which late (queued) events are still accepted
LATE_SLACK = 1.5
#: busy paths listed in report.dynamic["filesystem"]["storms"]
STORM_MIN_EVENTS = 20
STORM_LIST = 20
#: file type identification (head read) of non-copied, still existing signal files
MAX_IDENTIFY = 200


class _Handler(_WatchdogHandler):  # type: ignore[misc,valid-type]
    def __init__(self, callback):
        super().__init__()
        self._callback = callback

    def on_any_event(self, event):  # noqa: D401 - watchdog API
        self._callback(event)


def _make_observer(include_attrib: bool, timeout: float):
    """``(observer, backend name)`` - native ReadDirectoryChangesW observer when possible."""
    mask = NOTIFY_MASK_ATTRIB if include_attrib else NOTIFY_MASK
    try:
        from watchdog.observers.read_directory_changes import WindowsApiObserver

        try:
            return WindowsApiObserver(timeout=timeout, notify_filter=mask), "ReadDirectoryChangesW"
        except TypeError:  # older watchdog without notify_filter
            return WindowsApiObserver(timeout=timeout), "ReadDirectoryChangesW"
    except Exception:
        from watchdog.observers import Observer

        observer = Observer()
        return observer, type(observer).__name__


def _compile(patterns) -> tuple[list, list[str]]:
    out, errors = [], []
    for p in patterns or []:
        p = str(p or "").strip()
        if not p:
            continue
        try:
            out.append(re.compile(p, re.IGNORECASE))
        except re.error as exc:
            errors.append(f"invalid ignore pattern {p!r}: {exc}")
    return out, errors


class FilesystemMonitor(DynamicMonitor):
    name = "filesystem"
    title = "File system monitor"
    description = ("Watches user and system folders (ReadDirectoryChangesW via watchdog), collapses event storms "
                   "per path, preserves copies of dropped files and lets the process tracker adopt processes "
                   "started from them.")
    order = 25
    version = "1.0"
    options = [
        PluginOption("watch_dirs", "list", list(DEFAULT_WATCH_DIRS), "Watched directories",
                     "Watched recursively; %VARIABLES% are expanded. This run's staging folder is always added, "
                     "nested folders are watched once, unreadable folders are skipped with a warning."),
        PluginOption("ignore_dirs", "list", [], "Ignored directories",
                     "Additional folders whose events are dropped (the run's output folder and ADAPT's own "
                     "folders are always ignored)."),
        PluginOption("ignore_patterns", "list", [], "Ignored path patterns",
                     "Regular expressions (case-insensitive) on full paths; matching paths are dropped "
                     "completely (whitelist.file_noise only flags paths as noise)."),
        PluginOption("recursive", "bool", True, "Watch sub-folders", "Watch the folders recursively."),
        PluginOption("max_events", "int", 5000, "Maximum events",
                     "Cap of reported non-noise file events (after collapsing).", minimum=10),
        PluginOption("max_noise_events", "int", 1000, "Maximum noise events",
                     "Noise paths (whitelist.file_noise, pre-launch activity) are reported with noise=True up to "
                     "this many paths; further noise paths are only counted.", minimum=0),
        PluginOption("baseline_is_noise", "bool", True, "Pre-launch activity is noise",
                     "Paths first changed before the sample was launched are background activity: flag them as "
                     "noise and do not copy them."),
        PluginOption("include_attrib_changes", "bool", False, "Report attribute changes",
                     "Also report attribute / security descriptor changes (e.g. hidden flag) as 'modified'."),
        PluginOption("copy_dropped", "bool", True, "Preserve dropped files",
                     "Copy created / modified files to artifacts/dropped/<name>_<sha8>.infected."),
        PluginOption("max_copy_mb", "int", 50, "Maximum file size to copy (MB)", "", minimum=1, maximum=4096),
        PluginOption("max_total_copy_mb", "int", 500, "Copy budget (MB)",
                     "Total size of all preserved copies.", minimum=1),
        PluginOption("max_copies", "int", 200, "Maximum number of copies", "", minimum=0),
        PluginOption("debounce", "float", 0.5, "Copy debounce (s)",
                     "Copy a file this long after its last change (at most 3 s after the first one).",
                     minimum=0, maximum=10),
        PluginOption("final_copy_seconds", "float", 60.0, "Final copy pass budget (s)",
                     "Time allowed in stop() for copying files that changed since their last copy.",
                     minimum=1, maximum=600),
        PluginOption("adopt_processes", "bool", True, "Adopt processes started from dropped files",
                     "Register created executables / scripts with the process tracker."),
    ]

    def __init__(self, config):
        super().__init__(config)
        self._reset()

    def _reset(self) -> None:
        self._ctx = None
        self._observer = None
        self._backend = ""
        self._collector: Optional[fw.FsCollector] = None
        self._copier: Optional[fw.CopyWorker] = None
        self._watched: list[str] = []
        self._skipped_dirs: list[dict] = []
        self._covered: list[dict] = []
        self._ignored_dirs: list[str] = []
        self._allowed_dirs: list[str] = []
        self._errors: list[str] = []
        self._adopted: list[str] = []
        self._adopt_keys: set[str] = set()
        self._adopt_lock = threading.Lock()
        self._late_events = 0
        self._handler_errors = 0
        self._attrib = False
        self._baseline_noise = True
        self._adopt = True
        self._copy_finished = True
        self._started_at = 0.0
        self._stopped_at = 0.0

    def check_available(self, ctx=None):
        if not HAVE_WATCHDOG:
            return False, "watchdog is not installed"
        return True, ""

    # ------------------------------------------------------------ life-cycle
    def start(self, ctx) -> None:
        if not HAVE_WATCHDOG:
            raise PluginUnavailable("watchdog is not installed")
        self._reset()
        self._ctx = ctx
        self._started_at = time.time()
        self._attrib = bool(self.opt("include_attrib_changes"))
        self._baseline_noise = bool(self.opt("baseline_is_noise"))
        self._adopt = bool(self.opt("adopt_processes"))
        recursive = bool(self.opt("recursive"))

        staged = str(getattr(ctx.sample, "staged_path", "") or ctx.execution.staged_path or "")
        # the run's staging folder: a multi-file sample's entry may sit in a sub-folder of it
        staging_dir = str(getattr(ctx.execution, "staging_dir", "") or "")
        if staging_dir:
            staging_dir = os.path.abspath(staging_dir)
        elif staged:
            staging_dir = os.path.dirname(os.path.abspath(staged))
        container = str(getattr(ctx.execution, "container", "") or "")   # mounted disk image

        candidates: list[str] = []
        for spec in self.opt("watch_dirs") or []:
            path, problem = fw.expand_dir(str(spec))
            if problem:
                if problem != "empty":
                    self._skipped_dirs.append({"path": str(spec), "reason": problem})
                continue
            candidates.append(path)
        if staging_dir:
            candidates.append(staging_dir)
        if container and os.path.isdir(container):
            candidates.append(container)

        ignore, allow = self._ignore_dirs(ctx, candidates, staging_dir)
        patterns, pattern_errors = _compile(self.opt("ignore_patterns"))
        self._errors.extend(pattern_errors)
        path_filter = fw.PathFilter(ignore, allow, patterns)
        self._ignored_dirs = path_filter.dirs
        self._allowed_dirs = path_filter.allowed

        kept = []
        for c in candidates:
            if path_filter.ignored(c):
                self._covered.append({"path": c, "covered_by": "(ignored folder)"})
            else:
                kept.append(c)
        dirs, skipped, covered = fw.select_watch_dirs(kept, recursive=recursive)
        self._skipped_dirs.extend(skipped)
        self._covered.extend(covered)
        if skipped:
            ctx.report.add_warning("filesystem: not watching " + "; ".join(
                f"{s['path']} ({s['reason']})" for s in skipped[:10]))
        if not dirs:
            raise PluginUnavailable("no watchable directory (see watch_dirs)")

        self._collector = fw.FsCollector(
            ignore=path_filter, noise=ctx.whitelist.file_noise, sample_path=staged,
            max_events=int(self.opt("max_events") or 5000),
            max_noise_events=int(self.opt("max_noise_events") or 0))

        if self.opt("copy_dropped"):
            self._copier = fw.CopyWorker(
                lambda: ctx.artifact_dir("dropped"),
                max_file_bytes=int(float(self.opt("max_copy_mb") or 50) * 1024 * 1024),
                max_total_bytes=int(float(self.opt("max_total_copy_mb") or 500) * 1024 * 1024),
                max_copies=int(self.opt("max_copies") or 0),
                debounce=float(self.opt("debounce") or 0.0),
                on_copied=self._on_copied)
            self._copier.start()
            self._copy_finished = False

        observer, self._backend = _make_observer(self._attrib, timeout=0.2)
        handler = _Handler(self._on_event)
        observer.start()
        self._observer = observer
        for d in dirs:
            try:
                observer.schedule(handler, d, recursive=recursive)
                self._watched.append(d)
            except Exception as exc:  # e.g. vanished or access denied after the check
                self._skipped_dirs.append({"path": d, "reason": f"watch failed: {exc}"})
                self._errors.append(f"cannot watch {d}: {exc}")
        if not self._watched:
            self._shutdown_observer()
            if self._copier is not None:
                self._copier.finish((), timeout=1.0)
                self._copy_finished = True
            raise PluginUnavailable("no directory could be watched")
        self.log.info("watching %d folder(s): %s", len(self._watched), ", ".join(self._watched))

    def stop(self, ctx) -> None:
        self._stopped_at = time.time()
        self._shutdown_observer()
        if self._copier is not None and not self._copy_finished:
            final = self._collector.existing_signal_paths() if self._collector is not None else []
            budget = float(self.opt("final_copy_seconds") or 60.0)
            if not self._copier.finish(final, timeout=budget):
                self._errors.append(f"final copy pass did not finish within {budget:.0f} s")
            self._copy_finished = True

    def collect(self, ctx) -> None:
        if self._observer is not None or not self._copy_finished:  # stop() was not called (error path)
            self.stop(ctx)
        info = self._base_info()
        if self._collector is None:
            ctx.report.dynamic["filesystem"] = info
            return
        entries, renames, dirs = self._collector.snapshot()
        stats = self._collector.stats()
        copier = self._copier
        max_events = int(self.opt("max_events") or 5000)
        max_noise = int(self.opt("max_noise_events") or 0)

        signal: list[tuple[float, FileEvent]] = []
        noise: list[tuple[float, FileEvent]] = []
        identify_budget = [MAX_IDENTIFY]
        for e in entries:
            ev = self._entry_event(e, copier, identify_budget)
            (noise if ev.noise else signal).append((e.first, ev))
        for r in renames:
            ev = self._rename_event(r, copier)
            (noise if ev.noise else signal).append((r["first"], ev))
        signal.sort(key=lambda t: t[0])
        noise.sort(key=lambda t: t[0])
        truncated = len(signal) > max_events or len(noise) > max_noise
        kept = [ev for _, ev in signal[:max_events]] + [ev for _, ev in noise[:max_noise]]

        counts: dict[str, int] = {}
        for ev in kept:
            if not ev.noise:
                counts[ev.action] = counts.get(ev.action, 0) + 1
            try:
                ctx.report.add_file(ev)
            except Exception as exc:  # pragma: no cover - defensive
                self._errors.append(f"add_file failed for {ev.path}: {exc}")

        dropped = []
        if copier is not None:
            for c in copier.copies():
                dropped.append(c.to_dict())
                try:
                    desc = f"Copy of {c.path}" + (" (earlier version)" if c.superseded else "")
                    art = ctx.add_artifact("dropped_file", c.copy, desc)
                    art.sha256 = c.sha256
                except Exception as exc:
                    self._errors.append(f"artifact registration failed for {c.copy}: {exc}")

        storms = sorted((e for e in entries if e.raw_count >= STORM_MIN_EVENTS),
                        key=lambda e: e.raw_count, reverse=True)[:STORM_LIST]
        info.update({
            "events": sum(1 for ev in kept if not ev.noise),
            "dropped": dropped,
            "raw_events": stats["raw_events"],
            "raw_counts": stats["raw_counts"],
            "counts": counts,
            "noise_events": sum(1 for ev in kept if ev.noise),
            "baseline_paths": sum(1 for e in entries if e.baseline),
            "noise_dropped": stats["noise_dropped"] + max(0, len(noise) - max_noise),
            "dropped_events": stats["dropped_events"] + max(0, len(signal) - max_events),
            "ignored_events": stats["ignored_events"],
            "late_events": self._late_events,
            "truncated": bool(truncated or stats["dropped_events"] or stats["noise_dropped"]),
            "storms": [{"path": e.path, "action": e.action, "events": e.raw_count, "counts": dict(e.counts),
                        "noise": e.noise} for e in storms],
            "directories": [{k: v for k, v in d.items() if k != "first"} | {"timestamp": ts_to_iso(d["first"])}
                            for d in dirs],
            "events_lost_in": stats["events_lost_in"],
            "adopted_watch_paths": list(self._adopted),
        })
        if copier is not None:
            info["copy_skipped"] = copier.skipped()
            info["copy_stats"] = copier.stats()
            info["errors"].extend(copier.errors)
        if self._handler_errors:
            info["errors"].append(f"{self._handler_errors} event(s) could not be processed")
        if stats["events_lost_in"]:
            ctx.report.add_warning("filesystem: the change buffer overflowed (events lost) in "
                                   + ", ".join(stats["events_lost_in"][:5]))
        ctx.report.dynamic["filesystem"] = info

    # ------------------------------------------------------------ internals
    def _ignore_dirs(self, ctx, candidates: list[str], staging_dir: str) -> tuple[list[str], list[str]]:
        """Folders whose events are dropped + exceptions (this run's staging folder)."""
        home = Path.home()
        appdata = os.environ.get("APPDATA") or str(home / "AppData" / "Roaming")
        ignore: list[str] = [str(ctx.output_dir)]
        try:
            base = paths.base_dir()
            ignore += [str(base), str(base / "reports")]
        except Exception:
            pass
        ignore += [str(home / "Documents" / "ADAPT Reports"), os.path.join(appdata, paths.APP_DIR_NAME)]
        ignore += {sys.prefix, sys.base_prefix, sys.exec_prefix}
        allow: list[str] = []
        if staging_dir:
            root = os.path.dirname(staging_dir)
            if "adapt_staging" in os.path.basename(root).lower():
                ignore.append(root)  # other runs' staging folders (only ADAPT itself writes there)
                allow.append(staging_dir)
        for spec in self.opt("ignore_dirs") or []:
            path, problem = fw.expand_dir(str(spec))
            if path and not problem:
                ignore.append(path)
        # never ignore a watch root itself or one of its ancestors (would blind the monitor); candidates inside
        # an allowed folder (this run's staging folder) do not count - the allow list keeps them visible
        allow_keys = [fw.norm(a) for a in allow]
        cand_keys = [k for k in (fw.norm(c) for c in candidates if c)
                     if not any(k == a or fw.is_under(k, a) for a in allow_keys)]
        out: list[str] = []
        for d in ignore:
            if not d:
                continue
            key = fw.norm(os.path.abspath(d))
            if any(key == c or fw.is_under(c, key) for c in cand_keys):
                continue
            out.append(d)
        return out, allow

    def _shutdown_observer(self) -> None:
        observer, self._observer = self._observer, None
        if observer is None:
            return
        try:
            observer.stop()
            observer.join(5)
        except Exception as exc:
            self._errors.append(f"observer shutdown failed: {exc}")

    def _on_event(self, event) -> None:
        try:
            etype = event.event_type
            if etype in ("opened", "closed", "closed_no_write"):
                return
            collector = self._collector
            ctx = self._ctx
            if collector is None or ctx is None:
                return
            now = time.time()
            ex = ctx.execution
            if ex.monitor_end and now > ex.monitor_end + LATE_SLACK:
                self._late_events += 1
                return
            baseline = self._baseline_noise and not (ex.launch_time and now >= ex.launch_time)
            src = os.fsdecode(event.src_path or "")
            is_dir = bool(event.is_directory)
            adopt: list[str] = []
            if etype == "moved":
                dest = os.fsdecode(getattr(event, "dest_path", "") or "")
                copy = collector.handle("moved", src, dest, is_dir, now, baseline)
                adopt = copy
            elif etype in ("created", "deleted") or (etype == "modified" and not is_dir):
                copy = collector.handle(etype, src, "", is_dir, now, baseline)
                if etype == "created":
                    adopt = copy
            elif etype == "attrib":
                if not self._attrib or is_dir:
                    return
                copy = collector.handle("modified", src, "", False, now, baseline)
            elif etype == "events_lost":
                collector.handle("lost", src)
                return
            else:
                return
            if self._copier is not None:
                for p in copy:
                    self._copier.request(p)
            for p in adopt:
                if os.path.splitext(p)[1].lower() in fw.EXEC_EXTENSIONS:
                    self._adopt_path(p)
        except Exception:
            self._handler_errors += 1
            if self._handler_errors <= 3:
                self.log.debug("filesystem event handling failed", exc_info=True)

    def _on_copied(self, info: fw.CopyInfo) -> None:
        """Copy worker callback: adopt processes started from created files that turned out runnable."""
        if fw.is_runnable(info.category) and self._collector is not None \
                and self._collector.state(info.path) == fw.C:
            self._adopt_path(info.path)

    def _adopt_path(self, path: str) -> None:
        ctx = self._ctx
        if not self._adopt or ctx is None or ctx.tracker is None or not ctx.execution.launch_time:
            return
        key = fw.norm(path)
        with self._adopt_lock:
            if key in self._adopt_keys or len(self._adopt_keys) >= 500:
                return
            self._adopt_keys.add(key)
            self._adopted.append(path)
        try:
            ctx.tracker.add_watch_path(path)
        except Exception:
            self.log.debug("add_watch_path(%s) failed", path, exc_info=True)

    @staticmethod
    def _apply_copy(ev: FileEvent, copy: fw.CopyInfo) -> None:
        ev.size, ev.md5, ev.sha1, ev.sha256 = copy.size, copy.md5, copy.sha1, copy.sha256
        ev.file_type, ev.is_executable, ev.dropped_copy = copy.file_type, copy.is_executable, copy.copy

    def _entry_event(self, e: fw.FsEntry, copier: Optional[fw.CopyWorker], identify_budget: list) -> FileEvent:
        ev = FileEvent(action=e.action, path=e.path, timestamp=ts_to_iso(e.first), source=SOURCE,
                       attributed=False, noise=e.noise)
        copy = copier.latest(e.path) if copier is not None and not e.noise else None
        if copy is not None:
            self._apply_copy(ev, copy)
            return ev
        ext = os.path.splitext(e.path)[1].lower()
        ev.is_executable = ext in fw.EXEC_EXTENSIONS
        if e.exists_expected and not e.noise:
            try:
                ev.size = os.stat(e.path).st_size
            except OSError:
                return ev
            if identify_budget[0] > 0:  # cheap head read, no hashing
                identify_budget[0] -= 1
                try:
                    with fw.open_shared(e.path) as fh:
                        head = fh.read(65536)
                    ftype = filetypes.identify(e.path, head=head)
                    ev.file_type = ftype.description
                    ev.is_executable = fw.is_executable_category(ftype.category)
                except Exception:
                    pass
        return ev

    def _rename_event(self, r: dict, copier: Optional[fw.CopyWorker]) -> FileEvent:
        ev = FileEvent(action="renamed", path=r["src"], new_path=r["dest"], timestamp=ts_to_iso(r["first"]),
                       source=SOURCE, attributed=False, noise=bool(r.get("noise") or r.get("baseline")))
        copy = copier.latest(r["dest"]) if copier is not None and not ev.noise else None
        if copy is not None:
            self._apply_copy(ev, copy)
        else:
            ev.is_executable = os.path.splitext(r["dest"])[1].lower() in fw.EXEC_EXTENSIONS
        return ev

    def _base_info(self) -> dict:
        return {
            "watched_dirs": list(self._watched),
            "events": 0,
            "dropped": [],
            "errors": list(self._errors),
            "backend": self._backend,
            "skipped_dirs": list(self._skipped_dirs),
            "covered_dirs": list(self._covered),
            "ignored_dirs": list(self._ignored_dirs),
            "allowed_dirs": list(self._allowed_dirs),
            "seconds": round(max(0.0, (self._stopped_at or time.time()) - self._started_at), 1)
            if self._started_at else 0.0,
            "settings": {
                "recursive": bool(self.opt("recursive")),
                "max_events": int(self.opt("max_events") or 0),
                "max_noise_events": int(self.opt("max_noise_events") or 0),
                "baseline_is_noise": bool(self.opt("baseline_is_noise")),
                "include_attrib_changes": bool(self.opt("include_attrib_changes")),
                "copy_dropped": bool(self.opt("copy_dropped")),
                "max_copy_mb": self.opt("max_copy_mb"),
                "max_total_copy_mb": self.opt("max_total_copy_mb"),
                "max_copies": self.opt("max_copies"),
            },
        }
