"""Shared helpers of the post-processors (not a plugin: modules starting with ``_`` are skipped by discovery)."""

from __future__ import annotations

import datetime as _dt
import os
import re
from pathlib import Path
from typing import Any, Iterable, Optional

from adapt.core.utils import is_subpath

#: registry locations that stay relevant when the sample itself touched them, even if a
#: (broad) noise pattern matches - e.g. Defender exclusions under "\Microsoft\Windows Defender".
SECURITY_RELEVANT_REG = re.compile(
    r"\\Windows Defender\\(Exclusions|Real-Time Protection|Features|Spynet)|\\Policies\\Microsoft\\Windows Defender"
    r"|\\CurrentVersion\\(Run|RunOnce|RunServices|RunServicesOnce|RunOnceEx|Policies)\b|\\Winlogon\b"
    r"|\\Image File Execution Options\\|\\Services\\[^\\]+\\(ImagePath|Start|Parameters\\ServiceDll)\b"
    r"|\\Environment\\|\\Shell\\Open\\Command|\\Schedule\\TaskCache\\",
    re.IGNORECASE)


def parse_ts(value: Any) -> Optional[float]:
    """ISO-8601 string / epoch number -> epoch seconds (None if unknown)."""
    if value in (None, "", 0):
        return None
    if isinstance(value, (int, float)):
        return float(value) if value > 0 else None
    text = str(value).strip()
    if not text:
        return None
    try:
        return float(text)
    except ValueError:
        pass
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        dt = _dt.datetime.fromisoformat(text)
    except ValueError:
        try:
            dt = _dt.datetime.strptime(text[:19], "%Y-%m-%d %H:%M:%S")
        except ValueError:
            return None
    try:
        return dt.timestamp()  # naive values are interpreted as local time
    except (OverflowError, OSError, ValueError):
        return None


def tree_pids(ctx) -> set[int]:
    """PIDs of the sample's process tree (tracker when available, else report.processes)."""
    pids: set[int] = set()
    tracker = getattr(ctx, "tracker", None)
    if tracker is not None:
        try:
            pids.update(int(p) for p in tracker.tree_pids())
        except Exception:
            pass
    for proc in ctx.report.processes:
        if proc.in_tree and proc.pid:
            pids.add(int(proc.pid))
    root = int(getattr(ctx.execution, "root_pid", 0) or 0)
    if root:
        pids.add(root)
    pids.discard(0)
    return pids


#: APIs that place code into / start code in another process (API-trace names, compared case-insensitively)
INJECTION_APIS = frozenset(a.lower() for a in (
    "WriteProcessMemory", "NtWriteVirtualMemory", "ZwWriteVirtualMemory",
    "CreateRemoteThread", "CreateRemoteThreadEx", "NtCreateThreadEx", "ZwCreateThreadEx", "RtlCreateUserThread",
    "QueueUserAPC", "QueueUserAPC2", "NtQueueApcThread", "NtQueueApcThreadEx", "ZwQueueApcThread",
    "ZwQueueApcThreadEx", "SetThreadContext", "Wow64SetThreadContext", "NtSetContextThread", "ZwSetContextThread",
    "NtMapViewOfSection", "ZwMapViewOfSection"))


def injected_pids(report, tree: Iterable[int] = ()) -> set[int]:
    """PIDs outside ``tree`` that the sample wrote code into or started code in.

    Read from the successful remote injection calls of the API trace
    (``report.dynamic["api_trace"]["calls"]``: ``args.target_pid`` != calling PID). When the tree is
    known, only calls made by processes of the tree count.
    """
    tree = {int(p) for p in tree if p}
    trace = report.dynamic.get("api_trace") if isinstance(report.dynamic, dict) else None
    calls = trace.get("calls") if isinstance(trace, dict) else None
    found: set[int] = set()
    for call in calls if isinstance(calls, list) else []:
        if not isinstance(call, dict) or str(call.get("api") or "").lower() not in INJECTION_APIS:
            continue
        args = call.get("args")
        if not isinstance(args, dict) or not call.get("ret") or str(args.get("remote", 1)) == "0":
            continue  # failed or self-targeting call
        try:
            target = int(args.get("target_pid") or 0)
            caller = int(call.get("pid") or 0)
        except (TypeError, ValueError):
            continue
        if target <= 4 or target == caller or target in tree:
            continue  # unknown / idle / System / the caller itself / already part of the tree
        if tree and caller not in tree:
            continue
        found.add(target)
    return found


def basename(path: str) -> str:
    return (path or "").replace("/", "\\").rstrip("\\").rsplit("\\", 1)[-1]


def norm_path(path: str) -> str:
    return os.path.normcase((path or "").replace("/", "\\")).rstrip("\\")


def same_path(a: str, b: str) -> bool:
    return bool(a) and bool(b) and norm_path(a) == norm_path(b)


def under(path: str, parent: str) -> bool:
    return bool(path) and bool(parent) and is_subpath(path, parent)


def staging_dirs(ctx) -> tuple[str, str]:
    """``(per-run staging folder, staging root)`` of this analysis ('' when unknown)."""
    run_dir = str(getattr(ctx.execution, "staging_dir", "") or "")   # multi-file samples: entry in a sub-folder
    if not run_dir:
        staged = ctx.sample.staged_path or getattr(ctx.execution, "staged_path", "") or ""
        run_dir = str(Path(staged).parent) if staged else ""
    root = ""
    try:
        configured = ctx.config.get("dynamic.staging_dir") or "%TEMP%\\ADAPT_Staging"
        root = os.path.expandvars(str(configured))
        if "%" in root:
            root = ""
    except Exception:
        root = ""
    if run_dir and (not root or not under(run_dir, root)):
        # unknown root, or the sample ran elsewhere (e.g. inside a disposable VM): its staging root
        root = str(Path(run_dir).parent)
    return run_dir, root


def window(ctx) -> tuple[float, float, float]:
    """``(monitor_start, launch_time, monitor_end)`` epoch seconds (0 = unknown)."""
    ex = ctx.execution
    return (float(ex.monitor_start or 0), float(ex.launch_time or 0), float(ex.monitor_end or ex.end_time or 0))


def int_opt(plugin, key: str, default: int, minimum: int = 0) -> int:
    try:
        return max(minimum, int(plugin.opt(key, default)))
    except (TypeError, ValueError):
        return default


def bool_opt(plugin, key: str, default: bool) -> bool:
    value = plugin.opt(key, default)
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes", "on")
    return bool(value)


def list_opt(plugin, key: str, default: Iterable[str]) -> list[str]:
    """List option: a list or a string separated by commas / semicolons / new lines."""
    value = plugin.opt(key, None)
    if value is None:
        value = list(default)
    if isinstance(value, str):
        value = re.split(r"[,;\r\n]+", value)
    try:
        return [str(v).strip() for v in value if str(v).strip()]
    except TypeError:
        return list(default)


def merge_tags(existing: list[str], new: Iterable[str]) -> list[str]:
    out = list(existing or [])
    for tag in new:
        if tag and tag not in out:
            out.append(tag)
    return out


def counts(items: Iterable[Any]) -> dict[str, int]:
    out = {"total": 0, "attributed": 0, "noise": 0, "whitelisted": 0}
    for item in items:
        out["total"] += 1
        out["attributed"] += 1 if getattr(item, "attributed", False) else 0
        out["noise"] += 1 if getattr(item, "noise", False) else 0
        out["whitelisted"] += 1 if getattr(item, "whitelisted", False) else 0
    return out
