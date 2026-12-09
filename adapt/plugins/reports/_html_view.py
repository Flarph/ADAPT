"""View-model construction for the HTML report (helper module, not a plugin).

Only ``ctx.report`` (an :class:`AnalysisReport`) and the output folder are
used, so the HTML report can always be regenerated from ``report.json``.
"""

from __future__ import annotations

import logging
import os
from collections import Counter
from pathlib import Path
from typing import Any, Optional

from adapt.core.bundle import SOURCE_TITLES
from adapt.core.models import severity_name
from adapt.core.vm.display import analysis_host_text
from adapt.core.vm.display import vm_rows as _vm_rows
from adapt.plugins.reports._common import (LinkResolver, defang, duration_text, human_size, ioc_rows, mitre_url,
                                           parse_iso, to_plain)

VERDICTS = ("clean", "suspicious", "malicious", "unknown")

log = logging.getLogger("adapt.plugin.html_report")

#: static keys with a dedicated renderer (kind) in display order; everything else -> generic JSON
KNOWN_STATIC = {
    "fileinfo": ("File information", "kv"),
    "hashes": ("Hashes", "kv"),
    "pe": ("PE structure", "pe"),
    "strings": ("Strings", "strings"),
    "script": ("Script analysis", "script"),
    "yara_scan": ("YARA scan", "yara"),
    "ghidra": ("Ghidra", "ghidra"),
    "capa": ("capa", "tool"),
    "floss": ("FLOSS", "tool"),
    "external_tools": ("External tools", "tools"),
    "bundle": ("Other files of the multi-file sample", "bundle"),
}

KNOWN_DYNAMIC = {
    "vm": ("Disposable VM", "kv"),
    "execution": ("Execution", "kv"),
    "disk_image": ("Disk image", "kv"),
    "process_tracker": ("Process tracker", "process_tracker"),
    "network": ("Network capture", "kv"),
    "registry": ("Registry monitor", "kv"),
    "filesystem": ("File system monitor", "filesystem"),
    "system_state": ("System state diff", "system_state"),
    "handles": ("Handles / mutexes", "handles"),
    "memory": ("Memory", "memory"),
    "screenshots": ("Screenshots", "kv"),
    "eventlogs": ("Event logs", "eventlogs"),
    "enhanced_logging": ("Enhanced logging", "kv"),
    "api_trace": ("API trace", "api_trace"),
}

HASH_LABELS = [("md5", "MD5"), ("sha1", "SHA-1"), ("sha256", "SHA-256"), ("sha512", "SHA-512"),
               ("crc32", "CRC32"), ("ssdeep", "ssdeep"), ("imphash", "imphash"), ("tlsh", "TLSH")]

CATEGORY_ORDER = ["static", "dynamic", "post", "signature", "rules", "report"]

#: rule type prefix -> typical rule file extensions (used to link each rule group to its file)
_RULE_EXTENSIONS = {"yara": (".yar", ".yara"), "sigma": (".yml", ".yaml"), "snort": (".rules",),
                    "suricata": (".rules",)}


def _d(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def _l(value: Any) -> list:
    return value if isinstance(value, list) else []


def is_noise(obj: Any) -> bool:
    if isinstance(obj, dict):
        return bool(obj.get("noise") or obj.get("whitelisted"))
    return bool(getattr(obj, "noise", False) or getattr(obj, "whitelisted", False))


def severity_class(sev: Any) -> str:
    try:
        return severity_name(max(0, min(10, int(sev))))
    except (TypeError, ValueError):
        return "info"


def _yes_no(value: Any) -> str:
    if value is None or value == "":
        return ""
    return "yes" if value else "no"


def _rows(rows: list[tuple[str, Any]]) -> list[tuple[str, str]]:
    """Key/value rows as text, without the empty ones."""
    return [(k, str(v)) for k, v in rows if v not in ("", None)]


def _size_text(size: Any) -> str:
    return f"{human_size(size)} ({size} bytes)" if size not in (None, "") else ""


class ReportView:
    """Pre-digested data for the templates."""

    def __init__(self, report, output_dir: str | Path, config, *, max_evidence: int = 100,
                 enabled_reporters: Optional[dict[str, bool]] = None):
        self.report = report
        self.output_dir = Path(output_dir)
        self.config = config
        self.max_evidence = max_evidence
        self.enabled_reporters = enabled_reporters or {}
        original = []
        for art in report.artifacts:
            p = str(art.path or "")
            for marker in ("\\artifacts\\", "/artifacts/", "\\rules\\", "/rules/"):
                idx = p.lower().find(marker)
                if idx > 0:
                    original.append(p[:idx])
                    break
        self.links = LinkResolver(self.output_dir, sorted(set(original)))

    # ------------------------------------------------------------- helpers
    def href(self, path: Any, must_exist: bool = False) -> Optional[str]:
        return self.links.href(path, must_exist)

    def relpath(self, path: Any, must_exist: bool = False) -> str:
        """Display form of a linkable path (relative, forward slashes) or ''."""
        rel = self.links.rel(path, must_exist)
        return rel.replace("\\", "/") if rel else ""

    # ------------------------------------------------------------ overview
    def hashes(self) -> list[tuple[str, str]]:
        s = self.report.sample
        static = self.report.static if isinstance(self.report.static, dict) else {}
        merged: dict[str, str] = {}
        for key in ("md5", "sha1", "sha256"):
            if getattr(s, key, ""):
                merged[key] = getattr(s, key)
        for key, val in _d(static.get("hashes")).items():
            if isinstance(val, (str, int)) and str(val) and key not in merged:
                merged[str(key)] = str(val)
        pe = _d(static.get("pe"))
        if pe.get("imphash") and "imphash" not in merged:
            merged["imphash"] = str(pe["imphash"])
        out = [(label, merged.pop(key)) for key, label in HASH_LABELS if merged.get(key)]
        out.extend((key, val) for key, val in merged.items() if val)
        return out

    def environment(self) -> list[tuple[str, str]]:
        meta = _d(self.report.meta)
        host = _d(meta.get("host"))
        if not host:
            return []
        if host.get("is_windows_sandbox"):
            isolation = "Windows Sandbox (disposable VM)"
        elif host.get("is_vm"):
            isolation = f"Virtual machine ({host.get('vm_type') or 'unknown'})"
        else:
            isolation = "Physical host"
        started_from = analysis_host_text(meta)
        rows = [("Isolation", isolation),
                ("Analysis computer", f"{started_from} - static analysis, rules and reports" if started_from else ""),
                ("Administrator", _yes_no(host.get("is_admin"))),
                ("Host name", host.get("hostname", "")), ("User", host.get("username", "")),
                ("OS", " ".join(str(x) for x in (host.get("os_name", ""), host.get("os_version", "")) if x)),
                ("Architecture", host.get("architecture", "")),
                ("Sysmon", "running" if host.get("sysmon_running") else
                 ("installed (stopped)" if host.get("sysmon_installed") else "not installed")),
                ("VM indicators", ", ".join(str(i) for i in _l(host.get("vm_indicators")))),
                ("Python", host.get("python", "")), ("Frozen build", _yes_no(host.get("frozen")))]
        return [(k, str(v)) for k, v in rows if v not in ("", None)]

    def vm_rows(self) -> list[tuple[str, str]]:
        """'Disposable VM' rows (``report.dynamic['vm']``), empty when no disposable VM was involved."""
        return _vm_rows(_d(self.report.dynamic).get("vm"))

    def execution(self) -> dict[str, Any]:
        ex = _d(_d(self.report.dynamic).get("execution"))
        if not ex:
            return {"ran": False, "skipped": "", "rows": []}
        if ex.get("skipped"):    # the launch plan is kept when the file type cannot be started
            rows = [("Method", ex.get("method", "")), ("Why this method", ex.get("method_reason", "")),
                    ("Entry file", ex.get("entry", "")), ("Disk image mounted at", ex.get("container", "")),
                    ("Notes", "; ".join(str(n) for n in _l(ex.get("notes")) if n))]
            return {"ran": False, "skipped": str(ex.get("reason", "")), "rows": _rows(rows)}
        duration = ""
        try:
            if ex.get("launch_time") and ex.get("end_time"):
                duration = duration_text(float(ex["end_time"]) - float(ex["launch_time"]))
        except (TypeError, ValueError):
            duration = ""
        rows = [("Method", ex.get("method", "")), ("Why this method", ex.get("method_reason", "")),
                ("Entry file", ex.get("entry", "")), ("Disk image mounted at", ex.get("container", "")),
                ("Launcher", ex.get("launcher", "")),
                ("Command line", ex.get("command_line", "")), ("Working directory", ex.get("cwd", "")),
                ("Root PID", ex.get("root_pid", "")), ("Launched", ex.get("launch_time_iso", "")),
                ("Run window ended", ex.get("end_time_iso", "")), ("Run duration", duration),
                ("Exit reason", ex.get("exit_reason", "")),
                ("Notes", "; ".join(str(n) for n in _l(ex.get("notes")) if n)), ("Error", ex.get("error", ""))]
        return {"ran": bool(ex.get("root_pid")), "skipped": "",
                "rows": [(k, str(v)) for k, v in rows if v not in ("", None, 0)]}

    def analysis_info(self) -> list[tuple[str, str]]:
        meta = _d(self.report.meta)
        opts = _d(meta.get("options"))
        rows = [("Analysis id", meta.get("analysis_id", "")),
                ("Tool", f"{meta.get('tool', 'ADAPT')} {meta.get('tool_version', '')}".strip()),
                ("Started", meta.get("started", "")), ("Finished", meta.get("finished", "")),
                ("Duration", duration_text(meta.get("duration_seconds")) if meta.get("duration_seconds") else ""),
                ("Re-processed", meta.get("reprocessed", "")),
                ("Static / dynamic", f"{_yes_no(opts.get('static'))} / {_yes_no(opts.get('dynamic'))}"
                 if opts else ""),
                ("Timeout", f"{opts.get('timeout')} s" if opts.get("timeout") else ""),
                ("Arguments", opts.get("arguments", "")),
                ("Rule types", ", ".join(str(x) for x in _l(opts.get("rule_types")))),
                ("Report format", self.report.report_version)]
        return [(k, str(v)) for k, v in rows if v not in ("", None)]

    def output_files(self) -> list[dict[str, Any]]:
        out = []
        for fname, label, reporter in (("report.json", "Full JSON report", "json_report"),
                                       ("summary.json", "JSON summary", "json_report"),
                                       ("iocs.csv", "IOCs (CSV)", "csv_iocs"),
                                       ("iocs.stix.json", "IOCs (STIX 2.1)", "csv_iocs")):
            wanted = bool(self.enabled_reporters.get(reporter))
            if fname == "iocs.stix.json":
                wanted = wanted and bool(self.enabled_reporters.get("csv_iocs.stix", True))
            if (self.output_dir / fname).exists() or wanted:
                out.append({"label": label, "name": fname, "href": fname})
        log_file = self.output_dir / "artifacts" / "logs" / "adapt.log"
        if log_file.exists():
            out.append({"label": "Analysis log", "name": "artifacts/logs/adapt.log", "href": "artifacts/logs/adapt.log"})
        return out

    # --------------------------------------------------- multi-file sample
    def bundle(self) -> Optional[dict[str, Any]]:
        """The files of a multi-file sample (``report.bundle`` + ``static.bundle``); ``None`` for a single file."""
        if not hasattr(self, "_bundle_view"):
            try:
                self._bundle_view = self._build_bundle()
            except Exception as exc:  # pragma: no cover - defensive: a damaged section must not break the page
                log.warning("HTML report: the files of the multi-file sample could not be listed: %s", exc)
                self._bundle_view = None
        return self._bundle_view

    def _build_bundle(self) -> Optional[dict[str, Any]]:
        b = _d(to_plain(getattr(self.report, "bundle", None)))
        if not b:
            return None
        static_bundle = _d(_d(self.report.static).get("bundle"))
        members = {str(k).lower(): v for k, v in _d(static_bundle.get("members")).items()}
        rules: dict[str, list[str]] = {}
        for rule in self.report.rules:
            rel = _d(getattr(rule, "extra", None)).get("bundle_file")
            if rel:
                rules.setdefault(str(rel).lower(), []).append(str(rule.rule_type or "rule"))
        entry = str(b.get("entry") or "")
        files = []
        for f in _l(b.get("files")):
            if not isinstance(f, dict):
                continue
            rel = str(f.get("path") or "")
            is_entry = bool(f.get("is_entry")) or (bool(entry) and rel.lower() == entry.lower())
            size = f.get("size")
            member = None if is_entry else _member_view(members.get(rel.lower()))
            if member is not None and rules.get(rel.lower()):
                kinds = Counter(rules[rel.lower()])
                member["rows"].append(("Rules", ", ".join(f"{n} {kind}" for kind, n in sorted(kinds.items()))))
            files.append({
                "path": rel, "file_type": str(f.get("file_type") or ""), "category": str(f.get("category") or ""),
                "size_text": human_size(size) if size not in (None, "") else "",
                "md5": str(f.get("md5") or ""), "sha1": str(f.get("sha1") or ""), "sha256": str(f.get("sha256") or ""),
                "is_entry": is_entry, "hidden": bool(f.get("hidden")), "note": str(f.get("note") or ""),
                "member": member,
            })
        files.sort(key=lambda row: not row["is_entry"])   # stable: the entry first, then the collected order
        skipped = [{"path": str(s.get("path") or ""), "reason": str(s.get("reason") or "skipped")}
                   for s in _l(b.get("skipped")) if isinstance(s, dict)]
        count = _num(b.get("file_count")) or len(files)
        source = str(b.get("source") or "folder")
        confident = b.get("entry_confident", True) is not False
        rows = [("Name", b.get("name", "")),
                ("Given as", SOURCE_TITLES.get(source, source)),
                ("Unpacked to" if source == "archive" else "Folder", b.get("root", "")),
                ("Files", f"{count}" + (f" (+{len(skipped)} not included)" if skipped else "")),
                ("Total size", _size_text(b.get("total_size"))),
                ("Combined SHA-256", b.get("sha256", "")),
                ("Entry file", entry + ("" if confident else " (uncertain - check that this is the file to start)")),
                ("Why this file", b.get("entry_reason", ""))]
        archive = _d(b.get("archive"))
        archive_rows = []
        if archive:
            archive_rows = [("Archive", archive.get("name", "")), ("Path", archive.get("path", "")),
                            ("Size", _size_text(archive.get("size"))), ("MD5", archive.get("md5", "")),
                            ("SHA-1", archive.get("sha1", "")), ("SHA-256", archive.get("sha256", "")),
                            ("Password", archive.get("password_used") or "none (not encrypted)"),
                            ("Files unpacked", archive.get("files", ""))]
        static_rows = []
        if static_bundle:
            plugins = ", ".join(str(p) for p in _l(static_bundle.get("plugins")))
            static_rows = [("Files analysed", f"{_num(static_bundle.get('analysed'))} of "
                                              f"{_num(static_bundle.get('files')) or count} (including the entry file)"),
                           ("Plugins", plugins or "every static plugin"),
                           ("Signatures", _yes_no(static_bundle.get("signatures")))]
        return {"name": str(b.get("name") or ""), "entry": entry, "entry_confident": confident, "file_count": count,
                "source": source, "launched": bool(self.execution().get("ran")), "rows": _rows(rows),
                "archive_rows": _rows(archive_rows), "static_rows": _rows(static_rows), "files": files,
                "skipped": skipped}

    # ------------------------------------------------------------ findings
    def findings(self) -> list:
        return sorted(self.report.findings, key=lambda f: (-_num(f.severity), str(f.id or "")))

    def severity_counts(self) -> list[tuple[str, int]]:
        counts: dict[str, int] = {}
        for f in self.report.findings:
            name = severity_class(f.severity)
            counts[name] = counts.get(name, 0) + 1
        return [(n, counts[n]) for n in ("critical", "high", "medium", "low", "info") if counts.get(n)]

    def mitre(self) -> list[dict[str, Any]]:
        table: dict[str, dict[str, Any]] = {}
        for f in self.report.findings:
            for tech in f.mitre or []:
                tid = str(tech).strip()
                if not tid:
                    continue
                row = table.setdefault(tid.upper(), {"id": tid.upper(), "url": mitre_url(tid), "findings": [],
                                                    "max_severity": 0, "categories": []})
                row["findings"].append(f)
                row["max_severity"] = max(row["max_severity"], _num(f.severity))
                if f.category and f.category not in row["categories"]:
                    row["categories"].append(f.category)
        return sorted(table.values(), key=lambda r: (-r["max_severity"], r["id"]))

    # ----------------------------------------------------------- processes
    def process_tree(self) -> list[dict[str, Any]]:
        procs = list(self.report.processes)
        by_pid: dict[int, list] = {}
        for p in procs:
            by_pid.setdefault(p.pid, []).append(p)
        children: dict[int, list] = {}
        roots = []
        for p in procs:
            parent_known = p.ppid in by_pid and p.ppid != p.pid and not p.is_root
            if parent_known:
                children.setdefault(p.ppid, []).append(p)
            else:
                roots.append(p)
        out: list[dict[str, Any]] = []
        visited: set[int] = set()

        def key(p):
            return (str(p.start_time or ""), _num(p.pid))

        def walk(p, depth: int) -> None:
            if id(p) in visited:
                return
            visited.add(id(p))
            out.append({"p": p, "depth": min(depth, 30)})
            for child in sorted(children.get(p.pid, []), key=key):
                walk(child, depth + 1)

        for root in sorted(roots, key=lambda p: (not p.is_root, key(p))):
            walk(root, 0)
        for p in procs:  # cycles (pid re-use) -> append whatever was not reached
            if id(p) not in visited:
                walk(p, 0)
        return out

    def other_processes(self) -> list:
        return _l(_d(_d(self.report.dynamic).get("process_tracker")).get("other_processes_started"))

    # --------------------------------------------------------------- files
    def files(self) -> list[dict[str, Any]]:
        return [{"f": f, "copy_href": self.href(f.dropped_copy) if f.dropped_copy else None,
                 "noise": is_noise(f)} for f in self.report.files]

    def dropped(self) -> list:
        return _l(_d(_d(self.report.dynamic).get("filesystem")).get("dropped"))

    def yara_matches(self) -> list:
        return _l(_d(_d(self.report.static).get("yara_scan")).get("matches"))

    # ------------------------------------------------------------- network
    def network(self) -> dict[str, Any]:
        net = self.report.network
        dyn = _d(_d(self.report.dynamic).get("network"))
        pcaps = []
        for path in (net.pcap_path, dyn.get("pcap")):
            if path and path not in pcaps:
                pcaps.append(path)
        for art in self.report.artifacts:
            if art.kind == "pcap" and art.path not in pcaps:
                pcaps.append(art.path)
        return {
            "dns": net.dns, "http": net.http, "tls": net.tls, "connections": net.connections,
            "pcaps": [{"path": p, "href": self.href(p), "name": os.path.basename(str(p))} for p in pcaps],
            "backend": net.capture_backend or dyn.get("backend", ""),
            "interface": dyn.get("interface", ""), "packets": dyn.get("packets", ""),
            "errors": _l(dyn.get("errors")),
            "total": len(net.dns) + len(net.http) + len(net.tls) + len(net.connections),
        }

    # ---------------------------------------------------------------- iocs
    def iocs(self) -> list[dict[str, Any]]:
        groups: dict[str, list] = {}
        for row in ioc_rows(self.report, include_whitelisted=True):
            groups.setdefault(row["type"] or "other", []).append(row)
        result = []
        for t in sorted(groups):
            rows = groups[t]
            relevant = [r for r in rows if not r["whitelisted"]]
            result.append({"type": t, "rows": rows, "count": len(rows),
                           "copy_all": "\n".join(r["value"] for r in relevant),
                           "copy_all_defanged": "\n".join(r["defanged"] for r in relevant)})
        return result

    # --------------------------------------------------------------- rules
    def rules(self) -> list[dict[str, Any]]:
        groups: dict[str, list] = {}
        for rule in self.report.rules:
            groups.setdefault(str(rule.rule_type or "other"), []).append(rule)
        files = [f for f in self.rule_files() if f.get("href")]
        result = []
        for t in sorted(groups):
            tl = t.lower()
            exts = next((v for k, v in _RULE_EXTENSIONS.items() if tl.startswith(k)), ())
            matched = [f for f in files if f["name"].lower().endswith(exts) or tl in f["name"].lower()]
            specific = [f for f in matched if tl in f["name"].lower()]
            result.append({"type": t, "rules": groups[t], "files": specific or matched})
        return result

    def rule_files(self) -> list[dict[str, Any]]:
        seen: set[str] = set()
        out = []
        rules_dir = self.output_dir / "rules"
        candidates = []
        if rules_dir.is_dir():
            candidates.extend(str(p) for p in sorted(rules_dir.iterdir()) if p.is_file())
        candidates.extend(a.path for a in self.report.artifacts if a.kind == "rules")
        for path in candidates:
            rel = self.links.rel(path)
            key = (rel or str(path)).lower()
            if key in seen:
                continue
            seen.add(key)
            out.append({"name": os.path.basename(str(path)), "href": self.href(path), "path": str(path)})
        return out

    # -------------------------------------------------------------- static
    def static_blocks(self) -> list[dict[str, Any]]:
        return self._blocks(self.report.static, KNOWN_STATIC)

    def dynamic_blocks(self) -> list[dict[str, Any]]:
        return self._blocks(self.report.dynamic, KNOWN_DYNAMIC)

    @staticmethod
    def _blocks(data: Any, known: dict) -> list[dict[str, Any]]:
        data = _d(data)
        blocks = []
        for key, (title, kind) in known.items():
            if key in data:
                value = data[key]
                blocks.append({"key": key, "title": title, "kind": kind if isinstance(value, dict) else "generic",
                               "data": value, "known": True})
        for key in sorted(k for k in data if k not in known):
            blocks.append({"key": str(key), "title": str(key), "kind": "generic", "data": data[key], "known": False})
        return blocks

    # ------------------------------------------------------------ timeline
    def timeline(self) -> list[dict[str, Any]]:
        rows = []
        for entry in self.report.timeline:
            if not isinstance(entry, dict):
                rows.append({"ts": "", "kind": "", "desc": str(entry), "extra": {}, "noise": False})
                continue
            ts = entry.get("timestamp") or entry.get("time") or entry.get("ts") or entry.get("t") or ""
            kind = entry.get("type") or entry.get("category") or entry.get("kind") or entry.get("event_type") or ""
            desc = (entry.get("description") or entry.get("summary") or entry.get("message")
                    or entry.get("event") or entry.get("detail") or "")
            used = {"timestamp", "time", "ts", "t", "type", "category", "kind", "event_type", "description",
                    "summary", "message", "event", "detail"}
            extra = {k: v for k, v in entry.items() if k not in used and v not in ("", None, [], {})}
            rows.append({"ts": str(ts), "kind": str(kind), "desc": desc if isinstance(desc, str) else str(desc),
                         "extra": extra, "noise": is_noise(entry)})
        rows.sort(key=lambda r: _sort_ts(r["ts"]))
        return rows

    # ---------------------------------------------------------- screenshots
    def screenshots(self) -> list[dict[str, Any]]:
        paths: list[tuple[str, str]] = []
        for p in _l(_d(_d(self.report.dynamic).get("screenshots")).get("files")):
            if isinstance(p, str):
                paths.append((p, ""))
            elif isinstance(p, dict) and p.get("path"):
                paths.append((str(p["path"]), str(p.get("description") or p.get("time") or "")))
        for art in self.report.artifacts:
            if art.kind == "screenshot":
                paths.append((art.path, art.description or ""))
        seen: set[str] = set()
        out = []
        for path, caption in paths:
            href = self.href(path)
            key = (href or path).lower()
            if key in seen:
                continue
            seen.add(key)
            out.append({"path": path, "href": href, "caption": caption or os.path.basename(path)})
        return out

    # ------------------------------------------------------------ artifacts
    def artifacts(self) -> list[dict[str, Any]]:
        rows = [{"a": a, "href": self.href(a.path), "size": human_size(a.size) if a.size else ""}
                for a in self.report.artifacts]
        rows.sort(key=lambda r: (r["a"].kind or "", str(r["a"].path).lower()))
        return rows

    # -------------------------------------------------------- plugin status
    def plugin_status(self) -> list:
        items = list(self.report.plugin_status.values()) if isinstance(self.report.plugin_status, dict) else []

        def order(st):
            cat = st.category if st.category in CATEGORY_ORDER else "zzz"
            return (CATEGORY_ORDER.index(cat) if cat in CATEGORY_ORDER else 99, st.name or "")

        return sorted(items, key=order)

    def plugin_status_counts(self) -> list[tuple[str, int]]:
        counts: dict[str, int] = {}
        for st in self.plugin_status():
            counts[st.status] = counts.get(st.status, 0) + 1
        return sorted(counts.items())


def _sort_ts(ts: str):
    dt = parse_iso(ts)
    if dt is None:
        return (1, 0.0, ts)
    try:
        return (0, dt.timestamp(), ts)
    except (OverflowError, OSError, ValueError):
        return (1, 0.0, ts)


def _num(value: Any) -> int:
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return 0


def _member_view(member: Any) -> Optional[dict[str, Any]]:
    """The own static pass of one file of a multi-file sample (``static.bundle.members[rel]``), ``None`` if none."""
    member = _d(member)
    if not member:
        return None
    # severity made a number: the template's badge needs one (a finding without the key would break the section)
    findings = sorted(({**f, "severity": _num(f.get("severity"))} for f in _l(member.get("findings"))
                       if isinstance(f, dict)),
                      key=lambda f: (-f["severity"], str(f.get("name") or f.get("id") or "")))
    plugins = _d(member.get("plugins"))
    signatures = _d(member.get("signatures"))
    rows: list[tuple[str, Any]] = [("Plugins", ", ".join(f"{name} {status}" for name, status in plugins.items()))]
    if signatures:
        counts = Counter(str(status) for status in signatures.values())
        text = f"{len(signatures)} checked (" + ", ".join(f"{n} {status}" for status, n in counts.most_common()) + ")"
        failed = sorted(str(name) for name, status in signatures.items() if str(status) == "error")
        rows.append(("Signatures", text + (" - failed: " + ", ".join(failed) if failed else "")))
    pe = _d(member.get("pe"))
    if pe:
        rows.append(("PE", ("DLL" if pe.get("is_dll") else "executable")
                     + (f", internal name {pe.get('dll_name')}" if pe.get("dll_name") else "")))
        imports = [str(i) for i in _l(pe.get("imports"))]
        if imports:
            rows.append((f"Imports ({len(imports)})", ", ".join(imports[:60]) + (" ..." if len(imports) > 60 else "")))
        if pe.get("exports"):
            text = str(pe.get("exports"))
            if pe.get("forwarded_exports"):
                targets = ", ".join(str(t) for t in _l(pe.get("forward_targets")))
                text += f" ({pe.get('forwarded_exports')} forwarded" + (f" to {targets}" if targets else "") + ")"
            rows.append(("Exports", text))
        signers = ", ".join(str(s) for s in _l(pe.get("signers")))
        rows.append(("Signed", ("yes" + (f", by {signers}" if signers else "")) if pe.get("signed") else "no"))
    return {"findings": findings, "iocs": _num(member.get("iocs")), "commands": _num(member.get("commands")),
            "errors": _num(member.get("errors")), "rows": _rows(rows)}


def verdict_class(verdict: Any) -> str:
    v = str(verdict or "unknown").lower()
    return v if v in VERDICTS else "unknown"


def defang_filter(value: Any, ioc_type: str = "") -> str:
    return defang(str(value or ""), ioc_type)
