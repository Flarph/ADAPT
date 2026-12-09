"""JSON report writer.

``report.json`` is the complete, machine-readable result of an analysis. It is
also the input for ``adapt-cli rules`` / ``adapt-cli report``, which regenerate
detection rules and reports later without re-running the sample.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

from adapt.core.plugin import PluginOption, Reporter
from adapt.plugins.reports import _common as common


class JsonReport(Reporter):
    name = "json_report"
    title = "JSON report"
    description = "Writes report.json, the complete machine-readable result (used to regenerate rules/reports)."
    order = 900
    options = [
        PluginOption("indent", "int", 2, "Indentation (0 = compact single line)", minimum=0, maximum=8),
        PluginOption("write_summary", "bool", True, "Also write summary.json (verdict, score, findings, IOCs)"),
    ]

    def write(self, ctx) -> list[str]:
        indent = int(self.opt("indent", 2) or 0) or None
        out = Path(ctx.output_dir)
        out.mkdir(parents=True, exist_ok=True)
        written = []
        path = out / "report.json"
        # This plugin is still "running" while it serialises the report; record
        # the final state in the file (a failure raises before the file exists).
        own = ctx.report.plugin_status.get(self.name)
        if own is not None and own.status in ("pending", "running"):
            own.status = "ok"
        tmp = path.with_suffix(".json.tmp")
        # a lone surrogate (broken file name, ...) is written as a \udXXX escape: the file stays valid JSON
        tmp.write_text(json.dumps(ctx.report.to_dict(), indent=indent, ensure_ascii=False, default=str),
                       encoding="utf-8", errors="backslashreplace")
        os.replace(tmp, path)
        written.append(str(path))
        if self.opt("write_summary", True):
            summary_path = out / "summary.json"
            summary_path.write_text(json.dumps(self.summary(ctx), indent=2, ensure_ascii=False, default=str),
                                    encoding="utf-8", errors="backslashreplace")
            written.append(str(summary_path))
        return written

    @staticmethod
    def summary(ctx) -> dict:
        r = ctx.report
        s = r.sample
        out = {
            "sample": {"name": s.name, "size": s.size, "md5": s.md5, "sha1": s.sha1, "sha256": s.sha256,
                       "file_type": s.file_type, "category": s.category},
            "verdict": r.verdict,
            "score": r.score,
            "mitre": r.mitre_techniques(),
            "findings": [{"id": f.id, "name": f.name, "severity": f.severity, "category": f.category,
                          "mitre": f.mitre} for f in sorted(r.findings, key=lambda f: -f.severity)],
            "iocs": [{"type": i.type, "value": i.value, "confidence": i.confidence}
                     for i in r.iocs if not i.whitelisted],
            "rules": {rt: sum(1 for g in r.rules if g.rule_type == rt) for rt in sorted({g.rule_type for g in r.rules})},
            "processes": len(r.processes),
            "errors": len(r.errors),
            "started": r.meta.get("started", ""),
            "finished": r.meta.get("finished", ""),
        }
        execution = r.dynamic.get("execution") if isinstance(r.dynamic, dict) else None
        if isinstance(execution, dict) and execution.get("method"):
            out["execution"] = {"method": execution.get("method", ""),
                                "method_reason": execution.get("method_reason", ""),
                                "skipped": bool(execution.get("skipped"))}
        b = common.plain_bundle(r)     # {} for a single file (or a damaged value)
        if b:                          # multi-file sample: "sample" above is the entry file
            files = [f for f in (b.get("files") if isinstance(b.get("files"), list) else []) if isinstance(f, dict)]
            out["bundle"] = {"name": b.get("name", ""), "source": b.get("source", ""),
                             "file_count": b.get("file_count") or len(files), "entry": b.get("entry", ""),
                             "entry_reason": b.get("entry_reason", ""), "sha256": b.get("sha256", ""),
                             "files": [{"path": f.get("path", ""), "sha256": f.get("sha256", ""),
                                        "is_entry": bool(f.get("is_entry"))} for f in files]}
        return out
