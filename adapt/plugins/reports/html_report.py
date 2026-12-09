"""Self-contained interactive HTML report (``report.html``) and batch ``summary.html``.

The report is rendered with Jinja2 (autoescape enabled) from ``ctx.report``
only, so ``adapt report <report.json>`` regenerates it at any time.

* everything is inline (CSS + one small script) - no CDN, works offline;
* a Content-Security-Policy only allows the template's own nonce-tagged script,
  so even a hypothetical escaping bug cannot execute injected markup;
* every link is relative to the report folder (the folder can be moved/zipped);
* every section and every static/dynamic block is rendered independently - a
  broken plugin output degrades to an error box plus a JSON dump instead of
  breaking the whole report;
* unknown ``report.static`` / ``report.dynamic`` keys are shown as collapsible
  pretty-printed JSON, so new plugins appear automatically.
"""

from __future__ import annotations

import itertools
import secrets
from pathlib import Path
from typing import Any, Callable, Optional

from adapt.core import paths
from adapt.core.plugin import PluginOption, Reporter
from adapt.plugins.reports import _common as common
from adapt.plugins.reports._html_view import ReportView, is_noise, severity_class, verdict_class

try:  # Jinja2 is a regular ADAPT dependency; keep the module importable without it
    import jinja2
    from markupsafe import Markup
except ImportError:  # pragma: no cover - reported through check_available()
    jinja2 = None
    Markup = str  # type: ignore[assignment,misc]

#: (anchor id, navigation title) in display order
SECTIONS: tuple[tuple[str, str], ...] = (
    ("overview", "Overview"),
    ("sample_files", "Sample files"),
    ("findings", "Findings"),
    ("mitre", "MITRE ATT&CK"),
    ("processes", "Processes"),
    ("commands", "Commands & scripts"),
    ("registry", "Registry"),
    ("files", "Files"),
    ("network", "Network"),
    ("iocs", "IOCs"),
    ("rules", "Rules"),
    ("static", "Static analysis"),
    ("dynamic", "Dynamic data"),
    ("timeline", "Timeline"),
    ("screenshots", "Screenshots"),
    ("artifacts", "Artifacts"),
    ("plugins", "Plugin status"),
    ("errors", "Errors"),
)

#: sections left out of the reports they do not apply to: anchor id -> predicate(view)
SECTION_CONDITIONS: dict[str, Callable[[ReportView], bool]] = {
    "sample_files": lambda view: view.bundle() is not None,      # multi-file samples only
}

#: report attribute dumped as JSON when a section template fails
_SECTION_DATA = {
    "overview": "sample", "sample_files": "bundle", "findings": "findings", "mitre": "findings",
    "processes": "processes",
    "commands": "commands", "registry": "registry", "files": "files", "network": "network", "iocs": "iocs",
    "rules": "rules", "static": "static", "dynamic": "dynamic", "timeline": "timeline",
    "screenshots": "artifacts", "artifacts": "artifacts", "plugins": "plugin_status", "errors": "errors",
}

_STATUS_CLASSES = {"ok", "skipped", "unavailable", "error", "cancelled", "pending", "failed", "timeout"}
_PATH_HINTS = ("path", "file", "dump", "pcap", "output", "decompiled", "log", "artifact", "screenshot", "dir")
_THEMES = {"dark", "light", "auto"}

_ENV_CACHE: dict[str, Any] = {}


# --------------------------------------------------------------------------
# Jinja2 environment, filters and tests
# --------------------------------------------------------------------------


def _is_scalar(value: Any) -> bool:
    return value is None or isinstance(value, (str, int, float, bool))


def _all_scalars(seq: Any) -> bool:
    return isinstance(seq, (list, tuple)) and all(_is_scalar(x) for x in seq)


def _all_mappings(seq: Any) -> bool:
    return isinstance(seq, (list, tuple)) and bool(seq) and all(isinstance(x, dict) for x in seq)


def _columns_of(rows: Any, limit: int = 16) -> list[str]:
    cols: list[str] = []
    for row in list(rows or [])[:500]:
        if isinstance(row, dict):
            for key in row:
                if isinstance(key, str) and key not in cols:
                    cols.append(key)
    return cols[:limit]


def _pathish(key: Any) -> bool:
    k = str(key or "").lower()
    return any(h in k for h in _PATH_HINTS)


def _status_class(status: Any) -> str:
    s = str(status or "").lower()
    return s if s in _STATUS_CLASSES else "other"


def _yes_no(value: Any) -> str:
    if value is None or value == "":
        return ""
    return "yes" if value else "no"


def _join(values: Any, sep: str = ", ") -> str:
    if values is None:
        return ""
    if isinstance(values, (list, tuple, set)):
        return sep.join(str(v) for v in values if v not in (None, ""))
    return str(values)


def _truncate(text: Any, limit: int = 20000) -> str:
    s = "" if text is None else str(text)
    if len(s) > limit:
        return s[:limit] + f"\n... (truncated, {len(s) - limit} more characters)"
    return s


def _to_int(value: Any, default: int = 0) -> int:
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return default


def _score_pct(value: Any) -> int:
    return max(0, min(100, _to_int(value)))


def _noise_count(rows: Any) -> int:
    return sum(1 for r in (rows or []) if is_noise(r))


def _basename(path: Any) -> str:
    text = str(path or "").replace("\\", "/").rstrip("/")
    return text.rsplit("/", 1)[-1] if text else ""


def _long_text(value: Any) -> bool:
    return isinstance(value, str) and (len(value) > 200 or "\n" in value)


def _shape(value: Any) -> str:
    if isinstance(value, dict):
        return f"object, {len(value)} key{'s' if len(value) != 1 else ''}"
    if isinstance(value, (list, tuple)):
        return f"array, {len(value)} item{'s' if len(value) != 1 else ''}"
    if value is None:
        return "null"
    return type(value).__name__


def _endpoint(ip: Any, port: Any = None) -> str:
    """``ip:port`` (IPv6 bracketed), ``port N`` without an address, or the address alone."""
    host = str(ip or "").strip()
    num = _to_int(port, 0)
    if host and num:
        return f"[{host}]:{num}" if ":" in host else f"{host}:{num}"
    if host:
        return host
    return f"port {num}" if num else ""


def _items(value: Any, limit: int = 0) -> list:
    items = list(value.items()) if isinstance(value, dict) else []
    return items[:limit] if limit and limit > 0 else items


def _environment():
    template_dir = str(paths.resource("templates"))
    env = _ENV_CACHE.get(template_dir)
    if env is not None:
        return env

    @jinja2.pass_context
    def cap(ctx, rows, limit=None, noise_last=True):
        items = list(rows or [])
        if noise_last:
            items.sort(key=lambda r: 1 if is_noise(r) else 0)  # stable: relevant rows first
        n = _to_int(limit) or _to_int(ctx.get("max_rows"), 2000) or 2000
        return items[:n]

    @jinja2.pass_context
    def pjson(ctx, obj, limit=None):
        return common.pretty_json(obj, _to_int(limit) or _to_int(ctx.get("max_json_chars"), 200000))

    env = jinja2.Environment(
        loader=jinja2.FileSystemLoader(template_dir),
        autoescape=True,  # every {{ value }} is HTML-escaped; |safe is never used on report data
        trim_blocks=True,
        lstrip_blocks=True,
        undefined=jinja2.ChainableUndefined,
    )
    env.filters.update({
        "cap": cap,
        "pjson": pjson,
        "cjson": common.compact_json,
        "defang": lambda v, t="": common.defang(str(v or ""), str(t or "")),
        "hsize": common.human_size,
        "dur": common.duration_text,
        "sev": severity_class,
        "verdict_cls": verdict_class,
        "status_cls": _status_class,
        "mitre_url": common.mitre_url,
        "columns_of": _columns_of,
        "noise_count": _noise_count,
        "noisy": is_noise,
        "yn": _yes_no,
        "joinx": _join,
        "trunc_text": _truncate,
        "to_int": _to_int,
        "score_pct": _score_pct,
        "basename": _basename,
        "plain": common.to_plain,
        "shape": _shape,
        "items_list": _items,
        "endpoint": _endpoint,
    })
    env.tests.update({
        "scalar": _is_scalar,
        "scalar_list": _all_scalars,
        "record_list": _all_mappings,
        "pathish": _pathish,
        "noisy": is_noise,
        "long_text": _long_text,
    })
    _ENV_CACHE[template_dir] = env
    return env


# --------------------------------------------------------------------------
# plugin
# --------------------------------------------------------------------------


class HtmlReport(Reporter):
    name = "html_report"
    title = "HTML report"
    description = ("Self-contained interactive report.html (inline CSS/JS, works offline) with findings, MITRE "
                   "ATT&CK mapping, processes, commands, registry, files, network, IOCs, generated rules and all "
                   "raw plugin data. Batches additionally get summary.html.")
    order = 100
    options = [
        PluginOption("max_rows", "int", 2000, "Maximum rows per table",
                     "Longer tables are truncated (a notice shows the total)", minimum=10, maximum=1000000),
        PluginOption("max_evidence", "int", 100, "Maximum evidence lines per finding", "", minimum=1,
                     maximum=100000),
        PluginOption("raw_json", "bool", True, "Raw JSON per block",
                     "Add a collapsible raw JSON view below every static / dynamic block"),
        PluginOption("max_json_chars", "int", 200000, "Maximum characters per JSON view",
                     "Longer JSON dumps are truncated", minimum=1000, maximum=50000000),
    ]

    # ----------------------------------------------------------- helpers
    def check_available(self, ctx=None) -> tuple[bool, str]:
        if jinja2 is None:
            return False, "Jinja2 is not installed"
        return True, ""

    def _int_opt(self, key: str, default: int, low: int, high: int) -> int:
        value = _to_int(self.opt(key, default), default)
        return max(low, min(high, value))

    def _settings(self) -> dict[str, Any]:
        return {
            "max_rows": self._int_opt("max_rows", 2000, 10, 1000000),
            "max_evidence": self._int_opt("max_evidence", 100, 1, 100000),
            "max_json_chars": self._int_opt("max_json_chars", 200000, 1000, 50000000),
            "raw_json": bool(self.opt("raw_json", True)),
        }

    @staticmethod
    def _theme(config) -> str:
        theme = str(config.get("general.theme", "dark") or "dark").lower()
        if theme == "system":
            theme = "auto"
        return theme if theme in _THEMES else "dark"

    @staticmethod
    def _tool_version() -> str:
        try:
            from adapt import __version__
            return str(__version__)
        except Exception:  # pragma: no cover - defensive
            return ""

    # ------------------------------------------------------------ single
    def write(self, ctx) -> list[str]:
        if jinja2 is None:
            raise RuntimeError("Jinja2 is not installed - report.html cannot be written")
        out_dir = Path(ctx.output_dir)
        settings = self._settings()
        enabled = {
            "json_report": bool(ctx.config.plugin_enabled("json_report", True)),
            "csv_iocs": bool(ctx.config.plugin_enabled("csv_iocs", True)),
            "csv_iocs.stix": bool(ctx.config.get("plugins.csv_iocs.stix", True)),
        }
        view = ReportView(ctx.report, out_dir, ctx.config, max_evidence=settings["max_evidence"],
                          enabled_reporters=enabled)
        html = self.render_report(view, theme=self._theme(ctx.config), settings=settings)
        path = out_dir / "report.html"
        common.atomic_write_text(path, html)
        ctx.shared["html_report"] = str(path)
        self.log.debug("HTML report written: %s", path)
        return [str(path)]

    def render_report(self, view: ReportView, theme: str = "dark", settings: Optional[dict] = None) -> str:
        """Render the complete report page (also used by the tests)."""
        env = _environment()
        settings = settings or self._settings()
        counter = itertools.count(1)
        base: dict[str, Any] = {
            "v": view,
            "r": view.report,
            "href": view.href,
            "uid": lambda prefix="t": f"{prefix}{next(counter)}",
            "tool_version": self._tool_version(),
            **settings,
        }
        base["render_block"] = self._block_renderer(env, base)

        sections = []
        for sid, title in SECTIONS:
            condition = SECTION_CONDITIONS.get(sid)
            if condition is not None and not self._safe(lambda: condition(view), True):
                continue
            count = self._safe(lambda: _section_count(view, sid), None)
            try:
                body = env.get_template(f"partials/sections/{sid}.html.j2").render(base, sid=sid, title=title)
            except Exception as exc:
                self.log.warning("HTML report: section '%s' could not be rendered: %s", sid, exc)
                self.log.debug("section failure", exc_info=True)
                data = getattr(view.report, _SECTION_DATA.get(sid, ""), None)
                body = env.get_template("partials/section_error.html.j2").render(
                    base, sid=sid, title=title, error=f"{type(exc).__name__}: {exc}", data=data)
            sections.append({"id": sid, "title": title, "count": count, "html": Markup(body)})

        nonce = secrets.token_urlsafe(18)
        return env.get_template("report.html.j2").render(
            base, sections=sections, nonce=nonce, theme=theme,
            generated=common.stix_timestamp(None).replace("T", " ").replace("Z", " UTC"))

    def _block_renderer(self, env, base: dict[str, Any]) -> Callable[[dict], Any]:
        log = self.log

        def render_block(block: dict) -> Any:
            plain = dict(block)
            try:
                plain["data"] = common.to_plain(block.get("data"))
            except Exception:  # pragma: no cover - defensive
                plain["data"] = str(block.get("data"))
            if plain.get("kind") != "generic":
                try:
                    return Markup(env.get_template("partials/block.html.j2").render(base, b=plain))
                except Exception as exc:
                    log.warning("HTML report: block '%s' could not be rendered: %s", block.get("key"), exc)
                    log.debug("block failure", exc_info=True)
                    return Markup(env.get_template("partials/block_generic.html.j2").render(
                        base, b=plain, error=f"{type(exc).__name__}: {exc}"))
            return Markup(env.get_template("partials/block_generic.html.j2").render(base, b=plain, error=""))

        return render_block

    @staticmethod
    def _safe(func: Callable[[], Any], default: Any) -> Any:
        try:
            return func()
        except Exception:
            return default

    # ------------------------------------------------------------- batch
    def write_batch(self, contexts: list, out_dir: str) -> list[str]:
        if jinja2 is None or not contexts:
            return []
        env = _environment()
        batch_dir = Path(out_dir)
        samples = []
        verdicts: dict[str, int] = {}
        for ctx in contexts:
            try:
                samples.append(self._summary_row(ctx, batch_dir))
            except Exception as exc:  # one broken sample must not break the summary
                self.log.warning("summary.html: sample skipped: %s", exc)
                continue
            verdicts[samples[-1]["verdict"]] = verdicts.get(samples[-1]["verdict"], 0) + 1

        files = []
        for p in sorted(batch_dir.glob("combined*")):
            if p.is_file():
                files.append({"name": p.name, "href": common.href_between(p, batch_dir),
                              "size": common.human_size(p.stat().st_size), "label": "Combined rules"})
        config = contexts[0].config
        csv_enabled = bool(config.plugin_enabled("csv_iocs", True))
        for fname, label, wanted in (("iocs.csv", "Combined IOCs (CSV)", csv_enabled),
                                     ("iocs.stix.json", "Combined IOCs (STIX 2.1)",
                                      csv_enabled and bool(config.get("plugins.csv_iocs.stix", True)))):
            if (batch_dir / fname).exists() or wanted:
                files.append({"name": fname, "href": fname, "size": "", "label": label})

        nonce = secrets.token_urlsafe(18)
        html = env.get_template("summary.html.j2").render(
            samples=samples, verdicts=sorted(verdicts.items()), files=files, nonce=nonce,
            theme=self._theme(config), tool_version=self._tool_version(), batch_name=batch_dir.name,
            uid=lambda prefix="t", _c=itertools.count(1): f"{prefix}{next(_c)}",
            max_rows=self._settings()["max_rows"],
            generated=common.stix_timestamp(None).replace("T", " ").replace("Z", " UTC"))
        path = batch_dir / "summary.html"
        common.atomic_write_text(path, html)
        return [str(path)]

    @staticmethod
    def _summary_row(ctx, batch_dir: Path) -> dict[str, Any]:
        rep = ctx.report
        out = Path(ctx.output_dir)
        target = Path(ctx.shared.get("html_report") or (out / "report.html"))
        href = common.href_between(target, batch_dir) if target.exists() else None
        json_path = out / "report.json"
        findings = sorted(rep.findings, key=lambda f: -_to_int(f.severity))
        meta = rep.meta if isinstance(rep.meta, dict) else {}
        bundle = common.plain_bundle(rep)         # {} for a single file (or a damaged value): listed as one file
        files = bundle.get("files") if isinstance(bundle.get("files"), list) else []
        return {
            "name": str(bundle.get("name") or "") or rep.sample.name or common.to_plain(rep.sample.path),
            "bundle": {"files": bundle.get("file_count") or len(files), "entry": bundle.get("entry") or rep.sample.name}
            if bundle else None,
            "sha256": rep.sample.sha256,
            "file_type": rep.sample.file_type,
            "verdict": verdict_class(rep.verdict),
            "score": _to_int(rep.score),
            "findings": len(rep.findings),
            "top": [{"name": f.name or f.id, "severity": _to_int(f.severity), "sev": severity_class(f.severity)}
                    for f in findings[:3]],
            "iocs": sum(1 for i in rep.iocs if not i.whitelisted),
            "rules": len(rep.rules),
            "errors": len(rep.errors),
            "duration": common.duration_text(meta.get("duration_seconds")) if meta.get("duration_seconds") else "",
            "href": href,
            # per-sample reporters (json_report included) have all run before write_batch is called
            "json_href": common.href_between(json_path, batch_dir) if json_path.exists() else None,
            "folder": out.name,
        }


# --------------------------------------------------------------------------
# navigation counters
# --------------------------------------------------------------------------


def _section_count(view: ReportView, sid: str) -> Optional[int]:
    r = view.report
    if sid == "sample_files":
        bundle = view.bundle()
        return bundle["file_count"] if bundle else None
    if sid == "findings":
        return len(r.findings)
    if sid == "mitre":
        return len(view.mitre())
    if sid in ("processes", "commands", "registry", "iocs", "rules", "timeline", "artifacts", "errors"):
        return len(getattr(r, sid) or [])
    if sid == "files":
        return len(r.files)
    if sid == "network":
        return view.network()["total"]
    if sid in ("static", "dynamic"):
        data = getattr(r, sid)
        return len(data) if isinstance(data, dict) else 0
    if sid == "screenshots":
        return len(view.screenshots())
    if sid == "plugins":
        return len(r.plugin_status) if isinstance(r.plugin_status, dict) else 0
    return None
