"""Analysis orchestration.

:class:`AnalysisPipeline` runs every enabled plugin for each sample::

    static -> dynamic -> post (order < 500) -> signatures -> post (order >= 500)
           -> rules -> reports

Plugins never call each other directly; they communicate through the
:class:`~adapt.core.context.AnalysisContext` (``ctx.report`` and
``ctx.shared``). Failures are isolated: an exception in one plugin is
recorded in ``report.errors`` / ``report.plugin_status`` and the analysis
continues.

Multi-file samples
------------------
A folder, a :class:`~adapt.core.bundle.BundleSpec` or a ZIP archive is analysed as *one* sample: the files
are collected by :func:`adapt.core.bundle.collect`, ``report.sample`` describes the *entry* (the file that is
launched) and ``report.bundle`` lists every file. All files are staged together, so the entry finds the DLLs,
scripts and data files it expects next to it. The other files get a static pass of their own (setting
``bundle.member_static_plugins``); their IOCs, commands and findings are merged into the report, labelled with
the file they came from, and rule generators with ``per_file = True`` write rules for them as well.

How the entry is started (run, loaded as a DLL, opened by its handler, mounted...) is decided by
:func:`adapt.core.executor.build_launch_plan` from the file type.
"""

from __future__ import annotations

import dataclasses
import datetime as _dt
import json
import logging
import os
import shutil
import sys
import tempfile
import time
import traceback
from pathlib import Path
from typing import Any, Callable, Optional

from adapt import APP_NAME, REPORT_FORMAT_VERSION, __version__
from adapt.core import bundle as bundles
from adapt.core import diskimage, executor, paths
from adapt.core.bundle import BundleError, BundleSpec
from adapt.core.config import Config, as_bool
from adapt.core.context import AnalysisContext, AnalysisOptions
from adapt.core.environment import EnvironmentInfo, detect_environment, new_run_id
from adapt.core.events import (EV_BATCH_FINISHED, EV_PLUGIN_STATUS, EV_SAMPLE_FINISHED, EV_SAMPLE_STARTED,
                               CancelToken, EventBus)
from adapt.core.filetypes import identify
from adapt.core.logsetup import LOG_FORMAT
from adapt.core.models import AnalysisReport, BundleFile, PluginStatus, Sample, SampleBundle, now_iso
from adapt.core.plugin import (CATEGORY_DYNAMIC, CATEGORY_POST, CATEGORY_REPORT, CATEGORY_RULES,
                               CATEGORY_SIGNATURE, CATEGORY_STATIC, DynamicMonitor, Plugin, PluginSkipped,
                               PluginUnavailable)
from adapt.core.process_tracker import ProcessTracker
from adapt.core.registry import PluginManager
from adapt.core.tools import ToolLocator
from adapt.core.utils import hash_file, safe_filename

log = logging.getLogger("adapt.pipeline")

SIGNATURE_PHASE_ORDER = 500

#: bytes of the sample read for file type identification (``ctx.shared["file_head"]``)
HEAD_BYTES = 65536

#: static plugins run on the other files of a multi-file sample (setting ``bundle.member_static_plugins``)
DEFAULT_MEMBER_PLUGINS = ("hashes", "fileinfo", "pe", "strings", "script", "yara_scan")
#: ``ctx.shared`` entries a bundle file's context keeps after its static pass (the rest is freed)
_MEMBER_SHARED_KEEP = {"_whitelist", "bundle_member", "filetype"}
#: launch paths watched for adopted processes when a disk image is mounted
_MAX_IMAGE_WATCH_PATHS = 50

#: Programs ADAPT itself may start while a sample runs: Frida's helpers (``idund.exe`` since Frida 17.25), the
#: packet capture and the tools the monitors call when they start or stop.
ADAPT_HELPER_IMAGES = frozenset({"idund.exe", "dumpcap.exe", "tshark.exe", "pktmon.exe", "auditpol.exe",
                                 "wevtutil.exe", "schtasks.exe", "ipconfig.exe", "taskkill.exe"})


def is_adapt_helper(proc, own_pid: Optional[int] = None) -> bool:
    """True for a helper program that ADAPT started itself, not the sample or the rest of the system.

    The process must be a direct child of ADAPT *and* have a known helper image (or a ``frida-*`` name). A program
    that only matches one of the two, such as another tool's ``idund.exe`` or a process whose parent was spoofed
    as ADAPT, stays among the other processes started during the run.
    """
    name = str(getattr(proc, "name", "") or "").lower()
    parent = getattr(proc, "ppid", None)
    return bool(name) and parent == (os.getpid() if own_pid is None else own_pid) and \
        (name in ADAPT_HELPER_IMAGES or name.startswith("frida-"))


@dataclasses.dataclass
class _SampleInput:
    """An opened input of :meth:`AnalysisPipeline.analyze`: the file analysed as ``report.sample`` (the entry of a
    multi-file sample) and, for those, the collected bundle."""

    path: Path
    head: bytes
    ftype: Any
    hashes: dict
    size: int
    bundle: Optional[SampleBundle] = None
    warnings: list = dataclasses.field(default_factory=list)
    source: str = ""                   # what the user selected (file, folder or archive)


class AnalysisPipeline:
    def __init__(self, config: Config, plugins: Optional[PluginManager] = None, bus: Optional[EventBus] = None,
                 cancel: Optional[CancelToken] = None, environment: Optional[EnvironmentInfo] = None):
        self.config = config
        self.plugins = plugins or PluginManager(config)
        self.plugins.discover()
        self.bus = bus or EventBus()
        self.cancel = cancel or CancelToken()
        self.environment = environment or detect_environment()
        #: optional callback(ctx) -> bool asked before dynamic analysis on a physical host
        self.confirm_physical_host: Optional[Callable[[AnalysisContext], bool]] = None

    # ================================================================ batch
    def analyze_batch(self, sample_paths: list[str | BundleSpec], options: AnalysisOptions) -> list[AnalysisContext]:
        """Analyse several samples; each item is a file, a folder (one multi-file sample) or a BundleSpec."""
        output_root = Path(options.output_dir or self.config.get("general.output_dir") or paths.default_output_dir())
        output_root = Path(os.path.expandvars(str(output_root)))
        stamp = _dt.datetime.now().strftime("%Y%m%d_%H%M%S")
        batch_dir: Optional[Path] = None
        if len(sample_paths) > 1:
            batch_dir = output_root / f"{stamp}_batch_{len(sample_paths)}_samples"
            batch_dir.mkdir(parents=True, exist_ok=True)
        results: list[AnalysisContext] = []
        for index, sample_path in enumerate(sample_paths):
            if self.cancel.cancelled:
                log.warning("Batch cancelled - %d sample(s) not analysed", len(sample_paths) - index)
                break
            parent = batch_dir if batch_dir else output_root
            ctx = self.analyze(sample_path, options, index=index, count=len(sample_paths), parent_dir=parent,
                               stamp=None if batch_dir else stamp)
            if ctx is not None:
                results.append(ctx)
        if batch_dir and results:
            self._write_batch_outputs(results, batch_dir)
        self.bus.emit(EV_BATCH_FINISHED, output_dir=str(batch_dir or (results[0].output_dir if results else output_root)),
                      results=[_summary(c) for c in results], cancelled=self.cancel.cancelled)
        return results

    # =============================================================== sample
    def analyze(self, sample_path: str | BundleSpec, options: AnalysisOptions, index: int = 0, count: int = 1,
                parent_dir: Optional[Path] = None, stamp: Optional[str] = None) -> Optional[AnalysisContext]:
        """Analyse one sample: a file, a folder or a :class:`BundleSpec` (both analysed as one multi-file
        sample). A ZIP archive is unpacked and analysed as a multi-file sample (setting
        ``bundle.expand_archives``). Returns None when the input cannot be read."""
        cfg = self.config.copy()
        analysis_id = new_run_id()
        temp_dirs: list[str] = []
        try:
            inp = self._open_input(sample_path, options, cfg, analysis_id, temp_dirs)
            if inp is None:
                return None
            return self._analyze_input(inp, options, cfg, analysis_id, index, count, parent_dir, stamp)
        finally:
            for folder in reversed(temp_dirs):
                bundles.remove_tree(folder)

    def _open_input(self, sample: str | BundleSpec, options: AnalysisOptions, cfg: Config, analysis_id: str,
                    temp_dirs: list[str]) -> Optional[_SampleInput]:
        """Read, identify and hash the input; folders, bundle specs and ZIP archives become bundles."""
        spec: Optional[BundleSpec] = sample if isinstance(sample, BundleSpec) else None
        warnings: list[str] = []
        if spec is None:
            text = str(sample or "").strip()
            src = Path(text) if text else None
            if src is not None and src.is_dir():
                spec = BundleSpec(root=str(src), source="folder")
            elif src is None or not src.is_file():
                log.error("Sample not found: %s", sample)
                return None
            else:
                try:
                    with open(src, "rb") as fh:
                        head = fh.read(HEAD_BYTES)
                except OSError as exc:
                    log.error("Cannot read sample %s: %s", src, exc)
                    return None
                ftype = identify(src, head)
                if bundles.is_zip_archive(ftype.category, ftype.mime) and \
                        as_bool(cfg.get("bundle.expand_archives", True), True):
                    spec, warning = self._unpack_zip(src, cfg, analysis_id, temp_dirs)
                    if warning:
                        warnings.append(warning)
                if spec is None:
                    hashes = hash_file(src, ("md5", "sha1", "sha256"))
                    return _SampleInput(path=src, head=head, ftype=ftype, hashes=hashes, size=src.stat().st_size,
                                        warnings=warnings, source=str(src.resolve()))

        spec = dataclasses.replace(spec, root=os.path.abspath(spec.root), entry=spec.entry or options.entry or "")
        if spec.cleanup_root:
            temp_dirs.append(spec.root)
        source = str(spec.archive.get("path") or spec.root)
        try:
            bundle, found = bundles.collect(spec, bundles.CollectLimits.from_config(cfg),
                                            cancelled=lambda: self.cancel.cancelled)
        except BundleError as exc:
            log.error("Cannot analyse %s: %s", source, exc)
            return None
        warnings.extend(found)
        not_extracted = bundle.archive.pop("skipped", None) or []
        if not_extracted:
            bundle.skipped = list(not_extracted) + list(bundle.skipped)
            warnings.append(f"{len(not_extracted)} file(s) of the ZIP archive were not extracted - see the list of "
                            "skipped files")
        entry = bundle.entry_file
        path = Path(bundle.root).joinpath(*bundle.entry.split("/"))
        try:
            with open(path, "rb") as fh:
                head = fh.read(HEAD_BYTES)
        except OSError as exc:
            log.error("Cannot read the entry file %s of %s: %s", bundle.entry, source, exc)
            return None
        ftype = identify(path, head)
        if entry is not None:
            hashes, size = {"md5": entry.md5, "sha1": entry.sha1, "sha256": entry.sha256}, entry.size
        else:  # pragma: no cover - collect() always marks an entry
            hashes, size = hash_file(path, ("md5", "sha1", "sha256")), path.stat().st_size
        return _SampleInput(path=path, head=head, ftype=ftype, hashes=hashes, size=size, bundle=bundle,
                            warnings=warnings, source=source)

    def _unpack_zip(self, src: Path, cfg: Config, analysis_id: str,
                    temp_dirs: list[str]) -> tuple[Optional[BundleSpec], str]:
        """Extract a ZIP archive into the staging folder: ``(spec, "")``, or ``(None, warning)`` when it fails."""
        dest = _staging_root(cfg) / f"{analysis_id}_src"
        temp_dirs.append(str(dest))
        raw = cfg.get("bundle.archive_passwords", None)
        if isinstance(raw, str):
            passwords = [p.strip() for p in raw.split(",") if p.strip()]
        else:
            passwords = [str(p) for p in (raw or []) if str(p)]
        try:
            result = bundles.extract_zip(src, dest, passwords, bundles.CollectLimits.from_config(cfg),
                                         cancelled=lambda: self.cancel.cancelled)
        except (BundleError, OSError) as exc:
            bundles.remove_tree(dest)
            return None, f"The ZIP archive could not be unpacked ({exc}) - it was analysed as a single file"
        hashes = hash_file(src, ("md5", "sha1", "sha256"))
        archive = {"name": src.name, "path": str(src.resolve()), "size": src.stat().st_size,
                   "md5": hashes.get("md5", ""), "sha1": hashes.get("sha1", ""), "sha256": hashes.get("sha256", ""),
                   "password_used": result.get("password_used") or "", "files": result.get("files", 0),
                   "skipped": list(result.get("skipped") or [])}
        return BundleSpec(root=result["root"], name=src.stem, source="archive", archive=archive), ""

    def _analyze_input(self, inp: _SampleInput, options: AnalysisOptions, cfg: Config, analysis_id: str,
                       index: int, count: int, parent_dir: Optional[Path],
                       stamp: Optional[str]) -> AnalysisContext:
        src, ftype, hashes, bundle = inp.path, inp.ftype, inp.hashes, inp.bundle
        sample = Sample(path=str(src) if bundle is not None else str(src.resolve()), name=src.name, size=inp.size,
                        md5=hashes.get("md5", ""), sha1=hashes.get("sha1", ""), sha256=hashes.get("sha256", ""),
                        file_type=ftype.description, category=ftype.category, extension=src.suffix.lower(),
                        mime=ftype.mime)
        label = (bundle.name if bundle is not None else "") or sample.name
        digest = (str(bundle.archive.get("sha256") or bundle.sha256) if bundle is not None else "") or sample.sha256
        parent = parent_dir or Path(options.output_dir or cfg.get("general.output_dir") or paths.default_output_dir())
        parent = Path(os.path.expandvars(str(parent)))
        folder = f"{safe_filename(label, 60)}_{digest[:8]}"
        if stamp:
            folder = f"{stamp}_{folder}"
        out_dir = parent / folder
        if out_dir.exists():
            out_dir = parent / f"{folder}_{new_run_id()[:4]}"

        report = AnalysisReport(sample=sample, report_version=REPORT_FORMAT_VERSION)
        report.meta = {
            "tool": APP_NAME,
            "tool_version": __version__,
            "analysis_id": analysis_id,
            "started": now_iso(),
            "input": inp.source,
            "host": self.environment.to_dict(),
            "options": options.to_dict(),
            "file_type": {"extension_mismatch": ftype.extension_mismatch, "is_64bit": ftype.is_64bit,
                          "is_dotnet": ftype.is_dotnet, "subsystem": ftype.subsystem},
        }
        if bundle is not None:
            report.bundle = bundle
            report.meta["bundle"] = {"name": bundle.name, "file_count": bundle.file_count, "entry": bundle.entry,
                                     "source": bundle.source}
        for warning in inp.warnings:
            report.add_warning(warning)
        tools = ToolLocator(cfg)
        ctx = AnalysisContext(report=report, config=cfg, options=options, output_dir=out_dir,
                              environment=self.environment, tools=tools, bus=self.bus, cancel=self.cancel,
                              sample_index=index, sample_count=count)
        ctx.shared["file_head"] = inp.head
        ctx.shared["filetype"] = ftype
        ctx.shared["input"] = inp.source
        report.meta["tools"] = {name: path for name, path in tools.detect_all().items()}
        if tools.invalid:
            report.meta["tools_invalid"] = dict(tools.invalid)
            for name, value in tools.invalid.items():
                report.add_warning(f"Setting tools.{name} = {value} is not valid - auto-detection was used instead")

        file_handler = logging.FileHandler(ctx.artifact_path("logs", "adapt.log"), encoding="utf-8")
        file_handler.setLevel(logging.DEBUG)
        file_handler.setFormatter(logging.Formatter(LOG_FORMAT))
        root_logger = logging.getLogger("adapt")
        root_logger.addHandler(file_handler)
        for handler in root_logger.handlers:
            if hasattr(handler, "sample"):
                handler.sample = label  # type: ignore[attr-defined]

        info = {"source": inp.source, "bundle": bundle.name if bundle is not None else "",
                "file_count": bundle.file_count if bundle is not None else 1,
                "entry": bundle.entry if bundle is not None else ""}
        self.bus.emit(EV_SAMPLE_STARTED, sample_index=index, sample_count=count, path=sample.path, name=sample.name,
                      output_dir=str(out_dir), **info)
        if bundle is not None:
            log.info("=== Analysing %s (%d file(s), entry %s: %s, %s) ===", label, bundle.file_count, bundle.entry,
                     sample.file_type, sample.sha256)
        else:
            log.info("=== Analysing %s (%s, %s) ===", sample.name, sample.file_type, sample.sha256)
        for warning in inp.warnings:
            log.warning("%s", warning)
        try:
            if options.static:
                ctx.progress(1, "static", "Static analysis")
                multi = bundle is not None and bundle.file_count > 1
                self._run_simple_phase(ctx, CATEGORY_STATIC, "run", 1, 26 if multi else 30)
                if bundle is not None and bundle.entry_file is not None:
                    bundle.entry_file.analysed = True
                if multi and not self.cancel.cancelled:
                    self._run_member_pass(ctx, 26, 30)
            else:
                log.info("Static analysis disabled for this run")
            if options.dynamic and not self.cancel.cancelled:
                try:
                    self._run_dynamic(ctx)
                except Exception as exc:
                    # a failed dynamic phase must not cost the static results: what was collected is still
                    # correlated and the rules and reports are written
                    log.exception("Dynamic analysis failed for %s", label)
                    self._dynamic_failed(ctx, exc)
            ctx.progress(76, "post", "Correlating results")
            self._run_post_and_signatures(ctx)
            ctx.progress(86, "rules", "Generating detection rules")
            self._run_rules(ctx)
            ctx.progress(93, "report", "Writing reports")
            report.meta["finished"] = now_iso()
            report.meta["duration_seconds"] = round(time.time() - ctx.started, 2)
            self._run_reports(ctx)
        except Exception as exc:  # pragma: no cover - last line of defence
            log.exception("Analysis pipeline failed for %s", label)
            report.add_error("pipeline", str(exc), traceback.format_exc())
        finally:
            self._release_tracker(ctx)
            ctx.shared.pop("bundle_members", None)
            ctx.shared.pop("bundle_member_findings", None)
            report.meta.setdefault("finished", now_iso())
            report.meta.setdefault("duration_seconds", round(time.time() - ctx.started, 2))
            root_logger.removeHandler(file_handler)
            file_handler.close()
        ctx.progress(100, "done", "Finished")
        log.info("=== %s finished: verdict=%s score=%s -> %s ===", label, report.verdict, report.score, out_dir)
        self.bus.emit(EV_SAMPLE_FINISHED, sample_index=index, sample_count=count, path=sample.path, name=sample.name,
                      output_dir=str(out_dir), verdict=report.verdict, score=report.score, report=report,
                      html_report=ctx.shared.get("html_report", ""), cancelled=self.cancel.cancelled, **info)
        return ctx

    # ======================================================= plugin calling
    def _status(self, ctx: AnalysisContext, plugin: Plugin) -> PluginStatus:
        st = ctx.report.plugin_status.get(plugin.name)
        if st is None:
            st = PluginStatus(name=plugin.name, category=plugin.category)
            ctx.report.plugin_status[plugin.name] = st
        return st

    def _set_status(self, ctx: AnalysisContext, plugin: Plugin, status: str, message: str = "") -> None:
        st = self._status(ctx, plugin)
        # never downgrade an error to ok
        if st.status == "error" and status == "ok":
            return
        st.status = status
        if message:
            st.message = message
        self.bus.emit(EV_PLUGIN_STATUS, sample_index=ctx.sample_index, plugin=plugin.name, category=plugin.category,
                      status=status, message=message)

    def _prepare(self, ctx: AnalysisContext, plugin: Plugin) -> bool:
        """Admin/availability/applicability checks. Returns True if the plugin should run."""
        try:
            if not plugin.applies_to(ctx):
                self._set_status(ctx, plugin, "skipped", "not applicable to this sample")
                return False
        except Exception as exc:
            self._set_status(ctx, plugin, "error", f"applies_to failed: {exc}")
            return False
        if plugin.requires_admin and not ctx.is_admin:
            self._set_status(ctx, plugin, "unavailable", "requires administrator privileges")
            log.info("Skipping %s: requires administrator privileges", plugin.name)
            return False
        try:
            ok, reason = plugin.check_available(ctx)
        except Exception as exc:
            ok, reason = False, f"availability check failed: {exc}"
        if not ok:
            self._set_status(ctx, plugin, "unavailable", reason)
            log.info("Skipping %s: %s", plugin.name, reason)
            return False
        return True

    def _invoke(self, ctx: AnalysisContext, plugin: Plugin, func: Callable, *args, stage: str = "") -> bool:
        st = self._status(ctx, plugin)
        t0 = time.time()
        try:
            func(*args)
            ok = True
            if st.status in ("pending", "running"):
                self._set_status(ctx, plugin, "running")
        except PluginUnavailable as exc:
            self._set_status(ctx, plugin, "unavailable", str(exc))
            log.info("%s unavailable: %s", plugin.name, exc)
            ok = False
        except PluginSkipped as exc:
            self._set_status(ctx, plugin, "skipped", str(exc) or "skipped")
            log.info("%s skipped: %s", plugin.name, exc)
            ok = False
        except Exception as exc:
            details = traceback.format_exc()
            label = f"{plugin.name}.{stage or getattr(func, '__name__', 'run')}"
            log.error("Plugin %s failed: %s", label, exc)
            log.debug(details)
            ctx.report.add_error(plugin.name, f"{stage or getattr(func, '__name__', 'run')}: {exc}", details)
            self._set_status(ctx, plugin, "error", str(exc))
            ok = False
        st.duration = round(st.duration + (time.time() - t0), 3)
        return ok

    def _finish(self, ctx: AnalysisContext, plugin: Plugin) -> None:
        st = self._status(ctx, plugin)
        if st.status in ("pending", "running"):
            self._set_status(ctx, plugin, "cancelled" if self.cancel.cancelled else "ok")

    def _run_simple_phase(self, ctx: AnalysisContext, category: str, method: str, pct_from: float, pct_to: float,
                          plugins: Optional[list[Plugin]] = None) -> None:
        plugins = plugins if plugins is not None else self.plugins.instances(category, ctx.config)
        total = max(1, len(plugins))
        for i, plugin in enumerate(plugins):
            if self.cancel.cancelled:
                self._set_status(ctx, plugin, "cancelled", "analysis cancelled")
                continue
            ctx.progress(pct_from + (pct_to - pct_from) * i / total, category, plugin.title or plugin.name)
            if not self._prepare(ctx, plugin):
                continue
            log.info("[%s] %s", category, plugin.title or plugin.name)
            self._invoke(ctx, plugin, getattr(plugin, method), ctx, stage=method)
            self._finish(ctx, plugin)

    # ================================================== multi-file samples
    def _run_member_pass(self, ctx: AnalysisContext, pct_from: float, pct_to: float) -> None:
        """Static pass over the other files of a multi-file sample (DLLs, scripts, payloads next to the entry).

        Each file is analysed in a context of its own; its IOCs, commands, artifacts and errors are merged into
        the report right away (labelled with the file), its findings after the signatures ran on the entry (see
        :meth:`_merge_member_findings`). The contexts are kept until the rules are generated (``per_file``).
        """
        bundle = ctx.report.bundle
        if bundle is None:
            return
        cfg = ctx.config
        members = sorted((f for f in bundle.files if not f.is_entry), key=_member_priority)
        limit = _as_int(cfg.get("bundle.max_static_members", 25), 25)
        if len(members) > limit:
            ctx.report.add_warning(f"{len(members) - limit} file(s) of the multi-file sample got no static analysis "
                                   f"of their own (setting bundle.max_static_members = {limit})")
            members = members[:limit]
        wanted = _member_plugin_names(cfg)
        signatures = self.plugins.instances(CATEGORY_SIGNATURE, cfg) \
            if as_bool(cfg.get("bundle.member_signatures", True), True) else []
        held = ctx.shared.setdefault("bundle_member_findings", [])
        summary: dict[str, dict] = {}
        done: list[tuple[str, AnalysisContext]] = []
        plugin_names: list[str] = []
        total = max(1, len(members))
        for i, member in enumerate(members):
            if self.cancel.cancelled:
                break
            ctx.progress(pct_from + (pct_to - pct_from) * i / total, "static", f"Bundle file {member.path}")
            mctx = self._member_context(ctx, member)
            if mctx is None:
                continue
            log.info("[static] bundle file %s (%s)", member.path, mctx.sample.file_type)
            for plugin in self.plugins.instances(CATEGORY_STATIC, cfg):
                if self.cancel.cancelled:
                    break
                if wanted is not None and plugin.name.lower() not in wanted:
                    continue
                if plugin.name not in plugin_names:
                    plugin_names.append(plugin.name)
                self._run_member_plugin(mctx, plugin, plugin.run)
            for sig in signatures:
                if self.cancel.cancelled:
                    break
                self._run_member_plugin(mctx, sig, lambda c, s=sig: _evaluate_signature(s, c), stage="evaluate")
            member.analysed = True
            self._merge_member(ctx, mctx, member)
            held.extend((member.path, finding) for finding in mctx.report.findings)
            summary[member.path] = _member_summary(mctx)
            done.append((member.path, mctx))
        ctx.report.static["bundle"] = {
            "files": bundle.file_count,
            "analysed": sum(1 for f in bundle.files if f.analysed),
            "plugins": plugin_names,
            "signatures": bool(signatures),
            "members": summary,
        }
        if done:
            target = ctx.artifact_path("bundle_members.json")
            try:
                target.write_text(json.dumps({rel: m.report.static for rel, m in done}, indent=1, ensure_ascii=False,
                                             default=str), encoding="utf-8", errors="replace")
                ctx.add_artifact("other", target, "Static analysis of each file of the multi-file sample")
            except (OSError, TypeError, ValueError) as exc:
                log.warning("Could not write %s: %s", target, exc)
        _remove_empty_dirs(ctx.artifacts_dir / "members")
        for _rel, mctx in done:                # free parsed PE objects, file contents, string lists...
            for key in [k for k in mctx.shared if k not in _MEMBER_SHARED_KEEP]:
                mctx.shared.pop(key, None)
        ctx.shared["bundle_members"] = done

    def _member_context(self, ctx: AnalysisContext, member: BundleFile) -> Optional[AnalysisContext]:
        """A context in which the static plugins analyse one file of the bundle (``None`` when unreadable)."""
        bundle = ctx.report.bundle
        assert bundle is not None
        path = Path(bundle.root).joinpath(*member.path.split("/"))
        try:
            with open(path, "rb") as fh:
                head = fh.read(HEAD_BYTES)
        except OSError as exc:
            reason = exc.strerror or str(exc)
            member.note = "; ".join(n for n in (member.note, f"could not be read ({reason})") if n)
            ctx.report.add_warning(f"Bundle file {member.path} could not be read for static analysis ({reason})")
            return None
        ftype = identify(path, head)
        sample = Sample(path=str(path), name=path.name, size=member.size, md5=member.md5, sha1=member.sha1,
                        sha256=member.sha256, file_type=ftype.description, category=ftype.category,
                        extension=path.suffix.lower(), mime=ftype.mime)
        report = AnalysisReport(sample=sample, report_version=REPORT_FORMAT_VERSION)
        report.meta = {
            "tool": APP_NAME,
            "tool_version": __version__,
            "analysis_id": ctx.report.meta.get("analysis_id", ""),
            "host": ctx.report.meta.get("host", {}),
            "options": ctx.report.meta.get("options", {}),
            "bundle_member": member.path,
            "file_type": {"extension_mismatch": ftype.extension_mismatch, "is_64bit": ftype.is_64bit,
                          "is_dotnet": ftype.is_dotnet, "subsystem": ftype.subsystem},
        }
        sha8 = (member.sha256 or "")[:8] or "unhashed"
        mctx = AnalysisContext(report=report, config=ctx.config, options=ctx.options, output_dir=ctx.output_dir,
                               environment=ctx.environment, tools=ctx.tools, bus=EventBus(), cancel=ctx.cancel,
                               sample_index=ctx.sample_index, sample_count=ctx.sample_count,
                               artifacts_dir=ctx.artifacts_dir / "members" / f"{safe_filename(member.path, 70)}_{sha8}")
        mctx.shared.update({"file_head": head, "filetype": ftype, "bundle_member": member.path,
                            "_whitelist": ctx.whitelist})
        return mctx

    @staticmethod
    def _run_member_plugin(mctx: AnalysisContext, plugin: Plugin, func: Callable[[AnalysisContext], Any],
                           stage: str = "run") -> str:
        """Run one plugin on a bundle file (no events: the GUI's plugin table shows the entry's run)."""
        st = PluginStatus(name=plugin.name, category=plugin.category)
        mctx.report.plugin_status[plugin.name] = st
        t0 = time.time()
        try:
            if not plugin.applies_to(mctx):
                st.status, st.message = "skipped", "not applicable to this file"
            elif plugin.requires_admin and not mctx.is_admin:
                st.status, st.message = "unavailable", "requires administrator privileges"
            else:
                ok, reason = plugin.check_available(mctx)
                if not ok:
                    st.status, st.message = "unavailable", reason
                else:
                    func(mctx)
                    st.status = "cancelled" if mctx.cancelled else "ok"
        except PluginUnavailable as exc:
            st.status, st.message = "unavailable", str(exc)
        except PluginSkipped as exc:
            st.status, st.message = "skipped", str(exc) or "skipped"
        except Exception as exc:
            details = traceback.format_exc()
            st.status, st.message = "error", str(exc)
            log.warning("Plugin %s failed on bundle file %s: %s", plugin.name,
                        mctx.report.meta.get("bundle_member", ""), exc)
            log.debug(details)
            mctx.report.add_error(plugin.name, f"{stage}: {exc}", details)
        st.duration = round(time.time() - t0, 3)
        return st.status

    @staticmethod
    def _merge_member(ctx: AnalysisContext, mctx: AnalysisContext, member: BundleFile) -> None:
        """Copy what the static pass found in one bundle file into the main report, labelled with the file."""
        report, rel = ctx.report, member.path
        for ioc in mctx.report.iocs:
            context = f"bundle file {rel}" + (f": {ioc.context}" if ioc.context else "")
            sources = list(ioc.sources) or [""]
            merged = report.add_ioc(ioc.type, ioc.value, sources[0], context, ioc.confidence, ioc.whitelisted)
            if merged is not None:
                for extra in sources[1:]:
                    if extra and extra not in merged.sources:
                        merged.sources.append(extra)
        tag = f"bundle:{rel}"
        for cmd in mctx.report.commands:
            report.add_command(dataclasses.replace(cmd, tags=list(cmd.tags) + ([tag] if tag not in cmd.tags else [])))
        for art in mctx.report.artifacts:
            report.add_artifact(dataclasses.replace(art, description=f"{rel}: {art.description}" if art.description
                                                    else rel))
        for err in mctx.report.errors:
            report.add_error(f"{err.get('plugin', '')}@{rel}", err.get("message", ""), err.get("details", ""))
        for warning in mctx.report.warnings:
            report.add_warning(f"{rel}: {warning}")

    @staticmethod
    def _merge_member_findings(ctx: AnalysisContext) -> None:
        """Add the findings of the bundle files to the report.

        A finding keeps its id, so the same behaviour seen in the entry and in a DLL next to it is one finding
        (scored once) whose evidence names every file: ``[sub/loader.dll] ...``.
        """
        held = ctx.shared.pop("bundle_member_findings", None) or []
        for rel, finding in held:
            existing = next((f for f in ctx.report.findings if f.id == finding.id), None)
            known = set(existing.evidence) if existing is not None else set()
            evidence = [line if line in known else f"[{rel}] {line}" for line in finding.evidence if line]
            ctx.report.add_finding(dataclasses.replace(finding, evidence=evidence or [f"found in bundle file {rel}"],
                                                       mitre=list(finding.mitre)))

    # ============================================================== dynamic
    def _dynamic_unsupported_reason(self, ctx: AnalysisContext) -> str:
        """Why the sample cannot be executed at all (platform / file type), empty when it can."""
        if sys.platform != "win32":
            return "dynamic analysis is only supported on Windows"
        sample = ctx.sample
        reason = executor.unsupported_reason(sample.category, sample.mime, ctx.options.execution_method or "auto")
        bundle = ctx.report.bundle
        if reason and bundle is not None and bundle.file_count > 1 and \
                sample.category not in bundles.ENTRY_BASE_SCORES:
            if any(f.category in bundles.ENTRY_BASE_SCORES for f in bundle.files):
                # the user chose this entry although another file of the bundle could be launched
                return (f"the entry file {bundle.entry} cannot be launched ({reason}) - choose another entry file "
                        "or an execution method")
            return (f"no file of the multi-file sample can be launched ({bundle.entry}: {reason}) - choose the "
                    "entry file and an execution method")
        return reason

    def _physical_host_reason(self, ctx: AnalysisContext) -> str:
        """Why the sample may not be executed on *this* machine (physical host, not confirmed), empty when allowed."""
        if self.environment.is_vm or ctx.options.allow_physical_host or \
                ctx.config.get("dynamic.allow_physical_host", False):
            return ""
        if self.confirm_physical_host is not None:
            try:
                if self.confirm_physical_host(ctx):
                    ctx.options.allow_physical_host = True
                    return ""
            except Exception:
                pass
        return ("ADAPT is running on a physical host. Dynamic analysis executes the sample and could infect "
                "this machine. Run ADAPT inside an isolated VM, or explicitly allow physical-host execution.")

    def _dynamic_blocked_reason(self, ctx: AnalysisContext) -> str:
        """Why the sample may not be executed locally (kept for plugins / tests that call it)."""
        return self._dynamic_unsupported_reason(ctx) or self._physical_host_reason(ctx)

    @staticmethod
    def _skip_dynamic(ctx: AnalysisContext, reason: str) -> None:
        log.warning("Dynamic analysis skipped: %s", reason)
        ctx.report.add_warning(f"Dynamic analysis skipped: {reason}")
        ctx.report.dynamic["execution"] = {"skipped": True, "reason": reason}

    def _dynamic_failed(self, ctx: AnalysisContext, exc: Exception) -> None:
        """Record an unexpected error of the dynamic phase (called from the ``except`` block).

        The analysis goes on with the results collected so far. The report says whether the sample had been
        started, and monitors left "pending" / "running" are marked as failed.
        """
        report = ctx.report
        report.add_error("dynamic", f"dynamic analysis failed: {exc}", traceback.format_exc())
        if not isinstance(report.dynamic.get("execution"), dict):
            ex = ctx.execution
            if ex.launch_time:      # the sample was started before the error
                ex.error = ex.error or str(exc)
                ex.exit_reason = ex.exit_reason or "error"
                report.dynamic["execution"] = ex.to_dict()
            else:
                reason = f"the dynamic phase failed before the sample was started ({exc})"
                report.add_warning(f"Dynamic analysis skipped: {reason}")
                report.dynamic["execution"] = {"skipped": True, "reason": reason}
        for st in list(report.plugin_status.values()):
            if st.category == CATEGORY_DYNAMIC and st.status in ("pending", "running"):
                st.status, st.message = "error", "stopped: the dynamic phase failed"
                self.bus.emit(EV_PLUGIN_STATUS, sample_index=ctx.sample_index, plugin=st.name, category=st.category,
                              status=st.status, message=st.message)

    def _stage_sample(self, ctx: AnalysisContext) -> str:
        """Copy the sample (every file of a multi-file sample) into this run's staging folder.

        Returns the staged file to launch. The name gets the extension Windows needs for the launch method (see
        :func:`adapt.core.executor.staged_name`); the entry of a bundle keeps its name - other files may refer to
        it - and a renamed *copy* is launched instead. Raises OSError when a file cannot be copied.
        """
        staging = _staging_root(ctx.config) / str(ctx.report.meta.get("analysis_id") or new_run_id())
        staging.mkdir(parents=True, exist_ok=True)
        ex = ctx.execution
        ex.staging_dir = str(staging)
        ctx.shared["staging_dir"] = str(staging)
        sample = ctx.sample
        wanted = executor.staged_name(sample.name, sample.category, ctx.options.execution_method, sample.path)
        bundle = ctx.report.bundle
        if bundle is None:
            staged = staging / wanted
            shutil.copy2(sample.path, staged)
            if wanted != sample.name:
                ex.notes.append(f"staged as {wanted} so that Windows can launch it (original name {sample.name})")
        else:
            staged = bundles.stage_bundle(bundle, staging / safe_filename(bundle.name or "sample", 60))
            ex.entry = bundle.entry
            if wanted != staged.name:
                alias = staged.with_name(wanted)
                if not alias.exists():
                    shutil.copy2(staged, alias)
                    ex.notes.append(f"the entry file {bundle.entry} was launched through a copy named {wanted} so that "
                                    "Windows can start it")
                    staged = alias
                else:
                    ex.notes.append(f"the entry file {bundle.entry} could not get the name {wanted} Windows expects "
                                    "(a file of the bundle already has it) - it was launched under its own name")
        if not staged.is_file():
            raise OSError(f"{staged.name} disappeared from the staging folder")
        sample.staged_path = str(staged)
        return str(staged)

    def _run_dynamic(self, ctx: AnalysisContext) -> None:
        """Dynamic phase: in a disposable VM when configured/available, otherwise on this machine (VM or
        confirmed physical host). A failed VM run never falls back to executing the sample on the host."""
        reason = self._dynamic_unsupported_reason(ctx)
        if reason:
            self._skip_dynamic(ctx, reason)
            return
        from adapt.core import vm

        decision = vm.decide(ctx.config, ctx.options, self.environment)
        ctx.shared["vm_decision"] = decision
        if decision.use:
            self._run_dynamic_vm(ctx, decision)
            return
        if decision.mode == "always":
            what = f"{decision.title} cannot be used" if decision.provider is not None else "none can be used"
            message = (f"a disposable VM is required (VM mode 'always' / --vm) but {what}: "
                       f"{decision.reason}" + (f". {decision.hint}" if decision.hint else ""))
            ctx.report.add_error("vm", message)
            ctx.report.dynamic["vm"] = {"provider": decision.provider.name if decision.provider else "",
                                        "title": decision.title, "mode": decision.mode, "state": "unavailable",
                                        "ok": False, "message": decision.reason, "hint": decision.hint,
                                        "imported": None}
            self._skip_dynamic(ctx, message)
            return
        reason = self._physical_host_reason(ctx)
        if reason:
            if decision.provider is not None and decision.reason:
                reason += f" A disposable {decision.title} could not be used: {decision.reason}."
                if decision.hint:
                    reason += f" {decision.hint}"
            self._skip_dynamic(ctx, reason)
            return
        self._run_dynamic_local(ctx)

    def run_dynamic_phase(self, ctx: AnalysisContext) -> None:
        """Only the dynamic phase, on this machine (used by the guest agent inside a disposable VM)."""
        try:
            reason = self._dynamic_unsupported_reason(ctx) or self._physical_host_reason(ctx)
            if reason:
                self._skip_dynamic(ctx, reason)
                return
            self._run_dynamic_local(ctx)
        finally:
            self._release_tracker(ctx)

    def _run_dynamic_vm(self, ctx: AnalysisContext, decision) -> None:
        """Run the dynamic monitors inside a fresh disposable VM and import what they recorded."""
        from adapt.core.vm import VMError
        from adapt.core.vm.runner import VMRunner

        title = decision.title
        dyn_plugins = {p.name: p for p in self.plugins.instances(CATEGORY_DYNAMIC, ctx.config)}

        def plugin_status(name: str, status: str, message: str) -> None:
            plugin = dyn_plugins.get(name)
            if plugin is not None:
                self._set_status(ctx, plugin, status, message)

        for plugin in dyn_plugins.values():
            self._set_status(ctx, plugin, "pending", f"runs in {title}")
        runner = VMRunner(ctx, decision.provider, mode=decision.mode, plugin_status=plugin_status,
                          known_dynamic=set(dyn_plugins))
        info = None
        failure = "no result"
        try:
            info = runner.run()
        except VMError as exc:
            log.error("%s: %s", title, exc)
            ctx.report.add_error("vm", str(exc))
            failure = str(exc)
        except Exception as exc:
            log.exception("The disposable VM run failed")
            ctx.report.add_error("vm", f"{title} failed: {exc}", traceback.format_exc())
            failure = f"{type(exc).__name__}: {exc}"
        if info is None:
            info = runner.base_info()
            info.update({"state": "failed", "ok": False, "message": failure, "imported": None})
        ctx.report.dynamic["vm"] = info
        if info.get("imported") is None:
            reason = f"the dynamic phase in {title} produced no results ({info.get('state')}: {info.get('message')})"
            log.warning("Dynamic analysis skipped: %s", reason)
            ctx.report.add_warning(f"Dynamic analysis failed: {reason}. The sample was NOT executed on this computer.")
            ctx.report.dynamic.setdefault("execution", {"skipped": True, "reason": reason})
        elif not info.get("ok"):
            ctx.report.add_warning(f"{title}: the run ended early ({info.get('state')}: {info.get('message')}) - "
                                   "results may be incomplete")
        for name, plugin in dyn_plugins.items():
            st = ctx.report.plugin_status.get(name)
            if st is None or st.status in ("pending", "running"):
                if self.cancel.cancelled:
                    self._set_status(ctx, plugin, "cancelled", "analysis cancelled")
                else:
                    self._set_status(ctx, plugin, "skipped", f"did not run in {title}")

    def _run_dynamic_local(self, ctx: AnalysisContext) -> None:
        """Stage the sample, choose how to start it from its file type and execute it under all dynamic monitors."""
        try:
            ctx.progress(31, "dynamic", "Preparing dynamic analysis")
            try:
                staged = self._stage_sample(ctx)
            except OSError as exc:
                self._skip_dynamic(ctx, f"the sample could not be copied to the staging folder ({exc}) - an "
                                        "antivirus program may have removed or blocked it")
                return
            plan = self._plan_launch(ctx, staged)
            ex = ctx.execution
            ex.method, ex.argv, ex.cwd, ex.staged_path = plan.method, plan.argv, plan.cwd, staged
            ex.command_line = plan.command_line
            ex.method_reason = plan.reason
            for note in plan.warnings:
                if note not in ex.notes:
                    ex.notes.append(note)
            ctx.shared["launch_plan"] = plan  # launcher plugins may consult new_console / method / shell target
            if plan.unavailable:
                self._skip_dynamic(ctx, plan.unavailable)
                ctx.report.dynamic["execution"].update({"method": plan.method, "method_reason": plan.reason,
                                                         "notes": list(ex.notes), "entry": ex.entry,
                                                         "container": ex.container})
                return
            self._execute(ctx, plan, staged)
        finally:
            self._release_tracker(ctx)
            self._cleanup_staging(ctx)

    def _plan_launch(self, ctx: AnalysisContext, staged: str) -> executor.LaunchPlan:
        """How to start the staged sample (see :func:`adapt.core.executor.build_launch_plan`)."""
        opts = ctx.options
        sample = ctx.sample
        file_type = ctx.report.meta.get("file_type") or {}
        is_pe = sample.category in executor.PE_CATEGORIES
        plan = executor.build_launch_plan(staged, sample.category, opts.execution_method, opts.arguments,
                                          opts.dll_export, ctx.shared.get("pe_exports") or None,
                                          file_type.get("subsystem", "") or "",
                                          is_64bit=file_type.get("is_64bit") if is_pe else None,
                                          is_dotnet=file_type.get("is_dotnet") if is_pe else None)
        if plan.method == "mount":
            plan = self._plan_container(ctx, staged, plan)
        return plan

    def _plan_container(self, ctx: AnalysisContext, staged: str, outer: executor.LaunchPlan) -> executor.LaunchPlan:
        """Mount a disk image like a double-click does and plan the launch of the entry file on the new drive."""
        ex = ctx.execution
        opts = ctx.options
        image_name = Path(staged).name
        try:
            drive, image = diskimage.mount(staged)
        except diskimage.DiskImageError as exc:
            outer.unavailable = (f"the disk image could not be mounted ({exc}) - extract its files and analyse the "
                                 "folder as one sample")
            return outer
        ctx.shared["mounted_image"] = image
        ex.container = drive
        log.info("Mounted %s as %s", image_name, drive)
        try:
            inner_bundle, warnings = bundles.collect(
                BundleSpec(root=drive, entry=opts.entry if ctx.report.bundle is None else "",
                           name=Path(staged).stem, source="image"),
                bundles.CollectLimits.from_config(ctx.config), cancelled=lambda: self.cancel.cancelled)
        except BundleError as exc:
            outer.unavailable = f"the disk image {image_name} holds no usable file ({exc})"
            return outer
        for warning in warnings:
            ctx.report.add_warning(f"{image_name}: {warning}")
        ctx.report.dynamic["disk_image"] = {
            "drive": drive, "image": image, "entry": inner_bundle.entry, "entry_reason": inner_bundle.entry_reason,
            "files": [{"path": f.path, "size": f.size, "sha256": f.sha256, "file_type": f.file_type,
                       "category": f.category, "hidden": f.hidden} for f in inner_bundle.files],
            "skipped": list(inner_bundle.skipped),
        }
        entry = inner_bundle.entry_file
        if entry is None or entry.category not in bundles.ENTRY_BASE_SCORES:
            outer.unavailable = f"the disk image {image_name} contains no file that can be launched"
            return outer
        if entry.category in executor.CONTAINER_CATEGORIES:
            outer.unavailable = (f"the disk image {image_name} only holds another disk image ({entry.path}) - "
                                 "nested images are not mounted")
            return outer
        ctx.shared["watch_paths"] = [str(Path(drive).joinpath(*f.path.split("/"))) for f in inner_bundle.files
                                     if f.category in bundles.ENTRY_BASE_SCORES or
                                     f.category in executor.PE_CATEGORIES][:_MAX_IMAGE_WATCH_PATHS]
        inner = executor.build_launch_plan(str(Path(drive).joinpath(*entry.path.split("/"))), entry.category, "auto",
                                           opts.arguments, opts.dll_export)
        inner.method = f"mount+{inner.method}"
        inner.reason = f"{outer.reason}; {entry.path}: {inner.reason}"
        inner.warnings = list(outer.warnings) + [w for w in inner.warnings if w not in outer.warnings]
        outer_entry = ctx.report.bundle.entry if ctx.report.bundle is not None else ""
        ex.entry = f"{outer_entry} > {entry.path}" if outer_entry else entry.path
        return inner

    def _execute(self, ctx: AnalysisContext, plan: executor.LaunchPlan, staged: str) -> None:
        """Start the monitors, launch the sample as planned, wait for it and collect what was recorded."""
        opts = ctx.options
        ex = ctx.execution
        if not ctx.environment.is_vm:
            ctx.report.add_warning("Dynamic analysis was performed on a PHYSICAL host (user override).")
        monitors: list[DynamicMonitor] = []
        for plugin in self.plugins.instances(CATEGORY_DYNAMIC, ctx.config):
            if self._prepare(ctx, plugin):
                monitors.append(plugin)  # type: ignore[arg-type]

        tracker = ProcessTracker(poll_interval=float(ctx.config.get("dynamic.process_poll_interval", 0.1)),
                                 use_job=bool(ctx.config.get("dynamic.job_tracking", True)),
                                 fast_switching=bool(ctx.config.get("dynamic.job_fast_switching", True)))
        # processes started from the staging folder (e.g. a side-loading host the sample copied) belong to it
        tracker.add_watch_path(ex.staging_dir or staged)
        for extra in ctx.shared.get("watch_paths") or []:
            tracker.add_watch_path(extra)
        ctx.tracker = tracker
        ex.monitor_start = time.time()

        started: list[DynamicMonitor] = []
        for mon in monitors:
            if self.cancel.cancelled:
                break
            ctx.progress(32, "dynamic", f"Starting {mon.title or mon.name}")
            if self._invoke(ctx, mon, mon.start, ctx, stage="start"):
                started.append(mon)
        if opts.baseline_seconds > 0 and not self.cancel.cancelled:
            ctx.progress(34, "dynamic", f"Recording {opts.baseline_seconds}s of baseline activity")
            log.info("Recording %ss of baseline (noise) activity", opts.baseline_seconds)
            self.cancel.wait(opts.baseline_seconds)
        ex.baseline_end = time.time()

        if self.cancel.cancelled:
            ex.exit_reason = "cancelled"
        else:
            tracker.start()
            launcher = None
            # launcher plugins take an argument list: plans that need ShellExecute, or whose exact command line
            # an argument list cannot express (rundll32 parses its own), are always started by the executor
            if not plan.use_shell_execute and plan.argv_exact:
                for mon in started:
                    try:
                        if mon.wants_to_launch(ctx):
                            launcher = mon
                            break
                    except Exception:
                        continue
            pid = 0
            ctx.progress(35, "dynamic", f"Launching sample ({plan.method})")
            log.info("Launching sample: %s", plan.command_line)
            ex.launch_time = time.time()
            if launcher is not None:
                try:
                    pid = int(launcher.launch(ctx, plan.argv, plan.cwd) or 0)
                    ex.launcher = launcher.name
                except Exception as exc:
                    log.error("Launcher %s failed (%s) - falling back to default executor", launcher.name, exc)
                    ctx.report.add_error(launcher.name, f"launch failed: {exc}", traceback.format_exc())
                    pid = 0
            if not pid:  # no launcher plugin, or the launcher failed -> default executor
                try:
                    ex.launch_time = time.time()
                    # created suspended and put into the tracker's job object before it runs
                    pid = executor.launch(plan, on_created=tracker.attach if tracker.use_job else None)
                    ex.launcher = "executor"
                except Exception as exc:
                    ex.error = str(exc)
                    ex.exit_reason = "launch_failed"
                    log.error("Failed to launch sample: %s", exc)
                    ctx.report.add_error("executor", f"failed to launch sample: {exc}", traceback.format_exc())
            ex.root_pid = pid
            if pid:
                tracker.add_root(pid)
                log.info("Sample running as PID %d", pid)
            elif not ex.error:
                log.warning("Root PID unknown (document handler / DDE) - relying on path based adoption")
            for mon in started:
                self._invoke(ctx, mon, mon.on_launched, ctx, pid, stage="on_launched")

            if ex.exit_reason != "launch_failed":
                self._wait_for_sample(ctx, started)

        ex.end_time = time.time()
        for mon in started:
            self._invoke(ctx, mon, mon.before_terminate, ctx, stage="before_terminate")
        if opts.kill_after:
            killed = tracker.kill_all()
            if killed:
                log.info("Terminated %d process(es) of the sample tree", len(killed))
        settle = max(0, int(opts.settle_seconds))
        if settle:
            ctx.progress(74, "dynamic", "Waiting for logs to settle")
            time.sleep(settle if not self.cancel.cancelled else min(settle, 1))
        tracker.stop()
        ex.monitor_end = time.time()
        for mon in reversed(started):
            self._invoke(ctx, mon, mon.stop, ctx, stage="stop")
        for mon in started:
            if mon.name not in ctx.report.plugin_status or ctx.report.plugin_status[mon.name].status != "error":
                ctx.progress(75, "dynamic", f"Collecting {mon.title or mon.name}")
            self._invoke(ctx, mon, mon.collect, ctx, stage="collect")
            self._finish(ctx, mon)

        for proc in tracker.processes(only_tree=True):
            ctx.report.add_process(proc)
        own_pid = os.getpid()
        others: list = []
        helpers: list = []
        for proc in tracker.processes():
            if not proc.in_tree:
                (helpers if is_adapt_helper(proc, own_pid) else others).append(proc)

        def brief(p) -> dict:
            return {"pid": p.pid, "ppid": p.ppid, "name": p.name, "image": p.image, "command_line": p.command_line,
                    "start_time": p.start_time}

        ctx.report.dynamic["execution"] = ex.to_dict()
        ctx.report.dynamic["process_tracker"] = {
            "tree_size": len(tracker.tree_pids()),
            "job_tracking": tracker.job_summary(),
            "other_processes_started": [brief(p) for p in others[:300]],
            # ADAPT's own helpers (e.g. Frida's idund.exe): kept for transparency, not listed as other activity
            "adapt_helper_processes": [brief(p) for p in helpers[:50]],
        }

    def _cleanup_staging(self, ctx: AnalysisContext) -> None:
        """Eject a mounted disk image and delete the staging folder (setting ``dynamic.cleanup_staging``)."""
        image = ctx.shared.pop("mounted_image", None)
        if image:
            try:
                ejected = diskimage.dismount(image)
            except Exception:  # pragma: no cover - defensive
                log.debug("Dismounting %s failed", image, exc_info=True)
                ejected = False
            if not ejected:
                ctx.report.add_warning(f"The disk image {Path(image).name} could not be dismounted - eject it in "
                                       "Explorer")
        staging = ctx.execution.staging_dir
        if staging and as_bool(ctx.config.get("dynamic.cleanup_staging", True), True):
            bundles.remove_tree(staging)

    @staticmethod
    def _release_tracker(ctx: AnalysisContext) -> None:
        """Safety net for a dynamic phase that failed half-way: never leave the sample's processes, its job object
        or the lowered switch interval (see :mod:`adapt.core.process_tracker`) behind."""
        tracker = ctx.tracker
        if tracker is None or tracker.stopped:
            return
        try:
            if ctx.options.kill_after:
                tracker.kill_all()
            tracker.stop()
        except Exception:  # pragma: no cover - defensive
            log.debug("Could not stop the process tracker", exc_info=True)

    def _wait_for_sample(self, ctx: AnalysisContext, monitors: list[DynamicMonitor]) -> None:
        ex = ctx.execution
        tracker = ctx.tracker
        assert tracker is not None
        timeout = max(1, int(ctx.options.timeout))
        grace = max(0, int(ctx.options.exit_grace_seconds))
        deadline = ex.launch_time + timeout
        last_tick = 0.0
        exited_since: Optional[float] = None
        while True:
            now = time.time()
            if self.cancel.cancelled:
                ex.exit_reason = "cancelled"
                break
            if now >= deadline:
                ex.exit_reason = "timeout"
                break
            if ex.root_pid and tracker.all_exited():
                exited_since = exited_since or now
                if now - exited_since >= grace:
                    ex.exit_reason = "all_exited"
                    log.info("All sample processes exited")
                    break
            else:
                exited_since = None
            if now - last_tick >= 1.0:
                last_tick = now
                for mon in monitors:
                    try:
                        mon.tick(ctx, now - ex.launch_time)
                    except Exception as exc:
                        log.debug("tick failed for %s: %s", mon.name, exc)
                elapsed = now - ex.launch_time
                ctx.progress(35 + 38 * min(1.0, elapsed / timeout), "dynamic",
                             f"Sample running {int(elapsed)}s / {timeout}s "
                             f"({len(tracker.alive_tree_pids())} live process(es))")
            self.cancel.wait(0.2)

    # ================================================= post / signatures
    def _run_post_and_signatures(self, ctx: AnalysisContext) -> None:
        post = self.plugins.instances(CATEGORY_POST, ctx.config)
        early = [p for p in post if p.order < SIGNATURE_PHASE_ORDER]
        late = [p for p in post if p.order >= SIGNATURE_PHASE_ORDER]
        self._run_simple_phase(ctx, CATEGORY_POST, "run", 76, 80, early)
        signatures = self.plugins.instances(CATEGORY_SIGNATURE, ctx.config)
        for sig in signatures:
            if self.cancel.cancelled:
                break
            if not self._prepare(ctx, sig):
                continue
            self._invoke(ctx, sig, _evaluate_signature, sig, ctx, stage="evaluate")
            self._finish(ctx, sig)
        # findings of the other files of a multi-file sample count towards the verdict computed below
        self._merge_member_findings(ctx)
        self._run_simple_phase(ctx, CATEGORY_POST, "run", 82, 85, late)

    # ================================================================ rules
    def _run_rules(self, ctx: AnalysisContext) -> None:
        wanted = {t.lower() for t in (ctx.options.rule_types or [])}
        generators = self.plugins.instances(CATEGORY_RULES, ctx.config)
        bundle = ctx.report.bundle
        base = safe_filename((bundle.name if bundle is not None else "") or Path(ctx.sample.name).stem or "sample", 50)
        for gen in generators:
            if self.cancel.cancelled:
                break
            if gen.rule_type and gen.rule_type.lower() not in wanted:
                self._set_status(ctx, gen, "skipped", "rule type not selected")
                continue
            if not self._prepare(ctx, gen):
                continue
            log.info("[rules] %s", gen.title or gen.name)

            def _generate(c, g=gen):
                rules = list(g.generate(c) or [])
                if getattr(g, "per_file", False) and c.report.bundle is not None:
                    rules = _dedupe_rules(rules + self._member_rules(c, g))
                c.report.rules.extend(rules)
                if not rules:
                    return
                c.rules_dir.mkdir(parents=True, exist_ok=True)
                header = _rule_header(c, g)
                for suffix, subset in g.output_files(rules).items():
                    target = c.rules_dir / f"{base}{suffix}"
                    target.write_text(g.render_file(subset, header), encoding="utf-8", errors="replace")
                    c.add_artifact("rules", target, f"{g.title or g.name} ({len(subset)} rule(s))")

            self._invoke(ctx, gen, _generate, ctx, stage="generate")
            self._finish(ctx, gen)

    def _member_rules(self, ctx: AnalysisContext, gen) -> list:
        """Rules of a ``per_file`` generator for the other files of a multi-file sample.

        Each file is described by its own static results; the verdict and score are the whole sample's. When a
        saved report is re-processed the files are gone, so the rules generated for them are kept unchanged.
        """
        members = ctx.shared.get("bundle_members")
        if members is None:
            return [r for r in ctx.shared.get("bundle_member_rules") or [] if _rule_belongs(gen, r)]
        out: list = []
        for rel, mctx in members:
            if self.cancel.cancelled:
                break
            mctx.report.verdict, mctx.report.score = ctx.report.verdict, ctx.report.score
            before = len(mctx.report.warnings)
            try:
                rules = list(gen.generate(mctx) or [])
            except Exception as exc:
                log.warning("%s: no rules for bundle file %s (%s)", gen.name, rel, exc)
                log.debug("Rule generation failed", exc_info=True)
                ctx.report.add_warning(f"{gen.name}: no rules for bundle file {rel} ({exc})")
                continue
            for warning in mctx.report.warnings[before:]:
                ctx.report.add_warning(f"{rel}: {warning}")
            for rule in rules:
                rule.extra = dict(rule.extra or {})
                rule.extra["bundle_file"] = rel
                label = f"bundle file {rel}"
                if label not in (rule.based_on or []):
                    rule.based_on = list(rule.based_on or []) + [label]
            out.extend(rules)
        return out

    # ============================================================ reprocess
    def reprocess(self, report_path: str, options: Optional[AnalysisOptions] = None, *, signatures: bool = False,
                  rules: bool = True, reports: bool = True, output_dir: Optional[str] = None) -> AnalysisContext:
        """Re-run signatures, rule generators and/or reporters on a saved ``report.json``.

        Useful after adding YAML signatures, tuning rule settings or installing
        a new reporter plugin - no need to execute the sample again. Rules
        generated for the other files of a multi-file sample are kept as they
        were (the files are no longer available).
        """
        path = Path(report_path)
        if path.is_dir():
            path = path / "report.json"
        report = AnalysisReport.load(path)
        cfg = self.config.copy()
        if options is None:
            saved = report.meta.get("options") or {}
            fields = AnalysisOptions.__dataclass_fields__
            options = AnalysisOptions(**{k: v for k, v in saved.items() if k in fields})
        out_dir = Path(output_dir) if output_dir else path.parent
        ctx = AnalysisContext(report=report, config=cfg, options=options, output_dir=out_dir,
                              environment=self.environment, tools=ToolLocator(cfg), bus=self.bus, cancel=self.cancel)
        ctx.shared["reprocessed"] = True
        for key, value in (report.dynamic.get("execution") or {}).items():
            if not key.endswith("_iso") and hasattr(ctx.execution, key):
                try:
                    setattr(ctx.execution, key, value)
                except Exception:
                    pass
        log.info("Re-processing %s (%s)", report.sample.name, path)
        if signatures:
            self._run_post_and_signatures(ctx)
        if rules:
            ctx.shared["bundle_member_rules"] = [r for r in report.rules if (r.extra or {}).get("bundle_file")]
            report.rules = []
            self._run_rules(ctx)
        if reports:
            report.meta["reprocessed"] = now_iso()
            self._run_reports(ctx)
        return ctx

    # ============================================================== reports
    def _run_reports(self, ctx: AnalysisContext) -> None:
        reporters = self.plugins.instances(CATEGORY_REPORT, ctx.config)
        for rep in reporters:
            if not self._prepare(ctx, rep):
                continue

            def _write(c, r=rep):
                for written in r.write(c) or []:
                    c.add_artifact("report", written, r.title or r.name)

            self._invoke(ctx, rep, _write, ctx, stage="write")
            self._finish(ctx, rep)

    def _write_batch_outputs(self, results: list[AnalysisContext], batch_dir: Path) -> None:
        cfg = self.config
        for gen in self.plugins.instances(CATEGORY_RULES, cfg):
            combined = [r for c in results for r in c.report.rules if _rule_belongs(gen, r)]
            if not combined:
                continue
            try:
                header = f"Combined {gen.title or gen.name} for {len(results)} samples - generated by {APP_NAME} {__version__}"
                for suffix, subset in gen.output_files(_dedupe_rules(combined)).items():
                    (batch_dir / f"combined{suffix}").write_text(gen.render_file(subset, _comment(gen, header)),
                                                                 encoding="utf-8", errors="replace")
            except Exception as exc:
                log.error("Failed to write combined %s rules: %s", gen.name, exc)
        for rep in self.plugins.instances(CATEGORY_REPORT, cfg):
            try:
                rep.write_batch(results, str(batch_dir))
            except Exception as exc:
                log.error("Batch report %s failed: %s", rep.name, exc)


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------


def _summary(ctx: AnalysisContext) -> dict:
    r = ctx.report
    b = r.bundle
    return {"name": r.sample.name, "sha256": r.sample.sha256, "verdict": r.verdict, "score": r.score,
            "output_dir": str(ctx.output_dir), "findings": len(r.findings), "rules": len(r.rules),
            "html_report": ctx.shared.get("html_report", ""),
            "source": ctx.shared.get("input") or r.meta.get("input") or r.sample.path,
            "bundle": b.name if b is not None else "", "file_count": b.file_count if b is not None else 1}


def _staging_root(cfg: Config) -> Path:
    """Folder below which samples are staged and archives unpacked (setting ``dynamic.staging_dir``)."""
    raw = str(cfg.get("dynamic.staging_dir") or "%TEMP%\\ADAPT_Staging")
    expanded = os.path.expandvars(raw)
    if "%" in expanded:                      # an unknown variable (e.g. no TEMP in a stripped environment)
        return Path(tempfile.gettempdir()) / "ADAPT_Staging"
    return Path(expanded)


def _evaluate_signature(sig, ctx: AnalysisContext) -> None:
    """Add the findings of one signature to ``ctx.report`` (the signature is their source unless they name one)."""
    for finding in sig.evaluate(ctx) or []:
        if not finding.source:
            finding.source = sig.name
        ctx.report.add_finding(finding)


def _as_int(value: Any, default: int, minimum: int = 0) -> int:
    try:
        return max(minimum, int(value))
    except (TypeError, ValueError):
        return default


def _member_priority(member: BundleFile) -> tuple:
    """Sort key for the static pass over bundle files: launchable and hidden files first, shallow before deep."""
    score = bundles.ENTRY_BASE_SCORES.get(member.category, 0)
    if member.category in executor.PE_CATEGORIES:
        score = max(score, 100)              # DLLs are what side-loading and loaders are about
    if member.hidden:
        score += 10
    return (-score, member.path.count("/"), member.path.lower())


def _member_plugin_names(cfg: Config) -> Optional[set[str]]:
    """Static plugins of the per-file pass (setting ``bundle.member_static_plugins``); None = every one."""
    value = cfg.get("bundle.member_static_plugins", None)
    if value is None:
        return set(DEFAULT_MEMBER_PLUGINS)
    if isinstance(value, str):
        value = value.split(",")
    names = {str(v).strip().lower() for v in (value or []) if str(v).strip()}
    return names or None


def _member_summary(mctx: AnalysisContext) -> dict:
    """What the report keeps of the static pass over one file of a bundle (``static.bundle.members[rel]``):
    ``plugins`` / ``signatures`` map the plugin name to its status (ok, skipped, unavailable, error...)."""
    r = mctx.report
    statuses = list(r.plugin_status.values())
    summary = {
        "file_type": r.sample.file_type,
        "category": r.sample.category,
        "sha256": r.sample.sha256,
        "findings": [{"id": f.id, "name": f.name, "severity": f.severity} for f in r.findings],
        "iocs": len(r.iocs),
        "commands": len(r.commands),
        "errors": len(r.errors),
        "plugins": {st.name: st.status for st in statuses if st.category != CATEGORY_SIGNATURE},
        "signatures": {st.name: st.status for st in statuses if st.category == CATEGORY_SIGNATURE},
    }
    pe = bundles.pe_brief(r.static)
    if pe:
        summary["pe"] = pe
    return summary


def _remove_empty_dirs(folder: Path) -> None:
    """Delete the empty sub-folders of ``folder`` (and ``folder`` itself when nothing is left in it)."""
    if not folder.is_dir():
        return
    for dirpath, _dirs, _files in os.walk(folder, topdown=False):
        try:
            os.rmdir(dirpath)                # only succeeds for empty folders
        except OSError:
            pass


def _comment(gen, text: str) -> str:
    prefix = "#" if gen.file_extension in (".rules", ".yml", ".yaml") or "snort" in gen.rule_type else "//"
    return "\n".join(f"{prefix} {line}" for line in text.splitlines())


def _rule_header(ctx: AnalysisContext, gen) -> str:
    s = ctx.sample
    lines = [f"{gen.title or gen.name} generated by {APP_NAME} {__version__} on {now_iso()}"]
    b = ctx.report.bundle
    if b is not None:
        lines.append(f"Multi-file sample: {b.name} ({b.file_count} file(s), entry {b.entry})")
    lines.append(f"Sample: {s.name}  SHA256: {s.sha256}")
    lines.append("Auto-generated content: review and test before deploying to production.")
    return _comment(gen, "\n".join(lines))


def _rule_belongs(gen, rule) -> bool:
    produced = getattr(gen, "produces", None) or [gen.rule_type]
    return any(rule.rule_type == p or rule.rule_type.startswith(p) for p in produced if p)


def _dedupe_rules(rules: list) -> list:
    seen = set()
    out = []
    for rule in rules:
        key = (rule.rule_type, rule.name)
        if key in seen:
            continue
        seen.add(key)
        out.append(rule)
    return out
