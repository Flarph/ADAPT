"""Runs :class:`~adapt.core.pipeline.AnalysisPipeline` off the GUI thread.

:class:`PipelineThread` owns a private :class:`EventBus` and translates the
pipeline events into Qt signals (delivered queued on the GUI thread, because
the receivers live there). While a job runs, a core :class:`BusLogHandler` is
attached to the ``adapt`` logger so log records reach the GUI console.

Physical-host safety: when dynamic analysis is requested on a machine that is
not a VM and neither the run options nor ``dynamic.allow_physical_host`` allow
it, the pipeline asks :meth:`PipelineThread._confirm`, which emits
:attr:`PipelineThread.confirm_requested` with a :class:`ConfirmRequest` and
blocks the worker until the GUI answers. The answer is cached for this run only
(in memory) and is never written to the configuration. Without a connected
handler (``confirm_handler_connected`` False) the answer is always "skip".
The pipeline only asks when the sample would run on *this* machine - not when
the dynamic phase runs in a disposable VM (``vm.mode``). When a disposable VM
was wanted but could not be used, :attr:`ConfirmRequest.vm_note` says why.

An analysis job takes a list of inputs: file paths, folder paths and
:class:`~adapt.core.bundle.BundleSpec` objects (several dependent files that are
analysed together as ONE sample). They are handed to
:meth:`~adapt.core.pipeline.AnalysisPipeline.analyze_batch` unchanged.
"""

from __future__ import annotations

import json
import logging
import threading
from pathlib import Path
from typing import Any, Optional

from PySide6.QtCore import QThread, Signal

from adapt.core.events import (EV_BATCH_FINISHED, EV_LOG, EV_PLUGIN_STATUS, EV_PROGRESS, EV_SAMPLE_FINISHED,
                               EV_SAMPLE_STARTED, BusLogHandler, CancelToken, EventBus)

log = logging.getLogger("adapt.gui.worker")

ANSWER_EXECUTE = "execute"
ANSWER_SKIP = "skip"
ANSWER_CANCEL = "cancel"
ANSWERS = (ANSWER_EXECUTE, ANSWER_SKIP, ANSWER_CANCEL)

MODE_ANALYZE = "analyze"
MODE_REPROCESS = "reprocess"


class ConfirmRequest:
    """'Execute samples on this physical host?' - created by the worker, answered by the GUI."""

    def __init__(self, sample_name: str, environment: Any = None, vm_note: str = ""):
        self.sample_name = sample_name
        self.environment = environment
        self.vm_note = str(vm_note or "")  # why the disposable VM could not be used (empty: not applicable)
        self._event = threading.Event()
        self._answer: Optional[str] = None

    def set_answer(self, answer: str) -> None:
        if self._event.is_set():
            return
        self._answer = answer if answer in ANSWERS else ANSWER_SKIP
        self._event.set()

    @property
    def answered(self) -> bool:
        return self._event.is_set()

    @property
    def answer(self) -> Optional[str]:
        return self._answer

    def wait(self, cancel_token: Optional[CancelToken] = None, poll: float = 0.2) -> str:
        while not self._event.wait(poll):
            if cancel_token is not None and cancel_token.cancelled:
                return ANSWER_SKIP
        return self._answer or ANSWER_SKIP


class PipelineThread(QThread):
    """One analysis batch or one re-processing job in a background thread."""

    log_record = Signal(object)        # EV_LOG payload
    progress = Signal(object)          # EV_PROGRESS payload
    sample_started = Signal(object)    # EV_SAMPLE_STARTED payload
    sample_finished = Signal(object)   # EV_SAMPLE_FINISHED payload (contains the AnalysisReport)
    batch_finished = Signal(object)    # EV_BATCH_FINISHED payload
    plugin_status = Signal(object)     # EV_PLUGIN_STATUS payload
    confirm_requested = Signal(object)  # ConfirmRequest
    failed = Signal(str)               # unexpected exception (message)
    job_done = Signal(object)          # summary dict, always emitted last

    def __init__(self, config, mode: str = MODE_ANALYZE, *, paths: Optional[list[Any]] = None, options=None,
                 report_path: str = "", rule_types: Optional[list[str]] = None, signatures: bool = False,
                 rules: bool = True, reports: bool = True, output_dir: str = "", log_level: Any = None,
                 parent=None):
        super().__init__(parent)
        self.setObjectName("adapt-pipeline")
        self.config = config.copy()  # the run never mutates the GUI's configuration
        self.mode = mode
        self.paths = list(paths or [])  # str paths and/or BundleSpec objects (multi-file samples)
        self.options = options
        self.report_path = str(report_path or "")
        self.rule_types = None if rule_types is None else list(rule_types)
        self.signatures = bool(signatures)
        self.rules = bool(rules)
        self.reports = bool(reports)
        self.output_dir = str(output_dir or "")
        level = log_level if log_level is not None else self.config.get("general.log_level", "INFO")
        self.log_level = level if isinstance(level, int) else getattr(logging, str(level).upper(), logging.INFO)
        self.cancel_token = CancelToken()
        self.confirm_handler_connected = False
        self.confirm_calls = 0
        self._confirm_answer: Optional[str] = None
        self._confirm_lock = threading.Lock()
        self._pending_confirm: Optional[ConfirmRequest] = None
        self.pipeline = None
        self.contexts: list = []
        self.error: Optional[str] = None
        self.summary: dict = {}

    # ------------------------------------------------------------ factories
    @classmethod
    def for_analysis(cls, config, paths: list[Any], options, **kwargs) -> "PipelineThread":
        """Analyse *paths* (file/folder paths and/or :class:`~adapt.core.bundle.BundleSpec` objects)."""
        return cls(config, MODE_ANALYZE, paths=paths, options=options, **kwargs)

    @classmethod
    def for_reprocess(cls, config, report_path: str, *, rule_types: Optional[list[str]] = None,
                      signatures: bool = False, rules: bool = True, reports: bool = True, output_dir: str = "",
                      **kwargs) -> "PipelineThread":
        return cls(config, MODE_REPROCESS, report_path=report_path, rule_types=rule_types, signatures=signatures,
                   rules=rules, reports=reports, output_dir=output_dir, **kwargs)

    # ------------------------------------------------------------ control (GUI thread)
    def request_stop(self) -> None:
        """Cancel the run (the pipeline stops at the next checkpoint)."""
        self.cancel_token.cancel()
        pending = self._pending_confirm
        if pending is not None and not pending.answered:
            pending.set_answer(ANSWER_SKIP)

    @property
    def stop_requested(self) -> bool:
        return self.cancel_token.cancelled

    @property
    def pending_confirm(self) -> Optional[ConfirmRequest]:
        return self._pending_confirm

    # ------------------------------------------------------------ worker thread
    def _on_event(self, event: str, payload: dict) -> None:
        if event == EV_LOG:
            self.log_record.emit(payload)
        elif event == EV_PROGRESS:
            self.progress.emit(payload)
        elif event == EV_PLUGIN_STATUS:
            self.plugin_status.emit(payload)
        elif event == EV_SAMPLE_STARTED:
            self.sample_started.emit(payload)
        elif event == EV_SAMPLE_FINISHED:
            self.sample_finished.emit(payload)
        elif event == EV_BATCH_FINISHED:
            self.batch_finished.emit(payload)

    def run(self) -> None:
        bus = EventBus()
        bus.subscribe(self._on_event)
        logger = logging.getLogger("adapt")
        handler = BusLogHandler(bus, self.log_level)
        previous_level = logger.level
        lowered = logger.getEffectiveLevel() > self.log_level
        if lowered:
            logger.setLevel(self.log_level)
        logger.addHandler(handler)
        summary: dict[str, Any] = {"mode": self.mode, "error": None, "cancelled": False}
        try:
            from adapt.core.pipeline import AnalysisPipeline

            pipeline = AnalysisPipeline(self.config, bus=bus, cancel=self.cancel_token)
            self.pipeline = pipeline
            if self.mode == MODE_REPROCESS:
                self._run_reprocess(pipeline, summary)
            else:
                self._run_analysis(pipeline, summary)
        except Exception as exc:  # reported to the GUI, never raised out of the thread
            self.error = f"{type(exc).__name__}: {exc}"
            summary["error"] = self.error
            log.error("%s job failed: %s", "Re-processing" if self.mode == MODE_REPROCESS else "Analysis",
                      self.error, exc_info=True)
            self.failed.emit(self.error)
        finally:
            summary["cancelled"] = bool(summary.get("cancelled")) or self.cancel_token.cancelled
            logger.removeHandler(handler)
            if lowered:
                logger.setLevel(previous_level)
            bus.unsubscribe(self._on_event)
            self.summary = summary
        self.job_done.emit(summary)

    def _run_analysis(self, pipeline, summary: dict) -> None:
        options = self.options
        env = pipeline.environment
        if options.dynamic and not env.is_vm and not options.allow_physical_host:
            if self.config.get("dynamic.allow_physical_host", False):
                log.warning("dynamic.allow_physical_host is enabled in the configuration - samples WILL be "
                            "executed on this physical host")
            else:
                pipeline.confirm_physical_host = self._confirm
        contexts = pipeline.analyze_batch(list(self.paths), options)
        self.contexts = list(contexts or [])
        summary["results"] = [_ctx_summary(c) for c in self.contexts]
        summary["count"] = len(self.contexts)
        summary["requested"] = len(self.paths)

    def _run_reprocess(self, pipeline, summary: dict) -> None:
        options = None
        if self.rule_types is not None:
            options = _options_from_report(self.report_path)
            options.rule_types = list(self.rule_types)
        ctx = pipeline.reprocess(self.report_path, options, signatures=self.signatures, rules=self.rules,
                                 reports=self.reports, output_dir=self.output_dir or None)
        self.contexts = [ctx]
        summary.update(_ctx_summary(ctx))
        summary["report_path"] = str(Path(ctx.output_dir) / "report.json")
        summary["rules_dir"] = str(getattr(ctx, "rules_dir", ""))
        summary["source_report"] = self.report_path

    def _confirm(self, ctx) -> bool:
        """Pipeline callback (worker thread): may dynamic analysis run on this physical host?"""
        with self._confirm_lock:
            self.confirm_calls += 1
            if self._confirm_answer is None:
                if not self.confirm_handler_connected or self.cancel_token.cancelled:
                    self._confirm_answer = ANSWER_SKIP
                else:
                    request = ConfirmRequest(getattr(ctx.sample, "name", ""),
                                             getattr(self.pipeline, "environment", None), _vm_note(ctx))
                    self._pending_confirm = request
                    self.confirm_requested.emit(request)
                    answer = request.wait(self.cancel_token)
                    self._pending_confirm = None
                    self._confirm_answer = answer
                    if answer == ANSWER_CANCEL:
                        log.warning("Run cancelled at the physical-host warning")
                        self.cancel_token.cancel()
                    elif answer == ANSWER_EXECUTE:
                        log.warning("Dynamic analysis on this PHYSICAL host confirmed by the user (this run only)")
                    else:
                        log.warning("Dynamic analysis skipped - execution on a physical host was not confirmed")
            return self._confirm_answer == ANSWER_EXECUTE


def _vm_note(ctx) -> str:
    """Why the disposable VM was not used for this sample (shown in the physical-host warning)."""
    try:
        decision = getattr(ctx, "shared", {}).get("vm_decision")
        if decision is None or decision.provider is None or not decision.reason:
            return ""
        note = f"A disposable {decision.title} could not be used: {str(decision.reason).rstrip('.')}."
        if decision.hint:
            note += f"\n{decision.hint}"
        return note
    except Exception:  # pragma: no cover - defensive, the warning works without the note
        return ""


def _ctx_summary(ctx) -> dict:
    report = ctx.report
    bundle = getattr(report, "bundle", None)
    shared = getattr(ctx, "shared", None) or {}
    meta = getattr(report, "meta", None) or {}
    return {"name": report.sample.name, "path": report.sample.path, "sha256": report.sample.sha256,
            "verdict": report.verdict, "score": report.score, "output_dir": str(ctx.output_dir),
            "findings": len(report.findings), "rules": len(report.rules),
            "html_report": shared.get("html_report", ""),
            # what was queued: the file, the folder of a multi-file sample or the archive it came from
            "source": shared.get("input") or meta.get("input") or report.sample.path,
            "bundle": getattr(bundle, "name", "") if bundle is not None else "",
            "file_count": getattr(bundle, "file_count", 1) if bundle is not None else 1,
            "entry": getattr(bundle, "entry", "") if bundle is not None else ""}


def _options_from_report(report_path: str):
    from adapt.core.context import AnalysisOptions

    path = Path(report_path)
    if path.is_dir():
        path = path / "report.json"
    saved: dict = {}
    try:
        with open(path, "r", encoding="utf-8") as fh:
            saved = (json.load(fh).get("meta") or {}).get("options") or {}
    except (OSError, ValueError, AttributeError):
        saved = {}
    fields = AnalysisOptions.__dataclass_fields__
    return AnalysisOptions(**{k: v for k, v in saved.items() if k in fields})
