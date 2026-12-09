"""Run the dynamic phase of one sample in a disposable VM (provider independent).

Sequence::

    prepare exchange folder -> provider.prepare/start -> wait for status.json (boot)
    -> follow heartbeats until done.json (or timeout / cancel / window closed)
    -> provider.stop -> import result\\report.json + artifacts -> delete exchange folder

The sample is never executed on the host: when anything goes wrong the dynamic
phase is reported as failed/skipped instead.
"""

from __future__ import annotations

import logging
import math
import os
import shutil
import sys
import tempfile
import time
import traceback
from pathlib import Path
from typing import Any, Callable, Optional

from adapt.core import bundle as bundles
from adapt.core import paths
from adapt.core.config import as_bool
from adapt.core.environment import new_run_id
from adapt.core.vm.base import VMError, VMJob, VMProvider, VMRunResult, VMUnavailable
from adapt.core.vm.exchange import (ADAPT_SUBDIR, BOOTSTRAP_LOG, CANCEL_FILE, CONSOLE_LOG, DONE_FILE, DROP_IN_FOLDERS,
                                    JOB_FILE, MAX_DONE_BYTES, MAX_STATUS_BYTES, REPORT_FILE, RESULT_DIR, SAMPLE_DIR,
                                    STATE_CANCELLED, STATE_DONE, STATUS_FILE, TOOLS_SUBDIR, ExchangeError,
                                    build_job, bundle_folder, folder_size, read_json_limited, write_json_atomic)

log = logging.getLogger("adapt.vm")

EXCHANGE_ROOT_NAME = "ADAPT_VM"
CANCEL_GRACE_SECONDS = 30
CLOSED_GRACE_SECONDS = 6
MAX_DROP_IN_BYTES = 512 * 1024 * 1024
MAX_LOG_COPY_BYTES = 5 * 1024 * 1024


def find_adapt_build(config) -> Path:
    """Folder with the packaged ADAPT (adapt-cli.exe + _internal) that runs inside the VM."""
    candidates: list[Path] = []
    configured = str(config.get("vm.adapt_dir", "") or "").strip()
    if configured:
        candidates.append(Path(os.path.expandvars(configured)))
    if getattr(sys, "frozen", False):
        candidates.append(Path(sys.executable).resolve().parent)
    candidates.append(paths.base_dir() / "dist" / "ADAPT")
    for folder in candidates:
        if (folder / "adapt-cli.exe").is_file() and (folder / "_internal").is_dir():
            return folder
    raise VMError("the disposable VM needs the packaged ADAPT (adapt-cli.exe and its _internal folder), which was "
                  "not found. Build it with build.ps1 or set vm.adapt_dir to the folder that contains adapt-cli.exe.")


def exchange_root() -> Path:
    return Path(tempfile.gettempdir()) / EXCHANGE_ROOT_NAME


def host_progress(guest_percent: float) -> float:
    """Map the guest's dynamic-phase progress (31..75) onto the host's VM window (33..74)."""
    try:
        ratio = (float(guest_percent) - 31.0) / 44.0
    except (TypeError, ValueError):
        ratio = 0.0
    return round(33.0 + max(0.0, min(1.0, ratio)) * 41.0, 1)


class VMRunner:
    def __init__(self, ctx, provider: VMProvider, *, mode: str = "auto",
                 plugin_status: Optional[Callable[[str, str, str], None]] = None,
                 known_dynamic: Optional[set[str]] = None, poll_interval: float = 0.5):
        self.ctx = ctx
        self.provider = provider
        self.mode = mode
        self.cancel = ctx.cancel
        self.plugin_status = plugin_status
        self.known_dynamic = known_dynamic
        self.poll_interval = poll_interval
        cfg = ctx.config
        self.networking = as_bool(cfg.get("vm.networking", False), False)
        self.memory_mb = max(1024, min(262144, _int(cfg.get("vm.memory_mb", 4096), 4096)))
        self.boot_timeout = max(20, _int(cfg.get("vm.boot_timeout", 240), 240))
        self.extra_seconds = max(30, _int(cfg.get("vm.extra_seconds", 180), 180))
        self.keep_files = as_bool(cfg.get("vm.keep_files", False), False)
        self.install_sysmon = as_bool(cfg.get("vm.install_sysmon", True), True)
        self.disable_guest_defender = as_bool(cfg.get("vm.disable_guest_defender", False), False)
        self.protected_client = as_bool(cfg.get("vm.protected_client", True), True)
        self.max_import_mb = max(1, _int(cfg.get("vm.max_import_mb", 1024), 1024))
        self.max_output_mb = max(16, _int(cfg.get("vm.max_output_mb", 2048), 2048))
        self.job: Optional[VMJob] = None
        self._last_progress: tuple = ()
        self._plugin_seen: dict[str, tuple] = {}
        self._sysmon_spec: dict = {}

    # ------------------------------------------------------------------ api
    def base_info(self) -> dict[str, Any]:
        info = {"provider": self.provider.name, "title": self.provider.title, "mode": self.mode,
                "networking": self.networking, "memory_mb": self.memory_mb,
                "guest_dirs": list(self.provider.guest_paths(self.job).values())}
        try:
            info.update({k: v for k, v in self.provider.info().items() if k not in info})
        except Exception:
            pass
        return info

    def run(self) -> dict[str, Any]:
        """Run the sample in the VM and import the results. Returns the ``report.dynamic['vm']`` entry.

        Raises :class:`VMError` when the VM could not be used at all.
        """
        ctx = self.ctx
        title = self.provider.title
        avail = self.provider.availability()
        if not avail.available:
            raise VMUnavailable(f"{title} is not available: {avail.reason}" + (f" {avail.hint}" if avail.hint else ""))
        ctx.progress(31, "vm", f"Preparing {title}")
        adapt_dir = find_adapt_build(ctx.config)
        job = self._prepare_exchange(adapt_dir)
        self.job = job
        result: Optional[VMRunResult] = None
        try:
            self.provider.prepare(job)
            ctx.progress(32, "vm", f"Starting {title} (networking {'ON' if self.networking else 'off'})")
            log.info("Starting %s for %s (networking %s, %d MB)", title, ctx.sample.name,
                     "enabled" if self.networking else "disabled", self.memory_mb)
            try:
                self.provider.start(job)
            except Exception:
                self._safe_stop(job, 20)
                raise
            result = self._wait(job)
            ctx.progress(74, "vm", f"Closing {title}")
            result.stopped = self._safe_stop(job, 90 if result.done.get("shutdown") else 30)
            if not result.stopped:
                ctx.report.add_warning(f"{title} could not be closed automatically - please close its window.")
            return self._import(job, result)
        finally:
            try:
                self.provider.cleanup(job)
            except Exception:
                log.debug("provider cleanup failed", exc_info=True)
            if self.keep_files:
                log.info("VM exchange folder kept: %s", job.exchange_dir)
            else:
                shutil.rmtree(job.exchange_dir, ignore_errors=True)

    # ------------------------------------------------------------ exchange
    def _prepare_exchange(self, adapt_dir: Path) -> VMJob:
        ctx = self.ctx
        run_id = str(ctx.report.meta.get("analysis_id") or new_run_id())
        root = exchange_root()
        exchange = root / run_id
        if exchange.exists():
            exchange = root / f"{run_id}_{new_run_id()[:4]}"
        in_dir, out_dir = exchange / "in", exchange / "out"
        (in_dir / SAMPLE_DIR).mkdir(parents=True, exist_ok=True)
        out_dir.mkdir(parents=True, exist_ok=True)
        job = VMJob(run_id=run_id, exchange_dir=exchange, in_dir=in_dir, out_dir=out_dir, adapt_dir=adapt_dir,
                    networking=self.networking, memory_mb=self.memory_mb, protected_client=self.protected_client)
        try:
            bundle = ctx.report.bundle
            try:
                if bundle is None:
                    shutil.copyfile(ctx.sample.path, in_dir / SAMPLE_DIR / ctx.sample.name)
                else:                    # every file of a multi-file sample, folder structure kept
                    bundles.stage_bundle(bundle, in_dir / SAMPLE_DIR / bundle_folder(bundle))
            except OSError as exc:
                raise VMError(f"could not copy the sample for the VM (blocked by antivirus?): {exc}") from exc
            adapt_in = in_dir / ADAPT_SUBDIR
            adapt_in.mkdir()
            shutil.copy2(adapt_dir / "adapt-cli.exe", adapt_in / "adapt-cli.exe")
            self._copy_drop_ins(adapt_dir, adapt_in)
            sysmon = self._copy_sysmon(in_dir) if self.install_sysmon else {}
            job.extra["sysmon"] = sysmon
            write_json_atomic(in_dir / JOB_FILE, build_job(ctx, run_id, sysmon, shutdown_when_done=True,
                                                           guest={"disable_defender": self.disable_guest_defender}))
        except Exception:
            shutil.rmtree(exchange, ignore_errors=True)
            raise
        return job

    def _copy_drop_ins(self, adapt_dir: Path, dest_root: Path) -> None:
        budget = MAX_DROP_IN_BYTES
        for name in DROP_IN_FOLDERS:
            sources: list[Path] = []
            seen: set[str] = set()
            for folder in (adapt_dir / name, paths.base_dir() / name, paths.user_data_dir() / name):
                try:
                    key = str(folder.resolve()).lower()
                except OSError:
                    continue
                if key in seen or not folder.is_dir():
                    continue
                seen.add(key)
                sources.append(folder)
            for folder in sources:
                size = folder_size(folder)
                if size > budget:
                    log.warning("Not copying %s into the VM (%d MB, over the size budget)", folder,
                                size // (1024 * 1024))
                    continue
                budget -= size
                shutil.copytree(folder, dest_root / name, dirs_exist_ok=True, symlinks=False,
                                ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.tmp"))

    def _copy_sysmon(self, in_dir: Path) -> dict:
        try:
            exe = self.ctx.tools.find("sysmon")
        except Exception:
            exe = None
        if not exe or not Path(exe).is_file():
            log.info("Sysmon not found on this computer - the VM runs without it")
            return {}
        cfg = paths.resource("sysmon", "adapt_sysmon_config.xml")
        tools = in_dir / TOOLS_SUBDIR
        tools.mkdir(exist_ok=True)
        try:
            shutil.copyfile(exe, tools / Path(exe).name)
            spec = {"binary": f"{TOOLS_SUBDIR}/{Path(exe).name}"}
            if cfg.is_file():
                shutil.copyfile(cfg, tools / cfg.name)
                spec["config"] = f"{TOOLS_SUBDIR}/{cfg.name}"
            return spec
        except OSError as exc:
            log.warning("Could not copy Sysmon for the VM: %s", exc)
            return {}

    # --------------------------------------------------------------- waiting
    def _send_cancel(self, job: VMJob) -> None:
        try:
            (job.in_dir / CANCEL_FILE).write_bytes(b"cancel\n")
        except OSError:
            log.debug("could not write the cancel flag", exc_info=True)

    def _read(self, path: Path, limit: int) -> tuple[Optional[dict], str]:
        try:
            return read_json_limited(path, limit), ""
        except ExchangeError as exc:
            return None, str(exc)

    def _on_status(self, status: dict) -> None:
        try:
            pct = host_progress(status.get("percent", 31))
        except Exception:
            pct = 33.0
        message = str(status.get("message") or "")[:200]
        key = (pct, message)
        if key != self._last_progress:
            self._last_progress = key
            self.ctx.progress(pct, "dynamic", f"VM: {message}" if message else "VM: running")
        plugins = status.get("plugins")
        if self.plugin_status is None or not isinstance(plugins, dict):
            return
        for name, entry in list(plugins.items())[:200]:
            if not isinstance(entry, dict) or (self.known_dynamic is not None and name not in self.known_dynamic):
                continue
            state = (str(entry.get("status") or "")[:20], str(entry.get("message") or "")[:300])
            if state[0] and self._plugin_seen.get(name) != state:
                self._plugin_seen[name] = state
                try:
                    self.plugin_status(name, state[0], state[1])
                except Exception:
                    log.debug("plugin status callback failed", exc_info=True)

    def _wait(self, job: VMJob) -> VMRunResult:
        ctx, title = self.ctx, self.provider.title
        opts = ctx.options
        run_budget = (max(1, int(opts.timeout)) + max(0, int(opts.baseline_seconds)) +
                      max(0, int(opts.settle_seconds)) + self.extra_seconds)
        t0 = time.time()
        first_status: Optional[float] = None
        seen_running = False
        not_running_since: Optional[float] = None
        last_size_check = last_boot_msg = 0.0
        cancel_sent: Optional[str] = None
        cancel_deadline = 0.0
        status_error = ""
        status_path, done_path = job.out_dir / STATUS_FILE, job.out_dir / DONE_FILE

        def finish(ok: bool, state: str, message: str, done: Optional[dict] = None) -> VMRunResult:
            now = time.time()
            report = job.out_dir / RESULT_DIR / REPORT_FILE
            boot = (first_status - t0) if first_status else now - t0
            return VMRunResult(ok=ok, state=state, message=message, done=done or {},
                               guest_report=report if report.is_file() else None, boot_seconds=round(boot, 1),
                               run_seconds=round(now - first_status, 1) if first_status else 0.0)

        while True:
            now = time.time()
            done, done_error = self._read(done_path, MAX_DONE_BYTES)
            if done_error:
                return finish(False, "error", f"invalid done.json from the VM: {done_error}")
            if done is not None:
                state = str(done.get("state") or "error")[:20]
                message = str(done.get("message") or "")[:2000]
                ok = state in (STATE_DONE, STATE_CANCELLED)
                if cancel_sent and cancel_sent != "cancelled":
                    ok, message = False, f"{cancel_sent.replace('_', ' ')}: {message}"
                    state = cancel_sent
                return finish(ok, state, message, done)

            status, err = self._read(status_path, MAX_STATUS_BYTES)
            if err and err != status_error:
                status_error = err
                log.warning("Ignoring status from the VM: %s", err)
            if status is not None:
                if first_status is None:
                    first_status = now
                    log.info("%s booted in %.0fs - guest agent running", title, now - t0)
                    ctx.progress(33, "vm", f"{title} started in {now - t0:.0f}s - guest agent running")
                self._on_status(status)

            running = self.provider.is_running(job)
            if running:
                seen_running, not_running_since = True, None
            elif running is False and seen_running:
                not_running_since = not_running_since or now
                if now - not_running_since > CLOSED_GRACE_SECONDS:
                    done, _ = self._read(done_path, MAX_DONE_BYTES)
                    if done is not None:
                        continue
                    return finish(False, "closed", f"{title} was closed before the analysis finished")

            if self.cancel.cancelled and not cancel_sent:
                if first_status is None:
                    return finish(False, "cancelled", f"cancelled while {title} was starting")
                cancel_sent, cancel_deadline = "cancelled", now + CANCEL_GRACE_SECONDS
                self._send_cancel(job)
                ctx.progress(74, "vm", "Stopping the sample in the VM")
            if first_status is None and now - t0 > self.boot_timeout:
                return finish(False, "boot_timeout",
                              f"the guest agent did not start within {self.boot_timeout}s - is the {title} window "
                              f"open and signed in? (vm.boot_timeout)")
            if first_status is not None and not cancel_sent and now - first_status > run_budget:
                cancel_sent, cancel_deadline = "run_timeout", now + CANCEL_GRACE_SECONDS
                self._send_cancel(job)
                log.warning("The VM run exceeded %ss - asking the guest to stop", run_budget)
            if now - last_size_check > 5:
                last_size_check = now
                size = folder_size(job.out_dir)
                if size > self.max_output_mb * 1024 * 1024 and not cancel_sent:
                    cancel_sent, cancel_deadline = "output_limit", now + CANCEL_GRACE_SECONDS
                    self._send_cancel(job)
                    log.warning("The VM wrote more than %d MB - stopping (vm.max_output_mb)", self.max_output_mb)
            if cancel_sent and now > cancel_deadline:
                return finish(False, cancel_sent, f"the guest did not finish after the stop request ({cancel_sent})")
            if first_status is None and now - last_boot_msg >= 5:
                last_boot_msg = now
                ctx.progress(32 + min(1.0, (now - t0) / self.boot_timeout), "vm",
                             f"Waiting for {title} to start ({now - t0:.0f}s)")
            if self.cancel.cancelled:
                time.sleep(self.poll_interval)
            else:
                self.cancel.wait(self.poll_interval)

    def _safe_stop(self, job: VMJob, timeout: float) -> bool:
        try:
            return bool(self.provider.stop(job, timeout=timeout))
        except Exception:
            log.warning("Could not stop %s", self.provider.title, exc_info=True)
            return False

    # ---------------------------------------------------------------- import
    def _copy_log(self, src: Path, name: str) -> None:
        try:
            st = os.lstat(src)
        except OSError:
            return
        from adapt.core.vm.importer import _is_reparse_or_link

        if _is_reparse_or_link(st) or not os.path.isfile(src):
            return
        try:
            with open(src, "rb") as fh:
                data = fh.read(MAX_LOG_COPY_BYTES)
            dest = self.ctx.artifact_path("logs", name)
            dest.write_bytes(data)
            self.ctx.add_artifact("log", dest, f"{self.provider.title}: {name}")
        except OSError:
            log.debug("could not copy %s", src, exc_info=True)

    def _import(self, job: VMJob, result: VMRunResult) -> dict[str, Any]:
        from adapt.core.vm.importer import GuestImporter

        ctx = self.ctx
        info = self.base_info()
        done = result.done or {}
        info.update({"state": result.state, "ok": result.ok, "message": result.message,
                     "boot_seconds": result.boot_seconds, "run_seconds": result.run_seconds,
                     "stopped": result.stopped, "sysmon": _plain(done.get("sysmon")) or {},
                     "defender": _plain(done.get("defender")) or {},
                     "guest": {"environment": _plain(done.get("environment")) or {},
                               "summary": _plain(done.get("summary")) or {},
                               "exit_reason": str(done.get("exit_reason") or "")[:100],
                               "duration_seconds": _number(done.get("duration_seconds"))}})
        self._copy_log(job.out_dir / CONSOLE_LOG, "vm_guest_console.log")
        self._copy_log(job.out_dir / BOOTSTRAP_LOG, "vm_bootstrap.log")
        if result.guest_report is None:
            info["imported"] = None
            return info
        ctx.progress(74, "vm", "Importing the results from the VM")
        prefix = self.provider.guest_paths(job)["out"].rstrip("\\/") + "\\" + RESULT_DIR

        def emit(name: str, status: str, message: str) -> None:
            if self.plugin_status is not None:
                self.plugin_status(name, status, message)

        importer = GuestImporter(ctx, job.out_dir / RESULT_DIR, prefix, max_import_mb=self.max_import_mb,
                                 known_dynamic=self.known_dynamic, emit_status=emit)
        try:
            stats = importer.run(result.guest_report)
        except Exception as exc:
            log.error("Could not import the VM results: %s", exc)
            ctx.report.add_error("vm", f"could not import the results from {self.provider.title}: {exc}",
                                 traceback.format_exc())
            info.update({"imported": None, "ok": False, "message": f"import failed: {exc}"})
            return info
        info["guest_tools"] = stats.pop("guest_tools", {})
        info["imported"] = stats
        return info


def _int(value: Any, default: int) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _number(value: Any) -> Optional[float]:
    """A finite number from untrusted JSON, otherwise None."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        number = float(value)
    except OverflowError:
        return None
    return value if math.isfinite(number) else None


def _plain(value: Any, depth: int = 0) -> Any:
    """Small JSON-safe copy of untrusted data for the report."""
    if depth > 4:
        return None
    if isinstance(value, dict):
        return {str(k)[:100]: _plain(v, depth + 1) for k, v in list(value.items())[:100]}
    if isinstance(value, list):
        return [_plain(v, depth + 1) for v in value[:100]]
    if isinstance(value, str):
        return value[:2000]
    if isinstance(value, float) and not math.isfinite(value):
        return None          # json.loads accepts NaN / Infinity, but they would make report.json invalid JSON
    if isinstance(value, (bool, int, float)) or value is None:
        return value
    return str(value)[:200]
