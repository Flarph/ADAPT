"""Guest agent: runs the dynamic phase inside a disposable VM.

Started by the provider's logon script inside the VM::

    adapt-cli.exe guest C:\\ADAPT_In\\job.json --out C:\\ADAPT_Out

It installs Sysmon when the host provided it (Windows Sandbox only), runs only
the dynamic monitors on the sample from ``job.json``, writes heartbeats to
``status.json``, the results to ``result\\report.json`` + ``result\\artifacts`` and
finally ``done.json``. Then it shuts the sandbox down. Static analysis,
correlation, signatures, rules and reports happen on the host afterwards.

Safety: the agent refuses to execute anything unless it runs inside a VM
(``--allow-host`` exists for automated tests only) and it only ever shuts down
a Windows Sandbox, never a normal computer.
"""

from __future__ import annotations

import logging
import os
import subprocess
import threading
import time
from pathlib import Path
from typing import Any, Optional

from adapt import APP_NAME, REPORT_FORMAT_VERSION, __version__
from adapt.core.vm.exchange import (CANCEL_FILE, DONE_FILE, MAX_JOB_BYTES, REPORT_FILE, RESULT_DIR, STATE_CANCELLED,
                                    STATE_DONE, STATE_ERROR, STATE_REFUSED, STATE_RUNNING, STATE_STARTING,
                                    STATUS_FILE, bundle_from_job, read_json_limited, validate_job, write_json_atomic)

log = logging.getLogger("adapt.vm.guest")

EXIT_OK = 0
EXIT_BAD_JOB = 2
EXIT_REFUSED = 3
EXIT_ERROR = 4

GUEST_STAGING_DIR = r"%TEMP%\ADAPT_Staging"


class _StatusWriter:
    """Writes ``status.json`` (rate limited) plus a heartbeat every few seconds."""

    def __init__(self, path: Path, min_interval: float = 0.4, heartbeat: float = 2.0):
        self.path = path
        self.min_interval = min_interval
        self.heartbeat = heartbeat
        self.data: dict[str, Any] = {"state": STATE_STARTING, "percent": 0.0, "stage": "starting", "message": "",
                                     "plugins": {}, "pid": os.getpid(), "started": time.time()}
        self._lock = threading.Lock()
        self._last = 0.0
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def update(self, force: bool = False, **fields: Any) -> None:
        with self._lock:
            self.data.update(fields)
            now = time.time()
            if not force and now - self._last < self.min_interval:
                return
            self._write_locked(now)

    def plugin(self, name: str, status: str, message: str = "") -> None:
        with self._lock:
            plugins = self.data.setdefault("plugins", {})
            plugins[str(name)[:80]] = {"status": str(status)[:20], "message": str(message or "")[:300]}

    def _write_locked(self, now: float) -> None:
        self.data["time"] = now
        try:
            write_json_atomic(self.path, self.data)
            self._last = now
        except OSError:  # the host may be reading it right now - the next update will retry
            pass

    def start(self) -> None:
        def beat() -> None:
            while not self._stop.wait(self.heartbeat):
                with self._lock:
                    self._write_locked(time.time())

        self._thread = threading.Thread(target=beat, name="vm-status", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()


def _safe_child(root: Path, rel: str) -> Optional[Path]:
    """``root / rel`` if it stays inside ``root``."""
    if not rel:
        return None
    candidate = (root / rel.replace("/", os.sep)).resolve()
    try:
        candidate.relative_to(root.resolve())
    except ValueError:
        return None
    return candidate


def _install_sysmon(in_dir: Path, job: dict, env, status: _StatusWriter) -> dict:
    spec = job.get("sysmon") or {}
    info: dict[str, Any] = {"provided": bool(spec.get("binary")), "installed": False, "message": ""}
    if not spec.get("binary"):
        info["message"] = "Sysmon was not provided by the host"
        return info
    if env.sysmon_installed:
        info.update(installed=True, message=f"already installed ({env.sysmon_service})")
        return info
    if not env.is_windows_sandbox:
        info["message"] = "Sysmon is only installed automatically inside Windows Sandbox"
        return info
    binary = _safe_child(in_dir, str(spec.get("binary", "")))
    cfg = _safe_child(in_dir, str(spec.get("config", "")))
    if binary is None or not binary.is_file():
        info["message"] = "Sysmon binary missing from the job folder"
        return info
    status.update(force=True, stage="setup", message="Installing Sysmon in the VM")
    from adapt.core.utils import run_command

    args = [str(binary), "-accepteula", "-i"] + ([str(cfg)] if cfg is not None and cfg.is_file() else [])
    res = run_command(args, timeout=120)
    text = (res.stdout or "") + (res.stderr or "")
    info["exit_code"] = res.returncode
    info["output"] = text.strip()[-1500:]
    if res.timed_out:
        info["message"] = "Sysmon installation timed out"
    else:
        from adapt.core.environment import sysmon_status

        installed, service, running = sysmon_status()
        info.update(installed=installed, service=service, running=running,
                    message="installed" if installed else f"installation failed (exit code {res.returncode})")
    log.info("Sysmon in the VM: %s", info["message"])
    return info


def _disable_defender(job: dict, env, status: _StatusWriter) -> dict:
    """Optional (``vm.disable_guest_defender``): turn off Defender's real-time protection inside the sandbox.

    Only ever done inside Windows Sandbox - the change disappears with the VM.
    """
    settings = job.get("guest") if isinstance(job.get("guest"), dict) else {}
    info: dict[str, Any] = {"requested": bool(settings.get("disable_defender")), "disabled": False, "message": ""}
    if not info["requested"]:
        return info
    if not (env.is_windows_sandbox and env.is_vm):
        info["message"] = "Defender settings are only changed inside Windows Sandbox"
        return info
    status.update(force=True, stage="setup", message="Turning off Microsoft Defender inside the VM")
    from adapt.core.utils import run_powershell

    staging = os.path.expandvars(GUEST_STAGING_DIR).replace("'", "''")
    script = (
        "try { Set-MpPreference -DisableRealtimeMonitoring $true -DisableBehaviorMonitoring $true "
        "-DisableIOAVProtection $true -DisableScriptScanning $true -DisableBlockAtFirstSeen $true "
        "-MAPSReporting Disabled -SubmitSamplesConsent NeverSend -ErrorAction Stop } "
        "catch { Write-Output ('ERROR=' + $_.Exception.Message) }; "
        f"Add-MpPreference -ExclusionPath 'C:\\ADAPT_In','C:\\ADAPT_Out','{staging}' -ErrorAction SilentlyContinue; "
        "Start-Sleep -Seconds 2; "
        "$s = Get-MpComputerStatus -ErrorAction SilentlyContinue; "
        "if ($s) { Write-Output ('RTP=' + $s.RealTimeProtectionEnabled) } else { Write-Output 'RTP=unknown' }")
    res = run_powershell(script, timeout=90)
    text = ((res.stdout or "") + (res.stderr or "")).strip()
    info["output"] = text[-1000:]
    if "RTP=False" in text:
        info.update(disabled=True, message="real-time protection turned off inside the VM")
    elif "RTP=unknown" in text:
        info.update(disabled=True, message="Defender is not active inside the VM")
    else:
        info["message"] = ("could not turn off real-time protection inside the VM (Tamper Protection?) - known "
                           "malware may be quarantined before it runs")
    log.info("Defender in the VM: %s", info["message"])
    return info


def _write_done(out: Path, state: str, message: str, **extra: Any) -> None:
    from adapt.core.models import now_iso

    data = {"state": state, "ok": state == STATE_DONE, "message": message, "finished": now_iso(),
            "tool_version": __version__}
    data.update(extra)
    write_json_atomic(out / DONE_FILE, data)


def _shutdown_sandbox() -> bool:
    """Power off the Windows Sandbox (the VM is discarded). Never called on a normal computer."""
    try:
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        system_root = os.environ.get("SystemRoot", r"C:\Windows")
        subprocess.Popen([os.path.join(system_root, "System32", "shutdown.exe"), "/s", "/t", "3", "/f"],
                         creationflags=flags, close_fds=True)
        return True
    except Exception as exc:  # pragma: no cover - best effort
        log.warning("Could not shut the sandbox down: %s", exc)
        return False


def _summary(report) -> dict:
    net = report.network
    return {"processes": len(report.processes), "commands": len(report.commands), "registry": len(report.registry),
            "files": len(report.files), "dns": len(net.dns), "http": len(net.http), "tls": len(net.tls),
            "connections": len(net.connections), "artifacts": len(report.artifacts), "errors": len(report.errors)}


def run_guest(job_path: str, out_dir: str, allow_host: bool = False, verbose: bool = False) -> int:
    """Entry point of ``adapt-cli guest``. Returns the process exit code."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    status = _StatusWriter(out / STATUS_FILE)
    status.update(force=True, message="Guest agent started")
    status.start()

    from adapt.core.environment import detect_environment

    env = detect_environment()
    shutdown_allowed = bool(env.is_windows_sandbox and env.is_vm)
    job: Optional[dict] = None
    code = EXIT_ERROR
    try:
        job_file = Path(job_path)
        try:
            job = validate_job(read_json_limited(job_file, MAX_JOB_BYTES))
        except Exception as exc:
            status.update(force=True, state=STATE_ERROR, message=f"invalid job: {exc}")
            _write_done(out, STATE_ERROR, f"invalid job file: {exc}", shutdown=shutdown_allowed)
            return EXIT_BAD_JOB
        if not env.is_vm and not allow_host:
            msg = ("refusing to run: this computer does not look like a virtual machine. The guest agent only "
                   "runs inside a disposable VM.")
            code = EXIT_REFUSED
            status.update(force=True, state=STATE_REFUSED, message=msg)
            _write_done(out, STATE_REFUSED, msg, shutdown=False)
            return EXIT_REFUSED
        code = _run_job(job, job_file.parent, out, env, status, allow_host, verbose)
        return code
    except Exception as exc:  # pragma: no cover - last line of defence
        import traceback

        log.exception("Guest agent failed")
        status.update(force=True, state=STATE_ERROR, message=str(exc))
        try:
            _write_done(out, STATE_ERROR, f"guest agent failed: {exc}", details=traceback.format_exc()[-4000:],
                        shutdown=shutdown_allowed and bool((job or {}).get("shutdown_when_done", True)))
        except Exception:
            pass
        return EXIT_ERROR
    finally:
        status.stop()
        if shutdown_allowed and bool((job or {}).get("shutdown_when_done", True)) and code != EXIT_REFUSED:
            logging.shutdown()
            _shutdown_sandbox()


def _run_job(job: dict, in_dir: Path, out: Path, env, status: _StatusWriter, allow_host: bool, verbose: bool) -> int:
    import yaml

    from adapt.core.config import Config
    from adapt.core.context import AnalysisContext, AnalysisOptions
    from adapt.core.environment import detect_environment
    from adapt.core.events import EV_PLUGIN_STATUS, EV_PROGRESS, CancelToken, EventBus
    from adapt.core.filetypes import identify
    from adapt.core.logsetup import LOG_FORMAT, setup_logging
    from adapt.core.models import AnalysisReport, Sample, now_iso
    from adapt.core.pipeline import AnalysisPipeline
    from adapt.core.tools import ToolLocator
    from adapt.core.utils import hash_file

    shutdown = bool(job.get("shutdown_when_done", True)) and env.is_windows_sandbox and env.is_vm

    # ------------------------------------------------------------ config
    guest_dir = out / "guest"
    guest_dir.mkdir(parents=True, exist_ok=True)
    data = dict(job.get("config") or {})
    dyn = data.get("dynamic") if isinstance(data.get("dynamic"), dict) else {}
    dyn = dict(dyn)
    dyn["staging_dir"] = GUEST_STAGING_DIR
    data["dynamic"] = dyn
    cfg_path = guest_dir / "config.yaml"
    with open(cfg_path, "w", encoding="utf-8") as fh:
        yaml.safe_dump(data, fh, sort_keys=False, allow_unicode=True)
    config = Config(user_file=cfg_path)
    level = "DEBUG" if verbose else str(config.get("general.log_level", "INFO") or "INFO")
    setup_logging(level, console=True)
    log.info("%s %s guest agent - job %s", APP_NAME, __version__, job.get("run_id"))

    # ------------------------------------------------------------ sysmon
    sysmon = _install_sysmon(in_dir, job, env, status)
    if sysmon.get("installed") and not env.sysmon_installed:
        detect_environment.cache_clear()
        env = detect_environment()
    defender = _disable_defender(job, env, status)

    def fail(msg: str) -> int:
        status.update(force=True, state=STATE_ERROR, message=msg)
        _write_done(out, STATE_ERROR, msg, sysmon=sysmon, defender=defender, shutdown=shutdown)
        return EXIT_ERROR

    av_hint = "" if defender.get("disabled") else " - see the vm.disable_guest_defender setting"

    # ------------------------------------------------------------ sample
    spec = job["sample"]
    sample_path = _safe_child(in_dir, str(spec["file"]))
    if sample_path is None or not sample_path.is_file():
        return fail("the sample is missing from the job folder (removed by antivirus in the VM?)" + av_hint)
    try:
        hashes = hash_file(sample_path, ("md5", "sha1", "sha256"))
        with open(sample_path, "rb") as fh:
            head = fh.read(65536)
    except OSError as exc:
        return fail(f"cannot read the sample inside the VM (blocked by antivirus in the VM?): {exc}{av_hint}")
    expected = str(spec.get("sha256") or "").lower()
    if expected and hashes.get("sha256", "").lower() != expected:
        return fail("the sample inside the VM does not match the host's SHA-256")
    bundle = None
    if isinstance(job.get("bundle"), dict):     # a multi-file sample: every file must have arrived intact
        bundle_root = _safe_child(in_dir, str(job["bundle"].get("root") or ""))
        if bundle_root is None or not bundle_root.is_dir():
            return fail("the files of the multi-file sample are missing from the job folder" + av_hint)
        bundle = bundle_from_job(job["bundle"], bundle_root)
        for member in bundle.files:
            member_path = _safe_child(bundle_root, member.path)
            if member_path is None or not member_path.is_file():
                return fail(f"{member.path} of the multi-file sample is missing from the job folder (removed by "
                            f"antivirus in the VM?){av_hint}")
            if not member.sha256:
                continue
            unreadable = f"cannot read {member.path} inside the VM (blocked by antivirus in the VM?): "
            try:
                digest = hash_file(member_path, ("sha256",)).get("sha256", "")
                if not digest:                  # hash_file() returns nothing for a file it cannot open: why?
                    with open(member_path, "rb") as fh:
                        fh.read(1)
            except OSError as exc:
                return fail(f"{unreadable}{exc}{av_hint}")
            if not digest:
                return fail(f"{unreadable}the file could not be read{av_hint}")
            if digest.lower() != member.sha256.lower():
                return fail(f"{member.path} inside the VM does not match the host's SHA-256")

    # ------------------------------------------------------------ options
    fields = AnalysisOptions.__dataclass_fields__
    raw_opts = job.get("options") or {}
    options = AnalysisOptions(**{k: v for k, v in raw_opts.items() if k in fields})
    options.static, options.dynamic, options.output_dir = False, True, ""
    options.vm_mode = "never"
    options.allow_physical_host = bool(allow_host)

    sample = Sample(path=str(sample_path), name=str(spec.get("name") or sample_path.name),
                    size=int(spec.get("size") or sample_path.stat().st_size),
                    md5=hashes.get("md5", ""), sha1=hashes.get("sha1", ""), sha256=hashes.get("sha256", ""),
                    file_type=str(spec.get("file_type") or ""), category=str(spec.get("category") or "unknown"),
                    extension=str(spec.get("extension") or sample_path.suffix.lower()),
                    mime=str(spec.get("mime") or ""))
    report = AnalysisReport(sample=sample, report_version=REPORT_FORMAT_VERSION, bundle=bundle)
    report.meta = {"tool": APP_NAME, "tool_version": __version__,
                   "analysis_id": str(job.get("analysis_id") or job.get("run_id") or ""),
                   "started": now_iso(), "host": env.to_dict(), "options": options.to_dict(),
                   "file_type": dict(job.get("file_type") or {}), "vm_guest": True}

    bus = EventBus()
    cancel = CancelToken()

    def on_event(event: str, payload: dict) -> None:
        if event == EV_PROGRESS:
            status.update(state=STATE_RUNNING, percent=float(payload.get("percent") or 0),
                          stage=str(payload.get("stage") or ""), message=str(payload.get("message") or ""))
        elif event == EV_PLUGIN_STATUS:
            status.plugin(str(payload.get("plugin") or ""), str(payload.get("status") or ""),
                          str(payload.get("message") or ""))

    bus.subscribe(on_event)

    pipeline = AnalysisPipeline(config, bus=bus, cancel=cancel, environment=env)
    tools = ToolLocator(config)
    ctx = AnalysisContext(report=report, config=config, options=options, output_dir=out / RESULT_DIR,
                          environment=env, tools=tools, bus=bus, cancel=cancel)
    ctx.shared["file_head"] = head
    ctx.shared["filetype"] = identify(sample_path, head)
    ctx.shared["pe_exports"] = [str(e) for e in (job.get("pe_exports") or [])]
    report.meta["tools"] = {name: path for name, path in tools.detect_all().items()}

    file_handler = logging.FileHandler(ctx.artifact_path("logs", "vm_guest.log"), encoding="utf-8")
    file_handler.setLevel(logging.DEBUG)
    file_handler.setFormatter(logging.Formatter(LOG_FORMAT))
    root_logger = logging.getLogger("adapt")
    root_logger.addHandler(file_handler)

    # The host asks for a stop by creating in\cancel.flag. The watcher is started inside the try so the finally
    # always stops it - an error while setting up above must not leave it polling for the rest of the process.
    stop_watch = threading.Event()

    def watch_cancel() -> None:
        flag = in_dir / CANCEL_FILE
        while not stop_watch.wait(0.5):
            if flag.exists():
                log.warning("The host asked to stop the run")
                status.update(force=True, message="Stop requested by the host")
                cancel.cancel()
                return

    watcher: Optional[threading.Thread] = None
    started = time.time()
    try:
        watcher = threading.Thread(target=watch_cancel, name="vm-cancel", daemon=True)
        watcher.start()
        status.update(force=True, state=STATE_RUNNING, percent=31, stage="dynamic", message="Dynamic analysis")
        pipeline.run_dynamic_phase(ctx)
        report.meta["finished"] = now_iso()
        report.meta["duration_seconds"] = round(time.time() - started, 2)
        write_json_atomic(out / RESULT_DIR / REPORT_FILE, report.to_dict())
    finally:
        stop_watch.set()
        if watcher is not None and watcher.is_alive():
            watcher.join(timeout=2)     # so it cannot rewrite status.json after the final status below
        root_logger.removeHandler(file_handler)
        file_handler.close()

    state = STATE_CANCELLED if cancel.cancelled else STATE_DONE
    execution = report.dynamic.get("execution") or {}
    message = "dynamic analysis finished" if state == STATE_DONE else "stopped by the host"
    if execution.get("skipped"):
        message = f"dynamic analysis skipped in the VM: {execution.get('reason', '')}"
    guest_env = {k: getattr(env, k, None) for k in ("hostname", "username", "os_name", "os_version", "architecture",
                                                     "is_admin", "is_vm", "vm_type", "is_windows_sandbox",
                                                     "sysmon_installed", "sysmon_running", "frozen")}
    status.update(force=True, state=state, percent=75, stage="collect", message=message)
    _write_done(out, state, message, report=f"{RESULT_DIR}/{REPORT_FILE}", summary=_summary(report),
                environment=guest_env, sysmon=sysmon, defender=defender,
                exit_reason=str(execution.get("exit_reason") or ""),
                duration_seconds=round(time.time() - started, 2), shutdown=shutdown)
    log.info("Guest agent finished: %s", message)
    return EXIT_OK
