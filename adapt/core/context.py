"""Per-sample analysis context shared by all plugins."""

from __future__ import annotations

import logging
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Optional

from adapt.core.config import Config
from adapt.core.environment import EnvironmentInfo
from adapt.core.events import EV_PROGRESS, CancelToken, EventBus
from adapt.core.models import AnalysisReport, Artifact, now_iso, ts_to_iso
from adapt.core.tools import ToolLocator
from adapt.core.utils import hash_file, read_file_safely

if TYPE_CHECKING:  # pragma: no cover
    from adapt.core.process_tracker import ProcessTracker
    from adapt.core.whitelist import Whitelist


@dataclass
class AnalysisOptions:
    """High level options for one analysis run (set by the GUI / CLI)."""

    static: bool = True
    dynamic: bool = True
    timeout: int = 60                    # seconds the sample is allowed to run
    baseline_seconds: int = 0            # monitor background activity before execution (noise learning)
    settle_seconds: int = 3              # wait after termination so logs can flush
    exit_grace_seconds: int = 5          # stop early this long after every sample process exited
    kill_after: bool = True              # terminate the process tree at the end
    arguments: str = ""                  # command line arguments for the sample
    execution_method: str = "auto"       # auto | direct | shell | rundll32 | regsvr32 | dotnet | mount | ... (see executor.METHODS)
    dll_export: str = ""                 # export to call for DLLs
    allow_physical_host: bool = False    # permit dynamic analysis outside a VM (dangerous)
    vm_mode: str = ""                    # disposable VM: "" = setting vm.mode | auto | always | never
    rule_types: list[str] = field(default_factory=lambda: ["yara", "sigma", "snort"])
    output_dir: str = ""
    profile: str = "full"                # quick | standard | full (informational)
    entry: str = ""                      # multi-file samples: file to launch (relative path); "" = choose automatically

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ExecutionInfo:
    method: str = ""
    command_line: str = ""
    argv: list[str] = field(default_factory=list)
    cwd: str = ""
    staged_path: str = ""
    root_pid: int = 0
    launcher: str = "executor"
    monitor_start: float = 0.0           # epoch seconds
    baseline_end: float = 0.0
    launch_time: float = 0.0
    end_time: float = 0.0                # when the run window ended (before termination)
    monitor_end: float = 0.0
    exit_reason: str = ""                # timeout | all_exited | cancelled | launch_failed
    error: str = ""
    method_reason: str = ""              # why the launch method was chosen
    notes: list[str] = field(default_factory=list)   # caveats of the launch plan
    entry: str = ""                      # multi-file samples: relative path of the launched file
    container: str = ""                  # disk images: where the image was mounted (e.g. "E:\\")
    staging_dir: str = ""                # folder of this run's staged files (the entry may be in a sub-folder)

    def to_dict(self) -> dict:
        data = asdict(self)
        for key in ("monitor_start", "baseline_end", "launch_time", "end_time", "monitor_end"):
            data[key + "_iso"] = ts_to_iso(data[key])
        return data


class AnalysisContext:
    """Everything a plugin needs while analysing one sample."""

    def __init__(self, *, report: AnalysisReport, config: Config, options: AnalysisOptions,
                 output_dir: Path, environment: EnvironmentInfo, tools: ToolLocator,
                 bus: Optional[EventBus] = None, cancel: Optional[CancelToken] = None,
                 sample_index: int = 0, sample_count: int = 1, artifacts_dir: Optional[Path] = None):
        self.report = report
        self.config = config
        self.options = options
        self.output_dir = Path(output_dir)
        self.artifacts_dir = Path(artifacts_dir) if artifacts_dir else self.output_dir / "artifacts"
        self.rules_dir = self.output_dir / "rules"
        self.environment = environment
        self.tools = tools
        self.bus = bus or EventBus()
        self.cancel = cancel or CancelToken()
        self.sample_index = sample_index
        self.sample_count = sample_count
        self.execution = ExecutionInfo()
        self.tracker: Optional["ProcessTracker"] = None
        #: free-form data exchange between plugins (e.g. parsed PE object, extracted strings)
        self.shared: dict[str, Any] = {}
        self.log = logging.getLogger("adapt.analysis")
        self.started = time.time()
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.artifacts_dir.mkdir(parents=True, exist_ok=True)

    # ---------------------------------------------------------- shortcuts
    @property
    def sample(self):
        return self.report.sample

    @property
    def sample_path(self) -> str:
        return self.report.sample.path

    @property
    def cancelled(self) -> bool:
        return self.cancel.cancelled

    @property
    def is_admin(self) -> bool:
        return self.environment.is_admin

    @property
    def dynamic_ran(self) -> bool:
        return bool(self.execution.root_pid)

    def file_data(self) -> bytes:
        """Sample content, read once and cached (capped at ``general.max_static_read_mb``)."""
        data = self.shared.get("file_data")
        if data is None:
            limit = int(self.config.get("general.max_static_read_mb", 64) or 64) * 1024 * 1024
            data = read_file_safely(self.sample_path, limit)
            self.shared["file_data"] = data
        return data

    @property
    def whitelist(self) -> "Whitelist":
        """Whitelist / noise helper built from the ``whitelist`` config section (cached)."""
        wl = self.shared.get("_whitelist")
        if wl is None:
            from adapt.core.whitelist import Whitelist

            wl = Whitelist(self.config)
            self.shared["_whitelist"] = wl
        return wl

    def artifact_path(self, *parts: str, mkdir_parent: bool = True) -> Path:
        path = self.artifacts_dir.joinpath(*parts)
        if mkdir_parent:
            path.parent.mkdir(parents=True, exist_ok=True)
        return path

    def artifact_dir(self, *parts: str) -> Path:
        path = self.artifacts_dir.joinpath(*parts)
        path.mkdir(parents=True, exist_ok=True)
        return path

    def add_artifact(self, kind: str, path: str | Path, description: str = "", compute_hash: bool = False) -> Artifact:
        p = Path(path)
        size = p.stat().st_size if p.exists() and p.is_file() else 0
        sha = hash_file(p, ("sha256",)).get("sha256", "") if compute_hash and size else ""
        return self.report.add_artifact(Artifact(kind=kind, path=str(p), description=description, size=size, sha256=sha))

    def progress(self, percent: float, stage: str, message: str = "") -> None:
        self.bus.emit(EV_PROGRESS, sample_index=self.sample_index, sample_count=self.sample_count,
                      percent=max(0.0, min(100.0, percent)), stage=stage, message=message,
                      sample=self.report.sample.name)

    def now(self) -> str:
        return now_iso()

    def in_window(self, epoch: float, slack: float = 2.0) -> bool:
        """True if ``epoch`` lies within the monitored execution window."""
        start = self.execution.launch_time or self.execution.monitor_start
        end = self.execution.monitor_end or time.time()
        return bool(start) and (start - slack) <= epoch <= (end + slack)
