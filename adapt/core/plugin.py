"""Plugin base classes.

Everything ADAPT does is implemented as a plugin. To add a feature, create a
module that defines a subclass of one of the classes below and drop it into
``adapt/plugins/<category>/`` (built-in) or into the external ``plugins``
folder next to ADAPT.exe (no rebuild required). Plugins are discovered
automatically by :class:`adapt.core.registry.PluginManager`.

Execution phases for every sample::

    static  ->  dynamic (monitors around sample execution)  ->  post  ->
    (signatures, evaluated by the signature engine post-processor)  ->
    rules  ->  report

Minimal example::

    from adapt.core.plugin import StaticAnalyzer, PluginOption

    class EntropyAlarm(StaticAnalyzer):
        name = "entropy_alarm"
        title = "Entropy alarm"
        description = "Flags files with very high entropy"
        options = [PluginOption("threshold", "float", 7.5, "Entropy threshold")]

        def run(self, ctx):
            ent = ctx.report.static.get("fileinfo", {}).get("entropy", 0)
            ctx.report.static[self.name] = {"high": ent > self.opt("threshold")}
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, ClassVar, Optional

if TYPE_CHECKING:  # pragma: no cover
    from adapt.core.config import Config
    from adapt.core.context import AnalysisContext
    from adapt.core.models import Finding, GeneratedRule


CATEGORY_STATIC = "static"
CATEGORY_DYNAMIC = "dynamic"
CATEGORY_POST = "post"
CATEGORY_SIGNATURE = "signature"
CATEGORY_RULES = "rules"
CATEGORY_REPORT = "report"

CATEGORIES = (
    CATEGORY_STATIC,
    CATEGORY_DYNAMIC,
    CATEGORY_POST,
    CATEGORY_SIGNATURE,
    CATEGORY_RULES,
    CATEGORY_REPORT,
)

CATEGORY_TITLES = {
    CATEGORY_STATIC: "Static analysis",
    CATEGORY_DYNAMIC: "Dynamic monitors",
    CATEGORY_POST: "Post-processing",
    CATEGORY_SIGNATURE: "Behaviour signatures",
    CATEGORY_RULES: "Rule generators",
    CATEGORY_REPORT: "Reports",
}


@dataclass
class PluginOption:
    """Declarative plugin option.

    Options are stored in the configuration under ``plugins.<plugin>.<key>``
    and rendered automatically in the GUI settings dialog.

    ``type`` is one of ``bool``, ``int``, ``float``, ``str``, ``choice``,
    ``path`` (file), ``dir`` (folder) or ``list`` (list of strings).
    """

    key: str
    type: str
    default: Any
    label: str = ""
    description: str = ""
    choices: list[Any] = field(default_factory=list)
    minimum: Optional[float] = None
    maximum: Optional[float] = None

    @property
    def display_label(self) -> str:
        return self.label or self.key.replace("_", " ").capitalize()


class PluginUnavailable(Exception):
    """Raise from a plugin to signal that it cannot run in this environment.

    The plugin status becomes ``unavailable`` (missing tool, missing rights...).
    """


class PluginSkipped(Exception):
    """Raise from any plugin method to skip the plugin for the current sample.

    The plugin status becomes ``skipped`` with the exception text as message.
    Use it for decisions that can only be taken at run time (e.g. the sample
    exceeds a configured size limit, nothing was captured). It is neither an
    error nor an environment problem. A dynamic monitor that raises it from
    ``start()`` receives no further life-cycle calls.
    """


class Plugin:
    """Base class of every plugin."""

    #: unique identifier (also used as config key ``plugins.<name>``)
    name: ClassVar[str] = ""
    #: human readable name
    title: ClassVar[str] = ""
    description: ClassVar[str] = ""
    category: ClassVar[str] = ""
    #: execution order inside the category (lower runs first)
    order: ClassVar[int] = 100
    enabled_by_default: ClassVar[bool] = True
    #: plugin only works with administrative rights (skipped otherwise)
    requires_admin: ClassVar[bool] = False
    version: ClassVar[str] = "1.0"
    author: ClassVar[str] = "ADAPT"
    options: ClassVar[list[PluginOption]] = []

    def __init__(self, config: "Config"):
        self.config = config
        self.log = logging.getLogger(f"adapt.plugin.{self.name or type(self).__name__}")

    # ----------------------------------------------------------- options
    def opt(self, key: str, default: Any = None) -> Any:
        """Return a plugin option (config value, else declared default, else ``default``)."""
        value = self.config.get(f"plugins.{self.name}.{key}", None)
        if value is not None:
            return value
        for option in self.options:
            if option.key == key:
                return option.default
        return default

    def set_opt(self, key: str, value: Any) -> None:
        self.config.set(f"plugins.{self.name}.{key}", value)

    @property
    def enabled(self) -> bool:
        return self.config.plugin_enabled(self.name, self.enabled_by_default)

    # ----------------------------------------------------- availability
    def check_available(self, ctx: Optional["AnalysisContext"] = None) -> tuple[bool, str]:
        """Return ``(available, reason)``. Override to check external tools/deps."""
        return True, ""

    def applies_to(self, ctx: "AnalysisContext") -> bool:
        """Return False to silently skip the plugin for this sample."""
        return True

    def describe(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "title": self.title or self.name,
            "description": self.description,
            "category": self.category,
            "order": self.order,
            "version": self.version,
            "author": self.author,
            "requires_admin": self.requires_admin,
            "enabled": self.enabled,
            "options": [o.__dict__ for o in self.options],
        }

    def __repr__(self) -> str:  # pragma: no cover
        return f"<{type(self).__name__} {self.category}:{self.name}>"


class StaticAnalyzer(Plugin):
    """Analyses the sample without executing it."""

    category = CATEGORY_STATIC

    def run(self, ctx: "AnalysisContext") -> None:  # pragma: no cover - abstract
        raise NotImplementedError


class DynamicMonitor(Plugin):
    """Observes the system while the sample executes.

    Life-cycle (all methods optional)::

        start(ctx)            before the sample is launched (baselines, captures)
        launch(ctx, argv, cwd) only for the single plugin whose wants_to_launch()
                              returns True (e.g. Frida API tracer); must return PID
        on_launched(ctx, pid) right after the sample's root process started
        tick(ctx, elapsed)    about once per second while the sample runs
        before_terminate(ctx) just before ADAPT kills the process tree
                              (memory dumps, handle enumeration, ...)
        stop(ctx)             after the process tree has been terminated
        collect(ctx)          parse captured data and populate ctx.report

    ``ctx.tracker`` (:class:`adapt.core.process_tracker.ProcessTracker`) knows
    which PIDs belong to the sample's process tree. A ``launch`` implementation
    should create the sample suspended and call ``ctx.tracker.attach(pid)``
    before resuming it, so that even short-lived children are recorded (see
    ``executor.launch(plan, on_created=...)``).
    """

    category = CATEGORY_DYNAMIC

    def start(self, ctx: "AnalysisContext") -> None:
        pass

    def wants_to_launch(self, ctx: "AnalysisContext") -> bool:
        return False

    def launch(self, ctx: "AnalysisContext", argv: list[str], cwd: str) -> int:  # pragma: no cover
        raise NotImplementedError

    def on_launched(self, ctx: "AnalysisContext", pid: int) -> None:
        pass

    def tick(self, ctx: "AnalysisContext", elapsed: float) -> None:
        pass

    def before_terminate(self, ctx: "AnalysisContext") -> None:
        pass

    def stop(self, ctx: "AnalysisContext") -> None:
        pass

    def collect(self, ctx: "AnalysisContext") -> None:
        pass


class PostProcessor(Plugin):
    """Runs after static and dynamic analysis (correlation, enrichment, scoring)."""

    category = CATEGORY_POST

    def run(self, ctx: "AnalysisContext") -> None:  # pragma: no cover - abstract
        raise NotImplementedError


class Signature(Plugin):
    """Code-based behaviour signature evaluated by the signature engine.

    For simple pattern matching prefer YAML signatures (``signatures/*.yaml``).
    """

    category = CATEGORY_SIGNATURE
    severity: ClassVar[int] = 5
    mitre: ClassVar[list[str]] = []
    signature_category: ClassVar[str] = ""

    def evaluate(self, ctx: "AnalysisContext") -> list["Finding"]:  # pragma: no cover - abstract
        raise NotImplementedError

    def finding(self, evidence: list[str], description: str = "", severity: Optional[int] = None,
                finding_id: Optional[str] = None) -> "Finding":
        from adapt.core.models import Finding

        return Finding(
            id=finding_id or f"SIG-{self.name}",
            name=self.title or self.name,
            description=description or self.description,
            severity=self.severity if severity is None else severity,
            category=self.signature_category,
            mitre=list(self.mitre),
            evidence=list(evidence),
            source=self.name,
        )


class RuleGenerator(Plugin):
    """Creates detection rules from the analysis report."""

    category = CATEGORY_RULES
    #: rule type identifier(s) produced by this generator
    rule_type: ClassVar[str] = ""
    file_extension: ClassVar[str] = ".txt"
    #: multi-file samples: also call :meth:`generate` for every other file that got its own static pass
    #: (``ctx.report`` then describes that file; its rules get ``extra["bundle_file"]``). Useful for
    #: content-based rules such as YARA; behaviour-based rules (Sigma, Snort) describe the whole run once.
    per_file: ClassVar[bool] = False

    def generate(self, ctx: "AnalysisContext") -> list["GeneratedRule"]:  # pragma: no cover - abstract
        raise NotImplementedError

    def render_file(self, rules: list["GeneratedRule"], header: str = "") -> str:
        """Combine rules into one file (override for formats that need a special layout)."""
        parts = [header.rstrip()] if header else []
        parts.extend(r.content.rstrip() for r in rules)
        return "\n\n".join(parts) + "\n"

    def output_files(self, rules: list["GeneratedRule"]) -> dict[str, list["GeneratedRule"]]:
        """Map ``file suffix -> rules``. Default: one file using ``file_extension``."""
        return {self.file_extension: rules} if rules else {}


class Reporter(Plugin):
    """Writes the analysis report in some format."""

    category = CATEGORY_REPORT

    def write(self, ctx: "AnalysisContext") -> list[str]:  # pragma: no cover - abstract
        """Write the report for one sample; return list of written file paths."""
        raise NotImplementedError

    def write_batch(self, contexts: list["AnalysisContext"], out_dir: str) -> list[str]:
        """Optional: write a summary for a batch of samples."""
        return []


PLUGIN_BASES = (StaticAnalyzer, DynamicMonitor, PostProcessor, Signature, RuleGenerator, Reporter)
