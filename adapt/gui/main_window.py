"""Main window of the ADAPT GUI: sample queue, analysis options, live progress/log and results.

Long-running work never blocks the GUI thread: analyses and re-processing run in
:class:`~adapt.gui.worker.PipelineThread`; environment/tool/plugin detection and
report parsing use :func:`~adapt.gui.tasks.run_in_background`.

Safety: samples in the queue are never opened or executed by the GUI (only shown
in Explorer); drops are accepted as *copy* only (a Shift-drag "move" could make
Explorer delete the source file); dynamic analysis on a physical host needs an
explicit confirmation that applies to the current run only and is never saved.

Multi-file samples: a folder (or a group of selected files) can be queued as ONE sample
whose files are analysed together (:class:`~adapt.core.bundle.BundleSpec`); the setting
``bundle.folder_mode`` decides or the user is asked. The file that is launched is chosen
automatically or with "Choose entry point..." in the queue's context menu.
"""

from __future__ import annotations

import dataclasses
import hashlib
import logging
import os
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any, Optional

from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtGui import QAction, QActionGroup, QKeySequence, QPainter
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFormLayout,
    QFrame,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMenu,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QSpinBox,
    QSplitter,
    QStyle,
    QTabWidget,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from adapt import APP_FULL_NAME, APP_NAME, __version__
from adapt.core import paths
from adapt.core.bundle import BundleError, BundleSpec
from adapt.gui import theme
from adapt.gui.dialogs import (FOLDER_MODE_BUNDLE, FOLDER_MODE_SEPARATE, EntryPointDialog, GuideDialog, PluginsDialog,
                               ReprocessDialog, ToolsDialog, ask_folder_mode, ask_physical_host, environment_summary,
                               find_plugin_guide, show_about)
from adapt.gui.report_view import ReportView
from adapt.gui.settings_dialog import SettingsDialog, _guard_wheel
from adapt.gui.tasks import run_in_background, wait_all
from adapt.gui.toolscan import ToolResults, detect_tools
from adapt.gui.widgets import (Column, DataTable, LogView, PathEdit, ask_yes_no, copy_to_clipboard, human_size,
                               is_offscreen, muted_label, open_local_path, reveal_in_explorer, show_message)
from adapt.gui.worker import ANSWER_CANCEL, MODE_REPROCESS, PipelineThread

log = logging.getLogger("adapt.gui.main")

try:
    from adapt.cli import RULE_TYPES
except Exception:  # pragma: no cover - defensive
    RULE_TYPES = ("yara", "sigma", "snort")

MAX_FOLDER_FILES = 10000
RULE_TITLES = {"yara": "YARA", "sigma": "Sigma", "snort": "Snort"}
#: tooltip text that replaces the short description of a launch method (adapt.core.executor.METHODS)
METHOD_HINTS = {
    "auto": ("Chosen from the file type: programs run directly; DLLs through rundll32, regsvr32, control or a "
             ".NET loader depending on their exports; scripts through their interpreter; MSI packages through "
             "msiexec; registry and INF files are imported/installed; disk images are mounted and the program "
             "inside is started. The complete table: adapt-cli methods"),
}


def method_choices() -> list[tuple[str, str]]:
    """``(name, tooltip)`` of every launch method, including methods registered by plugins."""
    try:
        from adapt.core import executor

        methods = dict(executor.METHODS)
    except Exception:  # pragma: no cover - defensive
        methods = {"auto": "Choose from the file type", "direct": "Run the executable"}
    return [(name, METHOD_HINTS.get(name) or str(description or name)) for name, description in methods.items()]


EXEC_METHODS = tuple(name for name, _hint in method_choices())  # built-in methods (compatibility)

STATUS_QUEUED = "queued"
STATUS_RUNNING = "running"
STATUS_DONE = "done"
STATUS_CANCELLED = "cancelled"
STATUS_ERROR = "error"
STATUS_MISSING = "missing"

_SUBTITLE = APP_FULL_NAME.split(" - ", 1)[-1] if " - " in APP_FULL_NAME else APP_FULL_NAME


def path_key(path: str) -> str:
    """Normalised identity of a file path (case-insensitive on Windows)."""
    try:
        return os.path.normcase(os.path.realpath(path))
    except (OSError, ValueError):
        return os.path.normcase(os.path.abspath(path))


def _int(value: Any, default: int) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _clean_path(text: Any) -> str:
    value = str(text or "").strip().strip('"').strip()
    return os.path.expandvars(os.path.expanduser(value)) if value else ""


def _set_label_role(label: QLabel, role: str) -> None:
    """Switch a label between mutedLabel / warningLabel / errorLabel styling."""
    if label.objectName() == role:
        return
    label.setObjectName(role)
    style = label.style()
    style.unpolish(label)
    style.polish(label)
    label.update()


# ---------------------------------------------------------------- background helpers (worker threads)
def _detect_environment():
    from adapt.core.environment import detect_environment

    return detect_environment()


def _detect_tools(config) -> ToolResults:
    return detect_tools(config)


def _detect_vm(config) -> dict:
    """Availability of the disposable VM provider (Windows Sandbox) - may take a few seconds."""
    from adapt.core import vm

    return vm.availability_summary(config)


def _discover_plugins(config):
    from adapt.core.registry import PluginManager

    manager = PluginManager(config)
    manager.discover()
    return manager


def _inspect_bundle(spec: BundleSpec, config) -> tuple:
    """Hash and identify the files of a multi-file sample WITHOUT an explicit entry file (worker thread):
    ``(SampleBundle with the automatic entry choice, ranked entry candidates)``. Nothing is executed."""
    from adapt.core import bundle as bundles

    sample, _warnings = bundles.collect(spec, bundles.CollectLimits.from_config(config))
    return sample, bundles.rank_entries(sample.files, Path(sample.root))


# ==========================================================================
# sample queue
# ==========================================================================


class SampleEntry:
    """One queued sample and the state of its latest analysis.

    A sample is a file - or several files analysed together (``spec``: a folder or a group of files, see
    :class:`~adapt.core.bundle.BundleSpec`); then ``path`` is the folder that holds them.
    """

    def __init__(self, path: str, spec: Optional[BundleSpec] = None, *, file_count: int = 0,
                 size: Optional[int] = None):
        self.spec = spec
        self.path = os.path.abspath(spec.root if spec is not None else path)
        #: identity of the sample's location - what the pipeline reports as "source"
        self.match_key = path_key(self.path)
        self.key = self.match_key
        if spec is not None and spec.files:  # a group of files: the same folder may hold other groups
            listed = "\n".join(sorted(f.lower() for f in spec.files))
            self.key += "|" + hashlib.sha256(listed.encode("utf-8", "replace")).hexdigest()[:12]
        self.name = (spec.display_name if spec is not None else "") or os.path.basename(self.path) or self.path
        self.file_count = 1 if spec is None else int(file_count or len(spec.files) or 0)
        if size is None and spec is None:
            try:
                size = os.path.getsize(self.path)
            except OSError:
                size = None
        self.size: Optional[int] = size
        self.item: Optional[QTreeWidgetItem] = None
        self.reset()

    def reset(self) -> None:
        self.status = STATUS_QUEUED
        self.stage = ""
        self.verdict = ""
        self.score: Any = None
        self.output_dir = ""
        self.html_report = ""
        self.error = ""
        self.report_obj: Any = None
        self.resolved_entry = ""  # file the latest analysis launched (multi-file samples)
        self.resolved_files = 0  # files of the latest analysis (a ZIP archive is unpacked into several)

    # ------------------------------------------------------------ multi-file samples
    @property
    def is_bundle(self) -> bool:
        return self.spec is not None

    def exists(self) -> bool:
        return os.path.isdir(self.path) if self.spec is not None else os.path.isfile(self.path)

    def sample_input(self) -> Any:
        """What the pipeline analyses: the file path, or a copy of the multi-file sample's spec."""
        if self.spec is None:
            return self.path
        return dataclasses.replace(self.spec, files=list(self.spec.files), archive=dict(self.spec.archive or {}))

    def display_name(self) -> str:
        if self.spec is None:
            return self.name
        count = self.file_count
        return f"{self.name} ({count} file{'' if count == 1 else 's'})" if count else f"{self.name} (folder)"

    def tooltip(self) -> str:
        lines = [self.path]
        spec = self.spec
        if spec is None:
            if self.resolved_files > 1:
                lines.append(f"Unpacked and analysed as one sample of {self.resolved_files} files"
                             + (f" \u2013 entry file: {self.resolved_entry}" if self.resolved_entry else ""))
            return "\n".join(lines)
        if spec.files:
            shown = ", ".join(spec.files[:8]) + (", \u2026" if len(spec.files) > 8 else "")
            lines.append(f"{len(spec.files)} selected files analysed together as one sample: {shown}")
        else:
            what = f"{self.file_count} files" if self.file_count else "The files"
            lines.append(f"{what} of this folder (including sub-folders) analysed together as one sample")
        if spec.entry:
            lines.append(f"Entry file: {spec.entry} (chosen)")
        else:
            lines.append("Entry file: chosen automatically"
                         + (f" \u2013 latest analysis: {self.resolved_entry}" if self.resolved_entry else ""))
        lines.append("Right-click \u2192 Choose entry point\u2026 to launch another file")
        return "\n".join(lines)

    @property
    def report_path(self) -> str:
        return os.path.join(self.output_dir, "report.json") if self.output_dir else ""

    def has_report(self) -> bool:
        return bool(self.output_dir) and os.path.isfile(self.report_path)

    def is_finished(self) -> bool:
        return self.status in (STATUS_DONE, STATUS_CANCELLED) and (self.has_report() or self.report_obj is not None)

    def status_text(self) -> str:
        if self.status == STATUS_RUNNING:
            return f"running \u00b7 {self.stage}" if self.stage else "running\u2026"
        if self.status == STATUS_DONE:
            return (self.verdict or "done").upper()
        if self.status == STATUS_CANCELLED:
            return "cancelled (partial report)" if self.output_dir else "cancelled"
        if self.status == STATUS_ERROR:
            return f"error: {self.error}" if self.error else "error"
        if self.status == STATUS_MISSING:
            return "folder not found" if self.spec is not None else "file not found"
        return "queued"

    def color_key(self) -> Optional[str]:
        if self.status == STATUS_DONE:
            return theme.verdict_key(self.verdict)
        return {STATUS_QUEUED: "muted", STATUS_RUNNING: "running", STATUS_CANCELLED: "warning",
                STATUS_ERROR: "error", STATUS_MISSING: "error"}.get(self.status)


class QueueWidget(QTreeWidget):
    """Sample list accepting dropped files/folders (always as a *copy* action)."""

    paths_dropped = Signal(list)
    delete_requested = Signal()

    COLUMNS = ("Sample", "Status", "Score", "Size", "Folder")
    EMPTY_TEXT = "Drop files or folders here\nor use Add files\u2026 / Add folder\u2026"

    def __init__(self, parent: Optional[QWidget] = None):
        super().__init__(parent)
        self.setColumnCount(len(self.COLUMNS))
        self.setHeaderLabels(list(self.COLUMNS))
        self.setRootIsDecorated(False)
        self.setUniformRowHeights(True)
        self.setAlternatingRowColors(True)
        self.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.setDragDropMode(QAbstractItemView.DragDropMode.DropOnly)
        self.setAcceptDrops(True)
        self.viewport().setAcceptDrops(True)
        self.setDropIndicatorShown(False)
        self.setSortingEnabled(False)  # queue order = analysis order
        self.setTextElideMode(Qt.TextElideMode.ElideMiddle)
        self.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        header = self.header()
        header.setStretchLastSection(True)
        header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        for column, width in enumerate((180, 150, 46, 70)):
            self.setColumnWidth(column, width)

    # ------------------------------------------------------------ drag & drop
    @staticmethod
    def local_paths(mime) -> list[str]:
        if mime is None or not mime.hasUrls():
            return []
        out = []
        for url in mime.urls():
            if url.isLocalFile():
                local = url.toLocalFile()
                if local:
                    out.append(os.path.normpath(local))
        return out

    @staticmethod
    def accept_copy(event) -> bool:
        """Accept a drag/drop strictly as CopyAction (never Move: the source must stay untouched)."""
        if not (event.possibleActions() & Qt.DropAction.CopyAction):
            event.ignore()
            return False
        event.setDropAction(Qt.DropAction.CopyAction)
        event.accept()
        return True

    def dragEnterEvent(self, event) -> None:  # noqa: N802
        if self.local_paths(event.mimeData()):
            self.accept_copy(event)
        else:
            event.ignore()

    def dragMoveEvent(self, event) -> None:  # noqa: N802
        if event.mimeData() is not None and event.mimeData().hasUrls():
            self.accept_copy(event)
        else:
            event.ignore()

    def dropEvent(self, event) -> None:  # noqa: N802
        dropped = self.local_paths(event.mimeData())
        if dropped and self.accept_copy(event):
            self.paths_dropped.emit(dropped)
        else:
            event.ignore()

    # ------------------------------------------------------------ misc
    def keyPressEvent(self, event) -> None:  # noqa: N802
        if event.key() in (Qt.Key.Key_Delete, Qt.Key.Key_Backspace) and self.selectedItems():
            self.delete_requested.emit()
            event.accept()
            return
        super().keyPressEvent(event)

    def paintEvent(self, event) -> None:  # noqa: N802
        super().paintEvent(event)
        if self.topLevelItemCount() == 0:
            painter = QPainter(self.viewport())
            painter.setPen(theme.color("muted"))
            rect = self.viewport().rect().adjusted(12, 12, -12, -12)
            flags = int(Qt.AlignmentFlag.AlignCenter.value) | int(Qt.TextFlag.TextWordWrap.value)
            painter.drawText(rect, flags, self.EMPTY_TEXT)
            painter.end()


# ==========================================================================
# options
# ==========================================================================


class OptionsPanel(QWidget):
    """Per-run analysis options (initialised from the configuration, never saved by themselves)."""

    #: where the sample is executed: (title, vm.mode, tooltip)
    VM_CHOICES = (
        ("Disposable VM when available", "auto",
         "On a physical computer every sample runs in a fresh Windows Sandbox that is discarded afterwards. "
         "When Windows Sandbox cannot be used you are asked before anything runs on this computer. "
         "Inside a virtual machine samples run directly. [vm.mode: auto]"),
        ("Disposable VM only (Windows Sandbox)", "always",
         "Always use a fresh Windows Sandbox. When it cannot be used, dynamic analysis is skipped - the sample "
         "is never executed on this computer. [vm.mode: always]"),
        ("This machine", "never",
         "Execute the sample directly on this computer - only on an analysis VM you can reset. "
         "[vm.mode: never]"),
    )

    def __init__(self, config, parent: Optional[QWidget] = None):
        super().__init__(parent)
        self.config = config
        self.environment: Any = None
        self.vm_status: Optional[dict] = None

        # ---------------- analysis
        self.static_check = QCheckBox("Static analysis")
        self.static_check.setToolTip("Hashes, file format, PE structure, strings... - the sample is not executed")
        self.dynamic_check = QCheckBox("Dynamic analysis (executes the sample)")
        self.dynamic_check.setToolTip("Runs the sample and records processes, files, registry and network "
                                      "activity - in a disposable Windows Sandbox or an isolated virtual machine.")
        self.vm_combo = QComboBox()
        for title, mode, tip in self.VM_CHOICES:
            self.vm_combo.addItem(title, mode)
            self.vm_combo.setItemData(self.vm_combo.count() - 1, tip, Qt.ItemDataRole.ToolTipRole)
        self.vm_combo.setToolTip("Where the sample is executed [vm.mode]. Network access of the disposable VM: "
                                 "Settings > Virtual machine.")
        _guard_wheel(self.vm_combo)
        run_row = QHBoxLayout()
        run_row.setContentsMargins(0, 0, 0, 0)
        run_row.addWidget(QLabel("Run samples in:"))
        run_row.addWidget(self.vm_combo, 1)
        self.host_label = QLabel()
        self.host_label.setWordWrap(True)
        self.host_label.setObjectName("mutedLabel")
        self.host_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        analysis_box = QGroupBox("Analysis")
        al = QVBoxLayout(analysis_box)
        al.addWidget(self.static_check)
        al.addWidget(self.dynamic_check)
        al.addLayout(run_row)
        al.addWidget(self.host_label)

        # ---------------- dynamic
        self.timeout_spin = QSpinBox()
        self.timeout_spin.setRange(5, 86400)
        self.timeout_spin.setSuffix(" s")
        self.timeout_spin.setToolTip("How long the sample may run [dynamic.timeout]")
        self.baseline_spin = QSpinBox()
        self.baseline_spin.setRange(0, 3600)
        self.baseline_spin.setSuffix(" s")
        self.baseline_spin.setSpecialValueText("off")
        self.baseline_spin.setToolTip("Record background activity before launching the sample, so it can be "
                                      "filtered as noise [dynamic.baseline_seconds]")
        self.method_combo = QComboBox()
        self.refresh_methods()
        self.method_combo.currentIndexChanged.connect(self._update_method_tip)
        self.arguments_edit = QLineEdit()
        self.arguments_edit.setPlaceholderText("optional command-line arguments")
        self.arguments_edit.setClearButtonEnabled(True)
        self.dll_export_edit = QLineEdit()
        self.dll_export_edit.setPlaceholderText("DLL export, .NET method or INF section \u2013 optional")
        self.dll_export_edit.setToolTip("rundll32: the DLL export to call (default: chosen from the exports); "
                                        "dotnet: the method to invoke (Namespace.Class.Method); inf: the section "
                                        "to install")
        self.dll_export_edit.setClearButtonEnabled(True)
        for widget in (self.timeout_spin, self.baseline_spin, self.method_combo):
            _guard_wheel(widget)
        dyn_form = QFormLayout()
        dyn_form.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.AllNonFixedFieldsGrow)
        dyn_form.addRow("Timeout:", self.timeout_spin)
        dyn_form.addRow("Baseline:", self.baseline_spin)
        dyn_form.addRow("Method:", self.method_combo)
        dyn_form.addRow("Arguments:", self.arguments_edit)
        dyn_form.addRow("Export:", self.dll_export_edit)
        self.dynamic_box = QGroupBox("Dynamic analysis")
        self.dynamic_box.setLayout(dyn_form)

        # ---------------- rules / output
        self.rule_checks: dict[str, QCheckBox] = {}
        rules_row = QHBoxLayout()
        rules_row.setContentsMargins(0, 0, 0, 0)
        for rule_type in RULE_TYPES:
            check = QCheckBox(RULE_TITLES.get(rule_type, rule_type.title()))
            check.setToolTip(f"Generate {RULE_TITLES.get(rule_type, rule_type)} rules from the observed behaviour")
            self.rule_checks[rule_type] = check
            rules_row.addWidget(check)
        rules_row.addStretch(1)
        self.output_edit = PathEdit("dir", caption="Output folder")
        self.output_edit.setToolTip("Each analysis creates a sub-folder here [general.output_dir]")
        out_form = QFormLayout()
        out_form.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.AllNonFixedFieldsGrow)
        out_form.addRow("Rules:", rules_row)
        out_form.addRow("Output:", self.output_edit)
        rules_box = QGroupBox("Rules and output")
        rules_box.setLayout(out_form)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addWidget(analysis_box)
        layout.addWidget(self.dynamic_box)
        layout.addWidget(rules_box)
        layout.addStretch(1)

        self.dynamic_check.toggled.connect(self._update_state)
        self.vm_combo.currentIndexChanged.connect(self._update_state)
        self.load_config()

    # ------------------------------------------------------------ config
    def _load_static(self) -> None:
        self.static_check.setChecked(bool(self.config.get("analysis.static", True)))

    def _load_dynamic(self) -> None:
        self.dynamic_check.setChecked(bool(self.config.get("analysis.dynamic", True)))

    def _load_vm_mode(self) -> None:
        from adapt.core.vm import normalise_mode

        index = self.vm_combo.findData(normalise_mode(self.config.get("vm.mode", "auto")))
        self.vm_combo.setCurrentIndex(max(0, index))

    def _load_timeout(self) -> None:
        self.timeout_spin.setValue(_int(self.config.get("dynamic.timeout", 60), 60))

    def _load_baseline(self) -> None:
        self.baseline_spin.setValue(_int(self.config.get("dynamic.baseline_seconds", 0), 0))

    def _load_rules(self) -> None:
        wanted = {str(t).lower() for t in (self.config.list_of("analysis.rule_types") or RULE_TYPES)}
        for rule_type, check in self.rule_checks.items():
            check.setChecked(rule_type in wanted)

    def _load_output_placeholder(self) -> None:
        configured = _clean_path(self.config.get("general.output_dir", ""))
        default = configured or str(paths.base_dir() / "reports")
        self.output_edit.setPlaceholderText(f"default: {default}")

    def load_config(self) -> None:
        for loader in (self._load_static, self._load_dynamic, self._load_vm_mode, self._load_timeout,
                       self._load_baseline, self._load_rules, self._load_output_placeholder):
            loader()
        self._update_state()

    def apply_config_changes(self, keys: list[str]) -> None:
        """Refresh only the options whose configuration keys changed (keeps other per-run edits)."""
        loaders = {"analysis.static": self._load_static, "analysis.dynamic": self._load_dynamic,
                   "vm.mode": self._load_vm_mode,
                   "dynamic.timeout": self._load_timeout, "dynamic.baseline_seconds": self._load_baseline,
                   "analysis.rule_types": self._load_rules, "general.output_dir": self._load_output_placeholder}
        for key in keys or []:
            loader = loaders.get(key)
            if loader is not None:
                loader()
        self._update_state()

    def refresh_methods(self) -> None:
        """(Re)fill the launch methods, keeping the selection - plugins can add methods
        (:func:`adapt.core.executor.register_method`)."""
        combo = self.method_combo
        current = str(combo.currentData() or "auto")
        combo.blockSignals(True)
        try:
            combo.clear()
            for name, hint in method_choices():
                combo.addItem(name, name)
                combo.setItemData(combo.count() - 1, hint, Qt.ItemDataRole.ToolTipRole)
            combo.setCurrentIndex(max(0, combo.findData(current)))
        finally:
            combo.blockSignals(False)
        self._update_method_tip()

    def _update_method_tip(self, *_args) -> None:
        hint = str(self.method_combo.currentData(Qt.ItemDataRole.ToolTipRole) or "")
        self.method_combo.setToolTip("How the sample (the entry file of a multi-file sample) is started"
                                     + (f":\n{hint}" if hint else ""))

    def set_environment(self, environment: Any) -> None:
        self.environment = environment
        self._update_state()

    def set_vm_status(self, status: Optional[dict]) -> None:
        """Availability of the disposable VM (:func:`adapt.core.vm.availability_summary`)."""
        self.vm_status = dict(status) if isinstance(status, dict) else None
        self._update_state()

    def vm_mode(self) -> str:
        return str(self.vm_combo.currentData() or "auto")

    def uses_vm(self) -> bool:
        """True when the next run will execute samples in the disposable VM (as far as is known now)."""
        mode = self.vm_mode()
        if mode == "never" or (mode == "auto" and getattr(self.environment, "is_vm", False)):
            return False
        return bool((self.vm_status or {}).get("available"))

    def _update_state(self, *_args) -> None:
        dynamic = self.dynamic_check.isChecked()
        self.dynamic_box.setEnabled(dynamic)
        self.vm_combo.setEnabled(dynamic)
        text, role = self._host_text(dynamic)
        self.host_label.setText(text)
        _set_label_role(self.host_label, role)

    def _host_text(self, dynamic: bool) -> tuple[str, str]:
        env = self.environment
        if env is None:
            return "Detecting the analysis environment\u2026", "mutedLabel"
        mode = self.vm_mode()
        is_vm = bool(getattr(env, "is_vm", False))
        vm_note = ""
        if mode == "always" or (mode == "auto" and not is_vm):
            status = self.vm_status
            title = str((status or {}).get("title") or "Windows Sandbox")
            if status is None:
                return f"Checking whether {title} is available\u2026", "mutedLabel"
            if status.get("available"):
                if status.get("networking"):
                    return (f"Samples run in a disposable {title} that is discarded afterwards. Networking is ON: "
                            "samples can reach the internet and your network.",
                            "warningLabel" if dynamic else "mutedLabel")
                return (f"Samples run in a disposable {title} (no network access) that is discarded afterwards - "
                        "nothing is executed on this computer.", "mutedLabel")
            reason = str(status.get("reason") or "not available").rstrip(".")
            hint = str(status.get("hint") or "").strip()
            if mode == "always":
                return (f"{title} cannot be used: {reason}. Dynamic analysis will be skipped."
                        + (f"\n{hint}" if hint else ""), "warningLabel" if dynamic else "mutedLabel")
            vm_note = f"{title} is not available: {reason}." + (f"\n{hint}" if hint else "") + "\n"
        if is_vm:
            return f"Virtual machine detected ({getattr(env, 'vm_type', '') or 'unknown'}).", "mutedLabel"
        if self.config.get("dynamic.allow_physical_host", False):
            return (vm_note + "PHYSICAL HOST and dynamic.allow_physical_host is enabled: samples WILL be executed "
                    "on this computer without asking.", "errorLabel")
        return (vm_note + "Physical host (no VM detected): you will be asked to confirm before any sample is "
                "executed on this computer. Static analysis is always safe.",
                "warningLabel" if dynamic else "mutedLabel")

    # ------------------------------------------------------------ values
    def rule_types(self) -> list[str]:
        return [t for t, check in self.rule_checks.items() if check.isChecked()]

    def output_dir(self) -> str:
        return _clean_path(self.output_edit.text())

    def build_options(self):
        """:class:`AnalysisOptions` for a run (mirrors the CLI's ``analyze`` command)."""
        from adapt.core.context import AnalysisOptions

        cfg = self.config
        dynamic = self.dynamic_check.isChecked()
        return AnalysisOptions(
            static=self.static_check.isChecked(),
            dynamic=dynamic,
            timeout=int(self.timeout_spin.value()),
            baseline_seconds=int(self.baseline_spin.value()),
            settle_seconds=_int(cfg.get("dynamic.settle_seconds", 3), 3),
            exit_grace_seconds=_int(cfg.get("dynamic.exit_grace_seconds", 5), 5),
            kill_after=bool(cfg.get("dynamic.kill_after", True)),
            arguments=self.arguments_edit.text().strip() if dynamic else "",
            execution_method=str(self.method_combo.currentData() or "auto"),
            dll_export=self.dll_export_edit.text().strip() if dynamic else "",
            allow_physical_host=False,  # never pre-approved: asked per run (see PipelineThread)
            vm_mode=self.vm_mode() if dynamic else "",
            rule_types=self.rule_types(),
            output_dir=self.output_dir(),
        )


def _load_error_text(error: Any) -> str:
    if isinstance(error, dict):
        source = error.get("source") or "?"
        return f"{source}: {error.get('error') or 'unknown error'}"
    return str(error)


def _category_title(record: Any) -> str:
    category = str((record or {}).get("category") or "")
    try:
        from adapt.core.plugin import CATEGORY_TITLES
    except Exception:  # pragma: no cover - defensive
        return category
    return str(CATEGORY_TITLES.get(category, category))


# ==========================================================================
# main window
# ==========================================================================


class MainWindow(QMainWindow):
    """ADAPT workbench: queue -> options -> run (live progress/log) -> report."""

    run_finished = Signal(dict)  # summary of the finished analysis / re-processing job
    report_shown = Signal(str)  # report.json displayed in the report view
    environment_ready = Signal(object)  # EnvironmentInfo
    tools_ready = Signal(object)  # ToolResults
    plugins_ready = Signal(object)  # PluginManager

    def __init__(self, config, initial_paths: Optional[list] = None, parent: Optional[QWidget] = None, *,
                 relaunch_args: Optional[list] = None, warm_up: bool = True):
        super().__init__(parent)
        self.config = config
        self.relaunch_args = [str(a) for a in (relaunch_args or [])]
        self.entries: list[SampleEntry] = []
        self._entry_keys: dict[str, SampleEntry] = {}
        self._run_entries: list[SampleEntry] = []
        self.worker: Optional[PipelineThread] = None
        self.last_worker: Optional[PipelineThread] = None
        self.last_summary: dict = {}
        self.environment: Any = None
        self.vm_status: Optional[dict] = None
        self.tool_results: Optional[ToolResults] = None
        self.plugin_manager: Any = None
        self.plugin_load_errors: list = []
        self.event_counts: Counter = Counter()
        self._running = False
        self._run_mode = ""
        self._close_after_run = False
        self._report_token = 0
        self._dialogs: list = []
        self._run_started = 0.0
        self._run_failed = ""
        self._tools_busy = False
        self._plugins_busy = False
        self._vm_busy = False
        self._vm_recheck = False
        self._logged_invalid: set[str] = set()
        self.last_batch_dir = ""
        self._last_browse_dir = ""
        self._guide_dialog: Any = None
        self._last_menu: Optional[QMenu] = None
        self._pending_drop: list[str] = []
        self._splitter_fitted = False
        self._splitter_user_sized = False

        self.setWindowIcon(theme.app_icon())
        self.setAcceptDrops(True)
        self.resize(1440, 900)
        self.setMinimumSize(980, 640)
        self._build_ui()
        self._build_menus()
        self._build_status_bar()

        self._selection_timer = QTimer(self)
        self._selection_timer.setSingleShot(True)
        self._selection_timer.setInterval(150)
        self._selection_timer.timeout.connect(self._show_selected_report)
        self._elapsed_timer = QTimer(self)
        self._elapsed_timer.setInterval(1000)
        self._elapsed_timer.timeout.connect(self._update_elapsed)
        theme.notifier().changed.connect(self._on_theme_changed)

        self._set_running(False)
        self._update_title()
        self._update_status_bar()
        self._refresh_summary()
        if initial_paths:
            self.add_paths([str(p) for p in initial_paths])
        if warm_up:
            QTimer.singleShot(0, self.warm_up)

    # ================================================================== UI construction
    def _build_ui(self) -> None:
        style = self.style()
        # ---------------- sample queue
        self.queue = QueueWidget()
        self.queue.paths_dropped.connect(self._defer_add)
        self.queue.delete_requested.connect(self.remove_selected)
        self.queue.itemSelectionChanged.connect(self._on_queue_selection)
        self.queue.itemActivated.connect(self._on_queue_activated)
        self.queue.customContextMenuRequested.connect(self._queue_menu)
        self.add_files_button = QPushButton("Add files\u2026")
        self.add_files_button.setIcon(style.standardIcon(QStyle.StandardPixmap.SP_FileIcon))
        self.add_files_button.setToolTip("Add sample files to the queue (Ctrl+O)")
        self.add_files_button.clicked.connect(self.add_files_dialog)
        self.add_folder_button = QPushButton("Add folder\u2026")
        self.add_folder_button.setIcon(style.standardIcon(QStyle.StandardPixmap.SP_DirIcon))
        self.add_folder_button.setToolTip("Add a folder to the queue: its files are analysed together as one sample "
                                          "(e.g. a program and the DLLs it loads) or each on its own - you are "
                                          "asked (Settings \u2192 General \u2192 Multi-file samples)")
        self.add_folder_button.clicked.connect(self.add_folder_dialog)
        self.remove_button = QPushButton("Remove")
        self.remove_button.setToolTip("Remove the selected samples from the queue (Del)")
        self.remove_button.clicked.connect(self.remove_selected)
        self.clear_button = QPushButton("Clear")
        self.clear_button.setToolTip("Remove every sample from the queue")
        self.clear_button.clicked.connect(self.clear_queue)
        queue_buttons = QHBoxLayout()
        queue_buttons.setContentsMargins(0, 0, 0, 0)
        for button in (self.add_files_button, self.add_folder_button, self.remove_button, self.clear_button):
            button.setAutoDefault(False)
            queue_buttons.addWidget(button)
        queue_buttons.addStretch(1)
        self.queue_summary = muted_label("", wrap=False)
        samples_box = QGroupBox("Samples")
        samples_layout = QVBoxLayout(samples_box)
        samples_layout.addLayout(queue_buttons)
        samples_layout.addWidget(self.queue, 1)
        samples_layout.addWidget(self.queue_summary)

        # ---------------- options (scrollable)
        self.options = OptionsPanel(self.config)
        options_scroll = QScrollArea()
        options_scroll.setWidgetResizable(True)
        options_scroll.setFrameShape(QFrame.Shape.NoFrame)
        options_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        options_scroll.setWidget(self.options)
        self.left_splitter = QSplitter(Qt.Orientation.Vertical)
        self.left_splitter.addWidget(samples_box)
        self.left_splitter.addWidget(options_scroll)
        self.left_splitter.setChildrenCollapsible(False)
        self.left_splitter.setStretchFactor(0, 1)
        self.left_splitter.setStretchFactor(1, 0)
        self.left_splitter.setSizes([380, 440])
        self.left_splitter.splitterMoved.connect(self._on_left_splitter_moved)

        # ---------------- live view: plugin status + log
        self.sample_label = QLabel("No analysis running")
        self.sample_label.setObjectName("titleLabel")
        self.sample_label.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.status_table = DataTable([
            Column("Plugin", "plugin", width=180),
            Column("Category", "category", getter=_category_title, width=150),
            Column("Status", "status", kind="status", width=90),
            Column("Message", "message"),
        ], key_func=lambda r: r.get("plugin"), filter_placeholder="Filter plugins\u2026")
        self.log_view = LogView(max_lines=5000)
        status_box = QGroupBox("Plugins")
        QVBoxLayout(status_box).addWidget(self.status_table)
        log_box = QGroupBox("Log")
        QVBoxLayout(log_box).addWidget(self.log_view)
        live_splitter = QSplitter(Qt.Orientation.Vertical)
        live_splitter.addWidget(status_box)
        live_splitter.addWidget(log_box)
        live_splitter.setChildrenCollapsible(False)
        live_splitter.setSizes([330, 420])
        self.live_tab = QWidget()
        live_layout = QVBoxLayout(self.live_tab)
        live_layout.setContentsMargins(6, 6, 6, 6)
        live_layout.addWidget(self.sample_label)
        live_layout.addWidget(live_splitter, 1)

        # ---------------- report view
        self.report_view = ReportView()
        self.report_view.report_loaded.connect(self._on_report_loaded)
        self.tabs = QTabWidget()
        self.tabs.setDocumentMode(True)
        self.tabs.addTab(self.live_tab, style.standardIcon(QStyle.StandardPixmap.SP_MediaPlay), "Live")
        self.tabs.addTab(self.report_view, style.standardIcon(QStyle.StandardPixmap.SP_FileDialogDetailedView),
                         "Report")

        self.main_splitter = QSplitter(Qt.Orientation.Horizontal)
        self.main_splitter.addWidget(self.left_splitter)
        self.main_splitter.addWidget(self.tabs)
        self.main_splitter.setChildrenCollapsible(False)
        self.main_splitter.setStretchFactor(0, 0)
        self.main_splitter.setStretchFactor(1, 1)
        self.main_splitter.setSizes([500, 940])

        # ---------------- run bar
        self.start_button = QPushButton("Start analysis")
        self.start_button.setObjectName("primaryButton")
        self.start_button.setIcon(style.standardIcon(QStyle.StandardPixmap.SP_MediaPlay))
        self.start_button.setToolTip("Analyse the queued samples (F5)")
        self.start_button.clicked.connect(self.start_analysis)
        self.stop_button = QPushButton("Stop")
        self.stop_button.setIcon(style.standardIcon(QStyle.StandardPixmap.SP_MediaStop))
        self.stop_button.setToolTip("Cancel the running analysis (Shift+F5); finished stages are kept")
        self.stop_button.clicked.connect(self.stop_analysis)
        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 1000)
        self.progress_bar.setValue(0)
        self.progress_bar.setFormat("%p%")
        self.progress_bar.setTextVisible(True)
        self.progress_bar.setMinimumWidth(200)
        self.stage_label = QLabel("Ready")
        self.stage_label.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.elapsed_label = muted_label("", wrap=False)
        run_bar = QHBoxLayout()
        run_bar.setContentsMargins(8, 4, 8, 6)
        run_bar.addWidget(self.start_button)
        run_bar.addWidget(self.stop_button)
        run_bar.addWidget(self.progress_bar, 2)
        run_bar.addWidget(self.stage_label, 3)
        run_bar.addWidget(self.elapsed_label)

        central = QWidget()
        central_layout = QVBoxLayout(central)
        central_layout.setContentsMargins(6, 6, 6, 0)
        central_layout.setSpacing(4)
        central_layout.addWidget(self.main_splitter, 1)
        central_layout.addLayout(run_bar)
        self.setCentralWidget(central)

    def _action(self, menu: QMenu, text: str, slot, shortcut: Any = None, tip: str = "",
                icon: Any = None) -> QAction:
        action = QAction(text, self)
        if shortcut is not None:
            action.setShortcut(QKeySequence(shortcut))
        if tip:
            action.setStatusTip(tip)
            action.setToolTip(tip)
        if icon is not None:
            action.setIcon(self.style().standardIcon(icon))
        action.triggered.connect(slot)
        menu.addAction(action)
        return action

    def _build_menus(self) -> None:
        bar = self.menuBar()
        sp = QStyle.StandardPixmap
        # ---------------- File
        file_menu = bar.addMenu("&File")
        self.add_files_action = self._action(file_menu, "Add &files\u2026", self.add_files_dialog,
                                             QKeySequence.StandardKey.Open, "Add sample files to the queue",
                                             sp.SP_FileIcon)
        self.add_folder_action = self._action(file_menu, "Add f&older\u2026", self.add_folder_dialog,
                                              "Ctrl+Shift+O", "Add a folder: its files together as one sample or "
                                              "each on its own", sp.SP_DirIcon)
        file_menu.addSeparator()
        self.open_report_action = self._action(file_menu, "Open &report.json\u2026", self.open_report_dialog,
                                               "Ctrl+R", "Show an existing ADAPT report",
                                               sp.SP_DialogOpenButton)
        file_menu.addSeparator()
        self.exit_action = self._action(file_menu, "E&xit", self.close, "Ctrl+Q")
        # ---------------- Analysis
        run_menu = bar.addMenu("&Analysis")
        self.start_action = self._action(run_menu, "&Start", self.start_analysis, "F5",
                                         "Analyse the queued samples", sp.SP_MediaPlay)
        self.stop_action = self._action(run_menu, "S&top", self.stop_analysis, "Shift+F5",
                                        "Cancel the running analysis", sp.SP_MediaStop)
        run_menu.addSeparator()
        self.requeue_action = self._action(run_menu, "Analyse selected &again", self.requeue_selected,
                                           tip="Reset the selected samples to 'queued'")
        self.remove_action = self._action(run_menu, "&Remove selected", self.remove_selected)
        self.clear_action = self._action(run_menu, "&Clear queue", self.clear_queue)
        run_menu.addSeparator()
        self._action(run_menu, "Clear &log", self.log_view.clear)
        # ---------------- Tools
        tools_menu = bar.addMenu("&Tools")
        self.settings_action = self._action(tools_menu, "&Settings\u2026", self.show_settings,
                                            QKeySequence.StandardKey.Preferences, "Edit the ADAPT configuration")
        if self.settings_action.shortcut().isEmpty():
            self.settings_action.setShortcut(QKeySequence("Ctrl+,"))
        self.tools_action = self._action(tools_menu, "&Detect tools\u2026", self.show_tools,
                                         tip="External analysis tools found on this computer")
        self.plugins_action = self._action(tools_menu, "&Plugins\u2026", self.show_plugins,
                                           tip="Installed plugins and plugin load errors")
        tools_menu.addSeparator()
        self.reprocess_action = self._action(tools_menu, "&Regenerate rules/reports from report.json\u2026",
                                             self.show_reprocess,
                                             tip="Re-run rule generation and reporting for an existing report")
        # ---------------- View
        view_menu = bar.addMenu("&View")
        theme_menu = view_menu.addMenu("&Theme")
        self.theme_group = QActionGroup(self)
        self.theme_group.setExclusive(True)
        self.theme_actions: dict[str, QAction] = {}
        for name in theme.THEMES:
            action = QAction(name.title(), self)
            action.setCheckable(True)
            action.setChecked(name == theme.current_theme())
            action.triggered.connect(lambda *_a, n=name: self.set_theme(n, persist=True))
            self.theme_group.addAction(action)
            theme_menu.addAction(action)
            self.theme_actions[name] = action
        view_menu.addSeparator()
        self._action(view_menu, "&Live view", self.show_live_tab, "Ctrl+1")
        self._action(view_menu, "&Report view", self.show_report_tab, "Ctrl+2")
        # ---------------- Help
        help_menu = bar.addMenu("&Help")
        self.guide_action = self._action(help_menu, "Plugin &development guide", self.show_plugin_guide,
                                         QKeySequence.StandardKey.HelpContents, "docs/PLUGIN_DEVELOPMENT.md")
        self.guide_action.setEnabled(find_plugin_guide() is not None)
        self.admin_action = self._action(help_menu, "Relaunch as &administrator", self.relaunch_as_admin,
                                         tip="Restart ADAPT elevated (UAC prompt) - required by some "
                                             "dynamic-analysis monitors")
        help_menu.addSeparator()
        self.about_action = self._action(help_menu, f"&About {APP_NAME}", self.show_about_dialog)

    def _build_status_bar(self) -> None:
        bar = self.statusBar()
        bar.setSizeGripEnabled(True)
        self.env_label = QLabel(environment_summary(None))
        self.env_label.setObjectName("mutedLabel")
        self.tools_button = QPushButton("Tools: \u2026")
        self.tools_button.setFlat(True)
        self.tools_button.setToolTip("External tools found - click for details")
        self.tools_button.clicked.connect(self.show_tools)
        self.plugins_button = QPushButton("Plugins: \u2026")
        self.plugins_button.setFlat(True)
        self.plugins_button.setToolTip("Discovered plugins - click for details")
        self.plugins_button.clicked.connect(self.show_plugins)
        user_file = str(getattr(self.config, "user_file", "") or "")
        self.config_label = muted_label(f"Config: {os.path.basename(user_file) or '-'}", wrap=False)
        self.config_label.setToolTip(f"User configuration file:\n{user_file}")
        for widget in (self.env_label, self.tools_button, self.plugins_button, self.config_label):
            bar.addPermanentWidget(widget)

    # ================================================================== background detection
    def warm_up(self) -> None:
        """Detect environment, tools and plugins in background threads (never blocks the GUI)."""
        run_in_background(_detect_environment, on_result=self._on_environment,
                          on_error=self._on_environment_error, owner=self, name="detect-environment")
        self.refresh_tools()
        self.refresh_plugins()
        self.refresh_vm_status()

    def refresh_vm_status(self) -> None:
        """Check (in the background) whether the disposable VM can be used."""
        if self._vm_busy:
            self._vm_recheck = True   # e.g. settings saved during the check: check again with the new ones
            return
        self._vm_busy = True
        self._vm_recheck = False
        run_in_background(_detect_vm, self.config.copy(), on_result=self._on_vm_status,
                          on_error=self._on_vm_status_error, owner=self, name="detect-vm")

    def _on_vm_status(self, status: Any) -> None:
        self._vm_busy = False
        if self._vm_recheck:
            self.refresh_vm_status()  # this answer was computed from settings that have changed since
            return
        status = dict(status) if isinstance(status, dict) else {}
        changed = status != (self.vm_status or {})
        self.vm_status = status
        self.options.set_vm_status(status)
        if changed:
            title = status.get("title") or "disposable VM"
            if status.get("available"):
                self.log_view.append_message(
                    f"{title} is available: on a physical host samples run in a disposable VM "
                    f"(networking {'ON' if status.get('networking') else 'off'})", "INFO")
            else:
                hint = f" - {status['hint']}" if status.get("hint") else ""
                self.log_view.append_message(f"{title} is not available: {status.get('reason') or 'unknown'}{hint}",
                                             "INFO")
        if self._splitter_fitted:
            QTimer.singleShot(0, self._fit_left_splitter)

    def _on_vm_status_error(self, error: str) -> None:
        self._vm_busy = False
        if self._vm_recheck:
            self.refresh_vm_status()
            return
        self.options.set_vm_status({"available": False, "reason": f"check failed: {error}"})
        self.log_view.append_message(f"Disposable VM check failed: {error}", "WARNING")

    def refresh_tools(self) -> None:
        if self._tools_busy:
            return
        self._tools_busy = True
        run_in_background(_detect_tools, self.config.copy(), on_result=self._on_tools, on_error=self._on_tools_error,
                          owner=self, name="detect-tools")

    def refresh_plugins(self) -> None:
        if self._plugins_busy:
            return
        self._plugins_busy = True
        run_in_background(_discover_plugins, self.config.copy(), on_result=self._on_plugins,
                          on_error=self._on_plugins_error, owner=self, name="discover-plugins")

    def _on_environment(self, environment: Any) -> None:
        self.environment = environment
        self.options.set_environment(environment)
        if self._splitter_fitted:
            # the host note may have changed the options panel's height
            QTimer.singleShot(0, self._fit_left_splitter)
        self._update_title()
        self._update_status_bar()
        self._update_actions()
        self.environment_ready.emit(environment)

    def _on_environment_error(self, error: str) -> None:
        self.log_view.append_message(f"Environment detection failed: {error}", "WARNING")
        self.env_label.setText("Environment: unknown")

    def _on_tools(self, results: Any) -> None:
        self._tools_busy = False
        self.tool_results = ToolResults.of(results)
        for message in self.tool_results.invalid_messages():
            if message not in self._logged_invalid:
                self._logged_invalid.add(message)
                self.log_view.append_message(message, "WARNING")
        self._update_status_bar()
        self.tools_ready.emit(ToolResults.of(self.tool_results))

    def _on_tools_error(self, error: str) -> None:
        self._tools_busy = False
        self.log_view.append_message(f"Tool detection failed: {error}", "WARNING")
        self.tools_button.setText("Tools: ?")

    def _on_plugins(self, manager: Any) -> None:
        self._plugins_busy = False
        self.plugin_manager = manager
        self.plugin_load_errors = list(getattr(manager, "load_errors", None) or [])
        for error in self.plugin_load_errors:
            self.log_view.append_message(f"Plugin load error - {_load_error_text(error)}", "ERROR")
        self.options.refresh_methods()  # plugins may have registered launch methods
        self._update_status_bar()
        self.plugins_ready.emit(manager)

    def _on_plugins_error(self, error: str) -> None:
        self._plugins_busy = False
        self.log_view.append_message(f"Plugin discovery failed: {error}", "ERROR")
        self.plugins_button.setText("Plugins: ?")

    def _update_title(self) -> None:
        title = f"{APP_NAME} {__version__} \u2013 {_SUBTITLE}"
        if getattr(self.environment, "is_admin", False):
            title += " [Administrator]"
        self.setWindowTitle(title)

    def _tool_counts(self) -> tuple[Optional[int], Optional[int]]:
        if self.tool_results is None:
            return None, None
        return self.tool_results.found_count(), len(self.tool_results)

    def _update_status_bar(self) -> None:
        env = self.environment
        self.env_label.setText(environment_summary(env))
        self.env_label.setToolTip(str(getattr(env, "isolation_summary", "") or "") if env is not None else "")
        physical = env is not None and not getattr(env, "is_vm", False)
        _set_label_role(self.env_label, "warningLabel" if physical else "mutedLabel")
        found, total = self._tool_counts()
        if found is None:
            self.tools_button.setText("Tools: detecting\u2026")
        else:
            invalid = len(self.tool_results.invalid) if self.tool_results is not None else 0
            extra = f" \u00b7 {invalid} invalid setting(s)" if invalid else ""
            self.tools_button.setText(f"Tools: {found}/{total} found{extra}")
            tip = "External tools found - click for details"
            if invalid:
                tip += "\n\n" + "\n".join(self.tool_results.invalid_messages())
            self.tools_button.setToolTip(tip)
        if self.plugin_manager is None:
            self.plugins_button.setText("Plugins: loading\u2026")
        else:
            try:
                count = len(self.plugin_manager.all_records())
            except Exception:  # pragma: no cover - defensive
                count = 0
            errors = len(self.plugin_load_errors)
            extra = f" \u00b7 {errors} load error(s)" if errors else ""
            self.plugins_button.setText(f"Plugins: {count}{extra}")
            tip = "Discovered plugins - click for details"
            if errors:
                tip += "\n\n" + "\n".join(_load_error_text(e) for e in self.plugin_load_errors[:10])
            self.plugins_button.setToolTip(tip)

    # ================================================================== queue management
    def add_paths(self, paths_in: Any, folder_mode: Optional[str] = None) -> int:
        """Add files and folders to the queue; returns the number of queue entries added.

        A folder with several files becomes ONE multi-file sample (``folder_mode`` "bundle": the files are
        analysed side by side and the entry file is launched) or one sample per file, sub-folders included
        ("separate", at most MAX_FOLDER_FILES files). Without ``folder_mode`` the setting ``bundle.folder_mode``
        decides; "ask" asks once per call. A folder holding a single file adds that file.
        """
        if isinstance(paths_in, (str, os.PathLike)):
            paths_in = [paths_in]
        items: list[tuple[str, list[str]]] = []  # (file, []) or (folder, its files)
        missing: list[str] = []
        empty: list[str] = []
        for raw in paths_in or []:
            path = _clean_path(raw)
            if not path:
                continue
            path = os.path.abspath(path)
            if os.path.isdir(path):
                files = self._folder_files(path)
                if not files:
                    empty.append(path)
                elif len(files) == 1:
                    items.append((files[0], []))  # nothing to keep together
                else:
                    items.append((path, files))
            elif os.path.isfile(path):
                items.append((path, []))
            else:
                missing.append(path)
        folders = [(path, len(files)) for path, files in items if files]
        mode = self._folder_mode(folder_mode, folders) if folders else ""
        limit = max(1, _int(self.config.get("bundle.max_files", 500), 500))
        added = 0
        not_added = 0
        for path, files in items:
            if not files:
                added += self._add_file(path)
            elif mode == FOLDER_MODE_BUNDLE:
                added += self._add_bundle(BundleSpec(root=path, source="folder"), files)
                if len(files) > limit:
                    self.log_view.append_message(
                        f"{path} contains {len(files)}{'+' if len(files) >= MAX_FOLDER_FILES else ''} files - only "
                        f"the first {limit} are analysed together (setting bundle.max_files)", "WARNING")
            elif mode == FOLDER_MODE_SEPARATE:
                for file_path in files:
                    added += self._add_file(file_path)
                if len(files) >= MAX_FOLDER_FILES:
                    self.log_view.append_message(f"Folder {path} contains more than {MAX_FOLDER_FILES} files - only "
                                                 f"the first {MAX_FOLDER_FILES} were added", "WARNING")
            else:
                not_added += 1
        for path in missing:
            self.log_view.append_message(f"Not found, not added: {path}", "WARNING")
        for path in empty:
            self.log_view.append_message(f"Folder is empty, not added: {path}", "WARNING")
        if not_added:
            self.log_view.append_message(f"{not_added} folder(s) not added (cancelled)", "INFO")
        if added:
            self.statusBar().showMessage(f"{added} sample(s) added to the queue", 4000)
        elif missing:
            self.statusBar().showMessage("Nothing added: file(s) not found", 4000)
        self._refresh_summary()
        self._update_actions()
        return added

    def _folder_mode(self, requested: Optional[str], folders: list[tuple[str, int]]) -> str:
        """How folders with several files are queued: "bundle", "separate" or "" (the user cancelled)."""
        mode = str(requested or self.config.get("bundle.folder_mode", "ask") or "ask").strip().lower()
        if mode in (FOLDER_MODE_BUNDLE, FOLDER_MODE_SEPARATE):
            return mode
        answer, remember = ask_folder_mode(self, folders)
        if answer and remember:
            try:
                self.config.set("bundle.folder_mode", answer)
                self.config.save()
            except Exception as exc:  # noqa: BLE001 - keep the GUI alive
                self.log_view.append_message(f"Could not save the setting bundle.folder_mode: {exc}", "WARNING")
            else:
                how = "as one multi-file sample" if answer == FOLDER_MODE_BUNDLE else "file by file"
                self.log_view.append_message(f"Folders are now always added {how} (Settings \u2192 General \u2192 "
                                             "Multi-file samples)", "INFO")
        return answer

    def _defer_add(self, paths: Any) -> None:
        """Add dropped paths once the drop has finished - a question about folders must not block the drag
        source (Explorer) while it is open."""
        self._pending_drop.extend(str(p) for p in (paths or []))
        QTimer.singleShot(0, self._add_pending_drop)

    def _add_pending_drop(self) -> None:
        paths, self._pending_drop = self._pending_drop, []
        if paths:
            self.add_paths(paths)

    @staticmethod
    def _folder_files(folder: str) -> list[str]:
        files: list[str] = []
        for root, dirs, names in os.walk(folder):
            dirs.sort(key=str.lower)
            for name in sorted(names, key=str.lower):
                full = os.path.join(root, name)
                if os.path.isfile(full):
                    files.append(full)
                    if len(files) >= MAX_FOLDER_FILES:
                        return files
        return files

    def _add_entry(self, entry: SampleEntry, position: Optional[int] = None) -> int:
        """Append (or insert at ``position``) a queue entry; 0 when the sample is already queued."""
        if entry.key in self._entry_keys:
            return 0
        item = QTreeWidgetItem()
        folder = os.path.dirname(entry.path)
        item.setText(3, human_size(entry.size) if entry.size is not None else "")
        item.setText(4, folder)
        item.setToolTip(4, folder)
        if entry.is_bundle:
            item.setIcon(0, self.style().standardIcon(QStyle.StandardPixmap.SP_DirIcon))
        item.setTextAlignment(2, Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        item.setTextAlignment(3, Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        item.setData(0, Qt.ItemDataRole.UserRole, entry.key)
        entry.item = item
        if position is None or not 0 <= position < len(self.entries):
            self.queue.addTopLevelItem(item)
            self.entries.append(entry)
        else:
            self.queue.insertTopLevelItem(position, item)
            self.entries.insert(position, entry)
        self._entry_keys[entry.key] = entry
        self._refresh_entry(entry)
        return 1

    def _add_file(self, path: str, position: Optional[int] = None) -> int:
        return self._add_entry(SampleEntry(path), position)

    def _add_bundle(self, spec: BundleSpec, files: Optional[list[str]] = None,
                    position: Optional[int] = None) -> int:
        """Queue several files as ONE sample; ``files`` (absolute paths) only provide the count and size shown."""
        files = list(files or [])
        size = 0
        for path in files:
            try:
                size += os.path.getsize(path)
            except OSError:
                pass
        entry = SampleEntry(spec.root, spec, file_count=len(files), size=size if files else None)
        return self._add_entry(entry, position)

    def add_files_dialog(self) -> None:
        files, _filter = QFileDialog.getOpenFileNames(self, "Add samples", self._last_dir(),
                                                      "All files (*)")
        if files:
            self._remember_dir(os.path.dirname(files[0]))
            self.add_paths(files)

    def add_folder_dialog(self) -> None:
        folder = QFileDialog.getExistingDirectory(self, "Add folder", self._last_dir())
        if folder:
            self._remember_dir(folder)
            self.add_paths([folder])

    def _last_dir(self) -> str:
        return getattr(self, "_last_browse_dir", "") or str(Path.home())

    def _remember_dir(self, folder: str) -> None:
        self._last_browse_dir = folder

    def selected_entries(self) -> list[SampleEntry]:
        keys = {item.data(0, Qt.ItemDataRole.UserRole) for item in self.queue.selectedItems()}
        return [e for e in self.entries if e.key in keys]

    def _in_active_run(self, entry: SampleEntry) -> bool:
        return self._running and self._run_mode != MODE_REPROCESS and entry in self._run_entries

    def _remove_entries(self, entries: list[SampleEntry]) -> int:
        removed = 0
        for entry in entries:
            if self._in_active_run(entry):
                continue
            if entry.item is not None:
                index = self.queue.indexOfTopLevelItem(entry.item)
                if index >= 0:
                    self.queue.takeTopLevelItem(index)
            self.entries.remove(entry)
            self._entry_keys.pop(entry.key, None)
            removed += 1
        skipped = len(entries) - removed
        if skipped:
            self.statusBar().showMessage(f"{skipped} sample(s) of the running analysis were kept", 4000)
        self._refresh_summary()
        self._update_actions()
        return removed

    def remove_selected(self) -> None:
        self._remove_entries(self.selected_entries())

    def clear_queue(self) -> None:
        self._remove_entries(list(self.entries))

    def requeue_selected(self) -> None:
        entries = self.selected_entries() or [e for e in self.entries if e.status != STATUS_QUEUED]
        for entry in entries:
            if not self._in_active_run(entry):
                entry.reset()
                self._refresh_entry(entry)
        self._refresh_summary()
        self._update_actions()

    def _refresh_entry(self, entry: SampleEntry) -> None:
        item = entry.item
        if item is None:
            return
        item.setText(0, entry.display_name())
        item.setToolTip(0, entry.tooltip())
        item.setText(1, entry.status_text())
        item.setToolTip(1, entry.status_text() + (f"\n{entry.output_dir}" if entry.output_dir else ""))
        score = entry.score
        item.setText(2, "" if score is None or score == "" else str(score))
        key = entry.color_key()
        for column in (1, 2):
            if key:
                item.setForeground(column, theme.color(key))
            else:
                item.setData(column, Qt.ItemDataRole.ForegroundRole, None)

    def _refresh_all_entries(self) -> None:
        for entry in self.entries:
            self._refresh_entry(entry)

    def _refresh_summary(self) -> None:
        counts = Counter(e.status for e in self.entries)
        total = len(self.entries)
        if not total:
            self.queue_summary.setText("Queue empty")
            return
        bundles = sum(1 for e in self.entries if e.is_bundle)
        parts = [f"{total} sample(s)" + (f" ({bundles} multi-file)" if bundles else "")]
        for status, label in ((STATUS_QUEUED, "queued"), (STATUS_RUNNING, "running"), (STATUS_DONE, "done"),
                              (STATUS_CANCELLED, "cancelled"), (STATUS_ERROR, "failed"),
                              (STATUS_MISSING, "missing")):
            if counts.get(status):
                parts.append(f"{counts[status]} {label}")
        size = sum(e.size or 0 for e in self.entries)
        parts.append(human_size(size))
        self.queue_summary.setText(" \u00b7 ".join(parts))

    def _entry_for_item(self, item: Optional[QTreeWidgetItem]) -> Optional[SampleEntry]:
        if item is None:
            return None
        return self._entry_keys.get(item.data(0, Qt.ItemDataRole.UserRole))

    def _queue_menu(self, pos) -> None:
        entry = self._entry_for_item(self.queue.itemAt(pos))
        menu = QMenu(self)
        if entry is not None:
            open_report = menu.addAction("Show report")
            open_report.setEnabled(entry.is_finished())
            open_report.triggered.connect(lambda *_a, e=entry: self._show_entry_report(e, switch=True))
            html = menu.addAction("Open HTML report")
            html.setEnabled(bool(entry.html_report) and os.path.isfile(entry.html_report))
            html.triggered.connect(lambda *_a, e=entry: open_local_path(e.html_report))
            folder = menu.addAction("Open output folder")
            folder.setEnabled(bool(entry.output_dir) and os.path.isdir(entry.output_dir))
            folder.triggered.connect(lambda *_a, e=entry: open_local_path(e.output_dir))
            menu.addSeparator()
            if entry.is_bundle:
                editable = not self._in_active_run(entry)
                choose = menu.addAction("Choose entry point\u2026")
                choose.setToolTip("Choose the file of this multi-file sample that is launched")
                choose.setEnabled(editable)
                choose.triggered.connect(lambda *_a, e=entry: self.choose_entry_point(e))
                split = menu.addAction("Analyse the files separately")
                split.setEnabled(editable)
                split.triggered.connect(lambda *_a, e=entry: self.split_bundle(e))
                reveal = menu.addAction("Show folder in Explorer")
            else:
                reveal = menu.addAction("Show sample in Explorer")
            reveal.triggered.connect(lambda *_a, e=entry: reveal_in_explorer(e.path))
            copy = menu.addAction("Copy path")
            copy.triggered.connect(lambda *_a, e=entry: copy_to_clipboard(e.path))
            menu.addSeparator()
        groupable = self._groupable_selection()
        if len(groupable) >= 2:
            group = menu.addAction(f"Analyse the {len(groupable)} selected files together as one sample")
            group.triggered.connect(self.group_selected)
        again = menu.addAction("Analyse selected again")
        again.setEnabled(bool(self.entries))
        again.triggered.connect(self.requeue_selected)
        remove = menu.addAction("Remove selected")
        remove.setEnabled(bool(self.queue.selectedItems()))
        remove.triggered.connect(self.remove_selected)
        menu.addSeparator()
        add = menu.addAction("Add files\u2026")
        add.triggered.connect(self.add_files_dialog)
        if is_offscreen():
            self._last_menu = menu  # tests inspect it; never block
            return
        menu.exec(self.queue.viewport().mapToGlobal(pos))
        menu.deleteLater()

    # ------------------------------------------------------------ multi-file samples
    def _groupable_selection(self) -> list[SampleEntry]:
        """Selected single files that can be combined into one multi-file sample."""
        return [e for e in self.selected_entries() if not e.is_bundle and not self._in_active_run(e)]

    def group_selected(self) -> int:
        """Combine the selected files into ONE multi-file sample (root: their deepest common folder)."""
        chosen = self._groupable_selection()
        if len(chosen) < 2:
            return 0
        try:
            spec = BundleSpec.from_files([e.path for e in chosen])
        except BundleError as exc:
            show_message(self, "Cannot analyse the files together", f"{str(exc).capitalize()}.", "warning")
            return 0
        entry = SampleEntry(spec.root, spec, file_count=len(chosen), size=sum(e.size or 0 for e in chosen))
        if entry.key in self._entry_keys:
            show_message(self, "Already queued", "These files are already queued as one sample.")
            return 0
        position = min(self.entries.index(e) for e in chosen)
        self._remove_entries(chosen)
        added = self._add_entry(entry, position)
        self.queue.clearSelection()
        if entry.item is not None:
            entry.item.setSelected(True)
        self.log_view.append_message(f"{len(chosen)} files are analysed together as one sample: "
                                     f"{entry.display_name()} in {entry.path}", "INFO")
        self._refresh_summary()
        self._update_actions()
        return added

    def split_bundle(self, entry: SampleEntry) -> int:
        """Replace a multi-file sample by one queue entry per file (at the same position)."""
        if entry.spec is None or entry not in self.entries or self._in_active_run(entry):
            return 0
        if entry.spec.files:
            files = [os.path.join(entry.path, *rel.split("/")) for rel in entry.spec.files]
        else:
            files = self._folder_files(entry.path)
        files = [f for f in files if os.path.isfile(f)]
        if not files:
            show_message(self, "No files", f"No files were found in {entry.path}.", "warning")
            return 0
        position = self.entries.index(entry)
        self._remove_entries([entry])
        added = 0
        for path in files:
            added += self._add_file(path, position + added)
        self.log_view.append_message(f"{entry.display_name()} split into {added} sample(s)", "INFO")
        self._refresh_summary()
        self._update_actions()
        return added

    def choose_entry_point(self, entry: SampleEntry) -> None:
        """Let the user choose the file of a multi-file sample that is launched (the files are inspected in a
        background thread first; nothing is executed)."""
        if entry.spec is None or self._in_active_run(entry):
            return
        if not entry.exists():
            show_message(self, "Folder not found", f"{entry.path} does not exist.", "warning")
            return
        self.statusBar().showMessage(f"Inspecting the files of {entry.name}\u2026", 4000)
        run_in_background(_inspect_bundle, dataclasses.replace(entry.spec, entry=""), self.config.copy(),
                          on_result=lambda result, e=entry: self._show_entry_dialog(e, result),
                          on_error=lambda error, e=entry: self._inspect_failed(e, error),
                          owner=self, name="inspect-bundle")

    def _inspect_failed(self, entry: SampleEntry, error: Any) -> None:
        self.log_view.append_message(f"Cannot inspect {entry.path}: {error}", "WARNING")
        show_message(self, "Cannot inspect the sample", f"The files of {entry.name} could not be read.", "warning",
                     details=str(error))

    def _show_entry_dialog(self, entry: SampleEntry, result: Any) -> None:
        if entry not in self.entries or entry.spec is None or self._in_active_run(entry):
            return  # removed or started meanwhile
        bundle, ranked = result
        dialog = EntryPointDialog(bundle, ranked, current=entry.spec.entry, parent=self)
        dialog.accepted.connect(lambda e=entry, d=dialog: self.set_entry_point(e, d.selected_entry()))
        self._exec_dialog(dialog)

    def set_entry_point(self, entry: SampleEntry, rel: str) -> None:
        """Launch ``rel`` (path inside the multi-file sample; "" = chosen automatically) in the next analysis."""
        if entry.spec is None or self._in_active_run(entry):
            return
        rel = str(rel or "").replace("\\", "/").strip("/")
        if rel == entry.spec.entry:
            return
        entry.spec = dataclasses.replace(entry.spec, entry=rel)
        if entry.status != STATUS_QUEUED:
            entry.reset()  # another entry file means another analysis
        entry.resolved_entry = ""
        self._refresh_entry(entry)
        self._refresh_summary()
        self._update_actions()
        self.log_view.append_message(f"{entry.display_name()}: entry file "
                                     f"{rel or 'chosen automatically'}", "INFO")

    # ================================================================== window drag & drop
    def dragEnterEvent(self, event) -> None:  # noqa: N802
        if QueueWidget.local_paths(event.mimeData()):
            QueueWidget.accept_copy(event)
        else:
            event.ignore()

    def dragMoveEvent(self, event) -> None:  # noqa: N802
        if event.mimeData() is not None and event.mimeData().hasUrls():
            QueueWidget.accept_copy(event)
        else:
            event.ignore()

    def dropEvent(self, event) -> None:  # noqa: N802
        dropped = QueueWidget.local_paths(event.mimeData())
        if not dropped or not QueueWidget.accept_copy(event):
            event.ignore()
            return
        if len(dropped) == 1 and dropped[0].lower().endswith(".json") and os.path.isfile(dropped[0]):
            self.open_report_file(dropped[0])  # a dropped report.json is opened, not analysed
        else:
            self._defer_add(dropped)

    # ================================================================== view / theme
    def show_live_tab(self) -> None:
        self.tabs.setCurrentWidget(self.live_tab)

    def show_report_tab(self) -> None:
        self.tabs.setCurrentWidget(self.report_view)

    def set_theme(self, name: str, persist: bool = False) -> None:
        name = str(name or "dark").lower()
        if name not in theme.THEMES:
            name = "dark"
        app = QApplication.instance()
        if app is not None:
            theme.apply_theme(app, name)
        action = self.theme_actions.get(name)
        if action is not None and not action.isChecked():
            action.setChecked(True)
        if persist and self.config.get("general.theme", "dark") != name:
            try:
                self.config.set("general.theme", name)
                self.config.save()
            except Exception as exc:  # noqa: BLE001 - keep the GUI alive
                self.log_view.append_message(f"Could not save the theme setting: {exc}", "WARNING")

    def _on_theme_changed(self, *_args) -> None:
        self._refresh_all_entries()
        self.queue.viewport().update()
        current = theme.current_theme()
        action = self.theme_actions.get(current)
        if action is not None and not action.isChecked():
            action.setChecked(True)

    # ================================================================== running analyses
    @property
    def running(self) -> bool:
        return self._running

    def start_analysis(self) -> None:
        """Analyse the queued samples (or, after confirmation, the selected/all samples again)."""
        if self._running:
            return
        entries = [e for e in self.entries if e.status == STATUS_QUEUED]
        if not entries:
            candidates = self.selected_entries() or list(self.entries)
            if not candidates:
                show_message(self, "Nothing to analyse", "Add sample files or folders to the queue first.")
                return
            if not ask_yes_no(self, "Analyse again?",
                              f"There are no queued samples. Analyse {len(candidates)} sample(s) again?",
                              default=True):
                return
            for entry in candidates:
                entry.reset()
                self._refresh_entry(entry)
            entries = candidates
        options = self.options.build_options()
        if not options.static and not options.dynamic:
            show_message(self, "No analysis selected", "Enable static and/or dynamic analysis.", "warning")
            return
        runnable: list[SampleEntry] = []
        for entry in entries:
            if entry.exists():
                runnable.append(entry)
            else:
                entry.status = STATUS_MISSING
                self._refresh_entry(entry)
                what = "Folder" if entry.is_bundle else "Sample"
                self.log_view.append_message(f"{what} not found, skipped: {entry.path}", "WARNING")
        self._refresh_summary()
        if not runnable:
            return
        self._run_entries = runnable
        mode = "static + dynamic" if options.static and options.dynamic else "dynamic" if options.dynamic else "static"
        bundles = sum(1 for e in runnable if e.is_bundle)
        extra = f" ({bundles} multi-file)" if bundles else ""
        self.log_view.append_message(f"Starting {mode} analysis of {len(runnable)} sample(s){extra}", "INFO")
        worker = PipelineThread.for_analysis(self.config, [e.sample_input() for e in runnable], options)
        self._start_worker(worker, "analyze")

    def stop_analysis(self) -> None:
        worker = self.worker
        if worker is None or not self._running:
            return
        worker.request_stop()
        self.stop_button.setEnabled(False)
        self.stop_action.setEnabled(False)
        self.stage_label.setText("Stopping\u2026 (the current stage finishes first)")
        self.log_view.append_message("Stop requested", "WARNING")

    def run_reprocess(self, report_path: str, rule_types: Optional[list] = None, signatures: bool = False,
                      rules: bool = True, reports: bool = True, output_dir: str = "") -> bool:
        """Regenerate rules/reports for an existing report.json in the worker thread."""
        if self._running:
            show_message(self, "Busy", "Wait until the running job has finished.", "warning")
            return False
        report_path = _clean_path(report_path)
        if not report_path or not os.path.exists(report_path):
            show_message(self, "Report not found", f"{report_path or '(no path)'} does not exist.", "warning")
            return False
        self._run_entries = []
        self.log_view.append_message(f"Re-processing {report_path}", "INFO")
        worker = PipelineThread.for_reprocess(self.config, report_path, rule_types=rule_types, signatures=signatures,
                                              rules=rules, reports=reports, output_dir=_clean_path(output_dir))
        self._start_worker(worker, MODE_REPROCESS)
        return True

    def _start_worker(self, worker: PipelineThread, mode: str) -> None:
        self.worker = worker
        self._run_mode = mode
        self._run_failed = ""
        self.last_summary = {}
        self.event_counts = Counter()
        self.status_table.clear()
        worker.log_record.connect(self._on_log)
        worker.progress.connect(self._on_progress)
        worker.sample_started.connect(self._on_sample_started)
        worker.sample_finished.connect(self._on_sample_finished)
        worker.batch_finished.connect(self._on_batch_finished)
        worker.plugin_status.connect(self._on_plugin_status)
        worker.confirm_requested.connect(self._on_confirm)
        worker.failed.connect(self._on_failed)
        worker.job_done.connect(self._on_job_done)
        worker.finished.connect(self._on_thread_finished)
        worker.confirm_handler_connected = True  # physical-host questions are answered by _on_confirm
        self._run_started = time.monotonic()
        self._set_running(True)
        if mode == MODE_REPROCESS:
            self.progress_bar.setRange(0, 0)  # busy indicator: re-processing reports no percentage
            self.sample_label.setText("Re-processing report")
            self.stage_label.setText("Regenerating rules and reports\u2026")
        else:
            self.progress_bar.setRange(0, 1000)
            self.progress_bar.setValue(0)
            self.sample_label.setText("Starting\u2026")
            self.stage_label.setText("Starting\u2026")
        self.show_live_tab()
        worker.start()

    # ------------------------------------------------------------ worker signal handlers (GUI thread)
    def _entry_for(self, payload: Any) -> Optional[SampleEntry]:
        """The queue entry a worker event is about: by the index in the run, else by location or name."""
        if not isinstance(payload, dict):
            return None
        entries = self._run_entries
        # "source": the file / folder / archive that was queued; "path": the (entry) file that was analysed
        keys = {path_key(str(payload[k])) for k in ("source", "path") if payload.get(k)}
        index = payload.get("sample_index")
        if isinstance(index, int) and 0 <= index < len(entries):
            entry = entries[index]
            if not keys or entry.match_key in keys:
                return entry
        if keys:
            for entry in entries:
                if entry.match_key in keys:
                    return entry
        for name in (payload.get("bundle"), payload.get("name"), payload.get("sample")):
            if name:
                for entry in entries:
                    if entry.name == str(name):
                        return entry
        return None

    def _on_log(self, payload: Any) -> None:
        self.event_counts["log"] += 1
        if isinstance(payload, dict):
            self.log_view.append_payload(payload)

    def _on_progress(self, payload: Any) -> None:
        self.event_counts["progress"] += 1
        if not isinstance(payload, dict):
            return
        count = max(1, _int(payload.get("sample_count"), 1))
        index = min(max(0, _int(payload.get("sample_index"), 0)), count - 1)
        percent = min(100.0, max(0.0, float(_int(payload.get("percent"), 0))))
        if self.progress_bar.maximum() > 0:
            self.progress_bar.setValue(int(round((index + percent / 100.0) / count * 1000)))
        stage = str(payload.get("message") or payload.get("stage") or "")
        prefix = f"[{index + 1}/{count}] " if count > 1 else ""
        self.stage_label.setText(f"{prefix}{stage}")
        self.stage_label.setToolTip(stage)
        entry = self._entry_for(payload)
        if entry is not None and entry.status == STATUS_RUNNING:
            entry.stage = str(payload.get("stage") or stage)
            self._refresh_entry(entry)

    def _on_sample_started(self, payload: Any) -> None:
        self.event_counts["sample_started"] += 1
        entry = self._entry_for(payload)
        self.status_table.clear()
        payload = payload if isinstance(payload, dict) else {}
        count = max(1, _int(payload.get("sample_count"), 1))
        index = _int(payload.get("sample_index"), 0)
        name = str(payload.get("bundle") or payload.get("name") or (entry.name if entry else ""))
        detail = ""
        if payload.get("bundle"):
            launched = str(payload.get("entry") or "")
            detail = (f" \u2013 {_int(payload.get('file_count'), 0)} files, "
                      + (f"entry {launched}" if launched else "no launchable file"))
        self.sample_label.setText(f"Analysing {name}{detail}" + (f"  ({index + 1} of {count})" if count > 1 else ""))
        if entry is not None:
            entry.status = STATUS_RUNNING
            entry.stage = ""
            entry.output_dir = str(payload.get("output_dir") or "")
            if payload.get("bundle"):
                entry.resolved_entry = str(payload.get("entry") or "")
                entry.resolved_files = _int(payload.get("file_count"), 0)
            self._refresh_entry(entry)
            self._refresh_summary()

    def _on_sample_finished(self, payload: Any) -> None:
        self.event_counts["sample_finished"] += 1
        entry = self._entry_for(payload)
        if entry is None or not isinstance(payload, dict):
            return
        entry.verdict = str(payload.get("verdict") or "")
        entry.score = payload.get("score")
        entry.output_dir = str(payload.get("output_dir") or entry.output_dir)
        entry.html_report = str(payload.get("html_report") or "")
        entry.status = STATUS_CANCELLED if payload.get("cancelled") else STATUS_DONE
        entry.stage = ""
        # keep the in-memory report only when the report writer did not produce report.json
        entry.report_obj = None if entry.has_report() else payload.get("report")
        self._refresh_entry(entry)
        self._refresh_summary()
        self._update_actions()
        if len(self._run_entries) > 1:
            self.log_view.append_message(f"{entry.display_name()}: {entry.status_text()} (score {entry.score})",
                                         "INFO")

    def _on_batch_finished(self, payload: Any) -> None:
        self.event_counts["batch_finished"] += 1
        if isinstance(payload, dict) and payload.get("output_dir"):
            self.last_batch_dir = str(payload.get("output_dir"))

    def _on_plugin_status(self, payload: Any) -> None:
        self.event_counts["plugin_status"] += 1
        if not isinstance(payload, dict) or not payload.get("plugin"):
            return
        record = {"plugin": str(payload.get("plugin")), "category": str(payload.get("category") or ""),
                  "status": str(payload.get("status") or ""), "message": str(payload.get("message") or "")}
        self.status_table.upsert(record)

    def _on_confirm(self, request: Any) -> None:
        """Physical-host question from the worker: modal, default 'skip', this run only, never saved."""
        self.event_counts["confirm"] += 1
        env = getattr(request, "environment", None) or self.environment
        answer = ask_physical_host(self, getattr(request, "sample_name", ""), env,
                                   vm_note=str(getattr(request, "vm_note", "") or ""))
        request.set_answer(answer)
        if answer == ANSWER_CANCEL:
            self.stage_label.setText("Cancelled at the physical-host warning")
            self.stop_button.setEnabled(False)
            self.stop_action.setEnabled(False)

    def _on_failed(self, message: str) -> None:
        self.event_counts["failed"] += 1
        self._run_failed = str(message or "unknown error")
        self.log_view.append_message(f"Job failed: {self._run_failed}", "ERROR")

    def _on_job_done(self, summary: Any) -> None:
        self.event_counts["job_done"] += 1
        self.log_view.flush()
        summary = dict(summary or {}) if isinstance(summary, dict) else {}
        self.last_summary = summary
        if self._run_mode == MODE_REPROCESS:
            self._reprocess_done(summary)
        else:
            self._analysis_done(summary)

    def _analysis_done(self, summary: dict) -> None:
        cancelled = bool(summary.get("cancelled"))
        error = summary.get("error") or self._run_failed
        for entry in self._run_entries:
            if entry.status == STATUS_RUNNING:
                entry.status = STATUS_CANCELLED if cancelled else STATUS_ERROR
                entry.error = "" if cancelled else str(error or "no result")
            elif entry.status == STATUS_QUEUED and (cancelled or error):
                entry.status = STATUS_CANCELLED if cancelled else STATUS_ERROR
                entry.error = "" if cancelled else str(error or "")
            elif entry.status == STATUS_QUEUED:
                entry.status = STATUS_ERROR  # the pipeline could not open it (e.g. no readable file) - see the log
                entry.error = "not analysed (see the log)"
            self._refresh_entry(entry)
        self._refresh_summary()
        finished = [e for e in self._run_entries if e.status in (STATUS_DONE, STATUS_CANCELLED) and e.output_dir]
        verdicts = Counter((e.verdict or "unknown") for e in finished if e.status == STATUS_DONE)
        parts = [f"{n} {v}" for v, n in verdicts.most_common()]
        state = "cancelled" if cancelled else "failed" if error else "finished"
        text = f"Analysis {state}: {len(finished)} of {len(self._run_entries)} sample(s) analysed"
        if parts:
            text += " (" + ", ".join(parts) + ")"
        self.log_view.append_message(text, "ERROR" if error else "WARNING" if cancelled else "INFO")
        self.stage_label.setText(text)
        if not error and not cancelled:
            self.progress_bar.setValue(self.progress_bar.maximum())
        target = next((e for e in reversed(finished) if e.is_finished()), None)
        if target is not None:
            self._show_entry_report(target, switch=True)
            if (len(self._run_entries) == 1 and not cancelled and target.html_report
                    and bool(self.config.get("general.open_report_when_done", True)) and not is_offscreen()
                    and os.path.isfile(target.html_report)):
                open_local_path(target.html_report)
        if error:
            show_message(self, "Analysis failed", "The analysis job failed.", "error", details=str(error))

    def _reprocess_done(self, summary: dict) -> None:
        error = summary.get("error") or self._run_failed
        if error:
            self.stage_label.setText("Re-processing failed")
            show_message(self, "Re-processing failed", "Rules/reports could not be regenerated.", "error",
                         details=str(error))
            return
        report_path = str(summary.get("report_path") or "")
        text = f"Re-processing finished: {summary.get('rules', 0)} rule(s) - {summary.get('output_dir', '')}"
        self.log_view.append_message(text, "INFO")
        self.stage_label.setText(text)
        if report_path and os.path.isfile(report_path):
            self._load_report_async(report_path, switch=True)

    def _on_thread_finished(self) -> None:
        worker = self.worker
        if worker is not None:
            worker.wait(5000)
        self.last_worker = worker
        self.worker = None
        self._set_running(False)
        if self.progress_bar.maximum() == 0:
            self.progress_bar.setRange(0, 1000)
            self.progress_bar.setValue(0 if self._run_failed else 1000)
        self.sample_label.setText("No analysis running")
        self._update_elapsed()
        self.run_finished.emit(dict(self.last_summary))
        if self._close_after_run:
            QTimer.singleShot(0, self.close)

    def _set_running(self, running: bool) -> None:
        self._running = running
        if running:
            self._elapsed_timer.start()
        else:
            self._elapsed_timer.stop()
        self._update_actions()

    def _update_actions(self) -> None:
        running = self._running
        has_entries = bool(self.entries)
        self.start_button.setEnabled(not running and has_entries)
        self.start_action.setEnabled(not running and has_entries)
        self.stop_button.setEnabled(running and not (self.worker is not None and self.worker.stop_requested))
        self.stop_action.setEnabled(self.stop_button.isEnabled())
        self.options.setEnabled(not running)
        for widget in (self.remove_button, self.clear_button, self.remove_action, self.clear_action,
                       self.requeue_action):
            widget.setEnabled(has_entries)
        self.reprocess_action.setEnabled(not running)
        self.settings_action.setEnabled(True)
        is_admin = bool(getattr(self.environment, "is_admin", False))
        self.admin_action.setEnabled(not running and not is_admin and sys.platform == "win32")
        self.admin_action.setText("Running as administrator" if is_admin else "Relaunch as &administrator")

    def _update_elapsed(self) -> None:
        if not self._run_started:
            self.elapsed_label.setText("")
            return
        seconds = int(time.monotonic() - self._run_started)
        self.elapsed_label.setText(f"{seconds // 60:d}:{seconds % 60:02d}")

    # ================================================================== reports
    def _on_queue_selection(self) -> None:
        self._update_actions()
        self._selection_timer.start()

    def _show_selected_report(self) -> None:
        entries = self.selected_entries()
        if len(entries) == 1 and entries[0].is_finished():
            self._show_entry_report(entries[0], switch=False)

    def _on_queue_activated(self, item: QTreeWidgetItem, _column: int = 0) -> None:
        entry = self._entry_for_item(item)
        if entry is not None and entry.is_finished():
            self._show_entry_report(entry, switch=True)

    def _show_entry_report(self, entry: SampleEntry, switch: bool = False) -> None:
        if entry.has_report():
            current = os.path.normcase(os.path.abspath(self.report_view.source_path or ""))
            if self.report_view.has_report() and current == os.path.normcase(os.path.abspath(entry.report_path)):
                if switch:
                    self.show_report_tab()
                return
            self._load_report_async(entry.report_path, switch=switch, output_dir=entry.output_dir)
        elif entry.report_obj is not None:
            self._report_token += 1  # invalidate pending file loads
            self.report_view.load_report(entry.report_obj, entry.output_dir)
            if switch:
                self.show_report_tab()

    def _load_report_async(self, path: str, switch: bool = False, output_dir: str = "") -> None:
        """Parse a report.json in a background thread, then show it in the report view."""
        self._report_token += 1
        token = self._report_token
        self.statusBar().showMessage(f"Loading {path}\u2026", 3000)
        run_in_background(ReportView.read_report, path,
                          on_result=lambda result, t=token, s=switch, d=output_dir: self._report_read(t, result, s, d),
                          on_error=lambda error, t=token, p=path: self._report_failed(t, p, error),
                          owner=self, name="read-report")

    def _report_read(self, token: int, result: Any, switch: bool, output_dir: str) -> None:
        if token != self._report_token:
            return  # a newer request superseded this one
        data, resolved = result
        self.report_view.load_dict(data, source_path=resolved, output_dir=output_dir or os.path.dirname(resolved))
        if switch:
            self.show_report_tab()
        self.statusBar().showMessage(f"Report loaded: {resolved}", 4000)
        self.report_shown.emit(str(resolved))

    def _report_failed(self, token: int, path: str, error: str) -> None:
        if token != self._report_token:
            return
        self.log_view.append_message(f"Cannot open report {path}: {error}", "ERROR")
        show_message(self, "Cannot open report", f"{path} could not be loaded.", "warning", details=str(error))

    def open_report_file(self, path: str) -> None:
        path = _clean_path(path)
        if path:
            self._load_report_async(path, switch=True)

    def open_report_dialog(self) -> None:
        path, _filter = QFileDialog.getOpenFileName(self, "Open report.json", self._last_dir(),
                                                    "ADAPT report (report.json *.json);;All files (*)")
        if path:
            self._remember_dir(os.path.dirname(path))
            self.open_report_file(path)

    def _on_report_loaded(self, data: Any) -> None:
        index = self.tabs.indexOf(self.report_view)
        sample = (data or {}).get("sample") if isinstance(data, dict) else None
        name = str((sample or {}).get("name") or "") if isinstance(sample, dict) else ""
        bundle = data.get("bundle") if isinstance(data, dict) else None
        if isinstance(bundle, dict) and bundle.get("name"):
            count = _int(bundle.get("file_count"), 0) or len(bundle.get("files") or [])
            name = f"{bundle['name']} ({count} files)" if count else str(bundle["name"])
        self.tabs.setTabText(index, f"Report \u2013 {name}" if name else "Report")

    # ================================================================== dialogs
    def _exec_dialog(self, dialog) -> Optional[int]:
        """Modal dialog; offscreen (tests) it is only shown and kept in ``_dialogs`` (never blocks)."""
        if is_offscreen():
            self._dialogs = [d for d in self._dialogs if _alive(d)][-10:]
            self._dialogs.append(dialog)
            dialog.show()
            return None
        try:
            return int(dialog.exec())
        finally:
            dialog.deleteLater()

    def show_settings(self, initial_tab: Optional[str] = None) -> None:
        dialog = SettingsDialog(self.config, plugin_manager=self.plugin_manager,
                                tool_results=self.tool_results, parent=self,
                                initial_tab=initial_tab if isinstance(initial_tab, str) else None,
                                environment=self.environment)
        dialog.saved.connect(self._settings_saved)
        dialog.tools_detected.connect(self._on_tools)
        self._exec_dialog(dialog)

    def _settings_saved(self, keys: Any) -> None:
        keys = [str(k) for k in (keys or [])]
        if not keys:
            return
        self.log_view.append_message(f"Settings saved ({len(keys)} change(s))", "INFO")
        if "general.theme" in keys:
            self.set_theme(str(self.config.get("general.theme", "dark")))
        self.options.apply_config_changes(keys)
        if any(k.startswith("vm.") for k in keys):
            self.refresh_vm_status()
        if any(k.startswith("tools.") for k in keys):
            self.refresh_tools()
        if any(k.startswith("plugins") or k == "general.extra_plugin_dirs" for k in keys):
            self.refresh_plugins()
        self._update_status_bar()

    def show_tools(self) -> None:
        dialog = ToolsDialog(self.config, self.tool_results, self)
        dialog.detected.connect(self._on_tools)
        self._exec_dialog(dialog)

    def show_plugins(self) -> None:
        self._exec_dialog(PluginsDialog(self.config, None, self))

    def show_reprocess(self) -> None:
        if self._running:
            show_message(self, "Busy", "Wait until the running job has finished.", "warning")
            return
        initial = self.report_view.source_path or ""
        dialog = ReprocessDialog(self.config, initial, self)
        if is_offscreen():
            self._exec_dialog(dialog)
            return
        try:
            accepted = dialog.exec()
            values = dialog.values() if accepted else None
        finally:
            dialog.deleteLater()
        if values:
            self.run_reprocess(**values)

    def show_about_dialog(self) -> None:
        found, total = self._tool_counts()
        show_about(self, self.environment, found, total)

    def show_plugin_guide(self) -> None:
        path = find_plugin_guide()
        if path is None:
            show_message(self, "Guide not found", "docs/PLUGIN_DEVELOPMENT.md was not found next to the "
                                                  "program or in the project folder.", "warning")
            return
        dialog = GuideDialog(path, self)
        dialog.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose, True)
        dialog.show()  # non-modal: can stay open next to the main window
        self._guide_dialog = dialog

    def relaunch_as_admin(self) -> None:
        """Restart elevated - only ever called when the user clicks the menu entry."""
        if self._running:
            show_message(self, "Busy", "Stop the running analysis before relaunching.", "warning")
            return
        from adapt.core.environment import relaunch_as_admin

        if getattr(sys, "frozen", False):
            extra = list(self.relaunch_args) or None
        else:
            extra = list(self.relaunch_args) + ["gui"]  # source: python -m adapt [-c cfg] gui
        try:
            ok = bool(relaunch_as_admin(extra))
        except Exception as exc:  # noqa: BLE001
            ok = False
            log.warning("Relaunch as administrator failed: %s", exc)
        if ok:
            self.log_view.append_message("Elevated instance started - closing this window", "INFO")
            self.close()
            app = QApplication.instance()
            if app is not None:
                app.quit()
        else:
            show_message(self, "Not relaunched", "The elevated instance was not started (UAC prompt declined or "
                                                 "not available).", "warning")

    # ================================================================== closing
    def showEvent(self, event) -> None:  # noqa: N802
        super().showEvent(event)
        if not self._splitter_fitted:
            self._splitter_fitted = True
            QTimer.singleShot(0, self._fit_left_splitter)

    def _on_left_splitter_moved(self, _pos: int, _index: int) -> None:
        self._splitter_user_sized = True  # never override the user's own split again

    def _fit_left_splitter(self) -> None:
        """Give the options panel its natural height (no scroll bar) when the window is tall enough."""
        if self._splitter_user_sized:
            return
        total = sum(self.left_splitter.sizes())
        if total <= 0:
            return
        area = self.left_splitter.widget(1)
        wanted = self.options.sizeHint().height()
        if isinstance(area, QScrollArea) and self.options.hasHeightForWidth():
            # word-wrapped labels: the height needed at the actual width (no vertical scroll bar)
            width = area.maximumViewportSize().width() - area.verticalScrollBar().sizeHint().width()
            wanted = max(wanted, self.options.heightForWidth(max(width, 1)))
        wanted += 2
        options_height = max(min(wanted, total - 220), total // 3)
        self.left_splitter.setSizes([total - options_height, options_height])

    def closeEvent(self, event) -> None:  # noqa: N802
        if self._running and self.worker is not None:
            if self._close_after_run:
                event.ignore()
                return
            if not ask_yes_no(self, "Analysis running", "An analysis is still running. Stop it and exit?",
                              default=False, informative="Already finished stages and reports are kept."):
                event.ignore()
                return
            self._close_after_run = True
            self.stop_analysis()
            event.ignore()  # closes when the worker has finished (see _on_thread_finished)
            return
        self._selection_timer.stop()
        self._elapsed_timer.stop()
        for dialog in self._dialogs:
            if _alive(dialog):
                dialog.close()
        self._dialogs.clear()
        wait_all(2000)
        event.accept()


def _alive(obj: Any) -> bool:
    try:
        from shiboken6 import isValid
    except Exception:  # pragma: no cover
        return obj is not None
    return obj is not None and isValid(obj)
