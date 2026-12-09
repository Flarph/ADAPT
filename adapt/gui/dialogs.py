"""Secondary dialogs: physical-host warning, tools, plugins, about, plugin guide, re-processing and the
questions about multi-file samples (folder mode, entry point)."""

from __future__ import annotations

import logging
import platform
import sys
from pathlib import Path
from typing import Any, Optional

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QRadioButton,
    QSplitter,
    QStyle,
    QTabWidget,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

from adapt.core import paths
from adapt.gui import theme
from adapt.gui.tasks import run_in_background
from adapt.gui.toolscan import ToolResults, detect_tools
from adapt.gui.widgets import (Column, DataTable, PathEdit, human_size, is_offscreen, muted_label,
                               reveal_in_explorer, show_message)
from adapt.gui.worker import ANSWER_CANCEL, ANSWER_EXECUTE, ANSWER_SKIP

log = logging.getLogger("adapt.gui.dialogs")

try:
    from adapt.cli import RULE_TYPES
except Exception:  # pragma: no cover - defensive
    RULE_TYPES = ("yara", "sigma", "snort")


def environment_summary(env: Any) -> str:
    """One-line description of the analysis host (VM/physical, admin, Sysmon)."""
    if env is None:
        return "Environment: detecting\u2026"
    try:
        if getattr(env, "is_vm", False):
            where = f"VM ({getattr(env, 'vm_type', '') or 'unknown'})"
        else:
            where = "PHYSICAL HOST"
        admin = "admin" if getattr(env, "is_admin", False) else "not elevated"
        if getattr(env, "sysmon_running", False):
            sysmon = "Sysmon running"
        elif getattr(env, "sysmon_installed", False):
            sysmon = "Sysmon stopped"
        else:
            sysmon = "no Sysmon"
        return f"{where} \u00b7 {admin} \u00b7 {sysmon}"
    except Exception:  # pragma: no cover - defensive
        return "Environment: unknown"


# ==========================================================================
# physical host warning
# ==========================================================================


class PhysicalHostDialog(QDialog):
    """Explicit confirmation before executing samples outside a VM.

    The safe choice ("Skip dynamic analysis") is the default button and also the
    result of Escape / closing the window. "Execute on this host" stays disabled
    until the acknowledgement box is ticked. The answer applies to the current
    run only and is never stored.
    """

    def __init__(self, sample_name: str, environment: Any = None, parent: Optional[QWidget] = None,
                 vm_note: str = ""):
        super().__init__(parent)
        self.setWindowTitle("Dynamic analysis on a physical host")
        self.setModal(True)
        self.answer = ANSWER_SKIP

        icon = QLabel()
        icon.setPixmap(self.style().standardIcon(QStyle.StandardPixmap.SP_MessageBoxWarning).pixmap(48, 48))
        icon.setAlignment(Qt.AlignmentFlag.AlignTop)
        title = QLabel("No virtual machine detected")
        title.setObjectName("titleLabel")
        sample = sample_name or "the sample"
        text = QLabel(
            f"ADAPT is about to <b>execute {_html_escape(sample)}</b> on this computer for dynamic analysis."
            "<br><br>Malware executed outside a disposable virtual machine can encrypt or destroy your files, "
            "steal credentials, spread over the network and survive the analysis. Only continue on a dedicated "
            "machine you can wipe.")
        text.setWordWrap(True)
        text.setTextFormat(Qt.TextFormat.RichText)
        env = QLabel(f"Host: {environment_summary(environment)}")
        env.setObjectName("warningLabel")
        self.vm_label: Optional[QLabel] = None
        if vm_note:
            # why the disposable VM (Windows Sandbox) was not used + how to enable it
            self.vm_label = QLabel(str(vm_note))
            self.vm_label.setObjectName("warningLabel")
            self.vm_label.setWordWrap(True)
            self.vm_label.setTextFormat(Qt.TextFormat.PlainText)
            self.vm_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        note = muted_label("This answer applies to the current run only and is not saved. "
                           "Static analysis runs either way.")
        self.ack_check = QCheckBox("I understand the risk and want to execute the sample(s) on this computer")

        self.execute_button = QPushButton("Execute on this host")
        self.execute_button.setEnabled(False)
        self.execute_button.setAutoDefault(False)
        self.skip_button = QPushButton("Skip dynamic analysis")
        self.skip_button.setDefault(True)
        self.skip_button.setAutoDefault(True)
        self.cancel_button = QPushButton("Cancel run")
        self.cancel_button.setAutoDefault(False)
        self.ack_check.toggled.connect(self.execute_button.setEnabled)
        self.execute_button.clicked.connect(self._execute)
        self.skip_button.clicked.connect(self._skip)
        self.cancel_button.clicked.connect(self._cancel)

        body = QVBoxLayout()
        body.addWidget(title)
        body.addWidget(text)
        body.addWidget(env)
        if self.vm_label is not None:
            body.addWidget(self.vm_label)
        body.addSpacing(6)
        body.addWidget(self.ack_check)
        body.addWidget(note)
        top = QHBoxLayout()
        top.addWidget(icon)
        top.addLayout(body, 1)
        buttons = QHBoxLayout()
        buttons.addWidget(self.execute_button)
        buttons.addStretch(1)
        buttons.addWidget(self.skip_button)
        buttons.addWidget(self.cancel_button)
        layout = QVBoxLayout(self)
        layout.addLayout(top)
        layout.addLayout(buttons)
        self.skip_button.setFocus()
        self.resize(560, 360 if self.vm_label is not None else 300)

    def _execute(self) -> None:
        if not self.ack_check.isChecked():  # defensive: button is disabled anyway
            return
        self.answer = ANSWER_EXECUTE
        self.accept()

    def _skip(self) -> None:
        self.answer = ANSWER_SKIP
        self.reject()

    def _cancel(self) -> None:
        self.answer = ANSWER_CANCEL
        self.reject()

    def reject(self) -> None:  # Escape / window close -> keep the safe answer
        if self.answer == ANSWER_EXECUTE:
            self.answer = ANSWER_SKIP
        super().reject()


def ask_physical_host(parent: Optional[QWidget], sample_name: str, environment: Any = None,
                      vm_note: str = "") -> str:
    """Show :class:`PhysicalHostDialog`; offscreen (tests) never shows it and answers 'skip'."""
    if is_offscreen():
        log.warning("Physical-host confirmation requested in offscreen mode - dynamic analysis skipped")
        return ANSWER_SKIP
    dialog = PhysicalHostDialog(sample_name, environment, parent, vm_note=vm_note)
    dialog.exec()
    answer = dialog.answer
    dialog.deleteLater()
    return answer


def _html_escape(text: str) -> str:
    return (str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;"))


# ==========================================================================
# tools
# ==========================================================================


class ToolsDialog(QDialog):
    """Result of :meth:`ToolLocator.detect_all` (incl. ignored invalid settings) with a re-detect button."""

    detected = Signal(object)  # ToolResults

    def __init__(self, config, results: Optional[dict] = None, parent: Optional[QWidget] = None):
        super().__init__(parent)
        self.setWindowTitle("External tools")
        self.config = config
        self.results: ToolResults = ToolResults.of(results)
        self._busy = False
        self.table = DataTable([
            Column("Tool", "title", width=130),
            Column("Status", "status", width=150, color=_tool_status_color),
            Column("Path", "path", max_width=520),
            Column("Description", "description"),
            Column("Config key", "key", width=120),
        ], key_func=lambda r: r.get("name"))
        self.invalid_label = QLabel()
        self.invalid_label.setObjectName("warningLabel")
        self.invalid_label.setWordWrap(True)
        self.invalid_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.invalid_label.hide()
        self.summary = muted_label("", wrap=False)
        self.redetect_button = QPushButton("Re-detect")
        self.redetect_button.setAutoDefault(False)
        self.redetect_button.clicked.connect(self.detect)
        hint = muted_label("Configure tool paths in Tools \u2192 Settings \u2192 Tools. Empty paths are auto-detected.")
        close = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        close.rejected.connect(self.reject)
        bottom = QHBoxLayout()
        bottom.addWidget(self.redetect_button)
        bottom.addWidget(self.summary, 1)
        bottom.addWidget(close)
        layout = QVBoxLayout(self)
        layout.addWidget(hint)
        layout.addWidget(self.invalid_label)
        layout.addWidget(self.table, 1)
        layout.addLayout(bottom)
        self.resize(900, 420)
        if self.results:
            self._show(self.results)
        else:
            self.detect()

    def detect(self) -> None:
        if self._busy:
            return
        self._busy = True
        self.redetect_button.setEnabled(False)
        self.summary.setText("Detecting\u2026")
        run_in_background(detect_tools, self.config.copy(), on_result=self._done, on_error=self._failed,
                          owner=self, name="tools-dialog")

    def _done(self, results: Any) -> None:
        self._busy = False
        self.redetect_button.setEnabled(True)
        self.results = ToolResults.of(results)
        self._show(self.results)
        self.detected.emit(ToolResults.of(self.results))

    def _failed(self, error: str) -> None:
        self._busy = False
        self.redetect_button.setEnabled(True)
        self.summary.setText(f"Detection failed: {error}")

    def _show(self, results: Any) -> None:
        try:
            from adapt.core.tools import TOOLS
        except Exception:  # pragma: no cover
            TOOLS = {}
        results = ToolResults.of(results)
        rows = []
        for name, path in results.items():
            spec = TOOLS.get(name)
            invalid = name in results.invalid
            status = "found" if path else "not found"
            if invalid:
                status += " (setting ignored)"
            rows.append({"name": name, "title": getattr(spec, "title", "") or name, "path": path or "",
                         "status": status, "invalid": invalid,
                         "description": getattr(spec, "description", ""), "key": f"tools.{name}"})
        self.table.set_records(rows)
        found = sum(1 for r in rows if r["path"])
        messages = results.invalid_messages()
        self.invalid_label.setText("Invalid tool settings (fix them in Tools \u2192 Settings \u2192 Tools):\n"
                                   + "\n".join(messages) if messages else "")
        self.invalid_label.setVisible(bool(messages))
        extra = f" \u00b7 {len(messages)} invalid setting(s) ignored" if messages else ""
        self.summary.setText(f"{found} of {len(rows)} tools found{extra}")


def _tool_status_color(_value: Any, record: dict) -> str:
    if record.get("invalid"):
        return "warning" if record.get("path") else "error"
    return "ok" if record.get("path") else "warning"


# ==========================================================================
# plugins
# ==========================================================================


class PluginsDialog(QDialog):
    """Every discovered plugin (``describe_all``) plus plugin load errors."""

    loaded = Signal()

    def __init__(self, config, manager: Any = None, parent: Optional[QWidget] = None):
        super().__init__(parent)
        self.setWindowTitle("Plugins")
        self.config = config
        self.plugins: list[dict] = []
        self.load_errors: list[dict] = []
        self.ready = False

        self.tabs = QTabWidget()
        self.plugin_table = DataTable([
            Column("Category", "category_title", width=150),
            Column("Name", "name", width=150),
            Column("Title", "title", width=200),
            Column("Enabled", "enabled_text", width=70, color=lambda v, r: "ok" if r.get("enabled") else "muted"),
            Column("Admin", "admin_text", width=60),
            Column("Version", "version", width=70),
            Column("Options", "option_count", kind="int", width=70),
            Column("Origin", "origin", width=160),
            Column("Description", "description"),
        ], key_func=lambda r: r.get("name"))
        self.error_table = DataTable([
            Column("Source", "source", width=320),
            Column("Error", "error"),
        ])
        self.error_details = QPlainTextEdit()
        self.error_details.setReadOnly(True)
        self.error_details.setFont(theme.monospace_font())
        self.error_details.setPlaceholderText("Select an error to see the traceback.")
        self.error_table.row_selected.connect(
            lambda rec: self.error_details.setPlainText((rec or {}).get("details") or (rec or {}).get("error", "")))
        errors_page = QSplitter(Qt.Orientation.Vertical)
        errors_page.addWidget(self.error_table)
        errors_page.addWidget(self.error_details)
        errors_page.setSizes([220, 200])
        self.tabs.addTab(self.plugin_table, "Plugins")
        self.tabs.addTab(errors_page, "Load errors")

        self.summary = muted_label("Loading plugins\u2026", wrap=False)
        hint = muted_label("Enable/disable plugins and edit their options in Tools \u2192 Settings \u2192 Plugins. "
                           "Drop-in plugins: see Help \u2192 Plugin development guide.")
        close = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        close.rejected.connect(self.reject)
        bottom = QHBoxLayout()
        bottom.addWidget(self.summary, 1)
        bottom.addWidget(close)
        layout = QVBoxLayout(self)
        layout.addWidget(hint)
        layout.addWidget(self.tabs, 1)
        layout.addLayout(bottom)
        self.resize(1000, 520)

        if manager is not None and getattr(manager, "_discovered", True):
            try:
                self._show((manager.describe_all(), list(manager.load_errors)))
            except Exception as exc:
                log.exception("Cannot list plugins")
                self._failed(str(exc))
        else:
            cfg = manager.config if manager is not None else config.copy()
            run_in_background(_describe_plugins, cfg, on_result=self._show, on_error=self._failed, owner=self,
                              name="plugins-dialog")

    def _failed(self, error: str) -> None:
        self.summary.setText(f"Plugin discovery failed: {error}")

    def _show(self, result: tuple) -> None:
        from adapt.core.plugin import CATEGORY_TITLES

        infos, errors = result
        rows = []
        for info in infos or []:
            row = dict(info)
            row["category_title"] = CATEGORY_TITLES.get(info.get("category"), info.get("category") or "?")
            row["enabled_text"] = "yes" if info.get("enabled", True) else "no"
            row["admin_text"] = "yes" if info.get("requires_admin") else ""
            row["option_count"] = len(info.get("options") or [])
            origin = str(info.get("origin") or "builtin")
            row["origin"] = "built-in" if origin == "builtin" else origin
            if info.get("error"):
                row["description"] = f"ERROR: {info['error']}"
            rows.append(row)
        self.plugins = rows
        self.load_errors = [dict(e) for e in (errors or [])]
        self.plugin_table.set_records(rows)
        self.error_table.set_records(self.load_errors)
        self.tabs.setTabText(0, f"Plugins ({len(rows)})")
        self.tabs.setTabText(1, f"Load errors ({len(self.load_errors)})")
        enabled = sum(1 for r in rows if r.get("enabled", True))
        text = f"{len(rows)} plugins, {enabled} enabled"
        if self.load_errors:
            text += f" \u00b7 {len(self.load_errors)} load error(s)"
            self.tabs.setCurrentIndex(1)
        self.summary.setText(text)
        self.ready = True
        self.loaded.emit()


def _describe_plugins(config) -> tuple[list[dict], list[dict]]:
    from adapt.core.registry import PluginManager

    manager = PluginManager(config)
    manager.discover()
    return manager.describe_all(), list(manager.load_errors)


# ==========================================================================
# about / guide
# ==========================================================================


def about_text(environment: Any = None, tools_found: Optional[int] = None, tools_total: Optional[int] = None) -> str:
    try:
        from adapt import APP_FULL_NAME, APP_NAME, __version__
    except Exception:  # pragma: no cover
        APP_NAME, APP_FULL_NAME, __version__ = "ADAPT", "ADAPT", "?"
    try:
        from PySide6 import __version__ as pyside_version
        from PySide6.QtCore import qVersion

        qt = f"PySide6 {pyside_version} (Qt {qVersion()})"
    except Exception:  # pragma: no cover
        qt = "PySide6"
    lines = [
        f"<h3>{_html_escape(APP_NAME)} {_html_escape(__version__)}</h3>",
        f"<p>{_html_escape(APP_FULL_NAME)}</p>",
        "<p>Automated static and dynamic malware analysis for Windows with YARA, Sigma and Snort rule "
        "generation.</p>",
        f"<p>Python {platform.python_version()} \u00b7 {qt}<br>",
        f"Mode: {'frozen executable' if paths.is_frozen() else 'source'} \u00b7 Folder: "
        f"{_html_escape(str(paths.base_dir()))}<br>",
    ]
    if environment is not None:
        lines.append(f"Host: {_html_escape(environment_summary(environment))}<br>")
    if tools_found is not None and tools_total is not None:
        lines.append(f"External tools found: {tools_found}/{tools_total}<br>")
    lines.append("</p><p><b>Only analyse malware inside an isolated, disposable virtual machine.</b></p>")
    return "".join(lines)


def show_about(parent: Optional[QWidget], environment: Any = None, tools_found: Optional[int] = None,
               tools_total: Optional[int] = None) -> None:
    text = about_text(environment, tools_found, tools_total)
    if is_offscreen():
        log.info("About: %s", text)
        return
    QMessageBox.about(parent, "About ADAPT", text)


def find_plugin_guide() -> Optional[Path]:
    """docs/PLUGIN_DEVELOPMENT.md next to the executable or in the project root (if present)."""
    candidates = []
    try:
        base = paths.base_dir()
        candidates += [base / "docs" / "PLUGIN_DEVELOPMENT.md", base / "PLUGIN_DEVELOPMENT.md"]
    except Exception:  # pragma: no cover
        pass
    if getattr(sys, "frozen", False):
        exe_dir = Path(sys.executable).resolve().parent
        candidates += [exe_dir / "docs" / "PLUGIN_DEVELOPMENT.md", exe_dir / "PLUGIN_DEVELOPMENT.md"]
    try:
        candidates.append(paths.resource("docs", "PLUGIN_DEVELOPMENT.md"))
    except Exception:  # pragma: no cover
        pass
    candidates.append(Path(__file__).resolve().parents[2] / "docs" / "PLUGIN_DEVELOPMENT.md")
    for candidate in candidates:
        try:
            if candidate.is_file():
                return candidate
        except OSError:
            continue
    return None


class GuideDialog(QDialog):
    """Markdown viewer for the plugin development guide."""

    def __init__(self, path: Path, parent: Optional[QWidget] = None):
        super().__init__(parent)
        self.path = Path(path)
        self.setWindowTitle(f"Plugin development guide - {self.path.name}")
        self.browser = QTextBrowser()
        self.browser.setOpenExternalLinks(True)
        self.browser.setSearchPaths([str(self.path.parent)])
        try:
            text = self.path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            text = f"# Cannot read the guide\n\n{exc}"
        self.browser.setMarkdown(text)
        self.find_edit = QLineEdit()
        self.find_edit.setPlaceholderText("Find\u2026 (Enter = next)")
        self.find_edit.setClearButtonEnabled(True)
        self.find_edit.returnPressed.connect(self.find_next)
        reveal = QPushButton("Show file")
        reveal.setAutoDefault(False)
        reveal.clicked.connect(lambda: reveal_in_explorer(self.path))
        close = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        close.rejected.connect(self.reject)
        top = QHBoxLayout()
        top.addWidget(self.find_edit, 1)
        top.addWidget(reveal)
        path_label = muted_label(str(self.path), wrap=False)
        path_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        bottom = QHBoxLayout()
        bottom.addWidget(path_label, 1)
        bottom.addWidget(close)
        layout = QVBoxLayout(self)
        layout.addLayout(top)
        layout.addWidget(self.browser, 1)
        layout.addLayout(bottom)
        self.resize(900, 700)

    def find_next(self) -> bool:
        text = self.find_edit.text()
        if not text:
            return False
        if self.browser.find(text):
            return True
        cursor = self.browser.textCursor()
        cursor.movePosition(cursor.MoveOperation.Start)
        self.browser.setTextCursor(cursor)
        return self.browser.find(text)


# ==========================================================================
# re-processing
# ==========================================================================


class ReprocessDialog(QDialog):
    """Options for "Regenerate rules / reports from report.json"."""

    def __init__(self, config, initial_path: str = "", parent: Optional[QWidget] = None):
        super().__init__(parent)
        self.setWindowTitle("Regenerate rules / reports")
        self.report_edit = PathEdit("file", file_filter="ADAPT report (report.json);;JSON files (*.json);;"
                                                        "All files (*)", caption="Select report.json",
                                    placeholder="\u2026\\report.json of a previous analysis")
        self.report_edit.setText(initial_path or "")
        wanted = {str(t).lower() for t in (config.list_of("analysis.rule_types") or RULE_TYPES)}
        self.rule_checks: dict[str, QCheckBox] = {}
        rules_row = QHBoxLayout()
        titles = {"yara": "YARA", "sigma": "Sigma", "snort": "Snort"}
        for rule_type in RULE_TYPES:
            check = QCheckBox(titles.get(rule_type, rule_type.title()))
            check.setChecked(rule_type in wanted)
            self.rule_checks[rule_type] = check
            rules_row.addWidget(check)
        rules_row.addStretch(1)
        self.signatures_check = QCheckBox("Re-evaluate behaviour signatures first")
        self.signatures_check.setToolTip("Run the signature plugins again (e.g. after updating them)")
        self.rules_check = QCheckBox("Regenerate detection rules")
        self.rules_check.setChecked(True)
        self.reports_check = QCheckBox("Rewrite reports (JSON/HTML)")
        self.reports_check.setChecked(True)
        self.output_edit = PathEdit("dir", placeholder="same folder as the report", caption="Output folder")

        form = QFormLayout()
        form.addRow("Report:", self.report_edit)
        form.addRow("Rule types:", rules_row)
        form.addRow("", self.signatures_check)
        form.addRow("", self.rules_check)
        form.addRow("", self.reports_check)
        form.addRow("Output folder:", self.output_edit)
        group = QGroupBox("Re-process an existing analysis (the sample is not executed again)")
        group.setLayout(form)
        self.buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        self.ok_button = self.buttons.button(QDialogButtonBox.StandardButton.Ok)
        self.ok_button.setText("Regenerate")
        self.ok_button.setObjectName("primaryButton")
        self.buttons.accepted.connect(self.accept)
        self.buttons.rejected.connect(self.reject)
        layout = QVBoxLayout(self)
        layout.addWidget(group)
        layout.addWidget(self.buttons)
        self.report_edit.textChanged.connect(self._update_ok)
        self.rules_check.toggled.connect(self._update_ok)
        self.reports_check.toggled.connect(self._update_ok)
        self.signatures_check.toggled.connect(self._update_ok)
        self._update_ok()
        self.resize(640, 300)

    def report_path(self) -> str:
        return self.report_edit.text()

    def _valid_report(self) -> bool:
        text = self.report_path()
        if not text:
            return False
        path = Path(text)
        return (path.is_file()) or (path.is_dir() and (path / "report.json").is_file())

    def _update_ok(self, *_args) -> None:
        any_action = self.rules_check.isChecked() or self.reports_check.isChecked() or \
            self.signatures_check.isChecked()
        self.ok_button.setEnabled(self._valid_report() and any_action)

    def values(self) -> dict:
        return {
            "report_path": self.report_path(),
            "rule_types": [t for t, c in self.rule_checks.items() if c.isChecked()],
            "signatures": self.signatures_check.isChecked(),
            "rules": self.rules_check.isChecked(),
            "reports": self.reports_check.isChecked(),
            "output_dir": self.output_edit.text(),
        }

    def accept(self) -> None:
        if not self._valid_report():
            show_message(self, "Regenerate", "Select an existing report.json first.", "warning")
            return
        super().accept()


# ==========================================================================
# multi-file samples
# ==========================================================================

FOLDER_MODE_BUNDLE = "bundle"
FOLDER_MODE_SEPARATE = "separate"


def ask_folder_mode(parent: Optional[QWidget], folders: list[tuple[str, int]]) -> tuple[str, bool]:
    """Ask how folders that contain several files are analysed: ``(mode, remember)``.

    ``folders`` holds ``(path, file count)``. ``mode`` is "bundle" (the files of a folder are ONE sample),
    "separate" (every file is a sample of its own) or "" when the user cancelled. Offscreen (tests) nothing is
    shown and the answer is ``("bundle", False)``.
    """
    if is_offscreen():
        log.info("%d folder(s) with several files added - each analysed as one multi-file sample (offscreen "
                 "default)", len(folders))
        return FOLDER_MODE_BUNDLE, False
    if len(folders) == 1:
        path, count = folders[0]
        text = f"The folder \u201c{Path(path).name or path}\u201d contains {count} files. How should it be analysed?"
    else:
        names = ", ".join(Path(p).name or p for p, _n in folders[:4]) + (", \u2026" if len(folders) > 4 else "")
        text = f"{len(folders)} folders with several files were added ({names}). How should they be analysed?"
    box = QMessageBox(QMessageBox.Icon.Question, "Add folder", text, QMessageBox.StandardButton.NoButton, parent)
    box.setTextFormat(Qt.TextFormat.PlainText)
    # plain text on purpose (newer Qt versions give the informative label the format of the main text)
    box.setInformativeText(
        "Together as one sample \u2013 the files stay side by side in the analysis environment and the entry "
        "file is launched (chosen automatically: a shortcut or program first, then scripts, installers, "
        "documents and DLLs \u2013 right-click the sample in the queue to choose another). Use this when the "
        "files need each other, e.g. a program and the DLLs or configuration files it loads.\n\n"
        "Each file separately \u2013 every file (including sub-folders) is analysed as a sample of its own.")
    together = box.addButton("Together as one sample", QMessageBox.ButtonRole.AcceptRole)
    separate = box.addButton("Each file separately", QMessageBox.ButtonRole.AcceptRole)
    cancel = box.addButton(QMessageBox.StandardButton.Cancel)
    box.setDefaultButton(together)
    box.setEscapeButton(cancel)
    remember = QCheckBox("Remember my choice (Settings \u2192 General \u2192 Multi-file samples)")
    box.setCheckBox(remember)
    box.exec()
    clicked = box.clickedButton()
    mode = FOLDER_MODE_BUNDLE if clicked == together else FOLDER_MODE_SEPARATE if clicked == separate else ""
    keep = bool(mode) and remember.isChecked()
    box.deleteLater()
    return mode, keep


class EntryPointDialog(QDialog):
    """Choose the file of a multi-file sample that is launched - or let ADAPT choose it automatically.

    ``bundle`` is a :class:`~adapt.core.models.SampleBundle` collected WITHOUT an explicit entry (its ``entry``
    is the automatic choice), ``ranked`` the result of :func:`adapt.core.bundle.rank_entries` and ``current``
    the entry chosen so far ("" = automatic). :meth:`selected_entry` returns the answer.
    """

    def __init__(self, bundle: Any, ranked: Optional[list] = None, current: str = "",
                 parent: Optional[QWidget] = None):
        super().__init__(parent)
        self.bundle = bundle
        name = str(getattr(bundle, "name", "") or "sample")
        self.setWindowTitle(f"Entry point \u2013 {name}")
        self.automatic_entry = str(getattr(bundle, "entry", "") or "")
        files = list(getattr(bundle, "files", None) or [])
        ranked = list(ranked or [])
        order = {rel: i for i, (rel, _score, _why) in enumerate(ranked)}
        scores = {rel: (score, why) for rel, score, why in ranked}
        records = []
        for member in files:
            rel = str(getattr(member, "path", "") or "")
            score, why = scores.get(rel, (None, []))
            records.append({
                "path": rel, "file_type": str(getattr(member, "file_type", "") or getattr(member, "category", "")),
                "size": getattr(member, "size", None), "score": score, "launchable": rel in scores,
                "why": ", ".join(why) if why else "not launched automatically (file type)",
                "hidden": bool(getattr(member, "hidden", False)), "auto": rel == self.automatic_entry})
        records.sort(key=lambda r: (0, order[r["path"]], "") if r["launchable"] else (1, 0, r["path"].lower()))
        self.records = records

        total = sum(int(getattr(m, "size", 0) or 0) for m in files)
        root = str(getattr(bundle, "root", "") or "")
        summary = f"{len(files)} file(s) \u00b7 {human_size(total)}" + (f" \u00b7 {root}" if root else "")
        skipped = list(getattr(bundle, "skipped", None) or [])
        if skipped:
            summary += f" \u00b7 {len(skipped)} skipped"
        intro = QLabel("The entry file is the file ADAPT launches; the other files are copied next to it so that "
                       "it finds the DLLs, scripts and data files it needs.")
        intro.setWordWrap(True)
        auto_text = self.automatic_entry or "none"
        self.auto_radio = QRadioButton(f"Choose automatically (currently: {auto_text})")
        self.auto_radio.setToolTip(str(getattr(bundle, "entry_reason", "") or ""))
        self.file_radio = QRadioButton("Launch the file selected below")
        self.table = DataTable([
            Column("File", "path", getter=lambda r: ("\u2605 " if r.get("auto") else "") + r.get("path", ""),
                   max_width=360, tooltip="\u2605 = automatic choice"),
            Column("Type", "file_type", max_width=260),
            Column("Size", "size", "size", width=70),
            Column("Score", "score", "score", width=50, tooltip="Higher = more likely what a victim opens"),
            Column("Why", "why"),
        ], key_func=lambda r: r.get("path"), show_filter=len(records) > 12,
            row_color=lambda r: None if r.get("launchable") else "muted")
        self.table.view.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.note_label = QLabel()
        self.note_label.setObjectName("warningLabel")
        self.note_label.setWordWrap(True)
        self.buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        self.ok_button = self.buttons.button(QDialogButtonBox.StandardButton.Ok)
        self.ok_button.setObjectName("primaryButton")
        self.buttons.accepted.connect(self.accept)
        self.buttons.rejected.connect(self.reject)

        layout = QVBoxLayout(self)
        layout.addWidget(intro)
        layout.addWidget(muted_label(summary))
        layout.addWidget(self.auto_radio)
        layout.addWidget(self.file_radio)
        layout.addWidget(self.table, 1)
        layout.addWidget(self.note_label)
        layout.addWidget(self.buttons)
        self.resize(820, 460)

        self._initialising = True
        self.table.set_records(records)
        wanted = self._find(current) if current else -1
        self.table.select_row(wanted if wanted >= 0 else max(0, self._find(self.automatic_entry)))
        (self.file_radio if wanted >= 0 else self.auto_radio).setChecked(True)
        self._initialising = False
        self.table.row_selected.connect(self._row_selected)
        self.table.row_activated.connect(self._row_activated)
        self.auto_radio.toggled.connect(self._update)
        self.file_radio.toggled.connect(self._update)
        self._update()

    def _find(self, rel: str) -> int:
        """Row of ``rel`` (relative path, else unique file name match); -1 when it is not part of the sample."""
        want = str(rel or "").replace("\\", "/").strip("/").lower()
        if not want:
            return -1
        for i, record in enumerate(self.records):
            if record["path"].lower() == want:
                return i
        by_name = [i for i, r in enumerate(self.records) if r["path"].lower().rsplit("/", 1)[-1] == want]
        return by_name[0] if len(by_name) == 1 else -1

    def _row_selected(self, record: Any) -> None:
        if record is not None and not self._initialising:
            self.file_radio.setChecked(True)
        self._update()

    def _row_activated(self, record: Any) -> None:
        if record is not None:
            self.file_radio.setChecked(True)
            self.accept()

    def _update(self, *_args) -> None:
        record = self.table.current_record()
        note = ""
        if self.file_radio.isChecked():
            if record is None:
                note = "Select the file to launch."
            elif not record.get("launchable"):
                note = ("ADAPT does not launch this file type by itself - choose an execution method that can open "
                        "it (Dynamic analysis \u2192 Method), otherwise the dynamic analysis is skipped.")
        elif not self.automatic_entry:
            note = "None of the files can be launched by its file type."
        self.note_label.setText(note)
        self.note_label.setVisible(bool(note))
        self.ok_button.setEnabled(self.auto_radio.isChecked() or record is not None)

    def selected_entry(self) -> str:
        """Relative path of the chosen entry file, "" for the automatic choice."""
        if self.auto_radio.isChecked():
            return ""
        record = self.table.current_record()
        return str(record.get("path") or "") if record else ""


__all__ = ["PhysicalHostDialog", "ask_physical_host", "ToolsDialog", "PluginsDialog", "about_text", "show_about",
           "find_plugin_guide", "GuideDialog", "ReprocessDialog", "environment_summary", "ask_folder_mode",
           "EntryPointDialog", "FOLDER_MODE_BUNDLE", "FOLDER_MODE_SEPARATE"]
