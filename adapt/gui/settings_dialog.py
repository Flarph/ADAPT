"""Settings dialog.

Edits the user configuration through the :class:`~adapt.core.config.Config`
API. :meth:`Config.save` only writes values that differ from the bundled
defaults, so "Restore defaults" + Save removes the overrides again. Plugin
pages are generated from each plugin's declared
:class:`~adapt.core.plugin.PluginOption` list; plugin values equal to the
declared default are not stored.

The physical-host confirmation of a run is never written here - only the
documented ``dynamic.allow_physical_host`` switch (which the user has to
confirm explicitly when ticking it).
"""

from __future__ import annotations

import copy
import logging
import re
from typing import Any, Callable, Optional, Sequence

from PySide6.QtCore import QEvent, QObject, QRegularExpression, QSize, Qt, Signal
from PySide6.QtGui import QRegularExpressionValidator
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QDoubleSpinBox,
    QFormLayout,
    QFrame,
    QGridLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QSpinBox,
    QSplitter,
    QStackedWidget,
    QTabWidget,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from adapt.core import paths
from adapt.core.config import Config, as_bool
from adapt.gui import theme
from adapt.gui.tasks import run_in_background
from adapt.gui.toolscan import ToolResults, detect_tools
from adapt.gui.widgets import PathEdit, ask_yes_no, copy_to_clipboard, muted_label, open_local_path, show_message

log = logging.getLogger("adapt.gui.settings")

try:  # single source of truth for the CLI/GUI choices
    from adapt.cli import RULE_TYPES
except Exception:  # pragma: no cover - defensive
    RULE_TYPES = ("yara", "sigma", "snort")

INT32_MAX = 2**31 - 1
LOG_LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR")
THEME_CHOICES = ("dark", "light")
TLP_CHOICES = ("TLP:CLEAR", "TLP:GREEN", "TLP:AMBER", "TLP:AMBER+STRICT", "TLP:RED", "TLP:WHITE")
SIGMA_STATUS = ("experimental", "test", "stable", "unsupported", "deprecated")
SIGMA_LEVELS = ("informational", "low", "medium", "high", "critical")
SNORT_VERSIONS = (2, 3, "both")
EXE_FILTER = "Programs (*.exe *.bat *.cmd);;All files (*)"
#: friendly titles of the vm.mode values (same wording as the main window's "Run samples in" box)
VM_MODE_TITLES = {"auto": "Disposable VM when available", "always": "Disposable VM only",
                  "never": "This machine (no disposable VM)"}
#: values of bundle.folder_mode (what happens to a folder with several files that is added to the queue)
FOLDER_MODES = ("ask", "bundle", "separate")
FOLDER_MODE_TITLES = {"ask": "Ask every time", "bundle": "Analyse together as one sample",
                      "separate": "Analyse each file separately"}

PLUGIN_ROLE = Qt.ItemDataRole.UserRole


class SettingsError(ValueError):
    """Raised by :meth:`SettingsDialog.apply_to_config` when a value is invalid."""

    def __init__(self, message: str, tab: str = "", widget: Optional[QWidget] = None):
        super().__init__(message)
        self.tab = tab
        self.widget = widget


# ==========================================================================
# helpers
# ==========================================================================


def _label_from_key(key: str) -> str:
    return key.rsplit(".", 1)[-1].replace("_", " ").strip().capitalize() or key


def _same(a: Any, b: Any) -> bool:
    """Loose equality used to decide whether a value really changed."""
    if a is None or a == "":
        return b is None or b == ""
    if b is None or b == "":
        return False
    if isinstance(a, bool) or isinstance(b, bool):
        return bool(a) == bool(b) and type(a) in (bool, int) and type(b) in (bool, int)
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        return float(a) == float(b)
    if isinstance(a, (list, tuple)) and isinstance(b, (list, tuple)):
        return len(a) == len(b) and all(_same(x, y) for x, y in zip(a, b))
    return a == b


def _infer_kind(value: Any) -> Optional[str]:
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, int):
        return "int"
    if isinstance(value, float):
        return "float"
    if isinstance(value, (list, tuple)):
        return "list"
    if isinstance(value, dict):
        return None
    return "str"


def regex_list_validator(values: Any) -> str:
    """Validate a list of (case-insensitive) regular expressions; returns an error text or ''."""
    bad = []
    for pattern in values or []:
        try:
            re.compile(str(pattern), re.IGNORECASE)
        except re.error as exc:
            bad.append(f"{pattern!r}: {exc}")
    return ("Invalid regular expression(s):\n" + "\n".join(bad[:10])) if bad else ""


class _WheelGuard(QObject):
    """Stops mouse-wheel scrolling from changing unfocused spin boxes / combo boxes."""

    def eventFilter(self, obj, event) -> bool:  # noqa: N802
        if event.type() == QEvent.Type.Wheel and isinstance(obj, QWidget) and not obj.hasFocus():
            event.ignore()
            return True
        return False


_WHEEL_GUARD: Optional[_WheelGuard] = None


def _guard_wheel(widget: QWidget) -> None:
    global _WHEEL_GUARD
    if _WHEEL_GUARD is None:
        _WHEEL_GUARD = _WheelGuard()
    widget.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
    widget.installEventFilter(_WHEEL_GUARD)


def _set_label_role(label: QLabel, role: str) -> None:
    """Switch a label between mutedLabel / warningLabel / errorLabel styling."""
    if label.objectName() == role:
        return
    label.setObjectName(role)
    style = label.style()
    style.unpolish(label)
    style.polish(label)
    label.update()


def _vm_status(config: Config, refresh: bool = False) -> dict:
    """Worker thread: availability of the disposable VM (:func:`adapt.core.vm.availability_summary`)."""
    from adapt.core import vm

    return vm.availability_summary(config, refresh=refresh)


def vm_status_text(status: Optional[dict]) -> tuple[str, str, str]:
    """(text, label role, enable command or '') describing :func:`adapt.core.vm.availability_summary`."""
    status = status if isinstance(status, dict) else {}
    title = str(status.get("title") or "Windows Sandbox")
    if status.get("available"):
        net = ("Networking is ON - samples can reach the internet and your network." if status.get("networking")
               else "Networking is off.")
        return (f"{title} is available: samples can run in a disposable VM that is discarded after each run. {net}",
                "warningLabel" if status.get("networking") else "mutedLabel", "")
    reason = str(status.get("reason") or "not available").rstrip(".")
    hint = str(status.get("hint") or "").strip()
    details = status.get("details") if isinstance(status.get("details"), dict) else {}
    command = str(details.get("enable_command") or "")
    if not command or command not in hint:
        command = ""  # only offer the command when it is the fix (not e.g. 'restart Windows')
    text = f"{title} cannot be used: {reason}." + (f"\n{hint}" if hint else "")
    return text, "warningLabel", command


def _form() -> QFormLayout:
    form = QFormLayout()
    form.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.AllNonFixedFieldsGrow)
    form.setLabelAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
    form.setRowWrapPolicy(QFormLayout.RowWrapPolicy.DontWrapRows)
    form.setHorizontalSpacing(12)
    form.setVerticalSpacing(6)
    return form


def _scroll(widget: QWidget) -> QScrollArea:
    area = QScrollArea()
    area.setWidgetResizable(True)
    area.setFrameShape(QFrame.Shape.NoFrame)
    area.setWidget(widget)
    return area


class _ListEdit(QPlainTextEdit):
    """Multi-line list editor whose preferred height is its minimum height (``lines`` rows).

    QPlainTextEdit's default size hint (~190 px) would make every form containing a list option
    taller than needed; layouts with spare room (e.g. the whitelist tabs) still let it grow.
    """

    def sizeHint(self) -> QSize:  # noqa: N802
        hint = super().sizeHint()
        return QSize(hint.width(), max(self.minimumHeight(), 40))


# ==========================================================================
# option editor
# ==========================================================================


class OptionEditor:
    """One input widget bound to a configuration value.

    ``kind``: bool, int, float, str, choice, multichoice, path, dir, list.
    """

    def __init__(self, key: str, kind: str = "str", default: Any = None, *, label: str = "",
                 description: str = "", choices: Sequence[Any] = (), minimum: Optional[float] = None,
                 maximum: Optional[float] = None, placeholder: str = "",
                 validator: Optional[Callable[[Any], str]] = None, file_filter: str = "All files (*)",
                 decimals: Optional[int] = None, lines: int = 4):
        self.key = key
        self.kind = (kind or "str").strip().lower()
        if self.kind not in ("bool", "int", "float", "str", "choice", "multichoice", "path", "dir", "list"):
            self.kind = "str"
        self.default = copy.deepcopy(default)
        self.label = label or _label_from_key(key)
        self.description = description or ""
        self.choices = list(choices or [])
        self.minimum = minimum
        self.maximum = maximum
        self.validator = validator
        self._checks: list[QCheckBox] = []
        self._int_as_text = False
        self.widget: QWidget = self._build(placeholder, file_filter, decimals, lines)
        tip = self.description
        tip = f"{tip}\n\n[{key}]" if tip else f"[{key}]"
        self.widget.setToolTip(tip)
        if default is not None:
            self.set_value(default)
        #: what the widget returns for the default (differs from ``default`` when that is None)
        self.default_value = self.value()

    # ----------------------------------------------------------- building
    def _build(self, placeholder: str, file_filter: str, decimals: Optional[int], lines: int) -> QWidget:
        kind = self.kind
        if kind == "bool":
            return QCheckBox()
        if kind == "int":
            lo = int(self.minimum) if self.minimum is not None else -INT32_MAX
            hi = int(self.maximum) if self.maximum is not None else INT32_MAX
            big = isinstance(self.default, int) and abs(self.default) > INT32_MAX
            if lo < -INT32_MAX or hi > INT32_MAX or big:
                self._int_as_text = True
                edit = QLineEdit()
                edit.setValidator(QRegularExpressionValidator(QRegularExpression(r"-?\d{0,30}")))
                edit.setPlaceholderText(placeholder)
                return edit
            spin = QSpinBox()
            spin.setRange(lo, hi)
            spin.setAccelerated(True)
            spin.setMinimumWidth(110)
            spin.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Fixed)
            _guard_wheel(spin)
            return spin
        if kind == "float":
            spin = QDoubleSpinBox()
            if decimals is None:
                decimals = 2
                if isinstance(self.default, float):
                    frac = repr(self.default).split(".")[-1] if "." in repr(self.default) else ""
                    decimals = min(6, max(2, len(frac)))
            spin.setDecimals(decimals)
            lo = float(self.minimum) if self.minimum is not None else -1e12
            hi = float(self.maximum) if self.maximum is not None else 1e12
            spin.setRange(lo, hi)
            base = abs(float(self.default)) if isinstance(self.default, (int, float)) else 1.0
            spin.setSingleStep(0.1 if base < 10 else 1.0)
            spin.setAccelerated(True)
            spin.setMinimumWidth(110)
            spin.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Fixed)
            _guard_wheel(spin)
            return spin
        if kind == "choice":
            combo = QComboBox()
            for choice in self.choices:
                combo.addItem(str(choice), choice)
            combo.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Fixed)
            combo.setMinimumWidth(140)
            _guard_wheel(combo)
            return combo
        if kind == "multichoice":
            box = QWidget()
            layout = QHBoxLayout(box)
            layout.setContentsMargins(0, 0, 0, 0)
            for choice in self.choices:
                self._add_check(layout, choice)
            layout.addStretch(1)
            return box
        if kind in ("path", "dir"):
            return PathEdit("dir" if kind == "dir" else "file", file_filter=file_filter, placeholder=placeholder,
                            caption=f"Select {self.label.lower()}")
        if kind == "list":
            edit = _ListEdit()
            edit.setPlaceholderText(placeholder or "One entry per line")
            edit.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
            edit.setTabChangesFocus(True)
            edit.setFont(theme.monospace_font())
            height = edit.fontMetrics().lineSpacing() * max(2, lines) + 14
            edit.setMinimumHeight(height)
            return edit
        edit = QLineEdit()
        edit.setPlaceholderText(placeholder)
        edit.setClearButtonEnabled(True)
        return edit

    def _add_check(self, layout: QHBoxLayout, choice: Any) -> QCheckBox:
        check = QCheckBox(str(choice))
        check.setProperty("choice", choice)
        layout.insertWidget(len(self._checks), check)
        self._checks.append(check)
        return check

    # -------------------------------------------------------------- value
    def set_value(self, value: Any) -> None:
        kind, w = self.kind, self.widget
        if kind == "bool":
            w.setChecked(as_bool(value, False))
        elif kind == "int":
            try:
                number = int(value) if value not in (None, "") else 0
            except (TypeError, ValueError):
                number = 0
            if self._int_as_text:
                w.setText(str(number))
            else:
                if number < w.minimum():
                    w.setMinimum(max(-INT32_MAX, number))
                if number > w.maximum():
                    w.setMaximum(min(INT32_MAX, number))
                w.setValue(number)
        elif kind == "float":
            try:
                number = float(value) if value not in (None, "") else 0.0
            except (TypeError, ValueError):
                number = 0.0
            text = repr(number)
            if "." in text and "e" not in text:
                needed = len(text.split(".", 1)[1])
                if w.decimals() < needed <= 6:
                    w.setDecimals(needed)
            if number < w.minimum():
                w.setMinimum(number)
            if number > w.maximum():
                w.setMaximum(number)
            w.setValue(number)
        elif kind == "choice":
            index = -1
            for i in range(w.count()):
                data = w.itemData(i)
                if data == value or str(data).lower() == str(value).lower():
                    index = i
                    break
            if index < 0 and value not in (None, ""):
                w.addItem(f"{value} (custom)", value)
                index = w.count() - 1
            w.setCurrentIndex(max(index, 0) if w.count() else -1)
        elif kind == "multichoice":
            wanted = {str(v).lower() for v in (value if isinstance(value, (list, tuple, set)) else [value])
                      if v not in (None, "")}
            known = {str(c.property("choice")).lower() for c in self._checks}
            layout = w.layout()
            for extra in sorted(wanted - known):
                self._add_check(layout, extra)
            for check in self._checks:
                check.setChecked(str(check.property("choice")).lower() in wanted)
        elif kind in ("path", "dir"):
            w.setText("" if value is None else str(value))
        elif kind == "list":
            items = value if isinstance(value, (list, tuple, set)) else ([] if value in (None, "") else [value])
            w.setPlainText("\n".join(str(v) for v in items))
        else:
            w.setText("" if value is None else str(value))

    def value(self) -> Any:
        kind, w = self.kind, self.widget
        if kind == "bool":
            return bool(w.isChecked())
        if kind == "int":
            if self._int_as_text:
                text = w.text().strip()
                try:
                    return int(text) if text not in ("", "-") else 0
                except ValueError:
                    return 0
            return int(w.value())
        if kind == "float":
            return float(w.value())
        if kind == "choice":
            return w.currentData() if w.currentIndex() >= 0 else self.default
        if kind == "multichoice":
            return [c.property("choice") for c in self._checks if c.isChecked()]
        if kind in ("path", "dir"):
            return w.text()
        if kind == "list":
            items = [line.strip() for line in w.toPlainText().splitlines() if line.strip()]
            sample = self.default if isinstance(self.default, (list, tuple)) and self.default else []
            if sample and all(isinstance(v, int) and not isinstance(v, bool) for v in sample):
                return [int(v) if re.fullmatch(r"-?\d+", v) else v for v in items]
            if sample and all(isinstance(v, (int, float)) and not isinstance(v, bool) for v in sample):
                out: list[Any] = []
                for v in items:
                    try:
                        out.append(float(v))
                    except ValueError:
                        out.append(v)
                return out
            return items
        return w.text().strip()

    def validate(self) -> str:
        if self.kind == "int" and self._int_as_text:
            text = self.widget.text().strip()
            if text and not re.fullmatch(r"-?\d+", text):
                return f"{self.label}: '{text}' is not a whole number"
        if self.validator is not None:
            try:
                error = self.validator(self.value())
            except Exception as exc:  # validator bug must not block saving forever
                log.debug("validator of %s failed", self.key, exc_info=True)
                error = str(exc)
            if error:
                return f"{self.label}: {error}"
        return ""

    def reset(self) -> None:
        self.set_value(self.default)

    @property
    def changed_signal(self):
        w = self.widget
        if self.kind == "bool":
            return w.toggled
        if self.kind in ("int", "float") and not self._int_as_text:
            return w.valueChanged
        if self.kind == "choice":
            return w.currentIndexChanged
        if self.kind == "list":
            return w.textChanged
        if self.kind == "multichoice":
            return None
        return w.textChanged


def editor_from_plugin_option(option: dict, current: Any = None) -> OptionEditor:
    """Create an :class:`OptionEditor` for a PluginOption (given as dict)."""
    kind = str(option.get("type") or "str").lower()
    default = option.get("default")
    choices = option.get("choices") or []
    if kind == "choice" and not choices:
        kind = "str"
    if kind == "list" and default is None:
        default = []
    file_filter = EXE_FILTER if kind == "path" else "All files (*)"
    editor = OptionEditor(
        str(option.get("key") or "option"), kind, default,
        label=str(option.get("label") or "") or _label_from_key(str(option.get("key") or "option")),
        description=str(option.get("description") or ""), choices=choices,
        minimum=option.get("minimum"), maximum=option.get("maximum"), file_filter=file_filter,
        lines=3,
    )
    if current is not None:
        editor.set_value(current)
    return editor


def _option_dict(option: Any) -> Optional[dict]:
    if isinstance(option, dict):
        data = dict(option)
    elif hasattr(option, "__dict__"):
        data = dict(vars(option))
    else:
        return None
    if not data.get("key"):
        return None
    return data


def plugin_infos(manager: Any) -> list[dict]:
    """Plugin metadata (class attributes) for the settings / plugin dialogs. Discovers if needed."""
    infos: list[dict] = []
    for rec in manager.all_records():
        cls = rec.cls
        options = [d for d in (_option_dict(o) for o in (getattr(cls, "options", None) or [])) if d]
        infos.append({
            "name": cls.name,
            "title": getattr(cls, "title", "") or cls.name,
            "description": getattr(cls, "description", "") or "",
            "category": getattr(cls, "category", "") or "",
            "order": getattr(cls, "order", 100),
            "version": str(getattr(cls, "version", "") or ""),
            "author": str(getattr(cls, "author", "") or ""),
            "requires_admin": bool(getattr(cls, "requires_admin", False)),
            "enabled_by_default": bool(getattr(cls, "enabled_by_default", True)),
            "origin": getattr(rec, "origin", "builtin"),
            "options": options,
        })
    return infos


def _discover_plugins(config: Config) -> tuple[list[dict], list[dict]]:
    from adapt.core.registry import PluginManager

    manager = PluginManager(config)
    manager.discover()
    return plugin_infos(manager), list(manager.load_errors)


# ==========================================================================
# plugin page
# ==========================================================================


class PluginPage(QWidget):
    """Details + enabled switch + generated option form of one plugin."""

    enabled_changed = Signal(str, bool)

    def __init__(self, info: dict, config: Config, parent=None):
        super().__init__(parent)
        self.info = info
        self.name = str(info.get("name"))
        self.enabled_default = bool(info.get("enabled_by_default", True))
        self.editors: dict[str, OptionEditor] = {}
        self.option_errors: list[str] = []

        title = QLabel(str(info.get("title") or self.name))
        title.setObjectName("titleLabel")
        meta_parts = [self.name]
        if info.get("version"):
            meta_parts.append(f"v{info['version']}")
        if info.get("author"):
            meta_parts.append(str(info["author"]))
        origin = str(info.get("origin") or "builtin")
        meta_parts.append("built-in" if origin == "builtin" else f"external: {origin}")
        meta = muted_label(" \u00b7 ".join(meta_parts))
        meta.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        description = QLabel(str(info.get("description") or "No description."))
        description.setWordWrap(True)

        self.enabled_check = QCheckBox("Enabled")
        self.enabled_check.setChecked(config.plugin_enabled(self.name, self.enabled_default))
        self.enabled_check.toggled.connect(lambda on: self.enabled_changed.emit(self.name, bool(on)))
        default_note = muted_label("(enabled by default)" if self.enabled_default else "(disabled by default)", False)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(10, 6, 10, 6)
        layout.addWidget(title)
        layout.addWidget(meta)
        layout.addWidget(description)
        if info.get("requires_admin"):
            admin = QLabel("Requires administrator rights - skipped when ADAPT is not elevated.")
            admin.setObjectName("warningLabel")
            admin.setWordWrap(True)
            layout.addWidget(admin)
        row = QHBoxLayout()
        row.addWidget(self.enabled_check)
        row.addWidget(default_note)
        row.addStretch(1)
        layout.addLayout(row)

        group = QGroupBox("Options")
        form = _form()
        group.setLayout(form)
        options = info.get("options") or []
        if not options:
            form.addRow(muted_label("This plugin has no configurable options."))
        for option in options:
            key = str(option.get("key"))
            try:
                current = config.get(f"plugins.{self.name}.{key}", None)
                editor = editor_from_plugin_option(option, current)
            except Exception as exc:  # a broken option declaration must not break the dialog
                log.warning("Plugin %s: cannot build editor for option %s: %s", self.name, key, exc)
                self.option_errors.append(f"{key}: {exc}")
                err = QLabel(f"{key}: invalid option declaration ({exc})")
                err.setObjectName("errorLabel")
                form.addRow(err)
                continue
            self.editors[key] = editor
            label = QLabel(editor.label + ":")
            label.setToolTip(editor.widget.toolTip())
            form.addRow(label, editor.widget)
            if editor.description:
                hint = muted_label(editor.description)
                form.addRow("", hint)
        layout.addWidget(group)

        reset = QPushButton("Reset this plugin to defaults")
        reset.setAutoDefault(False)
        reset.clicked.connect(self.reset)
        bottom = QHBoxLayout()
        bottom.addStretch(1)
        bottom.addWidget(reset)
        layout.addLayout(bottom)
        layout.addStretch(1)

    def is_enabled(self) -> bool:
        return self.enabled_check.isChecked()

    def set_enabled(self, enabled: bool) -> None:
        self.enabled_check.setChecked(bool(enabled))

    def reset(self) -> None:
        self.set_enabled(self.enabled_default)
        for editor in self.editors.values():
            editor.reset()

    def validate(self) -> list[str]:
        return [err for err in (e.validate() for e in self.editors.values()) if err]

    def overrides(self, existing: Optional[dict] = None) -> dict:
        """Config entry for ``plugins.<name>``: undeclared keys kept, declared defaults dropped."""
        entry = dict(existing) if isinstance(existing, dict) else {}
        if self.is_enabled() != self.enabled_default:
            entry["enabled"] = self.is_enabled()
        else:
            entry.pop("enabled", None)
        for key, editor in self.editors.items():
            value = editor.value()
            if _same(value, editor.default) or _same(value, editor.default_value):
                entry.pop(key, None)
            else:
                entry[key] = value
        return entry


# ==========================================================================
# dialog
# ==========================================================================


class SettingsDialog(QDialog):
    """Tabs: General, Dynamic, Virtual machine, Tools, Rules, Whitelist, Plugins."""

    saved = Signal(list)          # changed dotted keys, e.g. ["dynamic.timeout", "plugins.capa"]
    plugins_loaded = Signal()
    tools_detected = Signal(object)  # adapt.gui.toolscan.ToolResults

    TAB_NAMES = ("General", "Dynamic", "Virtual machine", "Tools", "Rules", "Whitelist", "Plugins")

    def __init__(self, config: Config, plugin_manager: Any = None, tool_results: Optional[dict] = None,
                 parent: Optional[QWidget] = None, initial_tab: Optional[str] = None, environment: Any = None):
        super().__init__(parent)
        self.setWindowTitle("ADAPT settings")
        self.setObjectName("settingsDialog")
        self.config = config
        self.environment = environment
        self.editors: dict[str, OptionEditor] = {}
        self._editor_tabs: dict[str, str] = {}
        self.plugin_pages: dict[str, PluginPage] = {}
        self._page_areas: dict[str, QScrollArea] = {}
        self.plugin_load_errors: list[dict] = []
        self.plugins_ready = False
        self.tool_results: ToolResults = ToolResults.of(tool_results)
        self._tool_status: dict[str, QLabel] = {}
        self._plugin_items: dict[str, QTreeWidgetItem] = {}
        self._detecting = False
        self._current_tab_name = "General"
        self.vm_status: Optional[dict] = None
        self._vm_checking = False

        self.tabs = QTabWidget()
        self.tabs.setDocumentMode(True)
        for name, builder in (("General", self._build_general), ("Dynamic", self._build_dynamic),
                              ("Virtual machine", self._build_vm),
                              ("Tools", self._build_tools), ("Rules", self._build_rules),
                              ("Whitelist", self._build_whitelist), ("Plugins", self._build_plugins)):
            self._current_tab_name = name
            self.tabs.addTab(builder(), name)

        self.message_label = muted_label("", wrap=True)
        config_path = QLabel(f"Settings file: {self.config.user_file}")
        config_path.setObjectName("mutedLabel")
        config_path.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        config_path.setToolTip("Only values that differ from the bundled defaults are stored in this file.")

        self.buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel
            | QDialogButtonBox.StandardButton.RestoreDefaults)
        self.save_button = self.buttons.button(QDialogButtonBox.StandardButton.Save)
        self.save_button.setObjectName("primaryButton")
        self.buttons.button(QDialogButtonBox.StandardButton.RestoreDefaults).setToolTip(
            "Reset every field to the bundled default (takes effect when you click Save)")
        self.buttons.accepted.connect(self.accept)
        self.buttons.rejected.connect(self.reject)
        self.buttons.button(QDialogButtonBox.StandardButton.RestoreDefaults).clicked.connect(self.restore_defaults)

        layout = QVBoxLayout(self)
        layout.addWidget(self.tabs, 1)
        layout.addWidget(self.message_label)
        bottom = QHBoxLayout()
        bottom.addWidget(config_path, 1)
        bottom.addWidget(self.buttons)
        layout.addLayout(bottom)
        self.resize(940, 680)

        if plugin_manager is not None and getattr(plugin_manager, "_discovered", True):
            try:
                self._populate_plugins(plugin_infos(plugin_manager), list(getattr(plugin_manager, "load_errors", [])))
            except Exception as exc:
                log.exception("Cannot list plugins")
                self._plugins_failed(str(exc))
        else:
            cfg = plugin_manager.config if plugin_manager is not None else self.config.copy()
            run_in_background(_discover_plugins, cfg, on_result=self._plugins_discovered,
                              on_error=self._plugins_failed, owner=self, name="settings-plugins")

        if tool_results:
            self._show_tool_results(self.tool_results)
        else:
            self.detect_tools()

        if initial_tab:
            self.select_tab(initial_tab)

    # ------------------------------------------------------------ helpers
    def tab_names(self) -> list[str]:
        return [self.tabs.tabText(i) for i in range(self.tabs.count())]

    def select_tab(self, name: str) -> bool:
        for i in range(self.tabs.count()):
            if self.tabs.tabText(i).lower() == str(name).lower():
                self.tabs.setCurrentIndex(i)
                return True
        return False

    def editor(self, key: str) -> OptionEditor:
        return self.editors[key]

    def _add(self, form: QFormLayout, key: str, kind: Optional[str] = None, *, label: str = "",
             description: str = "", hint: str = "", **kwargs: Any) -> OptionEditor:
        default = self.config.get_default(key, None)
        current = self.config.get(key, default)
        if kind is None:
            kind = _infer_kind(current if current is not None else default) or "str"
        editor = OptionEditor(key, kind, default, label=label, description=description, **kwargs)
        editor.set_value(current if current is not None else default)
        self.editors[key] = editor
        self._editor_tabs[key] = self._current_tab_name
        text = QLabel((label or editor.label) + ":")
        text.setToolTip(editor.widget.toolTip())
        form.addRow(text, editor.widget)
        if hint:
            form.addRow("", muted_label(hint))
        return editor

    def _add_extras(self, form: QFormLayout, section: str, known: set[str]) -> int:
        """Generic editors for keys of ``section`` not handled explicitly (e.g. added by newer versions)."""
        count = 0
        merged: dict = {}
        defaults = self.config.get_default(section, {}) or {}
        current = self.config.get(section, {}) or {}
        if isinstance(defaults, dict):
            merged.update(defaults)
        if isinstance(current, dict):
            merged.update(current)
        for sub, value in merged.items():
            key = f"{section}.{sub}"
            if key in known or key in self.editors:
                continue
            if isinstance(value, dict):
                count += self._add_extras(form, key, known)
                continue
            kind = _infer_kind(value)
            if kind is None:
                continue
            self._add(form, key, kind, label=_label_from_key(key), description=f"Configuration key {key}")
            count += 1
        return count

    # ------------------------------------------------------------ general
    def _build_general(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)

        out = QGroupBox("Output")
        form = _form()
        out.setLayout(form)
        self._add(form, "general.output_dir", "dir", label="Output folder",
                  description="Folder that receives one sub-folder per analysed sample.",
                  placeholder=f"{paths.base_dir() / 'reports'} (default)",
                  hint="Leave empty to use the 'reports' folder next to ADAPT.")
        self._add(form, "general.open_report_when_done", "bool", label="Open HTML report when done",
                  description="Open the HTML report automatically after a single-sample run (GUI).")
        layout.addWidget(out)

        analysis = QGroupBox("Default analysis options")
        form = _form()
        analysis.setLayout(form)
        self._add(form, "analysis.static", "bool", label="Static analysis",
                  description="Run the static analysers by default.")
        self._add(form, "analysis.dynamic", "bool", label="Dynamic analysis",
                  description="Execute and monitor the sample by default (use a virtual machine!).")
        self._add(form, "analysis.rule_types", "multichoice", label="Generate rules", choices=RULE_TYPES,
                  description="Detection rule formats generated after each analysis.")
        layout.addWidget(analysis)

        layout.addWidget(self._build_bundle_group())

        app = QGroupBox("Application")
        form = _form()
        app.setLayout(form)
        self._add(form, "general.theme", "choice", label="Theme", choices=THEME_CHOICES,
                  description="Colour theme of the GUI.")
        self._add(form, "general.log_level", "choice", label="Log level", choices=LOG_LEVELS,
                  description="Minimum level written to the log file and shown in the log view.")
        self._add(form, "general.max_static_read_mb", "int", label="Max. sample read size (MB)", minimum=1,
                  maximum=65536, description="Upper limit for reading a sample into memory during static analysis.")
        self._add(form, "general.extra_plugin_dirs", "list", label="Extra plugin folders", lines=3,
                  placeholder="One folder per line",
                  description="Additional folders scanned for drop-in plugins (restart ADAPT after changing).")
        self._add_extras(form, "general", set())
        layout.addWidget(app)

        files = QHBoxLayout()
        open_cfg = QPushButton("Open settings folder")
        open_cfg.setAutoDefault(False)
        open_cfg.clicked.connect(lambda: open_local_path(self.config.user_file.parent))
        open_logs = QPushButton("Open log folder")
        open_logs.setAutoDefault(False)
        open_logs.clicked.connect(self._open_logs)
        files.addWidget(open_cfg)
        files.addWidget(open_logs)
        files.addStretch(1)
        layout.addLayout(files)
        layout.addStretch(1)
        return _scroll(page)

    def _open_logs(self) -> None:
        try:
            folder = paths.user_data_dir() / "logs"
        except Exception:
            folder = paths.base_dir()
        open_local_path(folder if folder.exists() else folder.parent)

    def _build_bundle_group(self) -> QGroupBox:
        """Settings of multi-file samples (several dependent files analysed together as ONE sample)."""
        group = QGroupBox("Multi-file samples")
        form = _form()
        group.setLayout(form)
        known: set[str] = set()
        editor = self._add(form, "bundle.folder_mode", "choice", label="Adding a folder", choices=FOLDER_MODES,
                           description="What happens when a folder containing several files is added to the queue. "
                                       "Together: the folder is ONE sample - its files are copied to the sandbox "
                                       "together (keeping sub-folders), the entry file is started and every other "
                                       "file is available to it (DLLs it loads, configuration and payload files). "
                                       "Separately: every file is its own sample. Ask: decide each time.")
        for i in range(editor.widget.count()):
            title = FOLDER_MODE_TITLES.get(str(editor.widget.itemData(i)))
            if title:
                editor.widget.setItemText(i, title)
        self._add(form, "bundle.expand_archives", "bool", label="Unpack ZIP archives",
                  description="Treat a queued ZIP archive as a multi-file sample: unpack it into the staging folder "
                              "and analyse its contents together (the archive itself is hashed as well).")
        self._add(form, "bundle.archive_passwords", "list", label="Archive passwords", lines=3,
                  placeholder="One password per line",
                  description="Passwords tried, in order, for encrypted ZIP archives (malware archives commonly "
                              "use 'infected').")
        self._add(form, "bundle.max_files", "int", label="Max. files per sample", minimum=1, maximum=5000,
                  description="Files beyond this number are left out of a multi-file sample (and listed as skipped).")
        self._add(form, "bundle.max_total_mb", "int", label="Max. total size (MB)", minimum=1, maximum=65536,
                  description="Upper limit for the combined size of the files of one multi-file sample.")
        self._add(form, "bundle.max_depth", "int", label="Max. folder depth", minimum=1, maximum=64,
                  description="Sub-folders deeper than this are left out of a multi-file sample.")
        self._add(form, "bundle.max_static_members", "int", label="Files analysed individually", minimum=0,
                  maximum=5000,
                  description="How many of the other files (besides the entry file) get a static analysis of "
                              "their own. Their findings, IOCs and commands are merged into the report.")
        self._add(form, "bundle.member_static_plugins", "list", label="Plugins for the other files", lines=3,
                  placeholder="Empty: every static plugin",
                  description="Static plugins run on the other files of a multi-file sample (one plugin name per "
                              "line). Leave empty to run every enabled static plugin.")
        self._add(form, "bundle.member_signatures", "bool", label="Signatures for the other files",
                  description="Also evaluate the signatures on the result of every other file.")
        known.update(k for k in self.editors if k.startswith("bundle."))
        self._add_extras(form, "bundle", known)
        return group

    # ------------------------------------------------------------ dynamic
    def _build_dynamic(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        self.environment_label = QLabel(self._environment_text())
        self.environment_label.setWordWrap(True)
        layout.addWidget(self.environment_label)

        timing = QGroupBox("Run")
        form = _form()
        timing.setLayout(form)
        self._add(form, "dynamic.timeout", "int", label="Timeout (s)", minimum=1, maximum=86400,
                  description="How long the sample may run before monitoring stops.")
        self._add(form, "dynamic.baseline_seconds", "int", label="Baseline (s)", minimum=0, maximum=3600,
                  description="Record background activity for this long before launching the sample "
                              "(helps to separate noise).")
        self._add(form, "dynamic.settle_seconds", "int", label="Settle time (s)", minimum=0, maximum=600,
                  description="Wait after the run so event logs and captures can flush.")
        self._add(form, "dynamic.exit_grace_seconds", "int", label="Exit grace (s)", minimum=0, maximum=3600,
                  description="Stop early once the sample's whole process tree has exited for this long.")
        self._add(form, "dynamic.kill_after", "bool", label="Kill process tree at the end",
                  description="Terminate the sample's processes when the run ends.")
        self._add(form, "dynamic.process_poll_interval", "float", label="Process poll interval (s)",
                  minimum=0.01, maximum=10.0, decimals=2, description="Seconds between process list polls.")
        self._add(form, "dynamic.job_tracking", "bool", label="Track processes with a job object",
                  description="Start the sample suspended inside a Windows job object so that even very "
                              "short-lived child processes (whoami, curl, ...) are recorded. A sample can "
                              "detect the job; turn this off to rely on polling only.")
        self._add(form, "dynamic.job_fast_switching", "bool", label="Prioritise the job reader",
                  description="While the sample runs, let the job object's reader thread run without delay, so "
                              "that the command lines of children living only a few milliseconds are captured "
                              "even while other monitors are busy. Uses more CPU while several monitors are busy.")
        layout.addWidget(timing)

        staging = QGroupBox("Staging")
        form = _form()
        staging.setLayout(form)
        self._add(form, "dynamic.staging_dir", "dir", label="Staging folder",
                  description="Samples are copied here before execution (environment variables allowed).")
        self._add(form, "dynamic.cleanup_staging", "bool", label="Clean up staging folder",
                  description="Delete the staged copy after the run.")
        layout.addWidget(staging)

        safety = QGroupBox("Safety")
        form = _form()
        safety.setLayout(form)
        editor = self._add(form, "dynamic.allow_physical_host", "bool", label="Allow physical host",
                           description="Run dynamic analysis outside a virtual machine WITHOUT asking.")
        editor.widget.clicked.connect(self._physical_host_clicked)
        warning = QLabel("Dynamic analysis executes the sample for real. Outside a disposable virtual machine "
                         "malware can encrypt, destroy or exfiltrate data on this computer and the network. "
                         "When this is off, ADAPT asks for an explicit confirmation before every run on a "
                         "physical host.")
        warning.setObjectName("errorLabel")
        warning.setWordWrap(True)
        form.addRow("", warning)
        layout.addWidget(safety)

        extra = QGroupBox("Other")
        form = _form()
        extra.setLayout(form)
        if self._add_extras(form, "dynamic", set()):
            layout.addWidget(extra)
        else:
            extra.deleteLater()
        layout.addStretch(1)
        return _scroll(page)

    def _environment_text(self) -> str:
        env = self.environment
        if env is None:
            return ""
        try:
            if getattr(env, "is_vm", False):
                where = f"virtual machine ({getattr(env, 'vm_type', '') or 'unknown type'})"
            else:
                where = "PHYSICAL HOST (no virtual machine detected)"
            admin = "administrator" if getattr(env, "is_admin", False) else "not elevated"
            if getattr(env, "sysmon_running", False):
                sysmon = "Sysmon running"
            elif getattr(env, "sysmon_installed", False):
                sysmon = "Sysmon installed (not running)"
            else:
                sysmon = "Sysmon not installed"
            return f"This computer: {where} \u00b7 {admin} \u00b7 {sysmon}"
        except Exception:  # pragma: no cover - defensive
            return ""

    def _physical_host_clicked(self, checked: bool) -> None:
        if not checked:
            return
        ok = ask_yes_no(
            self, "Allow dynamic analysis on a physical host?",
            "With this option ADAPT will execute samples on a computer that is not a virtual machine "
            "WITHOUT asking for confirmation.\n\nOnly enable it on a dedicated, isolated analysis machine "
            "that you can wipe. Enable anyway?", default=False)
        if not ok:
            self.editors["dynamic.allow_physical_host"].widget.setChecked(False)

    # ----------------------------------------------------- virtual machine
    def _build_vm(self) -> QWidget:
        from adapt.core import vm

        page = QWidget()
        layout = QVBoxLayout(page)
        intro = QLabel(
            "On a physical computer ADAPT can run the dynamic phase of every sample in Windows Sandbox: a fresh, "
            "disposable virtual machine that is created for the sample and thrown away afterwards, together with "
            "everything the sample changed. Static analysis, rule generation and the reports stay on this computer.")
        intro.setWordWrap(True)
        layout.addWidget(intro)

        status_box = QGroupBox("Status")
        status_layout = QVBoxLayout(status_box)
        self.vm_status_label = QLabel("Checking whether Windows Sandbox is available\u2026")
        self.vm_status_label.setObjectName("mutedLabel")
        self.vm_status_label.setWordWrap(True)
        self.vm_status_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        status_layout.addWidget(self.vm_status_label)
        self.vm_check_button = QPushButton("Check again")
        self.vm_check_button.setAutoDefault(False)
        self.vm_check_button.setToolTip("Check again whether the disposable VM can be used (with the values entered "
                                        "on this page)")
        self.vm_check_button.clicked.connect(lambda: self.check_vm(refresh=True))
        self.vm_copy_button = QPushButton("Copy enable command")
        self.vm_copy_button.setAutoDefault(False)
        self.vm_copy_button.setToolTip("Copy the PowerShell command that enables Windows Sandbox. Run it once in an "
                                       "elevated PowerShell (Run as administrator) and restart Windows.")
        self.vm_copy_button.clicked.connect(self._copy_vm_enable_command)
        self.vm_copy_button.setVisible(False)
        buttons = QHBoxLayout()
        buttons.addWidget(self.vm_check_button)
        buttons.addWidget(self.vm_copy_button)
        buttons.addStretch(1)
        status_layout.addLayout(buttons)
        layout.addWidget(status_box)

        general = QGroupBox("Disposable VM")
        form = _form()
        general.setLayout(form)
        editor = self._add(form, "vm.mode", "choice", label="Run samples in", choices=vm.VM_MODES,
                           description="Disposable VM when available (auto): on a physical computer every sample "
                                       "runs in a fresh disposable VM; when it cannot be used ADAPT asks before "
                                       "executing anything on this computer. Disposable VM only (always): when the VM "
                                       "cannot be used, dynamic analysis is skipped. This machine (never): execute "
                                       "samples directly - only inside your own analysis VM.")
        for i in range(editor.widget.count()):
            title = VM_MODE_TITLES.get(str(editor.widget.itemData(i)))
            if title:
                editor.widget.setItemText(i, title)
        # aliases (off, yes, unquoted YAML booleans ...) are shown as the mode they mean, not as a "custom" entry
        for i in reversed(range(editor.widget.count())):
            if editor.widget.itemData(i) not in vm.VM_MODES:
                editor.widget.removeItem(i)
        editor.set_value(vm.normalise_mode(self.config.get("vm.mode", "auto")))
        titles = vm.provider_titles()
        editor = self._add(form, "vm.provider", "choice", label="Provider",
                           choices=list(titles) or [vm.DEFAULT_PROVIDER],
                           description="Technology that provides the disposable VM. Plugins can add providers "
                                       "(adapt.core.vm.register_provider).")
        for i in range(editor.widget.count()):
            title = titles.get(str(editor.widget.itemData(i)))
            if title:
                editor.widget.setItemText(i, title)
        layout.addWidget(general)

        network = QGroupBox("Network")
        form = _form()
        network.setLayout(form)
        editor = self._add(form, "vm.networking", "bool", label="Internet access in the VM",
                           description="Give the disposable VM network access. Off (default): the VM has no network "
                                       "adapter, so the sample's connection attempts fail and only the attempts "
                                       "(DNS names, addresses, URLs in commands and memory) are recorded.")
        editor.widget.clicked.connect(self._vm_networking_clicked)
        warning = QLabel("With internet access the sample can download more malware, talk to its command-and-control "
                         "servers and reach other computers on your network. Only turn it on when you need live "
                         "network behaviour and are allowed to let the sample out.")
        warning.setObjectName("warningLabel")
        warning.setWordWrap(True)
        form.addRow("", warning)
        layout.addWidget(network)

        timing = QGroupBox("Resources and timing")
        form = _form()
        timing.setLayout(form)
        self._add(form, "vm.memory_mb", "int", label="Memory (MB)", minimum=1024, maximum=262144,
                  description="RAM of the disposable VM. Windows raises values that are too small to its minimum.")
        self._add(form, "vm.boot_timeout", "int", label="Start timeout (s)", minimum=30, maximum=3600,
                  description="How long to wait for the VM to start and for the ADAPT agent inside it to report.")
        self._add(form, "vm.extra_seconds", "int", label="Extra time (s)", minimum=0, maximum=86400,
                  description="Time allowed on top of timeout + baseline + settle time before the run in the VM "
                              "is stopped.")
        layout.addWidget(timing)

        guest = QGroupBox("Inside the VM")
        form = _form()
        guest.setLayout(form)
        self._add(form, "vm.install_sysmon", "bool", label="Install Sysmon in the VM",
                  description="Copy this computer's Sysmon (Settings > Tools) into the VM and install it there for "
                              "process, registry, file and network events.")
        self._add(form, "vm.disable_guest_defender", "bool", label="Turn off Defender in the VM",
                  description="Turn off Microsoft Defender real-time protection INSIDE the disposable VM, so known "
                              "malware is not quarantined before it runs. Defender on this computer is never "
                              "changed.")
        self._add(form, "vm.protected_client", "bool", label="Protected client",
                  description="Run the Windows Sandbox window in an AppContainer for extra isolation.")
        layout.addWidget(guest)

        advanced = QGroupBox("Advanced")
        form = _form()
        advanced.setLayout(form)
        self._add(form, "vm.max_import_mb", "int", label="Max. import size (MB)", minimum=1, maximum=1048576,
                  description="Upper limit for the files copied back from the VM (dropped files, captures, ...).")
        self._add(form, "vm.max_output_mb", "int", label="Max. VM output (MB)", minimum=1, maximum=1048576,
                  description="Stop the run when the VM writes more than this into the exchange folder.")
        self._add(form, "vm.keep_files", "bool", label="Keep exchange folder",
                  description="Keep %TEMP%\\ADAPT_VM\\<run id> (job, logs and raw output of the VM) after the run, "
                              "for troubleshooting.")
        self._add(form, "vm.adapt_dir", "dir", label="ADAPT build for the VM",
                  placeholder="this ADAPT installation (default)",
                  description="Folder with adapt-cli.exe and _internal that runs inside the VM. Leave empty to use "
                              "this installation.")
        self._add_extras(form, "vm", set())
        layout.addWidget(advanced)
        layout.addStretch(1)
        self.check_vm()
        return _scroll(page)

    def _vm_networking_clicked(self, checked: bool) -> None:
        if not checked:
            return
        ok = ask_yes_no(
            self, "Give the disposable VM internet access?",
            "With networking on, samples running in the disposable VM can reach the internet and your local "
            "network: download more malware, contact their operators, or attack other computers.\n\n"
            "Enable networking for the disposable VM?", default=False)
        if not ok:
            self.editors["vm.networking"].widget.setChecked(False)

    def _vm_check_config(self) -> Config:
        """Copy of the configuration with the (unsaved) values of the Virtual machine page."""
        cfg = self.config.copy()
        for key, editor in self.editors.items():
            if key.startswith("vm."):
                try:
                    cfg.set(key, editor.value())
                except Exception:  # pragma: no cover - defensive
                    log.debug("cannot apply %s for the VM check", key, exc_info=True)
        return cfg

    def check_vm(self, refresh: bool = False) -> None:
        """Find out (in the background) whether the disposable VM can be used."""
        if self._vm_checking:
            return
        self._vm_checking = True
        self.vm_check_button.setEnabled(False)
        self.vm_status_label.setText("Checking whether the disposable VM is available\u2026")
        _set_label_role(self.vm_status_label, "mutedLabel")
        run_in_background(_vm_status, self._vm_check_config(), refresh, on_result=self._show_vm_status,
                          on_error=self._vm_status_failed, owner=self, name="settings-vm")

    def _show_vm_status(self, status: Any) -> None:
        self._vm_checking = False
        self.vm_check_button.setEnabled(True)
        self.vm_status = dict(status) if isinstance(status, dict) else {}
        text, role, command = vm_status_text(self.vm_status)
        self.vm_status_label.setText(text)
        _set_label_role(self.vm_status_label, role)
        self.vm_copy_button.setVisible(bool(command))
        self.vm_copy_button.setProperty("command", command)

    def _vm_status_failed(self, error: str) -> None:
        self._vm_checking = False
        self.vm_check_button.setEnabled(True)
        self.vm_status = None
        self.vm_status_label.setText(f"Could not check the disposable VM: {error}")
        _set_label_role(self.vm_status_label, "warningLabel")
        self.vm_copy_button.setVisible(False)

    def _copy_vm_enable_command(self) -> None:
        command = str(self.vm_copy_button.property("command") or "")
        if command:
            copy_to_clipboard(command)
            self.message_label.setText("Command copied - paste it into PowerShell started with 'Run as "
                                       "administrator', then restart Windows.")

    # -------------------------------------------------------------- tools
    def _tool_names(self) -> list[str]:
        try:
            from adapt.core.tools import TOOLS
            names = list(TOOLS)
        except Exception:  # pragma: no cover
            names = []
        for section in (self.config.get_default("tools", {}) or {}, self.config.get("tools", {}) or {}):
            if isinstance(section, dict):
                for key in section:
                    if key not in names:
                        names.append(key)
        return names

    def _build_tools(self) -> QWidget:
        try:
            from adapt.core.tools import TOOLS
        except Exception:  # pragma: no cover
            TOOLS = {}
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.addWidget(muted_label(
            "Leave a path empty to auto-detect the tool (PATH, common installation folders, Chocolatey). "
            "Ghidra expects its installation folder, all other tools the executable."))
        grid_box = QWidget()
        grid = QGridLayout(grid_box)
        grid.setContentsMargins(0, 0, 0, 0)
        grid.setHorizontalSpacing(10)
        grid.setColumnStretch(1, 3)
        grid.setColumnStretch(2, 2)
        for col, title in enumerate(("Tool", "Configured path", "Detected")):
            head = QLabel(title)
            head.setObjectName("mutedLabel")
            grid.addWidget(head, 0, col)
        for row, name in enumerate(self._tool_names(), start=1):
            spec = TOOLS.get(name)
            title = getattr(spec, "title", "") or name
            description = getattr(spec, "description", "") or f"External tool '{name}'"
            is_dir = bool(getattr(spec, "is_dir", False))
            key = f"tools.{name}"
            editor = OptionEditor(key, "dir" if is_dir else "path", self.config.get_default(key, ""),
                                  label=title, description=description, placeholder="auto-detect",
                                  file_filter=EXE_FILTER)
            editor.set_value(self.config.get(key, "") or "")
            self.editors[key] = editor
            self._editor_tabs[key] = "Tools"
            label = QLabel(title)
            label.setToolTip(f"{description}\n\n[{key}]")
            status = QLabel("\u2026")
            status.setObjectName("mutedLabel")
            status.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            status.setMinimumWidth(160)
            status.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
            self._tool_status[name] = status
            grid.addWidget(label, row, 0)
            grid.addWidget(editor.widget, row, 1)
            grid.addWidget(status, row, 2)
        layout.addWidget(grid_box)

        buttons = QHBoxLayout()
        self.detect_button = QPushButton("Detect now")
        self.detect_button.setAutoDefault(False)
        self.detect_button.setToolTip("Search for the tools using the paths entered above")
        self.detect_button.clicked.connect(self.detect_tools)
        self.tools_summary = muted_label("", wrap=False)
        buttons.addWidget(self.detect_button)
        buttons.addWidget(self.tools_summary, 1)
        layout.addLayout(buttons)
        layout.addStretch(1)
        return _scroll(page)

    def _config_with_edits(self) -> Config:
        cfg = self.config.copy()
        for key, editor in self.editors.items():
            try:
                cfg.set(key, editor.value())
            except Exception:  # pragma: no cover - defensive
                log.debug("cannot apply %s to the detection config", key, exc_info=True)
        return cfg

    def detect_tools(self) -> None:
        if self._detecting:
            return
        self._detecting = True
        self.detect_button.setEnabled(False)
        self.tools_summary.setText("Detecting tools\u2026")
        run_in_background(detect_tools, self._config_with_edits(), on_result=self._tools_done,
                          on_error=self._tools_failed, owner=self, name="settings-detect-tools")

    def _tools_done(self, results: Any) -> None:
        self._detecting = False
        self.detect_button.setEnabled(True)
        self.tool_results = ToolResults.of(results)
        self._show_tool_results(self.tool_results)
        self.tools_detected.emit(ToolResults.of(self.tool_results))

    def _tools_failed(self, error: str) -> None:
        self._detecting = False
        self.detect_button.setEnabled(True)
        self.tools_summary.setText(f"Detection failed: {error}")

    def _show_tool_results(self, results: Any) -> None:
        results = ToolResults.of(results)
        found = 0
        for name, label in self._tool_status.items():
            if name not in results:
                label.setText("(not checked)")
                label.setStyleSheet("")
                continue
            path = results.get(name)
            if path:
                found += 1
            if name in results.invalid:
                # the configured value was ignored by the core (auto-detection used instead)
                label.setText(f"invalid setting ignored \u2192 {path}" if path else "invalid setting, not found")
                label.setToolTip(results.invalid_message(name, self._tool_title(name)))
                label.setStyleSheet(f"color: {theme.hex_color('warning' if path else 'error')};")
            elif path:
                label.setText(f"\u2714 {path}")
                label.setToolTip(str(path))
                label.setStyleSheet(f"color: {theme.hex_color('ok')};")
            else:
                label.setText("not found")
                label.setToolTip("Not found - enter the path manually or install the tool")
                label.setStyleSheet(f"color: {theme.hex_color('warning')};")
        invalid = len(results.invalid)
        extra = f" \u00b7 {invalid} invalid setting(s) ignored (see tooltips)" if invalid else ""
        self.tools_summary.setText(f"{found} of {len(self._tool_status)} tools found{extra}")

    @staticmethod
    def _tool_title(name: str) -> str:
        try:
            from adapt.core.tools import TOOLS
        except Exception:  # pragma: no cover - defensive
            return name
        return str(getattr(TOOLS.get(name), "title", "") or name)

    # -------------------------------------------------------------- rules
    def _build_rules(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        known: set[str] = set()

        meta = QGroupBox("Rule metadata")
        form = _form()
        meta.setLayout(form)
        self._add(form, "rules.author", "str", label="Author", description="Author written into generated rules.")
        self._add(form, "rules.reference", "str", label="Reference",
                  description="Reference / URL written into generated rules (optional).")
        self._add(form, "rules.tlp", "choice", label="TLP", choices=TLP_CHOICES,
                  description="Traffic Light Protocol marking of generated rules.")
        layout.addWidget(meta)

        yara = QGroupBox("YARA")
        form = _form()
        yara.setLayout(form)
        self._add(form, "rules.yara.max_strings", "int", label="Max. strings per rule", minimum=1, maximum=1000)
        self._add(form, "rules.yara.min_string_length", "int", label="Min. string length", minimum=1,
                  maximum=1024)
        self._add(form, "rules.yara.validate", "bool", label="Validate with yara-python",
                  description="Compile and test-match generated rules when yara-python is available.")
        layout.addWidget(yara)

        sigma = QGroupBox("Sigma")
        form = _form()
        sigma.setLayout(form)
        self._add(form, "rules.sigma.status", "choice", label="Status", choices=SIGMA_STATUS)
        self._add(form, "rules.sigma.level", "choice", label="Level", choices=SIGMA_LEVELS)
        self._add(form, "rules.sigma.validate", "bool", label="Validate with pySigma",
                  description="Validate generated rules when pySigma is available.")
        layout.addWidget(sigma)

        snort = QGroupBox("Snort")
        form = _form()
        snort.setLayout(form)
        self._add(form, "rules.snort.version", "choice", label="Snort version", choices=SNORT_VERSIONS,
                  description="Generate Snort 2 syntax, Snort 3 syntax or both.")
        self._add(form, "rules.snort.sid_base", "int", label="First SID", minimum=1, maximum=INT32_MAX,
                  description="Local SID range start (1,000,000+ is reserved for local rules).")
        self._add(form, "rules.snort.classtype", "str", label="Classtype")
        self._add(form, "rules.snort.include_ip_rules", "bool", label="Include IP rules",
                  description="Also generate rules for contacted IP addresses (not only domains/URLs).")
        layout.addWidget(snort)

        other = QGroupBox("Other")
        form = _form()
        other.setLayout(form)
        known.update(self.editors)
        if self._add_extras(form, "rules", known):
            layout.addWidget(other)
        else:
            other.deleteLater()
        layout.addStretch(1)
        return _scroll(page)

    # ---------------------------------------------------------- whitelist
    def _build_whitelist(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.addWidget(muted_label(
            "Whitelisted infrastructure is still reported but never used to build detection rules. "
            "Noise patterns hide background activity of other programs. One entry per line."))
        self.whitelist_tabs = QTabWidget()
        entries = (
            ("domains", "Domains", "Benign domains (sub-domains included).", None),
            ("ips", "IP addresses", "Benign IP addresses.", None),
            ("processes", "Processes", "Process names whose activity is never attributed to the sample.", None),
            ("registry_noise", "Registry noise",
             "Case-insensitive regular expressions for registry keys that change constantly.",
             regex_list_validator),
            ("file_noise", "File noise",
             "Case-insensitive regular expressions for file paths that change constantly.", regex_list_validator),
        )
        handled = set()
        for sub, title, description, validator in entries:
            key = f"whitelist.{sub}"
            handled.add(key)
            self.whitelist_tabs.addTab(self._list_page(key, title, description, validator), title)
        merged: dict = {}
        for section in (self.config.get_default("whitelist", {}) or {}, self.config.get("whitelist", {}) or {}):
            if isinstance(section, dict):
                merged.update(section)
        for sub, value in merged.items():
            key = f"whitelist.{sub}"
            if key in handled or not isinstance(value, (list, tuple)):
                continue
            self.whitelist_tabs.addTab(self._list_page(key, _label_from_key(key), f"Configuration key {key}", None),
                                       _label_from_key(key))
        layout.addWidget(self.whitelist_tabs, 1)
        return page

    def _list_page(self, key: str, title: str, description: str,
                   validator: Optional[Callable[[Any], str]]) -> QWidget:
        default = self.config.get_default(key, []) or []
        current = self.config.get(key, default)
        editor = OptionEditor(key, "list", default, label=title, description=description, validator=validator,
                              lines=12)
        editor.set_value(current)
        self.editors[key] = editor
        self._editor_tabs[key] = "Whitelist"
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.addWidget(muted_label(description))
        layout.addWidget(editor.widget, 1)
        count = muted_label("", wrap=False)

        def update_count() -> None:
            count.setText(f"{len(editor.value())} entries")

        editor.widget.textChanged.connect(update_count)
        update_count()
        layout.addWidget(count)
        return page

    # ------------------------------------------------------------ plugins
    def _build_plugins(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        top = QHBoxLayout()
        self.plugin_filter = QLineEdit()
        self.plugin_filter.setPlaceholderText("Filter plugins\u2026")
        self.plugin_filter.setClearButtonEnabled(True)
        self.plugin_filter.textChanged.connect(self._filter_plugins)
        self.plugins_status = muted_label("Loading plugins\u2026", wrap=False)
        top.addWidget(self.plugin_filter, 1)
        top.addWidget(self.plugins_status)
        layout.addLayout(top)

        self.plugin_tree = QTreeWidget()
        self.plugin_tree.setHeaderHidden(True)
        self.plugin_tree.setColumnCount(1)
        self.plugin_tree.setMinimumWidth(220)
        self.plugin_tree.currentItemChanged.connect(self._plugin_selected)
        self.plugin_tree.itemChanged.connect(self._plugin_item_changed)
        self.plugin_stack = QStackedWidget()
        placeholder = QLabel("Select a plugin on the left.")
        placeholder.setAlignment(Qt.AlignmentFlag.AlignCenter)
        placeholder.setObjectName("mutedLabel")
        self.plugin_stack.addWidget(placeholder)
        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.addWidget(self.plugin_tree)
        splitter.addWidget(self.plugin_stack)  # every page has its own scroll area (own scroll range)
        splitter.setStretchFactor(0, 0)
        splitter.setStretchFactor(1, 1)
        splitter.setSizes([260, 640])
        layout.addWidget(splitter, 1)
        self.plugin_errors_label = QLabel("")
        self.plugin_errors_label.setObjectName("warningLabel")
        self.plugin_errors_label.setWordWrap(True)
        self.plugin_errors_label.setVisible(False)
        layout.addWidget(self.plugin_errors_label)
        return page

    def _plugins_discovered(self, result: tuple) -> None:
        infos, errors = result
        self._populate_plugins(infos, errors)

    def _plugins_failed(self, error: str) -> None:
        self.plugins_status.setText("Plugin discovery failed")
        self.plugin_errors_label.setText(f"Plugins could not be listed: {error}")
        self.plugin_errors_label.setVisible(True)

    def _populate_plugins(self, infos: list[dict], errors: list[dict]) -> None:
        from adapt.core.plugin import CATEGORIES, CATEGORY_TITLES

        self.plugin_load_errors = list(errors or [])
        self.plugin_tree.blockSignals(True)
        try:
            self.plugin_tree.clear()
            by_category: dict[str, list[dict]] = {}
            for info in infos:
                by_category.setdefault(str(info.get("category") or "other"), []).append(info)
            ordered = [c for c in CATEGORIES if c in by_category] + sorted(c for c in by_category
                                                                           if c not in CATEGORIES)
            for category in ordered:
                plugins = sorted(by_category[category], key=lambda i: (i.get("order", 100), i.get("name", "")))
                cat_item = QTreeWidgetItem([f"{CATEGORY_TITLES.get(category, category.title())} ({len(plugins)})"])
                cat_item.setFlags(Qt.ItemFlag.ItemIsEnabled)
                font = cat_item.font(0)
                font.setBold(True)
                cat_item.setFont(0, font)
                self.plugin_tree.addTopLevelItem(cat_item)
                for info in plugins:
                    name = str(info.get("name"))
                    page = PluginPage(info, self.config)
                    page.enabled_changed.connect(self._page_enabled_changed)
                    self.plugin_pages[name] = page
                    area = _scroll(page)
                    self._page_areas[name] = area
                    self.plugin_stack.addWidget(area)
                    item = QTreeWidgetItem([str(info.get("title") or name)])
                    item.setData(0, PLUGIN_ROLE, name)
                    item.setToolTip(0, f"{name}\n{info.get('description') or ''}".strip())
                    item.setFlags(Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsSelectable
                                  | Qt.ItemFlag.ItemIsUserCheckable)
                    item.setCheckState(0, Qt.CheckState.Checked if page.is_enabled() else Qt.CheckState.Unchecked)
                    cat_item.addChild(item)
                    self._plugin_items[name] = item
                cat_item.setExpanded(True)
        finally:
            self.plugin_tree.blockSignals(False)
        total = len(self.plugin_pages)
        self.plugins_status.setText(f"{total} plugins")
        if self.plugin_load_errors:
            sources = ", ".join(str(e.get("source", "?")) for e in self.plugin_load_errors[:5])
            more = "" if len(self.plugin_load_errors) <= 5 else f" (+{len(self.plugin_load_errors) - 5} more)"
            self.plugin_errors_label.setText(
                f"{len(self.plugin_load_errors)} plugin file(s) failed to load: {sources}{more}. "
                "See Tools \u2192 Plugins for details.")
            self.plugin_errors_label.setVisible(True)
        self.plugins_ready = True
        self._filter_plugins(self.plugin_filter.text())
        self.plugins_loaded.emit()

    def plugin_item(self, name: str) -> Optional[QTreeWidgetItem]:
        return self._plugin_items.get(name)

    def select_plugin(self, name: str) -> bool:
        item = self._plugin_items.get(name)
        if item is None:
            return False
        self.plugin_tree.setCurrentItem(item)
        return True

    def _plugin_selected(self, current: Optional[QTreeWidgetItem], _previous=None) -> None:
        name = current.data(0, PLUGIN_ROLE) if current is not None else None
        area = self._page_areas.get(name) if name else None
        self.plugin_stack.setCurrentWidget(area if area is not None else self.plugin_stack.widget(0))

    def _plugin_item_changed(self, item: QTreeWidgetItem, _column: int) -> None:
        name = item.data(0, PLUGIN_ROLE)
        page = self.plugin_pages.get(name) if name else None
        if page is None:
            return
        checked = item.checkState(0) == Qt.CheckState.Checked
        if page.is_enabled() != checked:
            page.enabled_check.blockSignals(True)
            page.set_enabled(checked)
            page.enabled_check.blockSignals(False)

    def _page_enabled_changed(self, name: str, enabled: bool) -> None:
        item = self._plugin_items.get(name)
        if item is None:
            return
        state = Qt.CheckState.Checked if enabled else Qt.CheckState.Unchecked
        if item.checkState(0) != state:
            self.plugin_tree.blockSignals(True)
            item.setCheckState(0, state)
            self.plugin_tree.blockSignals(False)
            self.plugin_tree.viewport().update()

    def _filter_plugins(self, text: str) -> None:
        terms = [t for t in str(text or "").lower().split() if t]
        for i in range(self.plugin_tree.topLevelItemCount()):
            cat = self.plugin_tree.topLevelItem(i)
            visible_children = 0
            for j in range(cat.childCount()):
                child = cat.child(j)
                name = str(child.data(0, PLUGIN_ROLE) or "")
                page = self.plugin_pages.get(name)
                hay = " ".join([name, child.text(0), str(page.info.get("description", "")) if page else ""]).lower()
                show = all(t in hay for t in terms)
                child.setHidden(not show)
                visible_children += int(show)
            cat.setHidden(visible_children == 0)

    # ------------------------------------------------------------- actions
    def restore_defaults(self) -> None:
        """Reset every field to the bundled default (persisted only on Save)."""
        for key, editor in self.editors.items():
            editor.set_value(self.config.get_default(key, editor.default))
        for page in self.plugin_pages.values():
            page.reset()
        self.message_label.setText("Defaults restored - click Save to apply them.")

    def validate(self) -> list[tuple[str, str, QWidget]]:
        problems: list[tuple[str, str, QWidget]] = []
        for key, editor in self.editors.items():
            error = editor.validate()
            if error:
                problems.append((self._editor_tabs.get(key, "General"), error, editor.widget))
        for name, page in self.plugin_pages.items():
            for error in page.validate():
                problems.append(("Plugins", f"{name}: {error}", page))
        return problems

    def apply_to_config(self) -> list[str]:
        """Write the edited values into ``self.config`` (not to disk). Returns the changed keys."""
        problems = self.validate()
        if problems:
            tab, message, widget = problems[0]
            raise SettingsError("\n".join(p[1] for p in problems[:8]), tab, widget)
        from adapt.core import vm

        changed: list[str] = []
        for key, editor in self.editors.items():
            new = editor.value()
            old = self.config.get(key, None)
            if key == "vm.mode" and vm.normalise_mode(old) == new:
                continue   # an alias in config.yaml (off, false, "disabled" ...) with the same meaning: keep it
            if not _same(new, old):
                self.config.set(key, new)
                changed.append(key)
        if self.plugins_ready and self.plugin_pages:
            current = self.config.get("plugins", {}) or {}
            if not isinstance(current, dict):
                current = {}
            updated = copy.deepcopy(current)
            for name, page in self.plugin_pages.items():
                entry = page.overrides(updated.get(name))
                if entry:
                    updated[name] = entry
                else:
                    updated.pop(name, None)
            if updated != current:
                self.config.set("plugins", updated)
                changed.extend(sorted(f"plugins.{n}" for n in set(current) | set(updated)
                                      if current.get(n) != updated.get(n)))
        return changed

    def save(self) -> bool:
        try:
            changed = self.apply_to_config()
        except SettingsError as exc:
            if exc.tab:
                self.select_tab(exc.tab)
            if exc.widget is not None:
                exc.widget.setFocus()
            self.message_label.setText(str(exc).splitlines()[0])
            show_message(self, "Invalid settings", str(exc), "warning")
            return False
        try:
            path = self.config.save()
        except OSError as exc:
            log.error("Cannot save settings: %s", exc)
            show_message(self, "Cannot save settings", f"The settings file could not be written:\n{exc}", "error")
            return False
        log.info("Settings saved to %s (%d change(s))", path, len(changed))
        self.message_label.setText(f"Saved to {path}")
        self.saved.emit(changed)
        return True

    def accept(self) -> None:
        if self.save():
            super().accept()


__all__ = ["SettingsDialog", "OptionEditor", "PluginPage", "SettingsError", "editor_from_plugin_option",
           "plugin_infos", "regex_list_validator", "vm_status_text"]
