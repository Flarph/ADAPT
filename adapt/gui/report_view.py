"""Report viewer: every section of an ADAPT ``report.json`` in tabs.

:class:`ReportView` is used by the main window (results of the current run and
File -> Open report.json...). It copes with missing keys, wrong types and empty
reports - every tab is populated independently and failures are logged.

The "Sample files" tab lists the files of a multi-file sample (the report's
top-level ``bundle`` section: the entry file that was started and every file
copied next to it) together with the result of each file's own static pass
(``static.bundle.members``). For a single-file report it shows that one file.
"""

from __future__ import annotations

import datetime as _dt
import json
import logging
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Callable, Optional

from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtGui import QBrush, QFont
from PySide6.QtWidgets import (QAbstractItemView, QCheckBox, QComboBox, QFileDialog, QHBoxLayout, QHeaderView,
                               QLabel, QLineEdit, QListWidget, QListWidgetItem, QPlainTextEdit, QSizePolicy,
                               QSplitter, QTabWidget, QTreeWidget, QTreeWidgetItem, QVBoxLayout, QWidget)

from adapt.core.bundle import SOURCE_TITLES
from adapt.core.vm.display import analysis_host_text, vm_rows
from adapt.core.vm.display import needs_attention as vm_needs_attention
from adapt.gui import theme
from adapt.gui.widgets import (RECORD_ROLE, Column, DataTable, JsonTreeView, KeyValueView, VerdictBadge,
                               copy_to_clipboard, human_size, make_tool_button, muted_label, open_artifact,
                               open_local_path, reveal_in_explorer, show_message, single_line, to_text)

log = logging.getLogger("adapt.gui.report")

TAB_NAMES = ("Overview", "Sample files", "Findings", "Processes", "Commands", "Registry", "Files", "Network",
             "IOCs", "Rules", "Static", "Dynamic", "Timeline", "Artifacts", "Plugins", "Errors")
TAB_TITLES = {"Errors": "Errors / Warnings"}
TIMELINE_CAP = 20000
DEFANG_TYPES = {"url", "domain", "ip", "ipv4", "ipv6", "email", "hostname", "fqdn", "uri"}
#: how the files of a multi-file sample were given to ADAPT (``bundle.source``)
BUNDLE_SOURCES = SOURCE_TITLES
ENTRY_MARK = "\u2605"


# ==========================================================================
# helpers
# ==========================================================================


def _as_dict(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def _as_list(value: Any) -> list[dict]:
    if isinstance(value, dict):
        value = list(value.values())
    if not isinstance(value, (list, tuple)):
        return []
    return [v for v in value if isinstance(v, dict)]


def _as_seq(value: Any) -> list:
    """``value`` when it is a list (or tuple), else ``[]`` - for lists of plain values (names, signers...)."""
    return list(value) if isinstance(value, (list, tuple)) else []


def _member_findings(member: dict) -> list[dict]:
    """The findings of one file's own static pass (junk entries of a damaged report left out)."""
    return [f for f in _as_seq(member.get("findings")) if isinstance(f, dict)]


def _bundle_file_count(bundle: dict) -> int:
    """Number of files of a multi-file sample (the report's ``bundle`` section)."""
    count = bundle.get("file_count") if isinstance(bundle, dict) else None
    if isinstance(count, int) and not isinstance(count, bool) and count > 0:
        return count
    return len(_as_list(bundle.get("files"))) if isinstance(bundle, dict) else 0


def _noise(rec: dict) -> bool:
    return bool(rec.get("noise"))


def _noise_or_whitelisted(rec: dict) -> bool:
    return bool(rec.get("noise") or rec.get("whitelisted"))


def _whitelisted(rec: dict) -> bool:
    return bool(rec.get("whitelisted"))


def _sources(rec: dict) -> Any:
    return rec.get("sources") or rec.get("source")


def time_text(value: Any) -> str:
    """ISO strings are kept; epoch seconds are converted to local time."""
    if value in (None, "", 0):
        return ""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        try:
            if value > 1e11:  # milliseconds
                value = value / 1000.0
            return _dt.datetime.fromtimestamp(float(value)).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
        except (OverflowError, OSError, ValueError):
            return str(value)
    return str(value)


def defang_ioc(ioc_type: str, value: str) -> str:
    """Defang network IOCs (hxxp, [.], [@]); for URLs only the scheme and host part are changed."""
    kind = (ioc_type or "").lower()
    if kind not in DEFANG_TYPES or not value:
        return value
    text = str(value)
    if kind in ("url", "uri") or "://" in text:
        scheme, sep, rest = text.partition("://")
        if not sep:
            scheme, rest = "", text
        host, slash, tail = rest.partition("/")
        scheme = re.sub(r"^http", "hxxp", scheme, flags=re.IGNORECASE)
        if scheme.lower().startswith(("ftp", "tcp", "udp")):
            sep = "[://]"
        return f"{scheme}{sep}{host.replace('.', '[.]').replace('@', '[@]')}{slash}{tail}"
    return text.replace(".", "[.]").replace("@", "[@]")


def _pretty(value: Any, limit: int = 200_000) -> str:
    if isinstance(value, str):
        return value
    try:
        text = json.dumps(value, indent=2, ensure_ascii=False, default=str)
    except (TypeError, ValueError):
        text = str(value)
    return text if len(text) <= limit else text[:limit] + "\n... (truncated)"


def _evidence_text(evidence: Any) -> str:
    if evidence in (None, "", [], {}):
        return ""
    if isinstance(evidence, (list, tuple)):
        lines = []
        for item in evidence[:500]:
            if isinstance(item, (dict, list)):
                lines.append("- " + json.dumps(item, ensure_ascii=False, default=str))
            else:
                lines.append(f"- {item}")
        if len(evidence) > 500:
            lines.append(f"... {len(evidence) - 500} more")
        return "\n".join(lines)
    return _pretty(evidence)


def _readonly_text(mono: bool = True, wrap: bool = True) -> QPlainTextEdit:
    edit = QPlainTextEdit()
    edit.setReadOnly(True)
    edit.setUndoRedoEnabled(False)
    if mono:
        edit.setFont(theme.monospace_font())
    edit.setLineWrapMode(QPlainTextEdit.LineWrapMode.WidgetWidth if wrap else QPlainTextEdit.LineWrapMode.NoWrap)
    return edit


def _splitter(orientation, *widgets, sizes: Optional[list[int]] = None) -> QSplitter:
    split = QSplitter(orientation)
    split.setChildrenCollapsible(False)
    for w in widgets:
        split.addWidget(w)
    if sizes:
        split.setSizes(sizes)
    return split


def _page(*widgets, margins: int = 6) -> QWidget:
    page = QWidget()
    layout = QVBoxLayout(page)
    layout.setContentsMargins(margins, margins, margins, margins)
    layout.setSpacing(6)
    for w in widgets:
        if isinstance(w, int):
            layout.addSpacing(w)
        else:
            layout.addWidget(w, 1 if isinstance(w, (DataTable, QSplitter, QTabWidget, JsonTreeView,
                                                    QTreeWidget, QPlainTextEdit)) else 0)
    return page


# ==========================================================================
# process tree
# ==========================================================================


class ProcessTreeView(QWidget):
    """Process tree (pid/ppid, guid/parent_guid) with filter and details."""

    COLUMNS = ("Process", "PID", "PPID", "Command line", "User", "Integrity", "Start", "End", "Exit", "Sources")

    def __init__(self, parent=None):
        super().__init__(parent)
        self._processes: list[dict] = []
        self._others: list[dict] = []
        self.filter_edit = QLineEdit()
        self.filter_edit.setPlaceholderText("Filter by name, PID, command line\u2026")
        self.filter_edit.setClearButtonEnabled(True)
        self.show_all_check = QCheckBox("Show processes outside the sample tree")
        self.show_all_check.setToolTip("Processes observed during the run that do not belong to the sample's tree")
        self.expand_button = make_tool_button("Expand all")
        self.collapse_button = make_tool_button("Collapse all")
        self.count_label = muted_label("", wrap=False)
        top = QHBoxLayout()
        top.setContentsMargins(0, 0, 0, 0)
        top.addWidget(self.filter_edit, 1)
        top.addWidget(self.show_all_check)
        top.addWidget(self.expand_button)
        top.addWidget(self.collapse_button)
        top.addWidget(self.count_label)
        self.tree = QTreeWidget()
        self.tree.setColumnCount(len(self.COLUMNS))
        self.tree.setHeaderLabels(list(self.COLUMNS))
        self.tree.setAlternatingRowColors(True)
        self.tree.setUniformRowHeights(True)
        self.tree.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self.tree.header().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        self.tree.header().setStretchLastSection(True)
        self.tree.header().setSortIndicator(-1, Qt.SortOrder.AscendingOrder)
        self.tree.setSortingEnabled(True)
        for col, width in enumerate((230, 70, 70, 480, 140, 80, 150, 150, 50)):
            self.tree.setColumnWidth(col, width)
        self.details = KeyValueView()
        split = _splitter(Qt.Orientation.Vertical, self.tree, self.details, sizes=[420, 180])
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(4)
        layout.addLayout(top)
        layout.addWidget(split, 1)
        self._timer = QTimer(self)
        self._timer.setSingleShot(True)
        self._timer.setInterval(250)
        self._timer.timeout.connect(self._rebuild)
        self.filter_edit.textChanged.connect(lambda _t: self._timer.start())
        self.show_all_check.toggled.connect(lambda _c: self._rebuild())
        self.expand_button.clicked.connect(self.tree.expandAll)
        self.collapse_button.clicked.connect(self.tree.collapseAll)
        self.tree.currentItemChanged.connect(self._current_changed)

    def set_processes(self, processes: list[dict], others: Optional[list[dict]] = None) -> None:
        self._processes = list(processes or [])
        self._others = list(others or [])
        self._rebuild()

    def set_filter_text(self, text: str) -> None:
        self.filter_edit.setText(text)
        self._timer.stop()
        self._rebuild()

    def item_count(self) -> int:
        count = 0
        stack = [self.tree.invisibleRootItem()]
        while stack:
            item = stack.pop()
            for i in range(item.childCount()):
                count += 1
                stack.append(item.child(i))
        return count

    @staticmethod
    def _search(proc: dict) -> str:
        return " ".join(str(proc.get(k) or "") for k in ("name", "pid", "ppid", "image", "command_line", "user",
                                                         "parent_image", "sha256")).lower()

    def _rebuild(self) -> None:
        show_all = self.show_all_check.isChecked()
        procs = [p for p in self._processes if show_all or p.get("in_tree", True) is not False]
        hidden = len(self._processes) - len(procs)
        terms = [t for t in self.filter_edit.text().lower().split() if t]
        self.tree.setUpdatesEnabled(False)
        self.tree.setSortingEnabled(False)
        self.tree.clear()
        self.details.set_sections([])
        try:
            parent_of = self._parents(procs)
            visible = set(range(len(procs)))
            if terms:
                matched = {i for i, p in enumerate(procs) if all(t in self._search(p) for t in terms)}
                visible = set(matched)
                for i in matched:
                    j = parent_of.get(i)
                    while j is not None and j not in visible:
                        visible.add(j)
                        j = parent_of.get(j)
            children: dict[Optional[int], list[int]] = defaultdict(list)
            for i in sorted(visible, key=lambda k: (str(procs[k].get("start_time") or ""), k)):
                parent = parent_of.get(i)
                children[parent if parent in visible else None].append(i)
            items: dict[int, QTreeWidgetItem] = {}
            stack = [(None, i) for i in reversed(children.get(None, []))]
            while stack:
                parent_idx, idx = stack.pop()
                item = self._make_item(procs[idx], matched_filter=bool(terms))
                if parent_idx is None:
                    self.tree.addTopLevelItem(item)
                else:
                    items[parent_idx].addChild(item)
                items[idx] = item
                stack.extend((idx, c) for c in reversed(children.get(idx, [])))
            others = [o for o in self._others] if show_all else []
            if others:
                group = QTreeWidgetItem([f"Other processes started during the run ({len(others)})"])
                group.setForeground(0, QBrush(theme.color("muted")))
                self.tree.addTopLevelItem(group)
                group.setFirstColumnSpanned(True)
                for other in others:
                    if not terms or all(t in self._search(other) for t in terms):
                        group.addChild(self._make_item(other, muted=True))
            if self.item_count() <= 3000:
                self.tree.expandAll()
        except Exception:
            log.exception("Failed to build the process tree")
        finally:
            self.tree.setSortingEnabled(True)
            self.tree.setUpdatesEnabled(True)
        shown = len(procs)
        text = f"{shown} process{'es' if shown != 1 else ''}"
        if hidden and not show_all:
            text += f" \u00b7 {hidden} outside tree hidden"
        self.count_label.setText(text)

    @staticmethod
    def _parents(procs: list[dict]) -> dict[int, Optional[int]]:
        by_guid = {str(p.get("guid")): i for i, p in enumerate(procs) if p.get("guid")}
        by_pid: dict[Any, list[int]] = defaultdict(list)
        for i, p in enumerate(procs):
            by_pid[p.get("pid")].append(i)
        parent_of: dict[int, Optional[int]] = {}
        for i, p in enumerate(procs):
            parent = None
            pg = p.get("parent_guid")
            if pg and str(pg) in by_guid and by_guid[str(pg)] != i:
                parent = by_guid[str(pg)]
            elif p.get("ppid") not in (None, "", 0) and not p.get("is_root"):
                candidates = [j for j in by_pid.get(p.get("ppid"), []) if j != i]
                if candidates:
                    start = str(p.get("start_time") or "")
                    before = [j for j in candidates if str(procs[j].get("start_time") or "") <= start] if start \
                        else candidates
                    parent = (before or candidates)[-1]
            parent_of[i] = parent
        for i in range(len(procs)):  # break cycles
            seen = {i}
            j = parent_of[i]
            while j is not None:
                if j in seen:
                    parent_of[i] = None
                    break
                seen.add(j)
                j = parent_of.get(j)
        return parent_of

    def _make_item(self, proc: dict, muted: bool = False, matched_filter: bool = False) -> QTreeWidgetItem:
        name = str(proc.get("name") or Path(str(proc.get("image") or "")).name or "?")
        values = [name, to_text(proc.get("pid")), to_text(proc.get("ppid")),
                  single_line(str(proc.get("command_line") or ""), 500), to_text(proc.get("user")),
                  to_text(proc.get("integrity")), time_text(proc.get("start_time")),
                  time_text(proc.get("end_time")), to_text(proc.get("exit_code")), to_text(proc.get("sources"))]
        item = QTreeWidgetItem(values)
        item.setData(0, RECORD_ROLE, proc)
        cmd = str(proc.get("command_line") or "")
        if cmd:
            item.setToolTip(3, cmd[:4000])
        item.setToolTip(0, str(proc.get("image") or name))
        if muted or proc.get("in_tree") is False:
            font = QFont(item.font(0))
            font.setItalic(True)
            for col in range(len(values)):
                item.setForeground(col, QBrush(theme.color("muted")))
                item.setFont(col, font)
        elif proc.get("is_root"):
            font = QFont(item.font(0))
            font.setBold(True)
            item.setFont(0, font)
            item.setForeground(0, QBrush(theme.color("accent")))
        return item

    def _current_changed(self, current: Optional[QTreeWidgetItem], _previous) -> None:
        proc = current.data(0, RECORD_ROLE) if current is not None else None
        if not isinstance(proc, dict):
            self.details.set_sections([])
            return
        rows = [(k, v if isinstance(v, str) else to_text(v)) for k, v in proc.items() if v not in (None, "", [], {})]
        self.details.set_sections([("Process", rows)])


# ==========================================================================
# rules
# ==========================================================================


class RulesPanel(QWidget):
    """Rule list + text of one rule family (YARA / Sigma / Snort / other)."""

    def __init__(self, family: str, extension: str, joiner: str = "\n\n", parent=None):
        super().__init__(parent)
        self.family = family
        self.extension = extension
        self.joiner = joiner
        self._rules: list[dict] = []
        self._sample = "sample"
        self.list = QListWidget()
        self.list.setAlternatingRowColors(True)
        self.text = _readonly_text(mono=True, wrap=False)
        self.info = muted_label("")
        self.info.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.copy_button = make_tool_button("Copy rule", "Copy the selected rule", self.copy_current)
        self.copy_all_button = make_tool_button("Copy all", f"Copy all {family} rules", self.copy_all)
        self.save_button = make_tool_button("Save all\u2026", f"Save all {family} rules to a file", self._save_dialog)
        right = QWidget()
        rl = QVBoxLayout(right)
        rl.setContentsMargins(0, 0, 0, 0)
        rl.addWidget(self.info)
        rl.addWidget(self.text, 1)
        buttons = QHBoxLayout()
        buttons.addWidget(self.copy_button)
        buttons.addWidget(self.copy_all_button)
        buttons.addWidget(self.save_button)
        buttons.addStretch(1)
        rl.addLayout(buttons)
        split = _splitter(Qt.Orientation.Horizontal, self.list, right, sizes=[260, 700])
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addWidget(split, 1)
        self.list.currentRowChanged.connect(self._show)
        self.set_rules([], "sample")

    def set_rules(self, rules: list[dict], sample_name: str = "sample") -> None:
        self._rules = list(rules or [])
        self._sample = sample_name or "sample"
        self.list.clear()
        for rule in self._rules:
            name = str(rule.get("name") or "(unnamed)")
            rtype = str(rule.get("rule_type") or "")
            label = f"{name}  [{rtype}]" if self.family == "Snort" and rtype else name
            item = QListWidgetItem(label)
            validated = rule.get("validated")
            message = str(rule.get("validation_message") or "")
            if validated is False and message:
                item.setForeground(QBrush(theme.color("warning")))
                item.setToolTip(f"Validation: {message}")
            elif validated:
                item.setToolTip("Validated")
            self.list.addItem(item)
        has = bool(self._rules)
        for button in (self.copy_button, self.copy_all_button, self.save_button):
            button.setEnabled(has)
        if has:
            self.list.setCurrentRow(0)
        else:
            self.text.setPlainText("")
            self.info.setText(f"No {self.family} rules in this report.")

    def count(self) -> int:
        return len(self._rules)

    def current_rule(self) -> Optional[dict]:
        row = self.list.currentRow()
        return self._rules[row] if 0 <= row < len(self._rules) else None

    def _show(self, row: int) -> None:
        if not (0 <= row < len(self._rules)):
            return
        rule = self._rules[row]
        self.text.setPlainText(str(rule.get("content") or ""))
        bits = []
        if rule.get("description"):
            bits.append(str(rule["description"]))
        based = rule.get("based_on")
        if based:
            bits.append("Based on: " + to_text(based)[:300])
        validated = rule.get("validated")
        message = str(rule.get("validation_message") or "")
        if validated is True:
            bits.append("Validation: OK" + (f" ({message})" if message else ""))
        elif validated is False:
            bits.append("Validation: " + (message or "not validated"))
        self.info.setText("\n".join(bits))

    def all_text(self) -> str:
        return self.joiner.join(str(r.get("content") or "").strip() for r in self._rules) + "\n"

    def copy_current(self) -> None:
        rule = self.current_rule()
        if rule:
            copy_to_clipboard(str(rule.get("content") or ""))

    def copy_all(self) -> None:
        if self._rules:
            copy_to_clipboard(self.all_text())

    def save_all(self, path: str) -> None:
        Path(path).write_text(self.all_text(), encoding="utf-8")

    def _save_dialog(self) -> None:
        safe = re.sub(r"[^A-Za-z0-9._-]+", "_", self._sample).strip("._") or "sample"
        default = f"{safe}_{self.family.lower()}{self.extension}"
        path, _ = QFileDialog.getSaveFileName(self, f"Save {self.family} rules", default,
                                              f"{self.family} rules (*{self.extension});;All files (*)")
        if path:
            try:
                self.save_all(path)
            except OSError as exc:
                show_message(self, "Save failed", str(exc), "error")


# ==========================================================================
# report view
# ==========================================================================


class ReportView(QWidget):
    """Tabbed viewer for an analysis report (dict as written to ``report.json``)."""

    report_loaded = Signal(object)  # the report dict

    def __init__(self, parent=None):
        super().__init__(parent)
        self.data: dict = {}
        self.source_path = ""
        self.output_dir = ""
        self.tables: dict[str, DataTable] = {}
        self._ioc_defang = False
        self._html_path: Optional[Path] = None
        self._bundle: dict = {}            # the report's "bundle" section ({} for a single-file sample)
        self._bundle_members: dict = {}    # static.bundle.members: {relative path: summary of its own pass}

        # ---------------- header
        self.badge = VerdictBadge()
        self.title_label = QLabel("No report loaded")
        self.title_label.setObjectName("titleLabel")
        self.title_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.subtitle_label = muted_label("Run an analysis or open a report.json (File \u2192 Open report.json\u2026)",
                                          wrap=False)
        self.subtitle_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        for label in (self.title_label, self.subtitle_label):  # long names/paths must not widen the window
            label.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
            label.setMinimumWidth(60)
        titles = QVBoxLayout()
        titles.setSpacing(0)
        titles.addWidget(self.title_label)
        titles.addWidget(self.subtitle_label)
        self.html_button = make_tool_button("Open HTML report", "Open the HTML report in the default browser",
                                            self.open_html_report)
        self.folder_button = make_tool_button("Open output folder", "Open the analysis output folder",
                                              self.open_output_folder)
        self.reload_button = make_tool_button("Reload", "Reload report.json from disk", self.reload)
        header = QHBoxLayout()
        header.setContentsMargins(6, 6, 6, 0)
        header.addWidget(self.badge)
        header.addSpacing(8)
        header.addLayout(titles, 1)
        header.addWidget(self.html_button)
        header.addWidget(self.folder_button)
        header.addWidget(self.reload_button)

        self.tabs = QTabWidget()
        self.tabs.setDocumentMode(True)
        self.tabs.setUsesScrollButtons(True)
        builders: dict[str, Callable[[], QWidget]] = {
            "Overview": self._build_overview, "Sample files": self._build_sample_files,
            "Findings": self._build_findings,
            "Processes": self._build_processes, "Commands": self._build_commands,
            "Registry": self._build_registry, "Files": self._build_files, "Network": self._build_network,
            "IOCs": self._build_iocs, "Rules": self._build_rules, "Static": self._build_static,
            "Dynamic": self._build_dynamic, "Timeline": self._build_timeline, "Artifacts": self._build_artifacts,
            "Plugins": self._build_plugins, "Errors": self._build_errors,
        }
        for name in TAB_NAMES:
            self.tabs.addTab(builders[name](), TAB_TITLES.get(name, name))

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(4)
        layout.addLayout(header)
        layout.addWidget(self.tabs, 1)
        self.clear()

    # ================================================================ builders
    def _table(self, name: str, columns: list[Column], **kwargs) -> DataTable:
        table = DataTable(columns, **kwargs)
        self.tables[name] = table
        return table

    def _build_overview(self) -> QWidget:
        self.overview = KeyValueView()
        self.top_findings = self._table("top_findings", [
            Column("Severity", "severity", "severity", width=90),
            Column("Finding", "name", max_width=520),
            Column("Category", "category"),
        ], show_filter=False)
        self.top_findings.row_activated.connect(lambda _r: self.select_tab("Findings"))
        self.counts_view = KeyValueView()
        right = QWidget()
        rl = QVBoxLayout(right)
        rl.setContentsMargins(0, 0, 0, 0)
        rl.addWidget(QLabel("Top findings"))
        rl.addWidget(self.top_findings, 3)
        rl.addWidget(QLabel("Observations"))
        rl.addWidget(self.counts_view, 2)
        split = _splitter(Qt.Orientation.Horizontal, self.overview, right, sizes=[560, 520])
        return _page(split)

    def _build_sample_files(self) -> QWidget:
        self.sample_files_note = muted_label("")
        self.bundle_summary = KeyValueView()
        table = self._table("sample_files", [
            Column("Entry", "is_entry", getter=lambda r: ENTRY_MARK if r.get("is_entry") else "", width=54,
                   tooltip="\u2605 = the entry file: the file that was started"),
            Column("Path", "path", max_width=460),
            Column("Type", "file_type", max_width=260),
            Column("Size", "size", "size"),
            Column("SHA256", "sha256", max_width=200),
            Column("Hidden", "hidden", "bool", color=lambda v, r: "suspicious" if v else None,
                   tooltip="The hidden attribute was set on the original file"),
            Column("Analysed", "analysed", "bool", tooltip="The file received a static analysis of its own"),
            Column("Findings", getter=self._sample_file_findings, kind="int",
                   tooltip="Findings of the file's own static analysis (the entry file: see the Findings tab)"),
            Column("Note", "note", max_width=420),
        ], row_color=lambda r: "muted" if r.get("skipped") else ("accent" if r.get("is_entry") else None),
            search_extra=lambda r: f"{r.get('category') or ''} {r.get('md5') or ''} {r.get('sha1') or ''}")
        self.sample_file_details = _readonly_text(mono=True)
        self.sample_file_details.setPlaceholderText("Select a file to see its hashes, its type and the result of its "
                                                    "own static analysis.")
        table.row_selected.connect(self._show_sample_file)
        right = _splitter(Qt.Orientation.Vertical, table, self.sample_file_details, sizes=[360, 220])
        split = _splitter(Qt.Orientation.Horizontal, self.bundle_summary, right, sizes=[400, 760])
        return _page(self.sample_files_note, split)

    def _build_findings(self) -> QWidget:
        table = self._table("findings", [
            Column("Severity", "severity", "severity", width=90),
            Column("Name", "name", max_width=380),
            Column("Category", "category"),
            Column("MITRE", "mitre"),
            Column("Source", "source"),
            Column("Description", "description", max_width=700),
        ], search_extra=lambda r: _evidence_text(r.get("evidence"))[:4000])
        table.sort_by(0, Qt.SortOrder.DescendingOrder)
        self.finding_details = _readonly_text(mono=False)
        self.finding_details.setPlaceholderText("Select a finding to see its description and evidence.")
        table.row_selected.connect(self._show_finding)
        return _page(_splitter(Qt.Orientation.Vertical, table, self.finding_details, sizes=[380, 200]))

    def _build_processes(self) -> QWidget:
        self.process_tree = ProcessTreeView()
        return _page(self.process_tree)

    def _build_commands(self) -> QWidget:
        table = self._table("commands", [
            Column("Kind", "kind"),
            Column("Command", "command", max_width=620),
            Column("Interpreter", "interpreter"),
            Column("PID", "pid", "int"),
            Column("Time", "timestamp", getter=lambda r: time_text(r.get("timestamp")), width=150),
            Column("Source", "source"),
            Column("Tags", "tags"),
            Column("Decoded", "decoded", max_width=400),
        ])
        self.command_details = _readonly_text(mono=True)
        self.command_details.setPlaceholderText("Select a command to see the full text and decoded content.")
        table.row_selected.connect(self._show_command)
        return _page(_splitter(Qt.Orientation.Vertical, table, self.command_details, sizes=[380, 200]))

    def _build_registry(self) -> QWidget:
        table = self._table("registry", [
            Column("Action", "action"),
            Column("Key", "key", max_width=560),
            Column("Value", "value_name"),
            Column("Data", "data", max_width=320),
            Column("Old data", "old_data", max_width=200),
            Column("Type", "data_type"),
            Column("Process", "process"),
            Column("PID", "pid", "int"),
            Column("Time", "timestamp", getter=lambda r: time_text(r.get("timestamp")), width=150),
            Column("Sources", getter=_sources),
        ], hidden_predicate=_noise, hidden_label="Show noise")
        return _page(table)

    def _build_files(self) -> QWidget:
        table = self._table("files", [
            Column("Action", "action"),
            Column("Path", "path", max_width=560),
            Column("New path", "new_path", max_width=300),
            Column("Size", "size", "size"),
            Column("Type", "file_type", max_width=260),
            Column("Executable", "is_executable", "bool", color=lambda v, r: "suspicious" if v else None),
            Column("SHA256", "sha256", max_width=200),
            Column("Process", "process"),
            Column("PID", "pid", "int"),
            Column("Time", "timestamp", getter=lambda r: time_text(r.get("timestamp")), width=150),
            Column("Dropped copy", "dropped_copy", max_width=300),
            Column("Sources", getter=_sources),
        ], hidden_predicate=_noise, hidden_label="Show noise")
        return _page(table)

    def _build_network(self) -> QWidget:
        self.network_summary = muted_label("")
        self.pcap_button = make_tool_button("Show PCAP", "Show the packet capture in Explorer", self._show_pcap)
        top = QWidget()
        tl = QHBoxLayout(top)
        tl.setContentsMargins(0, 0, 0, 0)
        tl.addWidget(self.network_summary, 1)
        tl.addWidget(self.pcap_button)
        self.network_tabs = QTabWidget()
        hidden = dict(hidden_predicate=_noise_or_whitelisted, hidden_label="Show noise / whitelisted")
        dns = self._table("dns", [
            Column("Query", "query", max_width=380),
            Column("Type", "qtype"),
            Column("Answers", "answers", max_width=380),
            Column("Rcode", "rcode"),
            Column("Process", "process"),
            Column("PID", "pid", "int"),
            Column("Time", "timestamp", getter=lambda r: time_text(r.get("timestamp")), width=150),
            Column("Sources", getter=_sources),
        ], **hidden)
        http = self._table("http", [
            Column("Method", "method"),
            Column("Host", "host", max_width=300),
            Column("URL", getter=lambda r: r.get("url") or f"{r.get('host') or ''}{r.get('uri') or ''}",
                   max_width=520),
            Column("Status", "response_status", "int"),
            Column("Content type", "response_content_type"),
            Column("User agent", "user_agent", max_width=320),
            Column("Dst IP", "dst_ip"),
            Column("Port", "dst_port", "int"),
            Column("Process", "process"),
            Column("Time", "timestamp", getter=lambda r: time_text(r.get("timestamp")), width=150),
        ], search_extra=lambda r: f"{r.get('headers') or ''} {r.get('body_preview') or ''}", **hidden)
        tls = self._table("tls", [
            Column("SNI", "sni", max_width=320),
            Column("Dst IP", "dst_ip"),
            Column("Port", "dst_port", "int"),
            Column("Version", "tls_version"),
            Column("JA3", "ja3", max_width=260),
            Column("JA3S", "ja3s", max_width=260),
            Column("Cert subject", "cert_subject", max_width=320),
            Column("Cert issuer", "cert_issuer", max_width=320),
            Column("Process", "process"),
            Column("Time", "timestamp", getter=lambda r: time_text(r.get("timestamp")), width=150),
        ], **hidden)
        conns = self._table("connections", [
            Column("Proto", "protocol"),
            Column("Dst IP", "dst_ip"),
            Column("Dst port", "dst_port", "int"),
            Column("Domain", "domain", max_width=300),
            Column("App proto", "app_protocol"),
            Column("State", "state"),
            Column("Packets", "packets", "int"),
            Column("Bytes out", "bytes_out", "size"),
            Column("Bytes in", "bytes_in", "size"),
            Column("Process", "process"),
            Column("PID", "pid", "int"),
            Column("First seen", "first_seen", getter=lambda r: time_text(r.get("first_seen")), width=150),
            Column("Last seen", "last_seen", getter=lambda r: time_text(r.get("last_seen")), width=150),
            Column("Source", getter=lambda r: f"{r.get('src_ip')}:{r.get('src_port') or ''}" if r.get("src_ip")
                   else ""),
        ], search_extra=lambda r: str(r.get("payload_preview") or ""), **hidden)
        for title, widget in (("DNS", dns), ("HTTP", http), ("TLS", tls), ("Connections", conns)):
            self.network_tabs.addTab(_page(widget, margins=4), title)
        return _page(top, self.network_tabs)

    def _build_iocs(self) -> QWidget:
        table = self._table("iocs", [
            Column("Type", "type"),
            Column("Value", getter=self._ioc_value, max_width=560),
            Column("Confidence", "confidence"),
            Column("Sources", "sources"),
            Column("Context", "context", max_width=420),
            Column("Whitelisted", "whitelisted", "bool"),
        ], hidden_predicate=_whitelisted, hidden_label="Show whitelisted",
            search_extra=lambda r: str(r.get("value") or ""))
        self.ioc_type_combo = QComboBox()
        self.ioc_type_combo.setToolTip("Show only one IOC type")
        self.ioc_type_combo.addItem("All types", "")
        self.ioc_defang_check = QCheckBox("Defang")
        self.ioc_defang_check.setToolTip("Display and copy URLs, domains, IPs and e-mails defanged (hxxp, [.])")
        copy_sel = make_tool_button("Copy selected", "Copy the selected IOC values (one per line)",
                                    self.copy_selected_iocs)
        copy_all = make_tool_button("Copy all", "Copy all visible IOC values (one per line)", self.copy_visible_iocs)
        table.add_control(self.ioc_type_combo)
        table.add_control(self.ioc_defang_check)
        table.add_control(copy_sel)
        table.add_control(copy_all)
        self.ioc_type_combo.currentIndexChanged.connect(self._ioc_type_changed)
        self.ioc_defang_check.toggled.connect(self._ioc_defang_changed)
        return _page(table)

    def _build_rules(self) -> QWidget:
        self.rules_tabs = QTabWidget()
        self.rule_panels = {
            "YARA": RulesPanel("YARA", ".yar", "\n\n"),
            "Sigma": RulesPanel("Sigma", ".yml", "\n---\n"),
            "Snort": RulesPanel("Snort", ".rules", "\n"),
            "Other": RulesPanel("Other", ".txt", "\n\n"),
        }
        for title, panel in self.rule_panels.items():
            self.rules_tabs.addTab(_page(panel, margins=4), title)
        return _page(self.rules_tabs)

    def _build_static(self) -> QWidget:
        self.json_static = JsonTreeView(root_name="static")
        return _page(self.json_static)

    def _build_dynamic(self) -> QWidget:
        self.json_dynamic = JsonTreeView(root_name="dynamic")
        return _page(self.json_dynamic)

    def _build_timeline(self) -> QWidget:
        self.timeline_note = muted_label("")
        table = self._table("timeline", [
            Column("Time", "time", width=160),
            Column("Type", "type"),
            Column("Event", "description", max_width=640),
            Column("Process", "process"),
            Column("PID", "pid", "int"),
            Column("Source", "source"),
            Column("Details", "details", max_width=420),
        ], hidden_predicate=_noise, hidden_label="Show noise")
        return _page(self.timeline_note, table)

    def _build_artifacts(self) -> QWidget:
        table = self._table("artifacts", [
            Column("Kind", "kind"),
            Column("Path", getter=self._artifact_display_path, max_width=560),
            Column("Description", "description", max_width=360),
            Column("Size", "size", "size"),
            Column("SHA256", "sha256", max_width=200),
            Column("Exists", getter=lambda r: self._resolve_path(str(r.get("path") or "")).exists(), kind="bool",
                   color=lambda v, r: None if v else "muted"),
        ])
        open_button = make_tool_button("Open", "Open viewer files (reports, logs, PCAP...). Samples, dropped files "
                                       "and dumps are only shown in Explorer, never executed.",
                                       self.open_selected_artifact)
        reveal_button = make_tool_button("Show in folder", "Show the selected artefact in Explorer",
                                         self.reveal_selected_artifact)
        table.add_control(open_button)
        table.add_control(reveal_button)
        table.row_activated.connect(self._open_artifact_record)
        return _page(table)

    def _build_plugins(self) -> QWidget:
        table = self._table("plugins", [
            Column("Plugin", "name"),
            Column("Category", "category"),
            Column("Status", "status", "status"),
            Column("Duration (s)", "duration", "float"),
            Column("Message", "message", max_width=700),
        ])
        return _page(table)

    def _build_errors(self) -> QWidget:
        errors = self._table("errors", [
            Column("Plugin", "plugin"),
            Column("Message", "message", max_width=800),
        ], search_extra=lambda r: str(r.get("details") or ""))
        self.error_details = _readonly_text(mono=True, wrap=False)
        self.error_details.setPlaceholderText("Select an error to see its details / traceback.")
        errors.row_selected.connect(lambda r: self.error_details.setPlainText(
            str((r or {}).get("details") or (r or {}).get("message") or "")))
        warnings = self._table("warnings", [Column("Warning", "message", max_width=1200)])
        top = QWidget()
        tl = QVBoxLayout(top)
        tl.setContentsMargins(0, 0, 0, 0)
        tl.addWidget(QLabel("Errors"))
        tl.addWidget(_splitter(Qt.Orientation.Vertical, errors, self.error_details, sizes=[220, 140]), 1)
        bottom = QWidget()
        bl = QVBoxLayout(bottom)
        bl.setContentsMargins(0, 0, 0, 0)
        bl.addWidget(QLabel("Warnings"))
        bl.addWidget(warnings, 1)
        return _page(_splitter(Qt.Orientation.Vertical, top, bottom, sizes=[380, 200]))

    # ================================================================ public API
    def tab_names(self) -> list[str]:
        return list(TAB_NAMES)

    def tab_index(self, name: str) -> int:
        try:
            return TAB_NAMES.index(next(n for n in TAB_NAMES if n.lower() == str(name).lower()))
        except StopIteration:
            return -1

    def select_tab(self, name: str) -> bool:
        index = self.tab_index(name)
        if index >= 0:
            self.tabs.setCurrentIndex(index)
            return True
        return False

    def tab_widget(self, name: str) -> Optional[QWidget]:
        index = self.tab_index(name)
        return self.tabs.widget(index) if index >= 0 else None

    def has_report(self) -> bool:
        return bool(self.data)

    def clear(self) -> None:
        self.load_dict({}, source_path="", output_dir="")

    def reload(self) -> None:
        if self.source_path:
            self.load_file(self.source_path)

    @staticmethod
    def read_report(path: str | Path) -> tuple[dict, str]:
        """Parse a report.json (file or run folder). Returns (data, resolved path). Raises OSError/ValueError."""
        p = Path(path)
        if p.is_dir():
            p = p / "report.json"
        with open(p, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        if not isinstance(data, dict):
            raise ValueError("report.json does not contain a JSON object")
        return data, str(p)

    def load_file(self, path: str | Path) -> bool:
        try:
            data, resolved = self.read_report(path)
        except (OSError, ValueError) as exc:
            log.error("Cannot load report %s: %s", path, exc)
            self.clear()
            self.title_label.setText("Cannot load report")
            self.subtitle_label.setText(f"{path}: {exc}")
            return False
        self.load_dict(data, source_path=resolved, output_dir=str(Path(resolved).parent))
        return True

    def load_report(self, report: Any, output_dir: str = "") -> None:
        """Load an in-memory :class:`AnalysisReport` (or anything with ``to_dict``)."""
        try:
            data = report.to_dict() if hasattr(report, "to_dict") else dict(report or {})
        except Exception:
            log.exception("Cannot convert the report to a dict")
            data = {}
        self.load_dict(data, source_path="", output_dir=output_dir)

    def load_dict(self, data: Any, source_path: str = "", output_dir: str = "") -> None:
        self.data = data if isinstance(data, dict) else {}
        self.source_path = str(source_path or "")
        self.output_dir = str(output_dir or (Path(source_path).parent if source_path else ""))
        loaders = (("header", self._load_header), ("Overview", self._load_overview),
                   ("Sample files", self._load_sample_files),
                   ("Findings", self._load_findings), ("Processes", self._load_processes),
                   ("Commands", self._load_commands), ("Registry", self._load_registry),
                   ("Files", self._load_files), ("Network", self._load_network), ("IOCs", self._load_iocs),
                   ("Rules", self._load_rules), ("Static", self._load_static), ("Dynamic", self._load_dynamic),
                   ("Timeline", self._load_timeline), ("Artifacts", self._load_artifacts),
                   ("Plugins", self._load_plugins), ("Errors", self._load_errors))
        for name, loader in loaders:
            try:
                loader(self.data)
            except Exception:
                log.exception("Report view: failed to populate %s", name)
        self._update_tab_titles()
        if self.data:
            self.report_loaded.emit(self.data)

    # ================================================================ loaders
    def _load_header(self, data: dict) -> None:
        sample = _as_dict(data.get("sample"))
        if not data:
            self.badge.set_verdict(None)
            self.title_label.setText("No report loaded")
            self.subtitle_label.setText("Run an analysis or open a report.json (File \u2192 Open report.json\u2026)")
        else:
            self.badge.set_verdict(str(data.get("verdict") or "unknown"), data.get("score"))
            bundle = _as_dict(data.get("bundle"))
            title = str(sample.get("name") or Path(self.source_path).parent.name or "Report")
            bits = []
            if bundle:
                count = _bundle_file_count(bundle)
                title = f"{bundle.get('name') or title} ({count} file{'' if count == 1 else 's'})"
                bits.append(f"entry {bundle.get('entry') or sample.get('name') or '?'}")
            self.title_label.setText(title)
            if sample.get("sha256"):
                bits.append(f"SHA256 {sample['sha256']}")
            if sample.get("file_type"):
                bits.append(str(sample["file_type"]))
            if sample.get("size") not in (None, ""):
                bits.append(human_size(sample.get("size")))
            started = _as_dict(data.get("meta")).get("started")
            if started:
                bits.append(f"analysed {started}")
            self.subtitle_label.setText("  \u00b7  ".join(bits))
            self.subtitle_label.setToolTip("\n".join(x for x in ("\n".join(bits), self.source_path) if x))
        self.title_label.setToolTip(self.title_label.text())
        self._html_path = self._find_html() if data else None
        self.html_button.setEnabled(self._html_path is not None)
        self.folder_button.setEnabled(bool(self.output_dir) and Path(self.output_dir).is_dir())
        self.reload_button.setEnabled(bool(self.source_path))

    def _load_overview(self, data: dict) -> None:
        if not data:
            self.overview.set_sections([])
            self.counts_view.set_sections([])
            self.top_findings.set_records([])
            return
        sample = _as_dict(data.get("sample"))
        meta = _as_dict(data.get("meta"))
        static = _as_dict(data.get("static"))
        dynamic = _as_dict(data.get("dynamic"))
        findings = _as_list(data.get("findings"))
        verdict = str(data.get("verdict") or "unknown")
        sev_counts: dict[str, int] = defaultdict(int)
        for f in findings:
            sev_counts[theme.severity_key(f.get("severity")).replace("severity_", "")] += 1
        sev_text = ", ".join(f"{sev_counts[k]} {k}" for k in ("critical", "high", "medium", "low", "info")
                             if sev_counts.get(k))
        sections = [("Verdict", [
            ("Verdict", verdict.upper(), theme.verdict_key(verdict)),
            ("Score", to_text(data.get("score"))),
            ("Findings", f"{len(findings)}" + (f"  ({sev_text})" if sev_text else "")),
            ("Rules generated", to_text(len(data.get("rules") or []))),
        ])]
        rows = [(label, sample.get(key)) for label, key in (
            ("Name", "name"), ("Path", "path"), ("Size", "size"), ("File type", "file_type"),
            ("Category", "category"), ("Extension", "extension"), ("MIME", "mime"), ("Staged path", "staged_path"))
            if sample.get(key) not in (None, "")]
        rows = [(k, human_size(v) + f" ({v} bytes)" if k == "Size" else to_text(v)) for k, v in rows]
        bundle = _as_dict(data.get("bundle"))
        if bundle:
            count = _bundle_file_count(bundle)
            text = (f"{bundle.get('name') or '?'}: {count} file{'' if count == 1 else 's'}, "
                    f"entry {bundle.get('entry') or sample.get('name') or '?'}")
            rows.insert(0, ("Multi-file sample", text + " (see the Sample files tab)", "accent"))
        sections.append(("Sample", rows))
        hashes: dict[str, Any] = {}
        for key in ("md5", "sha1", "sha256"):
            if sample.get(key):
                hashes[key] = sample[key]
        for key, value in _as_dict(static.get("hashes")).items():
            if value not in (None, "", [], {}) and key not in hashes and not isinstance(value, (dict, list)):
                hashes[key] = value
        sections.append(("Hashes", [(k.upper() if len(k) <= 6 else k, str(v)) for k, v in hashes.items()]))
        options = _as_dict(meta.get("options"))
        analysis = [(label, meta.get(key)) for label, key in (
            ("Analysis ID", "analysis_id"), ("Tool", "tool"), ("Tool version", "tool_version"),
            ("Started", "started"), ("Finished", "finished"), ("Duration (s)", "duration_seconds"),
            ("Re-processed", "reprocessed")) if meta.get(key) not in (None, "")]
        if data.get("report_version"):
            analysis.append(("Report version", data.get("report_version")))
        if options:
            analysis.append(("Static / dynamic", f"{to_text(options.get('static'))} / "
                                                 f"{to_text(options.get('dynamic'))}"))
            for label, key in (("Timeout (s)", "timeout"), ("Execution method", "execution_method"),
                               ("Arguments", "arguments"), ("Rule types", "rule_types")):
                if options.get(key) not in (None, "", []):
                    analysis.append((label, options.get(key)))
        sections.append(("Analysis", [(k, to_text(v)) for k, v in analysis]))
        host = _as_dict(meta.get("host"))
        if host:
            if host.get("is_windows_sandbox"):
                vm = "Windows Sandbox (disposable VM)"
            elif host.get("is_vm"):
                vm = "virtual machine" + (f" ({host.get('vm_type')})" if host.get("vm_type") else "")
            else:
                vm = "PHYSICAL HOST"
            host_rows = [
                ("Host name", to_text(host.get("hostname"))),
                ("OS", f"{host.get('os_name') or ''} {host.get('os_version') or ''}".strip()),
                ("Isolation", vm, None if host.get("is_vm") else "warning"),
                ("Administrator", to_text(host.get("is_admin"))),
                ("Sysmon", "running" if host.get("sysmon_running") else
                 ("installed" if host.get("sysmon_installed") else "not installed")),
            ]
            started_from = analysis_host_text(meta)
            if started_from:
                host_rows.append(("Analysis computer", f"{started_from} - static analysis, rules and reports"))
            sections.append(("Host", host_rows))
        vm_info = vm_rows(dynamic.get("vm"))
        if vm_info:
            sections.append(("Disposable VM", [(k, v, "warning" if vm_needs_attention(k, v) else None)
                                               for k, v in vm_info]))
        execution = _as_dict(dynamic.get("execution"))
        if execution:
            ex_rows = [(k.replace("_", " ").capitalize(), to_text(v)) for k, v in execution.items()
                       if v not in (None, "", [], {}, 0) and not k.endswith("_iso")
                       and k not in ("monitor_start", "baseline_end", "launch_time", "end_time", "monitor_end")]
            sections.append(("Execution", ex_rows[:30]))
        self.overview.set_sections(sections)

        net = _as_dict(data.get("network"))
        counts = [
            ("Processes", len(_as_list(data.get("processes")))),
            ("Commands", len(_as_list(data.get("commands")))),
            ("Registry changes", self._count_visible(data.get("registry"), _noise)),
            ("File operations", self._count_visible(data.get("files"), _noise)),
            ("DNS queries", self._count_visible(net.get("dns"), _noise_or_whitelisted)),
            ("HTTP requests", self._count_visible(net.get("http"), _noise_or_whitelisted)),
            ("TLS sessions", self._count_visible(net.get("tls"), _noise_or_whitelisted)),
            ("Connections", self._count_visible(net.get("connections"), _noise_or_whitelisted)),
            ("IOCs", self._count_visible(data.get("iocs"), _whitelisted)),
            ("Artifacts", len(_as_list(data.get("artifacts")))),
            ("Errors", len(_as_list(data.get("errors")))),
            ("Warnings", len(data.get("warnings") or []) if isinstance(data.get("warnings"), list) else 0),
        ]
        self.counts_view.set_sections([("", [(k, v if isinstance(v, str) else str(v),
                                              "error" if k == "Errors" and v else None) for k, v in counts])])
        top = sorted(findings, key=lambda f: -(f.get("severity") if isinstance(f.get("severity"), (int, float))
                                               else 0))[:15]
        self.top_findings.set_records(top)

    @staticmethod
    def _count_visible(records: Any, hidden: Callable[[dict], bool]) -> str:
        items = _as_list(records)
        noise = sum(1 for r in items if hidden(r))
        return f"{len(items) - noise}" + (f"  (+{noise} noise/whitelisted)" if noise else "")

    # ---------------------------------------------------------------- sample files
    def _load_sample_files(self, data: dict) -> None:
        bundle = _as_dict(data.get("bundle"))
        sample = _as_dict(data.get("sample"))
        static_bundle = _as_dict(_as_dict(data.get("static")).get("bundle"))
        self._bundle = bundle
        self._bundle_members = _as_dict(static_bundle.get("members"))
        records: list[dict] = []
        sections: list = []
        if bundle:
            records = [dict(f) for f in _as_list(bundle.get("files"))]
            for skipped in _as_list(bundle.get("skipped")):
                reason = str(skipped.get("reason") or "skipped")
                records.append({"path": str(skipped.get("path") or ""), "skipped": True, "reason": reason,
                                "note": f"not included: {reason}"})
            sections = self._bundle_sections(bundle, static_bundle, sample)
            count = _bundle_file_count(bundle)
            note = (f"Multi-file sample: {count} file{'' if count == 1 else 's'} were analysed together - the entry "
                    f"file ({ENTRY_MARK}) was started with every other file next to it.")
        elif sample:
            name = str(sample.get("name") or Path(str(sample.get("path") or "")).name or "sample")
            rec = {key: sample.get(key) for key in ("size", "md5", "sha1", "sha256", "file_type", "category",
                                                    "extension")}
            rec.update({"path": name, "is_entry": True, "analysed": True, "note": ""})
            records = [rec]
            sections = [("Sample", [("Kind", "single file"), ("Path", to_text(sample.get("path")))])]
            note = ("Single-file sample. To analyse files that depend on each other (an EXE with its DLLs, a script "
                    "with its payload) as one sample, add their folder or select them in the queue and choose "
                    "'Analyse \u2026 together as one sample'.")
        else:
            note = ""
        self.sample_files_note.setText(note)
        self.sample_files_note.setVisible(bool(note))
        self.bundle_summary.set_sections(sections)
        table = self.tables["sample_files"]
        table.set_records(records)
        self.sample_file_details.setPlainText("")
        entry_row = next((i for i, r in enumerate(table.visible_records()) if r.get("is_entry")), -1)
        if entry_row >= 0 and len(records) > 1:
            table.select_row(entry_row)

    @staticmethod
    def _bundle_sections(bundle: dict, static_bundle: dict, sample: dict) -> list:
        count = _bundle_file_count(bundle)
        source = str(bundle.get("source") or "folder")
        skipped = _as_list(bundle.get("skipped"))
        archive = _as_dict(bundle.get("archive"))
        rows: list[tuple] = [
            ("Name", to_text(bundle.get("name"))),
            ("Given as", BUNDLE_SOURCES.get(source, source)),
        ]
        if bundle.get("root"):
            rows.append(("Unpacked to" if source == "archive" else "Folder", to_text(bundle.get("root"))))
        rows.append(("Files", f"{count}" + (f"  (+{len(skipped)} not included)" if skipped else ""),
                     "warning" if skipped else None))
        if bundle.get("total_size") not in (None, ""):
            rows.append(("Total size", f"{human_size(bundle.get('total_size'))} ({bundle.get('total_size')} bytes)"))
        if bundle.get("sha256"):
            rows.append(("Combined SHA256", str(bundle.get("sha256"))))
        entry = str(bundle.get("entry") or sample.get("name") or "")
        confident = bundle.get("entry_confident", True) is not False
        rows.append(("Entry file", f"{ENTRY_MARK} {entry}" + ("" if confident else
                                                             "  (uncertain - check that this is the file to start)"),
                     "accent" if confident else "warning"))
        if bundle.get("entry_reason"):
            rows.append(("Why this file", to_text(bundle.get("entry_reason"))))
        sections: list = [("Multi-file sample", rows)]
        if archive:
            arch_rows = [(label, to_text(archive.get(key))) for label, key in (
                ("Archive", "name"), ("Path", "path"), ("MD5", "md5"), ("SHA1", "sha1"), ("SHA256", "sha256"))
                if archive.get(key) not in (None, "")]
            if archive.get("size") not in (None, ""):
                arch_rows.insert(2, ("Size", f"{human_size(archive.get('size'))} ({archive.get('size')} bytes)"))
            arch_rows.append(("Password", to_text(archive.get("password_used")) or "none (not encrypted)"))
            if archive.get("files") not in (None, ""):
                arch_rows.append(("Files unpacked", to_text(archive.get("files"))))
            sections.append(("ZIP archive", arch_rows))
        if static_bundle:
            plugins = static_bundle.get("plugins")
            sections.append(("Static analysis of the other files", [
                ("Files analysed", f"{to_text(static_bundle.get('analysed'))} of {to_text(static_bundle.get('files'))}"
                                   " (including the entry file)"),
                ("Plugins", to_text(plugins) if plugins else "every static plugin"),
                ("Signatures", to_text(bool(static_bundle.get("signatures")))),
            ]))
        if skipped:
            sections.append(("Not included", [(to_text(s.get("path")), to_text(s.get("reason")), "warning")
                                              for s in skipped[:200]]))
        return sections

    def _member(self, rel: Any) -> dict:
        """Summary of the own static pass of one file of a multi-file sample ({} when it had none)."""
        key = str(rel or "")
        members = self._bundle_members
        if key in members:
            return _as_dict(members.get(key))
        low = key.lower()
        return next((_as_dict(v) for k, v in members.items() if str(k).lower() == low), {})

    def _sample_file_findings(self, rec: dict) -> Optional[int]:
        if rec.get("skipped") or rec.get("is_entry"):
            return None
        member = self._member(rec.get("path"))
        return len(_member_findings(member)) if member else None

    def _show_sample_file(self, rec: Optional[dict]) -> None:
        self.sample_file_details.setPlainText(self.sample_file_text(rec) if rec else "")

    def sample_file_text(self, rec: dict) -> str:
        """Details of one row of the Sample files tab (hashes, type and the file's own static pass)."""
        lines = [str(rec.get("path") or "")]
        if rec.get("skipped"):
            lines.append(f"Not included in the analysis: {rec.get('reason') or 'skipped'}")
            return "\n".join(lines)
        for label, key in (("Type", "file_type"), ("Category", "category"), ("Size", "size"), ("MD5", "md5"),
                           ("SHA1", "sha1"), ("SHA256", "sha256")):
            value = rec.get(key)
            if value in (None, ""):
                continue
            if key == "size":
                value = f"{human_size(value)} ({value} bytes)"
            lines.append(f"{label + ':':<10}{value}")
        if rec.get("hidden"):
            lines.append(f"{'Hidden:':<10}yes - the hidden attribute was set on the original file")
        if rec.get("note"):
            lines.append(f"{'Note:':<10}{rec.get('note')}")
        if rec.get("is_entry"):
            lines += ["", f"{ENTRY_MARK} Entry file: this file was started. Its analysis is the main report (see the "
                          "other tabs)."]
            if self._bundle.get("entry_reason"):
                lines.append(f"Why this file: {self._bundle.get('entry_reason')}")
            return "\n".join(lines)
        member = self._member(rec.get("path"))
        if not member:
            lines += ["", "No static analysis of its own (see the setting Multi-file samples \u2192 Files analysed "
                          "individually)." if self._bundle else ""]
            return "\n".join(lines).rstrip()
        lines += ["", "Own static analysis:"]
        findings = _member_findings(member)
        if findings:
            lines.append(f"  Findings ({len(findings)}):")
            for f in sorted(findings, key=lambda x: -(x.get("severity") if isinstance(x.get("severity"),
                                                                                      (int, float)) else 0)):
                lines.append(f"    [{to_text(f.get('severity'), 'severity')}] {f.get('name') or f.get('id') or ''}"
                             + (f"  ({f.get('id')})" if f.get("id") else ""))
        else:
            lines.append("  Findings: none")
        lines.append(f"  IOCs: {to_text(member.get('iocs', 0))}   Commands: {to_text(member.get('commands', 0))}   "
                     f"Errors: {to_text(member.get('errors', 0))}")
        plugins = _as_dict(member.get("plugins"))
        if plugins:
            lines.append("  Plugins: " + ", ".join(f"{name} {status}" for name, status in plugins.items()))
        signatures = _as_dict(member.get("signatures"))
        if signatures:
            counts = Counter(str(status) for status in signatures.values())
            text = (f"  Signatures: {len(signatures)} checked ("
                    + ", ".join(f"{n} {status}" for status, n in counts.most_common()) + ")")
            failed = sorted(str(name) for name, status in signatures.items() if status == "error")
            if failed:
                text += " \u2013 failed: " + ", ".join(failed)
            lines.append(text)
        pe = _as_dict(member.get("pe"))
        if pe:
            lines += ["", "PE:"]
            kind = "DLL" if pe.get("is_dll") else "executable"
            lines.append(f"  {kind}" + (f", internal name {pe.get('dll_name')}" if pe.get("dll_name") else ""))
            imports = [str(i) for i in _as_seq(pe.get("imports"))]
            if imports:
                lines.append(f"  Imports ({len(imports)}): " + ", ".join(imports[:40])
                             + (" \u2026" if len(imports) > 40 else ""))
            if pe.get("exports"):
                text = f"  Exports: {pe.get('exports')}"
                if pe.get("forwarded_exports"):
                    targets = ", ".join(str(t) for t in _as_seq(pe.get("forward_targets")))
                    text += f" ({pe.get('forwarded_exports')} forwarded" + (f" to {targets}" if targets else "") + ")"
                lines.append(text)
            signers = ", ".join(str(s) for s in _as_seq(pe.get("signers")))
            lines.append("  Signed" + (f" by {signers}" if signers else "") if pe.get("signed") else "  Not signed")
        return "\n".join(lines)

    def _load_findings(self, data: dict) -> None:
        self.tables["findings"].set_records(_as_list(data.get("findings")))
        self.finding_details.setPlainText("")

    def _show_finding(self, rec: Optional[dict]) -> None:
        if not rec:
            self.finding_details.setPlainText("")
            return
        sev = rec.get("severity")
        lines = [f"[{to_text(sev, 'severity').upper()}] {rec.get('name') or rec.get('id') or ''}"]
        meta = []
        for label, key in (("ID", "id"), ("Category", "category"), ("Source", "source"), ("MITRE", "mitre")):
            if rec.get(key):
                meta.append(f"{label}: {to_text(rec.get(key))}")
        if meta:
            lines.append("  |  ".join(meta))
        if rec.get("description"):
            lines += ["", str(rec["description"])]
        evidence = _evidence_text(rec.get("evidence"))
        if evidence:
            lines += ["", "Evidence:", evidence]
        self.finding_details.setPlainText("\n".join(lines))

    def _load_processes(self, data: dict) -> None:
        tracker = _as_dict(_as_dict(data.get("dynamic")).get("process_tracker"))
        others_raw = tracker.get("other_processes_started") or []
        others = [o if isinstance(o, dict) else {"name": str(o)} for o in others_raw] \
            if isinstance(others_raw, list) else []
        self.process_tree.set_processes(_as_list(data.get("processes")), others)

    def _load_commands(self, data: dict) -> None:
        self.tables["commands"].set_records(_as_list(data.get("commands")))
        self.command_details.setPlainText("")

    def _show_command(self, rec: Optional[dict]) -> None:
        if not rec:
            self.command_details.setPlainText("")
            return
        lines = [str(rec.get("command") or "")]
        if rec.get("decoded"):
            lines += ["", "Decoded:", str(rec["decoded"])]
        extra = {k: v for k, v in rec.items() if k not in ("command", "decoded") and v not in (None, "", [], {})}
        if extra:
            lines += ["", _pretty(extra)]
        self.command_details.setPlainText("\n".join(lines))

    def _load_registry(self, data: dict) -> None:
        self.tables["registry"].set_records(_as_list(data.get("registry")))

    def _load_files(self, data: dict) -> None:
        self.tables["files"].set_records(_as_list(data.get("files")))

    def _load_network(self, data: dict) -> None:
        net = _as_dict(data.get("network"))
        for key in ("dns", "http", "tls", "connections"):
            self.tables[key].set_records(_as_list(net.get(key)))
        counts = {key: len(_as_list(net.get(key))) for key in ("dns", "http", "tls", "connections")}
        for i, (title, key) in enumerate((("DNS", "dns"), ("HTTP", "http"), ("TLS", "tls"),
                                          ("Connections", "connections"))):
            self.network_tabs.setTabText(i, f"{title} ({counts[key]})")
        pcap = str(net.get("pcap_path") or "")
        backend = str(net.get("capture_backend") or _as_dict(_as_dict(data.get("dynamic")).get("network"))
                      .get("backend") or "")
        bits = []
        if backend:
            bits.append(f"Capture backend: {backend}")
        if pcap:
            bits.append(f"PCAP: {pcap}")
        if not data:
            bits = []
        elif not any(counts.values()):
            bits.append("No network activity recorded" + ("" if backend else " (no capture backend ran)"))
        self.network_summary.setText("   \u00b7   ".join(bits))
        self._pcap_path = self._resolve_path(pcap) if pcap else None
        self.pcap_button.setEnabled(bool(self._pcap_path and self._pcap_path.exists()))

    def _show_pcap(self) -> None:
        if self._pcap_path is not None:
            reveal_in_explorer(self._pcap_path)

    def _load_iocs(self, data: dict) -> None:
        iocs = _as_list(data.get("iocs"))
        types = sorted({str(i.get("type") or "") for i in iocs if i.get("type")})
        current = self.ioc_type_combo.currentData()
        self.ioc_type_combo.blockSignals(True)
        self.ioc_type_combo.clear()
        self.ioc_type_combo.addItem("All types", "")
        for t in types:
            count = sum(1 for i in iocs if str(i.get("type") or "") == t)
            self.ioc_type_combo.addItem(f"{t} ({count})", t)
        idx = self.ioc_type_combo.findData(current) if current else 0
        self.ioc_type_combo.setCurrentIndex(max(0, idx))
        self.ioc_type_combo.blockSignals(False)
        self.tables["iocs"].set_records(iocs)
        self._ioc_type_changed()

    def _ioc_value(self, rec: dict) -> str:
        value = str(rec.get("value") or "")
        return defang_ioc(str(rec.get("type") or ""), value) if self._ioc_defang else value

    def _ioc_type_changed(self, *_args) -> None:
        wanted = self.ioc_type_combo.currentData() or ""
        self.tables["iocs"].set_predicate((lambda r: str(r.get("type") or "") == wanted) if wanted else None)

    def _ioc_defang_changed(self, checked: bool) -> None:
        self._ioc_defang = bool(checked)
        table = self.tables["iocs"]
        table.model.refresh_colors()  # drops cached texts -> values re-rendered
        table.refilter()

    def ioc_values(self, records: list[dict]) -> list[str]:
        return [self._ioc_value(r) for r in records if r.get("value") not in (None, "")]

    def copy_selected_iocs(self) -> None:
        values = self.ioc_values(self.tables["iocs"].selected_records())
        if values:
            copy_to_clipboard("\n".join(values))

    def copy_visible_iocs(self) -> None:
        values = self.ioc_values(self.tables["iocs"].visible_records())
        if values:
            copy_to_clipboard("\n".join(values))

    def _load_rules(self, data: dict) -> None:
        groups: dict[str, list[dict]] = {"YARA": [], "Sigma": [], "Snort": [], "Other": []}
        for rule in _as_list(data.get("rules")):
            rtype = str(rule.get("rule_type") or "").lower()
            if rtype.startswith("yara"):
                groups["YARA"].append(rule)
            elif rtype.startswith("sigma"):
                groups["Sigma"].append(rule)
            elif rtype.startswith("snort") or rtype.startswith("suricata"):
                groups["Snort"].append(rule)
            else:
                groups["Other"].append(rule)
        sample_name = str(_as_dict(data.get("sample")).get("name") or "sample")
        for i, (family, panel) in enumerate(self.rule_panels.items()):
            panel.set_rules(groups[family], sample_name)
            self.rules_tabs.setTabText(i, f"{family} ({len(groups[family])})")
        self.rules_tabs.setTabVisible(3, bool(groups["Other"]))
        for i, family in enumerate(("YARA", "Sigma", "Snort")):
            if groups[family]:
                self.rules_tabs.setCurrentIndex(i)
                break

    def _load_static(self, data: dict) -> None:
        self.json_static.set_data(_as_dict(data.get("static")) or data.get("static"), "static")

    def _load_dynamic(self, data: dict) -> None:
        self.json_dynamic.set_data(_as_dict(data.get("dynamic")) or data.get("dynamic"), "dynamic")

    def _load_timeline(self, data: dict) -> None:
        events, synthetic = build_timeline(data)
        self.tables["timeline"].set_records(events)
        if not data:
            self.timeline_note.setText("")
        elif synthetic:
            note = "Timeline reconstructed from the observations (the report has no timeline section)."
            if len(events) >= TIMELINE_CAP:
                note += f" Limited to {TIMELINE_CAP} events."
            self.timeline_note.setText(note)
        else:
            self.timeline_note.setText("")
        self.timeline_note.setVisible(bool(self.timeline_note.text()))

    def _load_artifacts(self, data: dict) -> None:
        self.tables["artifacts"].set_records(_as_list(data.get("artifacts")))

    def _load_plugins(self, data: dict) -> None:
        raw = data.get("plugin_status")
        records = []
        if isinstance(raw, dict):
            for name, status in raw.items():
                if isinstance(status, dict):
                    rec = dict(status)
                    rec.setdefault("name", name)
                    records.append(rec)
                else:
                    records.append({"name": name, "status": str(status)})
        elif isinstance(raw, list):
            records = _as_list(raw)
        self.tables["plugins"].set_records(records)

    def _load_errors(self, data: dict) -> None:
        self.tables["errors"].set_records(_as_list(data.get("errors")))
        warnings = data.get("warnings") if isinstance(data.get("warnings"), list) else []
        self.tables["warnings"].set_records([w if isinstance(w, dict) else {"message": str(w)} for w in warnings])
        self.error_details.setPlainText("")

    def _update_tab_titles(self) -> None:
        data = self.data
        net = _as_dict(data.get("network"))
        bundle = _as_dict(data.get("bundle"))   # same rule as _load_sample_files: anything else is one file
        counts = {
            "Sample files": _bundle_file_count(bundle) if bundle else (1 if _as_dict(data.get("sample")) else 0),
            "Findings": len(_as_list(data.get("findings"))),
            "Processes": len(_as_list(data.get("processes"))),
            "Commands": len(_as_list(data.get("commands"))),
            "Registry": self.tables["registry"].row_count() - self.tables["registry"].hidden_count(),
            "Files": self.tables["files"].row_count() - self.tables["files"].hidden_count(),
            "Network": sum(self.tables[k].row_count() - self.tables[k].hidden_count()
                           for k in ("dns", "http", "tls", "connections")),
            "IOCs": self.tables["iocs"].row_count() - self.tables["iocs"].hidden_count(),
            "Rules": len(_as_list(data.get("rules"))),
            "Timeline": self.tables["timeline"].row_count(),
            "Artifacts": len(_as_list(data.get("artifacts"))),
            "Plugins": self.tables["plugins"].row_count(),
            "Errors": self.tables["errors"].row_count() + self.tables["warnings"].row_count(),
        }
        _ = net
        for i, name in enumerate(TAB_NAMES):
            title = TAB_TITLES.get(name, name)
            if name in counts and data:
                title = f"{title} ({counts[name]})"
            self.tabs.setTabText(i, title)
        errors = self.tables["errors"].row_count()
        self.tabs.tabBar().setTabTextColor(TAB_NAMES.index("Errors"),
                                           theme.color("error") if errors else self.palette().windowText().color())

    # ================================================================ paths / actions
    def _resolve_path(self, path: str) -> Path:
        p = Path(path) if path else Path()
        if not path:
            return p
        try:
            if p.exists():
                return p
        except OSError:
            return p
        if not self.output_dir:
            return p
        out = Path(self.output_dir)
        candidates = []
        if not p.is_absolute():
            candidates.append(out / p)
        parts = p.parts
        if out.name in parts:
            idx = len(parts) - 1 - list(reversed(parts)).index(out.name)
            if idx + 1 < len(parts):
                candidates.append(out.joinpath(*parts[idx + 1:]))
        for anchor in ("artifacts", "rules", "logs"):
            if anchor in parts:
                candidates.append(out.joinpath(*parts[parts.index(anchor):]))
        candidates.append(out / p.name)
        for cand in candidates:
            try:
                if cand.exists():
                    return cand
            except OSError:
                continue
        return p

    def _artifact_display_path(self, rec: dict) -> str:
        path = str(rec.get("path") or "")
        resolved = self._resolve_path(path)
        if self.output_dir:
            try:
                return str(resolved.relative_to(Path(self.output_dir)))
            except ValueError:
                pass
        return str(resolved) if path else ""

    def _find_html(self) -> Optional[Path]:
        for art in _as_list(self.data.get("artifacts")):
            path = str(art.get("path") or "")
            if path.lower().endswith((".html", ".htm")) and str(art.get("kind") or "report") in (
                    "report", "html_report", "html"):
                resolved = self._resolve_path(path)
                if resolved.is_file():
                    return resolved
        if self.output_dir:
            out = Path(self.output_dir)
            cand = out / "report.html"
            if cand.is_file():
                return cand
            try:
                for cand in sorted(out.glob("*.html")):
                    return cand
            except OSError:
                pass
        return None

    @property
    def html_report_path(self) -> Optional[Path]:
        return self._html_path

    def open_html_report(self) -> bool:
        if self._html_path is None:
            return False
        return open_local_path(self._html_path)

    def open_output_folder(self) -> bool:
        if self.output_dir and Path(self.output_dir).is_dir():
            return open_local_path(self.output_dir)
        return False

    def _open_artifact_record(self, rec: Optional[dict]) -> None:
        if rec:
            open_artifact(self._resolve_path(str(rec.get("path") or "")), str(rec.get("kind") or ""))

    def open_selected_artifact(self) -> None:
        for rec in self.tables["artifacts"].selected_records()[:5]:
            self._open_artifact_record(rec)

    def reveal_selected_artifact(self) -> None:
        for rec in self.tables["artifacts"].selected_records()[:5]:
            reveal_in_explorer(self._resolve_path(str(rec.get("path") or "")))


# ==========================================================================
# timeline
# ==========================================================================

_TIME_KEYS = ("timestamp", "time", "ts", "when", "start_time", "first_seen")
_TYPE_KEYS = ("type", "kind", "category", "event_type")
_DESC_KEYS = ("description", "event", "summary", "message", "title", "action", "detail")
_PROC_KEYS = ("process", "process_name", "image", "name")


def _first(rec: dict, keys: tuple) -> tuple[Optional[str], Any]:
    for key in keys:
        if rec.get(key) not in (None, "", [], {}):
            return key, rec.get(key)
    return None, None


def build_timeline(data: dict) -> tuple[list[dict], bool]:
    """Timeline rows from ``report.timeline`` or reconstructed from observations.

    Returns ``(rows, synthetic)``.
    """
    explicit = _as_list(data.get("timeline")) if isinstance(data, dict) else []
    rows: list[dict] = []
    if explicit:
        for entry in explicit[:TIMELINE_CAP * 2]:
            used = set()
            tk, tv = _first(entry, _TIME_KEYS)
            yk, yv = _first(entry, _TYPE_KEYS)
            dk, dv = _first(entry, _DESC_KEYS)
            pk, pv = _first(entry, _PROC_KEYS)
            used.update(k for k in (tk, yk, dk, pk) if k)
            used.update(("pid", "source", "sources", "noise"))
            details = {k: v for k, v in entry.items() if k not in used and v not in (None, "", [], {})}
            rows.append({"time": time_text(tv), "type": yv, "description": dv, "process": pv,
                         "pid": entry.get("pid"), "source": entry.get("source") or entry.get("sources"),
                         "details": json.dumps(details, ensure_ascii=False, default=str) if details else "",
                         "noise": bool(entry.get("noise"))})
        rows.sort(key=lambda r: (r["time"] == "", r["time"]))
        return rows[:TIMELINE_CAP], False
    if not isinstance(data, dict) or not data:
        return [], True

    def add(when: Any, kind: str, desc: str, rec: dict, noise: bool = False) -> None:
        rows.append({"time": time_text(when), "type": kind, "description": desc,
                     "process": rec.get("process") or rec.get("name") or "", "pid": rec.get("pid"),
                     "source": rec.get("source") or rec.get("sources") or "", "details": "", "noise": noise})

    for p in _as_list(data.get("processes")):
        label = f"{p.get('name') or ''} (PID {p.get('pid')})  {single_line(str(p.get('command_line') or ''), 300)}"
        noise = p.get("in_tree") is False
        if p.get("start_time"):
            add(p.get("start_time"), "process start", label, p, noise)
        if p.get("end_time"):
            add(p.get("end_time"), "process exit", f"{p.get('name') or ''} (PID {p.get('pid')})", p, noise)
    for c in _as_list(data.get("commands")):
        add(c.get("timestamp"), f"command ({c.get('kind') or 'cmd'})", single_line(str(c.get("command") or ""), 400), c)
    for r in _as_list(data.get("registry")):
        value = f"\\{r.get('value_name')}" if r.get("value_name") else ""
        data_text = f" = {single_line(to_text(r.get('data')), 120)}" if r.get("data") not in (None, "") else ""
        add(r.get("timestamp"), f"registry {r.get('action') or ''}".strip(), f"{r.get('key') or ''}{value}{data_text}",
            r, _noise(r))
    for f in _as_list(data.get("files")):
        target = f" \u2192 {f.get('new_path')}" if f.get("new_path") else ""
        add(f.get("timestamp"), f"file {f.get('action') or ''}".strip(), f"{f.get('path') or ''}{target}", f, _noise(f))
    net = _as_dict(data.get("network"))
    for d in _as_list(net.get("dns")):
        answers = to_text(d.get("answers"))
        add(d.get("timestamp"), "dns", f"{d.get('query') or ''}" + (f" \u2192 {answers}" if answers else ""), d,
            _noise_or_whitelisted(d))
    for h in _as_list(net.get("http")):
        url = h.get("url") or f"{h.get('host') or ''}{h.get('uri') or ''}"
        add(h.get("timestamp"), "http", f"{h.get('method') or ''} {url}".strip(), h, _noise_or_whitelisted(h))
    for t in _as_list(net.get("tls")):
        add(t.get("timestamp"), "tls", f"{t.get('sni') or t.get('dst_ip') or ''}:{t.get('dst_port') or ''}", t,
            _noise_or_whitelisted(t))
    for c in _as_list(net.get("connections")):
        dom = f" ({c.get('domain')})" if c.get("domain") else ""
        add(c.get("first_seen"), "connection", f"{c.get('protocol') or ''} {c.get('dst_ip') or ''}:"
                                               f"{c.get('dst_port') or ''}{dom}", c, _noise_or_whitelisted(c))
    rows.sort(key=lambda r: (r["time"] == "", r["time"]))
    return rows[:TIMELINE_CAP], True
