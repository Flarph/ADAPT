"""Offscreen tests of the report viewer's "Sample files" tab (multi-file samples).

Covered (``adapt/gui/report_view.py``):

* ``TAB_NAMES`` and the tab title "Sample files (N)": ``_bundle_file_count`` (a positive int ``file_count``,
  else the number of file entries), 1 for a single-file report, no count without a report;
* ``_load_sample_files``: one row per entry of ``bundle.files`` (report order) plus a muted row per skipped
  file, the entry marked with the star (accent colour, selected automatically), hidden files highlighted,
  the "Findings" column from ``static.bundle.members`` (case-insensitive lookup), the note above the table,
  the filter (category / MD5 are searchable);
* ``_bundle_sections``: the "Multi-file sample", "ZIP archive", "Static analysis of the other files" and
  "Not included" key/value sections (source titles, uncertain entry, password / no password);
* ``sample_file_text`` / ``_show_sample_file``: details of the entry, of a file with its own static pass
  (findings by severity, counts, plugins, signatures summary incl. failed ones, PE facts incl. forwarded
  exports and signers), of a file without one and of a skipped file;
* header title / subtitle and the overview "Multi-file sample" row; ``load_report`` and ``load_file``;
* single-file and empty reports; damaged ``bundle`` / ``static.bundle`` data does not raise.

The report data is built with the real models (``AnalysisReport.to_dict()``) and ``pe_brief`` so the shapes
are the ones report.json contains. Nothing is executed and nothing is written outside a temp folder.

Run:
    .\\.venv\\Scripts\\python.exe -m unittest tests.gui.test_gui_report_bundle -v
"""

from __future__ import annotations

import contextlib
import logging
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Optional

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _gui_support as S  # noqa: E402  - must be imported before anything from adapt

from PySide6.QtCore import Qt  # noqa: E402

APP = S.app()

from adapt.core.bundle import pe_brief  # noqa: E402
from adapt.core.models import AnalysisReport, BundleFile, Finding, Sample, SampleBundle  # noqa: E402
from adapt.gui import theme  # noqa: E402
from adapt.gui.report_view import (BUNDLE_SOURCES, ENTRY_MARK, TAB_NAMES, ReportView,  # noqa: E402
                                   _bundle_file_count)


def tearDownModule():  # noqa: N802
    # Only the per-process temp folder: these tests write nothing into the shared GUI output folder,
    # which other GUI test runs may be using at the same time.
    S.cleanup(keep_outputs=True)


ENTRY = "Setup.exe"
BUNDLE_NAME = "invoice_pack"
FOLDER = r"C:\Users\analyst\Desktop\invoice_pack"
UNPACKED = r"C:\Users\analyst\AppData\Local\Temp\adapt_unpack\invoice_pack"
ARCHIVE_PATH = r"C:\Users\analyst\Downloads\invoice_pack.zip"
SINGLE_PATH = r"C:\samples\single.exe"
ENTRY_REASON = "the only executable at the top of the folder"
SKIP_REASON = "larger than the size limit (64 MB)"
NOTE = "the hidden attribute was removed for the analysis"
FORWARD_TARGET = "C:\\Windows\\System32\\version"
COMBINED_SHA256 = "9" * 64
E_MD5 = "0123456789abcdef" * 2
E_SHA1 = "0123456789abcdef0123456789abcdef01234567"
E_SHA256 = "0123456789abcdef" * 4
STARTED = "2026-12-01T10:00:00Z"
TOTAL_SIZE = 300 + 4096 + 12 + 2048 + 1536          # 7992 bytes = 7.8 KB
#: the files in the order collect() lists them (by name) - the entry is NOT the first one
PATHS = ["data/config.dat", "lib/helper.dll", "readme.txt", ENTRY, "version.dll"]

STAR = ENTRY_MARK
NO_OWN = "No static analysis of its own (see the setting Multi-file samples \u2192 Files analysed individually)."
ENTRY_LINE = f"{STAR} Entry file: this file was started. Its analysis is the main report (see the other tabs)."
BUNDLE_NOTE = (f"Multi-file sample: 5 files were analysed together - the entry file ({STAR}) was started with every "
               f"other file next to it.")
SINGLE_NOTE = ("Single-file sample. To analyse files that depend on each other (an EXE with its DLLs, a script with "
               "its payload) as one sample, add their folder or select them in the queue and choose "
               "'Analyse \u2026 together as one sample'.")

#: own findings of version.dll in the order the member pass stored them
VERSION_FINDINGS = [{"id": "F-MED", "name": "Medium thing", "severity": 5},
                    {"id": "F-NONAME", "name": "", "severity": 3},
                    {"id": "F-CRIT", "name": "Critical thing", "severity": 9}]

ENTRY_TEXT = "\n".join([
    ENTRY,
    "Type:     PE32 executable (GUI) Intel 80386",
    "Category: pe_exe",
    "Size:     2.0 KB (2048 bytes)",
    f"MD5:      {E_MD5}",
    f"SHA1:     {E_SHA1}",
    f"SHA256:   {E_SHA256}",
    "",
    ENTRY_LINE,
    f"Why this file: {ENTRY_REASON}",
])
VERSION_TEXT = "\n".join([
    "version.dll",
    "Type:     PE32 executable (DLL) Intel 80386",
    "Category: pe_dll",
    "Size:     1.5 KB (1536 bytes)",
    f"MD5:      {'1' * 32}",
    f"SHA1:     {'2' * 40}",
    f"SHA256:   {'3' * 64}",
    "Hidden:   yes - the hidden attribute was set on the original file",
    f"Note:     {NOTE}",
    "",
    "Own static analysis:",
    "  Findings (3):",
    "    [critical (9)] Critical thing  (F-CRIT)",
    "    [medium (5)] Medium thing  (F-MED)",
    "    [low (3)] F-NONAME  (F-NONAME)",
    "  IOCs: 1   Commands: 2   Errors: 0",
    "  Plugins: hashes ok, pe ok, strings skipped",
    "  Signatures: 3 checked (2 ok, 1 error) \u2013 failed: sig_b",
    "",
    "PE:",
    "  DLL, internal name version.dll",
    "  Imports (2): kernel32.dll, user32.dll",
    f"  Exports: 17 (16 forwarded to {FORWARD_TARGET})",
    "  Not signed",
])
HELPER_TEXT = "\n".join([
    "lib/helper.dll",
    "Type:     PE32 executable (DLL)",
    "Category: pe_dll",
    "Size:     4.0 KB (4096 bytes)",
    f"MD5:      {'4' * 32}",
    f"SHA256:   {'5' * 64}",
    "",
    "Own static analysis:",
    "  Findings (1):",
    "    [low (4)] Helper finding  (F-HELPER)",
    "  IOCs: 2   Commands: 0   Errors: 3",
    "  Plugins: pe ok",
    "  Signatures: 1 checked (1 ok)",
    "",
    "PE:",
    "  DLL, internal name helper.dll",
    "  Imports (1): kernel32.dll",
    "  Exports: 2",
    "  Signed by Contoso Ltd, Contoso Code Signing",
])
CONFIG_TEXT = "\n".join([
    "data/config.dat",
    "Type:     data",
    "Category: data",
    "Size:     300 B (300 bytes)",
    f"MD5:      {'d' * 32}",
    f"SHA1:     {'e' * 40}",
    f"SHA256:   {'f' * 64}",
    "",
    "Own static analysis:",
    "  Findings: none",
    "  IOCs: 0   Commands: 1   Errors: 1",
    "  Plugins: hashes ok",
])
README_TEXT = "\n".join(["readme.txt", "Type:     ASCII text", "Category: text", "Size:     12 B (12 bytes)",
                         f"SHA256:   {'6' * 64}", "", NO_OWN])
SKIPPED_TEXT = f"big.iso\nNot included in the analysis: {SKIP_REASON}"


# --------------------------------------------------------------------------
# report builders (real models -> the dict report.json holds)
# --------------------------------------------------------------------------

def pe_static(*, is_dll: bool, dll_name: str = "", imports=(), exports: int = 0, forwarders: int = 0,
              signers=()) -> dict:
    """A ``static`` section with a ``pe`` analysis in the shape the ``pe`` plugin produces."""
    exp: list[dict[str, Any]] = [{"name": f"Export{i}", "ordinal": i + 1, "address": 0x1000 + i}
                                 for i in range(exports)]
    exp += [{"name": f"GetFileVersionInfo{i}", "ordinal": exports + i + 1, "address": 0,
             "forwarder": f"{FORWARD_TARGET}.GetFileVersionInfo{i}"} for i in range(forwarders)]
    return {"pe": {"is_dll": is_dll, "dll_name": dll_name, "imports": {dll: ["Function"] for dll in imports},
                   "exports": exp, "signature": {"present": bool(signers), "common_names": list(signers)}}}


def member(findings=(), *, iocs=0, commands=0, errors=0, plugins=None, signatures=None, static=None,
           file_type="", category="", sha256="") -> dict:
    """``static.bundle.members[rel]`` in the shape the pipeline's member pass stores (``_member_summary``)."""
    m: dict[str, Any] = {"file_type": file_type, "category": category, "sha256": sha256,
                         "findings": [dict(f) for f in findings], "iocs": iocs, "commands": commands,
                         "errors": errors, "plugins": dict(plugins or {}), "signatures": dict(signatures or {})}
    brief = pe_brief(static or {})
    if brief:
        m["pe"] = brief
    return m


def make_members() -> dict:
    return {
        "version.dll": member(VERSION_FINDINGS, iocs=1, commands=2, errors=0,
                              plugins={"hashes": "ok", "pe": "ok", "strings": "skipped"},
                              signatures={"sig_a": "ok", "sig_b": "error", "sig_c": "ok"},
                              static=pe_static(is_dll=True, dll_name="version.dll",
                                               imports=("KERNEL32.dll", "USER32.dll"), exports=1, forwarders=16),
                              file_type="PE32 executable (DLL) Intel 80386", category="pe_dll", sha256="3" * 64),
        "data/config.dat": member((), iocs=0, commands=1, errors=1, plugins={"hashes": "ok"},
                                  file_type="data", category="data", sha256="f" * 64),
        "lib/helper.dll": member([{"id": "F-HELPER", "name": "Helper finding", "severity": 4}], iocs=2,
                                 commands=0, errors=3, plugins={"pe": "ok"}, signatures={"sig_a": "ok"},
                                 static=pe_static(is_dll=True, dll_name="helper.dll", imports=("KERNEL32.dll",),
                                                  exports=2, signers=("Contoso Ltd", "Contoso Code Signing")),
                                 file_type="PE32 executable (DLL)", category="pe_dll", sha256="5" * 64),
    }


def make_files() -> list[BundleFile]:
    return [
        BundleFile(path="data/config.dat", size=300, md5="d" * 32, sha1="e" * 40, sha256="f" * 64,
                   file_type="data", category="data", extension=".dat", analysed=True),
        BundleFile(path="lib/helper.dll", size=4096, md5="4" * 32, sha256="5" * 64,
                   file_type="PE32 executable (DLL)", category="pe_dll", extension=".dll", analysed=True),
        BundleFile(path="readme.txt", size=12, sha256="6" * 64, file_type="ASCII text", category="text",
                   extension=".txt"),
        BundleFile(path=ENTRY, size=2048, md5=E_MD5, sha1=E_SHA1, sha256=E_SHA256,
                   file_type="PE32 executable (GUI) Intel 80386", category="pe_exe", extension=".exe",
                   is_entry=True, analysed=True),
        BundleFile(path="version.dll", size=1536, md5="1" * 32, sha1="2" * 40, sha256="3" * 64,
                   file_type="PE32 executable (DLL) Intel 80386", category="pe_dll", extension=".dll",
                   hidden=True, analysed=True, note=NOTE),
    ]


def archive_info(password: str = "") -> dict:
    return {"name": "invoice_pack.zip", "path": ARCHIVE_PATH, "size": 9000, "md5": "7" * 32, "sha1": "8" * 40,
            "sha256": "a" * 64, "password_used": password, "files": 5}


def make_bundle(*, archive: Optional[dict] = None, **overrides) -> SampleBundle:
    files = make_files()
    kwargs: dict[str, Any] = dict(
        name=BUNDLE_NAME, root=UNPACKED if archive else FOLDER, entry=ENTRY, entry_reason=ENTRY_REASON,
        entry_confident=True, files=files, file_count=len(files), total_size=TOTAL_SIZE, sha256=COMBINED_SHA256,
        skipped=[{"path": "big.iso", "reason": SKIP_REASON}], source="archive" if archive else "folder",
        archive=dict(archive or {}))
    kwargs.update(overrides)
    return SampleBundle(**kwargs)


def entry_sample(name: str = ENTRY, path: str = FOLDER + "\\" + ENTRY) -> Sample:
    return Sample(path=path, name=name, size=2048, md5=E_MD5, sha1=E_SHA1, sha256=E_SHA256,
                  file_type="PE32 executable (GUI) Intel 80386", category="pe_exe", extension=".exe")


def bundle_report(*, archive: Optional[dict] = None, members=None, static_bundle: bool = True,
                  **bundle_overrides) -> AnalysisReport:
    """An analysis of a multi-file sample as the pipeline stores it (``sample`` is the entry file)."""
    rep = AnalysisReport(sample=entry_sample())
    rep.verdict, rep.score = "malicious", 72
    rep.meta = {"started": STARTED}
    rep.bundle = make_bundle(archive=archive, **bundle_overrides)
    if static_bundle:
        rep.static = {"bundle": {"files": 5, "analysed": 4, "plugins": ["hashes", "pe", "strings"],
                                 "signatures": True, "members": make_members() if members is None else members}}
    rep.findings = [Finding(id="SIG-dll_sideloading", name="Possible DLL side-loading", severity=6,
                            category="defense_evasion", mitre=["T1574.002"], source="sig_dll_sideloading",
                            evidence=["version.dll: named like a Windows DLL that programs load from their own "
                                      "folder first"])]
    return rep


def bundle_data(**kwargs) -> dict:
    return bundle_report(**kwargs).to_dict()


def single_data() -> dict:
    rep = AnalysisReport(sample=entry_sample("single.exe", SINGLE_PATH))
    rep.verdict, rep.score = "suspicious", 40
    rep.meta = {"started": STARTED}
    return rep.to_dict()


# --------------------------------------------------------------------------
# widget helpers
# --------------------------------------------------------------------------

class _Records(logging.Handler):
    def __init__(self) -> None:
        super().__init__(logging.DEBUG)
        self.records: list[logging.LogRecord] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.records.append(record)


@contextlib.contextmanager
def captured_logs(name: str = "adapt.gui.report"):
    logger = logging.getLogger(name)
    handler = _Records()
    old_level = logger.level
    logger.setLevel(logging.DEBUG)
    logger.addHandler(handler)
    try:
        yield handler.records
    finally:
        logger.removeHandler(handler)
        logger.setLevel(old_level)


def kv_sections(widget) -> list[tuple[str, list[tuple[str, str]]]]:
    """(title, [(field, value), ...]) of a KeyValueView as displayed."""
    root = widget.invisibleRootItem()
    out = []
    for i in range(root.childCount()):
        sec = root.child(i)
        out.append((sec.text(0), [(sec.child(j).text(0), sec.child(j).text(1)) for j in range(sec.childCount())]))
    return out


def kv_colours(widget, title: str) -> dict[str, Optional[str]]:
    """field -> colour (``#rrggbb``) of the value of each row of the section ``title``."""
    root = widget.invisibleRootItem()
    for i in range(root.childCount()):
        sec = root.child(i)
        if sec.text(0) == title:
            out: dict[str, Optional[str]] = {}
            for j in range(sec.childCount()):
                brush = sec.child(j).data(1, Qt.ItemDataRole.ForegroundRole)
                out[sec.child(j).text(0)] = brush.color().name() if brush is not None else None
            return out
    raise AssertionError(f"no section {title!r}")


def colour(name: str) -> str:
    return theme.color(name).name()


class _ViewCase(unittest.TestCase):
    """A fresh ReportView per test (offscreen, never shown)."""

    def setUp(self):
        self.view = ReportView()
        self.view.resize(1280, 820)

    def tearDown(self):
        self.view.deleteLater()
        S.process(10)

    # ------------------------------------------------------------ loading
    def load(self, data: Any, *, quiet: bool = True) -> list[str]:
        """``load_dict`` + the warnings / errors it logged (none expected when ``quiet``)."""
        with captured_logs() as records:
            self.view.load_dict(data)
        problems = [r.getMessage() for r in records if r.levelno >= logging.WARNING]
        if quiet:
            self.assertEqual(problems, [])
        return problems

    # ------------------------------------------------------------ table
    def table(self):
        return self.view.tables["sample_files"]

    def tab_text(self) -> str:
        return self.view.tabs.tabText(TAB_NAMES.index("Sample files"))

    def paths(self) -> list:
        return [r.get("path") for r in self.table().records()]

    def column(self, title: str) -> int:
        return [c.title for c in self.table().model.columns].index(title)

    def row_of(self, path: Any) -> int:
        model = self.table().model
        for i in range(model.rowCount()):
            if model.record(i).get("path") == path:
                return i
        raise AssertionError(f"no row for {path!r}")

    def record(self, path: Any) -> dict:
        return self.table().model.record(self.row_of(path))

    def cell(self, path: Any, title: str) -> str:
        return self.table().model.text(self.row_of(path), self.column(title))

    def cell_colour(self, path: Any, title: str) -> Optional[str]:
        model = self.table().model
        brush = model.data(model.index(self.row_of(path), self.column(title)), Qt.ItemDataRole.ForegroundRole)
        return brush.color().name() if brush is not None else None

    def visible_row(self, path: Any) -> int:
        for i, rec in enumerate(self.table().visible_records()):
            if rec.get("path") == path:
                return i
        raise AssertionError(f"{path!r} is not a visible row")

    def details_of(self, path: Any) -> str:
        """Select the row of ``path`` (visible index) and return the details pane text."""
        self.table().select_row(self.visible_row(path))
        return self.view.sample_file_details.toPlainText()

    def summary(self) -> list[tuple[str, list[tuple[str, str]]]]:
        return kv_sections(self.view.bundle_summary)

    def summary_section(self, title: str) -> list[tuple[str, str]]:
        for name, rows in self.summary():
            if name == title:
                return rows
        raise AssertionError(f"no summary section {title!r} in {[n for n, _r in self.summary()]}")

    def overview_rows(self, title: str = "Sample") -> list[tuple[str, str]]:
        return dict(kv_sections(self.view.overview))[title]


# --------------------------------------------------------------------------
# tests
# --------------------------------------------------------------------------

class BundleFileCountTests(unittest.TestCase):
    def test_positive_int_file_count_wins(self):
        self.assertEqual(_bundle_file_count({"file_count": 7, "files": [{"path": "a"}]}), 7)

    def test_other_file_counts_fall_back_to_the_file_entries(self):
        files = [{"path": "a"}, {"path": "b"}, "junk", None]
        for value in (0, -3, True, False, "5", 2.0, None, [1]):
            with self.subTest(file_count=value):
                self.assertEqual(_bundle_file_count({"file_count": value, "files": files}), 2)

    def test_files_given_as_a_mapping_or_junk(self):
        self.assertEqual(_bundle_file_count({"files": {"x": {"path": "a"}, "y": {"path": "b"}, "z": 3}}), 2)
        self.assertEqual(_bundle_file_count({"files": "abc"}), 0)
        self.assertEqual(_bundle_file_count({}), 0)

    def test_not_a_mapping(self):
        for value in ("garbage", ["a"], None, 3):
            with self.subTest(value=value):
                self.assertEqual(_bundle_file_count(value), 0)


class BundleSampleFilesTabTests(_ViewCase):
    def setUp(self):
        super().setUp()
        self.load(bundle_data())

    def test_tab_sits_after_the_overview_and_counts_the_files(self):
        self.assertEqual(TAB_NAMES[:2], ("Overview", "Sample files"))
        self.assertEqual(self.view.tab_names()[1], "Sample files")
        self.assertEqual(self.tab_text(), "Sample files (5)")       # the skipped file is not counted
        self.assertTrue(self.view.select_tab("Sample files"))
        self.assertEqual(self.view.tabs.currentIndex(), 1)

    def test_one_row_per_file_in_report_order_then_the_skipped_ones(self):
        self.assertEqual(self.paths(), PATHS + ["big.iso"])
        self.assertEqual(self.table().row_count(), 6)
        skipped = self.record("big.iso")
        self.assertEqual(skipped, {"path": "big.iso", "skipped": True, "reason": SKIP_REASON,
                                   "note": f"not included: {SKIP_REASON}"})

    def test_entry_is_marked_and_selected(self):
        self.assertEqual([self.cell(p, "Entry") for p in PATHS + ["big.iso"]], ["", "", "", STAR, "", ""])
        current = self.table().current_record()
        self.assertIsNotNone(current)
        self.assertEqual(current["path"], ENTRY)
        self.assertTrue(current["is_entry"])
        self.assertEqual(self.view.sample_file_details.toPlainText(), ENTRY_TEXT)

    def test_column_texts(self):
        self.assertEqual([c.title for c in self.table().model.columns],
                         ["Entry", "Path", "Type", "Size", "SHA256", "Hidden", "Analysed", "Findings", "Note"])
        expected = {
            "data/config.dat": ["", "data/config.dat", "data", "300 B", "f" * 64, "no", "yes", "0", ""],
            "lib/helper.dll": ["", "lib/helper.dll", "PE32 executable (DLL)", "4.0 KB", "5" * 64, "no", "yes", "1",
                               ""],
            "readme.txt": ["", "readme.txt", "ASCII text", "12 B", "6" * 64, "no", "no", "", ""],
            ENTRY: [STAR, ENTRY, "PE32 executable (GUI) Intel 80386", "2.0 KB", E_SHA256, "no", "yes", "", ""],
            "version.dll": ["", "version.dll", "PE32 executable (DLL) Intel 80386", "1.5 KB", "3" * 64, "yes", "yes",
                            "3", NOTE],
            "big.iso": ["", "big.iso", "", "", "", "", "", "", f"not included: {SKIP_REASON}"],
        }
        for path, texts in expected.items():
            with self.subTest(path):
                self.assertEqual([self.table().model.text(self.row_of(path), c) for c in range(9)], texts)

    def test_findings_column_values(self):
        findings = self.table().model.columns[self.column("Findings")]
        self.assertEqual(findings.value(self.record("version.dll")), 3)
        self.assertEqual(findings.value(self.record("data/config.dat")), 0)
        self.assertIsNone(findings.value(self.record(ENTRY)))          # the entry: see the Findings tab
        self.assertIsNone(findings.value(self.record("readme.txt")))   # no own static pass
        self.assertIsNone(findings.value(self.record("big.iso")))      # not included

    def test_row_colours(self):
        accent, muted, suspicious = colour("accent"), colour("muted"), colour("suspicious")
        for title in ("Entry", "Path", "Hidden", "Note"):
            self.assertEqual(self.cell_colour(ENTRY, title), accent, title)
            self.assertEqual(self.cell_colour("big.iso", title), muted, title)
        self.assertEqual(self.cell_colour("version.dll", "Hidden"), suspicious)
        self.assertIsNone(self.cell_colour("version.dll", "Path"))
        self.assertIsNone(self.cell_colour("readme.txt", "Hidden"))

    def test_details_of_a_file_with_its_own_static_analysis(self):
        self.assertEqual(self.details_of("version.dll"), VERSION_TEXT)

    def test_details_of_a_signed_dll(self):
        self.assertEqual(self.details_of("lib/helper.dll"), HELPER_TEXT)

    def test_details_of_a_file_without_pe_facts_or_findings(self):
        self.assertEqual(self.details_of("data/config.dat"), CONFIG_TEXT)

    def test_details_of_a_file_without_own_analysis(self):
        self.assertEqual(self.details_of("readme.txt"), README_TEXT)

    def test_details_of_a_skipped_file(self):
        self.assertEqual(self.details_of("big.iso"), SKIPPED_TEXT)

    def test_selecting_the_entry_again_shows_its_details(self):
        self.details_of("version.dll")
        self.assertEqual(self.details_of(ENTRY), ENTRY_TEXT)

    def test_details_pane_uses_sample_file_text(self):
        for path in PATHS + ["big.iso"]:
            with self.subTest(path):
                self.assertEqual(self.details_of(path), self.view.sample_file_text(self.record(path)))

    def test_note_above_the_table(self):
        self.assertEqual(self.view.sample_files_note.text(), BUNDLE_NOTE)
        self.assertFalse(self.view.sample_files_note.isHidden())

    def test_summary_sections(self):
        self.assertEqual(self.summary(), [
            ("Multi-file sample", [("Name", BUNDLE_NAME), ("Given as", "Folder"), ("Folder", FOLDER),
                                   ("Files", "5  (+1 not included)"), ("Total size", "7.8 KB (7992 bytes)"),
                                   ("Combined SHA256", COMBINED_SHA256), ("Entry file", f"{STAR} {ENTRY}"),
                                   ("Why this file", ENTRY_REASON)]),
            ("Static analysis of the other files", [("Files analysed", "4 of 5 (including the entry file)"),
                                                    ("Plugins", "hashes, pe, strings"), ("Signatures", "yes")]),
            ("Not included", [("big.iso", SKIP_REASON)]),
        ])
        colours = kv_colours(self.view.bundle_summary, "Multi-file sample")
        self.assertEqual(colours["Files"], colour("warning"))
        self.assertEqual(colours["Entry file"], colour("accent"))
        self.assertIsNone(colours["Name"])
        self.assertEqual(kv_colours(self.view.bundle_summary, "Not included")["big.iso"], colour("warning"))

    def test_header_title_and_subtitle(self):
        self.assertEqual(self.view.title_label.text(), f"{BUNDLE_NAME} (5 files)")
        sep = "  \u00b7  "
        self.assertEqual(self.view.subtitle_label.text(),
                         sep.join([f"entry {ENTRY}", f"SHA256 {E_SHA256}", "PE32 executable (GUI) Intel 80386",
                                   "2.0 KB", f"analysed {STARTED}"]))

    def test_overview_names_the_multi_file_sample(self):
        rows = self.overview_rows()
        self.assertEqual(rows[0], ("Multi-file sample",
                                   f"{BUNDLE_NAME}: 5 files, entry {ENTRY} (see the Sample files tab)"))
        self.assertIn(("Name", ENTRY), rows)                  # "sample" stays the entry file
        self.assertEqual(kv_colours(self.view.overview, "Sample")["Multi-file sample"], colour("accent"))

    def test_filter_searches_category_and_md5(self):
        table = self.table()
        table.set_filter_text("pe_dll")                       # category: not a column, searched as extra text
        self.assertEqual([r["path"] for r in table.visible_records()], ["lib/helper.dll", "version.dll"])
        table.set_filter_text("1" * 32)                       # MD5 of version.dll
        self.assertEqual([r["path"] for r in table.visible_records()], ["version.dll"])
        table.set_filter_text("not included")
        self.assertEqual([r["path"] for r in table.visible_records()], ["big.iso"])
        table.set_filter_text("")
        self.assertEqual(len(table.visible_records()), 6)


class BundleVariantsTests(_ViewCase):
    def test_member_lookup_ignores_the_case_of_the_path(self):
        members = {k.upper(): v for k, v in make_members().items()}
        self.load(bundle_data(members=members))
        self.assertEqual(self.cell("version.dll", "Findings"), "3")
        self.assertEqual(self.details_of("version.dll"), VERSION_TEXT)

    def test_uncertain_entry(self):
        self.load(bundle_data(entry_confident=False))
        rows = dict(self.summary_section("Multi-file sample"))
        self.assertEqual(rows["Entry file"], f"{STAR} {ENTRY}  (uncertain - check that this is the file to start)")
        self.assertEqual(kv_colours(self.view.bundle_summary, "Multi-file sample")["Entry file"], colour("warning"))

    def test_without_skipped_files_and_static_pass(self):
        self.load(bundle_data(skipped=[], static_bundle=False))
        self.assertEqual([title for title, _rows in self.summary()], ["Multi-file sample"])
        rows = dict(self.summary_section("Multi-file sample"))
        self.assertEqual(rows["Files"], "5")
        self.assertIsNone(kv_colours(self.view.bundle_summary, "Multi-file sample")["Files"])
        self.assertEqual(self.paths(), PATHS)
        self.assertEqual([self.cell(p, "Findings") for p in PATHS], ["", "", "", "", ""])
        self.assertEqual(self.details_of("version.dll").splitlines()[-1], NO_OWN)

    def test_static_pass_with_every_plugin_and_no_signatures(self):
        rep = bundle_report()
        rep.static["bundle"].update(plugins=[], signatures=False)
        self.load(rep.to_dict())
        self.assertEqual(self.summary_section("Static analysis of the other files"), [
            ("Files analysed", "4 of 5 (including the entry file)"), ("Plugins", "every static plugin"),
            ("Signatures", "no")])

    def test_one_file_uses_the_singular(self):
        files = [BundleFile(path=ENTRY, size=2048, sha256=E_SHA256, is_entry=True, analysed=True)]
        self.load(bundle_data(files=files, file_count=1, skipped=[]))
        self.assertEqual(self.tab_text(), "Sample files (1)")
        self.assertEqual(self.view.title_label.text(), f"{BUNDLE_NAME} (1 file)")
        self.assertTrue(self.view.sample_files_note.text().startswith("Multi-file sample: 1 file were analysed"))
        self.assertEqual(self.overview_rows()[0][1], f"{BUNDLE_NAME}: 1 file, entry {ENTRY} (see the Sample files tab)")
        self.assertIsNone(self.table().current_record())      # a single row is not selected automatically

    def test_entry_and_name_fall_back_to_the_sample(self):
        self.load(bundle_data(name="", entry=""))
        self.assertEqual(self.view.title_label.text(), f"{ENTRY} (5 files)")
        self.assertTrue(self.view.subtitle_label.text().startswith(f"entry {ENTRY}  \u00b7  "))
        self.assertEqual(dict(self.summary_section("Multi-file sample"))["Entry file"], f"{STAR} {ENTRY}")
        self.assertEqual(self.overview_rows()[0][1], f"?: 5 files, entry {ENTRY} (see the Sample files tab)")

    def test_details_formatting_edge_cases(self):
        many = [f"dll{i:02d}.dll" for i in range(45)]
        members = make_members()
        members["version.dll"]["pe"].update(imports=many, forward_targets=[], signed=True, signers=[])
        members["lib/helper.dll"]["findings"] = [{"id": "F-STR", "name": "String severity", "severity": "high"},
                                                 {"id": "F-ID-ONLY", "severity": 7}, "junk"]
        self.load(bundle_data(members=members))
        version = self.details_of("version.dll").splitlines()
        self.assertIn("  Imports (45): " + ", ".join(many[:40]) + " \u2026", version)
        self.assertIn("  Exports: 17 (16 forwarded)", version)
        self.assertEqual(version[-1], "  Signed")
        helper = self.details_of("lib/helper.dll").splitlines()
        self.assertEqual(helper[helper.index("  Findings (2):") + 1:helper.index("  Findings (2):") + 3],
                         ["    [high (7)] F-ID-ONLY  (F-ID-ONLY)", "    [high] String severity  (F-STR)"])

    def test_load_report_object(self):
        self.view.load_report(bundle_report())
        self.assertEqual(self.paths(), PATHS + ["big.iso"])
        self.assertEqual(self.tab_text(), "Sample files (5)")
        self.assertEqual(self.view.sample_file_details.toPlainText(), ENTRY_TEXT)

    def test_load_report_json_from_disk(self):
        tmp = Path(tempfile.mkdtemp(prefix="adapt_gui_bundle_"))
        self.addCleanup(shutil.rmtree, tmp, True)
        (tmp / "report.json").write_text(bundle_report(archive=archive_info("infected")).to_json(), encoding="utf-8")
        with captured_logs() as records:
            self.assertTrue(self.view.load_file(tmp))
        self.assertEqual([r.getMessage() for r in records if r.levelno >= logging.WARNING], [])
        self.assertEqual(self.view.source_path, str(tmp / "report.json"))
        self.assertEqual(self.paths(), PATHS + ["big.iso"])
        self.assertEqual(self.tab_text(), "Sample files (5)")
        self.assertEqual(dict(self.summary_section("ZIP archive"))["Password"], "infected")
        self.assertEqual(self.details_of("version.dll"), VERSION_TEXT)

    def test_loading_a_single_file_report_afterwards_resets_the_tab(self):
        self.load(bundle_data())
        self.assertEqual(self.details_of("version.dll"), VERSION_TEXT)
        self.load(single_data())
        self.assertEqual(self.paths(), ["single.exe"])
        self.assertEqual(self.view.sample_file_details.toPlainText(), "")
        self.assertEqual(self.summary(), [("Sample", [("Kind", "single file"), ("Path", SINGLE_PATH)])])
        details = self.details_of("single.exe")
        self.assertNotIn("Why this file", details)            # the previous bundle is forgotten
        self.assertEqual(details.splitlines()[-1], ENTRY_LINE)


class ArchiveBundleTests(_ViewCase):
    def test_zip_archive_section_with_password(self):
        self.load(bundle_data(archive=archive_info("infected")))
        self.assertEqual(self.summary_section("ZIP archive"), [
            ("Archive", "invoice_pack.zip"), ("Path", ARCHIVE_PATH), ("Size", "8.8 KB (9000 bytes)"),
            ("MD5", "7" * 32), ("SHA1", "8" * 40), ("SHA256", "a" * 64), ("Password", "infected"),
            ("Files unpacked", "5")])
        rows = self.summary_section("Multi-file sample")
        self.assertIn(("Given as", "ZIP archive"), rows)
        self.assertIn(("Unpacked to", UNPACKED), rows)
        self.assertNotIn("Folder", dict(rows))
        self.assertEqual([title for title, _rows in self.summary()],
                         ["Multi-file sample", "ZIP archive", "Static analysis of the other files", "Not included"])

    def test_archive_without_password(self):
        self.load(bundle_data(archive=archive_info("")))
        self.assertEqual(dict(self.summary_section("ZIP archive"))["Password"], "none (not encrypted)")

    def test_archive_with_partial_information(self):
        self.load(bundle_data(archive={"name": "x.zip"}, source="archive"))
        self.assertEqual(self.summary_section("ZIP archive"), [("Archive", "x.zip"),
                                                               ("Password", "none (not encrypted)")])

    def test_archive_rows_list_the_same_files(self):
        self.load(bundle_data(archive=archive_info("infected")))
        self.assertEqual(self.paths(), PATHS + ["big.iso"])
        self.assertEqual(self.view.sample_file_details.toPlainText(), ENTRY_TEXT)
        self.assertEqual(self.details_of("version.dll"), VERSION_TEXT)

    def test_source_titles(self):
        expected = {"folder": "Folder", "files": "Selected files", "archive": "ZIP archive", "image": "Disk image"}
        self.assertEqual({k: BUNDLE_SOURCES[k] for k in expected}, expected)
        for source, title in list(expected.items()) + [("carrier-pigeon", "carrier-pigeon"), ("", "Folder")]:
            with self.subTest(source=source):
                self.load(bundle_data(source=source))
                rows = dict(self.summary_section("Multi-file sample"))
                self.assertEqual(rows["Given as"], title)
                self.assertEqual(rows.get("Unpacked to" if source == "archive" else "Folder"), FOLDER)


class SingleFileReportTests(_ViewCase):
    def setUp(self):
        super().setUp()
        self.load(single_data())

    def test_one_row_for_the_sample(self):
        self.assertEqual(self.tab_text(), "Sample files (1)")
        self.assertEqual(self.table().records(), [{
            "size": 2048, "md5": E_MD5, "sha1": E_SHA1, "sha256": E_SHA256,
            "file_type": "PE32 executable (GUI) Intel 80386", "category": "pe_exe", "extension": ".exe",
            "path": "single.exe", "is_entry": True, "analysed": True, "note": ""}])
        self.assertEqual(self.cell("single.exe", "Entry"), STAR)
        self.assertEqual(self.cell("single.exe", "Findings"), "")

    def test_note_and_summary(self):
        self.assertEqual(self.view.sample_files_note.text(), SINGLE_NOTE)
        self.assertFalse(self.view.sample_files_note.isHidden())
        self.assertEqual(self.summary(), [("Sample", [("Kind", "single file"), ("Path", SINGLE_PATH)])])

    def test_not_selected_automatically_and_details_on_selection(self):
        self.assertIsNone(self.table().current_record())
        self.assertEqual(self.view.sample_file_details.toPlainText(), "")
        self.assertEqual(self.details_of("single.exe"), "\n".join([
            "single.exe", "Type:     PE32 executable (GUI) Intel 80386", "Category: pe_exe",
            "Size:     2.0 KB (2048 bytes)", f"MD5:      {E_MD5}", f"SHA1:     {E_SHA1}", f"SHA256:   {E_SHA256}",
            "", ENTRY_LINE]))

    def test_header_and_overview_without_bundle_wording(self):
        self.assertEqual(self.view.title_label.text(), "single.exe")
        self.assertFalse(self.view.subtitle_label.text().startswith("entry "))
        rows = self.overview_rows()
        self.assertEqual(rows[0], ("Name", "single.exe"))
        self.assertNotIn("Multi-file sample", dict(rows))

    def test_sample_without_a_name_uses_the_file_name_of_its_path(self):
        data = single_data()
        data["sample"]["name"] = ""
        self.load(data)
        self.assertEqual(self.paths(), ["single.exe"])

    def test_empty_bundle_object_is_a_single_file(self):
        data = single_data()
        data["bundle"] = {}
        self.load(data)
        self.assertEqual(self.tab_text(), "Sample files (1)")
        self.assertEqual(self.paths(), ["single.exe"])


class EmptyReportTests(_ViewCase):
    def test_no_report(self):
        self.load({})
        self.assertEqual(self.tab_text(), "Sample files")
        self.assertEqual(self.table().row_count(), 0)
        self.assertEqual(self.summary(), [])
        self.assertEqual(self.view.sample_files_note.text(), "")
        self.assertTrue(self.view.sample_files_note.isHidden())
        self.assertEqual(self.view.sample_file_details.toPlainText(), "")

    def test_clear_after_a_bundle(self):
        self.load(bundle_data())
        self.view.clear()
        self.assertEqual(self.tab_text(), "Sample files")
        self.assertEqual(self.table().row_count(), 0)
        self.assertEqual(self.summary(), [])
        self.assertEqual(self.view.sample_file_details.toPlainText(), "")


def _with_bundle(**changes) -> dict:
    data = bundle_data()
    data["bundle"].update(changes)
    return data


def _with_static_bundle(value: Any) -> dict:
    data = bundle_data()
    data["static"]["bundle"] = value
    return data


def _with_top_level(key: str, value: Any) -> dict:
    data = bundle_data()
    data[key] = value
    return data


def damaged_variants() -> dict[str, dict]:
    return {
        "junk bundle fields": _with_bundle(name=123, root=None, entry=5, entry_reason=["x"], entry_confident="no",
                                           files="abc", file_count="many", total_size="huge", sha256=None,
                                           skipped="nope", source=None, archive="zip"),
        "junk file entries": _with_bundle(files=[{"path": ENTRY, "is_entry": True}, "junk", None, 42,
                                                 {"path": None, "size": "big", "hidden": 1, "md5": 5}, {}]),
        "junk skipped entries": _with_bundle(skipped=[None, "x", {"path": 5}, {"reason": None}, {}]),
        "junk archive fields": _with_bundle(source="archive", archive={"name": ["a", "b"], "size": "big",
                                                                       "password_used": 5, "files": "x"}),
        "files as a mapping": _with_bundle(files={"a": {"path": "a.dll"}, "b": {"path": ENTRY, "is_entry": True}},
                                           file_count=None),
        "static.bundle list": _with_static_bundle(["junk"]),
        "static.bundle str": _with_static_bundle("junk"),
        "members list": _with_static_bundle({"files": 5, "analysed": 4, "members": ["version.dll"]}),
        "member values junk": _with_static_bundle({"members": {"version.dll": "junk", "data/config.dat": None,
                                                               "lib/helper.dll": 42}}),
        "member fields junk": _with_static_bundle({
            "files": "x", "analysed": None, "plugins": "pe", "signatures": "maybe",
            "members": {"version.dll": {"findings": "lots", "iocs": "many", "commands": None, "errors": [1],
                                        "plugins": ["pe"], "signatures": "ok", "pe": "PE32"},
                        "lib/helper.dll": {"findings": [None, {"severity": None}], "plugins": {"pe": None},
                                           "signatures": {"sig_a": None},
                                           "pe": {"is_dll": "yes", "exports": "many", "forwarded_exports": "x",
                                                  "signed": 1}}}}),
        "static not a mapping": _with_top_level("static", "junk"),
        "sample not a mapping": _with_top_level("sample", "junk"),
        "bundle list": _with_top_level("bundle", ["a", "b"]),
        "bundle str": _with_top_level("bundle", "garbage"),
        "bundle null": _with_top_level("bundle", None),
    }


class DamagedBundleTests(_ViewCase):
    def test_damaged_data_does_not_raise(self):
        for name, data in damaged_variants().items():
            with self.subTest(name):
                self.load(data)                                # no "failed to populate" error logged
                self.assertRegex(self.tab_text(), r"^Sample files( \(\d+\))?$")
                for row, rec in enumerate(self.table().visible_records()):   # by index: paths may repeat
                    # an empty entry ({}) is falsy: _show_sample_file treats it like "no selection"
                    expected = self.view.sample_file_text(rec) if rec else ""
                    self.table().select_row(row)
                    self.assertEqual(self.view.sample_file_details.toPlainText(), expected)

    def test_junk_bundle_fields_degrade_to_defaults(self):
        self.load(damaged_variants()["junk bundle fields"])
        self.assertEqual(self.table().row_count(), 0)
        self.assertEqual(self.tab_text(), "Sample files (0)")
        self.assertEqual(self.view.title_label.text(), "123 (0 files)")
        rows = self.summary_section("Multi-file sample")
        self.assertEqual(rows[:3], [("Name", "123"), ("Given as", "Folder"), ("Files", "0")])
        self.assertIn(("Entry file", f"{STAR} 5"), rows)
        self.assertNotIn("ZIP archive", [title for title, _rows in self.summary()])

    def test_junk_entries_are_skipped(self):
        self.load(damaged_variants()["junk file entries"])
        self.assertEqual(self.paths(), [ENTRY, None, None, "big.iso"])
        self.load(damaged_variants()["junk skipped entries"])
        self.assertEqual(self.paths(), PATHS + ["5", "", ""])         # None and "x" are dropped
        self.assertEqual([self.table().model.record(i).get("reason") for i in range(5, 8)],
                         ["skipped", "skipped", "skipped"])
        self.assertTrue(all(self.table().model.record(i).get("skipped") for i in range(5, 8)))

    def test_damaged_static_bundle_leaves_the_files_without_own_analysis(self):
        for name in ("static.bundle list", "static.bundle str", "members list", "member values junk",
                     "static not a mapping"):
            with self.subTest(name):
                self.load(damaged_variants()[name])
                self.assertEqual(self.paths(), PATHS + ["big.iso"])
                self.assertEqual([self.cell(p, "Findings") for p in PATHS], ["", "", "", "", ""])
                self.assertEqual(self.details_of("version.dll").splitlines()[-1], NO_OWN)

    def test_member_with_junk_fields(self):
        self.load(damaged_variants()["member fields junk"])
        version = self.details_of("version.dll").splitlines()
        self.assertEqual(version[version.index("Own static analysis:"):],
                         ["Own static analysis:", "  Findings: none", "  IOCs: many   Commands:    Errors: 1"])
        helper = self.details_of("lib/helper.dll").splitlines()
        self.assertIn("  Findings (1):", helper)
        self.assertIn("    [] ", helper)
        self.assertIn("  Plugins: pe None", helper)
        self.assertIn("  Signatures: 1 checked (1 None)", helper)
        self.assertEqual(helper[-3:], ["  DLL", "  Exports: many (x forwarded)", "  Signed"])

    # Regression: numbers where lists belong used to raise TypeError inside the row_selected slot.
    def test_numbers_instead_of_lists_in_a_member(self):
        variants = {
            "findings": {"findings": 5},
            "pe.imports": {"pe": {"is_dll": True, "imports": 5}},
            "pe.forward_targets": {"pe": {"is_dll": True, "exports": 3, "forwarded_exports": 2, "forward_targets": 5}},
            "pe.signers": {"pe": {"is_dll": True, "signed": True, "signers": 7}},
        }
        for name, broken in variants.items():
            with self.subTest(name):
                self.load(bundle_data(members={"version.dll": broken}))
                text = self.view.sample_file_text(self.record("version.dll"))
                self.assertIn("Own static analysis:", text)

    # Regression: a damaged "bundle" value used to give the tab title "Sample files (0)" above a one-row table.
    def test_tab_count_matches_the_rows_for_a_damaged_bundle_value(self):
        for value in ("garbage", ["a", "b"]):
            with self.subTest(value=value):
                data = single_data()
                data["bundle"] = value
                self.load(data)
                self.assertEqual(self.paths(), ["single.exe"])
                self.assertEqual(self.tab_text(), "Sample files (1)")

    # Regression: the Findings column used to count junk entries (and a string by its characters).
    def test_findings_column_counts_only_real_findings(self):
        members = make_members()
        members["version.dll"]["findings"] = [None, "x", {"id": "F1", "name": "One", "severity": 5}]
        members["data/config.dat"]["findings"] = "lots"
        self.load(bundle_data(members=members))
        self.assertIn("  Findings (1):", self.details_of("version.dll").splitlines())
        self.assertIn("  Findings: none", self.details_of("data/config.dat").splitlines())
        self.assertEqual(self.cell("version.dll", "Findings"), "1")
        self.assertEqual(self.cell("data/config.dat", "Findings"), "0")


if __name__ == "__main__":
    unittest.main()
