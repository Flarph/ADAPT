"""Tests for the multi-file sample ("bundle") parts of the HTML and JSON reports.

Covered (``adapt/plugins/reports/_html_view.py``, ``html_report.py``, ``json_report.py`` and the templates
``report.html.j2``, ``summary.html.j2``, ``partials/sections/sample_files.html.j2`` / ``overview.html.j2`` /
``rules.html.j2``):

* the "sample_files" section (``SECTIONS`` / ``SECTION_CONDITIONS`` / ``_section_count``), its navigation link
  and count only exist for bundles - never for a single-file report;
* page title / header use the bundle name and the entry file; the overview notice says whether the entry
  file was launched (``dynamic.execution`` with a ``root_pid``) or not (static only, skipped, failed launch);
* the files table: entry first with the entry badge, hidden tag, notes, type / size / hashes, the own
  findings of every other file sorted by severity (8 shown + "... N more"), IOC / command / error counts
  with singular / plural, the "Plugins and details" rows incl. signatures, PE facts and the per-file rules;
* the bundle / ZIP archive / "static analysis of the other files" rows, the "Not included" table and the
  execution rows (method, reason, entry, disk image mount point, notes; skipped run with a kept plan);
* the "file: <rel>" tag of rules generated from one file of the bundle;
* XSS payloads in every bundle field are escaped (one nonce script, no handlers, no foreign tags);
* valid bundles render without warnings; damaged ``report.bundle`` / ``static.bundle`` data degrades
  without exceptions;
* the batch ``summary.html`` line "multi-file sample: N files, entry X" and the ``bundle`` / ``execution``
  keys of ``JsonReport.summary()`` / summary.json.

Run:
    .\\.venv\\Scripts\\python.exe -m unittest tests.reports.test_bundle_report -v
"""

from __future__ import annotations

import contextlib
import json
import logging
import re
import sys
import unittest
from pathlib import Path
from typing import Any, Optional
from unittest import mock

from markupsafe import escape

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _report_fixtures as fx  # noqa: E402

from adapt.core.bundle import pe_brief  # noqa: E402
from adapt.core.config import Config  # noqa: E402
from adapt.core.models import (AnalysisReport, BundleFile, Finding, GeneratedRule, Sample,  # noqa: E402
                               SampleBundle)
from adapt.plugins.reports import html_report as hr  # noqa: E402
from adapt.plugins.reports._common import human_size  # noqa: E402
from adapt.plugins.reports._html_view import ReportView, verdict_class  # noqa: E402
from adapt.plugins.reports.html_report import HtmlReport  # noqa: E402
from adapt.plugins.reports.json_report import JsonReport  # noqa: E402

FOREIGN_TAGS = ("svg", "iframe", "object", "embed", "form", "base", "link", "textarea", "template", "math", "frame")

ENTRY = "Setup.exe"
BUNDLE_NAME = "invoice_pack"
FOLDER = r"C:\Users\analyst\Desktop\invoice_pack"
UNPACKED = r"C:\Users\analyst\AppData\Local\Temp\adapt_unpack\invoice_pack"
ARCHIVE_PATH = r"C:\Users\analyst\Downloads\invoice_pack.zip"
BUNDLE_SHA256 = "9" * 64
ENTRY_REASON = "the only executable at the top of the folder"
SKIP_REASON = "larger than the size limit (64 MB)"
NOTE = "the hidden attribute was removed for the analysis"
FORWARD_TARGET = "C:\\Windows\\System32\\version"
TOTAL_SIZE = 300 + 2048 + 1536 + 4096 + 12

LAUNCHED = {"method": "direct", "method_reason": "the entry file is a Windows executable", "entry": ENTRY,
            "container": "E:\\", "command_line": '"C:\\analysis\\invoice_pack\\Setup.exe"',
            "cwd": "C:\\analysis\\invoice_pack", "root_pid": 4242, "launch_time_iso": "2026-12-01T10:00:00Z",
            "notes": ["copied 5 files with their folder structure", "", "the hidden attribute was restored"]}
SKIPPED_RUN = {"skipped": True, "reason": "the entry file type cannot be started", "method": "open_with",
               "method_reason": "no program is registered for .dat files", "entry": "data/config.dat",
               "container": "F:\\", "notes": ["the launch plan was kept for reference"]}
FAILED_LAUNCH = {"method": "direct", "method_reason": "the entry file is a Windows executable", "entry": ENTRY,
                 "error": "CreateProcess failed: access denied"}

#: own findings of version.dll in the order the member pass stored them (not sorted)
VERSION_FINDINGS = [
    {"id": "F-MEDB", "name": "Medium B", "severity": 5},
    {"id": "F-LOW", "name": "Low thing", "severity": 3},
    {"id": "F-CRIT", "name": "Critical thing", "severity": 9},
    {"id": "F-NONAME", "name": "", "severity": 6},
    {"id": "F-MEDA", "name": "Medium A", "severity": 5},
    {"id": "F-HIGH", "name": "High thing", "severity": 7},
    {"id": "F-INFO", "name": "Info thing", "severity": 2},
    {"id": "F-EIGHT", "name": "Eight thing", "severity": 8},
    {"id": "F-TAIL1", "name": "Tail finding one", "severity": 1},
    {"id": "F-TAIL2", "name": "Tail finding two", "severity": 1},
]
#: (severity class, severity, label) of the 8 findings shown for version.dll
VERSION_SHOWN = [("critical", "9", "Critical thing"), ("high", "8", "Eight thing"), ("high", "7", "High thing"),
                 ("medium", "6", "F-NONAME"), ("medium", "5", "Medium A"), ("medium", "5", "Medium B"),
                 ("low", "3", "Low thing"), ("info", "2", "Info thing")]
VERSION_ROWS = [("Plugins", "hashes ok, pe ok, strings skipped"),
                ("Signatures", "3 checked (2 ok, 1 error) - failed: sig_b"),
                ("PE", "DLL, internal name version.dll"),
                ("Imports (2)", "kernel32.dll, user32.dll"),
                ("Exports", f"17 (16 forwarded to {FORWARD_TARGET})"),
                ("Signed", "no"),
                ("Rules", "2 sigma, 1 yara")]
HELPER_ROWS = [("Plugins", "pe ok"), ("Signatures", "1 checked (1 ok)"), ("PE", "DLL, internal name helper.dll"),
               ("Imports (1)", "kernel32.dll"), ("Exports", "2"),
               ("Signed", "yes, by Contoso Ltd, Contoso Code Signing")]
CONFIG_ROWS = [("Plugins", "hashes ok"), ("Rules", "1 snort2")]


# --------------------------------------------------------------------------
# report builders
# --------------------------------------------------------------------------

def make_config(tmp: Path) -> Config:
    """Default configuration only (the real user configuration is never read or written)."""
    cfg = Config(user_file=tmp / "user_config.yaml")
    for name in ("html_report", "csv_iocs", "json_report"):
        cfg.set_plugin_enabled(name, True)
    cfg.set("general.theme", "dark")
    return cfg


def pe_static(*, is_dll: bool, dll_name: str = "", imports=(), exports: int = 0, forwarders: int = 0,
              forward_to: str = FORWARD_TARGET, signers=()) -> dict:
    """A ``static`` section with a ``pe`` analysis in the shape the ``pe`` plugin produces."""
    exp: list[dict[str, Any]] = [{"name": f"Export{i}", "ordinal": i + 1, "address": 0x1000 + i}
                                 for i in range(exports)]
    exp += [{"name": f"GetFileVersionInfo{i}", "ordinal": exports + i + 1, "address": 0,
             "forwarder": f"{forward_to}.GetFileVersionInfo{i}"} for i in range(forwarders)]
    return {"pe": {"is_dll": is_dll, "dll_name": dll_name, "imports": {dll: ["Function"] for dll in imports},
                   "exports": exp, "signature": {"present": bool(signers), "size": 4096 if signers else 0,
                                                 "common_names": list(signers)}}}


def member(findings=(), *, iocs=0, commands=0, errors=0, plugins=None, signatures=None, static=None,
           file_type="", category="", sha256="") -> dict:
    """``static.bundle.members[rel]`` in the shape the pipeline's member pass stores."""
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
    """The files in the order collect() found them (the entry is not first on purpose)."""
    return [
        BundleFile(path="data/config.dat", size=300, md5="d" * 32, sha1="e" * 40, sha256="f" * 64,
                   file_type="data", category="data", extension=".dat", analysed=True),
        BundleFile(path=ENTRY, size=2048, md5=fx.MD5, sha1=fx.SHA1, sha256=fx.SHA256,
                   file_type="PE32 executable (GUI) Intel 80386", category="pe_exe", extension=".exe",
                   is_entry=True, analysed=True),
        BundleFile(path="version.dll", size=1536, md5="1" * 32, sha1="2" * 40, sha256="3" * 64,
                   file_type="PE32 executable (DLL) Intel 80386", category="pe_dll", extension=".dll",
                   hidden=True, analysed=True, note=NOTE),
        BundleFile(path="lib/helper.dll", size=4096, md5="4" * 32, sha256="5" * 64,
                   file_type="PE32 executable (DLL)", category="pe_dll", extension=".dll", analysed=True),
        BundleFile(path="readme.txt", size=12, sha256="6" * 64, file_type="ASCII text", category="text",
                   extension=".txt"),
    ]


def archive_info(password: str = "") -> dict:
    return {"name": "invoice_pack.zip", "path": ARCHIVE_PATH, "size": 9000, "md5": "7" * 32, "sha1": "8" * 40,
            "sha256": "a" * 64, "password_used": password, "files": 5}


def make_bundle(*, archive: Optional[dict] = None, files=None, skipped=None, **overrides) -> SampleBundle:
    files = make_files() if files is None else files
    kwargs: dict[str, Any] = dict(
        name=BUNDLE_NAME, root=UNPACKED if archive else FOLDER, entry=ENTRY, entry_reason=ENTRY_REASON,
        entry_confident=True, files=files, file_count=len(files),
        total_size=sum(f.size for f in files if isinstance(getattr(f, "size", None), int)),
        sha256=BUNDLE_SHA256,
        skipped=[{"path": "big.iso", "reason": SKIP_REASON}] if skipped is None else skipped,
        source="archive" if archive else "folder", archive=dict(archive or {}))
    kwargs.update(overrides)
    return SampleBundle(**kwargs)


def make_rules() -> list[GeneratedRule]:
    return [
        GeneratedRule(rule_type="yara", name="bundle_version_dll", content="rule bundle_version_dll { condition: true }",
                      extra={"bundle_file": "version.dll"}),
        GeneratedRule(rule_type="sigma", name="sigma_one", content="title: one", extra={"bundle_file": "version.dll"}),
        GeneratedRule(rule_type="sigma", name="sigma_two", content="title: two", extra={"bundle_file": "VERSION.DLL"}),
        GeneratedRule(rule_type="snort2", name="snort_cfg", content='alert tcp any any -> any any (msg:"cfg"; sid:1;)',
                      extra={"bundle_file": "data/config.dat"}),
        GeneratedRule(rule_type="yara", name="main_rule", content="rule main_rule { condition: true }"),
    ]


def entry_sample(name: str = ENTRY) -> Sample:
    return Sample(path=FOLDER + "\\" + name, name=name, size=2048, md5=fx.MD5, sha1=fx.SHA1, sha256=fx.SHA256,
                  file_type="PE32 executable (GUI) Intel 80386", category="pe_exe", extension=".exe")


def bundle_report(*, archive: Optional[dict] = None, execution: Optional[dict] = None, members=None,
                  static_bundle: bool = True, rules: bool = True, bundle: Any = None,
                  verdict: str = "malicious") -> AnalysisReport:
    """An analysis of a multi-file sample as the pipeline stores it (report.sample is the entry file)."""
    rep = AnalysisReport(sample=entry_sample())
    rep.verdict = verdict
    rep.score = 72
    rep.bundle = make_bundle(archive=archive) if bundle is None else bundle
    if static_bundle:
        rep.static = {"bundle": {"files": 5, "analysed": 4, "plugins": ["hashes", "pe", "strings"],
                                 "signatures": True, "members": make_members() if members is None else members}}
    if execution is not None:
        rep.dynamic = {"execution": dict(execution)}
    if rules:
        rep.rules = make_rules()
    rep.findings = [Finding(id="SIG-dll_sideloading", name="Possible DLL side-loading", severity=6,
                            category="defense_evasion", mitre=["T1574.002"], source="sig_dll_sideloading",
                            evidence=["version.dll: named like a Windows DLL that programs load from their own "
                                      "folder first"])]
    return rep


def single_report(execution: Optional[dict] = None) -> AnalysisReport:
    rep = AnalysisReport(sample=entry_sample("single.exe"))
    rep.verdict = "suspicious"
    rep.score = 40
    rep.rules = [GeneratedRule(rule_type="yara", name="main_rule", content="rule main_rule { condition: true }")]
    if execution is not None:
        rep.dynamic = {"execution": dict(execution)}
    return rep


# --------------------------------------------------------------------------
# rendering / parsing helpers
# --------------------------------------------------------------------------

class _Records(logging.Handler):
    def __init__(self) -> None:
        super().__init__(logging.DEBUG)
        self.records: list[logging.LogRecord] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.records.append(record)


@contextlib.contextmanager
def captured_logs(name: str = "adapt.plugin.html_report"):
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


def warnings_of(records) -> list[str]:
    return [r.getMessage() for r in records if r.levelno >= logging.WARNING]


def render(rep: AnalysisReport, out_dir: Path, cfg: Config):
    """Write report.html for ``rep`` and return (ctx, result, html text, warnings)."""
    out_dir.mkdir(parents=True, exist_ok=True)
    ctx = fx.make_ctx(rep, out_dir, cfg)
    with captured_logs() as records:
        result = HtmlReport(cfg).write(ctx)
    text = (out_dir / "report.html").read_text(encoding="utf-8")
    return ctx, result, text, warnings_of(records)


def kv(key: str, value: Any) -> str:
    """One row of the ``kv_rows`` macro as rendered (autoescaped)."""
    return f"<tr><th>{escape(key)}</th><td>{escape(str(value))}</td></tr>"


def section_html(text: str, sid: str) -> str:
    start = text.find(f'<section id="{sid}" class="sec">')
    if start < 0:
        return ""
    end = text.find("</section>", start)
    return text[start:end if end > 0 else len(text)]


def execution_part(text: str) -> str:
    """The "Execution" box of the overview section."""
    ov = section_html(text, "overview")
    start = ov.find("<h3>Execution</h3>")
    end = ov.find("<h3>Analysis</h3>", start)
    return ov[start:end] if start >= 0 and end > start else ""


def kv_after(html: str, heading: str) -> list[tuple[str, str]]:
    """(label, escaped value) pairs of the first kv table after ``<h3>{heading}</h3>``."""
    start = html.find(f"<h3>{heading}</h3>")
    if start < 0:
        return []
    m = re.search(r'<table class="kv">(.*?)</table>', html[start:], re.S)
    return re.findall(r"<tr><th>(.*?)</th><td>(.*?)</td></tr>", m.group(1), re.S) if m else []


_FILES_TABLE = re.compile(r'<table class="data bundle-files" id="[^"]*">(.*?)</tbody></table>', re.S)
_ROW_START = re.compile(r'(?=<tr(?: class="entry")?>\s*<td>)')
_FINDING = re.compile(r'<div><span class="badge sev-([a-z]+)" title="severity (-?\d+)/10">[a-z]+ -?\d+</span> '
                      r'(.*?)</div>')
_DETAILS = re.compile(r'<summary>Plugins and details</summary>\s*<table class="kv">(.*?)</table>', re.S)


def files_rows(text: str) -> list[tuple[str, str]]:
    """(escaped path, row html) of every row of the bundle files table, in page order."""
    m = _FILES_TABLE.search(text)
    if not m:
        return []
    body = m.group(1).split("<tbody>", 1)[-1]
    rows = []
    for chunk in _ROW_START.split(body):
        if not chunk.startswith("<tr"):
            continue
        path = re.search(r"<code>(.*?)</code>", chunk, re.S)
        rows.append((path.group(1) if path else "", chunk))
    return rows


def row_of(text: str, path: str) -> str:
    for key, chunk in files_rows(text):
        if key == str(escape(path)):
            return chunk
    raise AssertionError(f"no row for {path!r} in the files table")


def detail_rows(row: str) -> list[tuple[str, str]]:
    m = _DETAILS.search(row)
    return re.findall(r"<tr><th>(.*?)</th><td>(.*?)</td></tr>", m.group(1), re.S) if m else []


def rule_chunk(text: str, name: str) -> str:
    for chunk in section_html(text, "rules").split('<div class="rule">')[1:]:
        if f"<strong>{escape(name)}</strong>" in chunk:
            return chunk
    raise AssertionError(f"rule {name!r} not rendered")


def copy_btn(value: str) -> str:
    return f'<button type="button" class="copy" data-copy="{escape(value)}" title="Copy to clipboard">Copy</button>'


FILE_TAG = '<span class="tag" title="Generated from this file of the multi-file sample">file: {}</span>'
HIDDEN_TAG = '<span class="tag" title="The hidden attribute was set on the original file">hidden</span>'
ENTRY_BADGE = '<span class="badge entry-badge" title="This file was started">&#9733; entry</span>'
NAV_LINK = '<a href="#sample_files"><span>Sample files</span><span class="cnt">{}</span></a>'
NOTICE = ('<p class="notice">Multi-file sample <strong>{name}</strong>: {count} analysed together. {how} - see '
          '<a href="#sample_files">Sample files</a>.</p>')
HOW_LAUNCHED = "The entry file below was started with every other file next to it"
HOW_STATIC = ("The entry file below is the one that is started (with every other file next to it) when the sample "
              "is executed")
STATIC_ONLY = '<p class="muted">The sample was not executed (static analysis only).</p>'


class _BundleCase(unittest.TestCase):
    """Temp folder + own configuration per class; ``self.render(rep)`` writes into a fresh sub-folder."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = fx.temp_dir("bundle")
        cls.cfg = make_config(cls.tmp)
        cls._counter = 0

    @classmethod
    def tearDownClass(cls):
        fx.cleanup(cls.tmp)

    @classmethod
    def out_dir(cls) -> Path:
        cls._counter += 1
        d = cls.tmp / f"out{cls._counter}"
        d.mkdir(parents=True, exist_ok=True)
        return d

    @classmethod
    def render(cls, rep: AnalysisReport):
        return render(rep, cls.out_dir(), cls.cfg)

    @classmethod
    def page(cls, rep: AnalysisReport) -> str:
        return cls.render(rep)[2]

    def view(self, rep: AnalysisReport) -> ReportView:
        return ReportView(rep, self.out_dir(), self.cfg)

    def assert_safe_page(self, text: str, base_dir: Path, **link_kwargs):
        for bad in fx.FORBIDDEN_RAW:
            self.assertNotIn(bad, text)
        ins = fx.inspect_html(text)
        self.assertEqual(ins.problems, [])
        self.assertEqual(len(ins.scripts), 1, "only the template script is allowed")
        nonce = ins.scripts[0].get("nonce") or ""
        self.assertGreaterEqual(len(nonce), 16)
        self.assertIn(f"script-src 'nonce-{nonce}'", ins.csp)
        self.assertIn("default-src 'none'", ins.csp)
        self.assertEqual(text.lower().count("<script"), 1)
        self.assertEqual(text.lower().count("</script"), 1)
        self.assertEqual(ins.tags.get("style"), 1)
        self.assertEqual(text.lower().count("</style"), 1)
        for tag in FOREIGN_TAGS:
            self.assertNotIn(tag, ins.tags)
        self.assertEqual(fx.link_problems(ins, base_dir, **link_kwargs), [])
        for href in ins.hrefs:
            if href.startswith("#") and len(href) > 1:
                self.assertIn(href[1:], ins.ids, f"dangling in-page anchor {href}")
        return ins


# --------------------------------------------------------------------------
# the conditional section
# --------------------------------------------------------------------------

class SampleFilesSectionPresenceTests(_BundleCase):
    def test_section_is_declared_after_the_overview_and_conditional(self):
        ids = [sid for sid, _title in hr.SECTIONS]
        self.assertIn(("sample_files", "Sample files"), hr.SECTIONS)
        self.assertEqual(ids.index("sample_files"), ids.index("overview") + 1)
        self.assertIn("sample_files", hr.SECTION_CONDITIONS)

    def test_condition_and_count_follow_the_bundle(self):
        condition = hr.SECTION_CONDITIONS["sample_files"]
        bundle_view = self.view(bundle_report())
        single_view = self.view(single_report())
        self.assertTrue(condition(bundle_view))
        self.assertFalse(condition(single_view))
        self.assertEqual(hr._section_count(bundle_view, "sample_files"), 5)
        self.assertIsNone(hr._section_count(single_view, "sample_files"))
        self.assertIsNone(single_view.bundle())

    def test_bundle_report_has_section_nav_link_and_count(self):
        ctx, result, text, warnings = self.render(bundle_report(execution=LAUNCHED))
        self.assertEqual(warnings, [])
        self.assertEqual(result, [str(Path(ctx.output_dir) / "report.html")])
        self.assertIn(NAV_LINK.format(5), text)
        self.assertIn('<section id="sample_files" class="sec">', text)
        self.assertIn('<h2>Sample files<span class="cnt">5</span></h2>', text)
        self.assertEqual(text.count('<section id="sample_files"'), 1)
        nav = text[text.index("<nav"):text.index("</nav>")]
        self.assertLess(nav.index('href="#overview"'), nav.index('href="#sample_files"'))
        self.assertLess(nav.index('href="#sample_files"'), nav.index('href="#findings"'))
        self.assertLess(text.index('<section id="overview"'), text.index('<section id="sample_files"'))
        self.assertLess(text.index('<section id="sample_files"'), text.index('<section id="findings"'))

    def test_single_file_report_has_no_sample_files_section(self):
        _ctx, _result, text, warnings = self.render(single_report(execution=LAUNCHED))
        self.assertEqual(warnings, [])
        self.assertNotIn('id="sample_files"', text)
        self.assertNotIn('href="#sample_files"', text)
        self.assertNotIn("<span>Sample files</span>", text)
        self.assertNotIn("Multi-file sample", text)
        self.assertNotIn("bundle-files", text)
        # every other section is still there
        for sid, _title in hr.SECTIONS:
            if sid != "sample_files":
                self.assertIn(f'<section id="{sid}" class="sec">', text)

    def test_section_count_uses_file_count_of_the_bundle(self):
        rep = bundle_report(bundle=make_bundle(file_count=12))
        text = self.page(rep)
        self.assertIn(NAV_LINK.format(12), text)
        self.assertIn('<h2>Sample files<span class="cnt">12</span></h2>', text)
        self.assertIn('multi-file sample, 12 files</span>', text)


# --------------------------------------------------------------------------
# header and overview
# --------------------------------------------------------------------------

class BundleHeaderAndOverviewTests(_BundleCase):
    def test_title_and_header_use_bundle_name_and_entry(self):
        text = self.page(bundle_report(execution=LAUNCHED, verdict="malicious"))
        self.assertIn(f"<title>ADAPT report - {BUNDLE_NAME} (entry {ENTRY}) - {verdict_class('malicious')}</title>",
                      text)
        self.assertIn(f'<h1>{BUNDLE_NAME} <span class="muted small">multi-file sample, 5 files</span></h1>', text)
        self.assertIn(f'<div class="sub">Entry file: <code>{ENTRY}</code></div>', text)
        self.assertIn(f'<div class="sub mono">SHA-256 (entry file): {fx.SHA256}</div>', text)
        self.assertNotIn(f'<div class="sub mono">SHA-256: {fx.SHA256}</div>', text)

    def test_single_file_header(self):
        text = self.page(single_report())
        self.assertIn(f"<title>ADAPT report - single.exe - {verdict_class('suspicious')}</title>", text)
        self.assertIn("<h1>single.exe</h1>", text)
        self.assertIn(f'<div class="sub mono">SHA-256: {fx.SHA256}</div>', text)
        self.assertNotIn("multi-file sample", text)
        self.assertNotIn("SHA-256 (entry file)", text)

    def test_header_with_one_file_and_missing_name_or_entry(self):
        files = [BundleFile(path=ENTRY, size=10, sha256=fx.SHA256, is_entry=True)]
        rep = bundle_report(bundle=make_bundle(files=files, name="", entry="", skipped=[]), static_bundle=False)
        text = self.page(rep)
        self.assertIn('<h1>Multi-file sample <span class="muted small">multi-file sample, 1 file</span></h1>', text)
        self.assertIn(f'<div class="sub">Entry file: <code>{ENTRY}</code></div>', text)   # falls back to sample
        self.assertIn(NOTICE.format(name="", count="1 file", how=HOW_STATIC), text)

    def test_overview_notice_when_the_entry_was_launched(self):
        text = self.page(bundle_report(execution=LAUNCHED))
        overview = section_html(text, "overview")
        self.assertIn(NOTICE.format(name=BUNDLE_NAME, count="5 files", how=HOW_LAUNCHED), overview)
        self.assertNotIn(HOW_STATIC, text)

    def test_overview_notice_for_static_only_analysis(self):
        text = self.page(bundle_report())
        overview = section_html(text, "overview")
        self.assertIn(NOTICE.format(name=BUNDLE_NAME, count="5 files", how=HOW_STATIC), overview)
        self.assertNotIn(HOW_LAUNCHED, text)

    def test_overview_notice_is_static_when_the_run_was_skipped_or_failed(self):
        for name, execution in (("skipped", SKIPPED_RUN), ("failed", FAILED_LAUNCH),
                                ("no pid", dict(LAUNCHED, root_pid=0))):
            with self.subTest(name):
                rep = bundle_report(execution=execution)
                text = self.page(rep)
                self.assertIn(NOTICE.format(name=BUNDLE_NAME, count="5 files", how=HOW_STATIC), text)
                self.assertFalse(self.view(rep).bundle()["launched"])

    def test_overview_labels_the_sample_as_entry_file(self):
        bundle_overview = section_html(self.page(bundle_report()), "overview")
        single_overview = section_html(self.page(single_report()), "overview")
        sample_box = bundle_overview[bundle_overview.index("<h3>Sample</h3>"):bundle_overview.index("<h3>Hashes</h3>")]
        self.assertIn(kv("Entry file", ENTRY), sample_box)
        self.assertNotIn("<th>Name</th>", sample_box)
        self.assertIn(kv("Name", "single.exe"), single_overview)
        self.assertNotIn("Multi-file sample", single_overview)

    def test_sample_files_intro_says_whether_the_files_were_started(self):
        launched = section_html(self.page(bundle_report(execution=LAUNCHED)), "sample_files")
        static = section_html(self.page(bundle_report()), "sample_files")
        self.assertIn("They were copied to the analysis folder with their folder structure, and the entry file "
                      "(&#9733;) was started with every other file next to it.", launched)
        self.assertIn("When the sample is executed, they are copied to the analysis folder with their folder "
                      "structure and the entry file (&#9733;) is started with every other file next to it.", static)
        self.assertNotIn("When the sample is executed", launched)
        self.assertNotIn("was started with every other file", static)


# --------------------------------------------------------------------------
# the files table
# --------------------------------------------------------------------------

class BundleFilesTableTests(_BundleCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.rep = bundle_report(execution=LAUNCHED)
        cls.ctx, cls.result, cls.text, cls.warnings = cls.render(cls.rep)
        cls.section = section_html(cls.text, "sample_files")

    def test_rendered_without_warnings(self):
        self.assertEqual(self.warnings, [])
        self.assertNotIn("section-error", self.text)

    def test_entry_row_first_then_the_collected_order(self):
        self.assertEqual([path for path, _row in files_rows(self.text)],
                         [ENTRY, "data/config.dat", "version.dll", "lib/helper.dll", "readme.txt"])
        rows = files_rows(self.text)
        self.assertTrue(rows[0][1].startswith('<tr class="entry">'))
        self.assertIn(f"<td>{ENTRY_BADGE} <code>{ENTRY}</code>", rows[0][1])
        for _path, row in rows[1:]:
            self.assertTrue(row.startswith("<tr>"))
            self.assertNotIn("entry-badge", row)
        self.assertEqual(self.section.count("entry-badge"), 1)

    def test_entry_row_points_to_the_main_analysis(self):
        row = row_of(self.text, ENTRY)
        self.assertIn('<span class="muted">the main analysis - see the other sections</span>', row)
        self.assertNotIn("Plugins and details", row)

    def test_entry_detected_by_path_when_the_flag_is_missing(self):
        files = make_files()
        files[1].is_entry = False
        text = self.page(bundle_report(bundle=make_bundle(files=files, entry="SETUP.EXE")))
        rows = files_rows(text)
        self.assertEqual(rows[0][0], ENTRY)
        self.assertTrue(rows[0][1].startswith('<tr class="entry">'))
        self.assertEqual(section_html(text, "sample_files").count("entry-badge"), 1)

    def test_hidden_tag_and_note(self):
        row = row_of(self.text, "version.dll")
        self.assertIn(f'<code>version.dll</code>{HIDDEN_TAG}<div class="muted small">{escape(NOTE)}</div></td>', row)
        for path in (ENTRY, "data/config.dat", "lib/helper.dll", "readme.txt"):
            self.assertNotIn(">hidden</span>", row_of(self.text, path))
        self.assertEqual(self.section.count(HIDDEN_TAG), 1)

    def test_type_size_and_hashes(self):
        row = row_of(self.text, "version.dll")
        self.assertIn('<td>PE32 executable (DLL) Intel 80386<div class="muted small">pe_dll</div></td>', row)
        self.assertIn(f"<td>{human_size(1536)}</td>", row)
        self.assertEqual(human_size(1536), "1.5 KB")
        self.assertIn(f'<td class="mono small"><div>SHA-256 {"3" * 64}{copy_btn("3" * 64)}</div>'
                      f'<div>MD5 {"1" * 32}</div></td>', row)
        readme = row_of(self.text, "readme.txt")
        self.assertIn("<td>12 B</td>", readme)
        self.assertIn(f'<td class="mono small"><div>SHA-256 {"6" * 64}{copy_btn("6" * 64)}</div></td>', readme)
        self.assertIn(f"<td>{human_size(2048)}</td>", row_of(self.text, ENTRY))

    def test_member_findings_sorted_by_severity_with_more_line(self):
        row = row_of(self.text, "version.dll")
        self.assertEqual(_FINDING.findall(row), VERSION_SHOWN)
        self.assertIn('<div class="muted small">... 2 more</div>', row)
        self.assertNotIn("Tail finding", row)

    def test_member_with_few_or_no_findings(self):
        helper = row_of(self.text, "lib/helper.dll")
        self.assertEqual(_FINDING.findall(helper), [("low", "4", "Helper finding")])
        self.assertNotIn("more</div>", helper)
        config = row_of(self.text, "data/config.dat")
        self.assertEqual(_FINDING.findall(config), [])
        self.assertIn('<div class="muted small">no findings</div>', config)
        self.assertNotIn("more</div>", config)

    def test_member_counts_singular_and_plural(self):
        self.assertIn('<div class="muted small">1 IOC, 2 commands, 0 errors</div>', row_of(self.text, "version.dll"))
        self.assertIn('<div class="muted small">0 IOCs, 1 command, 1 error</div>',
                      row_of(self.text, "data/config.dat"))
        self.assertIn('<div class="muted small">2 IOCs, 0 commands, 3 errors</div>',
                      row_of(self.text, "lib/helper.dll"))

    def test_member_details_rows(self):
        expected = [(k, str(escape(v))) for k, v in VERSION_ROWS]
        self.assertEqual(detail_rows(row_of(self.text, "version.dll")), expected)
        self.assertEqual(detail_rows(row_of(self.text, "lib/helper.dll")), HELPER_ROWS)
        self.assertEqual(detail_rows(row_of(self.text, "data/config.dat")), CONFIG_ROWS)

    def test_file_without_own_analysis(self):
        row = row_of(self.text, "readme.txt")
        self.assertIn('<span class="muted">none</span>', row)
        self.assertNotIn("Plugins and details", row)
        self.assertNotIn("IOC", row)

    def test_bundle_view_data(self):
        b = self.view(self.rep).bundle()
        self.assertEqual(b["name"], BUNDLE_NAME)
        self.assertEqual(b["entry"], ENTRY)
        self.assertTrue(b["entry_confident"])
        self.assertEqual(b["file_count"], 5)
        self.assertEqual(b["source"], "folder")
        self.assertTrue(b["launched"])
        self.assertEqual(b["skipped"], [{"path": "big.iso", "reason": SKIP_REASON}])
        by_path = {f["path"]: f for f in b["files"]}
        self.assertIsNone(by_path[ENTRY]["member"])
        self.assertIsNone(by_path["readme.txt"]["member"])
        version = by_path["version.dll"]["member"]
        self.assertEqual(version["rows"], VERSION_ROWS)
        self.assertEqual((version["iocs"], version["commands"], version["errors"]), (1, 2, 0))
        self.assertEqual([f["id"] for f in version["findings"]],
                         ["F-CRIT", "F-EIGHT", "F-HIGH", "F-NONAME", "F-MEDA", "F-MEDB", "F-LOW", "F-INFO",
                          "F-TAIL1", "F-TAIL2"])
        self.assertEqual(by_path["version.dll"]["size_text"], "1.5 KB")
        self.assertTrue(by_path["version.dll"]["hidden"])

    def test_bundle_rows(self):
        self.assertEqual(kv_after(self.section, "Multi-file sample"), [
            ("Name", BUNDLE_NAME), ("Given as", "Folder"), ("Folder", FOLDER), ("Files", "5 (+1 not included)"),
            ("Total size", f"{human_size(TOTAL_SIZE)} ({TOTAL_SIZE} bytes)"), ("Combined SHA-256", BUNDLE_SHA256),
            ("Entry file", ENTRY), ("Why this file", ENTRY_REASON)])
        self.assertEqual(human_size(TOTAL_SIZE), "7.8 KB")

    def test_uncertain_entry_is_flagged(self):
        section = section_html(self.page(bundle_report(bundle=make_bundle(entry_confident=False))), "sample_files")
        self.assertIn(kv("Entry file", f"{ENTRY} (uncertain - check that this is the file to start)"), section)

    def test_static_analysis_rows(self):
        self.assertEqual(kv_after(self.section, "Static analysis of the other files"), [
            ("Files analysed", "4 of 5 (including the entry file)"), ("Plugins", "hashes, pe, strings"),
            ("Signatures", "yes")])
        rep = bundle_report()
        rep.static["bundle"].update({"plugins": [], "signatures": False, "files": 0})
        section = section_html(self.page(rep), "sample_files")
        self.assertEqual(kv_after(section, "Static analysis of the other files"), [
            ("Files analysed", "4 of 5 (including the entry file)"), ("Plugins", "every static plugin"),
            ("Signatures", "no")])

    def test_no_static_rows_without_static_bundle(self):
        text = self.page(bundle_report(static_bundle=False))
        section = section_html(text, "sample_files")
        self.assertNotIn("<h3>Static analysis of the other files</h3>", section)
        for path in ("data/config.dat", "version.dll", "lib/helper.dll", "readme.txt"):
            self.assertIn('<span class="muted">none</span>', row_of(text, path))

    def test_more_line_only_after_eight_findings(self):
        members = make_members()
        members["version.dll"]["findings"] = [dict(f) for f in VERSION_FINDINGS[:8]]
        row = row_of(self.page(bundle_report(members=members)), "version.dll")
        self.assertEqual(len(_FINDING.findall(row)), 8)
        self.assertNotIn("more</div>", row)
        members["version.dll"]["findings"] = [dict(f) for f in VERSION_FINDINGS[:9]]
        row = row_of(self.page(bundle_report(members=members)), "version.dll")
        self.assertEqual(len(_FINDING.findall(row)), 8)
        self.assertIn('<div class="muted small">... 1 more</div>', row)

    def test_member_keys_match_case_insensitively(self):
        members = {k.upper(): v for k, v in make_members().items()}
        text = self.page(bundle_report(members=members))
        self.assertEqual(_FINDING.findall(row_of(text, "version.dll")), VERSION_SHOWN)
        self.assertIn("Helper finding", row_of(text, "lib/helper.dll"))


# --------------------------------------------------------------------------
# archive, skipped files, execution
# --------------------------------------------------------------------------

class BundleArchiveAndSkippedTests(_BundleCase):
    def archive_rows(self, password: str) -> list[tuple[str, str]]:
        return [("Archive", "invoice_pack.zip"), ("Path", ARCHIVE_PATH), ("Size", f"{human_size(9000)} (9000 bytes)"),
                ("MD5", "7" * 32), ("SHA-1", "8" * 40), ("SHA-256", "a" * 64), ("Password", password),
                ("Files unpacked", "5")]

    def test_zip_archive_without_password(self):
        section = section_html(self.page(bundle_report(archive=archive_info(""))), "sample_files")
        self.assertIn("<h3>ZIP archive</h3>", section)
        self.assertEqual(kv_after(section, "ZIP archive"), self.archive_rows("none (not encrypted)"))
        rows = kv_after(section, "Multi-file sample")
        self.assertIn(("Given as", "ZIP archive"), rows)
        self.assertIn(("Unpacked to", UNPACKED), rows)
        self.assertNotIn("Folder", [k for k, _v in rows])

    def test_zip_archive_with_password(self):
        section = section_html(self.page(bundle_report(archive=archive_info("infected"))), "sample_files")
        self.assertEqual(kv_after(section, "ZIP archive"), self.archive_rows("infected"))
        self.assertNotIn("none (not encrypted)", section)

    def test_folder_bundle_has_no_archive_rows(self):
        section = section_html(self.page(bundle_report()), "sample_files")
        self.assertNotIn("<h3>ZIP archive</h3>", section)
        self.assertNotIn("<th>Password</th>", section)
        self.assertNotIn("<th>Unpacked to</th>", section)

    def test_other_sources_use_their_titles(self):
        for source, title in (("files", "Selected files"), ("image", "Disk image"), ("custom", "custom")):
            with self.subTest(source):
                section = section_html(self.page(bundle_report(bundle=make_bundle(source=source))), "sample_files")
                self.assertIn(("Given as", title), kv_after(section, "Multi-file sample"))
                self.assertIn(("Folder", FOLDER), kv_after(section, "Multi-file sample"))

    def test_skipped_files_table(self):
        section = section_html(self.page(bundle_report()), "sample_files")
        self.assertIn('<h3>Not included <span class="cnt">1</span></h3>', section)
        self.assertIn('<table class="data bundle-skipped"', section)
        self.assertIn(f"<tr><td><code>big.iso</code></td><td>{escape(SKIP_REASON)}</td></tr>", section)

    def test_skipped_entries_without_reason_and_junk_entries(self):
        skipped = [{"path": "a.bin"}, "junk", None, {"path": "b.bin", "reason": ""}, {"path": "c.bin", "reason": "x"}]
        _ctx, _r, text, warnings = self.render(bundle_report(bundle=make_bundle(skipped=skipped)))
        self.assertEqual(warnings, [])
        section = section_html(text, "sample_files")
        self.assertIn('<h3>Not included <span class="cnt">3</span></h3>', section)
        self.assertIn("<tr><td><code>a.bin</code></td><td>skipped</td></tr>", section)
        self.assertIn("<tr><td><code>b.bin</code></td><td>skipped</td></tr>", section)
        self.assertIn("<tr><td><code>c.bin</code></td><td>x</td></tr>", section)
        self.assertIn(("Files", "5 (+3 not included)"), kv_after(section, "Multi-file sample"))

    def test_no_skipped_table_without_skipped_files(self):
        section = section_html(self.page(bundle_report(bundle=make_bundle(skipped=[]))), "sample_files")
        self.assertNotIn("Not included", section)
        self.assertNotIn("bundle-skipped", section)
        self.assertIn(("Files", "5"), kv_after(section, "Multi-file sample"))


class BundleExecutionTests(_BundleCase):
    def test_execution_rows_after_a_launch(self):
        rep = bundle_report(execution=LAUNCHED)
        expected = [("Method", "direct"), ("Why this method", "the entry file is a Windows executable"),
                    ("Entry file", ENTRY), ("Disk image mounted at", "E:\\"),
                    ("Command line", '"C:\\analysis\\invoice_pack\\Setup.exe"'),
                    ("Working directory", "C:\\analysis\\invoice_pack"), ("Root PID", "4242"),
                    ("Launched", "2026-12-01T10:00:00Z"),
                    ("Notes", "copied 5 files with their folder structure; the hidden attribute was restored")]
        self.assertEqual(self.view(rep).execution(), {"ran": True, "skipped": "", "rows": expected})
        part = execution_part(self.page(rep))
        for key, value in expected:
            self.assertIn(kv(key, value), part)
        self.assertNotIn("<th>Error</th>", part)
        self.assertNotIn("<th>Launcher</th>", part)
        self.assertNotIn(STATIC_ONLY, part)
        self.assertNotIn("Dynamic analysis was skipped", part)

    def test_execution_rows_when_the_run_was_skipped_with_a_plan(self):
        rep = bundle_report(execution=SKIPPED_RUN)
        expected = [("Method", "open_with"), ("Why this method", "no program is registered for .dat files"),
                    ("Entry file", "data/config.dat"), ("Disk image mounted at", "F:\\"),
                    ("Notes", "the launch plan was kept for reference")]
        self.assertEqual(self.view(rep).execution(),
                         {"ran": False, "skipped": "the entry file type cannot be started", "rows": expected})
        part = execution_part(self.page(rep))
        self.assertIn('<p class="muted">Dynamic analysis was skipped: the entry file type cannot be started</p>', part)
        for key, value in expected:
            self.assertIn(kv(key, value), part)
        self.assertNotIn("<th>Root PID</th>", part)
        self.assertNotIn(STATIC_ONLY, part)

    def test_failed_launch_shows_the_error(self):
        rep = bundle_report(execution=FAILED_LAUNCH)
        view = self.view(rep)
        self.assertFalse(view.execution()["ran"])
        self.assertIn(("Error", "CreateProcess failed: access denied"), view.execution()["rows"])
        part = execution_part(self.page(rep))
        self.assertIn(kv("Error", "CreateProcess failed: access denied"), part)
        self.assertIn(kv("Method", "direct"), part)

    def test_static_only_analysis(self):
        rep = bundle_report()
        self.assertEqual(self.view(rep).execution(), {"ran": False, "skipped": "", "rows": []})
        self.assertIn(STATIC_ONLY, execution_part(self.page(rep)))

    def test_damaged_execution_data(self):
        for name, execution in (("list notes", dict(LAUNCHED, notes="not a list")),
                                ("junk times", dict(LAUNCHED, launch_time="x", end_time="y")),
                                ("skipped junk", {"skipped": 1, "reason": None, "notes": [None, 3]})):
            with self.subTest(name):
                rep = bundle_report(execution=execution)
                self.view(rep).execution()
                _ctx, _r, text, warnings = self.render(rep)
                self.assertEqual(warnings, [])
                self.assertIn('<section id="sample_files" class="sec">', text)
        rep = bundle_report()
        rep.dynamic = {"execution": "started"}
        self.assertEqual(self.view(rep).execution(), {"ran": False, "skipped": "", "rows": []})


# --------------------------------------------------------------------------
# per-file rules
# --------------------------------------------------------------------------

class BundleRulesTagTests(_BundleCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.text = cls.page(bundle_report())

    def test_per_file_rules_carry_a_file_tag(self):
        for name, rel in (("bundle_version_dll", "version.dll"), ("sigma_one", "version.dll"),
                          ("sigma_two", "VERSION.DLL"), ("snort_cfg", "data/config.dat")):
            with self.subTest(name):
                chunk = rule_chunk(self.text, name)
                self.assertIn(f"<strong>{name}</strong>\n{FILE_TAG.format(rel)}", chunk)
        self.assertEqual(section_html(self.text, "rules").count("Generated from this file of the multi-file sample"),
                         4)

    def test_rule_of_the_entry_has_no_tag(self):
        self.assertNotIn("file: ", rule_chunk(self.text, "main_rule"))

    def test_junk_extra_values_do_not_break_the_rules(self):
        rep = bundle_report()
        rep.rules = [GeneratedRule(rule_type="yara", name="str_extra", content="rule a { condition: true }",
                                   extra="version.dll"),
                     GeneratedRule(rule_type="yara", name="none_extra", content="rule b { condition: true }",
                                   extra=None),
                     GeneratedRule(rule_type="yara", name="int_extra", content="rule c { condition: true }", extra=7),
                     GeneratedRule(rule_type="yara", name="empty_file", content="rule d { condition: true }",
                                   extra={"bundle_file": ""}),
                     GeneratedRule(rule_type="", name="no_type", content="rule e { condition: true }",
                                   extra={"bundle_file": "lib/helper.dll"})]
        _ctx, _r, text, warnings = self.render(rep)
        self.assertEqual(warnings, [])
        self.assertNotIn("section-error", text)
        for name in ("str_extra", "none_extra", "int_extra", "empty_file"):
            self.assertNotIn("file: ", rule_chunk(text, name))
        self.assertIn(FILE_TAG.format("lib/helper.dll"), rule_chunk(text, "no_type"))
        # only the rule that names a file is counted for that file ("rule" when it has no type)
        self.assertEqual(dict(detail_rows(row_of(text, "lib/helper.dll"))).get("Rules"), "1 rule")
        self.assertNotIn("Rules", dict(detail_rows(row_of(text, "version.dll"))))


# --------------------------------------------------------------------------
# escaping
# --------------------------------------------------------------------------

def p(tag: str) -> str:
    """A field value carrying every XSS payload (plus a template-injection probe)."""
    return f"{tag}{fx.XSS_ALL}{fx.XSS_TEMPLATE}"


def xss_report() -> AnalysisReport:
    member_rel = p("member.dll")
    files = [BundleFile(path=p("entry"), size=20, sha256=p("entry-sha"), md5=p("entry-md5"), file_type=p("entry-type"),
                        category=p("entry-cat"), is_entry=True),
             BundleFile(path=member_rel, size=30, sha256=p("member-sha"), md5=p("member-md5"),
                        file_type=p("member-type"), category=p("member-cat"), hidden=True, note=p("member-note"),
                        analysed=True),
             BundleFile(path=p("plain"), size=5)]
    bundle = SampleBundle(name=p("bundle-name"), root=p("root"), entry=p("entry"), entry_reason=p("entry-reason"),
                          entry_confident=False, files=files, file_count=3, total_size=55, sha256=p("combined"),
                          skipped=[{"path": p("skip-path"), "reason": p("skip-reason")}], source="archive",
                          archive={"name": p("arch-name"), "path": p("arch-path"), "size": 10, "md5": p("arch-md5"),
                                   "sha1": p("arch-sha1"), "sha256": p("arch-sha256"), "password_used": p("password"),
                                   "files": p("arch-files")})
    members = {member_rel: {
        "findings": [{"id": p("finding-id"), "name": p("finding-name"), "severity": 7},
                     {"id": p("finding-id-only"), "name": "", "severity": 3}],
        "iocs": 1, "commands": 1, "errors": 1,
        "plugins": {p("plugin"): p("plugin-status")},
        "signatures": {p("signature"): "error", "sig_ok": p("signature-status")},
        "pe": {"is_dll": True, "dll_name": p("dll-name"), "imports": [p("import")], "exports": 3,
               "forwarded_exports": 1, "forward_targets": [p("forward")], "signed": True, "signers": [p("signer")]}}}
    rep = AnalysisReport(sample=Sample(path=p("sample-path"), name=p("entry"), sha256=fx.SHA256))
    rep.bundle = bundle
    rep.static = {"bundle": {"files": 3, "analysed": 2, "plugins": [p("static-plugin")], "signatures": True,
                             "members": members}}
    rep.dynamic = {"execution": {"method": p("method"), "method_reason": p("method-reason"), "entry": p("ex-entry"),
                                 "container": p("container"), "command_line": p("command-line"), "cwd": p("cwd"),
                                 "root_pid": 77, "launch_time_iso": p("launched"),
                                 "notes": [p("note-one"), p("note-two")], "error": p("ex-error")}}
    rep.rules = [GeneratedRule(rule_type="yara", name=p("rule-name"), content="rule x { condition: true }",
                               extra={"bundle_file": member_rel})]
    return rep


XSS_TAGS = ("entry", "entry-sha", "entry-md5", "entry-type", "entry-cat", "member.dll", "member-sha", "member-md5",
            "member-type", "member-cat", "member-note", "plain", "bundle-name", "root", "entry-reason", "combined",
            "skip-path", "skip-reason", "arch-name", "arch-path", "arch-md5", "arch-sha1", "arch-sha256", "password",
            "arch-files", "finding-name", "finding-id-only", "plugin", "plugin-status", "signature",
            "signature-status", "dll-name", "import", "forward", "signer", "static-plugin", "method", "method-reason",
            "ex-entry", "container", "command-line", "cwd", "launched", "note-one", "note-two", "ex-error",
            "rule-name")


class BundleXssTests(_BundleCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.ctx, cls.result, cls.text, cls.warnings = cls.render(xss_report())

    def test_no_injected_markup(self):
        self.assert_safe_page(self.text, Path(self.ctx.output_dir))

    def test_rendered_without_warnings(self):
        self.assertEqual(self.warnings, [])
        self.assertNotIn("section-error", self.text)
        self.assertIn('<section id="sample_files" class="sec">', self.text)

    def test_every_bundle_field_rendered_as_text(self):
        for tag in XSS_TAGS:
            with self.subTest(tag):
                self.assertIn(str(escape(p(tag))), self.text)
        self.assertIn(fx.XSS_TEMPLATE, self.text)

    def test_payload_values_in_the_files_table(self):
        rows = files_rows(self.text)
        self.assertEqual([path for path, _row in rows], [str(escape(p("entry"))), str(escape(p("member.dll"))),
                                                          str(escape(p("plain")))])
        member_row = rows[1][1]
        self.assertIn(HIDDEN_TAG, member_row)
        self.assertEqual([name for _cls, _sev, name in _FINDING.findall(member_row)],
                         [str(escape(p("finding-name"))), str(escape(p("finding-id-only")))])
        self.assertIn(f"Rules</th><td>1 yara</td>", member_row)
        self.assertIn(FILE_TAG.format(escape(p("member.dll"))), section_html(self.text, "rules"))

    def test_title_and_header_escaped(self):
        title = re.search(r"<title>(.*?)</title>", self.text, re.S).group(1)
        self.assertEqual(title, f"ADAPT report - {escape(p('bundle-name'))} (entry {escape(p('entry'))}) - unknown")
        self.assertIn(f"<h1>{escape(p('bundle-name'))} <span", self.text)


# --------------------------------------------------------------------------
# warnings and damaged data
# --------------------------------------------------------------------------

class BundleNoWarningTests(_BundleCase):
    def test_valid_bundles_render_without_warnings(self):
        variants = {
            "launched folder": bundle_report(execution=LAUNCHED),
            "static only": bundle_report(),
            "zip without password": bundle_report(archive=archive_info("")),
            "zip with password, skipped run": bundle_report(archive=archive_info("infected"), execution=SKIPPED_RUN),
            "failed launch": bundle_report(execution=FAILED_LAUNCH),
            "uncertain entry": bundle_report(bundle=make_bundle(entry_confident=False)),
            "no static bundle, no rules": bundle_report(static_bundle=False, rules=False),
            "selected files": bundle_report(bundle=make_bundle(source="files")),
        }
        for name, rep in variants.items():
            with self.subTest(name):
                ctx, _result, text, warnings = self.render(rep)
                self.assertEqual(warnings, [])
                self.assertNotIn("section-error", text)
                self.assertNotIn("could not be rendered", text)
                self.assert_safe_page(text, Path(ctx.output_dir))

    def test_warnings_are_captured(self):
        """Sanity check of the log capture used above: a failing bundle view is reported as a warning."""
        with mock.patch.object(ReportView, "_build_bundle", side_effect=RuntimeError("boom")):
            ctx, _result, text, warnings = self.render(bundle_report(execution=LAUNCHED))
        self.assertIn("HTML report: the files of the multi-file sample could not be listed: boom", warnings)
        # the page is still written - as a single-file report
        self.assertNotIn('id="sample_files"', text)
        self.assertNotIn('href="#sample_files"', text)
        self.assertIn(f"<title>ADAPT report - {ENTRY} - malicious</title>", text)
        self.assert_safe_page(text, Path(ctx.output_dir))


class BundleDamagedDataTests(_BundleCase):
    def degrade(self, rep: AnalysisReport, *, section: Optional[bool] = True, quiet: bool = True) -> str:
        """Render ``rep``; the page must be complete and safe. Returns the HTML."""
        ctx, result, text, warnings = self.render(rep)
        self.assertEqual(result, [str(Path(ctx.output_dir) / "report.html")])
        if quiet:
            self.assertEqual(warnings, [])
        self.assertNotIn("section-error", text)
        self.assertIn("</html>", text)
        self.assert_safe_page(text, Path(ctx.output_dir))
        if section is not None:
            self.assertEqual('<section id="sample_files" class="sec">' in text, section)
        return text

    def test_junk_field_types_in_the_bundle(self):
        bundle = SampleBundle(name=123, root=None, entry=None, entry_reason=["x"], entry_confident="no",
                              files="abc", file_count="many", total_size="huge", sha256=None, skipped="nope",
                              source=None, archive="zip")
        text = self.degrade(bundle_report(bundle=bundle, static_bundle=False, rules=False))
        section = section_html(text, "sample_files")
        self.assertIn('<a href="#sample_files" class="empty"><span>Sample files</span><span class="cnt">0</span></a>',
                      text)
        self.assertIn('<p class="empty">No file list was recorded.</p>', section)
        self.assertIn(("Given as", "Folder"), kv_after(section, "Multi-file sample"))
        self.assertNotIn("<h3>ZIP archive</h3>", section)
        self.assertIn('<h1>123 <span class="muted small">multi-file sample, 0 files</span></h1>', text)

    def test_junk_file_entries(self):
        files = [BundleFile(path=ENTRY, is_entry=True), "junk", None, 42,
                 {"path": "loose.dll", "size": "big", "hidden": 1}, BundleFile(path=None, size=None)]
        text = self.degrade(bundle_report(bundle=make_bundle(files=files, file_count=0, total_size=0)))
        paths = [path for path, _row in files_rows(text)]
        self.assertEqual(paths, [ENTRY, "loose.dll", ""])
        self.assertIn(NAV_LINK.format(3), text)
        self.assertIn(HIDDEN_TAG, row_of(text, "loose.dll"))
        self.assertIn("<td></td>", row_of(text, "loose.dll"))       # no size text for "big"

    def test_damaged_static_bundle(self):
        variants = {
            "static.bundle list": ["junk"],
            "static.bundle str": "junk",
            "members list": {"files": 5, "analysed": 4, "members": ["version.dll"]},
            "members str": {"files": "x", "analysed": None, "plugins": "pe", "signatures": "maybe",
                            "members": "version.dll"},
            "member values junk": {"members": {"version.dll": "junk", "data/config.dat": None,
                                               "lib/helper.dll": 42}},
        }
        for name, static_bundle in variants.items():
            with self.subTest(name):
                rep = bundle_report()
                rep.static = {"bundle": static_bundle}
                text = self.degrade(rep)
                for path in ("data/config.dat", "version.dll", "lib/helper.dll", "readme.txt"):
                    self.assertIn('<span class="muted">none</span>', row_of(text, path))

    def test_static_bundle_rows_with_junk_values(self):
        rep = bundle_report()
        rep.static = {"bundle": {"files": "x", "analysed": None, "plugins": "pe", "signatures": "maybe",
                                 "members": {}}}
        section = section_html(self.degrade(rep), "sample_files")
        self.assertEqual(kv_after(section, "Static analysis of the other files"), [
            ("Files analysed", "0 of 5 (including the entry file)"), ("Plugins", "every static plugin"),
            ("Signatures", "yes")])

    def test_damaged_member_entries(self):
        members = {
            "version.dll": {"findings": "lots", "iocs": "many", "commands": None, "errors": [1],
                            "plugins": ["pe"], "signatures": "ok", "pe": "PE32"},
            # non-dict findings are dropped; junk severities are shown as "info 0" (clamped above 10)
            "data/config.dat": {"findings": ["x", 3, None, {"severity": "high"},
                                             {"name": "Null severity", "severity": None},
                                             {"id": "ONLY-ID", "severity": 12},
                                             {"id": "STR-SEV", "name": "String severity", "severity": "7"}]},
            "lib/helper.dll": {"pe": {"is_dll": "yes", "imports": 5, "exports": "many", "forwarded_exports": "x",
                                      "forward_targets": "abc", "signed": 1, "signers": 7}},
        }
        text = self.degrade(bundle_report(members=members))
        version = row_of(text, "version.dll")
        self.assertIn('<div class="muted small">no findings</div>', version)
        self.assertIn('<div class="muted small">0 IOCs, 0 commands, 0 errors</div>', version)
        self.assertEqual(detail_rows(version), [("Rules", "2 sigma, 1 yara")])
        config = row_of(text, "data/config.dat")
        self.assertEqual(_FINDING.findall(config), [("critical", "12", "ONLY-ID"), ("high", "7", "String severity"),
                                                    ("info", "0", ""), ("info", "0", "Null severity")])
        helper = row_of(text, "lib/helper.dll")
        self.assertEqual(detail_rows(helper), [("PE", "DLL"), ("Exports", "many (x forwarded)"), ("Signed", "yes")])

    # Regression: a member finding without a severity used to replace the whole section by "could not be rendered".
    def test_member_finding_without_a_severity_key(self):
        members = make_members()
        members["data/config.dat"]["findings"] = [{"id": "NO-SEV", "name": "No severity"}, {}]
        text = self.degrade(bundle_report(members=members))
        self.assertEqual(_FINDING.findall(row_of(text, "data/config.dat")),
                         [("info", "0", ""), ("info", "0", "No severity")])

    def test_bundle_without_files(self):
        text = self.degrade(bundle_report(bundle=SampleBundle(name="empty_pack", root=FOLDER), static_bundle=False))
        self.assertIn('<a href="#sample_files" class="empty"><span>Sample files</span><span class="cnt">0</span></a>',
                      text)
        self.assertIn('<p class="empty">No file list was recorded.</p>', section_html(text, "sample_files"))
        self.assertIn('<h1>empty_pack <span class="muted small">multi-file sample, 0 files</span></h1>', text)

    def test_bundle_as_plain_dict(self):
        rep = bundle_report(static_bundle=False, rules=False)
        rep.bundle = {"name": "dict_pack", "root": FOLDER, "entry": ENTRY,
                      "files": [{"path": ENTRY, "is_entry": True}, {"path": "x.dll"}]}
        text = self.degrade(rep)
        self.assertEqual([path for path, _row in files_rows(text)], [ENTRY, "x.dll"])
        self.assertIn(NAV_LINK.format(2), text)

    def test_non_dict_bundle_values_render_a_single_file_report(self):
        for value in ("garbage", [], 0, ["a", "b"]):
            with self.subTest(value=value):
                data = bundle_report().to_dict()
                data["bundle"] = value
                rep = AnalysisReport.from_dict(data)
                text = self.degrade(rep, section=False)
                self.assertNotIn('href="#sample_files"', text)
                self.assertIn(f"<h1>{ENTRY}</h1>", text)

    def test_round_trip_through_report_json(self):
        rep = bundle_report(archive=archive_info("infected"), execution=LAUNCHED)
        loaded = AnalysisReport.from_dict(json.loads(rep.to_json()))
        self.assertIsInstance(loaded.bundle, SampleBundle)
        original, again = self.page(rep), self.page(loaded)
        self.assertEqual(files_rows(again), files_rows(original))
        self.assertEqual(section_html(again, "sample_files"), section_html(original, "sample_files"))


# --------------------------------------------------------------------------
# batch summary.html
# --------------------------------------------------------------------------

class BundleBatchSummaryTests(_BundleCase):
    def summary(self, reports: list[AnalysisReport]):
        batch = self.out_dir()
        contexts = []
        for i, rep in enumerate(reports, 1):
            out = batch / f"s{i}"
            out.mkdir(parents=True, exist_ok=True)
            contexts.append(fx.make_ctx(rep, out, self.cfg))
        with captured_logs() as records:
            result = HtmlReport(self.cfg).write_batch(contexts, str(batch))
        text = (batch / "summary.html").read_text(encoding="utf-8")
        return batch, result, text, warnings_of(records)

    def test_multi_file_line_only_for_the_bundle(self):
        batch, result, text, warnings = self.summary([bundle_report(), single_report()])
        self.assertEqual(warnings, [])
        self.assertEqual(result, [str(batch / "summary.html")])
        self.assertIn(f'<td><strong>{BUNDLE_NAME}</strong><div class="muted small">multi-file sample: 5 files, entry '
                      f'{ENTRY}</div><div class="mono small">{fx.SHA256}</div>', text)
        self.assertIn(f'<td><strong>single.exe</strong><div class="mono small">{fx.SHA256}</div>', text)
        self.assertEqual(text.count("multi-file sample:"), 1)
        self.assert_safe_page(text, batch)

    def test_singular_file_count_and_entry_fallback(self):
        files = [BundleFile(path=ENTRY, size=10, sha256=fx.SHA256, is_entry=True)]
        rep = bundle_report(bundle=make_bundle(files=files, file_count=0, entry=""))
        _batch, _result, text, warnings = self.summary([rep])
        self.assertEqual(warnings, [])
        self.assertIn(f'<div class="muted small">multi-file sample: 1 file, entry {ENTRY}</div>', text)

    def test_bundle_fields_escaped(self):
        rep = bundle_report(bundle=make_bundle(name=p("bundle-name"), entry=p("entry")))
        batch, _result, text, warnings = self.summary([rep])
        self.assertEqual(warnings, [])
        self.assert_safe_page(text, batch)
        self.assertIn(f"<strong>{escape(p('bundle-name'))}</strong>", text)
        self.assertIn(f"multi-file sample: 5 files, entry {escape(p('entry'))}</div>", text)

    # Regression: a damaged "bundle" value used to drop the sample from summary.html (AttributeError).
    def test_damaged_bundle_value_keeps_the_sample_in_the_summary(self):
        data = single_report().to_dict()
        data["bundle"] = "garbage"
        rep = AnalysisReport.from_dict(data)
        self.assertIsNone(rep.bundle)                   # from_dict drops a damaged optional section
        _batch, _result, text, warnings = self.summary([rep, bundle_report()])
        self.assertEqual(warnings, [])
        self.assertIn("<strong>single.exe</strong>", text)

    def test_damaged_bundle_value_set_in_memory_lists_the_sample_as_one_file(self):
        rep = single_report()
        rep.bundle = "garbage"
        _batch, _result, text, warnings = self.summary([rep, bundle_report()])
        self.assertEqual(warnings, [])
        self.assertIn("<strong>single.exe</strong>", text)


# --------------------------------------------------------------------------
# summary.json
# --------------------------------------------------------------------------

class BundleJsonSummaryTests(_BundleCase):
    def summary(self, rep: AnalysisReport) -> dict:
        return JsonReport.summary(fx.make_ctx(rep, self.out_dir(), self.cfg))

    def test_bundle_key_for_a_multi_file_sample(self):
        s = self.summary(bundle_report(execution=LAUNCHED))
        self.assertEqual(s["bundle"], {
            "name": BUNDLE_NAME, "source": "folder", "file_count": 5, "entry": ENTRY, "entry_reason": ENTRY_REASON,
            "sha256": BUNDLE_SHA256,
            "files": [{"path": "data/config.dat", "sha256": "f" * 64, "is_entry": False},
                      {"path": ENTRY, "sha256": fx.SHA256, "is_entry": True},
                      {"path": "version.dll", "sha256": "3" * 64, "is_entry": False},
                      {"path": "lib/helper.dll", "sha256": "5" * 64, "is_entry": False},
                      {"path": "readme.txt", "sha256": "6" * 64, "is_entry": False}]})
        # "sample" still describes the entry file
        self.assertEqual(s["sample"]["name"], ENTRY)
        self.assertEqual(s["sample"]["sha256"], fx.SHA256)
        json.dumps(s)

    def test_archive_source_and_file_count_fallback(self):
        rep = bundle_report(bundle=make_bundle(archive=archive_info("infected"), file_count=0))
        s = self.summary(rep)
        self.assertEqual(s["bundle"]["source"], "archive")
        self.assertEqual(s["bundle"]["file_count"], 5)

    def test_no_bundle_key_for_a_single_file(self):
        s = self.summary(single_report())
        self.assertNotIn("bundle", s)
        self.assertNotIn("execution", s)
        self.assertEqual(s["sample"]["name"], "single.exe")

    def test_execution_key_when_a_method_was_chosen(self):
        self.assertEqual(self.summary(bundle_report(execution=LAUNCHED))["execution"],
                         {"method": "direct", "method_reason": "the entry file is a Windows executable",
                          "skipped": False})
        self.assertEqual(self.summary(bundle_report(execution=SKIPPED_RUN))["execution"],
                         {"method": "open_with", "method_reason": "no program is registered for .dat files",
                          "skipped": True})

    def test_no_execution_key_without_a_method(self):
        for name, dynamic in (("static only", {}), ("no method", {"execution": {"root_pid": 5}}),
                              ("empty method", {"execution": {"method": "", "skipped": True}}),
                              ("junk execution", {"execution": "direct"}), ("junk dynamic", ["x"])):
            with self.subTest(name):
                rep = bundle_report()
                rep.dynamic = dynamic
                s = self.summary(rep)
                self.assertNotIn("execution", s)
                self.assertIn("bundle", s)

    def test_execution_key_does_not_depend_on_the_bundle(self):
        s = self.summary(single_report(execution=LAUNCHED))
        self.assertEqual(s["execution"]["method"], "direct")
        self.assertNotIn("bundle", s)

    def test_write_produces_summary_json_with_the_bundle(self):
        rep = bundle_report(archive=archive_info(""), execution=LAUNCHED)
        out = self.out_dir()
        ctx = fx.make_ctx(rep, out, self.cfg)
        written = JsonReport(self.cfg).write(ctx)
        self.assertEqual(written, [str(out / "report.json"), str(out / "summary.json")])
        summary = json.loads((out / "summary.json").read_text(encoding="utf-8"))
        self.assertEqual(summary["bundle"]["name"], BUNDLE_NAME)
        self.assertEqual(summary["bundle"]["file_count"], 5)
        self.assertEqual(summary["execution"]["method"], "direct")
        loaded = AnalysisReport.load(str(out / "report.json"))
        self.assertIsInstance(loaded.bundle, SampleBundle)
        self.assertEqual(loaded.bundle, rep.bundle)
        self.assertEqual(loaded.static["bundle"]["members"]["version.dll"]["pe"]["forwarded_exports"], 16)

    # Regression: a damaged "bundle" value used to stop summary.json from being written (AttributeError).
    def test_damaged_bundle_value_does_not_break_the_summary(self):
        data = single_report().to_dict()
        data["bundle"] = "garbage"
        rep = AnalysisReport.from_dict(data)
        s = self.summary(rep)
        self.assertNotIn("bundle", s)

    def test_bundle_set_in_memory_as_garbage_or_as_a_plain_dict(self):
        rep = single_report()
        rep.bundle = "garbage"
        self.assertNotIn("bundle", self.summary(rep))
        rep.bundle = {"name": "dict_pack", "entry": "a.exe",
                      "files": [{"path": "a.exe", "is_entry": True}, {"path": "b.dll"}, "junk"]}
        self.assertEqual(self.summary(rep)["bundle"], {
            "name": "dict_pack", "source": "", "file_count": 2, "entry": "a.exe", "entry_reason": "", "sha256": "",
            "files": [{"path": "a.exe", "sha256": "", "is_entry": True},
                      {"path": "b.dll", "sha256": "", "is_entry": False}]})


if __name__ == "__main__":
    unittest.main()
