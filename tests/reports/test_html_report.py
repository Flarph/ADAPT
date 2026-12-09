"""Tests for the ``html_report`` reporter (report.html and the batch summary.html).

Every user-controlled field of the synthetic report carries an XSS payload; the
generated page is parsed with ``html.parser`` and must contain only the markup
produced by the templates (one nonce-protected script, no event handlers, no
foreign tags, relative links only).
"""

from __future__ import annotations

import contextlib
import logging
import re
import shutil
import sys
import unittest
from pathlib import Path
from unittest import mock

from markupsafe import escape

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _report_fixtures as fx  # noqa: E402

from adapt.core import paths  # noqa: E402
from adapt.core.models import AnalysisReport, RegistryEvent  # noqa: E402
from adapt.plugins.reports import _common as common  # noqa: E402
from adapt.plugins.reports import html_report as hr  # noqa: E402
from adapt.plugins.reports._html_view import ReportView  # noqa: E402
from adapt.plugins.reports.html_report import HtmlReport  # noqa: E402

#: sections every report has (the ones in SECTION_CONDITIONS only appear when they apply)
SECTION_IDS = [sid for sid, _title in hr.SECTIONS if sid not in hr.SECTION_CONDITIONS]
FOREIGN_TAGS = ("svg", "iframe", "object", "embed", "form", "base", "link", "textarea", "template", "math", "frame")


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


def render(rep: AnalysisReport, out_dir: Path, cfg=None):
    """Write report.html for ``rep`` and return (ctx, result, html text, warnings)."""
    cfg = cfg or fx.config()
    ctx = fx.make_ctx(rep, out_dir, cfg)
    with captured_logs() as records:
        result = HtmlReport(cfg).write(ctx)
    text = (out_dir / "report.html").read_text(encoding="utf-8")
    return ctx, result, text, warnings_of(records)


class PageAssertions(unittest.TestCase):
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


class XssReportTests(PageAssertions):
    @classmethod
    def setUpClass(cls):
        cls.tmp = fx.temp_dir("html")
        cls.rep = fx.xss_report(cls.tmp)
        cls.ctx, cls.result, cls.text, cls.warnings = render(cls.rep, cls.tmp)
        cls.ins = fx.inspect_html(cls.text)

    @classmethod
    def tearDownClass(cls):
        fx.cleanup(cls.tmp)

    def test_no_injected_markup(self):
        self.assertEqual(self.warnings, [], "no section / block may fail on hostile data")
        self.assert_safe_page(self.text, self.tmp)

    def test_payloads_rendered_as_text(self):
        pre = "\n".join(self.ins.pre_texts)
        self.assertIn(fx.XSS_SCRIPT, pre)  # command lines / decoded scripts / rule content in <pre>
        self.assertIn(fx.XSS_TEXTAREA, pre)
        self.assertIn("&lt;/pre&gt;&lt;script&gt;alert(1)&lt;/script&gt;", self.text)
        self.assertIn(str(escape(self.rep.sample.name)), self.text)
        self.assertIn(str(escape(fx.XSS_IMG)), self.text)
        self.assertIn(str(escape(fx.XSS_COMMENT)), self.text)
        # template syntax inside data is never evaluated
        self.assertIn(str(escape(fx.XSS_TEMPLATE)), self.text)

    def test_return_value_and_shared_key(self):
        path = str(self.tmp / "report.html")
        self.assertEqual(self.result, [path])
        self.assertEqual(self.ctx.shared["html_report"], path)
        self.assertFalse((self.tmp / "report.html.tmp").exists())

    def test_all_sections_and_navigation(self):
        for sid in SECTION_IDS:
            self.assertIn(sid, self.ins.ids)
            self.assertIn("#" + sid, self.ins.hrefs)
        self.assertNotIn("section-error", self.text)

    def test_overview(self):
        for value in (fx.MD5, fx.SHA1, fx.SHA256, "f" * 32, str(escape("96:ADAPTTest" + fx.XSS_IMG)), "deadbeef"):
            self.assertIn(value, self.text)
        for label in ("Physical host", "Administrator", "malicious", "1 min 30 s"):
            self.assertIn(label, self.text)
        self.assertIn('data-theme="dark"', self.text)

    def test_links(self):
        hrefs, srcs = self.ins.hrefs, self.ins.srcs
        self.assertIn("artifacts/screenshots/shot_1.png", srcs)
        for target in ("artifacts/network/capture.pcapng", "rules/sample.yar", "artifacts/dropped/ADAPTTest_drop.bin",
                       "artifacts/ghidra/decompiled/FUN_00401000.c", "artifacts/memory/dump_1234.dmp"):
            self.assertIn(target, hrefs)
        for url in ("https://attack.mitre.org/techniques/T1547/001/", "https://attack.mitre.org/techniques/T1059/",
                    "https://attack.mitre.org/tactics/TA0003/"):
            self.assertIn(url, hrefs)
        for href in hrefs + srcs:
            low = href.lower()
            self.assertNotIn("javascript", low)
            self.assertNotIn("escape", low)  # ..\..\escape artifact is not linked
            self.assertNotIn("notepad.exe", low)  # absolute path outside the report folder
            self.assertFalse(re.match(r"^[a-z]:", low), href)

    def test_generic_json_fallback(self):
        self.assertGreaterEqual(self.text.count("generic-json"), 3)
        for key in ("new_plugin" + fx.XSS_SCRIPT, "zz_future_plugin", "dyn" + fx.XSS_IMG):
            self.assertIn(str(escape(key)), self.text)

    def test_noise_toggle_and_filters(self):
        self.assertIn("opt-noise", self.ins.ids)
        self.assertIn("opt-defang", self.ins.ids)
        self.assertTrue(any("noise" in c.split() for c in self.ins.classes), "noise rows are marked")
        body = re.search(r"<body[^>]*>", self.text).group(0)
        self.assertNotIn("show-noise", body, "noise must be hidden by default")
        self.assertIn('class="filter"', self.text)
        self.assertIn("data-copy=", self.text)
        self.assertIn('data-copy-defanged="evil[.]example"', self.text)

    def test_rules_section(self):
        for rule in self.rep.rules:
            self.assertIn(str(escape(rule.content)), self.text)
        self.assertIn(str(escape(fx.XSS_IMG)), self.text)  # validation message


class EmptyReportTests(PageAssertions):
    def setUp(self):
        self.tmp = fx.temp_dir("empty")

    def tearDown(self):
        fx.cleanup(self.tmp)

    def test_empty_report_renders(self):
        _ctx, result, text, warnings = render(fx.empty_report(), self.tmp)
        self.assertEqual(warnings, [])
        self.assertEqual(result, [str(self.tmp / "report.html")])
        ins = self.assert_safe_page(text, self.tmp)
        for sid in SECTION_IDS:
            self.assertIn(sid, ins.ids)
        self.assertNotIn("section-error", text)


class RobustnessTests(PageAssertions):
    def setUp(self):
        self.tmp = fx.temp_dir("robust")

    def tearDown(self):
        fx.cleanup(self.tmp)

    def test_section_failure_is_isolated(self):
        rep = fx.xss_report(self.tmp)
        with mock.patch.object(ReportView, "mitre", side_effect=RuntimeError("boom <b>x</b>")):
            _ctx, _res, text, warnings = render(rep, self.tmp)
        self.assertIn("section-error", text)
        self.assertIn("boom &lt;b&gt;x&lt;/b&gt;", text)
        self.assertTrue(any("mitre" in w for w in warnings), warnings)
        self.assertIn("Command shell", text)  # other sections still render
        ins = self.assert_safe_page(text, self.tmp)
        for sid in SECTION_IDS:
            self.assertIn(sid, ins.ids)

    def test_max_rows(self):
        cfg = fx.config()
        cfg.set("plugins.html_report.max_rows", 10)
        rep = fx.empty_report()
        rep.registry = [RegistryEvent(action="value_set", key=f"HKCU\\Software\\ADAPTTest\\row{i:03d}_end", data="x")
                        for i in range(25)]
        _ctx, _res, text, warnings = render(rep, self.tmp, cfg)
        self.assertEqual(warnings, [])
        self.assertIn("Showing the first 10 of 25", text)
        self.assertIn("row009_end", text)
        self.assertNotIn("row010_end", text)

    def test_theme(self):
        for value, expected in (("light", "light"), ("system", "auto"), ('x"><script>', "dark"), (None, "dark")):
            with self.subTest(theme=value):
                cfg = fx.config()
                cfg.set("general.theme", value)
                _ctx, _res, text, _w = render(fx.empty_report(), self.tmp, cfg)
                self.assertIn(f'data-theme="{expected}"', text)

    def test_regenerate_from_report_json(self):
        rep = fx.xss_report(self.tmp)
        path = self.tmp / "report.json"
        path.write_text(rep.to_json(), encoding="utf-8")
        reloaded = AnalysisReport.load(path)
        _ctx, _res, text, warnings = render(reloaded, self.tmp)
        self.assertEqual(warnings, [])
        ins = self.assert_safe_page(text, self.tmp)
        self.assertIn("artifacts/screenshots/shot_1.png", ins.srcs)
        self.assertIn("report.json", ins.hrefs)

    def test_moved_report_folder_rebases_links(self):
        rep = fx.xss_report(self.tmp)
        (self.tmp / "report.json").write_text(rep.to_json(), encoding="utf-8")
        moved = fx.temp_dir("moved")
        try:
            shutil.copytree(self.tmp, moved, dirs_exist_ok=True)
            shutil.rmtree(self.tmp / "artifacts")  # the original location is gone
            reloaded = AnalysisReport.load(moved / "report.json")
            _ctx, _res, text, warnings = render(reloaded, moved)
            self.assertEqual(warnings, [])
            ins = self.assert_safe_page(text, moved)
            self.assertIn("artifacts/screenshots/shot_1.png", ins.srcs)
            self.assertIn("artifacts/network/capture.pcapng", ins.hrefs)
        finally:
            fx.cleanup(moved)

    def test_templates_loaded_from_resources(self):
        env = hr._environment()
        self.assertTrue(env.autoescape)
        self.assertEqual(Path(env.loader.searchpath[0]), Path(paths.resource("templates")))


class HelperTests(unittest.TestCase):
    def setUp(self):
        self.tmp = fx.temp_dir("links")

    def tearDown(self):
        fx.cleanup(self.tmp)

    def test_link_resolver_rejects_outside_paths(self):
        resolver = common.LinkResolver(self.tmp)
        real_resolve, real_exists = Path.resolve, Path.exists

        def guard_resolve(path, *args, **kwargs):
            if str(path).startswith("\\\\"):
                raise AssertionError(f"file system access for {path}")
            return real_resolve(path, *args, **kwargs)

        def guard_exists(path, *args, **kwargs):
            if str(path).startswith("\\\\"):
                raise AssertionError(f"file system access for {path}")
            return real_exists(path, *args, **kwargs)

        with mock.patch.object(Path, "resolve", guard_resolve), mock.patch.object(Path, "exists", guard_exists):
            self.assertIs(type(self.tmp).resolve, guard_resolve)  # the guard is really active (WindowsPath)
            for value in ("\\\\example.invalid\\share\\x.png", "//example.invalid/share/x.png",
                          "\\\\?\\UNC\\example.invalid\\share\\x"):
                with self.subTest(value=value):
                    self.assertIsNone(resolver.rel(value))
                    self.assertIsNone(resolver.rel(value, must_exist=True))
        for value in ("C:\\Windows\\System32\\notepad.exe", "..\\..\\x.txt", "artifacts\\..\\..\\x.txt",
                      "javascript:alert(1)", "JAVASCRIPT:alert(1)", "http://example.invalid/", "file:///C:/x",
                      "x:y.txt", "", None, 5, "a\x00b"):
            with self.subTest(value=value):
                self.assertIsNone(resolver.href(value))

    def test_link_resolver_inside_paths(self):
        target = self.tmp / "artifacts" / "a b#c.txt"
        target.parent.mkdir(parents=True)
        target.write_text("ADAPTTest_reports", encoding="utf-8")
        resolver = common.LinkResolver(self.tmp)
        self.assertEqual(resolver.href(str(target)), "artifacts/a%20b%23c.txt")
        self.assertEqual(resolver.href("artifacts\\a b#c.txt", must_exist=True), "artifacts/a%20b%23c.txt")
        self.assertIsNone(resolver.href("artifacts\\missing.txt", must_exist=True))

    def test_endpoint_filter(self):
        self.assertEqual(hr._endpoint("1.2.3.4", 80), "1.2.3.4:80")
        self.assertEqual(hr._endpoint("2001:db8::1", 443), "[2001:db8::1]:443")
        self.assertEqual(hr._endpoint("", 80), "port 80")
        self.assertEqual(hr._endpoint("1.2.3.4", None), "1.2.3.4")
        self.assertEqual(hr._endpoint(None, None), "")

    def test_mitre_url_and_defang(self):
        self.assertEqual(common.mitre_url("T1547.001"), "https://attack.mitre.org/techniques/T1547/001/")
        self.assertEqual(common.mitre_url("t1059"), "https://attack.mitre.org/techniques/T1059/")
        self.assertEqual(common.mitre_url("TA0003"), "https://attack.mitre.org/tactics/TA0003/")
        for bad in ("javascript:alert(3)", "T1059/../x", "", None):
            self.assertIsNone(common.mitre_url(bad))
        self.assertEqual(common.defang("http://evil.example/x", "url"), "hxxp[://]evil[.]example/x")
        self.assertEqual(common.defang("2001:db8::1", "ip"), "2001[:]db8[:][:]1")
        self.assertEqual(common.defang("C:\\x.exe", "file_path"), "C:\\x.exe")


class SummaryTests(PageAssertions):
    def setUp(self):
        self.batch = fx.temp_dir("summary")
        self.cfg = fx.config()
        self.ctxs = []
        for folder, suffix, sha in (("s1", "_one", fx.SHA256), ("s2", "_two", "e" * 63 + "5")):
            out = self.batch / folder
            ctx = fx.make_ctx(fx.xss_report(out, suffix, sha), out, self.cfg)
            HtmlReport(self.cfg).write(ctx)
            self.ctxs.append(ctx)
        (self.batch / "combined.yar").write_text("rule ADAPTTest_combined { condition: true }", encoding="utf-8")
        (self.batch / "combined_snort.rules").write_text("# ADAPTTest_reports\n", encoding="utf-8")

    def tearDown(self):
        fx.cleanup(self.batch)

    def _summary(self):
        with captured_logs() as records:
            result = HtmlReport(self.cfg).write_batch(self.ctxs, str(self.batch))
        self.assertEqual(warnings_of(records), [])
        self.assertEqual(result, [str(self.batch / "summary.html")])
        return (self.batch / "summary.html").read_text(encoding="utf-8")

    def test_summary_for_two_samples(self):
        text = self._summary()
        ins = self.assert_safe_page(text, self.batch, check_exists_prefixes=("s1/", "s2/", "combined"))
        for href in ("s1/report.html", "s2/report.html", "combined.yar", "combined_snort.rules", "iocs.csv",
                     "iocs.stix.json"):
            self.assertIn(href, ins.hrefs)
        self.assertNotIn("s1/report.json", ins.hrefs, "report.json does not exist")
        for ctx in self.ctxs:
            rep = ctx.report
            self.assertIn(str(escape(rep.sample.name)), text)
            self.assertIn(rep.sample.sha256, text)
        self.assertIn(str(escape("Persistence " + fx.XSS_IMG)), text)  # top finding
        self.assertIn("verdict-malicious", text)

    def test_summary_links_existing_report_json(self):
        (self.batch / "s1" / "report.json").write_text(self.ctxs[0].report.to_json(), encoding="utf-8")
        ins = fx.inspect_html(self._summary())
        self.assertIn("s1/report.json", ins.hrefs)
        self.assertNotIn("s2/report.json", ins.hrefs)

    def test_summary_without_html_report(self):
        (self.batch / "s2" / "report.html").unlink()
        self.ctxs[1].shared.pop("html_report", None)
        text = self._summary()
        ins = fx.inspect_html(text)
        self.assertNotIn("s2/report.html", ins.hrefs)
        self.assertIn("no HTML report", text)

    def test_empty_batch(self):
        self.assertEqual(HtmlReport(self.cfg).write_batch([], str(self.batch)), [])


if __name__ == "__main__":
    unittest.main()
