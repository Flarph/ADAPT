"""Offscreen end-to-end tests of the ADAPT GUI with real (static-only) analyses.

* the worker thread (PipelineThread) running AnalysisPipeline.analyze_batch: signals,
  stop/cancel and the physical-host confirmation callback (never answered "execute");
* the main window: queue, options, Start, live view, report view, re-processing,
  File -> Open report.json (a report produced by ``python -m adapt analyze --no-dynamic``),
  the dialogs and the theme switch;
* ``adapt.gui.app.run()`` with sample paths on the command line;
* multi-file samples: a folder added as ONE sample, the entry-point dialog, splitting / grouping queue
  entries, a static analysis of a multi-file sample and its "Sample files" report tab.

SAFETY: dynamic analysis is never run - the temp config sets ``analysis.dynamic: false``,
every AnalysisOptions used here has ``dynamic=False`` and offscreen physical-host questions
are answered with "skip". Samples are copies of a benign Windows binary (whoami.exe).
Screenshots go to %TEMP%\\adapt_gui_shots.

Run: .venv\\Scripts\\python.exe tests\\gui\\test_gui_analysis.py -v
"""

from __future__ import annotations

import json
import logging
import os
import re
import shutil
import sys
import threading
import time
import unittest
from types import SimpleNamespace

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _gui_support as S  # noqa: E402  - must be imported before anything from adapt

from PySide6.QtCore import QTimer  # noqa: E402

APP = S.app()

from adapt.core import executor  # noqa: E402
from adapt.core.context import AnalysisOptions  # noqa: E402
from adapt.gui import app as gui_app  # noqa: E402
from adapt.gui import theme  # noqa: E402
from adapt.gui.dialogs import EntryPointDialog  # noqa: E402
from adapt.gui.main_window import MainWindow  # noqa: E402
from adapt.gui.settings_dialog import FOLDER_MODE_TITLES  # noqa: E402
from adapt.gui.report_view import TAB_NAMES, ReportView  # noqa: E402
from adapt.gui.worker import ANSWER_SKIP, MODE_REPROCESS, PipelineThread  # noqa: E402

RUN_TIMEOUT = 180
SIGNALS = ("log_record", "progress", "sample_started", "sample_finished", "batch_finished", "plugin_status",
           "confirm_requested", "failed", "job_done")


def tearDownModule():  # noqa: N802
    theme.apply_theme(APP, "dark")
    S.process(200)
    S.cleanup()


def static_options(output_dir: str) -> AnalysisOptions:
    return AnalysisOptions(static=True, dynamic=False, allow_physical_host=False, output_dir=output_dir)


def norm(path: str) -> str:
    return os.path.normcase(os.path.abspath(str(path)))


def shot_name(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", text.lower()).strip("_")


def collect(worker: PipelineThread) -> dict:
    """Record every worker signal (list.append is thread-safe; delivered via the Qt event loop)."""
    events: dict = {name: [] for name in SIGNALS}
    for name in SIGNALS:
        getattr(worker, name).connect(lambda *args, n=name: events[n].append(args[0] if len(args) == 1 else args))
    return events


def dynamic_ran(plugin_status: dict) -> list:
    """Names of dynamic plugins that report having run successfully (must be empty)."""
    return [name for name, st in (plugin_status or {}).items()
            if isinstance(st, dict) and st.get("category") == "dynamic" and st.get("status") in ("ok", "running")]


class WorkerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        S.reset_config()
        cls.cfg = S.config()
        cls.disabled = S.disable_slow_plugins(cls.cfg)

    def run_worker(self, worker: PipelineThread, events: dict, timeout: float = RUN_TIMEOUT) -> dict:
        worker.start()
        done = S.wait_until(lambda: bool(events["job_done"]) and worker.isFinished(), timeout)
        if not done:
            worker.request_stop()
            worker.wait(60000)
        self.assertTrue(done, "the worker did not finish in time")
        S.process(100)
        self.assertEqual(len(events["job_done"]), 1)
        return events["job_done"][-1]

    def test_static_analysis_in_worker_thread(self):
        sample = S.benign_copy("worker")
        out = os.path.join(S.OUT_ROOT, "worker")
        worker = PipelineThread.for_analysis(self.cfg, [sample], static_options(out))
        events = collect(worker)
        summary = self.run_worker(worker, events)

        self.assertIsNone(summary.get("error"), summary)
        self.assertFalse(summary.get("cancelled"))
        self.assertEqual(events["failed"], [])
        self.assertEqual(events["confirm_requested"], [])
        self.assertEqual(worker.confirm_calls, 0)
        self.assertEqual(len(events["sample_started"]), 1)
        self.assertEqual(len(events["sample_finished"]), 1)
        self.assertEqual(len(events["batch_finished"]), 1)
        for name in ("log_record", "progress", "plugin_status"):
            self.assertTrue(events[name], f"no {name} signal received")
        self.assertTrue(all(isinstance(p, dict) for p in events["log_record"]))
        for payload in events["plugin_status"]:
            self.assertIn("plugin", payload)
            self.assertIn("status", payload)
            self.assertFalse(payload.get("category") == "dynamic" and payload.get("status") == "ok", payload)
        finished = events["sample_finished"][0]
        self.assertEqual(norm(finished.get("path")), norm(sample))
        self.assertFalse(finished.get("cancelled"))

        results = summary.get("results") or []
        self.assertEqual(len(results), 1)
        report_path = os.path.join(results[0]["output_dir"], "report.json")
        self.assertTrue(os.path.isfile(report_path), report_path)
        self.assertTrue(norm(report_path).startswith(norm(out)), report_path)
        with open(report_path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        self.assertEqual(dynamic_ran(data.get("plugin_status")), [])
        self.assertFalse((data.get("meta") or {}).get("options", {}).get("dynamic", False))

        view = ReportView()
        try:
            self.assertTrue(view.load_file(report_path))
            self.assertTrue(view.has_report())
            self.assertTrue(view.load_file(results[0]["output_dir"]))  # a run folder works too
        finally:
            view.deleteLater()

    def test_stop_cancels_the_batch(self):
        samples = [S.benign_copy(f"stop{i}") for i in range(3)]
        worker = PipelineThread.for_analysis(self.cfg, samples, static_options(os.path.join(S.OUT_ROOT, "stop")))
        events = collect(worker)
        worker.sample_started.connect(lambda *_args: worker.request_stop())
        summary = self.run_worker(worker, events)
        self.assertTrue(worker.stop_requested)
        self.assertTrue(summary.get("cancelled"), summary)
        self.assertIsNone(summary.get("error"), summary)
        self.assertLess(len(events["sample_started"]), 3)
        self.assertEqual(worker.confirm_calls, 0)

    def test_physical_host_confirmation_defaults_to_skip(self):
        """The pipeline callback never answers 'execute' unless the user explicitly chose it."""
        ctx = SimpleNamespace(sample=SimpleNamespace(name="ADAPTTest_gui_confirm.exe"))
        out = os.path.join(S.OUT_ROOT, "confirm")

        # 1) no GUI handler connected (e.g. headless use) -> skip
        worker = PipelineThread.for_analysis(self.cfg, [], static_options(out))
        self.assertFalse(worker._confirm(ctx))
        self.assertEqual(worker.confirm_calls, 1)

        # 2) handler answering "skip" -> asked once per run, the answer is cached (in memory only)
        worker = PipelineThread.for_analysis(self.cfg, [], static_options(out))
        requests: list = []

        def answer(request):
            requests.append(request)
            request.set_answer(ANSWER_SKIP)

        worker.confirm_requested.connect(answer)
        worker.confirm_handler_connected = True
        result: list = []
        thread = threading.Thread(target=lambda: result.append(worker._confirm(ctx)), daemon=True)
        thread.start()
        self.assertTrue(S.wait_until(lambda: not thread.is_alive(), 30))
        self.assertEqual(result, [False])
        self.assertEqual(len(requests), 1)
        self.assertEqual(requests[0].sample_name, "ADAPTTest_gui_confirm.exe")
        self.assertFalse(worker._confirm(ctx))
        self.assertEqual(len(requests), 1)
        self.assertEqual(worker.confirm_calls, 2)

        # 3) unanswered question + Stop -> skip
        worker = PipelineThread.for_analysis(self.cfg, [], static_options(out))
        worker.confirm_handler_connected = True  # nobody answers
        result = []
        thread = threading.Thread(target=lambda: result.append(worker._confirm(ctx)), daemon=True)
        thread.start()
        self.assertTrue(S.wait_until(lambda: worker.pending_confirm is not None, 10))
        worker.request_stop()
        self.assertTrue(S.wait_until(lambda: not thread.is_alive(), 10))
        self.assertEqual(result, [False])
        self.assertIsNone(worker.pending_confirm)


class MainWindowTests(unittest.TestCase):
    """One window for the whole class; the numbered tests build on each other."""

    @classmethod
    def setUpClass(cls):
        S.reset_config()
        with open(S.CONFIG_FILE, "r", encoding="utf-8") as fh:
            cls.config_text = fh.read()
        cls.cfg = S.config()
        cls.disabled = S.disable_slow_plugins(cls.cfg)
        cls.win = MainWindow(cls.cfg)
        cls.win.resize(1400, 900)
        cls.win.show()
        cls.warm = S.wait_until(lambda: cls.win.environment is not None and cls.win.tool_results is not None
                                and cls.win.plugin_manager is not None, 120)
        S.process(200)

    @classmethod
    def tearDownClass(cls):
        win = cls.win
        if win.running:
            win.stop_analysis()
            S.wait_until(lambda: not win.running, 120)
        for dialog in list(win._dialogs):
            dialog.close()
        win.close()
        win.deleteLater()
        S.process(300)

    def test_1_queue_options_and_idle_view(self):
        win = self.win
        self.assertTrue(self.warm, "environment / tools / plugins were not detected in time")
        self.assertIsNotNone(win.plugin_manager)
        # a folder whose files are analysed separately is added recursively; remove / clear
        folder = os.path.join(S.WORK, "folder_add")
        os.makedirs(os.path.join(folder, "sub"), exist_ok=True)
        for rel in ("ADAPTTest_gui_f1.txt", os.path.join("sub", "ADAPTTest_gui_f2.txt")):
            with open(os.path.join(folder, rel), "w", encoding="utf-8") as fh:
                fh.write("ADAPT GUI test file\n")
        self.assertEqual(win.add_paths(folder, folder_mode="separate"), 2)
        self.assertEqual(win.add_paths(folder, folder_mode="separate"), 0)  # duplicates are ignored
        win.entries[0].item.setSelected(True)
        win.remove_selected()
        self.assertEqual(len(win.entries), 1)
        win.clear_queue()
        self.assertEqual(win.entries, [])
        self.assertFalse(win.start_button.isEnabled())

        sample_a, sample_b = S.benign_copy("a"), S.benign_copy("b")
        self.assertEqual(win.add_paths([sample_a, sample_b, os.path.join(S.WORK, "missing.exe")]), 2)
        self.assertEqual(win.queue.topLevelItemCount(), 2)
        self.assertTrue(win.start_button.isEnabled())
        self.assertTrue(all(e.status_text() for e in win.entries))

        panel = win.options
        panel.static_check.setChecked(True)
        panel.dynamic_check.setChecked(False)  # NEVER dynamic in tests
        panel.output_edit.setText(os.path.join(S.OUT_ROOT, "gui"))
        options = panel.build_options()
        self.assertTrue(options.static)
        self.assertFalse(options.dynamic)
        self.assertFalse(options.allow_physical_host)
        self.assertEqual(norm(options.output_dir), norm(os.path.join(S.OUT_ROOT, "gui")))
        self.assertTrue(options.rule_types)
        S.save_shot(win, "main_window_idle")

    def test_2_static_analysis_from_the_window(self):
        win = self.win
        if len(win.entries) != 2:
            self.skipTest("queue not prepared")
        finished: list = []
        shown: list = []
        win.run_finished.connect(finished.append)
        win.report_shown.connect(shown.append)
        win.start_analysis()
        self.assertTrue(win.running)
        self.assertIsNotNone(win.worker)
        self.assertFalse(win.worker.options.dynamic)
        self.assertFalse(win.start_button.isEnabled())
        self.assertTrue(win.stop_button.isEnabled())
        self.assertFalse(win.options.isEnabled())
        if S.wait_until(lambda: win.event_counts["sample_started"] > 0 or bool(finished), 60):
            S.save_shot(win, "main_window_live")
        self.assertTrue(S.wait_until(lambda: bool(finished), RUN_TIMEOUT), "the analysis did not finish in time")
        summary = finished[-1]
        self.assertIsNone(summary.get("error"), summary)
        self.assertFalse(summary.get("cancelled"))
        self.assertEqual(len(summary.get("results") or []), 2)
        self.assertFalse(win.running)
        self.assertIsNotNone(win.last_worker)
        self.assertEqual(win.last_worker.confirm_calls, 0)
        self.assertEqual(win.event_counts["confirm"], 0)
        self.assertEqual(win.event_counts["failed"], 0)
        self.assertEqual(win.event_counts["sample_finished"], 2)
        for key in ("log", "progress", "plugin_status", "batch_finished", "job_done"):
            self.assertGreater(win.event_counts[key], 0, key)
        self.assertGreater(win.status_table.row_count(), 0)
        self.assertTrue(win.log_view.lines())
        for entry in win.entries:
            self.assertTrue(entry.is_finished(), entry.status_text())
            self.assertTrue(entry.has_report(), entry.path)
            self.assertTrue(norm(entry.report_path).startswith(norm(os.path.join(S.OUT_ROOT, "gui"))))
            self.assertTrue(entry.verdict)
            with open(entry.report_path, "r", encoding="utf-8") as fh:
                self.assertEqual(dynamic_ran(json.load(fh).get("plugin_status")), [])
        self.assertTrue(S.wait_until(lambda: bool(shown), 60), "the finished report was not shown")
        self.assertTrue(win.report_view.has_report())
        self.assertIs(win.tabs.currentWidget(), win.report_view)
        S.process(300)
        S.save_shot(win, "main_window_report")

        # selecting the other finished sample shows its report
        first = win.entries[0]
        if norm(win.report_view.source_path or "") != norm(first.report_path):
            count = len(shown)
            win.queue.clearSelection()
            first.item.setSelected(True)
            self.assertTrue(S.wait_until(lambda: len(shown) > count, 30))
            self.assertEqual(norm(shown[-1]), norm(first.report_path))

    def test_3_reprocess_in_the_worker_thread(self):
        win = self.win
        entry = next((e for e in win.entries if e.has_report()), None)
        if entry is None:
            self.skipTest("no finished analysis")
        finished: list = []
        win.run_finished.connect(finished.append)
        out = os.path.join(S.OUT_ROOT, "reprocess")
        self.assertTrue(win.run_reprocess(entry.report_path, rule_types=["yara", "sigma"], output_dir=out))
        self.assertTrue(win.running)
        self.assertTrue(S.wait_until(lambda: bool(finished), RUN_TIMEOUT), "re-processing did not finish in time")
        summary = finished[-1]
        self.assertEqual(summary.get("mode"), MODE_REPROCESS)
        self.assertIsNone(summary.get("error"), summary)
        self.assertEqual(norm(summary.get("output_dir")), norm(out))
        self.assertTrue(os.path.isfile(summary.get("report_path", "")), summary)
        self.assertEqual(win.last_worker.confirm_calls, 0)
        self.assertFalse(win.run_reprocess(os.path.join(S.WORK, "no_such_report.json")))

    def test_4_open_cli_report_and_every_tab(self):
        win = self.win
        path = S.make_cli_report()
        shown: list = []
        win.report_shown.connect(shown.append)
        win.open_report_file(path)
        self.assertTrue(S.wait_until(lambda: bool(shown), 60), "report.json was not shown")
        self.assertEqual(norm(shown[-1]), norm(path))
        view = win.report_view
        self.assertTrue(view.has_report())
        self.assertIs(win.tabs.currentWidget(), view)
        S.save_shot(win, "main_window_cli_report")
        for name in TAB_NAMES:
            self.assertTrue(view.select_tab(name), name)
            S.save_shot(view, f"report_{shot_name(name)}")
        view.select_tab("Overview")

    def test_5_dialogs_from_the_menus(self):
        win = self.win
        win.show_settings()
        win.show_tools()
        win.show_plugins()
        win.show_reprocess()
        win.show_about_dialog()  # offscreen: logged instead of a blocking message box
        S.process(300)
        dialogs = [d for d in win._dialogs if d.isVisible()]
        self.assertGreaterEqual(len(dialogs), 4)
        settings = dialogs[0]
        S.wait_until(lambda: bool(getattr(settings, "plugins_ready", True)), 60)
        for dialog in dialogs:
            S.save_shot(dialog, f"main_{shot_name(type(dialog).__name__)}")
            dialog.close()
        S.process(100)
        with open(S.CONFIG_FILE, "r", encoding="utf-8") as fh:
            self.assertEqual(fh.read(), self.config_text)  # nothing was saved

    def test_6_theme_switch_is_not_persisted(self):
        win = self.win
        win.set_theme("light")
        self.assertEqual(theme.current_theme(), "light")
        self.assertTrue(win.theme_actions["light"].isChecked())
        S.save_shot(win, "main_window_light")
        win.set_theme("dark")
        self.assertEqual(theme.current_theme(), "dark")
        with open(S.CONFIG_FILE, "r", encoding="utf-8") as fh:
            self.assertEqual(fh.read(), self.config_text)


class AppRunTests(unittest.TestCase):
    def test_run_prefills_queue_and_exits(self):
        sample = S.benign_copy("apprun")
        logger = logging.getLogger("adapt")
        handlers, level = list(logger.handlers), logger.level
        seen: dict = {}
        started = time.monotonic()

        def poll():
            win = gui_app.current_window()
            if win is None or seen:
                return
            ready = win.environment is not None and win.tool_results is not None and win.plugin_manager is not None
            if not ready and time.monotonic() - started < 90:
                return  # let the background detection finish before closing
            seen.update(paths=[e.path for e in win.entries], theme=theme.current_theme(), ready=ready,
                        visible=win.isVisible(), title=win.windowTitle())
            S.save_shot(win, "app_run_light")
            win.close()
            QTimer.singleShot(0, APP.quit)

        poller = QTimer()
        poller.setInterval(100)
        poller.timeout.connect(poll)
        guard = QTimer()
        guard.setSingleShot(True)
        guard.timeout.connect(APP.quit)
        poller.start()
        guard.start(150 * 1000)
        try:
            rc = gui_app.run(["--theme", "light", sample])
        finally:
            poller.stop()
            guard.stop()
            for handler in list(logger.handlers):  # undo setup_logging (console + file handler)
                if handler not in handlers:
                    logger.removeHandler(handler)
                    handler.close()
            logger.setLevel(level)
            theme.apply_theme(APP, "dark")
            S.process(200)
        self.assertEqual(rc, 0)
        self.assertTrue(seen, "the main window was not created")
        self.assertEqual([norm(p) for p in seen["paths"]], [norm(sample)])
        self.assertEqual(seen["theme"], "light")
        self.assertTrue(seen["visible"])
        self.assertTrue(seen["ready"])
        self.assertIn("ADAPT", seen["title"])
        self.assertIsNone(gui_app.current_window())


class BundleQueueTests(unittest.TestCase):
    """Multi-file samples in the queue (own window; the numbered tests build on each other).

    The folder holds two copies of the benign binary and a text file:
    ``ADAPTTest_gui_setup.exe`` (the automatic entry file), ``data/ADAPTTest_gui_config.txt`` and
    ``tools/ADAPTTest_gui_helper.exe``. Only static analysis runs.
    """

    SETUP = "ADAPTTest_gui_setup.exe"
    CONFIG = "data/ADAPTTest_gui_config.txt"
    HELPER = "tools/ADAPTTest_gui_helper.exe"
    FILES = (SETUP, CONFIG, HELPER)  # the order of the folder walk (top level first, then sub-folders)

    @classmethod
    def setUpClass(cls):
        S.reset_config()
        cls.cfg = S.config()
        cls.disabled = S.disable_slow_plugins(cls.cfg)
        cls.folder = os.path.join(S.WORK, "bundle_gui")
        shutil.rmtree(cls.folder, ignore_errors=True)
        for rel in cls.FILES:
            target = os.path.join(cls.folder, *rel.split("/"))
            os.makedirs(os.path.dirname(target), exist_ok=True)
            if rel.endswith(".exe"):
                shutil.copyfile(S.benign_copy("bundle_source"), target)
            else:
                with open(target, "w", encoding="utf-8") as fh:
                    fh.write("ADAPT GUI test configuration\nserver=127.0.0.1\n")
        cls.win = MainWindow(cls.cfg)
        cls.win.resize(1400, 900)
        cls.win.show()
        cls.warm = S.wait_until(lambda: cls.win.environment is not None and cls.win.tool_results is not None
                                and cls.win.plugin_manager is not None, 120)
        S.process(200)

    @classmethod
    def tearDownClass(cls):
        win = cls.win
        if win.running:
            win.stop_analysis()
            S.wait_until(lambda: not win.running, 120)
        for dialog in list(win._dialogs):
            dialog.close()
        win.close()
        win.deleteLater()
        S.process(300)

    # ------------------------------------------------------------ helpers
    def path_of(self, rel: str) -> str:
        return os.path.join(self.folder, *rel.split("/"))

    def bundle_entry(self):
        entry = next((e for e in self.win.entries if e.is_bundle and not e.spec.files
                      and norm(e.path) == norm(self.folder)), None)
        if entry is None:
            self.skipTest("the folder is not queued as one sample")
        return entry

    def menu_texts(self, entry) -> list:
        win = self.win
        win.queue.scrollToItem(entry.item)
        S.process(50)
        rect = win.queue.visualItemRect(entry.item)
        self.assertTrue(rect.isValid(), "the queue item is not visible")
        win._last_menu = None
        win._queue_menu(rect.center())
        self.assertIsNotNone(win._last_menu, "no context menu")
        return [a.text() for a in win._last_menu.actions() if not a.isSeparator()]

    def select_only(self, entries) -> None:
        self.win.queue.clearSelection()
        for entry in entries:
            entry.item.setSelected(True)
        S.process(50)

    def wait_entry_dialog(self, known=()) -> EntryPointDialog:
        win = self.win

        def find():
            return next((d for d in win._dialogs if isinstance(d, EntryPointDialog) and d not in known
                         and d.isVisible()), None)

        self.assertTrue(S.wait_until(lambda: find() is not None, 60), "the entry point dialog was not shown")
        return find()

    # ------------------------------------------------------------ tests
    def test_1_folder_is_queued_as_one_sample(self):
        win = self.win
        self.assertTrue(self.warm, "environment / tools / plugins were not detected in time")
        win.clear_queue()
        # setting bundle.folder_mode "ask" (default) -> offscreen answer: together as one sample
        self.assertEqual(win.add_paths(self.folder), 1)
        self.assertEqual(win.add_paths(self.folder), 0)  # already queued
        entry = self.bundle_entry()
        self.assertEqual(len(win.entries), 1)
        self.assertTrue(entry.is_bundle)
        self.assertEqual(entry.spec.kind, "folder")
        self.assertEqual(entry.spec.files, [])
        self.assertEqual(entry.spec.entry, "")
        self.assertEqual(entry.file_count, 3)
        self.assertEqual(entry.size, sum(os.path.getsize(self.path_of(rel)) for rel in self.FILES))
        self.assertEqual(entry.display_name(), "bundle_gui (3 files)")
        self.assertEqual(entry.item.text(0), "bundle_gui (3 files)")
        self.assertIn("chosen automatically", entry.tooltip())
        self.assertTrue(entry.exists())
        sample_input = entry.sample_input()
        self.assertEqual(norm(sample_input.root), norm(self.folder))
        self.assertIsNot(sample_input, entry.spec)  # the pipeline gets a copy
        self.assertIn("1 multi-file", win.queue_summary.text())
        self.assertTrue(win.start_button.isEnabled())

        # each file separately (explicit mode): the files are added next to the multi-file sample
        self.assertEqual(win.add_paths(self.folder, folder_mode="separate"), 3)
        singles = [e for e in win.entries if not e.is_bundle]
        self.assertEqual([norm(e.path) for e in singles], [norm(self.path_of(rel)) for rel in self.FILES])
        self.select_only(singles)
        win.remove_selected()
        self.assertEqual(win.entries, [entry])

        # the setting decides when no mode is given
        self.cfg.set("bundle.folder_mode", "separate")  # in memory only - never saved
        try:
            self.assertEqual(win.add_paths(self.folder), 3)
        finally:
            self.cfg.set("bundle.folder_mode", "ask")
        self.select_only([e for e in win.entries if not e.is_bundle])
        win.remove_selected()
        self.assertEqual(win.entries, [entry])

        # a folder with a single file adds that file; an empty folder adds nothing
        single = os.path.join(S.WORK, "bundle_gui_single")
        empty = os.path.join(S.WORK, "bundle_gui_empty")
        os.makedirs(single, exist_ok=True)
        os.makedirs(empty, exist_ok=True)
        lone = os.path.join(single, "ADAPTTest_gui_lone.txt")
        with open(lone, "w", encoding="utf-8") as fh:
            fh.write("ADAPT GUI test file\n")
        self.assertEqual(win.add_paths([single, empty]), 1)
        added = win.entries[-1]
        self.assertFalse(added.is_bundle)
        self.assertEqual(norm(added.path), norm(lone))
        self.select_only([added])
        win.remove_selected()
        self.assertEqual(win.entries, [entry])
        S.save_shot(win, "bundle_queue")

    def test_2_context_menu_and_entry_point(self):
        win = self.win
        entry = self.bundle_entry()
        self.select_only([entry])
        texts = self.menu_texts(entry)
        for wanted in ("Choose entry point\u2026", "Analyse the files separately", "Show folder in Explorer"):
            self.assertIn(wanted, texts)
        self.assertFalse(any("together as one sample" in t for t in texts), texts)  # nothing to group

        known = [d for d in win._dialogs if isinstance(d, EntryPointDialog)]
        win.choose_entry_point(entry)  # inspects the files in a background thread - nothing is executed
        dialog = self.wait_entry_dialog(known)
        self.assertEqual(dialog.automatic_entry, self.SETUP)
        self.assertTrue(dialog.auto_radio.isChecked())
        self.assertEqual(dialog.selected_entry(), "")
        self.assertEqual(len(dialog.records), 3)
        self.assertEqual([r["path"] for r in dialog.records if r["launchable"]], [self.SETUP, self.HELPER])
        self.assertEqual([r["path"] for r in dialog.records if not r["launchable"]], [self.CONFIG])
        self.assertTrue(next(r for r in dialog.records if r["path"] == self.SETUP)["auto"])
        self.assertEqual(dialog._find("ADAPTTest_gui_helper.exe"), dialog._find(self.HELPER))  # by file name
        self.assertEqual(dialog._find("not_in_the_sample.exe"), -1)
        rows = [r["path"] for r in dialog.table.visible_records()]

        # a file the type-based launcher does not start: allowed, with a note
        dialog.table.select_row(rows.index(self.CONFIG))
        self.assertTrue(dialog.file_radio.isChecked())
        self.assertEqual(dialog.selected_entry(), self.CONFIG)
        self.assertIn("does not launch this file type", dialog.note_label.text())
        self.assertTrue(dialog.ok_button.isEnabled())

        dialog.table.select_row(rows.index(self.HELPER))
        self.assertEqual(dialog.selected_entry(), self.HELPER)
        self.assertEqual(dialog.note_label.text(), "")
        S.save_shot(dialog, "bundle_entry_point_dialog")
        dialog.accept()
        self.assertEqual(entry.spec.entry, self.HELPER)
        self.assertIn(f"Entry file: {self.HELPER} (chosen)", entry.tooltip())

        # opened again: the chosen file is pre-selected; Cancel keeps it
        known.append(dialog)
        win.choose_entry_point(entry)
        again = self.wait_entry_dialog(known)
        self.assertTrue(again.file_radio.isChecked())
        self.assertEqual(again.selected_entry(), self.HELPER)
        again.auto_radio.setChecked(True)
        self.assertEqual(again.selected_entry(), "")
        again.reject()
        S.process(50)
        self.assertEqual(entry.spec.entry, self.HELPER)

        # set directly: "" = automatic; Windows separators are normalised
        win.set_entry_point(entry, "")
        self.assertEqual(entry.spec.entry, "")
        win.set_entry_point(entry, self.HELPER.replace("/", "\\"))
        self.assertEqual(entry.spec.entry, self.HELPER)
        self.assertEqual(entry.sample_input().entry, self.HELPER)

    def test_3_static_analysis_of_the_multi_file_sample(self):
        win = self.win
        entry = self.bundle_entry()
        win.set_entry_point(entry, self.HELPER)
        panel = win.options
        panel.static_check.setChecked(True)
        panel.dynamic_check.setChecked(False)  # NEVER dynamic in tests
        out = os.path.join(S.OUT_ROOT, "bundle_gui")
        panel.output_edit.setText(out)
        finished: list = []
        shown: list = []
        win.run_finished.connect(finished.append)
        win.report_shown.connect(shown.append)
        win.start_analysis()
        self.assertTrue(win.running)
        self.assertFalse(win.worker.options.dynamic)
        # the queue entry cannot be changed while it is analysed
        self.assertEqual(win.split_bundle(entry), 0)
        win.set_entry_point(entry, self.SETUP)
        self.assertEqual(entry.spec.entry, self.HELPER)
        self.assertTrue(S.wait_until(lambda: bool(finished), RUN_TIMEOUT), "the analysis did not finish in time")
        summary = finished[-1]
        self.assertIsNone(summary.get("error"), summary)
        self.assertFalse(summary.get("cancelled"))
        self.assertEqual(win.last_worker.confirm_calls, 0)
        self.assertEqual(win.event_counts["sample_started"], 1)
        self.assertEqual(win.event_counts["sample_finished"], 1)
        results = summary.get("results") or []
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].get("bundle"), "bundle_gui")
        self.assertEqual(results[0].get("file_count"), 3)
        self.assertEqual(results[0].get("entry"), self.HELPER)
        self.assertEqual(norm(results[0].get("source")), norm(self.folder))

        self.assertTrue(entry.is_finished(), entry.status_text())
        self.assertTrue(entry.has_report())
        self.assertTrue(norm(entry.report_path).startswith(norm(out)), entry.report_path)
        self.assertEqual(entry.resolved_entry, self.HELPER)
        self.assertEqual(entry.resolved_files, 3)
        with open(entry.report_path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        self.assertEqual(dynamic_ran(data.get("plugin_status")), [])
        bundle = data.get("bundle") or {}
        self.assertEqual(bundle.get("name"), "bundle_gui")
        self.assertEqual(bundle.get("source"), "folder")
        self.assertEqual(bundle.get("file_count"), 3)
        self.assertEqual(bundle.get("entry"), self.HELPER)
        self.assertEqual(bundle.get("entry_reason"), "chosen by the user")
        self.assertEqual(sorted(f.get("path") for f in bundle.get("files") or []), sorted(self.FILES))
        self.assertEqual([f.get("path") for f in bundle.get("files") or [] if f.get("is_entry")], [self.HELPER])
        self.assertEqual(data.get("sample", {}).get("name"), "ADAPTTest_gui_helper.exe")
        members = ((data.get("static") or {}).get("bundle") or {}).get("members") or {}
        self.assertEqual(sorted(members), sorted([self.SETUP, self.CONFIG]))
        setup_pass = members[self.SETUP]
        self.assertEqual(setup_pass.get("plugins", {}).get("hashes"), "ok")
        self.assertTrue(setup_pass.get("signatures"), setup_pass)  # bundle.member_signatures: true (default)
        self.assertFalse(set(setup_pass["signatures"]) & set(setup_pass.get("plugins") or {}))
        self.assertIn("pe", setup_pass)

        # the report view: title, "Sample files" tab with one row per file, the entry file selected
        self.assertTrue(S.wait_until(lambda: bool(shown), 60), "the finished report was not shown")
        view = win.report_view
        self.assertEqual(norm(view.source_path), norm(entry.report_path))
        self.assertIn("bundle_gui (3 files)", view.title_label.text())
        self.assertIn("(3 files)", win.tabs.tabText(win.tabs.indexOf(view)))
        table = view.tables["sample_files"]
        self.assertEqual(table.row_count(), 3)
        self.assertEqual([r.get("path") for r in table.records() if r.get("is_entry")], [self.HELPER])
        self.assertEqual((table.current_record() or {}).get("path"), self.HELPER)
        self.assertEqual(view.tabs.tabText(TAB_NAMES.index("Sample files")), "Sample files (3)")
        rows = [r.get("path") for r in table.visible_records()]
        table.select_row(rows.index(self.SETUP))
        details = view.sample_file_details.toPlainText()
        self.assertIn("Own static analysis", details)
        self.assertIn("Signatures: ", details)
        plugins_line = next(line for line in details.splitlines() if line.strip().startswith("Plugins:"))
        self.assertIn("hashes ok", plugins_line)
        self.assertFalse(any(name in plugins_line for name in setup_pass["signatures"]), plugins_line)
        self.assertTrue(view.select_tab("Sample files"))
        S.process(200)
        S.save_shot(win, "bundle_report_sample_files")
        view.select_tab("Overview")

    def test_4_split_and_group(self):
        win = self.win
        entry = self.bundle_entry()
        self.assertEqual(win.split_bundle(entry), 3)
        self.assertNotIn(entry, win.entries)
        self.assertEqual([norm(e.path) for e in win.entries], [norm(self.path_of(rel)) for rel in self.FILES])
        self.assertFalse(any(e.is_bundle for e in win.entries))
        self.assertTrue(all(e.status_text() == "queued" for e in win.entries))
        self.assertEqual(win.split_bundle(win.entries[0]), 0)  # not a multi-file sample

        # select two files -> the menu offers to analyse them together
        setup, _config, helper = win.entries
        self.select_only([setup, helper])
        texts = self.menu_texts(helper)
        self.assertIn("Analyse the 2 selected files together as one sample", texts)
        self.assertNotIn("Choose entry point\u2026", texts)
        self.assertEqual(win.group_selected(), 1)
        self.assertEqual(len(win.entries), 2)
        group = win.entries[0]  # at the position of the first selected file
        self.assertTrue(group.is_bundle)
        self.assertEqual(group.spec.kind, "files")
        self.assertEqual(norm(group.spec.root), norm(self.folder))
        self.assertEqual(sorted(group.spec.files), sorted([self.SETUP, self.HELPER]))
        self.assertEqual(group.display_name(), "bundle_gui (2 files)")
        self.assertEqual(group.size, os.path.getsize(self.path_of(self.SETUP)) * 2)
        self.assertIn("2 selected files analysed together", group.tooltip())
        self.assertEqual(norm(win.entries[1].path), norm(self.path_of(self.CONFIG)))
        self.assertEqual(win.selected_entries(), [group])

        # the same folder can be queued as a whole next to the group (another sample)
        self.assertEqual(win.add_paths(self.folder, folder_mode="bundle"), 1)
        self.assertEqual(len(win.entries), 3)
        self.select_only([])
        self.assertEqual(win.group_selected(), 0)  # nothing selected

        # splitting the group restores its two files at its position
        self.assertEqual(win.split_bundle(group), 2)
        self.assertEqual([norm(e.path) for e in win.entries[:2]],
                         [norm(self.path_of(self.SETUP)), norm(self.path_of(self.HELPER))])
        win.clear_queue()
        self.assertEqual(win.entries, [])

    def test_5_launch_methods_and_settings(self):
        win = self.win
        panel = win.options
        combo = panel.method_combo
        names = [combo.itemData(i) for i in range(combo.count())]
        self.assertEqual(names, list(executor.METHODS))
        for name in ("auto", "direct", "rundll32", "regsvr32", "msiexec", "powershell", "mount"):
            self.assertIn(name, names)
        self.assertEqual(combo.currentData(), "auto")
        combo.setCurrentIndex(combo.findData("rundll32"))
        self.assertIn("rundll32", combo.toolTip())

        # a launch method registered by a plugin appears after a refresh; the selection is kept
        name = "adapt-gui-test-method"
        executor.register_method(name, "GUI test launch method", lambda planner: None)
        try:
            panel.refresh_methods()
            self.assertGreaterEqual(combo.findData(name), 0)
            self.assertEqual(combo.currentData(), "rundll32")
            self.assertEqual(panel.build_options().execution_method, "rundll32")
            combo.setCurrentIndex(combo.findData(name))
            self.assertIn("GUI test launch method", combo.toolTip())
        finally:
            executor.METHODS.pop(name, None)
            executor._CUSTOM_METHODS.pop(name, None)
        panel.refresh_methods()  # the method is gone -> back to "auto"
        self.assertLess(combo.findData(name), 0)
        self.assertEqual(combo.currentData(), "auto")

        # Settings -> General -> Multi-file samples
        known = list(win._dialogs)
        win.show_settings()
        S.process(200)
        dialog = next((d for d in win._dialogs if d not in known and hasattr(d, "editor")), None)
        self.assertIsNotNone(dialog, "the settings dialog was not shown")
        try:
            S.wait_until(lambda: bool(getattr(dialog, "plugins_ready", True)), 60)
            editor = dialog.editor("bundle.folder_mode")
            self.assertIsNotNone(editor)
            widget = editor.widget
            self.assertEqual([widget.itemText(i) for i in range(widget.count())], list(FOLDER_MODE_TITLES.values()))
            self.assertEqual(widget.currentData(), "ask")
            for key in ("bundle.expand_archives", "bundle.max_files", "bundle.max_static_members",
                        "bundle.member_static_plugins"):
                self.assertIsNotNone(dialog.editor(key), key)
        finally:
            dialog.close()
            S.process(100)


if __name__ == "__main__":
    unittest.main()
