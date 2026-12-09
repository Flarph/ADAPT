r"""Multi-file samples ("bundles") on the command line - ``adapt/cli.py``.

Covered:

* ``plan_samples`` - what ``adapt-cli analyze`` analyses: a folder in every folder mode ("bundle",
  "separate", "ask" with a scripted answer), single-file folders (always that file, never a question),
  empty folders (skipped with a warning), loose files (separate samples, or ONE sample under their common
  parent folder with --bundle/--entry), ZIP archives (passed through as one file), ``--recursive``,
  ``--entry`` (file name, relative path, back or forward slashes, absolute path, unknown name), the same
  file or folder typed in different ways, wildcards, missing paths and the BundleError fallback; the
  helpers ``_entry_for``, ``_first_files`` and ``expand_paths``; and a read-only check that the planned
  BundleSpec objects are understood by ``adapt.core.bundle.collect`` (copies of System32 files are hashed
  and identified, never run);
* ``_folder_mode`` (command line flags first, then the setting ``bundle.folder_mode`` - default "ask")
  and the console question ``_ask_folder_mode``;
* ``cmd_analyze`` through ``cli.main()``: argument checks that return exit code 2, the folder question
  (only on an interactive console, never with -q/--json), ``--set``/``-c`` configuration, the banner
  "Samples: N (K multi-file)", the progress lines and the text / ``--json`` summary of multi-file samples;
* ``adapt-cli methods`` (text and ``--json``), including a launch method registered by a plugin;
* ``_bundle_summary``, ``_sample_label``, ``_ProgressPrinter`` and the parser options.

Nothing is analysed or executed: ``AnalysisPipeline`` is replaced by a fake that records what reaches
``analyze_batch``, every run uses --no-dynamic and ``adapt.core.vm.decide``/``get_provider`` are patched
to fail loudly. Console output is captured by patching ``adapt.cli._print`` (or stdout for ``methods``);
the configuration is a temporary file that is never written.

Run from the project root (only this module):

    $env:PYTHONDONTWRITEBYTECODE='1'; $env:QT_QPA_PLATFORM='offscreen'; $env:PYTHONPATH=(Get-Location).Path
    .\.venv\Scripts\python.exe -u -m unittest tests.core.test_cli_bundle -v
"""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import logging
import os
import re
import shutil
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import adapt.cli as cli  # noqa: E402
from adapt import APP_FULL_NAME, __version__  # noqa: E402
from adapt.core import executor  # noqa: E402
from adapt.core import vm as vm_pkg  # noqa: E402
from adapt.core.bundle import BundleError, BundleSpec, collect  # noqa: E402
from adapt.core.config import Config  # noqa: E402
from adapt.core.environment import EnvironmentInfo  # noqa: E402
from adapt.core.events import EV_SAMPLE_STARTED, CancelToken  # noqa: E402
from adapt.core.models import AnalysisReport, Finding, GeneratedRule, Sample, SampleBundle  # noqa: E402
from adapt.core.registry import PluginManager as REAL_PLUGIN_MANAGER  # noqa: E402

REAL_LOAD_CONFIG = cli._load_config
MZ = b"MZ" + b"\0" * 62                  # looks like the start of a PE file; never executed
SYSTEM32 = Path(os.environ.get("WINDIR", r"C:\Windows")) / "System32"
REAL_PE = (SYSTEM32 / "whoami.exe", SYSTEM32 / "version.dll")
NOTICE = "Folders are analysed as ONE multi-file sample each (--separate analyses every file on its own)"
DEFAULT_RUN = "static: True | dynamic: False | timeout: 60s | rules: yara, sigma, snort"


# ======================================================================
# helpers
# ======================================================================


def temp_dir(test: unittest.TestCase) -> Path:
    path = Path(tempfile.mkdtemp(prefix="adapt_clibundle_"))
    test.addCleanup(shutil.rmtree, path, True)
    return path


def write(path: Path, data: bytes = MZ) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


def make_pack(folder: Path) -> Path:
    """A typical side-loading case: Setup.exe + version.dll + data\\config.dat (stubs, never executed)."""
    write(folder / "Setup.exe")
    write(folder / "version.dll")
    write(folder / "data" / "config.dat", b"[settings]\nkey=1\n")
    return folder


def make_zip(path: Path) -> Path:
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("Setup.exe", MZ)
        archive.writestr("version.dll", MZ)
    return path


def top_files(folder: Path) -> list[str]:
    """What "separate" plans for a folder made by make_pack (data\\config.dat is in a sub-folder)."""
    return [str(folder / "Setup.exe"), str(folder / "version.dll")]


def all_files(folder: Path) -> list[str]:
    """What "separate" + recursive plans for a folder made by make_pack."""
    return [str(folder / "data" / "config.dat")] + top_files(folder)


def folder_spec(folder, entry: str = "") -> BundleSpec:
    """What plan_samples returns for a folder analysed as ONE sample."""
    return BundleSpec(root=os.path.abspath(str(folder)), entry=entry, source="folder")


def chdir(test: unittest.TestCase, folder) -> None:
    """Change the working folder for the rest of the test (restored before the temp folder is removed)."""
    old = os.getcwd()
    os.chdir(folder)
    test.addCleanup(os.chdir, old)


def fail_ask(folder) -> str:
    raise AssertionError(f"unexpected question about {folder}")


class LogRecorder(logging.Handler):
    def __init__(self):
        super().__init__(logging.DEBUG)
        self.records: list[logging.LogRecord] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.records.append(record)

    def messages(self, level: int = logging.WARNING) -> list[str]:
        return [r.getMessage() for r in self.records if r.levelno >= level]


def record_logs(test: unittest.TestCase, name: str = "adapt.cli") -> LogRecorder:
    """Collect the records of logger ``name`` for the rest of the test (and keep them off the console).

    The logger is re-enabled first: another test module may have disabled it (logging.config, logging.disable).
    """
    logger = logging.getLogger(name)
    saved = (logger.level, logger.propagate, logger.disabled, logging.root.manager.disable)
    handler = LogRecorder()
    logger.addHandler(handler)
    logger.setLevel(logging.DEBUG)
    logger.propagate = False
    logger.disabled = False
    logging.disable(logging.NOTSET)

    def restore():
        logger.removeHandler(handler)
        logger.setLevel(saved[0])
        logger.propagate = saved[1]
        logger.disabled = saved[2]
        logging.disable(saved[3])

    test.addCleanup(restore)
    return handler


class Capture:
    """Replacement for ``adapt.cli._print``."""

    def __init__(self):
        self.lines: list[str] = []

    def __call__(self, text: str = "") -> None:
        self.lines.append(text)


def host_env(**kw) -> EnvironmentInfo:
    data = {"hostname": "ANALYST-WS01", "username": "analyst", "os_name": "Windows"}
    data.update(kw)
    return EnvironmentInfo(**data)


def protect_method_tables(test: unittest.TestCase) -> None:
    """Undo executor.register_method calls made during the test (the tables are module globals)."""
    for table in (executor.METHODS, executor.AUTO_METHODS, executor.UNSUPPORTED_REASONS,
                  executor._CUSTOM_METHODS, executor._CUSTOM_AUTO):
        patcher = mock.patch.dict(table)
        patcher.start()
        test.addCleanup(patcher.stop)
    saved = set(executor.EXECUTABLE_CATEGORIES)

    def restore():                       # the same set object is shared with adapt.core.filetypes
        executor.EXECUTABLE_CATEGORIES.clear()
        executor.EXECUTABLE_CATEGORIES.update(saved)

    test.addCleanup(restore)


def file_report(path: str, verdict: str = "clean", score: int = 0) -> AnalysisReport:
    report = AnalysisReport(sample=Sample(path=path, name=Path(path).name, sha256="a" * 64))
    report.verdict, report.score = verdict, score
    return report


def bundle_report(spec: BundleSpec, verdict: str = "malicious", score: int = 87) -> AnalysisReport:
    """The report of a multi-file sample: report.sample is the entry file, report.bundle the whole set."""
    entry = spec.entry or "Setup.exe"
    report = AnalysisReport(sample=Sample(path=os.path.join(spec.root, entry), name=Path(entry).name,
                                          sha256="c" * 64))
    report.bundle = SampleBundle(name=spec.display_name, root=spec.root, entry=entry, file_count=3,
                                 sha256="b" * 64, source=spec.kind)
    report.verdict, report.score = verdict, score
    report.findings = [Finding(id="F1", name="Side-loaded DLL")]
    report.rules = [GeneratedRule(rule_type="yara", name="r1", content="rule r1 { condition: true }")]
    return report


class FakePipeline:
    """Stands in for AnalysisPipeline: records the samples and options handed to analyze_batch."""

    def __init__(self, env: EnvironmentInfo, bus, out_root: Path):
        self.environment = env
        self.bus = bus
        self.plugins = SimpleNamespace(names=lambda: ["json_report"])
        self.cancel = CancelToken()
        self.confirm_physical_host = None
        self.calls: list = []
        self.out_root = out_root
        self.before_results = None       # callable(fake, samples): emit events, raise KeyboardInterrupt...

    def analyze_batch(self, samples, options):
        self.calls.append((list(samples), options))
        if self.before_results is not None:
            self.before_results(self, samples)
        results = []
        for index, sample in enumerate(samples):
            report = bundle_report(sample) if isinstance(sample, BundleSpec) else file_report(str(sample))
            results.append(SimpleNamespace(report=report, shared={"html_report": f"report{index}.html"},
                                           output_dir=self.out_root / f"{index:02d}_{report.sample.name}"))
        return results


# ======================================================================
# plan_samples: folders
# ======================================================================


class PlanSamplesFolderModeTests(unittest.TestCase):
    """A folder named on the command line, in every folder mode."""

    def setUp(self):
        self.tmp = temp_dir(self)
        self.logs = record_logs(self)
        self.pack = make_pack(self.tmp / "case1")

    def test_bundle_mode_makes_the_folder_one_sample(self):
        plan = cli.plan_samples([str(self.pack)], folder_mode="bundle")
        self.assertEqual(plan, [folder_spec(self.pack)])
        spec = plan[0]
        self.assertEqual(spec.files, [])                 # empty: every file below the root belongs to it
        self.assertEqual(spec.kind, "folder")
        self.assertEqual(spec.display_name, "case1")
        self.assertTrue(os.path.isabs(spec.root))
        self.assertEqual(self.logs.messages(), [])

    def test_bundle_is_the_default_mode(self):
        self.assertEqual(cli.plan_samples([str(self.pack)]), [folder_spec(self.pack)])

    def test_separate_mode_analyses_the_top_level_files(self):
        self.assertEqual(cli.plan_samples([str(self.pack)], folder_mode="separate"), top_files(self.pack))

    def test_separate_and_recursive_include_the_sub_folders(self):
        plan = cli.plan_samples([str(self.pack)], recursive=True, folder_mode="separate")
        self.assertEqual(plan, all_files(self.pack))

    def test_recursive_does_not_split_a_folder_analysed_as_one_sample(self):
        plan = cli.plan_samples([str(self.pack)], recursive=True, folder_mode="bundle")
        self.assertEqual(plan, [folder_spec(self.pack)])

    def test_unknown_mode_falls_back_to_one_sample(self):
        for mode in ("weird", ""):
            with self.subTest(mode=mode):
                self.assertEqual(cli.plan_samples([str(self.pack)], folder_mode=mode), [folder_spec(self.pack)])

    def test_ask_mode_uses_the_answer_for_the_folder(self):
        asked = []

        def ask(folder):
            asked.append(folder)
            return "separate"

        self.assertEqual(cli.plan_samples([str(self.pack)], folder_mode="ask", ask=ask), top_files(self.pack))
        self.assertEqual(asked, [self.pack])
        self.assertIsInstance(asked[0], Path)

    def test_ask_mode_separate_answer_with_recursive_includes_the_sub_folders(self):
        plan = cli.plan_samples([str(self.pack)], recursive=True, folder_mode="ask", ask=lambda folder: "separate")
        self.assertEqual(plan, all_files(self.pack))

    def test_ask_mode_any_other_answer_means_one_sample(self):
        for answer in ("bundle", None, "", "together"):
            with self.subTest(answer=answer):
                plan = cli.plan_samples([str(self.pack)], folder_mode="ask", ask=lambda folder: answer)
                self.assertEqual(plan, [folder_spec(self.pack)])

    def test_ask_mode_without_a_callback_means_one_sample(self):
        self.assertEqual(cli.plan_samples([str(self.pack)], folder_mode="ask"), [folder_spec(self.pack)])

    def test_each_folder_gets_its_own_answer(self):
        other = make_pack(self.tmp / "case2")
        answers = {self.pack: "separate", other: "bundle"}
        plan = cli.plan_samples([str(self.pack), str(other)], folder_mode="ask", ask=lambda folder: answers[folder])
        self.assertEqual(plan, top_files(self.pack) + [folder_spec(other)])

    def test_single_file_folder_is_that_file_in_every_mode_without_a_question(self):
        lone = write(self.tmp / "one" / "a" / "b" / "only.exe")
        for mode in cli.FOLDER_MODES:
            for recursive in (False, True):
                with self.subTest(mode=mode, recursive=recursive):
                    ask = mock.Mock(side_effect=fail_ask)
                    plan = cli.plan_samples([str(self.tmp / "one")], recursive=recursive, folder_mode=mode, ask=ask)
                    self.assertEqual(plan, [str(lone)])
                    ask.assert_not_called()

    def test_single_file_folder_ignores_entry(self):
        lone = write(self.tmp / "one" / "only.exe")
        plan = cli.plan_samples([str(self.tmp / "one")], folder_mode="bundle", entry="only.exe", group_files=True)
        self.assertEqual(plan, [str(lone)])              # nothing to keep together: a plain file

    def test_folder_with_one_file_and_empty_sub_folders_is_that_file(self):
        lone = write(self.tmp / "pkg" / "run.exe")
        (self.tmp / "pkg" / "empty1").mkdir()
        (self.tmp / "pkg" / "empty2" / "deeper").mkdir(parents=True)
        self.assertEqual(cli.plan_samples([str(self.tmp / "pkg")], folder_mode="ask", ask=fail_ask), [str(lone)])

    def test_empty_folder_is_skipped_with_a_warning(self):
        empty = self.tmp / "empty"
        (empty / "sub" / "subsub").mkdir(parents=True)  # sub-folders without files do not count
        for mode in cli.FOLDER_MODES:
            with self.subTest(mode=mode):
                self.logs.records.clear()
                self.assertEqual(cli.plan_samples([str(empty)], folder_mode=mode, ask=fail_ask), [])
                self.assertEqual(self.logs.messages(), [f"Folder is empty: {empty}"])

    def test_empty_folder_does_not_stop_the_others(self):
        empty = self.tmp / "empty"
        empty.mkdir()
        plan = cli.plan_samples([str(empty), str(self.pack)], folder_mode="bundle")
        self.assertEqual(plan, [folder_spec(self.pack)])
        self.assertEqual(self.logs.messages(), [f"Folder is empty: {empty}"])

    def test_command_line_order_is_kept(self):
        other = make_pack(self.tmp / "case2")
        lone = write(self.tmp / "lone.exe")
        plan = cli.plan_samples([str(other), str(lone), str(self.pack)], folder_mode="bundle")
        self.assertEqual(plan, [folder_spec(other), str(lone), folder_spec(self.pack)])

    def test_files_only_in_sub_folders_need_recursive_when_separate(self):
        dist = self.tmp / "dist"
        exe = write(dist / "bin" / "a.exe")
        dll = write(dist / "lib" / "b.dll")
        self.assertEqual(cli.plan_samples([str(dist)], folder_mode="separate"), [])   # no top-level file
        self.assertEqual(cli.plan_samples([str(dist)], recursive=True, folder_mode="separate"), [str(exe), str(dll)])
        self.assertEqual(cli.plan_samples([str(dist)], folder_mode="bundle"), [folder_spec(dist)])


# ======================================================================
# plan_samples: loose files and ZIP archives
# ======================================================================


class PlanSamplesLooseFilesTests(unittest.TestCase):
    """Files named on the command line: separate samples, or ONE sample with --bundle/--entry."""

    def setUp(self):
        self.tmp = temp_dir(self)
        self.logs = record_logs(self)
        self.host = write(self.tmp / "loose" / "x" / "host.exe")
        self.lib = write(self.tmp / "loose" / "y" / "z" / "lib.dll")
        self.files = [str(self.host), str(self.lib)]

    def test_loose_files_are_separate_samples_unless_grouped(self):
        for mode in cli.FOLDER_MODES:
            with self.subTest(mode=mode):
                self.assertEqual(cli.plan_samples(self.files, folder_mode=mode, ask=fail_ask), self.files)

    def test_grouped_files_become_one_sample_under_their_common_parent_folder(self):
        plan = cli.plan_samples(self.files, group_files=True)
        self.assertEqual(plan, [BundleSpec(root=str(self.tmp / "loose"), files=["x/host.exe", "y/z/lib.dll"],
                                           name="loose", source="files")])
        self.assertEqual(plan[0].kind, "files")
        self.assertEqual(self.logs.messages(), [])

    def test_grouped_files_of_one_folder(self):
        a = write(self.tmp / "same" / "a.exe")
        b = write(self.tmp / "same" / "b.dll")
        plan = cli.plan_samples([str(a), str(b)], group_files=True)
        self.assertEqual(plan, [BundleSpec(root=str(self.tmp / "same"), files=["a.exe", "b.dll"], name="same",
                                           source="files")])

    def test_group_takes_the_place_of_its_first_file(self):
        pack = make_pack(self.tmp / "case1")
        group = BundleSpec(root=str(self.tmp / "loose"), files=["x/host.exe", "y/z/lib.dll"], name="loose",
                           source="files")
        plan = cli.plan_samples([str(self.host), str(pack), str(self.lib)], group_files=True)
        self.assertEqual(plan, [group, folder_spec(pack)])
        plan = cli.plan_samples([str(pack), str(self.host), str(self.lib)], group_files=True)
        self.assertEqual(plan, [folder_spec(pack), group])

    def test_a_single_loose_file_stays_a_plain_file_when_grouping(self):
        plan = cli.plan_samples([str(self.host)], group_files=True, entry="host.exe")
        self.assertEqual(plan, [str(self.host)])

    def test_a_single_file_folder_joins_the_group(self):
        write(self.tmp / "loose" / "one" / "a" / "only.exe")
        plan = cli.plan_samples([str(self.tmp / "loose" / "one"), str(self.host)], group_files=True)
        self.assertEqual(len(plan), 1)
        self.assertEqual(plan[0].root, str(self.tmp / "loose"))
        self.assertEqual(plan[0].files, ["one/a/only.exe", "x/host.exe"])

    def test_wildcard_matches_are_grouped_too(self):
        write(self.tmp / "same" / "a.exe")
        write(self.tmp / "same" / "b.dll")
        plan = cli.plan_samples([str(self.tmp / "same" / "*")], group_files=True)
        self.assertEqual(len(plan), 1)
        self.assertEqual(plan[0].root, str(self.tmp / "same"))
        self.assertEqual(sorted(plan[0].files), ["a.exe", "b.dll"])
        self.assertEqual(plan[0].source, "files")

    def test_zip_archive_is_passed_through_as_one_file(self):
        archive = make_zip(self.tmp / "lure.zip")
        cases = ({}, {"folder_mode": "separate"}, {"folder_mode": "ask", "ask": fail_ask}, {"recursive": True},
                 {"group_files": True}, {"group_files": True, "entry": "Setup.exe"})
        for kwargs in cases:
            with self.subTest(kwargs=sorted(kwargs)):
                # the planner never opens the archive - the pipeline unpacks it into one multi-file sample
                self.assertEqual(cli.plan_samples([str(archive)], **kwargs), [str(archive)])

    def test_zip_named_with_another_file_is_a_member_of_the_group(self):
        archive = make_zip(self.tmp / "lure.zip")
        plan = cli.plan_samples([str(archive), str(self.host)], group_files=True)
        self.assertEqual(plan, [BundleSpec(root=str(self.tmp), files=["lure.zip", "loose/x/host.exe"],
                                           name=self.tmp.name, source="files")])


# ======================================================================
# plan_samples: --entry
# ======================================================================


class PlanSamplesEntryTests(unittest.TestCase):
    """--entry: the file of a multi-file sample that is launched (relative to the sample's root folder)."""

    def setUp(self):
        self.tmp = temp_dir(self)
        self.logs = record_logs(self)
        self.pack = make_pack(self.tmp / "case1")
        (self.tmp / "elsewhere").mkdir()
        chdir(self, self.tmp / "elsewhere")             # relative entries must not resolve by accident

    def entry_of(self, entry: str, items=None, **kwargs) -> str:
        plan = cli.plan_samples(items or [str(self.pack)], folder_mode="bundle", entry=entry, **kwargs)
        self.assertEqual(len(plan), 1, plan)
        self.assertIsInstance(plan[0], BundleSpec)
        return plan[0].entry

    def test_entry_by_file_name(self):
        self.assertEqual(self.entry_of("Setup.exe"), "Setup.exe")
        self.assertEqual(self.entry_of("version.dll"), "version.dll")

    def test_entry_by_relative_path_with_either_separator(self):
        for entry in ("data\\config.dat", "data/config.dat", ".\\data\\config.dat", "data\\\\config.dat"):
            with self.subTest(entry=entry):
                self.assertEqual(self.entry_of(entry), "data/config.dat")

    def test_entry_by_absolute_path_inside_the_folder(self):
        absolute = str(self.pack / "data" / "config.dat")
        for entry in (absolute, absolute.replace("\\", "/")):
            with self.subTest(entry=entry):
                self.assertEqual(self.entry_of(entry), "data/config.dat")
        self.assertEqual(self.entry_of(str(self.pack / "version.dll")), "version.dll")

    def test_entry_relative_to_the_current_folder(self):
        chdir(self, self.pack / "data")
        self.assertEqual(self.entry_of("config.dat"), "data/config.dat")
        self.assertEqual(cli.plan_samples([".."], folder_mode="bundle", entry="config.dat"),
                         [folder_spec(self.pack, "data/config.dat")])

    def test_unknown_entry_is_kept_for_the_bundle_to_resolve(self):
        self.assertEqual(self.entry_of("nothing.exe"), "nothing.exe")
        self.assertEqual(self.logs.messages(), [])

    def test_entry_outside_the_folder_is_kept_as_typed(self):
        outside = write(self.tmp / "other" / "Setup.exe")
        self.assertEqual(self.entry_of(str(outside)), str(outside).replace("\\", "/"))
        self.assertEqual(self.entry_of("C:\\other\\Setup.exe"), "C:/other/Setup.exe")

    def test_entry_applies_to_every_multi_file_sample(self):
        other = make_pack(self.tmp / "case2")
        plan = cli.plan_samples([str(self.pack), str(other)], folder_mode="bundle", entry="version.dll")
        self.assertEqual(plan, [folder_spec(self.pack, "version.dll"), folder_spec(other, "version.dll")])

    def test_entry_of_grouped_files(self):
        host = write(self.tmp / "loose" / "x" / "host.exe")
        lib = write(self.tmp / "loose" / "y" / "z" / "lib.dll")
        items = [str(host), str(lib)]
        self.assertEqual(self.entry_of("lib.dll", items, group_files=True), "lib.dll")
        self.assertEqual(self.entry_of(str(lib), items, group_files=True), "y/z/lib.dll")
        self.assertEqual(self.entry_of("y\\z\\lib.dll", items, group_files=True), "y/z/lib.dll")
        self.assertEqual(self.entry_of("", items, group_files=True), "")

    def test_entry_for_helper(self):
        self.assertEqual(cli._entry_for(self.pack, ""), "")
        self.assertEqual(cli._entry_for(self.pack, str(self.pack / "version.dll")), "version.dll")
        self.assertEqual(cli._entry_for(str(self.pack), str(self.pack / "data" / "config.dat")), "data/config.dat")
        self.assertEqual(cli._entry_for(self.pack, "Setup.exe"), "Setup.exe")       # no such file here: as typed
        outside = str(self.pack / "Setup.exe")
        self.assertEqual(cli._entry_for(self.pack / "data", outside), outside)      # not below the root


# ======================================================================
# plan_samples: duplicates, wildcards, missing paths, BundleError fallback
# ======================================================================


class PlanSamplesDuplicatesAndErrorsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = temp_dir(self)
        self.logs = record_logs(self)
        self.pack = make_pack(self.tmp / "case1")
        self.setup = str(self.pack / "Setup.exe")

    def test_same_file_spelled_differently_is_planned_once(self):
        spellings = [self.setup, self.setup.upper(), self.setup.replace("\\", "/"),
                     str(self.pack / "data" / ".." / "Setup.exe")]
        for group in (False, True):
            with self.subTest(group_files=group):
                self.assertEqual(cli.plan_samples(spellings, group_files=group), [self.setup])  # first spelling

    def test_relative_spellings_of_one_file_are_planned_once(self):
        chdir(self, self.tmp)
        plan = cli.plan_samples(["case1\\Setup.exe", ".\\case1\\.\\Setup.exe", "case1\\data\\..\\Setup.exe",
                                 "CASE1/SETUP.EXE"])
        self.assertEqual(plan, ["case1\\Setup.exe"])

    def test_same_folder_spelled_differently_is_one_sample(self):
        chdir(self, self.tmp)
        spellings = ["case1", ".\\case1\\", "CASE1", str(self.pack), str(self.pack) + "\\", str(self.pack).lower()]
        self.assertEqual(cli.plan_samples(spellings, folder_mode="bundle"), [folder_spec(self.pack)])
        self.assertEqual(cli.plan_samples(spellings, folder_mode="ask"), [folder_spec(self.pack)])  # no callback

    def test_same_folder_twice_in_separate_mode_lists_each_file_once(self):
        plan = cli.plan_samples([str(self.pack), str(self.pack).upper() + "\\"], folder_mode="separate")
        self.assertEqual(plan, top_files(self.pack))

    def test_same_folder_given_twice_is_asked_about_once(self):
        # Regression: plan_samples checked for duplicate folders (first_time) only for the "bundle" answer,
        # after asking. The same folder typed twice ("case1" and "CASE1\") was asked about twice and, with
        # different answers, planned both as ONE multi-file sample AND file by file.
        answers = iter(["bundle", "separate"])
        asked = []

        def ask(folder):
            asked.append(folder)
            return next(answers)

        plan = cli.plan_samples([str(self.pack), str(self.pack).upper() + "\\"], folder_mode="ask", ask=ask)
        self.assertEqual(plan, [folder_spec(self.pack)])
        self.assertEqual(len(asked), 1)

    def test_missing_path_is_skipped_with_a_warning(self):
        missing = self.tmp / "missing.exe"
        self.assertEqual(cli.plan_samples([str(missing), self.setup]), [self.setup])
        self.assertEqual(self.logs.messages(), [f"Not found: {missing}"])

    def test_wildcard_without_match_is_reported(self):
        pattern = str(self.tmp / "nothing*.exe")
        self.assertEqual(cli.plan_samples([pattern]), [])
        self.assertEqual(self.logs.messages(), [f"No match for {pattern}"])

    def test_wildcards_matching_files(self):
        plan = cli.plan_samples([str(self.pack / "*.dll"), str(self.pack / "Set?p.exe")])
        self.assertEqual(plan, [str(self.pack / "version.dll"), self.setup])

    def test_wildcard_matching_folders_plans_each_folder(self):
        other = make_pack(self.tmp / "case2")
        for mode, expected in (("bundle", [folder_spec(self.pack), folder_spec(other)]),
                               ("separate", top_files(self.pack) + top_files(other))):
            with self.subTest(mode=mode):
                plan = cli.plan_samples([str(self.tmp / "case*")], folder_mode=mode)
                self.assertEqual(sorted(plan, key=str), sorted(expected, key=str))

    def test_double_star_needs_recursive(self):
        top = write(self.tmp / "deep" / "top.exe")
        mid = write(self.tmp / "deep" / "x" / "mid.exe")
        low = write(self.tmp / "deep" / "x" / "y" / "low.exe")
        pattern = str(self.tmp / "deep" / "**" / "*.exe")
        self.assertEqual(cli.plan_samples([pattern]), [str(mid)])              # "**" is "*" without -r
        self.assertEqual(sorted(cli.plan_samples([pattern], recursive=True)), sorted([str(top), str(mid), str(low)]))

    def test_bundle_error_falls_back_to_one_sample_per_file(self):
        host = write(self.tmp / "loose" / "x" / "host.exe")
        lib = write(self.tmp / "loose" / "y" / "z" / "lib.dll")
        error = BundleError("the selected files must be on the same drive")
        with mock.patch.object(BundleSpec, "from_files", side_effect=error) as from_files:
            plan = cli.plan_samples([str(self.pack), str(host), str(lib)], group_files=True)
        from_files.assert_called_once_with([str(host), str(lib)])
        self.assertEqual(plan, [folder_spec(self.pack), str(host), str(lib)])
        self.assertEqual(self.logs.messages(logging.ERROR),
                         ["The files cannot be analysed together (the selected files must be on the same drive) "
                          "- each is analysed on its own"])

    def test_bundle_error_fallback_keeps_the_place_of_the_group(self):
        host = write(self.tmp / "loose" / "x" / "host.exe")
        lib = write(self.tmp / "loose" / "y" / "z" / "lib.dll")
        with mock.patch.object(BundleSpec, "from_files", side_effect=BundleError("no")):
            plan = cli.plan_samples([str(host), str(self.pack), str(lib)], group_files=True, entry="lib.dll")
        self.assertEqual(plan, [str(host), str(lib), folder_spec(self.pack, "lib.dll")])

    @unittest.skipUnless(os.name == "nt", "drive letters are a Windows concept")
    def test_files_on_different_drives_raise_the_error_handled_by_the_fallback(self):
        with self.assertRaises(BundleError):
            BundleSpec.from_files([r"C:\cases\host.exe", r"D:\cases\lib.dll"])  # no file system access

    def test_existing_names_with_square_brackets_are_used_literally(self):
        # Regression: plan_samples treated every argument that contains "[" as a wildcard pattern even when
        # it named an existing file or folder. A browser download such as "invoice[1].exe" or a case folder
        # such as "APT[2024]" matched nothing ("[1]" is a character class) and was dropped with "No match".
        exe = write(self.tmp / "dl" / "invoice[1].exe")
        case = make_pack(self.tmp / "APT[2024]")
        plan = cli.plan_samples([str(exe), str(case)], folder_mode="bundle")
        self.assertEqual(plan, [str(exe), folder_spec(case)])
        self.assertEqual(self.logs.messages(), [])


class ExpandPathsAndFirstFilesTests(unittest.TestCase):
    def setUp(self):
        self.tmp = temp_dir(self)
        self.logs = record_logs(self)
        self.pack = make_pack(self.tmp / "case1")

    def test_first_files_tells_empty_single_and_multi_file_folders_apart(self):
        empty = self.tmp / "empty"
        (empty / "sub").mkdir(parents=True)
        self.assertEqual(cli._first_files(empty), [])
        lone = write(self.tmp / "one" / "a" / "only.exe")
        self.assertEqual(cli._first_files(self.tmp / "one"), [str(lone)])
        self.assertEqual(cli._first_files(self.pack), top_files(self.pack))     # stops after two files
        self.assertEqual(cli._first_files(self.pack, limit=1), [str(self.pack / "Setup.exe")])
        self.assertEqual(sorted(cli._first_files(self.pack, limit=10)), sorted(all_files(self.pack)))

    def test_expand_paths_lists_the_files_of_folders(self):
        self.assertEqual(cli.expand_paths([str(self.pack)]), top_files(self.pack))
        self.assertEqual(cli.expand_paths([str(self.pack)], recursive=True), all_files(self.pack))

    def test_expand_paths_removes_duplicates_and_reports_missing_paths(self):
        missing = str(self.tmp / "missing.exe")
        pattern = str(self.tmp / "none*.dll")
        setup = str(self.pack / "Setup.exe")
        files = cli.expand_paths([setup, setup.upper(), missing, pattern, str(self.pack)])
        self.assertEqual(files, top_files(self.pack))
        self.assertEqual(self.logs.messages(), [f"Not found: {missing}", f"No match for {pattern}"])

    def test_expand_paths_uses_existing_names_with_square_brackets_literally(self):
        # Regression: expand_paths had the same glob problem as plan_samples: an existing file named
        # "invoice[1].exe" was treated as a pattern, matched nothing and was dropped.
        exe = write(self.tmp / "dl" / "invoice[1].exe")
        self.assertEqual(cli.expand_paths([str(exe)]), [str(exe)])


@unittest.skipUnless(all(p.is_file() for p in REAL_PE), "needs whoami.exe and version.dll in System32")
class PlannedBundlesAreCollectableTests(unittest.TestCase):
    """The BundleSpec objects planned by the command line work with adapt.core.bundle.collect.

    Read-only: collect() walks, hashes and identifies copies of two System32 files - nothing is executed.
    """

    def setUp(self):
        self.tmp = temp_dir(self)
        self.pack = self.tmp / "case1"
        (self.pack / "data").mkdir(parents=True)
        shutil.copyfile(REAL_PE[0], self.pack / "Setup.exe")
        shutil.copyfile(REAL_PE[1], self.pack / "version.dll")
        (self.pack / "data" / "config.dat").write_bytes(b"[settings]\nkey=1\n")

    def collect_with(self, entry: str):
        plan = cli.plan_samples([str(self.pack)], folder_mode="bundle", entry=entry)
        self.assertEqual(len(plan), 1)
        return collect(plan[0])

    def test_entry_given_on_the_command_line_is_the_launched_file(self):
        cases = (("Setup.exe", "Setup.exe"), ("SETUP.EXE", "Setup.exe"), ("version.dll", "version.dll"),
                 ("data\\config.dat", "data/config.dat"), (str(self.pack / "version.dll"), "version.dll"))
        for entry, expected in cases:
            with self.subTest(entry=entry):
                bundle, warnings = self.collect_with(entry)
                self.assertEqual(bundle.entry, expected)
                self.assertEqual(bundle.entry_reason, "chosen by the user")
                self.assertEqual([f.path for f in bundle.files if f.is_entry], [expected])
                self.assertEqual(bundle.file_count, 3)
                self.assertEqual(warnings, [])

    def test_without_entry_the_executable_is_chosen_automatically(self):
        bundle, warnings = self.collect_with("")
        self.assertEqual((bundle.name, bundle.source, bundle.entry), ("case1", "folder", "Setup.exe"))
        self.assertEqual(sorted(f.path for f in bundle.files), ["Setup.exe", "data/config.dat", "version.dll"])
        self.assertEqual(warnings, [])

    def test_unknown_entry_falls_back_to_the_automatic_choice_with_a_warning(self):
        bundle, warnings = self.collect_with("nothing.exe")
        self.assertEqual(bundle.entry, "Setup.exe")
        self.assertEqual(warnings, ["requested entry file 'nothing.exe' is not part of the bundle - chosen "
                                    "automatically instead"])

    def test_grouped_loose_files_are_collected_as_one_sample(self):
        host = self.tmp / "loose" / "x" / "host.exe"
        lib = self.tmp / "loose" / "y" / "z" / "lib.dll"
        host.parent.mkdir(parents=True)
        lib.parent.mkdir(parents=True)
        shutil.copyfile(REAL_PE[0], host)
        shutil.copyfile(REAL_PE[1], lib)
        plan = cli.plan_samples([str(host), str(lib)], group_files=True, entry=str(lib))
        bundle, warnings = collect(plan[0])
        self.assertEqual((bundle.name, bundle.source), ("loose", "files"))
        self.assertEqual([f.path for f in bundle.files], ["x/host.exe", "y/z/lib.dll"])
        self.assertEqual((bundle.entry, bundle.entry_reason), ("y/z/lib.dll", "chosen by the user"))
        self.assertEqual(warnings, [])


# ======================================================================
# _folder_mode / _ask_folder_mode
# ======================================================================


def folder_args(folder_mode: str = "", entry: str = "", recursive: bool = False) -> SimpleNamespace:
    return SimpleNamespace(folder_mode=folder_mode, entry=entry, recursive=recursive)


class FolderModeTests(unittest.TestCase):
    """bundle | separate | ask: the command line flags first, then the setting bundle.folder_mode."""

    def setUp(self):
        self.tmp = temp_dir(self)
        self.cfg = Config(user_file=self.tmp / "user_config.yaml")

    def test_default_setting_is_ask(self):
        self.assertEqual(self.cfg.get("bundle.folder_mode"), "ask")
        self.assertEqual(cli._folder_mode(folder_args(), self.cfg), "ask")

    def test_setting_values_ignore_case_and_spaces(self):
        for value, expected in (("bundle", "bundle"), ("separate", "separate"), ("ask", "ask"),
                                (" Separate ", "separate"), ("BUNDLE", "bundle"), ("\tAsk\n", "ask")):
            with self.subTest(value=value):
                self.cfg.set("bundle.folder_mode", value)
                self.assertEqual(cli._folder_mode(folder_args(), self.cfg), expected)

    def test_invalid_setting_values_mean_ask(self):
        for value in ("together", "", None, 0, False, True, ["separate"], {"mode": "separate"}, "bundle separate"):
            with self.subTest(value=value):
                self.cfg.set("bundle.folder_mode", value)
                self.assertEqual(cli._folder_mode(folder_args(), self.cfg), "ask")

    def test_missing_setting_means_ask(self):
        no_setting = SimpleNamespace(get=lambda key, default=None: default)
        self.assertEqual(cli._folder_mode(folder_args(), no_setting), "ask")

    def test_setting_from_a_configuration_file(self):
        user_file = self.tmp / "custom.yaml"
        user_file.write_text("bundle:\n  folder_mode: separate\n", encoding="utf-8")
        self.assertEqual(cli._folder_mode(folder_args(), Config(user_file=user_file)), "separate")

    def test_command_line_flags_override_the_setting(self):
        for setting in cli.FOLDER_MODES:
            self.cfg.set("bundle.folder_mode", setting)
            with self.subTest(setting=setting):
                self.assertEqual(cli._folder_mode(folder_args("bundle"), self.cfg), "bundle")
                self.assertEqual(cli._folder_mode(folder_args("separate"), self.cfg), "separate")
                self.assertEqual(cli._folder_mode(folder_args(entry="Setup.exe"), self.cfg), "bundle")
                self.assertEqual(cli._folder_mode(folder_args(recursive=True), self.cfg), "separate")

    def test_recursive_means_separate_unless_bundle_or_entry(self):
        self.assertEqual(cli._folder_mode(folder_args(recursive=True), self.cfg), "separate")
        self.assertEqual(cli._folder_mode(folder_args("bundle", recursive=True), self.cfg), "bundle")
        self.assertEqual(cli._folder_mode(folder_args(entry="Setup.exe", recursive=True), self.cfg), "bundle")
        self.assertEqual(cli._folder_mode(folder_args("separate", recursive=True), self.cfg), "separate")

    def test_parsed_command_lines(self):
        def mode(*argv):
            return cli._folder_mode(cli.build_parser().parse_args(["analyze", "x", *argv]), self.cfg)

        self.assertEqual(mode(), "ask")
        self.assertEqual(mode("--bundle"), "bundle")
        self.assertEqual(mode("--separate"), "separate")
        self.assertEqual(mode("-r"), "separate")
        self.assertEqual(mode("-r", "--bundle"), "bundle")
        self.assertEqual(mode("--recursive", "--entry", "Setup.exe"), "bundle")
        self.assertEqual(mode("--entry", "Setup.exe"), "bundle")


class AskFolderModeTests(unittest.TestCase):
    """The console question for one folder: "bundle" (default) or "separate"."""

    def setUp(self):
        self.out = Capture()
        patcher = mock.patch.object(cli, "_print", self.out)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.folder = Path(r"C:\cases\sideload")

    def answer(self, reply: str) -> str:
        with mock.patch("builtins.input", return_value=reply) as prompt:
            mode = cli._ask_folder_mode(self.folder)
        prompt.assert_called_once_with("Choice [1/2]: ")
        return mode

    def test_question_text(self):
        self.answer("")
        self.assertEqual(len(self.out.lines), 3)
        self.assertEqual(self.out.lines[0], "\nC:\\cases\\sideload contains several files. Analyse them:")
        self.assertTrue(self.out.lines[1].startswith("  [1] together as ONE sample (default"), self.out.lines[1])
        self.assertIn("an EXE and the DLL it loads", self.out.lines[1])
        self.assertEqual(self.out.lines[2], "  [2] each file as a separate sample")

    def test_answers_for_separate_samples(self):
        for reply in ("2", " 2 ", "s", "S", "separate", " SEPARATE\n"):
            with self.subTest(reply=reply):
                self.assertEqual(self.answer(reply), "separate")

    def test_every_other_answer_keeps_the_files_together(self):
        for reply in ("", "1", " 1 ", "bundle", "together", "3", "y", "sep", "22"):
            with self.subTest(reply=reply):
                self.assertEqual(self.answer(reply), "bundle")

    def test_end_of_input_keeps_the_files_together(self):
        with mock.patch("builtins.input", side_effect=EOFError):
            self.assertEqual(cli._ask_folder_mode(self.folder), "bundle")

    def test_ctrl_c_is_not_swallowed(self):
        with mock.patch("builtins.input", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            cli._ask_folder_mode(self.folder)


# ======================================================================
# adapt-cli analyze (cli.main -> cmd_analyze) with a fake pipeline
# ======================================================================


class AnalyzeCase(unittest.TestCase):
    """``adapt-cli analyze`` through cli.main() - nothing is analysed or executed (see FakePipeline)."""

    def setUp(self):
        self.tmp = temp_dir(self)
        self.cfg = Config(user_file=self.tmp / "user_config.yaml")
        self.expected_config = self.cfg
        self.out = Capture()
        self.logs = record_logs(self)
        self.fake = None
        self.tty = False                 # sys.stdin.isatty()
        self.on_pipeline = None          # callable(fake) run when the pipeline is created (plugin discovery)
        self.setup_logging = mock.MagicMock(name="_setup_logging")
        self.input = mock.MagicMock(name="input", side_effect=AssertionError("unexpected console question"))
        self.pipeline_cls = mock.MagicMock(name="AnalysisPipeline", side_effect=self._make_pipeline)
        stdin = SimpleNamespace(isatty=lambda: self.tty)
        patches = [
            mock.patch.object(cli, "_print", self.out),
            mock.patch.object(cli, "_load_config", return_value=self.cfg),
            mock.patch.object(cli, "_setup_logging", self.setup_logging),
            mock.patch.object(vm_pkg, "decide", side_effect=AssertionError("VM decision despite --no-dynamic")),
            mock.patch.object(vm_pkg, "get_provider", side_effect=AssertionError("real VM provider created")),
            mock.patch("adapt.core.pipeline.AnalysisPipeline", self.pipeline_cls),
            mock.patch("sys.stdin", stdin),
            mock.patch("builtins.input", self.input),
        ]
        for patcher in patches:
            patcher.start()
            self.addCleanup(patcher.stop)
        self.pack = make_pack(self.tmp / "case1")
        (self.tmp / "cwd").mkdir()
        chdir(self, self.tmp / "cwd")

    def _make_pipeline(self, config, bus=None):
        if self.expected_config is not None:
            self.assertIs(config, self.expected_config)
        self.fake = FakePipeline(host_env(), bus, self.tmp / "reports")
        self.fake.config = config
        if self.on_pipeline is not None:
            self.on_pipeline(self.fake)
        return self.fake

    def analyze(self, *args, options=()) -> int:
        """cli.main([*options, "analyze", *args, "--no-dynamic"]) - global options go before the command."""
        return cli.main([*options, "analyze", *[str(a) for a in args], "--no-dynamic"])

    def planned(self) -> list:
        """The samples handed to analyze_batch (exactly one batch)."""
        self.assertIsNotNone(self.fake, "the pipeline was not created")
        self.assertEqual(len(self.fake.calls), 1, "analyze_batch must run exactly once")
        return self.fake.calls[0][0]

    def options(self):
        self.planned()
        return self.fake.calls[0][1]

    def line(self, prefix: str) -> str:
        """The first output line that starts with ``prefix``."""
        for text in self.out.lines:
            if text.startswith(prefix):
                return text
        self.fail(f"no output line starts with {prefix!r}: {self.out.lines}")


class AnalyzeFolderTests(AnalyzeCase):
    def test_bundle_flag_makes_the_folder_one_sample(self):
        self.tty = True
        self.assertEqual(self.analyze(self.pack, "--bundle"), 0)
        self.assertEqual(self.planned(), [folder_spec(self.pack)])
        options = self.options()
        self.assertEqual((options.entry, options.execution_method, options.dynamic), ("", "auto", False))
        self.input.assert_not_called()

    def test_separate_flag_analyses_each_top_level_file(self):
        self.tty = True
        self.assertEqual(self.analyze(self.pack, "--separate"), 0)
        self.assertEqual(self.planned(), top_files(self.pack))
        self.input.assert_not_called()

    def test_recursive_alone_analyses_every_file_of_the_tree(self):
        self.tty = True
        self.assertEqual(self.analyze(self.pack, "-r"), 0)
        self.assertEqual(self.planned(), all_files(self.pack))
        self.input.assert_not_called()

    def test_recursive_with_bundle_or_entry_keeps_the_folder_together(self):
        for extra, entry in ((["--bundle"], ""), (["--entry", "Setup.exe"], "Setup.exe")):
            with self.subTest(extra=extra):
                self.assertEqual(self.analyze(self.pack, "--recursive", *extra), 0)
                self.assertEqual(self.planned(), [folder_spec(self.pack, entry)])

    def test_entry_by_name_relative_path_and_absolute_path(self):
        self.tty = True                  # --entry implies --bundle: no question even on a console
        cases = (("Setup.exe", "Setup.exe"), ("version.dll", "version.dll"), ("data\\config.dat", "data/config.dat"),
                 ("data/config.dat", "data/config.dat"), (str(self.pack / "data" / "config.dat"), "data/config.dat"))
        for entry, expected in cases:
            with self.subTest(entry=entry):
                self.assertEqual(self.analyze(self.pack, "--entry", entry), 0)
                self.assertEqual(self.planned(), [folder_spec(self.pack, expected)])
                self.assertEqual(self.options().entry, entry)          # handed to the pipeline as typed
        self.input.assert_not_called()

    def test_unknown_entry_is_not_refused(self):
        # the name is passed on; collect() later falls back to the automatic choice with a warning
        self.assertEqual(self.analyze(self.pack, "--entry", "nothing.exe"), 0)
        self.assertEqual(self.planned(), [folder_spec(self.pack, "nothing.exe")])
        self.assertEqual(self.options().entry, "nothing.exe")

    def test_loose_files_are_separate_samples_without_bundle(self):
        host = write(self.tmp / "loose" / "x" / "host.exe")
        lib = write(self.tmp / "loose" / "y" / "z" / "lib.dll")
        self.tty = True                  # no folder: nothing to ask
        for extra in ([], ["--separate"]):
            with self.subTest(extra=extra):
                self.assertEqual(self.analyze(host, lib, *extra), 0)
                self.assertEqual(self.planned(), [str(host), str(lib)])
        self.input.assert_not_called()

    def test_loose_files_with_bundle_or_entry_are_one_sample(self):
        host = write(self.tmp / "loose" / "x" / "host.exe")
        lib = write(self.tmp / "loose" / "y" / "z" / "lib.dll")
        for extra, entry in ((["--bundle"], ""), (["--entry", "lib.dll"], "lib.dll"),
                             (["--bundle", "--entry", str(lib)], "y/z/lib.dll")):
            with self.subTest(extra=extra):
                self.assertEqual(self.analyze(host, lib, *extra), 0)
                self.assertEqual(self.planned(), [BundleSpec(root=str(self.tmp / "loose"), entry=entry,
                                                             files=["x/host.exe", "y/z/lib.dll"], name="loose",
                                                             source="files")])

    def test_zip_archive_is_one_sample_in_every_mode(self):
        archive = make_zip(self.tmp / "lure.zip")
        self.tty = True
        for extra in ([], ["--bundle"], ["--separate"], ["--entry", "Setup.exe"], ["-r"]):
            with self.subTest(extra=extra):
                self.assertEqual(self.analyze(archive, *extra), 0)
                self.assertEqual(self.planned(), [str(archive)])
        self.input.assert_not_called()

    def test_single_file_folder_is_that_file_without_a_question(self):
        lone = write(self.tmp / "one" / "only.exe")
        self.tty = True
        self.assertEqual(self.analyze(self.tmp / "one"), 0)
        self.assertEqual(self.planned(), [str(lone)])
        self.input.assert_not_called()
        self.assertEqual(self.line("Samples:"), f"Samples: 1 | {DEFAULT_RUN}")
        self.assertNotIn(NOTICE, self.out.lines)

    def test_empty_folder_means_nothing_to_analyse(self):
        empty = self.tmp / "empty"
        empty.mkdir()
        self.assertEqual(self.analyze(empty), 1)
        self.assertEqual(self.out.lines, ["No files to analyse."])
        self.assertEqual(self.logs.messages(), [f"Folder is empty: {empty}"])
        self.assertEqual(self.fake.calls, [])

    def test_same_folder_or_file_given_twice_is_analysed_once(self):
        self.assertEqual(self.analyze(self.pack, str(self.pack) + "\\", str(self.pack).upper(), "--bundle"), 0)
        self.assertEqual(self.planned(), [folder_spec(self.pack)])
        setup = str(self.pack / "Setup.exe")
        self.assertEqual(self.analyze(setup, setup.upper(), setup.replace("\\", "/")), 0)
        self.assertEqual(self.planned(), [setup])

    def test_relative_folder_from_the_current_folder(self):
        chdir(self, self.tmp)
        self.assertEqual(self.analyze("case1", "--bundle"), 0)
        self.assertEqual(self.planned(), [folder_spec(self.pack)])

    def test_wildcard_of_case_folders(self):
        other = make_pack(self.tmp / "case2")
        self.assertEqual(self.analyze(self.tmp / "case*", "--bundle"), 0)
        self.assertEqual(sorted(self.planned(), key=str), [folder_spec(self.pack), folder_spec(other)])

    def test_missing_path_is_reported_and_the_rest_analysed(self):
        missing = self.tmp / "missing.exe"
        self.assertEqual(self.analyze(missing, self.pack, "--bundle"), 0)
        self.assertEqual(self.planned(), [folder_spec(self.pack)])
        self.assertEqual(self.logs.messages(), [f"Not found: {missing}"])


class AnalyzeQuestionAndSettingTests(AnalyzeCase):
    """The folder question (setting bundle.folder_mode = "ask", the default) and the other settings."""

    def test_question_on_an_interactive_console(self):
        self.tty = True
        self.input.side_effect = ["2"]
        self.assertEqual(self.analyze(self.pack), 0)
        self.assertEqual(self.planned(), top_files(self.pack))
        self.input.assert_called_once_with("Choice [1/2]: ")
        self.assertEqual(self.out.lines[0], f"\n{self.pack} contains several files. Analyse them:")
        self.assertEqual(self.line("Samples:"), f"Samples: 2 | {DEFAULT_RUN}")
        self.assertNotIn(NOTICE, self.out.lines)        # the user answered: nothing to explain

    def test_default_answer_keeps_the_folder_together(self):
        for reply in ("", "1"):
            with self.subTest(reply=reply):
                self.tty = True
                self.input.side_effect = [reply]
                self.out.lines.clear()
                self.assertEqual(self.analyze(self.pack), 0)
                self.assertEqual(self.planned(), [folder_spec(self.pack)])
                self.assertEqual(self.line("Samples:"), f"Samples: 1 (1 multi-file) | {DEFAULT_RUN}")

    def test_end_of_input_at_the_question_keeps_the_folder_together(self):
        self.tty = True
        self.input.side_effect = EOFError
        self.assertEqual(self.analyze(self.pack), 0)
        self.assertEqual(self.planned(), [folder_spec(self.pack)])

    def test_each_multi_file_folder_is_asked_about_once(self):
        other = make_pack(self.tmp / "case2")
        lone = write(self.tmp / "one" / "only.exe")
        loose = write(self.tmp / "loose.exe")
        self.tty = True
        self.input.side_effect = ["1", "2"]
        self.assertEqual(self.analyze(self.pack, self.tmp / "one", other, loose), 0)
        self.assertEqual(self.input.call_count, 2)
        questions = [t for t in self.out.lines if t.endswith("contains several files. Analyse them:")]
        self.assertEqual(questions, [f"\n{self.pack} contains several files. Analyse them:",
                                     f"\n{other} contains several files. Analyse them:"])
        self.assertEqual(self.planned(), [folder_spec(self.pack), str(lone)] + top_files(other) + [str(loose)])
        self.assertEqual(self.line("Samples:"), f"Samples: 5 (1 multi-file) | {DEFAULT_RUN}")

    def test_without_a_console_folders_are_one_sample_and_the_banner_says_so(self):
        for stdin in (SimpleNamespace(isatty=lambda: False), None):
            with self.subTest(stdin=stdin), mock.patch("sys.stdin", stdin):
                self.out.lines.clear()
                self.assertEqual(self.analyze(self.pack), 0)
                self.assertEqual(self.planned(), [folder_spec(self.pack)])
                samples = self.line("Samples:")
                self.assertEqual(samples, f"Samples: 1 (1 multi-file) | {DEFAULT_RUN}")
                self.assertEqual(self.out.lines[self.out.lines.index(samples) + 1], NOTICE)
        self.input.assert_not_called()

    def test_quiet_never_asks_and_prints_no_banner(self):
        self.tty = True
        self.assertEqual(self.analyze(self.pack, options=["-q"]), 0)
        self.assertEqual(self.planned(), [folder_spec(self.pack)])
        self.input.assert_not_called()
        self.assertFalse([t for t in self.out.lines if t.startswith("Samples:")], self.out.lines)
        self.assertNotIn(NOTICE, self.out.lines)
        self.assertTrue(self.setup_logging.call_args.args[0].quiet)

    def test_json_never_asks(self):
        self.tty = True
        self.assertEqual(self.analyze(self.pack, "--json"), 0)
        self.assertEqual(self.planned(), [folder_spec(self.pack)])
        self.input.assert_not_called()
        self.assertIn(NOTICE, self.out.lines)            # not quiet: the banner explains the choice

    def test_ctrl_c_at_the_question_cancels_before_the_analysis(self):
        self.tty = True
        self.input.side_effect = KeyboardInterrupt
        self.assertEqual(self.analyze(self.pack), 130)
        self.assertEqual(self.fake.calls, [])
        self.assertFalse([t for t in self.out.lines if t.startswith("Samples:")], self.out.lines)

    def test_setting_separate_or_bundle_is_used_without_a_question(self):
        self.tty = True
        for setting, expected in (("separate", top_files(self.pack)), ("bundle", [folder_spec(self.pack)]),
                                  (" BUNDLE ", [folder_spec(self.pack)])):
            with self.subTest(setting=setting):
                self.cfg.set("bundle.folder_mode", setting)
                self.out.lines.clear()
                self.assertEqual(self.analyze(self.pack), 0)
                self.assertEqual(self.planned(), expected)
                self.assertNotIn(NOTICE, self.out.lines)
        self.input.assert_not_called()

    def test_invalid_setting_asks(self):
        self.cfg.set("bundle.folder_mode", "together")
        self.tty = True
        self.input.side_effect = ["2"]
        self.assertEqual(self.analyze(self.pack), 0)
        self.assertEqual(self.planned(), top_files(self.pack))
        self.assertEqual(self.input.call_count, 1)

    def test_set_option_overrides_the_setting_for_this_run_only(self):
        self.tty = True
        self.assertEqual(self.analyze(self.pack, "--set", "bundle.folder_mode=separate"), 0)
        self.assertEqual(self.planned(), top_files(self.pack))
        self.input.assert_not_called()
        self.assertFalse(self.cfg.user_file.exists())     # --set is never saved

    def test_command_line_flags_override_the_setting(self):
        self.tty = True
        self.cfg.set("bundle.folder_mode", "separate")
        self.assertEqual(self.analyze(self.pack, "--bundle"), 0)
        self.assertEqual(self.planned(), [folder_spec(self.pack)])
        self.assertEqual(self.analyze(self.pack, "--entry", "version.dll"), 0)
        self.assertEqual(self.planned(), [folder_spec(self.pack, "version.dll")])
        self.cfg.set("bundle.folder_mode", "bundle")
        self.assertEqual(self.analyze(self.pack, "--separate"), 0)
        self.assertEqual(self.planned(), top_files(self.pack))
        self.assertEqual(self.analyze(self.pack, "-r"), 0)
        self.assertEqual(self.planned(), all_files(self.pack))
        self.input.assert_not_called()


class AnalyzeArgumentCheckTests(AnalyzeCase):
    """Arguments that are refused: exit code 2 before anything is analysed."""

    def test_entry_with_separate_is_refused_before_anything_runs(self):
        self.assertEqual(self.analyze(self.pack, "--separate", "--entry", "Setup.exe"), 2)
        self.assertEqual(self.out.lines, ["--entry chooses the file a multi-file sample launches; it cannot be "
                                          "combined with --separate."])
        self.pipeline_cls.assert_not_called()
        self.setup_logging.assert_not_called()

    def test_bundle_with_separate_is_a_usage_error(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as cm:
            self.analyze(self.pack, "--bundle", "--separate")
        self.assertEqual(cm.exception.code, 2)
        self.assertIn("argument --separate: not allowed with argument --bundle", err.getvalue())
        self.pipeline_cls.assert_not_called()

    def test_global_options_after_the_command_are_rejected(self):
        for option in (["-q"], ["-v"], ["-c", "my.yaml"]):
            with self.subTest(option=option):
                err = io.StringIO()
                with contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as cm:
                    cli.main(["analyze", str(self.pack), *option])
                self.assertEqual(cm.exception.code, 2)
                self.assertIn("unrecognized arguments: " + " ".join(option), err.getvalue())
        self.pipeline_cls.assert_not_called()

    def test_global_options_before_the_command_reach_the_run(self):
        self.assertEqual(self.analyze(self.pack, "--bundle", options=["-v"]), 0)
        args, config = self.setup_logging.call_args.args
        self.assertTrue(args.verbose)
        self.assertIs(config, self.cfg)

    def test_unknown_method_is_refused_before_planning(self):
        self.tty = True                  # planning would ask about the folder
        with mock.patch.object(cli, "plan_samples", wraps=cli.plan_samples) as plan:
            self.assertEqual(self.analyze(self.pack, "--method", "teleport"), 2)
        plan.assert_not_called()
        self.input.assert_not_called()
        self.assertEqual(self.fake.calls, [])
        self.assertEqual(self.out.lines, [f"Unknown launch method 'teleport'. Available: "
                                          f"{', '.join(executor.METHODS)} (details: adapt-cli methods)"])

    def test_method_names_ignore_case_and_spaces(self):
        for typed, expected in (("RunDLL32", "rundll32"), (" Direct ", "direct"), ("AUTO", "auto"),
                                ("regsvr32-install", "regsvr32-install")):
            with self.subTest(method=typed):
                self.assertEqual(self.analyze(self.pack, "--bundle", "--method", typed), 0)
                self.assertEqual(self.options().execution_method, expected)

    def test_method_registered_by_a_plugin_is_accepted(self):
        protect_method_tables(self)

        def discover_plugins(fake):      # plugins are discovered when the pipeline is created
            executor.register_method("Sandboxie", "run inside Sandboxie (test plugin)", lambda planner: None)

        self.on_pipeline = discover_plugins
        self.assertEqual(self.analyze(self.pack, "--bundle", "--method", "SANDBOXIE"), 0)
        self.assertEqual(self.options().execution_method, "sandboxie")
        self.assertEqual(self.planned(), [folder_spec(self.pack)])

    def test_short_alias(self):
        self.assertEqual(cli.main(["a", str(self.pack), "--entry", "Setup.exe", "--no-dynamic"]), 0)
        self.assertEqual(self.planned(), [folder_spec(self.pack, "Setup.exe")])


class AnalyzeOutputTests(AnalyzeCase):
    """Banner, progress lines and summaries of multi-file samples."""

    def test_banner_counts_the_multi_file_samples(self):
        other = make_pack(self.tmp / "case2")
        lone = write(self.tmp / "lone.exe")
        self.assertEqual(self.analyze(self.pack, other, lone, "--bundle"), 0)
        self.assertEqual(self.planned(), [folder_spec(self.pack), folder_spec(other), str(lone)])
        self.assertEqual(self.out.lines[0], f"{APP_FULL_NAME} {__version__}")
        self.assertEqual(self.out.lines[1], "Host: Physical host | admin: no | Sysmon: not running")
        self.assertEqual(self.out.lines[2], f"Samples: 3 (2 multi-file) | {DEFAULT_RUN}")
        self.assertNotIn(NOTICE, self.out.lines)          # nobody had to be asked

    def test_banner_without_multi_file_samples(self):
        self.assertEqual(self.analyze(self.pack, "--separate"), 0)
        self.assertEqual(self.out.lines[2], f"Samples: 2 | {DEFAULT_RUN}")

    def test_banner_shows_the_run_options(self):
        self.assertEqual(self.analyze(self.pack, "--bundle", "--timeout", "120", "--rules", "yara"), 0)
        self.assertEqual(self.line("Samples:"),
                         "Samples: 1 (1 multi-file) | static: True | dynamic: False | timeout: 120s | rules: yara")

    def test_progress_lines_of_a_multi_file_sample(self):
        lone = write(self.tmp / "lone.exe")

        def started(fake, samples):
            fake.bus.emit(EV_SAMPLE_STARTED, sample_index=0, sample_count=2, path=str(self.pack / "Setup.exe"),
                          name="Setup.exe", output_dir="out\\case1", source="folder", bundle="case1", file_count=3,
                          entry="Setup.exe")
            fake.bus.emit(EV_SAMPLE_STARTED, sample_index=1, sample_count=2, path=str(lone), name="lone.exe",
                          output_dir="out\\lone", source="file", bundle="", file_count=1, entry="")

        self.on_pipeline = lambda fake: setattr(fake, "before_results", started)
        self.assertEqual(self.analyze(self.pack, lone, "--bundle"), 0)
        start = self.out.lines.index("\n[1/2] case1")
        self.assertEqual(self.out.lines[start:start + 5], ["\n[1/2] case1",
                                                           "    multi-file sample: 3 files, entry: Setup.exe",
                                                           "    output: out\\case1",
                                                           "\n[2/2] lone.exe",
                                                           "    output: out\\lone"])

    def test_text_summary_names_the_multi_file_samples(self):
        lone = write(self.tmp / "lone.exe")
        self.assertEqual(self.analyze(self.pack, lone, "--entry", "version.dll"), 0)
        self.assertEqual(self.planned(), [folder_spec(self.pack, "version.dll"), str(lone)])
        idx = self.out.lines.index("\nSummary")
        self.assertRegex(self.out.lines[idx + 1], r"^\s+MALICIOUS\s+87\s+case1 \(3 files, entry version\.dll\)$")
        self.assertRegex(self.out.lines[idx + 2], r"^\s+CLEAN\s+0\s+lone\.exe$")
        self.assertEqual(self.out.lines[idx + 3], f"Output: {self.tmp / 'reports'}")
        self.assertEqual(len(self.out.lines), idx + 4)

    def test_no_text_summary_for_one_sample(self):
        self.assertEqual(self.analyze(self.pack, "--bundle"), 0)
        self.assertNotIn("\nSummary", self.out.lines)

    def test_json_summary_has_the_multi_file_fields(self):
        lone = write(self.tmp / "lone.exe")
        self.assertEqual(self.analyze(self.pack, lone, "--bundle", "--json"), 0)
        data = json.loads(self.out.lines[-1])
        self.assertEqual(len(data), 2)
        self.assertEqual(data[0], {
            "sample": "Setup.exe", "sha256": "c" * 64, "verdict": "malicious", "score": 87,
            "findings": ["Side-loaded DLL"], "rules": 1, "output_dir": str(self.tmp / "reports" / "00_Setup.exe"),
            "html_report": "report0.html", "errors": 0,
            "bundle": "case1", "bundle_sha256": "b" * 64, "file_count": 3, "entry": "Setup.exe"})
        self.assertEqual(set(data[1]), {"sample", "sha256", "verdict", "score", "findings", "rules", "output_dir",
                                        "html_report", "errors"})     # single file: no bundle fields
        self.assertEqual((data[1]["sample"], data[1]["verdict"], data[1]["score"]), ("lone.exe", "clean", 0))
        self.assertNotIn("\nSummary", self.out.lines)    # --json replaces the text summary

    def test_quiet_json_prints_only_the_summary(self):
        self.tty = True
        self.assertEqual(self.analyze(self.pack, "--json", options=["-q"]), 0)
        self.assertEqual(len(self.out.lines), 1)
        self.assertEqual(json.loads(self.out.lines[0])[0]["bundle"], "case1")
        self.input.assert_not_called()

    def test_ctrl_c_during_the_analysis(self):
        def interrupt(fake, samples):
            raise KeyboardInterrupt

        def prepare(fake):
            fake.before_results = interrupt
            fake.cancel = mock.Mock(name="cancel token")

        self.on_pipeline = prepare
        self.assertEqual(self.analyze(self.pack, "--bundle"), 130)
        self.assertEqual(self.out.lines[-1], "Cancelled.")
        self.fake.cancel.cancel.assert_called_once_with()


class ConfigFileOptionTests(AnalyzeCase):
    """-c FILE (before the command) is the configuration of the run - read only, never written."""

    def test_config_file_option_sets_the_folder_mode(self):
        cfg_file = self.tmp / "my.yaml"
        cfg_file.write_text("bundle:\n  folder_mode: separate\n", encoding="utf-8")
        before = cfg_file.read_bytes()
        self.expected_config = None      # the real _load_config creates its own Config
        self.tty = True
        env = {"APPDATA": str(self.tmp / "appdata")}
        with mock.patch.dict(os.environ, env), mock.patch.object(cli, "_load_config", REAL_LOAD_CONFIG):
            rc = self.analyze(self.pack, options=["-c", str(cfg_file)])
            self.assertEqual(os.environ.get("ADAPT_CONFIG"), str(cfg_file.resolve()))
        self.assertEqual(rc, 0)
        self.assertEqual(self.planned(), top_files(self.pack))
        self.assertEqual(Path(self.fake.config.user_file), cfg_file.resolve())
        self.input.assert_not_called()
        self.assertEqual(cfg_file.read_bytes(), before)
        self.assertNotEqual(os.environ.get("ADAPT_CONFIG"), str(cfg_file.resolve()))   # restored


# ======================================================================
# adapt-cli methods
# ======================================================================

METHODS_HEADER = "Launch methods (analyze --method METHOD; the default 'auto' chooses from the file type)"
AUTO_HEADER = "How 'auto' launches each file type"


class MethodsCommandTests(unittest.TestCase):
    """``adapt-cli methods`` lists every launch method and how "auto" launches each file type.

    Only the content of the lines is checked, not the width of the columns.
    """

    def setUp(self):
        self.tmp = temp_dir(self)
        self.cfg = Config(user_file=self.tmp / "user_config.yaml")
        protect_method_tables(self)
        self.manager_configs: list = []
        self.plugin_discovery = None     # callable() run by the fake PluginManager.discover()
        test = self

        class FakePluginManager:
            def __init__(self, config):
                test.manager_configs.append(config)

            def discover(self, force: bool = False) -> None:
                if test.plugin_discovery is not None:
                    test.plugin_discovery()

        self.setup_logging = mock.MagicMock(name="_setup_logging")
        patches = [
            mock.patch.object(cli, "_load_config", return_value=self.cfg),
            mock.patch.object(cli, "_setup_logging", self.setup_logging),
            mock.patch("adapt.core.registry.PluginManager", FakePluginManager),
            mock.patch.dict(os.environ, {"APPDATA": str(self.tmp / "appdata")}),
        ]
        for patcher in patches:
            patcher.start()
            self.addCleanup(patcher.stop)

    def run_methods(self, *extra, options=()) -> list[str]:
        """The stdout lines of cli.main([*options, "methods", *extra]) (exit code 0)."""
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = cli.main([*options, "methods", *extra])
        self.assertEqual(rc, 0)
        return out.getvalue().splitlines()

    def split(self, lines: list[str]) -> tuple[list[str], list[str]]:
        """(method lines, auto table rows) of the text output."""
        self.assertEqual(lines[0], METHODS_HEADER)
        self.assertIn(AUTO_HEADER, lines)
        header = lines.index(AUTO_HEADER)
        self.assertEqual(lines[header - 1], "")           # blank line between the two tables
        return lines[1:header - 1], lines[header + 1:]

    def row(self, rows: list[str], category: str) -> str:
        found = [text for text in rows if f"({category})" in text]
        self.assertEqual(len(found), 1, rows)
        return found[0]

    def test_every_launch_method_is_listed_with_its_description(self):
        methods, _rows = self.split(self.run_methods())
        self.assertEqual(len(methods), len(executor.METHODS))
        for text, (name, description) in zip(methods, executor.METHODS.items()):
            with self.subTest(method=name):
                self.assertRegex(text, rf"^\s+{re.escape(name)}\s+{re.escape(description)}$")
        self.assertEqual([text.split()[0] for text in methods][:len(cli.EXEC_METHODS)], list(cli.EXEC_METHODS))
        self.assertEqual(methods[0].split()[0], "auto")

    def test_auto_table_has_one_row_for_every_file_type(self):
        _methods, rows = self.split(self.run_methods())
        table = executor.auto_method_table()
        self.assertEqual(len(rows), len(table))
        for text, (category, label, how) in zip(rows, table):
            with self.subTest(category=category):
                self.assertRegex(text, rf"^\s+{re.escape(label)} \({re.escape(category)}\)\s+{re.escape(how)}$")

    def test_auto_table_explains_executables_archives_and_elf_files(self):
        _methods, rows = self.split(self.run_methods())
        exe = self.row(rows, "pe_exe")
        self.assertTrue(exe.strip().startswith("Windows executable (pe_exe)"), exe)
        self.assertTrue(exe.endswith("direct (screensavers .scr with /S)"), exe)
        archive = self.row(rows, "archive")
        self.assertTrue(archive.strip().startswith("Archive (archive)"), archive)
        self.assertIn("ZIP files are unpacked and analysed as one multi-file sample", archive)
        elf = self.row(rows, "elf")
        self.assertTrue(elf.strip().startswith("ELF executable (elf)"), elf)
        self.assertTrue(elf.endswith("not executed - ELF executables (Linux) cannot run on Windows"), elf)

    def test_plugins_are_discovered_with_the_run_configuration(self):
        self.run_methods(options=["-q"])
        self.assertEqual(self.manager_configs, [self.cfg])
        args, config = self.setup_logging.call_args.args
        self.assertTrue(args.quiet)                       # -q only changes the log level: the lists are printed
        self.assertIs(config, self.cfg)

    def test_method_registered_by_a_plugin_is_listed_in_both_tables(self):
        def discovery():                 # plugins register their launch methods while they are discovered
            executor.register_method("linux-vm", "run ELF files in a Linux VM (test plugin)", lambda planner: None,
                                     categories=("elf",))

        self.plugin_discovery = discovery
        methods, rows = self.split(self.run_methods())
        self.assertEqual(len(methods), len(cli.EXEC_METHODS) + 1)
        self.assertRegex(methods[-1], r"^\s+linux-vm\s+run ELF files in a Linux VM \(test plugin\)$")
        label = {category: text for category, text, _how in executor.auto_method_table()}["elf"]
        self.assertRegex(self.row(rows, "elf"), rf"^\s+{re.escape(label)} \(elf\)\s+linux-vm$")

    def test_json_output(self):
        data = json.loads("\n".join(self.run_methods("--json")))
        self.assertEqual(list(data), ["methods", "auto"])
        self.assertEqual(list(data["methods"].items()), list(executor.METHODS.items()))
        self.assertEqual(data["auto"], [{"category": category, "file_type": label, "auto": how}
                                        for category, label, how in executor.auto_method_table()])
        archive = [item for item in data["auto"] if item["category"] == "archive"]
        self.assertEqual(len(archive), 1)
        self.assertIn("one multi-file sample", archive[0]["auto"])

    def test_json_output_includes_a_method_registered_by_a_plugin(self):
        self.plugin_discovery = lambda: executor.register_method(
            "linux-vm", "run ELF files in a Linux VM (test plugin)", lambda planner: None, categories=("elf",))
        data = json.loads("\n".join(self.run_methods("--json")))
        self.assertEqual(data["methods"]["linux-vm"], "run ELF files in a Linux VM (test plugin)")
        self.assertEqual([item["auto"] for item in data["auto"] if item["category"] == "elf"], ["linux-vm"])

    def test_real_plugin_discovery_keeps_every_built_in_method(self):
        # the real PluginManager imports the built-in plugins and the drop-in folders (APPDATA is a temp folder)
        record_logs(self, "adapt")
        with mock.patch("adapt.core.registry.PluginManager", REAL_PLUGIN_MANAGER), \
                mock.patch.object(sys, "dont_write_bytecode", True):
            methods, rows = self.split(self.run_methods())
        self.assertEqual([text.split()[0] for text in methods][:len(cli.EXEC_METHODS)], list(cli.EXEC_METHODS))
        self.assertEqual(len(rows), len(executor.auto_method_table()))


# ======================================================================
# progress lines and summary helpers
# ======================================================================


class ProgressAndSummaryHelperTests(unittest.TestCase):
    def setUp(self):
        self.out = Capture()
        patcher = mock.patch.object(cli, "_print", self.out)
        patcher.start()
        self.addCleanup(patcher.stop)

    @staticmethod
    def started(**changes) -> dict:
        """EV_SAMPLE_STARTED payload of the pipeline (see AnalysisPipeline.analyze_batch) for a folder sample."""
        payload = {"sample_index": 1, "sample_count": 4, "path": r"C:\cases\case1\Setup.exe", "name": "Setup.exe",
                   "output_dir": r"C:\reports\x", "source": "folder", "bundle": "case1", "file_count": 3,
                   "entry": "Setup.exe"}
        payload.update(changes)
        return payload

    def test_progress_lines_of_a_multi_file_sample(self):
        cli._ProgressPrinter(False)(EV_SAMPLE_STARTED, self.started())
        self.assertEqual(self.out.lines, ["\n[2/4] case1",
                                          "    multi-file sample: 3 files, entry: Setup.exe",
                                          "    output: C:\\reports\\x"])

    def test_progress_lines_of_a_zip_archive_with_a_nested_entry(self):
        cli._ProgressPrinter(False)(EV_SAMPLE_STARTED, self.started(
            sample_index=0, sample_count=1, bundle="lure.zip", source="archive", file_count=12,
            entry="bin/x64/loader.exe", name="loader.exe"))
        self.assertEqual(self.out.lines, ["\n[1/1] lure.zip",
                                          "    multi-file sample: 12 files, entry: bin/x64/loader.exe",
                                          "    output: C:\\reports\\x"])

    def test_progress_lines_of_a_single_file(self):
        cli._ProgressPrinter(False)(EV_SAMPLE_STARTED, self.started(
            sample_index=3, name="lone.exe", source="file", bundle="", file_count=1, entry=""))
        self.assertEqual(self.out.lines, ["\n[4/4] lone.exe", "    output: C:\\reports\\x"])

    def test_payload_without_the_multi_file_keys_is_a_single_file(self):
        cli._ProgressPrinter(False)(EV_SAMPLE_STARTED, {"sample_index": 0, "sample_count": 1, "name": "lone.exe",
                                                         "output_dir": "out"})
        self.assertEqual(self.out.lines, ["\n[1/1] lone.exe", "    output: out"])

    def test_quiet_prints_no_progress_lines(self):
        cli._ProgressPrinter(True)(EV_SAMPLE_STARTED, self.started())
        self.assertEqual(self.out.lines, [])

    def test_result_line_of_a_multi_file_sample(self):
        from adapt.core.events import EV_SAMPLE_FINISHED

        report = bundle_report(folder_spec(r"C:\cases\case1"))
        cli._ProgressPrinter(False)(EV_SAMPLE_FINISHED, {"report": report, "html_report": r"C:\reports\x\report.html"})
        self.assertEqual(self.out.lines, ["    verdict: MALICIOUS  score: 87/100  findings: 1  rules: 1  errors: 0",
                                          "    report:  C:\\reports\\x\\report.html"])

    def test_summary_fields_and_label_of_a_multi_file_sample(self):
        report = bundle_report(folder_spec(r"C:\cases\case1"))
        fields = cli._bundle_summary(report)
        self.assertEqual(fields, {"bundle": "case1", "bundle_sha256": "b" * 64, "file_count": 3, "entry": "Setup.exe"})
        self.assertEqual(json.loads(json.dumps(fields)), fields)
        self.assertEqual(cli._sample_label(report), "case1 (3 files, entry Setup.exe)")

    def test_nested_entry_and_many_files(self):
        report = bundle_report(folder_spec(r"C:\cases\big"))
        report.bundle.entry, report.bundle.file_count = "data/config.dat", 12
        self.assertEqual(cli._bundle_summary(report)["entry"], "data/config.dat")
        self.assertEqual(cli._bundle_summary(report)["file_count"], 12)
        self.assertEqual(cli._sample_label(report), "big (12 files, entry data/config.dat)")

    def test_single_file_has_no_multi_file_fields(self):
        report = file_report(r"C:\samples\lone.exe")
        self.assertIsNone(report.bundle)
        self.assertEqual(cli._bundle_summary(report), {})
        self.assertEqual(cli._sample_label(report), "lone.exe")

    def test_report_objects_without_a_bundle_attribute(self):
        report = SimpleNamespace(sample=SimpleNamespace(name="old.exe"))
        self.assertEqual(cli._bundle_summary(report), {})
        self.assertEqual(cli._sample_label(report), "old.exe")


# ======================================================================
# parser
# ======================================================================


class ParserTests(unittest.TestCase):
    """The analyze options for multi-file samples and where the global options go."""

    def setUp(self):
        self.parser = cli.build_parser()

    def parse(self, *argv: str) -> argparse.Namespace:
        return self.parser.parse_args(list(argv))

    def usage_error(self, *argv: str) -> str:
        """argparse refuses ``argv`` (exit code 2); returns what it wrote to stderr."""
        err = io.StringIO()
        with contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as cm:
            self.parser.parse_args(list(argv))
        self.assertEqual(cm.exception.code, 2)
        return err.getvalue()

    def analyze_parser(self) -> argparse.ArgumentParser:
        sub = [a for a in self.parser._actions if isinstance(a, argparse._SubParsersAction)]
        self.assertEqual(len(sub), 1)
        self.assertIs(sub[0].choices["a"], sub[0].choices["analyze"])      # "a" is an alias, not a copy
        return sub[0].choices["analyze"]

    def test_defaults(self):
        args = self.parse("analyze", "x.exe")
        self.assertEqual((args.command, args.paths, args.folder_mode, args.entry, args.recursive),
                         ("analyze", ["x.exe"], "", "", False))
        self.assertEqual((args.method, args.json, args.config, args.verbose, args.quiet),
                         ("auto", False, None, False, False))

    def test_bundle_and_separate_set_the_folder_mode(self):
        self.assertEqual(self.parse("analyze", "x", "--bundle").folder_mode, "bundle")
        self.assertEqual(self.parse("analyze", "x", "--separate").folder_mode, "separate")
        self.assertEqual(self.parse("analyze", "x", "--bundle", "--bundle").folder_mode, "bundle")

    def test_bundle_and_separate_exclude_each_other(self):
        self.assertIn("argument --separate: not allowed with argument --bundle",
                      self.usage_error("analyze", "x", "--bundle", "--separate"))
        self.assertIn("argument --bundle: not allowed with argument --separate",
                      self.usage_error("analyze", "x", "--separate", "--bundle"))

    def test_entry_with_separate_is_parsed_and_left_to_the_command(self):
        # argparse accepts it; cmd_analyze refuses it with exit code 2 (AnalyzeArgumentCheckTests)
        args = self.parse("analyze", "x", "--separate", "--entry", "Setup.exe")
        self.assertEqual((args.folder_mode, args.entry), ("separate", "Setup.exe"))

    def test_entry_and_recursive_are_kept_as_typed(self):
        args = self.parse("analyze", "C:\\cases\\case1", "--entry", "data\\config.dat", "--recursive")
        self.assertEqual((args.paths, args.entry, args.recursive, args.folder_mode),
                         (["C:\\cases\\case1"], "data\\config.dat", True, ""))

    def test_global_options_go_before_the_command(self):
        args = self.parse("-q", "-v", "-c", "c.yaml", "a", "x.exe", "y.dll", "--bundle", "--entry", "y.dll", "-r")
        self.assertEqual((args.quiet, args.verbose, args.config, args.command), (True, True, "c.yaml", "a"))
        self.assertEqual((args.paths, args.folder_mode, args.entry, args.recursive),
                         (["x.exe", "y.dll"], "bundle", "y.dll", True))

    def test_long_global_options_after_the_command_are_rejected(self):
        for option in (["--quiet"], ["--verbose"], ["--config", "c.yaml"]):
            with self.subTest(option=option):
                self.assertIn("unrecognized arguments: " + " ".join(option),
                              self.usage_error("analyze", "x.exe", *option))
        self.assertIn("unrecognized arguments: -q", self.usage_error("methods", "-q"))

    def test_analyze_needs_a_path(self):
        for argv in (["analyze"], ["analyze", "--bundle"], ["a", "--entry", "Setup.exe"]):
            with self.subTest(argv=argv):
                self.assertIn("the following arguments are required: paths", self.usage_error(*argv))

    def test_methods_command(self):
        self.assertFalse(self.parse("methods").json)
        self.assertTrue(self.parse("methods", "--json").json)
        self.assertIn("unrecognized arguments: x", self.usage_error("methods", "x"))

    def test_no_command_prints_the_help_and_returns_2(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), mock.patch.object(cli, "_load_config",
                                                                side_effect=AssertionError("config loaded")):
            self.assertEqual(cli.main([]), 2)
        self.assertTrue(out.getvalue().startswith("usage: adapt-cli"), out.getvalue()[:200])

    def test_help_texts_of_the_folder_options(self):
        helps = {option: " ".join(action.help.split())
                 for action in self.analyze_parser()._actions if action.help for option in action.option_strings}
        self.assertIn("implies --separate unless --bundle or --entry is given", helps["--recursive"])
        self.assertIn("ONE sample made of all its files", helps["--bundle"])
        self.assertIn("several files named on the command line are analysed together", helps["--bundle"])
        self.assertIn("separate sample", helps["--separate"])
        self.assertIn("path or file name", helps["--entry"])
        self.assertIn("implies --bundle", helps["--entry"])
        self.assertIn("'adapt-cli methods'", helps["--method"])
        paths = [action.help for action in self.analyze_parser()._actions if action.dest == "paths"]
        self.assertEqual(paths, ["files, folders, ZIP archives or wildcards"])

    def test_constants(self):
        self.assertEqual(cli.FOLDER_MODES, ("ask", "bundle", "separate"))
        self.assertEqual(cli.EXEC_METHODS[0], "auto")
        self.assertLessEqual(set(cli.EXEC_METHODS), set(executor.METHODS))


class CandidatesAndFolderWarningsTests(unittest.TestCase):
    """Literal names with wildcard characters, folders typed twice and "separate" folders without own files."""

    def setUp(self):
        self.tmp = temp_dir(self)
        self.logs = record_logs(self)

    def test_candidates_use_existing_paths_literally_and_expand_the_rest(self):
        exe = write(self.tmp / "invoice[1].exe")
        other = write(self.tmp / "invoice1.exe")
        self.assertEqual(cli._candidates(str(exe)), [str(exe)])                  # exists: no wildcard expansion
        self.assertEqual(cli._candidates(str(self.tmp / "invoice[0-9].exe")), [str(other)])
        self.assertEqual(cli._candidates(str(self.tmp / "missing.exe")), [str(self.tmp / "missing.exe")])
        self.assertEqual(cli._candidates(str(self.tmp / "missing[1].exe")), [])  # a pattern without match

    def test_a_folder_given_twice_in_separate_mode_is_planned_once(self):
        pack = make_pack(self.tmp / "case1")
        asked = []

        def ask(folder):
            asked.append(folder)
            return "separate"

        plan = cli.plan_samples([str(pack), str(pack).upper() + "\\", str(pack)], folder_mode="ask", ask=ask)
        self.assertEqual(plan, top_files(pack))
        self.assertEqual(len(asked), 1)

    def test_separate_folder_without_own_files_is_reported(self):
        dist = self.tmp / "dist"
        write(dist / "bin" / "a.exe")
        write(dist / "lib" / "b.dll")
        self.assertEqual(cli.plan_samples([str(dist)], folder_mode="separate"), [])
        self.assertEqual(self.logs.messages(), [f"{dist} has no files of its own - add -r to analyse the files of "
                                                f"its sub-folders"])

    def test_no_warning_when_the_folder_has_own_files_or_recursive_is_used(self):
        pack = make_pack(self.tmp / "case1")
        dist = self.tmp / "dist"
        write(dist / "bin" / "a.exe")
        write(dist / "lib" / "b.dll")
        cli.plan_samples([str(pack)], folder_mode="separate")
        cli.plan_samples([str(dist)], recursive=True, folder_mode="separate")
        self.assertEqual(self.logs.messages(), [])


class DeviceNameTests(unittest.TestCase):
    """Windows device names (NUL, CON, COM1...) cannot be file or folder names: safe_filename avoids them."""

    def test_device_names_get_a_prefix(self):
        from adapt.core.utils import safe_filename

        for name, expected in (("nul", "_nul"), ("CON", "_CON"), ("aux.exe", "_aux.exe"), ("com1", "_com1"),
                               ("LPT9.zip", "_LPT9.zip"), ("prn", "_prn")):
            with self.subTest(name=name):
                self.assertEqual(safe_filename(name), expected)

    def test_ordinary_names_are_unchanged(self):
        from adapt.core.utils import safe_filename

        for name, expected in (("null", "null"), ("console.exe", "console.exe"), ("com10", "com10"),
                               ("Invoice Pack", "Invoice_Pack"), ("", "sample"), ("..", "sample"),
                               ("my.nul", "my.nul"), ("lpt", "lpt")):
            with self.subTest(name=name):
                self.assertEqual(safe_filename(name), expected)

    def test_the_vm_folder_of_a_bundle_named_like_a_device_is_usable(self):
        from adapt.core.vm.exchange import bundle_folder

        self.assertEqual(bundle_folder(SampleBundle(name="nul", root="C:/cases/nul")), "_nul")
        self.assertEqual(bundle_folder(SampleBundle(name="Invoice Pack", root="C:/cases/x")), "Invoice_Pack")


if __name__ == "__main__":
    unittest.main()
