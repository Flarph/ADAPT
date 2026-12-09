r"""Unit tests: how :mod:`adapt.core.pipeline` analyses multi-file samples ("bundles") end to end.

Covered:

* folder input (EXE + DLL + a data file in a sub-folder): ``report.bundle`` (files, hashes, relative paths, the
  entry), ``report.sample`` (describes the entry), ``static.bundle`` (``files``, ``analysed``, ``plugins``,
  ``signatures``, ``members``), the merge of what the static pass over the other files found (IOCs, commands,
  artifacts, warnings, findings), per-file rules (``rule.extra["bundle_file"]``), the ``report.json`` round trip
  and the ``summary.json`` bundle block;
* the entry choice: explicit entry (relative path, file name, ``BundleSpec.entry``), a missing explicit entry, an
  uncertain automatic choice (warning), ``BundleSpec.from_files`` and inputs that cannot be read;
* ZIP input: ``source == "archive"``, the archive info, the temporary extraction folder is deleted, unsafe
  members, a ZIP holding a single file (in a lone top folder), broken ZIPs, ``bundle.expand_archives = false``;
* staging: every file staged next to the entry with its folder structure (checked inside a mocked
  ``AnalysisPipeline._execute``: launch plan, ``ctx.execution``, staged copies), the staging folder removed
  afterwards (also when the launch raises; kept with ``dynamic.cleanup_staging = false``), extension-less entries
  and hidden files;
* an unexpected error in the dynamic phase: recorded as a ``dynamic`` error while the static results, rules and
  reports are kept; the run details when the sample had been started; monitors left running are marked as failed;
* entries that cannot be launched (text files): the dynamic phase is skipped, ``report.dynamic["execution"]`` is
  written as the pipeline defines it and ``_run_dynamic_local`` is never called; the physical-host refusal;
* disk image entries (a fake ISO; ``diskimage.mount`` / ``dismount`` mocked): ``report.dynamic["disk_image"]``,
  the entry inside the image, dismount also when the launch raises, mount / dismount failures, images without a
  launchable file, nested images, an image inside a folder;
* the helpers ``_member_priority``, ``_member_plugin_names``, ``_as_int``, ``_member_summary``, ``_merge_member``,
  ``_merge_member_findings``, ``_run_member_plugin`` and the member pass settings (``bundle.max_static_members``,
  ``bundle.member_static_plugins``, ``bundle.member_signatures``) and unreadable member files;
* re-processing a saved report (``adapt-cli rules`` / ``report``) keeps the per-file rules and ``report.bundle``;
* a single file still gives ``report.bundle is None`` and no ``static.bundle`` (a folder holding one file is a
  bundle of one); single files are staged alone (an extension-less one under a launchable name).

Nothing is executed or mounted: analyses run with ``dynamic=False``, or with ``AnalysisPipeline._execute`` (the
launch itself; staging, launch planning and cleanup run for real) or ``_run_dynamic_local`` mocked, and
``adapt.core.diskimage.mount`` / ``dismount`` are always mocked (``executor.launch`` fails the test if it is
reached). Only a few fast static plugins run (Ghidra, YARA scanning, capa, FLOSS and external tools are disabled,
the built-in signatures too) plus three small test plugins defined here; every file lives in a temporary folder.

Run::

    $env:PYTHONDONTWRITEBYTECODE='1'; $env:QT_QPA_PLATFORM='offscreen'; $env:PYTHONPATH=(Get-Location).Path; .\.venv\Scripts\python.exe -u -m unittest tests.core.test_bundle_pipeline -v
"""

from __future__ import annotations

import ctypes
import hashlib
import json
import os
import shutil
import stat
import sys
import unittest
import zipfile
from pathlib import Path
from typing import Any, Optional
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _vm_fixtures as F  # noqa: E402

from adapt.core import diskimage, executor  # noqa: E402
from adapt.core import pipeline as P  # noqa: E402
from adapt.core.bundle import BundleSpec  # noqa: E402
from adapt.core.config import Config  # noqa: E402
from adapt.core.context import AnalysisContext, AnalysisOptions  # noqa: E402
from adapt.core.events import EV_PLUGIN_STATUS, EV_SAMPLE_STARTED, CancelToken, EventBus  # noqa: E402
from adapt.core.models import (AnalysisReport, Artifact, BundleFile, CommandEvent, Finding,  # noqa: E402
                               PluginStatus, Sample, SampleBundle)
from adapt.core.pipeline import AnalysisPipeline  # noqa: E402
from adapt.core.plugin import (CATEGORY_DYNAMIC, CATEGORY_SIGNATURE, CATEGORY_STATIC, PluginSkipped,  # noqa: E402
                               PluginUnavailable, Signature, StaticAnalyzer)
from adapt.core.registry import PluginManager  # noqa: E402
from adapt.core.tools import ToolLocator  # noqa: E402
from adapt.core.utils import hash_file  # noqa: E402

SYS32 = Path(os.environ.get("WINDIR", r"C:\Windows")) / "System32"
EXE_SOURCE = SYS32 / "whoami.exe"            # harmless console EXE, only copied - never started
DLL_SOURCE = SYS32 / "version.dll"
CONFIG_TEXT = "server=c2.bundle-test.example\nurl=http://c2.bundle-test.example/gate.php\n"
#: the files of the standard folder sample, in the order collect() lists them (top level first)
CASE_FILES = ["Setup.exe", "version.dll", "data/config.dat"]
#: an "ISO 9660 image" for identify(): the CD001 signature at 0x8001
ISO_BYTES = b"\0" * 0x8001 + b"CD001" + b"\0" * 4000

#: slow plugins, external tools and plugins the assertions below do not need
OFF_PLUGINS = ("ghidra", "yara_scan", "capa", "floss", "external_tools", "correlate", "commands", "dropped_files",
               "ioc_aggregator", "timeline", "html_report", "csv_iocs")
#: static plugins of the member pass (setting bundle.member_static_plugins); yara_scan is disabled
MEMBER_PLUGINS = ["hashes", "fileinfo", "pe", "strings", "script", "bp_probe"]

TEXT_NOT_EXECUTABLE = "sample category 'text' is not executable (choose an execution method to force)"
MOUNT_REASON = "disk image - mounted like a double-click does, then the entry inside is launched"
DIRECT_REASON = "Windows executable (console) - started directly"
PHYSICAL_HOST_REASON = ("ADAPT is running on a physical host. Dynamic analysis executes the sample and could infect "
                        "this machine. Run ADAPT inside an isolated VM, or explicitly allow physical-host execution.")


# ----------------------------------------------------------------------------------------- test plugins
class BpMarker(Signature):
    """Fires on every file; members get severity 4 and an extra technique (to see how findings merge)."""

    name = "bp_marker_sig"
    title = "Bundle marker"
    description = "test signature of test_bundle_pipeline"
    enabled_by_default = False
    severity = 3
    mitre = ["T1204.002"]

    def evaluate(self, ctx):
        member = ctx.shared.get("bundle_member")
        finding = self.finding(["marker evidence shared by every file", f"marker seen in {ctx.sample.name}"],
                               severity=4 if member else 3)
        if member:
            finding.mitre = ["T1574.002"]
        return [finding]


class BpProbe(StaticAnalyzer):
    """Leaves an IOC, a command, an artifact and a warning in the report of every file it runs on."""

    name = "bp_probe"
    title = "Bundle probe"
    enabled_by_default = False
    order = 99

    def run(self, ctx):
        name = ctx.sample.name
        slug = name.lower().replace(".", "-")
        ctx.report.add_ioc("domain", f"{slug}.bp-probe.example", "static:bp_probe", f"probe of {name}")
        ctx.report.add_ioc("domain", "shared.bp-probe.example", "static:bp_probe", f"shared seen in {name}")
        if ctx.shared.get("bundle_member"):
            ctx.report.add_ioc("domain", "shared.bp-probe.example", "static:bp_probe_extra")
        ctx.report.add_command(CommandEvent(kind="script_static", command=f"echo {name}", source="static:bp_probe",
                                            tags=["bp"]))
        out = ctx.artifact_path("bp_probe", f"{slug}.txt")
        out.write_text(name, encoding="utf-8")
        ctx.add_artifact("other", out, f"probe output of {name}")
        ctx.report.add_warning(f"bp_probe looked at {name}")


class BpBoom(StaticAnalyzer):
    """Fails on the other files of a bundle only (enabled per test)."""

    name = "bp_boom"
    title = "Bundle boom"
    enabled_by_default = False
    order = 98

    def run(self, ctx):
        if ctx.shared.get("bundle_member"):
            raise RuntimeError(f"boom in {ctx.sample.name}")


# ---------------------------------------------------------------------------------------------- helpers
_PLUGIN_MANAGER: list[PluginManager] = []


def plugin_manager() -> PluginManager:
    """One discovered plugin manager for the whole module (discovery takes a moment), test plugins included."""
    if not _PLUGIN_MANAGER:
        pm = PluginManager(Config(user_file=F.temp_dir("bp_pm") / "user_config.yaml"))
        pm.discover()
        pm._register_module(sys.modules[__name__], "test")
        _PLUGIN_MANAGER.append(pm)
    return _PLUGIN_MANAGER[0]


def make_config(tmp: Path, **settings: Any) -> Config:
    """Bundled defaults + a throw-away user file; output and staging below ``tmp``; ``a__b=1`` sets ``a.b``."""
    cfg = Config(user_file=tmp / "user_config.yaml")
    cfg.set("general.output_dir", str(tmp / "out"))
    cfg.set("dynamic.staging_dir", str(tmp / "staging"))
    cfg.set("vm.mode", "never")
    cfg.set("plugins.sig_dll_sideloading.check_system32", False)
    for name in OFF_PLUGINS:
        cfg.set_plugin_enabled(name, False)
    for record in plugin_manager().all_records(CATEGORY_SIGNATURE):
        cfg.set_plugin_enabled(record.name, False)
    cfg.set_plugin_enabled("bp_marker_sig", True)
    cfg.set_plugin_enabled("bp_probe", True)
    cfg.set("bundle.member_static_plugins", list(MEMBER_PLUGINS))
    for key, value in settings.items():
        cfg.set(key.replace("__", "."), value)
    return cfg


def write_files(folder: Path, files: dict[str, Any]) -> Path:
    """``{relative path: bytes | str (UTF-8) | Path (copied)}`` below ``folder``; returns ``folder``."""
    for rel, content in files.items():
        target = folder.joinpath(*rel.split("/"))
        target.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, Path):
            shutil.copyfile(content, target)
        elif isinstance(content, str):
            target.write_bytes(content.encode("utf-8"))
        else:
            target.write_bytes(content)
    return folder


def make_case(base: Path, name: str = "case1") -> Path:
    """The standard sample folder: Setup.exe + version.dll + data/config.dat."""
    return write_files(base / name, {"Setup.exe": EXE_SOURCE, "version.dll": DLL_SOURCE,
                                     "data/config.dat": CONFIG_TEXT})


def make_zip(target: Path, members: dict[str, Any]) -> Path:
    """A ZIP archive with ``{name in the archive: bytes | str | Path}`` (names are written unchanged)."""
    target.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as zf:
        for arcname, content in members.items():
            if isinstance(content, Path):
                content = content.read_bytes()
            elif isinstance(content, str):
                content = content.encode("utf-8")
            zf.writestr(arcname, content)
    return target


def sha256_of(path: Path) -> str:
    return hash_file(path, ("sha256",))["sha256"]


def expected_bundle_hash(root: Path, rels: list[str]) -> str:
    """SHA-256 over the sorted ``relative path (lower case) NUL sha256`` lines of the files."""
    digest = hashlib.sha256()
    for line in sorted(f"{rel.lower()}\0{sha256_of(root.joinpath(*rel.split('/'))).lower()}\n" for rel in rels):
        digest.update(line.encode("utf-8"))
    return digest.hexdigest()


def set_hidden(path: Path) -> None:
    attrs = ctypes.windll.kernel32.GetFileAttributesW(str(path))
    ctypes.windll.kernel32.SetFileAttributesW(str(path), attrs | stat.FILE_ATTRIBUTE_HIDDEN)


def is_hidden(path: Path) -> bool:
    return bool(os.stat(path).st_file_attributes & stat.FILE_ATTRIBUTE_HIDDEN)


def tree(folder: Path) -> list[str]:
    """Sorted relative paths (``/``) of every file below ``folder`` ([] when it does not exist)."""
    folder = Path(folder)
    if not folder.is_dir():
        return []
    return sorted(p.relative_to(folder).as_posix() for p in folder.rglob("*") if p.is_file())


def rel_artifacts(ctx: AnalysisContext) -> dict[str, Artifact]:
    """The report's artifacts by path relative to the output folder."""
    return {Path(a.path).relative_to(ctx.output_dir).as_posix(): a for a in ctx.report.artifacts}


def bare_context(tmp: Path, cfg: Config, name: str = "sample.bin", cancel: Optional[CancelToken] = None,
                 **sample_fields: Any) -> AnalysisContext:
    """A context around an empty report (for the helper tests)."""
    report = AnalysisReport(sample=Sample(path=str(tmp / name), name=name, **sample_fields))
    return AnalysisContext(report=report, config=cfg, options=AnalysisOptions(static=True, dynamic=False),
                           output_dir=tmp / f"ctx_{name}", environment=F.host_env(), tools=ToolLocator(cfg),
                           cancel=cancel)


def tearDownModule() -> None:  # noqa: N802 - unittest hook
    F.cleanup()


class _BundleCase(unittest.TestCase):
    """Temp folder, config and the mocks every analysis here runs under (nothing is launched or mounted)."""

    def setUp(self) -> None:
        self.tmp = F.temp_dir("bp")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.cfg = make_config(self.tmp)
        self.staging = self.tmp / "staging"
        self.out = self.tmp / "out"
        # the launch itself; staging, launch planning and cleanup in _run_dynamic_local stay real
        self.execute = self._patch(mock.patch.object(AnalysisPipeline, "_execute", autospec=True))
        self.launch = self._patch(mock.patch.object(executor, "launch",
                                                    side_effect=AssertionError("executor.launch was called")))
        self.mount = self._patch(mock.patch.object(diskimage, "mount",
                                                   side_effect=diskimage.DiskImageError("not mounted in tests")))
        self.dismount = self._patch(mock.patch.object(diskimage, "dismount", return_value=True))

    def _patch(self, patcher):
        mocked = patcher.start()
        self.addCleanup(patcher.stop)
        return mocked

    def pipeline(self, cfg: Optional[Config] = None, bus: Optional[EventBus] = None) -> AnalysisPipeline:
        return AnalysisPipeline(cfg or self.cfg, plugins=plugin_manager(), bus=bus, environment=F.host_env())

    def analyze(self, sample, pipeline: Optional[AnalysisPipeline] = None, **options: Any) -> AnalysisContext:
        """Static analysis (YARA rules) unless ``options`` say otherwise."""
        opts: dict[str, Any] = dict(static=True, dynamic=False, rule_types=["yara"])
        opts.update(options)
        ctx = (pipeline or self.pipeline()).analyze(sample, AnalysisOptions(**opts))
        self.assertIsNotNone(ctx, f"no analysis for {sample}")
        return ctx

    def analyze_dynamic(self, sample, pipeline: Optional[AnalysisPipeline] = None,
                        **options: Any) -> AnalysisContext:
        """Dynamic phase only, on 'this machine' (allowed) - reaches the mocked launch at most."""
        opts: dict[str, Any] = dict(static=False, dynamic=True, vm_mode="never", allow_physical_host=True,
                                    timeout=1, settle_seconds=0, baseline_seconds=0, rule_types=[])
        opts.update(options)
        return self.analyze(sample, pipeline, **opts)

    def staging_leftovers(self) -> list[str]:
        return sorted(p.name for p in self.staging.iterdir()) if self.staging.is_dir() else []

    def mount_as(self, drive: Path) -> None:
        """``diskimage.mount(image)`` 'mounts' every image as ``drive`` (a plain folder)."""
        self.mount.side_effect = lambda path, timeout=90: (str(drive), str(path))

    def capture_execute(self, error: Optional[Exception] = None) -> dict[str, Any]:
        """Record what the mocked launch sees (plan, staged files, ctx.execution...); optionally raise ``error``."""
        seen: dict[str, Any] = {}

        def capture(_pipeline, ctx, plan, staged):
            staging_dir = Path(ctx.execution.staging_dir)
            files = tree(staging_dir)
            seen.update(plan=plan, staged=staged, execution=ctx.execution.to_dict(),
                        launch_plan=ctx.shared.get("launch_plan"), staged_path=ctx.sample.staged_path,
                        watch_paths=ctx.shared.get("watch_paths"), mounted_image=ctx.shared.get("mounted_image"),
                        shared_staging=ctx.shared.get("staging_dir"), staging_dir=staging_dir, tree=files,
                        hashes={rel: sha256_of(staging_dir / rel) for rel in files},
                        hidden={rel for rel in files if is_hidden(staging_dir / rel)})
            if error is not None:
                raise error

        self.execute.side_effect = capture
        return seen


PIPELINE_LOG = "adapt.pipeline"
#: the warnings BpProbe leaves for the standard folder sample (the other files' ones are labelled with the file)
PROBE_WARNINGS = ["bp_probe looked at Setup.exe", "version.dll: bp_probe looked at version.dll",
                  "data/config.dat: bp_probe looked at config.dat"]
#: what static.bundle.members[rel]["findings"] holds for each file of the standard sample
MARKER = [{"id": "SIG-bp_marker_sig", "name": "Bundle marker", "severity": 4}]


def errors_of(ctx: AnalysisContext) -> list[tuple[str, str]]:
    return [(e["plugin"], e["message"]) for e in ctx.report.errors]


def rule_files(ctx: AnalysisContext) -> list[tuple[str, Optional[str]]]:
    """``(rule name, rule.extra["bundle_file"])`` of every generated rule."""
    return [(r.name, (r.extra or {}).get("bundle_file")) for r in ctx.report.rules]


def read_json(path: Path) -> Any:
    return json.loads(Path(path).read_text(encoding="utf-8"))


# ======================================================================================= folder input
class FolderBundleTests(unittest.TestCase):
    """One static analysis of the standard folder sample (Setup.exe + version.dll + data/config.dat)."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp = F.temp_dir("bp_folder")
        cls.case = make_case(cls.tmp)
        cls.started: list[dict] = []
        bus = EventBus()
        bus.subscribe(lambda event, payload: cls.started.append(dict(payload)) if event == EV_SAMPLE_STARTED else None)
        pipe = AnalysisPipeline(make_config(cls.tmp), plugins=plugin_manager(), bus=bus, environment=F.host_env())
        with mock.patch.object(executor, "launch", side_effect=AssertionError("executor.launch was called")), \
                mock.patch.object(AnalysisPipeline, "_run_dynamic_local",
                                  side_effect=AssertionError("the dynamic phase was started")):
            cls.ctx = pipe.analyze(str(cls.case), AnalysisOptions(static=True, dynamic=False, rule_types=["yara"]))
        cls.report = cls.ctx.report
        cls.bundle = cls.report.bundle
        cls.sha8 = {f.path: f.sha256[:8] for f in cls.bundle.files}

    @classmethod
    def tearDownClass(cls) -> None:
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_bundle_lists_every_file_with_hashes_and_relative_paths(self) -> None:
        b = self.bundle
        self.assertIsInstance(b, SampleBundle)
        self.assertEqual([f.path for f in b.files], CASE_FILES)
        self.assertEqual((b.name, b.source, b.file_count), ("case1", "folder", 3))
        self.assertEqual(Path(b.root), self.case)
        for f in b.files:
            src = self.case.joinpath(*f.path.split("/"))
            self.assertIsInstance(f, BundleFile)
            self.assertEqual({"md5": f.md5, "sha1": f.sha1, "sha256": f.sha256},
                             hash_file(src, ("md5", "sha1", "sha256")), f.path)
            self.assertEqual(f.size, src.stat().st_size, f.path)
            self.assertTrue(f.analysed, f.path)
            self.assertFalse(f.hidden, f.path)
        self.assertEqual([f.category for f in b.files], ["pe_exe", "pe_dll", "text"])
        self.assertEqual([f.extension for f in b.files], [".exe", ".dll", ".dat"])
        self.assertEqual([f.is_entry for f in b.files], [True, False, False])
        self.assertEqual(b.total_size, sum(f.size for f in b.files))
        self.assertEqual(b.sha256, expected_bundle_hash(self.case, CASE_FILES))
        self.assertEqual((b.skipped, b.archive), ([], {}))
        self.assertIs(b.file("DATA/CONFIG.DAT"), b.files[2])

    def test_entry_is_chosen_and_the_sample_describes_it(self) -> None:
        b, s = self.bundle, self.report.sample
        self.assertEqual(b.entry, "Setup.exe")
        self.assertTrue(b.entry_confident)
        self.assertTrue(b.entry_reason.startswith("highest score: pe_exe 100, top level +20, name hint +15"),
                        b.entry_reason)
        self.assertIs(b.entry_file, b.files[0])
        entry = b.files[0]
        self.assertEqual(Path(s.path), self.case / "Setup.exe")
        self.assertEqual((s.name, s.category, s.extension), ("Setup.exe", "pe_exe", ".exe"))
        self.assertEqual((s.md5, s.sha1, s.sha256, s.size), (entry.md5, entry.sha1, entry.sha256, entry.size))
        self.assertEqual(s.file_type, entry.file_type)
        self.assertFalse(s.staged_path)
        self.assertEqual(self.report.meta["bundle"],
                         {"name": "case1", "file_count": 3, "entry": "Setup.exe", "source": "folder"})
        self.assertEqual(self.report.meta["input"], os.path.abspath(self.case))

    def test_started_event_output_folder_and_warnings(self) -> None:
        self.assertEqual(len(self.started), 1)
        event = self.started[0]
        self.assertEqual({k: event[k] for k in ("source", "bundle", "file_count", "entry", "name")},
                         {"source": os.path.abspath(self.case), "bundle": "case1", "file_count": 3,
                          "entry": "Setup.exe", "name": "Setup.exe"})
        self.assertEqual(Path(event["path"]), self.case / "Setup.exe")
        self.assertEqual(self.ctx.output_dir, self.tmp / "out" / f"case1_{self.bundle.sha256[:8]}")
        self.assertEqual(Path(event["output_dir"]), self.ctx.output_dir)
        self.assertEqual(self.report.warnings, PROBE_WARNINGS)
        self.assertEqual(self.report.errors, [])
        self.assertEqual(self.report.dynamic, {})
        self.assertFalse((self.tmp / "staging").exists(), "a folder needs no staging for a static analysis")
        self.assertNotIn("bundle_members", self.ctx.shared)
        self.assertNotIn("bundle_member_findings", self.ctx.shared)

    def test_static_bundle_section_structure(self) -> None:
        sb = self.report.static["bundle"]
        self.assertEqual(set(sb), {"files", "analysed", "plugins", "signatures", "members"})
        self.assertEqual((sb["files"], sb["analysed"], sb["signatures"]), (3, 3, True))
        self.assertEqual(sb["plugins"], MEMBER_PLUGINS)
        self.assertEqual(list(sb["members"]), ["version.dll", "data/config.dat"])   # the entry is no member
        for rel, member in sb["members"].items():
            self.assertLessEqual({"file_type", "category", "sha256", "findings", "iocs", "commands", "errors",
                                  "plugins", "signatures"}, set(member), rel)
            self.assertEqual(member["sha256"], self.bundle.file(rel).sha256)
            self.assertEqual(member["file_type"], self.bundle.file(rel).file_type)
        self.assertEqual(sorted(self.report.static), ["bundle", "fileinfo", "hashes", "pe", "strings"])

    def test_member_summaries(self) -> None:
        members = self.report.static["bundle"]["members"]
        dll, data = members["version.dll"], members["data/config.dat"]
        self.assertEqual((dll["category"], data["category"], data["file_type"]), ("pe_dll", "text", "Text file"))
        self.assertEqual(dll["plugins"], {"hashes": "ok", "fileinfo": "ok", "pe": "ok", "strings": "ok",
                                          "script": "skipped", "bp_probe": "ok"})
        self.assertEqual(data["plugins"], {"hashes": "ok", "fileinfo": "ok", "pe": "skipped", "strings": "ok",
                                           "script": "skipped", "bp_probe": "ok"})
        for member in (dll, data):
            self.assertEqual(member["signatures"], {"bp_marker_sig": "ok"})
            self.assertEqual(member["findings"], MARKER)
            self.assertEqual((member["commands"], member["errors"]), (1, 0))
        self.assertGreaterEqual(dll["iocs"], 2)          # the probe's two domains + whatever the strings hold
        self.assertEqual(data["iocs"], 4)                # URL + its domain + the probe's two domains
        pe = dll["pe"]
        self.assertEqual(set(pe), {"is_dll", "dll_name", "imports", "exports", "forwarded_exports",
                                   "forward_targets", "signed", "signers"})
        self.assertTrue(pe["is_dll"])
        self.assertEqual(pe["dll_name"].lower(), "version.dll")
        self.assertGreater(pe["exports"], 0)
        self.assertTrue(pe["imports"])
        self.assertEqual(pe["imports"], sorted({name.lower() for name in pe["imports"]}))
        self.assertNotIn("pe", data)

    def test_member_iocs_are_merged_with_the_file_as_context(self) -> None:
        iocs = {(i.type, i.value): i for i in self.report.iocs}
        shared = iocs[("domain", "shared.bp-probe.example")]
        self.assertEqual(shared.sources, ["static:bp_probe", "static:bp_probe_extra"])
        self.assertEqual(shared.context, "shared seen in Setup.exe")          # the entry saw it first
        self.assertEqual(iocs[("domain", "setup-exe.bp-probe.example")].context, "probe of Setup.exe")
        self.assertEqual(iocs[("domain", "version-dll.bp-probe.example")].context,
                         "bundle file version.dll: probe of version.dll")
        self.assertEqual(iocs[("domain", "config-dat.bp-probe.example")].context,
                         "bundle file data/config.dat: probe of config.dat")
        for key in (("url", "http://c2.bundle-test.example/gate.php"), ("domain", "c2.bundle-test.example")):
            self.assertEqual(iocs[key].context, "bundle file data/config.dat: static string")
            self.assertEqual(iocs[key].sources, ["static:strings"])

    def test_member_commands_artifacts_and_member_json(self) -> None:
        self.assertEqual([(c.command, c.tags, c.source) for c in self.report.commands],
                         [("echo Setup.exe", ["bp"], "static:bp_probe"),
                          ("echo version.dll", ["bp", "bundle:version.dll"], "static:bp_probe"),
                          ("echo config.dat", ["bp", "bundle:data/config.dat"], "static:bp_probe")])
        arts = rel_artifacts(self.ctx)
        dll_dir = f"artifacts/members/version.dll_{self.sha8['version.dll']}"
        data_dir = f"artifacts/members/data_config.dat_{self.sha8['data/config.dat']}"
        self.assertEqual(arts["artifacts/bp_probe/setup-exe.txt"].description, "probe output of Setup.exe")
        self.assertEqual(arts[f"{dll_dir}/bp_probe/version-dll.txt"].description,
                         "version.dll: probe output of version.dll")
        self.assertEqual(arts[f"{data_dir}/bp_probe/config-dat.txt"].description,
                         "data/config.dat: probe output of config.dat")
        self.assertTrue(arts[f"{dll_dir}/strings.txt"].description.startswith("version.dll: "))
        for rel in (f"{dll_dir}/bp_probe/version-dll.txt", f"{data_dir}/bp_probe/config-dat.txt"):
            self.assertTrue((self.ctx.output_dir / rel).is_file(), rel)
        members_json = arts["artifacts/bundle_members.json"]
        self.assertEqual((members_json.kind, members_json.description),
                         ("other", "Static analysis of each file of the multi-file sample"))
        content = read_json(self.ctx.output_dir / "artifacts" / "bundle_members.json")
        self.assertEqual(list(content), ["version.dll", "data/config.dat"])
        self.assertEqual(sorted(content["version.dll"]), ["fileinfo", "hashes", "pe", "strings"])
        self.assertEqual(sorted(content["data/config.dat"]), ["fileinfo", "hashes", "strings"])

    def test_member_findings_merge_into_one_finding(self) -> None:
        self.assertEqual(len(self.report.findings), 1)
        f = self.report.findings[0]
        self.assertEqual((f.id, f.name, f.severity, f.source), ("SIG-bp_marker_sig", "Bundle marker", 4,
                                                                 "bp_marker_sig"))
        self.assertEqual(f.mitre, ["T1204.002", "T1574.002"])
        self.assertEqual(f.evidence, ["marker evidence shared by every file", "marker seen in Setup.exe",
                                      "[version.dll] marker seen in version.dll",
                                      "[data/config.dat] marker seen in config.dat"])

    def test_per_file_rules_name_their_file(self) -> None:
        s8 = self.sha8
        self.assertEqual(rule_files(self.ctx), [(f"ADAPT_Setup_{s8['Setup.exe']}", None),
                                                (f"ADAPT_version_{s8['version.dll']}", "version.dll"),
                                                (f"ADAPT_config_{s8['data/config.dat']}", "data/config.dat")])
        self.assertEqual({r.rule_type for r in self.report.rules}, {"yara"})
        entry_rule, *member_rules = self.report.rules
        self.assertFalse([b for b in entry_rule.based_on if str(b).startswith("bundle file")])
        for rule in member_rules:
            label = f"bundle file {rule.extra['bundle_file']}"
            self.assertEqual(rule.based_on[-1], label)
            self.assertEqual(rule.based_on.count(label), 1)
        text = (self.ctx.output_dir / "rules" / "case1.yar").read_text(encoding="utf-8")
        lines = text.splitlines()
        self.assertTrue(lines[0].startswith("// YARA rules generated by ADAPT"), lines[0])
        self.assertEqual(lines[1], "// Multi-file sample: case1 (3 file(s), entry Setup.exe)")
        self.assertEqual(lines[2], f"// Sample: Setup.exe  SHA256: {self.report.sample.sha256}")
        for rule in self.report.rules:
            self.assertIn(f"rule {rule.name}", text)
        self.assertEqual(rel_artifacts(self.ctx)["rules/case1.yar"].description, "YARA rules (3 rule(s))")

    def test_report_json_round_trip_restores_the_bundle(self) -> None:
        data = read_json(self.ctx.output_dir / "report.json")
        self.assertEqual(data["bundle"]["entry"], "Setup.exe")
        loaded = AnalysisReport.from_dict(data)
        self.assertIsInstance(loaded.bundle, SampleBundle)
        self.assertEqual(loaded.bundle, self.bundle)
        self.assertTrue(all(isinstance(f, BundleFile) for f in loaded.bundle.files))
        self.assertEqual(loaded.bundle.entry_file.path, "Setup.exe")
        self.assertEqual(loaded.bundle.file("data/config.dat").sha256, self.bundle.files[2].sha256)
        self.assertEqual(json.loads(json.dumps(loaded.static["bundle"])),
                         json.loads(json.dumps(self.report.static["bundle"])))
        self.assertEqual([(r.extra or {}).get("bundle_file") for r in loaded.rules],
                         [None, "version.dll", "data/config.dat"])
        self.assertEqual(AnalysisReport.load(self.ctx.output_dir / "report.json").bundle, self.bundle)

    def test_summary_json_bundle_block(self) -> None:
        summary = read_json(self.ctx.output_dir / "summary.json")
        b = self.bundle
        self.assertEqual(summary["bundle"], {
            "name": "case1", "source": "folder", "file_count": 3, "entry": "Setup.exe",
            "entry_reason": b.entry_reason, "sha256": b.sha256,
            "files": [{"path": f.path, "sha256": f.sha256, "is_entry": f.is_entry} for f in b.files]})


# ======================================================================================== entry choice
class EntryChoiceTests(_BundleCase):
    """How the entry file is chosen: by the user (several spellings), automatically, or not at all."""

    def setUp(self) -> None:
        super().setUp()
        self.case = make_case(self.tmp)

    def test_explicit_entry_by_relative_path(self) -> None:
        ctx = self.analyze(str(self.case), entry="version.dll")
        b = ctx.report.bundle
        self.assertEqual((b.entry, b.entry_reason, b.entry_confident), ("version.dll", "chosen by the user", True))
        self.assertEqual([f.is_entry for f in b.files], [False, True, False])
        self.assertEqual((ctx.report.sample.name, ctx.report.sample.category), ("version.dll", "pe_dll"))
        self.assertEqual(list(ctx.report.static["bundle"]["members"]), ["Setup.exe", "data/config.dat"])
        self.assertEqual(ctx.report.warnings, ["bp_probe looked at version.dll", "Setup.exe: bp_probe looked at Setup.exe",
                                               "data/config.dat: bp_probe looked at config.dat"])
        self.assertEqual(ctx.report.meta["bundle"]["entry"], "version.dll")
        self.assertEqual([bf for _name, bf in rule_files(ctx)], [None, "Setup.exe", "data/config.dat"])

    def test_explicit_entry_by_file_name_in_a_sub_folder(self) -> None:
        ctx = self.analyze(str(self.case), static=False, entry="config.dat")
        b = ctx.report.bundle
        self.assertEqual((b.entry, b.entry_reason), ("data/config.dat", "chosen by the user"))
        self.assertEqual((ctx.report.sample.name, ctx.report.sample.category), ("config.dat", "text"))
        self.assertEqual(ctx.report.warnings, [])
        self.assertNotIn("bundle", ctx.report.static)          # no static phase, no member pass
        self.assertEqual([f.analysed for f in b.files], [False, False, False])

    def test_bundle_spec_entry_wins_over_the_option(self) -> None:
        ctx = self.analyze(BundleSpec(root=str(self.case), entry="version.dll"), static=False, entry="Setup.exe")
        self.assertEqual((ctx.report.bundle.entry, ctx.report.bundle.entry_reason),
                         ("version.dll", "chosen by the user"))

    def test_missing_explicit_entry_falls_back_to_the_automatic_choice(self) -> None:
        ctx = self.analyze(str(self.case), static=False, entry="nope.exe")
        b = ctx.report.bundle
        self.assertEqual(b.entry, "Setup.exe")
        self.assertTrue(b.entry_reason.startswith("highest score: pe_exe 100"), b.entry_reason)
        self.assertEqual(ctx.report.warnings,
                         ["requested entry file 'nope.exe' is not part of the bundle - chosen automatically instead"])

    def test_uncertain_automatic_choice_records_a_warning(self) -> None:
        twins = write_files(self.tmp / "twins", {"alpha.exe": EXE_SOURCE, "beta.exe": EXE_SOURCE})
        ctx = self.analyze(str(twins), static=False)
        b = ctx.report.bundle
        reason = "highest score: pe_exe 100, top level +20 = 120"
        self.assertEqual((b.entry, b.entry_reason, b.entry_confident), ("beta.exe", reason, False))
        self.assertEqual(ctx.report.warnings, [f"entry file chosen automatically: beta.exe ({reason}); other "
                                               "candidates: alpha.exe - choose another with --entry / "
                                               "'Choose entry point...'"])
        ctx = self.analyze(str(twins), static=False, entry="alpha.exe")      # the user settles it
        self.assertEqual((ctx.report.bundle.entry, ctx.report.bundle.entry_confident), ("alpha.exe", True))
        self.assertEqual(ctx.report.warnings, [])

    def test_bundle_spec_from_selected_files(self) -> None:
        spec = BundleSpec.from_files([str(self.case / "Setup.exe"), str(self.case / "data" / "config.dat")])
        ctx = self.analyze(spec, rule_types=[])
        b = ctx.report.bundle
        self.assertEqual((b.source, b.name, b.file_count), ("files", "case1", 2))
        self.assertEqual([f.path for f in b.files], ["Setup.exe", "data/config.dat"])
        self.assertEqual((b.entry, b.entry_reason), ("Setup.exe", "only file that can be launched"))
        self.assertEqual(list(ctx.report.static["bundle"]["members"]), ["data/config.dat"])
        self.assertIsNone(b.file("version.dll"))

    def test_unreadable_inputs_give_no_analysis(self) -> None:
        empty = self.tmp / "empty"
        empty.mkdir()
        pipe = self.pipeline()
        with self.assertLogs(PIPELINE_LOG, "ERROR") as logs:
            self.assertIsNone(pipe.analyze(str(self.tmp / "missing"), AnalysisOptions(static=True, dynamic=False)))
            self.assertIsNone(pipe.analyze(str(empty), AnalysisOptions(static=True, dynamic=False)))
        self.assertIn("Sample not found", logs.output[0])
        self.assertIn("no readable files in", logs.output[1])
        self.assertFalse(self.out.exists(), "no output folder for an input that cannot be read")


# =========================================================================================== ZIP input
class ZipInputTests(_BundleCase):
    """A ZIP archive is unpacked into the staging folder and analysed as one multi-file sample."""

    def zip_case(self, name: str = "sample.zip", members: Optional[dict[str, Any]] = None) -> Path:
        if members is None:
            members = {"Setup.exe": EXE_SOURCE, "version.dll": DLL_SOURCE, "data/config.dat": CONFIG_TEXT}
        return make_zip(self.tmp / "in" / name, members)

    def test_zip_is_analysed_as_a_multi_file_sample(self) -> None:
        src = self.zip_case()
        seen: dict[str, Any] = {}

        def on_event(event, payload):
            if event == EV_SAMPLE_STARTED:          # the extraction folder exists while the sample is analysed
                root = Path(payload["path"]).parent
                seen.update(root=root, tree=tree(root))

        bus = EventBus()
        bus.subscribe(on_event)
        ctx = self.analyze(str(src), pipeline=self.pipeline(bus=bus))
        b = ctx.report.bundle
        zh = hash_file(src, ("md5", "sha1", "sha256"))
        self.assertEqual((b.source, b.name, b.entry), ("archive", "sample", "Setup.exe"))
        self.assertEqual(b.archive, {"name": "sample.zip", "path": str(src.resolve()), "size": src.stat().st_size,
                                     "md5": zh["md5"], "sha1": zh["sha1"], "sha256": zh["sha256"],
                                     "password_used": "", "files": 3})
        self.assertEqual([f.path for f in b.files], CASE_FILES)
        self.assertEqual([f.sha256 for f in b.files],
                         [sha256_of(EXE_SOURCE), sha256_of(DLL_SOURCE),
                          hashlib.sha256(CONFIG_TEXT.encode("utf-8")).hexdigest()])
        extracted = self.staging / f"{ctx.report.meta['analysis_id']}_src"
        self.assertEqual(Path(b.root), extracted)
        self.assertEqual(seen["root"], extracted)
        self.assertEqual(seen["tree"], ["Setup.exe", "data/config.dat", "version.dll"])
        self.assertFalse(extracted.exists(), "the extraction folder is deleted after the analysis")
        self.assertEqual(self.staging_leftovers(), [])
        self.assertEqual(ctx.report.meta["input"], str(src.resolve()))
        self.assertEqual(ctx.report.meta["bundle"]["source"], "archive")
        self.assertEqual(ctx.output_dir, self.out / f"sample_{zh['sha256'][:8]}")
        self.assertEqual(list(ctx.report.static["bundle"]["members"]), ["version.dll", "data/config.dat"])
        self.assertEqual([bf for _name, bf in rule_files(ctx)], [None, "version.dll", "data/config.dat"])
        self.assertEqual(ctx.report.warnings, PROBE_WARNINGS)
        self.assertEqual(read_json(ctx.output_dir / "report.json")["bundle"]["archive"]["sha256"], zh["sha256"])

    def test_unsafe_zip_members_are_skipped(self) -> None:
        src = self.zip_case(members={"../escape.txt": "x", "notes.txt": "read me", "Setup.exe": EXE_SOURCE})
        ctx = self.analyze(str(src), static=False)
        b = ctx.report.bundle
        self.assertEqual([f.path for f in b.files], ["notes.txt", "Setup.exe"])
        self.assertEqual(b.skipped, [{"path": "../escape.txt", "reason": "unsafe path in the archive (not extracted)"}])
        self.assertEqual(b.archive["files"], 2)
        self.assertNotIn("skipped", b.archive)                    # moved to bundle.skipped
        self.assertEqual(ctx.report.warnings,
                         ["1 file(s) of the ZIP archive were not extracted - see the list of skipped files"])
        self.assertEqual(self.staging_leftovers(), [], "nothing was written next to the extraction folder")
        self.assertFalse((self.tmp / "escape.txt").exists())

    def test_zip_with_a_single_file_in_a_top_folder(self) -> None:
        src = self.zip_case("one.zip", {"one/Setup.exe": EXE_SOURCE})
        ctx = self.analyze(str(src))
        b = ctx.report.bundle
        self.assertEqual((b.source, b.name, b.file_count, b.entry), ("archive", "one", 1, "Setup.exe"))
        self.assertEqual(Path(b.root), self.staging / f"{ctx.report.meta['analysis_id']}_src" / "one")
        self.assertEqual(b.archive["files"], 1)
        self.assertTrue(b.files[0].analysed)
        self.assertNotIn("bundle", ctx.report.static)             # no other file: no member pass
        self.assertEqual(rule_files(ctx), [(f"ADAPT_Setup_{b.files[0].sha256[:8]}", None)])
        lines = (ctx.output_dir / "rules" / "one.yar").read_text(encoding="utf-8").splitlines()
        self.assertEqual(lines[1], "// Multi-file sample: one (1 file(s), entry Setup.exe)")
        self.assertFalse((ctx.output_dir / "artifacts" / "bundle_members.json").exists())
        self.assertFalse((ctx.output_dir / "artifacts" / "members").exists())
        self.assertEqual(ctx.report.warnings, ["bp_probe looked at Setup.exe"])
        self.assertEqual(self.staging_leftovers(), [])

    def test_broken_zip_is_analysed_as_a_single_file(self) -> None:
        src = self.zip_case()
        src.write_bytes(src.read_bytes()[:200])
        ctx = self.analyze(str(src), static=False)
        self.assertIsNone(ctx.report.bundle)
        self.assertEqual(ctx.report.sample.category, "archive")
        self.assertEqual(ctx.report.warnings, ["The ZIP archive could not be unpacked (cannot read the ZIP archive: "
                                               "File is not a zip file) - it was analysed as a single file"])
        self.assertEqual(self.staging_leftovers(), [])

    def test_zip_without_an_extractable_file(self) -> None:
        src = self.zip_case("bad.zip", {"../a.txt": "a", "/abs.txt": "b"})
        ctx = self.analyze(str(src), static=False)
        self.assertIsNone(ctx.report.bundle)
        self.assertEqual(len(ctx.report.warnings), 1, ctx.report.warnings)
        self.assertIn("(the ZIP archive contains no file that could be extracted)", ctx.report.warnings[0])
        self.assertTrue(ctx.report.warnings[0].endswith("- it was analysed as a single file"))
        self.assertEqual(self.staging_leftovers(), [])

    def test_expand_archives_false_keeps_the_zip_as_one_file(self) -> None:
        cfg = make_config(self.tmp, bundle__expand_archives=False)
        ctx = self.analyze_dynamic(str(self.zip_case()), pipeline=self.pipeline(cfg))
        self.assertIsNone(ctx.report.bundle)
        self.assertEqual(ctx.report.sample.category, "archive")
        self.assertEqual(ctx.report.dynamic, {"execution": {"skipped": True, "reason": executor.ARCHIVE_REASON}})
        self.execute.assert_not_called()
        self.assertFalse(self.staging.exists(), "nothing unpacked, nothing staged")


# ============================================================================================= staging
class StagingTests(_BundleCase):
    """The dynamic phase stages every file next to the entry (``_execute`` - the launch - is mocked)."""

    def setUp(self) -> None:
        super().setUp()
        self.case = make_case(self.tmp)

    def test_every_file_is_staged_next_to_the_entry(self) -> None:
        seen = self.capture_execute()
        with mock.patch.object(AnalysisPipeline, "_run_dynamic_local", autospec=True,
                               side_effect=AnalysisPipeline._run_dynamic_local) as local:
            ctx = self.analyze_dynamic(str(self.case))
        self.assertEqual(local.call_count, 1)
        self.assertIs(local.call_args.args[1], ctx)
        self.execute.assert_called_once()
        run_dir = self.staging / ctx.report.meta["analysis_id"]
        staged_root = run_dir / "case1"
        entry = staged_root / "Setup.exe"
        self.assertEqual(seen["staging_dir"], run_dir)
        self.assertEqual(Path(seen["shared_staging"]), run_dir)
        self.assertEqual(seen["tree"], ["case1/Setup.exe", "case1/data/config.dat", "case1/version.dll"])
        self.assertEqual(seen["hashes"], {f"case1/{f.path}": f.sha256 for f in ctx.report.bundle.files})
        plan = seen["plan"]
        self.assertEqual(Path(seen["staged"]), entry)
        self.assertEqual((plan.method, plan.reason), ("direct", DIRECT_REASON))
        self.assertEqual([Path(a) for a in plan.argv], [entry])
        self.assertEqual(Path(plan.cwd), staged_root)
        self.assertFalse(plan.unavailable)
        self.assertIs(seen["launch_plan"], plan)
        ex = seen["execution"]
        self.assertEqual((ex["method"], ex["method_reason"], ex["entry"], ex["notes"], ex["container"]),
                         ("direct", DIRECT_REASON, "Setup.exe", [], ""))
        self.assertEqual(Path(ex["staged_path"]), entry)
        self.assertEqual(Path(ex["staging_dir"]), run_dir)
        self.assertEqual(Path(seen["staged_path"]), entry)
        self.assertFalse(run_dir.exists(), "the staging folder is removed after the run")
        self.assertEqual(self.staging_leftovers(), [])
        self.assertEqual((ctx.report.dynamic, ctx.report.errors, ctx.report.warnings), ({}, [], []))
        self.launch.assert_not_called()

    # Regression: an exception in the dynamic phase was only caught by the pipeline's last line of defence, so no
    # rules or reports were written; it is now recorded as a "dynamic" error and the analysis goes on.
    def test_staging_is_removed_when_the_launch_raises(self) -> None:
        seen = self.capture_execute(error=RuntimeError("launch exploded"))
        with self.assertLogs(PIPELINE_LOG, "ERROR") as logs:
            ctx = self.analyze_dynamic(str(self.case))
        self.assertEqual(errors_of(ctx), [("dynamic", "dynamic analysis failed: launch exploded")])
        self.assertTrue(any("Dynamic analysis failed for case1" in line for line in logs.output), logs.output)
        self.assertEqual(len(seen["tree"]), 3)
        self.assertFalse(seen["staging_dir"].exists())
        self.assertEqual(self.staging_leftovers(), [])
        self.assertTrue((ctx.output_dir / "report.json").is_file(), "the reports are still written")

    def test_cleanup_staging_false_keeps_the_staged_files(self) -> None:
        cfg = make_config(self.tmp, dynamic__cleanup_staging=False)
        seen = self.capture_execute()
        self.analyze_dynamic(str(self.case), pipeline=self.pipeline(cfg))
        self.assertEqual(tree(seen["staging_dir"]), ["case1/Setup.exe", "case1/data/config.dat", "case1/version.dll"])

    def test_extension_less_entry_is_launched_through_a_renamed_copy(self) -> None:
        folder = write_files(self.tmp / "noext", {"payload": EXE_SOURCE, "readme.txt": "read me"})
        seen = self.capture_execute()
        self.analyze_dynamic(str(folder), entry="payload")
        root = seen["staging_dir"] / "noext"
        self.assertEqual(seen["tree"], ["noext/payload", "noext/payload.exe", "noext/readme.txt"])
        self.assertEqual(Path(seen["staged"]), root / "payload.exe")
        self.assertEqual([Path(a) for a in seen["plan"].argv], [root / "payload.exe"])
        self.assertEqual(seen["execution"]["entry"], "payload")
        self.assertEqual(seen["execution"]["notes"], ["the entry file payload was launched through a copy named "
                                                      "payload.exe so that Windows can start it"])
        self.assertEqual(seen["hashes"]["noext/payload.exe"], seen["hashes"]["noext/payload"])

    def test_entry_keeps_its_name_when_the_wanted_name_is_taken(self) -> None:
        folder = write_files(self.tmp / "taken", {"payload": EXE_SOURCE, "payload.exe": "not the entry"})
        seen = self.capture_execute()
        self.analyze_dynamic(str(folder), entry="payload")
        root = seen["staging_dir"] / "taken"
        self.assertEqual(Path(seen["staged"]), root / "payload")
        self.assertIn("the entry file payload could not get the name payload.exe Windows expects (a file of the "
                      "bundle already has it) - it was launched under its own name", seen["execution"]["notes"])
        self.assertEqual(seen["hashes"]["taken/payload.exe"], hashlib.sha256(b"not the entry").hexdigest())

    def test_hidden_files_stay_hidden_when_staged(self) -> None:
        set_hidden(self.case / "version.dll")
        seen = self.capture_execute()
        ctx = self.analyze_dynamic(str(self.case))
        self.assertEqual([f.hidden for f in ctx.report.bundle.files], [False, True, False])
        self.assertEqual(seen["hidden"], {"case1/version.dll"})
        self.assertEqual(self.staging_leftovers(), [])


# ============================================================================ entries that cannot run
class NonLaunchableEntryTests(_BundleCase):
    """Entries that cannot be launched: the dynamic phase is skipped before anything is staged."""

    def setUp(self) -> None:
        super().setUp()
        self.local = self._patch(mock.patch.object(AnalysisPipeline, "_run_dynamic_local", autospec=True))

    def test_folder_of_text_files_skips_the_dynamic_phase(self) -> None:
        folder = write_files(self.tmp / "docs", {"a.txt": "hello", "b.txt": "world!"})
        ctx = self.analyze_dynamic(str(folder))
        b = ctx.report.bundle
        self.assertEqual((b.entry, b.entry_reason, b.entry_confident),
                         ("b.txt", "no file in the bundle can be launched (largest file shown)", False))
        reason = (f"no file of the multi-file sample can be launched (b.txt: {TEXT_NOT_EXECUTABLE}) - choose the "
                  "entry file and an execution method")
        self.assertEqual(ctx.report.dynamic, {"execution": {"skipped": True, "reason": reason}})
        self.assertEqual(ctx.report.warnings, [f"Dynamic analysis skipped: {reason}"])
        self.local.assert_not_called()
        self.execute.assert_not_called()
        self.assertFalse(self.staging.exists())
        summary = read_json(ctx.output_dir / "summary.json")
        self.assertEqual(summary["bundle"]["entry"], "b.txt")
        self.assertNotIn("execution", summary)      # summary.json lists an execution only when it has a method

    def test_explicit_text_entry_next_to_an_exe(self) -> None:
        ctx = self.analyze_dynamic(str(make_case(self.tmp)), entry="data/config.dat")
        execution = ctx.report.dynamic["execution"]
        self.assertEqual(set(execution), {"skipped", "reason"})
        self.assertTrue(execution["skipped"])
        self.assertIn("data/config.dat", execution["reason"])
        self.assertIn(TEXT_NOT_EXECUTABLE, execution["reason"])
        self.local.assert_not_called()

    # Regression: adapt/core/pipeline.py _dynamic_unsupported_reason - when the user picks an entry that cannot be
    # launched, the skip reason said "no file of the multi-file sample can be launched (...)" although Setup.exe next
    # to it can: only the entry's category was checked. It now names the chosen entry file.
    def test_skip_reason_for_a_chosen_entry_does_not_claim_that_nothing_can_run(self) -> None:
        ctx = self.analyze_dynamic(str(make_case(self.tmp)), entry="data/config.dat")
        reason = ctx.report.dynamic["execution"]["reason"]
        self.assertNotIn("no file of the multi-file sample can be launched", reason)
        self.assertEqual(reason, f"the entry file data/config.dat cannot be launched ({TEXT_NOT_EXECUTABLE}) - "
                                 "choose another entry file or an execution method")

    def test_single_text_file(self) -> None:
        one = write_files(self.tmp / "in", {"single.txt": "hello"}) / "single.txt"
        ctx = self.analyze_dynamic(str(one))
        self.assertIsNone(ctx.report.bundle)
        self.assertEqual(ctx.report.dynamic, {"execution": {"skipped": True, "reason": TEXT_NOT_EXECUTABLE}})
        self.local.assert_not_called()

    def test_launchable_entry_reaches_the_local_dynamic_phase(self) -> None:
        ctx = self.analyze_dynamic(str(make_case(self.tmp)))
        self.local.assert_called_once()
        self.assertIs(self.local.call_args.args[1], ctx)
        self.assertEqual(ctx.report.dynamic, {})

    def test_physical_host_is_refused_without_permission(self) -> None:
        ctx = self.analyze_dynamic(str(make_case(self.tmp)), allow_physical_host=False)
        self.assertEqual(ctx.report.dynamic, {"execution": {"skipped": True, "reason": PHYSICAL_HOST_REASON}})
        self.local.assert_not_called()


# ========================================================================================= disk images
class DiskImageTests(_BundleCase):
    """A disk image entry is 'mounted' (``diskimage.mount`` returns a plain folder) and the file inside launched."""

    def setUp(self) -> None:
        super().setUp()
        self.drive = write_files(self.tmp / "drive", {"Setup.exe": EXE_SOURCE, "readme.txt": "hello"})
        self.iso = write_files(self.tmp / "img", {"disk.iso": ISO_BYTES}) / "disk.iso"

    def staged(self, ctx: AnalysisContext, *parts: str) -> Path:
        return self.staging.joinpath(ctx.report.meta["analysis_id"], *parts)

    def test_entry_inside_the_mounted_image_is_launched(self) -> None:
        self.mount_as(self.drive)
        seen = self.capture_execute()
        ctx = self.analyze_dynamic(str(self.iso))
        image = self.staged(ctx, "disk.iso")
        self.assertEqual(ctx.report.sample.category, "iso")
        self.assertIsNone(ctx.report.bundle)
        self.mount.assert_called_once_with(str(image))
        self.dismount.assert_called_once_with(str(image))
        di = ctx.report.dynamic["disk_image"]
        self.assertEqual(set(di), {"drive", "image", "entry", "entry_reason", "files", "skipped"})
        self.assertEqual((Path(di["drive"]), Path(di["image"]), di["entry"]), (self.drive, image, "Setup.exe"))
        self.assertEqual(di["entry_reason"], "only file that can be launched")
        self.assertEqual(di["files"], [
            {"path": "readme.txt", "size": 5, "sha256": hashlib.sha256(b"hello").hexdigest(),
             "file_type": di["files"][0]["file_type"], "category": "text", "hidden": False},
            {"path": "Setup.exe", "size": EXE_SOURCE.stat().st_size, "sha256": sha256_of(EXE_SOURCE),
             "file_type": di["files"][1]["file_type"], "category": "pe_exe", "hidden": False}])
        self.assertEqual(di["skipped"], [])
        plan = seen["plan"]
        self.assertEqual((plan.method, plan.reason), ("mount+direct", f"{MOUNT_REASON}; Setup.exe: {DIRECT_REASON}"))
        self.assertEqual([Path(a) for a in plan.argv], [self.drive / "Setup.exe"])
        self.assertEqual(seen["watch_paths"], [str(self.drive / "Setup.exe")])
        self.assertEqual(Path(seen["mounted_image"]), image)
        self.assertEqual((Path(seen["execution"]["container"]), seen["execution"]["entry"]),
                         (self.drive, "Setup.exe"))
        self.assertEqual(seen["tree"], ["disk.iso"])
        self.assertNotIn("execution", ctx.report.dynamic)
        self.assertEqual((ctx.report.errors, ctx.report.warnings), ([], []))
        self.assertEqual(self.staging_leftovers(), [])
        self.assertTrue(self.drive.joinpath("Setup.exe").is_file(), "the 'drive' is left alone")

    def test_image_is_dismounted_when_the_launch_raises(self) -> None:
        self.mount_as(self.drive)
        self.capture_execute(error=RuntimeError("launch exploded"))
        with self.assertLogs(PIPELINE_LOG, "ERROR"):
            ctx = self.analyze_dynamic(str(self.iso))
        self.dismount.assert_called_once_with(str(self.staged(ctx, "disk.iso")))
        self.assertEqual(errors_of(ctx), [("dynamic", "dynamic analysis failed: launch exploded")])
        self.assertEqual(list(ctx.report.dynamic), ["disk_image", "execution"])
        self.assertTrue(ctx.report.dynamic["execution"]["skipped"])
        self.assertEqual(self.staging_leftovers(), [])

    def test_mount_failure_skips_the_dynamic_phase(self) -> None:
        self.mount.side_effect = diskimage.DiskImageError("access denied")
        ctx = self.analyze_dynamic(str(self.iso))
        reason = ("the disk image could not be mounted (access denied) - extract its files and analyse the folder as "
                  "one sample")
        self.assertEqual(ctx.report.dynamic, {"execution": {"skipped": True, "reason": reason, "method": "mount",
                                                            "method_reason": MOUNT_REASON, "notes": [], "entry": "",
                                                            "container": ""}})
        self.assertEqual(ctx.report.warnings, [f"Dynamic analysis skipped: {reason}"])
        self.mount.assert_called_once()
        self.dismount.assert_not_called()
        self.execute.assert_not_called()
        self.assertEqual(self.staging_leftovers(), [])

    def test_dismount_failure_is_reported(self) -> None:
        self.mount_as(self.drive)
        self.dismount.return_value = False
        ctx = self.analyze_dynamic(str(self.iso))
        self.execute.assert_called_once()
        self.assertEqual(ctx.report.warnings, ["The disk image disk.iso could not be dismounted - eject it in Explorer"])
        self.assertEqual(self.staging_leftovers(), [])

    def test_image_without_a_launchable_file(self) -> None:
        text_drive = write_files(self.tmp / "tdrive", {"readme.txt": "hello"})
        self.mount_as(text_drive)
        ctx = self.analyze_dynamic(str(self.iso))
        reason = "the disk image disk.iso contains no file that can be launched"
        self.assertEqual(ctx.report.dynamic["execution"], {
            "skipped": True, "reason": reason, "method": "mount", "method_reason": MOUNT_REASON, "notes": [],
            "entry": "", "container": str(text_drive)})
        self.assertEqual(ctx.report.dynamic["disk_image"]["entry_reason"],
                         "no file in the bundle can be launched (largest file shown)")
        self.dismount.assert_called_once()
        self.execute.assert_not_called()
        self.assertEqual(self.staging_leftovers(), [])

    def test_nested_image_is_not_mounted(self) -> None:
        self.mount_as(write_files(self.tmp / "ndrive", {"inner.iso": ISO_BYTES, "readme.txt": "hello"}))
        ctx = self.analyze_dynamic(str(self.iso))
        self.assertEqual(ctx.report.dynamic["execution"]["reason"],
                         "the disk image disk.iso only holds another disk image (inner.iso) - nested images are not "
                         "mounted")
        self.assertEqual(ctx.report.dynamic["disk_image"]["entry"], "inner.iso")
        self.mount.assert_called_once()
        self.dismount.assert_called_once()
        self.execute.assert_not_called()

    def test_explicit_entry_is_chosen_inside_the_image(self) -> None:
        self.mount_as(write_files(self.drive, {"other.exe": EXE_SOURCE}))
        seen = self.capture_execute()
        ctx = self.analyze_dynamic(str(self.iso), entry="other.exe")
        di = ctx.report.dynamic["disk_image"]
        self.assertEqual((di["entry"], di["entry_reason"]), ("other.exe", "chosen by the user"))
        self.assertEqual([Path(a) for a in seen["plan"].argv], [self.drive / "other.exe"])
        self.assertEqual(seen["watch_paths"], [str(self.drive / "other.exe"), str(self.drive / "Setup.exe")])
        self.assertEqual(seen["execution"]["entry"], "other.exe")

    def test_image_inside_a_folder_sample(self) -> None:
        folder = write_files(self.tmp / "isobundle", {"disk.iso": ISO_BYTES, "notes.txt": "read me"})
        self.mount_as(self.drive)
        seen = self.capture_execute()
        ctx = self.analyze_dynamic(str(folder))
        b = ctx.report.bundle
        self.assertEqual((b.entry, b.entry_reason), ("disk.iso", "only file that can be launched"))
        image = self.staged(ctx, "isobundle", "disk.iso")
        self.mount.assert_called_once_with(str(image))
        self.dismount.assert_called_once_with(str(image))
        self.assertEqual(seen["tree"], ["isobundle/disk.iso", "isobundle/notes.txt"])
        self.assertEqual(seen["plan"].method, "mount+direct")
        self.assertEqual(seen["execution"]["entry"], "disk.iso > Setup.exe")
        self.assertEqual(ctx.report.dynamic["disk_image"]["entry"], "Setup.exe")
        self.assertEqual(self.staging_leftovers(), [])


# ============================================================================================ helpers
class HelperTests(unittest.TestCase):
    """The module-level helpers and static methods of the member pass, on hand-made contexts."""

    def setUp(self) -> None:
        self.tmp = F.temp_dir("bp_helpers")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.cfg = make_config(self.tmp)

    def test_member_priority_puts_launchable_hidden_and_shallow_files_first(self) -> None:
        key = P._member_priority
        self.assertEqual(key(BundleFile(path="Sub/Loader.DLL", category="pe_dll")), (-100, 1, "sub/loader.dll"))
        self.assertEqual(key(BundleFile(path="a.dll", category="pe_dll", hidden=True)), (-110, 0, "a.dll"))
        self.assertEqual(key(BundleFile(path="go.lnk", category="lnk")), (-110, 0, "go.lnk"))
        self.assertEqual(key(BundleFile(path="run.ps1", category="script_ps1", hidden=True)), (-80, 0, "run.ps1"))
        self.assertEqual(key(BundleFile(path="x/y/notes.txt", category="text")), (0, 2, "x/y/notes.txt"))
        files = [BundleFile(path=p, category=c, hidden=h) for p, c, h in (
            ("x/y/notes.txt", "text", False), ("readme.txt", "text", False), ("doc.pdf", "pdf", False),
            ("run.ps1", "script_ps1", False), ("Sub/Loader.DLL", "pe_dll", False), ("b.dll", "pe_dll", False),
            ("go.lnk", "lnk", False), ("hidden.txt", "text", True), ("drv.sys", "pe_driver", False))]
        self.assertEqual([f.path for f in sorted(files, key=key)],
                         ["go.lnk", "b.dll", "drv.sys", "Sub/Loader.DLL", "run.ps1", "doc.pdf", "hidden.txt",
                          "readme.txt", "x/y/notes.txt"])

    def test_member_plugin_names(self) -> None:
        names = P._member_plugin_names
        self.assertEqual(names(Config(user_file=self.tmp / "fresh.yaml")), set(P.DEFAULT_MEMBER_PLUGINS))
        for value, expected in ((None, set(P.DEFAULT_MEMBER_PLUGINS)),
                                ("Hashes, PE ,,strings", {"hashes", "pe", "strings"}),
                                (["YARA_Scan", " pe ", ""], {"yara_scan", "pe"}),
                                ([], None), ("", None), (" , ", None)):
            self.assertEqual(names({"bundle.member_static_plugins": value}), expected, repr(value))
        self.assertEqual(names({}), set(P.DEFAULT_MEMBER_PLUGINS))

    def test_as_int(self) -> None:
        self.assertEqual(P._as_int("7", 25), 7)
        self.assertEqual(P._as_int(2.9, 25), 2)
        self.assertEqual(P._as_int(-3, 25), 0)
        self.assertEqual(P._as_int(0, 5, minimum=1), 1)
        self.assertEqual(P._as_int(None, 25), 25)
        self.assertEqual(P._as_int("many", 25), 25)

    def test_member_summary_splits_plugins_and_signatures(self) -> None:
        mctx = bare_context(self.tmp, self.cfg, name="x.dll", file_type="PE32 DLL", category="pe_dll",
                            sha256="ab" * 32)
        r = mctx.report
        for name, category, status in (("hashes", CATEGORY_STATIC, "ok"), ("pe", CATEGORY_STATIC, "error"),
                                       ("sig_a", CATEGORY_SIGNATURE, "ok"), ("sig_b", CATEGORY_SIGNATURE, "skipped")):
            r.plugin_status[name] = PluginStatus(name=name, category=category, status=status)
        r.add_finding(Finding(id="SIG-a", name="A", severity=5, evidence=["e"]))
        r.add_ioc("domain", "one.bp-probe.example", "static:x")
        r.add_ioc("domain", "two.bp-probe.example", "static:x")
        r.add_command(CommandEvent(kind="script_static", command="run", source="static:x"))
        r.add_error("pe", "bad header")
        expected = {"file_type": "PE32 DLL", "category": "pe_dll", "sha256": "ab" * 32,
                    "findings": [{"id": "SIG-a", "name": "A", "severity": 5}], "iocs": 2, "commands": 1, "errors": 1,
                    "plugins": {"hashes": "ok", "pe": "error"}, "signatures": {"sig_a": "ok", "sig_b": "skipped"}}
        self.assertEqual(P._member_summary(mctx), expected)          # no PE analysis: no "pe" key
        r.static["pe"] = {"is_dll": True, "dll_name": "X.dll",
                          "imports": {"KERNEL32.dll": [], "kernel32.DLL": [], "USER32.dll": []},
                          "exports": [{"name": "A"}, {"name": "B", "forwarder": "NTDLL.RtlB"},
                                      {"name": "C", "forwarder": "ntdll.RtlC"}, "junk"],
                          "signature": {"present": True, "common_names": ["s1", "s2", "s3", "s4"]}}
        self.assertEqual(P._member_summary(mctx), dict(expected, pe={
            "is_dll": True, "dll_name": "X.dll", "imports": ["kernel32.dll", "user32.dll"], "exports": 3,
            "forwarded_exports": 2, "forward_targets": ["NTDLL"], "signed": True, "signers": ["s1", "s2", "s3"]}))

    def test_merge_member_labels_everything_with_the_file(self) -> None:
        ctx = bare_context(self.tmp, self.cfg, name="Setup.exe")
        mctx = bare_context(self.tmp, self.cfg, name="x.dll")
        ctx.report.add_ioc("domain", "known.bp-probe.example", "static:a", "seen in the entry")
        m = mctx.report
        m.add_ioc("domain", "known.bp-probe.example", "static:b")
        m.add_ioc("domain", "new.bp-probe.example", "static:c", "probe")
        m.add_ioc("domain", "new.bp-probe.example", "static:d")
        m.add_ioc("domain", "bare.bp-probe.example", "static:e")
        m.add_command(CommandEvent(kind="script_static", command="run me", source="static:x", tags=["t"]))
        m.add_command(CommandEvent(kind="script_static", command="tagged", source="static:x",
                                   tags=["bundle:sub/x.dll"]))
        m.add_artifact(Artifact(kind="other", path=str(self.tmp / "a.txt"), description="probe output"))
        m.add_artifact(Artifact(kind="other", path=str(self.tmp / "b.txt")))
        m.add_error("pe", "bad header", "trace")
        m.add_warning("odd file")
        AnalysisPipeline._merge_member(ctx, mctx, BundleFile(path="sub/x.dll"))
        r = ctx.report
        self.assertEqual([(i.value, i.sources, i.context) for i in r.iocs], [
            ("known.bp-probe.example", ["static:a", "static:b"], "seen in the entry"),
            ("new.bp-probe.example", ["static:c", "static:d"], "bundle file sub/x.dll: probe"),
            ("bare.bp-probe.example", ["static:e"], "bundle file sub/x.dll")])
        self.assertEqual([(c.command, c.tags) for c in r.commands],
                         [("run me", ["t", "bundle:sub/x.dll"]), ("tagged", ["bundle:sub/x.dll"])])
        self.assertEqual(m.commands[0].tags, ["t"], "the member's own command is not changed")
        self.assertEqual([a.description for a in r.artifacts], ["sub/x.dll: probe output", "sub/x.dll"])
        self.assertEqual(m.artifacts[0].description, "probe output")
        self.assertEqual(r.errors, [{"plugin": "pe@sub/x.dll", "message": "bad header", "details": "trace"}])
        self.assertEqual(r.warnings, ["sub/x.dll: odd file"])

    def test_merge_member_findings_prefixes_new_evidence(self) -> None:
        ctx = bare_context(self.tmp, self.cfg, name="Setup.exe")
        ctx.report.add_finding(Finding(id="SIG-x", name="X", severity=2, evidence=["same line", "entry line"],
                                       mitre=["T1"]))
        ctx.shared["bundle_member_findings"] = [
            ("sub/a.dll", Finding(id="SIG-x", name="X", severity=4, evidence=["same line", "dll line", ""],
                                  mitre=["T2"])),
            ("b.txt", Finding(id="SIG-y", name="Y", severity=1, evidence=[""]))]
        AnalysisPipeline._merge_member_findings(ctx)
        found = {f.id: f for f in ctx.report.findings}
        self.assertEqual((found["SIG-x"].evidence, found["SIG-x"].severity, found["SIG-x"].mitre),
                         (["same line", "entry line", "[sub/a.dll] dll line"], 4, ["T1", "T2"]))
        self.assertEqual(found["SIG-y"].evidence, ["found in bundle file b.txt"])
        self.assertNotIn("bundle_member_findings", ctx.shared)
        AnalysisPipeline._merge_member_findings(ctx)                  # nothing held any more
        self.assertEqual(len(ctx.report.findings), 2)

    def test_run_member_plugin_statuses(self) -> None:
        cancel = CancelToken()
        mctx = bare_context(self.tmp, self.cfg, name="x.dll", cancel=cancel)
        mctx.report.meta["bundle_member"] = "sub/x.dll"
        self.assertFalse(mctx.is_admin, "the tests run without administrator rights")
        calls: list[str] = []

        class Ok(StaticAnalyzer):
            name = "hp_ok"

            def run(self, ctx):
                calls.append(self.name)

        class NotForMe(Ok):
            name = "hp_na"

            def applies_to(self, ctx):
                return False

        class Admin(Ok):
            name = "hp_admin"
            requires_admin = True

        class Missing(Ok):
            name = "hp_missing"

            def check_available(self, ctx):
                return False, "tool not found"

        class Unavailable(Ok):
            name = "hp_unavailable"

            def run(self, ctx):
                raise PluginUnavailable("went away")

        class Skipped(Ok):
            name = "hp_skipped"

            def run(self, ctx):
                raise PluginSkipped("")

        class Kaboom(Ok):
            name = "hp_kaboom"

            def run(self, ctx):
                raise ValueError("kaboom")

        class Cancels(Ok):
            name = "hp_cancels"

            def run(self, ctx):
                cancel.cancel()

        run = AnalysisPipeline._run_member_plugin
        expected = {"hp_ok": ("ok", ""), "hp_na": ("skipped", "not applicable to this file"),
                    "hp_admin": ("unavailable", "requires administrator privileges"),
                    "hp_missing": ("unavailable", "tool not found"), "hp_unavailable": ("unavailable", "went away"),
                    "hp_skipped": ("skipped", "skipped")}
        for cls in (Ok, NotForMe, Admin, Missing, Unavailable, Skipped):
            plugin = cls(self.cfg)
            self.assertEqual(run(mctx, plugin, plugin.run), expected[cls.name][0], cls.name)
        self.assertEqual({n: (st.status, st.message) for n, st in mctx.report.plugin_status.items()}, expected)
        self.assertEqual({st.category for st in mctx.report.plugin_status.values()}, {CATEGORY_STATIC})
        self.assertEqual(calls, ["hp_ok"])
        self.assertEqual(mctx.report.errors, [])
        kaboom = Kaboom(self.cfg)
        with self.assertLogs(PIPELINE_LOG, "WARNING") as logs:
            self.assertEqual(run(mctx, kaboom, kaboom.run), "error")
            self.assertEqual(run(mctx, kaboom, kaboom.run, stage="evaluate"), "error")
        self.assertIn("Plugin hp_kaboom failed on bundle file sub/x.dll: kaboom", logs.output[0])
        self.assertEqual(errors_of(mctx), [("hp_kaboom", "run: kaboom"), ("hp_kaboom", "evaluate: kaboom")])
        self.assertIn("ValueError: kaboom", mctx.report.errors[0]["details"])
        st = mctx.report.plugin_status["hp_kaboom"]
        self.assertEqual((st.status, st.message), ("error", "kaboom"))
        cancels = Cancels(self.cfg)
        self.assertEqual(run(mctx, cancels, cancels.run), "cancelled")
        self.assertEqual(mctx.report.plugin_status["hp_cancels"].message, "")


# =============================================================================== member pass settings
class MemberPassSettingsTests(_BundleCase):
    """Settings of the static pass over the other files (limit, plugin list, signatures) and unreadable files."""

    def setUp(self) -> None:
        super().setUp()
        self.case = make_case(self.tmp)

    def test_defaults_of_the_member_pass(self) -> None:
        fresh = Config(user_file=self.tmp / "fresh.yaml")
        self.assertEqual(fresh.get("bundle.max_static_members"), 25)
        self.assertEqual(list(fresh.get("bundle.member_static_plugins")), list(P.DEFAULT_MEMBER_PLUGINS))
        self.assertIs(fresh.get("bundle.member_signatures"), True)

    def test_max_static_members_limits_the_pass(self) -> None:
        cfg = make_config(self.tmp, bundle__max_static_members=1)
        ctx = self.analyze(str(self.case), pipeline=self.pipeline(cfg), rule_types=[])
        sb = ctx.report.static["bundle"]
        self.assertEqual((sb["files"], sb["analysed"], list(sb["members"])), (3, 2, ["version.dll"]))
        self.assertEqual([(f.path, f.analysed) for f in ctx.report.bundle.files],
                         [("Setup.exe", True), ("version.dll", True), ("data/config.dat", False)])
        self.assertEqual(ctx.report.warnings, [
            "bp_probe looked at Setup.exe",
            "1 file(s) of the multi-file sample got no static analysis of their own (setting "
            "bundle.max_static_members = 1)",
            "version.dll: bp_probe looked at version.dll"])
        self.assertEqual(list(read_json(ctx.output_dir / "artifacts" / "bundle_members.json")), ["version.dll"])
        self.assertNotIn(("domain", "config-dat.bp-probe.example"), {(i.type, i.value) for i in ctx.report.iocs})

    def test_member_limit_prefers_launchable_files(self) -> None:
        folder = write_files(self.tmp / "prio", {"Setup.exe": EXE_SOURCE, "notes.txt": "hello",
                                                  "lib/helper.dll": DLL_SOURCE})
        cfg = make_config(self.tmp, bundle__max_static_members=1)
        ctx = self.analyze(str(folder), pipeline=self.pipeline(cfg), rule_types=[])
        b = ctx.report.bundle
        self.assertEqual([f.path for f in b.files], ["notes.txt", "Setup.exe", "lib/helper.dll"])
        self.assertEqual(b.entry, "Setup.exe")
        self.assertEqual(list(ctx.report.static["bundle"]["members"]), ["lib/helper.dll"])   # the DLL beats depth
        self.assertEqual([f.analysed for f in b.files], [False, True, True])

    def test_max_static_members_zero_analyses_the_entry_only(self) -> None:
        cfg = make_config(self.tmp, bundle__max_static_members=0)
        ctx = self.analyze(str(self.case), pipeline=self.pipeline(cfg))
        self.assertEqual(ctx.report.static["bundle"],
                         {"files": 3, "analysed": 1, "plugins": [], "signatures": True, "members": {}})
        self.assertEqual(ctx.report.warnings, [
            "bp_probe looked at Setup.exe",
            "2 file(s) of the multi-file sample got no static analysis of their own (setting "
            "bundle.max_static_members = 0)"])
        self.assertFalse((ctx.output_dir / "artifacts" / "bundle_members.json").exists())
        self.assertFalse((ctx.output_dir / "artifacts" / "members").exists())
        self.assertEqual([bf for _name, bf in rule_files(ctx)], [None])
        self.assertEqual([(f.severity, f.mitre) for f in ctx.report.findings], [(3, ["T1204.002"])])

    def test_member_signatures_off_and_a_plugin_list(self) -> None:
        cfg = make_config(self.tmp, bundle__member_signatures=False, bundle__member_static_plugins="hashes, BP_BOOM")
        cfg.set_plugin_enabled("bp_boom", True)
        with self.assertLogs(PIPELINE_LOG, "WARNING") as logs:
            ctx = self.analyze(str(self.case), pipeline=self.pipeline(cfg), rule_types=[])
        sb = ctx.report.static["bundle"]
        self.assertEqual((sb["plugins"], sb["signatures"], sb["analysed"]), (["hashes", "bp_boom"], False, 3))
        self.assertEqual(list(sb["members"]), ["version.dll", "data/config.dat"])
        for rel, member in sb["members"].items():
            self.assertEqual(member["plugins"], {"hashes": "ok", "bp_boom": "error"}, rel)
            self.assertEqual((member["signatures"], member["findings"], member["errors"]), ({}, [], 1), rel)
        self.assertEqual(errors_of(ctx), [("bp_boom@version.dll", "run: boom in version.dll"),
                                          ("bp_boom@data/config.dat", "run: boom in config.dat")])
        self.assertTrue(all("RuntimeError: boom in" in e["details"] for e in ctx.report.errors), ctx.report.errors)
        self.assertEqual(ctx.report.plugin_status["bp_boom"].status, "ok")       # the entry's own run is fine
        self.assertEqual(ctx.report.warnings, ["bp_probe looked at Setup.exe"])  # bp_probe is not on the list
        self.assertEqual([(f.id, f.severity, f.mitre, len(f.evidence)) for f in ctx.report.findings],
                         [("SIG-bp_marker_sig", 3, ["T1204.002"], 2)])
        self.assertIn("Plugin bp_boom failed on bundle file version.dll: boom in version.dll", "\n".join(logs.output))

    def test_default_member_plugin_list(self) -> None:
        cfg = make_config(self.tmp, bundle__member_static_plugins=list(P.DEFAULT_MEMBER_PLUGINS))
        ctx = self.analyze(str(self.case), pipeline=self.pipeline(cfg), rule_types=[])
        # yara_scan is disabled in these tests and bp_probe is not on the default list
        self.assertEqual(ctx.report.static["bundle"]["plugins"], ["hashes", "fileinfo", "pe", "strings", "script"])
        self.assertEqual(ctx.report.warnings, ["bp_probe looked at Setup.exe"])

    def test_empty_member_plugin_list_runs_every_static_plugin(self) -> None:
        cfg = make_config(self.tmp, bundle__member_static_plugins=[])
        cfg.set_plugin_enabled("bp_boom", True)
        with self.assertLogs(PIPELINE_LOG, "WARNING"):
            ctx = self.analyze(str(self.case), pipeline=self.pipeline(cfg), rule_types=[])
        plugins = ctx.report.static["bundle"]["plugins"]
        self.assertEqual(plugins, [n for n, st in ctx.report.plugin_status.items() if st.category == CATEGORY_STATIC])
        self.assertIn("bp_boom", plugins)
        self.assertIn("bp_probe", plugins)

    def test_unreadable_member_is_noted_and_skipped(self) -> None:
        victim = self.case / "data" / "config.dat"
        bus = EventBus()
        bus.subscribe(lambda event, payload: victim.unlink(missing_ok=True) if event == EV_SAMPLE_STARTED else None)
        ctx = self.analyze(str(self.case), pipeline=self.pipeline(bus=bus), rule_types=[])
        member = ctx.report.bundle.file("data/config.dat")
        self.assertFalse(victim.exists())
        self.assertFalse(member.analysed)
        self.assertEqual(member.note, "could not be read (No such file or directory)")
        sb = ctx.report.static["bundle"]
        self.assertEqual((sb["analysed"], list(sb["members"])), (2, ["version.dll"]))
        self.assertEqual(ctx.report.warnings, [
            "bp_probe looked at Setup.exe", "version.dll: bp_probe looked at version.dll",
            "Bundle file data/config.dat could not be read for static analysis (No such file or directory)"])
        self.assertEqual(read_json(ctx.output_dir / "report.json")["bundle"]["files"][2]["note"], member.note)


# =========================================================================================== reprocess
class ReprocessTests(_BundleCase):
    """``adapt-cli rules`` / ``report``: a saved report is re-processed after the sample files are gone."""

    def setUp(self) -> None:
        super().setUp()
        case = make_case(self.tmp)
        self.first = self.analyze(str(case))
        self.report_dir = self.first.output_dir
        self.bundle = self.first.report.bundle
        self.rules = self.rule_tuples(self.first.report.rules)
        shutil.rmtree(case)                    # the files cannot be analysed again

    @staticmethod
    def rule_tuples(rules) -> list[tuple]:
        return [(r.name, r.rule_type, r.content, dict(r.extra or {}), list(r.based_on or [])) for r in rules]

    def test_rules_are_regenerated_and_the_member_rules_kept(self) -> None:
        ctx = self.pipeline().reprocess(str(self.report_dir))
        r = ctx.report
        self.assertEqual(ctx.output_dir, self.report_dir)
        self.assertEqual(r.bundle, self.bundle)
        self.assertEqual([x.name for x in r.rules], [t[0] for t in self.rules])
        self.assertEqual(self.rule_tuples(r.rules)[1:], self.rules[1:])           # kept exactly as they were
        self.assertEqual([(x.extra or {}).get("bundle_file") for x in r.rules], [None, "version.dll",
                                                                                 "data/config.dat"])
        self.assertIn("reprocessed", r.meta)
        self.assertEqual(r.errors, [])
        text = (self.report_dir / "rules" / "case1.yar").read_text(encoding="utf-8")
        self.assertIn("// Multi-file sample: case1 (3 file(s), entry Setup.exe)", text)
        for name, *_rest in self.rules:
            self.assertIn(f"rule {name}", text)
        saved = AnalysisReport.load(self.report_dir / "report.json")
        self.assertEqual(saved.bundle, self.bundle)
        self.assertIn("reprocessed", saved.meta)
        self.assertEqual([(x.extra or {}).get("bundle_file") for x in saved.rules], [None, "version.dll",
                                                                                     "data/config.dat"])

    def test_nothing_selected_changes_nothing(self) -> None:
        before = (self.report_dir / "report.json").read_bytes()
        ctx = self.pipeline().reprocess(str(self.report_dir / "report.json"), rules=False, reports=False)
        self.assertEqual(self.rule_tuples(ctx.report.rules), self.rules)
        self.assertEqual(ctx.report.bundle, self.bundle)
        self.assertNotIn("reprocessed", ctx.report.meta)
        self.assertEqual((self.report_dir / "report.json").read_bytes(), before)

    def test_signatures_again_into_a_new_output_folder(self) -> None:
        re2 = self.tmp / "re2"
        ctx = self.pipeline().reprocess(str(self.report_dir), signatures=True, output_dir=str(re2))
        r = ctx.report
        self.assertEqual(ctx.output_dir, re2)
        self.assertEqual(len(r.findings), 1)                     # the entry's finding merges into the saved one
        self.assertEqual(r.findings[0].evidence, self.first.report.findings[0].evidence)
        self.assertEqual((r.findings[0].severity, r.findings[0].mitre), (4, ["T1204.002", "T1574.002"]))
        self.assertEqual(rule_files(ctx), rule_files(self.first))
        self.assertEqual(AnalysisReport.load(re2 / "report.json").bundle, self.bundle)
        self.assertTrue((re2 / "rules" / "case1.yar").is_file())


# ======================================================================================== single files
class SingleFileTests(_BundleCase):
    """A single file is no multi-file sample: ``report.bundle is None`` and no ``static.bundle``."""

    def setUp(self) -> None:
        super().setUp()
        self.tool = write_files(self.tmp / "in", {"tool.exe": EXE_SOURCE}) / "tool.exe"
        self.sha = sha256_of(self.tool)

    def test_single_file_has_no_bundle(self) -> None:
        ctx = self.analyze(str(self.tool))
        r = ctx.report
        self.assertIsNone(r.bundle)
        self.assertNotIn("bundle", r.static)
        self.assertNotIn("bundle", r.meta)
        self.assertEqual(r.sample.path, str(self.tool.resolve()))
        self.assertEqual(r.meta["input"], str(self.tool.resolve()))
        self.assertEqual(ctx.output_dir, self.out / f"tool.exe_{self.sha[:8]}")
        self.assertEqual(rule_files(ctx), [(f"ADAPT_tool_{self.sha[:8]}", None)])
        lines = (ctx.output_dir / "rules" / "tool.yar").read_text(encoding="utf-8").splitlines()
        self.assertEqual(lines[1], f"// Sample: tool.exe  SHA256: {self.sha}")
        self.assertNotIn("Multi-file sample", "\n".join(lines))
        self.assertIsNone(read_json(ctx.output_dir / "report.json").get("bundle"))
        self.assertNotIn("bundle", read_json(ctx.output_dir / "summary.json"))
        self.assertFalse((ctx.output_dir / "artifacts" / "bundle_members.json").exists())
        self.assertNotIn("bundle_members", ctx.shared)
        self.assertEqual(r.warnings, ["bp_probe looked at tool.exe"])
        self.assertEqual([f.evidence for f in r.findings],
                         [["marker evidence shared by every file", "marker seen in tool.exe"]])
        self.assertIsNone(AnalysisReport.load(ctx.output_dir / "report.json").bundle)

    def test_folder_with_one_file_is_a_bundle_of_one(self) -> None:
        solo = write_files(self.tmp / "solo", {"tool.exe": EXE_SOURCE})
        ctx = self.analyze(str(solo), rule_types=[])
        b = ctx.report.bundle
        self.assertEqual((b.source, b.name, b.file_count, b.entry, b.entry_reason),
                         ("folder", "solo", 1, "tool.exe", "only file that can be launched"))
        self.assertTrue(b.files[0].analysed)
        self.assertNotIn("bundle", ctx.report.static)                # no other file: no member pass
        self.assertEqual(ctx.output_dir, self.out / f"solo_{b.sha256[:8]}")

    def test_single_file_is_staged_alone(self) -> None:
        seen = self.capture_execute()
        ctx = self.analyze_dynamic(str(self.tool))
        run_dir = self.staging / ctx.report.meta["analysis_id"]
        self.assertEqual(seen["staging_dir"], run_dir)
        self.assertEqual(seen["tree"], ["tool.exe"])
        self.assertEqual(Path(seen["staged"]), run_dir / "tool.exe")
        self.assertEqual((seen["execution"]["entry"], seen["execution"]["notes"]), ("", []))
        self.assertEqual(seen["plan"].method, "direct")
        self.assertFalse(run_dir.exists())
        self.assertEqual(self.staging_leftovers(), [])

    def test_extension_less_single_file_is_staged_with_a_launchable_name(self) -> None:
        payload = write_files(self.tmp / "in", {"payload": EXE_SOURCE}) / "payload"      # hash-named samples
        seen = self.capture_execute()
        ctx = self.analyze_dynamic(str(payload))
        run_dir = self.staging / ctx.report.meta["analysis_id"]
        self.assertIsNone(ctx.report.bundle)
        self.assertEqual(Path(seen["staged"]), run_dir / "payload.exe")
        self.assertEqual(seen["tree"], ["payload.exe"])
        self.assertEqual([Path(a) for a in seen["plan"].argv], [run_dir / "payload.exe"])
        self.assertEqual(seen["execution"]["notes"],
                         ["staged as payload.exe so that Windows can launch it (original name payload)"])
        self.assertEqual(self.staging_leftovers(), [])

    def test_pe_under_another_extension_keeps_its_name(self) -> None:
        payload = write_files(self.tmp / "in", {"payload.bin": EXE_SOURCE}) / "payload.bin"
        seen = self.capture_execute()
        ctx = self.analyze_dynamic(str(payload))
        run_dir = self.staging / ctx.report.meta["analysis_id"]
        # CreateProcess starts a PE whatever its extension: only a name without one gets ".exe"
        self.assertEqual(Path(seen["staged"]), run_dir / "payload.bin")
        self.assertEqual((seen["plan"].method, seen["execution"]["notes"]), ("direct", []))
        self.assertEqual(self.staging_leftovers(), [])


# ============================================================================== a failing dynamic phase
STOPPED = "stopped: the dynamic phase failed"


class DynamicFailureTests(_BundleCase):
    """An unexpected error in the dynamic phase is recorded; the static results, rules and reports are kept."""

    def setUp(self) -> None:
        super().setUp()
        self.case = make_case(self.tmp)

    def run_failing(self, before_raise=None, bus: Optional[EventBus] = None) -> AnalysisContext:
        """Static + dynamic analysis of the standard folder; the mocked launch runs ``before_raise`` and raises."""
        def explode(_pipeline, ctx, plan, staged):
            if before_raise is not None:
                before_raise(ctx)
            raise RuntimeError("monitor exploded")

        self.execute.side_effect = explode
        with self.assertLogs(PIPELINE_LOG, "ERROR") as logs:
            ctx = self.analyze(str(self.case), self.pipeline(bus=bus) if bus is not None else None, dynamic=True,
                               vm_mode="never", allow_physical_host=True, timeout=1, settle_seconds=0,
                               baseline_seconds=0)
        self.assertTrue(any("Dynamic analysis failed for case1" in line for line in logs.output), logs.output)
        self.assertFalse(any("Analysis pipeline failed" in line for line in logs.output), logs.output)
        self.execute.assert_called_once()
        return ctx

    def test_static_results_rules_and_reports_are_kept(self) -> None:
        ctx = self.run_failing()
        r = ctx.report
        reason = "the dynamic phase failed before the sample was started (monitor exploded)"
        self.assertEqual(errors_of(ctx), [("dynamic", "dynamic analysis failed: monitor exploded")])
        self.assertIn("RuntimeError: monitor exploded", r.errors[0]["details"])
        self.assertEqual(r.dynamic, {"execution": {"skipped": True, "reason": reason}})
        self.assertEqual(r.warnings, PROBE_WARNINGS + [f"Dynamic analysis skipped: {reason}"])
        self.assertEqual(r.bundle.file_count, 3)
        self.assertIn("SIG-bp_marker_sig", [f.id for f in r.findings])
        self.assertTrue(rule_files(ctx))
        self.assertTrue((ctx.output_dir / "rules" / "case1.yar").is_file())
        saved = read_json(ctx.output_dir / "report.json")
        self.assertEqual([(e["plugin"], e["message"]) for e in saved["errors"]], errors_of(ctx))
        self.assertEqual(saved["dynamic"]["execution"], {"skipped": True, "reason": reason})
        self.assertEqual(read_json(ctx.output_dir / "summary.json")["errors"], 1)
        self.assertEqual(self.staging_leftovers(), [])

    def test_a_failure_after_the_launch_keeps_the_run_details(self) -> None:
        def started(ctx):
            ctx.execution.launch_time = 1_700_000_000.0
            ctx.execution.root_pid = 4242

        ctx = self.run_failing(started)
        execution = ctx.report.dynamic["execution"]
        self.assertNotIn("skipped", execution)
        self.assertEqual((execution["method"], execution["root_pid"], execution["exit_reason"], execution["error"]),
                         ("direct", 4242, "error", "monitor exploded"))
        self.assertEqual(execution["launch_time"], 1_700_000_000.0)
        self.assertEqual(execution["entry"], "Setup.exe")
        self.assertEqual(ctx.report.warnings, PROBE_WARNINGS)      # no "skipped" claim: the sample was started
        self.assertEqual(errors_of(ctx), [("dynamic", "dynamic analysis failed: monitor exploded")])
        self.assertEqual(read_json(ctx.output_dir / "summary.json")["execution"],
                         {"method": "direct", "method_reason": DIRECT_REASON, "skipped": False})

    def test_an_earlier_launch_error_is_kept(self) -> None:
        def failed_launch(ctx):
            ctx.execution.launch_time = 1_700_000_000.0
            ctx.execution.error, ctx.execution.exit_reason = "access denied", "launch_failed"

        execution = self.run_failing(failed_launch).report.dynamic["execution"]
        self.assertEqual((execution["error"], execution["exit_reason"]), ("access denied", "launch_failed"))

    def test_monitors_left_running_are_marked_failed(self) -> None:
        events: list[dict] = []
        bus = EventBus()
        bus.subscribe(lambda event, payload: events.append(dict(payload)) if event == EV_PLUGIN_STATUS else None)
        states = {"bp_running": (CATEGORY_DYNAMIC, "running"), "bp_pending": (CATEGORY_DYNAMIC, "pending"),
                  "bp_done": (CATEGORY_DYNAMIC, "ok"), "bp_failed": (CATEGORY_DYNAMIC, "error"),
                  "bp_static": (CATEGORY_STATIC, "running")}

        def monitors(ctx):
            for name, (category, status) in states.items():
                ctx.report.plugin_status[name] = PluginStatus(name=name, category=category, status=status)

        st = self.run_failing(monitors, bus=bus).report.plugin_status
        self.assertEqual({name: (st[name].status, st[name].message) for name in states},
                         {"bp_running": ("error", STOPPED), "bp_pending": ("error", STOPPED), "bp_done": ("ok", ""),
                          "bp_failed": ("error", ""), "bp_static": ("running", "")})
        self.assertEqual(sorted((e["plugin"], e["category"], e["status"]) for e in events if e["message"] == STOPPED),
                         [("bp_pending", CATEGORY_DYNAMIC, "error"), ("bp_running", CATEGORY_DYNAMIC, "error")])


if __name__ == "__main__":
    unittest.main()
