r"""``sig_dll_sideloading`` - DLL side-loading in multi-file samples (adapt/plugins/signatures/builtin_signatures.py).

Covered:

* the classic kit - a signed program next to a DLL named like a Windows DLL that it imports (``version.dll``):
  severity, MITRE T1574.002, category, evidence naming both files, the +1 steps for the importing program, a proxy
  DLL (forwarded exports) and a hidden file, the cap at 8; an LNK entry that starts a signed program in a
  sub-folder (the brief of a program that is not the entry);
* the weaker variants - a Windows DLL name nobody imports, an unsigned importing program (no "signed program"
  note), an unsigned DLL imported by a signed program (severity 4), an executable in the same sub-folder, .drv
  names, file name case, several DLLs in one finding, long paths;
* negatives - a DLL name that is no Windows DLL, a single-file sample (no bundle) and one-file bundles, a DLL in a
  sub-folder without an executable (and an executable only in a sub-folder), an unsigned host / a signed DLL /
  no own analysis for the unsigned-DLL case, KnownDLLs and runtime libraries, a ".dll" that is no PE file, other
  extensions, no executable at all;
* the ``check_system32`` option - off in every test, so this computer's System32 is never looked at (a lookup fails
  the test), turned on with a mocked lookup, its yes/no values - and ``_in_system32`` itself against a temporary
  ``SystemRoot``;
* the data the pipeline really produces: member briefs made by ``adapt.core.bundle.pe_brief`` from results shaped
  like the pe plugin's, ``pipeline._member_summary``, member contexts (no bundle, no finding), a report.json round
  trip, ``pipeline._evaluate_signature``;
* damaged ``static.bundle`` / ``static.pe`` values (wrong types, missing keys) do not raise.

Nothing is executed; every report is built in memory (temp dirs only for the config and ``_in_system32``).

Run:  .\.venv\Scripts\python.exe -m unittest tests.signatures.test_sideloading -v
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sys
import unittest
from pathlib import Path, PurePosixPath
from typing import Any, Optional
from unittest import mock

if str(Path(__file__).resolve().parents[2]) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from adapt.core import pipeline  # noqa: E402
from adapt.core.bundle import pe_brief  # noqa: E402
from adapt.core.models import AnalysisReport, BundleFile, Finding, Sample, SampleBundle  # noqa: E402
from adapt.core.plugin import PluginOption  # noqa: E402
from adapt.plugins.signatures import builtin_signatures as B  # noqa: E402
from tests.signatures._helpers import (BUILTIN_CLASSES, SignatureTestCase, evaluate, make_config,  # noqa: E402
                                       make_ctx, make_report, make_tmp)

SIG = B.DllSideLoading
OPTION = "plugins.sig_dll_sideloading.check_system32"
WHY_NAME = "named like a Windows DLL that programs load from their own folder first"
WHY_SYSTEM = "named like a Windows system DLL"
SIGNER = "Contoso Software Ltd"
SYSTEM32_VERSION = r"C:\Windows\System32\version"
VERSION_EXPORTS = ("GetFileVersionInfoA", "GetFileVersionInfoByHandle", "GetFileVersionInfoExA",
                   "GetFileVersionInfoExW", "GetFileVersionInfoSizeA", "GetFileVersionInfoSizeExA",
                   "GetFileVersionInfoSizeExW", "GetFileVersionInfoSizeW", "GetFileVersionInfoW", "VerFindFileA",
                   "VerFindFileW", "VerInstallFileA", "VerInstallFileW", "VerLanguageNameA", "VerLanguageNameW",
                   "VerQueryValueA")
#: the 16 exports a proxy version.dll forwards to the real one
PROXY_FORWARDS = tuple(f"{SYSTEM32_VERSION}.{name}" for name in VERSION_EXPORTS)
FILE_TYPES = {"pe_exe": "PE32 executable (GUI) Intel 80386, for MS Windows",
              "pe_dll": "PE32 executable (DLL) (GUI) Intel 80386, for MS Windows",
              "lnk": "MS Windows shortcut", "script_bat": "DOS batch file", "unknown": "data"}


# --------------------------------------------------------------------------
# builders: the shapes the pe plugin, adapt.core.bundle and the pipeline produce
# --------------------------------------------------------------------------

def pe_static(*, is_dll: bool = False, imports=(), exports: int = 0, forwards=(), signed: bool = False,
              signers=(), dll_name: str = "") -> dict:
    """A ``report.static`` holding a ``pe`` section shaped like the pe plugin's (adapt/plugins/static/pe.py):
    imports keyed by the lower-case DLL name, exports as dicts (``forwarder`` on forwarded ones), signature."""
    table: list[dict[str, Any]] = [{"name": f"Export{i}", "ordinal": i + 1, "address": f"0x{0x1000 + 16 * i:x}"}
                                   for i in range(exports)]
    table += [{"name": target.rsplit(".", 1)[-1], "ordinal": exports + i + 1, "address": "0x0", "forwarder": target}
              for i, target in enumerate(forwards)]
    return {"pe": {"is_dll": is_dll, "dll_name": dll_name,
                   "imports": {dll.lower(): ["FirstFunction", "SecondFunction"] for dll in imports},
                   "import_count": 2 * len(imports), "exports": table,
                   "signature": {"present": signed, "size": 9000 if signed else 0,
                                 "common_names": list(signers)}}}


def host_static(*imports: str, signed: bool = True) -> dict:
    """A program importing kernel32.dll, user32.dll and ``imports``; signed by SIGNER unless ``signed`` is False."""
    return pe_static(imports=("kernel32.dll", "user32.dll") + imports, signed=signed,
                     signers=[SIGNER] if signed else [])


def dll_static(*, forwards=(), signed: bool = False, exports: int = 3) -> dict:
    """A DLL importing kernel32.dll with ``exports`` own exports plus ``forwards`` forwarded ones."""
    return pe_static(is_dll=True, imports=("kernel32.dll",), exports=exports, forwards=forwards, signed=signed,
                     signers=[SIGNER] if signed else [])


def proxy_static() -> dict:
    """A proxy version.dll: one export of its own, 16 forwarded to the real System32 copy, unsigned."""
    return dll_static(forwards=PROXY_FORWARDS, exports=1)


def member(static: dict, category: str = "pe_dll") -> dict:
    """``static.bundle.members[rel]`` as the pipeline stores it (``pipeline._member_summary``)."""
    entry: dict[str, Any] = {"file_type": FILE_TYPES.get(category, "data"), "category": category, "sha256": "",
                             "findings": [], "iocs": 0, "commands": 0, "errors": 0,
                             "plugins": {"pe": "ok", "strings": "ok"}, "signatures": {"sig_dll_sideloading": "ok"}}
    brief = pe_brief(static)
    if brief:
        entry["pe"] = brief
    return entry


def bfile(path: str, category: str = "pe_dll", *, entry: bool = False, hidden: bool = False) -> BundleFile:
    return BundleFile(path=path, size=4096, sha256=hashlib.sha256(path.encode("utf-8")).hexdigest(),
                      file_type=FILE_TYPES.get(category, "data"), category=category,
                      extension=PurePosixPath(path).suffix.lower(), is_entry=entry, hidden=hidden,
                      analysed=not entry)


def kit(files, *, entry_static: Optional[dict] = None, members: Optional[dict] = None) -> AnalysisReport:
    """The report of a multi-file sample: ``files`` (the entry is the one marked ``is_entry``), the entry's own
    static results (``entry_static``, e.g. ``{"pe": ...}``) and the member pass (``members``; None = none ran)."""
    files = list(files)
    entry = next((f.path for f in files if f.is_entry), "")
    rep = make_report(PurePosixPath(entry).name or "kit.exe")
    rep.bundle = SampleBundle(name="kit", root=r"C:\samples\kit", entry=entry, entry_reason="program next to its DLLs",
                              files=files, file_count=len(files), total_size=sum(f.size for f in files))
    rep.static.update(entry_static or {})
    if members is not None:
        rep.static["bundle"] = {"files": len(files), "analysed": len(members), "plugins": [], "signatures": True,
                                "members": members}
    return rep


def classic_kit(dll: str = "version.dll", *, host_signed: bool = True, imported: bool = True, proxy: bool = True,
                hidden: bool = True) -> AnalysisReport:
    """app.exe (entry) + ``dll`` + payload.dat: the side-loading kit, each ingredient switchable."""
    files = [bfile("app.exe", "pe_exe", entry=True), bfile(dll, hidden=hidden), bfile("payload.dat", "unknown")]
    host = host_static(*([dll] if imported else []), signed=host_signed)
    members = {dll: member(proxy_static() if proxy else dll_static()), "payload.dat": member({}, "unknown")}
    return kit(files, entry_static=host, members=members)


def classic_evidence(dll: str = "version.dll", *, host: str = "app.exe") -> list[str]:
    """The evidence of the full kit: the DLL's path, the importing program's path + the DLL's lower-case file name."""
    base = dll.rpartition("/")[2].lower()
    return [f"{dll}: {WHY_NAME}", f"{host} imports {base} (signed program)",
            f"{dll} forwards 16 export(s) to {SYSTEM32_VERSION} (proxy DLL)", f"{dll} is a hidden file"]


# --------------------------------------------------------------------------
# base case
# --------------------------------------------------------------------------

class SideLoadingCase(SignatureTestCase):
    """``check_system32`` off; any System32 lookup fails the test unless the test configures ``self.system32``."""

    def setUp(self) -> None:
        super().setUp()
        self.cfg.set(OPTION, False)
        patcher = mock.patch.object(B, "_in_system32",
                                    side_effect=AssertionError("the System32 folder of this computer was consulted"))
        self.system32 = patcher.start()
        self.addCleanup(patcher.stop)

    def run_sig(self, report: AnalysisReport) -> Optional[Finding]:
        findings = evaluate(self.ctx(report), [SIG])
        self.assertLessEqual(len(findings), 1, findings)
        for f in findings:
            self.assertIsInstance(f, Finding)
            self.assertEqual((f.id, f.source, f.name, f.category),
                             ("SIG-dll_sideloading", "sig_dll_sideloading", "Possible DLL side-loading",
                              "defense_evasion"))
            self.assertEqual(f.mitre, ["T1574.002"])
            self.assertEqual(f.description, SIG.description)
            self.assertTrue(f.evidence)
            self.assertEvidenceSafe(f)
        return findings[0] if findings else None

    def expect(self, report: AnalysisReport, severity: Optional[int],
               evidence: Optional[list[str]] = None) -> Optional[Finding]:
        f = self.run_sig(report)
        if severity is None:
            self.assertIsNone(f, f and f.evidence)
            return None
        self.assertIsNotNone(f, "sig_dll_sideloading did not fire")
        self.assertEqual(f.severity, severity, f.evidence)
        if evidence is not None:
            self.assertEqual(f.evidence, evidence)
        return f


# --------------------------------------------------------------------------
# declaration
# --------------------------------------------------------------------------

class DeclarationTests(unittest.TestCase):
    def test_registered_builtin_signature(self):
        self.assertIn(SIG, BUILTIN_CLASSES)
        self.assertEqual((SIG.name, SIG.title, SIG.severity, SIG.mitre, SIG.signature_category),
                         ("sig_dll_sideloading", "Possible DLL side-loading", 6, ["T1574.002"], "defense_evasion"))
        self.assertTrue(SIG.enabled_by_default)

    def test_check_system32_option(self):
        self.assertEqual(len(SIG.options), 1)
        option = SIG.options[0]
        self.assertIsInstance(option, PluginOption)
        self.assertEqual((option.key, option.type, option.default), ("check_system32", "bool", True))
        tmp = make_tmp()
        self.addCleanup(shutil.rmtree, tmp, True)
        cfg = make_config(tmp)
        self.assertIs(SIG(cfg).opt("check_system32"), True)      # declared default, nothing configured
        cfg.set(OPTION, False)
        self.assertIs(SIG(cfg).opt("check_system32"), False)

    def test_name_tables_are_lower_case_and_disjoint(self):
        # the signature lower-cases the file name before looking it up
        for table in (B.SIDELOAD_DLLS, B.KNOWN_DLLS):
            self.assertEqual({n for n in table if n != n.lower()}, set())
            self.assertTrue(all(n.endswith(B._SIDELOAD_EXTS) for n in table))
        self.assertEqual(B.SIDELOAD_DLLS & B.KNOWN_DLLS, set())
        self.assertEqual({n for n in B.SIDELOAD_DLLS if B._SIDELOAD_EXCLUDE_RE.match(n)}, set())


# --------------------------------------------------------------------------
# a DLL named like a Windows DLL
# --------------------------------------------------------------------------

class WindowsDllNameTests(SideLoadingCase):
    def test_signed_program_next_to_a_hidden_proxy_version_dll(self):
        f = self.expect(classic_kit(), 8, classic_evidence())
        # both files are named: the planted DLL and the (signed) program that loads it
        self.assertTrue(any(line.startswith("app.exe imports version.dll") for line in f.evidence))
        self.assertTrue(f.evidence[0].startswith("version.dll: "))
        self.system32.assert_not_called()

    def test_each_ingredient_raises_the_severity_by_one_up_to_8(self):
        name = [f"version.dll: {WHY_NAME}"]
        imports = ["app.exe imports version.dll (signed program)"]
        proxy = [f"version.dll forwards 16 export(s) to {SYSTEM32_VERSION} (proxy DLL)"]
        hidden = ["version.dll is a hidden file"]
        cases = [
            (dict(imported=False, proxy=False, hidden=False), 6, name),
            (dict(imported=True, proxy=False, hidden=False), 7, name + imports),
            (dict(imported=False, proxy=True, hidden=False), 7, name + proxy),
            (dict(imported=False, proxy=False, hidden=True), 7, name + hidden),
            (dict(imported=True, proxy=True, hidden=False), 8, name + imports + proxy),
            (dict(imported=True, proxy=False, hidden=True), 8, name + imports + hidden),
            (dict(imported=False, proxy=True, hidden=True), 8, name + proxy + hidden),
            (dict(imported=True, proxy=True, hidden=True), 8, name + imports + proxy + hidden),   # 9, capped
        ]
        for kwargs, severity, evidence in cases:
            with self.subTest(**kwargs):
                self.expect(classic_kit(**kwargs), severity, evidence)

    def test_unsigned_program_importing_the_dll(self):
        f = self.expect(classic_kit(host_signed=False, proxy=False, hidden=False), 7,
                        [f"version.dll: {WHY_NAME}", "app.exe imports version.dll"])
        self.assertFalse(any("signed" in line for line in f.evidence))

    def test_other_commonly_side_loaded_names(self):
        for dll in ("winmm.dll", "dbghelp.dll", "dnsapi.dll", "uxtheme.dll", "winhttp.dll", "amsi.dll",
                    "winspool.drv"):
            with self.subTest(dll=dll):
                self.assertIn(dll, B.SIDELOAD_DLLS)
                self.expect(classic_kit(dll, imported=False, proxy=False, hidden=False), 6, [f"{dll}: {WHY_NAME}"])

    def test_a_signed_dll_with_a_windows_name_is_still_reported(self):
        # the name alone is the indicator (see the description); the DLL's own signature is not looked at
        files = [bfile("app.exe", "pe_exe", entry=True), bfile("dbghelp.dll")]
        rep = kit(files, entry_static=host_static(), members={"dbghelp.dll": member(dll_static(signed=True))})
        self.expect(rep, 6, [f"dbghelp.dll: {WHY_NAME}"])

    def test_lnk_entry_starting_a_signed_program_in_a_sub_folder(self):
        files = [bfile("Invoice.lnk", "lnk", entry=True), bfile("_/app.exe", "pe_exe"),
                 bfile("_/version.dll", hidden=True)]
        rep = kit(files, entry_static={"lnk": {"target": r"_\app.exe"}},
                  members={"_/app.exe": member(host_static("version.dll"), "pe_exe"),
                           "_/version.dll": member(proxy_static())})
        self.expect(rep, 8, classic_evidence("_/version.dll", host="_/app.exe"))

    def test_executable_in_the_same_sub_folder(self):
        files = [bfile("setup.exe", "pe_exe", entry=True), bfile("sub/tool.exe", "pe_exe"),
                 bfile("sub/version.dll")]
        rep = kit(files, entry_static=host_static("version.dll"),        # the entry's folder has no version.dll
                  members={"sub/tool.exe": member(host_static(signed=False), "pe_exe"),
                           "sub/version.dll": member(dll_static())})
        self.expect(rep, 6, [f"sub/version.dll: {WHY_NAME}"])

    def test_importing_program_in_the_same_sub_folder(self):
        files = [bfile("setup.exe", "pe_exe", entry=True), bfile("sub/tool.exe", "pe_exe"),
                 bfile("sub/winmm.dll")]
        rep = kit(files, entry_static=host_static(),
                  members={"sub/tool.exe": member(host_static("winmm.dll", signed=False), "pe_exe"),
                           "sub/winmm.dll": member(dll_static())})
        self.expect(rep, 7, [f"sub/winmm.dll: {WHY_NAME}", "sub/tool.exe imports winmm.dll"])

    def test_names_are_compared_without_case(self):
        files = [bfile("App.EXE", "pe_exe", entry=True), bfile("VERSION.DLL", hidden=True)]
        rep = kit(files, entry_static=host_static("Version.dll"), members={"VERSION.DLL": member(proxy_static())})
        self.expect(rep, 8, classic_evidence("VERSION.DLL", host="App.EXE"))

    def test_an_executable_named_like_a_dll_is_checked_too(self):
        files = [bfile("app.exe", "pe_exe", entry=True), bfile("version.dll", "pe_exe")]
        self.expect(kit(files, entry_static=host_static()), 6, [f"version.dll: {WHY_NAME}"])

    def test_several_dlls_give_one_finding_with_the_highest_severity(self):
        files = [bfile("app.exe", "pe_exe", entry=True), bfile("vendor.dll"), bfile("winmm.dll")]
        rep = kit(files, entry_static=host_static("vendor.dll"),
                  members={"vendor.dll": member(dll_static()), "winmm.dll": member(dll_static())})
        # strongest candidate first (winmm.dll 6, vendor.dll 4), not file order
        self.expect(rep, 6, [f"winmm.dll: {WHY_NAME}",
                             "vendor.dll: unsigned DLL imported by the signed program app.exe"])

    def test_long_paths_are_shortened_in_the_evidence(self):
        folder = "x" * 180
        dll = f"{folder}/version.dll"
        files = [bfile("start.exe", "pe_exe", entry=True), bfile(f"{folder}/run.exe", "pe_exe"),
                 bfile(dll, hidden=True)]
        full = [f"{dll}: {WHY_NAME}", f"{dll} is a hidden file"]          # 265 and 209 characters
        f = self.expect(kit(files, entry_static=host_static()), 7, [line[:197] + "..." for line in full])
        self.assertEqual([len(line) for line in f.evidence], [200, 200])


# --------------------------------------------------------------------------
# an unsigned DLL imported by a signed program
# --------------------------------------------------------------------------

class UnsignedDllTests(SideLoadingCase):
    def files(self, *extra: BundleFile, hidden: bool = False) -> list[BundleFile]:
        return [bfile("app.exe", "pe_exe", entry=True), bfile("vendor.dll", hidden=hidden), *extra]

    def test_unsigned_dll_imported_by_the_signed_program(self):
        rep = kit(self.files(), entry_static=host_static("vendor.dll"), members={"vendor.dll": member(dll_static())})
        self.expect(rep, 4, ["vendor.dll: unsigned DLL imported by the signed program app.exe"])

    def test_proxy_and_hidden_raise_it_without_an_importer_line(self):
        forwards = (r"C:\Program Files\Vendor\vendor_orig.Run", r"C:\Program Files\Vendor\vendor_orig.Stop")
        rep = kit(self.files(hidden=True), entry_static=host_static("vendor.dll"),
                  members={"vendor.dll": member(dll_static(forwards=forwards))})
        self.expect(rep, 6, ["vendor.dll: unsigned DLL imported by the signed program app.exe",
                             r"vendor.dll forwards 2 export(s) to C:\Program Files\Vendor\vendor_orig (proxy DLL)",
                             "vendor.dll is a hidden file"])

    def test_the_signed_importer_is_named(self):
        rep = kit(self.files(bfile("tool.exe", "pe_exe")), entry_static=host_static("vendor.dll", signed=False),
                  members={"tool.exe": member(host_static("vendor.dll"), "pe_exe"),
                           "vendor.dll": member(dll_static())})
        self.expect(rep, 4, ["vendor.dll: unsigned DLL imported by the signed program tool.exe"])

    def test_ocx_controls_count_as_dlls(self):
        files = [bfile("app.exe", "pe_exe", entry=True), bfile("grid.ocx")]
        rep = kit(files, entry_static=host_static("grid.ocx"), members={"grid.ocx": member(dll_static())})
        self.expect(rep, 4, ["grid.ocx: unsigned DLL imported by the signed program app.exe"])

    def test_negatives(self):
        cases = {
            "unsigned program": kit(self.files(), entry_static=host_static("vendor.dll", signed=False),
                                    members={"vendor.dll": member(dll_static())}),
            "signed DLL": kit(self.files(), entry_static=host_static("vendor.dll"),
                              members={"vendor.dll": member(dll_static(signed=True))}),
            "not imported": kit(self.files(), entry_static=host_static(),
                                members={"vendor.dll": member(dll_static())}),
            "no member pass": kit(self.files(), entry_static=host_static("vendor.dll")),
            "no PE brief of the DLL": kit(self.files(), entry_static=host_static("vendor.dll"),
                                          members={"vendor.dll": member({})}),
            "importer in another folder": kit(self.files(bfile("bin/tool.exe", "pe_exe")),
                                              entry_static=host_static(signed=False),
                                              members={"bin/tool.exe": member(host_static("vendor.dll"), "pe_exe"),
                                                       "vendor.dll": member(dll_static())}),
        }
        for name, rep in cases.items():
            with self.subTest(name):
                self.expect(rep, None)


# --------------------------------------------------------------------------
# negatives
# --------------------------------------------------------------------------

class NotSideLoadingTests(SideLoadingCase):
    def test_dll_names_that_are_no_windows_dlls(self):
        files = [bfile("app.exe", "pe_exe", entry=True), bfile("vendor.dll", hidden=True), bfile("helper.dll")]
        rep = kit(files, entry_static=host_static(),
                  members={"vendor.dll": member(dll_static(forwards=("vendor_orig.Run",))),
                           "helper.dll": member(dll_static())})
        self.expect(rep, None)

    def test_single_file_samples_have_no_bundle(self):
        dll = make_report("version.dll")
        dll.static.update(proxy_static())
        exe = make_report("app.exe")
        exe.static.update(host_static("version.dll"))
        for rep in (dll, exe):
            with self.subTest(rep.sample.name):
                self.assertIsNone(rep.bundle)
                self.expect(rep, None)

    def test_bundles_with_a_single_file(self):
        for only in (bfile("app.exe", "pe_exe", entry=True), bfile("version.dll", entry=True, hidden=True)):
            with self.subTest(only.path):
                self.expect(kit([only], entry_static=host_static("version.dll")), None)

    def test_dll_in_a_sub_folder_without_an_executable(self):
        for rel in ("sub/version.dll", "lib/x86/winmm.dll"):
            with self.subTest(rel):
                files = [bfile("app.exe", "pe_exe", entry=True), bfile(rel, hidden=True)]
                rep = kit(files, entry_static=host_static(PurePosixPath(rel).name),
                          members={rel: member(proxy_static())})
                self.expect(rep, None)

    def test_executable_only_in_a_sub_folder(self):
        files = [bfile("bin/app.exe", "pe_exe", entry=True), bfile("version.dll", hidden=True)]
        rep = kit(files, entry_static=host_static("version.dll"), members={"version.dll": member(proxy_static())})
        self.expect(rep, None)

    def test_known_dlls_and_runtime_libraries_are_ignored(self):
        for dll in ("kernel32.dll", "user32.dll", "ntdll.dll", "ws2_32.dll", "vcruntime140.dll", "VCRUNTIME140_1.DLL",
                    "msvcp140.dll", "ucrtbase.dll", "api-ms-win-core-synch-l1-2-0.dll", "mfc140u.dll"):
            with self.subTest(dll=dll):
                self.expect(classic_kit(dll), None)              # imported by the signed program, hidden, proxy

    def test_a_dll_name_on_a_file_that_is_no_pe(self):
        files = [bfile("app.exe", "pe_exe", entry=True), bfile("version.dll", "unknown", hidden=True)]
        rep = kit(files, entry_static=host_static("version.dll"), members={"version.dll": member({}, "unknown")})
        self.expect(rep, None)

    def test_other_extensions(self):
        for rel in ("version.dll.bak", "version.dat", "version", "winmm.cpl"):
            with self.subTest(rel):
                files = [bfile("app.exe", "pe_exe", entry=True), bfile(rel, hidden=True)]
                rep = kit(files, entry_static=host_static(rel), members={rel: member(proxy_static())})
                self.expect(rep, None)

    def test_no_executable_in_the_bundle(self):
        for entry in (bfile("run.bat", "script_bat", entry=True), bfile("loader.dll", entry=True)):
            with self.subTest(entry.path):
                files = [entry, bfile("version.dll", hidden=True), bfile("vendor.dll")]
                rep = kit(files, members={"version.dll": member(proxy_static()), "vendor.dll": member(dll_static())})
                self.expect(rep, None)

    def test_system32_names_are_not_looked_up_with_the_option_off(self):
        files = [bfile("app.exe", "pe_exe", entry=True), bfile("mfplat.dll")]
        rep = kit(files, entry_static=host_static("mfplat.dll"),
                  members={"mfplat.dll": member(dll_static(signed=True))})
        self.expect(rep, None)
        self.system32.assert_not_called()


# --------------------------------------------------------------------------
# check_system32
# --------------------------------------------------------------------------

class CheckSystem32Tests(SideLoadingCase):
    def system32_names(self, *names: str) -> None:
        self.system32.side_effect = lambda name: name in names

    def mfplat_kit(self, *, imported: bool = False) -> AnalysisReport:
        files = [bfile("app.exe", "pe_exe", entry=True), bfile("mfplat.dll")]
        return kit(files, entry_static=host_static(*(["mfplat.dll"] if imported else [])),
                   members={"mfplat.dll": member(dll_static(signed=True))})

    def test_a_system32_name_when_the_option_is_on(self):
        self.cfg.set(OPTION, True)
        self.system32_names("mfplat.dll")
        self.expect(self.mfplat_kit(), 5, [f"mfplat.dll: {WHY_SYSTEM}"])
        self.system32.assert_called_once_with("mfplat.dll")

    def test_a_system32_name_imported_by_the_signed_program(self):
        self.cfg.set(OPTION, True)
        self.system32_names("mfplat.dll")
        self.expect(self.mfplat_kit(imported=True), 6,
                    [f"mfplat.dll: {WHY_SYSTEM}", "app.exe imports mfplat.dll (signed program)"])

    def test_listed_names_need_no_lookup(self):
        self.cfg.set(OPTION, True)
        self.system32_names()
        self.expect(classic_kit(), 8, classic_evidence())
        self.assertNotIn(mock.call("version.dll"), self.system32.call_args_list)

    def test_unknown_names_fall_through_to_the_unsigned_dll_check(self):
        self.cfg.set(OPTION, True)
        self.system32_names()
        files = [bfile("app.exe", "pe_exe", entry=True), bfile("vendor.dll")]
        rep = kit(files, entry_static=host_static("vendor.dll"), members={"vendor.dll": member(dll_static())})
        self.expect(rep, 4, ["vendor.dll: unsigned DLL imported by the signed program app.exe"])
        self.system32.assert_called_once_with("vendor.dll")

    def test_option_values(self):
        cases = [(False, False), ("false", False), ("no", False), ("off", False), (0, False), ("0", False),
                 (True, True), ("yes", True), ("on", True), (1, True),
                 (None, True),                                    # unset: the declared default
                 ("maybe", True)]                                 # not a yes/no word: the default
        for value, consulted in cases:
            with self.subTest(value=value):
                self.cfg.set(OPTION, value)
                self.system32.reset_mock()
                self.system32_names("mfplat.dll")
                if consulted:
                    self.expect(self.mfplat_kit(), 5, [f"mfplat.dll: {WHY_SYSTEM}"])
                    self.system32.assert_called_once_with("mfplat.dll")
                else:
                    self.expect(self.mfplat_kit(), None)
                    self.system32.assert_not_called()


class InSystem32Tests(unittest.TestCase):
    """``_in_system32`` against a temporary Windows folder (never the real one)."""

    def setUp(self) -> None:
        self.tmp = make_tmp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        system32 = self.tmp / "System32"
        (system32 / "sub").mkdir(parents=True)
        (system32 / "present.dll").write_bytes(b"MZ")
        (system32 / "sub" / "nested.dll").write_bytes(b"MZ")
        (system32 / "folder.dll").mkdir()
        (self.tmp / "outside.dll").write_bytes(b"MZ")

    def test_files_of_system32(self):
        with mock.patch.dict(os.environ, {"SystemRoot": str(self.tmp)}):
            self.assertTrue(B._in_system32("present.dll"))
            self.assertFalse(B._in_system32("absent.dll"))
            self.assertFalse(B._in_system32("folder.dll"))       # a folder, not a file

    def test_names_with_path_parts_are_refused(self):
        with mock.patch.dict(os.environ, {"SystemRoot": str(self.tmp)}):
            for name in ("sub/nested.dll", "sub\\nested.dll", "..\\outside.dll", "../outside.dll",
                         str(self.tmp / "outside.dll"), "", "present.dll ", "present.dll:stream"):
                with self.subTest(name=name):
                    self.assertFalse(B._in_system32(name))

    def test_windir_when_systemroot_is_missing(self):
        with mock.patch.dict(os.environ, {"windir": str(self.tmp)}):
            os.environ.pop("SystemRoot", None)
            self.assertTrue(B._in_system32("present.dll"))

    def test_no_windows_folder(self):
        with mock.patch.dict(os.environ):
            os.environ.pop("SystemRoot", None)
            os.environ.pop("windir", None)
            self.assertFalse(B._in_system32("present.dll"))


# --------------------------------------------------------------------------
# the data the pipeline produces
# --------------------------------------------------------------------------

class PipelineDataTests(SideLoadingCase):
    def member_ctx(self, name: str, static: dict, category: str = "pe_dll"):
        rep = AnalysisReport(sample=Sample(path=rf"C:\samples\kit\{name}", name=name, category=category))
        rep.static.update(static)
        return make_ctx(rep, self.cfg, self.tmp)

    def test_pe_brief_of_pe_plugin_results(self):
        self.assertEqual(pe_brief(proxy_static()), {
            "is_dll": True, "dll_name": "", "imports": ["kernel32.dll"], "exports": 17, "forwarded_exports": 16,
            "forward_targets": [SYSTEM32_VERSION], "signed": False, "signers": []})
        host = pe_brief(host_static("VERSION.dll"))
        self.assertEqual(host["imports"], ["kernel32.dll", "user32.dll", "version.dll"])
        self.assertEqual((host["is_dll"], host["signed"], host["signers"]), (False, True, [SIGNER]))
        self.assertEqual(pe_brief({}), {})

    def test_member_summary_of_the_pipeline_feeds_the_signature(self):
        version = pipeline._member_summary(self.member_ctx("version.dll", proxy_static()))
        data = pipeline._member_summary(self.member_ctx("payload.dat", {}, "unknown"))
        self.assertEqual(version["pe"], pe_brief(proxy_static()))
        self.assertNotIn("pe", data)
        files = [bfile("app.exe", "pe_exe", entry=True), bfile("version.dll", hidden=True),
                 bfile("payload.dat", "unknown")]
        rep = kit(files, entry_static=host_static("version.dll"),
                  members={"version.dll": version, "payload.dat": data})
        self.expect(rep, 8, classic_evidence())

    def test_member_contexts_do_not_report_the_kit_again(self):
        # the member pass evaluates every signature on each file's own report (pipeline.py: _static_members);
        # those reports have no bundle, so only the entry's report gets the finding
        for name, static in (("version.dll", proxy_static()), ("tool.exe", host_static("version.dll"))):
            with self.subTest(name):
                ctx = self.member_ctx(name, static)
                self.assertIsNone(ctx.report.bundle)
                self.assertEqual(evaluate(ctx, [SIG]), [])

    def test_report_json_round_trip(self):
        rep = classic_kit()
        first = self.run_sig(rep)
        loaded = AnalysisReport.from_dict(json.loads(rep.to_json()))
        self.assertIsInstance(loaded.bundle, SampleBundle)
        self.assertTrue(all(isinstance(f, BundleFile) for f in loaded.bundle.files))
        second = self.run_sig(loaded)
        self.assertIsNotNone(second)
        self.assertEqual((second.severity, second.evidence), (first.severity, first.evidence))

    def test_entry_brief_comes_from_the_entry_static_results(self):
        rep = classic_kit()
        # a stale member entry for the entry file does not replace its own analysis (static.pe)
        rep.static["bundle"]["members"]["app.exe"] = member(host_static(signed=False), "pe_exe")
        self.expect(rep, 8, classic_evidence())

    def test_evaluate_signature_adds_the_finding_to_the_report(self):
        ctx = self.ctx(classic_kit())
        pipeline._evaluate_signature(SIG(self.cfg), ctx)
        self.assertEqual([(f.id, f.source, f.severity) for f in ctx.report.findings],
                         [("SIG-dll_sideloading", "sig_dll_sideloading", 8)])


# --------------------------------------------------------------------------
# damaged data
# --------------------------------------------------------------------------

class DamagedDataTests(SideLoadingCase):
    def base(self) -> AnalysisReport:
        files = [bfile("app.exe", "pe_exe", entry=True), bfile("version.dll")]
        return kit(files, entry_static=host_static("version.dll"), members={"version.dll": member(dll_static())})

    def test_damaged_static_bundle(self):
        expected = [f"version.dll: {WHY_NAME}", "app.exe imports version.dll (signed program)"]
        variants = [[], "junk", None, 5, {}, {"members": ["version.dll"]}, {"members": "x"}, {"members": None},
                    {"members": {"version.dll": "junk"}}, {"members": {"version.dll": None}},
                    {"members": {"version.dll": {"pe": "PE32"}}}, {"members": {"version.dll": {"pe": None}}},
                    {"members": {"version.dll": {"pe": ["x"]}}}, {"members": {"version.dll": {}}},
                    {"members": {5: {"pe": {}}, None: "x", "version.dll": {"pe": {}}}}]
        for value in variants:
            with self.subTest(value=value):
                rep = self.base()
                rep.static["bundle"] = value
                self.expect(rep, 7, expected)

    def test_damaged_entry_static(self):
        variants = {"static not a mapping": "junk", "pe not a mapping": {"pe": "PE32"}, "pe null": {"pe": None},
                    "pe empty": {"pe": {}}, "imports as a list": {"pe": {"imports": ["version.dll"]}},
                    "signature not a mapping": {"pe": {"imports": {}, "signature": "signed"}}}
        for name, static in variants.items():
            with self.subTest(name):
                rep = self.base()
                if isinstance(static, dict):
                    rep.static.pop("pe")
                    rep.static.update(static)
                else:
                    rep.static = static
                self.expect(rep, 6, [f"version.dll: {WHY_NAME}"])

    def test_bundle_without_an_entry(self):
        rep = self.base()
        rep.bundle.entry = ""
        self.expect(rep, 6, [f"version.dll: {WHY_NAME}"])

    def test_odd_file_paths_are_ignored(self):
        rep = self.base()
        rep.bundle.files += [bfile(""), bfile("dir/"), bfile("noext"), bfile("/"), bfile("sub/")]
        self.expect(rep, 7, [f"version.dll: {WHY_NAME}", "app.exe imports version.dll (signed program)"])


# --------------------------------------------------------------------------
# evidence accuracy
# --------------------------------------------------------------------------

class EvidenceTests(SideLoadingCase):
    # Regression: "(signed program)" used to be appended to the first importer even when it was unsigned.
    def test_the_program_called_signed_is_the_signed_one(self):
        files = [bfile("app.exe", "pe_exe", entry=True), bfile("tool.exe", "pe_exe"), bfile("version.dll")]
        rep = kit(files, entry_static=host_static("version.dll", signed=False),
                  members={"tool.exe": member(host_static("version.dll"), "pe_exe"),
                           "version.dll": member(dll_static())})
        f = self.expect(rep, 7)
        signed_lines = [line for line in f.evidence if line.endswith("(signed program)")]
        self.assertTrue(signed_lines, f.evidence)
        self.assertTrue(all(line.startswith("tool.exe ") for line in signed_lines), signed_lines)

    # Regression: the evidence (capped at 10 lines) used to be filled in file order, leaving out the DLL that sets
    # the severity; the strongest candidate now comes first.
    def test_the_dll_that_sets_the_severity_is_named_in_the_evidence(self):
        vendors = [f"lib{i:02d}.dll" for i in range(10)]
        files = [bfile("app.exe", "pe_exe", entry=True)] + [bfile(v) for v in vendors] + \
                [bfile("version.dll", hidden=True)]
        members = {v: member(dll_static()) for v in vendors}
        members["version.dll"] = member(proxy_static())
        rep = kit(files, entry_static=host_static(*vendors, "version.dll"), members=members)
        f = self.expect(rep, 8)
        self.assertIn(f"version.dll: {WHY_NAME}", f.evidence)

    def test_evidence_of_many_dlls_stays_within_the_limits(self):
        vendors = [f"lib{i:02d}.dll" for i in range(14)]
        files = [bfile("app.exe", "pe_exe", entry=True)] + [bfile(v) for v in vendors]
        rep = kit(files, entry_static=host_static(*vendors), members={v: member(dll_static()) for v in vendors})
        f = self.expect(rep, 4)
        self.assertEqual(f.evidence, [f"lib{i:02d}.dll: unsigned DLL imported by the signed program app.exe"
                                      for i in range(10)])


if __name__ == "__main__":
    unittest.main()
