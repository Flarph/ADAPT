"""Unit tests for file-type detection, launch-plan building and disk-image mounting helpers.

Covered:
- ``adapt.core.filetypes``: ``identify()`` for scriptlets (.sct/.wsc), registry files (REGEDIT4 and UTF-16
  "Windows Registry Editor Version 5.00"), INF files, MSI vs MSP, UTF-16 scripts, WSF, VHD/VHDX, ISO 9660 and
  UDF images (+ negatives); ``disk_image_kind()``; ``_text_encoding()`` / ``decode_text()``.
- ``adapt.core.executor``: ``_bin`` (32/64-bit, Sysnative), quoting helpers, ``build_launch_plan`` for every
  category (EXE, DLL export choice, .NET, scripts, installers, INF, documents, shortcuts, archives, unsupported
  categories, disk images), explicit methods, ``staged_name``, ``register_method``, ``auto_method_table``.
- ``AnalysisPipeline._plan_launch`` / ``_plan_container`` with ``diskimage.mount`` mocked (mount, then plan the
  entry inside the image).
- ``adapt.core.diskimage``: ``parse_drive``, ``mount_script``, ``drive_letters``, ``mount`` / ``dismount`` with
  ``run_powershell`` / ``shell_execute`` mocked.

Nothing is ever started or mounted: plans and scripts are only built and inspected.

Run:
    $env:PYTHONDONTWRITEBYTECODE='1'; $env:PYTHONPATH=(Get-Location).Path
    .\\.venv\\Scripts\\python.exe -u -m unittest tests.core.test_launch_methods -v
"""

from __future__ import annotations

import itertools
import os
import random
import shutil
import struct
import subprocess
import sys
import tempfile
import types
import unittest
import zipfile
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from adapt.core import diskimage, executor, filetypes  # noqa: E402
from adapt.core.filetypes import decode_text, disk_image_kind, identify  # noqa: E402
from adapt.core.utils import CommandResult  # noqa: E402

# --------------------------------------------------------------------------------------------- fixtures
OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
WIN_PROGRAMS = ("rundll32.exe", "regsvr32.exe", "wscript.exe", "cscript.exe", "cmd.exe", "mshta.exe",
                "msiexec.exe", "reg.exe", "cmstp.exe", "hh.exe")


def pe_bytes(dll: bool = False, is64: bool = True, subsystem: int = 2, clr: bool = False,
             size: int = 1024) -> bytes:
    """Minimal PE header that ``filetypes._pe_details`` understands (not a loadable image)."""
    data = bytearray(size)
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<HH", data, 0x84, 0x8664 if is64 else 0x14C, 1)
    struct.pack_into("<H", data, 0x80 + 0x16, 0x2022 if dll else 0x0022)
    opt = 0x98
    struct.pack_into("<H", data, opt, 0x20B if is64 else 0x10B)
    struct.pack_into("<H", data, opt + 0x44, subsystem)
    if clr:
        struct.pack_into("<I", data, opt + (0x70 if is64 else 0x60) + 14 * 8, 0x2008)
    return bytes(data)


def ole_bytes(extra: bytes = b"", size: int = 2048) -> bytes:
    data = bytearray(size)
    data[:8] = OLE_MAGIC
    data[512:512 + len(extra)] = extra
    return bytes(data)


def optical_bytes(*descriptors: tuple[int, bytes], size: int = 0x9800) -> bytes:
    """Zeros with volume descriptors: ``(offset of the magic, magic)`` (type byte 1 just before it)."""
    data = bytearray(size)
    for offset, magic in descriptors:
        data[offset - 1] = 1
        data[offset:offset + len(magic)] = magic
    return bytes(data)


def iso_bytes() -> bytes:
    return optical_bytes((0x8001, b"CD001"))


def udf_bytes() -> bytes:
    return optical_bytes((0x8001, b"BEA01"), (0x8801, b"NSR02"))


def vhdx_bytes() -> bytes:
    return b"vhdxfile" + bytes(4096)


def dynamic_vhd_bytes() -> bytes:
    return b"conectix" + bytes(4096)


def fixed_vhd_bytes(size: int = 16384) -> bytes:
    data = bytearray(size)
    data[size - 512:size - 504] = b"conectix"
    return bytes(data)


def noise(size: int = 4096, seed: int = 581) -> bytes:
    """Deterministic random bytes that start with no known magic and do not look like text."""
    return b"\x01\x02" + random.Random(seed).randbytes(size - 2)


def utf16(text: str, bom: bool = True, big_endian: bool = False) -> bytes:
    if big_endian:
        return (b"\xfe\xff" if bom else b"") + text.encode("utf-16-be")
    return (b"\xff\xfe" if bom else b"") + text.encode("utf-16-le")


class TempTestCase(unittest.TestCase):
    """Temp folder, patch helpers and a fake Windows folder for executor tests."""

    def setUp(self) -> None:
        super().setUp()
        self.tmp = Path(tempfile.mkdtemp(prefix="adapt_launch_"))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def patch(self, target: str, *args, **kwargs):
        patcher = mock.patch(target, *args, **kwargs)
        value = patcher.start()
        self.addCleanup(patcher.stop)
        return value

    def patch_object(self, obj, attribute: str, *args, **kwargs):
        patcher = mock.patch.object(obj, attribute, *args, **kwargs)
        value = patcher.start()
        self.addCleanup(patcher.stop)
        return value

    def write(self, name: str, data: bytes | str, folder: Path | None = None) -> Path:
        path = (folder or self.tmp) / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data.encode("utf-8") if isinstance(data, str) else data)
        return path

    def fake_windows(self, os64: bool = True, py64: bool = True) -> Path:
        """A Windows folder (with a space in its path) holding System32 / SysWOW64 / Sysnative programs."""
        win = self.tmp / "Win Dir"
        for sub in ("System32", "SysWOW64", "Sysnative"):
            folder = win / sub
            (folder / "WindowsPowerShell" / "v1.0").mkdir(parents=True, exist_ok=True)
            (folder / "WindowsPowerShell" / "v1.0" / "powershell.exe").write_bytes(b"MZ")
            for prog in WIN_PROGRAMS:
                (folder / prog).write_bytes(b"MZ")
        (win / "hh.exe").write_bytes(b"MZ")
        self.patch_object(executor, "WINDIR", str(win))
        self.patch_object(executor, "SYSTEM32", str(win / "System32"))
        self.patch_object(executor, "SYSWOW64", str(win / "SysWOW64"))
        self.patch_object(executor, "SYSNATIVE", str(win / "Sysnative"))
        self.patch_object(executor, "_PYTHON_64BIT", py64)
        self.patch_object(executor, "_os_is_64bit", return_value=os64)
        self.patch_object(executor, "POWERSHELL", executor._bin(executor.POWERSHELL_SUBPATH))
        self.win = win
        return win

    def sys32(self, prog: str) -> str:
        return str(self.win / "System32" / prog)

    def wow64(self, prog: str) -> str:
        return str(self.win / "SysWOW64" / prog)

    def sysnative(self, prog: str) -> str:
        return str(self.win / "Sysnative" / prog)


# ------------------------------------------------------------------------------------- file type detection
class IdentifyTests(TempTestCase):
    # fixtures are deliberately harmless: well-known attack proof-of-concepts get the temp files quarantined by
    # the virus scanner (the file then cannot be read and identify() silently sees no content)
    SCRIPTLET = ('<?XML version="1.0"?>\r\n<scriptlet>\r\n<registration description="ADAPT test" '
                 'progid="Adapt.Test" version="1.00" classid="{6F2B2D41-8D3A-4C11-9E0B-3A1C2B4D5E6F}"/>\r\n'
                 '<public><property name="Greeting"/></public>\r\n<script language="JScript">\r\n'
                 '<![CDATA[ var Greeting = "hello"; ]]>\r\n</script>\r\n</scriptlet>\r\n')
    COMPONENT = ('<?xml version="1.0"?>\r\n<component id="x">\r\n<registration progid="X.Y"/>\r\n'
                 '<public><method name="Exec"/></public>\r\n</component>\r\n')
    REGEDIT4 = 'REGEDIT4\r\n\r\n[HKEY_CURRENT_USER\\Software\\ADAPT]\r\n"Value"="data"\r\n'
    REG5 = ('Windows Registry Editor Version 5.00\r\n\r\n[HKEY_CURRENT_USER\\Software\\ADAPT]\r\n'
            '"Value"="data"\r\n')
    INF = ('[Version]\r\nSignature="$Windows NT$"\r\n\r\n[DefaultInstall]\r\n'
           'CopyFiles=CopyList\r\n\r\n[CopyList]\r\nreadme.txt\r\n')
    WSF = ('<job id="main">\r\n<script language="VBScript">\r\nWScript.Echo "hello"\r\n</script>\r\n'
           '</job>\r\n')

    def check(self, info, category: str, description: str, mime: str, mismatch: bool) -> None:
        self.assertEqual((info.category, info.description, info.mime, info.extension_mismatch),
                         (category, description, mime, mismatch))

    def test_sct_and_wsc_extensions_are_scriptlets(self):
        for name in ("payload.sct", "PAYLOAD.WSC"):
            with self.subTest(name=name):
                info = identify(self.write(name, self.SCRIPTLET))
                self.check(info, "script_sct", "Windows Script Component (scriptlet)", "text/plain", False)

    def test_scriptlet_content_is_detected_without_extension(self):
        for label, text in (("scriptlet", self.SCRIPTLET), ("component+registration", self.COMPONENT)):
            with self.subTest(label):
                info = identify(self.write("3f2a9c01" + label[:3], text))
                self.check(info, "script_sct", "Windows Script Component (scriptlet) (detected)", "text/xml", True)

    def test_component_without_registration_is_not_a_scriptlet(self):
        info = identify(self.write("e1d2c3", '<?xml version="1.0"?><component id="x"></component>'))
        self.assertEqual(info.category, "text")

    def test_regedit4_registry_file_by_extension_and_content(self):
        self.check(identify(self.write("settings.reg", self.REGEDIT4)), "reg", "Registry file", "text/plain",
                   False)
        self.check(identify(self.write("a1b2c3d4", "\r\n  " + self.REGEDIT4)), "reg",
                   "Registry file (detected)", "text/plain", True)

    def test_utf16_version5_registry_file_is_detected(self):
        for label, data in (("UTF-16 LE BOM", utf16(self.REG5)), ("UTF-16 LE without BOM", utf16(self.REG5, False)),
                            ("UTF-16 BE BOM", utf16(self.REG5, big_endian=True))):
            with self.subTest(label):
                self.check(identify(self.write("0badc0de", data)), "reg", "Registry file (detected)",
                           "text/plain", True)
                self.check(identify(self.write("export.reg", data)), "reg", "Registry file", "text/plain", False)

    def test_inf_setup_files(self):
        self.check(identify(self.write("setup.inf", self.INF)), "inf", "Setup information file", "text/plain",
                   False)
        self.check(identify(self.write("SETUP.INF", utf16(self.INF))), "inf", "Setup information file",
                   "text/plain", False)
        self.check(identify(self.write("9e8d7c6b", self.INF)), "inf", "Setup information file (detected)",
                   "text/plain", True)
        chicago = '[version]\nsignature=$CHICAGO$\n[DefaultInstall]\n'
        self.check(identify(self.write("9e8d7c6a", chicago)), "inf", "Setup information file (detected)",
                   "text/plain", True)

    def test_inf_without_version_section_or_signature_is_text(self):
        self.check(identify(self.write("autorun.inf", "[autorun]\r\nopen=setup.exe\r\nicon=setup.exe,0\r\n")),
                   "text", "Text file", "text/plain", False)
        self.check(identify(self.write("5a5a5a5a", "[Version]\r\nClass=Net\r\n")), "text", "Text file",
                   "text/plain", False)

    def test_msi_and_msp_are_told_apart_by_extension(self):
        cases = (("setup.msi", ole_bytes(), "Windows Installer package (MSI)"),
                 ("fix.msp", ole_bytes(), "Windows Installer patch (MSP)"),
                 ("FIX.MSP", ole_bytes("Install".encode("utf-16-le")), "Windows Installer patch (MSP)"),
                 ("4d5a1234", ole_bytes("Installer".encode("utf-16-le")), "Windows Installer package (MSI)"))
        for name, data, description in cases:
            with self.subTest(name=name):
                self.check(identify(self.write(name, data)), "msi", description, "application/x-msi", False)

    def test_ole_file_without_installer_marker_is_an_office_document(self):
        self.check(identify(self.write("7c7c7c7c", ole_bytes())), "office_ole",
                   "OLE2 compound document (legacy Office)", "application/x-ole-storage", False)
        info = identify(self.write("report.bin", ole_bytes()))
        self.assertEqual((info.category, info.extension_mismatch), ("office_ole", True))

    def test_random_bytes_named_msi_or_msp_are_unknown(self):
        for name in ("setup.msi", "patch.msp"):
            with self.subTest(name=name):
                self.check(identify(self.write(name, noise())), "unknown", "Unknown binary data",
                           "application/octet-stream", False)

    def test_utf16_powershell_and_vbscript_are_detected(self):
        ps1 = "$p = $env:TEMP\r\nWrite-Host 'downloading'\r\n"
        vbs = 'Dim fso\r\nSet fso = CreateObject("Scripting.FileSystemObject")\r\nMsgBox fso.GetTempName()\r\n'
        cases = (("ps1 LE", utf16(ps1), "script_ps1", "PowerShell script (detected)"),
                 ("ps1 BE", utf16(ps1, big_endian=True), "script_ps1", "PowerShell script (detected)"),
                 ("vbs LE", utf16(vbs), "script_vbs", "VBScript (detected)"),
                 ("vbs BE", utf16(vbs, big_endian=True), "script_vbs", "VBScript (detected)"))
        for label, data, category, description in cases:
            with self.subTest(label):
                self.check(identify(self.write("c0ffee00", data)), category, description, "text/plain", True)

    def test_utf16_script_with_matching_extension_is_not_a_mismatch(self):
        self.check(identify(self.write("run.ps1", utf16("Write-Host 1"))), "script_ps1", "PowerShell script",
                   "text/plain", False)

    def test_wsf_by_extension_and_by_job_element(self):
        self.check(identify(self.write("task.wsf", self.WSF)), "script_wsf", "Windows Script File", "text/plain",
                   False)
        self.check(identify(self.write("1234abcd", self.WSF)), "script_wsf", "Windows Script File", "text/xml",
                   True)
        self.check(identify(self.write("task.xml", self.WSF)), "text", "Text file", "text/plain", False)

    def test_vhdx_signature(self):
        self.check(identify(self.write("disk.vhdx", vhdx_bytes())), "iso", "VHDX virtual hard disk",
                   "application/x-vhdx", False)
        self.check(identify(self.write("e0e0e0e0", vhdx_bytes())), "iso", "VHDX virtual hard disk",
                   "application/x-vhdx", False)
        self.check(identify(self.write("disk.vhd", vhdx_bytes())), "iso", "VHDX virtual hard disk",
                   "application/x-vhdx", True)

    def test_dynamic_vhd_has_conectix_at_the_start(self):
        self.check(identify(self.write("disk.vhd", dynamic_vhd_bytes())), "iso", "VHD virtual hard disk",
                   "application/x-vhd", False)
        self.check(identify(self.write("disk.vhdx", dynamic_vhd_bytes())), "iso", "VHD virtual hard disk",
                   "application/x-vhd", True)

    def test_fixed_vhd_named_vhd_is_a_disk_image(self):
        # the footer is found whatever the name: the description is the precise one, not the generic "Disk image"
        self.check(identify(self.write("disk.vhd", fixed_vhd_bytes())), "iso", "VHD virtual hard disk",
                   "application/x-vhd", False)
        self.check(identify(self.write("disk.img", fixed_vhd_bytes())), "iso", "VHD virtual hard disk",
                   "application/x-vhd", True)

    # Regression: identify() only looked for the "conectix" signature at offset 0. A fixed-size VHD only has its
    # footer in the last 512 bytes (which disk_image_kind() checks), so an extension-less (hash-named) fixed VHD was
    # reported as "unknown" binary data and never mounted.
    def test_fixed_vhd_without_extension_is_identified(self):
        path = self.write("5f3c9a77d1", fixed_vhd_bytes())
        self.assertEqual(disk_image_kind(path), "vhd")
        info = identify(path)
        self.assertEqual((info.category, info.description), ("iso", "VHD virtual hard disk"))

    def test_iso9660_needs_cd001_at_0x8001(self):
        data = iso_bytes()
        for name, mismatch in (("4c4c4c4c", False), ("cd.iso", False), ("floppy.img", False), ("cd.bin", True)):
            with self.subTest(name=name):
                self.check(identify(self.write(name, data), head=data[:0x10000]), "iso", "ISO 9660 disk image",
                           "application/x-iso9660-image", mismatch)

    def test_udf_image_with_bea01(self):
        data = udf_bytes()
        for name, mismatch in (("4b4b4b4b", False), ("dvd.udf", False), ("dvd.vhd", True)):
            with self.subTest(name=name):
                self.check(identify(self.write(name, data), head=data), "iso", "UDF disk image",
                           "application/x-iso9660-image", mismatch)

    def test_short_head_cannot_hold_an_optical_signature(self):
        data = iso_bytes()
        self.assertEqual(identify(self.write("8a8a8a8a", data), head=data[:0x8006]).category, "unknown")
        self.assertEqual(identify(self.write("cd.iso", data), head=data[:0x8006]).description, "Disk image")

    def test_named_iso_is_a_disk_image_when_identified_from_the_path(self):
        self.assertEqual(identify(self.write("cd.iso", iso_bytes())).category, "iso")

    # Regression: identify(path) without a head read only 8192 bytes, so the ISO 9660 / UDF checks at offset 0x8001
    # could never match. adapt/plugins/post/dropped_files.py calls identify(path), so a dropped ISO without .iso
    # extension was "unknown" (and one named .iso only a generic "Disk image").
    def test_iso_without_extension_is_identified_from_the_path(self):
        info = identify(self.write("9b1deb4d3b7d", iso_bytes()))
        self.assertEqual((info.category, info.description), ("iso", "ISO 9660 disk image"))

    def test_random_bytes_with_disk_image_extensions(self):
        for name in ("a.iso", "a.img", "a.vhd", "a.vhdx"):
            with self.subTest(name=name):
                path = self.write(name, noise(0x9800))
                self.check(identify(path), "iso", "Disk image", "application/octet-stream", False)
                self.assertEqual(disk_image_kind(path), "")

    def test_random_bytes_with_script_extensions_keep_the_extension_category(self):
        for name, category in (("x.sct", "script_sct"), ("x.reg", "reg"), ("x.wsf", "script_wsf"),
                               ("x.inf", "text")):
            with self.subTest(name=name):
                info = identify(self.write(name, noise()))
                self.assertEqual((info.category, info.extension_mismatch), (category, False))

    def test_random_bytes_without_extension_are_unknown(self):
        self.check(identify(self.write("deadbeef", noise())), "unknown", "Unknown binary data",
                   "application/octet-stream", False)

    def test_jscript_without_the_wscript_object_is_detected(self):
        text = 'var fso = new ActiveXObject("Scripting.FileSystemObject");\r\nvar name = fso.GetTempName();\r\n'
        self.check(identify(self.write("66aa99bb", text)), "script_js", "JScript / JavaScript (detected)", "text/plain", True)

    # Regression: the VBScript keyword "wscript." was tested before the JScript markers, so any hash-named JScript
    # file that uses the WScript object (WScript.Echo, ActiveXObject("WScript.Shell"), ...) was reported as VBScript
    # even though it uses ActiveXObject, which only exists in JScript; auto then planned "wscript //E:vbscript".
    def test_jscript_with_activexobject_is_detected_as_jscript(self):
        text = 'var fso = new ActiveXObject("Scripting.FileSystemObject");\r\nWScript.Echo(fso.GetTempName());\r\n'
        self.assertEqual(identify(self.write("77aa88bb", text)).category, "script_js")

    def test_pe_headers(self):
        cases = (("a.exe", pe_bytes(), "pe_exe", False, True, False, "GUI"),
                 ("a.dll", pe_bytes(dll=True, is64=False, subsystem=3), "pe_dll", False, False, False, "console"),
                 ("a.sys", pe_bytes(subsystem=1), "pe_driver", False, True, False, "native"),
                 ("a.txt", pe_bytes(clr=True), "pe_exe", True, True, True, "GUI"),
                 ("0123abcd", pe_bytes(dll=True), "pe_dll", False, True, False, "GUI"))
        for name, data, category, mismatch, is64, dotnet, subsystem in cases:
            with self.subTest(name=name):
                info = identify(self.write(name, data))
                self.assertEqual((info.category, info.extension_mismatch, info.is_64bit, info.is_dotnet,
                                  info.subsystem), (category, mismatch, is64, dotnet, subsystem))


class DiskImageKindTests(TempTestCase):
    def test_kind_comes_from_the_content_not_the_extension(self):
        cases = (("disk.iso", vhdx_bytes(), "vhdx"), ("disk.vhdx", dynamic_vhd_bytes(), "vhd"),
                 ("disk.img", fixed_vhd_bytes(), "vhd"), ("disk.vhd", iso_bytes(), "iso"),
                 ("0f0f0f0f", udf_bytes(), "iso"), ("cd.iso", iso_bytes(), "iso"))
        for name, data, kind in cases:
            with self.subTest(name=name, kind=kind):
                self.assertEqual(disk_image_kind(self.write(name, data)), kind)
                self.assertEqual(disk_image_kind(str(self.tmp / name)), kind)

    def test_optical_magics_at_both_descriptor_offsets(self):
        for magic in (b"CD001", b"BEA01", b"NSR02", b"NSR03"):
            for offset in (0x8001, 0x8801):
                with self.subTest(magic=magic, offset=hex(offset)):
                    path = self.write(f"{magic.decode()}_{offset:x}.bin", optical_bytes((offset, magic)))
                    self.assertEqual(disk_image_kind(path), "iso")

    def test_files_that_are_not_disk_images(self):
        floppy = bytearray(0x9800)
        floppy[:11] = b"\xeb\x3c\x90MSDOS5.0"
        floppy[510:512] = b"\x55\xaa"
        shifted = bytearray(fixed_vhd_bytes())
        shifted[-512:-504] = bytes(8)
        shifted[-511:-503] = b"conectix"
        cases = (("random.img", noise(0x9800)), ("fat_floppy.img", bytes(floppy)), ("zeros.vhd", bytes(16384)),
                 ("shifted_footer.vhd", bytes(shifted)), ("tiny.vhd", b"conectiz" + bytes(100)),
                 ("cd001_at_0x8000.iso", optical_bytes((0x8000, b"CD001"))),
                 ("cd001_at_0x9001.iso", optical_bytes((0x9001, b"CD001"), size=0xA000)),
                 ("empty.iso", b""), ("short.iso", b"\x01CD001"))
        for name, data in cases:
            with self.subTest(name=name):
                self.assertEqual(disk_image_kind(self.write(name, data)), "")

    def test_small_file_with_conectix_at_the_start_is_a_vhd(self):
        self.assertEqual(disk_image_kind(self.write("tiny.vhd", b"conectix")), "vhd")

    def test_missing_file_and_folder_give_no_kind(self):
        self.assertEqual(disk_image_kind(self.tmp / "missing.iso"), "")
        self.assertEqual(disk_image_kind(self.tmp), "")

    def test_diskimage_module_aliases(self):
        self.assertIs(diskimage.image_kind, filetypes.disk_image_kind)
        self.assertIs(diskimage.IMAGE_EXTENSIONS, filetypes.DISK_IMAGE_EXTENSIONS)
        self.assertEqual(filetypes.DISK_IMAGE_EXTENSIONS,
                         {"iso": (".iso", ".img"), "vhd": (".vhd",), "vhdx": (".vhdx",)})


class TextEncodingTests(unittest.TestCase):
    def test_byte_order_marks(self):
        cases = ((b"\xef\xbb\xbf" + "Write-Host 'é'".encode("utf-8"), "utf-8-sig"),
                 (utf16("Write-Host 'é'"), "utf-16"),
                 (utf16("Write-Host 'é'", big_endian=True), "utf-16"))
        for data, encoding in cases:
            with self.subTest(encoding=encoding, head=data[:2]):
                self.assertEqual(filetypes._text_encoding(data), encoding)
                self.assertEqual(decode_text(data), "Write-Host 'é'")

    def test_plain_ascii_is_utf8(self):
        self.assertEqual(filetypes._text_encoding(b"echo hello\r\n\tpause\r\n"), "utf-8")
        self.assertEqual(decode_text(b"echo hello"), "echo hello")

    def test_utf16_le_without_bom_needs_sixteen_bytes(self):
        data = "Write-Host hello".encode("utf-16-le")
        self.assertEqual(filetypes._text_encoding(data), "utf-16-le")
        self.assertEqual(decode_text(data), "Write-Host hello")
        self.assertIsNone(filetypes._text_encoding("abc".encode("utf-16-le")))

    def test_empty_and_binary_data(self):
        self.assertIsNone(filetypes._text_encoding(b""))
        self.assertEqual(decode_text(b""), "")
        self.assertIsNone(filetypes._text_encoding(noise()))
        self.assertIsInstance(decode_text(noise()), str)

    def test_control_bytes_threshold_is_two_percent(self):
        self.assertEqual(filetypes._text_encoding(b"a" * 99 + b"\x01"), "utf-8")
        self.assertIsNone(filetypes._text_encoding(b"a" * 98 + b"\x01\x02"))
        self.assertEqual(filetypes._text_encoding(b"a\tb\r\n\x0b\x0c" * 20), "utf-8")

    def test_undecodable_bytes_are_dropped(self):
        self.assertEqual(decode_text(b"abc\xffdef"), "abcdef")


# ----------------------------------------------------------------------------------------- launch plans
class PlanTestCase(TempTestCase):
    """Fake Windows folder plus a sample folder; ``plan()`` builds a launch plan (never starts anything)."""

    def setUp(self) -> None:
        super().setUp()
        self.fake_windows()
        self.dir = self.tmp / "Sample Dir"
        self.dir.mkdir()
        self.read_exports = self.patch_object(executor, "read_pe_exports", return_value=[])

    def plan(self, name: str, category: str, method: str = "auto", data: bytes | str | None = None,
             **kwargs) -> executor.LaunchPlan:
        path = self.dir / name
        if data is not None:
            self.write(name, data, self.dir)
        if category in executor.PE_CATEGORIES:
            kwargs.setdefault("is_64bit", True)
            kwargs.setdefault("is_dotnet", False)
            kwargs.setdefault("subsystem", "GUI")
        return executor.build_launch_plan(str(path), category, method, **kwargs)

    def path(self, name: str) -> str:
        return str(self.dir / name)


class BinarySelectionTests(TempTestCase):
    def test_64bit_python_on_64bit_windows(self):
        self.fake_windows(os64=True, py64=True)
        self.assertEqual(executor._bin("rundll32.exe"), self.sys32("rundll32.exe"))
        self.assertEqual(executor._bin("rundll32.exe", True), self.sys32("rundll32.exe"))
        self.assertEqual(executor._bin("rundll32.exe", False), self.wow64("rundll32.exe"))
        self.assertEqual(executor._sys("cmd.exe"), self.sys32("cmd.exe"))
        self.assertEqual(executor._bin(executor.POWERSHELL_SUBPATH),
                         self.sys32(os.path.join("WindowsPowerShell", "v1.0", "powershell.exe")))

    def test_32bit_python_on_64bit_windows_reaches_native_programs_through_sysnative(self):
        self.fake_windows(os64=True, py64=False)
        self.assertEqual(executor._bin("cmd.exe"), self.sysnative("cmd.exe"))
        self.assertEqual(executor._bin("rundll32.exe", True), self.sysnative("rundll32.exe"))
        self.assertEqual(executor._bin("rundll32.exe", False), self.wow64("rundll32.exe"))
        self.assertEqual(executor.POWERSHELL,
                         self.sysnative(os.path.join("WindowsPowerShell", "v1.0", "powershell.exe")))

    def test_32bit_windows_only_has_system32(self):
        self.fake_windows(os64=False, py64=False)
        self.assertEqual(executor._bin("regsvr32.exe", False), self.sys32("regsvr32.exe"))
        self.assertEqual(executor._bin("regsvr32.exe"), self.sys32("regsvr32.exe"))

    def test_fallback_to_system32_then_to_the_bare_program_name(self):
        win = self.fake_windows(os64=True, py64=False)
        (win / "SysWOW64" / "regsvr32.exe").unlink()
        (win / "Sysnative" / "cmd.exe").unlink()
        self.assertEqual(executor._bin("regsvr32.exe", False), self.sys32("regsvr32.exe"))
        self.assertEqual(executor._bin("cmd.exe"), self.sys32("cmd.exe"))
        self.assertEqual(executor._bin("notthere.exe"), "notthere.exe")
        self.assertEqual(executor._bin(os.path.join("Missing", "v1.0", "tool.exe")), "tool.exe")

    def test_os_bitness_detection(self):
        cases = (("AMD64", None, True), ("ARM64", None, True), ("x86", None, False), ("x86", "AMD64", True))
        for machine, wow, expected in cases:
            with self.subTest(machine=machine, wow=wow):
                env = {k: v for k, v in os.environ.items() if k != "PROCESSOR_ARCHITEW6432"}
                if wow:
                    env["PROCESSOR_ARCHITEW6432"] = wow
                with mock.patch.dict(os.environ, env, clear=True), \
                        mock.patch.object(executor.platform, "machine", return_value=machine):
                    self.assertIs(executor._os_is_64bit(), expected)

    def test_dll_launchers_follow_the_bitness_of_the_dll(self):
        self.fake_windows(os64=True, py64=True)
        path = str(self.tmp / "lib.dll")
        cases = ((["Start"], "rundll32.exe"), (["DllRegisterServer"], "regsvr32.exe"),
                 (["DllInstall"], "regsvr32.exe"), (["CPlApplet"], "rundll32.exe"))
        for exports, prog in cases:
            for is64, expected in ((False, self.wow64(prog)), (True, self.sys32(prog))):
                with self.subTest(exports=exports, is64=is64):
                    plan = executor.build_launch_plan(path, "pe_dll", exports=exports, subsystem="GUI",
                                                      is_64bit=is64, is_dotnet=False)
                    self.assertEqual(plan.argv[0], expected)

    def test_64bit_dll_from_32bit_python_uses_sysnative_and_script_hosts_stay_native(self):
        self.fake_windows(os64=True, py64=False)
        plan = executor.build_launch_plan(str(self.tmp / "lib.dll"), "pe_dll", exports=["Start"], subsystem="GUI",
                                          is_64bit=True, is_dotnet=False)
        self.assertEqual(plan.argv[0], self.sysnative("rundll32.exe"))
        plan = executor.build_launch_plan(str(self.tmp / "a.vbs"), "script_vbs")
        self.assertEqual(plan.argv[0], self.sysnative("wscript.exe"))


class QuotingTests(PlanTestCase):
    def test_q_quotes_empty_text_and_text_with_blanks(self):
        self.assertEqual(executor._q(""), '""')
        self.assertEqual(executor._q(r"C:\Sample Dir\a.dll"), r'"C:\Sample Dir\a.dll"')
        self.assertEqual(executor._q("a\tb"), '"a\tb"')
        self.assertEqual(executor._q(r"C:\x\a.dll"), r"C:\x\a.dll")

    def test_split_args(self):
        self.assertEqual(executor._split_args('-a "two words" C:\\path\\x.txt'), ["-a", "two words", r"C:\path\x.txt"])
        self.assertEqual(executor._split_args('--user O\'Brien "it\'s two"'), ["--user", "O'Brien", "it's two"])
        self.assertEqual(executor._split_args('"unbalanced arg'), ['"unbalanced', "arg"])
        self.assertEqual(executor._split_args(""), [])
        self.assertEqual(executor._split_args("   "), [])

    # Regression: _split_args() used shlex in non-POSIX mode, which only treats a quote as a quote at the start of a
    # word. Windows-style arguments that quote a value inside a word were split at the blank and kept their quotes:
    # INSTALLDIR="C:\Program Files\App" (the usual msiexec property syntax) became 'INSTALLDIR="C:\Program' +
    # 'Files\App"'. A word that starts with an apostrophe made shlex fail and the whitespace fallback also tore
    # "two words" apart. CommandLineToArgvW gives ["INSTALLDIR=C:\Program Files\App", "/quiet"], ["--name=a b"]
    # and ["'abc", "two words"].
    def test_split_args_handles_quotes_inside_words(self):
        cases = {'INSTALLDIR="C:\\Program Files\\App" /quiet': ["INSTALLDIR=C:\\Program Files\\App", "/quiet"],
                 '--name="a b"': ["--name=a b"],
                 "'abc \"two words\"": ["'abc", "two words"]}
        self.assertEqual({text: executor._split_args(text) for text in cases}, cases)

    def test_raw_args(self):
        self.assertEqual(executor._raw_args('  -x "a b" '), ' -x "a b"')
        self.assertEqual(executor._raw_args(""), "")
        self.assertEqual(executor._raw_args(None), "")

    def test_powershell_string_literals_double_every_quote(self):
        text = "C:\\it's \u2018x\u2019 \u201ay\u201b"
        expected = "'C:\\it''s \u2018\u2018x\u2019\u2019 \u201a\u201ay\u201b\u201b'"
        self.assertEqual(executor._ps_str(text), expected)
        self.assertEqual(diskimage._ps_str(text), expected)
        self.assertEqual(executor._ps_str(""), "''")

    def test_command_line_and_argv_exact(self):
        shell = executor.LaunchPlan("shell", use_shell_execute=True, shell_target=r"C:\a b\x.lnk", shell_params="-q")
        self.assertEqual(shell.command_line, r'ShellExecute("C:\a b\x.lnk", -q)')
        shell.shell_params = ""
        self.assertEqual(shell.command_line, r'ShellExecute("C:\a b\x.lnk")')
        argv = executor.LaunchPlan("direct", argv=[r"C:\a b\x.exe", "two words"])
        self.assertEqual(argv.command_line, r'"C:\a b\x.exe" "two words"')
        self.assertTrue(argv.argv_exact)
        raw = executor.LaunchPlan("rundll32", argv=["rundll32.exe", r"C:\a b\x.dll,Start"],
                                  raw_command=r'rundll32.exe "C:\a b\x.dll",Start')
        self.assertEqual(raw.command_line, r'rundll32.exe "C:\a b\x.dll",Start')
        self.assertFalse(raw.argv_exact)

    def test_working_directory_is_the_folder_of_the_staged_file(self):
        self.patch_object(executor, "find_python", return_value=r"C:\Python\python.exe")
        cases = (("app.exe", "pe_exe"), ("lib.dll", "pe_dll"), ("drv.sys", "pe_driver"), ("a.ps1", "script_ps1"),
                 ("a.vbs", "script_vbs"), ("a.bat", "script_bat"), ("a.py", "script_py"), ("a.msi", "msi"),
                 ("a.reg", "reg"), ("a.lnk", "lnk"), ("a.iso", "iso"), ("a.zip", "archive"), ("a.txt", "text"))
        for name, category in cases:
            with self.subTest(name=name):
                self.assertEqual(self.plan(name, category).cwd, str(self.dir))
        nested = self.dir / "deeper level" / "x.vbs"
        self.assertEqual(executor.build_launch_plan(str(nested), "script_vbs").cwd, str(nested.parent))


class ExePlanTests(PlanTestCase):
    def test_gui_executable_is_started_directly(self):
        plan = self.plan("app.exe", "pe_exe")
        self.assertEqual((plan.method, plan.argv, plan.new_console, plan.use_shell_execute, plan.raw_command),
                         ("direct", [self.path("app.exe")], False, False, ""))
        self.assertEqual(plan.reason, "Windows executable (GUI) - started directly")
        self.assertEqual((plan.warnings, plan.unavailable), ([], ""))

    def test_console_executable_gets_a_new_console(self):
        plan = self.plan("tool.exe", "pe_exe", subsystem="console")
        self.assertTrue(plan.new_console)
        self.assertEqual(plan.reason, "Windows executable (console) - started directly")

    def test_header_details_are_read_when_not_given(self):
        path = self.write("tool.exe", pe_bytes(is64=False, subsystem=3), self.dir)
        plan = executor.build_launch_plan(str(path), "pe_exe")
        self.assertEqual((plan.reason, plan.new_console), ("Windows executable (console) - started directly", True))
        planner = executor.Planner(str(path), "pe_exe")
        self.assertEqual((planner.is_64bit, planner.is_dotnet, planner.subsystem), (False, False, "console"))
        planner = executor.Planner(str(path), "pe_exe", subsystem="GUI", is_64bit=True)
        self.assertEqual((planner.is_64bit, planner.is_dotnet, planner.subsystem), (True, False, "GUI"))

    def test_unreadable_executable_has_an_unknown_subsystem(self):
        plan = executor.build_launch_plan(self.path("missing.exe"), "pe_exe")
        self.assertEqual(plan.reason, "Windows executable (unknown subsystem) - started directly")

    def test_screensaver_gets_the_show_switch_unless_arguments_are_given(self):
        plan = self.plan("saver.scr", "pe_exe")
        self.assertEqual(plan.argv, [self.path("saver.scr"), "/S"])
        self.assertEqual(plan.reason, "screensaver (.scr) - started directly with /S (show the screensaver)")
        self.assertEqual(self.plan("saver.scr", "pe_exe", arguments="/c").argv, [self.path("saver.scr"), "/c"])

    def test_arguments_are_split_and_passed_after_the_program(self):
        plan = self.plan("app.exe", "pe_exe", arguments=' -k "two words" --path "C:\\Program Files\\x" ')
        self.assertEqual(plan.argv, [self.path("app.exe"), "-k", "two words", "--path", r"C:\Program Files\x"])
        self.assertEqual(plan.command_line, subprocess.list2cmdline(plan.argv))
        self.assertTrue(plan.command_line.startswith(f'"{self.path("app.exe")}" -k "two words"'))


class DllPlanTests(PlanTestCase):
    def test_preferred_export_names_are_chosen_in_order(self):
        names = executor.PREFERRED_EXPORTS
        for i, preferred in enumerate(names):
            with self.subTest(preferred=preferred):
                exports = ["Helper", "DllRegisterServer"] + list(reversed(names[i:]))
                plan = self.plan("lib.dll", "pe_dll", exports=exports)
                self.assertEqual((plan.method, plan.argv[1]), ("rundll32", f"{self.path('lib.dll')},{preferred}"))
                self.assertEqual(plan.reason, f"DLL export '{preferred}' (typical entry-point name) called through "
                                              "rundll32")

    def test_preferred_match_ignores_case_and_keeps_the_original_name(self):
        plan = self.plan("lib.dll", "pe_dll", exports=["dllregisterserver", "RUN", "start"])
        self.assertEqual(plan.argv[1], f"{self.path('lib.dll')},start")
        self.assertEqual(plan.warnings, ["ADAPT called the export 'start'; the DLL also exports RUN - choose another "
                                         "with the DLL export option (--export)"])

    def test_dllregisterserver_is_registered_with_regsvr32(self):
        plan = self.plan("com.dll", "pe_dll", exports=["DllCanUnloadNow", "DllGetClassObject", "DllRegisterServer",
                                                       "DllUnregisterServer"])
        self.assertEqual((plan.method, plan.argv), ("regsvr32", [self.sys32("regsvr32.exe"), "/s",
                                                                 self.path("com.dll")]))
        self.assertEqual(plan.reason, "the DLL exports DllRegisterServer - registered with regsvr32 /s")

    def test_dllinstall_is_called_through_regsvr32_install(self):
        plan = self.plan("inst.dll", "pe_dll", exports=["DllInstall"])
        self.assertEqual((plan.method, plan.argv), ("regsvr32-install", [self.sys32("regsvr32.exe"), "/s", "/n", "/i",
                                                                         self.path("inst.dll")]))
        self.assertEqual(plan.reason, "the DLL exports DllInstall - called through regsvr32 /s /n /i")
        self.assertEqual(self.plan("inst.dll", "pe_dll", exports=["DllInstall"], arguments="user x").argv[3],
                         "/i:user x")
        self.assertEqual(self.plan("both.dll", "pe_dll", exports=["DllInstall", "DllRegisterServer"]).method,
                         "regsvr32")

    def test_control_panel_items(self):
        rundll32 = self.sys32("rundll32.exe")
        for name, exports in (("applet.dll", ["CPlApplet"]), ("applet.cpl", []), ("applet.cpl", ["Start"])):
            with self.subTest(name=name, exports=exports):
                plan = self.plan(name, "pe_dll", exports=exports or None)
                self.assertEqual(plan.method, "control")
                self.assertEqual(plan.argv, [rundll32, "shell32.dll,Control_RunDLL", self.path(name)])
                self.assertEqual(plan.raw_command, f'"{rundll32}" shell32.dll,Control_RunDLL "{self.path(name)}"')
                self.assertEqual(plan.reason, "Control Panel item - opened through shell32 Control_RunDLL (calls "
                                              "CPlApplet)")
        self.assertEqual(self.plan("applet.dll", "pe_dll", exports=["CPlApplet", "Start"]).method, "rundll32")

    def test_com_controls_are_registered(self):
        for ext in (".ocx", ".ax"):
            with self.subTest(ext=ext):
                plan = self.plan("ctl" + ext, "pe_dll", exports=["Start", "DllRegisterServer"])
                self.assertEqual(plan.method, "regsvr32")
                self.assertEqual(plan.reason, f"COM control ({ext}) - registered with regsvr32 /s (calls "
                                              "DllRegisterServer)")

    def test_plumbing_only_exports_call_the_first_exported_name(self):
        plan = self.plan("lib.dll", "pe_dll", exports=["DllGetClassObject", "DllCanUnloadNow"])
        self.assertEqual((plan.method, plan.argv[1]), ("rundll32", f"{self.path('lib.dll')},DllGetClassObject"))
        self.assertEqual(plan.reason, "DLL export 'DllGetClassObject' (first exported name) called through rundll32")
        self.assertEqual(plan.warnings, ["ADAPT called the export 'DllGetClassObject'; the DLL also exports "
                                         "DllCanUnloadNow - choose another with the DLL export option (--export)"])

    def test_export_whose_name_suggests_an_entry_point(self):
        plan = self.plan("lib.dll", "pe_dll", exports=["Helper", "?mangled@@YAXXZ", "MyRunner"])
        self.assertEqual(plan.reason, "DLL export 'MyRunner' (its name suggests an entry point) called through "
                                      "rundll32")
        self.assertIn("the DLL also exports Helper -", plan.warnings[0])

    def test_first_usable_export_and_ordinals(self):
        plan = self.plan("lib.dll", "pe_dll", exports=["?x@@YAXXZ", "Alpha", "Beta"])
        self.assertEqual(plan.reason, "DLL export 'Alpha' (first exported function) called through rundll32")
        plan = self.plan("lib.dll", "pe_dll", exports=["#1", "#2"])
        self.assertEqual(plan.argv[1], f"{self.path('lib.dll')},#1")
        self.assertEqual(plan.reason, "DLL export '#1' (the DLL exports by ordinal only) called through rundll32")
        self.assertIn("the DLL also exports #2", plan.warnings[0])

    def test_choose_dll_export_results(self):
        cases = ((["Go", "Init"], ("Init", "typical entry-point name", ["Go"])),
                 (["Exec.Sub", "doLoad"], ("doLoad", "its name suggests an entry point", [])),
                 (["@a", "#3"], ("@a", "first exported name", [])),
                 ([], ("", "", [])))
        for exports, expected in cases:
            with self.subTest(exports=exports):
                self.assertEqual(executor.choose_dll_export(exports), expected)

    def test_dll_without_exports_is_loaded_for_its_dllmain(self):
        plan = self.plan("lib.dll", "pe_dll", exports=[])
        self.read_exports.assert_called_once_with(self.path("lib.dll"))
        self.assertEqual((plan.method, plan.argv[1]), ("rundll32", f"{self.path('lib.dll')},#1"))
        self.assertEqual(plan.reason, "the DLL has no exports - loaded through rundll32 (its DllMain runs)")
        self.assertEqual(plan.warnings, ["The DLL has no exports: DllMain runs when rundll32 loads it, then rundll32 "
                                         "reports the missing entry point. A loader program from the same folder "
                                         "may be needed."])

    def test_exports_are_read_from_the_file_when_not_given(self):
        self.read_exports.return_value = ["Start"]
        plan = self.plan("lib.dll", "pe_dll")
        self.read_exports.assert_called_once_with(self.path("lib.dll"))
        self.assertEqual(plan.argv[1], f"{self.path('lib.dll')},Start")

    def test_explicit_dll_export_wins_without_reading_exports(self):
        plan = self.plan("lib.dll", "pe_dll", dll_export="  MyFunc ")
        self.read_exports.assert_not_called()
        self.assertEqual((plan.method, plan.argv[1]), ("rundll32", f"{self.path('lib.dll')},MyFunc"))
        self.assertEqual(plan.reason, "DLL export 'MyFunc' (chosen by the user) called through rundll32")
        self.assertEqual(self.plan("lib.dll", "pe_dll", exports=["DllRegisterServer"], dll_export="X").method,
                         "rundll32")

    def test_rundll32_raw_command_line_and_arguments(self):
        rundll32 = self.sys32("rundll32.exe")
        plan = self.plan("lib.dll", "pe_dll", exports=["Start"], arguments='-x "a b"')
        self.assertEqual(plan.argv, [rundll32, f"{self.path('lib.dll')},Start", "-x", "a b"])
        self.assertEqual(plan.raw_command, f'"{rundll32}" "{self.path("lib.dll")}",Start -x "a b"')
        self.assertEqual(plan.command_line, plan.raw_command)
        self.assertFalse(plan.argv_exact)
        plain = executor.build_launch_plan(str(self.tmp / "lib.dll"), "pe_dll", exports=["Start"], subsystem="GUI",
                                           is_64bit=True, is_dotnet=False)
        self.assertEqual(plain.raw_command, f'"{rundll32}" {self.tmp / "lib.dll"},Start')
        self.assertTrue(plain.argv_exact)

    def test_dotnet_assembly_without_exports(self):
        plan = self.plan("asm.dll", "pe_dll", is_dotnet=True)
        ps = executor._bin(executor.POWERSHELL_SUBPATH)
        self.assertEqual(plan.method, "dotnet")
        self.assertEqual(plan.argv[:5], [ps, "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command"])
        self.assertTrue(plan.new_console)
        self.assertEqual(plan.reason, ".NET assembly - loaded with Assembly.LoadFrom in PowerShell, its entry point "
                                      "(or a static Main/Run/Start method) invoked")
        script = plan.argv[5]
        self.assertIn(f"[Reflection.Assembly]::LoadFrom('{self.path('asm.dll')}')", script)
        self.assertIn("$want = '';", script)
        self.assertIn("$userArgs = [string[]]@();", script)
        self.assertNotIn('"', script)
        self.assertEqual(plan.warnings, [])

    def test_dotnet_powershell_bitness(self):
        native = self.sys32(os.path.join("WindowsPowerShell", "v1.0", "powershell.exe"))
        wow = self.wow64(os.path.join("WindowsPowerShell", "v1.0", "powershell.exe"))
        for is64, flags, expected in ((False, 0x1, native), (False, 0x3, wow), (False, None, wow),
                                      (True, 0x3, native)):
            with self.subTest(is64=is64, flags=flags):
                with mock.patch.object(executor, "_clr_flags", return_value=flags):
                    plan = self.plan("asm.dll", "pe_dll", is_dotnet=True, is_64bit=is64)
                self.assertEqual(plan.argv[0], expected)

    def test_dotnet_script_escapes_the_path_and_passes_arguments(self):
        folder = self.tmp / "it's here"
        plan = executor.build_launch_plan(str(folder / "asm.dll"), "pe_dll", arguments="alpha \"b c\" it's it\u2019s",
                                          subsystem="GUI", is_64bit=True, is_dotnet=True)
        script = plan.argv[5]
        self.assertIn("LoadFrom('" + str(folder).replace("'", "''") + "\\asm.dll')", script)
        self.assertIn("$userArgs = [string[]]@('alpha','b c','it''s','it\u2019\u2019s');", script)
        self.assertNotIn('"', script)

    def test_dotnet_core_assemblies_get_a_warning(self):
        self.write("core.dll", pe_bytes(dll=True, clr=True) + b"System.Runtime\x00", self.dir)
        self.write("fx.dll", pe_bytes(dll=True, clr=True) + b"System.Runtime\x00mscorlib\x00", self.dir)
        self.assertEqual(self.plan("core.dll", "pe_dll", is_dotnet=True).warnings,
                         ["The assembly seems to target .NET Core / .NET 5+, which Windows PowerShell (.NET Framework) "
                          "may not be able to load."])
        self.assertEqual(self.plan("fx.dll", "pe_dll", is_dotnet=True).warnings, [])

    def test_dotnet_dll_with_named_exports_uses_rundll32(self):
        self.assertEqual(self.plan("mixed.dll", "pe_dll", is_dotnet=True, exports=["Start"]).method, "rundll32")

    def test_explicit_dotnet_method_invokes_the_chosen_method(self):
        plan = self.plan("asm.dll", "pe_dll", "dotnet", is_dotnet=True, dll_export="Ns.Program.Main")
        self.assertEqual(plan.reason, "execution method 'dotnet' chosen by the user: .NET assembly - loaded with "
                                      "Assembly.LoadFrom in PowerShell, 'Ns.Program.Main' invoked")
        self.assertIn("$want = 'Ns.Program.Main';", plan.argv[5])

    # Regression: Planner.dll_auto() handled dll_export before checking is_dotnet, so a .NET DLL without native
    # exports and a method chosen with the DLL export option (documented for .NET: "DLL export to call (rundll32 /
    # dotnet method / INF section)") was planned as "rundll32 asm.dll,Ns.Program.Main", which cannot load an
    # IL-only assembly. Expected the "dotnet" method invoking 'Ns.Program.Main'.
    def test_auto_dotnet_dll_with_a_chosen_method_uses_dotnet(self):
        plan = self.plan("asm.dll", "pe_dll", is_dotnet=True, exports=[], dll_export="Ns.Program.Main")
        self.assertEqual(plan.method, "dotnet")


INF_TEXT = ('[Version]\r\nSignature="$Windows NT$"\r\n\r\n[DefaultInstall]\r\nCopyFiles=Files\r\n\r\n'
            '[Files]\r\npayload.dll\r\n')


class ScriptPlanTests(PlanTestCase):
    def test_powershell_script_runs_with_file(self):
        plan = self.plan("a.ps1", "script_ps1", arguments="-x 1")
        self.assertEqual(plan.argv, [executor.POWERSHELL, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
                                     self.path("a.ps1"), "-x", "1"])
        self.assertEqual(executor.POWERSHELL, self.sys32(os.path.join("WindowsPowerShell", "v1.0", "powershell.exe")))
        self.assertEqual((plan.method, plan.new_console, plan.reason),
                         ("powershell", True, "PowerShell script run with powershell -File"))

    def test_powershell_modules_are_imported(self):
        for path in (self.dir / "mod.psm1", self.dir / "mod.psd1", self.tmp / "it's" / "MOD.PSM1"):
            with self.subTest(path=path.name):
                plan = executor.build_launch_plan(str(path), "script_ps1")
                quoted = str(path).replace("'", "''")
                self.assertEqual(plan.argv, [executor.POWERSHELL, "-NoProfile", "-ExecutionPolicy", "Bypass",
                                             "-Command", f"Import-Module -Force '{quoted}'"])
                self.assertEqual((plan.method, plan.reason),
                                 ("import-module", "PowerShell module - imported with Import-Module (runs its code)"))

    def test_windows_script_host_engine_flag_depends_on_the_extension(self):
        cases = (("a.vbs", "script_vbs", []), ("a.vbe", "script_vbs", []), ("a.js", "script_js", []),
                 ("a.jse", "script_js", []), ("a.wsf", "script_wsf", []), ("a.txt", "script_wsf", []),
                 ("a.wsh", "script_wsf", []), ("7f7f7f", "script_vbs", ["//E:vbscript"]),
                 ("7f7f7f", "script_js", ["//E:jscript"]), ("a.txt", "script_js", ["//E:jscript"]),
                 ("a.VBS", "script_js", []))
        for name, category, flags in cases:
            with self.subTest(name=name, category=category):
                plan = self.plan(name, category, arguments="one")
                self.assertEqual(plan.method, "wscript")
                self.assertEqual(plan.argv, [self.sys32("wscript.exe")] + flags + [self.path(name), "one"])
                self.assertFalse(plan.new_console)
                self.assertEqual(plan.reason, f"{filetypes.CATEGORIES[category]} run by Windows Script Host (wscript)")

    def test_cscript_runs_in_a_console(self):
        plan = self.plan("7f7f7f", "script_js", "cscript", arguments="1 2")
        self.assertEqual(plan.argv, [self.sys32("cscript.exe"), "//nologo", "//E:jscript", self.path("7f7f7f"), "1",
                                     "2"])
        self.assertTrue(plan.new_console)
        self.assertEqual(plan.reason, "execution method 'cscript' chosen by the user: JScript / JavaScript run by "
                                      "Windows Script Host (cscript)")

    def test_batch_files_run_with_cmd(self):
        for name in ("a.bat", "a.cmd"):
            with self.subTest(name=name):
                plan = self.plan(name, "script_bat", arguments='"x y"')
                self.assertEqual(plan.argv, [self.sys32("cmd.exe"), "/c", self.path(name), "x y"])
                self.assertEqual((plan.method, plan.new_console, plan.reason), ("cmd", True, "batch file run by cmd /c"))

    def test_html_application_runs_with_mshta(self):
        plan = self.plan("a.hta", "script_hta", arguments="z")
        self.assertEqual(plan.argv, [self.sys32("mshta.exe"), self.path("a.hta"), "z"])
        self.assertEqual((plan.method, plan.reason), ("mshta", "HTML application run by mshta"))

    def test_scriptlet_runs_through_regsvr32_and_scrobj(self):
        plan = self.plan("a.sct", "script_sct", arguments="ignored")
        self.assertEqual(plan.argv, [self.sys32("regsvr32.exe"), "/s", "/n", "/u", f"/i:{self.path('a.sct')}",
                                     "scrobj.dll"])
        self.assertEqual((plan.method, plan.reason), ("sct", "scriptlet - run through regsvr32 /i:<file> scrobj.dll "
                                                             "(its registration script runs)"))

    def test_python_scripts_need_an_interpreter(self):
        with mock.patch.object(executor, "find_python", return_value=r"C:\Py\python.exe"):
            plan = self.plan("a.py", "script_py", arguments="-v")
        self.assertEqual((plan.method, plan.argv, plan.new_console, plan.unavailable),
                         ("python", [r"C:\Py\python.exe", self.path("a.py"), "-v"], True, ""))
        self.assertEqual(plan.reason, "Python script run by the Python interpreter")
        with mock.patch.object(executor, "find_python", return_value=""):
            plan = self.plan("a.py", "script_py")
        message = ("Python is not installed in the analysis environment - install it in the analysis VM to run "
                   "Python scripts")
        self.assertEqual((plan.method, plan.argv, plan.unavailable, plan.reason), ("python", [], message, message))

    def test_jar_files_need_java(self):
        with mock.patch.object(executor, "find_java", return_value=r"C:\Java\bin\java.exe"):
            plan = self.plan("a.jar", "jar", arguments="x")
        self.assertEqual(plan.argv, [r"C:\Java\bin\java.exe", "-jar", self.path("a.jar"), "x"])
        self.assertEqual((plan.method, plan.reason), ("java", "Java archive run with java -jar"))
        with mock.patch.object(executor, "find_java", return_value=""):
            plan = self.plan("a.jar", "jar")
        self.assertEqual(plan.unavailable, "Java is not installed in the analysis environment - install a Java runtime "
                                           "in the analysis VM to run JAR files")

    def test_find_python_prefers_the_launcher_and_skips_store_aliases(self):
        launcher = self.win / "py.exe"
        launcher.write_bytes(b"MZ")
        self.assertEqual(executor.find_python(), str(launcher))
        launcher.unlink()
        found = {"python.exe": r"C:\Users\u\AppData\Local\Microsoft\WindowsApps\python.exe",
                 "python3.exe": r"C:\Python313\python3.exe"}
        with mock.patch.object(executor.shutil, "which", side_effect=found.get):
            self.assertEqual(executor.find_python(), r"C:\Python313\python3.exe")
        with mock.patch.object(executor.shutil, "which", return_value=r"C:\x\WindowsApps\python.exe"):
            self.assertEqual(executor.find_python(), "")

    def test_find_java_uses_java_home_then_the_path(self):
        home = self.tmp / "jdk"
        self.write("java.exe", b"MZ", home / "bin")
        with mock.patch.dict(os.environ, {"JAVA_HOME": str(home)}):
            self.assertEqual(executor.find_java(), str(home / "bin" / "java.exe"))
        with mock.patch.dict(os.environ, {"JAVA_HOME": str(self.tmp / "nojdk")}):
            with mock.patch.object(executor.shutil, "which", return_value=r"C:\Java\bin\java.exe"):
                self.assertEqual(executor.find_java(), r"C:\Java\bin\java.exe")
            with mock.patch.object(executor.shutil, "which", return_value=r"C:\x\WindowsApps\java.exe"):
                self.assertEqual(executor.find_java(), "")


class InstallerPlanTests(PlanTestCase):
    def test_msi_is_installed_silently(self):
        plan = self.plan("setup.msi", "msi", arguments="TARGETDIR=C:\\x")
        self.assertEqual(plan.argv, [self.sys32("msiexec.exe"), "/i", self.path("setup.msi"), "/qn", "TARGETDIR=C:\\x"])
        self.assertEqual((plan.method, plan.reason),
                         ("msiexec", "Windows Installer package installed silently (msiexec /i /qn)"))

    def test_msp_patch_is_applied(self):
        for name in ("fix.msp", "FIX.MSP"):
            with self.subTest(name=name):
                plan = self.plan(name, "msi")
                self.assertEqual(plan.argv, [self.sys32("msiexec.exe"), "/p", self.path(name), "/qn"])
                self.assertEqual((plan.method, plan.reason),
                                 ("msiexec-patch", "Windows Installer patch applied silently (msiexec /p /qn)"))

    def test_registry_file_is_imported_without_arguments(self):
        plan = self.plan("a.reg", "reg", arguments="/f")
        self.assertEqual(plan.argv, [self.sys32("reg.exe"), "import", self.path("a.reg")])
        self.assertEqual((plan.method, plan.reason), ("reg", "registry file imported with reg import"))

    def test_inf_default_install_with_setupapi(self):
        plan = self.plan("drv.inf", "inf", data=INF_TEXT)
        rundll32, path = self.sys32("rundll32.exe"), self.path("drv.inf")
        self.assertEqual(plan.argv, [rundll32, "setupapi.dll,InstallHinfSection", "DefaultInstall", "128", path])
        self.assertEqual(plan.raw_command, f'"{rundll32}" setupapi.dll,InstallHinfSection DefaultInstall 128 "{path}"')
        self.assertTrue(plan.argv_exact)
        self.assertEqual(plan.reason, "INF file - section [DefaultInstall] (default install section) installed with "
                                      "setupapi InstallHinfSection")
        self.assertEqual((plan.method, plan.warnings), ("inf", []))

    def test_inf_section_chosen_with_the_dll_export_option(self):
        plan = self.plan("drv.inf", "inf", data=INF_TEXT, dll_export="Files")
        self.assertEqual(plan.argv[2], "Files")
        self.assertIn("section [Files] (chosen by the user)", plan.reason)
        self.assertEqual(plan.warnings, [])

    def test_inf_default_install_variants(self):
        cases = (("[DefaultInstall.NTamd64]\r\nCopyFiles=F\r\n[DefaultInstall]\r\n", "DefaultInstall"),
                 ("[DefaultInstall.NTamd64]\r\nCopyFiles=F\r\n", "DefaultInstall.NTamd64"),
                 ("[DefaultInstall.Services]\r\nAddService=x\r\n", "DefaultInstall.Services"))
        for body, section in cases:
            with self.subTest(section=section):
                plan = self.plan("a.inf", "inf", data='[Version]\r\nSignature="$Windows NT$"\r\n' + body)
                self.assertEqual(plan.argv[2], section)
                self.assertIn("(default install section)", plan.reason)
                self.assertEqual(plan.warnings, [])

    def test_inf_without_default_install_uses_the_first_install_section(self):
        text = '[Version]\r\nSignature="$Windows NT$"\r\n[Uninstall.Section]\r\nX=1\r\n[Product.Install]\r\nY=2\r\n'
        plan = self.plan("a.inf", "inf", data=text)
        self.assertEqual(plan.argv[2], "Product.Install")
        self.assertIn("section [Product.Install] (first install section (no DefaultInstall))", plan.reason)
        self.assertEqual(plan.warnings, ["The INF file has no DefaultInstall section; ADAPT installs [Product.Install]. "
                                         "Choose another section with the DLL export option (--export)."])

    def test_inf_without_any_install_section(self):
        plan = self.plan("a.inf", "inf", data='[Version]\r\nSignature="$Windows NT$"\r\n[Strings]\r\nA="b"\r\n')
        self.assertEqual(plan.argv[2], "DefaultInstall")
        self.assertIn("(no install section found)", plan.reason)
        self.assertEqual(len(plan.warnings), 1)

    def test_advanced_inf_uses_advpack(self):
        rundll32, path = self.sys32("rundll32.exe"), self.path("a.inf")
        cases = (('[Version]\r\nSignature="$Windows NT$"\r\n[DefaultInstall]\r\nPerUserSection=UserData\r\n'
                  '[UserData]\r\nDisplayName="ADAPT test"\r\n'),
                 '[Version]\r\nSignature="$CHICAGO$"\r\nAdvancedINF=2.5\r\n[DefaultInstall]\r\nCopyFiles=F\r\n')
        for text in cases:
            with self.subTest(text=text[40:70]):
                plan = self.plan("a.inf", "inf", data=text)
                self.assertEqual(plan.argv, [rundll32, "advpack.dll,LaunchINFSection", f"{path},DefaultInstall,1,"])
                self.assertEqual(plan.raw_command, f'"{rundll32}" advpack.dll,LaunchINFSection "{path}",DefaultInstall,1,')
                self.assertEqual(plan.reason, "INF file - section [DefaultInstall] (default install section) installed "
                                              "with advpack LaunchINFSection (it uses advanced INF directives)")

    def test_inf_sections_parsing(self):
        path = self.write("u16.inf", utf16('[Version]\r\nSignature="$Windows NT$"\r\n[DefaultInstall]\r\nA=1\r\n'
                                           '[defaultinstall]\r\nB=2\r\n'), self.dir)
        sections = executor.inf_sections(str(path))
        self.assertEqual(sorted(sections), ["defaultinstall", "version"])
        name, body = sections["defaultinstall"]
        self.assertEqual(name, "DefaultInstall")
        self.assertIn("A=1", body)
        self.assertNotIn("B=2", body)
        self.assertEqual(executor.inf_sections(str(self.dir / "missing.inf")), {})
        self.assertEqual(self.plan("u16.inf", "inf").argv[2], "DefaultInstall")

    def test_cmstp_on_request(self):
        plan = self.plan("a.inf", "inf", "cmstp", data=INF_TEXT)
        self.assertEqual(plan.argv, [self.sys32("cmstp.exe"), "/ni", "/s", self.path("a.inf")])
        self.assertEqual(plan.reason, "execution method 'cmstp' chosen by the user: INF file installed with cmstp /ni /s")

    def test_compiled_help_opens_with_hh(self):
        plan = self.plan("help.chm", "chm")
        self.assertEqual(plan.argv, [str(self.win / "hh.exe"), self.path("help.chm")])
        self.assertEqual((plan.method, plan.reason), ("hh", "compiled help file opened with hh.exe"))
        (self.win / "hh.exe").unlink()
        self.assertEqual(self.plan("help.chm", "chm").argv[0], self.sys32("hh.exe"))


class ShellDocumentPlanTests(PlanTestCase):
    DOCUMENTS = (("a.doc", "office_ole"), ("a.xlsm", "office_ooxml"), ("a.rtf", "rtf"), ("a.pdf", "pdf"),
                 ("a.one", "onenote"))

    def test_shortcuts_and_html_open_with_their_handler(self):
        for name, category in (("a.lnk", "lnk"), ("a.url", "url"), ("a.html", "html")):
            with self.subTest(name=name):
                plan = self.plan(name, category, arguments=" -x ")
                self.assertEqual((plan.method, plan.use_shell_execute, plan.shell_target, plan.shell_params,
                                  plan.argv), ("shell", True, self.path(name), "-x", []))
                self.assertEqual(plan.reason, "opened with its registered handler (ShellExecute)")
                self.assertEqual(plan.command_line, f'ShellExecute("{self.path(name)}", -x)')

    def test_documents_open_with_a_registered_handler(self):
        handler = self.patch_object(executor, "_has_handler", return_value=True)
        for name, category in self.DOCUMENTS:
            with self.subTest(name=name):
                plan = self.plan(name, category)
                handler.assert_called_with(Path(name).suffix)
                self.assertEqual((plan.method, plan.use_shell_execute, plan.unavailable), ("shell", True, ""))
                self.assertEqual(plan.reason, f"{filetypes.CATEGORIES[category]} - opened with its registered handler")

    def test_documents_without_a_handler_are_unavailable(self):
        self.patch_object(executor, "_has_handler", return_value=False)
        plan = self.plan("a.docx", "office_ooxml")
        message = ("no program to open .docx files is installed in the analysis environment (Windows Sandbox has no "
                   "Microsoft Office) - install the viewer in the analysis VM, or rely on the static analysis")
        self.assertEqual((plan.method, plan.unavailable, plan.reason), ("shell", message, message))

    def test_hash_named_document_asks_for_the_canonical_extension(self):
        handler = self.patch_object(executor, "_has_handler", return_value=True)
        for category, ext in (("office_ole", ".doc"), ("office_ooxml", ".docx"), ("pdf", ".pdf"), ("onenote", ".one"),
                              ("rtf", ".rtf")):
            with self.subTest(category=category):
                self.plan("a1b2c3", category)
                handler.assert_called_with(ext)

    def test_text_and_unknown_files_fall_back_to_their_handler(self):
        for category, label in (("text", "Text file"), ("unknown", "Unknown")):
            with self.subTest(category=category):
                plan = self.plan("data.bin", category)
                self.assertEqual((plan.method, plan.shell_target), ("shell", self.path("data.bin")))
                self.assertEqual(plan.reason, f"{label} - no specific launch method, opened with its registered handler")

    def test_has_handler_without_an_extension(self):
        self.assertTrue(executor._has_handler(""))


class UnsupportedContainerPlanTests(PlanTestCase):
    def test_unsupported_categories_are_not_executed(self):
        for name, category in (("drv.sys", "pe_driver"), ("a.elf", "elf"), ("a.macho", "macho")):
            with self.subTest(category=category):
                plan = self.plan(name, category, arguments="x")
                reason = executor.UNSUPPORTED_REASONS[category]
                self.assertEqual((plan.method, plan.argv, plan.unavailable, plan.reason), ("none", [], reason, reason))

    def test_archives_are_not_executed(self):
        for name in ("a.zip", "a.rar", "a.7z"):
            with self.subTest(name=name):
                plan = self.plan(name, "archive")
                self.assertEqual((plan.method, plan.unavailable, plan.reason),
                                 ("none", executor.ARCHIVE_REASON, executor.ARCHIVE_REASON))
        self.assertIn("bundle.expand_archives", executor.ARCHIVE_REASON)

    def test_disk_images_are_mounted_first(self):
        for name in ("a.iso", "a.img", "a.vhd", "a.vhdx", "9a9a9a9a"):
            with self.subTest(name=name):
                plan = self.plan(name, "iso", arguments="x")
                self.assertEqual((plan.method, plan.argv, plan.use_shell_execute, plan.unavailable),
                                 ("mount", [], False, ""))
                self.assertEqual(plan.reason, "disk image - mounted like a double-click does, then the entry inside "
                                              "is launched")

    def test_unsupported_reason(self):
        self.assertEqual(executor.unsupported_reason("pe_driver"), executor.UNSUPPORTED_REASONS["pe_driver"])
        self.assertEqual(executor.unsupported_reason("archive"), executor.ARCHIVE_REASON)
        self.assertEqual(executor.unsupported_reason("iso"), "")
        self.assertEqual(executor.unsupported_reason("pe_exe"), "")
        self.assertEqual(executor.unsupported_reason("text"),
                         "sample category 'text' is not executable (choose an execution method to force)")
        self.assertEqual(executor.unsupported_reason("elf", method="shell"), "")


class ExplicitMethodTests(PlanTestCase):
    CASES = {
        "direct": ("app.exe", "pe_exe", {}), "shell": ("app.exe", "pe_exe", {}),
        "rundll32": ("lib.dll", "pe_dll", {"exports": ["Start"]}), "regsvr32": ("lib.dll", "pe_dll", {}),
        "regsvr32-install": ("lib.dll", "pe_dll", {}), "control": ("lib.dll", "pe_dll", {}),
        "dotnet": ("lib.dll", "pe_dll", {"is_dotnet": True}), "powershell": ("a.ps1", "script_ps1", {}),
        "import-module": ("a.ps1", "script_ps1", {}), "wscript": ("a.vbs", "script_vbs", {}),
        "cscript": ("a.vbs", "script_vbs", {}), "cmd": ("a.bat", "script_bat", {}), "mshta": ("a.hta", "script_hta", {}),
        "sct": ("a.sct", "script_sct", {}), "msiexec": ("a.msi", "msi", {}), "msiexec-patch": ("a.msi", "msi", {}),
        "reg": ("a.reg", "reg", {}), "inf": ("a.inf", "inf", {}), "cmstp": ("a.inf", "inf", {}),
        "hh": ("a.chm", "chm", {}), "python": ("a.py", "script_py", {}), "java": ("a.jar", "jar", {}),
        "mount": ("a.iso", "iso", {}),
    }

    def setUp(self) -> None:
        super().setUp()
        self.patch_object(executor, "find_python", return_value=r"C:\Py\python.exe")
        self.patch_object(executor, "find_java", return_value=r"C:\Java\bin\java.exe")
        self.write("a.inf", INF_TEXT, self.dir)

    def test_every_method_builds_a_plan_named_after_it(self):
        self.assertEqual(set(self.CASES), set(executor.METHODS) - {"auto"})
        for method, (name, category, kwargs) in self.CASES.items():
            with self.subTest(method=method):
                plan = self.plan(name, category, method, **kwargs)
                self.assertEqual(plan.method, method)
                self.assertTrue(plan.reason.startswith(f"execution method '{method}' chosen by the user: "), plan.reason)
                self.assertEqual(plan.unavailable, "")
                self.assertEqual(plan.cwd, str(self.dir))

    def test_explicit_methods_override_the_automatic_choice(self):
        self.assertEqual(self.plan("app.exe", "pe_exe", "shell").shell_target, self.path("app.exe"))
        self.assertEqual(self.plan("a.vbs", "script_vbs", "cscript").argv[:2], [self.sys32("cscript.exe"), "//nologo"])
        plan = self.plan("com.dll", "pe_dll", "rundll32", exports=["DllRegisterServer"])
        self.assertEqual(plan.argv[1], f"{self.path('com.dll')},DllRegisterServer")
        self.assertEqual(plan.reason, "execution method 'rundll32' chosen by the user: DLL export 'DllRegisterServer' "
                                      "called through rundll32")
        plan = self.plan("notes.txt", "text", "powershell")
        self.assertEqual((plan.method, plan.argv[-1]), ("powershell", self.path("notes.txt")))
        plan = self.plan("a.elf", "elf", "direct")
        self.assertEqual((plan.method, plan.unavailable, plan.argv), ("direct", "", [self.path("a.elf")]))

    def test_method_names_are_normalized(self):
        self.assertEqual(self.plan("a.vbs", "script_vbs", " CSCRIPT ").method, "cscript")
        for method in (None, "", "AUTO", " auto "):
            with self.subTest(method=method):
                plan = self.plan("a.vbs", "script_vbs", method)
                self.assertEqual((plan.method, plan.reason), ("wscript", "VBScript run by Windows Script Host (wscript)"))

    def test_unknown_method_falls_back_to_the_file_type(self):
        plan = self.plan("a.vbs", "script_vbs", "bogus")
        self.assertEqual(plan.method, "wscript")
        self.assertEqual(plan.warnings, ["unknown execution method 'bogus' - the method was chosen from the file type"])
        self.assertEqual(plan.reason, "execution method 'bogus' chosen by the user: VBScript run by Windows Script Host "
                                      "(wscript)")


# ----------------------------------------------------------------------------------------------- staging
class StagedNameTests(TempTestCase):
    def test_automatic_staging_names(self):
        cases = (("abc", "pe_exe", "abc.exe"), ("abc.bin", "pe_exe", "abc.bin"), ("abc", "pe_dll", "abc.dll"),
                 ("abc.cpl", "pe_dll", "abc.cpl"), ("abc.ocx", "pe_dll", "abc.ocx"), ("abc", "script_ps1", "abc.ps1"),
                 ("abc.txt", "script_ps1", "abc.txt.ps1"), ("abc.psm1", "script_ps1", "abc.psm1"),
                 ("abc.PSD1", "script_ps1", "abc.PSD1"), ("abc", "script_vbs", "abc.vbs"),
                 ("abc.txt", "script_vbs", "abc.txt"), ("abc", "script_bat", "abc.bat"),
                 ("abc.cmd", "script_bat", "abc.cmd"), ("abc.txt", "script_bat", "abc.txt.bat"),
                 ("abc", "script_wsf", "abc.wsf"), ("abc.xml", "script_wsf", "abc.xml.wsf"),
                 ("abc.wsh", "script_wsf", "abc.wsh"), ("abc", "chm", "abc.chm"), ("abc", "lnk", "abc.lnk"),
                 ("page", "html", "page.html"), ("page.htm", "html", "page.htm"), ("page.svg", "html", "page.svg"),
                 ("letter.doc", "rtf", "letter.doc"), ("abc.bin", "pdf", "abc.bin.pdf"), ("abc.msp", "msi", "abc.msp"),
                 ("abc.img", "iso", "abc.img"), ("abc.vhdx", "iso", "abc.vhdx"), ("abc.bin", "iso", "abc.bin.iso"),
                 ("abc", "pe_driver", "abc"), ("abc", "elf", "abc"), ("abc", "archive", "abc"), ("abc", "text", "abc"),
                 ("abc", "unknown", "abc"), ("abc.sys", "pe_driver", "abc.sys"))
        for name, category, expected in cases:
            with self.subTest(name=name, category=category):
                self.assertEqual(executor.staged_name(name, category), expected)

    def test_hash_named_samples_get_the_canonical_extension(self):
        for category, ext in executor.CANONICAL_EXTENSIONS.items():
            with self.subTest(category=category):
                self.assertEqual(executor.staged_name("0123456789abcdef", category), "0123456789abcdef" + ext)

    def test_explicit_methods_decide_the_extension(self):
        cases = (("abc", "pe_exe", "rundll32", "abc.dll"), ("abc.dll", "pe_dll", "control", "abc.dll.cpl"),
                 ("notes.txt", "text", "powershell", "notes.txt.ps1"), ("abc", "pe_exe", "shell", "abc.exe"),
                 ("x.bat", "script_bat", "cmd", "x.bat"), ("abc", "script_ps1", "import-module", "abc.psm1"),
                 ("abc.ps1", "script_ps1", "import-module", "abc.ps1"), ("abc", "script_vbs", "cscript", "abc.vbs"),
                 ("abc", "pe_dll", "direct", "abc.exe"), ("abc", "script_js", " WSCRIPT ", "abc.js"),
                 ("abc", "script_wsf", "cscript", "abc.wsf"), ("abc", "pe_exe", None, "abc.exe"),
                 ("abc", "office_ole", "shell", "abc.doc"))
        for name, category, method, expected in cases:
            with self.subTest(name=name, method=method):
                self.assertEqual(executor.staged_name(name, category, method), expected)

    def test_office_documents_get_the_extension_of_their_content(self):
        def ooxml(name: str, *members: str) -> Path:
            path = self.tmp / name
            with zipfile.ZipFile(path, "w") as zf:
                for member in members:
                    zf.writestr(member, "x")
            return path

        cases = ((ooxml("w", "[Content_Types].xml", "word/document.xml"), "office_ooxml", ".docx"),
                 (ooxml("x", "xl/workbook.xml", "xl/vbaProject.bin"), "office_ooxml", ".xlsm"),
                 (ooxml("p", "ppt/presentation.xml"), "office_ooxml", ".pptx"),
                 (ooxml("o", "other.xml"), "office_ooxml", ".docx"),
                 (self.write("ole_x", ole_bytes("Workbook".encode("utf-16-le"))), "office_ole", ".xls"),
                 (self.write("ole_p", ole_bytes("PowerPoint Document".encode("utf-16-le"))), "office_ole", ".ppt"),
                 (self.write("ole_w", ole_bytes("WordDocument".encode("utf-16-le"))), "office_ole", ".doc"),
                 (self.write("ole_n", ole_bytes()), "office_ole", ".doc"),
                 (self.tmp / "missing", "office_ooxml", ".docx"))
        for path, category, ext in cases:
            with self.subTest(path=path.name):
                self.assertEqual(executor.staged_name("abc", category, path=str(path)), "abc" + ext)
                self.assertEqual(executor.staged_name("abc.bin", category, path=str(path)), "abc.bin" + ext)
        self.assertEqual(executor.staged_name("report.doc", "office_ole", path=str(self.tmp / "ole_x")), "report.doc")

    def test_disk_image_names_follow_the_image_content(self):
        vhdx, vhd = self.write("v1", vhdx_bytes()), self.write("v2", fixed_vhd_bytes())
        iso, other = self.write("v3", iso_bytes()), self.write("v4", noise())
        cases = (("abc", vhdx, "abc.vhdx"), ("abc", vhd, "abc.vhd"), ("abc", iso, "abc.iso"), ("abc", other, "abc.iso"),
                 ("disk.img", iso, "disk.img"), ("disk.iso", vhdx, "disk.iso.vhdx"), ("disk.vhd", other, "disk.vhd"),
                 ("disk.VHD", vhd, "disk.VHD"))
        for name, path, expected in cases:
            with self.subTest(name=name, content=path.name):
                self.assertEqual(executor.staged_name(name, "iso", path=str(path)), expected)
                self.assertEqual(executor.staged_name(name, "iso", "mount", str(path)), expected)


# --------------------------------------------------------------------------------- registry of methods
def wine_builder(planner: executor.Planner) -> executor.LaunchPlan:
    return planner.plan("wine", argv=["wine.exe", planner.path] + planner.args, reason="run with Wine")


class RegisterMethodTests(PlanTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.assertIs(executor.EXECUTABLE_CATEGORIES, filetypes.EXECUTABLE_CATEGORIES)
        self.snapshot = self.take_snapshot()
        self.addCleanup(self.restore, self.snapshot)

    @staticmethod
    def registries() -> tuple:
        return (executor.METHODS, executor._CUSTOM_METHODS, executor.AUTO_METHODS, executor._CUSTOM_AUTO,
                executor.UNSUPPORTED_REASONS)

    def take_snapshot(self) -> tuple:
        return tuple(dict(r) for r in self.registries()) + (set(filetypes.EXECUTABLE_CATEGORIES),)

    def restore(self, snapshot: tuple) -> None:
        for registry, saved in zip(self.registries(), snapshot):
            registry.clear()
            registry.update(saved)
        filetypes.EXECUTABLE_CATEGORIES.clear()
        filetypes.EXECUTABLE_CATEGORIES.update(snapshot[-1])

    def test_method_registered_for_a_category_is_used_everywhere(self):
        executor.register_method(" Wine ", "Run with Wine", wine_builder, categories=["elf"])
        self.assertEqual(executor.METHODS["wine"], "Run with Wine")
        self.assertIs(executor._CUSTOM_METHODS["wine"], wine_builder)
        self.assertEqual((executor.AUTO_METHODS["elf"], executor._CUSTOM_AUTO["elf"]), ("wine", "wine"))
        self.assertIn("elf", executor.EXECUTABLE_CATEGORIES)
        self.assertNotIn("elf", executor.UNSUPPORTED_REASONS)
        self.assertEqual(executor.unsupported_reason("elf"), "")
        plan = self.plan("a.elf", "elf", arguments="x")
        self.assertEqual((plan.method, plan.argv, plan.reason, plan.cwd),
                         ("wine", ["wine.exe", self.path("a.elf"), "x"], "run with Wine", str(self.dir)))
        self.assertIn(("elf", "ELF executable", "wine"), executor.auto_method_table())

    def test_method_can_be_chosen_explicitly_without_categories(self):
        executor.register_method("wine", "Run with Wine", wine_builder)
        self.assertNotIn("wine", executor.AUTO_METHODS.values())
        plan = self.plan("notes.txt", "text", "WINE")
        self.assertEqual((plan.method, plan.reason), ("wine", "execution method 'wine' chosen by the user: run with Wine"))
        self.assertTrue(executor.unsupported_reason("text"))
        executor.register_method("wine", "Run with Wine",
                                 lambda p: p.plan("wine", reason="execution method wine: custom text"))
        self.assertEqual(self.plan("notes.txt", "text", "wine").reason, "execution method wine: custom text")

    def test_registered_method_replaces_the_builtin_choice(self):
        executor.register_method("sandboxie", "Run sandboxed",
                                 lambda p: p.plan("sandboxie", argv=["Start.exe", p.path], reason="sandboxed"),
                                 categories=["pe_exe", "pe_driver"])
        self.assertEqual(self.plan("app.exe", "pe_exe").method, "sandboxie")
        self.assertEqual(self.plan("drv.sys", "pe_driver").method, "sandboxie")
        self.assertNotIn("pe_driver", executor.UNSUPPORTED_REASONS)
        table = {row[0]: row[2] for row in executor.auto_method_table()}
        self.assertEqual((table["pe_exe"], table["pe_driver"]), ("sandboxie", "sandboxie"))
        executor.register_method("sandboxie", "Run sandboxed", wine_builder, categories=["pe_exe"])
        self.assertEqual(self.plan("app.exe", "pe_exe").method, "wine")

    def test_restoring_the_snapshot_undoes_the_registration(self):
        executor.register_method("wine", "Run with Wine", wine_builder, categories=["elf", "pe_driver", "text"])
        self.restore(self.snapshot)
        self.assertNotIn("wine", executor.METHODS)
        self.assertNotIn("wine", executor._CUSTOM_METHODS)
        self.assertFalse({"elf", "pe_driver", "text"} & set(executor._CUSTOM_AUTO))
        self.assertFalse({"elf", "pe_driver", "text"} & filetypes.EXECUTABLE_CATEGORIES)
        self.assertIn("pe_driver", executor.UNSUPPORTED_REASONS)
        self.assertEqual(self.plan("a.elf", "elf").method, "none")
        self.assertEqual(self.take_snapshot(), self.snapshot)


class AutoMethodTableTests(PlanTestCase):
    def test_one_row_per_category_in_order(self):
        rows = executor.auto_method_table()
        self.assertEqual([(cat, label) for cat, label, _how in rows], list(filetypes.CATEGORIES.items()))

    def test_rows_describe_the_automatic_choice(self):
        table = {row[0]: row[2] for row in executor.auto_method_table()}
        expected = {
            "pe_exe": "direct (screensavers .scr with /S)",
            "pe_dll": "from its exports: rundll32 <export>, regsvr32 (DllRegisterServer), regsvr32-install (DllInstall), "
                      "control (.cpl / CPlApplet) or dotnet (.NET assembly)",
            "script_ps1": "powershell (.psm1 / .psd1 modules: import-module)",
            "msi": "msiexec (.msp patches: msiexec-patch)",
            "iso": "mount - the image is mounted, then the entry inside it is launched by its own type",
            "script_vbs": "wscript", "script_bat": "cmd", "script_sct": "sct", "lnk": "shell", "chm": "hh",
            "jar": "java", "reg": "reg", "inf": "inf",
            "archive": executor.ARCHIVE_REASON,
            "pe_driver": "not executed - " + executor.UNSUPPORTED_REASONS["pe_driver"],
            "elf": "not executed - ELF executables (Linux) cannot run on Windows",
            "text": "not executed - sample category 'text' is not executable (choose an execution method to force)",
            "unknown": "not executed - sample category 'unknown' is not executable (choose an execution method to "
                       "force)",
        }
        for category, how in expected.items():
            with self.subTest(category=category):
                self.assertEqual(table[category], how)
        for category in executor.DOCUMENT_CATEGORIES:
            with self.subTest(category=category):
                self.assertEqual(table[category], "shell - opened with its registered handler, if the analysis "
                                                  "environment has one")

    def test_table_agrees_with_the_planned_method(self):
        self.patch_object(executor, "_has_handler", return_value=True)
        self.patch_object(executor, "find_python", return_value=r"C:\Py\python.exe")
        self.patch_object(executor, "find_java", return_value=r"C:\Java\bin\java.exe")
        self.write("sample.inf", INF_TEXT, self.dir)
        for category, _label, how in executor.auto_method_table():
            with self.subTest(category=category):
                name = "sample" + executor.CANONICAL_EXTENSIONS.get(category, ".bin")
                kwargs = {"exports": ["Start"]} if category == "pe_dll" else {}
                plan = self.plan(name, category, **kwargs)
                reason = executor.unsupported_reason(category)
                if category in ("text", "unknown"):
                    self.assertEqual(how, "not executed - " + reason)
                elif reason:
                    self.assertEqual((plan.method, plan.unavailable), ("none", reason))
                    self.assertTrue(how.endswith(reason))
                elif category == "pe_dll":
                    self.assertIn(plan.method + " ", how)
                else:
                    self.assertEqual(how.split(" ")[0], plan.method)
                    self.assertEqual(plan.unavailable, "")


# ------------------------------------------------------------------------------ mount, then plan the entry
class ContainerPlanTests(PlanTestCase):
    def setUp(self) -> None:
        super().setUp()
        from adapt.core.pipeline import AnalysisPipeline

        self.image = self.write("invoice.iso", iso_bytes(), self.dir)
        self.drive = self.tmp / "E_drive"
        self.drive.mkdir()
        self.mount = self.patch("adapt.core.diskimage.mount", return_value=(str(self.drive), str(self.image)))
        report = types.SimpleNamespace(meta={"file_type": {}}, bundle=None, dynamic={}, warnings=[])
        report.add_warning = report.warnings.append
        self.ctx = types.SimpleNamespace(
            options=types.SimpleNamespace(execution_method="auto", arguments="", dll_export="", entry=""),
            sample=types.SimpleNamespace(category="iso"), report=report, shared={}, config={},
            execution=types.SimpleNamespace(container="", entry=""))
        stub = types.SimpleNamespace(cancel=types.SimpleNamespace(cancelled=False))
        stub._plan_container = lambda ctx, staged, outer: AnalysisPipeline._plan_container(stub, ctx, staged, outer)
        self.plan_launch = lambda: AnalysisPipeline._plan_launch(stub, self.ctx, str(self.image))

    def test_entry_inside_the_mounted_image_is_planned(self):
        self.write("setup.exe", pe_bytes(subsystem=2), self.drive)
        self.write("readme.txt", "hello", self.drive)
        plan = self.plan_launch()
        self.mount.assert_called_once_with(str(self.image))
        entry = str(self.drive / "setup.exe")
        self.assertEqual((plan.method, plan.argv, plan.cwd, plan.unavailable), ("mount+direct", [entry], str(self.drive), ""))
        self.assertEqual(plan.reason, "disk image - mounted like a double-click does, then the entry inside is "
                                      "launched; setup.exe: Windows executable (GUI) - started directly")
        self.assertEqual((self.ctx.execution.container, self.ctx.execution.entry), (str(self.drive), "setup.exe"))
        self.assertEqual(self.ctx.shared["mounted_image"], str(self.image))
        self.assertEqual(self.ctx.shared["watch_paths"], [entry])
        info = self.ctx.report.dynamic["disk_image"]
        self.assertEqual((info["drive"], info["image"], info["entry"]), (str(self.drive), str(self.image), "setup.exe"))
        self.assertEqual(sorted(f["path"] for f in info["files"]), ["readme.txt", "setup.exe"])
        self.assertTrue(all(w.startswith("invoice.iso: ") for w in self.ctx.report.warnings))

    def test_mount_failure_makes_the_plan_unavailable(self):
        self.mount.side_effect = diskimage.DiskImageError("access denied")
        plan = self.plan_launch()
        self.assertEqual(plan.method, "mount")
        self.assertEqual(plan.unavailable, "the disk image could not be mounted (access denied) - extract its files and "
                                           "analyse the folder as one sample")
        self.assertNotIn("mounted_image", self.ctx.shared)

    def test_image_without_a_launchable_file(self):
        self.write("data.bin", noise(), self.drive)
        self.assertEqual(self.plan_launch().unavailable, "the disk image invoice.iso contains no file that can be "
                                                         "launched")
        (self.drive / "data.bin").unlink()
        plan = self.plan_launch()
        self.assertTrue(plan.unavailable.startswith("the disk image invoice.iso holds no usable file ("), plan.unavailable)

    def test_nested_disk_images_are_not_mounted(self):
        self.write("inner.iso", iso_bytes(), self.drive)
        self.assertEqual(self.plan_launch().unavailable, "the disk image invoice.iso only holds another disk image "
                                                         "(inner.iso) - nested images are not mounted")


# ------------------------------------------------------------------------------------------- disk images
PS_QUOTES = "'\u2018\u2019\u201a\u201b"          # PowerShell accepts all of these as single quotes


def ps_literal(script: str, start: int) -> tuple[str, int]:
    """Value of the PowerShell single-quoted literal at ``script[start]`` and the index just after it."""
    if script[start] not in PS_QUOTES:
        raise AssertionError(f"no quoted literal at {start}: {script[start:start + 20]!r}")
    out, i = [], start + 1
    while i < len(script):
        char = script[i]
        if char in PS_QUOTES:
            if i + 1 < len(script) and script[i + 1] in PS_QUOTES:     # doubled quote = one literal quote
                out.append(script[i + 1])
                i += 2
                continue
            return "".join(out), i + 1
        out.append(char)
        i += 1
    raise AssertionError("unterminated PowerShell string")


def ps_quoted(path: str) -> str:
    """How diskimage is expected to quote ``path`` for PowerShell (every quote character doubled)."""
    for quote in PS_QUOTES:
        path = path.replace(quote, quote * 2)
    return f"'{path}'"


class ParseDriveTests(unittest.TestCase):
    def test_marker_amid_other_output(self):
        out = "WARNING: the volume is being prepared\r\n   ADAPT_DRIVE=E   \r\nsome more text\r\n"
        self.assertEqual(diskimage.parse_drive(out), "E:\\")

    def test_lower_case_letter_is_upper_cased(self):
        self.assertEqual(diskimage.parse_drive("ADAPT_DRIVE=f\n"), "F:\\")

    def test_first_valid_marker_wins(self):
        out = "ADAPT_DRIVE=\nADAPT_DRIVE=1\nADAPT_DRIVE= H\nADAPT_DRIVE=G\nADAPT_DRIVE=H\n"
        self.assertEqual(diskimage.parse_drive(out), "G:\\")

    def test_missing_marker_gives_an_empty_string(self):
        for out in ("", None, "\r\n\r\n",
                    "ADAPT_NO_DRIVE: the image was attached but its volume got no drive letter",
                    "adapt_drive=E", "volume: ADAPT_DRIVE=E", "ADAPT_DRIVE", "ADAPT-DRIVE=E", "ADAPT_DRIVE=:"):
            with self.subTest(out=out):
                self.assertEqual(diskimage.parse_drive(out), "")

    def test_parse_drive_reads_what_the_script_prints(self):
        self.assertEqual(diskimage._MARKER, "ADAPT_DRIVE=")
        self.assertIn("Write-Output ('ADAPT_DRIVE=' + $letters[0]); exit 0",
                      diskimage.mount_script("C:\\x.iso", "iso"))

    def test_first_line_helper(self):
        self.assertEqual(diskimage._first_line("\r\n  \n  first problem  \r\nsecond"), "first problem")
        self.assertEqual(diskimage._first_line(None), "")
        self.assertEqual(diskimage._first_line(" \n\t\n"), "")
        self.assertEqual(diskimage._first_line("x" * 500 + "\nnext"), "x" * 300)


class MountScriptTests(unittest.TestCase):
    PATH = "C:\\Images\\My Disk.iso"
    VHD_VOLUMES = ("$vols = @($img | Get-Disk -ErrorAction SilentlyContinue | Get-Partition -ErrorAction "
                   "SilentlyContinue | Get-Volume -ErrorAction SilentlyContinue);")

    def test_iso_script(self):
        script = diskimage.mount_script(self.PATH, "iso")
        self.assertTrue(script.startswith(
            "$ErrorActionPreference = 'Stop'; $path = 'C:\\Images\\My Disk.iso'; "
            "$img = Mount-DiskImage -ImagePath $path -StorageType ISO -PassThru; "
            "$ErrorActionPreference = 'Continue';"), script)
        self.assertIn("$vols = @($img | Get-Volume -ErrorAction SilentlyContinue);", script)
        self.assertNotIn("Get-Partition", script)
        self.assertIn("Write-Output ('ADAPT_DRIVE=' + $letters[0]); exit 0", script)
        self.assertIn("Start-Sleep -Milliseconds 250; $img = Get-DiskImage -ImagePath $path };", script)
        self.assertTrue(script.endswith("Write-Output 'ADAPT_NO_DRIVE: the image was attached but its volume got "
                                        "no drive letter'; exit 2"), script)
        self.assertNotIn('"', script)
        self.assertNotIn("\n", script)
        self.assertEqual(script.count("Mount-DiskImage"), 1)

    def test_storage_type_follows_the_kind(self):
        for kind, storage in (("vhd", "VHD"), ("vhdx", "VHDX")):
            with self.subTest(kind=kind):
                script = diskimage.mount_script("C:\\vm\\disk." + kind, kind)
                self.assertIn(f"$img = Mount-DiskImage -ImagePath $path -StorageType {storage} -PassThru;", script)
                self.assertIn(self.VHD_VOLUMES, script)
                self.assertNotIn("$vols = @($img | Get-Volume", script)
                self.assertIn("Write-Output ('ADAPT_DRIVE=' + $letters[0]); exit 0", script)

    def test_unknown_kind_falls_back_to_iso(self):
        iso = diskimage.mount_script(self.PATH, "iso")
        for kind in ("", "img", "udf", "ISO"):
            with self.subTest(kind=kind):
                self.assertEqual(diskimage.mount_script(self.PATH, kind), iso)

    def test_quotes_in_the_path_are_doubled(self):
        path = "C:\\Users\\O'Brien\\\u2018new\u2019 disk\u201a\u201b.iso"
        script = diskimage.mount_script(path, "vhdx")
        self.assertIn("$path = 'C:\\Users\\O''Brien\\\u2018\u2018new\u2019\u2019 disk\u201a\u201a\u201b\u201b.iso';",
                      script)
        self.assertEqual(script.count("Brien"), 1)          # the path is written once, then only $path is used

    def test_path_cannot_break_out_of_its_string(self):
        for path in ("C:\\x'; Write-Output injected; '.iso", "C:\\Temp\\$(Get-Date) `n $env:TEMP.iso",
                     "C:\\a\u2019; Write-Output injected; \u2018.iso", "C:\\ends with a quote'"):
            with self.subTest(path=path):
                script = diskimage.mount_script(path, "iso")
                start = script.index("$path = ") + len("$path = ")
                value, end = ps_literal(script, start)
                self.assertEqual(value, path)
                self.assertEqual(script[end:end + 2], "; ")
                self.assertTrue(script[end:].startswith("; $img = Mount-DiskImage -ImagePath $path -StorageType ISO"))


class DriveLettersTests(unittest.TestCase):
    def setUp(self) -> None:
        import ctypes

        self.windll = mock.MagicMock()
        patcher = mock.patch.object(ctypes, "windll", self.windll, create=True)
        patcher.start()
        self.addCleanup(patcher.stop)
        patcher = mock.patch.object(diskimage, "sys", types.SimpleNamespace(platform="win32"))
        patcher.start()
        self.addCleanup(patcher.stop)

    def letters(self, mask: int) -> set[str]:
        self.windll.kernel32.GetLogicalDrives.return_value = mask
        return diskimage.drive_letters()

    def test_mask_bits_become_letters(self):
        self.assertEqual(self.letters(0b10101), {"A", "C", "E"})
        self.assertEqual(self.letters((1 << 25) | (1 << 2)), {"C", "Z"})

    def test_bits_above_z_are_ignored(self):
        self.assertEqual(self.letters((1 << 26) | (1 << 31) | 1), {"A"})

    def test_no_drives(self):
        self.assertEqual(self.letters(0), set())

    def test_not_windows(self):
        with mock.patch.object(diskimage, "sys", types.SimpleNamespace(platform="linux")):
            self.assertEqual(diskimage.drive_letters(), set())
        self.windll.kernel32.GetLogicalDrives.assert_not_called()


class MountTests(TempTestCase):
    """``mount()`` with PowerShell, the shell verb, the drive list and the clock mocked."""

    ACCESS_DENIED = CommandResult(1, "", "Mount-DiskImage : Access is denied.\r\nAt line:1 char:150\r\n")

    def setUp(self) -> None:
        super().setUp()
        self.patch_object(diskimage, "sys", types.SimpleNamespace(platform="win32"))
        self.ps = self.patch_object(diskimage, "run_powershell")
        self.letters = self.patch_object(diskimage, "drive_letters", return_value={"C"})
        self.clock = types.SimpleNamespace(monotonic=mock.Mock(side_effect=itertools.count(0.0, 5.0)),
                                           sleep=mock.Mock())
        self.patch_object(diskimage, "time", self.clock)
        self.shell = self.patch("adapt.core.executor.shell_execute", return_value=0)
        self.image = self.write("invoice 'final'.iso", iso_bytes(), self.tmp / "Disk Images")
        self.path = os.path.abspath(str(self.image))
        self.dismount_call = mock.call(f"Dismount-DiskImage -ImagePath {ps_quoted(self.path)} | Out-Null",
                                       timeout=60)

    def failure(self, **kwargs) -> str:
        with self.assertRaises(diskimage.DiskImageError) as cm:
            diskimage.mount(str(self.image), **kwargs)
        return str(cm.exception)

    def test_drive_comes_from_the_marker(self):
        self.ps.return_value = CommandResult(0, "Attaching the image...\r\nADAPT_DRIVE=e\r\n", "")
        self.assertEqual(diskimage.mount(str(self.image)), ("E:\\", self.path))
        self.ps.assert_called_once_with(diskimage.mount_script(self.path, "iso"), timeout=90)
        self.shell.assert_not_called()
        self.letters.assert_not_called()

    def test_path_is_made_absolute(self):
        self.ps.return_value = CommandResult(0, "ADAPT_DRIVE=E", "")
        messy = str(self.tmp / "Disk Images" / ".." / "Disk Images" / self.image.name)
        self.assertEqual(diskimage.mount(messy), ("E:\\", self.path))
        self.assertIn(f"$path = {ps_quoted(self.path)};", self.ps.call_args.args[0])

    def test_storage_type_follows_the_image_content(self):
        self.ps.return_value = CommandResult(0, "ADAPT_DRIVE=F", "")
        for name, data, storage in (("disk.vhdx", vhdx_bytes(), "VHDX"), ("disk.vhd", fixed_vhd_bytes(), "VHD"),
                                    ("dynamic.vhd", dynamic_vhd_bytes(), "VHD"), ("disk.iso", udf_bytes(), "ISO"),
                                    ("blob.img", noise(), "ISO"), ("hash_named", vhdx_bytes(), "VHDX"),
                                    ("misnamed.iso", vhdx_bytes(), "VHDX")):
            with self.subTest(name=name):
                path = os.path.abspath(str(self.write(name, data)))
                self.ps.reset_mock()
                self.assertEqual(diskimage.mount(path, timeout=5), ("F:\\", path))
                self.ps.assert_called_once_with(mock.ANY, timeout=5)
                self.assertIn(f"-ImagePath $path -StorageType {storage} -PassThru;", self.ps.call_args.args[0])

    def test_missing_file(self):
        for target in (self.tmp / "nope.iso", self.tmp):
            with self.subTest(target=target):
                missing = os.path.abspath(str(target))
                with self.assertRaises(diskimage.DiskImageError) as cm:
                    diskimage.mount(str(target))
                self.assertEqual(str(cm.exception), f"{missing} does not exist")
        self.ps.assert_not_called()
        self.shell.assert_not_called()

    def test_only_on_windows(self):
        with mock.patch.object(diskimage, "sys", types.SimpleNamespace(platform="linux")):
            self.assertEqual(self.failure(), "disk images can only be mounted on Windows")
        self.ps.assert_not_called()
        self.shell.assert_not_called()

    def test_shell_mount_verb_is_the_fallback(self):
        self.ps.return_value = self.ACCESS_DENIED
        self.letters.side_effect = [{"C", "D"}, {"C", "D"}, {"C", "D", "G", "F"}]
        self.assertEqual(diskimage.mount(str(self.image)), ("F:\\", self.path))
        self.shell.assert_called_once_with(self.path, verb="mount")
        self.assertEqual(self.ps.call_count, 1)                 # mounted: nothing is detached
        self.clock.sleep.assert_called_once_with(0.25)

    def test_failure_reports_both_attempts_and_detaches_the_image(self):
        self.ps.side_effect = [self.ACCESS_DENIED, CommandResult(1, "", "Dismount-DiskImage : not attached")]
        with self.assertNoLogs("adapt.diskimage", "WARNING"):          # the clean-up dismount is quiet
            message = self.failure()
        self.assertEqual(message, "Mount-DiskImage: Mount-DiskImage : Access is denied.; shell mount: no new drive "
                                  "appeared (mounting may need administrator rights)")
        self.assertEqual(self.ps.call_args_list, [mock.call(diskimage.mount_script(self.path, "iso"), timeout=90),
                                                  self.dismount_call])
        self.shell.assert_called_once_with(self.path, verb="mount")
        self.assertEqual(self.clock.sleep.call_count, 3)                 # polled until the 20 s deadline

    def test_powershell_problem_text(self):
        no_drive = "ADAPT_NO_DRIVE: the image was attached but its volume got no drive letter"
        cases = ((CommandResult(1, "", "", timed_out=True), "timed out"),
                 (CommandResult(2, no_drive + "\r\n", ""), no_drive),
                 (CommandResult(0, "", ""), "no drive letter"),
                 (CommandResult(1, "some output", "  \r\n real error  \r\nAt line:1"), "real error"))
        for res, text in cases:
            with self.subTest(text=text):
                self.ps.side_effect = [res, CommandResult(0, "", "")]
                self.clock.monotonic.side_effect = itertools.count(0.0, 5.0)
                self.assertEqual(self.failure(), f"Mount-DiskImage: {text}; shell mount: no new drive appeared "
                                                 f"(mounting may need administrator rights)")

    def test_shell_verb_errors_are_reported(self):
        self.ps.side_effect = [CommandResult(1, "", "Access is denied."), CommandResult(0, "", "")]
        self.shell.side_effect = OSError("no 'mount' verb for this file")
        self.assertEqual(self.failure(), "Mount-DiskImage: Access is denied.; shell mount: no 'mount' verb for this "
                                         "file (mounting may need administrator rights)")
        self.assertEqual(self.ps.call_args_list[1], self.dismount_call)

    def test_powershell_errors_are_reported(self):
        self.ps.side_effect = FileNotFoundError("powershell.exe not found")      # also for the clean-up dismount
        self.assertEqual(self.failure(), "Mount-DiskImage: powershell.exe not found; shell mount: no new drive "
                                         "appeared (mounting may need administrator rights)")
        self.assertEqual(self.ps.call_count, 2)

    def test_timeout_is_forwarded(self):
        self.ps.side_effect = [CommandResult(1, "", "", timed_out=True), CommandResult(0, "", "")]
        self.assertIn("Mount-DiskImage: timed out;", self.failure(timeout=12.5))
        self.assertEqual(self.ps.call_args_list[0], mock.call(diskimage.mount_script(self.path, "iso"), timeout=12.5))
        self.assertEqual(self.ps.call_args_list[1], self.dismount_call)      # dismount keeps its own timeout


class DismountTests(TempTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.patch_object(diskimage, "sys", types.SimpleNamespace(platform="win32"))
        self.ps = self.patch_object(diskimage, "run_powershell", return_value=CommandResult(0, "", ""))
        self.path = os.path.abspath(str(self.tmp / "Disk Images" / "O'Brien\u2019s disk.iso"))

    def test_success(self):
        self.assertTrue(diskimage.dismount(self.path))
        self.ps.assert_called_once_with(f"Dismount-DiskImage -ImagePath {ps_quoted(self.path)} | Out-Null",
                                        timeout=60)

    def test_quoted_path_round_trips(self):
        diskimage.dismount(self.path, timeout=7)
        command = self.ps.call_args.args[0]
        prefix = "Dismount-DiskImage -ImagePath "
        self.assertTrue(command.startswith(prefix), command)
        value, end = ps_literal(command, len(prefix))
        self.assertEqual((value, command[end:]), (self.path, " | Out-Null"))
        self.assertEqual(self.ps.call_args.kwargs, {"timeout": 7})

    def test_relative_path_is_made_absolute(self):
        diskimage.dismount("relative image.iso")
        self.assertEqual(self.ps.call_args.args[0],
                         f"Dismount-DiskImage -ImagePath {ps_quoted(os.path.abspath('relative image.iso'))} | Out-Null")

    def test_failure_is_logged_unless_quiet(self):
        self.ps.return_value = CommandResult(1, "", "\r\nDismount-DiskImage : The device is not ready.\r\nAt line:1\r\n")
        with self.assertLogs("adapt.diskimage", "WARNING") as logs:
            self.assertFalse(diskimage.dismount(self.path))
        self.assertEqual([r.getMessage() for r in logs.records],
                         [f"Could not dismount {self.path}: Dismount-DiskImage : The device is not ready."])
        with self.assertNoLogs("adapt.diskimage", "WARNING"):
            self.assertFalse(diskimage.dismount(self.path, quiet=True))

    def test_timeout_is_a_failure(self):
        self.ps.return_value = CommandResult(0, "", "", timed_out=True)
        with self.assertLogs("adapt.diskimage", "WARNING") as logs:
            self.assertFalse(diskimage.dismount(self.path, timeout=3))
        self.assertTrue(logs.records[0].getMessage().startswith(f"Could not dismount {self.path}"))
        self.ps.assert_called_once_with(mock.ANY, timeout=3)

    def test_exceptions_are_swallowed(self):
        self.ps.side_effect = OSError("powershell.exe missing")
        with self.assertLogs("adapt.diskimage", "WARNING") as logs:
            self.assertFalse(diskimage.dismount(self.path))
        self.assertEqual([r.getMessage() for r in logs.records],
                         [f"Could not dismount {self.path}: powershell.exe missing"])
        with self.assertNoLogs("adapt.diskimage", "WARNING"):
            self.assertFalse(diskimage.dismount(self.path, quiet=True))

    def test_nothing_to_dismount(self):
        for value in ("", None):
            with self.subTest(value=value):
                self.assertFalse(diskimage.dismount(value))
        with mock.patch.object(diskimage, "sys", types.SimpleNamespace(platform="darwin")):
            self.assertFalse(diskimage.dismount(self.path))
        self.ps.assert_not_called()


# ------------------------------------------------------------------- follow-ups to the fixed launch-method bugs
class ScriptLanguageDetectionTests(TempTestCase):
    """Hash-named scripts: JScript and VBScript are told apart by their syntax, batch files by their first line."""

    def category(self, text: str) -> str:
        return identify(self.write("5c5c5c5c", text)).category

    def test_jscript_that_uses_the_wscript_object(self):
        cases = ('var sh = WScript.CreateObject("WScript.Shell");\r\nsh.Popup("hello");\r\n',
                 'WScript.Echo("hello");\r\n',
                 'function main(name) {\r\n  WScript.Echo(name)\r\n}\r\nmain("x")\r\n',
                 '// greeting\r\nWScript.Echo("hi")\r\n')
        for text in cases:
            with self.subTest(text=text):
                self.assertEqual(self.category(text), "script_js")

    def test_vbscript_stays_vbscript(self):
        cases = ('WScript.Echo "hello"\r\n',
                 'Set sh = WScript.CreateObject("WScript.Shell")\r\nsh.Popup "hello"\r\n',
                 'On Error Resume Next\r\ntotal = 1\r\n',
                 'Function Greet(name)\r\n  Greet = "hi " & name\r\nEnd Function\r\nWScript.Echo Greet("x")\r\n',
                 "' var x = 1;\r\nDim x\r\nSet x = CreateObject(\"Scripting.Dictionary\")\r\n")
        for text in cases:
            with self.subTest(text=text):
                self.assertEqual(self.category(text), "script_vbs")

    def test_batch_files_that_carry_other_languages_are_batch_files(self):
        cases = ('@echo off\r\necho x = CreateObject("Scripting.Dictionary").Count > "%TEMP%\\count.vbs"\r\n',
                 '@ECHO OFF\r\necho Write-Host done > "%TEMP%\\done.ps1"\r\n',
                 '\r\n  @echo off\r\necho ^<html^>^<script^>var a = 1;^</script^>^</html^> > "%TEMP%\\page.html"\r\n',
                 'rem build step\r\n@echo off\r\nset total=1\r\n')
        for text in cases:
            with self.subTest(text=text):
                info = identify(self.write("6d6d6d6d", text))
                self.assertEqual((info.category, info.description), ("script_bat", "Batch script (detected)"))

    def test_prose_is_plain_text(self):
        text = "Meeting notes\r\nThe lights were dim and the room was quiet.\r\nThe var was low.\r\n"
        self.assertEqual(self.category(text), "text")


class DiskImageContentTests(TempTestCase):
    def test_vhd_footer_is_only_looked_for_in_binary_content(self):
        data = bytearray(("notes " * 400).encode("ascii"))
        data[-512:-504] = b"conectix"
        self.assertEqual(identify(self.write("2e2e2e2e", bytes(data))).category, "text")

    def test_small_or_unreadable_files_have_no_footer(self):
        self.assertEqual(identify(self.write("3e3e3e3e", b"\x00" * 100)).category, "unknown")
        self.assertFalse(filetypes._has_vhd_footer(self.tmp / "missing.bin"))

    def test_udf_without_extension_from_the_path(self):
        info = identify(self.write("1a2b3c4d5e", udf_bytes()))
        self.assertEqual((info.category, info.description), ("iso", "UDF disk image"))

    def test_identify_reads_enough_for_the_optical_descriptors(self):
        self.assertGreater(filetypes.IDENTIFY_READ, 0x8806)


class WindowsArgumentSplittingTests(unittest.TestCase):
    def test_backslashes_and_quotes_follow_the_c_runtime_rules(self):
        cases = {r'a\\b "c d"': [r"a\\b", "c d"],
                 r'"a\"b"': ['a"b'],
                 r'a\\\"b': ['a\\"b'],
                 r'"a\\" b': ["a\\", "b"],
                 '"a ""quoted"" word"': ['a "quoted" word'],
                 'x "" y': ["x", "", "y"],
                 "one\ttwo\r\nthree": ["one", "two", "three"],
                 "O'Brien it's": ["O'Brien", "it's"]}
        for text, expected in cases.items():
            with self.subTest(text=text):
                self.assertEqual(executor._split_args(text), expected)

    def test_a_folder_typed_with_its_trailing_backslash(self):
        self.assertEqual(executor._split_args(r'/D "C:\Out\" /Q'), ["/D", "C:\\Out\\", "/Q"])
        self.assertEqual(executor._split_args(r'"C:\Program Files\App\"'), ["C:\\Program Files\\App\\"])

    def test_unbalanced_quotes_fall_back_to_blanks(self):
        self.assertEqual(executor._split_args('a "b c'), ["a", '"b', "c"])

    def test_list2cmdline_round_trip(self):
        args = ["a b", 'say "hi"', "C:\\Out\\", 'x\\"y', "", "tab\there", "end\\\\"]
        self.assertEqual(executor._split_args(subprocess.list2cmdline(args)), args)


class MsiexecPropertyTests(PlanTestCase):
    def test_msiexec_properties_reach_the_installer_as_one_argument(self):
        plan = self.plan("setup.msi", "msi", arguments='INSTALLDIR="C:\\Program Files\\App" /quiet')
        self.assertEqual(plan.argv, [self.sys32("msiexec.exe"), "/i", self.path("setup.msi"), "/qn",
                                     "INSTALLDIR=C:\\Program Files\\App", "/quiet"])


class DotnetChosenMethodTests(PlanTestCase):
    def test_a_chosen_native_export_of_a_mixed_assembly_uses_rundll32(self):
        plan = self.plan("mixed.dll", "pe_dll", is_dotnet=True, exports=["Start", "Run"], dll_export="run")
        self.assertEqual((plan.method, plan.argv[1]), ("rundll32", self.path("mixed.dll") + ",run"))

    def test_a_chosen_ordinal_uses_rundll32(self):
        plan = self.plan("asm.dll", "pe_dll", is_dotnet=True, exports=[], dll_export="#1")
        self.assertEqual((plan.method, plan.argv[1]), ("rundll32", self.path("asm.dll") + ",#1"))

    def test_a_chosen_dotnet_method_of_a_mixed_assembly_uses_dotnet(self):
        plan = self.plan("mixed.dll", "pe_dll", is_dotnet=True, exports=["Start"], dll_export="Ns.Program.Main")
        self.assertEqual(plan.method, "dotnet")
        self.assertIn("$want = 'Ns.Program.Main';", plan.argv[5])

    def test_a_native_dll_with_a_chosen_export_does_not_read_its_exports(self):
        plan = self.plan("lib.dll", "pe_dll", is_dotnet=False, dll_export="Ns.Program.Main")
        self.assertEqual(plan.method, "rundll32")
        self.read_exports.assert_not_called()


if __name__ == "__main__":
    unittest.main()
