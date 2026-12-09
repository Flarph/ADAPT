"""Tests for multi-file samples ("bundles"): adapt/core/bundle.py.

Covered:

* ``normalize_rel`` / ``is_safe_rel`` - backslashes, leading / duplicate separators, ``.`` and ``..`` parts,
  drive letters, UNC and absolute paths, alternate data streams, empty input;
* ``BundleSpec`` - ``__post_init__`` normalisation, ``display_name``, ``kind``, ``__str__`` and ``from_files``
  (deepest common folder, sub-folders, entry by full path / by name, name default, single file, mixed case,
  different drives, no files);
* ``combined_hash`` - documented formula, order independence, sensitivity to digests and paths;
* ``CollectLimits`` defaults and ``from_config`` (valid, junk, zero, negative and numeric-string values);
* ``collect`` - folder walk (relative "/" paths, breadth-first order, hashes / type / category per file, hidden
  files, ``max_files`` / ``max_total_bytes`` / ``max_depth``, directory junctions not followed, unlistable
  folders, unreadable files, empty folders, cancel callback) and listed-files mode (duplicates, missing files,
  paths outside the root, folders, junctions), plus the entry choice stored on the bundle;
* ``rank_entries`` / ``choose_entry`` - explicit entries, autorun.inf, base scores, top level, name hints and
  penalties, hidden malus, references between members, ties / confidence, no launchable member;
* ``stage_bundle`` - folder structure, hidden attribute, staged entry, unsafe relative paths;
* ``extract_zip`` - sub-folders, lone top-level folder, zip-slip entries, macOS metadata, sanitised names,
  traditional PKWARE (ZipCrypto) encryption crafted in the test, AES (method 99), size / count / depth budgets,
  lying size headers, corrupt members, cancel;
* ``remove_tree``, ``pe_brief``, ``is_zip_archive`` and ``SOURCE_TITLES``.

Nothing is executed: PE files are minimal hand-written headers (or copies of System32 binaries that are only
hashed and identified); every test works in its own temp folder.

Run with::

    python -m unittest tests.core.test_bundle -v
"""

from __future__ import annotations

import ctypes
import hashlib
import json
import os
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile
import zlib
from pathlib import Path
from unittest import mock

from adapt.core import bundle as B
from adapt.core.config import Config
from adapt.core.filetypes import identify
from adapt.core.models import BundleFile, SampleBundle

FILE_ATTRIBUTE_HIDDEN = 0x2
SYSTEM32 = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
PROJECT_ROOT = Path(__file__).resolve().parents[2]
MB = 1024 * 1024


# ----------------------------------------------------------------------------------------------- helpers
def _force_rmtree(path: Path) -> None:
    def _retry(func, p, _exc):
        try:
            os.chmod(p, stat.S_IWRITE)
            func(p)
        except OSError:
            pass
    if os.path.lexists(path):
        shutil.rmtree(path, onexc=_retry)


def _tmp(test: unittest.TestCase) -> Path:
    folder = Path(tempfile.mkdtemp(prefix="adapt_bundle_"))
    test.addCleanup(_force_rmtree, folder)
    return folder


def _write(path: Path, data: bytes | str = b"x") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(data, str):
        data = data.encode("utf-8")
    path.write_bytes(data)
    return path


def _pe(dll: bool = False, extra: bytes = b"") -> bytes:
    """A minimal PE32 header (GUI, i386) that identify() recognises; never meant to run."""
    data = bytearray(0x200)
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HH", data, 0x84, 0x14C, 1)
    struct.pack_into("<H", data, 0x96, 0x2102 if dll else 0x0102)    # characteristics
    struct.pack_into("<H", data, 0x98, 0x10B)                        # optional header magic (PE32)
    struct.pack_into("<H", data, 0x98 + 0x44, 2)                     # subsystem GUI
    return bytes(data) + extra


def _hide(path: Path) -> None:
    k32 = ctypes.windll.kernel32
    attrs = k32.GetFileAttributesW(str(path))
    if attrs in (-1, 0xFFFFFFFF) or not k32.SetFileAttributesW(str(path), attrs | FILE_ATTRIBUTE_HIDDEN):
        raise unittest.SkipTest(f"cannot set FILE_ATTRIBUTE_HIDDEN on {path}")


def _is_hidden(path: Path) -> bool:
    return bool(os.stat(path).st_file_attributes & FILE_ATTRIBUTE_HIDDEN)


def _bf(path: str, category: str = "pe_exe", size: int = 100, hidden: bool = False) -> BundleFile:
    return BundleFile(path=path, size=size, category=category, hidden=hidden,
                      sha256=hashlib.sha256(path.encode()).hexdigest())


def _junction(test: unittest.TestCase, link: Path, target: Path) -> None:
    """Directory junction (no admin rights needed); the test is skipped when it cannot be created."""
    try:
        r = subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)], capture_output=True,
                           text=True, timeout=30)
    except (OSError, subprocess.SubprocessError) as exc:
        raise unittest.SkipTest(f"mklink /J failed: {exc}")
    if r.returncode != 0 or not os.path.lexists(link):
        raise unittest.SkipTest(f"mklink /J failed: {r.stdout} {r.stderr}")

    def _remove():
        try:
            os.rmdir(link)               # removes the junction itself, never the target's content
        except OSError:
            pass
    test.addCleanup(_remove)


def _scores(ranked) -> dict[str, int]:
    return {path: score for path, score, _why in ranked}


def _why(ranked, path: str) -> list[str]:
    return next(why for p, _s, why in ranked if p == path)


# ------------------------------------------------------------------------------------- ZIP crafting helpers
_DOS_DATE = ((2024 - 1980) << 9) | (1 << 5) | 1


def _crc_update(crc: int, byte: int) -> int:
    """The raw CRC-32 table step PKWARE uses for its keys (zlib.crc32 without the pre/post inversion)."""
    return zlib.crc32(bytes([byte]), crc ^ 0xFFFFFFFF) ^ 0xFFFFFFFF


class _ZipCrypto:
    """Traditional PKWARE encryption: three 32-bit keys updated with every plaintext byte."""

    def __init__(self, password: bytes):
        self.k0, self.k1, self.k2 = 0x12345678, 0x23456789, 0x34567890
        for b in password:
            self._update(b)

    def _update(self, b: int) -> None:
        self.k0 = _crc_update(self.k0, b)
        self.k1 = (self.k1 + (self.k0 & 0xFF)) & 0xFFFFFFFF
        self.k1 = (self.k1 * 134775813 + 1) & 0xFFFFFFFF
        self.k2 = _crc_update(self.k2, self.k1 >> 24)

    def encrypt(self, data: bytes) -> bytes:
        out = bytearray()
        for p in data:
            k = self.k2 | 2
            out.append(p ^ (((k * (k ^ 1)) >> 8) & 0xFF))
            self._update(p)
        return bytes(out)


def _raw_zip(path: Path, entries: list[dict]) -> Path:
    """Write a ZIP archive by hand.

    Entry keys: ``name``, ``data``, ``method`` (0 stored / 8 deflated), ``password`` (bytes -> ZipCrypto with
    a 12-byte header whose last byte is the CRC high byte), ``size`` (declared uncompressed size, may lie)
    and ``method_field`` (compression method written into the headers, e.g. 99 = AES).
    """
    out, central = bytearray(), bytearray()
    for e in entries:
        name, data = e["name"].encode("utf-8"), e["data"]
        crc = zlib.crc32(data) & 0xFFFFFFFF
        method = e.get("method", 0)
        if method == 8:
            co = zlib.compressobj(9, zlib.DEFLATED, -15)
            payload = co.compress(data) + co.flush()
        else:
            payload = data
        flags = 0x0800
        if e.get("password") is not None:
            flags |= 0x1
            cipher = _ZipCrypto(e["password"])
            payload = cipher.encrypt(bytes(range(1, 12)) + bytes([crc >> 24])) + cipher.encrypt(payload)
        method_field = e.get("method_field", method)
        size = e.get("size", len(data))
        offset = len(out)
        out += struct.pack("<IHHHHHIIIHH", 0x04034B50, 20, flags, method_field, 0, _DOS_DATE, crc, len(payload),
                           size, len(name), 0) + name + payload
        central += struct.pack("<IHHHHHHIIIHHHHHII", 0x02014B50, 20, 20, flags, method_field, 0, _DOS_DATE, crc,
                               len(payload), size, len(name), 0, 0, 0, 0, 0, offset) + name
    cd_offset = len(out)
    out += central + struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, len(entries), len(entries), len(central),
                                 cd_offset, 0)
    path.write_bytes(bytes(out))
    return path


def _patch_zip(path: Path, method: int, encrypted: bool) -> None:
    """Patch the compression method (and the encryption flag) of every member of an archive written by zipfile."""
    data = bytearray(path.read_bytes())
    _sig, _d, _cd, _n, count, _size, cd_offset, _c = struct.unpack_from("<IHHHHIIH", data, len(data) - 22)
    pos = cd_offset
    for _ in range(count):
        flags = struct.unpack_from("<H", data, pos + 8)[0] | (0x1 if encrypted else 0)
        struct.pack_into("<HH", data, pos + 8, flags, method)
        local = struct.unpack_from("<I", data, pos + 42)[0]
        struct.pack_into("<HH", data, local + 6, flags, method)
        nlen, xlen, clen = struct.unpack_from("<HHH", data, pos + 28)
        pos += 46 + nlen + xlen + clen
    path.write_bytes(bytes(data))


def _zip(path: Path, members: dict[str, bytes], compression: int = zipfile.ZIP_STORED) -> Path:
    with zipfile.ZipFile(path, "w", compression) as zf:
        for name, data in members.items():
            zf.writestr(name, data)
    return path


def _files_below(folder: Path) -> list[str]:
    return sorted(p.relative_to(folder).as_posix() for p in folder.rglob("*") if p.is_file())


# ============================================================================== normalize_rel / is_safe_rel
class NormalizeRelTests(unittest.TestCase):
    def test_backslashes_become_forward_slashes(self):
        self.assertEqual(B.normalize_rel("sub\\x.dll"), "sub/x.dll")
        self.assertEqual(B.normalize_rel("a\\b/c\\d.txt"), "a/b/c/d.txt")

    def test_leading_trailing_and_duplicate_separators_are_removed(self):
        self.assertEqual(B.normalize_rel("/sub/x.dll/"), "sub/x.dll")
        self.assertEqual(B.normalize_rel("\\\\sub\\\\\\x.dll"), "sub/x.dll")
        self.assertEqual(B.normalize_rel("a//b///c"), "a/b/c")

    def test_dot_parts_are_dropped_but_dotdot_is_kept(self):
        self.assertEqual(B.normalize_rel("./a/./b.txt"), "a/b.txt")
        self.assertEqual(B.normalize_rel("a/../b.txt"), "a/../b.txt")
        self.assertEqual(B.normalize_rel("..\\x.txt"), "../x.txt")

    def test_empty_none_and_separator_only_input_give_an_empty_string(self):
        for value in ("", None, "/", "\\", ".", "./", "  "):
            with self.subTest(value=value):
                self.assertEqual(B.normalize_rel(value), "")

    def test_path_objects_and_surrounding_whitespace(self):
        self.assertEqual(B.normalize_rel(Path("sub") / "x.dll"), "sub/x.dll")
        self.assertEqual(B.normalize_rel("  sub/x.dll  "), "sub/x.dll")

    def test_drive_letters_are_not_removed(self):
        self.assertEqual(B.normalize_rel("C:\\Windows\\win.ini"), "C:/Windows/win.ini")


class IsSafeRelTests(unittest.TestCase):
    def test_plain_relative_paths_are_safe(self):
        for rel in ("a.txt", "sub/x.dll", "sub\\x.dll", "deep/er/file.bin", "...", ".hidden"):
            with self.subTest(rel=rel):
                self.assertTrue(B.is_safe_rel(rel))

    def test_dotdot_components_are_unsafe(self):
        for rel in ("..", "../x.txt", "..\\x.txt", "a/../b.txt", "a/b/..", "sub\\..\\..\\x"):
            with self.subTest(rel=rel):
                self.assertFalse(B.is_safe_rel(rel))

    def test_absolute_drive_unc_and_stream_paths_are_unsafe(self):
        for rel in ("/abs.txt", "\\abs.txt", "C:/abs.txt", "c:\\abs.txt", "C:abs.txt", "\\\\server\\share\\x",
                    "file.txt:stream", "sub/C:/x"):
            with self.subTest(rel=rel):
                self.assertFalse(B.is_safe_rel(rel))

    def test_empty_input_and_empty_components_are_unsafe(self):
        for rel in ("", None, "a//b.txt", "a/", "a\\\\b"):
            with self.subTest(rel=rel):
                self.assertFalse(B.is_safe_rel(rel))


# ============================================================================================== BundleSpec
class BundleSpecTests(unittest.TestCase):
    def test_post_init_normalises_root_files_and_entry(self):
        spec = B.BundleSpec(Path(r"C:\samples\pack"), files=["sub\\a.dll", "", "/b.exe", "./", None],
                            entry="\\sub\\a.dll")
        self.assertIsInstance(spec.root, str)
        self.assertEqual(spec.root, r"C:\samples\pack")
        self.assertEqual(spec.files, ["sub/a.dll", "b.exe"])
        self.assertEqual(spec.entry, "sub/a.dll")
        self.assertEqual(B.BundleSpec("C:\\x").entry, "")

    def test_display_name_prefers_name_then_folder_name_then_root(self):
        self.assertEqual(B.BundleSpec(r"C:\samples\pack", name="My sample").display_name, "My sample")
        self.assertEqual(B.BundleSpec(r"C:\samples\pack").display_name, "pack")
        self.assertEqual(B.BundleSpec(r"C:\samples\pack\\").display_name, "pack")
        self.assertEqual(B.BundleSpec("C:\\").display_name, "C:\\")

    def test_kind_is_derived_from_files_unless_a_source_is_given(self):
        self.assertEqual(B.BundleSpec("C:\\x").kind, "folder")
        self.assertEqual(B.BundleSpec("C:\\x", files=["a.exe"]).kind, "files")
        self.assertEqual(B.BundleSpec("C:\\x", source="archive").kind, "archive")
        self.assertEqual(B.BundleSpec("C:\\x", files=["a.exe"], source="image").kind, "image")

    def test_str_is_the_root(self):
        self.assertEqual(str(B.BundleSpec(Path(r"C:\samples\pack"), name="other")), r"C:\samples\pack")

    def test_from_files_uses_the_deepest_common_folder_and_keeps_sub_folders(self):
        root = Path(r"C:\cases\one")
        spec = B.BundleSpec.from_files([root / "Setup.exe", root / "lib" / "x.dll", root / "data" / "d" / "c.dat"])
        self.assertEqual(Path(spec.root), root)
        self.assertEqual(spec.files, ["Setup.exe", "lib/x.dll", "data/d/c.dat"])
        self.assertEqual(spec.source, "files")
        self.assertEqual(spec.kind, "files")
        self.assertEqual(spec.name, "one")
        self.assertFalse(spec.cleanup_root)

    def test_from_files_common_root_of_files_in_sibling_folders(self):
        spec = B.BundleSpec.from_files([r"C:\cases\one\a\x.exe", r"C:\cases\one\b\y.dll"])
        self.assertEqual(Path(spec.root), Path(r"C:\cases\one"))
        self.assertEqual(spec.files, ["a/x.exe", "b/y.dll"])

    def test_from_files_entry_by_full_path_and_by_name(self):
        root = Path(r"C:\cases\one")
        paths = [root / "Setup.exe", root / "lib" / "x.dll"]
        self.assertEqual(B.BundleSpec.from_files(paths, entry=root / "lib" / "x.dll").entry, "lib/x.dll")
        self.assertEqual(B.BundleSpec.from_files(paths, entry="Setup.exe").entry, "Setup.exe")
        self.assertEqual(B.BundleSpec.from_files(paths, entry=r"D:\elsewhere\tool.exe").entry,
                         "D:/elsewhere/tool.exe")

    def test_from_files_name_default_and_override(self):
        paths = [r"C:\cases\one\a.exe", r"C:\cases\one\b.dll"]
        self.assertEqual(B.BundleSpec.from_files(paths).name, "one")
        self.assertEqual(B.BundleSpec.from_files(paths, name="Campaign 7").name, "Campaign 7")
        self.assertEqual(B.BundleSpec.from_files(paths, name="Campaign 7").display_name, "Campaign 7")

    def test_from_files_single_file_uses_its_folder(self):
        spec = B.BundleSpec.from_files([r"C:\cases\one\only.exe"])
        self.assertEqual(Path(spec.root), Path(r"C:\cases\one"))
        self.assertEqual(spec.files, ["only.exe"])

    def test_from_files_mixed_case_paths_share_one_root(self):
        spec = B.BundleSpec.from_files([r"C:\Temp\X\a.exe", r"c:\temp\x\sub\b.dll"], entry=r"C:\TEMP\X\SUB\B.DLL")
        self.assertEqual(spec.root, r"C:\Temp\X")
        self.assertEqual(spec.files, ["a.exe", "sub/b.dll"])
        self.assertEqual(spec.entry.lower(), "sub/b.dll")

    def test_from_files_on_different_drives_raise(self):
        with self.assertRaises(B.BundleError) as cm:
            B.BundleSpec.from_files([r"C:\x\a.exe", r"D:\y\b.exe"])
        self.assertIn("same drive", str(cm.exception))

    def test_from_files_without_files_raises(self):
        with self.assertRaises(B.BundleError):
            B.BundleSpec.from_files([])

    def test_bundle_error_is_a_value_error(self):
        self.assertTrue(issubclass(B.BundleError, ValueError))


# ============================================================================================ combined_hash
class CombinedHashTests(unittest.TestCase):
    FILES = [BundleFile("Setup.exe", sha256="AA" * 32), BundleFile("lib/x.dll", sha256="bb" * 32)]

    def test_matches_the_documented_formula(self):
        lines = sorted(["setup.exe\0" + "aa" * 32 + "\n", "lib/x.dll\0" + "bb" * 32 + "\n"])
        self.assertEqual(B.combined_hash(self.FILES), hashlib.sha256("".join(lines).encode()).hexdigest())

    def test_is_deterministic_and_independent_of_the_input_order(self):
        self.assertEqual(B.combined_hash(self.FILES), B.combined_hash(list(reversed(self.FILES))))
        self.assertEqual(B.combined_hash(self.FILES), B.combined_hash(iter(self.FILES)))

    def test_changes_when_a_digest_or_a_relative_path_changes(self):
        base = B.combined_hash(self.FILES)
        other_digest = [self.FILES[0], BundleFile("lib/x.dll", sha256="cc" * 32)]
        moved = [self.FILES[0], BundleFile("bin/x.dll", sha256="bb" * 32)]
        self.assertNotEqual(base, B.combined_hash(other_digest))
        self.assertNotEqual(base, B.combined_hash(moved))
        self.assertNotEqual(base, B.combined_hash(self.FILES[:1]))

    def test_is_case_insensitive_for_paths_and_digests(self):
        upper = [BundleFile("SETUP.EXE", sha256="aa" * 32), BundleFile("LIB/X.DLL", sha256="BB" * 32)]
        self.assertEqual(B.combined_hash(self.FILES), B.combined_hash(upper))

    def test_empty_input_is_the_digest_of_nothing(self):
        self.assertEqual(B.combined_hash([]), hashlib.sha256(b"").hexdigest())


# ============================================================================================ CollectLimits
class CollectLimitsTests(unittest.TestCase):
    def test_defaults(self):
        limits = B.CollectLimits()
        self.assertEqual((limits.max_files, limits.max_total_bytes, limits.max_depth), (500, 1024 * MB, 12))

    def test_from_config_reads_the_bundle_keys(self):
        limits = B.CollectLimits.from_config({"bundle.max_files": 10, "bundle.max_total_mb": 5,
                                              "bundle.max_depth": 3})
        self.assertEqual(limits, B.CollectLimits(max_files=10, max_total_bytes=5 * MB, max_depth=3))

    def test_from_config_defaults_match_default_config_yaml(self):
        tmp = _tmp(self)
        cfg = Config(user_file=tmp / "user_config.yaml")
        self.assertEqual(B.CollectLimits.from_config(cfg), B.CollectLimits())
        cfg.set("bundle.max_total_mb", 7)
        cfg.set("bundle.max_files", 42)
        self.assertEqual(B.CollectLimits.from_config(cfg),
                         B.CollectLimits(max_files=42, max_total_bytes=7 * MB, max_depth=12))

    def test_from_config_missing_and_junk_values_fall_back_to_the_defaults(self):
        self.assertEqual(B.CollectLimits.from_config({}), B.CollectLimits())
        for junk in ("abc", None, [1], {"x": 1}, "1e3", "2.5", ""):
            with self.subTest(junk=junk):
                cfg = {"bundle.max_files": junk, "bundle.max_total_mb": junk, "bundle.max_depth": junk}
                self.assertEqual(B.CollectLimits.from_config(cfg), B.CollectLimits())

    def test_from_config_zero_means_default_and_negative_values_are_clamped_to_one(self):
        zero = B.CollectLimits.from_config({"bundle.max_files": 0, "bundle.max_total_mb": 0, "bundle.max_depth": 0})
        self.assertEqual(zero, B.CollectLimits())
        negative = B.CollectLimits.from_config({"bundle.max_files": -5, "bundle.max_total_mb": -1,
                                                "bundle.max_depth": -3})
        self.assertEqual(negative, B.CollectLimits(max_files=1, max_total_bytes=1 * MB, max_depth=1))

    def test_from_config_accepts_numeric_strings_and_truncates_floats(self):
        limits = B.CollectLimits.from_config({"bundle.max_files": "7", "bundle.max_total_mb": 2.9,
                                              "bundle.max_depth": " 4 "})
        self.assertEqual(limits, B.CollectLimits(max_files=7, max_total_bytes=2 * MB, max_depth=4))


# ================================================================================== collect() - folder walk
class CollectFolderTests(unittest.TestCase):
    def setUp(self):
        self.tmp = _tmp(self)
        self.root = self.tmp / "pack"
        self.root.mkdir()

    def test_nested_folders_keep_relative_paths_with_forward_slashes(self):
        _write(self.root / "Setup.exe", _pe())
        _write(self.root / "lib" / "x.dll", _pe(dll=True))
        _write(self.root / "data" / "deep" / "config.dat", b"cfg")
        bundle, _warnings = B.collect(B.BundleSpec(str(self.root)))
        self.assertEqual(sorted(f.path for f in bundle.files), ["Setup.exe", "data/deep/config.dat", "lib/x.dll"])
        self.assertTrue(all("\\" not in f.path for f in bundle.files))

    def test_files_are_listed_breadth_first_in_case_insensitive_order(self):
        for rel in ("b.txt", "A.txt", "Zed/d.txt", "sub/c.txt", "sub/inner/e.txt", "c.TXT"):
            _write(self.root / rel, rel)
        bundle, _ = B.collect(B.BundleSpec(str(self.root)))
        self.assertEqual([f.path for f in bundle.files],
                         ["A.txt", "b.txt", "c.TXT", "sub/c.txt", "Zed/d.txt", "sub/inner/e.txt"])

    def test_hashes_size_type_category_and_extension_per_file(self):
        contents = {"Setup.EXE": _pe(), "lib/helper.dll": _pe(dll=True), "readme.txt": b"hello\r\n",
                    "run.bat": b"@echo off\r\nstart Setup.exe\r\n", "blob.bin": bytes(range(256)) * 4}
        for rel, data in contents.items():
            _write(self.root / rel, data)
        bundle, _ = B.collect(B.BundleSpec(str(self.root)))
        expected_cat = {"Setup.EXE": "pe_exe", "lib/helper.dll": "pe_dll", "readme.txt": "text",
                        "run.bat": "script_bat", "blob.bin": "unknown"}
        for rel, data in contents.items():
            with self.subTest(rel=rel):
                f = bundle.file(rel)
                self.assertIsNotNone(f)
                self.assertEqual(f.size, len(data))
                self.assertEqual(f.md5, hashlib.md5(data).hexdigest())
                self.assertEqual(f.sha1, hashlib.sha1(data).hexdigest())
                self.assertEqual(f.sha256, hashlib.sha256(data).hexdigest())
                self.assertEqual(f.category, expected_cat[rel])
                self.assertEqual(f.file_type, identify(self.root / rel, data).description)
                self.assertEqual(f.extension, Path(rel).suffix.lower())
                self.assertFalse(f.hidden)
                self.assertEqual(f.note, "")

    def test_copies_of_system_binaries_are_identified_as_exe_and_dll(self):
        exe, dll = SYSTEM32 / "whoami.exe", SYSTEM32 / "version.dll"
        if not (exe.is_file() and dll.is_file()):
            self.skipTest("System32 binaries not available")
        shutil.copyfile(exe, self.root / "Setup.exe")
        shutil.copyfile(dll, self.root / "version.dll")
        bundle, _ = B.collect(B.BundleSpec(str(self.root)))
        self.assertEqual(bundle.file("Setup.exe").category, "pe_exe")
        self.assertEqual(bundle.file("version.dll").category, "pe_dll")
        self.assertEqual(bundle.file("Setup.exe").sha256, hashlib.sha256(exe.read_bytes()).hexdigest())
        self.assertEqual(bundle.entry, "Setup.exe")

    def test_extension_mismatch_is_noted(self):
        _write(self.root / "invoice.pdf", _pe())
        bundle, _ = B.collect(B.BundleSpec(str(self.root)))
        f = bundle.file("invoice.pdf")
        self.assertEqual(f.category, "pe_exe")
        self.assertEqual(f.extension, ".pdf")
        self.assertEqual(f.note, "extension does not match the content")

    def test_bundle_summary_fields(self):
        _write(self.root / "Setup.exe", _pe())
        _write(self.root / "sub" / "a.txt", b"12345")
        archive = {"name": "pack.zip", "skipped": [{"path": "../x", "reason": "unsafe"}]}
        spec = B.BundleSpec(str(self.root), source="archive", archive=archive)
        bundle, _ = B.collect(spec)
        self.assertEqual(bundle.name, "pack")
        self.assertEqual(Path(bundle.root), self.root)
        self.assertEqual(bundle.source, "archive")
        self.assertEqual(bundle.file_count, 2)
        self.assertEqual(bundle.total_size, len(_pe()) + 5)
        self.assertEqual(bundle.sha256, B.combined_hash(bundle.files))
        self.assertEqual(bundle.skipped, [])
        self.assertEqual(bundle.archive, archive)
        bundle.archive.pop("skipped")                     # the pipeline pops it - the spec must not change
        self.assertIn("skipped", spec.archive)
        self.assertEqual(B.collect(B.BundleSpec(str(self.root)))[0].source, "folder")

    def test_hidden_files_are_flagged(self):
        _write(self.root / "Setup.exe", _pe())
        _hide(_write(self.root / "version.dll", _pe(dll=True)))
        _hide(_write(self.root / "sub" / "payload.bin", b"p"))
        bundle, _ = B.collect(B.BundleSpec(str(self.root)))
        self.assertEqual({f.path: f.hidden for f in bundle.files},
                         {"Setup.exe": False, "version.dll": True, "sub/payload.bin": True})

    def test_max_files_limit_skips_the_rest_with_a_reason_and_a_warning(self):
        for rel in ("a.txt", "b.txt", "c.txt", "sub/d.txt"):
            _write(self.root / rel, rel)
        bundle, warnings = B.collect(B.BundleSpec(str(self.root)), B.CollectLimits(max_files=2))
        self.assertEqual([f.path for f in bundle.files], ["a.txt", "b.txt"])
        self.assertEqual(bundle.file_count, 2)
        self.assertEqual(bundle.skipped, [{"path": "c.txt", "reason": "more than 2 files"},
                                          {"path": "sub/d.txt", "reason": "more than 2 files"}])
        self.assertIn("bundle limits reached: 2 file(s) were not included (see the bundle file list)", warnings)

    def test_max_total_bytes_limit_skips_files_that_do_not_fit(self):
        _write(self.root / "a.bin", b"\1" * (700 * 1024))
        _write(self.root / "b.bin", b"\2" * (700 * 1024))
        _write(self.root / "c.txt", b"small")
        bundle, warnings = B.collect(B.BundleSpec(str(self.root)), B.CollectLimits(max_total_bytes=1 * MB))
        self.assertEqual([f.path for f in bundle.files], ["a.bin", "c.txt"])
        self.assertEqual(bundle.total_size, 700 * 1024 + 5)
        self.assertEqual(bundle.skipped, [{"path": "b.bin", "reason": "bundle larger than 1 MB"}])
        self.assertTrue(any(w.startswith("bundle limits reached: 1 file(s)") for w in warnings))

    def test_max_depth_limit_skips_deeper_folders(self):
        for rel in ("top.txt", "l1/one.txt", "l1/l2/two.txt", "l1/l2/l3/three.txt"):
            _write(self.root / rel, rel)
        bundle, _ = B.collect(B.BundleSpec(str(self.root)), B.CollectLimits(max_depth=1))
        self.assertEqual([f.path for f in bundle.files], ["top.txt", "l1/one.txt"])
        self.assertEqual(bundle.skipped, [{"path": "l1/l2/", "reason": "deeper than 1 folder levels"}])

    def test_directory_junctions_are_not_followed(self):
        outside = self.tmp / "outside"
        _write(outside / "secret.txt", b"secret")
        _write(self.root / "Setup.exe", _pe())
        (self.root / "sub").mkdir()
        _junction(self, self.root / "link", outside)
        _junction(self, self.root / "sub" / "link2", outside)
        bundle, _ = B.collect(B.BundleSpec(str(self.root)))
        self.assertEqual([f.path for f in bundle.files], ["Setup.exe"])
        reason = "symbolic link or junction (not followed)"
        self.assertIn({"path": "link", "reason": reason}, bundle.skipped)
        self.assertIn({"path": "sub/link2", "reason": reason}, bundle.skipped)
        self.assertTrue((outside / "secret.txt").is_file())

    def test_a_folder_that_cannot_be_listed_is_reported_and_the_rest_collected(self):
        _write(self.root / "Setup.exe", _pe())
        _write(self.root / "locked" / "x.txt", b"x")
        real_scandir = os.scandir
        blocked = os.path.normcase(str(self.root / "locked"))

        def fake_scandir(path="."):
            if os.path.normcase(str(path)) == blocked:
                raise PermissionError(13, "Access is denied")
            return real_scandir(path)

        with mock.patch("adapt.core.bundle.os.scandir", side_effect=fake_scandir):
            bundle, _ = B.collect(B.BundleSpec(str(self.root)))
        self.assertEqual([f.path for f in bundle.files], ["Setup.exe"])
        self.assertEqual(bundle.skipped, [{"path": "locked", "reason": "cannot list the folder (Access is denied)"}])

    def test_a_member_that_raises_oserror_is_skipped_as_unreadable(self):
        for rel in ("a.txt", "b.txt", "c.txt"):
            _write(self.root / rel, rel)
        real_member = B._member

        def member(root, rel, size, hidden):
            if rel == "b.txt":
                raise PermissionError(13, "Access is denied")
            return real_member(root, rel, size, hidden)

        with mock.patch.object(B, "_member", side_effect=member):
            bundle, _ = B.collect(B.BundleSpec(str(self.root)))
        self.assertEqual([f.path for f in bundle.files], ["a.txt", "c.txt"])
        self.assertEqual(bundle.skipped, [{"path": "b.txt", "reason": "unreadable (Access is denied)"}])

    # Regression: hash_file() returns {} instead of raising, so _member() must raise for an unreadable file.
    def test_a_file_that_cannot_be_read_is_skipped_not_listed_with_empty_hashes(self):
        from ctypes import wintypes
        _write(self.root / "Setup.exe", _pe())
        locked = _write(self.root / "locked.bin", b"secret data")
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateFileW.restype = wintypes.HANDLE
        k32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
                                    wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        handle = k32.CreateFileW(str(locked), 0x80000000, 0, None, 3, 0x80, None)   # GENERIC_READ, no sharing
        if handle in (None, wintypes.HANDLE(-1).value):
            self.skipTest("cannot lock the file")
        self.addCleanup(k32.CloseHandle, handle)
        bundle, _ = B.collect(B.BundleSpec(str(self.root)))
        self.assertIsNone(bundle.file("locked.bin"))
        self.assertEqual([s["path"] for s in bundle.skipped], ["locked.bin"])
        self.assertTrue(bundle.skipped[0]["reason"].startswith("unreadable"))

    def test_empty_folder_raises(self):
        with self.assertRaises(B.BundleError) as cm:
            B.collect(B.BundleSpec(str(self.root)))
        self.assertIn("no readable files", str(cm.exception))

    def test_folder_with_only_empty_sub_folders_and_junctions_raises(self):
        (self.root / "empty" / "deeper").mkdir(parents=True)
        outside = self.tmp / "outside"
        _write(outside / "secret.txt", b"secret")
        _junction(self, self.root / "link", outside)
        with self.assertRaises(B.BundleError):
            B.collect(B.BundleSpec(str(self.root)))

    def test_missing_root_or_a_file_as_root_raises(self):
        with self.assertRaises(B.BundleError) as cm:
            B.collect(B.BundleSpec(str(self.tmp / "nothere")))
        self.assertIn("folder not found", str(cm.exception))
        with self.assertRaises(B.BundleError):
            B.collect(B.BundleSpec(str(_write(self.tmp / "file.exe", _pe()))))

    def test_cancel_before_the_walk_raises_bundle_error(self):
        _write(self.root / "Setup.exe", _pe())
        with self.assertRaises(B.BundleError):
            B.collect(B.BundleSpec(str(self.root)), cancelled=lambda: True)

    def test_cancel_while_hashing_returns_the_files_collected_so_far(self):
        for rel in ("a.txt", "b.txt", "c.txt"):
            _write(self.root / rel, rel)
        state = {"stop": False}
        real_member = B._member

        def member(*args):
            result = real_member(*args)
            state["stop"] = True
            return result

        with mock.patch.object(B, "_member", side_effect=member):
            bundle, _ = B.collect(B.BundleSpec(str(self.root)), cancelled=lambda: state["stop"])
        self.assertEqual([f.path for f in bundle.files], ["a.txt"])
        self.assertEqual(bundle.file_count, 1)

    def test_entry_choice_is_stored_on_the_bundle(self):
        _write(self.root / "Setup.exe", _pe())
        _write(self.root / "version.dll", _pe(dll=True))
        _write(self.root / "data" / "config.dat", b"cfg")
        bundle, warnings = B.collect(B.BundleSpec(str(self.root)))
        self.assertEqual(bundle.entry, "Setup.exe")
        self.assertTrue(bundle.entry_confident)
        self.assertTrue(bundle.entry_reason.startswith("highest score: pe_exe 100"))
        self.assertEqual([f.path for f in bundle.files if f.is_entry], ["Setup.exe"])
        self.assertIs(bundle.entry_file, bundle.file("Setup.exe"))
        self.assertEqual(warnings, [])

    def test_explicit_entry_of_the_spec_is_used(self):
        _write(self.root / "Setup.exe", _pe())
        _write(self.root / "sub" / "helper.exe", _pe())
        bundle, warnings = B.collect(B.BundleSpec(str(self.root), entry="HELPER.exe"))
        self.assertEqual(bundle.entry, "sub/helper.exe")
        self.assertEqual(bundle.entry_reason, "chosen by the user")
        self.assertTrue(bundle.entry_confident)
        self.assertEqual([f.path for f in bundle.files if f.is_entry], ["sub/helper.exe"])
        self.assertEqual(warnings, [])

    def test_unknown_explicit_entry_warns_and_chooses_automatically(self):
        _write(self.root / "Setup.exe", _pe())
        _write(self.root / "readme.txt", b"hi")
        bundle, warnings = B.collect(B.BundleSpec(str(self.root), entry="nothere.exe"))
        self.assertEqual(bundle.entry, "Setup.exe")
        self.assertEqual(warnings, ["requested entry file 'nothere.exe' is not part of the bundle - chosen "
                                    "automatically instead"])

    def test_uncertain_automatic_choice_warns_with_the_alternatives(self):
        _write(self.root / "aaa.exe", _pe())
        _write(self.root / "bbb.exe", _pe())
        _write(self.root / "ccc.exe", _pe())
        bundle, warnings = B.collect(B.BundleSpec(str(self.root)))
        self.assertEqual(bundle.entry, "aaa.exe")
        self.assertFalse(bundle.entry_confident)
        self.assertEqual(len(warnings), 1)
        self.assertIn("entry file chosen automatically: aaa.exe", warnings[0])
        self.assertIn("other candidates: bbb.exe, ccc.exe", warnings[0])

    def test_bundle_without_a_launchable_file_shows_the_largest_file(self):
        _write(self.root / "small.txt", b"a")
        _write(self.root / "big.dat", b"\0" * 5000)
        bundle, warnings = B.collect(B.BundleSpec(str(self.root)))
        self.assertEqual(bundle.entry, "big.dat")
        self.assertFalse(bundle.entry_confident)
        self.assertEqual(bundle.entry_reason, "no file in the bundle can be launched (largest file shown)")
        self.assertEqual(warnings, [])


# ================================================================================ collect() - listed files
class CollectListedFilesTests(unittest.TestCase):
    def setUp(self):
        self.tmp = _tmp(self)
        self.root = self.tmp / "pack"
        _write(self.root / "Setup.exe", _pe())
        _write(self.root / "sub" / "b.dll", _pe(dll=True))
        _write(self.root / "extra.txt", b"not selected")
        _write(self.tmp / "outside.txt", b"outside")

    def test_only_listed_files_are_collected(self):
        bundle, _ = B.collect(B.BundleSpec(str(self.root), files=["Setup.exe", "sub\\b.dll"]))
        self.assertEqual([f.path for f in bundle.files], ["Setup.exe", "sub/b.dll"])
        self.assertEqual(bundle.source, "files")
        self.assertEqual(bundle.skipped, [])
        self.assertEqual(bundle.entry, "Setup.exe")

    def test_duplicates_missing_files_and_paths_outside_the_root(self):
        spec = B.BundleSpec(str(self.root), files=["Setup.exe", "SETUP.EXE", "sub/b.dll", "missing.exe",
                                                    "../outside.txt", "sub/../../outside.txt",
                                                    str(self.tmp / "outside.txt")])
        bundle, _ = B.collect(spec)
        self.assertEqual([f.path for f in bundle.files], ["Setup.exe", "sub/b.dll"])
        reasons = {s["path"]: s["reason"] for s in bundle.skipped}
        self.assertEqual(set(reasons), {"missing.exe", "../outside.txt", "sub/../../outside.txt",
                                        B.normalize_rel(self.tmp / "outside.txt")})
        self.assertTrue(reasons["missing.exe"].startswith("unreadable ("))
        for rel, reason in reasons.items():
            if rel != "missing.exe":
                self.assertEqual(reason, "outside the bundle folder", rel)

    def test_folders_and_junctions_are_not_regular_files(self):
        outside = self.tmp / "outdir"
        _write(outside / "secret.txt", b"secret")
        _junction(self, self.root / "link", outside)
        bundle, _ = B.collect(B.BundleSpec(str(self.root), files=["Setup.exe", "sub", "link"]))
        self.assertEqual([f.path for f in bundle.files], ["Setup.exe"])
        self.assertEqual(bundle.skipped, [{"path": "sub", "reason": "not a regular file"},
                                          {"path": "link", "reason": "symbolic link or junction (not followed)"}])

    def test_hidden_listed_file_is_flagged(self):
        _hide(self.root / "sub" / "b.dll")
        bundle, _ = B.collect(B.BundleSpec(str(self.root), files=["Setup.exe", "sub/b.dll"]))
        self.assertTrue(bundle.file("sub/b.dll").hidden)
        self.assertFalse(bundle.file("Setup.exe").hidden)

    def test_limits_apply_in_listed_mode(self):
        bundle, warnings = B.collect(B.BundleSpec(str(self.root), files=["Setup.exe", "sub/b.dll", "extra.txt"]),
                                     B.CollectLimits(max_files=1))
        self.assertEqual([f.path for f in bundle.files], ["Setup.exe"])
        self.assertEqual([s["path"] for s in bundle.skipped], ["sub/b.dll", "extra.txt"])
        self.assertTrue(any(w.startswith("bundle limits reached: 2 file(s)") for w in warnings))

    def test_nothing_collectable_raises(self):
        with self.assertRaises(B.BundleError):
            B.collect(B.BundleSpec(str(self.root), files=["missing.exe", "../outside.txt"]))

    def test_from_files_spec_round_trip(self):
        spec = B.BundleSpec.from_files([self.root / "Setup.exe", self.root / "sub" / "b.dll"],
                                       entry=self.root / "sub" / "b.dll")
        bundle, warnings = B.collect(spec)
        self.assertEqual(Path(bundle.root), self.root)
        self.assertEqual([f.path for f in bundle.files], ["Setup.exe", "sub/b.dll"])
        self.assertEqual(bundle.entry, "sub/b.dll")
        self.assertEqual(bundle.name, "pack")
        self.assertEqual(warnings, [])


# ===================================================================================== rank / choose entry
class RankEntriesTests(unittest.TestCase):
    def test_exe_beats_dll_and_data_files_are_no_candidates(self):
        members = [_bf("tool.exe"), _bf("helper.dll", "pe_dll"), _bf("data.bin", "unknown"), _bf("notes.txt", "text")]
        ranked = B.rank_entries(members)
        self.assertEqual([(p, s) for p, s, _ in ranked], [("tool.exe", 120), ("helper.dll", 50)])
        self.assertEqual(_why(ranked, "tool.exe"), ["pe_exe 100", "top level +20"])

    def test_base_scores_order_launchable_types(self):
        members = [_bf("e.exe"), _bf("l.lnk", "lnk"), _bf("s.ps1", "script_ps1"), _bf("m.msi", "msi"),
                   _bf("d.dll", "pe_dll"), _bf("p.pdf", "pdf")]
        self.assertEqual([p for p, _s, _w in B.rank_entries(members)], ["l.lnk", "e.exe", "s.ps1", "m.msi",
                                                                        "p.pdf", "d.dll"])

    def test_top_level_is_preferred_over_nested(self):
        ranked = B.rank_entries([_bf("bin/a.exe"), _bf("zzzz.exe")])
        self.assertEqual(_scores(ranked), {"zzzz.exe": 120, "bin/a.exe": 100})
        self.assertEqual(ranked[0][0], "zzzz.exe")

    def test_top_level_is_relative_to_the_shallowest_member(self):
        scores = _scores(B.rank_entries([_bf("pack/alpha.exe"), _bf("pack/sub/beta.exe")]))
        self.assertEqual(scores, {"pack/alpha.exe": 120, "pack/sub/beta.exe": 100})
        scores = _scores(B.rank_entries([_bf("readme.txt", "text"), _bf("bin/alpha.exe")]))
        self.assertEqual(scores, {"bin/alpha.exe": 100})

    def test_name_hints_add_a_bonus(self):
        for name in ("setup.exe", "Install.exe", "my-installer.exe", "run_me.exe", "startup.exe", "Loader.exe",
                     "updater.exe", "invoice_2024.exe", "main.exe", "client.exe", "launcher.exe", "open.exe"):
            with self.subTest(name=name):
                ranked = B.rank_entries([_bf(name), _bf("qqqq.exe")])
                self.assertEqual(_scores(ranked)[name], 135)
                self.assertIn("name hint +15", _why(ranked, name))
        for name in ("qqqq.exe", "restart.exe", "rundll.exe", "runner.exe"):
            with self.subTest(name=name):
                self.assertEqual(_scores(B.rank_entries([_bf(name)]))[name], 120)

    def test_name_penalties(self):
        cases = {"unins000.exe": ("unins", 40), "uninstall.exe": ("unins", 40), "unins_setup.exe": ("unins", 40),
                 "vc_redist.x64.exe": ("vc_redist", 20), "VCRedist_x86.exe": ("vcredist", 20),
                 "dotnetfx45.exe": ("dotnetfx", 20), "CrashReporter.exe": ("crashreport", 20),
                 "crashpad_handler.exe": ("crashpad", 20)}
        for name, (pattern, penalty) in cases.items():
            with self.subTest(name=name):
                ranked = B.rank_entries([_bf(name)])
                self.assertEqual(_scores(ranked)[name], 120 - penalty)
                self.assertIn(f"name '{pattern}*' -{penalty}", _why(ranked, name))
                self.assertNotIn("name hint +15", _why(ranked, name))

    def test_hidden_members_are_penalised(self):
        ranked = B.rank_entries([_bf("alpha.exe", hidden=True), _bf("beta.bat", "script_bat")])
        self.assertEqual(_scores(ranked), {"alpha.exe": 95, "beta.bat": 90})
        self.assertIn("hidden -25", _why(ranked, "alpha.exe"))

    def test_ties_sort_by_depth_then_length_then_name(self):
        ranked = B.rank_entries([_bf("bbb.exe"), _bf("aaa.exe"), _bf("zz.exe"), _bf("x/a.exe")])
        self.assertEqual([p for p, _s, _w in ranked], ["zz.exe", "aaa.exe", "bbb.exe", "x/a.exe"])

    def test_no_candidates_give_an_empty_ranking(self):
        self.assertEqual(B.rank_entries([_bf("a.txt", "text"), _bf("b.bin", "unknown")]), [])
        self.assertEqual(B.rank_entries([]), [])


class ChooseEntryTests(unittest.TestCase):
    MEMBERS = [_bf("Setup.exe"), _bf("sub/Helper.exe"), _bf("other/tool.exe"), _bf("x/tool.exe"),
               _bf("readme.txt", "text")]

    def test_clear_winner_is_confident_and_lists_every_candidate(self):
        choice = B.choose_entry([_bf("tool.exe"), _bf("helper.dll", "pe_dll"), _bf("data.bin", "unknown")])
        self.assertEqual(choice.path, "tool.exe")
        self.assertTrue(choice.confident)
        self.assertEqual(choice.reason, "highest score: pe_exe 100, top level +20 = 120")
        self.assertEqual(choice.candidates, [("tool.exe", 120), ("helper.dll", 50)])
        self.assertEqual(choice.warning, "")

    def test_ties_are_not_confident(self):
        choice = B.choose_entry([_bf("bbb.exe"), _bf("aaa.exe")])
        self.assertEqual(choice.path, "aaa.exe")
        self.assertFalse(choice.confident)
        self.assertEqual(choice.candidates, [("aaa.exe", 120), ("bbb.exe", 120)])

    def test_confidence_needs_a_margin_of_ten_points(self):
        self.assertTrue(B.choose_entry([_bf("a.lnk", "lnk"), _bf("b.exe")]).confident)            # 130 vs 120
        self.assertFalse(B.choose_entry([_bf("a.bat", "script_bat"), _bf("b.msi", "msi")]).confident)  # 90/85

    def test_single_launchable_file(self):
        choice = B.choose_entry([_bf("only.exe"), _bf("data.bin", "unknown")])
        self.assertEqual((choice.path, choice.reason, choice.confident),
                         ("only.exe", "only file that can be launched", True))
        self.assertEqual(choice.candidates, [("only.exe", 120)])

    def test_no_launchable_member_returns_the_largest_file(self):
        choice = B.choose_entry([_bf("a.txt", "text", 10), _bf("b.bin", "unknown", 500),
                                 _bf("c.dat", "unknown", 500)])
        self.assertEqual(choice.path, "c.dat")
        self.assertFalse(choice.confident)
        self.assertEqual(choice.candidates, [])
        self.assertEqual(choice.reason, "no file in the bundle can be launched (largest file shown)")

    def test_explicit_entry_by_relative_path_is_normalised_and_case_insensitive(self):
        for explicit in ("sub/Helper.exe", "sub\\helper.EXE", "/SUB/HELPER.EXE", "./sub/helper.exe"):
            with self.subTest(explicit=explicit):
                choice = B.choose_entry(self.MEMBERS, explicit)
                self.assertEqual((choice.path, choice.reason, choice.confident, choice.warning),
                                 ("sub/Helper.exe", "chosen by the user", True, ""))
                self.assertEqual(choice.candidates[0], ("Setup.exe", 135))

    def test_explicit_entry_by_unique_file_name(self):
        self.assertEqual(B.choose_entry(self.MEMBERS, "HELPER.EXE").path, "sub/Helper.exe")
        self.assertEqual(B.choose_entry(self.MEMBERS, "setup.exe").path, "Setup.exe")

    def test_explicit_non_launchable_file_is_accepted(self):
        choice = B.choose_entry(self.MEMBERS, "readme.txt")
        self.assertEqual((choice.path, choice.reason, choice.confident), ("readme.txt", "chosen by the user", True))

    def test_unknown_or_ambiguous_explicit_entry_falls_back_with_a_warning(self):
        for explicit in ("nothere.exe", "tool.exe", "sub/tool.exe"):
            with self.subTest(explicit=explicit):
                choice = B.choose_entry(self.MEMBERS, explicit)
                self.assertEqual(choice.path, "Setup.exe")
                self.assertTrue(choice.reason.startswith("highest score:"))
                self.assertEqual(choice.warning, f"requested entry file '{explicit}' is not part of the bundle - "
                                                 f"chosen automatically instead")

    def test_unknown_explicit_entry_without_launchable_files_keeps_the_warning(self):
        choice = B.choose_entry([_bf("a.txt", "text", 5), _bf("b.dat", "unknown", 9)], "x.exe")
        self.assertEqual(choice.path, "b.dat")
        self.assertIn("'x.exe' is not part of the bundle", choice.warning)


class AutorunAndReferenceTests(unittest.TestCase):
    """Heuristics that read files below the root: autorun.inf targets and file names inside candidates."""

    def setUp(self):
        self.root = _tmp(self)

    def _autorun(self, text: str, rel: str = "autorun.inf", encoding: str = "utf-8") -> BundleFile:
        _write(self.root / rel, text.encode(encoding))
        return _bf(rel, "text")

    def test_autorun_open_target_wins(self):
        members = [_bf("Setup.exe"), _bf("zzz.exe"),
                   self._autorun("[AutoRun]\r\nicon=zzz.exe,0\r\nOPEN = ZZZ.EXE /silent\r\n")]
        ranked = B.rank_entries(members, self.root)
        self.assertEqual(ranked[0][0], "zzz.exe")
        self.assertEqual(_scores(ranked)["zzz.exe"], 1120)
        self.assertIn("named in autorun.inf +1000", _why(ranked, "zzz.exe"))
        self.assertTrue(B.choose_entry(members, root=str(self.root)).confident)

    def test_autorun_shellexecute_with_a_quoted_path_and_other_encodings(self):
        members = [_bf("Setup.exe"), _bf("tools dir/Run Me.exe")]
        for encoding in ("utf-8", "utf-16"):
            with self.subTest(encoding=encoding):
                inf = self._autorun('[autorun]\r\nshellexecute="tools dir\\Run Me.exe" -x\r\n', encoding=encoding)
                self.assertEqual(B.choose_entry(members + [inf], root=self.root).path, "tools dir/Run Me.exe")
        inf = self._autorun("[autorun]\r\nshell\\open\\command=.\\tools dir\\Run Me.exe\r\n")
        self.assertEqual(B.choose_entry(members + [inf], root=self.root).path, "Setup.exe")   # unquoted: "."
        inf = self._autorun("[autorun]\r\nshell\\open\\command=zzz.exe\r\n")
        self.assertEqual(B.choose_entry([_bf("Setup.exe"), _bf("zzz.exe"), inf], root=self.root).path, "zzz.exe")

    def test_autorun_is_ignored_outside_its_section_in_sub_folders_and_without_root(self):
        members = [_bf("Setup.exe"), _bf("zzz.exe")]
        inf = self._autorun("[other]\r\nopen=zzz.exe\r\n[autorun]\r\nicon=zzz.exe\r\n")
        self.assertEqual(B.choose_entry(members + [inf], root=self.root).path, "Setup.exe")
        nested = self._autorun("[autorun]\r\nopen=zzz.exe\r\n", rel="sub/autorun.inf")
        self.assertEqual(B.choose_entry(members + [nested], root=self.root).path, "Setup.exe")
        top = self._autorun("[autorun]\r\nopen=zzz.exe\r\n")
        self.assertEqual(B.choose_entry(members + [top]).path, "Setup.exe")                  # root None
        self.assertEqual(B.choose_entry(members + [top], root=self.root).path, "zzz.exe")

    def test_autorun_through_collect(self):
        _write(self.root / "Setup.exe", _pe())
        _write(self.root / "bin" / "real.exe", _pe())
        _write(self.root / "autorun.inf", "[autorun]\r\nopen=bin\\real.exe\r\nicon=Setup.exe\r\n")
        bundle, warnings = B.collect(B.BundleSpec(str(self.root)))
        self.assertEqual(bundle.entry, "bin/real.exe")
        self.assertIn("named in autorun.inf +1000", bundle.entry_reason)
        self.assertEqual(bundle.file("autorun.inf").category, "text")
        self.assertEqual(warnings, [])

    def test_exe_naming_another_member_gets_the_reference_bonus(self):
        _write(self.root / "alpha.exe", _pe(extra=b"\0LoadLibraryA\0PAYLOAD.DLL\0"))
        _write(self.root / "beta.exe", _pe())
        _write(self.root / "payload.dll", _pe(dll=True))
        bundle, _ = B.collect(B.BundleSpec(str(self.root)))
        ranked = B.rank_entries(bundle.files, self.root)
        self.assertEqual(_scores(ranked), {"alpha.exe": 140, "beta.exe": 120, "payload.dll": 40})
        self.assertIn("refers to 1 other file(s) +20", _why(ranked, "alpha.exe"))
        self.assertIn("started by 1 other file(s) -10", _why(ranked, "payload.dll"))
        self.assertEqual(bundle.entry, "alpha.exe")
        self.assertTrue(bundle.entry_confident)

    def test_utf16_names_count_and_short_names_and_self_references_do_not(self):
        _write(self.root / "alpha.exe", _pe(extra="Payload.dll".encode("utf-16-le") + b"\0alpha.exe\0a.js\0"))
        _write(self.root / "beta.exe", _pe())
        _write(self.root / "payload.dll", _pe(dll=True))
        _write(self.root / "a.js", b"var x = 1;")
        ranked = B.rank_entries(B.collect(B.BundleSpec(str(self.root)))[0].files, self.root)
        self.assertIn("refers to 1 other file(s) +20", _why(ranked, "alpha.exe"))
        self.assertFalse(any("started by" in w for w in _why(ranked, "a.js")))
        self.assertFalse(any("started by" in w for w in _why(ranked, "alpha.exe")))

    def test_reference_bonus_and_malus_are_capped(self):
        names = ["one.dll", "two.dll", "three.dll", "four.dll"]
        _write(self.root / "alpha.exe", _pe(extra=b"\0".join(n.encode() for n in names)))
        for n in names:
            _write(self.root / n, _pe(dll=True))
        for i in range(4):
            _write(self.root / f"c{i}.bat", "@echo off\r\nstart alpha.exe\r\n")
        ranked = B.rank_entries(B.collect(B.BundleSpec(str(self.root)))[0].files, self.root)
        self.assertIn("refers to 4 other file(s) +60", _why(ranked, "alpha.exe"))
        self.assertIn("started by 4 other file(s) -30", _why(ranked, "alpha.exe"))

    def test_reference_scan_is_skipped_above_the_budget(self):
        _write(self.root / "alpha.exe", _pe(extra=b"\0payload.dll\0"))
        _write(self.root / "beta.exe", _pe())
        _write(self.root / "payload.dll", _pe(dll=True))
        files = B.collect(B.BundleSpec(str(self.root)))[0].files
        within_budget = B.choose_entry(files, root=self.root)
        self.assertEqual(within_budget.candidates, [("alpha.exe", 140), ("beta.exe", 120), ("payload.dll", 40)])
        self.assertTrue(within_budget.confident)
        with mock.patch.object(B, "REFERENCE_SCAN_BUDGET", 0):          # 3 candidates x 3 names > 0
            choice = B.choose_entry(files, root=self.root)
        # no reference bonus / malus any more: a tie, broken by the shorter path
        self.assertEqual(choice.candidates, [("beta.exe", 120), ("alpha.exe", 120), ("payload.dll", 50)])
        self.assertEqual(choice.path, "beta.exe")
        self.assertFalse(choice.confident)


# ============================================================================================ stage_bundle
class StageBundleTests(unittest.TestCase):
    def setUp(self):
        self.tmp = _tmp(self)
        self.root = self.tmp / "src"
        _write(self.root / "Setup.exe", _pe())
        _write(self.root / "version.dll", _pe(dll=True, extra=b"dll"))
        _write(self.root / "data" / "deep" / "config.dat", b"cfg")
        _hide(self.root / "version.dll")
        self.bundle, _ = B.collect(B.BundleSpec(str(self.root)))

    def test_copies_every_file_with_its_folders_and_returns_the_staged_entry(self):
        dest = self.tmp / "stage" / "pack"
        entry = B.stage_bundle(self.bundle, dest)
        self.assertEqual(entry, dest / "Setup.exe")
        self.assertEqual(_files_below(dest), ["Setup.exe", "data/deep/config.dat", "version.dll"])
        for f in self.bundle.files:
            self.assertEqual((dest / f.path).read_bytes(), (self.root / f.path).read_bytes(), f.path)

    def test_reapplies_the_hidden_attribute(self):
        dest = self.tmp / "stage"
        B.stage_bundle(self.bundle, dest)
        self.assertTrue(_is_hidden(dest / "version.dll"))
        self.assertFalse(_is_hidden(dest / "Setup.exe"))
        self.assertFalse(_is_hidden(dest / "data" / "deep" / "config.dat"))

    def test_nested_entry_and_existing_destination(self):
        bundle, _ = B.collect(B.BundleSpec(str(self.root), entry="config.dat"))
        dest = self.tmp / "stage"
        dest.mkdir()
        self.assertEqual(B.stage_bundle(bundle, dest), dest / "data" / "deep" / "config.dat")

    def test_source_root_overrides_the_bundle_root(self):
        copy = self.tmp / "copy"
        shutil.copytree(self.root, copy)
        (copy / "Setup.exe").write_bytes(_pe(extra=b"changed"))
        entry = B.stage_bundle(self.bundle, self.tmp / "stage", source_root=copy)
        self.assertTrue(entry.read_bytes().endswith(b"changed"))

    def test_unsafe_relative_paths_are_rejected_and_nothing_lands_outside(self):
        _write(self.tmp / "evil.txt", b"evil")
        for bad in ("../evil.txt", "sub/../../evil.txt", "/evil.txt", "C:/evil.txt", "a//evil.txt"):
            with self.subTest(bad=bad):
                dest = self.tmp / "stage" / "pack"
                bundle = SampleBundle(name="x", root=str(self.root), entry="Setup.exe",
                                      files=[BundleFile("Setup.exe"), BundleFile(bad)])
                with self.assertRaises(OSError) as cm:
                    B.stage_bundle(bundle, dest)
                self.assertIn("unsafe path in bundle", str(cm.exception))
                self.assertFalse((self.tmp / "stage" / "evil.txt").exists())
                self.assertEqual(_files_below(self.tmp / "stage"), ["pack/Setup.exe"])
                shutil.rmtree(self.tmp / "stage")

    def test_missing_source_file_raises_oserror(self):
        bundle = SampleBundle(name="x", root=str(self.root), entry="gone.exe", files=[BundleFile("gone.exe")])
        with self.assertRaises(OSError):
            B.stage_bundle(bundle, self.tmp / "stage")


# ============================================================================================= extract_zip
class ExtractZipTests(unittest.TestCase):
    def setUp(self):
        self.tmp = _tmp(self)
        self.dest = self.tmp / "out"

    def test_extracts_sub_folders_and_reports_what_happened(self):
        members = {"Setup.exe": _pe(), "lib/x.dll": _pe(dll=True), "data/deep/c.dat": b"cfg" * 100}
        zp = _zip(self.tmp / "a.zip", members, zipfile.ZIP_DEFLATED)
        info = B.extract_zip(zp, self.dest)
        self.assertEqual(info, {"files": 3, "skipped": [], "password_used": None, "root": str(self.dest)})
        self.assertEqual(_files_below(self.dest), sorted(members))
        for rel, data in members.items():
            self.assertEqual((self.dest / rel).read_bytes(), data)

    def test_a_lone_top_level_folder_becomes_the_root(self):
        zp = _zip(self.tmp / "a.zip", {"pack/Setup.exe": _pe(), "pack/version.dll": _pe(dll=True),
                                       "__MACOSX/._Setup.exe": b"x", "__MACOSX/pack/._version.dll": b"x"})
        info = B.extract_zip(zp, self.dest)
        self.assertEqual(Path(info["root"]), self.dest / "pack")
        self.assertEqual(info["files"], 2)
        self.assertEqual(info["skipped"], [])
        self.assertFalse((self.dest / "__MACOSX").exists())
        deep = _zip(self.tmp / "b.zip", {"a/b/c/d/file.txt": b"x"})
        self.assertEqual(Path(B.extract_zip(deep, self.tmp / "o2")["root"]), self.tmp / "o2" / "a" / "b" / "c")
        lone_file = _zip(self.tmp / "c.zip", {"only.txt": b"x"})
        self.assertEqual(Path(B.extract_zip(lone_file, self.tmp / "o3")["root"]), self.tmp / "o3")

    def test_traversal_entries_are_skipped_and_never_written_outside(self):
        zp = self.tmp / "slip.zip"
        with zipfile.ZipFile(zp, "w") as zf:
            zf.writestr("ok/fine.txt", b"fine")
            zf.writestr("../up.txt", b"x")
            zi = zipfile.ZipInfo("placeholder")
            zi.filename = "..\\back.txt"                  # a literal backslash in the archive
            zf.writestr(zi, b"x")
            for name in ("/abs.txt", "C:/drive.txt", "c:rel.txt", "ok/../../esc.txt", "\\\\server\\share\\unc.txt"):
                zf.writestr(name, b"x")
        info = B.extract_zip(zp, self.dest)
        self.assertEqual(info["files"], 1)
        self.assertEqual(len(info["skipped"]), 7)
        self.assertTrue(all(s["reason"] == "unsafe path in the archive (not extracted)" for s in info["skipped"]))
        self.assertEqual(_files_below(self.tmp), ["out/ok/fine.txt", "slip.zip"])

    def test_unsafe_characters_and_reserved_names_are_sanitised(self):
        zp = _zip(self.tmp / "a.zip", {"inv<a>lid?.txt": b"1", "con.txt": b"2", "sub/LPT1": b"3",
                                       "trail. ": b"4", "x/a:b.txt": b"5", "keep.txt": b"6"})
        info = B.extract_zip(zp, self.dest)
        self.assertEqual(info["files"], 6)
        self.assertEqual(_files_below(self.dest), sorted(["inv_a_lid_.txt", "_con.txt", "sub/_LPT1", "trail",
                                                          "x/a_b.txt", "keep.txt"]))

    def test_safe_member_name(self):
        cases = {"../x.txt": "", "..\\x.txt": "", "/abs.txt": "", "\\abs.txt": "", "C:/abs.txt": "", "c:x": "",
                 "a/../../x": "", "./a/./b.txt": "a/b.txt", "a\\b.txt": "a/b.txt", "...": "_", ".. /x": "_/x",
                 "aux": "_aux", "Nul.tar.gz": "_Nul.tar.gz", "a|b*c": "a_b_c"}
        for name, expected in cases.items():
            with self.subTest(name=name):
                self.assertEqual(B._safe_member_name(name), expected)

    def test_names_that_differ_only_in_case_are_extracted_once(self):
        zp = _zip(self.tmp / "a.zip", {"Readme.txt": b"first", "README.TXT": b"second", "z.txt": b"z"})
        info = B.extract_zip(zp, self.dest)
        self.assertEqual(info["files"], 2)
        self.assertEqual(info["skipped"], [{"path": "README.TXT", "reason": "duplicate file name (differs only in case)"}])
        self.assertEqual((self.dest / "Readme.txt").read_bytes(), b"first")

    # Regression: a member whose folder collides with an extracted file used to abort the whole archive.
    def test_a_member_below_an_extracted_file_is_skipped_not_fatal(self):
        zp = _zip(self.tmp / "a.zip", {"a.txt": b"file", "a.txt/b.txt": b"nested", "c.txt": b"c"})
        info = B.extract_zip(zp, self.dest)
        self.assertEqual(info["files"], 2)
        self.assertEqual(info["skipped"], [{"path": "a.txt/b.txt", "reason":
                                            "a file with the same name as one of its folders was already extracted"}])
        self.assertEqual(_files_below(self.dest), ["a.txt", "c.txt"])

    def test_a_file_named_like_an_extracted_folder_is_skipped_with_its_own_reason(self):
        zp = _zip(self.tmp / "a.zip", {"a/b.txt": b"nested", "A": b"file", "c.txt": b"c"})
        info = B.extract_zip(zp, self.dest)
        self.assertEqual(info["files"], 2)
        self.assertEqual(info["skipped"], [{"path": "A", "reason": "a folder with the same name was already extracted"}])
        self.assertEqual(_files_below(self.dest), ["a/b.txt", "c.txt"])

    def test_zipcrypto_archive_is_extracted_with_the_password_list(self):
        zp = _raw_zip(self.tmp / "enc.zip", [
            {"name": "pack/Setup.exe", "data": _pe(), "password": b"infected"},
            {"name": "pack/sub/notes.txt", "data": b"hello world " * 40, "method": 8, "password": b"infected"},
            {"name": "pack/plain.txt", "data": b"plain"}])
        info = B.extract_zip(zp, self.dest, ["", "wrong", "infected", "virus"])
        self.assertEqual(info["password_used"], "infected")
        self.assertEqual(info["files"], 3)
        self.assertEqual(info["skipped"], [])
        self.assertEqual(Path(info["root"]), self.dest / "pack")
        self.assertEqual((self.dest / "pack" / "Setup.exe").read_bytes(), _pe())
        self.assertEqual((self.dest / "pack" / "sub" / "notes.txt").read_bytes(), b"hello world " * 40)

    def test_the_password_that_worked_is_tried_first_for_the_next_members(self):
        zp = _raw_zip(self.tmp / "enc.zip", [{"name": n, "data": n.encode() * 10, "password": b"malware"}
                                             for n in ("a.txt", "b.txt", "c.txt")])
        tried = []
        real = B._extract_member

        def spy(zf, info, target, pwd, budget):
            tried.append((info.filename, pwd))
            return real(zf, info, target, pwd, budget)

        with mock.patch.object(B, "_extract_member", side_effect=spy):
            info = B.extract_zip(zp, self.dest, ["infected", "malware", "virus"])
        self.assertEqual(info["password_used"], "malware")
        self.assertEqual(tried, [("a.txt", "infected"), ("a.txt", "malware"), ("b.txt", "malware"),
                                 ("c.txt", "malware")])

    def test_utf8_passwords(self):
        zp = _raw_zip(self.tmp / "enc.zip", [{"name": "a.txt", "data": b"x" * 20,
                                              "password": "pässwörd".encode("utf-8")}])
        self.assertEqual(B.extract_zip(zp, self.dest, ["pässwörd"])["password_used"], "pässwörd")

    def test_encrypted_archive_without_passwords_or_with_wrong_ones_raises(self):
        zp = _raw_zip(self.tmp / "enc.zip", [{"name": "a.txt", "data": b"secret", "password": b"infected"}])
        with self.assertRaises(B.BundleError) as cm:
            B.extract_zip(zp, self.tmp / "o1", ["", ""])
        self.assertIn("no archive passwords are configured", str(cm.exception))
        with self.assertRaises(B.BundleError) as cm:
            B.extract_zip(zp, self.tmp / "o2", ["wrong", "nope"])
        self.assertIn("none of the configured passwords", str(cm.exception))
        self.assertEqual(_files_below(self.tmp / "o2"), [])

    def test_aes_compression_method_99_gives_a_clear_error(self):
        for encrypted, passwords in ((True, ["infected"]), (False, [])):
            with self.subTest(encrypted=encrypted):
                zp = _zip(self.tmp / f"aes{encrypted}.zip", {"Setup.exe": _pe(), "b.txt": b"b"})
                _patch_zip(zp, 99, encrypted)
                with zipfile.ZipFile(zp) as zf:
                    self.assertEqual({i.compress_type for i in zf.infolist()}, {99})
                with self.assertRaises(B.BundleError) as cm:
                    B.extract_zip(zp, self.tmp / f"o{encrypted}", passwords)
                self.assertIn("unsupported ZIP compression or encryption (AES?)", str(cm.exception))
                self.assertIn("7-Zip", str(cm.exception))
        zp = _zip(self.tmp / "aes_nopw.zip", {"a.txt": b"a"})
        _patch_zip(zp, 99, True)
        with self.assertRaises(B.BundleError) as cm:
            B.extract_zip(zp, self.tmp / "o3", [])
        self.assertIn("no archive passwords are configured", str(cm.exception))

    def test_member_larger_than_the_size_budget_is_skipped_without_writing(self):
        zp = _zip(self.tmp / "bomb.zip", {"bomb.bin": b"\0" * (5 * MB), "ok.txt": b"ok"}, zipfile.ZIP_DEFLATED)
        self.assertLess(zp.stat().st_size, 64 * 1024)
        info = B.extract_zip(zp, self.dest, limits=B.CollectLimits(max_total_bytes=1 * MB))
        self.assertEqual(info["files"], 1)
        self.assertEqual(info["skipped"], [{"path": "bomb.bin",
                                            "reason": "archive content larger than the bundle size limit"}])
        self.assertEqual(_files_below(self.dest), ["ok.txt"])

    def test_a_lying_size_header_does_not_fill_the_disk(self):
        zp = _raw_zip(self.tmp / "liar.zip", [{"name": "bomb.bin", "data": b"\0" * (4 * MB), "method": 8,
                                               "size": 1000}, {"name": "ok.txt", "data": b"ok"}])
        info = B.extract_zip(zp, self.dest, limits=B.CollectLimits(max_total_bytes=1 * MB))
        self.assertEqual(info["files"], 1)
        self.assertEqual([s["path"] for s in info["skipped"]], ["bomb.bin"])
        self.assertTrue(info["skipped"][0]["reason"].startswith("cannot extract ("))
        self.assertEqual(_files_below(self.dest), ["ok.txt"])

    def test_streamed_member_over_budget_is_removed_and_extraction_continues(self):
        zp = _zip(self.tmp / "a.zip", {"big.bin": b"b" * 100, "small.txt": b"s"})
        real = B._extract_member

        def extract(zf, info, target, pwd, budget):
            if info.filename == "big.bin":
                target.write_bytes(b"partial")
                raise B._TooLarge()
            return real(zf, info, target, pwd, budget)

        with mock.patch.object(B, "_extract_member", side_effect=extract):
            info = B.extract_zip(zp, self.dest)
        self.assertEqual(info["skipped"], [{"path": "big.bin",
                                            "reason": "archive content larger than the bundle size limit"}])
        self.assertEqual(_files_below(self.dest), ["small.txt"])

    def test_extract_member_stops_once_the_budget_is_exceeded(self):
        zp = _zip(self.tmp / "a.zip", {"m.bin": b"m" * 100})
        target = self.tmp / "m.bin"
        with zipfile.ZipFile(zp) as zf:
            with self.assertRaises(B._TooLarge):
                B._extract_member(zf, zf.getinfo("m.bin"), target, None, 10)
            self.assertEqual(B._extract_member(zf, zf.getinfo("m.bin"), target, None, 100), 100)
        self.assertEqual(target.read_bytes(), b"m" * 100)

    def test_file_count_and_depth_limits(self):
        zp = _zip(self.tmp / "a.zip", {"a.txt": b"a", "b.txt": b"b", "c.txt": b"c", "d.txt": b"d"})
        info = B.extract_zip(zp, self.dest, limits=B.CollectLimits(max_files=2))
        self.assertEqual(info["files"], 2)
        self.assertEqual(info["skipped"], [{"path": "c.txt", "reason": "more than 2 files"},
                                           {"path": "d.txt", "reason": "more than 2 files"}])
        zp = _zip(self.tmp / "b.zip", {"x/ok.txt": b"1", "x/y/deep.txt": b"2", "top.txt": b"3"})
        info = B.extract_zip(zp, self.tmp / "o2", limits=B.CollectLimits(max_depth=1))
        self.assertEqual(info["skipped"], [{"path": "x/y/deep.txt", "reason": "deeper than 1 folder levels"}])
        self.assertEqual(_files_below(self.tmp / "o2"), ["top.txt", "x/ok.txt"])

    def test_corrupt_member_is_skipped_with_a_reason(self):
        zp = _zip(self.tmp / "a.zip", {"good.txt": b"good", "bad.txt": b"ABCDEFGH"})
        data = zp.read_bytes()
        zp.write_bytes(data.replace(b"ABCDEFGH", b"XXXXXXXX", 1))
        info = B.extract_zip(zp, self.dest)
        self.assertEqual(info["files"], 1)
        self.assertEqual([s["path"] for s in info["skipped"]], ["bad.txt"])
        self.assertIn("Bad CRC-32", info["skipped"][0]["reason"])
        self.assertEqual(_files_below(self.dest), ["good.txt"])

    def test_cancel(self):
        zp = _zip(self.tmp / "a.zip", {"first.txt": b"1", "second.txt": b"2", "third.txt": b"3"})
        with self.assertRaises(B.BundleError):
            B.extract_zip(zp, self.tmp / "o1", cancelled=lambda: True)
        dest = self.tmp / "o2"
        info = B.extract_zip(zp, dest, cancelled=lambda: (dest / "first.txt").exists())
        self.assertEqual(info["files"], 1)
        self.assertEqual(_files_below(dest), ["first.txt"])

    def test_unreadable_archives_and_archives_without_usable_members_raise(self):
        with self.assertRaises(B.BundleError):
            B.extract_zip(_write(self.tmp / "fake.zip", b"PK\3\4 not really"), self.tmp / "o1")
        with self.assertRaises(B.BundleError):
            B.extract_zip(self.tmp / "missing.zip", self.tmp / "o2")
        zp = _zip(self.tmp / "evil.zip", {"../a.txt": b"a", "__MACOSX/._a": b"m", "dir/": b""})
        with self.assertRaises(B.BundleError) as cm:
            B.extract_zip(zp, self.tmp / "o3")
        self.assertIn("no file that could be extracted", str(cm.exception))

    def test_is_zip_archive(self):
        self.assertTrue(B.is_zip_archive("archive", "application/zip"))
        for category, mime in (("archive", "application/x-rar"), ("office_ooxml", "application/zip"),
                               ("jar", "application/java-archive"), ("unknown", "application/zip")):
            self.assertFalse(B.is_zip_archive(category, mime), (category, mime))
        zp = _zip(self.tmp / "a.zip", {"a.txt": b"a"})
        info = identify(zp)
        self.assertTrue(B.is_zip_archive(info.category, info.mime))
        docx = _zip(self.tmp / "d.zip", {"word/document.xml": b"<w/>"})
        info = identify(docx)
        self.assertFalse(B.is_zip_archive(info.category, info.mime))


# ============================================================================================= remove_tree
class RemoveTreeTests(unittest.TestCase):
    def test_removes_read_only_and_hidden_files_and_folders(self):
        tmp = _tmp(self)
        root = tmp / "staging"
        ro = _write(root / "sub" / "deeper" / "ro.txt", b"ro")
        hidden_ro = _write(root / "hidden.dll", b"h")
        _hide(hidden_ro)
        for p in (ro, hidden_ro, root / "sub" / "deeper"):
            os.chmod(p, stat.S_IREAD)
        B.remove_tree(root)
        self.assertFalse(root.exists())
        B.remove_tree(str(tmp))
        self.assertFalse(tmp.exists())

    def test_missing_or_empty_paths_are_ignored(self):
        tmp = _tmp(self)
        for value in (tmp / "nothere", str(tmp / "nothere"), "", None):
            with self.subTest(value=value):
                B.remove_tree(value)
        self.assertTrue(tmp.exists())

    def test_errors_are_ignored(self):
        tmp = _tmp(self)
        root = tmp / "staging"
        busy = _write(root / "busy.txt", b"open")
        _write(root / "free.txt", b"free")
        with open(busy, "rb"):
            B.remove_tree(root)                      # must not raise although busy.txt cannot be deleted
            self.assertTrue(busy.exists())
            self.assertFalse((root / "free.txt").exists())
        B.remove_tree(root)
        self.assertFalse(root.exists())


# ================================================================================================ pe_brief
class PeBriefTests(unittest.TestCase):
    STATIC = {
        "hashes": {"sha256": "00" * 32},
        "pe": {
            "machine": "AMD64", "is_dll": True, "dll_name": "version.dll",
            "imports": {"KERNEL32.dll": ["LoadLibraryW"], "ntdll.dll": ["RtlAllocateHeap"],
                        "kernel32.DLL": ["GetProcAddress"], "msvcrt.dll": []},
            "exports": [
                {"name": "GetFileVersionInfoA", "ordinal": 1, "address": "0x1000",
                 "forwarder": "C:\\Windows\\System32\\version.GetFileVersionInfoA"},
                {"name": "GetFileVersionInfoW", "ordinal": 2, "address": "0x1010",
                 "forwarder": "version_orig.GetFileVersionInfoW"},
                {"name": "VerQueryValueW", "ordinal": 3, "address": "0x1020", "forwarder": "version_orig.#14"},
                {"name": "GetTickCount", "ordinal": 4, "address": "0x1030", "forwarder": "KERNEL32.GetTickCount"},
                {"name": "Helper", "ordinal": 5, "address": "0x1040", "forwarder": "api_orig.Helper"},
                {"name": "DllMain", "ordinal": 6, "address": "0x1100"},
                {"name": "Empty", "ordinal": 7, "address": "0x1200", "forwarder": ""},
            ],
            "signature": {"present": True, "size": 9000, "offset": "0x5000",
                          "common_names": ["Evil Corp", "Evil CA", "Evil Root", "Fourth"]},
        },
    }

    def test_realistic_static_section(self):
        self.assertEqual(B.pe_brief(self.STATIC), {
            "is_dll": True,
            "dll_name": "version.dll",
            "imports": ["kernel32.dll", "msvcrt.dll", "ntdll.dll"],
            "exports": 7,
            "forwarded_exports": 5,
            # unique DLL part, case-insensitive order (a plain sort would put the upper-case names first)
            "forward_targets": ["api_orig", "C:\\Windows\\System32\\version", "KERNEL32", "version_orig"],
            "signed": True,
            "signers": ["Evil Corp", "Evil CA", "Evil Root"],
        })

    # Regression: names that differ only in case (the same DLL for Windows) used to come out in the set's order,
    # which depends on the string-hash seed.
    def test_forward_targets_do_not_depend_on_the_string_hash_seed(self):
        static = {"pe": {"exports": [{"name": name, "forwarder": f"{dll}.{name}"} for name, dll in
                                     (("A", "version_orig"), ("B", "VERSION_ORIG"), ("C", "Version_Orig"))]}}
        code = ("import json, sys\n"
                "from adapt.core.bundle import pe_brief\n"
                "print(json.dumps(pe_brief(json.load(sys.stdin))['forward_targets']))\n")
        results = {}
        for seed in ("0", "1", "2", "3"):
            env = dict(os.environ, PYTHONHASHSEED=seed, PYTHONPATH=str(PROJECT_ROOT), PYTHONDONTWRITEBYTECODE="1")
            try:
                r = subprocess.run([sys.executable, "-c", code], input=json.dumps(static), capture_output=True,
                                   text=True, env=env, cwd=str(PROJECT_ROOT), timeout=60)
            except (OSError, subprocess.SubprocessError) as exc:
                self.skipTest(f"cannot start a helper interpreter: {exc}")
            if r.returncode != 0:
                self.skipTest(f"helper interpreter failed: {r.stderr[-500:]}")
            results[seed] = tuple(json.loads(r.stdout))
        self.assertEqual(len(set(results.values())), 1, results)
        self.assertEqual(results["0"], ("version_orig",))     # one DLL, first spelling kept

    def test_unsigned_executable_without_exports(self):
        brief = B.pe_brief({"pe": {"is_dll": False, "imports": {"user32.dll": ["MessageBoxW"]},
                                   "exports": [], "dll_name": "", "signature": {"present": False}}})
        self.assertEqual(brief, {"is_dll": False, "dll_name": "", "imports": ["user32.dll"], "exports": 0,
                                 "forwarded_exports": 0, "forward_targets": [], "signed": False, "signers": []})

    def test_empty_or_non_dict_input_gives_an_empty_dict(self):
        for static in ({}, None, [], "pe", 42, {"pe": {}}, {"pe": None}, {"pe": "garbage"}, {"pe": [1, 2]},
                       {"strings": {"pe": True}}):
            with self.subTest(static=static):
                self.assertEqual(B.pe_brief(static), {})

    def test_malformed_fields_are_tolerated(self):
        brief = B.pe_brief({"pe": {"is_dll": 1, "dll_name": None, "imports": ["kernel32.dll"],
                                   "exports": ["name", None, {"name": "a", "forwarder": None}, 5,
                                               {"forwarder": "nodot"}],
                                   "signature": "signed!", }})
        self.assertEqual(brief, {"is_dll": True, "dll_name": "", "imports": [], "exports": 2,
                                 "forwarded_exports": 1, "forward_targets": ["nodot"], "signed": False,
                                 "signers": []})
        brief = B.pe_brief({"pe": {"exports": None, "imports": None, "signature": {"present": True,
                                                                                  "common_names": None}}})
        self.assertEqual((brief["exports"], brief["imports"], brief["signed"], brief["signers"]), (0, [], True, []))

    def test_long_lists_are_truncated(self):
        pe = {"imports": {f"lib{i:03d}.dll": [] for i in range(250)},
              "exports": [{"name": f"f{i}", "forwarder": f"target{i:02d}.f{i}"} for i in range(15)]}
        brief = B.pe_brief({"pe": pe})
        self.assertEqual(len(brief["imports"]), 200)
        self.assertEqual(brief["imports"][0], "lib000.dll")
        self.assertEqual(brief["forwarded_exports"], 15)
        self.assertEqual(brief["forward_targets"], [f"target{i:02d}" for i in range(10)])


# =========================================================================================== SOURCE_TITLES
class SourceTitlesTests(unittest.TestCase):
    def test_every_source_the_code_produces_has_a_title(self):
        produced = {B.BundleSpec("C:\\x").kind, B.BundleSpec("C:\\x", files=["a.exe"]).kind,
                    B.BundleSpec.from_files([r"C:\x\a.exe"]).kind, SampleBundle(name="n", root="r").source,
                    "folder", "files", "archive", "image"}
        for source in produced:
            with self.subTest(source=source):
                self.assertIn(source, B.SOURCE_TITLES)
                self.assertTrue(B.SOURCE_TITLES[source].strip())
        self.assertEqual(set(B.SOURCE_TITLES), {"folder", "files", "archive", "image"})
        self.assertEqual(len(set(B.SOURCE_TITLES.values())), len(B.SOURCE_TITLES))


# ============================================================================== AnalysisReport.from_dict (bundle)
class ReportBundleLoadingTests(unittest.TestCase):
    """report.json -> AnalysisReport: the optional "bundle" section is a SampleBundle or None, never junk."""
    SAMPLE = {"path": "C:/x/a.exe", "name": "a.exe"}

    def test_a_bundle_object_is_loaded_with_its_files(self):
        from adapt.core.models import AnalysisReport
        rep = AnalysisReport.from_dict({"sample": self.SAMPLE, "bundle": {
            "name": "pack", "root": "C:/x", "entry": "a.exe",
            "files": [{"path": "a.exe", "is_entry": True}, {"path": "b.dll"}]}})
        self.assertIsInstance(rep.bundle, SampleBundle)
        self.assertEqual([type(f) for f in rep.bundle.files], [BundleFile, BundleFile])
        self.assertEqual(rep.bundle.entry_file.path, "a.exe")

    def test_a_damaged_bundle_value_is_dropped(self):
        from adapt.core.models import AnalysisReport
        for value in ("garbage", ["a", "b"], 5, True, None):
            with self.subTest(value=value):
                self.assertIsNone(AnalysisReport.from_dict({"sample": self.SAMPLE, "bundle": value}).bundle)

    def test_a_round_trip_keeps_the_bundle_and_an_object_passed_in_is_kept(self):
        from adapt.core.models import AnalysisReport
        bundle = SampleBundle(name="pack", root="C:/x", entry="a.exe", files=[BundleFile(path="a.exe", is_entry=True)])
        rep = AnalysisReport.from_dict({"sample": self.SAMPLE, "bundle": bundle})
        self.assertIs(rep.bundle, bundle)
        rep2 = AnalysisReport.from_dict(json.loads(json.dumps(rep.to_dict(), default=str)))
        self.assertEqual(rep2.bundle, bundle)


if __name__ == "__main__":
    unittest.main()
