"""Tests for multi-file samples ("bundles") in the disposable-VM path.

Covered (adapt/core/vm/exchange.py, runner.py, guest.py):

* ``build_job`` / ``bundle_job`` / ``bundle_folder`` - the ``bundle`` entry of job.json for a folder sample
  (relative paths with ``/``, sizes, hashes, entry, combined SHA-256, no host path), the sample path
  ``sample/<folder>/<entry>``, an entry in a sub-folder, safe exchange folder names, and the unchanged
  single-file job format (no ``bundle`` key, ``sample/<name>``);
* ``validate_job`` with a bundle - unsafe relative paths (``..``, absolute, drive letters, UNC, empty parts)
  in the file list and in the bundle folder, an empty / oversized / non-list file list (``MAX_BUNDLE_FILES``),
  an entry that is missing or not one of the files, a sample path that is not ``<root>/<entry>``, case and
  separator differences, duplicate paths and a ``bundle`` value that is not an object;
* ``bundle_from_job`` - rebuilding the bundle in the guest (round trip of every field, defaults, separator
  normalisation, size coercion, lone surrogates);
* ``VMRunner._prepare_exchange`` / ``run`` - every file of the bundle is copied below ``in\\sample\\<folder>``
  with its structure and hidden attribute instead of the single sample file, job.json matches the copies,
  copy failures (antivirus, missing file, unsafe path) become a ``VMError`` and leave nothing behind, a full
  run with the simulated guest, and the single-file path;
* the guest agent (``_run_job`` / ``run_guest``) - the rebuilt bundle handed to the dynamic phase and written
  to report.json (also with the entry in a sub-folder), upper-case hashes and files without a hash, and the
  refusal to run when a file is missing, replaced by a folder, modified, duplicated with another hash, locked
  or unreadable, outside the bundle folder, or the bundle folder itself is missing / outside the job folder
  (clear message in done.json / status.json, with or without the antivirus hint, nothing launched), and
  ``run_guest`` rejecting an invalid bundle job with exit code 2 before anything runs.

Safety: nothing is executed. Windows Sandbox is never started - the VM is the fake provider of
``_vm_fixtures`` (simulated guest thread, never the loopback mode), the guest's dynamic phase is a fake
pipeline, ``_shutdown_sandbox`` / ``logging.shutdown`` are recording mocks and ``subprocess.Popen``,
``run_command`` and ``run_powershell`` raise if the guest agent tries to use them.

Run with::

    python -m unittest tests.core.test_vm_bundle -v
"""

from __future__ import annotations

import copy
import ctypes
import json
import logging
import os
import shutil
import stat
import sys
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _vm_fixtures as F  # noqa: E402

from adapt.core.bundle import BundleSpec, collect, combined_hash, is_safe_rel, stage_bundle  # noqa: E402
from adapt.core.events import EventBus  # noqa: E402
from adapt.core.models import BundleFile, SampleBundle  # noqa: E402
from adapt.core.utils import hash_file  # noqa: E402
from adapt.core.vm import guest  # noqa: E402
from adapt.core.vm.base import VMError  # noqa: E402
from adapt.core.vm.exchange import (DONE_FILE, JOB_FILE, MAX_BUNDLE_FILES, MAX_DONE_BYTES,  # noqa: E402
                                    MAX_STATUS_BYTES, REPORT_FILE, RESULT_DIR, SAMPLE_DIR, STATUS_FILE,
                                    ExchangeError, build_job, bundle_folder, bundle_from_job, bundle_job,
                                    read_json_limited, validate_job)
from adapt.core.vm.runner import VMRunner, find_adapt_build  # noqa: E402

#: the originals, captured before any test patches the module
REAL_RUN_JOB = guest._run_job
ORIGINAL_STATUS_WRITER = guest._StatusWriter

RUN_ID = "bundle_test_run"
SYSTEM32 = Path(os.environ.get("WINDIR", r"C:\Windows")) / "System32"
EXE_SOURCE = F.BENIGN_SOURCE                       # whoami.exe - copied, never executed
DLL_SOURCE = SYSTEM32 / "version.dll"
CONFIG_BYTES = b"[settings]\r\nserver=203.0.113.7\r\nport=8443\r\n"
PAYLOAD_BYTES = b"\x00ENCRYPTED-PAYLOAD\x00" * 16

PACK_NAME = "Invoice Pack"
PACK_FOLDER = "Invoice_Pack"                       # bundle_folder(): the name made safe for a folder
PACK_ROOT = f"{SAMPLE_DIR}/{PACK_FOLDER}"
PACK_ENTRY = "Setup.exe"
PACK_FILES = ["Setup.exe", "data/config.dat", "data/payload.bin", "version.dll"]
HIDDEN_FILE = "data/payload.bin"

BUNDLE_FILE_KEYS = {"path", "size", "md5", "sha1", "sha256", "file_type", "category", "extension", "is_entry",
                    "hidden", "analysed", "note"}
BUNDLE_JOB_KEYS = {"name", "root", "entry", "entry_reason", "entry_confident", "source", "sha256", "total_size",
                   "files"}

AV_HINT = " - see the vm.disable_guest_defender setting"
MISSING_SAMPLE = "the sample is missing from the job folder (removed by antivirus in the VM?)"
MISSING_FOLDER = "the files of the multi-file sample are missing from the job folder"
SAMPLE_MISMATCH = "the sample inside the VM does not match the host's SHA-256"
BAD_FILE_PATH = "job.json: invalid file path in the multi-file sample"
BAD_FOLDER = "job.json: invalid folder of the multi-file sample"
BAD_FILE_LIST = "job.json: invalid file list of the multi-file sample"
BAD_ENTRY = "job.json: the entry file is not part of the multi-file sample"
NOT_AN_OBJECT = "job.json: 'bundle' must be an object"

#: relative paths that would leave the bundle folder (or are not relative at all)
UNSAFE_PATHS = ("../escape.txt", "..\\escape.txt", "data/../../escape.txt", "data\\..\\..\\escape.txt", "..",
                "/Windows/win.ini", "\\Windows\\win.ini", "C:/Windows/win.ini", "C:\\Windows\\win.ini",
                "C:escape.txt", "\\\\server\\share\\escape.txt", "//server/share/escape.txt",
                "data//config.dat", "data/", "Setup.exe:stream", "")


def setUpModule() -> None:
    F.WORK.mkdir(parents=True, exist_ok=True)


def tearDownModule() -> None:
    F.cleanup()


# ----------------------------------------------------------------- helpers
def set_hidden(path: Path) -> None:
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    attrs = kernel32.GetFileAttributesW(str(path))
    if attrs in (-1, 0xFFFFFFFF) or not kernel32.SetFileAttributesW(str(path), attrs | stat.FILE_ATTRIBUTE_HIDDEN):
        raise OSError(ctypes.get_last_error(), f"cannot hide {path}")


def is_hidden(path: Path) -> bool:
    return bool(os.stat(path).st_file_attributes & stat.FILE_ATTRIBUTE_HIDDEN)


def sha256(path: Path) -> str:
    return hash_file(path, ("sha256",))["sha256"]


def make_pack(parent: Path, name: str = PACK_NAME) -> Path:
    """A folder sample: Setup.exe + version.dll + data\\config.dat + hidden data\\payload.bin."""
    folder = parent / name
    (folder / "data").mkdir(parents=True)
    shutil.copyfile(EXE_SOURCE, folder / "Setup.exe")
    shutil.copyfile(DLL_SOURCE, folder / "version.dll")
    (folder / "data" / "config.dat").write_bytes(CONFIG_BYTES)
    (folder / "data" / "payload.bin").write_bytes(PAYLOAD_BYTES)
    set_hidden(folder / "data" / "payload.bin")
    return folder


def make_tools(parent: Path) -> Path:
    """A folder whose entry sits in a sub-folder: Tools\\bin\\app.exe + Tools\\lib\\helper.dll."""
    folder = parent / "Tools"
    (folder / "bin").mkdir(parents=True)
    (folder / "lib").mkdir()
    shutil.copyfile(EXE_SOURCE, folder / "bin" / "app.exe")
    shutil.copyfile(DLL_SOURCE, folder / "lib" / "helper.dll")
    return folder


def collect_folder(folder: Path, entry: str = "") -> SampleBundle:
    bundle, _warnings = collect(BundleSpec(root=str(folder), entry=entry))
    return bundle


def bundle_ctx(tmp: Path, cfg, bundle: SampleBundle, **kwargs):
    """An analysis context like the pipeline builds it for a bundle: the sample is the entry file."""
    entry_path = Path(bundle.root).joinpath(*bundle.entry.split("/"))
    ctx = F.make_ctx(tmp, cfg, sample_path=entry_path, **kwargs)
    ctx.report.bundle = bundle
    return ctx


def json_round_trip(data):
    return json.loads(json.dumps(data))


class _HostJob:
    """One host side (folder sample, context, job) per test class - building a job parses the configuration."""

    def __init__(self, tag: str, make=make_pack, entry: str = "") -> None:
        self.tmp = F.temp_dir(tag)
        self.cfg = F.make_config(self.tmp)
        self.folder = make(self.tmp / "samples")
        self.bundle = collect_folder(self.folder, entry)
        self.ctx = bundle_ctx(self.tmp, self.cfg, self.bundle)
        self.job = json_round_trip(build_job(self.ctx, RUN_ID))

    def fresh_job(self) -> dict:
        return copy.deepcopy(self.job)

    def close(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)


# =============================================================== build_job
class BundleJobTests(unittest.TestCase):
    """``build_job`` for a folder sample: the ``bundle`` entry of job.json and the sample path."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.host = _HostJob("bundle_job")

    @classmethod
    def tearDownClass(cls) -> None:
        cls.host.close()

    def setUp(self) -> None:
        self.bundle = self.host.bundle
        self.job = self.host.fresh_job()

    def test_the_host_bundle_has_the_expected_files_entry_and_hidden_payload(self):
        # precondition for everything below: collect() saw the folder the way the tests expect
        self.assertEqual(sorted(f.path for f in self.bundle.files), PACK_FILES)
        self.assertEqual(self.bundle.entry, PACK_ENTRY)
        self.assertEqual(self.bundle.name, PACK_NAME)
        self.assertEqual([f.path for f in self.bundle.files if f.hidden], [HIDDEN_FILE])
        self.assertEqual([f.path for f in self.bundle.files if f.is_entry], [PACK_ENTRY])

    def test_the_job_carries_a_bundle_entry_with_every_field(self):
        spec = self.job["bundle"]
        self.assertEqual(set(spec), BUNDLE_JOB_KEYS)
        self.assertEqual(spec["name"], PACK_NAME)
        self.assertEqual(spec["root"], PACK_ROOT)
        self.assertEqual(spec["entry"], PACK_ENTRY)
        self.assertEqual(spec["entry_reason"], self.bundle.entry_reason)
        self.assertIs(spec["entry_confident"], bool(self.bundle.entry_confident))
        self.assertEqual(spec["source"], "folder")
        self.assertEqual(spec["sha256"], combined_hash(self.bundle.files))
        self.assertEqual(spec["total_size"], sum((self.host.folder / p).stat().st_size for p in PACK_FILES))

    def test_every_file_is_listed_with_its_relative_path_size_and_hashes(self):
        files = self.job["bundle"]["files"]
        self.assertEqual(sorted(item["path"] for item in files), PACK_FILES)       # "/" separators only
        for item in files:
            with self.subTest(path=item["path"]):
                self.assertEqual(set(item), BUNDLE_FILE_KEYS)
                source = self.host.folder.joinpath(*item["path"].split("/"))
                hashes = hash_file(source, ("md5", "sha1", "sha256"))
                self.assertEqual((item["md5"], item["sha1"], item["sha256"]),
                                 (hashes["md5"], hashes["sha1"], hashes["sha256"]))
                self.assertEqual(item["size"], source.stat().st_size)
                self.assertEqual(item["is_entry"], item["path"] == PACK_ENTRY)
                self.assertEqual(item["hidden"], item["path"] == HIDDEN_FILE)
                self.assertTrue(is_safe_rel(item["path"]))

    def test_the_sample_points_at_the_entry_inside_the_bundle_folder(self):
        sample = self.job["sample"]
        entry = self.host.folder / PACK_ENTRY
        self.assertEqual(sample["file"], f"{PACK_ROOT}/{PACK_ENTRY}")
        self.assertEqual(sample["name"], PACK_ENTRY)
        self.assertEqual(sample["sha256"], sha256(entry))
        self.assertEqual(sample["size"], entry.stat().st_size)
        self.assertEqual(sample["category"], self.bundle.entry_file.category)

    def test_the_job_contains_no_host_path(self):
        text = json.dumps(self.job)
        for host_path in (str(self.host.folder), str(self.host.tmp), self.host.folder.as_posix()):
            self.assertNotIn(json.dumps(host_path)[1:-1], text)
        self.assertNotIn(F.HOST_USER, text)

    def test_the_job_passes_the_guest_validation(self):
        self.assertIs(validate_job(self.job), self.job)

    def test_the_job_entry_matches_bundle_job(self):
        self.assertEqual(self.job["bundle"], json_round_trip(bundle_job(self.bundle)))

    def test_a_single_file_sample_keeps_the_old_job_format(self):
        tmp = F.temp_dir("bundle_single")
        self.addCleanup(shutil.rmtree, tmp, True)
        ctx = F.make_ctx(tmp, self.host.cfg)
        self.assertIsNone(ctx.report.bundle)
        job = json_round_trip(build_job(ctx, RUN_ID))
        self.assertNotIn("bundle", job)
        self.assertEqual(job["sample"]["file"], f"{SAMPLE_DIR}/sample.exe")
        self.assertEqual(job["sample"]["name"], "sample.exe")
        self.assertIs(validate_job(job), job)


class NestedEntryJobTests(unittest.TestCase):
    """A bundle whose entry is in a sub-folder (``bin/app.exe``)."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.host = _HostJob("bundle_nested", make=make_tools)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.host.close()

    def test_the_entry_keeps_its_sub_folder(self):
        job = self.host.fresh_job()
        self.assertEqual(self.host.bundle.entry, "bin/app.exe")                    # precondition
        self.assertEqual(job["bundle"]["root"], f"{SAMPLE_DIR}/Tools")
        self.assertEqual(job["bundle"]["entry"], "bin/app.exe")
        self.assertEqual(job["sample"]["file"], f"{SAMPLE_DIR}/Tools/bin/app.exe")
        self.assertEqual(job["sample"]["name"], "app.exe")
        self.assertEqual(sorted(f["path"] for f in job["bundle"]["files"]), ["bin/app.exe", "lib/helper.dll"])
        self.assertIs(validate_job(job), job)


class BundleFolderTests(unittest.TestCase):
    """``bundle_folder``: the folder below ``in\\sample`` is always one safe path component."""

    def folder(self, name: str) -> str:
        return bundle_folder(SampleBundle(name=name, root=r"C:\host\folder"))

    def test_spaces_become_underscores(self):
        self.assertEqual(self.folder(PACK_NAME), PACK_FOLDER)

    def test_an_empty_name_falls_back_to_sample(self):
        self.assertEqual(self.folder(""), "sample")

    def test_unsafe_names_become_a_single_safe_component(self):
        for name in ("..", "../../evil", "..\\..\\evil", "C:\\Windows", "/etc/passwd", "a/b\\c", "con",
                     "x" * 300, "inv<>:\"|?*oice", " . ", "\u00e9t\u00e9 2024"):
            with self.subTest(name=name):
                folder = self.folder(name)
                self.assertTrue(folder)
                self.assertTrue(is_safe_rel(folder), folder)
                self.assertNotIn("/", folder)
                self.assertNotIn("\\", folder)
                self.assertNotIn(folder, (".", ".."))
                self.assertLessEqual(len(folder), 60)
                root = f"{SAMPLE_DIR}/{folder}"
                self.assertTrue(is_safe_rel(root))


# ============================================================ validate_job
class ValidateBundleJobTests(unittest.TestCase):
    """``validate_job`` (guest side) for jobs that carry a bundle."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.host = _HostJob("bundle_validate")

    @classmethod
    def tearDownClass(cls) -> None:
        cls.host.close()

    def setUp(self) -> None:
        self.job = self.host.fresh_job()
        self.spec = self.job["bundle"]

    def item(self, path: str) -> dict:
        return next(f for f in self.spec["files"] if f["path"] == path)

    def assertRejected(self, job: dict, message: str) -> None:
        with self.assertRaises(ExchangeError) as cm:
            validate_job(job)
        self.assertEqual(str(cm.exception), message)

    def test_the_unsafe_path_list_is_unsafe(self):
        for path in UNSAFE_PATHS:
            with self.subTest(path=path):
                self.assertFalse(is_safe_rel(path))

    def test_a_valid_bundle_job_is_accepted(self):
        self.assertIs(validate_job(self.job), self.job)

    def test_unsafe_file_paths_are_rejected(self):
        for path in UNSAFE_PATHS:
            with self.subTest(path=path):
                job = self.host.fresh_job()
                next(f for f in job["bundle"]["files"] if f["path"] == "data/config.dat")["path"] = path
                self.assertRejected(job, BAD_FILE_PATH)

    def test_an_unsafe_extra_file_is_rejected(self):
        for path in UNSAFE_PATHS:
            with self.subTest(path=path):
                job = self.host.fresh_job()
                job["bundle"]["files"].append(dict(self.item("version.dll"), path=path, is_entry=False))
                self.assertRejected(job, BAD_FILE_PATH)

    def test_file_items_that_are_not_objects_or_have_no_path_are_rejected(self):
        for bad in ("Setup.exe", None, 42, ["Setup.exe"], {"size": 1}, {"path": None}, {"path": ""}):
            with self.subTest(item=bad):
                job = self.host.fresh_job()
                job["bundle"]["files"].append(bad)
                self.assertRejected(job, BAD_FILE_PATH)

    def test_unsafe_bundle_folders_are_rejected(self):
        for root in ("../sample/Invoice_Pack", "sample/../../outside", "..", "/sample/Invoice_Pack",
                     "\\sample\\Invoice_Pack", "C:/ADAPT_In/sample", "C:\\ADAPT_In\\sample", "C:sample",
                     "\\\\server\\share\\sample", "sample//Invoice_Pack", "sample/", "", None):
            with self.subTest(root=root):
                job = self.host.fresh_job()
                job["bundle"]["root"] = root
                self.assertRejected(job, BAD_FOLDER)

    def test_a_missing_bundle_folder_key_is_rejected(self):
        del self.spec["root"]
        self.assertRejected(self.job, BAD_FOLDER)

    def test_the_bundle_folder_may_use_backslashes(self):
        self.spec["root"] = "sample\\Invoice_Pack"
        self.assertIs(validate_job(self.job), self.job)

    def test_the_file_list_must_be_a_non_empty_list(self):
        for files in (None, [], {}, "Setup.exe", 5, {"path": "Setup.exe"}):
            with self.subTest(files=files):
                job = self.host.fresh_job()
                job["bundle"]["files"] = files
                self.assertRejected(job, BAD_FILE_LIST)
        del self.spec["files"]
        self.assertRejected(self.job, BAD_FILE_LIST)

    def test_the_file_limit(self):
        self.assertEqual(MAX_BUNDLE_FILES, 5000)
        filler = [{"path": f"filler/f{i:05d}.dat", "size": 1, "sha256": ""}
                  for i in range(MAX_BUNDLE_FILES - len(self.spec["files"]))]
        self.spec["files"].extend(filler)
        self.assertEqual(len(self.spec["files"]), MAX_BUNDLE_FILES)
        self.assertIs(validate_job(self.job), self.job)                          # exactly the limit is fine
        self.spec["files"].append({"path": "filler/one-too-many.dat", "size": 1, "sha256": ""})
        self.assertRejected(self.job, BAD_FILE_LIST)

    def test_the_entry_must_be_one_of_the_files(self):
        for entry in ("missing.exe", "data", "data/missing.dll", "Setup.exe.bak"):
            with self.subTest(entry=entry):
                job = self.host.fresh_job()
                job["bundle"]["entry"] = entry
                job["sample"]["file"] = f"{PACK_ROOT}/{entry}"                    # consistent sample path
                self.assertRejected(job, BAD_ENTRY)

    def test_a_missing_entry_is_rejected(self):
        for entry in ("", None):
            with self.subTest(entry=entry):
                job = self.host.fresh_job()
                job["bundle"]["entry"] = entry
                self.assertRejected(job, BAD_ENTRY)
        del self.spec["entry"]
        self.assertRejected(self.job, BAD_ENTRY)

    def test_the_entry_file_must_stay_in_the_file_list(self):
        self.spec["files"] = [f for f in self.spec["files"] if f["path"] != PACK_ENTRY]
        self.assertRejected(self.job, BAD_ENTRY)

    def test_the_sample_must_be_the_entry_inside_the_bundle_folder(self):
        for file in (f"{SAMPLE_DIR}/{PACK_ENTRY}",              # the single-file layout
                     f"{PACK_ROOT}/version.dll",                # another file of the bundle
                     f"{SAMPLE_DIR}/Other/{PACK_ENTRY}",        # another folder
                     f"{PACK_ROOT}/data/{PACK_ENTRY}"):
            with self.subTest(file=file):
                job = self.host.fresh_job()
                job["sample"]["file"] = file
                self.assertRejected(job, BAD_ENTRY)

    def test_case_and_separator_differences_are_accepted(self):
        self.spec["entry"] = "SETUP.EXE"
        self.item("data/config.dat")["path"] = "Data\\Config.DAT"
        self.job["sample"]["file"] = "sample\\invoice_pack\\setup.exe"
        self.assertIs(validate_job(self.job), self.job)

    def test_duplicate_paths_are_not_rejected(self):
        # validation only checks the shape; the guest still verifies every listed copy (see the guest tests)
        self.spec["files"].append(copy.deepcopy(self.item("version.dll")))
        self.spec["files"].append(dict(self.item("data/config.dat"), path="DATA/CONFIG.DAT"))
        self.assertIs(validate_job(self.job), self.job)

    def test_a_bundle_that_is_not_an_object_is_rejected(self):
        for value in ([], ["Setup.exe"], PACK_ROOT, 42, True, False, 0, ""):
            with self.subTest(bundle=value):
                job = self.host.fresh_job()
                job["bundle"] = value
                self.assertRejected(job, NOT_AN_OBJECT)

    def test_a_null_bundle_is_a_single_file_job(self):
        self.job["bundle"] = None
        self.assertIs(validate_job(self.job), self.job)

    def test_the_sample_path_is_checked_before_the_bundle(self):
        for file in ("../Setup.exe", f"{PACK_ROOT}/../../Setup.exe", "C:/ADAPT_In/sample/Setup.exe"):
            with self.subTest(file=file):
                job = self.host.fresh_job()
                job["sample"]["file"] = file
                job["bundle"]["files"].append({"path": "../escape.txt"})
                self.assertRejected(job, "job.json: invalid sample path")


# ========================================================= bundle_from_job
class BundleFromJobTests(unittest.TestCase):
    """``bundle_from_job``: the bundle rebuilt inside the guest from the (validated) job."""

    GUEST_ROOT = Path(r"C:\ADAPT_In\sample\Invoice_Pack")

    @classmethod
    def setUpClass(cls) -> None:
        cls.host = _HostJob("bundle_from_job")

    @classmethod
    def tearDownClass(cls) -> None:
        cls.host.close()

    def test_round_trip_keeps_every_field(self):
        original = self.host.bundle
        rebuilt = bundle_from_job(self.host.fresh_job()["bundle"], self.GUEST_ROOT)
        self.assertIsInstance(rebuilt, SampleBundle)
        self.assertEqual(rebuilt.root, str(self.GUEST_ROOT))                    # the guest folder, not the host's
        for attr in ("name", "entry", "entry_reason", "entry_confident", "source", "sha256", "total_size",
                     "file_count"):
            self.assertEqual(getattr(rebuilt, attr), getattr(original, attr), attr)
        self.assertEqual([f.path for f in rebuilt.files], [f.path for f in original.files])
        for before, after in zip(original.files, rebuilt.files):
            for key in BUNDLE_FILE_KEYS:
                self.assertEqual(getattr(after, key), getattr(before, key), f"{before.path}: {key}")
        self.assertEqual(rebuilt.entry_file.path, PACK_ENTRY)
        self.assertEqual(rebuilt.skipped, [])                                   # host-only details
        self.assertEqual(rebuilt.archive, {})

    def test_the_root_may_be_a_string(self):
        rebuilt = bundle_from_job(self.host.fresh_job()["bundle"], str(self.GUEST_ROOT))
        self.assertEqual(rebuilt.root, str(self.GUEST_ROOT))

    def test_defaults_for_a_minimal_entry(self):
        rebuilt = bundle_from_job({"files": [{"path": "a.exe"}]}, self.GUEST_ROOT)
        self.assertEqual((rebuilt.name, rebuilt.entry, rebuilt.entry_reason, rebuilt.sha256, rebuilt.source),
                         ("Invoice_Pack", "", "", "", "folder"))
        self.assertIs(rebuilt.entry_confident, True)
        self.assertEqual((rebuilt.file_count, rebuilt.total_size), (1, 0))
        self.assertEqual(rebuilt.files, [BundleFile(path="a.exe")])
        self.assertEqual(bundle_from_job({}, self.GUEST_ROOT).files, [])

    def test_backslashes_in_file_paths_become_slashes(self):
        rebuilt = bundle_from_job({"files": [{"path": "data\\sub\\config.dat"}]}, self.GUEST_ROOT)
        self.assertEqual(rebuilt.files[0].path, "data/sub/config.dat")

    def test_sizes_are_coerced_to_non_negative_integers(self):
        for raw, size in (("12", 12), (12, 12), (3.9, 3), (-5, 0), ("abc", 0), ("7.5", 0), (None, 0), ([], 0),
                          ({}, 0), ([1], 0), (float("nan"), 0)):
            with self.subTest(size=raw):
                rebuilt = bundle_from_job({"files": [{"path": "a.exe", "size": raw}]}, self.GUEST_ROOT)
                self.assertEqual(rebuilt.files[0].size, size)

    def test_the_total_size_falls_back_to_the_sum_of_the_files(self):
        files = [{"path": "a.exe", "size": 10}, {"path": "b.dll", "size": 20}]
        for total, expected in ((None, 30), (0, 30), (-1, 30), ("abc", 30), ([2], 30), (99, 99), ("99", 99)):
            with self.subTest(total_size=total):
                spec = {"files": copy.deepcopy(files), "total_size": total}
                self.assertEqual(bundle_from_job(spec, self.GUEST_ROOT).total_size, expected)

    def test_lone_surrogates_are_replaced(self):
        spec = {"name": "Pack\ud800", "entry": "a\udc00.exe", "entry_reason": "why\udfff",
                "files": [{"path": "a\udc00.exe", "note": "n\ud83d", "file_type": "PE\ud800"}]}
        rebuilt = bundle_from_job(json.loads(json.dumps(spec)), self.GUEST_ROOT)
        self.assertEqual((rebuilt.name, rebuilt.entry, rebuilt.entry_reason),
                         ("Pack\ufffd", "a\ufffd.exe", "why\ufffd"))
        self.assertEqual((rebuilt.files[0].path, rebuilt.files[0].note, rebuilt.files[0].file_type),
                         ("a\ufffd.exe", "n\ufffd", "PE\ufffd"))
        for text in (rebuilt.name, rebuilt.entry, rebuilt.files[0].path, rebuilt.files[0].note):
            text.encode("utf-8")                                                # encodable again (no error)

    def test_odd_values_are_normalised(self):
        spec = {"name": None, "entry_confident": False, "sha256": 123, "source": "",
                "files": [{"path": "a.exe", "is_entry": "yes", "hidden": 0, "analysed": [1], "category": "",
                           "md5": None, "sha256": 456}]}
        rebuilt = bundle_from_job(spec, self.GUEST_ROOT)
        self.assertEqual(rebuilt.name, "Invoice_Pack")
        self.assertIs(rebuilt.entry_confident, False)
        self.assertEqual((rebuilt.sha256, rebuilt.source), ("123", "folder"))
        f = rebuilt.files[0]
        self.assertEqual((f.is_entry, f.hidden, f.analysed), (True, False, True))
        self.assertEqual((f.category, f.md5, f.sha256), ("unknown", "", "456"))

    # Regression: bundle_from_job only caught TypeError/ValueError around int(size). JSON numbers such as 1e400
    # (or the literal Infinity, both accepted by json.loads and validate_job) become float("inf") and int(inf)
    # raised OverflowError out of the guest agent ("guest agent failed"). Unusable sizes are now unknown (0),
    # for the files and for "total_size".
    def test_an_infinite_size_is_treated_as_unknown(self):
        spec = json.loads('{"total_size": 1e400, "files": [{"path": "a.exe", "size": 1e400}]}')
        rebuilt = bundle_from_job(spec, self.GUEST_ROOT)
        self.assertEqual((rebuilt.files[0].size, rebuilt.total_size), (0, 0))

    # Regression: bundle_from_job normalised the separators of every file path but kept ``entry`` verbatim, while
    # validate_job accepts an entry that differs from its file path in case or separators. stage_bundle (exact
    # comparison) then found no entry and returned the destination *folder*, which the guest's dynamic phase
    # would have tried to launch. The rebuilt entry now uses the file's own path.
    def test_an_entry_written_with_backslashes_still_stages_the_entry_file(self):
        tmp = F.temp_dir("bundle_entry_case")
        self.addCleanup(shutil.rmtree, tmp, True)
        source = make_tools(tmp / "in")
        spec = {"name": "Tools", "root": f"{SAMPLE_DIR}/Tools", "entry": "BIN\\APP.EXE",
                "files": [{"path": "bin/app.exe", "sha256": sha256(source / "bin" / "app.exe")},
                          {"path": "lib/helper.dll", "sha256": sha256(source / "lib" / "helper.dll")}]}
        job = {"format": "adapt-vm-job", "version": 1, "sample": {"name": "app.exe",
                                                                  "file": f"{SAMPLE_DIR}/Tools/BIN/APP.EXE"},
               "bundle": spec}
        validate_job(job)                                                       # accepted by the guest
        rebuilt = bundle_from_job(spec, source)
        self.assertEqual(rebuilt.entry_file.path, "bin/app.exe")                 # found case-insensitively
        staged = stage_bundle(rebuilt, tmp / "staging" / "Tools")
        self.assertEqual(staged, tmp / "staging" / "Tools" / "bin" / "app.exe")
        self.assertEqual(rebuilt.entry, "bin/app.exe")



# ================================================================== runner
class RunnerBundleTests(unittest.TestCase):
    """``VMRunner`` copies every file of a multi-file sample into the job folder instead of a single file."""

    def setUp(self) -> None:
        F.reset_providers()
        self.tmp = F.temp_dir("bundle_runner")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.exchange_root = self.tmp / "exchange"
        patcher = mock.patch("adapt.core.vm.runner.exchange_root", return_value=self.exchange_root)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.folder = make_pack(self.tmp / "samples")
        self.bundle = collect_folder(self.folder)

    def make(self, behaviour: str = "ok", *, with_bundle: bool = True, **settings) -> VMRunner:
        cfg = F.make_config(self.tmp, behaviour, **settings)
        bus = EventBus()
        if with_bundle:
            self.ctx = bundle_ctx(self.tmp, cfg, self.bundle, bus=bus)
        else:
            self.ctx = F.make_ctx(self.tmp, cfg, bus=bus)
        self.provider = F.FakeProvider(cfg)
        self.runner = VMRunner(self.ctx, self.provider, mode="auto", plugin_status=lambda *args: None,
                               known_dynamic=set(F.DYNAMIC_PLUGINS), poll_interval=0.02)
        return self.runner

    def prepare(self):
        """Only the exchange folder (no VM): returns the job and its parsed job.json."""
        job = self.runner._prepare_exchange(find_adapt_build(self.ctx.config))
        self.addCleanup(shutil.rmtree, job.exchange_dir, True)
        return job, json.loads((job.in_dir / JOB_FILE).read_text(encoding="utf-8"))

    def run_vm(self, timeout: float = 30.0) -> dict:
        """Run with a watchdog so a hang fails the test instead of blocking the suite."""
        result: dict = {}

        def target() -> None:
            try:
                result["info"] = self.runner.run()
            except BaseException as exc:  # re-raised below
                result["exc"] = exc

        thread = threading.Thread(target=target, name="vm-runner", daemon=True)
        thread.start()
        thread.join(timeout)
        self.assertFalse(thread.is_alive(), "VMRunner.run() did not return")
        self.assertEqual(self.provider.guest_error, "", "the simulated guest crashed")
        if "exc" in result:
            raise result["exc"]
        return result["info"]

    def exchange_folders(self) -> list[Path]:
        return sorted(self.exchange_root.iterdir()) if self.exchange_root.exists() else []

    def assert_run_refused(self, *fragments: str) -> VMError:
        with self.assertRaises(VMError) as cm:
            self.runner.run()
        message = str(cm.exception)
        self.assertTrue(message.startswith("could not copy the sample for the VM (blocked by antivirus?): "), message)
        for fragment in fragments:
            self.assertIn(fragment, message)
        self.assertEqual(self.provider.calls, ["availability"])        # the VM was never prepared or started
        self.assertEqual(self.exchange_folders(), [])                    # nothing left behind
        return cm.exception

    # ------------------------------------------------------------ copies
    def test_every_file_is_copied_below_the_bundle_folder_with_its_structure(self):
        self.make()
        job, _data = self.prepare()
        sample_dir = job.in_dir / SAMPLE_DIR
        self.assertEqual([p.name for p in sample_dir.iterdir()], [PACK_FOLDER])   # no lone copy of the entry
        staged = sample_dir / PACK_FOLDER
        copied = sorted(p.relative_to(staged).as_posix() for p in staged.rglob("*") if p.is_file())
        self.assertEqual(copied, sorted(PACK_FILES))
        for member in self.bundle.files:
            target = staged.joinpath(*member.path.split("/"))
            self.assertEqual(sha256(target), member.sha256, member.path)
            self.assertEqual(target.read_bytes(), self.folder.joinpath(*member.path.split("/")).read_bytes())
            self.assertEqual(is_hidden(target), member.path == HIDDEN_FILE, member.path)

    def test_the_job_file_lists_the_copied_files(self):
        self.make()
        job, data = self.prepare()
        validate_job(data)
        self.assertEqual(data["bundle"], json_round_trip(bundle_job(self.bundle)))
        self.assertEqual(data["bundle"]["root"], PACK_ROOT)
        self.assertEqual(data["bundle"]["entry"], PACK_ENTRY)
        self.assertEqual(data["sample"]["file"], f"{PACK_ROOT}/{PACK_ENTRY}")
        self.assertEqual(data["sample"]["sha256"], sha256(self.folder / PACK_ENTRY))
        self.assertEqual(sorted(item["path"] for item in data["bundle"]["files"]), sorted(PACK_FILES))
        root = job.in_dir.joinpath(*data["bundle"]["root"].split("/"))
        for item in data["bundle"]["files"]:
            target = root.joinpath(*item["path"].split("/"))
            self.assertTrue(target.is_file(), item["path"])
            self.assertEqual(sha256(target), item["sha256"], item["path"])
        self.assertTrue(job.in_dir.joinpath(*data["sample"]["file"].split("/")).is_file())
        text = json.dumps(data).lower()
        for host_path in (str(self.tmp).lower(), str(self.tmp).lower().replace("\\", "\\\\"), str(self.folder).lower()):
            self.assertNotIn(host_path, text)

    def test_the_adapt_build_and_job_file_sit_next_to_the_bundle(self):
        self.make()
        job, _data = self.prepare()
        self.assertEqual(sorted(p.name for p in job.in_dir.iterdir()), sorted(["adapt", JOB_FILE, SAMPLE_DIR]))
        self.assertEqual((job.in_dir / "adapt" / "adapt-cli.exe").read_bytes(), b"MZ fake adapt-cli")

    def test_a_folder_name_with_spaces_gets_a_safe_exchange_folder(self):
        self.make()
        job, data = self.prepare()
        self.assertEqual(self.bundle.name, PACK_NAME)
        self.assertTrue((job.in_dir / SAMPLE_DIR / PACK_FOLDER).is_dir())
        self.assertFalse((job.in_dir / SAMPLE_DIR / PACK_NAME).exists())
        self.assertEqual(data["bundle"]["name"], PACK_NAME)                     # the display name is kept

    def test_a_single_file_sample_is_still_copied_as_one_file(self):
        self.make(with_bundle=False)
        self.assertIsNone(self.ctx.report.bundle)
        job, data = self.prepare()
        validate_job(data)
        self.assertNotIn("bundle", data)
        self.assertEqual(data["sample"]["file"], f"{SAMPLE_DIR}/sample.exe")
        self.assertEqual([p.name for p in (job.in_dir / SAMPLE_DIR).iterdir()], ["sample.exe"])
        self.assertEqual(sha256(job.in_dir / SAMPLE_DIR / "sample.exe"), self.ctx.report.sample.sha256)

    # ----------------------------------------------------------- failures
    def test_a_copy_blocked_by_antivirus_stops_the_run_and_leaves_nothing_behind(self):
        self.make()
        real_copyfile = shutil.copyfile

        def blocked(src, dst, *args, **kwargs):
            if Path(src).name == "version.dll":
                raise PermissionError(13, "Access is denied", str(src))
            return real_copyfile(src, dst, *args, **kwargs)

        with mock.patch("shutil.copyfile", side_effect=blocked):
            error = self.assert_run_refused("Access is denied", "version.dll")
        self.assertIsInstance(error.__cause__, PermissionError)

    def test_a_file_removed_after_collection_stops_the_run(self):
        self.make()
        (self.folder / "data" / "config.dat").unlink()
        error = self.assert_run_refused("config.dat")
        self.assertIsInstance(error.__cause__, FileNotFoundError)

    def test_an_unsafe_path_in_the_bundle_is_never_copied(self):
        self.make()
        (self.folder.parent / "escape.txt").write_bytes(b"outside the bundle")
        rogue = copy.deepcopy(self.bundle.files[-1])
        rogue.path = "../escape.txt"
        self.bundle.files.append(rogue)                                   # after the valid files
        self.assert_run_refused("unsafe path in bundle", "../escape.txt")
        self.assertEqual(sorted(p.name for p in self.folder.parent.iterdir()), sorted([PACK_NAME, "escape.txt"]))

    # ----------------------------------------------------------- full run
    def test_a_full_run_hands_the_bundle_to_the_guest_and_keeps_the_host_identity(self):
        self.make(vm__keep_files=True)
        host_view = json_round_trip(bundle_job(self.bundle))
        host_root, host_sample = self.bundle.root, self.ctx.report.sample.path
        info = self.run_vm()
        self.assertEqual((info["state"], info["ok"]), ("done", True))
        self.assertEqual(self.provider.calls, ["availability", "prepare", "start", "stop", "cleanup"])
        validate_job(self.provider.job_data)
        self.assertEqual(self.provider.job_data["bundle"], host_view)
        exchange = self.exchange_folders()
        self.assertEqual(len(exchange), 1)
        staged = exchange[0] / "in" / SAMPLE_DIR / PACK_FOLDER
        self.assertEqual(sorted(p.relative_to(staged).as_posix() for p in staged.rglob("*") if p.is_file()),
                         sorted(PACK_FILES))
        report = self.ctx.report
        self.assertIs(report.bundle, self.bundle)                          # the host's bundle is not replaced
        self.assertEqual((report.bundle.root, report.sample.path), (host_root, host_sample))
        self.assertEqual(json_round_trip(bundle_job(report.bundle)), host_view)



# =================================================================== guest
def guest_vm_env():
    """A normal (not disposable) VM: the guest agent runs there but never shuts it down."""
    return F.host_env(hostname="ANALYSIS-VM", is_admin=True, is_vm=True, vm_type="VirtualBox",
                      vm_indicators=["BIOS SystemProductName = VirtualBox"])


def _refuse_popen(*args, **kwargs):
    raise AssertionError(f"the guest agent tried to start a process: {args!r}")


def live_threads(*names: str) -> list[threading.Thread]:
    return [t for t in threading.enumerate() if t.name in names and t.is_alive()]


class _FakeToolLocator:
    def __init__(self, config) -> None:
        self.config = config

    def detect_all(self) -> dict:
        return {"tshark": None, "sysmon": None}


class _LockedFile:
    """Holds ``path`` open without sharing (like a scanner in the VM) - every other open fails meanwhile."""

    GENERIC_READ, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL = 0x80000000, 3, 0x80

    def __init__(self, path: Path) -> None:
        self.kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self.kernel32.CreateFileW.restype = ctypes.c_void_p
        self.kernel32.CreateFileW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p,
                                              ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p]
        self.kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        self.handle = self.kernel32.CreateFileW(str(path), self.GENERIC_READ, 0, None, self.OPEN_EXISTING,
                                                self.FILE_ATTRIBUTE_NORMAL, None)
        if self.handle in (None, ctypes.c_void_p(-1).value):
            raise OSError(ctypes.get_last_error(), f"cannot lock {path}")

    def __enter__(self) -> "_LockedFile":
        return self

    def __exit__(self, *exc) -> None:
        self.kernel32.CloseHandle(self.handle)


class GuestBundleTests(unittest.TestCase):
    """The guest agent checks every file of the bundle before the dynamic phase and hands the bundle on."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.host = _HostJob("guest_bundle")

    @classmethod
    def tearDownClass(cls) -> None:
        cls.host.close()

    def setUp(self) -> None:
        self.tmp = F.temp_dir("guest_bundle_run")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.in_dir = self.tmp / "exchange" / "in"
        self.out = self.tmp / "exchange" / "out"
        self.out.mkdir(parents=True)
        self.staged = self.in_dir / SAMPLE_DIR / PACK_FOLDER
        stage_bundle(self.host.bundle, self.staged)                   # as the runner copies it
        self.job = self.host.fresh_job()
        self.pipelines: list = []
        self.ctx = None
        self.shutdowns: list = []
        # never shut anything down, never start a process, never look at the real computer
        self.patch(guest, "_shutdown_sandbox", side_effect=lambda: self.shutdowns.append("shutdown") or True)
        self.patch("logging.shutdown")
        self.patch(guest, "subprocess", new=SimpleNamespace(Popen=_refuse_popen, CREATE_NO_WINDOW=0))
        self.patch("adapt.core.utils.run_command", side_effect=AssertionError("run_command must not be called"))
        self.patch("adapt.core.utils.run_powershell", side_effect=AssertionError("run_powershell must not be called"))
        self.detect = self.patch("adapt.core.environment.detect_environment",
                                 side_effect=AssertionError("detect_environment must not be called"))
        test = self

        class FakePipeline:
            def __init__(self, config, **kwargs) -> None:
                test.pipelines.append(self)

            def run_dynamic_phase(self, ctx) -> None:
                test.ctx = ctx

        self.patch("adapt.core.pipeline.AnalysisPipeline", new=FakePipeline)
        self.patch("adapt.core.tools.ToolLocator", new=_FakeToolLocator)
        self.patch("adapt.core.logsetup.setup_logging")
        self._isolate_logger()

    # ------------------------------------------------------------ plumbing
    def patch(self, target, attribute=None, *, new=mock.DEFAULT, **kwargs):
        patcher = (mock.patch(target, new, **kwargs) if attribute is None
                   else mock.patch.object(target, attribute, new, **kwargs))
        mocked = patcher.start()
        self.addCleanup(patcher.stop)
        return mocked

    def _isolate_logger(self) -> None:
        logger = logging.getLogger("adapt")
        saved = (list(logger.handlers), logger.level, logger.propagate, logger.disabled)

        def restore() -> None:
            logger.handlers = saved[0]
            logger.setLevel(saved[1])
            logger.propagate, logger.disabled = saved[2], saved[3]

        self.addCleanup(restore)
        logger.handlers = [logging.NullHandler()]
        logger.setLevel(logging.DEBUG)
        logger.propagate, logger.disabled = False, False

    def run_job(self, job=None) -> int:
        job = self.job if job is None else job
        status = ORIGINAL_STATUS_WRITER(self.out / STATUS_FILE)
        code = REAL_RUN_JOB(job, self.in_dir, self.out, guest_vm_env(), status, False, False)
        self.assertTrue(F.wait_for(lambda: not live_threads("vm-cancel"), timeout=5), "the cancel watcher still runs")
        return code

    def read_out(self, name: str, limit: int) -> dict:
        box: dict = {}

        def ready() -> bool:
            box["data"] = read_json_limited(self.out / name, limit)
            return isinstance(box["data"], dict)

        self.assertTrue(F.wait_for(ready, timeout=2.0, step=0.01), f"{name} was not written")
        return box["data"]

    def assert_refused(self, code: int, message: str) -> dict:
        self.assertEqual(code, guest.EXIT_ERROR)
        done = self.read_out(DONE_FILE, MAX_DONE_BYTES)
        self.assertEqual((done["state"], done["ok"], done["message"]), ("error", False, message))
        self.assertIs(done["shutdown"], False)
        status = self.read_out(STATUS_FILE, MAX_STATUS_BYTES)
        self.assertEqual((status["state"], status["message"]), ("error", message))
        self.assertEqual(self.pipelines, [])                             # the dynamic phase never started
        self.assertIsNone(self.ctx)
        self.assertFalse((self.out / RESULT_DIR / REPORT_FILE).exists())
        self.assertEqual(self.shutdowns, [])
        return done

    def item(self, job: dict, path: str) -> dict:
        return next(f for f in job["bundle"]["files"] if f["path"] == path)

    # ------------------------------------------------------------- success
    def test_a_complete_bundle_is_handed_to_the_dynamic_phase(self):
        self.assertEqual(self.run_job(), guest.EXIT_OK)
        self.assertEqual(len(self.pipelines), 1)
        host, rebuilt = self.host.bundle, self.ctx.report.bundle
        self.assertIsInstance(rebuilt, SampleBundle)
        self.assertEqual(Path(rebuilt.root), self.staged.resolve())          # the guest's copy, not the host
        self.assertEqual((rebuilt.name, rebuilt.entry, rebuilt.sha256, rebuilt.total_size),
                         (host.name, PACK_ENTRY, host.sha256, host.total_size))
        self.assertEqual([(f.path, f.size, f.sha256, f.hidden, f.is_entry) for f in rebuilt.files],
                         [(f.path, f.size, f.sha256, f.hidden, f.is_entry) for f in host.files])
        sample = self.ctx.report.sample
        self.assertEqual(Path(sample.path), (self.staged / PACK_ENTRY).resolve())
        self.assertEqual((sample.name, sample.sha256), (PACK_ENTRY, sha256(self.host.folder / PACK_ENTRY)))
        done = self.read_out(DONE_FILE, MAX_DONE_BYTES)
        self.assertEqual((done["state"], done["ok"], done["message"]), ("done", True, "dynamic analysis finished"))
        self.assertEqual(self.shutdowns, [])

    def test_the_report_file_carries_the_bundle(self):
        self.assertEqual(self.run_job(), guest.EXIT_OK)
        data = json.loads((self.out / RESULT_DIR / REPORT_FILE).read_text(encoding="utf-8"))
        self.assertEqual((data["bundle"]["name"], data["bundle"]["entry"]), (PACK_NAME, PACK_ENTRY))
        self.assertEqual({f["path"]: f["sha256"] for f in data["bundle"]["files"]},
                         {f.path: f.sha256 for f in self.host.bundle.files})
        self.assertEqual(Path(data["bundle"]["root"]), self.staged.resolve())
        self.assertEqual(Path(data["sample"]["path"]), (self.staged / PACK_ENTRY).resolve())

    def test_upper_case_hashes_in_the_job_are_accepted(self):
        for item in self.job["bundle"]["files"]:
            item["sha256"] = item["sha256"].upper()
        self.assertEqual(self.run_job(), guest.EXIT_OK)

    def test_a_file_without_a_hash_is_not_verified(self):
        self.item(self.job, "version.dll")["sha256"] = ""
        (self.staged / "version.dll").write_bytes(b"changed inside the VM")
        self.assertEqual(self.run_job(), guest.EXIT_OK)

    def test_a_file_without_a_hash_must_still_exist(self):
        self.item(self.job, "version.dll")["sha256"] = ""
        (self.staged / "version.dll").unlink()
        self.assert_refused(self.run_job(), "version.dll of the multi-file sample is missing from the job folder "
                                            f"(removed by antivirus in the VM?){AV_HINT}")

    # ------------------------------------------------------------- refusals
    def test_a_missing_file_stops_the_run(self):
        for rel in ("version.dll", HIDDEN_FILE, "data/config.dat"):
            with self.subTest(rel=rel):
                shutil.rmtree(self.staged)
                stage_bundle(self.host.bundle, self.staged)               # a complete copy for every case
                self.staged.joinpath(*rel.split("/")).unlink()
                done = self.assert_refused(self.run_job(), f"{rel} of the multi-file sample is missing from the job "
                                                           f"folder (removed by antivirus in the VM?){AV_HINT}")
                self.assertEqual(done["defender"], {"requested": False, "disabled": False, "message": ""})

    def test_a_folder_in_place_of_a_file_counts_as_missing(self):
        (self.staged / "data" / "config.dat").unlink()
        (self.staged / "data" / "config.dat").mkdir()
        self.assert_refused(self.run_job(), "data/config.dat of the multi-file sample is missing from the job "
                                            f"folder (removed by antivirus in the VM?){AV_HINT}")

    def test_a_modified_file_stops_the_run(self):
        (self.staged / "data" / "config.dat").write_bytes(CONFIG_BYTES + b"tampered=1\r\n")
        self.assert_refused(self.run_job(), "data/config.dat inside the VM does not match the host's SHA-256")

    def test_a_duplicate_entry_with_another_hash_is_refused(self):
        twin = copy.deepcopy(self.item(self.job, "data/config.dat"))
        twin["sha256"] = "0" * 64
        self.job["bundle"]["files"].append(twin)
        self.assert_refused(self.run_job(), "data/config.dat inside the VM does not match the host's SHA-256")

    def test_a_modified_entry_stops_the_run(self):
        shutil.copyfile(DLL_SOURCE, self.staged / PACK_ENTRY)
        self.assert_refused(self.run_job(), SAMPLE_MISMATCH)

    def test_a_missing_entry_stops_the_run(self):
        (self.staged / PACK_ENTRY).unlink()
        self.assert_refused(self.run_job(), MISSING_SAMPLE + AV_HINT)

    def test_a_missing_or_unsafe_bundle_folder_stops_the_run(self):
        (self.in_dir / SAMPLE_DIR / "Setup.exe").write_bytes(b"not a folder")
        for root in (f"{SAMPLE_DIR}/Other", "../outside", f"{SAMPLE_DIR}/../../out", "", f"{SAMPLE_DIR}/Setup.exe",
                     "C:/Windows"):
            with self.subTest(root=root):
                job = self.host.fresh_job()
                job["bundle"]["root"] = root
                self.assert_refused(self.run_job(job), MISSING_FOLDER + AV_HINT)

    def test_a_file_path_leaving_the_bundle_folder_is_refused(self):
        outside = self.in_dir / SAMPLE_DIR / "outside.txt"
        outside.write_bytes(b"next to the bundle folder")
        self.job["bundle"]["files"].append({"path": "../outside.txt", "sha256": sha256(outside)})
        self.assert_refused(self.run_job(), "../outside.txt of the multi-file sample is missing from the job folder "
                                            f"(removed by antivirus in the VM?){AV_HINT}")

    def test_a_file_that_raises_while_hashing_is_reported_as_unreadable(self):
        real_hash_file = hash_file

        def blocked(path, *args, **kwargs):
            if Path(path).name == "config.dat":
                raise PermissionError(13, "Access is denied", str(path))
            return real_hash_file(path, *args, **kwargs)

        self.patch("adapt.core.utils.hash_file", side_effect=blocked)
        done = self.assert_refused(self.run_job(), mock.ANY)
        self.assertTrue(done["message"].startswith(
            "cannot read data/config.dat inside the VM (blocked by antivirus in the VM?): [Errno 13] Access is denied"),
            done["message"])
        self.assertTrue(done["message"].endswith(AV_HINT), done["message"])

    def test_a_locked_entry_is_reported_as_unreadable(self):
        with _LockedFile(self.staged / PACK_ENTRY):
            done = self.assert_refused(self.run_job(), mock.ANY)
        self.assertTrue(done["message"].startswith(
            "cannot read the sample inside the VM (blocked by antivirus in the VM?): "), done["message"])
        self.assertTrue(done["message"].endswith(AV_HINT), done["message"])

    # Regression: the guest expected hash_file() to raise OSError for a file that cannot be read, but hash_file
    # returns {} - so a member that was merely locked (e.g. by a scanner in the VM) was reported as "does not
    # match the host's SHA-256", i.e. as tampered, without the antivirus hint. It is now reported as unreadable.
    def test_a_locked_file_is_reported_as_unreadable_not_as_modified(self):
        with _LockedFile(self.staged / "data" / "config.dat"):
            done = self.assert_refused(self.run_job(), mock.ANY)
        self.assertTrue(done["message"].startswith(
            "cannot read data/config.dat inside the VM (blocked by antivirus in the VM?): "), done["message"])
        self.assertTrue(done["message"].endswith(AV_HINT), done["message"])

    def test_no_antivirus_hint_when_defender_is_already_off(self):
        defender = {"requested": True, "disabled": True, "message": "real-time protection turned off"}
        self.patch(guest, "_disable_defender", return_value=defender)
        (self.staged / "version.dll").unlink()
        done = self.assert_refused(self.run_job(), "version.dll of the multi-file sample is missing from the job "
                                                   "folder (removed by antivirus in the VM?)")
        self.assertEqual(done["defender"], defender)

    def test_an_entry_in_a_sub_folder_is_found(self):
        tools = _HostJob("guest_tools", make=make_tools)
        self.addCleanup(tools.close)
        staged = self.in_dir / SAMPLE_DIR / "Tools"
        stage_bundle(tools.bundle, staged)
        self.assertEqual(self.run_job(tools.fresh_job()), guest.EXIT_OK)
        rebuilt = self.ctx.report.bundle
        self.assertEqual((rebuilt.entry, Path(rebuilt.root)), ("bin/app.exe", staged.resolve()))
        self.assertEqual(Path(self.ctx.report.sample.path), (staged / "bin" / "app.exe").resolve())
        # what the dynamic phase does with it: staging the rebuilt bundle yields the entry file
        target = self.tmp / "staging" / "Tools"
        self.assertEqual(stage_bundle(rebuilt, target), target / "bin" / "app.exe")
        self.assertEqual(sorted(p.relative_to(target).as_posix() for p in target.rglob("*") if p.is_file()),
                         ["bin/app.exe", "lib/helper.dll"])

    # ------------------------------------------------------------- run_guest
    def start_guest(self, job: dict) -> int:
        job_file = self.in_dir / JOB_FILE
        job_file.write_text(json.dumps(job, indent=2), encoding="utf-8")
        self.detect.side_effect = None
        self.detect.return_value = guest_vm_env()
        code = guest.run_guest(str(job_file), str(self.out))
        self.assertTrue(F.wait_for(lambda: not live_threads("vm-status", "vm-cancel"), timeout=5),
                        "a guest agent thread still runs")
        return code

    def test_run_guest_runs_a_valid_bundle_job(self):
        self.assertEqual(self.start_guest(self.job), guest.EXIT_OK)
        self.assertEqual(len(self.pipelines), 1)
        self.assertEqual((self.ctx.report.bundle.entry, Path(self.ctx.report.bundle.root)),
                         (PACK_ENTRY, self.staged.resolve()))
        done = self.read_out(DONE_FILE, MAX_DONE_BYTES)
        self.assertEqual((done["state"], done["message"]), ("done", "dynamic analysis finished"))
        self.assertEqual(self.shutdowns, [])

    def test_run_guest_rejects_an_invalid_bundle_before_anything_runs(self):
        cases = {"unsafe file path": (lambda job: job["bundle"]["files"][1].update(path="../../outside.txt"),
                                      BAD_FILE_PATH),
                 "unsafe folder": (lambda job: job["bundle"].update(root="../outside"), BAD_FOLDER),
                 "entry not in the list": (lambda job: job["bundle"].update(entry="other.exe"), BAD_ENTRY),
                 "empty file list": (lambda job: job["bundle"].update(files=[]), BAD_FILE_LIST),
                 "too many files": (lambda job: job["bundle"]["files"].extend(
                     {"path": f"extra/{i}.bin"} for i in range(MAX_BUNDLE_FILES)), BAD_FILE_LIST),
                 "not an object": (lambda job: job.update(bundle=[PACK_ROOT]), NOT_AN_OBJECT)}
        for label, (change, reason) in cases.items():
            with self.subTest(label):
                job = self.host.fresh_job()
                change(job)
                self.assertEqual(self.start_guest(job), guest.EXIT_BAD_JOB)
                done = self.read_out(DONE_FILE, MAX_DONE_BYTES)
                self.assertEqual((done["state"], done["ok"], done["message"]),
                                 ("error", False, f"invalid job file: {reason}"))
                status = self.read_out(STATUS_FILE, MAX_STATUS_BYTES)
                self.assertEqual((status["state"], status["message"]), ("error", f"invalid job: {reason}"))
                self.assertEqual(self.pipelines, [])                     # nothing was analysed or launched
                self.assertEqual(self.shutdowns, [])


if __name__ == "__main__":
    unittest.main()
