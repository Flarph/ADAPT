"""Live end-to-end test of the host monitors through the real CLI.

A benign PowerShell script (written to a fresh ``%TEMP%\\adapt_hostmon_a_live_*``
folder) is analysed with

    python -m adapt analyze <script> --only registry,filesystem,system_state,screenshots
                            --no-vm --allow-host -t 20 -o %TEMP%\\adapt_hostmon_a_out

The script only creates harmless artefacts named ``ADAPTTest_hostmon_a*``:

* HKCU ...\\CurrentVersion\\Run value ``ADAPTTest_hostmon_a`` -> notepad.exe
* ``HKCU\\Software\\ADAPTTest_hostmon_a\\Sub`` with values of several types (one
  value is modified, one created and deleted again), plus a modification /
  deletion of values and a key that the test created *before* the analysis
  (a snapshot diff can only show changes of things that existed before)
* ``%TEMP%\\ADAPTTest_hostmon_a_drop.txt`` and a copy of whoami.exe as
  ``%TEMP%\\ADAPTTest_hostmon_a_drop.exe`` which is executed a few times
* a scheduled task ``ADAPTTest_hostmon_a_Task`` (notepad.exe, one-time trigger
  five years in the future - it never runs)
* a named pipe ``ADAPTTest_hostmon_a_Pipe`` held open for five seconds

Everything is removed again in a class clean-up (which also runs when the
analysis itself fails) and the clean-up verifies that nothing is left - a
leftover Run value would start notepad at the next logon.  Screenshots that
the run may have taken of the real desktop are never opened: only their
existence and size are checked before they are deleted.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from tests.hostmon_a._fixtures import (MARKER, PYTHON, ROOT, reg_delete_tree, reg_delete_value, reg_exists,
                                       reg_set, reg_value, winreg)

from adapt.core.models import AnalysisReport  # noqa: E402

RUN_SUB = r"Software\Microsoft\Windows\CurrentVersion\Run"
RUN_KEY = "HKCU\\" + RUN_SUB
BASE_SUB = "Software\\" + MARKER
BASE_KEY = "HKCU\\" + BASE_SUB
TASK_NAME = f"{MARKER}_Task"
PIPE_NAME = f"{MARKER}_Pipe"
NOTEPAD = r"C:\Windows\System32\notepad.exe"
TEMP = Path(os.path.realpath(tempfile.gettempdir()))
DROP_TXT = TEMP / f"{MARKER}_drop.txt"
DROP_EXE = TEMP / f"{MARKER}_drop.exe"
OUT_DIR = TEMP / "adapt_hostmon_a_out"
SYSTEM32 = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
WHOAMI = SYSTEM32 / "whoami.exe"
SCHTASKS = SYSTEM32 / "schtasks.exe"
POWERSHELL = SYSTEM32 / "WindowsPowerShell" / "v1.0" / "powershell.exe"
TXT_CONTENT = f"{MARKER} benign dropped text file"
OUR_PLUGINS = ("registry", "filesystem", "system_state", "screenshots")
CREATE_NO_WINDOW = 0x08000000
ANALYSIS_TIMEOUT = 480

SCRIPT = r"""# ADAPTTest_hostmon_a - benign end-to-end test script for the ADAPT host monitors.
# It only touches artefacts named ADAPTTest_hostmon_a*; the unit test removes all of them afterwards.
$ErrorActionPreference = 'Stop'
$log = '__LOG__'
function Step([string]$text) {
    try { Add-Content -LiteralPath $log -Value ((Get-Date).ToString('HH:mm:ss.fff') + ' ' + $text) } catch { }
}
Step 'start'

try {
    New-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'ADAPTTest_hostmon_a' -Value 'C:\Windows\System32\notepad.exe' -PropertyType String -Force | Out-Null
    Step 'run value set'
} catch { Step ('run value failed: ' + $_) }

try {
    $base = 'HKCU:\Software\ADAPTTest_hostmon_a'
    $sub = "$base\Sub"
    New-Item -Path $sub -Force | Out-Null
    New-ItemProperty -Path $sub -Name 'Str' -Value 'hello ADAPTTest_hostmon_a' -PropertyType String -Force | Out-Null
    New-ItemProperty -Path $sub -Name 'Num' -Value 42 -PropertyType DWord -Force | Out-Null
    New-ItemProperty -Path $sub -Name 'Big' -Value 5000000000 -PropertyType QWord -Force | Out-Null
    New-ItemProperty -Path $sub -Name 'Multi' -Value @('alpha', 'beta') -PropertyType MultiString -Force | Out-Null
    New-ItemProperty -Path $sub -Name 'Blob' -Value ([byte[]](0xDE, 0xAD, 0xBE, 0xEF)) -PropertyType Binary -Force | Out-Null
    New-ItemProperty -Path $sub -Name 'Transient' -Value 'short-lived' -PropertyType String -Force | Out-Null
    Start-Sleep -Milliseconds 300
    Set-ItemProperty -Path $sub -Name 'Num' -Value 43
    Remove-ItemProperty -Path $sub -Name 'Transient'
    Set-ItemProperty -Path "$base\Existing" -Name 'ChangeMe' -Value 2
    Remove-ItemProperty -Path "$base\Existing" -Name 'DeleteMe'
    Remove-Item -Path "$base\DeleteKey" -Recurse -Force
    Step 'registry done'
} catch { Step ('registry failed: ' + $_) }

try {
    $txt = Join-Path $env:TEMP 'ADAPTTest_hostmon_a_drop.txt'
    [System.IO.File]::WriteAllText($txt, 'ADAPTTest_hostmon_a benign dropped text file')
    $exe = Join-Path $env:TEMP 'ADAPTTest_hostmon_a_drop.exe'
    Copy-Item -LiteralPath (Join-Path $env:SystemRoot 'System32\whoami.exe') -Destination $exe -Force
    Step 'files dropped'
    Start-Sleep -Milliseconds 700
    for ($i = 0; $i -lt 12; $i++) { & $exe /all | Out-Null; Start-Sleep -Milliseconds 150 }
    Step 'drop.exe executed'
} catch { Step ('files failed: ' + $_) }

try {
    $action = New-ScheduledTaskAction -Execute 'C:\Windows\System32\notepad.exe'
    $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddYears(5)
    Register-ScheduledTask -TaskName 'ADAPTTest_hostmon_a_Task' -Action $action -Trigger $trigger -Description 'ADAPTTest_hostmon_a benign test task (never runs)' -Force | Out-Null
    Step 'task registered'
} catch { Step ('task failed: ' + $_) }

try {
    $pipe = New-Object System.IO.Pipes.NamedPipeServerStream('ADAPTTest_hostmon_a_Pipe', [System.IO.Pipes.PipeDirection]::InOut, 1)
    Step 'pipe open'
    Start-Sleep -Seconds 5
    $pipe.Dispose()
    Step 'pipe closed'
} catch { Step ('pipe failed: ' + $_) }

Step 'idle'
Start-Sleep -Seconds 120
"""


def sha256_file(path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def task_exists() -> bool:
    proc = subprocess.run([str(SCHTASKS), "/Query", "/TN", TASK_NAME], capture_output=True, text=True,
                          errors="replace", timeout=60, creationflags=CREATE_NO_WINDOW)
    return proc.returncode == 0


def remove_artefacts() -> list[str]:
    """Remove every artefact the live script may create; returns problems (never raises)."""
    problems: list[str] = []
    for label, action in (("Run value", lambda: reg_delete_value(RUN_SUB, MARKER)),
                          ("registry key", lambda: reg_delete_tree(BASE_SUB))):
        try:
            action()
        except Exception as exc:  # pragma: no cover - reported by the leftover check
            problems.append(f"{label}: {exc}")
    try:
        if task_exists():
            subprocess.run([str(SCHTASKS), "/Delete", "/TN", TASK_NAME, "/F"], capture_output=True, timeout=60,
                           creationflags=CREATE_NO_WINDOW)
    except Exception as exc:  # pragma: no cover
        problems.append(f"task: {exc}")
    for path in TEMP.glob(MARKER + "*"):  # only %TEMP%\ADAPTTest_hostmon_a* (own artefacts)
        for _ in range(40):  # the dropped exe may be locked for a moment after the kill
            try:
                if path.is_dir():
                    shutil.rmtree(path)
                else:
                    path.unlink()
                break
            except FileNotFoundError:
                break
            except OSError:
                time.sleep(0.25)
        else:  # pragma: no cover
            problems.append(f"could not delete {path}")
    return problems


def leftovers() -> list[str]:
    left = []
    if reg_value(RUN_SUB, MARKER) is not None:
        left.append(f"{RUN_KEY}\\{MARKER}")
    if reg_exists(BASE_SUB):
        left.append(BASE_KEY)
    if task_exists():
        left.append(f"scheduled task \\{TASK_NAME}")
    left.extend(str(p) for p in TEMP.glob(MARKER + "*"))
    return left


@unittest.skipIf(winreg is None or not POWERSHELL.is_file() or not WHOAMI.is_file() or not SCHTASKS.is_file(),
                 "Windows with PowerShell, whoami.exe and schtasks.exe required")
class LiveHostMonitorTest(unittest.TestCase):
    report = None
    raw = None
    work = None

    @classmethod
    def setUpClass(cls):
        cls.addClassCleanup(cls._final_cleanup)  # runs even when setUpClass fails
        remove_artefacts()  # leftovers of an aborted earlier run
        shutil.rmtree(OUT_DIR, ignore_errors=True)
        cls.work = Path(tempfile.mkdtemp(prefix="adapt_hostmon_a_live_"))
        # things that exist BEFORE the analysis, so that their modification / deletion is visible in the diff
        reg_set(BASE_SUB + r"\Existing", "ChangeMe", winreg.REG_DWORD, 1)
        reg_set(BASE_SUB + r"\Existing", "DeleteMe", winreg.REG_SZ, "bye")
        reg_set(BASE_SUB + r"\Existing", "Same", winreg.REG_SZ, "unchanged")
        reg_set(BASE_SUB + r"\DeleteKey", "X", winreg.REG_SZ, "1")
        cls.log_path = cls.work / "script_progress.log"
        script = cls.work / f"{MARKER}_live.ps1"
        script.write_text(SCRIPT.replace("__LOG__", str(cls.log_path)), encoding="utf-8")
        python = str(PYTHON) if PYTHON.is_file() else sys.executable
        # --no-vm: this test is about the host monitors - without it a disposable VM (Windows Sandbox), when the
        # computer has one, would run the harmless script instead and the host would see nothing
        cmd = [python, "-m", "adapt", "analyze", str(script), "--only", ",".join(OUR_PLUGINS), "--no-vm",
               "--allow-host", "-t", "20", "-o", str(OUT_DIR)]
        started = time.monotonic()
        proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True, encoding="utf-8",
                              errors="replace", timeout=ANALYSIS_TIMEOUT, stdin=subprocess.DEVNULL,
                              creationflags=CREATE_NO_WINDOW)
        cls.seconds = time.monotonic() - started
        cls.returncode = proc.returncode
        cls.cli_output = (proc.stdout or "") + "\n" + (proc.stderr or "")
        cls.script_log = cls.log_path.read_text(encoding="utf-8", errors="replace") if cls.log_path.is_file() else ""
        reports = sorted(OUT_DIR.rglob("report.json"), key=lambda p: p.stat().st_mtime) if OUT_DIR.is_dir() else []
        if reports:
            cls.report_path = reports[-1]
            cls.raw = json.loads(cls.report_path.read_text(encoding="utf-8"))
            cls.report = AnalysisReport.from_dict(json.loads(cls.report_path.read_text(encoding="utf-8")))
            dyn = cls.raw.get("dynamic", {})
            reg, fs, ss = dyn.get("registry", {}), dyn.get("filesystem", {}), dyn.get("system_state", {})
            sys.stderr.write(
                f"\n[hostmon_a live] analysis {cls.seconds:.1f} s (exit {cls.returncode}); registry keys "
                f"{reg.get('keys_before')} -> {reg.get('keys_after')}, snapshot before {reg.get('seconds_before')} s / "
                f"after {reg.get('seconds_after')} s, {reg.get('events')} events; filesystem {fs.get('seconds')} "
                f"{len(fs.get('events') or []) if isinstance(fs.get('events'), list) else fs.get('events')} events; "
                f"system_state {ss.get('seconds')}; plugin status "
                f"{ {n: cls.raw.get('plugin_status', {}).get(n, {}).get('status') for n in OUR_PLUGINS} }\n")

    @classmethod
    def _final_cleanup(cls):
        problems = remove_artefacts()
        shutil.rmtree(OUT_DIR, ignore_errors=True)
        if cls.work is not None:
            shutil.rmtree(cls.work, ignore_errors=True)
        left = leftovers()
        if OUT_DIR.exists():
            left.append(str(OUT_DIR))
        if cls.work is not None and cls.work.exists():
            left.append(str(cls.work))
        if problems or left:
            raise AssertionError(f"{MARKER} clean-up incomplete - problems: {problems}; left behind: {left}")

    def setUp(self):
        if self.report is None:
            self.fail(f"no report.json produced (exit code {self.returncode}); CLI output:\n"
                      f"{self.cli_output[-4000:]}\nscript log:\n{self.script_log}")

    # ------------------------------------------------------------------ helpers
    def _reg(self, action, key, value=""):
        return [e for e in self.report.registry
                if e.action == action and e.key.lower() == key.lower() and e.value_name.lower() == value.lower()]

    def _file_events(self, path):
        target = os.path.normcase(str(path))
        return [f for f in self.report.files if os.path.normcase(f.path) == target]

    def _dyn(self, name):
        return self.raw.get("dynamic", {}).get(name) or {}

    # ------------------------------------------------------------------ tests
    def test_script_and_plugins_ran(self):
        for step in ("run value set", "registry done", "files dropped", "drop.exe executed", "task registered",
                     "pipe open"):
            self.assertIn(step, self.script_log, self.script_log)
        self.assertNotIn("failed", self.script_log)
        status = self.raw.get("plugin_status", {})
        for name in ("registry", "filesystem", "system_state"):
            self.assertEqual(status.get(name, {}).get("status"), "ok", status.get(name))
        self.assertIn(status.get("screenshots", {}).get("status"), ("ok", "skipped"), status.get("screenshots"))
        ours = [e for e in self.raw.get("errors", []) if e.get("plugin") in OUR_PLUGINS]
        self.assertEqual(ours, [])

    def test_registry_events(self):
        run = self._reg("value_set", RUN_KEY, MARKER)
        self.assertEqual(len(run), 1, [(e.action, e.key, e.value_name) for e in self.report.registry][:60])
        self.assertEqual((run[0].data, run[0].data_type, run[0].source, run[0].attributed, run[0].noise),
                         (NOTEPAD, "REG_SZ", "snapshot", False, False))
        self.assertTrue(run[0].timestamp)
        sub = BASE_KEY + r"\Sub"
        self.assertEqual(len(self._reg("key_created", sub)), 1)
        self.assertEqual(self._reg("key_created", BASE_KEY), [])  # existed before the analysis
        values = {e.value_name: e for e in self.report.registry if e.key.lower() == sub.lower()
                  and e.action == "value_set"}
        expected = {"Str": (f"hello {MARKER}", "REG_SZ"), "Num": ("43", "REG_DWORD"),
                    "Big": ("5000000000", "REG_QWORD"), "Multi": ("alpha\nbeta", "REG_MULTI_SZ"),
                    "Blob": ("deadbeef", "REG_BINARY")}
        self.assertEqual({k: (v.data, v.data_type) for k, v in values.items()}, expected)
        changed = self._reg("value_modified", BASE_KEY + r"\Existing", "ChangeMe")
        self.assertEqual([(e.old_data, e.data, e.data_type) for e in changed], [("1", "2", "REG_DWORD")])
        deleted = self._reg("value_deleted", BASE_KEY + r"\Existing", "DeleteMe")
        self.assertEqual([(e.old_data, e.data) for e in deleted], [("bye", "")])
        self.assertEqual(len(self._reg("key_deleted", BASE_KEY + r"\DeleteKey")), 1)
        ours = [e for e in self.report.registry if MARKER.lower() in e.full_path.lower()]
        self.assertFalse([e for e in ours if e.value_name in ("Same", "Transient")])
        self.assertFalse([e for e in ours if e.noise])
        info = self._dyn("registry")
        for key in ("roots", "keys_before", "keys_after", "seconds_before", "seconds_after", "events", "truncated",
                    "errors"):
            self.assertIn(key, info)
        self.assertGreater(info["keys_before"], 1000)
        self.assertLess(info["seconds_before"], 90)
        self.assertLess(info["seconds_after"], 90)

    def test_dropped_files(self):
        with open(WHOAMI, "rb") as fh:
            exe_bytes = fh.read()
        expected = {DROP_TXT: (hashlib.sha256(TXT_CONTENT.encode("ascii")).hexdigest(), len(TXT_CONTENT)),
                    DROP_EXE: (hashlib.sha256(exe_bytes).hexdigest(), len(exe_bytes))}
        artifacts = {os.path.normcase(a.path) for a in self.report.artifacts if a.kind == "dropped_file"}
        dropped = {os.path.normcase(d.get("path", "")): d for d in self._dyn("filesystem").get("dropped", [])}
        for path, (sha, size) in expected.items():
            events = self._file_events(path)
            self.assertEqual(len(events), 1, f"{path}: {[(f.action, f.path) for f in self.report.files][:60]}")
            ev = events[0]
            self.assertIn("created", ev.action)
            self.assertEqual((ev.source, ev.attributed, ev.noise), ("watchdog", False, False))
            self.assertEqual((ev.sha256, ev.size), (sha, size))
            self.assertTrue(ev.md5 and ev.sha1 and ev.file_type)
            copy = Path(ev.dropped_copy)
            self.assertTrue(copy.is_file(), ev.dropped_copy)
            self.assertEqual(sha256_file(copy), sha)
            self.assertTrue(copy.name.lower().startswith(f"{MARKER}_drop".lower()), copy.name)
            self.assertTrue(copy.name.endswith(f"_{sha[:8]}.infected"), copy.name)
            self.assertEqual(copy.parent.name, "dropped")
            self.assertIn(os.path.normcase(str(copy)), artifacts)
            entry = dropped.get(os.path.normcase(str(path)))
            self.assertIsNotNone(entry, list(dropped)[:20])
            self.assertEqual((entry["sha256"], entry["size"], os.path.normcase(entry["copy"])),
                             (sha, size, os.path.normcase(str(copy))))
            self.assertTrue(entry["file_type"])
        self.assertTrue(self._file_events(DROP_EXE)[0].is_executable)
        self.assertFalse(self._file_events(DROP_TXT)[0].is_executable)
        info = self._dyn("filesystem")
        self.assertTrue(info.get("watched_dirs"))
        profile = os.path.normcase(os.path.realpath(os.environ["USERPROFILE"]))
        self.assertIn(profile, [os.path.normcase(os.path.realpath(d)) for d in info["watched_dirs"]])
        adopted = [os.path.normcase(p) for p in info.get("adopted_watch_paths", [])]
        self.assertIn(os.path.normcase(str(DROP_EXE)), adopted)

    def test_dropped_exe_process(self):
        procs = [p for p in self.report.processes if p.name.lower() == DROP_EXE.name.lower()]
        self.assertTrue(procs, [(p.pid, p.name, p.in_tree) for p in self.report.processes])
        self.assertTrue(all(p.in_tree for p in procs))
        images = {os.path.normcase(p.image) for p in procs if p.image}
        self.assertTrue(images <= {os.path.normcase(str(DROP_EXE))}, images)
        roots = [p for p in self.report.processes if p.is_root]
        self.assertEqual([p.name.lower() for p in roots], ["powershell.exe"])

    def test_system_state(self):
        info = self._dyn("system_state")
        self.assertEqual(info.get("errors", {}).get("named_pipes"), None, info.get("errors"))
        pipes = [p for p in info["named_pipes"]["added"] if p.get("name") == PIPE_NAME]
        self.assertEqual(len(pipes), 1, [p.get("name") for p in info["named_pipes"]["added"]][:40])
        self.assertFalse(pipes[0]["noise"])
        tasks = [t for t in info["scheduled_tasks"]["added"] if t.get("path", "").lower() == f"\\{TASK_NAME}".lower()]
        self.assertEqual(len(tasks), 1, [t.get("path") for t in info["scheduled_tasks"]["added"]])
        self.assertIn("notepad.exe", json.dumps(tasks[0].get("actions")).lower())
        startup = [s for s in info["startup_items"]["added"] if MARKER.lower() in json.dumps(s).lower()]
        self.assertEqual(len(startup), 1, info["startup_items"]["added"])
        self.assertIn("notepad.exe", json.dumps(startup[0]).lower())
        iocs = {(i.type, i.value.lower()): i for i in self.report.iocs}
        pipe_ioc = iocs.get(("pipe", f"\\\\.\\pipe\\{PIPE_NAME}".lower()))
        self.assertIsNotNone(pipe_ioc, [(i.type, i.value) for i in self.report.iocs if i.type == "pipe"])
        self.assertIn("dynamic:system_state", pipe_ioc.sources)
        task_ioc = iocs.get(("scheduled_task", f"\\{TASK_NAME}".lower()))
        self.assertIsNotNone(task_ioc, [(i.type, i.value) for i in self.report.iocs if i.type == "scheduled_task"])
        self.assertIn("dynamic:system_state", task_ioc.sources)
        self.assertIn("notepad.exe", task_ioc.context.lower())
        commands = [c for c in self.report.commands if c.kind == "scheduled_task" and "notepad.exe" in c.command.lower()]
        self.assertTrue(commands, [(c.kind, c.command) for c in self.report.commands])

    def test_screenshots(self):
        status = self.raw.get("plugin_status", {}).get("screenshots", {})
        info = self._dyn("screenshots")
        self.assertIn("files", info)
        files = [a for a in self.report.artifacts if a.kind == "screenshot"]
        if status.get("status") == "ok":
            self.assertTrue(files)
        for artifact in files:  # real desktop: only existence / size are checked, then the file is deleted
            path = Path(artifact.path)
            self.assertTrue(path.is_file())
            self.assertGreater(path.stat().st_size, 0)
            path.unlink()
        if status.get("status") == "skipped":
            self.assertEqual(info["taken"], 0)
            self.assertTrue(status.get("message"))


if __name__ == "__main__":
    unittest.main()
