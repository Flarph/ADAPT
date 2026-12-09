"""Tests for the ``api_trace`` dynamic plugin (Frida API tracer).

* Unit tests (always run): synthetic agent call records are mapped onto
  normalised report events (``adapt.plugins.dynamic._frida_mapping``) and the
  plugin's launch decisions are checked with stub objects.
* Integration tests (Windows + frida only): ``python -m adapt analyze`` on
  copies of whoami.exe (64-bit and 32-bit / WOW64) and on a .bat that runs
  reg.exe and curl.exe (child processes followed through child gating).
  All artefacts are named ``ADAPTTest_api_trace``; temp files live in
  ``%TEMP%\\adapt_api_trace_*``; the HKCU test key is removed afterwards and the
  tests fail if suspended or orphaned test processes remain.

Run:  .\\.venv\\Scripts\\python.exe -m unittest tests.api_trace.test_api_trace -v
"""

from __future__ import annotations

import json
import ntpath
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from adapt.core.models import AnalysisReport, Sample  # noqa: E402
from adapt.plugins.dynamic import _frida_mapping as fm  # noqa: E402
from adapt.plugins.dynamic import _frida_tracer as ft  # noqa: E402
from adapt.plugins.dynamic import api_trace as at_mod  # noqa: E402

TAG = "ADAPTTest_api_trace"
SID = "S-1-5-21-1111111111-2222222222-3333333333-1001"
HOST = "TESTPC"


def _report() -> AnalysisReport:
    return AnalysisReport(sample=Sample(path=r"C:\samples\x.exe", name="x.exe", category="pe_exe"))


def _call(api: str, args: dict, ret, pid: int = 100, t: float = 1765130000.5) -> dict:
    return {"t": t, "pid": pid, "tid": 7, "api": api, "cat": "x", "caller": "x.exe", "caller_sys": False,
            "args": args, "ret": ret}


def _apply(calls: list, report: AnalysisReport | None = None, whitelist=None) -> AnalysisReport:
    report = report or _report()
    fm.apply_calls(report, calls, user_sid=SID, hostname=HOST, images={100: r"C:\samples\x.exe"},
                   whitelist=whitelist)
    return report


class MappingRegistryTests(unittest.TestCase):
    def test_key_created_only_for_new_keys(self):
        r = _apply([
            _call("RegCreateKeyExW", {"key": r"HKEY_CURRENT_USER\Software\Existing", "disposition": 2}, 0),
            _call("RegCreateKeyExW", {"key": "HKEY_CURRENT_USER\\Software\\" + TAG, "disposition": 1}, 0),
        ])
        self.assertEqual([(e.action, e.key) for e in r.registry], [("key_created", "HKCU\\Software\\" + TAG)])
        ev = r.registry[0]
        self.assertEqual((ev.source, ev.attributed, ev.pid, ev.process), ("frida", True, 100, "x.exe"))
        self.assertIn("frida", ev.sources)
        self.assertTrue(ev.timestamp)

    def test_user_sid_paths_are_normalised(self):
        r = _apply([_call("RegSetValueExW", {"key": "\\REGISTRY\\USER\\" + SID + r"\Software\Microsoft\Windows"
                                             r"\CurrentVersion\Run", "value": "upd", "data": r"C:\x.exe",
                                             "type": "REG_SZ"}, 0)])
        ev = r.registry[0]
        self.assertEqual(ev.action, "value_set")
        self.assertEqual(ev.key, r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run")
        self.assertEqual((ev.value_name, ev.data, ev.data_type), ("upd", r"C:\x.exe", "REG_SZ"))

    def test_hklm_and_deletes(self):
        r = _apply([
            _call("RegDeleteValueW", {"key": r"HKEY_LOCAL_MACHINE\Software\A", "value": "v"}, 0),
            _call("RegDeleteTreeW", {"key": r"HKEY_LOCAL_MACHINE\Software\B"}, 0),
        ])
        self.assertEqual(sorted((e.action, e.key, e.value_name) for e in r.registry),
                         [("key_deleted", r"HKLM\Software\B", ""), ("value_deleted", r"HKLM\Software\A", "v")])

    def test_failed_or_unresolved_calls_are_ignored(self):
        r = _apply([
            _call("RegSetValueExW", {"key": r"HKEY_CURRENT_USER\Software\X", "value": "a"}, 5),
            _call("RegSetValueExW", {"key": "<hkey 0x1234>", "value": "a"}, 0),
            _call("RegSetValueExW", {"value": "a"}, 0),
        ])
        self.assertEqual(r.registry, [])

    def test_registry_noise_flag_from_whitelist(self):
        wl = SimpleNamespace(registry_noise=lambda k: "Explorer" in k)
        r = _apply([_call("RegSetValueExW", {"key": r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion"
                                             r"\Explorer\X", "value": "a", "data": "1"}, 0)], whitelist=wl)
        self.assertTrue(r.registry[0].noise)


class MappingFileTests(unittest.TestCase):
    def test_file_actions(self):
        r = _apply([
            _call("CreateFileW", {"path": r"C:\Users\u\AppData\Roaming\drop.exe", "action": "created"}, 1),
            _call("CreateFileW", {"path": r"C:\Users\u\cfg.ini", "action": "overwritten"}, 1),
            _call("CreateFileW", {"path": r"C:\Users\u\failed.txt", "action": "created"}, 0),
            _call("CreateFileW", {"path": r"C:\Windows\win.ini", "action": "opened_read"}, 1),
            _call("CreateFileW", {"path": "\\\\.\\pipe\\x", "action": "created"}, 1),
            _call("DeleteFileW", {"path": r"C:\Users\u\gone.txt"}, 1),
            _call("MoveFileExW", {"path": r"C:\Users\u\a.tmp", "new_path": r"C:\Users\u\a.dll"}, 1),
            _call("MoveFileExW", {"path": r"C:\Users\u\delayed.tmp", "new_path": None}, 1),
            _call("CopyFileExW", {"path": r"C:\x.exe", "new_path": r"C:\Users\u\copy.exe"}, 1),
        ])
        got = {(e.action, e.path, e.new_path) for e in r.files}
        self.assertEqual(got, {
            ("created", r"C:\Users\u\AppData\Roaming\drop.exe", ""),
            ("modified", r"C:\Users\u\cfg.ini", ""),
            ("deleted", r"C:\Users\u\gone.txt", ""),
            ("renamed", r"C:\Users\u\a.tmp", r"C:\Users\u\a.dll"),
            ("deleted", r"C:\Users\u\delayed.tmp", ""),
            ("created", r"C:\Users\u\copy.exe", ""),
        })
        by_path = {e.path: e for e in r.files}
        self.assertTrue(by_path[r"C:\Users\u\AppData\Roaming\drop.exe"].is_executable)
        self.assertTrue(by_path[r"C:\Users\u\a.tmp"].is_executable)  # renamed to .dll
        self.assertFalse(by_path[r"C:\Users\u\cfg.ini"].is_executable)
        self.assertTrue(all(e.source == "frida" and e.attributed and e.pid == 100 for e in r.files))


class MappingNetworkTests(unittest.TestCase):
    def test_dns_and_connection(self):
        r = _apply([
            _call("getaddrinfo", {"host": "Example.COM", "answers": ["93.184.215.14", "2606:2800:21f:cb07::1"]}, 0),
            _call("connect", {"ip": "93.184.215.14", "port": 80, "pending": 1, "proto": "tcp"}, -1),
            _call("connect", {"ip": "127.0.0.1", "port": 8080}, 0),
            _call("connect", {"ip": "::1", "port": 8080}, 0),
            _call("GetAddrInfoW", {"host": "10.1.2.3"}, 0),
            _call("DnsQuery_W", {"host": "localhost"}, 0),
            _call("getaddrinfo", {"host": HOST.lower()}, 0),
            _call("getaddrinfo", {"host": HOST.lower() + ".lan"}, 0),
        ])
        self.assertEqual([d.query for d in r.network.dns], ["example.com"])
        dns = r.network.dns[0]
        self.assertEqual(dns.rcode, "NOERROR")
        self.assertIn("93.184.215.14", dns.answers)
        self.assertEqual((dns.source, dns.attributed, dns.pid), ("frida", True, 100))
        self.assertEqual(len(r.network.connections), 1)
        c = r.network.connections[0]
        self.assertEqual((c.dst_ip, c.dst_port, c.state, c.app_protocol, c.domain, c.protocol),
                         ("93.184.215.14", 80, "pending", "http", "example.com", "tcp"))
        self.assertEqual((c.source, c.attributed, c.pid, c.process), ("frida", True, 100, "x.exe"))

    def test_failed_dns_is_kept_with_error_code(self):
        r = _apply([_call("getaddrinfo", {"host": "nx." + TAG.lower() + ".invalid"}, 11001)])
        self.assertEqual(r.network.dns[0].rcode, "NXDOMAIN")

    def test_dns_error_codes_are_named(self):
        host = TAG.lower() + ".invalid"
        r = _apply([
            _call("DnsQuery_W", {"host": "q1." + host, "qtype": "A"}, 9003),
            _call("DnsQuery_A", {"host": "q2." + host, "qtype": "TXT"}, 9501),
            _call("GetAddrInfoW", {"host": "q3." + host}, 11002),
            _call("getaddrinfo", {"host": "q4." + host}, 10093),          # WSANOTINITIALISED: kept as number
            _call("gethostbyname", {"host": "q5." + host, "error": 11001}, 0),
            _call("gethostbyname", {"host": "q6." + host}, 0),             # NULL without an error code
            _call("gethostbyname", {"host": "q7." + host, "answers": ["93.184.215.14"]}, 1),
            _call("DnsQueryEx", {"host": "q8." + host, "qtype": "A", "async": 1}, 9506),
        ])
        rcodes = {d.query.split(".", 1)[0]: d.rcode for d in r.network.dns}
        self.assertEqual(rcodes, {"q1": "NXDOMAIN", "q2": "NODATA", "q3": "SERVFAIL", "q4": "10093",
                                  "q5": "NXDOMAIN", "q6": "FAILED", "q7": "NOERROR", "q8": ""})

    def test_http_requests(self):
        r = _apply([
            _call("HttpSendRequestW", {"method": "post", "host": "c2.example.net", "port": 8080, "uri": "/gate.php",
                                       "secure": 0, "agent": "Mozilla/5.0 (" + TAG + ")",
                                       "headers": "Content-Type: application/x-www-form-urlencoded\r\n",
                                       "body_preview": "id=1"}, 1),
            _call("WinHttpSendRequest", {"method": "GET", "host": "secure.example.net", "port": 443, "uri": "/a",
                                         "secure": 1}, 1),
            _call("InternetOpenUrlW", {"url": "https://dl.example.net/p.bin?x=1", "agent": "UA2"}, 1),
            _call("URLDownloadToFileW", {"url": "http://dl.example.net/f.exe", "file": r"C:\Users\u\f.exe"}, 1),
            _call("InternetOpenUrlW", {"url": "ftp://ftp.example.net/x"}, 1),
        ])
        urls = {h.url: h for h in r.network.http}
        self.assertEqual(set(urls), {"http://c2.example.net:8080/gate.php", "https://secure.example.net/a",
                                     "https://dl.example.net/p.bin?x=1", "http://dl.example.net/f.exe"})
        post = urls["http://c2.example.net:8080/gate.php"]
        self.assertEqual((post.method, post.host, post.uri, post.dst_port), ("POST", "c2.example.net", "/gate.php", 8080))
        self.assertEqual(post.user_agent, "Mozilla/5.0 (" + TAG + ")")
        self.assertEqual(post.headers.get("Content-Type"), "application/x-www-form-urlencoded")
        self.assertEqual(post.body_preview, "id=1")
        self.assertEqual(urls["https://dl.example.net/p.bin?x=1"].user_agent, "UA2")
        self.assertTrue(all(h.source == "frida" and h.attributed for h in r.network.http))
        self.assertIn(("created", r"C:\Users\u\f.exe"), {(f.action, f.path) for f in r.files})

    def test_user_agent_ioc(self):
        r = _apply([_call("InternetOpenW", {"agent": "EvilAgent/1.0"}, 1)])
        iocs = [(i.type, i.value) for i in r.iocs]
        self.assertIn(("user_agent", "EvilAgent/1.0"), iocs)


    def test_dns_success_wins_over_failed_retry(self):
        r = _apply([
            _call("getaddrinfo", {"host": "example.com", "service": "80"}, 11004, t=1765130000.1),
            _call("getaddrinfo", {"host": "example.com", "service": "80", "answers": ["104.20.23.154"]}, 0,
                  t=1765130000.2),
            _call("getaddrinfo", {"host": "v6.example.com", "family": "ipv6"}, 11004, t=1765130000.3),
        ])
        recs = {(d.query, d.qtype): d for d in r.network.dns}
        self.assertEqual(set(recs), {("example.com", "A"), ("v6.example.com", "AAAA")})
        self.assertEqual(recs[("example.com", "A")].rcode, "NOERROR")
        self.assertEqual(recs[("example.com", "A")].answers, ["104.20.23.154"])
        self.assertEqual(recs[("v6.example.com", "AAAA")].rcode, "NODATA")


class MappingMiscTests(unittest.TestCase):
    def test_mutex_iocs(self):
        created = "Global\\" + TAG + "_mtx"
        r = _apply([
            _call("CreateMutexW", {"name": created, "initial_owner": 1, "already_exists": 0}, 1),
            _call("CreateMutexW", {"name": "Local\\ZonesCacheCounterMutex", "already_exists": 1}, 1),
            _call("OpenMutexW", {"name": TAG + "_check", "error": 2}, 0),
            _call("CreateMutexW", {"name": TAG + "_failed", "error": 5}, 0),
        ])
        m = {i.value: i for i in r.iocs if i.type == "mutex"}
        self.assertEqual(set(m), {created, "Local\\ZonesCacheCounterMutex", TAG + "_check"})
        self.assertEqual(fm.IOC_SOURCE, "dynamic:api_trace")
        self.assertEqual(m[created].sources, ["dynamic:api_trace"])
        self.assertFalse(m[created].whitelisted)
        self.assertEqual(m[created].confidence, "medium")
        self.assertIn("x.exe", m[created].context)
        self.assertTrue(m["Local\\ZonesCacheCounterMutex"].whitelisted)
        self.assertIn("already existed", m["Local\\ZonesCacheCounterMutex"].context)
        self.assertEqual(m[TAG + "_check"].confidence, "low")
        self.assertIn("did not exist", m[TAG + "_check"].context)

    def test_named_pipe_ioc(self):
        pipe = "\\\\.\\pipe\\" + TAG
        r = _apply([_call("CreateNamedPipeW", {"name": pipe}, 1),
                    _call("CreateNamedPipeW", {"name": "\\\\.\\pipe\\failed"}, 0)])
        self.assertEqual([(i.type, i.value) for i in r.iocs], [("pipe", pipe)])
        self.assertEqual(r.files, [])

    def test_service_creation(self):
        r = _apply([_call("CreateServiceW", {"name": TAG + "_svc", "display_name": "x", "service_type": 16,
                                             "start_type": 2, "binary_path": r"C:\Users\u\svc.exe"}, 1)])
        svc = [i for i in r.iocs if i.type == "service"]
        self.assertEqual([(i.value, i.confidence, i.sources) for i in svc],
                         [(TAG + "_svc", "high", ["dynamic:api_trace"])])
        cmds = [c for c in r.commands if c.kind == "service"]
        self.assertEqual(len(cmds), 1)
        self.assertEqual((cmds[0].command, cmds[0].source, cmds[0].pid), (r"C:\Users\u\svc.exe", "frida", 100))
        self.assertIn("service:" + TAG + "_svc", cmds[0].tags)
        self.assertIn("start_type:2", cmds[0].tags)
        self.assertIn("api:CreateServiceW", cmds[0].tags)

    def test_process_creation(self):
        r = _apply([
            _call("CreateProcessInternalW", {"app": None, "cmdline": "cmd.exe /c echo " + TAG, "suspended": 0,
                                             "child_pid": 200}, 1),
            _call("CreateProcessInternalW", {"app": r"C:\Windows\System32\notepad.exe",
                                             "cmdline": '"C:\\Windows\\System32\\notepad.exe" x.txt',
                                             "suspended": 1, "child_pid": 201}, 1),
            _call("CreateProcessInternalW", {"app": None, "cmdline": "missing_" + TAG + ".exe", "error": 2}, 0),
            _call("RegSetValueExW", {"key": "HKEY_CURRENT_USER\\Software\\" + TAG, "value": "v", "data": "1"}, 0,
                  pid=200),
        ])
        cmds = {c.command: c for c in r.commands if c.kind == "process"}
        self.assertEqual(len(cmds), 3)
        cmd = cmds["cmd.exe /c echo " + TAG]
        self.assertEqual((cmd.pid, cmd.interpreter, cmd.source), (200, "cmd.exe", "frida"))
        self.assertIn("ppid:100", cmd.tags)
        self.assertIn("api:CreateProcessInternalW", cmd.tags)
        note = cmds['"C:\\Windows\\System32\\notepad.exe" x.txt']
        self.assertEqual((note.pid, note.interpreter), (201, ""))
        self.assertIn("suspended", note.tags)
        failed = cmds["missing_" + TAG + ".exe"]
        self.assertIn("failed", failed.tags)
        self.assertEqual(failed.pid, 100)
        # the child's image is learnt from the parent's CreateProcess call
        self.assertEqual((r.registry[0].pid, r.registry[0].process), (200, "cmd.exe"))

    def test_shell_execute_and_winexec(self):
        r = _apply([
            _call("ShellExecuteExW", {"verb": "runas", "file": "powershell.exe", "params": "-nop -w hidden",
                                      "child_pid": 300}, 1),
            _call("WinExec", {"cmdline": "calc.exe " + TAG, "show": 0}, 1),
            _call("ShellExecuteW", {"verb": "open", "file": "", "params": ""}, 1),
        ])
        cmds = {c.command: c for c in r.commands}
        self.assertEqual(set(cmds), {"powershell.exe -nop -w hidden", "calc.exe " + TAG})
        se = cmds["powershell.exe -nop -w hidden"]
        self.assertEqual((se.kind, se.source, se.pid), ("api", "frida", 100))
        for tag in ("api:ShellExecuteExW", "verb:runas", "child:300"):
            self.assertIn(tag, se.tags)
        self.assertEqual(cmds["calc.exe " + TAG].kind, "api")

    def test_malformed_records_do_not_raise(self):
        report = _report()
        counts = fm.apply_calls(report, [
            None, "x", 42, {}, {"api": "RegSetValueExW", "args": None, "ret": 0},
            {"api": "CreateProcessInternalW", "args": ["bad"], "ret": 1},
            {"api": "connect", "args": {"ip": "1.2.3.4", "port": "notaport"}, "ret": 0},
            {"api": "getaddrinfo", "args": {"host": "a.example", "answers": [None, 5, "1.2.3.4"]}, "ret": 0},
        ], user_sid=SID, hostname=HOST)
        self.assertGreaterEqual(counts.get("mapping_errors", 0), 2)
        self.assertEqual([(d.query, d.answers) for d in report.network.dns], [("a.example", ["1.2.3.4"])])
        self.assertEqual(report.registry, [])

    def test_helpers(self):
        self.assertTrue(fm.is_event_call({"api": "RegSetValueExW"}))
        self.assertTrue(fm.is_event_call({"api": "CreateMutexW"}))
        self.assertTrue(fm.is_event_call({"api": "connect"}))
        self.assertFalse(fm.is_event_call({"api": "IsDebuggerPresent"}))
        self.assertFalse(fm.is_event_call({}))
        self.assertEqual(fm.image_from_cmdline('"C:\\Program Files\\a b\\x.exe" -y'), "C:\\Program Files\\a b\\x.exe")
        self.assertEqual(fm.image_from_cmdline("reg  add HKCU\\x"), "reg")
        self.assertEqual(fm.image_from_cmdline(""), "")
        self.assertEqual(fm.image_from_cmdline('"unterminated'), "unterminated")
        self.assertTrue(fm.is_benign_mutex("Local\\SM0:1234:304:WilStaging_02"))
        self.assertFalse(fm.is_benign_mutex("Global\\" + TAG))


class TracerMessageTests(unittest.TestCase):
    """FridaTracer message/output handling with synthetic agent messages (no process involved)."""

    @staticmethod
    def _tracer(**kw) -> "ft.FridaTracer":
        return ft.FridaTracer("/* agent */", {"sleep_skip_ms": 3000}, event_filter=fm.is_event_call, **kw)

    @staticmethod
    def _send(tracer, payload: dict, pid: int = 100) -> None:
        tracer._on_message(pid, {"type": "send", "payload": dict(payload, type="adapt")}, None)

    def test_agent_options_are_prepended(self):
        self.assertTrue(self._tracer().source.startswith('const ADAPT_OPTIONS = {"sleep_skip_ms": 3000};\n'))

    def test_batches_caps_and_stats(self):
        tr = self._tracer(max_stored_calls=2, max_event_calls=1)
        calls = [dict(_call("IsDebuggerPresent", {}, 0), cat="anti_analysis"),
                 dict(_call("RegSetValueExW", {"key": "k"}, 0), cat="registry"),
                 dict(_call("CreateMutexW", {"name": "m"}, 1), cat="sync"), "garbage"]
        self._send(tr, {"event": "batch", "calls": calls, "stats": {"dropped": 4, "sleep_skipped": 1}})
        self._send(tr, {"event": "ready", "arch": "x64", "hooks": 160, "hook_failures": [], "extra": 1})
        self._send(tr, {"event": "error", "where": "hook", "message": "m"})
        tr._on_message(100, {"type": "error", "description": "ReferenceError: x"}, None)
        tr._on_message(100, {"type": "send", "payload": "not a dict"}, None)
        tr._on_message(100, {"type": "log"}, None)
        snap = tr.snapshot()
        self.assertEqual(snap["calls_total"], 3)
        self.assertEqual([c["api"] for c in snap["calls"]], ["IsDebuggerPresent", "RegSetValueExW"])
        self.assertEqual([c["api"] for c in snap["event_calls"]], ["RegSetValueExW"])
        self.assertEqual(snap["summary"], {"IsDebuggerPresent": 1, "RegSetValueExW": 1, "CreateMutexW": 1})
        self.assertEqual(snap["categories"], {"anti_analysis": 1, "registry": 1, "sync": 1})
        self.assertEqual(snap["dropped"], 4)
        self.assertEqual(snap["pid_stats"], {"100": {"dropped": 4, "sleep_skipped": 1}})
        self.assertEqual(snap["ready"], {"100": {"arch": "x64", "main": None, "hooks": 160, "hook_failures": []}})
        self.assertEqual(len(snap["errors"]), 2)
        json.dumps(snap)

    def test_output_only_for_owned_processes(self):
        tr = self._tracer(output_limit=8)
        tr._owned.add(100)
        tr._on_output(100, 1, b"hello ")
        tr._on_output(100, 1, b"world!")
        tr._on_output(999, 1, b"foreign")
        self.assertEqual(tr.snapshot()["output"], {"100": "hello wo"})

    def test_stop_without_start_is_safe(self):
        tr = self._tracer()
        tr.stop(timeout=1.0)
        tr.stop(timeout=1.0)
        self.assertEqual(tr.snapshot()["processes"], [])

    def test_exit_hang_watchdog(self):
        clock = [1000.0]
        killed: list[int] = []

        class _Proc:
            def __init__(self, pid, threads):
                self.pid, self.threads = pid, threads

            def num_threads(self):
                if self.threads is None:
                    raise RuntimeError("gone")
                return self.threads

            def kill(self):
                killed.append(self.pid)

        procs = {100: _Proc(100, 1), 101: _Proc(101, 5), 102: _Proc(102, 1), 103: _Proc(103, 1),
                 104: _Proc(104, None)}
        tr = self._tracer()
        tr.processes = {
            100: {"pid": 100, "instrumented": True},    # down to one thread: stuck in ExitProcess
            101: {"pid": 101, "instrumented": True},    # running normally
            102: {"pid": 102, "instrumented": False},   # gated child before injection (one thread)
            103: {"pid": 103, "instrumented": True, "detach_reason": "process-terminated"},
            104: {"pid": 104, "instrumented": True},    # already gone
        }
        fake_psutil = SimpleNamespace(Process=lambda pid: procs[pid])
        fake_time = SimpleNamespace(time=lambda: clock[0], sleep=time.sleep)
        with mock.patch.object(ft, "psutil", fake_psutil), mock.patch.object(ft, "time", fake_time):
            self.assertEqual(tr.reap_exit_hangs(3.0), [])   # first sighting
            clock[0] += 2.0
            self.assertEqual(tr.reap_exit_hangs(3.0), [])   # not long enough
            procs[100].threads = 2                          # more threads again: the timer restarts
            clock[0] += 2.0
            self.assertEqual(tr.reap_exit_hangs(3.0), [])
            procs[100].threads = 1
            self.assertEqual(tr.reap_exit_hangs(3.0), [])
            clock[0] += 3.5
            self.assertEqual(tr.reap_exit_hangs(3.0), [100])
            self.assertEqual(tr.reap_exit_hangs(3.0), [])   # never twice
            self.assertEqual(tr.reap_exit_hangs(0), [])     # disabled
        self.assertEqual(killed, [100])
        self.assertTrue(tr.processes[100]["exit_hang"])
        self.assertNotIn("exit_hang", tr.processes[101])
        self.assertTrue(any("exit path" in e for e in tr.snapshot()["errors"]))
        with mock.patch.object(ft, "psutil", None):
            self.assertEqual(tr.reap_exit_hangs(3.0), [])

    @unittest.skipUnless(ft.frida is not None, "frida not installed")
    def test_children_are_always_resumed(self):
        resumed: list[int] = []

        class _Device:
            def attach(self, pid):
                raise RuntimeError("injection refused (" + TAG + ")")

            def resume(self, pid):
                resumed.append(pid)

        tr = self._tracer(max_children=1)
        tr.device = _Device()
        tr._owned.add(100)
        tr._handle_child(SimpleNamespace(pid=200, parent_pid=100, argv=["c.exe"], path=r"C:\c.exe", origin="spawn"))
        tr._handle_child(SimpleNamespace(pid=201, parent_pid=200, argv=[], path=r"C:\d.exe", origin="spawn"))
        tr._handle_child(SimpleNamespace(pid=300, parent_pid=999, argv=[], path=r"C:\o.exe", origin="spawn"))
        self.assertEqual(resumed, [200, 201])  # 300 belongs to somebody else
        snap = tr.snapshot()
        procs = {p["pid"]: p for p in snap["processes"]}
        self.assertEqual(set(procs), {200, 201})
        self.assertEqual((procs[200]["parent_pid"], procs[200]["instrumented"], procs[200]["image"]),
                         (100, False, r"C:\c.exe"))
        self.assertTrue(any("instrumentation failed" in e for e in snap["errors"]))
        self.assertTrue(any("max_children" in e for e in snap["errors"]))
        self.assertTrue(tr.owns(201))


class FridaDaemonReaperTests(unittest.TestCase):
    """Frida 17.25+ starts idund.exe as our child: at exit Frida is shut down and that child terminated."""

    class _Err(Exception):
        pass

    def setUp(self):
        self._saved = (ft._reaper_registered, ft._shutdown_worker)
        ft._reaper_registered, ft._shutdown_worker = False, None

    def tearDown(self):
        ft._reaper_registered, ft._shutdown_worker = self._saved

    def _child(self, pid, name, exe=None, error=False):
        child = mock.Mock(pid=pid)
        if error:
            child.name.side_effect = self._Err("access denied")
        else:
            child.name.return_value = name
        if isinstance(exe, Exception):
            child.exe.side_effect = exe
        else:
            child.exe.return_value = exe
        return child

    def _psutil(self, children, alive=()):
        me = mock.Mock()
        me.children.return_value = children
        fake = mock.Mock(Error=self._Err)
        fake.Process.return_value = me
        fake.wait_procs.side_effect = lambda procs, timeout: ([p for p in procs if p not in alive], list(alive))
        return fake

    def test_only_frida_idund_children_are_terminated(self):
        temp = r"C:\Users\u\AppData\Local\Temp"
        events: list[str] = []
        idund = self._child(11, "idund.exe", temp + r"\frida-17.31.0-0123abcd\idund.exe")
        idund.terminate.side_effect = lambda: events.append("terminate")
        foreign = self._child(12, "IDUND.EXE", r"C:\Tools\idund.exe")  # not Frida's copy
        sample = self._child(13, "sample.exe", temp + r"\frida-17.31.0-0123abcd\sample.exe")
        denied = self._child(14, "", error=True)
        no_exe = self._child(15, "idund.exe", self._Err("access denied"))
        fake_psutil = self._psutil([idund, foreign, sample, denied, no_exe])
        fake_frida = mock.Mock()
        fake_frida.shutdown.side_effect = lambda: events.append("shutdown")
        with mock.patch.object(ft, "psutil", fake_psutil), mock.patch.object(ft, "frida", fake_frida):
            self.assertEqual(ft.stop_frida_daemon(timeout=1.0), [11])
        self.assertEqual(events, ["shutdown", "terminate"])  # shut down first: no respawn
        fake_psutil.Process.assert_called_once_with(os.getpid())
        idund.kill.assert_not_called()
        for other in (foreign, sample, denied, no_exe):
            other.terminate.assert_not_called()
            other.kill.assert_not_called()

    def test_survivors_are_killed(self):
        idund = self._child(21, "idund.exe", r"C:\T\frida-17.31.0-ff\idund.exe")
        with mock.patch.object(ft, "psutil", self._psutil([idund], alive=[idund])), \
                mock.patch.object(ft, "frida", mock.Mock()):
            self.assertEqual(ft.stop_frida_daemon(timeout=0.5), [21])
        idund.terminate.assert_called_once_with()
        idund.kill.assert_called_once_with()

    def test_no_children_and_missing_modules(self):
        fake_psutil = self._psutil([])
        with mock.patch.object(ft, "psutil", fake_psutil), mock.patch.object(ft, "frida", mock.Mock()):
            self.assertEqual(ft.stop_frida_daemon(timeout=0.5), [])
        fake_psutil.wait_procs.assert_not_called()
        fake_psutil = self._psutil([])
        with mock.patch.object(ft, "psutil", fake_psutil), mock.patch.object(ft, "frida", None):
            self.assertEqual(ft.stop_frida_daemon(), [])
        fake_psutil.Process.assert_not_called()
        fake_frida = mock.Mock()
        with mock.patch.object(ft, "psutil", None), mock.patch.object(ft, "frida", fake_frida):
            self.assertEqual(ft.stop_frida_daemon(), [])
        fake_frida.shutdown.assert_not_called()

    def test_registration_is_idempotent(self):
        with mock.patch.object(ft.atexit, "register") as register, \
                mock.patch.object(ft, "_ShutdownWorker") as worker_cls, \
                mock.patch.object(ft, "frida", mock.Mock()):
            ft.register_daemon_reaper()
            ft.register_daemon_reaper()
        register.assert_called_once_with(ft.stop_frida_daemon)
        worker_cls.assert_called_once_with()  # started ahead of time: atexit handlers cannot start threads
        ft._reaper_registered, ft._shutdown_worker = False, None
        with mock.patch.object(ft.atexit, "register") as register, mock.patch.object(ft, "frida", None):
            ft.register_daemon_reaper()
        register.assert_not_called()

    def test_shutdown_worker_waits_for_trigger_and_has_a_timeout(self):
        calls: list[str] = []
        release = threading.Event()
        fake_frida = mock.Mock()
        fake_frida.shutdown.side_effect = lambda: calls.append("shutdown")
        with mock.patch.object(ft, "frida", fake_frida):
            worker = ft._ShutdownWorker()
            time.sleep(0.05)
            self.assertEqual(calls, [])  # nothing happens before it is triggered
            self.assertTrue(worker.shutdown(2.0))
            self.assertEqual(calls, ["shutdown"])
            fake_frida.shutdown.side_effect = lambda: release.wait(5)
            hanging = ft._ShutdownWorker()
            t0 = time.time()
            self.assertFalse(hanging.shutdown(0.2))  # a hanging frida.shutdown() cannot block the exit
            self.assertLess(time.time() - t0, 2.0)
            release.set()

    def test_tracer_start_registers_the_reaper_only_when_enabled(self):
        fake_frida = mock.Mock()
        fake_frida.get_local_device.side_effect = RuntimeError("no device (" + TAG + ")")
        with mock.patch.object(ft, "frida", fake_frida), mock.patch.object(ft, "register_daemon_reaper") as reg:
            with self.assertRaises(RuntimeError):
                ft.FridaTracer("", {}).start(["x.exe"])
            self.assertEqual(reg.call_count, 1)
            with self.assertRaises(RuntimeError):
                ft.FridaTracer("", {}, stop_daemon_at_exit=False).start(["x.exe"])
            self.assertEqual(reg.call_count, 1)


class _Cfg:
    """Minimal stand-in for adapt.core.config.Config."""

    def __init__(self, **values):
        self.values = {f"plugins.api_trace.{k}": v for k, v in values.items()}

    def get(self, key, default=None):
        return self.values.get(key, default)

    def set(self, key, value):
        self.values[key] = value

    def plugin_enabled(self, name, default=True):
        return True


def _ctx(category: str, method: str = "auto") -> SimpleNamespace:
    return SimpleNamespace(sample=SimpleNamespace(category=category), options=SimpleNamespace(execution_method=method),
                           execution=SimpleNamespace(method=method), shared={}, report=_report(),
                           environment=SimpleNamespace(user_sid=SID, hostname=HOST), whitelist=None)


class PluginTests(unittest.TestCase):
    def test_metadata_and_defaults(self):
        self.assertEqual((at_mod.ApiTrace.name, at_mod.ApiTrace.order), ("api_trace", 5))
        keys = {o.key for o in at_mod.ApiTrace.options}
        self.assertTrue({"trace_scripts", "sleep_skip_ms", "max_string", "max_calls_per_api", "categories",
                         "max_stored_calls", "exit_hang_seconds", "stop_frida_daemon"} <= keys)
        p = at_mod.ApiTrace(_Cfg())
        self.assertEqual([p.opt(k) for k in ("trace_scripts", "sleep_skip_ms", "max_string", "max_calls_per_api",
                                             "max_stored_calls")], [False, 3000, 1024, 500, 5000])
        self.assertIs(p.opt("stop_frida_daemon"), True)

    @unittest.skipUnless(at_mod.ft is not None, "Frida tracer module unavailable")
    def test_stop_frida_daemon_option_reaches_the_tracer(self):
        for cfg, expected in ((_Cfg(), True), (_Cfg(stop_frida_daemon=False), False)):
            p = at_mod.ApiTrace(cfg)
            ctx = _ctx("pe_exe")
            p.start(ctx)
            with mock.patch.object(at_mod, "frida_available", return_value=True), \
                    mock.patch.object(at_mod.ft, "FridaTracer") as tracer_cls:
                tracer_cls.return_value.start.return_value = 4242
                self.assertEqual(p.launch(ctx, [r"C:\Windows\System32\whoami.exe"], ""), 4242)
            self.assertIs(tracer_cls.call_args.kwargs["stop_daemon_at_exit"], expected)

    def test_launch_decisions(self):
        avail = at_mod.frida_available()
        p = at_mod.ApiTrace(_Cfg())
        for cat in ("pe_exe", "pe_dll"):
            self.assertTrue(p.applies_to(_ctx(cat)))
            self.assertEqual(p.wants_to_launch(_ctx(cat)), avail)
        for cat in ("script_bat", "script_ps1", "script_vbs", "document_pdf", "unknown"):
            self.assertFalse(p.applies_to(_ctx(cat)), cat)
            self.assertFalse(p.wants_to_launch(_ctx(cat)), cat)
        self.assertFalse(p.wants_to_launch(_ctx("pe_exe", method="shell")))
        p2 = at_mod.ApiTrace(_Cfg(trace_scripts=True))
        self.assertTrue(p2.applies_to(_ctx("script_bat")))
        self.assertEqual(p2.wants_to_launch(_ctx("script_ps1")), avail)
        self.assertFalse(p2.wants_to_launch(_ctx("document_pdf")))

    def test_agent_options(self):
        o = at_mod.ApiTrace(_Cfg(categories="registry, network,bogus", sleep_skip_ms=5000))._agent_options()
        self.assertEqual(o["categories"], ["registry", "network"])
        self.assertEqual((o["sleep_skip_ms"], o["max_string"], o["max_calls_per_api"], o["filter_system_callers"]),
                         (5000, 1024, 500, True))
        self.assertEqual(at_mod.ApiTrace(_Cfg(categories=["privilege", "nope"]))._agent_options()["categories"],
                         ["privilege"])
        self.assertEqual(at_mod.ApiTrace(_Cfg())._agent_options()["categories"], [])
        self.assertIs(o["hook_self_vmem"], False)
        self.assertIs(at_mod.ApiTrace(_Cfg(hook_self_vmem=True))._agent_options()["hook_self_vmem"], True)
        json.dumps(o)

    def test_exit_hang_tick(self):
        seen: list[float] = []
        tracer = SimpleNamespace(reap_exit_hangs=lambda s: seen.append(s) or [4242])
        p = at_mod.ApiTrace(_Cfg())
        p._tracer = tracer
        p.tick(_ctx("pe_exe"), 5.0)
        self.assertEqual(seen, [3.0])
        off = at_mod.ApiTrace(_Cfg(exit_hang_seconds=0))
        off._tracer = tracer
        off.tick(_ctx("pe_exe"), 5.0)
        p._detached = True
        p.tick(_ctx("pe_exe"), 6.0)
        at_mod.ApiTrace(_Cfg()).tick(_ctx("pe_exe"), 1.0)  # never launched: no-op
        self.assertEqual(seen, [3.0])

    def test_agent_resource_and_availability(self):
        from adapt.core import paths
        agent = paths.resource("frida", "agent.js")
        self.assertTrue(agent.is_file(), agent)
        src = agent.read_text(encoding="utf-8")
        self.assertIn("ADAPT_OPTIONS", src)
        # static Module.* lookups were removed in Frida 17
        self.assertIsNone(re.search(r"(?<![\w.])Module\.(findExportByName|getExportByName|findBaseAddress)\(", src))
        for cat in at_mod.AGENT_CATEGORIES:
            self.assertIn("'" + cat + "'", src, cat)
        # process-local VirtualAlloc/VirtualProtect only on request; the exit path is hooked on entry only
        vmem = [ln for ln in src.splitlines() if re.search(r"\['Virtual(Alloc|Protect)'\]", ln)]
        self.assertEqual(len(vmem), 2)
        self.assertTrue(all(ln.startswith("if (HOOK_SELF_VMEM) def(") for ln in vmem), vmem)
        self.assertIn("'RtlExitUserProcess'", src)
        for name in ("NtTerminateProcess", "LdrShutdownProcess"):
            self.assertNotIn("'" + name + "'", src)
        ok, reason = at_mod.ApiTrace(_Cfg()).check_available()
        self.assertEqual(ok, at_mod.frida_available(), reason)

    def test_collect_without_launch_writes_nothing(self):
        p = at_mod.ApiTrace(_Cfg())
        ctx = _ctx("pe_exe")
        p.start(ctx)
        p.before_terminate(ctx)
        p.stop(ctx)
        p.collect(ctx)
        self.assertNotIn("api_trace", ctx.report.dynamic)

    @unittest.skipUnless(at_mod.frida_available(), "frida not installed")
    def test_launch_failure_raises_and_is_reported(self):
        tmp = Path(tempfile.mkdtemp(prefix="adapt_api_trace_ut_"))
        try:
            p = at_mod.ApiTrace(_Cfg())
            ctx = _ctx("pe_exe")
            p.start(ctx)
            with self.assertRaises(Exception):
                p.launch(ctx, [str(tmp / ("missing_" + TAG + ".exe"))], str(tmp))
            p.before_terminate(ctx)
            p.stop(ctx)
            p.collect(ctx)
            data = ctx.report.dynamic["api_trace"]
            self.assertFalse(data["launched"])
            self.assertTrue(data["errors"][0].startswith("launch failed"), data["errors"])
            self.assertEqual(ctx.report.processes, [])
            json.dumps(data)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


# ---------------------------------------------------------------------------------------------- integration
CREATE_NO_WINDOW = 0x08000000
SYSROOT = Path(os.environ.get("SystemRoot") or r"C:\Windows")
WHOAMI64 = SYSROOT / "System32" / "whoami.exe"
WHOAMI32 = SYSROOT / "SysWOW64" / "whoami.exe"
OUT_DIR = Path(tempfile.gettempdir()) / "adapt_api_trace_out"
TEST_KEY = "Software\\" + TAG
REG_WRITE_ACCESS = 0x520D0026  # same mask as agent.js
BAT = ("@echo off\r\n"
       "reg add HKCU\\Software\\" + TAG + " /v t /d 1 /f\r\n"
       "curl.exe -s -A " + TAG + " http://example.com -o NUL\r\n"
       "echo " + TAG + " done\r\n")


def _frida_installed() -> bool:
    try:
        import frida  # noqa: F401
    except Exception:
        return False
    return True


def _delete_test_key() -> None:
    if os.name != "nt":
        return
    import winreg
    try:
        winreg.DeleteKey(winreg.HKEY_CURRENT_USER, TEST_KEY)
    except FileNotFoundError:
        pass


def _test_key_exists() -> bool:
    import winreg
    try:
        winreg.CloseKey(winreg.OpenKey(winreg.HKEY_CURRENT_USER, TEST_KEY))
        return True
    except FileNotFoundError:
        return False


def _from_frida(item: dict) -> bool:
    return item.get("source") == "frida" or "frida" in (item.get("sources") or [])


def _leftover_processes(since: float, pids: set) -> list[str]:
    """Kill and describe test processes that are still alive after an analysis (suspended ones are flagged).

    Candidates: processes created after ``since`` whose name/command line contains the test tag, whose PID is
    one of ``pids`` (sample tree) or whose parent is one of ``pids`` (e.g. the analysis process itself).
    """
    try:
        import psutil
    except ImportError:
        return []

    def scan() -> list:
        found = []
        for p in psutil.process_iter(["pid", "ppid", "name", "cmdline", "create_time"]):
            info = p.info
            if (info.get("create_time") or 0) < since - 2 or info.get("pid") == os.getpid():
                continue
            text = " ".join([info.get("name") or ""] + [str(x) for x in (info.get("cmdline") or [])]).lower()
            if TAG.lower() in text or info.get("pid") in pids or info.get("ppid") in pids:
                found.append(p)
        return found

    deadline = time.time() + 10  # grace period: conhost / frida helpers exit shortly after their parent
    found = scan()
    while found and time.time() < deadline:
        time.sleep(0.5)
        found = scan()
    out = []
    for p in found:
        try:
            status = p.status()
            out.append(f"{p.pid} {p.name()} status={status}" + (" (SUSPENDED)" if status == psutil.STATUS_STOPPED
                                                                  else ""))
            p.kill()
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return out


@unittest.skipUnless(os.name == "nt" and _frida_installed() and WHOAMI64.is_file(),
                     "needs Windows, frida and whoami.exe")
class IntegrationTests(unittest.TestCase):
    """End-to-end runs of ``python -m adapt analyze --only api_trace`` (about 40 s each)."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="adapt_api_trace_it_"))
        cls.report_dirs: list[Path] = []
        cls.whoami64 = cls.tmp / ("whoami64_" + TAG + ".exe")
        shutil.copy2(WHOAMI64, cls.whoami64)
        cls.whoami32 = None
        if WHOAMI32.is_file():
            cls.whoami32 = cls.tmp / ("whoami32_" + TAG + ".exe")
            shutil.copy2(WHOAMI32, cls.whoami32)
        cls.bat = cls.tmp / (TAG + ".bat")
        cls.bat.write_bytes(BAT.encode("ascii"))
        OUT_DIR.mkdir(parents=True, exist_ok=True)
        _delete_test_key()

    @classmethod
    def tearDownClass(cls):
        _delete_test_key()
        _leftover_processes(time.time() - 3600, set())  # best effort: anything tagged
        if not os.environ.get("ADAPT_API_TRACE_KEEP"):
            for d in cls.report_dirs:
                shutil.rmtree(d, ignore_errors=True)
            try:
                OUT_DIR.rmdir()  # only when empty
            except OSError:
                pass
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def _analyze(self, sample: Path, *extra: str) -> tuple[dict, dict]:
        since = time.time()
        # --no-vm: the tracer is tested on this computer, not in a disposable VM (Windows Sandbox) when one exists
        cmd = [sys.executable, "-m", "adapt", "analyze", str(sample), "--only", "api_trace", "--no-vm", "--allow-host",
               "-t", "15", "-o", str(OUT_DIR), *extra]
        proc = subprocess.Popen(cmd, cwd=str(ROOT), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, env=dict(os.environ, PYTHONIOENCODING="utf-8"),
                                creationflags=CREATE_NO_WINDOW)
        try:
            out, err = proc.communicate(timeout=300)
        except subprocess.TimeoutExpired:
            proc.kill()
            out, err = proc.communicate()
            self.fail(f"analysis of {sample.name} timed out")
        text = out.decode("utf-8", "replace") + "\n" + err.decode("utf-8", "replace")
        report_dir = None
        m = re.search(r"^\s*output:\s*(.+?)\s*$", text, re.M)
        if m and (Path(m.group(1)) / "report.json").is_file():
            report_dir = Path(m.group(1))
        else:
            cands = [d for d in OUT_DIR.iterdir()
                     if d.is_dir() and sample.name in d.name and d.stat().st_mtime >= since - 1]
            if cands:
                report_dir = max(cands, key=lambda d: d.stat().st_mtime)
        if report_dir is not None:
            type(self).report_dirs.append(report_dir)
        report = json.loads((report_dir / "report.json").read_text(encoding="utf-8")) if report_dir else {}
        at = (report.get("dynamic") or {}).get("api_trace") or {}
        pids = {proc.pid} | {int(p.get("pid") or 0) for p in at.get("processes") or []}
        leftovers = _leftover_processes(since, pids - {0})
        self.assertEqual(proc.returncode, 0, f"adapt analyze exited with {proc.returncode}:\n{text[-4000:]}")
        self.assertIsNotNone(report_dir, f"no report directory for {sample.name}:\n{text[-3000:]}")
        self.assertEqual(leftovers, [], "suspended/orphaned test processes remained (they were killed)")
        return report, at

    def _check_whoami(self, sample: Path, arch: str) -> None:
        report, at = self._analyze(sample)
        self.assertEqual((report.get("dynamic") or {}).get("execution", {}).get("launcher"), "api_trace")
        self.assertTrue(at.get("launched"), at.get("errors"))
        self.assertTrue(str(at.get("engine", "")).startswith("frida"))
        self.assertEqual(at.get("errors"), [])
        self.assertGreaterEqual(at.get("calls_total", 0), 1)
        roots = [p for p in at.get("processes") or [] if p.get("is_root")]
        self.assertEqual(len(roots), 1, at.get("processes"))
        root = roots[0]
        self.assertEqual(ntpath.basename(root["image"]).lower(), sample.name.lower())
        self.assertEqual(root.get("arch"), arch)
        self.assertTrue(root.get("instrumented"))
        self.assertGreater(root.get("hooks", 0), 100)
        self.assertTrue(any(c.get("pid") == root["pid"] for c in at.get("calls") or []))
        self.assertTrue(any(p.get("pid") == root["pid"] and "frida" in (p.get("sources") or [])
                            for p in report.get("processes") or []))
        user = os.environ.get("USERNAME", "")
        if user:  # console output captured through the stdio pipe
            self.assertIn(user.lower(), (at.get("output") or {}).get(str(root["pid"]), "").lower())

    def test_whoami_64bit(self):
        self._check_whoami(self.whoami64, "x64")

    def test_whoami_32bit_wow64(self):
        if self.whoami32 is None:
            self.skipTest("no SysWOW64\\whoami.exe")
        self._check_whoami(self.whoami32, "ia32")

    def test_bat_children_registry_network(self):
        _delete_test_key()
        try:
            report, at = self._analyze(self.bat, "--set", "plugins.api_trace.trace_scripts=true")
            self.assertTrue(_test_key_exists(), "the .bat did not run (HKCU test key missing)")
        finally:
            _delete_test_key()
        self.assertEqual((report.get("dynamic") or {}).get("execution", {}).get("launcher"), "api_trace")
        self.assertTrue(at.get("launched"), at.get("errors"))
        self.assertEqual(at.get("errors"), [])
        root = next(p for p in at["processes"] if p.get("is_root"))
        self.assertEqual(ntpath.basename(root["image"]).lower(), "cmd.exe")
        kids = {ntpath.basename(p["image"]).lower(): p for p in at["processes"] if not p.get("is_root")}
        for name in ("reg.exe", "curl.exe"):  # followed through child gating
            self.assertIn(name, kids, at["processes"])
            self.assertTrue(kids[name]["instrumented"], kids[name])
            self.assertEqual(kids[name]["parent_pid"], root["pid"])

        key = ("HKCU\\Software\\" + TAG).lower()
        reg = [e for e in report.get("registry") or [] if (e.get("key") or "").lower() == key and _from_frida(e)]
        self.assertEqual({e["action"] for e in reg}, {"key_created", "value_set"}, reg)
        vs = next(e for e in reg if e["action"] == "value_set")
        self.assertEqual((vs.get("value_name"), vs.get("data"), vs.get("pid"), vs.get("process")),
                         ("t", "1", kids["reg.exe"]["pid"], "reg.exe"))

        cmds = [c for c in report.get("commands") or [] if c.get("kind") == "process" and c.get("source") == "frida"]
        self.assertTrue(any(c["command"].lower().startswith("reg") and TAG.lower() in c["command"].lower()
                            for c in cmds), cmds)
        self.assertTrue(any("curl.exe" in c["command"].lower() for c in cmds), cmds)

        net = report.get("network") or {}
        dns = [d for d in net.get("dns") or [] if d.get("query") == "example.com" and _from_frida(d)]
        self.assertTrue(dns, "no DNS lookup of example.com recorded")
        answers = {a for d in dns if d.get("rcode") == "NOERROR" for a in d.get("answers") or []}
        if answers:  # host is online: curl connected to one of the addresses
            conns = [c for c in net.get("connections") or []
                     if c.get("dst_port") == 80 and c.get("dst_ip") in answers and _from_frida(c)]
            self.assertTrue(conns, "no connection to example.com:80 recorded")
            self.assertEqual((conns[0].get("domain"), conns[0].get("pid")), ("example.com", kids["curl.exe"]["pid"]))

        self.assertIn(TAG + " done", (at.get("output") or {}).get(str(root["pid"]), ""))
        # Windows DLLs opening keys read-only through RegCreateKeyEx are filtered as reads
        noisy = [c for c in at.get("calls") or [] if str(c.get("api", "")).startswith("RegCreateKeyEx")
                 and c.get("caller_sys") and (c.get("args") or {}).get("disposition") == 2
                 and int(str((c.get("args") or {}).get("sam") or "0x0"), 16) & REG_WRITE_ACCESS == 0]
        self.assertEqual(noisy, [])


if __name__ == "__main__":
    unittest.main()
