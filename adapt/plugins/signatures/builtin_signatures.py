"""Built-in (code) behaviour signatures for logic YAML signatures cannot express.

One :class:`~adapt.core.plugin.Signature` subclass per behaviour; plugin names are
``sig_<x>`` and finding ids ``SIG-<x>``. Every check works from ``ctx.report`` alone
(``ctx.shared`` is optional), so signatures can be re-evaluated from a saved report.
Evidence is always a short list of plain strings (JSON-safe, <= 10 items, <= 200 chars).
"""

from __future__ import annotations

import os
import re
import time
from collections import Counter, defaultdict
from typing import Any, Iterable, Optional

from adapt.core.bundle import pe_brief
from adapt.core.config import as_bool
from adapt.core.models import Finding
from adapt.core.plugin import PluginOption, Signature
from adapt.core.utils import is_ip, registered_domain
from adapt.plugins.signatures import _sigcommon as C

EXEC_EXTS = (".exe", ".dll", ".scr", ".com", ".pif", ".cpl", ".ocx", ".sys", ".msi", ".bat", ".cmd", ".ps1",
             ".psm1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".jar", ".lnk")


class _BuiltinSignature(Signature):
    """Shared base (``name`` is empty, so it is never registered as a plugin)."""

    name = ""

    def _make(self, evidence: Iterable[Any], severity: Optional[int] = None, description: str = "",
              mitre: Optional[list[str]] = None) -> Finding:
        f = self.finding(C.evidence_list(evidence), description=description, severity=severity,
                         finding_id=f"SIG-{self.name[4:]}")
        for tid in mitre or []:
            if tid not in f.mitre:
                f.mitre.append(tid)
        f.severity = max(1, min(10, int(f.severity)))
        return f

    def _num(self, key: str, default: float) -> float:
        try:
            return float(self.opt(key, default))
        except (TypeError, ValueError):
            return default

    def evaluate(self, ctx) -> list[Finding]:
        return [f for f in (self.check(ctx) or []) if f is not None]

    def check(self, ctx) -> list[Finding]:  # pragma: no cover - abstract
        raise NotImplementedError


def _fmt_api(display: dict, counts: dict, canon: str) -> str:
    return f"{display.get(canon, canon)} ({counts.get(canon, 1)} call(s))"


def _api_state(counts: dict, calls: list, names: set[str], need_proof: bool, thread: bool = False):
    """``(present, proven_remote)`` for a group of APIs (self-targeting calls are discounted)."""
    present, proven = [], False
    for canon in names:
        if canon not in counts:
            continue
        details = C.calls_of(calls, [canon])
        targets = [C.handle_target(c, canon, thread) for c in details]
        if any(t is True for t in targets):
            proven = True
            present.append(canon)
        elif need_proof:
            continue
        elif details and all(t is False for t in targets):
            continue  # every recorded call targets the caller itself
        else:
            present.append(canon)
    return sorted(present), proven


# =========================================================================== injection
class InjectionSequence(_BuiltinSignature):
    name = "sig_injection_sequence"
    title = "Process injection API sequence"
    description = ("The sample allocated and wrote memory in another process and started code there "
                   "(VirtualAllocEx / WriteProcessMemory / CreateRemoteThread, APC or NtCreateThreadEx).")
    order = 110
    severity = 8
    mitre = ["T1055"]
    signature_category = "defense_evasion"

    ALLOC = {"virtualallocex", "virtualallocexnuma"}
    ALLOC_NT = {"ntallocatevirtualmemory", "zwallocatevirtualmemory", "ntallocatevirtualmemoryex",
                "zwallocatevirtualmemoryex", "ntmapviewofsection", "zwmapviewofsection", "ntmapviewofsectionex",
                "zwmapviewofsectionex"}
    WRITE = {"writeprocessmemory"}
    WRITE_NT = {"ntwritevirtualmemory", "zwwritevirtualmemory"}
    THREAD = {"createremotethread", "rtlcreateuserthread"}
    THREAD_NT = {"ntcreatethreadex", "zwcreatethreadex", "createremotethreadex"}
    APC = {"queueuserapc", "queueuserapc2", "ntqueueapcthread", "ntqueueapcthreadex", "zwqueueapcthread",
           "zwqueueapcthreadex"}

    def check(self, ctx):
        counts, display, calls = C.api_info(ctx.report)
        if not counts:
            return []
        alloc_s, _ = _api_state(counts, calls, self.ALLOC, False)
        alloc_n, alloc_n_proof = _api_state(counts, calls, self.ALLOC_NT, True)
        write_s, _ = _api_state(counts, calls, self.WRITE, False)
        write_n, write_n_proof = _api_state(counts, calls, self.WRITE_NT, True)
        thread_s, _ = _api_state(counts, calls, self.THREAD, False)
        thread_n, thread_n_proof = _api_state(counts, calls, self.THREAD_NT, True)
        apc, _ = _api_state(counts, calls, self.APC, False, thread=True)
        alloc = bool(alloc_s or alloc_n_proof)
        write = bool(write_s or write_n_proof)
        remote_thread = bool(thread_s or thread_n_proof)
        execute = remote_thread or bool(apc)
        if not (write and execute):
            return []
        explicit = bool(alloc_s or write_s)
        used = alloc_s + alloc_n + write_s + write_n + thread_s + thread_n + apc
        evidence = [_fmt_api(display, counts, c) for c in used]
        if alloc and (explicit or thread_n_proof):
            return [self._make(evidence, 8)]
        if write_s:
            return [self._make(evidence, 6, "The sample wrote memory of another process and queued/started a "
                                            "thread there (allocation not observed).")]
        return []


class ProcessHollowing(_BuiltinSignature):
    name = "sig_process_hollowing"
    title = "Process hollowing"
    description = ("The sample created a process, replaced its memory and redirected its main thread "
                   "(CreateProcess suspended + NtUnmapViewOfSection/WriteProcessMemory + SetThreadContext + "
                   "ResumeThread).")
    order = 111
    severity = 8
    mitre = ["T1055.012"]
    signature_category = "defense_evasion"

    CREATE = {"createprocess", "createprocessasuser", "createprocessinternal", "createprocesswithtoken",
              "createprocesswithlogon", "ntcreateuserprocess", "zwcreateuserprocess", "ntcreateprocess",
              "ntcreateprocessex", "zwcreateprocess", "zwcreateprocessex"}
    RESUME = {"resumethread", "ntresumethread", "zwresumethread", "ntresumeprocess"}
    UNMAP = {"ntunmapviewofsection", "zwunmapviewofsection", "ntunmapviewofsectionex", "zwunmapviewofsectionex"}
    SETCTX = {"setthreadcontext", "ntsetcontextthread", "zwsetcontextthread", "wow64setthreadcontext"}

    def check(self, ctx):
        counts, display, calls = C.api_info(ctx.report)
        create = sorted(self.CREATE & set(counts))
        resume = sorted(self.RESUME & set(counts))
        if not create or not resume:
            return []
        setctx = sorted(self.SETCTX & set(counts))
        unmap_any = sorted(self.UNMAP & set(counts))
        _unmap, unmap_remote = _api_state(counts, calls, self.UNMAP, True)
        write_s, _ = _api_state(counts, calls, InjectionSequence.WRITE, False)
        _wn, write_n_proof = _api_state(counts, calls, InjectionSequence.WRITE_NT, True)
        suspended = any(C.creation_suspended(c, C.canonical_api(c.get("api") or c.get("name") or ""))
                        for c in C.calls_of(calls, create))
        evidence = [_fmt_api(display, counts, c) for c in create + unmap_any + write_s + setctx + resume]
        if suspended:
            evidence.insert(0, "process created with CREATE_SUSPENDED")
        strong = bool(setctx) and bool(write_s or unmap_remote)
        if strong:
            sev = 9 if (unmap_remote and (write_s or write_n_proof)) or suspended else 8
            return [self._make(evidence, sev)]
        if write_s and suspended:
            return [self._make(evidence, 7, "The sample created a suspended process, wrote into it and resumed "
                                            "it (thread-hijack / early-bird style injection).")]
        if setctx and unmap_any:
            return [self._make(evidence, 4, "Process-hollowing related APIs were called (no proof that another "
                                            "process was targeted).")]
        return []


# =========================================================================== self delete
_DELAY_RE = re.compile(r"\b(ping(\.exe)?\s|timeout(\.exe)?\s|choice(\.exe)?\s.*/t|waitfor\s|sleep\s|start-sleep\b)",
                       re.I)
_DELETE_RE = re.compile(r"(^|[\s&|;(])(del|erase|rm|rmdir|rd|remove-item|ri)(\.exe)?\s|\[(system\.)?io\.file\]::delete",
                        re.I)
_SELFREF_RE = re.compile(r"%~[a-z]*0|%0\b|\$pscommandpath|\$myinvocation\.mycommand\.(path|definition)|"
                         r"wscript\.scriptfullname|application\.executablepath|"
                         r"assembly\]::getexecutingassembly\(\)\.location|process\]::getcurrentprocess\(\)", re.I)


class SelfDelete(_BuiltinSignature):
    name = "sig_self_delete"
    title = "Self-deletion"
    description = "The sample deleted its own file (directly or via a delayed 'ping/timeout & del' command)."
    order = 120
    severity = 7
    mitre = ["T1070.004"]
    signature_category = "defense_evasion"

    def check(self, ctx):
        report = ctx.report
        staged = C.staged_path(report, ctx)
        sample_name = (report.sample.name or "").lower()
        names = [n for n in {sample_name, C.basename(staged).lower()} if len(n) >= 5]
        harness = C.harness_command(report, ctx)
        best, evidence = 0, []

        texts = []
        for cmd in report.commands:
            texts += [cmd.command, cmd.decoded]
        texts += [p.command_line for p in C.tree_processes(report)]
        for blob in texts:
            if not blob or (harness and C.norm_cmd(blob) == harness):
                continue
            for line in C.text(blob)[:200000].splitlines():
                if not _DELETE_RE.search(line):
                    continue
                low = line.lower()
                selfref = bool(_SELFREF_RE.search(line)) or any(n in low for n in names) or (
                    staged and C.norm_path(staged) in low)
                delay = bool(_DELAY_RE.search(line))
                sev = 7 if (delay and selfref) else 6 if (delay or selfref) else 0
                if sev:
                    best = max(best, sev)
                    evidence.append(line.strip())

        tree = C.tree_pids(report)
        staged_norm = C.norm_path(staged)
        for ev in report.files:
            if "deleted" not in C.text(ev.action).lower():
                continue
            p = C.norm_path(ev.path)
            if not p:
                continue
            hit = (staged_norm and p == staged_norm) or (
                "\\adapt_staging\\" in p and sample_name and C.basename(p) == sample_name)
            if not hit:
                continue
            if ev.process and ctx.whitelist.process(ev.process):
                continue  # e.g. Defender quarantining the sample
            sev = 7 if (ev.attributed or (ev.pid and ev.pid in tree)) else 5
            best = max(best, sev)
            evidence.append(f"sample file deleted: {ev.path}" + (f" by {ev.process}" if ev.process else ""))

        for ev in report.registry:
            if C.text(ev.value_name).lower() == "pendingfilerenameoperations" and not ev.noise:
                low = C.text(ev.data).lower()
                if any(n in low for n in names):
                    best = max(best, 6)
                    evidence.append(f"{ev.full_path} = {ev.data}")
        return [self._make(evidence, best)] if best else []


# =========================================================================== dropped files
def dropped_files(report, ctx) -> list[dict]:
    """Non-noise executable/script files created by the run: ``[{path, norm, attributed, executed, deleted}]``.

    Files that were written and removed again (``created+deleted``) are included with ``deleted=True``
    (drop - run - delete is a classic dropper pattern); files that were only deleted are not.
    """
    staged = C.norm_path(C.staged_path(report, ctx))
    tree = C.tree_pids(report)
    out: dict[str, dict] = {}
    for ev in report.files:
        if ev.noise:
            continue
        action = C.text(ev.action).lower()
        if not any(a in action for a in ("created", "modified", "renamed")):
            continue
        path = ev.new_path if ("renamed" in action and ev.new_path) else ev.path
        norm = C.norm_path(path)
        if not norm or norm == staged:
            continue
        if not (ev.is_executable or norm.endswith(EXEC_EXTS)):
            continue
        if ctx.whitelist.file_noise(path):
            continue
        entry = out.setdefault(norm, {"path": path, "norm": norm, "attributed": False, "executed": False,
                                      "deleted": False})
        entry["attributed"] = entry["attributed"] or bool(ev.attributed or (ev.pid and ev.pid in tree))
        entry["deleted"] = entry["deleted"] or action.endswith("deleted")
    extra = report.dynamic.get("dropped_files") if isinstance(report.dynamic, dict) else None
    for item in extra if isinstance(extra, list) else []:
        if not isinstance(item, dict) or not item.get("path"):
            continue
        norm = C.norm_path(item["path"])
        if not norm or norm == staged:
            continue
        if not (item.get("is_executable") or norm.endswith(EXEC_EXTS)):
            continue
        entry = out.setdefault(norm, {"path": item["path"], "norm": norm, "attributed": False, "executed": False,
                                      "deleted": False})
        entry["attributed"] = entry["attributed"] or bool(item.get("attributed"))
        entry["executed"] = entry["executed"] or bool(item.get("executed"))
    return list(out.values())


_SENSITIVE_DIRS = ("\\appdata\\roaming\\", "\\programdata\\", "\\users\\public\\", "\\start menu\\programs\\startup\\",
                   "\\$recycle.bin\\")


def _location_severity(norm: str) -> int:
    rel = C.rel_to_root(norm)
    if any(d in norm for d in _SENSITIVE_DIRS) or rel.startswith(C.WINDIR_REL.lstrip("\\") + "\\"):
        return 7
    parts = rel.split("\\")
    if len(parts) == 3 and parts[0] == "users":  # directly in the profile root
        return 7
    return 6


_NONEXEC_RE = re.compile(r"(^|[\s\"'\\/&|(])(del|erase|rd|rmdir|rm|ri|remove-item|attrib|copy|xcopy|robocopy|move|"
                         r"move-item|copy-item|icacls|cacls|takeown|certutil|reg|schtasks|sc|bitsadmin|curl|wget|"
                         r"invoke-webrequest|iwr|expand|type|echo|findstr|fsutil|cipher|set-content|out-file)"
                         r"(\.exe)?(?=[\s\"']|$)", re.I)


class DroppedExecuted(_BuiltinSignature):
    name = "sig_dropped_executed"
    title = "Dropped file executed"
    description = "The sample wrote an executable or script to disk and then ran it."
    order = 130
    severity = 7
    mitre = ["T1105", "T1204"]
    signature_category = "execution"

    def check(self, ctx):
        report = ctx.report
        procs = C.tree_processes(report)
        images = {C.norm_path(p.image) for p in procs if p.image}
        rels = {C.rel_to_root(p.image) for p in procs if p.image}
        tails = {"\\".join(C.norm_path(p.image).split("\\")[-2:]) for p in procs if p.image}
        cmdlines = [C.norm_path(p.command_line) for p in procs if p.command_line]
        cmdlines += [C.norm_path(c.command) for c in report.commands if c.command and c.kind == "process"]
        best, evidence = 0, []
        for d in dropped_files(report, ctx):
            norm = d["norm"]
            parts = norm.split("\\")
            how = ""
            if d["executed"]:
                how = "executed"
            elif norm in images or C.rel_to_root(norm) in rels:
                how = "started as a process"
            elif len(parts) >= 2 and "\\".join(parts[-2:]) in tails and parts[-1] not in SYSTEM_NAMES \
                    and parts[-1] not in CRITICAL_NAMES:
                how = "started as a process"  # same folder + name, different path spelling (8.3 / device)
            elif any(norm in cl and not _NONEXEC_RE.search(cl.split(norm, 1)[0]) for cl in cmdlines):
                how = "run through a process command line"
            if not how:
                continue
            sev = _location_severity(norm)
            best = max(best, sev)
            evidence.append(f"{d['path']} ({how}" + (", deleted afterwards)" if d.get("deleted") else ")"))
        return [self._make(evidence, best)] if best else []


# =========================================================================== packed
PACKER_SECTIONS = {"upx0", "upx1", "upx2", "upx3", ".upx", ".aspack", ".adata", ".mpress1", ".mpress2", ".vmp0",
                   ".vmp1", ".vmp2", ".themida", ".winlice", ".enigma1", ".enigma2", ".nsp0", ".nsp1", ".nsp2",
                   ".petite", ".packed", ".rlpack", ".perplex", ".yp", ".y0da", "kkrunchy", ".maskpe", ".upack",
                   ".wwpack", ".spack", ".svkp", "pelocknt", "peshield", "mew", ".ccg", "pec2", "pec2to",
                   "pec2mo", ".boom", ".mackt", ".taz", ".neolit", ".pebundle", "pebundle", ".ndata"}


class Packed(_BuiltinSignature):
    name = "sig_packed"
    title = "Packed / obfuscated executable"
    description = ("The PE file shows packing indicators (packer signature or section names, high-entropy "
                   "executable sections, very few imports, unusual entry point).")
    order = 140
    severity = 5
    mitre = ["T1027.002"]
    signature_category = "defense_evasion"
    options = [
        PluginOption("entropy_threshold", "float", 7.2, "High section entropy", minimum=6.0, maximum=8.0),
        PluginOption("max_imports", "int", 10, "Few imports threshold", minimum=0, maximum=100),
    ]

    def check(self, ctx):
        pe = ctx.report.static.get("pe") if isinstance(ctx.report.static, dict) else None
        if not isinstance(pe, dict) or not pe:
            return []
        threshold = self._num("entropy_threshold", 7.2)
        max_imports = int(self._num("max_imports", 10))
        sections = [s for s in C.as_list(pe.get("sections")) if isinstance(s, dict)]
        packers = [C.text(p) for p in C.as_list(pe.get("packers")) if C.text(p).strip()]
        names = [C.text(s.get("name")).strip("\x00 ").lower() for s in sections]
        packer_secs = [n for n in names if n in PACKER_SECTIONS or n.startswith("pec2")]
        # .ndata alone is NSIS (an installer, not a packer)
        packer_secs = [n for n in packer_secs if n != ".ndata"]
        indicators = []
        largest = max(sections, key=lambda s: C.parse_int(s.get("raw_size")) or 0) if sections else None
        for s in sections:
            ent = C.parse_float(s.get("entropy"))
            raw = C.parse_int(s.get("raw_size")) or 0
            virt = C.parse_int(s.get("virtual_size")) or 0
            chars = C.parse_int(s.get("characteristics")) or 0
            name = C.text(s.get("name")).strip("\x00 ")
            flag_tokens = set(re.split(r"[^a-z]+", " ".join(C.text(f).lower() for f in C.as_list(s.get("flags")))))
            execu = bool(chars & 0x20000000) or bool(flag_tokens & {"execute", "exec", "x", "rx", "rwx"})
            if ent >= threshold and raw >= 1024 and (execu or s is largest):
                indicators.append(f"high-entropy section {name} ({ent:.2f})")
            if execu and raw == 0 and virt > 0:
                indicators.append(f"executable section {name} has no raw data (unpacked at run time)")
            if (chars & 0xA0000000) == 0xA0000000:
                indicators.append(f"writable + executable section {name}")
        fileinfo = ctx.report.static.get("fileinfo")
        fileinfo = fileinfo if isinstance(fileinfo, dict) else {}
        is_dotnet = bool(pe.get("is_dotnet")) or bool(fileinfo.get("is_dotnet"))
        import_count = C.parse_int(pe.get("import_count"))
        if import_count is None:
            import_count = len(C.pe_imports(ctx.report))
        is_dll = bool(pe.get("is_dll"))
        if not is_dotnet and import_count <= max_imports and not (is_dll and import_count == 0):
            indicators.append(f"only {import_count} imported function(s)")
        entry_section = C.text(pe.get("entry_section")).strip("\x00 ")
        code_secs = [C.text(s.get("name")).strip("\x00 ") for s in sections
                     if (C.parse_int(s.get("characteristics")) or 0) & 0x20000000]
        if entry_section and code_secs and entry_section not in code_secs[:1] and not is_dotnet:
            indicators.append(f"entry point in section {entry_section}")
        file_ent = C.parse_float(fileinfo.get("entropy"))
        if file_ent >= threshold and not is_dotnet and import_count <= max_imports:
            indicators.append(f"file entropy {file_ent:.2f}")
        indicators = list(dict.fromkeys(indicators))
        named = [f"packer: {p}" for p in packers] + [f"packer section: {n}" for n in dict.fromkeys(packer_secs)]
        if named:
            sev = 6 if len(indicators) >= 2 else 5
        elif len(indicators) >= 3:
            sev = 5
        elif len(indicators) == 2:
            sev = 4
        else:
            return []
        return [self._make(named + indicators, sev)]


# =========================================================================== masquerading
CRITICAL_NAMES = {"svchost.exe", "lsass.exe", "csrss.exe", "winlogon.exe", "services.exe", "smss.exe",
                  "wininit.exe", "explorer.exe"}
SYSTEM_NAMES = {"spoolsv.exe", "taskhostw.exe", "taskhost.exe", "dllhost.exe", "rundll32.exe", "conhost.exe",
                "dwm.exe", "sihost.exe", "ctfmon.exe", "runtimebroker.exe", "searchprotocolhost.exe",
                "searchindexer.exe", "wmiprvse.exe", "audiodg.exe", "fontdrvhost.exe", "lsaiso.exe", "msiexec.exe",
                "regsvr32.exe", "cmd.exe", "powershell.exe", "wscript.exe", "cscript.exe", "mshta.exe",
                "notepad.exe", "userinit.exe", "taskmgr.exe", "mmc.exe", "werfault.exe", "wuauclt.exe",
                "consent.exe", "smartscreen.exe", "backgroundtaskhost.exe", "certutil.exe", "bitsadmin.exe",
                "schtasks.exe", "regedit.exe", "winver.exe", "calc.exe", "logonui.exe", "lsm.exe", "wmic.exe",
                "sc.exe", "net.exe", "net1.exe", "reg.exe", "tasklist.exe", "taskkill.exe", "whoami.exe",
                "ipconfig.exe", "systeminfo.exe", "msdtc.exe", "spoolss.exe", "dashost.exe", "securityhealthservice.exe"}
TYPO_TARGETS = ("svchost", "lsass", "csrss", "winlogon", "wininit", "explorer", "spoolsv", "dllhost", "conhost",
                "services", "rundll32")
_ALLOWED_DIRS = ("system32", "syswow64", "sysnative", "system32\\wbem", "syswow64\\wbem",
                 "system32\\windowspowershell\\v1.0", "syswow64\\windowspowershell\\v1.0", "")
_DECOY_EXTS = ("pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "rtf", "txt", "jpg", "jpeg", "png", "gif", "bmp",
               "mp3", "mp4", "avi", "mov", "zip", "rar", "7z", "csv", "htm", "html", "odt", "wav", "eml", "msg",
               "invoice", "scan")
_RUN_EXTS = ("exe", "scr", "com", "pif", "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf", "hta", "lnk", "ps1",
             "msi", "cpl", "jar", "dll")
_DOUBLE_EXT_RE = re.compile(r"\.(" + "|".join(_DECOY_EXTS) + r")(\s*)\.(" + "|".join(_RUN_EXTS) + r")$", re.I)
_BIDI = {"\u202e": 7, "\u202d": 6, "\u202a": 6, "\u202b": 6, "\u2066": 6, "\u2067": 6, "\u2068": 6, "\u200f": 6}


def _osa(a: str, b: str) -> int:
    """Optimal string alignment distance."""
    d = [[0] * (len(b) + 1) for _ in range(len(a) + 1)]
    for i in range(len(a) + 1):
        d[i][0] = i
    for j in range(len(b) + 1):
        d[0][j] = j
    for i in range(1, len(a) + 1):
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[len(a)][len(b)]


class Masquerading(_BuiltinSignature):
    name = "sig_masquerading"
    title = "Masquerading"
    description = ("A file or process imitates a legitimate Windows binary or document (system binary name in "
                   "the wrong folder, look-alike name, double extension or right-to-left override).")
    order = 150
    severity = 6
    mitre = ["T1036"]
    signature_category = "defense_evasion"

    @staticmethod
    def _allowed_dir(rel_dir: str) -> bool:
        windir = C.WINDIR_REL.lstrip("\\")
        if not rel_dir.startswith(windir):
            return False
        sub = rel_dir[len(windir):].lstrip("\\")
        return sub in _ALLOWED_DIRS or sub.startswith(("winsxs\\", "servicing\\", "systemapps\\"))

    def _system_sha(self, name: str) -> str:
        try:
            from adapt.core.utils import hash_file

            path = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", name)
            if os.path.isfile(path):
                return hash_file(path, ("sha256",)).get("sha256", "").lower()
        except Exception:
            pass
        return ""

    def check(self, ctx):
        report = ctx.report
        best, evidence, mitre = 0, [], []
        candidates: list[tuple[str, str, bool]] = []  # (path or bare name, sha256, is_the_sample)
        sample_name = (report.sample.name or "").lower()
        candidates.append((report.sample.name or "", (report.sample.sha256 or "").lower(), True))
        staged = C.staged_path(report, ctx)
        for p in C.tree_processes(report):
            image = p.image or p.name
            if p.is_root and (C.basename(image).lower() == sample_name or (staged and C.same_path(image, staged))):
                continue  # the sample itself (running from the staging folder) - judged by its name above
            candidates.append((image, (p.sha256 or "").lower(), False))
        for d in dropped_files(report, ctx):
            candidates.append((d["path"], (d.get("sha256") or "").lower(), False))
        seen = set()
        for path, sha, is_sample in candidates:
            if not path or path.lower() in seen:
                continue
            seen.add(path.lower())
            name = C.basename(path)
            low = name.lower()
            for ch, sev in _BIDI.items():
                if ch in name:
                    best = max(best, sev)
                    mitre.append("T1036.002")
                    evidence.append(f"right-to-left/bidi override in file name: {name!r}")
                    break
            m = _DOUBLE_EXT_RE.search(low)
            if m:
                sev = 7 if len(m.group(2)) >= 3 else 6
                best = max(best, sev)
                mitre.append("T1036.007")
                evidence.append(f"double extension: {name}")
            rel = C.rel_to_root(path)
            rel_dir = rel.rsplit("\\", 1)[0] if "\\" in rel else None
            if low in CRITICAL_NAMES or low in SYSTEM_NAMES:
                if rel_dir is None:
                    # a bare name: only the submitted sample named like a *critical* system binary counts
                    if not (is_sample and low in CRITICAL_NAMES):
                        continue
                elif self._allowed_dir(rel_dir):
                    continue
                real = self._system_sha(low)
                if real and sha and real == sha:
                    if is_sample:
                        continue  # an unmodified copy of the real binary (e.g. analysing whoami.exe)
                    best = max(best, 4)
                    evidence.append(f"copy of system binary {low} running from {path}")
                    mitre.append("T1036.003")
                    continue
                sev = 7 if low in CRITICAL_NAMES else 6
                if is_sample and rel_dir is None:
                    sev = 5  # the submitted sample is named like a critical system binary
                best = max(best, sev)
                mitre.append("T1036.005")
                evidence.append(f"system binary name outside the system folder: {path}")
                continue
            stem = low.rsplit(".", 1)[0] if low.endswith(".exe") else ""
            if stem and len(stem) >= 5:
                for target in TYPO_TARGETS:
                    if stem != target and _osa(stem, target) == 1 and f"{stem}.exe" not in SYSTEM_NAMES:
                        best = max(best, 6)
                        mitre.append("T1036.005")
                        evidence.append(f"look-alike of {target}.exe: {path}")
                        break
        return [self._make(evidence, best, mitre=list(dict.fromkeys(mitre)))] if best else []


# =========================================================================== mass file modification
_NOTE_RE = re.compile(r"(decrypt|ransom|restore[_ -]?(my[_ -]?)?files|recover[_ -]?(your|my)?[_ -]?files|unlock|"
                      r"your[_ -]?files|files[_ -]?encrypted|how[_ -]?to[_ -]?(back|restore|decrypt|recover)|"
                      r"read[_ -]?me[_ -]?(now|!)|!!!|_readme|help_decrypt|restore_instructions)", re.I)
_STRONG_NOTE_RE = re.compile(r"(decrypt|ransom|files[_ -]?(are[_ -]?)?encrypted|restore[_ -]?(my[_ -]?|your[_ -]?)?files|"
                             r"recover[_ -]?(your|my)[_ -]?files|how[_ -]?to[_ -]?(restore|decrypt|recover)|"
                             r"restore_instructions|_readme)", re.I)
_NOTE_EXTS = (".txt", ".html", ".htm", ".hta", ".rtf", ".url", ".bmp", ".png", ".jpg")
_DOC_EXTS = (".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".pdf", ".txt", ".rtf", ".odt", ".ods", ".csv",
             ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".mp3", ".mp4", ".avi", ".zip", ".rar", ".7z", ".sql", ".mdb",
             ".accdb", ".psd", ".dwg", ".xml", ".json", ".db", ".sqlite", ".vsd", ".msg", ".eml", ".pst")


class MassFileModification(_BuiltinSignature):
    name = "sig_mass_file_modification"
    title = "Mass file modification (ransomware-like)"
    description = ("Many user files were renamed to a new extension or rewritten, possibly with a ransom note - "
                   "typical for ransomware encrypting data.")
    order = 160
    severity = 8
    mitre = ["T1486"]
    signature_category = "impact"
    options = [
        PluginOption("min_renames", "int", 10, "Renames with the same new extension", minimum=2, maximum=100000),
        PluginOption("min_modified", "int", 25, "Modified/deleted documents", minimum=2, maximum=100000),
    ]

    def check(self, ctx):
        report = ctx.report
        tree = C.tree_pids(report)
        min_renames = int(self._num("min_renames", 10))
        min_modified = int(self._num("min_modified", 25))
        ext_groups: dict[str, list] = defaultdict(list)
        modified: list = []
        notes: dict[str, set] = defaultdict(set)
        for ev in report.files:
            if ev.noise:
                continue
            action = C.text(ev.action).lower()
            attributed = bool(ev.attributed or (ev.pid and ev.pid in tree))
            path = C.norm_path(ev.path)
            if "renamed" in action and ev.new_path:
                new = C.norm_path(ev.new_path)
                if path and new.startswith(path + ".") and len(new) > len(path) + 1:
                    ext = new[len(path):]
                    if 2 <= len(ext) <= 40:
                        ext_groups[ext].append((ev, attributed))
            elif ("modified" in action or "deleted" in action) and path.endswith(_DOC_EXTS):
                modified.append((ev, attributed))
            if "created" in action or "renamed" in action:
                target = C.norm_path(ev.new_path or ev.path)
                base = C.basename(target)
                if base.endswith(_NOTE_EXTS) and _NOTE_RE.search(base):
                    notes[base].add(target.rsplit("\\", 1)[0])
        note_names = sorted(notes)
        has_note = bool(note_names) and (any(_NOTE_RE.search(n) for n in note_names))
        note_ev = [f"ransom note: {n} ({len(notes[n])} folder(s))" for n in note_names[:3]]
        best, evidence = 0, []
        for ext, events in sorted(ext_groups.items(), key=lambda kv: -len(kv[1])):
            if len(events) < min_renames:
                break
            attributed = sum(1 for _, a in events if a) >= len(events) / 2
            sev = (9 if has_note else 8) if attributed else (8 if has_note else 6)
            best = max(best, sev)
            evidence.append(f"{len(events)} files renamed to *{ext}")
            evidence += [f"{e.path} -> {e.new_path}" for e, _ in events[:3]]
        if len(modified) >= min_modified:
            attributed = sum(1 for _, a in modified if a) >= len(modified) / 2
            sev = (8 if has_note else 7) if attributed else 4
            best = max(best, sev)
            evidence.append(f"{len(modified)} document(s) modified/deleted")
        # a note on its own counts when it uses unambiguous ransom wording or is dropped into several folders
        spread = max((len(v) for v in notes.values()), default=0)
        strong = any(_STRONG_NOTE_RE.search(n) for n in note_names)
        if has_note and (best or strong or spread >= 3):
            best = max(best, 6)
        if not best:
            return []
        return [self._make(note_ev + evidence, best)]


# =========================================================================== beaconing
class Beaconing(_BuiltinSignature):
    name = "sig_beaconing"
    title = "C2 beaconing"
    description = "The sample contacted the same endpoint repeatedly at regular intervals (C2 beacon pattern)."
    order = 170
    severity = 6
    mitre = ["T1071"]
    signature_category = "command_and_control"
    options = [
        PluginOption("min_events", "int", 5, "Minimum connections", minimum=3, maximum=1000),
        PluginOption("max_cv", "float", 0.3, "Maximum interval variation (stddev/mean)", minimum=0.01, maximum=1.0),
        PluginOption("max_packets", "int", 500000, "Packets read from the capture", minimum=1000,
                     maximum=50000000),
        PluginOption("time_budget", "float", 15.0, "Seconds spent parsing the capture", minimum=1, maximum=600),
    ]

    def _endpoints(self, report) -> tuple[dict, dict]:
        """``(ip_port -> (label, attributed), domain -> attributed)`` for relevant traffic."""
        eps: dict = {}
        for conn in report.network.connections:
            if conn.whitelisted or conn.noise or not conn.dst_ip or not C.text(conn.dst_ip):
                continue
            label = f"{conn.domain or conn.dst_ip}:{conn.dst_port}"
            eps[(conn.dst_ip, C.parse_int(conn.dst_port) or 0)] = (label, bool(conn.attributed))
        doms = {d.query: bool(d.attributed) for d in report.network.dns if not (d.whitelisted or d.noise) and d.query}
        return eps, doms

    def _pcap_times(self, ctx, eps: dict, doms: dict) -> dict:
        report = ctx.report
        dyn_net = report.dynamic.get("network") if isinstance(report.dynamic, dict) else None
        path = C.text(report.network.pcap_path) or (C.text(dyn_net.get("pcap")) if isinstance(dyn_net, dict) else "")
        times: dict = defaultdict(list)
        if not path or not os.path.isfile(path) or (not eps and not doms):
            return times
        try:
            import dpkt
        except Exception:
            return times
        max_packets = int(self._num("max_packets", 500000))
        budget = self._num("time_budget", 15.0)
        start = time.monotonic()
        seen_syn: set = set()
        seen_dns: set = set()
        try:
            with open(path, "rb") as fh:
                try:
                    reader = dpkt.pcap.Reader(fh)
                except Exception:
                    fh.seek(0)
                    reader = dpkt.pcapng.Reader(fh)
                linktype = reader.datalink()
                for n, (ts, buf) in enumerate(reader):
                    if n >= max_packets:
                        break
                    if n % 5000 == 0 and (ctx.cancelled or time.monotonic() - start > budget):
                        break
                    try:
                        ip = self._ip_layer(dpkt, linktype, buf)
                        if ip is None:
                            continue
                        dst = self._addr(ip.dst)
                        l4 = ip.data
                        if isinstance(l4, dpkt.tcp.TCP):
                            if (l4.flags & dpkt.tcp.TH_SYN) and not (l4.flags & dpkt.tcp.TH_ACK):
                                key = (l4.sport, dst, l4.dport)
                                if (dst, l4.dport) in eps and key not in seen_syn:
                                    seen_syn.add(key)
                                    times[("ep", dst, l4.dport)].append(float(ts))
                        elif isinstance(l4, dpkt.udp.UDP):
                            if l4.dport == 53 and doms:
                                dns = dpkt.dns.DNS(l4.data)
                                if dns.qr == dpkt.dns.DNS_Q and dns.qd:
                                    q = dns.qd[0].name.lower().rstrip(".")
                                    if q in doms and (dns.id, q) not in seen_dns:
                                        seen_dns.add((dns.id, q))
                                        times[("dns", q)].append(float(ts))
                            elif (dst, l4.dport) in eps:
                                times[("ep", dst, l4.dport)].append(float(ts))
                    except Exception:
                        continue
        except Exception as exc:
            self.log.debug("pcap parse failed: %s", exc)
        return times

    @staticmethod
    def _addr(raw: bytes) -> str:
        import socket

        return socket.inet_ntop(socket.AF_INET6 if len(raw) == 16 else socket.AF_INET, raw)

    @staticmethod
    def _ip_layer(dpkt, linktype: int, buf: bytes):
        if linktype == 1:
            eth = dpkt.ethernet.Ethernet(buf)
            data = eth.data
        elif linktype in (0, 108):
            data = dpkt.loopback.Loopback(buf).data
        elif linktype in (101, 12, 14):
            data = dpkt.ip.IP(buf) if buf and (buf[0] >> 4) == 4 else dpkt.ip6.IP6(buf)
        elif linktype == 113:
            data = dpkt.sll.SLL(buf).data
        else:
            return None
        return data if isinstance(data, (dpkt.ip.IP, dpkt.ip6.IP6)) else None

    def _periodic(self, stamps: list[float]) -> Optional[tuple[int, float, float]]:
        stamps = sorted(stamps)
        events = []
        for t in stamps:
            if not events or t - events[-1] >= 0.5:
                events.append(t)
        if len(events) < int(self._num("min_events", 5)):
            return None
        gaps = [b - a for a, b in zip(events, events[1:])]
        mean = sum(gaps) / len(gaps)
        if mean < 1.0:
            return None
        var = sum((g - mean) ** 2 for g in gaps) / len(gaps)
        cv = (var ** 0.5) / mean
        if cv > self._num("max_cv", 0.3):
            return None
        return len(events), mean, cv

    def check(self, ctx):
        report = ctx.report
        eps, doms = self._endpoints(report)
        times = self._pcap_times(ctx, eps, doms)
        # API trace timestamps of connect-like calls (always attributed to the sample)
        _counts, _display, calls = C.api_info(report)
        connect_apis = {"connect", "wsaconnect", "internetconnect", "winhttpconnect", "httpsendrequest",
                        "winhttpsendrequest", "internetopenurl", "urldownloadtofile", "getaddrinfo", "gethostbyname",
                        "dnsquery_", "dnsquery", "dnsqueryex"}
        for call in calls:
            canon = C.canonical_api(call.get("api") or call.get("name") or "")
            if canon in connect_apis:
                t = C.parse_float(call.get("t"), None)
                if t is not None:
                    times[("api", canon)].append(t)
        best, evidence = 0, []
        for key, stamps in times.items():
            res = self._periodic(stamps)
            if not res:
                continue
            count, mean, cv = res
            if key[0] == "ep":
                label, attributed = eps.get((key[1], key[2]), (f"{key[1]}:{key[2]}", False))
            elif key[0] == "dns":
                label, attributed = f"DNS {key[1]}", doms.get(key[1], False)
            else:
                label, attributed = f"API {key[1]}", True
            sev = (7 if count >= 10 else 6) if attributed else 4
            best = max(best, sev)
            evidence.append(f"{label}: {count} connections every {mean:.1f}s (variation {cv:.2f})")
        return [self._make(evidence, best)] if best else []


# =========================================================================== DGA
_LOCAL_SUFFIXES = (".local", ".lan", ".home", ".internal", ".corp", ".localdomain", ".arpa", ".intranet",
                   ".home.arpa", ".invalid", ".test", ".example", ".localhost")


class Dga(_BuiltinSignature):
    name = "sig_dga"
    title = "Domain generation algorithm (DGA)"
    description = "The sample looked up many non-existent or random-looking domains, typical for a DGA."
    order = 180
    severity = 6
    mitre = ["T1568.002"]
    signature_category = "command_and_control"
    options = [
        PluginOption("min_nxdomain", "int", 5, "Distinct NXDOMAIN domains", minimum=2, maximum=10000),
        PluginOption("entropy", "float", 3.4, "Random-label entropy", minimum=2.0, maximum=5.0),
        PluginOption("min_label_length", "int", 10, "Random-label minimum length", minimum=5, maximum=63),
    ]

    @staticmethod
    def _nx(rcode: str) -> bool:
        r = C.text(rcode).strip().lower()
        return r in ("nxdomain", "3", "name error", "name_error", "nx")

    def check(self, ctx):
        min_nx = int(self._num("min_nxdomain", 5))
        ent_t = self._num("entropy", 3.4)
        min_len = int(self._num("min_label_length", 10))
        nx, random_nx, random_ok = set(), set(), set()
        for rec in ctx.report.network.dns:
            q = C.text(rec.query).lower().rstrip(".")
            if rec.whitelisted or rec.noise or "." not in q or is_ip(q):
                continue
            if q.split(".", 1)[0] in ("wpad", "isatap") or q.endswith(_LOCAL_SUFFIXES):
                continue
            reg = registered_domain(q)
            label = reg.split(".", 1)[0]
            randomish = len(label) >= min_len and C.str_entropy(label) >= ent_t
            if self._nx(rec.rcode):
                nx.add(reg)
                if randomish:
                    random_nx.add(q)
            elif randomish:
                random_ok.add(q)
        best = 0
        if len(nx) >= 10 or len(random_nx) >= 3:
            best = 7
        elif len(nx) >= min_nx:
            best = 6
        elif len(random_ok) >= 5:
            best = 5
        if not best:
            return []
        evidence = [f"{len(nx)} distinct non-existent domain(s)"] if nx else []
        evidence += sorted(random_nx)[:5] + sorted(nx - {registered_domain(x) for x in random_nx})[:4]
        evidence += sorted(random_ok)[:3] if best == 5 else []
        return [self._make(evidence, best)]


# =========================================================================== anti analysis
ANTI_TOKENS = {
    "vm": ["vboxservice", "vboxtray", "vboxguest", "vboxmouse", "vboxsf", "vboxvideo", "vbox harddisk", "vbox__",
           "virtualbox", "vmtoolsd", "vmwaretray", "vmwareuser", "vmhgfs", "vmmouse", "vmware svga",
           "vmware virtual", "qemu-ga", "qemu harddisk", "xenservice", "prl_tools", "prl_cc",
           "oracle\\virtualbox guest additions"],
    "sandbox": ["sbiedll", "cuckoomon", "cuckoo", "api_log.dll", "dir_watch.dll", "snxhk.dll", "cmdvrt32.dll",
                "sxin.dll", "joebox", "joesandbox", "sandboxie", "wine_get_unix_file_name", "avghookx.dll"],
    "tools": ["wireshark", "procmon", "procexp", "processhacker", "x64dbg", "x32dbg", "ollydbg", "ida64", "idaq",
              "immunitydebugger", "windbg", "fiddler", "tcpview", "autoruns", "pestudio", "lordpe", "importrec",
              "httpdebugger"],
}
ANTI_APIS = {"checkremotedebuggerpresent": "CheckRemoteDebuggerPresent",
             "ntsetinformationthread": "NtSetInformationThread", "getsystemfirmwaretable": "GetSystemFirmwareTable",
             "ntqueryinformationprocess": "NtQueryInformationProcess"}


class AntiAnalysis(_BuiltinSignature):
    name = "sig_anti_analysis"
    title = "Anti-analysis / sandbox evasion"
    description = ("The sample references virtual-machine, sandbox or analysis-tool artefacts and/or calls "
                   "anti-debugging APIs.")
    order = 190
    severity = 5
    mitre = ["T1497"]
    signature_category = "defense_evasion"

    def check(self, ctx):
        report = ctx.report
        parts = [s.lower() for s in C.collect_strings(report, ctx.shared, 100000)]
        parts += [C.text(c.command).lower() + "\n" + C.text(c.decoded).lower() for c in report.commands]
        blob = "\n".join(parts)
        found: dict[str, list[str]] = {}
        for cat, tokens in ANTI_TOKENS.items():
            hits = [t for t in tokens if t in blob]
            if cat == "sandbox" and "cuckoomon" in hits and "cuckoo" in hits:
                hits.remove("cuckoo")
            if cat == "vm" and "virtualbox" in hits and any(h.startswith("oracle") for h in hits):
                hits.remove("virtualbox")
            if hits:
                found[cat] = hits
        artefacts = sum(len(v) for v in found.values())
        sev = 0
        if len(found) >= 3 or artefacts >= 6:
            sev = 6
        elif artefacts >= 3 and len(found) >= 2:
            sev = 5
        elif artefacts >= 2:
            sev = 3
        counts, display, _calls = C.api_info(report)
        apis = [ANTI_APIS[c] for c in ANTI_APIS if c in counts]
        if apis and "isdebuggerpresent" in counts:
            apis.append("IsDebuggerPresent")
        mitre = []
        if apis:
            mitre.append("T1622")
            sev = min(7, sev + 1) if artefacts >= 2 else max(sev, 4)
        if not sev:
            return []
        evidence = [f"{cat} artefact: {t}" for cat, hits in found.items() for t in hits]
        evidence += [f"anti-debug API: {a}" for a in apis]
        return [self._make(evidence, sev, mitre=mitre)]


# =========================================================================== parent / child
OFFICE_PARENTS = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "msaccess.exe", "mspub.exe",
                  "onenote.exe", "visio.exe", "eqnedt32.exe", "acrord32.exe", "acrobat.exe", "foxitreader.exe",
                  "foxitpdfreader.exe", "sumatrapdf.exe", "wordpad.exe", "hwp.exe"}
BROWSER_PARENTS = {"chrome.exe", "msedge.exe", "firefox.exe", "iexplore.exe", "opera.exe", "brave.exe"}
SUSPICIOUS_CHILDREN = {"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe",
                       "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe", "schtasks.exe", "wmic.exe",
                       "msiexec.exe", "hh.exe", "installutil.exe", "msbuild.exe", "regasm.exe", "regsvcs.exe",
                       "forfiles.exe", "bash.exe", "wsl.exe", "curl.exe", "sc.exe", "reg.exe", "net.exe",
                       "net1.exe", "cmstp.exe", "odbcconf.exe", "scriptrunner.exe", "pcalua.exe"}


class SuspiciousParentChild(_BuiltinSignature):
    name = "sig_suspicious_parent_child"
    title = "Suspicious parent/child process"
    description = ("A document reader, Office application or browser started a shell, script host or LOLBin - "
                   "typical for malicious documents and exploits.")
    order = 200
    severity = 8
    mitre = ["T1204.002"]
    signature_category = "execution"

    def check(self, ctx):
        report = ctx.report
        by_pid = {p.pid: p for p in report.processes if p.pid}
        best, evidence, mitre = 0, [], []
        for p in C.tree_processes(report):
            child = (C.text(p.name) or C.basename(p.image)).lower()
            if child not in SUSPICIOUS_CHILDREN or p.is_root:
                continue
            parent_img = p.parent_image or (by_pid[p.ppid].image or by_pid[p.ppid].name
                                            if p.ppid in by_pid and by_pid[p.ppid] is not p else "")
            parent = C.basename(parent_img).lower()
            if parent in OFFICE_PARENTS:
                sev = 8
                if parent == "eqnedt32.exe":
                    mitre.append("T1203")
            elif parent in BROWSER_PARENTS:
                sev = 7
                mitre.append("T1189")
            else:
                continue
            best = max(best, sev)
            evidence.append(f"{parent_img} -> {p.command_line or p.image}")
        return [self._make(evidence, best, mitre=mitre)] if best else []


# =========================================================================== autostart of dropped files
_AUTOSTART_RE = re.compile(r"\\currentversion\\(run|runonce|runonceex|runservices|runservicesonce|policies\\explorer"
                           r"\\run)(\\|$)|\\winlogon$|\\services\\[^\\]+$|\\image file execution options\\[^\\]+$",
                           re.I)
_AUTOSTART_VALUES = {"shell", "userinit", "imagepath", "debugger", "servicedll"}


class AutostartDropped(_BuiltinSignature):
    name = "sig_autostart_dropped"
    title = "Dropped file registered for autostart"
    description = ("An autostart location (Run key, Winlogon, service, IFEO debugger or scheduled task) points "
                   "to a file the sample dropped or to the sample itself.")
    order = 210
    severity = 8
    mitre = ["T1547.001"]
    signature_category = "persistence"

    def check(self, ctx):
        report = ctx.report
        targets = {d["norm"]: d["path"] for d in dropped_files(report, ctx)}
        staged = C.norm_path(C.staged_path(report, ctx))
        names = {C.basename(n): n for n in targets}
        if staged:
            targets[staged] = C.staged_path(report, ctx)
        if report.sample.name and len(report.sample.name) >= 5:
            names.setdefault(report.sample.name.lower(), report.sample.name)
        if not targets and not names:
            return []

        def refers(data: str) -> str:
            low = C.norm_path(data) if len(data) < 1024 else data.lower()
            low_raw = C.text(data).lower()
            for norm, disp in targets.items():
                if norm and (norm in low or norm in low_raw):
                    return disp
            for base in names:
                if re.search(r"(^|[\\/\s\"'])" + re.escape(base) + r"($|[\s\"',])", low_raw):
                    return base
            return ""

        best, evidence, mitre = 0, [], []
        for ev in report.registry:
            if ev.noise or C.text(ev.action).lower() not in ("value_set", "value_modified"):
                continue
            key = C.text(ev.key)
            vname = C.text(ev.value_name).lower()
            if not _AUTOSTART_RE.search(key):
                continue
            if ("\\winlogon" in key.lower() or "\\services\\" in key.lower() or "image file execution" in key.lower()) \
                    and vname not in _AUTOSTART_VALUES:
                continue
            hit = refers(C.text(ev.data))
            if hit:
                best = 8
                evidence.append(f"{ev.full_path} = {ev.data}")
                if "\\services\\" in key.lower():
                    mitre.append("T1543.003")
                elif "image file execution" in key.lower():
                    mitre.append("T1546.012")
                elif "\\winlogon" in key.lower():
                    mitre.append("T1547.004")
        for cmd in report.commands:
            for blob in (cmd.command, cmd.decoded):
                low = C.text(blob).lower()
                if "schtasks" in low and "/create" in low and "/tr" in low:
                    hit = refers(low.split("/tr", 1)[1][:600])
                    if hit:
                        best = 8
                        mitre.append("T1053.005")
                        evidence.append(C.text(blob))
        return [self._make(evidence, best, mitre=list(dict.fromkeys(mitre)))] if best else []


# =========================================================================== DLL side-loading (multi-file samples)
#: Windows DLLs that programs load from their own folder before System32 - the names planted next to a
#: (often legitimate, signed) executable in side-loading attacks
SIDELOAD_DLLS = frozenset({
    "version.dll", "winmm.dll", "dbghelp.dll", "dbgcore.dll", "uxtheme.dll", "cryptbase.dll", "cryptsp.dll",
    "wtsapi32.dll", "dwmapi.dll", "userenv.dll", "profapi.dll", "iphlpapi.dll", "winhttp.dll", "wininet.dll",
    "msimg32.dll", "secur32.dll", "sspicli.dll", "wer.dll", "propsys.dll", "edputil.dll", "oleacc.dll",
    "dxgi.dll", "d3d9.dll", "d3d11.dll", "mscoree.dll", "netapi32.dll", "netutils.dll", "srvcli.dll",
    "wkscli.dll", "mpr.dll", "credui.dll", "cscapi.dll", "linkinfo.dll", "ntmarta.dll", "dnsapi.dll",
    "fwpuclnt.dll", "rasapi32.dll", "rasman.dll", "rtutils.dll", "winsta.dll", "xmllite.dll", "dui70.dll",
    "duser.dll", "wintrust.dll", "mswsock.dll", "wsock32.dll", "apphelp.dll", "bcrypt.dll", "ncrypt.dll",
    "amsi.dll", "dwrite.dll", "windowscodecs.dll", "winspool.drv", "cryptnet.dll", "wow64log.dll",
})
#: "KnownDLLs" - always loaded from System32, so a copy next to the program is never used
KNOWN_DLLS = frozenset({
    "advapi32.dll", "clbcatq.dll", "combase.dll", "comdlg32.dll", "coml2.dll", "difxapi.dll", "gdi32.dll",
    "gdiplus.dll", "imagehlp.dll", "imm32.dll", "kernel32.dll", "kernelbase.dll", "msctf.dll", "msvcrt.dll",
    "normaliz.dll", "nsi.dll", "ntdll.dll", "ole32.dll", "oleaut32.dll", "psapi.dll", "rpcrt4.dll", "sechost.dll",
    "setupapi.dll", "shcore.dll", "shell32.dll", "shlwapi.dll", "user32.dll", "wldap32.dll", "wow64.dll",
    "wow64cpu.dll", "wow64win.dll", "ws2_32.dll",
})
#: runtime libraries that applications legitimately ship next to their executable
_SIDELOAD_EXCLUDE_RE = re.compile(r"^(vcruntime|msvcp|msvcr|ucrtbase|api-ms-win-|ext-ms-win-|concrt|vccorlib|vcomp|"
                                  r"mfc\d|d3dcompiler_|vulkan-1\.|opengl32\.|dxcompiler\.|dxil\.)", re.I)
_SIDELOAD_EXTS = (".dll", ".drv", ".ocx")


def _in_system32(name: str) -> bool:
    """True when ``%SystemRoot%\\System32`` of this computer has a file called ``name``."""
    root = os.environ.get("SystemRoot") or os.environ.get("windir") or ""
    if not root or not re.fullmatch(r"[\w.\-]+", name):
        return False
    try:
        return os.path.isfile(os.path.join(root, "System32", name))
    except (OSError, ValueError):
        return False


class DllSideLoading(_BuiltinSignature):
    name = "sig_dll_sideloading"
    title = "Possible DLL side-loading"
    description = ("A multi-file sample places a DLL next to an executable, where Windows looks for it before the "
                   "system folders: a DLL named like a Windows library, or an unsigned DLL imported by a signed "
                   "program. Starting the program then runs the planted DLL inside it.")
    order = 215
    severity = 6
    mitre = ["T1574.002"]
    signature_category = "defense_evasion"
    options = [
        PluginOption("check_system32", "bool", True, "Compare with System32",
                     "Also flag DLLs whose name exists in this computer's System32 folder (not only the "
                     "built-in list of commonly side-loaded DLLs)"),
    ]

    def check(self, ctx):
        report = ctx.report
        bundle = getattr(report, "bundle", None)
        if bundle is None or len(bundle.files) < 2:
            return []
        folders: dict[str, list] = defaultdict(list)     # folder of the bundle -> executables in it
        for f in bundle.files:
            if f.category == "pe_exe":
                folders[f.path.rpartition("/")[0].lower()].append(f)
        if not folders:
            return []
        static = report.static if isinstance(report.static, dict) else {}
        info = static.get("bundle") if isinstance(static.get("bundle"), dict) else {}
        members = info.get("members") if isinstance(info.get("members"), dict) else {}
        briefs = {str(rel).lower(): m.get("pe") for rel, m in members.items()
                  if isinstance(m, dict) and isinstance(m.get("pe"), dict)}
        if bundle.entry:
            briefs[bundle.entry.lower()] = pe_brief(static)
        check_sys = as_bool(self.opt("check_system32", True), True)
        best, groups = 0, []                            # groups: (severity, evidence lines) per candidate DLL
        for f in bundle.files:
            folder, _, base = f.path.lower().rpartition("/")
            exes = folders.get(folder)
            if not exes or f.category not in ("pe_dll", "pe_exe") or not base.endswith(_SIDELOAD_EXTS):
                continue
            if base in KNOWN_DLLS or _SIDELOAD_EXCLUDE_RE.match(base):
                continue
            brief = briefs.get(f.path.lower()) or {}
            importers = [e.path for e in exes if base in (briefs.get(e.path.lower()) or {}).get("imports", ())]
            signed = [p for p in importers if (briefs.get(p.lower()) or {}).get("signed")]
            if base in SIDELOAD_DLLS:
                sev, why = 6, "named like a Windows DLL that programs load from their own folder first"
            elif check_sys and _in_system32(base):
                sev, why = 5, "named like a Windows system DLL"
            elif signed and brief and not brief.get("signed"):
                sev, why = 4, f"unsigned DLL imported by the signed program {signed[0]}"
            else:
                continue
            lines = [f"{f.path}: {why}"]
            if importers and sev >= 5:
                sev += 1
                host = signed[0] if signed else importers[0]
                lines.append(f"{host} imports {base}" + (" (signed program)" if signed else ""))
            if brief.get("forwarded_exports"):
                sev += 1
                targets = ", ".join(brief.get("forward_targets") or []) or "another DLL"
                lines.append(f"{f.path} forwards {brief['forwarded_exports']} export(s) to {targets} (proxy DLL)")
            if f.hidden:
                sev += 1
                lines.append(f"{f.path} is a hidden file")
            sev = min(8, sev)
            best = max(best, sev)
            groups.append((sev, lines))
        # strongest candidate first (stable: file order otherwise) - the evidence is capped at a few lines
        groups.sort(key=lambda g: -g[0])
        evidence = [line for _sev, lines in groups for line in lines]
        return [self._make(evidence, best)] if best else []
