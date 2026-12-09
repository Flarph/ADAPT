"""Launching samples for dynamic analysis.

``build_launch_plan`` decides *how* a sample is executed from its file type. ``METHODS`` lists every launch
method and ``AUTO_METHODS`` the default per file type; ``Planner.auto`` handles the special cases:

* executables run directly (screensavers with ``/S``, console programs in a console of their own);
* DLLs are loaded the way their exports suggest: a typical entry export through rundll32, COM servers through
  regsvr32 (``DllRegisterServer`` / ``DllInstall``), Control Panel items through shell32 and .NET assemblies
  through reflection in PowerShell. 32-bit DLLs are loaded by the 32-bit programs in SysWOW64;
* scripts run in their interpreter, scriptlets through regsvr32 + scrobj.dll, installers and patches in
  msiexec, registry files are imported and INF files installed;
* documents, shortcuts and web pages open in their registered handler - if the analysis environment has one
  (Windows Sandbox has no Office);
* disk images are mounted by the pipeline, which then launches the entry inside (:mod:`adapt.core.diskimage`).

A plan whose ``unavailable`` is set explains why the sample cannot run in this environment (no interpreter,
no document handler, kernel driver, ...). ``staged_name`` gives the file name a sample must be staged under
for its launch method (hash-named samples have no extension, and Windows decides by extension).

New methods: add a ``m_<name>`` method to :class:`Planner` (or call :func:`register_method`) and list the
name in ``METHODS``; ``AUTO_METHODS`` maps a file category to the method "auto" uses.

``launch`` starts the process and returns the root PID that the process tracker follows. With ``on_created``
the process is created suspended, the callback runs (the pipeline uses it to put the sample into the
tracker's job object) and only then does the sample's first instruction execute.
"""

from __future__ import annotations

import ctypes
import logging
import os
import platform
import re
import shutil
import struct
import subprocess
import sys
import zipfile
from ctypes import wintypes
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional, Sequence

import psutil

from adapt.core import _jobobject
from adapt.core.filetypes import (CATEGORIES, DISK_IMAGE_EXTENSIONS, EXECUTABLE_CATEGORIES, _pe_details, decode_text,
                                  disk_image_kind)
from adapt.core.utils import CREATE_NEW_CONSOLE

log = logging.getLogger("adapt.executor")

CREATE_SUSPENDED = 0x00000004

WINDIR = os.environ.get("SystemRoot") or os.environ.get("windir") or r"C:\Windows"
SYSTEM32 = os.path.join(WINDIR, "System32")
SYSWOW64 = os.path.join(WINDIR, "SysWOW64")
SYSNATIVE = os.path.join(WINDIR, "Sysnative")
_PYTHON_64BIT = sys.maxsize > 2 ** 32

PE_CATEGORIES = ("pe_exe", "pe_dll", "pe_driver")
#: disk images: mounted by the pipeline, then the entry inside is launched
CONTAINER_CATEGORIES = {"iso"}
#: opened with their registered handler, which the analysis environment may not have
DOCUMENT_CATEGORIES = {"office_ole", "office_ooxml", "rtf", "pdf", "onenote"}

#: launch method -> description (CLI ``--method`` / GUI execution method)
METHODS: dict[str, str] = {
    "auto": "Choose from the file type",
    "direct": "Run the executable",
    "shell": "Open with the registered handler (ShellExecute)",
    "rundll32": "Call a DLL export with rundll32",
    "regsvr32": "Register a COM DLL (regsvr32 /s, calls DllRegisterServer)",
    "regsvr32-install": "Call DllInstall (regsvr32 /s /n /i)",
    "control": "Open a Control Panel item (shell32 Control_RunDLL)",
    "dotnet": ".NET assembly: load it and invoke its entry method (PowerShell reflection)",
    "powershell": "PowerShell script (-File)",
    "import-module": "Import a PowerShell module",
    "wscript": "Windows Script Host (wscript)",
    "cscript": "Windows Script Host in a console (cscript)",
    "cmd": "Batch file (cmd /c)",
    "mshta": "HTML application (mshta)",
    "sct": "Scriptlet (regsvr32 /s /n /u /i:<file> scrobj.dll)",
    "msiexec": "Install a Windows Installer package (msiexec /i /qn)",
    "msiexec-patch": "Apply a Windows Installer patch (msiexec /p /qn)",
    "reg": "Import a registry file (reg import)",
    "inf": "Install an INF section (setupapi InstallHinfSection / advpack LaunchINFSection)",
    "cmstp": "Install an INF file with cmstp /ni /s",
    "hh": "Open a compiled help file (hh.exe)",
    "python": "Python interpreter",
    "java": "Java (java -jar)",
    "mount": "Mount a disk image and launch the entry inside it",
}

#: file category -> method used by "auto" (DLLs, screensavers, PowerShell modules, MSI patches and documents
#: without a handler are decided in Planner.auto)
AUTO_METHODS: dict[str, str] = {
    "pe_exe": "direct", "script_ps1": "powershell", "script_vbs": "wscript", "script_js": "wscript",
    "script_wsf": "wscript", "script_bat": "cmd", "script_hta": "mshta", "script_sct": "sct",
    "script_py": "python", "msi": "msiexec", "jar": "java", "reg": "reg", "inf": "inf", "chm": "hh",
    "iso": "mount", "lnk": "shell", "url": "shell", "html": "shell",
}

#: categories that never run on Windows (the reason is shown in the report)
UNSUPPORTED_REASONS: dict[str, str] = {
    "pe_driver": "kernel drivers have to be installed as a service, which ADAPT does not do automatically - "
                 "analyse the program that installs the driver",
    "elf": "ELF executables (Linux) cannot run on Windows",
    "macho": "Mach-O executables (macOS) cannot run on Windows",
}
ARCHIVE_REASON = ("archives are not executed: ZIP files are unpacked and analysed as one multi-file sample "
                  "(setting bundle.expand_archives); extract other archives and analyse the folder as one sample")

#: export names that usually start a DLL's payload (exact, case-insensitive; first match wins)
PREFERRED_EXPORTS = ("DllEntry", "Start", "Run", "Main", "Execute", "Exec", "Init", "Initialize", "Install",
                     "Launch", "Load", "Go", "Entry", "EntryPoint", "RunDll", "xlAutoOpen")
_PREFERRED_LOWER = {e.lower() for e in PREFERRED_EXPORTS}
_PREFERRED_WORDS = ("start", "run", "main", "exec", "init", "install", "launch", "load", "entry")
#: COM / loader plumbing that is not a payload entry point
_PLUMBING_EXPORTS = {"dllgetclassobject", "dllcanunloadnow", "dllunregisterserver", "dllregisterserver",
                     "dllinstall", "dllmain", "cplapplet", "dllgetactivationfactory"}
#: methods that load a DLL (the file needs an extension, or LoadLibrary appends ".dll")
DLL_METHODS = ("rundll32", "regsvr32", "regsvr32-install", "control")

POWERSHELL_SUBPATH = os.path.join("WindowsPowerShell", "v1.0", "powershell.exe")


def _os_is_64bit() -> bool:
    return platform.machine().lower().endswith("64") or bool(os.environ.get("PROCESSOR_ARCHITEW6432"))


def _bin(exe: str, is_64bit: Optional[bool] = None) -> str:
    """Full path of a Windows program; ``exe`` may be a sub-path (``WindowsPowerShell\\v1.0\\powershell.exe``).

    ``is_64bit=False`` picks the 32-bit copy from SysWOW64 on 64-bit Windows: a 32-bit DLL can only be loaded
    by a 32-bit process. A 32-bit ADAPT reaches the native copy through Sysnative.
    """
    folders = []
    if _os_is_64bit():
        if is_64bit is False:
            folders.append(SYSWOW64)
        elif not _PYTHON_64BIT:
            folders.append(SYSNATIVE)
    folders.append(SYSTEM32)
    for folder in folders:
        path = os.path.join(folder, exe)
        if os.path.exists(path):
            return path
    return os.path.basename(exe)


def _sys(exe: str) -> str:
    """Native copy of a System32 program (kept for plugins written against older versions)."""
    return _bin(exe)


POWERSHELL = _bin(POWERSHELL_SUBPATH)


@dataclass
class LaunchPlan:
    method: str
    argv: list[str] = field(default_factory=list)
    use_shell_execute: bool = False   # documents / shortcuts -> ShellExecuteEx
    shell_target: str = ""
    shell_params: str = ""
    cwd: str = ""
    new_console: bool = False
    reason: str = ""                  # why this method was chosen (shown in the report)
    warnings: list[str] = field(default_factory=list)   # caveats of this launch (shown in the report)
    unavailable: str = ""             # set when the sample cannot be executed this way here (and why)
    raw_command: str = ""             # exact command line when argv cannot express it (rundll32 parses its own)

    @property
    def command_line(self) -> str:
        if self.use_shell_execute:
            return f'ShellExecute("{self.shell_target}"{", " + self.shell_params if self.shell_params else ""})'
        return self.raw_command or subprocess.list2cmdline(self.argv)

    @property
    def argv_exact(self) -> bool:
        """True when ``argv`` reproduces the command line (launchers that take an argument list may use it)."""
        return not self.raw_command or subprocess.list2cmdline(self.argv) == self.raw_command


def _q(text: str) -> str:
    """Quote a path for a command line like list2cmdline does (Windows paths contain no double quotes)."""
    return f'"{text}"' if (not text or " " in text or "\t" in text) else text


def _split_windows(text: str, escapes: bool) -> tuple[list[str], bool]:
    """Split like the Microsoft C runtime / CommandLineToArgvW: ``(arguments, quotes balanced)``.

    Blanks outside quotes separate arguments; a double quote anywhere in a word starts or ends a quoted part
    (``INSTALLDIR="C:\\Program Files\\App"`` is one argument) and ``""`` inside quotes is a literal quote. With
    ``escapes`` backslashes before a quote halve and an odd one escapes the quote; without, they are plain text.
    Single quotes are plain text, as on Windows.
    """
    args: list[str] = []
    i, n = 0, len(text)
    quoted = False
    while True:
        while i < n and text[i] in " \t\r\n":
            i += 1
        if i >= n:
            return args, True
        arg: list[str] = []
        quoted = False
        while i < n and (quoted or text[i] not in " \t\r\n"):
            ch = text[i]
            if ch == "\\" and escapes:
                j = i
                while j < n and text[j] == "\\":
                    j += 1
                count = j - i
                if j < n and text[j] == '"':
                    arg.append("\\" * (count // 2))
                    if count % 2:                    # escaped quote: literal
                        arg.append('"')
                        j += 1
                else:
                    arg.append("\\" * count)
                i = j
            elif ch == '"':
                if quoted and i + 1 < n and text[i + 1] == '"':
                    arg.append('"')                  # "" inside quotes
                    i += 2
                else:
                    quoted = not quoted
                    i += 1
            else:
                arg.append(ch)
                i += 1
        if quoted:
            return args, False
        args.append("".join(arg))


def _split_args(arguments: str) -> list[str]:
    """Split user arguments the way a Windows program splits its command line (see ``_split_windows``).

    When the quotes only balance with backslashes taken literally (``"C:\\Out\\"``, a folder typed with its trailing
    backslash) they are; when they never balance, the text is split at blanks and the quotes are kept.
    """
    if not arguments or not arguments.strip():
        return []
    for escapes in (True, False):
        args, balanced = _split_windows(arguments, escapes)
        if balanced:
            return args
    return arguments.split()


def _raw_args(arguments: str) -> str:
    text = (arguments or "").strip()
    return f" {text}" if text else ""


def _ps_str(text: str) -> str:
    """PowerShell single-quoted string literal (also doubles the typographic quotes PowerShell accepts)."""
    for quote in ("'", "\u2018", "\u2019", "\u201a", "\u201b"):
        text = text.replace(quote, quote + quote)
    return f"'{text}'"


# --------------------------------------------------------------------------------------------- file details
def read_pe_exports(path: str, limit: int = 5000) -> list[str]:
    """Exported names of a PE file (``#<ordinal>`` for exports without a name); [] when unreadable."""
    try:
        import pefile

        pe = pefile.PE(str(path), fast_load=True)
        try:
            pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]])
            out: list[str] = []
            directory = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
            for sym in getattr(directory, "symbols", None) or []:
                name = sym.name.decode("ascii", "replace") if sym.name else ""
                out.append(name or f"#{sym.ordinal}")
                if len(out) >= limit:
                    break
            return out
        finally:
            pe.close()
    except Exception as exc:
        log.debug("Could not read the exports of %s: %s", path, exc)
        return []


def _clr_flags(path: str) -> Optional[int]:
    """Flags of the .NET (COR20) header, None when there is none or it cannot be read."""
    try:
        import pefile

        pe = pefile.PE(str(path), fast_load=True)
        try:
            entry = pe.OPTIONAL_HEADER.DATA_DIRECTORY[14]
            if not entry.VirtualAddress:
                return None
            return struct.unpack_from("<I", pe.get_data(entry.VirtualAddress, 24), 16)[0]
        finally:
            pe.close()
    except Exception:
        return None


def _targets_dotnet_core(path: str) -> bool:
    """Heuristic: the assembly references System.Runtime but not mscorlib (.NET Core / .NET 5+)."""
    try:
        with open(path, "rb") as fh:
            data = fh.read(8 * 1024 * 1024)
    except OSError:
        return False
    return b"System.Runtime" in data and b"mscorlib" not in data


def _pe_header(path: str) -> Optional[tuple]:
    try:
        with open(path, "rb") as fh:
            return _pe_details(fh.read(4096))
    except OSError:
        return None


def _has_handler(ext: str) -> bool:
    """True when a program is registered to open ``ext`` files here (patched in tests)."""
    if not ext or sys.platform != "win32":
        return True
    try:
        func = ctypes.windll.shlwapi.AssocQueryStringW
        func.argtypes = [ctypes.c_uint, ctypes.c_uint, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.LPWSTR,
                         ctypes.POINTER(wintypes.DWORD)]
        func.restype = ctypes.c_long
        for assoc in (2, 1):                                   # ASSOCSTR_EXECUTABLE, ASSOCSTR_COMMAND
            size = wintypes.DWORD(1024)
            buf = ctypes.create_unicode_buffer(1024)
            if func(0x400, assoc, ext, None, buf, ctypes.byref(size)) == 0 and buf.value:   # INIT_IGNOREUNKNOWN
                if "openwith.exe" not in buf.value.lower():
                    return True
        return False
    except Exception:  # pragma: no cover - cannot tell: let ShellExecute try
        return True


def find_python() -> str:
    """A Python interpreter of the analysis environment ("" when none is installed)."""
    launcher = os.path.join(WINDIR, "py.exe")
    if os.path.exists(launcher):
        return launcher
    for name in ("python.exe", "python3.exe"):
        found = shutil.which(name)
        if found and "windowsapps" not in found.lower():   # the Store alias only opens the Store
            return found
    return ""


def find_java() -> str:
    """A Java runtime of the analysis environment ("" when none is installed)."""
    home = os.environ.get("JAVA_HOME", "")
    if home and os.path.exists(os.path.join(home, "bin", "java.exe")):
        return os.path.join(home, "bin", "java.exe")
    found = shutil.which("java")
    return found if found and "windowsapps" not in found.lower() else ""


_INF_SECTION = re.compile(r"^\s*\[([^\]\r\n]+)\]\s*$", re.MULTILINE)
_ADVPACK_DIRECTIVES = ("runpresetupcommands", "runpostsetupcommands", "registerocxs", "unregisterocxs",
                       "perusersection", "advoptions")


def inf_sections(path: str, limit: int = 1024 * 1024) -> dict[str, tuple[str, str]]:
    """INF sections: lower-case name -> (name, body)."""
    try:
        with open(path, "rb") as fh:
            text = decode_text(fh.read(limit))
    except OSError:
        return {}
    out: dict[str, tuple[str, str]] = {}
    matches = list(_INF_SECTION.finditer(text))
    for i, match in enumerate(matches):
        name = match.group(1).strip()
        end = matches[i + 1].start() if i + 1 < len(matches) else len(text)
        out.setdefault(name.lower(), (name, text[match.end():end]))
    return out


def _choose_inf_section(sections: dict[str, tuple[str, str]]) -> tuple[str, str]:
    """(section, how it was chosen) for an INF file."""
    for key in ("defaultinstall", "defaultinstall.ntamd64", "defaultinstall.ntx86", "defaultinstall.nt",
                "defaultinstall_singleuser"):
        if key in sections:
            return sections[key][0], "default install section"
    for key, (name, _body) in sections.items():
        if key.startswith("defaultinstall"):
            return name, "default install section"
    for key, (name, _body) in sections.items():
        if "install" in key and "uninstall" not in key:
            return name, "first install section (no DefaultInstall)"
    return "DefaultInstall", "no install section found"


def _dotnet_script(path: str, wanted: str, args: list[str]) -> str:
    """PowerShell that loads an assembly and invokes ``wanted`` (Type.Method / Method), its entry point or a
    static method with a typical entry name. Single-quoted strings only: the script is one command-line argument."""
    names = ",".join(_ps_str(n) for n in ("Main", "Run", "Start", "Execute", "Exec", "Init", "Initialize", "Invoke",
                                          "Load", "Go", "Launch", "Entry", "EntryPoint"))
    arg_list = ",".join(_ps_str(a) for a in args)
    return " ".join([
        "$ErrorActionPreference = 'Stop';",
        f"$asm = [Reflection.Assembly]::LoadFrom({_ps_str(path)});",
        "try { $types = $asm.GetTypes() } catch [Reflection.ReflectionTypeLoadException] "
        "{ $types = @($_.Exception.Types | Where-Object { $_ }) };",
        "$flags = [Reflection.BindingFlags]'Static,Public,NonPublic';",
        "$find = { param($typeName, $methodName) foreach ($t in $types) { "
        "if ($typeName -and $t.FullName -ne $typeName -and $t.Name -ne $typeName) { continue }; "
        "$found = @($t.GetMethods($flags) | Where-Object { $_.Name -eq $methodName -and "
        "-not $_.ContainsGenericParameters }); if ($found.Count) { return $found[0] } }; return $null };",
        f"$want = {_ps_str(wanted)}; $m = $null;",
        "if ($want) { $i = $want.LastIndexOf('.'); "
        "if ($i -gt 0) { $m = & $find $want.Substring(0, $i) $want.Substring($i + 1) } "
        "else { $m = & $find '' $want } };",
        "if (-not $m) { $m = $asm.EntryPoint };",
        f"if (-not $m) {{ foreach ($n in @({names})) {{ $m = & $find '' $n; if ($m) {{ break }} }} }};",
        "if (-not $m) { Write-Host 'ADAPT: no entry method found - choose one with the DLL export option "
        "(Type.Method)'; Start-Sleep -Seconds 5; exit 3 };",
        f"$userArgs = [string[]]@({arg_list}); $values = New-Object System.Collections.ArrayList;",
        "foreach ($p in $m.GetParameters()) { $t = $p.ParameterType; "
        "if ($t -eq [string[]]) { [void]$values.Add($userArgs) } "
        "elseif ($t -eq [string]) { [void]$values.Add('') } "
        "elseif ($p.HasDefaultValue) { [void]$values.Add($p.DefaultValue) } "
        "elseif ($t.IsValueType) { [void]$values.Add([Activator]::CreateInstance($t)) } "
        "else { [void]$values.Add($null) } };",
        "Write-Host ('ADAPT: invoking ' + $m.DeclaringType.FullName + '.' + $m.Name);",
        "try { [void]$m.Invoke($null, $values.ToArray()) } catch { Write-Host ('ADAPT: the method failed: ' + "
        "$_.Exception.InnerException) };",
        "Start-Sleep -Seconds 3600",
    ])


# ------------------------------------------------------------------------------------------------ planning
def _usable_export(name: str) -> bool:
    low = name.lower()
    return bool(name) and not name.startswith(("#", "?", "@")) and "." not in name and low not in _PLUMBING_EXPORTS


def choose_dll_export(exports: Sequence[str]) -> tuple[str, str, list[str]]:
    """(export, why, other plausible exports) to call through rundll32; ("", "", []) without exports."""
    names = [e for e in exports if e and not e.startswith("#")]
    by_lower: dict[str, str] = {}
    for name in names:
        by_lower.setdefault(name.lower(), name)
    for pref in PREFERRED_EXPORTS:
        if pref.lower() in by_lower:
            chosen = by_lower[pref.lower()]
            others = [n for n in names if n != chosen and (n.lower() in _PREFERRED_LOWER)]
            return chosen, "typical entry-point name", others[:5]
    usable = [n for n in names if _usable_export(n)]
    for name in usable:
        if any(word in name.lower() for word in _PREFERRED_WORDS):
            return name, "its name suggests an entry point", [n for n in usable if n != name][:5]
    if usable:
        return usable[0], "first exported function", usable[1:6]
    if names:
        return names[0], "first exported name", names[1:6]
    ordinals = [e for e in exports if e.startswith("#")]
    if ordinals:
        return ordinals[0], "the DLL exports by ordinal only", ordinals[1:6]
    return "", "", []


class Planner:
    """Builds the launch plan for one staged file. ``m_<method>`` builds a method ("-" becomes "_")."""

    def __init__(self, path: str, category: str, arguments: str = "", dll_export: str = "",
                 exports: Optional[Sequence[str]] = None, subsystem: str = "", is_64bit: Optional[bool] = None,
                 is_dotnet: Optional[bool] = None):
        self.path = str(path)
        self.cwd = str(Path(self.path).parent)
        self.ext = Path(self.path).suffix.lower()
        self.category = category
        self.label = CATEGORIES.get(category, category)
        self.arguments = (arguments or "").strip()
        self.args = _split_args(self.arguments)
        self.dll_export = (dll_export or "").strip()
        self._exports = list(exports) if exports else None
        self.subsystem = subsystem
        self.is_64bit = is_64bit
        self.is_dotnet = is_dotnet
        if category in PE_CATEGORIES and (is_64bit is None or is_dotnet is None or not subsystem):
            header = _pe_header(self.path)
            if header:
                _cat, _desc, is64, dotnet, sub = header
                self.is_64bit = is64 if is_64bit is None else is_64bit
                self.is_dotnet = dotnet if is_dotnet is None else is_dotnet
                self.subsystem = subsystem or sub

    @property
    def exports(self) -> list[str]:
        if self._exports is None:
            self._exports = read_pe_exports(self.path) if self.category in PE_CATEGORIES else []
        return self._exports

    def plan(self, method: str, **kwargs) -> LaunchPlan:
        kwargs.setdefault("cwd", self.cwd)
        return LaunchPlan(method, **kwargs)

    def unavailable(self, method: str, reason: str) -> LaunchPlan:
        return self.plan(method, unavailable=reason, reason=reason)

    def build(self, method: str) -> LaunchPlan:
        custom = _CUSTOM_METHODS.get(method)
        if custom is not None:
            return custom(self)
        builder = getattr(self, "m_" + method.replace("-", "_"), None)
        if builder is None:
            plan = self.auto()
            plan.warnings.append(f"unknown execution method '{method}' - the method was chosen from the file type")
            return plan
        return builder()

    # ------------------------------------------------------------------ auto
    def auto(self) -> LaunchPlan:
        cat, ext = self.category, self.ext
        custom = _CUSTOM_AUTO.get(cat)
        if custom in _CUSTOM_METHODS:                  # registered by a plugin: overrides the built-in choice
            return self.build(custom)
        if cat in UNSUPPORTED_REASONS:
            return self.unavailable("none", UNSUPPORTED_REASONS[cat])
        if cat == "archive":
            return self.unavailable("none", ARCHIVE_REASON)
        if cat == "pe_exe":
            plan = self.m_direct()
            if ext == ".scr":
                if not self.args:
                    plan.argv.append("/S")
                plan.reason = "screensaver (.scr) - started directly with /S (show the screensaver)"
            else:
                plan.reason = f"{self.label} ({self.subsystem or 'unknown subsystem'}) - started directly"
            return plan
        if cat == "pe_dll":
            return self.dll_auto()
        if cat == "script_ps1" and ext in (".psm1", ".psd1"):
            return self.m_import_module()
        if cat == "msi" and ext == ".msp":
            return self.m_msiexec_patch()
        if cat in DOCUMENT_CATEGORIES:
            return self.document()
        method = AUTO_METHODS.get(cat)
        if method:
            return self.build(method)
        return self.m_shell(f"{self.label} - no specific launch method, opened with its registered handler")

    def dll_auto(self) -> LaunchPlan:
        if self.dll_export:
            if self.is_dotnet and not self.dll_export.startswith("#") and \
                    self.dll_export.lower() not in {e.lower() for e in self.exports}:
                return self.m_dotnet()       # not a native export: the name of a .NET method (Namespace.Class.Method)
            return self.m_rundll32(self.dll_export, f"DLL export '{self.dll_export}' (chosen by the user) "
                                                    "called through rundll32")
        exports = self.exports
        lower = {e.lower() for e in exports}
        named = [e for e in exports if _usable_export(e)]
        if self.is_dotnet and not named:
            return self.m_dotnet()
        preferred = [e for e in exports if e.lower() in _PREFERRED_LOWER]
        if self.ext == ".cpl" or ("cplapplet" in lower and not preferred):
            return self.m_control()
        if self.ext in (".ocx", ".ax") and "dllregisterserver" in lower:
            return self.m_regsvr32(f"COM control ({self.ext}) - registered with regsvr32 /s (calls DllRegisterServer)")
        if not preferred:
            if "dllregisterserver" in lower:
                return self.m_regsvr32("the DLL exports DllRegisterServer - registered with regsvr32 /s")
            if "dllinstall" in lower:
                return self.m_regsvr32_install("the DLL exports DllInstall - called through regsvr32 /s /n /i")
        export, why, others = choose_dll_export(exports)
        if not export:
            plan = self.m_rundll32("#1", "the DLL has no exports - loaded through rundll32 (its DllMain runs)")
            plan.warnings.append("The DLL has no exports: DllMain runs when rundll32 loads it, then rundll32 reports "
                                 "the missing entry point. A loader program from the same folder may be needed.")
            return plan
        plan = self.m_rundll32(export, f"DLL export '{export}' ({why}) called through rundll32")
        if others:
            plan.warnings.append(f"ADAPT called the export '{export}'; the DLL also exports {', '.join(others)} - "
                                 "choose another with the DLL export option (--export)")
        return plan

    def document(self) -> LaunchPlan:
        ext = self.ext or CANONICAL_EXTENSIONS.get(self.category, "")
        if not _has_handler(ext):
            return self.unavailable("shell", f"no program to open {ext or self.label} files is installed in the "
                                             "analysis environment (Windows Sandbox has no Microsoft Office) - "
                                             "install the viewer in the analysis VM, or rely on the static analysis")
        return self.m_shell(f"{self.label} - opened with its registered handler")

    # --------------------------------------------------------------- methods
    def m_direct(self) -> LaunchPlan:
        return self.plan("direct", argv=[self.path] + self.args, new_console=(self.subsystem == "console"),
                         reason="executable started directly")

    def m_shell(self, why: str = "") -> LaunchPlan:
        return self.plan("shell", use_shell_execute=True, shell_target=self.path, shell_params=self.arguments,
                         reason=why or "opened with its registered handler (ShellExecute)")

    def m_rundll32(self, export: str = "", why: str = "") -> LaunchPlan:
        if not export:
            export = self.dll_export or choose_dll_export(self.exports)[0] or "#1"
        exe = _bin("rundll32.exe", self.is_64bit)
        raw = f"{_q(exe)} {_q(self.path)},{export}" + _raw_args(self.arguments)
        return self.plan("rundll32", argv=[exe, f"{self.path},{export}"] + self.args, raw_command=raw,
                         reason=why or f"DLL export '{export}' called through rundll32")

    def m_regsvr32(self, why: str = "") -> LaunchPlan:
        return self.plan("regsvr32", argv=[_bin("regsvr32.exe", self.is_64bit), "/s", self.path],
                         reason=why or "DLL registered with regsvr32 /s (calls DllRegisterServer)")

    def m_regsvr32_install(self, why: str = "") -> LaunchPlan:
        flag = f"/i:{self.arguments}" if self.arguments else "/i"
        return self.plan("regsvr32-install", argv=[_bin("regsvr32.exe", self.is_64bit), "/s", "/n", flag, self.path],
                         reason=why or "DllInstall called through regsvr32 /s /n /i")

    def m_control(self) -> LaunchPlan:
        exe = _bin("rundll32.exe", self.is_64bit)
        raw = f"{_q(exe)} shell32.dll,Control_RunDLL {_q(self.path)}" + _raw_args(self.arguments)
        return self.plan("control", argv=[exe, "shell32.dll,Control_RunDLL", self.path] + self.args, raw_command=raw,
                         reason="Control Panel item - opened through shell32 Control_RunDLL (calls CPlApplet)")

    def m_dotnet(self) -> LaunchPlan:
        bits = self.is_64bit
        if bits is False:
            flags = _clr_flags(self.path)
            if flags is not None and flags & 0x1 and not flags & 0x2:   # IL only, not 32-bit required: AnyCPU
                bits = None
        exe = _bin(POWERSHELL_SUBPATH, bits)
        what = f"'{self.dll_export}'" if self.dll_export else "its entry point (or a static Main/Run/Start method)"
        plan = self.plan("dotnet", argv=[exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command",
                                         _dotnet_script(self.path, self.dll_export, self.args)],
                         new_console=True,
                         reason=f".NET assembly - loaded with Assembly.LoadFrom in PowerShell, {what} invoked")
        if _targets_dotnet_core(self.path):
            plan.warnings.append("The assembly seems to target .NET Core / .NET 5+, which Windows PowerShell "
                                 "(.NET Framework) may not be able to load.")
        return plan

    def m_powershell(self) -> LaunchPlan:
        return self.plan("powershell", argv=[POWERSHELL, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
                                             self.path] + self.args,
                         new_console=True, reason="PowerShell script run with powershell -File")

    def m_import_module(self) -> LaunchPlan:
        return self.plan("import-module", argv=[POWERSHELL, "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command",
                                                f"Import-Module -Force {_ps_str(self.path)}"],
                         new_console=True, reason="PowerShell module - imported with Import-Module (runs its code)")

    def _wsh_engine(self) -> list[str]:
        if self.category == "script_wsf" or self.ext in (".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh"):
            return []
        return ["//E:jscript"] if self.category == "script_js" else ["//E:vbscript"]

    def m_wscript(self) -> LaunchPlan:
        return self.plan("wscript", argv=[_bin("wscript.exe")] + self._wsh_engine() + [self.path] + self.args,
                         reason=f"{self.label} run by Windows Script Host (wscript)")

    def m_cscript(self) -> LaunchPlan:
        return self.plan("cscript", argv=[_bin("cscript.exe"), "//nologo"] + self._wsh_engine() + [self.path] +
                         self.args, new_console=True, reason=f"{self.label} run by Windows Script Host (cscript)")

    def m_cmd(self) -> LaunchPlan:
        return self.plan("cmd", argv=[_bin("cmd.exe"), "/c", self.path] + self.args, new_console=True,
                         reason="batch file run by cmd /c")

    def m_mshta(self) -> LaunchPlan:
        return self.plan("mshta", argv=[_bin("mshta.exe"), self.path] + self.args,
                         reason="HTML application run by mshta")

    def m_sct(self) -> LaunchPlan:
        return self.plan("sct", argv=[_bin("regsvr32.exe"), "/s", "/n", "/u", f"/i:{self.path}", "scrobj.dll"],
                         reason="scriptlet - run through regsvr32 /i:<file> scrobj.dll (its registration script runs)")

    def m_msiexec(self) -> LaunchPlan:
        return self.plan("msiexec", argv=[_bin("msiexec.exe"), "/i", self.path, "/qn"] + self.args,
                         reason="Windows Installer package installed silently (msiexec /i /qn)")

    def m_msiexec_patch(self) -> LaunchPlan:
        return self.plan("msiexec-patch", argv=[_bin("msiexec.exe"), "/p", self.path, "/qn"] + self.args,
                         reason="Windows Installer patch applied silently (msiexec /p /qn)")

    def m_reg(self) -> LaunchPlan:
        return self.plan("reg", argv=[_bin("reg.exe"), "import", self.path],
                         reason="registry file imported with reg import")

    def m_inf(self) -> LaunchPlan:
        sections = inf_sections(self.path)
        if self.dll_export:
            section, how = self.dll_export, "chosen by the user"
        else:
            section, how = _choose_inf_section(sections)
        body = sections.get(section.lower(), (section, ""))[1].lower()
        version = sections.get("version", ("", ""))[1].lower()
        advanced = any(d in body for d in _ADVPACK_DIRECTIVES) or "advancedinf" in version
        exe = _bin("rundll32.exe")
        if advanced:
            raw = f"{_q(exe)} advpack.dll,LaunchINFSection {_q(self.path)},{section},1,"
            plan = self.plan("inf", argv=[exe, "advpack.dll,LaunchINFSection", f"{self.path},{section},1,"],
                             raw_command=raw, reason=f"INF file - section [{section}] ({how}) installed with advpack "
                                                     "LaunchINFSection (it uses advanced INF directives)")
        else:
            raw = f"{_q(exe)} setupapi.dll,InstallHinfSection {section} 128 {_q(self.path)}"
            plan = self.plan("inf", argv=[exe, "setupapi.dll,InstallHinfSection", section, "128", self.path],
                             raw_command=raw, reason=f"INF file - section [{section}] ({how}) installed with setupapi "
                                                     "InstallHinfSection")
        if how != "default install section" and not self.dll_export:
            plan.warnings.append(f"The INF file has no DefaultInstall section; ADAPT installs [{section}]. Choose "
                                 "another section with the DLL export option (--export).")
        return plan

    def m_cmstp(self) -> LaunchPlan:
        return self.plan("cmstp", argv=[_bin("cmstp.exe"), "/ni", "/s", self.path],
                         reason="INF file installed with cmstp /ni /s")

    def m_hh(self) -> LaunchPlan:
        hh = os.path.join(WINDIR, "hh.exe")
        return self.plan("hh", argv=[hh if os.path.exists(hh) else _bin("hh.exe"), self.path],
                         reason="compiled help file opened with hh.exe")

    def m_python(self) -> LaunchPlan:
        python = find_python()
        if not python:
            return self.unavailable("python", "Python is not installed in the analysis environment - install it "
                                              "in the analysis VM to run Python scripts")
        return self.plan("python", argv=[python, self.path] + self.args, new_console=True,
                         reason="Python script run by the Python interpreter")

    def m_java(self) -> LaunchPlan:
        java = find_java()
        if not java:
            return self.unavailable("java", "Java is not installed in the analysis environment - install a Java "
                                            "runtime in the analysis VM to run JAR files")
        return self.plan("java", argv=[java, "-jar", self.path] + self.args, new_console=True,
                         reason="Java archive run with java -jar")

    def m_mount(self) -> LaunchPlan:
        # placeholder: the pipeline mounts the image and plans the entry inside it
        return self.plan("mount", reason="disk image - mounted like a double-click does, then the entry inside "
                                         "is launched")


#: methods added at run time: name -> builder(planner) -> LaunchPlan
_CUSTOM_METHODS: dict[str, Callable[[Planner], LaunchPlan]] = {}
#: file category -> method registered for it at run time (overrides the built-in "auto" choice)
_CUSTOM_AUTO: dict[str, str] = {}


def register_method(name: str, description: str, builder: Callable[[Planner], LaunchPlan],
                    categories: Sequence[str] = ()) -> None:
    """Add (or replace) a launch method.

    ``builder(planner)`` returns the :class:`LaunchPlan` (``planner.path``, ``planner.args``... describe the
    staged file). ``categories`` makes the method the "auto" choice for those file types - replacing the
    built-in choice, and making file types that are not executed by default (``elf``, ``text``...) launchable.
    """
    name = name.strip().lower()
    METHODS[name] = description
    _CUSTOM_METHODS[name] = builder
    for category in categories:
        AUTO_METHODS[category] = name
        _CUSTOM_AUTO[category] = name
        EXECUTABLE_CATEGORIES.add(category)
        UNSUPPORTED_REASONS.pop(category, None)


def build_launch_plan(staged_path: str, category: str, method: str = "auto", arguments: str = "",
                      dll_export: str = "", exports: Optional[list[str]] = None, subsystem: str = "", *,
                      is_64bit: Optional[bool] = None, is_dotnet: Optional[bool] = None) -> LaunchPlan:
    """How to execute ``staged_path`` (see the module documentation). Never starts anything."""
    planner = Planner(staged_path, category, arguments, dll_export, exports, subsystem, is_64bit, is_dotnet)
    method = (method or "auto").strip().lower()
    if method == "auto":
        return planner.auto()
    plan = planner.build(method)
    if not plan.reason.startswith("execution method"):
        plan.reason = f"execution method '{method}' chosen by the user: {plan.reason}"
    return plan


def unsupported_reason(category: str, mime: str = "", method: str = "auto") -> str:
    """Why a file of ``category`` cannot be executed in any analysis environment ("" when it can)."""
    if method and method != "auto":
        return ""                                  # an explicit method is the user's decision
    if category in _CUSTOM_AUTO:
        return ""
    if category in UNSUPPORTED_REASONS:
        return UNSUPPORTED_REASONS[category]
    if category == "archive":
        return ARCHIVE_REASON
    if category in CONTAINER_CATEGORIES:
        return ""
    if category not in EXECUTABLE_CATEGORIES:
        return f"sample category '{category}' is not executable (choose an execution method to force)"
    return ""


#: how "auto" launches the file types that Planner.auto decides case by case
_AUTO_NOTES = {
    "pe_exe": "direct (screensavers .scr with /S)",
    "pe_dll": "from its exports: rundll32 <export>, regsvr32 (DllRegisterServer), regsvr32-install (DllInstall), "
              "control (.cpl / CPlApplet) or dotnet (.NET assembly)",
    "script_ps1": "powershell (.psm1 / .psd1 modules: import-module)",
    "msi": "msiexec (.msp patches: msiexec-patch)",
    "iso": "mount - the image is mounted, then the entry inside it is launched by its own type",
}


def auto_method_table() -> list[tuple[str, str, str]]:
    """``(category, file type, how "auto" launches it)`` for every known file type (CLI ``methods``, GUI)."""
    rows = []
    for category, label in CATEGORIES.items():
        reason = unsupported_reason(category)
        if category in _CUSTOM_AUTO:
            how = _CUSTOM_AUTO[category]
        elif reason:
            how = reason if category == "archive" else "not executed - " + reason
        elif category in _AUTO_NOTES:
            how = _AUTO_NOTES[category]
        elif category in DOCUMENT_CATEGORIES:
            how = "shell - opened with its registered handler, if the analysis environment has one"
        else:
            how = AUTO_METHODS.get(category) or "shell - opened with its registered handler"
        rows.append((category, label, how))
    return rows


# ------------------------------------------------------------------------------------------- staging names
#: extension appended to a staged file that needs one (hash-named samples have none)
CANONICAL_EXTENSIONS = {
    "pe_exe": ".exe", "pe_dll": ".dll", "script_ps1": ".ps1", "script_vbs": ".vbs", "script_js": ".js",
    "script_bat": ".bat", "script_hta": ".hta", "script_wsf": ".wsf", "script_py": ".py", "script_sct": ".sct",
    "msi": ".msi", "lnk": ".lnk", "office_ole": ".doc", "office_ooxml": ".docx", "rtf": ".rtf", "pdf": ".pdf",
    "onenote": ".one", "chm": ".chm", "jar": ".jar", "iso": ".iso", "html": ".html", "url": ".url",
    "reg": ".reg", "inf": ".inf",
}
#: extensions the registered handlers know per category (ShellExecute picks the program by extension)
_ASSOC_EXTENSIONS = {
    "lnk": (".lnk",), "url": (".url",), "html": (".html", ".htm", ".svg", ".xhtml", ".mht", ".mhtml"),
    "pdf": (".pdf",), "rtf": (".rtf", ".doc", ".wri"), "onenote": (".one",),
    "office_ole": (".doc", ".dot", ".xls", ".xlt", ".xla", ".ppt", ".pot", ".pps", ".msg", ".pub", ".vsd", ".mpp"),
    "office_ooxml": (".docx", ".docm", ".dotx", ".dotm", ".xlsx", ".xlsm", ".xlsb", ".xltx", ".xltm", ".xlam",
                     ".pptx", ".pptm", ".potx", ".potm", ".ppsx", ".ppsm", ".ppam", ".sldx", ".sldm"),
}
#: launch methods whose program insists on particular extensions
_METHOD_EXTENSIONS = {
    "powershell": (".ps1",), "import-module": (".psm1", ".psd1", ".ps1"), "cmd": (".bat", ".cmd"),
    "control": (".cpl",), "hh": (".chm",),
}


def _office_extension(category: str, path: str) -> str:
    """.docx/.xlsm/.ppt/... from the document's content (default .docx / .doc)."""
    try:
        if category == "office_ooxml":
            with zipfile.ZipFile(path) as zf:
                names = [n.lower() for n in zf.namelist()[:500]]
            macro = any(n.endswith("vbaproject.bin") for n in names)
            for prefix, plain, with_macro in (("word/", ".docx", ".docm"), ("xl/", ".xlsx", ".xlsm"),
                                              ("ppt/", ".pptx", ".pptm")):
                if any(n.startswith(prefix) for n in names):
                    return with_macro if macro else plain
            return ".docx"
        with open(path, "rb") as fh:
            data = fh.read(2 * 1024 * 1024)
        for stream, ext in (("WordDocument", ".doc"), ("Workbook", ".xls"), ("Book", ".xls"),
                            ("PowerPoint Document", ".ppt")):
            if stream.encode("utf-16-le") in data:
                return ext
    except (OSError, zipfile.BadZipFile, ValueError):
        pass
    return ".docx" if category == "office_ooxml" else ".doc"


def _staging_method(category: str, ext: str) -> str:
    if category == "pe_dll":
        return "control" if ext == ".cpl" else "rundll32"
    if category == "script_ps1" and ext in (".psm1", ".psd1"):
        return "import-module"
    if category in DOCUMENT_CATEGORIES:
        return "shell"
    return AUTO_METHODS.get(category, "shell")


def staged_name(name: str, category: str, method: str = "auto", path: str = "") -> str:
    """File name to stage a sample under so that Windows can launch it with ``method``.

    Windows decides by extension: CreateProcess appends ".exe" to a name without one, LoadLibrary ".dll",
    powershell -File insists on ".ps1", cmd runs .bat/.cmd files only and ShellExecute picks the handler by
    extension. Hash-named samples have no extension, so the canonical one is appended when needed.
    """
    ext = Path(name).suffix.lower()
    method = (method or "auto").strip().lower()
    if method == "auto":
        method = _staging_method(category, ext)
    wanted = _METHOD_EXTENSIONS.get(method)
    if wanted is None and method == "mount":
        # Mount-DiskImage and the shell's "mount" verb go by extension: .iso/.img, .vhd or .vhdx
        kind = disk_image_kind(path) if path else ""
        wanted = DISK_IMAGE_EXTENSIONS.get(kind) or tuple(e for exts in DISK_IMAGE_EXTENSIONS.values() for e in exts)
    if wanted is None and method == "shell":
        wanted = _ASSOC_EXTENSIONS.get(category)
    if wanted is None and category == "script_wsf" and method in ("wscript", "cscript"):
        wanted = (".wsf", ".wsh")
    if wanted:
        if ext in wanted:
            return name
        if category in ("office_ole", "office_ooxml") and path:
            return name + _office_extension(category, path)
        return name + (wanted[0] if method != "shell" else CANONICAL_EXTENSIONS.get(category, wanted[0]))
    if not ext:
        if method == "direct":
            return name + ".exe"
        if method in DLL_METHODS:
            return name + ".dll"
        return name + CANONICAL_EXTENSIONS.get(category, "")
    return name


# --------------------------------------------------------------------------
# ShellExecuteEx (returns the handler process so it can be tracked)
# --------------------------------------------------------------------------

SEE_MASK_NOCLOSEPROCESS = 0x00000040
SEE_MASK_FLAG_NO_UI = 0x00000400
SW_SHOWNORMAL = 1


class SHELLEXECUTEINFOW(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.DWORD),
        ("fMask", ctypes.c_ulong),
        ("hwnd", wintypes.HWND),
        ("lpVerb", wintypes.LPCWSTR),
        ("lpFile", wintypes.LPCWSTR),
        ("lpParameters", wintypes.LPCWSTR),
        ("lpDirectory", wintypes.LPCWSTR),
        ("nShow", ctypes.c_int),
        ("hInstApp", wintypes.HINSTANCE),
        ("lpIDList", ctypes.c_void_p),
        ("lpClass", wintypes.LPCWSTR),
        ("hkeyClass", wintypes.HKEY),
        ("dwHotKey", wintypes.DWORD),
        ("hIconOrMonitor", wintypes.HANDLE),
        ("hProcess", wintypes.HANDLE),
    ]


def shell_execute(target: str, params: str = "", cwd: str = "", verb: str = "open") -> int:
    """ShellExecuteExW wrapper. Returns the PID of the handler process (0 if unknown)."""
    info = SHELLEXECUTEINFOW()
    info.cbSize = ctypes.sizeof(SHELLEXECUTEINFOW)
    info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI
    info.lpVerb = verb
    info.lpFile = target
    info.lpParameters = params or None
    info.lpDirectory = cwd or None
    info.nShow = SW_SHOWNORMAL
    shell32 = ctypes.windll.shell32
    kernel32 = ctypes.windll.kernel32
    shell32.ShellExecuteExW.argtypes = [ctypes.POINTER(SHELLEXECUTEINFOW)]
    shell32.ShellExecuteExW.restype = wintypes.BOOL
    if not shell32.ShellExecuteExW(ctypes.byref(info)):
        raise OSError(ctypes.get_last_error() or kernel32.GetLastError(), f"ShellExecuteEx failed for {target}")
    pid = 0
    if info.hProcess:
        kernel32.GetProcessId.argtypes = [wintypes.HANDLE]
        kernel32.GetProcessId.restype = wintypes.DWORD
        pid = int(kernel32.GetProcessId(info.hProcess))
        kernel32.CloseHandle(info.hProcess)
    return pid


def _popen(plan: LaunchPlan, flags: int) -> subprocess.Popen:
    if plan.new_console:
        # The sample gets its own console window and that console's standard handles, like a
        # program started from Explorer. Redirecting any of them would make Python pass the
        # others on from ADAPT, and the windowed ADAPT.exe has none: Python then substitutes a
        # pipe whose reading end is already closed, and cmd.exe aborts a batch file at its first
        # echo into it. A real console also lets `timeout`, `choice` and `pause` behave normally.
        std: dict = {}
    else:
        std = dict(stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    # a raw command line goes to CreateProcess unchanged (rundll32 parses its command line itself)
    return subprocess.Popen(plan.raw_command or plan.argv, cwd=plan.cwd or None, creationflags=flags,
                            close_fds=True, **std)


def _resume(proc: subprocess.Popen) -> bool:
    """Resume a process created with CREATE_SUSPENDED (Popen already closed its thread handle)."""
    try:
        psutil.Process(proc.pid).resume()  # NtResumeProcess
        return True
    except Exception as exc:
        log.debug("psutil could not resume PID %d (%s) - trying the process handle", proc.pid, exc)
    try:
        return _jobobject.resume_process(int(proc._handle))  # type: ignore[attr-defined]
    except Exception as exc:
        log.debug("NtResumeProcess failed for PID %d (%s)", proc.pid, exc)
        return False


def launch(plan: LaunchPlan, on_created: Optional[Callable[[int], object]] = None) -> int:
    """Start the sample according to ``plan``; returns the root PID (0 if unknown).

    ``on_created(pid)`` is called while the new process is still suspended, before
    it executes anything (e.g. ``ProcessTracker.attach``). Its exceptions are logged
    and ignored. ShellExecute launches never call it: the handler process is
    already running when its PID becomes known.
    """
    if plan.unavailable:
        raise RuntimeError(plan.unavailable)
    if plan.method == "mount":
        raise RuntimeError("a disk image has to be mounted first (the pipeline launches the entry inside it)")
    if plan.use_shell_execute:
        return shell_execute(plan.shell_target, plan.shell_params, plan.cwd)
    flags = CREATE_NEW_CONSOLE if plan.new_console else 0
    if on_created is None:
        return _popen(plan, flags).pid
    proc = _popen(plan, flags | CREATE_SUSPENDED)
    try:
        on_created(proc.pid)
    except Exception as exc:
        log.warning("Pre-start callback failed for PID %d: %s", proc.pid, exc)
    if _resume(proc):
        return proc.pid
    # should never happen (we own the process); do not leave a suspended sample behind
    log.warning("Could not resume the suspended sample (PID %d) - starting it again without suspension", proc.pid)
    try:
        proc.kill()
    except OSError:
        pass
    return _popen(plan, flags).pid
