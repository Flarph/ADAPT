"""Lightweight file type identification (magic bytes + extension)."""

from __future__ import annotations

import os
import re
import struct
import zipfile
from dataclasses import dataclass
from pathlib import Path

# category -> human readable label
CATEGORIES = {
    "pe_exe": "Windows executable",
    "pe_dll": "Windows DLL",
    "pe_driver": "Windows driver",
    "script_ps1": "PowerShell script",
    "script_vbs": "VBScript",
    "script_js": "JScript / JavaScript",
    "script_bat": "Batch script",
    "script_hta": "HTML application",
    "script_wsf": "Windows Script File",
    "script_py": "Python script",
    "script_sct": "Windows Script Component (scriptlet)",
    "msi": "Windows Installer package",
    "lnk": "Windows shortcut",
    "office_ole": "Office document (OLE)",
    "office_ooxml": "Office document (OOXML)",
    "rtf": "Rich Text Format document",
    "pdf": "PDF document",
    "onenote": "OneNote document",
    "chm": "Compiled HTML help",
    "jar": "Java archive",
    "archive": "Archive",
    "iso": "Disk image",
    "elf": "ELF executable",
    "macho": "Mach-O executable",
    "html": "HTML document",
    "url": "Internet shortcut",
    "reg": "Registry file",
    "inf": "Setup information file",
    "text": "Text file",
    "unknown": "Unknown",
}

EXECUTABLE_CATEGORIES = {
    "pe_exe", "pe_dll", "script_ps1", "script_vbs", "script_js", "script_bat", "script_hta", "script_wsf",
    "script_py", "script_sct", "msi", "lnk", "office_ole", "office_ooxml", "rtf", "pdf", "onenote", "chm", "jar",
    "html", "url", "reg", "inf",
}
SCRIPT_CATEGORIES = {"script_ps1", "script_vbs", "script_js", "script_bat", "script_hta", "script_wsf", "script_py",
                     "script_sct"}
#: extensions of PE files (anything else that is a PE file has a mismatching extension)
PE_EXTENSIONS = (".exe", ".dll", ".sys", ".scr", ".cpl", ".ocx", ".com", ".drv", ".efi", ".mui", ".ax", ".pyd",
                 ".xll", ".wll", ".tsp", ".acm", ".node")

_EXT_CATEGORY = {
    ".ps1": "script_ps1", ".psm1": "script_ps1", ".psd1": "script_ps1",
    ".vbs": "script_vbs", ".vbe": "script_vbs",
    ".js": "script_js", ".jse": "script_js",
    ".bat": "script_bat", ".cmd": "script_bat",
    ".hta": "script_hta",
    ".wsf": "script_wsf", ".wsh": "script_wsf",
    ".py": "script_py", ".pyw": "script_py",
    ".sct": "script_sct", ".wsc": "script_sct",
    ".reg": "reg",
    ".html": "html", ".htm": "html", ".svg": "html",
    ".url": "url",
    ".txt": "text", ".log": "text", ".csv": "text", ".xml": "text", ".json": "text", ".ini": "text",
}

_OOXML_EXT = {".docx", ".docm", ".dotm", ".xlsx", ".xlsm", ".xlsb", ".xltm", ".pptx", ".pptm", ".potm", ".ppsm"}


@dataclass
class FileTypeInfo:
    category: str
    description: str
    mime: str = "application/octet-stream"
    extension_mismatch: bool = False
    is_64bit: bool = False
    is_dotnet: bool = False
    subsystem: str = ""


def _pe_details(head: bytes) -> tuple[str, str, bool, bool, str] | None:
    """Return (category, description, is64, is_dotnet, subsystem) for PE files."""
    if len(head) < 0x40 or head[:2] != b"MZ":
        return None
    e_lfanew = struct.unpack_from("<I", head, 0x3C)[0]
    if e_lfanew + 0x18 + 2 > len(head) or head[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
        return ("unknown", "MS-DOS executable", False, False, "")
    machine, _nsec = struct.unpack_from("<HH", head, e_lfanew + 4)
    characteristics = struct.unpack_from("<H", head, e_lfanew + 0x16)[0]
    opt = e_lfanew + 0x18
    magic = struct.unpack_from("<H", head, opt)[0]
    is64 = magic == 0x20B
    subsystem_val = 0
    dotnet = False
    try:
        subsystem_val = struct.unpack_from("<H", head, opt + 0x44)[0]
        dd_offset = opt + (0x70 if is64 else 0x60)
        clr_rva = struct.unpack_from("<I", head, dd_offset + 14 * 8)[0]
        dotnet = clr_rva != 0
    except struct.error:
        pass
    subsystems = {1: "native", 2: "GUI", 3: "console", 9: "WinCE GUI", 10: "EFI application", 14: "Xbox", 16: "boot app"}
    subsystem = subsystems.get(subsystem_val, str(subsystem_val))
    machines = {0x14C: "Intel 80386", 0x8664: "x86-64", 0xAA64: "ARM64", 0x1C0: "ARM", 0x200: "IA-64"}
    arch = machines.get(machine, hex(machine))
    is_dll = bool(characteristics & 0x2000)
    if subsystem_val == 1:
        category = "pe_driver"
        kind = "driver"
    elif is_dll:
        category = "pe_dll"
        kind = "DLL"
    else:
        category = "pe_exe"
        kind = "executable"
    desc = f"{'PE32+' if is64 else 'PE32'} {kind} ({subsystem}) {arch}{', .NET assembly' if dotnet else ''}"
    return category, desc, is64, dotnet, subsystem


def _text_encoding(data: bytes) -> str | None:
    """Codec to decode ``data`` as text, or None when it looks binary (BOM-aware, also UTF-16 without BOM)."""
    if not data:
        return None
    if data.startswith(b"\xef\xbb\xbf"):
        return "utf-8-sig"
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return "utf-16"                       # consumes the BOM
    if len(data) >= 16:
        odd, even = data[1::2], data[0::2]
        if odd.count(0) >= len(odd) * 0.9 and sum(1 for b in even if 32 <= b < 127 or b in (9, 10, 13)) >= len(even) * 0.9:
            return "utf-16-le"
    if sum(1 for b in data if b < 9 or (13 < b < 32)) < len(data) * 0.02:
        return "utf-8"
    return None


def decode_text(data: bytes) -> str:
    """Decode text content (UTF-8, UTF-16 with or without BOM); undecodable bytes are dropped."""
    return data.decode(_text_encoding(data) or "utf-8", "ignore")


#: disk image kind -> extensions Windows mounts it by
DISK_IMAGE_EXTENSIONS = {"iso": (".iso", ".img"), "vhd": (".vhd",), "vhdx": (".vhdx",)}
_OPTICAL_MAGICS = (b"CD001", b"BEA01", b"NSR02", b"NSR03")
#: bytes identify() reads when it is given no head (ISO 9660 / UDF descriptors start at 0x8001 and 0x8801)
IDENTIFY_READ = 0x10000

#: content hints that tell JScript from VBScript (Windows Script Host runs both; both use the WScript object)
_JS_STRONG = tuple(re.compile(p, re.M) for p in (
    r"activexobject",                                   # JScript only (VBScript has CreateObject)
    r"\bvar\s+[a-z_$][\w$]*\s*[=;,]",                   # var declarations
    r"\bfunction\s*[\w$]*\s*\([^)\n]*\)\s*\{",          # function name(...) {
    r"\bfunction\s*\(",                                 # anonymous functions
))
_JS_WEAK = tuple(re.compile(p, re.M) for p in (
    r"^[ \t]*//",                                       # line comments
    r";[ \t]*\r?$",                                     # statements ended with ;
))
_VBS_STRONG = tuple(re.compile(p, re.M) for p in (
    r"(?<![.\w$])createobject\s*\(",                    # the VBScript function (JScript calls WScript.CreateObject)
    r"^[ \t]*dim[ \t]+[a-z]",
    r"\bend[ \t]+(?:sub|function)\b",
    r"^[ \t]*on[ \t]+error[ \t]+resume[ \t]+next\b",
))


def _wsh_language(lower: str) -> str:
    """"script_js" / "script_vbs" for Windows Script Host code (lower-cased text), "" when it is neither."""
    js = sum(1 for p in _JS_STRONG if p.search(lower))
    vbs = sum(1 for p in _VBS_STRONG if p.search(lower))
    if not (js or vbs or "wscript." in lower):
        return ""
    js += sum(1 for p in _JS_WEAK if p.search(lower))
    return "script_js" if js > vbs else "script_vbs"     # WScript code without JScript syntax: VBScript


def _has_vhd_footer(path: str | Path) -> bool:
    """True when the file ends with a VHD footer (fixed-size VHDs have no header, only the footer)."""
    try:
        size = os.path.getsize(path)
        if size < 512:
            return False
        with open(path, "rb") as fh:
            fh.seek(size - 512)
            return fh.read(8) == b"conectix"
    except OSError:
        return False


def disk_image_kind(path: str | Path) -> str:
    """"iso", "vhd" or "vhdx" from the content of a disk image ("" when it is none of them)."""
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as fh:
            head = fh.read(0x9000)
            if head.startswith(b"vhdxfile"):
                return "vhdx"
            if head.startswith(b"conectix"):
                return "vhd"
            if size >= 512:
                fh.seek(size - 512)
                if fh.read(8) == b"conectix":        # fixed-size VHDs only have the footer
                    return "vhd"
    except OSError:
        return ""
    if any(head[off:off + 5] in _OPTICAL_MAGICS for off in (0x8001, 0x8801)):
        return "iso"
    return ""


def identify(path: str | Path, head: bytes | None = None) -> FileTypeInfo:
    path = Path(path)
    ext = path.suffix.lower()
    if head is None:
        try:
            with open(path, "rb") as fh:
                head = fh.read(IDENTIFY_READ)
        except OSError:
            head = b""

    pe = _pe_details(head)
    if pe:
        category, desc, is64, dotnet, subsystem = pe
        # files without an extension (hash-named samples) are not a mismatch
        mismatch = bool(ext) and ext not in PE_EXTENSIONS
        return FileTypeInfo(category, desc, "application/vnd.microsoft.portable-executable", mismatch, is64, dotnet, subsystem)

    def info(cat: str, desc: str, mime: str, expected: tuple[str, ...] = ()) -> FileTypeInfo:
        return FileTypeInfo(cat, desc, mime, bool(expected) and bool(ext) and ext not in expected)

    if head.startswith(b"\x7fELF"):
        return info("elf", "ELF executable", "application/x-executable")
    if head[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe"):
        return info("macho", "Mach-O executable", "application/x-mach-binary")
    if head.startswith(b"\x4c\x00\x00\x00\x01\x14\x02\x00"):
        return info("lnk", "Windows shortcut (LNK)", "application/x-ms-shortcut", (".lnk",))
    if head.startswith(b"%PDF"):
        return info("pdf", "PDF document", "application/pdf", (".pdf",))
    if head.startswith(b"{\\rt"):
        return info("rtf", "Rich Text Format document", "application/rtf", (".rtf", ".doc"))
    if head.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        if ext == ".msp":
            return info("msi", "Windows Installer patch (MSP)", "application/x-msi")
        if ext == ".msi" or b"I\x00n\x00s\x00t\x00a\x00l\x00l\x00" in head:
            return info("msi", "Windows Installer package (MSI)", "application/x-msi")
        return info("office_ole", "OLE2 compound document (legacy Office)", "application/x-ole-storage",
                    (".doc", ".xls", ".ppt", ".dot", ".xlt", ".pot", ".msg", ".pub"))
    if head.startswith(b"\xe4\x52\x5c\x7b\x8c\xd8\xa7\x4d"):
        return info("onenote", "OneNote document", "application/onenote", (".one",))
    if head.startswith(b"ITSF"):
        return info("chm", "Compiled HTML Help (CHM)", "application/vnd.ms-htmlhelp", (".chm",))
    if head.startswith(b"PK\x03\x04"):
        names: list[str] = []
        try:
            with zipfile.ZipFile(path) as zf:
                names = zf.namelist()[:200]
        except Exception:
            pass
        lower = [n.lower() for n in names]
        if any(n.startswith(("word/", "xl/", "ppt/")) for n in lower) or ext in _OOXML_EXT:
            macro = any("vbaproject.bin" in n for n in lower)
            return info("office_ooxml", f"Office Open XML document{' with macros' if macro else ''}",
                        "application/vnd.openxmlformats-officedocument", tuple(_OOXML_EXT))
        if "meta-inf/manifest.mf" in lower or ext == ".jar":
            return info("jar", "Java archive (JAR)", "application/java-archive", (".jar",))
        return info("archive", "ZIP archive", "application/zip", (".zip",))
    if head.startswith(b"Rar!\x1a\x07"):
        return info("archive", "RAR archive", "application/x-rar", (".rar",))
    if head.startswith(b"7z\xbc\xaf\x27\x1c"):
        return info("archive", "7-Zip archive", "application/x-7z-compressed", (".7z",))
    if head.startswith(b"\x1f\x8b"):
        return info("archive", "GZIP archive", "application/gzip", (".gz", ".tgz"))
    if head.startswith(b"vhdxfile"):
        return info("iso", "VHDX virtual hard disk", "application/x-vhdx", (".vhdx",))
    if head.startswith(b"conectix"):
        return info("iso", "VHD virtual hard disk", "application/x-vhd", (".vhd",))
    if len(head) > 0x8006 and head[0x8001:0x8006] == b"CD001":
        return info("iso", "ISO 9660 disk image", "application/x-iso9660-image", (".iso", ".img"))
    if len(head) > 0x8006 and head[0x8001:0x8006] == b"BEA01":
        return info("iso", "UDF disk image", "application/x-iso9660-image", (".iso", ".img", ".udf"))
    text_head = head[:4096]
    encoding = _text_encoding(text_head)
    if encoding is None and _has_vhd_footer(path):      # only binary content can be a disk
        return info("iso", "VHD virtual hard disk", "application/x-vhd", (".vhd",))
    if ext == ".iso" or ext == ".img" or ext == ".vhd" or ext == ".vhdx":
        return info("iso", "Disk image", "application/octet-stream")

    # text based formats: decide by extension first, then content sniffing
    is_text = encoding is not None
    lower = text_head.decode(encoding, "ignore").lower() if is_text else ""
    if ext == ".inf":
        # setup information files have a [Version] section; autorun.inf and other INI-style files are plain text
        if "[version]" in lower:
            return FileTypeInfo("inf", CATEGORIES["inf"], "text/plain")
        return FileTypeInfo("text", CATEGORIES["text"], "text/plain")
    if ext in _EXT_CATEGORY:
        cat = _EXT_CATEGORY[ext]
        return FileTypeInfo(cat, CATEGORIES[cat], "text/plain")
    if is_text:
        stripped = lower.lstrip()
        if stripped.startswith("@echo"):     # batch files often embed HTML, VBScript or PowerShell they write or run
            return FileTypeInfo("script_bat", CATEGORIES["script_bat"] + " (detected)", "text/plain", True)
        if "<hta:application" in lower:
            return FileTypeInfo("script_hta", CATEGORIES["script_hta"], "application/hta", True)
        if "<scriptlet" in lower or ("<component" in lower and "<registration" in lower):
            return FileTypeInfo("script_sct", CATEGORIES["script_sct"] + " (detected)", "text/xml", True)
        if stripped.startswith(("windows registry editor version", "regedit4")):
            return FileTypeInfo("reg", CATEGORIES["reg"] + " (detected)", "text/plain", True)
        if "[version]" in lower and "signature" in lower and ("$chicago$" in lower or "$windows nt$" in lower):
            return FileTypeInfo("inf", CATEGORIES["inf"] + " (detected)", "text/plain", True)
        if "<job" in lower and "<script" in lower:     # before the HTML check: WSF files contain <script> too
            return FileTypeInfo("script_wsf", CATEGORIES["script_wsf"], "text/xml", True)
        if stripped.startswith(("<html", "<!doctype html")) or "<script" in lower:
            return FileTypeInfo("html", "HTML document", "text/html", ext not in (".html", ".htm"))
        if "[internetshortcut]" in lower:
            return FileTypeInfo("url", CATEGORIES["url"], "text/plain", True)
        if any(k in lower for k in ("$env:", "invoke-expression", "new-object ", "-encodedcommand", "[system.", "write-host")):
            return FileTypeInfo("script_ps1", CATEGORIES["script_ps1"] + " (detected)", "text/plain", True)
        if "\n@echo" in lower or "%~dp0" in lower:
            return FileTypeInfo("script_bat", CATEGORIES["script_bat"] + " (detected)", "text/plain", True)
        language = _wsh_language(lower)
        if language:
            return FileTypeInfo(language, CATEGORIES[language] + " (detected)", "text/plain", True)
        return FileTypeInfo("text", "Text file", "text/plain")
    return FileTypeInfo("unknown", "Unknown binary data", "application/octet-stream")
