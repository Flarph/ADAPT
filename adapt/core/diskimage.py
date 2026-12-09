"""Mounting disk images (ISO / IMG / VHD / VHDX) for dynamic analysis.

Malware is often delivered inside a disk image: a double-click mounts it as a new drive and the victim then
opens the shortcut or program on it. :func:`mount` does the same (``Mount-DiskImage``, else the shell's
"mount" verb - what Explorer's double-click uses) and returns the new drive's root; the pipeline then treats
the files on the drive as one multi-file sample (:mod:`adapt.core.bundle`) and launches its entry.
:func:`dismount` ejects the image again.

Only ever called inside the analysis environment (the disposable VM, or an analysis VM running ADAPT).
"""

from __future__ import annotations

import logging
import os
import string
import sys
import time

from adapt.core.filetypes import DISK_IMAGE_EXTENSIONS, disk_image_kind
from adapt.core.utils import run_powershell

log = logging.getLogger("adapt.diskimage")

#: "iso" / "vhd" / "vhdx" (or "") from a file's content
image_kind = disk_image_kind
IMAGE_EXTENSIONS = DISK_IMAGE_EXTENSIONS
_STORAGE_TYPES = {"iso": "ISO", "vhd": "VHD", "vhdx": "VHDX"}
_MARKER = "ADAPT_DRIVE="


class DiskImageError(Exception):
    """The disk image could not be mounted."""


def _ps_str(text: str) -> str:
    for quote in ("'", "\u2018", "\u2019", "\u201a", "\u201b"):
        text = text.replace(quote, quote + quote)
    return f"'{text}'"


def _first_line(text: str) -> str:
    for line in (text or "").splitlines():
        line = line.strip()
        if line:
            return line[:300]
    return ""


def drive_letters() -> set[str]:
    """Letters of the drives that currently exist."""
    if sys.platform != "win32":
        return set()
    import ctypes

    mask = int(ctypes.windll.kernel32.GetLogicalDrives())
    return {letter for i, letter in enumerate(string.ascii_uppercase) if mask & (1 << i)}


def mount_script(path: str, kind: str) -> str:
    """PowerShell that mounts ``path`` and prints ``ADAPT_DRIVE=<letter>`` once the volume has a drive letter."""
    storage = _STORAGE_TYPES.get(kind, "ISO")
    if storage == "ISO":
        volumes = "$vols = @($img | Get-Volume -ErrorAction SilentlyContinue)"
    else:
        volumes = ("$vols = @($img | Get-Disk -ErrorAction SilentlyContinue | Get-Partition -ErrorAction "
                   "SilentlyContinue | Get-Volume -ErrorAction SilentlyContinue)")
    return " ".join([
        "$ErrorActionPreference = 'Stop';",
        f"$path = {_ps_str(path)};",
        f"$img = Mount-DiskImage -ImagePath $path -StorageType {storage} -PassThru;",
        "$ErrorActionPreference = 'Continue';",
        "for ($i = 0; $i -lt 60; $i++) {",
        f"{volumes};",
        "$letters = @($vols | Where-Object { $_.DriveLetter -and [int][char]$_.DriveLetter -ge 65 } | "
        "ForEach-Object { [string]$_.DriveLetter });",
        f"if ($letters.Count) {{ Write-Output ('{_MARKER}' + $letters[0]); exit 0 }};",
        "Start-Sleep -Milliseconds 250; $img = Get-DiskImage -ImagePath $path };",
        "Write-Output 'ADAPT_NO_DRIVE: the image was attached but its volume got no drive letter'; exit 2",
    ])


def parse_drive(output: str) -> str:
    """Drive root ("E:\\\\") from the output of :func:`mount_script` ("" when there is none)."""
    for line in (output or "").splitlines():
        line = line.strip()
        if line.startswith(_MARKER) and len(line) > len(_MARKER) and line[len(_MARKER)].isalpha():
            return line[len(_MARKER)].upper() + ":\\"
    return ""


def mount(path: str, timeout: float = 90) -> tuple[str, str]:
    """Mount the disk image ``path``; returns ``(drive root, image path)``. Raises :class:`DiskImageError`."""
    if sys.platform != "win32":
        raise DiskImageError("disk images can only be mounted on Windows")
    path = os.path.abspath(path)
    if not os.path.isfile(path):
        raise DiskImageError(f"{path} does not exist")
    kind = image_kind(path) or "iso"
    problems: list[str] = []
    try:
        res = run_powershell(mount_script(path, kind), timeout=timeout)
        drive = parse_drive(res.stdout)
        if drive:
            log.info("Mounted %s as %s", path, drive)
            return drive, path
        problems.append("Mount-DiskImage: " + (_first_line(res.stderr) or _first_line(res.stdout)
                                               or ("timed out" if res.timed_out else "no drive letter")))
    except Exception as exc:  # pragma: no cover - PowerShell missing
        problems.append(f"Mount-DiskImage: {exc}")
    # what a double-click does: the shell's "mount" verb, then look for the new drive
    try:
        from adapt.core.executor import shell_execute

        before = drive_letters()
        shell_execute(path, verb="mount")
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            new = sorted(drive_letters() - before)
            if new:
                log.info("Mounted %s as %s:\\ (shell verb)", path, new[0])
                return new[0] + ":\\", path
            time.sleep(0.25)
        problems.append("shell mount: no new drive appeared")
    except Exception as exc:
        problems.append(f"shell mount: {exc}")
    dismount(path, quiet=True)                  # attached without a drive letter: detach again
    raise DiskImageError("; ".join(problems) + " (mounting may need administrator rights)")


def dismount(image_path: str, timeout: float = 60, quiet: bool = False) -> bool:
    """Eject a mounted image (True on success)."""
    if not image_path or sys.platform != "win32":
        return False
    try:
        res = run_powershell(f"Dismount-DiskImage -ImagePath {_ps_str(os.path.abspath(image_path))} | Out-Null",
                             timeout=timeout)
        if res.ok:
            return True
        if not quiet:
            log.warning("Could not dismount %s: %s", image_path, _first_line(res.stderr))
    except Exception as exc:  # pragma: no cover
        if not quiet:
            log.warning("Could not dismount %s: %s", image_path, exc)
    return False
