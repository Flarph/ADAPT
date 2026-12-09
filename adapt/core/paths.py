"""Filesystem locations used by ADAPT.

ADAPT can run from source (``python -m adapt``) or as a PyInstaller-frozen
executable. These helpers hide the differences:

* ``base_dir()``      - folder that contains ADAPT.exe (or the project root
                        when running from source). Extension folders such as
                        ``plugins``, ``signatures`` and ``tools.d`` live here
                        so features can be added without rebuilding the exe.
* ``resource_dir()``  - read-only bundled resources (templates, default
                        config, Ghidra scripts, Frida agent, ...).
* ``user_data_dir()`` - per-user writable folder (``%APPDATA%\\ADAPT``).
"""

from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

import adapt

APP_DIR_NAME = "ADAPT"


def is_frozen() -> bool:
    """True when running from a PyInstaller bundle."""
    return bool(getattr(sys, "frozen", False))


def base_dir() -> Path:
    """Directory containing the executable (frozen) or the project root (source)."""
    if is_frozen():
        return Path(sys.executable).resolve().parent
    return Path(adapt.__file__).resolve().parent.parent


def package_dir() -> Path:
    return Path(adapt.__file__).resolve().parent


def resource_dir() -> Path:
    """Bundled, read-only resources."""
    if is_frozen():
        meipass = getattr(sys, "_MEIPASS", None)
        if meipass:
            candidate = Path(meipass) / "adapt" / "resources"
            if candidate.exists():
                return candidate
    return package_dir() / "resources"


def resource(*parts: str) -> Path:
    return resource_dir().joinpath(*parts)


def user_data_dir() -> Path:
    if sys.platform == "win32":
        root = os.environ.get("APPDATA") or str(Path.home() / "AppData" / "Roaming")
        path = Path(root) / APP_DIR_NAME
    elif sys.platform == "darwin":
        path = Path.home() / "Library" / "Application Support" / APP_DIR_NAME
    else:
        root = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
        path = Path(root) / APP_DIR_NAME
    try:
        path.mkdir(parents=True, exist_ok=True)
    except OSError:
        path = Path(tempfile.gettempdir()) / APP_DIR_NAME
        path.mkdir(parents=True, exist_ok=True)
    return path


def is_writable(directory: Path) -> bool:
    try:
        directory.mkdir(parents=True, exist_ok=True)
        probe = directory / f".adapt_write_test_{os.getpid()}"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink()
        return True
    except OSError:
        return False


def config_file() -> Path:
    """User configuration file.

    Portable mode (config next to the exe) is used when the base directory is
    writable; otherwise the per-user AppData location is used.
    """
    env = os.environ.get("ADAPT_CONFIG")
    if env:
        return Path(env)
    portable = base_dir() / "config.yaml"
    if portable.exists() or is_writable(base_dir()):
        return portable
    return user_data_dir() / "config.yaml"


def default_output_dir(create: bool = True) -> Path:
    """Default report folder: ``<base>\\reports`` if writable, else ``Documents\\ADAPT Reports``.

    ``create=False`` has no side effects (nothing is created) and is meant for display.
    """
    candidate = base_dir() / "reports"
    if create:
        if is_writable(candidate):
            return candidate
    else:
        probe = candidate if candidate.exists() else base_dir()
        if probe.exists() and os.access(probe, os.W_OK):
            return candidate
    docs = Path.home() / "Documents" / "ADAPT Reports"
    if create:
        docs.mkdir(parents=True, exist_ok=True)
    return docs


def _extension_dirs(name: str, include_bundled: bool) -> list[Path]:
    dirs: list[Path] = []
    if include_bundled:
        dirs.append(resource(name))
    dirs.append(base_dir() / name)
    dirs.append(user_data_dir() / name)
    # de-duplicate while preserving order
    seen: set[str] = set()
    result = []
    for d in dirs:
        key = str(d.resolve()).lower() if d.exists() else str(d).lower()
        if key not in seen:
            seen.add(key)
            result.append(d)
    return result


def plugin_dirs() -> list[Path]:
    """Folders scanned for external (drop-in) Python plugins."""
    return _extension_dirs("plugins", include_bundled=False)


def signature_dirs() -> list[Path]:
    """Folders scanned for YAML behaviour signatures."""
    return _extension_dirs("signatures", include_bundled=True)


def tool_definition_dirs() -> list[Path]:
    """Folders scanned for JSON external-tool definitions (tools.d)."""
    return _extension_dirs("tools.d", include_bundled=True)


def yara_rule_dirs() -> list[Path]:
    """Folders scanned for third-party YARA rules used by the YARA scanner."""
    return _extension_dirs("yara_rules", include_bundled=True)
