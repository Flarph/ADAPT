#!/usr/bin/env python3
"""Cross-platform build script for ADAPT (macOS, Linux, and Windows).

Pure-Python equivalent of ``build.ps1`` using PyInstaller. Produces a
self-contained ``dist/ADAPT`` folder containing both ``ADAPT`` (GUI) and
``adapt-cli`` (CLI) sharing ``_internal``, along with the drop-in extension
folders (``plugins``, ``signatures``, ``yara_rules``, ``tools.d``).

Usage:
    python3 build.py                  # build using current Python / .venv
    python3 build.py --setup          # create .venv and install requirements
    python3 build.py --archive        # also create a platform .tar.gz / .zip
    python3 build.py --no-clean       # reuse PyInstaller cache
"""

from __future__ import annotations

import argparse
import os
import platform
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def _step(msg: str) -> None:
    print(f"==> {msg}", flush=True)


def _run(cmd: list[str], cwd: Path = ROOT, env: dict[str, str] | None = None) -> None:
    _step("Running: " + " ".join(cmd))
    subprocess.run(cmd, cwd=str(cwd), env=env, check=True)


def _copy_tree(src: Path, dst: Path) -> None:
    if not src.exists():
        return
    dst.mkdir(parents=True, exist_ok=True)
    for item in src.rglob("*"):
        rel = item.relative_to(src)
        if "__pycache__" in rel.parts or item.suffix == ".pyc":
            continue
        target = dst / rel
        if item.is_dir():
            target.mkdir(parents=True, exist_ok=True)
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(item, target)


def _platform_tag() -> str:
    sys_name = {"darwin": "macos", "linux": "linux", "win32": "win"}.get(
        sys.platform, sys.platform
    )
    machine = platform.machine().lower()
    arch_map = {
        "x86_64": "x64",
        "amd64": "x64",
        "aarch64": "arm64",
        "arm64": "arm64",
    }
    arch = arch_map.get(machine, machine)
    return f"{sys_name}-{arch}"


def _venv_python(venv_dir: Path) -> Path:
    if sys.platform == "win32":
        return venv_dir / "Scripts" / "python.exe"
    return venv_dir / "bin" / "python"


def _dir_size_mb(path: Path) -> float:
    total = sum(p.stat().st_size for p in path.rglob("*") if p.is_file())
    return total / (1024 * 1024)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build ADAPT binaries with PyInstaller.")
    parser.add_argument("--setup", action="store_true", help="Create .venv and install requirements.txt")
    parser.add_argument("--python", default="", help="Python interpreter to use (defaults to .venv or sys.executable)")
    parser.add_argument("--test", action="store_true", help="Run unit tests before building")
    parser.add_argument("--archive", action="store_true", help="Create a .tar.gz (macOS/Linux) or .zip (Windows)")
    parser.add_argument("--no-clean", action="store_true", help="Keep PyInstaller cache for faster rebuilds")
    parser.add_argument("--out-dir", default="", help="Destination folder (default: ./dist/ADAPT)")
    args = parser.parse_args(argv)

    venv_dir = ROOT / ".venv"
    if args.python:
        python_exe = Path(args.python).resolve()
    elif args.setup or _venv_python(venv_dir).exists():
        python_exe = _venv_python(venv_dir)
    else:
        python_exe = Path(sys.executable)

    if args.setup:
        if not python_exe.exists():
            _step(f"Creating virtual environment in {venv_dir}")
            _run([sys.executable, "-m", "venv", str(venv_dir)])
        _run([str(python_exe), "-m", "pip", "install", "--upgrade", "pip"])
        _run([str(python_exe), "-m", "pip", "install", "-r", str(ROOT / "requirements.txt")])

    version = subprocess.check_output(
        [str(python_exe), "-c", "import adapt; print(adapt.__version__)"],
        cwd=str(ROOT),
        text=True,
    ).strip()
    tag = _platform_tag()
    _step(f"Building ADAPT {version} for {tag} using {python_exe}")

    if args.test:
        _run([str(python_exe), str(ROOT / "tests" / "run_all.py")])

    build_root = Path(tempfile.gettempdir()) / f"adapt_build_{tag}"
    work_path = build_root / "work"
    dist_path = build_root / "dist"
    if dist_path.exists():
        shutil.rmtree(dist_path)

    pi_args = [
        str(python_exe),
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--workpath",
        str(work_path),
        "--distpath",
        str(dist_path),
    ]
    if not args.no_clean:
        pi_args.append("--clean")
    pi_args.append(str(ROOT / "adapt.spec"))

    plugin_index = ROOT / "adapt" / "plugins" / "_index.py"
    pi_env = os.environ.copy()
    pi_env.setdefault("PYINSTALLER_CONFIG_DIR", str(build_root / "pyinstaller_cache"))
    try:
        _run(pi_args, env=pi_env)
    finally:
        if plugin_index.exists():
            plugin_index.unlink()

    exe_ext = ".exe" if sys.platform == "win32" else ""
    built = dist_path / "ADAPT"
    gui_bin = built / f"ADAPT{exe_ext}"
    cli_bin = built / f"adapt-cli{exe_ext}"
    if not gui_bin.exists() or not cli_bin.exists():
        raise RuntimeError(f"PyInstaller did not produce expected binaries in {built}")

    _step("Adding drop-in extension folders and documentation")
    for folder in ("plugins", "signatures", "yara_rules", "tools.d"):
        _copy_tree(ROOT / folder, built / folder)
    _copy_tree(ROOT / "docs", built / "docs")
    for filename in ("README.md", "requirements.txt"):
        src = ROOT / filename
        if src.exists():
            shutil.copy2(src, built / filename)
    default_cfg = ROOT / "adapt" / "resources" / "default_config.yaml"
    if default_cfg.exists():
        shutil.copy2(default_cfg, built / "config.example.yaml")
    samples = ROOT / "tests" / "make_test_samples.py"
    if samples.exists():
        (built / "tools").mkdir(parents=True, exist_ok=True)
        shutil.copy2(samples, built / "tools" / "make_test_samples.py")

    _step(f"Smoke-testing {cli_bin.name}")
    _run([str(cli_bin), "--version"], cwd=built)
    _run([str(cli_bin), "plugins"], cwd=built)

    out_dir = Path(args.out_dir).resolve() if args.out_dir else (ROOT / "dist" / f"ADAPT-{tag}")
    _step(f"Copying build to {out_dir}")
    if out_dir.exists():
        for entry in out_dir.iterdir():
            if entry.name in ("reports", "config.yaml"):
                continue
            if entry.is_dir():
                shutil.rmtree(entry)
            else:
                entry.unlink()
    out_dir.mkdir(parents=True, exist_ok=True)
    shutil.copytree(built, out_dir, dirs_exist_ok=True)

    if args.archive:
        archive_base = out_dir.parent / f"ADAPT-{version}-{tag}"
        if sys.platform == "win32":
            archive_path = archive_base.with_suffix(".zip")
            _step(f"Creating {archive_path}")
            with zipfile.ZipFile(archive_path, "w", zipfile.ZIP_DEFLATED) as zf:
                for p in sorted(out_dir.rglob("*")):
                    if p.is_file():
                        zf.write(p, Path("ADAPT") / p.relative_to(out_dir))
        else:
            archive_path = Path(f"{archive_base}.tar.gz")
            _step(f"Creating {archive_path}")
            with tarfile.open(archive_path, "w:gz") as tf:
                tf.add(out_dir, arcname="ADAPT")

    if not args.no_clean and build_root.exists():
        shutil.rmtree(build_root, ignore_errors=True)

    _step(f"Done: {out_dir} ({_dir_size_mb(out_dir):.0f} MB)")
    print(f"    GUI : {out_dir / f'ADAPT{exe_ext}'}")
    print(f"    CLI : {out_dir / f'adapt-cli{exe_ext}'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
