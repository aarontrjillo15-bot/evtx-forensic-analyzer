"""Compila EVTX Forensic Analyzer como ejecutable independiente con PyInstaller.

Uso (desde la raíz del repositorio, con el entorno virtual activo):

    pip install pyinstaller
    python tools/build_exe.py            # genera dist/EVTX-Forensic-Analyzer.exe
    python tools/build_exe.py --keep     # conserva build/ para depurar

El script valida los requisitos, ejecuta PyInstaller con ``evtx_analyzer.spec``,
comprueba que el binario se haya generado en ``dist/`` e informa su tamaño y SHA-256
(útil para documentar la herramienta usada en la cadena de custodia).
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = ROOT / "evtx_analyzer.spec"
APP_NAME = "EVTX-Forensic-Analyzer"


def expected_binary(dist: Path = ROOT / "dist", platform: str = sys.platform) -> Path:
    """Ruta del ejecutable que debe producir la compilación en esta plataforma."""
    suffix = ".exe" if platform.startswith("win") else ""
    return dist / f"{APP_NAME}{suffix}"


def check_requirements() -> list[str]:
    """Problemas que impedirían compilar (lista vacía si todo está en orden)."""
    problems = []
    if importlib.util.find_spec("PyInstaller") is None:
        problems.append("PyInstaller no está instalado: pip install pyinstaller")
    for module, package in (("Evtx", "python-evtx"), ("lxml", "lxml"),
                            ("customtkinter", "customtkinter"), ("jinja2", "Jinja2"),
                            ("reportlab", "reportlab")):
        if importlib.util.find_spec(module) is None:
            problems.append(f"Falta la dependencia {package}: pip install -r requirements.txt")
    try:
        import tkinter  # noqa: F401
    except ImportError:
        problems.append("Tkinter no está disponible en este Python (instale Tcl/Tk).")
    if not SPEC.is_file():
        problems.append(f"No se encontró {SPEC.name}")
    return problems


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def build(keep: bool = False) -> Path:
    problems = check_requirements()
    if problems:
        raise SystemExit("No se puede compilar:\n  - " + "\n  - ".join(problems))
    target = expected_binary()
    if target.exists():
        target.unlink()
    cmd = [sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean",
           "--distpath", str(ROOT / "dist"), "--workpath", str(ROOT / "build"), str(SPEC)]
    print("Ejecutando:", " ".join(cmd), flush=True)
    result = subprocess.run(cmd, cwd=ROOT)
    if result.returncode != 0:
        raise SystemExit(f"PyInstaller terminó con código {result.returncode}.")
    if not target.is_file() or target.stat().st_size == 0:
        raise SystemExit(f"La compilación no generó {target.relative_to(ROOT)}.")
    if not keep:
        shutil.rmtree(ROOT / "build", ignore_errors=True)
    size_mb = target.stat().st_size / (1024 * 1024)
    print(f"\nEjecutable generado: {target.relative_to(ROOT)} ({size_mb:.1f} MB)")
    print(f"SHA-256: {sha256(target)}")
    return target


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Compila el ejecutable con PyInstaller.")
    parser.add_argument("--keep", action="store_true", help="conservar la carpeta build/")
    build(parser.parse_args(argv).keep)
    return 0


if __name__ == "__main__":
    sys.exit(main())
