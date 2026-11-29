"""Compila EVTX Forensic Analyzer como aplicación portable con PyInstaller (``--onedir``).

Uso (desde la raíz del repositorio, con el entorno virtual activo):

    pip install pyinstaller
    python tools/build_exe.py            # genera dist/EVTX-Forensic-Analyzer/
    python tools/build_exe.py --keep     # conserva build/ para depurar

Resultado::

    dist/EVTX-Forensic-Analyzer/
        iniciar.bat                      lanzador recomendado en Windows (quita la marca de la web)
        EVTX-Forensic-Analyzer.exe       ejecutable principal (sin consola)
        _internal/                       dependencias: Python, .pyd/.dll, Tcl/Tk, plantillas
        README.txt                       uso rápido y aviso de integridad forense
        LICENSE.txt                      licencia MIT
        SHA256SUMS.txt                   SHA-256 de todos los archivos de la carpeta

La carpeta completa es la unidad de distribución: el ejecutable no funciona separado de
``_internal``. Al no extraer nada en %TEMP%, Smart App Control de Windows 11 no bloquea la
carga de los módulos. ``SHA256SUMS.txt`` permite verificar la integridad de cada archivo
(``Get-FileHash`` en PowerShell o ``sha256sum -c`` en Linux).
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
SUMS_NAME = "SHA256SUMS.txt"
LAUNCHER = ROOT / "packaging" / "windows" / "iniciar.bat"
QUICK_README = ROOT / "packaging" / "windows" / "README.txt"
LICENSE = ROOT / "LICENSE"
# Archivos que se copian a la raíz de la carpeta portable: (origen, nombre en la carpeta).
ROOT_FILES = ((LAUNCHER, "iniciar.bat"), (QUICK_README, "README.txt"), (LICENSE, "LICENSE.txt"))


def app_dir(dist: Path = ROOT / "dist") -> Path:
    """Carpeta portable generada por PyInstaller (``--onedir``)."""
    return dist / APP_NAME


def expected_binary(dist: Path = ROOT / "dist", platform: str = sys.platform) -> Path:
    """Ejecutable principal dentro de la carpeta portable en esta plataforma."""
    suffix = ".exe" if platform.startswith("win") else ""
    return app_dir(dist) / f"{APP_NAME}{suffix}"


def check_requirements() -> list[str]:
    """Problemas que impedirían compilar (lista vacía si todo está en orden)."""
    problems = []
    if importlib.util.find_spec("PyInstaller") is None:
        problems.append("PyInstaller no está instalado: pip install pyinstaller")
    for module, package in (("Evtx", "python-evtx"), ("lxml", "lxml"),
                            ("customtkinter", "customtkinter"), ("jinja2", "Jinja2"),
                            ("reportlab", "reportlab"), ("PIL", "Pillow")):
        if importlib.util.find_spec(module) is None:
            problems.append(f"Falta la dependencia {package}: pip install -r requirements.txt")
    try:
        import tkinter  # noqa: F401
    except ImportError:
        problems.append("Tkinter no está disponible en este Python (instale Tcl/Tk).")
    if not (ROOT / "evtx_analyzer" / "assets" / "app.ico").is_file():
        problems.append("Faltan los recursos gráficos: python tools/build_assets.py")
    if not SPEC.is_file():
        problems.append(f"No se encontró {SPEC.name}")
    for source, _ in ROOT_FILES:
        if not source.is_file():
            problems.append(f"No se encontró {source.relative_to(ROOT)}")
    return problems


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def write_manifest(folder: Path) -> Path:
    """Escribe SHA256SUMS.txt con el hash de cada archivo de la carpeta (rutas relativas).

    Las líneas se ordenan por la ruta relativa en formato POSIX, comparada como texto
    (sensible a mayúsculas), para que el manifiesto sea idéntico en Windows y en Linux:
    ``sorted()`` sobre objetos ``Path`` no sirve, porque ``WindowsPath`` compara sin
    distinguir mayúsculas y minúsculas.
    """
    target = folder / SUMS_NAME
    files = {p.relative_to(folder).as_posix(): p
             for p in folder.rglob("*") if p.is_file() and p != target}
    lines = [f"{sha256(files[rel])}  {rel}" for rel in sorted(files)]
    target.write_text("\n".join(lines) + "\n", encoding="ascii", newline="\n")
    return target


def verify_output(folder: Path, binary: Path) -> None:
    """Comprueba que la carpeta portable tenga el ejecutable y su directorio _internal."""
    if not binary.is_file() or binary.stat().st_size == 0:
        raise SystemExit(f"La compilación no generó {binary}.")
    internal = folder / "_internal"
    if not internal.is_dir() or not any(internal.iterdir()):
        raise SystemExit(f"Falta el directorio de dependencias {internal}.")
    templates = internal / "evtx_analyzer" / "reporting" / "templates"
    if not any(templates.glob("*.j2")):
        raise SystemExit("Las plantillas del informe no se incluyeron en _internal/.")
    assets = internal / "evtx_analyzer" / "assets"
    missing = [n for n in ("app.ico", "logo_light.png", "logo_dark.png",
                           "emblem_light.png", "emblem_dark.png")
               if not (assets / n).is_file()]
    if missing:
        raise SystemExit(f"Faltan recursos gráficos en _internal/: {', '.join(missing)}.")


def add_root_files(folder: Path, files=ROOT_FILES) -> list[Path]:
    """Copia a la raíz de la carpeta portable el lanzador, el README y la licencia.

    Se copian byte a byte para conservar los saltos de línea CRLF que exige cmd.exe.
    Debe llamarse antes de ``write_manifest`` para que el manifiesto los incluya.
    """
    copied = []
    for source, name in files:
        if not source.is_file():
            raise SystemExit(f"No se encontró {source}.")
        target = folder / name
        shutil.copyfile(source, target)
        copied.append(target)
    return copied


def build(keep: bool = False) -> Path:
    problems = check_requirements()
    if problems:
        raise SystemExit("No se puede compilar:\n  - " + "\n  - ".join(problems))
    folder, binary = app_dir(), expected_binary()
    if folder.exists():
        shutil.rmtree(folder)
    stale = ROOT / "dist" / binary.name          # ejecutable de una compilación --onefile previa
    if stale.is_file():
        stale.unlink()
    cmd = [sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean",
           "--distpath", str(ROOT / "dist"), "--workpath", str(ROOT / "build"), str(SPEC)]
    print("Ejecutando:", " ".join(cmd), flush=True)
    result = subprocess.run(cmd, cwd=ROOT)
    if result.returncode != 0:
        raise SystemExit(f"PyInstaller terminó con código {result.returncode}.")
    verify_output(folder, binary)
    add_root_files(folder)
    manifest = write_manifest(folder)          # incluye iniciar.bat, README.txt y LICENSE.txt
    if not keep:
        shutil.rmtree(ROOT / "build", ignore_errors=True)
    files = [p for p in folder.rglob("*") if p.is_file()]
    size_mb = sum(p.stat().st_size for p in files) / (1024 * 1024)
    print(f"\nAplicación portable: {folder.relative_to(ROOT)}/ ({len(files)} archivos, "
          f"{size_mb:.1f} MB)")
    print(f"Ejecutable: {binary.relative_to(ROOT)}")
    print(f"Lanzador recomendado (Windows): {(folder / "iniciar.bat").relative_to(ROOT)}")
    print(f"SHA-256 del ejecutable: {sha256(binary)}")
    print(f"Manifiesto de integridad: {manifest.relative_to(ROOT)}")
    return folder


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Compila la aplicación portable con PyInstaller.")
    parser.add_argument("--keep", action="store_true", help="conservar la carpeta build/")
    build(parser.parse_args(argv).keep)
    return 0


if __name__ == "__main__":
    sys.exit(main())
