# -*- mode: python ; coding: utf-8 -*-
"""Especificación de PyInstaller para EVTX Forensic Analyzer.

Genera un ejecutable único y sin consola (``EVTX-Forensic-Analyzer.exe`` en Windows):

    pip install pyinstaller
    python tools/build_exe.py          # o: pyinstaller --noconfirm --clean evtx_analyzer.spec

Incluye las plantillas del informe, los temas y recursos de CustomTkinter, la librería
nativa de tkinterdnd2 (arrastrar y soltar), los metadatos de las dependencias (el informe
cita sus versiones) y las bibliotecas Tcl/Tk (tcl8.6 y tk8.6) que necesita Tkinter.
"""

from pathlib import Path

from PyInstaller.utils.hooks import (collect_data_files, collect_dynamic_libs,
                                     collect_submodules, copy_metadata)

ROOT = Path(SPECPATH)                        # noqa: F821 (lo define PyInstaller)
APP_NAME = "EVTX-Forensic-Analyzer"

datas = [
    (str(ROOT / "evtx_analyzer" / "reporting" / "templates"), "evtx_analyzer/reporting/templates"),
]
assets = ROOT / "assets"
if assets.is_dir():
    datas.append((str(assets), "assets"))

# Temas JSON, fuentes e iconos de CustomTkinter.
datas += collect_data_files("customtkinter")
# Fuentes y recursos de ReportLab (generación del PDF).
datas += collect_data_files("reportlab")

binaries = []
hiddenimports = collect_submodules("evtx_analyzer") + [
    "tkinter", "tkinter.filedialog", "tkinter.messagebox", "_tkinter",
    "lxml.etree", "lxml._elementpath", "Evtx", "Evtx.Evtx", "Evtx.Views",
    "jinja2", "reportlab.graphics.barcode.common",
]

# tkinterdnd2 es opcional: si está instalado se incluye su biblioteca nativa (tkdnd).
try:
    datas += collect_data_files("tkinterdnd2")
    binaries += collect_dynamic_libs("tkinterdnd2")
    hiddenimports.append("tkinterdnd2")
except Exception:  # pragma: no cover - dependencia opcional ausente
    pass

# Metadatos: importlib.metadata.version() se usa para documentar versiones en el informe.
for dist in ("python-evtx", "lxml", "customtkinter", "Jinja2", "reportlab", "tkinterdnd2"):
    try:
        datas += copy_metadata(dist)
    except Exception:  # pragma: no cover - paquete opcional no instalado
        pass

icon = ROOT / "assets" / "icon.ico"

a = Analysis(  # noqa: F821
    [str(ROOT / "main.py")],
    pathex=[str(ROOT)],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    runtime_hooks=[],
    # Tcl/Tk (tcl8.6, tk8.6) los embebe el hook estándar de tkinter de PyInstaller en
    # _tcl_data/_tk_data; por eso tkinter no debe excluirse.
    excludes=["pytest", "matplotlib", "pandas", "numpy", "IPython", "PyQt5", "PySide6"],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)  # noqa: F821

exe = EXE(  # noqa: F821
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name=APP_NAME,
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,                 # UPX suele provocar falsos positivos de antivirus
    runtime_tmpdir=None,
    console=False,             # --noconsole: aplicación de escritorio
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=str(icon) if icon.is_file() else None,
)
