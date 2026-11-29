# -*- mode: python ; coding: utf-8 -*-
"""Especificación de PyInstaller para EVTX Forensic Analyzer.

Genera una aplicación portable en modo carpeta (``--onedir``), sin consola:

    dist/EVTX-Forensic-Analyzer/
        EVTX-Forensic-Analyzer.exe     ejecutable principal
        _internal/                     Python, librerías (.pyd/.dll), Tcl/Tk y recursos

A diferencia de ``--onefile``, nada se extrae a %TEMP% al arrancar: todos los módulos se
cargan desde la propia carpeta, lo que evita que el Control de aplicaciones inteligente
(Smart App Control) de Windows 11 bloquee los .pyd/.dll extraídos. La carpeta completa es
la unidad de distribución (se publica comprimida en un .zip):

    pip install pyinstaller
    python tools/build_exe.py          # o: pyinstaller --noconfirm --clean evtx_analyzer.spec

Incluye las plantillas del informe, los recursos gráficos (ícono y logo, en
evtx_analyzer/assets; equivale a --add-data y --icon=evtx_analyzer/assets/app.ico), los temas y recursos de CustomTkinter, la librería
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
# Recursos gráficos generados por tools/build_assets.py (las imágenes fuente no se incluyen).
# En el binario se localizan bajo sys._MEIPASS (ver evtx_analyzer/assets/__init__.py).
ASSETS = ROOT / "evtx_analyzer" / "assets"
for asset in sorted(ASSETS.glob("*")):
    if asset.suffix in (".png", ".ico"):
        datas.append((str(asset), "evtx_analyzer/assets"))

# Temas JSON, fuentes e iconos de CustomTkinter.
datas += collect_data_files("customtkinter")
# Fuentes y recursos de ReportLab (generación del PDF).
datas += collect_data_files("reportlab")

binaries = []
hiddenimports = collect_submodules("evtx_analyzer") + [
    "tkinter", "tkinter.filedialog", "tkinter.messagebox", "_tkinter",
    "lxml.etree", "lxml._elementpath", "Evtx", "Evtx.Evtx", "Evtx.Views",
    "jinja2", "reportlab.graphics.barcode.common",
    # CTkImage (logo de la barra lateral) usa PIL.ImageTk, que carga _tkinter_finder en tiempo
    # de ejecución: sin él, el binario falla al crear la ventana.
    "PIL.ImageTk", "PIL._tkinter_finder",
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

icon = ASSETS / "app.ico"                   # --icon: ícono del ejecutable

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
    [],
    exclude_binaries=True,     # --onedir: binarios y datos van a _internal/ (COLLECT)
    name=APP_NAME,
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,                 # UPX suele provocar falsos positivos de antivirus
    console=False,             # --noconsole: aplicación de escritorio
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=str(icon) if icon.is_file() else None,
)

coll = COLLECT(  # noqa: F821
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name=APP_NAME,             # dist/EVTX-Forensic-Analyzer/
)
