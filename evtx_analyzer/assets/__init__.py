"""Recursos gráficos de la aplicación (ícono y logo) y su localización segura.

Los archivos se generan con ``python tools/build_assets.py`` a partir de ``source/``.
Cuando la aplicación corre como binario congelado por PyInstaller, los datos se buscan
bajo ``sys._MEIPASS`` (la carpeta ``_internal`` en modo ``--onedir``); en el resto de
casos, junto a este módulo.
"""

from __future__ import annotations

import base64
import sys
from functools import lru_cache
from pathlib import Path

ICON_ICO = "app.ico"
ICON_PNG = "app_icon.png"
LOGO_LIGHT = "logo_light.png"     # trazos oscuros: modo claro e informe pericial
LOGO_DARK = "logo_dark.png"       # trazos claros: modo oscuro
EMBLEM_LIGHT = "emblem_light.png"  # solo el isotipo (barra lateral), modo claro
EMBLEM_DARK = "emblem_dark.png"    # solo el isotipo (barra lateral), modo oscuro


def assets_dir() -> Path:
    """Carpeta de recursos, tanto en el código fuente como en el binario congelado."""
    base = getattr(sys, "_MEIPASS", None)
    if getattr(sys, "frozen", False) and base:
        return Path(base) / "evtx_analyzer" / "assets"
    return Path(__file__).resolve().parent


def asset_path(name: str) -> Path:
    """Ruta de un recurso por su nombre de archivo (sin permitir salir de la carpeta)."""
    if Path(name).name != name:
        raise ValueError(f"Nombre de recurso no válido: {name!r}")
    return assets_dir() / name


@lru_cache(maxsize=None)
def data_uri(name: str) -> str:
    """Recurso PNG como URI ``data:`` para incrustarlo en un HTML autocontenido.

    Devuelve una cadena vacía si el recurso no existe, para no impedir el informe.
    """
    path = asset_path(name)
    if not path.is_file():
        return ""
    return "data:image/png;base64," + base64.b64encode(path.read_bytes()).decode("ascii")
