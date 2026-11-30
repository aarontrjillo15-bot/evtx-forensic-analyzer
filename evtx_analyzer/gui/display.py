"""Adaptación de la interfaz a pantallas pequeñas (VM, portátiles, Linux X11).

CustomTkinter solo detecta el DPI en Windows; en Linux X11 la escala queda en 1.0 y
una pantalla de 1024x768 (habitual en VirtualBox) no da cabida a la ventana diseñada
para 1440x900: el texto se percibe sobredimensionado y los diálogos se desbordan.

* ``auto_ui_scale`` reduce la escala en Linux cuando la pantalla es pequeña.
* La variable de entorno ``EVTX_UI_SCALE`` (p. ej. ``0.8`` o ``1.25``) la fija a mano
  en cualquier sistema operativo.
* ``fit_size`` limita el tamaño de una ventana a la fracción visible de la pantalla.
"""

from __future__ import annotations

import os
import sys
from typing import Mapping, Optional

import customtkinter as ctk

ENV_VAR = "EVTX_UI_SCALE"
MIN_SCALE, MAX_SCALE = 0.6, 2.0
# Pantalla de referencia a partir de la cual no se reduce la escala.
REFERENCE_W, REFERENCE_H = 1200, 800
AUTO_FLOOR = 0.75


def _env_scale(environ: Mapping[str, str]) -> Optional[float]:
    raw = (environ.get(ENV_VAR) or "").strip().replace(",", ".")
    if not raw:
        return None
    try:
        value = float(raw)
    except ValueError:
        return None
    return min(max(value, MIN_SCALE), MAX_SCALE) if value > 0 else None


def auto_ui_scale(screen_w: int, screen_h: int, platform: str = sys.platform,
                  environ: Optional[Mapping[str, str]] = None) -> float:
    """Escala recomendada para la interfaz según la pantalla y el sistema operativo."""
    forced = _env_scale(os.environ if environ is None else environ)
    if forced is not None:
        return forced
    if not platform.startswith("linux") or screen_w <= 0 or screen_h <= 0:
        return 1.0  # Windows ya escala por DPI; macOS escala solo.
    scale = min(1.0, screen_w / REFERENCE_W, screen_h / REFERENCE_H)
    scale = max(AUTO_FLOOR, int(scale * 20) / 20)  # múltiplos de 0.05 hacia abajo
    return round(scale, 2)


def apply_ui_scale(root) -> float:
    """Aplica la escala recomendada a CustomTkinter (llamar antes de crear widgets)."""
    scale = auto_ui_scale(root.winfo_screenwidth(), root.winfo_screenheight())
    # Siempre se fija (también 1.0): la escala de CTk es global al proceso.
    ctk.set_widget_scaling(scale)
    ctk.set_window_scaling(scale)
    return scale


def window_scaling(window) -> float:
    try:
        return float(ctk.ScalingTracker.get_window_scaling(window))
    except Exception:
        return 1.0


def fit_size(window, width: int, height: int, max_w: float = 0.95,
             max_h: float = 0.85) -> tuple[int, int]:
    """(ancho, alto) en unidades de CustomTkinter que caben en la pantalla.

    ``max_w``/``max_h`` son fracciones de la pantalla. El resultado se expresa en las
    mismas unidades que ``geometry()`` de CTk, que multiplica por la escala de ventana.
    """
    factor = window_scaling(window) or 1.0
    screen_w = window.winfo_screenwidth() / factor
    screen_h = window.winfo_screenheight() / factor
    return int(min(width, screen_w * max_w)), int(min(height, screen_h * max_h))
