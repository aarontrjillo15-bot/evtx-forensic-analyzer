"""Tema visual de la aplicación (modo oscuro).

Paleta inspirada en consolas SOC: fondo grafito, superficies elevadas y un
único acento azul. La severidad usa colores semánticos consistentes en toda la
interfaz (badges, barras, tarjetas e informe):

    Crítico  rojo    | Alto  naranja | Medio  ámbar | Bajo  azul | Informativo  verde azulado
"""

from __future__ import annotations

from ..core.models import Severity

# --- superficies -------------------------------------------------------------
BG = "#0f1115"            # fondo de la ventana
SIDEBAR = "#14171c"
SURFACE = "#181b21"       # tarjetas
SURFACE_ALT = "#1e222a"   # tarjetas anidadas / inputs
SURFACE_HOVER = "#252a33"
BORDER = "#2a2f39"
DIVIDER = "#23272f"

# --- texto ---------------------------------------------------------------------
TEXT = "#e6e8eb"
TEXT_MUTED = "#9aa3ae"
TEXT_FAINT = "#6b7480"

# --- acentos --------------------------------------------------------------------
ACCENT = "#3b82f6"
ACCENT_HOVER = "#2f6bd0"
ACCENT_SOFT = "#1c2a40"
SUCCESS = "#22c55e"
SUCCESS_SOFT = "#13291c"
WARNING = "#f59e0b"
DANGER = "#ef4444"
DANGER_SOFT = "#2e1517"

SEVERITY_COLORS: dict[Severity, str] = {
    Severity.CRITICAL: "#ef4444",
    Severity.HIGH: "#f97316",
    Severity.MEDIUM: "#f59e0b",
    Severity.LOW: "#3b82f6",
    Severity.INFO: "#14b8a6",
}
SEVERITY_SOFT: dict[Severity, str] = {
    Severity.CRITICAL: "#2e1517",
    Severity.HIGH: "#2e1d12",
    Severity.MEDIUM: "#2c2312",
    Severity.LOW: "#15223a",
    Severity.INFO: "#10282a",
}

CATEGORY_COLORS = ["#3b82f6", "#a855f7", "#14b8a6", "#f59e0b", "#ef4444",
                   "#22c55e", "#ec4899", "#64748b", "#06b6d4", "#eab308"]

# --- tipografía -----------------------------------------------------------------
_FONT_CANDIDATES = ("Segoe UI Variable Text", "Segoe UI", "Inter", "SF Pro Text",
                    "Helvetica Neue", "Ubuntu", "DejaVu Sans")
_MONO_CANDIDATES = ("Cascadia Mono", "Consolas", "JetBrains Mono", "SF Mono", "Menlo",
                    "DejaVu Sans Mono", "Courier New")
FONT_FAMILY = "TkDefaultFont"
MONO_FAMILY = "TkFixedFont"

RADIUS = 10
PAD = 16


def init_fonts(root) -> None:
    """Elige la mejor tipografía disponible en el sistema (llamar tras crear la ventana)."""
    global FONT_FAMILY, MONO_FAMILY
    from tkinter import font as tkfont
    available = set(tkfont.families(root))
    FONT_FAMILY = next((f for f in _FONT_CANDIDATES if f in available), FONT_FAMILY)
    MONO_FAMILY = next((f for f in _MONO_CANDIDATES if f in available), MONO_FAMILY)


def font(size: int = 13, weight: str = "normal"):
    import customtkinter as ctk
    return ctk.CTkFont(family=FONT_FAMILY, size=size, weight=weight)


def mono(size: int = 12):
    import customtkinter as ctk
    return ctk.CTkFont(family=MONO_FAMILY, size=size)


def severity_color(sev: Severity) -> str:
    return SEVERITY_COLORS.get(sev, TEXT_MUTED)
