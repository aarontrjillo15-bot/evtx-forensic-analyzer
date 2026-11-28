"""Tema visual de la aplicación (modo oscuro y modo claro).

Paleta inspirada en consolas SOC: en oscuro, fondo grafito y superficies
elevadas; en claro, fondo gris muy suave con tarjetas blancas y texto casi
negro. Un único acento azul. La severidad usa colores semánticos consistentes en toda la
interfaz (badges, barras, tarjetas e informe):

    Crítico  rojo    | Alto  naranja | Medio  ámbar | Bajo  azul | Informativo  verde azulado
"""

from __future__ import annotations

from ..core.models import Severity

# Cada color es un par (modo claro, modo oscuro): CustomTkinter elige el valor
# según ``set_appearance_mode``. Para Canvas y ttk se resuelve con ``c()``.
Color = tuple[str, str]

# --- superficies -------------------------------------------------------------
BG: Color = ("#f4f6f9", "#0f1115")            # fondo de la ventana
SIDEBAR: Color = ("#ffffff", "#14171c")
SURFACE: Color = ("#ffffff", "#181b21")       # tarjetas
SURFACE_ALT: Color = ("#f1f3f7", "#1e222a")   # tarjetas anidadas / inputs
SURFACE_HOVER: Color = ("#e6eaf0", "#252a33")
ROW_ALT: Color = ("#f7f9fc", "#1a1d23")       # filas alternas de tablas
BORDER: Color = ("#dde2ea", "#2a2f39")
DIVIDER: Color = ("#e8ecf2", "#23272f")

# --- texto ---------------------------------------------------------------------
TEXT: Color = ("#111827", "#e6e8eb")
TEXT_MUTED: Color = ("#4b5563", "#9aa3ae")
TEXT_FAINT: Color = ("#6b7280", "#6b7480")
CODE_TEXT: Color = ("#1f2937", "#c9d1d9")
ON_ACCENT = "#ffffff"

# --- acentos --------------------------------------------------------------------
ACCENT: Color = ("#2563eb", "#3b82f6")
ACCENT_HOVER: Color = ("#1d4ed8", "#2f6bd0")
ACCENT_SOFT: Color = ("#dbeafe", "#1c2a40")
# Controles segmentados: CTk usa un único color de texto, así que en modo claro el
# segmento activo es azul suave (texto oscuro) y en oscuro azul sólido (texto blanco).
SEG_SELECTED: Color = ("#cfe0fd", "#3b82f6")
SEG_SELECTED_HOVER: Color = ("#bcd3fb", "#2f6bd0")
SEG_TEXT: Color = ("#0b3a8c", "#e6edf3")
SUCCESS: Color = ("#15803d", "#22c55e")
SUCCESS_SOFT: Color = ("#dcfce7", "#13291c")
WARNING: Color = ("#b45309", "#f59e0b")
WARNING_SOFT: Color = ("#fef3c7", "#2c2312")
DANGER: Color = ("#dc2626", "#ef4444")
DANGER_SOFT: Color = ("#fee2e2", "#2e1517")
PURPLE: Color = ("#7c3aed", "#a855f7")
MITRE_BG: Color = ("#f3e8ff", "#1f1830")
MITRE_CODE: Color = ("#6b21a8", "#c084fc")
MITRE_NAME: Color = ("#7e22ce", "#d8b4fe")

# Severidad: tonos más oscuros en modo claro para mantener contraste sobre blanco.
SEVERITY_COLORS: dict[Severity, Color] = {
    Severity.CRITICAL: ("#dc2626", "#ef4444"),
    Severity.HIGH: ("#c2410c", "#f97316"),
    Severity.MEDIUM: ("#b45309", "#f59e0b"),
    Severity.LOW: ("#2563eb", "#3b82f6"),
    Severity.INFO: ("#0f766e", "#14b8a6"),
}
SEVERITY_SOFT: dict[Severity, Color] = {
    Severity.CRITICAL: ("#fee2e2", "#2e1517"),
    Severity.HIGH: ("#ffedd5", "#2e1d12"),
    Severity.MEDIUM: ("#fef3c7", "#2c2312"),
    Severity.LOW: ("#dbeafe", "#15223a"),
    Severity.INFO: ("#ccfbf1", "#10282a"),
}

CATEGORY_COLORS: list[Color] = [
    ("#2563eb", "#3b82f6"), ("#7c3aed", "#a855f7"), ("#0d9488", "#14b8a6"),
    ("#d97706", "#f59e0b"), ("#dc2626", "#ef4444"), ("#16a34a", "#22c55e"),
    ("#db2777", "#ec4899"), ("#475569", "#64748b"), ("#0891b2", "#06b6d4"),
    ("#ca8a04", "#eab308")]

MODES = {"dark": "Oscuro", "light": "Claro"}


def is_dark() -> bool:
    import customtkinter as ctk
    return ctk.get_appearance_mode().lower() == "dark"


def c(color) -> str:
    """Resuelve un color (par claro/oscuro o cadena) para Canvas y ttk."""
    if isinstance(color, (tuple, list)):
        return color[1] if is_dark() else color[0]
    return color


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


def severity_color(sev: Severity):
    return SEVERITY_COLORS.get(sev, TEXT_MUTED)
