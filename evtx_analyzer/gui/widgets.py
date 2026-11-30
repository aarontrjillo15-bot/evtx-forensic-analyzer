"""Componentes visuales reutilizables (tarjetas, KPI, gráficos, diálogos)."""

from __future__ import annotations

import math
import tkinter as tk
import weakref
from tkinter import ttk
from typing import Callable, Iterable, Optional, Sequence

import customtkinter as ctk

from .. import assets
from ..core.models import Severity
from . import theme as T

def emblem_image(height: int, on_accent: bool = False) -> Optional[ctk.CTkImage]:
    """Isotipo de la aplicación (escudo y microscopio) como ``CTkImage``.

    Por defecto alterna entre la variante oscura (modo claro) y la clara (modo oscuro).
    Con ``on_accent`` usa siempre la variante clara, para dibujarlo sobre el azul de acento.
    Devuelve ``None`` si faltan los recursos, para que la interfaz use una alternativa.
    """
    light = assets.asset_path(assets.EMBLEM_LIGHT)
    dark = assets.asset_path(assets.EMBLEM_DARK)
    if on_accent:
        light = dark
    if not (light.is_file() and dark.is_file()):
        return None
    from PIL import Image
    with Image.open(light) as im_light, Image.open(dark) as im_dark:
        im_light.load()
        im_dark.load()
        width = round(im_dark.width * height / im_dark.height)
        return ctk.CTkImage(light_image=im_light.copy(), dark_image=im_dark.copy(),
                            size=(width, height))


# Widgets nativos (Canvas, ttk) que no siguen solos el modo de apariencia.
_CHARTS: "weakref.WeakSet[tk.Canvas]" = weakref.WeakSet()
_TREES: "weakref.WeakSet[ttk.Treeview]" = weakref.WeakSet()


# ---------------------------------------------------------------------------
# Contenedores
# ---------------------------------------------------------------------------

class ScrollableFrame(ctk.CTkScrollableFrame):
    """CTkScrollableFrame con rueda del ratón también en Linux X11.

    En X11 la rueda no genera ``<MouseWheel>`` sino ``<Button-4>``/``<Button-5>``;
    CustomTkinter 5.2.x solo escucha el primero, así que en Linux el contenido no se
    desplazaba con la rueda. Si la versión instalada ya atiende esos botones, no se
    añade nada (evita el doble desplazamiento).
    """

    _native_x11_wheel: Optional[bool] = None  # ¿CTk ya enlaza Button-4/5?
    _STOP = (tk.Text, tk.Listbox, ttk.Treeview, ctk.CTkTextbox)  # se desplazan solos

    def __init__(self, master, **kw):
        super().__init__(master, **kw)
        try:
            if self.tk.call("tk", "windowingsystem") != "x11":
                return
        except tk.TclError:  # pragma: no cover
            return
        root = self._root()
        installed = getattr(root, "_evtx_x11_wheel", False)
        if ScrollableFrame._native_x11_wheel is None and not installed:
            ScrollableFrame._native_x11_wheel = bool(self.bind_all("<Button-4>"))
        if ScrollableFrame._native_x11_wheel:
            return
        self._parent_canvas.configure(yscrollincrement=30)
        self._parent_canvas._evtx_scroll_owner = self  # rueda sobre el área vacía
        if not installed:
            root._evtx_x11_wheel = True
            root.bind_all("<Button-4>", ScrollableFrame._on_x11_wheel, add="+")
            root.bind_all("<Button-5>", ScrollableFrame._on_x11_wheel, add="+")

    @classmethod
    def owner_of(cls, widget) -> Optional["ScrollableFrame"]:
        """Marco desplazable más cercano que contiene a ``widget`` (o None)."""
        while widget is not None and not isinstance(widget, str):
            if isinstance(widget, cls):
                return widget
            owner = getattr(widget, "_evtx_scroll_owner", None)
            if owner is not None:
                return owner
            if isinstance(widget, cls._STOP):
                return None
            widget = getattr(widget, "master", None)
        return None

    @staticmethod
    def _on_x11_wheel(event) -> None:
        frame = ScrollableFrame.owner_of(event.widget)
        if frame is None:
            return
        try:
            canvas = frame._parent_canvas
            if canvas.yview() != (0.0, 1.0):
                canvas.yview_scroll(-1 if event.num == 4 else 1, "units")
        except tk.TclError:
            pass


class Card(ctk.CTkFrame):
    """Superficie elevada con título opcional y acción a la derecha."""

    def __init__(self, master, title: str = "", subtitle: str = "", **kw):
        kw.setdefault("fg_color", T.SURFACE)
        kw.setdefault("corner_radius", T.RADIUS)
        kw.setdefault("border_width", 1)
        kw.setdefault("border_color", T.BORDER)
        super().__init__(master, **kw)
        self.grid_columnconfigure(0, weight=1)
        self.header = None
        if title:
            self.header = ctk.CTkFrame(self, fg_color="transparent")
            self.header.grid(row=0, column=0, sticky="ew", padx=T.PAD, pady=(14, 4))
            self.header.grid_columnconfigure(0, weight=1)
            ctk.CTkLabel(self.header, text=title, font=T.font(14, "bold"),
                         text_color=T.TEXT, anchor="w").grid(row=0, column=0, sticky="w")
            if subtitle:
                ctk.CTkLabel(self.header, text=subtitle, font=T.font(12),
                             text_color=T.TEXT_MUTED, anchor="w").grid(row=1, column=0, sticky="w")
        self.body = ctk.CTkFrame(self, fg_color="transparent")
        self.body.grid(row=1, column=0, sticky="nsew", padx=T.PAD, pady=(6, 14))
        self.grid_rowconfigure(1, weight=1)

    def add_action(self, widget_factory: Callable[[ctk.CTkFrame], tk.Widget]) -> tk.Widget:
        w = widget_factory(self.header)
        w.grid(row=0, column=1, rowspan=2, sticky="e")
        return w


class SectionTitle(ctk.CTkFrame):
    def __init__(self, master, title: str, subtitle: str = ""):
        super().__init__(master, fg_color="transparent")
        ctk.CTkLabel(self, text=title, font=T.font(22, "bold"), text_color=T.TEXT,
                     anchor="w").pack(anchor="w")
        if subtitle:
            ctk.CTkLabel(self, text=subtitle, font=T.font(13), text_color=T.TEXT_MUTED,
                         anchor="w").pack(anchor="w", pady=(2, 0))


class EmptyState(ctk.CTkFrame):
    def __init__(self, master, icon: str, title: str, text: str,
                 action_text: str = "", command: Optional[Callable] = None):
        super().__init__(master, fg_color="transparent")
        ctk.CTkLabel(self, text=icon, font=T.font(44), text_color=T.TEXT_FAINT).pack(pady=(0, 8))
        ctk.CTkLabel(self, text=title, font=T.font(17, "bold"), text_color=T.TEXT).pack()
        ctk.CTkLabel(self, text=text, font=T.font(13), text_color=T.TEXT_MUTED,
                     wraplength=420, justify="center").pack(pady=(6, 14))
        if action_text and command:
            primary_button(self, action_text, command).pack()


# ---------------------------------------------------------------------------
# Botones, badges, campos
# ---------------------------------------------------------------------------

def segmented_style() -> dict:
    """Colores comunes de CTkSegmentedButton / pestañas legibles en ambos modos."""
    return dict(selected_color=T.SEG_SELECTED, selected_hover_color=T.SEG_SELECTED_HOVER,
                unselected_color=T.SURFACE_ALT, unselected_hover_color=T.SURFACE_HOVER,
                fg_color=T.SURFACE_ALT, text_color=T.SEG_TEXT)


def primary_button(master, text: str, command, width: int = 0, **kw) -> ctk.CTkButton:
    return ctk.CTkButton(master, text=text, command=command, height=36, corner_radius=8,
                         fg_color=T.ACCENT, hover_color=T.ACCENT_HOVER,
                         font=T.font(13, "bold"), width=width or 140, **kw)


def ghost_button(master, text: str, command, width: int = 0, **kw) -> ctk.CTkButton:
    return ctk.CTkButton(master, text=text, command=command, height=34, corner_radius=8,
                         fg_color="transparent", hover_color=T.SURFACE_HOVER,
                         border_width=1, border_color=T.BORDER, text_color=T.TEXT,
                         font=T.font(13), width=width or 120, **kw)


class Badge(ctk.CTkLabel):
    def __init__(self, master, text: str, color: T.Color, soft: Optional[T.Color] = None, size: int = 11):
        super().__init__(master, text=f"  {text}  ", font=T.font(size, "bold"),
                         text_color=color, fg_color=soft or T.SURFACE_ALT, corner_radius=6,
                         height=22)


def severity_badge(master, sev: Severity, size: int = 11) -> Badge:
    return Badge(master, sev.label.upper(), T.SEVERITY_COLORS[sev], T.SEVERITY_SOFT[sev], size)


def clear_entry(entry: ctk.CTkEntry) -> None:
    """Vacía un CTkEntry sin borrar su texto de ayuda (placeholder)."""
    if entry.get():
        entry.delete(0, "end")


class LabeledEntry(ctk.CTkFrame):
    def __init__(self, master, label: str, placeholder: str = "", required: bool = False,
                 multiline: bool = False, height: int = 70, values: Sequence[str] = ()):
        super().__init__(master, fg_color="transparent")
        text = f"{label} *" if required else label
        ctk.CTkLabel(self, text=text, font=T.font(12, "bold"), text_color=T.TEXT_MUTED,
                     anchor="w").pack(anchor="w", pady=(0, 4))
        self.multiline = multiline
        if values:
            self.widget = ctk.CTkComboBox(self, values=list(values), height=36, corner_radius=8,
                                          fg_color=T.SURFACE_ALT, border_color=T.BORDER,
                                          button_color=T.BORDER, font=T.font(13),
                                          dropdown_font=T.font(13))
        elif multiline:
            self.widget = ctk.CTkTextbox(self, height=height, corner_radius=8, fg_color=T.SURFACE_ALT,
                                         border_width=1, border_color=T.BORDER, font=T.font(13),
                                         wrap="word")
        else:
            self.widget = ctk.CTkEntry(self, placeholder_text=placeholder, height=36,
                                       corner_radius=8, fg_color=T.SURFACE_ALT,
                                       border_color=T.BORDER, font=T.font(13))
        self.widget.pack(fill="x")

    def get(self) -> str:
        if self.multiline:
            return self.widget.get("1.0", "end").strip()
        return self.widget.get().strip()

    def set(self, value: str) -> None:
        if self.multiline:
            self.widget.delete("1.0", "end")
            self.widget.insert("1.0", value or "")
        elif isinstance(self.widget, ctk.CTkComboBox):
            self.widget.set(value or "")
        else:
            clear_entry(self.widget)
            if value:
                self.widget.insert(0, value)

    def set_state(self, enabled: bool) -> None:
        self.widget.configure(state="normal" if enabled else "disabled")


# ---------------------------------------------------------------------------
# KPI y hashes
# ---------------------------------------------------------------------------

class KpiCard(Card):
    def __init__(self, master, label: str, icon: str, accent: str = T.ACCENT):
        super().__init__(master)
        self.body.grid_configure(pady=14)
        top = ctk.CTkFrame(self.body, fg_color="transparent")
        top.pack(fill="x")
        ctk.CTkLabel(top, text=label.upper(), font=T.font(11, "bold"),
                     text_color=T.TEXT_MUTED).pack(side="left")
        self.icon = ctk.CTkLabel(top, text=icon, font=T.font(15), text_color=accent,
                                 fg_color=T.SURFACE_ALT, corner_radius=8, width=30, height=30)
        self.icon.pack(side="right")
        self.value = ctk.CTkLabel(self.body, text="—", font=T.font(30, "bold"),
                                  text_color=T.TEXT, anchor="w")
        self.value.pack(anchor="w", pady=(6, 0))
        self.caption = ctk.CTkLabel(self.body, text="", font=T.font(12),
                                    text_color=T.TEXT_MUTED, anchor="w")
        self.caption.pack(anchor="w")

    def set(self, value: str, caption: str = "", color: Optional[str] = None) -> None:
        self.value.configure(text=value, text_color=color or T.TEXT)
        self.caption.configure(text=caption)


class HashRow(ctk.CTkFrame):
    """Algoritmo + valor monoespaciado + botón de copia con confirmación."""

    def __init__(self, master, algorithm: str):
        super().__init__(master, fg_color=T.SURFACE_ALT, corner_radius=8)
        self.grid_columnconfigure(1, weight=1)
        ctk.CTkLabel(self, text=algorithm, width=72, font=T.font(12, "bold"),
                     text_color=T.TEXT_MUTED, anchor="w").grid(row=0, column=0, padx=(12, 6), pady=8)
        self.value = ctk.CTkLabel(self, text="—", font=T.mono(12), text_color=T.TEXT, anchor="w")
        self.value.grid(row=0, column=1, sticky="ew", pady=8)
        self.button = ctk.CTkButton(self, text="Copiar", width=70, height=26, corner_radius=6,
                                    fg_color=T.SURFACE_HOVER, hover_color=T.BORDER,
                                    text_color=T.TEXT, font=T.font(12), command=self.copy)
        self.button.grid(row=0, column=2, padx=8)
        self._full = ""

    def set(self, value: str, color: T.Color = T.TEXT) -> None:
        self._full = value or ""
        self.value.configure(text=value or "—", text_color=color)

    def copy(self) -> None:
        if not self._full:
            return
        self.clipboard_clear()
        self.clipboard_append(self._full)
        self.button.configure(text="✓ Copiado", fg_color=T.SUCCESS_SOFT, text_color=T.SUCCESS)
        self.after(1400, lambda: self.button.configure(text="Copiar", fg_color=T.SURFACE_HOVER,
                                                       text_color=T.TEXT))


# ---------------------------------------------------------------------------
# Gráficos en Canvas (rápidos, nítidos y coherentes con el tema)
# ---------------------------------------------------------------------------

class _CanvasChart(tk.Canvas):
    def __init__(self, master, height: int = 200, bg=T.SURFACE):
        super().__init__(master, height=height, bg=T.c(bg), highlightthickness=0, bd=0)
        self._bg = bg
        self.bind("<Configure>", lambda e: self.redraw())
        _CHARTS.add(self)

    def retheme(self) -> None:
        self.configure(bg=T.c(self._bg))
        self.redraw()

    def redraw(self) -> None:  # pragma: no cover - dibujo
        raise NotImplementedError

    def _font(self, size=10, weight="normal"):
        return (T.FONT_FAMILY, size, weight)


class HBarChart(_CanvasChart):
    """Barras horizontales etiquetadas: [(etiqueta, valor, color)]."""

    def __init__(self, master, height: int = 200, label_width: int = 150, **kw):
        super().__init__(master, height=height, **kw)
        self.items: list[tuple[str, int, str]] = []
        self.label_width = label_width

    def set(self, items: Iterable[tuple[str, int, str]]) -> None:
        self.items = list(items)
        self.redraw()

    def redraw(self) -> None:
        self.delete("all")
        w, h = self.winfo_width(), self.winfo_height()
        if w < 50 or not self.items:
            if not self.items:
                self.create_text(w / 2, h / 2, text="Sin datos", fill=T.c(T.TEXT_FAINT),
                                 font=self._font(11))
            return
        n = len(self.items)
        row_h = min(34, h / n)
        bar_h = max(8, row_h * 0.42)
        maxv = max(v for _, v, _ in self.items) or 1
        x0, x1 = self.label_width, w - 56
        for i, (label, value, color) in enumerate(self.items):
            cy = i * row_h + row_h / 2
            self.create_text(0, cy, text=label, anchor="w", fill=T.c(T.TEXT_MUTED), font=self._font(10))
            self.create_rectangle(x0, cy - bar_h / 2, x1, cy + bar_h / 2, fill=T.c(T.SURFACE_ALT),
                                  outline="")
            bw = (x1 - x0) * value / maxv
            if bw > 0:
                self.create_rectangle(x0, cy - bar_h / 2, x0 + max(bw, 3), cy + bar_h / 2,
                                      fill=T.c(color), outline="")
            self.create_text(w - 4, cy, text=f"{value:,}".replace(",", "."), anchor="e",
                             fill=T.c(T.TEXT), font=self._font(10, "bold"))


class DonutChart(_CanvasChart):
    """Anillo con total al centro: [(etiqueta, valor, color)]."""

    def __init__(self, master, size: int = 180, center_label: str = "eventos", **kw):
        super().__init__(master, height=size, **kw)
        self.configure(width=size)
        self.items: list[tuple[str, int, str]] = []
        self.center_label = center_label

    def set(self, items) -> None:
        self.items = list(items)
        self.redraw()

    def redraw(self) -> None:
        self.delete("all")
        w, h = self.winfo_width(), self.winfo_height()
        size = min(w, h) - 8
        if size < 40:
            return
        x0, y0 = (w - size) / 2, (h - size) / 2
        total = sum(v for _, v, _ in self.items)
        thickness = size * 0.16
        box = (x0 + thickness / 2, y0 + thickness / 2, x0 + size - thickness / 2,
               y0 + size - thickness / 2)
        if not total:
            self.create_oval(*box, outline=T.c(T.SURFACE_ALT), width=thickness)
        else:
            start = 90.0
            for _, value, color in self.items:
                if not value:
                    continue
                extent = -360.0 * value / total
                if abs(extent) >= 359.9:
                    self.create_oval(*box, outline=T.c(color), width=thickness)
                else:
                    self.create_arc(*box, start=start, extent=extent, style="arc",
                                    outline=T.c(color), width=thickness)
                start += extent
        self.create_text(w / 2, h / 2 - 8, text=f"{total:,}".replace(",", "."), fill=T.c(T.TEXT),
                         font=self._font(18, "bold"))
        self.create_text(w / 2, h / 2 + 14, text=self.center_label, fill=T.c(T.TEXT_MUTED),
                         font=self._font(10))


class ColumnChart(_CanvasChart):
    """Columnas verticales para actividad temporal: [(etiqueta_eje, valor)]."""

    def __init__(self, master, height: int = 160, color: T.Color = T.ACCENT, **kw):
        super().__init__(master, height=height, **kw)
        self.items: list[tuple[str, int]] = []
        self.color = color

    def set(self, items) -> None:
        self.items = list(items)
        self.redraw()

    def redraw(self) -> None:
        self.delete("all")
        w, h = self.winfo_width(), self.winfo_height()
        if w < 50:
            return
        if not self.items:
            self.create_text(w / 2, h / 2, text="Sin datos", fill=T.c(T.TEXT_FAINT), font=self._font(11))
            return
        base = h - 22
        maxv = max(v for _, v in self.items) or 1
        n = len(self.items)
        slot = w / n
        bw = max(2, min(26, slot * 0.7))
        for y in (0.5, 1.0):
            yy = base - (base - 10) * y
            self.create_line(0, yy, w, yy, fill=T.c(T.DIVIDER), dash=(2, 4))
        self.create_text(2, 10, text=f"{maxv:,}".replace(",", "."), anchor="nw",
                         fill=T.c(T.TEXT_FAINT), font=self._font(9))
        step = max(1, math.ceil(n / 8))
        for i, (label, value) in enumerate(self.items):
            cx = slot * i + slot / 2
            bh = (base - 10) * value / maxv
            if value:
                self.create_rectangle(cx - bw / 2, base - max(bh, 2), cx + bw / 2, base,
                                      fill=T.c(self.color), outline="")
            if i % step == 0:
                self.create_text(cx, base + 12, text=label, fill=T.c(T.TEXT_FAINT), font=self._font(9))


class RiskGauge(_CanvasChart):
    """Medidor semicircular de riesgo con aguja (INFO -> CRÍTICO)."""

    def __init__(self, master, height: int = 150, **kw):
        super().__init__(master, height=height, **kw)
        self.severity: Optional[Severity] = None

    def set(self, severity: Optional[Severity]) -> None:
        self.severity = severity
        self.redraw()

    def redraw(self) -> None:
        self.delete("all")
        w, h = self.winfo_width(), self.winfo_height()
        r = min(w / 2 - 12, h - 30)
        if r < 30:
            return
        cx, cy = w / 2, h - 18
        box = (cx - r, cy - r, cx + r, cy + r)
        order = [Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]
        seg = 180 / len(order)
        for i, sev in enumerate(order):
            active = self.severity is not None and sev <= self.severity
            color = T.c(T.SEVERITY_COLORS[sev]) if active else T.c(T.SURFACE_ALT)
            self.create_arc(*box, start=180 - i * seg - 1, extent=-(seg - 2), style="arc",
                            outline=T.c(color), width=14)
        if self.severity is not None:
            idx = order.index(self.severity)
            ang = math.radians(180 - (idx + 0.5) * seg)
            nx, ny = cx + (r - 24) * math.cos(ang), cy - (r - 24) * math.sin(ang)
            self.create_line(cx, cy, nx, ny, fill=T.c(T.TEXT), width=3, capstyle="round")
            self.create_oval(cx - 6, cy - 6, cx + 6, cy + 6, fill=T.c(T.TEXT), outline="")


# ---------------------------------------------------------------------------
# Tabla (ttk.Treeview con estilo oscuro)
# ---------------------------------------------------------------------------

def ui_scale(widget) -> float:
    """Factor de escala de CustomTkinter (DPI de Windows), aplicado también a ttk."""
    try:
        return float(ctk.ScalingTracker.get_widget_scaling(widget))
    except Exception:
        return 1.0


def style_treeview(root) -> None:
    sc = ui_scale(root)
    style = ttk.Style(root)
    style.theme_use("clam")
    # Tamaños en píxeles (negativos) para que ttk escale igual que CustomTkinter.
    style.configure("Dark.Treeview", background=T.c(T.SURFACE), fieldbackground=T.c(T.SURFACE),
                    foreground=T.c(T.TEXT), rowheight=int(30 * sc), borderwidth=0, relief="flat",
                    font=(T.FONT_FAMILY, -int(13 * sc)))
    style.configure("Dark.Treeview.Heading", background=T.c(T.SURFACE_ALT),
                    foreground=T.c(T.TEXT_MUTED), relief="flat", borderwidth=0,
                    font=(T.FONT_FAMILY, -int(12 * sc), "bold"),
                    padding=(int(8 * sc), int(6 * sc)))
    style.map("Dark.Treeview.Heading", background=[("active", T.c(T.SURFACE_HOVER))])
    style.map("Dark.Treeview", background=[("selected", T.c(T.ACCENT_SOFT))],
              foreground=[("selected", T.c(T.TEXT))])
    style.layout("Dark.Treeview", [("Treeview.treearea", {"sticky": "nswe"})])


def _tag_tree(tree: ttk.Treeview) -> None:
    for sev, color in T.SEVERITY_COLORS.items():
        tree.tag_configure(f"sev{int(sev)}",
                           foreground=T.c(color) if sev >= Severity.MEDIUM else T.c(T.TEXT))
    tree.tag_configure("odd", background=T.c(T.ROW_ALT))
    tree.tag_configure("even", background=T.c(T.SURFACE))


def apply_native_theme(root) -> None:
    """Re-aplica colores a ttk y Canvas tras cambiar el modo claro/oscuro."""
    style_treeview(root)
    for tree in list(_TREES):
        try:
            _tag_tree(tree)
        except tk.TclError:
            pass
    for chart in list(_CHARTS):
        try:
            chart.retheme()
        except tk.TclError:
            pass


def make_table(master, columns: Sequence[tuple[str, str, int, str]], height: int = 10):
    """columns: (id, título, ancho, alineación). Devuelve (frame, treeview)."""
    frame = ctk.CTkFrame(master, fg_color=T.SURFACE, corner_radius=0)
    tree = ttk.Treeview(frame, columns=[c[0] for c in columns], show="headings",
                        style="Dark.Treeview", height=height, selectmode="browse")
    sc = ui_scale(master)
    for cid, title, width, anchor in columns:
        tree.heading(cid, text=title, anchor=anchor)
        tree.column(cid, width=int(width * sc), minwidth=int(40 * sc), anchor=anchor,
                    stretch=cid == columns[-1][0])
    sb = ctk.CTkScrollbar(frame, command=tree.yview, fg_color=T.SURFACE,
                          button_color=T.BORDER, button_hover_color=T.TEXT_FAINT)
    tree.configure(yscrollcommand=sb.set)
    tree.grid(row=0, column=0, sticky="nsew")
    sb.grid(row=0, column=1, sticky="ns")
    frame.grid_rowconfigure(0, weight=1)
    frame.grid_columnconfigure(0, weight=1)
    _tag_tree(tree)
    _TREES.add(tree)
    return frame, tree


# ---------------------------------------------------------------------------
# Diálogos y notificaciones
# ---------------------------------------------------------------------------

class AlertDialog(ctk.CTkToplevel):
    """Modal de error/aviso con detalle técnico desplegable."""

    def __init__(self, master, title: str, message: str, kind: str = "error",
                 details: str = ""):
        super().__init__(master)
        self.title(title)
        self.configure(fg_color=T.SURFACE)
        self.resizable(False, False)
        self.transient(master.winfo_toplevel())
        color = {"error": T.DANGER, "warning": T.WARNING, "info": T.ACCENT,
                 "success": T.SUCCESS}.get(kind, T.ACCENT)
        icon = {"error": "✕", "warning": "!", "info": "i", "success": "✓"}.get(kind, "i")
        wrap = ctk.CTkFrame(self, fg_color="transparent")
        wrap.pack(padx=24, pady=22, fill="both", expand=True)
        head = ctk.CTkFrame(wrap, fg_color="transparent")
        head.pack(fill="x")
        ctk.CTkLabel(head, text=icon, width=36, height=36, corner_radius=18, fg_color=color,
                     text_color=T.ON_ACCENT, font=T.font(16, "bold")).pack(side="left")
        ctk.CTkLabel(head, text=title, font=T.font(16, "bold"), text_color=T.TEXT).pack(
            side="left", padx=12)
        ctk.CTkLabel(wrap, text=message, font=T.font(13), text_color=T.TEXT_MUTED,
                     wraplength=440, justify="left", anchor="w").pack(fill="x", pady=(14, 8))
        if details:
            box = ctk.CTkTextbox(wrap, height=120, width=440, font=T.mono(11),
                                 fg_color=T.SURFACE_ALT, corner_radius=8)
            box.insert("1.0", details)
            box.configure(state="disabled")
            self._details = box
            self._toggle = ghost_button(wrap, "Ver detalle técnico", self._show_details, width=160)
            self._toggle.pack(anchor="w", pady=(0, 8))
        primary_button(wrap, "Entendido", self.destroy, width=120).pack(anchor="e", pady=(8, 0))
        self.bind("<Escape>", lambda e: self.destroy())
        self.after(50, self._center)
        self.after(80, self._grab)

    def _grab(self):
        try:
            self.grab_set()
        except tk.TclError:
            pass

    def _show_details(self):
        self._toggle.pack_forget()
        self._details.pack(fill="x", pady=(0, 8))

    def _center(self):
        self.update_idletasks()
        top = self.master.winfo_toplevel()
        x = top.winfo_rootx() + (top.winfo_width() - self.winfo_width()) // 2
        y = top.winfo_rooty() + (top.winfo_height() - self.winfo_height()) // 3
        self.geometry(f"+{max(x, 0)}+{max(y, 0)}")


class Toast(ctk.CTkFrame):
    """Notificación no intrusiva en la esquina inferior derecha."""

    def __init__(self, master, text: str, kind: str = "success", ms: int = 3200):
        color = {"success": T.SUCCESS, "error": T.DANGER, "warning": T.WARNING,
                 "info": T.ACCENT}.get(kind, T.ACCENT)
        super().__init__(master, fg_color=T.SURFACE_ALT, corner_radius=10, border_width=1,
                         border_color=color)
        ctk.CTkLabel(self, text="●", text_color=color, font=T.font(12)).pack(side="left",
                                                                             padx=(14, 6), pady=10)
        ctk.CTkLabel(self, text=text, text_color=T.TEXT, font=T.font(13)).pack(
            side="left", padx=(0, 16), pady=10)
        self.place(relx=1.0, rely=1.0, x=-24, y=-64, anchor="se")
        self.lift()
        self.after(ms, self.destroy)
