"""Ventana principal: navegación lateral, área de vistas y barra de estado."""

from __future__ import annotations

import os
import tkinter as tk
from typing import Any, Callable, Optional

import customtkinter as ctk

from .. import __app_name__, __version__, assets
from ..core.case_manager import CaseValidationError
from ..core.evidence import InvalidEvidenceError
from ..parser.evtx_reader import EvtxReadError
from . import settings
from . import theme as T
from .controller import AppController
from .widgets import AlertDialog, Toast, apply_native_theme, segmented_style, style_treeview
from .workers import Reporter, TaskRunner

try:  # Drag & drop nativo (opcional)
    from tkinterdnd2 import DND_FILES, TkinterDnD
    _DND = True
except Exception:  # pragma: no cover - depende del sistema
    TkinterDnD = None
    DND_FILES = None
    _DND = False

_Base = ctk.CTk
if _DND:
    class _Base(ctk.CTk, TkinterDnD.DnDWrapper):  # type: ignore[no-redef]
        def __init__(self, *a, **kw):
            super().__init__(*a, **kw)
            try:
                self.TkdndVersion = TkinterDnD._require(self)
            except Exception:  # tkdnd no disponible en esta plataforma
                self.TkdndVersion = None

NAV_ITEMS = (
    ("case", "◧", "Caso y evidencias"),
    ("dashboard", "◔", "Dashboard"),
    ("timeline", "☰", "Timeline de eventos"),
    ("threats", "⚠", "Centro de amenazas"),
)


def friendly_error(exc: BaseException) -> tuple[str, str]:
    """Traduce excepciones técnicas a (título, mensaje) para el investigador."""
    if isinstance(exc, CaseValidationError):
        return "Revise los datos", str(exc)
    if isinstance(exc, (InvalidEvidenceError, EvtxReadError)):
        return ("Archivo EVTX no válido",
                f"{exc}\n\nEl archivo puede estar dañado, truncado o no ser un registro de "
                "eventos de Windows. Verifique la copia de la evidencia.")
    if isinstance(exc, PermissionError):
        return ("Archivo protegido",
                f"{exc}\n\nWindows bloquea los registros en uso. Exporte una copia con "
                "'wevtutil epl Security C:\\caso\\Security.evtx' o adquiera la evidencia "
                "desde una imagen forense.")
    if isinstance(exc, FileNotFoundError):
        return "Archivo no encontrado", str(exc)
    return "Error inesperado", f"{type(exc).__name__}: {exc}"


class EvtxApp(_Base):
    def __init__(self, controller: Optional[AppController] = None,
                 appearance: Optional[str] = None):
        appearance = appearance or settings.load()["appearance"]
        ctk.set_appearance_mode(appearance if appearance in T.MODES else "dark")
        super().__init__()
        T.init_fonts(self)
        style_treeview(self)
        self.controller = controller or AppController()
        self.tasks = TaskRunner(self.after)
        self.dnd_enabled = _DND and getattr(self, "TkdndVersion", None) is not None

        self.title(f"{__app_name__} · v{__version__}")
        self._set_window_icon()
        self.geometry("1440x900")
        self.minsize(1180, 720)
        self.configure(fg_color=T.BG)
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        self._build_sidebar()
        self.content = ctk.CTkFrame(self, fg_color=T.BG, corner_radius=0)
        self.content.grid(row=0, column=1, sticky="nsew")
        self.content.grid_columnconfigure(0, weight=1)
        self.content.grid_rowconfigure(0, weight=1)
        self._build_statusbar()

        from .views.case_view import CaseView
        from .views.dashboard_view import DashboardView
        from .views.threats_view import ThreatsView
        from .views.timeline_view import TimelineView
        self.views = {
            "case": CaseView(self.content, self),
            "dashboard": DashboardView(self.content, self),
            "timeline": TimelineView(self.content, self),
            "threats": ThreatsView(self.content, self),
        }
        self.current_view = ""
        self.controller.subscribe(self._on_model_change)
        self.show("case")
        self._refresh_sidebar()
        self.protocol("WM_DELETE_WINDOW", self._on_close)

    # --- identidad visual -------------------------------------------------------------
    EMBLEM_HEIGHT = 46

    def _set_window_icon(self) -> None:
        """Ícono de la ventana: .ico en Windows, PNG (iconphoto) en el resto."""
        try:
            ico = assets.asset_path(assets.ICON_ICO)
            if os.name == "nt" and ico.is_file():
                # CTk no reemplaza el ícono si ya se llamó a iconbitmap.
                self.iconbitmap(default=str(ico))
                return
            png = assets.asset_path(assets.ICON_PNG)
            if png.is_file():
                self._icon_photo = tk.PhotoImage(master=self, file=str(png))
                self.iconphoto(True, self._icon_photo)
        except tk.TclError:  # pragma: no cover - gestor de ventanas sin soporte de íconos
            pass

    def _load_logo(self) -> Optional[ctk.CTkImage]:
        # El logo completo (con texto) se reserva al informe; aquí solo el isotipo.
        light = assets.asset_path(assets.EMBLEM_LIGHT)
        dark = assets.asset_path(assets.EMBLEM_DARK)
        if not (light.is_file() and dark.is_file()):
            return None
        from PIL import Image
        with Image.open(light) as im_light, Image.open(dark) as im_dark:
            im_light.load()
            im_dark.load()
            width = round(im_light.width * self.EMBLEM_HEIGHT / im_light.height)
            return ctk.CTkImage(light_image=im_light.copy(), dark_image=im_dark.copy(),
                                size=(width, self.EMBLEM_HEIGHT))

    # --- estructura ------------------------------------------------------------------
    def _build_sidebar(self) -> None:
        bar = ctk.CTkFrame(self, fg_color=T.SIDEBAR, corner_radius=0, width=252)
        bar.grid(row=0, column=0, rowspan=2, sticky="nsw")
        bar.grid_propagate(False)
        bar.grid_columnconfigure(0, weight=1)
        bar.grid_rowconfigure(2, weight=1)

        brand = ctk.CTkFrame(bar, fg_color="transparent")
        brand.grid(row=0, column=0, sticky="ew", padx=18, pady=(20, 16))
        self.logo_image = self._load_logo()
        if self.logo_image is not None:
            try:
                # Isotipo (sin texto); CTkImage cambia de variante con el modo claro/oscuro.
                ctk.CTkLabel(brand, text="", image=self.logo_image).pack(side="left")
            except Exception:  # pragma: no cover - PIL.ImageTk no disponible
                self.logo_image = None
        names = ctk.CTkFrame(brand, fg_color="transparent")
        names.pack(side="left", padx=(10 if self.logo_image is not None else 0, 0))
        ctk.CTkLabel(names, text="EVTX Forensic", font=T.font(15, "bold"),
                     text_color=T.TEXT, anchor="w").pack(anchor="w")
        ctk.CTkLabel(names, text="Analyzer · DFIR", font=T.font(11),
                     text_color=T.TEXT_MUTED, anchor="w").pack(anchor="w")

        nav = ctk.CTkFrame(bar, fg_color="transparent")
        nav.grid(row=1, column=0, sticky="ew", padx=12)
        ctk.CTkLabel(nav, text="NAVEGACIÓN", font=T.font(10, "bold"),
                     text_color=T.TEXT_FAINT).pack(anchor="w", padx=10, pady=(0, 6))
        self.nav_buttons: dict[str, ctk.CTkButton] = {}
        for key, icon, label in NAV_ITEMS:
            btn = ctk.CTkButton(nav, text=f"  {icon}    {label}", anchor="w", height=42,
                                corner_radius=8, fg_color="transparent",
                                hover_color=T.SURFACE_HOVER, text_color=T.TEXT_MUTED,
                                font=T.font(13), command=lambda k=key: self.show(k))
            btn.pack(fill="x", pady=2)
            self.nav_buttons[key] = btn

        ctk.CTkLabel(nav, text="INFORME", font=T.font(10, "bold"),
                     text_color=T.TEXT_FAINT).pack(anchor="w", padx=10, pady=(16, 6))
        self.report_btn = ctk.CTkButton(
            nav, text="⎙   Generar informe pericial", anchor="w", height=40, corner_radius=8,
            fg_color=T.ACCENT, hover_color=T.ACCENT_HOVER, text_color=T.ON_ACCENT,
            text_color_disabled=T.TEXT_FAINT, font=T.font(13, "bold"),
            command=self.open_report_dialog)
        self.report_btn.pack(fill="x", pady=2)

        # Tarjeta de estado del caso
        self.case_card = ctk.CTkFrame(bar, fg_color=T.SURFACE, corner_radius=10,
                                      border_width=1, border_color=T.BORDER)
        self.case_card.grid(row=3, column=0, sticky="ew", padx=14, pady=(0, 10))
        ctk.CTkLabel(self.case_card, text="CASO ACTIVO", font=T.font(10, "bold"),
                     text_color=T.TEXT_FAINT).pack(anchor="w", padx=14, pady=(12, 2))
        self.case_title = ctk.CTkLabel(self.case_card, text="", font=T.font(14, "bold"),
                                       text_color=T.TEXT, anchor="w")
        self.case_title.pack(anchor="w", padx=14)
        self.case_sub = ctk.CTkLabel(self.case_card, text="", font=T.font(12),
                                     text_color=T.TEXT_MUTED, anchor="w", wraplength=200,
                                     justify="left")
        self.case_sub.pack(anchor="w", padx=14)
        pills = ctk.CTkFrame(self.case_card, fg_color="transparent")
        pills.pack(anchor="w", padx=12, pady=(8, 12))
        self.pill_state = ctk.CTkLabel(pills, text="", font=T.font(11, "bold"), corner_radius=6,
                                       height=22)
        self.pill_state.pack(side="left", padx=2)
        self.pill_integrity = ctk.CTkLabel(pills, text="", font=T.font(11, "bold"),
                                           corner_radius=6, height=22)
        self.pill_integrity.pack(side="left", padx=2)

        # Selector de tema
        mode_box = ctk.CTkFrame(bar, fg_color="transparent")
        mode_box.grid(row=4, column=0, sticky="ew", padx=14, pady=(0, 8))
        ctk.CTkLabel(mode_box, text="APARIENCIA", font=T.font(10, "bold"),
                     text_color=T.TEXT_FAINT).pack(anchor="w", padx=2, pady=(0, 4))
        self.mode_switch = ctk.CTkSegmentedButton(
            mode_box, values=["☾  Oscuro", "☀  Claro"], height=32, font=T.font(12),
            **segmented_style(),
            command=lambda v: self.set_appearance("light" if "Claro" in v else "dark"))
        self.mode_switch.pack(fill="x")
        self.mode_switch.set("☀  Claro" if not T.is_dark() else "☾  Oscuro")

        ctk.CTkLabel(bar, text=f"v{__version__} · ISO/IEC 27037 · NIST SP 800-86",
                     font=T.font(10), text_color=T.TEXT_FAINT).grid(row=5, column=0, pady=(0, 14))

    def _build_statusbar(self) -> None:
        sb = ctk.CTkFrame(self, fg_color=T.SIDEBAR, corner_radius=0, height=40)
        sb.grid(row=1, column=1, sticky="ew")
        sb.grid_columnconfigure(1, weight=1)
        self.status_dot = ctk.CTkLabel(sb, text="●", text_color=T.SUCCESS, font=T.font(11))
        self.status_dot.grid(row=0, column=0, padx=(18, 6), pady=8)
        self.status_text = ctk.CTkLabel(sb, text="Listo", font=T.font(12), text_color=T.TEXT_MUTED,
                                        anchor="w")
        self.status_text.grid(row=0, column=1, sticky="ew")
        self.progress = ctk.CTkProgressBar(sb, width=280, height=8, corner_radius=4,
                                           progress_color=T.ACCENT, fg_color=T.SURFACE_ALT)
        self.progress.set(0)
        self.progress_pct = ctk.CTkLabel(sb, text="", width=44, font=T.font(12, "bold"),
                                         text_color=T.TEXT)
        self.cancel_btn = ctk.CTkButton(sb, text="Cancelar", width=84, height=26, corner_radius=6,
                                        fg_color=T.SURFACE_ALT, hover_color=T.DANGER_SOFT,
                                        text_color=T.TEXT, font=T.font(12),
                                        command=self._cancel_task)

    # --- apariencia ---------------------------------------------------------------------
    def set_appearance(self, mode: str, persist: bool = True) -> None:
        """Alterna entre modo oscuro y claro sin reiniciar la aplicación."""
        if mode not in T.MODES:
            return
        ctk.set_appearance_mode(mode)
        apply_native_theme(self)  # Canvas y tablas ttk no siguen solos el modo
        self.mode_switch.set("☀  Claro" if mode == "light" else "☾  Oscuro")
        if persist:
            settings.save(appearance=mode)

    # --- navegación ---------------------------------------------------------------------
    def show(self, key: str) -> None:
        for k, btn in self.nav_buttons.items():
            active = k == key
            btn.configure(fg_color=T.ACCENT_SOFT if active else "transparent",
                          text_color=T.TEXT if active else T.TEXT_MUTED,
                          font=T.font(13, "bold" if active else "normal"))
        if self.current_view:
            self.views[self.current_view].grid_forget()
        self.views[key].grid(row=0, column=0, sticky="nsew")
        self.current_view = key
        self.views[key].on_show()

    def _on_model_change(self, what: str) -> None:
        self._refresh_sidebar()
        for view in self.views.values():
            view.on_model_change(what)

    def open_report_dialog(self) -> None:
        """Modal de generación del informe pericial."""
        if self.controller.case is None or not self.controller.has_result:
            self.alert("Informe no disponible",
                       "Abra un caso y ejecute el análisis de las evidencias antes de generar "
                       "el informe pericial.", "warning")
            return
        from .report_dialog import ReportDialog
        self.report_dialog = ReportDialog(self)

    def _refresh_sidebar(self) -> None:
        ready = self.controller.case is not None and self.controller.has_result
        self.report_btn.configure(
            state="normal" if ready else "disabled",
            fg_color=T.ACCENT if ready else T.SURFACE_ALT)
        st = self.controller.case_status()
        self.case_title.configure(text=st["title"])
        self.case_sub.configure(text=st["subtitle"])
        states = {"idle": ("SIN CASO", T.TEXT_MUTED, T.SURFACE_ALT),
                  "empty": ("SIN EVIDENCIA", T.WARNING, T.WARNING_SOFT),
                  "ready": (f"{st.get('evidence', 0)} EVIDENCIA(S)", T.ACCENT, T.ACCENT_SOFT),
                  "analyzed": ("ANALIZADO", T.SUCCESS, T.SUCCESS_SOFT)}
        text, fg, bg = states[st["state"]]
        self.pill_state.configure(text=f"  {text}  ", text_color=fg, fg_color=bg)
        integ = st.get("integrity")
        if integ is None:
            self.pill_integrity.pack_forget()
        else:
            self.pill_integrity.configure(
                text="  ✓ ÍNTEGRA  " if integ else "  ✕ ALTERADA  ",
                text_color=T.SUCCESS if integ else T.DANGER,
                fg_color=T.SUCCESS_SOFT if integ else T.DANGER_SOFT)
            self.pill_integrity.pack(side="left", padx=2)

    # --- tareas en segundo plano -----------------------------------------------------------
    def run_task(self, name: str, work: Callable[[Reporter], Any], *,
                 on_done: Optional[Callable[[Any], None]] = None,
                 cancellable: bool = False, start_message: str = "Procesando...",
                 on_error: Optional[Callable[[BaseException], None]] = None) -> bool:
        if self.tasks.busy:
            self.toast("Espere a que termine la tarea en curso", "warning")
            return False
        self._task_started(start_message, cancellable)

        def done(result):
            self._task_finished("Listo", T.SUCCESS)
            if on_done:
                on_done(result)

        def error(exc, tb):
            self._task_finished("Error: la operación no se completó", T.DANGER)
            if on_error:
                on_error(exc)
            title, msg = friendly_error(exc)
            AlertDialog(self, title, msg, "error", details=tb)

        def cancelled():
            self._task_finished("Operación cancelada por el usuario", T.WARNING)
            self.toast("Operación cancelada", "warning")

        self.tasks.run(name, work, on_progress=self._task_progress, on_done=done,
                       on_error=error, on_cancel=cancelled)
        return True

    def _task_started(self, message: str, cancellable: bool) -> None:
        self.status_dot.configure(text_color=T.WARNING)
        self.status_text.configure(text=message, text_color=T.TEXT)
        self.progress.grid(row=0, column=2, padx=(12, 6))
        self.progress_pct.grid(row=0, column=3, padx=(0, 8))
        self.progress.configure(mode="indeterminate")
        self.progress.start()
        if cancellable:
            self.cancel_btn.grid(row=0, column=4, padx=(0, 14))

    def _task_progress(self, fraction: Optional[float], message: str) -> None:
        if message:
            self.status_text.configure(text=message)
        if fraction is None:
            if self.progress.cget("mode") != "indeterminate":
                self.progress.configure(mode="indeterminate")
                self.progress.start()
            self.progress_pct.configure(text="")
        else:
            if self.progress.cget("mode") != "determinate":
                self.progress.stop()
                self.progress.configure(mode="determinate")
            self.progress.set(fraction)
            self.progress_pct.configure(text=f"{fraction * 100:.0f}%")

    def _task_finished(self, message: str, color: str) -> None:
        self.progress.stop()
        self.progress.grid_forget()
        self.progress_pct.grid_forget()
        self.cancel_btn.grid_forget()
        self.status_dot.configure(text_color=color)
        self.status_text.configure(text=message, text_color=T.TEXT_MUTED)

    def _cancel_task(self) -> None:
        if self.tasks.current:
            self.tasks.current.cancel()
            self.status_text.configure(text="Cancelando...")

    # --- utilidades ------------------------------------------------------------------------
    def toast(self, text: str, kind: str = "success") -> None:
        Toast(self, text, kind)

    def alert(self, title: str, message: str, kind: str = "info") -> None:
        AlertDialog(self, title, message, kind)

    def register_drop_target(self, widget: tk.Misc, callback: Callable[[list[str]], None]) -> bool:
        if not self.dnd_enabled:
            return False
        try:
            widget.drop_target_register(DND_FILES)
            widget.dnd_bind("<<Drop>>", lambda e: callback(list(self.tk.splitlist(e.data))))
            return True
        except Exception:
            return False

    def _on_close(self) -> None:
        if self.tasks.current:
            self.tasks.current.cancel()
        self.destroy()


def run(cases_dir: str = "cases", appearance: Optional[str] = None) -> None:
    app = EvtxApp(AppController(cases_dir), appearance)
    app.mainloop()


if __name__ == "__main__":  # pragma: no cover
    run(os.environ.get("EVTX_CASES_DIR", "cases"))
