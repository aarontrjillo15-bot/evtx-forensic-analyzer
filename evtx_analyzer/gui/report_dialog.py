"""Modal "Generar informe pericial": datos judiciales, formatos, ruta de guardado y vista previa."""

from __future__ import annotations

import os
import subprocess
import sys
import tkinter as tk
import webbrowser
from pathlib import Path
from tkinter import filedialog

import customtkinter as ctk

from ..core.text import plural
from . import theme as T
from .display import fit_size, window_scaling
from .widgets import LabeledEntry, ScrollableFrame, emblem_image, ghost_button, primary_button

PAD_X = 26
MAX_SCREEN_H = 0.85  # alto inicial máximo: 85 % de winfo_screenheight()
MAX_SCREEN_W = 0.95
MIN_W, MIN_H = 560, 380

FORMAT_OPTIONS = (
    ("html", "HTML", "Informe interactivo, responsive e imprimible a PDF desde el navegador"),
    ("pdf", "PDF", "Documento pericial nativo con índice, numeración y marcadores"),
    ("json", "JSON", "Modelo completo del informe para interoperabilidad"),
    ("csv", "CSV", "Tablas de hallazgos, timeline, custodia, usuario activo y conclusiones"),
)

SECTION_NAMES = (
    "Resumen ejecutivo", "Objeto y proposiciones", "Alcance y limitaciones",
    "Antecedentes del caso", "Fuentes y cadena de custodia", "Metodología y entorno",
    "Análisis y hallazgos (MITRE)", "Línea de tiempo forense", "Conclusiones periciales",
    "Recomendaciones", "Anexos y glosario",
)

# (campo de ReportOptions, etiqueta). Todos opcionales: vacíos, el informe usa un
# encabezado pericial técnico universal y la fórmula de cierre estándar.
JUDICIAL_FIELDS = (
    ("authority", "Autoridad destinataria (opcional)"),
    ("expediente", "Expediente / causa (opcional)"),
    ("requester", "Entidad solicitante (opcional)"),
    ("locality", "Localidad de emisión (opcional)"),
    ("utc_offset", "Hora local: desfase UTC (p. ej. -5)"),
    ("expert_title", "Título o rol del firmante (opcional)"),
    ("expert_id", "Documento del perito (opcional)"),
    ("expert_license", "Registro profesional (opcional)"),
    ("acquisition_medium", "Medio de recepción de las evidencias"),
)


def open_path(path: str | Path) -> None:
    """Abre un archivo o carpeta con la aplicación predeterminada del sistema."""
    path = str(path)
    try:
        if sys.platform.startswith("win"):
            os.startfile(path)  # type: ignore[attr-defined]
        elif sys.platform == "darwin":
            subprocess.Popen(["open", path])
        elif path.endswith(".html"):
            webbrowser.open(Path(path).as_uri())
        else:
            subprocess.Popen(["xdg-open", path])
    except Exception:
        webbrowser.open(Path(path).as_uri())


class ReportDialog(ctk.CTkToplevel):
    def __init__(self, app):
        super().__init__(app)
        self.app = app
        self.ctl = app.controller
        self.title("Generar informe pericial")
        self.configure(fg_color=T.SURFACE)
        # Redimensionable: en pantallas pequeñas (VM a 1024x768) el usuario puede ajustarla.
        self.resizable(True, True)
        self.transient(app)
        defaults = self.ctl.report_defaults()

        # Estructura: encabezado fijo · contenido desplazable · pie fijo con las acciones.
        # El pie se ancla en la última fila del grid, así "Generar informe" y "Cancelar"
        # quedan siempre visibles aunque el contenido no quepa en la pantalla.
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=1)

        head = ctk.CTkFrame(self, fg_color="transparent")
        head.grid(row=0, column=0, sticky="ew", padx=PAD_X, pady=(20, 12))
        self.head = head
        # Badge azul con el isotipo en blanco, centrado (en ambos modos de apariencia).
        self.badge_image = emblem_image(26, on_accent=True)
        badge = ctk.CTkLabel(head, text="", image=self.badge_image, width=40, height=40,
                             corner_radius=10, fg_color=T.ACCENT)
        if self.badge_image is None:  # sin recursos gráficos: badge sin glifos
            badge.configure(text="EVTX", text_color=T.ON_ACCENT, font=T.font(10, "bold"))
        badge.pack(side="left")
        names = ctk.CTkFrame(head, fg_color="transparent")
        names.pack(side="left", padx=12)
        ctk.CTkLabel(names, text="Informe pericial forense", font=T.font(17, "bold"),
                     text_color=T.TEXT, anchor="w").pack(anchor="w")
        case = self.ctl.case
        ctk.CTkLabel(names, text=f"{case.case_number} · UNE 197010 · {len(SECTION_NAMES)} secciones · "
                     f"{len(self.ctl.result.findings)} hallazgos", font=T.font(12),
                     text_color=T.TEXT_MUTED, anchor="w").pack(anchor="w")

        # Contenido central desplazable (rueda del ratón también en Linux X11).
        self.scroll = ScrollableFrame(self, fg_color="transparent", corner_radius=0)
        self.scroll.grid(row=1, column=0, sticky="nsew", padx=(PAD_X, PAD_X - 14))
        body = ctk.CTkFrame(self.scroll, fg_color="transparent")
        body.pack(fill="both", expand=True, padx=(0, 10), pady=(0, 6))
        self.body = body
        judicial = ctk.CTkFrame(body, fg_color="transparent", width=300)
        judicial.grid(row=0, column=0, sticky="nsew", padx=(0, 18))
        ctk.CTkLabel(judicial, text="Datos judiciales", font=T.font(12, "bold"),
                     text_color=T.TEXT_MUTED, anchor="w").pack(anchor="w", pady=(0, 2))
        self.options = self.ctl.report_options()
        from ..reporting.model import REPORT_MODES
        self._mode_labels = dict(REPORT_MODES)
        ctk.CTkLabel(judicial, text="Tipo de informe", font=T.font(11),
                     text_color=T.TEXT_MUTED, anchor="w").pack(anchor="w", pady=(6, 0))
        self.report_mode = ctk.CTkOptionMenu(
            judicial, values=list(REPORT_MODES.values()), font=T.font(12),
            fg_color=T.SURFACE_ALT, button_color=T.SURFACE_ALT, text_color=T.TEXT)
        self.report_mode.set(REPORT_MODES.get(self.options.report_mode,
                                              next(iter(REPORT_MODES.values()))))
        self.report_mode.pack(fill="x", pady=(2, 0))
        self.judicial_entries: dict[str, LabeledEntry] = {}
        for key, label in JUDICIAL_FIELDS:
            entry = LabeledEntry(judicial, label)
            value = getattr(self.options, key)
            if key == "utc_offset" and value is None:
                value = self.ctl.result.config.utc_offset_hours
            entry.set("" if value is None else str(value))
            entry.pack(fill="x", pady=(6, 0))
            self.judicial_entries[key] = entry
        left = ctk.CTkFrame(body, fg_color="transparent", width=380)
        left.grid(row=0, column=1, sticky="nsew")
        right = ctk.CTkFrame(body, fg_color=T.SURFACE_ALT, corner_radius=10, width=250)
        self.contents_panel = right
        self._place_contents_panel(stacked=False)

        ctk.CTkLabel(left, text="Formatos de salida", font=T.font(12, "bold"),
                     text_color=T.TEXT_MUTED, anchor="w").pack(anchor="w", pady=(0, 6))
        self.format_vars: dict[str, tk.BooleanVar] = {}
        for key, label, hint in FORMAT_OPTIONS:
            var = tk.BooleanVar(value=key in ("html", "pdf"))
            row = ctk.CTkFrame(left, fg_color="transparent")
            row.pack(fill="x", pady=3)
            ctk.CTkCheckBox(row, text=label, variable=var, font=T.font(13, "bold"),
                            text_color=T.TEXT, fg_color=T.ACCENT, hover_color=T.ACCENT_HOVER,
                            border_color=T.BORDER, checkbox_width=20, checkbox_height=20,
                            width=80).pack(side="left")
            ctk.CTkLabel(row, text=hint, font=T.font(11), text_color=T.TEXT_FAINT, anchor="w",
                         wraplength=280, justify="left").pack(side="left", padx=(4, 0))
            self.format_vars[key] = var

        ctk.CTkLabel(left, text="Carpeta de destino", font=T.font(12, "bold"),
                     text_color=T.TEXT_MUTED, anchor="w").pack(anchor="w", pady=(16, 4))
        dir_row = ctk.CTkFrame(left, fg_color="transparent")
        dir_row.pack(fill="x")
        self.out_dir = ctk.CTkEntry(dir_row, height=36, corner_radius=8, fg_color=T.SURFACE_ALT,
                                    border_color=T.BORDER, text_color=T.TEXT, font=T.font(12))
        self.out_dir.insert(0, defaults["out_dir"])
        self.out_dir.pack(side="left", fill="x", expand=True)
        ghost_button(dir_row, "Examinar…", self._browse, width=96).pack(side="left", padx=(8, 0))

        self.basename = LabeledEntry(left, "Nombre del archivo (sin extensión)")
        self.basename.set(defaults["basename"])
        self.basename.pack(fill="x", pady=(12, 0))

        self.open_after = tk.BooleanVar(value=True)
        ctk.CTkCheckBox(left, text="Abrir la carpeta al terminar", variable=self.open_after,
                        font=T.font(12), text_color=T.TEXT, fg_color=T.ACCENT,
                        hover_color=T.ACCENT_HOVER, border_color=T.BORDER, checkbox_width=18,
                        checkbox_height=18).pack(anchor="w", pady=(14, 0))

        ctk.CTkLabel(right, text="CONTENIDO", font=T.font(10, "bold"),
                     text_color=T.TEXT_FAINT).pack(anchor="w", padx=16, pady=(14, 6))
        for i, name in enumerate(SECTION_NAMES, 1):
            ctk.CTkLabel(right, text=f"{i:>2}. {name}", font=T.font(12), text_color=T.TEXT,
                         anchor="w").pack(anchor="w", padx=16, pady=1)
        ok = self.ctl.case_status().get("integrity") is True
        ctk.CTkLabel(right, text=("✓ Hashes PRE = POST" if ok else "! Revise la integridad"),
                     font=T.font(12, "bold"), text_color=T.SUCCESS if ok else T.WARNING,
                     anchor="w").pack(anchor="w", padx=16, pady=(12, 14))

        foot_bar = ctk.CTkFrame(self, fg_color="transparent")
        foot_bar.grid(row=2, column=0, sticky="ew")
        ctk.CTkFrame(foot_bar, fg_color=T.BORDER, height=1, corner_radius=0).pack(fill="x")
        foot = ctk.CTkFrame(foot_bar, fg_color="transparent")
        foot.pack(fill="x", padx=PAD_X, pady=(12, 16))
        self.footer = foot_bar
        self.cancel_button = ghost_button(foot, "Cancelar", self.destroy, width=100)
        self.cancel_button.pack(side="left")
        self.generate_button = primary_button(foot, "Generar informe", self._generate, width=160)
        self.generate_button.pack(side="right")
        ghost_button(foot, "👁  Previsualizar", self._preview, width=140).pack(side="right", padx=8)

        self.bind("<Escape>", lambda e: self.destroy())
        self._fit_to_screen()
        self.after(50, self._center)
        self.after(80, self._grab)

    # --- acciones ----------------------------------------------------------------------
    def collect_options(self):
        """ReportOptions con los datos judiciales escritos en el formulario."""
        from ..reporting import ReportOptions
        data = self.options.to_dict()
        for key, entry in self.judicial_entries.items():
            data[key] = entry.get().strip()
        label = self.report_mode.get()
        data["report_mode"] = next((k for k, v in self._mode_labels.items() if v == label),
                                   data.get("report_mode"))
        return ReportOptions.from_dict(data)

    def selected_formats(self) -> list[str]:
        return [k for k, v in self.format_vars.items() if v.get()]

    def _browse(self) -> None:
        path = filedialog.askdirectory(parent=self, initialdir=self.out_dir.get() or None,
                                       title="Carpeta de destino del informe")
        if path:
            self.out_dir.delete(0, "end")
            self.out_dir.insert(0, path)

    def _preview(self) -> None:
        def done(path):
            open_path(path)
            self.app.toast("Vista previa abierta en el navegador", "info")
        options = self.collect_options()
        self.app.run_task("preview", lambda rep: self.ctl.preview_report(options), on_done=done,
                          start_message="Preparando vista previa del informe...")

    def _generate(self) -> None:
        formats, out_dir, base = self.selected_formats(), self.out_dir.get().strip(), self.basename.get()
        open_after = self.open_after.get()
        options = self.collect_options()

        def done(files):
            names = "\n".join(f"• {f.path.name}  (SHA-256 {f.sha256[:16]}…)" for f in files)
            self.app.alert("Informe pericial generado",
                           f"Se generaron {plural(len(files), 'archivo')} en {out_dir}. Su SHA-256 quedó "
                           f"registrado en la cadena de custodia.\n\n{names}", "success")
            if open_after:
                open_path(out_dir)

        if self.app.run_task("report", lambda rep: self.ctl.generate_report(formats, out_dir, base, rep,
                                                                     options),
                             on_done=done, start_message="Generando informe pericial..."):
            self.destroy()

    # --- ventana -----------------------------------------------------------------------
    def _place_contents_panel(self, stacked: bool) -> None:
        """Panel «Contenido» a la derecha o, en pantallas estrechas, debajo del formulario."""
        self.contents_stacked = stacked
        self.contents_panel.grid_forget()
        if stacked:
            self.contents_panel.grid(row=1, column=0, columnspan=2, sticky="ew", pady=(18, 0))
        else:
            self.contents_panel.grid(row=0, column=2, sticky="nsew", padx=(18, 0))

    def _natural_size(self) -> tuple[int, int]:
        """Tamaño que necesita el diálogo para mostrarlo todo, en unidades de CTk."""
        self.update_idletasks()
        factor = window_scaling(self) or 1.0
        width = self.body.winfo_reqwidth() / factor + 2 * PAD_X + 24  # + barra de scroll
        height = (self.head.winfo_reqheight() + self.body.winfo_reqheight()
                  + self.footer.winfo_reqheight()) / factor + 20 + 12 + 6
        return int(width), int(height)

    def _fit_to_screen(self) -> None:
        """Ajusta el tamaño inicial: nunca más del 85 % del alto ni del 95 % del ancho."""
        width, height = self._natural_size()
        fit_w, fit_h = fit_size(self, width, height, max_w=MAX_SCREEN_W, max_h=MAX_SCREEN_H)
        if fit_w < width:  # no cabe a lo ancho: apilar el panel de contenido
            self._place_contents_panel(stacked=True)
            width, height = self._natural_size()
            fit_w, fit_h = fit_size(self, width, height, max_w=MAX_SCREEN_W, max_h=MAX_SCREEN_H)
        self.geometry(f"{fit_w}x{fit_h}")
        self.minsize(min(MIN_W, fit_w), min(MIN_H, fit_h))

    def _grab(self):
        try:
            self.grab_set()
        except tk.TclError:
            pass

    def _center(self):
        self.update_idletasks()
        top = self.master.winfo_toplevel()
        x = top.winfo_rootx() + (top.winfo_width() - self.winfo_width()) // 2
        y = top.winfo_rooty() + (top.winfo_height() - self.winfo_height()) // 3
        # Que el pie con los botones nunca quede fuera de la pantalla.
        x = min(x, self.winfo_screenwidth() - self.winfo_width())
        y = min(y, self.winfo_screenheight() - self.winfo_height() - 40)
        self.geometry(f"+{max(x, 0)}+{max(y, 0)}")
