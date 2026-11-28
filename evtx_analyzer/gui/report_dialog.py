"""Modal "Generar informe pericial" (Etapa 6): formatos, ruta de guardado y previsualización."""

from __future__ import annotations

import os
import subprocess
import sys
import tkinter as tk
import webbrowser
from pathlib import Path
from tkinter import filedialog

import customtkinter as ctk

from . import theme as T
from .widgets import LabeledEntry, ghost_button, primary_button

FORMAT_OPTIONS = (
    ("html", "HTML", "Informe interactivo, responsive e imprimible a PDF desde el navegador"),
    ("pdf", "PDF", "Documento pericial nativo con índice, numeración y marcadores"),
    ("json", "JSON", "Modelo completo del informe para interoperabilidad"),
    ("csv", "CSV", "Tablas de hallazgos, timeline, evidencias, integridad y custodia"),
)

SECTION_NAMES = (
    "Datos del caso y cadena de custodia", "Identificación de evidencias",
    "Integridad criptográfica PRE/POST", "Entorno y herramientas",
    "Resumen ejecutivo y dictamen", "Autenticación y cuentas",
    "Hallazgos y MITRE ATT&CK", "Línea de tiempo forense",
    "Evaluación antiforense", "Conclusiones y recomendaciones",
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
        self.resizable(False, False)
        self.transient(app)
        defaults = self.ctl.report_defaults()

        wrap = ctk.CTkFrame(self, fg_color="transparent")
        wrap.pack(padx=26, pady=22, fill="both", expand=True)
        head = ctk.CTkFrame(wrap, fg_color="transparent")
        head.pack(fill="x")
        ctk.CTkLabel(head, text="⎙", width=40, height=40, corner_radius=10, fg_color=T.ACCENT,
                     text_color=T.ON_ACCENT, font=T.font(18, "bold")).pack(side="left")
        names = ctk.CTkFrame(head, fg_color="transparent")
        names.pack(side="left", padx=12)
        ctk.CTkLabel(names, text="Informe pericial forense", font=T.font(17, "bold"),
                     text_color=T.TEXT, anchor="w").pack(anchor="w")
        case = self.ctl.case
        ctk.CTkLabel(names, text=f"Etapa 6 · {case.case_number} · 10 secciones · "
                     f"{len(self.ctl.result.findings)} hallazgos", font=T.font(12),
                     text_color=T.TEXT_MUTED, anchor="w").pack(anchor="w")

        body = ctk.CTkFrame(wrap, fg_color="transparent")
        body.pack(fill="both", expand=True, pady=(18, 0))
        left = ctk.CTkFrame(body, fg_color="transparent", width=380)
        left.pack(side="left", fill="y")
        right = ctk.CTkFrame(body, fg_color=T.SURFACE_ALT, corner_radius=10, width=250)
        right.pack(side="left", fill="y", padx=(18, 0))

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

        foot = ctk.CTkFrame(wrap, fg_color="transparent")
        foot.pack(fill="x", pady=(20, 0))
        ghost_button(foot, "Cancelar", self.destroy, width=100).pack(side="left")
        primary_button(foot, "Generar informe", self._generate, width=160).pack(side="right")
        ghost_button(foot, "👁  Previsualizar", self._preview, width=140).pack(side="right", padx=8)

        self.bind("<Escape>", lambda e: self.destroy())
        self.after(50, self._center)
        self.after(80, self._grab)

    # --- acciones ----------------------------------------------------------------------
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
        self.app.run_task("preview", lambda rep: self.ctl.preview_report(), on_done=done,
                          start_message="Preparando vista previa del informe...")

    def _generate(self) -> None:
        formats, out_dir, base = self.selected_formats(), self.out_dir.get().strip(), self.basename.get()
        open_after = self.open_after.get()

        def done(files):
            names = "\n".join(f"• {f.path.name}  (SHA-256 {f.sha256[:16]}…)" for f in files)
            self.app.alert("Informe pericial generado",
                           f"Se generaron {len(files)} archivo(s) en {out_dir}. Su SHA-256 quedó "
                           f"registrado en la cadena de custodia.\n\n{names}", "success")
            if open_after:
                open_path(out_dir)

        if self.app.run_task("report", lambda rep: self.ctl.generate_report(formats, out_dir, base, rep),
                             on_done=done, start_message="Generando informe pericial..."):
            self.destroy()

    # --- ventana -----------------------------------------------------------------------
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
        self.geometry(f"+{max(x, 0)}+{max(y, 0)}")
