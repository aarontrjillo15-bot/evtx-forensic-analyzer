"""Vista 4: centro de amenazas y técnicas MITRE ATT&CK."""

from __future__ import annotations

from collections import Counter

import customtkinter as ctk

from ...analysis.identities import unique_ips
from ...core.models import Finding, Severity
from ...core.text import lista_legible
from .. import theme as T
from ..controller import fmt_int
from ..widgets import (Badge, EmptyState, ScrollableFrame, SectionTitle, ghost_button,
                       severity_badge)
from .base import View

FILTERS = [("Todos", None), ("Crítico", Severity.CRITICAL), ("Alto", Severity.HIGH),
           ("Medio", Severity.MEDIUM), ("Bajo", Severity.LOW), ("Informativo", Severity.INFO)]
BATCH = 25
MITRE_URL = "https://attack.mitre.org/techniques/{}/"


def split_mitre(text: str) -> list[tuple[str, str]]:
    """'T1110 - Brute Force / T1078 - Valid Accounts' -> [('T1110','Brute Force'), ...]."""
    out = []
    for part in (text or "").split(" / "):
        if " - " in part:
            code, name = part.split(" - ", 1)
            out.append((code.strip(), name.strip()))
        elif part.strip():
            out.append((part.strip(), ""))
    return out


class ThreatsView(View):
    def __init__(self, master, app):
        super().__init__(master, app)
        self.filter: Severity | None = None
        self.shown = 0
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(2, weight=1)

        head = ctk.CTkFrame(self, fg_color="transparent")
        head.grid(row=0, column=0, sticky="ew", padx=28, pady=(26, 12))
        head.grid_columnconfigure(0, weight=1)
        SectionTitle(head, "Centro de amenazas",
                     "Hallazgos correlacionados y mapeados a MITRE ATT&CK").grid(
            row=0, column=0, sticky="w")
        self.counter = ctk.CTkLabel(head, text="", font=T.font(13), text_color=T.TEXT_MUTED)
        self.counter.grid(row=0, column=1, sticky="e")

        self.toolbar = ctk.CTkFrame(self, fg_color="transparent")
        self.toolbar.grid(row=1, column=0, sticky="ew", padx=28, pady=(0, 10))
        self.chips: dict[str, ctk.CTkButton] = {}
        for label, sev in FILTERS:
            btn = ctk.CTkButton(self.toolbar, text=label, height=32, corner_radius=16, width=96,
                                font=T.font(12, "bold"), border_width=1,
                                command=lambda s=sev: self._set_filter(s))
            btn.pack(side="left", padx=(0, 8))
            self.chips[label] = btn
        self.techniques = ctk.CTkLabel(self.toolbar, text="", font=T.font(12),
                                       text_color=T.TEXT_MUTED)
        self.techniques.pack(side="right")

        self.list = ScrollableFrame(self, fg_color=T.BG, corner_radius=0)
        self.list.grid(row=2, column=0, sticky="nsew", padx=(20, 12), pady=(0, 16))
        self.list.grid_columnconfigure(0, weight=1)
        self.empty = EmptyState(self, "⚠", "Sin hallazgos que mostrar",
                                "Ejecute el análisis para correlacionar eventos y detectar "
                                "ataques, anomalías y acciones antiforenses.",
                                "Ir a Caso y evidencias", lambda: app.show("case"))
        self._paint_chips()

    # --- filtros -----------------------------------------------------------------------------
    def _set_filter(self, sev: Severity | None) -> None:
        self.filter = sev
        self._paint_chips()
        self.refresh()

    def _paint_chips(self) -> None:
        counts = Counter(f.severity for f in (self.ctl.result.findings if self.ctl.result else []))
        for label, sev in FILTERS:
            active = sev == self.filter
            color = T.ACCENT if sev is None else T.SEVERITY_COLORS[sev]
            n = sum(counts.values()) if sev is None else counts.get(sev, 0)
            self.chips[label].configure(
                text=f"{label}  {n}", fg_color=color if active else T.SURFACE,
                hover_color=T.SURFACE_HOVER if not active else color,
                border_color=color if active or n else T.BORDER,
                text_color=T.ON_ACCENT if active else (T.TEXT if n else T.TEXT_FAINT))

    # --- tarjetas -------------------------------------------------------------------------------
    def refresh(self) -> None:
        for w in self.list.winfo_children():
            w.destroy()
        res = self.ctl.result
        if res is None or not res.findings:
            self.list.grid_remove()
            self.toolbar.grid_remove()
            if res is not None:
                self.empty.winfo_children()[1].configure(text="No se detectaron hallazgos")
            self.empty.place(relx=0.5, rely=0.45, anchor="center")
            self.counter.configure(text="")
            return
        self.empty.place_forget()
        self.list.grid()
        self.toolbar.grid()
        techniques = Counter(code for f in res.findings for code, _ in split_mitre(f.mitre_attack))
        self.techniques.configure(text=f"{len(techniques)} técnicas MITRE ATT&CK distintas")
        self.items = [f for f in res.findings if self.filter is None or f.severity == self.filter]
        self.counter.configure(text=f"{len(self.items)} de {len(res.findings)} hallazgos")
        self.shown = 0
        self._more()

    def _more(self) -> None:
        if hasattr(self, "_more_btn") and self._more_btn.winfo_exists():
            self._more_btn.destroy()
        batch = self.items[self.shown:self.shown + BATCH]
        for f in batch:
            self._card(f).grid(row=self.shown, column=0, sticky="ew", padx=8, pady=6)
            self.shown += 1
        if self.shown < len(self.items):
            self._more_btn = ghost_button(self.list, f"Mostrar {min(BATCH, len(self.items) - self.shown)} más",
                                          self._more, width=180)
            self._more_btn.grid(row=self.shown, column=0, pady=10)

    def _card(self, f: Finding) -> ctk.CTkFrame:
        color = T.SEVERITY_COLORS[f.severity]
        card = ctk.CTkFrame(self.list, fg_color=T.SURFACE, corner_radius=T.RADIUS, border_width=1,
                            border_color=T.BORDER)
        card.grid_columnconfigure(1, weight=1)
        ctk.CTkFrame(card, fg_color=color, width=5, corner_radius=3).grid(
            row=0, column=0, rowspan=5, sticky="ns", padx=(6, 0), pady=10)

        top = ctk.CTkFrame(card, fg_color="transparent")
        top.grid(row=0, column=1, sticky="ew", padx=16, pady=(14, 2))
        severity_badge(top, f.severity).pack(side="left")
        Badge(top, f.rule_id, T.TEXT_MUTED).pack(side="left", padx=6)
        Badge(top, f.category.value.upper(), T.TEXT_MUTED).pack(side="left")
        ctk.CTkButton(top, text="Ver eventos ›", width=110, height=28, corner_radius=6,
                      fg_color=T.SURFACE_ALT, hover_color=T.SURFACE_HOVER, text_color=T.TEXT,
                      font=T.font(12), command=lambda: self._open_events(f)).pack(side="right")
        ctk.CTkLabel(card, text=f.title, font=T.font(15, "bold"), text_color=T.TEXT, anchor="w",
                     justify="left", wraplength=980).grid(row=1, column=1, sticky="ew", padx=16)

        mitre = ctk.CTkFrame(card, fg_color="transparent")
        mitre.grid(row=2, column=1, sticky="ew", padx=16, pady=(6, 2))
        for code, name in split_mitre(f.mitre_attack):
            chip = ctk.CTkFrame(mitre, fg_color=T.MITRE_BG, corner_radius=6)
            chip.pack(side="left", padx=(0, 6))
            ctk.CTkLabel(chip, text=code, font=T.font(11, "bold"), text_color=T.MITRE_CODE).pack(
                side="left", padx=(8, 4), pady=3)
            if name:
                ctk.CTkLabel(chip, text=name, font=T.font(11), text_color=T.MITRE_NAME).pack(
                    side="left", padx=(0, 8))
            chip.bind("<Button-1>", lambda e, c=code: self._open_mitre(c))
        ctk.CTkLabel(card, text=f.description, font=T.font(12), text_color=T.TEXT_MUTED,
                     anchor="w", justify="left", wraplength=980).grid(
            row=3, column=1, sticky="ew", padx=16, pady=(6, 8))

        foot = ctk.CTkFrame(card, fg_color=T.SURFACE_ALT, corner_radius=8)
        foot.grid(row=4, column=1, sticky="ew", padx=16, pady=(0, 14))
        foot.grid_columnconfigure((0, 1, 2, 3), weight=1, uniform="m")
        period = (f"{f.first_seen:%Y-%m-%d %H:%M:%S}" if f.first_seen == f.last_seen else
                  f"{f.first_seen:%Y-%m-%d %H:%M} → {f.last_seen:%Y-%m-%d %H:%M}")
        cells = [("PERIODO (UTC)", period), ("EVENTOS DE RESPALDO", fmt_int(f.event_count)),
                 ("CUENTAS", lista_legible(f.affected_users, 4, cosa="cuenta",
                                           plural_cosa="cuentas", vacio="—")),
                 ("IPs DE ORIGEN", lista_legible(unique_ips(f.source_ips).all, 4,
                                                  cosa="dirección", plural_cosa="direcciones",
                                                  vacio="—"))]
        for i, (k, v) in enumerate(cells):
            cell = ctk.CTkFrame(foot, fg_color="transparent")
            cell.grid(row=0, column=i, sticky="nw", padx=12, pady=8)
            ctk.CTkLabel(cell, text=k, font=T.font(10, "bold"), text_color=T.TEXT_FAINT).pack(anchor="w")
            ctk.CTkLabel(cell, text=v, font=T.font(12), text_color=T.TEXT, anchor="w",
                         justify="left", wraplength=230).pack(anchor="w")
        if f.recommendation:
            rec = ctk.CTkFrame(foot, fg_color="transparent")
            rec.grid(row=1, column=0, columnspan=4, sticky="ew", padx=12, pady=(0, 10))
            ctk.CTkLabel(rec, text="➜  Recomendación forense:", font=T.font(12, "bold"),
                         text_color=T.SUCCESS).pack(side="left")
            ctk.CTkLabel(rec, text=f.recommendation, font=T.font(12), text_color=T.TEXT,
                         wraplength=760, justify="left", anchor="w").pack(side="left", padx=6)
        return card

    def _open_events(self, f: Finding) -> None:
        timeline = self.app.views["timeline"]
        timeline.show_query(self.ctl.finding_query(f))
        self.app.show("timeline")

    def _open_mitre(self, code: str) -> None:
        import webbrowser
        webbrowser.open(MITRE_URL.format(code.replace(".", "/")))

    # --- ciclo de vida ---------------------------------------------------------------------------
    def on_model_change(self, what: str) -> None:
        if what in ("result", "case"):
            self.filter = None
            self._paint_chips()
            self._dirty = True

    def on_show(self) -> None:
        if getattr(self, "_dirty", True):
            self._dirty = False
            self.refresh()
