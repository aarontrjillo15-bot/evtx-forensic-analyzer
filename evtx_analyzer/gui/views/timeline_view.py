"""Vista 3: explorador de timeline con filtros, paginación e inspector."""

from __future__ import annotations

import customtkinter as ctk

from ...core.models import EvtxEvent, Severity
from .. import theme as T
from ..controller import TimelineQuery, fmt_int, parse_date, parse_event_ids
from ..widgets import (Badge, EmptyState, ScrollableFrame, SectionTitle, clear_entry,
                       ghost_button, make_table, primary_button, segmented_style,
                       severity_badge)
from .base import View

PAGE_SIZES = ("100", "250", "500")
SEVERITY_FILTERS = {"Todas": None, "≥ Bajo": Severity.LOW, "≥ Medio": Severity.MEDIUM,
                    "≥ Alto": Severity.HIGH, "Crítico": Severity.CRITICAL}
COLUMNS = [("ts", "Fecha y hora (UTC)", 142, "w"), ("eid", "Event ID", 64, "center"),
           ("sev", "Severidad", 104, "w"), ("user", "Cuenta", 150, "w"),
           ("ip", "IP origen", 100, "w"), ("summary", "Interpretación", 300, "w")]


def _entry(master, placeholder: str, width: int) -> ctk.CTkEntry:
    return ctk.CTkEntry(master, placeholder_text=placeholder, width=width, height=34,
                        corner_radius=8, fg_color=T.SURFACE_ALT, border_color=T.BORDER,
                        font=T.font(12))


class TimelineView(View):
    def __init__(self, master, app):
        super().__init__(master, app)
        self.rows: list[EvtxEvent] = []
        self.page = 0
        self.page_size = 250
        self.query = TimelineQuery()
        self.selected: EvtxEvent | None = None
        self._xml_for: tuple[str, int] | None = None

        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(2, weight=1)
        head = ctk.CTkFrame(self, fg_color="transparent")
        head.grid(row=0, column=0, sticky="ew", padx=28, pady=(26, 12))
        head.grid_columnconfigure(0, weight=1)
        SectionTitle(head, "Timeline de eventos",
                     "Cronología unificada de todas las evidencias en UTC").grid(
            row=0, column=0, sticky="w")
        self.export_btn = ghost_button(head, "⇩ Exportar CSV", self._export, width=130)
        self.export_btn.grid(row=0, column=1, sticky="e")
        self._build_filters()

        body = ctk.CTkFrame(self, fg_color="transparent")
        body.grid(row=2, column=0, sticky="nsew", padx=28, pady=(0, 20))
        body.grid_columnconfigure(0, weight=1)
        body.grid_rowconfigure(0, weight=1)
        self.body = body
        self._build_table(body)
        self._build_inspector(body)
        self.empty = EmptyState(self, "☰", "La timeline está vacía",
                                "Ejecute el análisis de las evidencias para explorar los eventos.",
                                "Ir a Caso y evidencias", lambda: app.show("case"))
        self._set_empty(True)

    # --- filtros --------------------------------------------------------------------------
    def _build_filters(self) -> None:
        bar = ctk.CTkFrame(self, fg_color=T.SURFACE, corner_radius=T.RADIUS, border_width=1,
                           border_color=T.BORDER)
        bar.grid(row=1, column=0, sticky="ew", padx=28, pady=(0, 12))
        self.filter_bar = bar
        row = ctk.CTkFrame(bar, fg_color="transparent")
        row.pack(fill="x", padx=12, pady=(12, 6))
        self.f_text = _entry(row, "⌕  Buscar texto libre (usuario, IP, proceso, servicio…)", 360)
        self.f_text.pack(side="left", fill="x", expand=True)
        self.f_ids = _entry(row, "Event ID: 4624, 4625", 150)
        self.f_ids.pack(side="left", padx=6)
        self.f_sev = ctk.CTkSegmentedButton(row, values=list(SEVERITY_FILTERS), height=34,
                                            font=T.font(12), **segmented_style(),
                                            command=lambda v: self.apply())
        self.f_sev.set("Todas")
        self.f_sev.pack(side="left", padx=6)
        row2 = ctk.CTkFrame(bar, fg_color="transparent")
        row2.pack(fill="x", padx=12, pady=(0, 12))
        self.f_user = _entry(row2, "Cuenta", 170)
        self.f_user.pack(side="left")
        ctk.CTkLabel(row2, text="Desde", font=T.font(12), text_color=T.TEXT_MUTED).pack(
            side="left", padx=(12, 6))
        self.f_from = _entry(row2, "AAAA-MM-DD [HH:MM]", 150)
        self.f_from.pack(side="left")
        ctk.CTkLabel(row2, text="Hasta", font=T.font(12), text_color=T.TEXT_MUTED).pack(
            side="left", padx=(12, 6))
        self.f_to = _entry(row2, "AAAA-MM-DD [HH:MM]", 150)
        self.f_to.pack(side="left")
        self.f_relevant = ctk.CTkSwitch(row2, text="Solo eventos forenses", font=T.font(12),
                                        progress_color=T.ACCENT, command=self.apply)
        self.f_relevant.select()
        self.f_relevant.pack(side="left", padx=16)
        ghost_button(row2, "Limpiar", self.clear, width=90).pack(side="right")
        primary_button(row2, "Aplicar filtros", self.apply, width=130).pack(side="right", padx=6)
        self.scope = ctk.CTkFrame(bar, fg_color=T.ACCENT_SOFT, corner_radius=8)
        self.scope_label = ctk.CTkLabel(self.scope, text="", font=T.font(12), text_color=T.TEXT)
        self.scope_label.pack(side="left", padx=12, pady=6)
        ctk.CTkButton(self.scope, text="✕ Quitar", width=80, height=24, corner_radius=6,
                      fg_color="transparent", hover_color=T.SURFACE_HOVER, font=T.font(12),
                      text_color=T.ACCENT, command=self.clear).pack(side="right", padx=6)
        for e in (self.f_text, self.f_ids, self.f_user, self.f_from, self.f_to):
            e.bind("<Return>", lambda ev: self.apply())

    def _read_query(self) -> TimelineQuery:
        return TimelineQuery(
            text=self.f_text.get().strip(), event_ids=parse_event_ids(self.f_ids.get()),
            min_severity=SEVERITY_FILTERS[self.f_sev.get()], user=self.f_user.get().strip(),
            start=parse_date(self.f_from.get()), end=parse_date(self.f_to.get(), end_of_day=True),
            only_relevant=bool(self.f_relevant.get()),
            records=self.query.records, label=self.query.label)

    def apply(self, query: TimelineQuery | None = None) -> None:
        if self.ctl.result is None:
            return
        try:
            q = query or self._read_query()
        except ValueError as exc:
            self.app.alert("Filtro inválido", str(exc), "warning")
            return
        self.query = q
        if q.records is not None:
            self.scope_label.configure(text=f"Mostrando la evidencia del hallazgo  {q.label}")
            self.scope.pack(fill="x", padx=12, pady=(0, 12))
        else:
            self.scope.pack_forget()

        def done(timeline):
            self.rows = list(timeline)
            self.page = 0
            self._render_page()

        self.app.run_task("filter", lambda rep: (rep.progress(None, "Filtrando eventos..."),
                                                 self.ctl.query_timeline(q))[1],
                          on_done=done, start_message="Filtrando eventos...")

    def show_query(self, query: TimelineQuery) -> None:
        """Abre la vista con una consulta (p. ej. desde el centro de amenazas)."""
        self._loaded = True
        self.clear(apply=False)
        if not query.only_relevant:
            self.f_relevant.deselect()
        self.apply(query)

    def clear(self, apply: bool = True) -> None:
        for e in (self.f_text, self.f_ids, self.f_user, self.f_from, self.f_to):
            clear_entry(e)
        self.f_sev.set("Todas")
        self.f_relevant.select()
        self.query = TimelineQuery()
        if apply:
            self.apply()

    # --- tabla y paginación ------------------------------------------------------------
    def _build_table(self, body) -> None:
        wrap = ctk.CTkFrame(body, fg_color=T.SURFACE, corner_radius=T.RADIUS, border_width=1,
                            border_color=T.BORDER)
        wrap.grid(row=0, column=0, sticky="nsew")
        wrap.grid_rowconfigure(0, weight=1)
        wrap.grid_columnconfigure(0, weight=1)
        frame, self.table = make_table(wrap, COLUMNS, height=18)
        frame.grid(row=0, column=0, sticky="nsew", padx=2, pady=(2, 0))
        self.table.bind("<<TreeviewSelect>>", self._on_select)
        pager = ctk.CTkFrame(wrap, fg_color="transparent")
        pager.grid(row=1, column=0, sticky="ew", padx=12, pady=8)
        self.page_info = ctk.CTkLabel(pager, text="", font=T.font(12), text_color=T.TEXT_MUTED)
        self.page_info.pack(side="left")
        self.next_btn = ghost_button(pager, "Siguiente ›", lambda: self._go(1), width=100)
        self.next_btn.pack(side="right")
        self.page_label = ctk.CTkLabel(pager, text="", font=T.font(12, "bold"), width=110)
        self.page_label.pack(side="right")
        self.prev_btn = ghost_button(pager, "‹ Anterior", lambda: self._go(-1), width=100)
        self.prev_btn.pack(side="right")
        self.size = ctk.CTkOptionMenu(pager, values=list(PAGE_SIZES), width=80, height=30,
                                      fg_color=T.SURFACE_ALT, button_color=T.BORDER,
                                      button_hover_color=T.SURFACE_HOVER, text_color=T.TEXT,
                                      dropdown_fg_color=T.SURFACE, dropdown_text_color=T.TEXT,
                                      dropdown_hover_color=T.SURFACE_HOVER,
                                      font=T.font(12), command=self._resize)
        self.size.set(str(self.page_size))
        self.size.pack(side="right", padx=12)

    @property
    def pages(self) -> int:
        return max(1, -(-len(self.rows) // self.page_size))

    def _resize(self, value: str) -> None:
        self.page_size = int(value)
        self.page = 0
        self._render_page()

    def _go(self, delta: int) -> None:
        self.page = max(0, min(self.pages - 1, self.page + delta))
        self._render_page()

    def _render_page(self) -> None:
        """Solo se insertan en la tabla las filas de la página actual (memoria acotada)."""
        self.table.delete(*self.table.get_children())
        start = self.page * self.page_size
        chunk = self.rows[start:start + self.page_size]
        for i, ev in enumerate(chunk):
            sev = ev.severity
            self.table.insert("", "end", iid=str(start + i), values=(
                ev.timestamp.strftime("%Y-%m-%d %H:%M:%S"), ev.event_id,
                f"● {sev.label}", ev.target_user, ev.source_ip, ev.summary),
                tags=(f"sev{int(sev)}", "odd" if i % 2 else "even"))
        total = len(self.rows)
        end = min(start + self.page_size, total)
        self.page_info.configure(
            text=f"Mostrando {fmt_int(start + 1 if total else 0)}–{fmt_int(end)} de "
                 f"{fmt_int(total)} eventos")
        self.page_label.configure(text=f"Página {self.page + 1} de {self.pages}")
        self.prev_btn.configure(state="normal" if self.page > 0 else "disabled")
        self.next_btn.configure(state="normal" if self.page < self.pages - 1 else "disabled")
        if chunk:
            self.table.selection_set(str(start))
            self.table.see(str(start))
        else:
            self._show_event(None)

    def _on_select(self, _e=None) -> None:
        sel = self.table.selection()
        if sel:
            self._show_event(self.rows[int(sel[0])])

    # --- inspector -------------------------------------------------------------------------
    def _build_inspector(self, body) -> None:
        panel = ctk.CTkFrame(body, fg_color=T.SURFACE, corner_radius=T.RADIUS, border_width=1,
                             border_color=T.BORDER, width=370)
        panel.grid(row=0, column=1, sticky="nsew", padx=(12, 0))
        panel.grid_propagate(False)
        panel.grid_columnconfigure(0, weight=1)
        panel.grid_rowconfigure(1, weight=1)
        head = ctk.CTkFrame(panel, fg_color="transparent")
        head.grid(row=0, column=0, sticky="ew", padx=16, pady=(14, 4))
        self.ins_title = ctk.CTkLabel(head, text="Inspector de evento", font=T.font(14, "bold"),
                                      text_color=T.TEXT, anchor="w", wraplength=330,
                                      justify="left")
        self.ins_title.pack(anchor="w")
        self.ins_badges = ctk.CTkFrame(head, fg_color="transparent")
        self.ins_badges.pack(anchor="w", pady=(6, 0))
        self.tabs = ctk.CTkTabview(panel, fg_color=T.SURFACE, segmented_button_fg_color=T.SURFACE_ALT,
                                   segmented_button_selected_color=T.SEG_SELECTED,
                                   segmented_button_selected_hover_color=T.SEG_SELECTED_HOVER,
                                   segmented_button_unselected_color=T.SURFACE_ALT,
                                   segmented_button_unselected_hover_color=T.SURFACE_HOVER,
                                   text_color=T.SEG_TEXT,
                                   command=self._on_tab)
        self.tabs.grid(row=1, column=0, sticky="nsew", padx=8, pady=(0, 8))
        t_det = self.tabs.add("Detalles")
        t_data = self.tabs.add("EventData")
        t_xml = self.tabs.add("XML original")
        self.details = ScrollableFrame(t_det, fg_color="transparent")
        self.details.pack(fill="both", expand=True)
        self.data_box = ScrollableFrame(t_data, fg_color="transparent")
        self.data_box.pack(fill="both", expand=True)
        bar = ctk.CTkFrame(t_xml, fg_color="transparent")
        bar.pack(fill="x", pady=(0, 6))
        self.xml_status = ctk.CTkLabel(bar, text="", font=T.font(11), text_color=T.TEXT_MUTED)
        self.xml_status.pack(side="left")
        self.copy_xml_btn = ctk.CTkButton(bar, text="Copiar XML", width=96, height=26,
                                          corner_radius=6, fg_color=T.SURFACE_HOVER,
                                          hover_color=T.BORDER, font=T.font(12),
                                          text_color=T.TEXT, text_color_disabled=T.TEXT_FAINT,
                                          command=self._copy_xml)
        self.copy_xml_btn.pack(side="right")
        self.xml = ctk.CTkTextbox(t_xml, font=T.mono(11), fg_color=T.SURFACE_ALT, corner_radius=8,
                                  wrap="none", text_color=T.CODE_TEXT)
        self.xml.pack(fill="both", expand=True)

    def _kv(self, parent, key: str, value: str, mono: bool = False) -> None:
        row = ctk.CTkFrame(parent, fg_color="transparent")
        row.pack(fill="x", pady=3)
        ctk.CTkLabel(row, text=key, font=T.font(11, "bold"), text_color=T.TEXT_MUTED,
                     anchor="w").pack(anchor="w")
        ctk.CTkLabel(row, text=value or "—", font=T.mono(11) if mono else T.font(12),
                     text_color=T.TEXT, anchor="w", justify="left", wraplength=320).pack(anchor="w")

    def _show_event(self, ev: EvtxEvent | None) -> None:
        self.selected = ev
        for frame in (self.details, self.data_box, self.ins_badges):
            for w in frame.winfo_children():
                w.destroy()
        self._set_xml("", "")
        self._xml_for = None
        if ev is None:
            self.ins_title.configure(text="Inspector de evento")
            return
        self.ins_title.configure(text=f"{ev.event_id} · {ev.description}")
        severity_badge(self.ins_badges, ev.severity).pack(side="left", padx=(0, 6))
        Badge(self.ins_badges, ev.category.value.upper(), T.TEXT_MUTED).pack(side="left", padx=(0, 6))
        Badge(self.ins_badges, f"#{ev.record_id}", T.TEXT_MUTED).pack(side="left")
        for key, value in self.ctl.event_details(ev):
            self._kv(self.details, key, value)
        if ev.data:
            for key, value in ev.data.items():
                self._kv(self.data_box, key, value, mono=True)
        else:
            self._kv(self.data_box, "Sin EventData", "")
        if self.tabs.get() == "XML original":
            self._load_xml()

    def _on_tab(self) -> None:
        if self.tabs.get() == "XML original":
            self._load_xml()

    def _load_xml(self) -> None:
        ev = self.selected
        if ev is None or self._xml_for == (ev.source_file, ev.record_id):
            return
        if self.app.tasks.busy:
            self._set_xml("", "Espere a que termine la tarea en curso…")
            return
        self._xml_for = (ev.source_file, ev.record_id)
        self._set_xml("", f"Leyendo registro #{ev.record_id} desde {ev.source_file}…")

        def done(xml):
            if self.selected is ev:
                self._set_xml(xml, f"#{ev.record_id} · {ev.source_file}")

        def failed(exc):
            self._xml_for = None
        self.app.run_task("xml", lambda rep: self.ctl.event_xml(ev), on_done=done,
                          on_error=failed, start_message="Recuperando XML original...")

    def _set_xml(self, xml: str, status: str) -> None:
        self.xml.configure(state="normal")
        self.xml.delete("1.0", "end")
        self.xml.insert("1.0", xml)
        self.xml.configure(state="disabled")
        self.xml_status.configure(text=status)

    def _copy_xml(self) -> None:
        text = self.xml.get("1.0", "end").strip()
        if text:
            self.clipboard_clear()
            self.clipboard_append(text)
            self.app.toast("XML copiado al portapapeles")

    # --- exportación -------------------------------------------------------------------------
    def _export(self) -> None:
        if not self.rows or self.ctl.case is None:
            return
        from tkinter import filedialog
        from ...analysis.timeline import Timeline
        path = filedialog.asksaveasfilename(
            title="Exportar timeline filtrada", defaultextension=".csv",
            initialfile=f"{self.ctl.case.case_number}_timeline.csv",
            filetypes=[("CSV", "*.csv")])
        if path:
            Timeline(self.rows).export_csv(path)
            self.app.toast(f"{fmt_int(len(self.rows))} eventos exportados")

    # --- ciclo de vida -------------------------------------------------------------------------
    def _set_empty(self, empty: bool) -> None:
        widgets = (self.filter_bar, self.body)
        if empty:
            for w in widgets:
                w.grid_remove()
            self.empty.place(relx=0.5, rely=0.45, anchor="center")
        else:
            self.empty.place_forget()
            for w in widgets:
                w.grid()

    def on_model_change(self, what: str) -> None:
        if what in ("result", "case"):
            self.rows = []
            self._loaded = False
            self._set_empty(self.ctl.result is None)

    def on_show(self) -> None:
        has = self.ctl.result is not None
        self._set_empty(not has)
        if has and not getattr(self, "_loaded", False):
            self._loaded = True
            self.apply(TimelineQuery())
