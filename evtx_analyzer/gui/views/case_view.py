"""Vista 1: gestión del caso, evidencias, integridad y cadena de custodia."""

from __future__ import annotations

from datetime import date
from tkinter import filedialog

import customtkinter as ctk

from ...core.case_manager import CASE_CONTEXT_LABELS, EVIDENCE_TYPES, display_action
from ...core.evidence import EvidenceItem
from ...core.text import fmt_dec, fmt_int, plural, plural_word
from .. import theme as T
from ..controller import FILTERED_EXPORT_NOTICE, human_size
from ..widgets import (Badge, Card, HashRow, LabeledEntry, ScrollableFrame, SectionTitle,
                       ghost_button,
                       primary_button)
from .base import View

ACTION_LABELS = {
    "CASO_CREADO": "Caso creado",
    "CASO_ACTUALIZADO": "Caso actualizado",
    "EVIDENCIA_IDENTIFICADA": "Evidencia identificada",
    "HASH_PRE_ANALISIS": "Hash PRE-análisis",
    "HASH_POST_ANALISIS": "Hash POST-análisis",
    "HASH_MANUAL": "Verificación manual",
    "ANALISIS_INICIADO": "Análisis iniciado",
    "ANALISIS_FINALIZADO": "Análisis finalizado",
    "ALERTA_CUSTODIA": "⚠ Alerta de custodia",
}


class CaseView(View):
    def __init__(self, master, app):
        super().__init__(master, app)
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(0, weight=1)
        self.scroll = ScrollableFrame(self, fg_color=T.BG, corner_radius=0)
        self.scroll.grid(row=0, column=0, sticky="nsew")
        root = self.scroll
        root.grid_columnconfigure(0, weight=5, uniform="c")
        root.grid_columnconfigure(1, weight=6, uniform="c")

        head = ctk.CTkFrame(root, fg_color="transparent")
        head.grid(row=0, column=0, columnspan=2, sticky="ew", padx=28, pady=(26, 18))
        head.grid_columnconfigure(0, weight=1)
        SectionTitle(head, "Gestión del caso",
                     "Registro del caso, identificación de la evidencia y "
                     "verificación de integridad").grid(row=0, column=0, sticky="w")
        open_box = ctk.CTkFrame(head, fg_color="transparent")
        open_box.grid(row=0, column=1, sticky="e")
        self.open_combo = ctk.CTkComboBox(open_box, values=[""], width=260, height=36,
                                          corner_radius=8, fg_color=T.SURFACE_ALT,
                                          border_color=T.BORDER, button_color=T.BORDER,
                                          font=T.font(13), dropdown_font=T.font(13))
        self.open_combo.pack(side="left", padx=(0, 8))
        ghost_button(open_box, "Abrir caso", self._open_case, width=110).pack(side="left")
        ghost_button(open_box, "＋ Nuevo", self._new_case, width=96).pack(side="left", padx=(8, 0))

        self._build_form(root)
        right = ctk.CTkFrame(root, fg_color="transparent")
        right.grid(row=1, column=1, sticky="nsew", padx=(10, 28), pady=(0, 28))
        right.grid_columnconfigure(0, weight=1)
        self._build_evidence(right)
        self._build_integrity(right)
        self._build_custody(right)
        self.on_model_change("case")

    # --- formulario -------------------------------------------------------------------
    def _build_form(self, root) -> None:
        card = Card(root, "Datos generales del caso", "Campos obligatorios marcados con *")
        card.grid(row=1, column=0, sticky="new", padx=(28, 10), pady=(0, 28))
        b = card.body
        b.grid_columnconfigure((0, 1), weight=1, uniform="f")
        self.f_number = LabeledEntry(b, "Número de caso", "CASO-2026-0001", required=True)
        self.f_date = LabeledEntry(b, "Fecha del análisis", "AAAA-MM-DD")
        self.f_name = LabeledEntry(b, "Nombre del caso", "Intrusión servidor contable",
                                   required=True)
        self.f_investigator = LabeledEntry(b, "Investigador responsable", "Nombre y apellido",
                                           required=True)
        self.f_org = LabeledEntry(b, "Organización", "Laboratorio, empresa o institución")
        self.f_type = LabeledEntry(b, "Tipo de evidencia", values=EVIDENCE_TYPES)
        # 2.6: el contexto declarado fija la urgencia de las recomendaciones del informe.
        self.f_context = LabeledEntry(b, "Contexto del caso",
                                      values=tuple(CASE_CONTEXT_LABELS.values()))
        self.f_authority = LabeledEntry(b, "Autoridad destinataria (opcional)",
                                        "Juzgado, fiscalía, tribunal o cliente")
        self.f_reference = LabeledEntry(b, "Expediente / causa (opcional)", "N.º de expediente")
        self.f_locality = LabeledEntry(b, "Localidad de emisión (opcional)", "Ciudad")
        self.f_desc = LabeledEntry(b, "Descripción del caso", multiline=True, height=86)
        self.f_obs = LabeledEntry(b, "Observaciones", multiline=True, height=70)
        layout = [(self.f_number, 0, 0, 1), (self.f_date, 0, 1, 1), (self.f_name, 1, 0, 2),
                  (self.f_investigator, 2, 0, 1), (self.f_org, 2, 1, 1), (self.f_type, 3, 0, 1),
                  (self.f_context, 3, 1, 1),
                  (self.f_authority, 4, 0, 2), (self.f_reference, 5, 0, 1),
                  (self.f_locality, 5, 1, 1), (self.f_desc, 6, 0, 2), (self.f_obs, 7, 0, 2)]
        for w, r, c, span in layout:
            w.grid(row=r, column=c, columnspan=span, sticky="ew", padx=6, pady=7)
        actions = ctk.CTkFrame(b, fg_color="transparent")
        actions.grid(row=8, column=0, columnspan=2, sticky="ew", padx=6, pady=(12, 0))
        self.save_btn = primary_button(actions, "Crear caso", self._save_case, width=150)
        self.save_btn.pack(side="left")
        self.form_hint = ctk.CTkLabel(actions, text="", font=T.font(12), text_color=T.TEXT_MUTED)
        self.form_hint.pack(side="left", padx=12)

    def _form_data(self) -> dict:
        return {"case_number": self.f_number.get(), "case_name": self.f_name.get(),
                "investigator": self.f_investigator.get(), "organization": self.f_org.get(),
                "analysis_date": self.f_date.get(), "evidence_type": self.f_type.get(),
                "description": self.f_desc.get(), "observations": self.f_obs.get(),
                "authority": self.f_authority.get(), "case_reference": self.f_reference.get(),
                "locality": self.f_locality.get(),
                "context": next((k for k, v in CASE_CONTEXT_LABELS.items()
                                 if v == self.f_context.get()), "")}

    def _fill_form(self) -> None:
        case = self.ctl.case
        for w in (self.f_number, self.f_date):
            w.set_state(True)
        if case is None:
            for w in (self.f_name, self.f_investigator, self.f_org, self.f_desc, self.f_obs,
                      self.f_authority, self.f_reference, self.f_locality):
                w.set("")
            self.f_number.set(self.ctl.suggest_case_number())
            self.f_date.set(date.today().isoformat())
            self.f_type.set(EVIDENCE_TYPES[0])
            self.f_context.set(CASE_CONTEXT_LABELS[""])
            self.save_btn.configure(text="Crear caso")
            self.form_hint.configure(text="")
            return
        self.f_number.set(case.case_number)
        self.f_date.set(case.analysis_date.date().isoformat())
        self.f_name.set(case.case_name)
        self.f_investigator.set(case.investigator)
        self.f_org.set(case.organization)
        self.f_type.set(case.evidence_type)
        self.f_context.set(CASE_CONTEXT_LABELS.get(case.context, CASE_CONTEXT_LABELS[""]))
        self.f_desc.set(case.description)
        self.f_obs.set(case.observations)
        self.f_authority.set(case.authority)
        self.f_reference.set(case.case_reference)
        self.f_locality.set(case.locality)
        for w in (self.f_number, self.f_date):
            w.set_state(False)  # identificadores inmutables una vez creado el caso
        self.save_btn.configure(text="Guardar cambios")
        self.form_hint.configure(text=f"Creado el {case.created_at:%Y-%m-%d %H:%M} UTC")

    def _save_case(self) -> None:
        try:
            if self.ctl.case is None:
                case = self.ctl.create_case(self._form_data())
                self.app.toast(f"Caso {case.case_number} creado")
            else:
                self.ctl.update_case(self._form_data())
                self.app.toast("Cambios guardados")
        except Exception as exc:  # noqa: BLE001
            from ..app import friendly_error
            self.app.alert(*friendly_error(exc), kind="warning")

    def _new_case(self) -> None:
        self.ctl.case = None
        self.ctl.result = None
        self.ctl.integrity = {}
        self.ctl.notify("case")

    def _open_case(self) -> None:
        choice = self.open_combo.get().split(" · ")[0].strip()
        if not choice:
            return
        try:
            case = self.ctl.open_case(choice)
            self.app.toast(f"Caso {case.case_number} abierto")
        except Exception as exc:  # noqa: BLE001
            from ..app import friendly_error
            self.app.alert(*friendly_error(exc), kind="error")

    # --- evidencias --------------------------------------------------------------------
    def _build_evidence(self, parent) -> None:
        card = Card(parent, "Evidencias", "Archivos .evtx asociados al caso")
        card.grid(row=0, column=0, sticky="ew", pady=(0, 18))
        self.analyze_btn = card.add_action(
            lambda h: primary_button(h, "Analizar evidencias", self._analyze, width=190))
        self.drop = ctk.CTkFrame(card.body, fg_color=T.SURFACE_ALT, corner_radius=10,
                                 border_width=2, border_color=T.BORDER, height=104)
        self.drop.pack(fill="x")
        self.drop.pack_propagate(False)
        inner = ctk.CTkFrame(self.drop, fg_color="transparent")
        inner.place(relx=0.5, rely=0.5, anchor="center")
        ctk.CTkLabel(inner, text="⇪", font=T.font(26), text_color=T.ACCENT).pack()
        self.drop_text = ctk.CTkLabel(inner, text="", font=T.font(13), text_color=T.TEXT)
        self.drop_text.pack()
        ctk.CTkLabel(inner, text="Se calculan MD5, SHA-1 y SHA-256 al registrar cada archivo",
                     font=T.font(11), text_color=T.TEXT_MUTED).pack()
        for w in (self.drop, inner, *inner.winfo_children()):
            w.bind("<Button-1>", lambda e: self._browse())
            w.configure(cursor="hand2")
        dnd = self.app.register_drop_target(self.drop, self._on_drop)
        self.drop_text.configure(text="Arrastra archivos .evtx aquí o haz clic para explorar"
                                 if dnd else "Haz clic para seleccionar archivos .evtx")
        self.drop.bind("<Enter>", lambda e: self.drop.configure(border_color=T.ACCENT))
        self.drop.bind("<Leave>", lambda e: self.drop.configure(border_color=T.BORDER))
        self.ev_list = ctk.CTkFrame(card.body, fg_color="transparent")
        self.ev_list.pack(fill="x", pady=(10, 0))

    def _browse(self) -> None:
        if self.ctl.case is None:
            self.app.alert("Cree o abra un caso", "Antes de agregar evidencias debe registrar "
                           "los datos generales del caso.", "warning")
            return
        paths = filedialog.askopenfilenames(
            title="Seleccionar registros de eventos",
            filetypes=[("Registros de eventos de Windows", "*.evtx"), ("Todos", "*.*")])
        if paths:
            self._add_paths(list(paths))

    def _on_drop(self, paths: list[str]) -> None:
        if self.ctl.case is None:
            self._browse()
            return
        self._add_paths(paths)

    def _add_paths(self, paths: list[str]) -> None:
        def work(rep):
            items = []
            for i, p in enumerate(paths, 1):
                if len(paths) > 1:
                    rep.progress(None, f"Registrando evidencia {i} de {len(paths)}")
                items.append(self.ctl.add_evidence(p, rep))
            return items

        def done(items):
            self.ctl.notify("evidence")
            self.selected_evidence = items[-1].evidence_id
            self._refresh_integrity()
            self.app.toast(f"{plural(len(items), 'evidencia')} "
                               f"{plural_word(len(items), 'registrada', 'registradas')} "
                               "· hash PRE calculado")

        self.app.run_task("evidence", work, on_done=done,
                          start_message="Registrando evidencia...")

    def _refresh_evidence(self) -> None:
        for w in self.ev_list.winfo_children():
            w.destroy()
        case = self.ctl.case
        self.analyze_btn.configure(state="normal" if case and case.evidence else "disabled")
        if not case or not case.evidence:
            ctk.CTkLabel(self.ev_list, text="Aún no hay evidencias registradas.",
                         font=T.font(12), text_color=T.TEXT_FAINT).pack(anchor="w", pady=4)
            return
        for item in case.evidence:
            self._evidence_row(item)

    def _evidence_row(self, item: EvidenceItem) -> None:
        selected = item.evidence_id == getattr(self, "selected_evidence", None)
        row = ctk.CTkFrame(self.ev_list, fg_color=T.ACCENT_SOFT if selected else T.SURFACE_ALT,
                           corner_radius=8, cursor="hand2")
        row.pack(fill="x", pady=3)
        row.grid_columnconfigure(1, weight=1)
        ctk.CTkLabel(row, text="▤", font=T.font(18), text_color=T.ACCENT, width=36).grid(
            row=0, column=0, rowspan=2, padx=(10, 4), pady=8)
        ctk.CTkLabel(row, text=item.file_name, font=T.font(13, "bold"), text_color=T.TEXT,
                     anchor="w").grid(row=0, column=1, sticky="ew", pady=(8, 0))
        h = item.header
        meta = [item.evidence_id, human_size(item.file_size)]
        if h:
            meta.append(f"EVTX v{h.version}")
            if not item.total_records:
                meta.append(f"{h.chunk_count} chunks")
        if item.total_records:
            meta.append(plural(item.total_records, "registro", "registros",
                               fmt_int(item.total_records)))
        if item.source_computer:
            meta.append(item.source_computer)
        ctk.CTkLabel(row, text="  ·  ".join(meta), font=T.font(11), text_color=T.TEXT_MUTED,
                     anchor="w").grid(row=1, column=1, sticky="ew", pady=(0, 8))
        badges = ctk.CTkFrame(row, fg_color="transparent")
        badges.grid(row=0, column=2, rowspan=2, padx=10)
        if h and h.is_dirty:
            Badge(badges, "DIRTY", T.WARNING, T.WARNING_SOFT).pack(side="left", padx=2)
        if h and not h.checksum_valid:
            Badge(badges, "CRC ✕", T.DANGER, T.DANGER_SOFT).pack(side="left", padx=2)
        if item.looks_filtered:
            Badge(badges, "FILTRADO?", T.WARNING, T.WARNING_SOFT).pack(side="left", padx=2)
            ctk.CTkLabel(row, text=f"⚠ {FILTERED_EXPORT_NOTICE}", font=T.font(11),
                         text_color=T.WARNING, anchor="w", justify="left").grid(
                row=2, column=1, columnspan=2, sticky="ew", pady=(0, 8))
        res = self.ctl.integrity.get(item.evidence_id)
        if res is not None:
            Badge(badges, "✓ ÍNTEGRA" if res.is_intact else "✕ ALTERADA",
                  T.SUCCESS if res.is_intact else T.DANGER,
                  T.SUCCESS_SOFT if res.is_intact else T.DANGER_SOFT).pack(side="left", padx=2)
        else:
            Badge(badges, "HASH PRE", T.ACCENT, T.ACCENT_SOFT).pack(side="left", padx=2)

        def select(e=None, eid=item.evidence_id):
            self.selected_evidence = eid
            self._refresh_evidence()
            self._refresh_integrity()
        for w in (row, *row.winfo_children()):
            w.bind("<Button-1>", select)

    def _analyze(self) -> None:
        def done(result):
            self.ctl.notify("result")
            self.app.toast(f"Análisis completado · {len(result.findings)} hallazgos")
            if result.parse_stats and any(s.records_failed for s in result.parse_stats):
                self.app.alert("Registros dañados",
                               "Algunos registros no pudieron leerse y se documentaron como "
                               "errores en los anexos. El resto del análisis es válido.",
                               "warning")
            self.app.show("dashboard")
        self.app.run_task("analyze", self.ctl.analyze, on_done=done, cancellable=True,
                          start_message="Preparando análisis...")

    # --- integridad --------------------------------------------------------------------
    def _build_integrity(self, parent) -> None:
        card = Card(parent, "Integridad criptográfica",
                    "Hashes calculados antes (PRE) y después (POST) del procesamiento")
        card.grid(row=1, column=0, sticky="ew", pady=(0, 18))
        self.verify_btn = card.add_action(
            lambda h: ghost_button(h, "↻ Verificar ahora", self._verify_now, width=140))
        b = card.body
        self.int_status = ctk.CTkFrame(b, fg_color=T.SURFACE_ALT, corner_radius=8)
        self.int_status.pack(fill="x", pady=(0, 10))
        self.int_icon = ctk.CTkLabel(self.int_status, text="", width=34, height=34,
                                     corner_radius=17, font=T.font(16, "bold"))
        self.int_icon.pack(side="left", padx=12, pady=10)
        txt = ctk.CTkFrame(self.int_status, fg_color="transparent")
        txt.pack(side="left", fill="x", expand=True)
        self.int_title = ctk.CTkLabel(txt, text="", font=T.font(13, "bold"), anchor="w",
                                      text_color=T.TEXT)
        self.int_title.pack(anchor="w")
        self.int_sub = ctk.CTkLabel(txt, text="", font=T.font(11), anchor="w",
                                    text_color=T.TEXT_MUTED, wraplength=480, justify="left")
        self.int_sub.pack(anchor="w")
        self.hash_rows = {alg: HashRow(b, label) for alg, label in
                          (("md5", "MD5"), ("sha1", "SHA-1"), ("sha256", "SHA-256"))}
        for row in self.hash_rows.values():
            row.pack(fill="x", pady=3)

    def _refresh_integrity(self) -> None:
        case = self.ctl.case
        item = None
        if case and case.evidence:
            sel = getattr(self, "selected_evidence", None)
            item = next((e for e in case.evidence if e.evidence_id == sel), case.evidence[-1])
            self.selected_evidence = item.evidence_id
        self.verify_btn.configure(state="normal" if item else "disabled")
        if item is None or item.pre_hash is None:
            self._set_status("…", T.TEXT_MUTED, T.SURFACE_HOVER, "Sin evidencia seleccionada",
                             "Agregue un archivo .evtx para calcular sus hashes.")
            for r in self.hash_rows.values():
                r.set("")
            return
        pre = item.pre_hash
        res = self.ctl.integrity.get(item.evidence_id)
        for alg, row in self.hash_rows.items():
            ok = None if res is None else res.matches.get(alg)
            row.set(pre.get(alg), T.TEXT if ok is None else (T.SUCCESS if ok else T.DANGER))
        if res is None:
            self._set_status("#", T.ACCENT, T.ACCENT_SOFT, f"Hash PRE registrado · {item.file_name}",
                             f"Calculado el {pre.computed_at:%Y-%m-%d %H:%M:%S} UTC en "
                             f"{fmt_dec(pre.duration_seconds, 2)} s. Se verificará de nuevo al terminar "
                             "el análisis.")
        elif res.is_intact:
            self._set_status("✓", T.ON_ACCENT, T.SUCCESS, "Evidencia íntegra",
                             f"Los hashes PRE y POST coinciden en MD5, SHA-1 y SHA-256 "
                             f"({res.current.computed_at:%Y-%m-%d %H:%M:%S} UTC).")
        else:
            self._set_status("✕", T.ON_ACCENT, T.DANGER, "Integridad comprometida",
                             res.verdict)

    def _set_status(self, icon, fg, bg, title, sub) -> None:
        self.int_icon.configure(text=icon, text_color=fg, fg_color=bg)
        self.int_title.configure(text=title)
        self.int_sub.configure(text=sub)

    def _verify_now(self) -> None:
        eid = getattr(self, "selected_evidence", None)
        if not eid:
            return

        def done(res):
            self.ctl.notify("integrity")
            self.app.toast("Evidencia íntegra" if res.is_intact else "¡La evidencia cambió!",
                           "success" if res.is_intact else "error")
        self.app.run_task("verify", lambda rep: self.ctl.verify_now(eid, rep), on_done=done,
                          start_message="Recalculando hashes...")

    # --- cadena de custodia --------------------------------------------------------------
    def _build_custody(self, parent) -> None:
        card = Card(parent, "Cadena de custodia",
                    "Bitácora encadenada con SHA-256 (cada entrada sella la anterior)")
        card.grid(row=2, column=0, sticky="ew")
        self.chain_badge = card.add_action(lambda h: Badge(h, "", T.SUCCESS, T.SUCCESS_SOFT))
        self.custody = ctk.CTkFrame(card.body, fg_color="transparent")
        self.custody.pack(fill="x")

    def _refresh_custody(self) -> None:
        for w in self.custody.winfo_children():
            w.destroy()
        case = self.ctl.case
        if case is None:
            self.chain_badge.configure(text="")
            ctk.CTkLabel(self.custody, text="La bitácora se inicia al crear el caso.",
                         font=T.font(12), text_color=T.TEXT_FAINT).pack(anchor="w")
            return
        ok, broken = case.verify_custody_chain()
        self.chain_badge.configure(
            text="  ✓ CADENA VERIFICADA  " if ok else f"  ✕ ROTA EN #{broken}  ",
            text_color=T.SUCCESS if ok else T.DANGER,
            fg_color=T.SUCCESS_SOFT if ok else T.DANGER_SOFT)
        entries = case.custody_log[-8:]
        for e in reversed(entries):
            row = ctk.CTkFrame(self.custody, fg_color="transparent")
            row.pack(fill="x", pady=2)
            row.grid_columnconfigure(2, weight=1)
            ctk.CTkLabel(row, text=f"#{e.sequence:02d}", width=36, font=T.mono(11),
                         text_color=T.TEXT_FAINT).grid(row=0, column=0, sticky="nw")
            ctk.CTkLabel(row, text=f"{e.timestamp:%Y-%m-%d %H:%M:%S}", width=136, font=T.mono(11),
                         text_color=T.TEXT_MUTED, anchor="w").grid(row=0, column=1, sticky="nw")
            accion = display_action(e.action)
            label = ACTION_LABELS.get(accion, accion.replace("_", " ").title())
            ctk.CTkLabel(row, text=f"{label}  ·  {e.actor}", font=T.font(12, "bold"),
                         text_color=T.TEXT, anchor="w").grid(row=0, column=2, sticky="w")
            detail = e.details if len(e.details) < 110 else e.details[:107] + "…"
            ctk.CTkLabel(row, text=detail, font=T.font(11), text_color=T.TEXT_MUTED, anchor="w",
                         justify="left", wraplength=470).grid(row=1, column=2, sticky="w")
            ctk.CTkLabel(row, text=e.entry_hash[:10], font=T.mono(10),
                         text_color=T.TEXT_FAINT).grid(row=0, column=3, sticky="ne")
        if len(case.custody_log) > len(entries):
            ctk.CTkLabel(self.custody, text=f"… {len(case.custody_log) - len(entries)} entradas "
                         "anteriores en case.json", font=T.font(11),
                         text_color=T.TEXT_FAINT).pack(anchor="w", pady=(4, 0))

    # --- ciclo de vida ------------------------------------------------------------------
    def _refresh_cases_combo(self) -> None:
        cases = self.ctl.list_cases()
        values = [f"{c['case_number']} · {c['case_name']}" for c in cases] or [""]
        self.open_combo.configure(values=values)
        if self.ctl.case:
            self.open_combo.set(f"{self.ctl.case.case_number} · {self.ctl.case.case_name}")
        else:
            self.open_combo.set("Seleccione un caso existente" if cases[0:1] else "No hay casos")

    def on_model_change(self, what: str) -> None:
        if what == "case":
            self.selected_evidence = None
            self._fill_form()
            self._refresh_cases_combo()
        self._refresh_evidence()
        self._refresh_integrity()
        self._refresh_custody()
