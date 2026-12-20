"""Vista 2: dashboard ejecutivo y métricas."""

from __future__ import annotations

import customtkinter as ctk

from ...analysis.identities import users_kpi
from ...analysis.stats import verdict_text
from ...core.models import EventCategory, Severity
from ...core.text import fmt_pct, plural
from .. import theme as T
from ..controller import fmt_int, human_duration
from ..widgets import (Card, primary_button, ColumnChart, DonutChart, EmptyState, HBarChart, KpiCard, RiskGauge,
                       ScrollableFrame, SectionTitle, make_table, severity_badge)
from .base import View

SEV_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]


class DashboardView(View):
    def __init__(self, master, app):
        super().__init__(master, app)
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(0, weight=1)
        self.empty = EmptyState(self, "◔", "Sin análisis todavía",
                                "Registre un caso, agregue evidencias .evtx y ejecute el análisis "
                                "para ver las métricas forenses.", "Ir a Caso y evidencias",
                                lambda: app.show("case"))
        self.scroll = ScrollableFrame(self, fg_color=T.BG, corner_radius=0)
        self._build(self.scroll)
        self._show_empty(True)

    def _show_empty(self, empty: bool) -> None:
        if empty:
            self.scroll.grid_forget()
            self.empty.place(relx=0.5, rely=0.45, anchor="center")
        else:
            self.empty.place_forget()
            self.scroll.grid(row=0, column=0, sticky="nsew")

    def _build(self, root) -> None:
        for c in range(4):
            root.grid_columnconfigure(c, weight=1, uniform="k")
        head = ctk.CTkFrame(root, fg_color="transparent")
        head.grid(row=0, column=0, columnspan=4, sticky="ew", padx=28, pady=(26, 16))
        head.grid_columnconfigure(0, weight=1)
        self.title = SectionTitle(head, "Dashboard ejecutivo", " ")
        self.title.grid(row=0, column=0, sticky="w")
        self.subtitle = self.title.winfo_children()[-1]
        self.risk_badge_box = ctk.CTkFrame(head, fg_color="transparent")
        self.risk_badge_box.grid(row=0, column=1, sticky="e")
        primary_button(head, "Generar informe", self.app.open_report_dialog,
                       width=170).grid(row=0, column=2, sticky="e", padx=(12, 0))
        # Advertencias de contaminación (varios dominios / brechas > 180 días).
        self.warn_box = ctk.CTkFrame(head, fg_color=T.WARNING_SOFT, corner_radius=8)
        self.warn_box.grid(row=1, column=0, columnspan=3, sticky="ew", pady=(12, 0))
        self.warn_box.grid_columnconfigure(1, weight=1)
        ctk.CTkLabel(self.warn_box, text="⚠", font=T.font(18), text_color=T.WARNING,
                     width=32).grid(row=0, column=0, sticky="n", padx=(10, 4), pady=8)
        self.warn_text = ctk.CTkLabel(self.warn_box, text="", font=T.font(12),
                                      text_color=T.TEXT, justify="left", anchor="w",
                                      wraplength=900)
        self.warn_text.grid(row=0, column=1, sticky="ew", padx=(0, 12), pady=8)
        self.warn_box.grid_remove()

        self.k_events = KpiCard(root, "Total de eventos", "▤", T.ACCENT)
        self.k_critical = KpiCard(root, "Alertas críticas", "⚠", T.DANGER)
        self.k_users = KpiCard(root, "Usuarios únicos", "◉", T.PURPLE)
        self.k_span = KpiCard(root, "Duración de la evidencia", "◷", T.SUCCESS)
        for i, k in enumerate((self.k_events, self.k_critical, self.k_users, self.k_span)):
            k.grid(row=1, column=i, sticky="nsew", padx=(28 if i == 0 else 8, 28 if i == 3 else 8),
                   pady=(0, 16))

        # Fila 2: riesgo, severidad, categorías
        risk = Card(root, "Dictamen de riesgo global", "Máxima severidad de los hallazgos")
        risk.grid(row=2, column=0, sticky="nsew", padx=(28, 8), pady=(0, 16))
        self.gauge = RiskGauge(risk.body, height=130)
        self.gauge.pack(fill="x")
        self.risk_label = ctk.CTkLabel(risk.body, text="", font=T.font(20, "bold"))
        self.risk_label.pack(pady=(2, 0))
        self.risk_text = ctk.CTkLabel(risk.body, text="", font=T.font(12), text_color=T.TEXT_MUTED,
                                      wraplength=210, justify="center")
        self.risk_text.pack(pady=(2, 0))

        sev = Card(root, "Eventos por severidad", "Severidad contextual de cada evento")
        sev.grid(row=2, column=1, sticky="nsew", padx=8, pady=(0, 16))
        self.donut = DonutChart(sev.body, size=150, center_label="relevantes")
        self.donut.pack(fill="x")
        self.legend = ctk.CTkFrame(sev.body, fg_color="transparent")
        self.legend.pack(fill="x", pady=(8, 0))
        self.legend.grid_columnconfigure((0, 1), weight=1, uniform="l")

        cat = Card(root, "Distribución por categoría", "Eventos del catálogo forense")
        cat.grid(row=2, column=2, columnspan=2, sticky="nsew", padx=(8, 28), pady=(0, 16))
        self.cat_chart = HBarChart(cat.body, height=200, label_width=170)
        self.cat_chart.pack(fill="both", expand=True)

        # Fila 3: actividad y autenticación
        act = Card(root, "Actividad en el tiempo", "Eventos relevantes por día (UTC)")
        act.grid(row=3, column=0, columnspan=3, sticky="nsew", padx=(28, 8), pady=(0, 16))
        self.activity = ColumnChart(act.body, height=170)
        self.activity.pack(fill="both", expand=True)

        auth = Card(root, "Autenticación", "Inicios de sesión 4624 / 4625")
        auth.grid(row=3, column=3, sticky="nsew", padx=(8, 28), pady=(0, 16))
        self.auth_ok = self._metric(auth.body, "Exitosos", T.SUCCESS)
        self.auth_fail = self._metric(auth.body, "Fallidos", T.DANGER)
        self.auth_ratio = self._metric(auth.body, "Tasa de fallo", T.WARNING)
        self.auth_sessions = self._metric(auth.body, "Sesiones · remotas/admin", T.ACCENT)

        # Fila 4: tops
        users = Card(root, "Top 5 usuarios más activos", "Eventos del catálogo por cuenta")
        users.grid(row=4, column=0, columnspan=2, sticky="nsew", padx=(28, 8), pady=(0, 28))
        f, self.users_table = make_table(users.body, [
            ("rank", "#", 40, "center"), ("user", "Cuenta", 260, "w"),
            ("count", "Eventos", 90, "e"), ("flag", "En hallazgos", 110, "center")], height=5)
        f.pack(fill="both", expand=True)
        ips = Card(root, "Top 5 IPs de origen", "Marcadas si aparecen en hallazgos o fallos")
        ips.grid(row=4, column=2, columnspan=2, sticky="nsew", padx=(8, 28), pady=(0, 28))
        f, self.ips_table = make_table(ips.body, [
            ("rank", "#", 40, "center"), ("ip", "Dirección IP", 200, "w"),
            ("count", "Eventos", 80, "e"), ("fails", "Fallos", 70, "e"),
            ("flag", "Estado", 130, "center")], height=5)
        f.pack(fill="both", expand=True)

    def _metric(self, parent, label: str, color: str) -> ctk.CTkLabel:
        row = ctk.CTkFrame(parent, fg_color=T.SURFACE_ALT, corner_radius=8)
        row.pack(fill="x", pady=3)
        ctk.CTkLabel(row, text="●", text_color=color, font=T.font(11)).pack(side="left", padx=(10, 6))
        ctk.CTkLabel(row, text=label, font=T.font(12), text_color=T.TEXT_MUTED).pack(side="left",
                                                                                      pady=8)
        value = ctk.CTkLabel(row, text="—", font=T.font(14, "bold"), text_color=T.TEXT)
        value.pack(side="right", padx=12)
        return value

    def _show_warnings(self, res) -> None:
        """Muestra las advertencias de contaminación de la evidencia, si las hay."""
        warnings = list(getattr(res, "warnings", []))
        if not warnings:
            self.warn_box.grid_remove()
            self.warn_text.configure(text="")
            return
        self.warn_text.configure(text="\n\n".join(f"{w.title}. {w.message}" for w in warnings))
        self.warn_box.grid()

    # --- datos -------------------------------------------------------------------------
    def on_model_change(self, what: str) -> None:
        if what in ("result", "case"):
            self.refresh()

    def on_show(self) -> None:
        self.refresh()

    def refresh(self) -> None:
        res = self.ctl.result
        self._show_empty(res is None)
        if res is None:
            return
        s = res.summary
        case = self.ctl.case
        self.subtitle.configure(
            text=f"{case.case_number} · {case.case_name} · "
                 f"{plural(len(case.evidence), 'evidencia')} · "
                 f"{', '.join(sorted(s.computers)) or 'equipo no identificado'}")
        self._show_warnings(res)
        for w in self.risk_badge_box.winfo_children():
            w.destroy()
        severity_badge(self.risk_badge_box, s.max_severity, 12).pack()

        crit = s.findings_by_severity.get(Severity.CRITICAL, 0)
        high = s.findings_by_severity.get(Severity.HIGH, 0)
        self.k_events.set(fmt_int(s.total_events), f"{fmt_int(s.relevant_events)} de interés forense")
        self.k_critical.set(str(crit), f"{high} altas · {s.findings_total} hallazgos en total",
                            T.DANGER if crit else T.TEXT)
        # Bloque 2: mismas cifras y definición que el informe (identities).
        self.k_users.set(*users_kpi(s.users, s.ips))
        span = (s.end - s.start).total_seconds() if s.start and s.end else 0
        self.k_span.set(human_duration(span) if span else "—",
                        f"{s.start:%Y-%m-%d} → {s.end:%Y-%m-%d}" if s.start else "")

        self.gauge.set(s.max_severity)
        self.risk_label.configure(text=s.max_severity.label.upper(),
                                  text_color=T.SEVERITY_COLORS[s.max_severity])
        self.risk_text.configure(text=verdict_text(s.risk_verdict))

        items = [(sev.label, s.by_severity.get(sev, 0), T.SEVERITY_COLORS[sev]) for sev in SEV_ORDER]
        self.donut.set(items)
        for w in self.legend.winfo_children():
            w.destroy()
        for i, (label, value, color) in enumerate(items):
            row = ctk.CTkFrame(self.legend, fg_color="transparent")
            row.grid(row=i // 2, column=i % 2, sticky="ew", padx=4, pady=1)
            ctk.CTkLabel(row, text="■", text_color=color, font=T.font(12)).pack(side="left")
            ctk.CTkLabel(row, text=label, font=T.font(11), text_color=T.TEXT_MUTED).pack(
                side="left", padx=4)
            ctk.CTkLabel(row, text=f"{fmt_int(value)}", font=T.font(11, "bold"),
                         text_color=T.TEXT).pack(side="right", padx=(0, 6))

        cats = [(c.value, v, T.CATEGORY_COLORS[i % len(T.CATEGORY_COLORS)])
                for i, (c, v) in enumerate(sorted(s.by_category.items(), key=lambda kv: -kv[1]))
                if isinstance(c, EventCategory)]
        self.cat_chart.set(cats[:7])

        daily = s.daily_activity
        if len(daily) > 60:  # muchos días: agrega por semana para legibilidad
            from collections import OrderedDict
            weeks: "OrderedDict[str, int]" = OrderedDict()
            for d, c in daily:
                key = f"{d:%Y-%W}"
                weeks[key] = weeks.get(key, 0) + c
            self.activity.set([(f"sem {k[-2:]}", v) for k, v in weeks.items()])
        else:
            self.activity.set([(f"{d:%d/%m}", c) for d, c in daily])

        self.auth_ok.configure(text=fmt_int(s.logons_ok))
        self.auth_fail.configure(text=fmt_int(s.logons_failed),
                                 text_color=T.DANGER if s.logons_failed else T.TEXT)
        # Misma forma que el informe: 8,3 % (core.text.fmt_pct).
        self.auth_ratio.configure(text=fmt_pct(s.failure_ratio))
        self.auth_sessions.configure(
            text=f"{s.sessions_total} · {s.sessions_remote}/{s.sessions_privileged}")

        finding_users = {u.split("\\")[-1].lower() for f in res.findings for u in f.affected_users}
        finding_ips = {ip for f in res.findings for ip in f.source_ips}
        self.users_table.delete(*self.users_table.get_children())
        for i, (user, count) in enumerate(s.top_users.most_common(5), 1):
            flagged = user.split("\\")[-1].lower() in finding_users
            self.users_table.insert("", "end", values=(i, user, fmt_int(count),
                                                       "● Sí" if flagged else "—"),
                                    tags=("sev3",) if flagged else ())
        self.ips_table.delete(*self.ips_table.get_children())
        top_ips = s.top_source_ips.most_common(5)
        if not top_ips:
            self.ips_table.insert("", "end", values=("", "Sin IPs remotas registradas", "", "", ""))
        for i, (ip, count) in enumerate(top_ips, 1):
            fails = s.failed_by_ip.get(ip, 0)
            suspicious = ip in finding_ips or fails > 0
            self.ips_table.insert("", "end", values=(i, ip, fmt_int(count), fails,
                                                     "⚠ Sospechosa" if suspicious else "Normal"),
                                  tags=("sev4",) if suspicious else ())
