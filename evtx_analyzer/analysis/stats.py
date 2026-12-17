"""Motor de estadísticas y resumen forense.

Produce ``ForensicSummary``, una estructura serializable (``to_dict``) que
alimenta directamente los paneles de la GUI y las secciones 6 a 9 del
informe: distribución por severidad y categoría, Top de usuarios, equipos e
IPs, resultados de autenticación, tipos de logon, actividad diaria y por
hora, sesiones y un dictamen de riesgo global.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime
from typing import Iterable, Optional

from ..core.event_catalog import EVENT_CATALOG
from ..core.interpretation import is_system_account
from ..core.models import EvtxEvent, Finding, Severity
from .sessions import LogonSession
from .sid_resolver import SidResolver
from .timeline import Timeline

TOP_N = 10

RISK_VERDICTS = {
    Severity.CRITICAL: "CRÍTICO: hay evidencia de compromiso o de acciones antiforenses que "
                       "requieren respuesta inmediata.",
    Severity.HIGH: "ALTO: actividad de alto riesgo que debe validarse con los responsables.",
    Severity.MEDIUM: "MEDIO: actividad inusual que conviene revisar.",
    Severity.LOW: "BAJO: solo actividad de bajo riesgo o informativa.",
    Severity.INFO: "SIN HALLAZGOS RELEVANTES en los eventos analizados.",
}


def _top(counter: Counter, n: int = TOP_N) -> list[dict]:
    return [{"name": str(k), "count": v} for k, v in counter.most_common(n)]


@dataclass
class ForensicSummary:
    total_events: int = 0
    relevant_events: int = 0
    start: Optional[datetime] = None
    end: Optional[datetime] = None
    computers: Counter = field(default_factory=Counter)
    channels: Counter = field(default_factory=Counter)
    by_event_id: Counter = field(default_factory=Counter)
    by_severity: Counter = field(default_factory=Counter)
    by_category: Counter = field(default_factory=Counter)
    top_users: Counter = field(default_factory=Counter)
    #: Cuentas reales identificadas en la evidencia (sin cuentas del sistema, SIDs sin
    #: resolver ni nombres probados en logons fallidos contra usuarios inexistentes).
    accounts: list[str] = field(default_factory=list)
    top_source_ips: Counter = field(default_factory=Counter)
    top_workstations: Counter = field(default_factory=Counter)
    failed_by_user: Counter = field(default_factory=Counter)
    failed_by_ip: Counter = field(default_factory=Counter)
    failure_reasons: Counter = field(default_factory=Counter)
    logon_types: Counter = field(default_factory=Counter)
    logons_ok: int = 0
    logons_failed: int = 0
    daily_activity: list[tuple[datetime, int]] = field(default_factory=list)
    hourly_profile: list[int] = field(default_factory=lambda: [0] * 24)
    sessions_total: int = 0
    sessions_remote: int = 0
    sessions_privileged: int = 0
    findings_by_severity: Counter = field(default_factory=Counter)
    findings_by_rule: Counter = field(default_factory=Counter)
    findings_total: int = 0
    max_severity: Severity = Severity.INFO
    resolved_sids: int = 0

    @property
    def risk_verdict(self) -> str:
        return RISK_VERDICTS[self.max_severity]

    @property
    def failure_ratio(self) -> float:
        total = self.logons_ok + self.logons_failed
        return 0.0 if not total else round(100 * self.logons_failed / total, 2)

    def to_dict(self) -> dict:
        sev_order = sorted(Severity, reverse=True)
        return {
            "total_events": self.total_events,
            "relevant_events": self.relevant_events,
            "start": self.start.isoformat() if self.start else None,
            "end": self.end.isoformat() if self.end else None,
            "computers": _top(self.computers),
            "channels": dict(self.channels),
            "by_event_id": [
                {"event_id": eid, "count": c,
                 "description": EVENT_CATALOG[eid].name if eid in EVENT_CATALOG else ""}
                for eid, c in sorted(self.by_event_id.items())],
            "by_severity": {s.label: self.by_severity.get(s, 0) for s in sev_order},
            "by_category": {k.value: v for k, v in self.by_category.most_common()},
            "top_users": _top(self.top_users),
            "accounts": list(self.accounts),
            "unique_accounts": len(self.accounts),
            "top_source_ips": _top(self.top_source_ips),
            "top_workstations": _top(self.top_workstations),
            "authentication": {
                "successful": self.logons_ok, "failed": self.logons_failed,
                "failure_ratio_pct": self.failure_ratio,
                "failed_by_user": _top(self.failed_by_user),
                "failed_by_ip": _top(self.failed_by_ip),
                "failure_reasons": _top(self.failure_reasons),
                "logon_types": {str(k): v for k, v in sorted(self.logon_types.items())},
            },
            "daily_activity": [{"date": d.date().isoformat(), "count": c}
                               for d, c in self.daily_activity],
            "hourly_profile": list(self.hourly_profile),
            "sessions": {"total": self.sessions_total, "remote": self.sessions_remote,
                         "privileged": self.sessions_privileged},
            "findings": {
                "total": self.findings_total,
                "by_severity": {s.label: self.findings_by_severity.get(s, 0) for s in sev_order},
                "by_rule": dict(self.findings_by_rule.most_common()),
            },
            "max_severity": self.max_severity.label,
            "risk_verdict": self.risk_verdict,
            "resolved_sids": self.resolved_sids,
        }


#: SubStatus de 4625 que indica que la cuenta no existe (el nombre lo tecleó el atacante).
_UNKNOWN_USER_STATUS = "0xc0000064"


def _is_sid(value: str) -> bool:
    return value.upper().startswith("S-1-")


def identified_accounts(events: Iterable[EvtxEvent], resolver: SidResolver,
                        sessions: Iterable[LogonSession] = ()) -> list[str]:
    """Cuentas reales presentes en la evidencia, unificadas por nombre (forma con dominio).

    Se consideran la cuenta afectada y la cuenta que ejecuta cada evento del catálogo y los
    usuarios de las sesiones reconstruidas. Se excluyen cuentas del sistema y de equipo,
    SIDs sin resolver y los nombres de 4625 con SubStatus 0xC0000064 (usuario inexistente).
    """
    display: dict[str, str] = {}

    def add(user: str) -> None:
        user = (user or "").strip()
        if not user or user in ("-", "?") or _is_sid(user) or is_system_account(user):
            return
        key = user.split("\\")[-1].lower()
        if "\\" in user or key not in display:
            display[key] = user

    for ev in events:
        if not ev.is_relevant:
            continue
        if not (ev.event_id == 4625
                and ev.get_field("SubStatus").lower() == _UNKNOWN_USER_STATUS):
            add(resolver.account_of(ev))
        subject = ev.subject_user
        if subject:
            domain = ev.get_field("SubjectDomainName")
            add(f"{domain}\\{subject}" if domain and domain != "-" else subject)
    for sess in sessions:
        add(sess.user)
    return sorted(display.values(), key=str.lower)


def build_summary(timeline: Timeline, findings: Iterable[Finding] = (),
                  sessions: Iterable[LogonSession] = (),
                  resolver: Optional[SidResolver] = None) -> ForensicSummary:
    """Calcula el resumen forense de una timeline (todos los eventos)."""
    resolver = resolver or SidResolver()
    s = ForensicSummary(total_events=len(timeline), start=timeline.start, end=timeline.end,
                        resolved_sids=len(resolver))
    relevant: list[EvtxEvent] = []
    for ev in timeline:
        if ev.computer:
            s.computers[ev.computer] += 1
        if ev.channel:
            s.channels[ev.channel] += 1
        if ev.is_relevant:
            relevant.append(ev)

    s.relevant_events = len(relevant)
    display: dict[str, str] = {}  # 'fsir' -> 'EQUIPO\\fsir' (forma más completa vista)
    for ev in relevant:
        s.by_event_id[ev.event_id] += 1
        s.by_severity[ev.severity] += 1
        s.by_category[ev.category] += 1
        s.hourly_profile[ev.timestamp.hour] += 1
        user = resolver.account_of(ev)
        if user and not is_system_account(user):
            key = user.split("\\")[-1].lower()
            if "\\" in user or key not in display:
                display[key] = user
            s.top_users[key] += 1
        if ev.source_ip:
            s.top_source_ips[ev.source_ip] += 1
        if ev.workstation:
            s.top_workstations[ev.workstation] += 1
        if ev.event_id == 4624:
            s.logons_ok += 1
            if ev.logon_type is not None:
                s.logon_types[ev.logon_type.value] += 1
        elif ev.event_id == 4625:
            s.logons_failed += 1
            s.failed_by_user[ev.target_user or "?"] += 1
            if ev.source_ip:
                s.failed_by_ip[ev.source_ip] += 1
            s.failure_reasons[ev.failure_reason or "n/d"] += 1

    # Unifica 'fsir' y 'EQUIPO\\fsir' bajo la forma con dominio.
    s.top_users = Counter({display[k]: v for k, v in s.top_users.items()})
    s.daily_activity = Timeline(relevant).histogram("day")

    sessions = list(sessions)
    s.accounts = identified_accounts(relevant, resolver, sessions)
    s.sessions_total = len(sessions)
    s.sessions_remote = sum(1 for x in sessions if x.is_remote)
    s.sessions_privileged = sum(1 for x in sessions if x.privileged)

    findings = list(findings)
    s.findings_total = len(findings)
    for f in findings:
        s.findings_by_severity[f.severity] += 1
        s.findings_by_rule[f.rule_id] += 1
    s.max_severity = max((f.severity for f in findings), default=Severity.INFO)
    return s
