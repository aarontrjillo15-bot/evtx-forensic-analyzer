"""Detección de contaminación de la evidencia (dominios o periodos incompatibles).

Un caso debe referirse a un único entorno. Cuando el investigador mezcla archivos
.evtx de dominios de Active Directory distintos (p. ej. muestras de laboratorio de
varias fuentes) o de periodos separados por meses, el motor seguiría correlacionando
los eventos como si fueran un solo incidente. Este módulo no descarta nada: genera
advertencias estructuradas (``AnalysisWarning``) que la GUI y el informe (Sección 3,
Alcance y limitaciones) muestran para que la correlación se valide manualmente.

Criterios
---------
* **Dominio**: se toma del FQDN del equipo (``Computer``: ``DC01.contoso.local`` ->
  ``contoso``) y de los campos ``SubjectDomainName``/``TargetDomainName`` de los eventos
  en que actúa la propia cuenta de equipo (``HOST$``), que siempre llevan el dominio
  real del equipo. Las cuentas locales (dominio = nombre del equipo), ``NT AUTHORITY``,
  ``BUILTIN`` y similares se ignoran. Los nombres se comparan por su primera etiqueta en
  minúsculas para que ``CONTOSO`` y ``contoso.local`` cuenten como el mismo dominio.
* **Brecha temporal**: se calcula el intervalo [primer, último] evento de cada archivo y,
  tras fusionar los intervalos solapados, se señala cualquier separación mayor que
  ``MAX_FILE_GAP`` (180 días) entre archivos distintos.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Iterable

from ..core.models import EvtxEvent
from ..core.timeutils import to_iso

#: Separación máxima entre archivos antes de advertir de periodos no relacionados.
MAX_FILE_GAP = timedelta(days=180)

CROSS_DOMAIN = "CROSS_DOMAIN"
TIME_GAP = "TIME_GAP"

#: Dominios "locales" o pseudodominios que no identifican un dominio de AD.
_LOCAL_DOMAINS = frozenset({
    "", "-", "nt authority", "builtin", "nt service", "window manager", "font driver host",
    "workgroup", "localhost", "iis apppool", "nt virtual machine",
})

VALIDATION_NOTE = ("No deben correlacionarse como un único incidente sin validación humana "
                   "de su relación.")


@dataclass
class AnalysisWarning:
    """Advertencia estructurada sobre la coherencia de la evidencia analizada."""

    code: str
    title: str
    message: str
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {"code": self.code, "title": self.title, "message": self.message,
                "details": dict(self.details)}


def normalize_domain(name: str) -> str:
    """'CONTOSO' / 'contoso.local' / 'Contoso.Local.' -> 'contoso'."""
    return (name or "").strip().strip(".").split(".")[0].lower()


def _host(computer: str) -> str:
    return normalize_domain(computer)


def _fqdn_domain(computer: str) -> str:
    parts = (computer or "").strip().strip(".").split(".")
    return parts[1].lower() if len(parts) >= 2 else ""


def domains_by_computer(events: Iterable[EvtxEvent]) -> dict[str, set[str]]:
    """Dominios de AD observados para cada equipo (equipo -> {dominio normalizado})."""
    found: dict[str, set[str]] = defaultdict(set)
    for ev in events:
        if not ev.computer:
            continue
        host = _host(ev.computer)
        key = ev.computer.strip().lower()
        fqdn = _fqdn_domain(ev.computer)
        if fqdn:
            found[key].add(fqdn)
        for user_f, dom_f in (("SubjectUserName", "SubjectDomainName"),
                              ("TargetUserName", "TargetDomainName")):
            user = ev.get_field(user_f).strip().lower()
            if user != f"{host}$":
                continue
            dom = normalize_domain(ev.get_field(dom_f))
            if dom and dom not in _LOCAL_DOMAINS and dom != host:
                found[key].add(dom)
        found.setdefault(key, set())
    return dict(found)


def _file_spans(events: Iterable[EvtxEvent]) -> dict[str, tuple[datetime, datetime]]:
    spans: dict[str, tuple[datetime, datetime]] = {}
    for ev in events:
        src = ev.source_file or "(sin archivo)"
        lo, hi = spans.get(src, (ev.timestamp, ev.timestamp))
        spans[src] = (min(lo, ev.timestamp), max(hi, ev.timestamp))
    return spans


def detect_cross_domain(events: Iterable[EvtxEvent]) -> list[AnalysisWarning]:
    by_computer = domains_by_computer(events)
    domains: dict[str, list[str]] = defaultdict(list)
    for computer, doms in by_computer.items():
        for d in doms:
            domains[d].append(computer)
    if len(domains) < 2:
        return []
    names = sorted(domains)
    computers = sorted(by_computer)
    return [AnalysisWarning(
        CROSS_DOMAIN, "Evidencia de varios dominios de Active Directory",
        f"Los archivos analizados proceden de {len(names)} dominios distintos "
        f"({', '.join(names)}) y de los equipos {', '.join(computers)}. Pueden corresponder "
        f"a entornos o incidentes diferentes. {VALIDATION_NOTE}",
        {"domains": {d: sorted(c) for d, c in sorted(domains.items())},
         "computers": computers})]


def detect_time_gaps(events: Iterable[EvtxEvent],
                     max_gap: timedelta = MAX_FILE_GAP) -> list[AnalysisWarning]:
    spans = sorted(_file_spans(events).items(), key=lambda kv: kv[1][0])
    if len(spans) < 2:
        return []
    gaps = []
    cur_files, cur_hi = [spans[0][0]], spans[0][1][1]
    for name, (lo, hi) in spans[1:]:
        if lo - cur_hi > max_gap:
            gaps.append({"before": list(cur_files), "after": name, "end": to_iso(cur_hi),
                         "start": to_iso(lo), "days": (lo - cur_hi).days})
            cur_files = []
        cur_files.append(name)
        cur_hi = max(cur_hi, hi)
    if not gaps:
        return []
    biggest = max(gaps, key=lambda g: g["days"])
    return [AnalysisWarning(
        TIME_GAP, "Brecha temporal entre archivos de evidencia",
        f"Entre los archivos analizados hay {len(gaps)} separación(es) de más de "
        f"{max_gap.days} días; la mayor es de {biggest['days']} días (de "
        f"{', '.join(biggest['before'])} a {biggest['after']}). Pueden corresponder a "
        f"periodos o incidentes no relacionados. {VALIDATION_NOTE}",
        {"gaps": gaps, "files": {n: [to_iso(a), to_iso(b)] for n, (a, b) in spans},
         "max_gap_days": max_gap.days})]


def detect_contamination(events: Iterable[EvtxEvent]) -> list[AnalysisWarning]:
    """Advertencias de contaminación (dominios distintos y brechas > 180 días)."""
    events = list(events)
    return [*detect_cross_domain(events), *detect_time_gaps(events)]
