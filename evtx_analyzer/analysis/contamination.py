"""Detección de contaminación de la evidencia (dominios o periodos incompatibles).

Un caso debe referirse a un único entorno. Cuando el investigador mezcla archivos
.evtx de dominios de Active Directory distintos (p. ej. muestras de laboratorio de
varias fuentes) o de periodos separados por meses, el motor seguiría correlacionando
los eventos como si fueran un solo incidente. Este módulo no descarta nada: genera
advertencias estructuradas (``AnalysisWarning``) que la GUI y el informe (Sección 3,
Alcance y limitaciones) muestran para que la correlación se valide manualmente.

Criterios
---------
* **Dominio** (ver ``domain_groups``): se toma del FQDN del equipo (``Computer``: ``DC01.contoso.local`` ->
  ``contoso``) y de los campos ``SubjectDomainName``/``TargetDomainName`` de los eventos
  en que actúa la propia cuenta de equipo (``HOST$``), que siempre llevan el dominio
  real del equipo. Las cuentas locales (dominio = nombre del equipo), ``NT AUTHORITY``,
  ``BUILTIN`` y similares se ignoran. Los nombres se comparan por su primera etiqueta en
  minúsculas para que ``CONTOSO`` y ``contoso.local`` cuenten como el mismo dominio.
* **Cobertura temporal** (ver ``temporal_coverage``; Bloque 3a, 3.3): se ordenan las
  marcas de tiempo de todos los registros aportados (de todos los archivos a la vez) y se
  señala cualquier separación entre dos registros consecutivos mayor que
  ``COVERAGE_GAP_THRESHOLD`` (180 días), dentro de un archivo o entre archivos. Es el único
  cálculo de cobertura: la advertencia de la Sección 3, la limitación y la frase de la
  sección antiforense leen el mismo resultado. Una separación indica **ausencia de
  registros** en la evidencia aportada, no ausencia de actividad en los equipos.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Iterable

from ..core.models import EvtxEvent, display_name
from ..core.text import lista_legible, plural, plural_word
from ..core.timeutils import to_iso
from .sid_resolver import domain_sid_of

#: Umbral de cobertura temporal (3.3): una separación mayor entre dos registros
#: consecutivos de la evidencia (de cualquier archivo) se informa como periodo sin
#: registros. 180 días: por encima de ese intervalo los archivos difícilmente describen un
#: mismo incidente y la retención por defecto de los registros de Windows no lo explica;
#: los silencios más cortos dentro de un archivo los trata AF-003 con su propio umbral.
COVERAGE_GAP_THRESHOLD = timedelta(days=180)
#: Nombre histórico del mismo umbral (advertencia «brecha temporal»).
MAX_FILE_GAP = COVERAGE_GAP_THRESHOLD

CROSS_DOMAIN = "CROSS_DOMAIN"
TIME_GAP = "TIME_GAP"
#: Un mismo SID observado con el mismo nombre de cuenta bajo dominios distintos. No es un
#: renombrado (eso lo informa AN-002, que compara el nombre sin dominio): o los registros
#: proceden de equipos que escriben el dominio de otra forma, o se han mezclado evidencias.
SID_DOMAIN_CONFLICT = "SID_DOMAIN_CONFLICT"
#: Diagnóstico: los registros leídos de un archivo no coinciden con los de la timeline.
RECORD_COUNT_MISMATCH = "RECORD_COUNT_MISMATCH"
#: Diagnóstico: el cálculo de huecos de EventRecordID no superó su verificación interna.
GAP_INVARIANT_BROKEN = "GAP_INVARIANT_BROKEN"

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


class _Union:
    def __init__(self):
        self.parent: dict[str, str] = {}

    def find(self, x: str) -> str:
        self.parent.setdefault(x, x)
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, a: str, b: str) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.parent[max(ra, rb)] = min(ra, rb)


def domain_groups(events: Iterable[EvtxEvent]) -> list[dict]:
    """Dominios de AD reales: nombres equivalentes agrupados (§1.5).

    Dos nombres son el mismo dominio si (1) comparten SID de dominio (prefijo
    ``S-1-5-21-a-b-c`` de cualquier cuenta del dominio), (2) coinciden tras normalizar
    (NetBIOS ``CONTOSO`` ↔ primera etiqueta de ``contoso.local``) o (3) son el dominio DNS
    del equipo y el dominio NetBIOS de su propia cuenta ``HOST$``. Los equipos en grupo de
    trabajo o autónomos (sin dominio, o solo pseudodominios de ``_LOCAL_DOMAINS``) no
    cuentan como dominio ni como miembros.

    Devuelve ``[{"name", "aliases", "domain_sid", "computers"}]`` ordenado por nombre.
    """
    events = list(events)
    by_computer = domains_by_computer(events)
    uf = _Union()
    dns_names: set[str] = set()
    for computer, doms in by_computer.items():
        fqdn = _fqdn_domain(computer)
        if fqdn:
            dns_names.add(fqdn)
        for d in doms:
            uf.find(d)
            if fqdn:
                uf.union(fqdn, d)          # (3) DNS del equipo ↔ NetBIOS de su HOST$
    sids: dict[str, str] = {}
    for ev in events:
        for sid_f, dom_f in (("SubjectUserSid", "SubjectDomainName"),
                             ("TargetUserSid", "TargetDomainName"), ("TargetSid", "TargetDomainName")):
            dsid = domain_sid_of(ev.get_field(sid_f))
            dom = normalize_domain(ev.get_field(dom_f))
            if not dsid or dom in _LOCAL_DOMAINS or dom == _host(ev.computer):
                continue                   # cuentas locales: el "dominio" es el equipo
            uf.union(f"sid:{dsid}", dom)    # (1) mismo SID de dominio
            sids.setdefault(dom, dsid)

    members: dict[str, set[str]] = defaultdict(set)
    for computer, doms in by_computer.items():
        for d in doms:
            members[uf.find(d)].add(computer)
    groups = []
    for root, computers in members.items():
        names = sorted({n for n in uf.parent if not n.startswith("sid:")
                        and uf.find(n) == root})
        dns = [n for n in names if n in dns_names]
        canonical = (dns or names)[0]
        groups.append({"name": canonical, "aliases": [n for n in names if n != canonical],
                       "domain_sid": next((sids[n] for n in names if n in sids), ""),
                       "computers": sorted(computers)})
    return sorted(groups, key=lambda g: g["name"])


def _label(group: dict) -> str:
    alias = f" (alias: {', '.join(group['aliases'])})" if group["aliases"] else ""
    return group["name"] + alias


def detect_cross_domain(events: Iterable[EvtxEvent]) -> list[AnalysisWarning]:
    groups = domain_groups(events)
    if len(groups) < 2:
        return []
    computers = sorted({c for g in groups for c in g["computers"]})
    return [AnalysisWarning(
        CROSS_DOMAIN, "Evidencia de varios dominios de Active Directory",
        f"Los archivos analizados proceden de {len(groups)} dominios distintos "
        f"({', '.join(_label(g) for g in groups)}) y de los equipos {', '.join(computers)}. "
        f"Pueden corresponder a entornos o incidentes diferentes. {VALIDATION_NOTE}",
        {"domains": {g["name"]: g["computers"] for g in groups},
         "aliases": {g["name"]: g["aliases"] for g in groups},
         "domain_sids": {g["name"]: g["domain_sid"] for g in groups},
         "computers": computers})]


@dataclass(frozen=True)
class TemporalCoverage:
    """Resultado único del cálculo de cobertura temporal (3.3).

    Se calcula una sola vez por análisis, en ``build_summary``, y queda en
    ``ForensicSummary.coverage``: la advertencia de la Sección 3, la limitación, la frase
    de la sección antiforense y la narrativa leen ese mismo objeto, sin recorrer la
    cronología otra vez.
    """

    start: datetime | None = None
    end: datetime | None = None
    #: ``[{"before": [archivos], "after": archivo, "end": iso, "start": iso, "days": n}]``
    gaps: tuple[dict, ...] = ()
    threshold_days: int = COVERAGE_GAP_THRESHOLD.days

    @property
    def biggest(self) -> dict | None:
        return max(self.gaps, key=lambda g: g["days"]) if self.gaps else None


def temporal_coverage(events: Iterable[EvtxEvent],
                      threshold: timedelta = COVERAGE_GAP_THRESHOLD) -> TemporalCoverage:
    """Separaciones mayores que ``threshold`` entre registros consecutivos de la evidencia,
    con independencia del archivo que los contiene."""
    stamps = sorted(((ev.timestamp, ev.source_file or "(sin archivo)") for ev in events),
                    key=lambda x: x[0])
    gaps = []
    for (t0, f0), (t1, f1) in zip(stamps, stamps[1:]):
        if t1 - t0 > threshold:
            # ``same_file``: la separación cae dentro de un mismo archivo, así que es también
            # un silencio interno (AF-003, con su propio umbral) y el texto lo remite allí
            # para que el lector no vea el mismo periodo contado dos veces.
            gaps.append({"before": [display_name(f0)], "after": display_name(f1),
                         "end": to_iso(t0), "start": to_iso(t1), "days": (t1 - t0).days,
                         "same_file": f0 == f1})
    return TemporalCoverage(stamps[0][0] if stamps else None,
                            stamps[-1][0] if stamps else None,
                            tuple(gaps), threshold.days)


def coverage_text(cov: TemporalCoverage) -> str:
    """Frase de cobertura: la misma en la advertencia, la limitación y la sección
    antiforense (3.3). Con separaciones, su número y la mayor; sin ellas, la continuidad."""
    big = cov.biggest
    if big is None:
        return (f"Los registros aportados no presentan separaciones de más de "
                f"{cov.threshold_days} días entre registros consecutivos. Se refiere a la "
                "presencia de registros, no a la actividad de los equipos.")
    texto = (f"Los registros aportados presentan {plural(len(cov.gaps), 'periodo')} de más de "
             f"{cov.threshold_days} días sin ningún registro; el mayor, de "
             f"{plural(big['days'], 'día')}, va de {big['end'][:10]} ({', '.join(big['before'])}) "
             f"a {big['start'][:10]} ({big['after']}). Indica ausencia de registros en la "
             "evidencia aportada, no necesariamente ausencia de actividad en los equipos.")
    internos = sum(1 for g in cov.gaps if g.get("same_file"))
    if internos:
        texto += (f" {plural(internos, 'periodo')} "
                  f"{plural_word(internos, 'cae', 'caen')} dentro de un mismo archivo, así que "
                  f"{plural_word(internos, 'figura', 'figuran')} también como "
                  f"{plural_word(internos, 'silencio')} interno en la tabla de periodos sin "
                  "actividad de esta misma sección (AF-003, con su propio umbral).")
    return texto


def detect_time_gaps(events: Iterable[EvtxEvent],
                     max_gap: timedelta = COVERAGE_GAP_THRESHOLD,
                     coverage: TemporalCoverage | None = None) -> list[AnalysisWarning]:
    """Advertencia de periodos sin registros.

    ``coverage`` evita recalcular: el motor pasa el que ya guardó en el resumen. Si se
    pasa, ``max_gap`` se ignora y manda su propio umbral, para que el texto y el detalle
    no puedan citar umbrales distintos.
    """
    events = list(events)
    cov = coverage if coverage is not None else temporal_coverage(events, max_gap)
    if not cov.gaps:
        return []
    spans = sorted(_file_spans(events).items(), key=lambda kv: kv[1][0])
    return [AnalysisWarning(
        TIME_GAP, "Periodos sin registros en la evidencia",
        f"{coverage_text(cov)} Los registros a uno y otro lado pueden corresponder a "
        f"periodos o incidentes no relacionados. {VALIDATION_NOTE}",
        {"gaps": list(cov.gaps),
         "files": {display_name(n): [to_iso(a), to_iso(b)] for n, (a, b) in spans},
         "max_gap_days": cov.threshold_days})]


def detect_sid_domain_conflicts(resolver) -> list[AnalysisWarning]:
    """Un mismo SID con el mismo nombre de cuenta bajo dominios distintos.

    ``SidResolver.conflicts()`` devuelve todo SID observado con más de un nombre; los que
    además cambian de nombre sin dominio son renombrados y ya los informa AN-002. Lo que
    queda —mismo nombre, otro dominio— apunta a evidencias de orígenes distintos mezcladas,
    que es de lo que avisa esta sección.
    """
    renamed = set(resolver.renamed_accounts())
    casos = {sid: names for sid, names in resolver.conflicts().items() if sid not in renamed}
    if not casos:
        return []
    detalle = [f"{sid} ({lista_legible(names)})" for sid, names in sorted(casos.items())]
    return [AnalysisWarning(
        SID_DOMAIN_CONFLICT, "Un mismo SID con dominios distintos",
        f"{plural(len(casos), 'identificador de seguridad')} "
        f"{plural_word(len(casos), 'aparece', 'aparecen')} con el mismo nombre de cuenta "
        f"bajo más de un dominio: {lista_legible(detalle, 6, cosa='SID', plural_cosa='SID')}. "
        "No es un renombrado de cuenta; puede deberse a que los equipos escriban el dominio "
        f"de distinta forma o a evidencias de orígenes distintos. {VALIDATION_NOTE}",
        {"sids": {sid: list(names) for sid, names in sorted(casos.items())}})]


def detect_contamination(events: Iterable[EvtxEvent],
                         coverage: TemporalCoverage | None = None,
                         resolver=None) -> list[AnalysisWarning]:
    """Advertencias de contaminación: dominios distintos, periodos sin registros de más de
    ``COVERAGE_GAP_THRESHOLD`` y, con ``resolver``, SID con dominios distintos."""
    events = list(events)
    return [*detect_cross_domain(events), *detect_time_gaps(events, coverage=coverage),
            *(detect_sid_domain_conflicts(resolver) if resolver is not None else [])]
