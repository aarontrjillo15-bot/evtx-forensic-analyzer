"""Nivel de compromiso por ámbito (Bloque 3a, 3.4).

El nivel global del caso es la severidad máxima de sus hallazgos. Cuando la evidencia
procede de varios equipos o dominios, ese máximo no describe a cada uno: un equipo con un
único hallazgo bajo no está «comprometido en nivel crítico» porque otro lo esté. Este
módulo desglosa el nivel por equipo y por dominio, y cada fila cita el hallazgo que fija
su nivel (el primero, en el orden de la lista de hallazgos, con la severidad máxima del
ámbito).

Los dominios se toman de ``domain_groups`` (contaminación), que unifica los nombres de un
mismo dominio por su SID de dominio, su forma NetBIOS/DNS y la cuenta ``HOST$`` de sus
equipos; los equipos sin dominio (grupo de trabajo) solo figuran en el desglose por equipo.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, Optional, Sequence

from ..core.models import EvtxEvent, Finding, Severity
from .contamination import domain_groups


@dataclass(frozen=True)
class ScopeLevel:
    """Nivel de un ámbito (equipo o dominio) y hallazgo que lo fija."""

    scope: str                       # "equipo" | "dominio"
    name: str
    severity: Optional[Severity]     # None: ningún hallazgo en el ámbito
    finding: Optional[Finding]
    aliases: tuple[str, ...] = ()
    computers: tuple[str, ...] = ()  # solo en dominios: equipos miembros


#: Fila del desglose por equipo para los hallazgos cuyos eventos no registran el equipo.
UNRECORDED_COMPUTER = "Equipo no registrado en los eventos"


def finding_computers(f: Finding) -> list[str]:
    """Equipos a los que se refiere un hallazgo (``extra["computers"]`` de make_finding)."""
    return [c for c in (f.extra.get("computers") or [f.extra.get("computer", "")]) if c]


def _top(findings: Iterable[Finding]) -> tuple[Optional[Severity], Optional[Finding]]:
    best: Optional[Finding] = None
    for f in findings:
        if best is None or f.severity > best.severity:
            best = f
    return (best.severity if best else None), best


def compromise_levels(findings: Sequence[Finding], events: Iterable[EvtxEvent],
                      computers: Iterable[str] = ()) -> dict[str, list[ScopeLevel]]:
    """``{"computers": [...], "domains": [...]}`` ordenados de mayor a menor nivel.

    ``computers`` añade los equipos de la evidencia sin hallazgos (nivel ``None``)."""
    names: dict[str, str] = {}
    by_computer: dict[str, list[Finding]] = {}
    for c in computers:
        if c:
            names.setdefault(c.lower(), c)
            by_computer.setdefault(c.lower(), [])
    # Los hallazgos se recorren en el orden de la lista: _top cita el primero con el máximo.
    for f in findings:
        for c in finding_computers(f):
            names.setdefault(c.lower(), c)
            by_computer.setdefault(c.lower(), []).append(f)
    position = {id(f): i for i, f in enumerate(findings)}

    def order(level: ScopeLevel):
        return (-(int(level.severity) if level.severity is not None else -1),
                level.name.lower())

    computer_rows = [ScopeLevel("equipo", names[k], *_top(fs)) for k, fs in by_computer.items()]
    # Todo hallazgo tiene que figurar en alguna fila: si sus eventos no registran el equipo
    # (campo Computer vacío), va en una fila propia, para que las filas sumen el total y no
    # se pierda un hecho del desglose.
    orphans = [f for f in findings if not finding_computers(f)]
    if orphans:
        computer_rows.append(ScopeLevel("equipo", UNRECORDED_COMPUTER, *_top(orphans)))
    domain_rows = []
    for g in domain_groups(events):
        fs = {id(f): f for c in g["computers"] for f in by_computer.get(c.lower(), [])}
        ordered = sorted(fs.values(), key=lambda f: position.get(id(f), 0))
        domain_rows.append(ScopeLevel("dominio", g["name"], *_top(ordered),
                                      aliases=tuple(g["aliases"]),
                                      computers=tuple(names.get(c.lower(), c)
                                                      for c in g["computers"])))
    return {"computers": sorted(computer_rows, key=order),
            "domains": sorted(domain_rows, key=order)}
