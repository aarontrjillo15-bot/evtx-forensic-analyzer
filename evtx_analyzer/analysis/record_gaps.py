"""Cálculo de huecos en una secuencia de EventRecordID (regla AF-002).

Dentro de un mismo archivo .evtx y de un mismo canal, EventRecordID es un contador
creciente. Para un conjunto de identificadores observados::

    faltantes = (max − min + 1) − |set(ids)|

Los duplicados (mismo identificador en varios eventos, p. ej. por registros recuperados)
se cuentan una sola vez y se informan aparte. Los tramos faltantes se devuelven ordenados,
disjuntos y sin contener ningún identificador presente; ``record_id_gaps`` comprueba este
invariante antes de devolver el resultado y, si falla, lanza ``GapInvariantError``. El
detector la captura: omite ese AF-002 y emite una advertencia de diagnóstico, de modo que una
incoherencia interna nunca aborta el análisis del caso.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Iterable


#: Cómo citan las descripciones de AF-002 la lista completa de tramos. El motor no conoce
#: la numeración de anexos del informe (A′11): esa vive en ``reporting.model``.
GAP_ANNEX_REFERENCE = "anexo de tramos de EventRecordID faltantes"


class GapInvariantError(ValueError):
    """El resultado no cumple faltantes + únicos == span o los tramos no son coherentes."""


@dataclass(frozen=True)
class RecordGapReport:
    """Resultado del análisis de una secuencia de EventRecordID."""

    first: int
    last: int
    unique: int
    missing: int
    ranges: tuple[tuple[int, int], ...]          # tramos faltantes [inicio, fin] inclusivos
    duplicates: dict[int, int] = field(default_factory=dict)   # id -> apariciones (>1)

    @property
    def span(self) -> int:
        return self.last - self.first + 1

    def ranges_text(self) -> list[str]:
        return [f"{a}" if a == b else f"{a}-{b}" for a, b in self.ranges]


def record_id_gaps(ids: Iterable[int]) -> RecordGapReport:
    """Calcula los tramos faltantes de una secuencia de EventRecordID.

    Raises:
        ValueError: si ``ids`` está vacío.
        GapInvariantError: si el resultado no supera ``check_invariant``.
    """
    counts = Counter(int(i) for i in ids)
    if not counts:
        raise ValueError("secuencia de EventRecordID vacía")
    present = sorted(counts)
    ranges = tuple((a + 1, b - 1) for a, b in zip(present, present[1:]) if b - a > 1)
    first, last = present[0], present[-1]
    missing = (last - first + 1) - len(present)
    report = RecordGapReport(first, last, len(present), missing, ranges,
                             {i: n for i, n in counts.items() if n > 1})
    check_invariant(report)
    return report


def check_invariant(report: RecordGapReport) -> None:
    """faltantes + únicos == span; tramos ordenados, disjuntos y sin IDs presentes."""
    in_ranges = sum(b - a + 1 for a, b in report.ranges)
    if report.missing + report.unique != report.span or in_ranges != report.missing:
        raise GapInvariantError(f"invariante de huecos roto: {report}")
    prev_end = report.first - 1
    for a, b in report.ranges:
        if not (prev_end < a <= b < report.last + 1):
            raise GapInvariantError(f"tramos no ordenados o solapados: {report.ranges}")
        prev_end = b
    # Ningún ID presente cae dentro de un tramo: el recuento lo garantiza (in_ranges ==
    # missing y los tramos están entre IDs consecutivos), sin necesidad de recorrer cada ID.
