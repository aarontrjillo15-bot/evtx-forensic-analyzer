"""Orquestador del análisis forense (Etapas 4 y 5).

``ForensicAnalyzer`` es el único punto de entrada que necesitan la GUI y el
generador de informes::

    analyzer = ForensicAnalyzer()
    result = analyzer.analyze_files(["Security.evtx", "System.evtx"])
    result.findings          # hallazgos ordenados por severidad
    result.summary.to_dict() # estadísticas para gráficos y tablas

Flujo: lectura en streaming de cada archivo -> timeline unificada ->
resolución de SID -> reconstrucción de sesiones -> detectores -> resumen.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Callable, Iterable, Optional, Sequence

from ..core.models import EvtxEvent, Finding, Severity
from ..parser.evtx_reader import EvtxReader, ParseStats
from .detectors import DetectionConfig, DetectionContext, Detector, run_detectors
from .sessions import LogonSession, build_sessions
from .sid_resolver import SidResolver
from .stats import ForensicSummary, build_summary
from .timeline import Timeline

#: (archivo_actual, índice, total_archivos, chunks_hechos, chunks_totales)
FileProgress = Callable[[str, int, int, int, int], None]


@dataclass
class AnalysisResult:
    timeline: Timeline
    sessions: list[LogonSession]
    findings: list[Finding]
    summary: ForensicSummary
    resolver: SidResolver
    config: DetectionConfig
    parse_stats: list[ParseStats] = field(default_factory=list)

    @property
    def relevant(self) -> Timeline:
        """Solo eventos del catálogo forense (para la tabla principal de la GUI)."""
        return self.timeline.filter(only_relevant=True)

    def findings_at_least(self, severity: Severity) -> list[Finding]:
        return [f for f in self.findings if f.severity >= severity]

    def events_for(self, finding: Finding) -> list[EvtxEvent]:
        """Eventos de soporte de un hallazgo (para el detalle y los anexos)."""
        ids = set(finding.record_ids)
        sources = set(finding.extra.get("sources", []))
        return [e for e in self.timeline
                if e.record_id in ids and (not sources or e.source_file in sources)]

    def to_dict(self) -> dict:
        return {
            "summary": self.summary.to_dict(),
            "findings": [f.to_dict() for f in self.findings],
            "sessions": [s.to_dict() for s in self.sessions],
            "sid_map": self.resolver.to_dict(),
            "detection_config": self.config.to_dict(),
            "parse_stats": [p.to_dict() for p in self.parse_stats],
        }


class ForensicAnalyzer:
    def __init__(self, config: Optional[DetectionConfig] = None,
                 detectors: Optional[Sequence[Detector]] = None):
        self.config = config or DetectionConfig()
        self.detectors = detectors

    def analyze_events(self, events: Iterable[EvtxEvent], *, complete: bool = True,
                       parse_stats: Optional[list[ParseStats]] = None) -> AnalysisResult:
        """Analiza eventos ya normalizados.

        Args:
            complete: ``True`` si se incluyen todos los registros de cada archivo
                (habilita la detección de saltos de EventRecordID).
        """
        timeline = Timeline(events)
        resolver = SidResolver(timeline)
        sessions = build_sessions(timeline)
        ctx = DetectionContext(timeline=timeline, resolver=resolver, config=self.config,
                               complete=complete)
        findings = run_detectors(ctx, self.detectors)
        summary = build_summary(timeline, findings, sessions, resolver)
        return AnalysisResult(timeline, sessions, findings, summary, resolver, self.config,
                              parse_stats or [])

    def analyze_files(self, paths: Sequence[str | os.PathLike],
                      progress: Optional[FileProgress] = None,
                      cancel_flag: Optional[Callable[[], bool]] = None) -> AnalysisResult:
        """Lee uno o varios .evtx (todos sus registros) y ejecuta el análisis completo."""
        events: list[EvtxEvent] = []
        stats: list[ParseStats] = []
        total = len(paths)
        for idx, path in enumerate(paths):
            reader = EvtxReader(path)
            cb = None
            if progress is not None:
                name = os.path.basename(str(path))
                cb = (lambda d, t, _n=name, _i=idx: progress(_n, _i, total, d, t))
            events.extend(reader.iter_events(cb, cancel_flag))
            stats.append(reader.stats)
        complete = all(s.records_failed == 0 for s in stats)
        return self.analyze_events(events, complete=complete, parse_stats=stats)
