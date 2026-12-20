"""Orquestador del análisis forense (parser + motor de correlación).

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

from ..core.models import EvtxEvent, Finding, Severity, evidence_key
from ..parser.evtx_reader import EvtxReader, ParseStats, count_expected_records
from .contamination import CROSS_DOMAIN, TIME_GAP, AnalysisWarning, detect_contamination
from .detectors import DetectionConfig, DetectionContext, Detector, run_detectors
from .sessions import LogonSession, build_sessions
from .sid_resolver import SidResolver
from .stats import ForensicSummary, build_summary
from .timeline import Timeline

#: (archivo_actual, índice, total_archivos, chunks_hechos, chunks_totales)
FileProgress = Callable[[str, int, int, int, int], None]
#: (archivo_actual, registros_leídos_total, registros_esperados_total)
RecordProgress = Callable[[str, int, int], None]


@dataclass
class AnalysisResult:
    timeline: Timeline
    sessions: list[LogonSession]
    findings: list[Finding]
    summary: ForensicSummary
    resolver: SidResolver
    config: DetectionConfig
    parse_stats: list[ParseStats] = field(default_factory=list)
    #: advertencias sobre la coherencia de la evidencia (varios dominios, brechas > 180 días)
    warnings: list[AnalysisWarning] = field(default_factory=list)

    @property
    def cross_domain_warning(self) -> Optional[AnalysisWarning]:
        return next((w for w in self.warnings if w.code == CROSS_DOMAIN), None)

    @property
    def time_gap_warning(self) -> Optional[AnalysisWarning]:
        return next((w for w in self.warnings if w.code == TIME_GAP), None)

    @property
    def filtered_files(self) -> list[str]:
        """Archivos cuyos primeros registros presentan saltos de EventRecordID."""
        return [os.path.basename(p.file_path) for p in self.parse_stats if p.looks_filtered]

    @property
    def relevant(self) -> Timeline:
        """Solo eventos del catálogo forense (para la tabla principal de la GUI)."""
        return self.timeline.filter(only_relevant=True)

    def findings_at_least(self, severity: Severity) -> list[Finding]:
        return [f for f in self.findings if f.severity >= severity]

    def events_for(self, finding: Finding) -> list[EvtxEvent]:
        """Eventos de soporte de un hallazgo (para el detalle y los anexos)."""
        keys = finding.extra.get("support_keys")
        if keys:   # A″3: soporte exacto (archivo, registro) en hallazgos de varios archivos
            wanted = {(k, int(r)) for k, r in keys}
            return [e for e in self.timeline
                    if (evidence_key(e.source_file), e.record_id) in wanted]
        ids = set(finding.record_ids)
        sources = set(finding.extra.get("sources", []))
        return [e for e in self.timeline if e.record_id in ids
                and (not sources or evidence_key(e.source_file) in sources)]

    def to_dict(self) -> dict:
        return {
            "summary": self.summary.to_dict(),
            "findings": [f.to_dict() for f in self.findings],
            "sessions": [s.to_dict() for s in self.sessions],
            "sid_map": self.resolver.to_dict(),
            "detection_config": self.config.to_dict(),
            "parse_stats": [p.to_dict() for p in self.parse_stats],
            "warnings": [w.to_dict() for w in self.warnings],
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
        stats = parse_stats or []
        ctx = DetectionContext(
            timeline=timeline, resolver=resolver, config=self.config, complete=complete,
            # Claves por ruta completa, igual que EvtxEvent.source_file (no por nombre base).
            filtered_sources=frozenset(evidence_key(p.file_path)
                                       for p in stats if p.looks_filtered),
            records_seen={evidence_key(p.file_path): p.records_seen for p in stats},
            incomplete_sources=frozenset(evidence_key(p.file_path)
                                         for p in stats if p.incomplete_copy),
            header_complete_sources=frozenset(evidence_key(p.file_path)
                                              for p in stats if p.header_complete))
        findings = run_detectors(ctx, self.detectors)
        summary = build_summary(timeline, findings, sessions, resolver)
        # La cobertura temporal ya se calculó en el resumen: se la pasamos para que la
        # advertencia y el informe citen el mismo resultado sin recorrer la cronología otra vez.
        warnings = (detect_contamination(timeline, coverage=summary.coverage,
                                         resolver=resolver)
                    + list(ctx.diagnostics))
        return AnalysisResult(timeline, sessions, findings, summary, resolver, self.config,
                              parse_stats or [], warnings)

    def analyze_files(self, paths: Sequence[str | os.PathLike],
                      progress: Optional[FileProgress] = None,
                      cancel_flag: Optional[Callable[[], bool]] = None,
                      record_progress: Optional[RecordProgress] = None,
                      stage: Optional[Callable[[str], None]] = None) -> AnalysisResult:
        """Lee uno o varios .evtx (todos sus registros) y ejecuta el análisis completo.

        Args:
            progress: por chunk ``(archivo, índice, n_archivos, chunks, total_chunks)``.
            record_progress: global ``(archivo, registros_leídos, registros_esperados)``.
            stage: notifica la etapa actual ("Correlacionando eventos...").
        """
        events: list[EvtxEvent] = []
        stats: list[ParseStats] = []
        total = len(paths)
        expected = sum(count_expected_records(p) for p in paths) if record_progress else 0
        done_before = 0
        for idx, path in enumerate(paths):
            reader = EvtxReader(path)
            name = os.path.basename(str(path))
            if stage is not None:
                stage(f"Leyendo {name} ({idx + 1}/{total})")
            cb = None
            if progress is not None:
                cb = (lambda d, t, _n=name, _i=idx: progress(_n, _i, total, d, t))
            rcb = None
            if record_progress is not None:
                rcb = (lambda seen, _exp, _n=name, _b=done_before:
                       record_progress(_n, _b + seen, max(expected, _b + seen)))
            events.extend(reader.iter_events(cb, cancel_flag, rcb))
            stats.append(reader.stats)
            done_before += reader.stats.records_seen
        if stage is not None:
            stage("Correlacionando eventos y ejecutando detectores")
        complete = all(s.records_failed == 0 for s in stats)
        return self.analyze_events(events, complete=complete, parse_stats=stats)
