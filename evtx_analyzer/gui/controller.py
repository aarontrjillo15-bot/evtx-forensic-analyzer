"""Controlador de la aplicación (lógica de presentación sin Tkinter).

Las vistas solo dibujan; toda acción forense pasa por ``AppController``, que
orquesta las 6 etapas y deja constancia en la cadena de custodia. Al no
depender de Tkinter, se prueba con pytest sin pantalla.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from ..analysis.detectors import DetectionConfig
from ..analysis.engine import AnalysisResult, ForensicAnalyzer
from ..analysis.timeline import Timeline
from ..core.case_manager import EVIDENCE_TYPES, Case, CaseManager, CaseValidationError
from ..core.evidence import EvidenceItem
from ..core.hash_verifier import HashStage, IntegrityResult
from ..core.models import EvtxEvent, Finding, Severity, evidence_key
# Separador de miles del español: una sola implementación, en core.text, para que la
# interfaz y el informe no puedan divergir. Las vistas lo importan desde aquí.
from ..core.text import fmt_dec, fmt_int  # noqa: F401
from ..parser.evtx_reader import (  # noqa: F401 - FILTERED_EXPORT_NOTICE lo usan las vistas
    FILTERED_EXPORT_NOTICE, fetch_record_xml, probe_filtered_export)
from .workers import Reporter


@dataclass
class TimelineQuery:
    """Filtros de la vista de timeline."""

    text: str = ""
    event_ids: list[int] = field(default_factory=list)
    min_severity: Optional[Severity] = None
    user: str = ""
    start: Optional[datetime] = None
    end: Optional[datetime] = None
    only_relevant: bool = True
    #: eventos concretos (p. ej. los que respaldan un hallazgo): {(archivo, record_id)}
    records: Optional[set[tuple[str, int]]] = None
    label: str = ""

    @property
    def is_default(self) -> bool:
        return not (self.text or self.event_ids or self.min_severity is not None or self.user
                    or self.start or self.end or self.records is not None)


def parse_event_ids(text: str) -> list[int]:
    """'4624, 4625 4720' -> [4624, 4625, 4720]. Ignora tokens no numéricos."""
    ids = []
    for token in text.replace(";", ",").replace(" ", ",").split(","):
        token = token.strip()
        if token.isdigit():
            ids.append(int(token))
    return ids


def parse_date(text: str, end_of_day: bool = False) -> Optional[datetime]:
    """Acepta 'AAAA-MM-DD' o 'AAAA-MM-DD HH:MM' (UTC)."""
    text = (text or "").strip()
    if not text:
        return None
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d"):
        try:
            dt = datetime.strptime(text, fmt).replace(tzinfo=timezone.utc)
            if fmt == "%Y-%m-%d" and end_of_day:
                dt = dt.replace(hour=23, minute=59, second=59)
            return dt
        except ValueError:
            continue
    raise ValueError(f"Fecha inválida: '{text}'. Use AAAA-MM-DD o AAAA-MM-DD HH:MM")


def human_size(n: int) -> str:
    size = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024 or unit == "TB":
            return f"{size:.0f} {unit}" if unit == "B" else f"{fmt_dec(size)} {unit}"
        size /= 1024
    return f"{n} B"


def human_duration(seconds: float) -> str:
    seconds = int(seconds)
    if seconds >= 365 * 86400:
        return f"{seconds / (365.25 * 86400):.1f} años".replace(".", ",")
    if seconds >= 60 * 86400:
        return f"{seconds / (30.44 * 86400):.1f} meses".replace(".", ",")
    days, rem = divmod(seconds, 86400)
    hours, rem = divmod(rem, 3600)
    minutes = rem // 60
    if days:
        return f"{days} d {hours} h"
    if hours:
        return f"{hours} h {minutes} min"
    return f"{minutes} min"




class AppController:
    def __init__(self, cases_dir: str | os.PathLike = "cases",
                 config: Optional[DetectionConfig] = None):
        self.manager = CaseManager(cases_dir)
        self.config = config or DetectionConfig()
        self.case: Optional[Case] = None
        self.result: Optional[AnalysisResult] = None
        self.integrity: dict[str, IntegrityResult] = {}
        self.listeners: list = []

    # --- notificación a las vistas -------------------------------------------------
    def subscribe(self, callback) -> None:
        self.listeners.append(callback)

    def notify(self, what: str) -> None:
        for cb in list(self.listeners):
            cb(what)

    # --- Gestión del caso -----------------------------------------------------------------
    def list_cases(self) -> list[dict]:
        return self.manager.list_cases()

    def suggest_case_number(self) -> str:
        return self.manager.next_case_number()

    def create_case(self, form: dict[str, str]) -> Case:
        date_text = form.get("analysis_date", "").strip()
        analysis_date = parse_date(date_text) if date_text else None
        case = self.manager.create_case(
            form.get("case_number", ""), form.get("case_name", ""),
            form.get("investigator", ""),
            evidence_type=form.get("evidence_type") or EVIDENCE_TYPES[0],
            description=form.get("description", ""),
            observations=form.get("observations", ""),
            organization=form.get("organization", ""),
            authority=form.get("authority", ""),
            case_reference=form.get("case_reference", ""),
            locality=form.get("locality", ""),
            analysis_date=analysis_date,
            context=form.get("context", ""),
        )
        self._set_case(case)
        return case

    def open_case(self, case_number: str) -> Case:
        self._set_case(self.manager.load(case_number))
        return self.case

    def update_case(self, form: dict[str, str]) -> None:
        case = self._require_case()
        changed = []
        for key in ("case_name", "investigator", "organization", "description", "observations",
                    "evidence_type", "authority", "case_reference", "locality", "context"):
            if key in form and form[key].strip() != getattr(case, key):
                setattr(case, key, form[key].strip())
                changed.append(key)
        if changed:
            case.validate()
            case.log_action("CASO_ACTUALIZADO", f"Campos modificados: {', '.join(changed)}")
            self.manager.save(case)
            self.notify("case")

    def _set_case(self, case: Case) -> None:
        self.case = case
        self.result = None
        self.integrity = {}
        self.notify("case")

    def _require_case(self) -> Case:
        if self.case is None:
            raise CaseValidationError("Primero cree o abra un caso.")
        return self.case

    # --- Evidencia + hash PRE --------------------------------------------------
    def add_evidence(self, path: str, reporter: Optional[Reporter] = None) -> EvidenceItem:
        case = self._require_case()
        path = str(path).strip().strip("{}")  # tkinterdnd2 envuelve rutas con espacios
        if not path.lower().endswith(".evtx"):
            raise CaseValidationError("Solo se admiten archivos .evtx.")
        if not os.access(path, os.R_OK):
            raise PermissionError(f"No hay permiso de lectura sobre {path}. Si es un log "
                                  "activo de Windows, exporte una copia con wevtutil epl.")
        size = os.path.getsize(path)

        def progress(done, total):
            if reporter:
                reporter.progress(done / total if total else 1.0,
                                  f"Calculando MD5 / SHA-1 / SHA-256: {human_size(done)} de "
                                  f"{human_size(total)}")

        if reporter:
            reporter.progress(0.0, f"Identificando {os.path.basename(path)} ({human_size(size)})")
        item = self.manager.register_evidence(case, path, progress=progress)
        # Advertencia temprana: saltos de EventRecordID desde los primeros registros.
        item.looks_filtered = probe_filtered_export(path)
        if item.looks_filtered:
            self.manager.save(case)
        self.result = None
        return item

    # --- Análisis + hash POST ----------------------------------------------------
    def analyze(self, reporter: Optional[Reporter] = None) -> AnalysisResult:
        case = self._require_case()
        if not case.evidence:
            raise CaseValidationError("Agregue al menos una evidencia .evtx antes de analizar.")
        paths = [e.source_path for e in case.evidence]
        names = ", ".join(e.file_name for e in case.evidence)
        case.log_action("ANALISIS_INICIADO", f"Análisis de {names} con python-evtx")

        def rec(name, done, total):
            if reporter:
                reporter.progress(0.85 * done / total if total else None,
                                  f"Procesando registro {fmt_int(done)} de {fmt_int(total)}  ·  {name}")

        def stage(msg):
            if reporter:
                reporter.progress(None if msg.startswith("Correlacionando") else 0.0, msg)

        analyzer = ForensicAnalyzer(self.config)
        result = analyzer.analyze_files(
            paths, record_progress=rec, stage=stage,
            cancel_flag=(reporter.cancelled if reporter else None))
        for item, stats in zip(case.evidence, result.parse_stats):
            stats.apply_to(item)

        total_errors = sum(s.records_failed for s in result.parse_stats)
        case.log_action("ANALISIS_FINALIZADO",
                        f"{fmt_int(result.summary.total_events)} registros, "
                        f"{len(result.findings)} hallazgos, {total_errors} errores de lectura")

        # Hash POST: la evidencia no debe haber cambiado durante el análisis.
        n = len(case.evidence)
        for idx, item in enumerate(case.evidence):
            def hprog(done, total, _i=idx, _name=item.file_name):
                if reporter:
                    frac = (done / total) if total else 1.0
                    reporter.progress(0.9 + 0.1 * (_i + frac) / n,
                                      f"Verificando integridad POST-análisis: {_name}")
            self.integrity[item.evidence_id] = self.manager.verify_evidence(
                case, item.evidence_id, HashStage.POST_ANALYSIS, progress=hprog)

        self._export(result)
        self.result = result
        if reporter:
            reporter.progress(1.0, "Análisis completado")
        return result

    def _export(self, result: AnalysisResult) -> None:
        case = self._require_case()
        out = self.manager.exports_dir(case)
        result.relevant.export_csv(out / "timeline_relevante.csv")
        (out / "analisis.json").write_text(
            json.dumps(result.to_dict(), ensure_ascii=False, indent=2), encoding="utf-8")

    def verify_now(self, evidence_id: str, reporter: Optional[Reporter] = None) -> IntegrityResult:
        """Verificación manual de integridad (botón "Verificar ahora")."""
        case = self._require_case()

        def prog(done, total):
            if reporter:
                reporter.progress(done / total if total else 1.0, "Recalculando hashes...")
        res = self.manager.verify_evidence(case, evidence_id, HashStage.MANUAL, progress=prog)
        self.integrity[evidence_id] = res
        return res

    # --- Informe pericial (UNE 197010) ----------------------------------------------------
    def _options_path(self) -> Path:
        case = self._require_case()
        return self.manager.case_dir(case.case_number) / "report_options.json"

    def report_options(self):
        """Datos judiciales del informe guardados para el caso (o los valores por defecto)."""
        import json
        from ..reporting import ReportOptions
        path = self._options_path()
        if path.is_file():
            try:
                return ReportOptions.from_dict(json.loads(path.read_text(encoding="utf-8")))
            except (OSError, ValueError, TypeError):
                pass
        case = self._require_case()
        return ReportOptions(authority=case.authority, expediente=case.case_reference,
                             locality=case.locality, requester=case.organization or "")

    def save_report_options(self, options) -> None:
        """Guarda las opciones del informe y sincroniza los datos del encargo en el caso."""
        import json
        self.update_case({"authority": options.authority, "case_reference": options.expediente,
                          "locality": options.locality})
        path = self._options_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(options.to_dict(), ensure_ascii=False, indent=2),
                        encoding="utf-8")

    def report_defaults(self) -> dict[str, str]:
        case = self._require_case()
        from ..reporting.exporters import STAMP_FORMAT, export_timestamp
        stamp = export_timestamp().strftime(STAMP_FORMAT)
        return {"out_dir": str(self.manager.reports_dir(case).resolve()),
                "basename": f"Informe_{case.case_number}_{stamp}"}

    def build_report(self, options=None, exported_at: Optional[datetime] = None) -> dict:
        from ..reporting import build_report
        case = self._require_case()
        if self.result is None:
            raise CaseValidationError("Ejecute el análisis antes de generar el informe pericial.")
        return build_report(case, self.result, options or self.report_options(),
                            exported_at=exported_at)

    def generate_report(self, formats: list[str], out_dir: str, basename: str,
                        reporter: Optional[Reporter] = None, options=None) -> list:
        """Genera el informe en los formatos pedidos y lo registra en la cadena de custodia."""
        from ..reporting import export_timestamp, generate_reports, stamp_basename
        formats = [f for f in formats if f]
        if not formats:
            raise CaseValidationError("Seleccione al menos un formato de salida.")
        basename = basename.strip()
        if not basename or any(ch in basename for ch in '\\/:*?"<>|'):
            raise CaseValidationError("El nombre del archivo está vacío o contiene caracteres "
                                      "no permitidos.")
        if reporter:
            reporter.progress(0.05, "Construyendo las 11 secciones del informe pericial")
        if options is not None:
            self.save_report_options(options)
        # Un único instante de emisión para el nombre del archivo, el informe y case.json.
        exported_at = export_timestamp()
        basename = stamp_basename(basename, exported_at)
        report = self.build_report(options, exported_at=exported_at)
        files = []
        for i, fmt in enumerate(formats):
            if reporter:
                reporter.progress(0.1 + 0.85 * i / len(formats),
                                  f"Generando informe {fmt.upper()}...")
            files.extend(generate_reports(report, out_dir, basename, [fmt]))
        case = self._require_case()
        for f in files:
            case.log_action("INFORME_GENERADO", f"{f.path.name} ({f.format.upper()}, "
                            f"{f.size} bytes) SHA-256={f.sha256} "
                            f"exported_at={exported_at.isoformat()}",
                            timestamp=exported_at)
        self.manager.save(case)
        self.notify("case")
        if reporter:
            reporter.progress(1.0, "Informe generado")
        return files

    def preview_report(self, options=None) -> Path:
        """HTML temporal para previsualizar (no se registra en la custodia)."""
        import tempfile
        from ..reporting import export_html
        target = Path(tempfile.gettempdir()) / f"preview_{self._require_case().case_number}.html"
        return export_html(self.build_report(options), target).path

    # --- consultas para las vistas ----------------------------------------------------------
    @property
    def has_result(self) -> bool:
        return self.result is not None

    def query_timeline(self, q: TimelineQuery) -> Timeline:
        if self.result is None:
            return Timeline()
        base = self.result.timeline
        if q.records is not None:
            base = Timeline(e for e in base if (e.source_file, e.record_id) in q.records)
        return base.filter(
            start=q.start, end=q.end, event_ids=q.event_ids or None,
            min_severity=q.min_severity, user=q.user or None, text=q.text or None,
            only_relevant=q.only_relevant,
        )

    def evidence_path_for(self, ev: EvtxEvent) -> Optional[str]:
        if self.case is None:
            return None
        for item in self.case.evidence:      # clave por ruta (A5)
            if evidence_key(item.source_path) == evidence_key(ev.source_file):
                return item.source_path
        for item in self.case.evidence:      # casos guardados con nombre base
            if ev.source_file == ev.source_name and item.file_name == ev.source_name:
                return item.source_path
        return None

    def event_xml(self, ev: EvtxEvent) -> str:
        path = self.evidence_path_for(ev)
        if path is None:
            raise FileNotFoundError(f"No se encuentra la evidencia {ev.source_name}")
        xml = fetch_record_xml(path, ev.record_id)
        if xml is None:
            raise LookupError(f"El registro #{ev.record_id} no se encontró en {ev.source_name}")
        return xml

    def event_details(self, ev: EvtxEvent) -> list[tuple[str, str]]:
        """Pares (campo, valor) legibles para el inspector."""
        lt = ev.logon_type
        rows = [
            ("Fecha y hora (UTC)", ev.timestamp.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]),
            ("Event ID", f"{ev.event_id} · {ev.description}"),
            ("Severidad", ev.severity.label),
            ("Categoría", ev.category.value),
            ("Interpretación", ev.summary),
            ("Canal / Proveedor", f"{ev.channel} · {ev.provider}"),
            ("Equipo", ev.computer),
            ("Nivel", f"{ev.level} ({ev.level_name})"),
            ("Record ID", str(ev.record_id)),
            ("Proceso / Hilo", f"{ev.process_id} / {ev.thread_id}"),
        ]
        if ev.audit_result:
            rows.append(("Resultado de auditoría", ev.audit_result))
        if ev.user_sid:
            rows.append(("SID del registro", self._resolve(ev.user_sid)))
        if ev.target_user:
            rows.append(("Cuenta", self._resolve(ev.target_user)))
        if lt is not None:
            rows.append(("Tipo de logon", f"{lt.value} · {lt.description}"))
        if ev.source_ip:
            rows.append(("IP de origen", ev.source_ip))
        if ev.event_id == 4625 and ev.failure_reason:
            rows.append(("Motivo del fallo", ev.failure_reason))
        rows.append(("Archivo de origen", ev.source_name))
        return rows

    def _resolve(self, value: str) -> str:
        if self.result and value.upper().startswith("S-1-"):
            return self.result.resolver.display(value)
        return value

    def finding_events(self, finding: Finding) -> list[EvtxEvent]:
        return self.result.events_for(finding) if self.result else []

    def finding_query(self, finding: Finding) -> TimelineQuery:
        """Consulta de timeline con exactamente los eventos que respaldan el hallazgo."""
        refs = {(e.source_file, e.record_id) for e in self.finding_events(finding)}
        return TimelineQuery(records=refs, only_relevant=False,
                             label=f"{finding.rule_id} · {finding.title}")

    def case_status(self) -> dict[str, Any]:
        """Resumen para la barra lateral."""
        if self.case is None:
            return {"title": "Sin caso abierto", "subtitle": "Cree o abra un caso", "state": "idle"}
        if self.result is not None:
            state = "analyzed"
        elif self.case.evidence:
            state = "ready"
        else:
            state = "empty"
        intact = [r.is_intact for r in self.integrity.values()]
        return {
            "title": self.case.case_number,
            "subtitle": self.case.case_name,
            "state": state,
            "evidence": len(self.case.evidence),
            "integrity": None if not intact else all(intact),
        }
