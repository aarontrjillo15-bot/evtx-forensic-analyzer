"""Punto de entrada de EVTX Forensic Analyzer.

En la Fase 1 ofrece una CLI mínima para crear un caso, registrar una evidencia
.evtx y verificar su integridad. La interfaz gráfica se incorpora en la Fase 4.

Uso:
    python main.py nuevo-caso --numero CASO-2026-0001 --nombre "..." --investigador "..."
    python main.py registrar --numero CASO-2026-0001 ruta/Security.evtx
    python main.py analizar  --numero CASO-2026-0001 EV-XXXXXXXX
    python main.py verificar --numero CASO-2026-0001 EV-XXXXXXXX
"""

from __future__ import annotations

import argparse
import sys

from evtx_analyzer import __app_name__, __version__
from evtx_analyzer.core.case_manager import CaseManager
from evtx_analyzer.core.models import Severity


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="evtx-analyzer",
                                     description=f"{__app_name__} v{__version__}")
    parser.add_argument("--cases-dir", default="cases")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("nuevo-caso", help="Etapa 1: registrar un caso")
    p.add_argument("--numero")
    p.add_argument("--nombre", required=True)
    p.add_argument("--investigador", required=True)
    p.add_argument("--descripcion", default="")
    p.add_argument("--observaciones", default="")

    p = sub.add_parser("registrar", help="Etapas 2 y 3: identificar evidencia y hash PRE")
    p.add_argument("--numero", required=True)
    p.add_argument("archivo")

    p = sub.add_parser("analizar", help="Etapa 4: parsing, timeline y sesiones")
    p.add_argument("--numero", required=True)
    p.add_argument("evidencia_id")
    p.add_argument("--todos", action="store_true",
                   help="incluir eventos fuera del catálogo forense en la timeline")

    p = sub.add_parser("verificar", help="Etapa 3: hash POST y dictamen de integridad")
    p.add_argument("--numero", required=True)
    p.add_argument("evidencia_id")

    args = parser.parse_args(argv)
    manager = CaseManager(args.cases_dir)

    if args.cmd == "nuevo-caso":
        case = manager.create_case(args.numero or manager.next_case_number(), args.nombre,
                                   args.investigador, description=args.descripcion,
                                   observations=args.observaciones)
        print(f"Caso creado: {case.case_number}")
    elif args.cmd == "registrar":
        case = manager.load(args.numero)
        item = manager.register_evidence(case, args.archivo)
        pre = item.pre_hash
        print(f"Evidencia {item.evidence_id}: {item.file_name} ({item.size_human})")
        if item.header:
            print(f"  EVTX v{item.header.version}, chunks={item.header.chunk_count}, "
                  f"registros~{item.header.estimated_records}, dirty={item.header.is_dirty}")
        print(f"  MD5    {pre.md5}\n  SHA-1  {pre.sha1}\n  SHA-256 {pre.sha256}")
    elif args.cmd == "analizar":
        return _analyze(manager, args)
    elif args.cmd == "verificar":
        case = manager.load(args.numero)
        result = manager.verify_evidence(case, args.evidencia_id)
        print(result.verdict)
        return 0 if result.is_intact else 2
    return 0


def _analyze(manager: CaseManager, args) -> int:
    from evtx_analyzer.analysis import Timeline, build_sessions
    from evtx_analyzer.parser import EvtxReader

    case = manager.load(args.numero)
    item = case.get_evidence(args.evidencia_id)
    case.log_action("ANALISIS_INICIADO", f"Parsing de {item.file_name} con python-evtx",
                    item.evidence_id)
    reader = EvtxReader(item.source_path, only_relevant=not args.todos)
    events = reader.read_all(progress=lambda d, t: print(f"\r  chunks {d}/{t}", end=""))
    print()
    stats = reader.stats
    stats.apply_to(item)
    timeline = Timeline(events)
    sessions = build_sessions(timeline)

    out = manager.exports_dir(case)
    csv_path = timeline.export_csv(out / f"{item.evidence_id}_timeline.csv")
    case.log_action("ANALISIS_FINALIZADO",
                    f"{stats.records_parsed}/{stats.records_seen} registros, "
                    f"{len(timeline)} en timeline, {stats.records_failed} errores",
                    item.evidence_id)
    result = manager.verify_evidence(case, item.evidence_id)  # hash POST + guardado

    print(f"Registros: {stats.records_parsed}/{stats.records_seen} "
          f"({stats.success_rate:.1f}%), errores {stats.records_failed}, "
          f"{stats.duration_seconds:.1f}s")
    print(f"Equipo: {item.source_computer or '-'} | SO: {item.source_os or '-'}")
    print(f"Periodo: {timeline.start} -> {timeline.end}")
    print("Eventos del catálogo:", dict(sorted(timeline.count_by("event_id").items())))
    print(f"Sesiones de usuario reconstruidas: {len(sessions)}")
    for ev in timeline.filter(min_severity=Severity.HIGH)[:15]:
        print(f"  [{ev.severity.label}] {ev.timestamp:%Y-%m-%d %H:%M:%S} #{ev.record_id} {ev.summary}")
    print(f"Timeline CSV: {csv_path}")
    print(result.verdict)
    return 0 if result.is_intact else 2


if __name__ == "__main__":
    sys.exit(main())
