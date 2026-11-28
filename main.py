"""Punto de entrada de EVTX Forensic Analyzer.

Sin argumentos abre la interfaz gráfica. Los subcomandos permiten usar la
herramienta desde la consola (automatización, servidores sin escritorio).

Uso: ver ``EXAMPLES`` o ``python main.py --help``.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path


def configure_tcl_tk(environ: dict | None = None, base_prefix: str | None = None) -> dict:
    """Define ``TCL_LIBRARY`` y ``TK_LIBRARY`` si faltan y Tcl/Tk está en ``<base_prefix>/tcl``.

    En Windows, al ejecutar desde un entorno virtual o desde ciertas terminales, Tkinter puede
    no encontrar ``init.tcl`` ("Can't find a usable init.tcl"). El instalador oficial de
    Python deja las bibliotecas en ``<sys.base_prefix>/tcl/tcl8.x`` y ``tk8.x``; se apuntan
    ahí solo si existen y si el usuario no definió ya las variables. En el ejecutable
    generado con PyInstaller no se toca nada: su propio cargador las configura.
    Devuelve las variables que se definieron.
    """
    env = os.environ if environ is None else environ
    if getattr(sys, "frozen", False):
        return {}
    root = Path(base_prefix or sys.base_prefix) / "tcl"
    found: dict[str, str] = {}
    for var, prefix, marker in (("TCL_LIBRARY", "tcl", "init.tcl"), ("TK_LIBRARY", "tk", "tk.tcl")):
        if env.get(var):
            continue
        candidates = sorted(root.glob(f"{prefix}8.*"), reverse=True) if root.is_dir() else []
        for directory in candidates:
            if (directory / marker).is_file():
                env[var] = found[var] = str(directory)
                break
    return found


configure_tcl_tk()

from evtx_analyzer import __app_name__, __version__  # noqa: E402
from evtx_analyzer.core.case_manager import CaseManager  # noqa: E402


EXAMPLES = r"""
ejemplos:
  python main.py                                   abre la interfaz gráfica
  python main.py nuevo-caso --nombre "Intrusión RDP" --investigador "Nombre Apellido"
  python main.py registrar --numero CASO-2026-0001 C:\evidencias\Security.evtx
  python main.py analizar  --numero CASO-2026-0001            (todas las evidencias)
  python main.py analizar  --numero CASO-2026-0001 EV-XXXXXXXX
  python main.py verificar --numero CASO-2026-0001 EV-XXXXXXXX
  python main.py informe   --numero CASO-2026-0001 --formatos html,pdf,json,csv

códigos de salida: 0 correcto · 1 error · 2 la evidencia no supera la verificación de integridad
"""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="evtx-analyzer", epilog=EXAMPLES, formatter_class=argparse.RawDescriptionHelpFormatter,
        description=f"{__app_name__} v{__version__}: análisis forense de registros .evtx "
                    "(ISO/IEC 27037 · NIST SP 800-86). Sin subcomando abre la interfaz gráfica.")
    parser.add_argument("--version", action="version", version=f"{__app_name__} {__version__}")
    parser.add_argument("--cases-dir", default="cases",
                        help="carpeta donde se guardan los casos (por defecto: ./cases)")
    sub = parser.add_subparsers(dest="cmd", metavar="subcomando")
    sub.add_parser("gui", help="Abrir la interfaz gráfica (por defecto)")

    p = sub.add_parser("nuevo-caso", help="registrar un caso")
    p.add_argument("--numero")
    p.add_argument("--nombre", required=True)
    p.add_argument("--investigador", required=True)
    p.add_argument("--descripcion", default="")
    p.add_argument("--observaciones", default="")
    p.add_argument("--organizacion", default="")
    p.add_argument("--autoridad", default="", help="autoridad destinataria del informe (opcional)")
    p.add_argument("--expediente", default="", help="expediente o causa (opcional)")
    p.add_argument("--localidad", default="", help="localidad de emisión del informe (opcional)")

    p = sub.add_parser("registrar", help="identificar evidencia y calcular el hash PRE")
    p.add_argument("--numero", required=True)
    p.add_argument("archivo")

    p = sub.add_parser("analizar", help="parsing, timeline, sesiones y hallazgos "
                                        "(ejecución desatendida)")
    p.add_argument("--numero", required=True)
    p.add_argument("evidencia_id", nargs="?",
                   help="evidencia a analizar; si se omite se analizan todas las del caso")
    p.add_argument("--todos", action="store_true",
                   help="incluir eventos fuera del catálogo forense en la timeline")

    p = sub.add_parser("verificar", help="hash POST y dictamen de integridad")
    p.add_argument("--numero", required=True)
    p.add_argument("evidencia_id")

    p = sub.add_parser("informe", help="análisis completo del caso e informe pericial")
    p.add_argument("--numero", required=True)
    p.add_argument("--formatos", default="html,pdf,json,csv",
                   help="lista separada por comas: html, pdf, json, csv")
    p.add_argument("--salida", default="", help="carpeta de destino (por defecto, reports/ del caso)")
    p.add_argument("--nombre", default="", help="nombre base de los archivos")

    args = parser.parse_args(argv)
    try:
        return _dispatch(args)
    except KeyboardInterrupt:
        print("\nOperación cancelada por el usuario.", file=sys.stderr)
        return 1
    except (ValueError, OSError, KeyError, RuntimeError) as exc:
        # Errores esperables (caso inexistente, archivo no EVTX, datos inválidos): sin traceback.
        print(f"Error: {exc}", file=sys.stderr)
        return 1


def _dispatch(args) -> int:
    if args.cmd in (None, "gui"):
        return _launch_gui(args.cases_dir)
    manager = CaseManager(args.cases_dir)

    if args.cmd == "nuevo-caso":
        case = manager.create_case(args.numero or manager.next_case_number(), args.nombre,
                                   args.investigador, description=args.descripcion,
                                   observations=args.observaciones,
                                   organization=args.organizacion, authority=args.autoridad,
                                   case_reference=args.expediente, locality=args.localidad)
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
        if args.evidencia_id is None:
            return _analyze_case(args)
        return _analyze(manager, args)
    elif args.cmd == "informe":
        return _report(args)
    elif args.cmd == "verificar":
        case = manager.load(args.numero)
        result = manager.verify_evidence(case, args.evidencia_id)
        print(result.verdict)
        return 0 if result.is_intact else 2
    return 0


def _launch_gui(cases_dir: str) -> int:
    try:
        from evtx_analyzer.gui import run
    except ImportError as exc:  # pragma: no cover - depende de la instalación
        print(f"No se pudo cargar la interfaz gráfica ({exc}).\n"
              "Instale las dependencias con: pip install -r requirements.txt\n"
              "En Linux puede requerir además el paquete del sistema python3-tk.",
              file=sys.stderr)
        return 1
    run(cases_dir)
    return 0


def _analyze(manager: CaseManager, args) -> int:
    import json

    from evtx_analyzer.analysis import ForensicAnalyzer

    case = manager.load(args.numero)
    item = case.get_evidence(args.evidencia_id)
    case.log_action("ANALISIS_INICIADO", f"Parsing de {item.file_name} con python-evtx",
                    item.evidence_id)
    result = ForensicAnalyzer().analyze_files(
        [item.source_path],
        progress=lambda name, i, n, d, t: print(f"\r  {name}: chunk {d}/{t}", end=""))
    print()
    stats = result.parse_stats[0]
    stats.apply_to(item)
    timeline = result.timeline if args.todos else result.relevant

    out = manager.exports_dir(case)
    csv_path = timeline.export_csv(out / f"{item.evidence_id}_timeline.csv")
    json_path = out / f"{item.evidence_id}_analisis.json"
    json_path.write_text(json.dumps(result.to_dict(), ensure_ascii=False, indent=2),
                         encoding="utf-8")
    case.log_action("ANALISIS_FINALIZADO",
                    f"{stats.records_parsed}/{stats.records_seen} registros, "
                    f"{len(result.findings)} hallazgos, {stats.records_failed} errores",
                    item.evidence_id)
    integrity = manager.verify_evidence(case, item.evidence_id)  # hash POST + guardado

    summary = result.summary
    print(f"Registros: {stats.records_parsed}/{stats.records_seen} "
          f"({stats.success_rate:.1f}%), errores {stats.records_failed}, "
          f"{stats.duration_seconds:.1f}s")
    print(f"Equipo: {item.source_computer or '-'} | SO: {item.source_os or '-'}")
    print(f"Periodo: {summary.start} -> {summary.end}")
    print(f"Eventos relevantes: {summary.relevant_events} | sesiones: {summary.sessions_total}")
    print(f"Hallazgos ({len(result.findings)}):")
    for f in result.findings:
        print(f"  [{f.severity.label:<11}] {f.rule_id} {f.title}")
    print(f"Riesgo global: {summary.risk_verdict}")
    print(f"Timeline CSV: {csv_path}\nResultado JSON: {json_path}")
    print(integrity.verdict)
    return 0 if integrity.is_intact else 2


def _analyze_case(args) -> int:
    """Análisis desatendido de todas las evidencias del caso (mismo flujo que la GUI)."""
    from evtx_analyzer.gui.controller import AppController

    ctl = AppController(args.cases_dir)
    case = ctl.open_case(args.numero)
    print(f"Analizando {len(case.evidence)} evidencia(s) del caso {case.case_number}...")
    result = ctl.analyze()
    s = result.summary
    print(f"Registros: {s.total_events} ({s.relevant_events} de interés forense) | "
          f"periodo {s.start} -> {s.end}")
    print(f"Hallazgos ({len(result.findings)}):")
    for f in result.findings:
        print(f"  [{f.severity.label:<11}] {f.rule_id} {f.title}")
    print(f"Riesgo global: {s.risk_verdict}")
    intact = all(r.is_intact for r in ctl.integrity.values())
    for item in case.evidence:
        print(f"  {item.evidence_id} {item.file_name}: {ctl.integrity[item.evidence_id].verdict}")
    print(f"Exportaciones: {ctl.manager.exports_dir(case)}")
    return 0 if intact else 2


def _report(args) -> int:
    from evtx_analyzer.gui.controller import AppController

    ctl = AppController(args.cases_dir)
    case = ctl.open_case(args.numero)
    print(f"Analizando {len(case.evidence)} evidencia(s) del caso {case.case_number}...")
    ctl.analyze()
    defaults = ctl.report_defaults()
    files = ctl.generate_report([f.strip() for f in args.formatos.split(",")],
                                args.salida or defaults["out_dir"],
                                args.nombre or defaults["basename"])
    for f in files:
        print(f"  {f.format.upper():<5} {f.path}  SHA-256 {f.sha256}")
    print(f"Riesgo global: {ctl.result.summary.risk_verdict}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
