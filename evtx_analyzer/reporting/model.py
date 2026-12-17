"""Modelo del informe pericial (estructura UNE 197010).

``build_report`` reúne el caso, la cadena de custodia, la verificación
criptográfica y el resultado del análisis en un diccionario serializable con
las 11 secciones del informe, más la portada judicial (destinatario,
acreditación y juramento del perito) y la fórmula pericial de cierre.
Los exportadores (HTML, PDF, JSON y CSV) solo dan formato a este modelo, de
modo que todos los formatos cuentan exactamente lo mismo.
"""

from __future__ import annotations

import platform
import re
import sys
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field, fields
from datetime import datetime, timedelta, timezone
from importlib import metadata
from typing import Any, Iterable, Optional

from .. import __version__
from ..analysis.engine import AnalysisResult
from ..core.case_manager import Case
from ..core.event_catalog import EVENT_CATALOG
from ..core.hash_verifier import compare_records
from ..core.models import EventCategory, EvtxEvent, Finding, LogonType, Severity

REPORT_TITLE = "Informe Técnico Pericial en Informática Forense"
#: Título cuando el informe no es un peritaje judicial formal (análisis interno o académico).
TECHNICAL_REPORT_TITLE = "Informe Técnico de Análisis Forense"

#: Modos del informe: "pericial" emite la declaración de imparcialidad (UNE 197010) y la
#: fórmula pericial; "academico" es un análisis técnico interno o académico sin ellas.
REPORT_MODES = {"pericial": "Peritaje formal (UNE 197010)",
                "academico": "Análisis técnico interno o académico"}
DEFAULT_REPORT_MODE = "pericial"

#: Descripción neutra del medio por el que se recibieron las evidencias (editable).
DEFAULT_ACQUISITION_MEDIUM = "copias de archivos recibidas en la ruta de ingesta registrada"
REPORT_SUBJECT = "Análisis de registros de eventos de Windows (.evtx)"
TOOL_NAME = "EVTX Forensic Analyzer"
STANDARDS = ("ISO/IEC 27037:2012", "NIST SP 800-86")

#: (clave, número, título) de las 11 secciones (UNE 197010).
SECTIONS: tuple[tuple[str, int, str], ...] = (
    ("executive", 1, "Resumen ejecutivo"),
    ("object", 2, "Objeto del peritaje y proposiciones de la prueba"),
    ("scope", 3, "Alcance y limitaciones"),
    ("background", 4, "Antecedentes del caso"),
    ("sources", 5, "Fuentes de información y cadena de custodia"),
    ("methodology", 6, "Metodología y entorno técnico"),
    ("analysis", 7, "Análisis forense detallado y hallazgos"),
    ("timeline", 8, "Línea de tiempo forense"),
    ("conclusions", 9, "Conclusiones periciales"),
    ("recommendations", 10, "Recomendaciones de seguridad y mitigación"),
    ("annexes", 11, "Anexos y glosario técnico"),
)

ALGORITHMS = ("md5", "sha1", "sha256")
ALGO_LABELS = {"md5": "MD5", "sha1": "SHA-1", "sha256": "SHA-256"}

#: Eventos que evidencian manipulación directa del registro.
LOG_TAMPERING_EVENTS = {
    1102: "Registro de auditoría (Security) borrado",
    104: "Registro de eventos borrado (System)",
    4719: EVENT_CATALOG[4719].name,
}

#: Texto cuando la evidencia no permite determinar el sistema operativo de origen.
OS_NOT_RECORDED = "No registrado en el EVTX"

#: Eventos y canales que solo genera un controlador de dominio.
DC_ONLY_EVENTS = frozenset({4662, 4741, 4742, 4768, 4769, 4771, 4794, 5136, 5137, 5141})
DC_CHANNELS = frozenset({"directory service", "dfs replication", "dns server"})

ACCOUNT_CATEGORIES = {EventCategory.AUTHENTICATION, EventCategory.ACCOUNT_MANAGEMENT,
                      EventCategory.GROUP_MANAGEMENT, EventCategory.PRIVILEGE,
                      EventCategory.SESSION}

LIBRARIES = (
    ("python-evtx", "Parser binario de archivos .evtx"),
    ("lxml", "Normalización segura del XML de cada registro (sin XXE)"),
    ("customtkinter", "Interfaz gráfica de escritorio"),
    ("Jinja2", "Plantillas del informe HTML"),
    ("reportlab", "Generación del informe PDF"),
)

METHODOLOGY = (
    ("Recolección", "Gestión de casos, identificación y hash PRE",
     "Registro del caso, identificación de cada archivo .evtx (cabecera, versión, banderas) y "
     "cálculo de hashes MD5, SHA-1 y SHA-256 antes de cualquier procesamiento (procesos de "
     "identificación, adquisición y preservación de ISO/IEC 27037). La evidencia se abre "
     "siempre en modo de solo lectura."),
    ("Examen", "Parser en streaming",
     "Lectura completa de los registros con python-evtx, normalización de campos y unificación "
     "en una línea de tiempo UTC. Los errores de lectura se contabilizan y se reportan."),
    ("Análisis", "Motor de correlación",
     "Clasificación con el catálogo de Event IDs, resolución de SID, reconstrucción de sesiones "
     "y ejecución de detectores heurísticos correlacionados con MITRE ATT&CK."),
    ("Reporte", "Hash POST y generador de informes",
     "Verificación de hashes POST-análisis y emisión de este informe, cuyo resultado queda "
     "registrado en la cadena de custodia con el SHA-256 de cada archivo generado."),
)


# ---------------------------------------------------------------------------
# Formato
# ---------------------------------------------------------------------------
_SENTENCE_START = re.compile(
    r"(^|(?<!\b[A-Za-z])(?<!\bej)(?<!\betc)(?<!\bvs)[.!?]\s+)([a-záéíóúüñ])")


def sentence_case(text: str) -> str:
    """Mayúscula al inicio del texto y tras cada punto final (respeta "p. ej.")."""
    return _SENTENCE_START.sub(lambda m: m.group(1) + m.group(2).upper(), text or "")


def fmt_dt(dt: Optional[datetime], seconds: bool = True) -> str:
    if dt is None:
        return "—"
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    dt = dt.astimezone(timezone.utc)
    return dt.strftime("%Y-%m-%d %H:%M:%S" if seconds else "%Y-%m-%d %H:%M") + " UTC"


def fmt_int(n: int) -> str:
    return f"{n:,}".replace(",", ".")


def fmt_size(n: int) -> str:
    size = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024 or unit == "GB":
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.2f} {unit}"
        size /= 1024
    return f"{size:.2f} GB"


def fmt_span(start: Optional[datetime], end: Optional[datetime]) -> str:
    if not start or not end:
        return "—"
    days = (end - start).total_seconds() / 86400
    if days >= 365:
        return f"{days / 365.25:.1f} años".replace(".", ",")
    if days >= 1:
        return f"{days:.0f} días"
    return f"{days * 24:.1f} horas".replace(".", ",")


def _pkg_version(name: str) -> str:
    try:
        return metadata.version(name)
    except metadata.PackageNotFoundError:
        return "no instalada"


def _user(ev: EvtxEvent, resolver=None) -> str:
    if resolver is not None:
        return resolver.account_of(ev) or ev.subject_user or ""
    return ev.target_user or ev.subject_user or ""


def _bare(user: str) -> str:
    return user.split("\\")[-1].lower()


def event_row(ev: EvtxEvent, resolver=None) -> dict:
    lt = ev.logon_type
    return {
        "timestamp": fmt_dt(ev.timestamp),
        "timestamp_iso": ev.timestamp.isoformat(),
        "record_id": ev.record_id,
        "event_id": ev.event_id,
        "severity": ev.severity.name,
        "severity_label": ev.severity.label,
        "category": ev.category.value,
        "computer": ev.computer,
        "user": _user(ev, resolver),
        "source_ip": ev.source_ip,
        "logon_type": lt.value if lt is not None else "",
        "description": ev.description,
        "summary": ev.summary,
        "source_file": ev.source_file,
    }


# ---------------------------------------------------------------------------
# Secciones
# ---------------------------------------------------------------------------
def _s1_case(case: Case) -> dict:
    chain_ok, broken_at = case.verify_custody_chain()
    preserved = all(
        item.pre_hash is not None and item.post_hash is not None
        and compare_records(item.pre_hash, item.post_hash).is_intact
        for item in case.evidence) if case.evidence else False
    if not case.evidence:
        state = "Sin evidencias registradas."
    elif preserved and chain_ok:
        state = ("Preservada: los hashes PRE y POST coinciden y la cadena de custodia es "
                 "consistente (preservación y cadena de custodia según ISO/IEC 27037).")
    elif not chain_ok:
        state = f"Cadena de custodia inconsistente a partir de la entrada {broken_at}."
    else:
        state = "Integridad no demostrada: falta la verificación POST o los hashes no coinciden."
    return {
        "case_number": case.case_number,
        "case_name": case.case_name,
        "investigator": case.investigator,
        "organization": case.organization or "—",
        "analysis_date": case.analysis_date.strftime("%Y-%m-%d"),
        "created_at": fmt_dt(case.created_at),
        "evidence_type": case.evidence_type,
        "description": case.description,
        "observations": case.observations,
        "preservation_state": state,
        "preserved": bool(preserved and chain_ok),
        "custody_chain_ok": chain_ok,
        "custody_broken_at": broken_at,
        "custody": [{
            "sequence": e.sequence, "timestamp": fmt_dt(e.timestamp), "actor": e.actor,
            "action": e.action, "details": e.details, "evidence_id": e.evidence_id or "—",
            "entry_hash": e.entry_hash,
        } for e in case.custody_log],
    }


def _s2_evidence(case: Case) -> list[dict]:
    rows = []
    for item in case.evidence:
        h = item.header
        rows.append({
            "evidence_id": item.evidence_id,
            "file_name": item.file_name,
            "source_path": item.source_path,
            "size": fmt_size(item.file_size),
            "size_bytes": item.file_size,
            "evtx_version": h.version if h else "—",
            "registered_at": fmt_dt(item.registered_at),
            "registered_by": item.registered_by or case.investigator,
            "acquisition_host": item.acquisition_host,
            "acquisition_os": item.acquisition_os,
            "source_computer": item.source_computer or "—",
            "source_os": item.source_os or OS_NOT_RECORDED,
            "channels": ", ".join(item.channels) or "—",
            "first_event": fmt_dt(item.first_event),
            "last_event": fmt_dt(item.last_event),
            "total_records": item.total_records,
            "fs_modified": fmt_dt(item.fs_modified),
            "dirty": bool(h and h.is_dirty),
            "header_checksum_valid": bool(h and h.checksum_valid),
        })
    return rows


def _s3_integrity(case: Case) -> dict:
    items = []
    for item in case.evidence:
        pre, post = item.pre_hash, item.post_hash
        res = compare_records(pre, post) if pre and post else None
        rows = [{
            "algorithm": ALGO_LABELS[a],
            "pre": pre.get(a) if pre else "",
            "post": post.get(a) if post else "",
            "match": (res.matches.get(a, False) if res else None),
        } for a in ALGORITHMS]
        items.append({
            "evidence_id": item.evidence_id,
            "file_name": item.file_name,
            "pre_at": fmt_dt(pre.computed_at) if pre else "—",
            "post_at": fmt_dt(post.computed_at) if post else "—",
            "rows": rows,
            "intact": res.is_intact if res else None,
            "verdict": res.verdict if res else "Verificación POST-análisis pendiente.",
        })
    status = [i["intact"] for i in items]
    return {
        "items": items,
        "all_intact": bool(items) and all(s is True for s in status),
        "verdict": ("Todas las evidencias mantienen hashes idénticos antes y después del "
                    "análisis: no fueron alteradas durante el procesamiento."
                    if items and all(s is True for s in status) else
                    "Al menos una evidencia no tiene verificación POST o presenta diferencias."),
    }


def _s4_environment(result: AnalysisResult) -> dict:
    return {
        "tool": TOOL_NAME,
        "version": __version__,
        "python": platform.python_version(),
        "python_impl": f"{platform.python_implementation()} ({sys.platform})",
        "platform": f"{platform.system()} {platform.release()} ({platform.machine()})",
        "host": platform.node(),
        "libraries": [{"name": n, "version": _pkg_version(n), "purpose": p}
                      for n, p in LIBRARIES],
        "standards": list(STANDARDS),
        "methodology": [{"phase": p, "stages": s, "description": d} for p, s, d in METHODOLOGY],
        "detection_config": result.config.to_dict(),
        "parse_stats": [{
            "file": p.file_path.replace("\\", "/").split("/")[-1],
            "records_seen": p.records_seen, "records_parsed": p.records_parsed,
            "records_failed": p.records_failed, "duration": f"{p.duration_seconds:.1f} s",
        } for p in result.parse_stats],
    }


def _narrative(case: Case, result: AnalysisResult) -> list[str]:
    s = result.summary
    comps = ", ".join(c for c, _ in s.computers.most_common(5)) or "equipos no identificados"
    by_sev = Counter(f.severity for f in result.findings)
    parts = [f"{by_sev[sev]} {sev.label.lower()}{'s' if by_sev[sev] != 1 and sev != Severity.INFO else ''}"
             for sev in sorted(Severity, reverse=True) if by_sev[sev]]
    paras = [
        f"Se analizaron {fmt_int(s.total_events)} registros contenidos en "
        f"{len(case.evidence)} evidencia(s) procedentes de {comps}, que abarcan desde "
        f"{fmt_dt(s.start, False)} hasta {fmt_dt(s.end, False)}. De ellos, "
        f"{fmt_int(s.relevant_events)} corresponden a eventos de interés forense del catálogo.",
    ]
    if result.findings:
        paras.append(
            f"El motor de correlación generó {len(result.findings)} hallazgo(s): "
            f"{', '.join(parts)}. El nivel global de compromiso se dictamina como "
            f"{s.max_severity.label.upper()}.")
        top = [f for f in result.findings if f.severity >= Severity.HIGH][:4] or result.findings[:3]
        paras.append("Los hallazgos de mayor peso son: " + "; ".join(
            f"{f.title} ({f.rule_id}{', ' + f.mitre_attack.split(' - ')[0] if f.mitre_attack else ''})"
            for f in top) + ".")
    else:
        paras.append("No se identificaron patrones de ataque con las reglas de detección vigentes.")
    paras.append(f"Autenticación: {fmt_int(s.logons_ok)} inicios de sesión exitosos y "
                 f"{fmt_int(s.logons_failed)} fallidos "
                 f"({f'{s.failure_ratio:.1f}'.replace('.', ',')} % de fallo); "
                 f"{fmt_int(s.sessions_total)} sesiones reconstruidas, de ellas "
                 f"{fmt_int(s.sessions_privileged)} con privilegios especiales.")
    return paras


def _chronology(result: AnalysisResult, offset: int) -> list[dict]:
    """Cronología esencial: cada hallazgo en orden temporal, traducido a lenguaje natural."""
    rows = []
    for i, f in sorted(enumerate(result.findings, 1), key=lambda x: (x[1].first_seen, x[0])):
        if f.severity < Severity.MEDIUM:
            continue
        evs = result.events_for(f)
        actors = _finding_actors(f, evs, result)
        mitre = parse_mitre(f.mitre_attack)
        rows.append({
            "ref": f"H-{i:02d}", "utc": fmt_dt(f.first_seen), "local": fmt_local(f.first_seen, offset),
            "fact": f.title, "meaning": f.description, "severity": f.severity.name,
            "severity_label": f.severity.label,
            "mitre": ", ".join(t["id"] for t in mitre) or "—",
            "actor": _actor_text(f, actors[:3], "No determinable"),
            "computer": ", ".join(sorted({e.computer for e in evs})) or "—",
            "record_ids": ", ".join(map(str, f.record_ids[:6]))
                          + (f" (+{f.event_count - 6})" if f.event_count > 6 else ""),
        })
    return rows


def _s5_executive(case: Case, result: AnalysisResult) -> dict:
    s = result.summary
    crit = sum(1 for f in result.findings if f.severity == Severity.CRITICAL)
    high = sum(1 for f in result.findings if f.severity == Severity.HIGH)
    return {
        "kpis": [
            {"label": "Registros analizados", "value": fmt_int(s.total_events),
             "detail": f"{fmt_int(s.relevant_events)} de interés forense"},
            {"label": "Hallazgos", "value": str(len(result.findings)),
             "detail": f"{crit} críticos · {high} altos"},
            {"label": "Usuarios únicos", "value": str(len(s.accounts)),
             "detail": f"{len(s.top_source_ips)} IPs de origen"},
            {"label": "Periodo cubierto", "value": fmt_span(s.start, s.end),
             "detail": f"{fmt_dt(s.start, False)[:10]} → {fmt_dt(s.end, False)[:10]}"},
        ],
        "risk_level": s.max_severity.name,
        "risk_label": s.max_severity.label,
        "risk_verdict": s.risk_verdict,
        "findings_by_severity": [{"severity": sev.name, "label": sev.label,
                                  "count": sum(1 for f in result.findings if f.severity == sev)}
                                 for sev in sorted(Severity, reverse=True)],
        "events_by_severity": [{"severity": sev.name, "label": sev.label,
                                "count": s.by_severity.get(sev, 0)}
                               for sev in sorted(Severity, reverse=True)],
        "by_category": [{"category": k.value, "count": v} for k, v in s.by_category.most_common()],
        "narrative": _narrative(case, result),
    }


def _s6_authentication(result: AnalysisResult) -> dict:
    s = result.summary
    total_types = sum(s.logon_types.values()) or 1
    logon_types = []
    for code, count in sorted(s.logon_types.items(), key=lambda kv: -kv[1]):
        lt = LogonType.parse(code)
        logon_types.append({"type": code, "description": lt.description if lt else "Desconocido",
                            "count": count, "pct": round(100 * count / total_types, 1)})

    per_user: dict[str, dict[str, Any]] = defaultdict(
        lambda: {"user": "", "sessions": 0, "privileged": 0, "remote": 0, "sources": set()})
    for sess in result.sessions:
        row = per_user[_bare(sess.user)]
        row["user"] = row["user"] if "\\" in row["user"] else sess.user
        row["sessions"] += 1
        row["privileged"] += int(sess.privileged)
        row["remote"] += int(sess.is_remote)
        if sess.source_ip and sess.source_ip not in ("-", "::1", "127.0.0.1"):
            row["sources"].add(sess.source_ip)
    for user, n in s.failed_by_user.items():
        per_user[_bare(user)].setdefault("failed", 0)
        per_user[_bare(user)]["user"] = per_user[_bare(user)]["user"] or user
        per_user[_bare(user)]["failed"] += n
    accounts = sorted(per_user.values(),
                      key=lambda r: (-r["privileged"], -r.get("failed", 0), -r["sessions"]))
    accounts = [{**r, "failed": r.get("failed", 0), "sources": ", ".join(sorted(r["sources"])) or "—"}
                for r in accounts if r["user"]][:20]

    flagged = []
    for f in result.findings:
        if f.category in ACCOUNT_CATEGORIES:
            for user in (f.affected_users or ["—"]):
                flagged.append({"account": user, "rule_id": f.rule_id, "title": f.title,
                                "severity": f.severity.name, "severity_label": f.severity.label,
                                "mitre": f.mitre_attack or "—"})
    return {
        "successful": s.logons_ok,
        "failed": s.logons_failed,
        "failure_ratio": s.failure_ratio,
        "sessions_total": s.sessions_total,
        "sessions_remote": s.sessions_remote,
        "sessions_privileged": s.sessions_privileged,
        "logon_types": logon_types,
        "failure_reasons": [{"reason": r, "count": c} for r, c in s.failure_reasons.most_common(8)],
        "failed_by_user": [{"user": u, "count": c} for u, c in s.failed_by_user.most_common(10)],
        "failed_by_ip": [{"ip": ip, "count": c} for ip, c in s.failed_by_ip.most_common(10)],
        "accounts": accounts,
        "flagged_accounts": flagged,
        "resolved_sids": [{"sid": k, "account": v}
                          for k, v in sorted(result.resolver.to_dict().items())][:40],
    }


def _finding_row(result: AnalysisResult, f: Finding, offset: int = 0, ref: str = "") -> dict:
    evs = result.events_for(f)
    sources = sorted({e.source_file for e in evs})
    event_ids = sorted({e.event_id for e in evs})
    actors = _finding_actors(f, evs, result)
    ids = f.record_ids[:12]
    more = max(f.event_count - 12, 0)
    return {
        "ref": ref,
        "event_ids": ", ".join(map(str, event_ids)) or "—",
        "actor": _actor_text(f, actors[:4]),
        "first_local": fmt_local(f.first_seen, offset),
        "last_local": fmt_local(f.last_seen, offset),
        "reproduce": (f"Abrir {', '.join(sources) or 'la evidencia'} y localizar los "
                      f"EventRecordID {', '.join(map(str, ids))}{f' (+{more} más)' if more else ''}"
                      f" (Event ID {', '.join(map(str, event_ids)) or '—'}); la regla "
                      f"{f.rule_id} los agrupa con los umbrales del apartado 6.4."),
        "rule_id": f.rule_id,
        "title": f.title,
        "severity": f.severity.name,
        "severity_label": f.severity.label,
        "category": f.category.value,
        "mitre": parse_mitre(f.mitre_attack),
        "mitre_text": f.mitre_attack or "—",
        "first_seen": fmt_dt(f.first_seen),
        "last_seen": fmt_dt(f.last_seen),
        "event_count": f.event_count,
        "record_ids": f.record_ids[:12],
        "record_ids_more": max(f.event_count - 12, 0),
        "sources": ", ".join(sources) or "—",
        "users": ", ".join(f.affected_users[:6]) or "—",
        "ips": ", ".join(f.source_ips[:6]) or "—",
        "impact": f.description,
        "recommendation": f.recommendation,
    }


def parse_mitre(text: str) -> list[dict]:
    """'T1543.003 - Windows Service / T1569.002 - Service Execution' -> lista de técnicas."""
    out = []
    for part in (text or "").split(" / "):
        code, _, name = part.strip().partition(" - ")
        if code.startswith("T"):
            out.append({"id": code, "name": name,
                        "url": f"https://attack.mitre.org/techniques/{code.replace('.', '/')}/"})
    return out


def _s9_antiforensics(case: Case, result: AnalysisResult) -> dict:
    tampering = [event_row(e, result.resolver) | {"meaning": LOG_TAMPERING_EVENTS[e.event_id]}
                 for e in result.timeline if e.event_id in LOG_TAMPERING_EVENTS]
    record_gaps, silence_gaps = [], []
    for f in result.findings:
        if f.rule_id == "AF-002":
            record_gaps.append({"title": f.title, "detail": f.description,
                                "missing": f.extra.get("missing_records", 0)})
        if f.rule_id == "AF-003":
            for g in f.extra.get("gaps", []):
                hours = float(g.get("duration_hours", 0))
                silence_gaps.append({
                    "start": fmt_dt(datetime.fromisoformat(g["start"]), False),
                    "end": fmt_dt(datetime.fromisoformat(g["end"]), False),
                    "duration": (f"{hours / 24:.1f} días" if hours >= 48 else f"{hours:.1f} h")
                    .replace(".", ","),
                    "hours": hours})
    anti = [_finding_row(result, f) for f in result.findings
            if f.category == EventCategory.ANTI_FORENSICS]
    headers = [{
        "file_name": item.file_name,
        "dirty": bool(item.header and item.header.is_dirty),
        "full": bool(item.header and item.header.is_full),
        "checksum_valid": bool(item.header and item.header.checksum_valid),
    } for item in case.evidence]
    parse = [{
        "file": p.file_path.replace("\\", "/").split("/")[-1],
        "seen": p.records_seen, "parsed": p.records_parsed, "failed": p.records_failed,
        "bad_chunks": len(p.chunks_bad_checksum),
    } for p in result.parse_stats]
    clears = [t for t in tampering if t["event_id"] in (1102, 104)]
    if clears:
        verdict = (f"Se registraron {len(clears)} borrado(s) de registros de eventos: existe "
                   "evidencia directa de acciones antiforenses. La información anterior a cada "
                   "borrado no está disponible en estas evidencias.")
    elif record_gaps:
        verdict = ("No hay eventos de borrado, pero existen saltos en EventRecordID que podrían "
                   "indicar eliminación selectiva o daño en los registros.")
    else:
        verdict = ("No se detectaron borrados de registros ni saltos en la numeración de "
                   "EventRecordID: los registros son consistentes.")
    if any(h["dirty"] for h in headers):
        verdict += (" Algunos archivos están marcados como 'dirty' (no se cerraron limpiamente), "
                    "lo cual es habitual en copias obtenidas con el sistema en funcionamiento.")
    return {
        "tampering_events": tampering,
        "log_clears": len(clears),
        "service_stops": sum(1 for e in result.timeline if e.event_id == 1100),
        "record_gaps": record_gaps,
        "silence_gaps": sorted(silence_gaps, key=lambda g: -g["hours"])[:20],
        "antiforensic_findings": anti,
        "headers": headers,
        "parse": parse,
        "verdict": verdict,
    }


_BASE_RECOMMENDATIONS = {
    "isolate": ("Inmediata", "Aislar de la red los equipos afectados ({hosts}) manteniéndolos "
                "encendidos si se prevé adquisición de memoria volátil."),
    "credentials": ("Inmediata", "Restablecer las credenciales de las cuentas involucradas "
                    "({users}), deshabilitar las que no tengan justificación y revocar sesiones "
                    "activas."),
    "preserve": ("Preservación", "Conservar las evidencias originales en medio de solo lectura, "
                 "con los hashes SHA-256 documentados en la Sección 5, y mantener actualizada la "
                 "cadena de custodia ante cualquier acceso posterior (ISO/IEC 27037)."),
    "collect": ("Alta", "Ampliar la adquisición a registros complementarios (Sysmon, PowerShell, "
                "TaskScheduler{dc}) y a la imagen de disco de los equipos "
                "comprometidos para confirmar el alcance."),
    "audit": ("Prevención", "Reforzar la política de auditoría (4688 con línea de comandos, 4698, "
              "4719) y reenviar los registros a un SIEM para impedir su borrado local."),
    "least": ("Prevención", "Aplicar el principio de mínimo privilegio: revisar periódicamente los "
              "miembros de los grupos administrativos y exigir aprobación para altas."),
    "review": ("Media", "Revisar con los responsables del sistema la legitimidad de la actividad "
               "señalada antes de cerrar el caso."),
    # Incidente histórico o muestra de laboratorio (último evento con más de 90 días).
    "retrospective": ("Alta", "Los hechos tienen una antigüedad de {age} días (último evento: "
                      "{last}). En lugar de aislar de la red los equipos ({hosts}), realizar una "
                      "auditoría retrospectiva para confirmar si el compromiso sigue activo "
                      "(cuentas, servicios y tareas persistentes, conexiones actuales) y, solo "
                      "si se confirman indicadores vigentes, aplicar una contención controlada "
                      "y planificada antes de afectar la disponibilidad en producción."),
    "credentials_review": ("Alta", "Verificar si las credenciales de las cuentas involucradas "
                           "({users}) se rotaron desde los hechos; restablecer las que no y "
                           "deshabilitar las que no tengan justificación."),
}

#: Antigüedad a partir de la cual los hechos se tratan como históricos (sin aislamiento).
HISTORICAL_AGE = timedelta(days=90)


def evidence_age(result: AnalysisResult, now: datetime) -> Optional[timedelta]:
    """Antigüedad del último evento registrado respecto a la fecha del informe."""
    end = result.summary.end
    return None if end is None else now - end


def _s10_recommendations(result: AnalysisResult, now: Optional[datetime] = None) -> dict:
    s = result.summary
    now = now or datetime.now(timezone.utc)
    age = evidence_age(result, now)
    historical = age is not None and age > HISTORICAL_AGE
    recs: list[dict] = []
    hosts = ", ".join(c for c, _ in s.computers.most_common(3)) or "equipos analizados"
    users = sorted({u for f in result.findings if f.severity >= Severity.HIGH
                    for u in f.affected_users})[:6]
    keys = ["preserve", "audit"]
    if s.max_severity >= Severity.HIGH:
        if historical:
            keys = (["retrospective"] + (["credentials_review"] if users else [])
                    + ["preserve", "collect", "audit", "least"])
        else:
            keys = (["isolate"] + (["credentials"] if users else [])
                    + ["preserve", "collect", "audit", "least"])
    elif s.max_severity >= Severity.MEDIUM:
        keys = ["review", "preserve", "audit"]
    dc = "" if is_domain_controller(result) else ", controlador de dominio"
    for k in keys:
        prio, text = _BASE_RECOMMENDATIONS[k]
        recs.append({"priority": prio,
                     "action": text.format(hosts=hosts, users=", ".join(users), dc=dc,
                                           age=age.days if age is not None else 0,
                                           last=fmt_dt(s.end)),
                     "rules": ""})
    seen: dict[str, list[str]] = {}
    for f in result.findings:
        if f.recommendation and f.severity >= Severity.LOW:
            seen.setdefault(f.recommendation, []).append(f.rule_id)
    for text, rules in seen.items():
        recs.append({"priority": "Específica", "action": text,
                     "rules": ", ".join(sorted(set(rules)))})
    note = ""
    if historical:
        note = (f"El último evento registrado tiene {age.days} días de antigüedad respecto a la "
                "fecha de este informe (más de 90): se trata de un incidente histórico o de "
                "una muestra de laboratorio, por lo que las medidas de contención se plantean "
                "como auditoría retrospectiva y no como aislamiento inmediato.")
    return {"items": recs, "historical": historical,
            "age_days": age.days if age is not None else None, "note": note}


# ---------------------------------------------------------------------------
# Encargo judicial (UNE 197010)
# ---------------------------------------------------------------------------
#: Proposiciones de la prueba que la herramienta puede responder de forma objetiva.
PROPOSITIONS: dict[str, str] = {
    "integrity": "¿Las evidencias digitales analizadas conservan su integridad desde el "
                 "momento de su ingesta en la herramienta hasta la emisión del presente "
                 "informe?",
    "accounts": "¿Existen registros de creación, habilitación o modificación de cuentas de "
                "usuario, o de su inclusión en grupos privilegiados? En caso afirmativo, "
                "¿qué cuentas, en qué equipo y en qué fecha?",
    "tools": "¿Se instalaron servicios o herramientas que permitan la ejecución remota de "
             "comandos o el borrado seguro de información?",
    "access": "¿Existen indicios de accesos no autorizados, como ataques de fuerza bruta, "
              "accesos remotos o uso de credenciales explícitas?",
    "tampering": "¿Se borraron o manipularon los registros de eventos analizados?",
    "active_user": "¿Qué cuentas de usuario estaban activas o ejecutaron las acciones "
                   "relevantes en el momento de los hechos?",
}


# Título o rol del firmante: vacío por defecto y editable en cada informe.
DEFAULT_EXPERT_TITLE = ""


@dataclass
class ReportOptions:
    """Datos del encargo pericial que no forman parte del análisis técnico.

    Todos los campos judiciales son opcionales y no tienen valores ligados a una
    jurisdicción: si se dejan vacíos, el informe usa un encabezado pericial técnico
    universal y una fórmula de cierre estándar.
    """

    authority: str = ""                  # autoridad destinataria (opcional)
    salutation: str = ""                 # fórmula de tratamiento, p. ej. "E. S. D." (opcional)
    expediente: str = ""                 # expediente o causa (opcional)
    requester: str = ""                  # entidad solicitante; por defecto, la organización
    matter: str = ""                     # asunto; por defecto, el nombre del caso
    locality: str = ""                   # localidad de emisión (opcional)
    expert_id: str = ""                  # documento de identidad del perito (opcional)
    expert_title: str = DEFAULT_EXPERT_TITLE
    expert_license: str = ""             # registro o acreditación profesional (opcional)
    report_mode: str = DEFAULT_REPORT_MODE   # "pericial" | "academico"
    acquisition_medium: str = DEFAULT_ACQUISITION_MEDIUM   # cómo se recibieron las evidencias
    utc_offset: Optional[int] = None     # hora local del informe; None = la del análisis
    propositions: list[str] = field(default_factory=lambda: list(PROPOSITIONS))

    @property
    def is_expert_report(self) -> bool:
        """Peritaje formal: declaración de imparcialidad y fórmula pericial (UNE 197010)."""
        return self.report_mode != "academico"

    @property
    def title(self) -> str:
        return REPORT_TITLE if self.is_expert_report else TECHNICAL_REPORT_TITLE

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Optional[dict]) -> "ReportOptions":
        data = dict(data or {})
        if "city" in data and "locality" not in data:   # opciones guardadas por versiones previas
            data["locality"] = data.pop("city")
        known = {f.name for f in fields(cls)}
        opts = cls(**{k: v for k, v in data.items() if k in known})
        opts.propositions = [p for p in opts.propositions if p in PROPOSITIONS] or list(PROPOSITIONS)
        for name in ("authority", "salutation", "expediente", "requester", "matter", "locality",
                     "expert_id", "expert_license"):
            setattr(opts, name, str(getattr(opts, name) or "").strip())
        opts.expert_title = str(opts.expert_title or "").strip()
        mode = str(opts.report_mode or "").strip().lower().replace("é", "e")
        opts.report_mode = mode if mode in REPORT_MODES else DEFAULT_REPORT_MODE
        opts.acquisition_medium = (str(opts.acquisition_medium or "").strip()
                                   or DEFAULT_ACQUISITION_MEDIUM)
        try:
            opts.utc_offset = (None if opts.utc_offset in (None, "")
                               else max(-12, min(14, int(opts.utc_offset))))
        except (TypeError, ValueError):
            opts.utc_offset = None
        return opts


_MONTHS = ("enero", "febrero", "marzo", "abril", "mayo", "junio", "julio", "agosto",
           "septiembre", "octubre", "noviembre", "diciembre")


def fmt_long_date(dt: datetime) -> str:
    """'28 días del mes de noviembre de 2026' (fórmula forense)."""
    day = "1 día" if dt.day == 1 else f"{dt.day} días"
    return f"{day} del mes de {_MONTHS[dt.month - 1]} de {dt.year}"


def fmt_short_date(dt: datetime) -> str:
    return f"{dt.day} de {_MONTHS[dt.month - 1]} de {dt.year}"


def utc_label(offset_hours: int) -> str:
    """'UTC-5', 'UTC+1', 'UTC'."""
    return "UTC" if offset_hours == 0 else f"UTC{offset_hours:+d}"


def fmt_local(dt: Optional[datetime], offset_hours: int) -> str:
    if dt is None:
        return "—"
    tz = timezone(timedelta(hours=offset_hours))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(tz).strftime("%Y-%m-%d %H:%M:%S") + f" ({utc_label(offset_hours)})"


def _judicial(case: Case, opts: ReportOptions, generated_at: datetime, offset: int) -> dict:
    """Encabezado y cierre del informe; agnóstico de jurisdicción.

    Con autoridad destinataria el texto adopta la forma de comparecencia ante ella; sin
    ella, la de un informe técnico pericial universal. La fórmula de cierre menciona la
    localidad solo si se indicó.
    """
    local = generated_at.astimezone(timezone(timedelta(hours=offset)))
    expert = case.investigator
    ident = ", ".join(x for x in (
        f"con documento de identidad n.º {opts.expert_id}" if opts.expert_id else "",
        f"registro profesional n.º {opts.expert_license}" if opts.expert_license else "",
    ) if x)
    org = f", adscrito a {case.organization}" if case.organization else ""
    role = f", en mi condición de {opts.expert_title}" if opts.expert_title else ""
    who = f"Yo, {expert}{', ' + ident if ident else ''}{org}{role}"
    signed = f"{expert}, {opts.expert_title}" if opts.expert_title else expert
    ref = f" en el expediente {opts.expediente}" if opts.expediente else ""
    if not opts.is_expert_report:
        requester = opts.requester or case.organization
        by = f", a solicitud de {requester}" if requester else ""
        intro = (f"{who}, emito el presente {TECHNICAL_REPORT_TITLE} sobre los registros de "
                 f"eventos de Windows aportados en el caso {case.case_number}{ref}{by}.")
    elif opts.authority:
        intro = (f"{who}, comparezco ante {opts.authority} con el respeto acostumbrado para "
                 f"presentar el informe pericial correspondiente al encargo recibido{ref}.")
    else:
        requester = opts.requester or case.organization
        by = f", a solicitud de {requester}" if requester else ""
        intro = (f"{who}, emito el presente Informe Técnico Pericial sobre los registros de "
                 f"eventos de Windows aportados en el caso {case.case_number}"
                 f"{ref}{by}.")
    oath = "" if not opts.is_expert_report else ("Declaro bajo juramento que he actuado con imparcialidad y objetividad, que no me "
            "une relación alguna con las partes que comprometa mi independencia, y que he "
            "tenido en cuenta tanto lo que pueda favorecer como lo que sea susceptible de "
            "perjudicar a cualquiera de ellas. Las conclusiones se fundamentan exclusivamente "
            "en las evidencias digitales examinadas y en los métodos técnicos aquí descritos, "
            "de modo que cualquier otro perito pueda reproducirlas.")
    if not opts.is_expert_report:
        closing = (f"Este informe técnico se emite a los {fmt_long_date(local)}"
                   f"{' en ' + opts.locality if opts.locality else ''}, con base exclusiva en "
                   "las evidencias y los métodos descritos. Corresponde a un análisis técnico "
                   "interno o académico y no constituye un dictamen pericial judicial; para "
                   f"que conste, firmo: {signed}.")
    elif opts.locality:
        closing = (f"Esta es mi fiel y técnica Información Pericial, que someto al más ilustrado "
                   f"dictamen de la Autoridad Competente en {opts.locality}, a los "
                   f"{fmt_long_date(local)}, y para que conste, firmo: {signed}.")
    else:
        closing = (f"Este es mi fiel y técnico Informe Pericial, emitido a los "
                   f"{fmt_long_date(local)} con base exclusiva en las evidencias y los métodos "
                   f"descritos, que someto a la consideración de quien corresponda; y para que "
                   f"conste, firmo: {signed}.")
    return {
        "authority": opts.authority,
        "salutation": opts.salutation if opts.authority else "",
        "expediente": opts.expediente,
        "case_ref": opts.expediente or case.case_number,
        "requester": opts.requester or case.organization or "",
        "matter": opts.matter or case.case_name,
        "locality": opts.locality,
        "utc_offset": offset,
        "utc_label": utc_label(offset),
        "date_short": fmt_short_date(local),
        "date_long": fmt_long_date(local),
        "expert": {"name": expert, "id": opts.expert_id, "title": opts.expert_title,
                   "license": opts.expert_license, "organization": case.organization},
        "intro": intro,
        "oath": oath,
        "report_mode": opts.report_mode,
        "is_expert_report": opts.is_expert_report,
        "kind_label": "Informe técnico pericial" if opts.is_expert_report
        else "Informe técnico de análisis forense",
        "expert_label": "Perito" if opts.is_expert_report else "Analista",
        "mode_note": "" if opts.is_expert_report else (
            "Análisis técnico interno o académico: no incluye la declaración de imparcialidad "
            "ni la fórmula pericial de UNE 197010 y no constituye un dictamen judicial."),
        "closing_formula": closing,
    }


# ---------------------------------------------------------------------------
# Secciones UNE 197010
# ---------------------------------------------------------------------------
def _s2_object(case: Case, opts: ReportOptions) -> dict:
    return {
        "purpose": ("El presente peritaje tiene por objeto examinar los registros de eventos de "
                    f"Windows (.evtx) aportados en el caso «{case.case_name}» para determinar, "
                    "con base técnica verificable, si contienen rastros de acceso no autorizado, "
                    "manipulación de cuentas, instalación de herramientas de ejecución remota o "
                    "acciones antiforenses, e identificar las cuentas y equipos involucrados."),
        "propositions": [{"n": i, "key": k, "text": PROPOSITIONS[k]}
                         for i, k in enumerate(opts.propositions, 1)],
    }


def _s3_scope(case: Case, result: AnalysisResult, offset: int) -> dict:
    s = result.summary
    warnings = [w.to_dict() for w in result.warnings]
    filtered = [e.file_name for e in case.evidence if e.looks_filtered]
    for name in result.filtered_files:
        if name not in filtered:
            filtered.append(name)
    channels = sorted({c for item in case.evidence for c in item.channels}) or sorted(s.channels)
    return {
        "items": [
            f"{len(case.evidence)} archivo(s) .evtx: "
            + ", ".join(f"{e.file_name} ({e.evidence_id})" for e in case.evidence) + ".",
            f"Canales: {', '.join(channels) or '—'}. Equipos: "
            f"{', '.join(c for c, _ in s.computers.most_common()) or '—'}.",
            f"Periodo cubierto por los registros: {fmt_dt(s.start)} a {fmt_dt(s.end)}.",
            f"{fmt_int(s.total_events)} registros leídos en su totalidad; "
            f"{fmt_int(s.relevant_events)} pertenecen al catálogo de {len(EVENT_CATALOG)} Event "
            "IDs de interés forense (Anexo B).",
        ],
        "limitations": [
            "El análisis se limita a los registros aportados; la actividad que el equipo no "
            "auditó (según su política de auditoría) no puede detectarse.",
            "No se analizaron memoria volátil, imágenes de disco ni registros de otras fuentes "
            f"({_other_sources(case, result)}).",
            "Las marcas de tiempo provienen del reloj del equipo de origen; se presentan en UTC "
            f"y en hora local ({utc_label(offset)}) sin corrección de deriva.",
            "Las detecciones son heurísticas con umbrales documentados (Sección 6); su "
            "valoración final corresponde a quien deba apreciar la prueba.",
            *[f"{w['title']}: {w['message']}" for w in warnings],
            *([f"Posible exportación filtrada ({', '.join(filtered)}): los primeros registros "
               "presentan saltos en EventRecordID, por lo que el archivo puede no contener "
               "todos los eventos del registro original."] if filtered else []),
        ],
        "warnings": warnings,
        "filtered_files": filtered,
    }


def is_domain_controller(result: AnalysisResult, case: Optional[Case] = None) -> bool:
    """La evidencia procede de un controlador de dominio (eventos o canales exclusivos)."""
    evidence = case.evidence if case is not None else []
    channels = {c.lower() for item in evidence for c in item.channels}
    channels |= {c.lower() for c in result.summary.channels}
    if channels & DC_CHANNELS:
        return True
    return any(eid in DC_ONLY_EVENTS for eid in result.summary.by_event_id) or any(
        e.event_id in DC_ONLY_EVENTS for e in result.timeline)


def _other_sources(case: Case, result: AnalysisResult) -> str:
    sources = ["Sysmon", "PowerShell", "cortafuegos"]
    if not is_domain_controller(result, case):
        sources.append("controlador de dominio")
    return ", ".join(sources)


def _s4_background(case: Case, result: AnalysisResult,
                   opts: Optional["ReportOptions"] = None) -> dict:
    systems = [{"evidence": e.file_name, "computer": e.source_computer or "—",
                "os": e.source_os or OS_NOT_RECORDED, "first": fmt_dt(e.first_event),
                "last": fmt_dt(e.last_event), "records": e.total_records} for e in case.evidence]
    return {
        "description": case.description or "Sin descripción registrada por el solicitante.",
        "observations": case.observations,
        "opened": fmt_dt(case.created_at),
        "systems": systems,
        "acquisition_medium": (opts.acquisition_medium if opts is not None
                               else DEFAULT_ACQUISITION_MEDIUM),
    }


#: Nota al pie de la cadena de custodia sobre el hash del propio informe.
REPORT_HASH_NOTE = ("El hash SHA-256 de este informe no puede incluirse dentro del propio "
                    "archivo, porque cualquier valor insertado modificaría el contenido y, con "
                    "él, el hash (referencia circular). Se registra externamente en la cadena "
                    "de custodia del caso (case.json, acción INFORME_GENERADO) inmediatamente "
                    "después de su emisión, con la misma marca de tiempo que figura en el "
                    "nombre del archivo.")


#: Alcance de la verificación de integridad (no cubre la etapa previa a la ingesta).
INTEGRITY_SCOPE_NOTE = ("La integridad se verifica desde el momento de su ingesta en la "
                        "herramienta (verificación PRE/POST). No se garantiza la integridad "
                        "previa a la adquisición si no existen hashes calculados en el origen.")


def acquisition_text(medium: str = DEFAULT_ACQUISITION_MEDIUM) -> str:
    return (f"Las evidencias analizadas son {medium or DEFAULT_ACQUISITION_MEDIUM}. Cada archivo "
            "se registró en la herramienta antes de cualquier procesamiento: se validó su "
            "cabecera EVTX, se calcularon los hashes MD5, SHA-1 y SHA-256 (PRE) y se abrió "
            "exclusivamente en modo de solo lectura. Al finalizar el análisis se recalcularon "
            f"los hashes (POST). {INTEGRITY_SCOPE_NOTE}")


def _s5_sources(case: Case, opts: Optional["ReportOptions"] = None) -> dict:
    custody = _s1_case(case)
    custody["report_hash_note"] = REPORT_HASH_NOTE
    return {
        "evidence": _s2_evidence(case),
        "acquisition": acquisition_text(opts.acquisition_medium if opts is not None
                                        else DEFAULT_ACQUISITION_MEDIUM),
        "integrity": _s3_integrity(case),
        "custody": custody,
    }


def _s6_methodology(result: AnalysisResult) -> dict:
    env = _s4_environment(result)
    env["methods"] = [
        {"name": "Método deductivo",
         "text": "Parte de las técnicas de ataque conocidas (MITRE ATT&CK) y de reglas generales "
                 "para buscar sus manifestaciones concretas en los registros."},
        {"name": "Método analítico",
         "text": "Descompone cada archivo en sus registros individuales, normaliza sus campos y "
                 "los examina por separado y en su secuencia temporal."},
        {"name": "Método comparativo",
         "text": "Contrasta los hashes PRE y POST, la numeración de EventRecordID y la actividad "
                 "de cada cuenta frente a su comportamiento habitual."},
    ]
    env["procedure"] = [
        "Registro del caso y apertura de la cadena de custodia encadenada con SHA-256.",
        "Identificación de cada evidencia (firma ElfFile, CRC de cabecera, versión, banderas) y "
        "cálculo de hashes PRE.",
        "Lectura completa de los registros con python-evtx en modo de solo lectura y "
        "normalización segura del XML.",
        "Unificación de los eventos en una línea de tiempo UTC; reconstrucción de sesiones "
        "(4624/4672/4634) y resolución de SID a nombres de cuenta.",
        "Ejecución de las reglas de detección correlacionadas con MITRE ATT&CK y cálculo de "
        "estadísticas.",
        "Verificación POST de la integridad y emisión de este informe, cuyo SHA-256 se registra "
        "en la cadena de custodia.",
    ]
    env["parser_version"] = _pkg_version("python-evtx")
    env["validation"] = (
        f"Parser utilizado: python-evtx {env['parser_version']} ({TOOL_NAME} v{__version__}). "
        "Los conteos de registros por archivo y Event ID y los hashes MD5/SHA-1/SHA-256 que "
        "presenta este informe pueden contrastarse de forma independiente con herramientas de "
        "referencia (p. ej. EvtxECmd o Chainsaw para los registros, y certutil, Get-FileHash "
        "o sha256sum para los hashes).")
    env["references"] = [
        "ISO/IEC 27037:2012. Directrices para la identificación, recolección, adquisición y "
        "preservación de evidencia digital.",
        "NIST SP 800-86. Guide to Integrating Forensic Techniques into Incident Response.",
        "UNE 197010:2015. Criterios generales para la elaboración de informes y dictámenes "
        "periciales sobre Tecnologías de la Información y las Comunicaciones.",
        "MITRE ATT&CK for Enterprise. https://attack.mitre.org/",
        "Microsoft. Security auditing events reference (Windows Security Log Events).",
    ]
    return env


def _artifact_cards(case: Case, result: AnalysisResult, integrity: dict) -> list[dict]:
    stats = {p.file_path.replace("\\", "/").split("/")[-1]: p for p in result.parse_stats}
    intact = {i["evidence_id"]: i["intact"] for i in integrity["items"]}
    cards = []
    for item in case.evidence:
        p = stats.get(item.file_name)
        n_find = sum(1 for f in result.findings
                     if any(e.source_file == item.file_name for e in result.events_for(f)))
        state = []
        state.append("íntegro (PRE = POST)" if intact.get(item.evidence_id) else
                     "integridad no verificada")
        if item.header and item.header.is_dirty:
            state.append("cierre no limpio (dirty)")
        cards.append({
            "name": f"{item.evidence_id} · {item.file_name}",
            "location": item.source_path,
            "state": ", ".join(state),
            "tool": f"{TOOL_NAME} v{__version__} (python-evtx {_pkg_version('python-evtx')})",
            "procedure": "Lectura completa en streaming, normalización, correlación y detección.",
            "results": (f"{fmt_int(p.records_parsed if p else item.total_records)} registros "
                        f"procesados, {p.records_failed if p else 0} errores de lectura; "
                        f"{n_find} hallazgo(s) con respaldo en este archivo."),
        })
    return cards


def _actor(ev: EvtxEvent, result: AnalysisResult) -> str:
    """Cuenta que ejecutó la acción registrada en el evento."""
    user = ev.subject_user
    if user:
        domain = ev.get_field("SubjectDomainName")
        full = f"{domain}\\{user}" if domain and domain not in ("-",) else user
        if user.endswith("$"):
            return f"SYSTEM ({full}, cuenta del equipo)"
        return full
    sid = ev.user_sid
    if sid.upper().startswith("S-1-5-21-"):
        shown = result.resolver.display(sid)
        return shown if shown != sid else f"{sid} (cuenta de dominio; nombre no resuelto en los registros)"
    if sid.upper() == "S-1-5-18":
        return "SYSTEM (S-1-5-18)"
    return ""


#: Reglas que describen propiedades del archivo (numeración, periodos de silencio) y no
#: acciones de una cuenta: la columna "Ejecutado por" no aplica.
NON_ATTRIBUTABLE_RULES = frozenset({"AF-002", "AF-003"})
NOT_APPLICABLE = "No aplicable"


def _finding_actors(f: Finding, evs: Iterable[EvtxEvent], result: AnalysisResult) -> list[str]:
    if f.rule_id in NON_ATTRIBUTABLE_RULES:
        return []
    return sorted({_actor(e, result) for e in evs} - {""})


def _actor_text(f: Finding, actors: list[str],
                default: str = "No determinable con los registros aportados") -> str:
    if f.rule_id in NON_ATTRIBUTABLE_RULES:
        return NOT_APPLICABLE
    return ", ".join(actors) or default


def _active_users(result: AnalysisResult, offset: int = 0) -> list[dict]:
    """Cuenta que ejecutó la acción y sesiones activas en el equipo en ese momento."""
    rows = []
    for i, f in enumerate(result.findings, 1):
        if f.severity < Severity.HIGH:
            continue
        evs = result.events_for(f)
        actors = _finding_actors(f, evs, result)
        computers = {e.computer for e in evs}
        active = sorted({s.user for s in result.sessions
                         if s.computer in computers and s.start <= f.last_seen
                         and (s.end is None or s.end >= f.first_seen)})
        rows.append({
            "ref": f"H-{i:02d}", "rule_id": f.rule_id, "title": f.title,
            "severity": f.severity.name, "severity_label": f.severity.label,
            "when": fmt_dt(f.first_seen), "when_local": fmt_local(f.first_seen, offset),
            "computer": ", ".join(sorted(computers)) or "—",
            "actor": _actor_text(f, actors),
            "active_sessions": ", ".join(active[:6]) or "Sin sesión interactiva reconstruida",
            "accounts": _involved_accounts(f, evs, active, result),
        })
    return rows


def _account_name(ev: EvtxEvent, result: AnalysisResult) -> str:
    """Nombre corto de la cuenta que ejecutó el evento (para la Proposición 6)."""
    user = ev.subject_user
    if user:
        domain = ev.get_field("SubjectDomainName")
        full = f"{domain}\\{user}" if domain and domain != "-" else user
        return f"SYSTEM ({user})" if user.endswith("$") else full
    sid = ev.user_sid
    return result.resolver.resolve(sid, default="") if sid else ""


def _involved_accounts(f: Finding, evs: Iterable[EvtxEvent], active: Iterable[str],
                       result: AnalysisResult) -> list[str]:
    """Cuentas que ejecutaron el hecho más las que tenían sesión activa en ese momento."""
    names = [] if f.rule_id in NON_ATTRIBUTABLE_RULES else [_account_name(e, result) for e in evs]
    return [n for n in [*names, *active] if n]


def _s7_analysis(case: Case, result: AnalysisResult, integrity: dict, anti: dict,
                 offset: int) -> dict:
    findings = [_finding_row(result, f, offset, f"H-{i:02d}")
                for i, f in enumerate(result.findings, 1)]
    return {
        "artifacts": _artifact_cards(case, result, integrity),
        "authentication": _s6_authentication(result),
        "active_users": _active_users(result, offset),
        "findings": findings,
        "techniques": sorted({t["id"] for f in findings for t in f["mitre"]}),
        "antiforensics": anti,
    }


def _finding_refs(result: AnalysisResult) -> dict[tuple, list[str]]:
    """(archivo, EventRecordID) -> referencias H-NN de los hallazgos que lo citan."""
    refs: dict[tuple, list[str]] = defaultdict(list)
    for i, f in enumerate(result.findings, 1):
        for e in result.events_for(f):
            key = (e.source_file, e.record_id)
            if f"H-{i:02d}" not in refs[key]:
                refs[key].append(f"H-{i:02d}")
    return refs


def _s8_timeline(result: AnalysisResult, min_severity: Severity, limit: int,
                 offset: int) -> dict:
    """Cronología estricta: cada registro con UTC, hora local, interpretación y respaldo."""
    refs = _finding_refs(result)
    in_finding = set(refs)
    selected = [e for e in result.timeline
                if (e.is_relevant and e.severity >= min_severity)
                or (e.source_file, e.record_id) in in_finding]
    events = []
    for e in selected[:limit]:
        row = event_row(e, result.resolver)
        row["local"] = fmt_local(e.timestamp, offset)
        row["findings"] = ", ".join(refs.get((e.source_file, e.record_id), []))
        events.append(row)
    return {
        "min_severity": min_severity.label,
        "utc_offset": offset,
        "utc_label": utc_label(offset),
        "total": len(selected),
        "shown": min(len(selected), limit),
        "truncated": len(selected) > limit,
        "events": events,
    }


def _answer(key: str, case: Case, result: AnalysisResult, integrity: dict, anti: dict,
            active: list[dict]) -> tuple[str, str, list[str]]:
    """(SÍ/NO/..., fundamento, reglas) para cada proposición."""
    by_rule: dict[str, list[Finding]] = defaultdict(list)
    for f in result.findings:
        by_rule[f.rule_id].append(f)

    def cite(rules):
        return sorted({r for r in rules if by_rule.get(r)})

    if key == "integrity":
        if integrity["all_intact"]:
            names = ", ".join(i["file_name"] for i in integrity["items"])
            return ("SÍ", f"Desde el momento de su ingesta en la herramienta (verificación "
                          f"PRE/POST), los valores MD5, SHA-1 y SHA-256 calculados antes y "
                          f"después del análisis son idénticos para {names} (Sección 5), y la "
                          "cadena de custodia no presenta alteraciones. No se garantiza la "
                          "integridad previa a la adquisición si no existen hashes de origen.",
                    [])
        return ("NO CONSTA", "Al menos una evidencia carece de verificación POST o presenta "
                             "diferencias de hash (Sección 5).", [])
    if key == "accounts":
        acct_rules = ("AC-001", "AC-002", "AC-003", "PR-001", "AN-002", "AD-001", "AD-003")
        fs = [f for r in acct_rules for f in by_rule[r]]
        if not fs:
            return ("NO", "No se encontraron eventos de creación, eliminación o modificación de "
                          "cuentas ni altas en grupos privilegiados.", [])
        parts = [f"{f.title} ({fmt_dt(f.first_seen, False)})" for f in
                 sorted(fs, key=lambda f: f.first_seen)[:6]]
        return ("SÍ", "Constan los siguientes hechos: " + "; ".join(parts) + ".",
                cite(acct_rules))
    if key == "tools":
        sus = by_rule["PE-001"]
        if not sus:
            n = sum(f.event_count for f in by_rule["PE-002"])
            return ("NO", f"No se identificaron servicios con binarios de ejecución remota o "
                          f"borrado seguro{f'; se registraron {n} instalaciones de servicios sin patrón sospechoso' if n else ''}.",
                    cite(("PE-002",)))
        parts = [f"{f.title.split(': ', 1)[-1]} ({f.event_count} evento(s), "
                 f"{fmt_dt(f.first_seen, False)})" for f in sus]
        return ("SÍ", "Se instalaron como servicio: " + "; ".join(parts) + ".", cite(("PE-001",)))
    if key == "access":
        rules = ("BF-001", "BF-002", "BF-003", "LM-001", "LM-002", "LM-003")
        fs = [f for r in rules for f in by_rule[r]]
        if not fs:
            s = result.summary
            return ("NO", f"No se detectaron patrones de fuerza bruta, password spraying, "
                          f"accesos remotos ni uso anómalo de credenciales explícitas "
                          f"({fmt_int(s.logons_failed)} inicios de sesión fallidos en total).", [])
        parts = [f"{f.title} ({f.severity.label})" for f in fs[:6]]
        return ("SÍ", "Se identificaron: " + "; ".join(parts) + ".", cite(rules))
    if key == "tampering":
        if anti["log_clears"]:
            audit = (f" Además consta(n) {len(by_rule['AD-002'])} modificación(es) de la "
                     "política de auditoría (4719)." if by_rule["AD-002"] else "")
            return ("SÍ", f"Se registraron {anti['log_clears']} evento(s) de borrado del registro "
                          f"(1102/104).{audit}", cite(("AF-001", "AD-002")))
        if by_rule["AD-002"]:
            return ("INDICIOS", f"No hay eventos de borrado, pero se modificó la política de "
                                f"auditoría {len(by_rule['AD-002'])} vez/veces (4719), lo que "
                                "puede impedir el registro de actividad posterior.",
                    cite(("AD-002", "AF-002")))
        if anti["record_gaps"]:
            return ("INDICIOS", "No hay eventos de borrado, pero existen saltos en la numeración "
                                "de EventRecordID compatibles con eliminación selectiva.",
                    cite(("AF-002",)))
        return ("NO", "No constan eventos 1102/104 ni saltos en la numeración de EventRecordID; "
                      "los registros son secuencialmente consistentes.", [])
    if key == "active_user":
        if not active:
            return ("NO APLICA", "No se identificaron hechos de severidad alta o crítica que "
                                 "requieran atribución.", [])
        accounts: dict[str, str] = {}
        for a in active:
            for name in a.get("accounts", []):
                accounts.setdefault(name.lower(), name)
        names = sorted(accounts.values(), key=str.lower)
        parts = [f"{a['title']}: ejecutado por {a['actor']}" for a in active[:6]]
        rules = sorted({a["rule_id"] for a in active})
        basis = ("Hechos de severidad alta o crítica y cuenta que los ejecutó: " + "; ".join(parts)
                 + ". El detalle de sesiones activas figura en la Sección 7.")
        if not names:
            return ("NO DETERMINABLE", basis, rules)
        shown = ", ".join(names[:8]) + (f" (+{len(names) - 8} más)" if len(names) > 8 else "")
        return (shown, basis, rules)
    return ("—", "", [])


_ORDINALS = ("PRIMERA", "SEGUNDA", "TERCERA", "CUARTA", "QUINTA", "SEXTA", "SÉPTIMA",
             "OCTAVA", "NOVENA", "DÉCIMA")


def _s9_conclusions(case: Case, result: AnalysisResult, opts: ReportOptions, integrity: dict,
                    anti: dict, active: list[dict], judicial: dict) -> dict:
    items = []
    for i, key in enumerate(opts.propositions):
        verdict, basis, rules = _answer(key, case, result, integrity, anti, active)
        items.append({"ordinal": _ORDINALS[i] if i < len(_ORDINALS) else str(i + 1),
                      "n": i + 1, "proposition": PROPOSITIONS[key], "verdict": verdict,
                      "basis": sentence_case(basis), "rules": ", ".join(rules)})
    s = result.summary
    general = (f"Las evidencias fueron suficientes y se adquirieron y preservaron correctamente"
               if integrity["all_intact"] else
               "La integridad de las evidencias no quedó plenamente demostrada")
    general += (f". El nivel global de compromiso técnico se califica como "
                f"{s.max_severity.label.upper()}: {s.risk_verdict.split(': ', 1)[-1]}")
    return {
        "opening": "Conforme a los resultados anteriormente expuestos, este perito llega a las "
                   "siguientes conclusiones:",
        "items": items,
        "general": sentence_case(general),
        "note": ("Las conclusiones se circunscriben al hecho tecnológico y son reproducibles a "
                 "partir de los EventRecordID citados. La eventual responsabilidad o "
                 "calificación jurídica de los hechos corresponde a la autoridad competente."),
        "closing_formula": judicial["closing_formula"],
        "signature": {"name": case.investigator, "title": judicial["expert"]["title"],
                      "id": judicial["expert"]["id"], "license": judicial["expert"]["license"],
                      "locality": judicial["locality"], "date": judicial["date_short"]},
    }


GLOSSARY = (
    ("Cadena de custodia", "Registro cronológico de quién, cuándo y cómo manipuló la evidencia, "
                           "que permite demostrar que no fue alterada."),
    ("EVTX", "Formato binario de los registros de eventos de Windows Vista y posteriores."),
    ("Event ID", "Identificador numérico del tipo de evento (p. ej., 4624 = inicio de sesión)."),
    ("EventRecordID", "Número secuencial de cada registro dentro de un archivo .evtx; un salto "
                      "puede indicar registros eliminados."),
    ("Hash (MD5, SHA-1, SHA-256)", "Huella criptográfica de un archivo: cualquier cambio, por "
                                   "mínimo que sea, produce un valor distinto."),
    ("PRE / POST", "Hashes calculados antes y después del análisis para demostrar la integridad."),
    ("SID", "Identificador de seguridad único de una cuenta o grupo de Windows."),
    ("Logon Type", "Modalidad de un inicio de sesión: 2 interactivo, 3 red, 10 escritorio remoto..."),
    ("MITRE ATT&CK", "Base de conocimiento pública de tácticas y técnicas de adversarios."),
    ("PsExec", "Herramienta de administración que ejecuta procesos en equipos remotos "
               "instalando el servicio PSEXESVC."),
    ("BCWipe", "Herramienta de borrado seguro de archivos, considerada antiforense."),
    ("Dirty", "Bandera de la cabecera EVTX que indica que el registro no se cerró limpiamente."),
    ("UTC", "Tiempo universal coordinado, referencia horaria única de la línea de tiempo; la "
            "hora local se indica con su desfase (p. ej., UTC-5)."),
)


#: Marca del Anexo B para Event IDs de canales que no forman parte de la evidencia.
CHANNEL_NOT_PRESENT = "No aplicable — canal no presente en la evidencia"


def _catalog_rows(result: AnalysisResult) -> list[dict]:
    present = {c.lower() for c in result.summary.channels}
    rows = []
    for eid, d in sorted(EVENT_CATALOG.items()):
        applicable = not d.channel or d.channel.lower() in present
        rows.append({"event_id": eid, "channel": d.channel, "name": d.name,
                     "category": d.category.value, "severity": d.severity.label,
                     "count": result.summary.by_event_id.get(eid, 0) if applicable
                     else CHANNEL_NOT_PRESENT,
                     "applicable": applicable})
    return rows


def _s11_annexes(result: AnalysisResult) -> dict:
    return {
        "glossary": [{"term": t, "definition": d} for t, d in GLOSSARY],
        "catalog": _catalog_rows(result),
        "sid_map": [{"sid": k, "account": v}
                    for k, v in sorted(result.resolver.to_dict().items())][:60],
        "sessions": [{"user": s.user, "computer": s.computer,
                      "logon_type": s.logon_type.value if s.logon_type is not None else "",
                      "start": fmt_dt(s.start), "end": fmt_dt(s.end) if s.end else "abierta",
                      "privileged": s.privileged}
                     for s in result.sessions if s.privileged or s.is_remote][:80],
    }


# ---------------------------------------------------------------------------
# API pública
# ---------------------------------------------------------------------------
def build_report(case: Case, result: AnalysisResult, options: Optional[ReportOptions] = None, *,
                 timeline_min_severity: Severity = Severity.HIGH,
                 timeline_limit: int = 500,
                 generated_at: Optional[datetime] = None,
                 exported_at: Optional[datetime] = None) -> dict:
    """Construye el informe pericial (UNE 197010) con sus 11 secciones.

    Args:
        generated_at / exported_at: instante único de emisión. ``exported_at`` es el
            timestamp fijado al iniciar la exportación (nombre del archivo y entrada
            ``INFORME_GENERADO`` de ``case.json``); si se indica, prevalece.
    """
    opts = options or ReportOptions(authority=case.authority, expediente=case.case_reference,
                                    locality=case.locality)
    generated_at = exported_at or generated_at or datetime.now(timezone.utc)
    offset = result.config.utc_offset_hours if opts.utc_offset is None else opts.utc_offset
    judicial = _judicial(case, opts, generated_at, offset)
    sources = _s5_sources(case, opts)
    integrity = sources["integrity"]
    anti = _s9_antiforensics(case, result)
    analysis = _s7_analysis(case, result, integrity, anti, offset)
    executive = _s5_executive(case, result)
    executive["chronology"] = _chronology(result, offset)
    return {
        "meta": {
            "title": opts.title,
            "report_mode": opts.report_mode,
            "running_head": ("Informe pericial · Confidencial" if opts.is_expert_report
                             else "Informe técnico · Confidencial"),
            "norms": list(STANDARDS) + (["UNE 197010"] if opts.is_expert_report else []),
            "report_code": f"ITP-{case.case_number}",
            "tool": TOOL_NAME,
            "tool_version": __version__,
            "generated_at": fmt_dt(generated_at),
            "generated_at_iso": generated_at.isoformat(),
            "exported_at": fmt_dt(generated_at),
            "exported_at_iso": generated_at.isoformat(),
            "case_number": case.case_number,
            "case_name": case.case_name,
            "investigator": case.investigator,
            "organization": case.organization,
            "standards": list(STANDARDS),
            "sections": [{"key": k, "number": n, "title": t} for k, n, t in SECTIONS],
        },
        "judicial": judicial,
        "executive": executive,
        "object": _s2_object(case, opts),
        "scope": _s3_scope(case, result, offset),
        "background": _s4_background(case, result, opts),
        "sources": sources,
        "methodology": _s6_methodology(result),
        "analysis": analysis,
        "timeline": _s8_timeline(result, timeline_min_severity, timeline_limit, offset),
        "conclusions": _s9_conclusions(case, result, opts, integrity, anti,
                                       analysis["active_users"], judicial),
        "recommendations": _s10_recommendations(result, generated_at),
        "annexes": _s11_annexes(result),
    }


def section_titles(report: dict) -> Iterable[tuple[str, int, str]]:
    return ((s["key"], s["number"], s["title"]) for s in report["meta"]["sections"])
