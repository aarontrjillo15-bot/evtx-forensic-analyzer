"""Etapa 6: modelo del informe pericial.

``build_report`` reúne el caso (Etapas 1-3) y el resultado del análisis
(Etapas 4-5) en un diccionario serializable con las 10 secciones periciales.
Los exportadores (HTML, PDF, JSON y CSV) solo dan formato a este modelo, de
modo que todos los formatos cuentan exactamente lo mismo.
"""

from __future__ import annotations

import platform
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from importlib import metadata
from typing import Any, Iterable, Optional

from .. import __version__
from ..analysis.engine import AnalysisResult
from ..core.case_manager import Case
from ..core.hash_verifier import compare_records
from ..core.models import EventCategory, EvtxEvent, Finding, LogonType, Severity

REPORT_TITLE = "Informe Pericial Forense de Registros de Eventos de Windows"
TOOL_NAME = "EVTX Forensic Analyzer"
STANDARDS = ("ISO/IEC 27037:2012", "NIST SP 800-86")

#: (clave, número, título) de las 10 secciones obligatorias.
SECTIONS: tuple[tuple[str, int, str], ...] = (
    ("case", 1, "Datos del caso y cadena de custodia"),
    ("evidence", 2, "Identificación y registro de evidencias"),
    ("integrity", 3, "Verificación de integridad criptográfica"),
    ("environment", 4, "Entorno de análisis y herramientas"),
    ("executive", 5, "Resumen ejecutivo y dictamen de riesgo"),
    ("authentication", 6, "Análisis de autenticación y cuentas"),
    ("findings", 7, "Matriz de hallazgos y correlación MITRE ATT&CK"),
    ("timeline", 8, "Línea de tiempo forense detallada"),
    ("antiforensics", 9, "Evaluación antiforense e integridad de los registros"),
    ("conclusions", 10, "Conclusiones y recomendaciones periciales"),
)

ALGORITHMS = ("md5", "sha1", "sha256")
ALGO_LABELS = {"md5": "MD5", "sha1": "SHA-1", "sha256": "SHA-256"}

#: Eventos que evidencian manipulación directa del registro.
LOG_TAMPERING_EVENTS = {
    1102: "Registro de auditoría (Security) borrado",
    104: "Registro de eventos borrado (System)",
    4719: "Política de auditoría del sistema modificada",
}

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
    ("Recolección", "Etapas 1-3",
     "Registro del caso, identificación de cada archivo .evtx (cabecera, versión, banderas) y "
     "cálculo de hashes MD5, SHA-1 y SHA-256 antes de cualquier procesamiento (procesos de "
     "identificación, adquisición y preservación de ISO/IEC 27037). La evidencia se abre "
     "siempre en modo de solo lectura."),
    ("Examen", "Etapa 4",
     "Lectura completa de los registros con python-evtx, normalización de campos y unificación "
     "en una línea de tiempo UTC. Los errores de lectura se contabilizan y se reportan."),
    ("Análisis", "Etapa 5",
     "Clasificación con el catálogo de Event IDs, resolución de SID, reconstrucción de sesiones "
     "y ejecución de detectores heurísticos correlacionados con MITRE ATT&CK."),
    ("Reporte", "Etapa 6",
     "Verificación de hashes POST-análisis y emisión de este informe, cuyo resultado queda "
     "registrado en la cadena de custodia con el SHA-256 de cada archivo generado."),
)


# ---------------------------------------------------------------------------
# Formato
# ---------------------------------------------------------------------------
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
            "source_os": item.source_os or "—",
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
            {"label": "Usuarios únicos", "value": str(len(s.top_users)),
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


def _finding_row(result: AnalysisResult, f: Finding) -> dict:
    evs = result.events_for(f)
    sources = sorted({e.source_file for e in evs})
    return {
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


def _s8_timeline(result: AnalysisResult, min_severity: Severity, limit: int) -> dict:
    selected = [e for e in result.timeline if e.is_relevant and e.severity >= min_severity]
    return {
        "min_severity": min_severity.label,
        "total": len(selected),
        "shown": min(len(selected), limit),
        "truncated": len(selected) > limit,
        "events": [event_row(e, result.resolver) for e in selected[:limit]],
    }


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
                    "({users}) y revocar sesiones y tickets Kerberos activos."),
    "preserve": ("Legal", "Conservar las evidencias originales en medio de solo lectura, con los "
                 "hashes SHA-256 documentados en la Sección 3, y mantener actualizada la cadena "
                 "de custodia ante cualquier acceso posterior (ISO/IEC 27037)."),
    "collect": ("Alta", "Ampliar la adquisición a registros complementarios (Sysmon, PowerShell, "
                "TaskScheduler, controlador de dominio) y a la imagen de disco de los equipos "
                "comprometidos para confirmar el alcance."),
    "audit": ("Media", "Reforzar la política de auditoría (4688 con línea de comandos, 4698, "
              "4719) y reenviar los registros a un SIEM para impedir su borrado local."),
    "review": ("Media", "Revisar con los responsables del sistema la legitimidad de la actividad "
               "señalada antes de cerrar el caso."),
}


def _s10_conclusions(case: Case, result: AnalysisResult, integrity: dict, anti: dict) -> dict:
    s = result.summary
    conclusions = []
    if integrity["all_intact"]:
        conclusions.append("La integridad de las evidencias se mantuvo durante todo el análisis: "
                           "los hashes MD5, SHA-1 y SHA-256 PRE y POST coinciden.")
    else:
        conclusions.append("No pudo demostrarse la integridad de todas las evidencias; los "
                           "resultados deben valorarse con esa reserva.")
    by_cat: dict[str, list[Finding]] = defaultdict(list)
    for f in result.findings:
        if f.severity >= Severity.MEDIUM:
            by_cat[f.category.value].append(f)
    for cat, items in by_cat.items():
        worst = max(items, key=lambda f: f.severity)
        conclusions.append(f"{cat}: {len(items)} hallazgo(s), el más grave «{worst.title}» "
                           f"({worst.severity.label}, {worst.mitre_attack or 'sin técnica MITRE'}).")
    if anti["log_clears"]:
        conclusions.append("Se constató el borrado de registros de eventos, lo que evidencia "
                           "intención de ocultar actividad.")
    conclusions.append(f"Dictamen global: {s.risk_verdict}")

    recs: list[dict] = []
    hosts = ", ".join(c for c, _ in s.computers.most_common(3)) or "equipos analizados"
    users = sorted({u for f in result.findings if f.severity >= Severity.HIGH
                    for u in f.affected_users})[:6]
    keys = ["preserve"]
    if s.max_severity >= Severity.HIGH:
        keys = ["isolate"] + (["credentials"] if users else []) + ["preserve", "collect", "audit"]
    elif s.max_severity >= Severity.MEDIUM:
        keys = ["review", "preserve", "audit"]
    for k in keys:
        prio, text = _BASE_RECOMMENDATIONS[k]
        recs.append({"priority": prio, "action": text.format(hosts=hosts, users=", ".join(users)),
                     "rules": ""})
    seen: dict[str, list[str]] = {}
    for f in result.findings:
        if f.recommendation and f.severity >= Severity.LOW:
            seen.setdefault(f.recommendation, []).append(f.rule_id)
    for text, rules in seen.items():
        recs.append({"priority": "Específica", "action": text,
                     "rules": ", ".join(sorted(set(rules)))})
    return {
        "conclusions": conclusions,
        "recommendations": recs,
        "signature": {"investigator": case.investigator,
                      "organization": case.organization or "",
                      "date": datetime.now(timezone.utc).strftime("%Y-%m-%d")},
    }


# ---------------------------------------------------------------------------
# API pública
# ---------------------------------------------------------------------------
def build_report(case: Case, result: AnalysisResult, *,
                 timeline_min_severity: Severity = Severity.HIGH,
                 timeline_limit: int = 500,
                 generated_at: Optional[datetime] = None) -> dict:
    """Construye el modelo del informe con las 10 secciones periciales."""
    generated_at = generated_at or datetime.now(timezone.utc)
    integrity = _s3_integrity(case)
    anti = _s9_antiforensics(case, result)
    findings = [_finding_row(result, f) for f in result.findings]
    return {
        "meta": {
            "title": REPORT_TITLE,
            "tool": TOOL_NAME,
            "tool_version": __version__,
            "generated_at": fmt_dt(generated_at),
            "generated_at_iso": generated_at.isoformat(),
            "case_number": case.case_number,
            "case_name": case.case_name,
            "investigator": case.investigator,
            "organization": case.organization,
            "standards": list(STANDARDS),
            "sections": [{"key": k, "number": n, "title": t} for k, n, t in SECTIONS],
        },
        "case": _s1_case(case),
        "evidence": _s2_evidence(case),
        "integrity": integrity,
        "environment": _s4_environment(result),
        "executive": _s5_executive(case, result),
        "authentication": _s6_authentication(result),
        "findings": {
            "items": findings,
            "techniques": sorted({t["id"] for f in findings for t in f["mitre"]}),
        },
        "timeline": _s8_timeline(result, timeline_min_severity, timeline_limit),
        "antiforensics": anti,
        "conclusions": _s10_conclusions(case, result, integrity, anti),
    }


def section_titles(report: dict) -> Iterable[tuple[str, int, str]]:
    return ((s["key"], s["number"], s["title"]) for s in report["meta"]["sections"])
