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
from collections import defaultdict
from dataclasses import asdict, dataclass, field, fields
from datetime import datetime, timedelta, timezone
from importlib import metadata
from typing import Any, Iterable, Optional

from .. import __version__
from ..analysis.engine import AnalysisResult
from ..analysis.identities import ACTOR_NOT_RECORDED as _ACTOR_NOT_RECORDED
from ..analysis.identities import (SOURCE_IPS_DEFINITION, UNIQUE_USERS_DEFINITION,
                                   is_user_account, ips_text, unique_ips, users_kpi)
from ..analysis.contamination import CROSS_DOMAIN, SID_DOMAIN_CONFLICT, coverage_text
from ..analysis.levels import UNRECORDED_COMPUTER, compromise_levels
from ..analysis.stats import severity_breakdown, verdict_text
from ..core.case_manager import Case, display_action
from ..core.event_catalog import EVENT_CATALOG
from ..core.hash_verifier import compare_records
from ..core.message_codes import UNRESOLVED_CODE, UNRESOLVED_GUID
from ..core.models import (EventCategory, EvtxEvent, Finding, LogonType, Severity,
                           display_name, evidence_key)
from ..core.text import (capitalize_first, fmt_dec, fmt_int, fmt_pct, fmt_redondo,
                         lista_legible, plural, plural_word, visible_controls)
from .propositions import VERDICTS, findings_for, rules_for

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

#: Títulos que cambian cuando el informe no es un peritaje formal (modo académico).
ACADEMIC_SECTION_TITLES = {
    "object": "Objeto del análisis y proposiciones técnicas",
    "conclusions": "Conclusiones técnicas",
}

#: Límite de equipos o cuentas citados en un párrafo antes de resumir con "... y N más".
LIST_LIMIT = 12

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

#: Título del anexo de sesiones: dice qué es «remota» (tipos 3, 8 y 10), que es lo listado.
SESSIONS_ANNEX_HEADING = ("Anexo D. Sesiones privilegiadas o remotas (de red, tipos 3 y 8, "
                          "o RDP, tipo 10)")

#: Anexo del informe con todos los tramos de EventRecordID faltantes (A′11: la numeración
#: de anexos es del informe, no del motor; AF-002 cita el «anexo de tramos»).
GAP_ANNEX_ID = "Anexo E"
GAP_ANNEX_TITLE = "Tramos de EventRecordID faltantes"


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


def fmt_size(n: int) -> str:
    size = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024 or unit == "GB":
            return f"{size:.0f} {unit}" if unit == "B" else f"{fmt_dec(size, 2)} {unit}"
        size /= 1024
    return f"{fmt_dec(size, 2)} GB"


def fmt_span(start: Optional[datetime], end: Optional[datetime]) -> str:
    if not start or not end:
        return "—"
    seg = (end - start).total_seconds()
    if seg < 60:                                   # una exportación filtrada puede cubrir
        return plural(round(seg), "segundo")       # segundos: «0,0 horas» se leía como «nada»
    if seg < 3600:
        return plural(round(seg / 60), "minuto")
    if seg < 86400:
        return fmt_redondo(seg / 3600, "hora")
    dias = seg / 86400
    if dias < 10:                                  # pocos días: el decimal informa
        return fmt_redondo(dias, "día")
    if dias < 365:                                 # muchos: «364,6 días» solo sería ruido
        return plural(round(dias), "día")
    return fmt_redondo(dias / 365.25, "año")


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


#: Etiqueta con la que la línea de tiempo muestra «Detection User» de Defender (0.5.c):
#: es el contexto en que se detectó la amenaza, no la cuenta que actuó.
DETECTION_CONTEXT_LABEL = "Contexto de la detección"


def _user_note(ev: EvtxEvent) -> str:
    """Aclaración de la columna «Usuario» cuando el evento no registra una cuenta.

    Defender 1116/1117 no registra actor: ``Detection User`` es el contexto en que se
    detectó la amenaza. Va en un campo propio, rotulado, y **no** en ``user``: ese campo
    se exporta tal cual al CSV y al JSON, donde una etiqueta no es un dato.
    """
    if ev.event_id in (1116, 1117) and _external_source(ev):
        context = ev.get_field("Detection User").strip()
        if context and context != "-":
            return f"{DETECTION_CONTEXT_LABEL}: {context}"
    return ""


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
        # Solo para la vista: la cuenta sigue en "user" (dato) y la aclaración, aparte.
        "user_note": _user_note(ev),
        "source_ip": ev.source_ip,
        "logon_type": lt.value if lt is not None else "",
        "description": ev.description,
        "summary": ev.summary,
        "source_file": ev.source_name,      # nombre base: solo para mostrar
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
            "action": display_action(e.action), "details": e.details,
            "evidence_id": e.evidence_id or "—",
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
            "channels": lista_legible(item.channels, vacio="—"),
            "first_event": fmt_dt(item.first_event),
            "last_event": fmt_dt(item.last_event),
            "total_records": item.total_records,
            "size_bytes_text": fmt_int(item.file_size),
            "records_text": plural(item.total_records, "registro", "registros",
                                   fmt_int(item.total_records)),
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
        # El diccionario crudo para el JSON; las filas legibles para la tabla 6.4, que la
        # lee una persona («lunes a viernes», no «[0, 1, 2, 3, 4]»).
        "detection_config": result.config.to_dict(),
        "detection_config_rows": [{"name": k, "value": v}
                                  for k, v in result.config.display_rows()],
        "parse_stats": [{
            "file": p.file_path.replace("\\", "/").split("/")[-1],
            "records_seen": p.records_seen, "records_parsed": p.records_parsed,
            "records_failed": p.records_failed,
            "duration": f"{fmt_dec(p.duration_seconds)} s",
        } for p in result.parse_stats],
    }


def _narrative(case: Case, result: AnalysisResult) -> list[str]:
    """Resumen ejecutivo en prosa (Bloque 3a, 3.6).

    No repite cifras que otra parte del informe calcula (registros, hallazgos por
    severidad y usuarios del panel; nivel global y su desglose de la Sección 9): remite a
    ellas. Los hechos se citan con la numeración única H-NN y la cobertura temporal sale
    del cálculo único de 3.3. Sin frases que no se deriven de la evidencia.
    """
    s = result.summary
    comps = lista_legible([c for c, _ in s.computers.most_common()], LIST_LIMIT,
                          cosa="equipo", vacio="equipos no identificados")
    paras = [
        f"Se analizaron {plural(len(case.evidence), 'evidencia')} "
        f"{plural_word(len(case.evidence), 'procedente')} de {comps}. "
        + coverage_text(result.summary.coverage),
    ]
    if result.findings:
        numbered = numbered_findings(result)
        top = ([(r, f) for r, f in numbered if f.severity >= Severity.HIGH][:4]
               or numbered[:3])
        paras.append(
            "Los hechos de mayor peso son: "
            + "; ".join(f"{ref}, {f.title}" for ref, f in top)
            + ". El número de hallazgos por severidad figura en el panel siguiente; el nivel "
              "de compromiso, con su desglose por equipo y dominio, en la Sección 9.")
    else:
        paras.append("Las reglas de detección vigentes no generaron hallazgos; la respuesta a "
                     "cada proposición figura a continuación.")
    paras.append(f"Autenticación: {fmt_int(s.logons_ok)} "
                 f"{plural_word(s.logons_ok, 'inicio de sesión')} "
                 f"{plural_word(s.logons_ok, 'exitoso')} y "
                 f"{fmt_int(s.logons_failed)} {plural_word(s.logons_failed, 'fallido')} "
                 f"({fmt_pct(s.failure_ratio)} de fallo); "
                 f"{fmt_int(s.sessions_total)} sesiones reconstruidas, de ellas "
                 f"{fmt_int(s.sessions_privileged)} con privilegios especiales.")
    return paras


#: Equipos que se listan por nombre en la cronología; el resto se resume con su recuento.
CHRONOLOGY_COMPUTERS_MAX = 3


def _chronology_computers(f: Finding, evs: Iterable[EvtxEvent]) -> str:
    """Equipos de la fila con el mismo tope para todas las reglas (P0.4): hasta
    ``CHRONOLOGY_COMPUTERS_MAX`` nombres y «y N equipos más». Solo el recuento en las reglas
    sin actor (AF-002/AF-003), donde la fila resume archivos y no acciones."""
    computers = sorted({e.computer for e in evs if e.computer})
    if f.rule_id in NON_ATTRIBUTABLE_RULES and len(computers) > CHRONOLOGY_COMPUTERS_MAX:
        return plural(len(computers), "equipo")
    return lista_legible(computers, CHRONOLOGY_COMPUTERS_MAX, cosa="equipo", vacio="—")


def numbered_findings(result: AnalysisResult) -> list[tuple[str, Finding]]:
    """Única numeración H-NN de los hallazgos (§7.5, cronología, recomendaciones, anexos y
    línea de tiempo leen esta lista; lote de cierre B2, 11.1)."""
    # 0.6: el ancho de la referencia lo fija el total (H-001 si hay más de 99 hallazgos), de
    # modo que todas las referencias del informe tienen la misma longitud.
    width = max(2, len(str(len(result.findings))))
    return [(f"H-{i:0{width}d}", f) for i, f in enumerate(result.findings, 1)]


def _users_kpi_card(s) -> dict:
    """Tarjeta «Usuarios únicos» del panel (2.1/2.2; 0.6: diccionario literal)."""
    value, detail = users_kpi(s.users, s.ips)
    return {"label": "Usuarios únicos", "value": value, "detail": detail}


def _chronology(result: AnalysisResult, offset: int) -> list[dict]:
    """Cronología esencial: cada hallazgo en orden temporal, traducido a lenguaje natural."""
    rows = []
    numbered = numbered_findings(result)
    # 0.6: desempate por posición en la lista numerada, no por la cadena de la referencia.
    order = sorted(range(len(numbered)), key=lambda i: (numbered[i][1].first_seen, i))
    for ref, f in (numbered[i] for i in order):
        if f.severity < Severity.MEDIUM:
            continue
        evs = result.events_for(f)
        actors = _finding_actors(f, evs, result)
        mitre = parse_mitre(f.mitre_attack)
        rows.append({
            "ref": ref, "utc": fmt_dt(f.first_seen), "local": fmt_local(f.first_seen, offset),
            # R5-A‴: la cronología usa el resumen del hallazgo cuando la regla lo aporta
            # (AF-002 por caso); el detalle por archivo queda en la ficha y el anexo.
            "fact": f.title, "meaning": f.extra.get("summary") or f.description,
            "severity": f.severity.name,
            "severity_label": f.severity.label,
            "mitre": lista_legible((t["id"] for t in mitre), vacio="—"),
            "actor": _actor_text(f, actors, "No determinable", maximo=3),
            "computer": _chronology_computers(f, evs),
            "record_ids": lista_legible(map(str, f.record_ids), 6, cosa="registro"),
        })
    return rows


#: Veredicto global cuando el último evento tiene más de 90 días (incidente histórico).
HISTORICAL_CRITICAL_VERDICT = ("hay evidencia de compromiso o de acciones antiforenses; al "
                               "tratarse de indicios históricos, requieren auditoría "
                               "retrospectiva antes de afectar producción.")


def risk_text(result: AnalysisResult, now: Optional[datetime] = None) -> str:
    """Texto del dictamen global (sin la etiqueta), con mayúscula inicial y ajustado a la
    antigüedad: un incidente histórico no "requiere respuesta inmediata"."""
    s = result.summary
    text = verdict_text(s.risk_verdict)
    age = evidence_age(result, now or datetime.now(timezone.utc))
    if s.max_severity >= Severity.CRITICAL and age is not None and age > HISTORICAL_AGE:
        text = HISTORICAL_CRITICAL_VERDICT
    return capitalize_first(text)


def _s5_executive(case: Case, result: AnalysisResult,
                  now: Optional[datetime] = None) -> dict:
    s = result.summary
    return {
        "kpis": [
            {"label": "Registros analizados", "value": fmt_int(s.total_events),
             "detail": f"{fmt_int(s.relevant_events)} de interés forense"},
            {"label": "Hallazgos", "value": str(s.findings_total),
             "detail": severity_breakdown(s.findings_by_severity) or "ninguno"},
            # 2.1/2.2: el mismo conjunto que conclusiones y anexo; definición en kpi_notes.
            _users_kpi_card(s),
            {"label": "Periodo cubierto", "value": fmt_span(s.start, s.end),
             "detail": f"{fmt_dt(s.start, False)[:10]} → {fmt_dt(s.end, False)[:10]}"},
        ],
        "kpi_notes": [UNIQUE_USERS_DEFINITION, SOURCE_IPS_DEFINITION],
        "risk_level": s.max_severity.name,
        "risk_label": s.max_severity.label,
        "risk_verdict": f"{s.max_severity.label.upper()}: {risk_text(result, now)}",
        "risk_text": risk_text(result, now),
        # Matriz: los cinco cubos (también los vacíos) desde la misma fuente que el total.
        "findings_by_severity": [{"severity": sev.name, "label": sev.label,
                                  "count": s.findings_by_severity.get(sev, 0)}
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
                            "count": count, "pct": round(100 * count / total_types, 1),
                            "pct_text": fmt_pct(100 * count / total_types)})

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
    accounts = [{**r, "failed": r.get("failed", 0), "sources": lista_legible(sorted(r["sources"]), vacio="—")}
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
        # El número crudo para quien lea el JSON; el texto, ya formateado, para la vista.
        "failure_ratio": s.failure_ratio,
        "failure_ratio_text": fmt_pct(s.failure_ratio),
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


def _defender_context(evs: Iterable[EvtxEvent]) -> dict:
    """«Contexto de la detección» (Detection User) y «Proceso» (Process Name) de MW-001."""
    def values(name: str) -> str:
        return lista_legible(dict.fromkeys(e.get_field(name).strip() for e in evs
                                           if e.get_field(name).strip() not in ("", "-")),
                             vacio="")
    return {"detection_context": values("Detection User"),
            "detection_process": values("Process Name")}


def _finding_row(result: AnalysisResult, f: Finding, offset: int = 0, ref: str = "") -> dict:
    evs = result.events_for(f)
    sources = sorted({e.source_name for e in evs})
    event_ids = sorted({e.event_id for e in evs})
    actors = _finding_actors(f, evs, result)
    return {
        "ref": ref,
        "event_ids": lista_legible(map(str, event_ids), vacio="—"),
        "actor": _actor_text(f, actors, maximo=4),
        "first_local": fmt_local(f.first_seen, offset),
        "last_local": fmt_local(f.last_seen, offset),
        "reproduce": (f"Abrir {lista_legible(sources, vacio='la evidencia')} y localizar los "
                      f"EventRecordID "
                      f"{lista_legible(map(str, f.record_ids), 12, cosa='registro')}"
                      f" (Event ID {lista_legible(map(str, event_ids), vacio='—')}); la regla "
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
        "sources": lista_legible(sources, vacio="—"),
        "users": lista_legible(f.affected_users, 6, cosa="cuenta", vacio="—"),
        # Lote de cierre B2 (1.b): campos propios de Defender, vacíos si no constan.
        **(_defender_context(evs) if f.rule_id == "MW-001" else {}),
        # 2.5: texto legible de los EventRecordID para la vista (la lista sigue en record_ids).
        "record_ids_text": lista_legible(map(str, f.record_ids), 12, cosa="registro"),
        "record_ids_short": lista_legible(map(str, f.record_ids), 4, cosa="registro"),
        "ips": lista_legible(unique_ips(f.source_ips).all, 6, cosa="dirección",
                             plural_cosa="direcciones", vacio="—"),
        "impact": f.description,
        "recommendation": f.recommendation,
        # §1.7: valores reales de los registros que dispararon la regla.
        "evidence": [{"field": k, "value": v} for k, v in f.evidence_fields.items()],
        "evidence_text": "; ".join(f"{k} = {v}" for k, v in f.evidence_fields.items()),
        # A″3: AF-002 es un hallazgo por caso con una fila por secuencia.
        "sequences": ([{"file": sq.get("source_name", ""), "channel": sq.get("channel", ""),
                        "computer": sq.get("computer", ""),
                        "missing": sq.get("missing_records", 0),
                        "ranges": sq.get("ranges", 0),
                        "state": sq.get("state_label", "")} for sq in _gap_sequences(f)]
                      if f.rule_id == "AF-002" and len(_gap_sequences(f)) > 1 else []),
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


def _silence_threshold(result: AnalysisResult) -> str:
    hours = result.config.silence_gap.total_seconds() / 3600
    if hours >= 24 and hours % 24 == 0:
        return plural(int(hours // 24), "día")
    return plural(int(hours) if hours == int(hours) else round(hours, 1), "hora")


def _s9_antiforensics(case: Case, result: AnalysisResult) -> dict:
    tampering = [event_row(e, result.resolver) | {"meaning": LOG_TAMPERING_EVENTS[e.event_id]}
                 for e in result.timeline if e.event_id in LOG_TAMPERING_EVENTS]
    record_gaps, silence_gaps = [], []
    for f in result.findings:
        if f.rule_id == "AF-002":
            record_gaps.append({"title": f.title, "detail": f.description,
                                "missing": f.extra.get("missing_records", 0),
                                "sequences": len(_gap_sequences(f))})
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
        verdict = (f"Se {plural_word(len(clears), 'registró', 'registraron')} "
                   f"{plural(len(clears), 'borrado')} de registros de eventos: existe "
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
        # 3.3: la frase de silencios internos solo habla de AF-003; la cobertura entre
        # registros (umbral COVERAGE_GAP_THRESHOLD) sale del cálculo único, igual que la
        # advertencia y la limitación de la Sección 3.
        "silence_empty": ("Ningún archivo presenta, en su interior, periodos sin eventos "
                          f"superiores al umbral de {_silence_threshold(result)}."),
        "coverage": coverage_text(result.summary.coverage),
        "antiforensic_findings": anti,
        "headers": headers,
        "parse": parse,
        "verdict": verdict,
    }


#: Familias de hallazgos para las recomendaciones (2.6): una recomendación por familia
#: presente, ninguna por las ausentes. El orden fija el desempate a igual severidad.
RECOMMENDATION_FAMILIES: dict[str, tuple[str, ...]] = {
    "herramientas": ("TL-001", "MW-001"),
    "directorio": ("AD-001", "AD-003", "AD-004"),
    "credenciales": ("BF-001", "BF-002", "BF-003", "BF-004", "BF-005"),
    "cuentas": ("AC-001", "AC-002", "AC-003", "AC-004", "AC-005", "PR-001", "AN-002"),
    "persistencia": ("PE-001", "PE-002", "PE-003", "PE-004", "PE-005"),
    "antiforense": ("AF-001", "AF-002", "AF-003", "AF-004"),
    "auditoria": ("AD-002", "AD-002b"),
    "acceso_remoto": ("LM-001", "LM-002", "LM-003", "AN-001"),
}
_FAMILY_OF = {rule: fam for fam, rules in RECOMMENDATION_FAMILIES.items() for rule in rules}

#: Texto por familia en un incidente real (o contexto no declarado): respuesta.
_INCIDENT_RECOMMENDATIONS = {
    "herramientas": "Analizar los equipos donde se ejecutaron o detectaron las herramientas "
                    "({hosts}), adquirir memoria y disco si siguen en servicio y rotar las "
                    "credenciales que hayan podido quedar expuestas ({users}).",
    "directorio": "Revisar los cambios del directorio señalados (contraseña DSRM, objetos "
                  "modificados, derechos de replicación o Zerologon) en {hosts}, y comprobar "
                  "el parcheo y la integridad de esos servidores.",
    "credenciales": "Restablecer las contraseñas de las cuentas atacadas ({users}), revisar los "
                    "inicios de sesión posteriores desde los mismos orígenes y aplicar bloqueo "
                    "de cuenta por intentos fallidos.",
    "cuentas": "Revisar las altas, modificaciones y pertenencias a grupos privilegiados de las "
               "cuentas señaladas ({users}) y deshabilitar las que no tengan justificación.",
    "persistencia": "Validar los servicios y tareas programadas señalados en {hosts}, "
                    "deshabilitar los que no tengan justificación y analizar sus binarios.",
    "antiforense": "Recuperar los registros del periodo afectado en {hosts} desde fuentes "
                   "externas (SIEM, reenvío de eventos, copias de seguridad), pedir los .evtx "
                   "originales cuando la copia aportada esté incompleta y aclarar con las "
                   "cuentas implicadas ({users}) el motivo de cada vaciado.",
    "auditoria": "Comparar la política de auditoría efectiva de {hosts} con la línea base, "
                 "restaurarla y revisar la actividad del periodo sin auditar.",
    "acceso_remoto": "Verificar con los responsables la legitimidad de los accesos señalados "
                     "({users}) y restringir el acceso remoto a cuentas y orígenes "
                     "autorizados.",
}

#: Texto por familia con material de laboratorio: línea de investigación, sin medidas de
#: respuesta a incidentes.
_LAB_RECOMMENDATIONS = {
    "herramientas": "Documentar qué firma, proceso y derechos de acceso identifican cada "
                    "herramienta en {hosts}, como patrón de detección reutilizable.",
    "directorio": "Estudiar la secuencia de eventos del directorio (4794, 5136, 4662, 4742) en "
                  "{hosts} y qué campos distinguen el abuso de la administración legítima.",
    "credenciales": "Caracterizar el patrón de autenticación fallida (cuentas, orígenes y "
                    "cadencia) y los umbrales que lo separan de la actividad legítima.",
    "cuentas": "Reconstruir el ciclo de vida de las cuentas señaladas ({users}) y qué eventos "
               "lo evidencian, como referencia para casos reales.",
    "persistencia": "Analizar cómo se registran los servicios y tareas de {hosts} (4697, 7045, "
                    "4698, 4702) y qué rutas y cuentas delatan la persistencia.",
    "antiforense": "Estudiar cómo se reflejan los vaciados y las copias incompletas en la "
                   "numeración de EventRecordID y en la cabecera de los archivos de {hosts}.",
    "auditoria": "Documentar qué subcategorías de auditoría cambian en {hosts} y su efecto en "
                 "la visibilidad de los registros.",
    "acceso_remoto": "Caracterizar los accesos remotos (tipos de inicio de sesión, orígenes y "
                     "horarios) como línea base de comparación.",
}

#: Medidas transversales (lote de cierre B2, 7.a): no dependen de ninguna familia.
#: ``preserve`` siempre; ``collect`` cuando las limitaciones del caso lo justifican.
_TRANSVERSAL_RECOMMENDATIONS = {
    "preserve": ("Preservación", "Conservar las evidencias originales en medio de solo "
                 "lectura, con los hashes SHA-256 documentados en la Sección 5, y mantener "
                 "actualizada la cadena de custodia ante cualquier acceso posterior "
                 "(ISO/IEC 27037)."),
    "collect": ("Adquisición", "Ampliar la adquisición a registros complementarios (Sysmon, "
                "PowerShell, TaskScheduler{dc}) y a la imagen de disco de los equipos "
                "afectados para confirmar el alcance. Motivo: {reasons}."),
}
#: Canales sin los cuales el catálogo de eventos queda incompleto (limitación de «collect»).
CORE_CHANNELS = ("Security", "System")

#: Qué deja de poder verse cuando falta cada canal básico (0.5.b): el texto de la
#: limitación lo nombra, para que «sin el canal System» no se lea como un detalle menor.
CORE_CHANNEL_LOSS = {
    "Security": "inicios de sesión, gestión de cuentas y cambios de auditoría (4624, 4720, "
                "4719, vaciado 1102)",
    "System": "servicios instalados (7045), arranques y paradas del equipo y el vaciado "
              "del registro System (104)",
}


def _collection_limits(result: AnalysisResult, case: Optional[Case]) -> list[str]:
    """Limitaciones del caso que justifican ampliar la adquisición (7.a)."""
    reasons = []
    channels = {c.lower() for c in result.summary.channels}
    missing = [c for c in CORE_CHANNELS if c.lower() not in channels]
    if missing:
        reasons.append(f"sin {plural_word(len(missing), 'el canal', 'los canales')} "
                       f"{lista_legible(missing)}, de modo que no hay registro de "
                       + "; ni de ".join(CORE_CHANNEL_LOSS[c] for c in missing))
    incomplete = sorted({display_name(p.file_path) for p in result.parse_stats
                         if p.incomplete_copy})
    if incomplete:
        # «según su cabecera» es imprescindible: este recuento sale de la bandera de la
        # cabecera EVTX, no de los huecos de EventRecordID que informa AF-002. Son dos
        # criterios distintos y dan cifras distintas; sin el matiz, el lector que cruce esta
        # frase con el hallazgo cree que el informe se contradice.
        reasons.append(f"{plural(len(incomplete), 'copia incompleta', 'copias incompletas')} "
                       f"según su cabecera ({lista_legible(incomplete, 4, cosa='archivo')})")
    filtered = sorted({display_name(p.file_path) for p in result.parse_stats
                       if p.looks_filtered}
                      | {e.file_name for e in (case.evidence if case else ())
                         if e.looks_filtered})
    if filtered:
        reasons.append(f"exportación filtrada ({lista_legible(filtered, 4, cosa='archivo')})")
    return reasons


#: Nota que declara el contexto (o su ausencia) en la Sección 10.
_CONTEXT_NOTES = {
    "laboratorio": "Contexto declarado: material de laboratorio. Las recomendaciones se "
                   "formulan como líneas de investigación, no como respuesta a un incidente.",
    "incidente": "Contexto declarado: incidente real. Las recomendaciones son medidas de "
                 "respuesta, ordenadas por la severidad máxima de cada familia de hallazgos.",
    "": "No se declaró el contexto del caso: las recomendaciones suponen un incidente real y "
        "se formulan como medidas de respuesta. Si se trata de material de laboratorio, "
        "deben leerse como líneas de investigación.",
}


#: Antigüedad a partir de la cual los hechos se tratan como históricos (sin aislamiento).
HISTORICAL_AGE = timedelta(days=90)


def evidence_age(result: AnalysisResult, now: datetime) -> Optional[timedelta]:
    """Antigüedad del último evento registrado respecto a la fecha del informe."""
    end = result.summary.end
    return None if end is None else now - end


def _recommendation_priority(severity: Severity, lab: bool, historical: bool) -> str:
    if lab:
        return "Investigación"
    if severity >= Severity.HIGH:
        return "Alta" if historical else "Inmediata"
    return {Severity.MEDIUM: "Media", Severity.LOW: "Baja"}.get(severity, "Informativa")


def _s10_recommendations(result: AnalysisResult, now: Optional[datetime] = None,
                         case: Optional[Case] = None) -> dict:
    """Una recomendación por familia de hallazgos presente (2.6), ordenadas por la severidad
    máxima de la familia y citando sus hallazgos; la urgencia la fija el contexto declarado."""
    now = now or datetime.now(timezone.utc)
    age = evidence_age(result, now)
    historical = age is not None and age > HISTORICAL_AGE
    context = getattr(case, "context", "") or ""
    lab = context == "laboratorio"
    texts = _LAB_RECOMMENDATIONS if lab else _INCIDENT_RECOMMENDATIONS
    families: dict[str, list[tuple[str, Finding]]] = defaultdict(list)
    for ref, f in numbered_findings(result):
        fam = _FAMILY_OF.get(f.rule_id)
        if fam:
            families[fam].append((ref, f))
    order = list(RECOMMENDATION_FAMILIES)
    recs: list[dict] = []
    for fam, items in sorted(families.items(), key=lambda kv: (
            -int(max(f.severity for _, f in kv[1])), order.index(kv[0]))):
        fs = [f for _, f in items]
        top = max(f.severity for f in fs)
        users = sorted({u for f in fs for u in f.affected_users if is_user_account(u)},
                       key=str.lower)
        hosts = sorted({c for f in fs for c in f.extra.get("computers", ())}, key=str.lower)
        refs = [r for r, _ in items]
        rules = sorted({f.rule_id for f in fs})
        # 7.b: la recomendación propia de cada regla, deduplicada, con los H-NN que la
        # sostienen (la ficha conserva la suya).
        own: dict[str, list[str]] = {}
        for ref, f in items:
            if f.recommendation:
                own.setdefault(f.recommendation, []).append(ref)
        recs.append({
            "family": fam,
            "severity": top.name,
            "priority": _recommendation_priority(top, lab, historical),
            "action": texts[fam].format(
                users=lista_legible(users, LIST_LIMIT, cosa="cuenta",
                                    vacio="cuentas no registradas"),
                hosts=lista_legible(hosts, LIST_LIMIT, cosa="equipo",
                                    vacio="los equipos analizados")),
            "rules": f"{lista_legible(refs, 8, cosa='hallazgo')} ({lista_legible(rules)})",
            "findings": refs,
            "rule_recommendations": [
                {"text": text, "refs": lista_legible(r, 8, cosa="hallazgo")}
                for text, r in own.items()],
        })
    transversal = [{"priority": _TRANSVERSAL_RECOMMENDATIONS["preserve"][0],
                    "action": _TRANSVERSAL_RECOMMENDATIONS["preserve"][1]}]
    limits = _collection_limits(result, case)
    if limits:
        dc = "" if is_domain_controller(result, case) else ", controlador de dominio"
        transversal.append({"priority": _TRANSVERSAL_RECOMMENDATIONS["collect"][0],
                            "action": _TRANSVERSAL_RECOMMENDATIONS["collect"][1].format(
                                dc=dc, reasons="; ".join(limits))})
    # 8: la nota de contexto es una nota; solo el caso histórico es una alerta.
    historical_note = ""
    if historical and not lab:
        historical_note = (
            f"El último evento registrado tiene "
            f"{plural(age.days, 'día', number=fmt_int(age.days))} de antigüedad respecto a la "
            "fecha de este informe (más de 90): antes de aplicar las medidas, una auditoría "
            "retrospectiva debe confirmar si el compromiso sigue activo (cuentas, servicios y "
            "tareas persistentes, conexiones actuales).")
    return {"items": recs, "transversal": transversal, "historical": historical,
            "context": context, "age_days": age.days if age is not None else None,
            "context_note": _CONTEXT_NOTES.get(context, _CONTEXT_NOTES[""]),
            "historical_note": historical_note}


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
                   "interno o académico y no constituye un dictamen judicial; para "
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
            "Análisis técnico interno o académico: no incluye declaración de imparcialidad ni "
            "fórmula de cierre de un dictamen judicial, y no constituye un dictamen judicial."),
        "closing_formula": closing,
    }


# ---------------------------------------------------------------------------
# Secciones UNE 197010
# ---------------------------------------------------------------------------
def _s2_object(case: Case, opts: ReportOptions) -> dict:
    subject = "El presente peritaje" if opts.is_expert_report else "El presente análisis"
    return {
        "propositions_title": ("Proposiciones de la prueba pericial" if opts.is_expert_report
                               else "Proposiciones técnicas del análisis"),
        "purpose": (f"{subject} tiene por objeto examinar los registros de eventos de "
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
            f"{plural(len(case.evidence), 'archivo')} .evtx: "
            + lista_legible(f"{e.file_name} ({e.evidence_id})" for e in case.evidence) + ".",
            f"Canales: {lista_legible(channels, vacio='—')}. Equipos: "
            f"{lista_legible((c for c, _ in s.computers.most_common()), vacio='—')}.",
            f"Periodo cubierto por los registros: {fmt_dt(s.start)} a {fmt_dt(s.end)}.",
            f"{plural(s.total_events, 'registro', 'registros', fmt_int(s.total_events))} "
            f"{plural_word(s.total_events, 'leído', 'leídos')} en su totalidad; "
            f"{fmt_int(s.relevant_events)} "
            f"{plural_word(s.relevant_events, 'pertenece', 'pertenecen')} al catálogo de "
            f"{len(EVENT_CATALOG)} Event IDs de interés forense (Anexo B).",
        ],
        # 3.2: cada limitación sale del estado del caso; las que no pueden derivarse de la
        # evidencia se declaran como «Supuesto».
        "limitations": _case_limitations(case, result, offset, filtered, warnings),
        "warnings": warnings,
        "filtered_files": filtered,
    }


def _case_limitations(case: Case, result: AnalysisResult, offset: int, filtered: list[str],
                      warnings: list[dict]) -> list[str]:
    """Limitaciones derivadas del estado del caso (Bloque 3a, 3.2).

    Canales básicos ausentes, fuentes complementarias no aportadas, archivos o registros no
    leídos, copias incompletas, exportaciones filtradas, periodos sin registros y orígenes
    que no son IP. Lo que no puede comprobarse en la evidencia se declara «Supuesto».
    """
    out = []
    channels = {c.lower() for item in case.evidence for c in item.channels}
    channels |= {c.lower() for c in result.summary.channels}
    for c in CORE_CHANNELS:
        if c.lower() not in channels:
            out.append(f"No se aportó el canal {c}: no hay registro de {CORE_CHANNEL_LOSS[c]}.")
    others = _other_sources(case, result)
    if others:
        out.append(f"No se aportaron registros de otras fuentes ({others}); la actividad que "
                   "solo esas fuentes registran no se analiza.")
    out.append("La herramienta no analiza memoria volátil ni imágenes de disco.")
    # La lectura procesa las evidencias del caso en orden (controller: zip con parse_stats):
    # las que quedan sin estadística de lectura no se leyeron.
    unread = ([e.file_name for e in case.evidence[len(result.parse_stats):]]
              if result.parse_stats else [])
    if unread:
        out.append(f"{plural(len(unread), 'archivo', 'archivos')} del caso no se "
                   f"{plural_word(len(unread), 'leyó', 'leyeron')} en este análisis "
                   f"({lista_legible(unread, 6, cosa='archivo')}).")
    failed = [(display_name(p.file_path), p.records_failed, len(p.chunks_bad_checksum))
              for p in result.parse_stats if p.records_failed or p.chunks_bad_checksum]
    if failed:
        total = sum(n for _, n, _ in failed)
        out.append(f"{plural(total, 'registro', 'registros', fmt_int(total))} no "
                   f"{plural_word(total, 'pudo', 'pudieron')} interpretarse o "
                   f"{plural_word(total, 'está', 'están')} en bloques con suma de control "
                   f"errónea ({lista_legible((f'{n}: {k}' for n, k, _ in failed), 6, cosa='archivo')}); "
                   "su contenido no forma parte del análisis.")
    incomplete = sorted({display_name(p.file_path) for p in result.parse_stats
                         if p.incomplete_copy})
    if incomplete:
        out.append(f"Copia incompleta según su cabecera "
                   f"({lista_legible(incomplete, 6, cosa='archivo')}): los registros "
                   "anteriores al primero conservado no están en la evidencia.")
    if filtered:
        out.append(f"Posible exportación filtrada ({lista_legible(filtered)}): los primeros "
                   "registros presentan saltos en EventRecordID, por lo que el archivo puede no "
                   "contener todos los eventos del registro original.")
    cov = result.summary.coverage
    if cov.gaps:
        out.append(coverage_text(cov))
    out.extend(_non_ip_limitation(result.summary))
    out.append("Las marcas de tiempo provienen del reloj del equipo de origen; se presentan en "
               f"UTC y en hora local ({utc_label(offset)}) sin corrección de deriva.")
    out.append("Las detecciones son heurísticas con umbrales documentados (Sección 6); su "
               "valoración final corresponde a quien deba apreciar la prueba.")
    out.append("Supuesto: la política de auditoría de los equipos no consta en la evidencia "
               "(solo sus cambios, si se registraron eventos 4719); la actividad que no se "
               "auditaba no puede detectarse.")
    # Las advertencias NO se repiten aquí con su título y su mensaje: la Sección 3 ya las pinta
    # en su propio bloque, en HTML y en PDF, y el lector veía el mismo aviso dos veces en la
    # misma página. Lo que sí corresponde a este apartado es la *consecuencia para el análisis*
    # de cada aviso, redactada como limitación.
    if _has_unresolved_identifiers(result):
        out.append(CATALOG_SCOPE_LIMITATION)
    if case.custody_log:
        out.append(CUSTODY_SCOPE_LIMITATION)
    out.extend(_warning_limitations(warnings))
    return out


#: Alcance real de la bitácora de custodia (§3). La cadena SHA-256 detecta la alteración de
#: cualquier entrada por separado —se comprueba el enlace, la secuencia y el hash propio—,
#: pero vive en el mismo archivo del caso. Decirlo no debilita el informe: un dictamen que
#: describe el alcance exacto de su propia garantía es más defendible que uno que la deja
#: suponer. Lo que la cadena no es, un sellado de tiempo externo, se dice en una línea.
CUSTODY_SCOPE_LIMITATION = (
    "La bitácora de cadena de custodia se almacena junto al caso: su encadenamiento SHA-256 "
    "detecta la alteración de cualquiera de sus entradas, pero no constituye un sellado de "
    "tiempo externo, por lo que no acredita por sí sola la actuación de quien tenga acceso "
    "de escritura al propio archivo del caso.")


#: Alcance del catálogo de traducción (§6) y limitación correspondiente (§3). La herramienta
#: traduce códigos y GUID con una tabla embebida: no consulta el esquema de un Active
#: Directory en vivo, así que lo que no esté en la tabla se publica con su valor literal.
CATALOG_SCOPE_NOTE = (
    "La traducción de códigos de mensaje (%%NNNN), GUID de esquema y GUID de subcategoría de "
    "auditoría se realiza con un catálogo embebido en la herramienta; no se consulta el "
    "esquema de un Active Directory en vivo ni la tabla de mensajes del equipo de origen. Un "
    "identificador que no figure en ese catálogo se publica con su valor literal y la marca "
    "«no resuelto», de modo que conserva su utilidad para correlacionar y reproducir el "
    "análisis.")

def _has_unresolved_identifiers(result: AnalysisResult) -> bool:
    """¿Publica algún hallazgo un identificador que el catálogo embebido no tradujo?

    La limitación solo se declara si el caso la tiene: una nota permanente sobre algo que no
    ocurre en este informe sería ruido. El alcance general del catálogo se explica en §6.
    """
    marcas = (UNRESOLVED_CODE, UNRESOLVED_GUID, "no resuelta")
    for f in result.findings:
        textos = [f.description, *f.evidence_fields.values()]
        if any(m in t for t in textos if t for m in marcas):
            return True
    return False


CATALOG_SCOPE_LIMITATION = (
    "Algunos identificadores de los eventos analizados no figuran en el catálogo de "
    "traducción de la herramienta y constan con su valor literal y la marca «no resuelto» "
    "(apartado 6). No afecta a los hechos registrados ni a su datación: solo a la etiqueta "
    "legible del identificador.")


#: Nota al pie de la Sección 8. La misma fila puede llevar una severidad aquí y otra en
#: 7.4: esta es la del registro, aquella la del hallazgo que lo agrupa.
TIMELINE_SEVERITY_NOTE = (
    "La severidad de esta columna es la del registro en sí, tomada del catálogo del "
    "Anexo B. La del hallazgo al que pertenece puede ser mayor, porque resulta de "
    "correlacionar varios registros: figura en el apartado 7.4 y en su ficha técnica.")


#: Consecuencia para el análisis de cada advertencia de la Sección 3. El aviso describe el
#: hecho observado; aquí se declara qué deja de poder sostenerse por su causa. Una advertencia
#: sin entrada no añade limitación: o no la tiene, o ya la expresa un texto derivado propio
#: —el caso de TIME_GAP, que se escribe desde ``coverage_text(cov)``—.
_WARNING_LIMITATION = {
    CROSS_DOMAIN: ("La evidencia procede de varios dominios de Active Directory: las "
                   "correlaciones entre equipos de dominios distintos no presuponen un único "
                   "entorno, y un mismo nombre de cuenta puede designar cuentas diferentes."),
    SID_DOMAIN_CONFLICT: ("Un mismo identificador de seguridad consta con más de un dominio: "
                          "mientras no se aclare, la atribución de esos eventos a una cuenta "
                          "concreta no es firme."),
}


def _warning_limitations(warnings: list[dict]) -> list[str]:
    """Limitaciones que se derivan de las advertencias, sin repetir su texto."""
    out, seen = [], set()
    for w in warnings:
        text = _WARNING_LIMITATION.get(w.get("code"))
        if text and text not in seen:
            seen.add(text)
            out.append(text)
    return out


def _non_ip_limitation(s) -> list[str]:
    """Orígenes registrados que no son una dirección IP (0.5.d), con su recuento."""
    if not s.non_ip_sources:
        return []
    total = sum(s.non_ip_sources.values())
    values = lista_legible((f"«{v}» ({fmt_int(n)})" for v, n in s.non_ip_sources.most_common()),
                           6, cosa="valor", plural_cosa="valores")
    return [f"{plural(total, 'registro', 'registros', fmt_int(total))} "
            f"{plural_word(total, 'indica', 'indican')} un origen que no es una dirección IP "
            f"({values}); no se cuentan como IPs de origen ni figuran en sus tablas."]


def is_domain_controller(result: AnalysisResult, case: Optional[Case] = None) -> bool:
    """La evidencia procede de un controlador de dominio (eventos o canales exclusivos)."""
    evidence = case.evidence if case is not None else []
    channels = {c.lower() for item in evidence for c in item.channels}
    channels |= {c.lower() for c in result.summary.channels}
    if channels & DC_CHANNELS:
        return True
    return any(eid in DC_ONLY_EVENTS for eid in result.summary.by_event_id) or any(
        e.event_id in DC_ONLY_EVENTS for e in result.timeline)


def _has_channel(case: Case, result: AnalysisResult, needle: str) -> bool:
    channels = {c.lower() for item in case.evidence for c in item.channels}
    channels |= {c.lower() for c in result.summary.channels}
    return any(needle in c for c in channels)


def _other_sources(case: Case, result: AnalysisResult) -> str:
    """Fuentes complementarias que no figuran en la evidencia (3.2: solo las ausentes)."""
    sources = [] if _has_channel(case, result, "sysmon") else ["Sysmon"]
    if not _has_channel(case, result, "powershell"):
        sources.append("PowerShell")
    if not _has_channel(case, result, "firewall"):
        sources.append("cortafuegos")
    if not is_domain_controller(result, case):
        sources.append("controlador de dominio")
    return lista_legible(sources, vacio="")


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


def _s6_methodology(result: AnalysisResult, opts: Optional["ReportOptions"] = None) -> dict:
    expert = opts is None or opts.is_expert_report
    env = _s4_environment(result)
    env["application_header"] = ("Aplicación en este peritaje" if expert
                                 else "Aplicación en este análisis")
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
    env["catalog_scope"] = CATALOG_SCOPE_NOTE
    env["references"] = [
        "ISO/IEC 27037:2012. Directrices para la identificación, recolección, adquisición y "
        "preservación de evidencia digital.",
        "NIST SP 800-86. Guide to Integrating Forensic Techniques into Incident Response.",
        "UNE 197010:2015. Criterios generales para la elaboración de informes y dictámenes "
        "periciales sobre Tecnologías de la Información y las Comunicaciones.",
        "MITRE ATT&CK for Enterprise. https://attack.mitre.org/",
        "Microsoft. Security auditing events reference (Windows Security Log Events).",
    ]
    if not expert:
        env["references"] = [r for r in env["references"] if not r.startswith("UNE 197010")]
    return env


def _artifact_cards(case: Case, result: AnalysisResult, integrity: dict) -> list[dict]:
    # Claves por ruta (A5); el nombre base queda como respaldo para casos antiguos.
    stats = {p.file_path: p for p in result.parse_stats}
    by_name = {display_name(p.file_path): p for p in result.parse_stats}
    intact = {i["evidence_id"]: i["intact"] for i in integrity["items"]}
    cards = []
    for item in case.evidence:
        p = stats.get(item.source_path) or by_name.get(item.file_name)
        n_find = sum(1 for f in result.findings
                     if any(_same_file(e, item) for e in result.events_for(f)))
        n_rec = p.records_parsed if p else item.total_records
        n_err = p.records_failed if p else 0
        state = []
        state.append("íntegro (PRE = POST)" if intact.get(item.evidence_id) else
                     "integridad no verificada")
        if item.header and item.header.is_dirty:
            state.append("cierre no limpio (dirty)")
        cards.append({
            "name": f"{item.evidence_id} · {item.file_name}",
            "location": item.source_path,
            "state": lista_legible(state, vacio=""),
            "tool": f"{TOOL_NAME} v{__version__} (python-evtx {_pkg_version('python-evtx')})",
            "procedure": "Lectura completa en streaming, normalización, correlación y detección.",
            "results": (f"{plural(n_rec, 'registro', 'registros', fmt_int(n_rec))} "
                        f"{plural_word(n_rec, 'procesado', 'procesados')}, "
                        f"{plural(n_err, 'error', 'errores')} de lectura; "
                        f"{plural(n_find, 'hallazgo')} con respaldo en este archivo."),
        })
    return cards


#: Actor de una fuente externa (Sysmon, Defender) que no registra quién actuó; definido
#: junto al recuento de usuarios, que nunca lo cuenta (Bloque 2, 2.1).
ACTOR_NOT_RECORDED = _ACTOR_NOT_RECORDED
#: Campo que identifica a quien actuó en cada evento de fuente externa (R5-A‴).
#: Defender (1116/1117) no registra quién actuó: «Detection User» es el contexto de la
#: detección y va en su propio campo de la ficha (lote de cierre B2, 1.b).
_EXTERNAL_ACTOR_FIELDS = {10: ("SourceUser",), 1116: (), 1117: ()}


def _external_source(ev: EvtxEvent) -> bool:
    provider, channel = (ev.provider or "").lower(), (ev.channel or "").lower()
    return any(k in provider or k in channel for k in ("sysmon", "windows defender"))


def _actor(ev: EvtxEvent, result: AnalysisResult) -> str:
    """Cuenta que ejecutó la acción registrada en el evento.

    En Sysmon y Defender, ``System/Security/@UserID`` es la cuenta del servicio que
    escribe el evento (casi siempre SYSTEM), no quien lanzó la herramienta: el actor sale
    de ``SourceUser`` (Sysmon 10), ``User`` (resto de Sysmon) o ``Detection User``
    (Defender) y, si no consta, se declara «No registrado en el evento» (R5-A‴).
    """
    if _external_source(ev):
        for name in _EXTERNAL_ACTOR_FIELDS.get(ev.event_id, ("User",)):
            value = ev.get_field(name).strip()
            if value and value != "-":
                return value
        return ACTOR_NOT_RECORDED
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


@dataclass(frozen=True, slots=True)
class FindingActors:
    """Quién actuó en los eventos de un hallazgo (P0.3). Sin índice ni iteración: un
    ``actors[:3]`` olvidado falla en lugar de equivocarse en silencio.

    ``names``: cuentas registradas, sin repetir. ``unrecorded``: eventos de fuente externa
    que no registran actor; no se descartan cuando hay otros, se declaran al lado.
    """
    names: tuple[str, ...]
    unrecorded: int


def _finding_actors(f: Finding, evs: Iterable[EvtxEvent],
                    result: AnalysisResult) -> FindingActors:
    if f.rule_id in NON_ATTRIBUTABLE_RULES:
        return FindingActors((), 0)
    values = [_actor(e, result) for e in evs]
    names = sorted({v for v in values if v and v != ACTOR_NOT_RECORDED})
    return FindingActors(tuple(names), sum(v == ACTOR_NOT_RECORDED for v in values))


def _actor_text(f: Finding, actors: FindingActors,
                default: str = "No determinable con los registros aportados",
                maximo: Optional[int] = None) -> str:
    """«PC04\\IEUser (y 1 evento sin actor registrado)»; «No registrado en el evento» solo
    si ningún evento registra actor (P0.3). Mismo texto en ficha, cronología y cuentas."""
    if f.rule_id in NON_ATTRIBUTABLE_RULES:
        return NOT_APPLICABLE
    if not actors.names:
        return ACTOR_NOT_RECORDED if actors.unrecorded else default
    text = lista_legible(actors.names, maximo, cosa="cuenta")
    if actors.unrecorded:
        text += (f" (y {actors.unrecorded} "
                 f"{plural_word(actors.unrecorded, 'evento')} sin actor registrado)")
    return text


def _active_users(result: AnalysisResult, offset: int = 0) -> list[dict]:
    """Cuenta que ejecutó la acción y sesiones activas en el equipo en ese momento."""
    rows = []
    for ref, f in numbered_findings(result):
        if f.severity < Severity.HIGH:
            continue
        evs = result.events_for(f)
        actors = _finding_actors(f, evs, result)
        computers = {e.computer for e in evs}
        active = sorted({s.user for s in result.sessions
                         if s.computer in computers and s.start <= f.last_seen
                         and (s.end is None or s.end >= f.first_seen)})
        rows.append({
            "ref": ref, "rule_id": f.rule_id, "title": f.title,
            "severity": f.severity.name, "severity_label": f.severity.label,
            "when": fmt_dt(f.first_seen), "when_local": fmt_local(f.first_seen, offset),
            "computer": lista_legible(sorted(computers), CHRONOLOGY_COMPUTERS_MAX, cosa="equipo",
                                      vacio="—"),
            "actor": _actor_text(f, actors),
            "active_sessions": lista_legible(active, 6, cosa="sesión", plural_cosa="sesiones",
                                             vacio="Sin sesión interactiva reconstruida"),
            "accounts": _involved_accounts(f, evs, active, result),
        })
    return rows


def _account_name(ev: EvtxEvent, result: AnalysisResult) -> str:
    """Nombre corto de la cuenta que ejecutó el evento (para la Proposición 6)."""
    if _external_source(ev):     # R5-A‴: nunca el UserID del proveedor
        actor = _actor(ev, result)
        return "" if actor == ACTOR_NOT_RECORDED else actor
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
    findings = [_finding_row(result, f, offset, ref) for ref, f in numbered_findings(result)]
    return {
        "artifacts": _artifact_cards(case, result, integrity),
        "authentication": _s6_authentication(result),
        "active_users": _active_users(result, offset),
        "findings": findings,
        "techniques": sorted({t["id"] for f in findings for t in f["mitre"]}),
        "techniques_text": lista_legible(sorted({t["id"] for f in findings for t in f["mitre"]}),
                                         vacio="—"),
        "findings_count_text": plural(len(findings), "hallazgo"),
        "antiforensics": anti,
    }


def _finding_refs(result: AnalysisResult) -> dict[tuple, list[str]]:
    """(archivo, EventRecordID) -> referencias H-NN de los hallazgos que lo citan."""
    refs: dict[tuple, list[str]] = defaultdict(list)
    for ref, f in numbered_findings(result):
        for e in result.events_for(f):
            key = (e.source_file, e.record_id)
            if ref not in refs[key]:
                refs[key].append(ref)
    return refs


def _s8_timeline(result: AnalysisResult, min_severity: Severity, limit: int,
                 offset: int) -> dict:
    """Cronología estricta: cada registro con UTC, hora local, interpretación y respaldo."""
    refs = _finding_refs(result)
    # A″3: el soporte de AF-002 (límites de tramos, casi siempre Informativo) no entra en
    # la selección por severidad; esos registros conservan su referencia si se muestran.
    other = {(e.source_file, e.record_id) for f in result.findings if f.rule_id != "AF-002"
             for e in result.events_for(f)}
    selected = [e for e in result.timeline
                if (e.is_relevant and e.severity >= min_severity)
                or (e.source_file, e.record_id) in other]
    events = []
    for e in selected[:limit]:
        row = event_row(e, result.resolver)
        row["local"] = fmt_local(e.timestamp, offset)
        row["findings"] = lista_legible(refs.get((e.source_file, e.record_id), []), vacio="")
        events.append(row)
    return {
        "min_severity": min_severity.label,
        "severity_note": TIMELINE_SEVERITY_NOTE,
        "utc_offset": offset,
        "utc_label": utc_label(offset),
        "total": len(selected),
        "shown": min(len(selected), limit),
        "truncated": len(selected) > limit,
        "events": events,
    }


def _answer(key: str, case: Case, result: AnalysisResult, integrity: dict, anti: dict,
            active: list[dict]) -> tuple[str, str, list[str]]:
    """(veredicto, fundamento, reglas) para cada proposición.

    3.1: los hallazgos de cada proposición salen de ``PROPOSITION_RULES``; aquí no se
    buscan reglas. 3.5: el veredicto pertenece a ``VERDICTS`` y el fundamento es una frase
    propia. Las reglas exentas (AD-002b, PE-002) solo se citan como contexto.
    """
    by_rule: dict[str, list[Finding]] = defaultdict(list)
    for f in findings_for(key, result.findings):
        by_rule[f.rule_id].append(f)
    context: dict[str, list[Finding]] = defaultdict(list)
    for f in result.findings:
        context[f.rule_id].append(f)

    def cite(rules=None):
        return sorted(r for r in (rules or by_rule) if by_rule.get(r))

    security = _has_channel(case, result, "security")
    no_security = ("La evidencia no incluye el canal Security, que es el que registra estos "
                   "hechos, por lo que no pueden afirmarse ni descartarse.")

    if key == "integrity":
        if integrity["all_intact"]:
            names = lista_legible(i["file_name"] for i in integrity["items"])
            return ("SÍ", f"Desde el momento de su ingesta en la herramienta (verificación "
                          f"PRE/POST), los valores MD5, SHA-1 y SHA-256 calculados antes y "
                          f"después del análisis son idénticos para {names} (Sección 5), y la "
                          "cadena de custodia no presenta alteraciones. No se garantiza la "
                          "integridad previa a la adquisición si no existen hashes de origen.",
                    [])
        return ("NO CONSTA", "Al menos una evidencia carece de verificación POST o presenta "
                             "diferencias de hash (Sección 5).", [])
    if key == "accounts":
        fs = [f for r in rules_for("accounts") for f in by_rule[r]]
        if not fs:
            if not security:
                return ("NO CONSTA", no_security, [])
            return ("NO", "No se encontraron eventos de creación, eliminación o modificación de "
                          "cuentas ni altas en grupos privilegiados.", [])
        parts = [f"{f.title} ({fmt_dt(f.first_seen, False)})" for f in
                 sorted(fs, key=lambda f: f.first_seen)[:6]]
        return ("SÍ", "Constan los siguientes hechos: " + "; ".join(parts) + ".", cite())
    if key == "tools":
        seen = by_rule["TL-001"] + by_rule["MW-001"]
        tasks = by_rule["PE-004"]
        task_txt = (" Se crearon tareas programadas con acción sospechosa: "
                    + lista_legible(f.title.split(": ", 1)[-1] for f in tasks) + "."
                    if tasks else "")
        if seen:
            parts = [f"{f.title} ({fmt_dt(f.first_seen, False)})"
                     for f in sorted(seen, key=lambda f: f.first_seen)[:6]]
            extra_sus = ("; además se instalaron servicios sospechosos: "
                         + lista_legible(f.title.split(': ', 1)[-1] for f in by_rule["PE-001"])
                         if by_rule["PE-001"] else "")
            return ("SÍ", "Constan: " + "; ".join(parts) + extra_sus + "." + task_txt, cite())
        sus = by_rule["PE-001"]
        if sus:
            parts = [f"{f.title.split(': ', 1)[-1]} ({plural(f.event_count, 'evento')}, "
                     f"{fmt_dt(f.first_seen, False)})" for f in sus]
            return ("SÍ", "Se instalaron como servicio: " + "; ".join(parts) + "." + task_txt,
                    cite())
        if tasks:
            return ("SÍ", task_txt.strip(), cite())
        n = sum(f.event_count for f in context["PE-002"])
        # Mismo criterio que en cuentas y accesos: un «NO» afirma una ausencia, y solo se
        # puede afirmar si está el canal que registraría el hecho. Esta proposición la
        # sostienen Security (4697/4698), System (7045), Sysmon y Defender.
        if not n and not any(_has_channel(case, result, c)
                             for c in ("security", "system", "sysmon", "defender")):
            return ("NO CONSTA", "La evidencia no incluye ninguno de los canales que "
                    "registran la instalación de servicios y la ejecución de herramientas "
                    "(Security, System, Sysmon o Microsoft Defender), por lo que no pueden "
                    "afirmarse ni descartarse.", [])
        return ("NO", f"No se identificaron servicios con binarios de ejecución remota o "
                      f"borrado seguro{f'; se registraron {n} instalaciones de servicios sin patrón sospechoso' if n else ''}.",
                sorted({"PE-002"} if n else set()))
    if key == "access":
        fs = [f for r in rules_for("access") for f in by_rule[r]]
        if not fs:
            if not security:
                return ("NO CONSTA", no_security, [])
            s = result.summary
            return ("NO", f"No se detectaron patrones de fuerza bruta, password spraying, "
                          f"accesos remotos ni uso anómalo de credenciales explícitas "
                          f"({fmt_int(s.logons_failed)} inicios de sesión fallidos en total).", [])
        parts = [f"{f.title} ({f.severity.label})" for f in fs[:6]]
        return ("SÍ", "Se identificaron: " + "; ".join(parts) + ".", cite())
    if key == "tampering":
        # Conteo real de eventos 4719 (no de hallazgos, que los agrupan). Solo las retiradas
        # (%%8448/%%8450, AD-002) reducen la auditoría; las adiciones (AD-002b, exenta) se
        # citan como contexto. 2.3: cifras de los hallazgos que ya las calcularon.
        n4719 = sum(f.event_count for f in by_rule["AD-002"] + context["AD-002b"])
        n_removed = sum(int(f.extra.get("removed", 0)) for f in by_rule["AD-002"])
        groups = len(by_rule["AD-002"])
        grouped = (f", agrupados en {plural(groups, 'hallazgo')} AD-002"
                   if groups > 1 else "")
        additions = n4719 - n_removed
        # El ancla evita que la frase arranque por una cifra, pero NO puede ser «De ellos»:
        # los 4719 no son un subconjunto de los borrados (1102/104) que menciona la frase
        # anterior, sino un conjunto distinto. «Por separado» lo dice sin insinuar inclusión.
        added_txt = (f" Por separado, {plural(additions, 'evento')} 4719 solo "
                     f"{plural_word(additions, 'añade', 'añaden')} auditoría (AD-002b) y no "
                     f"{plural_word(additions, 'reduce', 'reducen')} la visibilidad." if additions > 0 else "")
        audit = (f" Además {plural_word(n_removed, 'consta', 'constan')} "
                 f"{plural(n_removed, 'evento')} 4719 que "
                 f"{plural_word(n_removed, 'retira', 'retiran')} auditoría{grouped}."
                 if n_removed else "")
        # AF-004: mover el reloj no borra registros, pero altera la hora con la que quedan
        # escritos los posteriores, así que responde a «manipularon». Solo entran los de
        # severidad Alta (los hizo una cuenta de usuario); el ajuste del propio sistema es
        # rutina y no sostiene ninguna afirmación. Sin esta frase el informe podía responder
        # «NO» a la vez que describía un cambio de hora deliberado: una contradicción.
        relojes = by_rule["AF-004"]
        reloj_txt = (f" Consta además {plural(len(relojes), 'cambio')} de la hora del sistema "
                     f"{plural_word(len(relojes), 'atribuido', 'atribuidos')} a una cuenta de "
                     "usuario, que desplaza la hora de los registros escritos después."
                     if relojes else "")
        if anti["log_clears"]:
            return ("SÍ", f"Se {plural_word(anti['log_clears'], 'registró', 'registraron')} "
                          f"{plural(anti['log_clears'], 'evento')} de borrado del registro "
                          f"(1102/104).{audit}{reloj_txt}{added_txt}",
                    cite(("AF-001", "AD-002", "AF-004")))
        if relojes:
            return ("SÍ", f"No constan eventos de borrado, pero se "
                          f"{plural_word(len(relojes), 'registró', 'registraron')} "
                          f"{plural(len(relojes), 'cambio')} de la hora del sistema "
                          f"{plural_word(len(relojes), 'atribuido', 'atribuidos')} a una cuenta "
                          "de usuario: la hora con la que quedaron escritos los registros "
                          f"posteriores no es la real.{audit}{added_txt}",
                    cite(("AF-004", "AD-002")))
        if n_removed:
            return ("INDICIOS", f"No hay eventos de borrado, pero se registraron "
                                f"{plural(n_removed, 'evento')} 4719 que "
                                f"{plural_word(n_removed, 'retira', 'retiran')} "
                                f"auditoría{grouped}, lo que impide el registro de la "
                                f"actividad posterior en esas subcategorías.{added_txt}",
                    cite(("AD-002",)))
        # A″3: solo los huecos que ni la cabecera ni la exportación filtrada explican.
        gap_findings = [sq for f in by_rule["AF-002"] for sq in _gap_sequences(f)
                        if sq.get("state", "no_verificable") in ("completo", "no_verificable")
                        and not sq.get("looks_filtered") and not sq.get("incomplete_copy")]
        if gap_findings:
            return ("INDICIOS", "No hay eventos de borrado, pero existen saltos en la numeración "
                                "de EventRecordID no explicables por una exportación filtrada."
                                + added_txt, cite(("AF-002",)))
        if by_rule["AF-002"]:
            return ("NO", "No constan eventos 1102/104. Los saltos de EventRecordID detectados "
                          "corresponden a copias incompletas (según su cabecera) o con indicio "
                          "de exportación filtrada y describen la copia aportada, no una "
                          "eliminación." + added_txt,
                    cite(("AF-002",)))
        return ("NO", "No constan eventos 1102/104 ni saltos en la numeración de EventRecordID; "
                      "los registros son secuencialmente consistentes.", [])
    if key == "active_user":
        if not active:
            return ("NO APLICA", "No se identificaron hechos de severidad alta o crítica que "
                                 "requieran atribución.", [])
        # 2.1: la cifra de usuarios es la del panel (mismo conjunto, misma definición).
        users = result.summary.users
        # Bloque 3a: «ana» y «CORP\ana» del mismo usuario único se listan una vez, con la
        # forma con dominio (defecto observado al revisar el veredicto de esta proposición).
        accounts: dict[str, str] = {}
        for a in active:
            for name in a.get("accounts", []):
                key = users.key_of(name) or name.lower()
                if key not in accounts or ("\\" in name and "\\" not in accounts[key]):
                    accounts[key] = name
        names = sorted(accounts.values(), key=str.lower)
        parts = [f"{a['title']}: ejecutado por {a['actor']}" for a in active[:6]]
        rules = sorted({a["rule_id"] for a in active})
        involved = len({k for k in map(users.key_of, names) if k})
        pool = ("el único usuario identificado" if len(users) == 1 else
                f"los {len(users)} usuarios únicos identificados")
        share = (f" De {pool} en la evidencia (definición bajo el panel), {involved} "
                 f"{plural_word(involved, 'interviene', 'intervienen')} en estos hechos."
                 if len(users) else "")
        basis = ("Hechos de severidad alta o crítica y cuenta que los ejecutó: " + "; ".join(parts)
                 + f".{share} El detalle de sesiones activas figura en la Sección 7.")
        if not names:
            return ("NO DETERMINABLE", basis, rules)
        # 3.5: el veredicto es del conjunto cerrado; las cuentas van en el fundamento.
        shown = lista_legible(names, 8, cosa="cuenta")
        return ("IDENTIFICADAS", f"{ACTIVE_ACCOUNTS_LEAD} {shown}. {basis}", rules)
    return ("NO DETERMINABLE", "Proposición sin criterio de respuesta definido.", [])


#: Comienzo del fundamento de la proposición sobre cuentas activas (3.5).
ACTIVE_ACCOUNTS_LEAD = "Cuentas identificadas:"


def scope_levels(result: AnalysisResult) -> dict:
    """Nivel por equipo y por dominio, cada uno con el hallazgo que lo fija (3.4)."""
    refs = {id(f): ref for ref, f in numbered_findings(result)}
    raw = compromise_levels(result.findings, result.timeline,
                            (c for c, _ in result.summary.computers.most_common()))

    def row(level) -> dict:
        f = level.finding
        return {"scope": level.scope, "name": level.name,
                "aliases": lista_legible(level.aliases, vacio=""),
                "computers": lista_legible(level.computers, 4, cosa="equipo", vacio=""),
                "severity": level.severity.name if level.severity is not None else "",
                "level": (level.severity.label if level.severity is not None
                          else "Sin hallazgos"),
                "ref": refs.get(id(f), "") if f else "",
                "finding": f.title if f else ""}
    return {"computers": [row(x) for x in raw["computers"]],
            "domains": [row(x) for x in raw["domains"]]}


def _next_sentence(text: str, addition: str) -> str:
    """Encadena dos frases sin duplicar el punto final.

    ``rstrip(".")`` se llevaría *todos* los puntos finales, incluidos unos puntos
    suspensivos; aquí se quita como mucho uno.
    """
    base = text[:-1] if text.endswith(".") and not text.endswith("...") else text
    return f"{base}. {addition}"


def _levels_scope(levels: dict) -> str:
    """Ámbito del nivel global para la conclusión general (3.4)."""
    rows = levels["computers"]
    # La fila de los hallazgos sin equipo registrado no es un equipo analizado: no se cuenta
    # aquí, pero sí se menciona, porque el lector que sume las filas la va a ver.
    unrecorded = any(r["name"] == UNRECORDED_COMPUTER for r in rows)
    n_c = sum(1 for r in rows if r["name"] != UNRECORDED_COMPUTER)
    n_d = len(levels["domains"])
    if not n_c:
        return "Los registros no identifican el equipo de origen, por lo que no hay desglose."
    where = ("Corresponde al único equipo analizado" if n_c == 1 else
             f"Es el máximo de los {n_c} equipos analizados")
    if n_d:
        where += f" ({plural(n_d, 'dominio')})"
    where += "; el desglose por equipo y dominio cita el hallazgo que fija cada nivel."
    if unrecorded:
        where += (" Los hallazgos cuyos eventos no registran el equipo figuran en una fila "
                  "aparte del desglose.")
    return where


_ORDINALS = ("PRIMERA", "SEGUNDA", "TERCERA", "CUARTA", "QUINTA", "SEXTA", "SÉPTIMA",
             "OCTAVA", "NOVENA", "DÉCIMA")


def _s9_conclusions(case: Case, result: AnalysisResult, opts: ReportOptions, integrity: dict,
                    anti: dict, active: list[dict], judicial: dict,
                    now: Optional[datetime] = None) -> dict:
    items = []
    for i, key in enumerate(opts.propositions):
        verdict, basis, rules = _answer(key, case, result, integrity, anti, active)
        if verdict not in VERDICTS:                   # 3.5: conjunto cerrado
            raise ValueError(f"Veredicto fuera del conjunto cerrado: {verdict!r}")
        items.append({"ordinal": _ORDINALS[i] if i < len(_ORDINALS) else str(i + 1),
                      "n": i + 1, "key": key, "proposition": PROPOSITIONS[key],
                      "verdict": verdict, "criterion": VERDICTS[verdict],
                      "basis": sentence_case(basis), "rules": lista_legible(rules, vacio="")})
    s = result.summary
    levels = scope_levels(result)
    general = ("Las evidencias fueron suficientes y se adquirieron y preservaron correctamente"
               if integrity["all_intact"] else
               "La integridad de las evidencias no quedó plenamente demostrada")
    # 3.4: el nivel global es el máximo de los ámbitos; la conclusión dice de qué ámbitos.
    # El dictamen es una oración propia (así lo pintan el HTML, el PDF y el panel, tras
    # «Nivel de compromiso técnico: CRÍTICO.»), así que aquí va detrás de un punto y no de
    # dos puntos: en español, tras dos puntos no se escribe mayúscula.
    general += (f". El nivel global de compromiso técnico se califica como "
                f"{s.max_severity.label.upper()}. {risk_text(result, now)}")
    general = _next_sentence(general, _levels_scope(levels))
    # 2.1/2.2: mismas cifras que el panel y el Anexo C (ForensicSummary.users / .ips).
    general = _next_sentence(
        general, f"En la evidencia {plural_word(len(s.users), 'consta', 'constan')} "
                 f"{plural(len(s.users), 'usuario único', 'usuarios únicos')} y "
                 f"{ips_text(s.ips)}, según las definiciones bajo el panel.")
    who = "este perito" if opts.is_expert_report else "el analista"
    return {
        "opening": f"Conforme a los resultados anteriormente expuestos, {who} llega a las "
                   "siguientes conclusiones:",
        "items": items,
        "verdict_criteria": [{"verdict": k, "criterion": v} for k, v in VERDICTS.items()
                             if any(i["verdict"] == k for i in items)],
        "levels": levels,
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


#: Términos del glosario que solo se incluyen si aparecen en los hallazgos o eventos del caso.
CASE_SPECIFIC_TERMS = {"PsExec": ("psexec", "psexesvc"), "BCWipe": ("bcwipe",)}


def _mentions(result: AnalysisResult, needles: Iterable[str]) -> bool:
    texts = [f"{f.title} {f.description} {f.extra}".lower() for f in result.findings]
    if any(n in t for t in texts for n in needles):
        return True
    return any(n in str(v).lower() for e in result.timeline if e.is_relevant
               for v in e.data.values() for n in needles)


def _glossary(result: AnalysisResult) -> list[dict]:
    return [{"term": t, "definition": d} for t, d in GLOSSARY
            if t not in CASE_SPECIFIC_TERMS or _mentions(result, CASE_SPECIFIC_TERMS[t])]


def _sid_account_text(row: dict) -> str:
    text = row["account"]
    if row["kind"] == "cuenta de equipo":
        text += " (cuenta de equipo)"
    if row["aliases"]:
        text += f" (también registrado como {lista_legible(row['aliases'])})"
    return text


def _sid_user_text(row: dict, result: AnalysisResult) -> str:
    """Columna «Usuario único» del Anexo C: por qué el SID cuenta o no (2.1)."""
    if row["sid"] in result.summary.users.users:
        return "Sí"
    if row["kind"] == "cuenta de equipo":
        return "No: cuenta de equipo"
    if row["kind"] == "bien conocido":
        return "No: SID bien conocido o de sistema"
    if row["kind"] == "sin resolver":
        return "No: sin nombre utilizable"
    return "No: no figura como cuenta de usuario en los eventos de interés (p. ej., un grupo)"


def _sid_annex_note(result: AnalysisResult, rows: list[dict]) -> str:
    """Relación entre las filas del Anexo C y el recuento de usuarios únicos del panel."""
    users = result.summary.users
    counted = sum(1 for r in rows if r["sid"] in users.users)
    by_name = sum(1 for k in users.users if not k.startswith("S-1-"))
    text = (f"El anexo lista {plural(len(rows), 'SID', 'SID')}; {counted} "
            f"{plural_word(counted, 'corresponde', 'corresponden')} a usuarios únicos del "
            f"panel ({len(users)} en total). La columna «Usuario único» indica por qué el resto "
            "no cuenta.")
    if by_name:
        # El ancla nombra su referente: estos usuarios NO están entre los SID que lista el
        # anexo —la propia frase lo dice—, así que un «de ese conjunto» la contradiría.
        text += (f" Entre los usuarios del panel, {plural(by_name, 'usuario')} "
                 f"{plural_word(by_name, 'consta', 'constan')} solo por su nombre, sin SID "
                 f"registrado, y no {plural_word(by_name, 'figura', 'figuran')} en esta tabla.")
    return text


def _same_file(ev: EvtxEvent, item) -> bool:
    """El evento procede de la evidencia: por ruta; por nombre solo en casos antiguos."""
    if evidence_key(ev.source_file) == evidence_key(item.source_path):
        return True
    # Casos antiguos: source_file era solo el nombre base (sin directorio).
    return (ev.source_file == ev.source_name
            and ev.source_name.lower() == (item.file_name or "").lower())


def _gap_sequences(f: Finding) -> list[dict]:
    """Secuencias de un AF-002 (una sola si el hallazgo es de un archivo antiguo)."""
    seqs = f.extra.get("sequences")
    if seqs:
        return seqs
    if "gap_ranges" in f.extra:
        return [f.extra]
    return []


def _gap_annex(result: AnalysisResult) -> list[dict]:
    """Anexo E: una fila por secuencia (archivo + canal) con totales (A″3).

    La lista completa de tramos va en la exportación JSON (``extra["sequences"]``) y en
    el CSV de tramos; un anexo de decenas de miles de filas no es legible en un PDF.
    """
    rows = []
    for ref, f in numbered_findings(result):
        if f.rule_id != "AF-002":
            continue
        for sq in _gap_sequences(f):
            rows.append({"ref": ref,
                         "file": sq.get("source_name") or display_name(
                             sq.get("source_file", "")),
                         "channel": sq.get("channel", ""),
                         "computer": sq.get("computer", ""),
                         "range": f"{sq.get('first_record', '')}-{sq.get('last_record', '')}",
                         "present": sq.get("present_records", 0),
                         "missing": sq.get("missing_records", 0),
                         "ranges": sq.get("ranges", len(sq.get("gap_ranges", []))),
                         "state": sq.get("state_label", "")})
    return rows


def gap_ranges_rows(result: AnalysisResult) -> list[dict]:
    """Todos los tramos faltantes, uno por fila (para el CSV; no se renderiza)."""
    rows = []
    for f in result.findings:
        if f.rule_id != "AF-002":
            continue
        for sq in _gap_sequences(f):
            for a, b in sq.get("gap_ranges", []):
                rows.append({"file": sq.get("source_name", ""), "channel": sq.get("channel", ""),
                             "computer": sq.get("computer", ""), "first_missing": a,
                             "last_missing": b, "missing": b - a + 1})
    return rows


def _s11_annexes(result: AnalysisResult) -> dict:
    sid_rows = result.resolver.annex_rows()
    return {
        "gap_annex_heading": f"{GAP_ANNEX_ID}. {GAP_ANNEX_TITLE}",
        "gap_ranges": _gap_annex(result),
        # Todos los tramos (JSON y CSV «tramos»; no se renderizan en HTML ni PDF).
        "gap_ranges_full": gap_ranges_rows(result),
        "glossary": _glossary(result),
        "catalog": _catalog_rows(result),
        # §1.4: una fila por SID (también los bien conocidos observados), con su tipo y
        # los nombres alternativos registrados para el mismo SID.
        # A′10: el anexo lista todos los SID; sin recorte silencioso.
        "sid_map": [{"sid": r["sid"], "account": _sid_account_text(r),
                     "user": _sid_user_text(r, result)} for r in sid_rows],
        "sid_note": _sid_annex_note(result, sid_rows),
        # R5-A‴: el título dice qué es «remota» (tipos 3, 8 y 10), que es lo que se lista.
        "sessions_heading": SESSIONS_ANNEX_HEADING,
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
    executive = _s5_executive(case, result, generated_at)
    executive["chronology"] = _chronology(result, offset)
    informe = {
        "meta": {
            "title": opts.title,
            "report_mode": opts.report_mode,
            "running_head": ("Informe pericial · Confidencial" if opts.is_expert_report
                             else "Informe técnico · Confidencial"),
            "norms": list(STANDARDS) + (["UNE 197010"] if opts.is_expert_report else []),
            "norms_text": lista_legible(list(STANDARDS)
                                        + (["UNE 197010"] if opts.is_expert_report else [])),
            # 4.1: el código identifica la EMISIÓN, no el caso. Dos informes del mismo caso
            # —p. ej. la variante pericial y la académica, o una reemisión tras corregir un
            # dato— tenían el mismo código y no había forma de citar uno sin ambigüedad. El
            # sufijo es el instante de emisión, el mismo que lleva el nombre del archivo y la
            # entrada INFORME_GENERADO de la cadena de custodia.
            "report_code": (f"{'ITP' if opts.is_expert_report else 'ITF'}-{case.case_number}"
                            f"-{generated_at:%Y%m%d-%H%M}"),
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
            "sections": [{"key": k, "number": n,
                          "title": t if opts.is_expert_report
                          else ACADEMIC_SECTION_TITLES.get(k, t)} for k, n, t in SECTIONS],
        },
        "judicial": judicial,
        "executive": executive,
        "object": _s2_object(case, opts),
        "scope": _s3_scope(case, result, offset),
        "background": _s4_background(case, result, opts),
        "sources": sources,
        "methodology": _s6_methodology(result, opts),
        "analysis": analysis,
        "timeline": _s8_timeline(result, timeline_min_severity, timeline_limit, offset),
        "conclusions": _s9_conclusions(case, result, opts, integrity, anti,
                                       analysis["active_users"], judicial, generated_at),
        "recommendations": _s10_recommendations(result, generated_at, case),
        "annexes": _s11_annexes(result),
    }
    # Punto único: lo que la evidencia aporta puede traer caracteres que no se ven pero
    # cambian lo que se lee. Se neutralizan aquí, sobre el informe ya construido, para que
    # las cuatro salidas —HTML, PDF, JSON y CSV— digan exactamente lo mismo.
    return _visible(informe)


def _visible(valor):
    """Aplica :func:`visible_controls` a todas las cadenas del informe, en profundidad."""
    if isinstance(valor, str):
        return visible_controls(valor)
    if isinstance(valor, dict):
        return {k: _visible(v) for k, v in valor.items()}
    if isinstance(valor, list):
        return [_visible(v) for v in valor]
    if isinstance(valor, tuple):
        return tuple(_visible(v) for v in valor)
    return valor
