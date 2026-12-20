"""Revisión del código sobre el árbol real: ruta real en los diagnósticos, cobertura
temporal calculada una sola vez, etiqueta fuera del campo de datos, cuentas virtuales con
seudodominio traducido, proposición de herramientas sin canal que la sostenga, hallazgos
sin equipo registrado y justificaciones que empiezan por cifra. Sin dependencia del corpus.
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

from evtx_analyzer.analysis import contamination as contamination_mod
from evtx_analyzer.analysis import stats as stats_mod
from evtx_analyzer.analysis.contamination import (COVERAGE_GAP_THRESHOLD, RECORD_COUNT_MISMATCH,
                                                  SID_DOMAIN_CONFLICT, TIME_GAP,
                                                  coverage_text, temporal_coverage)
from evtx_analyzer.analysis.detectors import DetectionConfig
from evtx_analyzer.analysis.detectors import _fmt as _fmt_timedelta
from evtx_analyzer.analysis.engine import ForensicAnalyzer
from evtx_analyzer.analysis.stats import RISK_VERDICTS, verdict_text
from evtx_analyzer.analysis.identities import unique_users
from evtx_analyzer.analysis.levels import UNRECORDED_COMPUTER, compromise_levels
from evtx_analyzer.analysis.sid_resolver import SidResolver
from evtx_analyzer.core.case_manager import Case
from evtx_analyzer.core.case_manager import CustodyEntry, display_action
from evtx_analyzer.core.event_catalog import CH_SYSMON
from evtx_analyzer.core.interpretation import interpret
from evtx_analyzer.core.evidence import EvidenceItem
from evtx_analyzer.core.models import EventCategory, Finding, Severity, evidence_key
from evtx_analyzer.parser.evtx_reader import ParseStats
from evtx_analyzer.core.text import capitalize_first, fmt_dec
from evtx_analyzer.reporting import build_report, render_html
from evtx_analyzer.reporting import model as report_model
from evtx_analyzer.reporting.model import fmt_size, fmt_span
from evtx_analyzer.reporting.propositions import justification_ok
from factories import iter_ids, make_event, make_sequence

WHEN = datetime(2026, 12, 19, 12, 0, tzinfo=timezone.utc)
DOM = "S-1-5-21-1111111111-2222222222-3333333333"


def case(context=""):
    return Case(case_number="C-REV", case_name="Revisión", investigator="Ana",
                evidence_type="EVTX", context=context)


def _report(evs, stats=None, when=WHEN):
    result = ForensicAnalyzer().analyze_events(evs, parse_stats=stats)
    return result, build_report(case(), result, generated_at=when)


def _item(report, key):
    return next(i for i in report["conclusions"]["items"] if i["key"] == key)


# --- El diagnóstico cita la ruta real, no la clave de comparación -------------------------

def test_mismatch_diagnostic_never_shows_the_comparison_key():
    """La clave de evidence_key() va en minúsculas en las rutas de Windows: un diagnóstico
    que se lee en el informe tiene que traer la ruta tal como se abrió el archivo."""
    path = "C:/Evid/Security.evtx"
    evs = make_sequence(ids=iter_ids("1-5,50-55"), source_file=path)
    result = ForensicAnalyzer().analyze_events(
        evs, parse_stats=[ParseStats(file_path=path, records_seen=40)])
    [w] = [w for w in result.warnings if w.code == RECORD_COUNT_MISMATCH]
    assert w.details["path"] == path
    assert w.details["path"] != evidence_key(path)      # la clave sí va en minúsculas
    assert w.details["file"] == "Security.evtx"


# --- La cobertura temporal se calcula una sola vez ----------------------------------------

def _with_gap():
    days = COVERAGE_GAP_THRESHOLD.days + 20
    return [make_event(4720, 0, record_id=1, TargetUserName="eve", TargetDomainName="CORP",
                       TargetSid=f"{DOM}-1500", subject_name="CORP\\admin"),
            make_event(4624, days * 86400, record_id=2, source_file="/c/later.evtx",
                       TargetUserName="kim", LogonType="5", subject_sid="S-1-5-18")]


def test_report_does_not_recompute_the_coverage(monkeypatch):
    """El informe lee el resultado guardado: si vuelve a calcularlo, esta prueba falla.

    Se sustituye la función por una que revienta DESPUÉS del análisis, así que solo salta
    si alguna sección del informe la invoca por su cuenta.
    """
    result = ForensicAnalyzer().analyze_events(_with_gap())

    def boom(*a, **kw):
        raise AssertionError("la cobertura temporal se recalculó al construir el informe")

    monkeypatch.setattr(contamination_mod, "temporal_coverage", boom)
    monkeypatch.setattr(stats_mod, "temporal_coverage", boom)
    monkeypatch.setattr(report_model, "temporal_coverage", boom, raising=False)
    report = build_report(case(), result, generated_at=WHEN)
    # Y las cuatro frases salen de ese único resultado.
    cov = result.summary.coverage
    [warning] = [w for w in result.warnings if w.code == TIME_GAP]
    assert warning.details["max_gap_days"] == cov.threshold_days
    assert len(warning.details["gaps"]) == len(cov.gaps) == 1
    texto = report["analysis"]["antiforensics"]["coverage"]
    assert texto in " ".join(report["executive"]["narrative"])
    assert texto in report["scope"]["limitations"]
    assert texto in warning.message


def test_coverage_uses_the_whole_timeline_not_only_relevant_events():
    """Un periodo sin registros lo es aunque los eventos de los extremos no estén en el
    catálogo forense: el resumen y detect_time_gaps tienen que ver lo mismo."""
    days = COVERAGE_GAP_THRESHOLD.days + 5
    evs = [make_event(7036, 0, record_id=1, channel="System"),
           make_event(7036, days * 86400, record_id=2, channel="System")]
    result = ForensicAnalyzer().analyze_events(evs)
    assert not any(e.is_relevant for e in result.timeline)
    assert len(result.summary.coverage.gaps) == 1
    assert result.summary.coverage.gaps == temporal_coverage(result.timeline).gaps


# --- Cuentas virtuales con el seudodominio traducido --------------------------------------

def test_virtual_accounts_excluded_whatever_the_language_of_the_pseudo_domain():
    evs = [make_event(1, i, record_id=i + 1, channel=CH_SYSMON,
                      provider="Microsoft-Windows-Sysmon", Image="C:\\W\\x.exe",
                      CommandLine="x", User=name)
           for i, name in enumerate(["Administrador de ventanas\\DWM-1",
                                     "Gestionnaire de fenêtres\\DWM-2",
                                     "Font Driver Host\\UMFD-0",
                                     "Schriftarttreiberhost\\UMFD-1",
                                     "CORP\\ana"])]
    users = unique_users(evs, SidResolver())
    assert users.names == ["CORP\\ana"]
    # Una cuenta real cuyo nombre empieza igual no se descarta.
    real = [make_event(1, 0, record_id=9, channel=CH_SYSMON,
                       provider="Microsoft-Windows-Sysmon", Image="C:\\W\\x.exe",
                       CommandLine="x", User="CORP\\dwmadmin")]
    assert unique_users(real, SidResolver()).names == ["CORP\\dwmadmin"]


# --- La proposición de herramientas necesita un canal que la sostenga ---------------------

def test_tools_without_any_supporting_channel_is_not_a_no():
    evs = [make_event(4104, i, record_id=i + 1,
                      channel="Microsoft-Windows-PowerShell/Operational",
                      provider="Microsoft-Windows-PowerShell") for i in range(3)]
    _, report = _report(evs)
    item = _item(report, "tools")
    assert item["verdict"] == "NO CONSTA"
    assert "Security, System, Sysmon o Microsoft Defender" in item["basis"]


def test_tools_with_the_security_channel_still_answers_no():
    _, report = _report([make_event(4624, 0, record_id=1, TargetUserName="kim",
                                    LogonType="5", subject_sid="S-1-5-18")])
    assert _item(report, "tools")["verdict"] == "NO"


# --- Hallazgos cuyos eventos no registran el equipo ---------------------------------------

def _finding(severity: Severity, computers: list[str]) -> Finding:
    ts = datetime(2026, 12, 1, tzinfo=timezone.utc)
    return Finding(rule_id="AC-001", title=f"Hallazgo {severity.name}", description="d",
                   severity=severity, category=EventCategory.ACCOUNT_MANAGEMENT,
                   first_seen=ts, last_seen=ts, record_ids=[1],
                   extra={"computers": computers})


def test_findings_without_computer_get_their_own_row():
    findings = [_finding(Severity.CRITICAL, []), _finding(Severity.LOW, ["WS1"])]
    rows = compromise_levels(findings, [], ["WS1"])["computers"]
    assert [r.name for r in rows] == [UNRECORDED_COMPUTER, "WS1"]
    assert rows[0].severity is Severity.CRITICAL and rows[1].severity is Severity.LOW
    # Toda fila del desglose cita un hallazgo y todo hallazgo está en alguna fila.
    assert {id(r.finding) for r in rows} == {id(f) for f in findings}


def test_unrecorded_row_is_not_counted_as_an_analysed_computer():
    findings = [_finding(Severity.CRITICAL, []), _finding(Severity.LOW, ["WS1"])]
    rows = compromise_levels(findings, [], ["WS1"])["computers"]
    assert all(r.scope == "equipo" for r in rows)        # el HTML elige el título con esto
    evs = [make_event(1102, 0, record_id=1, provider="Microsoft-Windows-Eventlog",
                      computer="WS1.corp.local", SubjectUserName="m",
                      SubjectDomainName="CORP")]
    _, report = _report(evs)
    general = report["conclusions"]["general"]
    assert "único equipo analizado" in general
    assert UNRECORDED_COMPUTER not in general


# --- La fusión no revienta con un EventID que no es un número -----------------------------

def test_merged_event_id_survives_a_non_numeric_value():
    """Un valor recortado o una regla que escriba otra cosa en EventID no pueden tumbar la
    generación del informe; los números siguen ordenados y lo demás se conserva."""
    from evtx_analyzer.analysis import detectors as det
    from evtx_analyzer.analysis.detectors import DetectionContext, make_finding
    from evtx_analyzer.analysis.timeline import Timeline

    def finding(rid: int, event_ids: str) -> Finding:
        ev = make_event(4720, rid, record_id=rid, source_file=f"/c/{rid}.evtx",
                        TargetUserName="eve", TargetSid=f"{DOM}-1500")
        f = make_finding("AC-001", "Cuenta creada", "Alta de eve.", Severity.HIGH,
                         EventCategory.ACCOUNT_MANAGEMENT, [ev],
                         evidence=("TargetUserName",))
        f.evidence_fields["EventID"] = event_ids
        return f

    ctx = DetectionContext(timeline=Timeline([]), resolver=SidResolver())
    merged = det._merge_findings([finding(1, "4722, 4720"), finding(2, "4720, n/d")], ctx)
    assert merged.evidence_fields["EventID"] == "4720, 4722, n/d"


# --- Justificación que empieza por cifra ---------------------------------------------------

def test_justification_accepts_a_leading_figure_but_not_a_lowercase_sentence():
    assert justification_ok("8 eventos 4719 constan en la evidencia.")
    assert justification_ok("«Security.evtx» no presenta saltos.")
    assert not justification_ok("constan hechos.")
    assert not justification_ok("Constan hechos. además, otros.")


# =========================================================================================
# Segundo lote: código de informe, formato de cifras, SID con dominios distintos,
# referencia cruzada de cobertura y reclasificación de Zerologon.
# =========================================================================================

def test_report_code_identifies_the_emission_not_only_the_case():
    """Dos emisiones del mismo caso tenían el mismo código y no había forma de citar una."""
    from evtx_analyzer.reporting.model import ReportOptions
    res = ForensicAnalyzer().analyze_events(
        [make_event(4624, 0, record_id=1, TargetUserName="kim", LogonType="5",
                    subject_sid="S-1-5-18")])
    c = case()
    uno = build_report(c, res, generated_at=datetime(2026, 12, 17, 22, 58, tzinfo=timezone.utc))
    dos = build_report(c, res, generated_at=datetime(2026, 12, 17, 22, 59, tzinfo=timezone.utc))
    assert uno["meta"]["report_code"] == "ITP-C-REV-20261217-2258"
    assert dos["meta"]["report_code"] == "ITP-C-REV-20261217-2259"
    assert uno["meta"]["report_code"] != dos["meta"]["report_code"]
    # La variante académica cambia el prefijo pero conserva el instante.
    aca = build_report(c, res, ReportOptions(report_mode="academico"),
                       generated_at=datetime(2026, 12, 17, 22, 58, tzinfo=timezone.utc))
    assert aca["meta"]["report_code"] == "ITF-C-REV-20261217-2258"


def test_quantities_carry_thousands_separator_and_identifiers_do_not():
    """Las cantidades se escriben 200.009; un tramo de EventRecordID, 1-200009."""
    ids = list(iter_ids("1-5")) + list(range(200000, 200010))
    evs = make_sequence(ids=ids, source_file="C:/E/Security.evtx")
    result = ForensicAnalyzer().analyze_events(
        evs, parse_stats=[ParseStats(file_path="C:/E/Security.evtx", records_seen=15,
                                     records_expected=15)])
    [f] = [x for x in result.findings if x.rule_id == "AF-002"]
    assert "1-200009" in f.description                      # identificadores, sin separador
    assert "de 200.009" in f.description                    # cantidad, con separador
    assert "faltan 199.994 en" in f.description             # cantidad
    # Los tramos siguen siendo identificadores aunque sean largos.
    assert re.search(r"\b6-199999\b", f.description), f.description


def test_one_implementation_of_the_thousands_separator():
    from evtx_analyzer.analysis import detectors as det
    from evtx_analyzer.core.text import fmt_int
    from evtx_analyzer.gui import controller
    from evtx_analyzer.reporting import model as rm
    assert fmt_int(200009) == "200.009" and fmt_int(999) == "999"
    assert rm.fmt_int is fmt_int and controller.fmt_int is fmt_int
    assert det.fmt_thousands is fmt_int


def test_same_sid_under_two_domains_is_a_warning_and_not_a_rename():
    sid = f"{DOM}-1001"
    evs = [make_event(4624, 0, record_id=1, TargetUserSid=sid, TargetUserName="ana",
                      TargetDomainName="ALPHA", LogonType="2", subject_sid="S-1-5-18"),
           make_event(4624, 60, record_id=2, TargetUserSid=sid, TargetUserName="ana",
                      TargetDomainName="BETA", LogonType="2", subject_sid="S-1-5-18")]
    result = ForensicAnalyzer().analyze_events(evs)
    [w] = [w for w in result.warnings if w.code == SID_DOMAIN_CONFLICT]
    assert w.details["sids"] == {sid: ["ALPHA\\ana", "BETA\\ana"]}
    assert "no es un renombrado" in w.message.lower()
    assert not [f for f in result.findings if f.rule_id == "AN-002"]


def test_bare_and_domain_form_of_the_same_name_is_not_a_warning():
    sid = f"{DOM}-1002"
    evs = [make_event(4738, 0, record_id=1, TargetSid=sid, TargetUserName="ana",
                      TargetDomainName="ALPHA", subject_sid="S-1-5-18"),
           make_event(4738, 60, record_id=2, TargetSid=sid, TargetUserName="ana",
                      TargetDomainName="-", subject_sid="S-1-5-18")]
    assert not [w for w in ForensicAnalyzer().analyze_events(evs).warnings
                if w.code == SID_DOMAIN_CONFLICT]


def test_coverage_gap_inside_one_file_points_to_af003():
    dias = COVERAGE_GAP_THRESHOLD.days + 20
    mismo = temporal_coverage([make_event(4624, 0, record_id=1, source_file="A.evtx"),
                               make_event(4624, dias * 86400, record_id=2,
                                          source_file="A.evtx")])
    assert [g["same_file"] for g in mismo.gaps] == [True]
    assert "AF-003" in coverage_text(mismo)
    distintos = temporal_coverage([make_event(4624, 0, record_id=1, source_file="A.evtx"),
                                   make_event(4624, dias * 86400, record_id=2,
                                              source_file="B.evtx")])
    assert [g["same_file"] for g in distintos.gaps] == [False]
    assert "AF-003" not in coverage_text(distintos)


def test_zerologon_answers_access_not_accounts():
    """Mismo criterio que DCSync: es una toma de control del dominio, no administración
    de cuentas. Para revertirlo basta mover una línea de PROPOSITION_RULES."""
    from evtx_analyzer.reporting.propositions import PROPOSITION_RULES
    por_regla = {e.rule_id: e.proposition for e in PROPOSITION_RULES}
    assert por_regla["AD-004"] == "access"
    assert por_regla["AC-001"] == "accounts"


def test_one_form_of_the_percentage_everywhere():
    """El mismo ratio salía «8,3 %» en la narrativa, «8.33 %» en el HTML y el PDF y
    «8.3%» en el panel. Una sola forma, y el número crudo para el JSON."""
    from evtx_analyzer.core.text import fmt_pct
    assert fmt_pct(100 / 12) == "8,3 %" and fmt_pct(0.0) == "0,0 %"
    evs = [make_event(4624, i, record_id=i + 1, TargetUserName="ana", TargetDomainName="CORP",
                      TargetUserSid=f"{DOM}-1001", LogonType="2", subject_sid="S-1-5-18")
           for i in range(11)]
    evs.append(make_event(4625, 99, record_id=99, TargetUserName="ana",
                          TargetDomainName="CORP", IpAddress="10.0.0.5",
                          SubStatus="0xc000006a", subject_sid="S-1-5-18"))
    result, report = _report(evs)
    auth = report["analysis"]["authentication"]
    assert auth["failure_ratio_text"] == "8,3 %"
    assert auth["failure_ratio"] == result.summary.failure_ratio     # crudo para el JSON
    html = render_html(report)
    assert "8,3 %" in html
    assert "8.33" not in html and "8.3%" not in html


# =========================================================================================
# Tercer lote: forma de los nombres de cuenta, mayúscula inicial y dictamen global.
# =========================================================================================

def test_accounts_always_carry_their_domain_in_the_narrative():
    """Un informe pericial se lee salteado: quien consulta H-37 no ha leído el resumen, así
    que cada hecho nombra la cuenta con su dominio. La tabla de valores observados es la
    excepción: ahí el valor va literal, tal como consta en el registro."""
    evs = [make_event(4720, 300, record_id=50, TargetUserName="eve", TargetDomainName="CORP",
                      TargetSid=f"{DOM}-1500", SubjectUserName="admin",
                      SubjectDomainName="CORP", subject_sid=f"{DOM}-500"),
           make_event(4728, 360, record_id=51, SubjectUserName="admin",
                      SubjectDomainName="CORP", subject_sid=f"{DOM}-500",
                      MemberSid=f"{DOM}-1500", MemberName="CN=eve,DC=corp,DC=local",
                      TargetSid="S-1-5-32-544", TargetUserName="Administradores")]
    result, report = _report(evs)
    [pr] = [f for f in report["analysis"]["findings"] if f["rule_id"] == "PR-001"]
    assert pr["title"] == "CORP\\eve añadido al grupo Administradores"
    [ac] = [f for f in report["analysis"]["findings"] if f["rule_id"] == "AC-001"]
    assert "'CORP\\admin'" in ac["impact"] and "'CORP\\eve'" in ac["impact"]
    [fila] = [e for e in report["timeline"]["events"] if e["event_id"] == 4728]
    assert fila["summary"].startswith("CORP\\admin") and "CORP\\eve" in fila["summary"]
    assert fila["user"] == "CORP\\eve"
    # Verbatim donde toca: el campo del registro contiene «eve», sin dominio.
    assert any(v["field"] == "TargetUserName" and v["value"].startswith("eve")
               for v in ac["evidence"])


def test_member_domain_comes_from_the_distinguished_name():
    from evtx_analyzer.core.interpretation import member_account
    ev = make_event(4728, 0, record_id=1, MemberName="CN=eve,OU=Ventas,DC=corp,DC=local",
                    MemberSid=f"{DOM}-1500")
    assert member_account(ev) == "CORP\\eve"
    sin_dn = make_event(4728, 0, record_id=2, MemberSid=f"{DOM}-1600")
    assert member_account(sin_dn) == f"{DOM}-1600"


def test_capitalize_first_only_acts_on_a_leading_letter():
    from evtx_analyzer.core.text import capitalize_first
    assert capitalize_first("hay evidencia") == "Hay evidencia"
    assert capitalize_first("cuenta de equipo") == "Cuenta de equipo"
    assert capitalize_first("3 identificadores aparecen repetidos") == \
        "3 identificadores aparecen repetidos"
    assert capitalize_first("(a) la evidencia") == "(a) la evidencia"
    assert capitalize_first("") == ""


def test_global_verdict_is_its_own_sentence_not_a_colon_continuation():
    """En español no se escribe mayúscula tras dos puntos; el dictamen es oración propia."""
    evs = [make_event(1102, 0, record_id=1, provider="Microsoft-Windows-Eventlog",
                      SubjectUserName="m", SubjectDomainName="CORP")]
    _, report = _report(evs)
    general = report["conclusions"]["general"]
    assert "CRÍTICO. " in general
    assert "CRÍTICO: " not in general


# ---------------------------------------------------------------------------
# Relectura de los informes originales: plurales, advertencias repetidas y
# parámetros de detección en crudo.
# ---------------------------------------------------------------------------

def test_no_queda_el_plural_con_parentesis_en_el_informe():
    """«23 archivo(s)» y «4 hallazgo(s)» eran lo que imprimía el informe original.

    El proyecto ya tenía ``plural()``; estos cinco sitios se le habían escapado. La prueba
    mira el HTML entero, para que un «(s)» nuevo en cualquier plantilla la rompa.
    """
    evs = [make_event(4625, 0, record_id=1, TargetUserName="ana"),
           make_event(4624, 60, record_id=2, subject_name="CORP\\ana")]
    _, rep = _report(evs)
    html = render_html(rep)
    assert not re.search(r"\((?:s|es)\)", html)


def test_las_advertencias_no_se_repiten_dentro_de_las_limitaciones():
    """En el original, cada «Advertencia ·» de la Sección 3 volvía a salir, con el mismo
    título y el mismo mensaje, dentro de «Limitaciones», en la misma página.

    Hoy el aviso se pinta una vez y las limitaciones declaran su *consecuencia* para el
    análisis, que es lo propio del apartado.
    """
    evs = [make_event(4624, 0, record_id=1, computer="DC01.contoso.local",
                      source_file="/e/dc01.evtx", subject_sid=f"{DOM}-1001",
                      subject_name="CONTOSO\\ana"),
           make_event(4624, 10, record_id=2, computer="WS-07.fabrikam.lan",
                      source_file="/e/ws07.evtx", subject_sid="S-1-5-21-9-8-7-1002",
                      subject_name="FABRIKAM\\bob")]
    _, rep = _report(evs)
    avisos, limitaciones = rep["scope"]["warnings"], rep["scope"]["limitations"]
    assert avisos, "el caso debe levantar al menos una advertencia"
    for w in avisos:
        assert not any(w["title"] in t for t in limitaciones)
        assert not any(w["message"] in t for t in limitaciones)
    assert any("varios dominios de Active Directory" in t for t in limitaciones)


def test_los_parametros_de_deteccion_se_leen_en_castellano():
    """§6.4 imprimía ``business_days [0, 1, 2, 3, 4]``, ``business_hours 7, 19`` y
    ``silence_gap 4320 min``: días de la semana en entero, una tupla suelta y un umbral en
    minutos que son tres días. El JSON conserva el valor crudo.
    """
    filas = dict(DetectionConfig().display_rows())
    assert filas["business_days"] == "lunes a viernes"
    assert filas["business_hours"].startswith("07:00–19:00")
    assert filas["silence_gap"] == "3 días"
    assert filas["utc_offset_hours"] == "UTC-5"
    assert filas["lsass_required_access"] == "0x0010"      # es una máscara, no una cantidad
    crudo = DetectionConfig().to_dict()
    assert crudo["business_days"] == [0, 1, 2, 3, 4] and crudo["silence_gap"] == "4320 min"


def test_la_tabla_6_4_del_informe_usa_las_filas_legibles():
    evs = [make_event(4624, 0, record_id=1, subject_name="CORP\\ana")]
    _, rep = _report(evs)
    filas = {p["name"]: p["value"] for p in rep["methodology"]["detection_config_rows"]}
    assert filas["business_days"] == "lunes a viernes"
    html = render_html(rep)
    assert "lunes a viernes" in html and "[0, 1, 2, 3, 4]" not in html


def test_las_magnitudes_llevan_la_coma_decimal_del_espanol():
    """El informe original escribía «ocurrió 3.4 h antes» y «2.07 MB»: punto decimal inglés
    dentro de un texto en castellano, al lado de porcentajes que ya iban con coma.

    ``_fmt`` alimenta nueve descripciones de hallazgos, así que el punto se colaba en la
    narrativa, no solo en una tabla.
    """
    assert fmt_dec(3.4) == "3,4" and fmt_dec(2.066, 2) == "2,07"
    assert _fmt_timedelta(timedelta(minutes=204)) == "3,4 h"   # el valor del informe original
    assert _fmt_timedelta(timedelta(minutes=86)) == "86 min"   # sin decimal: se deja igual
    assert fmt_size(2166784) == "2,07 MB"
    assert fmt_size(512) == "512 B"                            # los bytes no llevan decimal


def test_las_cantidades_concuerdan_con_su_sustantivo_cuando_valen_uno():
    """El informe original escribía «Security · 1 registros» en la ficha de la evidencia, y
    la misma línea repetía a mano el formateador de millares en la plantilla y en el PDF.

    Con un solo registro, un solo error y un solo hallazgo, nada debe quedar en plural.
    """
    evs = [make_event(4625, 0, record_id=1, TargetUserName="ana")]
    result = ForensicAnalyzer().analyze_events(
        evs, parse_stats=[ParseStats(file_path="C:/E/Security.evtx", records_seen=1,
                                     records_parsed=1, records_failed=1)])
    caso = case()
    caso.evidence.append(EvidenceItem(evidence_id="EV-0", file_name="Security.evtx",
                                      source_path="C:/E/Security.evtx", file_size=69632,
                                      total_records=1))
    rep = build_report(caso, result, generated_at=WHEN)
    texto = re.sub(r"<[^>]+>", " ", render_html(rep))
    assert not re.search(r"\b1 (?:registros|archivos|hallazgos|errores|equipos|eventos)\b", texto)
    ficha = rep["sources"]["evidence"][0]
    assert ficha["records_text"] == "1 registro"
    assert ficha["size_bytes_text"] == "69.632"        # punto de millar, no coma inglesa
    assert ficha["size"] == "68,00 KB"                 # coma decimal del español


def test_el_4662_no_deja_el_guid_de_esquema_en_crudo():
    """La línea de tiempo imprimía «%{c6faf700-bfe4-452a-a766-424f84c29583}» en la
    interpretación, teniendo el traductor de GUID de esquema en el propio proyecto.

    El conocido se nombra, el no catalogado se redacta como GUID —sigue siendo citable— y un
    DN normal pasa intacto. Un «{GUID}» sin «%» es un ObjectGUID de correlación: no se toca.
    """
    def i(**campos):
        return interpret(make_event(4662, 0, record_id=1, subject_name="CORP\\bob", **campos))

    assert "DS-Replication-Get-Changes" in i(ObjectName="%{1131f6aa-9c07-11d1-f79f-00c04fc2dcd2}")
    sin_catalogar = i(ObjectName="%{c6faf700-bfe4-452a-a766-424f84c29583}")
    assert "con GUID c6faf700-bfe4-452a-a766-424f84c29583 (no catalogado)" in sin_catalogar
    assert "%{" not in sin_catalogar and "GUID no resuelto" not in sin_catalogar
    assert "CN=Policies,DC=X" in i(ObjectName="CN=Policies,DC=X")
    intacto = i(ObjectName="{c6faf700-bfe4-452a-a766-424f84c29583}")
    assert "{c6faf700-bfe4-452a-a766-424f84c29583}" in intacto


def test_el_4719_traduce_los_codigos_de_la_tabla_de_mensajes():
    """«(cambios: %%8449, %%8451)» era lo que imprimía el informe original."""
    texto = interpret(make_event(4719, 0, record_id=1, subject_name="CORP\\DC1$",
                                 AuditPolicyChanges="%%8449, %%8451"))
    assert "éxito añadido" in texto and "error añadido" in texto and "%%" not in texto


def test_el_nombre_antiguo_de_la_accion_se_traduce_solo_al_mostrarlo():
    """``LEGACY_ACTIONS`` existía pero no lo llamaba nadie: su única aparición en todo el
    proyecto era su propia definición, así que un caso guardado por una versión anterior
    imprimía «HASH_POST_ANALYSIS» en la bitácora del informe, junto a «HASH_PRE_ANALISIS» en
    la fila de al lado.

    La traducción es solo para la vista. ``action`` entra en el SHA-256 de la entrada, así que
    normalizarlo al cargar habría hecho que ``is_consistent()`` diera por manipulada la
    bitácora entera de los casos antiguos.
    """
    vieja = CustodyEntry(
        sequence=1, timestamp=WHEN, actor="A. Trujillo", action="HASH_POST_ANALYSIS",
        details="", evidence_id="EV-0", previous_hash="0" * 64,
        entry_hash=CustodyEntry.compute_hash(1, WHEN, "A. Trujillo", "HASH_POST_ANALYSIS",
                                             "", "EV-0", "0" * 64))
    # La entrada se guardó con el nombre antiguo y debe seguir verificando.
    assert vieja.is_consistent()
    assert CustodyEntry.from_dict(vieja.to_dict()).action == "HASH_POST_ANALYSIS"
    assert CustodyEntry.from_dict(vieja.to_dict()).is_consistent()
    # Pero lo que lee una persona va unificado.
    assert display_action("HASH_POST_ANALYSIS") == "HASH_POST_ANALISIS"
    assert display_action("HASH_PRE_ANALISIS") == "HASH_PRE_ANALISIS"

    caso = case()
    caso.custody_log.append(vieja)
    rep = build_report(caso, ForensicAnalyzer().analyze_events(
        [make_event(4624, 0, record_id=1, subject_name="CORP\\ana")]), generated_at=WHEN)
    fila = rep["sources"]["custody"]["custody"][-1]
    assert fila["action"] == "HASH_POST_ANALISIS"
    assert fila["entry_hash"] == vieja.entry_hash        # el hash guardado, intacto


def test_el_periodo_cubierto_se_lee_en_toda_la_escala():
    """``fmt_span`` degeneraba en los extremos: una exportación filtrada de 90 segundos salía
    como «0,0 horas» —que un lector entiende como «nada»—, un día justo como «1 días» y un año
    como «1,0 años». El KPI «Periodo cubierto» es de los primeros que se miran.
    """
    t0 = datetime(2026, 1, 1, tzinfo=timezone.utc)

    def span(**kw):
        return fmt_span(t0, t0 + timedelta(**kw))

    assert span(seconds=0) == "0 segundos"          # un solo evento
    assert span(seconds=1) == "1 segundo"
    assert span(seconds=90) == "2 minutos"
    assert span(minutes=1) == "1 minuto"
    assert span(minutes=45) == "45 minutos"
    assert span(hours=1) == "1 hora"
    assert span(hours=3) == "3 horas"               # sin el decimal inútil de «3,0 horas»
    assert span(hours=3, minutes=25) == "3,4 horas"
    assert span(days=1) == "1 día"                  # antes «1 días»
    assert span(days=1.4) == "1,4 días"
    assert span(days=180) == "180 días"
    assert span(days=366) == "1 año"                # antes «1,0 años»
    assert span(days=500) == "1,4 años"
    assert span(days=1836) == "5 años"
    assert fmt_span(None, None) == "—"


def test_el_dictamen_se_separa_de_su_etiqueta_en_un_unico_sitio():
    """Cuatro consumidores partían ``RISK_VERDICTS`` por su cuenta: el informe y el PDF con
    ``split(": ", 1)``, el panel con ``split(":", 1)`` más una capitalización escrita a mano.
    Los cuatro acertaban, pero había que mantenerlos sincronizados.

    El resultado no cambia para ninguna severidad, y el guardia de la etiqueta en mayúsculas
    corrige además un fallo latente: antes, un dictamen con dos puntos pero sin etiqueta se
    truncaba por el primer «: ».
    """
    for sev, crudo in RISK_VERDICTS.items():
        viejo = capitalize_first(crudo.split(": ", 1)[-1])
        assert verdict_text(crudo) == viejo, sev.name
    assert verdict_text("CRÍTICO: hay evidencia.") == "Hay evidencia."
    assert verdict_text(RISK_VERDICTS[Severity.INFO]).startswith("SIN HALLAZGOS")
    # Sin etiqueta en mayúsculas no se corta: el split viejo se habría comido el principio.
    assert verdict_text("Nota del perito: ver el anexo.") == "Nota del perito: ver el anexo."

    # Y el informe, su plantilla y el PDF beben todos de la misma clave.
    evs = [make_event(1102, 0, record_id=1, subject_name="CORP\\ana")]
    rep = build_report(case(), ForensicAnalyzer().analyze_events(evs), generated_at=WHEN)
    texto = rep["executive"]["risk_text"]
    assert texto == verdict_text(rep["executive"]["risk_verdict"])
    assert texto in re.sub(r"<[^>]+>", " ", render_html(rep))
