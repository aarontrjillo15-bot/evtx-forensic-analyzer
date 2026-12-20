"""Regresiones de precisión forense y coherencia del informe (ronda sobre v1.2.1)."""

import re
from datetime import timedelta

import pytest

from evtx_analyzer.analysis.detectors import (AuditPolicyChangeDetector, DetectionConfig,
                                              DetectionContext, RemoteLogonDetector)
from evtx_analyzer.analysis.engine import ForensicAnalyzer
from evtx_analyzer.analysis.sid_resolver import SidResolver
from evtx_analyzer.analysis.timeline import Timeline
from evtx_analyzer.core.case_manager import HASH_ACTIONS, Case, CaseManager
from evtx_analyzer.core.evidence import EvidenceItem
from evtx_analyzer.core.hash_verifier import HashStage
# A4: AUDIT_POLICY_CHANGES ya no se reexporta desde interpretation; la API vive en audit_policy.
from evtx_analyzer.core.audit_policy import translate_audit_changes
from evtx_analyzer.core.models import EvtxEvent
from evtx_analyzer.core.text import capitalize_first, join_limited, plural
from evtx_analyzer.reporting import ReportOptions, build_report, render_html
from evtx_analyzer.reporting.model import _answer
from scenarios import T0, Scenario

ACADEMIC = ReportOptions(report_mode="academico")
FORBIDDEN = re.compile(r"(?i)perit|UNE 197010")


def _case(*channels) -> Case:
    case = Case(case_number="CASO-2026-0140", case_name="Precisión", investigator="Ana Analista",
                evidence_type="EVTX")
    case.log_action("CASO_CREADO", "Caso de prueba")
    case.evidence.append(EvidenceItem(evidence_id="EV-1", file_name="Security.evtx",
                                      source_path="/tmp/Security.evtx", file_size=1,
                                      channels=list(channels)))
    return case


def _ctx(sc):
    tl = Timeline(sc.events)
    return DetectionContext(tl, SidResolver(tl), DetectionConfig(), True)


def _policy_scenario():
    """8 eventos 4719 en dos ráfagas (2 hallazgos AD-002) y un 1102 previo."""
    sc = Scenario(computer="DC01.contoso.local")
    sc.add(1102, -3600, provider="Microsoft-Windows-Eventlog", SubjectUserName="eve",
           SubjectDomainName="CONTOSO")
    for i in range(4):
        sc.add(4719, i, SubjectUserName="eve", SubjectDomainName="CONTOSO",
               AuditPolicyChanges="%%8448")
    for i in range(4):
        sc.add(4719, 7200 + i, SubjectUserName="eve", SubjectDomainName="CONTOSO",
               AuditPolicyChanges="%%8449, %%8451")
    return sc


# --- 1. Motor de análisis ------------------------------------------------------------------

def test_fifth_conclusion_counts_real_4719_events():
    # Cubierto (v1.2.1) y reinterpretado en §1.1: solo las retiradas son indicio.
    result = ForensicAnalyzer().analyze_events(_policy_scenario().events)
    assert len([f for f in result.findings if f.rule_id == "AD-002"]) == 1
    assert len([f for f in result.findings if f.rule_id == "AD-002b"]) == 1
    anti = {"log_clears": 1, "record_gaps": []}
    verdict, basis, rules = _answer("tampering", _case(), result, {}, anti, [])
    assert verdict == "SÍ" and "4 eventos 4719 que retiran auditoría" in basis
    assert "4 eventos 4719 solo añaden auditoría (AD-002b)" in basis and "AD-002" in rules
    verdict, basis, _ = _answer("tampering", _case(), result, {},
                                {"log_clears": 0, "record_gaps": []}, [])
    assert verdict == "INDICIOS" and "4 eventos 4719 que retiran" in basis


def test_null_sid_is_static_and_never_learned_as_a_user():
    sc = Scenario(computer="MSEDGEWIN10")
    sc.add(4625, 0, SubjectUserSid="S-1-0-0", SubjectUserName="IEUser",
           SubjectDomainName="MSEDGEWIN10", TargetUserName="admin")
    resolver = SidResolver(sc.events)
    # §1.4 (v1.2.2): el texto del NULL SID pasa a "NULL SID (no resoluble)".
    assert resolver.resolve("S-1-0-0") == "NULL SID (no resoluble)"
    assert "S-1-0-0" not in resolver.to_dict()


def test_ad002_period_reflects_only_4719_events():
    sc = _policy_scenario()
    clear = sc.events[0]
    found = AuditPolicyChangeDetector().detect(_ctx(sc))
    first = min(found, key=lambda f: f.first_seen)
    assert first.first_seen == T0 and first.first_seen != clear.timestamp
    for f in found:
        assert clear.record_id not in f.record_ids
        assert f.extra["correlated_clears"] == [clear.record_id]
        if f.rule_id == "AD-002":
            assert "Correlación temporal" in f.description


def test_lm002_description_names_seclogon():
    sc = Scenario()
    sc.logon(0, "admin", "-", lt=9, LogonProcessName="seclogo")
    # §1.7: el título nombra la rama (tipo 9 con seclogo).
    [f] = [x for x in RemoteLogonDetector().detect(_ctx(sc))
           if x.title.startswith("Posible Pass-the-Hash")]
    assert "seclogon" in f.description and "Secondary Logon" in f.description


# --- 2. Modo académico --------------------------------------------------------------------

def _academic_report():
    result = ForensicAnalyzer().analyze_events(_policy_scenario().events)
    return build_report(_case(), result, ACADEMIC, generated_at=T0 + timedelta(days=1))


def _strings(obj):
    if isinstance(obj, dict):
        for v in obj.values():
            yield from _strings(v)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            yield from _strings(v)
    elif isinstance(obj, str):
        yield obj


def test_academic_report_has_no_expert_terms_anywhere(tmp_path):
    report = _academic_report()
    hits = [t for t in _strings(report) if FORBIDDEN.search(t)]
    assert hits == []
    titles = {s["key"]: s["title"] for s in report["meta"]["sections"]}
    assert titles["object"] == "Objeto del análisis y proposiciones técnicas"
    assert titles["conclusions"] == "Conclusiones técnicas"
    assert report["object"]["propositions_title"] == "Proposiciones técnicas del análisis"
    assert report["methodology"]["application_header"] == "Aplicación en este análisis"
    assert report["conclusions"]["opening"] == (
        "Conforme a los resultados anteriormente expuestos, el analista llega a las "
        "siguientes conclusiones:")
    # 4.1: el código identifica la emisión, así que lleva su instante.
    assert report["meta"]["report_code"] == "ITF-CASO-2026-0140-20261119-0200"
    html = re.sub(r"<(style|script)\b.*?</\1>", "", render_html(report), flags=re.S)
    assert not FORBIDDEN.search(html)
    pytest.importorskip("reportlab")
    pypdf = pytest.importorskip("pypdf")
    from evtx_analyzer.reporting import export_pdf
    pdf = export_pdf(report, tmp_path / "informe.pdf").path
    text = "\n".join(p.extract_text() for p in pypdf.PdfReader(str(pdf)).pages)
    assert not FORBIDDEN.search(text)


def test_expert_report_keeps_expert_wording():
    result = ForensicAnalyzer().analyze_events(_policy_scenario().events)
    report = build_report(_case(), result, generated_at=T0 + timedelta(days=1))
    assert report["meta"]["report_code"] == "ITP-CASO-2026-0140-20261119-0200"
    assert any(r.startswith("UNE 197010") for r in report["methodology"]["references"])
    assert "este perito" in report["conclusions"]["opening"]


# --- 3. Limitaciones, dictamen, resumen y recomendaciones --------------------------------

def _sysmon_result():
    sc = Scenario(computer="WS-01")
    sc.logon(0, "ana")
    sc.add(1, 10, channel="Microsoft-Windows-Sysmon/Operational",
           provider="Microsoft-Windows-Sysmon", Image="C:\\Windows\\System32\\cmd.exe",
           CommandLine="cmd /c whoami")
    return ForensicAnalyzer().analyze_events(sc.events)


def test_sysmon_not_listed_as_excluded_source_when_present():
    result = _sysmon_result()
    lim = " ".join(build_report(_case(), result, generated_at=T0)["scope"]["limitations"])
    assert "registros de otras fuentes (PowerShell, cortafuegos" in lim
    assert "Sysmon" not in lim
    sc = Scenario()
    sc.logon(0, "ana")
    plain = ForensicAnalyzer().analyze_events(sc.events)
    lim = " ".join(build_report(_case(), plain, generated_at=T0)["scope"]["limitations"])
    assert "(Sysmon, PowerShell, cortafuegos" in lim


def test_historical_verdict_is_retrospective_and_capitalized():
    sc = Scenario()
    sc.add(1102, 0, provider="Microsoft-Windows-Eventlog", SubjectUserName="eve")
    result = ForensicAnalyzer().analyze_events(sc.events)
    old = build_report(_case(), result, generated_at=T0 + timedelta(days=200))
    for text in (old["executive"]["risk_verdict"], old["conclusions"]["general"]):
        assert "respuesta inmediata" not in text
        assert "auditoría retrospectiva antes de afectar producción" in text
    html = render_html(old)
    assert "CRÍTICO</span>.</b> Hay evidencia" in html
    recent = build_report(_case(), result, generated_at=T0 + timedelta(days=5))
    assert recent["executive"]["risk_text"].startswith("Hay evidencia")
    assert "respuesta inmediata" in recent["executive"]["risk_verdict"]
    assert "CRÍTICO</span>.</b> Hay evidencia" in render_html(recent)
    assert "</b> hay evidencia" not in render_html(recent)


def test_recommendations_and_summary_list_every_host_and_account():
    events = []
    hosts = [f"SRV-{i:02d}.hqcorp.local" for i in range(5)] + ["2016dc.hqcorp.local"]
    for i, host in enumerate(hosts):
        sc = Scenario(computer=host, source=f"{i}.evtx")
        sc._rid += i * 100
        sc.add(1102, i, provider="Microsoft-Windows-Eventlog", SubjectUserName=f"user{i}",
               SubjectDomainName="insecurebank")
        events += sc.events
    result = ForensicAnalyzer().analyze_events(events)
    report = build_report(_case(), result, generated_at=T0 + timedelta(days=1))
    # Bloque 2 (2.6): una sola recomendación (familia antiforense) con todos los equipos y
    # todas las cuentas de esa familia.
    [rec] = report["recommendations"]["items"]
    assert all(h in rec["action"] for h in hosts)
    assert all(f"insecurebank\\user{i}" in rec["action"] for i in range(6))
    narrative = " ".join(report["executive"]["narrative"])
    assert "2016dc.hqcorp.local" in narrative
    assert join_limited(range(15), 12).endswith("... y 3 más")


def test_silence_note_clarifies_internal_gaps():
    sc = Scenario()
    sc.logon(0, "ana")
    report = build_report(_case(), ForensicAnalyzer().analyze_events(sc.events),
                          generated_at=T0)
    note = report["analysis"]["antiforensics"]["silence_empty"]
    # Bloque 3a (3.3): la frase habla solo de los silencios dentro de cada archivo (AF-003);
    # la cobertura entre registros sale del cálculo único y va en su propia frase.
    assert note == ("Ningún archivo presenta, en su interior, periodos sin eventos superiores "
                    "al umbral de 3 días.")
    assert note in render_html(report)


# --- 4. Custodia y traducción de 4719 -----------------------------------------------------

def test_audit_policy_codes_are_translated():
    assert translate_audit_changes("%%8449, %%8451") == "éxito añadido, error añadido"
    assert translate_audit_changes("%%8448,%%8450") == "éxito quitado, error quitado"
    ev = EvtxEvent(1, 4719, T0, channel="Security", provider="Microsoft-Windows-Security-Auditing",
                   data={"SubjectUserName": "eve", "AuditPolicyChanges": "%%8449, %%8451"})
    assert "(cambios: éxito añadido, error añadido)" in ev.summary


def test_post_hash_custody_action_is_in_spanish(tmp_path, evtx_file):
    assert HASH_ACTIONS[HashStage.POST_ANALYSIS] == "HASH_POST_ANALISIS"
    manager = CaseManager(tmp_path / "cases")
    case = manager.create_case("CASO-2026-0141", "Custodia", "Ana Analista")
    item = manager.register_evidence(case, evtx_file)
    manager.verify_evidence(case, item.evidence_id)
    actions = [e.action for e in manager.load(case.case_number).custody_log]
    assert "HASH_POST_ANALISIS" in actions and "HASH_POST_ANALYSIS" not in actions


# --- 4.1 Pulido -----------------------------------------------------------------------------

def test_plural_helper_and_capitalization():
    assert plural(1, "vez") == "1 vez" and plural(2, "vez") == "2 veces"
    assert plural(3, "tramo") == "3 tramos" and plural(1, "subcategoría") == "1 subcategoría"
    assert plural(2, "vaciado") == "2 vaciados" and plural(2, "modificación") == "2 modificaciones"
    assert capitalize_first("hay evidencia") == "Hay evidencia"


def test_no_parenthesised_plurals_in_detector_texts():
    result = ForensicAnalyzer().analyze_events(_policy_scenario().events)
    for f in result.findings:
        assert "(s)" not in f.description and "vez/veces" not in f.description, f.description


def test_glossary_includes_psexec_and_bcwipe_only_when_present():
    sc = Scenario()
    sc.logon(0, "ana")
    plain = build_report(_case(), ForensicAnalyzer().analyze_events(sc.events), generated_at=T0)
    terms = {g["term"] for g in plain["annexes"]["glossary"]}
    assert "PsExec" not in terms and "BCWipe" not in terms and "EVTX" in terms
    sc.add(7045, 5, channel="System", provider="Service Control Manager",
           ServiceName="PSEXESVC", ImagePath="%SystemRoot%\\PSEXESVC.exe")
    with_psexec = build_report(_case(), ForensicAnalyzer().analyze_events(sc.events),
                               generated_at=T0)
    terms = {g["term"] for g in with_psexec["annexes"]["glossary"]}
    assert "PsExec" in terms and "BCWipe" not in terms


@pytest.mark.parametrize("eid,data,expected", [
    (1, {"Image": "C:\\x.exe", "CommandLine": "x.exe -a"},
     "Sysmon: proceso creado C:\\x.exe · línea de comandos: x.exe -a."),
    (13, {"Image": "C:\\x.exe", "TargetObject": "HKLM\\Run\\x", "Details": "C:\\x.exe"},
     "Sysmon: valor del registro HKLM\\Run\\x establecido por C:\\x.exe (datos: C:\\x.exe)."),
    (17, {"Image": "C:\\x.exe", "PipeName": "\\evil"},
     "Sysmon: canalización con nombre creada \\evil por C:\\x.exe."),
])
def test_sysmon_events_have_readable_summary(eid, data, expected):
    ev = EvtxEvent(1, eid, T0, channel="Microsoft-Windows-Sysmon/Operational",
                   provider="Microsoft-Windows-Sysmon", data=data)
    assert ev.summary == expected


def test_defender_detection_has_readable_summary():
    ev = EvtxEvent(1, 1116, T0, channel="Microsoft-Windows-Windows Defender/Operational",
                   provider="Microsoft-Windows-Windows Defender",
                   data={"Threat Name": "HackTool:Win32/Mimikatz", "Path": "C:\\m.exe"})
    assert ev.summary == "Microsoft Defender detectó HackTool:Win32/Mimikatz en C:\\m.exe."
