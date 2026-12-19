"""Regresiones de la ronda 5, lote A (A′1–A′13 y menores). Todo en memoria."""

from __future__ import annotations

import dataclasses
import re
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from evtx_analyzer.analysis import detectors as det
from evtx_analyzer.analysis.contamination import RECORD_COUNT_MISMATCH
from evtx_analyzer.analysis.detectors import (AccountChangeDetector, AttackToolDetector,
                                              DefenderDetectionDetector, DetectionConfig,
                                              DetectionContext, ScheduledTaskCreateDetector,
                                              ScheduledTaskUpdateDetector, ZerologonDetector,
                                              defender_clean_path, run_detectors)
from evtx_analyzer.analysis.engine import ForensicAnalyzer
from evtx_analyzer.analysis.sid_resolver import UNRESOLVED_SID_TEXT, SidResolver, learnable_sid
from evtx_analyzer.analysis.timeline import Timeline
from evtx_analyzer.core.case_manager import Case
from evtx_analyzer.core.event_catalog import CH_DEFENDER, CH_SYSMON, EVENT_CATALOG
from evtx_analyzer.core.interpretation import (SUSPICIOUS_SERVICE_KINDS,
                                               SUSPICIOUS_SERVICE_PATTERNS,
                                               SUSPICIOUS_SERVICE_RULES, interpret,
                                               suspicious_service_hit)
from evtx_analyzer.core.message_codes import translate_message_codes
from evtx_analyzer.core.models import Severity, evidence_key
from evtx_analyzer.parser.evtx_reader import ParseStats
from evtx_analyzer.reporting import build_report
from factories import make_event, make_sequence
from test_v122_evidence import TASK_XML, all_rules_fixture
from test_v122_part_a import flat, html_text, pdf_text

WHEN = datetime(2026, 12, 17, 12, 0, tzinfo=timezone.utc)
WS = "WS01.test.local"
UNTRANSLATED = re.compile(r"%%\d+|%\{")


def ctx(events, **cfg):
    tl = Timeline(events)
    return DetectionContext(tl, SidResolver(tl), DetectionConfig(**cfg), True)


def case():
    return Case(case_number="C-R5A", case_name="Ronda 5", investigator="Ana",
                evidence_type="EVTX")


def sysmon(eid, t=0, rid=1, **data):
    return make_event(eid, t, record_id=rid, channel=CH_SYSMON, computer=WS,
                      provider="Microsoft-Windows-Sysmon", source_file="Sysmon.evtx", **data)


def defender(eid, t=0, rid=1, **data):
    return make_event(eid, t, record_id=rid, channel=CH_DEFENDER, computer=WS,
                      provider="Microsoft-Windows-Windows Defender",
                      source_file="Defender.evtx", **data)


# --- A′1 códigos de mensaje ---------------------------------------------------------------

def test_uac_and_operation_codes_are_translated():
    assert translate_message_codes("%%2089") == "'Don't Expire Password' activado"
    assert translate_message_codes("%%2080 %%2082 %%2084") == (
        "cuenta deshabilitada, 'Password Not Required' activado, 'Normal Account' activado")
    assert translate_message_codes("%%14674") == "valor añadido"
    assert translate_message_codes("%%99999") == "código de mensaje no resuelto (99999)"
    assert "GUID no resuelto" in translate_message_codes(
        "%{01234567-89ab-cdef-0123-456789abcdef}")


def test_interpretation_translates_codes():
    ev = make_event(5136, 0, SubjectUserName="ana", SubjectDomainName="CORP",
                    ObjectDN="CN=x,DC=corp,DC=local", OperationType="%%14674",
                    AttributeLDAPDisplayName="%%2089")
    assert not UNTRANSLATED.search(interpret(ev))


def _sweep_events():
    evs = all_rules_fixture()
    t = max(e.timestamp for e in evs) + timedelta(minutes=1)
    rid = max(e.record_id for e in evs) + 1
    evs.append(make_event(4738, t, record_id=rid, SubjectUserName="bob",
                          SubjectDomainName="CORP", TargetUserName="carl",
                          OldUacValue="0x10", NewUacValue="0x210",
                          UserAccountControl="%%2080 %%2082 %%2084"))
    evs.append(make_event(5136, t + timedelta(seconds=1), record_id=rid + 1,
                          SubjectUserName="ana", SubjectDomainName="CORP",
                          ObjectDN="CN=y,DC=corp,DC=local", OperationType="%%14674",
                          ObjectClass="%{bf967aba-0de6-11d0-a285-00aa003049e2}",
                          AttributeLDAPDisplayName="member"))
    return evs


def test_no_untranslated_codes_in_findings_html_and_pdf(tmp_path):
    result = ForensicAnalyzer().analyze_events(_sweep_events())
    assert {"MW-001", "TL-001", "PE-004", "AC-004", "AD-002"} <= {f.rule_id
                                                                   for f in result.findings}
    for f in result.findings:
        assert not UNTRANSLATED.search(f.title), (f.rule_id, f.title)
        assert not UNTRANSLATED.search(f.description), (f.rule_id, f.description)
        for k, v in f.evidence_fields.items():
            assert not UNTRANSLATED.search(v), (f.rule_id, k, v)
    report = build_report(case(), result, generated_at=WHEN)
    html = html_text(report)
    m = UNTRANSLATED.search(html)
    assert m is None, html[max(m.start() - 80, 0):m.end() + 40] if m else ""
    pdf = flat(pdf_text(report, tmp_path))
    m = UNTRANSLATED.search(pdf)
    assert m is None, pdf[max(m.start() - 80, 0):m.end() + 40] if m else ""


# --- A′2 clave única de evidencia ---------------------------------------------------------

def test_evidence_key_unifies_case_and_separators():
    assert evidence_key("C:\\Evid\\Security.evtx") == evidence_key("c:/evid/SECURITY.EVTX")
    assert evidence_key("\\\\srv\\share\\a.evtx") == evidence_key("\\\\SRV\\Share/A.EVTX")


def test_same_file_two_spellings_one_sequence_no_mismatch():
    evs = make_sequence(1, 10, source_file="C:\\Evid\\Security.evtx")
    for e in evs[5:]:
        e.source_file = "c:/evid/SECURITY.EVTX"
    stats = ParseStats(file_path="C:/EVID/security.evtx", records_seen=10)
    result = ForensicAnalyzer().analyze_events(evs, parse_stats=[stats])
    assert not [w for w in result.warnings if w.code == RECORD_COUNT_MISMATCH]
    assert not [f for f in result.findings if f.rule_id == "AF-002"]
    # Con un hueco, un único hallazgo para una única secuencia.
    evs = [e for e in evs if e.record_id != 4]
    stats = ParseStats(file_path="C:/EVID/security.evtx", records_seen=9)
    result = ForensicAnalyzer().analyze_events(evs, parse_stats=[stats])
    [f] = [f for f in result.findings if f.rule_id == "AF-002"]
    assert f.extra["missing_records"] == 1
    assert len(f.extra["sources"]) == 1


# --- A′3 LSASS por GrantedAccess ----------------------------------------------------------

def _lsass(source, mask, rid=1):
    return sysmon(10, rid, rid, SourceImage=source, GrantedAccess=mask,
                  TargetImage="C:\\Windows\\System32\\lsass.exe")


def test_lsass_vm_read_from_unknown_tool_is_critical():
    [f] = AttackToolDetector().detect(ctx([_lsass("C:\\Temp\\dump.exe", "0x1010")]))
    assert f.severity is Severity.CRITICAL
    assert f.evidence_fields["GrantedAccess"] == "0x1010"
    assert "PROCESS_VM_READ" in f.evidence_fields["Derechos concedidos"]


def test_lsass_without_vm_read_is_not_a_finding():
    assert AttackToolDetector().detect(
        ctx([_lsass("C:\\Program Files\\EDR\\edr-agent.exe", "0x1000")])) == []


def test_lsass_from_system_process_is_degraded_with_note():
    [f] = AttackToolDetector().detect(ctx([_lsass("C:\\Windows\\System32\\svchost.exe",
                                                   "0x1410")]))
    assert f.severity < Severity.CRITICAL
    assert f.extra["system_process"] is True
    assert "componente del sistema" in f.description


def test_lsass_required_access_is_configurable():
    ev = _lsass("C:\\Temp\\x.exe", "0x1400")
    assert AttackToolDetector().detect(ctx([ev])) == []
    assert AttackToolDetector().detect(ctx([ev], lsass_required_access=0x0400))


# --- A′4 AC-004 por atributo --------------------------------------------------------------

def _4738(t, **attrs):
    return make_event(4738, t, record_id=t + 1, SubjectUserName="helpdesk",
                      SubjectDomainName="CORP", TargetUserName="alice", **attrs)


def test_password_last_set_only_is_informative():
    evs = [_4738(i, PasswordLastSet="1/1/2026 10:00") for i in range(5)]
    [f] = AccountChangeDetector().detect(ctx(evs))
    assert f.severity is Severity.INFO


def test_sid_history_raises_severity():
    evs = [_4738(i, PasswordLastSet="1/1/2026 10:00") for i in range(5)]
    evs.append(_4738(10, SidHistory="S-1-5-21-9-9-9-500"))
    [f] = AccountChangeDetector().detect(ctx(evs))
    assert f.severity >= Severity.MEDIUM


def test_uac_counts_only_when_value_changes():
    same = _4738(0, OldUacValue="0x10", NewUacValue="0x10", PasswordLastSet="x")
    [f] = AccountChangeDetector().detect(ctx([same]))
    assert f.severity is Severity.INFO and "UserAccountControl" not in f.extra[
        "changed_attributes"]
    changed = _4738(0, OldUacValue="0x10", NewUacValue="0x210")
    [f] = AccountChangeDetector().detect(ctx([changed]))
    assert f.severity is Severity.MEDIUM


def test_account_change_sets_live_in_config():
    cfg = DetectionConfig(account_change_info_attrs=frozenset())
    evs = [_4738(0, PasswordLastSet="x")]
    tl = Timeline(evs)
    [f] = AccountChangeDetector().detect(DetectionContext(tl, SidResolver(tl), cfg, True))
    assert f.severity is Severity.LOW


# --- A′5 prefijos de Defender -------------------------------------------------------------

def test_defender_prefix_stripped_and_grouped():
    evs = [defender(1116, 0, 1, **{"Threat Name": "Trojan:Win32/X", "Severity Name": "Severe",
                                   "Path": "file:_C:\\Users\\bob\\x.exe"}),
           defender(1117, 5, 2, **{"Threat Name": "Trojan:Win32/X", "Severity Name": "Severe",
                                   "Path": "C:\\Users\\bob\\x.exe", "Action Name": "Remove"})]
    [f] = DefenderDetectionDetector().detect(ctx(evs))
    assert f.evidence_fields["Path"] == "C:\\Users\\bob\\x.exe"
    assert "file:_" not in f.description
    assert defender_clean_path("containerfile:_C:\\a.zip; amsi:_\\Device\\x") == (
        "C:\\a.zip; \\Device\\x")


def test_defender_check_uses_provider_and_channel_separately():
    # Un proveedor cualquiera en un canal cuyo nombre solo combinado contendría "defender".
    ev = make_event(1116, 0, record_id=1, provider="Contoso-Def", channel="ender/Operational",
                    **{"Threat Name": "X"})
    assert DefenderDetectionDetector().detect(ctx([ev])) == []


# --- A′6 4698 / PE-004 --------------------------------------------------------------------

def test_4698_in_catalog():
    assert EVENT_CATALOG[4698].name == "Tarea programada creada"


def test_task_created_outside_systemroot_is_a_finding():
    ev = make_event(4698, 0, record_id=1, SubjectUserName="bob", SubjectDomainName="CORP",
                    TaskName="\\Updater", TaskContent=TASK_XML)
    [f] = ScheduledTaskCreateDetector().detect(ctx([ev]))
    assert f.rule_id == "PE-004" and f.severity is Severity.HIGH
    assert f.evidence_fields["Binario"] == "C:\\Users\\Public\\e.exe"
    assert "SYSTEM" in f.evidence_fields["Usuario de ejecución"]
    assert "LogonTrigger" in f.evidence_fields["Desencadenador"]
    for text in ("C:\\Users\\Public\\e.exe", "SYSTEM", "LogonTrigger"):
        assert text in f.description


def test_builtin_task_by_system_is_not_a_finding():
    xml = TASK_XML.replace("C:\\Users\\Public\\e.exe",
                           "%windir%\\system32\\sc.exe")
    ev = make_event(4698, 0, record_id=1, SubjectUserName="DC1$", SubjectDomainName="CORP",
                    TaskName="\\Microsoft\\Windows\\UpdateOrchestrator\\Reboot", TaskContent=xml)
    assert ScheduledTaskCreateDetector().detect(ctx([ev])) == []


# --- A′7 umbrales en DetectionConfig ------------------------------------------------------

def test_zerologon_window_is_configurable():
    names = {f.name for f in dataclasses.fields(DetectionConfig)}
    assert {"zerologon_window", "audit_burst_gap", "audit_clear_window",
            "lsass_required_access"} <= names


def test_no_timedelta_thresholds_outside_config():
    """Ningún detector define umbrales temporales como atributo de clase."""
    for name in dir(det):
        obj = getattr(det, name)
        if isinstance(obj, type) and issubclass(obj, det.Detector):
            for attr, value in vars(obj).items():
                assert not isinstance(value, timedelta), (name, attr)


# --- A′8 comprobación del catálogo con python -O ------------------------------------------

def test_catalog_check_survives_optimize_flag():
    src = __import__("evtx_analyzer.core.event_catalog", fromlist=["x"]).__file__
    text = Path(src).read_text(encoding="utf-8")
    assert "\nassert " not in text and "raise ValueError" in text
    out = subprocess.run([sys.executable, "-O", "-c",
                          "import evtx_analyzer.core.event_catalog"], capture_output=True)
    assert out.returncode == 0, out.stderr


# --- A′9 sources: clave interna, nombre para mostrar ---------------------------------------

def test_sources_are_keys_and_json_has_names():
    evs = make_sequence(ids=[1, 2, 5], source_file="/casos/DC1/Security.evtx")
    result = ForensicAnalyzer().analyze_events(evs)
    [f] = [x for x in result.findings if x.rule_id == "AF-002"]
    assert f.to_dict()["source_names"] == ["Security.evtx"]
    report = build_report(case(), result, generated_at=WHEN)
    [row] = [r for r in report["analysis"]["findings"] if r["rule_id"] == "AF-002"]
    assert row["sources"] == "Security.evtx"


# --- A′10 anexo de SID sin recorte --------------------------------------------------------

def test_sid_annex_is_not_truncated():
    evs = [make_event(4624, i, record_id=i + 1, TargetUserName=f"u{i}",
                      TargetDomainName="CORP", TargetUserSid=f"S-1-5-21-1-2-3-{1000 + i}",
                      LogonType="2") for i in range(75)]
    report = build_report(case(), ForensicAnalyzer().analyze_events(evs), generated_at=WHEN)
    sids = {r["sid"] for r in report["annexes"]["sid_map"]}
    assert {f"S-1-5-21-1-2-3-{1000 + i}" for i in range(75)} <= sids


# --- A′11 numeración de anexos fuera del motor --------------------------------------------

def test_engine_does_not_know_annex_numbering():
    import evtx_analyzer.analysis.record_gaps as rg
    assert not hasattr(rg, "GAP_ANNEX_ID")
    src = Path(det.__file__).read_text(encoding="utf-8")
    assert "Anexo E" not in src


# --- A′12 patrones de servicio emparejados ------------------------------------------------

def test_service_patterns_and_kinds_are_paired():
    assert len(SUSPICIOUS_SERVICE_PATTERNS) == len(SUSPICIOUS_SERVICE_KINDS) == len(
        SUSPICIOUS_SERVICE_RULES)
    assert suspicious_service_hit("C:\\Windows\\sdelete.exe -p 3")[1].startswith(
        "herramienta antiforense")
    assert suspicious_service_hit("%COMSPEC% /c echo")[1] == "intérprete de comandos"


# --- A′13 SID de Entra ID -----------------------------------------------------------------

def test_entra_sid_is_learnable_and_unresolved_is_listed():
    entra = "S-1-12-1-1111111111-2222222222-3333333333-4444444444"
    assert learnable_sid(entra)
    ev = make_event(4624, 0, record_id=1, TargetUserName="ana@contoso.com",
                    TargetDomainName="AzureAD", TargetUserSid=entra, LogonType="2")
    assert SidResolver(Timeline([ev])).resolve(entra) == "AzureAD\\ana@contoso.com"
    other = "S-1-12-1-5-6-7-8"
    ev2 = make_event(4624, 1, record_id=2, TargetUserName="-", TargetUserSid=other,
                     LogonType="2")
    rows = {r["sid"]: r for r in SidResolver(Timeline([ev2])).annex_rows()}
    assert rows[other]["account"] == UNRESOLVED_SID_TEXT


# --- Menores ------------------------------------------------------------------------------

def test_pe003_changes_keyed_by_file_and_record():
    a = make_event(4698, 0, record_id=7, SubjectUserName="bob", SubjectDomainName="CORP",
                   TaskName="\\T", TaskContent=TASK_XML)
    b = make_event(4702, 60, record_id=8, SubjectUserName="bob", SubjectDomainName="CORP",
                   TaskName="\\T", TaskContentNew=TASK_XML.replace("e.exe", "f.exe"))
    [f] = ScheduledTaskUpdateDetector().detect(ctx([a, b]))
    assert list(f.extra["changes"]) == ["8"]
    src = Path(det.__file__).read_text(encoding="utf-8")
    assert "id(ev)" not in src and "id(e)" not in src


def test_zerologon_uses_config_window():
    evs = [make_event(4742, 0, record_id=1, SubjectUserSid="S-1-5-7",
                      SubjectUserName="ANONYMOUS LOGON", TargetUserName="DC1$",
                      PasswordLastSet="x")]
    assert ZerologonDetector().detect(ctx(evs, zerologon_window=timedelta(minutes=5)))


def test_every_default_detector_is_swept():
    rules = {f.rule_id for f in run_detectors(ctx(all_rules_fixture()))}
    ids = set()
    for d in det.DEFAULT_DETECTORS:
        ids.add(d.rule_id)
    assert ids <= rules | {"AN-001", "LM-003", "BF-002", "BF-003", "AF-003", "AD-002b",
                           "PE-002", "AC-002", "AC-003", "AN-002", "LM-002"}
    assert {"MW-001", "TL-001", "PE-004", "AC-005"} <= rules


@pytest.mark.parametrize("code", ["%%2048", "%%2090", "%%1793", "%%1794", "%%7688"])
def test_known_codes_have_text(code):
    assert "no resuelto" not in translate_message_codes(code)
