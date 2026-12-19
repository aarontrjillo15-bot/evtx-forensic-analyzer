"""Regresiones de §1.6, segunda tanda: Defender (MW-001), Sysmon (TL-001) y catálogo."""

from __future__ import annotations

from evtx_analyzer.analysis.detectors import (AttackToolDetector, DefenderDetectionDetector,
                                              DetectionConfig, DetectionContext, run_detectors)
from evtx_analyzer.analysis.engine import ForensicAnalyzer
from evtx_analyzer.analysis.sid_resolver import SidResolver
from evtx_analyzer.analysis.timeline import Timeline
from evtx_analyzer.core.case_manager import Case
from evtx_analyzer.core.event_catalog import CH_DEFENDER, CH_SYSMON, EVENT_CATALOG
from evtx_analyzer.core.interpretation import interpret
from evtx_analyzer.core.models import Severity
from evtx_analyzer.reporting.model import _answer
from factories import make_event
from test_v122_evidence import DISJUNCTION, all_rules_fixture

WS = "WS01.test.local"


def ctx(events):
    tl = Timeline(events)
    return DetectionContext(tl, SidResolver(tl), DetectionConfig(), True)


def sysmon(eid, t=0, rid=1, **data):
    return make_event(eid, t, record_id=rid, channel=CH_SYSMON, computer=WS,
                      provider="Microsoft-Windows-Sysmon", source_file="Sysmon.evtx", **data)


def defender(eid, t=0, rid=1, **data):
    return make_event(eid, t, record_id=rid, channel=CH_DEFENDER, computer=WS,
                      provider="Microsoft-Windows-Windows Defender",
                      source_file="Defender.evtx", **data)


def _case():
    return Case(case_number="C-7", case_name="Herramientas", investigator="Ana",
                evidence_type="EVTX")


# --- Defender ------------------------------------------------------------------------------

def test_defender_1116_1117_finding_has_threat_severity_path_action():
    evs = [defender(1116, 0, 1, **{"Threat Name": "HackTool:Win32/Mimikatz",
                                   "Severity Name": "High", "Path": "file:_C:\\t\\m.exe",
                                   "Detection User": "TEST\\bob"}),
           defender(1117, 5, 2, **{"Threat Name": "HackTool:Win32/Mimikatz",
                                   "Severity Name": "High", "Path": "file:_C:\\t\\m.exe",
                                   "Action Name": "Quarantine"})]
    [f] = DefenderDetectionDetector().detect(ctx(evs))
    assert f.rule_id == "MW-001" and f.severity is Severity.HIGH
    for text in ("HackTool:Win32/Mimikatz", "m.exe", "Quarantine", "TEST\\bob"):
        assert text in f.description
    assert f.evidence_fields["Action Name"] == "Quarantine"


def test_defender_timeline_sentence_has_data():
    ev = defender(1116, **{"Threat Name": "Trojan:X", "Path": "C:\\a.exe"})
    text = interpret(ev)
    assert "Trojan:X" in text and "C:\\a.exe" in text and not text.startswith("Evento 1116")
    assert ev.is_relevant


# --- Sysmon --------------------------------------------------------------------------------

def test_sysmon_enrichment_and_account():
    ev = sysmon(1, Image="C:\\t\\mimikatz.exe", CommandLine="mimikatz sekurlsa::logonpasswords",
                ParentImage="C:\\Windows\\System32\\cmd.exe", User="TEST\\bob")
    text = interpret(ev)
    for part in ("mimikatz.exe", "sekurlsa::logonpasswords", "cmd.exe", "TEST\\bob"):
        assert part in text
    assert ev.target_user == "TEST\\bob"
    net = sysmon(3, Image="C:\\x.exe", DestinationIp="10.0.0.9", DestinationPort="445")
    assert "10.0.0.9:445" in interpret(net)
    reg = sysmon(13, TargetObject="HKLM\\Software\\Run\\x", Image="C:\\x.exe", Details="y")
    assert "HKLM\\Software\\Run\\x" in interpret(reg)


def test_credential_tools_in_sysmon_are_found():
    evs = [sysmon(1, i, i + 1, Image=f"C:\\t\\{name}.exe", CommandLine=f"{name}.exe",
                  User="TEST\\bob")
           for i, name in enumerate(("mimikatz", "kekeo", "keefarce", "rdrleakdiag",
                                     "malseclogon"))]
    found = AttackToolDetector().detect(ctx(evs))
    # A″4: nombre canónico por patrón (antes, el fragmento coincidente en minúsculas).
    assert {f.extra["tool"] for f in found} == {"mimikatz", "kekeo", "KeeFarce", "rdrleakdiag",
                                                "MalSeclogon"}
    assert all(f.severity is Severity.CRITICAL and f.mitre_attack.startswith("T1003")
               for f in found)


def test_lsass_access_from_non_system_process():
    evs = [sysmon(10, 0, 1, SourceImage="C:\\t\\dump.exe",
                  TargetImage="C:\\Windows\\system32\\lsass.exe", GrantedAccess="0x1010"),
           sysmon(10, 1, 2, SourceImage="C:\\Windows\\system32\\svchost.exe",
                  TargetImage="C:\\Windows\\system32\\lsass.exe", GrantedAccess="0x1000")]
    [f] = AttackToolDetector().detect(ctx(evs))
    assert "dump.exe" in f.title and "0x1010" in f.description
    assert f.mitre_attack.startswith("T1003.001")


def test_tools_proposition_is_not_no_with_mimikatz_in_sysmon():
    evs = [sysmon(1, Image="C:\\t\\mimikatz.exe", CommandLine="mimikatz.exe")]
    result = ForensicAnalyzer().analyze_events(evs)
    verdict, basis, rules = _answer("tools", _case(), result, {}, {}, [])
    assert verdict == "SÍ" and "TL-001" in rules and "mimikatz" in basis


def test_benign_sysmon_process_is_not_a_tool():
    ev = sysmon(1, Image="C:\\Windows\\System32\\notepad.exe", CommandLine="notepad.exe")
    assert AttackToolDetector().detect(ctx([ev])) == []


# --- Catálogo ------------------------------------------------------------------------------

def test_catalog_has_new_ids():
    for eid in (4702, 4703, 4688, 5805, 1116, 1117, 1, 3, 10, 11, 12, 13, 17, 18):
        assert eid in EVENT_CATALOG, eid


def test_every_id_in_findings_and_timeline_is_in_catalog():
    events = all_rules_fixture() + [
        sysmon(1, 600, 900, Image="C:\\t\\mimikatz.exe", CommandLine="mimikatz.exe"),
        sysmon(10, 601, 901, SourceImage="C:\\t\\x.exe",
               TargetImage="C:\\Windows\\system32\\lsass.exe"),
        defender(1116, 602, 902, **{"Threat Name": "Trojan:X"}),
        make_event(5805, 603, record_id=903, channel="System", provider="NETLOGON")]
    result = ForensicAnalyzer().analyze_events(events)
    in_findings = {e.event_id for f in result.findings for e in result.events_for(f)}
    in_timeline = {e.event_id for e in result.timeline if e.is_relevant}
    missing = (in_findings | in_timeline) - set(EVENT_CATALOG)
    assert not missing, missing
    found = run_detectors(ctx(events))
    assert {"MW-001", "TL-001"} <= {f.rule_id for f in found}
    for f in found:                                      # §1.7 también para las reglas nuevas
        assert len(f.evidence_fields) > 1 and not DISJUNCTION.search(f.description), f.rule_id
