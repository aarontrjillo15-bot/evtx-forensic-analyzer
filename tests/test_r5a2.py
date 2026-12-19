"""Regresiones de la ronda 5, lote A″ (A″1–A″4 y menores). En memoria salvo la ficha de
artefacto, que copia una fixture del proyecto (no del corpus) con un nombre en mayúsculas."""

from __future__ import annotations

import os
import shutil
from datetime import datetime, timezone
from pathlib import Path

import pytest

from evtx_analyzer.analysis.detectors import (AccountLifecycleDetector, AttackToolDetector,
                                              DetectionConfig, DetectionContext,
                                              DirectoryAbuseDetector, LogGapDetector,
                                              ScheduledTaskCreateDetector, SidHistoryDetector,
                                              EVIDENCE_VALUE_MAX)
from evtx_analyzer.analysis.engine import ForensicAnalyzer
from evtx_analyzer.analysis.sid_resolver import SidResolver
from evtx_analyzer.analysis.timeline import Timeline
from evtx_analyzer.core.case_manager import Case, CaseManager
from evtx_analyzer.core.event_catalog import EVENT_CATALOG
from evtx_analyzer.core.models import EvtxEvent, Severity, evidence_key
from evtx_analyzer.parser.evtx_reader import ParseStats
from evtx_analyzer.reporting import build_report
from evtx_analyzer.reporting.model import _same_file
from evtx_analyzer.reporting.pdf import PDF_CELL_MAX_CHARS, clip_cell
from factories import iter_ids, make_event, make_sequence
from test_v122_evidence import TASK_XML
from test_v122_part_a import flat, html_text, pdf_text

WHEN = datetime(2026, 12, 18, 12, 0, tzinfo=timezone.utc)
FIXTURE = Path(__file__).parent / "fixtures" / "sample_system.evtx"
WIN = "C:\\ForensicSamples\\Credential Access\\CA_DCSync_4662.evtx"


def ctx(events, **kw):
    tl = Timeline(events)
    return DetectionContext(tl, SidResolver(tl), DetectionConfig(), True, **kw)


def case():
    return Case(case_number="C-R5A2", case_name="Ronda 5 A″", investigator="Ana",
                evidence_type="EVTX")


# --- A″1 nombres de archivo con sus mayúsculas ------------------------------------------------

def test_source_name_keeps_case_everywhere():
    evs = make_sequence(ids=iter_ids("1-3,7-9"), source_file=WIN)
    assert evs[0].source_file == WIN and evs[0].source_name == "CA_DCSync_4662.evtx"
    result = ForensicAnalyzer().analyze_events(evs)
    [f] = [x for x in result.findings if x.rule_id == "AF-002"]
    assert f.to_dict()["source_names"] == ["CA_DCSync_4662.evtx"]
    report = build_report(case(), result, generated_at=WHEN)
    [row] = [r for r in report["analysis"]["findings"] if r["rule_id"] == "AF-002"]
    assert row["sources"] == "CA_DCSync_4662.evtx"
    assert {e["source_file"] for e in report["timeline"]["events"]} <= {"CA_DCSync_4662.evtx"}
    assert report["annexes"]["gap_ranges"][0]["file"] == "CA_DCSync_4662.evtx"
    assert "ca_dcsync_4662.evtx" not in html_text(report)


def test_two_spellings_still_one_sequence():
    evs = make_sequence(1, 10, source_file="C:\\Evid\\Security.evtx")
    for e in evs[5:]:
        e.source_file = "c:/evid/SECURITY.EVTX"
    evs = [e for e in evs if e.record_id != 4]
    stats = ParseStats(file_path="C:/EVID/security.evtx", records_seen=9, records_expected=9)
    result = ForensicAnalyzer().analyze_events(evs, parse_stats=[stats])
    assert not [w for w in result.warnings if w.code == "RECORD_COUNT_MISMATCH"]
    [f] = [f for f in result.findings if f.rule_id == "AF-002"]
    assert len(f.extra["sequences"]) == 1 and f.extra["missing_records"] == 1


def test_artifact_card_and_finding_show_same_name(tmp_path):
    evidence = tmp_path / "Casos" / "CA_Mixed_Case.evtx"
    evidence.parent.mkdir()
    shutil.copy(FIXTURE, evidence)
    manager = CaseManager(tmp_path / "cases")
    c = manager.create_case("C-NAME", "Nombres", "Ana")
    manager.register_evidence(c, evidence)
    evs = make_sequence(ids=iter_ids("1-3,9-10"), source_file=str(evidence))
    report = build_report(c, ForensicAnalyzer().analyze_events(evs), generated_at=WHEN)
    [card] = report["analysis"]["artifacts"]
    [row] = [r for r in report["analysis"]["findings"] if r["rule_id"] == "AF-002"]
    assert card["name"].endswith("· CA_Mixed_Case.evtx")
    assert row["sources"] == "CA_Mixed_Case.evtx"


def test_posix_path_with_backslash_is_not_windows():
    path = "/tmp/caso\\raro/Security.evtx"
    expected = (path.replace("\\", "/").lower() if os.name == "nt" else os.path.normcase(os.path.realpath(path)))
    assert evidence_key(path) == expected


def test_same_file_legacy_branch_matches_by_name():
    class Item:
        source_path = "/otra/ruta/Security.evtx"
        file_name = "Security.evtx"
    legacy = make_event(4624, 0, record_id=1, source_file="security.EVTX")
    assert _same_file(legacy, Item())
    full = make_event(4624, 0, record_id=1, source_file="/casos/x/Security.evtx")
    assert not _same_file(full, Item())


# --- A″2 valores largos: origen, regla y renderizador -----------------------------------------

def _5136(value, attr="description", rid=1):
    return make_event(5136, rid, record_id=rid, SubjectUserName="bob", SubjectDomainName="CORP",
                      ObjectDN="CN=x,DC=corp,DC=local", ObjectClass="user",
                      AttributeLDAPDisplayName=attr, OperationType="%%14674",
                      AttributeValue=value)


def test_long_value_is_clipped_with_length_and_kept_in_json(tmp_path):
    long_value = "A" * 30000
    result = ForensicAnalyzer().analyze_events([_5136(long_value)])
    [f] = [x for x in result.findings if x.rule_id == "AD-003"]
    shown = f.evidence_fields["AttributeValue"]
    assert len(shown) < EVIDENCE_VALUE_MAX + 80
    assert "(30.000 caracteres; valor completo en el JSON)" in shown
    assert f.extra["evidence_full"]["AttributeValue"] == long_value
    report = build_report(case(), result, generated_at=WHEN)
    html = html_text(report)
    pdf = flat(pdf_text(report, tmp_path))           # no lanza LayoutError
    for out in (html, pdf):
        assert "30.000 caracteres" in out


def test_security_descriptor_is_summarised():
    sddl = "O:BAG:BAD:AI" + "(A;;RP;;;S-1-5-21-1-2-3-1104)" * 900
    [f] = DirectoryAbuseDetector().detect(ctx([_5136(sddl, "nTSecurityDescriptor")]))
    assert f.evidence_fields["AttributeValue"] == (
        f"descriptor de seguridad de {len(sddl):,} caracteres".replace(",", "."))
    assert f.extra["attribute_values"] == [sddl]


def test_pdf_cell_has_defensive_cap():
    text = clip_cell("x" * (PDF_CELL_MAX_CHARS * 4))
    assert len(text) < PDF_CELL_MAX_CHARS + 80 and "caracteres" in text
    assert clip_cell("corto") == "corto"


# --- A″3 AF-002 por cabecera, por caso y fuera de la línea de tiempo --------------------------

def _gap_file(name, spec="1-5,8-10", **kw):
    return make_sequence(ids=iter_ids(spec), source_file=f"/casos/{name}", **kw)


def test_header_complete_file_with_gap_is_medium():
    evs = _gap_file("Security.evtx")
    stats = ParseStats(file_path="/casos/Security.evtx", records_seen=8, records_expected=8)
    [f] = [x for x in ForensicAnalyzer().analyze_events(evs, parse_stats=[stats]).findings
           if x.rule_id == "AF-002"]
    assert f.severity is Severity.MEDIUM and f.extra["state"] == "completo"
    assert "cabecera del archivo demuestra que la copia está completa" in f.description


def test_header_declaring_more_records_is_informative_incomplete_copy():
    evs = _gap_file("Security.evtx")
    stats = ParseStats(file_path="/casos/Security.evtx", records_seen=8, records_expected=20)
    assert stats.incomplete_copy
    [f] = [x for x in ForensicAnalyzer().analyze_events(evs, parse_stats=[stats]).findings
           if x.rule_id == "AF-002"]
    assert f.severity is Severity.INFO and f.extra["incomplete_copy"] is True
    assert "copia incompleta" in f.description


def test_renumbered_copy_is_incomplete_and_wins_over_heuristic():
    stats = ParseStats(file_path="x.evtx", records_seen=3, records_expected=3,
                       records_renumbered=3, early_record_gaps=1)
    assert stats.incomplete_copy and not stats.header_complete
    evs = make_sequence(ids=[8068, 8075, 8076], source_file="x.evtx")
    [f] = [x for x in ForensicAnalyzer().analyze_events(evs, parse_stats=[stats]).findings
           if x.rule_id == "AF-002"]
    assert f.extra["state"] == "copia_incompleta" and f.severity is Severity.INFO


def test_gap_without_header_is_informative():
    [f] = [x for x in LogGapDetector().detect(ctx(_gap_file("a.evtx"))) if x.rule_id == "AF-002"]
    assert f.severity is Severity.INFO and f.extra["state"] == "no_verificable"


def test_ten_sequences_make_one_finding_with_ten_rows():
    evs, stats = [], []
    for i in range(10):
        evs += _gap_file(f"S{i}.evtx", computer=f"WS{i}.test.local")
        stats.append(ParseStats(file_path=f"/casos/S{i}.evtx", records_seen=8,
                                records_expected=30))
    result = ForensicAnalyzer().analyze_events(evs, parse_stats=stats)
    [f] = [x for x in result.findings if x.rule_id == "AF-002"]
    assert len(f.extra["sequences"]) == 10 and f.severity is Severity.INFO
    assert f.title == "Integridad de la numeración de los archivos aportados"
    report = build_report(case(), result, generated_at=WHEN)
    [row] = [r for r in report["analysis"]["findings"] if r["rule_id"] == "AF-002"]
    assert len(row["sequences"]) == 10
    assert len(report["annexes"]["gap_ranges"]) == 10
    assert len(report["annexes"]["gap_ranges_full"]) == 10


def test_gap_support_does_not_enter_timeline_selection():
    evs = make_sequence(ids=[i * 3 for i in range(1, 40)], source_file="/casos/S.evtx")
    result = ForensicAnalyzer().analyze_events(evs)
    assert [x for x in result.findings if x.rule_id == "AF-002"]
    report = build_report(case(), result, generated_at=WHEN)
    assert report["timeline"]["total"] == 0


def test_gap_support_limited_to_first_ranges():
    evs = make_sequence(ids=[i * 3 for i in range(1, 40)], source_file="/casos/S.evtx")
    [f] = [x for x in LogGapDetector().detect(ctx(evs)) if x.rule_id == "AF-002"]
    limit = DetectionConfig().gap_ranges_in_text
    assert len(f.record_ids) <= 2 * limit
    assert len(f.extra["gap_ranges"]) == 38


def test_annex_row_per_sequence_and_full_ranges_in_json():
    evs = make_sequence(ids=[i * 3 for i in range(1, 20)], source_file="/casos/S.evtx")
    report = build_report(case(), ForensicAnalyzer().analyze_events(evs), generated_at=WHEN)
    [row] = report["annexes"]["gap_ranges"]
    assert row["ranges"] == 18 and row["missing"] == 36
    assert len(report["annexes"]["gap_ranges_full"]) == 18


# --- A″4 pendientes del informe real ----------------------------------------------------------

def test_4765_sid_history_finding():
    assert EVENT_CATALOG[4765] and EVENT_CATALOG[4766]
    ev = make_event(4765, 0, record_id=1, SubjectUserName="Administrator",
                    SubjectDomainName="MAINCORP", TargetUserName="Andrei",
                    TargetDomainName="MAINCORP", TargetSid="S-1-5-21-1-2-3-1104",
                    SourceUserName="maincorp.local\\Domain Admins",
                    SourceSid="S-1-5-21-1-2-3-512")
    [f] = SidHistoryDetector().detect(ctx([ev]))
    assert f.rule_id == "AC-005" and f.severity is Severity.CRITICAL
    for text in ("MAINCORP\\Andrei", "MAINCORP\\Administrator", "S-1-5-21-1-2-3-512"):
        assert text in f.description
    assert f.evidence_fields["SourceSid"] == "S-1-5-21-1-2-3-512"


def test_4766_failed_attempt_is_medium():
    ev = make_event(4766, 0, record_id=1, SubjectUserName="eve", SubjectDomainName="CORP",
                    TargetUserName="bob", TargetSid="S-1-5-21-1-2-3-1105",
                    SourceSid="S-1-5-21-9-9-9-1200")
    [f] = SidHistoryDetector().detect(ctx([ev]))
    assert f.severity is Severity.MEDIUM and "Intento fallido" in f.title


@pytest.mark.parametrize("name", ["", "$", "-"])
def test_account_created_without_name(name):
    ev = make_event(4720, 0, record_id=1, SubjectUserName="WS1$", TargetUserName=name,
                    TargetDomainName="3B", TargetSid="S-1-5-21-1-2-3-107103")
    [f] = [x for x in AccountLifecycleDetector().detect(ctx([ev])) if x.rule_id == "AC-001"]
    assert "sin nombre registrado" in f.title and "3B\\$" not in f.title
    assert "nombre no registrado en el evento" in f.description
    assert "3B\\$" not in f.affected_users and "S-1-5-21-1-2-3-107103" in f.description


def test_tool_title_is_canonical_and_cmdline_in_evidence():
    cmd = "procdump.exe -accepteula -ma lsass.exe lsass"
    ev = make_event(1, 0, record_id=1, channel="Microsoft-Windows-Sysmon/Operational",
                    provider="Microsoft-Windows-Sysmon", Image="C:\\Windows\\System32\\cmd.exe",
                    CommandLine=cmd, User="TEST\\bob")
    [f] = AttackToolDetector().detect(ctx([ev]))
    assert f.title == "Herramienta de volcado de credenciales ejecutada: procdump"
    assert f.evidence_fields["CommandLine"] == cmd
    assert "1 registro de creación de procesos" in f.description
    assert " contiene " in f.description and "contienen" not in f.description


# --- Menores -----------------------------------------------------------------------------------

def test_unqualified_task_command_is_not_called_outside_systemroot():
    xml = TASK_XML.replace("C:\\Users\\Public\\e.exe",
                           "cmd.exe /C tasklist &gt; %windir%\\Temp\\x.tmp")
    ev = make_event(4698, 0, record_id=1, SubjectUserName="admin", SubjectDomainName="CORP",
                    TaskName="\\CYAlyNSS", TaskContent=xml)
    [f] = ScheduledTaskCreateDetector().detect(ctx([ev]))
    assert "sin ruta cualificada" in f.description
    assert "fuera de %SystemRoot%" not in f.description


def test_builtin_system_task_without_content_is_discarded():
    ev = make_event(4698, 0, record_id=1, SubjectUserName="DC1$", SubjectDomainName="CORP",
                    TaskName="\\Microsoft\\Windows\\Defrag\\ScheduledDefrag")
    assert ScheduledTaskCreateDetector().detect(ctx([ev])) == []


def test_reader_counts_renumbered_records():
    stats = ParseStats(file_path="x.evtx")
    assert stats.to_dict()["records_renumbered"] == 0
    assert stats.to_dict()["incomplete_copy"] is False
    assert isinstance(EvtxEvent, type)
