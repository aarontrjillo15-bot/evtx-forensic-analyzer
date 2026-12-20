"""Cierre de B2 (Parte 0): evidencia fusionada, observaciones de SID, tope de celdas
compuestas del PDF, seudodominios de servicio, contexto de Defender en la línea de tiempo,
orígenes no IP y canales básicos ausentes. Sin dependencia del corpus."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from evtx_analyzer.analysis import detectors as det
from evtx_analyzer.analysis.detectors import DetectionContext, make_finding
from evtx_analyzer.analysis.engine import ForensicAnalyzer
from evtx_analyzer.analysis.identities import UNIQUE_USERS_DEFINITION, unique_users
from evtx_analyzer.analysis.sid_resolver import SidResolver
from evtx_analyzer.analysis.timeline import Timeline
from evtx_analyzer.core.case_manager import Case
from evtx_analyzer.core.event_catalog import CH_DEFENDER
from evtx_analyzer.core.models import EventCategory, Severity
from evtx_analyzer.reporting import build_report, render_html
from evtx_analyzer.reporting.exporters import csv_tables
from evtx_analyzer.reporting import model as rm
from factories import make_event

WHEN = datetime(2026, 12, 18, 12, 0, tzinfo=timezone.utc)
DOM = "S-1-5-21-1111111111-2222222222-3333333333"


def case():
    return Case(case_number="C-C0", case_name="Cierre B2 P0", investigator="Ana",
                evidence_type="EVTX")


def _report(evs):
    result = ForensicAnalyzer().analyze_events(evs)
    return result, build_report(case(), result, generated_at=WHEN)


# --- 0.1 GUID desnudo solo en campos de esquema -------------------------------------------------

def test_bare_guid_translated_only_in_schema_fields():
    guid = "{AAAAAAAA-1111-2222-3333-444444444444}"
    ev = make_event(4662, 0, LogonGuid=guid, ProcessGuid=guid, ObjectClass=guid,
                    Properties=f"%{guid}", AttributeValue=guid)
    out = det._evidence([ev], ("LogonGuid", "ProcessGuid", "ObjectClass", "Properties",
                               "AttributeValue"), None)
    assert out["LogonGuid"] == guid and out["ProcessGuid"] == guid    # identificadores
    for name in ("ObjectClass", "Properties", "AttributeValue"):
        assert "{" not in out[name]
        assert "aaaaaaaa-1111-2222-3333-444444444444" in out[name].lower()


# --- 0.2 Evidencia de hallazgos fusionados ------------------------------------------------------

def _finding(rid, value):
    ev = make_event(4720, rid, record_id=rid, source_file=f"/c/{rid}.evtx",
                    TargetUserName="eve", TargetSid=f"{DOM}-1500")
    return make_finding("AC-001", "Cuenta creada", "Alta de eve.", Severity.HIGH,
                        EventCategory.ACCOUNT_MANAGEMENT, [ev], evidence=("TargetUserName", "TargetSid"),
                        evidence_values={"Atributos": value})


def test_merged_evidence_keeps_each_comma_value_once_in_order():
    values = ["CN=eve, OU=Ventas", "CN=eve, OU=Compras", "CN=eve, OU=Ventas"]
    run = [_finding(i + 1, v) for i, v in enumerate(values)]
    ctx = DetectionContext(timeline=Timeline([]), resolver=SidResolver())
    merged = det._merge_findings(run, ctx)
    assert merged.evidence_fields["Atributos"] == "CN=eve, OU=Ventas, CN=eve, OU=Compras"
    assert merged.evidence_fields["EventID"] == "4720"


def test_merged_evidence_is_clipped_once_at_the_end():
    long = "x, " * 400
    run = [_finding(i + 1, f"{i}:{long}") for i in range(3)]
    ctx = DetectionContext(timeline=Timeline([]), resolver=SidResolver())
    merged = det._merge_findings(run, ctx)
    shown = merged.evidence_fields["Atributos"]
    assert shown.count("valor completo en el JSON") == 1     # un único aviso, al final
    assert shown.startswith("0:") and shown.endswith("valor completo en el JSON)")
    full = merged.extra["evidence_full"]["Atributos"]
    assert [full.count(f"{i}:") for i in range(3)] == [1, 1, 1]


# --- 0.3 Observaciones de nombres por SID -------------------------------------------------------

@pytest.mark.parametrize("order", [("3B\\backdoor", "backdoor"), ("backdoor", "3B\\backdoor")])
def test_bare_and_domain_form_are_not_a_conflict(order):
    sid = f"{DOM}-2000"
    r = SidResolver()
    for name in order:
        r.add(sid, name)
    assert r.conflicts() == {}
    assert r.renamed_accounts() == {}                # sin AN-002
    assert r.resolve(sid) == "3B\\backdoor"


def test_same_user_in_two_domains_is_a_conflict_but_not_a_rename():
    sid = f"{DOM}-2001"
    r = SidResolver()
    r.add(sid, "A\\user")
    r.add(sid, "B\\user")
    assert r.conflicts() == {sid: ["A\\user", "B\\user"]}
    assert r.renamed_accounts() == {}                # sin AN-002
    assert r.resolve(sid) in ("A\\user", "B\\user")
    assert [row["account"] for row in r.annex_rows() if row["sid"] == sid] == [r.resolve(sid)]


# --- 0.4 Celdas compuestas del PDF --------------------------------------------------------------

def test_family_with_eight_long_rule_recommendations_fits(tmp_path):
    pytest.importorskip("reportlab")
    from reportlab.platypus import SimpleDocTemplate
    from evtx_analyzer.reporting.pdf import CONTENT_W, PDF_CELL_MAX_LINES, _Builder
    recs = [{"text": f"Recomendación {i}: " + "revisar la configuración " * 16,
             "refs": "H-01"} for i in range(8)]
    assert all(len(r["text"]) >= 400 for r in recs)
    report = {"recommendations": {"items": [{"priority": "Inmediata",
                                             "action": "Medida de la familia. " * 40,
                                             "rules": "H-01 (AC-001)",
                                             "rule_recommendations": recs}],
                                  "transversal": []}}
    b = _Builder(report)
    b.s10(10, "Recomendaciones")
    [table] = [f for f in b.story if f.__class__.__name__ == "Table"
               and len(f._cellvalues[0]) == 3]                   # Prioridad · Medida · Hallazgos
    cell = table._cellvalues[1][1]
    width = CONTENT_W * 68 / 100 - 8
    cell.wrap(width, 10_000)
    assert len(cell.blPara.lines) < PDF_CELL_MAX_LINES
    assert "2 recomendaciones más" in cell.text
    SimpleDocTemplate(str(tmp_path / "s10.pdf")).build(b.story)     # sin LayoutError


def test_chronology_and_matrix_cells_share_the_line_budget():
    pytest.importorskip("reportlab")
    from evtx_analyzer.reporting.pdf import (CHRONO_FACT_LINES, CHRONO_MEANING_LINES,
                                             PDF_CELL_MAX_LINES, _Builder)
    assert CHRONO_FACT_LINES + CHRONO_MEANING_LINES < PDF_CELL_MAX_LINES
    b = _Builder({})
    clipped = b.fit("palabra " * 2000, (7, 14, 37, 11, 17, 14), 2, CHRONO_MEANING_LINES, 7)
    assert len(clipped) < len("palabra " * 2000)


# --- 0.5.a Seudodominios de servicio ------------------------------------------------------------

def test_service_pseudo_domains_are_not_unique_users():
    evs = [make_event(4624, i, record_id=i + 1, TargetUserName=name, TargetDomainName=dom,
                      TargetUserSid=sid, LogonType="5")
           for i, (dom, name, sid) in enumerate([
               ("NT AUTHORITY", "ANONYMOUS LOGON", "S-1-5-7"),
               ("NT SERVICE", "MSSQLSERVER", "S-1-5-80-1"),
               ("IIS APPPOOL", "DefaultAppPool", "S-1-5-82-1"),
               ("NT VIRTUAL MACHINE", "ABCD", "S-1-5-83-1"),
               ("Window Manager", "DWM-1", "S-1-5-90-0-1"),
               ("Font Driver Host", "UMFD-0", "S-1-5-96-0-0"),
               ("CORP", "ana", f"{DOM}-1100")])]
    users = unique_users(evs, SidResolver())
    assert users.names == ["CORP\\ana"]
    for dom in ("NT SERVICE", "IIS APPPOOL", "Window Manager", "Font Driver Host"):
        assert dom in UNIQUE_USERS_DEFINITION


# --- 0.5.b Canales básicos ausentes -------------------------------------------------------------

def test_missing_system_channel_says_what_is_lost():
    evs = [make_event(4720, 0, TargetUserName="eve", TargetDomainName="CORP",
                      TargetSid=f"{DOM}-1600", subject_name="CORP\\admin")]
    _, report = _report(evs)
    [collect] = [t for t in report["recommendations"]["transversal"]
                 if t["priority"] == "Adquisición"]
    assert "sin el canal System" in collect["action"]
    assert "7045" in collect["action"] and "arranques y paradas" in collect["action"]


# --- 0.5.c Contexto de Defender en la línea de tiempo ------------------------------------------

def test_defender_context_in_timeline_row_labelled():
    ev = make_event(1116, 0, channel=CH_DEFENDER, provider="Microsoft-Windows-Windows Defender",
                    **{"Threat Name": "HackTool:Win32/Mimikatz", "Detection User": "WS\\eve"})
    ev.user_sid = "S-1-5-18"
    result, report = _report([ev])
    rows = [r for r in report["timeline"]["events"] if r["event_id"] == 1116]
    # La etiqueta va en su propio campo: "user" es un dato que se exporta tal cual al CSV
    # y al JSON, y ahí una etiqueta no es una cuenta.
    assert rows and rows[0]["user"] == ""
    assert rows[0]["user_note"] == f"{rm.DETECTION_CONTEXT_LABEL}: WS\\eve"
    assert not any(n.lower().endswith("eve") for n in result.summary.users.names)
    # La vista sí la muestra; la tabla del CSV, no.
    assert f"{rm.DETECTION_CONTEXT_LABEL}: WS\\eve" in render_html(report)
    columns, csv_rows = csv_tables(report)["timeline"]
    assert "user_note" not in columns
    assert [r["user"] for r in csv_rows if r["event_id"] == 1116] == [""]


# --- 0.5.d Orígenes que no son IP ---------------------------------------------------------------

def test_non_ip_sources_out_of_ip_tables_and_declared():
    evs = [make_event(4625, i, record_id=i + 1, TargetUserName="bob", IpAddress=ip,
                      SubStatus="0xc000006a")
           for i, ip in enumerate(["LOCAL", "LOCAL", "10.0.0.5"])]
    result, report = _report(evs)
    assert set(result.summary.top_source_ips) == {"10.0.0.5"}
    assert set(result.summary.failed_by_ip) == {"10.0.0.5"}
    assert result.summary.non_ip_sources == {"LOCAL": 2}
    [line] = [x for x in report["scope"]["limitations"] if "no es una dirección IP" in x]
    assert line.startswith("2 registros") and "«LOCAL» (2)" in line


# --- 0.6 Higiene --------------------------------------------------------------------------------

def test_reference_width_follows_total_and_ties_keep_list_order():
    evs = [make_event(4720, 0, record_id=i + 1, TargetUserName=f"u{i}", TargetDomainName="CORP",
                      TargetSid=f"{DOM}-{1700 + i}", subject_name="CORP\\admin")
           for i in range(3)]
    result = ForensicAnalyzer().analyze_events(evs)
    refs = [ref for ref, _ in rm.numbered_findings(result)]
    assert all(len(r) == len("H-01") for r in refs)
    result.findings[:] = result.findings * 40              # 120 hallazgos
    refs = [ref for ref, _ in rm.numbered_findings(result)]
    assert refs[0] == "H-001" and refs[-1] == "H-120"
    chrono = rm._chronology(result, 0)
    same_time = [r["ref"] for r in chrono]
    assert same_time == sorted(same_time)                 # empate: orden de la lista
