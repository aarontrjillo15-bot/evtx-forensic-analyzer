"""Regresiones de la ronda final sobre v1.2.0: firmante neutro, modo de informe, textos
automáticos verificables, Anexo B según canales, detector 4702 y limpieza de renderizado."""

import dataclasses
import re
from datetime import timedelta
from pathlib import Path

import pytest

from evtx_analyzer.analysis.detectors import (DetectionConfig, DetectionContext, LogGapDetector,
                                              ScheduledTaskUpdateDetector, run_detectors)
from evtx_analyzer.analysis.engine import ForensicAnalyzer
from evtx_analyzer.analysis.sid_resolver import SidResolver
from evtx_analyzer.analysis.timeline import Timeline
from evtx_analyzer.core.case_manager import Case
from evtx_analyzer.core.evidence import EvidenceItem
from evtx_analyzer.core.models import EventCategory, Severity
from evtx_analyzer.reporting import ReportOptions, build_report, render_html
from evtx_analyzer.reporting.model import (CHANNEL_NOT_PRESENT, DEFAULT_ACQUISITION_MEDIUM,
                                           DEFAULT_EXPERT_TITLE, REPORT_TITLE,
                                           TECHNICAL_REPORT_TITLE, is_domain_controller)
from scenarios import T0, Scenario

FORBIDDEN_TITLE = "Estudiante de Ciberseguridad"
LATEX = re.compile(r"\$[^$\n]{1,80}\$")
ROOT = Path(__file__).resolve().parents[1]
WHEN = T0 + timedelta(days=2)


def _case() -> Case:
    case = Case(case_number="CASO-2026-0130", case_name="Neutralidad",
                investigator="Ana Analista", evidence_type="EVTX")
    case.log_action("CASO_CREADO", "Caso de prueba")
    case.evidence.append(EvidenceItem(evidence_id="EV-1", file_name="Security.evtx",
                                      source_path="/tmp/Security.evtx", file_size=1))
    return case


def _workstation_result():
    sc = Scenario(computer="WS-01")
    for i in range(6):
        sc.fail(i * 20, "administrador", "203.0.113.7")
    sc.logon(300, "administrador", "203.0.113.7", lt=10)
    sc.add(4702, 400, SubjectUserName="bob", SubjectDomainName="CORP",
           TaskName="\\Microsoft\\Windows\\Updater")
    return ForensicAnalyzer().analyze_events(sc.events)


def _dc_result():
    sc = Scenario(computer="DC01.contoso.local")
    sc.logon(0, "ana")
    sc.add(4662, 10, SubjectUserName="DC02$", SubjectDomainName="CONTOSO",
           Properties="{bf967aba-0de6-11d0-a285-00aa003049e2}")
    return ForensicAnalyzer().analyze_events(sc.events)


# --- 1. Firmante neutro --------------------------------------------------------------------

def test_signer_title_is_empty_and_editable():
    assert DEFAULT_EXPERT_TITLE == "" and ReportOptions().expert_title == ""
    assert ReportOptions.from_dict({"expert_title": "  "}).expert_title == ""
    assert ReportOptions.from_dict({"expert_title": "Analista"}).expert_title == "Analista"
    report = build_report(_case(), _workstation_result(),
                          ReportOptions(expert_title="Analista DFIR"), generated_at=WHEN)
    assert "en mi condición de Analista DFIR" in report["judicial"]["intro"]
    assert report["judicial"]["closing_formula"].endswith("firmo: Ana Analista, Analista DFIR.")


def test_forbidden_default_title_absent_from_reports_and_sources():
    report = build_report(_case(), _workstation_result(), generated_at=WHEN)
    j = report["judicial"]
    assert "en mi condición de" not in j["intro"]
    assert j["closing_formula"].endswith("firmo: Ana Analista.")
    assert FORBIDDEN_TITLE not in render_html(report)
    for folder in ("evtx_analyzer", "docs"):
        for path in (ROOT / folder).rglob("*"):
            if path.suffix in {".py", ".j2", ".md", ".txt", ".html"}:
                assert FORBIDDEN_TITLE not in path.read_text(encoding="utf-8"), path


# --- 2. Modo de informe -------------------------------------------------------------------

def test_academic_mode_omits_oath_and_uses_technical_title():
    opts = ReportOptions.from_dict({"report_mode": "académico"})
    assert opts.report_mode == "academico" and not opts.is_expert_report
    report = build_report(_case(), _workstation_result(), opts, generated_at=WHEN)
    j = report["judicial"]
    assert report["meta"]["title"] == TECHNICAL_REPORT_TITLE
    assert j["oath"] == "" and "imparcialidad" not in j["intro"] + j["closing_formula"]
    assert "UNE 197010" not in report["meta"]["norms"] and j["expert_label"] == "Analista"
    html = render_html(report)
    assert "Declaración de imparcialidad" not in html and TECHNICAL_REPORT_TITLE in html
    assert "Informe Técnico Pericial" not in j["intro"]


def test_expert_mode_keeps_oath_by_default():
    report = build_report(_case(), _workstation_result(), generated_at=WHEN)
    assert report["meta"]["title"] == REPORT_TITLE and report["meta"]["report_mode"] == "pericial"
    assert "imparcialidad" in report["judicial"]["oath"]
    assert ReportOptions.from_dict({"report_mode": "otro"}).report_mode == "pericial"


# --- 3. Textos automáticos verificables ----------------------------------------------------

def test_integrity_and_acquisition_texts_make_no_unverifiable_origin_claims():
    report = build_report(_case(), _workstation_result(), generated_at=WHEN)
    acq = report["sources"]["acquisition"]
    assert DEFAULT_ACQUISITION_MEDIUM in acq
    assert "extraíble" not in acq and "asegurado" not in acq
    assert "desde el momento de su ingesta en la herramienta (verificación PRE/POST)" in acq
    assert "hashes calculados en el origen" in acq
    assert report["background"]["acquisition_medium"] == DEFAULT_ACQUISITION_MEDIUM
    integrity = next(i for i in report["conclusions"]["items"]
                     if i["proposition"].startswith("¿Las evidencias digitales"))
    text = integrity["proposition"] + " " + integrity["basis"]
    assert "desde su registro" not in text and "ingesta" in integrity["proposition"]
    custom = build_report(_case(), _workstation_result(),
                          ReportOptions(acquisition_medium="copias entregadas por el SOC"),
                          generated_at=WHEN)
    assert "copias entregadas por el SOC" in custom["sources"]["acquisition"]


def test_integrity_answer_qualifies_scope_when_intact():
    from evtx_analyzer.reporting.model import _answer
    integrity = {"all_intact": True, "items": [{"file_name": "Security.evtx"}]}
    verdict, basis, _ = _answer("integrity", _case(), _workstation_result(), integrity, {}, [])
    assert verdict == "SÍ"
    assert basis.startswith("Desde el momento de su ingesta en la herramienta (verificación "
                            "PRE/POST)")
    assert "No se garantiza la integridad previa a la adquisición" in basis


def test_scope_lists_domain_controller_only_when_evidence_is_not_from_a_dc():
    ws, dc = _workstation_result(), _dc_result()
    assert not is_domain_controller(ws) and is_domain_controller(dc)
    lim_ws = " ".join(build_report(_case(), ws, generated_at=WHEN)["scope"]["limitations"])
    lim_dc = " ".join(build_report(_case(), dc, generated_at=WHEN)["scope"]["limitations"])
    assert "controlador de dominio" in lim_ws
    assert "controlador de dominio" not in lim_dc


def test_annex_b_marks_catalog_channels_absent_from_evidence():
    report = build_report(_case(), _workstation_result(), generated_at=WHEN)
    rows = {r["event_id"]: r for r in report["annexes"]["catalog"]}
    for eid in (104, 7045):
        assert rows[eid]["applicable"] is False and rows[eid]["count"] == CHANNEL_NOT_PRESENT
    assert rows[4625]["applicable"] is True and rows[4625]["count"] == 6
    assert CHANNEL_NOT_PRESENT in render_html(report)


def test_methodology_reports_parser_version_and_independent_validation():
    m = build_report(_case(), _workstation_result(), generated_at=WHEN)["methodology"]
    assert m["parser_version"] and f"python-evtx {m['parser_version']}" in m["validation"]
    assert "EvtxECmd" in m["validation"] and "Chainsaw" in m["validation"]


# --- 4. Detectores y atribución -----------------------------------------------------------

def _ctx(sc):
    tl = Timeline(sc.events)
    return DetectionContext(tl, SidResolver(tl), DetectionConfig(), True)


def test_4702_scheduled_task_update_finding():
    sc = Scenario()
    for i in range(2):
        sc.add(4702, i, SubjectUserName="bob", SubjectDomainName="CORP",
               TaskName="\\Updater")
    sc.add(4702, 5, SubjectUserName="eve", SubjectDomainName="CORP", TaskName="\\Updater")
    found = ScheduledTaskUpdateDetector().detect(_ctx(sc))
    assert len(found) == 2 and {f.rule_id for f in found} == {"PE-003"}
    bob = next(f for f in found if f.affected_users == ["CORP\\bob"])
    assert bob.severity is Severity.MEDIUM and bob.category is EventCategory.PERSISTENCE
    assert bob.mitre_attack == "T1053.005 - Scheduled Task/Job: Scheduled Task"
    assert bob.event_count == 2 and bob.extra["task"] == "\\Updater"
    assert "PE-003" in {f.rule_id for f in run_detectors(_ctx(sc))}


def test_af002_and_af003_have_no_affected_users():
    sc = Scenario()
    sc.logon(0, "bob")
    sc._rid += 5                                       # salto de EventRecordID
    sc.add(4624, timedelta(days=5).total_seconds(), SubjectUserName="SYSTEM",
           TargetUserName="bob", LogonType=2)
    found = {f.rule_id: f for f in LogGapDetector().detect(_ctx(sc))}
    assert set(found) == {"AF-002", "AF-003"}
    assert found["AF-002"].affected_users == [] and found["AF-003"].affected_users == []
    report = build_report(_case(), ForensicAnalyzer().analyze_events(sc.events),
                          generated_at=WHEN)
    rows = [f for f in report["analysis"]["findings"] if f["rule_id"] in ("AF-002", "AF-003")]
    assert rows and all(r["actor"] == "No aplicable" for r in rows)


# --- 5. Renderizado sin restos de LaTeX ----------------------------------------------------

@pytest.mark.parametrize("mode", ["pericial", "academico"])
def test_generated_html_and_pdf_have_no_latex(tmp_path, mode):
    pytest.importorskip("reportlab")
    pypdf = pytest.importorskip("pypdf")
    from evtx_analyzer.reporting import export_pdf
    report = build_report(_case(), _workstation_result(), ReportOptions(report_mode=mode),
                          generated_at=WHEN)
    html = render_html(report)
    body = re.sub(r"<(style|script)\b.*?</\1>", "", html, flags=re.S)
    assert not LATEX.search(body)
    pdf = export_pdf(report, tmp_path / "informe.pdf").path
    text = "\n".join(p.extract_text() for p in pypdf.PdfReader(str(pdf)).pages)
    assert not LATEX.search(text)
    assert "curityAuditing" not in text.replace("\n", "")


def test_pdf_cells_break_long_words_at_their_hyphens():
    pytest.importorskip("reportlab")
    from reportlab.platypus import Paragraph
    from evtx_analyzer.reporting.pdf import _Styles
    p = Paragraph("Microsoft-Windows-Security-Auditing", _Styles().small)
    p.wrap(45, 1000)
    lines = ["".join(w if isinstance(w, str) else getattr(w, "text", "") for w in line[1])
             if isinstance(line, tuple) else "".join(getattr(f, "text", "") for f in line.words)
             for line in p.blPara.lines]
    assert len(lines) > 1 and all(l.endswith("-") for l in lines[:-1]), lines


def test_report_options_roundtrip_keeps_new_fields():
    opts = ReportOptions(report_mode="academico", acquisition_medium="x", expert_title="y")
    clone = ReportOptions.from_dict(opts.to_dict())
    assert dataclasses.asdict(clone) == dataclasses.asdict(opts)
