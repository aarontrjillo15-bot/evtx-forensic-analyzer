"""Etapa 6: informe pericial construido a partir de evidencias reales y escenarios sintéticos."""

import csv
import json
import re
from pathlib import Path

import pytest

from evtx_analyzer.analysis.engine import ForensicAnalyzer
from evtx_analyzer.core.case_manager import Case
from evtx_analyzer.core.models import Severity
from evtx_analyzer.gui.controller import AppController
from evtx_analyzer.reporting import (SECTIONS, build_report, export_csv, export_html,
                                     export_json, export_pdf, generate_reports, render_html)
from evtx_analyzer.reporting.model import parse_mitre
from scenarios import Scenario

FIX = Path(__file__).parent / "fixtures"


@pytest.fixture(scope="module")
def analyzed(tmp_path_factory):
    """Caso real: Security + System de muestra, analizado de punta a punta."""
    ctl = AppController(tmp_path_factory.mktemp("cases"))
    ctl.create_case({"case_number": "CASO-2026-0100", "case_name": "Informe de prueba",
                     "investigator": "Perito de Prueba", "organization": "UTP",
                     "analysis_date": "2026-11-28"})
    for name in ("sample_security.evtx", "sample_system.evtx"):
        ctl.add_evidence(str(FIX / name))
    ctl.analyze()
    return ctl


@pytest.fixture(scope="module")
def report(analyzed):
    return build_report(analyzed.case, analyzed.result)


def test_report_has_the_ten_mandatory_sections(report):
    numbers = [s["number"] for s in report["meta"]["sections"]]
    assert numbers == list(range(1, 11))
    for key, _, _ in SECTIONS:
        assert key in report, key


def test_case_and_custody_section(report):
    s1 = report["case"]
    assert s1["case_number"] == "CASO-2026-0100"
    assert s1["custody_chain_ok"] and s1["preserved"]
    assert [e["sequence"] for e in s1["custody"]] == list(range(1, len(s1["custody"]) + 1))


def test_evidence_and_integrity_sections(report):
    assert {e["file_name"] for e in report["evidence"]} == {"sample_security.evtx",
                                                            "sample_system.evtx"}
    assert all(e["evtx_version"] == "3.1" for e in report["evidence"])
    integ = report["integrity"]
    assert integ["all_intact"]
    for item in integ["items"]:
        assert [r["algorithm"] for r in item["rows"]] == ["MD5", "SHA-1", "SHA-256"]
        for r in item["rows"]:
            assert r["match"] is True and r["pre"] == r["post"] and r["pre"]


def test_executive_findings_and_timeline_sections(analyzed, report):
    res = analyzed.result
    assert report["executive"]["risk_level"] == res.summary.max_severity.name == "CRITICAL"
    assert len(report["executive"]["kpis"]) == 4 and report["executive"]["narrative"]
    items = report["findings"]["items"]
    assert len(items) == len(res.findings)
    psexec = next(f for f in items if f["title"].endswith("PsExec"))
    assert [t["id"] for t in psexec["mitre"]] == ["T1543.003", "T1569.002"]
    assert psexec["mitre"][0]["url"] == "https://attack.mitre.org/techniques/T1543/003/"
    tl = report["timeline"]["events"]
    assert tl and all(Severity[e["severity"]] >= Severity.HIGH for e in tl)
    assert [e["timestamp_iso"] for e in tl] == sorted(e["timestamp_iso"] for e in tl)
    assert not any(e["user"].startswith("S-1-5-21") for e in tl if e["event_id"] == 4732)


def test_authentication_and_conclusions(report):
    auth = report["authentication"]
    assert auth["successful"] == 583
    assert sum(t["count"] for t in auth["logon_types"]) > 0
    assert any(r["account"].endswith("fsir") for r in auth["flagged_accounts"])
    recs = report["conclusions"]["recommendations"]
    assert recs[0]["priority"] == "Inmediata"
    assert any(r["priority"] == "Legal" for r in recs)


def test_html_export(report, tmp_path):
    out = export_html(report, tmp_path / "informe.html")
    html = out.path.read_text(encoding="utf-8")
    for n in range(1, 11):
        assert f'id="sec-{n}"' in html
    assert "CASO-2026-0100" in html and "@media print" in html and "{{" not in html
    assert len(out.sha256) == 64 and out.size == out.path.stat().st_size


def test_json_export_round_trip(report, tmp_path):
    out = export_json(report, tmp_path / "informe.json")
    data = json.loads(out.path.read_text(encoding="utf-8"))
    assert data["meta"]["case_number"] == "CASO-2026-0100"
    assert len(data["findings"]["items"]) == len(report["findings"]["items"])


def test_csv_export(report, tmp_path):
    files = export_csv(report, tmp_path / "informe.csv")
    names = {f.path.name for f in files}
    assert {"informe_hallazgos.csv", "informe_timeline.csv", "informe_integridad.csv",
            "informe_evidencias.csv", "informe_custodia.csv", "informe_cuentas.csv"} == names
    with (tmp_path / "informe_hallazgos.csv").open(encoding="utf-8-sig") as fh:
        rows = list(csv.DictReader(fh, delimiter=";"))
    assert len(rows) == len(report["findings"]["items"])
    with (tmp_path / "informe_integridad.csv").open(encoding="utf-8-sig") as fh:
        assert {r["match"] for r in csv.DictReader(fh, delimiter=";")} == {"SI"}


def test_pdf_export(report, tmp_path):
    out = export_pdf(report, tmp_path / "informe.pdf")
    data = out.path.read_bytes()
    assert data.startswith(b"%PDF")
    assert len(re.findall(rb"/Type /Page\b", data)) >= 11  # portada + índice + 10 secciones


def test_generate_reports_validates_formats(report, tmp_path):
    files = generate_reports(report, tmp_path, "rep", ["html", "json"])
    assert [f.format for f in files] == ["html", "json"]
    with pytest.raises(ValueError):
        generate_reports(report, tmp_path, "rep", ["docx"])


def test_controller_logs_reports_in_custody_chain(analyzed, tmp_path):
    files = analyzed.generate_report(["html", "pdf"], str(tmp_path), "Informe_prueba")
    entries = [e for e in analyzed.case.custody_log if e.action == "INFORME_GENERADO"]
    assert len(entries) == len(files) == 2
    assert all(f.sha256 in e.details for f, e in zip(files, entries))
    assert analyzed.case.verify_custody_chain()[0]
    preview = analyzed.preview_report()
    assert preview.exists() and preview.suffix == ".html"


def test_controller_rejects_bad_basename(analyzed, tmp_path):
    with pytest.raises(ValueError):
        analyzed.generate_report(["html"], str(tmp_path), "a/b")
    with pytest.raises(ValueError):
        analyzed.generate_report([], str(tmp_path), "ok")


def _synthetic_report():
    sc = Scenario()
    sc.logon(0, "<script>alert(1)</script>", ip="10.0.0.9", lt=10, lid="0x77")
    sc.add(1102, 60, SubjectUserName="intruso", SubjectDomainName="CORP")
    result = ForensicAnalyzer().analyze_events(sc.events)
    case = Case(case_number="CASO-2026-0200", case_name="Sintético", investigator="Perito")
    return build_report(case, result)


def test_antiforensics_section_detects_log_clear():
    rep = _synthetic_report()
    af = rep["antiforensics"]
    assert af["log_clears"] == 1
    assert af["tampering_events"][0]["event_id"] == 1102
    assert "borrado" in af["verdict"]
    assert not rep["integrity"]["all_intact"]  # sin evidencias no hay integridad demostrada


def test_html_escapes_untrusted_event_data():
    html = render_html(_synthetic_report())
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html


def test_parse_mitre_handles_multiple_and_empty():
    assert parse_mitre("") == []
    assert [t["id"] for t in parse_mitre("T1110 - Brute Force / T1078 - Valid Accounts")] == \
        ["T1110", "T1078"]
