"""Informe pericial (estructura UNE 197010) a partir de evidencias reales y escenarios sintéticos."""

import csv
import json
import re
from datetime import datetime, timezone
from pathlib import Path

import pytest

from evtx_analyzer.analysis.engine import ForensicAnalyzer
from evtx_analyzer.core.case_manager import Case
from evtx_analyzer.core.models import Severity
from evtx_analyzer.gui.controller import AppController
from evtx_analyzer.reporting import (SECTIONS, ReportOptions, build_report, export_csv,
                                     export_html, export_json, export_pdf, generate_reports,
                                     render_html)
from evtx_analyzer.reporting.model import fmt_local, fmt_long_date, parse_mitre, utc_label
from scenarios import Scenario

FIX = Path(__file__).parent / "fixtures"
WHEN = datetime(2026, 11, 28, 15, 0, tzinfo=timezone.utc)
EXPECTED_TITLES = [
    "Resumen ejecutivo", "Objeto del peritaje y proposiciones de la prueba",
    "Alcance y limitaciones", "Antecedentes del caso",
    "Fuentes de información y cadena de custodia", "Metodología y entorno técnico",
    "Análisis forense detallado y hallazgos", "Línea de tiempo forense",
    "Conclusiones periciales", "Recomendaciones de seguridad y mitigación",
    "Anexos y glosario técnico",
]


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
    """Encargo con autoridad, expediente y localidad indicados."""
    opts = ReportOptions(authority="Juzgado Segundo Penal", salutation="E. S. D.",
                         expediente="EXP-2026-0451", requester="Fiscalía Regional",
                         locality="Ciudad Ejemplo", expert_id="8-123-456")
    return build_report(analyzed.case, analyzed.result, opts, generated_at=WHEN)


@pytest.fixture(scope="module")
def neutral(analyzed):
    """Sin datos judiciales: encabezado pericial técnico universal."""
    return build_report(analyzed.case, analyzed.result, ReportOptions(), generated_at=WHEN)


def test_report_follows_une_197010_structure(report):
    sections = report["meta"]["sections"]
    assert [s["number"] for s in sections] == list(range(1, 12))
    assert [s["title"] for s in sections] == EXPECTED_TITLES
    for key, _, _ in SECTIONS:
        assert key in report, key
    # 4.1: el código identifica la emisión, así que lleva su instante.
    assert report["meta"]["report_code"] == "ITP-CASO-2026-0100-20261128-1500"


def test_judicial_header_uses_given_authority_and_locality(report):
    j = report["judicial"]
    assert j["expediente"] == "EXP-2026-0451" and j["requester"] == "Fiscalía Regional"
    assert j["authority"] == "Juzgado Segundo Penal" and j["salutation"] == "E. S. D."
    assert j["intro"].startswith("Yo, Perito de Prueba")
    assert "comparezco ante Juzgado Segundo Penal" in j["intro"]
    assert "juramento" in j["oath"] and "imparcialidad" in j["oath"]
    assert j["closing_formula"] == (
        "Esta es mi fiel y técnica Información Pericial, que someto al más ilustrado dictamen "
        "de la Autoridad Competente en Ciudad Ejemplo, a los 28 días del mes de noviembre de "
        "2026, y para que conste, firmo: Perito de Prueba.")
    sig = report["conclusions"]["signature"]
    assert sig["id"] == "8-123-456" and sig["locality"] == "Ciudad Ejemplo"


def test_neutral_header_without_judicial_data(neutral):
    j = neutral["judicial"]
    assert j["authority"] == j["salutation"] == j["expediente"] == j["locality"] == ""
    assert "emito el presente Informe Técnico Pericial" in j["intro"]
    assert "Autoridad Competente en" not in j["closing_formula"]
    assert j["closing_formula"].startswith("Este es mi fiel y técnico Informe Pericial, emitido "
                                           "a los 28 días del mes de noviembre de 2026")
    assert neutral["conclusions"]["signature"]["locality"] == ""


def test_templates_have_no_jurisdiction_hardcoded(neutral, tmp_path):
    html = render_html(neutral)
    pdf_text = export_pdf(neutral, tmp_path / "n.pdf").path.read_bytes()
    for word in ("Panamá", "Penonomé", "Ministerio Público", "Fiscalía", "E. S. D."):
        assert word not in html, word
    assert b"Penonom" not in pdf_text
    assert "Expediente" not in html.split("<main")[0]  # sin expediente: no aparece en el @page
    root = Path(__file__).parents[1] / "evtx_analyzer" / "reporting"
    for src in (root / "templates" / "informe.html.j2", root / "pdf.py", root / "model.py"):
        text = src.read_text(encoding="utf-8")
        assert "Panam" not in text and "Penonom" not in text, src.name


def test_case_judicial_fields_feed_the_report(tmp_path):
    ctl = AppController(tmp_path / "cases")
    ctl.create_case({"case_number": "CASO-2026-0101", "case_name": "Datos del encargo",
                     "investigator": "Perito", "authority": "Tribunal X",
                     "case_reference": "CAUSA-9", "locality": "Villa Y"})
    ctl.add_evidence(str(FIX / "sample_system.evtx"))
    ctl.analyze()
    reloaded = ctl.manager.load("CASO-2026-0101")
    assert (reloaded.authority, reloaded.case_reference, reloaded.locality) == \
        ("Tribunal X", "CAUSA-9", "Villa Y")
    opts = ctl.report_options()
    assert (opts.authority, opts.expediente, opts.locality) == ("Tribunal X", "CAUSA-9", "Villa Y")
    j = ctl.build_report()["judicial"]
    assert "Villa Y" in j["closing_formula"] and j["expediente"] == "CAUSA-9"
    ctl.save_report_options(ReportOptions(locality=""))   # vaciar en el modal sincroniza el caso
    assert ctl.case.locality == "" and ctl.case.authority == ""
    assert "Autoridad Competente en" not in ctl.build_report()["judicial"]["closing_formula"]


def test_report_options_round_trip_and_unknown_keys():
    opts = ReportOptions.from_dict({"expediente": " X-1 ", "city": "Lugar", "bogus": 1,
                                    "utc_offset": "2", "propositions": ["integrity", "nope"]})
    assert opts.expediente == "X-1" and opts.locality == "Lugar" and opts.utc_offset == 2
    assert opts.propositions == ["integrity"]
    assert ReportOptions.from_dict(opts.to_dict()) == opts
    assert ReportOptions.from_dict({"utc_offset": "abc"}).utc_offset is None
    defaults = ReportOptions.from_dict(None)
    assert defaults.propositions and defaults.authority == defaults.locality == ""


def test_local_time_is_configurable(analyzed):
    rep = build_report(analyzed.case, analyzed.result, ReportOptions(utc_offset=1),
                       generated_at=WHEN)
    assert rep["timeline"]["utc_label"] == "UTC+1"
    assert rep["timeline"]["events"][0]["local"].endswith("(UTC+1)")
    assert utc_label(0) == "UTC" and utc_label(-5) == "UTC-5"


def test_dates_long_format_and_local_time():
    assert fmt_long_date(WHEN) == "28 días del mes de noviembre de 2026"
    assert fmt_long_date(datetime(2026, 12, 1)) == "1 día del mes de diciembre de 2026"
    assert fmt_local(WHEN, -5).startswith("2026-11-28 10:00:00")


def test_sources_custody_and_integrity(report):
    src = report["sources"]
    assert {e["file_name"] for e in src["evidence"]} == {"sample_security.evtx",
                                                         "sample_system.evtx"}
    assert all(e["evtx_version"] == "3.1" for e in src["evidence"])
    assert src["integrity"]["all_intact"]
    for item in src["integrity"]["items"]:
        assert [r["algorithm"] for r in item["rows"]] == ["MD5", "SHA-1", "SHA-256"]
        for r in item["rows"]:
            assert r["match"] is True and r["pre"] == r["post"] and r["pre"]
    cu = src["custody"]
    assert cu["custody_chain_ok"] and cu["preserved"]
    assert [e["sequence"] for e in cu["custody"]] == list(range(1, len(cu["custody"]) + 1))


def test_methodology_lists_methods_tools_and_standards(report):
    m = report["methodology"]
    names = " ".join(x["name"] for x in m["methods"]).lower()
    assert "deductivo" in names and "analítico" in names
    assert any(l["name"] == "python-evtx" and l["version"] for l in m["libraries"])
    assert any("UNE 197010" in r for r in m["references"])
    assert any("27037" in r for r in m["references"])


def test_analysis_findings_artifacts_and_active_user(analyzed, report):
    an = report["analysis"]
    assert len(an["findings"]) == len(analyzed.result.findings)
    psexec = next(f for f in an["findings"] if f["title"].endswith("PsExec"))
    assert [t["id"] for t in psexec["mitre"]] == ["T1543.003", "T1569.002"]
    assert psexec["mitre"][0]["url"] == "https://attack.mitre.org/techniques/T1543/003/"
    assert {c["name"] for c in an["artifacts"]} and all(c["results"] for c in an["artifacts"])
    assert an["active_users"]
    assert all(Severity[u["severity"]] >= Severity.HIGH for u in an["active_users"])
    assert any("fsir" in u["actor"] for u in an["active_users"])
    assert an["authentication"]["successful"] == 583


def test_executive_chronology_puts_facts_in_order(report):
    chrono = report["executive"]["chronology"]
    assert chrono and [c["utc"] for c in chrono] == sorted(c["utc"] for c in chrono)
    for c in chrono:
        assert c["ref"].startswith("H-") and c["meaning"] and c["record_ids"]
        assert c["local"].endswith("(UTC-5)") and c["actor"]
    assert any(c["fact"].endswith("PsExec") and "T1569.002" in c["mitre"] for c in chrono)


def test_findings_matrix_explains_meaning_actor_and_backing(report):
    for f in report["analysis"]["findings"]:
        assert f["ref"].startswith("H-") and f["impact"] and f["actor"] and f["event_ids"]
        assert "EventRecordID" in f["reproduce"] and f["rule_id"] in f["reproduce"]
    fsir = next(f for f in report["analysis"]["findings"] if f["rule_id"] == "AC-001"
                and f["title"].endswith("fsir"))
    assert "SYSTEM" in fsir["actor"] and "4720" in fsir["event_ids"]


def test_timeline_has_utc_and_local_time(report):
    tl = report["timeline"]
    assert tl["utc_offset"] == -5 and tl["utc_label"] == "UTC-5" and tl["events"]
    backed = {r for f in report["analysis"]["findings"] for r in f["record_ids"]}
    assert all(Severity[e["severity"]] >= Severity.HIGH or e["findings"] for e in tl["events"])
    assert any(e["findings"] and e["record_id"] in backed for e in tl["events"])
    assert [e["timestamp_iso"] for e in tl["events"]] == sorted(e["timestamp_iso"]
                                                                for e in tl["events"])
    first = tl["events"][0]
    assert "(UTC-5)" in first["local"] and first["local"][:19] != first["timestamp"][:19]
    assert not any(e["user"].startswith("S-1-5-21") for e in tl["events"]
                   if e["event_id"] == 4732)


def test_conclusions_answer_each_proposition_categorically(report):
    c = report["conclusions"]
    items = c["items"]
    assert [i["ordinal"] for i in items] == ["PRIMERA", "SEGUNDA", "TERCERA", "CUARTA",
                                             "QUINTA", "SEXTA"]
    assert all(i["verdict"] in {"SÍ", "NO", "NO CONSTA", "INDICIOS", "NO APLICA"}
               for i in items[:5])
    verdicts = [i["verdict"] for i in items]
    assert verdicts[:5] == ["SÍ", "SÍ", "SÍ", "NO", "NO"]
    # Proposición 6: lista real de cuentas, no un "SÍ" genérico. Bloque 3a (3.5): el
    # veredicto es «IDENTIFICADAS» (conjunto cerrado) y las cuentas abren el fundamento.
    lead = items[5]["basis"].split(". Hechos de severidad")[0]
    assert verdicts[5] == "IDENTIFICADAS" and "fsir" in lead and "archir" in lead
    assert not any(i["basis"][:1].islower() for i in items)
    assert c["opening"].startswith("Conforme a los resultados")
    assert len(report["object"]["propositions"]) == len(items)


def test_recommendations_and_annexes(report):
    recs = report["recommendations"]["items"]
    # Las muestras terminan en 2017: incidente histórico (> 90 días) -> auditoría retrospectiva
    # en lugar de aislamiento inmediato (v1.2.0).
    # Bloque 2 (2.6): una recomendación por familia; la retrospectiva va en la nota.
    assert report["recommendations"]["historical"] is True
    # Lote de cierre B2 (8): el aviso histórico va en su propia nota (la única alerta).
    assert "auditoría retrospectiva" in report["recommendations"]["historical_note"]
    assert recs and recs[0]["priority"] == "Alta"
    assert not any(r["priority"] == "Inmediata" for r in recs)
    ax = report["annexes"]
    assert {g["term"] for g in ax["glossary"]} >= {"EVTX", "Cadena de custodia"}
    assert any(e["event_id"] == 4624 and e["count"] == 583 for e in ax["catalog"])


def test_html_export(report, tmp_path):
    out = export_html(report, tmp_path / "informe.html")
    html = out.path.read_text(encoding="utf-8")
    for n in range(1, 12):
        assert f'id="sec-{n}"' in html
    assert "EXP-2026-0451" in html and "ITP-CASO-2026-0100" in html
    assert "E. S. D." in html and "comparezco ante Juzgado Segundo Penal" in html
    assert "Esta es mi fiel y técnica Información Pericial" in html
    assert "Cronología esencial de los hechos" in html and "Reproducción" in html
    assert 'counter(page) " de " counter(pages)' in html and "@media print" in html
    assert "{{" not in html and "Fase" not in html.replace("Fase NIST", "")
    assert len(out.sha256) == 64 and out.size == out.path.stat().st_size
    # 6.2: solo la tabla de fases NIST, sin la lista numerada que repetía lo mismo.
    s62 = html.split("6.2 Procedimiento (NIST SP 800-86)")[1].split("6.3 Entorno técnico")[0]
    assert "Fase NIST" in s62 and "<ol>" not in s62 and "<li>" not in s62
    pdf_src = (Path(__file__).parents[1] / "evtx_analyzer" / "reporting" / "pdf.py").read_text(
        encoding="utf-8")
    assert 'm["procedure"]' not in pdf_src
    # Logo de la herramienta incrustado (HTML autocontenido), pero fuera del JSON del informe.
    assert '<img class="logo" src="data:image/png;base64,' in html
    assert "base64" not in json.dumps(report, default=str)


def test_json_export_round_trip(report, tmp_path):
    out = export_json(report, tmp_path / "informe.json")
    data = json.loads(out.path.read_text(encoding="utf-8"))
    assert data["meta"]["case_number"] == "CASO-2026-0100"
    assert data["judicial"]["expediente"] == "EXP-2026-0451"
    assert data["executive"]["chronology"]
    assert len(data["analysis"]["findings"]) == len(report["analysis"]["findings"])


def test_csv_export(report, tmp_path):
    files = export_csv(report, tmp_path / "informe.csv")
    names = {f.path.name for f in files}
    assert {f"informe_{n}.csv" for n in ("hallazgos", "timeline", "integridad", "evidencias",
                                          "custodia", "cuentas", "usuario_activo",
                                          "conclusiones",
                                          "tramos",      # A″3: CSV de tramos
                                          "manifiesto")} == names   # procedencia y hashes
    with (tmp_path / "informe_hallazgos.csv").open(encoding="utf-8-sig") as fh:
        rows = list(csv.DictReader(fh, delimiter=";"))
    assert len(rows) == len(report["analysis"]["findings"])
    with (tmp_path / "informe_integridad.csv").open(encoding="utf-8-sig") as fh:
        assert {r["match"] for r in csv.DictReader(fh, delimiter=";")} == {"SI"}
    with (tmp_path / "informe_conclusiones.csv").open(encoding="utf-8-sig") as fh:
        assert [r["ordinal"] for r in csv.DictReader(fh, delimiter=";")][0] == "PRIMERA"


def test_pdf_export(report, tmp_path):
    out = export_pdf(report, tmp_path / "informe.pdf")
    data = out.path.read_bytes()
    assert data.startswith(b"%PDF")
    # portada judicial + índice + 11 secciones (cada una inicia página)
    assert len(re.findall(rb"/Type /Page\b", data)) >= 13


def test_generate_reports_validates_formats(report, tmp_path):
    files = generate_reports(report, tmp_path, "rep", ["html", "json"])
    assert [f.format for f in files] == ["html", "json"]
    with pytest.raises(ValueError):
        generate_reports(report, tmp_path, "rep", ["docx"])


def test_controller_logs_reports_and_persists_options(analyzed, tmp_path):
    opts = ReportOptions(expediente="EXP-9", requester="Unidad de Delitos Informáticos")
    files = analyzed.generate_report(["html", "pdf"], str(tmp_path), "Informe_prueba",
                                     options=opts)
    entries = [e for e in analyzed.case.custody_log if e.action == "INFORME_GENERADO"]
    assert len(entries) == len(files) == 2
    assert all(f.sha256 in e.details for f, e in zip(files, entries))
    assert analyzed.case.verify_custody_chain()[0]
    assert analyzed.report_options().expediente == "EXP-9"
    assert "Unidad de Delitos Informáticos" in (tmp_path / "Informe_prueba.html").read_text("utf-8")
    preview = analyzed.preview_report()
    assert preview.exists() and preview.suffix == ".html"
    assert "EXP-9" in preview.read_text(encoding="utf-8")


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


def test_antiforensics_and_tampering_conclusion():
    rep = _synthetic_report()
    af = rep["analysis"]["antiforensics"]
    assert af["log_clears"] == 1
    assert af["tampering_events"][0]["event_id"] == 1102
    assert "borrado" in af["verdict"]
    assert not rep["sources"]["integrity"]["all_intact"]  # sin evidencias no hay integridad
    by_key = {p["key"]: c for p, c in zip(rep["object"]["propositions"],
                                          rep["conclusions"]["items"])}
    assert by_key["tampering"]["verdict"] == "SÍ"
    assert by_key["integrity"]["verdict"] != "SÍ"


def test_html_and_pdf_escape_untrusted_event_data(tmp_path):
    rep = _synthetic_report()
    html = render_html(rep)
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html
    assert export_pdf(rep, tmp_path / "x.pdf").path.read_bytes().startswith(b"%PDF")


def test_parse_mitre_handles_multiple_and_empty():
    assert parse_mitre("") == []
    assert [t["id"] for t in parse_mitre("T1110 - Brute Force / T1078 - Valid Accounts")] == \
        ["T1110", "T1078"]


def test_kpi_unique_users_matches_identified_accounts(analyzed, report):
    accounts = analyzed.result.summary.accounts
    kpi = next(k for k in report["executive"]["kpis"] if k["label"] == "Usuarios únicos")
    assert kpi["value"] == str(len(accounts)) and accounts
    assert not any(a.endswith("$") or a.upper().startswith("S-1-") for a in accounts)


def test_os_not_recorded_and_pdf_text_is_clean(report, tmp_path):
    from pypdf import PdfReader
    assert all(s["os"] for s in report["background"]["systems"])
    path = export_pdf(report, tmp_path / "limpio.pdf").path
    text = " ".join(p.extract_text() for p in PdfReader(str(path)).pages)
    if not report["background"]["systems"][0]["os"].startswith("Windows"):
        assert "No registrado en el EVTX" in text
    assert "$(" not in text and ")$" not in text
    assert "(PRE = POST)" in text


def test_limitations_omit_domain_controller_for_dc_evidence():
    sc = Scenario()
    sc.logon(0, "ana")
    sc.add(4794, 60, SubjectUserName="admin", SubjectDomainName="CORP")
    result = ForensicAnalyzer().analyze_events(sc.events)
    rep = build_report(Case(case_number="CASO-2026-0300", case_name="DC", investigator="P"),
                       result)
    assert not any("controlador de dominio" in t for t in rep["scope"]["limitations"])
    assert not any("controlador de dominio" in r["action"]
                   for r in rep["recommendations"]["items"])
    plain = _synthetic_report()
    assert any("controlador de dominio" in t for t in plain["scope"]["limitations"])
