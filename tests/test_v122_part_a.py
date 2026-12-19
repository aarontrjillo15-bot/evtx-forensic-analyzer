"""Regresiones de la Parte A (cierre de §1.1 y §1.2, v1.2.2). Todo en memoria."""

from __future__ import annotations

import re
from collections import Counter
from datetime import datetime, timezone

import pytest

from evtx_analyzer.analysis import detectors as det
from evtx_analyzer.analysis import record_gaps
from evtx_analyzer.analysis.contamination import GAP_INVARIANT_BROKEN, RECORD_COUNT_MISMATCH
from evtx_analyzer.analysis.detectors import (DetectionConfig, DetectionContext, LogGapDetector,
                                              make_finding)
from evtx_analyzer.analysis.engine import ForensicAnalyzer
from evtx_analyzer.analysis.record_gaps import GAP_ANNEX_REFERENCE, RecordGapReport
from evtx_analyzer.reporting.model import GAP_ANNEX_ID   # A′11: la constante vive en reporting
from evtx_analyzer.analysis.sid_resolver import SidResolver
from evtx_analyzer.analysis.stats import severity_breakdown
from evtx_analyzer.analysis.timeline import Timeline
from evtx_analyzer.core import interpretation
from evtx_analyzer.core.case_manager import Case
from evtx_analyzer.core.evidence import EvidenceItem
from evtx_analyzer.core.interpretation import interpret, is_system_account
from evtx_analyzer.core.models import EventCategory, Severity
from evtx_analyzer.parser.evtx_reader import ParseStats
from evtx_analyzer.reporting import build_report, render_html
from factories import iter_ids, make_event, make_sequence

WHEN = datetime(2026, 12, 17, 12, 0, tzinfo=timezone.utc)
GUID = "{{0CCE92{}-69AE-11D9-BED3-505054503030}}"


def case() -> Case:
    c = Case(case_number="C-A", case_name="Parte A", investigator="Ana", evidence_type="EVTX")
    c.log_action("CASO_CREADO", "prueba")
    c.evidence.append(EvidenceItem(evidence_id="EV-1", file_name="Security.evtx",
                                   source_path="Security.evtx", file_size=1))
    return c


def ctx(events, **kw) -> DetectionContext:
    tl = Timeline(events)
    return DetectionContext(tl, SidResolver(tl), DetectionConfig(), True, **kw)


def pdf_text(report, tmp_path) -> str:
    pytest.importorskip("reportlab")
    pypdf = pytest.importorskip("pypdf")
    from evtx_analyzer.reporting import export_pdf
    pdf = export_pdf(report, tmp_path / "informe.pdf").path
    return "\n".join(p.extract_text() for p in pypdf.PdfReader(str(pdf)).pages)


def html_text(report) -> str:
    html = render_html(report)
    body = re.sub(r"<(style|script)\b.*?</\1>", "", html, flags=re.S)
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", body))


def flat(text: str) -> str:
    return re.sub(r"\s+", " ", text)


class _Fixed(det.Detector):
    """Detector de prueba que devuelve hallazgos fabricados a mano."""

    rule_id = "TEST"

    def __init__(self, findings):
        self._f = findings

    def detect(self, ctx):
        return list(self._f)


def _hand_made(*specs):
    out = []
    for i, (sev, cat) in enumerate(specs, 1):
        ev = make_event(4624, i, record_id=i)
        out.append(make_finding(f"T-{i:03d}", f"Hallazgo {i}", "Descripción.", sev, cat, [ev]))
    return out


def _result_with(findings, events=None):
    evs = events or [make_event(4624, i, record_id=i) for i in range(1, 4)]
    return ForensicAnalyzer(detectors=[_Fixed(findings)]).analyze_events(evs)


# --- A1 política de recuento ---------------------------------------------------------------

def test_severity_breakdown_names_only_present_buckets():
    c = Counter({Severity.CRITICAL: 1, Severity.INFO: 2})
    assert severity_breakdown(c) == "1 crítico, 2 informativos"
    assert severity_breakdown(Counter({Severity.MEDIUM: 3, Severity.LOW: 1})) == \
        "3 medios, 1 bajo"


def test_one_critical_two_informative_total_three_level_critical():
    fs = _hand_made((Severity.CRITICAL, EventCategory.PRIVILEGE),
                    (Severity.INFO, EventCategory.POLICY_CHANGE),
                    (Severity.INFO, EventCategory.FILE_INTEGRITY))
    result = _result_with(fs)
    s = result.summary
    assert s.findings_total == 3 and s.max_severity is Severity.CRITICAL
    report = build_report(case(), result, generated_at=WHEN)
    ex = report["executive"]
    kpi = next(k for k in ex["kpis"] if k["label"] == "Hallazgos")
    assert kpi["value"] == "3" and kpi["detail"] == "1 crítico, 2 informativos"
    assert sum(r["count"] for r in ex["findings_by_severity"]) == 3
    # Bloque 3a (3.6): la narrativa ya no repite el desglose ni el nivel (los dan el panel
    # y la Sección 9); se comprueba que remite a ellos y que no contradice la cifra.
    narrative = " ".join(ex["narrative"])
    assert "figura en el panel" in narrative and "Sección 9" in narrative
    assert "alto" not in narrative and "medio" not in narrative
    assert "3 hallazgos" not in narrative and "2 hallazgos" not in narrative
    assert report["conclusions"]["general"].count("CRÍTICO") == 1


def test_informative_only_does_not_raise_global_level():
    result = _result_with(_hand_made((Severity.INFO, EventCategory.POLICY_CHANGE)))
    assert result.summary.max_severity is Severity.INFO


# --- A2 todas las categorías se renderizan -------------------------------------------------

def test_every_category_renders_in_html_and_pdf(tmp_path):
    fs = _hand_made(*[(Severity.MEDIUM, c) for c in EventCategory])
    report = build_report(case(), _result_with(fs), generated_at=WHEN)
    rows = report["analysis"]["findings"]
    assert {r["category"] for r in rows} == {c.value for c in EventCategory}
    html, pdf = html_text(report), flat(pdf_text(report, tmp_path))
    for c in (EventCategory.POLICY_CHANGE, EventCategory.FILE_INTEGRITY):
        assert c.value in html and c.value in pdf


# --- A3 anexo de tramos --------------------------------------------------------------------

def test_annex_lists_all_18_ranges_in_html_and_pdf(tmp_path):
    evs = make_sequence(ids=[i * 3 for i in range(1, 20)])          # 18 tramos
    result = ForensicAnalyzer().analyze_events(evs)
    [f] = [x for x in result.findings if x.rule_id == "AF-002"]
    assert f"(lista completa en el {GAP_ANNEX_REFERENCE})" in f.description   # A′11
    report = build_report(case(), result, generated_at=WHEN)
    # A″3: el Anexo E trae una fila por secuencia con sus totales; los 18 tramos completos
    # van en el JSON (annexes.gap_ranges_full) y en el CSV «tramos».
    [row] = report["annexes"]["gap_ranges"]
    assert (row["ranges"], row["missing"], row["range"]) == (18, 36, "3-57")
    full = report["annexes"]["gap_ranges_full"]
    assert [(g["first_missing"], g["last_missing"]) for g in full] == [
        (i * 3 + 1, i * 3 + 2) for i in range(1, 19)]
    assert report["annexes"]["gap_annex_heading"].startswith(GAP_ANNEX_ID)
    html, pdf = html_text(report), flat(pdf_text(report, tmp_path))
    for out in (html, pdf):
        assert report["annexes"]["gap_annex_heading"] in out
        assert " 3-57 " in f" {out} " and "lista completa de tramos" in out


# --- A4 sin reexport ------------------------------------------------------------------------

def test_audit_policy_map_not_reexported_from_interpretation():
    assert not hasattr(interpretation, "AUDIT_POLICY_CHANGES")


# --- A5 / A-T3 claves por ruta --------------------------------------------------------------

def test_homonymous_files_from_two_hosts_are_evaluated_separately():
    a = make_sequence(ids=range(1, 11), source_file="/casos/DC1/Security.evtx",
                      computer="DC1.test.local")
    b = make_sequence(ids=iter_ids("1-3,20-22"), source_file="/casos/WS7/Security.evtx",
                      computer="WS7.test.local")
    stats = [ParseStats(file_path="/casos/DC1/Security.evtx", records_seen=10),
             ParseStats(file_path="/casos/WS7/Security.evtx", records_seen=6)]
    result = ForensicAnalyzer().analyze_events(a + b, parse_stats=stats)
    assert not [w for w in result.warnings if w.code == RECORD_COUNT_MISMATCH]
    [f] = [x for x in result.findings if x.rule_id == "AF-002"]
    assert f.extra["computer"] == "WS7.test.local" and f.extra["missing_records"] == 16
    assert f.extra["source_name"] == "Security.evtx" and "/casos/" not in f.title
    assert len(result.timeline) == 16          # la timeline no fusiona los homónimos


def test_filtered_flag_of_one_homonym_does_not_degrade_the_other():
    a = make_sequence(ids=iter_ids("1-3,20-22"), source_file="/casos/DC1/Security.evtx")
    b = make_sequence(ids=iter_ids("1-3,20-22"), source_file="/casos/WS7/Security.evtx",
                      computer="WS7.test.local")
    # A″3: WS7 se demuestra completo por cabecera (records_expected == records_seen) para
    # seguir siendo Medio; AF-002 es ahora un hallazgo por caso con una fila por secuencia.
    stats = [ParseStats(file_path="/casos/DC1/Security.evtx", records_seen=6,
                        early_record_gaps=1),
             ParseStats(file_path="/casos/WS7/Security.evtx", records_seen=6,
                        records_expected=6)]
    result = ForensicAnalyzer().analyze_events(a + b, parse_stats=stats)
    [f] = [f for f in result.findings if f.rule_id == "AF-002"]
    sev = {s["computer"]: s["severity"] for s in f.extra["sequences"]}
    assert sev == {"DC1.test.local": "INFO", "WS7.test.local": "MEDIUM"}
    assert f.severity is Severity.MEDIUM


# --- A6 invariante -------------------------------------------------------------------------

def test_broken_invariant_skips_finding_and_warns(monkeypatch):
    def bad(ids):
        r = RecordGapReport(1, 10, 5, 99, ((2, 3),))
        record_gaps.check_invariant(r)
        return r
    monkeypatch.setattr(det, "record_id_gaps", bad)
    result = ForensicAnalyzer().analyze_events(make_sequence(ids=iter_ids("1-5,9-10")))
    assert not [f for f in result.findings if f.rule_id == "AF-002"]
    [w] = [w for w in result.warnings if w.code == GAP_INVARIANT_BROKEN]
    assert w.details["channel"] == "Security"


# --- A7 umbrales en la configuración ---------------------------------------------------------

def test_gap_thresholds_live_in_detection_config_and_report():
    cfg = DetectionConfig()
    assert cfg.gap_ranges_in_text == 10 and cfg.gap_clear_window.total_seconds() == 86400
    report = build_report(case(), ForensicAnalyzer().analyze_events(make_sequence(1, 3)),
                          generated_at=WHEN)
    params = report["methodology"]["detection_config"]
    assert params["gap_ranges_in_text"] == 10 and params["gap_clear_window"] == "1440 min"

    evs = make_sequence(ids=[i * 3 for i in range(1, 8)])            # 6 tramos
    found = LogGapDetector().detect(DetectionContext(
        Timeline(evs), SidResolver(Timeline(evs)), DetectionConfig(gap_ranges_in_text=2), True))
    [f] = [x for x in found if x.rule_id == "AF-002"]
    assert "y 4 tramos más" in f.description


# --- A8 heurística única -------------------------------------------------------------------

def test_single_system_account_heuristic():
    assert not hasattr(det, "_is_machine_or_system")
    assert is_system_account("TEST\\DC1$", include_anonymous=False)
    assert is_system_account("NT AUTHORITY\\SYSTEM", include_anonymous=False)
    assert is_system_account("NT AUTHORITY\\ANONYMOUS LOGON")
    assert not is_system_account("NT AUTHORITY\\ANONYMOUS LOGON", include_anonymous=False)
    assert not is_system_account("TEST\\alice", include_anonymous=False)


# --- Menores -------------------------------------------------------------------------------

def test_single_event_burst_says_el_not_entre():
    ev = make_event(4719, 0, subject_name="TEST\\eve", AuditPolicyChanges="%%8448",
                    SubcategoryGuid=GUID.format("15"))
    [f] = det.AuditPolicyChangeDetector().detect(ctx([ev]))
    assert "el 2026-11-18 02:00:00 UTC" in f.description and "entre" not in f.description


def test_numeric_subcategory_id_is_labelled_unresolved():
    from evtx_analyzer.core.audit_policy import parse_4719
    p = parse_4719({"AuditPolicyChanges": "%%8448", "SubcategoryId": "%%12544"})
    # Lote de cierre B2 (3): el texto ya no arrastra el código «%%» sin traducir.
    assert p.subcategory == "subcategoría no catalogada (SubcategoryId 12544)"
    assert "%%" not in p.subcategory


def test_make_sequence_count_optional_with_ids():
    assert [e.record_id for e in make_sequence(ids=[4, 9])] == [4, 9]
    with pytest.raises(TypeError):
        make_sequence()


# --- A-T1 frase de línea de tiempo sin placeholders ------------------------------------------

@pytest.mark.parametrize("data", [
    {"AuditPolicyChanges": "%%8448, %%8450", "SubcategoryGuid": GUID.format("15")},
    {"AuditPolicyChanges": "%%8449", "SubcategoryGuid": "%{0cce9999-69ae-11d9-bed3-505054503030}"},
    {"AuditPolicyChanges": "%%8451", "SubcategoryId": "%%12544"},
])
def test_i4719_sentence_has_no_raw_placeholders(data):
    text = interpret(make_event(4719, 0, subject_name="TEST\\eve", **data))
    assert "%{" not in text and not re.search(r"%%84\d\d", text)
    if "SubcategoryGuid" in data and "9999" not in data["SubcategoryGuid"]:
        assert "subcategoría Logon" in text


# --- A-T2 "Ejecutado por" solo con probatorios ---------------------------------------------

def test_executed_by_lists_only_dc_account_not_the_clearer():
    pol = make_event(4719, 600, record_id=10, subject_name="TEST\\DC1$",
                     subject_sid="S-1-5-21-1-2-3-1000", AuditPolicyChanges="%%8448",
                     SubcategoryGuid=GUID.format("15"))
    clear = make_event(1102, 0, record_id=9, provider="Microsoft-Windows-Eventlog",
                       subject_name="TEST\\eve", subject_sid="S-1-5-21-1-2-3-1105")
    result = ForensicAnalyzer().analyze_events([clear, pol])
    report = build_report(case(), result, generated_at=WHEN)
    [row] = [r for r in report["analysis"]["findings"] if r["rule_id"] == "AD-002"]
    assert "DC1$" in row["actor"] and "eve" not in row["actor"]


# --- A-T4 timeline filtrada con parse_stats completos -------------------------------------

def test_catalog_filtered_timeline_with_full_stats_is_a_mismatch():
    full = make_sequence(1, 20, event_id=4624)
    for e in full[5:15]:
        e.event_id = 5158                                  # fuera del catálogo
    filtered = [e for e in full if e.event_id != 5158]
    stats = ParseStats(file_path="Security.evtx", records_seen=20)
    result = ForensicAnalyzer().analyze_events(filtered, parse_stats=[stats])
    assert not [f for f in result.findings if f.rule_id == "AF-002"]
    [w] = [w for w in result.warnings if w.code == RECORD_COUNT_MISMATCH]
    assert w.details["records_seen"] == 20 and w.details["in_timeline"] == 10


# --- A-T5 paridad HTML/PDF con AD-002b y AF-002 informativo --------------------------------

def test_html_pdf_parity_with_informative_findings(tmp_path):
    evs = [make_event(4719, i, record_id=i + 1, subject_name="TEST\\DC1$",
                      AuditPolicyChanges="%%8449", SubcategoryGuid=GUID.format("15"))
           for i in range(3)]
    evs += make_sequence(ids=iter_ids("10-12,30-31"), source_file="Export.evtx")
    stats = [ParseStats(file_path="Security.evtx", records_seen=3),
             ParseStats(file_path="Export.evtx", records_seen=5, early_record_gaps=1)]
    result = ForensicAnalyzer().analyze_events(evs, parse_stats=stats)
    rules = {f.rule_id: f for f in result.findings}
    assert rules["AD-002b"].severity is Severity.INFO
    assert rules["AF-002"].severity is Severity.INFO
    assert result.summary.max_severity is Severity.INFO
    report = build_report(case(), result, generated_at=WHEN)
    breakdown = severity_breakdown(result.summary.findings_by_severity)
    html, pdf = html_text(report), flat(pdf_text(report, tmp_path))
    for out in (html, pdf):
        assert breakdown in out
        assert "Política de auditoría ampliada" in out
        # A″3: título único del hallazgo por caso; el archivo sigue en la descripción.
        assert "Integridad de la numeración de los archivos aportados" in out
        assert "(Export.evtx)" in out
        assert EventCategory.FILE_INTEGRITY.value in out
        assert EventCategory.POLICY_CHANGE.value in out
        assert "13-29" in out
