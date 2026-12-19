"""Pruebas de regresión de v1.2.0: contaminación de evidencia, detectores de Active
Directory, recomendaciones por antigüedad, timestamp único de exportación y aviso de
exportación filtrada."""

import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from evtx_analyzer.analysis.contamination import (CROSS_DOMAIN, TIME_GAP, detect_contamination,
                                                  normalize_domain)
from evtx_analyzer.analysis.detectors import (AuditPolicyChangeDetector, DetectionConfig,
                                              DetectionContext, DirectoryAbuseDetector,
                                              DsrmPasswordDetector, LogGapDetector,
                                              run_detectors)
from evtx_analyzer.analysis.engine import ForensicAnalyzer
from evtx_analyzer.analysis.sid_resolver import SidResolver
from evtx_analyzer.analysis.timeline import Timeline
from evtx_analyzer.core.case_manager import Case
from evtx_analyzer.core.evidence import EvidenceItem
from evtx_analyzer.core.models import EventCategory, Severity
from evtx_analyzer.parser.evtx_reader import (FILTERED_EXPORT_NOTICE, ParseStats,
                                              probe_filtered_export)
from evtx_analyzer.reporting import (REPORT_HASH_NOTE, build_report, export_timestamp,
                                     render_html, stamp_basename)
from evtx_analyzer.reporting.model import _s10_recommendations
from scenarios import T0, Scenario

FIX = Path(__file__).parent / "fixtures"
REPL_GET = "{1131f6aa-9c07-11d1-f79f-00c04fc2dcd2}"
REPL_ALL = "{1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}"


def ctx(*scenarios, complete=True):
    tl = Timeline([e for sc in scenarios for e in sc.events])
    return DetectionContext(tl, SidResolver(tl), DetectionConfig(), complete)


def _case(n_evidence=1) -> Case:
    case = Case(case_number="CASO-2026-0120", case_name="Regresión v1.2.0",
                investigator="Perito QA", evidence_type="EVTX")
    case.log_action("CASO_CREADO", "Caso de prueba")
    for i in range(n_evidence):
        case.evidence.append(EvidenceItem(evidence_id=f"EV-{i}", file_name=f"f{i}.evtx",
                                          source_path=f"/tmp/f{i}.evtx", file_size=1))
    return case


def _critical(sc: Scenario, at=0):
    """Un hallazgo crítico cualquiera (1102) para activar las recomendaciones de contención."""
    sc.add(1102, at, provider="Microsoft-Windows-Eventlog", SubjectUserName="attacker",
           SubjectDomainName="CORP")


# --- 1. Contaminación de evidencias ---------------------------------------------------------

def test_two_domains_raise_cross_domain_warning():
    a = Scenario(computer="DC01.contoso.local", source="dc01_security.evtx")
    a.logon(0, "ana")
    b = Scenario(computer="WS-07.fabrikam.lan", source="ws07_security.evtx")
    b.logon(10, "bob")
    result = ForensicAnalyzer().analyze_events([*a.events, *b.events])
    w = result.cross_domain_warning
    assert w is not None and w.code == CROSS_DOMAIN
    assert set(w.details["domains"]) == {"contoso", "fabrikam"}
    assert "dc01.contoso.local" in w.details["computers"]
    assert "validación humana" in w.message
    assert result.to_dict()["warnings"][0]["code"] == CROSS_DOMAIN


def test_machine_account_domain_counts_and_local_accounts_do_not():
    # Equipo sin FQDN: el dominio sale de la cuenta de equipo (HOST$).
    a = Scenario(computer="WS-01", source="a.evtx")
    a.add(4624, 0, SubjectUserName="WS-01$", SubjectDomainName="CONTOSO",
          TargetUserName="ana", TargetDomainName="WS-01", LogonType=2)
    b = Scenario(computer="SRV-02.contoso.local", source="b.evtx")
    b.logon(5, "bob")
    # Cuentas locales (dominio = nombre del equipo) y NT AUTHORITY no son dominios de AD.
    c = Scenario(computer="SRV-02.contoso.local", source="b.evtx")
    c.add(4624, 6, SubjectUserName="SYSTEM", SubjectDomainName="NT AUTHORITY",
          TargetUserName="admin", TargetDomainName="SRV-02", LogonType=2)
    assert detect_contamination([*a.events, *b.events, *c.events]) == []
    assert normalize_domain("CONTOSO") == normalize_domain("contoso.local.") == "contoso"


def test_single_domain_and_close_dates_raise_nothing():
    a = Scenario(computer="DC01.contoso.local", source="dc.evtx")
    a.logon(0, "ana")
    b = Scenario(computer="WS-07.contoso.local", source="ws.evtx")
    b.logon(timedelta(days=30).total_seconds(), "bob")
    assert ForensicAnalyzer().analyze_events([*a.events, *b.events]).warnings == []


def test_time_gap_over_180_days_between_files():
    a = Scenario(source="2025.evtx")
    a.logon(0, "ana")
    b = Scenario(source="2026.evtx")
    b.logon(timedelta(days=200).total_seconds(), "ana")
    result = ForensicAnalyzer().analyze_events([*a.events, *b.events])
    w = result.time_gap_warning
    assert w is not None and w.code == TIME_GAP and w.details["gaps"][0]["days"] == 200
    assert result.cross_domain_warning is None


def test_contamination_warning_reaches_report_scope_html_and_pdf(tmp_path):
    pytest.importorskip("reportlab")
    pypdf = pytest.importorskip("pypdf")
    from evtx_analyzer.reporting import export_pdf
    a = Scenario(computer="DC01.contoso.local", source="dc01.evtx")
    a.logon(0, "ana")
    b = Scenario(computer="WS-07.fabrikam.lan", source="ws07.evtx")
    b.logon(10, "bob")
    result = ForensicAnalyzer().analyze_events([*a.events, *b.events])
    report = build_report(_case(2), result, generated_at=T0 + timedelta(days=1))
    scope = report["scope"]
    assert scope["warnings"][0]["code"] == CROSS_DOMAIN
    assert any("varios dominios" in t for t in scope["limitations"])
    html = render_html(report)
    assert 'data-warning="CROSS_DOMAIN"' in html and "fabrikam" in html
    pdf = export_pdf(report, tmp_path / "informe.pdf").path
    text = " ".join(p.extract_text() for p in pypdf.PdfReader(str(pdf)).pages)
    assert "varios dominios" in text and "fabrikam" in text


# --- 2. Detectores de Active Directory --------------------------------------------------------

def test_ad001_dsrm_password_change():
    sc = Scenario(computer="DC01.contoso.local")
    sc.add(4794, 0, SubjectUserName="eve", SubjectDomainName="CONTOSO", Workstation="DC01",
           Status="0x0")
    [f] = DsrmPasswordDetector().detect(ctx(sc))
    assert f.rule_id == "AD-001" and f.severity is Severity.CRITICAL
    assert f.category is EventCategory.ACCOUNT_MANAGEMENT
    assert f.mitre_attack == "T1098 - Account Manipulation"
    assert f.affected_users == ["CONTOSO\\eve"] and "DSRM" in f.description


def test_ad002_audit_policy_change_correlates_log_clear():
    sc = Scenario(computer="DC01.contoso.local")
    sc.add(4719, 0, SubjectUserName="eve", SubjectDomainName="CONTOSO",
           SubcategoryGuid="{0CCE9215-69AE-11D9-BED3-505054503030}",
           AuditPolicyChanges="%%8448, %%8450")
    clear = sc.add(1102, 600, provider="Microsoft-Windows-Eventlog", SubjectUserName="eve",
                   SubjectDomainName="CONTOSO")
    found = AuditPolicyChangeDetector().detect(ctx(sc))
    [f] = found
    assert f.rule_id == "AD-002" and f.severity is Severity.HIGH
    assert f.category is EventCategory.ANTI_FORENSICS
    assert f.mitre_attack.startswith("T1562.002")
    assert "Correlación temporal" in f.description and "10 min después" in f.description
    assert clear.record_id not in f.record_ids and f.extra["removed"] == 1
    assert f.extra["correlated_clears"] == [clear.record_id]


def test_ad002_without_clear_has_no_correlation_and_other_host_is_ignored():
    sc = Scenario(computer="DC01.contoso.local")
    sc.add(4719, 0, SubjectUserName="eve", SubjectDomainName="CONTOSO",
           AuditPolicyChanges="%%8449")
    other = Scenario(computer="WS-07.contoso.local", source="ws.evtx")
    other.add(1102, 60, provider="Microsoft-Windows-Eventlog", SubjectUserName="x")
    [f] = AuditPolicyChangeDetector().detect(ctx(sc, other))
    assert "Correlación temporal" not in f.description and f.extra["removed"] == 0


def test_ad003_directory_object_changes_grouped_by_object_and_actor():
    sc = Scenario(computer="DC01.contoso.local")
    gpo = "CN={31B2F340-016D-11D2-945F-00C04FB984F9},CN=Policies,CN=System,DC=contoso,DC=local"
    for i, attr in enumerate(("gPCMachineExtensionNames", "versionNumber")):
        sc.add(5136, i, SubjectUserName="eve", SubjectDomainName="CONTOSO", ObjectDN=gpo,
               ObjectClass="groupPolicyContainer", AttributeLDAPDisplayName=attr,
               OperationType="%%14674")
    sc.add(5136, 5, SubjectUserName="bob", SubjectDomainName="CONTOSO",
           ObjectDN="CN=AdminSDHolder,CN=System,DC=contoso,DC=local",
           AttributeLDAPDisplayName="nTSecurityDescriptor")
    found = DirectoryAbuseDetector().detect(ctx(sc))
    assert [f.rule_id for f in found] == ["AD-003", "AD-003"]
    gpo_f = next(f for f in found if f.extra["object_dn"] == gpo)
    assert gpo_f.severity is Severity.MEDIUM and gpo_f.event_count == 2
    assert gpo_f.mitre_attack == "T1484 - Domain or Tenant Policy Modification"
    assert gpo_f.extra["attributes"] == ["gPCMachineExtensionNames", "versionNumber"]


def test_ad003_dcsync_by_user_account_is_critical_but_dc_machine_account_is_not():
    sc = Scenario(computer="DC01.contoso.local")
    sc.add(4662, 0, SubjectUserName="eve", SubjectDomainName="CONTOSO",
           ObjectType="{19195a5b-6da0-11d0-afd3-00c04fd930c9}",
           Properties=f"%%7688 {REPL_GET} {REPL_ALL}", AccessMask="0x100")
    sc.add(4662, 1, SubjectUserName="DC02$", SubjectDomainName="CONTOSO",
           Properties=f"%%7688 {REPL_ALL}", AccessMask="0x100")
    sc.add(4662, 2, SubjectUserName="eve", SubjectDomainName="CONTOSO",
           Properties="{bf967aba-0de6-11d0-a285-00aa003049e2}", AccessMask="0x10")
    [f] = DirectoryAbuseDetector().detect(ctx(sc))
    assert f.rule_id == "AD-003" and f.severity is Severity.CRITICAL and f.extra["dcsync"]
    assert f.mitre_attack == "T1003.006 - OS Credential Dumping: DCSync"
    assert f.affected_users == ["CONTOSO\\eve"] and f.event_count == 1
    assert len(f.extra["guids"]) == 2


def test_ad_detectors_run_by_default():
    sc = Scenario(computer="DC01.contoso.local")
    sc.add(4794, 0, SubjectUserName="eve", SubjectDomainName="CONTOSO")
    # §1.1 (v1.2.2): AD-002 exige una retirada; un 4719 sin retirada es AD-002b.
    sc.add(4719, 1, SubjectUserName="eve", SubjectDomainName="CONTOSO",
           AuditPolicyChanges="%%8448")
    sc.add(4662, 2, SubjectUserName="eve", SubjectDomainName="CONTOSO", Properties=REPL_ALL)
    rules = {f.rule_id for f in run_detectors(ctx(sc))}
    assert {"AD-001", "AD-002", "AD-003"} <= rules


def test_af003_support_is_deduplicated_by_record_id():
    sc = Scenario()
    for day in (0, 4, 8):          # dos silencios de 4 días que comparten el registro central
        sc.logon(timedelta(days=day).total_seconds(), "ana")
    [f] = [x for x in LogGapDetector().detect(ctx(sc)) if x.rule_id == "AF-003"]
    assert f.record_ids == sorted(set(f.record_ids)) and len(f.record_ids) == 3


# --- 3. Recomendaciones según la antigüedad ---------------------------------------------------

def _recs(age_days: int) -> dict:
    sc = Scenario()
    _critical(sc)
    result = ForensicAnalyzer().analyze_events(sc.events)
    return _s10_recommendations(result, T0 + timedelta(days=age_days))


def test_historical_incident_gets_retrospective_note_and_no_immediate_priority():
    # Lote de cierre B2 (9): renombrada; la medida de aislamiento ya no existe, así que la
    # prueba comprueba lo que sí hace el código: nota retrospectiva y ninguna «Inmediata».
    recs = _recs(120)
    assert recs["historical"] is True and recs["age_days"] == 120
    first = recs["items"][0]
    # Bloque 2 (2.6): una recomendación por familia presente (aquí, antiforense); la
    # auditoría retrospectiva previa se declara en la nota, no como medida genérica.
    assert first["priority"] == "Alta" and first["family"] == "antiforense"
    # Lote de cierre B2 (8): nota histórica separada de la nota de contexto.
    assert "auditoría retrospectiva" in recs["historical_note"]
    assert not any("aislar" in r["action"].lower() for r in recs["items"])
    assert not any(r["priority"] == "Inmediata" for r in recs["items"])
    assert "120 días" in recs["historical_note"]


def test_recent_incident_keeps_immediate_priority():
    # Lote de cierre B2 (9): renombrada; desde 2.6 no hay medida genérica de aislamiento y la
    # prueba comprueba la prioridad «Inmediata» de la familia presente.
    recs = _recs(10)
    # Bloque 2 (2.6): sin medida genérica de aislamiento; la nota declara el supuesto
    # (contexto no declarado) y no menciona antigüedad.
    assert recs["historical"] is False and recs["historical_note"] == ""
    assert recs["context_note"].startswith("No se declaró el contexto del caso")
    first = recs["items"][0]
    assert first["priority"] == "Inmediata" and first["family"] == "antiforense"


def test_build_report_uses_generation_date_for_age():
    sc = Scenario()
    _critical(sc)
    result = ForensicAnalyzer().analyze_events(sc.events)
    old = build_report(_case(), result, generated_at=T0 + timedelta(days=91))
    new = build_report(_case(), result, generated_at=T0 + timedelta(days=89))
    assert old["recommendations"]["historical"] and not new["recommendations"]["historical"]
    assert 'data-warning="HISTORICAL"' in render_html(old)


# --- 4. Timestamp único de exportación y nota del hash del informe ---------------------------

def test_export_timestamp_and_basename_stamp():
    when = datetime(2026, 12, 17, 15, 42, 9, 123456, tzinfo=timezone.utc)
    ts = export_timestamp(when)
    assert ts.microsecond == 0 and ts.tzinfo is not None
    assert stamp_basename("Informe_CASO-1_20261217_1500", ts) == "Informe_CASO-1_20261217_1542"
    assert stamp_basename("mi_informe", ts) == "mi_informe"


def test_report_carries_exported_at_and_hash_note():
    sc = Scenario()
    sc.logon(0, "ana")
    result = ForensicAnalyzer().analyze_events(sc.events)
    when = datetime(2026, 12, 17, 15, 42, tzinfo=timezone.utc)
    report = build_report(_case(), result, exported_at=when)
    assert report["meta"]["exported_at_iso"] == report["meta"]["generated_at_iso"] == \
        when.isoformat()
    note = report["sources"]["custody"]["report_hash_note"]
    assert note == REPORT_HASH_NOTE and "referencia circular" in note and "case.json" in note
    assert 'id="report-hash-note"' in render_html(report)


def test_generate_report_filename_matches_custody_entry(tmp_path, monkeypatch):
    pytest.importorskip("Evtx")
    from evtx_analyzer.gui.controller import AppController

    ctl = AppController(tmp_path / "cases")
    ctl.create_case({"case_number": "CASO-2026-0121", "case_name": "Timestamp",
                     "investigator": "Perito QA", "analysis_date": "2026-12-17"})
    ctl.add_evidence(str(FIX / "sample_system.evtx"))
    ctl.analyze()
    stale = ctl.report_defaults()["basename"]
    # El diálogo se abrió a las 10:00 y el informe se genera a las 10:07.
    fixed = datetime(2026, 12, 17, 10, 7, 33, tzinfo=timezone.utc)
    import evtx_analyzer.reporting as reporting
    monkeypatch.setattr(reporting, "export_timestamp", lambda now=None: fixed)
    stale = re.sub(r"_\d{8}_\d{4}$", "_20261217_1000", stale)
    files = ctl.generate_report(["html", "json"], str(tmp_path / "out"), stale)
    assert {f.path.name for f in files} == {"Informe_CASO-2026-0121_20261217_1007.html",
                                            "Informe_CASO-2026-0121_20261217_1007.json"}
    entries = [e for e in ctl.case.custody_log if e.action == "INFORME_GENERADO"]
    assert len(entries) == 2
    for e in entries:
        assert e.timestamp == fixed and f"exported_at={fixed.isoformat()}" in e.details
    assert ctl.case.verify_custody_chain() == (True, None)
    import json
    data = json.loads((tmp_path / "out" / "Informe_CASO-2026-0121_20261217_1007.json")
                      .read_text(encoding="utf-8"))
    assert data["meta"]["exported_at_iso"] == fixed.isoformat()


# --- 5. Exportación filtrada -----------------------------------------------------------------

def test_parse_stats_flags_early_record_id_gaps():
    stats = ParseStats("x.evtx")
    for rid in (1, 2, 3, 7, 8):
        stats._probe_record_id(0, rid)
    assert stats.looks_filtered and stats.early_record_gaps == 1
    assert stats.to_dict()["looks_filtered"] is True


def test_parse_stats_ignores_jumps_between_chunks():
    stats = ParseStats("x.evtx")
    for chunk, rid in ((0, 500), (0, 501), (1, 1), (1, 2)):   # registro circular
        stats._probe_record_id(chunk, rid)
    assert not stats.looks_filtered


def test_complete_samples_are_not_flagged_and_notice_text():
    pytest.importorskip("Evtx")
    assert probe_filtered_export(FIX / "sample_security.evtx") is False
    assert "exportación filtrada del Visor de Eventos" in FILTERED_EXPORT_NOTICE


def test_evidence_item_persists_looks_filtered():
    item = EvidenceItem(evidence_id="EV-1", file_name="a.evtx", source_path="/a", file_size=1)
    item.enrich(looks_filtered=True)
    clone = EvidenceItem.from_dict(item.to_dict())
    assert clone.looks_filtered is True
    assert EvidenceItem.from_dict({k: v for k, v in item.to_dict().items()
                                   if k != "looks_filtered"}).looks_filtered is False
