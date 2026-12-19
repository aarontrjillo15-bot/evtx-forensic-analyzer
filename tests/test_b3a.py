"""Bloque 3a: proposiciones (tabla regla → proposición y veredictos cerrados), limitaciones
derivadas del caso, cobertura temporal única, nivel por equipo y dominio y narrativa
ejecutiva. Sin dependencia del corpus."""

from __future__ import annotations

import re
from datetime import datetime, timezone

from evtx_analyzer.analysis import detectors as det
from evtx_analyzer.analysis.contamination import COVERAGE_GAP_THRESHOLD, TIME_GAP
from evtx_analyzer.analysis.engine import ForensicAnalyzer
from evtx_analyzer.core.case_manager import Case
from evtx_analyzer.core.event_catalog import CH_SYSMON
from evtx_analyzer.core.models import Severity
from evtx_analyzer.reporting import build_report, render_html
from evtx_analyzer.reporting import model as rm
from evtx_analyzer.reporting.propositions import (EXEMPT_RULES, PROPOSITION_RULES, VERDICTS,
                                                  justification_ok)
from factories import make_event
from test_p0_r5a3 import all_rules_fixture

WHEN = datetime(2026, 12, 18, 12, 0, tzinfo=timezone.utc)
DOM = "S-1-5-21-1111111111-2222222222-3333333333"


def case():
    return Case(case_number="C-3A", case_name="Bloque 3a", investigator="Ana",
                evidence_type="EVTX")


def _report(evs):
    result = ForensicAnalyzer().analyze_events(evs)
    return result, build_report(case(), result, generated_at=WHEN)


def _item(report, key):
    return next(i for i in report["conclusions"]["items"] if i["key"] == key)


def _created(rid=1, ts=0, computer="DC1.test.local"):
    return make_event(4720, ts, record_id=rid, computer=computer, TargetUserName="eve",
                      TargetDomainName="CORP", TargetSid=f"{DOM}-1500",
                      subject_name="CORP\\admin", subject_sid=f"{DOM}-500")


# --- 3.1 Tabla regla → proposición ----------------------------------------------------------

def _catalog() -> set[str]:
    rules = set(re.findall(r"^([A-Z]{2}-\d{3}b?)\s", det.__doc__, re.MULTILINE))
    rules.discard("AD-003")                  # dos hechos distintos: objeto y DCSync
    return rules | {"AD-003:objeto", "AD-003:dcsync"}


def test_every_rule_in_exactly_one_proposition_or_exempt():
    keys = [f"{e.rule_id}:{e.variant}" if e.variant else e.rule_id for e in PROPOSITION_RULES]
    keys += list(EXEMPT_RULES)
    assert len(keys) == len(set(keys)), "regla repetida en la tabla o en las exentas"
    assert set(keys) == _catalog()
    assert all(reason for reason in EXEMPT_RULES.values())


def test_dsrm_dcsync_and_directory_objects_are_not_accounts():
    accounts = {e.rule_id for e in PROPOSITION_RULES if e.proposition == "accounts"}
    assert not accounts & {"AD-001", "AD-003"}


def test_only_dsrm_does_not_answer_accounts_yes():
    result, report = _report([make_event(4794, 0, computer="DC1.corp.local",
                                         SubjectUserName="admin", SubjectDomainName="CORP")])
    assert [f.rule_id for f in result.findings] == ["AD-001"]
    assert _item(report, "accounts")["verdict"] != "SÍ"


def test_only_a_4720_answers_accounts_yes():
    result, report = _report([_created()])
    assert "AC-001" in {f.rule_id for f in result.findings}
    item = _item(report, "accounts")
    assert item["verdict"] == "SÍ" and "AC-001" in item["rules"]


def test_accounts_without_security_channel_is_not_a_no():
    ev = make_event(1, 0, channel=CH_SYSMON, provider="Microsoft-Windows-Sysmon",
                    Image="C:\\Windows\\System32\\cmd.exe", CommandLine="cmd /c whoami")
    _, report = _report([ev])
    assert _item(report, "accounts")["verdict"] == "NO CONSTA"


# --- 3.2 Limitaciones derivadas del caso ----------------------------------------------------

def _sysmon_files(n):
    return [make_event(1, i, record_id=1, channel=CH_SYSMON, provider="Microsoft-Windows-Sysmon",
                       source_file=f"/c/sysmon_{i:02d}.evtx", computer="WS1",
                       Image="C:\\Windows\\System32\\cmd.exe", CommandLine="cmd /c ver")
            for i in range(n)]


def test_sysmon_present_is_not_declared_missing():
    evs = _sysmon_files(19) + [_created(rid=50)]
    _, report = _report(evs)
    assert not any("Sysmon" in t for t in report["scope"]["limitations"])


def test_sysmon_absent_is_declared_missing():
    _, report = _report([_created()])
    lim = [t for t in report["scope"]["limitations"] if "Sysmon" in t]
    assert lim and lim[0].startswith("No se aportaron registros de otras fuentes")


def test_missing_core_channel_is_a_derived_limitation():
    _, report = _report([_created()])
    lim = report["scope"]["limitations"]
    assert any(t.startswith("No se aportó el canal System") and "7045" in t for t in lim)
    assert not any(t.startswith("No se aportó el canal Security") for t in lim)
    assert all(t.startswith("Supuesto:") for t in lim if "política de auditoría" in t)


# --- 3.3 Cobertura temporal única -----------------------------------------------------------

def test_gap_above_threshold_same_figure_everywhere():
    days = COVERAGE_GAP_THRESHOLD.days + 20
    evs = [_created(rid=1, ts=0),
           make_event(4624, days * 86400, record_id=2, source_file="/c/later.evtx",
                      TargetUserName="kim", LogonType="5", subject_sid="S-1-5-18")]
    result, report = _report(evs)
    [warning] = [w for w in report["scope"]["warnings"] if w["code"] == TIME_GAP]
    coverage = report["analysis"]["antiforensics"]["coverage"]
    limitation = [t for t in report["scope"]["limitations"] if "sin ningún registro" in t]
    assert limitation == [coverage]
    assert coverage in warning["message"]
    figure = f"{days} días"
    assert figure in coverage and "ausencia de registros" in coverage
    assert "Ningún archivo presenta" in report["analysis"]["antiforensics"]["silence_empty"]


def test_continuous_coverage_mentions_no_gap():
    _, report = _report([_created(rid=1, ts=0), _created(rid=2, ts=3600)])
    coverage = report["analysis"]["antiforensics"]["coverage"]
    texts = [coverage, *report["scope"]["limitations"],
             *(w["message"] for w in report["scope"]["warnings"]),
             report["analysis"]["antiforensics"]["silence_empty"]]
    assert not any("sin ningún registro" in t or "brecha" in t.lower() for t in texts)
    assert "no presentan separaciones" in coverage


# --- 3.4 Nivel por equipo y por dominio -----------------------------------------------------

def test_two_computers_critical_and_low():
    evs = [make_event(1102, 0, computer="WS1.corp.local", provider="Microsoft-Windows-Eventlog",
                      SubjectUserName="m", SubjectDomainName="CORP"),
           make_event(4624, 0, record_id=2, computer="WS2.corp.local", TargetUserName="bob",
                      TargetDomainName="CORP", TargetUserSid=f"{DOM}-1200", LogonType="2")]
    result, report = _report(evs)
    levels = report["conclusions"]["levels"]
    by_name = {r["name"]: r for r in levels["computers"]}
    assert by_name["WS1.corp.local"]["severity"] == "CRITICAL"
    assert by_name["WS2.corp.local"]["severity"] == "LOW"
    refs = dict(rm.numbered_findings(result))
    for row in levels["computers"]:
        f = refs[row["ref"]]
        assert f.title == row["finding"] and f.severity.name == row["severity"]
        assert row["name"] in f.extra["computers"]
    assert result.summary.max_severity is Severity.CRITICAL
    general = report["conclusions"]["general"]
    assert "Es el máximo de los 2 equipos analizados (1 dominio)" in general and "CRÍTICO" in general
    html = render_html(report)
    assert 'class="levels" data-scope="equipo"' in html


def test_two_domain_names_with_same_sid_are_one_domain():
    evs = [make_event(4624, 0, computer="WS1.alpha.local", TargetUserSid=f"{DOM}-1001",
                      TargetUserName="a", TargetDomainName="ALPHA", LogonType="2"),
           make_event(4624, 0, record_id=2, computer="WS2.beta.local",
                      TargetUserSid=f"{DOM}-1002", TargetUserName="b", TargetDomainName="BETA",
                      LogonType="2")]
    _, report = _report(evs)
    [domain] = report["conclusions"]["levels"]["domains"]
    assert {domain["name"], domain["aliases"]} == {"alpha", "beta"}
    assert "WS1.alpha.local" in domain["computers"] and "WS2.beta.local" in domain["computers"]


# --- 3.5 Veredictos cerrados ----------------------------------------------------------------

def _scenarios():
    clear = make_event(1102, 0, provider="Microsoft-Windows-Eventlog", SubjectUserName="m",
                       SubjectDomainName="CORP")
    removal = make_event(4719, 0, SubjectUserName="zed", SubjectDomainName="CORP",
                         AuditPolicyChanges="%%8448",
                         SubcategoryGuid="{0cce9215-69ae-11d9-bed3-505054503030}")
    sysmon = _sysmon_files(1)
    return {"todas": all_rules_fixture(), "alta": [_created()], "borrado": [clear],
            "auditoría": [removal], "sysmon": sysmon,
            "vacío": [make_event(4624, 0, TargetUserName="kim", LogonType="5",
                                 subject_sid="S-1-5-18")]}


def test_each_proposition_verdict_is_closed_and_justified():
    reached = set()
    labels = {s.label.upper() for s in Severity} | {s.name for s in Severity}
    for name, evs in _scenarios().items():
        _, report = _report(evs)
        for item in report["conclusions"]["items"]:
            reached.add((item["key"], item["verdict"]))
            assert item["verdict"] in VERDICTS, (name, item)
            assert item["verdict"] not in labels, (name, item)       # no es un nivel
            assert item["criterion"] == VERDICTS[item["verdict"]]
            assert justification_ok(item["basis"]), (name, item["basis"])
    expected = {("accounts", "SÍ"), ("accounts", "NO"), ("accounts", "NO CONSTA"),
                ("tools", "SÍ"), ("tools", "NO"), ("access", "SÍ"), ("access", "NO"),
                ("tampering", "SÍ"), ("tampering", "INDICIOS"), ("tampering", "NO"),
                ("integrity", "NO CONSTA"), ("active_user", "IDENTIFICADAS"),
                ("active_user", "NO APLICA")}
    assert expected <= reached


def test_justification_check_rejects_lowercase_sentences():
    assert justification_ok("Constan hechos. Además, otros.")
    assert not justification_ok("constan hechos.")
    assert not justification_ok("Constan hechos. además, otros.")


# --- 3.6 Narrativa ejecutiva ----------------------------------------------------------------

def test_narrative_does_not_repeat_figures_and_cites_numbered_findings():
    result, report = _report(all_rules_fixture())
    narrative = " ".join(report["executive"]["narrative"])
    s = result.summary
    assert f"{s.findings_total} hallazgos" not in narrative
    assert "usuarios únicos" not in narrative
    assert s.max_severity.label.upper() not in narrative
    refs = {ref for ref, _ in rm.numbered_findings(result)}
    cited = set(re.findall(r"H-\d+", narrative))
    assert cited and cited <= refs
    no_findings = _report([make_event(4624, 0, TargetUserName="kim", LogonType="5",
                                      subject_sid="S-1-5-18")])[1]
    assert "no generaron hallazgos" in " ".join(no_findings["executive"]["narrative"])
