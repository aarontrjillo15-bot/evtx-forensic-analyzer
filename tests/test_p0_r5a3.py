"""Cierre de R5-A‴ (Parte 0): marcadores sin sustituir, nombre principal del SID, actor
parcialmente registrado y tope de equipos en la cronología. Sin dependencia del corpus."""

from __future__ import annotations

import re
from datetime import datetime, timezone

from evtx_analyzer.analysis.engine import ForensicAnalyzer
from evtx_analyzer.core.case_manager import Case
from evtx_analyzer.core.event_catalog import CH_SYSMON
from evtx_analyzer.core.models import EventCategory, Finding, Severity
from evtx_analyzer.parser.evtx_reader import ParseStats
from evtx_analyzer.reporting import build_report
from evtx_analyzer.reporting.model import (ACTOR_NOT_RECORDED, CHRONOLOGY_COMPUTERS_MAX,
                                           _chronology_computers)
from factories import iter_ids, make_event, make_sequence
from test_v122_evidence import ALL_RULES, all_rules_fixture

WHEN = datetime(2026, 12, 18, 12, 0, tzinfo=timezone.utc)
#: Restos de plantilla o de códigos de mensaje sin traducir.
LEFTOVER = re.compile(r"\{|%%|%\{")


def case():
    return Case(case_number="C-P0", case_name="Cierre A‴", investigator="Ana",
                evidence_type="EVTX")


def _strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for v in value.values():
            yield from _strings(v)
    elif isinstance(value, (list, tuple)):
        for v in value:
            yield from _strings(v)


# --- 0.1 ----------------------------------------------------------------------------------------

def _renumbered_copy_with_clears(*clear_ids):
    path = "/casos/ACL.evtx"
    evs = make_sequence(ids=iter_ids("1-5,40-44"), source_file=path, computer="DC1")
    for k, rid in enumerate(clear_ids):
        evs.append(make_event(1102, evs[5].timestamp.timestamp() - evs[0].timestamp.timestamp()
                              + 1 + k, record_id=rid, provider="Microsoft-Windows-Eventlog",
                              SubjectUserName="ana", SubjectDomainName="CORP",
                              source_file=path, computer="DC1"))
    n = 10 + len(clear_ids)
    stats = ParseStats(file_path=path, records_seen=n, records_expected=n,
                       records_renumbered=n)
    [f] = [x for x in ForensicAnalyzer().analyze_events(evs, parse_stats=[stats]).findings
           if x.rule_id == "AF-002"]
    return f


def test_clear_reference_singular():
    f = _renumbered_copy_with_clears(45)
    assert ("consta un vaciado del canal (1102/104: registro 45), que se informa por "
            "separado" in f.description)
    assert "{" not in f.description


def test_clear_reference_plural():
    f = _renumbered_copy_with_clears(45, 46)
    assert ("constan 2 vaciados del canal (1102/104: registros 45 y 46), que se informan "
            "por separado" in f.description)


def test_no_template_or_message_code_leftovers_in_report():
    # Lote de cierre B2 (3): también GUID no catalogados (subcategoría de 4719 y de esquema,
    # con y sin «%») además de los catalogados del escenario.
    events = all_rules_fixture() + [
        make_event(4719, 900, record_id=901, SubjectUserName="zed", SubjectDomainName="CORP",
                   AuditPolicyChanges="%%8448",
                   SubcategoryGuid="{12345678-1234-1234-1234-123456789ABC}"),
        make_event(5136, 910, record_id=903, SubjectUserName="zed", SubjectDomainName="CORP",
                   ObjectDN="CN=X,DC=corp,DC=local",
                   ObjectClass="{22222222-2222-2222-2222-222222222222}",
                   AttributeLDAPDisplayName="description",
                   AttributeValue="%{33333333-3333-3333-3333-333333333333}"),
    ]
    result = ForensicAnalyzer().analyze_events(events)
    assert {f.rule_id for f in result.findings} >= ALL_RULES
    evidence = [v for f in result.findings for v in f.evidence_fields.values()]
    assert any("12345678-1234-1234-1234-123456789ABC (no catalogada)" in v for v in evidence)
    assert any("22222222-2222-2222-2222-222222222222" in v for v in evidence)
    assert any("33333333-3333-3333-3333-333333333333" in v for v in evidence)
    report = build_report(case(), result, generated_at=WHEN)
    checked = {
        "descripción": [r["impact"] for r in report["analysis"]["findings"]],
        "evidencia": [v for r in report["analysis"]["findings"] for v in _strings(r["evidence"])],
        "anexos": list(_strings(report["annexes"])),
    }
    for where, texts in checked.items():
        bad = [t for t in texts if LEFTOVER.search(t)]
        assert not bad, (where, bad[:3])


def test_sid_primary_name_keeps_domain_form():
    # P0.2: un nombre sin dominio posterior no sustituye a «3B\\backdoor» como principal.
    from evtx_analyzer.analysis.sid_resolver import SidResolver
    sid = "S-1-5-21-308926384-506822093-3341789130-107103"
    r = SidResolver()
    r.add(sid, "3B\\backdoor")
    r.add(sid, "backdoor")
    assert r.resolve(sid) == "3B\\backdoor"
    r.add(sid, "3B\\backdoor2")                 # un renombrado real sí cambia el principal
    assert r.resolve(sid) == "3B\\backdoor2"


# --- 0.3 ----------------------------------------------------------------------------------------

LSASS = dict(SourceImage="C:\\t\\procdump.exe", GrantedAccess="0x1fffff",
             TargetImage="C:\\Windows\\System32\\lsass.exe")


def _sysmon10(rid, **data):
    ev = make_event(10, rid, record_id=rid, channel=CH_SYSMON, computer="WS1",
                    provider="Microsoft-Windows-Sysmon", source_file="Sysmon.evtx",
                    **LSASS, **data)
    ev.user_sid = "S-1-5-18"
    return ev


def test_partially_recorded_actor_is_declared_everywhere():
    evs = [_sysmon10(1, SourceUser="PC04\\IEUser"), _sysmon10(2, SourceUser="PC04\\IEUser"),
           _sysmon10(3)]
    report = build_report(case(), ForensicAnalyzer().analyze_events(evs), generated_at=WHEN)
    expected = "PC04\\IEUser (y 1 evento sin actor registrado)"
    [card] = [r for r in report["analysis"]["findings"] if r["rule_id"] == "TL-001"]
    assert card["actor"] == expected
    [chrono] = [r for r in report["executive"]["chronology"] if r["fact"] == card["title"]]
    assert chrono["actor"] == expected
    [active] = [r for r in report["analysis"]["active_users"] if r["rule_id"] == "TL-001"]
    assert active["actor"] == expected
    assert ACTOR_NOT_RECORDED not in active["accounts"]
    assert all(ACTOR_NOT_RECORDED not in a for a in active["accounts"])


def test_fully_unrecorded_actor_says_so():
    report = build_report(case(), ForensicAnalyzer().analyze_events([_sysmon10(1)]),
                          generated_at=WHEN)
    [card] = [r for r in report["analysis"]["findings"] if r["rule_id"] == "TL-001"]
    assert card["actor"] == ACTOR_NOT_RECORDED


# --- 0.4 ----------------------------------------------------------------------------------------

def test_attributable_rule_with_many_computers_is_capped():
    evs = [make_event(4720, i, record_id=i + 1, computer=f"WS{i:02d}") for i in range(30)]
    f = Finding(rule_id="AC-001", title="t", description="d", severity=Severity.MEDIUM,
                category=next(iter(EventCategory)), first_seen=evs[0].timestamp,
                last_seen=evs[-1].timestamp, record_ids=list(range(1, 31)))
    text = _chronology_computers(f, evs)
    assert text == "WS00, WS01, WS02 y 27 equipos más"
    assert len(text.split(", ")) <= CHRONOLOGY_COMPUTERS_MAX


def test_non_attributable_rule_keeps_the_count():
    evs = [make_event(4720, i, record_id=i + 1, computer=f"WS{i:02d}") for i in range(5)]
    f = Finding(rule_id="AF-002", title="t", description="d", severity=Severity.INFO,
                category=next(iter(EventCategory)), first_seen=evs[0].timestamp,
                last_seen=evs[-1].timestamp, record_ids=[1, 2, 3, 4, 5])
    assert _chronology_computers(f, evs) == "5 equipos"
