"""Regresiones de §1.6, primera tanda: Zerologon (AD-004) y gestión de cuentas (AC-004)."""

from __future__ import annotations

from datetime import datetime, timezone

from evtx_analyzer.analysis.detectors import (AccountChangeDetector, DetectionConfig,
                                              DetectionContext, ZerologonDetector, run_detectors)
from evtx_analyzer.analysis.engine import ForensicAnalyzer
from evtx_analyzer.analysis.sid_resolver import SidResolver
from evtx_analyzer.analysis.timeline import Timeline
from evtx_analyzer.core.case_manager import Case
from evtx_analyzer.core.models import Severity
from evtx_analyzer.reporting.model import _answer
from factories import make_event

WHEN = datetime(2026, 12, 17, 12, 0, tzinfo=timezone.utc)
DC = "DC01.test.local"


def ctx(events):
    tl = Timeline(events)
    return DetectionContext(tl, SidResolver(tl), DetectionConfig(), True)


def zerologon_4742(t=0, rid=10, subject_sid="S-1-5-7", subject="ANONYMOUS LOGON"):
    return make_event(4742, t, record_id=rid, computer=DC, SubjectUserSid=subject_sid,
                      SubjectUserName=subject, SubjectDomainName="NT AUTHORITY",
                      TargetUserName="DC01$", TargetDomainName="TEST",
                      TargetSid="S-1-5-21-1-2-3-1000", PasswordLastSet="17/09/2020 10:00:00")


def test_zerologon_4742_anonymous_plus_host_logon_is_critical():
    logon = make_event(4624, 30, record_id=11, computer=DC, TargetUserName="DC01$",
                       TargetDomainName="TEST", LogonType="3", IpAddress="10.0.0.66")
    [f] = ZerologonDetector().detect(ctx([zerologon_4742(), logon]))
    assert f.rule_id == "AD-004" and f.severity is Severity.CRITICAL
    assert f.record_ids == [10, 11]                       # ambos probatorios
    assert "T1068" in f.mitre_attack and "T1210" in f.mitre_attack
    assert f.evidence_fields["SubjectUserSid"] == "S-1-5-7"
    assert "CVE-2020-1472" in f.description and "10.0.0.66" in f.description


def test_zerologon_netlogon_5805_corroborates():
    netlogon = make_event(5805, 60, record_id=12, computer=DC, channel="System",
                          provider="NETLOGON")
    [f] = ZerologonDetector().detect(ctx([zerologon_4742(), netlogon]))
    assert f.extra["corroborated"] == [12] and "5805" in f.description


def test_4742_by_normal_admin_is_not_zerologon():
    ev = zerologon_4742(subject_sid="S-1-5-21-1-2-3-500", subject="Administrator")
    assert ZerologonDetector().detect(ctx([ev])) == []
    assert "AD-004" not in {f.rule_id for f in run_detectors(ctx([ev]))}


def _bob_modifies_alice():
    return [make_event(4738, i * 60, record_id=20 + i, computer=DC,
                       SubjectUserName="bob", SubjectDomainName="TEST",
                       TargetUserName="alice", TargetDomainName="TEST",
                       TargetSid="S-1-5-21-1-2-3-1105",
                       PasswordLastSet="-" if i else "25/03/2019 12:00:00",
                       UserAccountControl="-" if i else "%%2089") for i in range(5)]


def test_five_4738_same_actor_target_is_one_grouped_finding():
    [f] = AccountChangeDetector().detect(ctx(_bob_modifies_alice()))
    assert f.rule_id == "AC-004" and f.extra["changes"] == 5
    for word in ("TEST\\bob", "alice", DC):
        assert word in f.description
    assert f.extra["changed_attributes"] == ["PasswordLastSet", "UserAccountControl"]


def test_machine_account_changing_itself_is_not_a_finding():
    ev = make_event(4742, 0, computer=DC, SubjectUserName="DC01$", SubjectDomainName="TEST",
                    TargetUserName="DC01$", TargetDomainName="TEST")
    assert AccountChangeDetector().detect(ctx([ev])) == []
    assert AccountChangeDetector().detect(ctx([zerologon_4742()])) == []


def test_accounts_proposition_cites_ac004():
    result = ForensicAnalyzer().analyze_events(_bob_modifies_alice())
    case = Case(case_number="C-6", case_name="Cuentas", investigator="Ana",
                evidence_type="EVTX")
    verdict, basis, rules = _answer("accounts", case, result, {}, {}, [])
    assert verdict == "SÍ" and "AC-004" in rules and "alice" in basis
