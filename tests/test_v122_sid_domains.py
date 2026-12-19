"""Regresiones de §1.4 (resolución de SID) y §1.5 (dominios), v1.2.2. Todo en memoria."""

from __future__ import annotations

from datetime import datetime, timezone

from evtx_analyzer.analysis.contamination import CROSS_DOMAIN, detect_cross_domain, domain_groups
from evtx_analyzer.analysis.detectors import DetectionConfig, DetectionContext, RenamedAccountDetector
from evtx_analyzer.analysis.engine import ForensicAnalyzer
from evtx_analyzer.analysis.sid_resolver import SidResolver, domain_sid_of, learnable_sid
from evtx_analyzer.analysis.timeline import Timeline
from evtx_analyzer.core.case_manager import Case
from evtx_analyzer.reporting import build_report
from factories import make_event

WHEN = datetime(2026, 12, 17, 12, 0, tzinfo=timezone.utc)
DOM3B = "S-1-5-21-308926384-506822093-3341789130"


def _case() -> Case:
    return Case(case_number="C-S", case_name="SID", investigator="Ana", evidence_type="EVTX")


def _sid_annex(events):
    report = build_report(_case(), ForensicAnalyzer().analyze_events(events), generated_at=WHEN)
    return report["annexes"]["sid_map"]


# --- §1.4 ---------------------------------------------------------------------------------

def test_learnable_sids_are_only_account_sids():
    assert learnable_sid(f"{DOM3B}-1105")
    for sid in ("S-1-0-0", "S-1-5-7", "S-1-5-18", "S-1-5-19", "S-1-5-20", "S-1-5-32-544",
                "S-1-5-80-1-2-3-4-5", "S-1-5-90-0-1", DOM3B):
        assert not learnable_sid(sid), sid


def test_null_sid_with_target_name_shows_not_resolvable_in_annex():
    ev = make_event(4625, 0, computer="MSEDGEWIN10", SubjectUserSid="S-1-0-0",
                    SubjectUserName="IEUser", SubjectDomainName="MSEDGEWIN10",
                    TargetUserSid="S-1-0-0", TargetUserName="admin")
    rows = {r["sid"]: r["account"] for r in _sid_annex([ev])}
    assert rows["S-1-0-0"] == "NULL SID (no resoluble)"
    assert "IEUser" not in rows["S-1-0-0"] and "admin" not in rows["S-1-0-0"]


def test_anonymous_logon_sid_never_mapped_to_observed_name():
    ev = make_event(4624, 0, TargetUserSid="S-1-5-7", TargetUserName="DC1$",
                    TargetDomainName="TEST", SubjectUserSid="S-1-5-18",
                    SubjectUserName="DC1$", SubjectDomainName="TEST", LogonType="3")
    r = SidResolver([ev])
    assert r.resolve("S-1-5-7") == "NT AUTHORITY\\ANONYMOUS LOGON"
    assert r.resolve("S-1-5-18") == "NT AUTHORITY\\SYSTEM"
    assert r.to_dict() == {}


def test_builtin_group_sid_not_learned_from_event():
    ev = make_event(4732, 0, TargetSid="S-1-5-32-544", TargetUserName="Administrators",
                    TargetDomainName="Builtin")
    assert SidResolver([ev]).resolve("S-1-5-32-544") == "BUILTIN\\Administradores"


def test_sid_with_two_names_is_one_entry_and_a_conflict():
    sid = f"{DOM3B}-1105"
    evs = [make_event(4624, 0, record_id=1, TargetUserSid=sid, TargetUserName="alice",
                      TargetDomainName="3B", LogonType="3"),
           make_event(4624, 60, record_id=2, TargetUserSid=sid, TargetUserName="alice2",
                      TargetDomainName="3B", LogonType="3")]
    resolver = SidResolver(evs)
    assert resolver.conflicts() == {sid: ["3B\\alice", "3B\\alice2"]}
    rows = [r for r in _sid_annex(evs) if r["sid"] == sid]
    assert len(rows) == 1 and "también registrado como 3B\\alice" in rows[0]["account"]
    tl = Timeline(evs)
    found = RenamedAccountDetector().detect(DetectionContext(tl, SidResolver(tl),
                                                             DetectionConfig(), True))
    assert [f.rule_id for f in found] == ["AN-002"]


def test_no_account_appears_twice_in_annex_and_machine_accounts_marked():
    evs = [make_event(4625, 0, record_id=1, computer="MSEDGEWIN10", SubjectUserSid="S-1-0-0",
                      SubjectUserName="IEUser", SubjectDomainName="MSEDGEWIN10"),
           make_event(4624, 10, record_id=2, computer="MSEDGEWIN10",
                      TargetUserSid=f"{DOM3B}-1000", TargetUserName="IEUser",
                      TargetDomainName="MSEDGEWIN10", LogonType="2"),
           make_event(4624, 20, record_id=3, TargetUserSid=f"{DOM3B}-1001",
                      TargetUserName="DC1$", TargetDomainName="3B", LogonType="3")]
    rows = _sid_annex(evs)
    accounts = [r["account"].split(" (")[0] for r in rows]
    assert len(accounts) == len(set(accounts))
    assert len({r["sid"] for r in rows}) == len(rows)
    assert any(r["account"] == "3B\\DC1$ (cuenta de equipo)" for r in rows)


# --- §1.5 ---------------------------------------------------------------------------------

def _logon(computer, sid, user, domain, rid):
    return make_event(4624, rid, record_id=rid, computer=computer, TargetUserSid=sid,
                      TargetUserName=user, TargetDomainName=domain, LogonType="3",
                      source_file=f"{computer}.evtx")


def test_netbios_and_fqdn_with_same_domain_sid_are_one_domain():
    evs = [_logon("DC01.threebeesco.com", f"{DOM3B}-1105", "alice", "THREEBEESCO", 1),
           _logon("WS02", f"{DOM3B}-1106", "WS02$", "3B", 2),
           _logon("LAB01", "S-1-5-21-9-9-9-1001", "LAB01$", "WORKGROUP", 3)]
    groups = domain_groups(evs)
    assert len(groups) == 1
    [g] = groups
    assert g["name"] == "threebeesco" and g["aliases"] == ["3b"]
    assert g["domain_sid"] == DOM3B and "lab01" not in g["computers"]
    assert detect_cross_domain(evs) == []


def test_two_really_different_domains_warn_cross_domain():
    evs = [_logon("DC01.contoso.local", "S-1-5-21-1-1-1-1000", "DC01$", "CONTOSO", 1),
           _logon("DC02.fabrikam.local", "S-1-5-21-2-2-2-1000", "DC02$", "FABRIKAM", 2),
           _logon("LAB01", "S-1-5-21-9-9-9-1001", "LAB01$", "WORKGROUP", 3)]
    [w] = detect_cross_domain(evs)
    assert w.code == CROSS_DOMAIN and set(w.details["domains"]) == {"contoso", "fabrikam"}
    assert "lab01" not in w.details["computers"]


def test_name_match_still_works_without_sids():
    evs = [make_event(4624, 1, record_id=1, computer="DC01.contoso.local",
                      SubjectUserName="DC01$", SubjectDomainName="CONTOSO"),
           make_event(4624, 2, record_id=2, computer="WS9.contoso.local")]
    [g] = domain_groups(evs)
    assert g["name"] == "contoso" and g["aliases"] == [] and g["domain_sid"] == ""
    assert g["computers"] == ["dc01.contoso.local", "ws9.contoso.local"]


def test_domain_sid_prefix():
    assert domain_sid_of(f"{DOM3B}-1105") == DOM3B
    assert domain_sid_of("S-1-5-18") == ""
