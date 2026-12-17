from datetime import timedelta

from evtx_analyzer.analysis.detectors import DetectionConfig
from evtx_analyzer.analysis.engine import ForensicAnalyzer
from evtx_analyzer.analysis.sid_resolver import SidResolver
from evtx_analyzer.core.models import Severity
from scenarios import Scenario


def test_resolver_learns_and_falls_back():
    sc = Scenario()
    sc.add(4720, 0, TargetUserName="soporte2", TargetDomainName="SRV", TargetSid="S-1-5-21-9-9-9-1001",
           SubjectUserSid="S-1-5-21-9-9-9-500", SubjectUserName="Administrador",
           SubjectDomainName="SRV")
    r = SidResolver(sc.events)
    assert r.resolve("s-1-5-21-9-9-9-1001") == "SRV\\soporte2"
    assert r.resolve("S-1-5-21-9-9-9-500") == "SRV\\Administrador"
    assert r.resolve("S-1-5-32-544") == "BUILTIN\\Administradores"
    assert r.resolve("S-1-5-21-7-7-7-512") == "Domain Admins"
    assert r.resolve("S-1-5-21-7-7-7-4242") == "S-1-5-21-7-7-7-4242"
    assert r.display("S-1-5-21-9-9-9-1001") == "SRV\\soporte2 (S-1-5-21-9-9-9-1001)"
    assert len(r) == 2


def _attack():
    """Escenario completo: spraying -> fuerza bruta -> RDP -> backdoor -> borrado de logs."""
    sc = Scenario()
    for i, u in enumerate(["ana", "bob", "carla", "dario"]):
        sc.fail(i, u, "185.220.101.4")
    for i in range(10):
        sc.fail(60 + i * 3, "administrador", "185.220.101.4")
    sc.logon(120, "administrador", "185.220.101.4", lt=10, lid="0xabc",
             sid="S-1-5-21-1-2-3-500")
    sc.add(4672, 120, SubjectUserName="administrador", SubjectLogonId="0xabc")
    sc.add(4720, 300, TargetUserName="soporte2", TargetSid="S-1-5-21-1-2-3-1009",
           SubjectUserName="administrador")
    sc.add(4732, 320, MemberSid="S-1-5-21-1-2-3-1009", TargetUserName="Administradores",
           TargetSid="S-1-5-32-544", SubjectUserName="administrador")
    sc.add(1102, 600, provider="Microsoft-Windows-Eventlog", SubjectUserName="administrador")
    sc.add(4634, 700, TargetUserName="administrador", TargetLogonId="0xabc", LogonType="10")
    return sc


def test_engine_end_to_end_attack():
    result = ForensicAnalyzer().analyze_events(_attack().events)
    by_rule = {f.rule_id for f in result.findings}
    assert {"BF-002", "BF-003", "LM-001", "AC-001", "PR-001", "AF-001"} <= by_rule
    assert result.findings[0].severity is Severity.CRITICAL
    assert len(result.sessions) == 1 and result.sessions[0].privileged
    assert result.sessions[0].duration == timedelta(seconds=580)
    pr = next(f for f in result.findings if f.rule_id == "PR-001")
    assert "soporte2" in pr.title
    assert result.events_for(pr)[0].event_id == 4732


def test_summary_statistics():
    result = ForensicAnalyzer().analyze_events(_attack().events)
    s = result.summary
    d = s.to_dict()
    assert s.logons_failed == 14 and s.logons_ok == 1
    assert d["authentication"]["failure_ratio_pct"] == round(100 * 14 / 15, 2)
    assert d["top_source_ips"][0] == {"name": "185.220.101.4", "count": 15}
    assert d["authentication"]["failed_by_user"][0]["name"] == "CORP\\administrador"
    assert d["by_severity"]["Crítico"] >= 2          # 1102 y 4732 a Administradores
    assert d["max_severity"] == "Crítico" and d["risk_verdict"].startswith("CRÍTICO")
    assert d["sessions"] == {"total": 1, "remote": 1, "privileged": 1}
    assert sum(d["hourly_profile"]) == s.relevant_events
    assert d["findings"]["total"] == len(result.findings)
    users = [u["name"] for u in d["top_users"]]
    assert "CORP\\administrador" in users and "administrador" not in users


def test_empty_analysis():
    result = ForensicAnalyzer().analyze_events([])
    assert result.findings == [] and result.summary.to_dict()["max_severity"] == "Informativo"


def test_config_serializable():
    d = DetectionConfig().to_dict()
    assert d["brute_force_window"] == "10 min" and d["business_days"] == [0, 1, 2, 3, 4]


def test_well_known_sids_are_not_learned_from_computer_account():
    sc = Scenario()
    sc.add(4672, 0, SubjectUserSid="S-1-5-18", SubjectUserName="DC1$", SubjectDomainName="CORP")
    sc.add(4624, 1, SubjectUserSid="S-1-5-20", SubjectUserName="DC1$", SubjectDomainName="CORP",
           TargetUserName="bob", TargetDomainName="CORP")
    r = SidResolver(sc.events)
    assert r.resolve("S-1-5-18") == "NT AUTHORITY\\SYSTEM"
    assert r.resolve("S-1-5-19") == "NT AUTHORITY\\LOCAL SERVICE"
    assert r.resolve("S-1-5-20") == "NT AUTHORITY\\NETWORK SERVICE"


def test_identified_accounts_exclude_noise():
    sc = _attack()
    sc.fail(900, "noexiste", "185.220.101.4", sub="0xc0000064")   # usuario inexistente
    result = ForensicAnalyzer().analyze_events(sc.events)
    accounts = result.summary.accounts
    assert "CORP\\administrador" in accounts and "CORP\\noexiste" not in accounts
    assert not any(a.endswith("$") or a.upper().startswith("S-1-") for a in accounts)
    assert result.summary.to_dict()["unique_accounts"] == len(accounts)
