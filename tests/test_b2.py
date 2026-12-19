"""Bloque 2: cada cifra se calcula una sola vez, en un sitio. Sin dependencia del corpus."""

from __future__ import annotations

import inspect
import re
from datetime import datetime, timezone
from pathlib import Path

from evtx_analyzer.analysis.detectors import deduplicate_findings, finding_key
from evtx_analyzer.analysis.engine import ForensicAnalyzer
from evtx_analyzer.analysis.identities import (ACTOR_NOT_RECORDED, ips_text, unique_ips,
                                               unique_users)
from evtx_analyzer.analysis.sid_resolver import SidResolver
from evtx_analyzer.analysis.timeline import Timeline
from evtx_analyzer.core.case_manager import Case
from evtx_analyzer.core.models import real_ip
from evtx_analyzer.core.text import lista_legible
from evtx_analyzer.reporting import build_report
from evtx_analyzer.reporting import model as report_model
from factories import make_event

WHEN = datetime(2026, 12, 18, 12, 0, tzinfo=timezone.utc)
ROOT = Path(__file__).resolve().parents[1]
DOM = "S-1-5-21-1111111111-2222222222-3333333333"


def case(context=""):
    return Case(case_number="C-B2", case_name="Bloque 2", investigator="Ana",
                evidence_type="EVTX", context=context)


def _report(evs, context=""):
    result = ForensicAnalyzer().analyze_events(evs)
    return result, build_report(case(context), result, generated_at=WHEN)


def _kpi(report, label="Usuarios únicos"):
    return next(k for k in report["executive"]["kpis"] if k["label"] == label)


# --- 2.1 Usuarios únicos ------------------------------------------------------------------------

SYSTEM = dict(subject_sid="S-1-5-18", subject_name="CORP\\DC1$")


def _users_scenario():
    return [
        # Dos alias del mismo SID: un usuario.
        make_event(4624, 0, record_id=1, TargetUserSid=f"{DOM}-1001", TargetUserName="ana",
                   TargetDomainName="CORP", LogonType="2", **SYSTEM),
        make_event(4738, 10, record_id=2, TargetSid=f"{DOM}-1001", TargetUserName="ana.r",
                   TargetDomainName="CORP", **SYSTEM),
        # Cuenta de equipo, SYSTEM, SID nulo y nombre «$»: ninguno es usuario.
        make_event(4624, 20, record_id=3, TargetUserSid=f"{DOM}-1105", TargetUserName="WS7$",
                   TargetDomainName="CORP", LogonType="3", **SYSTEM),
        make_event(4624, 30, record_id=4, TargetUserSid="S-1-5-18", TargetUserName="SYSTEM",
                   TargetDomainName="NT AUTHORITY", LogonType="5", **SYSTEM),
        make_event(4624, 40, record_id=5, TargetUserSid="S-1-0-0", TargetUserName="-",
                   TargetDomainName="-", LogonType="3", **SYSTEM),
        make_event(4738, 50, record_id=6, TargetSid=f"{DOM}-1200", TargetUserName="$",
                   TargetDomainName="CORP", **SYSTEM),
    ]


def test_unique_users_definition_counts_one():
    evs = _users_scenario()
    users = unique_users(evs, SidResolver(Timeline(evs)))
    assert len(users) == 1 and list(users.users) == [f"{DOM}-1001"]


def test_unique_users_same_in_panel_conclusions_and_annex():
    result, report = _report(_users_scenario())
    assert _kpi(report)["value"] == "1"
    assert "consta 1 usuario único" in report["conclusions"]["general"]
    counted = [r for r in report["annexes"]["sid_map"] if r["user"] == "Sí"]
    assert len(counted) == 1 and counted[0]["sid"] == f"{DOM}-1001"
    assert "1 corresponde a usuarios únicos del panel (1 en total)" in \
        report["annexes"]["sid_note"]
    # El anexo lista más SID y dice por qué no cuentan.
    reasons = {r["sid"]: r["user"] for r in report["annexes"]["sid_map"]}
    assert reasons[f"{DOM}-1105"] == "No: cuenta de equipo"
    assert reasons[f"{DOM}-1200"] == "No: sin nombre utilizable"
    assert report_model.UNIQUE_USERS_DEFINITION in report["executive"]["kpi_notes"]


def test_same_name_in_two_domains_with_different_sids_is_two_users():
    evs = [make_event(4624, 0, record_id=1, TargetUserSid=f"{DOM}-1001", TargetUserName="bob",
                      TargetDomainName="CORP", LogonType="2", **SYSTEM),
           make_event(4624, 5, record_id=2, TargetUserSid="S-1-5-21-9-9-9-1001",
                      TargetUserName="bob", TargetDomainName="LAB", LogonType="2", **SYSTEM)]
    assert len(unique_users(evs, SidResolver(Timeline(evs)))) == 2


def test_actor_not_recorded_is_never_a_user():
    ev = make_event(10, 0, channel="Microsoft-Windows-Sysmon/Operational",
                    provider="Microsoft-Windows-Sysmon", User=ACTOR_NOT_RECORDED)
    assert len(unique_users([ev], SidResolver())) == 0


# --- 2.2 IPs ------------------------------------------------------------------------------------

def test_real_ip_filter():
    assert [real_ip(v) for v in ("", "-", "::1", "127.0.0.1", "0.0.0.0", "LOCAL")] == [""] * 6
    assert real_ip("::ffff:10.0.0.9") == "10.0.0.9" and real_ip("fe80::1%3") == "fe80::1"


def test_no_valid_ips_panel_zero_and_cards_dash():
    evs = [make_event(4625, i, record_id=i + 1, TargetUserName="bob", IpAddress="-",
                      SubStatus="0xc000006a") for i in range(6)]
    _, report = _report(evs)
    assert _kpi(report)["detail"] == "0 direcciones IP de origen"
    cards = report["analysis"]["findings"]
    assert cards and all(c["ips"] == "—" for c in cards)


def test_one_ip_repeated_plus_loopback_counts_one():
    evs = [make_event(4625, i, record_id=i + 1, TargetUserName="bob", IpAddress="10.0.0.9",
                      SubStatus="0xc000006a") for i in range(6)]
    evs.append(make_event(4625, 7, record_id=7, TargetUserName="bob", IpAddress="::1",
                          SubStatus="0xc000006a"))
    result, report = _report(evs)
    assert len(result.summary.ips) == 1
    assert _kpi(report)["detail"] == "1 dirección IP de origen (IPv4)"
    assert "1 dirección IP de origen (IPv4)" in report["conclusions"]["general"]
    assert ips_text(unique_ips(["10.0.0.9", "2001:db8::5"])) == \
        "2 direcciones IP de origen (1 IPv4 y 1 IPv6)"


# --- 2.3 Conclusiones sin recuento propio -------------------------------------------------------

def test_4719_count_agrees_in_conclusion_annex_and_card():
    evs = [make_event(4719, i * 10, record_id=i + 1, SubjectUserName="mallory",
                      SubjectDomainName="CORP", AuditPolicyChanges="%%8448",
                      SubcategoryGuid="{0CCE9215-69AE-11D9-BED3-505054503030}")
           for i in range(8)]
    _, report = _report(evs)
    [card] = [f for f in report["analysis"]["findings"] if f["rule_id"] == "AD-002"]
    [annex] = [e for e in report["annexes"]["catalog"] if e["event_id"] == 4719]
    [tampering] = [c for c in report["conclusions"]["items"]
                   if c["proposition"] == report_model.PROPOSITIONS["tampering"]]
    found = re.search(r"(\d+) eventos 4719", tampering["basis"])
    assert card["event_count"] == annex["count"] == int(found.group(1)) == 8


# --- 2.4 Deduplicación --------------------------------------------------------------------------

def test_ad002_and_ad002b_same_window_are_two_findings():
    evs = [make_event(4719, 0, record_id=1, SubjectUserName="mallory", SubjectDomainName="CORP",
                      AuditPolicyChanges="%%8448"),
           make_event(4719, 5, record_id=2, SubjectUserName="DC1$", SubjectDomainName="CORP",
                      AuditPolicyChanges="%%8449")]
    rules = sorted(f.rule_id for f in ForensicAnalyzer().analyze_events(evs).findings
                   if f.rule_id.startswith("AD-002"))
    assert rules == ["AD-002", "AD-002b"]


def test_same_fact_from_two_events_is_one_finding_with_two_events():
    evs = [make_event(4720, 0, record_id=77, source_file=f"/casos/{name}", TargetUserName="eve",
                      TargetDomainName="CORP", TargetSid=f"{DOM}-1300",
                      subject_name="CORP\\admin", subject_sid=f"{DOM}-500")
           for name in ("Security.evtx", "Security_copia.evtx")]
    found = [f for f in ForensicAnalyzer().analyze_events(evs).findings if f.rule_id == "AC-001"]
    assert len(found) == 1 and found[0].event_count == 2
    assert "consta en 2 archivos" in found[0].description


def test_two_unnamed_accounts_are_not_merged():
    evs = [make_event(4720, k, record_id=10 + k, TargetUserName="-", TargetDomainName="CORP",
                      TargetSid=f"{DOM}-{1500 + k}", subject_name="CORP\\admin")
           for k in range(2)]
    found = [f for f in ForensicAnalyzer().analyze_events(evs).findings if f.rule_id == "AC-001"]
    assert len(found) == 2 and all(f.event_count == 1 for f in found)


def test_dedup_key_includes_rule_subtype_computer_and_account():
    f = ForensicAnalyzer().analyze_events([make_event(
        4720, 0, TargetUserName="eve", TargetDomainName="CORP", TargetSid=f"{DOM}-1300",
        subject_name="CORP\\admin")]).findings[0]
    rule, subtype, computers, accounts = finding_key(f)
    assert rule == f.rule_id and subtype and computers == ("dc1.test.local",) and accounts
    assert callable(deduplicate_findings)


# --- 2.5 lista_legible --------------------------------------------------------------------------

def test_lista_legible_cases():
    assert lista_legible([], vacio="ninguno") == "ninguno"
    assert lista_legible(["a"]) == "a"
    assert lista_legible(["a", "b"]) == "a y b"
    assert lista_legible(["a", "b", "c"]) == "a, b y c"
    files = [f"f{i}.evtx" for i in range(20)]
    assert lista_legible(files, 3, cosa="archivo") == "f0.evtx, f1.evtx, f2.evtx y 17 archivos más"


def test_no_direct_join_in_chronology_and_cards():
    for fn in (report_model._chronology, report_model._finding_row,
               report_model._chronology_computers, report_model._actor_text):
        src = inspect.getsource(fn)
        assert '", ".join' not in src and "', '.join" not in src, fn.__name__
    template = (ROOT / "evtx_analyzer" / "reporting" / "templates" /
                "informe.html.j2").read_text(encoding="utf-8")
    joins = [ln for ln in template.splitlines() if "join(" in ln]
    assert all("detection_config" in ln for ln in joins), joins


# --- 2.6 Recomendaciones ------------------------------------------------------------------------

def _three_families():
    evs, rid = [], 0
    for k, user in enumerate(("bob", "carol")):                 # credenciales: BF-001 x2
        for i in range(6):
            rid += 1
            evs.append(make_event(4625, k * 3600 + i, record_id=rid, TargetUserName=user,
                                  IpAddress="10.0.0.5", SubStatus="0xc000006a"))
    for k, user in enumerate(("eve", "trudy")):                 # cuentas: AC-001 x2
        rid += 1
        evs.append(make_event(4720, 9000 + k * 3600, record_id=rid, TargetUserName=user,
                              TargetDomainName="CORP", TargetSid=f"{DOM}-{1400 + k}",
                              subject_name="CORP\\admin"))
    for k in range(2):                                          # antiforense: AF-001 x2
        rid += 1
        evs.append(make_event(1102, 20000 + k * 3600, record_id=rid,
                              provider="Microsoft-Windows-Eventlog", computer=f"SRV{k}",
                              SubjectUserName="mallory", SubjectDomainName="CORP"))
    return evs


def test_one_recommendation_per_family_ordered_and_citing_findings():
    result, report = _report(_three_families())
    families = {"BF": 0, "AC": 0, "AF": 0}
    for f in result.findings:
        if f.rule_id[:2] in families:
            families[f.rule_id[:2]] += 1
    assert families == {"BF": 2, "AC": 2, "AF": 2}
    recs = report["recommendations"]["items"]
    assert sorted(r["family"] for r in recs) == ["antiforense", "credenciales", "cuentas"]
    sev = [report_model.Severity[r["severity"]] for r in recs]
    assert sev == sorted(sev, reverse=True)
    assert all(len(r["findings"]) == 2 and r["findings"][0].startswith("H-") for r in recs)
    assert "persistencia" not in {r["family"] for r in recs}      # familia ausente
    assert report["recommendations"]["context_note"].startswith("No se declaró el contexto")


def test_lab_case_has_no_incident_response_imperatives():
    _, report = _report(_three_families(), context="laboratorio")
    recs = report["recommendations"]["items"]
    assert len(recs) == 3 and all(r["priority"] == "Investigación" for r in recs)
    banned = re.compile(r"\b(aislar|restablecer|deshabilitar|bloque\w*|rotar|inmediat\w*|"
                        r"contenci\w*)\b", re.IGNORECASE)
    assert not any(banned.search(r["action"]) for r in recs)
    assert "material de laboratorio" in report["recommendations"]["context_note"]
