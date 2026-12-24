"""Regresiones de §1.7 (evidence_fields, sin disyunciones), v1.2.2. Todo en memoria."""

from __future__ import annotations

import itertools
import re
from datetime import datetime, timezone

from evtx_analyzer.analysis.detectors import (DetectionConfig, DetectionContext,
                                              RemoteLogonDetector, run_detectors)
from evtx_analyzer.analysis.engine import ForensicAnalyzer
from evtx_analyzer.analysis.sid_resolver import SidResolver
from evtx_analyzer.analysis.timeline import Timeline
from evtx_analyzer.core.case_manager import Case
from evtx_analyzer.reporting import build_report, render_html
from factories import make_event

WHEN = datetime(2026, 12, 17, 12, 0, tzinfo=timezone.utc)
DOM = "S-1-5-21-11-22-33"
REPL = "{1131f6aa-9c07-11d1-f79f-00c04fc2dcd2}"
TASK_XML = ('<?xml version="1.0" encoding="UTF-16"?><Task xmlns="http://schemas.microsoft.com/'
            'windows/2004/02/mit/task"><Triggers><LogonTrigger><Enabled>true</Enabled>'
            '</LogonTrigger></Triggers><Principals><Principal id="Author"><UserId>S-1-5-18'
            '</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals><Actions>'
            '<Exec><Command>C:\\Users\\Public\\e.exe</Command></Exec></Actions></Task>')
#: Una "o" que une dos condiciones técnicas de una regla (tipo 9 o tipo 3, éxito o error...).
DISJUNCTION = re.compile(
    r"\b(tipo \d+|%%\d{4}|KeyLength|NTLM|seclogo|éxito|error|4\d{3})\b[^.;:]{0,40}?\s+o\s+"
    r"(tipo|%%|KeyLength|NTLM|seclogo|éxito|error|4\d{3})\b", re.IGNORECASE)

ALL_RULES = {"BF-001", "BF-002", "BF-003", "LM-001", "LM-002", "LM-003", "AF-001", "AF-002",
             "AF-003", "PE-001", "PE-002", "PE-003", "PR-001", "AC-001", "AC-002", "AC-003",
             "AN-001", "AN-002", "AD-001", "AD-002", "AD-002b", "AD-003",
             "AD-004", "AC-004",                   # §1.6, primera tanda
             # R5-A (menores): un único criterio, todas las reglas de DEFAULT_DETECTORS,
             # incluidas MW-001/TL-001 (§1.6, segunda tanda) y PE-004 (A′6).
             "MW-001", "TL-001", "PE-004",
             "AC-005",                             # A″​4: 4765
             "AF-004", "BF-004", "BF-005", "PE-005"}   # v1.3.0


def ctx(events):
    tl = Timeline(events)
    return DetectionContext(tl, SidResolver(tl), DetectionConfig(), True)


def logon(t, user, lt, ip="-", **data):
    return dict(eid=4624, t=t, TargetUserName=user, TargetDomainName="CORP",
                LogonType=str(lt), IpAddress=ip, **data)


def all_rules_fixture():
    """Escenario mínimo que dispara todas las reglas (EventRecordID con huecos a propósito)."""
    specs = []
    specs += [dict(eid=4625, t=i, TargetUserName="bob", IpAddress="10.0.0.5",
                   SubStatus="0xc000006a") for i in range(6)]
    specs += [dict(eid=4625, t=100 + i, TargetUserName="carol", IpAddress="10.0.0.6",
                   SubStatus="0xc000006a") for i in range(6)]
    specs.append(logon(110, "carol", 3, "10.0.0.6", AuthenticationPackageName="Kerberos"))
    specs += [dict(eid=4625, t=200 + i, TargetUserName=f"user{i}", IpAddress="10.0.0.7")
              for i in range(5)]
    specs.append(logon(300, "eve", 10, "10.0.0.8"))
    specs.append(logon(310, "frank", 3, "10.0.0.9", AuthenticationPackageName="Kerberos"))
    specs.append(logon(320, "gina", 9, LogonProcessName="seclogo",
                       AuthenticationPackageName="Negotiate"))
    specs.append(logon(330, "hank", 3, "10.0.0.10", AuthenticationPackageName="NTLM",
                       LogonProcessName="NtLmSsp", KeyLength="0"))
    specs.append(dict(eid=4648, t=340, SubjectUserName="ana", TargetUserName="adm",
                      TargetServerName="SRV2.corp.local", ProcessName="C:\\x.exe"))
    specs.append(dict(eid=1102, t=350, provider="Microsoft-Windows-Eventlog",
                      SubjectUserName="ana", SubjectDomainName="CORP"))
    specs.append(dict(eid=7045, t=360, channel="System", provider="Service Control Manager",
                      ServiceName="PSEXESVC", ImagePath="%SystemRoot%\\PSEXESVC.exe"))
    specs.append(dict(eid=7045, t=370, channel="System", provider="Service Control Manager",
                      ServiceName="GoodSvc", ImagePath="C:\\Program Files\\Good\\good.exe"))
    specs.append(dict(eid=4702, t=380, SubjectUserName="bob", SubjectDomainName="CORP",
                      TaskName="\\Updater"))
    specs.append(dict(eid=4720, t=400, TargetSid=f"{DOM}-1500", TargetUserName="backdoor",
                      SubjectUserName="ana"))
    specs.append(dict(eid=4732, t=410, TargetSid="S-1-5-32-544", TargetUserName="Administrators",
                      TargetDomainName="Builtin", MemberSid=f"{DOM}-1500",
                      SubjectUserName="ana"))
    specs.append(dict(eid=4720, t=420, TargetSid=f"{DOM}-1501", TargetUserName="temp1",
                      SubjectUserName="ana"))
    specs.append(dict(eid=4726, t=430, TargetSid=f"{DOM}-1501", TargetUserName="temp1",
                      SubjectUserName="ana"))
    specs.append(dict(eid=4724, t=440, TargetUserName="bob", TargetSid=f"{DOM}-1100",
                      SubjectUserName="ana"))
    specs.append(logon(450, "ivan", 2))
    specs.append(logon(460, "jon", 3, "10.0.0.11", TargetUserSid=f"{DOM}-1200"))
    specs.append(logon(470, "jon_old", 3, "10.0.0.11", TargetUserSid=f"{DOM}-1200"))
    specs.append(dict(eid=4794, t=480, SubjectUserName="ana", SubjectDomainName="CORP",
                      Status="0x0"))
    specs.append(dict(eid=4719, t=490, SubjectUserName="ana", SubjectDomainName="CORP",
                      AuditPolicyChanges="%%8448",
                      SubcategoryGuid="{0CCE9215-69AE-11D9-BED3-505054503030}"))
    specs.append(dict(eid=4719, t=500, SubjectUserName="DC1$", SubjectDomainName="CORP",
                      AuditPolicyChanges="%%8449",
                      SubcategoryGuid="{0CCE922B-69AE-11D9-BED3-505054503030}"))
    specs.append(dict(eid=5136, t=510, SubjectUserName="ana", SubjectDomainName="CORP",
                      ObjectDN="CN=AdminSDHolder,CN=System,DC=corp,DC=local",
                      ObjectClass="container", AttributeLDAPDisplayName="nTSecurityDescriptor"))
    specs.append(dict(eid=4662, t=520, SubjectUserName="eve", SubjectDomainName="CORP",
                      Properties=REPL, ObjectName="DC=corp,DC=local"))
    specs.append(dict(eid=4742, t=530, SubjectUserSid="S-1-5-7",
                      SubjectUserName="ANONYMOUS LOGON", TargetUserName="DC1$",
                      PasswordLastSet="17/09/2020"))
    specs.append(dict(eid=4738, t=540, SubjectUserName="bob", SubjectDomainName="CORP",
                      TargetUserName="alice", UserAccountControl="%%2089"))
    # R5-A: Defender, Sysmon 10 y 4698 para que el barrido cubra MW-001, TL-001 y PE-004.
    specs.append(dict(eid=1116, t=550, channel="Microsoft-Windows-Windows Defender/Operational",
                      provider="Microsoft-Windows-Windows Defender",
                      **{"Threat Name": "HackTool:Win32/Mimikatz", "Severity Name": "High",
                         "Path": "file:_C:\\Users\\Public\\m.exe"}))
    specs.append(dict(eid=10, t=560, channel="Microsoft-Windows-Sysmon/Operational",
                      provider="Microsoft-Windows-Sysmon",
                      SourceImage="C:\\Users\\Public\\dump.exe",
                      TargetImage="C:\\Windows\\System32\\lsass.exe", GrantedAccess="0x1010"))
    specs.append(dict(eid=4698, t=570, SubjectUserName="bob", SubjectDomainName="CORP",
                      TaskName="\\Evil", TaskContent=TASK_XML))
    specs.append(dict(eid=4765, t=580, SubjectUserName="ana", SubjectDomainName="CORP",
                      TargetUserName="andrei", TargetDomainName="CORP", TargetSid=f"{DOM}-1104",
                      SourceUserName="corp.local\\Domain Admins", SourceSid=f"{DOM}-512"))
    specs.append(dict(eid=4624, t=5 * 86400, TargetUserName="kim", TargetDomainName="CORP",
                      LogonType="5"))
    # v1.3.0: 4616, Kerberos (4769/4768) y Sysmon 13 para que el barrido cubra AF-004,
    # BF-004, BF-005 y PE-005. El 4616 lo hace una cuenta de usuario a propósito: así sale
    # Alto y responde a la proposición de manipulación (el de SYSTEM es rutina y no).
    specs.append(dict(eid=4616, t=590, SubjectUserName="eve", SubjectDomainName="CORP",
                      ProcessName="C:\\Windows\\System32\\cmd.exe",
                      PreviousTime="2021-01-01T10:00:00.000000Z",
                      NewTime="2021-01-01T08:00:00.000000Z"))
    specs += [dict(eid=4769, t=600 + i, TargetUserName="mallory", TargetDomainName="CORP",
                   ServiceName=f"MSSQLSvc/srv{i}.corp.local:1433",
                   TicketEncryptionType="0x17", IpAddress="10.0.0.12") for i in range(4)]
    specs.append(dict(eid=4768, t=620, TargetUserName="svc_legacy", TargetDomainName="CORP",
                      TargetSid=f"{DOM}-1600", PreAuthType="0", IpAddress="10.0.0.13",
                      ServiceName="krbtgt"))
    specs.append(dict(eid=13, t=630, channel="Microsoft-Windows-Sysmon/Operational",
                      provider="Microsoft-Windows-Sysmon", EventType="SetValue",
                      TargetObject="HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion"
                                   "\\Run\\Updater",
                      Details="C:\\Users\\Public\\u.exe",
                      Image="C:\\Windows\\System32\\reg.exe"))
    rid = itertools.count(1, 2)                 # 1, 3, 5...: huecos para AF-002
    events = []
    for s in specs:
        s = dict(s)
        eid, t = s.pop("eid"), s.pop("t")
        events.append(make_event(eid, t, record_id=next(rid), **s))
    return events


def test_seclogo_branch_cites_only_its_values():
    ev = make_event(4624, 0, TargetUserName="gina", TargetDomainName="CORP", LogonType="9",
                    LogonProcessName="seclogo", AuthenticationPackageName="Negotiate")
    [f] = [x for x in RemoteLogonDetector().detect(ctx([ev])) if x.extra.get("branch")]
    assert f.evidence_fields["LogonType"] == "9"
    assert f.evidence_fields["LogonProcessName"] == "seclogo"
    assert "seclogo" in f.description and "KeyLength" not in f.description
    assert "KeyLength" not in f.evidence_fields


def test_ntlm_branch_cites_only_its_values():
    ev = make_event(4624, 0, TargetUserName="hank", TargetDomainName="CORP", LogonType="3",
                    IpAddress="10.0.0.10", AuthenticationPackageName="NTLM",
                    LogonProcessName="NtLmSsp", KeyLength="0")
    [f] = [x for x in RemoteLogonDetector().detect(ctx([ev])) if x.extra.get("branch")]
    assert f.evidence_fields["KeyLength"] == "0"
    assert f.evidence_fields["AuthenticationPackageName"] == "NTLM"
    assert "KeyLength 0" in f.description and "seclogo" not in f.description
    assert "tipo 9" not in f.description


def test_every_rule_has_evidence_and_no_disjunction():
    findings = run_detectors(ctx(all_rules_fixture()))
    fired = {f.rule_id for f in findings}
    assert fired == ALL_RULES, ALL_RULES - fired
    for f in findings:
        assert len(f.evidence_fields) > 1, (f.rule_id, f.evidence_fields)
        assert all(v for v in f.evidence_fields.values()), f.rule_id
        m = DISJUNCTION.search(f.description)
        assert m is None, (f.rule_id, m.group(0) if m else "")


def test_evidence_fields_render_in_html():
    case = Case(case_number="C-E", case_name="Evidencias", investigator="Ana",
                evidence_type="EVTX")
    report = build_report(case, ForensicAnalyzer().analyze_events(all_rules_fixture()),
                          generated_at=WHEN)
    rows = report["analysis"]["findings"]
    assert all(r["evidence"] for r in rows)
    html = render_html(report)
    assert "Valores observados" in html and "LogonProcessName" in html
