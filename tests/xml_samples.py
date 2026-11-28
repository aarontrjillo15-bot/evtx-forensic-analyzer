"""Fragmentos XML sintéticos con la forma exacta que produce python-evtx."""

NS = 'xmlns="http://schemas.microsoft.com/win/2004/08/events/event"'


def event_xml(event_id, data="", *, provider="Microsoft-Windows-Security-Auditing",
              channel="Security", record_id=100, time="2026-11-20 03:14:15.123456+00:00",
              computer="WS01.corp.local", level=0, keywords="0x8020000000000000",
              user_sid="", user_data="", pid=612, tid=1320):
    body = f"<EventData>{data}</EventData>" if not user_data else f"<UserData>{user_data}</UserData>"
    return f"""<Event {NS}><System><Provider Name="{provider}" Guid="{{54849625-5478-4994-a5ba-3e3b0328c30d}}"></Provider>
<EventID Qualifiers="">{event_id}</EventID>
<Version>0</Version>
<Level>{level}</Level>
<Task>12544</Task>
<Opcode>0</Opcode>
<Keywords>{keywords}</Keywords>
<TimeCreated SystemTime="{time}"></TimeCreated>
<EventRecordID>{record_id}</EventRecordID>
<Correlation ActivityID="" RelatedActivityID=""></Correlation>
<Execution ProcessID="{pid}" ThreadID="{tid}"></Execution>
<Channel>{channel}</Channel>
<Computer>{computer}</Computer>
<Security UserID="{user_sid}"></Security>
</System>
{body}
</Event>"""


def data(**fields):
    return "".join(f'<Data Name="{k}">{v}</Data>' for k, v in fields.items())


FAILED_LOGON = event_xml(4625, data(
    SubjectUserSid="S-1-0-0", SubjectUserName="-", TargetUserName="administrador",
    TargetDomainName="WS01", Status="0xc000006d", FailureReason="%%2313",
    SubStatus="0xc000006a", LogonType="3", WorkstationName="KALI",
    IpAddress="192.168.56.66", IpPort="51544"), keywords="0x8010000000000000")

RDP_LOGON = event_xml(4624, data(
    SubjectUserName="WS01$", TargetUserName="jperez", TargetDomainName="CORP",
    TargetLogonId="0x3e7a1f", LogonType="10", IpAddress="10.10.5.23", IpPort="0",
    AuthenticationPackageName="Negotiate", WorkstationName="ATTACKER-PC"), record_id=101)

ADMIN_GROUP_ADD = event_xml(4732, data(
    MemberName="-", MemberSid="S-1-5-21-111-222-333-1005", TargetUserName="Administradores",
    TargetDomainName="Builtin", TargetSid="S-1-5-32-544", SubjectUserName="jperez",
    SubjectDomainName="CORP"), record_id=102)

SECURITY_CLEARED = event_xml(1102, provider="Microsoft-Windows-Eventlog", record_id=103,
    user_data='<LogFileCleared xmlns="http://manifests.microsoft.com/win/2004/08/windows/eventlog">'
              '<SubjectUserSid>S-1-5-21-111-222-333-1005</SubjectUserSid>'
              '<SubjectUserName>jperez</SubjectUserName>'
              '<SubjectDomainName>CORP</SubjectDomainName>'
              '<SubjectLogonId>0x3e7a1f</SubjectLogonId></LogFileCleared>')

SYSTEM_CLEARED = event_xml(104, provider="Microsoft-Windows-Eventlog", channel="System",
    record_id=55, level=4, user_data='<LogFileCleared xmlns="http://manifests.microsoft.com/win/2004/08/windows/eventlog">'
    '<SubjectUserName>jperez</SubjectUserName><SubjectDomainName>CORP</SubjectDomainName>'
    '<Channel>System</Channel><BackupPath></BackupPath></LogFileCleared>')

PSEXEC_SERVICE = event_xml(7045, data(
    ServiceName="PSEXESVC", ImagePath="%SystemRoot%\\PSEXESVC.exe", ServiceType="user mode service",
    StartType="demand start", AccountName="LocalSystem"),
    provider="Service Control Manager", channel="System", record_id=56, level=4)

CLASSIC_6009 = event_xml(6009, '<Data>&lt;string&gt;10.00.&lt;/string&gt;\n&lt;string&gt;22631&lt;/string&gt;\n'
                         '&lt;string&gt;&lt;/string&gt;</Data>', provider="EventLog", channel="System")

WINDOWS_TS = event_xml(4634, data(TargetUserName="jperez", TargetLogonId="0x3e7a1f", LogonType="10"),
                       time="2026-11-20T05:00:00.1234567Z", record_id=110)
