from datetime import timedelta

import pytest

from evtx_analyzer.analysis.detectors import (
    AccountLifecycleDetector, BruteForceDetector, DetectionConfig, DetectionContext,
    ExplicitCredentialsDetector, LogClearedDetector, LogGapDetector, OffHoursLogonDetector,
    PasswordSprayDetector, PrivilegedGroupDetector, RemoteLogonDetector,
    RenamedAccountDetector, ServiceInstallDetector, is_external_ip, run_detectors,
)
from evtx_analyzer.analysis.sid_resolver import SidResolver
from evtx_analyzer.analysis.timeline import Timeline
from evtx_analyzer.core.models import Severity
from scenarios import Scenario

ADMIN_SID = "S-1-5-21-1-2-3-1005"


def ctx(sc, complete=True, **cfg):
    tl = Timeline(sc.events)
    return DetectionContext(tl, SidResolver(tl), DetectionConfig(**cfg), complete)


def rules(findings):
    return [f.rule_id for f in findings]


# --- fuerza bruta -----------------------------------------------------------

def test_brute_force_detected():
    sc = Scenario()
    for i in range(6):
        sc.fail(i * 20, "administrador", "203.0.113.7")
    found = BruteForceDetector().detect(ctx(sc))
    assert rules(found) == ["BF-001"]
    f = found[0]
    assert f.severity is Severity.HIGH and f.event_count == 6
    assert f.source_ips == ["203.0.113.7"] and f.extra["peak"] == 6
    assert "Contraseña incorrecta" in f.description


def test_below_threshold_or_spread_out_is_ignored():
    sc = Scenario()
    for i in range(4):
        sc.fail(i * 10, "ana", "10.0.0.5")
    for i in range(6):                       # 6 fallos, pero uno cada 30 minutos
        sc.fail(3600 + i * 1800, "bob", "10.0.0.6")
    assert BruteForceDetector().detect(ctx(sc)) == []


def test_threshold_is_configurable():
    sc = Scenario()
    for i in range(3):
        sc.fail(i, "ana", "10.0.0.5")
    assert rules(BruteForceDetector().detect(ctx(sc, brute_force_threshold=3))) == ["BF-001"]


def test_brute_force_followed_by_success_is_critical():
    sc = Scenario()
    for i in range(8):
        sc.fail(i * 5, "administrador", "203.0.113.7")
    ok = sc.logon(60, "Administrador", "203.0.113.7", lt=10)
    found = BruteForceDetector().detect(ctx(sc))
    assert rules(found) == ["BF-003"]
    assert found[0].severity is Severity.CRITICAL
    assert found[0].extra["success_record"] == ok.record_id
    assert ok.record_id in found[0].record_ids


def test_success_from_other_ip_is_not_correlated():
    sc = Scenario()
    for i in range(6):
        sc.fail(i, "administrador", "203.0.113.7")
    sc.logon(30, "administrador", "10.1.1.1")
    assert rules(BruteForceDetector().detect(ctx(sc))) == ["BF-001"]


def test_password_spraying():
    sc = Scenario()
    for i, user in enumerate(["ana", "bob", "carla", "dario", "elena"]):
        sc.fail(i * 30, user, "198.51.100.9", sub="0xc0000064" if user == "dario" else "0xc000006a")
    sc.logon(400, "carla", "198.51.100.9")
    found = PasswordSprayDetector().detect(ctx(sc))
    assert rules(found) == ["BF-002"]
    assert found[0].severity is Severity.CRITICAL and found[0].extra["accounts"] == 5
    assert BruteForceDetector().detect(ctx(sc)) == []  # 1 intento por cuenta: no es fuerza bruta


# --- movimiento lateral ------------------------------------------------------

def test_rdp_internal_and_external():
    sc = Scenario()
    sc.logon(0, "jperez", "10.0.0.20", lt=10)
    sc.logon(60, "jperez", "10.0.0.20", lt=10)
    sc.logon(120, "soporte", "185.220.101.4", lt=10)
    sc.logon(180, "SYSTEM", "-", lt=5)
    found = {f.title: f for f in RemoteLogonDetector().detect(ctx(sc))}
    internal = found["Acceso RDP de CORP\\jperez desde 10.0.0.20"]
    external = found["Acceso RDP de CORP\\soporte desde 185.220.101.4"]
    assert internal.severity is Severity.MEDIUM and internal.event_count == 2
    assert external.severity is Severity.HIGH and external.extra["external"]


def test_network_logons_and_pass_the_hash():
    sc = Scenario()
    sc.logon(0, "admin", "10.0.0.30", lt=3, AuthenticationPackageName="NTLM",
             LogonProcessName="NtLmSsp ", KeyLength="0")
    sc.logon(10, "admin", "-", lt=9, LogonProcessName="seclogo")
    found = RemoteLogonDetector().detect(ctx(sc))
    # §1.7 (v1.2.2): cada rama (tipo 9 seclogo / tipo 3 NTLM KeyLength 0) es su propio
    # hallazgo, para que la descripción cite solo la condición que coincidió.
    pth = [f for f in found if f.title.startswith("Posible Pass-the-Hash")]
    assert len(pth) == 2 and all(f.event_count == 1 and f.severity is Severity.HIGH for f in pth)
    assert {f.extra["branch"] for f in pth} == {"seclogo", "ntlm"}
    assert any(f.title.startswith("Accesos de red de CORP\\admin") for f in found)


def test_explicit_credentials():
    sc = Scenario()
    sc.add(4648, 0, SubjectUserName="SRV-CONTA$", TargetUserName="ana",
           TargetServerName="localhost", ProcessName="C:\\Windows\\System32\\winlogon.exe")
    sc.add(4648, 5, SubjectUserName="ana", TargetUserName="ana", TargetServerName="localhost")
    sc.add(4648, 10, SubjectUserName="ana", TargetUserName="adm_ti",
           TargetServerName="DC01.corp.local", ProcessName="C:\\Tools\\PsExec.exe")
    sc.add(4648, 20, SubjectUserName="ana", TargetUserName="adm_ti", TargetServerName="localhost",
           ProcessName="C:\\Windows\\System32\\runas.exe")
    found = ExplicitCredentialsDetector().detect(ctx(sc))
    by_sev = {f.severity: f for f in found}
    assert len(found) == 2
    assert by_sev[Severity.HIGH].extra["target_server"] == "DC01.corp.local"
    assert "RunAs" in by_sev[Severity.MEDIUM].description


# --- antiforense y persistencia ------------------------------------------------

def test_log_cleared():
    sc = Scenario()
    sc.add(1102, 0, provider="Microsoft-Windows-Eventlog", SubjectUserName="intruso",
           SubjectDomainName="CORP")
    sc.add(104, 5, channel="System", provider="Microsoft-Windows-Eventlog",
           SubjectUserName="intruso", SubjectDomainName="CORP", Channel="System")
    sc.add(104, 6, channel="System", provider="Otro-Proveedor")  # mismo ID, otro proveedor
    found = LogClearedDetector().detect(ctx(sc))
    assert [f.extra["log"] for f in found] == ["Security", "System"]
    assert all(f.severity is Severity.CRITICAL and f.affected_users == ["CORP\\intruso"]
               for f in found)


def test_record_id_gap_and_silence():
    sc = Scenario()
    sc.logon(0, "ana")
    sc._rid += 25                               # 25 registros desaparecidos
    sc.logon(60, "ana")
    sc.logon(60 + 4 * 24 * 3600, "ana")         # 4 días sin actividad
    found = {f.rule_id: f for f in LogGapDetector().detect(ctx(sc))}
    assert found["AF-002"].extra["missing_records"] == 25
    assert found["AF-003"].severity is Severity.INFO
    assert "AF-002" not in rules(LogGapDetector().detect(ctx(sc, complete=False)))
    assert found["AF-002"].affected_users == [] and found["AF-003"].affected_users == []
    # A″3: sin cabecera disponible el hueco es «no verificable», ya no «sin indicio de
    # exportación filtrada».
    assert "no se dispone de la cabecera" in found["AF-002"].description


def test_record_id_gap_support_ids_are_unique():
    sc = Scenario()
    sc.logon(0, "ana")
    sc._rid += 3
    sc.logon(10, "ana")                         # delimita dos saltos consecutivos
    sc._rid += 3
    sc.logon(20, "ana")
    af = next(f for f in LogGapDetector().detect(ctx(sc)) if f.rule_id == "AF-002")
    assert len(af.record_ids) == len(set(af.record_ids)) == 3


def test_silence_gaps_are_computed_per_computer():
    a, b = Scenario(computer="DC1", source="dc1.evtx"), Scenario(computer="DC2", source="dc2.evtx")
    for i in range(6):                          # cada equipo con actividad continua...
        a.logon(i * 3600, "ana")
        b.logon(10 * 24 * 3600 + i * 3600, "bob")   # ...pero en fechas muy distintas
    merged = Scenario()
    merged.events = a.events + b.events
    assert not [f for f in LogGapDetector().detect(ctx(merged)) if f.rule_id == "AF-003"]


def test_services():
    sc = Scenario(source="System.evtx")
    for i in range(2):
        sc.add(7045, i * 60, channel="System", provider="Service Control Manager",
               ServiceName="PSEXESVC", ImagePath="%SystemRoot%\\PSEXESVC.exe",
               AccountName="LocalSystem")
    sc.add(7045, 300, channel="System", provider="Service Control Manager",
           ServiceName="Updater", ImagePath="cmd.exe /c powershell -enc SQBFAFgA")
    sc.add(4697, 400, ServiceName="Legit", ServiceFileName="C:\\Program Files\\Legit\\svc.exe",
           SubjectUserName="ti")
    found = ServiceInstallDetector().detect(ctx(sc))
    crit = {f.extra["service"]: f for f in found if f.rule_id == "PE-001"}
    assert crit["PSEXESVC"].extra["installs"] == 2
    assert "Updater" in crit
    inventory = [f for f in found if f.rule_id == "PE-002"][0]
    assert inventory.severity is Severity.LOW and inventory.extra["services"][0]["name"] == "Legit"


# --- cuentas y escalada ----------------------------------------------------------

def _backdoor(sc, delay):
    sc.add(4720, 0, TargetUserName="soporte2", TargetDomainName="SRV-CONTA", TargetSid=ADMIN_SID,
           SubjectUserName="intruso")
    sc.add(4732, delay, MemberName="-", MemberSid=ADMIN_SID, TargetUserName="Administradores",
           TargetDomainName="Builtin", TargetSid="S-1-5-32-544", SubjectUserName="intruso")


def test_privileged_group_resolves_sid():
    sc = Scenario()
    _backdoor(sc, 120)
    sc.add(4732, 200, MemberSid="S-1-5-21-1-2-3-1007", TargetUserName="Usuarios",
           TargetSid="S-1-5-32-545", SubjectUserName="intruso")
    found = PrivilegedGroupDetector().detect(ctx(sc))
    assert len(found) == 1
    assert found[0].title == "SRV-CONTA\\soporte2 añadido al grupo Builtin\\Administradores"
    assert found[0].extra["member_sid"] == ADMIN_SID


def test_backdoor_account():
    sc = Scenario()
    _backdoor(sc, 300)
    found = AccountLifecycleDetector().detect(ctx(sc))
    assert rules(found) == ["AC-001"]
    assert found[0].severity is Severity.CRITICAL and "puerta trasera" in found[0].description


def test_account_created_late_elevation_is_high():
    sc = Scenario()
    _backdoor(sc, 3 * 24 * 3600)
    assert [f.severity for f in AccountLifecycleDetector().detect(ctx(sc))] == [Severity.HIGH]


def test_temporary_and_deleted_accounts():
    sc = Scenario()
    sc.add(4720, 0, TargetUserName="tmp", TargetSid=ADMIN_SID, SubjectUserName="intruso")
    sc.add(4726, 1800, TargetUserName="tmp", TargetSid=ADMIN_SID, SubjectUserName="intruso")
    sc.add(4726, 1900, TargetUserName="viejo", TargetSid="S-1-5-21-1-2-3-1100",
           SubjectUserName="ti")
    found = AccountLifecycleDetector().detect(ctx(sc))
    titles = [f.title for f in found]
    assert "Cuenta temporal: tmp creada y eliminada" in titles
    assert "Cuenta de usuario eliminada: viejo" in titles
    assert not any(t == "Cuenta de usuario eliminada: tmp" for t in titles)


def test_account_manipulation_ignores_self_service():
    sc = Scenario()
    sc.add(4724, 0, TargetUserName="ana", SubjectUserName="ana")
    sc.add(4722, 10, TargetUserName="Invitado", SubjectUserName="intruso")
    sc.add(4724, 20, TargetUserName="Invitado", SubjectUserName="intruso")
    found = AccountLifecycleDetector().detect(ctx(sc))
    assert [f.title for f in found] == ["Manipulación de la cuenta Invitado"]
    assert found[0].event_count == 2


# --- anomalías --------------------------------------------------------------------

def test_off_hours():
    sc = Scenario()
    sc.logon(0, "ana", lt=2)                        # 21:00 hora de Panamá
    sc.logon(15 * 3600, "ana", lt=2)                # 12:00 hora de Panamá: laboral
    sc.logon(10, "svc_backup", lt=4)                # batch: ignorado
    found = OffHoursLogonDetector().detect(ctx(sc))
    assert len(found) == 1 and found[0].event_count == 1
    assert OffHoursLogonDetector().detect(ctx(sc, utc_offset_hours=+3, business_hours=(0, 24))) == []


def test_renamed_account():
    sc = Scenario()
    sc.logon(0, "Administrador", sid="S-1-5-21-1-2-3-500")
    sc.logon(100, "soporte", sid="S-1-5-21-1-2-3-500")
    sc.add(4672, 5, SubjectUserSid="S-1-5-18", SubjectUserName="SRV-CONTA$")
    sc.add(4672, 6, SubjectUserSid="S-1-5-18", SubjectUserName="SYSTEM")
    found = RenamedAccountDetector().detect(ctx(sc))
    assert len(found) == 1 and "S-1-5-21-1-2-3-500" in found[0].title


# --- orquestación -------------------------------------------------------------------

def test_run_detectors_sorted_by_severity():
    sc = Scenario()
    sc.logon(0, "ana", lt=2)
    sc.add(1102, 10, provider="Microsoft-Windows-Eventlog", SubjectUserName="intruso")
    found = run_detectors(ctx(sc))
    assert found[0].rule_id == "AF-001"
    assert [f.severity for f in found] == sorted((f.severity for f in found), reverse=True)


@pytest.mark.parametrize("ip,expected", [("8.8.8.8", True), ("10.0.0.1", False),
                                         ("192.168.1.5", False), ("::1", False), ("-", False)])
def test_external_ip(ip, expected):
    assert is_external_ip(ip) is expected
