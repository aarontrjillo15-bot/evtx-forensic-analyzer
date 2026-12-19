import pytest

from datetime import datetime, timezone

from evtx_analyzer.core.event_catalog import get_definition
from evtx_analyzer.core.models import EventCategory, EvtxEvent, LogonType, Severity

TS = datetime(2026, 11, 20, 3, 14, 15, tzinfo=timezone.utc)


def make(event_id, **data):
    return EvtxEvent(record_id=1, event_id=event_id, timestamp=TS, channel="Security",
                     provider="Microsoft-Windows-Security-Auditing", data=data)


def test_failed_logon_interpretation():
    ev = make(4625, TargetUserName="admin", TargetDomainName="WS01", LogonType="3",
              IpAddress="10.0.0.66", Status="0xC000006D", SubStatus="0xC000006A")
    assert ev.category is EventCategory.AUTHENTICATION
    assert ev.logon_type is LogonType.NETWORK
    assert ev.target_user == "WS01\\admin"
    assert ev.source_ip == "10.0.0.66"
    assert "Contraseña incorrecta" in ev.failure_reason
    assert "10.0.0.66" in ev.summary and "Contraseña incorrecta" in ev.summary


def test_rdp_logon():
    ev = make(4624, TargetUserName="bob", LogonType="10", IpAddress="-")
    assert ev.logon_type is LogonType.REMOTE_INTERACTIVE
    assert ev.source_ip == ""


def test_log_cleared_is_critical():
    ev = EvtxEvent(record_id=9, event_id=104, timestamp=TS, channel="System",
                   provider="Microsoft-Windows-Eventlog")
    assert ev.severity is Severity.CRITICAL
    assert ev.category is EventCategory.ANTI_FORENSICS


def test_provider_disambiguation():
    assert get_definition(104, "System", "Some-Other-Provider") is None
    assert get_definition(9999) is None
    assert not make(5156).is_relevant


def test_event_roundtrip():
    ev = make(4720, TargetUserName="hacker", SubjectUserName="admin")
    clone = EvtxEvent.from_dict(ev.to_dict())
    assert clone.event_id == 4720 and clone.data == ev.data and clone.timestamp == TS


@pytest.mark.parametrize("event_id, fields, expected", [
    (4738, {"TargetUserName": "jperez", "TargetDomainName": "CORP"},
     "CORP\\admin modificó la cuenta de usuario CORP\\jperez."),
    (4719, {"AuditPolicyChanges": "%%8448"},
     "La política de auditoría del sistema fue modificada por CORP\\admin (cambios: éxito quitado)."),
    (4662, {"ObjectName": "%{19195a5b}", "OperationType": "Object Access"},
     "CORP\\admin realizó una operación sobre el objeto del directorio %{19195a5b} "
     "(operación: Object Access)."),
    (5136, {"ObjectDN": "CN=jperez,CN=Users,DC=corp", "AttributeLDAPDisplayName": "member"},
     "CORP\\admin modificó el objeto del directorio CN=jperez,CN=Users,DC=corp, atributo member."),
    (4702, {"TaskName": "\\Updater"}, "CORP\\admin actualizó la tarea programada \\Updater."),
    (4794, {}, "CORP\\admin intentó establecer la contraseña de administrador del modo de "
               "restauración de servicios de directorio (DSRM)."),
])
def test_supplementary_security_events_in_natural_language(event_id, fields, expected):
    from datetime import datetime, timezone
    from evtx_analyzer.core.event_catalog import EVENT_CATALOG, SUPPLEMENTARY_DESCRIPTIONS
    from evtx_analyzer.core.models import EvtxEvent
    ev = EvtxEvent(1, event_id, datetime(2026, 11, 28, tzinfo=timezone.utc), channel="Security",
                   provider="Microsoft-Windows-Security-Auditing",
                   data={"SubjectUserName": "admin", "SubjectDomainName": "CORP", **fields})
    assert ev.summary == expected
    assert "Evento" not in ev.summary
    if event_id in EVENT_CATALOG:   # eventos de Active Directory: forman parte del catálogo
        assert ev.is_relevant and ev.description == EVENT_CATALOG[event_id].name
    else:                           # complementario: no altera el catálogo
        assert ev.description == SUPPLEMENTARY_DESCRIPTIONS[event_id] and not ev.is_relevant
    other = EvtxEvent(2, event_id, ev.timestamp, provider="OtroProveedor")
    assert other.description == f"Evento {event_id}"


def test_active_directory_events_in_catalog():
    from evtx_analyzer.core.event_catalog import EVENT_CATALOG
    for eid in (4794, 4738, 4742, 4719, 5136, 4662):
        assert eid in EVENT_CATALOG, eid
    assert EVENT_CATALOG[4794].severity is Severity.CRITICAL
    assert EVENT_CATALOG[4794].mitre_attack.startswith("T1098")
    assert EVENT_CATALOG[4719].mitre_attack.startswith("T1562.002")
