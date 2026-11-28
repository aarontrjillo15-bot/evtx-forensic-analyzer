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
