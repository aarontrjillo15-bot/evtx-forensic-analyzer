from datetime import datetime, timezone

import pytest

pytest.importorskip("lxml")

from evtx_analyzer.core.models import EventCategory, LogonType, Severity
from evtx_analyzer.parser.xml_normalizer import (
    RecordParseError, normalize_record_xml, parse_timestamp,
)
from xml_samples import (
    ADMIN_GROUP_ADD, CLASSIC_6009, FAILED_LOGON, PSEXEC_SERVICE, RDP_LOGON,
    SECURITY_CLEARED, SYSTEM_CLEARED, WINDOWS_TS, event_xml,
)


def test_system_fields_extracted():
    ev = normalize_record_xml(FAILED_LOGON, source_file="Security.evtx", keep_xml=True)
    assert ev.event_id == 4625 and ev.record_id == 100
    assert ev.timestamp == datetime(2026, 11, 20, 3, 14, 15, 123456, tzinfo=timezone.utc)
    assert ev.channel == "Security"
    assert ev.provider == "Microsoft-Windows-Security-Auditing"
    assert ev.computer == "WS01.corp.local"
    assert (ev.process_id, ev.thread_id) == (612, 1320)
    assert ev.level == 0 and ev.task == 12544
    assert ev.audit_result == "Fallo"
    assert ev.source_file == "Security.evtx" and ev.raw_xml == FAILED_LOGON


def test_failed_logon_semantics():
    ev = normalize_record_xml(FAILED_LOGON)
    assert ev.logon_type is LogonType.NETWORK
    assert ev.target_user == "WS01\\administrador"
    assert ev.source_ip == "192.168.56.66" and ev.workstation == "KALI"
    assert "Contraseña incorrecta" in ev.failure_reason
    assert "0xc000006a" in ev.summary and "192.168.56.66:51544" in ev.summary
    assert ev.category is EventCategory.AUTHENTICATION


def test_rdp_logon():
    ev = normalize_record_xml(RDP_LOGON)
    assert ev.logon_type is LogonType.REMOTE_INTERACTIVE
    assert ev.severity is Severity.LOW
    assert "RDP" in ev.summary and "CORP\\jperez" in ev.summary


def test_privileged_group_is_critical():
    ev = normalize_record_xml(ADMIN_GROUP_ADD)
    assert ev.base_severity is Severity.HIGH
    assert ev.severity is Severity.CRITICAL
    assert ev.target_user == "S-1-5-21-111-222-333-1005"
    assert "GRUPO PRIVILEGIADO" in ev.summary


def test_log_cleared_userdata_flattened():
    sec = normalize_record_xml(SECURITY_CLEARED)
    assert sec.data["SubjectUserName"] == "jperez"
    assert sec.severity is Severity.CRITICAL and sec.category is EventCategory.ANTI_FORENSICS
    assert "BORRADO por CORP\\jperez" in sec.summary
    sys_ = normalize_record_xml(SYSTEM_CLEARED)
    assert sys_.event_id == 104 and sys_.is_relevant
    assert "registro System fue BORRADO" in sys_.summary


def test_suspicious_service():
    ev = normalize_record_xml(PSEXEC_SERVICE)
    assert ev.severity is Severity.CRITICAL
    assert "SOSPECHOSO" in ev.summary and "PSEXESVC" in ev.summary


def test_classic_string_params():
    ev = normalize_record_xml(CLASSIC_6009)
    assert ev.data["param1"] == "10.00." and ev.data["param2"] == "22631"
    assert not ev.is_relevant


def test_windows_timestamp_with_7_decimals():
    ev = normalize_record_xml(WINDOWS_TS)
    assert ev.timestamp == datetime(2026, 11, 20, 5, 0, 0, 123456, tzinfo=timezone.utc)


@pytest.mark.parametrize("value", ["", "not-a-date"])
def test_bad_timestamps(value):
    assert parse_timestamp(value) is None


def test_fallbacks_from_binary_header():
    xml = event_xml(4624, time="").replace("<EventRecordID>100</EventRecordID>", "")
    ts = datetime(2020, 1, 1, tzinfo=timezone.utc)
    ev = normalize_record_xml(xml, fallback_record_id=77, fallback_timestamp=ts)
    assert ev.record_id == 77 and ev.timestamp == ts


@pytest.mark.parametrize("xml", ["", "<Foo/>", "<Event><EventData/></Event>",
                                 event_xml("abc"), event_xml(4624, time="")])
def test_invalid_records(xml):
    with pytest.raises(RecordParseError):
        normalize_record_xml(xml)


def test_external_entities_not_resolved(tmp_path):
    secret = tmp_path / "secret.txt"
    secret.write_text("TOP-SECRET")
    xxe = (f'<!DOCTYPE Event [<!ENTITY x SYSTEM "file://{secret.as_posix()}">]>'
           + event_xml(4624, '<Data Name="TargetUserName">&x;</Data>'))
    ev = normalize_record_xml(xxe)
    assert "TOP-SECRET" not in ev.get_field("TargetUserName")


def test_control_characters_tolerated():
    ev = normalize_record_xml(event_xml(4720, '<Data Name="TargetUserName">ev\x01il</Data>'))
    assert ev.get_field("TargetUserName") == "evil"
