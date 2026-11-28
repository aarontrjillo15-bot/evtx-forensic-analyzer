from datetime import datetime, timedelta, timezone

from evtx_analyzer.analysis.sessions import build_sessions, normalize_logon_id
from evtx_analyzer.analysis.timeline import Timeline
from evtx_analyzer.core.models import EventCategory, EvtxEvent, Severity

T0 = datetime(2026, 11, 20, 8, 0, tzinfo=timezone.utc)
SEC = "Microsoft-Windows-Security-Auditing"


def ev(rid, eid, minutes, src="Security.evtx", **data):
    return EvtxEvent(record_id=rid, event_id=eid, timestamp=T0 + timedelta(minutes=minutes),
                     channel="Security", provider=SEC, computer="WS01", data=data,
                     source_file=src)


def sample():
    return [
        ev(5, 4625, 30, TargetUserName="admin", IpAddress="10.0.0.9", LogonType="3"),
        ev(1, 4624, 0, TargetUserName="ana", TargetLogonId="0x10", LogonType="2"),
        ev(2, 4672, 0, SubjectUserName="ana", SubjectLogonId="0x0000000000000010"),
        ev(3, 4647, 45, TargetUserName="ana", TargetLogonId="0x10"),
        ev(4, 4634, 45, TargetUserName="ana", TargetLogonId="0x10", LogonType="2"),
        ev(9, 4720, 60 * 30, TargetUserName="backdoor", SubjectUserName="ana"),
        ev(1, 4624, 0, TargetUserName="ana", TargetLogonId="0x10", LogonType="2"),  # duplicado
    ]


def test_sorted_and_deduplicated():
    tl = Timeline(sample())
    assert len(tl) == 6
    assert [e.record_id for e in tl] == [1, 2, 5, 3, 4, 9]
    assert tl.start == T0 and tl.span == timedelta(hours=30)


def test_same_record_id_in_different_files_kept():
    tl = Timeline([ev(1, 4624, 0), ev(1, 4624, 0, src="Other.evtx")])
    assert len(tl) == 2


def test_filters():
    tl = Timeline(sample())
    assert [e.event_id for e in tl.filter(event_ids=[4625])] == [4625]
    assert len(tl.filter(start=T0 + timedelta(minutes=40))) == 3
    assert {e.event_id for e in tl.filter(min_severity=Severity.HIGH)} == {4720}
    assert len(tl.filter(categories=[EventCategory.SESSION])) == 2
    assert len(tl.filter(ip="10.0.0.9")) == 1
    assert len(tl.filter(user="backdoor")) == 1
    assert len(tl.filter(text="privilegios")) == 1


def test_histogram_and_counts():
    tl = Timeline(sample())
    hist = dict(tl.histogram("hour"))
    assert hist[T0] == 5 and hist[T0 + timedelta(hours=30)] == 1
    assert tl.count_by("event_id")[4624] == 1


def test_gaps():
    tl = Timeline(sample())
    gaps = tl.find_gaps(timedelta(hours=24))
    assert len(gaps) == 1 and gaps[0].duration > timedelta(hours=29)
    assert tl.record_id_gaps() == [("Security.evtx", 5, 9)]


def test_export(tmp_path):
    tl = Timeline(sample())
    csv_path = tl.export_csv(tmp_path / "out" / "timeline.csv")
    text = csv_path.read_text(encoding="utf-8-sig")
    assert text.splitlines()[0].startswith("timestamp_utc,record_id,event_id")
    assert len(text.splitlines()) == 7
    import json
    data = json.loads(tl.export_json(tmp_path / "t.json").read_text(encoding="utf-8"))
    assert data["total"] == 6 and data["events"][0]["event_id"] == 4624


def test_sessions():
    sessions = build_sessions(Timeline(sample()))
    assert len(sessions) == 1
    s = sessions[0]
    assert s.user == "ana" and s.privileged and not s.is_open
    assert s.duration == timedelta(minutes=45) and s.end_event_id == 4647
    assert 4 in s.related_records


def test_open_session_and_system_filter():
    evs = [ev(1, 4624, 0, TargetUserName="SYSTEM", TargetLogonId="0x3e7", LogonType="5"),
           ev(2, 4624, 1, TargetUserName="bob", TargetLogonId="0x20", LogonType="10",
              IpAddress="1.2.3.4")]
    sessions = build_sessions(evs)
    assert [s.user for s in sessions] == ["bob"]
    assert sessions[0].is_open and sessions[0].is_remote
    assert len(build_sessions(evs, include_system=True)) == 2


def test_logon_id_normalization():
    assert normalize_logon_id("0x0000000000016766") == normalize_logon_id("0x16766") == 0x16766
    assert normalize_logon_id("-") is None
