"""Regresiones de §1.3 (PE-003, tareas programadas legítimas), v1.2.2. Todo en memoria."""

from __future__ import annotations

from evtx_analyzer.analysis.detectors import (DetectionConfig, DetectionContext,
                                              ScheduledTaskUpdateDetector)
from evtx_analyzer.analysis.sid_resolver import SidResolver
from evtx_analyzer.analysis.timeline import Timeline
from evtx_analyzer.core.models import Severity
from evtx_analyzer.core.task_xml import parse_task_content, task_changes
from evtx_analyzer.parser.xml_normalizer import normalize_record_xml
from factories import make_event

SVC = "\\Microsoft\\Windows\\SoftwareProtectionPlatform\\SvcRestartTask"
NS = "http://schemas.microsoft.com/windows/2004/02/mit/task"


def task_xml(command="%SystemRoot%\\system32\\sppsvc.exe", user="S-1-5-18",
             interval="PT30M", start="2019-03-25T11:22:45"):
    return (f'<?xml version="1.0" encoding="UTF-16"?><Task version="1.2" xmlns="{NS}">'
            f"<Triggers><TimeTrigger><Repetition><Interval>{interval}</Interval></Repetition>"
            f"<StartBoundary>{start}</StartBoundary></TimeTrigger></Triggers>"
            f'<Principals><Principal id="S"><UserId>{user}</UserId></Principal></Principals>'
            f"<Actions><Exec><Command>{command}</Command></Exec></Actions></Task>")


def update(i, *, task=SVC, actor="TEST\\DC1$", content=None, minutes=30, offset=0):
    data = {"TaskName": task}
    if content is not None:
        data["TaskContentNew"] = content
    return make_event(4702, i * minutes * 60 + offset, record_id=100 + i, subject_name=actor,
                      **data)


def detect(events):
    tl = Timeline(events)
    return ScheduledTaskUpdateDetector().detect(
        DetectionContext(tl, SidResolver(tl), DetectionConfig(), True))


def test_task_content_is_kept_by_the_normalizer():
    xml = ('<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>'
           '<Provider Name="Microsoft-Windows-Security-Auditing"/><EventID>4702</EventID>'
           '<TimeCreated SystemTime="2019-03-25T11:22:45.000Z"/><EventRecordID>7</EventRecordID>'
           '<Channel>Security</Channel><Computer>DC1.test.local</Computer></System><EventData>'
           f'<Data Name="TaskName">{SVC}</Data><Data Name="TaskContentNew">'
           + task_xml().replace("<", "&lt;").replace(">", "&gt;")
           + "</Data></EventData></Event>")
    ev = normalize_record_xml(xml)
    parsed = parse_task_content(ev.task_content)
    assert parsed is not None and "sppsvc.exe" in parsed.binary
    assert parsed.principal == "S-1-5-18" and parsed.triggers[0].startswith("TimeTrigger")


def test_start_boundary_alone_is_not_a_trigger_change():
    a = parse_task_content(task_xml(start="2019-03-25T11:22:45"))
    b = parse_task_content(task_xml(start="2019-03-25T11:52:45"))
    assert task_changes(a, b) == {}
    c = parse_task_content(task_xml(interval="PT5M"))
    assert set(task_changes(a, c)) == {"desencadenador"}


def test_builtin_task_by_machine_account_every_30_min_no_finding():
    assert detect([update(i) for i in range(4)]) == []
    assert detect([update(i, content=task_xml()) for i in range(4)]) == []
    assert detect([update(i, actor="NT AUTHORITY\\SYSTEM") for i in range(4)]) == []


def test_builtin_task_with_binary_change_is_a_finding():
    evs = [update(i, content=task_xml()) for i in range(3)]
    evs.append(update(3, content=task_xml(command="C:\\Users\\Public\\evil.exe")))
    [f] = detect(evs)
    assert f.rule_id == "PE-003" and f.severity is Severity.MEDIUM
    assert "binario" in f.description and "evil.exe" in f.description
    assert f.extra["changes"] == {"103": {"binario": (
        "%SystemRoot%\\system32\\sppsvc.exe", "C:\\Users\\Public\\evil.exe")}}


def test_user_task_outside_microsoft_windows_is_finding_even_if_periodic():
    [f] = detect([update(i, task="\\Updater", actor="CORP\\bob") for i in range(4)])
    assert f.extra["interval_seconds"] == 1800 and "cada 30 min" in f.description
    assert f.severity is Severity.MEDIUM


def test_builtin_path_by_user_account_is_not_exempt():
    assert len(detect([update(i, actor="CORP\\bob") for i in range(2)])) == 1


def test_without_task_content_description_claims_no_modification():
    [f] = detect([update(0, task="\\Updater", actor="CORP\\bob")])
    d = f.description.lower()
    assert "no consta" in d and "no puede determinarse qué se modificó" in d
    assert "acción o el desencadenador" not in d and "modificar la acción" not in d
    assert f.extra["content_available"] is False


def test_irregular_intervals_are_not_periodic():
    evs = [update(0, task="\\Updater", actor="CORP\\bob"),
           update(1, task="\\Updater", actor="CORP\\bob"),
           update(2, task="\\Updater", actor="CORP\\bob", offset=900)]
    [f] = detect(evs)
    assert f.extra["interval_seconds"] is None
