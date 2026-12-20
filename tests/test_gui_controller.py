from datetime import datetime, timezone
from pathlib import Path

import pytest

pytest.importorskip("Evtx")

from evtx_analyzer.core.case_manager import CaseValidationError
from evtx_analyzer.core.models import Severity
from evtx_analyzer.gui.controller import (
    AppController, TimelineQuery, fmt_int, human_duration, human_size, parse_date,
    parse_event_ids,
)

SYSTEM = Path(__file__).parent / "fixtures" / "sample_system.evtx"


class Rep:
    def __init__(self):
        self.calls = []

    def progress(self, f, m=""):
        self.calls.append((f, m))

    def cancelled(self):
        return False


FORM = {"case_number": "CASO-2026-0100", "case_name": "Prueba GUI", "investigator": "Analista",
        "analysis_date": "2026-11-28", "organization": "UTP"}


@pytest.fixture(scope="module")
def analyzed(tmp_path_factory):
    ctl = AppController(tmp_path_factory.mktemp("cases"))
    events = []
    ctl.subscribe(events.append)
    ctl.create_case(FORM)
    rep = Rep()
    ctl.add_evidence(str(SYSTEM), rep)
    ctl.analyze(rep)
    return ctl, rep, events


def test_helpers():
    assert parse_event_ids("4624, 4625;4720 abc") == [4624, 4625, 4720]
    assert parse_date("2026-11-28") == datetime(2026, 11, 28, tzinfo=timezone.utc)
    assert parse_date("2026-11-28", end_of_day=True).hour == 23
    assert parse_date("") is None
    with pytest.raises(ValueError):
        parse_date("28/11/2026")
    # Convención española en las dos: coma decimal en el tamaño, punto de millar
    # en la cantidad. Antes el panel escribía «2.1 MB» junto a «3.862 registros».
    assert human_size(2166784) == "2,1 MB" and fmt_int(3862) == "3.862"
    assert human_duration(3600 * 5 + 120) == "5 h 2 min"
    assert human_duration(86400 * 400).endswith("años")


def test_case_lifecycle_and_status(tmp_path):
    ctl = AppController(tmp_path)
    assert ctl.case_status()["state"] == "idle"
    with pytest.raises(CaseValidationError):
        ctl.add_evidence(str(SYSTEM))
    ctl.create_case(FORM)
    assert ctl.case.analysis_date.date().isoformat() == "2026-11-28"
    assert ctl.case_status()["state"] == "empty"
    with pytest.raises(CaseValidationError):
        ctl.add_evidence(str(tmp_path / "notes.txt"))
    with pytest.raises(CaseValidationError):
        ctl.analyze()
    ctl.update_case({"case_name": "Nombre nuevo"})
    assert ctl.open_case("CASO-2026-0100").case_name == "Nombre nuevo"
    assert ctl.list_cases()[0]["case_number"] == "CASO-2026-0100"


def test_analysis_flow(analyzed):
    ctl, rep, events = analyzed
    assert {"case", "evidence"} - set(events) == {"evidence"}  # la vista notifica 'evidence'
    msgs = [m for _, m in rep.calls]
    assert any(m.startswith("Calculando MD5 / SHA-1 / SHA-256") for m in msgs)
    assert any(m.startswith("Procesando registro") and "de 1.601" in m for m in msgs)
    assert any(m.startswith("Verificando integridad POST") for m in msgs)
    assert rep.calls[-1] == (1.0, "Análisis completado")
    status = ctl.case_status()
    assert status["state"] == "analyzed" and status["integrity"] is True
    item = ctl.case.evidence[0]
    assert item.source_os.startswith("Windows 7") and item.post_hash is not None
    exports = ctl.manager.exports_dir(ctl.case)
    assert (exports / "analisis.json").exists() and (exports / "timeline_relevante.csv").exists()


def test_timeline_queries(analyzed):
    ctl, _, _ = analyzed
    assert len(ctl.query_timeline(TimelineQuery())) == 12
    assert len(ctl.query_timeline(TimelineQuery(only_relevant=False))) == 1601
    crit = ctl.query_timeline(TimelineQuery(min_severity=Severity.CRITICAL))
    assert len(crit) == 5 and all(e.severity is Severity.CRITICAL for e in crit)
    assert len(ctl.query_timeline(TimelineQuery(text="psexesvc"))) == 4
    assert len(ctl.query_timeline(TimelineQuery(event_ids=[7036], only_relevant=False))) == 1288
    q = TimelineQuery(start=parse_date("2012-04-05"), end=parse_date("2012-04-05", True))
    assert all(e.timestamp.day == 5 for e in ctl.query_timeline(q))


def test_finding_drilldown_details_and_xml(analyzed):
    ctl, _, _ = analyzed
    psexec = next(f for f in ctl.result.findings if f.title.endswith("PsExec"))
    q = ctl.finding_query(psexec)
    events = list(ctl.query_timeline(q))
    assert len(events) == 4 and {e.event_id for e in events} == {7045}
    details = dict(ctl.event_details(events[0]))
    assert details["Severidad"] == "Crítico" and "PsExec" in details["Interpretación"]
    xml = ctl.event_xml(events[0])
    assert f"<EventRecordID>{events[0].record_id}</EventRecordID>" in xml


def test_manual_verification(analyzed):
    ctl, _, _ = analyzed
    eid = ctl.case.evidence[0].evidence_id
    assert ctl.verify_now(eid).is_intact
    assert ctl.case.custody_log[-1].action == "HASH_MANUAL"
