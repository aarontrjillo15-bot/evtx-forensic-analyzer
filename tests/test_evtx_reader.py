"""Pruebas de integración contra archivos .evtx reales (ver tests/fixtures/README.md)."""

from pathlib import Path

import pytest

pytest.importorskip("Evtx")

from evtx_analyzer.core.evidence import identify_evidence
from evtx_analyzer.core.models import Severity
from evtx_analyzer.parser.evtx_reader import (
    EvtxReadError, EvtxReader, ParseCancelled, read_evtx,
)

FIX = Path(__file__).parent / "fixtures"
SECURITY = FIX / "sample_security.evtx"
SYSTEM = FIX / "sample_system.evtx"


@pytest.fixture(scope="module")
def security():
    return read_evtx(SECURITY)


@pytest.fixture(scope="module")
def system():
    return read_evtx(SYSTEM)


def test_security_full_parse(security):
    events, stats = security
    assert stats.records_seen == stats.records_parsed == len(events) == 2261
    assert stats.records_failed == 0 and stats.success_rate == 100.0
    assert stats.chunks_total == stats.chunks_processed == 26
    assert stats.chunks_bad_checksum == []
    assert stats.by_event_id[4624] == 583 and stats.by_event_id[4720] == 2
    assert stats.header_dirty is True
    assert events == sorted(events, key=lambda e: (e.timestamp, e.record_id))


def test_security_semantics(security):
    events, stats = security
    created = [e for e in events if e.event_id == 4720]
    assert {e.target_user for e in created} == {"WIN-03DLIIOFRRA\\fsir", "WIN-03DLIIOFRRA\\archir"}
    assert "fsir" in stats.users and "archir" in stats.users
    first = events[0]
    assert first.process_id == 456 and first.thread_id == 460
    # A5 (v1.2.2): source_file es la clave por ruta completa; source_name, el nombre a mostrar.
    assert all(e.source_file == str(SECURITY) and e.source_name == SECURITY.name for e in events)


def test_system_os_and_services(system):
    events, stats = system
    assert stats.records_parsed == 1601 and stats.records_failed == 0
    assert stats.os_version.startswith("Windows 7 / Server 2008 R2")
    services = [e for e in events if e.event_id == 7045]
    assert len(services) == 12
    assert all(e.severity >= Severity.HIGH for e in services)


def test_only_relevant_and_event_filter():
    reader = EvtxReader(SYSTEM, only_relevant=True)
    events = list(reader.iter_events())
    assert {e.event_id for e in events} == {7045}
    assert reader.stats.records_parsed == 1601 and reader.stats.records_yielded == 12
    assert {e.event_id for e in EvtxReader(SECURITY, event_ids=[4720, 4726]).iter_events()} == {4720}


def test_progress_and_cancel():
    calls = []
    EvtxReader(SYSTEM, event_ids=[1]).read_all(progress=lambda d, t: calls.append((d, t)))
    assert calls[-1] == (9, 9)
    with pytest.raises(ParseCancelled):
        EvtxReader(SYSTEM).read_all(cancel_flag=lambda: True)


def test_enriches_evidence(system):
    _, stats = system
    item = identify_evidence(SYSTEM)
    stats.apply_to(item)
    assert item.source_computer == "WKS-WIN764BITB.shieldbase.local"
    assert item.total_records == 1601 and item.channels == ["System"]
    assert item.first_event.year == 2012


def test_evidence_untouched_by_parsing(tmp_path):
    from evtx_analyzer.core.hash_verifier import compute_hashes
    before = compute_hashes(SYSTEM)
    EvtxReader(SYSTEM, event_ids=[7045]).read_all()
    assert compute_hashes(SYSTEM).sha256 == before.sha256


@pytest.mark.parametrize("content", [b"", b"MZ" + b"\0" * 300])
def test_invalid_files(tmp_path, content):
    f = tmp_path / "bad.evtx"
    f.write_bytes(content)
    with pytest.raises(EvtxReadError):
        list(EvtxReader(f).iter_events())
    with pytest.raises(EvtxReadError):
        list(EvtxReader(tmp_path / "missing.evtx").iter_events())


def test_engine_on_real_fixtures():
    from evtx_analyzer.analysis.engine import ForensicAnalyzer
    calls = []
    result = ForensicAnalyzer().analyze_files([SECURITY, SYSTEM],
                                              progress=lambda *a: calls.append(a))
    assert {c[0] for c in calls} == {SECURITY.name, SYSTEM.name}
    titles = [f.title for f in result.findings]
    assert "Cuenta creada y elevada a administrador: WIN-03DLIIOFRRA\\fsir" in titles
    assert "Servicio sospechoso instalado: PsExec" in titles
    assert "Servicio sospechoso instalado: BCWipe service" in titles
    pr = [f for f in result.findings if f.rule_id == "PR-001"]
    assert {f.title for f in pr} == {
        "WIN-03DLIIOFRRA\\fsir añadido al grupo Builtin\\Administrators",
        "WIN-03DLIIOFRRA\\archir añadido al grupo Builtin\\Administrators"}
    assert not any(f.rule_id == "AF-002" for f in result.findings)  # sin registros faltantes
    assert result.summary.max_severity is Severity.CRITICAL
    assert result.summary.total_events == 2261 + 1601


def test_record_progress_and_fetch_xml():
    from evtx_analyzer.parser.evtx_reader import count_expected_records, fetch_record_xml
    assert count_expected_records(SYSTEM) == 1601
    calls = []
    EvtxReader(SYSTEM, event_ids=[7045]).read_all(record_progress=lambda s, t: calls.append((s, t)))
    assert calls[0] == (50, 1601) and calls[-1] == (1601, 1601)
    xml = fetch_record_xml(SECURITY, 1)
    assert "<EventID" in xml and "4608" in xml and "\n  <System>" in xml
    assert fetch_record_xml(SECURITY, 999_999) is None


def test_engine_record_progress():
    from evtx_analyzer.analysis.engine import ForensicAnalyzer
    calls, stages = [], []
    ForensicAnalyzer().analyze_files([SYSTEM], record_progress=lambda *a: calls.append(a),
                                     stage=stages.append)
    assert calls[-1] == (SYSTEM.name, 1601, 1601)
    assert stages[-1].startswith("Correlacionando")
