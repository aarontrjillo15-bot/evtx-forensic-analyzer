import pytest

from evtx_analyzer.core.evidence import (
    EvidenceItem, InvalidEvidenceError, identify_evidence, read_evtx_header,
)


def test_header_parsed(evtx_file):
    h = read_evtx_header(evtx_file)
    assert h.signature_valid and h.version == "3.2"
    assert h.chunk_count == 2 and h.estimated_records == 150
    assert h.checksum_valid and not h.is_dirty


def test_dirty_flag(dirty_evtx_file):
    assert read_evtx_header(dirty_evtx_file).is_dirty


def test_rejects_non_evtx(tmp_path):
    f = tmp_path / "fake.evtx"
    f.write_bytes(b"MZ" + b"\x00" * 200)
    with pytest.raises(InvalidEvidenceError):
        identify_evidence(f)
    assert identify_evidence(f, strict=False).header is None


def test_identify_and_roundtrip(evtx_file):
    item = identify_evidence(evtx_file, registered_by="Analista")
    assert item.file_name == "Security.evtx"
    assert item.file_size == evtx_file.stat().st_size
    assert item.evidence_id.startswith("EV-")
    clone = EvidenceItem.from_dict(item.to_dict())
    assert clone.to_dict() == item.to_dict()
