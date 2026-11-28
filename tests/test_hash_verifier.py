import hashlib

import pytest

from evtx_analyzer.core.hash_verifier import (
    HashCancelled, HashRecord, HashStage, HashVerifier, compare_records,
    compute_hashes, verify_expected,
)


def test_hashes_match_hashlib(evtx_file):
    data = evtx_file.read_bytes()
    rec = compute_hashes(evtx_file, chunk_size=4096)
    assert rec.md5 == hashlib.md5(data).hexdigest()
    assert rec.sha1 == hashlib.sha1(data).hexdigest()
    assert rec.sha256 == hashlib.sha256(data).hexdigest()
    assert rec.file_size == len(data)


def test_known_vector(tmp_path):
    f = tmp_path / "abc.bin"
    f.write_bytes(b"abc")
    rec = compute_hashes(f)
    assert rec.md5 == "900150983cd24fb0d6963f7d28e17f72"
    assert rec.sha256 == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    assert verify_expected(rec, "SHA-256", rec.sha256.upper())


def test_pre_post_intact(evtx_file):
    v = HashVerifier(evtx_file)
    v.compute_pre()
    result = v.compute_post()
    assert result.is_intact
    assert result.verdict.startswith("ÍNTEGRA")


def test_tampering_detected(evtx_file):
    v = HashVerifier(evtx_file)
    v.compute_pre()
    with evtx_file.open("r+b") as fh:
        fh.seek(5000)
        fh.write(b"\x00")
    result = v.compute_post()
    assert not result.is_intact
    assert set(result.mismatched_algorithms) == {"md5", "sha1", "sha256"}


def test_post_requires_pre(evtx_file):
    with pytest.raises(RuntimeError):
        HashVerifier(evtx_file).compute_post()


def test_progress_and_cancel(evtx_file):
    calls = []
    compute_hashes(evtx_file, chunk_size=8192, progress=lambda r, t: calls.append((r, t)))
    assert calls[-1][0] == calls[-1][1]
    with pytest.raises(HashCancelled):
        compute_hashes(evtx_file, cancel_flag=lambda: True)


def test_missing_file(tmp_path):
    with pytest.raises(FileNotFoundError):
        compute_hashes(tmp_path / "nope.evtx")


def test_record_roundtrip(evtx_file):
    rec = compute_hashes(evtx_file, HashStage.PRE_ANALYSIS)
    assert HashRecord.from_dict(rec.to_dict()) == rec
    assert compare_records(rec, rec).is_intact
