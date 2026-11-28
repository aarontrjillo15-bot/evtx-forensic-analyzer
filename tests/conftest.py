"""Fixtures compartidas: genera un archivo .evtx sintético (solo cabecera + datos)."""

import struct
import sys
import zlib
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))


def build_evtx_header(next_record_id: int = 151, chunks: int = 2, flags: int = 0) -> bytes:
    head = struct.pack("<8sQQQIHHHH", b"ElfFile\x00", 0, chunks - 1, next_record_id,
                       128, 2, 3, 4096, chunks)
    head = head.ljust(120, b"\x00")
    head += struct.pack("<I", flags)
    head += struct.pack("<I", zlib.crc32(head[:120]) & 0xFFFFFFFF)
    return head.ljust(4096, b"\x00")


@pytest.fixture
def evtx_file(tmp_path: Path) -> Path:
    path = tmp_path / "Security.evtx"
    path.write_bytes(build_evtx_header() + b"ElfChnk\x00" + b"\xAB" * 70_000)
    return path


@pytest.fixture
def dirty_evtx_file(tmp_path: Path) -> Path:
    path = tmp_path / "System.evtx"
    path.write_bytes(build_evtx_header(flags=0x1))
    return path
