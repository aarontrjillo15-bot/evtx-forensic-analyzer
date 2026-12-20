"""Identificación de la evidencia.

Documenta el archivo .evtx antes de analizarlo: nombre, tamaño, ruta de origen,
marcas de tiempo del sistema de archivos y la cabecera binaria del formato
ElfFile. La lectura de la cabecera es propia (``struct``) y no depende de
python-evtx, lo que permite validar que el archivo es realmente un EVTX y
detectar si quedó "sucio" (cerrado sin vaciar) antes de procesarlo.

Estructura de la cabecera (4096 bytes, se usan los primeros 128):

    off  tam  campo
    0    8    firma "ElfFile\\0"
    8    8    primer chunk
    16   8    último chunk
    24   8    siguiente record id
    32   4    tamaño de cabecera (128)
    36   2    versión menor
    38   2    versión mayor
    40   2    tamaño de bloque de cabecera (4096)
    42   2    número de chunks
    120  4    flags (0x1 = dirty, 0x2 = full)
    124  4    CRC32 de los primeros 120 bytes

Campos que solo se conocen tras el parsing (sistema operativo, equipo, canal,
rango temporal) se completan tras el parsing mediante ``EvidenceItem.enrich``.
"""

from __future__ import annotations

import os
import platform
import struct
import uuid
import zlib
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from .hash_verifier import HashRecord
from .text import fmt_dec
from .timeutils import from_iso, to_iso, utc_now

EVTX_SIGNATURE = b"ElfFile\x00"
EVTX_HEADER_STRUCT = struct.Struct("<8sQQQIHHHH")  # primeros 44 bytes
FLAG_DIRTY = 0x1
FLAG_FULL = 0x2


class InvalidEvidenceError(ValueError):
    """El archivo no es un registro EVTX válido."""


@dataclass(frozen=True)
class EvtxHeaderInfo:
    """Metadatos extraídos de la cabecera binaria del EVTX."""

    signature_valid: bool
    first_chunk: int
    last_chunk: int
    next_record_id: int
    header_size: int
    major_version: int
    minor_version: int
    header_block_size: int
    chunk_count: int
    flags: int
    checksum_stored: int
    checksum_computed: int

    @property
    def version(self) -> str:
        return f"{self.major_version}.{self.minor_version}"

    @property
    def is_dirty(self) -> bool:
        """El log no se cerró limpiamente (equipo apagado en caliente, copia en vivo)."""
        return bool(self.flags & FLAG_DIRTY)

    @property
    def is_full(self) -> bool:
        return bool(self.flags & FLAG_FULL)

    @property
    def checksum_valid(self) -> bool:
        return self.checksum_stored == self.checksum_computed

    @property
    def estimated_records(self) -> int:
        """Aproximación: el siguiente record id menos uno."""
        return max(self.next_record_id - 1, 0)

    def to_dict(self) -> dict:
        data = asdict(self)
        data.update(
            version=self.version,
            is_dirty=self.is_dirty,
            is_full=self.is_full,
            checksum_valid=self.checksum_valid,
            estimated_records=self.estimated_records,
        )
        return data


def read_evtx_header(file_path: str | os.PathLike) -> EvtxHeaderInfo:
    """Lee y valida la cabecera de un archivo .evtx (solo lectura)."""
    path = Path(file_path)
    with path.open("rb") as fh:
        raw = fh.read(128)
    if len(raw) < 128:
        raise InvalidEvidenceError(f"Archivo demasiado pequeño para ser EVTX: {path.name}")

    (sig, first, last, next_id, hsize, minor, major, block, chunks) = \
        EVTX_HEADER_STRUCT.unpack_from(raw, 0)
    flags, checksum = struct.unpack_from("<II", raw, 120)

    if sig != EVTX_SIGNATURE:
        raise InvalidEvidenceError(
            f"Firma inválida en {path.name}: se esperaba 'ElfFile', se encontró {sig!r}"
        )

    return EvtxHeaderInfo(
        signature_valid=True,
        first_chunk=first,
        last_chunk=last,
        next_record_id=next_id,
        header_size=hsize,
        major_version=major,
        minor_version=minor,
        header_block_size=block,
        chunk_count=chunks,
        flags=flags,
        checksum_stored=checksum,
        checksum_computed=zlib.crc32(raw[:120]) & 0xFFFFFFFF,
    )


@dataclass
class EvidenceItem:
    """Ficha de identificación de una evidencia .evtx."""

    evidence_id: str
    file_name: str
    source_path: str
    file_size: int
    evidence_type: str = "Registro de eventos de Windows (.evtx)"
    fs_created: Optional[datetime] = None
    fs_modified: Optional[datetime] = None
    fs_accessed: Optional[datetime] = None
    registered_at: datetime = field(default_factory=utc_now)
    registered_by: str = ""
    acquisition_host: str = field(default_factory=platform.node)
    acquisition_os: str = field(default_factory=lambda: f"{platform.system()} {platform.release()}")
    header: Optional[EvtxHeaderInfo] = None
    hashes: list[HashRecord] = field(default_factory=list)
    # Completados tras el parsing:
    source_computer: str = ""
    source_os: str = ""
    channels: list[str] = field(default_factory=list)
    first_event: Optional[datetime] = None
    last_event: Optional[datetime] = None
    total_records: int = 0
    users_found: list[str] = field(default_factory=list)
    notes: str = ""
    #: saltos de EventRecordID en los primeros registros (posible exportación filtrada)
    looks_filtered: bool = False

    # --- consultas -----------------------------------------------------
    @property
    def pre_hash(self) -> Optional[HashRecord]:
        return next((h for h in self.hashes if h.stage.value == "pre"), None)

    @property
    def post_hash(self) -> Optional[HashRecord]:
        return next((h for h in reversed(self.hashes) if h.stage.value == "post"), None)

    @property
    def size_human(self) -> str:
        size = float(self.file_size)
        for unit in ("B", "KB", "MB", "GB"):
            if size < 1024 or unit == "GB":
                return f"{size:.0f} {unit}" if unit == "B" else f"{fmt_dec(size, 2)} {unit}"
            size /= 1024
        return f"{fmt_dec(size, 2)} GB"

    def enrich(self, *, computer: str = "", os_name: str = "", channels=None,
               first_event=None, last_event=None, total_records: int = 0,
               users=None, looks_filtered: Optional[bool] = None) -> None:
        """Completa la ficha con datos obtenidos durante el análisis."""
        self.source_computer = computer or self.source_computer
        self.source_os = os_name or self.source_os
        self.channels = sorted(set(channels or self.channels))
        self.first_event = first_event or self.first_event
        self.last_event = last_event or self.last_event
        self.total_records = total_records or self.total_records
        self.users_found = sorted(set(users or self.users_found))
        if looks_filtered is not None:
            self.looks_filtered = bool(looks_filtered)

    # --- serialización -------------------------------------------------
    def to_dict(self) -> dict:
        return {
            "evidence_id": self.evidence_id,
            "file_name": self.file_name,
            "source_path": self.source_path,
            "file_size": self.file_size,
            "evidence_type": self.evidence_type,
            "fs_created": to_iso(self.fs_created),
            "fs_modified": to_iso(self.fs_modified),
            "fs_accessed": to_iso(self.fs_accessed),
            "registered_at": to_iso(self.registered_at),
            "registered_by": self.registered_by,
            "acquisition_host": self.acquisition_host,
            "acquisition_os": self.acquisition_os,
            "header": self.header.to_dict() if self.header else None,
            "hashes": [h.to_dict() for h in self.hashes],
            "source_computer": self.source_computer,
            "source_os": self.source_os,
            "channels": list(self.channels),
            "first_event": to_iso(self.first_event),
            "last_event": to_iso(self.last_event),
            "total_records": self.total_records,
            "users_found": list(self.users_found),
            "notes": self.notes,
            "looks_filtered": self.looks_filtered,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "EvidenceItem":
        header = data.get("header")
        if header:
            fields = EvtxHeaderInfo.__dataclass_fields__
            header = EvtxHeaderInfo(**{k: v for k, v in header.items() if k in fields})
        return cls(
            evidence_id=data["evidence_id"],
            file_name=data["file_name"],
            source_path=data["source_path"],
            file_size=int(data["file_size"]),
            evidence_type=data.get("evidence_type", cls.evidence_type),
            fs_created=from_iso(data.get("fs_created")),
            fs_modified=from_iso(data.get("fs_modified")),
            fs_accessed=from_iso(data.get("fs_accessed")),
            registered_at=from_iso(data.get("registered_at")) or utc_now(),
            registered_by=data.get("registered_by", ""),
            acquisition_host=data.get("acquisition_host", ""),
            acquisition_os=data.get("acquisition_os", ""),
            header=header,
            hashes=[HashRecord.from_dict(h) for h in data.get("hashes", [])],
            source_computer=data.get("source_computer", ""),
            source_os=data.get("source_os", ""),
            channels=list(data.get("channels", [])),
            first_event=from_iso(data.get("first_event")),
            last_event=from_iso(data.get("last_event")),
            total_records=int(data.get("total_records", 0)),
            users_found=list(data.get("users_found", [])),
            notes=data.get("notes", ""),
            looks_filtered=bool(data.get("looks_filtered", False)),
        )


def identify_evidence(file_path: str | os.PathLike, registered_by: str = "",
                      strict: bool = True) -> EvidenceItem:
    """Construye la ficha de identificación de un archivo .evtx.

    Args:
        file_path: ruta del archivo.
        registered_by: investigador que registra la evidencia.
        strict: si es ``True``, rechaza archivos sin firma EVTX válida.
    """
    path = Path(file_path)
    if not path.is_file():
        raise FileNotFoundError(f"No existe la evidencia: {path}")

    header: Optional[EvtxHeaderInfo]
    try:
        header = read_evtx_header(path)
    except InvalidEvidenceError:
        if strict:
            raise
        header = None

    st = path.stat()
    # En Windows st_ctime es la creación; en Unix es el cambio de metadatos.
    created = getattr(st, "st_birthtime", None) or st.st_ctime
    return EvidenceItem(
        evidence_id=f"EV-{uuid.uuid4().hex[:8].upper()}",
        file_name=path.name,
        source_path=str(path.resolve()),
        file_size=st.st_size,
        fs_created=_ts(created),
        fs_modified=_ts(st.st_mtime),
        fs_accessed=_ts(st.st_atime),
        registered_by=registered_by,
        header=header,
    )


def _ts(epoch: float) -> datetime:
    return datetime.fromtimestamp(epoch, tz=timezone.utc).replace(microsecond=0)
