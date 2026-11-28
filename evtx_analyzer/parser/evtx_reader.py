"""Etapa 4: lectura forense en streaming de archivos .evtx con python-evtx.

Principios aplicados:

* **Solo lectura**: python-evtx proyecta el archivo con ``mmap`` en modo
  ``ACCESS_READ``; la evidencia nunca se abre para escritura.
* **Streaming**: los eventos se generan uno a uno (``iter_events``). La memoria
  usada no depende del tamaño del archivo, salvo que el llamador acumule los
  eventos (``read_all``).
* **Tolerancia a daños**: un chunk o registro corrupto se documenta en
  ``ParseStats.errors`` y el análisis continúa con el siguiente. Las sumas
  de control CRC32 de cada chunk se verifican y se informan.
* **Trazabilidad**: cada evento conserva ``source_file`` y ``record_id``.
"""

from __future__ import annotations

import os
import time
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterable, Iterator, Optional

import Evtx.Evtx as pyevtx

from ..core.event_catalog import ALL_RELEVANT_IDS
from ..core.evidence import EvidenceItem, InvalidEvidenceError, read_evtx_header
from ..core.interpretation import is_system_account
from ..core.models import EvtxEvent
from .xml_normalizer import RecordParseError, normalize_record_xml

#: (chunks_procesados, chunks_totales)
ProgressCallback = Callable[[int, int], None]
MAX_ERRORS_KEPT = 200


class EvtxReadError(Exception):
    """El archivo no puede abrirse como EVTX."""


class ParseCancelled(Exception):
    """El usuario canceló la lectura."""


@dataclass
class ParseError:
    chunk: int
    record_offset: Optional[int]
    record_id: Optional[int]
    message: str

    def to_dict(self) -> dict:
        return dict(self.__dict__)


@dataclass
class ParseStats:
    """Estadísticas y metadatos obtenidos durante la lectura."""

    file_path: str
    chunks_total: int = 0
    chunks_processed: int = 0
    chunks_bad_checksum: list[int] = field(default_factory=list)
    records_seen: int = 0
    records_parsed: int = 0
    records_yielded: int = 0
    records_failed: int = 0
    errors: list[ParseError] = field(default_factory=list)
    by_event_id: Counter = field(default_factory=Counter)
    by_channel: Counter = field(default_factory=Counter)
    by_provider: Counter = field(default_factory=Counter)
    computers: Counter = field(default_factory=Counter)
    users: Counter = field(default_factory=Counter)
    first_event: Optional[datetime] = None
    last_event: Optional[datetime] = None
    os_version: str = ""
    header_dirty: bool = False
    duration_seconds: float = 0.0

    def _observe(self, ev: EvtxEvent) -> None:
        self.records_parsed += 1
        self.by_event_id[ev.event_id] += 1
        if ev.channel:
            self.by_channel[ev.channel] += 1
        if ev.provider:
            self.by_provider[ev.provider] += 1
        if ev.computer:
            self.computers[ev.computer] += 1
        if self.first_event is None or ev.timestamp < self.first_event:
            self.first_event = ev.timestamp
        if self.last_event is None or ev.timestamp > self.last_event:
            self.last_event = ev.timestamp
        if ev.is_relevant:
            user = ev.target_user.split("\\")[-1]
            if user and not user.upper().startswith("S-1-") and not is_system_account(user):
                self.users[user] += 1
        if ev.event_id == 6009 and not self.os_version:
            self.os_version = windows_version_from_6009(ev)

    def _error(self, err: ParseError) -> None:
        self.records_failed += 1
        if len(self.errors) < MAX_ERRORS_KEPT:
            self.errors.append(err)

    @property
    def success_rate(self) -> float:
        return 100.0 if not self.records_seen else 100.0 * self.records_parsed / self.records_seen

    @property
    def relevant_count(self) -> int:
        return sum(c for eid, c in self.by_event_id.items() if eid in ALL_RELEVANT_IDS)

    def apply_to(self, evidence: EvidenceItem) -> None:
        """Completa la ficha de identificación (Etapa 2) con lo hallado."""
        evidence.enrich(
            computer=self.computers.most_common(1)[0][0] if self.computers else "",
            os_name=self.os_version,
            channels=list(self.by_channel),
            first_event=self.first_event,
            last_event=self.last_event,
            total_records=self.records_parsed,
            users=list(self.users),
        )

    def to_dict(self) -> dict:
        return {
            "file_path": self.file_path,
            "chunks_total": self.chunks_total,
            "chunks_processed": self.chunks_processed,
            "chunks_bad_checksum": list(self.chunks_bad_checksum),
            "records_seen": self.records_seen,
            "records_parsed": self.records_parsed,
            "records_yielded": self.records_yielded,
            "records_failed": self.records_failed,
            "success_rate": round(self.success_rate, 2),
            "errors": [e.to_dict() for e in self.errors],
            "by_event_id": {str(k): v for k, v in self.by_event_id.most_common()},
            "by_channel": dict(self.by_channel),
            "by_provider": dict(self.by_provider),
            "computers": dict(self.computers),
            "users": dict(self.users),
            "first_event": self.first_event.isoformat() if self.first_event else None,
            "last_event": self.last_event.isoformat() if self.last_event else None,
            "os_version": self.os_version,
            "header_dirty": self.header_dirty,
            "duration_seconds": round(self.duration_seconds, 3),
        }


_NT_VERSIONS = {
    "5.0": "Windows 2000", "5.1": "Windows XP", "5.2": "Windows XP x64 / Server 2003",
    "6.0": "Windows Vista / Server 2008", "6.1": "Windows 7 / Server 2008 R2",
    "6.2": "Windows 8 / Server 2012", "6.3": "Windows 8.1 / Server 2012 R2",
}


def windows_version_from_6009(ev: EvtxEvent) -> str:
    """Interpreta el evento 6009 (EventLog, arranque) para identificar el SO.

    Ejemplo de datos: param1='6.01.', param2='7601', param3='Service Pack 1'.
    """
    raw = ev.get_field("param1").strip(". ")
    build = ev.get_field("param2").strip()
    sp = ev.get_field("param3").strip()
    try:
        major, minor = raw.split(".")[:2]
        key = f"{int(major)}.{int(minor)}"
    except ValueError:
        return ""
    if key == "10.0":
        name = "Windows 11 / Server 2025" if build.isdigit() and int(build) >= 22000 \
            else "Windows 10 / Server 2016-2022"
    else:
        name = _NT_VERSIONS.get(key, f"Windows NT {key}")
    detail = ", ".join(x for x in (f"build {build}" if build else "", sp) if x)
    return f"{name} (NT {key}{', ' + detail if detail else ''})"


class EvtxReader:
    """Lector de un archivo .evtx.

    Ejemplo::

        reader = EvtxReader("Security.evtx", only_relevant=True)
        for event in reader.iter_events():
            print(event.timestamp, event.event_id, event.summary)
        print(reader.stats.to_dict())
    """

    def __init__(self, file_path: str | os.PathLike, *,
                 event_ids: Optional[Iterable[int]] = None,
                 only_relevant: bool = False,
                 keep_xml: bool = False,
                 verify_checksums: bool = True):
        self.path = Path(file_path)
        self.event_ids = frozenset(event_ids) if event_ids else None
        self.only_relevant = only_relevant
        self.keep_xml = keep_xml
        self.verify_checksums = verify_checksums
        self.stats = ParseStats(file_path=str(self.path))

    # --- filtro -------------------------------------------------------------
    def _wanted(self, ev: EvtxEvent) -> bool:
        if self.event_ids is not None and ev.event_id not in self.event_ids:
            return False
        if self.only_relevant and not ev.is_relevant:
            return False
        return True

    # --- lectura --------------------------------------------------------------
    def _open_check(self) -> None:
        if not self.path.is_file():
            raise EvtxReadError(f"No existe el archivo: {self.path}")
        if self.path.stat().st_size == 0:
            raise EvtxReadError(f"Archivo vacío: {self.path.name}")
        try:
            header = read_evtx_header(self.path)
        except InvalidEvidenceError as exc:
            raise EvtxReadError(str(exc)) from exc
        self.stats.header_dirty = header.is_dirty

    def iter_events(self, progress: Optional[ProgressCallback] = None,
                    cancel_flag: Optional[Callable[[], bool]] = None) -> Iterator[EvtxEvent]:
        """Genera los eventos del archivo en el orden físico de los chunks."""
        self._open_check()
        stats = self.stats
        source = self.path.name
        t0 = time.perf_counter()
        try:
            with pyevtx.Evtx(str(self.path)) as log:
                chunks = list(log.chunks())
                stats.chunks_total = len(chunks)
                for idx, chunk in enumerate(chunks):
                    if cancel_flag is not None and cancel_flag():
                        raise ParseCancelled(f"Lectura cancelada en el chunk {idx}")
                    if self.verify_checksums:
                        try:
                            if not chunk.verify():
                                stats.chunks_bad_checksum.append(idx)
                        except Exception:
                            stats.chunks_bad_checksum.append(idx)
                    yield from self._iter_chunk(idx, chunk, source)
                    stats.chunks_processed += 1
                    if progress is not None:
                        progress(stats.chunks_processed, stats.chunks_total)
        except (ParseCancelled, EvtxReadError):
            raise
        except (OSError, ValueError) as exc:
            raise EvtxReadError(f"No se pudo abrir {self.path.name}: {exc}") from exc
        finally:
            stats.duration_seconds = time.perf_counter() - t0

    def _iter_chunk(self, idx: int, chunk, source: str) -> Iterator[EvtxEvent]:
        stats = self.stats
        try:
            records = chunk.records()
            while True:
                try:
                    record = next(records)
                except StopIteration:
                    break
                stats.records_seen += 1
                rid, ts, offset = _record_header(record)
                try:
                    ev = normalize_record_xml(record.xml(), source, self.keep_xml,
                                              fallback_record_id=rid,
                                              fallback_timestamp=ts)
                except Exception as exc:  # noqa: BLE001 - incluye RecordParseError
                    stats._error(ParseError(idx, offset, rid, f"{type(exc).__name__}: {exc}"))
                    continue
                stats._observe(ev)
                if self._wanted(ev):
                    stats.records_yielded += 1
                    yield ev
        except Exception as exc:  # chunk ilegible: se documenta y se sigue
            stats._error(ParseError(idx, None, None, f"Chunk dañado: {type(exc).__name__}: {exc}"))

    def read_all(self, progress: Optional[ProgressCallback] = None,
                 cancel_flag: Optional[Callable[[], bool]] = None) -> list[EvtxEvent]:
        """Lee todos los eventos (filtrados) y los devuelve ordenados por tiempo."""
        events = list(self.iter_events(progress, cancel_flag))
        events.sort(key=lambda e: (e.timestamp, e.record_id))
        return events


def _record_header(record) -> tuple[Optional[int], Optional[datetime], Optional[int]]:
    """Datos de la cabecera binaria del registro (útiles si el XML está dañado)."""
    rid = ts = offset = None
    try:
        offset = record.offset()
        rid = record.record_num()
        ts = record.timestamp()
        if ts is not None and ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
    except Exception:
        pass
    return rid, ts, offset


def read_evtx(file_path: str | os.PathLike, **kwargs) -> tuple[list[EvtxEvent], ParseStats]:
    """Atajo: lee un archivo y devuelve ``(eventos_ordenados, estadísticas)``."""
    progress = kwargs.pop("progress", None)
    cancel_flag = kwargs.pop("cancel_flag", None)
    reader = EvtxReader(file_path, **kwargs)
    events = reader.read_all(progress, cancel_flag)
    return events, reader.stats
