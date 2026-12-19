"""Parser en streaming: lectura forense en streaming de archivos .evtx con python-evtx.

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
#: (registros_leídos, registros_esperados)
RecordProgressCallback = Callable[[int, int], None]
MAX_ERRORS_KEPT = 200
RECORD_PROGRESS_EVERY = 50
#: Registros iniciales que se revisan para detectar una exportación filtrada.
FILTER_PROBE_RECORDS = 100
FILTERED_EXPORT_NOTICE = ("Este archivo contiene saltos en EventRecordID; puede tratarse de "
                          "una exportación filtrada del Visor de Eventos.")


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
    records_expected: int = 0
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
    #: saltos de EventRecordID dentro de un mismo chunk en los primeros registros leídos
    early_record_gaps: int = 0
    #: registros cuyo EventRecordID del XML no coincide con el número de registro de la
    #: cabecera binaria (A″3): el archivo es una copia renumerada de otro registro.
    records_renumbered: int = 0
    _probe_seen: int = field(default=0, repr=False)
    _probe_last: Optional[tuple[int, int]] = field(default=None, repr=False)

    def _probe_record_id(self, chunk: int, record_id: Optional[int]) -> None:
        """Revisa la secuencia de EventRecordID de los primeros ``FILTER_PROBE_RECORDS``.

        Dentro de un chunk los identificadores son consecutivos en un registro completo;
        entre chunks puede haber un salto legítimo (registro circular), por eso solo se
        comparan registros del mismo chunk.
        """
        if record_id is None or self._probe_seen >= FILTER_PROBE_RECORDS:
            return
        self._probe_seen += 1
        last = self._probe_last
        if last is not None and last[0] == chunk and record_id - last[1] > 1:
            self.early_record_gaps += 1
        self._probe_last = (chunk, record_id)

    @property
    def header_checked(self) -> bool:
        """Se leyeron las cabeceras de los chunks (``records_expected`` conocido)."""
        return self.records_expected > 0

    @property
    def incomplete_copy(self) -> bool:
        """El archivo es una copia incompleta, demostrado por su cabecera (A″3).

        Dato, no indicio: (a) los chunks declaran un número de registros distinto del que
        contiene el archivo, o (b) el EventRecordID registrado (XML) no coincide con el
        número de registro de la cabecera binaria, de modo que el primer EventRecordID de
        un chunk no es el primero que el chunk declara. Ocurre al guardar un subconjunto de
        otro registro: la copia se numera desde 1 y conserva los identificadores originales.
        Tiene prioridad sobre ``looks_filtered``.
        """
        if not self.header_checked:
            return False
        return self.records_expected != self.records_seen or self.records_renumbered > 0

    @property
    def header_complete(self) -> bool:
        """La cabecera demuestra que la secuencia de registros del archivo está completa."""
        return self.header_checked and not self.incomplete_copy

    @property
    def looks_filtered(self) -> bool:
        """Indicio de exportación filtrada: saltos de EventRecordID desde el inicio."""
        return self.early_record_gaps > 0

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
        """Completa la ficha de identificación con lo hallado."""
        evidence.enrich(
            computer=self.computers.most_common(1)[0][0] if self.computers else "",
            os_name=self.os_version,
            channels=list(self.by_channel),
            first_event=self.first_event,
            last_event=self.last_event,
            total_records=self.records_parsed,
            users=list(self.users),
            looks_filtered=self.looks_filtered,
        )

    def to_dict(self) -> dict:
        return {
            "file_path": self.file_path,
            "chunks_total": self.chunks_total,
            "chunks_processed": self.chunks_processed,
            "chunks_bad_checksum": list(self.chunks_bad_checksum),
            "records_expected": self.records_expected,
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
            "looks_filtered": self.looks_filtered,
            "early_record_gaps": self.early_record_gaps,
            "records_renumbered": self.records_renumbered,
            "incomplete_copy": self.incomplete_copy,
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
                    cancel_flag: Optional[Callable[[], bool]] = None,
                    record_progress: Optional[RecordProgressCallback] = None,
                    ) -> Iterator[EvtxEvent]:
        """Genera los eventos del archivo en el orden físico de los chunks.

        Args:
            progress: callback por chunk ``(hechos, total)``.
            cancel_flag: si devuelve ``True`` se lanza ``ParseCancelled``.
            record_progress: callback cada ``RECORD_PROGRESS_EVERY`` registros
                ``(leídos, esperados)``; permite mensajes del tipo
                "Procesando registro 1.500 de 3.862".
        """
        self._open_check()
        stats = self.stats
        # Clave de archivo = ruta completa (homónimos de equipos distintos no colisionan);
        # EvtxEvent.source_name da el nombre base para mostrar.
        # A″1: la ruta real; los consumidores calculan evidence_key() al comparar.
        source = str(self.path)
        self._record_progress = record_progress
        self._cancel_flag = cancel_flag
        t0 = time.perf_counter()
        try:
            with pyevtx.Evtx(str(self.path)) as log:
                chunks = list(log.chunks())
                stats.chunks_total = len(chunks)
                stats.records_expected = _expected_records(chunks)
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
                if record_progress is not None:
                    record_progress(stats.records_seen, stats.records_seen)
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
                if stats.records_seen % RECORD_PROGRESS_EVERY == 0:
                    if self._cancel_flag is not None and self._cancel_flag():
                        raise ParseCancelled(f"Lectura cancelada en el registro {stats.records_seen}")
                    if self._record_progress is not None:
                        self._record_progress(stats.records_seen,
                                              max(stats.records_expected, stats.records_seen))
                rid, ts, offset = _record_header(record)
                stats._probe_record_id(idx, rid)
                try:
                    ev = normalize_record_xml(record.xml(), source, self.keep_xml,
                                              fallback_record_id=rid,
                                              fallback_timestamp=ts)
                except Exception as exc:  # noqa: BLE001 - incluye RecordParseError
                    stats._error(ParseError(idx, offset, rid, f"{type(exc).__name__}: {exc}"))
                    continue
                stats._observe(ev)
                if rid is not None and ev.record_id != rid:
                    stats.records_renumbered += 1
                if self._wanted(ev):
                    stats.records_yielded += 1
                    yield ev
        except ParseCancelled:
            raise
        except Exception as exc:  # chunk ilegible: se documenta y se sigue
            stats._error(ParseError(idx, None, None, f"Chunk dañado: {type(exc).__name__}: {exc}"))

    def read_all(self, progress: Optional[ProgressCallback] = None,
                 cancel_flag: Optional[Callable[[], bool]] = None,
                 record_progress: Optional[RecordProgressCallback] = None) -> list[EvtxEvent]:
        """Lee todos los eventos (filtrados) y los devuelve ordenados por tiempo."""
        events = list(self.iter_events(progress, cancel_flag, record_progress))
        events.sort(key=lambda e: (e.timestamp, e.record_id))
        return events


def _expected_records(chunks) -> int:
    """Registros declarados en las cabeceras de los chunks (para el progreso)."""
    total = 0
    for chunk in chunks:
        try:
            first, last = chunk.log_first_record_number(), chunk.log_last_record_number()
            if last >= first:
                total += last - first + 1
        except Exception:
            continue
    return total


def count_expected_records(file_path: str | os.PathLike) -> int:
    """Lectura rápida (solo cabeceras) del número de registros de un .evtx."""
    try:
        with pyevtx.Evtx(str(file_path)) as log:
            return _expected_records(log.chunks())
    except Exception:
        return 0


def probe_filtered_export(file_path: str | os.PathLike,
                          sample: int = FILTER_PROBE_RECORDS) -> bool:
    """Revisión rápida en la ingesta: ¿hay saltos de EventRecordID en los primeros registros?

    Solo lee las cabeceras binarias de los registros (sin XML), por lo que es inmediata
    incluso en archivos grandes. Un archivo ilegible devuelve ``False`` (el error se
    reporta después, durante el análisis completo).
    """
    stats = ParseStats(file_path=str(file_path))
    try:
        with pyevtx.Evtx(str(file_path)) as log:
            for idx, chunk in enumerate(log.chunks()):
                for record in chunk.records():
                    if stats._probe_seen >= sample:
                        return stats.looks_filtered
                    stats._probe_record_id(idx, _record_header(record)[0])
    except Exception:
        return False
    return stats.looks_filtered


def fetch_record_xml(file_path: str | os.PathLike, record_id: int,
                     pretty: bool = True) -> Optional[str]:
    """Recupera bajo demanda el XML original de un registro (inspector de la GUI).

    Evita guardar el XML de todos los eventos en memoria: se relee solo el
    registro solicitado, en modo solo lectura.
    """
    with pyevtx.Evtx(str(file_path)) as log:
        record = log.get_record(int(record_id))
        if record is None:
            return None
        xml = record.xml()
    if not pretty:
        return xml
    try:
        from lxml import etree
        parser = etree.XMLParser(resolve_entities=False, no_network=True,
                                 remove_blank_text=True, recover=True)
        root = etree.fromstring(xml.encode("utf-8"), parser=parser)
        return etree.tostring(root, pretty_print=True, encoding="unicode")
    except Exception:
        return xml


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
    record_progress = kwargs.pop("record_progress", None)
    reader = EvtxReader(file_path, **kwargs)
    events = reader.read_all(progress, cancel_flag, record_progress)
    return events, reader.stats
