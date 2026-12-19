"""Motor de línea de tiempo (análisis temporal forense).

Une los eventos de uno o varios .evtx en una cronología única ordenada por
``(timestamp UTC, archivo, record_id)``, elimina duplicados (el mismo
registro cargado dos veces) y ofrece:

* filtros combinables (rango temporal, Event IDs, categoría, severidad,
  usuario, IP, texto libre);
* histogramas por minuto/hora/día para gráficos de actividad;
* detección de **huecos** temporales (periodos sin registros que pueden
  indicar borrado selectivo, apagado o rotación del log);
* exportación a CSV y JSON para anexos del informe.
"""

from __future__ import annotations

import csv
import json
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Iterable, Iterator, Optional, Sequence

from ..core.models import EventCategory, EvtxEvent, Severity, evidence_key

_BUCKETS = {
    "minute": lambda t: t.replace(second=0, microsecond=0),
    "hour": lambda t: t.replace(minute=0, second=0, microsecond=0),
    "day": lambda t: t.replace(hour=0, minute=0, second=0, microsecond=0),
}

CSV_COLUMNS = ("timestamp_utc", "record_id", "event_id", "severity", "category",
               "channel", "computer", "user", "source_ip", "logon_type",
               "description", "summary", "source_file")


@dataclass(frozen=True)
class TimeGap:
    """Periodo sin eventos entre dos registros consecutivos."""

    start: datetime
    end: datetime
    before_record: int
    after_record: int

    @property
    def duration(self) -> timedelta:
        return self.end - self.start

    def to_dict(self) -> dict:
        return {
            "start": self.start.isoformat(), "end": self.end.isoformat(),
            "duration_hours": round(self.duration.total_seconds() / 3600, 2),
            "before_record": self.before_record, "after_record": self.after_record,
        }


class Timeline:
    """Cronología ordenada e inmutable de eventos."""

    def __init__(self, events: Iterable[EvtxEvent] = ()):
        unique: dict[tuple[str, int, int], EvtxEvent] = {}
        for ev in events:
            unique.setdefault((evidence_key(ev.source_file), ev.record_id, ev.event_id), ev)
        self._events: list[EvtxEvent] = sorted(
            unique.values(), key=lambda e: (e.timestamp, e.source_file, e.record_id))

    # --- protocolo de secuencia -------------------------------------------------
    def __len__(self) -> int:
        return len(self._events)

    def __iter__(self) -> Iterator[EvtxEvent]:
        return iter(self._events)

    def __getitem__(self, idx):
        return self._events[idx]

    @property
    def events(self) -> Sequence[EvtxEvent]:
        return tuple(self._events)

    @property
    def start(self) -> Optional[datetime]:
        return self._events[0].timestamp if self._events else None

    @property
    def end(self) -> Optional[datetime]:
        return self._events[-1].timestamp if self._events else None

    @property
    def span(self) -> timedelta:
        return (self.end - self.start) if self._events else timedelta(0)

    def merge(self, other: "Timeline | Iterable[EvtxEvent]") -> "Timeline":
        return Timeline([*self._events, *other])

    # --- filtros ------------------------------------------------------------------
    def filter(self, *, start: Optional[datetime] = None, end: Optional[datetime] = None,
               event_ids: Optional[Iterable[int]] = None,
               categories: Optional[Iterable[EventCategory]] = None,
               min_severity: Optional[Severity] = None,
               user: Optional[str] = None, ip: Optional[str] = None,
               text: Optional[str] = None, only_relevant: bool = False) -> "Timeline":
        ids = frozenset(event_ids) if event_ids else None
        cats = frozenset(categories) if categories else None
        user_l = user.lower() if user else None
        text_l = text.lower() if text else None

        def keep(ev: EvtxEvent) -> bool:
            if start and ev.timestamp < start:
                return False
            if end and ev.timestamp > end:
                return False
            if ids is not None and ev.event_id not in ids:
                return False
            if only_relevant and not ev.is_relevant:
                return False
            if cats is not None and ev.category not in cats:
                return False
            if min_severity is not None and ev.severity < min_severity:
                return False
            if user_l and user_l not in ev.target_user.lower() \
                    and user_l not in ev.subject_user.lower():
                return False
            if ip and ev.source_ip != ip:
                return False
            if text_l and text_l not in ev.summary.lower() \
                    and not any(text_l in str(v).lower() for v in ev.data.values()):
                return False
            return True

        return Timeline(e for e in self._events if keep(e))

    # --- agregaciones ---------------------------------------------------------------
    def histogram(self, bucket: str = "hour") -> list[tuple[datetime, int]]:
        """Conteo de eventos por intervalo (minute | hour | day), sin huecos vacíos."""
        if bucket not in _BUCKETS:
            raise ValueError(f"bucket debe ser uno de {sorted(_BUCKETS)}")
        floor = _BUCKETS[bucket]
        counts = Counter(floor(e.timestamp) for e in self._events)
        return sorted(counts.items())

    def count_by(self, attr: str) -> Counter:
        """Conteo por atributo del evento: 'event_id', 'category', 'severity',
        'computer', 'channel', 'target_user', 'source_ip'..."""
        return Counter(getattr(e, attr) for e in self._events if getattr(e, attr) not in ("", None))

    def find_gaps(self, min_gap: timedelta = timedelta(hours=24)) -> list[TimeGap]:
        """Periodos sin eventos de duración >= ``min_gap``."""
        gaps = []
        for prev, cur in zip(self._events, self._events[1:]):
            if cur.timestamp - prev.timestamp >= min_gap:
                gaps.append(TimeGap(prev.timestamp, cur.timestamp, prev.record_id, cur.record_id))
        return gaps

    def record_id_gaps(self) -> list[tuple[str, int, int]]:
        """Saltos en EventRecordID dentro de un mismo archivo: ``(archivo, último, siguiente)``.

        Los record IDs son secuenciales; un salto puede indicar registros
        eliminados o sobrescritos. Solo es concluyente si no se filtró la
        timeline por Event ID.
        """
        by_file: dict[str, list[int]] = {}
        for e in self._events:
            by_file.setdefault(e.source_file, []).append(e.record_id)
        gaps = []
        for f, ids in by_file.items():
            ids.sort()
            gaps.extend((f, a, b) for a, b in zip(ids, ids[1:]) if b - a > 1)
        return gaps

    # --- exportación ---------------------------------------------------------------
    @staticmethod
    def to_row(ev: EvtxEvent) -> dict:
        lt = ev.logon_type
        return {
            "timestamp_utc": ev.timestamp.isoformat(),
            "record_id": ev.record_id,
            "event_id": ev.event_id,
            "severity": ev.severity.label,
            "category": ev.category.value,
            "channel": ev.channel,
            "computer": ev.computer,
            "user": ev.target_user,
            "source_ip": ev.source_ip,
            "logon_type": lt.value if lt is not None else "",
            "description": ev.description,
            "summary": ev.summary,
            "source_file": ev.source_file,
        }

    def to_rows(self) -> list[dict]:
        return [self.to_row(e) for e in self._events]

    def export_csv(self, path: str | Path) -> Path:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        # utf-8-sig: Excel en Windows reconoce los acentos correctamente.
        with path.open("w", newline="", encoding="utf-8-sig") as fh:
            writer = csv.DictWriter(fh, fieldnames=CSV_COLUMNS)
            writer.writeheader()
            writer.writerows(self.to_rows())
        return path

    def export_json(self, path: str | Path, include_xml: bool = False) -> Path:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "start": self.start.isoformat() if self.start else None,
            "end": self.end.isoformat() if self.end else None,
            "total": len(self),
            "events": [e.to_dict(include_xml=include_xml) for e in self._events],
        }
        with path.open("w", encoding="utf-8") as fh:
            json.dump(payload, fh, ensure_ascii=False, indent=2)
        return path
