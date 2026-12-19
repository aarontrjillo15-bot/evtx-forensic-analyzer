"""Fábricas de eventos en memoria para pruebas sin corpus (.evtx).

    make_event(4719, ts, SubjectUserName="DC1$", AuditPolicyChanges="%%8449")
    make_sequence(329900, 10, channel="Microsoft-Windows-Sysmon/Operational")
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Iterator, Optional, Union

from evtx_analyzer.core.models import EvtxEvent

T0 = datetime(2026, 11, 18, 2, 0, tzinfo=timezone.utc)
SOURCE = "Security.evtx"


def _ts(ts: Union[datetime, int, float, None]) -> datetime:
    if ts is None:
        return T0
    if isinstance(ts, datetime):
        return ts
    return T0 + timedelta(seconds=ts)


def make_event(event_id: int, ts: Union[datetime, int, float, None] = None, *,
               channel: str = "Security", provider: Optional[str] = None,
               computer: str = "DC1.test.local", record_id: int = 1,
               subject_sid: Optional[str] = None, subject_name: Optional[str] = None,
               source_file: str = SOURCE, **data) -> EvtxEvent:
    """Evento normalizado. ``ts`` admite datetime o segundos desde ``T0``."""
    fields = {k: str(v) for k, v in data.items()}
    if subject_sid is not None:
        fields.setdefault("SubjectUserSid", subject_sid)
    if subject_name is not None:
        domain, _, user = subject_name.rpartition("\\")
        fields.setdefault("SubjectUserName", user)
        if domain:
            fields.setdefault("SubjectDomainName", domain)
    if provider is None:
        provider = ("Microsoft-Windows-Security-Auditing" if channel == "Security"
                    else channel.split("/")[0])
    return EvtxEvent(record_id=record_id, event_id=event_id, timestamp=_ts(ts),
                     channel=channel, provider=provider, computer=computer, level=0,
                     data=fields, source_file=source_file)


def make_sequence(start_id: Optional[int] = None, count: Optional[int] = None, *,
                  event_id: int = 4624, step_seconds: int = 60,
                  ts: Union[datetime, int, float, None] = None, ids=None,
                  **kw) -> list[EvtxEvent]:
    """Eventos con EventRecordID consecutivos (``start_id``, ``count``) o explícitos (``ids``).

        make_sequence(100, 5)            # 100..104
        make_sequence(ids=[1, 2, 7])     # huecos a medida
    """
    base = _ts(ts)
    if ids is not None:
        record_ids = list(ids)
    elif start_id is not None and count is not None:
        record_ids = list(range(start_id, start_id + count))
    else:
        raise TypeError("make_sequence necesita start_id y count, o ids")
    return [make_event(event_id, base + timedelta(seconds=i * step_seconds), record_id=rid, **kw)
            for i, rid in enumerate(record_ids)]


def iter_ids(spec: str) -> Iterator[int]:
    """'1-3,7,9-10' -> 1,2,3,7,9,10 (para escribir secuencias con huecos de forma legible)."""
    for part in spec.split(","):
        a, _, b = part.partition("-")
        yield from range(int(a), int(b or a) + 1)
