"""Reconstrucción de sesiones de usuario.

Correlaciona por ``LogonID`` (y equipo) los eventos:

* 4624 (inicio)   -> ``TargetLogonId``
* 4672 (privilegios especiales) -> ``SubjectLogonId`` del mismo inicio
* 4634 / 4647 (cierre) -> ``TargetLogonId``

Resultado: quién estuvo conectado, desde dónde, con qué tipo de logon, con o
sin privilegios administrativos y durante cuánto tiempo. Los LogonID se
reutilizan tras un reinicio, por eso cada cierre se empareja con el inicio
abierto más reciente con el mismo ID.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Iterable, Optional

from ..core.interpretation import is_system_account
from ..core.models import EvtxEvent, LogonType


def normalize_logon_id(value: str) -> Optional[int]:
    value = (value or "").strip()
    if not value or value == "-":
        return None
    try:
        return int(value, 16) if value.lower().startswith("0x") else int(value)
    except ValueError:
        return None


@dataclass
class LogonSession:
    logon_id: int
    computer: str
    user: str
    logon_type: Optional[LogonType]
    source_ip: str
    workstation: str
    start: datetime
    start_record: int
    end: Optional[datetime] = None
    end_record: Optional[int] = None
    end_event_id: Optional[int] = None
    privileged: bool = False
    related_records: list[int] = field(default_factory=list)

    @property
    def duration(self) -> Optional[timedelta]:
        return (self.end - self.start) if self.end else None

    @property
    def is_open(self) -> bool:
        return self.end is None

    @property
    def is_remote(self) -> bool:
        return self.logon_type in (LogonType.REMOTE_INTERACTIVE, LogonType.NETWORK,
                                   LogonType.NETWORK_CLEARTEXT)

    def to_dict(self) -> dict:
        d = self.duration
        return {
            "logon_id": hex(self.logon_id),
            "computer": self.computer,
            "user": self.user,
            "logon_type": self.logon_type.value if self.logon_type is not None else None,
            "logon_type_desc": self.logon_type.description if self.logon_type is not None else "",
            "source_ip": self.source_ip,
            "workstation": self.workstation,
            "start": self.start.isoformat(),
            "end": self.end.isoformat() if self.end else None,
            "duration_seconds": int(d.total_seconds()) if d is not None else None,
            "privileged": self.privileged,
            "start_record": self.start_record,
            "end_record": self.end_record,
        }


def build_sessions(events: Iterable[EvtxEvent], include_system: bool = False) -> list[LogonSession]:
    """Reconstruye sesiones a partir de eventos ya ordenados cronológicamente.

    Args:
        events: eventos (idealmente una ``Timeline``).
        include_system: incluir sesiones de cuentas del sistema (SYSTEM, DWM-1...).
    """
    open_sessions: dict[tuple[str, int], LogonSession] = {}
    sessions: list[LogonSession] = []

    for ev in sorted(events, key=lambda e: (e.timestamp, e.record_id)):
        eid = ev.event_id
        if eid == 4624:
            lid = normalize_logon_id(ev.get_field("TargetLogonId"))
            if lid is None:
                continue
            s = LogonSession(
                logon_id=lid, computer=ev.computer, user=ev.target_user,
                logon_type=ev.logon_type, source_ip=ev.source_ip,
                workstation=ev.workstation, start=ev.timestamp,
                start_record=ev.record_id,
            )
            sessions.append(s)
            open_sessions[(ev.computer, lid)] = s
        elif eid == 4672:
            lid = normalize_logon_id(ev.get_field("SubjectLogonId"))
            s = open_sessions.get((ev.computer, lid)) if lid is not None else None
            if s is not None:
                s.privileged = True
                s.related_records.append(ev.record_id)
        elif eid in (4634, 4647):
            lid = normalize_logon_id(ev.get_field("TargetLogonId"))
            s = open_sessions.pop((ev.computer, lid), None) if lid is not None else None
            if s is not None:
                s.end, s.end_record, s.end_event_id = ev.timestamp, ev.record_id, eid
            elif eid == 4634 and lid is not None:
                # 4647 suele preceder a 4634: si ya se cerró, se anota el registro.
                for prev in reversed(sessions):
                    if prev.computer == ev.computer and prev.logon_id == lid:
                        prev.related_records.append(ev.record_id)
                        break

    if not include_system:
        sessions = [s for s in sessions if s.user and not is_system_account(s.user)]
    return sessions
