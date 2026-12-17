"""Resolución de SID a nombre de cuenta.

Los eventos de grupos (4728/4732) solo registran el SID del miembro añadido.
Este módulo reconstruye la correspondencia SID -> cuenta a partir de los
propios eventos de la evidencia (sin consultar el equipo analizado, que puede
no estar disponible o estar comprometido):

* pares ``TargetSid``/``TargetUserName`` (4720, 4722, 4724, 4726);
* pares ``TargetUserSid``/``TargetUserName`` (4624, 4625, 4634, 4648...);
* pares ``SubjectUserSid``/``SubjectUserName`` (casi todos los eventos 46xx/47xx);
* SIDs bien conocidos de Windows (SYSTEM, Administradores, RID 500...). SYSTEM,
  LOCAL SERVICE y NETWORK SERVICE se resuelven siempre desde un diccionario estático.

Si un SID aparece asociado a varios nombres (cuenta renombrada), se conserva
el más reciente y se guarda el historial.
"""

from __future__ import annotations

from collections import defaultdict
from typing import Iterable

from ..core.models import EvtxEvent

WELL_KNOWN_SIDS = {
    "S-1-0-0": "NULL SID",
    "S-1-1-0": "Todos (Everyone)",
    "S-1-5-7": "ANONYMOUS LOGON",
    "S-1-5-18": "NT AUTHORITY\\SYSTEM",
    "S-1-5-19": "NT AUTHORITY\\LOCAL SERVICE",
    "S-1-5-20": "NT AUTHORITY\\NETWORK SERVICE",
    "S-1-5-32-544": "BUILTIN\\Administradores",
    "S-1-5-32-545": "BUILTIN\\Usuarios",
    "S-1-5-32-546": "BUILTIN\\Invitados",
    "S-1-5-32-547": "BUILTIN\\Power Users",
    "S-1-5-32-548": "BUILTIN\\Account Operators",
    "S-1-5-32-549": "BUILTIN\\Server Operators",
    "S-1-5-32-551": "BUILTIN\\Backup Operators",
    "S-1-5-32-555": "BUILTIN\\Remote Desktop Users",
    "S-1-5-32-558": "BUILTIN\\Performance Monitor Users",
    "S-1-5-32-559": "BUILTIN\\Performance Log Users",
    "S-1-5-32-580": "BUILTIN\\Remote Management Users",
}
#: Cuentas de servicio de NT AUTHORITY con nombre fijo. Se resuelven SIEMPRE desde este
#: diccionario estático, antes que la resolución dinámica: en los eventos, S-1-5-18/-20
#: aparecen con SubjectUserName = cuenta de equipo (p. ej. DC1$), que no es su identidad.
STATIC_SIDS = {
    "S-1-5-18": "NT AUTHORITY\\SYSTEM",
    "S-1-5-19": "NT AUTHORITY\\LOCAL SERVICE",
    "S-1-5-20": "NT AUTHORITY\\NETWORK SERVICE",
}
WELL_KNOWN_RIDS = {
    "500": "Administrador (cuenta integrada)",
    "501": "Invitado (cuenta integrada)",
    "502": "krbtgt",
    "512": "Domain Admins",
    "513": "Domain Users",
    "518": "Schema Admins",
    "519": "Enterprise Admins",
}

_PAIRS = (
    ("TargetSid", "TargetUserName", "TargetDomainName"),
    ("TargetUserSid", "TargetUserName", "TargetDomainName"),
    ("SubjectUserSid", "SubjectUserName", "SubjectDomainName"),
)
_GROUP_EVENTS = {4728, 4732, 4729, 4733, 4756, 4757}


def _valid_sid(sid: str) -> bool:
    return sid.upper().startswith("S-1-") and len(sid) > 6


def _valid_name(name: str) -> bool:
    return bool(name) and name not in ("-", "")


class SidResolver:
    """Mapa SID -> nombre de cuenta construido desde la evidencia."""

    def __init__(self, events: Iterable[EvtxEvent] = ()):
        self._map: dict[str, str] = {}
        self._history: dict[str, list[str]] = defaultdict(list)
        for ev in sorted(events, key=lambda e: (e.timestamp, e.record_id)):
            self.learn(ev)

    def learn(self, ev: EvtxEvent) -> None:
        for sid_f, name_f, dom_f in _PAIRS:
            # En eventos de grupo, TargetSid/TargetUserName son el GRUPO, no un usuario;
            # se aprende igualmente (también interesa resolver SIDs de grupo).
            sid = ev.get_field(sid_f).upper()
            name = ev.get_field(name_f)
            if not (_valid_sid(sid) and _valid_name(name)):
                continue
            domain = ev.get_field(dom_f)
            full = f"{domain}\\{name}" if _valid_name(domain) else name
            self.add(sid, full)

    def add(self, sid: str, name: str) -> None:
        sid = sid.upper()
        if sid in STATIC_SIDS:
            return  # nombre fijo: no se aprende la cuenta de equipo asociada en el evento
        if self._map.get(sid) != name:
            self._map[sid] = name
            if name not in self._history[sid]:
                self._history[sid].append(name)

    def resolve(self, sid: str, default: str | None = None) -> str:
        """Nombre de la cuenta o, si no se conoce, el SID (o ``default``)."""
        if not sid:
            return default or ""
        key = sid.strip().upper()
        # Diccionario estático antes que la resolución dinámica: evita que S-1-5-18
        # (SYSTEM) o S-1-5-20 (NETWORK SERVICE) se resuelvan como la cuenta de equipo.
        if key in STATIC_SIDS:
            return STATIC_SIDS[key]
        if key in self._map:
            return self._map[key]
        if key in WELL_KNOWN_SIDS:
            return WELL_KNOWN_SIDS[key]
        if key.startswith("S-1-5-21-"):
            rid = key.rsplit("-", 1)[-1]
            if rid in WELL_KNOWN_RIDS:
                return WELL_KNOWN_RIDS[rid]
        return default if default is not None else sid

    def display(self, sid: str) -> str:
        """``nombre (SID)`` si se resolvió; si no, solo el SID."""
        name = self.resolve(sid, default="")
        return f"{name} ({sid})" if name else sid

    def account_of(self, ev: EvtxEvent) -> str:
        """Cuenta afectada por el evento con el SID resuelto cuando proceda."""
        user = ev.target_user
        if ev.event_id in _GROUP_EVENTS or _valid_sid(user):
            return self.resolve(user) if _valid_sid(user) else user
        return user

    def renamed_accounts(self) -> dict[str, list[str]]:
        """SIDs que aparecieron con más de un nombre (posible renombrado de cuenta)."""
        return {sid: names for sid, names in self._history.items() if len(names) > 1
                and len({n.split("\\")[-1].lower() for n in names}) > 1}

    def __len__(self) -> int:
        return len(self._map)

    def to_dict(self) -> dict[str, str]:
        return dict(sorted(self._map.items()))
