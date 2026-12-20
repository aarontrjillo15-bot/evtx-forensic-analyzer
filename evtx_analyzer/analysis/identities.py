"""Identidades contadas en el informe: usuarios únicos y direcciones IP de origen (Bloque 2).

Cada cifra se calcula una sola vez, aquí. El panel, las conclusiones y los anexos leen el
mismo :class:`UserSet` / :class:`IpSet` guardado en ``ForensicSummary``; ninguna vista
vuelve a contar.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Iterable

from ..core.interpretation import is_system_account, member_account
from ..core.event_catalog import GROUP_MEMBERSHIP_EVENTS
from ..core.models import EvtxEvent, real_ip
from ..core.text import plural
from .sid_resolver import (SidResolver, is_machine_account, learnable_sid,
                           usable_account_name)

#: Actor de una fuente externa (Sysmon, Defender) que no registra quién actuó. Nunca es
#: una cuenta: no entra en listas de cuentas ni en el recuento de usuarios.
ACTOR_NOT_RECORDED = "No registrado en el evento"

#: SYSTEM, LOCAL SERVICE, NETWORK SERVICE, SID nulo y ANONYMOUS LOGON.
EXCLUDED_SIDS = frozenset({"S-1-5-18", "S-1-5-19", "S-1-5-20", "S-1-0-0", "S-1-5-7"})

#: Definición de «usuarios únicos»; se publica como nota bajo el panel.
UNIQUE_USERS_DEFINITION = (
    "Usuarios únicos: cuentas de usuario distintas que figuran como sujeto o como cuenta "
    "afectada en los eventos de interés forense, identificadas por su SID (dos nombres del "
    "mismo SID son un usuario; el mismo nombre en dominios con SID distintos, dos). Se "
    "excluyen las cuentas de equipo (HOST$), SYSTEM, LOCAL SERVICE y NETWORK SERVICE "
    "(S-1-5-18/19/20), el SID nulo (S-1-0-0), ANONYMOUS LOGON, las cuentas virtuales y de "
    "servicio de los pseudodominios NT AUTHORITY, NT SERVICE, IIS APPPOOL, NT VIRTUAL "
    "MACHINE, Window Manager y Font Driver Host (y las cuentas DWM-n y UMFD-n, cuyo "
    "pseudodominio aparece traducido según el idioma del equipo), los nombres no utilizables "
    "(vacíos, «-» o solo «$»), los eventos sin actor registrado y los nombres probados en "
    "4625 contra usuarios inexistentes (0xC0000064).")

#: Definición de «direcciones IP de origen».
SOURCE_IPS_DEFINITION = (
    "Direcciones IP de origen: valores distintos de IpAddress, SourceAddress o ClientAddress "
    "que son direcciones válidas; se excluyen los vacíos, «-», ::1, 127.0.0.1 y 0.0.0.0.")

#: Pseudodominios de cuentas virtuales y de servicio (cierre de B2, 0.5.a): no son usuarios
#: (DWM-1 bajo «Window Manager», UMFD-0 bajo «Font Driver Host», grupos de aplicaciones
#: de IIS...). Siguen apareciendo en los hallazgos y en «Ejecutado por».
SERVICE_PSEUDO_DOMAINS = frozenset({"nt authority", "nt service", "iis apppool",
                                    "nt virtual machine", "window manager",
                                    "font driver host"})
#: Cuentas virtuales que Windows nombra siempre igual aunque el seudodominio esté
#: traducido («Administrador de ventanas\\DWM-1» en español): el nombre de la cuenta no se
#: traduce, el del grupo sí. Hace falta porque estas cuentas llegan por el campo ``User``
#: de Sysmon, sin SID; cuando el evento trae el SID, ``learnable_sid`` ya descarta sus
#: familias (S-1-5-80/82/83/90/96) y no hace falta mirar el nombre.
_VIRTUAL_ACCOUNT_RE = re.compile(r"^(?:DWM|UMFD)-\d+$", re.IGNORECASE)

_UNKNOWN_USER_STATUS = "0xc0000064"
#: Campos de cuenta sin SID asociado en fuentes externas o eventos sin par Target*.
#: ``SourceUser`` es el actor de Sysmon 10 (el mismo que «Ejecutado por»); ``Detection User``
#: de Defender no figura: es el contexto de la detección, no quien actuó (lote de cierre B2, 1).
NAME_ONLY_FIELDS = ("AccountName", "User", "SourceUser")
_SID_RE = re.compile(r"^S-1-\d", re.IGNORECASE)


def _excluded_name(name: str) -> bool:
    """Nombre que no identifica a un usuario. El criterio de nombre utilizable va primero:
    así un nombre que es solo «$» se descarta por no utilizable, no como cuenta de equipo."""
    if not usable_account_name(name) or name in (ACTOR_NOT_RECORDED, "?"):
        return True
    if _SID_RE.match(name.strip()):
        return True
    if "\\" in name and name.split("\\")[0].strip().lower() in SERVICE_PSEUDO_DOMAINS:
        return True                             # cuenta virtual de servicio (0.5.a)
    if _VIRTUAL_ACCOUNT_RE.match(name.split("\\")[-1].strip()):
        return True                             # DWM-1, UMFD-0: seudodominio traducido
    return is_machine_account(name) or is_system_account(name)


def is_user_account(name: str) -> bool:
    """El nombre cumple el criterio de usuario de :func:`unique_users` (para listas)."""
    return not _excluded_name(name)


def _full(name: str, domain: str) -> str:
    name, domain = (name or "").strip(), (domain or "").strip()
    return f"{domain}\\{name}" if domain and domain != "-" and "\\" not in name else name


def _observations(ev: EvtxEvent) -> Iterable[tuple[str, str]]:
    """Pares (SID, nombre) de las cuentas de usuario que nombra el evento."""
    yield (ev.get_field("SubjectUserSid"),
           _full(ev.get_field("SubjectUserName"), ev.get_field("SubjectDomainName")))
    if ev.event_id in GROUP_MEMBERSHIP_EVENTS:            # TargetSid es el grupo: cuenta = miembro
        yield ev.get_field("MemberSid"), member_account(ev)
        return
    if ev.event_id == 4625 and ev.get_field("SubStatus").lower() == _UNKNOWN_USER_STATUS:
        return
    sid = ev.get_field("TargetUserSid") or ev.get_field("TargetSid")
    name = ev.get_field("TargetUserName")
    if name or sid:
        yield sid, _full(name, ev.get_field("TargetDomainName"))
        return
    for field_name in NAME_ONLY_FIELDS:      # todos los presentes, no solo el primero
        value = ev.get_field(field_name).strip()
        if value:
            yield "", value


def _canonical(name: str) -> str:
    r"""«example.corp\x» y «EXAMPLE\x» comparten forma canónica (dominio DNS → su primera
    etiqueta, que es el nombre NetBIOS habitual); un nombre sin dominio queda igual."""
    low = (name or "").strip().lower()
    if "\\" not in low:
        return low
    domain, bare = low.rsplit("\\", 1)
    return f"{domain.split('.')[0]}\\{bare}"


class _AliasIndex:
    """Índice nombre → clave de usuario, construido una vez (búsqueda O(1) por nombre)."""

    def __init__(self) -> None:
        self.full: dict[str, set[str]] = {}
        self.canon: dict[str, set[str]] = {}
        self.bare: dict[str, set[str]] = {}
        self.bare_only: dict[str, set[str]] = {}   # alias registrados sin dominio

    def add(self, key: str, name: str) -> None:
        low = name.strip().lower()
        bare = low.rsplit("\\", 1)[-1]
        self.full.setdefault(low, set()).add(key)
        self.canon.setdefault(_canonical(low), set()).add(key)
        self.bare.setdefault(bare, set()).add(key)
        if "\\" not in low:
            self.bare_only.setdefault(bare, set()).add(key)

    def lookup(self, name: str) -> str:
        """Clave del único usuario con ese nombre; '' si ninguno o si es ambiguo."""
        low = (name or "").strip().lower()
        if "\\" in low:
            tables = ((self.full, low), (self.canon, _canonical(low)),
                      (self.bare_only, low.rsplit("\\", 1)[-1]))
        else:
            tables = ((self.bare, low),)
        for table, k in tables:
            hits = table.get(k)
            if hits:
                return next(iter(hits)) if len(hits) == 1 else ""
        return ""


@dataclass
class UserSet:
    """Usuarios únicos: clave (SID o nombre) -> nombre mostrado, con sus alias."""

    users: dict[str, str] = field(default_factory=dict)
    #: SID de cuenta observados que no cuentan como usuario (sin nombre utilizable, de
    #: equipo...), para explicar la diferencia con el anexo de SID.
    sids: frozenset = frozenset()
    #: Clave -> nombres observados (minúsculas), incluido el principal (lote de cierre B2, 2).
    aliases: dict[str, frozenset] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self._index = _AliasIndex()
        for key, shown in self.users.items():
            for name in {shown, *self.aliases.get(key, ())}:
                self._index.add(key, name)

    def __len__(self) -> int:
        return len(self.users)

    @property
    def names(self) -> list[str]:
        return sorted(self.users.values(), key=str.lower)

    def key_of(self, name: str) -> str:
        """Clave del usuario con ese nombre principal o alias, con o sin dominio ('' si no
        es un usuario o es ambiguo)."""
        return self._index.lookup(name)


def unique_users(events: Iterable[EvtxEvent], resolver: SidResolver,
                 extra_names: Iterable[str] = ()) -> UserSet:
    """Única función que decide qué es un usuario y cuántos hay (2.1).

    Identidad = SID cuando el evento lo registra (``learnable_sid``); el nombre principal
    es el del resolutor, el mismo que el anexo de SID. Un nombre sin SID se une al usuario
    con el que coincide de forma única (nombre completo, dominio DNS equivalente o forma
    sin dominio); si no coincide con ninguno es un usuario propio. Una pasada por los
    eventos y búsquedas indexadas, sin recorridos cuadráticos.
    """
    names_by_sid: dict[str, list[str]] = {}
    name_only: list[str] = list(extra_names)
    for ev in events:
        if not ev.is_relevant:
            continue
        for sid, name in _observations(ev):
            sid = (sid or "").strip().upper()
            if sid:
                if sid in EXCLUDED_SIDS or not learnable_sid(sid):
                    continue                    # bien conocido, de sistema o de grupo
                names_by_sid.setdefault(sid, [])
                if not _excluded_name(name):
                    names_by_sid[sid].append(name)
                elif name and is_machine_account(name):
                    names_by_sid[sid].append("\0machine")
            elif name:
                name_only.append(name)

    users: dict[str, str] = {}
    aliases: dict[str, set[str]] = {}
    index = _AliasIndex()

    def register(key: str, name: str) -> None:
        aliases.setdefault(key, set()).add(name.lower())
        index.add(key, name)

    for sid, seen in names_by_sid.items():
        if "\0machine" in seen:
            continue                            # el SID es de una cuenta de equipo
        primary = resolver.resolve(sid, default="")
        if _excluded_name(primary):
            usable = [n for n in seen if not _excluded_name(n)]
            primary = usable[0] if usable else ""
        if not primary:
            continue                            # SID sin nombre utilizable
        users[sid] = primary
        for name in {primary, *seen}:
            register(sid, name)

    # Con dominio primero: un nombre corto se une después a su forma completa.
    for name in sorted({n.strip() for n in name_only if n}, key=lambda n: ("\\" not in n, n)):
        if _excluded_name(name):
            continue
        key = index.lookup(name)
        if not key:
            key = f"n:{name.lower()}"
            users[key] = name
        elif key.startswith("n:") and "\\" in name and "\\" not in users[key]:
            users[key] = name                   # forma con dominio, la más completa
        register(key, name)
    return UserSet(users=users, sids=frozenset(names_by_sid),
                   aliases={k: frozenset(v) for k, v in aliases.items()})


@dataclass
class IpSet:
    """Direcciones IP de origen reales, separadas por familia (2.2)."""

    ipv4: list[str] = field(default_factory=list)
    ipv6: list[str] = field(default_factory=list)

    def __len__(self) -> int:
        return len(self.ipv4) + len(self.ipv6)

    @property
    def all(self) -> list[str]:
        return [*self.ipv4, *self.ipv6]


def unique_ips(values: Iterable[str]) -> IpSet:
    """Única función que decide qué es una IP de origen y cuántas hay."""
    v4, v6 = set(), set()
    for value in values:
        ip = real_ip(value)
        if ip:
            (v6 if ":" in ip else v4).add(ip)
    return IpSet(sorted(v4), sorted(v6))


def ips_text(ips: IpSet) -> str:
    """«0 direcciones IP de origen» / «1 dirección IP de origen (IPv4)» /
    «3 direcciones IP de origen (2 IPv4 y 1 IPv6)»."""
    text = plural(len(ips), "dirección IP de origen", "direcciones IP de origen")
    if not len(ips):
        return text
    if ips.ipv4 and ips.ipv6:
        return f"{text} ({len(ips.ipv4)} IPv4 y {len(ips.ipv6)} IPv6)"
    return f"{text} ({'IPv4' if ips.ipv4 else 'IPv6'})"


def users_kpi(users: UserSet, ips: IpSet) -> tuple[str, str]:
    """(valor, detalle) del indicador «Usuarios únicos»: el mismo para el informe y la GUI."""
    return str(len(users)), ips_text(ips)
