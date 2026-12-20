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
el más reciente y se guarda el historial (``conflicts``, que alimenta AN-002).

Aprendizaje restringido (v1.2.2, §1.4)
--------------------------------------
Solo se aprenden SID de cuentas de dominio o locales (``S-1-5-21-…``) y solo a partir de
un par SID/nombre del MISMO registro y del mismo rol (Target o Subject). Los SID bien
conocidos (``NON_LEARNABLE_SIDS`` y prefijos ``NON_LEARNABLE_PREFIXES``) no se aprenden
nunca: Windows los registra junto a nombres que no son su identidad (``S-1-0-0`` con el
usuario del proceso en un 4625, ``S-1-5-18`` con ``HOST$``, ``S-1-5-7`` con el nombre que
intentó autenticarse). Se resuelven siempre desde las tablas estáticas.
"""

from __future__ import annotations

from collections import defaultdict
from typing import Iterable

from ..core.event_catalog import GROUP_MEMBERSHIP_EVENTS
from ..core.models import EvtxEvent

WELL_KNOWN_SIDS = {
    "S-1-0-0": "NULL SID (no resoluble)",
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
    # Null SID: los eventos lo registran junto al usuario del proceso (p. ej. en 4625 de
    # red), por lo que la resolución dinámica lo confundiría con una cuenta real.
    "S-1-0-0": "NULL SID (no resoluble)",
    "S-1-5-7": "NT AUTHORITY\\ANONYMOUS LOGON",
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

#: SID bien conocidos que nunca se aprenden desde los eventos (§1.4).
NON_LEARNABLE_SIDS = frozenset({
    "S-1-0-0", "S-1-1-0", "S-1-2-0", "S-1-2-1", "S-1-3-0", "S-1-3-1", "S-1-3-4",
    "S-1-5-1", "S-1-5-2", "S-1-5-3", "S-1-5-4", "S-1-5-6", "S-1-5-7", "S-1-5-9",
    "S-1-5-10", "S-1-5-11", "S-1-5-12", "S-1-5-13", "S-1-5-14", "S-1-5-15",
    "S-1-5-17", "S-1-5-18", "S-1-5-19", "S-1-5-20", "S-1-5-113", "S-1-5-114",
})
#: Familias de SID bien conocidos (BUILTIN, NT SERVICE, DWM, UMFD, autoridades...).
NON_LEARNABLE_PREFIXES = ("S-1-5-32-", "S-1-5-80-", "S-1-5-82-", "S-1-5-83-", "S-1-5-90-",
                          "S-1-5-96-", "S-1-5-64-", "S-1-5-65-", "S-1-16-", "S-1-15-")


#: Texto del anexo para un SID de cuenta observado sin nombre asociado en la evidencia.
UNRESOLVED_SID_TEXT = "SID no resuelto"
#: Texto del anexo para un SID cuyo nombre registrado no es utilizable (p. ej. «3B\\$»).
UNUSABLE_NAME_TEXT = "nombre no registrado"


def learnable_sid(sid: str) -> bool:
    """True solo para SID de cuenta no excluidos que identifican a una cuenta concreta.

    * ``S-1-5-21-<dominio o equipo>-<RID>``: cuentas de dominio o locales.
    * ``S-1-12-1-<a>-<b>-<c>-<d>`` (A′13): usuarios y grupos de Microsoft Entra ID
      (Azure AD); los cuatro valores codifican el ObjectId, no hay SID de dominio, así que
      ``domain_sid_of`` devuelve "" y no intervienen en la agrupación por dominio.

    Un SID de estos tipos que se observa sin nombre asociado figura en el anexo como
    «SID no resuelto» (``annex_rows``); nunca se omite.
    """
    sid = (sid or "").strip().upper()
    if sid in NON_LEARNABLE_SIDS or sid.startswith(NON_LEARNABLE_PREFIXES):
        return False
    if sid.startswith("S-1-12-1-"):
        return sid.count("-") == 7
    return sid.startswith("S-1-5-21-") and sid.count("-") >= 7


def domain_sid_of(sid: str) -> str:
    """'S-1-5-21-a-b-c-1105' -> 'S-1-5-21-a-b-c' (SID del dominio o del equipo)."""
    sid = (sid or "").strip().upper()
    parts = sid.split("-")
    if not sid.startswith("S-1-5-21-") or len(parts) < 8:
        return ""
    return "-".join(parts[:7])


def usable_account_name(name: str) -> bool:
    """El nombre (sin dominio) es utilizable: no vacío, ni «-», ni solo «$» (R5-A‴)."""
    return bool((name or "").split("\\")[-1].strip().strip("$- "))


def bare_name(name: str) -> str:
    """Forma desnuda de un nombre de cuenta: lo que va tras la última «\\», en minúsculas."""
    return (name or "").split("\\")[-1].strip().lower()


def is_machine_account(name: str) -> bool:
    """``HOST$``; un nombre que es solo «$» no es una cuenta de equipo (R5-A‴)."""
    return usable_account_name(name) and (name or "").split("\\")[-1].strip().endswith("$")


_PAIRS = (
    ("TargetSid", "TargetUserName", "TargetDomainName"),
    ("TargetUserSid", "TargetUserName", "TargetDomainName"),
    ("SubjectUserSid", "SubjectUserName", "SubjectDomainName"),
)


def _valid_sid(sid: str) -> bool:
    return sid.upper().startswith("S-1-") and len(sid) > 6


def _valid_name(name: str) -> bool:
    return bool(name) and name not in ("-", "")


class SidResolver:
    """Mapa SID -> nombre de cuenta construido desde la evidencia."""

    def __init__(self, events: Iterable[EvtxEvent] = ()):
        self._map: dict[str, str] = {}
        self._history: dict[str, list[str]] = defaultdict(list)
        #: Cierre de B2 (0.3): nombres utilizables tal como se observaron (sin colapsar por
        #: forma desnuda); solo los lee conflicts().
        self._observed: dict[str, list[str]] = defaultdict(list)
        self._seen: set[str] = set()          # todos los SID observados (anexo)
        for ev in sorted(events, key=lambda e: (e.timestamp, e.record_id)):
            self.learn(ev)

    def learn(self, ev: EvtxEvent) -> None:
        for sid_f, name_f, dom_f in _PAIRS:
            # En eventos de grupo, TargetSid/TargetUserName son el GRUPO, no un usuario;
            # se aprende igualmente (también interesa resolver SIDs de grupo).
            sid = ev.get_field(sid_f).strip().upper()
            if _valid_sid(sid):
                self._seen.add(sid)
            name = ev.get_field(name_f)
            # Par del mismo registro y rol; nunca SID bien conocidos (§1.4).
            if not (_valid_sid(sid) and _valid_name(name) and learnable_sid(sid)):
                continue
            domain = ev.get_field(dom_f)
            full = f"{domain}\\{name}" if _valid_name(domain) else name
            self.add(sid, full)
        if ev.event_id in GROUP_MEMBERSHIP_EVENTS:
            # 2.1: el miembro añadido también es un SID observado (el anexo lo lista igual
            # que el recuento de usuarios, que lo lee de MemberSid).
            member = ev.get_field("MemberSid").strip().upper()
            if _valid_sid(member):
                self._seen.add(member)

    def add(self, sid: str, name: str) -> None:
        sid = sid.strip().upper()
        if sid in STATIC_SIDS or not learnable_sid(sid):
            return  # nombre fijo o SID bien conocido: nunca se aprende de un evento
        self._seen.add(sid)
        # P0.2: el nombre se elige aquí, para que hallazgos y anexo coincidan. Si alguna
        # observación del SID trae un nombre utilizable, ese es el principal; un nombre no
        # utilizable (vacío, «-», «$») solo se guarda mientras no haya otro, y nunca es alias.
        if not usable_account_name(name):
            self._map.setdefault(sid, name)
            return
        # Lote de cierre B2 (4): la identidad de un nombre es su forma desnuda (tras la
        # última «\»), en minúsculas, en los dos sentidos. «X» y «DOM\X» son el mismo nombre
        # llegue el que llegue primero: se conserva la forma más completa y la otra no entra
        # en el historial (ni como alias en el Anexo C ni como renombrado en AN-002).
        if not any(n.lower() == name.lower() for n in self._observed[sid]):
            self._observed[sid].append(name)
        bare = bare_name(name)
        history = self._history[sid]
        same = next((i for i, seen in enumerate(history) if bare_name(seen) == bare), None)
        if same is None:
            history.append(name)              # nombre nuevo: alias o renombrado real
            self._map[sid] = name
            return
        if "\\" in name and "\\" not in history[same]:
            history[same] = name              # la forma con dominio sustituye a la desnuda
        self._map[sid] = history[same]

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
        """Cuenta afectada por el evento, con el SID resuelto cuando proceda.

        En 4728/4732 el miembro sale del DN (``CN=eve,DC=corp``), que no trae dominio. Si
        su ``MemberSid`` se conoce en la forma ``DOMINIO\\cuenta`` —normalmente porque otro
        evento la nombró así—, se devuelve esa: la misma cuenta tiene que escribirse igual
        en todo el informe, que se lee salteado y donde una ficha suelta debe bastarse.
        """
        if ev.event_id in GROUP_MEMBERSHIP_EVENTS:
            member_sid = ev.get_field("MemberSid").strip()
            if _valid_sid(member_sid):
                conocido = self.resolve(member_sid, default="")
                if "\\" in conocido:
                    return conocido
        user = ev.target_user
        if ev.event_id in GROUP_MEMBERSHIP_EVENTS or _valid_sid(user):
            return self.resolve(user) if _valid_sid(user) else user
        return user

    def renamed_accounts(self) -> dict[str, list[str]]:
        """SIDs que aparecieron con más de un nombre (posible renombrado de cuenta)."""
        return {sid: names for sid, names in self._history.items() if len(names) > 1
                and len({bare_name(n) for n in names}) > 1}

    def conflicts(self) -> dict[str, list[str]]:
        """SID observados con más de un nombre: renombrado o cambio de dominio
        (``A\\user`` frente a ``B\\user``). La forma sin dominio de un nombre que también
        consta con dominio (``backdoor`` y ``3B\\backdoor``) no es un conflicto."""
        out = {}
        for sid, names in self._observed.items():
            domained = {bare_name(n) for n in names if "\\" in n}
            kept = [n for n in names if "\\" in n or bare_name(n) not in domained]
            if len(kept) > 1:
                out[sid] = kept
        return out

    def annex_rows(self) -> list[dict]:
        """Una fila por SID observado (deduplicado por SID), con tipo y alias.

        Los SID de cuenta (``learnable_sid``) sin nombre en la evidencia se listan como
        «SID no resuelto» (A′13); el resto de SID sin nombre conocido no aporta y se omite.
        """
        rows = []
        for sid in sorted(self._seen | set(self._map)):
            account = self.resolve(sid, default="")
            if not account:
                if learnable_sid(sid):
                    rows.append({"sid": sid, "account": UNRESOLVED_SID_TEXT,
                                 "kind": "sin resolver", "aliases": []})
                continue
            aliases = [n for n in self._history.get(sid, []) if n != account]
            if not usable_account_name(account):
                # Mismo criterio que account_label en los hallazgos: sin nombre inventado.
                rows.append({"sid": sid, "account": UNUSABLE_NAME_TEXT, "kind": "sin resolver",
                             "aliases": [n for n in aliases if usable_account_name(n)]})
                continue
            kind = ("cuenta de equipo" if is_machine_account(account) else
                    "bien conocido" if not learnable_sid(sid) else "cuenta")
            rows.append({"sid": sid, "account": account, "kind": kind, "aliases": aliases})
        return rows

    def __len__(self) -> int:
        return len(self._map)

    def to_dict(self) -> dict[str, str]:
        return dict(sorted(self._map.items()))
