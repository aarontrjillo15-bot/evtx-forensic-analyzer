"""Modelo de datos de eventos EVTX y hallazgos.

``EvtxEvent`` es la representación normalizada e independiente del parser de un
registro de Windows Event Log. El parser convierte cada registro XML
de python-evtx en un ``EvtxEvent``; los detectores y el informe
solo trabajan con este modelo, nunca con XML crudo.

``Finding`` representa un hallazgo forense: una o varias evidencias correlacionadas
que el investigador debe revisar (p. ej. fuerza bruta, borrado de logs).
"""

from __future__ import annotations

import ipaddress
import ntpath
import os
import re
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum, IntEnum
from functools import cached_property, lru_cache
from typing import Any, Optional

from .timeutils import from_iso, to_iso


class Severity(IntEnum):
    """Severidad del evento o hallazgo (ordenable: CRITICAL > HIGH > ...)."""

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return {0: "Informativo", 1: "Bajo", 2: "Medio", 3: "Alto", 4: "Crítico"}[self.value]


class EventCategory(str, Enum):
    """Categorías forenses usadas para agrupar eventos en el informe."""

    AUTHENTICATION = "Autenticación"
    SESSION = "Sesión"
    PRIVILEGE = "Privilegios"
    ACCOUNT_MANAGEMENT = "Gestión de cuentas"
    GROUP_MANAGEMENT = "Gestión de grupos"
    ANTI_FORENSICS = "Antiforense"
    PERSISTENCE = "Persistencia / Servicios"
    LATERAL_MOVEMENT = "Movimiento lateral"
    ANOMALY = "Anomalías"
    POLICY_CHANGE = "Cambio de política"
    EXECUTION = "Ejecución de procesos"
    MALWARE = "Malware detectado"
    FILE_INTEGRITY = "Integridad del archivo"
    SYSTEM = "Sistema"
    OTHER = "Otros"


class LogonType(IntEnum):
    """Tipos de inicio de sesión de Windows (campo LogonType de 4624/4625)."""

    SYSTEM = 0
    INTERACTIVE = 2
    NETWORK = 3
    BATCH = 4
    SERVICE = 5
    UNLOCK = 7
    NETWORK_CLEARTEXT = 8
    NEW_CREDENTIALS = 9
    REMOTE_INTERACTIVE = 10
    CACHED_INTERACTIVE = 11
    CACHED_REMOTE_INTERACTIVE = 12
    CACHED_UNLOCK = 13

    @property
    def description(self) -> str:
        return _LOGON_DESC.get(self.value, "Desconocido")

    @classmethod
    def parse(cls, value: Any) -> Optional["LogonType"]:
        try:
            return cls(int(str(value).strip()))
        except (TypeError, ValueError):
            return None


_LOGON_DESC = {
    0: "Sistema",
    2: "Interactivo (consola local)",
    3: "Red (SMB, recursos compartidos)",
    4: "Por lotes (tareas programadas)",
    5: "Servicio",
    7: "Desbloqueo de estación",
    8: "Red con credenciales en texto claro",
    9: "Nuevas credenciales (RunAs /netonly)",
    10: "Remoto interactivo (RDP)",
    11: "Interactivo con credenciales en caché",
    12: "Remoto interactivo en caché",
    13: "Desbloqueo en caché",
}

#: Códigos Status/SubStatus de 4625 (NTSTATUS) con interpretación forense.
LOGON_FAILURE_CODES: dict[str, str] = {
    "0xc0000064": "El usuario no existe",
    "0xc000006a": "Contraseña incorrecta para un usuario válido",
    "0xc000006d": "Credenciales incorrectas (usuario o contraseña)",
    "0xc000006e": "Restricción de cuenta",
    "0xc000006f": "Inicio de sesión fuera del horario permitido",
    "0xc0000070": "Estación de trabajo no autorizada",
    "0xc0000071": "Contraseña expirada",
    "0xc0000072": "Cuenta deshabilitada",
    "0xc000015b": "Tipo de inicio de sesión no concedido",
    "0xc0000193": "Cuenta expirada",
    "0xc0000224": "El usuario debe cambiar la contraseña",
    "0xc0000234": "Cuenta bloqueada",
    "0xc0000413": "Fallo de autenticación por firewall de autenticación",
}


def describe_failure_code(code: Optional[str]) -> str:
    if not code:
        return ""
    return LOGON_FAILURE_CODES.get(code.strip().lower(), f"Código no catalogado ({code})")


#: Niveles estándar de Windows Event Log (System/Level).
LEVEL_NAMES: dict[int, str] = {
    0: "LogAlways", 1: "Crítico", 2: "Error", 3: "Advertencia", 4: "Información", 5: "Detallado",
}


def _opt_int(value: Any) -> Optional[int]:
    try:
        return None if value in (None, "") else int(value)
    except (TypeError, ValueError):
        return None


# Nombres de campo de EventData usados para normalizar usuario, origen, etc.
#: "User" (Sysmon) completa la cuenta en fuentes externas. "Detection User" (Defender) no:
#: es el contexto de la detección, no una cuenta afectada (lote de cierre B2, 1.b).
_USER_FIELDS = ("TargetUserName", "SubjectUserName", "AccountName", "User", "param1")
_IP_FIELDS = ("IpAddress", "SourceAddress", "ClientAddress")
_EMPTY_VALUES = {"", "-", "::1", "127.0.0.1", "0.0.0.0"}


def real_ip(value: str) -> str:
    """Dirección IP de origen real, normalizada; '' si no lo es (Bloque 2, 2.2).

    Se descartan vacíos, «-», texto que no es una dirección, bucle local (::1, 127.0.0.0/8)
    y la dirección no especificada (0.0.0.0, ::). ``::ffff:a.b.c.d`` se lee como IPv4.
    """
    text = (value or "").strip().strip("[]")
    if text in _EMPTY_VALUES:
        return ""
    try:
        addr = ipaddress.ip_address(text.split("%", 1)[0])
    except ValueError:
        return ""
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    if addr.is_loopback or addr.is_unspecified:
        return ""
    return str(addr)


#: Ruta de estilo Windows: letra de unidad o UNC, anclado al inicio (A″1). Una ruta POSIX
#: que contenga una barra invertida en un nombre sigue siendo POSIX.
_WIN_PATH = re.compile(r"^([A-Za-z]:[\\/]|\\\\)")


@lru_cache(maxsize=4096)
def evidence_key(path: str) -> str:
    """Clave única de archivo de evidencia (A′2).

    El mismo archivo puede llegar como ``C:\\x\\a.evtx`` o ``c:/x/a.evtx`` según quién
    construya la ruta. Las rutas de estilo Windows (letra de unidad, UNC o barra invertida)
    se comparan sin distinguir mayúsculas y con ``/`` como separador; las POSIX, con
    ``os.path.realpath`` + ``normcase``. La usan ``EvtxEvent.source_file``, las claves de
    ``ParseStats`` en el motor y la comparación con ``EvidenceItem.source_path``.

    La clave solo sirve para COMPARAR: ``EvtxEvent.source_file`` guarda la ruta real tal
    como se abrió (A″1), que es la que se muestra con sus mayúsculas.
    """
    path = str(path or "")
    if not path:
        return ""
    if _WIN_PATH.search(path) or os.name == "nt":
        return ntpath.normpath(path).replace("\\", "/").lower()
    return os.path.normcase(os.path.realpath(path))


def display_name(path: str) -> str:
    """Nombre base de una ruta Windows o POSIX (para mostrar; nunca como clave)."""
    return re.split(r"[\\/]", path or "")[-1]


@dataclass
class EvtxEvent:
    """Registro de evento normalizado.

    Attributes:
        record_id: EventRecordID (único dentro del archivo).
        event_id: identificador del evento (4624, 1102...).
        timestamp: TimeCreated/@SystemTime en UTC.
        channel: canal de origen (Security, System...).
        provider: proveedor (Microsoft-Windows-Security-Auditing...).
        computer: nombre del equipo que generó el evento.
        level: nivel de Windows (0=LogAlways, 1=Crítico, 2=Error, 3=Advertencia, 4=Info).
        data: pares nombre/valor de EventData/UserData.
        source_file: ruta del .evtx de procedencia; es la clave de archivo (dos evidencias
            homónimas de equipos distintos no colisionan). ``source_name`` la muestra.
        raw_xml: XML original, opcional (anexos del informe).
        process_id / thread_id: System/Execution del proceso que registró el evento.
        user_sid: System/Security/@UserID (cuando el proveedor lo registra).
        keywords: máscara de palabras clave (0x8020... = Audit Success,
            0x8010... = Audit Failure).
        task / opcode / version: metadatos del esquema del proveedor.
    """

    record_id: int
    event_id: int
    timestamp: datetime
    channel: str = ""
    provider: str = ""
    computer: str = ""
    level: int = 4
    data: dict[str, str] = field(default_factory=dict)
    source_file: str = ""
    raw_xml: Optional[str] = None
    process_id: Optional[int] = None
    thread_id: Optional[int] = None
    user_sid: str = ""
    keywords: str = ""
    task: int = 0
    opcode: int = 0
    version: int = 0

    # --- campos derivados -------------------------------------------------
    @property
    def source_name(self) -> str:
        """Nombre base del archivo de origen, solo para mostrar (``source_file`` es la clave)."""
        return display_name(self.source_file)

    @property
    def task_content(self) -> str:
        """XML de la tarea programada (4698: TaskContent; 4702: TaskContentNew), o ""."""
        return self.get_field("TaskContentNew") or self.get_field("TaskContent")

    def get_field(self, name: str, default: str = "") -> str:
        value = self.data.get(name)
        return default if value is None else str(value)

    @cached_property
    def definition(self):
        from .event_catalog import get_definition
        return get_definition(self.event_id, self.channel, self.provider)

    @property
    def category(self) -> EventCategory:
        d = self.definition
        return d.category if d else EventCategory.OTHER

    @property
    def base_severity(self) -> Severity:
        """Severidad del catálogo, sin contexto."""
        d = self.definition
        return d.severity if d else Severity.INFO

    @property
    def severity(self) -> Severity:
        """Severidad ajustada al contexto del evento (grupo privilegiado,
        servicio sospechoso, logon remoto...). Ver ``core.interpretation``."""
        from .interpretation import assess_severity
        return assess_severity(self)

    @property
    def level_name(self) -> str:
        return LEVEL_NAMES.get(self.level, str(self.level))

    @property
    def audit_result(self) -> str:
        """'Éxito' / 'Fallo' según Keywords en eventos de auditoría."""
        kw = self.keywords.lower()
        if kw.startswith("0x8020"):
            return "Éxito"
        if kw.startswith("0x8010"):
            return "Fallo"
        return ""

    @property
    def description(self) -> str:
        d = self.definition
        if d:
            return d.name
        from .event_catalog import supplementary_description
        return supplementary_description(self.event_id, self.provider) or f"Evento {self.event_id}"

    @property
    def is_relevant(self) -> bool:
        """Pertenece al catálogo de eventos de interés forense."""
        return self.definition is not None

    @property
    def target_user(self) -> str:
        """Cuenta afectada por el evento (en 4728/4732, el miembro añadido)."""
        if self.event_id in (4728, 4732):
            from .interpretation import member_account
            return member_account(self)
        for name in _USER_FIELDS:
            value = self.get_field(name)
            if value and value not in _EMPTY_VALUES:
                domain = self.get_field("TargetDomainName") if name == "TargetUserName" else ""
                return f"{domain}\\{value}" if domain and domain != "-" else value
        return ""

    @property
    def subject_user(self) -> str:
        user = self.get_field("SubjectUserName")
        return "" if user in _EMPTY_VALUES else user

    @property
    def source_ip(self) -> str:
        # Valor registrado (sin vacíos ni bucle local): los textos de los hallazgos lo citan
        # tal cual; el recuento de IPs del informe lo filtra con real_ip (identities).
        for name in _IP_FIELDS:
            value = self.get_field(name)
            if value and value not in _EMPTY_VALUES:
                return value
        return ""

    @property
    def workstation(self) -> str:
        value = self.get_field("WorkstationName")
        return "" if value in _EMPTY_VALUES else value

    @property
    def logon_type(self) -> Optional[LogonType]:
        return LogonType.parse(self.data.get("LogonType"))

    @property
    def failure_reason(self) -> str:
        """Interpretación de SubStatus (o Status) en eventos 4625."""
        code = self.get_field("SubStatus")
        if not code or code.lower() == "0x0":
            code = self.get_field("Status")
        return describe_failure_code(code)

    @property
    def summary(self) -> str:
        """Interpretación legible del evento para tablas, timeline e informe."""
        from .interpretation import interpret
        return interpret(self)

    # --- serialización ----------------------------------------------------
    def to_dict(self, include_xml: bool = False) -> dict:
        data = {
            "record_id": self.record_id,
            "event_id": self.event_id,
            "timestamp": to_iso(self.timestamp),
            "channel": self.channel,
            "provider": self.provider,
            "computer": self.computer,
            "level": self.level,
            "data": dict(self.data),
            "source_file": self.source_file,
            "category": self.category.value,
            "severity": self.severity.name,
            "description": self.description,
            "summary": self.summary,
            "process_id": self.process_id,
            "thread_id": self.thread_id,
            "user_sid": self.user_sid,
            "keywords": self.keywords,
            "task": self.task,
            "opcode": self.opcode,
            "version": self.version,
        }
        if include_xml:
            data["raw_xml"] = self.raw_xml
        return data

    @classmethod
    def from_dict(cls, data: dict) -> "EvtxEvent":
        return cls(
            record_id=int(data["record_id"]),
            event_id=int(data["event_id"]),
            timestamp=from_iso(data["timestamp"]),
            channel=data.get("channel", ""),
            provider=data.get("provider", ""),
            computer=data.get("computer", ""),
            level=int(data.get("level", 4)),
            data=dict(data.get("data", {})),
            source_file=data.get("source_file", ""),
            raw_xml=data.get("raw_xml"),
            process_id=_opt_int(data.get("process_id")),
            thread_id=_opt_int(data.get("thread_id")),
            user_sid=data.get("user_sid", ""),
            keywords=data.get("keywords", ""),
            task=int(data.get("task", 0) or 0),
            opcode=int(data.get("opcode", 0) or 0),
            version=int(data.get("version", 0) or 0),
        )


@dataclass
class Finding:
    """Hallazgo forense resultante de correlacionar uno o más eventos."""

    rule_id: str
    title: str
    description: str
    severity: Severity
    category: EventCategory
    first_seen: datetime
    last_seen: datetime
    record_ids: list[int] = field(default_factory=list)
    affected_users: list[str] = field(default_factory=list)
    source_ips: list[str] = field(default_factory=list)
    mitre_attack: str = ""          # p. ej. "T1110 - Brute Force"
    recommendation: str = ""
    extra: dict[str, Any] = field(default_factory=dict)
    #: Valores reales de los registros que dispararon la regla (§1.7), p. ej.
    #: {"LogonType": "9", "LogonProcessName": "seclogo"}. Nunca la condición de la regla.
    evidence_fields: dict[str, str] = field(default_factory=dict)

    @property
    def event_count(self) -> int:
        return len(self.record_ids)

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "description": self.description,
            "severity": self.severity.name,
            "severity_label": self.severity.label,
            "category": self.category.value,
            "first_seen": to_iso(self.first_seen),
            "last_seen": to_iso(self.last_seen),
            "record_ids": list(self.record_ids),
            "event_count": self.event_count,
            "affected_users": list(self.affected_users),
            "source_ips": list(self.source_ips),
            "mitre_attack": self.mitre_attack,
            "recommendation": self.recommendation,
            "extra": dict(self.extra),
            # A′9: extra["sources"] guarda la clave normalizada (evidence_key) para casar
            # eventos sin ambigüedad; para mostrar se usa solo el nombre base.
            # A″1: nombres de los eventos de soporte (con sus mayúsculas), fijados al crear
            # el hallazgo; las claves de extra["sources"] van en minúsculas en Windows.
            "source_names": list(self.extra.get("source_names", ())),
            "evidence_fields": dict(self.evidence_fields),
        }
