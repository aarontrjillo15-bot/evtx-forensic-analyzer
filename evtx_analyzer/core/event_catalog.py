"""Catálogo de Event IDs de interés forense.

Cada entrada documenta qué significa el evento, en qué canal aparece, su
severidad base y la técnica MITRE ATT&CK relacionada. Este catálogo es la
"base de conocimiento" que consumen el parser, los detectores y el informe.

Fuentes: Microsoft Learn "Advanced security audit policies" (eventos 4xxx),
"Event 1102/104" y "Service Control Manager 7045"; MITRE ATT&CK v15.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from .models import EventCategory, Severity

SECURITY = "Security"
SYSTEM = "System"
PROV_SECURITY = "Microsoft-Windows-Security-Auditing"
PROV_EVENTLOG = "Microsoft-Windows-Eventlog"
PROV_SCM = "Service Control Manager"
PROV_NETLOGON = "NETLOGON"
PROV_SYSMON = "Microsoft-Windows-Sysmon"
CH_SYSMON = "Microsoft-Windows-Sysmon/Operational"
PROV_DEFENDER = "Microsoft-Windows-Windows Defender"
CH_DEFENDER = "Microsoft-Windows-Windows Defender/Operational"


@dataclass(frozen=True)
class EventDefinition:
    event_id: int
    name: str
    category: EventCategory
    severity: Severity
    channel: str
    provider: str
    forensic_value: str
    mitre_attack: str = ""


_DEFINITIONS: tuple[EventDefinition, ...] = (
    # ---------------- Accesos / autenticación ----------------
    EventDefinition(4624, "Inicio de sesión exitoso", EventCategory.AUTHENTICATION,
                    Severity.INFO, SECURITY, PROV_SECURITY,
                    "Quién accedió, cuándo, desde dónde y con qué tipo de logon "
                    "(2 interactivo, 3 red, 10 RDP).", "T1078 - Valid Accounts"),
    EventDefinition(4625, "Inicio de sesión fallido", EventCategory.AUTHENTICATION,
                    Severity.MEDIUM, SECURITY, PROV_SECURITY,
                    "Intentos fallidos; SubStatus indica la causa (0xC000006A "
                    "contraseña errónea, 0xC0000064 usuario inexistente). Base de "
                    "la detección de fuerza bruta y password spraying.",
                    "T1110 - Brute Force"),
    EventDefinition(4634, "Cierre de sesión", EventCategory.SESSION,
                    Severity.INFO, SECURITY, PROV_SECURITY,
                    "Fin de sesión; con 4624 (mismo LogonID) permite medir duración."),
    EventDefinition(4647, "Cierre de sesión iniciado por el usuario", EventCategory.SESSION,
                    Severity.INFO, SECURITY, PROV_SECURITY,
                    "Logoff explícito del usuario en sesiones interactivas."),
    EventDefinition(4648, "Inicio de sesión con credenciales explícitas",
                    EventCategory.AUTHENTICATION, Severity.LOW, SECURITY, PROV_SECURITY,
                    "Un proceso usó credenciales distintas a las de la sesión (RunAs, "
                    "net use /user, PsExec -u). Hacia equipos remotos indica movimiento lateral.",
                    "T1021 - Remote Services"),
    EventDefinition(4672, "Privilegios especiales asignados al nuevo inicio de sesión",
                    EventCategory.PRIVILEGE, Severity.LOW, SECURITY, PROV_SECURITY,
                    "Sesión con privilegios administrativos (SeDebugPrivilege, etc.).",
                    "T1078.003 - Local Accounts"),
    EventDefinition(4768, "Kerberos: ticket de concesión de tickets (TGT) solicitado",
                    EventCategory.AUTHENTICATION, Severity.LOW, SECURITY, PROV_SECURITY,
                    "Autenticación inicial contra el controlador de dominio. Sin "
                    "preautenticación (PreAuthType 0) la cuenta es vulnerable a AS-REP "
                    "roasting: el TGT se puede descifrar sin conocer la contraseña.",
                    "T1558.004 - AS-REP Roasting"),
    EventDefinition(4769, "Kerberos: ticket de servicio solicitado",
                    EventCategory.AUTHENTICATION, Severity.LOW, SECURITY, PROV_SECURITY,
                    "Acceso a un servicio del dominio. Un cifrado débil (RC4, 0x17) en "
                    "tickets de cuentas de servicio es el rastro de Kerberoasting: el "
                    "ticket se descifra fuera de línea para obtener la contraseña.",
                    "T1558.003 - Kerberoasting"),
    EventDefinition(4771, "Kerberos: preautenticación fallida",
                    EventCategory.AUTHENTICATION, Severity.MEDIUM, SECURITY, PROV_SECURITY,
                    "Contraseña incorrecta contra un controlador de dominio. Es el "
                    "equivalente Kerberos del 4625: un rociado de contraseñas contra el "
                    "dominio deja 4771, no 4625.",
                    "T1110.003 - Password Spraying"),
    # ---------------- Gestión de cuentas ----------------
    EventDefinition(4720, "Cuenta de usuario creada", EventCategory.ACCOUNT_MANAGEMENT,
                    Severity.HIGH, SECURITY, PROV_SECURITY,
                    "Creación de cuentas: posible persistencia del atacante.",
                    "T1136.001 - Create Account: Local Account"),
    EventDefinition(4722, "Cuenta de usuario habilitada", EventCategory.ACCOUNT_MANAGEMENT,
                    Severity.MEDIUM, SECURITY, PROV_SECURITY,
                    "Reactivación de cuentas deshabilitadas (p. ej. Invitado)."),
    EventDefinition(4724, "Intento de restablecer contraseña", EventCategory.ACCOUNT_MANAGEMENT,
                    Severity.MEDIUM, SECURITY, PROV_SECURITY,
                    "Reset de contraseña por un tercero sobre la cuenta objetivo.",
                    "T1098 - Account Manipulation"),
    EventDefinition(4726, "Cuenta de usuario eliminada", EventCategory.ACCOUNT_MANAGEMENT,
                    Severity.HIGH, SECURITY, PROV_SECURITY,
                    "Eliminación de cuentas: posible encubrimiento o sabotaje.",
                    "T1531 - Account Access Removal"),
    EventDefinition(4728, "Miembro añadido a grupo global con seguridad habilitada",
                    EventCategory.GROUP_MANAGEMENT, Severity.HIGH, SECURITY, PROV_SECURITY,
                    "Escalada de privilegios mediante pertenencia a grupos de dominio.",
                    "T1098 - Account Manipulation"),
    EventDefinition(4732, "Miembro añadido a grupo local con seguridad habilitada",
                    EventCategory.GROUP_MANAGEMENT, Severity.HIGH, SECURITY, PROV_SECURITY,
                    "Crítico si el grupo es Administradores: escalada de privilegios.",
                    "T1098 - Account Manipulation"),
    # ---------------- Active Directory (controlador de dominio) ----------------
    EventDefinition(4794, "Intento de establecer la contraseña de administrador del modo DSRM",
                    EventCategory.ACCOUNT_MANAGEMENT, Severity.CRITICAL, SECURITY, PROV_SECURITY,
                    "Cambio de la contraseña de la cuenta local DSRM de un controlador de "
                    "dominio: permite persistencia con acceso administrativo al DC incluso "
                    "fuera del dominio.", "T1098 - Account Manipulation"),
    EventDefinition(4765, "Historial de SID añadido a una cuenta",
                    EventCategory.ACCOUNT_MANAGEMENT, Severity.HIGH, SECURITY, PROV_SECURITY,
                    "SIDHistory de la cuenta destino recibe el SID de la cuenta origen: la "
                    "cuenta hereda sus permisos (suplantación por historial de SID).",
                    "T1134.005 - Access Token Manipulation: SID-History Injection"),
    EventDefinition(4766, "Intento fallido de añadir historial de SID a una cuenta",
                    EventCategory.ACCOUNT_MANAGEMENT, Severity.MEDIUM, SECURITY, PROV_SECURITY,
                    "Intento rechazado de escribir SIDHistory; indica preparación de una "
                    "suplantación por historial de SID.",
                    "T1134.005 - Access Token Manipulation: SID-History Injection"),
    EventDefinition(4738, "Cuenta de usuario modificada", EventCategory.ACCOUNT_MANAGEMENT,
                    Severity.MEDIUM, SECURITY, PROV_SECURITY,
                    "Cambios en atributos de la cuenta (UAC, SPN, SIDHistory, expiración de "
                    "contraseña): posible manipulación para persistencia.",
                    "T1098 - Account Manipulation"),
    EventDefinition(4742, "Cuenta de equipo modificada", EventCategory.ACCOUNT_MANAGEMENT,
                    Severity.MEDIUM, SECURITY, PROV_SECURITY,
                    "Cambios en cuentas de equipo del dominio (delegación, SPN, "
                    "AllowedToDelegateTo): base de ataques de delegación Kerberos.",
                    "T1098 - Account Manipulation"),
    EventDefinition(4719, "Política de auditoría del sistema modificada",
                    EventCategory.ANTI_FORENSICS, Severity.HIGH, SECURITY, PROV_SECURITY,
                    "Desactivar categorías de auditoría impide registrar la actividad "
                    "posterior del atacante.",
                    "T1562.002 - Impair Defenses: Disable Windows Event Logging"),
    EventDefinition(5136, "Objeto del servicio de directorio modificado",
                    EventCategory.ACCOUNT_MANAGEMENT, Severity.MEDIUM, SECURITY, PROV_SECURITY,
                    "Modificación de objetos de Active Directory (membresías, GPO, ACL, "
                    "AdminSDHolder): posible persistencia o escalada en el dominio.",
                    "T1484 - Domain or Tenant Policy Modification"),
    EventDefinition(4662, "Operación realizada sobre un objeto del directorio",
                    EventCategory.ACCOUNT_MANAGEMENT, Severity.INFO, SECURITY, PROV_SECURITY,
                    "Acceso a objetos de AD; con los GUID de replicación (DS-Replication-Get-"
                    "Changes) por una cuenta que no es un DC indica DCSync.",
                    "T1003.006 - OS Credential Dumping: DCSync"),
    # ---------------- Antiforense ----------------
    EventDefinition(1102, "Registro de auditoría (Security) borrado",
                    EventCategory.ANTI_FORENSICS, Severity.CRITICAL, SECURITY, PROV_EVENTLOG,
                    "Vaciado del log de seguridad: indicador fuerte de antiforense.",
                    "T1070.001 - Clear Windows Event Logs"),
    EventDefinition(104, "Registro del sistema borrado",
                    EventCategory.ANTI_FORENSICS, Severity.CRITICAL, SYSTEM, PROV_EVENTLOG,
                    "Vaciado de un log (System, Application, etc.).",
                    "T1070.001 - Clear Windows Event Logs"),
    EventDefinition(4616, "Hora del sistema modificada",
                    EventCategory.ANTI_FORENSICS, Severity.HIGH, SECURITY, PROV_SECURITY,
                    "Mover el reloj desordena la línea de tiempo y desplaza los hechos "
                    "respecto a su hora real. Afecta a toda correlación por ventana temporal, "
                    "incluidas las de esta herramienta.",
                    "T1070.006 - Timestomp"),
    # ---------------- Persistencia / servicios ----------------
    EventDefinition(4697, "Servicio instalado en el sistema",
                    EventCategory.PERSISTENCE, Severity.HIGH, SECURITY, PROV_SECURITY,
                    "Instalación de servicios: persistencia o ejecución remota (PsExec).",
                    "T1543.003 - Windows Service"),
    EventDefinition(7045, "Nuevo servicio instalado",
                    EventCategory.PERSISTENCE, Severity.HIGH, SYSTEM, PROV_SCM,
                    "Equivalente en el canal System; revisar ImagePath sospechosos.",
                    "T1543.003 - Windows Service"),
    EventDefinition(4698, "Tarea programada creada",
                    EventCategory.PERSISTENCE, Severity.MEDIUM, SECURITY, PROV_SECURITY,
                    "TaskContent contiene la definición completa (acción, usuario, "
                    "desencadenador) de la tarea creada.", "T1053.005 - Scheduled Task"),
    EventDefinition(4702, "Tarea programada actualizada",
                    EventCategory.PERSISTENCE, Severity.LOW, SECURITY, PROV_SECURITY,
                    "TaskContentNew contiene la definición completa (acción, usuario, "
                    "desencadenador) tras el cambio.", "T1053.005 - Scheduled Task"),
    # ---------------- Ejecución y privilegios (v1.2.2, §1.6) ----------------
    EventDefinition(4688, "Proceso creado", EventCategory.EXECUTION,
                    Severity.INFO, SECURITY, PROV_SECURITY,
                    "NewProcessName, CommandLine y ParentProcessName del proceso creado.",
                    "T1059 - Command and Scripting Interpreter"),
    EventDefinition(4703, "Derecho de token ajustado", EventCategory.PRIVILEGE,
                    Severity.INFO, SECURITY, PROV_SECURITY,
                    "EnabledPrivilegeList: privilegios habilitados por un proceso "
                    "(SeDebugPrivilege precede al acceso a LSASS)."),
    EventDefinition(5805, "Fallo de autenticación de sesión de NETLOGON",
                    EventCategory.AUTHENTICATION, Severity.HIGH, SYSTEM, PROV_NETLOGON,
                    "Error del canal seguro de un equipo; junto a un 4742 anónimo es "
                    "rastro de Zerologon (CVE-2020-1472).",
                    "T1210 - Exploitation of Remote Services"),
    # ---------------- Microsoft Defender ----------------
    EventDefinition(1116, "Defender: malware detectado", EventCategory.MALWARE,
                    Severity.HIGH, CH_DEFENDER, PROV_DEFENDER,
                    "Threat Name, Severity Name, Path y usuario de la detección."),
    EventDefinition(1117, "Defender: acción contra malware", EventCategory.MALWARE,
                    Severity.HIGH, CH_DEFENDER, PROV_DEFENDER,
                    "Acción aplicada (cuarentena, eliminación) y su resultado."),
    # ---------------- Sysmon ----------------
    EventDefinition(1, "Sysmon: proceso creado", EventCategory.EXECUTION,
                    Severity.INFO, CH_SYSMON, PROV_SYSMON,
                    "Image, CommandLine, ParentImage, User y hashes del proceso.",
                    "T1059 - Command and Scripting Interpreter"),
    EventDefinition(3, "Sysmon: conexión de red", EventCategory.EXECUTION,
                    Severity.INFO, CH_SYSMON, PROV_SYSMON,
                    "Image, DestinationIp y DestinationPort de la conexión."),
    EventDefinition(10, "Sysmon: acceso a proceso", EventCategory.EXECUTION,
                    Severity.LOW, CH_SYSMON, PROV_SYSMON,
                    "SourceImage, TargetImage y GrantedAccess; sobre lsass.exe indica "
                    "volcado de credenciales.", "T1003.001 - LSASS Memory"),
    EventDefinition(11, "Sysmon: archivo creado", EventCategory.EXECUTION,
                    Severity.INFO, CH_SYSMON, PROV_SYSMON, "Image y TargetFilename."),
    EventDefinition(12, "Sysmon: clave del registro creada o eliminada",
                    EventCategory.EXECUTION, Severity.INFO, CH_SYSMON, PROV_SYSMON,
                    "EventType, TargetObject e Image."),
    EventDefinition(13, "Sysmon: valor del registro establecido", EventCategory.EXECUTION,
                    Severity.INFO, CH_SYSMON, PROV_SYSMON, "TargetObject, Details e Image."),
    EventDefinition(17, "Sysmon: canalización con nombre creada", EventCategory.EXECUTION,
                    Severity.INFO, CH_SYSMON, PROV_SYSMON, "PipeName e Image."),
    EventDefinition(18, "Sysmon: conexión a canalización con nombre", EventCategory.EXECUTION,
                    Severity.INFO, CH_SYSMON, PROV_SYSMON, "PipeName e Image."),
)

#: Eventos de Security que no forman parte del catálogo de detección (no cuentan como
#: "relevantes" ni alteran estadísticas), pero que pueden aparecer en la línea de tiempo por
#: estar citados en un hallazgo. Se describen en lenguaje natural en lugar de con el texto
#: genérico "Evento N (proveedor)". Los eventos de Active Directory (4662, 4719, 4738,
#: 4742, 4794, 5136) forman parte del catálogo principal.
SUPPLEMENTARY_DESCRIPTIONS: dict[int, str] = {}   # 4702 pasó al catálogo principal (§1.6)


def supplementary_description(event_id: int, provider: str = "") -> str:
    """Descripción de un evento complementario de Security, o cadena vacía."""
    if provider and provider.lower() != PROV_SECURITY.lower():
        return ""
    return SUPPLEMENTARY_DESCRIPTIONS.get(int(event_id), "")


#: Índice principal por Event ID.
EVENT_CATALOG: dict[int, EventDefinition] = {d.event_id: d for d in _DEFINITIONS}
if len(EVENT_CATALOG) != len(_DEFINITIONS):   # A′8: se comprueba también con python -O
    _dups = sorted({d.event_id for d in _DEFINITIONS
                    if sum(x.event_id == d.event_id for x in _DEFINITIONS) > 1})
    raise ValueError(f"Event ID duplicado en el catálogo: {_dups}")

#: Altas y bajas en grupos (4728/4729 global, 4732/4733 local, 4756/4757 universal): su
#: TargetSid es el GRUPO y la cuenta es el miembro (MemberSid/MemberName).
GROUP_MEMBERSHIP_EVENTS = frozenset({4728, 4729, 4732, 4733, 4756, 4757})
ALL_RELEVANT_IDS = frozenset(EVENT_CATALOG)


def get_definition(event_id: int, channel: str = "",
                   provider: str = "") -> Optional[EventDefinition]:
    """Devuelve la definición del evento o ``None`` si no es de interés.

    Si se indica canal o proveedor se valida la coincidencia, para no confundir
    IDs repetidos entre proveedores (p. ej. el 104 de otro proveedor).
    """
    d = EVENT_CATALOG.get(int(event_id))
    if d is None:
        return None
    if provider and provider.lower() != d.provider.lower():
        return None
    if channel and d.channel and channel.lower() != d.channel.lower():
        return None
    return d
