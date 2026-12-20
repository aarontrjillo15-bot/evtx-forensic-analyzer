"""Interpretación forense de eventos individuales.

Traduce cada ``EvtxEvent`` del catálogo a una frase legible para el
investigador y ajusta su severidad según el contexto del propio evento:

* Un 4732 es "Alto", pero si el grupo destino es *Administradores* pasa a
  "Crítico" (escalada de privilegios, MITRE T1098).
* Un 7045/4697 es "Alto", pero si el binario del servicio vive en una ruta
  temporal, usa PowerShell/cmd o coincide con PsExec pasa a "Crítico".
* Un 4672 de cuentas del sistema (SYSTEM, LOCAL SERVICE, DWM-1...) es ruido
  operativo y baja a "Informativo".

La correlación entre varios eventos (fuerza bruta, sesiones, etc.) no se hace
aquí, sino en ``evtx_analyzer.analysis``.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Callable, Optional

from .audit_policy import parse_4719
from .message_codes import UNRESOLVED_GUID, translate_message_codes
from .event_catalog import supplementary_description
from .models import Severity, describe_failure_code

if TYPE_CHECKING:  # pragma: no cover
    from .models import EvtxEvent

#: SIDs y nombres de grupos privilegiados (incluye nombres en español).
PRIVILEGED_GROUP_SIDS = {
    "S-1-5-32-544": "Administradores",
    "S-1-5-32-548": "Account Operators",
    "S-1-5-32-549": "Server Operators",
    "S-1-5-32-551": "Backup Operators",
    "S-1-5-32-555": "Remote Desktop Users",
    "S-1-5-32-580": "Remote Management Users",
}
PRIVILEGED_GROUP_RID_SUFFIXES = {"-512": "Domain Admins", "-518": "Schema Admins",
                                 "-519": "Enterprise Admins"}
PRIVILEGED_GROUP_NAMES = {
    "administrators", "administradores", "domain admins", "admins. del dominio",
    "enterprise admins", "administradores de empresas", "schema admins",
    "remote desktop users", "usuarios de escritorio remoto", "backup operators",
    "account operators", "server operators", "remote management users",
}

#: Indicadores de servicios maliciosos (persistencia, ejecución remota).
#: Patrones de ImagePath sospechoso como pares (patrón, qué indica) (A′12): el tipo va
#: unido a su patrón, de modo que añadir o reordenar uno no desalinea las etiquetas.
SUSPICIOUS_SERVICE_RULES: tuple[tuple["re.Pattern[str]", str], ...] = tuple(
    (re.compile(p, re.IGNORECASE), kind) for p, kind in (
        (r"\\(temp|tmp|appdata|users\\public|programdata|perflogs)\\",
         "ruta temporal o de usuario"),
        (r"powershell|pwsh|cmd(\.exe)?\s*/c|wscript|cscript|mshta|rundll32|regsvr32",
         "intérprete de comandos o de scripts"),
        (r"psexe(c|svc)|paexec|remcom|csexec", "herramienta de ejecución remota"),
        (r"-enc(odedcommand)?\s|frombase64string|iex\s*\(|downloadstring",
         "comando ofuscado o descarga en memoria"),
        (r"\\\\[^\\]+\\(admin|c|ipc)\$", "recurso administrativo remoto"),
        (r"%comspec%", "intérprete de comandos"),
        (r"bcwipe|sdelete|eraser|ccleaner|privazer|timestomp|wevtutil\s+cl",
         "herramienta antiforense de borrado seguro o limpieza de rastros"),
    )
)
#: Solo los patrones (compatibilidad con código existente).
SUSPICIOUS_SERVICE_PATTERNS = [p for p, _ in SUSPICIOUS_SERVICE_RULES]

#: Cuentas de sistema cuya actividad es ruido operativo.
_SYSTEM_ACCOUNT_RE = re.compile(
    r"^(system|local service|network service|servicio local|servicio de red|"
    r"localsystem|anonymous logon|dwm-\d+|umfd-\d+|.*\$)$", re.IGNORECASE)


def is_system_account(user: str, *, include_anonymous: bool = True) -> bool:
    """Cuenta de equipo (``HOST$``), SYSTEM, servicio o sesión de sistema (DWM/UMFD).

    Con ``include_anonymous=False`` ANONYMOUS LOGON no cuenta: sirve para decidir si una
    acción la hizo la propia máquina (p. ej. reaplicación de GPO), donde un actor anónimo
    es justo lo contrario de benigno.
    """
    name = (user or "").split("\\")[-1].strip()
    if not name or not _SYSTEM_ACCOUNT_RE.match(name):
        return False
    return include_anonymous or name.lower() != "anonymous logon"


def is_privileged_group(name: str = "", sid: str = "") -> bool:
    sid = (sid or "").upper()
    if sid in PRIVILEGED_GROUP_SIDS:
        return True
    if sid.startswith("S-1-5-21-") and any(sid.endswith(s) for s in PRIVILEGED_GROUP_RID_SUFFIXES):
        return True
    return (name or "").strip().lower() in PRIVILEGED_GROUP_NAMES


def is_suspicious_service(path: str) -> bool:
    return any(p.search(path or "") for p in SUSPICIOUS_SERVICE_PATTERNS)


#: Qué indica cada patrón, en el mismo orden (derivado de SUSPICIOUS_SERVICE_RULES).
SUSPICIOUS_SERVICE_KINDS = tuple(kind for _, kind in SUSPICIOUS_SERVICE_RULES)


def suspicious_service_match(path: str) -> str:
    """Fragmento de ``path`` que coincide con un patrón sospechoso ("" si ninguno)."""
    return suspicious_service_hit(path)[0]


def suspicious_service_hit(path: str) -> tuple[str, str]:
    """(fragmento coincidente, tipo de patrón) del primer patrón que coincide, o ("", "")."""
    for p, kind in SUSPICIOUS_SERVICE_RULES:
        m = p.search(path or "")
        if m:
            return m.group(0).strip(), kind
    return "", ""


def member_account(ev: "EvtxEvent") -> str:
    """Cuenta añadida a un grupo (4728/4732), en la forma ``DOMINIO\\cuenta``.

    El miembro llega como nombre distinguido (``CN=eve,DC=corp,DC=local``), que trae el
    dominio en sus componentes ``DC=``: se usa la primera etiqueta, que es el nombre
    NetBIOS habitual, para que la cuenta se escriba igual aquí y en el resto del informe.
    Sin DN se devuelve el SID, que al menos identifica la cuenta sin ambigüedad.
    """
    dn = ev.get_field("MemberName")
    if dn and dn != "-":
        m = re.match(r"CN=([^,]+)", dn, re.IGNORECASE)
        if not m:
            return dn
        dominio = re.search(r"DC=([^,]+)", dn, re.IGNORECASE)
        return f"{dominio.group(1).upper()}\\{m.group(1)}" if dominio else m.group(1)
    return ev.get_field("MemberSid")


def service_path(ev: "EvtxEvent") -> str:
    return ev.get_field("ImagePath") or ev.get_field("ServiceFileName")


def _user(ev: "EvtxEvent", prefix: str = "Target") -> str:
    name = ev.get_field(f"{prefix}UserName")
    if not name or name == "-":
        return ""
    domain = ev.get_field(f"{prefix}DomainName")
    return f"{domain}\\{name}" if domain and domain != "-" else name


def _actor(ev: "EvtxEvent") -> str:
    return _user(ev, "Subject") or ev.user_sid or "desconocido"


def _origin(ev: "EvtxEvent") -> str:
    parts = []
    if ev.source_ip:
        port = ev.get_field("IpPort")
        parts.append(ev.source_ip + (f":{port}" if port and port not in ("0", "-") else ""))
    if ev.workstation:
        parts.append(f"equipo {ev.workstation}")
    return f" desde {' / '.join(parts)}" if parts else ""


def _logon(ev: "EvtxEvent") -> str:
    lt = ev.logon_type
    return f" [tipo {lt.value}: {lt.description}]" if lt is not None else ""


# --- plantillas por Event ID ---------------------------------------------------

def _i4624(ev):
    auth = ev.get_field("AuthenticationPackageName")
    extra = f", autenticación {auth}" if auth and auth != "-" else ""
    return f"Inicio de sesión exitoso de {_user(ev) or 'cuenta desconocida'}{_logon(ev)}{_origin(ev)}{extra}."


def _i4625(ev):
    code = ev.get_field("SubStatus")
    if not code or code.lower() == "0x0":
        code = ev.get_field("Status")
    reason = describe_failure_code(code)
    return (f"Inicio de sesión FALLIDO para {_user(ev) or 'cuenta desconocida'}{_logon(ev)}"
            f"{_origin(ev)}. Motivo: {reason or 'no indicado'}"
            f"{f' ({code})' if code else ''}.")


def _i4634(ev):
    return f"Cierre de sesión de {_user(ev) or 'cuenta desconocida'}{_logon(ev)} (LogonID {ev.get_field('TargetLogonId', '?')})."


def _i4647(ev):
    return f"{_user(ev) or 'El usuario'} cerró su sesión voluntariamente (LogonID {ev.get_field('TargetLogonId', '?')})."


def _i4648(ev):
    server = ev.get_field("TargetServerName")
    where = f" hacia {server}" if server and server.lower() not in ("localhost", "-") else ""
    proc = ev.get_field("ProcessName")
    via = f" mediante {proc}" if proc and proc != "-" else ""
    return (f"{_actor(ev)} usó credenciales explícitas de {_user(ev) or '?'}"
            f"{where}{via}{_origin(ev)}.")


def _i4672(ev):
    # Red: si el canal exporta los privilegios como %%NNNN, se traducen; con los nombres
    # SeXxxPrivilege habituales la llamada no cambia nada.
    privs = translate_message_codes(" ".join(ev.get_field("PrivilegeList").split()))
    return f"Sesión de {_actor(ev)} recibió privilegios especiales: {privs or 'no detallados'}."


def _account(verb):
    return lambda ev: f"{_actor(ev)} {verb} la cuenta {_user(ev) or ev.get_field('TargetSid') or '?'}."


def _group(scope):
    def fn(ev):
        group = _user(ev) or ev.get_field("TargetSid")
        flag = " (GRUPO PRIVILEGIADO)" if is_privileged_group(
            ev.get_field("TargetUserName"), ev.get_field("TargetSid")) else ""
        return f"{_actor(ev)} añadió a {member_account(ev) or '?'} al grupo {scope} {group}{flag}."
    return fn


def _i1102(ev):
    return f"El registro de auditoría Security fue BORRADO por {_actor(ev)}."


def _i104(ev):
    channel = ev.get_field("Channel") or "System"
    return f"El registro {channel} fue BORRADO por {_actor(ev)}."


def _service(ev):
    name = ev.get_field("ServiceName") or "?"
    path = service_path(ev)
    account = ev.get_field("AccountName") or ev.get_field("ServiceAccount")
    flag = " SOSPECHOSO" if is_suspicious_service(path) else ""
    by = f" por {_actor(ev)}" if ev.event_id == 4697 else ""
    acc = f", cuenta {account}" if account else ""
    return f"Servicio{flag} '{name}' instalado{by}: {path or 'ruta no registrada'}{acc}."


def _field(ev, *names):
    for name in names:
        value = ev.get_field(name)
        if value and value != "-":
            return value
    return ""


def _i4738(ev):
    return f"{_actor(ev)} modificó la cuenta de usuario {_user(ev) or ev.get_field('TargetSid') or '?'}."


def _i4719(ev):
    change = parse_4719(ev.data)
    detail = f" (cambios: {', '.join(change.changes)})" if change.changes else ""
    sub = ("" if not change.subcategory else f": {change.subcategory}"
           if change.subcategory.startswith("subcategoría") else
           f": subcategoría {change.subcategory}")
    return f"La política de auditoría del sistema fue modificada por {_actor(ev)}{sub}{detail}."


def _i4662(ev):
    # ObjectName de un 4662 trae el GUID de esquema en la forma «%{GUID}»: sin traducir, la
    # línea de tiempo imprimía «%{c6faf700-bfe4-452a-a766-424f84c29583}». Se usa
    # translate_message_codes y no translate_schema_guids a propósito: un «{GUID}» sin «%» es
    # un ObjectGUID que sirve para correlacionar y debe llegar literal. Un DN pasa intacto.
    obj = translate_message_codes(_field(ev, "ObjectName"))
    op = _field(ev, "OperationType")
    if obj.startswith(UNRESOLVED_GUID):
        # La frase espera un nombre: con un GUID sin catalogar se redacta como tal, en vez de
        # encajar «GUID no resuelto (…)» donde debería ir el nombre del objeto.
        guid = obj[len(UNRESOLVED_GUID):].strip().strip("()")
        what = f" con GUID {guid} (no catalogado)"
    else:
        what = f" {obj}" if obj else ""
    how = f" (operación: {op})" if op else ""
    return f"{_actor(ev)} realizó una operación sobre el objeto del directorio{what}{how}."


def _i5136(ev):
    dn = _field(ev, "ObjectDN") or "?"
    attr = _field(ev, "AttributeLDAPDisplayName")
    which = f", atributo {attr}" if attr else ""
    return f"{_actor(ev)} modificó el objeto del directorio {dn}{which}."


def _i4698(ev):
    return f"{_actor(ev)} creó la tarea programada {_field(ev, 'TaskName') or '?'}."


def _i4702(ev):
    return f"{_actor(ev)} actualizó la tarea programada {_field(ev, 'TaskName') or '?'}."


def _i4688(ev):
    proc = _field(ev, "NewProcessName") or "proceso desconocido"
    cmd = _field(ev, "CommandLine")
    parent = _field(ev, "ParentProcessName")
    return (f"{_actor(ev)} creó el proceso {proc}"
            + (f" · línea de comandos: {cmd}" if cmd else "")
            + (f" · proceso padre {parent}" if parent else "") + ".")


def _i4703(ev):
    privs = translate_message_codes(_field(ev, "EnabledPrivilegeList"))
    return (f"{_actor(ev)} ajustó los derechos del token"
            + (f" (habilitados: {privs})" if privs else "") + ".")


def _i5805(ev):
    who = _field(ev, "param1", "ComputerName")
    return ("NETLOGON rechazó la autenticación del canal seguro"
            + (f" del equipo {who}" if who else "") + ".")


def _i4765(ev):
    target = _user(ev) or _field(ev, "TargetSid") or "?"
    source = _field(ev, "SourceUserName") or _field(ev, "SourceSid") or "?"
    verb = "añadió" if ev.event_id == 4765 else "intentó sin éxito añadir"
    return (f"{_actor(ev)} {verb} al historial de SID de {target} el SID de {source}"
            + (f" ({_field(ev, 'SourceSid')})" if _field(ev, "SourceSid") else "") + ".")


def _i4794(ev):
    return (f"{_actor(ev)} intentó establecer la contraseña de administrador del modo de "
            "restauración de servicios de directorio (DSRM).")


def _i4742(ev):
    return f"{_actor(ev)} modificó la cuenta de equipo {_user(ev) or ev.get_field('TargetSid') or '?'}."


#: Eventos complementarios (fuera del catálogo de detección) con frase propia.
_SUPPLEMENTARY: dict[int, Callable[["EvtxEvent"], str]] = {
    4698: _i4698, 4702: _i4702,
}


_TEMPLATES: dict[int, Callable[["EvtxEvent"], str]] = {
    4624: _i4624, 4625: _i4625, 4634: _i4634, 4647: _i4647, 4648: _i4648, 4672: _i4672,
    4720: _account("creó"), 4722: _account("habilitó"),
    4724: _account("restableció la contraseña de"), 4726: _account("eliminó"),
    4728: _group("global"), 4732: _group("local"),
    1102: _i1102, 104: _i104, 4697: _service, 7045: _service,
    # Active Directory
    4688: _i4688, 4703: _i4703, 5805: _i5805, 4702: _i4702,
    4738: _i4738, 4742: _i4742, 4719: _i4719, 4662: _i4662, 5136: _i5136, 4794: _i4794,
    4765: _i4765, 4766: _i4765,
}


# --- Sysmon y Microsoft Defender (fuera del catálogo: resumen legible de sus campos) ---------
def _image(ev, name="Image"):
    return _field(ev, name) or "proceso desconocido"


_SYSMON: dict[int, Callable[["EvtxEvent"], str]] = {
    1: lambda ev: (f"Sysmon: proceso creado {_image(ev)}"
                   + (f" · línea de comandos: {_field(ev, 'CommandLine')}"
                      if _field(ev, "CommandLine") else "")
                   + (f" · proceso padre {_field(ev, 'ParentImage')}"
                      if _field(ev, "ParentImage") else "")
                   + (f" · usuario {_field(ev, 'User')}" if _field(ev, "User") else "") + "."),
    3: lambda ev: (f"Sysmon: {_image(ev)} abrió una conexión de red"
                   + (f" de {_field(ev, 'SourceIp')}" if _field(ev, "SourceIp") else "")
                   + (f" a {_field(ev, 'DestinationIp')}" if _field(ev, "DestinationIp") else "")
                   + (f":{_field(ev, 'DestinationPort')}" if _field(ev, "DestinationPort") else "")
                   + (f" · usuario {_field(ev, 'User')}" if _field(ev, "User") else "") + "."),
    10: lambda ev: (f"Sysmon: {_image(ev, 'SourceImage')} accedió al proceso "
                    f"{_image(ev, 'TargetImage')}"
                    + (f" (GrantedAccess {_field(ev, 'GrantedAccess')})"
                       if _field(ev, "GrantedAccess") else "") + "."),
    11: lambda ev: (f"Sysmon: {_image(ev)} creó el archivo "
                    f"{_field(ev, 'TargetFilename') or '?'}."),
    12: lambda ev: (f"Sysmon: {_field(ev, 'EventType') or 'operación'} sobre la clave del "
                    f"registro {_field(ev, 'TargetObject') or '?'} por {_image(ev)}."),
    13: lambda ev: (f"Sysmon: valor del registro {_field(ev, 'TargetObject') or '?'} "
                    f"establecido por {_image(ev)}"
                    + (f" (datos: {_field(ev, 'Details')})" if _field(ev, "Details") else "")
                    + "."),
    17: lambda ev: (f"Sysmon: canalización con nombre creada {_field(ev, 'PipeName') or '?'} "
                    f"por {_image(ev)}."),
    18: lambda ev: (f"Sysmon: conexión a la canalización {_field(ev, 'PipeName') or '?'} "
                    f"desde {_image(ev)}."),
}


def _defender(ev):
    threat = _field(ev, "Threat Name", "ThreatName") or "amenaza sin nombre"
    path = _field(ev, "Path")
    action = _field(ev, "Action Name", "ActionName")
    verb = "detectó" if ev.event_id == 1116 else "aplicó una acción sobre"
    return (f"Microsoft Defender {verb} {threat}" + (f" en {path}" if path else "")
            + (f" (acción: {action})" if action else "") + ".")


def _external(ev: "EvtxEvent") -> Optional[Callable[["EvtxEvent"], str]]:
    provider = (ev.provider or "").lower()
    channel = (ev.channel or "").lower()
    if "sysmon" in provider or "sysmon" in channel:
        return _SYSMON.get(ev.event_id)
    if ("defender" in provider or "defender" in channel) and ev.event_id in (1116, 1117):
        return _defender
    return None


def interpret(ev: "EvtxEvent") -> str:
    """Frase interpretativa del evento (o descripción genérica si no está catalogado)."""
    # Fuentes externas (Sysmon, Defender) primero: sus Event ID se repiten entre proveedores.
    fn = _external(ev)
    if fn is None and ev.definition:
        fn = _TEMPLATES.get(ev.event_id) or _SUPPLEMENTARY.get(ev.event_id)
    if fn is None and supplementary_description(ev.event_id, ev.provider):
        fn = _SUPPLEMENTARY.get(ev.event_id)
    if fn is None:
        return f"{ev.description} ({ev.provider or 'proveedor desconocido'})."
    try:
        # A′1: ningún código %%NNNN ni %{GUID} sale sin traducir a la línea de tiempo.
        return translate_message_codes(fn(ev))
    except Exception:  # un campo malformado nunca debe romper el análisis
        return ev.description


def assess_severity(ev: "EvtxEvent") -> Severity:
    """Severidad contextual del evento."""
    base = ev.base_severity
    eid = ev.event_id
    if ev.definition is None:
        return base
    if eid in (4728, 4732) and is_privileged_group(ev.get_field("TargetUserName"),
                                                   ev.get_field("TargetSid")):
        return Severity.CRITICAL
    if eid in (4697, 7045) and is_suspicious_service(service_path(ev)):
        return Severity.CRITICAL
    if eid == 4672 and is_system_account(ev.get_field("SubjectUserName")):
        return Severity.INFO
    if eid == 4624:
        lt = ev.logon_type
        if lt is not None and lt.value == 8:
            return Severity.MEDIUM
        if lt is not None and lt.value == 10:
            return Severity.LOW
    if eid == 4625 and ev.get_field("SubStatus").lower() == "0xc0000234":
        return Severity.HIGH
    return base
