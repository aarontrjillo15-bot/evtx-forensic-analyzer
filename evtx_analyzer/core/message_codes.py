"""Traducción central de códigos de tabla de mensajes (``%%NNNN``) y GUID (``%{…}``).

Windows guarda muchos valores de ``EventData`` como referencias a su tabla de mensajes
(``%%2089``, ``%%14674``…) o a GUID del esquema de AD (``%{bf967aba-…}``) que el Visor de
eventos sustituye al mostrar el evento. Un informe nunca debe enseñar esos códigos
desnudos: ``translate_message_codes`` los sustituye por su texto y, si no los conoce, por
una etiqueta explícita de no resuelto (``código de mensaje no resuelto (%%NNNN)``).

Lo usan ``Finding.evidence_fields`` (``analysis.detectors._evidence``) y las frases de la
línea de tiempo (``core.interpretation``).

Fuentes: documentación de Microsoft de los eventos 4720/4738 (UserAccountControl,
códigos ``%%2048``-``%%2101``), 4719 (``%%8448``-``%%8451``), 5136 (``%%14674``/``%%14675``)
y 4662 (derechos de acceso ``%%1537``-``%%1542`` y ``%%7680``-``%%7688``).

``%%1793`` («<value not set>») y ``%%1794`` («<never>»): página de Microsoft «4720(S): A user
account was created», tabla de campos y XML de ejemplo (``HomeDirectory`` = ``%%1793``,
``AccountExpires`` = ``%%1794``):
https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4720
"""

from __future__ import annotations

import re

from .audit_policy import AUDIT_POLICY_CHANGES

#: Banderas de UserAccountControl en el orden de sus códigos: %%2048+i (desactivada) y
#: %%2080+i (activada). Las posiciones 0 y 10 tienen texto propio.
_UAC_FLAGS = (
    None, "Home Directory Required", "Password Not Required", "Temp Duplicate Account",
    "Normal Account", "MNS Logon Account", "Interdomain Trust Account",
    "Workstation Trust Account", "Server Trust Account", "Don't Expire Password", None,
    "Encrypted Text Password Allowed", "Smartcard Required", "Trusted For Delegation",
    "Not Delegated", "Use DES Key Only", "Don't Require Preauth", "Password Expired",
    "Trusted To Authenticate For Delegation", "Exclude Authorization Information",
    "Undefined UserAccountControl Bit 20", "Protect Kerberos Service Tickets with AES Keys",
)


def _uac_codes() -> dict[str, str]:
    codes = {"%%2048": "cuenta habilitada", "%%2080": "cuenta deshabilitada",
             "%%2058": "cuenta desbloqueada", "%%2090": "cuenta bloqueada"}
    for i, flag in enumerate(_UAC_FLAGS):
        if flag:
            codes[f"%%{2048 + i}"] = f"'{flag}' desactivado"
            codes[f"%%{2080 + i}"] = f"'{flag}' activado"
    return codes


MESSAGE_CODES: dict[str, str] = {
    **{code: text for code, (text, _removed) in AUDIT_POLICY_CHANGES.items()},
    **_uac_codes(),
    "%%1793": "<sin valor>",
    "%%1794": "<nunca>",
    # 5136 OperationType
    "%%14674": "valor añadido",
    "%%14675": "valor eliminado",
    # Derechos de acceso estándar y de servicios de directorio (4662 AccessList/AccessMask)
    "%%1537": "DELETE", "%%1538": "READ_CONTROL", "%%1539": "WRITE_DAC",
    "%%1540": "WRITE_OWNER", "%%1541": "SYNCHRONIZE", "%%1542": "ACCESS_SYS_SEC",
    "%%7680": "Create Child", "%%7681": "Delete Child", "%%7682": "List Contents",
    "%%7683": "Write Self", "%%7684": "Read Property", "%%7685": "Write Property",
    "%%7686": "Delete Tree", "%%7687": "List Object", "%%7688": "Control Access",
}

#: GUID del esquema y derechos extendidos de AD citados por 4662/5136. El mapa completo
#: del esquema es el punto 4.5; sin entrada, la etiqueta es "GUID no resuelto".
SCHEMA_GUIDS: dict[str, str] = {
    "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2": "DS-Replication-Get-Changes",
    "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2": "DS-Replication-Get-Changes-All",
    "89e95b76-444d-4c62-991a-0facbeda640c": "DS-Replication-Get-Changes-In-Filtered-Set",
    "19195a5b-6da0-11d0-afd3-00c04fd930c9": "domainDNS",
    "bf967aba-0de6-11d0-a285-00aa003049e2": "user",
    "bf967a86-0de6-11d0-a285-00aa003049e2": "computer",
    "bf967a9c-0de6-11d0-a285-00aa003049e2": "group",
    "f30e3bc2-9ff0-11d1-b603-0000f80367c1": "groupPolicyContainer",
}

UNRESOLVED_CODE = "código de mensaje no resuelto"
UNRESOLVED_GUID = "GUID no resuelto"
_CODE_RE = re.compile(r"%%(\d{3,5})")
_GUID_RE = re.compile(r"%\{([0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-"
                      r"[0-9A-Fa-f]{12})\}")
#: ``{GUID}`` sin el ``%`` en campos de esquema (ObjectClass, Properties, AttributeValue de
#: 4662/5136): se traduce allí y solo allí (cierre de B2, 0.1).
_BARE_GUID_RE = re.compile(r"\{([0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-"
                           r"[0-9A-Fa-f]{12})\}")


def translate_code(code: str) -> str:
    """'%%2089' -> "'Don't Expire Password' activado"; desconocido -> etiqueta explícita."""
    code = code.strip()
    return MESSAGE_CODES.get(code, f"{UNRESOLVED_CODE} ({code.lstrip('%')})")


def schema_guid_name(guid: str) -> str:
    g = guid.strip().strip("{}%").lower()
    return SCHEMA_GUIDS.get(g, f"{UNRESOLVED_GUID} ({g})")


def translate_message_codes(value: str) -> str:
    """Sustituye en ``value`` cada ``%%NNNN`` y cada ``%{GUID}`` por su texto.

    El ``{GUID}`` sin «%» NO se toca aquí: en ProcessGuid, LogonGuid u ObjectGUID es un
    identificador que sirve para correlacionar y debe llegar literal. Solo los campos de
    esquema lo traducen, con :func:`translate_schema_guids`.

    Las secuencias de códigos separadas por espacios o saltos de línea (UserAccountControl,
    AccessList) se devuelven separadas por comas.
    """
    if not value or "%" not in value:
        return value
    out = _GUID_RE.sub(lambda m: schema_guid_name(m.group(1)), value)
    if _CODE_RE.search(out):
        parts = [p for p in re.split(r"[\s,]+", out.strip()) if p]
        if all(_CODE_RE.fullmatch(p) for p in parts):
            return ", ".join(translate_code(p) for p in parts)
        out = _CODE_RE.sub(lambda m: translate_code(m.group(0)), out)
    return out


def translate_schema_guids(value: str) -> str:
    """Traducción de un campo donde se espera un GUID de esquema de AD: ``%{GUID}``,
    ``%%NNNN`` y también ``{GUID}`` sin «%»."""
    out = translate_message_codes(value)
    if out and "{" in out:
        out = _BARE_GUID_RE.sub(lambda m: schema_guid_name(m.group(1)), out)
    return out
