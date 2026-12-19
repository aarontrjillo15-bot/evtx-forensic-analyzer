"""Interpretación del evento 4719 (política de auditoría del sistema modificada).

El campo ``AuditPolicyChanges`` contiene uno o varios códigos de mensaje separados por
comas. Según la documentación de Microsoft del evento 4719:

====== =================== =========================
Código Significado          Efecto sobre la auditoría
====== =================== =========================
%%8448 Success removed      Retira auditoría de éxito
%%8449 Success added        Añade auditoría de éxito
%%8450 Failure removed      Retira auditoría de error
%%8451 Failure added        Añade auditoría de error
====== =================== =========================

Solo las retiradas reducen la visibilidad (T1562.002). Las adiciones amplían la auditoría y
son lo habitual cuando la cuenta de equipo reaplica una GPO.

``SubcategoryGuid`` identifica la subcategoría afectada; ``AUDIT_SUBCATEGORIES`` traduce los
GUID documentados ({0CCE92xx-69AE-11D9-BED3-505054503030}) a su nombre en ``auditpol``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

#: Código -> (texto legible, es_retirada).
AUDIT_POLICY_CHANGES: dict[str, tuple[str, bool]] = {
    "%%8448": ("éxito quitado", True),
    "%%8449": ("éxito añadido", False),
    "%%8450": ("error quitado", True),
    "%%8451": ("error añadido", False),
}
REMOVAL_CODES = frozenset(c for c, (_, removed) in AUDIT_POLICY_CHANGES.items() if removed)

#: Subcategorías de la política de auditoría avanzada (nombre de auditpol).
_SUBCATS = {
    "10": "Security State Change", "11": "Security System Extension",
    "12": "System Integrity", "13": "IPsec Driver", "14": "Other System Events",
    "15": "Logon", "16": "Logoff", "17": "Account Lockout", "18": "IPsec Main Mode",
    "19": "IPsec Quick Mode", "1A": "IPsec Extended Mode", "1B": "Special Logon",
    "1C": "Other Logon/Logoff Events", "1D": "File System", "1E": "Registry",
    "1F": "Kernel Object", "20": "SAM", "21": "Certification Services",
    "22": "Application Generated", "23": "Handle Manipulation", "24": "File Share",
    "25": "Filtering Platform Packet Drop", "26": "Filtering Platform Connection",
    "27": "Other Object Access Events", "28": "Sensitive Privilege Use",
    "29": "Non Sensitive Privilege Use", "2A": "Other Privilege Use Events",
    "2B": "Process Creation", "2C": "Process Termination", "2D": "DPAPI Activity",
    "2E": "RPC Events", "2F": "Audit Policy Change", "30": "Authentication Policy Change",
    "31": "Authorization Policy Change", "32": "MPSSVC Rule-Level Policy Change",
    "33": "Filtering Platform Policy Change", "34": "Other Policy Change Events",
    "35": "User Account Management", "36": "Computer Account Management",
    "37": "Security Group Management", "38": "Distribution Group Management",
    "39": "Application Group Management", "3A": "Other Account Management Events",
    "3B": "Directory Service Access", "3C": "Directory Service Changes",
    "3D": "Directory Service Replication", "3E": "Detailed Directory Service Replication",
    "3F": "Credential Validation", "40": "Kerberos Service Ticket Operations",
    "41": "Other Account Logon Events", "42": "Kerberos Authentication Service",
    "43": "Network Policy Server", "44": "Detailed File Share", "45": "Removable Storage",
    "46": "Central Policy Staging", "47": "User / Device Claims", "48": "Plug and Play Events",
    "49": "Group Membership", "4A": "Token Right Adjusted Events",
}
AUDIT_SUBCATEGORIES: dict[str, str] = {
    f"0CCE92{k}-69AE-11D9-BED3-505054503030": v for k, v in _SUBCATS.items()
}
_GUID_RE = re.compile(r"[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}")


def _codes(value: str) -> list[str]:
    return [p.strip() for p in re.split(r"[,;\s]+", value or "") if p.strip()]


def translate_audit_changes(value: str) -> str:
    """'%%8448, %%8450' -> 'éxito quitado, error quitado' (códigos desconocidos se conservan)."""
    return ", ".join(AUDIT_POLICY_CHANGES.get(c, (c, False))[0] for c in _codes(value))


def uncatalogued_subcategory(key: str) -> str:
    """Subcategoría cuyo GUID no está en ``AUDIT_SUBCATEGORIES`` (lote de cierre B2, 3)."""
    return f"subcategoría {key} (no catalogada)"


def subcategory_name(guid: str) -> str:
    """Nombre de la subcategoría o «subcategoría <GUID> (no catalogada)»; nunca llaves ni
    la cadena cruda ``%{…}``. '' si el valor no contiene un GUID."""
    m = _GUID_RE.search(guid or "")
    if not m:
        return ""
    key = m.group(0).upper()
    return AUDIT_SUBCATEGORIES.get(key) or uncatalogued_subcategory(key)


@dataclass(frozen=True)
class AuditPolicyChange:
    """Lectura estructurada de un evento 4719."""

    subcategory: str                  # "" si el evento no la indica
    changes: tuple[str, ...]          # textos legibles, en el orden del evento
    removals: tuple[str, ...]         # solo las retiradas

    @property
    def has_removal(self) -> bool:
        return bool(self.removals)


def parse_4719(data: dict[str, str]) -> AuditPolicyChange:
    """Lee AuditPolicyChanges y la subcategoría de un 4719.

    La subcategoría se toma de ``SubcategoryGuid`` (tabla ``AUDIT_SUBCATEGORIES``). Si el
    evento solo trae ``SubcategoryId`` (un código de mensaje como ``%%12544``, que depende de
    las tablas de mensajes del sistema), no se adivina el nombre: se etiqueta como
    ``"subcategoría no catalogada (SubcategoryId 12544)"``, para que el informe nunca
    presente un número como si fuera un nombre ni un código ``%%`` sin traducir.
    """
    codes = _codes(data.get("AuditPolicyChanges", ""))
    texts = tuple(AUDIT_POLICY_CHANGES.get(c, (c, False))[0] for c in codes)
    removals = tuple(AUDIT_POLICY_CHANGES[c][0] for c in codes if c in REMOVAL_CODES)
    sub = subcategory_name(data.get("SubcategoryGuid", ""))
    sub_id = (data.get("SubcategoryId") or "").strip()
    if not sub and sub_id and sub_id != "-":
        sub = f"subcategoría no catalogada (SubcategoryId {sub_id.lstrip('%')})"
    return AuditPolicyChange(sub, texts, removals)
