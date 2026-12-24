"""Proposiciones de la prueba: qué reglas responden a cada una y con qué veredictos
(Bloque 3a, 3.1 y 3.5).

``PROPOSITION_RULES`` es la única tabla regla → proposición: ``_answer`` (conclusiones)
la lee y no busca reglas por su cuenta. Cada regla del catálogo de ``detectors`` está en
exactamente una proposición o en ``EXEMPT_RULES`` con el motivo; la prueba de cobertura lo
comprueba sobre el catálogo declarado en el docstring del módulo de detección.

``VERDICTS`` es el conjunto cerrado de respuestas, cada una con su criterio. La respuesta
no es un nivel de riesgo: el nivel de compromiso (global y por ámbito) es un dato aparte
de la Sección 9.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable, Optional

from ..core.models import Finding, Severity

#: Respuestas posibles y su criterio (3.5). El texto de cada criterio se muestra con las
#: conclusiones para que la respuesta se lea con la regla que la produjo.
VERDICTS: dict[str, str] = {
    "SÍ": "constan hallazgos que responden a la proposición",
    "NO": "la evidencia necesaria está presente y no consta ningún hallazgo que responda a "
          "la proposición",
    "INDICIOS": "constan hechos compatibles con la proposición que, por sí solos, no la "
                "acreditan",
    "NO CONSTA": "la evidencia aportada no permite responder (falta el canal necesario o la "
                 "verificación está incompleta)",
    "NO APLICA": "no hay hechos a los que aplicar la proposición",
    "IDENTIFICADAS": "la proposición pide identificar cuentas y los registros las nombran",
    "NO DETERMINABLE": "hay hechos, pero los registros no contienen el dato que la "
                       "proposición pide",
}


@dataclass(frozen=True)
class PropositionRule:
    """Una regla (o una variante de ella) responde a una proposición desde una severidad."""

    rule_id: str
    proposition: str
    min_severity: Severity = Severity.INFO
    #: Variante de la regla, para las que agrupan hechos distintos (AD-003: objeto / DCSync).
    variant: str = ""


#: Tabla declarativa regla → proposición (3.1). DSRM (AD-001), los objetos de directorio
#: (AD-003, incluidas las GPO) y DCSync no son gestión de cuentas de usuario.
PROPOSITION_RULES: tuple[PropositionRule, ...] = (
    # ¿Creación, habilitación o modificación de cuentas, o alta en grupos privilegiados?
    PropositionRule("AC-004", "accounts"),
    PropositionRule("AC-001", "accounts"),
    PropositionRule("AC-002", "accounts"),
    PropositionRule("AC-003", "accounts"),
    PropositionRule("AC-005", "accounts"),     # historial de SID de una cuenta
    PropositionRule("PR-001", "accounts"),
    PropositionRule("AN-002", "accounts"),     # renombrado de la cuenta
    # ¿Servicios o herramientas de ejecución remota o borrado seguro?
    PropositionRule("TL-001", "tools"),
    PropositionRule("MW-001", "tools"),
    PropositionRule("PE-001", "tools"),
    PropositionRule("PE-004", "tools", Severity.HIGH),   # tarea creada con acción sospechosa
    # ¿Accesos no autorizados (fuerza bruta, accesos remotos, credenciales explícitas)?
    PropositionRule("BF-001", "access"),
    PropositionRule("BF-002", "access"),
    PropositionRule("BF-003", "access"),
    PropositionRule("BF-004", "access"),
    PropositionRule("LM-001", "access", Severity.MEDIUM),  # RDP externo (el interno es Bajo)
    PropositionRule("LM-002", "access", Severity.MEDIUM),
    PropositionRule("LM-003", "access", Severity.MEDIUM),
    PropositionRule("AD-003", "access", variant="dcsync"),  # robo de credenciales del dominio
    # Zerologon restablece la contraseña de la cuenta del controlador abusando del protocolo
    # Netlogon: es una toma de control del dominio, no administración de cuentas. Quien lea la
    # proposición sobre cuentas no debe enterarse allí de esto (mismo criterio que DCSync).
    PropositionRule("AD-004", "access"),
    # ¿Se borraron o manipularon los registros?
    PropositionRule("AF-001", "tampering"),
    PropositionRule("AD-002", "tampering"),
    PropositionRule("AF-002", "tampering"),
    PropositionRule("AF-004", "tampering", Severity.HIGH),
)

#: Reglas que no responden a ninguna proposición, con el motivo (3.1). Figuran en los
#: hallazgos y en el nivel por ámbito (3.4), no en las respuestas.
EXEMPT_RULES: dict[str, str] = {
    "AD-001": "el cambio de la contraseña DSRM de un controlador no es gestión de cuentas "
              "de usuario ni un acceso; se valora en el nivel del equipo",
    "AD-003:objeto": "la modificación de objetos de directorio (incluidas las GPO) no "
                     "responde a ninguna proposición; se valora en el nivel del dominio",
    "AD-002b": "añadir auditoría no reduce la visibilidad; se cita en el fundamento de la "
               "proposición sobre manipulación de registros",
    "AF-003": "un periodo sin eventos es cobertura temporal (Sección 3), no manipulación",
    "PE-002": "inventario de servicios; se cita en el fundamento de la proposición sobre "
              "herramientas",
    "PE-003": "actualizar una tarea programada es persistencia, no la instalación de una "
              "herramienta; se valora en el nivel del equipo",
    "AN-001": "un inicio de sesión fuera de horario no es, por sí solo, un acceso no "
              "autorizado",
    "BF-005": "un TGT sin preautenticación acredita que la cuenta está configurada de forma "
              "vulnerable, no que alguien haya accedido; se valora en el nivel de la cuenta",
    "PE-005": "escribir en una clave de arranque es persistencia, no la instalación de una "
              "herramienta de ejecución remota; se valora en el nivel del equipo",
}


def rule_variant(f: Finding) -> str:
    """Variante de un hallazgo para la tabla (solo AD-003 distingue objeto y DCSync)."""
    if f.rule_id == "AD-003":
        return "dcsync" if f.extra.get("dcsync") else "objeto"
    return ""


def proposition_of(f: Finding) -> Optional[str]:
    """Proposición a la que responde un hallazgo, o ``None`` (exento o bajo su umbral)."""
    variant = rule_variant(f)
    for entry in PROPOSITION_RULES:
        if entry.rule_id == f.rule_id and entry.variant in ("", variant):
            return entry.proposition if f.severity >= entry.min_severity else None
    return None


def findings_for(key: str, findings: Iterable[Finding]) -> list[Finding]:
    """Hallazgos que responden a ``key``, en el orden de la tabla y, dentro de cada regla,
    en el de la lista de hallazgos."""
    rank = {e.rule_id: i for i, e in reversed(list(enumerate(PROPOSITION_RULES)))}
    hits = [f for f in findings if proposition_of(f) == key]
    return sorted(hits, key=lambda f: rank.get(f.rule_id, len(rank)))


def rules_for(key: str) -> tuple[str, ...]:
    return tuple(dict.fromkeys(e.rule_id for e in PROPOSITION_RULES if e.proposition == key))


_SENTENCE_BREAK = re.compile(r"\.\s+([a-záéíóúñ])")


def justification_ok(text: str) -> bool:
    """Ninguna frase de la justificación empieza en minúscula (3.5).

    La primera frase puede empezar por algo que no es una letra —una cifra («8 eventos
    4719 constan…»), una comilla o «¿»—; lo que se rechaza es que empiece en minúscula.
    """
    return bool(text) and not text[0].islower() and not _SENTENCE_BREAK.search(text)
