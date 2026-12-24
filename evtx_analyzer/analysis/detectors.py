"""Motor de correlación: detección de ataques, anomalías y correlación de eventos.

Cada detector recibe la timeline completa y devuelve ``Finding`` (hallazgos)
con severidad, técnica MITRE ATT&CK, registros de soporte (EventRecordID) y
recomendación. Los umbrales se configuran en ``DetectionConfig`` para que el
investigador pueda ajustarlos desde la GUI y documentarlos en el informe.

Reglas implementadas
--------------------
=========== ======================================================= ===========
ID          Detección                                               MITRE
=========== ======================================================= ===========
BF-001      Fuerza bruta (N fallos 4625 / X min a una cuenta)       T1110.001
BF-002      Password spraying (una IP, muchas cuentas)               T1110.003
BF-003      Acceso exitoso tras fuerza bruta (posible compromiso)   T1110 / T1078
BF-004      Kerberoasting (4769 con cifrado débil, N servicios)     T1558.003
BF-005      AS-REP roasting (4768 sin preautenticación)             T1558.004
LM-001      Accesos RDP (4624 tipo 10)                              T1021.001
LM-002      Accesos de red (4624 tipo 3) y posible Pass-the-Hash    T1021 / T1550.002
LM-003      Credenciales explícitas (4648) hacia otros equipos      T1021
AF-001      Borrado de registros (1102 / 104)                       T1070.001
AF-002      Saltos en EventRecordID por archivo/canal/equipo        T1070 (*)
AF-003      Periodos prolongados sin eventos                        -
AF-004      Hora del sistema modificada (4616)                      T1070.006
PE-001      Servicio sospechoso instalado (4697 / 7045)             T1543.003 / T1569.002
PE-002      Servicios instalados (inventario)                       T1543.003
PE-003      Tarea programada actualizada (4702)                     T1053.005
PE-004      Tarea programada creada (4698)                          T1053.005
PE-005      Persistencia en el registro (Sysmon 12/13)              T1547.001 (**)
PR-001      Alta en grupo privilegiado (4728 / 4732)                T1098
AC-001      Cuenta creada (4720) / cuenta puerta trasera            T1136.001
AC-002      Cuenta eliminada (4726) / cuenta temporal               T1531
AC-003      Habilitación o reset de contraseña por terceros         T1098
AN-001      Inicios de sesión fuera de horario laboral              T1078
AN-002      Cuenta renombrada (un SID con varios nombres)           T1036
AD-001      Cambio de la contraseña DSRM de un DC (4794)            T1098
AD-002      Auditoría retirada (4719 con %%8448/%%8450)             T1562.002
AD-002b     Auditoría ampliada (4719 solo con adiciones)            -
AD-003      Objetos de AD modificados (5136) / DCSync (4662)        T1484 / T1003.006
AD-004      Zerologon: 4742 por ANONYMOUS LOGON (+4624/5805)         T1068 / T1210
AC-004      Cuentas modificadas por terceros (4738 / 4742)          T1098
AC-005      Historial de SID añadido o intentado (4765 / 4766)      T1134.005
MW-001      Detección de Microsoft Defender (1116 / 1117)           -
TL-001      Herramientas de ataque (Sysmon 1/10, 4688)              T1003 / T1569.002
=========== ======================================================= ===========

(*) AF-002 solo se mapea a T1070 si hay un vaciado (1102/104) del mismo canal en la
ventana del salto; en exportaciones filtradas se degrada a Informativo.

(**) PE-005 mapea a la técnica de la ubicación escrita: T1547.001 (claves Run),
T1546.012 (IFEO), T1547.004 (Winlogon) o T1546.010 (AppInit_DLLs).
"""

from __future__ import annotations

import ipaddress
import logging
import re
from abc import ABC, abstractmethod
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Callable, Iterable, Optional, Sequence

from ..core.interpretation import (
    is_privileged_group,
    is_suspicious_service,
    suspicious_service_hit,
    is_system_account,
    service_path,
)
from ..core.audit_policy import parse_4719, subcategory_name
from ..core.message_codes import (schema_guid_name, translate_message_codes,
                                  translate_schema_guids)
from ..core.task_xml import parse_task_content, task_changes
from ..core.models import (EventCategory, EvtxEvent, Finding, LogonType, Severity,
                           display_name, evidence_key)
from ..core.text import (capitalize_first, fmt_dec, fmt_int, fmt_pct, fmt_redondo,
                        lista_legible, plural, plural_word)
from ..parser.xml_normalizer import parse_timestamp
from .contamination import GAP_INVARIANT_BROKEN, RECORD_COUNT_MISMATCH, AnalysisWarning
from .record_gaps import GAP_ANNEX_REFERENCE, GapInvariantError, record_id_gaps
from .sid_resolver import SidResolver
from .timeline import TimeGap, Timeline

log = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Configuración y contexto
# ---------------------------------------------------------------------------

@dataclass
class DetectionConfig:
    """Umbrales de las heurísticas (se documentan en la metodología del informe)."""

    brute_force_threshold: int = 5
    brute_force_window: timedelta = timedelta(minutes=10)
    compromise_window: timedelta = timedelta(hours=1)
    spray_min_accounts: int = 4
    spray_window: timedelta = timedelta(minutes=30)
    backdoor_window: timedelta = timedelta(hours=24)
    temp_account_window: timedelta = timedelta(hours=24)
    silence_gap: timedelta = timedelta(hours=72)
    business_hours: tuple[int, int] = (7, 19)          # [inicio, fin) hora local del log
    business_days: frozenset[int] = frozenset(range(5))  # lunes=0 ... viernes=4
    utc_offset_hours: int = -5                          # hora local del análisis (configurable)
    #: AF-002: ventana (±) alrededor de un salto de EventRecordID en la que un vaciado
    #: 1102/104 del mismo canal y equipo justifica el mapeo a T1070.
    gap_clear_window: timedelta = timedelta(hours=24)
    #: AF-002: tramos citados en la descripción; la lista completa va al anexo de tramos.
    gap_ranges_in_text: int = 10
    #: PE-003: tolerancia relativa para considerar periódicas las actualizaciones de una tarea.
    task_period_tolerance: float = 0.05
    #: AD-002: separación máxima entre 4719 de una misma ráfaga y ventana de correlación con
    #: vaciados 1102/104 (contexto, no soporte).
    audit_burst_gap: timedelta = timedelta(hours=1)
    audit_clear_window: timedelta = timedelta(hours=24)
    #: AD-004: ventana tras el 4742 anónimo para buscar el 4624 de HOST$ o el 5805.
    zerologon_window: timedelta = timedelta(hours=1)
    #: TL-001: derechos de GrantedAccess sobre lsass.exe que permiten leer memoria
    #: (PROCESS_VM_READ). Sin ellos no hay hallazgo (A′3).
    lsass_required_access: int = 0x0010
    #: AC-004: severidad según el atributo modificado (A′4). Solo PasswordLastSet → INFO.
    account_change_high_attrs: frozenset[str] = frozenset(
        {"SidHistory", "AllowedToDelegateTo", "ServicePrincipalNames"})
    account_change_medium_attrs: frozenset[str] = frozenset(
        {"UserAccountControl", "PrimaryGroupId", "ScriptPath", "UserWorkstations",
         "LogonHours", "SamAccountName", "UserPrincipalName", "AccountExpires",
         "DnsHostName", "HomeDirectory", "ProfilePath"})
    account_change_info_attrs: frozenset[str] = frozenset({"PasswordLastSet"})
    #: AF-004: un 4616 que mueve el reloj menos que esto es deriva de sincronización
    #: (w32time corrige milisegundos o segundos), no una manipulación.
    time_change_tolerance: timedelta = timedelta(minutes=5)
    #: BF-004: tickets de servicio distintos con cifrado débil pedidos por una misma cuenta
    #: dentro de la ventana para considerarlo Kerberoasting. Pedir uno es normal; pedir
    #: muchos de golpe y en RC4 es el barrido previo al descifrado fuera de línea.
    kerberoast_min_services: int = 4
    kerberoast_window: timedelta = timedelta(minutes=30)
    #: 2.4: dos hallazgos con la misma clave (regla, subtipo, equipo, cuenta) cuya
    #: separación no supera esta ventana describen el mismo hecho y se fusionan.
    finding_dedup_window: timedelta = timedelta(minutes=5)

    def to_dict(self) -> dict:
        """Valores para el JSON del informe: estables y fáciles de leer con una máquina."""
        def fmt(v):
            if isinstance(v, timedelta):
                return f"{int(v.total_seconds() // 60)} min"
            if isinstance(v, frozenset):
                return sorted(v)
            return v
        return {k: fmt(v) for k, v in self.__dict__.items()}

    def display_rows(self) -> list[tuple[str, str]]:
        """``(parámetro, valor)`` para la tabla 6.4, que lee una persona.

        El nombre del parámetro se conserva —quien quiera reproducir el análisis lo
        necesita—, pero el valor se escribe en castellano: «lunes a viernes» en vez de
        ``[0, 1, 2, 3, 4]`` y «3 días» en vez de «4320 min».
        """
        dias = ("lunes", "martes", "miércoles", "jueves", "viernes", "sábado", "domingo")

        def fmt(clave: str, v) -> str:
            if clave == "business_days":
                orden = sorted(v)
                if orden == list(range(orden[0], orden[-1] + 1)) and len(orden) > 1:
                    return f"{dias[orden[0]]} a {dias[orden[-1]]}"
                return lista_legible([dias[d] for d in orden], vacio="ninguno")
            if clave == "business_hours":
                return f"{v[0]:02d}:00–{v[1]:02d}:00 (hora local del registro)"
            if clave == "utc_offset_hours":
                return f"UTC{v:+d}"
            if clave == "task_period_tolerance":
                return f"±{fmt_pct(v * 100, 0)}"      # 0,05 se lee mejor como ±5 %
            if clave == "lsass_required_access":
                return f"0x{v:04X}"            # es una máscara de bits, no una cantidad
            if isinstance(v, timedelta):
                horas = v.total_seconds() / 3600
                if horas >= 24 and horas % 24 == 0:
                    return plural(int(horas // 24), "día")
                return _fmt(v)
            if isinstance(v, (frozenset, set, tuple, list)):
                return lista_legible(sorted(map(str, v)), vacio="ninguno")
            return str(v)

        return [(k, fmt(k, v)) for k, v in self.__dict__.items()]


@dataclass
class DetectionContext:
    timeline: Timeline
    resolver: SidResolver
    config: DetectionConfig = field(default_factory=DetectionConfig)
    complete: bool = True   # la timeline contiene TODOS los registros (no filtrada)
    #: Archivos con indicio de exportación filtrada (ParseStats.looks_filtered), por la misma
    #: clave que EvtxEvent.source_file (ruta completa).
    filtered_sources: frozenset[str] = frozenset()
    #: Registros leídos por archivo (ParseStats.records_seen, clave = ruta), para validar.
    records_seen: dict[str, int] = field(default_factory=dict)
    #: A″3: archivos que su cabecera demuestra copias incompletas (ParseStats.incomplete_copy)
    #: y archivos cuya cabecera demuestra la secuencia completa (ParseStats.header_complete).
    incomplete_sources: frozenset[str] = frozenset()
    header_complete_sources: frozenset[str] = frozenset()
    #: Advertencias de diagnóstico que el motor añade a AnalysisResult.warnings.
    diagnostics: list = field(default_factory=list)


# ---------------------------------------------------------------------------
# Utilidades
# ---------------------------------------------------------------------------

def bare(user: str) -> str:
    """Nombre de cuenta sin dominio, en minúsculas (para correlacionar)."""
    return (user or "").split("\\")[-1].strip().lower()


def is_external_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (addr.is_private or addr.is_loopback or addr.is_link_local
                or addr.is_unspecified or addr.is_reserved)


def make_finding(rule_id: str, title: str, description: str, severity: Severity,
                 category: EventCategory, events: Sequence[EvtxEvent], *,
                 users: Iterable[str] = (), ips: Iterable[str] = (), mitre: str = "",
                 recommendation: str = "", evidence: Sequence[str] = (),
                 evidence_values: Optional[dict] = None, **extra) -> Finding:
    """Construye un hallazgo.

    ``evidence`` nombra los campos cuyos valores reales (distintos, en los registros de
    soporte) se copian a ``Finding.evidence_fields``; ``evidence_values`` añade valores ya
    calculados por la regla. "EventID" se incluye siempre (§1.7).

    ``extra["sources"]`` contiene la clave normalizada de cada archivo (``evidence_key``),
    que es lo que permite casar los eventos de soporte cuando dos evidencias comparten
    nombre base. Nunca se muestra tal cual: informe y GUI usan el nombre de los eventos y
    ``extra["source_names"]`` guarda esos nombres con sus mayúsculas (A′9, A″1).
    ``case.json`` no guarda hallazgos.
    """
    events = sorted(events, key=lambda e: (e.timestamp, e.record_id))
    # A′1: título y descripción nunca llevan códigos %%NNNN ni %{GUID} sin traducir.
    title, description = translate_message_codes(title), translate_message_codes(description)
    full: dict[str, str] = {}
    fields = _evidence(events, evidence, evidence_values, full)
    if full:   # A″2: los valores recortados se conservan íntegros para la exportación JSON
        extra = {**extra, "evidence_full": full}
    return Finding(
        rule_id=rule_id, title=title, description=description, severity=severity,
        category=category, first_seen=events[0].timestamp, last_seen=events[-1].timestamp,
        record_ids=sorted(e.record_id for e in events),   # siempre ascendentes
        affected_users=sorted({u for u in users if u}),
        source_ips=sorted({i for i in ips if i}),
        mitre_attack=mitre, recommendation=recommendation,
        extra={"sources": sorted({evidence_key(e.source_file) for e in events
                                  if e.source_file}),
               # 2.4: equipo(s) del hecho, parte de la clave de deduplicación.
               "computers": sorted({e.computer for e in events if e.computer}),
               "source_names": sorted({e.source_name for e in events if e.source_file}),
               **extra},
        evidence_fields=fields,
    )


#: Longitud máxima de un valor de ``Finding.evidence_fields`` (A″2). El valor íntegro
#: sigue en los eventos de soporte y en la exportación JSON de la línea de tiempo.
EVIDENCE_VALUE_MAX = 300


def clip_value(value: str, limit: int = EVIDENCE_VALUE_MAX) -> str:
    """Recorta ``value`` a ``limit`` caracteres e indica la longitud original."""
    if len(value) <= limit:
        return value
    return (f"{value[:limit].rstrip()}… ({fmt_thousands(len(value))} caracteres; valor "
            "completo en el JSON)")


#: Alias histórico del formateador de cantidades (``core.text.fmt_int``), que es el que
#: comparten el motor, el informe y la interfaz.
fmt_thousands = fmt_int


#: Campos cuyo valor crudo es un identificador con su propia tabla (P0.1: ningún «{GUID}»
#: llega a la vista; el valor original sigue en el XML del registro).
_EVIDENCE_TRANSLATORS = {
    # Lote de cierre B2 (3): sin reserva al valor crudo; lo que no es un GUID pasa por la
    # misma traducción que el resto de campos.
    "SubcategoryGuid": lambda v: subcategory_name(v) or translate_message_codes(v),
    # Cierre de B2 (0.1): el GUID sin «%» solo se traduce donde se espera uno de esquema.
    "ObjectClass": translate_schema_guids,
    "Properties": translate_schema_guids,
    "AttributeValue": translate_schema_guids,
}


def _evidence(events: Sequence[EvtxEvent], names: Sequence[str],
              values: Optional[dict], full: Optional[dict] = None) -> dict[str, str]:
    """Valores observados; los que superan ``EVIDENCE_VALUE_MAX`` se recortan y, si se
    pasa ``full``, su valor íntegro se guarda allí."""
    def put(key: str, value: str) -> None:
        out[key] = clip_value(value)
        if full is not None and out[key] != value:
            full[key] = value

    out = {"EventID": ", ".join(str(i) for i in sorted({e.event_id for e in events}))}
    for name in names:
        # Orden de aparición (cronológico), sin duplicados; códigos %% traducidos (A′1).
        translate = _EVIDENCE_TRANSLATORS.get(name, translate_message_codes)
        seen = list(dict.fromkeys(translate(e.get_field(name).strip()) for e in events))
        seen = [v for v in seen if v not in ("", "-")]
        if seen:
            put(name, ", ".join(seen))
    for k, v in (values or {}).items():
        if v not in (None, ""):
            put(k, _EVIDENCE_TRANSLATORS.get(k, translate_message_codes)(str(v)))
    return out


def _clusters(events: Sequence[EvtxEvent], gap: timedelta) -> list[list[EvtxEvent]]:
    """Agrupa eventos ordenados cuando la separación entre consecutivos es <= gap."""
    groups: list[list[EvtxEvent]] = []
    for ev in events:
        if groups and ev.timestamp - groups[-1][-1].timestamp <= gap:
            groups[-1].append(ev)
        else:
            groups.append([ev])
    return groups


def _max_in_window(events: Sequence[EvtxEvent], window: timedelta) -> int:
    best, left = 0, 0
    for right, ev in enumerate(events):
        while ev.timestamp - events[left].timestamp > window:
            left += 1
        best = max(best, right - left + 1)
    return best


def _when(first, last) -> str:
    """'el <ts> UTC' si es un instante; 'entre <a> y <b> UTC' si es un periodo."""
    if first == last:
        return f"el {first:%Y-%m-%d %H:%M:%S} UTC"
    return f"entre {first:%Y-%m-%d %H:%M:%S} y {last:%Y-%m-%d %H:%M:%S} UTC"


def _fmt(td: timedelta) -> str:
    minutes = int(td.total_seconds() // 60)
    return f"{minutes} min" if minutes < 120 else f"{fmt_dec(minutes / 60)} h"


#: AF-004: cuentas bajo las que el propio Windows ajusta el reloj (arranque, w32time).
#: Un cambio hecho por ellas es rutina; hecho por una cuenta de usuario, no. Las cuentas de
#: equipo (terminadas en «$») cuentan también como rutina: son las que usan la sincronización
#: del dominio y los agentes del hipervisor —vmtoolsd ajusta el reloj al reanudar una máquina
#: virtual, y un salto de días así es normal en material de laboratorio—. El hallazgo se emite
#: igual, porque el eje temporal queda desplazado, pero en severidad Media: avisa del desfase
#: sin afirmar que alguien manipuló el registro.
_SYSTEM_ACCOUNTS = frozenset({"system", "local service", "network service"})


def _routine_clock_actor(actor: str) -> bool:
    return bare(actor) in _SYSTEM_ACCOUNTS or actor.rstrip().endswith("$")


def _parse_time_field(ev: EvtxEvent, name: str) -> Optional[datetime]:
    """Marca de tiempo de un campo de 4616, o ``None`` si no se puede leer.

    Usa el mismo lector de marcas que el parser (``parse_timestamp``) en vez de uno
    propio: aquella acepta los dos formatos que escribe Windows —con «T» y «Z», o con
    espacio y desfase— y devuelve el instante **con zona horaria**, normalizado a UTC.
    Una implementación aparte descartaba el desfase, de modo que dos marcas escritas en
    husos distintos habrían dado una diferencia equivocada, y mezclar aquí un datetime
    ingenuo con los de la timeline, que sí la llevan, es un TypeError esperando turno.
    """
    return parse_timestamp(ev.get_field(name) or "")


def _time_shift(ev: EvtxEvent) -> Optional[timedelta]:
    """Cuánto movió el reloj un 4616 (positivo = se adelantó), o ``None``."""
    antes, despues = _parse_time_field(ev, "PreviousTime"), _parse_time_field(ev, "NewTime")
    return None if antes is None or despues is None else despues - antes


def _hora(ev: EvtxEvent, name: str) -> str:
    marca = _parse_time_field(ev, name)
    return f"{marca:%Y-%m-%d %H:%M:%S}" if marca else "no consta"


# ---------------------------------------------------------------------------
# Detectores
# ---------------------------------------------------------------------------

class Detector(ABC):
    rule_id: str = ""
    name: str = ""

    @abstractmethod
    def detect(self, ctx: DetectionContext) -> list[Finding]:
        ...


class BruteForceDetector(Detector):
    """BF-001 / BF-003: ráfagas de 4625 contra una cuenta y éxito posterior."""

    rule_id = "BF-001"
    name = "Fuerza bruta"

    def detect(self, ctx: DetectionContext) -> list[Finding]:
        cfg = ctx.config
        fails = ctx.timeline.filter(event_ids=[4625])
        groups: dict[tuple[str, str], list[EvtxEvent]] = defaultdict(list)
        for ev in fails:
            groups[(bare(ev.target_user), ev.source_ip or ev.workstation)].append(ev)
        successes = ctx.timeline.filter(event_ids=[4624])

        findings = []
        for (user, origin), evs in groups.items():
            if not user:
                continue
            for burst in _clusters(evs, cfg.brute_force_window):
                peak = _max_in_window(burst, cfg.brute_force_window)
                if peak < cfg.brute_force_threshold:
                    continue
                reasons = sorted({e.failure_reason for e in burst if e.failure_reason})
                ips = {e.source_ip for e in burst}
                account = burst[0].target_user
                desc = (f"{len(burst)} intentos fallidos contra la cuenta '{account}' "
                        f"desde {origin or 'origen desconocido'} entre "
                        f"{burst[0].timestamp:%Y-%m-%d %H:%M:%S} y "
                        f"{burst[-1].timestamp:%H:%M:%S} UTC (pico de {peak} en "
                        f"{_fmt(cfg.brute_force_window)}). Motivos: {lista_legible(reasons, vacio='n/d')}.")
                success = self._success_after(burst, successes, cfg.compromise_window)
                if success is not None:
                    findings.append(make_finding(
                        "BF-003", f"Acceso exitoso tras fuerza bruta: {account}",
                        desc + f" A las {success.timestamp:%H:%M:%S} UTC se registró un inicio de "
                        f"sesión EXITOSO (registro #{success.record_id}, tipo "
                        f"{success.logon_type.value if success.logon_type else '?'}): "
                        "la credencial probablemente fue comprometida.",
                        Severity.CRITICAL, EventCategory.AUTHENTICATION, [*burst, success],
                        users=[account], ips=ips | {success.source_ip},
                        mitre="T1110 - Brute Force / T1078 - Valid Accounts",
                        recommendation="Restablecer la contraseña de la cuenta, revisar la "
                        "actividad posterior de la sesión y bloquear el origen.",
                        attempts=len(burst), peak=peak, success_record=success.record_id,
                        evidence=("TargetUserName", "TargetDomainName", "IpAddress", "WorkstationName", "LogonType", "Status", "SubStatus", "FailureReason")))
                else:
                    findings.append(make_finding(
                        "BF-001", f"Fuerza bruta contra la cuenta {account}", desc,
                        Severity.HIGH, EventCategory.AUTHENTICATION, burst,
                        users=[account], ips=ips, mitre="T1110.001 - Password Guessing",
                        recommendation="Verificar la política de bloqueo de cuentas y "
                        "bloquear la IP de origen.", attempts=len(burst), peak=peak,
                        evidence=("TargetUserName", "TargetDomainName", "IpAddress", "WorkstationName", "LogonType", "Status", "SubStatus", "FailureReason")))
        return findings

    @staticmethod
    def _success_after(burst, successes, window) -> Optional[EvtxEvent]:
        user = bare(burst[0].target_user)
        ips = {e.source_ip for e in burst if e.source_ip}
        start, end = burst[0].timestamp, burst[-1].timestamp + window
        for ok in successes:
            if ok.timestamp < start or ok.timestamp > end or bare(ok.target_user) != user:
                continue
            if ips and ok.source_ip and ok.source_ip not in ips:
                continue
            return ok
        return None


class PasswordSprayDetector(Detector):
    """BF-002: un mismo origen prueba muchas cuentas distintas."""

    rule_id = "BF-002"
    name = "Password spraying"

    def detect(self, ctx: DetectionContext) -> list[Finding]:
        cfg = ctx.config
        by_origin: dict[str, list[EvtxEvent]] = defaultdict(list)
        # 4771 es el fallo de preautenticación de Kerberos: un rociado contra un controlador
        # de dominio deja 4771, no 4625, así que mirar solo 4625 dejaba ciega a la regla
        # precisamente en el objetivo más probable.
        for ev in ctx.timeline.filter(event_ids=[4625, 4771]):
            origin = ev.source_ip or ev.workstation
            if origin:
                by_origin[origin].append(ev)
        successes = ctx.timeline.filter(event_ids=[4624])
        findings = []
        for origin, evs in by_origin.items():
            for burst in _clusters(evs, cfg.spray_window):
                accounts = sorted({e.target_user for e in burst if e.target_user})
                if len({bare(a) for a in accounts}) < cfg.spray_min_accounts:
                    continue
                targets = {bare(a) for a in accounts}
                end = burst[-1].timestamp + cfg.compromise_window
                hits = [s for s in successes
                        if burst[0].timestamp <= s.timestamp <= end
                        and bare(s.target_user) in targets
                        and (not s.source_ip or s.source_ip == origin
                             or s.workstation == origin)]
                severity = Severity.CRITICAL if hits else Severity.HIGH
                extra = (f" Después hubo {plural(len(hits), 'inicio de sesión')} "
                         f"{plural_word(len(hits), 'exitoso')} desde el mismo "
                         f"origen para: {lista_legible(sorted({h.target_user for h in hits}))}."
                         if hits else "")
                kerberos = sum(1 for e in burst if e.event_id == 4771)
                protocolo = ""
                if kerberos and kerberos < len(burst):
                    protocolo = (f" De los intentos, {kerberos} fueron contra Kerberos (4771) "
                                 f"y {len(burst) - kerberos} contra NTLM o cuentas locales "
                                 "(4625).")
                elif kerberos:
                    protocolo = " Todos los intentos fueron contra Kerberos (4771)."
                findings.append(make_finding(
                    "BF-002", f"Password spraying desde {origin}",
                    f"El origen {origin} falló la autenticación contra {len(accounts)} cuentas "
                    f"distintas ({len(burst)} intentos) entre {burst[0].timestamp:%Y-%m-%d %H:%M} "
                    f"y {burst[-1].timestamp:%H:%M} UTC.{protocolo}{extra}",
                    severity, EventCategory.AUTHENTICATION, [*burst, *hits],
                    users=accounts, ips=[origin] if "." in origin or ":" in origin else [],
                    mitre="T1110.003 - Password Spraying",
                    recommendation="Bloquear el origen, forzar cambio de contraseña en las cuentas "
                    "objetivo y habilitar MFA.", accounts=len(accounts), attempts=len(burst),
                    evidence=("IpAddress", "WorkstationName", "TargetUserName", "SubStatus",
                              "LogonType", "FailureCode")))
        return findings


#: BF-004: cifrados que permiten descifrar un ticket fuera de línea a velocidad útil.
#: RC4-HMAC (0x17) es el que piden las herramientas de Kerberoasting; DES está obsoleto.
_WEAK_TICKET_ENCRYPTION = {0x1: "DES-CBC-CRC", 0x3: "DES-CBC-MD5",
                           0x17: "RC4-HMAC", 0x18: "RC4-HMAC-EXP"}


def _ticket_encryption(ev: EvtxEvent) -> Optional[int]:
    crudo = (ev.get_field("TicketEncryptionType") or "").strip()
    try:
        return int(crudo, 16) if crudo.lower().startswith("0x") else int(crudo)
    except ValueError:
        return None


class KerberoastDetector(Detector):
    """BF-004: barrido de tickets de servicio con cifrado débil (Kerberoasting).

    Pedir un ticket de servicio es la operación más corriente de un dominio, así que la
    regla no se apoya en el hecho de pedirlo sino en la combinación de tres cosas: muchos
    servicios distintos, en poco tiempo y en un cifrado que se puede romper fuera de línea.
    Se excluyen las cuentas de equipo (terminadas en ``$``) y ``krbtgt`` como servicio
    porque sus tickets son tráfico normal del dominio y no se descifran para robar nada.
    """

    rule_id = "BF-004"
    name = "Kerberoasting"

    def detect(self, ctx: DetectionContext) -> list[Finding]:
        cfg = ctx.config
        por_cuenta: dict[str, list[EvtxEvent]] = defaultdict(list)
        for ev in ctx.timeline.filter(event_ids=[4769]):
            cifrado = _ticket_encryption(ev)
            if cifrado not in _WEAK_TICKET_ENCRYPTION:
                continue
            servicio = (ev.get_field("ServiceName") or "").strip()
            if not servicio or servicio.endswith("$") or bare(servicio) == "krbtgt":
                continue
            if ev.target_user:
                por_cuenta[ev.target_user].append(ev)
        findings = []
        for cuenta, evs in sorted(por_cuenta.items()):
            for rafaga in _clusters(evs, cfg.kerberoast_window):
                servicios = sorted({(e.get_field("ServiceName") or "").strip()
                                    for e in rafaga} - {""})
                if len(servicios) < cfg.kerberoast_min_services:
                    continue
                cifrados = sorted({_WEAK_TICKET_ENCRYPTION[_ticket_encryption(e)]
                                   for e in rafaga})
                origenes = sorted({e.source_ip for e in rafaga if e.source_ip})
                findings.append(make_finding(
                    "BF-004", f"Posible Kerberoasting desde la cuenta '{cuenta}'",
                    f"La cuenta '{cuenta}' solicitó tickets de servicio para "
                    f"{plural(len(servicios), 'servicio')} {plural_word(len(servicios), 'distinto')} "
                    f"entre {rafaga[0].timestamp:%Y-%m-%d %H:%M} y "
                    f"{rafaga[-1].timestamp:%H:%M} UTC, con cifrado "
                    f"{lista_legible(cifrados)}. Un cifrado débil permite descifrar el ticket "
                    "fuera de línea y obtener así la contraseña de la cuenta de servicio, sin "
                    "volver a tocar el dominio. Los servicios fueron: "
                    f"{lista_legible(servicios)}.",
                    Severity.HIGH, EventCategory.AUTHENTICATION, list(rafaga),
                    users=[cuenta], ips=origenes,
                    mitre="T1558.003 - Kerberoasting",
                    recommendation="Revisar las cuentas de servicio alcanzadas: contraseñas "
                    "largas y aleatorias, cifrado AES y, donde sea posible, cuentas de servicio "
                    "administradas por el grupo (gMSA).",
                    services=len(servicios),
                    evidence=("TargetUserName", "ServiceName", "TicketEncryptionType",
                              "IpAddress")))
        return findings


class AsRepRoastDetector(Detector):
    """BF-005: TGT pedido para una cuenta sin preautenticación (AS-REP roasting).

    A diferencia de BF-004 esto no es un barrido sino una propiedad de la cuenta: si no
    exige preautenticación, cualquiera puede pedir su TGT e intentar descifrarlo sin
    autenticarse antes. Basta un evento, y por eso la regla no necesita umbral.
    """

    rule_id = "BF-005"
    name = "AS-REP roasting"

    def detect(self, ctx: DetectionContext) -> list[Finding]:
        por_cuenta: dict[str, list[EvtxEvent]] = defaultdict(list)
        for ev in ctx.timeline.filter(event_ids=[4768]):
            if (ev.get_field("PreAuthType") or "").strip() != "0":
                continue
            cuenta = ev.target_user
            if cuenta and not cuenta.endswith("$"):
                por_cuenta[cuenta].append(ev)
        findings = []
        for cuenta, evs in sorted(por_cuenta.items()):
            evs.sort(key=lambda e: (e.timestamp, e.record_id))
            origenes = sorted({e.source_ip for e in evs if e.source_ip})
            desde = (f" desde {lista_legible(origenes)}" if origenes else "")
            findings.append(make_finding(
                "BF-005", f"TGT sin preautenticación para '{cuenta}'",
                f"Se {'solicitó' if len(evs) == 1 else 'solicitaron'} "
                f"{plural(len(evs), 'ticket')} de concesión de tickets (TGT) "
                f"para la cuenta '{cuenta}' sin preautenticación de Kerberos "
                f"(PreAuthType 0){desde}, "
                f"{'el' if len(evs) == 1 else 'el primero el'} "
                f"{evs[0].timestamp:%Y-%m-%d %H:%M:%S} UTC. Una cuenta que no exige "
                "preautenticación entrega una parte cifrada con su contraseña a quien se la "
                "pida, sin autenticarse antes: esa parte se descifra fuera de línea.",
                Severity.HIGH, EventCategory.AUTHENTICATION, evs, users=[cuenta],
                ips=origenes, mitre="T1558.004 - AS-REP Roasting",
                recommendation="Quitar el atributo «no requerir preautenticación Kerberos» de "
                "la cuenta y cambiar su contraseña, ya que puede haberse descifrado.",
                evidence=("TargetUserName", "TargetDomainName", "PreAuthType", "IpAddress",
                          "ServiceName")))
        return findings


class RemoteLogonDetector(Detector):
    """LM-001 / LM-002: accesos remotos (RDP, red) y posible Pass-the-Hash."""

    rule_id = "LM-001"
    name = "Accesos remotos"

    def detect(self, ctx: DetectionContext) -> list[Finding]:
        rdp: dict[tuple[str, str], list[EvtxEvent]] = defaultdict(list)
        net: dict[tuple[str, str], list[EvtxEvent]] = defaultdict(list)
        pth_seclogo: list[EvtxEvent] = []
        pth_ntlm: list[EvtxEvent] = []
        for ev in ctx.timeline.filter(event_ids=[4624]):
            user = ev.target_user
            if not user or is_system_account(user):   # incluye ANONYMOUS LOGON
                continue
            lt = ev.logon_type
            if lt is LogonType.REMOTE_INTERACTIVE:
                rdp[(user, ev.source_ip)].append(ev)
            elif lt is LogonType.NEW_CREDENTIALS and \
                    ev.get_field("LogonProcessName").strip().lower() == "seclogo":
                pth_seclogo.append(ev)
            elif lt is LogonType.NETWORK and ev.source_ip:
                net[(user, ev.source_ip)].append(ev)
                if (ev.get_field("AuthenticationPackageName").upper() == "NTLM"
                        and ev.get_field("KeyLength") == "0"
                        and ev.get_field("LogonProcessName").strip().lower() == "ntlmssp"):
                    pth_ntlm.append(ev)

        findings = []
        for (user, ip), evs in rdp.items():
            external = is_external_ip(ip)
            findings.append(make_finding(
                "LM-001", f"Acceso RDP de {user}" + (f" desde {ip}" if ip else ""),
                f"{plural(len(evs), 'inicio de sesión')} por Escritorio Remoto (tipo 10) de '{user}'"
                f"{' desde la IP PÚBLICA ' + ip if external else (' desde ' + ip if ip else '')} "
                f"entre {evs[0].timestamp:%Y-%m-%d %H:%M} y {evs[-1].timestamp:%Y-%m-%d %H:%M} UTC.",
                Severity.HIGH if external else Severity.MEDIUM, EventCategory.LATERAL_MOVEMENT,
                evs, users=[user], ips=[ip], mitre="T1021.001 - Remote Desktop Protocol",
                recommendation="Confirmar con el usuario que el acceso remoto fue legítimo y "
                "restringir RDP a una VPN o lista de IPs.", logons=len(evs), external=external,
                evidence=("LogonType", "IpAddress", "LogonProcessName",
                          "AuthenticationPackageName")))
        for (user, ip), evs in net.items():
            external = is_external_ip(ip)
            findings.append(make_finding(
                "LM-002", f"Accesos de red de {user} desde {ip}",
                f"{plural(len(evs), 'inicio de sesión')} de red (tipo 3: SMB, recursos compartidos, "
                f"WMI/PsExec) de '{user}' desde {ip}.",
                Severity.MEDIUM if external else Severity.LOW, EventCategory.LATERAL_MOVEMENT,
                evs, users=[user], ips=[ip], mitre="T1021.002 - SMB/Windows Admin Shares",
                recommendation="Verificar que el equipo de origen esté autorizado a acceder.",
                logons=len(evs), evidence=("LogonType", "IpAddress", "WorkstationName",
                                           "AuthenticationPackageName", "LogonProcessName")))
        # Dos ramas, dos hallazgos: cada uno cita solo la condición que coincidió (§1.7).
        if pth_seclogo:
            findings.append(make_finding(
                "LM-002", "Posible Pass-the-Hash (inicio de sesión tipo 9 con seclogo)",
                f"{plural(len(pth_seclogo), 'inicio de sesión')} de tipo 9 (NewCredentials) "
                "con LogonProcessName 'seclogo': así registra Windows, truncado, el proceso de "
                "inicio de sesión secundario seclogon (Secondary Logon), que es el que usa "
                "sekurlsa::pth para inyectar un hash en una sesión nueva.",
                Severity.HIGH, EventCategory.LATERAL_MOVEMENT, pth_seclogo,
                users=[e.target_user for e in pth_seclogo],
                ips=[e.source_ip for e in pth_seclogo], mitre="T1550.002 - Pass the Hash",
                recommendation="Revisar el equipo en busca de herramientas de volcado de "
                "credenciales y rotar las contraseñas de las cuentas implicadas.",
                branch="seclogo",
                evidence=("LogonType", "LogonProcessName", "AuthenticationPackageName",
                          "ImpersonationLevel", "TargetUserName", "TargetOutboundUserName")))
        if pth_ntlm:
            findings.append(make_finding(
                "LM-002", "Posible Pass-the-Hash (red NTLM con KeyLength 0)",
                f"{plural(len(pth_ntlm), 'inicio de sesión')} de red (tipo 3) autenticados "
                "con NTLM a través de NtLmSsp y KeyLength 0, es decir, sin clave de sesión: "
                "patrón de autenticación con un hash NTLM en lugar de la contraseña.",
                Severity.HIGH, EventCategory.LATERAL_MOVEMENT, pth_ntlm,
                users=[e.target_user for e in pth_ntlm], ips=[e.source_ip for e in pth_ntlm],
                mitre="T1550.002 - Pass the Hash",
                recommendation="Revisar el equipo de origen en busca de herramientas de volcado "
                "de credenciales y rotar las contraseñas de las cuentas implicadas.",
                branch="ntlm",
                evidence=("LogonType", "AuthenticationPackageName", "LogonProcessName",
                          "KeyLength", "LmPackageName", "IpAddress", "ImpersonationLevel")))
        return findings


class ExplicitCredentialsDetector(Detector):
    """LM-003: uso de credenciales explícitas (4648)."""

    rule_id = "LM-003"
    name = "Credenciales explícitas"

    def detect(self, ctx: DetectionContext) -> list[Finding]:
        groups: dict[tuple[str, str, str], list[EvtxEvent]] = defaultdict(list)
        for ev in ctx.timeline.filter(event_ids=[4648]):
            subject = ev.get_field("SubjectUserName")
            target = ev.target_user
            server = ev.get_field("TargetServerName").strip()
            local = server.lower() in ("", "-", "localhost", "127.0.0.1", "::1") or \
                bare(server.split(".")[0]) == bare(ev.computer.split(".")[0])
            if local and (is_system_account(subject) or bare(subject) == bare(target)):
                continue  # inicio de sesión normal (winlogon/consent.exe del propio usuario)
            groups[(subject, target, "" if local else server)].append(ev)

        findings = []
        for (subject, target, server), evs in groups.items():
            remote = bool(server)
            procs = sorted({e.get_field("ProcessName") for e in evs if e.get_field("ProcessName")})
            findings.append(make_finding(
                "LM-003",
                f"Credenciales explícitas de {target}" + (f" hacia {server}" if remote else ""),
                f"'{subject}' usó {plural(len(evs), 'vez')} las credenciales de '{target}'"
                f"{' para conectarse a ' + server if remote else ' en el equipo local (RunAs)'}. "
                f"Procesos: {lista_legible(procs, vacio='n/d')}.",
                Severity.HIGH if remote else Severity.MEDIUM, EventCategory.LATERAL_MOVEMENT,
                evs, users=[subject, target], ips=[e.source_ip for e in evs],
                mitre="T1021 - Remote Services" if remote else "T1134 - Access Token Manipulation",
                recommendation="Validar si el uso de credenciales alternativas estaba autorizado.",
                target_server=server,
                evidence=("SubjectUserName", "TargetUserName", "TargetServerName",
                          "ProcessName", "IpAddress")))
        return findings


class LogClearedDetector(Detector):
    """AF-001: vaciado de registros."""

    rule_id = "AF-001"
    name = "Borrado de registros"

    def detect(self, ctx: DetectionContext) -> list[Finding]:
        findings = []
        for ev in ctx.timeline.filter(event_ids=[1102, 104]):
            if not ev.is_relevant:
                continue
            actor = ev.get_field("SubjectUserName") or ctx.resolver.resolve(ev.user_sid)
            domain = ev.get_field("SubjectDomainName")
            actor = f"{domain}\\{actor}" if domain and actor else (actor or "desconocido")
            log = "Security" if ev.event_id == 1102 else (ev.get_field("Channel") or "System")
            findings.append(make_finding(
                "AF-001", f"Registro {log} borrado por {actor}",
                f"El {ev.timestamp:%Y-%m-%d %H:%M:%S} UTC la cuenta '{actor}' vació el registro "
                f"{log} (evento {ev.event_id}). Toda la actividad anterior de ese registro se "
                "perdió en este archivo: es una técnica antiforense típica tras una intrusión.",
                Severity.CRITICAL, EventCategory.ANTI_FORENSICS, [ev], users=[actor],
                mitre="T1070.001 - Clear Windows Event Logs",
                recommendation="Recuperar copias de los registros (SIEM, reenvío de eventos, "
                "copias de sombra) y revisar la actividad de la cuenta en otros artefactos.",
                log=log, evidence=("SubjectUserName", "SubjectDomainName", "Channel"),
                evidence_values={"Registro vaciado": log}))
        return findings


class LogGapDetector(Detector):
    """AF-002 / AF-003: discontinuidades en el registro.

    Ambas reglas describen propiedades del archivo, no acciones de una cuenta, por lo que
    no atribuyen usuarios (``affected_users`` vacío; el informe muestra "No aplicable").
    """

    rule_id = "AF-002"
    name = "Discontinuidades"

    def detect(self, ctx: DetectionContext) -> list[Finding]:
        findings = self._record_gaps(ctx) if ctx.complete else []
        # AF-003: los periodos de silencio se calculan por equipo y archivo, para no restar
        # marcas de tiempo de servidores o dominios distintos.
        groups: dict[tuple[str, str], list[EvtxEvent]] = defaultdict(list)
        for ev in ctx.timeline:
            groups[(ev.computer, evidence_key(ev.source_file))].append(ev)
        for (computer, source), evs in sorted(groups.items()):
            evs.sort(key=lambda e: (e.timestamp, e.record_id))
            pairs = [(a, b) for a, b in zip(evs, evs[1:])
                     if b.timestamp - a.timestamp >= ctx.config.silence_gap]
            if not pairs:
                continue
            gaps = [TimeGap(a.timestamp, b.timestamp, a.record_id, b.record_id) for a, b in pairs]
            longest = max(gaps, key=lambda g: g.duration)
            # Igual que en AF-002: un registro que delimita dos periodos se cita una vez.
            support_ids = {e.record_id for pair in pairs for e in pair}
            support = [e for e in evs if e.record_id in support_ids]
            where = " / ".join(x for x in (computer, display_name(source)) if x) or "la evidencia"
            findings.append(make_finding(
                "AF-003", f"{plural(len(gaps), 'periodo')} sin actividad registrada en {where}",
                f"En {where} se {plural_word(len(gaps), 'encontró', 'encontraron')} "
                f"{plural(len(gaps), 'intervalo')} de más de "
                f"{_fmt(ctx.config.silence_gap)} sin eventos; el más largo va de "
                f"{longest.start:%Y-%m-%d %H:%M} a {longest.end:%Y-%m-%d %H:%M} UTC. Puede "
                "deberse a apagado del equipo, rotación del registro o manipulación.",
                Severity.INFO, EventCategory.ANOMALY, support,
                recommendation="Correlacionar con eventos de arranque/apagado del log System.",
                gaps=[g.to_dict() for g in gaps], computer=computer, source=source,
                evidence_values={
                    "Mayor intervalo sin eventos": (f"{longest.start:%Y-%m-%d %H:%M} → "
                                                    f"{longest.end:%Y-%m-%d %H:%M} UTC"),
                    "Umbral": _fmt(ctx.config.silence_gap),
                    "Intervalos": len(gaps)}))
        return findings

    # --- AF-002 ------------------------------------------------------------------
    def _record_gaps(self, ctx: DetectionContext) -> list[Finding]:
        """Un único hallazgo por caso con una fila por secuencia (archivo, canal, equipo).

        A″3: el estado de cada secuencia sale de la cabecera del archivo cuando se dispone
        de ella (``incomplete_copy`` / ``header_complete``), por delante de la heurística
        ``looks_filtered``. Severidad por secuencia:

        * vaciado del canal correlacionado en la ventana → Medio (antiforense);
        * archivo completo por cabecera y aun así faltan identificadores → Medio;
        * copia incompleta, exportación filtrada o integridad no verificable → Informativo.

        El soporte se limita a los registros que delimitan los primeros
        ``gap_ranges_in_text`` tramos de cada secuencia; la lista completa de tramos va en
        ``extra["sequences"]`` (JSON) y el informe resume una fila por secuencia.
        """
        sequences: dict[tuple[str, str, str], list[EvtxEvent]] = defaultdict(list)
        per_file: Counter = Counter()
        for ev in ctx.timeline:
            key = evidence_key(ev.source_file)
            sequences[(key, ev.channel or ev.provider or "?", ev.computer)].append(ev)
            per_file[key] += 1
        clears = [(_cleared_channel(c), c) for c in ctx.timeline.filter(event_ids=[1102, 104])]

        rows: list[dict] = []
        for source in sorted(per_file):
            seen = ctx.records_seen.get(source)
            if seen is not None and seen != per_file[source]:
                # A″1: el diagnóstico se lee en el informe, así que cita la ruta real tal
                # como se abrió el archivo, no la clave de comparación de evidence_key()
                # (que en Windows va en minúsculas y nunca debe mostrarse).
                origin = next(e for e in ctx.timeline
                              if evidence_key(e.source_file) == source)
                name = origin.source_name
                ctx.diagnostics.append(AnalysisWarning(
                    RECORD_COUNT_MISMATCH, "Recuento de registros no coincide",
                    f"{name}: el lector contó "
                    f"{plural(seen, 'registro', 'registros', fmt_int(seen))}, pero la línea de "
                    f"tiempo contiene {fmt_int(per_file[source])}. No se evalúan saltos de "
                    "EventRecordID en este archivo porque la secuencia observada no es completa.",
                    {"file": name, "path": origin.source_file, "records_seen": seen,
                     "in_timeline": per_file[source]}))
                continue
            for key in sorted(k for k in sequences if k[0] == source):
                row = self._sequence(ctx, key, sequences[key], clears)
                if row is not None:
                    rows.append(row)
        return [self._case_finding(ctx, rows)] if rows else []

    def _sequence(self, ctx: DetectionContext, key: tuple[str, str, str],
                  evs: list[EvtxEvent], clears) -> Optional[dict]:
        source, channel, computer = key
        name = evs[0].source_name
        try:
            report = record_id_gaps(e.record_id for e in evs)
        except GapInvariantError as exc:
            # Una incoherencia interna no debe abortar el caso: se omite esta secuencia y
            # se deja constancia como diagnóstico.
            log.error("AF-002 %s/%s/%s: %s", source, channel, computer, exc)
            ctx.diagnostics.append(AnalysisWarning(
                GAP_INVARIANT_BROKEN, "Cálculo de huecos inconsistente",
                f"{name} ({channel}, {computer or 'n/d'}): el cálculo de EventRecordID "
                "faltantes no superó su verificación interna; no se emite hallazgo AF-002 para "
                "esta secuencia y debe revisarse manualmente.",
                {"file": name, "path": source, "channel": channel, "computer": computer,
                 "error": str(exc)}))
            return None
        if report.duplicates:
            log.info("AF-002 %s/%s/%s: %d EventRecordID duplicados (%s) contados una vez",
                     source, channel, computer, len(report.duplicates),
                     ", ".join(map(str, list(report.duplicates)[:20])))
        if not report.ranges:
            return None
        by_id: dict[int, EvtxEvent] = {}
        for e in sorted(evs, key=lambda e: e.record_id):
            by_id.setdefault(e.record_id, e)
        all_bounds = sorted({a - 1 for a, _ in report.ranges} | {b + 1 for _, b in report.ranges})
        all_support = [by_id[i] for i in all_bounds if i in by_id]
        # Soporte citado: solo los límites de los primeros N tramos (A″3).
        limit = ctx.config.gap_ranges_in_text
        cited = report.ranges[:limit]
        bounds = sorted({a - 1 for a, _ in cited} | {b + 1 for _, b in cited})
        support = [by_id[i] for i in bounds if i in by_id]
        window = ctx.config.gap_clear_window
        t0 = min(e.timestamp for e in all_support) - window
        t1 = max(e.timestamp for e in all_support) + window
        related = [c for ch, c in clears
                   if ch.lower() == channel.lower() and c.computer.lower() == computer.lower()
                   and t0 <= c.timestamp <= t1]
        incomplete = source in ctx.incomplete_sources
        filtered = source in ctx.filtered_sources
        complete = source in ctx.header_complete_sources
        # R5-A‴: la cabecera prima. En una copia renumerada los identificadores ausentes
        # nunca estuvieron en el archivo, así que un vaciado en la ventana coincide pero no
        # explica el hueco (el vaciado ya es su propio AF-001). El vaciado solo gana sobre
        # un archivo que la cabecera demuestra íntegro o sin cabecera disponible.
        if incomplete:
            state = "copia_incompleta_vaciado" if related else "copia_incompleta"
            severity = Severity.INFO
        elif related:
            state, severity = "vaciado", Severity.MEDIUM
        elif filtered:
            state, severity = "filtrado", Severity.INFO
        elif complete:
            state, severity = "completo", Severity.MEDIUM
        else:
            state, severity = "no_verificable", Severity.INFO

        shown = report.ranges_text()
        text = lista_legible(shown, limit, cosa="tramo")    # 2.5
        if len(shown) > limit:
            text += f" (lista completa en el {GAP_ANNEX_REFERENCE})"
        # Bloque 5: las CANTIDADES llevan separador de miles; «first-last» es un tramo de
        # identificadores y se escribe tal cual (1-200009, no 1-200.009).
        desc = (f"Secuencia de EventRecordID de '{channel}' en '{computer or 'n/d'}' "
                f"({name}): {report.first}-{report.last}, "
                f"{plural(report.unique, 'identificador', number=fmt_int(report.unique))} "
                f"{plural_word(report.unique, 'presente', 'presentes')} de "
                f"{fmt_int(report.span)}; "
                f"{plural_word(report.missing, 'falta', 'faltan')} {fmt_int(report.missing)} en "
                f"{plural(len(report.ranges), 'tramo', number=fmt_int(len(report.ranges)))}: "
                f"{text}.")
        if report.duplicates:
            desc += (f" {capitalize_first(plural(len(report.duplicates), 'identificador'))} "
                     f"{plural_word(len(report.duplicates), 'aparece', 'aparecen')} repetido "
                     "y se cuenta una vez.")
        # P0.1: el marcador se sustituye siempre y concuerda en número.
        desc += " " + _GAP_STATE_TEXT[state].format(
            clears=_clears_phrase(related),
            se_informa=plural_word(len(related), "se informa", "se informan"))
        return {
            "source_file": source, "source_name": name, "channel": channel,
            "computer": computer, "state": state, "state_label": GAP_STATE_LABELS[state],
            "severity": severity, "description": desc, "support": support,
            "missing_records": report.missing, "ranges": len(report.ranges),
            "gap_ranges": [list(r) for r in report.ranges], "first_record": report.first,
            "last_record": report.last, "present_records": report.unique,
            "duplicate_records": sorted(report.duplicates), "looks_filtered": filtered,
            "incomplete_copy": incomplete, "header_complete": complete,
            "correlated_clears": [c.record_id for c in related],
        }

    def _case_finding(self, ctx: DetectionContext, rows: list[dict]) -> Finding:
        severity = max(r["severity"] for r in rows)
        anti = any(r["state"] == "vaciado" for r in rows)
        support = [e for r in rows for e in r["support"]]
        files = sorted({r["source_name"] for r in rows})
        missing = sum(r["missing_records"] for r in rows)
        ranges = sum(r["ranges"] for r in rows)
        states = Counter(r["state"] for r in rows)
        sequences = [{k: (v.name if k == "severity" else v) for k, v in r.items()
                      if k not in ("support", "description")} for r in rows]
        state_line = ("Por estado: " + "; ".join(
            f"{GAP_STATE_LABELS[s]}: {n}" for s, n in
            sorted(states.items(), key=lambda x: _GAP_STATE_ORDER[x[0]])) + ".")
        # Resumen corto para la cronología ejecutiva (R5-A‴): sin la lista de archivos.
        summary = (f"Huecos de EventRecordID en {plural(len(rows), 'secuencia')} de "
                   f"{plural(len(files), 'archivo')} ({fmt_int(missing)} "
                   f"{plural_word(missing, 'identificador', 'identificadores')} en "
                   f"{plural(ranges, 'tramo', number=fmt_int(ranges))}). {state_line}")
        if len(rows) == 1:
            desc = rows[0]["description"]
            summary = desc
        else:
            desc = (f"Se detectaron huecos de EventRecordID en "
                    f"{plural(len(rows), 'secuencia')} (archivo y canal) de "
                    f"{plural(len(files), 'archivo')}: {fmt_int(missing)} "
                    f"{plural_word(missing, 'identificador', 'identificadores')} "
                    f"{plural_word(missing, 'falta', 'faltan')} en "
                    f"{plural(ranges, 'tramo', number=fmt_int(ranges))}. Por estado: "
                    + "; ".join(f"{GAP_STATE_LABELS[s]}: {n}" for s, n in
                                sorted(states.items(), key=lambda x: _GAP_STATE_ORDER[x[0]]))
                    + ". Detalle por archivo y canal en la tabla del hallazgo y en el "
                    f"{GAP_ANNEX_REFERENCE}.")
            heavy = [r for r in rows if r["severity"] >= Severity.MEDIUM]
            if heavy:
                limit = ctx.config.gap_ranges_in_text
                desc += (" Requieren revisión: "
                         + "; ".join(f"{r['source_name']} ({r['channel']}, "
                                     f"{r['state_label'].lower()})" for r in heavy[:limit])
                         + (f" y {plural(len(heavy) - limit, 'secuencia')} más"
                            if len(heavy) > limit else "") + ".")
            if severity < Severity.MEDIUM:
                # P0.6: redacción en positivo de lo que sí consta.
                desc += (" Los huecos describen las copias aportadas (renumeradas, filtradas "
                         "o sin cabecera verificable) y por sí solos no prueban manipulación.")
                if states.get("copia_incompleta_vaciado"):
                    desc += (" Los vaciados del canal que aparecen en esas copias se informan "
                             "por separado como AF-001 y no explican los huecos de una copia "
                             "renumerada.")
        if anti:
            rec = ("Revisar la actividad del periodo vaciado en otras fuentes (SIEM, reenvío "
                   "de eventos, copias de seguridad).")
        elif states.keys() <= {"copia_incompleta", "copia_incompleta_vaciado", "filtrado"}:
            rec = ("Solicitar la exportación completa de cada canal (wevtutil epl) si se "
                   "necesita el registro íntegro.")
        else:
            rec = ("Contrastar con la cabecera del archivo, confirmar cómo se obtuvo la copia "
                   "(exportación completa o filtrada) y revisar otros registros del mismo "
                   "periodo.")
        ev_vals = {"Secuencias con huecos": len(rows), "Archivos": len(files),
                   "Faltantes": missing, "Tramos": ranges,
                   "Estados": "; ".join(f"{GAP_STATE_LABELS[s]}: {n}" for s, n in
                                        sorted(states.items(),
                                               key=lambda x: _GAP_STATE_ORDER[x[0]])),
                   "Vaciado correlacionado": ", ".join(
                       f"#{c}" for r in rows for c in r["correlated_clears"])}
        extra: dict = dict(sequences=sequences, missing_records=missing, ranges=ranges,
                           summary=summary,
                           incomplete_copy=any(r["incomplete_copy"] for r in rows),
                           looks_filtered=all(r["looks_filtered"] for r in rows),
                           correlated_clears=sorted({c for r in rows
                                                     for c in r["correlated_clears"]}),
                           support_keys=[[evidence_key(e.source_file), e.record_id]
                                         for e in support])
        if len(rows) == 1:
            # Con una sola secuencia, sus campos quedan también en el primer nivel.
            extra.update({k: v for k, v in sequences[0].items()
                          if k not in ("severity", "state_label")})
            r = rows[0]
            ev_vals = {"Canal": r["channel"], "Equipo": r["computer"],
                       "EventRecordID observados": f"{r['first_record']}-{r['last_record']}",
                       "Presentes": r["present_records"], "Faltantes": r["missing_records"],
                       "Estado": r["state_label"],
                       "Vaciado correlacionado": ev_vals["Vaciado correlacionado"]}
        return make_finding(
            "AF-002", "Integridad de la numeración de los archivos aportados", desc,
            severity, EventCategory.ANTI_FORENSICS if anti else EventCategory.FILE_INTEGRITY,
            support, mitre="T1070 - Indicator Removal" if anti else "",
            recommendation=rec, evidence_values=ev_vals, **extra)


def _clears_phrase(related: Sequence[EvtxEvent]) -> str:
    """«consta un vaciado del canal (1102/104: registro 45)» / «constan 2 vaciados… (registros
    45 y 46)»."""
    n = len(related)
    ids = lista_legible(str(c.record_id) for c in related)
    return (f"{plural_word(n, 'consta', 'constan')} "
            f"{'un vaciado' if n == 1 else plural(n, 'vaciado')} del canal "
            f"(1102/104: {plural_word(n, 'registro')} {ids})")


#: Estado de una secuencia de AF-002 (A″3): etiqueta y frase de la descripción.
GAP_STATE_LABELS = {
    "vaciado": "Vaciado del canal correlacionado",
    "completo": "Archivo completo por cabecera",
    "no_verificable": "Integridad no verificable por cabecera",
    "copia_incompleta": "Copia incompleta (cabecera)",
    "copia_incompleta_vaciado": "Copia incompleta (con vaciado del canal en la ventana)",
    "filtrado": "Indicio de exportación filtrada",
}
_GAP_STATE_ORDER = {k: i for i, k in enumerate(GAP_STATE_LABELS)}
_GAP_STATE_TEXT = {
    "vaciado": ("En la misma ventana {clears}, lo que relaciona los huecos con la "
                "eliminación de registros."),
    "completo": ("La cabecera del archivo demuestra que la copia está completa y aun así "
                 "faltan identificadores; el hueco puede deberse a eliminación selectiva o a "
                 "registros dañados. Por sí solo no prueba manipulación."),
    "no_verificable": ("Sin vaciado del canal en la ventana; no se dispone de la cabecera "
                       "del archivo para comprobar si la copia está completa. Por sí solo no "
                       "prueba manipulación."),
    "copia_incompleta": ("La cabecera demuestra que el archivo es una copia incompleta de "
                         "otro registro (su numeración interna no coincide con los "
                         "EventRecordID registrados): los huecos describen la copia aportada, "
                         "no una eliminación."),
    "copia_incompleta_vaciado": (
        "La cabecera demuestra que el archivo es una copia incompleta de otro registro (su "
        "numeración interna no coincide con los EventRecordID registrados): los huecos se "
        "explican por tratarse de una copia renumerada y no por un borrado. En la misma "
        "ventana {clears}, que {se_informa} por separado como AF-001."),
    "filtrado": ("El archivo presenta saltos desde sus primeros registros, patrón propio de "
                 "una exportación filtrada (\"Guardar eventos filtrados\" del Visor de "
                 "eventos): los huecos describen la copia aportada, no una eliminación."),
}


def _cleared_channel(ev: EvtxEvent) -> str:
    """Canal vaciado: 1102 vacía Security; 104 indica el canal en sus datos."""
    if ev.event_id == 1102:
        return "Security"
    return ev.get_field("Channel") or ev.channel or ""


class SystemTimeChangeDetector(Detector):
    """AF-004: la hora del sistema se movió (4616).

    Es la única regla cuyo hallazgo pone en entredicho al resto del informe: si el reloj
    cambió, las marcas de tiempo posteriores no están en la misma escala que las
    anteriores, y toda correlación por ventana —incluidas las de esta herramienta— mide
    sobre un eje desplazado. Por eso el texto lo dice explícitamente.

    Windows emite 4616 de forma legítima al arrancar y al sincronizar con un servidor de
    hora, así que un salto menor que ``time_change_tolerance`` se descarta por deriva.
    """

    rule_id = "AF-004"
    name = "Cambio de hora del sistema"

    def detect(self, ctx: DetectionContext) -> list[Finding]:
        findings = []
        for ev in ctx.timeline.filter(event_ids=[4616]):
            salto = _time_shift(ev)
            if salto is not None and abs(salto) < ctx.config.time_change_tolerance:
                continue        # sincronización horaria normal, no manipulación
            actor = ev.get_field("SubjectUserName") or ctx.resolver.resolve(ev.user_sid)
            dominio = ev.get_field("SubjectDomainName")
            actor = f"{dominio}\\{actor}" if dominio and actor else (actor or "desconocido")
            proceso = ev.get_field("ProcessName") or ""
            del_sistema = _routine_clock_actor(actor)
            if salto is None:
                magnitud = ("El registro no conserva ambas marcas, por lo que la magnitud "
                            "del salto no consta.")
            else:
                sentido = "adelantó" if salto.total_seconds() > 0 else "atrasó"
                horas = abs(salto).total_seconds() / 3600
                magnitud = (f"El reloj se {sentido} "
                            f"{fmt_redondo(horas, 'hora') if horas >= 1 else _fmt(abs(salto))} "
                            f"(de {_hora(ev, 'PreviousTime')} a {_hora(ev, 'NewTime')} UTC).")
            findings.append(make_finding(
                "AF-004", f"Hora del sistema modificada en {ev.computer or 'equipo no consta'}",
                f"El {ev.timestamp:%Y-%m-%d %H:%M:%S} UTC la cuenta '{actor}' cambió la hora "
                f"del sistema{f' mediante {proceso}' if proceso else ''}. {magnitud} "
                "Las marcas de tiempo anteriores y posteriores a este punto no son "
                "directamente comparables: la cronología del informe y las ventanas de "
                "correlación de las demás reglas miden sobre un eje desplazado.",
                Severity.MEDIUM if del_sistema else Severity.HIGH,
                EventCategory.ANTI_FORENSICS, [ev], users=[actor],
                mitre="T1070.006 - Timestomp",
                recommendation="Contrastar la cronología con una fuente de hora independiente "
                "(registros del servidor de hora, de otro equipo o del SIEM) antes de datar los "
                "hechos posteriores a este cambio.",
                evidence=("SubjectUserName", "SubjectDomainName", "ProcessName",
                          "PreviousTime", "NewTime")))
        return findings


class ServiceInstallDetector(Detector):
    """PE-001 / PE-002: instalación de servicios."""

    rule_id = "PE-001"
    name = "Servicios instalados"

    def detect(self, ctx: DetectionContext) -> list[Finding]:
        findings, normal = [], []
        suspicious: dict[tuple[str, str], list[EvtxEvent]] = defaultdict(list)
        for ev in ctx.timeline.filter(event_ids=[4697, 7045]):
            if not ev.is_relevant:
                continue
            path = service_path(ev)
            if is_suspicious_service(path):
                suspicious[(ev.get_field("ServiceName") or "?", path)].append(ev)
            else:
                normal.append(ev)
        for (name, path), evs in suspicious.items():
            when = lista_legible((f"{e.timestamp:%Y-%m-%d %H:%M:%S}" for e in evs), 10,
                                 cosa="fecha")
            fragment, kind = suspicious_service_hit(path)
            findings.append(make_finding(
                "PE-001", f"Servicio sospechoso instalado: {name}",
                f"El servicio '{name}' con binario '{path}' se instaló {plural(len(evs), 'vez')} "
                f"(UTC: {when}). El binario contiene "
                f"'{fragment}': {kind}.",
                Severity.CRITICAL, EventCategory.PERSISTENCE, evs,
                users=[u for e in evs for u in (e.get_field("SubjectUserName"),
                       e.get_field("AccountName") or e.get_field("ServiceAccount"))],
                mitre="T1543.003 - Windows Service / T1569.002 - Service Execution",
                recommendation="Aislar el equipo, obtener el binario para análisis y "
                "revisar el origen de la instalación.", service=name, image_path=path,
                installs=len(evs),
                evidence=("ServiceName", "ImagePath", "ServiceFileName", "ServiceType",
                          "StartType", "AccountName", "ServiceAccount", "SubjectUserName"),
                evidence_values={"Patrón coincidente": fragment}))
        if normal:
            names = sorted({e.get_field("ServiceName") for e in normal})
            findings.append(make_finding(
                "PE-002", f"{plural(len(normal), 'servicio')} "
                f"{plural_word(len(normal), 'instalado')}",
                f"Servicios instalados durante el periodo: {lista_legible(names, 20, cosa='servicio')}"
                f"{'...' if len(names) > 20 else ''}. No coinciden con patrones maliciosos, "
                "pero deben validarse frente al inventario de software autorizado.",
                Severity.LOW, EventCategory.PERSISTENCE, normal,
                mitre="T1543.003 - Windows Service",
                recommendation="Validar cada servicio contra el software autorizado.",
                services=[{"name": e.get_field("ServiceName"), "path": service_path(e),
                           "record_id": e.record_id} for e in normal],
                evidence=("ServiceName", "StartType", "AccountName")))
        return findings


#: Rutas de tareas integradas de Windows (§1.3). Ejecutadas por la cuenta de equipo o SYSTEM
#: no generan hallazgo salvo cambio de binario, usuario o desencadenador.
BUILTIN_TASK_PREFIXES = ("\\microsoft\\windows\\",)


def _periodic_interval(evs: Sequence[EvtxEvent], tolerance: float) -> Optional[float]:
    """Intervalo (s) si hay ≥3 eventos con separaciones constantes dentro de ±tolerance."""
    if len(evs) < 3:
        return None
    deltas = [(b.timestamp - a.timestamp).total_seconds() for a, b in zip(evs, evs[1:])]
    mean = sum(deltas) / len(deltas)
    if mean <= 0 or any(abs(d - mean) > tolerance * mean for d in deltas):
        return None
    return mean


#: PE-005: ubicaciones del registro cuya escritura ejecuta algo en cada arranque o inicio
#: de sesión. Cada patrón se compara en minúsculas contra TargetObject (Sysmon 12/13).
#: La lista es corta a propósito: son las ubicaciones cuyo solo nombre ya sostiene la
#: afirmación «esto se ejecuta solo», sin tener que razonar sobre el contenido.
_PERSISTENCE_KEYS: tuple[tuple[str, str, str], ...] = (
    ("\\currentversion\\run", "arranque automático (Run)", "T1547.001 - Registry Run Keys"),
    ("\\currentversion\\runonce", "arranque automático (RunOnce)",
     "T1547.001 - Registry Run Keys"),
    ("\\currentversion\\runservices", "arranque automático de servicios (RunServices)",
     "T1547.001 - Registry Run Keys"),
    ("\\policies\\explorer\\run", "arranque automático por directiva",
     "T1547.001 - Registry Run Keys"),
    ("\\image file execution options\\", "secuestro por opciones de ejecución (IFEO)",
     "T1546.012 - Image File Execution Options Injection"),
    ("\\winlogon\\shell", "shell de inicio de sesión (Winlogon)",
     "T1547.004 - Winlogon Helper DLL"),
    ("\\winlogon\\userinit", "proceso de inicio de sesión (Userinit)",
     "T1547.004 - Winlogon Helper DLL"),
    ("\\winlogon\\notify", "notificación de inicio de sesión (Winlogon)",
     "T1547.004 - Winlogon Helper DLL"),
    ("\\windows\\appinit_dlls", "carga de DLL en todo proceso (AppInit_DLLs)",
     "T1546.010 - AppInit DLLs"),
    ("\\user shell folders", "redirección de la carpeta de inicio",
     "T1547.001 - Registry Run Keys"),
)


class RegistryPersistenceDetector(Detector):
    """PE-005: escritura en una clave del registro que ejecuta algo por sí sola.

    Completa a PE-001 (servicios) y PE-003/PE-004 (tareas programadas): hasta ahora la
    persistencia solo se veía si pasaba por el gestor de servicios o el programador de
    tareas, y la vía más usada —una clave Run— no dejaba hallazgo aunque Sysmon la
    registrara.

    La regla se limita a ubicaciones cuya función es ejecutar algo automáticamente, así
    que el hallazgo afirma solo lo que consta: que se escribió ahí y qué se escribió. No
    juzga si el programa es malicioso, porque el registro no contiene esa información.
    """

    rule_id = "PE-005"
    name = "Persistencia en el registro"

    def detect(self, ctx: DetectionContext) -> list[Finding]:
        findings = []
        for ev in ctx.timeline.filter(event_ids=[12, 13]):
            objetivo = (ev.get_field("TargetObject") or "").strip()
            if not objetivo:
                continue
            bajo = objetivo.lower()
            coincidencia = next((c for c in _PERSISTENCE_KEYS if c[0] in bajo), None)
            if coincidencia is None:
                continue
            _, que_es, mitre = coincidencia
            # Sysmon 12 distingue creación y borrado en EventType; 13 trae el valor escrito.
            tipo = (ev.get_field("EventType") or "").strip()
            detalles = (ev.get_field("Details") or "").strip()
            autor = (ev.get_field("Image") or "").strip()
            if ev.event_id == 13:
                accion = "estableció el valor"
            elif tipo.lower() == "deletevalue":
                accion = "eliminó la clave"
            else:
                accion = "creó la clave"
            # Sin f-string anidada con las mismas comillas: PEP 701 exige Python 3.12 y el
            # paquete declara >=3.10 (lo comprueba test_r5a3).
            quien = f"el proceso {autor} " if autor else "un proceso "
            valor = f"El valor escrito fue «{detalles}». " if detalles else ""
            findings.append(make_finding(
                "PE-005", f"Escritura en clave de persistencia: {que_es}",
                f"El {ev.timestamp:%Y-%m-%d %H:%M:%S} UTC "
                f"{quien}{accion} "
                f"«{objetivo}», que corresponde a {que_es}. {valor}"
                "Lo que quede en esta ubicación se ejecuta sin intervención del usuario, por "
                "lo que es una vía de persistencia; el registro no dice si el programa "
                "referido es legítimo.",
                Severity.HIGH, EventCategory.PERSISTENCE, [ev], mitre=mitre,
                recommendation="Comprobar qué programa referencia la clave y si su instalación "
                "estaba autorizada, contrastando con el inventario de software del equipo.",
                registry_key=objetivo,
                evidence=("TargetObject", "Details", "Image", "EventType"),
                evidence_values={"Ubicación": que_es}))
        return findings


class ScheduledTaskUpdateDetector(Detector):
    """PE-003: actualización de tareas programadas (4702), por equipo, tarea y actor.

    * Tarea integrada (``\\Microsoft\\Windows\\…``) por cuenta de equipo o SYSTEM: sin
      hallazgo salvo cambio de binario, usuario o desencadenador respecto a la versión
      anterior (4698/4702 previo con ``TaskContent``).
    * Periodicidad: intervalos constantes (±``task_period_tolerance``) indican
      mantenimiento; el intervalo se guarda en ``extra["interval_seconds"]``.
    * Sin ``TaskContent`` el hallazgo describe lo observado y declara que el contenido no
      consta: nunca afirma qué se modificó.
    """

    rule_id = "PE-003"
    name = "Tareas programadas"

    def detect(self, ctx: DetectionContext) -> list[Finding]:
        history: dict[tuple[str, str], list[EvtxEvent]] = defaultdict(list)
        for ev in ctx.timeline.filter(event_ids=[4698, 4702]):
            if ev.provider and ev.provider.lower() != "microsoft-windows-security-auditing":
                continue
            history[(ev.computer, ev.get_field("TaskName") or "?")].append(ev)
        findings = []
        for (computer, task), evs in sorted(history.items()):
            evs.sort(key=lambda e: (e.timestamp, e.record_id))
            # Cambios de contenido de cada 4702 respecto a la versión anterior conocida.
            changes: dict[tuple[str, int], dict[str, tuple[str, str]]] = {}
            prev = None
            for ev in evs:
                cur = parse_task_content(ev.task_content)
                if ev.event_id == 4702 and prev is not None and cur is not None:
                    diff = task_changes(prev, cur)
                    if diff:
                        changes[_rec_key(ev)] = diff
                prev = cur or prev
            by_actor: dict[str, list[EvtxEvent]] = defaultdict(list)
            for ev in evs:
                if ev.event_id == 4702:
                    by_actor[_actor_of(ev)].append(ev)
            for actor, updates in by_actor.items():
                f = self._finding(ctx, computer, task, actor, updates, changes)
                if f is not None:
                    findings.append(f)
        return findings

    def _finding(self, ctx, computer, task, actor, updates, changes) -> Optional[Finding]:
        builtin = task.lower().startswith(BUILTIN_TASK_PREFIXES)
        system = is_system_account(actor, include_anonymous=False)
        changed = [e for e in updates if _rec_key(e) in changes]
        interval = _periodic_interval(updates, ctx.config.task_period_tolerance)
        if builtin and system and not changed:
            return None
        has_content = any(e.task_content for e in updates)
        who = actor or "desconocido"
        desc = (f"Se {plural_word(len(updates), 'observó', 'observaron')} "
                f"{plural(len(updates), 'evento')} 4702 (tarea programada actualizada) de "
                f"'{task}' en '{computer or 'n/d'}' por '{who}', "
                f"{_when(updates[0].timestamp, updates[-1].timestamp)}.")
        if interval is not None:
            desc += (f" Las actualizaciones se repiten cada {_fmt(timedelta(seconds=interval))} "
                     f"(±{ctx.config.task_period_tolerance:.0%}), patrón propio de "
                     "mantenimiento.")
        if changed:
            parts = []
            for e in changed:
                for what, (old, new) in changes[_rec_key(e)].items():
                    parts.append(f"{what}: '{old}' → '{new}' (registro #{e.record_id})")
            desc += " Cambios respecto a la versión anterior: " + "; ".join(parts) + "."
        elif has_content:
            last = parse_task_content(next(e.task_content for e in reversed(updates)
                                           if e.task_content))
            if last is not None:
                desc += (f" El contenido registrado ejecuta '{last.binary or 'n/d'}' como "
                         f"'{last.principal or 'n/d'}'; no consta una versión anterior distinta "
                         "con la que comparar.")
        else:
            desc += (" El contenido de la tarea (TaskContent) no consta en los registros "
                     "aportados, por lo que no puede determinarse qué se modificó.")
        severity = Severity.MEDIUM
        if not changed and system and interval is not None:
            severity = Severity.LOW
        return make_finding(
            "PE-003", f"Tarea programada actualizada: {task}", desc, severity,
            EventCategory.PERSISTENCE, updates, users=[actor],
            mitre="T1053.005 - Scheduled Task/Job: Scheduled Task",
            recommendation="Revisar el contenido actual de la tarea (acción, usuario y "
            "desencadenador) frente a su versión legítima.",
            task=task, computer=computer, updates=len(updates), builtin=builtin,
            interval_seconds=interval, content_available=has_content,
            changes={str(e.record_id): changes[_rec_key(e)] for e in changed},
            evidence=("TaskName", "SubjectUserName", "SubjectDomainName"),
            evidence_values={
                "Intervalo": _fmt(timedelta(seconds=interval)) if interval else "",
                "TaskContent": "registrado" if has_content else "no consta",
                "Cambios": "; ".join(f"{k}: {o} → {n}" for e in changed
                                     for k, (o, n) in changes[_rec_key(e)].items())})


def _rec_key(ev: EvtxEvent) -> tuple[str, int]:
    """Identidad estable de un registro: (archivo normalizado, EventRecordID)."""
    return (evidence_key(ev.source_file) if ev.source_file else "", ev.record_id)


#: Rutas de sistema: un binario bajo ellas no es por sí mismo anómalo.
_SYSTEM_ROOT = re.compile(r'^"?(%(windir|systemroot)%|[a-z]:\\windows)\\', re.IGNORECASE)
#: Ruta cualificada: letra de unidad, UNC o variable de entorno al inicio del comando.
_QUALIFIED_PATH = re.compile(r'^"?([a-z]:\\|\\\\|%[a-z_]+%)', re.IGNORECASE)
#: Rutas escribibles por usuarios, habituales en persistencia maliciosa.
_WRITABLE_PATH = re.compile(r"\\(users|temp|appdata|programdata|public|perflogs)\\|"
                            r"%(temp|tmp|appdata|localappdata|public|userprofile)%",
                            re.IGNORECASE)


def _resolve_principal(principal: str, resolver: SidResolver) -> str:
    """'S-1-5-18 (HighestAvailable)' -> 'SYSTEM (S-1-5-18, HighestAvailable)'."""
    head, _, rest = principal.partition(" ")
    if not head.upper().startswith("S-1-"):
        return principal
    name = resolver.resolve(head, default="")
    if not name:
        return principal
    level = rest.strip().strip("()")
    return f"{name} ({head}{', ' + level if level else ''})"


def _task_binary(action: str) -> str:
    """Binario de una acción ``Command Arguments`` (entre comillas o hasta el espacio).

    Si la ruta contiene espacios sin comillas, se toma hasta la primera extensión
    ejecutable conocida.
    """
    text = action.strip()
    if text.startswith('"'):
        return text[1:].split('"', 1)[0]
    m = re.match(r"(.+?\.(?:exe|com|bat|cmd|ps1|vbs|js|dll|scr))(?:\s|$)", text, re.IGNORECASE)
    return m.group(1) if m else text.split(" ", 1)[0]


class ScheduledTaskCreateDetector(Detector):
    """PE-004: creación de tareas programadas (4698), por equipo, tarea y actor.

    * Tarea integrada (``\\Microsoft\\Windows\\…``) creada por SYSTEM o cuenta de equipo
      con binario bajo ``%SystemRoot%``: sin hallazgo.
    * Binario fuera de ``%SystemRoot%``: Alto si está en una ruta escribible por usuarios
      (``\\Users\\``, ``\\Temp\\``, ``%APPDATA%``…), Medio en otro caso.
    * Binario sin ruta cualificada (``cmd.exe /c …``): como fuera de ``%SystemRoot%``, pero la
      descripción dice «sin ruta cualificada», que es lo observado.
    * Binario de sistema en tarea no integrada: Bajo (puede ser un LOLBin, revisar argumentos).
    * Sin ``TaskContent``: Medio, declarando que la acción no consta, salvo tarea integrada
      creada por SYSTEM, que se descarta antes.
    """

    rule_id = "PE-004"
    name = "Tareas programadas creadas"

    def detect(self, ctx: DetectionContext) -> list[Finding]:
        groups: dict[tuple[str, str, str], list[EvtxEvent]] = defaultdict(list)
        for ev in ctx.timeline.filter(event_ids=[4698]):
            if ev.provider and ev.provider.lower() != "microsoft-windows-security-auditing":
                continue
            groups[(ev.computer, ev.get_field("TaskName") or "?", _actor_of(ev))].append(ev)
        findings = []
        for (computer, task, actor), evs in sorted(groups.items()):
            f = self._finding(computer, task, actor, evs, ctx.resolver)
            if f is not None:
                findings.append(f)
        return findings

    @staticmethod
    def _finding(computer, task, actor, evs, resolver) -> Optional[Finding]:
        builtin = task.lower().startswith(BUILTIN_TASK_PREFIXES)
        system = is_system_account(actor, include_anonymous=False)
        defs = [d for d in (parse_task_content(e.task_content) for e in evs) if d is not None]
        actions = list(dict.fromkeys(a for d in defs for a in d.actions))
        principals = list(dict.fromkeys(_resolve_principal(d.principal, resolver)
                                        for d in defs if d.principal))
        triggers = list(dict.fromkeys(t for d in defs for t in d.triggers))
        execs = [a for a in actions if not a.upper().startswith("COM ")]
        unqualified = [a for a in execs if not _QUALIFIED_PATH.search(a)]
        outside = [a for a in execs if a not in unqualified and not _SYSTEM_ROOT.search(a)]
        if builtin and system and not outside and not unqualified:
            return None          # también sin TaskContent: tarea integrada del sistema
        if not defs:
            severity = Severity.MEDIUM
        elif outside or unqualified:
            # R5-A‴: la ruta escribible se comprueba en el binario, no en los argumentos.
            severity = (Severity.HIGH
                        if any(_WRITABLE_PATH.search(_task_binary(a)) for a in outside)
                        else Severity.MEDIUM)
        else:
            severity = Severity.LOW
        who = actor or "desconocido"
        desc = (f"'{who}' creó la tarea programada '{task}' en '{computer or 'n/d'}' "
                f"({plural(len(evs), 'evento')} 4698) "
                f"{_when(evs[0].timestamp, evs[-1].timestamp)}.")
        if defs:
            desc += (f" Ejecuta '{'; '.join(actions) or 'n/d'}' como "
                     f"'{lista_legible(principals, vacio='n/d')}' con desencadenador "
                     f"{lista_legible(triggers, vacio='no registrado')}.")
            if outside:
                desc += " El binario está fuera de %SystemRoot%."
            if unqualified:
                desc += (" El binario se indica sin ruta cualificada (se resuelve por el PATH "
                         "del sistema), por lo que no consta su ubicación.")
        else:
            desc += (" El contenido de la tarea (TaskContent) no consta en los registros "
                     "aportados, por lo que no puede determinarse qué ejecuta.")
        return make_finding(
            "PE-004", f"Tarea programada creada: {task}", desc, severity,
            EventCategory.PERSISTENCE, evs, users=[actor, *principals],
            mitre="T1053.005 - Scheduled Task/Job: Scheduled Task",
            recommendation="Verificar quién solicitó la tarea y analizar el binario que "
            "ejecuta; deshabilitarla si no está autorizada.",
            task=task, computer=computer, builtin=builtin, actions=actions,
            principals=principals, triggers=triggers, content_available=bool(defs),
            evidence=("TaskName", "SubjectUserName", "SubjectDomainName"),
            evidence_values={"Binario": "; ".join(actions),
                             "Usuario de ejecución": ", ".join(principals),
                             "Desencadenador": ", ".join(triggers),
                             "TaskContent": "registrado" if defs else "no consta"})


class PrivilegedGroupDetector(Detector):
    """PR-001: alta de miembros en grupos privilegiados (SID resuelto)."""

    rule_id = "PR-001"
    name = "Escalada de privilegios"

    def detect(self, ctx: DetectionContext) -> list[Finding]:
        findings = []
        for ev in ctx.timeline.filter(event_ids=[4728, 4732]):
            group_name = ev.get_field("TargetUserName")
            group_sid = ev.get_field("TargetSid")
            if not is_privileged_group(group_name, group_sid):
                continue
            member_sid = ev.get_field("MemberSid")
            member, named = account_label(ev, ctx.resolver.account_of(ev))
            # El propio registro nombra el grupo (par SID/nombre del mismo evento): se usa
            # tal cual; el resolver solo cubre el caso sin nombre (§1.4).
            group_dom = ev.get_field("TargetDomainName")
            group = (f"{group_dom}\\{group_name}" if group_name and group_dom not in ("", "-")
                     else group_name) or ctx.resolver.resolve(group_sid)
            # La cuenta se escribe igual en todo el informe, con su dominio.
            actor = _actor_of(ev) or "?"
            findings.append(make_finding(
                "PR-001", (f"{member} añadido al grupo {group}" if named
                           else f"Cuenta sin nombre registrado añadida al grupo {group}"),
                f"El {ev.timestamp:%Y-%m-%d %H:%M:%S} UTC '{actor}' añadió a "
                f"{account_obj(member, named)} "
                f"(SID {member_sid or 'n/d'}) al grupo privilegiado '{group}'"
                f"{' (SID ' + group_sid + ')' if group_sid else ''}.",
                Severity.CRITICAL, EventCategory.GROUP_MANAGEMENT, [ev],
                users=[member, actor] if named else [actor],
                mitre="T1098 - Account Manipulation",
                recommendation="Confirmar que el cambio estaba autorizado (ticket de cambio) y, "
                "si no, retirar la membresía y revisar la actividad de la cuenta.",
                member_sid=member_sid, group=group,
                evidence=("TargetUserName", "TargetDomainName", "TargetSid", "MemberSid",
                          "MemberName", "SubjectUserName")))
        return findings


#: Texto para una cuenta cuyo nombre efectivo no consta en el evento (A″4).
UNNAMED_ACCOUNT = "nombre no registrado en el evento"


def account_label(ev: EvtxEvent, account: str) -> tuple[str, bool]:
    """(texto para mostrar, el nombre consta) de la cuenta objetivo de un evento.

    Un ``TargetUserName`` vacío, «-» o solo «$» (p. ej. ``3B\\$``) no es un nombre: el
    hallazgo no debe presentarlo como el de la cuenta creada o modificada.
    """
    name = (account or "").split("\\")[-1].strip()
    if name.strip("$- "):
        return account, True
    group_event = ev.event_id in (4728, 4732)     # ahí TargetSid/TargetUserName = grupo
    sid = ev.get_field("MemberSid" if group_event else "TargetSid").strip()
    raw = "" if group_event else ev.get_field("TargetUserName").strip()
    detail = f"SID {sid}" if sid and sid != "-" else ""
    if raw and raw != "-":
        detail += f"{'; ' if detail else ''}TargetUserName «{raw}»"
    return f"cuenta con {UNNAMED_ACCOUNT}{' (' + detail + ')' if detail else ''}", False


def target_account(ev: EvtxEvent) -> str:
    """``DOMINIO\\TargetUserName`` sin recurrir a otros campos.

    ``EvtxEvent.target_user`` cae en ``SubjectUserName`` si el objetivo está vacío, lo que
    en un 4720 atribuiría al creador el nombre de la cuenta creada (A″4).
    """
    name = ev.get_field("TargetUserName").strip()
    domain = ev.get_field("TargetDomainName").strip()
    if not name or name == "-":
        return ""
    return f"{domain}\\{name}" if domain and domain != "-" else name


def account_ref(account: str, named: bool) -> str:
    """«cuenta 'X'» o, sin nombre utilizable, el texto de ``account_label`` (empieza por
    «cuenta»). Helper explícito: el paquete admite Python 3.10, que no permite reutilizar
    la comilla del f-string dentro de sus expresiones (PEP 701 es de 3.12)."""
    return f"cuenta '{account}'" if named else account


def account_obj(account: str, named: bool) -> str:
    """«'X'» o «una cuenta con nombre no registrado…» como complemento de un verbo."""
    return f"'{account}'" if named else f"una {account}"


class AccountLifecycleDetector(Detector):
    """AC-001 / AC-002 / AC-003: creación, borrado y manipulación de cuentas."""

    rule_id = "AC-001"
    name = "Gestión de cuentas"

    def detect(self, ctx: DetectionContext) -> list[Finding]:
        cfg = ctx.config
        tl = ctx.timeline
        priv_adds = [e for e in tl.filter(event_ids=[4728, 4732])
                     if is_privileged_group(e.get_field("TargetUserName"), e.get_field("TargetSid"))]
        deletions = list(tl.filter(event_ids=[4726]))
        findings = []

        for ev in tl.filter(event_ids=[4720]):
            sid = ev.get_field("TargetSid").upper()
            account, named = account_label(ev, target_account(ev))
            who = [account] if named else []
            # La cuenta se escribe igual en todo el informe, con su dominio.
            actor = _actor_of(ev) or "?"
            elevated = [p for p in priv_adds if p.get_field("MemberSid").upper() == sid and sid
                        and timedelta(0) <= p.timestamp - ev.timestamp <= cfg.backdoor_window]
            deleted = [d for d in deletions if d.get_field("TargetSid").upper() == sid and sid
                       and timedelta(0) <= d.timestamp - ev.timestamp <= cfg.temp_account_window]
            if elevated:
                findings.append(make_finding(
                    "AC-001", (f"Cuenta creada y elevada a administrador: {account}" if named
                               else "Cuenta sin nombre registrado creada y elevada a "
                               "administrador"),
                    f"'{actor}' creó la {account_ref(account, named)} el "
                    f"{ev.timestamp:%Y-%m-%d %H:%M:%S} UTC "
                    f"y en {_fmt(elevated[0].timestamp - ev.timestamp)} la añadió a "
                    f"'{elevated[0].get_field('TargetUserName')}'. Patrón típico de cuenta "
                    "puerta trasera (backdoor).",
                    Severity.CRITICAL, EventCategory.ACCOUNT_MANAGEMENT, [ev, *elevated],
                    users=[*who, actor], mitre="T1136.001 - Create Account: Local Account",
                    recommendation="Deshabilitar la cuenta y verificar si su creación fue "
                    "autorizada.", account_sid=sid,
                    evidence=("TargetUserName", "TargetSid", "MemberSid", "SubjectUserName")))
            else:
                desc = (f"'{actor}' creó la cuenta '{account}' (SID {sid or 'n/d'}) el "
                        f"{ev.timestamp:%Y-%m-%d %H:%M:%S} UTC." if named else
                        f"'{actor}' creó una {account} el {ev.timestamp:%Y-%m-%d %H:%M:%S} UTC. "
                        "El evento no registra un nombre de cuenta utilizable, por lo que no se "
                        "atribuye ninguno; debe identificarse por su SID.")
                findings.append(make_finding(
                    "AC-001", (f"Cuenta de usuario creada: {account}" if named
                               else "Cuenta de usuario creada sin nombre registrado"),
                    desc,
                    Severity.HIGH, EventCategory.ACCOUNT_MANAGEMENT, [ev], users=[*who, actor],
                    mitre="T1136.001 - Create Account: Local Account",
                    recommendation="Verificar que la creación esté respaldada por una solicitud "
                    "formal.", account_sid=sid,
                    evidence=("TargetUserName", "TargetSid", "SubjectUserName")))
            if deleted:
                findings.append(make_finding(
                    "AC-002", (f"Cuenta temporal: {account} creada y eliminada" if named
                               else "Cuenta temporal sin nombre registrado creada y eliminada"),
                    f"La {account_ref(account, named)} se creó y se "
                    f"eliminó en "
                    f"{_fmt(deleted[0].timestamp - ev.timestamp)}. Las cuentas efímeras se usan "
                    "para operar y borrar el rastro.",
                    Severity.CRITICAL, EventCategory.ANTI_FORENSICS, [ev, *deleted],
                    users=who, mitre="T1070 - Indicator Removal",
                    recommendation="Revisar toda la actividad registrada con el SID de la cuenta.",
                    account_sid=sid, evidence=("TargetUserName", "TargetSid", "SubjectUserName")))

        temp_sids = {f.extra.get("account_sid") for f in findings if f.rule_id == "AC-002"}
        for ev in deletions:
            if ev.get_field("TargetSid").upper() in temp_sids:
                continue
            account, named = account_label(ev, target_account(ev))
            # La cuenta se escribe igual en todo el informe, con su dominio.
            actor = _actor_of(ev) or "?"
            findings.append(make_finding(
                "AC-002", (f"Cuenta de usuario eliminada: {account}" if named
                           else "Cuenta de usuario eliminada sin nombre registrado"),
                f"'{actor}' eliminó la {account_ref(account, named)} el "
                f"{ev.timestamp:%Y-%m-%d %H:%M:%S} UTC.",
                Severity.HIGH, EventCategory.ACCOUNT_MANAGEMENT, [ev],
                users=[account, actor] if named else [actor],
                mitre="T1531 - Account Access Removal",
                recommendation="Confirmar la baja con el área responsable.",
                evidence=("TargetUserName", "TargetSid", "SubjectUserName")))

        manip: dict[str, list[EvtxEvent]] = defaultdict(list)
        for ev in tl.filter(event_ids=[4722, 4724]):
            actor = ev.get_field("SubjectUserName")
            if bare(actor) == bare(ev.target_user):
                continue  # el usuario cambió su propia contraseña
            label, named = account_label(ev, target_account(ev))
            manip[(label, named)].append(ev)
        for (account, named), evs in manip.items():
            actors = sorted({e.get_field("SubjectUserName") for e in evs})
            kinds = sorted({"habilitación" if e.event_id == 4722 else "reset de contraseña"
                            for e in evs})
            findings.append(make_finding(
                "AC-003", (f"Manipulación de la cuenta {account}" if named
                           else "Manipulación de una cuenta sin nombre registrado"),
                f"{plural(len(evs), 'operación')} de {' y '.join(kinds)} sobre "
                f"{account_obj(account, named)} "
                f"{plural_word(len(evs), 'realizada')} "
                f"por {lista_legible(actors)}.",
                Severity.MEDIUM, EventCategory.ACCOUNT_MANAGEMENT, evs,
                users=[account, *actors] if named else actors,
                mitre="T1098 - Account Manipulation",
                recommendation="Confirmar que el cambio fue solicitado por el titular.",
                evidence=("TargetUserName", "TargetSid", "SubjectUserName")))
        return findings


class OffHoursLogonDetector(Detector):
    """AN-001: inicios de sesión interactivos o RDP fuera del horario laboral."""

    rule_id = "AN-001"
    name = "Fuera de horario"
    _TYPES = {LogonType.INTERACTIVE, LogonType.REMOTE_INTERACTIVE,
              LogonType.CACHED_INTERACTIVE, LogonType.CACHED_REMOTE_INTERACTIVE}

    def detect(self, ctx: DetectionContext) -> list[Finding]:
        cfg = ctx.config
        start_h, end_h = cfg.business_hours
        offset = timedelta(hours=cfg.utc_offset_hours)
        by_user: dict[str, list[EvtxEvent]] = defaultdict(list)
        for ev in ctx.timeline.filter(event_ids=[4624]):
            if ev.logon_type not in self._TYPES or is_system_account(ev.target_user) \
                    or not ev.target_user:
                continue
            local = ev.timestamp + offset
            if local.weekday() not in cfg.business_days or not (start_h <= local.hour < end_h):
                by_user[ev.target_user].append(ev)
        return [make_finding(
            "AN-001", f"Inicios de sesión fuera de horario: {user}",
            f"{plural(len(evs), 'inicio de sesión')} de tipo "
            f"{lista_legible(sorted({str(e.logon_type.value) for e in evs if e.logon_type}))} "
            f"de '{user}' fuera del horario "
            f"laboral ({start_h:02d}:00-{end_h:02d}:00, lun-vie, UTC{cfg.utc_offset_hours:+d}).",
            Severity.LOW, EventCategory.ANOMALY, evs, users=[user],
            ips=[e.source_ip for e in evs], mitre="T1078 - Valid Accounts",
            recommendation="Confirmar con el usuario si la actividad fue legítima.",
            logons=len(evs), evidence=("LogonType", "IpAddress", "WorkstationName"),
            evidence_values={"Horas locales": ", ".join(sorted(
                {f"{(e.timestamp + offset):%a %H:%M}" for e in evs}))})
            for user, evs in by_user.items()]


class RenamedAccountDetector(Detector):
    """AN-002: un mismo SID registrado con nombres distintos."""

    rule_id = "AN-002"
    name = "Cuentas renombradas"

    def detect(self, ctx: DetectionContext) -> list[Finding]:
        findings = []
        for sid, names in ctx.resolver.renamed_accounts().items():
            if not sid.startswith("S-1-5-21-") or any(is_system_account(n) for n in names):
                continue  # SYSTEM/servicios se registran con el nombre del equipo
            evs = [e for e in ctx.timeline
                   if sid in {e.get_field(f).upper() for f in
                              ("TargetSid", "TargetUserSid", "SubjectUserSid")}]
            if not evs:
                continue
            findings.append(make_finding(
                "AN-002", f"Cuenta renombrada ({sid})",
                f"El SID {sid} aparece con los nombres: {lista_legible(names)}. Renombrar cuentas "
                "como el Administrador integrado se usa para evadir controles.",
                Severity.LOW, EventCategory.ANOMALY, evs[:50], users=names,
                mitre="T1036 - Masquerading", recommendation="Verificar el motivo del cambio.",
                evidence=("TargetUserName", "SubjectUserName"),
                evidence_values={"SID": sid, "Nombres": ", ".join(names)}))
        return findings


# ---------------------------------------------------------------------------
# Active Directory (controlador de dominio)
# ---------------------------------------------------------------------------

#: Derechos extendidos de replicación usados por DCSync (DS-Replication-Get-Changes y
#: DS-Replication-Get-Changes-All).
DCSYNC_GUIDS = frozenset({"1131f6aa-9c07-11d1-f79f-00c04fc2dcd2",
                          "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"})


def _actor_of(ev: EvtxEvent) -> str:
    user = ev.get_field("SubjectUserName").strip()
    domain = ev.get_field("SubjectDomainName").strip()
    if not user or user == "-":
        return ""
    return f"{domain}\\{user}" if domain and domain != "-" else user


class DsrmPasswordDetector(Detector):
    """AD-001: cambio de la contraseña del administrador DSRM (4794)."""

    rule_id = "AD-001"
    name = "Contraseña DSRM"

    def detect(self, ctx: DetectionContext) -> list[Finding]:
        findings = []
        for ev in ctx.timeline.filter(event_ids=[4794]):
            actor = _actor_of(ev) or ctx.resolver.resolve(ev.user_sid) or "desconocido"
            status = ev.get_field("Status").strip()
            ok = not status or status.lower() == "0x0"
            findings.append(make_finding(
                "AD-001", f"Contraseña DSRM modificada en {ev.computer or 'el controlador'}",
                f"El {ev.timestamp:%Y-%m-%d %H:%M:%S} UTC '{actor}' "
                f"{'estableció' if ok else f'intentó establecer (estado {status})'} la "
                "contraseña del administrador del modo de restauración de servicios de "
                f"directorio (DSRM) en '{ev.computer or 'n/d'}'. La cuenta DSRM es un "
                "administrador local del controlador de dominio; si además se habilita su uso "
                "en red (DsrmAdminLogonBehavior=2) permite persistencia en el DC.",
                Severity.CRITICAL, EventCategory.ACCOUNT_MANAGEMENT, [ev], users=[actor],
                mitre="T1098 - Account Manipulation",
                recommendation="Confirmar que el cambio estaba autorizado, rotar de nuevo la "
                "contraseña DSRM y revisar el valor DsrmAdminLogonBehavior del registro.",
                computer=ev.computer, status=status,
                evidence=("SubjectUserName", "SubjectDomainName", "Status", "Workstation")))
        return findings


_4719_FIELDS = ("SubjectUserName", "SubjectDomainName", "AuditPolicyChanges",
                "SubcategoryGuid", "SubcategoryId")


class AuditPolicyChangeDetector(Detector):
    """AD-002: modificación de la política de auditoría (4719)."""

    rule_id = "AD-002"
    name = "Política de auditoría"

    def detect(self, ctx: DetectionContext) -> list[Finding]:
        clears: dict[str, list[EvtxEvent]] = defaultdict(list)
        for ev in ctx.timeline.filter(event_ids=[1102, 104]):
            if ev.is_relevant:
                clears[ev.computer.lower()].append(ev)
        groups: dict[tuple[str, str], list[EvtxEvent]] = defaultdict(list)
        for ev in ctx.timeline.filter(event_ids=[4719]):
            groups[(ev.computer, _actor_of(ev))].append(ev)

        findings = []
        for (computer, actor), evs in groups.items():
            for burst in _clusters(evs, ctx.config.audit_burst_gap):
                findings.append(self._burst_finding(computer, actor, burst,
                                                    clears.get(computer.lower(), []),
                                                    ctx.config.audit_clear_window))
        return findings

    def _burst_finding(self, computer: str, actor: str, burst: list[EvtxEvent],
                       related: list[EvtxEvent], window: timedelta) -> Finding:
        parsed = [(e, parse_4719(e.data)) for e in burst]
        removed_subs = sorted({p.subcategory or "subcategoría no indicada"
                               for _, p in parsed if p.has_removal})
        added_subs = sorted({p.subcategory or "subcategoría no indicada"
                             for _, p in parsed if not p.has_removal})
        removed = sum(1 for _, p in parsed if p.has_removal)
        # Textos reales de AuditPolicyChanges ("éxito quitado", "error añadido"...): la
        # descripción cita lo registrado, no la condición de la regla (§1.7).
        removal_kinds = sorted({t for _, p in parsed for t in p.removals})
        added_kinds = sorted({t for _, p in parsed for t in p.changes} - set(removal_kinds))
        who = actor or "desconocido"
        where = computer or "n/d"
        span = _when(burst[0].timestamp, burst[-1].timestamp)
        extra = dict(computer=computer, changes=len(burst), removed=removed,
                     removed_subcategories=removed_subs, added_subcategories=added_subs,
                     correlated_clears=[c.record_id for c in related],
                     nearby_clears=[x.record_id for x in related
                                    if abs(x.timestamp - burst[0].timestamp)
                                    <= window])
        # Soporte = solo los 4719 del grupo; los vaciados se citan como contexto.
        if not removed:
            desc = (f"'{who}' amplió la política de auditoría de '{where}' {span}: "
                    f"{plural(len(burst), 'evento')} 4719, todos con adición de auditoría "
                    f"({lista_legible(added_kinds, vacio='sin código')}) en "
                    f"{plural(len(added_subs), 'subcategoría')}: "
                    f"{lista_legible(added_subs)}. Ningún cambio retira auditoría, por lo que no "
                    "reduce la visibilidad del registro.")
            if is_system_account(actor, include_anonymous=False):
                desc += (" La causa habitual es la reaplicación de una directiva de grupo (GPO) "
                         "por la cuenta de equipo; confirmar con la configuración de GPO.")
            return make_finding(
                "AD-002b", f"Política de auditoría ampliada en {computer or 'el equipo'}",
                desc, Severity.INFO, EventCategory.POLICY_CHANGE, burst, users=[actor],
                mitre="", recommendation="Contrastar los cambios con la GPO de auditoría "
                "vigente; no requiere acción si coinciden.", evidence=_4719_FIELDS, **extra)

        desc = (f"'{who}' retiró auditoría en '{where}' {span}: "
                f"{plural(removed, 'evento')} 4719 con {lista_legible(removal_kinds)} en "
                f"{plural(len(removed_subs), 'subcategoría')}: {lista_legible(removed_subs)}.")
        if added_subs:
            desc += (f" En la misma ráfaga se añadió auditoría en "
                     f"{plural(len(added_subs), 'subcategoría')}: {lista_legible(added_subs)}.")
        desc += (" Retirar subcategorías de auditoría impide registrar la actividad posterior "
                 "en ellas.")
        if related:
            near = min(related, key=lambda c: abs(c.timestamp - burst[0].timestamp))
            delta = near.timestamp - burst[0].timestamp
            when = "después" if delta >= timedelta(0) else "antes"
            desc += (f" Correlación temporal (contexto, no forma parte del soporte): en el mismo "
                     f"equipo "
                     f"{plural_word(len(related), 'consta', 'constan')} "
                     f"{plural(len(related), 'vaciado')} del registro (1102/104); el más cercano "
                     f"(evento {near.event_id}, registro #{near.record_id}) ocurrió "
                     f"{_fmt(abs(delta))} {when}, el {near.timestamp:%Y-%m-%d %H:%M:%S} UTC.")
        return make_finding(
            "AD-002", f"Auditoría retirada en {computer or 'el equipo'}",
            desc, Severity.HIGH, EventCategory.ANTI_FORENSICS, burst, users=[actor],
            mitre="T1562.002 - Impair Defenses: Disable Windows Event Logging",
            recommendation="Comparar la política efectiva (auditpol /get /category:*) con "
            "la línea base, restaurarla y revisar la actividad del periodo sin auditar.",
            evidence=_4719_FIELDS,
            evidence_values={"Cambios": ", ".join(removal_kinds + added_kinds),
                             "Subcategorías con retirada": ", ".join(removed_subs)},
            **extra)


#: Atributos de AD cuyo valor es un descriptor de seguridad (SDDL), no probatorio en sí.
_SECURITY_DESCRIPTOR_ATTRS = frozenset({"ntsecuritydescriptor",
                                        "msds-allowedtoactonbehalfofotheridentity"})


def _directory_values(evs: Sequence[EvtxEvent]) -> str:
    """A″2: valor del 5136 para «Valores observados».

    Para un 5136 lo probatorio es el atributo modificado y la operación; un descriptor de
    seguridad se resume por su longitud («descriptor de seguridad de 25.431 caracteres»)
    y el SDDL íntegro queda en los eventos de soporte.
    """
    out = []
    for e in evs:
        value = e.get_field("AttributeValue").strip()
        if not value or value == "-":
            continue
        attr = e.get_field("AttributeLDAPDisplayName").strip().lower()
        if attr in _SECURITY_DESCRIPTOR_ATTRS or value.startswith(("O:", "D:")):
            value = f"descriptor de seguridad de {fmt_thousands(len(value))} caracteres"
        out.append(value)
    return ", ".join(dict.fromkeys(out))


class DirectoryAbuseDetector(Detector):
    """AD-003: modificación de objetos de AD (5136) y posible DCSync (4662)."""

    rule_id = "AD-003"
    name = "Objetos de Active Directory"

    def detect(self, ctx: DetectionContext) -> list[Finding]:
        findings = []
        changes: dict[tuple[str, str], list[EvtxEvent]] = defaultdict(list)
        for ev in ctx.timeline.filter(event_ids=[5136]):
            changes[(ev.get_field("ObjectDN") or "?", _actor_of(ev))].append(ev)
        for (obj, actor), evs in changes.items():
            attrs = sorted({e.get_field("AttributeLDAPDisplayName") for e in evs} - {""})
            # 0.1: la clase es un campo de esquema; su GUID se traduce también en el texto.
            cls = sorted({translate_schema_guids(e.get_field("ObjectClass").strip())
                          for e in evs} - {""})
            findings.append(make_finding(
                "AD-003", f"Objeto de Active Directory modificado: {obj}",
                f"'{actor or 'desconocido'}' realizó {plural(len(evs), 'modificación')} sobre el objeto "
                f"'{obj}'{' (' + lista_legible(cls) + ')' if cls else ''} "
                f"{_when(evs[0].timestamp, evs[-1].timestamp)}. Atributos modificados: "
                f"{lista_legible(attrs, vacio='n/d')}. Un cambio en un objeto de directorio puede dar "
                "persistencia o escalada en el dominio si afecta a su configuración de "
                "seguridad.",
                Severity.MEDIUM, EventCategory.ACCOUNT_MANAGEMENT, evs, users=[actor],
                mitre="T1484 - Domain or Tenant Policy Modification",
                recommendation="Validar los cambios con los administradores del dominio y "
                "comparar el objeto con su estado de referencia.",
                object_dn=obj, attributes=attrs, changes=len(evs),
                attribute_values=list(dict.fromkeys(
                    e.get_field("AttributeValue") for e in evs
                    if e.get_field("AttributeValue").strip() not in ("", "-"))),
                evidence=("ObjectDN", "ObjectClass", "AttributeLDAPDisplayName",
                          "OperationType", "SubjectUserName"),
                evidence_values={"AttributeValue": _directory_values(evs)}))

        dcsync: dict[str, list[EvtxEvent]] = defaultdict(list)
        for ev in ctx.timeline.filter(event_ids=[4662]):
            props = ev.get_field("Properties").lower()
            if not any(g in props for g in DCSYNC_GUIDS):
                continue
            user = ev.get_field("SubjectUserName").strip()
            if not user or user.endswith("$"):
                continue  # los DC replican con su cuenta de equipo
            dcsync[_actor_of(ev)].append(ev)
        for actor, evs in dcsync.items():
            guids = sorted({g for e in evs for g in DCSYNC_GUIDS
                            if g in e.get_field("Properties").lower()})
            rights = ", ".join(f"{schema_guid_name(g)} ({g})" for g in guids)
            findings.append(make_finding(
                "AD-003", f"Posible DCSync por {actor}",
                f"La cuenta '{actor}', que no es una cuenta de equipo de un controlador de "
                f"dominio, solicitó {plural(len(evs), 'vez')} derechos de replicación del directorio "
                f"({rights}) entre {evs[0].timestamp:%Y-%m-%d %H:%M:%S} y "
                f"{evs[-1].timestamp:%Y-%m-%d %H:%M:%S} UTC. Es el patrón de DCSync "
                "(Mimikatz lsadump::dcsync): obtención de los hashes de todas las cuentas del "
                "dominio, incluida krbtgt.",
                Severity.CRITICAL, EventCategory.PRIVILEGE, evs, users=[actor],
                ips=[e.source_ip for e in evs],
                mitre="T1003.006 - OS Credential Dumping: DCSync",
                recommendation="Retirar los permisos de replicación a la cuenta, restablecer dos "
                "veces la contraseña de krbtgt y rotar las credenciales privilegiadas.",
                guids=guids, dcsync=True,
                evidence=("SubjectUserName", "SubjectDomainName", "ObjectName",
                          "OperationType", "AccessMask"),
                evidence_values={"Derechos de replicación": rights}))
        return findings


#: Atributos de 4738/4742 que, con valor distinto de "-", indican qué se modificó.
ACCOUNT_CHANGE_FIELDS = (
    "SamAccountName", "DisplayName", "UserPrincipalName", "HomeDirectory", "ScriptPath",
    "ProfilePath", "UserWorkstations", "PasswordLastSet", "AccountExpires",
    "PrimaryGroupId", "AllowedToDelegateTo", "OldUacValue", "NewUacValue",
    "UserAccountControl", "SidHistory", "LogonHours", "DnsHostName",
    "ServicePrincipalNames",
)
_ANONYMOUS_SID = "S-1-5-7"


def _changed_attributes(ev: EvtxEvent) -> list[str]:
    """Atributos con valor registrado en un 4738/4742.

    ``OldUacValue``/``NewUacValue`` no cuentan por sí mismos: el cambio de
    UserAccountControl se reconoce solo cuando ambos valores difieren.
    """
    out = [f for f in ACCOUNT_CHANGE_FIELDS
           if f not in ("OldUacValue", "NewUacValue", "UserAccountControl")
           and ev.get_field(f).strip() not in ("", "-")]
    old, new = ev.get_field("OldUacValue").strip(), ev.get_field("NewUacValue").strip()
    uac = ev.get_field("UserAccountControl").strip()
    if (old and new and old.lower() != new.lower()) or (uac not in ("", "-") and not old):
        out.append("UserAccountControl")
    return out


def _account_change_severity(changed: Sequence[str], config: "DetectionConfig") -> Severity:
    """A′4: severidad de AC-004 según el atributo más sensible modificado.

    Conjuntos en ``DetectionConfig``: ``account_change_high_attrs`` → Alto,
    ``account_change_medium_attrs`` → Medio, solo ``account_change_info_attrs``
    (p. ej. PasswordLastSet) → Informativo; cualquier otro atributo → Bajo.
    """
    attrs = set(changed)
    if attrs & config.account_change_high_attrs:
        return Severity.HIGH
    if attrs & config.account_change_medium_attrs:
        return Severity.MEDIUM
    if not attrs or attrs <= config.account_change_info_attrs:
        return Severity.INFO
    return Severity.LOW


def _is_anonymous(ev: EvtxEvent) -> bool:
    return (ev.get_field("SubjectUserSid").strip().upper() == _ANONYMOUS_SID
            or bare(ev.get_field("SubjectUserName")) == "anonymous logon")


class ZerologonDetector(Detector):
    """AD-004: cuenta de equipo modificada por ANONYMOUS LOGON (CVE-2020-1472, Zerologon).

    Un 4742 cuyo Subject es ``S-1-5-7`` es el rastro del restablecimiento de la contraseña
    de la cuenta de equipo de un DC sin autenticar. Se refuerza con un 4624 de esa misma
    cuenta (``HOST$``) o un 5805 de NETLOGON en la ventana posterior; ambos pasan a ser
    registros probatorios del hallazgo.
    """

    rule_id = "AD-004"
    name = "Zerologon"

    def detect(self, ctx: DetectionContext) -> list[Finding]:
        findings = []
        logons = list(ctx.timeline.filter(event_ids=[4624]))
        netlogon = [e for e in ctx.timeline.filter(event_ids=[5805])
                    if "netlogon" in (e.provider or "").lower()]
        for ev in ctx.timeline.filter(event_ids=[4742]):
            if not _is_anonymous(ev):
                continue
            target = ev.get_field("TargetUserName").strip()
            window = ctx.config.zerologon_window
            end = ev.timestamp + window
            follow = [e for e in logons if ev.timestamp <= e.timestamp <= end
                      and e.computer.lower() == ev.computer.lower()
                      and bare(e.target_user) == bare(target)]
            follow += [e for e in netlogon if ev.timestamp - window <= e.timestamp <= end
                       and e.computer.lower() == ev.computer.lower()]
            # Los hechos se narran en orden cronológico estricto, incluido el 4742. El 5805 de
            # NETLOGON puede preceder al 4742 —la ventana lo busca también hacia atrás—, y en
            # ese caso la primera frase tiene que ser la suya: la hora que abre el relato es
            # la misma que ordena el hallazgo en la cronología (la del primer registro que lo
            # respalda), de modo que la ficha y la Sección 8 no se contradigan.
            def consta(e) -> str:
                if e.event_id != 4624:
                    return "error de NETLOGON 5805"
                return (f"inicio de sesión de '{target}' (4624, tipo "
                        f"{e.logon_type.value if e.logon_type else '?'}"
                        f"{', desde ' + e.source_ip if e.source_ip else ''})")

            frases = []
            for e in sorted([*follow, ev], key=lambda x: (x.timestamp, x.record_id)):
                cuando = (f"El {e.timestamp:%Y-%m-%d %H:%M:%S} UTC" if not frases
                          else f"A las {e.timestamp:%H:%M:%S} UTC")
                if e is ev:
                    frases.append(f"{cuando} la cuenta de equipo '{target}' de "
                                  f"'{ev.computer or 'n/d'}' fue modificada (4742) por "
                                  f"ANONYMOUS LOGON (SID {_ANONYMOUS_SID}).")
                else:
                    frases.append(f"{cuando} consta {consta(e)} (registro #{e.record_id}).")
            desc = (" ".join(frases) + " El 4742 es el rastro del restablecimiento no "
                    "autenticado de la contraseña de la cuenta de equipo de un controlador de "
                    "dominio (Zerologon, CVE-2020-1472).")
            findings.append(make_finding(
                "AD-004", f"Posible Zerologon sobre {target or 'la cuenta de equipo'}", desc,
                Severity.CRITICAL, EventCategory.PRIVILEGE, [ev, *follow],
                users=[target], ips=[e.source_ip for e in follow],
                mitre="T1068 - Exploitation for Privilege Escalation / "
                      "T1210 - Exploitation of Remote Services",
                recommendation="Verificar que el DC tenga aplicado el parche de agosto de 2020 "
                "(modo de aplicación de Netlogon seguro), restablecer la contraseña de la "
                "cuenta de equipo y revisar la replicación y las credenciales del dominio.",
                computer=ev.computer, target=target,
                corroborated=[e.record_id for e in follow],
                evidence=("SubjectUserSid", "SubjectUserName", "TargetUserName",
                          "TargetSid", "PasswordLastSet", "LogonType", "IpAddress"),
                evidence_values={"Corroboración": ", ".join(
                    f"{e.event_id} #{e.record_id}" for e in follow) or "sin 4624 ni 5805"}))
        return findings


class AccountChangeDetector(Detector):
    """AC-004: modificación de cuentas de usuario (4738) y de equipo (4742) por terceros.

    Agrupa por (actor, cuenta objetivo, equipo). No genera hallazgo cuando la cuenta se
    modifica a sí misma (p. ej. HOST$ rotando su contraseña) ni para el 4742 anónimo, que
    es AD-004.
    """

    rule_id = "AC-004"
    name = "Modificación de cuentas"

    def detect(self, ctx: DetectionContext) -> list[Finding]:
        groups: dict[tuple[str, str, str], list[EvtxEvent]] = defaultdict(list)
        for ev in ctx.timeline.filter(event_ids=[4738, 4742]):
            if ev.event_id == 4742 and _is_anonymous(ev):
                continue
            actor = _actor_of(ev)
            target = ev.target_user or ev.get_field("TargetSid")
            if not actor or bare(actor) == bare(target):
                continue
            groups[(actor, target, ev.computer)].append(ev)
        findings = []
        for (actor, target, computer), evs in sorted(groups.items()):
            changed = sorted({f for e in evs for f in _changed_attributes(e)})
            severity = _account_change_severity(changed, ctx.config)
            kind = ("de equipo" if all(e.event_id == 4742 for e in evs) else
                    "de usuario" if all(e.event_id == 4738 for e in evs) else "")
            ids = lista_legible(str(i) for i in sorted({e.event_id for e in evs}))
            noun = f"cuenta {kind}" if kind else "cuenta"
            findings.append(make_finding(
                "AC-004", f"{capitalize_first(noun)} modificada: {target}",
                f"'{actor}' modificó la {noun} '{target}' en "
                f"'{computer or 'n/d'}' {plural(len(evs), 'vez')} (evento {ids}) "
                f"{_when(evs[0].timestamp, evs[-1].timestamp)}. Atributos con valor "
                f"registrado: {lista_legible(changed, vacio='ninguno distinto de «-»')}.",
                severity, EventCategory.ACCOUNT_MANAGEMENT, evs, users=[target, actor],
                mitre="T1098 - Account Manipulation",
                recommendation="Confirmar con el área responsable que los cambios estaban "
                "autorizados y revisar el estado actual de la cuenta.",
                actor=actor, target=target, computer=computer, changes=len(evs),
                changed_attributes=changed,
                evidence=("SubjectUserName", "TargetUserName", "TargetSid",
                          *ACCOUNT_CHANGE_FIELDS)))
        return findings


# ---------------------------------------------------------------------------
# Fuentes externas: Microsoft Defender y Sysmon (§1.6)
# ---------------------------------------------------------------------------

_DEFENDER_SEVERITY = {"severe": Severity.CRITICAL, "high": Severity.HIGH,
                      "moderate": Severity.MEDIUM, "medium": Severity.MEDIUM,
                      "low": Severity.LOW}


def _defender_field(ev: EvtxEvent, *names: str) -> str:
    for n in names:
        v = ev.get_field(n).strip()
        if v and v != "-":
            return v
    return ""


class SidHistoryDetector(Detector):
    """AC-005: historial de SID añadido (4765) o intento fallido (4766).

    Escribir SIDHistory da a la cuenta destino los permisos del SID origen sin pertenecer
    a sus grupos: es la vía clásica de suplantación por historial de SID. 4765 → Alto, o
    Crítico si el SID añadido es privilegiado (Administradores, Admins. del dominio, RID
    500/512/518/519); 4766 → Medio.
    """

    rule_id = "AC-005"
    name = "Historial de SID"

    def detect(self, ctx: DetectionContext) -> list[Finding]:
        findings = []
        for ev in ctx.timeline.filter(event_ids=[4765, 4766]):
            account, named = account_label(ev, target_account(ev))
            source_sid = ev.get_field("SourceSid").strip()
            source = ev.get_field("SourceUserName").strip() or ctx.resolver.resolve(source_sid)
            actor = _actor_of(ev) or "desconocido"
            privileged = is_privileged_group(source.split("\\")[-1], source_sid) or (
                source_sid.upper().startswith("S-1-5-21-")
                and source_sid.rsplit("-", 1)[-1] in ("500", "512", "518", "519"))
            added = ev.event_id == 4765
            severity = (Severity.CRITICAL if privileged else Severity.HIGH) if added \
                else Severity.MEDIUM
            what = "añadió" if added else "intentó sin éxito añadir"
            sid_list = ev.get_field("SidList").strip()
            findings.append(make_finding(
                "AC-005",
                (f"Historial de SID añadido a {account}" if added
                 else f"Intento fallido de añadir historial de SID a {account}") if named else
                ("Historial de SID añadido a una cuenta sin nombre registrado" if added
                 else "Intento fallido de añadir historial de SID a una cuenta sin nombre "
                 "registrado"),
                f"'{actor}' {what} al historial de SID de "
                f"{account_obj(account, named)}"
                f"{' (SID ' + ev.get_field('TargetSid') + ')' if named and ev.get_field('TargetSid') else ''}"
                f" el SID de '{source or 'n/d'}' ({source_sid or 'n/d'}) el "
                f"{ev.timestamp:%Y-%m-%d %H:%M:%S} UTC en '{ev.computer or 'n/d'}'. "
                + ("La cuenta hereda los permisos de ese SID sin pertenecer a sus grupos"
                   + (", que es un grupo o cuenta privilegiada." if privileged else ".")
                   if added else
                   "El intento fue rechazado, pero indica la preparación de una suplantación "
                   "por historial de SID."),
                severity, EventCategory.ACCOUNT_MANAGEMENT, [ev],
                users=[account, actor] if named else [actor],
                mitre="T1134.005 - Access Token Manipulation: SID-History Injection",
                recommendation="Retirar el SID del atributo SIDHistory de la cuenta, revisar "
                "quién tiene derechos de migración (DsAddSidHistory) y la actividad posterior "
                "de la cuenta.",
                account=account, added_sid=source_sid, source_account=source,
                privileged_source=privileged, succeeded=added,
                evidence=("TargetUserName", "TargetDomainName", "TargetSid", "SourceUserName",
                          "SourceSid", "SubjectUserName", "SubjectDomainName"),
                evidence_values={"SidList": sid_list if sid_list not in ("", "-") else ""}))
        return findings


#: Prefijos de recurso que Defender antepone a la ruta (``file:_C:\\x.exe``).
_DEFENDER_PREFIX = re.compile(r"^(?:file|containerfile|process|webfile|amsi|regkey|"
                              r"behavior|startup):_", re.IGNORECASE)


def defender_clean_path(path: str) -> str:
    """A′5: quita los prefijos de recurso de Defender de cada ruta (separadas por «;»)."""
    parts = [_DEFENDER_PREFIX.sub("", p.strip()) for p in (path or "").split(";")]
    return "; ".join(dict.fromkeys(p for p in parts if p))


def _is_defender(ev: EvtxEvent) -> bool:
    """Proveedor y canal se comparan por separado (no concatenados)."""
    provider = (ev.provider or "").lower()
    channel = (ev.channel or "").lower()
    return "windows defender" in provider or "windows defender" in channel


class DefenderDetectionDetector(Detector):
    """MW-001: detecciones de Microsoft Defender (1116) y acciones aplicadas (1117)."""

    rule_id = "MW-001"
    name = "Malware detectado"

    def detect(self, ctx: DetectionContext) -> list[Finding]:
        groups: dict[tuple[str, str, str], list[EvtxEvent]] = defaultdict(list)
        for ev in ctx.timeline.filter(event_ids=[1116, 1117]):
            if not _is_defender(ev):
                continue
            threat = _defender_field(ev, "Threat Name", "ThreatName") or "amenaza sin nombre"
            path = defender_clean_path(_defender_field(ev, "Path"))
            groups[(ev.computer, threat, path)].append(ev)
        findings = []
        for (computer, threat, path), evs in sorted(groups.items()):
            sev_names = sorted({_defender_field(e, "Severity Name", "SeverityName")
                                for e in evs} - {""})
            severity = max((_DEFENDER_SEVERITY.get(s.lower(), Severity.HIGH) for s in sev_names),
                           default=Severity.HIGH)
            actions = sorted({_defender_field(e, "Action Name", "ActionName")
                              for e in evs if e.event_id == 1117} - {""})
            user = next((_defender_field(e, "Detection User") for e in evs
                         if _defender_field(e, "Detection User")), "")
            desc = (f"Microsoft Defender detectó '{threat}' en '{computer or 'n/d'}'"
                    f"{' en la ruta ' + path if path else ''} "
                    f"{_when(evs[0].timestamp, evs[-1].timestamp)}"
                    f"{' (severidad ' + lista_legible(sev_names) + ')' if sev_names else ''}.")
            desc += (f" Acción aplicada: {lista_legible(actions)}." if actions else
                     " No consta en estos registros un 1117 con la acción aplicada.")
            if user:   # lote de cierre B2 (1.b): contexto, no actor ni cuenta afectada
                desc += f" Contexto de la detección: {user}."
            findings.append(make_finding(
                "MW-001", f"Malware detectado: {threat}", desc, severity,
                EventCategory.MALWARE, evs,
                recommendation="Confirmar que la amenaza quedó contenida, obtener el archivo "
                "en cuarentena para análisis y revisar cómo llegó al equipo.",
                threat=threat, path=path, actions=actions, computer=computer,
                evidence=("Threat Name", "Severity Name", "Category Name",
                          "Action Name", "Detection User", "Process Name"),
                evidence_values={"Path": path}))
        return findings


#: Herramientas de ataque por nombre de binario o línea de comandos.
def _tools(*pairs: tuple[str, str]) -> tuple[tuple[str, "re.Pattern[str]"], ...]:
    return tuple((name, re.compile(rx, re.IGNORECASE)) for name, rx in pairs)


#: Herramientas de ataque: (tipo, ((nombre canónico, patrón), ...), severidad, MITRE).
#: A″4: el título usa el nombre canónico; la línea de comandos queda en los valores
#: observados (``CommandLine``).
ATTACK_TOOLS: tuple[tuple[str, tuple[tuple[str, "re.Pattern[str]"], ...], Severity, str],
                    ...] = (
    ("volcado de credenciales", _tools(
        ("mimikatz", r"mimikatz|sekurlsa::|lsadump::"), ("kekeo", r"kekeo"),
        ("KeeFarce", r"keefarce"), ("rdrleakdiag", r"rdrleakdiag"),
        ("MalSeclogon", r"malseclogon"), ("SafetyKatz", r"safetykatz"),
        ("pypykatz", r"pypykatz"), ("nanodump", r"nanodump"), ("LaZagne", r"lazagne"),
        ("Rubeus", r"rubeus"), ("gsecdump", r"gsecdump"), ("pwdump", r"pwdump"),
        ("WCE", r"wce\.exe"), ("comsvcs MiniDump", r"comsvcs(\.dll)?[^\n]*minidump"),
        ("procdump", r"procdump[^\n]*lsass")),
     Severity.CRITICAL, "T1003 - OS Credential Dumping"),
    ("ejecución remota", _tools(
        ("PsExec", r"psexe(c|svc)"), ("PAExec", r"paexec"), ("RemCom", r"remcom"),
        ("CSExec", r"csexec")),
     Severity.HIGH, "T1569.002 - Service Execution"),
)
#: Procesos del sistema que acceden legítimamente a LSASS.
_LSASS_READERS = re.compile(r"\\(wininit|csrss|lsm|svchost|services|msmpeng|wmiprvse|"
                            r"taskmgr|mrt|vmtoolsd)\.exe$", re.IGNORECASE)


class AttackToolDetector(Detector):
    """TL-001: herramientas de ataque ejecutadas (Sysmon 1, 4688) y acceso a LSASS (Sysmon 10)."""

    rule_id = "TL-001"
    name = "Herramientas de ataque"

    def detect(self, ctx: DetectionContext) -> list[Finding]:
        hits: dict[tuple[str, str, str], list[EvtxEvent]] = defaultdict(list)
        matched: dict[tuple[str, str, str], set[str]] = defaultdict(set)
        for ev in ctx.timeline:
            text = self._process_text(ev)
            if not text:
                continue
            hit = next(((kind, name, m) for kind, tools, _sev, _mitre in ATTACK_TOOLS
                        for name, rx in tools for m in (rx.search(text),) if m), None)
            if hit is not None:
                kind, name, m = hit
                key = (ev.computer, kind, name)
                hits[key].append(ev)
                matched[key].add(m.group(0))
        findings = []
        for (computer, kind, tool), evs in sorted(hits.items()):
            _, _, sev, mitre = next(t for t in ATTACK_TOOLS if t[0] == kind)
            images = sorted({self._image(e) for e in evs} - {""})
            users = sorted({e.get_field("User") or _actor_of(e) for e in evs} - {""})
            findings.append(make_finding(
                "TL-001", f"Herramienta de {kind} ejecutada: {tool}",
                f"{plural(len(evs), 'registro')} de creación de procesos en "
                f"'{computer or 'n/d'}' "
                f"{_when(evs[0].timestamp, evs[-1].timestamp)} "
                f"{plural_word(len(evs), 'contiene', 'contienen')} "
                f"'{lista_legible(sorted(matched[(computer, kind, tool)]))}' "
                f"(proceso: {lista_legible(images, vacio='n/d')}), firma de {tool}, herramienta "
                f"de {kind}.",
                sev, EventCategory.EXECUTION, evs, users=users, mitre=mitre,
                recommendation="Aislar el equipo, preservar la memoria si es posible y rotar "
                "las credenciales de las cuentas con sesión en él.",
                tool=tool, kind=kind, computer=computer,
                evidence=("Image", "CommandLine", "ParentImage", "User", "NewProcessName",
                          "ParentProcessName", "OriginalFileName", "Hashes")))
        findings.extend(self._lsass_access(ctx))
        return findings

    @staticmethod
    def _sysmon(ev: EvtxEvent) -> bool:
        # Proveedor y canal por separado, como en Defender (menor de R5-A).
        return "sysmon" in (ev.provider or "").lower() or "sysmon" in (ev.channel or "").lower()

    def _process_text(self, ev: EvtxEvent) -> str:
        if ev.event_id == 1 and self._sysmon(ev):
            return " ".join(ev.get_field(f) for f in ("Image", "OriginalFileName",
                                                      "CommandLine"))
        if ev.event_id == 4688 and not self._sysmon(ev):
            return f"{ev.get_field('NewProcessName')} {ev.get_field('CommandLine')}"
        return ""

    @staticmethod
    def _image(ev: EvtxEvent) -> str:
        return ev.get_field("Image") or ev.get_field("NewProcessName")

    def _lsass_access(self, ctx: DetectionContext) -> list[Finding]:
        """A′3: el criterio es la máscara GrantedAccess (lectura de memoria), no el proceso.

        Sin PROCESS_VM_READ (``lsass_required_access``) no hay hallazgo, venga de donde
        venga: ``0x1000`` (PROCESS_QUERY_LIMITED_INFORMATION) es ruido constante de EDR y
        antivirus. Un proceso del sistema con VM_READ baja a Medio, con nota explícita.

        Limitación conocida: un acceso con ``PROCESS_VM_OPERATION | PROCESS_VM_WRITE``
        (0x0008 | 0x0020) sin VM_READ corresponde a inyección de código en lsass, no a
        lectura; es poco frecuente y esta regla no lo cubre.
        """
        need = ctx.config.lsass_required_access
        groups: dict[tuple[str, str, bool], list[EvtxEvent]] = defaultdict(list)
        for ev in ctx.timeline.filter(event_ids=[10]):
            if not self._sysmon(ev):
                continue
            target = ev.get_field("TargetImage")
            source = ev.get_field("SourceImage")
            mask = _access_mask(ev.get_field("GrantedAccess"))
            if not target.lower().endswith("\\lsass.exe") or mask is None or not mask & need:
                continue
            groups[(ev.computer, source, bool(_LSASS_READERS.search(source)))].append(ev)
        findings = []
        for (computer, source, system), evs in sorted(groups.items()):
            masks = list(dict.fromkeys(e.get_field("GrantedAccess") for e in evs))
            rights = sorted({r for m in masks for r in _access_rights(_access_mask(m))})
            desc = (f"'{source or 'proceso desconocido'}' abrió lsass.exe en "
                    f"'{computer or 'n/d'}' {plural(len(evs), 'vez')} "
                    f"{_when(evs[0].timestamp, evs[-1].timestamp)} con GrantedAccess "
                    f"{lista_legible(masks)} ({lista_legible(rights)}), que permite leer la memoria "
                    "del proceso: es el paso previo a extraer credenciales.")
            if system:
                desc += (" El proceso de origen es un componente del sistema; puede tratarse "
                         "de una lectura legítima y debe confirmarse con su ruta y su firma.")
            findings.append(make_finding(
                "TL-001", f"Acceso a la memoria de LSASS por {display_name(source) or 'proceso'}",
                desc, Severity.MEDIUM if system else Severity.CRITICAL,
                EventCategory.EXECUTION, evs,
                users=[e.get_field("SourceUser") or e.get_field("User") for e in evs],
                mitre="T1003.001 - OS Credential Dumping: LSASS Memory",
                recommendation="Aislar el equipo y rotar las credenciales de las cuentas con "
                "sesión en él.", tool=display_name(source), kind="acceso a LSASS",
                computer=computer, system_process=system,
                evidence=("SourceImage", "TargetImage", "GrantedAccess", "CallTrace",
                          "SourceUser"),
                evidence_values={"Derechos concedidos": ", ".join(rights)}))
        return findings


#: Derechos de acceso a proceso (máscara GrantedAccess de Sysmon 10).
_PROCESS_RIGHTS = (
    (0x0001, "PROCESS_TERMINATE"), (0x0002, "PROCESS_CREATE_THREAD"),
    (0x0008, "PROCESS_VM_OPERATION"), (0x0010, "PROCESS_VM_READ"),
    (0x0020, "PROCESS_VM_WRITE"), (0x0040, "PROCESS_DUP_HANDLE"),
    (0x0400, "PROCESS_QUERY_INFORMATION"), (0x0800, "PROCESS_SUSPEND_RESUME"),
    (0x1000, "PROCESS_QUERY_LIMITED_INFORMATION"), (0x1F0FFF, "PROCESS_ALL_ACCESS"),
)


def _access_mask(value: str) -> Optional[int]:
    try:
        return int((value or "").strip(), 16)
    except ValueError:
        return None


def _access_rights(mask: Optional[int]) -> list[str]:
    if mask is None:
        return []
    if mask & 0x1F0FFF == 0x1F0FFF:
        return ["PROCESS_ALL_ACCESS"]
    return [name for bit, name in _PROCESS_RIGHTS if bit != 0x1F0FFF and mask & bit]


DEFAULT_DETECTORS: tuple[Callable[[], Detector], ...] = (
    BruteForceDetector, PasswordSprayDetector, KerberoastDetector, AsRepRoastDetector,
    RemoteLogonDetector,
    ExplicitCredentialsDetector, LogClearedDetector, LogGapDetector,
    SystemTimeChangeDetector,
    ServiceInstallDetector, RegistryPersistenceDetector,
    ScheduledTaskUpdateDetector, ScheduledTaskCreateDetector,
    PrivilegedGroupDetector, AccountLifecycleDetector,
    OffHoursLogonDetector, RenamedAccountDetector, DsrmPasswordDetector,
    AuditPolicyChangeDetector, DirectoryAbuseDetector, ZerologonDetector,
    AccountChangeDetector, SidHistoryDetector, DefenderDetectionDetector,
    AttackToolDetector,
)


def run_detectors(ctx: DetectionContext,
                  detectors: Optional[Iterable[Detector]] = None) -> list[Finding]:
    """Ejecuta los detectores y devuelve los hallazgos ordenados (severidad desc, tiempo)."""
    detectors = list(detectors) if detectors is not None else [d() for d in DEFAULT_DETECTORS]
    findings: list[Finding] = []
    for det in detectors:
        findings.extend(det.detect(ctx))
    findings = deduplicate_findings(findings, ctx)
    findings.sort(key=lambda f: (-int(f.severity), f.first_seen, f.rule_id))
    return findings


#: Campos de evidencia que identifican la cuenta objetivo de un hallazgo (2.4).
_DEDUP_TARGET_FIELDS = ("TargetSid", "TargetUserSid", "TargetUserName", "TargetDomainName",
                        "MemberSid", "MemberName")


def finding_key(f: Finding) -> tuple:
    """Clave de deduplicación (2.4), sin la ventana: regla completa (AD-002 ≠ AD-002b),
    subtipo (estado o tipo declarado por la regla; si no, el título, que lo incluye),
    equipo(s) y cuenta(s) afectada(s)."""
    subtype = f.extra.get("subtype") or f.extra.get("state") or f.title
    computers = tuple(f.extra.get("computers") or [f.extra.get("computer", "")])
    # Cuenta objetivo: SID y nombre registrados en la evidencia del hallazgo (affected_users
    # puede incluir al actor); si la regla no los cita, las cuentas afectadas y, en último
    # término, la descripción: dos hechos sobre cuentas distintas nunca se fusionan.
    target = tuple(f.evidence_fields.get(k, "").lower() for k in _DEDUP_TARGET_FIELDS)
    accounts = (target if any(target) else
                tuple(sorted(u.lower() for u in f.affected_users))
                or (f"descripción:{f.description}",))
    return (f.rule_id, str(subtype), tuple(c.lower() for c in computers), accounts)


def _support_keys(f: Finding, ctx: DetectionContext) -> set[tuple[str, int]]:
    keys = f.extra.get("support_keys")
    if keys:
        return {(k, int(r)) for k, r in keys}
    ids, sources = set(f.record_ids), set(f.extra.get("sources", []))
    return {(evidence_key(e.source_file), e.record_id) for e in ctx.timeline
            if e.record_id in ids and (not sources or evidence_key(e.source_file) in sources)}


def deduplicate_findings(findings: Sequence[Finding], ctx: DetectionContext) -> list[Finding]:
    """Fusiona los hallazgos que describen el mismo hecho (2.4).

    Misma :func:`finding_key` y separación temporal dentro de
    ``config.finding_dedup_window``: un hallazgo con todos los eventos de soporte (p. ej.
    el mismo registro en dos copias del archivo da ``event_count`` 2).
    """
    window = ctx.config.finding_dedup_window
    groups: dict[tuple, list[list[Finding]]] = defaultdict(list)
    for f in sorted(findings, key=lambda x: x.first_seen):
        runs = groups[finding_key(f)]
        if runs and f.first_seen - max(x.last_seen for x in runs[-1]) <= window:
            runs[-1].append(f)
        else:
            runs.append([f])
    out: list[Finding] = []
    for runs in groups.values():
        for run in runs:
            out.append(run[0] if len(run) == 1 else _merge_findings(run, ctx))
    return out


def _merge_findings(run: list[Finding], ctx: DetectionContext) -> Finding:
    base = run[0]
    keys = sorted(set().union(*(_support_keys(f, ctx) for f in run)))
    # Lote de cierre B2 (5): todo lo que describe el hecho se une; solo se hereda del
    # primero lo que la clave garantiza igual (regla, título, categoría, MITRE, texto de
    # la recomendación) y la descripción, que cita lo común.
    # Cierre de B2 (0.2): por clave, una lista ordenada de valores completos (el de
    # evidence_full si el hallazgo lo recortó), sin partir por comas; se une y se recorta
    # una sola vez al final.
    observed: dict[str, list[str]] = {}
    for f in run:
        full_values = f.extra.get("evidence_full", {})
        for k, v in f.evidence_fields.items():
            value = full_values.get(k, v)
            values = observed.setdefault(k, [])
            if value not in values:
                values.append(value)
    evidence: dict[str, str] = {}
    full: dict[str, str] = {}
    for k, values in observed.items():
        # EventID es una lista de números que la propia regla genera: se une como conjunto
        # ordenado (dos hallazgos «4720» y «4720, 4722» dan «4720, 4722»). Lo que no sea un
        # número se conserva tal cual en vez de reventar: un valor recortado o una regla que
        # escriba otra cosa no pueden tumbar la generación del informe.
        if k == "EventID":
            parts = [x.strip() for v in values for x in v.split(",") if x.strip()]
            numbers = sorted({int(x) for x in parts if x.isdigit()})
            joined = ", ".join([*(str(i) for i in numbers),
                                *dict.fromkeys(x for x in parts if not x.isdigit())])
        else:
            joined = ", ".join(values)
        evidence[k] = clip_value(joined)
        if evidence[k] != joined:
            full[k] = joined
    names = sorted({n for f in run for n in f.extra.get("source_names", ())})
    extra = {**base.extra,
             "sources": sorted({k for k, _ in keys}),
             "source_names": names,
             "computers": sorted({c for f in run for c in f.extra.get("computers", ())}),
             "support_keys": [list(k) for k in keys],
             "merged_findings": len(run)}
    extra.pop("evidence_full", None)
    if full:
        extra["evidence_full"] = full
    desc = base.description
    if len(names) > 1:
        desc += (f" El mismo hecho consta en {plural(len(names), 'archivo')} "
                 f"({lista_legible(names, 4, cosa='archivo')}); se informa una sola vez.")
    else:
        desc += f" Agrupa {plural(len(keys), 'evento')} del mismo hecho."
    return Finding(
        rule_id=base.rule_id, title=base.title, description=desc, severity=max(
            f.severity for f in run), category=base.category,
        first_seen=min(f.first_seen for f in run), last_seen=max(f.last_seen for f in run),
        record_ids=sorted(r for _, r in keys),
        affected_users=list(dict.fromkeys(u for f in run for u in f.affected_users)),
        source_ips=sorted({i for f in run for i in f.source_ips}),
        mitre_attack=base.mitre_attack, recommendation=base.recommendation, extra=extra,
        evidence_fields=evidence)
