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
LM-001      Accesos RDP (4624 tipo 10)                              T1021.001
LM-002      Accesos de red (4624 tipo 3) y posible Pass-the-Hash    T1021 / T1550.002
LM-003      Credenciales explícitas (4648) hacia otros equipos      T1021
AF-001      Borrado de registros (1102 / 104)                       T1070.001
AF-002      Saltos en EventRecordID (borrado o export. filtrada)    T1070
AF-003      Periodos prolongados sin eventos                        -
PE-001      Servicio sospechoso instalado (4697 / 7045)             T1543.003 / T1569.002
PE-002      Servicios instalados (inventario)                       T1543.003
PE-003      Tarea programada actualizada (4702)                     T1053.005
PR-001      Alta en grupo privilegiado (4728 / 4732)                T1098
AC-001      Cuenta creada (4720) / cuenta puerta trasera            T1136.001
AC-002      Cuenta eliminada (4726) / cuenta temporal               T1531
AC-003      Habilitación o reset de contraseña por terceros         T1098
AN-001      Inicios de sesión fuera de horario laboral              T1078
AN-002      Cuenta renombrada (un SID con varios nombres)           T1036
AD-001      Cambio de la contraseña DSRM de un DC (4794)            T1098
AD-002      Política de auditoría modificada (4719)                 T1562.002
AD-003      Objetos de AD modificados (5136) / DCSync (4662)        T1484 / T1003.006
=========== ======================================================= ===========
"""

from __future__ import annotations

import ipaddress
from abc import ABC, abstractmethod
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Callable, Iterable, Optional, Sequence

from ..core.interpretation import (
    is_privileged_group,
    is_suspicious_service,
    is_system_account,
    service_path,
)
from ..core.models import EventCategory, EvtxEvent, Finding, LogonType, Severity
from .sid_resolver import SidResolver
from .timeline import TimeGap, Timeline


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

    def to_dict(self) -> dict:
        def fmt(v):
            if isinstance(v, timedelta):
                return f"{int(v.total_seconds() // 60)} min"
            if isinstance(v, frozenset):
                return sorted(v)
            return v
        return {k: fmt(v) for k, v in self.__dict__.items()}


@dataclass
class DetectionContext:
    timeline: Timeline
    resolver: SidResolver
    config: DetectionConfig = field(default_factory=DetectionConfig)
    complete: bool = True   # la timeline contiene TODOS los registros (no filtrada)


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
                 recommendation: str = "", **extra) -> Finding:
    events = sorted(events, key=lambda e: (e.timestamp, e.record_id))
    return Finding(
        rule_id=rule_id, title=title, description=description, severity=severity,
        category=category, first_seen=events[0].timestamp, last_seen=events[-1].timestamp,
        record_ids=[e.record_id for e in events],
        affected_users=sorted({u for u in users if u}),
        source_ips=sorted({i for i in ips if i}),
        mitre_attack=mitre, recommendation=recommendation,
        extra={"sources": sorted({e.source_file for e in events if e.source_file}), **extra},
    )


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


def _fmt(td: timedelta) -> str:
    minutes = int(td.total_seconds() // 60)
    return f"{minutes} min" if minutes < 120 else f"{minutes / 60:.1f} h"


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
                        f"{_fmt(cfg.brute_force_window)}). Motivos: {', '.join(reasons) or 'n/d'}.")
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
                        attempts=len(burst), peak=peak, success_record=success.record_id))
                else:
                    findings.append(make_finding(
                        "BF-001", f"Fuerza bruta contra la cuenta {account}", desc,
                        Severity.HIGH, EventCategory.AUTHENTICATION, burst,
                        users=[account], ips=ips, mitre="T1110.001 - Password Guessing",
                        recommendation="Verificar la política de bloqueo de cuentas y "
                        "bloquear la IP de origen.", attempts=len(burst), peak=peak))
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
        for ev in ctx.timeline.filter(event_ids=[4625]):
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
                extra = (f" Después hubo {len(hits)} inicio(s) de sesión exitoso(s) desde el mismo "
                         f"origen para: {', '.join(sorted({h.target_user for h in hits}))}."
                         if hits else "")
                findings.append(make_finding(
                    "BF-002", f"Password spraying desde {origin}",
                    f"El origen {origin} falló la autenticación contra {len(accounts)} cuentas "
                    f"distintas ({len(burst)} intentos) entre {burst[0].timestamp:%Y-%m-%d %H:%M} "
                    f"y {burst[-1].timestamp:%H:%M} UTC.{extra}",
                    severity, EventCategory.AUTHENTICATION, [*burst, *hits],
                    users=accounts, ips=[origin] if "." in origin or ":" in origin else [],
                    mitre="T1110.003 - Password Spraying",
                    recommendation="Bloquear el origen, forzar cambio de contraseña en las cuentas "
                    "objetivo y habilitar MFA.", accounts=len(accounts), attempts=len(burst)))
        return findings


class RemoteLogonDetector(Detector):
    """LM-001 / LM-002: accesos remotos (RDP, red) y posible Pass-the-Hash."""

    rule_id = "LM-001"
    name = "Accesos remotos"

    def detect(self, ctx: DetectionContext) -> list[Finding]:
        rdp: dict[tuple[str, str], list[EvtxEvent]] = defaultdict(list)
        net: dict[tuple[str, str], list[EvtxEvent]] = defaultdict(list)
        pth: list[EvtxEvent] = []
        for ev in ctx.timeline.filter(event_ids=[4624]):
            user = ev.target_user
            if not user or is_system_account(user) or bare(user) == "anonymous logon":
                continue
            lt = ev.logon_type
            if lt is LogonType.REMOTE_INTERACTIVE:
                rdp[(user, ev.source_ip)].append(ev)
            elif lt is LogonType.NEW_CREDENTIALS and \
                    ev.get_field("LogonProcessName").strip().lower() == "seclogo":
                pth.append(ev)
            elif lt is LogonType.NETWORK and ev.source_ip:
                net[(user, ev.source_ip)].append(ev)
                if (ev.get_field("AuthenticationPackageName").upper() == "NTLM"
                        and ev.get_field("KeyLength") == "0"
                        and ev.get_field("LogonProcessName").strip().lower() == "ntlmssp"):
                    pth.append(ev)

        findings = []
        for (user, ip), evs in rdp.items():
            external = is_external_ip(ip)
            findings.append(make_finding(
                "LM-001", f"Acceso RDP de {user}" + (f" desde {ip}" if ip else ""),
                f"{len(evs)} inicio(s) de sesión por Escritorio Remoto (tipo 10) de '{user}'"
                f"{' desde la IP PÚBLICA ' + ip if external else (' desde ' + ip if ip else '')} "
                f"entre {evs[0].timestamp:%Y-%m-%d %H:%M} y {evs[-1].timestamp:%Y-%m-%d %H:%M} UTC.",
                Severity.HIGH if external else Severity.MEDIUM, EventCategory.LATERAL_MOVEMENT,
                evs, users=[user], ips=[ip], mitre="T1021.001 - Remote Desktop Protocol",
                recommendation="Confirmar con el usuario que el acceso remoto fue legítimo y "
                "restringir RDP a una VPN o lista de IPs.", logons=len(evs), external=external))
        for (user, ip), evs in net.items():
            external = is_external_ip(ip)
            findings.append(make_finding(
                "LM-002", f"Accesos de red de {user} desde {ip}",
                f"{len(evs)} inicio(s) de sesión de red (tipo 3: SMB, recursos compartidos, "
                f"WMI/PsExec) de '{user}' desde {ip}.",
                Severity.MEDIUM if external else Severity.LOW, EventCategory.LATERAL_MOVEMENT,
                evs, users=[user], ips=[ip], mitre="T1021.002 - SMB/Windows Admin Shares",
                recommendation="Verificar que el equipo de origen esté autorizado a acceder.",
                logons=len(evs)))
        if pth:
            findings.append(make_finding(
                "LM-002", "Posible Pass-the-Hash",
                f"{len(pth)} inicio(s) de sesión con patrón de Pass-the-Hash: tipo 9 con proceso "
                "'seclogo' (sekurlsa::pth) o tipo 3 NTLM con KeyLength 0.",
                Severity.HIGH, EventCategory.LATERAL_MOVEMENT, pth,
                users=[e.target_user for e in pth], ips=[e.source_ip for e in pth],
                mitre="T1550.002 - Pass the Hash",
                recommendation="Revisar el equipo de origen en busca de herramientas de volcado "
                "de credenciales y rotar las contraseñas de las cuentas implicadas."))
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
                f"'{subject}' usó {len(evs)} vez/veces las credenciales de '{target}'"
                f"{' para conectarse a ' + server if remote else ' en el equipo local (RunAs)'}. "
                f"Procesos: {', '.join(procs) or 'n/d'}.",
                Severity.HIGH if remote else Severity.MEDIUM, EventCategory.LATERAL_MOVEMENT,
                evs, users=[subject, target], ips=[e.source_ip for e in evs],
                mitre="T1021 - Remote Services" if remote else "T1134 - Access Token Manipulation",
                recommendation="Validar si el uso de credenciales alternativas estaba autorizado.",
                target_server=server))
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
                log=log))
        return findings


class LogGapDetector(Detector):
    """AF-002 / AF-003: discontinuidades en el registro.

    Ambas reglas describen propiedades del archivo, no acciones de una cuenta, por lo que
    no atribuyen usuarios (``affected_users`` vacío; el informe muestra "No aplicable").
    """

    rule_id = "AF-002"
    name = "Discontinuidades"

    def detect(self, ctx: DetectionContext) -> list[Finding]:
        findings = []
        if ctx.complete:
            by_file: dict[str, list[EvtxEvent]] = defaultdict(list)
            for ev in ctx.timeline:
                by_file[ev.source_file].append(ev)
            for source, evs in by_file.items():
                evs.sort(key=lambda e: e.record_id)
                holes = [(a, b) for a, b in zip(evs, evs[1:]) if b.record_id - a.record_id > 1]
                if not holes:
                    continue
                missing = sum(b.record_id - a.record_id - 1 for a, b in holes)
                ranges = ", ".join(f"{a.record_id + 1}-{b.record_id - 1}" for a, b in holes[:10])
                # Un mismo registro puede delimitar dos saltos consecutivos: se cita una vez.
                support_ids = {e.record_id for pair in holes for e in pair}
                support = [e for e in evs if e.record_id in support_ids]
                findings.append(make_finding(
                    "AF-002", f"Registros faltantes en {source}",
                    f"Faltan {missing} EventRecordID en {len(holes)} tramo(s) ({ranges}"
                    f"{'...' if len(holes) > 10 else ''}). Los identificadores son secuenciales "
                    "dentro de un archivo .evtx: un salto puede deberse a la eliminación "
                    "selectiva de registros, pero también a que el archivo aportado sea una "
                    "exportación filtrada (p. ej. \"Guardar eventos filtrados\" del Visor de "
                    "eventos) o a registros dañados. Por sí solo no prueba manipulación.",
                    Severity.MEDIUM, EventCategory.ANTI_FORENSICS, support,
                    mitre="T1070 - Indicator Removal",
                    recommendation="Contrastar con la cabecera del archivo, confirmar cómo se "
                    "obtuvo la copia (exportación completa o filtrada) y revisar otros "
                    "registros del mismo periodo.", missing_records=missing, ranges=len(holes)))

        # AF-003: los periodos de silencio se calculan por equipo y archivo, para no restar
        # marcas de tiempo de servidores o dominios distintos.
        groups: dict[tuple[str, str], list[EvtxEvent]] = defaultdict(list)
        for ev in ctx.timeline:
            groups[(ev.computer, ev.source_file)].append(ev)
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
            where = " / ".join(x for x in (computer, source) if x) or "la evidencia"
            findings.append(make_finding(
                "AF-003", f"{len(gaps)} periodo(s) sin actividad registrada en {where}",
                f"En {where} se encontraron {len(gaps)} intervalo(s) de más de "
                f"{_fmt(ctx.config.silence_gap)} sin eventos; el más largo va de "
                f"{longest.start:%Y-%m-%d %H:%M} a {longest.end:%Y-%m-%d %H:%M} UTC. Puede "
                "deberse a apagado del equipo, rotación del registro o manipulación.",
                Severity.INFO, EventCategory.ANOMALY, support,
                recommendation="Correlacionar con eventos de arranque/apagado del log System.",
                gaps=[g.to_dict() for g in gaps], computer=computer, source=source))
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
            when = ", ".join(f"{e.timestamp:%Y-%m-%d %H:%M:%S}" for e in evs[:10])
            findings.append(make_finding(
                "PE-001", f"Servicio sospechoso instalado: {name}",
                f"El servicio '{name}' con binario '{path}' se instaló {len(evs)} vez/veces "
                f"({when}{'...' if len(evs) > 10 else ''} UTC). La ruta o el nombre coinciden con "
                "patrones de ejecución remota o persistencia (PsExec, PowerShell, cmd, rutas "
                "temporales) o con herramientas antiforenses de borrado seguro.",
                Severity.CRITICAL, EventCategory.PERSISTENCE, evs,
                users=[u for e in evs for u in (e.get_field("SubjectUserName"),
                       e.get_field("AccountName") or e.get_field("ServiceAccount"))],
                mitre="T1543.003 - Windows Service / T1569.002 - Service Execution",
                recommendation="Aislar el equipo, obtener el binario para análisis y "
                "revisar el origen de la instalación.", service=name, image_path=path,
                installs=len(evs)))
        if normal:
            names = sorted({e.get_field("ServiceName") for e in normal})
            findings.append(make_finding(
                "PE-002", f"{len(normal)} servicio(s) instalado(s)",
                f"Servicios instalados durante el periodo: {', '.join(names[:20])}"
                f"{'...' if len(names) > 20 else ''}. No coinciden con patrones maliciosos, "
                "pero deben validarse frente al inventario de software autorizado.",
                Severity.LOW, EventCategory.PERSISTENCE, normal,
                mitre="T1543.003 - Windows Service",
                recommendation="Validar cada servicio contra el software autorizado.",
                services=[{"name": e.get_field("ServiceName"), "path": service_path(e),
                           "record_id": e.record_id} for e in normal]))
        return findings


class ScheduledTaskUpdateDetector(Detector):
    """PE-003: actualización de tareas programadas (4702), agrupada por tarea y actor."""

    rule_id = "PE-003"
    name = "Tareas programadas"

    def detect(self, ctx: DetectionContext) -> list[Finding]:
        groups: dict[tuple[str, str], list[EvtxEvent]] = defaultdict(list)
        for ev in ctx.timeline.filter(event_ids=[4702]):
            if ev.provider and ev.provider.lower() != "microsoft-windows-security-auditing":
                continue
            groups[(ev.get_field("TaskName") or "?", _actor_of(ev))].append(ev)
        findings = []
        for (task, actor), evs in groups.items():
            computers = sorted({e.computer for e in evs if e.computer})
            findings.append(make_finding(
                "PE-003", f"Tarea programada actualizada: {task}",
                f"'{actor or 'desconocido'}' actualizó {len(evs)} vez/veces la tarea programada "
                f"'{task}' en {', '.join(computers) or 'n/d'} entre "
                f"{evs[0].timestamp:%Y-%m-%d %H:%M:%S} y {evs[-1].timestamp:%Y-%m-%d %H:%M:%S} "
                "UTC. Modificar la acción o el desencadenador de una tarea existente es una forma "
                "discreta de persistencia o ejecución.",
                Severity.MEDIUM, EventCategory.PERSISTENCE, evs, users=[actor],
                mitre="T1053.005 - Scheduled Task/Job: Scheduled Task",
                recommendation="Revisar el contenido actual de la tarea (TaskContent: acción, "
                "usuario y desencadenador) frente a su versión legítima.",
                task=task, updates=len(evs)))
        return findings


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
            member = ctx.resolver.account_of(ev)
            group = ctx.resolver.resolve(group_sid, default=group_name) or group_name
            actor = ev.get_field("SubjectUserName") or "?"
            findings.append(make_finding(
                "PR-001", f"{member} añadido al grupo {group}",
                f"El {ev.timestamp:%Y-%m-%d %H:%M:%S} UTC '{actor}' añadió a '{member}' "
                f"(SID {member_sid or 'n/d'}) al grupo privilegiado '{group}'. La cuenta obtiene "
                "control total del equipo o del dominio.",
                Severity.CRITICAL, EventCategory.GROUP_MANAGEMENT, [ev], users=[member, actor],
                mitre="T1098 - Account Manipulation",
                recommendation="Confirmar que el cambio estaba autorizado (ticket de cambio) y, "
                "si no, retirar la membresía y revisar la actividad de la cuenta.",
                member_sid=member_sid, group=group))
        return findings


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
            account = ev.target_user
            actor = ev.get_field("SubjectUserName") or "?"
            elevated = [p for p in priv_adds if p.get_field("MemberSid").upper() == sid and sid
                        and timedelta(0) <= p.timestamp - ev.timestamp <= cfg.backdoor_window]
            deleted = [d for d in deletions if d.get_field("TargetSid").upper() == sid and sid
                       and timedelta(0) <= d.timestamp - ev.timestamp <= cfg.temp_account_window]
            if elevated:
                findings.append(make_finding(
                    "AC-001", f"Cuenta creada y elevada a administrador: {account}",
                    f"'{actor}' creó la cuenta '{account}' el {ev.timestamp:%Y-%m-%d %H:%M:%S} UTC "
                    f"y en {_fmt(elevated[0].timestamp - ev.timestamp)} la añadió a "
                    f"'{elevated[0].get_field('TargetUserName')}'. Patrón típico de cuenta "
                    "puerta trasera (backdoor).",
                    Severity.CRITICAL, EventCategory.ACCOUNT_MANAGEMENT, [ev, *elevated],
                    users=[account, actor], mitre="T1136.001 - Create Account: Local Account",
                    recommendation="Deshabilitar la cuenta y verificar si su creación fue "
                    "autorizada.", account_sid=sid))
            else:
                findings.append(make_finding(
                    "AC-001", f"Cuenta de usuario creada: {account}",
                    f"'{actor}' creó la cuenta '{account}' (SID {sid or 'n/d'}) el "
                    f"{ev.timestamp:%Y-%m-%d %H:%M:%S} UTC.",
                    Severity.HIGH, EventCategory.ACCOUNT_MANAGEMENT, [ev], users=[account, actor],
                    mitre="T1136.001 - Create Account: Local Account",
                    recommendation="Verificar que la creación esté respaldada por una solicitud "
                    "formal.", account_sid=sid))
            if deleted:
                findings.append(make_finding(
                    "AC-002", f"Cuenta temporal: {account} creada y eliminada",
                    f"La cuenta '{account}' se creó y se eliminó en "
                    f"{_fmt(deleted[0].timestamp - ev.timestamp)}. Las cuentas efímeras se usan "
                    "para operar y borrar el rastro.",
                    Severity.CRITICAL, EventCategory.ANTI_FORENSICS, [ev, *deleted],
                    users=[account], mitre="T1070 - Indicator Removal",
                    recommendation="Revisar toda la actividad registrada con el SID de la cuenta.",
                    account_sid=sid))

        temp_sids = {f.extra.get("account_sid") for f in findings if f.rule_id == "AC-002"}
        for ev in deletions:
            if ev.get_field("TargetSid").upper() in temp_sids:
                continue
            account = ctx.resolver.account_of(ev) or ev.get_field("TargetSid")
            actor = ev.get_field("SubjectUserName") or "?"
            findings.append(make_finding(
                "AC-002", f"Cuenta de usuario eliminada: {account}",
                f"'{actor}' eliminó la cuenta '{account}' el {ev.timestamp:%Y-%m-%d %H:%M:%S} UTC.",
                Severity.HIGH, EventCategory.ACCOUNT_MANAGEMENT, [ev], users=[account, actor],
                mitre="T1531 - Account Access Removal",
                recommendation="Confirmar la baja con el área responsable."))

        manip: dict[str, list[EvtxEvent]] = defaultdict(list)
        for ev in tl.filter(event_ids=[4722, 4724]):
            actor = ev.get_field("SubjectUserName")
            if bare(actor) == bare(ev.target_user):
                continue  # el usuario cambió su propia contraseña
            manip[ev.target_user].append(ev)
        for account, evs in manip.items():
            actors = sorted({e.get_field("SubjectUserName") for e in evs})
            kinds = sorted({"habilitación" if e.event_id == 4722 else "reset de contraseña"
                            for e in evs})
            findings.append(make_finding(
                "AC-003", f"Manipulación de la cuenta {account}",
                f"{len(evs)} operación(es) de {' y '.join(kinds)} sobre '{account}' realizadas "
                f"por {', '.join(actors)}.",
                Severity.MEDIUM, EventCategory.ACCOUNT_MANAGEMENT, evs, users=[account, *actors],
                mitre="T1098 - Account Manipulation",
                recommendation="Confirmar que el cambio fue solicitado por el titular."))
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
            f"{len(evs)} inicio(s) de sesión interactivos/RDP de '{user}' fuera del horario "
            f"laboral ({start_h:02d}:00-{end_h:02d}:00, lun-vie, UTC{cfg.utc_offset_hours:+d}).",
            Severity.LOW, EventCategory.ANOMALY, evs, users=[user],
            ips=[e.source_ip for e in evs], mitre="T1078 - Valid Accounts",
            recommendation="Confirmar con el usuario si la actividad fue legítima.",
            logons=len(evs)) for user, evs in by_user.items()]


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
                f"El SID {sid} aparece con los nombres: {', '.join(names)}. Renombrar cuentas "
                "(p. ej. el Administrador integrado) se usa para evadir controles.",
                Severity.LOW, EventCategory.ANOMALY, evs[:50], users=names,
                mitre="T1036 - Masquerading", recommendation="Verificar el motivo del cambio."))
        return findings


# ---------------------------------------------------------------------------
# Active Directory (controlador de dominio)
# ---------------------------------------------------------------------------

#: Derechos extendidos de replicación usados por DCSync (DS-Replication-Get-Changes y
#: DS-Replication-Get-Changes-All).
DCSYNC_GUIDS = frozenset({"1131f6aa-9c07-11d1-f79f-00c04fc2dcd2",
                          "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"})

#: AuditPolicyChanges de 4719 que retiran auditoría (%%8448 éxito, %%8450 error).
_AUDIT_REMOVED = ("%%8448", "%%8450")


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
                computer=ev.computer, status=status))
        return findings


class AuditPolicyChangeDetector(Detector):
    """AD-002: modificación de la política de auditoría (4719)."""

    rule_id = "AD-002"
    name = "Política de auditoría"
    correlation_window = timedelta(hours=24)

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
            for burst in _clusters(evs, timedelta(hours=1)):
                removed = sum(1 for e in burst
                              if any(code in e.get_field("AuditPolicyChanges")
                                     for code in _AUDIT_REMOVED))
                subcats = sorted({e.get_field("SubcategoryGuid") or e.get_field("SubcategoryId")
                                  for e in burst} - {""})
                desc = (f"'{actor or 'desconocido'}' modificó la política de auditoría de "
                        f"'{computer or 'n/d'}' {len(burst)} vez/veces entre "
                        f"{burst[0].timestamp:%Y-%m-%d %H:%M:%S} y "
                        f"{burst[-1].timestamp:%H:%M:%S} UTC ({len(subcats)} subcategoría(s)")
                desc += (f"; {removed} cambio(s) retiran auditoría de éxito o error)."
                         if removed else ").")
                desc += (" Desactivar categorías de auditoría impide registrar la actividad "
                         "posterior del atacante.")
                related = clears.get(computer.lower(), [])
                near = sorted(related, key=lambda c: abs(c.timestamp - burst[0].timestamp))
                support = list(burst)
                if near:
                    c = near[0]
                    delta = c.timestamp - burst[0].timestamp
                    when = "después" if delta >= timedelta(0) else "antes"
                    close = [x for x in related
                             if abs(x.timestamp - burst[0].timestamp) <= self.correlation_window]
                    desc += (f" Correlación temporal: en el mismo equipo constan {len(related)} "
                             f"vaciado(s) del registro (1102/104); el más cercano (evento "
                             f"{c.event_id}, registro #{c.record_id}) ocurrió {_fmt(abs(delta))} "
                             f"{when}, el {c.timestamp:%Y-%m-%d %H:%M:%S} UTC.")
                    support += close
                findings.append(make_finding(
                    "AD-002", f"Política de auditoría modificada en {computer or 'el equipo'}",
                    desc, Severity.HIGH, EventCategory.ANTI_FORENSICS, support, users=[actor],
                    mitre="T1562.002 - Impair Defenses: Disable Windows Event Logging",
                    recommendation="Comparar la política efectiva (auditpol /get /category:*) con "
                    "la línea base, restaurarla y revisar la actividad del periodo sin auditar.",
                    computer=computer, changes=len(burst), removed=removed,
                    correlated_clears=[c.record_id for c in related]))
        return findings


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
            cls = sorted({e.get_field("ObjectClass") for e in evs} - {""})
            findings.append(make_finding(
                "AD-003", f"Objeto de Active Directory modificado: {obj}",
                f"'{actor or 'desconocido'}' realizó {len(evs)} modificación(es) sobre el objeto "
                f"'{obj}'{' (' + ', '.join(cls) + ')' if cls else ''} entre "
                f"{evs[0].timestamp:%Y-%m-%d %H:%M:%S} y {evs[-1].timestamp:%Y-%m-%d %H:%M:%S} "
                f"UTC. Atributos: {', '.join(attrs[:10]) or 'n/d'}"
                f"{'...' if len(attrs) > 10 else ''}. Los cambios en GPO, ACL o AdminSDHolder "
                "permiten persistencia o escalada en el dominio.",
                Severity.MEDIUM, EventCategory.ACCOUNT_MANAGEMENT, evs, users=[actor],
                mitre="T1484 - Domain or Tenant Policy Modification",
                recommendation="Validar los cambios con los administradores del dominio y "
                "comparar el objeto con su estado de referencia.",
                object_dn=obj, attributes=attrs, changes=len(evs)))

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
            findings.append(make_finding(
                "AD-003", f"Posible DCSync por {actor}",
                f"La cuenta '{actor}', que no es una cuenta de equipo de un controlador de "
                f"dominio, solicitó {len(evs)} vez/veces derechos de replicación del directorio "
                f"({', '.join(guids)}) entre {evs[0].timestamp:%Y-%m-%d %H:%M:%S} y "
                f"{evs[-1].timestamp:%Y-%m-%d %H:%M:%S} UTC. Es el patrón de DCSync "
                "(Mimikatz lsadump::dcsync): obtención de los hashes de todas las cuentas del "
                "dominio, incluida krbtgt.",
                Severity.CRITICAL, EventCategory.PRIVILEGE, evs, users=[actor],
                ips=[e.source_ip for e in evs],
                mitre="T1003.006 - OS Credential Dumping: DCSync",
                recommendation="Retirar los permisos de replicación a la cuenta, restablecer dos "
                "veces la contraseña de krbtgt y rotar las credenciales privilegiadas.",
                guids=guids, dcsync=True))
        return findings


DEFAULT_DETECTORS: tuple[Callable[[], Detector], ...] = (
    BruteForceDetector, PasswordSprayDetector, RemoteLogonDetector,
    ExplicitCredentialsDetector, LogClearedDetector, LogGapDetector,
    ServiceInstallDetector, ScheduledTaskUpdateDetector, PrivilegedGroupDetector, AccountLifecycleDetector,
    OffHoursLogonDetector, RenamedAccountDetector, DsrmPasswordDetector,
    AuditPolicyChangeDetector, DirectoryAbuseDetector,
)


def run_detectors(ctx: DetectionContext,
                  detectors: Optional[Iterable[Detector]] = None) -> list[Finding]:
    """Ejecuta los detectores y devuelve los hallazgos ordenados (severidad desc, tiempo)."""
    detectors = list(detectors) if detectors is not None else [d() for d in DEFAULT_DETECTORS]
    findings: list[Finding] = []
    for det in detectors:
        findings.extend(det.detect(ctx))
    findings.sort(key=lambda f: (-int(f.severity), f.first_seen, f.rule_id))
    return findings
