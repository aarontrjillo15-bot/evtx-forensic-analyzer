"""Constructor de escenarios de ataque sintéticos para probar los detectores."""

from datetime import datetime, timedelta, timezone

from evtx_analyzer.core.models import EvtxEvent

T0 = datetime(2026, 11, 18, 2, 0, tzinfo=timezone.utc)  # 21:00 en Panamá (fuera de horario)
SEC_PROV = "Microsoft-Windows-Security-Auditing"


class Scenario:
    def __init__(self, computer="SRV-CONTA", source="Security.evtx"):
        self.events: list[EvtxEvent] = []
        self.computer = computer
        self.source = source
        self._rid = 1000

    def add(self, eid, at, *, channel="Security", provider=SEC_PROV, **data):
        self._rid += 1
        ts = at if isinstance(at, datetime) else T0 + timedelta(seconds=at)
        self.events.append(EvtxEvent(record_id=self._rid, event_id=eid, timestamp=ts,
                                     channel=channel, provider=provider,
                                     computer=self.computer, source_file=self.source,
                                     data={k: str(v) for k, v in data.items()}))
        return self.events[-1]

    def fail(self, at, user, ip, sub="0xc000006a", lt=3):
        return self.add(4625, at, TargetUserName=user, TargetDomainName="CORP", LogonType=lt,
                        IpAddress=ip, Status="0xc000006d", SubStatus=sub,
                        WorkstationName="KALI")

    def logon(self, at, user, ip="-", lt=3, lid="0x1", sid="", **extra):
        return self.add(4624, at, TargetUserName=user, TargetDomainName="CORP", LogonType=lt,
                        IpAddress=ip, TargetLogonId=lid, TargetUserSid=sid, **extra)
