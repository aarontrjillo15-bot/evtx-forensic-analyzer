"""Normalización del XML de un registro EVTX a ``EvtxEvent``.

python-evtx entrega cada registro como XML con el esquema
``http://schemas.microsoft.com/win/2004/08/events/event``. Este módulo lo
convierte al modelo normalizado del núcleo, independiente del parser:

* ``System``: EventID, Provider, Channel, Computer, Level, EventRecordID,
  TimeCreated (UTC), Execution (ProcessID/ThreadID), Security/@UserID,
  Keywords, Task, Opcode, Version.
* ``EventData``: pares ``<Data Name="...">valor</Data>``; los ``Data`` sin
  nombre se numeran como ``param1``, ``param2``...
* ``UserData``: se aplanan los elementos hoja (p. ej. 1102/104 guardan
  ``SubjectUserName`` dentro de ``UserData/LogFileCleared``).

El análisis XML es seguro frente a XXE y bombas de entidades: no se resuelven
entidades ni se accede a red, y se usa ``recover`` para tolerar registros
parcialmente corruptos (frecuentes en logs "sucios" o recuperados).
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Optional

from lxml import etree

from ..core.models import EvtxEvent

_PARSER = etree.XMLParser(
    resolve_entities=False, no_network=True, recover=True, huge_tree=False,
    remove_blank_text=True,
)
# Caracteres de control no válidos en XML 1.0 (aparecen en registros dañados).
_INVALID_XML_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
_CLASSIC_STRINGS = re.compile(r"<string>(.*?)</string>", re.DOTALL)
_TS_FORMATS = ("%Y-%m-%d %H:%M:%S.%f%z", "%Y-%m-%d %H:%M:%S%z",
               "%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z")


class RecordParseError(ValueError):
    """El XML del registro no pudo interpretarse."""


def _local(tag) -> str:
    """Nombre de etiqueta sin espacio de nombres."""
    if not isinstance(tag, str):
        return ""
    return tag.rsplit("}", 1)[-1]


def _child(parent, name: str):
    if parent is None:
        return None
    for el in parent:
        if _local(el.tag) == name:
            return el
    return None


def _text(parent, name: str) -> str:
    el = _child(parent, name)
    return (el.text or "").strip() if el is not None else ""


def _int(value, default: Optional[int] = 0) -> Optional[int]:
    try:
        return int(str(value).strip(), 0) if str(value).strip().startswith("0x") \
            else int(str(value).strip())
    except (TypeError, ValueError):
        return default


def parse_timestamp(value: str) -> Optional[datetime]:
    """Convierte SystemTime a ``datetime`` UTC.

    Acepta los formatos de python-evtx (``2016-07-08 18:12:51.681641+00:00``)
    y de Windows (``2016-07-08T18:12:51.6816410Z``, con 7 decimales).
    """
    if not value:
        return None
    v = value.strip().replace("Z", "+00:00")
    # Windows usa 7 decimales; datetime admite como máximo 6.
    v = re.sub(r"(\.\d{6})\d+", r"\1", v)
    if not re.search(r"[+-]\d{2}:?\d{2}$", v):
        v += "+00:00"
    for fmt in _TS_FORMATS:
        try:
            return datetime.strptime(v, fmt).astimezone(timezone.utc)
        except ValueError:
            continue
    try:
        return datetime.fromisoformat(v).astimezone(timezone.utc)
    except ValueError:
        return None


def _flatten_event_data(node, data: dict[str, str]) -> None:
    unnamed = 0
    for el in node:
        tag = _local(el.tag)
        if tag == "Data":
            name = el.get("Name")
            text = (el.text or "").strip()
            if name:
                data[name] = text
                continue
            # Eventos "clásicos" (EventLog, SCM): python-evtx puede entregar
            # varios parámetros como texto '<string>a</string><string>b</string>'.
            parts = _CLASSIC_STRINGS.findall(text) if "<string>" in text else [text]
            for part in parts:
                unnamed += 1
                data[f"param{unnamed}"] = part.strip()
        elif tag == "Binary":
            data["Binary"] = (el.text or "").strip()


def _flatten_user_data(node, data: dict[str, str]) -> None:
    for el in node.iter():
        if el is node or not isinstance(el.tag, str):
            continue
        if len(el) == 0:
            name = _local(el.tag)
            value = (el.text or "").strip()
            if name in data and value:
                i = 2
                while f"{name}_{i}" in data:
                    i += 1
                name = f"{name}_{i}"
            data[name] = value


def normalize_record_xml(xml: str, source_file: str = "",
                         keep_xml: bool = False,
                         fallback_record_id: Optional[int] = None,
                         fallback_timestamp: Optional[datetime] = None) -> EvtxEvent:
    """Convierte el XML de un registro en ``EvtxEvent``.

    Args:
        xml: XML del registro tal como lo devuelve ``Record.xml()``.
        source_file: archivo de procedencia (cadena de custodia).
        keep_xml: conservar el XML original para anexos del informe.
        fallback_record_id / fallback_timestamp: valores de la cabecera binaria
            del registro si el XML no los trae (registros dañados).

    Raises:
        RecordParseError: si el XML no tiene la estructura mínima de un evento.
    """
    if not xml or not xml.strip():
        raise RecordParseError("Registro vacío")
    clean = _INVALID_XML_CHARS.sub("", xml)
    try:
        root = etree.fromstring(clean.encode("utf-8"), parser=_PARSER)
    except etree.XMLSyntaxError as exc:  # pragma: no cover - recover=True lo evita casi siempre
        raise RecordParseError(str(exc)) from exc
    if root is None or _local(root.tag) != "Event":
        raise RecordParseError("El XML no contiene un elemento <Event>")

    system = _child(root, "System")
    if system is None:
        raise RecordParseError("Registro sin bloque <System>")

    event_id = _int(_text(system, "EventID"), None)
    if event_id is None:
        raise RecordParseError("Registro sin EventID")

    provider_el = _child(system, "Provider")
    provider = ""
    if provider_el is not None:
        provider = provider_el.get("Name") or provider_el.get("EventSourceName") or ""

    tc = _child(system, "TimeCreated")
    timestamp = parse_timestamp(tc.get("SystemTime", "")) if tc is not None else None
    timestamp = timestamp or fallback_timestamp
    if timestamp is None:
        raise RecordParseError(f"Evento {event_id} sin TimeCreated válido")

    record_id = _int(_text(system, "EventRecordID"), None)
    if record_id is None:
        record_id = fallback_record_id if fallback_record_id is not None else 0

    execution = _child(system, "Execution")
    security = _child(system, "Security")

    data: dict[str, str] = {}
    event_data = _child(root, "EventData")
    if event_data is not None:
        _flatten_event_data(event_data, data)
    user_data = _child(root, "UserData")
    if user_data is not None:
        _flatten_user_data(user_data, data)

    return EvtxEvent(
        record_id=record_id,
        event_id=event_id,
        timestamp=timestamp,
        channel=_text(system, "Channel"),
        provider=provider,
        computer=_text(system, "Computer"),
        level=_int(_text(system, "Level"), 4) or 0,
        data=data,
        source_file=source_file,
        raw_xml=xml if keep_xml else None,
        process_id=_int(execution.get("ProcessID"), None) if execution is not None else None,
        thread_id=_int(execution.get("ThreadID"), None) if execution is not None else None,
        user_sid=(security.get("UserID") or "") if security is not None else "",
        keywords=_text(system, "Keywords"),
        task=_int(_text(system, "Task"), 0) or 0,
        opcode=_int(_text(system, "Opcode"), 0) or 0,
        version=_int(_text(system, "Version"), 0) or 0,
    )
