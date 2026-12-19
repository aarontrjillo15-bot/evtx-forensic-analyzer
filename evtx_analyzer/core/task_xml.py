"""Lectura del XML de una tarea programada (``TaskContent`` / ``TaskContentNew``).

Los eventos 4698 (tarea creada) y 4702 (tarea actualizada) guardan la definición completa
de la tarea como texto XML dentro de ``EventData``. El normalizador lo conserva tal cual en
``EvtxEvent.data``; ``EvtxEvent.task_content`` lo expone y este módulo extrae lo que importa
para decidir si una actualización es relevante (§1.3):

* binario: ``Actions/Exec/Command`` + ``Arguments`` (o ``ComHandler/ClassId``);
* usuario: ``Principals/Principal/UserId`` (o ``GroupId``) y ``RunLevel``;
* desencadenadores: tipo y parámetros de ``Triggers/*``, sin ``StartBoundary`` ni
  ``EndBoundary``, que Windows reescribe al reaplicar la tarea sin cambiarla.

El XML se procesa sin resolver entidades ni acceder a la red.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Optional

from lxml import etree

_PARSER = etree.XMLParser(resolve_entities=False, no_network=True, recover=True,
                          remove_comments=True, huge_tree=False)
_VOLATILE = {"StartBoundary", "EndBoundary"}
_DECL = re.compile(r"^<\?xml[^>]*\?>")


def _local(tag) -> str:
    return etree.QName(tag).localname if isinstance(tag, str) else ""


def _find_all(node, name: str):
    return [el for el in node.iter() if _local(el.tag) == name]


def _text(node, name: str) -> str:
    for el in _find_all(node, name):
        if el.text and el.text.strip():
            return el.text.strip()
    return ""


@dataclass(frozen=True)
class TaskDefinition:
    """Campos de una tarea programada relevantes para detectar persistencia."""

    actions: tuple[str, ...]
    principal: str
    triggers: tuple[str, ...]

    @property
    def binary(self) -> str:
        return "; ".join(self.actions)


def parse_task_content(xml: str) -> Optional[TaskDefinition]:
    """``TaskDefinition`` o ``None`` si no hay contenido o no es XML de tarea."""
    if not xml or "<" not in xml:
        return None
    # La declaración suele decir encoding="UTF-16" aunque el texto ya está decodificado.
    body = _DECL.sub("", xml.strip(), count=1)
    try:
        root = etree.fromstring(body.encode("utf-8"), _PARSER)
    except (etree.XMLSyntaxError, ValueError):
        return None
    if root is None or _local(root.tag) != "Task":
        return None
    actions = []
    for exe in _find_all(root, "Exec"):
        cmd = " ".join(x for x in (_text(exe, "Command"), _text(exe, "Arguments")) if x)
        if cmd:
            actions.append(cmd)
    for com in _find_all(root, "ComHandler"):
        cls = _text(com, "ClassId")
        if cls:
            actions.append(f"COM {cls}")
    principal = ""
    for p in _find_all(root, "Principal"):
        who = _text(p, "UserId") or _text(p, "GroupId")
        level = _text(p, "RunLevel")
        principal = who + (f" ({level})" if level else "")
        break
    triggers = []
    for group in _find_all(root, "Triggers"):
        for trig in group:
            if not isinstance(trig.tag, str):
                continue
            params = sorted(f"{_local(el.tag)}={el.text.strip()}" for el in trig.iter()
                            if el is not trig and el.text and el.text.strip()
                            and _local(el.tag) not in _VOLATILE)
            triggers.append(_local(trig.tag) + (f"[{', '.join(params)}]" if params else ""))
    return TaskDefinition(tuple(actions), principal, tuple(triggers))


def task_changes(old: TaskDefinition, new: TaskDefinition) -> dict[str, tuple[str, str]]:
    """Cambios relevantes entre dos versiones: {'binario'|'usuario'|'desencadenador': (antes, después)}."""
    changes = {}
    if old.actions != new.actions:
        changes["binario"] = (old.binary or "—", new.binary or "—")
    if old.principal != new.principal:
        changes["usuario"] = (old.principal or "—", new.principal or "—")
    if old.triggers != new.triggers:
        changes["desencadenador"] = ("; ".join(old.triggers) or "—",
                                     "; ".join(new.triggers) or "—")
    return changes
