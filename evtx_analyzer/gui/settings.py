"""Preferencias de usuario (tema de la interfaz) persistidas en JSON."""

from __future__ import annotations

import json
import os
from pathlib import Path

DEFAULTS = {"appearance": "dark"}


def settings_path() -> Path:
    override = os.environ.get("EVTX_ANALYZER_SETTINGS")
    return Path(override) if override else Path.home() / ".evtx_forensic_analyzer.json"


def load() -> dict:
    try:
        data = json.loads(settings_path().read_text(encoding="utf-8"))
        return {**DEFAULTS, **{k: v for k, v in data.items() if k in DEFAULTS}}
    except (OSError, ValueError):
        return dict(DEFAULTS)


def save(**values) -> None:
    data = {**load(), **{k: v for k, v in values.items() if k in DEFAULTS}}
    try:
        settings_path().write_text(json.dumps(data, indent=2), encoding="utf-8")
    except OSError:
        pass  # sin permisos de escritura: la preferencia dura solo la sesión
