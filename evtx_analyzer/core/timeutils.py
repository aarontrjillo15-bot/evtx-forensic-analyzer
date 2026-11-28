"""Utilidades de tiempo.

Toda marca temporal se maneja en UTC con zona explícita (ISO 8601). Esto evita
ambigüedades al correlacionar eventos de equipos en distintas zonas horarias,
requisito básico de trazabilidad en NIST SP 800-86 (sección 3.1.2).
"""

from __future__ import annotations

from datetime import datetime, timezone


def utc_now() -> datetime:
    """Fecha y hora actual en UTC, con zona horaria."""
    return datetime.now(timezone.utc).replace(microsecond=0)


def to_iso(dt: datetime | None) -> str | None:
    """Serializa un ``datetime`` a ISO 8601. Los ``naive`` se asumen UTC."""
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.isoformat()


def from_iso(value: str | None) -> datetime | None:
    """Deserializa ISO 8601 a ``datetime`` con zona (UTC si no se indica)."""
    if not value:
        return None
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt
