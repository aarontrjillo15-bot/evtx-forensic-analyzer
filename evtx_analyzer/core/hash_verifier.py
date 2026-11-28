"""Verificación criptográfica de integridad de la evidencia.

Calcula MD5, SHA-1 y SHA-256 en **una sola lectura** del archivo (streaming por
bloques), de modo que archivos .evtx de varios GB no se cargan en memoria y la
evidencia se lee exactamente una vez por verificación.

Flujo forense aplicado (ISO/IEC 27037 §5.4.4 y NIST SP 800-86 §3.1.2):

    1. Hash PRE  -> se calcula al registrar la evidencia, antes de cualquier análisis.
    2. Análisis  -> el parser trabaja en modo solo lectura.
    3. Hash POST -> se recalcula al terminar el procesamiento.
    4. Comparación PRE vs POST -> si algún algoritmo difiere, la integridad se
       declara comprometida y el informe lo refleja.

MD5 y SHA-1 se conservan por compatibilidad con herramientas y prácticas
periciales existentes; SHA-256 es el algoritmo de referencia porque MD5 y SHA-1
tienen colisiones conocidas.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Callable, Optional

from .timeutils import from_iso, to_iso, utc_now

#: Algoritmos obligatorios, en el orden en que se presentan en el informe.
ALGORITHMS: tuple[str, ...] = ("md5", "sha1", "sha256")

#: Algoritmo de referencia para dictaminar integridad.
REFERENCE_ALGORITHM = "sha256"

#: Tamaño de bloque de lectura (1 MiB): buen equilibrio entre E/S y memoria.
DEFAULT_CHUNK_SIZE = 1024 * 1024

#: Firma de la función de progreso: (bytes_leídos, bytes_totales).
ProgressCallback = Callable[[int, int], None]


class HashStage(str, Enum):
    """Momento del ciclo de vida en que se calculó el hash."""

    PRE_ANALYSIS = "pre"     # al adquirir/registrar la evidencia
    POST_ANALYSIS = "post"   # tras finalizar el procesamiento
    MANUAL = "manual"        # verificación solicitada por el investigador


class HashCancelled(Exception):
    """Se lanza cuando la GUI cancela un cálculo en curso."""


@dataclass(frozen=True)
class HashRecord:
    """Resultado inmutable de un cálculo de hashes sobre un archivo."""

    file_path: str
    file_size: int
    md5: str
    sha1: str
    sha256: str
    stage: HashStage
    computed_at: datetime
    duration_seconds: float = 0.0

    def get(self, algorithm: str) -> str:
        algorithm = algorithm.lower().replace("-", "")
        if algorithm not in ALGORITHMS:
            raise ValueError(f"Algoritmo no soportado: {algorithm}")
        return getattr(self, algorithm)

    def to_dict(self) -> dict:
        data = asdict(self)
        data["stage"] = self.stage.value
        data["computed_at"] = to_iso(self.computed_at)
        return data

    @classmethod
    def from_dict(cls, data: dict) -> "HashRecord":
        return cls(
            file_path=data["file_path"],
            file_size=int(data["file_size"]),
            md5=data["md5"],
            sha1=data["sha1"],
            sha256=data["sha256"],
            stage=HashStage(data["stage"]),
            computed_at=from_iso(data["computed_at"]),
            duration_seconds=float(data.get("duration_seconds", 0.0)),
        )


@dataclass
class IntegrityResult:
    """Dictamen de la comparación entre dos ``HashRecord``."""

    reference: HashRecord
    current: HashRecord
    matches: dict[str, bool] = field(default_factory=dict)
    size_matches: bool = True

    @property
    def is_intact(self) -> bool:
        """La evidencia es íntegra si coinciden tamaño y TODOS los algoritmos."""
        return self.size_matches and all(self.matches.values())

    @property
    def mismatched_algorithms(self) -> list[str]:
        return [alg for alg, ok in self.matches.items() if not ok]

    @property
    def verdict(self) -> str:
        if self.is_intact:
            return "ÍNTEGRA: los hashes PRE y POST coinciden en MD5, SHA-1 y SHA-256."
        detail = ", ".join(a.upper() for a in self.mismatched_algorithms) or "tamaño"
        return f"COMPROMETIDA: diferencias detectadas en {detail}."

    def to_dict(self) -> dict:
        return {
            "reference": self.reference.to_dict(),
            "current": self.current.to_dict(),
            "matches": dict(self.matches),
            "size_matches": self.size_matches,
            "is_intact": self.is_intact,
            "verdict": self.verdict,
        }


def compute_hashes(
    file_path: str | os.PathLike,
    stage: HashStage = HashStage.MANUAL,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    progress: Optional[ProgressCallback] = None,
    cancel_flag: Optional[Callable[[], bool]] = None,
) -> HashRecord:
    """Calcula MD5, SHA-1 y SHA-256 de ``file_path`` en una sola pasada.

    Args:
        file_path: ruta del archivo de evidencia.
        stage: momento forense del cálculo (PRE, POST o MANUAL).
        chunk_size: bytes leídos por iteración.
        progress: callback opcional ``(leídos, total)`` para barras de progreso.
        cancel_flag: callable opcional; si devuelve ``True`` se aborta.

    Raises:
        FileNotFoundError: si el archivo no existe.
        IsADirectoryError: si la ruta es un directorio.
        HashCancelled: si ``cancel_flag`` solicita cancelar.
    """
    path = Path(file_path)
    if not path.exists():
        raise FileNotFoundError(f"No existe la evidencia: {path}")
    if path.is_dir():
        raise IsADirectoryError(f"La ruta es un directorio, no un archivo: {path}")
    if chunk_size <= 0:
        raise ValueError("chunk_size debe ser positivo")

    hashers = {alg: hashlib.new(alg) for alg in ALGORITHMS}
    total = path.stat().st_size
    read = 0
    started = utc_now()
    t0 = time.perf_counter()

    # Apertura estrictamente en modo lectura binaria: nunca se escribe la evidencia.
    with path.open("rb") as fh:
        while True:
            if cancel_flag is not None and cancel_flag():
                raise HashCancelled(f"Cálculo cancelado: {path}")
            block = fh.read(chunk_size)
            if not block:
                break
            for h in hashers.values():
                h.update(block)
            read += len(block)
            if progress is not None:
                progress(read, total)

    return HashRecord(
        file_path=str(path.resolve()),
        file_size=read,
        md5=hashers["md5"].hexdigest(),
        sha1=hashers["sha1"].hexdigest(),
        sha256=hashers["sha256"].hexdigest(),
        stage=stage,
        computed_at=started,
        duration_seconds=round(time.perf_counter() - t0, 4),
    )


def compare_records(reference: HashRecord, current: HashRecord) -> IntegrityResult:
    """Compara dos registros algoritmo por algoritmo (comparación en tiempo constante)."""
    matches = {
        alg: hmac.compare_digest(reference.get(alg).lower(), current.get(alg).lower())
        for alg in ALGORITHMS
    }
    return IntegrityResult(
        reference=reference,
        current=current,
        matches=matches,
        size_matches=reference.file_size == current.file_size,
    )


def verify_expected(record: HashRecord, algorithm: str, expected: str) -> bool:
    """Valida un hash contra el valor publicado por la fuente (p. ej. un dataset)."""
    return hmac.compare_digest(record.get(algorithm).lower(), expected.strip().lower())


class HashVerifier:
    """Orquesta el ciclo PRE -> POST para una evidencia concreta.

    Ejemplo::

        verifier = HashVerifier("Security.evtx")
        verifier.compute_pre()
        ...  # análisis
        result = verifier.compute_post()
        print(result.verdict)
    """

    def __init__(self, file_path: str | os.PathLike, chunk_size: int = DEFAULT_CHUNK_SIZE):
        self.file_path = Path(file_path)
        self.chunk_size = chunk_size
        self.pre: Optional[HashRecord] = None
        self.post: Optional[HashRecord] = None

    def compute_pre(self, progress: Optional[ProgressCallback] = None) -> HashRecord:
        self.pre = compute_hashes(self.file_path, HashStage.PRE_ANALYSIS,
                                  self.chunk_size, progress)
        return self.pre

    def compute_post(self, progress: Optional[ProgressCallback] = None) -> IntegrityResult:
        if self.pre is None:
            raise RuntimeError("Debe calcularse el hash PRE antes del POST.")
        self.post = compute_hashes(self.file_path, HashStage.POST_ANALYSIS,
                                   self.chunk_size, progress)
        return compare_records(self.pre, self.post)

