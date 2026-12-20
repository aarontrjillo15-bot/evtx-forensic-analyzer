"""Gestión de casos y cadena de custodia.

Un caso agrupa los datos generales de la investigación, las evidencias
registradas y una **bitácora de cadena de custodia** con encadenamiento de
hashes: cada entrada incluye el SHA-256 de la anterior, de modo que cualquier
alteración o eliminación posterior de una entrada se detecta con
``Case.verify_custody_chain()`` (ISO/IEC 27037 §5.4: documentación y
trazabilidad de todas las acciones sobre la evidencia).

Persistencia en disco::

    cases/
      CASO-2026-0001/
        case.json          # datos del caso + evidencias + cadena de custodia
        reports/           # informes HTML/PDF/JSON/CSV
        exports/           # exportaciones CSV/JSON
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Optional

from .evidence import EvidenceItem, identify_evidence
from .hash_verifier import (
    HashStage,
    IntegrityResult,
    ProgressCallback,
    compare_records,
    compute_hashes,
)
from .timeutils import from_iso, to_iso, utc_now

CASE_FILE = "case.json"
SCHEMA_VERSION = 1
CASE_NUMBER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,39}$")
GENESIS_HASH = "0" * 64

#: Contexto declarado del caso (Bloque 2, 2.6): fija la urgencia de las recomendaciones.
#: "" = no declarado (el informe dice qué supone).
CASE_CONTEXT_LABELS = {"": "No declarado", "incidente": "Incidente real",
                       "laboratorio": "Material de laboratorio"}
CASE_CONTEXT_INCIDENT = "incidente"
CASE_CONTEXT_LAB = "laboratorio"
CASE_CONTEXTS = ("", CASE_CONTEXT_INCIDENT, CASE_CONTEXT_LAB)

EVIDENCE_TYPES = (
    "Registro de eventos de Windows (.evtx)",
    "Colección de registros .evtx",
    "Registros extraídos de imagen forense",
)


class CaseValidationError(ValueError):
    """Datos del caso incompletos o inválidos."""


#: Acción de custodia por etapa de hash (en español, como HASH_PRE_ANALISIS). Los casos
#: guardados por versiones anteriores pueden contener "HASH_POST_ANALYSIS"; se leen igual.
HASH_ACTIONS = {
    HashStage.PRE_ANALYSIS: "HASH_PRE_ANALISIS",
    HashStage.POST_ANALYSIS: "HASH_POST_ANALISIS",
    HashStage.MANUAL: "HASH_MANUAL",
}
LEGACY_ACTIONS = {"HASH_POST_ANALYSIS": "HASH_POST_ANALISIS"}


def display_action(action: str) -> str:
    """Nombre de la acción para mostrar, con los nombres antiguos traducidos.

    Es **solo para la vista**. El valor guardado no se toca al cargar: ``action`` entra en el
    SHA-256 de la entrada (``compute_hash``), así que reescribirlo haría que
    ``is_consistent()`` diera por manipulada toda la bitácora de los casos antiguos. El fichero
    del caso conserva el nombre con el que se escribió; lo que se unifica es lo que lee una
    persona, para que la tabla de custodia no mezcle ``HASH_PRE_ANALISIS`` con
    ``HASH_POST_ANALYSIS`` en filas contiguas.
    """
    return LEGACY_ACTIONS.get(action, action)


@dataclass(frozen=True)
class CustodyEntry:
    """Entrada de la bitácora de cadena de custodia (inmutable)."""

    sequence: int
    timestamp: datetime
    actor: str
    action: str
    details: str
    evidence_id: str
    previous_hash: str
    entry_hash: str

    @staticmethod
    def compute_hash(sequence: int, timestamp: datetime, actor: str, action: str,
                     details: str, evidence_id: str, previous_hash: str) -> str:
        payload = json.dumps(
            [sequence, to_iso(timestamp), actor, action, details, evidence_id, previous_hash],
            ensure_ascii=False, separators=(",", ":"),
        )
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def is_consistent(self) -> bool:
        return self.entry_hash == self.compute_hash(
            self.sequence, self.timestamp, self.actor, self.action,
            self.details, self.evidence_id, self.previous_hash,
        )

    def to_dict(self) -> dict:
        return {
            "sequence": self.sequence,
            "timestamp": to_iso(self.timestamp),
            "actor": self.actor,
            "action": self.action,
            "details": self.details,
            "evidence_id": self.evidence_id,
            "previous_hash": self.previous_hash,
            "entry_hash": self.entry_hash,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "CustodyEntry":
        return cls(
            sequence=int(d["sequence"]),
            timestamp=from_iso(d["timestamp"]),
            actor=d["actor"],
            action=d["action"],
            details=d.get("details", ""),
            evidence_id=d.get("evidence_id", ""),
            previous_hash=d["previous_hash"],
            entry_hash=d["entry_hash"],
        )


@dataclass
class Case:
    """Generales del caso (sección 5.1 del enunciado)."""

    case_number: str
    case_name: str
    investigator: str
    analysis_date: datetime = field(default_factory=utc_now)
    evidence_type: str = EVIDENCE_TYPES[0]
    description: str = ""
    observations: str = ""
    organization: str = ""
    # Datos del encargo pericial (opcionales, sin valores ligados a una jurisdicción).
    authority: str = ""          # autoridad destinataria
    case_reference: str = ""     # expediente o causa
    locality: str = ""           # localidad de emisión del informe
    context: str = ""            # CASE_CONTEXTS: incidente real, laboratorio o no declarado
    created_at: datetime = field(default_factory=utc_now)
    updated_at: datetime = field(default_factory=utc_now)
    evidence: list[EvidenceItem] = field(default_factory=list)
    custody_log: list[CustodyEntry] = field(default_factory=list)

    # --- validación -------------------------------------------------------
    def validate(self) -> None:
        errors = []
        if not CASE_NUMBER_RE.match(self.case_number or ""):
            errors.append("Número de caso inválido: 3-40 caracteres alfanuméricos, '.', '_' o '-'.")
        if not (self.case_name or "").strip():
            errors.append("El nombre del caso es obligatorio.")
        if not (self.investigator or "").strip():
            errors.append("El investigador responsable es obligatorio.")
        if not (self.evidence_type or "").strip():
            errors.append("El tipo de evidencia es obligatorio.")
        if errors:
            raise CaseValidationError(" ".join(errors))

    # --- cadena de custodia ------------------------------------------------
    def log_action(self, action: str, details: str = "", evidence_id: str = "",
                   actor: Optional[str] = None,
                   timestamp: Optional[datetime] = None) -> CustodyEntry:
        """Añade una entrada encadenada.

        Args:
            timestamp: instante del hecho registrado (p. ej. el ``exported_at`` fijado al
                iniciar la exportación de un informe); por defecto, el momento actual.
        """
        previous = self.custody_log[-1].entry_hash if self.custody_log else GENESIS_HASH
        seq = len(self.custody_log) + 1
        ts = timestamp or utc_now()
        actor = actor or self.investigator
        entry = CustodyEntry(
            sequence=seq, timestamp=ts, actor=actor, action=action, details=details,
            evidence_id=evidence_id, previous_hash=previous,
            entry_hash=CustodyEntry.compute_hash(seq, ts, actor, action, details,
                                                 evidence_id, previous),
        )
        self.custody_log.append(entry)
        self.updated_at = ts
        return entry

    def verify_custody_chain(self) -> tuple[bool, Optional[int]]:
        """Valida la bitácora. Devuelve ``(True, None)`` o ``(False, secuencia_rota)``."""
        previous = GENESIS_HASH
        for expected_seq, entry in enumerate(self.custody_log, start=1):
            if (entry.sequence != expected_seq or entry.previous_hash != previous
                    or not entry.is_consistent()):
                return False, entry.sequence
            previous = entry.entry_hash
        return True, None

    # --- evidencias --------------------------------------------------------
    def get_evidence(self, evidence_id: str) -> EvidenceItem:
        for item in self.evidence:
            if item.evidence_id == evidence_id:
                return item
        raise KeyError(f"Evidencia no encontrada en el caso: {evidence_id}")

    # --- serialización -----------------------------------------------------
    def to_dict(self) -> dict:
        return {
            "schema_version": SCHEMA_VERSION,
            "case_number": self.case_number,
            "case_name": self.case_name,
            "investigator": self.investigator,
            "analysis_date": to_iso(self.analysis_date),
            "evidence_type": self.evidence_type,
            "description": self.description,
            "observations": self.observations,
            "organization": self.organization,
            "authority": self.authority,
            "case_reference": self.case_reference,
            "locality": self.locality,
            "context": self.context,
            "created_at": to_iso(self.created_at),
            "updated_at": to_iso(self.updated_at),
            "evidence": [e.to_dict() for e in self.evidence],
            "custody_log": [c.to_dict() for c in self.custody_log],
        }

    @classmethod
    def from_dict(cls, d: dict) -> "Case":
        return cls(
            case_number=d["case_number"],
            case_name=d["case_name"],
            investigator=d["investigator"],
            analysis_date=from_iso(d.get("analysis_date")) or utc_now(),
            evidence_type=d.get("evidence_type", EVIDENCE_TYPES[0]),
            description=d.get("description", ""),
            observations=d.get("observations", ""),
            organization=d.get("organization", ""),
            authority=d.get("authority", ""),
            case_reference=d.get("case_reference", ""),
            locality=d.get("locality", ""),
            context=d.get("context", "") if d.get("context", "") in CASE_CONTEXTS else "",
            created_at=from_iso(d.get("created_at")) or utc_now(),
            updated_at=from_iso(d.get("updated_at")) or utc_now(),
            evidence=[EvidenceItem.from_dict(e) for e in d.get("evidence", [])],
            custody_log=[CustodyEntry.from_dict(c) for c in d.get("custody_log", [])],
        )


class CaseManager:
    """Crea, persiste y carga casos; registra y verifica evidencias."""

    def __init__(self, base_dir: str | os.PathLike = "cases"):
        self.base_dir = Path(base_dir)
        self.base_dir.mkdir(parents=True, exist_ok=True)

    # --- rutas -------------------------------------------------------------
    def case_dir(self, case_number: str) -> Path:
        if not CASE_NUMBER_RE.match(case_number):
            raise CaseValidationError(f"Número de caso inválido: {case_number!r}")
        return self.base_dir / case_number

    def reports_dir(self, case: Case) -> Path:
        path = self.case_dir(case.case_number) / "reports"
        path.mkdir(parents=True, exist_ok=True)
        return path

    def exports_dir(self, case: Case) -> Path:
        path = self.case_dir(case.case_number) / "exports"
        path.mkdir(parents=True, exist_ok=True)
        return path

    # --- ciclo de vida del caso ----------------------------------------------
    def next_case_number(self, prefix: str = "CASO") -> str:
        year = utc_now().year
        existing = [p.name for p in self.base_dir.glob(f"{prefix}-{year}-*") if p.is_dir()]
        nums = [int(n.rsplit("-", 1)[-1]) for n in existing if n.rsplit("-", 1)[-1].isdigit()]
        return f"{prefix}-{year}-{(max(nums) + 1 if nums else 1):04d}"

    def create_case(self, case_number: str, case_name: str, investigator: str, *,
                    evidence_type: str = EVIDENCE_TYPES[0], description: str = "",
                    observations: str = "", organization: str = "",
                    authority: str = "", case_reference: str = "", locality: str = "",
                    analysis_date: Optional[datetime] = None, context: str = "") -> Case:
        case = Case(
            case_number=case_number.strip(),
            case_name=case_name.strip(),
            investigator=investigator.strip(),
            analysis_date=analysis_date or utc_now(),
            evidence_type=evidence_type,
            description=description.strip(),
            observations=observations.strip(),
            organization=organization.strip(),
            authority=authority.strip(),
            case_reference=case_reference.strip(),
            locality=locality.strip(),
            context=context if context in CASE_CONTEXTS else "",
        )
        case.validate()
        if (self.case_dir(case.case_number) / CASE_FILE).exists():
            raise CaseValidationError(f"Ya existe un caso con el número {case.case_number}.")
        case.log_action("CASO_CREADO", f"Caso '{case.case_name}' abierto.")
        self.save(case)
        return case

    def save(self, case: Case) -> Path:
        """Guarda el caso de forma atómica (escritura temporal + reemplazo)."""
        case.validate()
        directory = self.case_dir(case.case_number)
        directory.mkdir(parents=True, exist_ok=True)
        target = directory / CASE_FILE
        fd, tmp = tempfile.mkstemp(dir=directory, prefix=".case-", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(case.to_dict(), fh, ensure_ascii=False, indent=2)
            os.replace(tmp, target)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise
        return target

    def load(self, case_number: str) -> Case:
        path = self.case_dir(case_number) / CASE_FILE
        if not path.exists():
            raise FileNotFoundError(f"No existe el caso {case_number}")
        with path.open(encoding="utf-8") as fh:
            case = Case.from_dict(json.load(fh))
        ok, broken = case.verify_custody_chain()
        if not ok:
            case.log_action("ALERTA_CUSTODIA",
                            f"Cadena de custodia inconsistente desde la entrada {broken}.",
                            actor="sistema")
        return case

    def list_cases(self) -> list[dict]:
        """Resumen de los casos existentes (para la pantalla de inicio de la GUI)."""
        result = []
        for path in sorted(self.base_dir.glob(f"*/{CASE_FILE}")):
            try:
                with path.open(encoding="utf-8") as fh:
                    d = json.load(fh)
                result.append({
                    "case_number": d["case_number"],
                    "case_name": d["case_name"],
                    "investigator": d["investigator"],
                    "updated_at": d.get("updated_at"),
                    "evidence_count": len(d.get("evidence", [])),
                })
            except (OSError, ValueError, KeyError):
                continue
        return result

    # --- evidencias ----------------------------------------------------------
    def register_evidence(self, case: Case, file_path: str | os.PathLike, *,
                          notes: str = "",
                          progress: Optional[ProgressCallback] = None) -> EvidenceItem:
        """Identifica la evidencia y calcula su hash PRE-análisis."""
        item = identify_evidence(file_path, registered_by=case.investigator)
        item.notes = notes
        for existing in case.evidence:
            if existing.source_path == item.source_path:
                raise CaseValidationError(f"La evidencia ya está registrada: {item.file_name}")

        case.log_action("EVIDENCIA_IDENTIFICADA",
                        f"{item.file_name} ({item.file_size} bytes) desde {item.source_path}",
                        item.evidence_id)
        pre = compute_hashes(item.source_path, HashStage.PRE_ANALYSIS, progress=progress)
        item.hashes.append(pre)
        case.log_action(HASH_ACTIONS[HashStage.PRE_ANALYSIS],
                        f"MD5={pre.md5} SHA1={pre.sha1} SHA256={pre.sha256}",
                        item.evidence_id)
        case.evidence.append(item)
        self.save(case)
        return item

    def verify_evidence(self, case: Case, evidence_id: str,
                        stage: HashStage = HashStage.POST_ANALYSIS,
                        progress: Optional[ProgressCallback] = None) -> IntegrityResult:
        """Recalcula los hashes y los compara con el registro PRE-análisis."""
        item = case.get_evidence(evidence_id)
        if item.pre_hash is None:
            raise RuntimeError(f"La evidencia {evidence_id} no tiene hash PRE registrado.")
        current = compute_hashes(item.source_path, stage, progress=progress)
        item.hashes.append(current)
        result = compare_records(item.pre_hash, current)
        case.log_action(HASH_ACTIONS.get(stage, f"HASH_{stage.name}"), result.verdict,
                        evidence_id)
        self.save(case)
        return result
