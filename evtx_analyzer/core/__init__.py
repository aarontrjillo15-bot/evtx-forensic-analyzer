"""Núcleo forense: caso, evidencia, integridad y modelo de datos."""

from .case_manager import Case, CaseManager, CaseValidationError, CustodyEntry
from .evidence import EvidenceItem, EvtxHeaderInfo, identify_evidence, read_evtx_header
from .hash_verifier import (
    HashRecord,
    HashStage,
    HashVerifier,
    IntegrityResult,
    compute_hashes,
)
from .models import (
    EventCategory,
    EvtxEvent,
    Finding,
    LogonType,
    Severity,
)
from .event_catalog import EVENT_CATALOG, EventDefinition, get_definition

__all__ = [
    "Case", "CaseManager", "CaseValidationError", "CustodyEntry",
    "EvidenceItem", "EvtxHeaderInfo", "identify_evidence", "read_evtx_header",
    "HashRecord", "HashStage", "HashVerifier", "IntegrityResult", "compute_hashes",
    "EventCategory", "EvtxEvent", "Finding", "LogonType", "Severity",
    "EVENT_CATALOG", "EventDefinition", "get_definition",
]
