import json

import pytest

from evtx_analyzer.core.case_manager import CaseManager, CaseValidationError


@pytest.fixture
def manager(tmp_path):
    return CaseManager(tmp_path / "cases")


def new_case(manager, number="CASO-2026-0001"):
    return manager.create_case(number, "Intrusión RDP servidor contable", "A. Investigador",
                               description="Sospecha de acceso no autorizado",
                               observations="Copia obtenida en vivo")


def test_create_and_load(manager):
    case = new_case(manager)
    loaded = manager.load(case.case_number)
    assert loaded.case_name == case.case_name
    assert loaded.custody_log[0].action == "CASO_CREADO"
    assert manager.list_cases()[0]["case_number"] == "CASO-2026-0001"


@pytest.mark.parametrize("number,name,inv", [
    ("x", "Caso", "Inv"), ("CASO-1", "", "Inv"), ("CASO-1", "Caso", " "), ("../etc", "C", "I"),
])
def test_validation(manager, number, name, inv):
    with pytest.raises(CaseValidationError):
        manager.create_case(number, name, inv)


def test_duplicate_case(manager):
    new_case(manager)
    with pytest.raises(CaseValidationError):
        new_case(manager)


def test_next_case_number(manager):
    first = manager.next_case_number()
    new_case(manager, first)
    assert manager.next_case_number().endswith("0002")


def test_register_and_verify_evidence(manager, evtx_file):
    case = new_case(manager)
    item = manager.register_evidence(case, evtx_file)
    assert item.pre_hash is not None
    result = manager.verify_evidence(case, item.evidence_id)
    assert result.is_intact
    actions = [e.action for e in manager.load(case.case_number).custody_log]
    assert actions == ["CASO_CREADO", "EVIDENCIA_IDENTIFICADA",
                       "HASH_PRE_ANALISIS", "HASH_POST_ANALYSIS"]
    with pytest.raises(CaseValidationError):
        manager.register_evidence(case, evtx_file)


def test_tampered_evidence(manager, evtx_file):
    case = new_case(manager)
    item = manager.register_evidence(case, evtx_file)
    evtx_file.write_bytes(evtx_file.read_bytes() + b"x")
    result = manager.verify_evidence(case, item.evidence_id)
    assert not result.is_intact and not result.size_matches


def test_custody_chain_tamper_detection(manager):
    case = new_case(manager)
    case.log_action("NOTA", "Revisión inicial")
    manager.save(case)
    path = manager.case_dir(case.case_number) / "case.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["custody_log"][0]["details"] = "texto alterado"
    path.write_text(json.dumps(data), encoding="utf-8")
    assert manager.load(case.case_number).verify_custody_chain() == (False, 1)
