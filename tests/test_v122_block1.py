"""Regresiones del Bloque 1 (v1.2.2): §1.1 AD-002 y §1.2 AF-002.

Todo en memoria con ``tests/factories.py``: ningún caso depende del corpus de muestras.
"""

from __future__ import annotations

import random

import pytest

from evtx_analyzer.analysis.contamination import RECORD_COUNT_MISMATCH
from evtx_analyzer.analysis.detectors import (AuditPolicyChangeDetector, DetectionConfig,
                                              DetectionContext, LogGapDetector)
from evtx_analyzer.analysis.engine import ForensicAnalyzer
from evtx_analyzer.analysis.record_gaps import record_id_gaps
from evtx_analyzer.analysis.sid_resolver import SidResolver
from evtx_analyzer.analysis.timeline import Timeline
from evtx_analyzer.core.audit_policy import parse_4719, subcategory_name
# Cierre de B2 (0.6): UNRESOLVED_GUID no tenía uso en audit_policy; vive en message_codes,
# donde lo usa schema_guid_name. La aserción sigue comprobando lo mismo.
from evtx_analyzer.core.message_codes import UNRESOLVED_GUID
from evtx_analyzer.core.case_manager import Case
from evtx_analyzer.core.models import EventCategory, Severity, evidence_key
from evtx_analyzer.parser.evtx_reader import ParseStats
from evtx_analyzer.reporting.model import _answer
from factories import iter_ids, make_event, make_sequence

GUID = "{{0CCE92{}-69AE-11D9-BED3-505054503030}}"
LOGON, SPECIAL, PROC, SAM = GUID.format("15"), GUID.format("1B"), GUID.format("2B"), \
    GUID.format("20")
SYSMON = "Microsoft-Windows-Sysmon/Operational"


def ctx(events, **kw) -> DetectionContext:
    tl = Timeline(events)
    return DetectionContext(tl, SidResolver(tl), DetectionConfig(), True, **kw)


def policy(code: str, guid: str, i: int, actor="TEST\\DC1$", rid=None):
    return make_event(4719, i, record_id=rid or 100 + i, subject_name=actor,
                      AuditPolicyChanges=code, SubcategoryGuid=guid)


def gpo_burst(extra=()):
    """6 × %%8449 + 2 × %%8451 aplicados por la cuenta de equipo (reaplicación de GPO)."""
    guids = [LOGON, SPECIAL, PROC, SAM, GUID.format("16"), GUID.format("17")]
    evs = [policy("%%8449", g, i) for i, g in enumerate(guids)]
    evs += [policy("%%8451", LOGON, 6), policy("%%8451", PROC, 7)]
    return evs + list(extra)


def case() -> Case:
    return Case(case_number="C-1", case_name="Bloque 1", investigator="Ana", evidence_type="EVTX")


# --- §1.1 AD-002 --------------------------------------------------------------------------

def test_subcategory_guid_resolved_by_name_and_unknown_marked():
    assert subcategory_name("%{0cce9215-69ae-11d9-bed3-505054503030}") == "Logon"
    assert subcategory_name(PROC) == "Process Creation"
    unknown = subcategory_name("{12345678-1234-1234-1234-123456789abc}")
    # Lote de cierre B2 (3): formato «subcategoría <GUID> (no catalogada)», sin llaves.
    assert unknown == "subcategoría 12345678-1234-1234-1234-123456789ABC (no catalogada)"
    assert "{" not in unknown and UNRESOLVED_GUID not in unknown
    change = parse_4719({"AuditPolicyChanges": "%%8449, %%8450", "SubcategoryGuid": SAM})
    assert change.subcategory == "SAM" and change.has_removal
    assert change.removals == ("error quitado",)


def test_only_additions_never_map_to_t1562():
    [f] = AuditPolicyChangeDetector().detect(ctx([policy("%%8449", LOGON, 0)]))
    assert f.rule_id == "AD-002b" and f.severity is Severity.INFO
    assert f.mitre_attack == "" and f.category is not EventCategory.ANTI_FORENSICS


def test_gpo_fixture_additions_only_then_one_removal_raises_high():
    found = AuditPolicyChangeDetector().detect(ctx(gpo_burst()))
    assert [f.rule_id for f in found] == ["AD-002b"]
    [f] = found
    assert not any("T1562" in x.mitre_attack for x in found)
    assert "reaplicación de una directiva de grupo (GPO)" in f.description
    for name in ("Logon", "Special Logon", "Process Creation", "SAM", "Logoff",
                 "Account Lockout"):
        assert name in f.description
    assert "subcategoría(s)" not in f.description and "%{" not in f.description
    assert f.extra["changes"] == 8 and f.extra["removed"] == 0

    found = AuditPolicyChangeDetector().detect(
        ctx(gpo_burst([policy("%%8448", PROC, 8)])))
    [f] = found
    assert f.rule_id == "AD-002" and f.severity is Severity.HIGH
    assert f.mitre_attack.startswith("T1562.002")
    assert f.extra["removed_subcategories"] == ["Process Creation"]
    assert "retiró auditoría" in f.description and "Process Creation" in f.description
    assert f.record_ids == sorted(f.record_ids)


def test_tampering_proposition_ignores_additions_only():
    result = ForensicAnalyzer().analyze_events(gpo_burst())
    verdict, basis, _ = _answer("tampering", case(), result, {},
                                {"log_clears": 0, "record_gaps": []}, [])
    assert verdict == "NO", basis


# --- §1.2 AF-002: función pura ------------------------------------------------------------

def test_gap_count_55_ids_in_span_1254_is_1199():
    rng = random.Random(55)
    ids = [1000, 2253] + rng.sample(range(1001, 2253), 53)
    r = record_id_gaps(ids)
    assert (r.span, r.unique, r.missing) == (1254, 55, 1199)


def test_gap_count_4_ids_in_span_51_is_47():
    r = record_id_gaps([10, 11, 40, 60])
    assert (r.span, r.missing) == (51, 47)
    assert r.ranges == ((12, 39), (41, 59))


def test_duplicates_counted_once():
    r = record_id_gaps([5, 5, 6, 9, 9, 9])
    assert r.missing == 2 and r.duplicates == {5: 2, 9: 3} and r.ranges == ((7, 8),)


@pytest.mark.parametrize("seed", range(40))
def test_gap_invariant_on_generated_sequences(seed):
    rng = random.Random(seed)
    base = rng.randint(1, 10**6)
    ids = [base + rng.randint(0, rng.choice([5, 50, 5000])) for _ in range(rng.randint(1, 300))]
    ids += rng.sample(ids, min(len(ids), rng.randint(0, 5)))       # duplicados
    r = record_id_gaps(ids)
    present = set(ids)
    assert r.missing + len(present) == max(ids) - min(ids) + 1
    flat = [i for a, b in r.ranges for i in range(a, b + 1)]
    assert len(flat) == r.missing and not present & set(flat)
    assert all(a <= b < c for (a, b), (c, _) in zip(r.ranges, r.ranges[1:]))


# --- §1.2 AF-002: detector ----------------------------------------------------------------

def test_two_channels_in_one_file_are_independent_sequences():
    sysmon = make_sequence(ids=[329900 + i for i in (0, 1, 2, 3, 5, 6, 7, 8, 9, 10)],
                           channel=SYSMON, event_id=1, source_file="mixed.evtx")
    security = make_sequence(ids=[619500, 619501, 619502, 619503, 619504],
                             source_file="mixed.evtx")
    found = [f for f in LogGapDetector().detect(ctx(sysmon + security)) if f.rule_id == "AF-002"]
    [f] = found
    assert f.extra["channel"] == SYSMON and f.extra["gap_ranges"] == [[329904, 329904]]
    assert f.extra["missing_records"] == 1


def test_record_ids_always_ascending_even_if_timestamps_are_not():
    evs = make_sequence(ids=[10, 20, 30])
    evs[0].timestamp, evs[2].timestamp = evs[2].timestamp, evs[0].timestamp
    [f] = [x for x in LogGapDetector().detect(ctx(evs)) if x.rule_id == "AF-002"]
    assert f.record_ids == [10, 20, 30] and f.extra["missing_records"] == 18


def test_filtered_export_is_informative_file_integrity():
    evs = make_sequence(ids=iter_ids("1-3,10-12,20"))
    # A′2 (ronda 5): las claves de archivo pasan por evidence_key(), igual que en el motor.
    key = evidence_key("Security.evtx")
    [f] = [x for x in LogGapDetector().detect(ctx(evs, filtered_sources=frozenset({key})))
           if x.rule_id == "AF-002"]
    assert f.severity is Severity.INFO and f.category is EventCategory.FILE_INTEGRITY
    assert f.mitre_attack == "" and f.extra["looks_filtered"]


def test_t1070_only_with_clear_in_same_channel_and_window():
    evs = make_sequence(ids=iter_ids("1-5,50-55"), step_seconds=60)
    [plain] = [x for x in LogGapDetector().detect(ctx(evs)) if x.rule_id == "AF-002"]
    assert plain.mitre_attack == "" and plain.category is EventCategory.FILE_INTEGRITY

    other = make_event(104, 300, channel="System", record_id=900, source_file="System.evtx",
                       Channel="Application")
    [f] = [x for x in LogGapDetector().detect(ctx(evs + [other])) if x.rule_id == "AF-002"
           and x.extra["channel"] == "Security"]
    assert f.mitre_attack == ""

    clear = make_event(1102, 300, record_id=56, provider="Microsoft-Windows-Eventlog")
    found = [x for x in LogGapDetector().detect(ctx(evs + [clear])) if x.rule_id == "AF-002"]
    [f] = found
    assert f.mitre_attack.startswith("T1070") and f.severity is Severity.MEDIUM
    assert f.category is EventCategory.ANTI_FORENSICS and f.extra["correlated_clears"] == [56]


def test_long_range_list_goes_to_annex_not_truncated():
    ids = [i * 3 for i in range(1, 20)]          # 18 tramos de 2 faltantes
    [f] = [x for x in LogGapDetector().detect(ctx(make_sequence(ids=ids)))
           if x.rule_id == "AF-002"]
    assert len(f.extra["gap_ranges"]) == 18 and f.extra["missing_records"] == 36
    # A′11: el motor ya no conoce la numeración de anexos del informe; cita el anexo de tramos.
    assert ("y 8 tramos más (lista completa en el anexo de tramos de EventRecordID "
            "faltantes)") in f.description
    assert "..." not in f.description


def test_record_count_mismatch_is_a_diagnostic_not_a_finding():
    # A5: la clave de archivo es la ruta completa, igual en eventos y en ParseStats.
    evs = make_sequence(ids=iter_ids("1-5,50-55"), source_file="/evidencia/Security.evtx")
    stats = ParseStats(file_path="/evidencia/Security.evtx", records_seen=40)
    result = ForensicAnalyzer().analyze_events(evs, parse_stats=[stats])
    assert not [f for f in result.findings if f.rule_id == "AF-002"]
    [w] = [w for w in result.warnings if w.code == RECORD_COUNT_MISMATCH]
    # El diagnóstico cita la ruta real del archivo, no la clave de comparación: la clave
    # depende del sistema (en Windows va en minúsculas) y el diagnóstico se lee en el
    # informe. Así la aserción vale igual en Windows y en Linux.
    assert w.details == {"file": "Security.evtx", "path": "/evidencia/Security.evtx",
                         "records_seen": 40, "in_timeline": 11}

    stats = ParseStats(file_path="/evidencia/Security.evtx", records_seen=11)
    result = ForensicAnalyzer().analyze_events(evs, parse_stats=[stats])
    assert [f for f in result.findings if f.rule_id == "AF-002"]
    assert not [w for w in result.warnings if w.code == RECORD_COUNT_MISMATCH]


def test_tampering_gaps_indicios_unless_filtered_export():
    evs = make_sequence(ids=iter_ids("1-5,50-55"))
    anti = {"log_clears": 0, "record_gaps": [1]}
    result = ForensicAnalyzer().analyze_events(evs)
    assert _answer("tampering", case(), result, {}, anti, [])[0] == "INDICIOS"

    stats = ParseStats(file_path="Security.evtx", records_seen=11, early_record_gaps=1)
    result = ForensicAnalyzer().analyze_events(evs, parse_stats=[stats])
    verdict, basis, _ = _answer("tampering", case(), result, {}, anti, [])
    assert verdict == "NO" and "exportación filtrada" in basis
