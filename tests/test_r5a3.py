"""Regresiones del lote R5-A‴ (cierre de la ronda de corrección). Todo en memoria."""

from __future__ import annotations

import io
import re
import shutil
import subprocess
import sys
import tokenize
from datetime import datetime, timezone
from pathlib import Path

import pytest

# P0.6: se retira la importación sin uso de LogGapDetector.
from evtx_analyzer.analysis.detectors import (DetectionConfig, DetectionContext,
                                              ScheduledTaskCreateDetector)
from evtx_analyzer.analysis.engine import ForensicAnalyzer
from evtx_analyzer.analysis.sid_resolver import (SidResolver, is_machine_account,
                                                 usable_account_name)
from evtx_analyzer.analysis.timeline import Timeline
from evtx_analyzer.core.case_manager import Case
from evtx_analyzer.core.event_catalog import CH_DEFENDER, CH_SYSMON
from evtx_analyzer.core.models import Severity
from evtx_analyzer.parser.evtx_reader import ParseStats
from evtx_analyzer.reporting import build_report
from evtx_analyzer.reporting.model import ACTOR_NOT_RECORDED, CHRONOLOGY_COMPUTERS_MAX
from evtx_analyzer.reporting.pdf import cell_char_cap
from factories import iter_ids, make_event, make_sequence
from test_v122_evidence import TASK_XML

WHEN = datetime(2026, 12, 18, 12, 0, tzinfo=timezone.utc)
ROOT = Path(__file__).resolve().parents[1]


def ctx(events, **kw):
    tl = Timeline(events)
    return DetectionContext(tl, SidResolver(tl), DetectionConfig(), True, **kw)


def case():
    return Case(case_number="C-R5A3", case_name="Ronda 5 A‴", investigator="Ana",
                evidence_type="EVTX")


def _clear(t, rid, source_file, computer="DC1.test.local"):
    return make_event(1102, t, record_id=rid, provider="Microsoft-Windows-Eventlog",
                      SubjectUserName="ana", SubjectDomainName="CORP",
                      source_file=source_file, computer=computer)


def _copy_with_clear(name, computer="DC1.test.local"):
    path = f"/casos/{name}"
    evs = make_sequence(ids=iter_ids("1-5,40-44"), source_file=path, computer=computer)
    evs.append(_clear(evs[5].timestamp.timestamp() - evs[0].timestamp.timestamp() + 1, 45,
                      path, computer))
    return path, evs


# --- 1. La cabecera prima sobre el vaciado ------------------------------------------------------

def test_incomplete_copy_with_clear_is_informative():
    path, evs = _copy_with_clear("ACL.evtx")
    stats = ParseStats(file_path=path, records_seen=11, records_expected=11,
                       records_renumbered=11)
    [f] = [x for x in ForensicAnalyzer().analyze_events(evs, parse_stats=[stats]).findings
           if x.rule_id == "AF-002"]
    assert f.severity is Severity.INFO and f.extra["state"] == "copia_incompleta_vaciado"
    assert f.extra["correlated_clears"] == [45]
    assert f.mitre_attack == "" and f.category.name == "FILE_INTEGRITY"
    assert "AF-001" in f.description and "copia renumerada" in f.description


def test_header_complete_with_clear_stays_medium_antiforensic():
    path, evs = _copy_with_clear("ACL.evtx")
    stats = ParseStats(file_path=path, records_seen=11, records_expected=11)
    [f] = [x for x in ForensicAnalyzer().analyze_events(evs, parse_stats=[stats]).findings
           if x.rule_id == "AF-002"]
    assert f.severity is Severity.MEDIUM and f.extra["state"] == "vaciado"
    assert f.mitre_attack.startswith("T1070") and f.category.name == "ANTI_FORENSICS"


def test_aggregate_of_thirteen_incomplete_copies_with_clears_is_informative():
    evs, stats = [], []
    for i in range(13):
        path, e = _copy_with_clear(f"S{i}.evtx", computer=f"WS{i}.test.local")
        evs += e
        stats.append(ParseStats(file_path=path, records_seen=11, records_expected=11,
                                records_renumbered=11))
    result = ForensicAnalyzer().analyze_events(evs, parse_stats=stats)
    [f] = [x for x in result.findings if x.rule_id == "AF-002"]
    assert len(f.extra["sequences"]) == 13
    assert f.severity is Severity.INFO and f.mitre_attack == ""
    assert f.category.name == "FILE_INTEGRITY"
    report = build_report(case(), result, generated_at=WHEN)
    row = report["annexes"]["gap_ranges"][0]  # P0.6
    assert row["state"] == "Copia incompleta (con vaciado del canal en la ventana)"


# --- 2. Actor de fuentes externas ---------------------------------------------------------------

def _as_system(ev):
    ev.user_sid = "S-1-5-18"          # UserID del servicio que escribe el evento
    return ev


def _sysmon(eid, rid=1, **data):
    return _as_system(make_event(eid, rid, record_id=rid, channel=CH_SYSMON, computer="WS1",
                                 provider="Microsoft-Windows-Sysmon",
                                 source_file="Sysmon.evtx", **data))


def _row(evs, rule):
    report = build_report(case(), ForensicAnalyzer().analyze_events(evs), generated_at=WHEN)
    [row] = [r for r in report["analysis"]["findings"] if r["rule_id"] == rule]
    return row, report


LSASS = dict(SourceImage="C:\\t\\procdump.exe", GrantedAccess="0x1fffff",
             TargetImage="C:\\Windows\\System32\\lsass.exe")


def test_sysmon10_actor_is_source_user():
    row, report = _row([_sysmon(10, SourceUser="PC04\\IEUser", **LSASS)], "TL-001")
    assert row["actor"] == "PC04\\IEUser"
    assert "S-1-5-18" not in row["actor"] and "SYSTEM" not in row["actor"]


def test_sysmon10_without_source_user_is_not_recorded():
    row, report = _row([_sysmon(10, **LSASS)], "TL-001")
    assert row["actor"] == ACTOR_NOT_RECORDED
    actors = [a for a in report["analysis"]["active_users"] if a["rule_id"] == "TL-001"]
    assert all("S-1-5-18" not in a["actor"] and "SYSTEM" not in " ".join(a["accounts"])
               for a in actors)


def test_sysmon1_actor_is_user_or_not_recorded():
    row, _ = _row([_sysmon(1, Image="C:\\t\\mimikatz.exe", CommandLine="mimikatz.exe",
                           User="CORP\\bob")], "TL-001")
    assert row["actor"] == "CORP\\bob"
    row, _ = _row([_sysmon(1, Image="C:\\t\\mimikatz.exe", CommandLine="mimikatz.exe")],
                  "TL-001")
    assert row["actor"] == ACTOR_NOT_RECORDED


def test_defender_actor_not_recorded_and_detection_user_as_context():
    # Lote de cierre B2 (1.b): «Detection User» es el contexto de la detección, no el actor;
    # va en su propio campo y «Ejecutado por» declara que el evento no registra actor.
    base = dict(channel=CH_DEFENDER, provider="Microsoft-Windows-Windows Defender",
                source_file="Defender.evtx",
                **{"Threat Name": "HackTool:Win32/Mimikatz", "Severity Name": "High"})
    row, _ = _row([_as_system(make_event(1116, 0, record_id=1, **base,
                                         **{"Detection User": "WS\\eve"}))], "MW-001")
    assert row["actor"] == ACTOR_NOT_RECORDED and row["detection_context"] == "WS\\eve"
    row, _ = _row([_as_system(make_event(1116, 0, record_id=1, **base))], "MW-001")
    assert row["actor"] == ACTOR_NOT_RECORDED and "S-1-5-18" not in row["actor"]
    assert row["detection_context"] == ""


# --- 3. Anexo de SID sin nombres inventados -----------------------------------------------------

def test_sid_annex_unusable_name_keeps_aliases():
    sid = "S-1-5-21-308926384-506822093-3341789130-107103"
    evs = [make_event(4720, 0, record_id=1, SubjectUserName="WS$", TargetUserName="backdoor",
                      TargetDomainName="3B", TargetSid=sid),
           make_event(4738, 60, record_id=2, SubjectUserName="WS$", TargetUserName="$",
                      TargetDomainName="3B", TargetSid=sid)]
    assert not is_machine_account("3B\\$")
    report = build_report(case(), ForensicAnalyzer().analyze_events(evs), generated_at=WHEN)
    rows = [r for r in report["annexes"]["sid_map"] if r["sid"] == sid]
    assert len(rows) == 1
    # P0.2 (cierre R5-A‴): si alguna observación del SID trae nombre utilizable, ese es el
    # principal; «$» se descarta y no figura como alias ni como «nombre no registrado».
    assert rows[0]["account"] == "3B\\backdoor"
    [raw] = [r for r in ForensicAnalyzer().analyze_events(evs).resolver.annex_rows()
             if r["sid"] == sid]
    assert raw["kind"] == "cuenta" and raw["account"] == "3B\\backdoor"
    assert all(usable_account_name(a) for a in raw["aliases"])
    assert "3B\\$" not in raw["aliases"]


# --- 4. Presentación ----------------------------------------------------------------------------

def test_executive_chronology_af002_has_no_file_names_and_counts_computers():
    evs, stats = [], []
    for i in range(14):
        path = f"/casos/Copia_{i}.evtx"
        evs += make_sequence(ids=iter_ids("1-3,9-10"), source_file=path,
                             computer=f"WS{i}.test.local")
        stats.append(ParseStats(file_path=path, records_seen=5, records_expected=5))
    report = build_report(case(), ForensicAnalyzer().analyze_events(evs, parse_stats=stats),
                          generated_at=WHEN)
    [row] = [r for r in report["executive"]["chronology"] if r["fact"].startswith("Integridad")]
    assert ".evtx" not in row["meaning"] and "Por estado" in row["meaning"]
    assert row["actor"] == "No aplicable"
    assert len(row["computer"].split(", ")) <= CHRONOLOGY_COMPUTERS_MAX
    assert row["computer"] == "14 equipos"


def test_task_writable_check_looks_at_binary_not_arguments():
    xml = TASK_XML.replace("C:\\Users\\Public\\e.exe",
                           "C:\\Windows\\System32\\cmd.exe /c dir &gt; %TEMP%\\x.txt")
    ev = make_event(4698, 0, record_id=1, SubjectUserName="bob", SubjectDomainName="CORP",
                    TaskName="\\Inventario", TaskContent=xml)
    [f] = ScheduledTaskCreateDetector().detect(ctx([ev]))
    assert f.severity < Severity.HIGH
    xml = TASK_XML.replace("C:\\Users\\Public\\e.exe",
                           "cmd.exe /C tasklist &gt; %windir%\\Temp\\x.tmp")
    ev = make_event(4698, 0, record_id=1, SubjectUserName="bob", SubjectDomainName="CORP",
                    TaskName="\\CYAlyNSS", TaskContent=xml)
    [f] = ScheduledTaskCreateDetector().detect(ctx([ev]))
    assert f.severity is Severity.MEDIUM


def test_sessions_annex_matches_its_heading():
    evs = [make_event(4624, i, record_id=i + 1, TargetUserName=f"u{i}", TargetDomainName="C",
                      LogonType=str(t), TargetLogonId=f"0x{i + 10:x}", IpAddress="10.0.0.9")
           for i, t in enumerate((2, 3, 10, 5, 3))]
    report = build_report(case(), ForensicAnalyzer().analyze_events(evs), generated_at=WHEN)
    ax = report["annexes"]
    assert "de red" in ax["sessions_heading"] and "RDP" in ax["sessions_heading"]
    assert ax["sessions"]
    assert all(s["privileged"] or s["logon_type"] in (3, 8, 10) for s in ax["sessions"])


# --- 5. Compatibilidad con la versión mínima y tope de celda ------------------------------------

def _min_python() -> tuple[int, int]:
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    m = re.search(r'requires-python\s*=\s*">=\s*(\d+)\.(\d+)', text)
    return (int(m.group(1)), int(m.group(2))) if m else (3, 12)


def _pep701_violations(path: Path) -> list[str]:
    """f-strings que reutilizan su comilla o llevan barra invertida en una expresión."""
    bad, stack = [], []
    for tok in tokenize.generate_tokens(io.StringIO(path.read_text(encoding="utf-8")).readline):
        kind = tokenize.tok_name.get(tok.type, "")
        if kind == "FSTRING_START":
            quote = tok.string.lstrip("rRbBfFuU")[:1]
            if stack and quote in stack:
                bad.append(f"{path.name}:{tok.start[0]}")
            stack.append(quote)
        elif kind == "FSTRING_END":
            stack.pop()
        elif stack and kind == "STRING":
            quote = tok.string.lstrip("rRbBfFuU")[:1]
            if quote in stack or "\\" in tok.string:
                bad.append(f"{path.name}:{tok.start[0]}")
    return list(dict.fromkeys(bad))  # P0.6: una línea por violación, sin duplicados


@pytest.mark.skipif(sys.version_info < (3, 12), reason="tokenize de f-strings desde 3.12")
def test_no_pep701_fstrings_while_supporting_older_python():
    if _min_python() >= (3, 12):
        pytest.skip("requires-python ya exige 3.12")
    bad = [v for p in sorted((ROOT / "evtx_analyzer").rglob("*.py"))
           for v in _pep701_violations(p)]
    assert not bad, bad


def _minimum_interpreter() -> list[str] | None:
    """Orden de invocación del intérprete de la versión mínima, o ``None`` si no está.

    En Windows no existe ningún ``python3.10.exe``: los intérpretes se eligen con el lanzador
    (``py -3.10``). Buscando solo por nombre, esta prueba se omitía allí siempre, tuviera o no
    instalada esa versión, y callaba en toda una plataforma.
    """
    major, minor = _min_python()
    for version in (f"{major}.{minor}", f"{major}.{minor + 1}"):
        exe = shutil.which(f"python{version}")
        if exe:
            return [exe]
        lanzador = shutil.which("py")
        if lanzador and subprocess.run([lanzador, f"-{version}", "-c", ""],
                                       capture_output=True).returncode == 0:
            return [lanzador, f"-{version}"]
    return None


def test_package_compiles_with_minimum_python():
    interprete = _minimum_interpreter()
    if interprete is None:
        pytest.skip("intérprete de la versión mínima no disponible")
    out = subprocess.run([*interprete, "-c", "import ast,pathlib,sys\n"
                          "for p in pathlib.Path(sys.argv[1]).rglob('*.py'):\n"
                          "    ast.parse(p.read_text(encoding='utf-8'), str(p))",
                          str(ROOT / "evtx_analyzer")], capture_output=True, text=True)
    assert out.returncode == 0, out.stderr


def test_narrow_column_with_long_cell_renders(tmp_path):
    pytest.importorskip("reportlab")
    from reportlab.platypus import SimpleDocTemplate
    from evtx_analyzer.reporting.pdf import _Builder
    b = _Builder({})
    b.table(("A", "B"), [("x" * 2400 + " fin", "corto")], (9, 91))
    SimpleDocTemplate(str(tmp_path / "t.pdf")).build(b.story)
    assert cell_char_cap(40) < 2400
