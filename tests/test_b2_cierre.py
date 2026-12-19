"""Lote de cierre del Bloque 2: actores externos, alias, nombres de SID, fusión, tope de
celda del PDF, recomendaciones e invariantes entre secciones. Sin dependencia del corpus."""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

import pytest

from evtx_analyzer.analysis import detectors as det
from evtx_analyzer.analysis.detectors import Detector, make_finding
from evtx_analyzer.analysis.engine import ForensicAnalyzer
from evtx_analyzer.analysis.identities import users_kpi
from evtx_analyzer.analysis.sid_resolver import SidResolver
from evtx_analyzer.core.case_manager import Case
from evtx_analyzer.core.event_catalog import CH_DEFENDER, CH_SYSMON
from evtx_analyzer.core.models import EventCategory, Severity
from evtx_analyzer.parser.evtx_reader import ParseStats
from evtx_analyzer.reporting import build_report, render_html
from evtx_analyzer.reporting import model as rm
from factories import make_event

WHEN = datetime(2026, 12, 18, 12, 0, tzinfo=timezone.utc)
DOM = "S-1-5-21-1111111111-2222222222-3333333333"
SYSTEM = dict(subject_sid="S-1-5-18", subject_name="CORP\\DC1$")


def case(context=""):
    return Case(case_number="C-B2C", case_name="Cierre B2", investigator="Ana",
                evidence_type="EVTX", context=context)


def _report(evs, context="", stats=None, when=WHEN):
    result = ForensicAnalyzer().analyze_events(evs, parse_stats=stats)
    return result, build_report(case(context), result, generated_at=when)


def _kpi(report, label):
    return next(k for k in report["executive"]["kpis"] if k["label"] == label)


def _sysmon10(rid, **data):
    ev = make_event(10, rid, record_id=rid, channel=CH_SYSMON, computer="WS1",
                    provider="Microsoft-Windows-Sysmon", source_file="Sysmon.evtx",
                    SourceImage="C:\\t\\procdump.exe", GrantedAccess="0x1fffff",
                    TargetImage="C:\\Windows\\System32\\lsass.exe", **data)
    ev.user_sid = "S-1-5-18"
    return ev


def _defender(rid, **data):
    ev = make_event(1116, rid, record_id=rid, channel=CH_DEFENDER, computer="WS1",
                    provider="Microsoft-Windows-Windows Defender", source_file="Def.evtx",
                    **{"Threat Name": "HackTool:Win32/Mimikatz", "Severity Name": "High"},
                    **data)
    ev.user_sid = "S-1-5-18"
    return ev


# --- 1. Actores de fuentes externas -------------------------------------------------------------

def _external_scenario():
    return [_sysmon10(1, SourceUser="PC04\\IEUser"),
            _defender(2, **{"Detection User": "WS\\eve", "Process Name": "C:\\x\\m.exe"}),
            make_event(4720, 30, record_id=3, TargetUserName="carol", TargetDomainName="CORP",
                       TargetSid=f"{DOM}-1300", subject_name="CORP\\admin",
                       subject_sid=f"{DOM}-500")]


def test_sysmon_source_user_is_actor_and_user_with_same_form():
    result, report = _report(_external_scenario())
    [card] = [r for r in report["analysis"]["findings"] if r["rule_id"] == "TL-001"]
    assert card["actor"] == "PC04\\IEUser"
    assert "PC04\\IEUser" in result.summary.users.names


def test_defender_detection_user_is_context_not_actor_nor_user():
    result, report = _report(_external_scenario())
    [card] = [r for r in report["analysis"]["findings"] if r["rule_id"] == "MW-001"]
    assert card["actor"] == rm.ACTOR_NOT_RECORDED
    assert card["detection_context"] == "WS\\eve"
    assert card["detection_process"] == "C:\\x\\m.exe"
    assert "Contexto de la detección: WS\\eve" in card["impact"]
    assert not any("eve" == n.split("\\")[-1].lower() for n in result.summary.users.names)


def test_panel_equals_actors_plus_only_affected_accounts():
    result, report = _report(_external_scenario())
    cards = report["analysis"]["findings"]
    actors = {c["actor"] for c in cards if c["actor"] not in (rm.ACTOR_NOT_RECORDED,
                                                               rm.NOT_APPLICABLE)}
    affected = {"CORP\\carol"}                       # solo figura como cuenta afectada
    assert actors == {"PC04\\IEUser", "CORP\\admin"}
    # Cierre de B2 (0.6): la tarjeta se busca por su etiqueta, no por su posición.
    assert _kpi(report, "Usuarios únicos")["value"] == str(len(actors | affected))
    assert set(result.summary.users.names) == actors | affected


# --- 2. key_of con alias ------------------------------------------------------------------------

def test_key_of_resolves_aliases_and_matches_proposition_six():
    sid = f"{DOM}-1001"
    ana = dict(subject_sid=sid, subject_name="CORP\\ana")
    evs = [make_event(4624, 0, record_id=1, TargetUserSid=sid, TargetUserName="ana",
                      TargetDomainName="CORP", LogonType="2", TargetLogonId="0x99", **SYSTEM),
           make_event(1102, 60, record_id=2, provider="Microsoft-Windows-Eventlog", **ana),
           make_event(4732, 120, record_id=3, subject_sid=sid, subject_name="CORP\\ana.r",
                      MemberSid=f"{DOM}-1300", MemberName="CN=eve,DC=corp",
                      TargetSid="S-1-5-32-544", TargetUserName="Administradores")]
    result, report = _report(evs)
    users = result.summary.users
    assert users.key_of("CORP\\ana") == users.key_of("CORP\\ana.r") == users.key_of("ana.r")
    assert users.key_of("CORP\\ana") == sid
    [prop6] = [c for c in report["conclusions"]["items"]
               if c["proposition"] == rm.PROPOSITIONS["active_user"]]
    # Bloque 3a (3.5): el veredicto es del conjunto cerrado («IDENTIFICADAS»); las cuentas
    # se leen del fundamento, que las enumera tras «Cuentas identificadas:».
    assert prop6["verdict"] == "IDENTIFICADAS"
    listed = re.search(rf"{rm.ACTIVE_ACCOUNTS_LEAD} (.*?)\. Hechos de severidad", prop6["basis"])
    names = [n.strip() for n in re.split(r", | y ", listed.group(1))]
    distinct = {users.key_of(n) for n in names} - {""}
    found = re.search(r"(\d+) (interviene|intervienen) en estos hechos", prop6["basis"])
    assert int(found.group(1)) == len(distinct) == 1


# --- 4. Nombre del SID independiente del orden --------------------------------------------------

SID = "S-1-5-21-308926384-506822093-3341789130-107103"


def _named(order):
    evs = [make_event(4738, k * 10, record_id=k + 1, TargetSid=SID,
                      TargetUserName=n.split("\\")[-1],
                      TargetDomainName=n.split("\\")[0] if "\\" in n else "-", **SYSTEM)
           for k, n in enumerate(order)]
    return evs


@pytest.mark.parametrize("order", [("3B\\backdoor", "backdoor"), ("backdoor", "3B\\backdoor")])
def test_sid_name_does_not_depend_on_arrival_order(order):
    evs = _named(order)
    r = SidResolver(evs)
    assert r.resolve(SID) == "3B\\backdoor" and r.conflicts() == {}
    result, report = _report(evs)
    assert not [f for f in result.findings if f.rule_id == "AN-002"]
    [row] = [x for x in report["annexes"]["sid_map"] if x["sid"] == SID]
    assert row["account"] == "3B\\backdoor"           # sin «(también registrado como …)»


def test_real_rename_changes_primary_and_fires_an002():
    evs = _named(("3B\\backdoor", "3B\\backdoor2"))
    assert SidResolver(evs).resolve(SID) == "3B\\backdoor2"
    result = ForensicAnalyzer().analyze_events(evs)
    assert [f for f in result.findings if f.rule_id == "AN-002"]


# --- 5. La fusión une las cuentas ---------------------------------------------------------------

class _TwoViews(Detector):
    """Dos hallazgos del mismo hecho (misma clave) con cuentas afectadas distintas."""
    rule_id = "AC-001"
    name = "prueba"

    def detect(self, ctx):
        evs = list(ctx.timeline)
        return [make_finding("AC-001", "Cuenta creada: eve", "d", Severity.MEDIUM,
                             EventCategory.ACCOUNT_MANAGEMENT, [ev], users=[user],
                             evidence=("TargetUserName",))
                for ev, user in zip(evs, ("CORP\\ana", "CORP\\bob"))]


def test_merged_finding_keeps_every_account_and_recommendation_names_them():
    evs = [make_event(4720, k, record_id=7, source_file=f"/c/{k}.evtx", TargetUserName="eve")
           for k in range(2)]
    result = ForensicAnalyzer(detectors=[_TwoViews()]).analyze_events(evs)
    [f] = result.findings
    assert f.affected_users == ["CORP\\ana", "CORP\\bob"] and f.event_count == 2
    report = build_report(case(), result, generated_at=WHEN)
    [rec] = report["recommendations"]["items"]
    assert "CORP\\ana" in rec["action"] and "CORP\\bob" in rec["action"]


# --- 6. Tope de celda del PDF medido ------------------------------------------------------------

def test_wide_glyph_cell_fits_measured_budget(tmp_path):
    pytest.importorskip("reportlab")
    from reportlab.pdfbase.pdfmetrics import stringWidth
    from reportlab.platypus import SimpleDocTemplate
    from evtx_analyzer.reporting.pdf import (CONTENT_W, PDF_CELL_MAX_LINES, PDF_CELL_PADDING,
                                             _Builder, _fonts, clip_cell)
    width = CONTENT_W * 0.09
    text = clip_cell("WM" * 1200, width, _fonts()[0], 8)
    lines = stringWidth(text, _fonts()[0], 8) / (width - PDF_CELL_PADDING)
    assert lines < PDF_CELL_MAX_LINES
    b = _Builder({})
    b.table(("A", "B"), [("WM" * 1200, "corto")], (9, 91))
    SimpleDocTemplate(str(tmp_path / "wm.pdf")).build(b.story)      # sin LayoutError


# --- 7. Recomendaciones -------------------------------------------------------------------------

def _three_families(extra_system=True):
    evs, rid = [], 0
    for k, user in enumerate(("bob", "carol")):
        for i in range(6):
            rid += 1
            evs.append(make_event(4625, k * 3600 + i, record_id=rid, TargetUserName=user,
                                  IpAddress="10.0.0.5", SubStatus="0xc000006a"))
    for k, user in enumerate(("eve", "trudy")):
        rid += 1
        evs.append(make_event(4720, 9000 + k * 3600, record_id=rid, TargetUserName=user,
                              TargetDomainName="CORP", TargetSid=f"{DOM}-{1400 + k}",
                              subject_name="CORP\\admin"))
    for k in range(2):
        rid += 1
        evs.append(make_event(1102, 20000 + k * 3600, record_id=rid,
                              provider="Microsoft-Windows-Eventlog", computer=f"SRV{k}",
                              SubjectUserName="mallory", SubjectDomainName="CORP"))
    if extra_system:
        evs.append(make_event(7036, 30000, record_id=rid + 1, channel="System"))
    return evs


def test_three_families_with_rule_recommendations_and_transversal():
    _, report = _report(_three_families())
    rec = report["recommendations"]
    assert len(rec["items"]) == 3
    for item in rec["items"]:
        assert item["rule_recommendations"]
        assert all(re.match(r"H-\d\d", x["refs"]) for x in item["rule_recommendations"])
    assert [t["priority"] for t in rec["transversal"]] == ["Preservación"]


def test_no_findings_only_transversal():
    _, report = _report([make_event(4624, 0, TargetUserName="kim", LogonType="5", **SYSTEM),
                         make_event(7036, 5, record_id=2, channel="System")])
    rec = report["recommendations"]
    assert rec["items"] == [] and rec["transversal"]
    assert rec["transversal"][0]["priority"] == "Preservación"


def test_collect_only_with_declared_limitation():
    evs = _three_families()
    _, plain = _report(evs)
    assert "Adquisición" not in [t["priority"] for t in plain["recommendations"]["transversal"]]
    stats = [ParseStats(file_path=evs[0].source_file, records_seen=5, records_expected=9)]
    _, limited = _report(evs, stats=stats)
    [collect] = [t for t in limited["recommendations"]["transversal"]
                 if t["priority"] == "Adquisición"]
    assert "copia incompleta" in collect["action"]
    _, no_system = _report(_three_families(extra_system=False))
    assert any("System" in t["action"] for t in no_system["recommendations"]["transversal"])


# --- 8. La nota de contexto no es una alerta ----------------------------------------------------

def _section10(html):
    return html.split('id="sec-10"', 1)[1].split("</section>", 1)[0]


def test_context_note_is_not_an_alert_but_historical_is():
    evs = _three_families()
    _, recent = _report(evs, when=evs[-1].timestamp + timedelta(days=1))
    assert 'class="alert"' not in _section10(render_html(recent))
    _, old = _report(evs, when=evs[-1].timestamp + timedelta(days=200))
    sec = _section10(render_html(old))
    assert 'class="alert"' in sec and 'data-warning="HISTORICAL"' in sec


# --- 10. Cobertura e invariantes ----------------------------------------------------------------

def test_recommendation_texts_cover_exactly_the_families():
    assert set(rm._INCIDENT_RECOMMENDATIONS) == set(rm.RECOMMENDATION_FAMILIES)
    assert set(rm._LAB_RECOMMENDATIONS) == set(rm.RECOMMENDATION_FAMILIES)


#: Reglas que el motor emite y que no tienen familia de recomendación (ninguna, hoy).
EXEMPT_RULES: frozenset = frozenset()


def test_every_emitted_rule_has_a_family():
    import inspect
    src = inspect.getsource(det)
    emitted = set(re.findall(r'"([A-Z]{2}-\d{3}b?)"', src))
    assert emitted >= {"BF-001", "AF-002", "AD-002b", "MW-001"}
    families = {r for rules in rm.RECOMMENDATION_FAMILIES.values() for r in rules}
    assert emitted - families - EXEMPT_RULES == set()


def test_figures_agree_across_panel_conclusions_annex_and_gui():
    evs = _three_families() + _external_scenario() + [
        make_event(4719, 40000 + i * 10, record_id=500 + i, SubjectUserName="mallory",
                   SubjectDomainName="CORP", AuditPolicyChanges="%%8448") for i in range(5)]
    result, report = _report(evs)
    kpi = next(k for k in report["executive"]["kpis"] if k["label"] == "Usuarios únicos")
    gui = users_kpi(result.summary.users, result.summary.ips)
    general = report["conclusions"]["general"]
    in_conclusion = re.search(r"(\d+) usuarios? únicos?", general).group(1)
    in_annex = re.search(r"\((\d+) en total\)", report["annexes"]["sid_note"]).group(1)
    assert kpi["value"] == gui[0] == in_conclusion == in_annex
    assert kpi["detail"] == gui[1] and kpi["detail"] in general
    [card] = [f for f in report["analysis"]["findings"] if f["rule_id"] == "AD-002"]
    [cat] = [e for e in report["annexes"]["catalog"] if e["event_id"] == 4719]
    [tamper] = [c for c in report["conclusions"]["items"]
                if c["proposition"] == rm.PROPOSITIONS["tampering"]]
    in_tamper = re.search(r"(\d+) eventos 4719", tamper["basis"]).group(1)
    assert str(card["event_count"]) == str(cat["count"]) == in_tamper


# --- 11. Numeración única y contexto del caso ---------------------------------------------------

def test_single_numbering_for_cards_chronology_and_recommendations():
    result, report = _report(_three_families())
    refs = dict(rm.numbered_findings(result))
    cards = {c["ref"]: c["title"] for c in report["analysis"]["findings"]}
    assert cards == {r: f.title for r, f in refs.items()}
    for row in report["executive"]["chronology"]:
        assert cards[row["ref"]] == row["fact"]
    for rec in report["recommendations"]["items"]:
        assert all(r in cards for r in rec["findings"])


def test_old_case_without_context_loads_and_context_is_not_hashed(tmp_path):
    old = case().to_dict()
    old.pop("context")
    loaded = Case.from_dict(old)
    assert loaded.context == ""
    entry = loaded.log_action("PRUEBA", "detalle")
    lab = Case.from_dict({**old, "context": "laboratorio"})
    assert entry.entry_hash == lab.log_action("PRUEBA", "detalle",
                                              timestamp=entry.timestamp).entry_hash
