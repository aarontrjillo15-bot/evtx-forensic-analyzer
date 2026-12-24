"""Pruebas de integridad forense: las propiedades que sostienen el valor probatorio.

No comprueban que una regla detecte un ataque, sino que el informe sea reproducible, que
la bitácora de custodia delate una manipulación y que lo que la evidencia aporta no pueda
cambiar lo que el lector lee. Sin dependencia del corpus de muestras.
"""

from __future__ import annotations

import dataclasses
import hashlib
import itertools
import json
import random
from datetime import datetime, timezone

import pytest

from evtx_analyzer.analysis.engine import ForensicAnalyzer
from evtx_analyzer.core.case_manager import Case, CustodyEntry
from evtx_analyzer.core.text import visible_controls
from evtx_analyzer.reporting import build_report, render_html
from factories import make_event

WHEN = datetime(2026, 12, 23, 12, 0, tzinfo=timezone.utc)


def _caso() -> Case:
    return Case(case_number="C-INT", case_name="Integridad", investigator="Ana",
                organization="UTP")


def _eventos() -> list:
    """Escenario variado: autenticación, borrado de registros, servicio y Kerberos."""
    ids = itertools.count(1)
    evs = [make_event(4625, i * 30, record_id=next(ids), TargetUserName=f"u{i}",
                      IpAddress="10.0.0.5", SubStatus="0xc000006a") for i in range(6)]
    evs.append(make_event(4624, 400, record_id=next(ids), TargetUserName="u1",
                          LogonType="10", IpAddress="10.0.0.5"))
    evs.append(make_event(1102, 500, record_id=next(ids),
                          provider="Microsoft-Windows-Eventlog",
                          SubjectUserName="ana", SubjectDomainName="CORP"))
    evs.append(make_event(7045, 600, record_id=next(ids), channel="System",
                          provider="Service Control Manager", ServiceName="PSEXESVC",
                          ImagePath="%SystemRoot%\\PSEXESVC.exe"))
    evs += [make_event(4769, 700 + i * 30, record_id=next(ids), TargetUserName="mallory",
                       TargetDomainName="CORP", TicketEncryptionType="0x17",
                       ServiceName=f"MSSQLSvc/srv{i}.corp.local:1433") for i in range(4)]
    return evs


def _huella(evs, caso: Case) -> str:
    res = ForensicAnalyzer().analyze_events(evs)
    rep = build_report(caso, res, generated_at=WHEN)
    return hashlib.sha256(
        json.dumps(rep, sort_keys=True, default=str, ensure_ascii=False).encode()
    ).hexdigest()


# --- Reproducibilidad -------------------------------------------------------------------

def test_dos_analisis_de_la_misma_evidencia_dan_el_mismo_informe():
    """Es la propiedad que permite al perito contrario repetir el análisis."""
    caso = _caso()
    assert _huella(_eventos(), caso) == _huella(_eventos(), caso)


@pytest.mark.parametrize("semilla", [1, 7, 99, 1234])
def test_el_informe_no_depende_del_orden_de_lectura_de_los_eventos(semilla):
    """Un conjunto recorrido en otro orden —otro orden de archivos, otro sistema de
    ficheros— no puede producir otro dictamen. Si alguna parte del motor dependiera del
    orden de iteración de un conjunto, esta prueba lo delata."""
    caso = _caso()
    esperado = _huella(_eventos(), caso)
    barajados = _eventos()
    random.Random(semilla).shuffle(barajados)
    assert _huella(barajados, caso) == esperado


def test_el_html_tambien_es_reproducible():
    caso = _caso()
    uno = render_html(build_report(caso, ForensicAnalyzer().analyze_events(_eventos()),
                                   generated_at=WHEN))
    otro = render_html(build_report(caso, ForensicAnalyzer().analyze_events(_eventos()),
                                    generated_at=WHEN))
    assert uno == otro


# --- Cadena de custodia bajo ataque ------------------------------------------------------

def _con_bitacora() -> Case:
    c = _caso()
    c.log_action("ADQUISICION", "Copia de Security.evtx", "EV-1", actor="Ana")
    c.log_action("HASH_PRE", "sha256=aaa", "EV-1", actor="Ana")
    c.log_action("ANALISIS", "Analizado", "EV-1", actor="Ana")
    c.log_action("HASH_POST", "sha256=aaa", "EV-1", actor="Ana")
    return c


def test_una_bitacora_intacta_se_valida():
    assert _con_bitacora().verify_custody_chain() == (True, None)


def test_alterar_los_detalles_de_una_entrada_rompe_la_cadena():
    c = _con_bitacora()
    c.custody_log[1] = dataclasses.replace(c.custody_log[1], details="sha256=bbb")
    ok, rota = c.verify_custody_chain()
    assert not ok and rota == 2


def test_suplantar_al_actor_rompe_la_cadena():
    c = _con_bitacora()
    c.custody_log[2] = dataclasses.replace(c.custody_log[2], actor="Otro")
    assert c.verify_custody_chain()[0] is False


def test_borrar_una_entrada_intermedia_rompe_la_cadena():
    c = _con_bitacora()
    del c.custody_log[1]
    assert c.verify_custody_chain()[0] is False


def test_reordenar_dos_entradas_rompe_la_cadena():
    c = _con_bitacora()
    c.custody_log[1], c.custody_log[2] = c.custody_log[2], c.custody_log[1]
    assert c.verify_custody_chain()[0] is False


def test_recalcular_el_hash_de_la_entrada_alterada_no_basta():
    """El enlace con la siguiente entrada sigue delatando el cambio: por eso la cadena
    vale más que un hash por entrada."""
    c = _con_bitacora()
    e = dataclasses.replace(c.custody_log[2], details="Analizado (manipulado)")
    c.custody_log[2] = dataclasses.replace(e, entry_hash=CustodyEntry.compute_hash(
        e.sequence, e.timestamp, e.actor, e.action, e.details, e.evidence_id,
        e.previous_hash))
    ok, rota = c.verify_custody_chain()
    assert not ok and rota == 4


def test_falsificar_el_enlace_al_genesis_rompe_la_cadena():
    c = _con_bitacora()
    c.custody_log[0] = dataclasses.replace(c.custody_log[0], previous_hash="f" * 64)
    ok, rota = c.verify_custody_chain()
    assert not ok and rota == 1


def test_anadir_una_entrada_al_final_rompe_la_cadena():
    c = _con_bitacora()
    c.custody_log.append(dataclasses.replace(c.custody_log[-1], sequence=5))
    assert c.verify_custody_chain()[0] is False


def test_guardar_y_cargar_el_caso_conserva_la_cadena():
    c = _con_bitacora()
    vuelto = Case.from_dict(json.loads(json.dumps(c.to_dict(), default=str,
                                                  ensure_ascii=False)))
    assert vuelto.verify_custody_chain() == (True, None)


def test_el_informe_declara_el_alcance_real_de_la_bitacora():
    """Un dictamen que describe el alcance exacto de su propia garantía es más defendible
    que uno que la deja suponer."""
    from evtx_analyzer.reporting.model import CUSTODY_SCOPE_LIMITATION
    c = _con_bitacora()
    rep = build_report(c, ForensicAnalyzer().analyze_events(_eventos()), generated_at=WHEN)
    assert CUSTODY_SCOPE_LIMITATION in rep["scope"]["limitations"]
    assert "sellado de tiempo externo" in CUSTODY_SCOPE_LIMITATION


# --- Caracteres que no se ven pero cambian lo que se lee ----------------------------------

def test_visible_controls_hace_visible_la_anulacion_de_direccion():
    assert visible_controls("factura\u202egpj.exe") == "factura<RLO>gpj.exe"


def test_visible_controls_respeta_el_texto_legitimo():
    assert visible_controls("CORP\\Administrador") == "CORP\\Administrador"
    assert visible_controls("línea\ty tabulador\n") == "línea\ty tabulador\n"
    assert visible_controls("") == ""


def test_visible_controls_marca_los_controles_c0_por_su_punto_de_codigo():
    assert visible_controls("a\x00b\x1bc") == "a<U+0000>b<U+001B>c"


def test_un_nombre_con_anulacion_de_direccion_no_se_lee_al_reves_en_el_informe():
    """Un archivo llamado «factura‮gpj.exe» se muestra en pantalla como «facturaexe.jpg»:
    quien nombre así un programa conseguiría que el informe pericial lo describiera al
    revés. El nombre tiene que leerse como es."""
    ids = itertools.count(1)
    evs = [make_event(4624, 0, record_id=next(ids), TargetUserName="factura\u202egpj.exe",
                      LogonType="10", IpAddress="8.8.8.8")]
    rep = build_report(_caso(), ForensicAnalyzer().analyze_events(evs), generated_at=WHEN)
    html = render_html(rep)
    assert "\u202e" not in html
    assert "factura&lt;RLO&gt;gpj.exe" in html
    # Y tampoco queda crudo en el JSON del informe.
    assert "\u202e" not in json.dumps(rep, default=str, ensure_ascii=False)


def test_el_saneado_no_pierde_informacion():
    """La sustitución es visible y reversible: no se borra nada de la evidencia."""
    original = "a\u202eb\u200bc"
    salida = visible_controls(original)
    assert salida == "a<RLO>b<ZWSP>c"
    assert "a" in salida and "b" in salida and "c" in salida


# --- Reproducibilidad entre procesos ------------------------------------------------------

_GUION = r"""
import json, hashlib, itertools, sys
sys.path[:0] = sys.argv[1:]
from datetime import datetime, timezone
from factories import make_event
from evtx_analyzer.analysis.engine import ForensicAnalyzer
from evtx_analyzer.core.case_manager import Case
from evtx_analyzer.reporting import build_report
CUANDO = datetime(2026, 12, 23, 12, 0, tzinfo=timezone.utc)
ids = itertools.count(1)
evs = [make_event(4625, i * 30, record_id=next(ids), TargetUserName="u%d" % i,
                  IpAddress="10.0.0.5", SubStatus="0xc000006a") for i in range(6)]
evs.append(make_event(1102, 500, record_id=next(ids), provider="Microsoft-Windows-Eventlog",
                      SubjectUserName="ana", SubjectDomainName="CORP"))
evs += [make_event(4769, 700 + i * 30, record_id=next(ids), TargetUserName="mallory",
                   TargetDomainName="CORP", TicketEncryptionType="0x17",
                   ServiceName="MSSQLSvc/srv%d.corp.local:1433" % i) for i in range(5)]
evs += [make_event(13, 900 + i, record_id=next(ids),
                   channel="Microsoft-Windows-Sysmon/Operational",
                   provider="Microsoft-Windows-Sysmon", EventType="SetValue",
                   TargetObject="HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion"
                                "\\Run\\App%d" % i,
                   Details="C:\\Temp\\a%d.exe" % i, Image="C:\\Windows\\reg.exe")
        for i in range(4)]
caso = Case(case_number="C-SEM", case_name="Semilla", investigator="Ana", organization="UTP")
caso.created_at = CUANDO
caso.updated_at = CUANDO
rep = build_report(caso, ForensicAnalyzer().analyze_events(evs), generated_at=CUANDO)
texto = json.dumps(rep, sort_keys=True, default=str, ensure_ascii=False)
sys.stdout.write(hashlib.sha256(texto.encode()).hexdigest())
"""


@pytest.mark.parametrize("semilla", ["0", "1", "1337", "99999"])
def test_el_informe_es_identico_con_cualquier_aleatorizacion_de_hash(semilla, tmp_path):
    """El perito contrario repite el análisis en SU máquina, en otro proceso.

    Python aleatoriza el hash de las cadenas en cada proceso (``PYTHONHASHSEED``), de modo
    que el orden de recorrido de un conjunto cambia entre ejecuciones. Si alguna parte del
    motor dejara ese orden llegar al informe, dos periciales de la misma evidencia no
    coincidirían. Esta prueba lo comprueba donde de verdad pasa: entre procesos.
    """
    import os
    import subprocess
    import sys as _sys
    from pathlib import Path

    raiz = Path(__file__).resolve().parent
    guion = tmp_path / "huella.py"
    guion.write_text(_GUION, encoding="utf-8")
    entorno = {**os.environ, "PYTHONHASHSEED": semilla}
    salidas = []
    for _ in range(2):
        r = subprocess.run([_sys.executable, "-I", str(guion), str(raiz.parent), str(raiz)],
                           capture_output=True, text=True, env=entorno, timeout=300)
        assert r.returncode == 0, r.stderr[-800:]
        salidas.append(r.stdout.strip())
    assert salidas[0] == salidas[1] != ""
    test_el_informe_es_identico_con_cualquier_aleatorizacion_de_hash.huellas.add(salidas[0])
    assert len(test_el_informe_es_identico_con_cualquier_aleatorizacion_de_hash.huellas) == 1


test_el_informe_es_identico_con_cualquier_aleatorizacion_de_hash.huellas = set()


# --- El CSV no puede ejecutarse al abrirlo ------------------------------------------------

def test_csv_safe_marca_las_celdas_que_una_hoja_de_calculo_evaluaria():
    from evtx_analyzer.reporting.exporters import csv_safe
    # «\t=cmd» importa porque la hoja descarta el tabulador y evalúa lo que sigue.
    for peligrosa in ('=HYPERLINK("http://malo";"x")', "+1+1", "@SUM(A1)", "\t=cmd",
                      "\r@cmd", "-cmd", "  =cmd"):
        assert csv_safe(peligrosa).startswith("'"), peligrosa
        assert csv_safe(peligrosa)[1:] == peligrosa


def test_csv_safe_no_estropea_los_valores_corrientes():
    from evtx_analyzer.reporting.exporters import csv_safe
    for sana in ("CORP\\ana", "4624", "-5", "-12.5", "10.0.0.1", "", "Inicio de sesión",
                 "\tsangrado sin fórmula"):
        assert csv_safe(sana) == sana
    assert csv_safe(None) is None
    assert csv_safe(7) == 7


def test_una_cuenta_con_forma_de_formula_no_se_ejecuta_al_abrir_el_csv(tmp_path):
    """Los valores del informe los elige quien produjo los eventos. Una cuenta llamada
    «=HYPERLINK(...)» se evaluaría al abrir el CSV, y la celda mostraría el resultado de
    la fórmula en vez del nombre real: la tabla del perito enseñaría algo que no está en
    la evidencia."""
    import csv as _csv
    from evtx_analyzer.reporting import export_csv
    ids = itertools.count(1)
    mal = '=HYPERLINK("http://malo";"pulsa")'
    evs = [make_event(4624, 0, record_id=next(ids), TargetUserName=mal, LogonType="10",
                      IpAddress="8.8.8.8")]
    rep = build_report(_caso(), ForensicAnalyzer().analyze_events(evs), generated_at=WHEN)
    con_la_cadena = ejecutables = 0
    for ef in export_csv(rep, str(tmp_path / "caso")):
        with open(ef.path, encoding="utf-8-sig", newline="") as fh:
            for fila in _csv.reader(fh, delimiter=";"):
                for celda in fila:
                    if "HYPERLINK" in celda:
                        con_la_cadena += 1
                    cabeza = celda.lstrip()[:1]
                    if cabeza in ("=", "+", "@"):
                        ejecutables += 1
    assert con_la_cadena > 0, "la cadena no llegó al CSV: la prueba no comprobaría nada"
    assert ejecutables == 0


# --- La evidencia no puede inyectar marcado en el informe ---------------------------------

_INYECCION = '<script>alert(1)</script><img src=x onerror=alert(2)>'


def test_la_evidencia_no_puede_inyectar_html_en_el_informe():
    """Los nombres vienen de los eventos: si el HTML no escapara, abrir el informe
    ejecutaría lo que el atacante escribiera en un nombre de cuenta."""
    from html.parser import HTMLParser

    class _Lector(HTMLParser):
        def __init__(self):
            super().__init__()
            self.etiquetas: list[str] = []
            self.manejadores: list[tuple] = []

        def handle_starttag(self, tag, attrs):
            self.etiquetas.append(tag)
            for k, v in attrs:
                if k.startswith("on"):
                    self.manejadores.append((tag, k, v))

    ids = itertools.count(1)
    evs = [make_event(4624, 0, record_id=next(ids), TargetUserName=_INYECCION,
                      LogonType="10", IpAddress="8.8.8.8")]
    caso = Case(case_number="C-INT", case_name=_INYECCION, investigator=_INYECCION,
                organization="UTP")
    html = render_html(build_report(caso, ForensicAnalyzer().analyze_events(evs),
                                    generated_at=WHEN))
    lector = _Lector()
    lector.feed(html)
    assert "script" not in lector.etiquetas
    assert lector.manejadores == []
    # Y la cadena sigue ahí, escapada: no se pierde información de la evidencia.
    assert "&lt;script&gt;" in html


def test_el_troceado_de_identificadores_del_pdf_tambien_escapa():
    """``wrap_identifier`` devuelve marcado crudo para poder insertar sus propios saltos;
    todo lo demás tiene que ir escapado o la evidencia inyectaría marcado en el PDF."""
    from evtx_analyzer.reporting.pdf import wrap_identifier
    for payload in ("<b>negrita</b>", "<br/>salto", '<font color="red">x</font>', "a<b>" * 30):
        salida = wrap_identifier(payload, width=60)
        assert "<" not in salida.replace("<br/>", ""), payload
