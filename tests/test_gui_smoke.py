"""Prueba de humo de la interfaz: construye la ventana y recorre todas las vistas.

Requiere Tk y una pantalla (en Linux: xvfb-run -a pytest tests/test_gui_smoke.py).
"""

import os
import sys

import pytest

ctk = pytest.importorskip("customtkinter")
if sys.platform.startswith("linux") and not os.environ.get("DISPLAY"):
    pytest.skip("Sin pantalla disponible (use xvfb-run)", allow_module_level=True)

from evtx_analyzer.gui.app import EvtxApp, friendly_error  # noqa: E402
from evtx_analyzer.gui.controller import AppController  # noqa: E402
from evtx_analyzer.core.evidence import InvalidEvidenceError  # noqa: E402


@pytest.fixture
def app(tmp_path):
    a = EvtxApp(AppController(tmp_path / "cases"))
    a.update()
    yield a
    a.destroy()


def test_navigation_with_empty_state(app):
    for key in ("case", "dashboard", "timeline", "threats"):
        app.show(key)
        app.update()
        assert app.current_view == key
    assert app.case_title.cget("text") == "Sin caso abierto"


def test_create_case_from_form(app):
    view = app.views["case"]
    view.f_name.set("Caso desde la GUI")
    view.f_investigator.set("Analista")
    view._save_case()
    app.update()
    assert app.controller.case.case_name == "Caso desde la GUI"
    assert app.case_title.cget("text") == app.controller.case.case_number
    assert view.save_btn.cget("text") == "Guardar cambios"


def test_friendly_errors():
    title, msg = friendly_error(InvalidEvidenceError("firma inválida"))
    assert title == "Archivo EVTX no válido" and "dañado" in msg
    assert friendly_error(PermissionError("x"))[0] == "Archivo protegido"
