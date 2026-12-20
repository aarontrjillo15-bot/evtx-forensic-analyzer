"""Prueba de humo de la interfaz: construye la ventana y recorre todas las vistas.

Requiere Tk y una pantalla (en Linux: xvfb-run -a pytest tests/test_gui_smoke.py).

En algunos entornos de Windows, crear y destruir ventanas Tk consecutivas en el mismo
proceso produce ``TclError`` ajenos a la aplicación (intérprete Tcl ya finalizado,
recursos de ventana liberados dos veces). En ese caso la prueba se omite con un mensaje
informativo en lugar de fallar; cualquier otro error sigue haciendo fallar la prueba.
"""

import os
import sys
from contextlib import contextmanager

import customtkinter as ctk
import pytest

ctk = pytest.importorskip("customtkinter")
if sys.platform.startswith("linux") and not os.environ.get("DISPLAY"):
    pytest.skip("Sin pantalla disponible (use xvfb-run)", allow_module_level=True)

from evtx_analyzer.gui.app import EvtxApp, friendly_error  # noqa: E402
from evtx_analyzer.gui.controller import AppController  # noqa: E402
from evtx_analyzer.core.evidence import InvalidEvidenceError  # noqa: E402
from tkinter import TclError  # noqa: E402  (alias de _tkinter.TclError)


def _skip_tcl(exc: TclError, when: str) -> None:
    pytest.skip(f"Tk no disponible de forma estable en este entorno al {when}: {exc}")


def _destroy(window) -> None:
    """Destruye la ventana ignorando los TclError del intérprete al cerrarla."""
    try:
        window.destroy()
    except TclError:
        pass


@contextmanager
def gui_app(controller, **kwargs):
    """Crea la ventana principal; reintenta una vez y omite la prueba si Tk no arranca.

    El fallo que describe la cabecera del módulo es intermitente: en una misma ejecución
    bajo Windows unas ventanas se crean y otras no. Un segundo intento distingue ese tropiezo
    pasajero de un Tk realmente ausente —sin pantalla, sin biblioteca—, que falla las dos
    veces y sigue omitiendo la prueba. Si el primer intento funciona, no cambia nada.
    """
    window = None
    for intento in (1, 2):
        try:
            window = EvtxApp(controller, **kwargs)
            window.update()
            break
        except TclError as exc:
            if intento == 2:
                _skip_tcl(exc, "crear la ventana")
    try:
        yield window
    finally:
        _destroy(window)


@pytest.fixture
def app(tmp_path):
    with gui_app(AppController(tmp_path / "cases"), appearance="dark") as a:
        yield a


def test_navigation_with_empty_state(app):
    for key in ("case", "dashboard", "timeline", "threats"):
        app.show(key)
        app.update()
        assert app.current_view == key
    assert app.case_title.cget("text") == "Sin caso abierto"


def test_buttons_have_no_special_glyphs(app):
    view = app.views["case"]
    texts = [app.report_btn.cget("text")]
    texts += [w.cget("text") for w in _walk(view) if isinstance(w, ctk.CTkButton)]
    assert "Generar informe pericial" in texts and "Analizar evidencias" in texts
    for text in ("Generar informe pericial", "Analizar evidencias"):
        assert text in texts, text
    assert not any(ch in t for t in texts for ch in "⎙▶")


def _walk(widget):
    for child in widget.winfo_children():
        yield child
        yield from _walk(child)


def test_sidebar_logo_adapts_to_appearance(app):
    logo = app.logo_image
    assert logo is not None and logo.cget("size")[1] == app.EMBLEM_HEIGHT
    assert logo.cget("light_image").getpixel((0, 0))[3] == 0          # fondo transparente
    assert logo.cget("light_image") is not logo.cget("dark_image")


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


def test_theme_toggle_switches_palette_and_persists(tmp_path, monkeypatch):
    from evtx_analyzer.gui import settings, theme as T
    from evtx_analyzer.gui.widgets import _CHARTS

    monkeypatch.setenv("EVTX_ANALYZER_SETTINGS", str(tmp_path / "prefs.json"))
    with gui_app(AppController(tmp_path / "cases"), appearance="dark") as a:
        a.show("dashboard")
        a.update()
        assert T.is_dark()
        a.set_appearance("light")
        a.update()
        assert ctk.get_appearance_mode() == "Light"
        assert a.mode_switch.get().endswith("Claro")
        live = [ch for ch in list(_CHARTS) if ch.tk is a.tk]
        assert live and all(ch.cget("bg") == T.c(ch._bg) for ch in live)
        assert settings.load()["appearance"] == "light"
        a.set_appearance("dark", persist=False)
        assert settings.load()["appearance"] == "light"
    ctk.set_appearance_mode("dark")


def test_settings_ignore_invalid_file(tmp_path, monkeypatch):
    from evtx_analyzer.gui import settings
    prefs = tmp_path / "prefs.json"
    prefs.write_text("{no es json", encoding="utf-8")
    monkeypatch.setenv("EVTX_ANALYZER_SETTINGS", str(prefs))
    assert settings.load() == {"appearance": "dark"}


def test_report_button_requires_analysis(app):
    assert app.report_btn.cget("state") == "disabled"
    app.open_report_dialog()  # sin análisis: aviso, sin excepción
    app.update()
    assert not hasattr(app, "report_dialog")


def test_report_dialog_after_analysis(tmp_path):
    from pathlib import Path
    ctl = AppController(tmp_path / "cases")
    ctl.create_case({"case_number": "CASO-2026-0300", "case_name": "GUI informe",
                     "investigator": "Perito", "analysis_date": "2026-11-28"})
    ctl.add_evidence(str(Path(__file__).parent / "fixtures" / "sample_system.evtx"))
    ctl.analyze()
    with gui_app(ctl, appearance="dark") as a:
        a._on_model_change("result")
        a.update()
        assert a.report_btn.cget("state") == "normal"
        a.open_report_dialog()
        a.update()
        dlg = a.report_dialog
        dlg.update_idletasks()
        dlg.update()
        assert dlg.selected_formats() == ["html", "pdf"]
        assert dlg.basename.get().startswith("Informe_CASO-2026-0300")
        assert dlg.judicial_entries["expediente"].get() == ""
        assert dlg.judicial_entries["locality"].get() == ""
        assert dlg.judicial_entries["utc_offset"].get() == "-5"
        # Pantallas pequeñas: redimensionable, alto <= 85 % y acciones en el pie fijo.
        assert dlg.resizable() == (True, True)
        assert dlg.winfo_height() <= dlg.winfo_screenheight() * 0.85 + 2
        # En CI sin pantalla interactiva (Windows headless) winfo_ismapped() puede seguir en 0:
        # se comprueba que los botones existan y estén colocados por un gestor de geometría.
        for button in (dlg.generate_button, dlg.cancel_button):
            assert button.winfo_exists()
            assert bool(button.winfo_manager())
        assert int(dlg.footer.grid_info()["row"]) == 2
        dlg.judicial_entries["expediente"].set("EXP-77-2026")
        assert dlg.collect_options().expediente == "EXP-77-2026"
        # Badge azul del encabezado: isotipo en blanco (misma variante en ambos modos).
        badge = dlg.badge_image
        assert badge is not None and badge.cget("light_image") is not None
        assert badge.cget("light_image").getpixel((badge.cget("light_image").width // 2,
                                                   badge.cget("light_image").height // 2)) \
            == badge.cget("dark_image").getpixel((badge.cget("dark_image").width // 2,
                                                  badge.cget("dark_image").height // 2))
        _destroy(dlg)
