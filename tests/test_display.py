"""Adaptación de la interfaz a pantallas pequeñas (sin necesidad de pantalla)."""

import pytest

pytest.importorskip("customtkinter")

from evtx_analyzer.gui.display import auto_ui_scale  # noqa: E402


def test_scale_unchanged_on_large_linux_screen():
    assert auto_ui_scale(1920, 1080, "linux", {}) == 1.0


def test_scale_reduced_on_small_linux_screen():
    assert auto_ui_scale(1024, 768, "linux", {}) == 0.85
    assert auto_ui_scale(800, 600, "linux", {}) == 0.75  # nunca por debajo del mínimo


def test_scale_untouched_on_windows_and_macos():
    assert auto_ui_scale(1024, 768, "win32", {}) == 1.0
    assert auto_ui_scale(1024, 768, "darwin", {}) == 1.0


@pytest.mark.parametrize("raw, expected", [("0.8", 0.8), ("1,25", 1.25), ("9", 2.0),
                                           ("0.1", 0.6), ("abc", 1.0), ("", 1.0)])
def test_env_override(raw, expected):
    assert auto_ui_scale(1920, 1080, "win32", {"EVTX_UI_SCALE": raw}) == expected
