"""Recursos gráficos: generación, localización (también congelada) e integración."""

import importlib.util
import sys
from pathlib import Path

import pytest
from PIL import Image

from evtx_analyzer import assets

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("build_assets", ROOT / "tools" / "build_assets.py")
build_assets = importlib.util.module_from_spec(spec)
spec.loader.exec_module(build_assets)


def test_generated_assets_are_versioned_and_valid():
    with Image.open(assets.asset_path(assets.ICON_ICO)) as ico:
        assert ico.ico.sizes() == {(16, 16), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)}
    with Image.open(assets.asset_path(assets.ICON_PNG)) as png:
        assert png.mode == "RGBA" and png.getpixel((0, 0))[3] == 0   # esquinas transparentes
    light = Image.open(assets.asset_path(assets.LOGO_LIGHT))
    dark = Image.open(assets.asset_path(assets.LOGO_DARK))
    assert light.mode == dark.mode == "RGBA" and light.size == dark.size
    assert light.getpixel((0, 0))[3] == 0 and dark.getpixel((0, 0))[3] == 0  # fondo transparente
    assert light.getchannel("A").tobytes() == dark.getchannel("A").tobytes()
    ink = lambda im: next(im.getpixel((x, y))[:3] for y in range(im.height)            # noqa: E731
                          for x in range(im.width) if im.getpixel((x, y))[3] == 255)
    assert ink(light) == build_assets.LIGHT_INK and ink(dark) == build_assets.DARK_INK
    # Isotipo de la barra lateral: parte superior del logo, sin la línea de texto.
    emblem = Image.open(assets.asset_path(assets.EMBLEM_DARK))
    assert emblem.mode == "RGBA" and emblem.height < light.height * 0.75
    assert emblem.getpixel((0, emblem.height - 1))[3] == 0 or emblem.height < light.height


def test_pipeline_regenerates_assets_from_sources(tmp_path):
    outputs = build_assets.build(build_assets.SOURCE, tmp_path)
    assert sorted(p.name for p in outputs) == ["app.ico", "app_icon.png", "emblem_dark.png",
                                               "emblem_light.png", "logo_dark.png",
                                               "logo_light.png"]
    for name in ("logo_light.png", "logo_dark.png", "emblem_light.png", "emblem_dark.png",
                 "app_icon.png"):
        with Image.open(tmp_path / name) as new, Image.open(assets.asset_path(name)) as cur:
            assert new.size == cur.size and new.tobytes() == cur.tobytes(), name
    with pytest.raises(SystemExit):
        build_assets.build(tmp_path / "sin-fuentes", tmp_path)


def test_asset_path_uses_meipass_when_frozen(monkeypatch, tmp_path):
    assert assets.assets_dir() == Path(assets.__file__).resolve().parent
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "_MEIPASS", str(tmp_path), raising=False)
    assert assets.asset_path("app.ico") == tmp_path / "evtx_analyzer" / "assets" / "app.ico"
    with pytest.raises(ValueError):
        assets.asset_path("../main.py")


def test_data_uri_embeds_png_and_tolerates_missing():
    uri = assets.data_uri(assets.LOGO_LIGHT)
    assert uri.startswith("data:image/png;base64,iVBORw0KGgo")
    assert assets.data_uri("no-existe.png") == ""


def test_package_data_includes_assets():
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert '"evtx_analyzer.assets" = ["*.png", "*.ico"]' in text and "Pillow" in text
