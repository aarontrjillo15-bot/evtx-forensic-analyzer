"""Genera los recursos gráficos de la aplicación a partir de las imágenes fuente (Pillow).

Uso (desde la raíz del repositorio):

    python tools/build_assets.py

Fuentes (versionadas, no se empaquetan):

    evtx_analyzer/assets/source/app_icon.png       ícono: microscopio sobre fondo oscuro
    evtx_analyzer/assets/source/logo_forensic.png  logo monocromático sobre fondo blanco

Resultados en ``evtx_analyzer/assets/``:

    app.ico         ícono multicapa (16, 32, 48, 64, 128 y 256 px) para el .exe y la ventana
    app_icon.png    ícono de 256 px con fondo transparente (ventana en Linux/macOS)
    logo_light.png  logo con trazos oscuros y fondo transparente (modo claro e informe)
    logo_dark.png   logo con trazos claros y fondo transparente (modo oscuro)
    emblem_light.png / emblem_dark.png
                    solo el isotipo (escudo y microscopio, sin texto) en las mismas dos
                    variantes, para la barra lateral; el logo completo se reserva al informe

Los colores de los trazos son los del texto principal de la paleta de la interfaz
(``TEXT`` en ``evtx_analyzer/gui/theme.py``), para que el logo no desentone en ningún modo.
"""

from __future__ import annotations

import math
import sys
from pathlib import Path

from PIL import Image, ImageChops, ImageDraw

ROOT = Path(__file__).resolve().parents[1]
ASSETS = ROOT / "evtx_analyzer" / "assets"
SOURCE = ASSETS / "source"

ICO_SIZES = [(16, 16), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)]
LIGHT_INK = (0x11, 0x18, 0x27)        # TEXT en modo claro (#111827)
DARK_INK = (0xE6, 0xE8, 0xEB)         # TEXT en modo oscuro (#e6e8eb)
LOGO_MAX_WIDTH = 480                  # suficiente para la barra lateral (2x) y el informe
EMBLEM_GAP = 15                       # filas vacías que separan el isotipo del texto
WHITE_LEVEL, BLACK_LEVEL = 235, 40    # luminancia: >= blanco es fondo, <= negro es trazo


def _is_frame(rgb: tuple[int, int, int]) -> bool:
    """Píxel del recuadro del ícono: borde azul o fondo azul marino oscuro."""
    r, g, b = rgb
    return (b - r > 40 and r < 120) or max(rgb) < 60


def _frame_box(img: Image.Image) -> tuple[int, int, int, int]:
    """Límites del recuadro redondeado, buscados en la fila y la columna centrales."""
    w, h = img.size
    px = img.load()
    xs = [x for x in range(w) if _is_frame(px[x, h // 2])]
    ys = [y for y in range(h) if _is_frame(px[w // 2, y])]
    if not xs or not ys:
        raise SystemExit("No se encontró el recuadro del ícono en app_icon.png.")
    return xs[0], ys[0], xs[-1] + 1, ys[-1] + 1


def _corner_radius(img: Image.Image, box: tuple[int, int, int, int]) -> int:
    """Radio de las esquinas a partir del retranqueo del borde a k píxeles de la arista."""
    left, top, right, _ = box
    px = img.load()
    k = 6
    row = [x for x in range(left, right) if _is_frame(px[x, top + k])]
    offset = (row[0] - left) if row else 0
    if offset <= 0:
        return 0
    # Círculo de radio R: offset = R - sqrt(R^2 - (R - k)^2)  ->  se resuelve por bisección.
    lo, hi = float(k), float(right - left) / 2
    for _ in range(60):
        r = (lo + hi) / 2
        if r - math.sqrt(max(r * r - (r - k) ** 2, 0.0)) > offset:
            hi = r
        else:
            lo = r
    return round(lo)


def build_icon(source: Path, out_dir: Path) -> tuple[Path, Path]:
    img = Image.open(source).convert("RGB")
    box = _frame_box(img)
    radius = _corner_radius(img, box)
    tile = img.crop(box).convert("RGBA")
    # Máscara de esquinas redondeadas con suavizado (se dibuja a 4x y se reduce).
    scale = 4
    big = Image.new("L", (tile.width * scale, tile.height * scale), 0)
    ImageDraw.Draw(big).rounded_rectangle((0, 0, big.width - 1, big.height - 1),
                                          radius=radius * scale, fill=255)
    tile.putalpha(big.resize(tile.size, Image.LANCZOS))
    side = max(tile.size)
    square = Image.new("RGBA", (side, side), (0, 0, 0, 0))
    square.paste(tile, ((side - tile.width) // 2, (side - tile.height) // 2))
    ico = out_dir / "app.ico"
    square.resize((256, 256), Image.LANCZOS).save(ico, format="ICO", sizes=ICO_SIZES)
    png = out_dir / "app_icon.png"
    square.resize((256, 256), Image.LANCZOS).save(png, optimize=True)
    return ico, png


def _logo_alpha(source: Path) -> Image.Image:
    """Canal alfa del logo: el blanco pasa a transparente y el negro a opaco."""
    lum = Image.open(source).convert("L")
    span = WHITE_LEVEL - BLACK_LEVEL
    alpha = lum.point(lambda v: 0 if v >= WHITE_LEVEL else
                      255 if v <= BLACK_LEVEL else round((WHITE_LEVEL - v) * 255 / span))
    bbox = alpha.getbbox()
    if not bbox:
        raise SystemExit("logo_forensic.png no tiene trazos visibles.")
    pad = 8
    alpha = alpha.crop((max(bbox[0] - pad, 0), max(bbox[1] - pad, 0),
                        min(bbox[2] + pad, alpha.width), min(bbox[3] + pad, alpha.height)))
    if alpha.width > LOGO_MAX_WIDTH:
        height = round(alpha.height * LOGO_MAX_WIDTH / alpha.width)
        alpha = alpha.resize((LOGO_MAX_WIDTH, height), Image.LANCZOS)
    return alpha


def _emblem_alpha(alpha: Image.Image) -> Image.Image:
    """Isotipo: la parte superior del logo, hasta el primer hueco horizontal ancho."""
    w, h = alpha.size
    data = alpha.tobytes()
    empty = [not any(data[y * w:(y + 1) * w]) for y in range(h)]
    top = next(y for y in range(h) if not empty[y])
    run = 0
    for y in range(top, h):
        run = run + 1 if empty[y] else 0
        if run >= EMBLEM_GAP:
            emblem = alpha.crop((0, 0, w, y - run + 1))
            return emblem.crop(emblem.getbbox())
    raise SystemExit("No se encontró el isotipo separado del texto en logo_forensic.png.")


def _save_variants(alpha: Image.Image, out_dir: Path, stem: str) -> list[Path]:
    paths = []
    for suffix, ink in (("light", LIGHT_INK), ("dark", DARK_INK)):
        image = Image.new("RGBA", alpha.size, ink + (0,))
        image.putalpha(alpha)
        path = out_dir / f"{stem}_{suffix}.png"
        image.save(path, optimize=True)
        paths.append(path)
    return paths


def build_logos(source: Path, out_dir: Path) -> list[Path]:
    alpha = _logo_alpha(source)
    return (_save_variants(alpha, out_dir, "logo")
            + _save_variants(_emblem_alpha(alpha), out_dir, "emblem"))


def build(source_dir: Path = SOURCE, out_dir: Path = ASSETS) -> list[Path]:
    icon_src, logo_src = source_dir / "app_icon.png", source_dir / "logo_forensic.png"
    missing = [p.name for p in (icon_src, logo_src) if not p.is_file()]
    if missing:
        raise SystemExit(f"Faltan imágenes fuente en {source_dir}: {', '.join(missing)}")
    out_dir.mkdir(parents=True, exist_ok=True)
    return [*build_icon(icon_src, out_dir), *build_logos(logo_src, out_dir)]


def main() -> int:
    for path in build():
        with Image.open(path) as im:
            print(f"{path.relative_to(ROOT)}  {im.size[0]}x{im.size[1]}  {path.stat().st_size} bytes")
    return 0


if __name__ == "__main__":
    sys.exit(main())
