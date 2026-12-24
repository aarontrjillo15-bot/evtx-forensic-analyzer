"""Exportador PDF nativo del informe pericial (ReportLab, sin dependencias del sistema).

Sigue la estructura de informe pericial de UNE 197010, sin textos ligados a una
jurisdicción: portada con encabezado pericial (judicial solo si se indicó una
autoridad destinataria) y declaración de imparcialidad, índice con número de página,
marcadores de navegación, encabezado con el código del caso en cada página, pie
"Página N de M" y las 11 secciones del modelo. Estilo editorial sobrio: fondo
blanco, tipografía serif y tablas periciales con cabecera gris claro.
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Iterable, Optional, Sequence
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_JUSTIFY, TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen import canvas as rl_canvas
from reportlab.platypus import (BaseDocTemplate, CondPageBreak, Flowable, Frame,
                                KeepTogether, PageBreak, PageTemplate, Paragraph, Spacer, Table,
                                TableStyle)
from reportlab.platypus.flowables import PageBreakIfNotEmpty
from reportlab.platypus.tableofcontents import TableOfContents

from .exporters import ExportedFile, _done
from ..core.text import fmt_int, plural
from .model import OS_NOT_RECORDED, TIMELINE_SEVERITY_NOTE, sentence_case

PAGE_W, PAGE_H = A4
MARGIN_X = 16 * mm
CONTENT_W = PAGE_W - 2 * MARGIN_X

INK = colors.HexColor("#111111")
MUTED = colors.HexColor("#444444")
FAINT = colors.HexColor("#6b6b6b")
LINE = colors.HexColor("#b9b9b9")
SOFT = colors.HexColor("#f1f1f1")
ZEBRA = colors.HexColor("#fafafa")
OK = colors.HexColor("#166534")
BAD = colors.HexColor("#b91c1c")
WARN = colors.HexColor("#a16207")

SEV = {
    "CRITICAL": (colors.HexColor("#b91c1c"), SOFT),
    "HIGH": (colors.HexColor("#c2410c"), SOFT),
    "MEDIUM": (colors.HexColor("#a16207"), SOFT),
    "LOW": (colors.HexColor("#1d4ed8"), SOFT),
    "INFO": (colors.HexColor("#0f766e"), SOFT),
}

# ---------------------------------------------------------------------------
# Fuentes: serif TrueType con Unicode si está disponible; si no, Times (Type 1).
# ---------------------------------------------------------------------------
_FONT_CANDIDATES = (
    # (regular, negrita, cursiva, monoespaciada)
    ("C:/Windows/Fonts/cambria.ttc", "C:/Windows/Fonts/cambriab.ttf",
     "C:/Windows/Fonts/cambriai.ttf", "C:/Windows/Fonts/consola.ttf"),
    ("C:/Windows/Fonts/times.ttf", "C:/Windows/Fonts/timesbd.ttf",
     "C:/Windows/Fonts/timesi.ttf", "C:/Windows/Fonts/cour.ttf"),
    ("/usr/share/fonts/truetype/dejavu/DejaVuSerif.ttf",
     "/usr/share/fonts/truetype/dejavu/DejaVuSerif-Bold.ttf",
     "/usr/share/fonts/truetype/dejavu/DejaVuSerif-Italic.ttf",
     "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"),
    ("/System/Library/Fonts/Supplemental/Times New Roman.ttf",
     "/System/Library/Fonts/Supplemental/Times New Roman Bold.ttf",
     "/System/Library/Fonts/Supplemental/Times New Roman Italic.ttf",
     "/System/Library/Fonts/Supplemental/Courier New.ttf"),
)
_FONTS: Optional[tuple[str, str, str, str, bool]] = None
_ASCII_FALLBACK = {"→": "->", "≥": ">=", "…": "...", "·": "-", "—": "-", "•": "-"}


def _fonts() -> tuple[str, str, str, str, bool]:
    """(regular, negrita, cursiva, mono, unicode_ok)."""
    global _FONTS
    if _FONTS is None:
        _FONTS = ("Times-Roman", "Times-Bold", "Times-Italic", "Courier", False)
        for reg, bold, ital, mono in _FONT_CANDIDATES:
            if not all(os.path.exists(p) for p in (reg, bold, mono)):
                continue
            try:
                pdfmetrics.registerFont(TTFont("Rpt", reg))
                pdfmetrics.registerFont(TTFont("Rpt-Bold", bold))
                italic = "Rpt"
                if os.path.exists(ital):
                    pdfmetrics.registerFont(TTFont("Rpt-Italic", ital))
                    italic = "Rpt-Italic"
                pdfmetrics.registerFont(TTFont("Rpt-Mono", mono))
                pdfmetrics.registerFontFamily("Rpt", normal="Rpt", bold="Rpt-Bold",
                                              italic=italic, boldItalic="Rpt-Bold")
                _FONTS = ("Rpt", "Rpt-Bold", italic, "Rpt-Mono", True)
                break
            except Exception:  # fuente dañada o no soportada: probar la siguiente
                continue
    return _FONTS


def _t(text) -> str:
    """Texto seguro para Paragraph (escapado y con sustitutos si la fuente no es Unicode)."""
    s = "" if text is None else str(text)
    if not _fonts()[4]:
        for k, v in _ASCII_FALLBACK.items():
            s = s.replace(k, v)
        s = s.encode("latin-1", "replace").decode("latin-1")
    return escape(s)



#: Tope absoluto de una celda del PDF (A″2), para columnas a todo el ancho.
PDF_CELL_MAX_CHARS = 2500
#: R5-A‴: el tope real depende del ancho de la columna. Con el estilo de celda (8 pt,
#: interlineado 10,3 pt) se admiten como mucho ``PDF_CELL_MAX_LINES`` líneas, por debajo de
#: la altura útil de una página.
PDF_CELL_MAX_LINES = 40
#: Estimación del ancho medio de un carácter (pt, 8 pt) para el PRIMER corte, barato, que
#: evita medir cadenas de 25 000 caracteres. No es una garantía: SID 4,2 pt, SDDL 5,2 pt y
#: mayúsculas anchas 7,1 pt la superan. Decide la medida real (``stringWidth``) en
#: :func:`clip_cell` (lote de cierre B2, 6).
PDF_CHAR_WIDTH = 4.6
#: Relleno lateral de una celda (4 pt por lado).
PDF_CELL_PADDING = 8


def cell_char_cap(width: Optional[float] = None) -> int:
    """Primer corte: caracteres estimados para ``width`` puntos con el tope de líneas."""
    if not width:
        return PDF_CELL_MAX_CHARS
    per_line = max(int((width - PDF_CELL_PADDING) / PDF_CHAR_WIDTH), 4)
    return min(PDF_CELL_MAX_CHARS, per_line * PDF_CELL_MAX_LINES)


def _clip_note(text: str, total: int) -> str:
    return (text.rstrip() + f"… ({fmt_int(total)} caracteres; valor "
            "completo en el JSON)".replace(",", "."))


def _id_pieces(text: str) -> list[str]:
    """Trozos de un identificador cortando DESPUÉS de cada separador, que es donde un
    lector espera el corte: ``Microsoft-`` ``Windows-`` ``Sysmon/`` ``Operational``."""
    return [p for p in re.split(r"(?<=[-/\\_. ])", text) if p]


def wrap_identifier(value, width: Optional[float] = None, font: Optional[str] = None,
                    size: float = 8) -> str:
    """Markup de celda para un identificador que no cabe en su columna.

    Ante una palabra más ancha que la columna, ReportLab la parte por donde cae: el canal
    ``Microsoft-Windows-Sysmon/Operational`` salía como «Microsoft-Wi / ndows-Sysm /
    on/Operatio / nal». Un identificador partido así deja de leerse como el identificador
    que es, y el Anexo B es precisamente un catálogo de identificadores. Aquí se corta por
    sus propios separadores, sin cambiar ni un carácter del texto.

    Devuelve markup ya escapado (para ``cell(..., raw=True)``). Si un solo trozo sigue sin
    caber, ReportLab lo parte como antes: es el peor caso, no el habitual.
    """
    text = clip_cell(value, width, font, size)
    if not text:
        return "—"
    if not width:
        return _t(text)
    font = font or _fonts()[0]
    usable = max(width - PDF_CELL_PADDING, 1)
    if pdfmetrics.stringWidth(text, font, size) <= usable:
        return _t(text)
    lineas: list[str] = []
    actual = ""
    for pieza in _id_pieces(text):
        if actual and pdfmetrics.stringWidth(actual + pieza, font, size) > usable:
            lineas.append(actual)
            actual = pieza
        else:
            actual += pieza
    if actual:
        lineas.append(actual)
    return "<br/>".join(_t(linea) for linea in lineas)


def clip_cell(value, width: Optional[float] = None, font: Optional[str] = None,
              size: float = 8, lines: int = PDF_CELL_MAX_LINES) -> str:
    """Recorta un texto de celda al tope de su columna indicando su longitud original.

    Primero por caracteres (:func:`cell_char_cap`); después, con ancho de columna, se mide
    el texto ya recortado con ``stringWidth`` y se vuelve a recortar mientras supere
    ``lines × (ancho − relleno)`` (``lines`` = ``PDF_CELL_MAX_LINES`` salvo que la celda
    reparta su presupuesto entre varias partes; cierre de B2, 0.4).
    """
    text = "" if value is None else str(value)
    cap = cell_char_cap(width)
    out = text if len(text) <= cap else _clip_note(text[:cap], len(text))
    if not width:
        return out
    font = font or _fonts()[0]
    budget = max(lines, 1) * max(width - PDF_CELL_PADDING, 1)
    keep = min(len(text), cap)
    while pdfmetrics.stringWidth(out, font, size) > budget and keep > 1:
        ratio = budget / pdfmetrics.stringWidth(out, font, size)
        keep = max(1, min(keep - 1, int(keep * ratio)))
        out = _clip_note(text[:keep], len(text))
    return out


#: Reparto del tope de líneas en las celdas compuestas (cierre de B2, 0.4). Cada parte se
#: mide con ``stringWidth`` sobre el ancho real de su columna; la suma queda por debajo de
#: ``PDF_CELL_MAX_LINES`` con margen para el ajuste por palabras y para los saltos de
#: línea de cada viñeta, que ``stringWidth`` no ve (las líneas a 7 pt son además más bajas).
CHRONO_FACT_LINES = 6            # hecho / título del hallazgo (8 pt)
CHRONO_MEANING_LINES = 26        # significado / impacto (7 pt)
REC_ACTION_LINES = 8             # medida de la familia (8 pt)
REC_BULLET_LINES = 3             # cada recomendación propia de regla (7 pt)
REC_MAX_BULLETS = 6              # viñetas mostradas; el resto, en las fichas (§7.5)


class _Styles:
    def __init__(self):
        reg, bold, ital, mono, _ = _fonts()
        self.reg, self.bold, self.mono = reg, bold, mono
        # Corta las palabras largas por sus guiones (Microsoft-Windows-Security-Auditing) en
        # lugar de partirlas en cualquier letra ("Se-curityAuditing"). Sin diccionario de
        # silabeo: solo se usan los guiones que ya contiene el texto.
        wrap = dict(hyphenationLang="", embeddedHyphenation=1)
        base = dict(fontName=reg, textColor=INK, alignment=TA_LEFT, **wrap)
        self.body = ParagraphStyle("body", fontSize=10, leading=14, spaceAfter=5, **base)
        self.just = ParagraphStyle("just", parent=self.body, alignment=TA_JUSTIFY)
        self.item = ParagraphStyle("item", parent=self.just, leftIndent=14, firstLineIndent=-10,
                                   spaceAfter=3)
        self.italic = ParagraphStyle("italic", parent=self.just, fontName=ital)
        self.muted = ParagraphStyle("muted", parent=self.body, textColor=MUTED)
        self.small = ParagraphStyle("small", fontSize=8, leading=10.3, fontName=reg, textColor=INK,
                                    **wrap)
        self.small_b = ParagraphStyle("small_b", parent=self.small, fontName=bold)
        self.small_muted = ParagraphStyle("small_m", parent=self.small, textColor=FAINT)
        self.mono = ParagraphStyle("mono", fontSize=7, leading=9, fontName=mono, textColor=INK)
        self.th = ParagraphStyle("th", fontSize=7.8, leading=9.6, fontName=bold, textColor=INK,
                                 **wrap)
        self.h1 = ParagraphStyle("h1", fontSize=17, leading=21, fontName=bold, textColor=INK,
                                 spaceAfter=6)
        self.h2 = ParagraphStyle("h2", fontSize=13.5, leading=17, fontName=bold, textColor=INK,
                                 spaceBefore=2, spaceAfter=4)
        self.h3 = ParagraphStyle("h3", fontSize=11, leading=14, fontName=bold, textColor=INK,
                                 spaceBefore=10, spaceAfter=4)
        self.toc1 = ParagraphStyle("toc1", fontSize=10.5, leading=18, fontName=reg, textColor=INK,
                                   leftIndent=6)


# ---------------------------------------------------------------------------
# Documento
# ---------------------------------------------------------------------------
class _NumberedCanvas(rl_canvas.Canvas):
    """Canvas que conoce el total de páginas para escribir "Página N de M"."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._saved: list[dict] = []

    def showPage(self):
        self._saved.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        total = len(self._saved)
        for state in self._saved:
            self.__dict__.update(state)
            self.setFont(_fonts()[0], 8)
            self.setFillColor(MUTED)
            self.drawCentredString(PAGE_W / 2, 10 * mm, f"Página {self._pageNumber} de {total}")
            super().showPage()
        super().save()


class _ReportDoc(BaseDocTemplate):
    def __init__(self, filename: str, meta: dict, judicial: dict, **kw):
        super().__init__(filename, pagesize=A4, leftMargin=MARGIN_X, rightMargin=MARGIN_X,
                         topMargin=22 * mm, bottomMargin=20 * mm,
                         title=f"{meta['report_code']} - {meta['title']}",
                         author=meta.get("investigator", ""), subject=meta.get("case_name", ""),
                         creator=f"{meta['tool']} {meta['tool_version']}", **kw)
        self.meta, self.judicial = meta, judicial
        frame = Frame(self.leftMargin, self.bottomMargin, self.width, self.height, id="body")
        self.addPageTemplates([
            PageTemplate("cover", frames=[frame], onPage=self._page),
            PageTemplate("body", frames=[frame], onPage=self._page),
        ])

    def _page(self, c, doc):
        """Encabezado con el código del caso en todas las páginas y líneas de cierre."""
        reg, bold = _fonts()[:2]
        c.saveState()
        c.setStrokeColor(INK)
        c.setLineWidth(0.5)
        c.line(MARGIN_X, PAGE_H - 14 * mm, PAGE_W - MARGIN_X, PAGE_H - 14 * mm)
        c.setStrokeColor(LINE)
        c.line(MARGIN_X, 14 * mm, PAGE_W - MARGIN_X, 14 * mm)
        c.setFillColor(INK)
        c.setFont(bold, 8)
        code = _plain(self.meta["report_code"])
        c.drawString(MARGIN_X, PAGE_H - 12 * mm, code)
        c.setFont(reg, 8)
        ref = (f"· Expediente {self.judicial['expediente']}" if self.judicial["expediente"]
               else f"· Caso {self.meta['case_number']}")
        c.drawString(MARGIN_X + pdfmetrics.stringWidth(code, bold, 8) + 4, PAGE_H - 12 * mm,
                     _plain(ref)[:80])
        c.setFillColor(MUTED)
        c.drawRightString(PAGE_W - MARGIN_X, PAGE_H - 12 * mm,
                          _plain(self.meta.get("running_head", "Informe pericial · Confidencial")))
        c.setFont(reg, 7)
        c.setFillColor(FAINT)
        c.drawString(MARGIN_X, 10 * mm, _plain(f"{self.meta['tool']} v{self.meta['tool_version']}"))
        c.drawRightString(PAGE_W - MARGIN_X, 10 * mm, _plain(self.judicial["expert"]["name"]))
        c.restoreState()

    def afterFlowable(self, flowable):
        key = getattr(flowable, "_bookmark", None)
        if key:
            text = flowable.getPlainText()
            self.canv.bookmarkPage(key)
            self.canv.addOutlineEntry(text, key, level=0)
            self.notify("TOCEntry", (0, escape(text), self.page, key))


def _plain(text: str) -> str:
    s = str(text)
    if not _fonts()[4]:
        for k, v in _ASCII_FALLBACK.items():
            s = s.replace(k, v)
        s = s.encode("latin-1", "replace").decode("latin-1")
    return s


# ---------------------------------------------------------------------------
# Bloques reutilizables
# ---------------------------------------------------------------------------
class _Builder:
    def __init__(self, report: dict):
        self.r = report
        self.st = _Styles()
        self.story: list = []

    # --- primitivas -------------------------------------------------------
    def p(self, text, style=None, raw: bool = False):
        self.story.append(Paragraph(text if raw else _t(text), style or self.st.body))

    def h2(self, number: int, title: str):
        if self.story:
            self.story.append(PageBreakIfNotEmpty())
        para = Paragraph(f"{number}. {_t(title).upper()}", self.st.h2)
        para._bookmark = f"sec{number}"
        self.story.append(para)
        self.story.append(Table([[""]], colWidths=[CONTENT_W], rowHeights=[1.2],
                                style=[("BACKGROUND", (0, 0), (-1, -1), INK)]))
        self.story.append(Spacer(1, 8))

    def h3(self, text):
        self.story.append(CondPageBreak(40 * mm))
        self.p(text, self.st.h3)

    def sub(self, text):
        """Subtítulo dentro de un apartado: rotula qué contesta cada tabla."""
        self.story.append(CondPageBreak(28 * mm))
        self.p(f"<b>{_t(text)}</b>", self.st.small, raw=True)

    def badge(self, text: str, fg, bg=None) -> str:
        """Texto de estado en negrita y color (sin fondos, estilo editorial)."""
        return (f'<font color="{fg.hexval().replace("0x", "#")}" name="{self.st.bold}">'
                f'{_t(text)}</font>')

    def sev(self, name: str, label: str) -> str:
        fg, bg = SEV.get(name, (INK, SOFT))
        return self.badge(label, fg, bg)

    def fit(self, value, widths: Sequence[float], col: int, lines: int, size: float = 8,
            bold: bool = False) -> str:
        """Parte de una celda compuesta (``raw``) recortada y escapada con su presupuesto de
        líneas medido sobre el ancho real de la columna (cierre de B2, 0.4)."""
        width = CONTENT_W * widths[col] / sum(widths)
        return _t(clip_cell(value, width, self.st.bold if bold else self.st.reg, size, lines))

    def cell(self, value, style=None, raw: bool = False, width: Optional[float] = None):
        if isinstance(value, Flowable):
            return value
        if not raw:
            st = style or self.st.small
            value = clip_cell(value, width, st.fontName, st.fontSize)
        return Paragraph(value if raw else _t(value if value not in (None, "") else "—"),
                         style or self.st.small)

    @staticmethod
    def _grid() -> list:
        return [
            ("BACKGROUND", (0, 0), (-1, 0), SOFT),
            ("GRID", (0, 0), (-1, -1), 0.4, LINE),
            ("LINEBELOW", (0, 0), (-1, 0), 0.9, INK),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 3),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
            ("LEFTPADDING", (0, 0), (-1, -1), 4),
            ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ]

    def table(self, header: Sequence[str], rows: Iterable[Sequence], widths: Sequence[float],
              *, num_cols: Sequence[int] = (), sev_col: Optional[int] = None,
              empty: str = "Sin datos.", zebra: bool = True, row_bg: Optional[list] = None,
              id_cols: Sequence[int] = ()):
        data = [[Paragraph(_t(h), self.st.th) for h in header]]
        body = [list(r) for r in rows]
        if not body:
            self.p(empty, self.st.muted)
            return
        scale = CONTENT_W / sum(widths)
        col_w = [w * scale for w in widths]
        for r in body:
            # R5-A‴: el tope de cada celda depende del ancho de su columna.
            fila = []
            for i, c in enumerate(r):
                w = col_w[i] if i < len(col_w) else None
                if i in id_cols and not isinstance(c, Flowable):
                    fila.append(self.cell(wrap_identifier(c, w), raw=True))
                else:
                    fila.append(self.cell(c, width=w))
            data.append(fila)
        t = Table(data, colWidths=col_w, repeatRows=1)
        style = self._grid()
        if zebra:
            style.append(("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, ZEBRA]))
        for c in num_cols:
            style.append(("ALIGN", (c, 1), (c, -1), "RIGHT"))
        for i, bg in enumerate(row_bg or [], start=1):
            if bg is not None:
                style.append(("BACKGROUND", (0, i), (-1, i), bg))
        t.setStyle(TableStyle(style))
        self.story.append(t)
        self.story.append(Spacer(1, 8))

    def kv(self, rows: Sequence[tuple[str, object]], key_w: float = 0.3, raw_values=()):
        data = []
        for k, v in rows:
            val = (Paragraph(v, self.st.small) if k in raw_values
                   else self.cell(v, width=CONTENT_W * (1 - key_w)))
            data.append([Paragraph(_t(k), self.st.small_b), val])
        t = Table(data, colWidths=[CONTENT_W * key_w, CONTENT_W * (1 - key_w)])
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (0, -1), SOFT),
            ("GRID", (0, 0), (-1, -1), 0.4, LINE),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ]))
        self.story.append(t)
        self.story.append(Spacer(1, 8))

    def note(self, text: str, good: bool):
        t = Table([[Paragraph(_t(text), self.st.just)]], colWidths=[CONTENT_W])
        t.setStyle(TableStyle([
            ("BOX", (0, 0), (-1, -1), 0.6, INK if good else BAD),
            ("LEFTPADDING", (0, 0), (-1, -1), 9), ("TOPPADDING", (0, 0), (-1, -1), 6),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]))
        self.story.append(t)
        self.story.append(Spacer(1, 8))

    def kpis(self, items: Sequence[dict]):
        cells = []
        for k in items:
            cells.append([
                Paragraph(_t(k["label"]).upper(), self.st.small_muted),
                Paragraph(f'<font size="13" name="{self.st.bold}">{_t(k["value"])}</font>',
                          ParagraphStyle("kv", parent=self.st.small, leading=17)),
                Paragraph(_t(k.get("detail", "")), self.st.small_muted),
            ])
        t = Table([cells], colWidths=[CONTENT_W / len(cells)] * len(cells))
        t.setStyle(TableStyle([
            ("BOX", (0, 0), (-1, -1), 0.5, LINE), ("INNERGRID", (0, 0), (-1, -1), 0.5, LINE),
            ("VALIGN", (0, 0), (-1, -1), "TOP"), ("TOPPADDING", (0, 0), (-1, -1), 6),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ]))
        self.story.append(t)
        self.story.append(Spacer(1, 10))

    def check(self, value) -> Paragraph:
        if value is None:
            return Paragraph(self.badge("PENDIENTE", WARN), self.st.small)
        if value:
            return Paragraph(self.badge("COINCIDE", OK), self.st.small)
        return Paragraph(self.badge("DIFIERE", BAD), self.st.small)

    # --- secciones --------------------------------------------------------
    def cover(self):
        """Portada con encabezado pericial; judicial solo si hay autoridad destinataria."""
        m, j, st = self.r["meta"], self.r["judicial"], self.st
        self.story.append(Spacer(1, 4 * mm))
        title = Paragraph(_t(m["title"]).upper(), st.h1)
        sub = Paragraph(_t("Análisis de registros de eventos de Windows (.evtx)") + "<br/>"
                        + _t(j["matter"]), st.muted)
        rows = [("Código del informe:", m["report_code"]),
                ("Expediente / causa:", j["expediente"]), ("Caso:", m["case_number"]),
                ("Fecha del informe:", j["date_short"] + (f", {j['locality']}" if j["locality"] else "")),
                (f'{j["expert_label"]}:', j["expert"]["name"]),
                ("Entidad solicitante:", j["requester"]),
                ("Normas:", m["norms_text"])]
        box = Table([[Paragraph(f"<b>{_t(k)}</b>", st.small), self.cell(v)]
                     for k, v in rows if v],
            colWidths=[30 * mm, 56 * mm])
        box.setStyle(TableStyle([("BOX", (0, 0), (-1, -1), 0.8, INK),
                                 ("VALIGN", (0, 0), (-1, -1), "TOP"),
                                 ("TOPPADDING", (0, 0), (-1, -1), 1.5),
                                 ("BOTTOMPADDING", (0, 0), (-1, -1), 1.5)]))
        head = Table([[[title, Spacer(1, 4), sub], box]],
                     colWidths=[CONTENT_W - 90 * mm, 90 * mm])
        head.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"),
                                  ("LEFTPADDING", (0, 0), (0, 0), 0)]))
        self.story += [head, Spacer(1, 16 * mm)]
        if j["authority"]:
            self.p(f'<b>{_t(j["authority"]).upper()}</b>', st.body, raw=True)
            if j["salutation"]:
                self.p(f'<b>{_t(j["salutation"])}</b>', st.body, raw=True)
        else:
            self.p(f'<b>{_t(j["kind_label"].upper())}</b>', st.body, raw=True)
        self.story.append(Spacer(1, 6))
        self.p(j["intro"], st.just)
        self.story.append(Spacer(1, 6))
        label, text = (("Declaración de imparcialidad.", j["oath"]) if j["oath"]
                       else ("Naturaleza del informe.", j["mode_note"]))
        oath = Table([[Paragraph("<b>" + _t(label) + "</b> " + _t(text), st.italic)]],
                     colWidths=[CONTENT_W])
        oath.setStyle(TableStyle([("LINEBEFORE", (0, 0), (0, -1), 2.5, INK),
                                  ("BACKGROUND", (0, 0), (-1, -1), SOFT),
                                  ("LEFTPADDING", (0, 0), (-1, -1), 10),
                                  ("TOPPADDING", (0, 0), (-1, -1), 6),
                                  ("BOTTOMPADDING", (0, 0), (-1, -1), 6)]))
        self.story += [oath, Spacer(1, 10 * mm)]
        self.p("Documento confidencial. Contiene información de una investigación o proceso; "
               " su difusión está limitada a las partes autorizadas.", st.small_muted)
        self.story.append(PageBreak())
        from reportlab.platypus.doctemplate import NextPageTemplate
        self.story.insert(0, NextPageTemplate("body"))
        self.p("ÍNDICE", st.h2)
        toc = TableOfContents()
        toc.levelStyles = [st.toc1]
        toc.dotsMinLevel = 0
        self.story.append(toc)

    def s1(self, n, title):
        ex = self.r["executive"]
        self.h2(n, title)
        fg, _ = SEV.get(ex["risk_level"], (INK, SOFT))
        verdict = ex["risk_text"]
        t = Table([[Paragraph(f'<b>{_t("Nivel de compromiso técnico:")}</b> '
                              f'{self.sev(ex["risk_level"], ex["risk_label"].upper())}. '
                              f'{_t(verdict)}', self.st.body)]], colWidths=[CONTENT_W])
        t.setStyle(TableStyle([("BOX", (0, 0), (-1, -1), 0.8, INK),
                               ("LEFTPADDING", (0, 0), (-1, -1), 9),
                               ("TOPPADDING", (0, 0), (-1, -1), 6),
                               ("BOTTOMPADDING", (0, 0), (-1, -1), 5)]))
        self.story += [t, Spacer(1, 8)]
        self.h3("Cronología esencial de los hechos")
        chrono_w = (7, 14, 37, 11, 17, 14)
        self.p("Hechos relevantes en orden cronológico estricto, traducidos a lenguaje natural, con "
               "la cuenta que los ejecutó y los EventRecordID que los respaldan. Hora UTC y hora "
               f'local ({self.r["judicial"]["utc_label"]}).', self.st.muted)
        self.table(("Ref.", "Fecha y hora", "Hecho e interpretación", "Técnica", "Ejecutado por",
                    "EventRecordID"),
                   [(self.cell(h["ref"], self.st.mono),
                     self.cell(f'{_t(h["utc"][:19])} UTC<br/>{_t(h["local"][:19])}', self.st.mono, raw=True),
                     # 0.4: hecho y significado comparten el tope de líneas de la celda.
                     self.cell(f'{self.sev(h["severity"], h["severity_label"])} '
                               f'<b>{self.fit(h["fact"], chrono_w, 2, CHRONO_FACT_LINES, bold=True)}</b>'
                               f'<br/><font size="7" color="#444444">'
                               f'{self.fit(h["meaning"], chrono_w, 2, CHRONO_MEANING_LINES, 7)}'
                               f'</font>', raw=True),
                     self.cell(h["mitre"], self.st.mono),
                     self.cell(f'{_t(h["actor"])}<br/><font size="7" color="#444444">'
                               f'{_t(h["computer"])}</font>', raw=True),
                     self.cell(h["record_ids"], self.st.mono)) for h in ex["chronology"]],
                   chrono_w,
                   empty="No se identificaron hechos de severidad media o superior.")
        for para in ex["narrative"]:
            self.p(para, self.st.just)
        self.kpis(ex["kpis"])
        for note in ex.get("kpi_notes", ()):
            self.p(note, self.st.small)
        self.h3("Respuesta a las proposiciones")
        self.table(("N.º", "Proposición", "Respuesta"),
                   [(c["n"], c["proposition"], self.cell(f"<b>{_t(c['verdict'])}</b>", raw=True))
                    for c in self.r["conclusions"]["items"]], (7, 75, 18), num_cols=(0,))

    def s2(self, n, title):
        o = self.r["object"]
        self.h2(n, title)
        self.p(o["purpose"], self.st.just)
        self.h3(o.get("propositions_title", "Proposiciones de la prueba pericial"))
        for i, pr in enumerate(o["propositions"], 1):
            self.p(f"{i}. {pr['text']}", self.st.item)

    def s3(self, n, title):
        s = self.r["scope"]
        self.h2(n, title)
        for w in s.get("warnings", []):
            self.note(f"Advertencia · {w['title']}. {w['message']}", False)
        self.h3("Alcance")
        for t in s["items"]:
            self.p(f"•  {t}", self.st.item)
        self.h3("Limitaciones")
        for t in s["limitations"]:
            self.p(f"•  {t}", self.st.item)

    def s4(self, n, title):
        b = self.r["background"]
        self.h2(n, title)
        self.p(b["description"], self.st.just)
        if b["observations"]:
            self.p(f'<b>{_t("Observaciones del solicitante:")}</b> {_t(b["observations"])}',
                   self.st.just, raw=True)
        self.p(f'Caso abierto el {b["opened"]}.', self.st.muted)
        self.h3("Sistemas de origen")
        self.table(("Evidencia", "Equipo", "Sistema operativo", "Primer evento", "Último evento",
                    "Registros"),
                   [(s["evidence"], s["computer"], s["os"] or OS_NOT_RECORDED, s["first"], s["last"],
                     s["records"])
                    for s in b["systems"]], (12, 18, 22, 18, 18, 12), num_cols=(5,))

    def s5(self, n, title):
        src = self.r["sources"]
        self.h2(n, title)
        self.h3("5.1 Fuentes de información")
        if not src["evidence"]:
            self.p("No hay evidencias registradas.", self.st.muted)
        for ev in src["evidence"]:
            fmt = f'EVTX {ev["evtx_version"]} · cabecera ' + (
                "íntegra" if ev["header_checksum_valid"] else "con CRC inválido")
            if ev["dirty"]:
                fmt += " · cierre no limpio (dirty)"
            self.kv([
                ("Identificador", f'{ev["evidence_id"]} · {ev["file_name"]}'),
                ("Ubicación", self.cell(ev["source_path"], self.st.mono)),
                ("Tamaño", f'{ev["size"]} ({fmt_int(ev["size_bytes"])} bytes)'),
                ("Formato", fmt),
                ("Registro en la herramienta", f'{ev["registered_at"]}, por {ev["registered_by"]}'),
                ("Estación de análisis", f'{ev["acquisition_host"]} ({ev["acquisition_os"]})'),
                ("Equipo de origen", ev["source_computer"]),
            ("Sistema operativo", ev["source_os"] or OS_NOT_RECORDED),
                ("Canales / registros", f'{ev["channels"]} · {ev["records_text"]}'),
            ])
        self.h3("5.2 Obtención de las fuentes")
        self.p(src["acquisition"], self.st.just)
        it = src["integrity"]
        self.h3("5.3 Verificación de integridad (hashes PRE / POST)")
        self.p(f'<b>{_t("Dictamen:")}</b> '
               + (self.badge("ÍNTEGRAS.", OK) if it["all_intact"] else self.badge("NO DEMOSTRADA.", BAD))
               + " " + _t(sentence_case(it["verdict"])), self.st.just, raw=True)
        for item in it["items"]:
            block = [Paragraph(f'<b>{_t(item["evidence_id"] + " · " + item["file_name"])}</b>. '
                               + _t(f'PRE: {item["pre_at"]} · POST: {item["post_at"]}'),
                               self.st.small), Spacer(1, 3)]
            data = [[Paragraph(_t(h), self.st.th) for h in ("Algoritmo", "Hash PRE / POST", "Resultado")]]
            for r in item["rows"]:
                hashes = Paragraph(
                    f'<font name="{self.st.bold}" size="6.5">PRE </font>{_t(r["pre"] or "—")}<br/>'
                    f'<font name="{self.st.bold}" size="6.5">POST</font> {_t(r["post"] or "—")}',
                    self.st.mono)
                data.append([Paragraph(f"<b>{_t(r['algorithm'])}</b>", self.st.small), hashes,
                             self.check(r["match"])])
            t = Table(data, colWidths=[CONTENT_W * 0.12, CONTENT_W * 0.70, CONTENT_W * 0.18])
            t.setStyle(TableStyle(self._grid() + [("VALIGN", (0, 0), (-1, -1), "MIDDLE")]))
            block += [t, Spacer(1, 8)]
            self.story.append(KeepTogether(block))
        cu = src["custody"]
        self.h3("5.4 Cadena de custodia")
        state = (self.badge("CADENA VERIFICADA", OK) if cu["custody_chain_ok"]
                 else self.badge(f"CADENA ROTA (entrada {cu['custody_broken_at']})", BAD))
        self.p(_t("Estado: ") + state + ". " + _t(cu["preservation_state"]) + " "
               + _t("Cada entrada contiene el SHA-256 de la anterior, por lo que cualquier "
                    "alteración posterior es detectable."), self.st.just, raw=True)
        self.table(("N.º", "Fecha (UTC)", "Responsable", "Acción", "Evid.", "Detalle", "Hash"),
                   [(e["sequence"], e["timestamp"], e["actor"], e["action"], e["evidence_id"],
                     e["details"], self.cell(e["entry_hash"][:12] + "…", self.st.mono))
                    for e in cu["custody"]],
                   (5, 17, 15, 17, 10, 36, 12), num_cols=(0,))
        if cu.get("report_hash_note"):
            self.p("* " + cu["report_hash_note"], self.st.small_muted)

    def s6(self, n, title):
        m = self.r["methodology"]
        self.h2(n, title)
        self.h3("6.1 Métodos")
        self.table(("Método", m.get("application_header", "Aplicación en este peritaje")),
                   [(self.cell(f"<b>{_t(x['name'])}</b>", raw=True), x["text"]) for x in m["methods"]],
                   (20, 80))
        self.h3("6.2 Procedimiento (NIST SP 800-86)")
        self.table(("Fase NIST", "Actuación"),
                   [(self.cell(f"<b>{_t(x['phase'])}</b>", raw=True), x["description"])
                    for x in m["methodology"]], (15, 85))
        self.h3("6.3 Entorno técnico y herramientas")
        self.kv([("Herramienta", f'{m["tool"]} v{m["version"]} (software libre)'),
                 ("Intérprete", f'Python {m["python"]} · {m["python_impl"]}'),
                 ("Sistema de la estación", f'{m["platform"]} · {m["host"]}')])
        self.table(("Componente", "Versión", "Función"),
                   [(l["name"], self.cell(l["version"], self.st.mono), l["purpose"])
                    for l in m["libraries"]], (22, 14, 64))
        self.p(f'<b>{_t("Validación de la herramienta.")}</b> {_t(m["validation"])}',
               self.st.just, raw=True)
        self.p(f'<b>{_t("Alcance del catálogo de traducción.")}</b> '
               f'{_t(m["catalog_scope"])}', self.st.just, raw=True)
        self.table(("Archivo", "Leídos", "Procesados", "Errores", "Duración"),
                   [(p["file"], p["records_seen"], p["records_parsed"], p["records_failed"],
                     p["duration"]) for p in m["parse_stats"]], (40, 15, 15, 15, 15),
                   num_cols=(1, 2, 3, 4))
        self.h3("6.4 Parámetros de detección")
        self.table(("Parámetro", "Valor"),
                   [(self.cell(p["name"], self.st.mono), p["value"])
                    for p in m["detection_config_rows"]], (45, 55))
        self.h3("6.5 Referencias normativas")
        for r in m["references"]:
            self.p(f"•  {r}", self.st.item)

    def s7(self, n, title):
        an = self.r["analysis"]
        self.h2(n, title)
        self.h3("7.1 Fichas de los artefactos analizados")
        for c in an["artifacts"]:
            rows = [[Paragraph(f"<b>{_t(c['name'])}</b>", self.st.body), ""]]
            for k, v in (("Ubicación", self.cell(c["location"], self.st.mono)), ("Estado", c["state"]),
                         ("Herramienta", c["tool"]), ("Procedimiento", c["procedure"]),
                         ("Resultados", c["results"])):
                rows.append([Paragraph(f"<b>{_t(k)}</b>", self.st.small),
                             self.cell(v, width=CONTENT_W * 0.8)])
            t = Table(rows, colWidths=[CONTENT_W * 0.2, CONTENT_W * 0.8])
            t.setStyle(TableStyle([("SPAN", (0, 0), (1, 0)), ("BOX", (0, 0), (-1, -1), 0.6, LINE),
                                   ("LINEBELOW", (0, 0), (-1, 0), 0.6, LINE),
                                   ("VALIGN", (0, 0), (-1, -1), "TOP"),
                                   ("TOPPADDING", (0, 0), (-1, -1), 2.5),
                                   ("BOTTOMPADDING", (0, 0), (-1, -1), 2.5),
                                   ("LEFTPADDING", (0, 0), (-1, -1), 7)]))
            self.story += [KeepTogether([t]), Spacer(1, 7)]

        a = an["authentication"]
        self.h3("7.2 Autenticación y cuentas")
        self.p(f'Inicios de sesión exitosos (4624): {a["successful"]} · fallidos (4625): '
               f'{a["failed"]} ({a["failure_ratio_text"]}) · sesiones reconstruidas: '
               f'{a["sessions_total"]} ({a["sessions_remote"]} remotas, '
               f'{a["sessions_privileged"]} con privilegios especiales).', self.st.just)
        self.table(("Tipo", "Descripción", "Eventos", "Proporción"),
                   [(t["type"], t["description"], t["count"], t["pct_text"])
                    for t in a["logon_types"]],
                   (10, 60, 15, 15), num_cols=(0, 2, 3), empty="Sin eventos 4624/4625.")
        rows = ([(r["reason"], r["count"]) for r in a["failure_reasons"]]
                + [(f'Cuenta: {r["user"]}', r["count"]) for r in a["failed_by_user"]]
                + [(f'IP: {r["ip"]}', r["count"]) for r in a["failed_by_ip"]])
        if rows:
            self.table(("Motivo / cuenta / IP de los fallos", "Intentos"), rows, (80, 20),
                       num_cols=(1,))
        self.table(("Cuenta", "Sesiones", "Privileg.", "Remotas", "Fallos", "Orígenes"),
                   [(r["user"], r["sessions"], r["privileged"], r["remote"], r["failed"],
                     r["sources"]) for r in a["accounts"]], (32, 11, 11, 11, 10, 25),
                   num_cols=(1, 2, 3, 4), empty="Sin sesiones de usuario reconstruidas.")

        self.h3("7.3 Usuario activo y atribución de las acciones")
        self.p("Para cada hecho de severidad alta o crítica se indica la cuenta que lo ejecutó "
               "(campo Subject o UserID del registro) y las sesiones abiertas en el mismo equipo "
               "en ese momento.", self.st.muted)
        self.table(("Hecho", "Fecha y hora", "Equipo", "Ejecutado por", "Sesiones activas"),
                   [(self.cell(f'{self.sev(u["severity"], u["severity_label"])} '
                               f'<b>{_t(u["ref"])}</b> '
                               f'{self.fit(u["title"], (30, 15, 15, 20, 20), 0, CHRONO_FACT_LINES)}',
                               raw=True),
                     self.cell(f'{_t(u["when"][:19])} UTC<br/>{_t(u["when_local"][:19])}',
                               self.st.mono, raw=True),
                     u["computer"], u["actor"], u["active_sessions"])
                    for u in an["active_users"]], (30, 15, 15, 20, 20),
                   empty="No hay hechos de severidad alta o crítica.")

        self.h3("7.4 Matriz de hallazgos y correlación MITRE ATT&CK")
        matrix_w = (8, 29, 14, 12.5, 13, 11, 12.5)
        self.p(f'{an["findings_count_text"]} · técnicas: '
               f'{an["techniques_text"]}.', self.st.muted)
        self.table(("Ref.", "Hallazgo y significado", "Técnica MITRE ATT&CK", "Ejecutado por",
                    "Severidad", "Respaldo", "Periodo (UTC)"),
                   [(self.cell(f'{_t(f["ref"])}<br/>{_t(f["rule_id"])}', self.st.mono, raw=True),
                     # 0.4: título e impacto comparten el tope de líneas de la celda.
                     self.cell(f'<b>{self.fit(f["title"], matrix_w, 1, CHRONO_FACT_LINES, bold=True)}</b>'
                               f'<br/><font size="7" color="#444444">'
                               f'{self.fit(f["impact"], matrix_w, 1, CHRONO_MEANING_LINES, 7)}'
                               f'</font>', raw=True),
                     self.cell("<br/>".join(f'{_t(t["id"])} {_t(t["name"])}' for t in f["mitre"])
                               or "—", raw=True),
                     f["actor"],
                     self.cell(self.sev(f["severity"], f["severity_label"]), raw=True),
                     self.cell(f'Event ID {_t(f["event_ids"])}<br/>{f["event_count"]} reg.: '
                               f'{_t(f["record_ids_short"])}', raw=True),
                     self.cell(f'{_t(f["first_seen"][:19])}<br/>{_t(f["last_seen"][:19])}',
                               self.st.mono, raw=True))
                    for f in an["findings"]], matrix_w,
                   empty="Sin hallazgos.")

        self.h3("7.5 Fichas técnicas de los hallazgos")
        for i, f in enumerate(an["findings"], 1):
            mitre = "; ".join(f'{t["id"]} {t["name"]}' for t in f["mitre"]) or "Sin técnica asociada"
            ids = f["record_ids_text"]
            rows = [
                [Paragraph(f'{self.sev(f["severity"], f["severity_label"].upper())}  '
                           f'<b>{_t(f["ref"])} / {_t(f["rule_id"])}</b>  {_t(f["category"])}',
                           self.st.small), ""],
                [Paragraph(f'<b>{_t(f["title"])}</b>', self.st.body), ""],
            ]
            for k, v in (("Técnica MITRE", mitre), ("Interpretación", f["impact"]),
                         ("Valores observados", f.get("evidence_text", "")),
                         ("Ejecutado por", f["actor"]),
                         *((("Contexto de la detección", f.get("detection_context") or "—"),
                            ("Proceso", f.get("detection_process") or "—"))
                           if f["rule_id"] == "MW-001" else ()),
                         ("Periodo (UTC)", f'{f["first_seen"]} a {f["last_seen"]}'),
                         ("Periodo (hora local)", f'{f["first_local"]} a {f["last_local"]}'),
                         ("Registros de respaldo", f'{f["event_count"]} · Event ID '
                                                   f'{f["event_ids"]} · EventRecordID {ids}'),
                         ("Archivos", f["sources"]), ("Cuentas", f["users"]),
                         ("IPs de origen", f["ips"]), ("Reproducción", f["reproduce"])):
                if v:
                    rows.append([Paragraph(f"<b>{_t(k)}</b>", self.st.small),
                                 self.cell(v, width=CONTENT_W * 0.78)])
            t = Table(rows, colWidths=[CONTENT_W * 0.22, CONTENT_W * 0.78])
            t.setStyle(TableStyle([
                ("SPAN", (0, 0), (1, 0)), ("SPAN", (0, 1), (1, 1)),
                ("BOX", (0, 0), (-1, -1), 0.6, LINE),
                ("VALIGN", (0, 0), (-1, -1), "TOP"), ("TOPPADDING", (0, 0), (-1, -1), 2.5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 2.5), ("LEFTPADDING", (0, 0), (-1, -1), 7),
            ]))
            self.story += [KeepTogether([t]), Spacer(1, 7)]
            if f.get("sequences"):   # A″3: AF-002, una fila por archivo y canal
                self.table(("Archivo", "Canal", "Equipo", "Faltantes", "Tramos", "Estado"),
                           [(s["file"], s["channel"], s["computer"], s["missing"],
                             s["ranges"], s["state"]) for s in f["sequences"]],
                           (20, 17, 16, 11, 10, 26), num_cols=(3, 4), id_cols=(0, 1))
                self.story.append(Spacer(1, 7))

        af = an["antiforensics"]
        self.h3("7.6 Evaluación antiforense e integridad de los registros")
        self.p(f'<b>{_t("Resultado:")}</b> {_t(af["verdict"])}', self.st.just, raw=True)
        # La sección responde a cuatro preguntas distintas y cada una tiene su tabla: sin
        # rótulo, el lector no sabe cuál contesta a qué, y menos en los dos apartados que
        # hablan de periodos sin registros.
        self.sub("7.6.1 Eventos de manipulación del registro")
        self.table(("Fecha (UTC)", "ID", "Significado", "Cuenta", "Archivo", "Record"),
                   [(e["timestamp"], e["event_id"], e["meaning"],
                     e["user"] or e.get("user_note", ""), e["source_file"],
                     e["record_id"]) for e in af["tampering_events"]], (20, 7, 30, 15, 18, 10),
                   num_cols=(1, 5),
                   empty="No constan eventos de borrado (1102, 104) ni de modificación de la "
                         "política de auditoría (4719).")
        self.p(f'Detenciones del servicio de registro (1100): {af["service_stops"]}, normalmente '
               'asociadas a apagados del equipo.', self.st.small_muted)
        self.sub("7.6.2 Continuidad de la numeración (EventRecordID)")
        if af["record_gaps"]:
            for g in af["record_gaps"]:
                self.p(f'{g["title"]}: {g["detail"]}')
        else:
            self.p("La numeración de EventRecordID es continua en todas las evidencias.")
        self.sub("7.6.3 Periodos sin actividad dentro de un archivo")
        self.table(("Periodo sin actividad: desde", "Hasta", "Duración"),
                   [(g["start"], g["end"], g["duration"]) for g in af["silence_gaps"]],
                   (40, 40, 20), num_cols=(2,), empty=af["silence_empty"])
        self.sub("7.6.4 Cobertura temporal de la evidencia")
        self.p(af["coverage"], self.st.just)            # 3.3: cálculo único de cobertura

    def s8(self, n, title):
        tl = self.r["timeline"]
        self.h2(n, title)
        extra = "; la relación completa se entrega en el anexo CSV" if tl["truncated"] else ""
        self.p(f'Correlación cronológica estricta de los eventos con severidad contextual '
               f'«{tl["min_severity"]}» o superior y de todos los registros que respaldan un '
               f'hallazgo. Cada fila indica la hora UTC y la hora local ({tl["utc_label"]}), su '
               f'interpretación en lenguaje natural, el EventRecordID que permite localizarla en '
               f'la evidencia y el hallazgo al que pertenece. Se muestran {tl["shown"]} de '
               f'{tl["total"]}{extra}.', self.st.muted)
        self.table(("Fecha y hora UTC", f'Hora local ({tl["utc_label"]})', "ID",
                    "Severidad del evento",
                    "Equipo / cuenta",
                    "Interpretación", "EventRecordID", "Hallazgo"),
                   [(self.cell(e["timestamp"][:19], self.st.mono),
                     self.cell(e["local"][:19], self.st.mono), e["event_id"],
                     self.cell(self.sev(e["severity"], e["severity_label"]), raw=True),
                     self.cell(f'{_t(e["computer"])}<br/><font size="7" color="#444444">'
                               f'{_t(e["user"] or e.get("user_note") or "—")}</font>',
                               raw=True),
                     e["summary"],
                     self.cell(f'{e["record_id"]}<br/><font size="6.5" color="#444444">'
                               f'{_t(e["source_file"])}</font>', raw=True),
                     self.cell(e["findings"] or "—", self.st.mono)) for e in tl["events"]],
                   (10.5, 10.5, 6, 11.5, 12, 24.5, 15.5, 9.5), num_cols=(2,),
                   empty="No hay eventos con esa severidad.")
        self.p(TIMELINE_SEVERITY_NOTE, self.st.muted)

    def s9(self, n, title):
        c = self.r["conclusions"]
        self.h2(n, title)
        self.p(c["opening"], self.st.just)
        for it in c["items"]:
            ref = f' <font size="7.5" color="#555555">(Ref.: {_t(it["rules"])})</font>' if it["rules"] else ""
            self.story.append(KeepTogether([
                Paragraph(f'<b>{_t(it["ordinal"])}.</b> <i>{_t(it["proposition"])}</i>', self.st.just),
                Paragraph(f'<b>{_t(it["verdict"])}.</b> {_t(sentence_case(it["basis"]))}{ref}',
                          self.st.body),
                Spacer(1, 4)]))
        self.p(f'<b>{_t("Valoración general.")}</b> {_t(sentence_case(c["general"]))}',
               self.st.just, raw=True)
        # 3.4: nivel por equipo y por dominio, cada fila con el hallazgo que lo fija.
        for rows, title, head in ((c["levels"]["computers"], "Nivel por equipo", "Equipo"),
                                  (c["levels"]["domains"], "Nivel por dominio", "Dominio")):
            if not rows:
                continue
            self.h3(title)
            self.table((head, "Nivel", "Hallazgo que lo fija"),
                       [(self.cell(f'{_t(x["name"])}'
                                   + (f' <font size="7">(alias: {_t(x["aliases"])})</font>'
                                      if x["aliases"] else "")
                                   + (f'<br/><font size="7" color="#444444">{_t(x["computers"])}</font>'
                                      if x["computers"] else ""), raw=True),
                         self.cell(self.sev(x["severity"], x["level"]) if x["severity"]
                                   else _t(x["level"]), raw=True),
                         f'{x["ref"]} {x["finding"]}'.strip() or "—") for x in rows],
                       (34, 16, 50))
        if c.get("verdict_criteria"):
            self.p("<b>Criterios de respuesta.</b> " + " ".join(
                f'{_t(v["verdict"])}: {_t(v["criterion"])}.' for v in c["verdict_criteria"]),
                self.st.small, raw=True)
        self.p(c["note"], self.st.small_muted)
        sig = c["signature"]
        lines = [f'<b>{_t(sig["name"])}</b>'] + ([_t(sig["title"])] if sig["title"] else [])
        if sig["id"]:
            lines.append(_t(f'Documento de identidad {sig["id"]}'))
        if sig["license"]:
            lines.append(_t(f'Registro profesional n.º {sig["license"]}'))
        lines.append(_t((f'{sig["locality"]}, ' if sig["locality"] else "") + sig["date"]))
        t = Table([[Paragraph("<br/>".join(lines), self.st.small)]], colWidths=[85 * mm])
        t.setStyle(TableStyle([("LINEABOVE", (0, 0), (-1, 0), 0.8, INK),
                               ("TOPPADDING", (0, 0), (-1, -1), 6),
                               ("LEFTPADDING", (0, 0), (-1, -1), 0)]))
        t.hAlign = "LEFT"
        self.story.append(KeepTogether([Spacer(1, 6), Paragraph(f'<i>{_t(c["closing_formula"])}</i>',
                                                                 self.st.just),
                                        Spacer(1, 20 * mm), t]))

    def s10(self, n, title):
        self.h2(n, title)
        rec = self.r["recommendations"]
        if rec.get("historical_note"):          # solo el caso histórico es una alerta
            self.note(rec["historical_note"], False)
        if rec.get("context_note"):
            self.p(rec["context_note"], self.st.small)
        self.h3("Medidas por familia de hallazgos")

        widths = (14, 68, 18)

        def measure(r):
            # 0.4: la medida y sus viñetas comparten el tope de la celda; a partir de
            # REC_MAX_BULLETS viñetas, el resto se remite a las fichas de los hallazgos.
            recs = r.get("rule_recommendations", ())
            bullets = [self.fit(f"{x['text']} ({x['refs']})", widths, 1, REC_BULLET_LINES, 7)
                       for x in recs[:REC_MAX_BULLETS]]
            own = "".join(f"<br/>• {b}" for b in bullets)
            if len(recs) > REC_MAX_BULLETS:
                rest = len(recs) - REC_MAX_BULLETS
                own += (f"<br/>• {_t(plural(rest, 'recomendación más', 'recomendaciones más'))}"
                        f" en las fichas de los hallazgos (§7.5).")
            return self.cell(f"{self.fit(r['action'], widths, 1, REC_ACTION_LINES)}"
                             f"<font size=\"7\">{own}</font>", raw=True)
        self.table(("Prioridad", "Medida", "Hallazgos"),
                   [(self.cell(f"<b>{_t(r['priority'])}</b>", raw=True), measure(r),
                     r["rules"] or "—") for r in rec["items"]], widths,
                   empty="Sin hallazgos que requieran medidas por familia.")
        self.h3("Medidas transversales")
        self.table(("Tipo", "Medida"),
                   [(self.cell(f"<b>{_t(r['priority'])}</b>", raw=True), r["action"])
                    for r in rec.get("transversal", ())], (14, 86))

    def s11(self, n, title):
        ax = self.r["annexes"]
        self.h2(n, title)
        self.h3("Anexo A. Glosario técnico")
        self.table(("Término", "Definición"),
                   [(self.cell(f"<b>{_t(g['term'])}</b>", raw=True), g["definition"])
                    for g in ax["glossary"]], (24, 76))
        self.h3("Anexo B. Catálogo de Event IDs examinados")
        self.table(("ID", "Canal", "Evento", "Categoría", "Severidad base", "En evidencia"),
                   [(e["event_id"], e["channel"], e["name"], e["category"], e["severity"], e["count"])
                    for e in ax["catalog"]], (7, 16, 33, 18, 13, 13), num_cols=(0, 5),
                   id_cols=(1,))
        self.h3("Anexo C. Identificadores de seguridad (SID) resueltos")
        self.table(("SID", "Cuenta", "Usuario único"),
                   [(self.cell(s["sid"], self.st.mono), s["account"], s.get("user", ""))
                    for s in ax["sid_map"]],
                   (40, 35, 25), empty="Sin SID resueltos.")
        if ax.get("sid_note"):
            self.p(ax["sid_note"], self.st.small)
        self.h3(ax["sessions_heading"])
        self.table(("Cuenta", "Equipo", "Tipo", "Inicio (UTC)", "Fin (UTC)", "Privilegiada"),
                   [(s["user"], s["computer"], s["logon_type"], s["start"], s["end"],
                     "Sí" if s["privileged"] else "No") for s in ax["sessions"]],
                   (22, 18, 7, 20, 20, 13), num_cols=(2,),
                   empty="Sin sesiones privilegiadas ni remotas.")
        self.h3(ax["gap_annex_heading"])
        self.table(("Hallazgo", "Archivo", "Canal", "Equipo", "EventRecordID",
                    "Faltantes", "Tramos", "Estado"),
                   [(self.cell(g["ref"], self.st.mono), g["file"], g["channel"], g["computer"],
                     self.cell(g["range"], self.st.mono), g["missing"], g["ranges"],
                     g["state"])
                    for g in ax["gap_ranges"]],
                   (11, 15, 13, 13, 13, 11, 10, 14), num_cols=(5, 6), id_cols=(1, 2),
                   empty="Sin secuencias de EventRecordID con huecos.")
        if ax["gap_ranges"]:
            self.p("Una fila por secuencia (archivo y canal). La lista completa de tramos "
                   "faltantes está en la exportación JSON y en el CSV de tramos.",
                   self.st.small_muted)
        self.p("Anexos digitales: los archivos CSV y JSON generados junto con este informe contienen "
               "las tablas completas. El SHA-256 de cada archivo emitido queda registrado en la "
               "cadena de custodia del caso.", self.st.small_muted)

    def build(self) -> list:
        self.cover()
        for s in self.r["meta"]["sections"]:
            getattr(self, f"s{s['number']}")(s["number"], s["title"])
        return self.story


def export_pdf(report: dict, path: str | Path) -> ExportedFile:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    doc = _ReportDoc(str(path), report["meta"], report["judicial"])
    doc.multiBuild(_Builder(report).build(), canvasmaker=_NumberedCanvas)
    return _done("pdf", path)
