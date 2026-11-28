"""Exportador PDF nativo del informe pericial (ReportLab, sin dependencias del sistema).

Incluye portada, índice con número de página, marcadores de navegación,
encabezado/pie con "Página N de M" y las 10 secciones del modelo.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Iterable, Optional, Sequence
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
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

PAGE_W, PAGE_H = A4
MARGIN_X = 16 * mm
CONTENT_W = PAGE_W - 2 * MARGIN_X

INK = colors.HexColor("#111827")
MUTED = colors.HexColor("#4b5563")
FAINT = colors.HexColor("#6b7280")
LINE = colors.HexColor("#d9dee7")
SOFT = colors.HexColor("#f4f6f9")
HEAD = colors.HexColor("#1f2937")
ACCENT = colors.HexColor("#1d4ed8")
OK = colors.HexColor("#15803d")
OK_SOFT = colors.HexColor("#dcfce7")
BAD = colors.HexColor("#dc2626")
BAD_SOFT = colors.HexColor("#fde8e8")
WARN = colors.HexColor("#b45309")
WARN_SOFT = colors.HexColor("#fef3c7")

SEV = {
    "CRITICAL": (colors.HexColor("#dc2626"), colors.HexColor("#fde8e8")),
    "HIGH": (colors.HexColor("#c2410c"), colors.HexColor("#ffedd5")),
    "MEDIUM": (colors.HexColor("#b45309"), colors.HexColor("#fef3c7")),
    "LOW": (colors.HexColor("#2563eb"), colors.HexColor("#dbeafe")),
    "INFO": (colors.HexColor("#0f766e"), colors.HexColor("#ccfbf1")),
}

# ---------------------------------------------------------------------------
# Fuentes: se usa una TrueType con Unicode si está disponible (✓, →, ≥).
# ---------------------------------------------------------------------------
_FONT_CANDIDATES = (
    # (regular, negrita, monoespaciada)
    ("C:/Windows/Fonts/segoeui.ttf", "C:/Windows/Fonts/segoeuib.ttf", "C:/Windows/Fonts/consola.ttf"),
    ("C:/Windows/Fonts/arial.ttf", "C:/Windows/Fonts/arialbd.ttf", "C:/Windows/Fonts/cour.ttf"),
    ("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
     "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
     "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"),
    ("/Library/Fonts/Arial Unicode.ttf", "/System/Library/Fonts/Supplemental/Arial Bold.ttf",
     "/System/Library/Fonts/Supplemental/Courier New.ttf"),
)
_FONTS: Optional[tuple[str, str, str, bool]] = None
_ASCII_FALLBACK = {"✓": "OK", "✕": "X", "→": "->", "≥": ">=", "…": "...", "·": "-",
                   "—": "-", "«": '"', "»": '"'}


def _fonts() -> tuple[str, str, str, bool]:
    """(regular, negrita, mono, unicode_ok)."""
    global _FONTS
    if _FONTS is None:
        _FONTS = ("Helvetica", "Helvetica-Bold", "Courier", False)
        for reg, bold, mono in _FONT_CANDIDATES:
            if all(os.path.exists(p) for p in (reg, bold, mono)):
                try:
                    pdfmetrics.registerFont(TTFont("Rpt", reg))
                    pdfmetrics.registerFont(TTFont("Rpt-Bold", bold))
                    pdfmetrics.registerFont(TTFont("Rpt-Mono", mono))
                    pdfmetrics.registerFontFamily("Rpt", normal="Rpt", bold="Rpt-Bold",
                                                  italic="Rpt", boldItalic="Rpt-Bold")
                    _FONTS = ("Rpt", "Rpt-Bold", "Rpt-Mono", True)
                    break
                except Exception:  # fuente dañada o no soportada: probar la siguiente
                    continue
    return _FONTS


def _t(text) -> str:
    """Texto seguro para Paragraph (escapado y con sustitutos si la fuente no es Unicode)."""
    s = "" if text is None else str(text)
    if not _fonts()[3]:
        for k, v in _ASCII_FALLBACK.items():
            s = s.replace(k, v)
        s = s.encode("latin-1", "replace").decode("latin-1")
    return escape(s)


class _Styles:
    def __init__(self):
        reg, bold, mono, _ = _fonts()
        self.reg, self.bold, self.mono = reg, bold, mono
        base = dict(fontName=reg, textColor=INK, alignment=TA_LEFT)
        self.body = ParagraphStyle("body", fontSize=9.5, leading=13.5, spaceAfter=5, **base)
        self.muted = ParagraphStyle("muted", parent=self.body, textColor=MUTED)
        self.small = ParagraphStyle("small", fontSize=7.8, leading=10, fontName=reg, textColor=INK)
        self.small_b = ParagraphStyle("small_b", parent=self.small, fontName=bold)
        self.small_muted = ParagraphStyle("small_m", parent=self.small, textColor=FAINT)
        self.mono = ParagraphStyle("mono", fontSize=7, leading=9, fontName=mono, textColor=INK)
        self.th = ParagraphStyle("th", fontSize=7.2, leading=9, fontName=bold,
                                 textColor=colors.white)
        self.h1 = ParagraphStyle("h1", fontSize=20, leading=25, fontName=bold, textColor=INK,
                                 spaceAfter=6)
        self.h2 = ParagraphStyle("h2", fontSize=14.5, leading=18, fontName=bold, textColor=INK,
                                 spaceBefore=2, spaceAfter=8)
        self.h3 = ParagraphStyle("h3", fontSize=10.5, leading=14, fontName=bold, textColor=INK,
                                 spaceBefore=10, spaceAfter=4)
        self.kicker = ParagraphStyle("kicker", fontSize=8.5, leading=11, fontName=bold,
                                     textColor=ACCENT)
        self.toc1 = ParagraphStyle("toc1", fontSize=10, leading=17, fontName=reg, textColor=INK,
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
            if self._pageNumber > 1:
                reg = _fonts()[0]
                self.setFont(reg, 7.5)
                self.setFillColor(FAINT)
                self.drawRightString(PAGE_W - MARGIN_X, 10 * mm,
                                     f"Página {self._pageNumber} de {total}")
            super().showPage()
        super().save()


class _ReportDoc(BaseDocTemplate):
    def __init__(self, filename: str, meta: dict, **kw):
        super().__init__(filename, pagesize=A4, leftMargin=MARGIN_X, rightMargin=MARGIN_X,
                         topMargin=20 * mm, bottomMargin=18 * mm,
                         title=f"{meta['case_number']} - {meta['title']}",
                         author=meta.get("investigator", ""), subject=meta.get("case_name", ""),
                         creator=f"{meta['tool']} {meta['tool_version']}", **kw)
        self.meta = meta
        frame = Frame(self.leftMargin, self.bottomMargin, self.width, self.height, id="body")
        self.addPageTemplates([
            PageTemplate("cover", frames=[frame], onPage=self._cover_page),
            PageTemplate("body", frames=[frame], onPage=self._body_page),
        ])

    def _cover_page(self, c, doc):
        c.saveState()
        c.setFillColor(HEAD)
        c.rect(0, PAGE_H - 9 * mm, PAGE_W, 9 * mm, stroke=0, fill=1)
        c.setFillColor(ACCENT)
        c.rect(0, PAGE_H - 10.5 * mm, PAGE_W, 1.5 * mm, stroke=0, fill=1)
        c.restoreState()

    def _body_page(self, c, doc):
        reg, bold, _, _ = _fonts()
        c.saveState()
        c.setStrokeColor(LINE)
        c.setLineWidth(0.6)
        c.line(MARGIN_X, PAGE_H - 13 * mm, PAGE_W - MARGIN_X, PAGE_H - 13 * mm)
        c.line(MARGIN_X, 14 * mm, PAGE_W - MARGIN_X, 14 * mm)
        c.setFont(bold, 7.5)
        c.setFillColor(INK)
        c.drawString(MARGIN_X, PAGE_H - 11 * mm, _plain(self.meta["case_number"]))
        c.setFont(reg, 7.5)
        c.setFillColor(FAINT)
        c.drawString(MARGIN_X + 32 * mm, PAGE_H - 11 * mm,
                     _plain("Informe pericial forense · " + self.meta["case_name"])[:95])
        c.setFillColor(BAD)
        c.drawRightString(PAGE_W - MARGIN_X, PAGE_H - 11 * mm, "CONFIDENCIAL")
        c.setFillColor(FAINT)
        c.drawString(MARGIN_X, 10 * mm, _plain(
            f"{self.meta['tool']} v{self.meta['tool_version']} · {' · '.join(self.meta['standards'])}"))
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
    if not _fonts()[3]:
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
        para = Paragraph(f'<font color="#1d4ed8">{number}.</font> {_t(title)}', self.st.h2)
        para._bookmark = f"sec{number}"
        self.story.append(para)
        self.story.append(Table([[""]], colWidths=[CONTENT_W], rowHeights=[1.6],
                                style=[("BACKGROUND", (0, 0), (-1, -1), INK)]))
        self.story.append(Spacer(1, 8))

    def h3(self, text):
        self.story.append(CondPageBreak(40 * mm))
        self.p(text, self.st.h3)

    def badge(self, text: str, fg, bg) -> str:
        return (f'<font color="{fg.hexval().replace("0x", "#")}" name="{self.st.bold}">'
                f'{_t(text)}</font>')

    def sev(self, name: str, label: str) -> str:
        fg, bg = SEV.get(name, (INK, SOFT))
        return self.badge(label, fg, bg)

    def cell(self, value, style=None, raw: bool = False):
        if isinstance(value, Flowable):
            return value
        return Paragraph(value if raw else _t(value if value not in (None, "") else "—"),
                         style or self.st.small)

    def table(self, header: Sequence[str], rows: Iterable[Sequence], widths: Sequence[float],
              *, num_cols: Sequence[int] = (), sev_col: Optional[int] = None,
              empty: str = "Sin datos.", zebra: bool = True, row_bg: Optional[list] = None):
        data = [[Paragraph(_t(h), self.st.th) for h in header]]
        body = [list(r) for r in rows]
        if not body:
            self.p(empty, self.st.muted)
            return
        for r in body:
            data.append([self.cell(c) for c in r])
        scale = CONTENT_W / sum(widths)
        t = Table(data, colWidths=[w * scale for w in widths], repeatRows=1)
        style = [
            ("BACKGROUND", (0, 0), (-1, 0), HEAD),
            ("GRID", (0, 0), (-1, -1), 0.4, LINE),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 3),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
            ("LEFTPADDING", (0, 0), (-1, -1), 4),
            ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ]
        if zebra:
            style.append(("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#fafbfc")]))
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
            val = Paragraph(v, self.st.small) if k in raw_values else self.cell(v)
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
        fg, bg = (OK, OK_SOFT) if good else (BAD, BAD_SOFT)
        t = Table([[Paragraph(_t(text), self.st.body)]], colWidths=[CONTENT_W])
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), bg),
            ("LINEBEFORE", (0, 0), (0, -1), 3, fg),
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
                Paragraph(f'<font size="15" name="{self.st.bold}">{_t(k["value"])}</font>',
                          ParagraphStyle("kv", parent=self.st.small, leading=19)),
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
            return Paragraph(self.badge("PENDIENTE", WARN, WARN_SOFT), self.st.small)
        if value:
            return Paragraph(self.badge("✓ COINCIDE", OK, OK_SOFT), self.st.small)
        return Paragraph(self.badge("✕ DIFIERE", BAD, BAD_SOFT), self.st.small)

    # --- secciones --------------------------------------------------------
    def cover(self):
        m, ex, st = self.r["meta"], self.r["executive"], self.st
        self.story.append(Spacer(1, 30 * mm))
        self.p("DICTAMEN PERICIAL · " + " · ".join(m["standards"]), st.kicker)
        self.story.append(Spacer(1, 4))
        self.p(m["title"], st.h1)
        self.p(f'{m["case_number"]} — {m["case_name"]}',
               ParagraphStyle("cn", parent=st.body, fontSize=12.5, leading=16, textColor=MUTED))
        self.story.append(Spacer(1, 14 * mm))
        self.kv([
            ("Perito responsable", m["investigator"]),
            ("Organización", m["organization"] or "—"),
            ("Fecha del análisis", self.r["case"]["analysis_date"]),
            ("Informe generado", m["generated_at"]),
            ("Herramienta", f'{m["tool"]} v{m["tool_version"]}'),
            ("Dictamen de riesgo", self.sev(ex["risk_level"], ex["risk_label"].upper())),
            ("Integridad de la evidencia",
             self.badge("✓ PRE = POST", OK, OK_SOFT) if self.r["integrity"]["all_intact"]
             else self.badge("REVISAR", WARN, WARN_SOFT)),
        ], key_w=0.32, raw_values=("Dictamen de riesgo", "Integridad de la evidencia"))
        self.story.append(Spacer(1, 10 * mm))
        self.note("Documento confidencial. Contiene información de un proceso de investigación "
                  "forense; su difusión está limitada a las partes autorizadas.", good=False)
        self.story.append(PageBreak())
        from reportlab.platypus.doctemplate import NextPageTemplate
        self.story.insert(0, NextPageTemplate("body"))
        self.p("Contenido", st.h2)
        toc = TableOfContents()
        toc.levelStyles = [st.toc1]
        toc.dotsMinLevel = 0
        self.story.append(toc)

    def s1(self, n, title):
        c = self.r["case"]
        self.h2(n, title)
        rows = [("Número de caso", c["case_number"]), ("Nombre del caso", c["case_name"]),
                ("Perito / investigador", c["investigator"]), ("Organización", c["organization"]),
                ("Fecha del análisis", c["analysis_date"]), ("Apertura del caso", c["created_at"]),
                ("Tipo de evidencia", c["evidence_type"])]
        if c["description"]:
            rows.append(("Descripción", c["description"]))
        if c["observations"]:
            rows.append(("Observaciones", c["observations"]))
        rows.append(("Estado de preservación", c["preservation_state"]))
        self.kv(rows)
        self.h3("Cadena de custodia")
        state = (self.badge("✓ CADENA VERIFICADA", OK, OK_SOFT) if c["custody_chain_ok"]
                 else self.badge(f"✕ CADENA ROTA (entrada {c['custody_broken_at']})", BAD, BAD_SOFT))
        self.p(_t("Cada entrada incluye el SHA-256 de la anterior. Estado: ") + state,
               self.st.muted, raw=True)
        self.table(("#", "Fecha (UTC)", "Responsable", "Acción", "Evid.", "Detalle", "Hash"),
                   [(e["sequence"], e["timestamp"], e["actor"], e["action"], e["evidence_id"],
                     e["details"], self.cell(e["entry_hash"][:12] + "…", self.st.mono))
                    for e in c["custody"]],
                   (5, 17, 15, 17, 10, 36, 12), num_cols=(0,))

    def s2(self, n, title):
        self.h2(n, title)
        if not self.r["evidence"]:
            self.p("No hay evidencias registradas.", self.st.muted)
        for ev in self.r["evidence"]:
            flags = (self.badge("cabecera íntegra", OK, OK_SOFT) if ev["header_checksum_valid"]
                     else self.badge("checksum de cabecera inválido", BAD, BAD_SOFT))
            if ev["dirty"]:
                flags += "  " + self.badge("DIRTY", WARN, WARN_SOFT)
            self.story.append(KeepTogether([
                Paragraph(_t(f'{ev["evidence_id"]} · {ev["file_name"]}'), self.st.h3)]))
            self.kv([
                ("Ruta de origen", self.cell(ev["source_path"], self.st.mono)),
                ("Tamaño", f'{ev["size"]} ({ev["size_bytes"]:,} bytes)'.replace(",", ".")),
                ("Versión EVTX", f'{_t(ev["evtx_version"])}  ·  {flags}'),
                ("Fecha de adquisición / registro", f'{ev["registered_at"]} — por {ev["registered_by"]}'),
                ("Estación de adquisición", f'{ev["acquisition_host"]} ({ev["acquisition_os"]})'),
                ("Equipo de origen", ev["source_computer"] +
                 (f' · {ev["source_os"]}' if ev["source_os"] != "—" else "")),
                ("Canales", ev["channels"]),
                ("Registros", f'{ev["total_records"]:,}'.replace(",", ".")),
                ("Primer / último evento", f'{ev["first_event"]} → {ev["last_event"]}'),
            ], raw_values=("Versión EVTX",))

    def s3(self, n, title):
        it = self.r["integrity"]
        self.h2(n, title)
        self.p("Los hashes se calcularon en una sola lectura del archivo antes del procesamiento "
               "(PRE) y nuevamente al terminar el análisis (POST). La coincidencia exacta de los "
               "tres algoritmos demuestra que la evidencia no fue modificada por la herramienta.")
        self.note(it["verdict"], it["all_intact"])
        for item in it["items"]:
            block = [Paragraph(_t(f'{item["evidence_id"]} · {item["file_name"]}'), self.st.h3),
                     Paragraph(_t(f'PRE: {item["pre_at"]} · POST: {item["post_at"]}'),
                               self.st.small_muted), Spacer(1, 4)]
            data = [[Paragraph(_t(h), self.st.th) for h in ("Algoritmo", "Hashes PRE / POST", "Resultado")]]
            for r in item["rows"]:
                hashes = Paragraph(
                    f'<font name="{self.st.bold}" size="6.5" color="#6b7280">PRE </font>'
                    f'{_t(r["pre"] or "—")}<br/>'
                    f'<font name="{self.st.bold}" size="6.5" color="#6b7280">POST</font> '
                    f'{_t(r["post"] or "—")}', self.st.mono)
                data.append([Paragraph(f"<b>{_t(r['algorithm'])}</b>", self.st.small), hashes,
                             self.check(r["match"])])
            t = Table(data, colWidths=[CONTENT_W * 0.12, CONTENT_W * 0.70, CONTENT_W * 0.18])
            t.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), HEAD), ("GRID", (0, 0), (-1, -1), 0.4, LINE),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"), ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]))
            block += [t, Spacer(1, 3), Paragraph(_t(item["verdict"]), self.st.small_muted),
                      Spacer(1, 6)]
            self.story.append(KeepTogether(block))

    def s4(self, n, title):
        e = self.r["environment"]
        self.h2(n, title)
        self.kv([("Herramienta", f'{e["tool"]} v{e["version"]}'),
                 ("Python", f'{e["python"]} · {e["python_impl"]}'),
                 ("Sistema", e["platform"]), ("Estación", e["host"]),
                 ("Normas", ", ".join(e["standards"]))])
        self.h3("Librerías")
        self.table(("Librería", "Versión", "Uso"),
                   [(l["name"], l["version"], l["purpose"]) for l in e["libraries"]], (20, 14, 66))
        self.h3("Metodología (NIST SP 800-86)")
        self.table(("Fase NIST", "Etapas", "Procedimiento aplicado"),
                   [(m["phase"], m["stages"], m["description"]) for m in e["methodology"]],
                   (15, 12, 73))
        self.h3("Lectura de las evidencias")
        self.table(("Archivo", "Leídos", "Procesados", "Errores", "Duración"),
                   [(p["file"], p["records_seen"], p["records_parsed"], p["records_failed"],
                     p["duration"]) for p in e["parse_stats"]], (40, 15, 15, 15, 15),
                   num_cols=(1, 2, 3, 4))
        self.h3("Umbrales de detección")
        self.table(("Parámetro", "Valor"),
                   [(self.cell(k, self.st.mono), v if not isinstance(v, list) else ", ".join(map(str, v)))
                    for k, v in e["detection_config"].items()], (45, 55))

    def s5(self, n, title):
        ex = self.r["executive"]
        self.h2(n, title)
        self.kpis(ex["kpis"])
        fg, bg = SEV.get(ex["risk_level"], (INK, SOFT))
        t = Table([[Paragraph(f'<font name="{self.st.bold}" size="16" color="{fg.hexval().replace("0x", "#")}">'
                              f'{_t(ex["risk_label"].upper())}</font>',
                              ParagraphStyle("lv", parent=self.st.body, leading=20)),
                    Paragraph(_t(ex["risk_verdict"]), self.st.body)]],
                  colWidths=[CONTENT_W * 0.22, CONTENT_W * 0.78])
        t.setStyle(TableStyle([("BOX", (0, 0), (-1, -1), 0.5, LINE),
                               ("LINEBEFORE", (0, 0), (0, -1), 5, fg),
                               ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                               ("TOPPADDING", (0, 0), (-1, -1), 8),
                               ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
                               ("LEFTPADDING", (0, 0), (-1, -1), 10)]))
        self.story += [t, Spacer(1, 10)]
        for para in ex["narrative"]:
            self.p(para)
        self.h3("Hallazgos y eventos por severidad")
        events = {s["severity"]: s["count"] for s in ex["events_by_severity"]}
        fmax = max((s["count"] for s in ex["findings_by_severity"]), default=0) or 1
        rows = []
        for s in ex["findings_by_severity"]:
            fg, _ = SEV[s["severity"]]
            bar = Table([["", ""]], colWidths=[max(0.01, 70 * mm * s["count"] / fmax),
                                               70 * mm * (1 - s["count"] / fmax) + 0.01],
                        rowHeights=[6])
            bar.setStyle(TableStyle([("BACKGROUND", (0, 0), (0, 0), fg),
                                     ("BACKGROUND", (1, 0), (1, 0), SOFT)]))
            rows.append((Paragraph(self.sev(s["severity"], s["label"]), self.st.small),
                         s["count"], bar, events.get(s["severity"], 0)))
        self.table(("Severidad", "Hallazgos", "", "Eventos"), rows, (18, 12, 52, 18),
                   num_cols=(1, 3), zebra=False)
        self.h3("Eventos por categoría")
        self.table(("Categoría", "Eventos"), [(c["category"], c["count"]) for c in ex["by_category"]],
                   (70, 30), num_cols=(1,))

    def s6(self, n, title):
        a = self.r["authentication"]
        self.h2(n, title)
        self.kpis([
            {"label": "Logon exitosos (4624)", "value": a["successful"], "detail": ""},
            {"label": "Logon fallidos (4625)", "value": a["failed"],
             "detail": f'{a["failure_ratio"]} % de fallo'},
            {"label": "Sesiones", "value": a["sessions_total"],
             "detail": f'{a["sessions_remote"]} remotas'},
            {"label": "Privilegiadas", "value": a["sessions_privileged"], "detail": "4672 asociado"},
        ])
        self.h3("Tipos de inicio de sesión")
        self.table(("Tipo", "Descripción", "Eventos", "%"),
                   [(t["type"], t["description"], t["count"], t["pct"]) for t in a["logon_types"]],
                   (10, 60, 15, 15), num_cols=(0, 2, 3), empty="Sin eventos 4624/4625.")
        self.h3("Fallos de autenticación")
        rows = ([(r["reason"], r["count"]) for r in a["failure_reasons"]]
                + [(f'Cuenta: {r["user"]}', r["count"]) for r in a["failed_by_user"]]
                + [(f'IP: {r["ip"]}', r["count"]) for r in a["failed_by_ip"]])
        self.table(("Motivo / cuenta / IP", "Intentos"), rows, (80, 20), num_cols=(1,),
                   empty="No se registraron inicios de sesión fallidos.")
        self.h3("Cuentas con actividad de sesión")
        self.table(("Cuenta", "Sesiones", "Privileg.", "Remotas", "Fallos", "Orígenes"),
                   [(r["user"], r["sessions"], r["privileged"], r["remote"], r["failed"],
                     r["sources"]) for r in a["accounts"]], (32, 11, 11, 11, 10, 25),
                   num_cols=(1, 2, 3, 4), empty="Sin sesiones de usuario reconstruidas.")
        self.h3("Cuentas anómalas o elevadas")
        self.table(("Cuenta", "Severidad", "Regla", "Hallazgo", "MITRE ATT&CK"),
                   [(r["account"], Paragraph(self.sev(r["severity"], r["severity_label"]), self.st.small),
                     r["rule_id"], r["title"], r["mitre"]) for r in a["flagged_accounts"]],
                   (20, 11, 9, 35, 25), empty="No se identificaron cuentas anómalas.")

    def s7(self, n, title):
        fs = self.r["findings"]
        self.h2(n, title)
        self.p(f'{len(fs["items"])} hallazgo(s) · {len(fs["techniques"])} técnica(s) MITRE ATT&CK '
               f'distintas: {", ".join(fs["techniques"]) or "—"}', self.st.muted)
        self.table(("Regla", "Hallazgo", "Técnica", "Severidad", "Reg.", "Primer / último (UTC)"),
                   [(f["rule_id"], f["title"], " ".join(t["id"] for t in f["mitre"]) or "—",
                     Paragraph(self.sev(f["severity"], f["severity_label"]), self.st.small),
                     f["event_count"], f'{f["first_seen"]}\n{f["last_seen"]}'.replace("\n", " → "))
                    for f in fs["items"]], (8, 33, 15, 11, 6, 27), num_cols=(4,),
                   empty="Sin hallazgos.")
        self.h3("Detalle de hallazgos")
        for f in fs["items"]:
            fg, _ = SEV.get(f["severity"], (INK, SOFT))
            mitre = ", ".join(f'{t["id"]} {t["name"]}' for t in f["mitre"]) or "Sin técnica asociada"
            ids = ", ".join(map(str, f["record_ids"])) + (
                f' (+{f["record_ids_more"]} más)' if f["record_ids_more"] else "")
            rows = [
                [Paragraph(f'{self.sev(f["severity"], f["severity_label"].upper())}  '
                           f'<font name="{self.st.bold}">{_t(f["rule_id"])}</font>  '
                           f'<font color="#6b7280">{_t(f["category"])}</font>', self.st.small), ""],
                [Paragraph(f'<font name="{self.st.bold}" size="10">{_t(f["title"])}</font>',
                           ParagraphStyle("ft", parent=self.st.small, leading=13)), ""],
            ]
            for k, v in (("MITRE ATT&CK", mitre), ("Impacto", f["impact"]),
                         ("Periodo (UTC)", f'{f["first_seen"]} → {f["last_seen"]}'),
                         ("Registros de respaldo", f'{f["event_count"]} · EventRecordID {ids}'),
                         ("Archivo(s)", f["sources"]), ("Cuentas", f["users"]),
                         ("IPs de origen", f["ips"]), ("Recomendación", f["recommendation"])):
                if v:
                    rows.append([Paragraph(_t(k), self.st.small_muted), self.cell(v)])
            t = Table(rows, colWidths=[CONTENT_W * 0.22, CONTENT_W * 0.78])
            t.setStyle(TableStyle([
                ("SPAN", (0, 0), (1, 0)), ("SPAN", (0, 1), (1, 1)),
                ("BOX", (0, 0), (-1, -1), 0.5, LINE), ("LINEBEFORE", (0, 0), (0, -1), 4, fg),
                ("VALIGN", (0, 0), (-1, -1), "TOP"), ("TOPPADDING", (0, 0), (-1, -1), 2.5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 2.5), ("LEFTPADDING", (0, 0), (-1, -1), 8),
            ]))
            self.story += [KeepTogether([t]), Spacer(1, 7)]

    def s8(self, n, title):
        tl = self.r["timeline"]
        self.h2(n, title)
        extra = "; la relación completa se entrega en el anexo CSV" if tl["truncated"] else ""
        self.p(f'Eventos del catálogo con severidad contextual igual o superior a '
               f'«{tl["min_severity"]}», en orden cronológico (UTC). Se muestran {tl["shown"]} de '
               f'{tl["total"]}{extra}.', self.st.muted)
        self.table(("Fecha y hora (UTC)", "ID", "Severidad", "Equipo", "Cuenta", "Interpretación", "Record"),
                   [(self.cell(e["timestamp"][:19], self.st.mono), e["event_id"],
                     Paragraph(self.sev(e["severity"], e["severity_label"]), self.st.small),
                     e["computer"], e["user"], e["summary"], e["record_id"]) for e in tl["events"]],
                   (15, 6, 10, 15, 13, 33, 8), num_cols=(1, 6),
                   empty="No hay eventos con esa severidad.")

    def s9(self, n, title):
        af = self.r["antiforensics"]
        self.h2(n, title)
        self.note(af["verdict"], not (af["log_clears"] or af["record_gaps"]))
        self.h3("Borrado de registros y cambios de auditoría (1102, 104, 4719)")
        self.table(("Fecha (UTC)", "ID", "Significado", "Cuenta", "Archivo", "Record"),
                   [(e["timestamp"], e["event_id"], e["meaning"], e["user"], e["source_file"],
                     e["record_id"]) for e in af["tampering_events"]], (20, 7, 30, 15, 18, 10),
                   num_cols=(1, 5),
                   empty="No se encontraron eventos de borrado ni de modificación de la auditoría.")
        self.p(f'Detenciones del servicio de registro (1100): {af["service_stops"]} — normalmente '
               'asociadas a apagados del equipo.', self.st.small_muted)
        self.h3("Continuidad de EventRecordID")
        if af["record_gaps"]:
            for g in af["record_gaps"]:
                self.note(f'{g["title"]}: {g["detail"]}', False)
        else:
            self.p("La numeración de EventRecordID es continua en todas las evidencias.")
        self.h3("Brechas temporales sin actividad")
        self.table(("Desde", "Hasta", "Duración"),
                   [(g["start"], g["end"], g["duration"]) for g in af["silence_gaps"]],
                   (40, 40, 20), num_cols=(2,), empty="Sin brechas superiores al umbral configurado.")
        self.h3("Estado de los archivos y de la lectura")
        rows = []
        for i, h in enumerate(af["headers"]):
            p = af["parse"][i] if i < len(af["parse"]) else None
            crc = (self.badge("CRC válido", OK, OK_SOFT) if h["checksum_valid"]
                   else self.badge("CRC inválido", BAD, BAD_SOFT))
            close = self.badge("DIRTY", WARN, WARN_SOFT) if h["dirty"] else self.badge("Limpio", OK, OK_SOFT)
            if h["full"]:
                close += " " + self.badge("LLENO", WARN, WARN_SOFT)
            rows.append((h["file_name"], Paragraph(crc, self.st.small), Paragraph(close, self.st.small),
                         p["seen"] if p else "—", p["failed"] if p else "—",
                         p["bad_chunks"] if p else "—"))
        self.table(("Archivo", "Cabecera", "Cierre", "Leídos", "Errores", "Chunks dañados"), rows,
                   (30, 15, 15, 13, 12, 15), num_cols=(3, 4, 5))
        if af["antiforensic_findings"]:
            self.h3("Hallazgos antiforenses")
            for f in af["antiforensic_findings"]:
                self.p(f'{self.sev(f["severity"], f["severity_label"])} <b>{_t(f["rule_id"])}</b> '
                       f'{_t(f["title"])}', raw=True)

    def s10(self, n, title):
        c = self.r["conclusions"]
        self.h2(n, title)
        self.h3("Conclusiones")
        for i, text in enumerate(c["conclusions"], 1):
            self.p(f"{i}. {text}")
        self.h3("Recomendaciones")
        self.table(("Prioridad", "Acción", "Hallazgos"),
                   [(Paragraph(f"<b>{_t(r['priority'])}</b>", self.st.small), r["action"],
                     r["rules"] or "—") for r in c["recommendations"]], (14, 70, 16))
        self.p("Las conclusiones se basan exclusivamente en los registros analizados y en las reglas "
               "de detección documentadas en la Sección 4; no excluyen actividad que no haya dejado "
               "rastro en estas evidencias.", self.st.muted)
        sig = c["signature"]
        t = Table([[Paragraph(f'<b>{_t(sig["investigator"])}</b><br/>Perito informático forense<br/>'
                              f'{_t(sig["organization"])}', self.st.small),
                    Paragraph(f'Fecha: {_t(sig["date"])}<br/>Caso {_t(self.r["meta"]["case_number"])}',
                              self.st.small)]],
                  colWidths=[CONTENT_W * 0.5 - 10, CONTENT_W * 0.5 - 10])
        t.setStyle(TableStyle([("LINEABOVE", (0, 0), (0, 0), 0.8, INK),
                               ("LINEABOVE", (1, 0), (1, 0), 0.8, INK),
                               ("TOPPADDING", (0, 0), (-1, -1), 6)]))
        self.story += [Spacer(1, 22 * mm), KeepTogether([t])]

    def build(self) -> list:
        self.cover()
        for key, number, title in ((s["key"], s["number"], s["title"])
                                   for s in self.r["meta"]["sections"]):
            getattr(self, f"s{number}")(number, title)
        return self.story


def export_pdf(report: dict, path: str | Path) -> ExportedFile:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    doc = _ReportDoc(str(path), report["meta"])
    doc.multiBuild(_Builder(report).build(), canvasmaker=_NumberedCanvas)
    return _done("pdf", path)
