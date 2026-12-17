"""Generador del informe pericial (HTML, PDF, JSON y CSV) con estructura UNE 197010.

Uso típico::

    from evtx_analyzer.reporting import build_report, generate_reports
    report = build_report(case, result, ReportOptions(expediente="EXP-2026-001"))
    files = generate_reports(report, "cases/CASO-1/reports", "informe", ["html", "pdf"])
"""

from __future__ import annotations

from pathlib import Path
from typing import Iterable

from .exporters import (FORMATS, ExportedFile, export_csv, export_html, export_json,
                        export_timestamp, file_sha256, render_html, stamp_basename)
from .model import REPORT_HASH_NOTE, SECTIONS, ReportOptions, build_report


def export_pdf(report: dict, path):
    from .pdf import export_pdf as _export_pdf  # ReportLab solo se importa si se pide PDF
    return _export_pdf(report, path)


def generate_reports(report: dict, out_dir: str | Path, basename: str,
                     formats: Iterable[str]) -> list[ExportedFile]:
    """Genera los formatos pedidos en ``out_dir`` y devuelve los archivos con su SHA-256."""
    out_dir = Path(out_dir)
    files: list[ExportedFile] = []
    for fmt in formats:
        fmt = fmt.lower().strip()
        target = out_dir / f"{basename}.{fmt}"
        if fmt == "html":
            files.append(export_html(report, target))
        elif fmt == "pdf":
            files.append(export_pdf(report, target))
        elif fmt == "json":
            files.append(export_json(report, target))
        elif fmt == "csv":
            files.extend(export_csv(report, target))
        else:
            raise ValueError(f"Formato no soportado: {fmt} (use {', '.join(FORMATS)})")
    return files


__all__ = ["FORMATS", "REPORT_HASH_NOTE", "SECTIONS", "ExportedFile", "ReportOptions",
           "build_report", "export_csv", "export_html", "export_json", "export_pdf",
           "export_timestamp", "file_sha256", "generate_reports", "render_html",
           "stamp_basename"]
