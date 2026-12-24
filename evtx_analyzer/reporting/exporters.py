"""Exportadores del informe pericial: HTML, JSON y CSV (el PDF vive en ``pdf.py``)."""

from __future__ import annotations

import csv
import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Optional, Sequence

from jinja2 import Environment, FileSystemLoader, select_autoescape

from .. import assets

TEMPLATES_DIR = Path(__file__).with_name("templates")
FORMATS = ("html", "pdf", "json", "csv")

#: Formato de la marca de tiempo en el nombre del informe (Informe_CASO_AAAAMMDD_HHMM).
STAMP_FORMAT = "%Y%m%d_%H%M"
_STAMP_RE = re.compile(r"_\d{8}_\d{4}$")


def export_timestamp(now: Optional[datetime] = None) -> datetime:
    """Instante único de emisión, fijado al iniciar la exportación (UTC, sin microsegundos).

    El mismo valor se usa en el nombre del archivo, en ``meta.exported_at`` del informe y
    en la entrada ``INFORME_GENERADO`` de la cadena de custodia (``case.json``).
    """
    now = now or datetime.now(timezone.utc)
    return now.astimezone(timezone.utc).replace(microsecond=0)


def stamp_basename(basename: str, exported_at: datetime) -> str:
    """Sustituye (o añade) el sufijo ``_AAAAMMDD_HHMM`` con el instante de exportación.

    Solo reescribe nombres que ya llevan el sufijo (el nombre por defecto propuesto al abrir
    el diálogo); un nombre personalizado sin sufijo se respeta.
    """
    if _STAMP_RE.search(basename):
        return _STAMP_RE.sub("_" + exported_at.strftime(STAMP_FORMAT), basename)
    return basename


@dataclass
class ExportedFile:
    format: str
    path: Path
    sha256: str
    size: int

    def to_dict(self) -> dict:
        return {"format": self.format, "path": str(self.path), "sha256": self.sha256,
                "size": self.size}


def file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def _done(fmt: str, path: Path) -> ExportedFile:
    return ExportedFile(fmt, path, file_sha256(path), path.stat().st_size)


def _environment() -> Environment:
    return Environment(loader=FileSystemLoader(str(TEMPLATES_DIR)),
                       autoescape=select_autoescape(["html", "j2"]),
                       trim_blocks=True, lstrip_blocks=True)


def render_html(report: dict) -> str:
    # El logo se incrusta como data: URI para que el HTML siga siendo un único archivo; no
    # forma parte del modelo del informe (el JSON no lo contiene).
    return _environment().get_template("informe.html.j2").render(
        **report, brand_logo=assets.data_uri(assets.LOGO_LIGHT))


def export_html(report: dict, path: str | Path) -> ExportedFile:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_html(report), encoding="utf-8")
    return _done("html", path)


def export_json(report: dict, path: str | Path) -> ExportedFile:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, ensure_ascii=False, indent=2, default=str),
                    encoding="utf-8")
    return _done("json", path)


#: Caracteres con los que una hoja de cálculo entiende que la celda es una fórmula.
#: El tabulador y el retorno no lo son por sí solos: la hoja los descarta y evalúa lo que
#: venga detrás, así que «\t=cmd» es tan peligroso como «=cmd» y por eso se miran aparte.
_CSV_FORMULA = ("=", "+", "@")
_CSV_IGNORADOS = " \t\r\n"


def csv_safe(value):
    """Impide que una hoja de cálculo ejecute el contenido de una celda.

    Los valores del informe vienen de la evidencia, así que los elige quien produjo los
    eventos: una cuenta llamada ``=HYPERLINK("http://malo";"pulsa")`` se evalúa al abrir
    el CSV en Excel o LibreOffice. Además de la ejecución, el problema pericial es que la
    celda mostraría el **resultado** de la fórmula y no el nombre real de la cuenta: la
    tabla del perito enseñaría un valor que no está en la evidencia.

    Se antepone un apóstrofo, que es la marca de «esto es texto literal»: la hoja de
    cálculo no lo muestra y presenta la cadena tal cual, de modo que la celda se lee como
    debe sin ejecutarse. El signo menos solo se marca si no abre un número negativo, para
    no estropear las cifras.
    """
    if not isinstance(value, str) or not value:
        return value
    nucleo = value.lstrip(_CSV_IGNORADOS)   # lo que la hoja de cálculo mira de verdad
    cabeza = nucleo[:1]
    if cabeza in _CSV_FORMULA or (cabeza == "-" and not nucleo[1:2].isdigit()):
        return "'" + value
    return value


def _write_csv(path: Path, columns: Sequence[str], rows: Iterable[dict]) -> None:
    # utf-8-sig y ';' para que Excel en español abra los acentos y columnas correctamente.
    with path.open("w", newline="", encoding="utf-8-sig") as fh:
        w = csv.DictWriter(fh, fieldnames=list(columns), delimiter=";", extrasaction="ignore")
        w.writeheader()
        for row in rows:
            w.writerow({k: csv_safe(", ".join(map(str, v)) if isinstance(v, (list, tuple))
                                    else v)
                        for k, v in row.items()})


def csv_tables(report: dict) -> dict[str, tuple[Sequence[str], list[dict]]]:
    """Tablas tabulares del informe (nombre -> (columnas, filas))."""
    findings = [{**f, "mitre": f["mitre_text"]} for f in report["analysis"]["findings"]]
    integrity = [{"evidence_id": it["evidence_id"], "file_name": it["file_name"],
                  "algorithm": r["algorithm"], "pre": r["pre"], "post": r["post"],
                  "match": {True: "SI", False: "NO", None: "PENDIENTE"}[r["match"]],
                  "pre_at": it["pre_at"], "post_at": it["post_at"]}
                 for it in report["sources"]["integrity"]["items"] for r in it["rows"]]
    return {
        "hallazgos": (("ref", "rule_id", "title", "severity_label", "category", "mitre",
                       "first_seen", "last_seen", "first_local", "event_count", "event_ids",
                       "record_ids", "sources", "actor", "users", "ips", "impact", "reproduce",
                       "recommendation"), findings),
        "timeline": (("timestamp_iso", "record_id", "event_id", "severity_label", "category",
                      "computer", "user", "source_ip", "logon_type", "description", "summary",
                      "source_file", "local", "findings"), report["timeline"]["events"]),
        "evidencias": (("evidence_id", "file_name", "source_path", "size_bytes", "evtx_version",
                        "registered_at", "registered_by", "acquisition_host", "source_computer",
                        "source_os", "channels", "total_records", "first_event", "last_event",
                        "dirty", "header_checksum_valid"), report["sources"]["evidence"]),
        "integridad": (("evidence_id", "file_name", "algorithm", "pre", "post", "match",
                        "pre_at", "post_at"), integrity),
        "custodia": (("sequence", "timestamp", "actor", "action", "evidence_id", "details",
                      "entry_hash"), report["sources"]["custody"]["custody"]),
        "cuentas": (("user", "sessions", "privileged", "remote", "failed", "sources"),
                    report["analysis"]["authentication"]["accounts"]),
        "usuario_activo": (("ref", "rule_id", "title", "severity_label", "when", "when_local",
                            "computer", "actor",
                            "active_sessions"), report["analysis"]["active_users"]),
        "conclusiones": (("ordinal", "proposition", "verdict", "basis", "rules"),
                         report["conclusions"]["items"]),
        # A″3: lista completa de tramos faltantes (el Anexo E resume una fila por secuencia).
        "tramos": (("file", "channel", "computer", "first_missing", "last_missing", "missing"),
                   report["annexes"].get("gap_ranges_full", [])),
    }


#: Columnas del manifiesto de exportación.
MANIFEST_COLUMNS = ("file", "sha256", "size_bytes", "report_code", "case_number", "case_name",
                    "tool", "tool_version", "exported_at")


def manifest_rows(report: dict, files: Sequence[ExportedFile]) -> list[dict]:
    """Procedencia de cada archivo exportado: caso, herramienta, versión y hash.

    Un CSV separado de su informe no dice de dónde salió. El informe declara en §6 qué versión
    lo produjo —es lo que permite rehacer el análisis—, pero el CSV es la pieza que acaba en
    una hoja de cálculo o en otra herramienta, y allí esa referencia se pierde. Cada fila se
    repite completa a propósito: así una fila suelta sigue identificando su origen.
    """
    m = report["meta"]
    return [{"file": f.path.name, "sha256": f.sha256, "size_bytes": f.size,
             "report_code": m["report_code"], "case_number": m["case_number"],
             "case_name": m["case_name"], "tool": m["tool"],
             "tool_version": m["tool_version"], "exported_at": m["exported_at"]}
            for f in files]


def export_csv(report: dict, path: str | Path) -> list[ExportedFile]:
    """Escribe una tabla por archivo: ``<base>_hallazgos.csv``, ``<base>_timeline.csv``...

    Cierra con ``<base>_manifiesto.csv``, que recoge el caso, la versión de la herramienta y el
    SHA-256 de cada tabla. Se escribe el último porque las resume: no se incluye a sí mismo,
    igual que un ``SHA256SUMS.txt`` no lista su propio hash.
    """
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    base = path.with_suffix("")
    out = []
    for name, (columns, rows) in csv_tables(report).items():
        target = base.parent / f"{base.name}_{name}.csv"
        _write_csv(target, columns, rows)
        out.append(_done("csv", target))
    manifest = base.parent / f"{base.name}_manifiesto.csv"
    _write_csv(manifest, MANIFEST_COLUMNS, manifest_rows(report, out))
    out.append(_done("csv", manifest))
    return out
