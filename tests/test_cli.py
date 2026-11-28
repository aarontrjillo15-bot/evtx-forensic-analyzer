"""Punto de entrada de consola: ayuda, flujo desatendido completo y errores sin traceback."""

import json
from pathlib import Path

import pytest

import main as cli

FIX = Path(__file__).parent / "fixtures"


def test_help_and_version(capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["--help"])
    assert exc.value.code == 0
    out = capsys.readouterr().out
    for cmd in ("nuevo-caso", "registrar", "analizar", "verificar", "informe"):
        assert cmd in out
    with pytest.raises(SystemExit):
        cli.main(["--version"])
    assert "EVTX Forensic Analyzer" in capsys.readouterr().out


def test_unattended_flow_analyze_and_report(tmp_path, capsys):
    cases = str(tmp_path / "cases")
    assert cli.main(["--cases-dir", cases, "nuevo-caso", "--numero", "CASO-2026-0501",
                     "--nombre", "CLI", "--investigador", "Perito",
                     "--expediente", "CAUSA-77", "--localidad", "Villa Y"]) == 0
    assert cli.main(["--cases-dir", cases, "registrar", "--numero", "CASO-2026-0501",
                     str(FIX / "sample_system.evtx")]) == 0
    assert cli.main(["--cases-dir", cases, "analizar", "--numero", "CASO-2026-0501"]) == 0
    out = capsys.readouterr().out
    assert "PsExec" in out and "ÍNTEGRA" in out
    out_dir = tmp_path / "informes"
    assert cli.main(["--cases-dir", cases, "informe", "--numero", "CASO-2026-0501",
                     "--formatos", "json,html", "--salida", str(out_dir),
                     "--nombre", "inf"]) == 0
    data = json.loads((out_dir / "inf.json").read_text(encoding="utf-8"))
    assert data["meta"]["case_number"] == "CASO-2026-0501"
    assert data["judicial"]["expediente"] == "CAUSA-77" and data["judicial"]["authority"] == ""
    assert "Autoridad Competente en Villa Y" in data["judicial"]["closing_formula"]
    assert (out_dir / "inf.html").exists()


def test_errors_are_reported_without_traceback(tmp_path, capsys):
    cases = str(tmp_path / "cases")
    assert cli.main(["--cases-dir", cases, "informe", "--numero", "CASO-2099-0001"]) == 1
    assert "Error:" in capsys.readouterr().err
    cli.main(["--cases-dir", cases, "nuevo-caso", "--numero", "CASO-2026-0502",
              "--nombre", "x", "--investigador", "y"])
    bogus = tmp_path / "no_evtx.evtx"
    bogus.write_bytes(b"MZ" + bytes(200))
    assert cli.main(["--cases-dir", cases, "registrar", "--numero", "CASO-2026-0502",
                     str(bogus)]) == 1
    assert "Firma inválida" in capsys.readouterr().err


def test_configure_tcl_tk_points_to_base_prefix(tmp_path, monkeypatch):
    (tmp_path / "tcl" / "tcl8.6").mkdir(parents=True)
    (tmp_path / "tcl" / "tcl8.6" / "init.tcl").write_text("", encoding="utf-8")
    (tmp_path / "tcl" / "tk8.6").mkdir()
    (tmp_path / "tcl" / "tk8.6" / "tk.tcl").write_text("", encoding="utf-8")
    env: dict = {}
    found = cli.configure_tcl_tk(env, str(tmp_path))
    assert env == found == {"TCL_LIBRARY": str(tmp_path / "tcl" / "tcl8.6"),
                            "TK_LIBRARY": str(tmp_path / "tcl" / "tk8.6")}
    # No sobrescribe una configuración existente ni inventa rutas inexistentes.
    env = {"TCL_LIBRARY": "C:/propia"}
    cli.configure_tcl_tk(env, str(tmp_path))
    assert env["TCL_LIBRARY"] == "C:/propia" and env["TK_LIBRARY"].endswith("tk8.6")
    assert cli.configure_tcl_tk({}, str(tmp_path / "no-existe")) == {}
    monkeypatch.setattr(cli.sys, "frozen", True, raising=False)
    assert cli.configure_tcl_tk({}, str(tmp_path)) == {}
