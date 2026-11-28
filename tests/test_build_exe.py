"""Script de compilación del ejecutable (sin ejecutar PyInstaller)."""

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("build_exe", ROOT / "tools" / "build_exe.py")
build_exe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(build_exe)


def test_expected_binary_name_per_platform(tmp_path):
    assert build_exe.expected_binary(tmp_path, "win32") == tmp_path / "EVTX-Forensic-Analyzer.exe"
    assert build_exe.expected_binary(tmp_path, "linux") == tmp_path / "EVTX-Forensic-Analyzer"


def test_spec_declares_entry_point_templates_and_windowed_mode():
    text = (ROOT / "evtx_analyzer.spec").read_text(encoding="utf-8")
    assert '"main.py"' in text and 'APP_NAME = "EVTX-Forensic-Analyzer"' in text
    assert "evtx_analyzer/reporting/templates" in text
    assert 'collect_data_files("customtkinter")' in text and "console=False" in text
    assert "a.binaries" in text and "a.datas" in text   # onefile: todo dentro del EXE
    assert isinstance(build_exe.check_requirements(), list)


def test_gitignore_excludes_build_outputs():
    lines = (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
    assert "build/" in lines and "dist/" in lines
