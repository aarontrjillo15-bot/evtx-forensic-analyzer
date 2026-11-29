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


def test_release_workflow_builds_exe_on_tag_and_has_notes():
    from evtx_analyzer import __version__
    wf = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    assert '- "v*"' in wf and "windows-latest" in wf
    assert "python tools/build_exe.py" in wf and "dist/EVTX-Forensic-Analyzer.exe" in wf
    assert "contents: write" in wf and "SHA256SUMS.txt" in wf
    notes = ROOT / "docs" / "releases" / f"v{__version__}.md"
    text = notes.read_text(encoding="utf-8")
    for word in ("NIST SP 800-86", "ISO/IEC 27037", "SHA-256", "HTML", "PDF", "JSON"):
        assert word in text, word


def test_release_ships_zip_and_docs_explain_unblock():
    wf = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    assert "Compress-Archive" in wf and "windows-x64.zip" in wf
    assert "dist/${{ env.ZIP_NAME }}" in wf and "ZIP_SHA256" in wf
    for doc in (ROOT / "README.md", ROOT / "docs" / "releases" / "v1.0.0.md"):
        text = doc.read_text(encoding="utf-8")
        assert "EVTX-Forensic-Analyzer-v1.0.0-windows-x64.zip" in text
        assert "Desbloquear" in text and "Propiedades" in text
