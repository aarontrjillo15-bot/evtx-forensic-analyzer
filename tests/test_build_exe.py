"""Compilación de la aplicación portable (sin ejecutar PyInstaller) y flujo de Release."""

import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("build_exe", ROOT / "tools" / "build_exe.py")
build_exe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(build_exe)


def test_onedir_layout_per_platform(tmp_path):
    app = tmp_path / "EVTX-Forensic-Analyzer"
    assert build_exe.app_dir(tmp_path) == app
    assert build_exe.expected_binary(tmp_path, "win32") == app / "EVTX-Forensic-Analyzer.exe"
    assert build_exe.expected_binary(tmp_path, "linux") == app / "EVTX-Forensic-Analyzer"


def test_spec_is_onedir_with_templates_and_windowed_mode():
    text = (ROOT / "evtx_analyzer.spec").read_text(encoding="utf-8")
    assert '"main.py"' in text and 'APP_NAME = "EVTX-Forensic-Analyzer"' in text
    assert "evtx_analyzer/reporting/templates" in text
    assert 'collect_data_files("customtkinter")' in text and "console=False" in text
    assert "exclude_binaries=True" in text and "COLLECT(" in text   # --onedir
    assert "runtime_tmpdir" not in text
    assert isinstance(build_exe.check_requirements(), list)


def _fake_app(tmp_path):
    app = tmp_path / "EVTX-Forensic-Analyzer"
    templates = app / "_internal" / "evtx_analyzer" / "reporting" / "templates"
    templates.mkdir(parents=True)
    (templates / "informe.html.j2").write_text("x", encoding="utf-8")
    (app / "EVTX-Forensic-Analyzer.exe").write_bytes(b"MZ")
    return app


def test_verify_output_and_manifest(tmp_path):
    app = _fake_app(tmp_path)
    build_exe.verify_output(app, app / "EVTX-Forensic-Analyzer.exe")
    manifest = build_exe.write_manifest(app)
    lines = manifest.read_text(encoding="ascii").splitlines()
    entries = dict(reversed(ln.split("  ", 1)) for ln in lines)   # ruta -> hash
    assert set(entries) == {"EVTX-Forensic-Analyzer.exe",
                            "_internal/evtx_analyzer/reporting/templates/informe.html.j2"}
    assert entries["EVTX-Forensic-Analyzer.exe"] == build_exe.sha256(app / "EVTX-Forensic-Analyzer.exe")
    # Orden canónico, igual en Windows y Linux: rutas POSIX comparadas como texto.
    assert list(entries) == sorted(entries)
    for path in (app / "_internal" / "evtx_analyzer" / "reporting" / "templates" / "informe.html.j2",):
        path.unlink()
    with pytest.raises(SystemExit):
        build_exe.verify_output(app, app / "EVTX-Forensic-Analyzer.exe")


def test_gitignore_excludes_build_outputs():
    lines = (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
    assert "build/" in lines and "dist/" in lines


def test_release_workflow_publishes_onedir_zip():
    from evtx_analyzer import __version__
    wf = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    assert '- "v*"' in wf and "windows-latest" in wf and "contents: write" in wf
    assert "python tools/build_exe.py" in wf
    assert 'Compress-Archive -Path "dist/EVTX-Forensic-Analyzer"' in wf
    assert "windows-x64.zip" in wf and "ZIP_SHA256" in wf
    assert "dist/${{ env.ZIP_NAME }}" in wf and "dist/${{ env.ZIP_NAME }}.sha256" in wf
    assert "dist/EVTX-Forensic-Analyzer.exe\n" not in wf   # sin .exe suelto: no funciona solo
    notes = (ROOT / "docs" / "releases" / f"v{__version__}.md").read_text(encoding="utf-8")
    for word in ("NIST SP 800-86", "ISO/IEC 27037", "SHA-256", "HTML", "PDF", "JSON"):
        assert word in notes, word


def test_docs_explain_portable_zip_and_unblock():
    for doc in (ROOT / "README.md", ROOT / "docs" / "releases" / "v1.0.0.md"):
        text = doc.read_text(encoding="utf-8")
        assert "EVTX-Forensic-Analyzer-v1.0.0-windows-x64.zip" in text and "_internal" in text
        assert "Desbloquear" in text and "Propiedades" in text
        assert "ejecutable suelto" not in text


def test_launcher_unblocks_folder_and_starts_exe():
    data = build_exe.LAUNCHER.read_bytes()
    assert build_exe.LAUNCHER == ROOT / "packaging" / "windows" / "iniciar.bat"
    assert b"\r\n" in data and b"\n" not in data.replace(b"\r\n", b"")   # CRLF para cmd.exe
    text = data.decode("ascii")
    assert "Unblock-File" in text and "-Recurse" in text and "%~dp0" in text
    assert 'start "" "%~dp0EVTX-Forensic-Analyzer.exe"' in text
    gitattributes = (ROOT / ".gitattributes").read_text(encoding="utf-8")
    assert "*.bat text eol=crlf" in gitattributes


def test_launcher_is_copied_and_covered_by_manifest(tmp_path):
    app = _fake_app(tmp_path)
    copied = build_exe.add_launcher(app)
    assert copied == app / "iniciar.bat"
    assert copied.read_bytes() == build_exe.LAUNCHER.read_bytes()
    manifest = build_exe.write_manifest(app).read_text(encoding="utf-8")
    assert f"{build_exe.sha256(copied)}  iniciar.bat" in manifest
    with pytest.raises(SystemExit):
        build_exe.add_launcher(app, tmp_path / "no-existe.bat")


def test_release_and_docs_include_launcher():
    wf = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    assert '"$app/iniciar.bat"' in wf
    for doc in (ROOT / "README.md", ROOT / "docs" / "USER_GUIDE.md",
                ROOT / "docs" / "releases" / "v1.0.0.md"):
        text = doc.read_text(encoding="utf-8")
        assert "iniciar.bat" in text and "Unblock-File" in text, doc.name
        assert "Zone.Identifier" in text and "Authenticode" in text, doc.name
