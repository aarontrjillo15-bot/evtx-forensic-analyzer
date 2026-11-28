"""Genera las capturas de pantalla de la documentación (docs/screenshots/).

Crea un caso de demostración con las muestras de tests/fixtures, ejecuta el
análisis completo y fotografía cada vista. En Linux sin escritorio:

    xvfb-run -a -s "-screen 0 1440x900x24" python tools/capture_screenshots.py
"""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from evtx_analyzer.gui.app import EvtxApp  # noqa: E402
from evtx_analyzer.gui.controller import AppController  # noqa: E402

OUT = ROOT / "docs" / "screenshots"
FIX = ROOT / "tests" / "fixtures"


def grab(app, name: str) -> None:
    app.update()
    OUT.mkdir(parents=True, exist_ok=True)
    target = OUT / f"{name}.png"
    if shutil.which("import"):  # ImageMagick (Linux/Xvfb)
        subprocess.run(["import", "-window", "root", "-crop",
                        f"{app.winfo_width()}x{app.winfo_height()}+0+0", str(target)], check=True)
    else:  # Windows / macOS
        from PIL import ImageGrab
        x, y = app.winfo_rootx(), app.winfo_rooty()
        ImageGrab.grab((x, y, x + app.winfo_width(), y + app.winfo_height())).save(target)
    print("captura:", target)


def main() -> None:
    work = Path(tempfile.mkdtemp(prefix="evtx-demo-"))
    ctl = AppController(work / "cases")
    ctl.create_case({
        "case_number": "CASO-2026-0007", "case_name": "Intrusión y uso de PsExec en estación de trabajo",
        "investigator": "Aaron Alcides Trujillo Villalobos",
        "organization": "Universidad Tecnológica de Panamá", "analysis_date": "2026-11-28",
        "description": "Análisis de los registros Security y System adquiridos de dos equipos "
                       "sospechosos de acceso no autorizado y ejecución remota de herramientas.",
        "observations": "Copias obtenidas con wevtutil epl. Logs marcados como 'dirty'.",
    })
    for name in ("sample_security.evtx", "sample_system.evtx"):
        ctl.add_evidence(str(FIX / name))

    app = EvtxApp(ctl)
    app.geometry("1440x900+0+0")
    steps: list = []
    WAIT = None  # marcador: pausa hasta que termine la tarea en segundo plano

    def step(fn, delay=900):
        steps.append((fn, delay))

    def run_steps(i=0):
        if i >= len(steps):
            app.destroy()
            return
        fn, delay = steps[i]
        fn()
        if delay is WAIT:
            wait_idle(lambda: app.after(1500, lambda: run_steps(i + 1)))()
        else:
            app.after(delay, lambda: run_steps(i + 1))

    def wait_idle(then):
        def check():
            if app.tasks.busy:
                app.after(300, check)
            else:
                then()
        return check

    step(lambda: app.show("case"), 1200)
    step(lambda: grab(app, "01_caso_preanalisis"), 300)
    step(lambda: app.views["case"]._analyze(), 400)
    step(lambda: grab(app, "02_analisis_en_progreso"), WAIT)
    step(lambda: grab(app, "03_dashboard"), 300)
    step(lambda: app.views["dashboard"].scroll._parent_canvas.yview_moveto(1.0), 800)
    step(lambda: grab(app, "03b_dashboard_tops"), 300)
    step(lambda: app.show("case"), 1000)
    step(lambda: grab(app, "04_caso_integridad"), 300)
    step(lambda: app.show("timeline"), 2500)
    step(lambda: grab(app, "05_timeline"), 300)
    step(lambda: (app.views["timeline"].tabs.set("XML original"),
                  app.views["timeline"]._load_xml()), 6000)
    step(lambda: grab(app, "06_timeline_xml"), 300)
    step(lambda: app.show("threats"), 2500)
    step(lambda: grab(app, "07_centro_amenazas"), 300)
    step(lambda: app.views["threats"]._open_events(
        next(f for f in ctl.result.findings if f.title.endswith("PsExec"))), 3000)
    step(lambda: grab(app, "08_hallazgo_eventos"), 300)

    step(lambda: (app.show("dashboard"),
                  app.views["dashboard"].scroll._parent_canvas.yview_moveto(0.0),
                  app.open_report_dialog()), 2500)
    step(lambda: grab(app, "14_informe_modal"), 300)
    step(lambda: app.report_dialog.destroy(), 600)

    # Modo claro (sin persistir la preferencia del equipo que genera las capturas)
    step(lambda: (app.set_appearance("light", persist=False), app.show("dashboard"),
                  app.views["dashboard"].scroll._parent_canvas.yview_moveto(0.0)), 2500)
    step(lambda: grab(app, "10_claro_dashboard"), 300)
    step(lambda: app.show("case"), 1500)
    step(lambda: grab(app, "11_claro_caso"), 300)
    step(lambda: app.show("timeline"), 2500)
    step(lambda: grab(app, "12_claro_timeline"), 300)
    step(lambda: app.show("threats"), 2500)
    step(lambda: grab(app, "13_claro_amenazas"), 300)
    step(lambda: app.set_appearance("dark", persist=False), 1500)

    bad = work / "Security_corrupto.evtx"
    bad.write_bytes(b"MZ" + bytes(4094))
    step(lambda: (app.show("case"), app.views["case"]._add_paths([str(bad)])), 2500)
    step(lambda: grab(app, "09_error_archivo"), 300)

    app.after(800, lambda: run_steps(0))
    app.mainloop()
    shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()
