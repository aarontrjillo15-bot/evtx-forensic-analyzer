# EVTX Forensic Analyzer

Herramienta forense de escritorio en Python para el análisis de registros de
eventos de Windows (`.evtx`). Proyecto semestral de **Ciberinformática**
(Prof. Rafael Vejarano, UTP), alineado con **ISO/IEC 27037** y **NIST SP 800-86**.

> Estado: **Fase 4 de 6** (núcleo forense, parser EVTX, motor de hallazgos e interfaz gráfica).

## Arquitectura (6 etapas)

| # | Etapa | Módulo | Estado |
|---|-------|--------|--------|
| 1 | Gestión del caso y cadena de custodia | `evtx_analyzer/core/case_manager.py` | ✅ |
| 2 | Identificación de la evidencia | `evtx_analyzer/core/evidence.py` | ✅ |
| 3 | Verificación de integridad (MD5, SHA-1, SHA-256) | `evtx_analyzer/core/hash_verifier.py` | ✅ |
| 4 | Análisis especializado (python-evtx): parser, timeline, sesiones | `evtx_analyzer/parser/`, `evtx_analyzer/analysis/` | ✅ |
| 5 | Generación de hallazgos y estadísticas | `evtx_analyzer/analysis/detectors.py`, `stats.py` | ✅ |
| 6 | Informe pericial HTML / PDF / JSON / CSV | `evtx_analyzer/reporting/` | ✅ |

## Estructura

```
evtx-forensic-analyzer/
├── main.py                     # Punto de entrada (CLI en Fase 1, GUI en Fase 4)
├── requirements.txt / requirements-dev.txt
├── evtx_analyzer/
│   ├── core/                   # Caso, evidencia, hashes, modelo de eventos, catálogo
│   ├── parser/                 # Lectura de .evtx con python-evtx
│   ├── analysis/               # Detectores y estadísticas
│   ├── gui/                    # Interfaz CustomTkinter multihilo (app, vistas, controlador)
│   └── reporting/              # Informe pericial: modelo, HTML (Jinja2), PDF (ReportLab), CSV/JSON
├── tests/                      # Pruebas unitarias (pytest)
├── data/samples/               # Evidencias de prueba documentadas
├── cases/                      # Casos generados (no versionados)
├── tools/                      # Utilidades (generación de capturas)
└── docs/                       # Manuales, capturas e informe de muestra
```

## Instalación

```bash
python -m venv .venv
.venv\Scripts\activate          # Windows  (Linux/macOS: source .venv/bin/activate)
pip install -r requirements-dev.txt
pytest
```

> En Linux, la interfaz necesita Tk del sistema (`sudo apt install python3-tk`); en Windows
> ya viene incluido con Python.
>
> Usa siempre un entorno virtual: algunas distribuciones Linux traen un `setuptools` de sistema
> que no puede compilar la dependencia `hexdump` de python-evtx.

## Interfaz gráfica (Fase 4)

```bash
python main.py            # abre la aplicación de escritorio
```

| Caso, evidencias e integridad | Dashboard ejecutivo |
|---|---|
| ![Caso](docs/screenshots/04_caso_integridad.png) | ![Dashboard](docs/screenshots/03_dashboard.png) |
| **Timeline con inspector XML** | **Centro de amenazas MITRE ATT&CK** |
| ![Timeline](docs/screenshots/06_timeline_xml.png) | ![Amenazas](docs/screenshots/07_centro_amenazas.png) |

* **Caso y evidencias**: formulario del caso, apertura de casos existentes, arrastrar y soltar
  `.evtx`, tarjeta de integridad con MD5/SHA-1/SHA-256 (copiar al portapapeles) y verificación
  PRE/POST con indicador visual, cadena de custodia encadenada.
* **Dashboard**: KPIs, medidor de riesgo global, eventos por severidad y categoría, actividad
  diaria, autenticación y Top 5 de usuarios e IPs.
* **Timeline**: filtros por texto, Event ID, severidad, cuenta y rango de fechas; paginación
  (100/250/500 filas) e inspector con detalles, EventData y XML original (leído bajo demanda).
* **Centro de amenazas**: tarjetas por hallazgo con técnica MITRE, evidencia de respaldo y
  recomendación; "Ver eventos" abre la timeline con exactamente esos registros.
* **Modo oscuro / claro**: selector en la parte inferior de la barra lateral. Cambia en caliente
  (tarjetas, gráficos y tablas incluidos) y la preferencia se guarda en
  `~/.evtx_forensic_analyzer.json` (ruta configurable con `EVTX_ANALYZER_SETTINGS`). En modo claro
  los acentos de severidad usan tonos más oscuros para mantener el contraste sobre blanco.
* Todo el trabajo pesado corre en hilos secundarios con barra de progreso, mensajes del tipo
  "Procesando registro 1.500 de 3.862" y botón de cancelar; los errores (archivo corrupto,
  protegido, datos incompletos) se muestran en diálogos claros.

**Modo claro**

| Dashboard ejecutivo | Timeline con inspector XML |
|---|---|
| ![Dashboard claro](docs/screenshots/10_claro_dashboard.png) | ![Timeline claro](docs/screenshots/12_claro_timeline.png) |
| **Caso, evidencias e integridad** | **Centro de amenazas** |
| ![Caso claro](docs/screenshots/11_claro_caso.png) | ![Amenazas claro](docs/screenshots/13_claro_amenazas.png) |

Las capturas se regeneran con `xvfb-run -a python tools/capture_screenshots.py` (Linux) o
`python tools/capture_screenshots.py` (Windows).

## Uso por consola

```bash
python main.py nuevo-caso --nombre "Intrusión RDP" --investigador "Nombre Apellido"
python main.py registrar --numero CASO-2026-0001 tests/fixtures/sample_security.evtx
python main.py analizar  --numero CASO-2026-0001 EV-XXXXXXXX   # parsing + timeline + hash POST
python main.py verificar --numero CASO-2026-0001 EV-XXXXXXXX
python main.py informe   --numero CASO-2026-0001 --formatos html,pdf,json,csv
```

`analizar` genera `cases/<caso>/exports/<evidencia>_timeline.csv`, completa la ficha de la
evidencia (equipo, sistema operativo, canales, rango temporal, usuarios) y registra cada paso
en la cadena de custodia.

## Motor de análisis (Fase 2)

* **Lectura en streaming** con python-evtx (`mmap` de solo lectura); verificación CRC32 de
  cada chunk; registros o chunks dañados se documentan y el análisis continúa.
* **Normalización** de cada registro: TimeCreated (UTC), EventID, Provider, Channel, Computer,
  Level, EventRecordID, Execution (ProcessID/ThreadID), Security/UserID, Keywords y todos los
  campos de `EventData`/`UserData`. XML analizado sin resolver entidades (protección XXE).
* **Interpretación** de cada evento del catálogo en lenguaje natural y **severidad
  contextual**: alta de miembros en *Administradores* o servicios con rutas sospechosas
  (PsExec, PowerShell, `%TEMP%`) se elevan a *Crítico*.
* **Timeline** unificada y sin duplicados, con filtros, histogramas, huecos temporales y
  saltos de EventRecordID (posible borrado selectivo), exportable a CSV/JSON.
* **Sesiones**: correlación 4624 ↔ 4672 ↔ 4634/4647 por LogonID (duración, origen, privilegios).
* **Identificación del SO** a partir del evento 6009 del log System.

## Motor de hallazgos (Fase 3)

`ForensicAnalyzer` (`evtx_analyzer/analysis/engine.py`) ejecuta todo el flujo: lectura →
timeline → resolución de SID → sesiones → detectores → estadísticas. Los umbrales se ajustan
en `DetectionConfig` (por defecto: 5 fallos en 10 min, spraying con 4 cuentas en 30 min,
horario laboral 07-19 lun-vie UTC-5).

| Regla | Detección | MITRE ATT&CK |
|-------|-----------|--------------|
| BF-001 | Fuerza bruta: N fallos 4625 contra una cuenta en X minutos | T1110.001 |
| BF-002 | Password spraying: un origen contra muchas cuentas | T1110.003 |
| BF-003 | Inicio de sesión exitoso tras fuerza bruta (posible compromiso) | T1110 / T1078 |
| LM-001 | Accesos RDP (4624 tipo 10), con alerta si la IP es pública | T1021.001 |
| LM-002 | Accesos de red (tipo 3) y patrón de Pass-the-Hash | T1021.002 / T1550.002 |
| LM-003 | Credenciales explícitas (4648) hacia otros equipos o RunAs | T1021 / T1134 |
| AF-001 | Borrado del registro Security (1102) o System (104) | T1070.001 |
| AF-002 | Saltos en EventRecordID (registros eliminados) | T1070 |
| AF-003 | Periodos prolongados sin eventos | - |
| PE-001 | Servicio sospechoso (PsExec, PowerShell, rutas temporales, BCWipe/SDelete) | T1543.003 / T1569.002 |
| PE-002 | Inventario de servicios instalados | T1543.003 |
| PR-001 | Alta en grupo privilegiado con SID resuelto a nombre | T1098 |
| AC-001 | Cuenta creada; crítica si se eleva a administrador en < 24 h (backdoor) | T1136.001 |
| AC-002 | Cuenta eliminada; crítica si fue temporal (creada y borrada en < 24 h) | T1531 / T1070 |
| AC-003 | Habilitación o reset de contraseña hecha por un tercero | T1098 |
| AN-001 | Inicios de sesión fuera del horario laboral | T1078 |
| AN-002 | Cuenta renombrada (un SID con varios nombres) | T1036 |

`ForensicSummary` (`stats.py`) entrega distribución por severidad y categoría, Top de usuarios,
equipos e IPs, éxito/fallo de autenticación con motivos, tipos de logon, actividad diaria y por
hora, sesiones y un dictamen de riesgo global, listo para la GUI y el informe.

## Informe pericial (Fase 5 · Etapa 6)

Desde la GUI: botón **Generar informe pericial** (barra lateral, sección *Etapa 6*) o
**Generar informe** en el dashboard. El modal permite elegir formatos, carpeta y nombre, y
**Previsualizar** el HTML en el navegador antes de emitirlo. Desde la consola:
`python main.py informe --numero CASO-...`.

| Informe HTML (resumen ejecutivo) | Modal de generación |
|---|---|
| ![Informe HTML](docs/screenshots/15_informe_html.png) | ![Modal](docs/screenshots/14_informe_modal.png) |

Muestra generada con las evidencias de `tests/fixtures`:
[HTML](docs/informe_muestra/Informe_CASO-2026-0007.html) ·
[PDF](docs/informe_muestra/Informe_CASO-2026-0007.pdf) ·
[JSON](docs/informe_muestra/Informe_CASO-2026-0007.json).

| # | Sección | Contenido |
|---|---------|-----------|
| 1 | Datos del caso y cadena de custodia | Caso, perito, organización, estado de preservación (ISO/IEC 27037) y bitácora encadenada |
| 2 | Identificación de evidencias | Archivo, tamaño, versión EVTX, fecha de adquisición, equipo de origen, banderas de cabecera |
| 3 | Integridad criptográfica | Tabla MD5 / SHA-1 / SHA-256 PRE vs POST con resultado por algoritmo |
| 4 | Entorno y herramientas | Versión de la herramienta, Python, librerías, metodología NIST SP 800-86 y umbrales |
| 5 | Resumen ejecutivo | KPIs, dictamen de riesgo global y narrativa automática |
| 6 | Autenticación y cuentas | 4624/4625, tipos de logon, motivos de fallo, cuentas privilegiadas o anómalas |
| 7 | Matriz de hallazgos MITRE ATT&CK | Técnica, severidad, registros de respaldo, marcas UTC, impacto y recomendación |
| 8 | Línea de tiempo forense | Eventos críticos y altos en orden cronológico UTC |
| 9 | Evaluación antiforense | 1102 / 104 / 4719, saltos de EventRecordID, brechas temporales, estado de cabeceras |
| 10 | Conclusiones y recomendaciones | Contención, credenciales, preservación legal, ampliación de la adquisición; firma del perito |

* **HTML**: autocontenido, responsive y con `@media print` (A4, cada sección en página nueva,
  encabezados de tabla repetidos, badges de severidad en color). Los datos del registro se
  escapan siempre (un nombre de usuario malicioso no ejecuta código).
* **PDF** nativo con ReportLab: portada, índice con páginas, marcadores, encabezado
  "CONFIDENCIAL" y "Página N de M". Usa Segoe UI/Arial en Windows o DejaVu en Linux.
* **JSON**: el modelo completo del informe. **CSV** (`;`, UTF-8 con BOM para Excel): hallazgos,
  timeline, evidencias, integridad, custodia y cuentas.
* Cada archivo generado se registra en la cadena de custodia con su SHA-256
  (`INFORME_GENERADO`).

## Licencia

MIT. Ver [LICENSE](LICENSE).
