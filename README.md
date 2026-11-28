# EVTX Forensic Analyzer

Herramienta forense de escritorio en Python para el análisis de registros de eventos de
Windows (`.evtx`). Proyecto semestral de **Ciberinformática** de la Universidad Tecnológica de
Panamá (Prof. Rafael Vejarano), alineado con **ISO/IEC 27037:2012** y **NIST SP 800-86**.

> **Estado: versión 1.0.0, las 6 fases completadas.** Núcleo forense, parser EVTX, motor de
> hallazgos MITRE ATT&CK, interfaz gráfica (modo oscuro y claro) e informe pericial de 10
> secciones en HTML, PDF, JSON y CSV. 131 pruebas automatizadas.

| Dashboard (modo oscuro) | Dashboard (modo claro) |
|---|---|
| ![Dashboard oscuro](docs/screenshots/03_dashboard.png) | ![Dashboard claro](docs/screenshots/10_claro_dashboard.png) |

**Documentación:** [Manual de usuario](docs/USER_GUIDE.md) ·
[Guion de sustentación y video](docs/GUION_DEMO.md) ·
[Informe de muestra (PDF)](docs/informe_muestra/Informe_CASO-2026-0007.pdf) ·
[Muestras de prueba](tests/fixtures/README.md)

## Contenido

1. [Qué hace](#qué-hace)
2. [Fases del proyecto](#fases-del-proyecto)
3. [Arquitectura](#arquitectura)
4. [Estándares forenses implementados](#estándares-forenses-implementados)
5. [Event IDs soportados](#event-ids-soportados)
6. [Reglas de detección](#reglas-de-detección-mitre-attck)
7. [Instalación](#instalación)
8. [Ejecución: interfaz gráfica](#ejecución-interfaz-gráfica)
9. [Ejecución: consola](#ejecución-consola)
10. [Informe pericial](#informe-pericial-10-secciones)
11. [Pruebas](#pruebas)
12. [Estructura del repositorio](#estructura-del-repositorio)

## Qué hace

1. **Registra el caso** (número, perito, organización, descripción) y abre una **cadena de
   custodia encadenada con SHA-256**: alterar cualquier entrada rompe la cadena.
2. **Identifica cada evidencia `.evtx`**: valida la cabecera `ElfFile`, su CRC32, la versión y
   las banderas *dirty/full*, y registra equipo y fechas.
3. Calcula los **hashes MD5, SHA-1 y SHA-256 PRE** en una sola lectura y en modo de solo
   lectura.
4. **Lee todos los registros** con python-evtx en streaming, normaliza cada evento y construye
   una **línea de tiempo unificada en UTC**, sesiones (4624 ↔ 4672 ↔ 4634) y resolución de
   SID.
5. Ejecuta **17 reglas de detección** correlacionadas con **MITRE ATT&CK** (fuerza bruta,
   spraying, movimiento lateral, servicios sospechosos como PsExec o BCWipe, cuentas creadas y
   elevadas, borrado de registros, saltos de EventRecordID...).
6. Repite los hashes (**POST**), compara PRE y POST y emite el **informe pericial**.

## Fases del proyecto

| Fase | Alcance | Estado |
|------|---------|--------|
| 1 | Núcleo forense: caso, cadena de custodia, identificación de evidencia, hashes PRE/POST | ✅ |
| 2 | Lector `.evtx` (python-evtx), normalización XML segura, catálogo de Event IDs, timeline | ✅ |
| 3 | Motor de hallazgos: detectores MITRE ATT&CK, resolución de SID, sesiones, estadísticas | ✅ |
| 4 | Interfaz gráfica CustomTkinter multihilo, con modo oscuro y modo claro | ✅ |
| 5 | Informe pericial de 10 secciones: HTML imprimible, PDF nativo, JSON y CSV | ✅ |
| 6 | Documentación, empaquetado (`pyproject.toml`), CLI desatendida y guion de sustentación | ✅ |

## Arquitectura

La herramienta sigue las **6 etapas** del proceso forense. La GUI y la consola comparten el
mismo controlador (`AppController`), que no depende de Tkinter, así que ambos caminos
producen exactamente el mismo resultado y se prueban igual.

```mermaid
flowchart LR
    subgraph UI[Presentación]
        GUI[GUI CustomTkinter<br/>gui/app.py + views]
        CLI[Consola<br/>main.py]
    end
    CTL[AppController<br/>gui/controller.py]
    subgraph E13[Etapas 1-3 · core]
        CASE[case_manager<br/>caso + custodia]
        EVI[evidence<br/>cabecera EVTX]
        HASH[hash_verifier<br/>MD5 · SHA-1 · SHA-256]
    end
    subgraph E45[Etapas 4-5 · parser + analysis]
        RDR[evtx_reader<br/>python-evtx]
        TL[timeline · sessions<br/>sid_resolver]
        DET[detectors<br/>MITRE ATT&CK]
        ST[stats]
    end
    subgraph E6[Etapa 6 · reporting]
        MOD[model<br/>10 secciones]
        OUT[HTML · PDF · JSON · CSV]
    end
    GUI --> CTL
    CLI --> CTL
    CTL --> CASE --> EVI --> HASH
    CTL --> RDR --> TL --> DET --> ST
    CTL --> MOD --> OUT
    HASH -. PRE/POST .-> MOD
```

| # | Etapa | Módulos | Salida |
|---|-------|---------|--------|
| 1 | Gestión del caso y cadena de custodia | `core/case_manager.py` | `cases/<caso>/case.json` |
| 2 | Identificación de la evidencia | `core/evidence.py` | Ficha de evidencia (cabecera, banderas, CRC) |
| 3 | Verificación de integridad | `core/hash_verifier.py` | Hashes PRE / POST y dictamen |
| 4 | Análisis especializado | `parser/`, `analysis/timeline.py`, `sessions.py`, `sid_resolver.py` | Timeline UTC, sesiones |
| 5 | Hallazgos y estadísticas | `analysis/detectors.py`, `stats.py`, `engine.py` | Hallazgos MITRE, resumen y dictamen de riesgo |
| 6 | Informe pericial | `reporting/model.py`, `exporters.py`, `pdf.py` | `cases/<caso>/reports/` |

Decisiones técnicas relevantes:

* **Solo lectura siempre**: las evidencias se abren con `mmap` de solo lectura y nunca se
  copian ni modifican; los hashes POST lo demuestran.
* **XML seguro**: `lxml` sin resolución de entidades ni acceso a red (protección XXE).
* **Multihilo**: hashing, lectura y generación de informes corren en hilos secundarios; la GUI
  recibe el progreso por una cola (`TaskRunner`) y nunca se congela.
* **Errores amigables**: archivo dañado, protegido o que no es EVTX se explica en un diálogo o,
  en consola, con un mensaje y código de salida `1`, sin traceback.

## Estándares forenses implementados

### ISO/IEC 27037:2012: identificación, recolección, adquisición y preservación

| Requisito | Implementación |
|-----------|----------------|
| Identificación de la evidencia | Ficha por archivo: nombre, ruta, tamaño, versión EVTX, CRC de cabecera, banderas *dirty/full*, equipo de origen, rango temporal |
| Adquisición sin alteración | Lectura con `mmap` de solo lectura; el hash POST confirma que nada cambió |
| Preservación | Hashes MD5, SHA-1 y SHA-256 PRE y POST con comparación por algoritmo (Sección 3 del informe) |
| Cadena de custodia | Bitácora en la que cada entrada contiene el SHA-256 de la anterior; registra alta del caso, evidencias, análisis, verificaciones e informes generados |
| Auditabilidad y repetibilidad | Umbrales de detección documentados en el informe, muestras públicas con SHA-256 publicado y pruebas automatizadas reproducibles |

### NIST SP 800-86: integración forense en la respuesta a incidentes

| Fase NIST | Etapas | Qué hace la herramienta |
|-----------|--------|-------------------------|
| Recolección | 1-3 | Registro del caso, identificación de la evidencia y hashes PRE |
| Examen | 4 | Lectura completa con python-evtx, normalización y timeline UTC; errores de lectura contabilizados |
| Análisis | 5 | Catálogo de Event IDs, severidad contextual, sesiones, SID y detectores MITRE ATT&CK |
| Reporte | 6 | Hash POST e informe pericial de 10 secciones, con el SHA-256 de cada archivo en la custodia |

## Event IDs soportados

| Event ID | Canal | Evento | Categoría | Severidad base |
|---------:|-------|--------|-----------|----------------|
| 4624 | Security | Inicio de sesión exitoso | Autenticación | Informativo |
| 4625 | Security | Inicio de sesión fallido | Autenticación | Medio |
| 4648 | Security | Inicio de sesión con credenciales explícitas | Autenticación | Bajo |
| 4634 | Security | Cierre de sesión | Sesión | Informativo |
| 4647 | Security | Cierre de sesión iniciado por el usuario | Sesión | Informativo |
| 4672 | Security | Privilegios especiales asignados al nuevo inicio de sesión | Privilegios | Bajo |
| 4720 | Security | Cuenta de usuario creada | Gestión de cuentas | Alto |
| 4722 | Security | Cuenta de usuario habilitada | Gestión de cuentas | Medio |
| 4724 | Security | Intento de restablecer contraseña | Gestión de cuentas | Medio |
| 4726 | Security | Cuenta de usuario eliminada | Gestión de cuentas | Alto |
| 4728 | Security | Miembro añadido a grupo global con seguridad habilitada | Gestión de grupos | Alto |
| 4732 | Security | Miembro añadido a grupo local con seguridad habilitada | Gestión de grupos | Alto |
| 4697 | Security | Servicio instalado en el sistema | Persistencia / Servicios | Alto |
| 7045 | System | Nuevo servicio instalado | Persistencia / Servicios | Alto |
| 1102 | Security | Registro de auditoría (Security) borrado | Antiforense | Crítico |
| 104 | System | Registro del sistema borrado | Antiforense | Crítico |

La **severidad es contextual**. Por ejemplo, un alta en *Administradores* o un servicio con
binario sospechoso (PsExec, PowerShell, `%TEMP%`, BCWipe, SDelete) sube a *Crítico*. Los
eventos 6009 (versión del SO), 1100 (detención del registro) y 4719 (cambio de política de
auditoría) se usan como contexto en la timeline y en la evaluación antiforense.

## Reglas de detección (MITRE ATT&CK)

`ForensicAnalyzer` (`analysis/engine.py`) ejecuta lectura → timeline → SID → sesiones →
detectores → estadísticas. Los umbrales están en `DetectionConfig` y se documentan en la
Sección 4 del informe. Por defecto: 5 fallos en 10 min; spraying con 4 cuentas en 30 min;
horario laboral de 07:00 a 19:00, de lunes a viernes, en UTC-5.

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


## Instalación

Requisitos: **Python 3.10 o superior** (probado con 3.12 y 3.13) en Windows 10/11 o Linux.

### Windows

```powershell
git clone https://github.com/aarontrjillo15-bot/evtx-forensic-analyzer.git
cd evtx-forensic-analyzer
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt          # o: pip install -r requirements-dev.txt (incluye pytest)
python main.py                           # abre la interfaz gráfica
```

### Linux (Debian/Ubuntu)

```bash
sudo apt install python3-venv python3-tk  # Tk es necesario para la interfaz gráfica
git clone https://github.com/aarontrjillo15-bot/evtx-forensic-analyzer.git
cd evtx-forensic-analyzer
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
python main.py
```

> Usa siempre un entorno virtual: algunas distribuciones traen un `setuptools` de sistema que
> no puede compilar la dependencia `hexdump` de python-evtx.

### Como paquete (opcional)

```bash
pip install .                 # instala el comando "evtx-analyzer"
evtx-analyzer --help
```

| Dependencia | Uso |
|-------------|-----|
| python-evtx | Parser binario de `.evtx` |
| lxml | Normalización segura del XML de cada registro |
| customtkinter, tkinterdnd2 | Interfaz gráfica y arrastrar y soltar (este último es opcional) |
| Jinja2 | Plantilla del informe HTML |
| reportlab | Informe PDF nativo, sin dependencias del sistema |

## Ejecución: interfaz gráfica

```bash
python main.py                  # o: python main.py gui --cases-dir D:\casos
```

Flujo típico (detallado en el [Manual de usuario](docs/USER_GUIDE.md)):

1. **Caso y evidencias**: completa los datos del caso, pulsa *Crear caso* y arrastra los
   `.evtx` (se calculan los hashes PRE al registrarlos).
2. **Analizar evidencias**: se muestra el progreso real ("Procesando registro 1.500 de 3.862")
   con opción de cancelar; al terminar se calculan los hashes POST.
3. **Dashboard**: KPIs, dictamen de riesgo, severidades, categorías y Top 5.
4. **Timeline de eventos**: filtros, paginación e inspector con el XML original.
5. **Centro de amenazas**: hallazgos con técnica MITRE y *Ver eventos* de respaldo.
6. **Generar informe pericial**: botón de la barra lateral (Etapa 6) o del dashboard.

El selector **Oscuro / Claro** de la parte inferior de la barra lateral cambia el tema en
caliente y recuerda la preferencia (`~/.evtx_forensic_analyzer.json`).

| Caso, evidencias e integridad | Timeline con inspector XML |
|---|---|
| ![Caso](docs/screenshots/04_caso_integridad.png) | ![Timeline](docs/screenshots/06_timeline_xml.png) |
| **Centro de amenazas (modo claro)** | **Generación del informe** |
| ![Amenazas](docs/screenshots/13_claro_amenazas.png) | ![Modal](docs/screenshots/14_informe_modal.png) |

## Ejecución: consola

Pensada para ejecución desatendida (scripts, servidores sin escritorio). `python main.py --help`
muestra todos los subcomandos y ejemplos.

```bash
python main.py nuevo-caso --nombre "Intrusión RDP" --investigador "Nombre Apellido"
python main.py registrar --numero CASO-2026-0001 tests/fixtures/sample_security.evtx
python main.py registrar --numero CASO-2026-0001 tests/fixtures/sample_system.evtx
python main.py analizar  --numero CASO-2026-0001                 # todas las evidencias del caso
python main.py analizar  --numero CASO-2026-0001 EV-XXXXXXXX     # una sola evidencia
python main.py verificar --numero CASO-2026-0001 EV-XXXXXXXX     # hash POST manual
python main.py informe   --numero CASO-2026-0001 --formatos html,pdf,json,csv
```

| Subcomando | Etapas | Resultado |
|------------|--------|-----------|
| `nuevo-caso` | 1 | Crea `cases/<caso>/` y abre la cadena de custodia |
| `registrar` | 2-3 | Ficha de la evidencia y hashes PRE |
| `analizar` | 3-5 | Timeline, hallazgos, hashes POST y exportaciones en `cases/<caso>/exports/` |
| `verificar` | 3 | Recalcula hashes y emite el dictamen de integridad |
| `informe` | 3-6 | Análisis completo e informe en `cases/<caso>/reports/` (o `--salida`) |

Códigos de salida: `0` correcto, `1` error (caso inexistente, archivo no EVTX...), `2` la
evidencia no supera la verificación de integridad.

## Informe pericial (10 secciones)

Muestra generada con las evidencias de `tests/fixtures`:
[PDF](docs/informe_muestra/Informe_CASO-2026-0007.pdf) ·
[HTML](docs/informe_muestra/Informe_CASO-2026-0007.html) ·
[JSON](docs/informe_muestra/Informe_CASO-2026-0007.json).

| # | Sección | Contenido |
|---|---------|-----------|
| 1 | Datos del caso y cadena de custodia | Caso, perito, organización, estado de preservación y bitácora encadenada |
| 2 | Identificación de evidencias | Archivo, tamaño, versión EVTX, fecha de adquisición, equipo de origen, banderas de cabecera |
| 3 | Integridad criptográfica | Tabla MD5 / SHA-1 / SHA-256 PRE vs POST con resultado por algoritmo |
| 4 | Entorno y herramientas | Versión de la herramienta, Python, librerías, metodología NIST SP 800-86 y umbrales |
| 5 | Resumen ejecutivo | KPIs, dictamen de riesgo global y narrativa automática |
| 6 | Autenticación y cuentas | 4624/4625, tipos de logon, motivos de fallo, cuentas privilegiadas o anómalas |
| 7 | Matriz de hallazgos MITRE ATT&CK | Técnica, severidad, registros de respaldo, marcas UTC, impacto y recomendación |
| 8 | Línea de tiempo forense | Eventos críticos y altos en orden cronológico UTC |
| 9 | Evaluación antiforense | 1102 / 104 / 4719, saltos de EventRecordID, brechas temporales, estado de cabeceras |
| 10 | Conclusiones y recomendaciones | Contención, credenciales, preservación legal, ampliación de la adquisición; firma del perito |

* **HTML** autocontenido y responsive, con `@media print`: A4, cada sección en página nueva,
  encabezados de tabla repetidos y severidades en color. Los datos del registro siempre se
  escapan, de modo que un nombre de usuario malicioso no ejecuta código.
* **PDF** nativo (ReportLab) con portada, índice con páginas, marcadores, encabezado
  "CONFIDENCIAL" y "Página N de M".
* **JSON** con el modelo completo. **CSV** (`;`, UTF-8 con BOM para Excel) para hallazgos,
  timeline, evidencias, integridad, custodia y cuentas.
* Cada archivo generado queda en la cadena de custodia con su SHA-256 (`INFORME_GENERADO`).

## Pruebas

```bash
pip install -r requirements-dev.txt
pytest                                  # Windows / Linux con escritorio
xvfb-run -a pytest                      # Linux sin pantalla (incluye las pruebas de la GUI)
```

Las 131 pruebas cubren el núcleo forense, el parser con las muestras reales, cada detector
con escenarios de ataque sintéticos, el controlador, la GUI (prueba de humo y cambio de tema),
los cuatro formatos del informe y la consola. `pyproject.toml` convierte cualquier advertencia
en error (`filterwarnings = ["error"]`), así que la suite pasa **sin advertencias**. Sin
pantalla, las pruebas de la GUI se marcan como omitidas.

Las capturas de `docs/screenshots` se regeneran con `python tools/capture_screenshots.py`
(en Linux, `xvfb-run -a python tools/capture_screenshots.py`).

## Estructura del repositorio

```
evtx-forensic-analyzer/
├── main.py                     # Punto de entrada: GUI sin argumentos, subcomandos de consola
├── pyproject.toml              # Empaquetado (comando evtx-analyzer) y configuración de pytest
├── requirements.txt / requirements-dev.txt
├── evtx_analyzer/
│   ├── core/                   # Etapas 1-3: caso, custodia, evidencia, hashes, modelo, catálogo
│   ├── parser/                 # Etapa 4: lectura .evtx con python-evtx y XML seguro
│   ├── analysis/               # Etapas 4-5: timeline, sesiones, SID, detectores, estadísticas
│   ├── gui/                    # Interfaz CustomTkinter: app, vistas, controlador, tema
│   └── reporting/              # Etapa 6: modelo del informe, HTML (Jinja2), PDF, JSON, CSV
├── tests/                      # Pruebas (pytest) y fixtures/ con muestras .evtx documentadas
├── tools/                      # Generador de capturas de pantalla
├── docs/                       # USER_GUIDE.md, GUION_DEMO.md, capturas e informe de muestra
├── data/samples/               # Lugar para evidencias propias (no versionadas)
└── cases/                      # Casos generados localmente (no versionados)
```

## Créditos

* Autor: **Aaron Alcides Trujillo Villalobos**, Universidad Tecnológica de Panamá.
* Curso: Ciberinformática, Prof. Rafael Vejarano.
* Muestras de prueba: `security.evtx` y `system.evtx` del proyecto
  [python-evtx](https://github.com/williballenthin/python-evtx) (Apache-2.0). Ver
  [tests/fixtures/README.md](tests/fixtures/README.md).

## Licencia

MIT. Ver [LICENSE](LICENSE).
