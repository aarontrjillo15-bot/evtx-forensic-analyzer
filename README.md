# EVTX Forensic Analyzer

Software forense de código abierto, escrito en Python, para la adquisición, verificación y
análisis de registros de eventos de Windows (`.evtx`) y la emisión de un **informe pericial
con validez procesal**. Su diseño se alinea con **ISO/IEC 27037:2012**, **NIST SP 800-86** y
la estructura de informe pericial de la norma **UNE 197010:2015**.

> **Versión 1.3.0 (estable).** Gestión de casos con cadena de custodia, verificación
> criptográfica PRE/POST, parser EVTX en streaming, motor de correlación MITRE ATT&CK, interfaz
> gráfica (modo oscuro y claro) e informe técnico pericial en HTML, PDF, JSON y CSV.
> 602 pruebas automatizadas.

| Dashboard (modo oscuro) | Dashboard (modo claro) |
|---|---|
| ![Dashboard oscuro](docs/screenshots/03_dashboard.png) | ![Dashboard claro](docs/screenshots/10_claro_dashboard.png) |

**Descarga:** [aplicación portable para Windows (.zip)](https://github.com/aarontrjillo15-bot/evtx-forensic-analyzer/releases) ·
**Documentación:** [Manual de usuario](docs/USER_GUIDE.md) ·
[Guion de demostración](docs/GUION_DEMO.md) ·
[Muestras de prueba](tests/fixtures/README.md)

### Demostración Técnica

[![Demostración Técnica](https://img.youtube.com/vi/Me29C_DiQAM/maxresdefault.jpg)](https://youtu.be/Me29C_DiQAM)

> **Ver en YouTube:** [Demostración Técnica de EVTX Forensic Analyzer v1.2.1](https://youtu.be/Me29C_DiQAM)

## Contenido

1. [Qué hace](#qué-hace)
2. [Componentes](#componentes)
3. [Arquitectura](#arquitectura)
4. [Estándares forenses implementados](#estándares-forenses-implementados)
5. [Event IDs soportados](#event-ids-soportados)
6. [Reglas de detección](#reglas-de-detección-mitre-attck)
7. [Descarga directa (Windows)](#descarga-directa-windows) · [Instalación](#instalación)
8. [Ejecución: interfaz gráfica](#ejecución-interfaz-gráfica)
9. [Ejecución: consola](#ejecución-consola)
10. [Informe técnico pericial (UNE 197010)](#informe-técnico-pericial-une-197010)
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
5. Ejecuta **32 reglas de detección** correlacionadas con **MITRE ATT&CK** (fuerza bruta,
   spraying —también el de Kerberos—, Kerberoasting y AS-REP roasting, movimiento lateral,
   servicios sospechosos como PsExec o BCWipe, persistencia en el registro, cuentas creadas y
   elevadas, borrado de registros, cambio de la hora del sistema, saltos de EventRecordID...).
6. Repite los hashes (**POST**), compara PRE y POST y emite el **informe pericial**.

## Componentes

| Componente | Responsabilidad | Módulos |
|------------|-----------------|---------|
| **Gestión de Casos y Custodia** | Alta del caso, ficha de cada evidencia (cabecera, CRC, banderas *dirty/full*) y bitácora de custodia encadenada con SHA-256 | `core/case_manager.py`, `core/evidence.py` |
| **Verificación Criptográfica** | Hashes MD5, SHA-1 y SHA-256 PRE y POST en una sola lectura de solo lectura, con dictamen de integridad por algoritmo | `core/hash_verifier.py` |
| **Parser en Streaming** | Lectura de `.evtx` con python-evtx registro a registro, XML seguro (sin XXE), normalización y timeline UTC | `parser/`, `analysis/timeline.py` |
| **Motor de Correlación MITRE ATT&CK** | Catálogo de Event IDs, sesiones, resolución de SID y 17 detectores correlacionados con técnicas ATT&CK | `analysis/` |
| **GUI CustomTkinter** | Interfaz multihilo con dashboard, timeline, centro de amenazas, modo oscuro/claro y arrastrar y soltar | `gui/` |
| **Generador de Informes** | Informe técnico pericial (estructura UNE 197010, agnóstico de jurisdicción) centrado en la cronología y la interpretación de los eventos, en HTML, PDF, JSON y CSV, registrado en la custodia con su SHA-256 | `reporting/` |

## Arquitectura

El flujo de trabajo sigue las cuatro fases de NIST SP 800-86 (recolección, examen, análisis y
reporte). La GUI y la consola comparten el
mismo controlador (`AppController`), que no depende de Tkinter, así que ambos caminos
producen exactamente el mismo resultado y se prueban igual.

```mermaid
flowchart LR
    subgraph UI[Presentación]
        GUI[GUI CustomTkinter<br/>gui/app.py + views]
        CLI[Consola<br/>main.py]
    end
    CTL[AppController<br/>gui/controller.py]
    subgraph E13[Casos, custodia y hashes · core]
        CASE[case_manager<br/>caso + custodia]
        EVI[evidence<br/>cabecera EVTX]
        HASH[hash_verifier<br/>MD5 · SHA-1 · SHA-256]
    end
    subgraph E45[Parser y correlación · parser + analysis]
        RDR[evtx_reader<br/>python-evtx]
        TL[timeline · sessions<br/>sid_resolver]
        DET[detectors<br/>MITRE ATT&CK]
        ST[stats]
    end
    subgraph E6[Generador de informes · reporting]
        MOD[model<br/>11 secciones UNE 197010]
        OUT[HTML · PDF · JSON · CSV]
    end
    GUI --> CTL
    CLI --> CTL
    CTL --> CASE --> EVI --> HASH
    CTL --> RDR --> TL --> DET --> ST
    CTL --> MOD --> OUT
    HASH -. PRE/POST .-> MOD
```

| Paso | Componente | Salida |
|------|------------|--------|
| Alta del caso | Gestión de Casos y Custodia | `cases/<caso>/case.json` con la bitácora encadenada |
| Registro de evidencias | Gestión de Casos + Verificación Criptográfica | Ficha de evidencia y hashes PRE |
| Lectura y timeline | Parser en Streaming | Eventos normalizados en UTC, sesiones y SID |
| Correlación | Motor de Correlación MITRE ATT&CK | Hallazgos, estadísticas y dictamen de riesgo |
| Cierre | Verificación Criptográfica | Hashes POST y dictamen de integridad |
| Informe | Generador de Informes | `cases/<caso>/reports/` (HTML, PDF, JSON, CSV) |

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
| Preservación | Hashes MD5, SHA-1 y SHA-256 PRE y POST con comparación por algoritmo (apartado 5.3 del informe) |
| Cadena de custodia | Bitácora en la que cada entrada contiene el SHA-256 de la anterior; registra alta del caso, evidencias, análisis, verificaciones e informes generados |
| Auditabilidad y repetibilidad | Umbrales de detección documentados en el informe, muestras públicas con SHA-256 publicado y pruebas automatizadas reproducibles |

### NIST SP 800-86: integración forense en la respuesta a incidentes

| Fase NIST | Componente | Qué hace la herramienta |
|-----------|------------|-------------------------|
| Recolección | Gestión de Casos y Custodia, Verificación Criptográfica | Registro del caso, identificación de la evidencia y hashes PRE |
| Examen | Parser en Streaming | Lectura completa con python-evtx, normalización y timeline UTC; errores de lectura contabilizados |
| Análisis | Motor de Correlación MITRE ATT&CK | Catálogo de Event IDs, severidad contextual, sesiones, SID y detectores |
| Reporte | Verificación Criptográfica, Generador de Informes | Hash POST e informe pericial UNE 197010, con el SHA-256 de cada archivo en la custodia |

### UNE 197010:2015: estructura del informe pericial

El informe sigue la estructura formal de un dictamen pericial, sin textos ligados a un país:
encabezado con autoridad destinataria y expediente cuando se indican, declaración de imparcialidad bajo juramento, objeto y proposiciones de la prueba,
alcance y limitaciones, metodología con herramientas y versiones, conclusiones categóricas que
responden a cada proposición y fórmula pericial de cierre con localidad (si se indicó), fecha y firma.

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
apartado 6.4 del informe. Por defecto: 5 fallos en 10 min; spraying con 4 cuentas en 30 min;
horario laboral de 07:00 a 19:00, de lunes a viernes, en hora local UTC-5 (configurable en
`DetectionConfig.utc_offset_hours`).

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


## Descarga directa (Windows)

La forma más rápida de usar la herramienta en Windows 10/11 es la **aplicación portable**
precompilada, que no requiere instalar Python. Descarga
`EVTX-Forensic-Analyzer-v1.3.0-windows-x64.zip` desde la sección de
[**Releases**](https://github.com/aarontrjillo15-bot/evtx-forensic-analyzer/releases). El
`.zip` contiene la carpeta completa de la aplicación:

```
EVTX-Forensic-Analyzer/
├── iniciar.bat                   # lanzador recomendado (desbloquea y abre la aplicación)
├── EVTX-Forensic-Analyzer.exe    # ejecutable principal
├── _internal/                    # Python, librerías, Tcl/Tk, plantillas del informe
├── README.txt                    # uso rápido y aviso de integridad forense
├── LICENSE.txt                   # licencia MIT
└── SHA256SUMS.txt                # SHA-256 de cada archivo de la carpeta (incluidos los anteriores)
```

1. Verifica la integridad del `.zip` comparando su SHA-256 con el publicado en la Release (y
   en el archivo `.sha256` adjunto):

   ```powershell
   Get-FileHash -Algorithm SHA256 .\EVTX-Forensic-Analyzer-v1.3.0-windows-x64.zip
   ```

2. **Extrae el `.zip` en una carpeta local**, por ejemplo `Documentos` o el Escritorio. No
   ejecutes la aplicación desde dentro del `.zip` ni separes el `.exe` de su carpeta
   `_internal`: la carpeta completa es la aplicación (como en RegRipper u otras herramientas
   portables).
3. **Haz doble clic en `iniciar.bat`** dentro de la carpeta extraída. Es la forma recomendada
   de ejecutar la aplicación en Windows: el lanzador desbloquea los archivos de la carpeta y
   abre `EVTX-Forensic-Analyzer.exe`. Los casos se guardan en la carpeta `cases\` junto al
   lugar desde el que se ejecuta.

### Por qué `iniciar.bat` (justificación forense)

Windows marca cada archivo descargado de Internet con la **marca de la web** (*Mark of the
Web*, MOTW): un flujo de datos alternativo NTFS llamado `Zone.Identifier`. SmartScreen y el
Control de aplicaciones inteligente (Smart App Control, SAC) de Windows 11 usan esa marca para
decidir si bloquean un ejecutable. Esta herramienta es de código abierto y **no tiene
certificado de firma de código Authenticode**, así que, con la marca presente, Windows puede
impedir que se cargue el `.exe` o alguna de las bibliotecas de `_internal\`.

`iniciar.bat` sigue el patrón habitual de las herramientas DFIR portables (como `regrip.bat`
en RegRipper). Ejecuta `Unblock-File` de PowerShell sobre la carpeta de la aplicación y sus
subcarpetas, y después inicia el ejecutable:

```bat
powershell -NoProfile -Command "Get-ChildItem -LiteralPath '%~dp0' -Recurse -File | Unblock-File"
start "" "%~dp0EVTX-Forensic-Analyzer.exe"
```

`Unblock-File` **solo elimina el flujo alternativo `Zone.Identifier`**. No modifica el
contenido de ningún archivo, de modo que los hashes SHA-256 de `SHA256SUMS.txt` siguen
coincidiendo antes y después de ejecutarlo; puedes comprobarlo con `Get-FileHash`. El script es
texto plano de pocas líneas y puedes revisarlo antes de usarlo.

> **Limitación honesta.** Quitar la marca de la web resuelve los bloqueos que dependen de ella,
> pero no convierte el programa en un binario firmado. Si Smart App Control está en modo de
> **aplicación** (*enforcement*), Windows puede seguir bloqueando binarios sin firma aunque no
> tengan la marca, porque también evalúa la reputación del archivo en la nube. En ese caso la
> única solución definitiva es distribuir el ejecutable firmado con un certificado de firma de
> código; mientras tanto, usa la instalación desde el código fuente con Python (más abajo).

Alternativa manual: antes de extraer, clic derecho sobre el `.zip` → **Propiedades** → pestaña
**General** → marca la casilla **Desbloquear** → **Aceptar**. Así ningún archivo extraído hereda
la marca. Hazlo, igual que con `iniciar.bat`, solo si el SHA-256 coincide con el publicado.

La aplicación se distribuye en **modo carpeta** (`--onedir`) y no en un único `.exe`
autoextraíble: así no extrae módulos a `%TEMP%` al arrancar, donde Smart App Control
bloqueaba las bibliotecas extraídas.

Cada Release se compila automáticamente en GitHub Actions (`windows-latest`) al publicar un tag
de versión, después de ejecutar la suite completa de pruebas
([`.github/workflows/release.yml`](.github/workflows/release.yml)).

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

**Pantallas pequeñas (VirtualBox, 1024x768 o menos).** En Linux X11 la interfaz reduce su
escala de forma automática (hasta 0,75) cuando la pantalla mide menos de 1200x800, la ventana
principal se limita al área visible y el diálogo del informe nunca supera el 85 % del alto,
con el contenido desplazable con la rueda del ratón y los botones siempre visibles. Para fijar
otra escala a mano, en cualquier sistema operativo:

```bash
EVTX_UI_SCALE=0.8 python main.py    # 0.6 a 2.0; en Windows: set EVTX_UI_SCALE=0.8
```

### Aplicación portable para Windows (PyInstaller, modo carpeta)

Para distribuir la herramienta a equipos sin Python, compílala con PyInstaller desde el entorno
virtual (en Windows):

```powershell
pip install pyinstaller && python tools/build_exe.py
```

El script valida los requisitos, ejecuta `evtx_analyzer.spec` en modo `--onedir` y comprueba
que se haya generado la carpeta `dist/EVTX-Forensic-Analyzer/` con el ejecutable
`EVTX-Forensic-Analyzer.exe`, el directorio de dependencias `_internal/` y las plantillas del
informe. Copia a la raíz de la carpeta el lanzador `iniciar.bat` y el `README.txt` de uso
rápido (desde `packaging/windows/`) y la licencia como `LICENSE.txt`; después escribe en ella
`SHA256SUMS.txt` con el hash de cada archivo, incluidos esos tres, y muestra el
SHA-256 del ejecutable. La aplicación se abre sin consola e incluye las plantillas, los temas
de CustomTkinter, el soporte de arrastrar y soltar y las bibliotecas Tcl/Tk (`tcl8.6`,
`tk8.6`); también admite los subcomandos de consola
(`EVTX-Forensic-Analyzer.exe informe --numero ...`). Distribuye siempre la **carpeta completa**:
el `.exe` no funciona sin `_internal/`. Las carpetas `build/` y `dist/` no se versionan.
PyInstaller no compila de forma cruzada: la versión de Windows se genera en Windows (en Linux,
el mismo comando produce la carpeta para Linux).

### Identidad visual (ícono y logo)

Los recursos gráficos viven en `evtx_analyzer/assets/` y se generan con Pillow a partir de las
imágenes fuente de `evtx_analyzer/assets/source/` (`app_icon.png` y `logo_forensic.png`):

```bash
python tools/build_assets.py
```

El script produce `app.ico` (multicapa: 16, 32, 48, 64, 128 y 256 px) para el ejecutable y la
ventana, `app_icon.png` con fondo transparente, y dos variantes del logo sin fondo:
`logo_light.png` (trazos oscuros, para el modo claro y el informe) y `logo_dark.png` (trazos
claros, para el modo oscuro), más `emblem_light.png` y `emblem_dark.png` con solo el isotipo
(escudo y microscopio, sin texto). La barra lateral muestra el isotipo con `CTkImage`, que
cambia de variante al alternar el modo; el logo completo se reserva al encabezado del informe
HTML, que lo incrusta en el propio archivo. Los archivos
generados están versionados, así que solo hay que volver a ejecutar el script si cambian las
imágenes fuente. `evtx_analyzer.spec` los empaqueta (equivalente a `--add-data`) y usa
`app.ico` como ícono del `.exe` (`--icon`); en el binario se localizan mediante
`sys._MEIPASS`.

> **Tcl/Tk en Windows.** Al ejecutar desde el código fuente, `main.py` define
> automáticamente `TCL_LIBRARY` y `TK_LIBRARY` apuntando a `<sys.base_prefix>\tcl\tcl8.x` y
> `tk8.x` si no están definidas, lo que evita el error *"Can't find a usable init.tcl"* al
> usar entornos virtuales o ciertas terminales.

#### Publicar una versión

Las notas de cada versión viven en `docs/releases/<tag>.md`. Al subir un tag que coincida con
`evtx_analyzer.__version__`, GitHub Actions ejecuta las pruebas, compila la aplicación portable
y crea la Release con la carpeta completa comprimida en
`EVTX-Forensic-Analyzer-<tag>-windows-x64.zip` (artefacto principal), su archivo `.sha256` y
esas notas:

```bash
git tag -a v1.3.0 -m "EVTX Forensic Analyzer 1.3.0"
git push origin v1.3.0
```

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
6. **Generar informe pericial**: botón de la barra lateral (sección *Informe*) o del dashboard; el
   modal permite ajustar los datos del encargo (todos opcionales) y la hora local del informe.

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

| Subcomando | Resultado |
|------------|-----------|
| `nuevo-caso` | Crea `cases/<caso>/` y abre la cadena de custodia |
| `registrar` | Ficha de la evidencia y hashes PRE |
| `analizar` | Timeline, hallazgos, hashes POST y exportaciones en `cases/<caso>/exports/` |
| `verificar` | Recalcula hashes y emite el dictamen de integridad |
| `informe` | Análisis completo e informe en `cases/<caso>/reports/` (o `--salida`) |

Códigos de salida: `0` correcto, `1` error (caso inexistente, archivo no EVTX...), `2` la
evidencia no supera la verificación de integridad.

## Informe técnico pericial (UNE 197010)

| Portada (PDF) | Informe HTML |
|---|---|
| ![Portada del informe](docs/screenshots/16_informe_pdf.png) | ![Informe HTML](docs/screenshots/15_informe_html.png) |

El objetivo central del informe es presentar una **cronología rigurosa** y una
**interpretación precisa** de los eventos identificados:

![Cronología esencial de los hechos](docs/screenshots/17_informe_cronologia.png)

* **Cronología esencial de los hechos** al inicio del informe (sección 1): cada hecho en orden
  temporal estricto, con hora UTC y hora local, su significado en lenguaje natural, la técnica
  MITRE ATT&CK, la cuenta que lo ejecutó y los EventRecordID que lo respaldan.
* **Línea de tiempo forense** (sección 8): correlación cronológica estricta de los eventos altos
  y críticos y de todos los registros que respaldan un hallazgo, con UTC, hora local
  configurable, interpretación, EventRecordID, archivo de origen y referencia al hallazgo (H-NN).
* **Matriz de hallazgos** (sección 7): qué significa cada hallazgo, técnica MITRE ATT&CK,
  usuario activo ejecutor, Event IDs y EventRecordID de respaldo, y cómo **reproducir** la
  conclusión sobre la evidencia original.

**Plantilla agnóstica de jurisdicción.** La autoridad destinataria, el expediente o causa y la
localidad de emisión son **opcionales**: se registran al crear el caso (GUI o
`nuevo-caso --autoridad --expediente --localidad`) y se pueden ajustar en el modal del informe.

| Datos indicados | Encabezado | Fórmula de cierre |
|-----------------|------------|-------------------|
| Ninguno | Informe técnico pericial universal: código del informe (`ITP-<caso>`), caso, fecha, perito y declaración de imparcialidad | *"Este es mi fiel y técnico Informe Pericial, emitido a los [fecha] con base exclusiva en las evidencias y los métodos descritos, que someto a la consideración de quien corresponda; y para que conste, firmo: [perito]..."* |
| Autoridad y expediente | Comparecencia ante la autoridad indicada, con el expediente en el encabezado de cada página | (según la localidad) |
| Localidad | Localidad junto a la fecha y la firma | *"Esta es mi fiel y técnica Información Pericial, que someto al más ilustrado dictamen de la Autoridad Competente en {localidad}, a los [fecha], y para que conste, firmo: [perito]..."* |

| # | Sección | Contenido |
|---|---------|-----------|
| 1 | Resumen ejecutivo | Nivel de compromiso, **cronología esencial de los hechos**, narrativa, KPIs y respuesta breve a cada proposición |
| 2 | Objeto del peritaje y proposiciones de la prueba | Finalidad del encargo y preguntas técnicas a responder |
| 3 | Alcance y limitaciones | Qué se examinó y qué no puede afirmarse con estas fuentes |
| 4 | Antecedentes del caso | Descripción del encargo y sistemas de origen |
| 5 | Fuentes de información y cadena de custodia | Fichas de evidencia, obtención, hashes MD5 / SHA-1 / SHA-256 PRE vs POST y bitácora encadenada |
| 6 | Metodología y entorno técnico | Métodos deductivo, analítico y comparativo; fases NIST; herramientas con versión; umbrales; normas |
| 7 | Análisis forense detallado y hallazgos | Fichas de artefactos, autenticación, **usuario activo** en cada hecho, matriz MITRE ATT&CK con significado y respaldo, fichas técnicas reproducibles y evaluación antiforense |
| 8 | Línea de tiempo forense | Correlación cronológica con hora **UTC** y **hora local configurable**, interpretación, EventRecordID y hallazgo asociado |
| 9 | Conclusiones periciales | PRIMERA, SEGUNDA...: respuesta categórica (SÍ / NO / NO CONSTA) a cada proposición, con su fundamento y fórmula de cierre firmada |
| 10 | Recomendaciones de seguridad y mitigación | Medidas priorizadas vinculadas a los hallazgos |
| 11 | Anexos y glosario técnico | Glosario, catálogo de Event IDs, SID resueltos y sesiones privilegiadas o remotas |

* **Estilo editorial**: fondo blanco, tipografía serif, tablas periciales con cabecera gris y
  el código del informe (y el expediente, si se indicó) en el encabezado de cada página, con
  numeración "Página X de Y".
* **HTML** autocontenido y responsive, con `@media print` (A4, cada sección en página nueva).
  Los datos del registro siempre se escapan: un nombre de usuario malicioso no ejecuta código.
* **PDF** nativo (ReportLab) con portada, índice con páginas y marcadores.
* **JSON** con el modelo completo. **CSV** (`;`, UTF-8 con BOM para Excel) para hallazgos,
  timeline, evidencias, integridad, custodia, cuentas, usuario activo, conclusiones y tramos,
  más un manifiesto con el caso, la versión de la herramienta y el SHA-256 de cada tabla.
* Cada archivo generado queda en la cadena de custodia con su SHA-256 (`INFORME_GENERADO`).
  Los informes contienen datos del caso y **no se versionan** (`.gitignore`).

## Pruebas

```bash
pip install -r requirements-dev.txt
pytest                                  # Windows / Linux con escritorio
xvfb-run -a pytest                      # Linux sin pantalla (incluye las pruebas de la GUI)
```

Las 602 pruebas cubren el núcleo forense, el parser con las muestras reales, cada detector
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
│   ├── core/                   # Gestión de casos y custodia, evidencia, verificación criptográfica
│   ├── parser/                 # Parser en streaming (python-evtx) y XML seguro
│   ├── analysis/               # Motor de correlación: timeline, sesiones, SID, detectores MITRE
│   ├── gui/                    # GUI CustomTkinter: app, vistas, controlador, tema
│   ├── assets/                 # Ícono y logo (claro/oscuro); source/ guarda las imágenes originales
│   └── reporting/              # Generador de informes UNE 197010: modelo, HTML, PDF, JSON, CSV
├── tests/                      # Pruebas (pytest) y fixtures/ con muestras .evtx documentadas
├── evtx_analyzer.spec          # Especificación de PyInstaller (aplicación portable, onedir)
├── .github/workflows/          # release.yml: compila la app portable y publica el .zip al crear un tag
├── packaging/windows/          # iniciar.bat (lanzador) y README.txt de la carpeta portable
├── tools/                      # build_exe.py (app portable), build_assets.py (ícono y logo) y capturas
├── docs/                       # Manual de usuario, guion de demostración, capturas y notas de versión
├── data/samples/               # Lugar para evidencias propias (no versionadas)
└── cases/                      # Casos generados localmente (no versionados)
```

## Créditos

* Autor y mantenedor: **Aaron Alcides Trujillo Villalobos**, estudiante de Ciberseguridad (Universidad Tecnológica de Panamá).
* Muestras de prueba: `security.evtx` y `system.evtx` del proyecto
  [python-evtx](https://github.com/williballenthin/python-evtx) (Apache-2.0). Ver
  [tests/fixtures/README.md](tests/fixtures/README.md).

## Licencia

MIT. Ver [LICENSE](LICENSE).
