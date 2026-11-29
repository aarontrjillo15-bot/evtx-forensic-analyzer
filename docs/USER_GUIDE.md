# Manual de usuario: EVTX Forensic Analyzer 1.1

Guía práctica para llevar un caso de principio a fin: registrar el caso, incorporar evidencias,
analizarlas, revisar los hallazgos y emitir el informe pericial. Para la instalación, ver el
[README](../README.md#instalación).

## Índice

1. [Antes de empezar](#1-antes-de-empezar)
2. [La ventana principal](#2-la-ventana-principal)
3. [Crear o abrir un caso](#3-crear-o-abrir-un-caso)
4. [Incorporar evidencias (hashes PRE)](#4-incorporar-evidencias-hashes-pre)
5. [Analizar y verificar la integridad (hashes POST)](#5-analizar-y-verificar-la-integridad-hashes-post)
6. [Dashboard ejecutivo](#6-dashboard-ejecutivo)
7. [Timeline de eventos](#7-timeline-de-eventos)
8. [Centro de amenazas](#8-centro-de-amenazas)
9. [Generar el informe pericial](#9-generar-el-informe-pericial)
10. [Modo oscuro y modo claro](#10-modo-oscuro-y-modo-claro)
11. [Uso desde la consola](#11-uso-desde-la-consola)
12. [Mensajes de error frecuentes](#12-mensajes-de-error-frecuentes)
13. [Buenas prácticas forenses](#13-buenas-prácticas-forenses)
14. [Compilar la aplicación portable para Windows](#14-compilar-la-aplicación-portable-para-windows)

## 1. Antes de empezar

* **Trabaja sobre copias.** Exporta los registros del equipo investigado con
  `wevtutil epl Security C:\evidencias\Security.evtx` (o desde una imagen forense) y analiza esa
  copia. La herramienta nunca modifica los archivos, pero la copia original debe preservarse
  aparte.
* Ten a mano el **número de caso**, el nombre del **perito** y la **organización**: aparecen
  en la portada del informe.
* Para practicar, usa las muestras de `tests/fixtures/` (`sample_security.evtx` y
  `sample_system.evtx`), que contienen actividad real de PsExec, BCWipe y cuentas creadas y
  elevadas a administrador.

## 2. La ventana principal

```bash
python main.py
```

| Zona | Función |
|------|---------|
| Barra lateral: **isotipo** | Escudo y microscopio de la herramienta; cambia de color con el modo claro u oscuro |
| Barra lateral: **Navegación** | Caso y evidencias · Dashboard · Timeline de eventos · Centro de amenazas |
| Barra lateral: **Informe** | Botón *Generar informe pericial* (se activa tras el análisis) |
| Barra lateral: **Caso activo** | Número y nombre del caso, estado (*SIN EVIDENCIA*, *N EVIDENCIA(S)*, *ANALIZADO*) e integridad (*✓ ÍNTEGRA* / *✕ ALTERADA*) |
| Barra lateral: **Apariencia** | Selector *Oscuro / Claro* |
| Barra de estado (inferior) | Progreso de la tarea en curso, porcentaje y botón *Cancelar* |

Todas las tareas largas (hashes, análisis, informe) se ejecutan en segundo plano: la ventana
sigue respondiendo y puedes cancelar el análisis desde la barra de estado.

## 3. Crear o abrir un caso

![Gestión del caso](screenshots/01_caso_preanalisis.png)

1. En **Caso y evidencias**, completa el formulario. Los campos con `*` son obligatorios
   (número, nombre del caso e investigador). El número se propone automáticamente
   (`CASO-AAAA-NNNN`).
2. Pulsa **Crear caso**. Se crea la carpeta `cases/<número>/` y la primera entrada de la
   cadena de custodia (`CASO_CREADO`).
3. Para continuar un caso existente, elígelo en la lista desplegable superior y pulsa
   **Abrir caso**. **＋ Nuevo** limpia el formulario.
4. Si cambias datos del caso, pulsa **Guardar cambios**; el cambio queda registrado en la
   custodia.

## 4. Incorporar evidencias (hashes PRE)

1. **Arrastra** los archivos `.evtx` a la zona *"Arrastra archivos .evtx aquí"* o haz clic en
   ella para abrir el explorador.
2. Por cada archivo la herramienta:
   * valida la firma `ElfFile`, el CRC de la cabecera y la versión (p. ej., 3.1);
   * marca **DIRTY** si el registro no se cerró limpiamente (habitual en copias en caliente);
   * calcula **MD5, SHA-1 y SHA-256 PRE** en una sola lectura;
   * registra `EVIDENCIA_IDENTIFICADA` y `HASH_PRE_ANALISIS` en la cadena de custodia.
3. Un archivo que no es EVTX se rechaza con un mensaje claro y no se registra.

![Error de archivo no válido](screenshots/09_error_archivo.png)

## 5. Analizar y verificar la integridad (hashes POST)

1. Pulsa **▶ Analizar evidencias**. La barra de estado indica el avance real
   ("Procesando registro 1.500 de 3.862 · sample_security.evtx").

   ![Análisis en progreso](screenshots/02_analisis_en_progreso.png)

2. Al terminar, la herramienta recalcula los hashes (**POST**) de cada evidencia y los compara
   con los PRE. La tarjeta **Integridad criptográfica** muestra el resultado por algoritmo, con
   un botón *Copiar* para cada hash.

   ![Integridad PRE/POST](screenshots/04_caso_integridad.png)

3. **↻ Verificar ahora** repite la comprobación en cualquier momento (queda en la custodia como
   `HASH_MANUAL`).
4. La sección **Cadena de custodia** lista todas las acciones con fecha UTC, responsable y
   hash encadenado, y muestra *CADENA VERIFICADA* si nadie la alteró.

## 6. Dashboard ejecutivo

![Dashboard](screenshots/03_dashboard.png)

* **KPIs**: total de eventos (y cuántos son de interés forense), alertas críticas, usuarios
  únicos y periodo cubierto por la evidencia.
* **Dictamen de riesgo global**: la severidad máxima de los hallazgos, con su explicación.
* **Eventos por severidad** (donut), **distribución por categoría** y **actividad en el
  tiempo**.
* **Autenticación**: logons exitosos y fallidos, tasa de fallo y sesiones remotas o
  privilegiadas.
* Al desplazarte hacia abajo: **Top 5 usuarios e IPs** con eventos y fallos.

  ![Top 5](screenshots/03b_dashboard_tops.png)

## 7. Timeline de eventos

![Timeline](screenshots/05_timeline.png)

* **Filtros**: texto libre (usuario, IP, proceso, servicio), Event IDs (`4624, 4625`),
  severidad mínima (*Todas*, *≥ Bajo*, *≥ Medio*, *≥ Alto*, *Crítico*), cuenta y rango de fechas
  (`AAAA-MM-DD [HH:MM]`). *Solo eventos forenses* oculta los eventos fuera del catálogo.
  Pulsa **Aplicar filtros** o Enter; **Limpiar** restablece todo.
* **Paginación** de 100, 250 o 500 filas.
* **Inspector** (panel derecho), al seleccionar una fila:
  * *Detalles*: fecha UTC, Event ID, severidad, categoría, interpretación en lenguaje natural,
    equipo, Record ID, cuenta, tipo de logon e IP de origen.
  * *EventData*: todos los campos del evento.
  * *XML original*: el registro tal como está en el `.evtx`, leído bajo demanda, con *Copiar
    XML*.

  ![Inspector XML](screenshots/06_timeline_xml.png)

* **⇩ Exportar CSV** guarda la vista filtrada.

## 8. Centro de amenazas

![Centro de amenazas](screenshots/07_centro_amenazas.png)

* Cada tarjeta es un **hallazgo** con severidad, regla (p. ej., `PE-001`), categoría, técnicas
  **MITRE ATT&CK**, descripción, periodo, número de eventos de respaldo, cuentas, IPs y una
  **recomendación forense**.
* Los chips superiores filtran por severidad.
* **Ver eventos ›** abre la timeline con exactamente los registros que respaldan el hallazgo.

  ![Eventos de un hallazgo](screenshots/08_hallazgo_eventos.png)

En las muestras incluidas aparecen, entre otros: *Servicio sospechoso instalado: PsExec* y
*BCWipe service* (T1543.003 / T1569.002), *Cuenta creada y elevada a administrador:
WIN-03DLIIOFRRA\fsir* (T1136.001) y altas de `fsir` y `archir` en *Administrators* (T1098).

## 9. Generar el informe pericial

1. Pulsa **Generar informe pericial** (barra lateral) o **⎙ Generar informe** (dashboard).
   Ambos se habilitan cuando el caso ya fue analizado.
2. En el modal:
   * revisa los **datos del encargo**, todos opcionales: autoridad destinataria, expediente o
     causa, entidad solicitante, localidad de emisión, documento y registro profesional del
     perito, y la **hora local** del informe como desfase respecto de UTC (p. ej., `-5`). La
     autoridad, el expediente y la localidad se toman de los datos del caso y, si los cambias
     aquí, se actualizan en el caso. Si los dejas vacíos, el informe usa un encabezado pericial
     técnico universal;
   * marca los **formatos**: HTML, PDF, JSON y CSV (HTML y PDF vienen seleccionados);
   * elige la **carpeta de destino** (por defecto `cases/<caso>/reports/`) y el **nombre** base;
   * **👁 Previsualizar** abre el HTML en el navegador sin registrarlo;
   * **Generar informe** emite los archivos y muestra su SHA-256.

   ![Modal del informe](screenshots/14_informe_modal.png)

3. Cada archivo generado queda en la cadena de custodia (`INFORME_GENERADO`) con su tamaño y
   SHA-256, de modo que cualquier alteración posterior del informe es demostrable.

![Informe HTML](screenshots/15_informe_html.png)

El informe sigue la estructura de **UNE 197010** y no contiene textos ligados a un país. Su
prioridad es la **cronología rigurosa y la interpretación precisa** de los eventos. Abre con un
encabezado pericial (logo de la herramienta, código del informe, caso, perito y declaración de imparcialidad; la
autoridad destinataria y el expediente solo si se indicaron) y continúa en **11 secciones**:

1. Resumen ejecutivo (con la cronología esencial de los hechos)
2. Objeto del peritaje y proposiciones de la prueba
3. Alcance y limitaciones
4. Antecedentes del caso
5. Fuentes de información y cadena de custodia (hashes PRE/POST)
6. Metodología y entorno técnico (métodos deductivo, analítico y comparativo; herramientas con versión)
7. Análisis forense detallado y hallazgos (fichas técnicas, usuario activo, MITRE ATT&CK)
8. Línea de tiempo forense (UTC, hora local configurable, interpretación, EventRecordID y hallazgo)
9. Conclusiones periciales (PRIMERA, SEGUNDA... con respuesta SÍ / NO / NO CONSTA)
10. Recomendaciones de seguridad y mitigación
11. Anexos y glosario técnico

Cierra con la fórmula pericial y la firma del perito. Si se indicó una localidad: *"Esta es mi
fiel y técnica Información Pericial, que someto al más ilustrado dictamen de la Autoridad
Competente en {localidad}, a los [fecha]..."*; si no, una fórmula técnica estándar (*"Este es mi
fiel y técnico Informe Pericial, emitido a los [fecha] con base exclusiva en las evidencias y los
métodos descritos..."*). Cada página muestra el código del informe y la numeración
"Página X de Y". El HTML se puede imprimir a
PDF desde el navegador: cada sección empieza en una página nueva.

> Los informes contienen datos del caso: no los subas al repositorio. `.gitignore` excluye
> `cases/`, `reports/` y cualquier `Informe_*` generado.

## 10. Modo oscuro y modo claro

En **Apariencia** (parte inferior de la barra lateral) elige **☾ Oscuro** o **☀ Claro**. El
cambio es inmediato e incluye gráficos, tablas y el isotipo de la barra lateral, que pasa a
trazos claros en el modo oscuro y a trazos oscuros en el claro. La preferencia se guarda en
`~/.evtx_forensic_analyzer.json`; para usar otra ruta, define la variable de entorno
`EVTX_ANALYZER_SETTINGS`.

| Dashboard | Caso e integridad |
|---|---|
| ![Dashboard claro](screenshots/10_claro_dashboard.png) | ![Caso claro](screenshots/11_claro_caso.png) |
| **Timeline** | **Centro de amenazas** |
| ![Timeline claro](screenshots/12_claro_timeline.png) | ![Amenazas claro](screenshots/13_claro_amenazas.png) |

## 11. Uso desde la consola

Para ejecución desatendida o equipos sin escritorio:

```bash
python main.py nuevo-caso --nombre "Intrusión RDP" --investigador "Nombre Apellido"
python main.py registrar --numero CASO-2026-0001 C:\evidencias\Security.evtx
python main.py analizar  --numero CASO-2026-0001        # analiza todas las evidencias
python main.py informe   --numero CASO-2026-0001 --formatos html,pdf --salida C:\informes
python main.py --help                                   # todos los subcomandos y ejemplos
```

El código de salida es `0` si todo fue correcto, `1` ante un error y `2` si alguna evidencia no
supera la verificación de integridad (útil en scripts).

## 12. Mensajes de error frecuentes

| Mensaje | Causa | Qué hacer |
|---------|-------|-----------|
| *Archivo EVTX no válido* | El archivo no tiene la firma `ElfFile` o está truncado | Verifica que sea un `.evtx` exportado correctamente |
| *Archivo protegido* | Sin permisos de lectura (p. ej., el registro activo de Windows) | Exporta una copia con `wevtutil epl` y analiza la copia |
| *Revise los datos* | Falta un campo obligatorio o un dato tiene formato inválido | Completa los campos marcados con `*` y revisa fechas y nombres |
| *Informe no disponible* | Aún no se ha analizado el caso | Pulsa *Analizar evidencias* primero |
| *✕ ALTERADA* en la integridad | El archivo cambió después del registro | Documenta el hecho; no uses esa copia como evidencia |
| *Windows protegió su PC* / bloqueo de Smart App Control (app portable) | El `.exe` y sus bibliotecas llevan la marca de la web y no están firmados | Abre la aplicación con `iniciar.bat`; si Smart App Control en modo de aplicación sigue bloqueándola, usa la instalación con Python |
| *Can't find a usable init.tcl* (Windows) | Tkinter no encuentra Tcl/Tk desde un entorno virtual | `main.py` lo corrige solo; si persiste, define `TCL_LIBRARY` y `TK_LIBRARY` apuntando a las carpetas `tcl8.6` y `tk8.6` de tu instalación de Python, o usa la aplicación portable |

## 13. Buenas prácticas forenses

* Registra la evidencia **antes** de cualquier otra operación para que el hash PRE refleje el
  estado original.
* No abras ni copies los `.evtx` con otras herramientas durante el análisis.
* Conserva el informe PDF junto con su SHA-256, que figura en la cadena de custodia.
* Las conclusiones dependen de la política de auditoría del equipo: un evento que no se
  registró no puede detectarse. Indícalo en las observaciones del caso.

## 14. Compilar la aplicación portable para Windows

Para usar la herramienta en equipos sin Python (por ejemplo, la estación del laboratorio):

1. En Windows, activa el entorno virtual del proyecto con las dependencias instaladas.
2. Ejecuta:

   ```powershell
   pip install pyinstaller && python tools/build_exe.py
   ```

3. Al terminar, el script confirma que existe la carpeta `dist\EVTX-Forensic-Analyzer\` con
   `EVTX-Forensic-Analyzer.exe` y su directorio de dependencias `_internal\`, copia a su raíz el
   lanzador `iniciar.bat`, un `README.txt` de uso rápido con el aviso de integridad forense y
   la licencia (`LICENSE.txt`), escribe en ella `SHA256SUMS.txt` con el hash de cada archivo
   (incluidos esos tres) y muestra el **SHA-256** del ejecutable. Anota
   ese hash si vas a documentar la versión exacta de la herramienta usada en un peritaje.

La aplicación se compila en **modo carpeta** (`--onedir`): no extrae nada a `%TEMP%` al
arrancar, por lo que el Control de aplicaciones inteligente de Windows 11 no bloquea sus
módulos. Copia o comprime siempre la **carpeta completa**; el `.exe` no funciona separado de
`_internal\`. Se abre como aplicación de escritorio (sin consola) y contiene las plantillas del
informe, los temas, el arrastrar y soltar y Tcl/Tk. Los casos se guardan en la carpeta `cases\`
junto al lugar desde el que se ejecuta. Usa `python tools/build_exe.py --keep` para conservar la
carpeta `build\` si necesitas revisar un error de compilación.

### Ejecutar la aplicación portable: `iniciar.bat`

La forma recomendada de ejecutar la aplicación en Windows es hacer **doble clic en
`iniciar.bat`**, en la raíz de la carpeta extraída. El lanzador sigue el patrón de otras
herramientas DFIR portables (como `regrip.bat` en RegRipper):

1. Ejecuta `Unblock-File` de PowerShell sobre la carpeta de la aplicación y sus subcarpetas.
2. Inicia `EVTX-Forensic-Analyzer.exe` con `start "" "%~dp0EVTX-Forensic-Analyzer.exe"`.

**Justificación forense.** Los archivos descargados de Internet llevan la **marca de la web**
(*Mark of the Web*): un flujo de datos alternativo NTFS llamado `Zone.Identifier`. Como la
herramienta no tiene certificado de firma de código Authenticode, SmartScreen y el Control de
aplicaciones inteligente (Smart App Control) pueden bloquearla por esa marca. `Unblock-File`
solo elimina ese flujo alternativo: **no modifica el contenido de ningún archivo**, por lo que
los hashes de `SHA256SUMS.txt` siguen coincidiendo y la integridad de la herramienta se puede
comprobar antes y después de usar el lanzador. Ejecútalo solo después de verificar el SHA-256
del `.zip` publicado.

**Limitación.** Si Smart App Control está en modo de aplicación (*enforcement*), Windows puede
seguir bloqueando binarios sin firma aunque ya no tengan la marca, porque también consulta su
reputación en la nube. La solución definitiva es un ejecutable firmado; mientras tanto, usa la
instalación desde el código fuente con Python.

Alternativa manual: desbloquea el `.zip` antes de extraerlo (clic derecho → **Propiedades** →
pestaña **General** → **Desbloquear** → **Aceptar**).
