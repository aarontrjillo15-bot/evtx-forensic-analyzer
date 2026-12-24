# Guion de demostración en video

**Producto:** EVTX Forensic Analyzer 1.0. Análisis forense de registros de eventos de Windows.
**Autor:** Aaron Alcides Trujillo Villalobos, estudiante de Ciberseguridad (Universidad Tecnológica de Panamá).
**Duración objetivo:** unos 10 minutos (video de demostración y presentación técnica).

Cada bloque indica lo que **se dice** (narración), lo que **se muestra** en pantalla y el
**resultado esperado** con las muestras incluidas en el repositorio. Las cifras corresponden a
`tests/fixtures/sample_security.evtx` y `sample_system.evtx`.

---

## Preparación (antes de grabar)

- [ ] Entorno virtual activo y dependencias instaladas (`pip install -r requirements.txt`).
- [ ] `pytest` en verde (602 pruebas) para mostrarlo si se solicita.
- [ ] Carpeta `cases/` vacía o con un número de caso nuevo disponible (p. ej., `CASO-2026-0007`).
- [ ] Copias de trabajo de las muestras en una carpeta visible, p. ej. `C:\evidencias\`.
- [ ] Aplicación en **modo oscuro** al iniciar; resolución 1440×900 o superior; zoom del
      sistema al 100 %.
- [ ] Navegador y visor PDF cerrados (se abrirán durante la demo).
- [ ] Notificaciones del sistema desactivadas; micrófono probado.
- [ ] Como respaldo: un informe generado previamente con las muestras (fuera del repositorio)
      y las capturas de `docs/screenshots/` por si falla algo en vivo.

---

## Minuto 0:00 - 2:00 · Introducción, objetivos y normativa

**Se muestra:** portada del README en GitHub (tabla de componentes y diagrama de arquitectura) y
después la aplicación abierta en *Caso y evidencias*.

**Narración:**

> "Buenos días. Presento *EVTX Forensic Analyzer*, una herramienta de escritorio en Python que
> analiza los registros de eventos de Windows, los archivos `.evtx`, siguiendo un proceso
> forense completo y verificable.
>
> El objetivo es que un investigador pueda llevar un caso de principio a fin: registrar la
> evidencia, demostrar que no fue alterada, encontrar actividad maliciosa con respaldo en
> registros concretos y emitir un informe pericial.
>
> La herramienta se apoya en dos normas. **ISO/IEC 27037** guía la identificación, adquisición y
> preservación de la evidencia y la cadena de custodia. **NIST SP 800-86** define las cuatro
> fases del proceso: recolección, examen, análisis y reporte. Y el informe sigue la estructura
> de dictamen pericial de **UNE 197010**, sin atarse a una jurisdicción. La herramienta se organiza en seis componentes:
> gestión de casos y custodia, verificación criptográfica, parser en streaming, motor de
> correlación **MITRE ATT&CK**, interfaz gráfica y generador de informes."

**Mensajes clave:** seis componentes ↔ cuatro fases NIST; la evidencia nunca se modifica (solo lectura);
cada afirmación del informe remite a registros concretos (EventRecordID).

---

## Minuto 2:00 - 4:00 · Preservación: caso, cadena de custodia y hashes PRE

**Se muestra:**

1. Formulario del caso: número `CASO-2026-0007`, nombre *"Intrusión y uso de PsExec en estación
   de trabajo"*, perito, organización *Universidad Tecnológica de Panamá*. Pulsar **Crear
   caso**.
2. Arrastrar `sample_security.evtx` y `sample_system.evtx` a la zona de evidencias.
3. Señalar en cada evidencia: versión **EVTX 3.1**, insignia **DIRTY** e ID `EV-...`.
4. Bajar a **Cadena de custodia**: entradas `CASO_CREADO`, `EVIDENCIA_IDENTIFICADA`,
   `HASH_PRE_ANALISIS`, cada una con su hash encadenado.

**Narración:**

> "Primero registro el caso. Desde este momento todo queda en una **cadena de custodia
> encadenada**: cada entrada guarda el SHA-256 de la anterior, así que borrar o editar una
> entrada rompe la cadena y la herramienta lo detecta.
>
> Al incorporar las evidencias, la herramienta valida la cabecera `ElfFile` y su CRC, identifica
> la versión y marca *dirty* porque estas copias se obtuvieron con el sistema encendido. Además
> calcula **MD5, SHA-1 y SHA-256 PRE** en una sola lectura y en modo de solo lectura. Estos
> hashes son la referencia para demostrar después que el análisis no alteró nada."

**Resultado esperado:** dos evidencias con sus hashes PRE. Por ejemplo, el SHA-256 de
`sample_security.evtx` empieza por `5f29a03c...` y el de `sample_system.evtx` por
`ccb83cfe...` (coinciden con los publicados en `tests/fixtures/README.md`).

---

## Minuto 4:00 - 7:00 · Demostración en vivo: análisis y hallazgos

**Se muestra:**

1. **▶ Analizar evidencias**: la barra inferior muestra *"Procesando registro N de 3.862"* y el
   botón *Cancelar* (mencionar que la interfaz no se congela porque el análisis corre en otro
   hilo).
2. **Dashboard**: 3.862 registros, de ellos 1.159 de interés forense; **13 hallazgos (6
   críticos)**; medidor en **CRÍTICO**; periodo de unos 5 años (2012-2017).
3. **Centro de amenazas**:
   * **Servicio sospechoso instalado: PsExec**. Crítico; T1543.003 / T1569.002; 4 instalaciones
     entre el 2012-04-05 y el 2012-04-06 en `WKS-WIN764BITB`. Pulsar **Ver eventos ›**: la
     timeline muestra los 4 eventos 7045 con `%SystemRoot%\PSEXESVC.EXE`.
   * **Servicio sospechoso instalado: BCWipe service**. Herramienta antiforense de borrado
     seguro (2012-03-15).
   * **Cuenta creada y elevada a administrador: WIN-03DLIIOFRRA\fsir**. Crítico; T1136.001;
     4720 y 4732 en el mismo minuto (2016-07-08 18:15 UTC): patrón de cuenta *backdoor*.
   * Altas de **fsir** y **archir** en *Builtin\Administrators* (T1098), con el SID resuelto a
     nombre.
4. **Timeline**: filtrar por Event ID `4720, 4732`, seleccionar una fila y abrir la pestaña
   **XML original** para mostrar el registro tal como está en el `.evtx`.
5. **Cambiar a ☀ Claro** en la barra lateral y recorrer *Dashboard* y *Centro de amenazas*.
   Volver a **☾ Oscuro**.

**Narración:**

> "El análisis lee los 3.862 registros, los normaliza y construye una línea de tiempo única en
> UTC. Luego reconstruye sesiones, resuelve SID y ejecuta 32 reglas de detección.
>
> El dictamen global es **crítico**. En el equipo `WKS-WIN764BITB` se instaló **PsExec** como
> servicio cuatro veces, que es la técnica de ejecución remota T1569.002, y antes apareció
> **BCWipe**, una herramienta de borrado seguro: un indicio antiforense.
>
> En `WIN-03DLIIOFRRA` se creó la cuenta **fsir** y en el mismo minuto se añadió a
> *Administradores*. Ese patrón de creación y elevación inmediata es típico de una puerta
> trasera. Después ocurre lo mismo con **archir**.
>
> Cada hallazgo no es una opinión: con *Ver eventos* llego a los registros exactos y puedo
> mostrar el XML original del archivo. Y la interfaz tiene modo claro para presentaciones o
> para imprimir."

**Si el tiempo apremia:** omitir el filtro de la timeline; basta con *Ver eventos* en PsExec.

---

## Minuto 7:00 - 9:00 · Integridad POST e informe pericial

**Se muestra:**

1. **Caso y evidencias → Integridad criptográfica**: *"Evidencia íntegra"* con ✓ en MD5,
   SHA-1 y SHA-256 (PRE = POST). Pulsar **↻ Verificar ahora** para repetirlo en vivo.
2. Barra lateral: **Generar informe pericial**. En el modal, completar los **datos
   del encargo**, todos opcionales (autoridad, expediente, localidad, hora local), marcar
   **HTML** y **PDF** y mostrar la lista de 11 secciones. Pulsar **Generar informe**: el
   diálogo final lista los archivos con su SHA-256.
3. Abrir el **PDF**: portada (código del informe, declaración de imparcialidad), sección 1
   con la **cronología esencial de los hechos**, sección 5 (hashes PRE/POST y custodia), sección 7 (usuario activo y matriz MITRE)
   y sección 9 (conclusiones PRIMERA a SEXTA y fórmula de cierre firmada).
4. Abrir el **HTML**: sección 8 (línea de tiempo con UTC, hora local, EventRecordID y hallazgo
   asociado) y mostrar la vista
   de impresión (`Ctrl+P`): cada sección empieza en página nueva y el pie dice "Página X de Y".
5. Volver a la **cadena de custodia**: entradas `HASH_POST_ANALYSIS` e `INFORME_GENERADO` con
   el SHA-256 de cada informe.

**Narración:**

> "Terminado el análisis, la herramienta vuelve a calcular los hashes. Los tres algoritmos
> coinciden exactamente con los PRE: queda **demostrado que la evidencia no se alteró** durante
> el procesamiento, que es el requisito central de preservación de la ISO 27037.
>
> El informe pone en primer plano la cronología y la interpretación de los eventos: cada hecho
> aparece en orden temporal, con su significado, su técnica MITRE, quién lo ejecutó y el
> EventRecordID que permite reproducirlo. Sigue la estructura de **UNE 197010** y es neutral
> respecto de la jurisdicción: autoridad, expediente y localidad son opcionales. Tiene 11
> secciones: resumen
> ejecutivo, objeto y proposiciones de la prueba, alcance y limitaciones, antecedentes, fuentes
> y cadena de custodia, metodología, análisis y hallazgos, línea de tiempo, conclusiones
> periciales, recomendaciones y anexos. Las conclusiones responden de forma categórica a cada
> proposición, y el informe cierra con la fórmula pericial y la firma. Se genera en PDF y HTML
> para lectura, y en JSON y CSV para interoperar con otras herramientas.
>
> Además, el SHA-256 de cada informe se guarda en la cadena de custodia: si alguien modifica
> el PDF después de emitirlo, se puede demostrar."

---

## Minuto 9:00 - 10:00 · Conclusiones y cierre técnico

**Se muestra:** README (tabla de componentes), terminal con `pytest` en verde y
`python main.py --help`.

**Narración:**

> "En resumen, la herramienta cubre el ciclo forense completo con trazabilidad: la evidencia se
> preserva y se verifica, cada hallazgo se mapea a MITRE ATT&CK y remite a registros concretos,
> y el informe queda protegido por su propio hash.
>
> En lo técnico: lectura en streaming con python-evtx, XML procesado sin resolver entidades
> externas, trabajo pesado en hilos secundarios, **602 pruebas automatizadas** y un modo de
> consola para ejecución desatendida (`python main.py analizar` e `informe`).
>
> Como trabajo futuro: incorporar Sysmon y PowerShell, correlación entre varios equipos y
> reglas Sigma. Muchas gracias."

---

## Preguntas frecuentes

| Pregunta | Respuesta breve |
|----------|-----------------|
| ¿Cómo garantiza que la herramienta no altera la evidencia? | Apertura en solo lectura (`mmap`), sin copias ni escrituras sobre el `.evtx`; hashes PRE y POST con tres algoritmos y comparación por algoritmo. |
| ¿Por qué tres algoritmos de hash? | MD5 y SHA-1 por compatibilidad con herramientas y reportes previos; SHA-256 como referencia robusta, porque MD5 y SHA-1 tienen colisiones conocidas. |
| ¿Qué significa *dirty*? | La bandera de la cabecera indica que el registro no se cerró limpiamente; es normal en copias en caliente y se documenta, no invalida la evidencia. |
| ¿Cómo se protege la cadena de custodia? | Cada entrada incluye el SHA-256 de la anterior (encadenamiento); `verify_custody_chain` detecta la primera entrada alterada. |
| ¿Cómo evita falsos positivos? | Severidad contextual: por ejemplo, un servicio solo es crítico si su binario coincide con patrones sospechosos, y las cuentas de sistema (`S-1-5-18`) se excluyen de ciertas reglas. Los umbrales se documentan en el informe. |
| ¿Qué pasa si se borró el log? | Los eventos 1102/104 generan un hallazgo crítico (T1070.001); los saltos de EventRecordID y las brechas temporales se reportan en el apartado 7.6 del informe. |
| ¿Qué limitaciones tiene? | Depende de la política de auditoría del equipo (lo que no se registró no se detecta); analiza Security y System, pero no Sysmon todavía; la hora local de los equipos se normaliza a UTC. |
| ¿Cómo se verifica que funciona? | 602 pruebas: muestras reales con SHA-256 publicado, escenarios de ataque sintéticos para cada detector (fuerza bruta, spraying, Kerberoasting, PtH, borrado de log...) y pruebas de integridad forense (reproducibilidad del informe y cadena de custodia bajo manipulación). |

## Checklist de grabación (YouTube)

- [ ] Título: *"EVTX Forensic Analyzer: análisis forense de registros de Windows (ISO 27037 /
      NIST 800-86 / UNE 197010)"*.
- [ ] Descripción con el enlace al repositorio, minutos clave (0:00 Introducción · 2:00
      Preservación · 4:00 Demo · 7:00 Integridad e informe · 9:00 Conclusiones) y créditos de
      las muestras (python-evtx, Apache-2.0).
- [ ] Ampliar la interfaz al mostrar hashes y XML (zoom de la grabación o lupa).
- [ ] Revisar que no aparezcan datos personales ni rutas privadas en pantalla.
