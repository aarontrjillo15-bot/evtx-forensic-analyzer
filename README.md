# EVTX Forensic Analyzer

Herramienta forense de escritorio en Python para el análisis de registros de
eventos de Windows (`.evtx`). Proyecto semestral de **Ciberinformática**
(Prof. Rafael Vejarano, UTP), alineado con **ISO/IEC 27037** y **NIST SP 800-86**.

> Estado: **Fase 2 de 6** (núcleo forense + parser EVTX, timeline y sesiones).

## Arquitectura (6 etapas)

| # | Etapa | Módulo | Estado |
|---|-------|--------|--------|
| 1 | Gestión del caso y cadena de custodia | `evtx_analyzer/core/case_manager.py` | ✅ |
| 2 | Identificación de la evidencia | `evtx_analyzer/core/evidence.py` | ✅ |
| 3 | Verificación de integridad (MD5, SHA-1, SHA-256) | `evtx_analyzer/core/hash_verifier.py` | ✅ |
| 4 | Análisis especializado (python-evtx): parser, timeline, sesiones | `evtx_analyzer/parser/`, `evtx_analyzer/analysis/` | ✅ |
| 5 | Generación de hallazgos | `evtx_analyzer/analysis/` | Fase 3 |
| 6 | Informe HTML / PDF | `evtx_analyzer/reporting/` | Fase 5 |

## Estructura

```
evtx-forensic-analyzer/
├── main.py                     # Punto de entrada (CLI en Fase 1, GUI en Fase 4)
├── requirements.txt / requirements-dev.txt
├── evtx_analyzer/
│   ├── core/                   # Caso, evidencia, hashes, modelo de eventos, catálogo
│   ├── parser/                 # Lectura de .evtx con python-evtx
│   ├── analysis/               # Detectores y estadísticas
│   ├── gui/                    # Interfaz CustomTkinter multihilo
│   └── reporting/templates/    # Plantillas del informe
├── tests/                      # Pruebas unitarias (pytest)
├── data/samples/               # Evidencias de prueba documentadas
├── cases/                      # Casos generados (no versionados)
└── docs/                       # Manuales y capturas
```

## Instalación

```bash
python -m venv .venv
.venv\Scripts\activate          # Windows  (Linux/macOS: source .venv/bin/activate)
pip install -r requirements-dev.txt
pytest
```

> Usa siempre un entorno virtual: algunas distribuciones Linux traen un `setuptools` de sistema
> que no puede compilar la dependencia `hexdump` de python-evtx.

## Uso rápido (CLI, hasta que llegue la GUI en la Fase 4)

```bash
python main.py nuevo-caso --nombre "Intrusión RDP" --investigador "Nombre Apellido"
python main.py registrar --numero CASO-2026-0001 tests/fixtures/sample_security.evtx
python main.py analizar  --numero CASO-2026-0001 EV-XXXXXXXX   # parsing + timeline + hash POST
python main.py verificar --numero CASO-2026-0001 EV-XXXXXXXX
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

## Licencia

MIT. Ver [LICENSE](LICENSE).
