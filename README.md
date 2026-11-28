# EVTX Forensic Analyzer

Herramienta forense de escritorio en Python para el análisis de registros de
eventos de Windows (`.evtx`). Proyecto semestral de **Ciberinformática**
(Prof. Rafael Vejarano, UTP), alineado con **ISO/IEC 27037** y **NIST SP 800-86**.

> Estado: **Fase 1 de 6** (núcleo forense: caso, evidencia, integridad y modelo de datos).

## Arquitectura (6 etapas)

| # | Etapa | Módulo | Estado |
|---|-------|--------|--------|
| 1 | Gestión del caso y cadena de custodia | `evtx_analyzer/core/case_manager.py` | ✅ |
| 2 | Identificación de la evidencia | `evtx_analyzer/core/evidence.py` | ✅ |
| 3 | Verificación de integridad (MD5, SHA-1, SHA-256) | `evtx_analyzer/core/hash_verifier.py` | ✅ |
| 4 | Análisis especializado (python-evtx) | `evtx_analyzer/parser/` | Fase 2 |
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

## Uso rápido (Fase 1)

```bash
python main.py nuevo-caso --nombre "Intrusión RDP" --investigador "Nombre Apellido"
python main.py registrar --numero CASO-2026-0001 data/samples/Security.evtx
python main.py verificar --numero CASO-2026-0001 EV-XXXXXXXX
```

## Licencia

MIT. Ver [LICENSE](LICENSE).
