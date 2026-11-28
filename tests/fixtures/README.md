# Fixtures de prueba

| Archivo | Origen | Licencia | SHA-256 |
|---------|--------|----------|---------|
| `sample_security.evtx` | `tests/data/security.evtx` del proyecto [python-evtx](https://github.com/williballenthin/python-evtx) | Apache-2.0 | `5f29a03cf8c1b4bfbd82c4074ccc81ecfe85d7ee15375afc352ed5025c9a4d8d` |
| `sample_system.evtx` | `tests/data/system.evtx` del proyecto [python-evtx](https://github.com/williballenthin/python-evtx) | Apache-2.0 | `ccb83cfefc9038017224cd97b800b66e248fe14529649ddf47907e5a2021449e` |

Contenido relevante:

* **sample_security.evtx**: 2.261 registros (equipo `WIN-03DLIIOFRRA`, 2016-2017).
  Incluye 4624, 4672, 4720, 4722, 4724, 4728, 4732, 4634 y 4647.
* **sample_system.evtx**: 1.601 registros (equipo `WKS-WIN764BITB`, Windows 7 SP1, 2012).
  Incluye 12 instalaciones de servicio (7045) y eventos 6009 de arranque.

Los eventos que no aparecen en estas muestras (4625, 1102, 104, 4697) se prueban con
fragmentos XML sintéticos en `tests/test_xml_normalizer.py`.
