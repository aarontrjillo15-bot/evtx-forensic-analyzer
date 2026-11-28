"""EVTX Forensic Analyzer.

Herramienta forense de escritorio para el análisis de registros de eventos de
Windows (.evtx), alineada con ISO/IEC 27037 (identificación, recolección,
adquisición y preservación de evidencia digital) y NIST SP 800-86 (integración
de técnicas forenses en la respuesta a incidentes).

Arquitectura en 6 etapas:
    1. Gestión del caso           -> core.case_manager
    2. Identificación de evidencia -> core.evidence
    3. Verificación de integridad  -> core.hash_verifier
    4. Análisis especializado      -> parser / analysis (Fase 2)
    5. Generación de hallazgos     -> analysis (Fase 3)
    6. Generación del informe      -> reporting (Fase 5)
"""

__app_name__ = "EVTX Forensic Analyzer"
__version__ = "0.1.0"
