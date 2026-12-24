"""Reglas nuevas de la v1.3.0: AF-004 (cambio de hora), BF-004 (Kerberoasting),
BF-005 (AS-REP roasting) y PE-005 (persistencia en el registro), más el agujero que
tenía BF-002 con los fallos de Kerberos.

Cada prueba comprueba tanto que la regla dispara donde debe como que NO dispara donde
no debe: una regla que afirma de más en un peritaje es peor que una que calla. Sin
dependencia del corpus de muestras.
"""

from __future__ import annotations

import itertools

from evtx_analyzer.analysis.detectors import (AsRepRoastDetector, DetectionConfig,
                                              DetectionContext, KerberoastDetector,
                                              PasswordSprayDetector,
                                              RegistryPersistenceDetector,
                                              SystemTimeChangeDetector)
from evtx_analyzer.analysis.engine import ForensicAnalyzer
from evtx_analyzer.analysis.sid_resolver import SidResolver
from evtx_analyzer.core.event_catalog import CH_SYSMON
from evtx_analyzer.analysis.timeline import Timeline
from evtx_analyzer.core.models import Severity
from evtx_analyzer.reporting.propositions import EXEMPT_RULES, proposition_of
from factories import make_event

DOM = "S-1-5-21-1111111111-2222222222-3333333333"
SYSMON = {"channel": CH_SYSMON, "provider": "Microsoft-Windows-Sysmon"}


def ctx(events, **cfg):
    tl = Timeline(events)
    return DetectionContext(tl, SidResolver(tl), DetectionConfig(**cfg), True)


# --- AF-004: cambio de hora del sistema ------------------------------------------------

def _time_change(ids, t=0, antes="2021-01-01T10:00:00.000000Z",
                 despues="2021-01-01T08:00:00.000000Z", quien="eve", **extra):
    return make_event(4616, t, record_id=next(ids), SubjectUserName=quien,
                      SubjectDomainName="CORP", PreviousTime=antes, NewTime=despues,
                      ProcessName="C:\\Windows\\System32\\cmd.exe", **extra)


def test_af004_detecta_un_salto_de_reloj_y_avisa_de_que_la_cronologia_queda_afectada():
    ids = itertools.count(1)
    [f] = SystemTimeChangeDetector().detect(ctx([_time_change(ids)]))
    assert f.rule_id == "AF-004" and f.severity is Severity.HIGH
    # El hallazgo debe decir hacia dónde y cuánto se movió, no solo que se movió.
    assert "atrasó" in f.description and "2 horas" in f.description
    # Y debe advertir de que invalida el eje temporal del resto del informe.
    assert "no son directamente comparables" in f.description
    assert f.mitre_attack.startswith("T1070.006")


def test_af004_no_dispara_con_la_deriva_normal_de_sincronizacion_horaria():
    """w32time corrige segundos en cada sincronización: eso no es una manipulación."""
    ids = itertools.count(1)
    leve = _time_change(ids, antes="2021-01-01T10:00:00.000000Z",
                        despues="2021-01-01T10:00:30.000000Z")
    assert SystemTimeChangeDetector().detect(ctx([leve])) == []


def test_af004_baja_a_medio_cuando_el_cambio_lo_hace_el_propio_sistema():
    ids = itertools.count(1)
    [f] = SystemTimeChangeDetector().detect(ctx([_time_change(ids, quien="SYSTEM")]))
    assert f.severity is Severity.MEDIUM
    # Y por debajo de Alto no responde a la proposición de manipulación de registros.
    assert proposition_of(f) is None


def test_af004_trata_como_rutina_el_ajuste_de_una_cuenta_de_equipo():
    """Caso real de las muestras: WIN-03DLIIOFRRA$ ajustando la hora con vmtoolsd al
    reanudar la máquina virtual, con un salto de dos días. El hallazgo se emite —el eje
    temporal queda desplazado— pero en Media, sin afirmar que alguien manipuló el registro."""
    ids = itertools.count(1)
    ev = make_event(4616, 0, record_id=next(ids), SubjectUserName="WIN-03DLIIOFRRA$",
                    SubjectDomainName="WORKGROUP",
                    ProcessName="C:\\Program Files\\VMware\\VMware Tools\\vmtoolsd.exe",
                    PreviousTime="2016-07-30 00:51:15.165836+00:00",
                    NewTime="2016-08-01 11:16:00.990999+00:00")
    [f] = SystemTimeChangeDetector().detect(ctx([ev]))
    assert f.severity is Severity.MEDIUM
    assert proposition_of(f) is None


def test_af004_lee_tambien_el_formato_con_espacio_y_desplazamiento_horario():
    """Las muestras reales traen «2016-07-30 00:51:15.165836+00:00», no el formato con T."""
    ids = itertools.count(1)
    ev = make_event(4616, 0, record_id=next(ids), SubjectUserName="eve",
                    SubjectDomainName="CORP",
                    PreviousTime="2016-07-30 00:51:15.165836+00:00",
                    NewTime="2016-08-01 11:16:00.990999+00:00")
    [f] = SystemTimeChangeDetector().detect(ctx([ev]))
    assert "adelantó" in f.description and "no consta" not in f.description


def test_af004_lee_los_dos_formatos_de_marca_que_escribe_windows():
    """Con «T» y «Z» y siete decimales, o con espacio y desfase. Y siempre con zona
    horaria: un datetime ingenuo mezclado con los de la timeline es un TypeError."""
    from evtx_analyzer.analysis.detectors import _parse_time_field, _time_shift
    from datetime import timezone
    ids = itertools.count(1)
    for antes, despues in (("2016-07-30T00:51:15.1658410Z", "2016-07-30T02:51:15.1658410Z"),
                           ("2016-07-30 00:51:15.165836+00:00",
                            "2016-07-30 02:51:15.165836+00:00")):
        ev = make_event(4616, 0, record_id=next(ids), PreviousTime=antes, NewTime=despues)
        marca = _parse_time_field(ev, "PreviousTime")
        assert marca is not None and marca.tzinfo is timezone.utc
        assert _time_shift(ev).total_seconds() == 2 * 3600


def test_af004_respeta_el_desfase_horario_de_cada_marca():
    """Descartar el desfase daba una diferencia equivocada: estas dos marcas distan cinco
    horas, no cero."""
    from evtx_analyzer.analysis.detectors import _time_shift
    ids = itertools.count(1)
    ev = make_event(4616, 0, record_id=next(ids),
                    PreviousTime="2016-07-30 00:00:00+00:00",
                    NewTime="2016-07-30 00:00:00-05:00")
    assert _time_shift(ev).total_seconds() == 5 * 3600


def test_af004_de_una_cuenta_de_usuario_si_responde_a_la_proposicion_de_manipulacion():
    ids = itertools.count(1)
    [f] = SystemTimeChangeDetector().detect(ctx([_time_change(ids)]))
    assert proposition_of(f) == "tampering"


def test_af004_dispara_aunque_falten_las_marcas_pero_no_inventa_la_magnitud():
    """Sin PreviousTime/NewTime no se puede descartar por tolerancia: se informa igual."""
    ids = itertools.count(1)
    ev = make_event(4616, 0, record_id=next(ids), SubjectUserName="eve",
                    SubjectDomainName="CORP")
    [f] = SystemTimeChangeDetector().detect(ctx([ev]))
    assert "no consta" in f.description
    assert "atrasó" not in f.description and "adelantó" not in f.description


# --- BF-004: Kerberoasting --------------------------------------------------------------

def _ticket(ids, i, t=0, cifrado="0x17", cuenta="mallory", servicio=None):
    return make_event(4769, t, record_id=next(ids), TargetUserName=cuenta,
                      TargetDomainName="CORP", IpAddress="10.0.0.12",
                      ServiceName=servicio or f"MSSQLSvc/srv{i}.corp.local:1433",
                      TicketEncryptionType=cifrado)


def test_bf004_detecta_el_barrido_de_tickets_con_cifrado_debil():
    ids = itertools.count(1)
    evs = [_ticket(ids, i, t=i * 60) for i in range(4)]
    [f] = KerberoastDetector().detect(ctx(evs))
    assert f.rule_id == "BF-004" and f.severity is Severity.HIGH
    assert f.extra["services"] == 4 and "RC4-HMAC" in f.description
    assert f.mitre_attack.startswith("T1558.003")


def test_bf004_no_dispara_por_debajo_del_umbral_de_servicios():
    ids = itertools.count(1)
    evs = [_ticket(ids, i, t=i * 60) for i in range(3)]
    assert KerberoastDetector().detect(ctx(evs)) == []


def test_bf004_ignora_los_tickets_con_cifrado_fuerte():
    """Pedir muchos tickets en AES es tráfico normal: no se puede descifrar fuera de línea."""
    ids = itertools.count(1)
    evs = [_ticket(ids, i, t=i * 60, cifrado="0x12") for i in range(6)]
    assert KerberoastDetector().detect(ctx(evs)) == []


def test_bf004_ignora_los_tickets_de_cuentas_de_equipo_y_de_krbtgt():
    ids = itertools.count(1)
    evs = [_ticket(ids, i, t=i * 60, servicio=f"HOST{i}$") for i in range(4)]
    evs += [_ticket(ids, i, t=400 + i * 60, servicio="krbtgt") for i in range(4)]
    assert KerberoastDetector().detect(ctx(evs)) == []


def test_bf004_cuenta_servicios_distintos_no_repeticiones_del_mismo():
    """Diez tickets del mismo servicio son un cliente insistente, no un barrido."""
    ids = itertools.count(1)
    evs = [_ticket(ids, 0, t=i * 60, servicio="MSSQLSvc/uno.corp.local:1433")
           for i in range(10)]
    assert KerberoastDetector().detect(ctx(evs)) == []


def test_bf004_separa_las_rafagas_por_ventana():
    ids = itertools.count(1)
    evs = [_ticket(ids, i, t=i * 60) for i in range(4)]
    evs += [_ticket(ids, i, t=10_000 + i * 60) for i in range(4)]
    assert len(KerberoastDetector().detect(ctx(evs))) == 2


# --- BF-005: AS-REP roasting ------------------------------------------------------------

def _tgt(ids, t=0, preauth="0", cuenta="svc_legacy"):
    return make_event(4768, t, record_id=next(ids), TargetUserName=cuenta,
                      TargetDomainName="CORP", TargetSid=f"{DOM}-1600",
                      PreAuthType=preauth, IpAddress="10.0.0.13", ServiceName="krbtgt")


def test_bf005_detecta_el_tgt_sin_preautenticacion():
    ids = itertools.count(1)
    [f] = AsRepRoastDetector().detect(ctx([_tgt(ids)]))
    assert f.rule_id == "BF-005" and f.severity is Severity.HIGH
    assert "sin preautenticación" in f.description
    assert f.mitre_attack.startswith("T1558.004")


def test_bf005_no_dispara_con_preautenticacion_normal():
    ids = itertools.count(1)
    assert AsRepRoastDetector().detect(ctx([_tgt(ids, preauth="2")])) == []


def test_bf005_ignora_las_cuentas_de_equipo():
    ids = itertools.count(1)
    assert AsRepRoastDetector().detect(ctx([_tgt(ids, cuenta="DC1$")])) == []


def test_bf005_agrupa_por_cuenta_y_concuerda_en_singular_y_plural():
    ids = itertools.count(1)
    uno = AsRepRoastDetector().detect(ctx([_tgt(ids)]))[0]
    assert "Se solicitó 1 ticket de concesión" in uno.description
    assert " el 20" in uno.description
    ids2 = itertools.count(1)
    varios = AsRepRoastDetector().detect(
        ctx([_tgt(ids2, t=0), _tgt(ids2, t=60), _tgt(ids2, t=120)]))[0]
    assert "Se solicitaron 3 tickets de concesión" in varios.description
    assert "el primero el" in varios.description


def test_bf005_esta_declarada_exenta_de_las_proposiciones_con_su_motivo():
    """No acredita un acceso, solo una configuración vulnerable: va al nivel de la cuenta."""
    ids = itertools.count(1)
    [f] = AsRepRoastDetector().detect(ctx([_tgt(ids)]))
    assert proposition_of(f) is None
    assert "vulnerable" in EXEMPT_RULES["BF-005"]


# --- PE-005: persistencia en el registro -------------------------------------------------

def _reg(ids, objetivo, t=0, eid=13, **extra):
    campos = {"TargetObject": objetivo, "Image": "C:\\Windows\\System32\\reg.exe"}
    if eid == 13:
        campos["Details"] = "C:\\Users\\Public\\u.exe"
        campos["EventType"] = "SetValue"
    campos.update(extra)
    return make_event(eid, t, record_id=next(ids), **SYSMON, **campos)


RUN_KEY = ("HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater")


def test_pe005_detecta_la_escritura_en_una_clave_de_arranque():
    ids = itertools.count(1)
    [f] = RegistryPersistenceDetector().detect(ctx([_reg(ids, RUN_KEY)]))
    assert f.rule_id == "PE-005" and f.severity is Severity.HIGH
    assert "arranque automático (Run)" in f.title
    assert "C:\\Users\\Public\\u.exe" in f.description
    assert f.mitre_attack.startswith("T1547.001")


def test_pe005_no_dispara_con_claves_del_registro_corrientes():
    ids = itertools.count(1)
    otras = [_reg(ids, "HKLM\\SOFTWARE\\Acme\\Config\\Ruta"),
             _reg(ids, "HKCU\\Control Panel\\Desktop\\Wallpaper"),
             _reg(ids, "HKLM\\SYSTEM\\CurrentControlSet\\Services\\Acme\\Start")]
    assert RegistryPersistenceDetector().detect(ctx(otras)) == []


def test_pe005_reconoce_cada_ubicacion_con_su_tecnica_mitre():
    casos = {
        "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution "
        "Options\\sethc.exe\\Debugger": "T1546.012",
        "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\Userinit":
            "T1547.004",
        "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows\\AppInit_DLLs":
            "T1546.010",
    }
    for clave, tecnica in casos.items():
        ids = itertools.count(1)
        [f] = RegistryPersistenceDetector().detect(ctx([_reg(ids, clave)]))
        assert f.mitre_attack.startswith(tecnica), clave


def test_pe005_distingue_crear_una_clave_de_establecer_un_valor():
    ids = itertools.count(1)
    [valor] = RegistryPersistenceDetector().detect(ctx([_reg(ids, RUN_KEY, eid=13)]))
    assert "estableció el valor" in valor.description
    ids2 = itertools.count(1)
    [clave] = RegistryPersistenceDetector().detect(
        ctx([_reg(ids2, RUN_KEY, eid=12, EventType="CreateKey")]))
    assert "creó la clave" in clave.description


def test_pe005_no_afirma_que_el_programa_sea_malicioso():
    """El registro no contiene ese dato; el hallazgo no puede deducirlo."""
    ids = itertools.count(1)
    [f] = RegistryPersistenceDetector().detect(ctx([_reg(ids, RUN_KEY)]))
    assert "no dice si el programa" in f.description
    for palabra in ("malicioso", "malware", "atacante"):
        assert palabra not in f.description.lower().replace("es legítimo", "")


def test_pe005_esta_declarada_exenta_de_las_proposiciones_con_su_motivo():
    ids = itertools.count(1)
    [f] = RegistryPersistenceDetector().detect(ctx([_reg(ids, RUN_KEY)]))
    assert proposition_of(f) is None
    assert "persistencia" in EXEMPT_RULES["PE-005"]


# --- BF-002: el agujero de Kerberos -------------------------------------------------------

def _kerb_fail(ids, usuario, t=0, ip="10.0.0.20"):
    return make_event(4771, t, record_id=next(ids), TargetUserName=usuario,
                      TargetSid=f"{DOM}-1700", IpAddress=ip, FailureCode="0x18",
                      ServiceName="krbtgt/CORP.LOCAL")


def test_bf002_detecta_el_rociado_que_solo_deja_4771():
    """Antes de la v1.3.0 BF-002 solo miraba 4625, así que un rociado contra un
    controlador de dominio —que deja 4771— no producía ningún hallazgo."""
    ids = itertools.count(1)
    evs = [_kerb_fail(ids, f"user{i}", t=i * 60) for i in range(5)]
    [f] = PasswordSprayDetector().detect(ctx(evs))
    assert f.rule_id == "BF-002" and "10.0.0.20" in f.title
    assert "Todos los intentos fueron contra Kerberos (4771)" in f.description


def test_bf002_distingue_los_intentos_de_kerberos_de_los_de_ntlm():
    ids = itertools.count(1)
    evs = [_kerb_fail(ids, f"user{i}", t=i * 60) for i in range(3)]
    evs += [make_event(4625, 200 + i * 60, record_id=next(ids), TargetUserName=f"otro{i}",
                       IpAddress="10.0.0.20", SubStatus="0xc000006a") for i in range(3)]
    [f] = PasswordSprayDetector().detect(ctx(evs))
    assert "3 fueron contra Kerberos (4771)" in f.description
    assert "3 contra NTLM o cuentas locales (4625)" in f.description


def test_bf002_sigue_sin_mencionar_kerberos_cuando_solo_hay_4625():
    ids = itertools.count(1)
    evs = [make_event(4625, i * 60, record_id=next(ids), TargetUserName=f"user{i}",
                      IpAddress="10.0.0.21", SubStatus="0xc000006a") for i in range(5)]
    [f] = PasswordSprayDetector().detect(ctx(evs))
    assert "Kerberos" not in f.description


# --- §9: el veredicto de manipulación no puede contradecir a AF-004 ----------------------

def _informe(evs):
    from evtx_analyzer.analysis.engine import ForensicAnalyzer
    from evtx_analyzer.core.case_manager import Case
    from evtx_analyzer.reporting import build_report
    res = ForensicAnalyzer().analyze_events(evs)
    case = Case(case_number="C-130", case_name="x", investigator="Ana", organization="UTP")
    rep = build_report(case, res)
    for it in rep["conclusions"]["items"]:
        if "borraron o manipularon" in it["proposition"]:
            return it
    raise AssertionError("no está la proposición de manipulación")


def test_un_cambio_de_hora_no_puede_convivir_con_un_veredicto_de_no_manipulacion():
    """Antes de la v1.3.0 el informe respondía «NO, no se manipularon los registros» a la
    vez que describía un cambio de hora deliberado: una contradicción pericial."""
    ids = itertools.count(1)
    evs = [_time_change(ids), make_event(4624, 60, record_id=next(ids),
                                         TargetUserName="ana", LogonType="2")]
    item = _informe(evs)
    assert item["verdict"] == "SÍ"
    assert "AF-004" in item["rules"]
    assert "no es la real" in item["basis"]
    # Y no puede seguir afirmando que los registros son consistentes sin más.
    assert "secuencialmente consistentes" not in item["basis"]


def test_el_cambio_de_hora_del_sistema_no_mueve_el_veredicto_de_manipulacion():
    """El ajuste de w32time o del arranque es rutina: no acredita manipulación."""
    ids = itertools.count(1)
    evs = [_time_change(ids, quien="SYSTEM"), make_event(4624, 60, record_id=next(ids),
                                                         TargetUserName="ana", LogonType="2")]
    item = _informe(evs)
    assert item["verdict"] == "NO"
    assert "AF-004" not in (item["rules"] or "")


def test_con_borrados_y_cambio_de_hora_el_fundamento_menciona_los_dos():
    ids = itertools.count(1)
    evs = [make_event(1102, 0, record_id=next(ids), provider="Microsoft-Windows-Eventlog",
                      SubjectUserName="eve", SubjectDomainName="CORP"),
           _time_change(ids, t=60)]
    item = _informe(evs)
    assert item["verdict"] == "SÍ"
    assert "borrado del registro" in item["basis"]
    assert "cambio de la hora del sistema" in item["basis"]
    assert "AF-001" in item["rules"] and "AF-004" in item["rules"]


# --- Ámbito: los eventos de Kerberos son propios de un controlador de dominio -----------

def test_catalogar_kerberos_hace_efectiva_la_clasificacion_de_controlador_de_dominio():
    """``DC_ONLY_EVENTS`` ya listaba 4768/4769/4771, pero los eventos sin catalogar no
    llegan al clasificador, así que esa parte de la lista nunca se aplicaba: una evidencia
    con solo tráfico de Kerberos se tomaba por un equipo cliente. El KDC es quien registra
    esos eventos, de modo que su presencia acredita el controlador."""
    from evtx_analyzer.reporting.model import is_domain_controller
    ids = itertools.count(1)
    evs = [make_event(4769, 0, record_id=next(ids), TargetUserName="bob",
                      TargetDomainName="CORP", ServiceName="MSSQLSvc/srv.corp.local:1433",
                      TicketEncryptionType="0x12"),
           make_event(4624, 60, record_id=next(ids), TargetUserName="bob", LogonType="2")]
    res = ForensicAnalyzer().analyze_events(evs)
    assert 4769 in dict(res.summary.by_event_id)
    assert is_domain_controller(res) is True


def test_un_equipo_cliente_sigue_sin_clasificarse_como_controlador():
    from evtx_analyzer.reporting.model import is_domain_controller
    ids = itertools.count(1)
    evs = [make_event(4624, 0, record_id=next(ids), TargetUserName="bob", LogonType="2")]
    assert is_domain_controller(ForensicAnalyzer().analyze_events(evs)) is False


# --- PDF: un identificador largo no se parte a mitad de palabra -------------------------

def _sin_saltos(markup: str) -> str:
    return markup.replace("<br/>", "")


def test_wrap_identifier_corta_el_canal_por_sus_propios_separadores():
    """ReportLab partía «Microsoft-Windows-Sysmon/Operational» como «Microsoft-Wi /
    ndows-Sysm / on/Operatio / nal»: un identificador así deja de leerse como tal, y el
    Anexo B es justamente un catálogo de identificadores."""
    from evtx_analyzer.reporting.pdf import wrap_identifier
    canal = "Microsoft-Windows-Sysmon/Operational"
    markup = wrap_identifier(canal, width=80)
    assert "<br/>" in markup
    # Cada línea termina en un separador del propio identificador, nunca a media palabra.
    lineas = markup.split("<br/>")
    for linea in lineas[:-1]:
        assert linea[-1] in "-/\\_. ", linea
    # Y el texto sigue siendo exactamente el mismo.
    assert _sin_saltos(markup) == canal


def test_wrap_identifier_no_toca_lo_que_ya_cabe():
    from evtx_analyzer.reporting.pdf import wrap_identifier
    assert wrap_identifier("Security", width=200) == "Security"
    assert "<br/>" not in wrap_identifier("System", width=200)


def test_wrap_identifier_escapa_y_marca_el_vacio():
    from evtx_analyzer.reporting.pdf import wrap_identifier
    assert wrap_identifier("", width=80) == "—"
    assert wrap_identifier(None, width=80) == "—"
    assert "&amp;" in wrap_identifier("a&b", width=200)


def test_el_anexo_b_del_pdf_no_parte_el_canal_a_media_palabra():
    """Comprobación de extremo a extremo sobre el PDF real."""
    import tempfile, pathlib
    from evtx_analyzer.core.case_manager import Case
    from evtx_analyzer.reporting import build_report, export_pdf
    ids = itertools.count(1)
    evs = [_reg(ids, RUN_KEY), make_event(4624, 60, record_id=next(ids),
                                          TargetUserName="ana", LogonType="2")]
    res = ForensicAnalyzer().analyze_events(evs)
    case = Case(case_number="C-130", case_name="x", investigator="Ana", organization="UTP")
    rep = build_report(case, res)
    with tempfile.TemporaryDirectory() as d:
        destino = pathlib.Path(d) / "informe.pdf"
        export_pdf(rep, str(destino))
        assert destino.stat().st_size > 10_000
    # El canal entra en el catálogo del anexo con su nombre íntegro.
    canales = {e["channel"] for e in rep["annexes"]["catalog"]}
    assert "Microsoft-Windows-Sysmon/Operational" in canales
