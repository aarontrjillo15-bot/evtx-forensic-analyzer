"""Utilidades de redacción en español para los textos automáticos del análisis e informe."""

from __future__ import annotations

from typing import Optional

#: Plurales irregulares usados en los textos de la herramienta.
_IRREGULAR = {"vez": "veces", "registro": "registros", "inicio de sesión": "inicios de sesión",
              # Préstamos cuyo plural no sigue la regla del español: «ticketes» no existe.
              "ticket": "tickets"}


def plural_word(n: int, singular: str, plural: Optional[str] = None) -> str:
    """Forma singular o plural de ``singular`` según ``n`` (sin el número)."""
    if n == 1:
        return singular
    if plural:
        return plural
    if singular in _IRREGULAR:
        return _IRREGULAR[singular]
    if singular.endswith("z"):
        return singular[:-1] + "ces"
    if singular[-1] in "aeiouáéó":
        return singular + "s"
    if singular.endswith("ón"):
        return singular[:-2] + "ones"
    return singular + "es"


def plural(n: int, singular: str, plural_form: Optional[str] = None,
           number: Optional[str] = None) -> str:
    """``'1 evento'`` / ``'3 eventos'`` / ``'2 veces'`` (``number`` sustituye al número)."""
    return f"{number if number is not None else n} {plural_word(n, singular, plural_form)}"


#: Caracteres que no se ven pero cambian lo que se lee. Los de dirección (U+202E y
#: familia) invierten el texto que los sigue: un archivo llamado «factura‮gpj.exe» se lee
#: en pantalla como «facturaexe.jpg», de modo que quien nombre así un programa consigue
#: que el propio informe pericial muestre el nombre al revés. Los de ancho cero permiten
#: partir o disimular una palabra, y los de control C0 pueden truncar o descolocar la
#: salida. En un peritaje el nombre tiene que leerse como es.
_INVISIBLES = {
    "\u202a": "LRE", "\u202b": "RLE", "\u202c": "PDF", "\u202d": "LRO", "\u202e": "RLO",
    "\u2066": "LRI", "\u2067": "RLI", "\u2068": "FSI", "\u2069": "PDI",
    "\u200e": "LRM", "\u200f": "RLM", "\u061c": "ALM",
    "\u200b": "ZWSP", "\u200c": "ZWNJ", "\u200d": "ZWJ", "\ufeff": "BOM",
}
#: C0 y DEL, salvo tabulador, salto de línea y retorno, que sí son texto legítimo.
_CONTROLES = {chr(c) for c in [*range(0x00, 0x09), 0x0b, 0x0c, *range(0x0e, 0x20), 0x7f]}


def visible_controls(text: str) -> str:
    """Hace visible lo invisible, sin quitar nada.

    Cada carácter que no se ve se sustituye por su nombre entre corchetes angulares
    —``factura<RLO>gpj.exe``—, así que el lector ve exactamente qué hay en la evidencia y
    el texto deja de poder reordenarse solo. No se borra información: la sustitución es
    visible y reversible, que es lo que exige un informe pericial.
    """
    if not text:
        return text
    fuera = []
    for ch in text:
        nombre = _INVISIBLES.get(ch)
        if nombre is not None:
            fuera.append(f"<{nombre}>")
        elif ch in _CONTROLES:
            fuera.append(f"<U+{ord(ch):04X}>")
        else:
            fuera.append(ch)
    return "".join(fuera)


def fmt_redondo(valor: float, unidad: str) -> str:
    """``'3 horas'`` si la cifra es redonda, ``'3,4 horas'`` si no.

    Evita el decimal inútil de «3,0 horas» y «1,0 años», y de paso la falta de concordancia
    de «1 días» y «1 años». La comparten la duración del informe (``fmt_span``) y la
    magnitud del cambio de hora (AF-004), para que la misma cifra no se escriba de dos
    maneras.
    """
    entero = round(valor)
    if abs(valor - entero) < 0.05:
        return plural(entero, unidad)
    return f"{fmt_dec(valor)} {plural_word(2, unidad)}"


def fmt_int(n: int) -> str:
    """Entero con el separador de miles del español: ``1.234``.

    Única implementación del formato: el motor, el informe y la interfaz la comparten para
    que la misma cifra no aparezca escrita de dos maneras.

    Solo para **cantidades**. Un identificador —EventRecordID, Event ID, SID, puerto— se
    escribe sin separador, porque no es una cantidad sino un nombre: el tramo de registros
    ``1-200009`` no se escribe ``1-200.009``.
    """
    return f"{n:,}".replace(",", ".")


def fmt_pct(value: float, decimals: int = 1) -> str:
    """Porcentaje en convención española: ``8,3 %`` (coma decimal y espacio antes del signo).

    Única forma de escribir un porcentaje. El mismo ratio se imprimía como ``8,3 %`` en la
    narrativa, ``8.33 %`` en el HTML y el PDF y ``8.3%`` en el panel: tres formas del mismo
    número. El valor sin formatear sigue en el JSON para quien lo lea con una máquina.
    """
    return f"{value:.{decimals}f}".replace(".", ",") + " %"


def fmt_dec(value: float, decimals: int = 1) -> str:
    """Decimal con la coma del español: ``3,4``.

    Para las magnitudes que lee una persona —horas, segundos, megabytes—. El informe escribía
    «ocurrió 3.4 h antes» y «2.37 MB» con el punto decimal inglés dentro de un texto en
    castellano, al lado de porcentajes que ya se escribían con coma.

    Como ``fmt_int``, es solo para **magnitudes**. Una versión (``1.2.1``), una dirección IP o
    un número de apartado no son magnitudes y se escriben tal cual.
    """
    return f"{value:.{decimals}f}".replace(".", ",")


def capitalize_first(text: str) -> str:
    """Primera letra en mayúscula sin alterar el resto (a diferencia de ``str.capitalize``).

    Solo actúa si el texto **empieza** por letra. Antes buscaba la primera letra saltándose
    lo que hubiera delante, y eso estropeaba las frases que empiezan por otra cosa: «3
    identificadores» salía «3 Identificadores», ««security.evtx» no presenta…» salía
    ««Security.evtx» no presenta…» y «(a) la evidencia», «(A) la evidencia». Una frase que
    empieza por cifra, comilla o paréntesis no lleva mayúscula detrás.
    """
    return text[:1].upper() + text[1:] if text[:1].isalpha() else text


def join_limited(items, limit: int = 12, sep: str = ", ") -> str:
    """Une todos los elementos; si superan ``limit``, añade "... y N más" (sin truncar en silencio)."""
    items = [str(x) for x in items if x is not None and str(x) != ""]
    if len(items) <= limit:
        return sep.join(items)
    return sep.join(items[:limit]) + f"... y {len(items) - limit} más"


def lista_legible(items, maximo: Optional[int] = None, *, cosa: str = "elemento",
                  plural_cosa: Optional[str] = None, ref: str = "",
                  vacio: str = "ninguno") -> str:
    """Enumeración para leer: «a», «a y b», «a, b y c»; con tope, «a, b, c y 7 archivos más».

    Única forma de enumerar en la vista (Bloque 2, 2.5): cuentas, archivos, equipos, IPs,
    identificadores, tareas. No se usa en JSON, CSV ni campos máquina a máquina.

    Args:
        items: elementos; los vacíos se descartan y los repetidos se citan una vez.
        maximo: cuántos se nombran; el resto se resume con su recuento.
        cosa: nombre singular de lo contado (``plural_cosa`` si el plural es irregular).
        ref: dónde está la lista completa («§7.2», «Anexo C»), solo si hay recorte.
        vacio: texto para cero elementos (nunca una cadena vacía dentro de una frase).
    """
    seen = list(dict.fromkeys(str(x) for x in items if x is not None and str(x).strip()))
    if not seen:
        return vacio
    shown = seen[:maximo] if maximo else seen
    rest = len(seen) - len(shown)
    if rest:
        text = (", ".join(shown) + f" y {rest} "
                f"{plural_word(rest, cosa, plural_cosa)} más")
        return f"{text} (ver {ref})" if ref else text
    if len(shown) == 1:
        return shown[0]
    return ", ".join(shown[:-1]) + " y " + shown[-1]
