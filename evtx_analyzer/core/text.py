"""Utilidades de redacción en español para los textos automáticos del análisis e informe."""

from __future__ import annotations

from typing import Optional

#: Plurales irregulares usados en los textos de la herramienta.
_IRREGULAR = {"vez": "veces", "registro": "registros", "inicio de sesión": "inicios de sesión"}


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


def capitalize_first(text: str) -> str:
    """Primera letra en mayúscula sin alterar el resto (a diferencia de ``str.capitalize``)."""
    for i, ch in enumerate(text):
        if ch.isalpha():
            return text[:i] + ch.upper() + text[i + 1:]
    return text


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
