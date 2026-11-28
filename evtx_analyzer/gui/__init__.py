"""Interfaz gráfica (CustomTkinter, modo oscuro, multihilo)."""


def run(cases_dir: str = "cases", appearance: str | None = None) -> None:
    """Abre la aplicación de escritorio (``appearance``: 'dark' o 'light')."""
    from .app import run as _run
    _run(cases_dir, appearance)
