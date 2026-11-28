"""Interfaz gráfica (CustomTkinter, modo oscuro, multihilo)."""


def run(cases_dir: str = "cases") -> None:
    """Abre la aplicación de escritorio."""
    from .app import run as _run
    _run(cases_dir)
