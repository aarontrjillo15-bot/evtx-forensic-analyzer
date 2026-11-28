"""Clase base de las vistas."""

from __future__ import annotations

import customtkinter as ctk

from .. import theme as T


class View(ctk.CTkFrame):
    def __init__(self, master, app):
        super().__init__(master, fg_color=T.BG, corner_radius=0)
        self.app = app
        self.ctl = app.controller

    def on_show(self) -> None:
        """Se invoca al mostrar la vista."""

    def on_model_change(self, what: str) -> None:
        """Se invoca cuando cambia el caso o el resultado del análisis."""
