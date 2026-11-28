"""Ejecución de tareas pesadas en hilos secundarios.

Tkinter no es *thread-safe*: ningún hilo secundario puede tocar widgets. El
patrón aplicado es productor/consumidor:

* el trabajo (hash, parsing, filtrado) corre en un ``threading.Thread``;
* informa progreso y resultado a través de una ``queue.Queue``;
* el hilo de la interfaz vacía la cola cada ``POLL_MS`` con ``after()`` y
  actualiza la barra de progreso, de modo que la ventana nunca se congela.

Este módulo no importa Tkinter: ``TaskRunner`` recibe la función ``schedule``
(normalmente ``widget.after``), lo que permite probarlo sin pantalla.
"""

from __future__ import annotations

import queue
import threading
import traceback
from dataclasses import dataclass
from typing import Any, Callable, Optional

POLL_MS = 50


class TaskCancelled(Exception):
    pass


class Reporter:
    """Objeto que recibe la función de trabajo para informar progreso."""

    def __init__(self, q: queue.Queue, cancel_event: threading.Event):
        self._q = q
        self._cancel = cancel_event

    def progress(self, fraction: Optional[float], message: str = "") -> None:
        """``fraction`` en [0, 1], o ``None`` para progreso indeterminado."""
        if fraction is not None:
            fraction = max(0.0, min(1.0, fraction))
        self._q.put(("progress", (fraction, message)))

    def cancelled(self) -> bool:
        return self._cancel.is_set()

    def check(self) -> None:
        if self._cancel.is_set():
            raise TaskCancelled()


@dataclass
class TaskHandle:
    name: str
    thread: threading.Thread
    cancel_event: threading.Event

    def cancel(self) -> None:
        self.cancel_event.set()

    @property
    def running(self) -> bool:
        return self.thread.is_alive()


class TaskRunner:
    """Lanza tareas en segundo plano y entrega sus eventos en el hilo de la GUI."""

    def __init__(self, schedule: Callable[[int, Callable[[], None]], Any]):
        self._schedule = schedule
        self.current: Optional[TaskHandle] = None

    @property
    def busy(self) -> bool:
        """Ocupado hasta que el resultado se entrega en el hilo de la GUI."""
        return self.current is not None

    def run(self, name: str, work: Callable[[Reporter], Any], *,
            on_progress: Optional[Callable[[Optional[float], str], None]] = None,
            on_done: Optional[Callable[[Any], None]] = None,
            on_error: Optional[Callable[[BaseException, str], None]] = None,
            on_cancel: Optional[Callable[[], None]] = None) -> TaskHandle:
        if self.busy:
            raise RuntimeError(f"Ya hay una tarea en curso: {self.current.name}")
        q: queue.Queue = queue.Queue()
        cancel = threading.Event()
        reporter = Reporter(q, cancel)

        def target():
            try:
                q.put(("done", work(reporter)))
            except TaskCancelled:
                q.put(("cancelled", None))
            except BaseException as exc:  # noqa: BLE001 - se reporta a la GUI
                if cancel.is_set() and exc.__class__.__name__ in ("ParseCancelled", "HashCancelled"):
                    q.put(("cancelled", None))
                else:
                    q.put(("error", (exc, traceback.format_exc())))

        thread = threading.Thread(target=target, name=f"task-{name}", daemon=True)
        handle = TaskHandle(name, thread, cancel)
        self.current = handle

        def poll():
            finished = False
            last_progress = None
            try:
                while True:
                    kind, payload = q.get_nowait()
                    if kind == "progress":
                        last_progress = payload  # se pinta solo el más reciente
                        continue
                    finished = True
                    if last_progress and on_progress:
                        on_progress(*last_progress)
                        last_progress = None
                    if kind == "done" and on_done:
                        on_done(payload)
                    elif kind == "error" and on_error:
                        on_error(*payload)
                    elif kind == "cancelled" and on_cancel:
                        on_cancel()
                    break
            except queue.Empty:
                pass
            if last_progress and on_progress:
                on_progress(*last_progress)
            if finished:
                if self.current is handle:
                    self.current = None
            else:
                self._schedule(POLL_MS, poll)

        thread.start()
        self._schedule(POLL_MS, poll)
        return handle
