import threading
import time

import pytest

from evtx_analyzer.gui.workers import TaskRunner


class FakeLoop:
    """Simula el bucle de eventos de Tk (after)."""

    def __init__(self):
        self.pending = []

    def after(self, ms, fn):
        self.pending.append(fn)

    def pump(self, timeout=5.0):
        end = time.time() + timeout
        while self.pending and time.time() < end:
            fn = self.pending.pop(0)
            fn()
            time.sleep(0.005)


def test_result_progress_and_main_thread_callbacks():
    loop = FakeLoop()
    runner = TaskRunner(loop.after)
    seen = {}
    main = threading.current_thread()

    def work(rep):
        seen["worker_thread"] = threading.current_thread()
        for i in range(5):
            rep.progress(i / 4, f"paso {i}")
        return 42

    progress = []
    runner.run("t", work, on_progress=lambda f, m: progress.append((f, m)),
               on_done=lambda r: seen.update(result=r, cb_thread=threading.current_thread()))
    assert runner.busy
    loop.pump()
    assert seen["result"] == 42
    assert seen["worker_thread"] is not main and seen["cb_thread"] is main
    assert progress[-1] == (1.0, "paso 4")
    assert not runner.busy


def test_errors_are_delivered():
    loop = FakeLoop()
    runner = TaskRunner(loop.after)
    errors = []
    runner.run("t", lambda rep: 1 / 0, on_error=lambda exc, tb: errors.append((exc, tb)))
    loop.pump()
    assert isinstance(errors[0][0], ZeroDivisionError) and "Traceback" in errors[0][1]


def test_cancellation():
    loop = FakeLoop()
    runner = TaskRunner(loop.after)
    started = threading.Event()
    cancelled = []

    def work(rep):
        started.set()
        while True:
            rep.check()
            time.sleep(0.01)

    handle = runner.run("t", work, on_cancel=lambda: cancelled.append(True))
    started.wait(2)
    handle.cancel()
    loop.pump()
    assert cancelled == [True]


def test_single_task_at_a_time():
    loop = FakeLoop()
    runner = TaskRunner(loop.after)
    gate = threading.Event()
    runner.run("a", lambda rep: gate.wait(2))
    with pytest.raises(RuntimeError):
        runner.run("b", lambda rep: None)
    gate.set()
    loop.pump()
    assert not runner.busy
