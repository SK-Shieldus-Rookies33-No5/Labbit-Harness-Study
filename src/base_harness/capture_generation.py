"""In-process change signal for run-local captured response rows."""

from __future__ import annotations

from pathlib import Path
from threading import Lock
from weakref import WeakValueDictionary


class CaptureGeneration:
    __slots__ = ("value", "__weakref__")

    def __init__(self) -> None:
        self.value = 0

    def current(self) -> int:
        with _lock:
            return self.value


_lock = Lock()
_generations: WeakValueDictionary[str, CaptureGeneration] = WeakValueDictionary()


def capture_generation(path: Path | str) -> CaptureGeneration:
    key = str(Path(path).resolve())
    with _lock:
        generation = _generations.get(key)
        if generation is None:
            generation = CaptureGeneration()
            _generations[key] = generation
        return generation


def record_capture(path: Path | str) -> None:
    key = str(Path(path).resolve())
    with _lock:
        generation = _generations.get(key)
        if generation is not None:
            generation.value += 1
