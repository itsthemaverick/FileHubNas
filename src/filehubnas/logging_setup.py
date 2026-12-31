"""Logging: rotating file + in-memory ring buffer for the GUI log view.

Deliberately stdlib-only. The GUI reads :func:`recent_records` (a deque) instead of tailing the
file, so the log viewer works before ``ensure_dirs`` has ever run and on a read-only volume.
"""

from __future__ import annotations

import logging
import logging.handlers
import sys
from collections import deque
from pathlib import Path

from . import paths

_configured = False


class RingBufferHandler(logging.Handler):
    """Keeps the last N records in memory for the GUI."""

    def __init__(self, capacity: int = 2000) -> None:
        super().__init__()
        self.buffer: deque[logging.LogRecord] = deque(maxlen=capacity)

    def emit(self, record: logging.LogRecord) -> None:
        try:
            self.buffer.append(record)
        except Exception:  # pragma: no cover - a log handler must never raise
            pass


_ring = RingBufferHandler()

LOG_FORMAT = "%(asctime)s %(levelname)-7s [%(threadName)s] %(name)s: %(message)s"


class ConsoleHandler(logging.Handler):
    """A console handler that resolves ``sys.stderr`` at emit time.

    ``StreamHandler(sys.stderr)`` freezes the stream object, which breaks two real cases: a test
    harness that swaps ``sys.stderr`` per test (the frozen stream gets closed → "--- Logging error
    ---" on every later record) and a PyInstaller ``--noconsole`` build, where ``sys.stderr`` is
    ``None`` at import. Looking the attribute up per record, and swallowing write failures, keeps
    logging a side channel instead of a failure mode. Subclasses ``Handler`` rather than
    ``StreamHandler`` precisely so no stream is captured in ``__init__``.
    """

    def __init__(self, level: int = logging.NOTSET) -> None:
        super().__init__(level)
        self.terminator = "\n"

    def emit(self, record: logging.LogRecord) -> None:
        stream = sys.stderr
        if stream is None:  # windowed build, no console attached
            return
        try:
            stream.write(self.format(record) + self.terminator)
            stream.flush()
        except (OSError, ValueError):  # closed pipe / unwritable handle: drop the line, never raise
            return


def log_file() -> Path:
    return paths.log_dir() / "filehubnas.log"


def setup(level: int = logging.INFO, *, to_console: bool = True) -> logging.Logger:
    global _configured
    root = logging.getLogger("filehubnas")
    if _configured:
        root.setLevel(level)
        return root
    root.setLevel(level)
    root.propagate = False
    formatter = logging.Formatter(LOG_FORMAT)

    _ring.setLevel(logging.DEBUG)
    _ring.setFormatter(formatter)
    root.addHandler(_ring)

    try:
        paths.ensure_dirs()
        file_handler = logging.handlers.RotatingFileHandler(
            log_file(), maxBytes=2_000_000, backupCount=4, encoding="utf-8"
        )
        file_handler.setLevel(logging.DEBUG)
        file_handler.setFormatter(formatter)
        root.addHandler(file_handler)
    except OSError:
        # A log file we cannot write is not a reason to fail to start a hotspot.
        root.warning("could not open log file; continuing with in-memory log only", exc_info=True)

    if to_console:
        console = ConsoleHandler(level)
        console.setFormatter(logging.Formatter("%(levelname)-7s %(name)s: %(message)s"))
        root.addHandler(console)

    _configured = True
    return root


def reset_for_tests() -> None:
    """Drop handlers so the next :func:`setup` rebuilds them (tests swap ``sys.stderr`` freely)."""
    global _configured
    root = logging.getLogger("filehubnas")
    for handler in list(root.handlers):
        if isinstance(handler, ConsoleHandler):
            root.removeHandler(handler)
    _configured = False


def recent_records(limit: int = 200, levelno: int = logging.NOTSET) -> list[logging.LogRecord]:
    records = list(_ring.buffer)
    if levelno > logging.NOTSET:
        records = [r for r in records if r.levelno >= levelno]
    return records[-limit:]


def recent_lines(limit: int = 200) -> list[str]:
    return [_ring.format(r) for r in recent_records(limit)]
