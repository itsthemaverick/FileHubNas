"""Subprocess helpers for the ``netsh`` paths.

Rules that matter here:

* ``shell=False`` always. We build argv lists; nothing ever interpolates a user-supplied SSID
  into a command string. An SSID containing ``&`` or ``"`` must not become a command.
* Windows console tools emit the OEM codepage (cp850/cp437) or, on Chinese SKUs, gbk — decoding
  as utf-8 produces mojibake that then fails the SSID comparison.
* A blocked, missing or slow tool is a *result*, not an exception, so callers can degrade to the
  next backend instead of crashing the GUI thread.
"""

from __future__ import annotations

import logging
import os
import shutil
import subprocess
import sys
import threading
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any

log = logging.getLogger("filehubnas.net.subprocess")

_OEM_CODEPAGES = ("utf-8", "mbcs", "cp850", "cp437", "gbk", "cp1252", "latin-1")


@dataclass
class CommandResult:
    argv: tuple[str, ...]
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False
    error: str = ""

    @property
    def ok(self) -> bool:
        return self.returncode == 0 and not self.error and not self.timed_out

    def output(self) -> str:
        return f"{self.stdout}\n{self.stderr}"

    def __str__(self) -> str:  # pragma: no cover
        return f"<{self.argv[0]} rc={self.returncode}>"


def _decode(raw: bytes) -> str:
    for encoding in _OEM_CODEPAGES:
        if encoding == "mbcs" and sys.platform != "win32":
            continue
        try:
            text = raw.decode(encoding)
        except (LookupError, UnicodeDecodeError):
            continue
        # cp437/cp850 decode *anything*; only accept them if the result is mostly printable
        if encoding in ("cp850", "cp437", "latin-1") and sum(
            1 for ch in text if ch.isprintable() or ch in "\r\n\t"
        ) < max(1, int(len(text) * 0.9)):
            continue
        return text
    return raw.decode("ascii", "replace")


_runner: Callable[[Sequence[str], dict[str, Any]], CommandResult] | None = None
_runner_lock = threading.RLock()


def set_runner(runner: Callable[..., CommandResult] | None) -> None:
    """Test seam. ``runner(argv, kwargs) -> CommandResult``."""
    global _runner
    with _runner_lock:
        _runner = runner


def run(
    argv: Sequence[str],
    *,
    timeout: float = 15.0,
    env: dict[str, str] | None = None,
    cwd: str | os.PathLike[str] | None = None,
    stdin: bytes | None = None,
) -> CommandResult:
    """Run a command, never raising. ``argv`` must already be split."""
    argv = tuple(str(part) for part in argv)
    if _runner is not None:
        with _runner_lock:
            return _runner(argv, {"timeout": timeout, "env": env, "cwd": cwd, "stdin": stdin})
    if not shutil.which(argv[0]):
        return CommandResult(argv, 127, "", f"{argv[0]}: not found", error="not-found")
    creation = getattr(subprocess, "CREATE_NO_WINDOW", 0) if sys.platform == "win32" else 0
    try:
        proc = subprocess.run(  # noqa: S603 - argv is constructed by us, never a shell string
            list(argv),
            capture_output=True,
            timeout=timeout,
            env=env,
            cwd=cwd,
            input=stdin,
            shell=False,
            creationflags=creation,
        )
    except subprocess.TimeoutExpired:
        log.warning("command timed out after %ss: %s", timeout, argv)
        return CommandResult(argv, 124, "", "timed out", timed_out=True)
    except OSError as exc:
        log.info("command failed to start: %s (%s)", argv, exc)
        return CommandResult(argv, 126, "", str(exc), error=str(exc))
    result = CommandResult(argv, proc.returncode, _decode(proc.stdout), _decode(proc.stderr))
    log.debug("ran %s -> rc=%s", argv, proc.returncode)
    return result


def is_elevated() -> bool:
    """Best-effort "can we change the firewall?" without spawning `net session` on every call."""
    if sys.platform != "win32":
        return os.geteuid() == 0 if hasattr(os, "geteuid") else False
    try:
        import ctypes

        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:  # noqa: BLE001
        return False


def elevation_hint() -> str:
    return (
        "Right-click FileHubNAS → Run as administrator once, or install with the "
        '"Firewall rule" component ticked.'
    )
