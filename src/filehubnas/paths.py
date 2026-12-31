"""Filesystem locations.

Layout rules:
* app data (settings, db, logs, generated QR pngs) -> ``%LOCALAPPDATA%\\FileHubNAS`` on Windows,
  ``~/.local/share/filehubnas`` elsewhere (XDG respected).
* the *shared folder* is user-chosen and never lives under app data — the installer must be
  unable to delete it even by accident, so nothing in this module ever hands out a path that
  could be mistaken for one.
* ``resource_path`` is the single place that understands PyInstaller's ``sys._MEIPASS``, so
  templates/static work identically from source and from ``dist/FileHubNas/_internal``.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

from . import appinfo


def app_data_dir() -> Path:
    override = os.environ.get("FILEHUBNAS_DATA_DIR")
    if override:
        return Path(override).expanduser().resolve()
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / appinfo.APP_NAME
    xdg = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    return Path(xdg) / appinfo.APP_ID


def log_dir() -> Path:
    return app_data_dir() / "logs"


def qr_dir() -> Path:
    return app_data_dir() / "qr"


def db_path() -> Path:
    return app_data_dir() / "filehub.db"


def config_path() -> Path:
    return app_data_dir() / "settings.json"


def ensure_dirs() -> None:
    for maker in (app_data_dir, log_dir, qr_dir):
        maker().mkdir(parents=True, exist_ok=True)


def resource_path(*parts: str) -> Path:
    """Path to a file bundled with the app (works frozen and from source)."""
    base = getattr(sys, "_MEIPASS", None)
    if base:
        candidate = Path(base)
        # PyInstaller puts --add-data targets in _internal on 6.x, at the root on 5.x.
        for root in (candidate, candidate / "_internal"):
            probe = root.joinpath(*parts)
            if probe.exists():
                return probe
    return Path(__file__).resolve().parent.joinpath(*parts)


def executable_path() -> Path:
    """The thing to point a firewall rule / shortcut at."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable)
    entry = sys.argv[0] if sys.argv and sys.argv[0] else __file__
    return Path(entry).resolve()
