"""Wire the fake ``winrt`` package into the import seam.

The production code resolves modules by name (``winrt.windows.networking.networkoperators``), so
the fake is installed exactly as the real one would be — same import path, same attribute names.
That means the backends are tested against the shape they will actually meet, not against a mock
that happens to match whatever the test author remembered.
"""

from __future__ import annotations

import importlib
import sys
from pathlib import Path

FAKES_DIR = Path(__file__).resolve().parent
if str(FAKES_DIR) not in sys.path:
    sys.path.insert(0, str(FAKES_DIR))

from filehubnas.hotspot import winrt_imports  # noqa: E402
from filehubnas.hotspot.winrt_imports import Namespace  # noqa: E402

_MODULE_KEYS = {
    "foundation": "winrt.windows.foundation",
    "collections": "winrt.windows.foundation",  # the fake folds collections into foundation
    "networking": "winrt.windows.networking",
    "connectivity": "winrt.windows.networking.connectivity",
    "networkoperators": "winrt.windows.networking.networkoperators",
    "wifi": "winrt.windows.devices.wifi",
    "enumeration": "winrt.windows.devices.wifi",
}


def build_namespace(**skip: bool) -> Namespace:
    """``skip_wifi=True`` models a machine where that projection is missing."""
    modules = {}
    for key, module_name in _MODULE_KEYS.items():
        if skip.get(key) or skip.get(f"skip_{key}"):
            continue
        modules[key] = importlib.import_module(module_name)
    return Namespace(modules)


def install(**skip: bool):
    namespace = build_namespace(**skip)
    winrt_imports.set_namespace(namespace)
    return namespace


def uninstall() -> None:
    winrt_imports.set_namespace(None)
