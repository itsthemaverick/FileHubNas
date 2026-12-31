"""Hotspot subsystem (Phase 1).

Import policy: this package never imports WinRT at module scope. The real projections only exist
on Windows and only reach the process through :mod:`filehubnas.hotspot.winrt_imports`, which tests
can replace. That keeps ``import filehubnas.hotspot`` working on Linux so the whole decision
layer stays testable.
"""

from __future__ import annotations

from .contracts import (
    BackendId,
    Capability,
    Client,
    Config,
    Dhcp,
    ErrorKind,
    HotspotBackend,
    HotspotError,
    Lease,
    State,
    Status,
)
from .manager import Event, HotspotManager
from .registry import PREFERENCE, default_backends, select

__all__ = [
    "PREFERENCE",
    "BackendId",
    "Capability",
    "Client",
    "Config",
    "Dhcp",
    "ErrorKind",
    "Event",
    "HotspotBackend",
    "HotspotError",
    "HotspotManager",
    "Lease",
    "State",
    "Status",
    "default_backends",
    "select",
]
