"""``winrt.windows.networking.connectivity``."""

from __future__ import annotations

import enum

from fakes.scenario import SCENARIO, RadioState


class NetworkAdapterState(enum.IntEnum):
    disabled = 0
    up = 1
    down = 2
    initializing = 3
    unknown = 4


class NetworkConnectivityLevel(enum.IntEnum):
    disconnected = 0
    local_access = 1
    internet_access = 2
    constrained_internet_access = 3


class NetworkAdapter:
    """Only the members the hotspot code touches; enough to translate radio/adapter errors."""

    def __init__(self, guid: str = "wi-fi", kind: str = "wi-fi") -> None:
        self._guid = guid
        self._kind = kind

    @property
    def network_adapter_id(self) -> str:
        return self._guid

    @property
    def guid(self):
        return self._guid

    @property
    def is_wireless_lan(self) -> bool:
        return self._kind == "wi-fi"

    @property
    def is_wifi_direct(self) -> bool:
        return self._kind == "wfd"

    @property
    def physical_medium(self) -> str:
        return "802.11" if self._kind == "wi-fi" else "native"

    @property
    def state(self) -> NetworkAdapterState:
        if SCENARIO.radio is RadioState.MISSING:
            return NetworkAdapterState.disabled
        if SCENARIO.radio in (RadioState.OFF, RadioState.AIRPLANE):
            return NetworkAdapterState.disabled
        return NetworkAdapterState.up

    def get_connection_profiles(self):
        from . import ConnectionProfile  # noqa: F401  (kept for API-shape fidelity)

        return []


class ConnectionProfileList(list):
    pass
