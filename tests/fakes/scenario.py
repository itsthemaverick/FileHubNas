"""Scripted Windows environment shared by the fake ``winrt`` modules and the tests.

Kept outside the fake ``winrt`` package so the package stays a pure API mirror with no imports
of its own (which would create an import cycle the moment a test pokes a knob).
"""

from __future__ import annotations

import enum
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any
from uuid import UUID, uuid4


class RadioState(str, enum.Enum):
    ON = "on"
    OFF = "off"
    AIRPLANE = "airplane"
    MISSING = "missing"


class TetheringStatus(str, enum.Enum):
    DISABLED = "disabled"
    OPERATOR_DISABLED = "operator-disabled"
    INACTIVE = "inactive"
    ACTIVE = "active"
    AUTHENTICATING = "authenticating"
    CONNECTED_NO_INTERNET = "connected-no-internet"


@dataclass
class FakeProfile:
    """A saved Wi-Fi connection Windows would offer as a tethering source."""

    display_name: str
    profile_id: UUID = field(default_factory=uuid4)
    status: TetheringStatus = TetheringStatus.CONNECTED_NO_INTERNET
    adapter_guid: str = "wi-fi"
    ssid: str = ""
    is_wlan: bool = True


@dataclass
class FakeClient:
    mac_address: str
    device_name: str = ""
    ipv4: str | None = None
    is_connected: bool = True


@dataclass
class AsyncOperation:
    """Mimics ``IAsyncOperation[T]``: awaitable *and* blocking via ``get()``.

    The backends support both projections, so the fake must too.
    """

    factory: Callable[[], Any]
    delay: float = 0.0
    error: BaseException | None = None
    completed: Any = None
    _result: Any = None
    _done: bool = False

    def _resolve(self) -> Any:
        if self._done:
            return self._result
        if self.delay:
            time.sleep(self.delay)
        if self.error is not None:
            raise self.error
        self._result = self.factory()
        self._done = True
        return self._result

    def get(self, timeout: float | None = None) -> Any:  # winsdk-style blocking wait
        if timeout is not None and self.delay and self.delay > timeout:
            raise TimeoutError(f"fake async operation exceeded {timeout}s")
        return self._resolve()

    def get_results(self) -> Any:
        return self._resolve()

    def __await__(self):
        result = self._resolve()

        async def _return():
            return result

        return _return().__await__()


def async_op(value: Any = None, *, delay: float = 0.0, error: BaseException | None = None,
             factory: Callable[[], Any] | None = None) -> AsyncOperation:
    """Create a fake ``IAsyncOperation``.

    A callable ``value`` is treated as the *factory* (evaluated when the caller blocks on the
    operation), which is what models Windows deciding the result at completion time rather than at
    call time — the difference the tethering tests depend on.
    """
    if factory is None:
        factory = value if callable(value) else (lambda: value)
    return AsyncOperation(factory=factory, delay=delay, error=error)


@dataclass
class World:
    """Every knob the fake API reads."""

    radio: RadioState = RadioState.ON
    profiles: list[FakeProfile] = field(default_factory=list)
    tethering_capability: str = "enabled"
    #: status the tethering operation reports back
    tethering_outcome: str = "success"
    control_response: str = ""
    #: what StartTetheringOperation "creates": an adapter that appears in the ipconfig dump
    tethering_creates_adapter: bool = True
    tethering_active: bool = False
    tethering_stop_error: BaseException | None = None
    #: legacy Wi-Fi Direct
    wfd_supported: bool = True
    #: a driver that silently ignores legacy mode (real behaviour on some older Atheros cards)
    wfd_legacy_mode_rejected: bool = False
    wfd_publish_outcome: str = "started"
    wfd_creates_adapter: bool = True
    wfd_active: bool = False
    wfd_advertisement: dict[str, Any] = field(default_factory=dict)
    #: the address our Wi-Fi Direct backend writes onto the virtual adapter, if any
    wfd_static_ip: str | None = None
    wfd_static_prefix: int = 24
    #: live adapters, mutated by the fake tethering/wfd operations
    adapters: list[dict[str, Any]] = field(default_factory=list)
    #: scripted netsh/hostednetwork behaviour
    hosted_network_supported: bool = True
    hosted_network_state: str = "not started"
    netsh_script: dict[str, tuple[int, str]] = field(default_factory=dict)
    #: recorded command outputs keyed by exact argv tuple
    arp_table: list[tuple[str, str]] = field(default_factory=list)
    clients: list[FakeClient] = field(default_factory=list)
    #: whether this simulated process can change firewall/interface settings
    elevated: bool = True
    clock_skew_for_start: float = 0.0
    raise_on_start: BaseException | None = None
    #: seconds Windows takes to answer StartTetheringOperation (models a hung radio)
    tethering_start_delay: float = 0.0
    lock: threading.RLock = field(default_factory=threading.RLock)

    def reset(self) -> None:
        with self.lock:
            self.__init__()  # type: ignore[misc]

    # -- helpers used by tests -------------------------------------------------
    def add_wifi_profile(self, name: str = "Homenet", **kwargs) -> FakeProfile:
        if isinstance(kwargs.get("status"), str):
            value = kwargs["status"].replace("_", "-")
            kwargs["status"] = TetheringStatus(value)
        profile = FakeProfile(display_name=name, ssid=kwargs.pop("ssid", name), **kwargs)
        self.profiles.append(profile)
        return profile

    def add_adapter(self, **kwargs) -> dict[str, Any]:
        adapter = {
            "index": len(self.adapters) + 10,
            "name": kwargs.pop("name", f"\\Device\\NPF_fake{len(self.adapters)}"),
            "friendly_name": kwargs.pop("friendly_name", "Wi-Fi"),
            "description": kwargs.pop("description", "Intel(R) Wi-Fi 6 AX201"),
            "mac": kwargs.pop("mac", "3C:7C:3F:11:22:33"),
            "oper_up": kwargs.pop("oper_up", True),
            "dhcp_enabled": kwargs.pop("dhcp_enabled", True),
            "gateway": kwargs.pop("gateway", "192.168.1.1"),
            "dns": kwargs.pop("dns", ("192.168.1.1",)),
            "ipv4": kwargs.pop("ipv4", "192.168.1.50"),
            "prefix": kwargs.pop("prefix", 24),
            "if_type": kwargs.pop("if_type", 71),
        }
        adapter.update(kwargs)
        self.adapters.append(adapter)
        return adapter

    def snapshot(self) -> list[dict[str, Any]]:
        with self.lock:
            return [dict(a) for a in self.adapters]


SCENARIO = World()
WORLD = SCENARIO
