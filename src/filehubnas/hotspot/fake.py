"""A simulated Windows Wi-Fi environment — the offline half of the Phase 1 proof of concept.

This is *not* a mock of the code under test. :class:`SimulatedBackend` deliberately drives the
same code as the real backends: it injects an adapter table into
:func:`filehubnas.hotspot.adapterinfo.set_provider` and then calls the production
``ipdetect.detect_with_retry``. So when the PoC prints a detected address on Linux, that address
came out of the real scoring logic, which means the detection code is exercised before anyone owns
a laptop with a radio.

``kind="tethering"`` reproduces Windows' behaviour (a virtual adapter appears with a DHCP server);
``kind="wifidirect"`` reproduces the harder case (adapter appears with *no* address, and the
backend has to configure one).
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field

from .adapterinfo import AF_INET, AdapterInfo, InterfaceAddress, set_provider
from .contracts import (
    BackendId,
    Capability,
    Client,
    ClientSource,
    Config,
    Dhcp,
    ErrorKind,
    HotspotError,
    Lease,
    State,
    Status,
)
from .ipdetect import (
    Hints,
    client_static_instructions,
    detect_with_retry,
    verify_for_serving,
)

log = logging.getLogger("filehubnas.hotspot.fake")


def _adapter(**kwargs) -> AdapterInfo:
    """Build an :class:`AdapterInfo` the same way the iphlpapi provider would."""
    ipv4 = kwargs.pop("ipv4", None)
    prefix = kwargs.pop("prefix", 24)
    payload = {
        "index": kwargs.pop("index", 1),
        "name": kwargs.pop("name", "\\Device\\NPF_sim"),
        "friendly_name": kwargs.pop("friendly_name", "Wi-Fi"),
        "description": kwargs.pop("description", "Intel(R) Wi-Fi 6 AX201"),
        "mac": kwargs.pop("mac", "3C:7C:3F:00:00:01"),
        "oper_up": kwargs.pop("oper_up", True),
        "dhcp_enabled": kwargs.pop("dhcp_enabled", True),
        "gateway": kwargs.pop("gateway", None),
        "dns": kwargs.pop("dns", ()),
        "if_type": kwargs.pop("if_type", 71),
    }
    payload.update(kwargs)
    addresses = []
    if ipv4:
        addresses.append(
            InterfaceAddress(
                AF_INET, ipv4, prefix, is_link_local=ipv4.startswith("169.254.")
            )
        )
    return AdapterInfo(source="simulated", addresses=addresses, **payload)


@dataclass
class SimulatedEnvironment:
    """The knobs a real laptop would give us: radio state, saved profiles, adapter behaviour."""

    radio_on: bool = True
    has_connection_profile: bool = True
    softap_capable: bool = True
    hosted_network_supported: bool = True
    wifi_direct_legacy: bool = True
    elevated: bool = True
    #: station adapter the laptop uses to reach a real network (must NOT be chosen)
    upstream: AdapterInfo | None = None
    #: extra adapters that exist before we start (Bluetooth PAN, VPN, ...)
    others: list[AdapterInfo] = field(default_factory=list)
    #: pretend the driver renumbers the AP adapter to something unexpected
    ap_prefix: str = "Local Area Connection*"
    ap_index_base: int = 40
    created: list[AdapterInfo] = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.upstream is None:
            self.upstream = _adapter(
                index=1,
                friendly_name="Wi-Fi",
                description="Intel(R) Wi-Fi 6 AX201 160MHz",
                ipv4="192.168.1.50",
                prefix=24,
                gateway="192.168.1.1",
                dns=("192.168.1.1",),
                mac="3C:7C:3F:11:22:33",
            )

    def table(self) -> list[AdapterInfo]:
        return [a for a in [self.upstream, *self.others, *self.created] if a is not None]

    def install(self) -> None:
        set_provider(self.table)

    def uninstall(self) -> None:
        set_provider(None)

    def add_ap_interface(self, *, ipv4: str | None, prefix: int, friendly_name: str, description: str,
                         dhcp_enabled: bool, mac: str) -> AdapterInfo:
        adapter = _adapter(
            index=self.ap_index_base + len(self.created),
            name=f"\\Device\\NPF_ap{len(self.created)}",
            friendly_name=friendly_name,
            description=description,
            mac=mac,
            ipv4=ipv4,
            prefix=prefix,
            dhcp_enabled=dhcp_enabled,
            gateway=None,
            dns=(),
        )
        self.created.append(adapter)
        return adapter


class SimulatedBackend:
    """Behaves like the real tethering/Wi-Fi Direct paths, without touching Windows."""

    id = BackendId.FAKE

    def __init__(self, env: SimulatedEnvironment | None = None, *, kind: str = "tethering") -> None:
        self.env = env or SimulatedEnvironment()
        self.kind = kind
        self._lease: Lease | None = None
        self._state = State.STOPPED
        self._message = "Simulated hotspot is idle."

    def probe(self) -> Capability:
        if not self.env.radio_on:
            return Capability(
                self.id,
                False,
                "Simulated radio is off.",
                ErrorKind.RADIO_OFF,
            )
        if self.kind == "tethering":
            ok = self.env.has_connection_profile and self.env.softap_capable
            return Capability(
                self.id,
                ok,
                "simulated tethering available" if ok else "simulated tethering unavailable",
                None if ok else ErrorKind.NO_CONNECTION_PROFILE,
                provides_dhcp=True,
                provides_client_list=True,
            )
        ok = self.env.wifi_direct_legacy
        return Capability(
            self.id,
            ok,
            "simulated Wi-Fi Direct available" if ok else "simulated legacy mode unsupported",
            None if ok else ErrorKind.DRIVER_UNSUPPORTED,
            requires_elevation=not self.env.elevated,
            provides_dhcp=False,
        )

    def start(self, config: Config, *, allow_existing: bool = True) -> Lease:
        if self._state.is_active and self._lease:
            if allow_existing:
                return self._lease
            raise HotspotError(ErrorKind.ALREADY_STARTED, "already started", self.id)
        if not self.env.radio_on:
            self._state = State.ERROR
            raise HotspotError(
                ErrorKind.RADIO_OFF, "The Wi-Fi radio is off.", self.id, retryable=True
            )
        self.env.install()
        self._state = State.STARTING
        self._message = f"Simulating {self.kind} access point…"
        if self.kind == "tethering":
            if not self.env.softap_capable:
                self._state = State.ERROR
                raise HotspotError(
                    ErrorKind.DEVICE_NOT_CAPABLE, "Adapter cannot host an AP.", self.id
                )
            if not self.env.has_connection_profile:
                self._state = State.ERROR
                raise HotspotError(
                    ErrorKind.NO_CONNECTION_PROFILE,
                    "Windows has no connection to share.",
                    self.id,
                    retryable=True,
                )
            if not self.env.softap_capable:
                self._state = State.ERROR
                raise HotspotError(ErrorKind.DEVICE_NOT_CAPABLE, "Adapter cannot host an AP.", self.id)
            adapter = self.env.add_ap_interface(
                ipv4="192.168.137.1",
                prefix=24,
                friendly_name=f"{self.env.ap_prefix} 9",
                description="Microsoft Wi-Fi Direct Virtual Adapter",
                dhcp_enabled=True,
                mac="02:00:00:00:09:01",
            )
            dhcp = Dhcp.PROVIDED
        else:
            if not self.env.wifi_direct_legacy:
                self._state = State.ERROR
                raise HotspotError(
                    ErrorKind.DRIVER_UNSUPPORTED,
                    "This driver will not switch Wi-Fi Direct into legacy (access point) mode.",
                    self.id,
                )
            # WFD first shows up with *no* address; we then configure one (needs admin).
            adapter = self.env.add_ap_interface(
                ipv4=None,
                prefix=24,
                friendly_name=f"{self.env.ap_prefix} 12",
                description="Microsoft Wi-Fi Direct Virtual Adapter #2",
                dhcp_enabled=False,
                mac="02:00:00:01:0C:02",
            )
            wanted = "169.254.137.1"
            if self.env.elevated:
                adapter.addresses.append(InterfaceAddress(AF_INET, wanted, 16, True))
                dhcp = Dhcp.AUTO_LINK_LOCAL
            else:
                adapter.addresses.append(InterfaceAddress(AF_INET, "169.254.201.7", 16, True))
                dhcp = Dhcp.STATIC_REQUIRED
        time.sleep(0)  # a real driver needs milliseconds; the tests do not
        detection = detect_with_retry(
            Hints(since=time.time() - 2.0, adapter_index=adapter.index), timeout=3.0, interval=0.2
        )
        if detection is None:
            self._state = State.DEGRADED
            self._message = "Access point is up but no address was detected."
            self._lease = Lease(
                backend=self.id,
                ssid=config.ssid,
                passphrase=config.passphrase,
                dhcp=dhcp,
                detected_via="not-detected",
            )
            return self._lease
        problem = verify_for_serving(detection.ipv4, None, self.env.table())
        if problem:
            self._state = State.ERROR
            raise HotspotError(ErrorKind.IP_BIND_FAILED, problem, self.id)
        self._state = State.RUNNING
        self._message = f"{self.kind} simulated AP “{config.ssid}” serving {detection.ipv4}."
        self._lease = Lease(
            backend=self.id,
            ssid=config.ssid,
            passphrase=config.passphrase,
            band=config.band,
            channel=config.channel,
            ipv4=detection.ipv4,
            prefix_len=detection.prefix_len,
            mac=detection.adapter.mac,
            adapter_index=detection.adapter.index,
            adapter_name=detection.adapter.friendly_name,
            dhcp=dhcp,
            detected_via=detection.via,
            client_instructions=()
            if dhcp is not Dhcp.STATIC_REQUIRED
            else client_static_instructions(detection),
        )
        return self._lease

    def stop(self) -> None:
        self._state = State.STOPPING
        self.env.created.clear()
        self.env.uninstall()
        self._lease = None
        self._state = State.STOPPED
        self._message = "Simulated hotspot stopped; adapter table restored."

    def status(self) -> Status:
        return Status(self._state, self.id, self._lease, self._message)

    def clients(self) -> list[Client]:
        # Phones "join" by being present in the simulated ARP table.
        if self.kind == "tethering":
            return [
                Client("192.168.137.50", "A4:5E:60:11:22:33", "Pixel-7", ClientSource.TETHERING_API),
                Client("192.168.137.51", "F0:18:98:44:55:66", "iPhone", ClientSource.TETHERING_API),
            ]
        return [Client(None, "A4:5E:60:11:22:33", "Pixel-7", ClientSource.ARP)]
