"""``winrt.windows.devices.wifi`` — WiFiAdapter and the Wi-Fi Direct publisher.

Legacy mode is the whole point of this fake: ``IsLegacyModeEnabled = True`` makes the adapter
advertise an ordinary WPA2-PSK infrastructure SSID that iOS and Android will join like any other
network, instead of requiring Wi-Fi Direct service discovery (which phones will not do for us from
a browser). The price is that no group owner hands out IP addresses, which is why the Wi-Fi Direct
backend also configures a static address on the virtual adapter.
"""

from __future__ import annotations

import enum

from fakes.scenario import SCENARIO, RadioState, async_op


class WiFiAdapterState(enum.IntEnum):
    disabled = 0
    enabled = 1
    disabledByHardware = 2
    enabledNotConnected = 3


class WiFiConnectionStatus(enum.IntEnum):
    success = 0
    unknown = 1
    failure = 2
    invalidPassphrase = 3
    invalidProfile = 4
    hardwareNotSupported = 5
    notFound = 6
    accessDenied = 7
    invalidSecuritySettings = 8


class WiFiReconnectionKind(enum.IntEnum):
    automatic = 0
    prompt = 1


class WiFiDirectAdvertisementStatus(enum.IntEnum):
    Unknown = 0
    Created = 1
    Started = 2
    Aborted = 3
    Completed = 4
    Listening = 5
    EnumeratingDevices = 6
    Connecting = 7


class WiFiDirectConfigurationMethod(enum.IntEnum):
    PushButton = 0
    DisplayPin = 1
    KeypadPin = 2
    NFC = 3


class VendorElements(list):
    pass


class _AdvertisementOptions:
    pass


class WiFiDirectAdvertisement:
    def __init__(self) -> None:
        self._legacy = False
        self.is_autonomous_group_formation_enabled = False
        self.is_listen_discovery_enabled = False
        self.preferred_channel = 0
        self.frequency_band = "any"
        self.max_concurrent_connections = 8
        self.vendor_elements = VendorElements()
        self._password = ""
        self._device_name = "LAPTOP-FILEHUB"
        SCENARIO.wfd_advertisement["object"] = self

    @property
    def device_name(self) -> str:
        return self._device_name

    @device_name.setter
    def device_name(self, value: str) -> None:
        self._device_name = value
        SCENARIO.wfd_advertisement["device_name"] = value

    @property
    def password(self) -> str:
        return self._password

    @password.setter
    def password(self, value: str) -> None:
        if len(value) < 8:
            raise ValueError("WPA2 passphrase must be at least 8 characters")
        self._password = value
        SCENARIO.wfd_advertisement["password"] = value

    @property
    def is_legacy_mode_enabled(self) -> bool:
        return self._legacy

    @is_legacy_mode_enabled.setter
    def is_legacy_mode_enabled(self, value: bool) -> None:
        if value and SCENARIO.wfd_legacy_mode_rejected:
            raise AttributeError("this driver does not expose legacy mode")
        self._legacy = bool(value)

    @property
    def _options(self) -> WiFiDirectAdvertisement:
        # some projections expose the knobs through an `options` sub-object
        return self


class WiFiDirectAdvertisementPublisher:
    """Mirrors the real object graph: ``publisher.advertisement``, ``publisher.status``,
    ``status_changed`` events, ``start()/stop()`` returning async operations."""

    def __init__(self) -> None:
        self.advertisement = WiFiDirectAdvertisement()
        self._status = int(WiFiDirectAdvertisementStatus.Created)
        self._handlers: list = []

    @property
    def status(self):
        return WiFiDirectAdvertisementStatus(self._status)

    def add_status_changed(self, handler) -> int:
        self._handlers.append(handler)
        return len(self._handlers) - 1

    def remove_status_changed(self, token) -> None:
        if 0 <= int(token) < len(self._handlers):
            self._handlers[int(token)] = None

    def _emit(self) -> None:
        for handler in self._handlers:
            if handler:
                handler(self, None)

    def start_async(self):
        def do_start():
            if SCENARIO.radio in (RadioState.OFF, RadioState.AIRPLANE):
                self._status = int(WiFiDirectAdvertisementStatus.Aborted)
                self._emit()
                raise OSError(1167, "the radio is off; no advertisement can be published")
            if not SCENARIO.wfd_supported:
                self._status = int(WiFiDirectAdvertisementStatus.Aborted)
                self._emit()
                raise OSError(5, "Wi-Fi Direct is not supported by this adapter")
            outcome = SCENARIO.wfd_publish_outcome
            member = WiFiDirectAdvertisementStatus[outcome.capitalize()]
            self._status = int(member)
            if member == WiFiDirectAdvertisementStatus.Started:
                SCENARIO.wfd_active = True
                if SCENARIO.wfd_creates_adapter:
                    _create_wfd_adapter()
            self._emit()
            return self._status

        return async_op(do_start)

    def start(self) -> None:  # pragma: no cover - parity with the sync overload
        self.start_async().get()

    def stop(self) -> None:
        SCENARIO.wfd_active = False
        self._status = int(WiFiDirectAdvertisementStatus.Completed)
        SCENARIO.adapters[:] = [
            a for a in SCENARIO.adapters if "Wi-Fi Direct Virtual Adapter" not in a["description"]
        ]
        self._emit()


def _create_wfd_adapter() -> None:
    used = {a["index"] for a in SCENARIO.adapters}
    index = 1
    while 60 + index in used:
        index += 1
    adv = SCENARIO.wfd_advertisement.get("object")
    SCENARIO.adapters.append(
        {
            "index": 60 + index,
            "name": f"\\\\Device\\\\NPF_wfd{index}",
            # the real friendly name; the SSID phones see is usually the device name
            "friendly_name": f"Local Area Connection* {index}",
            "description": "Microsoft Wi-Fi Direct Virtual Adapter #" + str(index),
            "mac": f"02:00:00:01:{index:02X}:02",
            "oper_up": True,
            # no DHCP server exists on this link until we (or the user) configure one
            "dhcp_enabled": False,
            "gateway": None,
            "dns": (),
            "ipv4": SCENARIO.wfd_static_ip or None,
            "prefix": SCENARIO.wfd_static_prefix,
            "if_type": 71,
            "ssid": getattr(adv, "device_name", "LAPTOP-FILEHUB") if adv else "LAPTOP-FILEHUB",
        }
    )


class WiFiAdapter:
    @staticmethod
    def from_id(device_id: str):
        return WiFiAdapter(device_id)

    def __init__(self, device_id: str = "wi-fi") -> None:
        self._id = device_id
        self._native = device_id

    @staticmethod
    def get_default_async():
        # get_default_async() answers "is there a Wi-Fi radio?", not "can it do Wi-Fi Direct" — a
        # driver without WFD still returns an adapter and then fails at publish time.
        if SCENARIO.radio is RadioState.MISSING:
            return async_op(None)
        return async_op(WiFiAdapter())

    @staticmethod
    def get_device_selector():
        return "(System.Devices.InterfaceClassGuid:='{e1700bbf-ee5c-4e4b-bb44-14d3a336ec67}')"

    @property
    def native_object(self):
        return self

    @property
    def network_adapter(self):
        from ...networking.connectivity import NetworkAdapter

        return NetworkAdapter(guid=self._id)

    @property
    def state(self) -> int:
        if SCENARIO.radio is RadioState.MISSING:
            return WiFiAdapterState.disabled
        if SCENARIO.radio in (RadioState.OFF, RadioState.AIRPLANE):
            return WiFiAdapterState.disabledByHardware
        return WiFiAdapterState.enabledNotConnected

    def get_access_point_configuration(self):
        return None

    def get_connection_profiles_async(self):
        from ...networking import ConnectionProfile

        return async_op([ConnectionProfile(p) for p in list(SCENARIO.profiles)])
