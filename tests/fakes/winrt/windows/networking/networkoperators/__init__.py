"""``winrt.windows.networking.networkoperators`` — the Mobile Hotspot API.

Modelled failure modes (these are the ones that actually bite in the field):

* ``TetheringCapability`` != ENABLED  → probe refuses before we even try
* ``NO_SUPPORTED_NETWORK_CONNECTION`` → no shareable connection profile exists
* ``RADIO_UNAVAILABLE``               → flight mode / radio switch off
* ``DEVICE_NOT_CAPABLE``              → driver without SoftAP
* ``ALREADY_STARTED``                 → user already has the OS hotspot on
* ``LOCKED_BY_OPERATOR``              → carrier/MDM policy
* ``OPERTION_IN_PROGRESS``            → user double-clicked Start (note the Windows typo, kept)
"""

from __future__ import annotations

import enum

from fakes.scenario import SCENARIO, AsyncOperation, async_op


class TetheringCapability(enum.IntEnum):
    ENABLED = 0
    DISABLED_BY_OPERATOR = 1
    OPERATOR_SYSTEM_NOT_READY = 2
    DEVICE_NOT_CAPABLE = 3
    UNSUPPORTED = 4


class NetworkOperatorTetheringOperationStatus(enum.IntEnum):
    SUCCESS = 0
    ALREADY_STARTED = 1
    CANCELLED = 2
    NO_SUPPORTED_NETWORK_CONNECTION = 3
    RADIO_UNAVAILABLE = 4
    DEVICE_NOT_CAPABLE = 5
    LOCKED_BY_OPERATOR = 6
    OPERTION_IN_PROGRESS = 7  # sic: the misspelling is in the Windows metadata
    FAILURE = 8


class NetworkOperatorTetheringError(enum.IntEnum):
    NONE = 0
    RADIO_NOT_AVAILABLE = 1
    SIM_NOT_INSERTED = 2
    PROVISIONING_ERROR = 3
    OPERATOR_RESTRICTION_ERROR = 4
    MOBILE_VIRTUAL_SIM_NOT_READY = 5
    NO_SUPPORTED_NETWORK_CONNECTION = 6


class TetheringOperationalState(enum.IntEnum):
    Disabled = 0
    Enabled = 1
    Operating = 2


class AccessPointConfiguration:
    """``NetworkOperatorTetheringAccessPointConfiguration``.

    Assigning SSID/password is what persists into the Windows profile, so the fake records every
    write and the tests assert on it — a backend that "starts" but never sets the passphrase would
    otherwise pass.
    """

    def __init__(self) -> None:
        # Windows keeps the hotspot SSID/key as machine state: a second manager created from another
        # profile sees the same values. The fake must behave the same or read-back tests lie.
        self._ssid = SCENARIO.wfd_advertisement.get("tethering_ssid", "PC-HOTSPOT")
        self._password = SCENARIO.wfd_advertisement.get("tethering_password", "")
        self.band = "auto24GhzAnd5Ghz"
        self.channel = "any"
        self.max_connections = 8

    @property
    def ssid(self) -> str:
        return self._ssid

    @ssid.setter
    def ssid(self, value: str) -> None:
        self._ssid = value
        SCENARIO.wfd_advertisement["tethering_ssid"] = value

    @property
    def password(self) -> str:
        return self._password

    @password.setter
    def password(self, value: str) -> None:
        self._password = value
        SCENARIO.wfd_advertisement["tethering_password"] = value


class OperationResult:
    def __init__(self, status: int, control_response: str = "") -> None:
        self.status = status
        self.control_response = control_response


class TetheringClient:
    def __init__(self, mac: str, name: str = "") -> None:
        self.mac_address = mac
        self.device_name = name or mac


def _outcome_to_status(outcome: str):
    key = outcome.upper().replace(" ", "_").replace("-", "_")
    try:
        return NetworkOperatorTetheringOperationStatus[key]
    except KeyError:
        return NetworkOperatorTetheringOperationStatus.FAILURE


class NetworkOperatorTetheringManager:
    def __init__(self, profile) -> None:
        self._profile = profile
        self._config = AccessPointConfiguration()
        self._state = (
            int(TetheringOperationalState.Enabled)
            if SCENARIO.tethering_active
            else int(TetheringOperationalState.Disabled)
        )

    @staticmethod
    def create_from_connection_profile(profile) -> NetworkOperatorTetheringManager:
        if profile is None:
            raise ValueError("CreateFromConnectionProfile requires a non-null profile")
        return NetworkOperatorTetheringManager(profile)

    @property
    def tethering_capability(self):
        return TetheringCapability[SCENARIO.tethering_capability.upper().replace("-", "_")]

    @property
    def current_operational_state(self):
        return TetheringOperationalState(self._state)

    @property
    def access_point_configuration(self) -> AccessPointConfiguration:
        return self._config

    @access_point_configuration.setter
    def access_point_configuration(self, value: AccessPointConfiguration) -> None:
        self._config = value

    def start_tethering_operation(self):
        return AsyncOperation(factory=self._start_sync, delay=SCENARIO.tethering_start_delay)

    def _start_sync(self) -> OperationResult:
        if SCENARIO.raise_on_start is not None:
            raise SCENARIO.raise_on_start
        status = _outcome_to_status(SCENARIO.tethering_outcome)
        if status != NetworkOperatorTetheringOperationStatus.SUCCESS:
            return OperationResult(status, SCENARIO.control_response)
        SCENARIO.tethering_active = True
        self._state = int(TetheringOperationalState.Enabled)
        if SCENARIO.tethering_creates_adapter:
            _create_tethering_adapter()
        return OperationResult(status, SCENARIO.control_response)

    def stop_tethering_operation(self):
        return async_op(self._stop_sync)

    def _stop_sync(self) -> OperationResult:
        if SCENARIO.tethering_stop_error is not None:
            raise SCENARIO.tethering_stop_error
        SCENARIO.tethering_active = False
        self._state = int(TetheringOperationalState.Disabled)
        SCENARIO.adapters[:] = [
            a
            for a in SCENARIO.adapters
            if not a.get("friendly_name", "").startswith("Local Area Connection")
        ]
        SCENARIO.clients[:] = []
        # the SSID/key Windows was using remain configured; only the radio stops
        return OperationResult(NetworkOperatorTetheringOperationStatus.SUCCESS)

    def get_tethering_clients_async(self):
        return async_op([TetheringClient(c.mac_address, c.device_name) for c in SCENARIO.clients])

    def add_tethering_clients_changed(self, handler):  # pragma: no cover - parity only
        return 0

    def remove_tethering_clients_changed(self, token):  # pragma: no cover - parity only
        return None


def _create_tethering_adapter() -> None:
    """Windows spins up a virtual "Local Area Connection* N" carrying 192.168.137.1."""
    used = {a["index"] for a in SCENARIO.adapters}
    index = 1
    while 50 + index in used:
        index += 1
    ssid = SCENARIO.wfd_advertisement.get("tethering_ssid", "PC-HOTSPOT")
    SCENARIO.adapters.append(
        {
            "index": 50 + index,
            "name": f"\\\\Device\\\\NPF_tether{index}",
            "friendly_name": f"Local Area Connection* {index}",
            "description": "Microsoft Wi-Fi Direct Virtual Adapter",
            "mac": f"02:00:00:00:{index:02X}:01",
            "oper_up": True,
            "dhcp_enabled": True,
            "gateway": None,
            "dns": (),
            "ipv4": "192.168.137.1",
            "prefix": 24,
            "if_type": 71,
            "ssid": ssid,
        }
    )
