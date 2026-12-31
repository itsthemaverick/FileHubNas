"""Platform-neutral hotspot contracts.

Everything in this module is importable on any OS and has no WinRT, no Qt and no subprocess
side effects. It exists so that the *decision* logic (which backend, is this IP believable,
what should the user be told) is testable on Linux, and so the four backends cannot drift apart
in vocabulary.

Vocabulary:

``probe``
    cheap, read-only, no state change. Returns a :class:`Capability`.
``start``
    brings the access point up and returns a :class:`HotspotLease` describing what a client
    needs to reach this machine. Must be idempotent-ish: calling start on a running backend
    raises :class:`HotspotError` with ``kind=ALREADY_STARTED`` *or* returns the existing lease,
    per ``allow_existing``.
``stop``
    tears down. Must never raise on "already stopped".
``HotspotError``
    carries the two things the GUI actually needs: a one-line ``message`` and either a
    ``hint`` (what to do next) or ``manual_steps`` (numbered instructions).
"""

from __future__ import annotations

import enum
import ipaddress
import re
import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Protocol, runtime_checkable


# --------------------------------------------------------------------------- enums
class BackendId(str, enum.Enum):
    TETHERING = "tethering"
    HOSTED_NETWORK = "hostednetwork"
    WIFI_DIRECT = "wifidirect"
    MANUAL = "manual"
    FAKE = "fake"

    @property
    def display_name(self) -> str:
        return {
            BackendId.TETHERING: "Windows Mobile Hotspot (TetheringManager)",
            BackendId.HOSTED_NETWORK: "Hosted network (netsh wlan)",
            BackendId.WIFI_DIRECT: "Wi-Fi Direct legacy access point",
            BackendId.MANUAL: "Manually created hotspot (observed)",
            BackendId.FAKE: "Simulated hotspot (developer mode)",
        }[self]


class Band(str, enum.Enum):
    AUTO = "auto"
    GHZ_2 = "2.4GHz"
    GHZ_5 = "5GHz"


class State(str, enum.Enum):
    STOPPED = "stopped"
    PROBING = "probing"
    STARTING = "starting"
    RUNNING = "running"
    DEGRADED = "degraded"  # AP is up but e.g. no IP detected yet, or DHCP missing
    STOPPING = "stopping"
    ERROR = "error"

    @property
    def is_active(self) -> bool:
        return self in (State.STARTING, State.RUNNING, State.DEGRADED)


class Dhcp(str, enum.Enum):
    """Can a joining phone expect to get an address without touching its settings?"""

    PROVIDED = "provided"  # turnkey (tethering): the OS runs a DHCP server
    STATIC_REQUIRED = "static-required"  # show manual-IP instructions on screen
    AUTO_LINK_LOCAL = "auto-link-local"  # host + client both APIPA into /16: works, no settings
    UNKNOWN = "unknown"

    @property
    def needs_client_instructions(self) -> bool:
        return self is Dhcp.STATIC_REQUIRED

    @property
    def is_join_and_go(self) -> bool:
        return self in (Dhcp.PROVIDED, Dhcp.AUTO_LINK_LOCAL)


class ErrorKind(str, enum.Enum):
    API_UNAVAILABLE = "api-unavailable"
    NO_ADAPTER = "no-wifi-adapter"
    RADIO_OFF = "radio-off"
    DEVICE_NOT_CAPABLE = "device-not-capable"
    DISABLED_BY_OPERATOR = "disabled-by-operator"
    SYSTEM_NOT_READY = "system-not-ready"
    NO_CONNECTION_PROFILE = "no-connection-profile"
    ALREADY_STARTED = "already-started"
    IN_PROGRESS = "operation-in-progress"
    CANCELLED = "cancelled"
    DRIVER_UNSUPPORTED = "driver-unsupported"
    ELEVATION_REQUIRED = "elevation-required"
    IP_NOT_FOUND = "ip-not-found"
    IP_BIND_FAILED = "ip-bind-fail"
    PORT_IN_USE = "port-in-use"
    TIMEOUT = "timeout"
    STATE_LOST = "state-lost"
    USER_ABORTED = "user-aborted"
    NOT_IMPLEMENTED = "not-implemented"
    UNKNOWN = "unknown"


class ClientSource(str, enum.Enum):
    TETHERING_API = "tethering-api"
    ARP = "arp"
    MANUAL = "observed"


# --------------------------------------------------------------------------- config
_SAFE_SSID = re.compile(r"[^\x20-\x7e]|[\"]")
#: WPA2 passphrase alphabet. Derived from Crockford base32 (which omits I, L, O, U so a
#: human reader cannot confuse them) with the two ambiguous digits ``0``/``1`` also removed.
#: Strict Crockford resolves O→0 and I/L→1 while *parsing*; a WPA2 prompt does not forgive a
#: mistyped character, so the exclusion has to happen when the key is generated instead.
PASSWORD_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
#: WPA2-PSK needs 8-63 chars from this alphabet. 20 chars = ~101 bits, long enough that the
#: weakness of the 4-way handshake offline attack is not a practical concern on a personal AP,
#: and short enough to type from a screen.
PASSWORD_LENGTH = 20


def sanitize_ssid(ssid: str, *, fallback: str = "FileHubNAS") -> str:
    """802.11 SSIDs are 1..32 printable bytes; anything else breaks phones' scanners."""
    cleaned = _SAFE_SSID.sub("", ssid or "").strip()
    cleaned = cleaned[:32]
    return cleaned or fallback


def validate_passphrase(passphrase: str, *, security: str = "WPA2PSK") -> str:
    """WPA2-PSK wants 8..63 ASCII chars. Silent truncation here would mean "cannot join"."""
    if security.upper() in ("OPEN", "NOPWD"):
        return ""
    raw = passphrase or ""
    if len(raw) < 8:
        raise ValueError(
            f"passphrase is {len(raw)} characters; WPA2 requires at least 8 "
            "(phones reject the profile outright below that)"
        )
    if len(raw.encode("utf-8", "ignore")) > 63:
        raise ValueError("passphrase exceeds 63 bytes; the hotspot will not start")
    if any(ord(ch) < 0x20 or ord(ch) > 0x7E for ch in raw):
        raise ValueError("passphrase must be plain ASCII so it can be typed and QR-encoded")
    return raw


@dataclass(frozen=True)
class Config:
    ssid: str
    passphrase: str
    band: Band = Band.AUTO
    channel: int | None = None
    max_connections: int = 8
    security: str = "WPA2PSK"
    #: Only used by the Wi-Fi Direct legacy path, where nothing else hands out addresses.
    static_ipv4: str = "192.168.137.1"
    static_prefix_len: int = 24
    #: How long start() may take before we give up on a backend and try the next one.
    start_timeout: float = 45.0
    allow_hidden_ssid: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(self, "ssid", sanitize_ssid(self.ssid))
        object.__setattr__(
            self, "passphrase", validate_passphrase(self.passphrase, security=self.security)
        )
        if self.channel is not None and not (1 <= int(self.channel) <= 177):
            raise ValueError("channel must be 1..177 or None for auto")
        if not (1 <= self.max_connections <= 64):
            raise ValueError("max_connections must be between 1 and 64")
        ipaddress.IPv4Address(self.static_ipv4)  # raises if nonsense

    @property
    def masked_passphrase(self) -> str:
        if len(self.passphrase) <= 4:
            return "*" * len(self.passphrase)
        return f"{self.passphrase[:2]}{'*' * (len(self.passphrase) - 4)}{self.passphrase[-2:]}"


# --------------------------------------------------------------------------- runtime data
@dataclass(frozen=True)
class Client:
    """A device currently associated with our access point."""

    ipv4: str | None = None
    mac: str = ""
    hostname: str | None = None
    source: ClientSource = ClientSource.MANUAL
    last_seen: float = field(default_factory=time.time)

    @property
    def label(self) -> str:
        return self.hostname or self.ipv4 or self.mac or "unknown device"


@dataclass(frozen=True)
class Lease:
    """What the rest of the app needs in order to serve and advertise.

    ``ipv4`` is *detected*, never assumed. ``dhcp`` tells the UI whether it must additionally
    show "set a static address on your phone" instructions.
    """

    backend: BackendId
    ssid: str
    passphrase: str
    security: str = "WPA2PSK"
    band: Band = Band.AUTO
    channel: int | None = None
    ipv4: str | None = None
    prefix_len: int | None = None
    mac: str = ""
    adapter_index: int | None = None
    adapter_name: str = ""
    dhcp: Dhcp = Dhcp.UNKNOWN
    detected_via: str = ""
    started_at: float = field(default_factory=time.time)
    hidden: bool = False
    client_instructions: tuple[str, ...] = ()

    @property
    def subnet(self) -> ipaddress.IPv4Network | None:
        if not self.ipv4:
            return None
        try:
            return ipaddress.ip_network(f"{self.ipv4}/{self.prefix_len or 24}", strict=False)
        except ValueError:
            return None

    @property
    def is_serving(self) -> bool:
        return bool(self.ipv4)

    def url(self, port: int, *, scheme: str = "http") -> str:
        if not self.ipv4:
            raise RuntimeError("lease has no detected address yet")
        return f"{scheme}://{self.ipv4}:{port}/"

    def wifi_qr_payload(self) -> str:
        """Standard ``WIFI:`` MECARD, understood by iOS 11+ and Android."""
        def esc(value: str) -> str:
            return re.sub(r"([\\;,:\"])", r"\\\1", value)

        parts = [f"T:{self.security}", f"S:{esc(self.ssid)}", f"P:{esc(self.passphrase)}"]
        parts.append("H:true" if self.hidden else "H:false")
        return "WIFI:" + ";".join(parts) + ";;"


@dataclass
class Status:
    state: State = State.STOPPED
    backend: BackendId | None = None
    lease: Lease | None = None
    message: str = ""
    progress: float | None = None  # 0..1 while starting, if the API tells us
    error: HotspotError | None = None

    @property
    def running(self) -> bool:
        return self.state is State.RUNNING


@dataclass(frozen=True)
class Capability:
    """Result of a read-only probe of one backend."""

    backend: BackendId
    supported: bool
    reason: str = ""
    #: ``ErrorKind`` that would be raised if we tried anyway.
    failure_kind: ErrorKind | None = None
    requires_elevation: bool = False
    #: what this backend would give us if it worked
    provides_dhcp: bool = False
    provides_client_list: bool = False
    detail: dict[str, str] = field(default_factory=dict)

    @property
    def score(self) -> int:
        """Order backends by user experience, not by which API is newest."""
        if not self.supported:
            return -1
        return 100 + (10 if self.provides_dhcp else 0) + (5 if self.provides_client_list else 0)


# --------------------------------------------------------------------------- errors
class HotspotError(Exception):
    """Every failure the GUI can show. Construct through :meth:`for_kind` in practice."""

    def __init__(
        self,
        kind: ErrorKind,
        message: str,
        backend: BackendId | None = None,
        *,
        hint: str = "",
        manual_steps: Sequence[str] = (),
        retryable: bool = False,
        cause: BaseException | None = None,
    ) -> None:
        super().__init__(message)
        self.kind = kind
        self.message = message
        self.backend = backend
        self.hint = hint
        self.manual_steps = tuple(manual_steps)
        self.retryable = retryable
        self.__cause__ = cause

    def as_dict(self) -> dict[str, object]:
        return {
            "kind": self.kind.value,
            "message": self.message,
            "backend": self.backend.value if self.backend else None,
            "hint": self.hint,
            "manual_steps": list(self.manual_steps),
            "retryable": self.retryable,
            "cause": repr(self.__cause__) if self.__cause__ else None,
        }

    def user_text(self) -> str:
        lines = [self.message]
        if self.hint:
            lines.append(f"→ {self.hint}")
        for idx, step in enumerate(self.manual_steps, start=1):
            lines.append(f"  {idx}. {step}")
        return "\n".join(lines)

    def __str__(self) -> str:  # pragma: no cover - trivial
        return self.message


#: Default human guidance per failure kind. Backends may override with more specifics.
MANUAL_HOTSPOT_STEPS: tuple[str, ...] = (
    "Open Settings, then Network & internet, then Mobile hotspot.",
    'Set "Share my internet connection from" to your Wi-Fi adapter. Any value works — we do not '
    "need the internet, only the radio.",
    'Click Edit and enter the SSID and network password shown in FileHubNAS, then Next.',
    "Turn Mobile hotspot ON.",
    "Back in FileHubNAS press Re-detect. The app reads the SSID and key that Windows actually "
    "used and rebuilds both QR codes from them.",
)

DEFAULT_HINTS: dict[ErrorKind, str] = {
    ErrorKind.RADIO_OFF: "The Wi-Fi radio is off or in airplane mode. Turn it on and retry.",
    ErrorKind.NO_ADAPTER: "No Wi-Fi adapter was found. A desktop PC needs a Wi-Fi card or dongle.",
    ErrorKind.DEVICE_NOT_CAPABLE: (
        "This Wi-Fi adapter cannot act as an access point. Try a USB Wi-Fi dongle, or use the "
        "manual steps below."
    ),
    ErrorKind.DRIVER_UNSUPPORTED: (
        "The installed driver has SoftAP/hosted-network support removed by the vendor. Updating "
        "or replacing the adapter is the only fix."
    ),
    ErrorKind.DISABLED_BY_OPERATOR: "Your network administrator or ISP profile disables tethering.",
    ErrorKind.NO_CONNECTION_PROFILE: (
        "Windows Mobile hotspot needs a saved connection to share. Connect to any network once "
        "(or plug in Ethernet), then retry."
    ),
    ErrorKind.API_UNAVAILABLE: (
        "The Windows Wi-Fi APIs are not importable. Reinstall with the Windows extras: "
        "pip install -r requirements.txt"
    ),
    ErrorKind.ELEVATION_REQUIRED: "Run FileHubNAS once as administrator to install the firewall rule.",
    ErrorKind.IP_NOT_FOUND: "The hotspot started but no usable address appeared. Retry re-detect.",
    ErrorKind.ALREADY_STARTED: "Another program is already sharing this adapter.",
    ErrorKind.SYSTEM_NOT_READY: "Wait a few seconds for Windows to finish booting the radio, then retry.",
}


def describe(kind: ErrorKind) -> str:
    return DEFAULT_HINTS.get(kind, "See the diagnostics tab for details.")


# --------------------------------------------------------------------------- protocol
@runtime_checkable
class HotspotBackend(Protocol):
    """The one interface all four hotspot strategies share."""

    id: BackendId

    def probe(self) -> Capability:
        """Read-only. Must not require admin and must not change anything."""
        ...

    def start(self, config: Config, *, allow_existing: bool = True) -> Lease:
        ...

    def stop(self) -> None:
        ...

    def status(self) -> Status:
        ...

    def clients(self) -> list[Client]:
        ...


# --------------------------------------------------------------------------- misc
def normalise_mac(raw: str | bytes | None) -> str:
    if raw is None:
        return ""
    if isinstance(raw, (bytes, bytearray)):
        return ":".join(f"{b:02X}" for b in raw)
    text = str(raw).strip().lower().replace("-", ":").replace(".", "")
    if re.fullmatch(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", text):
        return text.upper()
    hexed = re.sub(r"[^0-9a-f]", "", text)
    if len(hexed) == 12:
        return ":".join(hexed[i : i + 2].upper() for i in range(0, 12, 2))
    return text.upper()


def is_private_ipv4(value: str | None) -> bool:
    """True for an address a phone on the hotspot link could legitimately reach us on.

    Loopback, multicast and unspecified are explicitly *excluded* even though
    ``IPv4Address("127.0.0.1").is_private`` is True — if that leaked into candidate scoring the
    app would happily bind the server to localhost and print a QR code nobody can open.
    """
    if not value:
        return False
    try:
        addr = ipaddress.IPv4Address(value)
    except ValueError:
        return False
    if addr.is_loopback or addr.is_multicast or addr.is_unspecified:
        return False
    return addr.is_private or addr.is_link_local


def fmt_mac_compact(mac: str) -> str:
    return re.sub(r"[^0-9A-F]", "", mac or "")


def enum_name(value: object, default: str = "") -> str:
    """Best-effort member name for a WinRT/IntEnum value, across projection shapes.

    PyWinRT 1.x returns objects with ``.name``, 2.x/3.x and winsdk vary, and some comparisons are
    against plain ints. Every error-translation table in the hotspot layer needs this, and getting
    it wrong turns a precise diagnosis into "status 4".
    """
    if value is None:
        return default
    name = getattr(value, "name", None)
    if isinstance(name, str) and name and not name[0].isdigit():
        return name
    if isinstance(value, enum.Enum):
        return value.name
    try:
        int(value)
    except (TypeError, ValueError):
        return str(value)
    # A bare status code is still information: never swallow it into a generic fallback.
    return str(value)

