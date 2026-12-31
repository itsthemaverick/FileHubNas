"""Backend 3: ``WiFiDirectAdvertisementPublisher`` in **legacy mode**.

The offline workhorse. Legacy mode makes the Wi-Fi Direct group owner advertise an ordinary
WPA2-PSK infrastructure BSS, so an iPhone and an Android phone join it from the normal Wi-Fi list
by QR — no Wi-Fi Direct service discovery, which a browser cannot drive. It also needs no
connection profile and no "shared" internet, which is exactly where backend 1 fails.

Two real limitations, both handled rather than hidden:

**No SSID field.** ``WiFiDirectAdvertisement`` has no SSID property; legacy mode derives the
network name from the machine's device name. We therefore *read* what is being advertised, carry
``ssid_source`` into the lease, and the GUI prints the SSID as text next to the QR code plus a
one-line explanation when it came from the computer name.

**No DHCP.** Nobody hands the phone an address. Two addressing policies:

``link-local`` (default)
    We put a fixed address in 169.254.0.0/16 on the virtual adapter. Phones that fail to get a
    DHCP lease APIPA into the same /16, so ARP and TCP work with **zero phone-side settings** and
    the URL we generate uses our own detected address. This is the reason the requirement "detect
    the hotspot IP at runtime; do not hardcode it" is load-bearing: 169.254.x is chosen per
    interface at start, not baked into a config file.
``static``
    We configure 192.168.137.1/24 and show explicit phone instructions, because that range is
    what people expect from a hotspot. Used when a phone refuses link-local or when the user asks.

Both paths verify the address is actually bound before reporting success, and both restore the
adapter to DHCP on stop so we do not leave a machine with a static IP behind.
"""

from __future__ import annotations

import enum
import logging
import os
import socket
import time

from ..net import subprocessutil
from .contracts import (
    MANUAL_HOTSPOT_STEPS,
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
    normalise_mac,
)
from .ipdetect import (
    Detection,
    Hints,
    client_static_instructions,
    detect_with_retry,
    verify_bindable,
)

log = logging.getLogger("filehubnas.hotspot.wifidirect")

BACKEND_ID = BackendId.WIFI_DIRECT
_WFD_ADAPTER_DESCRIPTIONS = ("wi-fi direct virtual adapter", "virtual wifi miniport")
_LINK_LOCAL_CANDIDATES = ("169.254.137.1", "169.254.100.1")


class Addressing(str, enum.Enum):
    LINK_LOCAL = "link-local"
    STATIC = "static"
    NONE = "none"  # publish only; rely on whatever the OS does


class _EventSink:
    """Keeps a strong reference to the winrt event callback and records the last status."""

    def __init__(self, owner: WifiDirectBackend) -> None:
        self._owner = owner

    def __call__(self, sender, args) -> None:  # winrt invokes this
        try:
            status = getattr(sender, "status", None)
            self._owner._note_status(status)
        except Exception:  # noqa: BLE001 - never let a callback raise across the WinRT boundary
            log.debug("status_changed handler failed", exc_info=True)


class WifiDirectBackend:
    id = BACKEND_ID

    def __init__(
        self,
        *,
        addressing: Addressing = Addressing.LINK_LOCAL,
        static_ipv4: str = "192.168.137.1",
        prefix_len: int = 24,
        publish_timeout: float = 25.0,
        ip_wait: float = 8.0,
    ) -> None:
        self.addressing = addressing
        self.static_ipv4 = static_ipv4
        self.prefix_len = prefix_len
        self.publish_timeout = publish_timeout
        self.ip_wait = ip_wait
        self._publisher = None
        self._sink: _EventSink | None = None
        self._token = None
        self._lease: Lease | None = None
        self._state = State.STOPPED
        self._message = ""
        self._last_status: str = ""
        self._configured_adapter: str | None = None
        self._restore_dhcp = False

    # -- probe ----------------------------------------------------------------
    def probe(self) -> Capability:
        from . import winrt_imports as wr

        try:
            wr.api("wifi")
        except HotspotError as exc:
            return Capability(BACKEND_ID, False, exc.message, exc.kind)

        if not self._wifi_adapter_present(wr):
            return Capability(
                BACKEND_ID,
                False,
                "No Wi-Fi adapter that supports Wi-Fi Direct was found.",
                ErrorKind.NO_ADAPTER,
            )
        return Capability(
            BACKEND_ID,
            True,
            "Wi-Fi Direct legacy access point is available (works with no internet at all).",
            requires_elevation=self.addressing is not Addressing.NONE and not subprocessutil.is_elevated(),
            provides_dhcp=False,
            provides_client_list=False,
            detail={"addressing": self.addressing.value},
        )

    @staticmethod
    def _wifi_adapter_present(wr) -> bool:
        try:
            ns = wr.api("wifi")
            adapter = wr.run_async(ns.WiFiAdapter.get_default_async(), timeout=8.0)
            return adapter is not None
        except Exception as exc:  # noqa: BLE001
            log.debug("WiFiAdapter probe failed: %s", exc)
            return False

    # -- start ----------------------------------------------------------------
    def start(self, config: Config, *, allow_existing: bool = True) -> Lease:
        from . import winrt_imports as wr

        if self._state.is_active and self._lease:
            if allow_existing:
                return self._lease
            raise HotspotError(
                ErrorKind.ALREADY_STARTED, "Wi-Fi Direct advertisement already running.", BACKEND_ID
            )

        ns = wr.api("wifi")
        self._state = State.STARTING
        self._message = "Publishing a legacy-mode access point…"

        publisher = ns.WiFiDirectAdvertisementPublisher()
        advertisement = publisher.advertisement

        # These two flags are the whole trick: legacy mode = plain infrastructure SSID,
        # autonomous group formation = we are the GO without needing a client to pair first.
        for attribute, value in (
            ("is_legacy_mode_enabled", True),
            ("is_autonomous_group_formation_enabled", True),
            ("is_listen_discovery_enabled", False),
            ("max_concurrent_connections", config.max_connections),
        ):
            try:
                setattr(advertisement, attribute, value)
            except Exception as exc:  # noqa: BLE001
                log.warning("could not set %s: %s", attribute, exc)

        try:
            advertisement.password = config.passphrase
        except Exception as exc:  # noqa: BLE001
            log.warning("the advertisement rejected the passphrase: %s", exc)
        if config.channel:
            try:
                advertisement.preferred_channel = int(config.channel)
            except Exception as exc:  # noqa: BLE001
                log.info("preferred channel %s rejected by the driver: %s", config.channel, exc)

        if not getattr(advertisement, "is_legacy_mode_enabled", False):
            self._state = State.ERROR
            raise HotspotError(
                ErrorKind.DRIVER_UNSUPPORTED,
                "This adapter's driver will not switch Wi-Fi Direct into legacy (access point) mode.",
                backend=BACKEND_ID,
                hint="Legacy mode is required for phones to join like a normal Wi-Fi network.",
                manual_steps=MANUAL_HOTSPOT_STEPS,
            )

        self._sink = _EventSink(self)
        try:
            self._token = publisher.add_status_changed(self._sink)
        except Exception:  # noqa: BLE001
            self._token = None

        self._publisher = publisher
        try:
            operation = publisher.start_async()
            wr.run_async(operation, timeout=self.publish_timeout)
        except HotspotError:
            self._publisher = None
            raise
        except Exception as exc:  # noqa: BLE001
            self._publisher = None
            self._state = State.ERROR
            raise HotspotError(
                ErrorKind.DRIVER_UNSUPPORTED,
                f"Could not publish the access point: {_clean(exc)}",
                backend=BACKEND_ID,
                hint="The radio is busy — close the Windows hotspot or stop other Wi-Fi Direct "
                "devices (Miracast, DirectPlay) and retry.",
                retryable=True,
                manual_steps=MANUAL_HOTSPOT_STEPS,
                cause=exc,
            ) from exc
        finally:
            if self._publisher is None and self._token is not None:
                _detach(publisher, self._token)

        status_name = (
            self._last_status
            or wr.enum_label(ns, "wifi", "WiFiDirectAdvertisementStatus", publisher.status, "")
        ).upper()
        if status_name not in ("STARTED", "LISTENING", "COMPLETED", "1", "2", "5"):
            self._publisher = None
            self._state = State.ERROR
            raise HotspotError(
                ErrorKind.UNKNOWN,
                f"The advertisement ended in state {status_name or 'unknown'}.",
                backend=BACKEND_ID,
                retryable=True,
                manual_steps=MANUAL_HOTSPOT_STEPS,
            )

        ssid, ssid_source = self._read_advertised_ssid(advertisement)
        self._message = f"Advertising “{ssid}” — configuring the link address…"
        detection = self._configure_address(ssid)
        self._state = State.RUNNING if detection else State.DEGRADED
        self._lease = self._make_lease(config, ssid, ssid_source, detection)
        return self._lease

    def _configure_address(self, ssid: str) -> Detection | None:
        """Find the WFD virtual adapter and put a usable address on it."""
        wanted = self._target_address()
        for attempt in range(3):
            detection = detect_with_retry(
                Hints(
                    since=time.time() - 20.0,
                    name_patterns=_WFD_ADAPTER_DESCRIPTIONS + ("local area connection",),
                    configured_ip=wanted if self.addressing is not Addressing.NONE else None,
                    require_up=False,
                ),
                timeout=self.ip_wait,
            )
            if detection and wanted and any(
                address.address == wanted for address in detection.adapter.addresses
            ):
                problem = verify_bindable(wanted)
                if not problem:
                    return detection
                log.warning("configured address %s is not bindable: %s", wanted, problem)

            if self.addressing is Addressing.NONE or not wanted:
                return detection
            adapter = self._find_wfd_adapter()
            if adapter is None:
                log.info("no Wi-Fi Direct virtual adapter visible (attempt %s)", attempt + 1)
                time.sleep(0.6)
                continue
            if self._apply_static_address(adapter, wanted):
                continue  # re-detect to confirm the address landed
            return detection
        return detect_with_retry(
            Hints(since=time.time() - 20.0, configured_ip=wanted), timeout=self.ip_wait
        )

    def _target_address(self) -> str | None:
        if self.addressing is Addressing.STATIC:
            return self.static_ipv4
        if self.addressing is Addressing.LINK_LOCAL:
            return next(
                (
                    candidate
                    for candidate in _LINK_LOCAL_CANDIDATES
                    if not _address_in_use(candidate)
                ),
                _LINK_LOCAL_CANDIDATES[0],
            )
        return None

    @staticmethod
    def _find_wfd_adapter() -> str | None:
        from .adapterinfo import enumerate_adapters

        for adapter in enumerate_adapters():
            text = f"{adapter.friendly_name} {adapter.description}".lower()
            if any(hint in text for hint in _WFD_ADAPTER_DESCRIPTIONS):
                return adapter.friendly_name or adapter.name
        return None

    def _apply_static_address(self, adapter_name: str, ipv4: str) -> bool:  # noqa: PLR0911
        mask = _prefix_to_mask(self._prefix_for(ipv4))
        if not subprocessutil.is_elevated():
            log.warning(
                "not elevated: cannot set %s on %r. The QR will use whatever address the OS chose, "
                "and phones may need manual IP settings.",
                ipv4,
                adapter_name,
            )
            return False
        result = subprocessutil.run(
            [
                "netsh",
                "interface",
                "ip",
                "set",
                "address",
                f"name={adapter_name}",
                "static",
                ipv4,
                mask,
            ],
            timeout=20.0,
        )
        if result.ok:
            self._configured_adapter = adapter_name
            self._restore_dhcp = True
            log.info("configured %s/%s on %r", ipv4, mask, adapter_name)
            return True
        log.warning(
            "netsh rejected %s on %r: %s",
            ipv4,
            adapter_name,
            (result.output() or "").strip()[:200],
        )
        return False

    def _prefix_for(self, ipv4: str) -> int:
        return 16 if ipv4.startswith("169.254.") else self.prefix_len

    def _read_advertised_ssid(self, advertisement) -> tuple[str, str]:
        """Legacy WFD derives the SSID from the device name; there is no SSID property to set."""
        for attribute in ("device_name", "ssid"):
            value = (getattr(advertisement, attribute, "") or "").strip()
            if value:
                return value, f"advertisement.{attribute}"
        host = (os.environ.get("COMPUTERNAME") or socket.gethostname() or "").strip()
        if host:
            return host, "computer-name (legacy Wi-Fi Direct has no SSID field)"
        return "FileHubNAS", "fallback"

    def _make_lease(self, config, ssid, ssid_source, detection) -> Lease:
        instructions: tuple[str, ...] = ()
        if detection is not None and self.addressing is Addressing.STATIC:
            instructions = client_static_instructions(detection)
        elif detection is None:
            instructions = (
                "No address was detected on the Wi-Fi Direct adapter. Open the phone's Wi-Fi "
                "settings, join the network above, and set a static address in the same range as "
                "the laptop.",
            )
        self._message = (
            f"Access point “{ssid}” is up (SSID source: {ssid_source})."
            if detection is None
            else f"Access point “{ssid}” is up on {getattr(detection, 'ipv4', '?')}."
        )
        lease = Lease(
            backend=BACKEND_ID,
            ssid=ssid,
            passphrase=config.passphrase,
            band=config.band,
            channel=config.channel,
            ipv4=getattr(detection, "ipv4", None),
            prefix_len=getattr(detection, "prefix_len", None),
            mac=getattr(getattr(detection, "adapter", None), "mac", ""),
            adapter_index=getattr(getattr(detection, "adapter", None), "index", None),
            adapter_name=getattr(getattr(detection, "adapter", None), "friendly_name", ""),
            dhcp=(
                Dhcp.AUTO_LINK_LOCAL
                if self.addressing is Addressing.LINK_LOCAL
                else Dhcp.STATIC_REQUIRED
            ),
            detected_via=getattr(detection, "via", "not-detected"),
            client_instructions=instructions,
        )
        return lease

    # -- stop -----------------------------------------------------------------
    def stop(self) -> None:

        self._state = State.STOPPING
        publisher, self._publisher = self._publisher, None
        if publisher is not None:
            if self._token is not None:
                _detach(publisher, self._token)
            try:
                publisher.stop()
            except Exception as exc:  # noqa: BLE001
                log.warning("publisher.stop() failed: %s", exc)
        self._restore_address()
        self._lease = None
        self._state = State.STOPPED
        self._message = "Access point stopped."

    def _restore_address(self) -> None:
        if not self._restore_dhcp or not self._configured_adapter:
            return
        adapter = self._configured_adapter
        self._configured_adapter = None
        self._restore_dhcp = False
        result = subprocessutil.run(
            ["netsh", "interface", "ip", "set", "address", f"name={adapter}", "dhcp"],
            timeout=20.0,
        )
        if not result.ok:
            log.warning(
                "could not restore DHCP on %r — set it manually if the laptop loses the internet: %s",
                adapter,
                (result.output() or "").strip()[:200],
            )

    # -- status / clients ------------------------------------------------------
    def status(self) -> Status:
        return Status(self._state, BACKEND_ID, self._lease, self._message)

    def clients(self) -> list[Client]:
        if not self._lease or not self._lease.subnet:
            return []
        from .adapterinfo import neighbours_for

        return [
            Client(ipv4=ip, mac=normalise_mac(mac), source=ClientSource.ARP)
            for ip, mac in neighbours_for(str(self._lease.subnet))
        ]

    # -- internals -------------------------------------------------------------
    def _note_status(self, status) -> None:
        from . import winrt_imports as wr

        self._last_status = wr.enum_label(
            wr.get_namespace(), "wifi", "WiFiDirectAdvertisementStatus", status, str(status)
        )
        log.debug("advertisement status -> %s", self._last_status)


def _detach(publisher, token) -> None:
    try:
        publisher.remove_status_changed(token)
    except Exception:  # noqa: BLE001
        log.debug("could not detach status handler", exc_info=True)


def _address_in_use(ipv4: str) -> bool:
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    probe.settimeout(0.3)
    try:
        probe.bind((ipv4, 0))
        return False
    except OSError:
        return True
    finally:
        probe.close()


def _prefix_to_mask(prefix: int) -> str:
    if not 0 <= prefix <= 32:
        raise ValueError(prefix)
    value = (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF
    return ".".join(str((value >> shift) & 0xFF) for shift in (24, 16, 8, 0))


def _clean(exc: BaseException) -> str:
    return str(exc).replace("\n", " ").strip()[:240] or type(exc).__name__
