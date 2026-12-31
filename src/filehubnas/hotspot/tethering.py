"""Backend 1: Windows Mobile Hotspot via ``NetworkOperatorTetheringManager``.

The only path that is turnkey for a phone, because the OS runs the access point *and* the DHCP
server: join, and you have an address, a gateway and DNS. That is why it is tried first.

Its weaknesses are the reason the other three exist:

* it needs a ``ConnectionProfile`` to "share", and on a laptop that has never connected to
  anything there may not be one — we cannot invent it;
* drivers and OEM SKUs frequently report ``DEVICE_NOT_CAPABLE`` or ``DISABLED_BY_OPERATOR``;
* if the user already has Mobile hotspot on we get ``ALREADY_STARTED`` and must not stop the
  hotspot of the app that owns it;
* the resulting interface is a virtual Ethernet-ish adapter whose number and address we have to
  discover, never assume.

Blocking WinRT calls happen here, so every public method is only ever called from a worker thread.
"""

from __future__ import annotations

import logging
import time

from . import winrt_imports as wr
from .adapterinfo import neighbours_for
from .contracts import (
    MANUAL_HOTSPOT_STEPS,
    BackendId,
    Band,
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
    enum_name,
    normalise_mac,
)
from .contracts import describe as describe_error
from .ipdetect import Hints, detect_with_retry

log = logging.getLogger("filehubnas.hotspot.tethering")

BACKEND_ID = BackendId.TETHERING

_CAPABILITY_TO_ERROR: dict[str, tuple[ErrorKind, str]] = {
    "ENABLED": (ErrorKind.UNKNOWN, ""),
    "DISABLED_BY_OPERATOR": (
        ErrorKind.DISABLED_BY_OPERATOR,
        "Windows reports that tethering is disabled by your carrier or by group policy.",
    ),
    "OPERATOR_SYSTEM_NOT_READY": (
        ErrorKind.SYSTEM_NOT_READY,
        "The mobile-broadband subsystem is not ready yet. Retry in a few seconds.",
    ),
    "DEVICE_NOT_CAPABLE": (
        ErrorKind.DEVICE_NOT_CAPABLE,
        "This Wi-Fi adapter cannot host a mobile hotspot.",
    ),
    "UNSUPPORTED": (
        ErrorKind.DEVICE_NOT_CAPABLE,
        "This adapter does not support the Windows hotspot API.",
    ),
}

_STATUS_TO_ERROR: dict[str, tuple[ErrorKind, str, bool]] = {
    # name -> (kind, message, retryable)
    "ALREADY_STARTED": (
        ErrorKind.ALREADY_STARTED,
        "Mobile hotspot is already running (started by Windows or another app).",
        False,
    ),
    "CANCELLED": (ErrorKind.CANCELLED, "Windows cancelled the hotspot start.", True),
    "NO_SUPPORTED_NETWORK_CONNECTION": (
        ErrorKind.NO_CONNECTION_PROFILE,
        "Windows has no connection to share, so it refuses to start the hotspot.",
        True,
    ),
    "RADIO_UNAVAILABLE": (
        ErrorKind.RADIO_OFF,
        "The Wi-Fi radio is unavailable (airplane mode, hardware switch, or the radio is off).",
        True,
    ),
    "DEVICE_NOT_CAPABLE": (
        ErrorKind.DEVICE_NOT_CAPABLE,
        "The Wi-Fi adapter does not support hosting a hotspot.",
        False,
    ),
    "LOCKED_BY_OPERATOR": (
        ErrorKind.DISABLED_BY_OPERATOR,
        "Your mobile operator has locked the tethering feature.",
        False,
    ),
    "OPERTION_IN_PROGRESS": (
        ErrorKind.IN_PROGRESS,
        "A hotspot operation is already in progress. Wait for it to finish.",
        True,
    ),
    "OPERATION_IN_PROGRESS": (
        ErrorKind.IN_PROGRESS,
        "A hotspot operation is already in progress. Wait for it to finish.",
        True,
    ),
    "FAILURE": (ErrorKind.UNKNOWN, "Windows refused to start the mobile hotspot.", True),
}

_BAND_NAMES = {
    Band.AUTO: ("any", "auto", "all"),
    Band.GHZ_2: ("24ghz", "2.4ghz", "any24ghzon5ghz", "onlyallow24ghz"),
    Band.GHZ_5: ("5ghz", "any5ghzon24ghz", "onlyallow5ghz"),
}


def _pick_profile(ns, profiles) -> object | None:
    """Prefer a live Wi-Fi profile, then any profile, then the current one.

    The profile only has to *exist* for the manager to be constructible; we are sharing the radio,
    not the internet, so a saved-but-disconnected network is still usable.
    """
    if not profiles:
        current = None
        try:
            current = ns.ConnectionProfile.get_current()
        except Exception:  # noqa: BLE001
            current = None
        return current
    for profile in profiles:
        try:
            adapter = profile.network_adapter
            if adapter is not None and adapter.is_wireless_lan:
                return profile
        except Exception:  # noqa: BLE001
            continue
    return profiles[0]


def _set_band(config_object, band: Band) -> bool:
    """Best effort; the property name changed between Windows builds."""
    wanted = _BAND_NAMES.get(band, ())
    current = getattr(config_object, "band", None)
    candidates = [current] if current is not None else []
    try:
        enum_type = type(current) if current is not None else None
    except Exception:  # noqa: BLE001
        enum_type = None
    if enum_type is not None:
        for name in dir(enum_type):
            if any(needle in name.lower() for needle in wanted):
                candidates.append(getattr(enum_type, name))
    for value in candidates:
        try:
            config_object.band = value
            return True
        except Exception:  # noqa: BLE001
            continue
    return False


class TetheringBackend:
    """``HotspotBackend`` implementation for ``NetworkOperatorTetheringManager``."""

    id = BACKEND_ID

    def __init__(self, *, ip_wait: float = 12.0, ip_interval: float = 0.4) -> None:
        self._manager = None
        self._lease: Lease | None = None
        self._state = State.STOPPED
        self._message = ""
        self._progress: float | None = None
        self._owns_hotspot = False
        self.ip_wait = ip_wait
        self.ip_interval = ip_interval

    @property
    def lease(self) -> Lease | None:
        """The verified lease, or None. Read by the GUI and by ``HotspotManager``."""
        return self._lease

    # -- probe ----------------------------------------------------------------
    def probe(self) -> Capability:
        try:
            ns = wr.api("networkoperators")
        except HotspotError as exc:
            return Capability(BACKEND_ID, False, exc.message, exc.kind, detail={"cause": "import"})

        radio = self._radio_state(ns)
        if radio is False:
            return Capability(
                BACKEND_ID,
                False,
                "The Wi-Fi radio is off (airplane mode or a hardware switch), so no hotspot can start.",
                ErrorKind.RADIO_OFF,
                detail={"radio": "off"},
            )

        try:
            profiles = wr.run_async(ns.ConnectionProfile.get_connection_profiles_async(), timeout=8.0)
        except Exception as exc:  # noqa: BLE001
            return Capability(
                BACKEND_ID,
                False,
                f"Could not list saved connections: {exc}",
                ErrorKind.API_UNAVAILABLE,
            )
        profile = _pick_profile(ns, list(profiles or []))
        if profile is None:
            return Capability(
                BACKEND_ID,
                False,
                "No saved Wi-Fi or Ethernet connection exists to share, and the hotspot API "
                "refuses to start without one.",
                ErrorKind.NO_CONNECTION_PROFILE,
                detail={"profiles_seen": str(len(profiles or []))},
            )

        try:
            manager = ns.NetworkOperatorTetheringManager.create_from_connection_profile(profile)
        except Exception as exc:  # noqa: BLE001
            return Capability(
                BACKEND_ID, False, f"Hotspot API rejected this connection: {exc}", ErrorKind.UNKNOWN
            )

        capability_name = self._capability_name(ns, manager)
        error_kind, message = _CAPABILITY_TO_ERROR.get(
            capability_name, (ErrorKind.DEVICE_NOT_CAPABLE, f"TetheringCapability={capability_name}")
        )
        if capability_name != "ENABLED":
            return Capability(
                BACKEND_ID,
                False,
                message or f"TetheringCapability is {capability_name}",
                error_kind,
                detail={"profile": getattr(profile, "display_name", "?")},
            )

        already = False
        try:
            already = int(enum_or_int(manager.current_operational_state)) == 1
        except Exception:  # noqa: BLE001
            already = False
        return Capability(
            BACKEND_ID,
            True,
            f"Available via the saved connection “{getattr(profile, 'display_name', '?')}”"
            + (" — hotspot is already running." if already else "."),
            detail={"profile": getattr(profile, "display_name", ""), "already_running": str(already)},
            provides_dhcp=True,
            provides_client_list=True,
        )

    @staticmethod
    def _radio_state(ns) -> bool | None:
        """True/False from the Wi-Fi adapter's own state; None when we cannot tell."""
        if not ns.has_module("wifi"):
            return None
        try:
            adapter = wr.run_async(ns.WiFiAdapter.get_default_async(), timeout=6.0)
        except Exception:  # noqa: BLE001
            return None
        if adapter is None:
            # No Wi-Fi adapter at all is a different diagnosis from "radio off", and the tethering
            # probe is not the place to make it — the profile check below is more specific.
            return None
        state = wr.enum_label(ns, "wifi", "WiFiAdapterState", getattr(adapter, "state", ""), "").lower()
        if not state:
            return None
        return not ("disabled" in state or state in ("0", "2"))

    # -- start ----------------------------------------------------------------
    def start(self, config: Config, *, allow_existing: bool = True) -> Lease:  # noqa: PLR0912
        if self._state.is_active and self._lease:
            if allow_existing:
                return self._lease
            raise HotspotError(
                ErrorKind.ALREADY_STARTED, "A hotspot is already running in this app.", BACKEND_ID
            )
        ns = wr.api("networkoperators")
        if self._radio_state(ns) is False:
            self._state = State.ERROR
            raise self._error(
                ErrorKind.RADIO_OFF,
                "The Wi-Fi radio is off, so Windows cannot start a hotspot.",
                retryable=True,
                manual_steps=MANUAL_HOTSPOT_STEPS,
            )
        self._state = State.STARTING
        self._message = "Preparing Windows mobile hotspot…"

        profiles = wr.run_async(ns.ConnectionProfile.get_connection_profiles_async(), timeout=8.0)
        profile = _pick_profile(ns, list(profiles or []))
        if profile is None:
            self._state = State.ERROR
            raise self._error(
                ErrorKind.NO_CONNECTION_PROFILE,
                "Windows needs a saved connection to share before it will start a hotspot.",
                retryable=True,
                manual_steps=MANUAL_HOTSPOT_STEPS,
            )

        try:
            manager = ns.NetworkOperatorTetheringManager.create_from_connection_profile(profile)
        except Exception as exc:  # noqa: BLE001
            self._state = State.ERROR
            raise self._error(
                ErrorKind.API_UNAVAILABLE,
                f"The hotspot API rejected this connection: {exc}",
                cause=exc,
            ) from exc

        capability_name = self._capability_name(ns, manager)
        if capability_name != "ENABLED":
            kind, message = _CAPABILITY_TO_ERROR.get(capability_name, (ErrorKind.DEVICE_NOT_CAPABLE, ""))
            self._state = State.ERROR
            raise self._error(
                kind,
                message or f"This adapter reports TetheringCapability={capability_name}.",
                manual_steps=MANUAL_HOTSPOT_STEPS,
            )

        self._write_configuration(manager, config)
        self._message = "Starting hotspot…"
        operation = manager.start_tethering_operation()
        wr.attach_progress(operation, self._on_progress)
        try:
            result = wr.run_async(operation, timeout=config.start_timeout)
        except wr.AsyncTimeout as exc:
            self._safe_stop(manager)
            self._state = State.ERROR
            raise self._error(
                ErrorKind.TIMEOUT,
                f"Windows did not answer within {config.start_timeout:.0f}s.",
                retryable=True,
                cause=exc,
            ) from exc
        except HotspotError:
            raise
        except Exception as exc:  # noqa: BLE001
            self._safe_stop(manager)
            self._state = State.ERROR
            raise self._error(
                ErrorKind.UNKNOWN, f"StartTetheringOperation failed: {exc}", retryable=True, cause=exc
            ) from exc

        status_name = wr.enum_label(
            ns,
            "networkoperators",
            "NetworkOperatorTetheringOperationStatus",
            getattr(result, "status", None),
            "UNKNOWN",
        ).upper()
        if status_name != "SUCCESS":
            self._state = State.ERROR
            already = status_name == "ALREADY_STARTED"
            if already and allow_existing:
                # Not ours, but usable: adopt the existing hotspot instead of tearing it down.
                self._manager = manager
                self._owns_hotspot = False
                return self._adopt_existing(config)
            kind, message, retryable = _STATUS_TO_ERROR.get(
                status_name, (ErrorKind.UNKNOWN, f"Windows reported {status_name}.", True)
            )
            control_response = getattr(result, "control_response", "") or ""
            if control_response:
                message = f"{message} (modem response: {control_response})"
            raise self._error(kind, message, retryable=retryable, manual_steps=MANUAL_HOTSPOT_STEPS)

        self._manager = manager
        self._owns_hotspot = True
        return self._build_lease(config)

    def _write_configuration(self, manager, config: Config) -> None:
        """SSID + passphrase must land on the adapter *before* start, or phones join an old key."""
        try:
            access_point = manager.access_point_configuration
        except Exception:  # noqa: BLE001
            log.warning("no access point configuration object; using the OS-configured SSID")
            return
        for attribute, value in (("ssid", config.ssid), ("password", config.passphrase)):
            try:
                setattr(access_point, attribute, value)
            except Exception as exc:  # noqa: BLE001
                log.warning("could not set hotspot %s: %s", attribute, exc)
        for attribute, value in (
            ("max_connections", config.max_connections),
            ("hidden_ssid_enabled", config.allow_hidden_ssid),
        ):
            try:
                setattr(access_point, attribute, value)
            except Exception:
                continue
        _set_band(access_point, config.band)
        if config.channel:
            try:
                access_point.channel = config.channel
            except Exception:  # noqa: BLE001
                log.debug("channel override not supported by this driver")

    def _on_progress(self, sender, args) -> None:  # pragma: no cover - live only
        try:
            value = getattr(args, "progress", None)
            self._progress = float(value) / 100.0 if value is not None and value > 1 else value
        except Exception:  # noqa: BLE001
            self._progress = None

    def _build_lease(self, config: Config) -> Lease:
        ssid, password = self._read_back(config)
        self._message = "Waiting for the hotspot interface to appear…"
        detection = detect_with_retry(
            Hints(since=time.time() - 5.0), timeout=self.ip_wait, interval=self.ip_interval
        )
        self._state = State.RUNNING if detection else State.DEGRADED
        self._message = (
            f"Hotspot “{ssid}” is up on {detection.ipv4}/{detection.prefix_len}."
            if detection
            else f"Hotspot “{ssid}” is running, but no address was detected on it yet."
        )
        lease = Lease(
            backend=BACKEND_ID,
            ssid=ssid,
            passphrase=password,
            band=config.band,
            channel=config.channel,
            ipv4=detection.ipv4 if detection else None,
            prefix_len=detection.prefix_len if detection else None,
            mac=detection.adapter.mac if detection else "",
            adapter_index=detection.adapter.index if detection else None,
            adapter_name=detection.adapter.friendly_name if detection else "",
            dhcp=Dhcp.PROVIDED,
            detected_via=detection.via if detection else "not-detected",
        )
        self._lease = lease
        if detection is None:
            log.warning("tethering started but no serving address was found")
        return lease

    def _read_back(self, config: Config) -> tuple[str, str]:
        """Ask Windows what it actually applied; a driver may silently reject our SSID."""
        try:
            access_point = self._manager.access_point_configuration
            ssid = (getattr(access_point, "ssid", "") or "").strip() or config.ssid
            password = (getattr(access_point, "password", "") or "").strip() or config.passphrase
            if ssid != config.ssid or password != config.passphrase:
                log.warning(
                    "Windows kept its own hotspot settings: SSID %r (wanted %r)", ssid, config.ssid
                )
            return ssid, password
        except Exception:  # noqa: BLE001
            return config.ssid, config.passphrase

    def _adopt_existing(self, config: Config) -> Lease:
        lease = self._build_lease(config)
        return lease

    # -- stop -----------------------------------------------------------------
    def stop(self) -> None:
        manager, self._manager = self._manager, None
        self._state = State.STOPPING
        if manager is not None and self._owns_hotspot:
            try:
                wr.run_async(manager.stop_tethering_operation(), timeout=15.0)
            except Exception as exc:  # noqa: BLE001
                # A failed stop is not fatal — the lease is gone from our side, and the OS will
                # drop the hotspot when the last client leaves. Say so, loudly, in the log.
                log.warning("StopTetheringOperation did not confirm: %s", exc)
        self._lease = None
        self._owns_hotspot = False
        self._state = State.STOPPED
        self._message = "Stopped."

    def _safe_stop(self, manager) -> None:
        try:
            wr.run_async(manager.stop_tethering_operation(), timeout=10.0)
        except Exception:  # noqa: BLE001
            log.debug("cleanup stop failed", exc_info=True)

    # -- status / clients ------------------------------------------------------
    def status(self) -> Status:
        return Status(
            state=self._state,
            backend=BACKEND_ID,
            lease=self._lease,
            message=self._message,
            progress=self._progress,
        )

    def clients(self) -> list[Client]:
        if self._manager is None:
            return []
        try:
            raw = wr.run_async(self._manager.get_tethering_clients_async(), timeout=8.0)
        except Exception as exc:  # noqa: BLE001
            log.debug("GetTetheringClients failed: %s", exc)
            return []
        # ARP gives us the one thing the tethering API does not: which MAC owns which address.
        known = {mac: address for address, mac in _arp_for(self._lease)}
        out: list[Client] = []
        for client in raw or []:
            mac = normalise_mac(getattr(client, "mac_address", ""))
            name = (getattr(client, "device_name", "") or "").strip()
            out.append(
                Client(
                    ipv4=known.get(mac),
                    mac=mac,
                    hostname=name or None,
                    source=ClientSource.TETHERING_API,
                )
            )
        return out

    # -- helpers ---------------------------------------------------------------
    @staticmethod
    def _capability_name(ns, manager) -> str:
        return wr.enum_label(
            ns, "networkoperators", "TetheringCapability", manager.tethering_capability, "UNKNOWN"
        ).upper()

    def _error(
        self,
        kind: ErrorKind,
        message: str,
        *,
        retryable: bool = False,
        manual_steps: tuple[str, ...] = (),
        cause: BaseException | None = None,
    ) -> HotspotError:
        return HotspotError(
            kind,
            message,
            backend=BACKEND_ID,
            hint=describe_error(kind),
            manual_steps=manual_steps or MANUAL_HOTSPOT_STEPS,
            retryable=retryable,
            cause=cause,
        )


def enum_or_int(value) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        name = enum_name(value, "0")
        return int(name) if name.isdigit() else 0


def _arp_for(lease: Lease | None):
    if not lease:
        return []
    return neighbours_for(str(lease.subnet) if lease.subnet else None)


def describe_state(state) -> str:  # pragma: no cover - diagnostics helper
    return enum_name(state, str(state))
