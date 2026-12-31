"""Backend 2: ``netsh wlan set hostednetwork`` (the legacy SoftAP).

Deprecated and unsupported on most modern drivers, but it costs one cheap, side-effect-free
``netsh wlan show drivers`` to find out, and where it works it is the friendliest API in the list.
Kept ahead of Wi-Fi Direct for that reason: a working hosted network with ICS beats a working
Wi-Fi Direct link that needs manual phone-side IP settings.

Parsing is done on *label values*, never on line numbers, because the output is localised:
on a German or Chinese Windows the section headers differ but ``netsh`` keeps the ``Name : value``
shape, and we fall back to codepage-independent tokens (``SSID``, ``Yes``/``No``).
"""

from __future__ import annotations

import dataclasses
import logging
import re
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
from .ipdetect import Hints, client_static_instructions, detect_with_retry

log = logging.getLogger("filehubnas.hotspot.hostednetwork")

BACKEND_ID = BackendId.HOSTED_NETWORK
_NETSH = "netsh"
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


def _value(text: str, *labels: str) -> str | None:
    """``"Hosted network supported  : Yes     "`` → ``"Yes"`` for label ``"supported"``."""
    for line in text.splitlines():
        stripped = _ANSI_RE.sub("", line).strip()
        if ":" not in stripped:
            continue
        key, _, value = stripped.partition(":")
        key = key.strip().lower().rstrip(".")
        # netsh quotes string values ("FileHubNAS") and pads the rest; both would break the
        # SSID comparison that decides whether the QR code is telling the truth.
        value = value.strip().strip('"').strip()
        if any(label.lower() in key for label in labels) and value:
            return value
    return None


def _is_started(raw: str | None) -> bool:
    """"Not started" contains the substring "started", and treating it as running means we adopt a
    network that does not exist and never issue the configure command. Seen on real drivers too,
    which is why the check is equality-shaped rather than a substring test."""
    if not raw:
        return False
    token = raw.strip().lower().strip('"').strip()
    if token.startswith("not"):
        return False
    return token in {"started", "running", "active", "allowed"} or "started" in token


def _yes_no(raw: str | None) -> bool | None:
    if raw is None:
        return None
    token = raw.strip().lower()
    if token.startswith(("y", "ja", "oui", "si", "ye")) or token in {"true", "1"}:
        return True
    if token.startswith(("n", "non", "nein", "falsch", "0")) or token in {"false"}:
        return False
    return None


class HostedNetworkBackend:
    id = BACKEND_ID

    def __init__(self, *, ip_wait: float = 8.0) -> None:
        self._lease: Lease | None = None
        self._state = State.STOPPED
        self._message = ""
        self._previous_mode: str | None = None
        self.ip_wait = ip_wait

    # -- probe ----------------------------------------------------------------
    def probe(self) -> Capability:
        drivers = subprocessutil.run([_NETSH, "wlan", "show", "drivers"], timeout=12.0)
        if not drivers.ok and not drivers.stdout:
            return Capability(
                BACKEND_ID,
                False,
                f"netsh wlan is unavailable ({drivers.error or drivers.returncode}).",
                ErrorKind.API_UNAVAILABLE,
            )
        supported = _yes_no(_value(drivers.stdout, "hosted network supported", "Tragernetz"))
        if supported is None:
            return Capability(
                BACKEND_ID,
                False,
                "This build of Windows does not report hosted-network support (removed in "
                "recent driver stacks).",
                ErrorKind.DRIVER_UNSUPPORTED,
            )
        if not supported:
            return Capability(
                BACKEND_ID,
                False,
                "The Wi-Fi driver says hosted network is not supported.",
                ErrorKind.DRIVER_UNSUPPORTED,
                detail={"netsh": "hosted network supported: No"},
            )
        return Capability(
            BACKEND_ID,
            True,
            "Driver advertises hosted-network support.",
            provides_dhcp=False,
            provides_client_list=True,
            detail={"netsh": "hosted network supported: Yes"},
        )

    # -- start ----------------------------------------------------------------
    def start(self, config: Config, *, allow_existing: bool = True) -> Lease:  # noqa: PLR0912
        self._state = State.STARTING
        self._message = "Configuring hosted network…"

        show = subprocessutil.run([_NETSH, "wlan", "show", "hostednetwork"], timeout=12.0)
        state = _value(show.stdout, "status", "State")
        if _is_started(state) and allow_existing:
            log.info("hosted network already started; adopting it")
            return self._build_lease(config, adopt=True)

        # mode=allow must precede start; keyUsage=persistent survives reboots, which is what
        # makes the QR code we printed yesterday still valid today.
        configured = subprocessutil.run(
            [
                _NETSH,
                "wlan",
                "set",
                "hostednetwork",
                "mode=allow",
                f"ssid={config.ssid}",
                f"key={config.passphrase}",
                "keyUsage=persistent",
            ],
            timeout=20.0,
        )
        if not configured.ok:
            detail = (configured.output() or "").strip()[:400]
            self._state = State.ERROR
            raise HotspotError(
                ErrorKind.DRIVER_UNSUPPORTED
                if "not supported" in detail.lower()
                else ErrorKind.ELEVATION_REQUIRED
                if "run" in detail.lower() or "admin" in detail.lower()
                else ErrorKind.UNKNOWN,
                "Windows refused to configure a hosted network.",
                backend=BACKEND_ID,
                hint=detail or "This usually means the driver dropped SoftAP support.",
                manual_steps=MANUAL_HOTSPOT_STEPS,
                cause=RuntimeError(detail),
            )

        self._message = "Starting hosted network…"
        started = subprocessutil.run([_NETSH, "wlan", "start", "hostednetwork"], timeout=20.0)
        status = (_value(started.output(), "status") or "").lower()
        if not started.ok and "already started" not in status and not _is_started(status):
            self._state = State.ERROR
            raise HotspotError(
                ErrorKind.UNKNOWN,
                "The hosted network could not be started.",
                backend=BACKEND_ID,
                hint=(started.output() or "").strip()[:300]
                or "The radio may be occupied by the Windows hotspot feature.",
                retryable=True,
                manual_steps=MANUAL_HOTSPOT_STEPS,
            )

        return self._build_lease(config)

    def _build_lease(self, config: Config, *, adopt: bool = False) -> Lease:
        detection = detect_with_retry(
            Hints(since=time.time() - 30.0 if adopt else time.time() - 5.0),
            timeout=self.ip_wait,
        )
        ssid = config.ssid
        if adopt:
            show = subprocessutil.run([_NETSH, "wlan", "show", "hostednetwork"], timeout=12.0)
            ssid = _value(show.stdout, "ssid") or config.ssid
        # A hosted network has no DHCP server of its own unless Internet Connection Sharing is
        # enabled on an upstream adapter, which we cannot assume offline.
        instructions = client_static_instructions(detection) if detection else ()
        dhcp = Dhcp.STATIC_REQUIRED
        self._state = State.RUNNING if detection else State.DEGRADED
        self._message = (
            f"Hosted network “{ssid}” started on {detection.ipv4} — "
            "no DHCP server, clients need a static address."
            if detection
            else f"Hosted network “{ssid}” started, but its address is not visible yet."
        )
        self._lease = Lease(
            backend=BACKEND_ID,
            ssid=ssid,
            passphrase=config.passphrase,
            band=config.band,
            channel=config.channel,
            ipv4=detection.ipv4 if detection else None,
            prefix_len=detection.prefix_len if detection else None,
            mac=detection.adapter.mac if detection else "",
            adapter_index=detection.adapter.index if detection else None,
            adapter_name=detection.adapter.friendly_name if detection else "",
            dhcp=dhcp,
            detected_via=detection.via if detection else "not-detected",
            client_instructions=instructions,
        )
        return self._lease

    # -- stop -----------------------------------------------------------------
    def stop(self) -> None:
        self._state = State.STOPPING
        subprocessutil.run([_NETSH, "wlan", "stop", "hostednetwork"], timeout=15.0)
        # disallow so the virtual adapter stops lingering in Device Manager / routing tables
        subprocessutil.run([_NETSH, "wlan", "set", "hostednetwork", "mode=disallow"], timeout=15.0)
        self._lease = None
        self._state = State.STOPPED
        self._message = "Hosted network stopped."

    # -- status / clients ------------------------------------------------------
    def status(self) -> Status:
        return Status(self._state, BACKEND_ID, self._lease, self._message)

    def clients(self) -> list[Client]:
        """Parse ``netsh wlan show hostednetwork``.

        Drivers differ in shape: most print a MAC per line and an indented ``IP address`` under it,
        some put both on one line, and a few report only a count — in which case we fall back to the
        ARP table for the link subnet so the GUI is never empty for no reason.
        """
        show = subprocessutil.run([_NETSH, "wlan", "show", "hostednetwork"], timeout=10.0)
        out: list[Client] = []
        pending: Client | None = None
        in_client_section = False
        for line in show.stdout.splitlines():
            stripped = line.strip()
            lowered = stripped.lower()
            # The report also contains the AP's own BSSID and physical address; treating those as
            # clients would show the laptop as a device attached to itself.
            if "client" in lowered and "associat" in lowered:
                in_client_section = True
                continue
            if in_client_section and lowered and not stripped and ":" not in stripped:
                continue
            if in_client_section and (lowered.startswith(("hosted network", "ssid", "status", "physical address", "bssid", "interface"))):
                in_client_section = False
            if not in_client_section:
                continue
            mac_match = re.search(r"(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}", stripped)
            ip_match = re.search(r"\d{1,3}(?:\.\d{1,3}){3}", stripped)
            if mac_match:
                if pending:
                    out.append(pending)
                pending = Client(ipv4=ip_match.group(0) if ip_match else None,
                                 mac=normalise_mac(mac_match.group(0)), source=ClientSource.MANUAL)
                continue
            if pending is not None and ip_match and "ip address" in stripped.lower():
                pending = dataclasses.replace(pending, ipv4=ip_match.group(0))
        if pending:
            out.append(pending)
        if out:
            return out
        if self._lease and self._lease.subnet:
            from .adapterinfo import neighbours_for

            return [
                Client(ipv4=ip, mac=mac, source=ClientSource.ARP)
                for ip, mac in neighbours_for(str(self._lease.subnet))
            ]
        return out

    # -- internals -------------------------------------------------------------
    def _netsh(self, *args: str, timeout: float = 15.0):
        return subprocessutil.run([_NETSH, "wlan", *args], timeout=timeout)

