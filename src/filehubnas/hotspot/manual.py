"""Backend 4: adopt a hotspot the user turned on in Windows Settings.

Some drivers refuse every programmatic path (R1/R3 in RISKS.md). Rather than dead-ending with an
error dialog, the app walks the user through flipping the OS switch and then *reads the result
back*: the SSID and passphrase Windows actually used, the interface it created and the address it
has. The QR codes are rebuilt from that, so even in manual mode scanning still works and the
acceptance test still passes. This is the single biggest reason the feature degrades instead of
failing.

This backend never starts or stops anything network-facing. ``stop()`` deliberately does not turn
the hotspot off — it was not ours to begin with.
"""

from __future__ import annotations

import dataclasses
import logging
import re
import subprocess
import sys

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
from .ipdetect import Hints, detect_with_retry

log = logging.getLogger("filehubnas.hotspot.manual")

BACKEND_ID = BackendId.MANUAL
_SETTINGS_URI = "ms-settings:network-mobilehotspot"


def _hosted_is_running(raw: str) -> bool:
    token = (raw or "").strip().lower().strip('"')
    if token.startswith("not"):
        return False
    return "started" in token or token in {"running", "active"}
_PROFILE_SECTIONS = ("Security settings", "Sicherheitseinstellungen")


class ManualBackend:
    id = BACKEND_ID

    def __init__(
        self,
        *,
        require_known_password: bool = True,
        observe_wait: float = 0.0,
        start_wait: float = 6.0,
    ) -> None:
        self._cached_password = ""
        self.require_known_password = require_known_password
        self._observe_wait = observe_wait
        self._start_wait = start_wait
        self._lease: Lease | None = None
        self._state = State.STOPPED
        self._message = ""
        self._observed = False

    # -- probe ----------------------------------------------------------------
    def probe(self) -> Capability:
        observed = self.observe()
        if observed is None:
            return Capability(
                BACKEND_ID,
                False,
                "No Windows hotspot is currently running.",
                ErrorKind.STATE_LOST,
                detail={"steps": "see manual steps"},
            )
        lease = observed
        return Capability(
            BACKEND_ID,
            True,
            f"Found an existing hotspot “{lease.ssid}” on {lease.ipv4}.",
            provides_dhcp=lease.dhcp is Dhcp.PROVIDED,
            provides_client_list=True,
            detail={"ssid": lease.ssid, "ipv4": lease.ipv4 or "", "dhcp": lease.dhcp.value},
        )

    # -- read-back ------------------------------------------------------------
    def observe(self) -> Lease | None:
        """Return a lease for whatever hotspot is up right now, or None.

        Order of evidence: a hosted network we did not start → a running tethering manager →
        any access-point-looking interface with a private address.

        Does not poll — see :meth:`start` for the waiting variant.
        """
        return self._observe(timeout=self._observe_wait)

    def _observe(self, *, timeout: float) -> Lease | None:
        ssid = self._hosted_network_ssid()
        password = ""
        if not ssid:
            ssid = self._tethering_ssid()
        if ssid:
            # Windows has advertised a network; only the interface may still be arriving, so waiting
            # is worth the latency. With no SSID there is nothing to wait *for* — a manual hotspot
            # that has not been switched on will not appear because we polled harder — and blocking
            # the manager's fallback chain on it costs the user six seconds of nothing.
            detection = detect_with_retry(Hints(since=0.0), timeout=timeout)
        else:
            detection = detect_with_retry(Hints(since=0.0), timeout=0.0)
        if not ssid and detection is None:
            return None
        if ssid:
            password = self._password_for(ssid)
        if not password:
            password = self._password_from_registry()
        if detection is None and not ssid:
            return None
        return Lease(
            backend=BACKEND_ID,
            ssid=ssid or (detection.adapter.friendly_name if detection else "unknown"),
            passphrase=password,
            ipv4=detection.ipv4 if detection else None,
            prefix_len=detection.prefix_len if detection else None,
            mac=detection.adapter.mac if detection else "",
            adapter_index=detection.adapter.index if detection else None,
            adapter_name=detection.adapter.friendly_name if detection else "",
            # Windows' own hotspot runs a DHCP server; a hosted network does not.
            dhcp=Dhcp.PROVIDED if password or ssid else Dhcp.UNKNOWN,
            detected_via=detection.via if detection else "no-interface",
        )

    def _hosted_network_ssid(self) -> str | None:
        result = subprocessutil.run(["netsh", "wlan", "show", "hostednetwork"], timeout=8.0)
        if not result.ok:
            return None
        match = re.search(r"^\s*SSID\s*(?:name)?\s*:\s*(.+?)\s*$", result.stdout, re.MULTILINE)
        ssid = (match.group(1) if match else "").strip().strip('"').strip()
        if not ssid or ssid in {"0", "N/A", "<none>"}:
            return None
        status = re.search(r"^\s*(?:Status|State)\s*:\s*(.+?)\s*$", result.stdout, re.MULTILINE)
        # "Not started" contains "started" — a substring test here adopts a dead network.
        if status and not _hosted_is_running(status.group(1)):
            return None
        return ssid

    def _tethering_ssid(self) -> str | None:
        """Ask the tethering API whether Windows already has an AP up."""
        from . import winrt_imports as wr

        try:
            ns = wr.api("networkoperators")
            profiles = wr.run_async(ns.ConnectionProfile.get_connection_profiles_async(), timeout=6.0)
            for profile in list(profiles or []):
                manager = ns.NetworkOperatorTetheringManager.create_from_connection_profile(profile)
                if int(getattr(manager, "current_operational_state", 0) or 0) != 1:
                    continue
                access_point = manager.access_point_configuration
                ssid = (getattr(access_point, "ssid", "") or "").strip()
                if ssid:
                    self._cached_password = (getattr(access_point, "password", "") or "").strip()
                    return ssid
        except Exception as exc:  # noqa: BLE001
            log.debug("no tethering hotspot readable: %s", exc)
        return None

    def _password_for(self, ssid: str) -> str:
        """``netsh wlan show profile name=X key=clear`` — needs elevation for the key."""
        cached = getattr(self, "_cached_password", "")
        if cached:
            return cached
        result = subprocessutil.run(
            ["netsh", "wlan", "show", "profile", f"name={ssid}", "key=clear"], timeout=10.0
        )
        if not result.ok:
            return ""
        in_security = False
        for line in result.stdout.splitlines():
            stripped = line.strip()
            if any(section.lower() in stripped.lower() for section in _PROFILE_SECTIONS):
                in_security = True
            if not in_security and ":" not in stripped:
                continue
            key, _, value = stripped.partition(":")
            if key.strip().lower() in {"key content", "contenido clave", "schlüssel", "key"}:
                value = value.strip()
                if value and value.lower() not in {"yes", "ja"}:
                    return value
        return ""

    def _password_from_registry(self) -> str:
        """Mobile hotspot keeps its key under WcmSvc\\Tethering (elevated read)."""
        if sys.platform != "win32":
            return ""
        try:
            import winreg

            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\WcmSvc\\Tethering"
            ) as key:
                for value_name in ("MobileHotspotPublicProfile", "MobileHotspotPrivateProfile"):
                    try:
                        raw, _ = winreg.QueryValueEx(key, value_name)
                    except OSError:
                        continue
                    text = (
                        raw.decode("utf-16-le", "ignore")
                        if isinstance(raw, bytes)
                        else str(raw)
                    )
                    match = re.search(r"<keyData[^>]*>([^<]+)</keyData>", text)
                    if match:
                        return match.group(1).strip()
        except OSError as exc:
            log.debug("tethering registry read failed: %s", exc)
        return ""

    # -- start / stop ----------------------------------------------------------
    def start(self, config: Config, *, allow_existing: bool = True) -> Lease:
        self._state = State.PROBING
        self._message = "Looking for a hotspot you started in Windows Settings…"
        # Waiting here *is* right, unlike observe(): the user may have flipped the Settings switch a
        # second ago and Windows has not published the adapter yet.
        lease = self._observe(timeout=self._start_wait)
        if lease is None:
            self._state = State.ERROR
            raise HotspotError(
                ErrorKind.STATE_LOST,
                "No hotspot is running yet, and this machine will not let FileHubNAS start one.",
                backend=BACKEND_ID,
                hint="Follow the steps below, then press Re-detect.",
                manual_steps=MANUAL_HOTSPOT_STEPS,
            )
        if not lease.passphrase and self.require_known_password:
            self._state = State.DEGRADED
            self._message = (
                f"Found hotspot “{lease.ssid}” but Windows will not reveal its key without "
                "administrator rights."
            )
            raise HotspotError(
                ErrorKind.ELEVATION_REQUIRED,
                self._message,
                backend=BACKEND_ID,
                hint=subprocessutil.elevation_hint(),
                manual_steps=("Type the hotspot password manually in FileHubNAS instead.",),
            )
        if not lease.ipv4:
            self._state = State.DEGRADED
        else:
            self._state = State.RUNNING
        lease = dataclasses.replace(
            lease, passphrase=lease.passphrase or config.passphrase
        )
        self._lease = lease
        self._observed = True
        return lease

    def stop(self) -> None:
        # We never started it, so we never stop it — that is the user's switch to flip.
        self._lease = None
        self._state = State.STOPPED
        self._message = "Stopped observing the hotspot (it keeps running)."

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

    # -- convenience for the GUI ----------------------------------------------
    @staticmethod
    def open_settings() -> bool:
        """Jump the user straight to the Mobile hotspot page."""
        if sys.platform != "win32":
            return False
        try:
            subprocess.Popen(["cmd.exe", "/c", "start", "", _SETTINGS_URI])  # noqa: S603
            return True
        except OSError as exc:  # pragma: no cover
            log.warning("could not open Settings: %s", exc)
            return False

    def redetect(self, config: Config) -> Lease | None:
        """Re-read the live hotspot after the user says "I turned it on"."""
        self._cached_password = ""
        return self.start(config)
