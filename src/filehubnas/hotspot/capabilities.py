"""Adapter support detection and the human-readable diagnosis.

Requirement: *"detect adapter support and show a clear error with manual hotspot steps."* That is
this module's entire job, and it is deliberately the one place that knows how to explain failure.
It runs every probe read-only, collects what each backend said, picks a recommendation, and emits
text that is safe to paste into a bug report.

Nothing here mutates the system.
"""

from __future__ import annotations

import logging
import re
import sys
from collections.abc import Sequence
from dataclasses import dataclass, field

from ..net import subprocessutil
from .contracts import (
    MANUAL_HOTSPOT_STEPS,
    BackendId,
    Capability,
    ErrorKind,
    HotspotError,
)
from .ipdetect import Hints, detect

log = logging.getLogger("filehubnas.hotspot.capabilities")


@dataclass
class WindowsBuild:
    major: int = 0
    minor: int = 0
    build: int = 0

    @property
    def label(self) -> str:
        return f"Windows {self.major}.{self.minor} (build {self.build})" if self.build else "unknown"

    @property
    def is_windows_10_or_11(self) -> bool:
        return self.major in (10, 11) or (self.major == 0 and self.build == 0)


def current_build() -> WindowsBuild:
    if sys.platform != "win32":
        return WindowsBuild(0, 0, 0)
    version = sys.getwindowsversion()
    return WindowsBuild(version.major, version.minor, version.build)


@dataclass
class AdapterSupport:
    """Everything we can learn about the radio without asking permission to change it."""

    winrt_available: bool = False
    winrt_error: str = ""
    build: WindowsBuild = field(default_factory=WindowsBuild)
    wifi_adapter_names: tuple[str, ...] = ()
    radio_on: bool | None = None
    airplane_mode: bool | None = None
    hosted_network_supported: bool | None = None
    tethering_capability: str = "unknown"
    wifi_direct_supported: bool | None = None
    driver_bands: tuple[str, ...] = ()
    channels_supported: tuple[int, ...] = ()
    elevated: bool = False
    notes: list[str] = field(default_factory=list)

    @property
    def has_wifi(self) -> bool:
        return bool(self.wifi_adapter_names)


def _radio_state() -> tuple[bool | None, bool | None]:
    """(radio_on, airplane_mode) from ``netsh wlan show interfaces`` / wireless display state."""
    result = subprocessutil.run(["netsh", "wlan", "show", "interfaces"], timeout=10.0)
    text = result.stdout or ""
    radio_on: bool | None = None
    match = re.search(r"State\s*:\s*(.+)", text, re.IGNORECASE)
    if match:
        value = match.group(1).strip().lower()
        # "disconnected" still means the radio is usable; "off"/"disabled" does not.
        if value.startswith("disconnected") or "available" in value or value.startswith(("on", "y")):
            radio_on = True
        elif value.startswith(("off", "disabled", "n")):
            radio_on = False
    flight = subprocessutil.run(["netsh", "wlan", "show", "wirelessdisplaycapabilities"], timeout=8.0)
    airplane: bool | None = None
    blob = (flight.stdout or "") + text
    if re.search(r"airplane mode\s*:\s*on", blob, re.IGNORECASE):
        airplane = True
    elif re.search(r"airplane mode\s*:\s*off", blob, re.IGNORECASE):
        airplane = False
    return radio_on, airplane


def _hosted_network_supported() -> bool | None:
    result = subprocessutil.run(["netsh", "wlan", "show", "drivers"], timeout=12.0)
    if not result.stdout:
        return None
    match = re.search(
        r"hosted network supported\s*:\s*(.+)", result.stdout, re.IGNORECASE
    )
    if not match:
        return None
    value = match.group(1).strip().lower()
    if value.startswith("y"):
        return True
    if value.startswith("n"):
        return False
    return None


def _driver_bands_and_channels() -> tuple[tuple[str, ...], tuple[int, ...]]:
    result = subprocessutil.run(["netsh", "wlan", "show", "drivers"], timeout=12.0)
    bands: list[str] = []
    channels: list[int] = []
    for line in (result.stdout or "").splitlines():
        key, _, value = line.partition(":")
        key = key.strip().lower()
        value = value.strip()
        if "radio type" in key or "band" in key:
            bands.extend(re.findall(r"802\.11[a-z]{1,3}|2\.4\s*GHz|5\s*GHz|6\s*GHz", value, re.I))
        if key.startswith("channel") or "channels" in key:
            channels.extend(int(part) for part in re.findall(r"\b(\d{1,3})\b", value) if int(part) <= 177)
    return tuple(dict.fromkeys(bands)), tuple(sorted(set(channels)))


def collect_support() -> AdapterSupport:
    from . import winrt_imports as wr

    # These read ``netsh``, which answers on Windows and returns "not found" elsewhere. Gating on
    # the platform instead of on the command would make the recorded-output tier untestable here —
    # and the recorded tier is how driver quirks get covered before anyone owns a laptop.
    support = AdapterSupport(
        build=current_build(),
        elevated=subprocessutil.is_elevated(),
        hosted_network_supported=_hosted_network_supported(),
    )
    support.radio_on, support.airplane_mode = _radio_state()
    support.driver_bands, support.channels_supported = _driver_bands_and_channels()

    namespace = wr.get_namespace()
    support.winrt_available = namespace is not None
    if not support.winrt_available:
        support.winrt_error = "; ".join(wr.import_errors()) or "winrt not importable"
        if sys.platform != "win32":
            support.notes.append(
                f"Not Windows ({sys.platform}) — the live hotspot APIs are unavailable here."
            )
        return support

    if namespace.has_module("wifi"):
        try:
            adapter = wr.run_async(namespace.WiFiAdapter.get_default_async(), timeout=8.0)
            support.wifi_direct_supported = adapter is not None
            if adapter is not None:
                network_adapter = getattr(adapter, "network_adapter", None)
                name = getattr(network_adapter, "friendly_name", None) or getattr(
                    adapter, "device_id", "Wi-Fi"
                )
                support.wifi_adapter_names = (str(name).strip(),)
                support.wifi_direct_supported = True
                state = wr.enum_label(namespace, "wifi", "WiFiAdapterState", adapter.state, "")
                if state and "disabled" in state.lower():
                    support.radio_on = False
                    if "hardware" in state.lower():
                        support.notes.append("Radio is disabled by a hardware switch or flight mode.")
        except Exception as exc:  # noqa: BLE001
            support.notes.append(f"Wi-Fi Direct probe failed: {exc}")
            log.debug("wifi adapter probe failed", exc_info=True)

    if namespace.has_module("networkoperators"):
        try:
            profiles = wr.run_async(
                namespace.ConnectionProfile.get_connection_profiles_async(), timeout=8.0
            )
            profiles = list(profiles or [])
            if not profiles:
                support.notes.append(
                    "Windows has no saved connection profile, which Mobile hotspot requires."
                )
            for profile in profiles:
                manager = namespace.NetworkOperatorTetheringManager.create_from_connection_profile(
                    profile
                )
                support.tethering_capability = wr.enum_label(
                    namespace,
                    "networkoperators",
                    "TetheringCapability",
                    manager.tethering_capability,
                    "UNKNOWN",
                ).lower()
                if support.tethering_capability == "enabled":
                    break
        except Exception as exc:  # noqa: BLE001
            support.tethering_capability = "error"
            support.notes.append(f"TetheringManager probe failed: {exc}")
            log.debug("tethering probe failed", exc_info=True)

    if not support.wifi_adapter_names:
        from .adapterinfo import enumerate_adapters

        support.wifi_adapter_names = tuple(
            adapter.friendly_name
            for adapter in enumerate_adapters()
            if "wi-fi" in adapter.friendly_name.lower() or "wlan" in adapter.friendly_name.lower()
        )
    return support


@dataclass
class Diagnosis:
    support: AdapterSupport
    capabilities: list[Capability] = field(default_factory=list)
    recommended: BackendId | None = None
    detected_ipv4: str | None = None
    manual_steps: Sequence[str] = MANUAL_HOTSPOT_STEPS

    @property
    def any_supported(self) -> bool:
        return any(capability.supported for capability in self.capabilities)

    def failure_for(self, backend: BackendId) -> Capability | None:
        for capability in self.capabilities:
            if capability.backend is backend and not capability.supported:
                return capability
        return None

    def as_dict(self) -> dict[str, object]:
        return {
            "build": self.support.build.label,
            "elevated": self.support.elevated,
            "winrt_available": self.support.winrt_available,
            "winrt_error": self.support.winrt_error,
            "radio_on": self.support.radio_on,
            "airplane_mode": self.support.airplane_mode,
            "wifi_adapters": list(self.support.wifi_adapter_names),
            "hosted_network_supported": self.support.hosted_network_supported,
            "tethering_capability": self.support.tethering_capability,
            "wifi_direct_supported": self.support.wifi_direct_supported,
            "bands": list(self.support.driver_bands),
            "channels": list(self.support.channels_supported),
            "detected_ipv4": self.detected_ipv4,
            "recommended": self.recommended.value if self.recommended else None,
            "backends": [
                {
                    "backend": capability.backend.value,
                    "supported": capability.supported,
                    "reason": capability.reason,
                    "kind": capability.failure_kind.value if capability.failure_kind else None,
                    "dhcp": capability.provides_dhcp,
                    "clients": capability.provides_client_list,
                    "elevation": capability.requires_elevation,
                    "detail": capability.detail,
                }
                for capability in self.capabilities
            ],
            "notes": list(self.support.notes),
        }

    def as_text(self) -> str:
        support = self.support
        lines = [
            f"OS                     : {support.build.label}"
            + (" [not Windows — APIs unavailable]" if not support.build.build else ""),
            f"Elevated               : {'yes' if support.elevated else 'no'}",
            f"PyWinRT available      : {'yes' if support.winrt_available else 'no — ' + (support.winrt_error or 'n/a')}",
            f"Wi-Fi adapters         : {', '.join(support.wifi_adapter_names) or 'NONE FOUND'}",
            f"Radio on               : {_tri(support.radio_on)}",
            f"Airplane mode          : {_tri(support.airplane_mode)}",
            f"Hosted network         : {_tri(support.hosted_network_supported)}",
            f"Tethering capability   : {support.tethering_capability}",
            f"Wi-Fi Direct           : {_tri(support.wifi_direct_supported)}",
            f"Bands / channels       : {', '.join(support.driver_bands) or 'unknown'}"
            + (f" / {len(support.channels_supported)} channels" if support.channels_supported else ""),
            f"Detected serving IP    : {self.detected_ipv4 or 'none'}",
            f"Recommended backend    : {self.recommended.display_name if self.recommended else 'NONE'}",
            "",
            "Backend verdicts:",
        ]
        for capability in self.capabilities:
            mark = "OK  " if capability.supported else "NO  "
            lines.append(f"  [{mark}] {capability.backend.display_name}")
            lines.append(f"         {capability.reason or 'no reason reported'}")
            if capability.failure_kind:
                lines.append(f"         cause: {capability.failure_kind.value}")
        for note in support.notes:
            lines.append(f"note: {note}")
        if not self.any_supported:
            lines += ["", "Manual steps to do it in Windows Settings:"]
            lines += [f"  {index}. {step}" for index, step in enumerate(self.manual_steps, start=1)]
        return "\n".join(lines)


def _tri(value: bool | None) -> str:
    return "unknown" if value is None else ("yes" if value else "no")


def diagnose(backends: Sequence[object] = (), *, probes: bool = True) -> Diagnosis:
    """Run every probe and build the diagnosis. ``backends`` defaults to the registry's list."""
    if not backends:
        from .registry import default_backends

        backends = default_backends(probe_only=True)
    capabilities: list[Capability] = []
    for backend in backends:
        if not probes:
            continue
        try:
            capabilities.append(backend.probe())
        except HotspotError as exc:
            capabilities.append(
                Capability(exc.backend or backend.id, False, exc.message, exc.kind)  # type: ignore[attr-defined]
            )
        except Exception as exc:  # noqa: BLE001 - a broken probe must not hide the others
            log.warning("backend %s probe crashed", getattr(backend, "id", backend), exc_info=True)
            capabilities.append(
                Capability(
                    getattr(backend, "id", BackendId.FAKE),
                    False,
                    f"The probe itself failed: {exc}",
                    ErrorKind.UNKNOWN,
                )
            )
    support = collect_support()
    ranked = sorted(
        [capability for capability in capabilities if capability.supported],
        key=lambda c: -c.score,
    )
    best, _ = detect(Hints(since=0.0), verify=False)
    diagnosis = Diagnosis(
        support=support,
        capabilities=list(capabilities),
        recommended=ranked[0].backend if ranked else None,
        detected_ipv4=best.ipv4 if best else None,
    )
    return diagnosis


def error_from_diagnosis(diagnosis: Diagnosis) -> HotspotError:
    """The single error to show when nothing can start."""
    kinds = [c.failure_kind for c in diagnosis.capabilities if not c.supported]
    priority = (
        ErrorKind.RADIO_OFF,
        ErrorKind.NO_ADAPTER,
        ErrorKind.DEVICE_NOT_CAPABLE,
        ErrorKind.DRIVER_UNSUPPORTED,
        ErrorKind.NO_CONNECTION_PROFILE,
        ErrorKind.DISABLED_BY_OPERATOR,
        ErrorKind.API_UNAVAILABLE,
    )
    kind = next((candidate for candidate in priority if candidate in kinds), ErrorKind.UNKNOWN)
    reasons = "; ".join(c.reason for c in diagnosis.capabilities if c.reason and not c.supported)
    from .contracts import describe

    return HotspotError(
        kind,
        "None of the hotspot methods available on this machine can start an access point.",
        hint=describe(kind) or reasons,
        manual_steps=MANUAL_HOTSPOT_STEPS,
    )
