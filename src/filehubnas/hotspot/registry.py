"""Backend registry and the selection policy.

The order is a *product* decision, not an API decision:

1. tethering   — join-and-go (DHCP works), best UX, most likely to be blocked by drivers
2. wifidirect  — join-and-go in link-local mode, works offline with no profile, needs admin to
                 pin the address but still degrades to "works if the phone APIPAs"
3. hostednetwork — join-and-go only with ICS enabled, deprecated on modern drivers
4. manual      — observe the OS hotspot; last, because it needs the user to do something

``select`` therefore sorts by (needs user action?, preference index) rather than trusting
``Capability.score`` alone — a backend that "supports" the API but forces the user to type an IP
into their phone is worse than one that does not.
"""

from __future__ import annotations

import logging

from .contracts import BackendId, Capability, HotspotBackend, HotspotError

log = logging.getLogger("filehubnas.hotspot.registry")

#: Tried in this order when everything is supported.
PREFERENCE: tuple[BackendId, ...] = (
    BackendId.TETHERING,
    BackendId.WIFI_DIRECT,
    BackendId.HOSTED_NETWORK,
    BackendId.MANUAL,
)


def default_backends(*, probe_only: bool = True, wfd_addressing: str | None = None) -> list[HotspotBackend]:
    """Instantiate the real backends. Never imports WinRT at module scope."""
    from .hostednetwork import HostedNetworkBackend
    from .manual import ManualBackend
    from .tethering import TetheringBackend
    from .wifidirect import Addressing, WifiDirectBackend

    wfd = WifiDirectBackend()
    if wfd_addressing:
        wfd.addressing = Addressing(wfd_addressing)
    return [TetheringBackend(), wfd, HostedNetworkBackend(), ManualBackend()]


def backend_by_id(backend_id: BackendId | str) -> HotspotBackend:
    try:
        wanted = BackendId(backend_id)
    except ValueError as exc:
        known = ", ".join(backend.value for backend in BackendId)
        raise KeyError(f"unknown hotspot backend {backend_id!r}; expected one of: {known}") from exc
    for backend in default_backends():
        if backend.id is wanted:
            return backend
    raise KeyError(f"no backend named {wanted.value}")


def rank_capabilities(
    capabilities: list[Capability], *, prefer: BackendId | str | None = None
) -> list[Capability]:
    """Sort capabilities into the order we should actually try."""
    preferred = BackendId(prefer) if prefer else None
    index = {backend: position for position, backend in enumerate(PREFERENCE)}

    def key(capability: Capability) -> tuple:
        forced = 0 if preferred and capability.backend is preferred else 1
        needs_user_action = 0 if not capability.supported else (0 if _is_turnkey(capability) else 1)
        return (
            forced,
            not capability.supported,
            needs_user_action,
            index.get(capability.backend, 99),
        )

    return sorted(capabilities, key=key)


#: What each backend's success actually feels like on a phone.
_TURNKEY: dict[BackendId, bool] = {
    BackendId.TETHERING: True,  # the OS runs DHCP for us
    BackendId.WIFI_DIRECT: True,  # link-local mode needs no phone-side settings
    BackendId.HOSTED_NETWORK: False,  # needs ICS, or a manual address on every device
    BackendId.MANUAL: True,  # the user already turned it on in Settings
    BackendId.FAKE: True,
}


def _is_turnkey(capability: Capability) -> bool:
    """True when a phone can get from QR scan to browsing with nothing else to configure."""
    if capability.backend is BackendId.WIFI_DIRECT:
        return capability.detail.get("addressing", "link-local") in ("link-local", "auto")
    return _TURNKEY.get(capability.backend, False)


def select(
    backends: list[HotspotBackend] | None = None,
    *,
    prefer: BackendId | str | None = None,
    include_unsupported: bool = False,
) -> list[tuple[HotspotBackend, Capability]]:
    """Probe everything and hand back ``(backend, capability)`` pairs in try-order."""
    backends = backends if backends is not None else default_backends()
    pairs: list[tuple[HotspotBackend, Capability]] = []
    for backend in backends:
        try:
            capability = backend.probe()
        except HotspotError as exc:
            capability = Capability(exc.backend or backend.id, False, exc.message, exc.kind)
        except Exception as exc:  # noqa: BLE001
            log.warning("probe of %s raised", backend.id, exc_info=True)
            capability = Capability(backend.id, False, f"probe failed: {exc}")
        pairs.append((backend, capability))
    pairs.sort(key=lambda pair: _pair_sort_key(pair, prefer))
    if not include_unsupported:
        usable = [pair for pair in pairs if pair[1].supported]
        # Manual mode is always worth offering, even when "unsupported", because its probe only
        # means "nothing is running yet" — the user can still turn the switch on.
        manual = [
            pair for pair in pairs if not pair[1].supported and pair[0].id is BackendId.MANUAL
        ]
        return usable or manual
    return pairs


def _pair_sort_key(pair: tuple[HotspotBackend, Capability], prefer) -> tuple:
    capability = pair[1]
    preferred = BackendId(prefer) if prefer else None
    index = {backend: position for position, backend in enumerate(PREFERENCE)}
    return (
        0 if preferred and capability.backend is preferred else 1,
        not capability.supported,
        0 if _is_turnkey(capability) else 1,
        -capability.score if capability.supported else 0,
        index.get(capability.backend, 99),
    )
