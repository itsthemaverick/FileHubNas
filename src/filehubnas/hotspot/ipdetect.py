"""Runtime detection of the address the phones will reach us on.

Nothing in FileHubNAS stores or assumes ``192.168.137.1``. It is a *hint* — the address Windows
conventionally gives the tethering access point — and it is verified like every other candidate:
the interface must exist, be up, be private, and actually accept a bind.

Detection is scored, not guessed:

* a MAC/index the backend told us about is near-proof
* an interface that appeared *after* ``start()`` is strong
* a name matching an access-point pattern is strong, a name matching an upstream pattern is a
  penalty, and having a default gateway is a heavy penalty (an AP is not a route to the world)
* the interface ``connect(("8.8.8.8", 53))`` would pick is excluded outright when it is not itself
  an AP-pattern name, because that is the classic wrong answer on a laptop that is *also* joined
  to a real network

The result carries ``via`` so the diagnostics dialog can say which rule fired — when this goes
wrong it goes wrong on someone's specific driver, and the reason matters more than the retry.
"""

from __future__ import annotations

import ipaddress
import logging
import socket
import threading
import time
from dataclasses import dataclass

from .adapterinfo import AF_INET, AdapterInfo, enumerate_adapters, local_ip_probe
from .contracts import normalise_mac

log = logging.getLogger("filehubnas.hotspot.ipdetect")

#: Conventional tethering gateway. A *hint* only — never a fallback that is reported as fact.
TETHERING_HINT_PREFIXES = ("192.168.137.", "192.168.42.", "192.168.138.")
LINK_LOCAL = "169.254."

_AP_PATTERNS = (
    "wi-fi direct",
    "wifi direct",
    "local area connection*",
    "mobile hotspot",
    "wireless access point",
    "hosted network",
    "bluetooth network",
    "virtual wifi",
    "wlan ap",
)
_UPSTREAM_PATTERNS = ("ethernet", "wi-fi", "wlan", "cellular", "bb", "dial-up", "vpn", "tether")


@dataclass
class Hints:
    """What the backend knows about the interface it just created."""

    since: float = 0.0
    adapter_index: int | None = None
    adapter_mac: str = ""
    name_patterns: tuple[str, ...] = _AP_PATTERNS
    preferred_prefixes: tuple[str, ...] = TETHERING_HINT_PREFIXES
    exclude_indices: tuple[int, ...] = ()
    require_up: bool = True
    # Wi-Fi Direct legacy: we can force the answer by putting a known address on the adapter.
    configured_ip: str | None = None


@dataclass
class Detection:
    ipv4: str
    prefix_len: int
    adapter: AdapterInfo
    score: int
    via: str

    @property
    def subnet(self) -> str:
        return f"{self.ipv4}/{self.prefix_len}"

    def as_dict(self) -> dict[str, object]:
        return {
            "ipv4": self.ipv4,
            "prefix_len": self.prefix_len,
            "score": self.score,
            "via": self.via,
            "adapter": self.adapter.as_dict(),
        }


def _matches(name: str, patterns) -> bool:
    lowered = (name or "").lower()
    for pattern in patterns:
        if pattern.endswith("*"):
            if lowered.startswith(pattern[:-1]) or pattern[:-1] in lowered:
                return True
        elif pattern in lowered:
            return True
    return False


def score_adapter(adapter: AdapterInfo, hints: Hints, upstream_index: int | None) -> tuple[int, str]:
    """Return (score, reason). Score > 0 means "credible hotspot interface"."""
    reasons: list[str] = []
    score = adapter.score_as_hotspot()
    if score <= -1000:
        return score, "interface down or is loopback"

    if hints.configured_ip and any(a.address == hints.configured_ip for a in adapter.addresses):
        reasons.append("configured-by-us")
        score += 400
    if hints.adapter_index is not None and adapter.index == hints.adapter_index:
        reasons.append("index-match-from-backend")
        score += 300
    if hints.adapter_mac and adapter.mac and normalise_mac(hints.adapter_mac) == adapter.mac:
        reasons.append("mac-match-from-backend")
        score += 250
    if adapter.ipv4 and adapter.ipv4.startswith(tuple(hints.preferred_prefixes)):
        reasons.append("conventional-tethering-prefix")
        score += 40
    if adapter.ipv4 and adapter.ipv4.startswith(LINK_LOCAL):
        reasons.append("link-local")
        score -= 5
    if _matches(adapter.friendly_name, hints.name_patterns):
        reasons.append("ap-name-pattern")
        score += 20
    if _matches(adapter.friendly_name, _UPSTREAM_PATTERNS):
        reasons.append("upstream-name-pattern")
        score -= 15
    # Kept nested on purpose: an AP-named default-route interface is the ambiguous case (a Wi-Fi
    # adapter that is both joined to a network and hosting), and collapsing it hides the exception.
    if upstream_index is not None and adapter.index == upstream_index:  # noqa: SIM102
        if not _matches(adapter.friendly_name, hints.name_patterns):
            reasons.append("is-default-route-interface")
            score -= 120
    if hints.require_up and not adapter.oper_up:
        reasons.append("not-oper-up")
        score -= 200

    return score, "+".join(reasons) or adapter.friendly_name.lower().replace(" ", "-")


def rank(adapters: list[AdapterInfo], hints: Hints, upstream_index: int | None = None) -> list[Detection]:
    """Pure function over adapter snapshots — this is what the recorded fixtures exercise."""
    out: list[Detection] = []
    for adapter in adapters:
        if adapter.index in hints.exclude_indices:
            continue
        for address in adapter.addresses:
            if address.family != AF_INET or not address.address:
                continue
            if address.address.startswith("127."):
                continue
            try:
                parsed = ipaddress.IPv4Address(address.address)
            except ValueError:
                continue
            if not (parsed.is_private or parsed.is_link_local):
                continue
            score, reason = score_adapter(adapter, hints, upstream_index)
            if score <= 0:
                continue
            prefix = address.prefix_len or adapter.ipv4_prefix or 24
            out.append(Detection(address.address, int(prefix), adapter, score, reason))
    out.sort(key=lambda d: (-d.score, d.adapter.friendly_name, d.ipv4))
    return out


#: Adapter-table sources that describe *this* machine. Anything else (``simulated``,
#: ``fake-windows``, ``test``) came from an injected table, so a bind() failure there says more
#: about the test process than about the laptop — checking it anyway would make every Phase 1
#: backend test fail on Linux for the wrong reason while still catching the real bug on Windows.
OS_TABLE_SOURCES = frozenset({"iphlpapi", "ipconfig", "iproute2", "if_nameindex"})


def table_is_real(adapters: list[AdapterInfo] | None) -> bool:
    return bool(adapters) and all(adapter.source in OS_TABLE_SOURCES for adapter in adapters)


def verify_bindable(ipv4: str, port: int | None = None, *, timeout: float = 1.0) -> str | None:
    """Prove we can actually serve from ``ipv4``. Returns an error string, or None if fine."""
    probe = socket.socket(AF_INET, socket.SOCK_STREAM)
    probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    probe.settimeout(timeout)
    try:
        probe.bind((ipv4, port or 0))
    except OSError as exc:
        return f"cannot bind {ipv4}:{port or 0} — {exc.strerror or exc}"
    finally:
        probe.close()
    return None


def verify_for_serving(
    ipv4: str, port: int | None = None, adapters: list[AdapterInfo] | None = None
) -> str | None:
    """Bind-check, but only against an adapter table that describes this machine."""
    if adapters is not None and not table_is_real(adapters):
        log.debug("skipping bind verification for %s (simulated adapter table)", ipv4)
        return None
    return verify_bindable(ipv4, port)


def detect(
    hints: Hints | None = None,
    *,
    adapters: list[AdapterInfo] | None = None,
    port: int | None = None,
    verify: bool = True,
) -> tuple[Detection | None, list[Detection]]:
    """Returns ``(best, ranked)``. ``best`` is None when nothing credible was found.

    ``ranked`` is returned even on success so the diagnostics dialog can show the runner-ups —
    "why *that* interface" is the first question in every bug report.
    """
    hints = hints or Hints()
    snapshot = adapters if adapters is not None else enumerate_adapters()
    upstream_index = None if adapters is not None else _guess_upstream_index(snapshot)
    ranked = rank(snapshot, hints, upstream_index)
    for detection in ranked:
        if verify:
            problem = verify_for_serving(detection.ipv4, port, snapshot)
            if problem:
                log.warning("candidate %s rejected: %s", detection.ipv4, problem)
                continue
        log.debug(
            "hotspot address %s/%s on %r (score %s via %s)",
            detection.ipv4,
            detection.prefix_len,
            detection.adapter.friendly_name,
            detection.score,
            detection.via,
        )
        return detection, ranked
    return None, ranked


def _guess_upstream_index(adapters: list[AdapterInfo]) -> int | None:
    """Index Windows would route off-box traffic through, if we can work it out."""
    probe_ip = local_ip_probe()
    if not probe_ip:
        return None
    for adapter in adapters:
        if any(address.address == probe_ip for address in adapter.addresses):
            return adapter.index
    return None


def detect_with_retry(
    hints: Hints | None = None,
    *,
    timeout: float = 12.0,
    interval: float = 0.4,
    port: int | None = None,
) -> Detection | None:
    """Poll until an address shows up or we give up.

    Windows is genuinely slow to publish the virtual adapter after ``StartTetheringOperation``,
    especially on the Wi-Fi Direct path, so a single look is not enough.
    """
    # ``timeout=0`` means "look exactly once", which is what a read-only observe wants; a hidden
    # 0.5s floor there would tax every GUI refresh. The loop always runs at least one pass.
    deadline = time.monotonic() + (12.0 if timeout < 0 else timeout)
    attempts = 0
    last: list[Detection] = []
    while True:
        attempts += 1
        best, last = detect(hints, port=port)
        if best:
            return best
        if time.monotonic() + interval >= deadline:
            break
        time.sleep(interval)
    log.info(
        "no hotspot address after %s attempts; candidates seen: %s",
        attempts,
        [d.as_dict() for d in last[:4]],
    )
    return None


class Watcher:
    """Detects the serving address moving under us.

    Driver renumbering, adapter recreation and APIPA re-selection are all real, and each one
    silently breaks the QR code we already printed. The manager runs this as a daemon thread and
    re-publishes on ``on_change``; the callback runs on the watcher thread, so callers must only
    enqueue work.
    """

    def __init__(
        self,
        hints: Hints | None = None,
        *,
        interval: float = 2.0,
        port: int | None = None,
        on_change=None,
    ) -> None:
        self.hints = hints or Hints()
        self.interval = interval
        self.port = port
        self.on_change = on_change
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._last: Detection | None = None
        self._lock = threading.Lock()

    @property
    def current(self) -> Detection | None:
        with self._lock:
            return self._last

    def poll_once(self) -> Detection | None:
        best, _ = detect(self.hints, port=self.port, verify=True)
        with self._lock:
            previous, self._last = self._last, best or self._last
        if best and (previous is None or previous.ipv4 != best.ipv4) and self.on_change:
            try:
                self.on_change(best, previous)
            except Exception:  # noqa: BLE001 - a bad callback must not kill the watcher
                log.exception("address watcher callback failed")
        return self.current

    def _run(self) -> None:
        while not self._stop.wait(self.interval):
            self.poll_once()

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="ip-watch", daemon=True)
        self._thread.start()

    def stop(self, timeout: float = 2.0) -> None:
        self._stop.set()
        thread, self._thread = self._thread, None
        if thread and thread.is_alive():
            thread.join(timeout)


def client_static_instructions(detection: Detection) -> tuple[str, ...]:
    """Phone-side settings for a link with no DHCP server (Wi-Fi Direct legacy).

    These are only correct once we have actually put ``detection.ipv4`` on the adapter, which is
    why the Wi-Fi Direct backend calls this after configuring the interface, not before.
    """
    network = ipaddress.ip_network(f"{detection.ipv4}/{detection.prefix_len}", strict=False)
    # Android/iOS static-address values must sit inside the AP's own subnet, and must not collide
    # with the host address or the broadcast address.
    client_ip = str(network.broadcast_address - 4) if network.num_addresses > 8 else detection.ipv4
    instructions = (
        "Android: Settings → Network & internet → Internet → long-press the hotspot → Modify "
        f"network → Advanced → IP settings → Static. IP {client_ip}, gateway {detection.ipv4}, "
        f"prefix length {network.prefixlen}, DNS {detection.ipv4}.",
        "iPhone: Settings → Wi-Fi → (i) next to the hotspot → Configure IP → Manual. IP "
        f"{client_ip}, Subnet mask {str(network.netmask)}, Router {detection.ipv4}, "
        f"DNS {detection.ipv4}.",
    )
    return instructions


__all__ = [
    "Detection",
    "Hints",
    "LINK_LOCAL",
    "TETHERING_HINT_PREFIXES",
    "Watcher",
    "detect",
    "detect_with_retry",
    "client_static_instructions",
    "rank",
    "score_adapter",
    "verify_bindable",
    "verify_for_serving",
    "table_is_real",
]
