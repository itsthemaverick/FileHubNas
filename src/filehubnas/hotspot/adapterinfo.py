"""Adapter enumeration: the ground truth for "which interface is the hotspot".

Three providers, in preference order, so that detection never depends on a single thing going
right:

1. ``iphlpapi!GetAdaptersAddresses`` via ctypes (Windows, no third-party deps) — gives index,
   LUID, MAC, friendly name, every unicast address *with* its on-link prefix length, the gateway
   list, DHCP-enabled flag and operstatus. That is precisely the set needed to score candidates.
2. ``ipconfig /all`` parsing (Windows fallback — works even if the struct layout assumption is
   ever wrong, and doubles as the *recorded* test fixture format).
3. ``ip -j addr`` / ``ifconfig -a`` (Linux/macOS dev boxes only).

The offset assumptions in provider 1 are checked at import time against the documented x64
layout; if they ever disagree we log once and use provider 2 rather than returning nonsense.
"""

from __future__ import annotations

import ctypes
import json
import logging
import re
import socket
import subprocess
import sys
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from .contracts import normalise_mac

log = logging.getLogger("filehubnas.hotspot.adapterinfo")

IF_OPER_UP = 6
IF_OPER_DOWN = 2
AF_INET = socket.AF_INET
AF_INET6 = getattr(socket, "AF_INET6", 23)
GUIDE_UP = 0x00000001  # GAA_FLAG_INCLUDE_GATEWAYS
GUIDE_PREFIXES = 0x00000010  # GAA_FLAG_SKIP_ANYCAST off etc.; we ask for everything
GAA_FLAGS_ALL = GUIDE_UP

_ADAPTER_NAME_HINTS = (
    "wi-fi direct",
    "wifi direct",
    "virtual adapter",
    "local area connection*",
    "mobile hotspot",
    "wireless access point",
    "hosted network",
    "bluetooth network",
)

_UPSTREAM_NAME_HINTS = ("ethernet", "wi-fi", "wlan", "cellular", "bb", "tethering", "vethernet")

# ipconfig headings carry an adapter class that iphlpapi does not: "Wireless LAN adapter Wi-Fi"
# *is* the adapter named "Wi-Fi". Stripping the class keeps the two providers interchangeable.
_ADAPTER_CLASS_PREFIXES = (
    "wireless lan adapter",
    "ethernet adapter",
    "tunnel adapter",
    "ppp adapter",
    "cdrom adapter",
    "loopback adapter",
)


def _strip_adapter_class(heading: str) -> str:
    lowered = heading.strip().lower()
    for prefix in _ADAPTER_CLASS_PREFIXES:
        if lowered.startswith(prefix):
            return heading.strip()[len(prefix) :].strip(" :-.") or heading.strip()
    return heading.strip()


def _clean_key(key: str) -> str:
    r"""``"IPv4 Address. . . . . . . . . . . "`` → ``"ipv4 address"``.

    ``ipconfig /all`` pads labels with dot-runs, which is why a naive ``key.strip().lower()``
    comparison silently matches nothing and the fallback parser returns half-empty adapters.
    """
    return re.sub(r"[\s.]+$", "", key.strip()).lower()



@dataclass
class InterfaceAddress:
    family: int
    address: str
    prefix_len: int | None = None
    is_link_local: bool = False


@dataclass
class AdapterInfo:
    index: int
    name: str  # AdapterName (kernel name, e.g. \\Device\\... on Windows)
    friendly_name: str = ""  # what ipconfig and the GUI show
    description: str = ""
    mac: str = ""
    luid: int = 0
    mtu: int = 0
    if_type: int = 0
    oper_up: bool = False
    dhcp_enabled: bool = False
    gateway: str | None = None
    dns: tuple[str, ...] = ()
    addresses: list[InterfaceAddress] = field(default_factory=list)
    is_loopback: bool = False
    source: str = "unknown"

    @property
    def ipv4(self) -> str | None:
        for addr in self.addresses:
            if addr.family == AF_INET and not addr.address.startswith("127."):
                return addr.address
        return None

    @property
    def ipv4_prefix(self) -> int | None:
        for addr in self.addresses:
            if addr.family == AF_INET and addr.prefix_len:
                return addr.prefix_len
        return None

    @property
    def has_default_route(self) -> bool:
        return bool(self.gateway and self.gateway not in ("0.0.0.0", "::"))

    @property
    def looks_like_ap(self) -> bool:
        text = self.friendly_name.lower()
        return any(hint in text for hint in _ADAPTER_NAME_HINTS)

    @property
    def looks_like_upstream(self) -> bool:
        text = self.friendly_name.lower()
        if self.looks_like_ap:
            return False
        return self.has_default_route or any(hint in text for hint in _UPSTREAM_NAME_HINTS)

    def score_as_hotspot(self) -> int:
        """Higher = more likely to be the interface phones reach us on. See ipdetect."""
        score = 0
        if self.is_loopback or not self.oper_up:
            return -1000
        if self.looks_like_ap:
            score += 60
        if self.ipv4 and _is_unicast_private(self.ipv4):
            score += 30
        if self.ipv4 and self.ipv4.startswith("169.254."):
            score += 4  # link-local is usable peer-to-peer but is a bad sign
        if self.has_default_route:
            score -= 45  # an access point is not supposed to be a route to the world
        if self.dhcp_enabled and not self.has_default_route:
            score += 10  # tethering's AP interface runs a DHCP *server*
        if "wi-fi direct" in self.friendly_name.lower():
            score += 25
        if self.dns:
            score -= 10
        return score

    def as_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "name": self.name,
            "friendly_name": self.friendly_name,
            "description": self.description,
            "mac": self.mac,
            "oper_up": self.oper_up,
            "dhcp_enabled": self.dhcp_enabled,
            "gateway": self.gateway,
            "dns": list(self.dns),
            "ipv4": self.ipv4,
            "prefix": self.ipv4_prefix,
            "looks_like_ap": self.looks_like_ap,
            "score": self.score_as_hotspot(),
            "source": self.source,
        }

    def dump(self) -> str:
        return json.dumps(self.as_dict(), indent=2, default=str)


def _is_unicast_private(value: str) -> bool:
    import ipaddress

    try:
        addr = ipaddress.IPv4Address(value)
    except ValueError:
        return False
    return addr.is_private or addr.is_link_local


# --------------------------------------------------------------------------- Windows: iphlpapi
if sys.platform == "win32":  # pragma: no cover - exercised on Windows only
    from ctypes import wintypes

    class SOCKET_ADDRESS(ctypes.Structure):
        _fields_ = [("Address", ctypes.c_void_p), ("AddressLength", wintypes.ULONG)]

    class SOCKADDR_IN(ctypes.Structure):
        _fields_ = [
            ("sin_family", ctypes.c_short),
            ("sin_port", wintypes.USHORT),
            ("sin_addr", ctypes.c_ubyte * 4),
            ("sin_zero", ctypes.c_char * 8),
        ]

    class IP_ADAPTER_UNICAST_ADDRESS(ctypes.Structure):
        pass

    IP_ADAPTER_UNICAST_ADDRESS._fields_ = [
        ("Alignment", ctypes.c_ulonglong),
        ("Next", ctypes.POINTER(IP_ADAPTER_UNICAST_ADDRESS)),
        ("Address", SOCKET_ADDRESS),
        ("PrefixOrigin", wintypes.ULONG),
        ("SuffixOrigin", wintypes.ULONG),
        ("DadState", wintypes.ULONG),
        ("ValidLifetime", wintypes.ULONG),
        ("PreferredLifetime", wintypes.ULONG),
        ("LeaseLifetime", wintypes.ULONG),
        ("OnLinkPrefixLength", wintypes.ULONG),
    ]

    class IP_ADAPTER_GATEWAY_ADDRESS(ctypes.Structure):
        pass

    IP_ADAPTER_GATEWAY_ADDRESS._fields_ = [
        ("Alignment", ctypes.c_ulonglong),
        ("Next", ctypes.POINTER(IP_ADAPTER_GATEWAY_ADDRESS)),
        ("Address", SOCKET_ADDRESS),
    ]

    class IP_ADAPTER_DNS_SERVER_ADDRESS(ctypes.Structure):
        pass

    IP_ADAPTER_DNS_SERVER_ADDRESS._fields_ = [
        ("Alignment", ctypes.c_ulonglong),
        ("Next", ctypes.POINTER(IP_ADAPTER_DNS_SERVER_ADDRESS)),
        ("Address", SOCKET_ADDRESS),
    ]

    class IP_ADAPTER_ADDRESSES(ctypes.Structure):
        pass

    IP_ADAPTER_ADDRESSES._fields_ = [
        # union { ULONGLONG Alignment; struct { ULONG Length; DWORD IfIndex; } }
        ("Length", wintypes.ULONG),
        ("IfIndex", wintypes.DWORD),
        ("NextAdapter", ctypes.POINTER(IP_ADAPTER_ADDRESSES)),
        ("AdapterName", ctypes.c_char_p),
        ("FirstUnicastAddress", ctypes.POINTER(IP_ADAPTER_UNICAST_ADDRESS)),
        ("FirstAnycastAddress", ctypes.c_void_p),
        ("FirstMulticastAddress", ctypes.c_void_p),
        ("FirstDnsServerAddress", ctypes.POINTER(IP_ADAPTER_DNS_SERVER_ADDRESS)),
        ("DnsSuffix", wintypes.WCHAR * 256),
        ("Description", wintypes.WCHAR * 256),
        ("FriendlyName", wintypes.WCHAR * 256),
        ("PhysicalAddress", ctypes.c_ubyte * 8),
        ("PhysicalAddressLength", wintypes.DWORD),
        ("Flags", wintypes.ULONG),
        ("Mtu", wintypes.ULONG),
        ("IfType", wintypes.DWORD),
        ("OperStatus", wintypes.DWORD),
        ("Ipv6IfIndex", wintypes.DWORD),
        ("ZoneIndices", wintypes.DWORD * 16),
        ("FirstGatewayAddress", ctypes.POINTER(IP_ADAPTER_GATEWAY_ADDRESS)),
    ]

    # Fail loudly (and fall back to ipconfig) if the layout ever disagrees with the docs.
    _EXPECTED_OFFSETS = {"FirstGatewayAddress": 1688, "FriendlyName": 1080, "Flags": 1604}

    def _layout_sane() -> bool:
        offsets = getattr(IP_ADAPTER_ADDRESSES, "_offsets_", {})
        bad = {k: offsets.get(k) for k, v in _EXPECTED_OFFSETS.items() if offsets.get(k) != v}
        if bad:
            log.warning("iphlpapi struct layout unexpected at %s; using ipconfig parser", bad)
            return False
        return True

    def _sockaddr_to_ip(raw_ptr: int, length: int) -> str | None:
        if not raw_ptr or length < 8:
            return None
        sa = ctypes.cast(raw_ptr, ctypes.POINTER(SOCKADDR_IN)).contents
        if sa.sin_family != AF_INET:
            return None
        return ".".join(str(b) for b in sa.sin_addr)

    def _iter_unicast(head) -> Iterable[InterfaceAddress]:
        node = head
        while node:
            try:
                sock = node.Address
                ip = _sockaddr_to_ip(sock.Address, sock.AddressLength)
                if ip:
                    yield InterfaceAddress(
                        family=AF_INET,
                        address=ip,
                        prefix_len=int(node.OnLinkPrefixLength) or None,
                        is_link_local=ip.startswith("169.254."),
                    )
            except (OSError, ValueError):
                log.debug("skipping malformed unicast address", exc_info=True)
            node = node.Next

    def _iter_strings(head, limit: int = 8) -> Iterable[str]:
        """Walk a gateway/DNS linked list, bounded so a corrupt chain cannot hang us."""
        node = head
        for _ in range(max(1, int(limit))):
            if not node:
                return
            try:
                sock = node.Address
                ip = _sockaddr_to_ip(sock.Address, sock.AddressLength)
            except (OSError, ValueError):
                return
            if ip:
                yield ip
            node = getattr(node, "Next", None)

    def _enumerate_windows() -> list[AdapterInfo]:
        if not _layout_sane():
            return []
        iphlpapi = ctypes.windll.iphlpapi
        size = wintypes.ULONG(0)
        flags = wintypes.ULONG(GAA_FLAGS_ALL)
        # first call sizes the buffer; ERROR_BUFFER_OVERFLOW (111) is the expected answer
        iphlpapi.GetAdaptersAddresses(
            wintypes.ULONG(AF_INET), flags, ctypes.c_void_p(0), None, ctypes.byref(size)
        )
        if size.value == 0:
            return []
        buffer = (ctypes.c_char * size.value)()
        rc = iphlpapi.GetAdaptersAddresses(
            wintypes.ULONG(AF_INET),
            flags,
            ctypes.c_void_p(0),
            ctypes.cast(buffer, ctypes.c_void_p),
            ctypes.byref(size),
        )
        if rc != 0:
            log.warning("GetAdaptersAddresses failed with %s", rc)
            return []
        out: list[AdapterInfo] = []
        node = ctypes.cast(buffer, ctypes.POINTER(IP_ADAPTER_ADDRESSES))
        seen = 0
        while node and seen < 256:
            seen += 1
            entry = node.contents
            try:
                addresses = list(_iter_unicast(entry.FirstUnicastAddress))
                gateways = list(_iter_strings(entry.FirstGatewayAddress, 8))
                dns = list(_iter_strings(entry.FirstDnsServerAddress, 8))
                mac = normalise_mac(bytes(entry.PhysicalAddress[: entry.PhysicalAddressLength]))
                out.append(
                    AdapterInfo(
                        index=int(entry.IfIndex),
                        name=(entry.AdapterName or b"").decode("mbcs", "replace"),
                        friendly_name=entry.FriendlyName,
                        description=entry.Description,
                        mac=mac,
                        mtu=int(entry.Mtu),
                        if_type=int(entry.IfType),
                        oper_up=entry.OperStatus == IF_OPER_UP,
                        # IP_ADAPTER_ADDRESSES.Flags bit 0 is IP_ADAPTER_DHCP_ENABLED
                        dhcp_enabled=bool(int(entry.Flags) & 0x1),
                        gateway=gateways[0] if gateways else None,
                        dns=tuple(dns),
                        addresses=addresses,
                        is_loopback=entry.FriendlyName.lower().startswith("loopback")
                        or int(entry.IfType) == 24,
                        source="iphlpapi",
                    )
                )
            except Exception:  # noqa: BLE001 - one broken adapter must not hide the rest
                log.warning("could not decode an adapter entry", exc_info=True)
            node = entry.NextAdapter
        return out

else:  # pragma: no cover - non-Windows

    def _enumerate_windows() -> list[AdapterInfo]:
        return []


# --------------------------------------------------------------------------- ipconfig parser
def parse_ipconfig(text: str) -> list[AdapterInfo]:
    """Parse ``ipconfig /all`` output. Deliberately forgiving; it is the fallback path.

    Recorded samples of this live in ``tests/fixtures/ipconfig_*.txt`` and are replayed in CI.
    """
    adapters: list[AdapterInfo] = []
    current: AdapterInfo | None = None

    def flush() -> None:
        nonlocal current
        if current is not None:
            adapters.append(current)
        current = None

    for raw_line in text.splitlines():
        line = raw_line.rstrip()
        if not line.strip():
            continue
        # adapter header: no leading whitespace, ends with ':'
        if not raw_line.startswith((" ", "\t")) and line.endswith(":") and "." not in line:
            flush()
            heading = _strip_adapter_class(line[:-1])
            current = AdapterInfo(
                index=0, name=heading, friendly_name=heading, source="ipconfig"
            )
            continue
        if current is None:
            continue
        if ":" not in line:
            continue
        key, _, value = line.partition(":")
        key = _clean_key(key)
        value = value.strip()
        if key.startswith("description"):
            current.description = value
        elif key.startswith("physical address"):
            current.mac = normalise_mac(value)
        elif key == "ipv4 address" or key.startswith("ipv4 address"):
            match = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})", value)
            if match:
                current.addresses.append(
                    InterfaceAddress(AF_INET, match.group(1), prefix_len=None)
                )
        elif key.startswith("subnet mask"):
            match = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})", value)
            if match and current.addresses:
                try:
                    mask = ip_mask_to_prefix(match.group(1))
                except ValueError:
                    mask = None
                if mask:
                    current.addresses[-1].prefix_len = mask
        elif key.startswith("default gateway"):
            match = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})", value)
            if match:
                current.gateway = match.group(1)
        elif key.startswith("dhcp enabled"):
            current.dhcp_enabled = value.lower().startswith("yes")
        elif key.startswith("dns servers"):
            current.dns = tuple(re.findall(r"\d{1,3}(?:\.\d{1,3}){3}", value))
        elif key.startswith("media state"):
            current.oper_up = value.lower().startswith("connected")
    flush()

    # ipconfig gives no index; assign stable pseudo-indices by enumeration order.
    for offset, adapter in enumerate(adapters, start=1):
        adapter.index = offset
        if not adapter.oper_up and adapter.ipv4:
            adapter.oper_up = True  # an address implies the interface is up
    return adapters


def ip_mask_to_prefix(mask: str) -> int:
    bits = "".join(f"{int(part):08b}" for part in mask.split("."))
    if "0" in bits and "1" in bits.split("0", 1)[1]:
        raise ValueError(f"not a contiguous netmask: {mask}")
    return bits.count("1")


# --------------------------------------------------------------------------- POSIX (dev only)
def _enumerate_posix() -> list[AdapterInfo]:
    adapters: list[AdapterInfo] = []
    try:
        raw = subprocess.run(
            ["ip", "-j", "addr"], capture_output=True, text=True, timeout=5, check=False
        )
        if raw.returncode == 0 and raw.stdout.strip():
            for entry in json.loads(raw.stdout):
                name = entry.get("ifname", "")
                addrs = []
                for info in entry.get("addr_info", []):
                    if info.get("family") == "inet":
                        addrs.append(
                            InterfaceAddress(
                                AF_INET,
                                info["local"],
                                prefix_len=info.get("prefixlen"),
                                is_link_local=info["local"].startswith("169.254."),
                            )
                        )
                adapters.append(
                    AdapterInfo(
                        index=entry.get("index", 0),
                        name=name,
                        friendly_name=name,
                        mac=entry.get("address", "") or "",
                        oper_up="UP" in (entry.get("flags") or []),
                        addresses=addrs,
                        is_loopback=name == "lo" or "loopback" in (entry.get("flags") or []),
                        source="iproute2",
                    )
                )
            return adapters
    except (OSError, ValueError, KeyError):
        log.debug("iproute2 enumeration unavailable", exc_info=True)

    # last resort: whatever the C library knows
    try:
        for index, name in socket.if_nameindex():
            adapters.append(
                AdapterInfo(index=index, name=name, friendly_name=name, source="if_nameindex")
            )
    except OSError:
        pass
    return adapters


# --------------------------------------------------------------------------- public surface
_PROVIDER: Any = None


def set_provider(provider: Any) -> None:
    """Test seam: ``set_provider(lambda: [AdapterInfo(...), ...])``."""
    global _PROVIDER
    _PROVIDER = provider


def enumerate_adapters() -> list[AdapterInfo]:
    """Never raises; returns [] if nothing worked (callers must degrade gracefully)."""
    if _PROVIDER is not None:
        return list(_PROVIDER())
    adapters: list[AdapterInfo] = []
    if sys.platform == "win32":
        try:
            adapters = _enumerate_windows()
        except Exception:  # noqa: BLE001
            log.warning("iphlpapi enumeration failed", exc_info=True)
        if not adapters:
            adapters = parse_ipconfig(_run_ipconfig())
    else:
        adapters = _enumerate_posix()
    return [a for a in adapters if not a.is_loopback]


def _run_ipconfig() -> str:  # pragma: no cover - Windows only
    try:
        proc = subprocess.run(
            ["ipconfig", "/all"], capture_output=True, timeout=10, check=False, shell=False
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    for encoding in ("utf-8", "mbcs", "cp850", "latin-1"):
        try:
            return proc.stdout.decode(encoding, "replace")
        except LookupError:
            continue
    return proc.stdout.decode("ascii", "replace")


def best_route_interface(destination: str = "8.8.8.8") -> int | None:
    """Which if_index Windows would use to reach ``destination``.

    Used to *exclude* the upstream adapter from hotspot candidates — the single most common way
    a naive implementation picks the wrong IP when a laptop is joined to a real network.
    """
    local_ip = local_ip_probe(destination)
    if not local_ip:
        return None
    for adapter in enumerate_adapters():
        if any(addr.address == local_ip for addr in adapter.addresses):
            return adapter.index
    return None


def local_ip_probe(destination: str = "8.8.8.8") -> str | None:
    """Source address the OS would pick for ``destination`` (None when fully offline).

    On an offline hotspot box this usually fails, which is exactly the signal that *every*
    live interface is a candidate.
    """
    try:
        probe = socket.socket(AF_INET, socket.SOCK_DGRAM)
        probe.settimeout(0.5)
        try:
            probe.connect((destination, 53))
            return str(probe.getsockname()[0])
        finally:
            probe.close()
    except OSError:
        return None


def neighbours_for(subnet: str | None) -> list[tuple[str, str]]:
    """(ipv4, mac) pairs from the ARP table, filtered to ``subnet`` (CIDR)."""
    import ipaddress

    table: list[tuple[str, str]] = []
    from ..net import subprocessutil  # local import: keeps this module dependency-light in tests

    result = subprocessutil.run(["arp", "-a"], timeout=5.0)
    text = result.stdout or ""
    network = None
    if subnet:
        try:
            network = ipaddress.ip_network(subnet, strict=False)
        except ValueError:
            network = None
    for line in text.splitlines():
        match = re.search(
            r"(?P<ip>\d{1,3}(?:\.\d{1,3}){3}).{0,40}?((?:[0-9a-fA-F]{2}[-:]){5}[0-9a-fA-F]{2}"
            r"|(?:[0-9a-fA-F]{4}\.){2}[0-9a-fA-F]{4})",
            line,
        )
        if not match:
            continue
        ip, mac = match.group("ip"), normalise_mac(match.group(2))
        if ip.endswith((".255", ".0")) or mac.startswith(("FF:", "01:00:5E")):
            continue
        if network is not None:
            try:
                if ipaddress.IPv4Address(ip) not in network:
                    continue
            except ValueError:
                continue
        table.append((ip, mac))
    return table
