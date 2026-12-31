"""A scripted command runner for ``netsh`` / ``arp`` / ``ipconfig``.

Used with :func:`filehubnas.net.subprocessutil.set_runner` so the ``hostednetwork`` and ``manual``
backends can be driven against recorded Windows output instead of a real shell. Keys are the exact
argv tuple, which is also the assertion: if a backend starts passing ``mode=allow ssid="..."`` with
quoting it would not match and the test fails loudly instead of silently doing nothing.
"""

from __future__ import annotations

import shlex
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any

from filehubnas.net.subprocessutil import CommandResult


@dataclass
class Script:
    responses: dict[tuple[str, ...], tuple[int, str, str]] = field(default_factory=dict)
    calls: list[tuple[str, ...]] = field(default_factory=list)
    on_call: list[Callable[[tuple[str, ...], dict[str, Any]], None]] = field(default_factory=list)
    default: tuple[int, str, str] = (0, "", "")

    def add(self, argv: str | Iterable[str], *, rc: int = 0, stdout: str = "", stderr: str = "") -> None:
        key = tuple(shlex.split(argv)) if isinstance(argv, str) else tuple(argv)
        self.responses[key] = (rc, stdout, stderr)

    def hook(self, callback: Callable[[tuple[str, ...], dict[str, Any]], None]) -> None:
        """Observe/modify state as a command runs — used to simulate ``netsh`` really working."""
        self.on_call.append(callback)

    def __call__(self, argv: tuple[str, ...], kwargs: dict[str, Any]) -> CommandResult:
        self.calls.append(tuple(argv))
        for callback in self.on_call:
            callback(tuple(argv), kwargs)
        response = self._lookup(tuple(argv))
        rc, stdout, stderr = response if response is not None else self.default
        return CommandResult(tuple(argv), rc, stdout, stderr)

    def _lookup(self, argv: tuple[str, ...]) -> tuple[int, str, str] | None:
        """Exact match wins; otherwise the longest recorded prefix.

        netsh invocations are *arg-valued* (``set hostednetwork mode=allow ssid=X key=Y``), so an
        exact-argv table would force every test to enumerate the full command line and would then
        silently fall through to "it worked" when the backend changed one argument. Prefix matching
        keeps the fixtures readable and keeps the failure loud.
        """
        if argv in self.responses:
            return self.responses[argv]
        best: tuple[int, ...] | None = None
        for key in self.responses:
            if argv[: len(key)] == key and (best is None or len(key) > len(best)):
                best = key
        return self.responses[best] if best is not None else None

    def called(self, argv: str | Iterable[str]) -> bool:
        key = tuple(shlex.split(argv)) if isinstance(argv, str) else tuple(argv)
        return key in self.calls

    def argv_matching(self, *needles: str) -> list[tuple[str, ...]]:
        return [call for call in self.calls if all(needle in call for needle in needles)]


def netsh_sets_static_ip(script: Script, world) -> None:
    """Make ``netsh interface ip set address … static IP MASK`` really move the adapter.

    Without this the Wi-Fi Direct backend's configure→re-detect loop would be untestable: the
    interesting behaviour is precisely that it only believes the address after it lands.
    """

    def hook(argv: tuple[str, ...], _kwargs: dict[str, Any]) -> None:
        if "address" not in argv:
            return
        target = _argv_adapter_name(argv)
        if target is None:
            return
        if "dhcp" in argv:  # the restore-on-stop path
            for adapter in world.adapters:
                if _matches(adapter, target):
                    adapter["ipv4"] = None
                    adapter["dhcp_enabled"] = True
                    adapter["prefix"] = None
            return
        if "static" not in argv:
            return
        position = argv.index("static")
        ipv4 = argv[position + 1] if position + 1 < len(argv) else None
        mask = argv[position + 2] if position + 2 < len(argv) else None
        if not ipv4:
            return
        for adapter in world.adapters:
            if _matches(adapter, target):
                adapter["ipv4"] = ipv4
                adapter["prefix"] = _mask_to_prefix(mask)
                adapter["dhcp_enabled"] = False
                world.wfd_static_ip = ipv4
                world.wfd_static_prefix = adapter["prefix"]

    script.hook(hook)


def _argv_adapter_name(argv: tuple[str, ...]) -> str | None:
    """netsh takes the interface as one argv element: ``name=Local Area Connection* 9``."""
    for element in argv:
        if element.startswith("name="):
            return element[len("name=") :].strip().strip('"')
    return None


def _matches(adapter: dict, target: str) -> bool:
    return target in (adapter.get("friendly_name"), adapter.get("name"))



def _mask_to_prefix(mask: str | None) -> int:
    if not mask:
        return 24
    return sum(bin(int(part)).count("1") for part in mask.split("."))



HOSTED_NETWORK_STARTED = """
Hosted network settings
-----------------------
    Mode                   : Allowed
    SSID name              : "FileHubNAS"
    Status                 : Started

Hosted network mode available in wireless network card driver
-------------------------------------------------------------
    Not available through wireless network card driver.

Hosted network users
--------------------
    Limited number of concurrent connections to be allowed : 100
    Total number of stations allowed in station table      : 3

Hosted network status
---------------------
    Status                 : Started

    BSS identifier (SSID)  : FileHubNAS
    SSID                   : FileHubNAS
    Physical address       : 02-00-00-00-09-01
    State                  : Started
    Interface GUID         : {6c1a4f2e-0000-0000-0000-000000000001}

    List of clients currently associated with hosted network
    --------------------------------------------------------
    MAC Address            : A4-5E-60-11-22-33
        IP address         : 192.168.137.50
    MAC Address            : F0-18-98-44-55-66
        IP address         : 192.168.137.51
"""

HOSTED_NETWORK_NOT_STARTED = """

Hosted network settings
-----------------------
    Mode                   : Allowed
    Max number of clients  : 100
    SSID name              : "FileHubNAS"
    Channel                : 1
    Authentication         : WPA2-Personal, Cipher CCMP
    Cipher                 : CCMP

Hosted network status
---------------------
    Status                 : Not started
"""

DRIVERS_HOSTED_OK = """
Name : Intel(R) Wi-Fi 6 AX201 160MHz
Description : Intel(R) Wi-Fi 6 AX201 160MHz
GUID : 6c1a4f2e-1111-2222-3333-444444444444
Physical address        : 3C-7C-3F-11-22-33
Interface type          : 802.11n
Radio state             : Radio is on
Supports Hotspot mode   : No
Authentication
-----------------------
    UI Based            : present
    FIPS 140 mode       : not present
    CSU Surf Count      : 0
Hosted network supported  : Yes
Cipher (suite)            : CCMP
Bands supported           : 2.4 GHz, 5 GHz
Radio types supported     : 802.11n  802.11ac
Channels supported by the interface : 1-13, 36-165
"""

DRIVERS_HOSTED_NO = DRIVERS_HOSTED_OK.replace(
    "Hosted network supported  : Yes", "Hosted network supported  : No"
)

PROFILE_WITH_KEY = """
Profiles on interface Wi-Fi
Group policy profiles (read only)
---------------------------------
<None>

User profiles
-------------
    All User Profile     : FileHubNAS
    Interface name       : Wi-Fi
    Interface GUID       : 6c1a4f2e-1111-2222-3333-444444444444
    Profile version      : 1.0
    Control options:
        connection mode  : auto-connect
        netwan           : false

Security settings
-----------------
    Authentication            : WPA2 - Personal
    Cipher                    : CCMP
    Security key              : Present
    Key Content               : ABCDEFGHJKLMNPQRST
"""

ARPA = """

Interface: 192.168.137.1 --- 0xc
  Internet Address      Physical Address      Type
  192.168.137.50        a4-5e-60-11-22-33     dynamic
  192.168.137.51        f0-18-98-44-55-66     dynamic
  224.0.0.251           01-00-5e-00-00-fb     static
"""


def default_script(*, hosted: bool = True) -> Script:
    """A sane baseline: hosted network supported, no clients yet, one saved profile.

    It also models the radio: ``netsh wlan start hostednetwork`` fails when Wi-Fi is off, which is
    the only way the fallback chain can be tested honestly for the airplane-mode case.
    """
    from fakes.scenario import SCENARIO, RadioState

    script = Script()
    script.add(
        "netsh wlan show drivers",
        stdout=DRIVERS_HOSTED_OK if hosted else DRIVERS_HOSTED_NO,
    )
    script.add("netsh wlan show hostednetwork", stdout=HOSTED_NETWORK_NOT_STARTED)
    script.add("netsh wlan show interfaces", stdout="    State : connected\n    SSID : Homenet\n")
    script.add("arp -a", stdout=ARPA)

    def radio_hook(argv, _kwargs):
        if "start" in argv and "hostednetwork" in argv and SCENARIO.radio in (
            RadioState.OFF,
            RadioState.AIRPLANE,
        ):
            # Only the failure case is injected. Writing a success here too would let the baseline
            # silently override a test's own `runner.add("netsh wlan start hostednetwork", rc=1)`.
            script.responses.setdefault(
                tuple(argv),
                (1, "", "The hosted network couldn't be started.\nThere is no wireless LAN adapter."),
            )

    script.hook(radio_hook)
    return script


def as_runner(script: Script) -> Callable[..., CommandResult]:
    return script
