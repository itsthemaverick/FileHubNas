#!/usr/bin/env python3
"""Phase 1 hotspot proof of concept — one command, works on Windows *and* off it.

Run it on the laptop you intend to ship::

    python scripts/phase1_hotspot_poc.py --doctor          # what can this machine do?
    python scripts/phase1_hotspot_poc.py --live            # really start a hotspot, print QRs
    python scripts/phase1_hotspot_poc.py --live --hold 180 --serve   # keep it up, test phones
    python scripts/phase1_hotspot_poc.py --simulated       # full pipeline, no radio needed

What it does:

* probes the machine (adapter, radio, tethering capability, hosted-network support, Wi-Fi Direct),
* picks a backend using the same registry policy the app will use,
* starts the hotspot with a generated SSID/passphrase,
* **detects the serving address at runtime** and prints it, with the runner-up interfaces and the
  reason each was scored the way it was,
* renders both QR codes in the terminal and as PNGs,
* in ``--serve`` mode runs a throwaway HTTP endpoint so a phone can prove end-to-end reachability
  before Flask/PyQt exist in the build,
* polls ARP for joining clients, and
* always stops what it started (including on Ctrl-C).

``--simulated`` walks the failure scenarios (radio off, no connection profile, driver without
SoftAP, Wi-Fi Direct with no DHCP) so the error text and fallback order can be reviewed without a
radio, and works on Linux/macOS.
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
# NOTE: the fake winrt projection (tests/fakes) is deliberately NOT on sys.path here — --doctor and
# --live must report against the real APIs. --backends adds it explicitly.

from filehubnas.appinfo import APP_NAME, DEFAULT_PORT  # noqa: E402
from filehubnas.hotspot import winrt_imports as wr  # noqa: E402
from filehubnas.hotspot.adapterinfo import enumerate_adapters, neighbours_for  # noqa: E402
from filehubnas.hotspot.capabilities import diagnose  # noqa: E402
from filehubnas.hotspot.contracts import (  # noqa: E402
    MANUAL_HOTSPOT_STEPS,
    BackendId,
    Config,
    Dhcp,
    ErrorKind,
    HotspotError,
)
from filehubnas.hotspot.manager import HotspotManager  # noqa: E402
from filehubnas.qr import payload as qr  # noqa: E402

BAR = "=" * 78
THIN = "-" * 78
ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"


def heading(text: str) -> None:
    print(f"\n{BAR}\n{text}\n{BAR}")


def generate_passphrase(length: int = 16) -> str:
    """Unambiguous alphabet: no I/O/0/1, so a user can read it off the screen to a guest."""
    return "".join(secrets.choice(ALPHABET) for _ in range(length))


def generate_ssid() -> str:
    host = (os.environ.get("COMPUTERNAME") or socket.gethostname() or "LAPTOP").strip()
    host = "".join(ch for ch in host if 32 < ord(ch) < 127)[:14] or "LAPTOP"
    return f"{host}-{secrets.choice(ALPHABET)}{secrets.choice(ALPHABET)}"[:32]


# --------------------------------------------------------------------------- doctor
def run_doctor(args) -> int:
    heading(f"{APP_NAME} phase 1 — capability report")
    print(f"python : {sys.version.split()[0]} on {sys.platform}")
    print(f"winrt  : {'available' if wr.winrt_available() else 'NOT AVAILABLE — ' + '; '.join(wr.import_errors())}")
    if not args.simulated and sys.platform != "win32":
        print(
            "\nNOTE: not Windows. Use --simulated to exercise the full pipeline; the live APIs\n"
            "      cannot be reached from this OS (RISKS.md R13).\n"
        )
    diagnosis = diagnose()
    print(diagnosis.as_text())
    if args.json:
        print("\n" + json.dumps(diagnosis.as_dict(), indent=2, default=str))
    return 0 if diagnosis.any_supported else 3


# --------------------------------------------------------------------------- live
def run_live(args) -> int:
    if sys.platform != "win32" and not args.force:
        heading("live mode needs Windows")
        print(
            "This is not Windows, so there is no radio to drive. The equivalent pipeline runs\n"
            "under --simulated. Pass --force if you are on an odd build that still exposes winrt."
        )
        return 4

    config = Config(
        ssid=args.ssid or generate_ssid(),
        passphrase=args.password or generate_passphrase(),
        band=_band(args.band),
        channel=args.channel,
        max_connections=args.max_clients,
        start_timeout=args.start_timeout,
    )
    manager = HotspotManager(port=args.port)
    events: list[str] = []
    manager.subscribe(lambda event: events.append(f"{event.kind}:{event.status.state.value}"))

    heading(f"{APP_NAME} phase 1 — live hotspot")
    print(f"SSID       : {config.ssid}")
    print(f"passphrase : {config.passphrase}   ({len(config.passphrase)} chars, WPA2-PSK)")
    print(f"band       : {config.band.value}" + (f" channel {config.channel}" if config.channel else " (auto)"))
    print(f"port       : {args.port} (first choice; the server binds the detected interface)")
    print("\nStarting… (this can take 10-30s the first time while Windows brings up the adapter)")

    started = time.monotonic()
    try:
        lease = manager.start(config)
    except HotspotError as error:
        heading("FAILED")
        print(error.user_text())
        print("\n" + THIN + "\nWhat each backend said:")
        for attempt in manager.attempts:
            verdict = attempt.error.kind.value if attempt.error else "no error recorded"
            print(f"  {attempt.backend.value:<14} {verdict:<26} {attempt.error.message if attempt.error else ''}")
        print("\nFull diagnosis:\n")
        print(diagnose().as_text())
        manager.stop(force=True)
        return 2
    elapsed = time.monotonic() - started

    heading("HOTSPOT UP")
    print(f"backend        : {lease.backend.display_name}")
    print(f"elapsed        : {elapsed:.1f}s")
    print(f"SSID           : {lease.ssid}")
    print(f"passphrase     : {lease.passphrase}")
    print(f"detected IP    : {lease.ipv4}   (prefix /{lease.prefix_len})")
    print(f"detected via   : {lease.detected_via}")
    print(f"adapter        : {lease.adapter_name}  index={lease.adapter_index}  mac={lease.mac}")
    print(f"subnet         : {lease.subnet}")
    print(f"DHCP           : {lease.dhcp.value}")
    print(f"server URL     : {lease.url(args.port) if lease.ipv4 else 'n/a — address not detected'}")
    print(f"\nmanager message: {manager.status.message}")

    _print_alternatives(args.port)

    if lease.dhcp.needs_client_instructions:
        heading("PHONE SETUP (this link has no DHCP server)")
        for step in lease.client_instructions or MANUAL_HOTSPOT_STEPS:
            print(f"  • {step}")

    heading("QR CODES")
    _emit_qr(lease, args)

    if args.serve:
        _serve_probe(lease, args)
    else:
        heading("NEXT")
        print(
            "Join this network from a phone, then open the URL above in its browser.\n"
            "Re-run with --serve to have this script answer on that port, or --hold 120 to\n"
            "keep the hotspot up while you test manually."
        )
        _wait_for_clients(lease, args.hold or 20)

    heading("TEARDOWN")
    manager.stop(force=True)
    print("hotspot stopped; adapters:")
    for adapter in enumerate_adapters():
        print(f"  {adapter.friendly_name:<38} {adapter.ipv4 or '-':<16} up={adapter.oper_up}")
    print(f"\nevents: {', '.join(events) or 'none'}")
    if lease.ipv4:
        print("OK: the address above was detected, never hardcoded.")
    return 0


def _print_alternatives(port: int) -> None:
    from filehubnas.hotspot.ipdetect import Hints, detect

    best, ranked = detect(Hints(since=0.0), port=port, verify=True)
    if len(ranked) <= 1:
        return
    print("\ncandidate interfaces considered (highest score wins):")
    for detection in ranked[:5]:
        marker = "*" if best and detection.ipv4 == best.ipv4 else " "
        print(
            f"  {marker} {detection.ipv4:<16}/{detection.prefix_len:<3} "
            f"{detection.adapter.friendly_name[:34]:<34} score={detection.score:<5} via {detection.via}"
        )


def _emit_qr(lease, args) -> None:
    out_dir = Path(args.out) if args.out else ROOT / "build" / "qr"
    try:
        paths = qr.render_pair(lease, args.port, directory=out_dir)
        for name, path in paths.items():
            print(f"  {name:<5} -> {path}")
    except Exception as exc:  # noqa: BLE001 - a missing Pillow must not hide the hotspot result
        paths = {}
        print(f"  (png render failed: {exc})")

    wifi = qr.wifi_payload(lease)
    print("\n[Wi-Fi join]  " + wifi)
    print(qr.render_ascii(wifi))
    if lease.ipv4:
        url = qr.url_payload(lease, args.port)
        print("\n[server URL]  " + url)
        print(qr.render_ascii(url))


def _wait_for_clients(lease, seconds: float) -> list[str]:
    print(f"\nwatching for phones to join for {seconds:.0f}s (ARP on {lease.subnet})…")
    seen: set[str] = set()
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        for address, mac in neighbours_for(str(lease.subnet) if lease.subnet else None):
            if address not in seen:
                seen.add(address)
                print(f"  + joined: {address}  {mac}")
        time.sleep(1.0)
    if not seen:
        print("  (no clients seen — join the SSID from a phone and re-run with --hold)")
    return sorted(seen)


def _serve_probe(lease, args) -> None:
    """A throwaway endpoint so a phone can prove reachability before Flask exists."""

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):  # noqa: N802
            body = json.dumps(
                {
                    "ok": True,
                    "phase": 1,
                    "server_ip": lease.ipv4,
                    "interface": lease.adapter_name,
                    "ssid": lease.ssid,
                    "seen": sorted(self.server.seen),  # type: ignore[attr-defined]
                    "server_time": time.strftime("%Y-%m-%dT%H:%M:%S"),
                }
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, fmt, *values):  # noqa: A003
            client = self.client_address[0]
            if client not in self.server.seen:  # type: ignore[attr-defined]
                self.server.seen.add(client)  # type: ignore[attr-defined]
                print(f"  + request from {client} — end-to-end reachability proven")
            else:
                print(f"  · {client} {fmt % values}")

    if not lease.ipv4:
        print("\ncannot serve: no address was detected on the hotspot interface")
        return
    server = ThreadingHTTPServer((lease.ipv4, args.port), Handler)
    server.seen = set()  # type: ignore[attr-defined]
    thread = threading.Thread(target=server.serve_forever, daemon=True, name="poc-http")
    thread.start()
    print(f"\nserving http://{lease.ipv4}:{args.port}/ — open it on the phone\n")
    try:
        deadline = time.monotonic() + max(args.hold, 30.0)
        while time.monotonic() < deadline:
            remaining = max(1.0, min(5.0, deadline - time.monotonic()))
            _wait_for_clients(lease, remaining)
            if server.seen and args.exit_on_request:
                break
        heading("RESULT")
        print(f"clients that joined : {sorted(server.seen) or 'none'}")
        print("verdict             : " + ("PASS — a phone reached the detected address" if server.seen else "no request received"))
    except KeyboardInterrupt:
        print("\ninterrupted")
    finally:
        server.shutdown()
        server.server_close()


# --------------------------------------------------------------------------- simulated
def run_simulated(args) -> int:
    """Drive the real selection/detection pipeline against scripted 'Windows' environments.

    Covers both halves of the Phase 1 requirement: the online happy path and the offline
    failures, with the exact text a user would see.
    """
    from filehubnas.hotspot.fake import SimulatedBackend

    heading(f"{APP_NAME} phase 1 — simulated run (no radio required)")
    print(f"platform   : {sys.platform}")
    print(f"winrt seam : {'fake projection installed' if wr.winrt_available() else 'not available'}")

    config = Config(
        ssid=args.ssid or "FileHubNAS-SIM",
        passphrase=args.password or generate_passphrase(),
        start_timeout=args.start_timeout,
    )
    scenarios = _scenarios()
    if args.scenario:
        scenarios = [row for row in scenarios if row[0] == args.scenario]
        if not scenarios:
            print(f"unknown scenario; choose from: {', '.join(name for name, *_ in _scenarios())}")
            return 4

    failures = 0
    for name, expect, make_env, note in scenarios:
        print(f"\n{THIN}\nscenario: {name}\n{note}\n{THIN}")
        environment = make_env()
        tethering = SimulatedBackend(environment, kind="tethering")
        tethering.id = BackendId.TETHERING
        direct = SimulatedBackend(environment, kind="wifidirect")
        direct.id = BackendId.WIFI_DIRECT
        manager = HotspotManager([tethering, direct], port=args.port)
        try:
            lease = manager.start(config)
            got = f"{lease.backend.value}@{lease.ipv4}"
            ok = expect == "success" or lease.backend.value == expect.split("@")[0]
            print(f"  result   : {got}  dhcp={lease.dhcp.value}  via={lease.detected_via}")
            print(f"  url      : {lease.url(args.port) if lease.ipv4 else 'n/a'}")
            if lease.client_instructions:
                print(f"  phone    : {lease.client_instructions[0][:96]}…")
            print(f"  QR (wifi): {lease.wifi_qr_payload()}")
            if not ok:
                failures += 1
                print(f"  MISMATCH : expected {expect}")
        except HotspotError as error:
            print(f"  error    : [{error.kind.value}] {error.message}")
            print(f"  hint     : {error.hint}")
            if error.manual_steps:
                print(f"  steps    : {len(error.manual_steps)} shown, first = {error.manual_steps[0][:70]}…")
            if expect not in (error.kind.value, error.kind.value.replace("-", "_")):
                failures += 1
                print(f"  MISMATCH : expected {expect}")
        finally:
            manager.stop(force=True)
            environment.uninstall()

    heading("SUMMARY")
    print("scenarios exercised : " + ", ".join(name for name, *_ in scenarios))
    print("mismatches          : " + str(failures))
    return 1 if failures else 0


def _scenarios():
    from filehubnas.hotspot.fake import SimulatedEnvironment

    def env_ok():
        return SimulatedEnvironment()

    def env_radio_off():
        return SimulatedEnvironment(radio_on=False)

    def env_no_profile():
        return SimulatedEnvironment(has_connection_profile=False)

    def env_cannot_softap():
        return SimulatedEnvironment(has_connection_profile=False, softap_capable=False, wifi_direct_legacy=False)

    def env_wfd_only():
        return SimulatedEnvironment(has_connection_profile=False)

    def env_wfd_unprivileged():
        return SimulatedEnvironment(has_connection_profile=False, elevated=False)

    return [
        ("healthy", "success", env_ok, "normal laptop: tethering works, DHCP provided"),
        ("radio-off", "radio-off", env_radio_off, "flight mode / hardware switch"),
        ("no-profile", "wifidirect", env_no_profile, "laptop with no saved connection → WFD must take over"),
        ("incapable", "device-not-capable", env_cannot_softap, "desktop card: neither path works → manual steps"),
        ("wfd-only", "wifidirect", env_wfd_only, "offline WFD, link-local addressing (no phone settings)"),
        (
            "wfd-no-admin",
            "wifidirect",
            env_wfd_unprivileged,
            "WFD without elevation: address not pinned → degraded, with instructions",
        ),
    ]


def _band(value: str):
    from filehubnas.hotspot.contracts import Band

    return {"auto": Band.AUTO, "2.4": Band.GHZ_2, "5": Band.GHZ_5}.get(value, Band.AUTO)


# --------------------------------------------------------------------------- backends
def _install_fake_windows():
    """Put the scripted fake where the real PyWinRT would be, and wire the adapter table."""
    sys.path.insert(0, str(ROOT / "tests"))
    sys.path.insert(0, str(ROOT / "tests" / "fakes"))
    from fakes import scenario, winrt_builder
    from fakes.commandrunner import default_script
    from filehubnas.hotspot import adapterinfo as ai
    from filehubnas.hotspot.adapterinfo import AF_INET, AdapterInfo, InterfaceAddress
    from filehubnas.net import subprocessutil

    scenario.SCENARIO.reset()
    winrt_builder.install()
    script = default_script()
    from fakes.commandrunner import netsh_sets_static_ip

    # netsh really moves the adapter here, so the WFD configure -> re-detect loop is exercised
    netsh_sets_static_ip(script, scenario.SCENARIO)
    subprocessutil.set_runner(script)

    def provider():
        out = []
        for raw in scenario.SCENARIO.snapshot():
            ipv4 = raw.get("ipv4")
            out.append(
                AdapterInfo(
                    index=raw["index"],
                    name=raw.get("name", ""),
                    friendly_name=raw["friendly_name"],
                    description=raw.get("description", ""),
                    mac=raw.get("mac", ""),
                    oper_up=raw.get("oper_up", True),
                    dhcp_enabled=raw.get("dhcp_enabled", False),
                    gateway=raw.get("gateway"),
                    dns=tuple(raw.get("dns") or ()),
                    addresses=(
                        [InterfaceAddress(AF_INET, ipv4, raw.get("prefix", 24), ipv4.startswith("169.254."))]
                        if ipv4
                        else []
                    ),
                    if_type=raw.get("if_type", 71),
                    source="fake-windows",
                )
            )
        return out

    ai.set_provider(provider)
    subprocessutil.is_elevated = lambda: scenario.SCENARIO.elevated
    return scenario.SCENARIO, provider


def run_backends(args) -> int:
    """The strongest offline proof: real TetheringBackend / WifiDirectBackend / HostedNetworkBackend
    / ManualBackend code, real ipdetect scoring, scripted Windows underneath."""
    from filehubnas.hotspot.registry import PREFERENCE

    heading(f"{APP_NAME} phase 1 — production backends against a scripted Windows")
    print(
        "Backends under test are the real classes from src/filehubnas/hotspot; only WinRT, the"
        " adapter table and netsh are scripted. This is the tier CI cannot reach on Windows runners."
    )

    cases = [
        ("tethering happy path", _case_tethering),
        ("tethering: radio off", _case_radio_off),
        ("tethering: no connection profile → falls back to WFD", _case_fallback_wfd),
        ("tethering: already started → adopt, do not steal", _case_adopt),
        ("wifidirect: no DHCP → link-local addressing", _case_wfd_linklocal),
        ("wifidirect: no admin → degraded with instructions", _case_wfd_no_admin),
        ("hostednetwork: driver says no → skipped", _case_hosted_no),
        ("manual: user turned the OS hotspot on", _case_manual),
    ]

    failures = 0
    for title, runner_fn in cases:
        print(f"\n{THIN}\ncase: {title}")
        try:
            ok, detail = runner_fn()
        except Exception as exc:  # noqa: BLE001
            ok, detail = False, f"unexpected {type(exc).__name__}: {exc}"
        print(f"  {'PASS' if ok else 'FAIL'}: {detail}")
        failures += 0 if ok else 1
    heading("SUMMARY")
    print(f"cases: {len(cases)}   failures: {failures}")
    print("backends exercised through the real registry order: " + ", ".join(b.value for b in PREFERENCE))
    return 1 if failures else 0


def _fresh_backends(*, wfd: str = "link-local"):
    from filehubnas.hotspot.hostednetwork import HostedNetworkBackend
    from filehubnas.hotspot.manual import ManualBackend
    from filehubnas.hotspot.tethering import TetheringBackend
    from filehubnas.hotspot.wifidirect import Addressing, WifiDirectBackend

    return [
        TetheringBackend(ip_wait=1.0, ip_interval=0.1),
        WifiDirectBackend(addressing=Addressing(wfd), publish_timeout=2.0, ip_wait=0.8),
        HostedNetworkBackend(ip_wait=0.8),
        ManualBackend(),
    ]


def _poc_config():
    return Config(
        ssid="FileHubNAS-POC",
        passphrase="POCPASSPHRASE123",
        start_timeout=2.0,
    )


def _case_tethering():
    world, _ = _install_fake_windows()
    world.add_wifi_profile("Homenet")
    manager = HotspotManager(_fresh_backends(), port=8471)
    try:
        lease = manager.start(_poc_config())
    except HotspotError as error:
        return False, f"[{error.kind.value}] {error.message}"
    ok = (
        lease.backend is BackendId.TETHERING
        and lease.ipv4 == "192.168.137.1"
        and lease.dhcp is Dhcp.PROVIDED
    )
    return ok, (
        f"{lease.backend.value} {lease.ipv4}/{lease.prefix_len} dhcp={lease.dhcp.value} "
        f"via={lease.detected_via}"
    )


def _case_radio_off():
    from fakes.scenario import RadioState

    world, _ = _install_fake_windows()
    world.add_wifi_profile("Homenet")
    world.radio = RadioState.AIRPLANE
    manager = HotspotManager(_fresh_backends(), port=8471)
    try:
        lease = manager.start(_poc_config())
    except HotspotError as error:
        return error.kind is ErrorKind.RADIO_OFF, (
            f"[{error.kind.value}] {error.message} | hint: {error.hint} | "
            f"{len(error.manual_steps)} manual steps"
        )
    return False, f"expected refusal, got {lease.ipv4}"


def _case_fallback_wfd():
    world, _ = _install_fake_windows()
    world.profiles.clear()  # nothing to share → backend 1 cannot even be constructed
    manager = HotspotManager(_fresh_backends(), port=8471)
    try:
        lease = manager.start(_poc_config())
    except HotspotError as error:
        return False, f"no fallback happened: [{error.kind.value}] {error.message}"
    ok = lease.backend is BackendId.WIFI_DIRECT and bool(lease.ipv4)
    return ok, f"fell through to {lease.backend.value} at {lease.ipv4} (dhcp={lease.dhcp.value})"


def _case_adopt():
    world, _ = _install_fake_windows()
    world.add_wifi_profile("Homenet")
    world.tethering_outcome = "already_started"
    world.tethering_active = True
    world.add_adapter(
        friendly_name="Local Area Connection* 9",
        description="Microsoft Wi-Fi Direct Virtual Adapter",
        ipv4="192.168.137.1",
        gateway=None,
        dns=(),
    )
    backends = _fresh_backends()
    manager = HotspotManager(backends, port=8471)
    try:
        lease = manager.start(_poc_config())
    except HotspotError as error:
        return False, f"[{error.kind.value}] {error.message}"
    before = len(world.adapters)
    manager.stop(force=False)
    return (
        lease.ipv4 == "192.168.137.1" and world.tethering_active and before == len(world.adapters),
        f"adopted a foreign hotspot ({before} adapters, still up after stop={world.tethering_active})",
    )


def _case_wfd_linklocal():
    world, _ = _install_fake_windows()
    world.profiles.clear()
    world.elevated = True
    backends = _fresh_backends()
    manager = HotspotManager(backends, port=8471)
    try:
        lease = manager.start(_poc_config())
    except HotspotError as error:
        return False, f"[{error.kind.value}] {error.message}"
    ok = lease.dhcp is Dhcp.AUTO_LINK_LOCAL and lease.ipv4 == "169.254.137.1"
    return ok, f"{lease.ipv4}/16 dhcp={lease.dhcp.value} — phones need no static settings"


def _case_wfd_no_admin():
    world, _ = _install_fake_windows()
    world.profiles.clear()
    world.elevated = False
    backends = _fresh_backends()
    manager = HotspotManager(backends, port=8471)
    try:
        lease = manager.start(_poc_config())
    except HotspotError as error:
        return False, f"[{error.kind.value}] {error.message}"
    ok = not lease.ipv4 or lease.dhcp.needs_client_instructions or bool(lease.client_instructions)
    return ok, (
        f"ipv4={lease.ipv4} degraded={manager.status.state.value} "
        f"instructions={len(lease.client_instructions)}"
    )


def _case_hosted_no():
    from fakes.commandrunner import DRIVERS_HOSTED_NO, default_script
    from filehubnas.net import subprocessutil

    world, _ = _install_fake_windows()
    script = default_script(hosted=False)
    script.add("netsh wlan show drivers", stdout=DRIVERS_HOSTED_NO)
    subprocessutil.set_runner(script)
    world.profiles.clear()
    world.wfd_supported = False
    manager = HotspotManager(_fresh_backends(), port=8471)
    try:
        lease = manager.start(_poc_config())
    except HotspotError as error:
        expected = error.kind in (ErrorKind.DRIVER_UNSUPPORTED, ErrorKind.DEVICE_NOT_CAPABLE)
        return expected, f"[{error.kind.value}] {error.message}"
    return False, f"expected refusal, got {lease.backend.value}"


def _case_manual():
    world, _ = _install_fake_windows()
    world.add_wifi_profile("Homenet")
    world.tethering_capability = "device-not-capable"  # nothing programmatic works
    world.wfd_supported = False
    from fakes.commandrunner import HOSTED_NETWORK_STARTED, PROFILE_WITH_KEY, default_script
    from filehubnas.net import subprocessutil

    script = default_script()
    script.add("netsh wlan show hostednetwork", stdout=HOSTED_NETWORK_STARTED)
    script.add("netsh wlan show profile", stdout=PROFILE_WITH_KEY)
    subprocessutil.set_runner(script)
    world.add_adapter(
        friendly_name="Local Area Connection* 4",
        description="Microsoft Wi-Fi Direct Virtual Adapter",
        ipv4="192.168.137.1",
        gateway=None,
        dns=(),
    )
    manager = HotspotManager(_fresh_backends(), port=8471)
    try:
        lease = manager.start(_poc_config())
    except HotspotError as error:
        return False, f"[{error.kind.value}] {error.message}"
    ok = lease.ssid == "FileHubNAS" and lease.passphrase == "ABCDEFGHJKLMNPQRST" and lease.ipv4
    return bool(ok), f"observed SSID={lease.ssid} key={lease.passphrase} at {lease.ipv4}"


# --------------------------------------------------------------------------- main
def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--doctor", action="store_true", help="print the capability report and exit")
    mode.add_argument("--live", action="store_true", help="really start a hotspot (Windows only)")
    mode.add_argument("--simulated", action="store_true", help="exercise the pipeline without a radio")
    mode.add_argument(
        "--backends",
        action="store_true",
        help="drive the *production* backend classes against the scripted fake winrt",
    )
    parser.add_argument("--scenario", help="limit --simulated to one scenario")
    parser.add_argument("--ssid", help="SSID to advertise (default: generated)")
    parser.add_argument("--password", help="passphrase to use (default: random 16 chars)")
    parser.add_argument("--band", choices=("auto", "2.4", "5"), default="auto")
    parser.add_argument("--channel", type=int, default=None, help="0/None = let the driver choose")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--max-clients", type=int, default=8)
    parser.add_argument("--start-timeout", type=float, default=45.0)
    parser.add_argument("--hold", type=float, default=0.0, help="seconds to keep the hotspot up")
    parser.add_argument("--exit-on-request", action="store_true", help="with --serve, stop after the first phone hits us")
    parser.add_argument("--serve", action="store_true", help="answer HTTP on the detected address")
    parser.add_argument("--force", action="store_true", help="attempt --live off Windows")
    parser.add_argument("--out", help="directory for QR pngs (default: build/qr)")
    parser.add_argument("--json", action="store_true", help="also dump the diagnosis as JSON")
    args = parser.parse_args(argv)

    if args.live:
        return run_live(args)
    if args.simulated:
        return run_simulated(args)
    if args.backends:
        return run_backends(args)
    return run_doctor(args)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print("\ninterrupted")
        raise SystemExit(130) from None
