"""``filehubnas`` command line — the headless entry point.

Phase 1 ships the parts that exist: ``--doctor``, ``--headless`` (hotspot + a stub server) and
``--smoke``, which is the gate the PyInstaller build runs before an installer is produced. The GUI
launch path arrives in Phase 3; this module is also what Inno Setup calls to install/remove the
firewall rule without elevating the whole application lifetime (Phase 4).

Exit codes are stable because ``build.ps1`` and the installer check them:

0 ok · 2 hotspot could not start · 3 nothing supported · 4 wrong platform · 5 aborted
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
import time
from pathlib import Path

from . import __version__, logging_setup
from .appinfo import APP_NAME, DEFAULT_PORT
from .hotspot.capabilities import diagnose
from .hotspot.contracts import BackendId, Config, HotspotError

log = logging.getLogger("filehubnas.cli")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog=APP_NAME.lower(), description=__doc__)
    parser.add_argument("--version", action="version", version=f"{APP_NAME} {__version__}")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--doctor", action="store_true", help="print the capability report as text")
    mode.add_argument("--gui", action="store_true", help="start the desktop application")
    mode.add_argument("--headless", action="store_true", help="start hotspot + server, no window")
    mode.add_argument(
        "--serve-only", action="store_true",
        help="start the server without touching the radio (development, or an AP you made yourself)",
    )
    mode.add_argument("--reset-pins", action="store_true",
                      help="issue new PINs and print them once; revokes every live session")
    mode.add_argument("--smoke", action="store_true", help="CI/frozen-build self test")
    mode.add_argument("--install-firewall", action="store_true", help="add the app's inbound rule")
    mode.add_argument("--uninstall-firewall", action="store_true", help="remove rules we created")
    # Modifiers, not modes: --json pairs with --doctor, --run-seconds bounds --headless so
    # build.ps1 can start the app, poll the port and shut it down without killing it.
    parser.add_argument("--json", action="store_true", help="with --doctor, emit JSON")
    parser.add_argument("--run-seconds", type=float, default=0.0,
                        help="with --headless, stop automatically after N seconds (0 = run forever)")
    parser.add_argument("--folder", help="folder to share (default: stored setting)")
    parser.add_argument("--ssid", help="hotspot SSID (default: stored/generated)")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument(
        "--bind", help="address to listen on (default: 127.0.0.1 with --serve-only, 0.0.0.0 with --headless)"
    )
    parser.add_argument(
        "--allow-lan", action="store_true",
        help="with --serve-only, bind 0.0.0.0 so other devices can reach this folder",
    )
    parser.add_argument(
        "--trust-host-suffix", action="append", default=[], metavar="SUFFIX",
        help="allow a browser Host ending in this suffix (a reverse proxy or tunnel). SECURITY: this "
             "widens the DNS-rebinding check; only add what your deployment actually needs",
    )
    parser.add_argument("--backend", choices=[b.value for b in BackendId], help="force one backend")
    parser.add_argument("--verbose", "-v", action="store_true")
    return parser


def _config(args) -> Config:
    from . import config as settings

    stored = settings.load()
    return Config(
        ssid=args.ssid or stored.get("hotspot.ssid") or f"{APP_NAME}",
        passphrase=stored.get("hotspot.passphrase") or settings.generate_passphrase(),
    )


def run_doctor(args) -> int:
    diagnosis = diagnose()
    if args.json:
        print(json.dumps(diagnosis.as_dict(), indent=2, default=str))
    else:
        print(diagnosis.as_text())
    return 0 if diagnosis.any_supported else 3


def run_headless(args) -> int:
    from .hotspot.manager import HotspotManager

    manager = HotspotManager(port=args.port, prefer=args.backend)
    try:
        lease = manager.start(_config(args))
    except HotspotError as error:
        print(error.user_text(), file=sys.stderr)
        return 2
    print(f"{APP_NAME} serving {lease.ipv4}:{args.port} via {lease.backend.value}")
    deadline = (time.monotonic() + args.run_seconds) if args.run_seconds else None
    server = None
    thread = None
    try:
        server, thread = _start_server(args, lease)
        if server is None:
            # Do not leave a hotspot advertising an SSID that leads to no service: the finally block
            # below tears the radio down, which is the honest outcome of "we could not start".
            return 5
        while deadline is None or time.monotonic() < deadline:
            time.sleep(0.5)
            status = manager.refresh()
            if not status.state.is_active:
                log.warning("hotspot vanished (state=%s); shutting down", status.state.value)
                return 2
    except KeyboardInterrupt:
        print("stopping…")
    finally:
        if server is not None:
            server.close()
            if thread is not None:
                thread.join(timeout=5)
        manager.stop(force=True)
    return 0


def _bind_address(args, *, serving_hotspot: bool) -> str:
    """Which interface to bind.

    ``--headless`` binds 0.0.0.0 because reaching the phone is the whole point (R13). ``--serve-only``
    defaults to loopback: it shares a folder with no hotspot and no lease behind it, so a user testing
    the UI on a cafe Wi-Fi must not be publishing it to the cafe. ``--allow-lan`` is the explicit opt-in.
    """
    if args.bind:
        return args.bind
    if serving_hotspot or args.allow_lan:
        return "0.0.0.0"
    return "127.0.0.1"


def _start_server(args, lease, *, bind: str = "0.0.0.0"):
    """Bring up waitress on a daemon thread so the watchdog loop above keeps running.

    The server outlives no shutdown path: the caller always closes it, because a leaked listener on
    0.0.0.0 stays reachable to the hotspot after the hotspot itself is supposed to be gone.
    """
    import threading

    from . import config as settings
    from .paths import ensure_dirs
    from .server.app import ServerState, build_server, create_app
    from .server.fs import Jail

    ensure_dirs()
    issued = settings.ensure_first_run_secrets()
    for role in ("readonly", "readwrite"):
        key = f"pin_{role}"
        if issued.get(key):
            # Printed only on the run that generated them; settings.json holds just the hash, so a
            # lost PIN is recovered by regenerating rather than by reading it back off disk.
            print(f"{key} PIN (shown once, not stored): {issued[key]}")
    share = Path(args.folder).expanduser() if args.folder else settings.share_dir()
    if not share.is_dir():
        print(f"share folder does not exist: {share}", file=sys.stderr)
        return None, None
    state = ServerState(
        jail=Jail(share, read_only=True),
        hashes=settings.pin_hashes(),
        port=args.port,
        lease=lease,
        trusted_host_suffixes=tuple(args.trust_host_suffix),
    )
    app = create_app(state)
    try:
        server = build_server(app, host=bind, port=args.port)
    except OSError as error:
        # waitress binds eagerly, so a listener already holding the port is visible here rather than
        # as a traceback from a thread. Two instances is the common cause (a second terminal, an
        # autostart entry plus a manual run) and the message has to name both the port and the fix.
        print(
            f"cannot listen on {bind}:{args.port} — {error}. Another {APP_NAME} may already be "
            f"running; stop it or pass --port.",
            file=sys.stderr,
        )
        return None, None
    thread = threading.Thread(target=server.run, name="filehubnas-serve", daemon=True)
    thread.start()
    return server, thread


def run_serve_only(args) -> int:
    """Serve a folder with no radio involved.

    Two reasons this exists rather than being folded into ``--headless``: the UI has to be developable
    on Linux and macOS, where there is no tethering API at all; and on Windows you may want the server
    while an access point you made by hand is already up. Both cases must default to loopback, because
    "no hotspot" also means "no idea who else can reach this port".
    """
    import time

    from .paths import ensure_dirs

    ensure_dirs()
    from . import config as settings

    share = Path(args.folder).expanduser() if args.folder else settings.share_dir()
    if args.folder:
        # Remember it: --serve-only is how the folder gets picked during development, and a user who
        # passes --folder once should not have to repeat it (or lose it) on the next run.
        settings.load()["share.root"] = str(share)
        settings.load().save()
    if not share.is_dir():
        print(f"share folder does not exist: {share}", file=sys.stderr)
        return 5
    issued = settings.ensure_first_run_secrets()
    for role in ("readonly", "readwrite"):
        if issued.get(f"pin_{role}"):
            print(f"{role} PIN (shown once, not stored): {issued[f'pin_{role}']}")
    bind = _bind_address(args, serving_hotspot=False)
    started = _start_server(args, None, bind=bind)
    if started == (None, None):
        return 5
    server, thread = started
    reach = "localhost" if bind == "127.0.0.1" else "<this machine's address>"
    print(f"{APP_NAME} serving {share}")
    print(f"  http://{reach}:{args.port}/   (bind {bind}"
          + ("" if bind != "127.0.0.1" else ", add --allow-lan to reach it from other devices") + ")")
    deadline = (time.monotonic() + args.run_seconds) if args.run_seconds else None
    try:
        while deadline is None or time.monotonic() < deadline:
            time.sleep(0.5)
    except KeyboardInterrupt:
        print("stopping…")
    finally:
        server.close()
        thread.join(timeout=5)
    return 0


def run_reset_pins(args) -> int:
    """Recover from a lost PIN without deleting the database.

    ``ensure_first_run_secrets`` deliberately cannot show a PIN twice — the plaintext is not stored — so
    a user who lost it has to be issued a new one. That also revokes every session, because a session
    whose secret the owner cannot remember is a session nobody can account for.
    """
    from . import config as settings
    from .paths import ensure_dirs

    ensure_dirs()
    issued = settings.reset_pins()
    for role in ("readonly", "readwrite"):
        print(f"{role} PIN (shown once, not stored): {issued[f'pin_{role}']}")
    print("existing phone sessions were revoked; sign in again with the new PIN", file=sys.stderr)
    return 0


def run_smoke(args) -> int:
    """Fast, self-contained proof the frozen build imported everything it needed."""
    report: dict[str, object] = {"version": __version__, "checks": []}
    failures = 0

    def check(name: str, fn) -> None:
        nonlocal failures
        try:
            detail = fn()
            report["checks"].append({"name": name, "ok": True, "detail": str(detail)})
        except Exception as exc:  # noqa: BLE001
            failures += 1
            report["checks"].append({"name": name, "ok": False, "error": f"{type(exc).__name__}: {exc}"})

    check("hotspot imports", lambda: sorted(b.value for b in BackendId))
    from .hotspot import ipdetect
    from .hotspot.registry import default_backends

    check("backends instantiate", lambda: len(default_backends()))
    check("ipdetect reachable", lambda: ipdetect.detect.__name__)
    check("secrets", lambda: len(__import__("filehubnas.config", fromlist=["generate_passphrase"]).generate_passphrase()))
    check("qr render", lambda: _smoke_qr())
    check("logging", lambda: len(logging_setup.recent_lines(5)))
    report["failures"] = failures
    print(json.dumps(report, indent=2))
    return 1 if failures else 0


def _smoke_qr() -> str:
    """Proves Pillow + qrcode + the data directory all work in the frozen build."""
    from .hotspot.contracts import Lease
    from .paths import qr_dir
    from .qr import payload as qr

    lease = Lease(
        backend=BackendId.FAKE, ssid="SMOKE", passphrase="SMOKEPASS123", ipv4="127.0.0.1"
    )
    path = qr.render_png(qr.wifi_payload(lease), qr_dir() / "smoke-qr.png")
    return str(path)


def run_firewall(args, install: bool) -> int:
    print(
        "firewall management lands in Phase 4 with net/firewall.py "
        f"({'add' if install else 'remove'} rule for port {args.port})",
        file=sys.stderr,
    )
    return 5


def run_gui(args) -> int:
    print("The PyQt5 GUI is Phase 3; use --headless or the Phase 1 PoC script for now.", file=sys.stderr)
    return 4


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logging_setup.setup(logging.DEBUG if args.verbose else logging.INFO, to_console=True)
    if args.doctor or args.json:
        return run_doctor(args)
    if args.reset_pins:
        return run_reset_pins(args)
    if args.smoke:
        return run_smoke(args)
    if args.headless:
        return run_headless(args)
    if args.serve_only:
        return run_serve_only(args)
    if args.install_firewall:
        return run_firewall(args, install=True)
    if args.uninstall_firewall:
        return run_firewall(args, install=False)
    return run_gui(args)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
