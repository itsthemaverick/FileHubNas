"""The CLI exit codes are a contract: ``build.ps1`` and Inno Setup check them."""

from __future__ import annotations

import json
import re
import sys

import pytest

from filehubnas import cli


def free_port() -> int:
    """A port nothing is listening on, for the few tests that must really bind.

    The default 8471 cannot be hardcoded here: a developer following docs/INSTALL.md has the app
    running on exactly that port, and the test would then fail for the right reason (the app refused
    to share a listener) with the wrong diagnosis.
    """
    import socket

    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.setenv("FILEHUBNAS_DATA_DIR", str(tmp_path))
    cli.__dict__.get("_SETTINGS")
    from filehubnas import config

    config.reset_for_tests(tmp_path / "settings.json")
    return tmp_path


def test_smoke_exits_zero(capsys):
    assert cli.main(["--smoke"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["failures"] == 0
    assert {check["name"] for check in report["checks"]} >= {"hotspot imports", "qr render", "secrets"}
    assert all(check["ok"] for check in report["checks"]), report


def test_smoke_reports_a_broken_component_rather_than_passing(monkeypatch, capsys):
    monkeypatch.setattr(cli, "_smoke_qr", lambda: (_ for _ in ()).throw(ImportError("no Pillow")))
    assert cli.main(["--smoke"]) == 1
    assert "no Pillow" in capsys.readouterr().out


def test_doctor_exit_code_reflects_support(isolated):
    # On Linux nothing is supported: rc 3 is "no method available", not a crash.
    assert cli.main(["--doctor"]) in (0, 3)


def test_doctor_json_is_parseable(capsys):
    cli.main(["--doctor", "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert len(payload["backends"]) == 4
    assert "wifi_adapters" in payload


def test_gui_and_headless_paths_are_explicit_placeholders(isolated, capsys):
    assert cli.main(["--gui"]) == 4
    assert "Phase 3" in capsys.readouterr().err


def test_firewall_commands_have_their_own_codes(capsys):
    assert cli.main(["--install-firewall", "--port", "8471"]) == 5
    assert "8471" in capsys.readouterr().err


def test_version_flag(capsys):
    with pytest.raises(SystemExit) as info:
        cli.main(["--version"])
    assert info.value.code == 0
    assert "FileHubNAS" in capsys.readouterr().out


def test_backend_choices_are_the_registry_ids():
    parser = cli.build_parser()
    action = next(a for a in parser._actions if a.dest == "backend")
    assert set(action.choices) == {"tethering", "wifidirect", "hostednetwork", "manual", "fake"}


def test_headless_without_a_radio_fails_cleanly(isolated, capsys, monkeypatch):
    """No WinRT at all → every backend must refuse and the process must exit, not hang."""
    from filehubnas.hotspot import winrt_imports as wr

    monkeypatch.setattr(wr, "_import_all", lambda: ({}, ["simulated: no winrt"]))
    wr.set_namespace(None)
    assert cli.main(["--headless", "--port", str(free_port()), "--run-seconds", "1"]) == 2
    assert "Traceback" not in capsys.readouterr().err


def test_headless_run_seconds_bounds_the_loop(monkeypatch, isolated, capsys):
    """build.ps1 relies on this to start the app, probe the port and shut it down."""
    from filehubnas.hotspot import contracts as c
    from filehubnas.hotspot import manager as manager_module

    lease = c.Lease(
        backend=c.BackendId.TETHERING, ssid="X", passphrase="ABCDEFGHJKLM",
        ipv4="192.168.137.1", dhcp=c.Dhcp.PROVIDED,
    )
    monkeypatch.setattr(
        manager_module.HotspotManager, "start", lambda self, config, **kwargs: lease
    )
    monkeypatch.setattr(
        manager_module.HotspotManager,
        "refresh",
        lambda self: c.Status(state=c.State.RUNNING, backend=c.BackendId.TETHERING, lease=lease),
    )
    started = __import__("time").monotonic()
    assert cli.main(["--headless", "--run-seconds", "1", "--port", str(free_port())]) == 0
    assert __import__("time").monotonic() - started < 8
    assert "192.168.137.1" in capsys.readouterr().out



class TestAlreadyListening:
    """A second launch must fail with a sentence, not a traceback (a real port conflict, not a mock)."""

    @pytest.fixture
    def busy_port(self, isolated):
        import socket

        sock = socket.socket()
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", 0))
        sock.listen(1)
        (isolated / "share").mkdir(exist_ok=True)
        yield sock.getsockname()[1]
        sock.close()

    def test_serve_only_reports_the_conflict_and_exits_five(self, busy_port, isolated, capsys):
        rc = cli.main(["--serve-only", "--folder", str(isolated / "share"), "--port", str(busy_port)])
        assert rc == 5
        err = capsys.readouterr().err
        assert f"127.0.0.1:{busy_port}" in err
        assert "Another FileHubNAS may already be running" in err
        assert "--port" in err

    def test_a_conflict_is_not_a_traceback(self, busy_port, isolated, capsys):
        cli.main(["--serve-only", "--folder", str(isolated / "share"), "--port", str(busy_port)])
        assert "Traceback" not in capsys.readouterr().err

    def test_the_hotspot_is_torn_down_when_the_port_was_taken(self, busy_port, isolated, monkeypatch, capsys):
        """An SSID that leads to no service is worse than no SSID: the phone joins and gets nothing."""
        from filehubnas.hotspot import contracts as c
        from filehubnas.hotspot import manager as manager_module

        lease = c.Lease(
            backend=c.BackendId.TETHERING, ssid="X", passphrase="ABCDEFGHJKLM",
            ipv4="192.168.137.1", dhcp=c.Dhcp.PROVIDED,
        )
        stopped: list[bool] = []
        monkeypatch.setattr(manager_module.HotspotManager, "start", lambda self, config, **kw: lease)
        monkeypatch.setattr(manager_module.HotspotManager, "stop",
                            lambda self, force=False: stopped.append(True))
        monkeypatch.setattr("time.sleep", lambda *_: None)
        assert cli.main(["--headless", "--folder", str(isolated / "share"),
                         "--port", str(busy_port), "--run-seconds", "1"]) == 5
        assert stopped, "the radio must not stay up serving nothing"
        assert "already be running" in capsys.readouterr().err


class TestResetPins:
    """A lost PIN must be recoverable from the console script, not from a REPL."""

    def test_new_pins_are_issued_once_and_verifiable(self, isolated, capsys):
        from filehubnas import config as settings
        from filehubnas.security.pin import PIN_LENGTH, verify_pin

        assert cli.main(["--reset-pins"]) == 0
        out = capsys.readouterr().out
        printed = dict(re.findall(r"(\w+) PIN \(shown once, not stored\): (\S+)", out))
        assert set(printed) == {"readonly", "readwrite"}
        assert len(printed["readonly"]) == PIN_LENGTH and printed["readonly"].isdigit()
        hashes = settings.pin_hashes()
        assert verify_pin(printed["readwrite"], hashes["pin_readwrite_hash"])
        assert printed["readonly"] != printed["readwrite"]

    def test_reset_revokes_live_sessions(self, isolated, monkeypatch, capsys):
        """The point of the flag is that a stolen-or-forgotten PIN cannot leave a working session."""
        from filehubnas import config as settings
        from filehubnas.security import csrf

        revoked: list[str] = []
        monkeypatch.setattr(settings, "db_sessions", lambda: ["tok-a", "tok-b"])
        monkeypatch.setattr(csrf, "revoke", revoked.append)
        assert cli.main(["--reset-pins"]) == 0
        assert sorted(revoked) == ["tok-a", "tok-b"]
        assert "revoked" in capsys.readouterr().err

    def test_reset_does_not_print_the_plaintext_hash_or_the_old_pin(self, isolated, capsys):
        cli.main(["--reset-pins"])
        capsys.readouterr()
        cli.main(["--reset-pins"])
        out = capsys.readouterr().out
        assert "scrypt$" not in out, "the hash is not a secret to print, but it invites offline cracking"


class TestServeOnlyBinding:
    """``--serve-only`` is the one mode with no hotspot behind it, so it owns the least privilege.

    The intent, not the current string: a developer on hotel/cafe Wi-Fi typing ``--serve-only`` to
    look at the UI must end up on 127.0.0.1. ``--headless`` binds 0.0.0.0 *because* a phone has to
    reach it over the hotspot it just joined; serve-only has no such guarantee, so publishing the
    folder by default would leak it to whoever else is on that network.
    """

    @pytest.fixture
    def captured_bind(self, monkeypatch, isolated):
        recorded = {}

        class Stub:
            def close(self):
                pass

            def join(self, timeout=None):
                pass

        def fake_start(args, lease, *, bind="0.0.0.0"):
            recorded["bind"] = bind
            recorded["lease"] = lease
            return Stub(), Stub()

        monkeypatch.setattr(cli, "_start_server", fake_start)
        # No real sleeping: the deadline loop is what ends the run, and the suite should not pay for
        # wall-clock time to prove it ends.
        monkeypatch.setattr("time.sleep", lambda *_: None)
        (isolated / "share").mkdir()
        recorded["folder"] = isolated / "share"
        return recorded

    def test_defaults_to_loopback(self, captured_bind, capsys):
        assert cli.main(["--serve-only", "--folder", str(captured_bind["folder"]),
                        "--run-seconds", "0.01"]) == 0
        assert captured_bind["bind"] == "127.0.0.1"
        assert captured_bind["lease"] is None
        assert "--allow-lan" in capsys.readouterr().out, "the user is told how to widen it"

    def test_allow_lan_is_an_explicit_widening(self, captured_bind):
        cli.main(["--serve-only", "--folder", str(captured_bind["folder"]), "--allow-lan",
                  "--run-seconds", "0.01"])
        assert captured_bind["bind"] == "0.0.0.0"

    def test_bind_overrides_both(self, captured_bind):
        cli.main(["--serve-only", "--folder", str(captured_bind["folder"]),
                  "--bind", "192.168.4.1", "--allow-lan", "--run-seconds", "0.01"])
        assert captured_bind["bind"] == "192.168.4.1"

    def test_a_missing_folder_is_refused_before_anything_listens(self, captured_bind, capsys):
        assert cli.main(["--serve-only", "--folder", "/nope/not-here"]) == 5
        assert "bind" not in captured_bind
        assert "does not exist" in capsys.readouterr().err

    def test_headless_still_reaches_the_phone(self, monkeypatch, isolated):
        """The hotspot path must keep binding every interface, or the phone cannot connect at all."""
        assert cli._bind_address(
            cli.build_parser().parse_args(["--headless", "--port", "8471"]), serving_hotspot=True
        ) == "0.0.0.0"

    def test_pin_is_printed_once_per_first_run(self, monkeypatch, isolated, capsys):
        from filehubnas import config as settings

        monkeypatch.setattr(cli, "_start_server", lambda args, lease, *, bind="0.0.0.0": (None, None))
        folder = isolated / "share"
        folder.mkdir()
        settings.reset_for_tests(isolated / "settings.json")
        assert cli.main(["--serve-only", "--folder", str(folder), "--run-seconds", "0.01"]) == 5
        first = capsys.readouterr().out
        assert first.count("shown once") == 2
        cli.main(["--serve-only", "--folder", str(folder), "--run-seconds", "0.01"])
        assert "shown once" not in capsys.readouterr().out, "a PIN printed forever is a PIN in the log"

class TestLoggingContract:
    """The console handler must survive a swapped/closed stderr (PyInstaller --noconsole, pytest)."""

    def test_no_logging_error_noise_after_stderr_is_replaced(self, isolated, monkeypatch, capsys):
        import logging

        from filehubnas import logging_setup

        monkeypatch.setenv("FILEHUBNAS_DATA_DIR", str(isolated))
        logging_setup.reset_for_tests()
        logging_setup.setup(logging.DEBUG, to_console=True)
        first = isolated / "gone.txt"
        first.write_text("x")
        handle = first.open("w")
        monkeypatch.setattr(sys, "stderr", handle)
        logging.getLogger("filehubnas.probe").warning("written to a live handle")
        handle.close()
        logging.getLogger("filehubnas.probe").warning("written after the handle closed")
        assert "Logging error" not in capsys.readouterr().err

    def test_console_handler_tolerates_a_missing_stderr(self, isolated, monkeypatch):
        import logging

        from filehubnas import logging_setup

        logging_setup.reset_for_tests()
        logging_setup.setup(logging.DEBUG, to_console=True)
        monkeypatch.setattr(sys, "stderr", None)
        logging.getLogger("filehubnas.probe").error("windowed build with no console")  # must not raise
        assert logging_setup.recent_lines(1)

    def test_reset_leaves_the_ring_buffer_intact(self, isolated):
        import logging

        from filehubnas import logging_setup

        logging_setup.setup(logging.INFO, to_console=True)
        logging.getLogger("filehubnas.probe").info("remembered")
        logging_setup.reset_for_tests()
        assert "remembered" in " ".join(logging_setup.recent_lines(10))
