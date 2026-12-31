"""The CLI exit codes are a contract: ``build.ps1`` and Inno Setup check them."""

from __future__ import annotations

import json
import sys

import pytest

from filehubnas import cli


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
    assert cli.main(["--headless", "--port", "8471", "--run-seconds", "1"]) == 2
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
    assert cli.main(["--headless", "--run-seconds", "1"]) == 0
    assert __import__("time").monotonic() - started < 8
    assert "192.168.137.1" in capsys.readouterr().out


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
