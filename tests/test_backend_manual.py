"""Backend 4 — adopt a hotspot the user started in Settings (the "clear error + manual steps" path).

This backend exists so the product still works on hardware that refuses every API. Its tests are
mostly about *not lying*: it must never claim a passphrase it could not read, never turn the user's
hotspot off, and always end up with QR codes that match what Windows really advertised.
"""

from __future__ import annotations

import pytest

from fakes import commandrunner as cr
from filehubnas.hotspot.contracts import (
    BackendId,
    Config,
    Dhcp,
    ErrorKind,
    HotspotError,
    State,
)
from filehubnas.hotspot.manual import ManualBackend


@pytest.fixture
def config():
    return Config(ssid="FileHubNAS", passphrase="ABCDEFGHJKLMNPQRST")


@pytest.fixture
def hotspot_running(windows_env, runner):
    """The user turned Mobile hotspot on in Settings; Windows created the adapter itself."""
    windows_env.add_wifi_profile("Homenet")
    windows_env.tethering_active = True
    windows_env.tethering_creates_adapter = True
    windows_env.add_adapter(
        friendly_name="Local Area Connection* 7",
        description="Microsoft Wi-Fi Direct Virtual Adapter",
        ipv4="192.168.137.1",
        gateway=None,
        dns=(),
        dhcp_enabled=True,
    )
    return windows_env


class TestObserve:
    def test_finds_a_tethering_hotspot_and_reads_the_key_from_the_api(self, hotspot_running):
        # prime the tethering manager so it reports an SSID/password
        from filehubnas.hotspot import winrt_imports as wr

        ns = wr.get_namespace()
        profile = ns.ConnectionProfile.get_connection_profiles_async().get()[0]
        manager = ns.NetworkOperatorTetheringManager.create_from_connection_profile(profile)
        manager.access_point_configuration.ssid = "MYHOTSPOT"
        manager.access_point_configuration.password = "READBACKKEY12345"

        backend = ManualBackend()
        lease = backend.observe()
        assert lease is not None
        assert lease.ssid == "MYHOTSPOT"
        assert lease.passphrase == "READBACKKEY12345"
        assert lease.ipv4 == "192.168.137.1"

    def test_prefers_the_live_hosted_network_ssid_over_the_profile_quotes(self, hotspot_running, runner):
        runner.add("netsh wlan show hostednetwork", stdout=cr.HOSTED_NETWORK_STARTED)
        lease = ManualBackend().observe()
        assert lease.ssid == "FileHubNAS"

    def test_nothing_running_returns_none_instead_of_a_fabricated_lease(self, windows_env, runner):
        runner.add("netsh wlan show hostednetwork", stdout=cr.HOSTED_NETWORK_NOT_STARTED)
        assert ManualBackend().observe() is None

    def test_a_key_is_only_reported_if_windows_reveals_it(self, hotspot_running, runner):
        runner.add("netsh wlan show profile", rc=1, stdout="", stderr="You must be an administrator.")
        backend = ManualBackend()
        backend._tethering_ssid = lambda: None  # force the profile read path
        lease = backend.observe()
        assert lease.ssid != ""
        assert lease.passphrase == ""


class TestStart:
    def test_adopts_and_reports_success(self, hotspot_running, runner):
        runner.add("netsh wlan show profile", stdout=cr.PROFILE_WITH_KEY)
        from filehubnas.hotspot import winrt_imports as wr

        ns = wr.get_namespace()
        profile = ns.ConnectionProfile.get_connection_profiles_async().get()[0]
        manager = ns.NetworkOperatorTetheringManager.create_from_connection_profile(profile)
        manager.access_point_configuration.ssid = "GuestHotspot"
        manager.access_point_configuration.password = "ABCDEFGHIJKLMNOP"

        backend = ManualBackend()
        lease = backend.start(config)
        assert lease.backend is BackendId.MANUAL
        assert lease.ssid == "GuestHotspot"
        assert lease.ipv4 == "192.168.137.1"
        assert backend.status().state is State.RUNNING
        assert backend.probe().supported is True

    def test_no_hotspot_yet_gives_the_manual_steps(self, windows_env, runner, config):
        runner.add("netsh wlan show hostednetwork", stdout=cr.HOSTED_NETWORK_NOT_STARTED)
        backend = ManualBackend()
        with pytest.raises(HotspotError) as info:
            backend.start(config)
        error = info.value
        assert error.kind is ErrorKind.STATE_LOST
        assert len(error.manual_steps) >= 4
        assert "Mobile hotspot" in error.user_text()
        assert backend.status().state is State.ERROR

    def test_key_hidden_without_admin_is_an_elevation_request_not_a_silent_success(
        self, hotspot_running, runner, config
    ):
        runner.add("netsh wlan show profile", rc=1, stdout="", stderr="admin")
        from filehubnas.hotspot import winrt_imports as wr

        ns = wr.get_namespace()
        profile = ns.ConnectionProfile.get_connection_profiles_async().get()[0]
        manager = ns.NetworkOperatorTetheringManager.create_from_connection_profile(profile)
        manager.access_point_configuration.ssid = "GuestHotspot"  # password deliberately unset

        backend = ManualBackend()
        with pytest.raises(HotspotError) as info:
            backend.start(config)
        assert info.value.kind is ErrorKind.ELEVATION_REQUIRED
        assert "administrator" in info.value.message.lower()
        assert backend.status().state is State.DEGRADED

    def test_retype_path_accepts_the_password_the_user_read_off_the_phone(
        self, hotspot_running, runner, config
    ):
        """When Windows will not give the key up, the user types it once and we use it."""
        runner.add("netsh wlan show profile", rc=1, stdout="", stderr="admin")
        backend = ManualBackend(require_known_password=False)
        from filehubnas.hotspot import winrt_imports as wr

        ns = wr.get_namespace()
        profile = ns.ConnectionProfile.get_connection_profiles_async().get()[0]
        manager = ns.NetworkOperatorTetheringManager.create_from_connection_profile(profile)
        manager.access_point_configuration.ssid = "GuestHotspot"
        lease = backend.start(config)
        assert lease.passphrase == "ABCDEFGHJKLMNPQRST"  # fell back to the app's configured key

    def test_qr_payload_uses_what_windows_actually_uses(self, hotspot_running, runner, config):
        from filehubnas.hotspot import winrt_imports as wr

        ns = wr.get_namespace()
        profile = ns.ConnectionProfile.get_connection_profiles_async().get()[0]
        manager = ns.NetworkOperatorTetheringManager.create_from_connection_profile(profile)
        manager.access_point_configuration.ssid = "LAPTOP-9K2"
        manager.access_point_configuration.password = "REALKEY1234567"
        backend = ManualBackend()
        lease = backend.start(config)
        assert lease.wifi_qr_payload().startswith("WIFI:T:WPA2PSK;S:LAPTOP-9K2;P:REALKEY1234567;")


class TestOwnership:
    def test_stopping_does_not_turn_off_the_users_hotspot(self, hotspot_running, runner, config):
        from filehubnas.hotspot import winrt_imports as wr

        ns = wr.get_namespace()
        profile = ns.ConnectionProfile.get_connection_profiles_async().get()[0]
        manager = ns.NetworkOperatorTetheringManager.create_from_connection_profile(profile)
        manager.access_point_configuration.ssid = "GuestHotspot"
        manager.access_point_configuration.password = "ABCDEFGHIJKLMNOP"
        backend = ManualBackend()
        backend.start(config)
        adapters_before = len(hotspot_running.adapters)
        backend.stop()
        assert len(hotspot_running.adapters) == adapters_before
        assert hotspot_running.tethering_active is True, (
            "the app must not tear down a hotspot the user started in Settings"
        )
        assert any("stop" in call for call in runner.calls) is False

    def test_stop_is_idempotent(self, hotspot_running):
        backend = ManualBackend()
        backend.stop()
        backend.stop()
        assert backend.status().state is State.STOPPED

    def test_clients_come_from_arp(self, hotspot_running, runner):
        hotspot_running._lease = None
        backend = ManualBackend()
        from filehubnas.hotspot.contracts import Lease

        backend._lease = Lease(
            backend=BackendId.MANUAL,
            ssid="X",
            passphrase="ABCDEFGHJKLM",
            ipv4="192.168.137.1",
            prefix_len=24,
            dhcp=Dhcp.PROVIDED,
        )
        clients = backend.clients()
        assert {c.ipv4 for c in clients} == {"192.168.137.50", "192.168.137.51"}
        assert all(c.source.value == "arp" for c in clients)


class TestWaitPolicy:
    """observe() must not poll; start() must. Getting this backwards costs either latency or hits."""

    def test_observe_is_a_single_pass(self, hotspot_running, monkeypatch):
        calls = []

        def spy(hints, *, timeout=12.0, interval=0.4, port=None):
            calls.append(timeout)
            from filehubnas.hotspot import ipdetect

            return ipdetect.detect_with_retry(hints, timeout=timeout, interval=interval, port=port)

        monkeypatch.setattr("filehubnas.hotspot.manual.detect_with_retry", spy)
        backend = ManualBackend()
        started = __import__("time").monotonic()
        backend.observe()
        assert calls == [0.0], calls
        assert __import__("time").monotonic() - started < 1.0

    def test_start_still_waits_for_the_adapter_to_arrive(self, hotspot_running, monkeypatch, config):
        from filehubnas.hotspot import winrt_imports as wr

        calls = []
        monkeypatch.setattr(
            "filehubnas.hotspot.manual.detect_with_retry",
            lambda hints, *, timeout=12.0, interval=0.4, port=None: calls.append(timeout)
            or __import__("filehubnas.hotspot.ipdetect", fromlist=["x"]).detect_with_retry(
                hints, timeout=min(timeout, 0.6), interval=interval, port=port
            ),
        )

        ns = wr.get_namespace()
        profile = ns.ConnectionProfile.get_connection_profiles_async().get()[0]
        manager = ns.NetworkOperatorTetheringManager.create_from_connection_profile(profile)
        manager.access_point_configuration.ssid = "GuestHotspot"
        manager.access_point_configuration.password = "ABCDEFGHIJKLMNOP"

        backend = ManualBackend()
        backend.start(config)
        assert calls and calls[0] == backend._start_wait > 0, (
            "start() must give Windows time to publish the interface"
        )
        assert wr  # referenced so the fake stays installed for the read-back

    def test_no_hotspot_at_all_does_not_burn_the_wait(self, windows_env, runner, monkeypatch, config):
        """Nothing is switched on → fail fast; the manager still has other backends to try."""
        from fakes.commandrunner import HOSTED_NETWORK_NOT_STARTED
        from filehubnas.hotspot import winrt_imports as wr

        ns = wr.get_namespace()
        for profile in ns.ConnectionProfile.get_connection_profiles_async().get():
            ns.NetworkOperatorTetheringManager.create_from_connection_profile(
                profile
            ).access_point_configuration.ssid = ""
        runner.add("netsh wlan show hostednetwork", stdout=HOSTED_NETWORK_NOT_STARTED)
        calls = []
        monkeypatch.setattr(
            "filehubnas.hotspot.manual.detect_with_retry",
            lambda hints, *, timeout=12.0, interval=0.4, port=None: calls.append(timeout)
            or __import__("filehubnas.hotspot.ipdetect", fromlist=["x"]).detect_with_retry(
                hints, timeout=min(timeout, 0.2), interval=interval, port=port
            ),
        )
        started = __import__("time").monotonic()
        with pytest.raises(HotspotError):
            ManualBackend().start(config)
        assert calls == [0.0], calls
        assert __import__("time").monotonic() - started < 1.5
