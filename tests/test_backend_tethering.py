"""Backend 1 — ``NetworkOperatorTetheringManager`` (Windows Mobile hotspot)."""

from __future__ import annotations

import pytest

from filehubnas.hotspot.contracts import (
    BackendId,
    Config,
    Dhcp,
    ErrorKind,
    HotspotError,
    State,
)
from filehubnas.hotspot.tethering import TetheringBackend


@pytest.fixture
def config():
    return Config(ssid="FileHubNAS", passphrase="ABCDEFGHJKLMNPQRST", channel=None)


@pytest.fixture
def backend(windows_env):
    return TetheringBackend(ip_wait=1.0, ip_interval=0.05)


class TestProbe:
    def test_no_saved_profile_means_the_api_cannot_be_called_at_all(self, windows_env, backend):
        windows_env.profiles.clear()
        capability = backend.probe()
        assert capability.supported is False
        assert capability.backend is BackendId.TETHERING
        assert capability.failure_kind is ErrorKind.NO_CONNECTION_PROFILE
        assert "connection" in capability.reason.lower()

    def test_a_saved_profile_is_enough_even_with_no_internet(self, windows_env, backend):
        # The requirement is offline operation: "connected to a network" is not, but a
        # *profile* is. CONNECTED_NO_INTERNET must still be selectable.
        windows_env.add_wifi_profile("CafeNoWifi", status="connected_no_internet")
        assert backend.probe().supported is True

    def test_driver_saying_device_not_capable_is_reported_before_we_try(self, windows_env, backend):
        windows_env.add_wifi_profile()
        windows_env.tethering_capability = "device-not-capable"
        capability = backend.probe()
        assert capability.supported is False
        assert capability.failure_kind is ErrorKind.DEVICE_NOT_CAPABLE
        assert "cannot host" in capability.reason or "does not support" in capability.reason

    @pytest.mark.parametrize(
        "capability,kind",
        [
            ("disabled-by-operator", ErrorKind.DISABLED_BY_OPERATOR),
            ("operator-system-not-ready", ErrorKind.SYSTEM_NOT_READY),
            ("unsupported", ErrorKind.DEVICE_NOT_CAPABLE),
        ],
    )
    def test_every_capability_value_maps_to_a_distinct_error(self, windows_env, backend, capability, kind):
        windows_env.add_wifi_profile()
        windows_env.tethering_capability = capability
        assert backend.probe().failure_kind is kind

    def test_a_healthy_probe_advertises_dhcp_and_client_list(self, windows_env, backend):
        windows_env.add_wifi_profile("Homenet")
        capability = backend.probe()
        assert capability.supported and capability.provides_dhcp and capability.provides_client_list
        assert capability.detail["profile"] == "Homenet"

    def test_probe_survives_the_projection_being_absent(self, monkeypatch, backend):
        from filehubnas.hotspot import winrt_imports as wr

        monkeypatch.setattr(wr, "_import_all", lambda: ({}, ["no winrt"]))
        wr.set_namespace(None)
        capability = backend.probe()
        assert capability.supported is False
        assert capability.failure_kind is ErrorKind.API_UNAVAILABLE


class TestStart:
    def test_success_yields_a_verified_lease(self, windows_env, backend, config):
        windows_env.add_wifi_profile("Homenet")
        lease = backend.start(config)
        assert lease.ipv4 == "192.168.137.1"
        assert lease.dhcp is Dhcp.PROVIDED
        assert lease.backend is BackendId.TETHERING
        assert "local area connection" in lease.adapter_name.lower()
        assert lease.mac and lease.adapter_index
        assert lease.ssid == "FileHubNAS"
        assert lease.detected_via  # never empty: diagnostics must be able to say why

    def test_ssid_and_passphrase_are_written_before_start(self, windows_env, backend, config):
        windows_env.add_wifi_profile("Homenet")
        backend.start(config)
        applied = windows_env.wfd_advertisement
        assert applied["tethering_ssid"] == "FileHubNAS"
        assert applied["tethering_password"] == "ABCDEFGHJKLMNPQRST"

    def test_a_rejected_ssid_is_read_back_from_windows_not_trusted(self, windows_env, backend, config, monkeypatch):
        """Some drivers keep the SSID the user configured in Settings and ignore ours."""
        windows_env.add_wifi_profile("Homenet")
        original = TetheringBackend._write_configuration

        def stubborn(self, manager, cfg):
            original(self, manager, cfg)
            manager.access_point_configuration.ssid = "OLDCONFIGURED"

        monkeypatch.setattr(TetheringBackend, "_write_configuration", stubborn)
        lease = backend.start(config)
        assert lease.ssid == "OLDCONFIGURED"  # the QR must match reality, not our wish

    @pytest.mark.parametrize(
        "outcome,kind",
        [
            ("no_supported_network_connection", ErrorKind.NO_CONNECTION_PROFILE),
            ("radio_unavailable", ErrorKind.RADIO_OFF),
            ("device_not_capable", ErrorKind.DEVICE_NOT_CAPABLE),
            ("locked_by_operator", ErrorKind.DISABLED_BY_OPERATOR),
            ("OPERTION_IN_PROGRESS", ErrorKind.IN_PROGRESS),
            ("cancelled", ErrorKind.CANCELLED),
            ("failure", ErrorKind.UNKNOWN),
        ],
    )
    def test_operation_status_becomes_a_specific_actionable_error(
        self, windows_env, backend, config, outcome, kind
    ):
        windows_env.add_wifi_profile("Homenet")
        windows_env.tethering_outcome = outcome
        with pytest.raises(HotspotError) as info:
            backend.start(config)
        error = info.value
        assert error.kind is kind
        assert error.backend is BackendId.TETHERING
        assert error.manual_steps, "every failure must carry the manual hotspot steps"
        assert error.hint
        assert backend.status().state is State.ERROR

    def test_modem_control_response_is_surfaced(self, windows_env, backend, config):
        windows_env.add_wifi_profile("LTE")
        windows_env.tethering_outcome = "failure"
        windows_env.control_response = '+CME ERROR: 100'
        with pytest.raises(HotspotError) as info:
            backend.start(config)
        assert "+CME ERROR: 100" in info.value.message

    def test_already_started_is_adopted_and_not_torn_down_on_stop(
        self, windows_env, backend, config
    ):
        """If Windows or another app owns the hotspot, leaving must not kill their session."""
        windows_env.add_wifi_profile("Homenet")
        windows_env.tethering_outcome = "already_started"
        windows_env.tethering_active = True
        windows_env.add_adapter(
            friendly_name="Local Area Connection* 9",
            description="Microsoft Wi-Fi Direct Virtual Adapter",
            ipv4="192.168.137.1",
            gateway=None,
            dns=(),
        )
        lease = backend.start(config, allow_existing=True)
        assert lease.ipv4 == "192.168.137.1"
        adapter_count = len(windows_env.adapters)
        backend.stop()
        assert len(windows_env.adapters) == adapter_count, "we stopped a hotspot we did not own"
        assert windows_env.tethering_active is True

    def test_already_started_can_still_be_a_hard_error(self, windows_env, backend, config):
        windows_env.add_wifi_profile("Homenet")
        windows_env.tethering_outcome = "already_started"
        with pytest.raises(HotspotError) as info:
            backend.start(config, allow_existing=False)
        assert info.value.kind is ErrorKind.ALREADY_STARTED

    def test_a_hung_winrt_call_becomes_a_retryable_timeout(self, windows_env, backend, config):
        """Windows can leave ``StartTetheringOperation`` pending indefinitely on a busy radio.

        The backend must give up on schedule, *try* to stop what it started, and hand back a
        retryable, human-readable error — never block the GUI worker forever and never report
        success for a hotspot we cannot see.
        """
        windows_env.add_wifi_profile("Homenet")
        windows_env.tethering_start_delay = 1.0
        timed = Config(ssid="FileHubNAS", passphrase="ABCDEFGHJKLMNPQRST", start_timeout=0.1)
        with pytest.raises(HotspotError) as info:
            backend.start(timed)
        assert info.value.kind is ErrorKind.TIMEOUT
        assert info.value.retryable is True
        assert info.value.manual_steps
        assert backend.status().state is State.ERROR
        assert windows_env.tethering_active is False, "a half-started hotspot must be cleaned up"

    def test_a_crashing_api_call_becomes_a_retryable_error(self, windows_env, backend, config):
        windows_env.add_wifi_profile("Homenet")
        windows_env.raise_on_start = PermissionError("access denied by policy")
        with pytest.raises(HotspotError) as info:
            backend.start(config)
        assert info.value.retryable is True
        assert "access denied" in info.value.message

    def test_start_is_idempotent_while_running(self, windows_env, backend, config):
        windows_env.add_wifi_profile("Homenet")
        first = backend.start(config)
        assert backend.start(config) is first

    def test_no_interface_appearing_degrades_instead_of_lying(self, windows_env, backend, config):
        windows_env.add_wifi_profile("Homenet")
        windows_env.tethering_creates_adapter = False
        lease = backend.start(config)
        assert lease.ipv4 is None
        assert backend.status().state is State.DEGRADED
        assert "no address" in backend.status().message.lower()


class TestStop:
    def test_stop_removes_the_interface_and_is_idempotent(self, windows_env, backend, config):
        windows_env.add_wifi_profile("Homenet")
        backend.start(config)
        assert any("137.1" in (a.get("ipv4") or "") for a in windows_env.adapters)
        backend.stop()
        assert backend.status().state is State.STOPPED
        assert backend.lease is None
        backend.stop()  # must not raise
        backend.stop()

    def test_a_failing_stop_is_logged_not_raised(self, windows_env, backend, config, caplog):
        windows_env.add_wifi_profile("Homenet")
        backend.start(config)
        windows_env.tethering_stop_error = OSError("device busy")
        with caplog.at_level("WARNING"):
            backend.stop()
        assert backend.status().state is State.STOPPED
        assert "did not confirm" in caplog.text


class TestClients:
    def test_clients_come_from_the_api_and_are_annotated_from_arp(
        self, windows_env, backend, config, runner
    ):
        from fakes.commandrunner import ARPA
        from fakes.scenario import FakeClient

        runner.add("arp -a", stdout=ARPA)

        windows_env.add_wifi_profile("Homenet")
        backend.start(config)
        windows_env.clients = [
            FakeClient("a4-5e-60-11-22-33", "Pixel 7"),
            FakeClient("f0-18-98-44-55-66", "Sarah's iPhone"),
        ]
        clients = backend.clients()
        assert {c.hostname for c in clients} == {"Pixel 7", "Sarah's iPhone"}
        assert all(c.mac.count(":") == 5 for c in clients)
        assert all(c.source.value == "tethering-api" for c in clients)
        by_mac = {c.mac: c for c in clients}
        assert by_mac["A4:5E:60:11:22:33"].ipv4 == "192.168.137.50"  # matched through ARP

    def test_client_lookup_failure_is_not_fatal(self, windows_env, backend, config):
        windows_env.add_wifi_profile("Homenet")
        backend.start(config)
        backend._manager.get_tethering_clients_async = lambda: (_ for _ in ()).throw(
            OSError("nope")
        )
        assert backend.clients() == []
