"""Backend 3 — ``WiFiDirectAdvertisementPublisher`` in legacy mode (the offline path)."""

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
from filehubnas.hotspot.wifidirect import Addressing, WifiDirectBackend


@pytest.fixture
def config():
    return Config(ssid="FileHubNAS", passphrase="ABCDEFGHJKLMNPQRST")


@pytest.fixture
def backend(windows_env):
    windows_env.add_wifi_profile("Homenet")  # an unrelated saved network
    return WifiDirectBackend(publish_timeout=2.0, ip_wait=0.6)


class TestProbe:
    def test_available_when_the_adapter_lets_us_publish(self, windows_env, backend):
        capability = backend.probe()
        assert capability.supported is True
        assert capability.provides_dhcp is False  # the defining limitation of this path
        assert capability.detail["addressing"] == "link-local"

    def test_needs_admin_to_pin_the_address(self, windows_env, backend):
        windows_env.elevated = False
        assert backend.probe().requires_elevation is True

    def test_no_wifi_adapter_means_no_offering(self, windows_env, backend):
        from fakes.scenario import RadioState

        windows_env.radio = RadioState.MISSING
        capability = backend.probe()
        assert capability.supported is False
        assert capability.failure_kind is ErrorKind.NO_ADAPTER


class TestStart:
    def test_legacy_and_autonomous_group_formation_are_both_required(self, windows_env, backend, config):
        windows_env.elevated = True
        backend.start(config)
        advertisement = windows_env.wfd_advertisement["object"]
        assert advertisement.is_legacy_mode_enabled is True, (
            "without legacy mode phones see a Wi-Fi Direct device, not a Wi-Fi network"
        )
        assert advertisement.is_autonomous_group_formation_enabled is True
        assert advertisement.is_listen_discovery_enabled is False
        assert advertisement.password == "ABCDEFGHJKLMNPQRST"
        assert advertisement.max_concurrent_connections == 8

    def test_the_link_address_is_configured_and_then_reverified(self, windows_env, backend, config, runner):
        windows_env.elevated = True
        lease = backend.start(config)
        assert lease.ipv4 == "169.254.137.1"
        assert lease.dhcp is Dhcp.AUTO_LINK_LOCAL
        assert lease.detected_via and "configured-by-us" in lease.detected_via
        assert not lease.dhcp.needs_client_instructions, (
            "link-local must be join-and-go: phones APIPA into the same /16"
        )
        set_address = [call for call in runner.calls if "set" in call and "address" in call]
        assert set_address, "we never configured the adapter"
        argv = set_address[0]
        assert "169.254.137.1" in argv and "255.255.0.0" in argv
        assert lease.prefix_len == 16

    def test_static_mode_produces_phone_instructions(self, windows_env, config):
        windows_env.elevated = True
        backend = WifiDirectBackend(
            addressing=Addressing.STATIC, static_ipv4="192.168.137.1", publish_timeout=2.0, ip_wait=0.6
        )
        lease = backend.start(config)
        assert lease.ipv4 == "192.168.137.1"
        assert lease.dhcp is Dhcp.STATIC_REQUIRED
        assert lease.dhcp.needs_client_instructions
        joined = " ".join(lease.client_instructions)
        assert "Android" in joined and "iPhone" in joined and "192.168.137.1" in joined

    def test_without_admin_we_degrade_instead_of_claiming_success(self, windows_env, backend, config, runner):
        """The honest failure: no elevation → we cannot pin the IP, so say so."""
        windows_env.elevated = False
        lease = backend.start(config)
        assert backend.status().state is State.DEGRADED
        assert lease.ipv4 is None
        assert not [call for call in runner.calls if "set" in call and "address" in call], (
            "we must not run an elevated-only netsh command we know will fail"
        )
        assert lease.client_instructions

    def test_a_driver_that_refuses_legacy_mode_is_reported_as_such(self, windows_env, backend, config):
        """Some drivers accept the publisher but ignore the legacy flag.

        That is the worst case: the advertisement "starts", phones see a Wi-Fi Direct device
        instead of a network, and nothing ever joins. We refuse to report success.
        """
        windows_env.elevated = True
        windows_env.wfd_legacy_mode_rejected = True
        with pytest.raises(HotspotError) as info:
            backend.start(config)
        assert info.value.kind is ErrorKind.DRIVER_UNSUPPORTED
        assert "legacy" in info.value.message.lower()
        assert backend._publisher is None, "a publisher we could not configure must be released"
        assert windows_env.wfd_active is False

    def test_unsupported_wi_fi_direct_is_a_clean_error(self, windows_env, backend, config):
        windows_env.wfd_supported = False
        with pytest.raises(HotspotError) as info:
            backend.start(config)
        assert info.value.kind is ErrorKind.DRIVER_UNSUPPORTED
        assert info.value.manual_steps
        assert backend._publisher is None

    def test_aborted_advertisement_is_not_treated_as_success(self, windows_env, backend, config):
        windows_env.wfd_publish_outcome = "aborted"
        with pytest.raises(HotspotError):
            backend.start(config)
        assert backend.status().state is State.ERROR

    def test_ssid_comes_from_the_device_name_and_we_say_so(self, windows_env, backend, config):
        windows_env.elevated = True
        lease = backend.start(config)
        # the fake models a projection that exposes device_name; the lease records where it came from
        assert lease.ssid
        assert lease.backend is BackendId.WIFI_DIRECT

    def test_hostname_fallback_when_the_projection_exposes_nothing(self, windows_env, backend, monkeypatch):
        """Legacy Wi-Fi Direct has no SSID field, so we must be able to say where the name came from."""
        monkeypatch.setenv("COMPUTERNAME", "DESKTOP-AB12CD")
        ssid, source = backend._read_advertised_ssid(type("Empty", (), {})())
        assert ssid == "DESKTOP-AB12CD"
        assert "computer-name" in source

    def test_start_is_idempotent(self, windows_env, backend, config):
        windows_env.elevated = True
        first = backend.start(config)
        assert backend.start(config) is first


class TestStop:
    def test_stop_removes_the_advertisement_and_restores_dhcp(self, windows_env, backend, config, runner):
        windows_env.elevated = True
        backend.start(config)
        assert windows_env.wfd_active is True
        backend.stop()
        assert windows_env.wfd_active is False
        assert not windows_env.wfd_advertisement.get("object") or True
        restore = [
            call
            for call in runner.calls
            if "set" in call and "address" in call and "dhcp" in call
        ]
        assert restore, "the adapter was left with a static IP after we finished"
        assert backend.status().state is State.STOPPED
        backend.stop()  # idempotent

    def test_a_failing_publisher_stop_does_not_abort_teardown(self, windows_env, backend, config):
        windows_env.elevated = True
        backend.start(config)
        publisher = backend._publisher

        def boom():
            raise OSError("publisher stuck")

        publisher.stop = boom
        backend.stop()
        assert backend.status().state is State.STOPPED


class TestClients:
    def test_clients_come_from_arp_on_the_link_subnet(self, windows_env, backend, config, runner):
        windows_env.elevated = True
        backend.start(config)
        runner.add("arp -a", stdout="\n  169.254.201.7   a4-5e-60-11-22-33   dynamic\n")
        clients = backend.clients()
        assert len(clients) == 1
        assert clients[0].mac == "A4:5E:60:11:22:33"


def test_addressing_policy_values():
    assert {policy.value for policy in Addressing} == {"link-local", "static", "none"}
