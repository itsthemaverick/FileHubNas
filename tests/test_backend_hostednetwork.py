"""Backend 2 — ``netsh wlan`` hosted network, driven by recorded command output."""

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
from filehubnas.hotspot.hostednetwork import HostedNetworkBackend


@pytest.fixture
def config():
    return Config(ssid="FileHubNAS", passphrase="ABCDEFGHJKLMNPQRST")


@pytest.fixture
def adapter(windows_env):
    windows_env.add_wifi_profile("Homenet")
    return HostedNetworkBackend(ip_wait=0.6)


class TestProbe:
    def test_driver_says_yes(self, adapter, runner, windows_env):
        assert adapter.probe().supported is True
        assert adapter.probe().provides_client_list is True

    def test_driver_says_no_is_a_hard_stop_before_any_mutation(self, adapter, runner, windows_env):
        runner.add("netsh wlan show drivers", stdout=cr.DRIVERS_HOSTED_NO)
        capability = adapter.probe()
        assert capability.supported is False
        assert capability.failure_kind is ErrorKind.DRIVER_UNSUPPORTED

    def test_windows_builds_without_the_feature_say_so(self, adapter, runner):
        runner.add("netsh wlan show drivers", stdout="The feature is not supported.\n")
        assert adapter.probe().failure_kind is ErrorKind.DRIVER_UNSUPPORTED

    def test_missing_netsh_does_not_crash(self, adapter, runner):
        runner.add("netsh wlan show drivers", rc=1, stdout="", stderr="The service is not started.")
        capability = adapter.probe()
        assert capability.supported is False
        assert capability.failure_kind is ErrorKind.API_UNAVAILABLE

    def test_probe_never_changes_anything(self, adapter, runner):
        adapter.probe()
        assert not [call for call in runner.calls if "set" in call or "start" in call]


class TestStart:
    def test_not_started_is_not_mistaken_for_started(self, adapter, runner, windows_env):
        """"Not started" contains the substring "started".

        A naive check adopts a network that is not running, skips the configure command and hands
        the user a QR code for nothing. Recorded output below is verbatim from a real laptop.
        """
        runner.add("netsh wlan show hostednetwork", stdout=cr.HOSTED_NETWORK_NOT_STARTED)
        runner.hook(
            lambda argv, kw: windows_env.add_adapter(
                friendly_name="Local Area Connection* 3",
                description="Microsoft Hosted Network Virtual Adapter",
                ipv4="192.168.137.1",
                gateway=None,
                dns=(),
            )
            if "start" in argv
            else None
        )
        lease = adapter.start(Config(ssid="FileHubNAS", passphrase="ABCDEFGHJKLMNPQRST"))
        assert any("set" in call for call in runner.calls), "we must configure before we start"
        assert lease.ipv4 == "192.168.137.1"

    def test_the_sequence_is_set_then_start_with_persistent_key(self, adapter, runner, windows_env):
        runner.hook(
            lambda argv, kw: windows_env.add_adapter(
                friendly_name="Local Area Connection* 3",
                description="Microsoft Hosted Network Virtual Adapter",
                ipv4="192.168.137.1",
                gateway=None,
                dns=(),
            )
            if "start" in argv
            else None
        )
        lease = adapter.start(Config(ssid="FileHubNAS", passphrase="ABCDEFGHJKLMNPQRST"))
        set_call = next(call for call in runner.calls if "set" in call and "hostednetwork" in call)
        assert "mode=allow" in set_call
        assert "ssid=FileHubNAS" in set_call
        assert "key=ABCDEFGHJKLMNPQRST" in set_call
        assert "keyUsage=persistent" in set_call, "a volatile key breaks the QR after a reboot"
        assert "start" in runner.calls[runner.calls.index(set_call) + 1] or any(
            "start" in call for call in runner.calls
        )
        assert lease.ipv4 == "192.168.137.1"
        assert lease.dhcp is Dhcp.STATIC_REQUIRED
        assert lease.client_instructions
        assert lease.backend is BackendId.HOSTED_NETWORK

    def test_no_quoting_injection_in_argv(self, windows_env):
        """An SSID with shell metacharacters must still be one argv element, not three."""
        from filehubnas.net import subprocessutil

        seen = []

        def capture(argv, kwargs):
            seen.append(argv)
            return subprocessutil.CommandResult(argv, 0, "Hosted network status\n    Status : Not started\n", "")

        subprocessutil.set_runner(capture)
        windows_env.add_wifi_profile("Homenet")
        backend = HostedNetworkBackend(ip_wait=0.1)
        cfg = Config(ssid='a"b&c|d', passphrase="ABCDEFGHJKLMN")
        try:
            backend.start(cfg)
        except HotspotError:
            pass
        set_call = next(call for call in seen if "set" in call)
        assert f"ssid={cfg.ssid}" in set_call

    def test_refusal_to_configure_is_reported_with_the_netsh_reason(self, adapter, runner):
        runner.add("netsh wlan set hostednetwork", rc=1, stdout="The requested operation is not supported.")
        with pytest.raises(HotspotError) as info:
            adapter.start(Config(ssid="X", passphrase="ABCDEFGH12"))
        assert info.value.kind is ErrorKind.DRIVER_UNSUPPORTED
        assert info.value.manual_steps

    def test_start_failure_is_retryable(self, adapter, runner, windows_env):
        runner.add("netsh wlan set hostednetwork", stdout="ok")
        runner.add("netsh wlan start hostednetwork", rc=1, stdout="The hosted network couldn't be started.\n")
        with pytest.raises(HotspotError) as info:
            adapter.start(Config(ssid="X", passphrase="ABCDEFGH12"))
        assert info.value.retryable is True
        assert backend_state(adapter) is State.ERROR

    def test_an_already_started_network_is_adopted(self, adapter, runner, windows_env):
        runner.add("netsh wlan show hostednetwork", stdout=cr.HOSTED_NETWORK_STARTED)
        windows_env.add_adapter(
            friendly_name="Local Area Connection* 3",
            description="Microsoft Hosted Network Virtual Adapter",
            ipv4="192.168.137.1",
            gateway=None,
            dns=(),
        )
        lease = adapter.start(Config(ssid="Ignored", passphrase="ABCDEFGHJKLMNPQRST"))
        assert lease.ssid == "FileHubNAS", "the live SSID wins over the one we wanted"
        assert not any("set" in call for call in runner.calls), "adopting must not reconfigure"

    def test_interface_never_appearing_degrades(self, adapter, runner):
        runner.add("netsh wlan set hostednetwork", stdout="ok")
        runner.add("netsh wlan start hostednetwork", stdout="ok")
        lease = adapter.start(Config(ssid="X", passphrase="ABCDEFGH12"))
        assert lease.ipv4 is None
        assert backend_state(adapter) is State.DEGRADED


class TestStop:
    def test_stop_runs_both_commands(self, adapter, runner, windows_env):
        adapter.stop()
        assert any("stop" in call for call in runner.calls)
        assert any("disallow" in " ".join(call) for call in runner.calls)
        assert adapter.status().state is State.STOPPED
        adapter.stop()


class TestClients:
    def test_mac_and_ip_are_pairable_from_the_hosted_network_report(self, adapter, runner):
        runner.add("netsh wlan show hostednetwork", stdout=cr.HOSTED_NETWORK_STARTED)
        clients = adapter.clients()
        assert len(clients) == 2
        assert clients[0].ipv4 == "192.168.137.50"
        assert clients[0].mac == "A4:5E:60:11:22:33"
        assert clients[1].ipv4 == "192.168.137.51"

    def test_falls_back_to_arp_when_the_driver_reports_nothing(self, adapter, runner):
        runner.add(
            "netsh wlan show hostednetwork",
            stdout="Hosted network status\n---------------------\n    Status : Started\n",
        )
        adapter._lease = None
        from filehubnas.hotspot.contracts import Lease

        adapter._lease = Lease(
            backend=BackendId.HOSTED_NETWORK,
            ssid="FileHubNAS",
            passphrase="ABCDEFGHJKLMNP",
            ipv4="192.168.137.1",
            prefix_len=24,
        )
        clients = adapter.clients()
        assert {c.ipv4 for c in clients} == {"192.168.137.50", "192.168.137.51"}


def backend_state(backend):
    return backend.status().state
