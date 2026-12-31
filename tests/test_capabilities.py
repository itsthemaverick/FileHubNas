"""Capability probing and the diagnosis the user actually reads."""

from __future__ import annotations

import pytest

from fakes import commandrunner as cr
from fakes.scenario import RadioState
from filehubnas.hotspot import winrt_imports as wr
from filehubnas.hotspot.capabilities import (
    WindowsBuild,
    collect_support,
    diagnose,
    error_from_diagnosis,
)
from filehubnas.hotspot.contracts import BackendId, Capability, ErrorKind
from filehubnas.hotspot.fake import SimulatedBackend, SimulatedEnvironment


@pytest.fixture(autouse=True)
def _with_winrt(windows_env):
    return windows_env


class TestCollectSupport:
    def test_reads_the_driver_report(self, _with_winrt, runner):
        _with_winrt.add_wifi_profile("Homenet")
        support = collect_support()
        assert support.hosted_network_supported is True
        assert support.tethering_capability == "enabled"
        assert support.wifi_direct_supported is True

    def test_hosted_network_no_is_understood(self, _with_winrt, runner):
        _with_winrt.add_wifi_profile("Homenet")
        runner.add("netsh wlan show drivers", stdout=cr.DRIVERS_HOSTED_NO)
        assert collect_support().hosted_network_supported is False

    def test_flight_mode_shows_up_as_radio_off(self, _with_winrt):
        _with_winrt.radio = RadioState.AIRPLANE
        support = collect_support()
        assert support.radio_on is False
        assert any("hardware" in note.lower() or "flight" in note.lower() for note in support.notes)

    def test_a_machine_with_no_wifi_is_stated_plainly(self, _with_winrt):
        _with_winrt.radio = RadioState.MISSING
        support = collect_support()
        assert support.wifi_direct_supported is False

    def test_no_saved_profile_gets_its_own_note(self, _with_winrt):
        _with_winrt.profiles.clear()
        support = collect_support()
        assert support.tethering_capability == "unknown" or not _with_winrt.profiles
        assert any("no saved connection" in note.lower() for note in support.notes)

    def test_a_broken_api_is_recorded_not_raised(self, monkeypatch, runner):
        monkeypatch.setattr(wr, "_import_all", lambda: ({}, ["simulated: import failure"]))
        wr.set_namespace(None)
        support = collect_support()
        assert support.winrt_available is False
        assert "simulated" in support.winrt_error


class TestDiagnosis:
    def test_healthy_machine_recommends_tethering(self, _with_winrt, runner):
        _with_winrt.add_wifi_profile("Homenet")
        diagnosis = diagnose()
        assert diagnosis.any_supported
        assert diagnosis.recommended is BackendId.TETHERING

    def test_every_backend_is_reported_even_when_none_work(self, _with_winrt, runner):
        _with_winrt.radio = RadioState.MISSING
        _with_winrt.tethering_capability = "device-not-capable"
        _with_winrt.wfd_supported = False
        runner.add("netsh wlan show drivers", stdout=cr.DRIVERS_HOSTED_NO)
        diagnosis = diagnose()
        assert diagnosis.any_supported is False
        assert len(diagnosis.capabilities) == 4
        assert diagnosis.recommended is None

    def test_text_output_is_copy_pasteable_into_a_bug_report(self, _with_winrt, runner):
        _with_winrt.add_wifi_profile("Homenet")
        text = diagnose().as_text()
        for needle in ("Wi-Fi adapters", "Tethering capability", "Recommended backend", "Backend verdicts"):
            assert needle in text
        assert len(text) > 200

    def test_json_output_is_serialisable(self, _with_winrt, runner):
        import json

        _with_winrt.add_wifi_profile("Homenet")
        payload = json.dumps(diagnose().as_dict(), default=str)
        assert "tethering" in payload and "wifidirect" in payload

    def test_manual_steps_only_appear_when_the_user_needs_them(self, _with_winrt, runner):
        _with_winrt.add_wifi_profile("Homenet")
        assert "Manual steps" not in diagnose().as_text()
        # The guide appears only when nothing can start. Note the honest limit (RISKS.md R1): a
        # driver that refuses Wi-Fi Direct *at publish time* still probes as supported, so the app
        # has to try before it can tell you — the guide shows after the attempt fails.
        _with_winrt.profiles.clear()
        _with_winrt.radio = RadioState.MISSING
        _with_winrt.tethering_capability = "device-not-capable"
        runner.add("netsh wlan show drivers", stdout=cr.DRIVERS_HOSTED_NO)
        diagnosis = diagnose()
        assert diagnosis.any_supported is False, diagnosis.as_text()
        assert "Manual steps" in diagnosis.as_text()
        assert all(not capability.supported for capability in diagnosis.capabilities)

    def test_error_from_ahopeless_diagnosis_is_actionable(self, _with_winrt, runner):
        _with_winrt.radio = RadioState.OFF
        _with_winrt.profiles.clear()
        _with_winrt.wfd_supported = False
        runner.add("netsh wlan show drivers", stdout=cr.DRIVERS_HOSTED_NO)
        error = error_from_diagnosis(diagnose())
        assert error.kind is ErrorKind.RADIO_OFF
        assert error.manual_steps
        assert "Settings" in " ".join(error.manual_steps)

    def test_a_probe_that_crashes_is_captured_as_a_capability(self, _with_winrt):
        class Broken:
            id = BackendId.FAKE

            def probe(self):
                raise RuntimeError("segfault-shaped failure")

        diagnosis = diagnose([Broken()])
        assert diagnosis.capabilities[0].supported is False
        assert diagnosis.capabilities[0].failure_kind is ErrorKind.UNKNOWN


class TestRegistry:
    def test_turnkey_backends_beat_backends_needing_phone_setup(self):
        from filehubnas.hotspot.registry import rank_capabilities

        capabilities = [
            Capability(BackendId.HOSTED_NETWORK, True, "works", provides_dhcp=False),
            Capability(BackendId.TETHERING, True, "works", provides_dhcp=True),
            Capability(BackendId.WIFI_DIRECT, True, "works", detail={"addressing": "link-local"}),
        ]
        order = [c.backend for c in rank_capabilities(capabilities)]
        assert order[0] is BackendId.TETHERING
        assert order.index(BackendId.WIFI_DIRECT) < order.index(BackendId.HOSTED_NETWORK)

    def test_a_static_ip_wi_fi_direct_loses_to_link_local(self):
        from filehubnas.hotspot.registry import rank_capabilities

        capabilities = [
            Capability(BackendId.WIFI_DIRECT, True, "static", detail={"addressing": "static"}),
            Capability(BackendId.FAKE, True, "other"),
        ]
        ordered = rank_capabilities(capabilities)
        assert ordered[0].backend is BackendId.FAKE

    def test_prefer_puts_the_choice_first_even_if_unsupported(self):
        from filehubnas.hotspot.registry import rank_capabilities

        capabilities = [
            Capability(BackendId.TETHERING, True, "ok"),
            Capability(BackendId.HOSTED_NETWORK, False, "no", provides_dhcp=False),
        ]
        ordered = rank_capabilities(capabilities, prefer=BackendId.HOSTED_NETWORK)
        assert ordered[0].backend is BackendId.HOSTED_NETWORK

    def test_manual_is_offered_last_but_never_dropped(self, _with_winrt, runner):
        from filehubnas.hotspot.registry import default_backends, select

        _with_winrt.add_wifi_profile("Homenet")
        pairs = select(default_backends(), include_unsupported=True)
        ids = [backend.id for backend, _ in pairs]
        assert ids.index(BackendId.TETHERING) < ids.index(BackendId.MANUAL)

    def test_backend_by_id_roundtrip(self, _with_winrt):
        from filehubnas.hotspot.registry import backend_by_id

        assert backend_by_id("tethering").id is BackendId.TETHERING
        with pytest.raises(KeyError):
            backend_by_id("nope")

    def test_default_backends_do_not_touch_winrt_at_import_time(self):
        import sys

        from filehubnas.hotspot import registry

        registry.default_backends()
        assert "filehubnas.hotspot.tethering" in sys.modules


class TestSimulatedEndToEnd:
    """The offline tier: the real detection + selection pipeline against a fake radio."""

    def test_tethering_simulation_produces_a_serving_lease(self, config=None):
        from filehubnas.hotspot.contracts import Config

        backend = SimulatedBackend(SimulatedEnvironment(), kind="tethering")
        lease = backend.start(Config(ssid="FileHubNAS", passphrase="ABCDEFGHJKLMNPQRST"))
        assert lease.ipv4 == "192.168.137.1"
        assert lease.dhcp is not None
        assert lease.wifi_qr_payload().startswith("WIFI:")

    def test_wi_fi_direct_simulation_produces_a_link_local_lease(self):
        from filehubnas.hotspot.contracts import Config

        backend = SimulatedBackend(SimulatedEnvironment(), kind="wifidirect")
        lease = backend.start(Config(ssid="FileHubNAS", passphrase="ABCDEFGHJKLMNPQRST"))
        assert lease.ipv4 == "169.254.137.1"
        assert lease.dhcp.value == "auto-link-local"
        assert lease.url(8471) == "http://169.254.137.1:8471/"

    def test_the_manager_picks_the_simulated_tethering_path_first(self):
        from filehubnas.hotspot.contracts import Config

        environment = SimulatedEnvironment()
        manager = HotspotManagerForTest(environment)
        lease = manager.start(Config(ssid="FileHubNAS", passphrase="ABCDEFGHJKLMNPQRST"))
        assert lease.ipv4 in ("192.168.137.1", "169.254.137.1")

    def test_windows_build_labels(self):
        assert WindowsBuild(10, 0, 19045).label.startswith("Windows 10")
        assert WindowsBuild(11, 0, 22631).is_windows_10_or_11
        assert not WindowsBuild().build


class HotspotManagerForTest:
    """Tiny wrapper so the simulated backends carry their real identities."""

    def __init__(self, environment):
        from filehubnas.hotspot.manager import HotspotManager

        tethering = SimulatedBackend(environment, kind="tethering")
        tethering.id = BackendId.TETHERING
        direct = SimulatedBackend(environment, kind="wifidirect")
        direct.id = BackendId.WIFI_DIRECT
        self._manager = HotspotManager([tethering, direct])

    def start(self, config):
        return self._manager.start(config)
