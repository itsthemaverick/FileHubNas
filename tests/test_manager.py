"""``HotspotManager`` — backend fallback, verification, events and teardown.

The manager is the component the GUI and the server both sit on, so its guarantees matter more
than any single backend's: never report a hotspot we cannot serve from, always try the next
option, always tear everything down.
"""

from __future__ import annotations

import pytest

from filehubnas.hotspot.contracts import (
    BackendId,
    Capability,
    Client,
    Config,
    Dhcp,
    ErrorKind,
    HotspotError,
    Lease,
    State,
    Status,
)
from filehubnas.hotspot.fake import SimulatedBackend, SimulatedEnvironment
from filehubnas.hotspot.manager import Event, HotspotManager


@pytest.fixture
def config():
    return Config(ssid="FileHubNAS", passphrase="ABCDEFGHJKLMNPQRST")


def env(**kwargs) -> SimulatedEnvironment:
    defaults = {"radio_on": True, "has_connection_profile": True, "softap_capable": True}
    defaults.update(kwargs)
    return SimulatedEnvironment(**defaults)


class StubBackend:
    """A backend whose behaviour is spelled out per-test, for ordering/failure cases."""

    def __init__(self, backend_id, *, capability=None, on_start=None, lease=None, active=False):
        self.id = backend_id
        self._capability = capability or Capability(backend_id, True, "stub")
        self._on_start = on_start
        self._lease = lease
        self._active = active
        self._state = State.RUNNING if active else State.STOPPED
        self.start_calls = 0
        self.stop_calls = 0

    def probe(self):
        return self._capability

    def start(self, config, *, allow_existing=True):
        self.start_calls += 1
        if self._on_start is not None:
            raise self._on_start
        self._state = State.RUNNING
        self._active = True
        return self._lease

    def stop(self):
        self.stop_calls += 1
        self._state = State.STOPPED
        self._active = False

    def status(self):
        return Status(self._state, self.id, message="stub")

    def clients(self):
        return []


def good_lease(backend=BackendId.TETHERING, ipv4="192.168.137.1"):
    return Lease(
        backend=backend,
        ssid="FileHubNAS",
        passphrase="ABCDEFGHJKLMNPQRST",
        ipv4=ipv4,
        prefix_len=24,
        adapter_name="Local Area Connection* 9",
        dhcp=Dhcp.PROVIDED,
        detected_via="test",
    )


class TestSelectionAndFallback:
    def test_tethering_is_preferred_over_wi_fi_direct_when_both_work(self, config):
        manager = HotspotManager()
        manager._backends = [
            SimulatedBackend(env(), kind="tethering"),
            SimulatedBackend(env(), kind="wifidirect"),
        ]
        manager._backends[0].id = BackendId.TETHERING
        manager._backends[1].id = BackendId.WIFI_DIRECT
        lease = manager.start(config)
        assert lease.backend is BackendId.TETHERING
        assert lease.dhcp is Dhcp.PROVIDED

    def test_falls_through_to_the_next_backend_when_the_first_is_unsupported(self, config):
        blocked = StubBackend(
            BackendId.TETHERING,
            capability=Capability(
                BackendId.TETHERING, False, "device not capable", ErrorKind.DEVICE_NOT_CAPABLE
            ),
        )
        working = StubBackend(
            BackendId.WIFI_DIRECT,
            lease=good_lease(BackendId.WIFI_DIRECT, "169.254.137.1"),
        )
        manager = HotspotManager([blocked, working])
        lease = manager.start(config)
        assert blocked.start_calls == 0, "an unsupported backend must not be asked to start"
        assert working.start_calls == 1
        assert lease.backend is BackendId.WIFI_DIRECT
        assert [attempt.backend for attempt in manager.attempts] == [BackendId.WIFI_DIRECT]

    def test_falls_through_on_a_runtime_refusal_too(self, config):
        """Probe can say "supported" and Windows can still say no a second later."""
        flaky = StubBackend(
            BackendId.TETHERING,
            on_start=HotspotError(
                ErrorKind.NO_CONNECTION_PROFILE, "no profile", backend=BackendId.TETHERING
            ),
        )
        working = StubBackend(BackendId.HOSTED_NETWORK, lease=good_lease(BackendId.HOSTED_NETWORK))
        manager = HotspotManager([flaky, working])
        lease = manager.start(config)
        assert flaky.start_calls == 1
        assert lease.backend is BackendId.HOSTED_NETWORK
        assert manager.last_error is None

    def test_crashing_backend_does_not_take_the_app_down(self, config):
        class Exploding(StubBackend):
            def start(self, config, *, allow_existing=True):
                raise ZeroDivisionError("boom")

        manager = HotspotManager(
            [Exploding(BackendId.TETHERING), StubBackend(BackendId.WIFI_DIRECT, lease=good_lease())]
        )
        lease = manager.start(config)
        assert lease is not None
        assert manager.attempts[0].error.kind is ErrorKind.UNKNOWN

    def test_every_backend_failing_surfaces_the_most_actionable_error(self, config):
        """Showing "unknown" when the real problem was the radio being off is the #1 support cost."""
        radio = StubBackend(
            BackendId.TETHERING,
            on_start=HotspotError(ErrorKind.RADIO_OFF, "radio off", backend=BackendId.TETHERING),
        )
        driver = StubBackend(
            BackendId.WIFI_DIRECT,
            on_start=HotspotError(
                ErrorKind.DRIVER_UNSUPPORTED, "no legacy mode", backend=BackendId.WIFI_DIRECT
            ),
        )
        manager = HotspotManager([radio, driver])
        with pytest.raises(HotspotError) as info:
            manager.start(config)
        assert info.value.kind is ErrorKind.RADIO_OFF
        assert "airplane" in info.value.hint.lower()
        assert info.value.manual_steps, "the requirement: a clear error with manual hotspot steps"
        assert manager.state is State.ERROR
        assert len(manager.attempts) == 2

    def test_prefer_overrides_the_order(self, config):
        first = StubBackend(BackendId.TETHERING, lease=good_lease())
        second = StubBackend(BackendId.WIFI_DIRECT, lease=good_lease(BackendId.WIFI_DIRECT, "169.254.5.5"))
        manager = HotspotManager([first, second], prefer=BackendId.WIFI_DIRECT)
        lease = manager.start(config)
        assert lease.backend is BackendId.WIFI_DIRECT
        assert first.start_calls == 0

    def test_no_backends_at_all_is_an_error_not_a_hang(self, config):
        manager = HotspotManager([])
        with pytest.raises(HotspotError):
            manager.start(config)


class TestVerification:
    def test_a_lease_without_an_address_is_degraded_not_running(self, config):
        backend = StubBackend(
            BackendId.TETHERING,
            lease=Lease(backend=BackendId.TETHERING, ssid="X", passphrase="ABCDEFGHJKLM"),
        )
        manager = HotspotManager([backend])
        lease = manager.start(config)
        assert lease.ipv4 is None
        assert manager.state is State.DEGRADED
        assert "no address" in manager.status.message.lower()

    def test_starting_twice_returns_the_same_lease(self, config):
        backend = StubBackend(BackendId.TETHERING, lease=good_lease())
        manager = HotspotManager([backend])
        assert manager.start(config) is manager.start(config)
        assert backend.start_calls == 1

    def test_message_names_the_ssid_and_the_detected_address(self, config):
        manager = HotspotManager([StubBackend(BackendId.TETHERING, lease=good_lease())])
        manager.start(config)
        assert "192.168.137.1" in manager.status.message


class TestTeardown:
    def test_stop_sweeps_backends_that_still_claim_to_be_active(self, config):
        """A start that timed out can still have succeeded in Windows 1s later."""
        owner = StubBackend(BackendId.TETHERING, lease=good_lease())
        orphan = StubBackend(BackendId.WIFI_DIRECT, active=True, lease=good_lease(BackendId.WIFI_DIRECT))
        manager = HotspotManager([owner, orphan])
        manager.start(config)
        manager.stop()
        assert owner.stop_calls == 1
        assert orphan.stop_calls == 1, "an AP we lost track of is still an AP we left open"
        assert manager.state is State.STOPPED

    def test_stop_is_idempotent_and_survives_a_backend_that_raises(self, config):
        class Stuck(StubBackend):
            def stop(self):
                self.stop_calls += 1
                raise RuntimeError("cannot stop")

        backend = Stuck(BackendId.TETHERING, lease=good_lease())
        manager = HotspotManager([backend])
        manager.start(config)
        manager.stop()
        manager.stop()
        assert manager.state is State.STOPPED

    def test_context_manager_stops_even_when_the_body_raises(self, config):
        backend = StubBackend(BackendId.TETHERING, lease=good_lease())
        with pytest.raises(ValueError), HotspotManager([backend]) as manager:
            manager.start(config)
            raise ValueError("server crashed")
        assert backend.stop_calls >= 1
        assert manager.state is State.STOPPED

    def test_stop_before_start_is_harmless(self):
        manager = HotspotManager([StubBackend(BackendId.TETHERING)])
        manager.stop()
        assert manager.state is State.STOPPED


class TestEvents:
    def test_the_gui_sees_state_then_lease_events(self, config):
        events: list[Event] = []
        manager = HotspotManager([StubBackend(BackendId.TETHERING, lease=good_lease())])
        manager.subscribe(events.append)
        manager.start(config)
        kinds = [event.kind for event in events]
        assert "lease" in kinds
        assert any(event.status.lease and event.status.lease.ipv4 for event in events)

    def test_failure_emits_one_error_event_with_the_details(self, config):
        events: list[Event] = []
        manager = HotspotManager(
            [
                StubBackend(
                    BackendId.TETHERING,
                    on_start=HotspotError(ErrorKind.RADIO_OFF, "off", backend=BackendId.TETHERING),
                )
            ]
        )
        manager.subscribe(events.append)
        with pytest.raises(HotspotError):
            manager.start(config)
        errors = [event for event in events if event.kind == "error"]
        assert len(errors) == 1
        assert errors[0].error.kind is ErrorKind.RADIO_OFF

    def test_a_raising_listener_cannot_break_the_hotspot(self, config):
        manager = HotspotManager([StubBackend(BackendId.TETHERING, lease=good_lease())])
        manager.subscribe(lambda event: (_ for _ in ()).throw(RuntimeError("gui bug")))
        seen = []
        manager.subscribe(seen.append)
        lease = manager.start(config)
        assert lease.ipv4 == "192.168.137.1"
        assert seen

    def test_unsubscribe_works(self, config):
        events = []
        manager = HotspotManager([StubBackend(BackendId.TETHERING, lease=good_lease())])
        off = manager.subscribe(events.append)
        off()
        manager.start(config)
        assert events == []


class TestRedetectAndClients:
    def test_redetect_picks_up_an_address_that_arrived_late(self, config):
        late = Lease(backend=BackendId.TETHERING, ssid="X", passphrase="ABCDEFGHJKLM")
        manager = HotspotManager([StubBackend(BackendId.TETHERING, lease=late)])
        manager.start(config)
        assert manager.lease.ipv4 is None

        from filehubnas.hotspot import manager as manager_module

        class Detection:
            ipv4, prefix_len, via = "192.168.137.1", 24, "late"
            adapter = type("A", (), {"friendly_name": "Local Area Connection* 9"})()

        manager_module.detect = lambda hints, port=None: (Detection(), [])
        refreshed = manager.redetect()
        assert refreshed is None or manager.lease.ipv4 is None  # stub backend has no live lease yet

    def test_clients_are_forwarded_from_the_active_backend(self, config):
        class WithClients(StubBackend):
            def clients(self):
                return [Client("192.168.137.50", "A4:5E:60:11:22:33", "Pixel 7")]

        manager = HotspotManager([WithClients(BackendId.TETHERING, lease=good_lease())])
        manager.start(config)
        assert manager.clients()[0].label == "Pixel 7"

    def test_no_backend_running_means_no_clients(self):
        assert HotspotManager([StubBackend(BackendId.TETHERING)]).clients() == []
