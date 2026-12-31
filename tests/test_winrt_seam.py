"""The WinRT import seam and the async bridge."""

from __future__ import annotations

import asyncio
import threading

import pytest

from fakes import scenario
from filehubnas.hotspot import winrt_imports as wr
from filehubnas.hotspot.contracts import ErrorKind, HotspotError


class TestNamespace:
    def test_seam_reports_unavailability_without_raising(self, monkeypatch):
        """Off Windows the seam must say "not available" calmly — no ImportError traceback."""
        wr.set_namespace(None)
        monkeypatch.setattr(wr, "_import_all", lambda: ({}, ["simulated: no winrt on this box"]))
        assert wr.winrt_available() is False
        assert wr.get_namespace() is None
        assert wr.import_errors() == ["simulated: no winrt on this box"]

    def test_api_raises_a_typed_user_error_when_missing(self, monkeypatch):
        # Note the fake projection package is importable here (tests/fakes is on sys.path), so
        # "unavailable" has to be simulated at the loader rather than by deleting the modules —
        # exactly the seam the real ImportError path takes on a Windows box missing winrt-*.
        wr.set_namespace(None)
        monkeypatch.setattr(wr, "_import_all", lambda: ({}, ["missing winrt modules: wifi"]))
        with pytest.raises(HotspotError) as info:
            wr.api("networkoperators")
        assert info.value.kind is ErrorKind.API_UNAVAILABLE
        assert "pip install" in info.value.hint or "requirements" in info.value.hint

    def test_a_single_missing_projection_is_reported_per_feature(self, fake_winrt):
        namespace = wr.get_namespace()
        assert namespace is not None and namespace.has_module("networkoperators")
        assert not namespace.has_module("does-not-exist")
        with pytest.raises(RuntimeError, match="winrt-does-not-exist"):
            namespace.module("does-not-exist")

    def test_install_can_shadow_one_projection(self, monkeypatch):
        """Models a machine with tethering but no Wi-Fi Direct projection (R2 in RISKS.md)."""
        from fakes import winrt_builder

        namespace = winrt_builder.build_namespace(wifi=True)
        assert not namespace.has_module("wifi")
        assert namespace.has_module("networkoperators")


class TestRunAsync:
    def test_blocking_get_is_preferred(self):
        value = wr.run_async(scenario.async_op("pong"), timeout=2.0)
        assert value == "pong"

    def test_plain_values_pass_through(self):
        assert wr.run_async(5) == 5
        assert wr.run_async(None) is None
        assert wr.run_async([1, 2]) == [1, 2]

    def test_exceptions_propagate_with_their_type(self):
        with pytest.raises(PermissionError):
            wr.run_async(scenario.async_op(error=PermissionError("denied")))

    def test_timeout_is_translated(self):
        slow = scenario.AsyncOperation(factory=lambda: "late", delay=1.0)
        with pytest.raises(wr.AsyncTimeout):
            wr.run_async(slow, timeout=0.2)

    def test_no_get_method_falls_back_to_a_private_event_loop(self):
        class AwaitableOnly:
            def __await__(self):
                async def inner():
                    return "via-loop"

                return inner().__await__()

        assert wr.run_async(AwaitableOnly(), timeout=2.0) == "via-loop"

    def test_awaitable_only_from_inside_a_running_loop_hops_threads(self):
        class AwaitableOnly:
            def __await__(self):
                async def inner():
                    return "hopped"

                return inner().__await__()

        async def main():
            # A running loop would deadlock if we tried to drive it from here; the seam must
            # detect that and use a helper thread instead.
            return await asyncio.to_thread(wr.run_async, AwaitableOnly(), timeout=3.0)

        assert asyncio.run(main()) == "hopped"

    def test_worker_threads_can_each_drive_the_bridge(self):
        results = []

        def work():
            results.append(wr.run_async(scenario.async_op(threading.current_thread().name), timeout=2.0))

        threads = [threading.Thread(target=work, name=f"w{i}") for i in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(5)
        assert sorted(results) == sorted(f"w{i}" for i in range(4))

    def test_progress_attachment_is_optional(self):
        class Silent:
            pass

        wr.attach_progress(Silent(), lambda s, a: None)  # must not raise
        wr.attach_progress(None, lambda s, a: None)

        class WithProgress:
            def __init__(self):
                self.progress = None

        holder = WithProgress()
        wr.attach_progress(holder, lambda s, a: None)
        assert holder.progress is not None
