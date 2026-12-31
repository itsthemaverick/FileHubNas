"""``HotspotManager`` — the lifecycle owner everything else talks to.

Contract the GUI and the server rely on:

* ``start()`` tries backends in registry order, and **only returns a lease it has verified**
  (an address that binds). "No exception" is never treated as success — that is how these apps
  end up showing a QR code that goes nowhere.
* ``stop()`` is idempotent and always runs, including on the way out of a crash, via the context
  manager. Leaving a hotspot running after quit is a security problem, not a leak.
* events go out through ``subscribe`` on the calling (worker) thread; the GUI bridges them to a
  Qt signal. No Qt import here, so this class is testable and reusable by the CLI.
* the address ``Watcher`` re-checks the lease; if the interface is renumbered underneath us we
  mark the lease ``DEGRADED``, re-detect, and re-publish rather than serving on a dead IP.
"""

from __future__ import annotations

import dataclasses
import logging
import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

from .contracts import (
    BackendId,
    Capability,
    Client,
    Config,
    ErrorKind,
    HotspotBackend,
    HotspotError,
    Lease,
    State,
    Status,
)
from .ipdetect import Hints, Watcher, detect, verify_for_serving
from .registry import default_backends, select

log = logging.getLogger("filehubnas.hotspot.manager")

Listener = Callable[["Event"], None]

#: Probes that say "no" for a reason a live start() could still disprove. Trying these is worth
#: the second or two it costs; the hard ones (no radio, driver cannot do it, API missing) are not.
SOFT_FAILURES = frozenset(
    {
        ErrorKind.STATE_LOST,
        ErrorKind.ELEVATION_REQUIRED,
        ErrorKind.TIMEOUT,
        ErrorKind.IN_PROGRESS,
        ErrorKind.PORT_IN_USE,
        ErrorKind.SYSTEM_NOT_READY,
        ErrorKind.NO_CONNECTION_PROFILE,
        None,
    }
)


def _worth_trying(capability) -> bool:
    """Manual mode is always tried: "nothing is running yet" is what its start() re-checks."""
    if capability.backend is BackendId.MANUAL:
        return True
    return capability.failure_kind in SOFT_FAILURES


@dataclass
class Event:
    kind: str  # state | lease | error | clients | info
    status: Status
    error: HotspotError | None = None
    attempt: int = 0
    backend: BackendId | None = None
    detail: dict = field(default_factory=dict)


@dataclass
class Attempt:
    backend: BackendId
    capability: Capability | None = None
    error: HotspotError | None = None
    elapsed: float = 0.0
    lease: Lease | None = None

    @property
    def ok(self) -> bool:
        return self.lease is not None


class HotspotManager:
    def __init__(
        self,
        backends: Iterable[HotspotBackend] | None = None,
        *,
        port: int | None = None,
        prefer: BackendId | str | None = None,
        watch_interval: float = 5.0,
    ) -> None:
        self._backends: list[HotspotBackend] = list(backends) if backends is not None else list(
            default_backends()
        )
        self._lock = threading.RLock()
        self._listeners: list[Listener] = []
        self._status = Status(state=State.STOPPED, message="Not started.")
        self._attempts: list[Attempt] = []
        self._watcher: Watcher | None = None
        self._port = port
        self._prefer = prefer
        self._watch_interval = watch_interval
        self._generation = 0
        self._last_error: HotspotError | None = None
        self._active: HotspotBackend | None = None

    # -- events ---------------------------------------------------------------
    def subscribe(self, listener: Listener) -> Callable[[], None]:
        with self._lock:
            self._listeners.append(listener)

        def unsubscribe() -> None:
            with self._lock:
                if listener in self._listeners:
                    self._listeners.remove(listener)

        return unsubscribe

    def _emit(self, kind: str, *, error: HotspotError | None = None, backend=None, **detail) -> None:
        event = Event(
            kind=kind,
            status=self._status,
            error=error,
            backend=backend,
            attempt=self._generation,
            detail=detail,
        )
        with self._lock:
            listeners = list(self._listeners)
        for listener in listeners:
            try:
                listener(event)
            except Exception:  # noqa: BLE001 - a bad listener must not break the hotspot
                log.exception("hotspot listener failed")

    # -- state ----------------------------------------------------------------
    @property
    def status(self) -> Status:
        with self._lock:
            return self._status

    @property
    def lease(self) -> Lease | None:
        with self._lock:
            return self._status.lease

    @property
    def state(self) -> State:
        with self._lock:
            return self._status.state

    @property
    def attempts(self) -> list[Attempt]:
        with self._lock:
            return list(self._attempts)

    @property
    def last_error(self) -> HotspotError | None:
        with self._lock:
            return self._last_error

    def _set_state(self, state: State, backend: BackendId | None, message: str) -> None:
        with self._lock:
            self._status = Status(
                state=state,
                backend=backend or self._status.backend,
                lease=self._status.lease if state is not State.STOPPED else None,
                message=message,
            )
        self._emit("state", backend=backend)

    # -- start ----------------------------------------------------------------
    def start(self, config: Config, *, backend: BackendId | str | None = None) -> Lease:
        """Bring up an access point. Raises :class:`HotspotError` if nothing worked."""
        with self._lock:
            if self._status.state.is_active and self._status.lease:
                log.info("start() called while already %s; returning existing lease", self._status.state)
                return self._status.lease
            self._attempts = []

        ordered = self._ordered_backends(backend or self._prefer)
        if not ordered:
            raise self._fail(
                HotspotError(
                    ErrorKind.NO_ADAPTER,
                    "No hotspot backend is present in this build.",
                    hint="Reinstall the app, or run the diagnostics page.",
                )
            )

        errors: list[HotspotError] = []
        for candidate, capability in ordered:
            if not capability.supported and not _worth_trying(capability):
                skipped = HotspotError(
                    capability.failure_kind or ErrorKind.UNKNOWN,
                    capability.reason or f"{candidate.id.display_name} is not available",
                    backend=candidate.id,
                )
                self._attempts.append(Attempt(candidate.id, capability, skipped))
                errors.append(skipped)
                log.info("skipping %s: %s", candidate.id.value, capability.reason)
                continue
            started = time.monotonic()
            self._set_state(State.STARTING, candidate.id, f"Trying {candidate.id.display_name}…")
            log.info("hotspot: trying backend %s (%s)", candidate.id.value, capability.reason or "?")
            try:
                lease = candidate.start(config, allow_existing=True)
            except HotspotError as exc:
                elapsed = time.monotonic() - started
                self._attempts.append(
                    Attempt(candidate.id, capability, exc, elapsed)
                )
                errors.append(exc)
                log.warning(
                    "backend %s failed after %.1fs: [%s] %s",
                    candidate.id.value,
                    elapsed,
                    exc.kind.value,
                    exc.message,
                )
                self._emit("info", error=exc, backend=candidate.id)
                continue
            except Exception as exc:  # noqa: BLE001 - never let one backend kill the app
                elapsed = time.monotonic() - started
                wrapped = HotspotError(
                    ErrorKind.UNKNOWN,
                    f"{candidate.id.display_name} crashed: {exc}",
                    backend=candidate.id,
                    retryable=True,
                    cause=exc,
                )
                self._attempts.append(Attempt(candidate.id, capability, wrapped, elapsed))
                errors.append(wrapped)
                log.exception("backend %s crashed", candidate.id.value)
                continue

            lease = self._validate(candidate, lease)
            elapsed = time.monotonic() - started
            self._attempts.append(Attempt(candidate.id, capability, None, elapsed, lease))
            with self._lock:
                self._status = Status(
                    state=State.RUNNING if lease.ipv4 else State.DEGRADED,
                    backend=candidate.id,
                    lease=lease,
                    message=self._success_message(lease),
                )
                self._active = candidate
                self._generation += 1
                self._last_error = None
            self._start_watcher(lease)
            self._emit("lease", backend=candidate.id, elapsed=elapsed)
            self._emit("state", backend=candidate.id)
            log.info("hotspot up via %s in %.1fs: %s", candidate.id.value, elapsed, lease)
            return lease

        # everything failed
        best = self._worst(errors)
        if best is None:
            best = HotspotError(
                ErrorKind.UNKNOWN,
                "Could not start a hotspot.",
                hint="Open the diagnostics page for the per-backend verdicts.",
            )
        raise self._fail(best, errors)

    def _ordered_backends(self, prefer: BackendId | str | None) -> list[tuple[HotspotBackend, Capability]]:
        pairs = select(self._backends, prefer=prefer, include_unsupported=True)
        return pairs

    def _validate(self, backend: HotspotBackend, lease: Lease) -> Lease:
        """Re-check the backend's own claim. A lease without a bindable address is DEGRADED."""
        if not lease.ipv4:
            return lease
        from .adapterinfo import enumerate_adapters

        problem = verify_for_serving(lease.ipv4, self._port, enumerate_adapters())
        if problem:
            log.warning("backend %s reported %s but it is unusable: %s", backend.id.value, lease.ipv4, problem)
            return dataclasses.replace(lease, detected_via=f"{lease.detected_via} (bind failed)")
        return lease

    @staticmethod
    def _success_message(lease: Lease) -> str:
        base = f"Access point “{lease.ssid}” is up"
        if lease.ipv4:
            base += f" and serving {lease.ipv4}"
            if lease.adapter_name:
                base += f" on {lease.adapter_name}"
        else:
            base += ", but no address was detected yet"
        if lease.dhcp.needs_client_instructions:
            base += " — phones need a static address (see the connection helper)"
        return base + "."

    def _fail(self, error: HotspotError, errors: Iterable[HotspotError] = ()) -> HotspotError:
        from .contracts import MANUAL_HOTSPOT_STEPS, describe

        if not error.manual_steps:
            error.manual_steps = MANUAL_HOTSPOT_STEPS
        # A backend may raise with only a machine-level message; the GUI shows ``hint`` as the
        # "what do I do now" line, so the manager fills it from the shared catalogue rather than
        # rendering an empty suggestion.
        if not error.hint:
            error.hint = describe(error.kind)
        if not error.retryable and error.kind in (
            ErrorKind.RADIO_OFF,
            ErrorKind.TIMEOUT,
            ErrorKind.IN_PROGRESS,
            ErrorKind.CANCELLED,
        ):
            error.retryable = True
        with self._lock:
            self._status = Status(
                state=State.ERROR,
                backend=error.backend,
                message=error.message,
                error=error,
            )
            self._last_error = error
            self._active = None
        self._stop_watcher()
        self._emit("error", error=error, backend=error.backend, attempts=[e.kind.value for e in errors])
        return error

    @staticmethod
    def _worst(errors: list[HotspotError]) -> HotspotError | None:
        """Prefer the most *actionable* failure to show the user."""
        priority = {
            ErrorKind.RADIO_OFF: 0,
            ErrorKind.NO_ADAPTER: 1,
            ErrorKind.DEVICE_NOT_CAPABLE: 2,
            ErrorKind.DRIVER_UNSUPPORTED: 3,
            ErrorKind.NO_CONNECTION_PROFILE: 4,
            ErrorKind.DISABLED_BY_OPERATOR: 5,
            ErrorKind.API_UNAVAILABLE: 6,
            ErrorKind.ELEVATION_REQUIRED: 7,
        }
        if not errors:
            return None
        return min(errors, key=lambda exc: priority.get(exc.kind, 99))

    # -- stop -----------------------------------------------------------------
    def stop(self, *, force: bool = False) -> None:
        with self._lock:
            active = self._active
            self._active = None
        self._stop_watcher()
        self._set_state(State.STOPPING, active.id if active else None, "Stopping hotspot…")
        # Always sweep every backend: a previous attempt may have half-started one we lost track of
        # (the tethering call timed out, but Windows completed it a second later). Leaving a live
        # WPA2 access point running after quit is a security problem, not a leak.
        candidates: list[HotspotBackend] = [active] if active else []
        for backend in self._backends:
            if backend in candidates:
                continue
            if force:
                candidates.append(backend)
                continue
            try:
                if backend.status().state.is_active:
                    candidates.append(backend)
            except Exception:  # noqa: BLE001
                candidates.append(backend)
        for backend in candidates:
            try:
                backend.stop()
            except Exception:  # noqa: BLE001 - we are tearing down; report, never raise
                log.exception("backend %s failed to stop cleanly", backend.id.value)
        with self._lock:
            self._status = Status(state=State.STOPPED, message="Hotspot stopped.")
        self._emit("state")
        log.info("hotspot stopped")

    # -- observation ----------------------------------------------------------
    def refresh(self) -> Status:
        """Poll backend state, clients and the address. Called by the GUI timer."""
        with self._lock:
            active = self._active
        if active is None:
            return self._status
        try:
            backend_status = active.status()
        except Exception as exc:  # noqa: BLE001
            log.warning("backend status failed: %s", exc)
            backend_status = Status(State.DEGRADED, active.id, message=f"Status unavailable: {exc}")
        with self._lock:
            self._status = backend_status
        self._emit("state", backend=active.id)
        return backend_status

    def clients(self) -> list[Client]:
        with self._lock:
            active = self._active
        if active is None:
            return []
        try:
            return active.clients()
        except Exception as exc:  # noqa: BLE001
            log.debug("client enumeration failed: %s", exc)
            return []

    def redetect(self, *, port: int | None = None) -> Lease | None:
        """Force an address re-read — the button the user presses after plugging things in."""
        with self._lock:
            active = self._active
            lease = self._status.lease
        if active is None or lease is None:
            best, _ = detect(Hints(since=0.0), port=port or self._port)
            return None if best is None else dataclasses.replace(
                lease, ipv4=best.ipv4, prefix_len=best.prefix_len, detected_via=best.via
            )
        refreshed = self._validate(active, lease)
        if refreshed.ipv4 != lease.ipv4:
            with self._lock:
                self._status = Status(self._status.state, active.id, refreshed, self._status.message)
            self._emit("lease", backend=active.id, reason="re-detect")
        return refreshed

    # -- watchdog -------------------------------------------------------------
    def _start_watcher(self, lease: Lease) -> None:
        self._stop_watcher()
        if not lease.ipv4:
            # Nothing to watch yet; the GUI's "Re-detect" and the next refresh() will pick it up.
            return

        def on_change(current, previous) -> None:
            old = getattr(previous, "ipv4", None)
            log.warning("hotspot address changed %s -> %s; republishing QR codes", old, current.ipv4)
            with self._lock:
                active = self._active
                if active is None:
                    return
                self._status = Status(
                    self._status.state,
                    active.id,
                    dataclasses.replace(
                        self._status.lease,
                        ipv4=current.ipv4,
                        prefix_len=current.prefix_len,
                        adapter_name=current.adapter.friendly_name,
                        detected_via=f"{current.via} (renumbered)",
                    ),
                    f"Serving address moved to {current.ipv4}.",
                )
            self._emit("lease", backend=lease.backend, reason="address-moved", old=old)

        self._watcher = Watcher(
            Hints(since=lease.started_at - 1.0, adapter_index=lease.adapter_index,
                  adapter_mac=lease.mac, configured_ip=lease.ipv4),
            interval=self._watch_interval,
            port=self._port,
            on_change=on_change,
        )
        self._watcher.start()

    def _stop_watcher(self) -> None:
        watcher, self._watcher = self._watcher, None
        if watcher:
            watcher.stop()

    def verify_alive(self) -> bool:
        """Cheap "is this still real?" check used by the GUI timer and by the server preflight."""
        with self._lock:
            lease = self._status.lease
            active = self._active
        if not lease or not active:
            return False
        from .adapterinfo import enumerate_adapters

        if lease.ipv4 and verify_for_serving(lease.ipv4, self._port, enumerate_adapters()):
            return False
        return active.status().state.is_active

    # -- context manager: never leak a running AP -----------------------------
    def __enter__(self) -> HotspotManager:
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:  # noqa: ANN001
        try:
            self.stop(force=True)
        except Exception:  # noqa: BLE001
            log.exception("emergency hotspot stop failed")
        return False
