"""The single place FileHubNAS imports WinRT.

Why a seam exists:

* ``winrt-*`` packages only exist on Windows, but 100% of the hotspot *decision* logic must be
  testable on a Linux CI box. Tests call :func:`install` with a fake namespace.
* PyWinRT's Python module names changed shape between the 1.x (``winrt.Windows.Devices.WiFi``,
  capitalised) and 2.x/3.x (``winrt.windows.devices.wifi``, lowercase) projections. Every
  import here tries both, so one build works on either.
* A missing symbol must degrade into :class:`HotspotError` with
  ``kind=API_UNAVAILABLE``, not an ``ImportError`` traceback in a GUI dialog.

Only ``run_async`` is non-trivial: PyWinRT exposes ``IAsyncOperation`` as awaitable, and only
some projections also give it a blocking ``get()``. Worker threads have no event loop, so we
create one when needed — never on the GUI thread, and never with ``asyncio.run`` (which would
close a loop that WinRT callbacks still reference).
"""

from __future__ import annotations

import asyncio
import importlib
import logging
import threading
from typing import Any

log = logging.getLogger("filehubnas.hotspot.winrt")

_MODULES: dict[str, tuple[str, ...]] = {
    # key -> candidate module names, most preferred first
    "foundation": ("winrt.windows.foundation", "winrt.Windows.Foundation"),
    "collections": ("winrt.windows.foundation.collections", "winrt.Windows.Foundation.Collections"),
    "networking": ("winrt.windows.networking", "winrt.Windows.Networking"),
    "connectivity": (
        "winrt.windows.networking.connectivity",
        "winrt.Windows.Networking.Connectivity",
    ),
    "networkoperators": (
        "winrt.windows.networking.networkoperators",
        "winrt.Windows.Networking.NetworkOperators",
    ),
    "wifi": ("winrt.windows.devices.wifi", "winrt.Windows.Devices.WiFi"),
    "enumeration": ("winrt.windows.devices.enumeration", "winrt.Windows.Devices.Enumeration"),
}

_lock = threading.Lock()
_namespace: Any | None = None
_import_errors: list[str] = []


class Namespace:
    """Lazily-resolved bag of the WinRT types the backends need."""

    def __init__(self, modules: dict[str, Any]) -> None:
        self._modules = modules

    def has_module(self, key: str) -> bool:
        return key in self._modules

    def module(self, key: str) -> Any:
        mod = self._modules.get(key)
        if mod is None:
            raise RuntimeError(
                f"the winrt-{key} projection is not installed; the feature needing it is disabled"
            )
        return mod

    # -- networking -----------------------------------------------------------
    @property
    def ConnectionProfile(self) -> Any:
        return self.module("networking").ConnectionProfile

    @property
    def NetworkItem(self) -> Any:
        return self.module("networking").NetworkItem

    # -- connectivity ---------------------------------------------------------
    @property
    def NetworkAdapter(self) -> Any:
        return self.module("connectivity").NetworkAdapter

    @property
    def ConnectionProfileList(self) -> Any:
        return self.module("connectivity").ConnectionProfile

    # -- networkoperators -----------------------------------------------------
    @property
    def NetworkOperator(self) -> Any:
        return self.module("networkoperators").NetworkOperator

    @property
    def NetworkOperatorTetheringManager(self) -> Any:
        return self.module("networkoperators").NetworkOperatorTetheringManager

    @property
    def TetheringCapability(self) -> Any:
        return self.module("networkoperators").TetheringCapability

    @property
    def NetworkOperatorTetheringOperationStatus(self) -> Any:
        return self.module("networkoperators").NetworkOperatorTetheringOperationStatus

    @property
    def NetworkOperatorTetheringError(self) -> Any:
        return self.module("networkoperators").NetworkOperatorTetheringError

    # -- wifi -----------------------------------------------------------------
    @property
    def WiFiAdapter(self) -> Any:
        return self.module("wifi").WiFiAdapter

    @property
    def WiFiReconnectionKind(self) -> Any:
        return self.module("wifi").WiFiReconnectionKind

    @property
    def WiFiConnection(self) -> Any:
        return self.module("wifi").WiFiConnection

    @property
    def _wifi_module(self) -> Any:
        return self.module("wifi")

    @property
    def WiFiDirectAdvertisementPublisher(self) -> Any:
        return self._wifi_module.WiFiDirectAdvertisementPublisher

    @property
    def WiFiDirectAdvertisement(self) -> Any:
        return self._wifi_module.WiFiDirectAdvertisement

    def wifi_direct_advertisement(self) -> Any:
        return self._wifi_module.WiFiDirectAdvertisement

    @property
    def WiFiDirectAdvertisementStatus(self) -> Any:
        return self._wifi_module.WiFiDirectAdvertisementStatus

    @property
    def WiFiDirectAdvertisedServices(self) -> Any:
        return self._wifi_module.WiFiDirectAdvertisedServices

    @property
    def WiFiDirectConfigurationMethod(self) -> Any:
        return self._wifi_module.WiFiDirectConfigurationMethod

    @property
    def WiFiDirectDevice(self) -> Any:
        return self._wifi_module.WiFiDirectDevice

    @property
    def WiFiDirectConnectionParameters(self) -> Any:
        return self._wifi_module.WiFiDirectConnectionParameters

    def enum_value(self, module_key: str, type_name: str, name: str, default: Any = None) -> Any:
        """Fetch ``Module.Type.Member`` without exploding on old/new projection shapes."""
        try:
            holder = getattr(getattr(self.module(module_key), type_name), name)
        except AttributeError:
            if default is None:
                raise
            return default
        return holder


def _import_all() -> tuple[dict[str, Any], list[str]]:
    loaded: dict[str, Any] = {}
    errors: list[str] = []
    for key, candidates in _MODULES.items():
        last_error: Exception | None = None
        for name in candidates:
            try:
                loaded[key] = importlib.import_module(name)
                break
            except ImportError as exc:
                last_error = exc
        if key not in loaded:
            errors.append(f"{key}: {last_error}")
    # Networking/connectivity are needed by every Windows path. Beyond that, a box can have
    # tethering support without the Wi-Fi Direct projection (or vice versa), so we keep
    # whatever loaded and let each backend check ``has_module`` for its own needs.
    if not loaded.get("networking") or not loaded.get("connectivity"):
        # Keep one clear line; the per-module detail is already in ``errors``.
        return {}, ["missing winrt modules: networking/connectivity", *errors[:3]]
    if not (loaded.get("networkoperators") or loaded.get("wifi")):
        return {}, [f"missing winrt modules: networkoperators and wifi ({'; '.join(errors)})"]
    return loaded, errors


def get_namespace() -> Any | None:
    """The active WinRT namespace, or ``None`` off-Windows / on import failure."""
    global _namespace, _import_errors
    with _lock:
        if _namespace is not None:
            return _namespace
        loaded, errors = _import_all()
        _import_errors = errors
        if not loaded:
            log.debug("winrt unavailable: %s", "; ".join(errors) or "unknown")
            return None
        _namespace = Namespace(loaded)
        return _namespace


def set_namespace(namespace: Any | None) -> None:
    """Test seam: install a fake (or clear the real one)."""
    global _namespace
    with _lock:
        _namespace = namespace


def import_errors() -> list[str]:
    get_namespace()
    return list(_import_errors)


def winrt_available() -> bool:
    return get_namespace() is not None


def api(required_module: str | None = None) -> Any:
    """Return the WinRT namespace or raise ``HotspotError(API_UNAVAILABLE)``.

    Every backend starts its work with ``ns = winrt_imports.api("networkoperators")`` so that a
    missing projection turns into the same typed, user-readable failure as everything else.
    """
    from .contracts import ErrorKind, HotspotError

    namespace = get_namespace()
    if namespace is None:
        raise HotspotError(
            ErrorKind.API_UNAVAILABLE,
            "The Windows Wi-Fi APIs (PyWinRT) are not available in this install.",
            hint="Install the Windows extras: pip install -r requirements.txt",
        )
    if required_module and not namespace.has_module(required_module):
        raise HotspotError(
            ErrorKind.API_UNAVAILABLE,
            f"The winrt-{required_module} projection is missing.",
            hint="Reinstall the app; the installer bundles the Windows Wi-Fi API projections.",
        )
    return namespace


# --------------------------------------------------------------------------- async bridge
class AsyncTimeout(Exception):
    """Raised when a WinRT operation does not complete in time."""


def _has_blocking_get(op: Any) -> bool:
    getter = getattr(op, "get", None)
    # ``dict.get`` / ``list.get`` lookalikes must not be mistaken for IAsyncOperation.get()
    return callable(getter) and (
        hasattr(op, "completed") or hasattr(op, "get_results") or hasattr(op, "status")
        or type(op).__module__.startswith("winrt")
    )


def run_async(operation: Any, *, timeout: float | None = 30.0) -> Any:
    """Block the *calling worker thread* until a WinRT async operation completes.

    Never call from the GUI thread: this blocks. Callers are expected to already be on a
    QThreadPool worker or on the orchestrator thread.
    """
    if operation is None:
        return None
    # Already a plain value (fakes sometimes return them).
    if not hasattr(operation, "__await__") and not _has_blocking_get(operation):
        return operation

    if _has_blocking_get(operation):
        try:
            if timeout is None:
                return operation.get()
            return operation.get(timeout)
        except TimeoutError as exc:  # pragma: no cover - projection dependent
            raise AsyncTimeout(f"WinRT operation timed out after {timeout}s") from exc
        except TypeError:
            # winsdk's get() takes no timeout argument; fall through to the loop path
            pass

    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return _drive_in_current_thread(operation, timeout)
    return _drive_in_new_thread(operation, timeout)


def _drive_in_current_thread(operation: Any, timeout: float | None) -> Any:
    loop = asyncio.new_event_loop()
    try:
        asyncio.set_event_loop(loop)
        task = loop.create_task(_await(operation))
        if timeout is not None:
            return loop.run_until_complete(asyncio.wait_for(task, timeout))
        return loop.run_until_complete(task)
    except TimeoutError as exc:
        task.cancel()
        raise AsyncTimeout(f"WinRT operation timed out after {timeout}s") from exc
    finally:
        try:
            asyncio.set_event_loop(None)
        except Exception:  # pragma: no cover
            pass
        loop.close()


def _drive_in_new_thread(operation: Any, timeout: float | None) -> Any:
    """We are inside a running loop (e.g. an async GUI test) — hop to a plain thread."""
    box: dict[str, Any] = {}

    def worker() -> None:
        try:
            box["value"] = _drive_in_current_thread(operation, timeout)
        except BaseException as exc:  # noqa: BLE001 - re-raised on the caller
            box["error"] = exc

    thread = threading.Thread(target=worker, name="winrt-await", daemon=True)
    thread.start()
    thread.join((timeout or 30.0) + 5.0)
    if thread.is_alive():
        raise AsyncTimeout("WinRT operation did not complete")
    if "error" in box:
        raise box["error"]
    return box.get("value")


async def _await(operation: Any) -> Any:
    return await operation


def enum_label(namespace: Any, module_key: str, type_name: str, value: Any, default: str = "") -> str:
    """Name a WinRT enum value whatever shape the projection handed it back.

    ``enum_name`` alone is not enough: pywinrt 1.x gives an object with ``.name``, winsdk gives an
    ``IntEnum`` member, and some builds give a bare ``int`` — and a bare ``4`` rendered as "status
    4" is exactly how a precise ``RADIO_UNAVAILABLE`` diagnosis turns into a useless bug report.
    """
    from .contracts import enum_name

    named = enum_name(value, "")
    if named and not named.lstrip("-").isdigit():
        return named
    if isinstance(value, str) and value and not value.isdigit():
        return value
    try:
        enum_type = getattr(getattr(namespace.module(module_key), type_name), None)
    except Exception:  # noqa: BLE001
        return default or str(value)
    if enum_type is None:
        return default or str(value)
    try:
        member = enum_type(int(value))
    except (TypeError, ValueError):
        return default or str(value)
    return enum_name(member, default or str(value))


def attach_progress(operation: Any, callback) -> None:
    """Best-effort ``IAsyncOperationWithProgress`` hook; silently no-ops if unsupported."""
    if operation is None or callback is None:
        return
    try:
        operation.progress = callback  # type: ignore[attr-defined]
    except Exception:  # noqa: BLE001
        try:
            operation.set_progress(callback)  # type: ignore[attr-defined]
        except Exception:  # noqa: BLE001
            log.debug("progress reporting unavailable for %r", type(operation).__name__)
