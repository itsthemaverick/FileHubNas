"""Persistent settings.

Phase 1 keeps this deliberately small: a JSON file in app data for non-secret preferences, plus
the first-run secret generators. The SQLite-backed store with DPAPI-protected secrets arrives in
Phase 2 (``db.py`` / ``security/vault.py``), because PIN hashing, rate-limit state and the upload
journal all want transactions, and none of them exist yet.

Rules that already apply:
* the shared folder path is stored here, but the folder itself is user data — no code in this
  module may delete or move it, and the installer must never reference it (RISKS.md R10);
* no IP address is persisted as authoritative — ``last_seen_ipv4`` is diagnostics only;
* secrets generated here are one-way-derivable only (the PIN is stored as a scrypt hash in
  Phase 2; the Wi-Fi passphrase must be recoverable in cleartext because it goes into a QR code).
"""

from __future__ import annotations

import json
import logging
import os
import secrets
import threading
from collections.abc import MutableMapping
from pathlib import Path
from typing import Any

from . import paths
from .appinfo import DEFAULT_PORT, DEFAULT_SSID_PREFIX
from .hotspot.contracts import PASSWORD_ALPHABET, PASSWORD_LENGTH, Band, Config

log = logging.getLogger("filehubnas.config")
_LOCK = threading.RLock()

#: Kept as an alias so callers read ``config.PASSPHRASE_LENGTH`` without needing the hotspot
#: module's vocabulary; the value and the alphabet rationale live in contracts.py.
PASSPHRASE_LENGTH = PASSWORD_LENGTH
PIN_LENGTH = 6

DEFAULTS: dict[str, Any] = {
    "schema": 1,
    "share.root": "",
    "hotspot.ssid": "",
    "hotspot.passphrase": "",
    "hotspot.band": Band.AUTO.value,
    "hotspot.channel": None,
    "hotspot.max_connections": 8,
    "hotspot.backend_preference": "",  # "" = auto, else a BackendId value
    "hotspot.wfd_addressing": "link-local",
    "server.port": DEFAULT_PORT,
    "server.scheme": "http",
    "server.last_seen_ipv4": "",  # diagnostics only, never trusted
    "security.pin_readonly_hash": "",
    "security.pin_readwrite_hash": "",
    "security.failed_login_cooldown": 900,
    "transfers.chunk_size": 4 * 1024 * 1024,
    "transfers.min_free_bytes": 2 * 1024**3,
    "transfers.speed_cap_mbps": 0,  # 0 = uncapped
    "gui.start_minimised": False,
    "gui.close_to_tray": True,
    "gui.autostop_idle_minutes": 0,
    "gui.theme": "system",
    "logging.level": "INFO",
}


class Settings(MutableMapping[str, Any]):
    """A flat ``str → Any`` mapping backed by one JSON file. Writes are atomic."""

    def __init__(self, path: Path | None = None) -> None:
        self._path = path or paths.config_path()
        self._values: dict[str, Any] = dict(DEFAULTS)
        self._loaded = False

    def load(self) -> Settings:
        with _LOCK:
            if self._loaded:
                return self
            try:
                raw = json.loads(self._path.read_text(encoding="utf-8"))
            except FileNotFoundError:
                raw = {}
            except (json.JSONDecodeError, OSError) as exc:
                # A corrupt settings file must not stop the app: keep defaults, back the file up.
                log.error("settings file unreadable (%s); keeping a copy and using defaults", exc)
                try:
                    self._path.replace(self._path.with_suffix(".corrupt.json"))
                except OSError:
                    pass
                raw = {}
            if isinstance(raw, dict):
                if raw.get("schema") != DEFAULTS["schema"]:
                    raw = _migrate(raw)
                self._values.update({k: v for k, v in raw.items() if k in DEFAULTS})
            self._loaded = True
            return self

    def save(self) -> None:
        with _LOCK:
            paths.ensure_dirs()
            tmp = self._path.with_suffix(".json.tmp")
            payload = dict(self._values)
            payload["schema"] = DEFAULTS["schema"]
            tmp.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
            os.replace(tmp, self._path)

    def flush(self) -> None:
        self.save()

    # MutableMapping surface -------------------------------------------------
    def __getitem__(self, key: str) -> Any:
        self.load()
        return self._values[key]

    def __setitem__(self, key: str, value: Any) -> None:
        self.load()
        if key not in DEFAULTS:
            log.warning("storing unknown settings key %r (not in DEFAULTS)", key)
        self._values[key] = value

    def __delitem__(self, key: str) -> None:
        self.load()
        self._values[key] = DEFAULTS[key]

    def __iter__(self):
        self.load()
        return iter(self._values)

    def __len__(self) -> int:
        self.load()
        return len(self._values)

    def as_dict(self, *, redact: bool = False) -> dict[str, Any]:
        self.load()
        data = dict(self._values)
        if redact:
            for key in list(data):
                if "passphrase" in key or "secret" in key:
                    data[key] = "***" if data[key] else ""
                if "hash" in key:
                    data[key] = "<set>" if data[key] else ""
        return data


_SETTINGS: Settings | None = None


def load() -> Settings:
    global _SETTINGS
    with _LOCK:
        if _SETTINGS is None:
            _SETTINGS = Settings().load()
        return _SETTINGS


def reset_for_tests(path: Path | None = None) -> Settings:
    global _SETTINGS
    with _LOCK:
        _SETTINGS = Settings(path).load()
        return _SETTINGS


def _migrate(raw: dict[str, Any]) -> dict[str, Any]:
    """Forward-only, additive migrations. Refuses to run on a newer schema."""
    version = int(raw.get("schema", 0))
    if version > DEFAULTS["schema"]:
        log.error("settings written by a newer version (schema %s); ignoring them", version)
        return {}
    merged = dict(DEFAULTS)
    merged.update(raw)
    merged["schema"] = DEFAULTS["schema"]
    return merged


# --------------------------------------------------------------------------- first-run secrets
def generate_passphrase(length: int = PASSPHRASE_LENGTH) -> str:
    """WPA2-PSK key. ``secrets`` is not optional: ``random`` is seeded from timing and guessable."""
    if not 8 <= length <= 63:
        raise ValueError("WPA2 passphrases must be 8-63 characters")
    return "".join(secrets.choice(PASSWORD_ALPHABET) for _ in range(length))


def generate_pin(length: int = PIN_LENGTH) -> str:
    """Numeric PIN. ``secrets`` rather than ``random``: this gates someone's files."""
    return "".join(secrets.choice("0123456789") for _ in range(length))


def default_ssid() -> str:
    """``FileHubNAS-MAVERICK`` — recognisable in a phone's Wi-Fi list, still ≤32 chars."""
    host = os.environ.get("COMPUTERNAME") or os.environ.get("HOSTNAME") or ""
    if not host:
        try:
            import socket

            host = socket.gethostname()
        except OSError:  # pragma: no cover
            host = "LAPTOP"
    host = "".join(ch for ch in host if ch.isalnum() or ch == "-")[:12] or "LAPTOP"
    return f"{DEFAULT_SSID_PREFIX}-{host}"


def first_run() -> bool:
    settings = load()
    return not settings["hotspot.passphrase"] or not settings["share.root"]


def ensure_first_run_secrets() -> dict[str, str]:
    """Generate the Wi-Fi passphrase and two role PINs once, and return them for display.

    The passphrase is stored (it has to be — it goes into a QR code and into ``netsh``). The PINs
    are **not** stored here: they must land as salted scrypt hashes via ``security/pin.py`` in
    Phase 2, and a plain or single-round SHA-256 of a 6-digit PIN is worthless, so Phase 1
    deliberately has no placeholder. Anything that reads ``pin_*_hash`` before Phase 2 sees "" and
    must treat that as "no PIN configured yet", never as "empty PIN accepted".
    """
    settings = load()
    created: dict[str, str] = {}
    if not settings["hotspot.ssid"]:
        settings["hotspot.ssid"] = default_ssid()
    newly_generated = not settings["hotspot.passphrase"]
    if newly_generated:
        settings["hotspot.passphrase"] = generate_passphrase()
    settings.save()
    # Always echo the live passphrase: the GUI needs it to draw the QR, and returning it only on
    # first run would make a restart look like there is no key configured.
    created["passphrase"] = settings["hotspot.passphrase"]
    created["ssid"] = settings["hotspot.ssid"]
    created["pin_readonly"] = generate_pin()
    created["pin_readwrite"] = generate_pin()
    if not newly_generated:
        log.debug("settings already had a passphrase; PINs re-issued for this session only")
    else:
        log.info("first-run passphrase generated and stored; PINs shown once, never persisted")
    return created


def hotspot_config_from_settings(**overrides) -> Config:
    settings = load()
    payload = {
        "ssid": settings["hotspot.ssid"] or default_ssid(),
        "passphrase": settings["hotspot.passphrase"] or generate_passphrase(),
        "band": Band(settings["hotspot.band"] or Band.AUTO.value),
        "channel": settings["hotspot.channel"],
        "max_connections": settings["hotspot.max_connections"],
        "start_timeout": 45.0,
    }
    payload.update({key: value for key, value in overrides.items() if value is not None})
    return Config(**payload)
