"""Static identity constants. No imports, no side effects — safe anywhere."""

from __future__ import annotations

APP_NAME = "FileHubNAS"
APP_ID = "filehubnas"
APP_VERSION = "0.1.0"
PUBLISHER = "FileHubNAS"
# Used for netsh rule names, mutexes and tray notifications. Keep ASCII, keep stable:
# renaming this orphans the firewall rule created by an earlier install.
SHORT_NAME = "FileHubNAS"

DEFAULT_SSID_PREFIX = "FileHubNAS"
# The port is *not* hardcoded at runtime (it can drift when something else holds it),
# but this is the first candidate we try and the one the firewall rule is created for.
DEFAULT_PORT = 8471

FIREWALL_RULE_PREFIX = "FileHubNAS-in"
WIFI_DIRECT_FALLBACK_IP = "192.168.137.1"  # hint only; always re-verified at runtime
SMB_SHARE_NAME = "FileHubNAS"

# Firewall profile names exactly as netsh spells them.
FIREWALL_PROFILE = "any"


def version_tuple() -> tuple[int, int, int]:
    return tuple(int(part) for part in APP_VERSION.split("."))  # type: ignore[return-value]


def user_agent() -> str:
    return f"{APP_NAME}/{APP_VERSION}"
