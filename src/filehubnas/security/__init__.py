"""Access control: PIN hashing, login throttling, CSRF/origin checks.

Split from :mod:`filehubnas.server` on purpose. ``server/`` is about the filesystem and HTTP; this
package is about *who is allowed to do what*, and the GUI needs it (to change a PIN, to show hash
strength on the Diagnostics page) without dragging Flask and a jail into the process.

This file exists because the package was discovered by ``find_packages()``, which skips directories
with no ``__init__.py``: the wheel and the PyInstaller build would have shipped without
``pin.py``/``csrf.py``/``ratelimit.py`` and crashed on the user's machine while every test here passed,
since tests import from a source tree rather than a built artifact.
"""

from __future__ import annotations

from .csrf import (
    SESSION_COOKIE,
    TOKEN_HEADER,
    host_allowed,
    issue,
    origin_allowed,
    purge_stale,
    revoke,
    validate_token,
)
from .pin import (
    ROLES,
    STRONG,
    generate_pin,
    hash_pin,
    needs_rehash,
    normalise,
    strength_report,
    verify_pin,
)
from .ratelimit import (
    BACKOFF_STEPS,
    COOLDOWN_SECONDS,
    check,
    human_retry_after,
    prune,
    record_failure,
    record_success,
    status,
    verify_and_throttle,
)

__all__ = [
    "BACKOFF_STEPS",
    "COOLDOWN_SECONDS",
    "ROLES",
    "SESSION_COOKIE",
    "STRONG",
    "TOKEN_HEADER",
    "check",
    "generate_pin",
    "hash_pin",
    "host_allowed",
    "human_retry_after",
    "issue",
    "needs_rehash",
    "normalise",
    "origin_allowed",
    "prune",
    "purge_stale",
    "record_failure",
    "record_success",
    "revoke",
    "status",
    "strength_report",
    "validate_token",
    "verify_and_throttle",
    "verify_pin",
]
